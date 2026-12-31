use crate::hayro::interpret::function::{Interval, MAX_COMPONENTS, read_intervals};
use crate::hayro::interpret::pieces::Room;
use crate::hayro::syntax::bit_reader::BitReader;
use crate::hayro::syntax::object::Array;
use crate::hayro::syntax::object::Stream;
use crate::hayro::syntax::object::dict::keys::{BITS_PER_SAMPLE, DECODE, ENCODE, SIZE};

#[derive(Debug)]
pub(crate) struct Type0 {
    inputs: Vec<SampledInput>,
    decode: Vec<Interval>,
    sample_range: Interval,
    samples: Vec<f32>,
    /// The room of `samples`, in that of the document.
    _room: Room,
}

#[derive(Debug)]
struct SampledInput {
    domain: Interval,
    encode: Interval,
    size: u32,
    stride: usize,
}

impl SampledInput {
    fn sample_position(&self, x: f32) -> (usize, Option<f32>) {
        let last = self.size - 1;
        let position = self.domain.map(x, self.encode).max(0.0);
        let floor = position.floor();
        let index = (floor as u32).min(last);
        let fraction = position - floor;

        (
            index as usize,
            (index < last && fraction > 0.0).then_some(fraction),
        )
    }
}

/// The inputs a value is interpolated along: each doubles the samples read for
/// it. The others take the sample before.
const MAX_INTERPOLATED: usize = 12;

impl Type0 {
    pub(crate) fn new(
        stream: &Stream<'_>,
        domain: &[Interval],
        range: &[Interval],
    ) -> Option<Self> {
        let dict = stream.dict();
        let bits_per_sample = dict.get::<u8>(BITS_PER_SAMPLE)?;

        if !matches!(bits_per_sample, 1 | 2 | 4 | 8 | 12 | 16 | 24 | 32) {
            return None;
        }

        let sizes = dict
            .get::<Array<'_>>(SIZE)?
            .iter::<u32>()
            .collect::<Vec<_>>();

        if sizes.len() != domain.len() || sizes.contains(&0) {
            return None;
        }

        let encode = read_intervals(dict, ENCODE).unwrap_or_else(|| {
            sizes
                .iter()
                .map(|size| Interval {
                    min: 0.0,
                    max: (size - 1) as f32,
                })
                .collect()
        });
        let decode = read_intervals(dict, DECODE).unwrap_or_else(|| range.to_vec());

        if encode.len() != sizes.len() || decode.len() != range.len() {
            return None;
        }

        let mut stride = range.len();
        let mut inputs = Vec::with_capacity(sizes.len());

        for ((domain, encode), size) in domain.iter().zip(encode).zip(sizes) {
            inputs.push(SampledInput {
                domain: *domain,
                encode,
                size,
                stride,
            });
            stride = stride.checked_mul(size as usize)?;
        }

        // A sample of one bit takes four bytes here.
        let max = dict.ctx().xref().counters().max_decoded();
        if stride as u64 > max / size_of::<f32>() as u64 {
            return None;
        }

        let decoded = stream.decoded_data().ok()?;

        if decoded.len() * 8 / usize::from(bits_per_sample) < stride {
            return None;
        }
        let room = Room::take(dict.ctx().xref(), (stride * size_of::<f32>()) as u64)?;

        let mut reader = BitReader::new(&decoded);
        let samples = (0..stride)
            .map(|_| reader.read(bits_per_sample).map(|sample| sample as f32))
            .collect::<Option<Vec<_>>>()?;

        Some(Self {
            inputs,
            decode,
            sample_range: Interval {
                min: 0.0,
                max: ((1_u64 << bits_per_sample) - 1) as f32,
            },
            samples,
            _room: room,
        })
    }

    /// The most samples an evaluation reads.
    pub(crate) fn steps(&self) -> usize {
        self.decode.len() << self.inputs.len().min(MAX_INTERPOLATED)
    }

    pub(crate) fn eval(&self, input: &[f32], output: &mut [f32]) {
        let mut offset = 0;
        let mut fractions = [(0, 0.0); MAX_COMPONENTS];
        let mut num_fractions = 0;

        for (x, input) in input.iter().zip(&self.inputs) {
            let (index, fraction) = input.sample_position(*x);
            offset += index * input.stride;

            if let Some(fraction) = fraction
                && num_fractions < MAX_INTERPOLATED
            {
                fractions[num_fractions] = (input.stride, fraction);
                num_fractions += 1;
            }
        }

        let fractions = &fractions[..num_fractions];
        output.fill(0.0);

        for corner in 0..1_usize << fractions.len() {
            let mut weight = 1.0;
            let mut corner_offset = offset;

            for (i, (stride, fraction)) in fractions.iter().enumerate() {
                if corner >> (fractions.len() - 1 - i) & 1 == 1 {
                    weight *= fraction;
                    corner_offset += stride;
                } else {
                    weight *= 1.0 - fraction;
                }
            }

            let samples = &self.samples[corner_offset..corner_offset + output.len()];

            for (output, sample) in output.iter_mut().zip(samples) {
                *output += weight * *sample;
            }
        }

        for (output, decode) in output.iter_mut().zip(&self.decode) {
            *output = self.sample_range.map(*output, *decode);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SampledInput;
    use crate::hayro::interpret::function::Interval;

    #[test]
    fn sample_index_stays_below_size_when_size_rounds() {
        let size = 16_777_220;
        let input = SampledInput {
            domain: Interval { min: 0.0, max: 1.0 },
            encode: Interval {
                min: 0.0,
                max: (size - 1) as f32,
            },
            size,
            stride: 1,
        };

        assert_eq!(input.sample_position(1.0), (16_777_219, None));
        assert_eq!(input.sample_position(2.0), (16_777_219, None));
    }
}
