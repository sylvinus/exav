use crate::hayro::syntax::filter::{Output, Step};
use crate::hayro::syntax::reader::Reader;

/// Decodes at most `max` bytes. Data that ends inside a run ends the output
/// there, as damage.
pub(crate) fn decode_bounded(data: &[u8], max: usize) -> Step {
    let mut out = Output::bounded(max);
    let damaged = decode_into(data, &mut out);
    if out.data.len() > max {
        return Step::cut(out.data, max);
    }
    Step::with_damage(out.data, data, damaged)
}

/// Whether the input is damaged after what was decoded.
pub(crate) fn decode_into(data: &[u8], out: &mut Output<'_>) -> bool {
    let mut reader = Reader::new(data);
    let mut damaged = false;

    loop {
        if out.over() {
            break;
        }
        // Data that ends between runs is read as the end of the data.
        let Some(length) = reader.read_byte() else {
            break;
        };

        match length {
            128 => break,
            0..=127 => {
                // PDFBOX-3990, just abort early if stream is invalid.
                let Some(bytes) = reader.read_bytes(length as usize + 1) else {
                    damaged = true;
                    break;
                };

                out.data.extend(bytes);
            }
            _ => {
                let length = 257 - length as usize;
                let Some(byte) = reader.read_byte() else {
                    damaged = true;
                    break;
                };
                out.data.resize(out.data.len() + length, byte);
            }
        }
    }

    damaged
}

#[cfg(test)]
mod tests {
    use crate::hayro::syntax::filter::run_length::decode_bounded;

    fn decode(data: &[u8]) -> Option<Vec<u8>> {
        Some(decode_bounded(data, usize::MAX).data)
    }

    #[test]
    fn run_length() {
        let input = vec![4, 10, 11, 12, 13, 14, 253, 3, 128];
        assert_eq!(
            decode(&input).unwrap(),
            vec![10, 11, 12, 13, 14, 3, 3, 3, 3]
        );
    }

    #[test]
    fn consecutive_maximum_runs() {
        let output = decode(&[129, 3, 129, 4, 128]).unwrap();
        assert_eq!(output, [[3; 128], [4; 128]].concat());
    }
}
