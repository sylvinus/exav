pub(crate) mod image;
pub(crate) mod mask;

use crate::hayro::interpret::color::ColorSpace;
use crate::hayro::interpret::function::interpolate;
use crate::hayro::interpret::x_object::image::ImageXObject;
use crate::hayro::smallvec::SmallVec;
use crate::hayro::syntax::bit_reader::BitReader;
use crate::hayro::syntax::object::Array;
use crate::hayro::syntax::object::dict::keys::*;
use std::iter;

/// Rows of samples and how to read them.
pub(crate) struct DecodeContext<'a> {
    pub(crate) data: &'a [u8],
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) color_space: ColorSpace,
    pub(crate) bits_per_component: u8,
    pub(crate) decode_arr: SmallVec<[(f32, f32); 4]>,
}

/// The `/Decode` array of an image, or the one of its colour space.
pub(crate) fn decode_array(
    obj: &ImageXObject<'_>,
    color_space: &ColorSpace,
    bits_per_component: u8,
) -> SmallVec<[(f32, f32); 4]> {
    let dict = obj.stream.dict();
    let default = color_space.default_decode_arr(bits_per_component as f32);
    let Some(array) = dict
        .get::<Array<'_>>(D)
        .or_else(|| dict.get::<Array<'_>>(DECODE))
    else {
        return default;
    };
    let pairs = array.iter::<(f32, f32)>().collect::<SmallVec<[_; 4]>>();
    if pairs.len() >= usize::from(color_space.num_components()) {
        pairs
    } else if default.len() == 1 && array.iter::<f32>().next().is_some_and(|n| n > 0.0) {
        // A lone `[1]`, read as pdf.js reads it on a stencil: inverted.
        color_space.inverted_default_decode_arr(bits_per_component as f32)
    } else {
        default
    }
}

#[must_use]
fn fix_image_length<T: Copy>(
    image: &mut Vec<T>,
    width: u32,
    height: &mut u32,
    filler: T,
    num_components: usize,
) -> Option<()> {
    let row_len = width as usize * num_components;

    if (row_len * *height as usize) <= image.len() {
        image.truncate(row_len * *height as usize);
    } else {
        *height = image.len().div_ceil(row_len) as u32;

        if !image.len().is_multiple_of(row_len) {
            image.extend(iter::repeat_n(filler, row_len - (image.len() % row_len)));
        }
    }

    if width == 0 || *height == 0 {
        None
    } else {
        Some(())
    }
}

fn decode_u8_samples(
    data: &[u8],
    width: u32,
    height: u32,
    color_space: &ColorSpace,
    bits_per_component: u8,
    decode: &[(f32, f32)],
) -> Option<Vec<u8>> {
    let source_max = 2.0_f32.powi(bits_per_component as i32) - 1.0;
    let num_components = color_space.num_components() as usize;
    let capacity = width as usize * height as usize * num_components;
    let ranges = color_space.encoding_ranges();
    let indexed_hival = color_space.indexed_hival();

    if num_components == 0 {
        return Some(Vec::new());
    }

    let decode_component = |value: u32, component_index: usize| {
        let (decode_min, decode_max) = *decode.get(component_index)?;
        let decoded = interpolate(value as f32, 0.0, source_max, decode_min, decode_max);

        if let Some(hival) = indexed_hival {
            Some((decoded + 0.5).clamp(0.0, hival as f32) as u8)
        } else {
            let (range_min, range_max) = *ranges.get(component_index)?;
            let normalized = if range_min == range_max {
                0.0
            } else {
                (decoded - range_min) / (range_max - range_min)
            };
            Some((normalized * 255.0 + 0.5) as u8)
        }
    };

    match bits_per_component {
        1 | 2 | 4 | 8 => {
            let num_values = 1_usize << bits_per_component;
            let lut = (0..num_components)
                .flat_map(|component| {
                    (0..num_values).map(move |value| decode_component(value as u32, component))
                })
                .collect::<Option<Vec<_>>>()?;

            Some(if bits_per_component == 8 {
                decode_8bit_samples(data, num_components, &lut)
            } else {
                decode_packed_samples(
                    data,
                    width,
                    height,
                    num_components,
                    bits_per_component,
                    &lut,
                )
            })
        }
        1..16 => {
            let mut buf = Vec::with_capacity(capacity);
            for_each_sample(
                data,
                width,
                height,
                num_components,
                bits_per_component,
                |value, index| {
                    buf.push(decode_component(value, index % num_components)?);
                    Some(())
                },
            )?;

            Some(buf)
        }
        16 => Some(
            data.as_chunks::<2>()
                .0
                .iter()
                .enumerate()
                .map(|(index, value)| {
                    decode_component(
                        u16::from_be_bytes([value[0], value[1]]) as u32,
                        index % num_components,
                    )
                })
                .collect::<Option<Vec<_>>>()?,
        ),
        _ => None,
    }
}

/// `lut` holds 256 values a component.
fn decode_8bit_samples(data: &[u8], num_components: usize, lut: &[u8]) -> Vec<u8> {
    let tables = lut.as_chunks::<256>().0;
    let mut buf = data.to_vec();
    // The usual `/Decode` array leaves each sample as it is.
    let same = |table: &[u8; 256]| {
        table
            .iter()
            .enumerate()
            .all(|(at, &v)| usize::from(v) == at)
    };
    if tables.iter().all(same) {
        return buf;
    }
    match tables {
        [a] => map_samples(&mut buf, &[*a]),
        [a, b, c] => map_samples(&mut buf, &[*a, *b, *c]),
        [a, b, c, d] => map_samples(&mut buf, &[*a, *b, *c, *d]),
        _ => {
            for pixel in buf.chunks_mut(num_components) {
                for (value, table) in pixel.iter_mut().zip(tables) {
                    *value = table[usize::from(*value)];
                }
            }
        }
    }
    buf
}

/// Maps each sample of the pixels of `N` through its component's table. The
/// last pixel may be short.
fn map_samples<const N: usize>(samples: &mut [u8], tables: &[[u8; 256]; N]) {
    let (pixels, rest) = samples.as_chunks_mut::<N>();
    for pixel in pixels {
        for (value, table) in pixel.iter_mut().zip(tables) {
            *value = table[usize::from(*value)];
        }
    }
    for (value, table) in rest.iter_mut().zip(tables) {
        *value = table[usize::from(*value)];
    }
}

fn decode_packed_samples(
    data: &[u8],
    width: u32,
    height: u32,
    num_components: usize,
    bits_per_component: u8,
    lut: &[u8],
) -> Vec<u8> {
    let bpc = bits_per_component as usize;
    let samples_per_byte = 8 / bpc;
    let num_values = 1 << bpc;
    let mask = num_values as u8 - 1;
    let row_samples = width as usize * num_components;
    let row_bytes = (row_samples * bpc).div_ceil(8);
    let row_data = |row: usize| data.get(row * row_bytes..).unwrap_or_default();

    if row_samples == 0 {
        return Vec::new();
    }

    if num_components == 1 {
        let mut expanded = [[0_u8; 8]; 256];
        for (byte, samples) in expanded.iter_mut().enumerate() {
            for (i, sample) in samples.iter_mut().take(samples_per_byte).enumerate() {
                let value = (byte >> (8 - bpc * (i + 1))) as u8 & mask;
                *sample = lut[value as usize];
            }
        }

        let mut buf = vec![0; row_samples * height as usize];
        for (index, out) in buf.chunks_exact_mut(row_samples).enumerate() {
            let row = row_data(index);
            match samples_per_byte {
                8 => expand_row::<8>(row, out, &expanded),
                4 => expand_row::<4>(row, out, &expanded),
                _ => expand_row::<2>(row, out, &expanded),
            }
        }

        return buf;
    }

    let mut buf = Vec::with_capacity(row_samples * height as usize);
    for row in 0..height as usize {
        let row = row_data(row);
        let mut component = 0;
        for sample in 0..row_samples {
            let bit = sample * bpc;
            let byte = row.get(bit / 8).copied().unwrap_or(0);
            let value = (byte >> (8 - bpc - bit % 8)) & mask;
            buf.push(lut[component * num_values + value as usize]);
            component += 1;
            if component == num_components {
                component = 0;
            }
        }
    }

    buf
}

fn expand_row<const N: usize>(row: &[u8], out: &mut [u8], expanded: &[[u8; 8]; 256]) {
    let (chunks, remainder) = out.as_chunks_mut::<N>();
    let available = chunks.len().min(row.len());

    for (chunk, byte) in chunks[..available].iter_mut().zip(row) {
        chunk.copy_from_slice(&expanded[*byte as usize][..N]);
    }
    for chunk in &mut chunks[available..] {
        chunk.copy_from_slice(&expanded[0][..N]);
    }

    if !remainder.is_empty() {
        let byte = row.get(chunks.len()).copied().unwrap_or(0);
        remainder.copy_from_slice(&expanded[byte as usize][..remainder.len()]);
    }
}

fn unpack_samples(
    data: &[u8],
    width: u32,
    height: u32,
    num_components: usize,
    bits_per_component: u8,
) -> Option<Vec<u16>> {
    let capacity = width as usize * height as usize * num_components;

    match bits_per_component {
        1..8 | 9..16 => {
            let mut buf = Vec::with_capacity(capacity);
            for_each_sample(
                data,
                width,
                height,
                num_components,
                bits_per_component,
                |value, _| {
                    buf.push(value as u16);
                    Some(())
                },
            )?;

            Some(buf)
        }
        8 => Some(data.iter().map(|value| *value as u16).collect()),
        16 => Some(
            data.as_chunks::<2>()
                .0
                .iter()
                .map(|value| u16::from_be_bytes([value[0], value[1]]))
                .collect(),
        ),
        _ => None,
    }
}

fn for_each_sample(
    data: &[u8],
    width: u32,
    height: u32,
    num_components: usize,
    bits_per_component: u8,
    mut visit: impl FnMut(u32, usize) -> Option<()>,
) -> Option<()> {
    let mut reader = BitReader::new(data);
    let mut index = 0;

    for _ in 0..height {
        for _ in 0..width {
            for _ in 0..num_components {
                // Some images lack data, pad with zeros.
                visit(reader.read(bits_per_component).unwrap_or(0), index)?;
                index += 1;
            }
        }

        reader.align();
    }

    Some(())
}

#[cfg(test)]
mod tests {
    use super::decode_8bit_samples;

    #[test]
    fn each_8_bit_sample_goes_through_the_table_of_its_component() {
        let data: Vec<u8> = (0..23).map(|i| i * 11).collect();
        for components in 1..=5 {
            for offset in [0, 1] {
                // With `offset` 0 the first table leaves samples as they are.
                let lut: Vec<u8> = (0..components * 256)
                    .map(|i| (i % 256 + i / 256 * offset + offset) as u8)
                    .collect();
                let expected: Vec<u8> = data
                    .iter()
                    .enumerate()
                    .map(|(i, &v)| lut[i % components * 256 + usize::from(v)])
                    .collect();
                assert_eq!(decode_8bit_samples(&data, components, &lut), expected);
            }
        }
    }
}
