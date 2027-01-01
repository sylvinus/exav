//! JPEG pictures.

use crate::hayro::syntax::object::Dict;
use crate::hayro::syntax::object::dict::keys::COLOR_TRANSFORM;
use crate::hayro::syntax::object::stream::{ImageColorSpace, ImageData, ImageDecodeParams};
use crate::jpeg::ColorSpace::CMYK;
use crate::jpeg::{ColorSpace, Decoder, Rounding, Scale};
use alloc::borrow::Cow;
use core::num::NonZeroU32;

/// Decodes the picture.
pub fn decode(
    data: &[u8],
    params: &Dict<'_>,
    image_params: &ImageDecodeParams,
) -> Option<ImageData> {
    if image_params.width > u16::MAX as u32 || image_params.height > u16::MAX as u32 {
        return None;
    }

    // Some JPEGs have bogus oversized dimensions, so patch them from the image dictionary.
    let data = maybe_patch_jpeg_dimensions(data, image_params)?;

    let max = usize::from(u16::MAX);
    let mut decoder = Decoder::open(&data, Rounding::Libjpeg, max, max).ok()?;

    let color_transform = params.get::<u8>(COLOR_TRANSFORM);
    let input_color_space = decoder.color_space();
    let components = decoder.components();
    // ISO 32000-1, Table 13: the Adobe marker decides where there is one, and
    // /ColorTransform where there is none, which is 1 for three components and
    // 0 for four.
    let transformed = adobe_transform(&data).map_or_else(
        || color_transform.map_or(components == 3, |c| c == 1),
        |marker| marker != 0,
    );

    let mut out_colorspace = if let Some(num_components) = image_params.num_components
        && !matches!(num_components, 1 | 3 | 4)
    {
        ColorSpace::MultiBand(NonZeroU32::new(num_components as u32)?)
    } else {
        match input_color_space {
            ColorSpace::YCbCr if transformed => ColorSpace::RGB,
            ColorSpace::YCbCr => ColorSpace::YCbCr,
            ColorSpace::RGB | ColorSpace::RGBA => ColorSpace::RGB,
            ColorSpace::Luma | ColorSpace::LumaA => ColorSpace::Luma,
            // The samples as coded, converted below if they are transformed.
            CMYK | ColorSpace::YCCK => input_color_space,
            _ => ColorSpace::RGB,
        }
    };

    // In case image had APP14 marker, we might have to override the colorspace.
    if input_color_space == CMYK && components == 3 {
        out_colorspace = ColorSpace::RGB;
    }

    let (width, height) = decoder.dimensions();
    let size = (u32::from(width), u32::from(height));
    let (scale, (width, height)) = reduced(size, image_params.target_dimension);
    decoder.set_output(out_colorspace);
    decoder.set_scale(scale);
    if let Some(stop) = image_params.stop.clone() {
        decoder.set_stop(move || stop());
    }
    let mut decoded = decoder.decode().ok()?;

    if matches!(out_colorspace, CMYK | ColorSpace::YCCK) && components == 4 && transformed {
        // See <https://github.com/mozilla/pdf.js/blob/69595a29192b7704733404a42a2ebb537601117b/src/core/jpg.js#L1331>
        for c in decoded.chunks_mut(4) {
            let y = c[0] as f32;
            let cb = c[1] as f32;
            let cr = c[2] as f32;
            c[0] = (434.456 - y - 1.402 * cr) as u8;
            c[1] = (119.541 - y + 0.344 * cb + 0.714 * cr) as u8;
            c[2] = (481.816 - y - 1.772 * cb) as u8;
        }
    }

    // A dictionary that names three components or one for Adobe's four was
    // written over a JPEG file put in as it is, whose samples are inverted.
    if components == 4
        && matches!(image_params.num_components, Some(1 | 3))
        && adobe_transform(&data).is_some()
    {
        for sample in &mut decoded {
            *sample = !*sample;
        }
    }

    Some(ImageData {
        data: decoded,
        alpha: None,
        color_space: match out_colorspace {
            ColorSpace::RGB | ColorSpace::YCbCr => Some(ImageColorSpace::Rgb),
            ColorSpace::Luma => Some(ImageColorSpace::Gray),
            ColorSpace::YCCK | CMYK => Some(ImageColorSpace::Cmyk),
            ColorSpace::MultiBand(_) => None,
            _ => None,
        },
        bits_per_component: 8,
        width,
        height,
        damaged: false,
    })
}

/// The transform of an Adobe APP14 marker before the first scan.
fn adobe_transform(data: &[u8]) -> Option<u8> {
    let mut i = 2;
    while let Some(&[0xFF, marker]) = data.get(i..i + 2) {
        match marker {
            0xFF => i += 1,
            0x01 | 0xD0..=0xD8 => i += 2,
            0xD9 | 0xDA => return None,
            _ => {
                let length =
                    usize::from(u16::from_be_bytes([*data.get(i + 2)?, *data.get(i + 3)?]));
                let segment = data.get(i + 4..i + 2 + length)?;
                if marker == 0xEE && segment.starts_with(b"Adobe") {
                    return segment.get(11).copied();
                }
                i += 2 + length;
            }
        }
    }
    None
}

/// The smallest of a half, a quarter and an eighth of the size that is not
/// smaller than `target`, and the size it gives.
pub fn reduced(
    (width, height): (u32, u32),
    target: Option<(u32, u32)>,
) -> (Option<Scale>, (u32, u32)) {
    target
        .and_then(|(w, h)| {
            [(Scale::Eighth, 8), (Scale::Quarter, 4), (Scale::Half, 2)]
                .into_iter()
                .map(|(scale, by)| (Some(scale), (width.div_ceil(by), height.div_ceil(by))))
                .find(|&(_, size)| size.0 >= w && size.1 >= h)
        })
        .unwrap_or((None, (width, height)))
}

/// A picture as stored.
pub struct Frame {
    /// Its width in pixels.
    pub width: u32,
    /// Its height in pixels.
    pub height: u32,
    /// Its colour components.
    pub components: u8,
    /// See [`Decoder::coefficient_bytes`].
    pub coefficient_bytes: u64,
}

/// The picture's headers as [`decode`] reads them: by the decoder, so that no
/// file has one size here and another there. `None` if it does not open.
pub fn frame(data: &[u8], image_params: &ImageDecodeParams) -> Option<Frame> {
    let data = maybe_patch_jpeg_dimensions(data, image_params)?;
    let max = usize::from(u16::MAX);
    let decoder = Decoder::open(&data, Rounding::Libjpeg, max, max).ok()?;
    let (width, height) = decoder.dimensions();
    Some(Frame {
        width: width.into(),
        height: height.into(),
        components: decoder.components(),
        coefficient_bytes: decoder.coefficient_bytes(),
    })
}

fn maybe_patch_jpeg_dimensions<'a>(
    data: &'a [u8],
    image_params: &ImageDecodeParams,
) -> Option<Cow<'a, [u8]>> {
    let sof_offset = find_sof_marker(data)?;

    let height_offset = sof_offset.checked_add(5)?;
    let width_offset = sof_offset.checked_add(7)?;

    let jpeg_height = u16::from_be_bytes([
        *data.get(height_offset)?,
        *data.get(height_offset.checked_add(1)?)?,
    ]);
    let jpeg_width = u16::from_be_bytes([
        *data.get(width_offset)?,
        *data.get(width_offset.checked_add(1)?)?,
    ]);

    let jpeg_area = (jpeg_width as usize).checked_mul(jpeg_height as usize)?;
    let image_area = (image_params.width as usize).checked_mul(image_params.height as usize)?;
    let need_patch = jpeg_area > image_area;

    if !need_patch {
        return Some(Cow::Borrowed(data));
    }

    let target_w = (image_params.width as u16).to_be_bytes();
    let target_h = (image_params.height as u16).to_be_bytes();

    let mut patched = data.to_vec();
    patched[height_offset..height_offset.checked_add(2)?].copy_from_slice(&target_h);
    patched[width_offset..width_offset.checked_add(2)?].copy_from_slice(&target_w);

    Some(Cow::Owned(patched))
}

fn find_sof_marker(data: &[u8]) -> Option<usize> {
    let mut i = 0_usize;

    while i.checked_add(1).is_some_and(|next| next < data.len()) {
        if data[i] != 0xFF {
            i += 1;
            continue;
        }

        let marker = data[i + 1];

        match marker {
            // SOF0–SOF15, excluding DHT, JPG and DAC.
            0xC0..=0xCF if marker != 0xC4 && marker != 0xC8 && marker != 0xCC => {
                return Some(i);
            }
            0xFF => {
                i += 1;

                continue;
            }
            0xD8 | 0xD9 | 0x01 | 0x00 => {
                i += 2;

                continue;
            }
            _ => {
                let len_start = i.checked_add(2)?;
                let len_end = i.checked_add(3)?;
                let seg_len =
                    u16::from_be_bytes([*data.get(len_start)?, *data.get(len_end)?]) as usize;

                i = i.checked_add(2)?.checked_add(seg_len)?;
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn a_picture_is_given_up_when_it_is_told_to_stop() {
        let data =
            include_bytes!("../../../../../exav-render/tests/fixtures/images/progressive-2000.jpg");
        let decode = |stopped: bool| {
            let params = ImageDecodeParams {
                num_components: Some(1),
                width: 2000,
                height: 2000,
                stop: Some(Arc::new(move || stopped)),
                ..Default::default()
            };
            decode(data, &Dict::empty(), &params)
        };
        assert!(decode(false).is_some());
        assert!(decode(true).is_none());
    }
}
