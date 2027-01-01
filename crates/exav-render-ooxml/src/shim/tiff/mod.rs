//! `ooxml_drawingml::media`'s three TIFF functions, over the decoder handed to
//! [`crate::shim::image::set_decoder`] in place of the `tiff` crate. Without one
//! a TIFF is not drawn.

#![allow(dead_code)]

use std::io::Cursor;

use crate::ooxml_drawingml::media::{MAX_IMAGE_BYTES, MAX_IMAGE_PIXELS};
use crate::shim::image::{
    DynamicImage, ImageDecoder, ImageFormat, ImageResult, Limits, open_decoder,
};

/// What a PNG encode and its decode hold per pixel, as upstream counts it.
const PNG_ROUND_TRIP_BYTES_PER_PIXEL: u64 = 16;

/// The header of a TIFF within upstream's picture bounds.
fn header(data: &[u8]) -> ImageResult<(Box<dyn ImageDecoder + '_>, u64)> {
    let mut limits = Limits::default();
    limits.max_alloc = Some(MAX_IMAGE_BYTES);
    let decoder = open_decoder(data, Some(ImageFormat::Tiff), limits)?;
    let (width, height) = decoder.dimensions();
    Ok((decoder, u64::from(width) * u64::from(height)))
}

pub fn tiff_bounded_pixels(data: &[u8]) -> Option<u64> {
    Some(header(data).ok()?.1)
}

/// The pixels and the most bytes [`decode_tiff_png`] and a decode of its PNG
/// hold.
pub fn tiff_transcode_cost(data: &[u8]) -> Option<(u64, u64)> {
    let (decoder, pixels) = header(data).ok()?;
    let bytes = decoder
        .total_bytes()
        .saturating_mul(2)
        .saturating_add(pixels.saturating_mul(PNG_ROUND_TRIP_BYTES_PER_PIXEL));
    Some((pixels, bytes))
}

pub fn decode_tiff_png(data: &[u8]) -> Result<Vec<u8>, String> {
    let error = |e: ::image::ImageError| e.to_string();
    let (mut decoder, pixels) = header(data).map_err(error)?;
    if pixels == 0 || pixels > MAX_IMAGE_PIXELS || decoder.total_bytes() > MAX_IMAGE_BYTES {
        return Err("TIFF image exceeds the decode budget".to_owned());
    }
    let orientation = decoder.orientation().map_err(error)?;
    let mut image = DynamicImage::from_decoder(decoder).map_err(error)?;
    image.apply_orientation(orientation);
    let mut png = Cursor::new(Vec::new());
    DynamicImage::ImageRgba8(image.into_rgba8())
        .write_to(&mut png, ImageFormat::Png)
        .map_err(error)?;
    Ok(png.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shim::image::{Rgba, RgbaImage, set_decoder};

    /// Stands for a TIFF reader: the bytes after the magic are a PNG.
    fn png_after_magic<'a>(
        data: &'a [u8],
        _: ImageFormat,
    ) -> ImageResult<Box<dyn ImageDecoder + 'a>> {
        Ok(Box::new(::image::codecs::png::PngDecoder::new(
            Cursor::new(&data[4..]),
        )?))
    }

    #[test]
    fn a_tiff_becomes_a_png() {
        let mut tiff = Cursor::new(b"II*\0".to_vec());
        tiff.set_position(4);
        let mut png = Cursor::new(Vec::new());
        RgbaImage::from_pixel(3, 2, Rgba([1, 2, 3, 255]))
            .write_to(&mut png, ImageFormat::Png)
            .unwrap();
        let mut data = b"II*\0".to_vec();
        data.extend(png.into_inner());

        set_decoder(png_after_magic);
        assert_eq!(tiff_bounded_pixels(&data), Some(6));
        assert_eq!(tiff_transcode_cost(&data), Some((6, 24 * 2 + 6 * 16)));
        let out = decode_tiff_png(&data).unwrap();
        let back = ::image::load_from_memory_with_format(&out, ImageFormat::Png).unwrap();
        assert_eq!(back.into_rgba8().into_raw(), [1, 2, 3, 255].repeat(6));
        assert!(decode_tiff_png(b"II*\0not a picture").is_err());
    }
}
