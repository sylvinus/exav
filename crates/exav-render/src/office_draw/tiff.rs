//! The TIFF decoder the format crates are given: it reads what [`decode_any`] does,
//! turned as the file's Orientation tag says.

use std::io::Cursor;

use image::error::{
    DecodingError, ImageFormatHint, LimitError, LimitErrorKind, UnsupportedError,
    UnsupportedErrorKind,
};
use image::{ColorType, ImageDecoder, ImageError, ImageFormat, ImageResult, Limits};

use crate::formats::image::{Error, decode_any};
use crate::image_codecs::tiff::decoder::Decoder;
use crate::image_codecs::tiff::tags::Tag;

struct Tiff<'a> {
    data: &'a [u8],
    width: u32,
    height: u32,
    max_alloc: u64,
}

fn damaged(why: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> ImageError {
    ImageError::Decoding(DecodingError::new(ImageFormat::Tiff.into(), why))
}

pub(super) fn open(data: &[u8], format: ImageFormat) -> ImageResult<Box<dyn ImageDecoder + '_>> {
    if format != ImageFormat::Tiff {
        let hint = ImageFormatHint::Exact(format);
        return Err(ImageError::Unsupported(
            UnsupportedError::from_format_and_kind(
                hint.clone(),
                UnsupportedErrorKind::Format(hint),
            ),
        ));
    }
    let mut decoder = Decoder::new(Cursor::new(data)).map_err(|e| damaged(e.to_string()))?;
    let (width, height) = decoder.dimensions().map_err(|e| damaged(e.to_string()))?;
    let turned = matches!(
        decoder.find_tag_unsigned::<u16>(Tag::Orientation),
        Ok(Some(5..=8))
    );
    let (width, height) = if turned {
        (height, width)
    } else {
        (width, height)
    };
    Ok(Box::new(Tiff {
        data,
        width,
        height,
        max_alloc: crate::formats::DECODE_MAX,
    }))
}

impl ImageDecoder for Tiff<'_> {
    fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    fn color_type(&self) -> ColorType {
        ColorType::Rgba8
    }

    fn set_limits(&mut self, limits: Limits) -> ImageResult<()> {
        limits.check_dimensions(self.width, self.height)?;
        self.max_alloc = limits.max_alloc.unwrap_or(u64::MAX);
        Ok(())
    }

    fn read_image(self, buf: &mut [u8]) -> ImageResult<()> {
        let pixels = decode_any(self.data, self.max_alloc).map_err(|e| match e {
            Error::TooLarge => {
                ImageError::Limits(LimitError::from_kind(LimitErrorKind::InsufficientMemory))
            }
            _ => damaged("the picture does not decode"),
        })?;
        let rgba = pixels.to_rgba8();
        if (pixels.width, pixels.height) != (self.width, self.height) || rgba.len() != buf.len() {
            return Err(damaged("the picture is not of the size it says"));
        }
        buf.copy_from_slice(&rgba);
        Ok(())
    }

    fn read_image_boxed(self: Box<Self>, buf: &mut [u8]) -> ImageResult<()> {
        (*self).read_image(buf)
    }
}
