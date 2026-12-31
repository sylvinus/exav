//! `image` 0.25.9's JPEG decoder (`src/codecs/jpeg/decoder.rs`), over the copy
//! of zune-jpeg in exav-unpack: see `README.md`. Only what decoding uses is
//! kept, the input is borrowed where upstream copies it, and the headers are
//! read once.

use std::time::Instant;

use exav_unpack::jpeg::{ColorSpace, Decoder, Error, Rounding};
use image::error::{
    DecodingError, ImageError, ImageResult, LimitError, LimitErrorKind, UnsupportedError,
    UnsupportedErrorKind,
};
use image::{ColorType, ImageDecoder, ImageFormat, LimitSupport, Limits};

use crate::formats::image::passed;

pub(crate) struct JpegDecoder<'a> {
    inner: Decoder<'a>,
    color_type: ColorType,
    counted: bool,
}

impl<'a> JpegDecoder<'a> {
    /// Gives up at the deadline.
    pub(crate) fn until(mut self, deadline: Option<Instant>) -> Self {
        if deadline.is_some() {
            self.inner.set_stop(move || passed(deadline));
        }
        self
    }

    /// Counts against the memory limit the coefficients a progressive file is
    /// held as, too.
    pub(crate) fn counted(mut self) -> Self {
        self.counted = true;
        self
    }

    pub(crate) fn new(input: &'a [u8], rounding: Rounding) -> ImageResult<JpegDecoder<'a>> {
        let mut inner =
            Decoder::open(input, rounding, usize::MAX, usize::MAX).map_err(from_jpeg)?;
        let (space, color_type) = supported(inner.color_space());
        inner.set_output(space);
        Ok(JpegDecoder {
            inner,
            color_type,
            counted: false,
        })
    }
}

impl ImageDecoder for JpegDecoder<'_> {
    fn dimensions(&self) -> (u32, u32) {
        let (width, height) = self.inner.dimensions();
        (u32::from(width), u32::from(height))
    }

    fn color_type(&self) -> ColorType {
        self.color_type
    }

    fn read_image(mut self, buf: &mut [u8]) -> ImageResult<()> {
        let advertised_len = self.total_bytes();
        let actual_len = buf.len() as u64;

        if actual_len != advertised_len {
            return Err(ImageError::Decoding(DecodingError::new(
                ImageFormat::Jpeg.into(),
                format!(
                    "Length of the decoded data {actual_len} \
                    doesn't match the advertised dimensions of the image \
                    that imply length {advertised_len}"
                ),
            )));
        }

        self.inner.decode_into(buf).map_err(from_jpeg)
    }

    fn set_limits(&mut self, mut limits: Limits) -> ImageResult<()> {
        limits.check_support(&LimitSupport::default())?;
        if self.counted {
            limits.reserve(self.inner.coefficient_bytes())?;
        }
        let (width, height) = self.dimensions();
        limits.check_dimensions(width, height)
    }

    fn read_image_boxed(self: Box<Self>, buf: &mut [u8]) -> ImageResult<()> {
        (*self).read_image(buf)
    }
}

/// What a picture of these components is decoded to, and what `image` calls it.
fn supported(space: ColorSpace) -> (ColorSpace, ColorType) {
    match space {
        ColorSpace::RGBA => (space, ColorType::Rgba8),
        ColorSpace::Luma => (space, ColorType::L8),
        ColorSpace::LumaA => (space, ColorType::La8),
        // The rest is not supported by `image`, and is converted while decoding.
        _ => (ColorSpace::RGB, ColorType::Rgb8),
    }
}

fn from_jpeg(err: Error) -> ImageError {
    match err {
        Error::Unsupported(desc) => {
            ImageError::Unsupported(UnsupportedError::from_format_and_kind(
                ImageFormat::Jpeg.into(),
                UnsupportedErrorKind::GenericFeature(format!("{desc:?}")),
            ))
        }
        Error::LargeDimensions(_) => {
            ImageError::Limits(LimitError::from_kind(LimitErrorKind::DimensionError))
        }
        err => ImageError::Decoding(DecodingError::new(ImageFormat::Jpeg.into(), err)),
    }
}
