//! The `image` crate, with its two ways into a decoder replaced: [`ImageReader`]
//! and [`codecs::jpeg::JpegDecoder`].
//!
//! PNG, GIF, BMP and WebP are `image`'s own decoders, JPEG is exav-unpack's.
//! The others (TIFF) are read by exav-render, which this crate cannot depend
//! on: it hands its decoder over with [`set_decoder`]. Without one such a
//! picture is unsupported.

#![allow(dead_code, unused_imports)]

use std::io::Cursor;
use std::sync::OnceLock;

use ::image::error::{ImageFormatHint, UnsupportedError, UnsupportedErrorKind};
pub use ::image::*;

/// Opens a picture of a format this crate has no decoder for. The decoder is
/// expected to honour the limits set on it.
pub type Opener = for<'a> fn(&'a [u8], ImageFormat) -> ImageResult<Box<dyn ImageDecoder + 'a>>;

static OPENER: OnceLock<Opener> = OnceLock::new();

/// The first decoder handed over stays.
pub fn set_decoder(opener: Opener) {
    let _ = OPENER.set(opener);
}

fn unsupported(format: Option<ImageFormat>) -> ImageError {
    let hint = format.map_or(ImageFormatHint::Unknown, ImageFormatHint::Exact);
    ImageError::Unsupported(UnsupportedError::from_format_and_kind(
        hint.clone(),
        UnsupportedErrorKind::Format(hint),
    ))
}

/// A decoder of `data`, which is of `format`, under `limits`.
pub(crate) fn open_decoder<'a>(
    data: &'a [u8],
    format: Option<ImageFormat>,
    limits: Limits,
) -> ImageResult<Box<dyn ImageDecoder + 'a>> {
    let mut decoder: Box<dyn ImageDecoder + 'a> = match format {
        Some(
            own @ (ImageFormat::Png | ImageFormat::Gif | ImageFormat::Bmp | ImageFormat::WebP),
        ) => {
            let mut reader = ::image::ImageReader::with_format(Cursor::new(data), own);
            reader.limits(limits);
            return Ok(Box::new(reader.into_decoder()?));
        }
        Some(ImageFormat::Jpeg) => Box::new(codecs::jpeg::JpegDecoder::new(Cursor::new(data))?),
        Some(other) => match OPENER.get() {
            Some(opener) => opener(data, other)?,
            None => return Err(unsupported(format)),
        },
        None => return Err(unsupported(None)),
    };
    decoder.set_limits(limits)?;
    Ok(decoder)
}

/// `image::ImageReader` over bytes in memory.
pub struct ImageReader<'a> {
    data: &'a [u8],
    format: Option<ImageFormat>,
    limits: Limits,
}

impl<'a> ImageReader<'a> {
    pub fn new(data: Cursor<&'a [u8]>) -> Self {
        Self {
            data: data.into_inner(),
            format: None,
            limits: Limits::default(),
        }
    }

    pub fn with_guessed_format(mut self) -> std::io::Result<Self> {
        self.format = ::image::guess_format(self.data).ok().or(self.format);
        Ok(self)
    }

    pub fn format(&self) -> Option<ImageFormat> {
        self.format
    }

    pub fn limits(&mut self, limits: Limits) {
        self.limits = limits;
    }

    pub fn into_decoder(self) -> ImageResult<Box<dyn ImageDecoder + 'a>> {
        open_decoder(self.data, self.format, self.limits)
    }

    pub fn into_dimensions(self) -> ImageResult<(u32, u32)> {
        Ok(self.into_decoder()?.dimensions())
    }
}

pub mod codecs {
    pub use ::image::codecs::*;

    pub mod jpeg {
        use std::io::Cursor;

        use ::image::error::{DecodingError, LimitError, LimitErrorKind};
        use ::image::{
            ColorType, ImageDecoder, ImageError, ImageFormat, ImageResult, LimitSupport, Limits,
        };
        use exav_unpack::JpegSegments;
        use exav_unpack::jpeg::{ColorSpace, Decoder, Error, Rounding};

        /// `image`'s JPEG decoder, over exav-unpack's.
        pub struct JpegDecoder<'a> {
            data: &'a [u8],
            inner: Decoder<'a>,
            color: ColorType,
        }

        impl<'a> JpegDecoder<'a> {
            pub fn new(data: Cursor<&'a [u8]>) -> ImageResult<Self> {
                let data = data.into_inner();
                let mut inner = Decoder::open(data, Rounding::Libjpeg, usize::MAX, usize::MAX)
                    .map_err(error)?;
                let (space, color) = match inner.color_space() {
                    ColorSpace::Luma => (ColorSpace::Luma, ColorType::L8),
                    _ => (ColorSpace::RGB, ColorType::Rgb8),
                };
                inner.set_output(space);
                Ok(Self { data, inner, color })
            }
        }

        impl ImageDecoder for JpegDecoder<'_> {
            fn dimensions(&self) -> (u32, u32) {
                let (width, height) = self.inner.dimensions();
                (width.into(), height.into())
            }

            fn color_type(&self) -> ColorType {
                self.color
            }

            /// A file decoded from its whole set of coefficients (progressive,
            /// or a scan for each component) holds two bytes for each sample
            /// beside the pixels, which `max_alloc` then has to cover.
            fn set_limits(&mut self, limits: Limits) -> ImageResult<()> {
                limits.check_support(&LimitSupport::default())?;
                let (width, height) = self.dimensions();
                limits.check_dimensions(width, height)?;
                let held =
                    u64::from(width) * u64::from(height) * u64::from(self.inner.components()) * 2;
                let needed = held.saturating_add(self.total_bytes());
                if self.inner.buffers_whole() && limits.max_alloc.is_some_and(|max| needed > max) {
                    return Err(ImageError::Limits(LimitError::from_kind(
                        LimitErrorKind::InsufficientMemory,
                    )));
                }
                Ok(())
            }

            fn exif_metadata(&mut self) -> ImageResult<Option<Vec<u8>>> {
                Ok(JpegSegments::new(&self.data, 2)
                    .filter(|segment| segment.marker == 0xE1)
                    .find_map(|segment| {
                        let body = self.data.get(segment.body..segment.end())?;
                        Some(body.strip_prefix(b"Exif\0\0")?.to_vec())
                    }))
            }

            fn read_image(mut self, buf: &mut [u8]) -> ImageResult<()> {
                if buf.len() as u64 != self.total_bytes() {
                    return Err(ImageError::Limits(LimitError::from_kind(
                        LimitErrorKind::DimensionError,
                    )));
                }
                self.inner.decode_into(buf).map_err(error)
            }

            fn read_image_boxed(self: Box<Self>, buf: &mut [u8]) -> ImageResult<()> {
                (*self).read_image(buf)
            }
        }

        fn error(e: Error) -> ImageError {
            ImageError::Decoding(DecodingError::new(ImageFormat::Jpeg.into(), e))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn picture(format: ImageFormat) -> Vec<u8> {
        let image = RgbImage::from_pixel(8, 4, Rgb([200, 30, 30]));
        let mut out = Cursor::new(Vec::new());
        image.write_to(&mut out, format).unwrap();
        out.into_inner()
    }

    fn decoder(data: &[u8]) -> ImageResult<Box<dyn ImageDecoder + '_>> {
        ImageReader::new(Cursor::new(data))
            .with_guessed_format()
            .unwrap()
            .into_decoder()
    }

    #[test]
    fn png_bmp_and_jpeg_are_decoded() {
        for format in [ImageFormat::Png, ImageFormat::Bmp, ImageFormat::Jpeg] {
            let data = picture(format);
            let image = DynamicImage::from_decoder(decoder(&data).unwrap()).unwrap();
            let rgba = image.into_rgba8();
            assert_eq!(rgba.dimensions(), (8, 4), "{format:?}");
            let [r, g, b, a] = rgba.get_pixel(3, 2).0;
            assert!(r.abs_diff(200) < 4 && g.abs_diff(30) < 4 && b.abs_diff(30) < 4 && a == 255);
        }
    }

    #[test]
    fn a_jpeg_gives_its_exif_orientation() {
        let jpeg = picture(ImageFormat::Jpeg);
        // APP1: a little-endian TIFF with the orientation tag, 6.
        let mut data = jpeg[..2].to_vec();
        data.extend([0xFF, 0xE1, 0, 34]);
        data.extend(b"Exif\0\0II*\0\x08\0\0\0\x01\0");
        data.extend([0x12, 1, 3, 0, 1, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0]);
        data.extend(&jpeg[2..]);
        let mut header = codecs::jpeg::JpegDecoder::new(Cursor::new(&data[..])).unwrap();
        assert_eq!(
            header.orientation().unwrap(),
            metadata::Orientation::Rotate90
        );
    }

    #[test]
    fn a_picture_past_the_limits_is_refused() {
        for format in [ImageFormat::Png, ImageFormat::Jpeg] {
            let data = picture(format);
            let mut reader = ImageReader::new(Cursor::new(&data[..]))
                .with_guessed_format()
                .unwrap();
            let mut limits = Limits::default();
            limits.max_image_width = Some(7);
            reader.limits(limits);
            assert!(matches!(reader.into_decoder(), Err(ImageError::Limits(_))));
        }
    }

    /// An 8x8 grey progressive file needs 128 bytes of coefficients and 64 of
    /// pixels.
    #[test]
    fn the_coefficients_of_a_progressive_jpeg_count() {
        // SOI, a quantisation table of ones, SOF2, a DC table with one code, one
        // scan of the DC coefficient, EOI.
        let mut data = vec![0xFF, 0xD8, 0xFF, 0xDB, 0, 67, 0];
        data.extend([1; 64]);
        data.extend([0xFF, 0xC2, 0, 11, 8, 0, 8, 0, 8, 1, 1, 0x11, 0]);
        data.extend([0xFF, 0xC4, 0, 20, 0, 1]);
        data.extend([0; 16]);
        data.extend([0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 0, 0, 0x7F, 0xFF, 0xD9]);
        for (max_alloc, fits) in [(192, true), (191, false)] {
            let mut decoder = codecs::jpeg::JpegDecoder::new(Cursor::new(&data[..])).unwrap();
            let mut limits = Limits::default();
            limits.max_alloc = Some(max_alloc);
            assert_eq!(decoder.set_limits(limits).is_ok(), fits, "{max_alloc}");
        }
    }

    /// The decoder handed over stays for the process: `shim::tiff`'s test hands
    /// over the same one.
    #[test]
    fn another_format_goes_to_the_decoder_handed_over() {
        fn open<'a>(data: &'a [u8], _: ImageFormat) -> ImageResult<Box<dyn ImageDecoder + 'a>> {
            // Stands for a TIFF reader: the bytes after the magic are a PNG.
            Ok(Box::new(::image::codecs::png::PngDecoder::new(
                Cursor::new(&data[4..]),
            )?))
        }
        let mut tiff = b"II*\0".to_vec();
        tiff.extend(picture(ImageFormat::Png));
        set_decoder(open);
        assert_eq!(decoder(&tiff).unwrap().dimensions(), (8, 4));
    }
}
