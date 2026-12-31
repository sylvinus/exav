//! The one way to the JPEG decoder (`zune_jpeg/`): a PDF's `DCTDecode` streams
//! here, and in exav-render the pictures it shows or hashes and DICOM frames.
//! Not generic, so that the decoder is compiled once, in this crate.

pub use zune_core::colorspace::ColorSpace;
use zune_core::{bytestream::ZCursor, options::DecoderOptions};

use crate::zune_jpeg::JpegDecoder;
pub use crate::zune_jpeg::errors::DecodeErrors as Error;
pub use crate::zune_jpeg::{JpegScale as Scale, Rounding};

/// A JPEG whose headers are read. Damaged data is decoded as far as it goes.
pub struct Decoder<'a> {
    inner: JpegDecoder<ZCursor<&'a [u8]>>,
    options: DecoderOptions,
}

impl<'a> Decoder<'a> {
    /// Reads the headers of `data`, up to the first scan. A picture larger than
    /// `max_width` by `max_height` is refused.
    pub fn open(
        data: &'a [u8],
        rounding: Rounding,
        max_width: usize,
        max_height: usize,
    ) -> Result<Self, Error> {
        let options = DecoderOptions::default()
            .set_strict_mode(false)
            .set_max_width(max_width)
            .set_max_height(max_height);
        let mut inner = JpegDecoder::new_with_options(ZCursor::new(data), options);
        inner.set_rounding(rounding);
        inner.decode_headers()?;
        Ok(Decoder { inner, options })
    }

    /// The width and height of the picture, before any reduction.
    pub fn dimensions(&self) -> (u16, u16) {
        self.inner
            .info()
            .map_or((0, 0), |info| (info.width, info.height))
    }

    /// Whether decoding holds the coefficients of the whole picture, as for a
    /// progressive file or one with a scan for each component. If not, it goes
    /// one row of blocks at a time.
    pub fn buffers_whole(&self) -> bool {
        self.inner.buffers_all_coefficients().unwrap_or(true)
    }

    /// What decoding holds beside the pixels for the coefficients of the whole
    /// picture; 0 unless [`Decoder::buffers_whole`].
    pub fn coefficient_bytes(&self) -> u64 {
        self.inner.coefficient_bytes().unwrap_or(0)
    }

    /// Asked now and then while decoding, which is given up with
    /// [`Error::Cancelled`] once it says yes: the size of the picture does not
    /// bound the time a progressive file takes.
    pub fn set_stop(&mut self, stop: impl Fn() -> bool + Send + Sync + 'static) {
        self.inner.set_cancel(stop);
    }

    /// The number of components in the file.
    pub fn components(&self) -> u8 {
        self.inner.info().map_or(0, |info| info.components)
    }

    /// What the components are, by the file's markers.
    pub fn color_space(&self) -> ColorSpace {
        self.inner.input_colorspace().unwrap_or(ColorSpace::Unknown)
    }

    /// What [`Decoder::decode`] gives; RGB unless set.
    pub fn set_output(&mut self, space: ColorSpace) {
        self.options = self.options.jpeg_set_out_colorspace(space);
        self.inner.set_options(self.options);
    }

    /// Decodes at a fraction of the size, each side rounded up.
    pub fn set_scale(&mut self, scale: Option<Scale>) {
        self.options = self.options.jpeg_set_scale(scale);
        self.inner.set_options(self.options);
    }

    /// The pixels, row by row, without padding.
    pub fn decode(&mut self) -> Result<Vec<u8>, Error> {
        self.inner.decode()
    }

    /// [`Decoder::decode`] into a buffer of that size.
    pub fn decode_into(&mut self, out: &mut [u8]) -> Result<(), Error> {
        self.inner.decode_into(out)
    }
}
