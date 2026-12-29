//! The images of PDF streams that pdf.js 6 decodes with C and C++ compiled
//! to WebAssembly (OpenJPEG for JPXDecode, PDFium's decoders for
//! JBIG2Decode and CCITTFaxDecode), decoded into the buffers those
//! decoders give pdf.js. @exav/viewer no longer uses them; the TIFF, JBIG2,
//! JPEG 2000 and QR readers of this crate use parts.
//!
//! The layouts were taken from pdf.js's own decoders, run as black boxes.

use std::fmt;

#[cfg(feature = "ccitt")]
mod ccitt;
#[cfg(feature = "jbig2")]
mod jbig2;
#[cfg(feature = "jp2")]
mod jpx;

#[cfg(all(feature = "ccitt", feature = "raster"))]
pub(crate) use ccitt::decode_rows as decode_ccitt_rows;
#[cfg(feature = "ccitt")]
pub use ccitt::{CcittParams, decode_ccitt};
#[cfg(all(feature = "jbig2", feature = "image"))]
pub(crate) use jbig2::region_pixels;
#[cfg(feature = "qr")]
pub(crate) use jbig2::{declared_page_pixels, declared_pixels};
#[cfg(feature = "jbig2")]
pub use jbig2::{decode_jbig2, decode_jbig2_strict};
#[cfg(all(feature = "jp2", feature = "image"))]
pub(crate) use jpx::Subsampled;
#[cfg(feature = "jp2")]
pub use jpx::{JpxImage, JpxParams, decode_jpx};

/// Why a stream has no pixels. The message is what pdf.js reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error(&'static str);

impl Error {
    /// The deadline came while the decoder ran.
    #[allow(dead_code)]
    pub(crate) const OUT_OF_TIME: Error = Error("The image took too long to decode");

    #[allow(dead_code)]
    pub(crate) const fn new(message: &'static str) -> Error {
        Error(message)
    }

    pub fn message(self) -> &'static str {
        self.0
    }

    /// Whether the image needs more memory than the limit it was given.
    #[allow(dead_code)]
    pub(crate) fn is_too_large(self) -> bool {
        self.0 == "Image too large"
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Error {}

/// Rows of `width` bits, each padded to a byte: a 1-bit image as pdf.js
/// reads one.
#[cfg(any(feature = "jbig2", feature = "ccitt"))]
pub(crate) fn row_bytes(width: u32) -> usize {
    width.div_ceil(8) as usize
}
