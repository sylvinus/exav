//! ZIP packages (ODP, Keynote), and the pictures in them.

pub use crate::formats::office::common::package::{Source, Zip};

/// Text in Windows 1252.
pub fn latin1(b: &[u8]) -> String {
    crate::formats::office::common::codepage::decode(b, 1252)
}

/// A picture's format, by its first bytes.
pub use crate::formats::office::common::image::ext as image_ext;
