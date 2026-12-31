//! The image decoders and the readers that more than one part of exav-render
//! uses.

#[cfg(feature = "image")]
pub mod image;
// The lossless JPEG of camera sensor data, which DICOM pictures use too.
#[cfg(feature = "_ljpeg")]
#[path = "image/raw/ljpeg.rs"]
pub mod ljpeg;
// glTF's JSON reader, which the index of a font directory is read with too.
#[cfg(feature = "_json")]
pub mod json;
#[cfg(any(feature = "_json", feature = "_json-string"))]
pub mod json_lex;
#[cfg(feature = "_json-string")]
pub mod json_string;
#[cfg(feature = "_pixels")]
pub mod pixels;
#[cfg(feature = "_xmlenc")]
pub mod xmlenc;

/// The budget, in bytes, of a caller that has no setting of its own: the
/// `image` crate's default, which ClamAV decodes with. A decode is bounded by
/// the budget its caller gives (the scanner's `--max-object-bytes`), not by
/// this. It also bounds the pixels a JBIG2 region may declare, which costs
/// time whatever the memory.
pub const DECODE_MAX: u64 = 512 * 1024 * 1024;
