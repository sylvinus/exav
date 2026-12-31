// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! TIFF pictures, read by `shim::tiff`, and the limits on pictures.

pub use crate::shim::tiff::{decode_tiff_png, tiff_bounded_pixels, tiff_transcode_cost};

pub const MAX_IMAGE_PIXELS: u64 = 33_554_432;
pub const MAX_IMAGE_BYTES: u64 = 268_435_456;
pub const MAX_TIFF_BYTES: u64 = 32 * 1024 * 1024;
