//! One module per family of formats.

#[cfg(feature = "dwg")]
pub mod cad;
#[cfg(feature = "dwg")]
pub mod dwg;
#[cfg(feature = "gltf")]
pub mod gltf;
#[cfg(feature = "ifc")]
pub mod ifc;
#[cfg(feature = "image")]
pub mod image;
#[cfg(feature = "jp2")]
mod jp2_tiles;
#[cfg(feature = "markdown")]
pub mod markdown;
#[cfg(any(
    feature = "ifc",
    feature = "stl",
    feature = "obj",
    feature = "ply",
    feature = "gltf",
    feature = "threemf"
))]
pub mod mesh;
#[cfg(feature = "obj")]
pub mod obj;
#[cfg(feature = "_office")]
pub mod office;
#[cfg(any(feature = "jp2", feature = "jbig2", feature = "ccitt"))]
pub mod pdf_image;
#[cfg(any(
    feature = "gltf",
    feature = "obj",
    feature = "threemf",
    feature = "_office"
))]
pub(crate) mod pixels;
#[cfg(feature = "ply")]
pub mod ply;
#[cfg(feature = "qr")]
pub mod qr;
#[cfg(all(feature = "qr", feature = "text-pdf"))]
pub mod scene;
#[cfg(any(
    feature = "obj",
    feature = "ply",
    feature = "gltf",
    feature = "threemf"
))]
mod soup;
#[cfg(feature = "stl")]
pub mod stl;
#[cfg(feature = "text")]
pub mod text;
#[cfg(feature = "text-view")]
pub mod text_view;
#[cfg(feature = "threemf")]
pub mod threemf;

/// The budget, in bytes, of a caller that has no setting of its own: the
/// `image` crate's default, which ClamAV decodes with. A decode is bounded by
/// the budget its caller gives (the scanner's `--max-object-bytes`), not by
/// this. It also bounds the pixels a JBIG2 region may declare, which costs
/// time whatever the memory.
pub const DECODE_MAX: u64 = 512 * 1024 * 1024;
