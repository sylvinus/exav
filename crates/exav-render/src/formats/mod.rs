//! One module per family of formats.

#[cfg(any(feature = "ifc", feature = "step"))]
pub(crate) mod brep;
#[cfg(feature = "dwg")]
pub mod cad;
/// DICOM files: elements, frames and the encapsulated document.
#[cfg(feature = "dicom")]
pub mod dicom;
#[cfg(feature = "dwg")]
pub mod dwg;
#[cfg(feature = "gltf")]
pub mod gltf;
#[cfg(feature = "ifc")]
pub mod ifc;
#[cfg(feature = "image")]
pub mod image;
/// Electronic invoices (UBL, CII, ZUGFeRD 1.0, FatturaPA) as the data of a page.
#[cfg(feature = "invoice")]
pub mod invoice;
// The lossless JPEG of camera sensor data, which DICOM pictures use too.
#[cfg(any(feature = "raw", feature = "dicom"))]
#[path = "image/raw/ljpeg.rs"]
pub(crate) mod ljpeg;
// glTF's JSON reader, which the index of a font directory is read with too.
#[cfg(any(feature = "gltf", feature = "pdf"))]
#[cfg_attr(not(feature = "gltf"), allow(dead_code))]
#[path = "gltf/json.rs"]
pub(crate) mod json;
#[cfg(any(feature = "gltf", feature = "pdf", feature = "text-view"))]
mod json_lex;
#[cfg(feature = "markdown")]
pub mod markdown;
#[cfg(any(
    feature = "ifc",
    feature = "step",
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
/// The reader of ISO 10303-21 files, which IFC and STEP models are written as.
#[cfg(any(feature = "ifc", feature = "step"))]
pub mod part21;
// The QR search of a PDF's drawn pages uses the recorder of this module.
#[cfg(any(feature = "pdf", all(feature = "qr", feature = "text-pdf")))]
pub mod pdf;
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
#[cfg(any(
    feature = "obj",
    feature = "ply",
    feature = "gltf",
    feature = "threemf"
))]
mod soup;
#[cfg(feature = "step")]
pub mod step;
#[cfg(feature = "stl")]
pub mod stl;
#[cfg(feature = "text")]
pub mod text;
#[cfg(feature = "text-view")]
pub mod text_view;
#[cfg(feature = "threemf")]
pub mod threemf;
#[cfg(any(
    feature = "office-sheets",
    feature = "office-slides",
    feature = "invoice"
))]
pub(crate) mod xmlenc;

/// The budget, in bytes, of a caller that has no setting of its own: the
/// `image` crate's default, which ClamAV decodes with. A decode is bounded by
/// the budget its caller gives (the scanner's `--max-object-bytes`), not by
/// this. It also bounds the pixels a JBIG2 region may declare, which costs
/// time whatever the memory.
pub const DECODE_MAX: u64 = 512 * 1024 * 1024;
