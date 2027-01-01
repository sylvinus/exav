//! One module per family of formats. Those of the image decoders, of PDF and of
//! CAD drawings and models are crates of their own, re-exported here.

/// DICOM files: elements, frames and the encapsulated document.
#[cfg(feature = "dicom")]
pub mod dicom;
#[cfg(any(feature = "thumbnail", feature = "qr"))]
#[doc(hidden)]
pub mod drawable;
/// Electronic invoices (UBL, CII, ZUGFeRD 1.0, FatturaPA) as the data of a page.
#[cfg(feature = "invoice")]
pub mod invoice;
#[cfg(feature = "markdown")]
pub mod markdown;
#[cfg(feature = "_office")]
pub mod office;
#[cfg(feature = "qr")]
pub mod qr;
#[cfg(feature = "text")]
pub mod text;
#[cfg(feature = "text-view")]
pub mod text_view;

pub use exav_render_shared::formats::DECODE_MAX;
#[cfg(feature = "image")]
#[doc(inline)]
pub use exav_render_shared::formats::image;
#[cfg(feature = "cli")]
pub(crate) use exav_render_shared::formats::json;
#[cfg(feature = "dicom")]
pub(crate) use exav_render_shared::formats::ljpeg;
#[cfg(feature = "_office")]
pub(crate) use exav_render_shared::formats::pixels;
#[cfg(any(
    feature = "office-sheets",
    feature = "office-slides",
    feature = "invoice"
))]
pub(crate) use exav_render_shared::formats::xmlenc;
#[cfg(feature = "text-view")]
pub(crate) use exav_render_shared::formats::{json_lex, json_string};

// The QR search of a PDF's drawn pages uses the recorder of this module.
#[cfg(any(feature = "pdf", all(feature = "qr", feature = "text-pdf")))]
#[doc(inline)]
pub use exav_render_pdf::formats::pdf;

#[cfg(feature = "gltf")]
#[doc(inline)]
pub use exav_render_cad::formats::gltf;
#[cfg(feature = "ifc")]
#[doc(inline)]
pub use exav_render_cad::formats::ifc;
#[cfg(any(
    feature = "ifc",
    feature = "step",
    feature = "stl",
    feature = "obj",
    feature = "ply",
    feature = "gltf",
    feature = "threemf"
))]
#[doc(inline)]
pub use exav_render_cad::formats::mesh;
#[cfg(feature = "obj")]
#[doc(inline)]
pub use exav_render_cad::formats::obj;
#[cfg(any(feature = "ifc", feature = "step"))]
#[doc(inline)]
pub use exav_render_cad::formats::part21;
#[cfg(feature = "ply")]
#[doc(inline)]
pub use exav_render_cad::formats::ply;
#[cfg(feature = "step")]
#[doc(inline)]
pub use exav_render_cad::formats::step;
#[cfg(feature = "stl")]
#[doc(inline)]
pub use exav_render_cad::formats::stl;
#[cfg(feature = "threemf")]
#[doc(inline)]
pub use exav_render_cad::formats::threemf;
#[cfg(feature = "dwg")]
#[doc(inline)]
pub use exav_render_cad::formats::{cad, dwg};
