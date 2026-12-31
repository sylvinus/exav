//! Memory-safe decoders that turn a file into something to draw.
//!
//! - [`image`]: raster images into pixels, with the decoders ClamAV 1.5.4
//!   links, so that `exav-imagehash` hashes the pixels `sigtool --fuzzy-img`
//!   does. Feature `image` (default).
//!   JPEG 2000 and JBIG2 files too, with features `jp2` and `jbig2` (default),
//!   which libclamav does not decode.
//! - [`dwg`]: DWG and DXF drawings into GPU-ready buffers, from the drawing
//!   model. Feature `dwg`.
//! - [`cad`]: DXF drawings into a drawing model, read from the pairs
//!   `exav_unpack::dxf` gives, and DWG (R13 to 2018) from the
//!   objects `exav_unpack::dwg` reads. Feature `dwg`.
//! - [`ifc`], [`step`], [`stl`], [`obj`], [`ply`], [`gltf`] and [`threemf`]:
//!   IFC models (IFC2X3, IFC4, IFC4X3), STEP parts and assemblies (AP203,
//!   AP214, AP242), STL, Wavefront OBJ, Stanford PLY, glTF 2.0 (GLB too) and
//!   3MF meshes into the triangle batches of a [`mesh::Scene`]. Features
//!   `ifc`, `step`, `stl`, `obj`, `ply`, `gltf`, `threemf`.
//! - [`markdown`]: Markdown into a tree of blocks and inlines, as data. Raw
//!   HTML is text, links are limited to http, https and mailto. Feature
//!   `markdown`.
//! - [`sheets`], [`slides`] and [`docs`]: spreadsheets (Excel 2 to 2003,
//!   ODS, FODS, Numbers, XML Spreadsheet 2003, HTML tables, SYLK) to XLSX,
//!   presentations (PowerPoint 95 to 2003, ODP, FODP, Keynote) to PPTX, and
//!   text documents (Word 6 to 2003, ODT, FODT, RTF, Word 2003 XML, Pages) to
//!   DOCX, for an Open XML renderer to draw. Features `office-sheets`,
//!   `office-slides`, `office-docs` (`office` for all three). Feature
//!   `office-csv` adds CSV and TSV to XLSX in `sheets`, alone with the XLSX
//!   writer and none of the readers.
//! - [`text`]: the text a reader sees in a document, for a scanner or a
//!   search: Markdown, HTML, Office and OpenDocument XML parts, PDF, and
//!   AutoCAD drawings. Feature `text`.
//! - [`text_view`]: JSON and XML indented and a diff's lines marked, as
//!   lines of coloured pieces for a page. Feature `text-view`.
//! - [`invoice`]: an electronic invoice (UBL, CII, ZUGFeRD 1.0, FatturaPA) as
//!   the data of a page, every value as the file writes it. Feature `invoice`.
//! - [`dicom`]: a DICOM file's elements, frames and window, and its
//!   encapsulated document. Not for diagnosis. Feature `dicom`.
//! - [`qr`]: the payloads of the QR codes in an image. Feature `qr`.
//! - [`pdf`] and [`draw`]: a PDF's pages as scenes, and a scene as pixels.
//!   Features `pdf` and `draw`.
//! - [`pdf_model`]: a PDF's annotations, outline, form, layers and attached
//!   files, as data. Features `pdf` and `text-pdf`.
//! - [`thumbnail`]: a small PNG of a picture, a PDF's first page or a DWG or
//!   DXF drawing. Feature `thumbnail`; its module `fonts` holds the built-in
//!   fonts of feature `builtin-fonts`.
//!
//! Every decoder is safe Rust: this crate is `forbid(unsafe_code)`, so are
//! exav-unpack's DXF and DWG readers and the hayro decoders, and
//! the dependencies that carry SIMD `unsafe` (zune-jpeg, hayro's
//! fearless_simd) are built without it.

#![forbid(unsafe_code)]

pub mod formats;

/// What works out the pages of a PDF: fonts, character maps and interpreter,
/// over exav-unpack's parser. Not a stable interface.
#[cfg(feature = "_pdf")]
#[doc(hidden)]
pub use exav_render_pdf::hayro;
#[cfg(feature = "_pdf")]
#[doc(inline)]
pub use exav_render_pdf::pdf_model;

#[cfg(feature = "cli")]
#[doc(hidden)]
pub mod view;

#[cfg(feature = "draw")]
#[doc(inline)]
pub use exav_render_shared::draw;
#[cfg(any(feature = "thumbnail", feature = "_office-draw"))]
pub mod fonts;
#[cfg(feature = "_office-draw")]
pub mod office_draw;
#[cfg(feature = "thumbnail")]
pub mod thumbnail;
#[cfg(feature = "pdf")]
pub use formats::pdf;

#[cfg(feature = "dwg")]
pub use formats::cad;
#[cfg(feature = "dicom")]
pub use formats::dicom;
#[cfg(feature = "dwg")]
pub use formats::dwg;
#[cfg(feature = "gltf")]
pub use formats::gltf;
#[cfg(feature = "ifc")]
pub use formats::ifc;
#[cfg(feature = "image")]
pub use formats::image;
#[cfg(feature = "invoice")]
pub use formats::invoice;
#[cfg(feature = "markdown")]
pub use formats::markdown;
#[cfg(any(
    feature = "ifc",
    feature = "step",
    feature = "stl",
    feature = "obj",
    feature = "ply",
    feature = "gltf",
    feature = "threemf"
))]
pub use formats::mesh;
#[cfg(feature = "obj")]
pub use formats::obj;
#[cfg(feature = "office-docs")]
pub use formats::office::docs;
#[cfg(any(feature = "office-sheets", feature = "office-csv"))]
pub use formats::office::sheets;
#[cfg(feature = "office-slides")]
pub use formats::office::slides;
#[cfg(feature = "ply")]
pub use formats::ply;
#[cfg(feature = "qr")]
pub use formats::qr;
#[cfg(feature = "step")]
pub use formats::step;
#[cfg(feature = "stl")]
pub use formats::stl;
#[cfg(feature = "text")]
pub use formats::text;
#[cfg(feature = "text-view")]
pub use formats::text_view;
#[cfg(feature = "threemf")]
pub use formats::threemf;

#[cfg(feature = "_office-draw")]
use exav_render_shared::image_codecs;
