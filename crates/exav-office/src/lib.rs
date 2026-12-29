//! Draws Word, Excel and PowerPoint files (OOXML) to PNG pictures.
//!
//! The modules named after `betteroffice` crates are copies of them, written by
//! `scripts/office-import.py` (see `UPSTREAM.md`). Do not tidy them: keeping
//! them close to upstream is what makes the next version importable.

#![forbid(unsafe_code)]

#[cfg(any(feature = "pptx", feature = "xlsx"))]
mod draw;

#[cfg(feature = "pptx")]
pub use draw::pptx_slides;
#[cfg(feature = "xlsx")]
pub use draw::xlsx_sheets;
// The limits a caller sets around an entry point, and what was left out.
pub use exav_office_base::device;
pub use exav_office_base::shim::guard;
// The decoder of pictures the copy has none of (TIFF).
pub use exav_office_base::shim::image::{Opener, set_decoder};
pub use exav_office_base::view::{Drawn, Entry, Limits, Link, Needs, Target, TextData};
pub use exav_office_base::{Error, Face, Fallback, bold, set_fallback};
/// Word documents, kept open.
#[cfg(feature = "docx")]
pub use exav_office_word::docx_view as docx;
#[cfg(feature = "docx")]
pub use exav_office_word::{docx_first_page, docx_pages};
#[cfg(feature = "pptx")]
pub use pptx::view::Document as PptxDocument;
#[cfg(feature = "xlsx")]
pub use xlsx::view::{Comment, Found, Sheet, SheetLink, Workbook as XlsxWorkbook};

/// Declares the copied modules of one format, which are kept as upstream writes
/// them.
macro_rules! copied {
    ($feature:literal: $($name:ident),+ $(,)?) => {
        $(
            #[cfg(feature = $feature)]
            #[rustfmt::skip]
            #[allow(clippy::all, dead_code, unused_imports, unused_mut)]
            mod $name;
        )+
    };
}

copied!("pptx": pptx, pptx_edit, pptx_parse, pptx_raster, pptx_render);
copied!("xlsx": xlsx, xlsx_calc, xlsx_model, xlsx_ops, xlsx_parse, xlsx_raster, xlsx_render);
