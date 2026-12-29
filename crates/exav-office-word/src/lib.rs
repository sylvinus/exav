//! Draws Word files (DOCX) to PNG pictures. Used through `exav-office`.
//!
//! The modules named after `betteroffice` crates are copies of them, written by
//! `scripts/office-import.py` (see exav-office's `UPSTREAM.md`).

#![forbid(unsafe_code)]

mod docx_early;
mod docx_places;
#[cfg(test)]
mod docx_sweeps;
mod draw;

pub use draw::{docx_first_page, docx_pages};

/// Declares the copied modules, which are kept as upstream writes them.
macro_rules! copied {
    ($($name:ident),+ $(,)?) => {
        $(
            #[rustfmt::skip]
            #[allow(clippy::all, dead_code, unused_imports, unused_mut, unreachable_patterns)]
            mod $name;
        )+
    };
}

copied!(docx, docx_edit, docx_layout, docx_parse, docx_raster);

/// A document kept open for a viewer.
pub mod docx_view {
    pub use crate::docx::view::{Cut, Document};
}
