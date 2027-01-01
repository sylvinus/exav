//! Draws Word files (DOCX) to PNG pictures.
//!
//! The modules named after `betteroffice` crates are copies of them, written by
//! `scripts/office-import.py` (see exav-render-ooxml's `UPSTREAM.md`). Do not
//! tidy them: keeping them close to upstream is what makes the next version
//! importable.

#![forbid(unsafe_code)]

mod docx_comments;
mod docx_cost;
mod docx_early;
mod docx_places;
mod docx_slices;
#[cfg(test)]
mod docx_sweeps;
mod draw;

/// A document kept open for a viewer.
pub use docx::view::{Cut, Document};
pub use docx_comments::{Comment, Said};
pub use draw::{docx_first_page, docx_pages};

// The limits a caller sets around an entry point, and what was left out.
pub use exav_render_ooxml::device;
pub use exav_render_ooxml::shim::guard;
// The decoder of pictures the copy has none of (TIFF).
pub use exav_render_ooxml::shim::image::{Opener, set_decoder};
pub use exav_render_ooxml::view::{Drawn, Entry, Limits, Link, Needs, Target, TextData};
pub use exav_render_ooxml::{Error, Face, Fallback, bold, set_fallback};

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;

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
