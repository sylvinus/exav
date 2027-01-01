//! Draws PowerPoint files (PPTX) to PNG pictures.
//!
//! The modules named after `betteroffice` crates are copies of them, written by
//! `scripts/office-import.py` (see exav-render-ooxml's `UPSTREAM.md`). Do not
//! tidy them: keeping them close to upstream is what makes the next version
//! importable.

#![forbid(unsafe_code)]

mod draw;

pub use draw::pptx_slides;
/// A presentation kept open for a viewer.
pub use pptx::view::Document as PptxDocument;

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
            #[allow(clippy::all, dead_code, unused_imports, unused_mut)]
            mod $name;
        )+
    };
}

copied!(pptx, pptx_edit, pptx_parse, pptx_raster, pptx_render);
