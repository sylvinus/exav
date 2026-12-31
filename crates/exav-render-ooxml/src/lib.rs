//! What `exav-render-docx`, `-xlsx` and `-pptx` share.
//!
//! The modules named after `betteroffice` crates are copies of them, written by
//! `scripts/office-import.py` (see `UPSTREAM.md`). Do not tidy them: keeping
//! them close to upstream is what makes the next version importable.

#![forbid(unsafe_code)]

mod bold;
pub mod device;
mod draw;
pub mod fallback;
pub mod shim;
pub mod view;

pub use bold::bold;
#[doc(hidden)]
pub use draw::pictures;
pub use draw::{Error, Face, drawing, failed};
pub use fallback::{Fallback, set_fallback};

/// Declares the copied modules, which are kept as upstream writes them.
macro_rules! copied {
    ($($name:ident),+ $(,)?) => {
        $(
            #[rustfmt::skip]
            #[allow(clippy::all, dead_code, unused_imports)]
            pub mod $name;
        )+
    };
}

copied!(
    base_latin,
    fonts,
    ooxml_diff,
    ooxml_drawingml,
    ooxml_metafile,
    ooxml_opc,
    ooxml_raster,
    ooxml_text,
);
