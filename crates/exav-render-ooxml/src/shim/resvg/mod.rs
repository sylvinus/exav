//! `resvg` and `usvg`'s names, for the SVG that `betteroffice-metafile` makes
//! of an EMF or WMF picture, drawn with the `tiny_skia` shim. SVG outside that
//! part is refused: see [`usvg`].

mod fonts;
mod parse;
mod render;
#[cfg(test)]
mod tests;
mod text;
mod tree;
mod xml;

use super::guard;
use super::jpeg_decoder;
use super::rustybuzz;
pub use super::tiny_skia;
pub use render::render;

pub mod usvg {
    pub use super::parse::{Error, ImageHrefResolver, Options};
    pub use super::tree::*;

    pub mod fontdb {
        pub use super::super::fonts::Database;
    }

    pub mod roxmltree {
        pub use super::super::xml::{Attribute, Document, Error, Node, ParsingOptions, TagName};
    }
}

use usvg::roxmltree;
