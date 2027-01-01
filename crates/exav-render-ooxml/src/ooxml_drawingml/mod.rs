// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Shared DrawingML models and resolution.

#[cfg(all())]
pub mod chart;
mod color;
mod emit;
mod fmath;
mod geometry;
#[cfg(all())]
pub mod media;
mod picture;
#[cfg(all())]
pub mod png_encode;
mod shape;
mod style;
pub mod symbol_font;
mod table_grid;
mod table_style;
mod theme;

pub use color::*;
pub use emit::*;
#[doc(hidden)]
pub use fmath::correctly_rounded_hypot;
pub use geometry::*;
pub use picture::*;
pub use shape::*;
pub use style::*;
pub use symbol_font::SymbolFont;
pub use table_grid::*;
pub use table_style::*;
pub use theme::*;
