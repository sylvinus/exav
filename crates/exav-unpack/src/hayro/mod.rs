//! The PDF reader: copies of hayro-syntax (the parser, `pdf`), and of
//! hayro-cmap, hayro-font and hayro-interpret (a PDF's pages, fonts and
//! drawing, `text-pdf`), which are exav's own code. Each module's `README.md`
//! lists what differs from the upstream release it was taken from.

#[cfg(feature = "text-pdf")]
pub mod cmap;
#[cfg(feature = "text-pdf")]
pub mod font;
#[cfg(feature = "text-pdf")]
pub mod interpret;
pub mod smallvec;
pub mod syntax;

/// A predefined CMap by name, for `InterpreterSettings::cmap_resolver`.
#[cfg(feature = "pdf-cmaps")]
pub use cmap::load_embedded as predefined_cmap;
