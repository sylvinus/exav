//! The PDF engine: copies of hayro-cmap, hayro-font and hayro-interpret, which
//! are exav's own code. Each directory's `README.md` lists what differs from
//! the upstream release it was taken from. The parser under them, a copy of
//! hayro-syntax, is in exav-unpack, where the scanner reads PDFs with it.

pub use exav_unpack::hayro::{smallvec, syntax};

pub mod cmap;
pub mod font;
pub mod interpret;

/// A predefined CMap by name, for `InterpreterSettings::cmap_resolver`.
#[cfg(feature = "pdf-cmaps")]
pub use cmap::load_embedded as predefined_cmap;
