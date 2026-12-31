//! The PDF reader: a copy of hayro-syntax (the parser, the filters and the
//! encryption), which is exav's own code. Its `README.md` lists what differs
//! from the upstream release it was taken from. What works out a page and draws
//! it (hayro-cmap, hayro-font, hayro-interpret) is in exav-render.

pub mod smallvec;
pub mod syntax;
