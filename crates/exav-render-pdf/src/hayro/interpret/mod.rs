/*!
A crate for interpreting PDF files.

This crate provides an abstraction to interpret the content of a PDF file and render them
into an abstract [`Device`], which clients can implement as needed. This allows you, for
example, to render PDF files to bitmaps (which is what the `hayro` crate does), or other formats
such as SVG.

It should be noted that this crate is still very much in development. Therefore it currently
lacks pretty much any documentation on how to use it. Its current API also only really makes it
useful for rendering to PNG or SVG, though this will be improved upon in the future.

# Examples
See the `examples` folder on the GitHub repository. Apart from that, you can also consult
the implementation of `hayro` and `hayro-svg` to get an idea on how to use this crate.

# Safety
This module forbids unsafe code.

A copy of hayro-interpret 0.10.0 that is exav's own code: see `README.md` beside this file for
what differs from upstream. The substitutes for the 14 PDF standard fonts are always embedded;
the predefined cmaps are not (the default resolver finds none).
*/

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod budget;
mod cache;
mod canvas;
mod context;
mod convert;
mod device;
mod function;
mod function_shading;
#[allow(clippy::module_inception)]
mod interpret;
mod mesh;
mod ocg;
mod pieces;
#[cfg(test)]
mod tests;
mod types;
mod x_object;

pub mod color;
pub mod encode;
pub mod font;
pub mod gradient;
pub mod pattern;
pub mod shading;
pub mod util;

pub use crate::hayro::cmap as hayro_cmap;
pub use crate::hayro::syntax;
pub use budget::PageMemory;
pub use cache::CacheKey;
pub use color::ink::{InkMode, InkPass, InkSurvey, Marks, Spot};
pub use context::*;
pub use device::*;
pub use function::stop::StopScope;
pub use function::{Function, TransferFunction};
pub use interpret::*;
pub use kurbo;
pub use types::*;
pub use util::{RectExt, TransformExt};
pub use x_object::picture::{
    Keep, KeptPictures, Picture, PictureBounds, PictureError, PlaneRead, RowSink,
};
pub use x_object::soft_mask::*;
