//! Internal part of exav-render: the scene of drawing operations and its
//! rasterizer ([`draw`]), the image decoders ([`image`]) and the small readers
//! that the other parts of exav-render share. Not a stable interface: use
//! exav-render, which re-exports what is meant for callers.

#![forbid(unsafe_code)]

pub mod formats;

#[cfg(feature = "_pdf")]
pub mod shared;

#[cfg(feature = "draw")]
pub mod draw;

#[cfg(feature = "image")]
pub use formats::image;

#[cfg(feature = "image")]
pub mod image_codecs;
