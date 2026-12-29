//! tiny-skia 0.12's names and signatures, limited to what the Office
//! rasterizers call, over `vello_cpu` and `kurbo`.
//!
//! `vello_cpu` only says how much of each pixel a shape covers: colours,
//! gradients, pictures, masks and the composite are computed here, one call at
//! a time, so the pixels of a surface can be read or changed between calls.

mod color;
mod geom;
mod path;
mod pixmap;
mod raster;
mod shader;
#[cfg(test)]
mod tests;

use super::guard;

/// Marks the result as partial: a drawing call left something out to stay
/// within its bounds.
pub(crate) fn leave_out() {
    guard::left_out(guard::Reason::LeftOut);
}

pub use color::{Color, ColorU8, PremultipliedColorU8};
pub use geom::{IntRect, IntSize, Point, Rect, Transform};
pub use path::{
    LineCap, LineJoin, Path, PathBuilder, PathSegment, PathStroker, Stroke, StrokeDash,
};
pub use pixmap::{FillRule, Mask, Pixmap, PixmapMut, PixmapPaint, PixmapRef};
pub use shader::{
    BlendMode, FilterQuality, GradientStop, LinearGradient, Paint, Pattern, RadialGradient, Shader,
    SpreadMode,
};
