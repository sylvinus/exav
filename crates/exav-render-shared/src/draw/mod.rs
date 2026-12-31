//! A page described as a [`scene::Scene`], and the scene drawn into pixels.

use std::collections::HashSet;
use std::time::Duration;

#[doc(hidden)]
pub mod clock;
mod dashes;
mod far;
mod path;
#[doc(hidden)]
pub mod picture;
mod raster;
#[cfg(any(feature = "pdf", all(feature = "qr", feature = "text-pdf")))]
#[doc(hidden)]
pub mod reduce;
pub mod scene;

pub use clock::Deadline;
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub use clock::set_clock;
#[cfg(all(feature = "qr", feature = "text-pdf"))]
#[doc(hidden)]
pub use path::stroke_outline;
#[cfg(all(feature = "qr", feature = "text-pdf"))]
#[doc(hidden)]
pub use raster::grey;
#[cfg(all(feature = "_test-util", feature = "pdf"))]
#[doc(hidden)]
pub use raster::in_tiles;
#[cfg(any(feature = "pdf", all(feature = "qr", feature = "text-pdf")))]
#[doc(hidden)]
pub use raster::stroke_bounds;
pub use raster::{draw, draw_bands};
#[cfg(any(test, feature = "_test-util"))]
thread_local! {
    /// The pixels of the surfaces drawn into on this thread.
    #[doc(hidden)]
    pub static FLUSHED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}
#[cfg(feature = "pdf")]
pub use scene::Missing;
pub use scene::{Gap, Layer, LayerId, Scene};

/// The bounds of one page. `None` is no bound.
#[derive(Debug, Clone)]
pub struct DrawLimits {
    /// The pixels asked for (a tile, or a whole page drawn in bands), those of
    /// a pattern cell, and those of groups inside each other, past four.
    pub max_output_pixels: Option<u64>,
    /// The pixels a picture declares.
    pub max_picture_pixels: Option<u64>,
    /// What one stream may decode to, and what the decoder of one picture may
    /// hold.
    pub max_buffer_bytes: Option<u64>,
    /// The memory a page's scene holds, and apart from it what each of its
    /// caches of glyph shapes and decoded pictures holds.
    pub max_scene_bytes: Option<u64>,
    /// The characters no font file has that a page lists in `Scene::missing`,
    /// each for the caller to draw. The others stay boxes.
    pub max_missing_glyphs: Option<usize>,
    /// Interpreting a page, and drawing a tile of it, each.
    pub max_page_time: Option<Duration>,
    /// The size of the file.
    pub max_extracted_bytes: Option<u64>,
}

impl Default for DrawLimits {
    fn default() -> Self {
        Self {
            max_output_pixels: Some(100_000_000),
            max_picture_pixels: Some(1_000_000_000),
            max_buffer_bytes: Some(256 << 20),
            max_scene_bytes: Some(512 << 20),
            max_missing_glyphs: Some(8192),
            max_page_time: Some(Duration::from_secs(20)),
            max_extracted_bytes: Some(1 << 30),
        }
    }
}

/// The part of a scene to draw: the pixel `(x, y)` of the result shows the
/// scene's point `(origin + (x, y)) / scale`.
#[derive(Debug, Clone)]
pub struct View {
    /// Pixels a point.
    pub scale: f64,
    /// Where the result starts, in pixels of the page at `scale`.
    pub origin: [f64; 2],
    pub width: u16,
    pub height: u16,
    /// Straight RGBA behind the page.
    pub background: [u8; 4],
    /// The layers left out. `None` is what the file says.
    pub hidden_layers: Option<HashSet<LayerId>>,
}

impl View {
    /// The whole page at `scale`, on white. A page over 65,535 pixels a side is
    /// cut there; [`draw_bands`] draws it whole.
    pub fn page(size: [f32; 2], scale: f64) -> Self {
        let page = PageView::new(size, scale);
        let side = |pixels: u32| u16::try_from(pixels).unwrap_or(u16::MAX);
        Self {
            scale,
            origin: [0.0, 0.0],
            width: side(page.width),
            height: side(page.height),
            background: page.background,
            hidden_layers: None,
        }
    }
}

/// A page or a part of it of any size, for [`draw_bands`].
#[derive(Debug, Clone)]
pub struct PageView {
    /// Pixels a point.
    pub scale: f64,
    /// As [`View::origin`].
    pub origin: [f64; 2],
    pub width: u32,
    pub height: u32,
    /// Straight RGBA behind the page.
    pub background: [u8; 4],
    /// The layers left out. `None` is what the file says.
    pub hidden_layers: Option<HashSet<LayerId>>,
}

impl PageView {
    /// A page of `size` points at `scale`, on white.
    pub fn new(size: [f32; 2], scale: f64) -> Self {
        // A size read from a file may be a hair over a whole number of pixels.
        let side = |points: f32| (f64::from(points) * scale - 0.001).ceil().max(1.0) as u32;
        Self {
            scale,
            origin: [0.0, 0.0],
            width: side(size[0]),
            height: side(size[1]),
            background: [255; 4],
            hidden_layers: None,
        }
    }
}

/// Straight RGBA pixels, and what they leave out.
pub struct Drawn {
    pub width: u16,
    pub height: u16,
    pub pixels: Vec<u8>,
    /// Those of the scene and those of this drawing.
    pub gaps: Vec<Gap>,
}
