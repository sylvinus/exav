//! What a page draws, as data: filled shapes flattened to polygons in device
//! space, in the order they are painted, each with its grey level, its fill
//! rule and the clip it is drawn under. Like [`Raster`](crate::Raster), no
//! pixel is built here: a consumer draws the shapes at the scale it needs.
//!
//! Device space is the page as a person sees it: the origin at the top left,
//! x to the right, y down, the page's rotation applied.

use std::ops::Range;

use crate::Raster;

/// How the inside of a shape is found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FillRule {
    /// A point is inside when the shape winds around it.
    #[default]
    NonZero,
    /// A point is inside when a ray from it crosses the outline an odd number
    /// of times.
    EvenOdd,
}

/// A shape painted with a soft mask: what a person sees of it depends on the
/// mask, which is not drawn.
pub const SOFT_MASK: u8 = 1;

/// A filled shape.
#[derive(Clone, Debug, PartialEq)]
pub struct Fill {
    /// Its contours: indexes into [`Scene::contour_ends`].
    pub contours: Range<u32>,
    pub rule: FillRule,
    /// 0 black to 255 white, a translucent paint taken over white.
    pub grey: u8,
    /// The clip it is drawn under: an index into [`Scene::clips`].
    pub clip: Option<u32>,
    /// [`SOFT_MASK`], or 0.
    pub paint: u8,
}

/// A clip: the shapes an area is cut to, inside the clip it was made under.
#[derive(Clone, Debug, PartialEq)]
pub struct Clip {
    pub contours: Range<u32>,
    pub rule: FillRule,
    /// The clip this one was made under: both apply.
    pub parent: Option<u32>,
}

/// A picture drawn inline in the page's content, as an image object of the
/// file is a member: its data with the filters before its codec undone, and
/// how to read the bytes. Where it sits on the page is not kept: it is read as
/// the picture it is.
#[derive(Clone, Debug, PartialEq)]
pub struct Picture {
    /// The samples, a CCITT or JBIG2 stream (see [`Raster::codec`]), or, with
    /// no `raster`, a JPEG or JPEG 2000 file.
    pub data: Vec<u8>,
    pub raster: Option<Raster>,
}

/// Why a drawing, or the drawings of a file, are not whole: what is not here
/// of what the pages draw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Gap {
    /// The page has more shapes than the reader keeps: the rest are not here.
    Shapes,
    /// The page was read for longer than the reader allows: the rest is not
    /// here.
    Time,
    /// The page enters a layer that is hidden by default, which the
    /// interpreter leaves out.
    HiddenLayer,
    /// The inline pictures of the page have more pixels than the reader
    /// decodes: the ones past the limit are not here.
    PicturePixels,
    /// An inline picture is not read: it is coded by a filter that is not
    /// decoded, or its data does not decode.
    PictureUndecoded,
    /// An inline picture decodes to more bytes than the reader holds, or the
    /// pictures of the page do.
    PictureBytes,
    /// The file is encrypted and does not open with the empty password (or
    /// this build cannot decrypt): no page is read.
    Encrypted,
    /// The file declares an image or a stream past what the reader holds: no
    /// page is read.
    Screened,
    /// The PDF reader cannot open the file: no page is read.
    Unopened,
    /// The PDF reader failed on the file: the pages after the failure are not
    /// here.
    Failed,
    /// The file has more pages than the reader draws: the rest are not here.
    Pages,
    /// A Type 3 glyph or a tiling pattern is drawn inside others nested past
    /// what the reader follows: the innermost are not here.
    Nesting,
}

/// One page's drawing.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Scene {
    /// The page: `[x0, y0, x1, y1]`.
    pub bounds: [f32; 4],
    /// The vertices of every contour, one after the other.
    pub points: Vec<[f32; 2]>,
    /// Where each contour ends in [`Self::points`]; the first starts at 0.
    pub contour_ends: Vec<u32>,
    /// The filled shapes, in painting order.
    pub fills: Vec<Fill>,
    /// The clips the fills are drawn under.
    pub clips: Vec<Clip>,
    /// The bounding boxes (`[x0, y0, x1, y1]`) of shapes painted with a
    /// shading, which is not drawn.
    pub shadings: Vec<[f32; 4]>,
    pub pictures: Vec<Picture>,
    pub gaps: Vec<Gap>,
}

impl Scene {
    /// The vertices of contour `i`.
    pub fn contour(&self, i: u32) -> &[[f32; 2]] {
        let i = i as usize;
        let Some(&end) = self.contour_ends.get(i) else {
            return &[];
        };
        let start = i
            .checked_sub(1)
            .map_or(0, |p| self.contour_ends[p] as usize);
        self.points.get(start..end as usize).unwrap_or(&[])
    }

    /// The contours in `range`.
    pub fn contours(&self, range: Range<u32>) -> impl Iterator<Item = &[[f32; 2]]> {
        range.map(|i| self.contour(i))
    }

    /// The memory the drawing holds, in bytes.
    pub fn bytes(&self) -> u64 {
        let n = |len: usize, size: usize| (len as u64).saturating_mul(size as u64);
        n(self.points.len(), size_of::<[f32; 2]>())
            .saturating_add(n(self.contour_ends.len(), size_of::<u32>()))
            .saturating_add(n(self.fills.len(), size_of::<Fill>()))
            .saturating_add(n(self.clips.len(), size_of::<Clip>()))
            .saturating_add(n(self.shadings.len(), size_of::<[f32; 4]>()))
            .saturating_add(self.pictures.iter().map(|p| p.data.len() as u64).sum())
    }

    /// Say the drawing lacks something, once.
    pub fn gap(&mut self, gap: Gap) {
        if !self.gaps.contains(&gap) {
            self.gaps.push(gap);
        }
    }
}
