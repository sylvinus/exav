//! A page as a list of drawing operations, at no particular resolution. The
//! unit of its coordinates is the point, with y down and the origin at the top
//! left of the page.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use kurbo::{Affine, BezPath, Point, Rect, Stroke};

pub use super::path::PackedPath;
use super::{Deadline, DrawLimits, picture};

/// An index that names nothing.
pub const NONE: u32 = u32::MAX;

/// What a page draws, and what it could not.
pub struct Scene<'a> {
    /// Width and height in points.
    pub size: [f32; 2],
    pub ops: Vec<Op>,
    /// Where in [`Scene::ops`] the annotations of a page start.
    pub annotations: Option<usize>,
    pub paths: Vec<PackedPath>,
    pub strokes: Vec<Stroke>,
    pub paints: Vec<Paint<'a>>,
    pub pictures: Vec<Rc<dyn PictureSource + 'a>>,
    /// The glyph shapes, one entry a shape.
    pub outlines: Vec<Rc<dyn Outline + 'a>>,
    pub glyphs: Vec<Glyph>,
    pub layers: Vec<Layer>,
    /// The cells of tiling patterns and the contents of soft masks.
    pub scenes: Vec<Scene<'a>>,
    pub masks: Vec<SoftMask>,
    pub gaps: Vec<Gap>,
    /// Set for a page composited in inks, in the areas it says.
    pub inks: Option<Box<Inks>>,
    /// The scene once for each of those passes: it shares this one's paths,
    /// glyphs, outlines, layers and masks.
    pub variants: Vec<Variant<'a>>,
    /// Font files the caller's source did not hold that the page asks for.
    /// Once it has them, the page is read again.
    #[cfg(feature = "pdf")]
    pub wanted: Vec<crate::shared::FaceId>,
    /// The characters that no font file has and that a picture of the glyph
    /// may be given for (`FontSet::add_mask`), each once, up to
    /// `DrawLimits::max_missing_glyphs`.
    #[cfg(feature = "pdf")]
    pub missing: Vec<Missing>,
    pub(super) shapes: RefCell<Shapes>,
    /// The pictures decoded for the drawings of this page, those of the scenes
    /// under it included.
    pub(super) decoded: RefCell<picture::Cache>,
    /// What recording this page counted against `max_scene_bytes`.
    #[doc(hidden)]
    pub bytes: u64,
    /// A stroke under a pixel, widened to one, is painted paler by its width.
    /// Set for the pages of a PDF.
    #[doc(hidden)]
    pub faint_thin_strokes: bool,
}

/// What one pass of a page composited in inks paints otherwise: the operations
/// of a scene, with the same indices, and what they paint with.
pub struct Variant<'a> {
    pub ops: Vec<Op>,
    pub paints: Vec<Paint<'a>>,
    pub pictures: Vec<Rc<dyn PictureSource + 'a>>,
}

/// A page as its inks: each pass is the page with three of them for red, green
/// and blue, holding 1 - tint.
pub struct Inks {
    /// The inks of each pass: cyan, magenta, yellow and black from 0, then
    /// the spots. 255 is none. As many as [`Scene::variants`].
    pub passes: Vec<[u8; 3]>,
    /// Whether the page composites in CMYK. When it does not, the inks show
    /// only where overprint changes the page.
    pub cmyk: bool,
    /// What each spot ink looks like alone, at each tint.
    pub spots: Vec<std::sync::Arc<[[u8; 3]; 256]>>,
    /// The parts of the page, in points, where the inks change what is drawn,
    /// each with the inks that may be in it. The rest is drawn from the page as
    /// read in RGB.
    pub areas: Vec<(Rect, u64)>,
    /// Turns the passes into colours, by what the maker of the scene knows of
    /// its inks.
    pub compose: Compose,
}

/// Puts the passes of a page together: the inks and pixels of each pass, the
/// looks of the spot inks ([`Inks::spots`]) and the premultiplied RGBA to
/// write, of the size of each pass.
pub type Compose = fn(&[([u8; 3], &[u8])], &[std::sync::Arc<[[u8; 3]; 256]>], &mut [u8]);

/// A character to give a picture of.
#[cfg(feature = "pdf")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Missing {
    pub character: crate::shared::Character,
    /// The pixels an em to make it at.
    pub em: u16,
}

/// Glyph shapes as drawn, by outline.
#[derive(Default)]
pub(super) struct Shapes {
    pub(super) paths: HashMap<u32, Rc<BezPath>>,
    /// What `paths` holds.
    pub(super) bytes: u64,
}

impl Scene<'_> {
    pub fn new(size: [f32; 2]) -> Self {
        Self {
            size,
            ops: Vec::new(),
            annotations: None,
            paths: Vec::new(),
            strokes: Vec::new(),
            paints: Vec::new(),
            pictures: Vec::new(),
            outlines: Vec::new(),
            glyphs: Vec::new(),
            layers: Vec::new(),
            scenes: Vec::new(),
            masks: Vec::new(),
            gaps: Vec::new(),
            inks: None,
            variants: Vec::new(),
            #[cfg(feature = "pdf")]
            wanted: Vec::new(),
            #[cfg(feature = "pdf")]
            missing: Vec::new(),
            shapes: RefCell::default(),
            decoded: RefCell::default(),
            bytes: 0,
            faint_thin_strokes: false,
        }
    }

    pub fn add_gap(&mut self, gap: Gap) {
        add_gap(&mut self.gaps, gap);
    }

    /// Has the pictures of this page and of the others given `shared` found by
    /// each other.
    #[cfg(feature = "pdf")]
    #[doc(hidden)]
    pub fn share_pictures(&self, shared: Rc<RefCell<picture::Shared>>) {
        self.decoded.borrow_mut().share(shared);
    }

    /// What the glyph shapes and pictures kept from earlier drawings hold.
    #[cfg(feature = "pdf")]
    #[doc(hidden)]
    pub fn cached_bytes(&self) -> u64 {
        self.shapes.borrow().bytes + self.decoded.borrow().bytes()
    }
}

pub(super) fn add_gap(gaps: &mut Vec<Gap>, gap: Gap) {
    if !gaps.contains(&gap) {
        gaps.push(gap);
    }
}

/// Something of the page that is not in the pixels, or not as the file says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Gap {
    /// `max_page_time` ran out.
    Time,
    /// `max_scene_bytes` was reached: the rest of the page is left out.
    SceneSize,
    /// A picture is over `max_picture_pixels`.
    PictureSize,
    /// The pixels asked for, a pattern cell, or groups inside each other are
    /// over `max_output_pixels` or what the rasterizer holds.
    OutputSize,
    /// A stream was cut at `max_buffer_bytes`.
    Truncated,
    /// The file is damaged, and the search for its objects did not read it
    /// whole: pages or parts of them may be missing.
    Damaged,
    /// A picture did not decode.
    Picture,
    /// A font was not found or did not load: its text is missing or wrong.
    Font,
    /// An annotation's appearance did not load.
    Annotation,
    /// A form, shading, pattern, mask or colour space did not load, or is
    /// nested too deep.
    Skipped,
    /// Spot inks or overprint are not drawn apart: the page's passes do not
    /// fit in `max_scene_bytes` or `max_output_pixels`.
    Inks,
    /// The page tree lists the page and it cannot be read: it is empty.
    PageLost,
    /// The page does not exist.
    NoSuchPage,
    /// The reader or the rasterizer failed, and the failure was contained.
    Failed,
}

impl std::fmt::Display for Gap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Time => "the time limit of the page ran out",
            Self::SceneSize => "the page is larger than the scene limit, and is cut",
            Self::PictureSize => "a picture is over the pixel limit",
            Self::OutputSize => "more pixels were asked for than the limit allows",
            Self::Truncated => "a stream is over the object size limit, and is cut",
            Self::Damaged => "the file is damaged and was read in part: pages may be missing",
            Self::Picture => "a picture did not decode",
            Self::Font => "a font is missing: its text is not drawn as written",
            Self::Annotation => "an annotation did not load",
            Self::Skipped => "part of the content did not load",
            Self::Inks => "spot inks or overprint are not drawn apart: over a size limit",
            Self::PageLost => "the page is lost: the file is damaged",
            Self::NoSuchPage => "there is no such page",
            Self::Failed => "the page reader failed, and the failure was contained",
        })
    }
}

/// An optional content group, as the numbers of its object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LayerId(pub u32, pub i32);

/// Where an operation sits among the layers.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Layer {
    /// The optional content it is in, outermost first. It shows when all of
    /// them do.
    #[cfg(feature = "pdf")]
    pub within: Rc<[Rc<crate::shared::Membership>]>,
    /// Whether it is hidden by default.
    pub hidden: bool,
}

impl Layer {
    /// Whether it is hidden when the layers off are `off`, or by default.
    pub fn is_hidden(&self, off: Option<&HashSet<LayerId>>) -> bool {
        #[cfg(feature = "pdf")]
        if let Some(off) = off
            && !self.within.is_empty()
        {
            let on = |id: &exav_unpack::hayro::syntax::object::ObjectIdentifier| {
                !off.contains(&LayerId(id.obj_number, id.gen_number))
            };
            return !self.within.iter().all(|m| m.visible_where(&on));
        }
        #[cfg(not(feature = "pdf"))]
        let _ = off;
        self.hidden
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Affine32(pub [f32; 6]);

impl From<Affine> for Affine32 {
    /// A turn or skew too small to show is dropped: the rasterizer loses parts
    /// of a shape whose edge leaves a column of pixels by a rounding error.
    fn from(a: Affine) -> Self {
        let [a, b, c, d, e, f] = a.as_coeffs().map(|c| c as f32);
        let part = |x: f32, other: f32| {
            if x.abs() < other.abs() * 1e-5 { 0.0 } else { x }
        };
        Self([part(a, b), part(b, a), part(c, d), part(d, c), e, f])
    }
}

impl Affine32 {
    pub fn get(self) -> Affine {
        Affine::new(self.0.map(f64::from))
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Rect32(pub [f32; 4]);

impl From<Rect> for Rect32 {
    fn from(r: Rect) -> Self {
        Self([r.x0 as f32, r.y0 as f32, r.x1 as f32, r.y1 as f32])
    }
}

impl Rect32 {
    pub fn get(self) -> Rect {
        let [x0, y0, x1, y1] = self.0.map(f64::from);
        Rect::new(x0, y0, x1, y1)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    NonZero,
    EvenOdd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Blend {
    #[default]
    Normal,
    Multiply,
    Screen,
    Overlay,
    Darken,
    Lighten,
    ColorDodge,
    ColorBurn,
    HardLight,
    SoftLight,
    Difference,
    Exclusion,
    Hue,
    Saturation,
    Color,
    Luminosity,
    /// The backdrop stays where it is, and what is painted shows only where
    /// there is none: an ink left alone by overprint.
    Keep,
}

/// How an operation is composited.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Style {
    pub blend: Blend,
    /// Index into [`Scene::masks`], or [`NONE`].
    pub mask: u32,
    /// Index into [`Scene::layers`], or [`NONE`].
    pub layer: u32,
}

/// Paints and strokes are indices into the scene's lists; `bounds` is in scene
/// coordinates and lets a tile skip the operation.
#[derive(Debug, Clone, Copy)]
pub enum Op {
    Fill {
        path: u32,
        rule: Rule,
        paint: u32,
        to: Affine32,
        bounds: Rect32,
        style: Style,
    },
    Stroke {
        path: u32,
        stroke: u32,
        paint: u32,
        to: Affine32,
        bounds: Rect32,
        style: Style,
        /// Upright and level lines are put on whole pixels, as wide as they
        /// reach into: the frames made for annotations.
        adjust: bool,
    },
    /// The glyphs `start..end` of [`Scene::glyphs`], filled, or stroked with
    /// `stroke` when it is not [`NONE`]. `to` is the space the stroke's width
    /// is measured in.
    Glyphs {
        start: u32,
        end: u32,
        to: Affine32,
        stroke: u32,
        /// The stroke makes letters filled with the same paint bold: it is at
        /// least a pixel wide.
        bold: bool,
        paint: u32,
        bounds: Rect32,
        style: Style,
    },
    /// `to` maps the picture's pixels. `paint` colours a stencil, else
    /// [`NONE`].
    Picture {
        picture: u32,
        paint: u32,
        to: Affine32,
        interpolate: bool,
        bounds: Rect32,
        style: Style,
    },
    PushClip {
        path: u32,
        rule: Rule,
        to: Affine32,
    },
    PopClip,
    /// The operations `start..end` once more, moved by `by` on the page: a
    /// form drawn again. They are fills and strokes in solid colours, in one
    /// layer, with no mask and no blend mode.
    Repeat {
        start: u32,
        end: u32,
        by: Affine32,
    },
    PushGroup {
        alpha: f32,
        blend: Blend,
        isolated: bool,
        knockout: bool,
        mask: u32,
    },
    PopGroup,
    /// Where an isolated group that changes nothing was, or ended, with an
    /// overprint in it: a pass that keeps inks composites it, so its
    /// [`Variant`] has the group here.
    InkGroup {
        open: bool,
    },
    /// A group that changes nothing was here.
    Nop,
}

#[derive(Debug, Clone, Copy)]
pub struct Glyph {
    /// Index into [`Scene::outlines`].
    pub outline: u32,
    /// From the outline's units to the space of its [`Op::Glyphs`].
    pub to: Affine32,
    /// Whether the baseline may be put on a whole pixel: horizontal text.
    pub snap: bool,
}

/// A glyph's shape, at 1000 units an em.
pub trait Outline {
    fn path(&self) -> BezPath;
}

pub enum Paint<'a> {
    /// Straight (not premultiplied) RGBA.
    Solid([u8; 4]),
    Shading(Rc<dyn Shading + 'a>),
    Tiling(Tiling),
}

/// A gradient or mesh, in scene coordinates.
pub trait Shading {
    /// Whether a colour could not be worked out, and was left unpainted, in
    /// what was asked of it so far.
    fn failed(&self) -> bool {
        false
    }
    /// A path the shading is clipped to.
    fn clip(&self) -> Option<&BezPath>;
    /// The shading as a gradient, where one is close enough. Past `deadline`
    /// its colours may be missing.
    fn gradient(&self, deadline: Deadline) -> Option<Gradient>;
    /// What [`Shading::sample`] can give a colour that shows, in the scene,
    /// when that is not the plane.
    fn extent(&self) -> Option<Rect> {
        None
    }
    /// Calls `pixel` with the straight RGBA of a grid over `area` at `scale`
    /// pixels a point, row by row. Returns the grid's width and height and its
    /// transform to the scene. Past `deadline` the colours may be missing.
    fn sample(
        &self,
        area: Rect,
        scale: f32,
        deadline: Deadline,
        pixel: &mut dyn FnMut([f32; 4]),
    ) -> (u32, u32, Affine);
}

pub struct Gradient {
    pub kind: GradientKind,
    /// From the gradient's coordinates to the scene.
    pub transform: Affine,
    pub stops: Vec<(f32, [f32; 4])>,
}

pub enum GradientKind {
    Linear {
        start: Point,
        end: Point,
    },
    Radial {
        start: Point,
        start_radius: f32,
        end: Point,
        end_radius: f32,
    },
}

/// A cell repeated over the plane.
#[derive(Debug, Clone, Copy)]
pub struct Tiling {
    /// Index into [`Scene::scenes`], drawn in the cell's coordinates.
    pub cell: u32,
    pub bbox: Rect,
    pub step: [f32; 2],
    /// From the cell's coordinates to the scene.
    pub matrix: Affine,
    pub opacity: f32,
}

/// The coverage a group or an operation is multiplied by.
pub struct SoftMask {
    /// Index into [`Scene::scenes`].
    pub scene: u32,
    /// From the luminance of the content over `background`, else from its
    /// alpha.
    pub luminosity: bool,
    pub background: [u8; 4],
    pub transfer: Option<Box<[u8; 256]>>,
}

/// Premultiplied RGBA.
pub struct Pixels {
    pub width: u32,
    pub height: u32,
    pub data: Vec<u8>,
    pub opaque: bool,
    /// What the pixels leave out.
    pub gap: Option<Gap>,
    /// Decoded from fewer samples than `want` calls for, to fit the bound.
    pub coarse: bool,
}

/// The part of its pixels a picture covers, when it lies between them: the
/// share of the first and of the last pixel along each of its own axes that it
/// leaves bare, in eighths, under eight. Those are averaged over what the
/// picture does cover.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Window {
    pub lead: [u8; 2],
    pub trail: [u8; 2],
}

pub trait PictureSource {
    /// Width and height in the pixels [`Op::Picture`] maps.
    fn size(&self) -> (u32, u32);
    /// The picture at `want` pixels, or at its own size where that is smaller.
    /// A stencil gives its coverage in all four channels. [`Gap::Time`] when
    /// `deadline` came first.
    fn decode(
        &self,
        want: (u32, u32),
        window: Window,
        limits: &DrawLimits,
        deadline: Deadline,
    ) -> Result<Pixels, Gap>;
    /// What the picture is on every page of its file, when the pixels are the
    /// same on each.
    fn file_key(&self) -> Option<u128> {
        None
    }
    /// Whether the picture is an object of its file, not drawn inline in the
    /// content of a page.
    fn stored(&self) -> bool {
        false
    }
}
