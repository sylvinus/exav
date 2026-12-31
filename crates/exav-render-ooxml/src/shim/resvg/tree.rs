//! `usvg`'s names for what a parsed picture holds. Only what the reader makes
//! is here: a group has no filter or mask, a path no marker.
//!
//! Every transform is absolute: a path, picture or group places itself in the
//! picture without its parents.

use std::sync::Arc;

use super::tiny_skia::{self, IntSize, Pixmap, Rect, Transform};

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Size {
    pub(super) width: f32,
    pub(super) height: f32,
}

impl Size {
    pub fn width(&self) -> f32 {
        self.width
    }

    pub fn height(&self) -> f32 {
        self.height
    }

    pub fn to_int_size(&self) -> IntSize {
        let side = |v: f32| (v.round() as u32).max(1);
        // Both sides are at least one.
        IntSize::from_wh(side(self.width), side(self.height)).expect("a size")
    }
}

pub struct Tree {
    pub(super) size: Size,
    pub(super) root: Group,
}

impl Tree {
    pub fn size(&self) -> Size {
        self.size
    }

    pub fn root(&self) -> &Group {
        &self.root
    }
}

pub enum Node {
    Group(Box<Group>),
    Path(Box<Path>),
    Image(Box<Image>),
    Text(Box<Text>),
}

/// The bounds of a layer.
#[derive(Clone, Copy, Debug)]
pub struct LayerBox(pub(super) Rect);

impl LayerBox {
    pub fn to_rect(&self) -> Rect {
        self.0
    }
}

/// Never made: masks are not read.
pub enum Mask {}

/// Never made: filters are not read.
pub enum Filter {}

pub struct Group {
    pub(super) children: Vec<Node>,
    pub(super) clip_path: Option<Arc<ClipPath>>,
    pub(super) bounds: LayerBox,
}

impl Group {
    pub fn children(&self) -> &[Node] {
        &self.children
    }

    pub fn mask(&self) -> Option<&Mask> {
        None
    }

    pub fn filters(&self) -> &[Filter] {
        &[]
    }

    /// Whether the group is drawn apart before it joins the picture.
    pub fn should_isolate(&self) -> bool {
        self.clip_path.is_some()
    }

    pub fn clip_path(&self) -> Option<&ClipPath> {
        self.clip_path.as_deref()
    }

    pub fn abs_transform(&self) -> Transform {
        Transform::identity()
    }

    pub fn abs_layer_bounding_box(&self) -> LayerBox {
        self.bounds
    }
}

pub struct ClipPath {
    pub(super) clip_path: Option<Arc<ClipPath>>,
    pub(super) root: Group,
}

impl ClipPath {
    pub fn clip_path(&self) -> Option<&ClipPath> {
        self.clip_path.as_deref()
    }

    pub fn transform(&self) -> Transform {
        Transform::identity()
    }

    pub fn root(&self) -> &Group {
        &self.root
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FillRule {
    NonZero,
    EvenOdd,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineCap {
    Butt,
    Round,
    Square,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineJoin {
    Miter,
    MiterClip,
    Round,
    Bevel,
}

/// A number above nothing.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Positive(pub(super) f32);

impl Positive {
    pub fn get(&self) -> f32 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Color {
    pub red: u8,
    pub green: u8,
    pub blue: u8,
}

pub struct GradientStop {
    pub(super) offset: f32,
    pub(super) color: Color,
    pub(super) opacity: f32,
}

pub struct LinearGradient {
    pub(super) from: (f32, f32),
    pub(super) to: (f32, f32),
    pub(super) spread: tiny_skia::SpreadMode,
    pub(super) stops: Vec<GradientStop>,
}

impl LinearGradient {
    pub fn stops(&self) -> &[GradientStop] {
        &self.stops
    }
}

/// Never made: only linear gradients are read.
pub enum RadialGradient {}

impl RadialGradient {
    pub fn stops(&self) -> &[GradientStop] {
        match *self {}
    }
}

pub struct Pattern {
    pub(super) rect: Rect,
    pub(super) root: Group,
}

impl Pattern {
    pub fn transform(&self) -> Transform {
        Transform::identity()
    }

    pub fn rect(&self) -> Rect {
        self.rect
    }

    pub fn root(&self) -> &Group {
        &self.root
    }
}

#[derive(Clone)]
pub enum Paint {
    Color(Color),
    LinearGradient(Arc<LinearGradient>),
    RadialGradient(Arc<RadialGradient>),
    Pattern(Arc<Pattern>),
}

pub struct Fill {
    pub(super) paint: Paint,
    pub(super) opacity: f32,
    pub(super) rule: FillRule,
}

impl Fill {
    pub fn paint(&self) -> &Paint {
        &self.paint
    }

    pub fn opacity(&self) -> f32 {
        self.opacity
    }

    pub fn rule(&self) -> FillRule {
        self.rule
    }
}

pub struct Stroke {
    pub(super) paint: Paint,
    pub(super) opacity: f32,
    pub(super) width: Positive,
    pub(super) miter_limit: Positive,
    pub(super) cap: LineCap,
    pub(super) join: LineJoin,
    pub(super) dasharray: Option<Vec<f32>>,
    pub(super) dashoffset: f32,
}

impl Stroke {
    pub fn paint(&self) -> &Paint {
        &self.paint
    }

    pub fn opacity(&self) -> f32 {
        self.opacity
    }

    pub fn width(&self) -> Positive {
        self.width
    }

    pub fn miterlimit(&self) -> Positive {
        self.miter_limit
    }

    pub fn linecap(&self) -> LineCap {
        self.cap
    }

    pub fn linejoin(&self) -> LineJoin {
        self.join
    }

    pub fn dasharray(&self) -> Option<&[f32]> {
        self.dasharray.as_deref()
    }

    pub fn to_tiny_skia(&self) -> tiny_skia::Stroke {
        tiny_skia::Stroke {
            width: self.width.0,
            miter_limit: self.miter_limit.0,
            line_cap: match self.cap {
                LineCap::Butt => tiny_skia::LineCap::Butt,
                LineCap::Round => tiny_skia::LineCap::Round,
                LineCap::Square => tiny_skia::LineCap::Square,
            },
            line_join: match self.join {
                // The reader never makes a clipped miter.
                LineJoin::Miter | LineJoin::MiterClip => tiny_skia::LineJoin::Miter,
                LineJoin::Round => tiny_skia::LineJoin::Round,
                LineJoin::Bevel => tiny_skia::LineJoin::Bevel,
            },
            dash: self
                .dasharray
                .as_ref()
                .and_then(|d| tiny_skia::StrokeDash::new(d.clone(), self.dashoffset)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShapeRendering;

impl ShapeRendering {
    pub fn use_shape_antialiasing(&self) -> bool {
        true
    }
}

pub struct Path {
    pub(super) fill: Option<Fill>,
    pub(super) stroke: Option<Stroke>,
    pub(super) data: Arc<tiny_skia::Path>,
    pub(super) transform: Transform,
}

impl Path {
    pub fn is_visible(&self) -> bool {
        true
    }

    pub fn fill(&self) -> Option<&Fill> {
        self.fill.as_ref()
    }

    pub fn stroke(&self) -> Option<&Stroke> {
        self.stroke.as_ref()
    }

    pub fn data(&self) -> &tiny_skia::Path {
        &self.data
    }

    pub fn rendering_mode(&self) -> ShapeRendering {
        ShapeRendering
    }

    pub fn abs_transform(&self) -> Transform {
        self.transform
    }

    pub fn abs_bounding_box(&self) -> Rect {
        transformed(self.data.bounds(), self.transform)
    }

    /// The bounds with the stroke, taken as far as a miter or a square cap
    /// can reach.
    pub fn abs_stroke_bounding_box(&self) -> Rect {
        let bounds = self.data.bounds();
        let grown = self.stroke.as_ref().and_then(|s| {
            let reach = s.width.0 / 2.0 * s.miter_limit.0.max(std::f32::consts::SQRT_2);
            Rect::from_ltrb(
                bounds.left() - reach,
                bounds.top() - reach,
                bounds.right() + reach,
                bounds.bottom() + reach,
            )
        });
        transformed(grown.unwrap_or(bounds), self.transform)
    }
}

/// `rect` moved, or itself when that leaves no rectangle.
pub(super) fn transformed(rect: Rect, transform: Transform) -> Rect {
    rect.transform(transform).unwrap_or(rect)
}

#[derive(Clone)]
pub enum ImageKind {
    JPEG(Arc<Vec<u8>>),
    PNG(Arc<Vec<u8>>),
    GIF(Arc<Vec<u8>>),
    WEBP(Arc<Vec<u8>>),
    SVG(Arc<Tree>),
}

pub struct Image {
    pub(super) kind: ImageKind,
    pub(super) pixels: Arc<Pixmap>,
    /// From the picture's own pixels to the whole drawing.
    pub(super) transform: Transform,
    pub(super) opacity: f32,
}

impl Image {
    pub fn is_visible(&self) -> bool {
        true
    }

    pub fn kind(&self) -> &ImageKind {
        &self.kind
    }

    pub fn abs_transform(&self) -> Transform {
        self.transform
    }

    pub fn abs_bounding_box(&self) -> Rect {
        let whole = Rect::from_xywh(
            0.0,
            0.0,
            self.pixels.width() as f32,
            self.pixels.height() as f32,
        )
        .expect("a picture has pixels");
        transformed(whole, self.transform)
    }
}

pub struct Text {
    pub(super) flattened: Group,
}

impl Text {
    /// The text as the outlines it is drawn with.
    pub fn flattened(&self) -> &Group {
        &self.flattened
    }
}
