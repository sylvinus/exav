//! One layout of a drawing as a [`Scene`], for `draw` to make pixels of.
//!
//! The geometry is what [`crate::dwg`] tessellates for the viewer's WebGL2
//! renderer, and the drawing rules are that renderer's (`ts/cad/renderer` in
//! @exav/viewer: draw order, ink against the ground, line weights, hatch
//! fading, clips, the paper of a layout, text layout). A scene unit is one
//! pixel of the picture, so the scene is drawn at a scale of 1.

use std::collections::HashMap;
use std::rc::Rc;

use kurbo::{Affine, Arc, BezPath, Cap, Join, PathEl, Point, Rect, Shape, Stroke};
use skrifa::instance::{LocationRef, Size};
use skrifa::outline::{DrawSettings, OutlinePen};
use skrifa::raw::TableProvider;
use skrifa::raw::tables::gpos::{PairPos, PositionSubtables};
use skrifa::{FontRef, GlyphId, MetadataProvider};

use crate::draw::scene::{
    Blend, Glyph, Gradient, NONE, Op, Outline, PackedPath, Paint, Rect32, Rule, Scene, Shading,
    Style,
};
use crate::draw::{Deadline, DrawLimits, Gap};
use crate::dwg::{
    Drawing, FILL_BYTES, FILL_EDGE, Face, Family, Metrics, STROKE_BYTES, TEXT_RECORD_BYTES,
    TrueTypeFace, baseline_offset, stroke_font,
};
use crate::dwg::{HAlign, VAlign};

/// Pixels per hundredth of a millimetre at 100% zoom: `PX_PER_HUNDREDTH_MM` of
/// the viewer's renderer.
const PX_PER_HUNDREDTH_MM: f64 = 0.0378;

/// The canvas line widths of a picture are measured against: the viewer's
/// `referenceCanvas` when it has none laid out.
pub const REFERENCE_CANVAS: (f64, f64) = (1024.0, 768.0);

/// Path elements one operation holds, so that a tile of a picture skips the
/// ones it does not touch.
const CHUNK: usize = 256;

/// The alpha values and flags of a vertex, as `scene.rs` of `dwg` packs them.
const FLAG_BACKGROUND: u32 = 1;
const FLAG_CONTRAST: u32 = 0x80;
const FLAG_SPACING: u32 = 0x7f;

/// A font file of one face, read when a character first needs it.
type Read = Box<dyn Fn() -> Option<Vec<u8>>>;

struct Font {
    /// The bundled face it is, or `None` for a fallback.
    face: Option<(Family, bool, bool)>,
    read: Read,
    data: Option<Option<Rc<Vec<u8>>>>,
}

/// The fonts text is drawn with. The faces of the drawing are those of
/// [`Fonts::add`]; a character a face lacks is drawn with another of them,
/// then with a [`Fonts::add_fallback`] file, then with the stroke font.
pub struct Fonts {
    fonts: Vec<Font>,
    /// The most bytes a font file or what a WOFF2 decodes to may have.
    max_bytes: u64,
    /// See [`Fonts::draw_blocks`].
    blocks: bool,
}

impl Fonts {
    pub fn new(max_bytes: u64) -> Self {
        Self {
            fonts: Vec::new(),
            max_bytes,
            blocks: false,
        }
    }

    /// Draws the block characters (U+2580 to U+259F) as filled rectangles,
    /// whatever the fonts hold: each in a cell as high as the line pitch of
    /// MTEXT and half as wide, which a space then takes too in a text that has
    /// one of them.
    pub fn draw_blocks(&mut self) {
        self.blocks = true;
    }

    /// The bundled face of a family, as an sfnt or a WOFF2 file. A variable
    /// file is given once for each weight.
    pub fn add(&mut self, family: Family, bold: bool, italic: bool, data: &'static [u8]) {
        self.fonts.push(Font {
            face: Some((family, bold, italic)),
            read: Box::new(move || Some(data.to_vec())),
            data: None,
        });
    }

    /// A file for the characters no bundled face has, read only for one.
    pub fn add_fallback(&mut self, read: impl Fn() -> Option<Vec<u8>> + 'static) {
        self.fonts.push(Font {
            face: None,
            read: Box::new(read),
            data: None,
        });
    }

    fn data(&mut self, index: usize) -> Option<Rc<Vec<u8>>> {
        let max = self.max_bytes;
        let font = self.fonts.get_mut(index)?;
        font.data
            .get_or_insert_with(|| {
                let bytes = (font.read)()?;
                let bytes = if bytes.starts_with(b"wOF2") {
                    exav_unpack::woff2::decode(&bytes, max).ok()?
                } else if bytes.len() as u64 <= max {
                    bytes
                } else {
                    return None;
                };
                Some(Rc::new(bytes))
            })
            .clone()
    }

    /// The faces to try for a character of `face`, in order.
    fn order(&self, face: TrueTypeFace) -> Vec<usize> {
        let mut bundled: Vec<(usize, (bool, bool, bool))> = self
            .fonts
            .iter()
            .enumerate()
            .filter_map(|(i, f)| {
                let (family, bold, italic) = f.face?;
                Some((
                    i,
                    (
                        family != face.family,
                        italic != face.italic,
                        bold != face.bold,
                    ),
                ))
            })
            .collect();
        bundled.sort_by_key(|&(_, key)| key);
        let fallbacks = self
            .fonts
            .iter()
            .enumerate()
            .filter(|(_, f)| f.face.is_none())
            .map(|(i, _)| i);
        bundled.iter().map(|&(i, _)| i).chain(fallbacks).collect()
    }
}

/// How a line weight follows the picture's size: the viewer's `lineweight`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Lineweight {
    /// As many pixels wide as on the viewer's screen.
    #[default]
    Screen,
    /// Grown with the picture.
    Scaled,
}

/// The part of a layout a picture shows, and how.
#[derive(Debug, Clone)]
pub struct Picture {
    pub width: u32,
    pub height: u32,
    /// The centre, in drawing units.
    pub center: [f64; 2],
    /// Drawing units a pixel.
    pub units: f64,
    /// What indexed colours and ink are chosen against.
    pub ground: [u8; 3],
    /// Whether the ground is opaque; a layout's paper is drawn only then.
    pub opaque: bool,
    pub lineweight: Lineweight,
    /// Layers shown or hidden apart from what the file says.
    pub layers: Vec<(String, bool)>,
}

/// A character drawn by no font: its picture is not complete.
#[derive(Debug, Default)]
pub struct Missing(pub Vec<char>);

const LISTED: usize = 16;

impl Missing {
    fn add(&mut self, c: char) {
        if self.0.len() < LISTED && !self.0.contains(&c) {
            self.0.push(c);
        }
    }
}

/// The name of a layer of `drawing` that `layers` has and it has not.
pub fn unknown_layer<'a>(drawing: &Drawing, layers: &'a [(String, bool)]) -> Option<&'a str> {
    layers
        .iter()
        .find(|(name, _)| !drawing.layers.iter().any(|l| l.name == *name))
        .map(|(name, _)| name.as_str())
}

/// What a picture of the whole drawing shows (`defaultRegion`): its extents
/// with the margin the viewer's fit leaves, as `[x, y, width, height]` in
/// drawing units, y up.
pub fn whole(drawing: &Drawing) -> [f64; 4] {
    let [min_x, min_y, max_x, max_y] = drawing.extents.map(f64::from);
    let (mut w, mut h) = (max_x - min_x, max_y - min_y);
    let longest = w.max(h);
    if !(longest > 0.0 && longest.is_finite()) {
        (w, h) = (1.0, 1.0);
    } else {
        (w, h) = (w.max(longest / 100.0), h.max(longest / 100.0));
    }
    let (width, height) = (w * 1.08, h * 1.08);
    [
        drawing.origin[0] + (min_x + max_x) / 2.0 - width / 2.0,
        drawing.origin[1] + (min_y + max_y) / 2.0 - height / 2.0,
        width,
        height,
    ]
}

/// What the drawing has that is not in the picture, as the viewer words it.
pub fn left_out(drawing: &Drawing) -> Vec<String> {
    let w = &drawing.warnings;
    let mut out = Vec::new();
    let mut say = |count: u32, what: &str| {
        if count > 0 {
            out.push(format!("{what}: {count}"));
        }
    };
    say(w.unknown_entities, "entities not drawn");
    say(w.missing_blocks, "inserts of a missing block");
    say(w.external_references, "content in files not read");
    say(w.scene_truncated, "entities left out at a limit");
    say(
        w.proxy_without_graphics,
        "custom entities saved without graphics",
    );
    say(w.depth_exceeded, "block references nested too deep");
    say(w.hatch_patterns_missing, "hatch patterns missing");
    say(w.hatch_patterns_truncated, "hatch patterns cut");
    out
}

/// The scene of `picture`. `drawing` must have been tessellated against
/// `picture.ground`.
pub fn scene(
    drawing: &Drawing,
    picture: &Picture,
    fonts: &mut Fonts,
    limits: &DrawLimits,
) -> (Scene<'static>, Missing) {
    let size = [picture.width as f32, picture.height as f32];
    let deadline = Deadline::after(limits.max_page_time);
    let mut b = Builder::new(Scene::new(size), drawing, picture, limits, deadline);
    b.paper();
    b.draw(fonts);
    let missing = std::mem::take(&mut b.missing);
    if !missing.0.is_empty() {
        b.scene.add_gap(Gap::Font);
    }
    (b.scene, missing)
}

fn f32_at(bytes: &[u8], at: usize) -> f64 {
    f64::from(f32::from_bits(u32_at(bytes, at)))
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    bytes
        .get(at..at + 4)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u32::from_le_bytes)
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    bytes
        .get(at..at + 2)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u16::from_le_bytes)
}

fn byte_at(bytes: &[u8], at: usize) -> u8 {
    bytes.get(at).copied().unwrap_or(0)
}

/// One thing of the drawing, by where it goes: `order` is the drawing's, `rank`
/// what the viewer's depth test makes of equal orders.
#[derive(Clone, Copy)]
struct Item {
    key: u64,
    at: u32,
}

const RANK_TEXT: u64 = 0;
const RANK_TRANSLUCENT_FILL: u64 = 1;
const RANK_TRANSLUCENT_STROKE: u64 = 2;
const RANK_STROKE: u64 = 3;
const RANK_FILL: u64 = 4;

fn luma([r, g, b]: [f64; 3]) -> f64 {
    0.2126 * r + 0.7152 * g + 0.0722 * b
}

/// Colour 7 flips so that it stays visible on the ground (`contrastFix`).
fn contrast_fix(rgb: [f64; 3], ground: f64, flags: u32) -> [f64; 3] {
    if flags & FLAG_CONTRAST == 0 {
        return rgb;
    }
    let l = luma(rgb);
    if ground > 0.5 && l > 0.93 {
        [0.0; 3]
    } else if ground <= 0.5 && l < 0.07 {
        [1.0; 3]
    } else {
        rgb
    }
}

/// Lines and text keep some contrast with the ground (`legible`).
fn legible(rgb: [f64; 3], ground: f64, flags: u32) -> [f64; 3] {
    let rgb = contrast_fix(rgb, ground, flags);
    let l = luma(rgb);
    if ground > 0.5 && l > 0.6 {
        rgb.map(|c| c * 0.6 / l)
    } else if ground <= 0.5 && l < 0.25 {
        rgb.map(|c| c + (1.0 - c) * (0.25 - l) / (1.0 - l))
    } else {
        rgb
    }
}

fn unit_rgb(rgba: u32) -> [f64; 3] {
    let [r, g, b, _] = rgba.to_le_bytes();
    [r, g, b].map(|c| f64::from(c) / 255.0)
}

fn bytes_rgb(rgb: [f64; 3], alpha: f64) -> [u8; 4] {
    let [r, g, b] = rgb.map(|c| (c * 255.0).round().clamp(0.0, 255.0) as u8);
    [r, g, b, (alpha * 255.0).round().clamp(0.0, 255.0) as u8]
}

/// A path being collected for one operation.
#[derive(Default)]
struct Batch {
    path: BezPath,
    bounds: Option<Rect>,
    last: Option<Point>,
}

impl Batch {
    fn cover(&mut self, r: Rect) {
        self.bounds = Some(self.bounds.map_or(r, |b| b.union(r)));
    }
}

/// What the operations of one run have in common.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Stroke { rgba: [u8; 4], width: u64 },
    Dots { rgba: [u8; 4] },
    Fill { rgba: [u8; 4] },
}

struct Builder<'d> {
    scene: Scene<'static>,
    drawing: &'d Drawing,
    picture: &'d Picture,
    limits: &'d DrawLimits,
    deadline: Deadline,
    /// Local coordinates of the drawing to pixels.
    to_pixels: Affine,
    view: Rect,
    ground_luma: f64,
    /// The scene's bytes, held to `max_scene_bytes`.
    held: u64,
    full: bool,
    paints: HashMap<[u8; 4], u32>,
    strokes: HashMap<u64, u32>,
    batch: Batch,
    kind: Option<(Kind, u64)>,
    /// Triangles whose corners differ in colour, not yet in an operation.
    shaded: Vec<([Point; 3], [[f32; 4]; 3])>,
    missing: Missing,
}

impl<'d> Builder<'d> {
    fn new(
        scene: Scene<'static>,
        drawing: &'d Drawing,
        picture: &'d Picture,
        limits: &'d DrawLimits,
        deadline: Deadline,
    ) -> Self {
        let (w, h) = (f64::from(picture.width), f64::from(picture.height));
        let local = [
            picture.center[0] - drawing.origin[0],
            picture.center[1] - drawing.origin[1],
        ];
        let k = 1.0 / picture.units;
        let to_pixels = Affine::new([
            k,
            0.0,
            0.0,
            -k,
            w / 2.0 - local[0] * k,
            h / 2.0 + local[1] * k,
        ]);
        let ground = picture.ground.map(|c| f64::from(c) / 255.0);
        Self {
            scene,
            drawing,
            picture,
            limits,
            deadline,
            to_pixels,
            view: Rect::new(0.0, 0.0, w, h),
            ground_luma: luma(ground),
            held: 0,
            full: false,
            paints: HashMap::new(),
            strokes: HashMap::new(),
            batch: Batch::default(),
            kind: None,
            shaded: Vec::new(),
            missing: Missing::default(),
        }
    }

    /// Whether there is room for `bytes` more of the scene.
    fn room(&mut self, bytes: u64) -> bool {
        self.held = self.held.saturating_add(bytes);
        if self
            .limits
            .max_scene_bytes
            .is_some_and(|max| self.held > max)
        {
            self.full = true;
            self.scene.add_gap(Gap::SceneSize);
        }
        !self.full
    }

    fn paint(&mut self, rgba: [u8; 4]) -> u32 {
        let paints = &mut self.scene.paints;
        *self.paints.entry(rgba).or_insert_with(|| {
            paints.push(Paint::Solid(rgba));
            u32::try_from(paints.len() - 1).unwrap_or(NONE)
        })
    }

    fn stroke_of(&mut self, width: u64) -> u32 {
        let strokes = &mut self.scene.strokes;
        *self.strokes.entry(width).or_insert_with(|| {
            strokes.push(
                Stroke::new(f64::from_bits(width))
                    .with_caps(Cap::Round)
                    .with_join(Join::Round),
            );
            u32::try_from(strokes.len() - 1).unwrap_or(NONE)
        })
    }

    fn style() -> Style {
        Style {
            blend: Blend::Normal,
            mask: NONE,
            layer: NONE,
        }
    }

    fn add_path(&mut self, path: BezPath) -> Option<u32> {
        let path = PackedPath::from(&path);
        let bytes = path.held_bytes() as u64 + 64;
        if !self.room(bytes) {
            return None;
        }
        self.scene.paths.push(path);
        u32::try_from(self.scene.paths.len() - 1).ok()
    }

    fn fill(&mut self, path: BezPath, bounds: Rect, paint: u32) {
        if let Some(path) = self.add_path(path) {
            self.scene.ops.push(Op::Fill {
                path,
                rule: Rule::NonZero,
                paint,
                to: Affine::IDENTITY.into(),
                bounds: Rect32::from(bounds),
                style: Self::style(),
            });
        }
    }

    fn fill_rect(&mut self, r: Rect, rgba: [u8; 4]) {
        let r = r.intersect(self.view);
        if r.area() > 0.0 {
            let paint = self.paint(rgba);
            self.fill(r.to_path(0.1), r, paint);
        }
    }

    /// Ends the run being collected.
    fn flush(&mut self) {
        let batch = std::mem::take(&mut self.batch);
        if let (Some((kind, _)), Some(bounds)) = (self.kind.take(), batch.bounds) {
            match kind {
                Kind::Fill { rgba } | Kind::Dots { rgba } => {
                    let paint = self.paint(rgba);
                    self.fill(batch.path, bounds, paint);
                }
                Kind::Stroke { rgba, width } => {
                    let paint = self.paint(rgba);
                    let stroke = self.stroke_of(width);
                    let half = f64::from_bits(width) / 2.0;
                    if let Some(path) = self.add_path(batch.path) {
                        self.scene.ops.push(Op::Stroke {
                            path,
                            stroke,
                            paint,
                            to: Affine::IDENTITY.into(),
                            bounds: Rect32::from(bounds.inflate(half, half)),
                            style: Self::style(),
                            adjust: false,
                        });
                    }
                }
            }
        }
        if !self.shaded.is_empty() {
            self.flush_shaded();
        }
    }

    /// Starts or goes on with a run of `kind`. `apart` keeps translucent runs of
    /// different orders apart.
    fn run(&mut self, kind: Kind, apart: u64) {
        if self.kind != Some((kind, apart))
            || self.batch.path.elements().len() >= CHUNK
            || !self.shaded.is_empty()
        {
            self.flush();
            self.kind = Some((kind, apart));
        }
    }

    fn flush_shaded(&mut self) {
        let triangles = std::mem::take(&mut self.shaded);
        let mut path = BezPath::new();
        let mut bounds: Option<Rect> = None;
        for (p, _) in &triangles {
            triangle(&mut path, *p);
            let r = Rect::from_points(p[0], p[1]).union_pt(p[2]);
            bounds = Some(bounds.map_or(r, |b| b.union(r)));
        }
        let Some(bounds) = bounds else { return };
        let bytes = (std::mem::size_of_val(triangles.as_slice())) as u64;
        if !self.room(bytes) {
            return;
        }
        self.scene
            .paints
            .push(Paint::Shading(Rc::new(Gouraud { triangles })));
        let paint = u32::try_from(self.scene.paints.len() - 1).unwrap_or(NONE);
        self.fill(path, bounds, paint);
    }

    /// A layout's paper on its surround, with a shadow (`drawPaper`).
    fn paper(&mut self) {
        let Some(p) = self.drawing.sheet.paper else {
            return;
        };
        if !self.picture.opaque {
            return;
        }
        let ground = self.picture.ground.map(|c| f64::from(c) / 255.0);
        let light = luma(ground) > 0.5;
        let shade = |k: f64| {
            let rgb = if light {
                ground.map(|c| c * k)
            } else {
                ground.map(|c| c + (1.0 - c) * (1.0 - k))
            };
            bytes_rgb(rgb, 1.0)
        };
        let o = self.drawing.origin;
        let a = self.to_pixels * Point::new(p[0] - o[0], p[1] - o[1]);
        let b = self.to_pixels * Point::new(p[2] - o[0], p[3] - o[1]);
        let paper = Rect::new(a.x.floor(), b.y.floor(), b.x.ceil(), a.y.ceil());
        let view = self.view;
        self.fill_rect(view, shade(0.88));
        let d = (view.width().min(view.height()) / 200.0).round().max(2.0);
        self.fill_rect(paper + kurbo::Vec2::new(d, d), shade(0.7));
        self.fill_rect(paper, bytes_rgb(ground, 1.0));
    }

    /// Which layers are drawn, by layer id.
    fn visible(&self) -> Vec<bool> {
        self.drawing
            .layers
            .iter()
            .map(|l| {
                self.picture
                    .layers
                    .iter()
                    .rev()
                    .find(|(name, _)| *name == l.name)
                    .map_or(!l.off && !l.frozen, |&(_, on)| on)
            })
            .collect()
    }

    fn draw(&mut self, fonts: &mut Fonts) {
        let d = self.drawing;
        let visible = self.visible();
        let shown = |attr: u32| {
            visible
                .get((attr & 0xffff) as usize)
                .copied()
                .unwrap_or(false)
        };
        let mut items = Vec::new();
        let strokes = d.strokes.as_chunks::<STROKE_BYTES>().0;
        let fills = d.fills.as_chunks::<{ FILL_BYTES * 3 }>().0;
        let texts = d.texts.as_chunks::<TEXT_RECORD_BYTES>().0;
        for (i, s) in strokes.iter().enumerate() {
            let (rgba, attr) = (u32_at(s, 16), u32_at(s, 20));
            if (attr >> 16) & 0xff == u32::from(FILL_EDGE) || !shown(attr) {
                continue;
            }
            let rank = if rgba >> 24 == 255 {
                RANK_STROKE
            } else {
                RANK_TRANSLUCENT_STROKE
            };
            items.push(Item {
                key: (u64::from(u32_at(s, 24)) << 3) | rank,
                at: i as u32,
            });
        }
        for (i, t) in fills.iter().enumerate() {
            let (rgba, attr) = (u32_at(t, 8), u32_at(t, 12));
            if !shown(attr) {
                continue;
            }
            let rank = if rgba >> 24 == 255 {
                RANK_FILL
            } else {
                RANK_TRANSLUCENT_FILL
            };
            items.push(Item {
                key: (u64::from(u32_at(t, 16)) << 3) | rank,
                at: i as u32,
            });
        }
        for (i, r) in texts.iter().enumerate() {
            if u16_at(r, 36) == 0 || byte_at(r, 45) == 1 || !shown(u32_at(r, 28)) {
                continue;
            }
            items.push(Item {
                key: (u64::from(u32_at(r, 40)) << 3) | RANK_TEXT,
                at: i as u32,
            });
        }
        // Stable: things of one order and rank keep the tessellator's order.
        items.sort_by_key(|i| i.key);

        let clips = clip_regions(&d.clips);
        let mut text = Text::new();
        let mut clipped = 0u16;
        for (n, item) in items.iter().enumerate() {
            if self.full || (n % 1024 == 0 && self.deadline.passed()) {
                if !self.full {
                    self.scene.add_gap(Gap::Time);
                }
                break;
            }
            let (order, rank) = (item.key >> 3, item.key & 7);
            let at = item.at as usize;
            let apart = if matches!(rank, RANK_STROKE | RANK_FILL) {
                0
            } else {
                order + 1
            };
            if rank == RANK_TEXT {
                self.flush();
                let Some(record) = texts.get(at) else {
                    continue;
                };
                let clip = u16_at(record, 46);
                if clip != clipped {
                    text.end(self);
                    if clipped != 0 {
                        self.scene.ops.push(Op::PopClip);
                    }
                    clipped = 0;
                    if clip != 0 {
                        let Some(path) = clips
                            .get(usize::from(clip) - 1)
                            .and_then(|corners| self.clip_path(corners))
                        else {
                            continue;
                        };
                        self.scene.ops.push(Op::PushClip {
                            path,
                            rule: Rule::NonZero,
                            to: Affine::IDENTITY.into(),
                        });
                        clipped = clip;
                    }
                }
                text.run(self, fonts, record);
                continue;
            }
            text.end(self);
            if clipped != 0 {
                self.scene.ops.push(Op::PopClip);
                clipped = 0;
            }
            if rank == RANK_STROKE || rank == RANK_TRANSLUCENT_STROKE {
                if let Some(s) = strokes.get(at) {
                    self.stroke(s, apart);
                }
            } else if let Some(t) = fills.get(at) {
                self.triangle(t, apart);
            }
        }
        self.flush();
        text.end(self);
        if clipped != 0 {
            self.scene.ops.push(Op::PopClip);
        }
    }

    fn clip_path(&mut self, corners: &[Point]) -> Option<u32> {
        let mut path = BezPath::new();
        for t in corners.as_chunks::<3>().0 {
            triangle(&mut path, t.map(|p| self.to_pixels * p));
        }
        self.add_path(path)
    }

    /// The width in pixels of a line of lineweight `weight`.
    fn width(&self, weight: u32) -> f64 {
        let d = self.drawing;
        let k = match self.picture.lineweight {
            Lineweight::Scaled => self.scale_factor(),
            Lineweight::Screen => 1.0,
        };
        let w = f64::from(weight);
        let show = d.sheet.lineweights;
        let paper_space = !d.layout.is_empty();
        let world = if show && paper_space && d.sheet.mm_per_unit > 0.0 {
            let paper = match self.picture.lineweight {
                Lineweight::Scaled => 1.0,
                Lineweight::Screen => 1.0 / self.scale_factor(),
            };
            0.01 * paper / d.sheet.mm_per_unit
        } else {
            0.0
        };
        let px = if world > 0.0 {
            w * world / self.picture.units
        } else if show {
            w * PX_PER_HUNDREDTH_MM * k
        } else {
            0.0
        };
        px.max(k)
    }

    /// How many times the pixels per unit of the picture are those of the
    /// reference canvas fitted to what it shows (`lineweightFactors`).
    fn scale_factor(&self) -> f64 {
        let w = f64::from(self.picture.width) * self.picture.units;
        let h = f64::from(self.picture.height) * self.picture.units;
        let fit = (w / REFERENCE_CANVAS.0).max(h / REFERENCE_CANVAS.1);
        fit / self.picture.units
    }

    fn stroke(&mut self, s: &[u8], apart: u64) {
        let a = self.to_pixels * Point::new(f32_at(s, 0), f32_at(s, 4));
        let b = self.to_pixels * Point::new(f32_at(s, 8), f32_at(s, 12));
        let (rgba, attr, bulge) = (u32_at(s, 16), u32_at(s, 20), f32_at(s, 28));
        let flags = attr >> 24;
        let width = self.width((attr >> 16) & 0xff);
        // The bulge's sign turns with the y axis; the sagitta does not.
        let sagitta = bulge.abs() * a.distance(b) / 2.0;
        let bounds = Rect::from_points(a, b).inflate(sagitta, sagitta);
        if !self
            .view
            .inflate(width, width)
            .overlaps(bounds.inflate(1.0, 1.0))
        {
            return;
        }
        let mut alpha = f64::from(rgba >> 24) / 255.0;
        // A hatch whose lines are closer than a pixel is faded to the tone
        // they average out to (`spacingFade`).
        let code = flags & FLAG_SPACING;
        if code != 0 {
            let spacing = (f64::from(code) / 5.0 - 9.0).exp2();
            alpha *= (spacing / self.picture.units).clamp(0.08, 1.0);
        }
        let rgb = legible(unit_rgb(rgba), self.ground_luma, flags);
        let rgba = bytes_rgb(rgb, alpha);
        if a.distance_squared(b) < 1e-12 {
            self.run(Kind::Dots { rgba }, apart);
            let dot = kurbo::Circle::new(a, width / 2.0);
            self.batch.cover(dot.bounding_box());
            self.batch.path.extend(dot.path_elements(0.05));
            return;
        }
        self.run(
            Kind::Stroke {
                rgba,
                width: width.to_bits(),
            },
            apart,
        );
        if !self
            .batch
            .last
            .is_some_and(|p| p.distance_squared(a) < 1e-12)
        {
            self.batch.path.move_to(a);
        }
        if bulge == 0.0 {
            self.batch.path.line_to(b);
        } else {
            arc_to(&mut self.batch.path, a, b, -bulge);
        }
        self.batch.last = Some(b);
        self.batch.cover(bounds);
    }

    fn triangle(&mut self, t: &[u8], apart: u64) {
        let mut p = [Point::ZERO; 3];
        let mut color = [0u32; 3];
        for ((p, color), v) in p
            .iter_mut()
            .zip(&mut color)
            .zip(t.as_chunks::<FILL_BYTES>().0)
        {
            *p = self.to_pixels * Point::new(f32_at(v, 0), f32_at(v, 4));
            *color = u32_at(v, 8);
        }
        let bounds = Rect::from_points(p[0], p[1]).union_pt(p[2]);
        if !self.view.overlaps(bounds) || (p[1] - p[0]).cross(p[2] - p[0]) == 0.0 {
            return;
        }
        let flags = u32_at(t, 12) >> 24;
        let ink = |rgba: u32| {
            // A wipeout paints the ground over what is under it.
            if flags & FLAG_BACKGROUND != 0 {
                let [r, g, b] = self.picture.ground;
                return [r, g, b, 255];
            }
            let rgb = contrast_fix(unit_rgb(rgba), self.ground_luma, flags);
            bytes_rgb(rgb, f64::from(rgba >> 24) / 255.0)
        };
        let [a, b, c] = color.map(ink);
        if a == b && b == c {
            self.run(Kind::Fill { rgba: a }, apart);
            triangle(&mut self.batch.path, p);
            self.batch.cover(bounds);
        } else {
            if self.kind.is_some() || self.shaded.len() >= CHUNK {
                self.flush();
            }
            self.shaded
                .push((p, [a, b, c].map(|c| c.map(|c| f32::from(c) / 255.0))));
        }
    }
}

/// The corners of each clip region.
fn clip_regions(bytes: &[u8]) -> Vec<Vec<Point>> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 4 <= bytes.len() {
        let corners = (u32_at(bytes, at) as usize)
            .saturating_mul(3)
            .min((bytes.len() - at - 4) / 8);
        at += 4;
        out.push(
            (0..corners)
                .map(|i| Point::new(f32_at(bytes, at + i * 8), f32_at(bytes, at + i * 8 + 4)))
                .collect(),
        );
        at += corners * 8;
    }
    out
}

/// A triangle added to a path, always turning the same way, so that the
/// non-zero rule unites triangles that touch.
fn triangle(path: &mut BezPath, [a, b, c]: [Point; 3]) {
    let (b, c) = if (b - a).cross(c - a) < 0.0 {
        (c, b)
    } else {
        (b, c)
    };
    path.move_to(a);
    path.line_to(b);
    path.line_to(c);
    path.close_path();
}

/// The arc from `a` to `b` whose sweep has `bulge` as the tangent of its
/// quarter.
fn arc_to(path: &mut BezPath, a: Point, b: Point, bulge: f64) {
    let chord = b - a;
    let len = chord.hypot();
    if len < 1e-9 || bulge.abs() < 1e-6 {
        path.line_to(b);
        return;
    }
    let s = len / 2.0;
    let h = bulge * s;
    let r = (s * s + h * h) / (2.0 * h);
    let normal = kurbo::Vec2::new(-chord.y, chord.x) / len;
    let centre = a.midpoint(b) + normal * (r - h);
    let start = (a - centre).atan2();
    let sweep = 4.0 * bulge.atan();
    let arc = Arc::new(centre, (r.abs(), r.abs()), start, sweep, 0.0);
    path.extend(arc.append_iter(0.1));
}

/// A colour a corner, blended across each triangle, as the GPU does.
struct Gouraud {
    triangles: Vec<([Point; 3], [[f32; 4]; 3])>,
}

impl Shading for Gouraud {
    fn clip(&self) -> Option<&BezPath> {
        None
    }

    fn gradient(&self, _: Deadline) -> Option<Gradient> {
        None
    }

    fn sample(
        &self,
        area: Rect,
        scale: f32,
        deadline: Deadline,
        pixel: &mut dyn FnMut([f32; 4]),
    ) -> (u32, u32, Affine) {
        let scale = f64::from(scale).max(1e-6);
        let area = area.expand();
        let w = (area.width() * scale)
            .ceil()
            .clamp(1.0, f64::from(u16::MAX)) as u32;
        let h = (area.height() * scale)
            .ceil()
            .clamp(1.0, f64::from(u16::MAX)) as u32;
        let mut grid = vec![[0f32; 4]; w as usize * h as usize];
        // How far a pixel's centre is inside the triangle that coloured it: the
        // one it is most inside wins, so that the edge of the fill has a colour
        // past the last centre inside.
        let mut inside = vec![f32::NEG_INFINITY; grid.len()];
        for (n, (p, colors)) in self.triangles.iter().enumerate() {
            if n % 64 == 0 && deadline.passed() {
                break;
            }
            let [a, b, c] = p.map(|p| Point::new((p.x - area.x0) * scale, (p.y - area.y0) * scale));
            let det = (b - a).cross(c - a);
            if det == 0.0 {
                continue;
            }
            let bounds = Rect::from_points(a, b).union_pt(c).inflate(1.0, 1.0);
            let span = |lo: f64, hi: f64, n: u32| {
                (lo.floor().max(0.0) as u32)..(hi.ceil().max(0.0) as u32).min(n)
            };
            for y in span(bounds.y0, bounds.y1, h) {
                for x in span(bounds.x0, bounds.x1, w) {
                    let at = Point::new(f64::from(x) + 0.5, f64::from(y) + 0.5);
                    let v = (at - a).cross(c - a) / det;
                    let t = (b - a).cross(at - a) / det;
                    let u = 1.0 - v - t;
                    let least = u.min(v).min(t) as f32;
                    let i = y as usize * w as usize + x as usize;
                    let (Some(best), Some(out)) = (inside.get_mut(i), grid.get_mut(i)) else {
                        continue;
                    };
                    if least.min(0.0) <= *best {
                        continue;
                    }
                    *best = least.min(0.0);
                    let weights = [u, v, t].map(|k| (k as f32).clamp(0.0, 1.0));
                    let sum: f32 = weights.iter().sum();
                    for (k, o) in out.iter_mut().enumerate() {
                        *o = colors
                            .iter()
                            .zip(weights)
                            .map(|(c, w)| c.get(k).copied().unwrap_or(0.0) * w)
                            .sum::<f32>()
                            / sum.max(f32::EPSILON);
                    }
                }
            }
        }
        for c in grid {
            pixel(c);
        }
        let to_scene = Affine::translate(area.origin().to_vec2()) * Affine::scale(1.0 / scale);
        (w, h, to_scene)
    }
}

/// A glyph's shape in thousandths of an em, y up.
struct Shape1000(BezPath);

impl Outline for Shape1000 {
    fn path(&self) -> BezPath {
        self.0.clone()
    }
}

struct Pen(BezPath);

impl OutlinePen for Pen {
    fn move_to(&mut self, x: f32, y: f32) {
        self.0.move_to((f64::from(x), f64::from(y)));
    }
    fn line_to(&mut self, x: f32, y: f32) {
        self.0.line_to((f64::from(x), f64::from(y)));
    }
    fn quad_to(&mut self, x0: f32, y0: f32, x: f32, y: f32) {
        self.0
            .quad_to((f64::from(x0), f64::from(y0)), (f64::from(x), f64::from(y)));
    }
    fn curve_to(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, x: f32, y: f32) {
        self.0.curve_to(
            (f64::from(x0), f64::from(y0)),
            (f64::from(x1), f64::from(y1)),
            (f64::from(x), f64::from(y)),
        );
    }
    fn close(&mut self) {
        self.0.close_path();
    }
}

/// A character of a face.
#[derive(Clone)]
enum Char {
    /// A glyph of the font at `font`: its number, its index in the scene's
    /// outlines (`None`: nothing to draw), its box and its advance, in ems.
    Glyph {
        font: usize,
        gid: GlyphId,
        outline: Option<(u32, Rect)>,
        advance: f64,
    },
    /// Lines of the stroke font, whose advance is in cap heights.
    Stroked,
    /// No font has it.
    None,
    /// A block character: see [`block`].
    Block(u8, Vec<[f64; 4]>),
    /// A space in a text of block characters.
    Space,
}

/// The cell of a block character, in cap heights: see [`Fonts::draw_blocks`].
const BLOCK_ADVANCE: f64 = 5.0 / 6.0;
const BLOCK_HEIGHT: f64 = 5.0 / 3.0;

/// The box, local to the drawing's origin, that the runs holding block
/// characters lie in. The drawing's extents have only a text's anchor.
#[cfg(all(feature = "qr", feature = "text-pdf"))]
#[doc(hidden)]
pub fn block_bounds(drawing: &Drawing) -> Option<[f64; 4]> {
    let mut bounds: Option<Rect> = None;
    for r in drawing.texts.as_chunks::<TEXT_RECORD_BYTES>().0 {
        let offset = u32_at(r, 32) as usize;
        let len = usize::from(u16_at(r, 36));
        let Some(text) = drawing
            .text_strings
            .get(offset..offset.saturating_add(len))
            .map(String::from_utf8_lossy)
            .filter(|t| t.chars().any(|c| block(c).is_some()))
        else {
            continue;
        };
        let origin = Point::new(f32_at(r, 0), f32_at(r, 4));
        let u = kurbo::Vec2::new(f32_at(r, 8), f32_at(r, 12));
        let v = kurbo::Vec2::new(f32_at(r, 16), f32_at(r, 20));
        let width = text.chars().count() as f64 * BLOCK_ADVANCE;
        // Where the run starts and ends along `u`, by its alignment.
        let (from, to) = match byte_at(r, 38) {
            0 => (0.0, width),
            2 => (-width, 0.0),
            _ => (-width, width),
        };
        // Any vertical alignment keeps the cells within this of the anchor.
        for (x, y) in [(from, -1.5), (from, 1.5), (to, -1.5), (to, 1.5)] {
            let p = origin + u * x + v * y;
            if p.is_finite() {
                let at = Rect::from_points(p, p);
                bounds = Some(bounds.map_or(at, |b| b.union(at)));
            }
        }
    }
    bounds.map(|b| [b.x0, b.y0, b.x1, b.y1])
}

/// What a block character (U+2580 to U+259F) fills: its ink in quarters, and
/// the rectangles `[x0, y0, x1, y1]` as parts of its cell, `y` up.
fn block(c: char) -> Option<(u8, Vec<[f64; 4]>)> {
    let code = u32::from(c);
    let eighth = |n: u32| f64::from(n) / 8.0;
    let part = |r: [f64; 4]| Some((4, vec![r]));
    match code {
        0x2580 => part([0.0, 0.5, 1.0, 1.0]),
        // Lower eighths, up to the full block.
        0x2581..=0x2588 => part([0.0, 0.0, 1.0, eighth(code - 0x2580)]),
        // Left eighths.
        0x2589..=0x258F => part([0.0, 0.0, eighth(0x2590 - code), 1.0]),
        0x2590 => part([0.5, 0.0, 1.0, 1.0]),
        // The three shades.
        0x2591..=0x2593 => Some(((code - 0x2590) as u8, vec![[0.0, 0.0, 1.0, 1.0]])),
        0x2594 => part([0.0, eighth(7), 1.0, 1.0]),
        0x2595 => part([eighth(7), 0.0, 1.0, 1.0]),
        0x2596..=0x259F => {
            // Upper left 1, upper right 2, lower left 4, lower right 8.
            const QUADRANTS: [u8; 10] = [4, 8, 1, 13, 9, 7, 11, 2, 6, 14];
            let mask = QUADRANTS.get((code - 0x2596) as usize).copied()?;
            let rects = (0..4)
                .filter(|q| mask & (1 << q) != 0)
                .map(|q| {
                    let x = f64::from(q % 2) / 2.0;
                    let y = if q < 2 { 0.5 } else { 0.0 };
                    [x, y, x + 0.5, y + 0.5]
                })
                .collect();
            Some((4, rects))
        }
        _ => None,
    }
}

/// The glyphs of the run of text operations being collected.
struct Text {
    chars: HashMap<(u8, char), Char>,
    outlines: HashMap<(usize, bool, u32), Option<(u32, Rect)>>,
    kerns: HashMap<(usize, u32, u32), f64>,
    /// The pair adjustments of each font, by lookup, read once.
    lookups: HashMap<usize, Vec<u16>>,
    start: u32,
    paint: Option<u32>,
    bounds: Option<Rect>,
}

/// One character placed: `pen` in cap heights.
struct Placed {
    c: char,
    found: Char,
    pen: f64,
}

impl Text {
    fn new() -> Self {
        Self {
            chars: HashMap::new(),
            outlines: HashMap::new(),
            kerns: HashMap::new(),
            lookups: HashMap::new(),
            start: 0,
            paint: None,
            bounds: None,
        }
    }

    /// Ends the run of glyphs, as one operation.
    fn end(&mut self, b: &mut Builder<'_>) {
        let end = u32::try_from(b.scene.glyphs.len()).unwrap_or(NONE);
        if let (Some(paint), Some(bounds)) = (self.paint.take(), self.bounds.take())
            && end > self.start
        {
            b.scene.ops.push(Op::Glyphs {
                start: self.start,
                end,
                to: Affine::IDENTITY.into(),
                stroke: NONE,
                bold: false,
                paint,
                bounds: Rect32::from(bounds),
                style: Builder::style(),
            });
        }
        self.start = end;
    }

    fn find(&mut self, b: &mut Builder<'_>, fonts: &mut Fonts, face: u8, c: char) -> Char {
        if let Some(found) = self.chars.get(&(face, c)) {
            return found.clone();
        }
        let wanted = TrueTypeFace {
            family: match face / 4 {
                1 => Family::Serif,
                2 => Family::Mono,
                _ => Family::Sans,
            },
            bold: face & 2 != 0,
            italic: face & 1 != 0,
        };
        let mut found = None;
        for index in fonts.order(wanted) {
            let Some(data) = fonts.data(index) else {
                continue;
            };
            let Ok(font) = FontRef::from_index(data.as_slice(), 0) else {
                continue;
            };
            let Some(gid) = font.charmap().map(c) else {
                continue;
            };
            let weight = if wanted.bold { 700.0 } else { 400.0 };
            let location = font.axes().location([("wght", weight)]);
            let location = LocationRef::from(&location);
            let advance = font
                .glyph_metrics(Size::new(1000.0), location)
                .advance_width(gid)
                .map_or(0.0, |w| f64::from(w) / 1000.0);
            let key = (index, wanted.bold, gid.to_u32());
            let outline = match self.outlines.get(&key) {
                Some(found) => *found,
                None => {
                    let mut pen = Pen(BezPath::new());
                    let drawn = font.outline_glyphs().get(gid).and_then(|g| {
                        g.draw(
                            DrawSettings::unhinted(Size::new(1000.0), location),
                            &mut pen,
                        )
                        .ok()
                    });
                    let outline = (drawn.is_some() && !pen.0.elements().is_empty()).then(|| {
                        let bounds = pen.0.bounding_box();
                        let bytes = std::mem::size_of_val(pen.0.elements()) as u64 + 64;
                        b.room(bytes).then(|| {
                            b.scene.outlines.push(Rc::new(Shape1000(pen.0)));
                            (
                                u32::try_from(b.scene.outlines.len() - 1).unwrap_or(NONE),
                                bounds,
                            )
                        })
                    });
                    let outline = outline.flatten();
                    self.outlines.insert(key, outline);
                    outline
                }
            };
            found = Some(Char::Glyph {
                font: index,
                gid,
                outline,
                advance,
            });
            break;
        }
        let found = found.unwrap_or_else(|| {
            if stroke_font::newstroke().has(c) {
                Char::Stroked
            } else {
                Char::None
            }
        });
        self.chars.insert((face, c), found.clone());
        found
    }

    /// The kerning between two glyphs of a font, in ems.
    fn kern(&mut self, fonts: &mut Fonts, font: usize, a: GlyphId, z: GlyphId) -> f64 {
        let key = (font, a.to_u32(), z.to_u32());
        if let Some(&k) = self.kerns.get(&key) {
            return k;
        }
        let k = fonts.data(font).map_or(0.0, |data| {
            let Ok(face) = FontRef::from_index(data.as_slice(), 0) else {
                return 0.0;
            };
            let lookups = self
                .lookups
                .entry(font)
                .or_insert_with(|| kern_lookups(&face));
            let upem = face.head().map_or(1000, |h| h.units_per_em()).max(1);
            f64::from(pair_advance(&face, lookups, a, z)) / f64::from(upem)
        });
        self.kerns.insert(key, k);
        k
    }

    /// Lays out one record and adds its glyphs.
    fn run(&mut self, b: &mut Builder<'_>, fonts: &mut Fonts, r: &[u8]) {
        let drawing = b.drawing;
        let offset = u32_at(r, 32) as usize;
        let len = usize::from(u16_at(r, 36));
        let Some(text) = drawing
            .text_strings
            .get(offset..offset.saturating_add(len))
            .map(String::from_utf8_lossy)
        else {
            return;
        };
        let origin = Point::new(f32_at(r, 0), f32_at(r, 4));
        let u = kurbo::Vec2::new(f32_at(r, 8), f32_at(r, 12));
        let v = kurbo::Vec2::new(f32_at(r, 16), f32_at(r, 20));
        if !(u.hypot() > 0.0 && v.hypot() > 0.0) {
            return;
        }
        let (rgba, attr) = (u32_at(r, 24), u32_at(r, 28));
        let face = byte_at(r, 44);
        let h_align = match byte_at(r, 38) {
            1 => HAlign::Center,
            2 => HAlign::Right,
            3 => HAlign::Aligned,
            4 => HAlign::Middle,
            5 => HAlign::Fit,
            _ => HAlign::Left,
        };
        let v_align = match byte_at(r, 39) {
            1 => VAlign::Bottom,
            2 => VAlign::Middle,
            3 => VAlign::Top,
            _ => VAlign::Baseline,
        };
        let family = match face / 4 {
            1 => Family::Serif,
            2 => Family::Mono,
            _ => Family::Sans,
        };
        let regular = Face::TrueType(TrueTypeFace {
            family,
            bold: false,
            italic: false,
        });
        let caps_per_em = 1.0 / Metrics::for_face(regular).cap_ratio();

        let mut placed = Vec::new();
        let mut pen = 0.0;
        let mut previous: Option<(usize, GlyphId)> = None;
        let blocks = fonts.blocks && text.chars().any(|c| block(c).is_some());
        // A control character has no shape; a tab is a space.
        let chars = text
            .chars()
            .map(|c| if c == '\t' { ' ' } else { c })
            .filter(|c| !c.is_control());
        for c in chars {
            if b.full {
                return;
            }
            let found = match block(c) {
                Some((quarters, rects)) if blocks => Char::Block(quarters, rects),
                _ if blocks && matches!(c, ' ' | '\u{a0}') => Char::Space,
                _ => self.find(b, fonts, face, c),
            };
            let advance = match &found {
                Char::Glyph {
                    font, gid, advance, ..
                } => {
                    if let Some((at, last)) = previous
                        && at == *font
                    {
                        pen += self.kern(fonts, at, last, *gid) * caps_per_em;
                    }
                    previous = Some((*font, *gid));
                    *advance * caps_per_em
                }
                Char::Stroked => {
                    previous = None;
                    f64::from(stroke_font::newstroke().advance(c))
                }
                // A frame as wide as a middling letter.
                Char::None => {
                    previous = None;
                    0.6 * caps_per_em
                }
                Char::Block(..) | Char::Space => {
                    previous = None;
                    BLOCK_ADVANCE
                }
            };
            placed.push(Placed { c, found, pen });
            pen += advance;
        }
        let width = pen;
        let dx = match h_align {
            HAlign::Center | HAlign::Middle | HAlign::Aligned | HAlign::Fit => -width / 2.0,
            HAlign::Right => -width,
            HAlign::Left => 0.0,
        };
        let dy = baseline_offset(h_align, v_align, regular);

        let ink = legible(unit_rgb(rgba), b.ground_luma, attr >> 24);
        let rgba = bytes_rgb(ink, f64::from(rgba >> 24) / 255.0);
        let paint = b.paint(rgba);
        if self.paint != Some(paint) {
            self.end(b);
            self.paint = Some(paint);
        }
        // Cap heights along `u` and `v` from the anchor, to pixels.
        let frame = b.to_pixels * Affine::new([u.x, u.y, v.x, v.y, origin.x, origin.y]);
        let cap_pixels = v.hypot() / b.picture.units;
        for Placed { c, found, pen } in placed {
            let at = Point::new(dx + pen, dy);
            match found {
                Char::Glyph {
                    outline: Some((outline, bounds)),
                    ..
                } => {
                    let to = frame
                        * Affine::translate(at.to_vec2())
                        * Affine::scale(caps_per_em / 1000.0);
                    let covered = to.transform_rect_bbox(bounds);
                    if !b.view.overlaps(covered) || !b.room(std::mem::size_of::<Glyph>() as u64) {
                        continue;
                    }
                    self.bounds = Some(self.bounds.map_or(covered, |r| r.union(covered)));
                    b.scene.glyphs.push(Glyph {
                        outline,
                        to: to.into(),
                        snap: false,
                    });
                }
                Char::Glyph { .. } => {}
                Char::Stroked => {
                    let mut path = BezPath::new();
                    if let Some(glyph) = stroke_font::newstroke().glyph(c) {
                        for line in glyph.polylines() {
                            for (i, p) in line.points().enumerate() {
                                let p = frame
                                    * Point::new(at.x + f64::from(p[0]), at.y + f64::from(p[1]));
                                if i == 0 {
                                    path.move_to(p);
                                } else {
                                    path.line_to(p);
                                }
                            }
                        }
                    }
                    self.strokes(b, path, paint, (cap_pixels / 11.0).max(1.0));
                }
                Char::None => {
                    b.missing.add(c);
                    let w = 0.6 * caps_per_em;
                    let mut path =
                        Rect::new(at.x + w * 0.1, at.y, at.x + w * 0.9, at.y + 1.0).to_path(0.1);
                    path.apply_affine(frame);
                    self.strokes(b, path, paint, 1.0);
                }
                Char::Block(quarters, rects) => {
                    let bottom = at.y - 1.0 / 3.0;
                    let mut path = BezPath::new();
                    for [x0, y0, x1, y1] in rects {
                        path.extend(
                            Rect::new(
                                at.x + x0 * BLOCK_ADVANCE,
                                bottom + y0 * BLOCK_HEIGHT,
                                at.x + x1 * BLOCK_ADVANCE,
                                bottom + y1 * BLOCK_HEIGHT,
                            )
                            .path_elements(0.1),
                        );
                    }
                    path.apply_affine(frame);
                    let bounds = path.bounding_box();
                    if b.view.overlaps(bounds) {
                        let alpha = f64::from(rgba[3]) * f64::from(quarters) / 4.0;
                        let paint = b.paint([rgba[0], rgba[1], rgba[2], alpha.round() as u8]);
                        self.end(b);
                        self.paint = Some(paint);
                        b.fill(path, bounds, paint);
                    }
                }
                Char::Space => {}
            }
        }
    }

    /// Lines drawn in the text's paint, in an operation of their own.
    fn strokes(&mut self, b: &mut Builder<'_>, path: BezPath, paint: u32, width: f64) {
        if path
            .elements()
            .iter()
            .all(|e| matches!(e, PathEl::ClosePath))
        {
            return;
        }
        let bounds = path.bounding_box().inflate(width, width);
        if !b.view.overlaps(bounds) {
            return;
        }
        self.end(b);
        self.paint = Some(paint);
        let stroke = b.stroke_of(width.to_bits());
        if let Some(path) = b.add_path(path) {
            b.scene.ops.push(Op::Stroke {
                path,
                stroke,
                paint,
                to: Affine::IDENTITY.into(),
                bounds: Rect32::from(bounds),
                style: Builder::style(),
                adjust: false,
            });
        }
    }
}

/// The lookups of the `kern` feature, each once.
fn kern_lookups(font: &FontRef<'_>) -> Vec<u16> {
    let mut out = Vec::new();
    let Ok(Ok(features)) = font.gpos().map(|g| g.feature_list()) else {
        return out;
    };
    for record in features.feature_records() {
        if record.feature_tag().to_be_bytes() != *b"kern" {
            continue;
        }
        if let Ok(feature) = record.feature(features.offset_data()) {
            out.extend(feature.lookup_list_indices().iter().map(|i| i.get()));
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// What the lookups add to the advance of `a` before `z`, in font units.
fn pair_advance(font: &FontRef<'_>, lookups: &[u16], a: GlyphId, z: GlyphId) -> i32 {
    let Ok(list) = font.gpos().and_then(|g| g.lookup_list()) else {
        return 0;
    };
    let mut sum = 0;
    for &index in lookups {
        let Ok(lookup) = list.lookups().get(usize::from(index)) else {
            continue;
        };
        let Ok(PositionSubtables::Pair(subtables)) = lookup.subtables() else {
            continue;
        };
        // The first subtable that has the pair wins.
        for subtable in subtables.iter().filter_map(Result::ok) {
            let found = match subtable {
                PairPos::Format1(t) => t
                    .coverage()
                    .ok()
                    .and_then(|c| c.get(a))
                    .and_then(|i| t.pair_sets().get(i as usize).ok())
                    .and_then(|set| {
                        set.pair_value_records()
                            .iter()
                            .filter_map(Result::ok)
                            .find(|r| GlyphId::from(r.second_glyph()) == z)
                            .map(|r| r.value_record1().x_advance().unwrap_or(0))
                    }),
                PairPos::Format2(t) => t.coverage().ok().and_then(|c| c.get(a)).and_then(|_| {
                    let (first, second) = (t.class_def1().ok()?, t.class_def2().ok()?);
                    let row = t.class1_records().get(first.get(a) as usize).ok()?;
                    let cell = row.class2_records().get(second.get(z) as usize).ok()?;
                    Some(cell.value_record1().x_advance().unwrap_or(0))
                }),
                _ => None,
            };
            if let Some(found) = found {
                sum += i32::from(found);
                break;
            }
        }
    }
    sum
}
