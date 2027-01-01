//! hayro's `Device`, written to a scene.

use std::collections::HashMap;
#[cfg(feature = "pdf")]
use std::collections::HashSet;
use std::ops::Range;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(feature = "pdf")]
use crate::hayro::font::{Character, FaceId, Mask, UNITS_PER_EM};
#[cfg(feature = "pdf")]
use crate::hayro::interpret::InkPass;
#[cfg(feature = "pdf")]
use crate::hayro::interpret::color::{
    Color,
    ink::{FIRST_SPOT, NO_INK, PROCESS_INKS},
};
use crate::hayro::interpret::encode::{EncodedShadingPattern, EncodedShadingType};
use crate::hayro::interpret::font::{Glyph as FontGlyph, GlyphRun, OutlineGlyph};
use crate::hayro::interpret::gradient::SvgGradientKind;
#[cfg(feature = "pdf")]
use crate::hayro::interpret::hayro_cmap::BfString;
use crate::hayro::interpret::hayro_cmap::WritingMode;
use crate::hayro::interpret::pattern::{Pattern, ShadingPattern};
use crate::hayro::interpret::{
    BlendMode, CacheKey, ClipPath, Device, DrawMode, DrawProps, FillRule, Image, ImageDrawProps,
    Keep, Marks, MaskType, PageMemory, Paint, Picture, PictureBounds, PictureError, RowSink,
    SoftMask, StopScope, StrokeProps,
};
#[cfg(feature = "pdf")]
use crate::hayro::syntax::object::Dict;
#[cfg(feature = "pdf")]
use crate::hayro::syntax::object::dict::keys::MCID;
use crate::hayro::syntax::xref::XRef;
#[cfg(feature = "pdf")]
use crate::pdf_model::Membership;
use kurbo::{Affine, BezPath, PathEl, Point, Rect, Shape, Stroke};

use super::inks::Finder;
#[cfg(feature = "pdf")]
use super::text::{Collector, Placed};
#[cfg(feature = "pdf")]
use crate::draw::Missing;
use crate::draw::reduce::Reducer;
#[cfg(feature = "pdf")]
use crate::draw::scene::Variant;
use crate::draw::scene::{
    Affine32, Blend, Gap, Glyph, Gradient, GradientKind, Layer, NONE, Op, Outline, PackedPath,
    Paint as ScenePaint, PictureSource, Pixels, Rule, Scene, Shading, SoftMask as SceneMask, Style,
    Tiling, Window,
};
use crate::draw::{Deadline, DrawLimits};

/// The black ink.
#[cfg(feature = "pdf")]
const BLACK: u8 = 3;

/// The pixels an em to make the picture of a glyph at, for text `to` puts on
/// the page: eight a point, which stays sharp to four times on a screen of two
/// pixels a point, between what small text needs and what thousands may take.
#[cfg(feature = "pdf")]
fn mask_size(to: Affine) -> u16 {
    let [_, _, c, d, _, _] = to.as_coeffs();
    let points = c.hypot(d) * f64::from(UNITS_PER_EM);
    ((points * 8.0).ceil().clamp(64.0, 512.0) as u16).next_power_of_two()
}

/// A glyph that came as a picture, drawn as a stencil.
#[cfg(feature = "pdf")]
struct GlyphPicture(Arc<Mask>);

#[cfg(feature = "pdf")]
impl PictureSource for GlyphPicture {
    fn size(&self) -> (u32, u32) {
        (u32::from(self.0.width), u32::from(self.0.height))
    }

    fn decode(
        &self,
        want: (u32, u32),
        window: Window,
        _: &DrawLimits,
        _: Deadline,
    ) -> Result<Pixels, Gap> {
        let from = self.size();
        let to = (want.0.clamp(1, from.0), want.1.clamp(1, from.1));
        let mut data = zeros(u64::from(to.0) * u64::from(to.1) * 4)?;
        let wide = to.0 as usize;
        let mut reducer = Reducer::new(from, to, 1).within(window);
        for row in self.0.alpha.chunks_exact(from.0 as usize) {
            reducer.push(row, &mut |y, row| {
                let out = data[y as usize * wide * 4..][..wide * 4]
                    .as_chunks_mut::<4>()
                    .0;
                for (pixel, &covered) in out.iter_mut().zip(row) {
                    *pixel = [covered; 4];
                }
            });
        }
        Ok(Pixels {
            width: to.0,
            height: to.1,
            data,
            opaque: false,
            gap: None,
            coarse: false,
        })
    }
}

/// Type 3 glyphs, tiling patterns and soft masks recorded one inside another.
/// Each calls this device again from inside the interpreter.
const MAX_NESTED: usize = 16;

/// What an element of a packed path takes, about.
const PACKED_ELEMENT: usize = 17;

/// What the paints and pictures of a scene were made from, to make them again
/// in inks. The lists go with the scene's own, index for index.
#[cfg(feature = "pdf")]
#[derive(Default)]
pub(super) struct Sources<'a> {
    paints: Vec<Source>,
    /// For a picture with colours of its own, it and the inks its overprint
    /// names.
    pictures: Vec<Option<(Rc<PdfPicture<'a>>, u64)>>,
    scenes: Vec<Sources<'a>>,
}

#[cfg(feature = "pdf")]
enum Source {
    Solid(Color),
    Shading(Box<ShadingPattern>),
    /// The inks an overprinting uncoloured pattern names.
    Tiling(u64),
}

#[cfg(feature = "pdf")]
impl Source {
    fn of(paint: &Paint<'_>) -> Self {
        match paint {
            Paint::Color(color) => Self::Solid(color.clone()),
            Paint::Pattern(pattern) => match pattern.as_ref() {
                Pattern::Shading(shading) => Self::Shading(Box::new(shading.clone())),
                Pattern::Tiling(_) => Self::Tiling(paint.marks().named),
            },
        }
    }

    fn named(&self) -> u64 {
        match self {
            Self::Solid(color) => color.marks().named,
            Self::Shading(shading) => shading.marks.named,
            Self::Tiling(named) => *named,
        }
    }
}

/// How an operation blended with `blend` is composited in a pass whose first ink
/// is `first`. `keeps` says that it leaves the pass's inks under it in place
/// (overprint).
#[cfg(feature = "pdf")]
fn blend_in_pass(blend: Blend, keeps: bool, first: u8) -> Blend {
    if keeps {
        return Blend::Keep;
    }
    let separable = !matches!(
        blend,
        Blend::Hue | Blend::Saturation | Blend::Color | Blend::Luminosity
    );
    match first {
        // Black takes the source's under Luminosity, else the backdrop's
        // (ISO 32000-2 11.3.5.3).
        BLACK if !separable && blend != Blend::Luminosity => Blend::Keep,
        BLACK if !separable => Blend::Normal,
        // 11.7.4.2: a spot ink blends Normal under a mode that is not
        // separable or does not keep white.
        FIRST_SPOT.. if !separable => Blend::Normal,
        FIRST_SPOT.. if matches!(blend, Blend::Difference | Blend::Exclusion) => Blend::Normal,
        _ => blend,
    }
}

/// About what one variant of `scene` and its cells holds.
#[cfg(feature = "pdf")]
pub(super) fn variant_bytes(scene: &Scene<'_>) -> u64 {
    let own = scene.ops.len() * size_of::<Op>()
        + scene.paints.len() * size_of::<ScenePaint<'_>>()
        + scene.pictures.len() * size_of::<PdfPicture<'_>>();
    let cells: u64 = scene.scenes.iter().map(variant_bytes).sum();
    cells.saturating_add(own as u64)
}

/// Gives `scene` and its pattern cells the variant each of `passes` draws.
#[cfg(feature = "pdf")]
pub(super) fn add_variants<'a>(
    scene: &mut Scene<'a>,
    mut sources: Sources<'a>,
    passes: &[Arc<InkPass>],
) {
    let masks: HashSet<u32> = scene.masks.iter().map(|mask| mask.scene).collect();
    let scenes = std::mem::take(&mut sources.scenes);
    for (at, (cell, sources)) in scene.scenes.iter_mut().zip(scenes).enumerate() {
        // A mask is computed in its own colours, whatever the page's inks.
        if !masks.contains(&(at as u32)) {
            add_variants(cell, sources, passes);
        }
    }
    scene.variants = passes
        .iter()
        .map(|pass| variant(scene, &sources, pass))
        .collect();
}

#[cfg(feature = "pdf")]
fn variant<'a>(scene: &Scene<'a>, sources: &Sources<'a>, pass: &Arc<InkPass>) -> Variant<'a> {
    let first = pass
        .inks
        .into_iter()
        .find(|&ink| ink != NO_INK)
        .unwrap_or(NO_INK);
    // Whether an operation whose overprint names `named` keeps the inks of
    // this pass. A spot with no pass of its own is in the process inks.
    let keeps = |named: u64| {
        let named = match named {
            u64::MAX => return false,
            _ if pass.spots.is_empty() && named & !PROCESS_INKS != 0 => named | PROCESS_INKS,
            _ => named,
        };
        first != NO_INK && named & (1 << first) == 0
    };
    let paint_keeps = |paint: u32| {
        let source = sources.paints.get(paint as usize);
        source.is_some_and(|source| keeps(source.named()))
    };
    let mut ops: Vec<Op> = scene
        .ops
        .iter()
        .map(|&op| {
            let mut op = op;
            match &mut op {
                Op::Fill { paint, style, .. }
                | Op::Stroke { paint, style, .. }
                | Op::Glyphs { paint, style, .. } => {
                    style.blend = blend_in_pass(style.blend, paint_keeps(*paint), first);
                }
                Op::Picture {
                    picture,
                    paint,
                    style,
                    ..
                } => {
                    let own = sources.pictures.get(*picture as usize);
                    let kept = match own.and_then(Option::as_ref) {
                        Some(&(_, named)) => keeps(named),
                        None => paint_keeps(*paint),
                    };
                    style.blend = blend_in_pass(style.blend, kept, first);
                }
                Op::PushGroup { blend, .. } => *blend = blend_in_pass(*blend, false, first),
                Op::InkGroup { open: true } => {
                    op = Op::PushGroup {
                        alpha: 1.0,
                        blend: Blend::Normal,
                        isolated: true,
                        knockout: false,
                        mask: NONE,
                    };
                }
                Op::InkGroup { open: false } => op = Op::PopGroup,
                _ => {}
            }
            op
        })
        .collect();
    drop_idle_groups(&scene.ops, &mut ops);
    let paints = sources
        .paints
        .iter()
        .zip(&scene.paints)
        .map(|(source, made)| match (source, made) {
            (Source::Solid(color), _) => ScenePaint::Solid(color.inked_rgba(pass).to_rgba8()),
            (Source::Shading(shading), _) => shading_paint(&shading.inked(pass)),
            (_, ScenePaint::Tiling(tiling)) => ScenePaint::Tiling(*tiling),
            // A tiling source has a tiling paint.
            _ => ScenePaint::Solid([0; 4]),
        })
        .collect();
    let pictures = scene
        .pictures
        .iter()
        .enumerate()
        .map(|(at, shared)| match sources.pictures.get(at) {
            Some(Some((own, _))) => {
                let picture = own.picture.inked(pass);
                Rc::new(PdfPicture {
                    key: picture.file_key(),
                    picture,
                    size: own.size,
                    keep: own.keep.clone(),
                    stored: own.stored,
                }) as Rc<dyn PictureSource + 'a>
            }
            _ => shared.clone(),
        })
        .collect();
    Variant {
        ops,
        paints,
        pictures,
    }
}

/// Leaves out the groups of `ops` that change nothing in this pass: isolated
/// ones with nothing to them but what blends or overprints inside, where
/// nothing inside does here. An element of a knockout group stays a group.
#[cfg(feature = "pdf")]
fn drop_idle_groups(recorded: &[Op], ops: &mut [Op]) {
    struct Open {
        start: usize,
        droppable: bool,
        /// Composited apart, which matters only to what blends inside.
        isolated: bool,
        blended: bool,
        knockout: bool,
    }
    let mut open: Vec<Open> = Vec::new();
    for (at, was) in recorded.iter().enumerate() {
        let blends = match ops.get(at) {
            Some(
                Op::Fill { style, .. }
                | Op::Stroke { style, .. }
                | Op::Glyphs { style, .. }
                | Op::Picture { style, .. },
            ) => style.blend != Blend::Normal,
            Some(Op::PushGroup { blend, .. }) => *blend != Blend::Normal,
            _ => false,
        };
        if blends && let Some(group) = open.last_mut() {
            group.blended = true;
        }
        let element = open.last().is_some_and(|group| group.knockout);
        match *was {
            Op::InkGroup { open: true } => open.push(Open {
                start: at,
                droppable: !element,
                isolated: true,
                blended: false,
                knockout: false,
            }),
            Op::PushGroup {
                alpha,
                isolated,
                knockout,
                mask,
                ..
            } => open.push(Open {
                start: at,
                // With the blend this pass gives it.
                droppable: !element
                    && !knockout
                    && alpha >= 1.0
                    && matches!(
                        ops.get(at),
                        Some(Op::PushGroup {
                            blend: Blend::Normal,
                            ..
                        })
                    )
                    && mask == NONE,
                isolated,
                blended: false,
                knockout,
            }),
            Op::InkGroup { open: false } | Op::PopGroup => {
                let Some(group) = open.pop() else {
                    continue;
                };
                if group.droppable && !(group.isolated && group.blended) {
                    for at in [group.start, at] {
                        if let Some(op) = ops.get_mut(at) {
                            *op = Op::Nop;
                        }
                    }
                }
                // What blends inside counts for the groups around it.
                if group.blended
                    && let Some(outer) = open.last_mut()
                {
                    outer.blended = true;
                }
            }
            _ => {}
        }
    }
}

fn shading_paint<'a>(shading: &ShadingPattern) -> ScenePaint<'a> {
    ScenePaint::Shading(Rc::new(PdfShading {
        encoded: shading.encode(),
        clip: shading.shading.clip_path.clone(),
    }))
}

/// One scene being recorded.
struct Builder<'a> {
    scene: Scene<'a>,
    #[cfg(feature = "pdf")]
    sources: Sources<'a>,
    /// Overprinting operations, so far.
    overprints: u64,
    outlines: HashMap<u128, (u32, Rect)>,
    pictures: HashMap<u128, (u32, (f32, f32))>,
    /// The pictures of glyphs among them, by where the mask is.
    #[cfg(feature = "pdf")]
    glyph_pictures: HashMap<usize, u32>,
    masks: HashMap<u128, u32>,
    /// By what they show and [`Paint::ink_key`].
    paints: HashMap<(u128, u128), u32>,
    /// The open groups.
    groups: Vec<Group>,
    /// Operations that blend, so far.
    blends: u64,
    layer: Layer,
    /// Where each path is, by [`PackedPath::digest`].
    interned: HashMap<u64, u32>,
}

/// A form being read, and what the scene held before it.
struct OpenForm {
    key: u128,
    ops: usize,
    strokes: usize,
}

/// The operations of a form kept once: fewer are not worth it, and more are
/// painted in one go, past the points where a drawing is split.
const REPEATED_MIN: usize = 8;
const REPEATED_MAX: usize = 4096;

/// Whether `ops` may be painted again elsewhere: fills and strokes in solid
/// colours and one layer, with no mask and no blend mode.
fn repeatable(scene: &Scene<'_>, ops: &[Op]) -> bool {
    let mut layer = None;
    ops.iter().all(|op| match *op {
        Op::Fill { paint, style, .. } | Op::Stroke { paint, style, .. } => {
            matches!(scene.paints.get(paint as usize), Some(ScenePaint::Solid(_)))
                && style.mask == NONE
                && style.blend == Blend::Normal
                && *layer.get_or_insert(style.layer) == style.layer
        }
        _ => false,
    })
}

/// The transform that takes the operations `first` to those from `at` on, when
/// these draw the same, elsewhere.
fn moved(scene: &Scene<'_>, first: Range<usize>, at: usize) -> Option<Affine> {
    let (then, now) = (scene.ops.get(first)?, scene.ops.get(at..)?);
    if then.len() != now.len() {
        return None;
    }
    let mut by = None;
    let same = then.iter().zip(now).all(|pair| {
        let (from, to) = match pair {
            (
                &Op::Fill {
                    path,
                    rule,
                    paint,
                    to,
                    style,
                    ..
                },
                &Op::Fill {
                    path: path2,
                    rule: rule2,
                    paint: paint2,
                    to: to2,
                    style: style2,
                    ..
                },
            ) if (path, rule, paint) == (path2, rule2, paint2) && style == style2 => (to, to2),
            (
                &Op::Stroke {
                    path,
                    stroke,
                    paint,
                    to,
                    style,
                    ..
                },
                &Op::Stroke {
                    path: path2,
                    stroke: stroke2,
                    paint: paint2,
                    to: to2,
                    style: style2,
                    ..
                },
            ) if (path, paint) == (path2, paint2)
                && style == style2
                && scene.strokes.get(stroke as usize) == scene.strokes.get(stroke2 as usize) =>
            {
                (to, to2)
            }
            _ => return false,
        };
        let (from, to) = (from.get(), to.get());
        if by.is_none() && from.determinant().abs() > 1e-12 {
            by = Some(to * from.inverse());
        }
        by.is_some_and(|by| near_enough(by * from, to))
    });
    by.filter(|_| same)
}

/// Whether two transforms put a path in the same place, to what `f32` keeps of
/// them: a hundredth of a point for where it is.
fn near_enough(a: Affine, b: Affine) -> bool {
    let (a, b) = (a.as_coeffs(), b.as_coeffs());
    let linear = a[..4]
        .iter()
        .zip(&b[..4])
        .all(|(x, y)| (x - y).abs() <= 1e-5 * x.abs().max(1.0));
    linear
        && a[4..]
            .iter()
            .zip(&b[4..])
            .all(|(x, y)| (x - y).abs() <= 0.01)
}

enum Group {
    /// Changes nothing: not recorded.
    Left,
    /// Changes nothing unless it is isolated and something inside blends, or it
    /// is an element of a knockout group and holds more than one thing.
    Plain {
        at: usize,
        /// [`Builder::blends`] before it, when it is isolated.
        blends: Option<u64>,
        /// [`Builder::overprints`] before it.
        overprints: u64,
        element: bool,
    },
    Recorded {
        knockout: bool,
    },
}

impl Builder<'_> {
    fn new(size: [f32; 2]) -> Self {
        let mut scene = Scene::new(size);
        scene.faint_thin_strokes = true;
        Self {
            scene,
            #[cfg(feature = "pdf")]
            sources: Sources::default(),
            overprints: 0,
            outlines: HashMap::new(),
            pictures: HashMap::new(),
            #[cfg(feature = "pdf")]
            glyph_pictures: HashMap::new(),
            masks: HashMap::new(),
            paints: HashMap::new(),
            groups: Vec::new(),
            blends: 0,
            layer: Layer::default(),
            interned: HashMap::new(),
        }
    }
}

#[doc(hidden)]
pub struct Recorder<'a, 'l> {
    stack: Vec<Builder<'a>>,
    limits: &'l DrawLimits,
    xref: &'a XRef<'a>,
    /// Bytes the scenes hold.
    pub(super) bytes: u64,
    /// `max_scene_bytes`: `bytes`, and what the interpreter holds.
    memory: Arc<PageMemory>,
    /// Set when `max_scene_bytes` is reached; the interpreter stops on it.
    full: Arc<AtomicBool>,
    /// Where each character of the page's `missing` is.
    #[cfg(feature = "pdf")]
    lacked: HashMap<Character, usize>,
    type3: usize,
    /// The forms begun; `None` for one of a scene under the page's.
    open_forms: Vec<Option<OpenForm>>,
    /// The operations of the page each form was last recorded as.
    forms: HashMap<u128, (u32, u32)>,
    /// Set when the page's text is asked for.
    #[cfg(feature = "pdf")]
    pub(super) text: Option<Collector>,
    /// The marked content ids of the sequences open, the innermost last.
    #[cfg(feature = "pdf")]
    mcids: Vec<Option<i64>>,
    /// See [`Recorder::for_search`].
    for_search: bool,
    /// The strokes being recorded have their edges put on whole pixels.
    pub(super) adjust: bool,
    /// Told what is drawn where, while the page is read for its inks.
    pub(super) finder: Option<Box<Finder>>,
    /// Where the pictures recorded keep what their codec gives.
    keep: Option<Keep>,
    /// Past it, nothing more is recorded and the page says [`Gap::Time`].
    deadline: Deadline,
    late: AtomicBool,
}

impl<'a, 'l> Recorder<'a, 'l> {
    #[doc(hidden)]
    pub fn new(
        size: [f32; 2],
        limits: &'l DrawLimits,
        xref: &'a XRef<'a>,
        full: Arc<AtomicBool>,
    ) -> Self {
        Self {
            stack: vec![Builder::new(size)],
            limits,
            xref,
            bytes: 0,
            memory: PageMemory::new(limits.max_scene_bytes),
            full,
            #[cfg(feature = "pdf")]
            lacked: HashMap::new(),
            type3: 0,
            open_forms: Vec::new(),
            forms: HashMap::new(),
            #[cfg(feature = "pdf")]
            text: None,
            #[cfg(feature = "pdf")]
            mcids: Vec::new(),
            for_search: false,
            adjust: false,
            finder: None,
            keep: None,
            deadline: Deadline::after(None),
            late: AtomicBool::new(false),
        }
    }

    /// Keeps what the decoders of pictures give, for drawing at another size.
    #[cfg(feature = "pdf")]
    pub(super) fn keep_pictures(&mut self, keep: Keep) {
        self.keep = Some(keep);
    }

    /// Records the page to be searched for codes, and nothing past `deadline`.
    /// A stored picture that does not open leaves no gap: it is read, and what
    /// is wrong with it said, as an object of the file.
    #[cfg(all(feature = "qr", feature = "text-pdf"))]
    #[doc(hidden)]
    pub fn for_search(&mut self, deadline: Deadline) {
        self.for_search = true;
        self.deadline = deadline;
    }

    /// What the interpreter of the page is to be given.
    #[doc(hidden)]
    pub fn memory(&self) -> Arc<PageMemory> {
        self.memory.clone()
    }

    #[cfg(all(feature = "qr", feature = "text-pdf"))]
    #[doc(hidden)]
    pub fn finish(self) -> Scene<'a> {
        self.page().scene
    }

    /// The scene, and what [`add_variants`] takes.
    #[cfg(feature = "pdf")]
    pub(super) fn finish_inkable(self) -> (Scene<'a>, Sources<'a>) {
        let page = self.page();
        (page.scene, page.sources)
    }

    fn page(mut self) -> Builder<'a> {
        if self.late.load(Ordering::Relaxed) {
            self.gap(Gap::Time);
        }
        if self.memory.is_refused() {
            self.gap(Gap::SceneSize);
        }
        let mut page = self.stack.swap_remove(0);
        trim(&mut page.scene);
        page.scene.bytes = self.bytes;
        page
    }

    fn top(&mut self) -> &mut Builder<'a> {
        self.stack.last_mut().expect("the page's builder stays")
    }

    /// What is recorded from here on is of the page's annotations.
    #[cfg(feature = "pdf")]
    pub(super) fn start_annotations(&mut self) {
        let scene = &mut self.stack[0].scene;
        scene.annotations = Some(scene.ops.len());
    }

    pub(super) fn gap(&mut self, gap: Gap) {
        // The page's scene holds the gaps of all of them.
        self.stack[0].scene.add_gap(gap);
    }

    fn done(&self) -> bool {
        if self.full.load(Ordering::Relaxed) {
            return true;
        }
        if !self.deadline.passed() {
            return false;
        }
        self.late.store(true, Ordering::Relaxed);
        self.full.store(true, Ordering::Relaxed);
        true
    }

    /// Counts what is built for the page against the scene's limit. `false`:
    /// it is over.
    #[cfg(feature = "pdf")]
    pub(super) fn charge(&mut self, bytes: usize) -> bool {
        self.count(bytes);
        !self.done()
    }

    /// The bytes the scene's limit has left.
    pub(super) fn room(&self) -> u64 {
        self.memory.max().saturating_sub(self.memory.used())
    }

    /// Whether a copy of about `bytes` may be made: else the scene is over.
    fn admits(&mut self, bytes: usize) -> bool {
        if bytes as u64 > self.room() {
            self.count(bytes);
        }
        !self.done()
    }

    /// The text of a run of glyphs of the page itself.
    #[cfg(feature = "pdf")]
    fn collect(&mut self, run: &GlyphRun<'_, 'a>, props: &DrawProps<'a>) {
        if self.text.is_none() || self.stack.len() > 1 || self.type3 > 0 {
            return;
        }
        let vertical = run.writing_mode() == WritingMode::Vertical;
        let layer = self.stack[0].layer.clone();
        let mcid = self.mcids.last().copied().flatten();
        let [width, height] = self.stack[0].scene.size.map(f64::from);
        let page = Rect::new(0.0, 0.0, width, height);
        for glyph in run.glyphs() {
            let text = match glyph.as_unicode() {
                Some(BfString::Char(c)) => c.to_string(),
                Some(BfString::String(s)) => s,
                None => {
                    if let Some(collector) = &mut self.text {
                        collector.unmapped += 1;
                    }
                    continue;
                }
            };
            let m = props.transform * glyph.transform();
            let advance = f64::from(glyph.advance());
            let origin = m * Point::ZERO;
            // Vertical text goes down the middle of the glyph's square.
            let (start, end, up) = if vertical {
                (
                    m * Point::new(500.0, 880.0),
                    m * Point::new(500.0, 880.0 + advance),
                    m * Point::new(1000.0, 0.0) - origin,
                )
            } else {
                (
                    origin,
                    m * Point::new(advance, 0.0),
                    m * Point::new(0.0, 1000.0) - origin,
                )
            };
            // What lies wholly off the page is not its text.
            let em = up.hypot();
            let reach = Rect::from_points(start, end).inflate(em, em);
            if reach.x1 < page.x0 || reach.x0 > page.x1 || reach.y1 < page.y0 || reach.y0 > page.y1
            {
                continue;
            }
            let Some(collector) = &mut self.text else {
                return;
            };
            let held = collector.add(Placed {
                text: &text,
                start,
                end,
                up,
                vertical,
                layer: &layer,
                mcid,
            });
            self.count(held);
            if self.done() {
                return;
            }
        }
    }

    fn count(&mut self, bytes: usize) {
        self.bytes = self.bytes.saturating_add(bytes as u64);
        if !self.memory.add(bytes as u64) {
            self.full.store(true, Ordering::Relaxed);
            self.gap(Gap::SceneSize);
        }
    }

    fn push(&mut self, op: Op) {
        if !self.done() {
            let grown = grow(&mut self.top().scene.ops, op);
            self.count(grown);
        }
    }

    fn path(&mut self, path: &BezPath) -> u32 {
        // A long path is not copied where the copy has no room. The index is of
        // no use once nothing more is recorded.
        let copy = path.elements().len() * PACKED_ELEMENT;
        if copy > 1 << 20 && !self.admits(copy) {
            return 0;
        }
        let packed = PackedPath::from(path);
        let held = packed.held_bytes();
        let top = self.top();
        let paths = &mut top.scene.paths;
        // A path filled and then stroked is one path, and so is one drawn or
        // clipped with again.
        if paths.last() == Some(&packed) {
            return (paths.len() - 1) as u32;
        }
        let digest = packed.digest();
        if let Some(&at) = top.interned.get(&digest)
            && paths.get(at as usize) == Some(&packed)
        {
            return at;
        }
        let grown = grow(paths, packed);
        let at = (paths.len() - 1) as u32;
        let before = top.interned.capacity();
        top.interned.insert(digest, at);
        // Held while the page is read, not by its scene.
        let index = (top.interned.capacity() - before) * size_of::<(u64, u32)>();
        self.memory.add(index as u64);
        self.count(held + grown);
        at
    }

    /// Ends the form that `begin_form` marked: where it is drawn as before,
    /// moved, its operations are one [`Op::Repeat`].
    fn close_form(&mut self, open: OpenForm) {
        let top = &mut self.stack[0];
        let at = open.ops;
        let block = top.scene.ops.get(at..).unwrap_or_default();
        if !(REPEATED_MIN..=REPEATED_MAX).contains(&block.len()) {
            return;
        }
        if let Some(&(start, end)) = self.forms.get(&open.key)
            && let Some(by) = moved(&top.scene, start as usize..end as usize, at)
        {
            top.scene.ops.truncate(at);
            top.scene.strokes.truncate(open.strokes);
            self.push(Op::Repeat {
                start,
                end,
                by: Affine32::from(by),
            });
        } else if repeatable(&top.scene, block) {
            let end = top.scene.ops.len();
            self.forms.insert(open.key, (at as u32, end as u32));
        }
    }

    fn layer(&mut self) -> u32 {
        let top = self.top();
        if top.layer == Layer::default() {
            return NONE;
        }
        // Most often the last one.
        if let Some(at) = top.scene.layers.iter().rposition(|l| *l == top.layer) {
            return at as u32;
        }
        let layer = top.layer.clone();
        #[cfg(not(feature = "pdf"))]
        self.count(size_of::<Layer>());
        #[cfg(feature = "pdf")]
        {
            let rules: usize = layer.within.iter().map(|m| m.size()).sum();
            self.count(size_of::<Layer>() + rules * size_of::<Membership>());
        }
        let layers = &mut self.top().scene.layers;
        layers.push(layer);
        (layers.len() - 1) as u32
    }

    /// Records a scene of its own, and returns its index in the current one.
    fn sub_scene(&mut self, record: impl FnOnce(&mut Self)) -> Option<u32> {
        if self.stack.len() + self.type3 >= MAX_NESTED {
            self.gap(Gap::Skipped);
            return None;
        }
        let size = self.stack[0].scene.size;
        self.stack.push(Builder::new(size));
        let outer = self.finder.as_mut().map(|finder| finder.enter());
        record(self);
        let mut made = self.stack.pop()?;
        trim(&mut made.scene);
        let top = self.top();
        top.scene.scenes.push(made.scene);
        #[cfg(feature = "pdf")]
        top.sources.scenes.push(made.sources);
        let at = (top.scene.scenes.len() - 1) as u32;
        if let (Some(finder), Some(outer)) = (&mut self.finder, outer) {
            finder.leave(outer, at);
        }
        Some(at)
    }

    /// Tells the finder of something drawn in `paint` within `bounds`.
    fn find(&mut self, bounds: Rect, paint: &Paint<'a>, at: u32, style: Style) {
        let Some(finder) = &mut self.finder else {
            return;
        };
        let mut marks = paint.marks();
        let (opacity, cell) = match paint {
            Paint::Color(color) => {
                let [r, g, b, a] = color.to_rgba().to_rgba8();
                // Paper holds no ink.
                if [r, g, b] == [255; 3] {
                    marks.under = 0;
                }
                (f32::from(a) / 255.0, None)
            }
            Paint::Pattern(pattern) => match pattern.as_ref() {
                Pattern::Shading(shading) => (shading.opacity, None),
                Pattern::Tiling(tiling) => {
                    let scenes = &self.stack.last().expect("the page's builder stays").scene;
                    let cell = match scenes.paints.get(at as usize) {
                        Some(ScenePaint::Tiling(tiling)) => Some(tiling.cell),
                        _ => None,
                    };
                    (tiling.opacity, cell)
                }
            },
        };
        let see_through = opacity < 1.0 || style.blend != Blend::Normal || style.mask != NONE;
        finder.mark(bounds, marks, see_through, cell);
    }

    fn mask(&mut self, mask: Option<&SoftMask<'a>>) -> u32 {
        let Some(mask) = mask else {
            return NONE;
        };
        let key = mask.cache_key();
        if let Some(&at) = self.top().masks.get(&key) {
            return at;
        }
        let Some(scene) = self.sub_scene(|recorder| mask.interpret(recorder)) else {
            return NONE;
        };
        let transfer = mask.transfer_function().map(|function| {
            let mut table: Box<[u8; 256]> = Box::new(std::array::from_fn(|i| i as u8));
            function.apply_to(table.as_mut_slice());
            table
        });
        let made = SceneMask {
            scene,
            luminosity: mask.mask_type() == MaskType::Luminosity,
            background: mask.background_color().to_rgba().to_rgba8(),
            transfer,
        };
        self.count(size_of::<SceneMask>() + 256);
        let top = self.top();
        top.scene.masks.push(made);
        let at = (top.scene.masks.len() - 1) as u32;
        top.masks.insert(key, at);
        at
    }

    fn style(&mut self, blend: BlendMode, mask: Option<&SoftMask<'a>>, marks: Marks) -> Style {
        let mut blend = blend_of(blend);
        // A search reads the page as seen, where kept ink stays dark.
        if self.for_search && marks.keep && blend == Blend::Normal {
            blend = Blend::Darken;
        }
        if marks.named != u64::MAX {
            self.top().overprints += 1;
        }
        if blend != Blend::Normal {
            self.top().blends += 1;
        }
        Style {
            blend,
            mask: self.mask(mask),
            layer: self.layer(),
        }
    }

    fn paint(&mut self, paint: &Paint<'a>) -> Option<u32> {
        let key = (paint.cache_key(), paint.ink_key());
        if let Some(&at) = self.top().paints.get(&key) {
            return Some(at);
        }
        let made = match paint {
            Paint::Color(color) => ScenePaint::Solid(color.to_rgba().to_rgba8()),
            Paint::Pattern(pattern) => match pattern.as_ref() {
                Pattern::Shading(shading) => {
                    if let Some(clip) = &shading.shading.clip_path {
                        self.count(size_of_val(clip.elements()));
                    }
                    self.count(size_of::<PdfShading>());
                    shading_paint(shading)
                }
                Pattern::Tiling(tiling) => {
                    let (grow, sx, sy) =
                        cell_scale(tiling.matrix, tiling.bbox, tiling.x_step, tiling.y_step);
                    let cell = self.sub_scene(|recorder| {
                        if tiling.interpret(recorder, grow).is_none() {
                            recorder.gap(Gap::Skipped);
                        }
                    })?;
                    ScenePaint::Tiling(Tiling {
                        cell,
                        bbox: grow.transform_rect_bbox(tiling.bbox),
                        step: [tiling.x_step * sx, tiling.y_step * sy],
                        matrix: tiling.matrix * grow.inverse(),
                        opacity: tiling.opacity,
                    })
                }
            },
        };
        self.count(size_of::<ScenePaint<'_>>());
        #[cfg(feature = "pdf")]
        {
            self.count(size_of::<Source>());
            self.top().sources.paints.push(Source::of(paint));
        }
        let top = self.top();
        top.scene.paints.push(made);
        let at = (top.scene.paints.len() - 1) as u32;
        top.paints.insert(key, at);
        Some(at)
    }

    fn stroke(&mut self, props: &StrokeProps) -> u32 {
        // Kept here, and copied twice to be drawn.
        let dashes = props.dash_array.len() * 3 * size_of::<f64>();
        if !self.admits(dashes) {
            return 0;
        }
        let stroke = Stroke {
            width: f64::from(props.line_width),
            join: props.line_join,
            miter_limit: f64::from(props.miter_limit),
            start_cap: props.line_cap,
            end_cap: props.line_cap,
            dash_pattern: props.dash_array.iter().map(|&n| f64::from(n)).collect(),
            dash_offset: f64::from(props.dash_offset),
        };
        let strokes = &mut self.top().scene.strokes;
        // Most often that of the path before.
        if strokes.last() == Some(&stroke) {
            return (strokes.len() - 1) as u32;
        }
        let grown = grow(strokes, stroke);
        let at = (strokes.len() - 1) as u32;
        self.count(grown + dashes);
        at
    }

    fn glyphs(
        &mut self,
        run: &GlyphRun<'_, 'a>,
        props: &DrawProps<'a>,
        stroke: Option<&StrokeProps>,
        filled: bool,
    ) {
        let snap = run.writing_mode() == WritingMode::Horizontal;
        // A stroke's width is in the space of the run; a filled glyph goes
        // straight to the scene.
        let (to, under) = match stroke {
            Some(_) => (props.transform, Affine::IDENTITY),
            None => (Affine::IDENTITY, props.transform),
        };
        let start = self.top().scene.glyphs.len() as u32;
        let mut bounds: Option<Rect> = None;
        #[cfg(feature = "pdf")]
        let mut pictured = Vec::new();
        for glyph in run.glyphs() {
            if self.done() {
                break;
            }
            let FontGlyph::Outline(outline) = &**glyph else {
                continue;
            };
            #[cfg(feature = "pdf")]
            {
                if let Some(file) = outline.wanted() {
                    self.want(file);
                }
                if let Some(character) = outline.character() {
                    let em = mask_size(to * under * glyph.transform());
                    if outline.mask().is_none_or(|m| m.em < em) {
                        self.lack(character, em);
                    }
                }
                if let Some(mask) = outline.mask() {
                    // Under a fill, a stroke of a picture would only thicken it.
                    if !filled {
                        pictured.push((mask.clone(), to * under * glyph.transform()));
                    }
                    continue;
                }
            }
            let (at, shape) = self.outline(outline);
            if shape.is_zero_area() {
                continue;
            }
            let full = under * glyph.transform();
            let covers = (to * full).transform_rect_bbox(shape);
            bounds = Some(bounds.map_or(covers, |b| b.union(covers)));
            let grown = grow(
                &mut self.top().scene.glyphs,
                Glyph {
                    outline: at,
                    to: full.into(),
                    snap,
                },
            );
            self.count(grown);
        }
        let end = self.top().scene.glyphs.len() as u32;
        #[cfg(feature = "pdf")]
        if !pictured.is_empty() {
            self.pictured(&pictured, props);
        }
        let Some(mut bounds) = bounds else {
            return;
        };
        let Some(paint) = self.paint(&props.paint) else {
            return;
        };
        let style = self.style(
            props.blend_mode,
            props.soft_mask.as_ref(),
            props.paint.marks(),
        );
        let stroke = match stroke {
            Some(stroke) => {
                let reach = f64::from(stroke.line_width) * f64::from(stroke.miter_limit.max(2.0));
                let [a, b, c, d, _, _] = to.as_coeffs();
                let reach = reach * a.hypot(b).max(c.hypot(d));
                bounds = bounds.inflate(reach, reach);
                self.stroke(stroke)
            }
            None => NONE,
        };
        self.find(bounds, &props.paint, paint, style);
        self.push(Op::Glyphs {
            start,
            end,
            to: to.into(),
            stroke,
            bold: filled,
            paint,
            bounds: bounds.into(),
            style,
        });
    }

    /// Lists a character no font file has on the page's scene, at the finest
    /// size the page asks for.
    #[cfg(feature = "pdf")]
    fn lack(&mut self, character: &Character, em: u16) {
        let most = self.limits.max_missing_glyphs.unwrap_or(usize::MAX);
        let missing = &mut self.stack[0].scene.missing;
        match self.lacked.get(character) {
            Some(&at) => missing[at].em = missing[at].em.max(em),
            None if missing.len() < most => {
                self.lacked.insert(character.clone(), missing.len());
                missing.push(Missing {
                    character: character.clone(),
                    em,
                });
                self.count(size_of::<Missing>() * 2);
            }
            None => {}
        }
    }

    /// Draws glyphs that come as pictures, each a stencil in the text's paint.
    #[cfg(feature = "pdf")]
    fn pictured(&mut self, glyphs: &[(Arc<Mask>, Affine)], props: &DrawProps<'a>) {
        let Some(paint) = self.paint(&props.paint) else {
            return;
        };
        let style = self.style(
            props.blend_mode,
            props.soft_mask.as_ref(),
            props.paint.marks(),
        );
        for (mask, full) in glyphs {
            let key = Arc::as_ptr(mask) as usize;
            let picture = match self.top().glyph_pictures.get(&key) {
                Some(&at) => at,
                None => {
                    self.count(mask.alpha.len() + size_of::<GlyphPicture>());
                    let top = self.top();
                    top.scene.pictures.push(Rc::new(GlyphPicture(mask.clone())));
                    top.sources.pictures.push(None);
                    let at = (top.scene.pictures.len() - 1) as u32;
                    top.glyph_pictures.insert(key, at);
                    at
                }
            };
            // From the picture's pixels to the glyph's units, which go up.
            let to = *full
                * Affine::scale(f64::from(UNITS_PER_EM) / f64::from(mask.em))
                * Affine::translate((f64::from(mask.left), f64::from(mask.top)))
                * Affine::FLIP_Y;
            let area = Rect::new(0.0, 0.0, f64::from(mask.width), f64::from(mask.height));
            let bounds = to.transform_rect_bbox(area);
            self.find(bounds, &props.paint, paint, style);
            self.push(Op::Picture {
                picture,
                paint,
                to: to.into(),
                interpolate: true,
                bounds: bounds.into(),
                style,
            });
        }
    }

    /// Lists a font file on the page's scene.
    #[cfg(feature = "pdf")]
    fn want(&mut self, file: &FaceId) {
        let wanted = &mut self.stack[0].scene.wanted;
        if !wanted.contains(file) {
            wanted.push(file.clone());
        }
    }

    fn outline(&mut self, glyph: &OutlineGlyph) -> (u32, Rect) {
        let key = glyph.identifier().glyph_key();
        if let Some(&found) = self.top().outlines.get(&key) {
            return found;
        }
        let shape = glyph.outline();
        let bounds = if shape.elements().is_empty() {
            Rect::ZERO
        } else {
            shape.bounding_box()
        };
        // The outline is read again when drawn; the font program it comes from
        // is shared by the glyphs.
        self.count(size_of::<PdfOutline>() + size_of_val(shape.elements()));
        let made = Rc::new(PdfOutline {
            glyph: glyph.clone(),
        });
        let outlines = &mut self.top().scene.outlines;
        outlines.push(made);
        let made = ((outlines.len() - 1) as u32, bounds);
        self.top().outlines.insert(key, made);
        made
    }

    fn fill(&mut self, path: &BezPath, props: &DrawProps<'a>, rule: FillRule) {
        let Some(paint) = self.paint(&props.paint) else {
            return;
        };
        let style = self.style(
            props.blend_mode,
            props.soft_mask.as_ref(),
            props.paint.marks(),
        );
        let bounds = props.transform.transform_rect_bbox(path.control_box());
        self.find(bounds, &props.paint, paint, style);
        let path = self.path(path);
        self.push(Op::Fill {
            path,
            rule: rule_of(rule),
            paint,
            to: props.transform.into(),
            bounds: bounds.into(),
            style,
        });
    }

    fn stroke_path(&mut self, path: &BezPath, props: &DrawProps<'a>, stroke: &StrokeProps) {
        let Some(paint) = self.paint(&props.paint) else {
            return;
        };
        let style = self.style(
            props.blend_mode,
            props.soft_mask.as_ref(),
            props.paint.marks(),
        );
        let made = self.stroke(stroke);
        if self.done() {
            return;
        }
        let reach = crate::draw::stroke_bounds(path, &self.top().scene.strokes[made as usize]);
        let bounds = props.transform.transform_rect_bbox(reach);
        self.find(bounds, &props.paint, paint, style);
        let path = self.path(path);
        self.push(Op::Stroke {
            path,
            stroke: made,
            paint,
            to: props.transform.into(),
            bounds: bounds.into(),
            style,
            adjust: self.adjust,
        });
    }

    /// The picture's index and the factors that take its pixels to those its
    /// dictionary declares.
    fn picture(&mut self, image: Image<'a, '_>) -> Option<(u32, (f32, f32))> {
        let key = image.cache_key();
        if let Some(&found) = self.top().pictures.get(&key) {
            return Some(found);
        }
        let (picture, stream) = match &image {
            Image::Stencil(s) => (s.picture(self.xref), s.stream()),
            Image::Raster(r) => (r.picture(self.xref), r.stream()),
        };
        // Only a picture drawn inline has no object number.
        let stored = stream.dict().obj_id().is_some();
        let Some(picture) = picture else {
            if !(self.for_search && stored) {
                self.gap(Gap::Picture);
            }
            return None;
        };
        let declared = (picture.width(), picture.height());
        let mask = picture.mask_size().unwrap_or(declared);
        let pixels = |(w, h): (u32, u32)| u64::from(w) * u64::from(h);
        if self
            .limits
            .max_picture_pixels
            .is_some_and(|max| pixels(declared).max(pixels(mask)) > max)
        {
            self.gap(Gap::PictureSize);
            return None;
        }
        // A mask finer than the colour makes the picture that fine.
        let size = (declared.0.max(mask.0), declared.1.max(mask.1));
        let factors = (
            declared.0 as f32 / size.0 as f32,
            declared.1 as f32 / size.1 as f32,
        );
        self.count(picture.held_bytes());
        if self.done() {
            return None;
        }
        let keep = self.keep.clone();
        let top = self.top();
        let made = Rc::new(PdfPicture {
            key: picture.file_key(),
            picture,
            size,
            keep,
            stored,
        });
        #[cfg(feature = "pdf")]
        top.sources.pictures.push(match &image {
            // It has its paint's colour.
            Image::Stencil(_) => None,
            Image::Raster(r) => Some((made.clone(), r.marks().named)),
        });
        top.scene.pictures.push(made);
        let found = ((top.scene.pictures.len() - 1) as u32, factors);
        top.pictures.insert(key, found);
        Some(found)
    }
}

/// What a tiling cell in very small units is scaled by to be read, and its two
/// factors: what is thinner than 1/256 is read as a hairline. 1 for the others.
fn cell_scale(matrix: Affine, bbox: Rect, x_step: f32, y_step: f32) -> (Affine, f32, f32) {
    let sides = [
        f64::from(x_step),
        f64::from(y_step),
        bbox.width(),
        bbox.height(),
    ];
    let [a, b, c, d, _, _] = matrix.as_coeffs();
    let (sx, sy) = (a.hypot(b) as f32, c.hypot(d) as f32);
    if sides.iter().any(|side| side.abs() < 1.0 / 16.0) && sx > 1.0 && sy > 1.0 {
        let grow = Affine::scale_non_uniform(f64::from(sx), f64::from(sy));
        return (grow, sx, sy);
    }
    (Affine::IDENTITY, 1.0, 1.0)
}

/// Appends `item`, and gives the bytes `list` grew by, its spare room
/// included.
fn grow<T>(list: &mut Vec<T>, item: T) -> usize {
    let before = list.capacity();
    list.push(item);
    (list.capacity() - before) * size_of::<T>()
}

/// Gives back the room a recorded scene's lists have spare.
fn trim(scene: &mut Scene<'_>) {
    scene.ops.shrink_to_fit();
    scene.paths.shrink_to_fit();
    scene.strokes.shrink_to_fit();
    scene.glyphs.shrink_to_fit();
}

fn rule_of(rule: FillRule) -> Rule {
    match rule {
        FillRule::NonZero => Rule::NonZero,
        FillRule::EvenOdd => Rule::EvenOdd,
    }
}

fn blend_of(blend: BlendMode) -> Blend {
    match blend {
        BlendMode::Normal => Blend::Normal,
        BlendMode::Multiply => Blend::Multiply,
        BlendMode::Screen => Blend::Screen,
        BlendMode::Overlay => Blend::Overlay,
        BlendMode::Darken => Blend::Darken,
        BlendMode::Lighten => Blend::Lighten,
        BlendMode::ColorDodge => Blend::ColorDodge,
        BlendMode::ColorBurn => Blend::ColorBurn,
        BlendMode::HardLight => Blend::HardLight,
        BlendMode::SoftLight => Blend::SoftLight,
        BlendMode::Difference => Blend::Difference,
        BlendMode::Exclusion => Blend::Exclusion,
        BlendMode::Hue => Blend::Hue,
        BlendMode::Saturation => Blend::Saturation,
        BlendMode::Color => Blend::Color,
        BlendMode::Luminosity => Blend::Luminosity,
    }
}

impl<'a> Device<'a> for Recorder<'a, '_> {
    fn draw_path(&mut self, path: &BezPath, props: DrawProps<'a>, draw_mode: &DrawMode) {
        if self.done() {
            return;
        }
        match draw_mode {
            DrawMode::Fill(rule) => self.fill(path, &props, *rule),
            DrawMode::Stroke(stroke) => self.stroke_path(path, &props, stroke),
            DrawMode::FillAndStroke(rule, stroke) => {
                self.fill(path, &props, *rule);
                self.stroke_path(path, &props, stroke);
            }
            DrawMode::Invisible => {}
        }
    }

    fn begin_form(&mut self, key: u128) {
        // Of the page itself, not of a pattern's cell or a soft mask.
        let open = (self.stack.len() == 1 && self.type3 == 0).then(|| {
            let scene = &self.stack[0].scene;
            OpenForm {
                key,
                ops: scene.ops.len(),
                strokes: scene.strokes.len(),
            }
        });
        self.open_forms.push(open);
    }

    fn end_form(&mut self) {
        if let Some(Some(open)) = self.open_forms.pop()
            && !self.done()
        {
            self.close_form(open);
        }
    }

    fn push_clip_path(&mut self, clip_path: &ClipPath) {
        if self.done() {
            return;
        }
        let path = self.path(&squared(&clip_path.path));
        self.push(Op::PushClip {
            path,
            rule: rule_of(clip_path.fill),
            to: Affine32::from(Affine::IDENTITY),
        });
    }

    fn pop_clip(&mut self) {
        self.push(Op::PopClip);
    }

    fn push_transparency_group(
        &mut self,
        opacity: f32,
        mask: Option<SoftMask<'a>>,
        blend_mode: BlendMode,
        isolated: bool,
        knockout: bool,
    ) {
        let blend = blend_of(blend_mode);
        if let Some(finder) = &mut self.finder {
            finder.open_group(opacity < 1.0 || blend != Blend::Normal || mask.is_some());
        }
        let top = self.top();
        let element = matches!(top.groups.last(), Some(Group::Recorded { knockout: true }));
        let plain = opacity >= 1.0 && blend == Blend::Normal && mask.is_none() && !knockout;
        if plain && !isolated && !element {
            top.groups.push(Group::Left);
            return;
        }
        let mask = self.mask(mask.as_ref());
        let top = self.top();
        if blend != Blend::Normal {
            top.blends += 1;
        }
        let group = if plain {
            Group::Plain {
                at: top.scene.ops.len(),
                blends: isolated.then_some(top.blends),
                overprints: top.overprints,
                element,
            }
        } else {
            Group::Recorded { knockout }
        };
        top.groups.push(group);
        self.push(Op::PushGroup {
            alpha: opacity,
            blend,
            isolated,
            knockout,
            mask,
        });
    }

    fn pop_transparency_group(&mut self) {
        if let Some(finder) = &mut self.finder {
            finder.close_group();
        }
        let top = self.top();
        let Some(group) = top.groups.pop() else {
            return;
        };
        match group {
            Group::Left => return,
            Group::Plain {
                at,
                blends,
                overprints,
                element,
            } if blends.is_none_or(|before| before == top.blends) => {
                let inked = blends.is_some() && overprints != top.overprints;
                let one = || {
                    let content = top.scene.ops.get(at + 1..).unwrap_or_default();
                    let drawn = content.iter().filter(|op| {
                        !matches!(
                            op,
                            Op::PushClip { .. } | Op::PopClip | Op::Nop | Op::InkGroup { .. }
                        )
                    });
                    // A repeat is many.
                    drawn.clone().take(2).count() < 2
                        && !drawn.clone().any(|op| matches!(op, Op::Repeat { .. }))
                };
                // hayro wraps each image in such a group.
                if (!element || one())
                    && let Some(op @ Op::PushGroup { .. }) = top.scene.ops.get_mut(at)
                {
                    if inked {
                        *op = Op::InkGroup { open: true };
                        self.push(Op::InkGroup { open: false });
                    } else {
                        *op = Op::Nop;
                    }
                    return;
                }
            }
            _ => {}
        }
        self.push(Op::PopGroup);
    }

    fn draw_glyph_run(
        &mut self,
        glyph_run: &GlyphRun<'_, 'a>,
        props: DrawProps<'a>,
        draw_mode: &DrawMode,
    ) {
        if self.done() {
            return;
        }
        // Invisible text, as that laid over a scan, is read like any other.
        #[cfg(feature = "pdf")]
        self.collect(glyph_run, &props);
        if matches!(draw_mode, DrawMode::Invisible) {
            return;
        }
        for glyph in glyph_run.glyphs() {
            let FontGlyph::Type3(type3) = &**glyph else {
                continue;
            };
            if self.stack.len() + self.type3 >= MAX_NESTED {
                self.gap(Gap::Skipped);
                break;
            }
            self.type3 += 1;
            type3.interpret(self, props.transform, glyph.transform(), &props.paint);
            self.type3 -= 1;
        }
        match draw_mode {
            DrawMode::Fill(_) => self.glyphs(glyph_run, &props, None, false),
            DrawMode::Stroke(stroke) => self.glyphs(glyph_run, &props, Some(stroke), false),
            DrawMode::FillAndStroke(_, stroke) => {
                self.glyphs(glyph_run, &props, None, false);
                self.glyphs(glyph_run, &props, Some(stroke), true);
            }
            DrawMode::Invisible => {}
        }
    }

    fn draw_image(&mut self, image: Image<'a, '_>, props: ImageDrawProps<'a>) {
        if self.done() {
            return;
        }
        let stream = match &image {
            Image::Stencil(s) => s.stream(),
            Image::Raster(r) => r.stream(),
        };
        let interpolate = {
            use crate::hayro::syntax::object::dict::keys::{I, INTERPOLATE};
            let dict = stream.dict();
            dict.get::<bool>(I)
                .or_else(|| dict.get::<bool>(INTERPOLATE))
                .unwrap_or(false)
        };
        let paint = match &image {
            Image::Stencil(stencil) => {
                let Some(paint) = self.paint(stencil.paint()) else {
                    return;
                };
                paint
            }
            Image::Raster(_) => NONE,
        };
        let (marks, ink) = match &image {
            Image::Stencil(stencil) => (stencil.paint().marks(), Some(stencil.paint().clone())),
            Image::Raster(raster) => (raster.marks(), None),
        };
        let Some((picture, (sx, sy))) = self.picture(image) else {
            return;
        };
        let style = self.style(props.blend_mode, props.soft_mask.as_ref(), marks);
        let to = props.transform * Affine::scale_non_uniform(f64::from(sx), f64::from(sy));
        let (width, height) = self.top().scene.pictures[picture as usize].size();
        let bounds =
            to.transform_rect_bbox(Rect::new(0.0, 0.0, f64::from(width), f64::from(height)));
        match &ink {
            Some(ink) => self.find(bounds, ink, paint, style),
            None => {
                if let Some(finder) = &mut self.finder {
                    let see_through = style.blend != Blend::Normal || style.mask != NONE;
                    finder.mark(bounds, marks, see_through, None);
                }
            }
        }
        self.push(Op::Picture {
            picture,
            paint,
            to: to.into(),
            interpolate,
            bounds: bounds.into(),
            style,
        });
    }

    fn set_hidden(&mut self, hidden: bool) {
        // What a Type 3 glyph draws is where the text that shows it is.
        if self.type3 == 0 {
            self.top().layer.hidden = hidden;
        }
    }

    #[cfg(feature = "pdf")]
    fn set_layers(&mut self, layers: &[Rc<Membership>]) {
        if self.type3 == 0 {
            let within = &mut self.top().layer.within;
            if **within != *layers {
                *within = layers.into();
            }
        }
    }

    #[cfg(feature = "pdf")]
    fn begin_marked_content(&mut self, _tag: &[u8], properties: Option<&Dict<'_>>) {
        if self.text.is_some() {
            let own = properties.and_then(|p| p.get::<i64>(MCID));
            let mcid = own.or_else(|| self.mcids.last().copied().flatten());
            self.mcids.push(mcid);
            self.count(size_of::<Option<i64>>());
        }
    }

    #[cfg(feature = "pdf")]
    fn end_marked_content(&mut self) {
        self.mcids.pop();
    }
}

struct PdfOutline {
    glyph: OutlineGlyph,
}

impl Outline for PdfOutline {
    fn path(&self) -> BezPath {
        self.glyph.outline()
    }
}

/// `path`, in page space, with its points on a grid too fine to see. A matrix
/// leaves a rounding error in the sides it moves there, and the rasterizer
/// loses parts of a shape whose side leaves a column of pixels by so little.
fn squared(path: &BezPath) -> BezPath {
    const STEPS: f64 = 4096.0;
    let on = |p: Point| Point::new((p.x * STEPS).round() / STEPS, (p.y * STEPS).round() / STEPS);
    path.elements()
        .iter()
        .map(|el| match *el {
            PathEl::MoveTo(p) => PathEl::MoveTo(on(p)),
            PathEl::LineTo(p) => PathEl::LineTo(on(p)),
            PathEl::QuadTo(a, p) => PathEl::QuadTo(on(a), on(p)),
            PathEl::CurveTo(a, b, p) => PathEl::CurveTo(on(a), on(b), on(p)),
            PathEl::ClosePath => PathEl::ClosePath,
        })
        .collect()
}

struct PdfShading {
    encoded: EncodedShadingPattern,
    clip: Option<BezPath>,
}

/// Gives up the functions of a shading at `deadline`.
fn stop_at(deadline: Deadline) -> StopScope {
    StopScope::new(Some(Arc::new(move || deadline.passed())))
}

/// How far a gradient's stops may be from the function they stand for.
const GRADIENT_TOLERANCE: f32 = 0.01;

impl Shading for PdfShading {
    fn failed(&self) -> bool {
        self.encoded.failed()
    }

    fn clip(&self) -> Option<&BezPath> {
        self.clip.as_ref()
    }

    fn extent(&self) -> Option<Rect> {
        self.encoded.extent()
    }

    fn gradient(&self, deadline: Deadline) -> Option<Gradient> {
        let _scope = stop_at(deadline);
        let EncodedShadingType::RadialAxial(shading) = &self.encoded.shading_type else {
            return None;
        };
        let gradient = shading.as_svg_gradient(&self.encoded, GRADIENT_TOLERANCE)?;
        let kind = match gradient.kind {
            SvgGradientKind::Linear { start, end } => GradientKind::Linear { start, end },
            SvgGradientKind::Radial {
                start_center,
                start_radius,
                end_center,
                end_radius,
            } => GradientKind::Radial {
                start: start_center,
                start_radius,
                end: end_center,
                end_radius,
            },
        };
        Some(Gradient {
            kind,
            transform: gradient.transform,
            stops: gradient.stops.iter().map(|s| (s.offset, s.color)).collect(),
        })
    }

    fn sample(
        &self,
        area: Rect,
        scale: f32,
        deadline: Deadline,
        pixel: &mut dyn FnMut([f32; 4]),
    ) -> (u32, u32, Affine) {
        let _scope = stop_at(deadline);
        self.encoded.sample_texture(area, scale, pixel)
    }
}

/// An image of the page, decoded when it is drawn.
struct PdfPicture<'a> {
    picture: Picture<'a>,
    /// The size pictured: the finer of the colour's and the mask's.
    size: (u32, u32),
    /// [`Picture::file_key`].
    key: Option<u128>,
    keep: Option<Keep>,
    /// See [`PictureSource::stored`].
    stored: bool,
}

/// The soft or explicit mask of a picture, made into a byte a drawn pixel.
struct MaskRows {
    to: (u32, u32),
    window: Window,
    reducer: Option<Reducer>,
    plane: Vec<u8>,
}

impl RowSink for MaskRows {
    fn start(&mut self, width: u32, height: u32, channels: usize, _alpha: bool) -> bool {
        self.reducer =
            (channels == 1).then(|| Reducer::new((width, height), self.to, 1).within(self.window));
        self.reducer.is_some()
    }

    fn row(&mut self, colour: &[u8], _alpha: Option<&[u8]>) {
        let wide = self.to.0 as usize;
        if let Some(reducer) = &mut self.reducer {
            let plane = &mut self.plane;
            reducer.push(colour, &mut |y, row| {
                plane[y as usize * wide..][..wide].copy_from_slice(row);
            });
        }
    }
}

/// The rows of a picture made into premultiplied RGBA at the drawn size.
struct ColourRows {
    to: (u32, u32),
    window: Window,
    stencil: bool,
    /// The colour the samples were composited over, taken out again.
    matte: Option<[u8; 3]>,
    mask: Option<Vec<u8>>,
    reducer: Option<Reducer>,
    /// The channels reduced: 4 when an alpha comes with the samples.
    channels: usize,
    /// A source row with its colour weighed by its alpha, so that what is
    /// transparent does not take part in an average.
    weighed: Vec<u8>,
    data: Vec<u8>,
    /// The output rows written.
    rows: u32,
    opaque: bool,
}

impl RowSink for ColourRows {
    fn start(&mut self, width: u32, height: u32, channels: usize, alpha: bool) -> bool {
        self.channels = if alpha { 4 } else { channels };
        self.reducer =
            Some(Reducer::new((width, height), self.to, self.channels).within(self.window));
        true
    }

    fn row(&mut self, colour: &[u8], alpha: Option<&[u8]>) {
        let Some(reducer) = &mut self.reducer else {
            return;
        };
        let samples = if self.channels == 4 {
            let grey = colour.len() < alpha.map_or(0, <[u8]>::len) * 3;
            self.weighed.clear();
            for (x, &a) in alpha.unwrap_or_default().iter().enumerate() {
                let [r, g, b] = if grey {
                    [colour[x]; 3]
                } else {
                    [colour[x * 3], colour[x * 3 + 1], colour[x * 3 + 2]]
                };
                let part = |c: u8| ((u32::from(c) * u32::from(a) + 127) / 255) as u8;
                self.weighed
                    .extend_from_slice(&[part(r), part(g), part(b), a]);
            }
            &self.weighed
        } else {
            colour
        };
        let wide = self.to.0 as usize;
        reducer.push(samples, &mut |y, row| {
            let first = y as usize * wide;
            let out = self.data[first * 4..][..wide * 4].as_chunks_mut::<4>().0;
            if !self.stencil && self.matte.is_none() && self.mask.is_none() {
                self.opaque &= opaque_rgba(row, self.channels, out);
                self.rows += 1;
                return;
            }
            for (x, (pixel, sample)) in out
                .iter_mut()
                .zip(row.chunks_exact(self.channels))
                .enumerate()
            {
                if self.stencil {
                    *pixel = [sample[0]; 4];
                    self.opaque &= sample[0] == 255;
                    continue;
                }
                let [mut r, mut g, mut b, a] = match *sample {
                    [r, g, b, a] => [r, g, b, a],
                    [r, g, b] => [r, g, b, 255],
                    _ => [sample[0], sample[0], sample[0], 255],
                };
                let mask = self.mask.as_ref().map_or(255, |m| m[first + x]);
                if let Some(matte) = self.matte
                    && mask > 0
                {
                    let undo = |c: u8, m: u8| {
                        let (c, m) = (i32::from(c), i32::from(m));
                        (m + (c - m) * 255 / i32::from(mask)).clamp(0, 255) as u8
                    };
                    [r, g, b] = [undo(r, matte[0]), undo(g, matte[1]), undo(b, matte[2])];
                }
                let part = |c: u8| (u32::from(c) * u32::from(mask) / 255) as u8;
                let a = part(a);
                self.opaque &= a == 255;
                *pixel = [part(r), part(g), part(b), a];
            }
            self.rows += 1;
        });
    }
}

/// Reduced samples of 1, 3 or 4 channels as RGBA, with nothing to apply to
/// them. Whether every pixel is opaque.
fn opaque_rgba(row: &[u8], channels: usize, out: &mut [[u8; 4]]) -> bool {
    match channels {
        4 => {
            out.copy_from_slice(row.as_chunks::<4>().0);
            out.iter().all(|pixel| pixel[3] == 255)
        }
        3 => {
            for (pixel, &[r, g, b]) in out.iter_mut().zip(row.as_chunks::<3>().0) {
                *pixel = [r, g, b, 255];
            }
            true
        }
        _ => {
            for (pixel, &grey) in out.iter_mut().zip(row) {
                *pixel = [grey, grey, grey, 255];
            }
            true
        }
    }
}

fn gap_of(error: PictureError) -> Gap {
    match error {
        PictureError::Size => Gap::PictureSize,
        PictureError::Truncated => Gap::Truncated,
        PictureError::Stopped => Gap::Time,
        PictureError::Decode => Gap::Picture,
    }
}

fn zeros(len: u64) -> Result<Vec<u8>, Gap> {
    let len = usize::try_from(len).map_err(|_| Gap::PictureSize)?;
    let mut data = Vec::new();
    data.try_reserve_exact(len).map_err(|_| Gap::PictureSize)?;
    data.resize(len, 0);
    Ok(data)
}

impl PictureSource for PdfPicture<'_> {
    fn size(&self) -> (u32, u32) {
        self.size
    }

    fn file_key(&self) -> Option<u128> {
        self.key
    }

    fn stored(&self) -> bool {
        self.stored
    }

    fn decode(
        &self,
        want: (u32, u32),
        window: Window,
        limits: &DrawLimits,
        deadline: Deadline,
    ) -> Result<Pixels, Gap> {
        let (width, height) = (want.0.clamp(1, self.size.0), want.1.clamp(1, self.size.1));
        let pixels = u64::from(width) * u64::from(height);
        if limits.max_picture_pixels.is_some_and(|max| pixels > max) {
            return Err(Gap::PictureSize);
        }
        let to = (width, height);
        // Colours composited over a matte fit their mask sample for sample, so
        // neither is decoded smaller by its codec, unless whole they are over a
        // bound.
        if self.picture.matte().is_some() {
            match self.read_at(self.size, to, window, limits, deadline) {
                Err(Gap::PictureSize) => {}
                read => return read,
            }
        }
        self.read_at(to, to, window, limits, deadline)
    }
}

impl PdfPicture<'_> {
    /// The picture at `to`, its codec asked for `decode_at`.
    fn read_at(
        &self,
        decode_at: (u32, u32),
        to: (u32, u32),
        window: Window,
        limits: &DrawLimits,
        deadline: Deadline,
    ) -> Result<Pixels, Gap> {
        let (width, height) = to;
        let pixels = u64::from(width) * u64::from(height);
        let bounds = PictureBounds {
            max_pixels: limits.max_picture_pixels,
            max_bytes: limits.max_buffer_bytes,
            stop: Some(Arc::new(move || deadline.passed())),
            keep: self.keep.clone(),
        };
        let stencil = self.picture.is_stencil();
        let mut gap = None;
        let mut mask = None;
        if !stencil && self.picture.mask_size().is_some() {
            let mut sink = MaskRows {
                to,
                window,
                reducer: None,
                plane: zeros(pixels)?,
            };
            match self.picture.read_mask(decode_at, bounds.clone(), &mut sink) {
                // The picture is drawn without a mask that does not read.
                Some(Err(error)) => gap = Some(gap_of(error)),
                Some(Ok(read)) => {
                    gap = read.short.then_some(Gap::Picture);
                    mask = Some(sink.plane);
                }
                None => gap = Some(Gap::Picture),
            }
        }
        let mut sink = ColourRows {
            to,
            window,
            stencil,
            matte: self.picture.matte().filter(|_| mask.is_some()),
            mask,
            reducer: None,
            channels: 0,
            weighed: Vec::new(),
            data: zeros(pixels * 4)?,
            rows: 0,
            opaque: true,
        };
        let read = self
            .picture
            .read(decode_at, bounds, &mut sink)
            .map_err(gap_of)?;
        if read.short {
            gap = Some(Gap::Picture);
        }
        Ok(Pixels {
            width,
            height,
            opaque: sink.opaque && sink.rows == height,
            data: sink.data,
            gap,
            coarse: read.coarse,
        })
    }
}
