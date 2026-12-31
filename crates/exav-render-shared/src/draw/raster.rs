//! A scene into pixels. The only module that names `vello_cpu`.
//!
//! Stroke adjustment and the layout of tiling cells follow the render crate of
//! hayro 0.10.0 (Apache-2.0 OR MIT).

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;
use std::sync::Arc;

use kurbo::{Affine, BezPath, Cap, Join, PathEl, Point, Rect, Shape, Stroke, Vec2};
use vello_cpu::color::{AlphaColor, DynamicColor, Srgb};
use vello_cpu::peniko::{
    self, BlendMode, ColorStop, Compose, Extend, Fill, ImageAlphaType, ImageQuality, ImageSampler,
    Mix,
};
use vello_cpu::{
    Image, ImageSource, Mask, PaintType, PixelMetadata, Pixmap, RenderContext, Resources,
};

use super::clock::{Deadline, now};
use super::dashes::{Dashes, dashes};
use super::far::{LARGE, near, near_line};
use super::path::{PackedPath, stroke_outline, turned_by_depth};
use super::picture::{Cache, Held};
#[cfg(feature = "pdf")]
use super::scene::Inks;
use super::scene::{
    Affine32, Blend, GradientKind, NONE, Op, Paint, PictureSource, Pixels, Rule, Scene as Recorded,
    Style, Tiling, Window, add_gap,
};
use super::{DrawLimits, Drawn, Gap, LayerId, PageView, View};

/// A scene as one drawing reads it: as recorded, or with what a pass of a page
/// composited in inks paints otherwise.
struct Scene<'a> {
    ops: &'a [Op],
    paints: &'a [Paint<'a>],
    pictures: &'a [Rc<dyn PictureSource + 'a>],
    whole: &'a Recorded<'a>,
}

impl<'a> std::ops::Deref for Scene<'a> {
    type Target = Recorded<'a>;

    fn deref(&self) -> &Recorded<'a> {
        self.whole
    }
}

impl<'a> Scene<'a> {
    fn new(whole: &'a Recorded<'a>, pass: Option<usize>) -> Self {
        match pass.and_then(|pass| whole.variants.get(pass)) {
            Some(variant) => Self {
                ops: &variant.ops,
                paints: &variant.paints,
                pictures: &variant.pictures,
                whole,
            },
            None => Self {
                ops: &whole.ops,
                paints: &whole.paints,
                pictures: &whole.pictures,
                whole,
            },
        }
    }
}

/// The sizes, in pixels an em, at which the baseline of horizontal text is put
/// on a whole pixel. Outlines are not hinted: it distorts small letters.
const SNAPPED_PPEM: std::ops::RangeInclusive<f64> = 4.0..=128.0;

/// Dashes shorter than this many pixels are drawn as a solid line.
const MIN_DASH_PERIOD: f32 = 0.1;

/// The widest tile of a page drawn in bands.
const TILE_WIDTH: u32 = 16_384;

/// The pixels a band of a page holds, unless the page is so wide that four rows
/// of it are more.
const BAND_PIXELS: u32 = 4 << 20;

/// Operations to a reading of the clock, which a WebAssembly module asks its
/// host for: a plan drawn in tiles asks millions of times.
const CLOCK_EVERY: u32 = 32;

/// The most that stencils put on pixels by [`covered`] are kept in.
const INKED_BYTES: usize = 4 << 20;

/// A stencil, where it falls on a pixel, and the colour it is tinted.
type InkKey = (usize, [u64; 6], [u8; 4]);

/// The coverage a pixel takes to be painted when edges are hard: about half.
const HARD_EDGE: u8 = 127;

/// Path elements given to the rasterizer before it is made to draw them: it
/// holds what they cover until then, many times what the paths take.
const QUEUE: usize = 1 << 19;

/// Bytes of paint data (gradient tables, pattern cells, textures, pictures,
/// soft masks) a context holds before it is made to draw, or twice its surface
/// if that is more.
const HELD_PAINT: u64 = 32 << 20;

/// What the rasterizer builds for a gradient with these `stops` when it draws:
/// a table of up to 4096 colours of 4 bytes, and the gradient itself. Sized as
/// `vello_common` sizes the table.
fn gradient_bytes(stops: &[(f32, [f32; 4])]) -> u64 {
    let mut size: u32 = match stops.len() {
        0..=2 => 256,
        3 => 512,
        _ => 1024,
    };
    let mut last = 0.0;
    for &(offset, _) in stops.iter().skip(1) {
        let steps = (1.0 / (offset - last)).ceil() as u32;
        size = size.max(steps.min(4096).next_power_of_two());
        last = offset;
    }
    u64::from(size) * 4 + stops.len() as u64 * 96 + 512
}

/// Draws the part of `scene` that `view` shows. `stop` is asked between
/// operations.
pub fn draw(
    scene: &Recorded<'_>,
    view: &View,
    limits: &DrawLimits,
    stop: &dyn Fn() -> bool,
) -> Result<Drawn, Gap> {
    let (width, height) = (view.width, view.height);
    check(view.scale, u64::from(width), u64::from(height), limits)?;
    catch_unwind(AssertUnwindSafe(|| {
        let mut pen = Pen::new(scene, &view.hidden_layers, limits, stop);
        let surface = Surface { width, height };
        let to_device =
            Affine::translate((-view.origin[0], -view.origin[1])) * Affine::scale(view.scale);
        let page = pen.tile_at(scene, surface, to_device, view.background);
        Drawn {
            width,
            height,
            pixels: straight_alpha(page, view.background),
            gaps: pen.gaps,
        }
    }))
    .map_err(|_| Gap::Failed)
}

/// Draws a page or a part of it, of any size, handing its straight RGBA rows to `rows`
/// a band at a time from the top, so that it is never held in one piece.
/// `rows` returns `false` to stop. `max_page_time` and `stop` are for the page,
/// not for a band. Returns the gaps.
pub fn draw_bands(
    scene: &Recorded<'_>,
    page: &PageView,
    limits: &DrawLimits,
    stop: &dyn Fn() -> bool,
    rows: &mut dyn FnMut(&[u8]) -> bool,
) -> Result<Vec<Gap>, Gap> {
    in_tiles(scene, page, limits, stop, rows, TILE_WIDTH, BAND_PIXELS)
}

#[doc(hidden)]
pub fn in_tiles(
    scene: &Recorded<'_>,
    page: &PageView,
    limits: &DrawLimits,
    stop: &dyn Fn() -> bool,
    rows: &mut dyn FnMut(&[u8]) -> bool,
    tile_width: u32,
    band_pixels: u32,
) -> Result<Vec<Gap>, Gap> {
    check(
        page.scale,
        u64::from(page.width),
        u64::from(page.height),
        limits,
    )?;
    let paper = Paper {
        to_page: Affine::translate((-page.origin[0], -page.origin[1])) * Affine::scale(page.scale),
        width: page.width,
        height: page.height,
        background: page.background,
        tile_width,
        band_pixels,
    };
    let held = &page.hidden_layers;
    bands(scene, &paper, Pen::new(scene, held, limits, stop), rows)
}

/// The whole page in grey, over white, with hard edges: what a search for
/// codes reads. `to_page` takes the scene to the page's pixels. Drawn in
/// bands of about `band_pixels`, so that one grey byte a pixel is what is held.
#[cfg(all(feature = "qr", feature = "text-pdf"))]
#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn grey(
    scene: &Recorded<'_>,
    to_page: Affine,
    width: u32,
    height: u32,
    limits: &DrawLimits,
    stop: &dyn Fn() -> bool,
    band_pixels: u32,
) -> Result<(Vec<u8>, Vec<Gap>), Gap> {
    check(1.0, u64::from(width), u64::from(height), limits)?;
    let paper = Paper {
        to_page,
        width,
        height,
        background: [255; 4],
        tile_width: TILE_WIDTH,
        band_pixels,
    };
    let size = usize::try_from(u64::from(width) * u64::from(height));
    let size = size.map_err(|_| Gap::OutputSize)?;
    let mut grey = Vec::new();
    grey.try_reserve_exact(size).map_err(|_| Gap::OutputSize)?;
    let shown = None;
    let mut pen = Pen::new(scene, &shown, limits, stop);
    pen.hard = true;
    let gaps = bands(scene, &paper, pen, &mut |rows| {
        grey.extend(rows.as_chunks::<4>().0.iter().map(|&[r, g, b, _]| {
            ((u32::from(r) * 299 + u32::from(g) * 587 + u32::from(b) * 114) / 1000) as u8
        }));
        true
    })?;
    Ok((grey, gaps))
}

/// A page to draw in bands.
struct Paper {
    to_page: Affine,
    width: u32,
    height: u32,
    background: [u8; 4],
    tile_width: u32,
    band_pixels: u32,
}

fn bands(
    scene: &Recorded<'_>,
    paper: &Paper,
    mut pen: Pen<'_>,
    rows: &mut dyn FnMut(&[u8]) -> bool,
) -> Result<Vec<Gap>, Gap> {
    let (width, height) = (paper.width, paper.height);
    let (tile_width, band_pixels) = (paper.tile_width, paper.band_pixels);
    // Bands a multiple of four rows high, as the rasterizer's strips are.
    let band = (band_pixels / width).clamp(4, u32::from(u16::MAX)) & !3;
    let row = usize::try_from(u64::from(width) * 4).map_err(|_| Gap::OutputSize)?;
    let size = row
        .checked_mul(band.min(height) as usize)
        .ok_or(Gap::OutputSize)?;
    catch_unwind(AssertUnwindSafe(|| {
        let mut held = Vec::new();
        held.try_reserve_exact(size).map_err(|_| Gap::OutputSize)?;
        held.resize(size, 0);
        let mut top = 0;
        while top < height {
            let lines = band.min(height - top);
            let mut left = 0;
            while left < width {
                let surface = Surface {
                    width: tile_width.min(width - left) as u16,
                    height: lines as u16,
                };
                let to_device =
                    Affine::translate((-f64::from(left), -f64::from(top))) * paper.to_page;
                let page = pen.tile_at(scene, surface, to_device, paper.background);
                let tile = straight_alpha(page, paper.background);
                let part = usize::from(surface.width) * 4;
                for (y, from) in tile.chunks_exact(part).enumerate() {
                    let at = y * row + left as usize * 4;
                    held[at..at + part].copy_from_slice(from);
                }
                left += u32::from(surface.width);
            }
            if !rows(&held[..lines as usize * row]) {
                break;
            }
            top += lines;
        }
        Ok(pen.gaps)
    }))
    .map_err(|_| Gap::Failed)?
}

fn check(scale: f64, width: u64, height: u64, limits: &DrawLimits) -> Result<(), Gap> {
    let pixels = width.checked_mul(height).ok_or(Gap::OutputSize)?;
    if pixels == 0
        || !(scale.is_finite() && scale > 0.0)
        || limits.max_output_pixels.is_some_and(|max| pixels > max)
    {
        return Err(Gap::OutputSize);
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Surface {
    width: u16,
    height: u16,
}

impl Surface {
    fn rect(self) -> Rect {
        Rect::new(0.0, 0.0, f64::from(self.width), f64::from(self.height))
    }

    /// The whole pixels of `within` as a surface of its own, and where it
    /// starts: at least a pixel each way.
    fn part(self, within: Rect) -> (u16, u16, Surface) {
        let side = |low: f64, high: f64, of: u16| {
            let low = (low.floor().max(0.0) as u16).min(of.saturating_sub(1));
            let high = (high.ceil().max(0.0) as u16).min(of);
            (low, high.saturating_sub(low).max(1))
        };
        let (x, width) = side(within.x0, within.x1, self.width);
        let (y, height) = side(within.y0, within.y1, self.height);
        (x, y, Surface { width, height })
    }
}

/// How a range of operations is drawn.
#[derive(Clone, Copy, Default)]
struct Mode {
    /// The group drawn into knocks out.
    knockout: bool,
    /// Every operation paints its whole shape in opaque black.
    shape: bool,
    /// Only the alpha is wanted, which does not depend on what is under a group.
    alpha_only: bool,
}

/// How the current surface is drawn.
#[derive(Clone, Copy)]
struct Placement<'p> {
    surface: Surface,
    /// Scene to device pixels.
    to_device: Affine,
    mode: Mode,
    /// What is under the knockout group drawn into, when it is not isolated and
    /// its content blends.
    backdrop: Option<&'p Arc<Pixmap>>,
    /// The open clips show nothing outside these device pixels.
    within: Rect,
    /// The sides of the open rectangle clips where they are, in device units
    /// not rounded to pixels.
    edges: Rect,
}

/// The surfaces held one for the other whatever their size. More are held to
/// `max_output_pixels` in all.
const NESTED_SURFACES: u64 = 4;

struct Pen<'v> {
    /// The layers left out, as [`View::hidden_layers`].
    hidden: &'v Option<HashSet<LayerId>>,
    /// Whether each layer met is hidden, by its scene and its index there.
    met: HashMap<(usize, u32), bool>,
    limits: &'v DrawLimits,
    stop: &'v dyn Fn() -> bool,
    deadline: Deadline,
    stopped: bool,
    /// The times [`Pen::out_of_time`] was asked.
    asked: u32,
    /// The surfaces being drawn, one for the other: groups, masks and pattern
    /// cells inside each other.
    nested: u64,
    gaps: Vec<Gap>,
    /// By scene, mask, surface and part of it made, and transform.
    masks: HashMap<(usize, u32, [u16; 6], [u64; 6]), Mask>,
    /// The pixels of each mask made in parts, by scene, mask and transform.
    mask_parts: HashMap<(usize, u32, [u64; 6]), u64>,
    mask_pixels: u64,
    /// Small stencils as [`covered`] tinted them, and the bytes they take: a
    /// page of text in bitmap glyphs repeats a few.
    inked: HashMap<InkKey, Arc<Pixmap>>,
    inked_bytes: usize,
    /// The pictures decoded, kept by the page's scene.
    held: &'v RefCell<Cache>,
    resources: Resources,
    /// A pixel is painted or not, with nothing between.
    hard: bool,
    /// Overprint is left out, to find what it changes.
    knock: bool,
    /// The pass of a page composited in inks being drawn, `None` for the page
    /// as recorded.
    pass: Option<usize>,
    /// The path elements the context being filled holds, about, its groups and
    /// the pixels its fills go round counted as more.
    queued: usize,
    /// What each clip open takes in the rasterizer, about, and in all.
    clip_costs: Vec<u64>,
    clip_bytes: u64,
    /// The most they may: what recording the page left of `max_scene_bytes`.
    /// The paint data held is under the same bound.
    clip_room: u64,
    /// Bytes of paint data the contexts being filled hold, one inside another.
    held_bytes: u64,
    /// The pictures the context being filled holds, counted once.
    held_pixmaps: HashSet<usize>,
}

impl<'v> Pen<'v> {
    fn context(&self, surface: Surface) -> RenderContext {
        let mut ctx = RenderContext::new(surface.width, surface.height);
        ctx.set_aliasing_threshold(self.threshold());
        ctx
    }

    fn threshold(&self) -> Option<u8> {
        self.hard.then_some(HARD_EDGE)
    }
    fn new(
        scene: &'v Recorded<'_>,
        hidden: &'v Option<HashSet<LayerId>>,
        limits: &'v DrawLimits,
        stop: &'v dyn Fn() -> bool,
    ) -> Self {
        Self {
            hidden,
            met: HashMap::new(),
            limits,
            stop,
            deadline: Deadline::after(limits.max_page_time),
            stopped: false,
            asked: 0,
            nested: 0,
            gaps: scene.gaps.clone(),
            masks: HashMap::new(),
            mask_parts: HashMap::new(),
            mask_pixels: 0,
            inked: HashMap::new(),
            inked_bytes: 0,
            held: &scene.decoded,
            resources: Resources::new(),
            hard: false,
            knock: false,
            pass: None,
            queued: 0,
            clip_costs: Vec::new(),
            clip_bytes: 0,
            clip_room: limits
                .max_scene_bytes
                .map_or(u64::MAX, |max| max.saturating_sub(scene.bytes).max(max / 8)),
            held_bytes: 0,
            held_pixmaps: HashSet::new(),
        }
    }

    /// Counts paint data the context is about to hold. `false`: what it holds
    /// already is past the bound, and drawing stops. One item alone is never
    /// refused.
    fn hold(&mut self, bytes: u64) -> bool {
        if self.held_bytes > self.clip_room {
            self.stopped = true;
            self.gap(Gap::SceneSize);
            return false;
        }
        self.held_bytes = self.held_bytes.saturating_add(bytes);
        true
    }

    /// [`Pen::hold`] for a picture given to the context.
    fn keep(&mut self, pixmap: &Arc<Pixmap>) -> bool {
        if !self.held_pixmaps.insert(Arc::as_ptr(pixmap) as usize) {
            return true;
        }
        self.hold(pixmap.data_as_u8_slice().len() as u64)
    }

    /// The paint data the context may hold before it is made to draw.
    fn flush_at(&self, surface: Surface) -> u64 {
        let pixels = u64::from(surface.width) * u64::from(surface.height);
        HELD_PAINT.max(pixels * 8).min(self.clip_room / 2)
    }

    fn pop_clip_cost(&mut self, clips: usize) {
        self.clip_costs.truncate(clips + 1);
        if let Some(cost) = self.clip_costs.pop() {
            self.clip_bytes -= cost;
        }
    }

    /// Weighs what a mark or a group over `area` device pixels adds to the
    /// commands the context holds.
    fn queue_area(&mut self, area: Rect, surface: Surface) {
        let area = area.intersect(surface.rect());
        let (width, height) = (area.width().max(0.0), area.height().max(0.0));
        self.queued += (width + height) as usize / 16;
        // A command of about 48 bytes for each tile of 256 by 4 pixels gone
        // over, held with the paint data.
        self.held_bytes += (width * height) as u64 / 1024 * 48;
    }

    /// The part of the page that `to_device` takes to `surface`.
    fn tile_at(
        &mut self,
        scene: &Recorded<'_>,
        surface: Surface,
        to_device: Affine,
        background: [u8; 4],
    ) -> Pixmap {
        #[allow(unused_mut)]
        let mut page = self.plain_tile(scene, surface, to_device, background);
        #[cfg(feature = "pdf")]
        if let Some(inks) = &scene.inks {
            self.ink_areas(scene, inks, &mut page, surface, to_device, background);
        }
        page
    }

    /// [`Pen::tile_at`] as the page was read in RGB.
    fn plain_tile(
        &mut self,
        scene: &Recorded<'_>,
        surface: Surface,
        to_device: Affine,
        background: [u8; 4],
    ) -> Pixmap {
        let scene = &Scene::new(scene, None);
        // A mask is made for one tile.
        self.forget_masks();
        // The page is a group of its own (ISO 32000-1, 11.4.7), drawn alone
        // and laid on the paper. An annotation that blends is painted after
        // that, over the paper.
        let over = scene.annotations.filter(|&at| blends_with_paper(scene, at));
        let mut page = self.render(
            scene,
            0..over.unwrap_or(scene.ops.len()),
            surface,
            &mut std::iter::once(to_device),
            None,
            &mut Vec::new(),
            Mode::default(),
        );
        lay_on(&mut page, background);
        match over {
            Some(at) => self.render(
                scene,
                at..scene.ops.len(),
                surface,
                &mut std::iter::once(to_device),
                Some(page),
                &mut Vec::new(),
                Mode::default(),
            ),
            None => page,
        }
    }

    fn forget_masks(&mut self) {
        // A mask is made for one tile of one scene, and so is a layer's answer.
        self.masks.clear();
        self.mask_parts.clear();
        self.mask_pixels = 0;
    }

    /// Draws again, in inks, the parts of `page` where the inks change it:
    /// each pass as a page of the part's size, and the inks they give turned
    /// into colours.
    #[cfg(feature = "pdf")]
    fn ink_areas(
        &mut self,
        scene: &Recorded<'_>,
        inks: &Inks,
        page: &mut Pixmap,
        surface: Surface,
        to_device: Affine,
        background: [u8; 4],
    ) {
        for &(area, inks_there) in &inks.areas {
            // A spot's pass says nothing where the spot is not.
            let used: Vec<(usize, [u8; 3])> = inks
                .passes
                .iter()
                .copied()
                .enumerate()
                .filter(|&(_, held)| crate::shared::painted_in(held, inks_there))
                .collect();
            // A surface a pass, twice over on an RGB page: past a few, held to
            // the output limit, and without them the part stays as read in RGB.
            let count = used.len() as u64;
            let surfaces = if inks.cmyk { count } else { count * 2 };
            let device = to_device
                .transform_rect_bbox(area)
                .inflate(1.0, 1.0)
                .intersect(surface.rect());
            if device.width() <= 0.0 || device.height() <= 0.0 {
                continue;
            }
            let (x, y, part) = surface.part(device);
            let pixels = u64::from(part.width) * u64::from(part.height) * surfaces;
            let fits = surfaces <= NESTED_SURFACES
                || self
                    .limits
                    .max_output_pixels
                    .is_none_or(|max| pixels <= max);
            if !fits {
                self.gap(Gap::Inks);
                continue;
            }
            let to_part = Affine::translate((-f64::from(x), -f64::from(y))) * to_device;
            let passes: Vec<Pixmap> = used
                .iter()
                .map(|&(at, _)| self.page_group(scene, at, part, to_part))
                .collect();
            let held: Vec<_> = used
                .iter()
                .zip(&passes)
                .map(|(&(_, held), pass)| (held, pass.data_as_u8_slice()))
                .collect();
            let mut inked = Pixmap::new(part.width, part.height);
            (inks.compose)(&held, &inks.spots, inked.data_as_u8_slice_mut());
            lay_on(&mut inked, background);
            if !inks.cmyk {
                // The page composites in RGB: only where overprint changes
                // something is it shown through its inks.
                self.knock = true;
                // A pass in which nothing is kept draws the same knocked out.
                let knocked: Vec<_> = used
                    .iter()
                    .zip(&passes)
                    .filter(|&(&(at, _), _)| keeps_something(scene, at))
                    .map(|(&(at, _), kept)| (kept, self.page_group(scene, at, part, to_part)))
                    .collect();
                self.knock = false;
                let plain = crop(page, x, y, part);
                let pixels = inked.data_as_u8_slice_mut().as_chunks_mut::<4>().0;
                let plain = plain.data_as_u8_slice().as_chunks::<4>().0;
                for (i, (pixel, plain)) in pixels.iter_mut().zip(plain).enumerate() {
                    let at = i * 4..i * 4 + 4;
                    let same = knocked.iter().all(|(kept, gone)| {
                        kept.data_as_u8_slice()[at.clone()] == gone.data_as_u8_slice()[at.clone()]
                    });
                    if same {
                        *pixel = *plain;
                    }
                }
            }
            paste(page, &inked, x, y);
        }
    }

    /// The page's group alone as the pass `pass` paints it, its annotations
    /// that blend painted over white.
    #[cfg(feature = "pdf")]
    fn page_group(
        &mut self,
        scene: &Recorded<'_>,
        pass: usize,
        surface: Surface,
        to_device: Affine,
    ) -> Pixmap {
        self.pass = Some(pass);
        let scene = &Scene::new(scene, self.pass);
        self.forget_masks();
        self.met.clear();
        let over = scene.annotations.filter(|&at| blends_with_paper(scene, at));
        let mut page = self.render(
            scene,
            0..over.unwrap_or(scene.ops.len()),
            surface,
            &mut std::iter::once(to_device),
            None,
            &mut Vec::new(),
            Mode::default(),
        );
        if let Some(at) = over {
            // Paper holds no ink, and is white in RGB.
            lay_on(&mut page, [255; 4]);
            page = self.render(
                scene,
                at..scene.ops.len(),
                surface,
                &mut std::iter::once(to_device),
                Some(page),
                &mut Vec::new(),
                Mode::default(),
            );
        }
        self.pass = None;
        page
    }

    /// [`blend_mode`], overprint left out where `knock` says so.
    fn blend_mode(&self, blend: Blend) -> BlendMode {
        match blend {
            Blend::Keep if self.knock => blend_mode(Blend::Normal),
            blend => blend_mode(blend),
        }
    }

    fn gap(&mut self, gap: Gap) {
        add_gap(&mut self.gaps, gap);
    }

    /// Asked before each operation, of which the clock is read for one in
    /// [`CLOCK_EVERY`].
    fn out_of_time(&mut self) -> bool {
        let due = self.asked.is_multiple_of(CLOCK_EVERY);
        self.asked = self.asked.wrapping_add(1);
        self.note_time(due)
    }

    /// Marks the drawing as cut when `stop` says so, or, where `clock` asks,
    /// when the time is up.
    fn note_time(&mut self, clock: bool) -> bool {
        if !self.stopped && ((self.stop)() || (clock && self.deadline.passed())) {
            self.stopped = true;
            self.gap(Gap::Time);
        }
        self.stopped
    }

    fn flush(&mut self, ctx: &RenderContext, into: &mut Pixmap) {
        #[cfg(any(test, feature = "_test-util"))]
        super::FLUSHED
            .with(|n| n.set(n.get() + u64::from(into.width()) * u64::from(into.height())));
        ctx.render(into, &mut self.resources);
    }

    /// The operations `range` of `scene`, drawn once for each of `views`, over
    /// `initial`.
    #[allow(clippy::too_many_arguments)]
    fn render(
        &mut self,
        scene: &Scene<'_>,
        range: std::ops::Range<usize>,
        surface: Surface,
        views: &mut dyn Iterator<Item = Affine>,
        initial: Option<Pixmap>,
        clips: &mut Vec<(usize, Affine)>,
        mode: Mode,
    ) -> Pixmap {
        let pixels = u64::from(surface.width) * u64::from(surface.height);
        if self.nested >= NESTED_SURFACES
            && (self.limits.max_output_pixels)
                .is_some_and(|max| pixels.saturating_mul(self.nested + 1) > max)
        {
            self.gap(Gap::OutputSize);
            return initial.unwrap_or_else(|| Pixmap::new(surface.width, surface.height));
        }
        self.nested += 1;
        let buffered = buffered_groups(scene, range.clone(), mode);
        let mut ctx = self.context(surface);
        let backdrop = initial
            .as_ref()
            .filter(|_| mode.knockout)
            .map(|pixmap| Arc::new(pixmap.clone()));
        let mut out = match initial {
            Some(pixmap) => {
                put(&mut ctx, pixmap.clone());
                pixmap
            }
            None => Pixmap::new(surface.width, surface.height),
        };
        replay(&mut ctx, scene, clips);
        let outer_clips = clips.len();
        // For each clip open, what it and those under it leave in sight.
        let mut boxes: Vec<Sight> = Vec::new();
        for &(at, to_device) in clips.iter() {
            boxes.push(clip_box(scene, at, to_device, sight(&boxes, surface)));
        }
        let queued = std::mem::take(&mut self.queued);
        // What the contexts around this one hold, and this one's pictures.
        let outer_bytes = self.held_bytes;
        let outer_pixmaps = std::mem::take(&mut self.held_pixmaps);
        let flush_at = self.flush_at(surface);
        // `out` has all that is drawn and `ctx` is to be started again, which
        // takes the whole surface and is left until something needs it.
        let mut stale = false;
        for to_device in views {
            if self.out_of_time() {
                break;
            }
            let mut place = Placement {
                surface,
                to_device,
                mode,
                backdrop: backdrop.as_ref(),
                within: sight(&boxes, surface).within,
                edges: sight(&boxes, surface).edges,
            };
            let mut layers: Vec<bool> = Vec::new();
            let mut i = range.start;
            while i < range.end {
                if self.out_of_time() {
                    break;
                }
                let op = scene.ops[i];
                // Drawn apart from the context, or changes nothing in it.
                let apart = match op {
                    Op::PushClip { .. } | Op::PopClip | Op::Nop | Op::InkGroup { .. } => stale,
                    Op::PushGroup { .. } => !mode.shape && buffered.ends.contains_key(&i),
                    Op::Picture { paint, .. } => {
                        place.backdrop.is_some() && scene.paints.get(paint as usize).is_some()
                    }
                    _ => false,
                };
                if stale && !apart {
                    ctx = self.context(surface);
                    self.held_bytes = outer_bytes;
                    self.held_pixmaps.clear();
                    put(&mut ctx, out.clone());
                    replay(&mut ctx, scene, clips);
                    self.queued = 0;
                    stale = false;
                }
                match op {
                    Op::PushClip { path, rule, to } => {
                        let device = to_device * to.get();
                        let cost = clip_cost(scene, path, device, surface);
                        if self.clip_bytes.saturating_add(cost) > self.clip_room {
                            self.stopped = true;
                            self.gap(Gap::SceneSize);
                            break;
                        }
                        self.clip_costs.truncate(clips.len());
                        self.clip_costs.resize(clips.len(), 0);
                        self.clip_costs.push(cost);
                        self.clip_bytes += cost;
                        clips.push((i, to_device));
                        boxes.push(clip_box(scene, i, to_device, sight(&boxes, surface)));
                        Sight {
                            within: place.within,
                            edges: place.edges,
                        } = sight(&boxes, surface);
                        if !stale {
                            push_clip(&mut ctx, scene, i, path, rule, device);
                        }
                    }
                    Op::PopClip => {
                        if clips.len() > outer_clips {
                            clips.pop();
                            boxes.pop();
                            Sight {
                                within: place.within,
                                edges: place.edges,
                            } = sight(&boxes, surface);
                            self.pop_clip_cost(clips.len());
                            if !stale {
                                ctx.pop_clip();
                            }
                        }
                    }
                    // A shape is that of what the group holds.
                    Op::PushGroup { .. } | Op::PopGroup if mode.shape => {}
                    Op::PushGroup {
                        alpha,
                        blend,
                        knockout,
                        mask,
                        ..
                    } => {
                        if let Some(&end) = buffered.ends.get(&i) {
                            if !stale {
                                self.flush(&ctx, &mut out);
                                stale = true;
                            }
                            let blends = buffered.blends.contains(&i);
                            self.boxed(
                                scene,
                                i + 1..end,
                                place,
                                clips,
                                &mut out,
                                |pen, place, clips, out| {
                                    if !mode.knockout {
                                        pen.group(scene, i..end, blends, place, clips, out);
                                        return;
                                    }
                                    let mut under = match place.backdrop {
                                        Some(pixmap) => (**pixmap).clone(),
                                        None => {
                                            Pixmap::new(place.surface.width, place.surface.height)
                                        }
                                    };
                                    pen.group(scene, i..end, blends, place, clips, &mut under);
                                    pen.knock_out(scene, i + 1..end, place, clips, &under, out);
                                },
                            );
                            i = end + 1;
                            continue;
                        }
                        let mask = self.mask(scene, mask, place);
                        // The group of a fill and its stroke takes no more of
                        // the surface than they do.
                        let area = pair_bounds(scene, i, knockout).map(|b| {
                            let b = to_device.transform_rect_bbox(b).inflate(2.0, 2.0);
                            b.intersect(surface.rect()).expand().to_path(0.1)
                        });
                        self.queue_area(
                            area.as_ref().map_or(surface.rect(), |a| a.bounding_box()),
                            surface,
                        );
                        if area.is_some() {
                            ctx.set_transform(Affine::IDENTITY);
                            ctx.set_fill_rule(Fill::NonZero);
                        }
                        ctx.push_layer(
                            area.as_ref(),
                            Some(self.blend_mode(blend)),
                            Some(alpha),
                            mask,
                            None,
                        );
                        layers.push(place.mode.knockout);
                        place.mode.knockout = knockout;
                    }
                    Op::PopGroup => {
                        if let Some(knockout) = layers.pop() {
                            ctx.pop_layer();
                            place.mode.knockout = knockout;
                        }
                    }
                    Op::Nop | Op::InkGroup { .. } => {}
                    Op::Repeat { start, end, by } => {
                        let moved = Placement {
                            to_device: to_device * by.get(),
                            ..place
                        };
                        let ops = scene.ops.get(start as usize..end as usize);
                        for &op in ops.unwrap_or_default() {
                            self.paint_op(&mut ctx, scene, op, moved);
                        }
                    }
                    // The backdrop is put back through a path, which a
                    // stencil's shape is not.
                    Op::Picture { paint, .. }
                        if place.backdrop.is_some()
                            && scene.paints.get(paint as usize).is_some() =>
                    {
                        if !stale {
                            self.flush(&ctx, &mut out);
                            stale = true;
                        }
                        self.boxed(
                            scene,
                            i..i + 1,
                            place,
                            clips,
                            &mut out,
                            |pen, place, clips, out| {
                                let under = pen.render(
                                    scene,
                                    i..i + 1,
                                    place.surface,
                                    &mut std::iter::once(place.to_device),
                                    place.backdrop.map(|p| (**p).clone()),
                                    clips,
                                    Mode {
                                        knockout: false,
                                        ..mode
                                    },
                                );
                                pen.knock_out(scene, i..i + 1, place, clips, &under, out);
                            },
                        );
                    }
                    _ => self.paint_op(&mut ctx, scene, op, place),
                }
                i += 1;
                if !layers.is_empty() && self.held_bytes > self.clip_room {
                    self.stopped = true;
                    self.gap(Gap::SceneSize);
                    break;
                }
                // Not with a layer open, which the context would take with it.
                let full = self.queued >= QUEUE || self.held_bytes - outer_bytes > flush_at;
                if full && layers.is_empty() && !stale {
                    self.flush(&ctx, &mut out);
                    ctx = self.context(surface);
                    self.held_bytes = outer_bytes;
                    self.held_pixmaps.clear();
                    put(&mut ctx, out.clone());
                    replay(&mut ctx, scene, clips);
                    self.queued = 0;
                }
            }
            // A scene cut at its limit leaves groups and clips open.
            for _ in layers {
                ctx.pop_layer();
            }
            while clips.len() > outer_clips {
                clips.pop();
                boxes.pop();
                self.pop_clip_cost(clips.len());
                if !stale {
                    ctx.pop_clip();
                }
            }
        }
        if !stale {
            self.flush(&ctx, &mut out);
        }
        self.queued = queued;
        self.held_bytes = outer_bytes;
        self.held_pixmaps = outer_pixmaps;
        self.nested -= 1;
        out
    }

    /// Has `draw` work on the part of `out` that the operations `marks` cover,
    /// as a surface of its own.
    fn boxed(
        &mut self,
        scene: &Scene<'_>,
        marks: std::ops::Range<usize>,
        place: Placement,
        clips: &[(usize, Affine)],
        out: &mut Pixmap,
        draw: impl FnOnce(&mut Self, Placement, &mut Vec<(usize, Affine)>, &mut Pixmap),
    ) {
        let Some((x, y, surface)) = marked(scene, marks, place) else {
            return;
        };
        let shift = Affine::translate((-f64::from(x), -f64::from(y)));
        let backdrop = place
            .backdrop
            .map(|pixmap| Arc::new(crop(pixmap, x, y, surface)));
        let part = Placement {
            surface,
            to_device: shift * place.to_device,
            mode: place.mode,
            backdrop: backdrop.as_ref(),
            within: surface.rect(),
            edges: surface.rect(),
        };
        let mut clips: Vec<_> = clips.iter().map(|&(at, to)| (at, shift * to)).collect();
        let mut drawn = crop(out, x, y, surface);
        draw(self, part, &mut clips, &mut drawn);
        paste(out, &drawn, x, y);
    }

    /// Draws the group that `range` starts with onto `under`, from buffers of
    /// its own. `blends`: something in it blends with what is under the group,
    /// unless it is isolated.
    fn group(
        &mut self,
        scene: &Scene<'_>,
        range: std::ops::Range<usize>,
        blends: bool,
        place: Placement,
        clips: &mut Vec<(usize, Affine)>,
        under: &mut Pixmap,
    ) {
        let Op::PushGroup {
            alpha,
            blend,
            isolated,
            knockout,
            mask,
        } = scene.ops[range.start]
        else {
            return;
        };
        let content = range.start + 1..range.end;
        let mask = self.mask(scene, mask, place);
        let mode = Mode {
            knockout,
            ..place.mode
        };
        let onto = blends && !isolated;
        let mut drawn = self.render(
            scene,
            content.clone(),
            place.surface,
            &mut std::iter::once(place.to_device),
            onto.then(|| under.clone()),
            clips,
            mode,
        );
        if onto && blend == Blend::Normal {
            fade_in(under, &drawn, alpha, mask.as_ref());
            return;
        }
        if onto {
            let own = self.render(
                scene,
                content,
                place.surface,
                &mut std::iter::once(place.to_device),
                None,
                clips,
                Mode {
                    alpha_only: true,
                    ..mode
                },
            );
            lift_off(&mut drawn, under, &own);
        }
        let mut ctx = self.context(place.surface);
        put(&mut ctx, under.clone());
        ctx.push_layer(None, Some(self.blend_mode(blend)), Some(alpha), mask, None);
        put(&mut ctx, drawn);
        ctx.pop_layer();
        self.flush(&ctx, under);
    }

    /// Replaces `out` with `drawn` where the operations `range` have their
    /// shape.
    fn knock_out(
        &mut self,
        scene: &Scene<'_>,
        range: std::ops::Range<usize>,
        place: Placement,
        clips: &mut Vec<(usize, Affine)>,
        drawn: &Pixmap,
        out: &mut Pixmap,
    ) {
        let shape = self.render(
            scene,
            range,
            place.surface,
            &mut std::iter::once(place.to_device),
            None,
            clips,
            Mode {
                shape: true,
                knockout: false,
                ..place.mode
            },
        );
        let (out, drawn) = (out.data_as_u8_slice_mut(), drawn.data_as_u8_slice());
        for ((to, from), shape) in out
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(drawn.as_chunks::<4>().0)
            .zip(shape.data_as_u8_slice().as_chunks::<4>().0)
        {
            mix(to, from, u32::from(shape[3]));
        }
    }

    fn visible(&mut self, scene: &Scene<'_>, style: Style, bounds: Rect, place: Placement) -> bool {
        if let Some(layer) = scene.layers.get(style.layer as usize) {
            let off = self.hidden.as_ref();
            let hidden = *self
                .met
                .entry((std::ptr::from_ref(scene.whole) as usize, style.layer))
                .or_insert_with(|| layer.is_hidden(off));
            if hidden {
                return false;
            }
        }
        place
            .to_device
            .transform_rect_bbox(bounds)
            .inflate(2.0, 2.0)
            .overlaps(place.surface.rect())
    }

    fn apply(
        &mut self,
        ctx: &mut RenderContext,
        scene: &Scene<'_>,
        style: Style,
        place: Placement,
    ) {
        match self.mask(scene, style.mask, place) {
            Some(mask) => ctx.set_mask(mask),
            None => ctx.reset_mask(),
        }
        ctx.set_blend_mode(self.blend_mode(style.blend));
    }

    /// In a knockout group: puts back what is under the group where `shape`
    /// draws. Returns `true` when only the shape was asked for, and is drawn.
    fn erase(
        &mut self,
        ctx: &mut RenderContext,
        place: Placement,
        shape: impl Fn(&mut RenderContext),
    ) -> bool {
        if !place.mode.knockout && !place.mode.shape {
            return false;
        }
        ctx.reset_mask();
        ctx.reset_paint_transform();
        ctx.set_paint(AlphaColor::from_rgba8(0, 0, 0, 255));
        if place.mode.shape {
            ctx.set_blend_mode(BlendMode::default());
            shape(ctx);
            return true;
        }
        ctx.set_blend_mode(BlendMode::new(Mix::Normal, Compose::DestOut));
        shape(ctx);
        if let Some(backdrop) = place.backdrop {
            ctx.set_paint_transform(ctx.transform().inverse());
            ctx.set_paint(image(
                backdrop.clone(),
                (Extend::Pad, Extend::Pad),
                ImageQuality::Low,
                1.0,
            ));
            ctx.set_blend_mode(BlendMode::new(Mix::Normal, Compose::Plus));
            shape(ctx);
            ctx.reset_paint_transform();
        }
        false
    }

    fn paint_op(&mut self, ctx: &mut RenderContext, scene: &Scene<'_>, op: Op, place: Placement) {
        match op {
            Op::Fill {
                path,
                rule,
                paint,
                to,
                bounds,
                style,
            } => {
                let bounds = bounds.get();
                if !self.visible(scene, style, bounds, place) {
                    return;
                }
                let path = filled(&scene.paths[path as usize], rule);
                self.queued += path.elements().len();
                self.queue_area(place.to_device.transform_rect_bbox(bounds), place.surface);
                let device = place.to_device * to.get();
                ctx.set_transform(device);
                ctx.set_fill_rule(fill_rule(rule));
                let path = &*near(&path, in_sight(device, place.surface.rect(), 0.0));
                if self.erase(ctx, place, |ctx| ctx.fill_path(path)) {
                    return;
                }
                self.apply(ctx, scene, style, place);
                let area = place.to_device.transform_rect_bbox(bounds);
                if let Some(clipped) = self.set_paint(ctx, scene, paint, area, place) {
                    ctx.fill_path(path);
                    if clipped {
                        ctx.pop_clip();
                    }
                }
            }
            Op::Stroke {
                path,
                stroke,
                paint,
                to,
                bounds,
                style,
                adjust,
            } => {
                let bounds = bounds.get();
                if !self.visible(scene, style, bounds, place) {
                    return;
                }
                let mut path = scene.paths[path as usize].to_path();
                // Its outline has two sides and joins.
                self.queued += 4 * path.elements().len();
                self.queue_area(place.to_device.transform_rect_bbox(bounds), place.surface);
                let mut device = place.to_device * to.get();
                let mut stroke = Cow::Borrowed(&scene.strokes[stroke as usize]);
                if adjust && let Some(snapped) = on_whole_pixels(&mut path, &stroke, device) {
                    stroke = Cow::Owned(snapped);
                    device = Affine::IDENTITY;
                }
                let stroke = &*stroke;
                if thinner_one_way(stroke, device) {
                    path.apply_affine(device);
                    device = Affine::IDENTITY;
                }
                let mut drawn = adjusted(stroke, device, false);
                // Its paint, fainter, when it is drawn whole for its dashes, or
                // widened to a pixel. Not where alpha is the shape.
                let mut faint = None;
                if let Some(&Paint::Solid([r, g, b, a])) = scene.paints.get(paint as usize)
                    && !(place.mode.knockout || place.mode.shape)
                {
                    let dashes = fine_dash_share(stroke, &drawn, device);
                    if dashes.is_some() {
                        drawn.dash_pattern = Default::default();
                    }
                    let thin = if scene.whole.faint_thin_strokes {
                        thin_share(stroke, device)
                    } else {
                        1.0
                    };
                    let share = dashes.unwrap_or(1.0) * thin;
                    if share < 1.0 {
                        faint = Some([r, g, b, (f64::from(a) * share).round() as u8]);
                    }
                }
                ctx.set_transform(device);
                let outline = single_segment_outline(&path, &drawn);
                let line = LineShape::new(&path, drawn, device, place);
                ctx.set_fill_rule(Fill::NonZero);
                let shape = |ctx: &mut RenderContext| match &outline {
                    Some(outline) => ctx.fill_path(outline),
                    None => line.draw(ctx),
                };
                if self.erase(ctx, place, shape) {
                    return;
                }
                self.apply(ctx, scene, style, place);
                let area = place.to_device.transform_rect_bbox(bounds);
                if let Some(clipped) = self.set_paint(ctx, scene, paint, area, place) {
                    if let Some([r, g, b, a]) = faint {
                        ctx.set_paint(AlphaColor::from_rgba8(r, g, b, a));
                    }
                    shape(ctx);
                    if clipped {
                        ctx.pop_clip();
                    }
                }
            }
            Op::Glyphs {
                start,
                end,
                to,
                stroke,
                bold,
                paint,
                bounds,
                style,
            } => {
                let bounds = bounds.get();
                if !self.visible(scene, style, bounds, place) {
                    return;
                }
                self.glyphs(
                    ctx,
                    scene,
                    start..end,
                    to,
                    stroke,
                    bold,
                    paint,
                    bounds,
                    style,
                    place,
                );
            }
            Op::Picture {
                picture,
                paint,
                to,
                interpolate,
                bounds,
                style,
            } => {
                if !self.visible(scene, style, bounds.get(), place) {
                    return;
                }
                self.picture(
                    ctx,
                    scene,
                    picture,
                    paint,
                    to,
                    interpolate,
                    bounds.get(),
                    style,
                    place,
                );
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn glyphs(
        &mut self,
        ctx: &mut RenderContext,
        scene: &Scene<'_>,
        run: std::ops::Range<u32>,
        to: Affine32,
        stroke: u32,
        bold: bool,
        paint: u32,
        bounds: Rect,
        style: Style,
        place: Placement,
    ) {
        let to = to.get();
        let glyphs = &scene.glyphs[run.start as usize..run.end as usize];
        // A glyph is a few tens of elements.
        self.queued += 32 * glyphs.len();
        let area = place.to_device.transform_rect_bbox(bounds);
        let device = place.to_device * to;
        let solid = matches!(scene.paints[paint as usize], Paint::Solid(_));
        let stroke =
            (stroke != NONE).then(|| adjusted(&scene.strokes[stroke as usize], device, !bold));
        ctx.set_fill_rule(Fill::NonZero);
        if solid && stroke.is_none() {
            for glyph in glyphs {
                if self.out_of_time() {
                    return;
                }
                let full = device * glyph.to.get();
                let [a, b, c, d, e, f] = full.as_coeffs();
                let ppem = d.abs() * 1000.0;
                let Some(path) = self.shape(scene, glyph.outline) else {
                    continue;
                };
                let at = if glyph.snap && b == 0.0 && SNAPPED_PPEM.contains(&ppem) {
                    // Not `round`: a tie must fall the same way whatever row a
                    // band starts at.
                    Affine::new([a, b, c, d, e, (f + 0.5).floor()])
                } else {
                    full
                };
                ctx.set_transform(at);
                let path = near(&path, in_sight(at, place.surface.rect(), 0.0));
                if self.erase(ctx, place, |ctx| ctx.fill_path(&path)) {
                    continue;
                }
                self.apply(ctx, scene, style, place);
                if self.set_paint(ctx, scene, paint, area, place).is_some() {
                    ctx.fill_path(&path);
                }
            }
            return;
        }
        ctx.set_transform(device);
        for glyph in glyphs {
            if self.out_of_time() {
                return;
            }
            let Some(shape) = self.shape(scene, glyph.outline) else {
                continue;
            };
            let path = &(glyph.to.get() * shape.as_ref().clone());
            let line = stroke
                .as_ref()
                .map(|stroke| LineShape::new(path, stroke.clone(), device, place));
            let path = &*near(path, in_sight(device, place.surface.rect(), 0.0));
            let draw = |ctx: &mut RenderContext| match &line {
                Some(line) => line.draw(ctx),
                None => ctx.fill_path(path),
            };
            if self.erase(ctx, place, draw) {
                continue;
            }
            self.apply(ctx, scene, style, place);
            if let Some(clipped) = self.set_paint(ctx, scene, paint, area, place) {
                draw(ctx);
                if clipped {
                    ctx.pop_clip();
                }
            }
        }
    }

    /// The outline of a glyph, from the scene's cache, which is emptied when it
    /// passes `max_scene_bytes`.
    fn shape(&mut self, scene: &Scene<'_>, outline: u32) -> Option<Rc<BezPath>> {
        if let Some(path) = scene.shapes.borrow().paths.get(&outline) {
            return Some(path.clone());
        }
        let path = Rc::new(scene.outlines.get(outline as usize)?.path());
        let bytes = (std::mem::size_of_val(path.elements()) + 64) as u64;
        let mut cache = scene.shapes.borrow_mut();
        if self
            .limits
            .max_scene_bytes
            .is_some_and(|max| cache.bytes + bytes > max)
        {
            cache.paths.clear();
            cache.bytes = 0;
        }
        cache.bytes += bytes;
        cache.paths.insert(outline, path.clone());
        Some(path)
    }

    /// Makes `paint` the context's, for a shape that covers `area` of the
    /// device. `None` when nothing is to be drawn, `Some(true)` when a clip of
    /// the paint's was pushed.
    fn set_paint(
        &mut self,
        ctx: &mut RenderContext,
        scene: &Scene<'_>,
        paint: u32,
        area: Rect,
        place: Placement,
    ) -> Option<bool> {
        let device = *ctx.transform();
        let area = area.intersect(place.surface.rect()).expand();
        match scene.paints.get(paint as usize)? {
            Paint::Solid([r, g, b, a]) => {
                ctx.reset_paint_transform();
                ctx.set_paint(AlphaColor::from_rgba8(*r, *g, *b, *a));
                Some(false)
            }
            Paint::Shading(shading) => {
                if area.width() < 1.0 || area.height() < 1.0 {
                    return None;
                }
                // What a sampled shading was cut to, when only that shows.
                let mut cut = None;
                let (paint, to_scene): (PaintType, Affine) = match shading.gradient(self.deadline) {
                    Some(gradient) => {
                        let stops: Vec<ColorStop> = gradient
                            .stops
                            .iter()
                            .map(|&(offset, color)| ColorStop {
                                offset,
                                color: DynamicColor::from_alpha_color(AlphaColor::<Srgb>::new(
                                    color,
                                )),
                            })
                            .collect();
                        let base = match gradient.kind {
                            GradientKind::Linear { start, end } => {
                                peniko::Gradient::new_linear(start, end)
                            }
                            GradientKind::Radial {
                                start,
                                start_radius,
                                end,
                                end_radius,
                            } => peniko::Gradient::new_two_point_radial(
                                start,
                                start_radius,
                                end,
                                end_radius,
                            ),
                        };
                        // Built again for each fill the gradient paints.
                        if !self.hold(gradient_bytes(&gradient.stops)) {
                            return None;
                        }
                        let paint = base.with_extend(Extend::Pad).with_stops(stops.as_slice());
                        (paint.into(), gradient.transform)
                    }
                    None => {
                        // Sampled for the pixels the clips and the shading
                        // leave, with a margin for the filtering. A whole number
                        // of pixels is cut off, so the samples stay where they
                        // were.
                        let area = if on_pixel_grid(place.to_device) {
                            let extent = shading
                                .extent()
                                .map(|extent| place.to_device.transform_rect_bbox(extent).expand());
                            let painted =
                                extent.map_or(place.within, |e| e.intersect(place.within));
                            let smaller = area.intersect(painted.inflate(2.0, 2.0));
                            cut = (extent.is_some() && smaller != area).then_some(smaller);
                            smaller
                        } else {
                            area
                        };
                        if area.width() < 1.0 || area.height() < 1.0 {
                            return None;
                        }
                        let over = place.to_device.inverse().transform_rect_bbox(area);
                        let scale = max_factor(place.to_device);
                        let mut data = Vec::new();
                        let mut opaque = true;
                        let (width, height, grid) =
                            shading.sample(over, scale, self.deadline, &mut |sample: [f32; 4]| {
                                let p = AlphaColor::<Srgb>::new(sample).premultiply().to_rgba8();
                                opaque &= p.a == 255;
                                data.extend_from_slice(&[p.r, p.g, p.b, p.a]);
                            });
                        let (Ok(width), Ok(height)) = (u16::try_from(width), u16::try_from(height))
                        else {
                            self.gap(Gap::OutputSize);
                            return None;
                        };
                        let pixmap = Arc::new(pixmap(data, width, height, opaque));
                        if !self.keep(&pixmap) {
                            return None;
                        }
                        (
                            image(
                                pixmap,
                                (Extend::Pad, Extend::Pad),
                                ImageQuality::Medium,
                                1.0,
                            )
                            .into(),
                            grid,
                        )
                    }
                };
                // The time may have run out in the shading, whose colours are
                // then not all there.
                self.note_time(true);
                // A function given up for the time has failed too.
                if shading.failed() && !self.stopped {
                    self.gap(Gap::Skipped);
                }
                let clip = shading.clip();
                if let Some(clip) = clip {
                    self.queued += clip.elements().len();
                    let rule = *ctx.fill_rule();
                    ctx.set_transform(place.to_device);
                    ctx.push_clip_path(clip);
                    ctx.set_fill_rule(rule);
                    ctx.set_transform(device);
                } else if let Some(cut) = cut {
                    // Outside it the fill would only repeat the clear edge of
                    // the samples, pixel by pixel.
                    let rule = *ctx.fill_rule();
                    ctx.set_transform(Affine::IDENTITY);
                    ctx.set_fill_rule(Fill::NonZero);
                    ctx.push_clip_path(&cut.to_path(0.1));
                    ctx.set_fill_rule(rule);
                    ctx.set_transform(device);
                }
                ctx.set_paint_transform(device.inverse() * place.to_device * to_scene);
                ctx.set_paint(paint);
                Some(clip.is_some() || cut.is_some())
            }
            Paint::Tiling(tiling) => {
                let (image, to_scene) = self.tile(scene, *tiling, area, place)?;
                ctx.set_paint_transform(device.inverse() * place.to_device * to_scene);
                ctx.set_paint(image);
                Some(false)
            }
        }
    }

    /// The pattern's cell as an image, and its transform to the scene.
    fn tile(
        &mut self,
        scene: &Scene<'_>,
        tiling: Tiling,
        area: Rect,
        place: Placement,
    ) -> Option<(Image, Affine)> {
        let cell = &Scene::new(scene.whole.scenes.get(tiling.cell as usize)?, self.pass);
        let to_device = place.to_device * tiling.matrix;
        let area = to_device.inverse().transform_rect_bbox(area);
        let [a, b, c, d, _, _] = to_device.as_coeffs();
        let margin = 2.0 / a.hypot(b).min(c.hypot(d));
        let content = content(cell, tiling.bbox, margin)?;
        let axis = |scale: f64, start: f64, content: (f64, f64), step: f32, over: (f64, f64)| {
            TileAxis::new(scale, start, content, f64::from(step.abs()), over)
        };
        let x = axis(
            a.hypot(b),
            tiling.bbox.x0,
            (content.x0, content.x1),
            tiling.step[0],
            (area.x0, area.x1),
        );
        let y = axis(
            c.hypot(d),
            tiling.bbox.y0,
            (content.y0, content.y1),
            tiling.step[1],
            (area.y0, area.y1),
        );
        let (Some(x), Some(y)) = (x, y) else {
            self.gap(Gap::OutputSize);
            return None;
        };
        let pixels = u64::from(x.size) * u64::from(y.size);
        if self
            .limits
            .max_output_pixels
            .is_some_and(|max| pixels > max)
        {
            self.gap(Gap::OutputSize);
            return None;
        }
        let into =
            Affine::scale_non_uniform(x.scale, y.scale) * Affine::translate((-x.start, -y.start));
        let columns = x.copies.clone();
        let (step_x, step_y) = (x.step, y.step);
        let mut views = y.copies.clone().flat_map(move |j| {
            columns.clone().map(move |i| {
                into * Affine::translate((f64::from(i) * step_x, f64::from(j) * step_y))
            })
        });
        let pixmap = self.render(
            cell,
            0..cell.ops.len(),
            Surface {
                width: x.size,
                height: y.size,
            },
            &mut views,
            None,
            &mut Vec::new(),
            Mode::default(),
        );
        let pixmap = Arc::new(pixmap);
        if !self.keep(&pixmap) {
            return None;
        }
        let image = image(
            pixmap,
            (x.extend, y.extend),
            ImageQuality::Medium,
            tiling.opacity,
        );
        let to_scene = tiling.matrix
            * Affine::translate((x.start, y.start))
            * Affine::scale_non_uniform(1.0 / x.scale, 1.0 / y.scale);
        Some((image, to_scene))
    }

    fn mask(&mut self, scene: &Scene<'_>, index: u32, place: Placement) -> Option<Mask> {
        let mask = scene.masks.get(index as usize)?;
        // A mask is computed in its own colours: its content has no variants.
        let content = &Scene::new(scene.whole.scenes.get(mask.scene as usize)?, None);
        let surface = place.surface;
        let size = [surface.width, surface.height];
        let by = (
            std::ptr::from_ref(scene.whole) as usize,
            index,
            place.to_device.as_coeffs().map(f64::to_bits),
        );
        let key_of = |x, y, part: Surface| {
            let at = [size[0], size[1], x, y, part.width, part.height];
            (by.0, by.1, at, by.2)
        };
        let whole = key_of(0, 0, surface);
        if let Some(mask) = self.masks.get(&whole) {
            return Some(mask.clone());
        }
        // Made only where the clips let it show, and zero elsewhere.
        let (mut x0, mut y0, mut part) = surface.part(place.within);
        let mut key = key_of(x0, y0, part);
        if let Some(mask) = self.masks.get(&key) {
            return Some(mask.clone());
        }
        if key != whole {
            // One mask under many clips is made whole once its parts have cost
            // as much, a small one counted as a 64th.
            let all = u64::from(surface.width) * u64::from(surface.height);
            let spent = self.mask_parts.entry(by).or_default();
            *spent += (u64::from(part.width) * u64::from(part.height)).max(all / 64);
            if *spent >= all {
                (x0, y0, part, key) = (0, 0, surface, whole);
            }
        }
        let to_part = Affine::translate((-f64::from(x0), -f64::from(y0))) * place.to_device;
        let mut under = Pixmap::new(part.width, part.height);
        let [r, g, b, _] = mask.background;
        if mask.luminosity && (r, g, b) != (0, 0, 0) {
            let mut ctx = self.context(part);
            ctx.set_paint(AlphaColor::from_rgba8(r, g, b, 255));
            ctx.fill_rect(&part.rect());
            self.flush(&ctx, &mut under);
        }
        let drawn = self.render(
            content,
            0..content.ops.len(),
            part,
            &mut std::iter::once(to_part),
            Some(under),
            &mut Vec::new(),
            Mode::default(),
        );
        let mut made = if mask.luminosity {
            Mask::new_luminance(&drawn)
        } else {
            Mask::new_alpha(&drawn)
        };
        if mask.transfer.is_some() || (part.width, part.height) != (surface.width, surface.height) {
            let wide = usize::from(surface.width);
            let mut values = vec![0; wide * usize::from(surface.height)];
            for y in 0..part.height {
                let at = usize::from(y0 + y) * wide + usize::from(x0);
                for (x, value) in (0..part.width).zip(&mut values[at..]) {
                    let made = made.sample(x, y);
                    *value = mask
                        .transfer
                        .as_ref()
                        .map_or(made, |t| t[usize::from(made)]);
                }
            }
            made = Mask::from_parts(values, surface.width, surface.height);
        }
        // The masks kept are held to one canvas of the output limit.
        let pixels = u64::from(surface.width) * u64::from(surface.height);
        self.mask_pixels += pixels;
        if self
            .limits
            .max_output_pixels
            .is_some_and(|max| self.mask_pixels > max)
        {
            self.masks.clear();
            self.mask_pixels = pixels;
        }
        self.masks.insert(key, made.clone());
        // The context keeps it after the cache has let it go.
        if !self.hold(pixels) {
            return None;
        }
        Some(made)
    }

    fn decoded(
        &mut self,
        scene: &Scene<'_>,
        picture: u32,
        want: (u32, u32),
        window: Window,
    ) -> Option<(Arc<Pixmap>, bool)> {
        let source = scene.pictures.get(picture as usize)?;
        let key = (
            Rc::as_ptr(source).cast::<u8>() as usize,
            want.0,
            want.1,
            window,
        );
        let file = source.file_key();
        let mut found = self.held.borrow_mut().get(key);
        if found.is_none() {
            let mut held = self.held.borrow_mut();
            found = file.and_then(|file| held.elsewhere(file, want, window));
            if let Some(found) = &found {
                held.put(key, found.clone(), self.limits.max_scene_bytes);
            }
        }
        let made = found.unwrap_or_else(|| {
            let begun = now();
            let made = match source.decode(want, window, self.limits, self.deadline) {
                Ok(Pixels {
                    width,
                    height,
                    data,
                    opaque,
                    gap,
                    ..
                }) => match (u16::try_from(width), u16::try_from(height)) {
                    (Ok(w), Ok(h)) => Held::Pixels {
                        pixmap: Arc::new(pixmap(data, w, h, opaque)),
                        opaque,
                        gap,
                    },
                    _ => Held::Refused(Gap::PictureSize),
                },
                Err(gap) => Held::Refused(gap),
            };
            // A picture cut by the time is decoded again for the next tile,
            // unless it took most of the time by itself: every tile would.
            let took = begun.zip(now()).map(|(from, to)| to.saturating_sub(from));
            let slow = took
                .zip(self.limits.max_page_time)
                .is_some_and(|(took, max)| took >= max / 2);
            if slow || made.gap() != Some(Gap::Time) {
                let max = self.limits.max_scene_bytes;
                let mut held = self.held.borrow_mut();
                if let Some(file) = file {
                    held.offer(file, want, window, &made);
                }
                held.put(key, made.clone(), max);
            }
            made
        });
        match made {
            Held::Pixels {
                pixmap,
                opaque,
                gap,
            } => {
                if let Some(gap) = gap {
                    self.gap(gap);
                }
                Some((pixmap, opaque))
            }
            Held::Refused(gap) => {
                self.gap(gap);
                None
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn picture(
        &mut self,
        ctx: &mut RenderContext,
        scene: &Scene<'_>,
        picture: u32,
        paint: u32,
        to: Affine32,
        interpolate: bool,
        bounds: Rect,
        style: Style,
        place: Placement,
    ) {
        let Some(source) = scene.pictures.get(picture as usize) else {
            return;
        };
        let size = source.size();
        let device = place.to_device * to.get();
        if !(place.mode.knockout || place.mode.shape)
            && let Some(&Paint::Solid(colour)) = scene.paints.get(paint as usize)
            && is_small_reduced(device, size)
        {
            // To a quarter of a pixel, so that a glyph met again is found.
            let [a, b, c, d, e, f] = device.as_coeffs();
            let [e, f] = [e, f].map(|v| (v * 4.0).round() / 4.0);
            let whole = Vec2::new(e.floor(), f.floor());
            let device = Affine::new([a, b, c, d, e - whole.x, f - whole.y]);
            let key = (
                Rc::as_ptr(source).cast::<u8>() as usize,
                [a, b, c, d, e - whole.x, f - whole.y].map(f64::to_bits),
                colour,
            );
            let tinted = match self.inked.get(&key) {
                Some(tinted) => tinted.clone(),
                None => {
                    let Some((pixels, _)) = self.decoded(scene, picture, size, Window::default())
                    else {
                        return;
                    };
                    let Some(tinted) = covered(&pixels, device, colour) else {
                        return;
                    };
                    let tinted = Arc::new(tinted);
                    let bytes = tinted.data_as_u8_slice().len();
                    if self.inked_bytes + bytes > INKED_BYTES {
                        self.inked.clear();
                        self.inked_bytes = 0;
                    }
                    self.inked_bytes += bytes;
                    self.inked.insert(key, tinted.clone());
                    tinted
                }
            };
            if !self.keep(&tinted) {
                return;
            }
            let all = Rect::new(0.0, 0.0, size.0.into(), size.1.into());
            let at = whole + device.transform_rect_bbox(all).expand().origin().to_vec2();
            let area = Rect::new(0.0, 0.0, tinted.width().into(), tinted.height().into());
            self.apply(ctx, scene, style, place);
            ctx.set_transform(Affine::translate(at));
            ctx.reset_paint_transform();
            ctx.set_paint(image(
                tinted,
                (Extend::Pad, Extend::Pad),
                ImageQuality::Low,
                1.0,
            ));
            ctx.fill_rect(&area);
            return;
        }
        let [a, b, c, d, _, _] = device.as_coeffs();
        let side = |scale: f64, pixels: u32| {
            (scale * f64::from(pixels))
                .ceil()
                .clamp(1.0, f64::from(u16::MAX / 2)) as u32
        };
        // Never finer than the picture, so that a larger scale finds it kept.
        // A stencil is painted where it covers, and stretched to whole pixels
        // it would cover more: letters drawn as stencils come out heavier.
        let grid = match scene.paints.get(paint as usize) {
            Some(_) => None,
            None => Grid::of(device, size, place.edges),
        };
        let want = match &grid {
            Some(grid) => grid.want,
            None => (
                side(a.hypot(b), size.0).min(size.0.max(1)),
                side(c.hypot(d), size.1).min(size.1.max(1)),
            ),
        };
        let window = grid.as_ref().map(|grid| grid.window).unwrap_or_default();
        let Some((pixels, _)) = self.decoded(scene, picture, want, window) else {
            return;
        };
        if !self.keep(&pixels) {
            return;
        }
        let (width, height) = (f64::from(pixels.width()), f64::from(pixels.height()));
        let device = match &grid {
            Some(grid) => grid.device(width, height),
            None => {
                device
                    * Affine::scale_non_uniform(
                        f64::from(size.0) / width,
                        f64::from(size.1) / height,
                    )
            }
        };
        // Samples that are the pixels are copied.
        let exact =
            grid.is_some() && (pixels.width(), pixels.height()) == (want.0 as u16, want.1 as u16);
        let quad = Rect::new(0.0, 0.0, width, height);
        // Without /Interpolate, a picture magnified keeps sharp pixels. Below
        // twice, taking the nearest one would draw some twice as wide as
        // others, so they are blended as other readers do.
        let [a, b, c, d, _, _] = device.as_coeffs();
        let quality = if !exact && (interpolate || a.hypot(b).max(c.hypot(d)) < 2.0) {
            ImageQuality::Medium
        } else {
            ImageQuality::Low
        };
        let sampled = |pixels: Arc<Pixmap>| image(pixels, (Extend::Pad, Extend::Pad), quality, 1.0);
        ctx.set_transform(device);
        // Pictures cut into strips leave no seam. Under a pixel both ways one
        // is a dot, not a strip, and covers only its share.
        let placed = device.transform_rect_bbox(quad);
        if placed.width() >= 1.0 || placed.height() >= 1.0 {
            ctx.set_aliasing_threshold(Some(1));
        }
        // A stencil's shape is what it covers, a picture's its rectangle.
        let stencil = scene.paints.get(paint as usize).is_some();
        let done = self.erase(ctx, place, |ctx| {
            if stencil {
                ctx.set_paint(sampled(pixels.clone()));
            }
            ctx.fill_rect(&quad);
        });
        if done {
            ctx.set_aliasing_threshold(self.threshold());
            return;
        }
        self.apply(ctx, scene, style, place);
        ctx.reset_paint_transform();
        match scene.paints.get(paint as usize) {
            None => {
                ctx.set_paint(sampled(pixels));
                ctx.fill_rect(&quad);
            }
            Some(Paint::Solid([r, g, b, a])) => {
                let colour = [*r, *g, *b].map(|c| u32::from(c) * u32::from(*a) / 255);
                let mut data = Vec::with_capacity(pixels.data_as_u8_slice().len());
                for p in pixels.data_as_u8_slice().as_chunks::<4>().0 {
                    let cover = u32::from(p[3]);
                    let part = |c: u32| (c * cover / 255) as u8;
                    data.extend_from_slice(&[
                        part(colour[0]),
                        part(colour[1]),
                        part(colour[2]),
                        part(u32::from(*a)),
                    ]);
                }
                let tinted = Arc::new(self::pixmap(data, pixels.width(), pixels.height(), false));
                if self.keep(&tinted) {
                    ctx.set_paint(sampled(tinted));
                    ctx.fill_rect(&quad);
                }
            }
            Some(_) => {
                // A pattern, kept where the stencil covers.
                ctx.push_layer(None, Some(self.blend_mode(style.blend)), None, None, None);
                ctx.set_blend_mode(BlendMode::default());
                let area = place.to_device.transform_rect_bbox(bounds);
                if let Some(clipped) = self.set_paint(ctx, scene, paint, area, place) {
                    ctx.fill_rect(&quad);
                    if clipped {
                        ctx.pop_clip();
                    }
                    ctx.reset_mask();
                    ctx.reset_paint_transform();
                    ctx.set_blend_mode(BlendMode::new(Mix::Normal, Compose::DestIn));
                    ctx.set_paint(sampled(pixels));
                    ctx.fill_rect(&quad);
                }
                ctx.pop_layer();
            }
        }
        ctx.set_aliasing_threshold(self.threshold());
    }
}

/// The longest side of a stencil put on the page's pixels by [`covered`]: a
/// glyph's, not a scanned page's or a strip of one.
const SMALL_STENCIL: u32 = 512;

/// Whether `device` puts a small stencil upright or on its side, no larger than
/// it is and at least a pixel across both ways. Strips thinner than that, laid
/// side by side, would not add up to solid if each had only its share of ink.
fn is_small_reduced(device: Affine, size: (u32, u32)) -> bool {
    let placed = device.transform_rect_bbox(Rect::new(0.0, 0.0, size.0.into(), size.1.into()));
    size.0.max(size.1) <= SMALL_STENCIL
        && placed.width() >= 1.0
        && placed.height() >= 1.0
        && Grid::of(device, size, Rect::ZERO).is_some()
}

/// For each of `count` samples laid from `from`, `scale` pixels each and no
/// more than one: the first pixel it touches, and its share of that pixel and
/// of the next.
fn spans(from: f64, scale: f64, count: u16) -> Vec<(usize, [f32; 2])> {
    (0..count)
        .map(|i| {
            let (a, b) = (
                from + scale * f64::from(i),
                from + scale * (f64::from(i) + 1.0),
            );
            let (low, high) = (a.min(b).max(0.0), a.max(b));
            let first = low.floor();
            let near = (high.min(first + 1.0) - low).max(0.0);
            let next = (high - (first + 1.0)).max(0.0);
            (first as usize, [near as f32, next as f32])
        })
        .collect()
}

/// A stencil, given whole, as the pixels it touches, each with the share of it
/// that the ink covers: no ink outside the stencil, nothing stretched and
/// nothing filtered. `device` takes its pixels to the surface, one of them to
/// no more than a pixel. The first pixel returned is at the upper left of what
/// is touched.
fn covered(stencil: &Pixmap, device: Affine, [r, g, b, a]: [u8; 4]) -> Option<Pixmap> {
    let (width, height) = (stencil.width(), stencil.height());
    let all = Rect::new(0.0, 0.0, f64::from(width), f64::from(height));
    let area = device.transform_rect_bbox(all).expand();
    let (wide, tall) = (area.width() as usize, area.height() as usize);
    let limit = usize::from(SMALL_STENCIL as u16) + 2;
    if !(area.is_finite() && (1..=limit).contains(&wide) && (1..=limit).contains(&tall)) {
        return None;
    }
    // Upright or on its side, so one axis of the stencil alone says where a
    // sample falls across, and the other where it falls down.
    let [xx, yx, xy, yy, e, f] = device.as_coeffs();
    let turned = xx.abs() < xy.abs();
    let (across, down) = if turned {
        (
            spans(e - area.x0, xy, height),
            spans(f - area.y0, yx, width),
        )
    } else {
        (
            spans(e - area.x0, xx, width),
            spans(f - area.y0, yy, height),
        )
    };
    let mut ink = vec![0f32; wide * tall];
    let samples = stencil.data_as_u8_slice().as_chunks::<4>().0;
    for (i, sample) in samples.iter().enumerate() {
        if sample[3] == 0 {
            continue;
        }
        let (u, v) = (i % usize::from(width), i / usize::from(width));
        let (column, row) = if turned { (v, u) } else { (u, v) };
        let (x, shares_x) = across[column];
        let (y, shares_y) = down[row];
        for (row, share_y) in (y..tall).zip(shares_y) {
            let weight = f32::from(sample[3]) * share_y;
            for (column, share_x) in (x..wide).zip(shares_x) {
                ink[row * wide + column] += weight * share_x;
            }
        }
    }
    let colour = [r, g, b].map(|c| u32::from(c) * u32::from(a) / 255);
    let data = ink
        .iter()
        .flat_map(|&ink| {
            let cover = ink.round().min(255.0) as u32;
            [colour[0], colour[1], colour[2], u32::from(a)].map(|c| (c * cover / 255) as u8)
        })
        .collect();
    Some(pixmap(data, wide as u16, tall as u16, false))
}

/// A picture that is not turned, but by quarter turns, and not magnified: it
/// is averaged to the whole pixels it touches, so that nothing is left to
/// filter. Averaged to its size and then drawn between pixels, it would be
/// filtered twice. A side that a clip cuts at the picture's own edge keeps the
/// picture's place: its outer pixels are averaged over what the picture covers
/// of them.
struct Grid {
    /// The pixels touched.
    rect: Rect,
    /// The size to decode at, along the picture's own axes.
    want: (u32, u32),
    /// The part of those pixels the picture covers.
    window: Window,
    /// Whether the picture's first axis runs down or up the page, not across.
    swapped: bool,
    /// Whether the picture's axes run backwards.
    back: (bool, bool),
}

impl Grid {
    /// `device` takes the picture's pixels, `size` of them, to the surface,
    /// under clips whose sides are at `cut`.
    fn of(device: Affine, size: (u32, u32), cut: Rect) -> Option<Self> {
        // A part of a pixel over the whole picture that does not count.
        const SLACK: f64 = 0.01;
        // How far from the picture's edge a clip's side is still at it.
        const AT_EDGE: f64 = 0.125;
        let [a, b, c, d, e, f] = device.as_coeffs();
        let (width, height) = (f64::from(size.0), f64::from(size.1));
        let level = (b * width).abs() < SLACK && (c * height).abs() < SLACK;
        let swapped = !level && (a * width).abs() < SLACK && (d * height).abs() < SLACK;
        if !level && !swapped {
            return None;
        }
        // What one pixel of the picture covers across and down, and how many
        // of its pixels lie that way.
        let (across, down, columns, rows) = if swapped {
            (c, b, size.1, size.0)
        } else {
            (a, d, size.0, size.1)
        };
        if !(across.abs() <= 1.0 + 1e-6 && down.abs() <= 1.0 + 1e-6) {
            return None;
        }
        let touched = |from: f64, scale: f64, pixels: u32, clip: (f64, f64)| {
            let to = from + scale * f64::from(pixels);
            let (low, high) = (from.min(to), from.max(to));
            let start = (low + SLACK).floor();
            let count = ((high - SLACK).ceil() - start).max(1.0);
            // A picture at its own size between two pixels touches one more
            // than it has: it is moved to the nearest.
            if count > f64::from(pixels) {
                return ((low + 0.5 - SLACK).floor(), f64::from(pixels), [0, 0]);
            }
            let bare = |part: f64| (part * 8.0).round().clamp(0.0, 7.0) as u8;
            // Without a clip there, the picture is stretched to the pixel.
            let side = |edge: f64, clip: f64, part: f64| {
                if (edge - clip).abs() < AT_EDGE {
                    bare(part)
                } else {
                    0
                }
            };
            (
                start,
                count,
                [
                    side(low, clip.0, low - start),
                    side(high, clip.1, start + count - high),
                ],
            )
        };
        let (x, wide, bare_x) = touched(e, across, columns, (cut.x0, cut.x1));
        let (y, tall, bare_y) = touched(f, down, rows, (cut.y0, cut.y1));
        // Along one of the picture's axes: which end its first sample is at.
        let ends = |[low, high]: [u8; 2], back: bool| if back { (high, low) } else { (low, high) };
        // A side longer than a pixmap can have is for the other way to bound.
        let fits = |side: f64| (1.0..=f64::from(u16::MAX / 2)).contains(&side);
        if !(x.is_finite() && y.is_finite() && fits(wide) && fits(tall)) {
            return None;
        }
        let want = if swapped {
            (tall as u32, wide as u32)
        } else {
            (wide as u32, tall as u32)
        };
        let back = if swapped {
            (b < 0.0, c < 0.0)
        } else {
            (a < 0.0, d < 0.0)
        };
        let (first, second) = if swapped {
            (ends(bare_y, back.0), ends(bare_x, back.1))
        } else {
            (ends(bare_x, back.0), ends(bare_y, back.1))
        };
        Some(Self {
            rect: Rect::new(x, y, x + wide, y + tall),
            want,
            window: Window {
                lead: [first.0, second.0],
                trail: [first.1, second.1],
            },
            swapped,
            back,
        })
    }

    /// Takes a picture decoded at `width` by `height` to the pixels touched.
    fn device(&self, width: f64, height: f64) -> Affine {
        let r = self.rect;
        // The first axis, then the second: where it starts and what a sample
        // covers along the page.
        let along = |from: f64, to: f64, back: bool, samples: f64| {
            let step = (to - from) / samples;
            if back { (to, -step) } else { (from, step) }
        };
        if self.swapped {
            let (f, b) = along(r.y0, r.y1, self.back.0, width);
            let (e, c) = along(r.x0, r.x1, self.back.1, height);
            Affine::new([0.0, b, c, 0.0, e, f])
        } else {
            let (e, a) = along(r.x0, r.x1, self.back.0, width);
            let (f, d) = along(r.y0, r.y1, self.back.1, height);
            Affine::new([a, 0.0, 0.0, d, e, f])
        }
    }
}

/// The groups that need a buffer of their own, and those whose content blends.
struct Buffered {
    ends: HashMap<usize, usize>,
    blends: std::collections::HashSet<usize>,
}

/// A group that is not isolated and holds something that blends is drawn onto a
/// copy of what is under it, which only a buffer gives, and one in a knockout
/// group replaces what is there; so are their ancestors.
fn buffered_groups(scene: &Scene<'_>, range: std::ops::Range<usize>, mode: Mode) -> Buffered {
    let mut found = Buffered {
        ends: HashMap::new(),
        blends: Default::default(),
    };
    if mode.shape {
        return found;
    }
    let mut open: Vec<OpenGroup> = Vec::new();
    let end = range.end;
    for i in range {
        let blends = match scene.ops[i] {
            Op::Fill { style, .. }
            | Op::Stroke { style, .. }
            | Op::Glyphs { style, .. }
            | Op::Picture { style, .. } => style.blend != Blend::Normal,
            Op::PushGroup {
                blend,
                isolated,
                knockout,
                ..
            } => {
                let element = match open.last_mut() {
                    Some(parent) => {
                        parent.blends |= blend != Blend::Normal && !mode.alpha_only;
                        parent.knockout
                    }
                    None => mode.knockout,
                };
                open.push(OpenGroup {
                    start: i,
                    isolated,
                    knockout,
                    blends: false,
                    buffered: element,
                });
                false
            }
            Op::PopGroup => {
                close_group(&mut open, &mut found, i);
                false
            }
            _ => false,
        };
        if blends
            && !mode.alpha_only
            && let Some(group) = open.last_mut()
        {
            group.blends = true;
        }
    }
    // A scene cut at its limit leaves groups open.
    while !open.is_empty() {
        close_group(&mut open, &mut found, end);
    }
    found
}

struct OpenGroup {
    start: usize,
    isolated: bool,
    knockout: bool,
    /// Something in it blends with what is under it.
    blends: bool,
    /// It needs a buffer whatever it holds, or a group in it needs one.
    buffered: bool,
}

fn close_group(open: &mut Vec<OpenGroup>, found: &mut Buffered, end: usize) {
    let Some(group) = open.pop() else {
        return;
    };
    if group.blends {
        found.blends.insert(group.start);
    }
    // A group that is not isolated passes its blends on.
    let passed = group.blends && !group.isolated;
    let buffered = group.buffered || passed;
    if buffered {
        found.ends.insert(group.start, end);
    }
    if let Some(parent) = open.last_mut() {
        parent.buffered |= buffered;
        parent.blends |= passed;
    }
}

/// `to + (from - to) * t / 255`.
fn mix(to: &mut [u8; 4], from: &[u8; 4], t: u32) {
    for (to, &from) in to.iter_mut().zip(from) {
        *to = ((u32::from(*to) * (255 - t) + u32::from(from) * t + 127) / 255) as u8;
    }
}

/// Leaves in `drawn`, a group drawn onto `under`, what the group adds to it
/// (PDF 32000, 11.4.8). `own` has the group's own alpha.
fn lift_off(drawn: &mut Pixmap, under: &Pixmap, own: &Pixmap) {
    for ((pixel, under), own) in drawn
        .data_as_u8_slice_mut()
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(under.data_as_u8_slice().as_chunks::<4>().0)
        .zip(own.data_as_u8_slice().as_chunks::<4>().0)
    {
        if own[3] == 0 || pixel[3] == 0 {
            *pixel = [0; 4];
            continue;
        }
        let part = |c: u8| f32::from(c) / 255.0;
        let (alpha, all) = (part(own[3]), part(pixel[3]));
        for (to, &under_colour) in pixel[..3].iter_mut().zip(under) {
            // The colours with their alpha divided out, and the backdrop's
            // still multiplied by its own.
            let colour = part(*to) / all;
            let taken = (colour * part(under[3]) - part(under_colour)) * (1.0 / alpha - 1.0);
            *to = ((colour + taken).clamp(0.0, 1.0) * alpha * 255.0 + 0.5) as u8;
        }
        pixel[3] = own[3];
    }
}

/// `out + (drawn - out) * alpha * mask`: a group that was drawn onto a copy of
/// what is under it.
fn fade_in(out: &mut Pixmap, drawn: &Pixmap, alpha: f32, mask: Option<&Mask>) {
    let width = usize::from(out.width());
    let alpha = (alpha.clamp(0.0, 1.0) * 255.0 + 0.5) as u32;
    for (i, (to, from)) in out
        .data_as_u8_slice_mut()
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(drawn.data_as_u8_slice().as_chunks::<4>().0)
        .enumerate()
    {
        // A group leaves most of its surface as it was.
        if to == from {
            continue;
        }
        let mask = mask.map_or(255, |m| {
            u32::from(m.sample((i % width) as u16, (i / width) as u16))
        });
        mix(to, from, alpha * mask / 255);
    }
}

/// The pixels of the surface that the marks of the operations `range` can
/// reach, `None` for none: left, top and size. The corner is on a multiple of 4,
/// which the rasterizer's tiles are, so that a part drawn alone has the pixels
/// it has drawn whole.
fn marked(
    scene: &Scene<'_>,
    range: std::ops::Range<usize>,
    place: Placement,
) -> Option<(u16, u16, Surface)> {
    let bounds = |op: &Op| match op {
        Op::Fill { bounds, .. }
        | Op::Stroke { bounds, .. }
        | Op::Glyphs { bounds, .. }
        | Op::Picture { bounds, .. } => Some(bounds.get()),
        _ => None,
    };
    let union = |a: Option<Rect>, b: Rect| Some(a.map_or(b, |a| a.union(b)));
    let mut all: Option<Rect> = None;
    for op in scene.ops.get(range)? {
        let found = match *op {
            Op::Repeat { start, end, by } => scene
                .ops
                .get(start as usize..end as usize)
                .unwrap_or_default()
                .iter()
                .filter_map(bounds)
                .fold(None, union)
                .map(|b| by.get().transform_rect_bbox(b)),
            ref op => bounds(op),
        };
        if let Some(found) = found {
            all = union(all, found);
        }
    }
    // Thin strokes are widened and edges cover the pixels they touch.
    let device = place
        .to_device
        .transform_rect_bbox(all?)
        .inflate(3.0, 3.0)
        .intersect(place.surface.rect());
    if device.width() <= 0.0 || device.height() <= 0.0 {
        return None;
    }
    let first = |v: f64| (v as u16) & !3;
    let last = |v: f64, size: u16| (v.ceil() as u16).min(size);
    let (x, y) = (first(device.x0), first(device.y0));
    let surface = Surface {
        width: last(device.x1, place.surface.width) - x,
        height: last(device.y1, place.surface.height) - y,
    };
    Some((x, y, surface))
}

/// Whether anything of the scene or of its cells keeps what is under it in the
/// pass `pass`.
#[cfg(feature = "pdf")]
fn keeps_something(scene: &Recorded<'_>, pass: usize) -> bool {
    Scene::new(scene, Some(pass)).ops.iter().any(|op| match op {
        Op::Fill { style, .. }
        | Op::Stroke { style, .. }
        | Op::Glyphs { style, .. }
        | Op::Picture { style, .. } => style.blend == Blend::Keep,
        _ => false,
    }) || scene.scenes.iter().any(|cell| keeps_something(cell, pass))
}

/// The part of `from` at `x`, `y`, the size of `surface`, which it holds.
fn crop(from: &Pixmap, x: u16, y: u16, surface: Surface) -> Pixmap {
    let mut part = Pixmap::new(surface.width, surface.height);
    let row = usize::from(surface.width) * 4;
    let width = usize::from(from.width()) * 4;
    let start = usize::from(y) * width + usize::from(x) * 4;
    let rows = from.data_as_u8_slice()[start..].chunks(width);
    for (to, from) in part.data_as_u8_slice_mut().chunks_exact_mut(row).zip(rows) {
        to.copy_from_slice(&from[..row]);
    }
    part.set_may_have_transparency(from.may_have_transparency());
    part
}

/// Puts `part`, as [`crop`] gave it, back into `into`.
fn paste(into: &mut Pixmap, part: &Pixmap, x: u16, y: u16) {
    let row = usize::from(part.width()) * 4;
    let width = usize::from(into.width()) * 4;
    let start = usize::from(y) * width + usize::from(x) * 4;
    let rows = into.data_as_u8_slice_mut()[start..].chunks_mut(width);
    for (to, from) in rows.zip(part.data_as_u8_slice().chunks_exact(row)) {
        to[..row].copy_from_slice(from);
    }
    into.set_may_have_transparency(true);
}

/// The bounds of the knockout group `at` when it holds two marks and no more,
/// as a path filled and stroked does.
fn pair_bounds(scene: &Scene<'_>, at: usize, knockout: bool) -> Option<Rect> {
    let bounds = |op: &Op| match op {
        Op::Fill { bounds, .. } | Op::Stroke { bounds, .. } | Op::Glyphs { bounds, .. } => {
            Some(bounds.get())
        }
        _ => None,
    };
    if !knockout || !matches!(scene.ops.get(at + 3), Some(Op::PopGroup)) {
        return None;
    }
    let first = bounds(scene.ops.get(at + 1)?)?;
    Some(first.union(bounds(scene.ops.get(at + 2)?)?))
}

/// Whether anything in the scene from the operation `from` on looks otherwise
/// over white paper than over nothing: the blend modes that do not keep the
/// colour of what is painted on white.
fn blends_with_paper(scene: &Scene<'_>, from: usize) -> bool {
    let changes = |blend| !matches!(blend, Blend::Normal | Blend::Multiply | Blend::Darken);
    let ops = scene.ops.get(from..).unwrap_or_default();
    ops.iter().any(|op| match op {
        Op::Fill { style, .. }
        | Op::Stroke { style, .. }
        | Op::Glyphs { style, .. }
        | Op::Picture { style, .. } => changes(style.blend),
        Op::PushGroup { blend, .. } => changes(*blend),
        _ => false,
    })
}

/// Puts `background`, straight RGBA, under the premultiplied pixels of `page`.
fn lay_on(page: &mut Pixmap, [r, g, b, a]: [u8; 4]) {
    // `straight_alpha` relies on an opaque background making every pixel opaque.
    if a == 0 {
        return;
    }
    let times = |x: u32, y: u32| (x * y + 127) / 255;
    let under = [r, g, b, 255].map(|c| times(u32::from(c), u32::from(a)));
    for pixel in page.data_as_u8_slice_mut().as_chunks_mut::<4>().0 {
        let through = 255 - u32::from(pixel[3]);
        for (to, under) in pixel.iter_mut().zip(under) {
            *to = (u32::from(*to) + times(under, through)).min(255) as u8;
        }
    }
}

/// The straight RGBA of a page laid on `background`. Over an opaque one every
/// pixel is opaque, premultiplied is straight, and no alpha is divided out.
fn straight_alpha(page: Pixmap, background: [u8; 4]) -> Vec<u8> {
    page.take_rgba8(if background[3] == 255 {
        ImageAlphaType::AlphaPremultiplied
    } else {
        ImageAlphaType::Alpha
    })
}

/// Draws `pixmap` over the whole context.
fn put(ctx: &mut RenderContext, pixmap: Pixmap) {
    let rect = Rect::new(
        0.0,
        0.0,
        f64::from(pixmap.width()),
        f64::from(pixmap.height()),
    );
    ctx.set_transform(Affine::IDENTITY);
    ctx.reset_paint_transform();
    ctx.reset_mask();
    ctx.set_blend_mode(BlendMode::default());
    ctx.set_paint(image(
        Arc::new(pixmap),
        (Extend::Pad, Extend::Pad),
        ImageQuality::Low,
        1.0,
    ));
    ctx.fill_rect(&rect);
}

fn pixmap(data: Vec<u8>, width: u16, height: u16, opaque: bool) -> Pixmap {
    Pixmap::from_parts(
        data,
        width,
        height,
        PixelMetadata {
            may_have_transparency: !opaque,
            ..Default::default()
        },
    )
}

fn image(
    pixmap: Arc<Pixmap>,
    (x_extend, y_extend): (Extend, Extend),
    quality: ImageQuality,
    alpha: f32,
) -> Image {
    Image {
        image: ImageSource::Pixmap(pixmap),
        sampler: ImageSampler {
            x_extend,
            y_extend,
            quality,
            alpha,
        },
    }
}

/// What an open clip takes in the rasterizer, about: a copy of its path and the
/// coverage along its edge on `surface`.
fn clip_cost(scene: &Scene<'_>, path: u32, device: Affine, surface: Surface) -> u64 {
    let path = scene.paths[path as usize].to_path();
    let area = device
        .transform_rect_bbox(path.control_box())
        .intersect(surface.rect());
    let edge = 2.0 * (area.width().max(0.0) + area.height().max(0.0));
    (path.elements().len() * 2 * size_of::<PathEl>()) as u64 + 4 * edge as u64 + 64
}

/// Whether `path` is one rectangle whose sides are those of the pixels once
/// taken there by `device`.
fn is_upright_rect(path: &BezPath, device: Affine) -> bool {
    let [PathEl::MoveTo(start), rest @ ..] = path.elements() else {
        return false;
    };
    let rest = rest.strip_suffix(&[PathEl::ClosePath]).unwrap_or(rest);
    let mut corners = vec![device * *start];
    for element in rest {
        let PathEl::LineTo(to) = element else {
            return false;
        };
        corners.push(device * *to);
        if corners.len() > 5 {
            return false;
        }
    }
    // A side drawn back to the start.
    if corners.len() == 5 && corners[4].distance(corners[0]) < 1e-3 {
        corners.pop();
    }
    if corners.len() != 4 {
        return false;
    }
    let flat = |i: usize| (corners[(i + 1) % 4].y - corners[i].y).abs() < 1e-3;
    let tall = |i: usize| (corners[(i + 1) % 4].x - corners[i].x).abs() < 1e-3;
    (flat(0) && tall(1) && flat(2) && tall(3)) || (tall(0) && flat(1) && tall(2) && flat(3))
}

/// The pixels a clip thinner than one of them touches, when it is a rectangle
/// that holds one picture and nothing else: a picture cut into strips, each
/// clipped to itself, comes out pale and striped under clips that cover parts
/// of pixels.
fn sliver(scene: &Scene<'_>, at: usize, path: u32, device: Affine) -> Option<Rect> {
    if !matches!(
        (scene.ops.get(at + 1), scene.ops.get(at + 2)),
        (Some(Op::Picture { .. }), Some(Op::PopClip))
    ) {
        return None;
    }
    let path = scene.paths[path as usize].to_path();
    let area = device.transform_rect_bbox(path.control_box());
    ((area.width() < 1.0 || area.height() < 1.0) && is_upright_rect(&path, device))
        .then(|| area.expand())
}

/// Clips by `path`, which the operation at `at` pushes: every clip goes through
/// here, when it is met and when it is put back.
fn push_clip(
    ctx: &mut RenderContext,
    scene: &Scene<'_>,
    at: usize,
    path: u32,
    rule: Rule,
    device: Affine,
) {
    if let Some(pixels) = sliver(scene, at, path, device) {
        ctx.set_transform(Affine::IDENTITY);
        ctx.set_fill_rule(Fill::NonZero);
        ctx.push_clip_path(&pixels.to_path(0.1));
        return;
    }
    ctx.set_transform(device);
    ctx.set_fill_rule(fill_rule(rule));
    let surface = Rect::new(0.0, 0.0, ctx.width().into(), ctx.height().into());
    let path = filled(&scene.paths[path as usize], rule);
    ctx.push_clip_path(&near(&path, in_sight(device, surface, 0.0)));
}

/// What of `surface` a path drawn through `device` can show, in the path's
/// coordinates, with `room` around it in the same.
fn in_sight(device: Affine, surface: Rect, room: f64) -> Rect {
    device
        .inverse()
        .transform_rect_bbox(surface.inflate(2.0, 2.0))
        .inflate(room, room)
}

/// What open clips leave: the pixels in sight, and the sides of those that are
/// rectangles where they are.
#[derive(Clone, Copy)]
struct Sight {
    within: Rect,
    edges: Rect,
}

/// What the innermost clip open leaves of `surface`.
fn sight(boxes: &[Sight], surface: Surface) -> Sight {
    boxes.last().copied().unwrap_or_else(|| Sight {
        within: surface.rect(),
        edges: surface.rect(),
    })
}

/// What the clip that the operation at `at` pushes leaves of `under`.
fn clip_box(scene: &Scene<'_>, at: usize, to_device: Affine, under: Sight) -> Sight {
    let Some(&Op::PushClip { path, to, .. }) = scene.ops.get(at) else {
        return under;
    };
    let device = to_device * to.get();
    let path = scene.paths[path as usize].to_path();
    let area = device.transform_rect_bbox(path.control_box());
    if !area.is_finite() {
        return under;
    }
    Sight {
        within: area.expand().intersect(under.within),
        edges: if is_upright_rect(&path, device) {
            area.intersect(under.edges)
        } else {
            under.edges
        },
    }
}

/// Whether `to_device` is one scale for both axes, turned by quarter turns: a
/// grid sampled at that scale has a sample a pixel.
fn on_pixel_grid(to_device: Affine) -> bool {
    let [a, b, c, d, _, _] = to_device.as_coeffs();
    (b == 0.0 && c == 0.0 && a.abs() == d.abs()) || (a == 0.0 && d == 0.0 && b.abs() == c.abs())
}

fn replay(ctx: &mut RenderContext, scene: &Scene<'_>, clips: &[(usize, Affine)]) {
    for &(i, to_device) in clips {
        if let Some(&Op::PushClip { path, rule, to }) = scene.ops.get(i) {
            push_clip(ctx, scene, i, path, rule, to_device * to.get());
        }
    }
}

/// The path to give vello_cpu to fill `path` with `rule`.
fn filled(path: &PackedPath, rule: Rule) -> BezPath {
    match rule {
        Rule::NonZero => path.to_path(),
        Rule::EvenOdd => turned_by_depth(path.to_path()),
    }
}

fn fill_rule(rule: Rule) -> Fill {
    match rule {
        Rule::NonZero => Fill::NonZero,
        Rule::EvenOdd => Fill::EvenOdd,
    }
}

fn blend_mode(blend: Blend) -> BlendMode {
    let mix = match blend {
        Blend::Normal => Mix::Normal,
        Blend::Multiply => Mix::Multiply,
        Blend::Screen => Mix::Screen,
        Blend::Overlay => Mix::Overlay,
        Blend::Darken => Mix::Darken,
        Blend::Lighten => Mix::Lighten,
        Blend::ColorDodge => Mix::ColorDodge,
        Blend::ColorBurn => Mix::ColorBurn,
        Blend::HardLight => Mix::HardLight,
        Blend::SoftLight => Mix::SoftLight,
        Blend::Difference => Mix::Difference,
        Blend::Exclusion => Mix::Exclusion,
        Blend::Hue => Mix::Hue,
        Blend::Saturation => Mix::Saturation,
        Blend::Color => Mix::Color,
        Blend::Luminosity => Mix::Luminosity,
        Blend::Keep => return BlendMode::new(Mix::Normal, Compose::DestOver),
    };
    BlendMode::new(mix, Compose::SrcOver)
}

/// The most pixels `transform` makes of one unit.
fn max_factor(transform: Affine) -> f32 {
    let [a, b, c, d, _, _] = transform.as_coeffs();
    a.hypot(b).max(c.hypot(d)) as f32
}

/// Whether a line of no width and without dashes, which is a pixel wide, would
/// be thinner in one direction, by a scale that is not the same in both.
fn thinner_one_way(stroke: &Stroke, device: Affine) -> bool {
    let factor = f64::from(max_factor(device));
    stroke.width == 0.0
        && stroke.dash_pattern.is_empty()
        && device.determinant().abs() < 0.9 * factor * factor
}

/// Puts a stroke of upright and level lines on whole pixels: the whole number
/// of pixels nearest its width, its edges on pixel edges. `path` becomes the
/// device's, and the stroke given is for it. `None`, and `path` left, for
/// anything turned, curved or slanting.
fn on_whole_pixels(path: &mut BezPath, stroke: &Stroke, device: Affine) -> Option<Stroke> {
    // How far from level or upright a line may be.
    const SLACK: f64 = 0.01;
    let [a, b, c, d, _, _] = device.as_coeffs();
    if !((b.abs() < 1e-9 && c.abs() < 1e-9) || (a.abs() < 1e-9 && d.abs() < 1e-9)) {
        return None;
    }
    let factor = f64::from(max_factor(device));
    let wide = (stroke.width * factor).round().max(1.0);
    let mut snapped = path.clone();
    snapped.apply_affine(device);
    let onto = |v: f64| (v - wide / 2.0).round() + wide / 2.0;
    let (mut at, mut start) = (Point::ZERO, Point::ZERO);
    let level = |a: Point, b: Point| (a.x - b.x).abs() < SLACK || (a.y - b.y).abs() < SLACK;
    for element in snapped.elements_mut() {
        match element {
            PathEl::MoveTo(p) => (at, start) = (*p, *p),
            PathEl::LineTo(p) if level(at, *p) => at = *p,
            PathEl::ClosePath if level(at, start) => at = start,
            _ => return None,
        }
    }
    for element in snapped.elements_mut() {
        if let PathEl::MoveTo(p) | PathEl::LineTo(p) = element {
            *p = Point::new(onto(p.x), onto(p.y));
        }
    }
    *path = snapped;
    Some(Stroke {
        width: wide,
        dash_offset: stroke.dash_offset * factor,
        dash_pattern: stroke.dash_pattern.iter().map(|n| n * factor).collect(),
        ..stroke.clone()
    })
}

/// A stroke as it is drawn at this size: lines thinner than a pixel (a quarter
/// when `narrow`, for the outlines of letters) are widened. A width of 0 asks
/// for one pixel.
fn adjusted(stroke: &Stroke, device: Affine, narrow: bool) -> Stroke {
    let threshold = if narrow && stroke.width > 0.0 {
        0.25
    } else {
        1.0
    };
    let factor = max_factor(device);
    let mut width = (stroke.width as f32).max(0.01 / factor);
    let on_screen = width * factor;
    if on_screen < threshold {
        width = width / on_screen * threshold;
    }
    // At most a pixel wide, round caps and joins look like square and bevel.
    let thin = on_screen <= 1.0;
    let mut cap = match stroke.start_cap {
        Cap::Round if thin => Cap::Square,
        cap => cap,
    };
    let join = match stroke.join {
        Join::Round if thin => Join::Bevel,
        join => join,
    };
    let period: f64 = stroke.dash_pattern.iter().map(|n| n.abs()).sum();
    let mut dash_pattern = if period as f32 * factor >= MIN_DASH_PERIOD {
        stroke.dash_pattern.clone()
    } else {
        Default::default()
    };
    // Widened, the ends of the dashes would grow with the line and close dots
    // into a solid one: the dashes take what the ends add at the width asked
    // for, and are cut square.
    if on_screen < threshold && cap != Cap::Butt && !dash_pattern.is_empty() {
        // A width of 0 asks for a pixel.
        let asked = if stroke.width > 0.0 {
            stroke.width
        } else {
            f64::from(width)
        };
        let ends = match stroke.start_cap {
            Cap::Round => std::f64::consts::FRAC_PI_4 * asked,
            _ => asked,
        };
        // An odd number of lengths is on then off the second time round.
        if dash_pattern.len() % 2 == 1 {
            dash_pattern.extend(dash_pattern.clone());
        }
        for pair in dash_pattern.as_chunks_mut::<2>().0 {
            let taken = ends.min(pair[1]).max(0.0);
            pair[0] += taken;
            pair[1] -= taken;
        }
        cap = Cap::Butt;
    }
    Stroke {
        width: f64::from(width),
        join,
        start_cap: cap,
        end_cap: cap,
        dash_pattern,
        ..stroke.clone()
    }
}

/// A path to be stroked, with what its dashes need.
struct LineShape<'p> {
    path: Cow<'p, BezPath>,
    stroke: Stroke,
    dashes: Dashes,
    /// What shows, for a line far wider than that.
    wide: Option<Rect>,
}

impl<'p> LineShape<'p> {
    /// `stroke` as [`adjusted`] gives it, `device` from the path's coordinates.
    fn new(path: &'p BezPath, mut stroke: Stroke, device: Affine, place: Placement) -> Self {
        let sight = in_sight(device, place.surface.rect(), 0.0);
        let extent = sight.width().max(sight.height());
        stroke.width = stroke.width.min(WIDEST * extent);
        let wide = (stroke.width > LARGE * extent).then_some(sight);
        let room = stroke.width * stroke.miter_limit.max(std::f64::consts::SQRT_2);
        let area = in_sight(device, place.surface.rect(), room);
        let dashes = dashes(path, &stroke, area);
        Self {
            // Its dashes are made from the whole path.
            path: match dashes {
                Dashes::Few if !stroke.dash_pattern.is_empty() => Cow::Borrowed(path),
                _ => near_line(path, area),
            },
            stroke,
            dashes,
            wide,
        }
    }

    fn draw(&self, ctx: &mut RenderContext) {
        let mut stroke = self.stroke.clone();
        if !matches!(self.dashes, Dashes::Few) {
            stroke.dash_pattern = Default::default();
        }
        // The tolerance the rasterizer's own stroking would take.
        let [a, _, _, d, _, _] = ctx.transform().as_coeffs();
        let tolerance = 0.25 / a.abs().max(d.abs()).max(1.0);
        ctx.set_fill_rule(Fill::NonZero);
        let mut line = |path: &BezPath| match self.wide {
            Some(sight) => ctx.fill_path(&wide_outline(path, &stroke, sight)),
            None => ctx.fill_path(&stroke_outline(path, &stroke, tolerance)),
        };
        match &self.dashes {
            Dashes::Cut(runs) => runs.each(&self.stroke, line),
            _ => line(&self.path),
        }
    }
}

/// The widest a line is drawn, in times the size of what shows.
const WIDEST: f64 = 1e9;

/// The outline of a line far wider than `sight`, what shows of its path's
/// coordinates: the rasterizer would cut all of its round joins, caps and
/// curves into lines. Filled with the non-zero rule.
fn wide_outline(path: &BezPath, stroke: &Stroke, sight: Rect) -> BezPath {
    // At a scale where the tolerance is a part of a pixel.
    let scale = 1000.0 / sight.width().max(sight.height());
    let stroke = Stroke {
        width: stroke.width * scale,
        dash_pattern: stroke.dash_pattern.iter().map(|n| n * scale).collect(),
        dash_offset: stroke.dash_offset * scale,
        ..stroke.clone()
    };
    let scaled = Affine::scale(scale) * path.clone();
    let outline = stroke_outline(&scaled, &stroke, 0.01);
    let sight = Affine::scale(scale).transform_rect_bbox(sight);
    Affine::scale(scale.recip()) * near(&outline, sight).into_owned()
}

/// The least a thin line is faded to.
const THIN_SHARE: f64 = 0.75;

/// How strong a line is painted that [`adjusted`] widens to a pixel: as its
/// width in pixels, but not under [`THIN_SHARE`]. A width of 0 asks for a
/// pixel, and dotted lines are left as they are.
fn thin_share(stroke: &Stroke, device: Affine) -> f64 {
    let on_screen = stroke.width * f64::from(max_factor(device));
    let dotted = !stroke.dash_pattern.is_empty() && stroke.start_cap != Cap::Butt;
    if on_screen <= 0.0 || on_screen >= 1.0 || dotted {
        1.0
    } else {
        on_screen.max(THIN_SHARE)
    }
}

/// Dashes that repeat in less than this many pixels cannot be told apart.
const FINE_DASHES: f64 = 0.5;

/// The share of its length that a line inks, when its dashes are too fine to
/// see, it is at most a pixel wide and its ends add nothing to a dash: drawn
/// whole in that share of its colour it looks the same, and cutting and
/// stroking each dash is most of the cost of such a line. `drawn` is `stroke` as
/// [`adjusted`] gives it, which leaves out the finest dashes.
fn fine_dash_share(stroke: &Stroke, drawn: &Stroke, device: Affine) -> Option<f64> {
    let factor = f64::from(max_factor(device));
    let pattern = &stroke.dash_pattern;
    let period: f64 = pattern.iter().sum();
    let fine = period > 0.0
        && period * factor < FINE_DASHES
        && pattern.iter().all(|&n| n >= 0.0)
        && stroke.start_cap == Cap::Butt
        && stroke.end_cap == Cap::Butt
        && drawn.width * factor <= 1.0 + 1e-6;
    // An odd number of lengths is on then off the second time round.
    fine.then(|| {
        if pattern.len() % 2 == 1 {
            0.5
        } else {
            pattern.iter().step_by(2).sum::<f64>() / period
        }
    })
}

/// A stroked line segment as the rectangle it covers.
fn single_segment_outline(path: &BezPath, stroke: &Stroke) -> Option<BezPath> {
    if !stroke.dash_pattern.is_empty() || stroke.start_cap != stroke.end_cap {
        return None;
    }
    let (p0, p1): (Point, Point) = match path.elements() {
        [PathEl::MoveTo(p0), PathEl::LineTo(p1)] => (*p0, *p1),
        _ => return None,
    };
    let d = p1 - p0;
    let len = d.hypot();
    if len <= 0.0 || !len.is_finite() {
        return None;
    }
    let half = 0.5 * stroke.width;
    let dir = d / len;
    let n = Vec2::new(-dir.y, dir.x) * half;
    let (a, b) = match stroke.start_cap {
        Cap::Butt => (p0, p1),
        Cap::Square => (p0 - dir * half, p1 + dir * half),
        Cap::Round => return None,
    };
    Some(BezPath::from_vec(vec![
        PathEl::MoveTo(a + n),
        PathEl::LineTo(b + n),
        PathEl::LineTo(b - n),
        PathEl::LineTo(a - n),
        PathEl::ClosePath,
    ]))
}

/// The bounds of a stroke of `path`, in its own coordinates.
#[cfg(any(feature = "pdf", all(feature = "qr", feature = "text-pdf")))]
#[doc(hidden)]
pub fn stroke_bounds(path: &BezPath, stroke: &Stroke) -> Rect {
    let extent = stroke.width / 2.0 * stroke.miter_limit.max(std::f64::consts::SQRT_2);
    path.control_box().inflate(extent, extent)
}

/// The part of `within` that `cell` draws in, `None` when it draws nothing
/// there. `margin` is for what covers more pixels than its bounds.
fn content(cell: &Scene<'_>, within: Rect, margin: f64) -> Option<Rect> {
    let drawn = cell.ops.iter().filter_map(|op| match op {
        Op::Fill { bounds, .. }
        | Op::Stroke { bounds, .. }
        | Op::Glyphs { bounds, .. }
        | Op::Picture { bounds, .. } => Some(bounds.get()),
        _ => None,
    });
    let drawn = drawn.reduce(|a, b| a.union(b))?;
    let drawn = drawn.inflate(margin, margin).intersect(within);
    (drawn.width() > 0.0 && drawn.height() > 0.0).then_some(drawn)
}

/// One direction of a tiling pattern's image.
struct TileAxis {
    start: f64,
    scale: f64,
    size: u16,
    step: f64,
    copies: std::ops::RangeInclusive<i32>,
    extend: Extend,
}

impl TileAxis {
    /// `origin` is where the cell starts, `content` what it draws. `None` when
    /// the image would not fit a pixmap.
    fn new(
        scale: f64,
        origin: f64,
        content: (f64, f64),
        step: f64,
        area: (f64, f64),
    ) -> Option<Self> {
        let visible = (area.1 - area.0).max(0.0);
        let repeat = visible >= step;
        let scale = (step * scale).round().max(1.0) / step;
        if !(scale.is_finite() && scale > 0.0) {
            return None;
        }
        if repeat {
            // Close to what is drawn, for the precision of the rasterizer.
            let origin = origin + ((area.0 - origin) / step).floor() * step;
            Some(Self {
                start: origin,
                scale,
                size: u16::try_from((step * scale).round() as u64).ok()?,
                step,
                // Those that reach into the first step.
                copies: (((origin - content.1) / step).floor() as i32).saturating_add(1)
                    ..=(((origin + step - content.0) / step).ceil() as i32).saturating_sub(1),
                extend: Extend::Repeat,
            })
        } else {
            let start = origin + ((area.0 - origin) * scale).floor() / scale;
            Some(Self {
                start,
                scale,
                size: u16::try_from(((area.1 - start) * scale).ceil().max(1.0) as u64).ok()?,
                step,
                copies: ((area.0 - content.1) / step).ceil() as i32
                    ..=((area.1 - content.0) / step).floor() as i32,
                extend: Extend::Pad,
            })
        }
    }
}

#[cfg(test)]
mod alpha_tests {
    use super::{Pixmap, straight_alpha};

    #[test]
    fn alpha_is_divided_out_unless_the_background_is_opaque() {
        let half = |background| {
            let mut page = Pixmap::new(1, 1);
            page.data_as_u8_slice_mut()
                .copy_from_slice(&[100, 0, 0, 128]);
            straight_alpha(page, background)
        };
        assert_eq!(half([0; 4]), [199, 0, 0, 128]);
        // Such a page is opaque, and its pixels are given as they are.
        assert_eq!(half([255; 4]), [100, 0, 0, 128]);
    }
}

#[cfg(all(test, feature = "qr", feature = "text-pdf"))]
mod tests {
    use super::*;
    use kurbo::Shape;

    #[test]
    fn a_picture_longer_than_a_pixmap_can_be_is_not_put_on_the_pixels() {
        let of = |device, size| Grid::of(device, size, Rect::ZERO);
        assert!(of(Affine::IDENTITY, (30_000, 10)).is_some());
        assert!(of(Affine::IDENTITY, (70_000, 10)).is_none());
        assert!(of(Affine::scale(0.4), (70_000, 10)).is_some());
    }

    /// A search for codes reads pixels that are painted or not: a shape that
    /// ends inside a pixel leaves no grey there.
    #[test]
    fn the_edges_of_a_grey_drawing_are_hard() {
        let mut scene = Recorded::new([8.0, 8.0]);
        let shape = Rect::new(0.3, 0.3, 3.7, 3.7);
        scene.paths.push((&shape.to_path(0.1)).into());
        scene.paints.push(Paint::Solid([0, 0, 0, 255]));
        scene.ops.push(Op::Fill {
            path: 0,
            rule: Rule::NonZero,
            paint: 0,
            to: Affine::IDENTITY.into(),
            bounds: shape.into(),
            style: Style {
                blend: Blend::Normal,
                mask: NONE,
                layer: NONE,
            },
        });
        let limits = DrawLimits::default();
        let (grey, gaps) = grey(&scene, Affine::IDENTITY, 8, 8, &limits, &|| false, 64).unwrap();
        assert!(gaps.is_empty());
        assert!(grey.iter().all(|&v| v == 0 || v == 255), "{grey:?}");
        assert!(grey.contains(&0));
    }
}
