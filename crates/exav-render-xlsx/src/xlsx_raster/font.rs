// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! embedded font stack: shapes and rasterizes single-line text runs with a
//! bundled carlito regular (metric-compatible with calibri). deterministic.

use std::cell::RefCell;

use exav_render_ooxml::ooxml_raster::{CachedGlyph, GlyphCache};
use exav_render_ooxml::ooxml_text::{FontId, FontStore, ShapedGlyph};
use exav_render_ooxml::shim::tiny_skia::{Color, FillRule, Paint, Pixmap, Rect, Transform};

use unicode_segmentation::UnicodeSegmentation;
use crate::xlsx_render::{Align, NumberFormatLayout, Rect as DlRect, TextValign};

use crate::xlsx_raster::fmath;

// synthetic bold nudges a second glyph pass right; synthetic italic shears.
const BOLD_OFFSET_PX: f32 = 0.35;
const ITALIC_SHEAR: f32 = 0.21;


/// A face's metrics as rustybuzz reads them, taken once when the face is
/// registered: units per em, ascender, descender, and the underline and
/// strikeout position and thickness when the font has them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FaceInfo {
    upem: i32,
    ascender: i16,
    descender: i16,
    underline: Option<(i16, i16)>,
    strikeout: Option<(i16, i16)>,
}

impl FaceInfo {
    pub(crate) fn read(bytes: &[u8]) -> Option<Self> {
        let face = exav_render_ooxml::shim::rustybuzz::Face::from_slice(bytes, 0)?;
        Some(Self {
            upem: face.units_per_em(),
            ascender: face.ascender(),
            descender: face.descender(),
            underline: face
                .underline_metrics()
                .map(|metrics| (metrics.position, metrics.thickness)),
            strikeout: face
                .strikeout_metrics()
                .map(|metrics| (metrics.position, metrics.thickness)),
        })
    }
}

/// A face a run draws with: its id in a font store, its metrics, and the
/// glyph cache its outlines go through, which is bound to that store.
#[derive(Clone, Copy)]
pub(crate) struct RunFace<'a> {
    pub(crate) store: &'a FontStore,
    pub(crate) id: FontId,
    pub(crate) info: FaceInfo,
    pub(crate) cache: &'a RefCell<GlyphCache>,
}

impl RunFace<'_> {
    fn units_per_em(&self) -> i32 {
        self.info.upem
    }

    fn ascender(&self) -> i16 {
        self.info.ascender
    }

    fn descender(&self) -> i16 {
        self.info.descender
    }

    fn underline_metrics(&self) -> Option<(i16, i16)> {
        self.info.underline
    }

    fn strikeout_metrics(&self) -> Option<(i16, i16)> {
        self.info.strikeout
    }
}

thread_local! {
    static EMBEDDED: EmbeddedFont = EmbeddedFont::new();
}

/// The bundled carlito in a store of its own, one per thread.
struct EmbeddedFont {
    store: FontStore,
    id: FontId,
    info: FaceInfo,
    cache: RefCell<GlyphCache>,
}

impl EmbeddedFont {
    fn new() -> Self {
        let mut store = FontStore::new();
        let id = store
            .register_slice(exav_render_ooxml::fallback::sheet())
            .expect("embedded carlito is a valid font");
        Self {
            store,
            id,
            info: FaceInfo::read(exav_render_ooxml::fallback::sheet()).expect("embedded carlito is a valid font"),
            cache: RefCell::new(GlyphCache::default()),
        }
    }
}

/// Runs `paint` with the embedded carlito.
pub(crate) fn with_embedded<R>(paint: impl FnOnce(RunFace<'_>) -> R) -> R {
    EMBEDDED.with(|font| {
        paint(RunFace {
            store: &font.store,
            id: font.id,
            info: font.info,
            cache: &font.cache,
        })
    })
}

const PX_PER_PT: f32 = 96.0 / 72.0;
pub const STACKED_LINE_HEIGHT_RATIO: f32 = 1.2;
const STACKED_ASCENT_RATIO: f32 = 0.8;

pub fn stacked_line_height(font_size_pt: f32) -> f32 {
    font_size_pt * PX_PER_PT * STACKED_LINE_HEIGHT_RATIO
}

fn rotated_available_length(cell: &DlRect, deg: f32, font_size_pt: f32) -> f32 {
    crate::xlsx_render::rotated_available_length(cell.w, cell.h, deg, font_size_pt)
}

/// advance width in px of `text` at `font_size_pt` with the embedded font.
pub fn measure_text(text: &str, font_size_pt: f32) -> f32 {
    with_embedded(|face| {
        let scale = font_size_pt * PX_PER_PT / face.units_per_em() as f32;
        let glyphs = shape(face, text);
        let total = total_advance(&glyphs);
        total as f32 * scale
    })
}
#[allow(clippy::too_many_arguments)]
fn paint_run(
    target: &mut Pixmap,
    face: RunFace<'_>,
    glyphs: &[ShapedGlyph],
    pen: f32,
    run: &TextRun,
    scale: f32,
    paint: &Paint,
    run_width: f32,
    ox: f32,
    oy: f32,
) {
    paint_highlight(target, face, run, pen, run_width, scale, ox, oy);
    paint_glyphs(
        target, face, glyphs, pen, run.y, scale, paint, run.bold, run.italic, ox, oy,
    );
    paint_decorations(target, face, run, pen, run_width, scale, paint, ox, oy);
}

#[allow(clippy::too_many_arguments)]
fn paint_highlight(
    target: &mut Pixmap,
    face: RunFace<'_>,
    run: &TextRun,
    pen: f32,
    run_width: f32,
    scale: f32,
    ox: f32,
    oy: f32,
) {
    let Some(color) = run.highlight else {
        return;
    };
    let ascent = face.ascender() as f32 * scale;
    let descent = -face.descender() as f32 * scale;
    let Some(rect) = Rect::from_xywh(
        pen - ox - 2.0,
        run.y - oy - ascent - 1.0,
        run_width + 4.0,
        ascent + descent + 2.0,
    ) else {
        return;
    };
    let mut paint = Paint::default();
    paint.set_color(color);
    target.fill_rect(rect, &paint, Transform::identity(), None);
}

// (ox, oy) translates into a clip-sized scratch when the run overflows its clip.
#[allow(clippy::too_many_arguments)]
fn paint_glyphs(
    pixmap: &mut Pixmap,
    face: RunFace<'_>,
    glyphs: &[ShapedGlyph],
    start_pen: f32,
    baseline: f32,
    scale: f32,
    paint: &Paint,
    bold: bool,
    italic: bool,
    ox: f32,
    oy: f32,
) {
    let shear = if italic { ITALIC_SHEAR * scale } else { 0.0 };
    let mut pen = start_pen;
    let mut cache = face.cache.borrow_mut();
    if !exav_render_ooxml::shim::guard::work(glyphs.len() as u64 / 16) {
        return;
    }
    // How far from its place a glyph may have ink, at the most.
    let reach = 8.0 * face.units_per_em() as f32 * scale + BOLD_OFFSET_PX;
    for pos in glyphs {
        let at = pen + pos.x_offset * scale - ox;
        if at < -reach || at > pixmap.width() as f32 + reach {
            pen += pos.x_advance * scale;
            continue;
        }
        if let Some(path) = glyph_path(face, &mut cache, pos.glyph_id) {
            // outlines are y-up in font units; -scale flips into y-down pixel space.
            let tx = pen + pos.x_offset * scale - ox;
            let ty = baseline - pos.y_offset * scale - oy;
            let transform = Transform::from_row(scale, 0.0, shear, -scale, tx, ty);
            pixmap.fill_path(path, paint, FillRule::Winding, transform, None);
            if bold {
                let embolden = transform.post_translate(BOLD_OFFSET_PX, 0.0);
                pixmap.fill_path(path, paint, FillRule::Winding, embolden, None);
            }
        }
        pen += pos.x_advance * scale;
    }
}

/// Where a double underline's second line sits, in font units: one line width and a gap of at
/// least a pixel below the first.
fn second_underline(position: f32, thickness: f32, scale: f32) -> f32 {
    let line = (thickness * scale).max(0.5);
    position - (line + line.max(1.0)) / scale
}

#[allow(clippy::too_many_arguments)]
fn paint_decorations(
    target: &mut Pixmap,
    face: RunFace<'_>,
    run: &TextRun,
    pen: f32,
    run_width: f32,
    scale: f32,
    paint: &Paint,
    ox: f32,
    oy: f32,
) {
    if run_width <= 0.0 {
        return;
    }
    let em = face.units_per_em() as f32;
    let mut bar = |center_up: f32, thickness: f32| {
        let h = (thickness * scale).max(0.5);
        let cy = run.y - center_up * scale - oy;
        if let Some(rect) = Rect::from_xywh(pen - ox, cy - h / 2.0, run_width, h) {
            target.fill_rect(rect, paint, Transform::identity(), None);
        }
    };
    if run.underline {
        let m = face.underline_metrics();
        let pos = m.map(|m| m.0 as f32).unwrap_or(-0.1 * em);
        let thick = m.map(|m| m.1 as f32).unwrap_or(0.05 * em);
        bar(pos, thick);
        if run.double_underline {
            bar(second_underline(pos, thick, scale), thick);
        }
    }
    if run.strike {
        let m = face.strikeout_metrics();
        let pos = m.map(|m| m.0 as f32).unwrap_or(0.26 * em);
        let thick = m.map(|m| m.1 as f32).unwrap_or(0.05 * em);
        bar(pos, thick);
    }
    if run.dashed_underline {
        let m = face.underline_metrics();
        let pos = m.map(|m| m.0 as f32).unwrap_or(-0.1 * em);
        let thick = m.map(|m| m.1 as f32).unwrap_or(0.05 * em);
        let h = (thick * scale).max(0.5);
        let y = run.y - pos * scale - oy - h / 2.0;
        let dash = 3.0_f32.max(h * 2.0);
        let gap = 2.0_f32.max(h);
        let mut x = pen - ox;
        let end = x + run_width;
        while x < end {
            if let Some(rect) = Rect::from_xywh(x, y, dash.min(end - x), h) {
                target.fill_rect(rect, paint, Transform::identity(), None);
            }
            x += dash + gap;
        }
    }
}
/// `text` shaped at the face's units per em, so advances and offsets come
/// back as exact font units.
pub(crate) fn shape(face: RunFace<'_>, text: &str) -> Vec<ShapedGlyph> {
    exav_render_ooxml::ooxml_text::shape(face.store, face.id, text, face.units_per_em() as f32, &[])
        .unwrap_or_default()
}

/// The summed advances of `glyphs`, in font units, added as integers.
pub(crate) fn total_advance(glyphs: &[ShapedGlyph]) -> i32 {
    glyphs.iter().map(|glyph| glyph.x_advance as i32).sum()
}

/// The outline of `glyph_id`, built once per face and kept in the cache.
pub(crate) fn glyph_path<'a>(
    face: RunFace<'_>,
    cache: &'a mut GlyphCache,
    glyph_id: u32,
) -> Option<&'a exav_render_ooxml::shim::tiny_skia::Path> {
    let CachedGlyph { path, .. } = cache
        .lookup(
            face.store,
            face.id,
            glyph_id,
            || u16::try_from(glyph_id).map_err(|error| error.to_string()),
            |cmds| Ok(exav_render_ooxml::ooxml_raster::outline_path(cmds)),
        )
        .ok()?;
    path.as_ref()
}

#[cfg(all())]
#[path = "font_native.rs"]
mod native;
#[cfg(all())]
pub use native::FontStack;
#[cfg(all())]
pub(crate) use native::{FontFace, measure_text_with_fonts};
#[cfg(all())]
pub use native::{TextRun, paint_rotated_text, paint_stacked_text, paint_text};
