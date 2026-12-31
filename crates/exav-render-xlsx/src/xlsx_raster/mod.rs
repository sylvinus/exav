// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! native raster backend: paints a display list to a png via tiny-skia.
//! server-side twin of the browser's canvas backend; never enters the wasm build.

mod fmath;
mod font;
mod picture;
use std::collections::{HashMap, hash_map::Entry};

pub use font::measure_text;
pub use picture::{ImageMap, MAX_FRAME_IMAGE_PIXELS, MAX_IMAGE_PIXELS};

use exav_render_ooxml::shim::tiny_skia::{
    Color, FillRule, IntRect, Mask, Paint, Path, PathBuilder, Pixmap, Rect, Stroke, StrokeDash,
    Transform,
};

use crate::xlsx_render::{Align, DisplayList, DrawCmd, GeometryPathCommand, Rect as DlRect};

const WRAPPED_ASCENT_PER_PT: f32 = crate::xlsx_render::geometry::PX_PER_PT as f32 * 0.7;
const WRAPPED_DESCENT_PER_PT: f32 = crate::xlsx_render::geometry::PX_PER_PT as f32 * 0.2;

#[cfg(any())]
thread_local! {
    static RUN_PATHS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static PIECE_MEASURES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static LINE_PAINTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// paint a line honoring its dash/double style; a `double` without a rail width
/// keeps the legacy approximation: two thin passes around the unsnapped line.
#[allow(clippy::too_many_arguments)]
fn paint_line(
    pixmap: &mut Pixmap,
    x1: f32,
    y1: f32,
    x2: f32,
    y2: f32,
    width: f32,
    color: &str,
    style: &Option<std::sync::Arc<str>>,
    transform: Transform,
    mask: Option<&Mask>,
) -> Result<(), String> {
    let color = parse_color(color)?;
    match style.as_deref() {
        Some("double") => {
            let off = (width * 0.8).max(0.8);
            let horizontal = (y1 - y2).abs() <= (x1 - x2).abs();
            let (dx, dy) = if horizontal { (0.0, off) } else { (off, 0.0) };
            let w = (width * 0.6).max(0.5);
            stroke_seg(
                pixmap,
                x1 - dx,
                y1 - dy,
                x2 - dx,
                y2 - dy,
                w,
                color,
                None,
                transform,
                mask,
            );
            stroke_seg(
                pixmap,
                x1 + dx,
                y1 + dy,
                x2 + dx,
                y2 + dy,
                w,
                color,
                None,
                transform,
                mask,
            );
        }
        Some(style) if !crate::xlsx_render::border_dash(style).is_empty() => {
            let pen = width.round().max(1.0);
            let (x1, y1, x2, y2) = snap(x1, y1, x2, y2, pen);
            let scale = if style.starts_with("medium") {
                width / 2.0
            } else {
                width
            };
            let dash = StrokeDash::new(
                crate::xlsx_render::border_dash(style)
                    .iter()
                    .map(|run| run * scale)
                    .collect(),
                0.0,
            );
            stroke_seg(pixmap, x1, y1, x2, y2, pen, color, dash, transform, mask);
        }
        _ => stroke_seg(pixmap, x1, y1, x2, y2, width, color, None, transform, mask),
    }
    Ok(())
}

/// paint a double line as two `rail`-wide passes on the outer edges of `width`.
#[allow(clippy::too_many_arguments)]
fn paint_double(
    pixmap: &mut Pixmap,
    x1: f32,
    y1: f32,
    x2: f32,
    y2: f32,
    width: f32,
    rail: f32,
    color: &str,
    transform: Transform,
    mask: Option<&Mask>,
) -> Result<(), String> {
    let color = parse_color(color)?;
    let (x1, y1, x2, y2) = snap(x1, y1, x2, y2, width.round().max(1.0));
    let off = (width - rail) / 2.0;
    let (dx, dy) = if (y1 - y2).abs() <= (x1 - x2).abs() {
        (0.0, off)
    } else {
        (off, 0.0)
    };
    for sign in [-1.0, 1.0] {
        stroke_seg(
            pixmap,
            x1 + sign * dx,
            y1 + sign * dy,
            x2 + sign * dx,
            y2 + sign * dy,
            rail,
            color,
            None,
            transform,
            mask,
        );
    }
    Ok(())
}

/// centre an axis-aligned line on device pixels for a pen `pen` pixels wide.
fn snap(x1: f32, y1: f32, x2: f32, y2: f32, pen: f32) -> (f32, f32, f32, f32) {
    let offset = (pen as u32 % 2) as f32 / 2.0;
    if y1 == y2 {
        let y = y1.floor() + offset;
        (x1.round(), y, x2.round(), y)
    } else if x1 == x2 {
        let x = x1.floor() + offset;
        (x, y1.round(), x, y2.round())
    } else {
        (x1, y1, x2, y2)
    }
}

/// stroke a single segment with an optional dash pattern.
#[allow(clippy::too_many_arguments)]
fn stroke_seg(
    pixmap: &mut Pixmap,
    x1: f32,
    y1: f32,
    x2: f32,
    y2: f32,
    width: f32,
    color: Color,
    dash: Option<StrokeDash>,
    transform: Transform,
    mask: Option<&Mask>,
) {
    let mut pb = PathBuilder::new();
    pb.move_to(x1, y1);
    pb.line_to(x2, y2);
    let Some(path) = pb.finish() else {
        return;
    };
    let mut paint = Paint::default();
    paint.set_color(color);
    paint.anti_alias = true;
    let stroke = Stroke {
        width,
        dash,
        ..Stroke::default()
    };
    pixmap.stroke_path(&path, &paint, &stroke, transform, mask);
}

#[derive(Default)]
struct ClipSurface {
    rect: Option<DlRect>,
    origin: (i32, i32),
    pixmap: Option<Pixmap>,
    mask: Option<Mask>,
    dirty: Option<IntRect>,
}

fn pixel_round(value: f32) -> f32 {
    (value + 0.5).floor()
}

/// past this many pixels f32 pixel centers and the tiler's rect translations
/// stop being exact, so a cropped composite could shift; such targets
/// composite the whole surface.
const F32_EXACT_PIXELS: u32 = 1 << 23;

/// target-space edges (left, top, right, bottom) of a segment or rectangle,
/// grown by `pad` on every side; `None`, meaning the whole clip, when any input
/// is non-finite.
fn reach(x1: f32, y1: f32, x2: f32, y2: f32, pad: f32) -> Option<[f64; 4]> {
    if ![x1, y1, x2, y2, pad].iter().all(|value| value.is_finite()) {
        return None;
    }
    let (x1, y1, x2, y2) = (f64::from(x1), f64::from(y1), f64::from(x2), f64::from(y2));
    let pad = f64::from(pad).abs();
    Some([
        x1.min(x2) - pad,
        y1.min(y2) - pad,
        x1.max(x2) + pad,
        y1.max(y2) + pad,
    ])
}

impl ClipSurface {
    /// paint through the clip mask, then composite onto `target`. `bounds` must
    /// cover every pixel the painter can touch: only that part of the surface is
    /// cleared and blitted, and the untouched rest would composite as a no-op.
    fn paint<F>(
        &mut self,
        target: &mut Pixmap,
        clip: DlRect,
        bounds: Option<[f64; 4]>,
        painter: F,
    ) -> Result<(), String>
    where
        F: FnOnce(&mut Pixmap, Transform, Option<&Mask>) -> Result<(), String>,
    {
        let Some(clip) = clipped_to_target(clip, target.width(), target.height()) else {
            return Ok(());
        };
        if self.rect != Some(clip) {
            let origin_x = clip.x.floor() as i32;
            let origin_y = clip.y.floor() as i32;
            let width = ((clip.x + clip.w).ceil() as i32 - origin_x) as u32;
            let height = ((clip.y + clip.h).ceil() as i32 - origin_y) as u32;
            let mut mask =
                Mask::new(width, height).ok_or_else(|| "invalid clip mask size".to_string())?;
            let rect = Rect::from_xywh(
                clip.x - origin_x as f32,
                clip.y - origin_y as f32,
                clip.w,
                clip.h,
            )
            .ok_or_else(|| "invalid clip rectangle".to_string())?;
            let path = PathBuilder::from_rect(rect);
            mask.fill_path(&path, FillRule::Winding, true, Transform::identity());
            self.rect = Some(clip);
            self.origin = (origin_x, origin_y);
            self.pixmap =
                Some(Pixmap::new(width, height).ok_or_else(|| "invalid clip size".to_string())?);
            self.mask = Some(mask);
            self.dirty = None;
        }
        let pixmap = self
            .pixmap
            .as_mut()
            .ok_or_else(|| "clip surface is unavailable".to_string())?;
        if let Some(dirty) = self.dirty.take() {
            clear(pixmap, dirty);
        }
        let exact = target.width().max(target.height()) <= F32_EXACT_PIXELS;
        let bounds = bounds.filter(|_| exact);
        let dirty = surface_rect(bounds, self.origin, pixmap.width(), pixmap.height());
        self.dirty = dirty;
        let transform = Transform::from_translate(-(self.origin.0 as f32), -(self.origin.1 as f32));
        painter(pixmap, transform, self.mask.as_ref())?;
        let Some(dirty) = dirty else {
            return Ok(());
        };
        let rect = Rect::from_xywh(
            (dirty.x() + self.origin.0) as f32,
            (dirty.y() + self.origin.1) as f32,
            dirty.width() as f32,
            dirty.height() as f32,
        )
        .ok_or_else(|| "invalid clip composite".to_string())?;
        let paint = Paint {
            shader: exav_render_ooxml::shim::tiny_skia::Pattern::new(
                pixmap.as_ref(),
                exav_render_ooxml::shim::tiny_skia::SpreadMode::Pad,
                exav_render_ooxml::shim::tiny_skia::FilterQuality::Nearest,
                1.0,
                Transform::from_translate(self.origin.0 as f32, self.origin.1 as f32),
            ),
            anti_alias: false,
            ..Paint::default()
        };
        target.fill_rect(rect, &paint, Transform::identity(), None);
        Ok(())
    }
}

/// the part of a `width` x `height` surface at `origin` that `bounds` covers;
/// `None` covers all of it.
fn surface_rect(
    bounds: Option<[f64; 4]>,
    origin: (i32, i32),
    width: u32,
    height: u32,
) -> Option<IntRect> {
    let Some([left, top, right, bottom]) = bounds else {
        return IntRect::from_xywh(0, 0, width, height);
    };
    let (x, y) = (f64::from(origin.0), f64::from(origin.1));
    let (w, h) = (f64::from(width), f64::from(height));
    let left = (left.floor() - x).clamp(0.0, w);
    let top = (top.floor() - y).clamp(0.0, h);
    let right = (right.ceil() - x).clamp(0.0, w);
    let bottom = (bottom.ceil() - y).clamp(0.0, h);
    if right <= left || bottom <= top {
        return None;
    }
    IntRect::from_ltrb(left as i32, top as i32, right as i32, bottom as i32)
}

fn clear(pixmap: &mut Pixmap, rect: IntRect) {
    let stride = pixmap.width() as usize * 4;
    let (left, right) = (rect.left() as usize * 4, rect.right() as usize * 4);
    let data = pixmap.data_mut();
    for row in rect.top() as usize..rect.bottom() as usize {
        data[row * stride + left..row * stride + right].fill(0);
    }
}

fn clipped_to_target(clip: DlRect, width: u32, height: u32) -> Option<DlRect> {
    exav_render_ooxml::ooxml_raster::clipped_to_target(
        exav_render_ooxml::ooxml_raster::RasterRect {
            x: clip.x,
            y: clip.y,
            w: clip.w,
            h: clip.h,
        },
        width,
        height,
    )
    .map(|clip| DlRect {
        x: clip.x,
        y: clip.y,
        w: clip.w,
        h: clip.h,
    })
}

fn build_path(commands: &[GeometryPathCommand]) -> Result<Path, String> {
    exav_render_ooxml::ooxml_raster::try_path_from_commands(commands, |x, y| {
        Ok::<_, String>((path_coord(x)?, path_coord(y)?))
    })?
    .ok_or_else(|| "path has no drawable commands".to_string())
}

fn path_coord(value: f64) -> Result<f32, String> {
    let value = value as f32;
    value
        .is_finite()
        .then_some(value)
        .ok_or_else(|| "path contains a non-finite coordinate".to_string())
}

/// The widths of the parts of one text command's pieces, each part measured
/// once in its piece's face while the command's lines break and paint.
struct PieceWidths<M> {
    measure: M,
    widths: HashMap<PieceFace, HashMap<String, f32>>,
}

/// A piece's family, bold, italic and size bits.
type PieceFace = (Option<std::sync::Arc<str>>, bool, bool, u32);

impl<M: FnMut(&crate::xlsx_render::TextPiece, &str) -> f32> PieceWidths<M> {
    fn new(measure: M) -> Self {
        Self {
            measure,
            widths: HashMap::new(),
        }
    }

    fn width(&mut self, piece: &crate::xlsx_render::TextPiece, part: &str) -> f32 {
        let face = (
            piece.font_family.clone(),
            piece.bold,
            piece.italic,
            piece.font_size.to_bits(),
        );
        let widths = self.widths.entry(face).or_default();
        if let Some(&width) = widths.get(part) {
            return width;
        }
        #[cfg(any())]
        count(&PIECE_MEASURES);
        let width = (self.measure)(piece, part);
        widths.insert(part.to_owned(), width);
        width
    }
}

/// The baseline and pieces of each line a wrapped command keeps.
fn wrapped_lines(
    y: f32,
    font_size: f32,
    wrap: &crate::xlsx_render::TextWrap,
    text: &str,
    pieces: &[crate::xlsx_render::TextPiece],
    measured: &mut PieceWidths<impl FnMut(&crate::xlsx_render::TextPiece, &str) -> f32>,
    clip: Option<DlRect>,
) -> Vec<(f32, Vec<crate::xlsx_render::TextPiece>)> {
    let mut lines = crate::xlsx_render::wrap_run_lines(text, pieces, wrap.width, |piece, part| {
        measured.width(piece, part)
    });
    let count = crate::xlsx_render::wrap::wrapped_lines_kept(lines.len(), wrap);
    lines.truncate(count);
    if let Some(first) = pieces.first()
        && pieces
            .iter()
            .any(|piece| piece.font_size != first.font_size)
        && let Some((block_top, metrics)) = wrapped_line_metrics(y, font_size, wrap, &lines)
    {
        let Some(clip) = clip else {
            return Vec::new();
        };
        let clip_bottom = clip.y + clip.h;
        let base_sized = metrics.iter().all(|(_, size)| *size == font_size);
        let mut visible = Vec::new();
        for (index, (line, (top, size))) in lines.into_iter().zip(metrics).enumerate() {
            let ascent = size * WRAPPED_ASCENT_PER_PT;
            let (baseline, line_top) = if base_sized {
                let baseline = crate::xlsx_render::wrap::wrapped_line_y(y, index, count, wrap);
                (baseline, baseline - ascent)
            } else {
                (block_top + (top + ascent), block_top + top)
            };
            if line_top >= clip_bottom {
                break;
            }
            if baseline + size * WRAPPED_DESCENT_PER_PT > clip.y {
                visible.push((baseline, line));
            }
        }
        return visible;
    }

    lines
        .into_iter()
        .enumerate()
        .map(|(index, line)| {
            (
                crate::xlsx_render::wrap::wrapped_line_y(y, index, count, wrap),
                line,
            )
        })
        .collect()
}

fn wrapped_line_metrics(
    y: f32,
    font_size: f32,
    wrap: &crate::xlsx_render::TextWrap,
    lines: &[Vec<crate::xlsx_render::TextPiece>],
) -> Option<(f32, Vec<(f32, f32)>)> {
    if !font_size.is_finite()
        || font_size <= 0.0
        || !wrap.line_height.is_finite()
        || wrap.line_height <= 0.0
    {
        return None;
    }

    let mut metrics = Vec::with_capacity(lines.len());
    let mut total_height = 0.0;
    for line in lines {
        if line.iter().any(|piece| piece.font_size.is_nan()) {
            return None;
        }
        let size = line
            .iter()
            .map(|piece| piece.font_size)
            .reduce(f32::max)
            .unwrap_or(font_size);
        let height = wrap.line_height * (size / font_size);
        if !height.is_finite() || height <= 0.0 {
            return None;
        }
        metrics.push((total_height, size));
        total_height += height;
    }
    let &(last_top, last_size) = metrics.last()?;
    let last_baseline = last_top + last_size * WRAPPED_ASCENT_PER_PT;
    let last_bottom = last_baseline + last_size * WRAPPED_DESCENT_PER_PT;
    if !total_height.is_finite() || !last_bottom.is_finite() {
        return None;
    }
    let top_anchor = y - font_size * WRAPPED_ASCENT_PER_PT;
    let bottom_anchor = y + font_size * WRAPPED_DESCENT_PER_PT - last_bottom;
    let block_top = match wrap.valign {
        crate::xlsx_render::TextValign::Top => top_anchor,
        crate::xlsx_render::TextValign::Center => top_anchor / 2.0 + bottom_anchor / 2.0,
        crate::xlsx_render::TextValign::Bottom => bottom_anchor,
    };
    block_top.is_finite().then_some((block_top, metrics))
}

/// The left edge of a line `width` wide anchored at `x` by `align`.
fn aligned_left(x: f32, align: Align, width: f32) -> f32 {
    match align {
        Align::Left => x,
        Align::Center => x - width / 2.0,
        Align::Right => x - width,
    }
}

fn double_underline(style: Option<crate::xlsx_render::RunUnderline>) -> bool {
    use crate::xlsx_render::RunUnderline::{Double, DoubleAccounting};
    matches!(style, Some(Double | DoubleAccounting))
}

/// parse a `#rrggbb` string into a tiny-skia color.
fn parse_color(s: &str) -> Result<Color, String> {
    let hex = s
        .strip_prefix('#')
        .ok_or_else(|| format!("bad color: {s}"))?;
    if hex.len() != 6 && hex.len() != 8 {
        return Err(format!("bad color: {s}"));
    }
    exav_render_ooxml::ooxml_raster::parse_hex_color(hex).ok_or_else(|| format!("bad color: {s}"))
}

#[cfg(all())]
mod native;
#[cfg(all())]
pub use native::{
    RasterFonts, render_pixmap, render_png, render_png_with_fonts, render_png_with_fonts_and_images,
    render_png_with_images,
};

