// What each drawing call does (which paints count as opaque, masks before
// coverage, hairlines, `draw_pixmap` as a rectangle filled with a pattern, the
// size rules) follows tiny-skia 0.12.0 (src/painter.rs, src/pixmap.rs,
// src/mask.rs, src/pipeline/blitter.rs and src/pipeline/lowp.rs).
// Copyright 2006 The Android Open Source Project
// Copyright 2020 Yevhenii Reizner
// Use of this source code is governed by a BSD-style license (BSD-3-Clause).

//! Surfaces, masks, and drawing into them. Every call writes its pixels before
//! it returns.

use std::borrow::Cow;

use kurbo::BezPath;
use vello_cpu::peniko::Fill;

use super::color::{Color, PremultipliedColorU8, mul_u8};
use super::geom::{IntRect, IntSize, Point, Rect, Transform};
use super::path::{Path, PathBuilder, PathStroker, Stroke};
use super::raster::{self, Size, cover_path, cover_rect};
use super::shader::{BlendMode, FilterQuality, Paint, Pattern, Shader, Source, SpreadMode};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum FillRule {
    #[default]
    Winding,
    EvenOdd,
}

impl FillRule {
    fn peniko(self) -> Fill {
        match self {
            FillRule::Winding => Fill::NonZero,
            FillRule::EvenOdd => Fill::EvenOdd,
        }
    }
}

/// How `draw_pixmap` draws.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct PixmapPaint {
    pub opacity: f32,
    pub blend_mode: BlendMode,
    pub quality: FilterQuality,
}

impl Default for PixmapPaint {
    fn default() -> Self {
        PixmapPaint {
            opacity: 1.0,
            blend_mode: BlendMode::SourceOver,
            quality: FilterQuality::Nearest,
        }
    }
}

/// The number of pixels of a surface, `None` when a row's bytes exceed `i32`.
fn area(width: u32, height: u32) -> Option<usize> {
    let row = i32::try_from(width).ok()?.checked_mul(4)?;
    let size = IntSize::from_wh(width, height)?;
    let bytes = (row as usize).checked_mul(size.height() as usize)?;
    Some(bytes / 4)
}

fn zeroed<T: Clone>(len: usize, zero: T) -> Option<Vec<T>> {
    let mut data = Vec::new();
    data.try_reserve_exact(len).ok()?;
    data.resize(len, zero);
    Some(data)
}

/// A surface of premultiplied pixels.
#[derive(Clone, PartialEq)]
pub struct Pixmap {
    pixels: Vec<PremultipliedColorU8>,
    width: u32,
    height: u32,
}

impl std::fmt::Debug for Pixmap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Pixmap({}x{})", self.width, self.height)
    }
}

impl Pixmap {
    /// A transparent surface. `None` for no pixels, too many, or a spent budget.
    pub fn new(width: u32, height: u32) -> Option<Self> {
        let len = area(width, height)?;
        if !raster::pixels(width, height) {
            return None;
        }
        let pixels = zeroed(len, PremultipliedColorU8::TRANSPARENT)?;
        Some(Pixmap {
            pixels,
            width,
            height,
        })
    }

    /// A surface of premultiplied RGBA bytes, which must be of its size.
    pub fn from_vec(data: Vec<u8>, size: IntSize) -> Option<Self> {
        let len = area(size.width(), size.height())?;
        if data.len() != len * 4 {
            return None;
        }
        let mut pixels = Vec::new();
        pixels.try_reserve_exact(len).ok()?;
        pixels.extend_from_slice(bytemuck::cast_slice(&data));
        Some(Pixmap {
            pixels,
            width: size.width(),
            height: size.height(),
        })
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn data(&self) -> &[u8] {
        bytemuck::cast_slice(&self.pixels)
    }

    pub fn data_mut(&mut self) -> &mut [u8] {
        bytemuck::cast_slice_mut(&mut self.pixels)
    }

    pub fn pixels(&self) -> &[PremultipliedColorU8] {
        &self.pixels
    }

    pub fn pixels_mut(&mut self) -> &mut [PremultipliedColorU8] {
        &mut self.pixels
    }

    pub fn pixel(&self, x: u32, y: u32) -> Option<PremultipliedColorU8> {
        self.as_ref().pixel(x, y)
    }

    #[allow(clippy::should_implement_trait)]
    pub fn as_ref(&self) -> PixmapRef<'_> {
        PixmapRef {
            pixels: &self.pixels,
            width: self.width,
            height: self.height,
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn as_mut(&mut self) -> PixmapMut<'_> {
        PixmapMut {
            pixels: &mut self.pixels,
            width: self.width,
            height: self.height,
        }
    }

    pub fn fill(&mut self, color: Color) {
        self.pixels
            .fill(PremultipliedColorU8::from_bytes(color.premultiplied_u8()));
    }

    /// The part of the surface inside `rect`, `None` when there is none.
    pub fn clone_rect(&self, rect: IntRect) -> Option<Pixmap> {
        let left = rect.left().max(0) as u32;
        let top = rect.top().max(0) as u32;
        let right = u32::try_from(rect.right()).ok()?.min(self.width);
        let bottom = u32::try_from(rect.bottom()).ok()?.min(self.height);
        let mut out = Pixmap::new(right.checked_sub(left)?, bottom.checked_sub(top)?)?;
        let width = out.width as usize;
        for (y, row) in (top..).zip(out.pixels.chunks_exact_mut(width)) {
            let at = y as usize * self.width as usize + left as usize;
            row.copy_from_slice(&self.pixels[at..at + width]);
        }
        Some(out)
    }

    /// The pixels as premultiplied RGBA bytes.
    pub fn take(self) -> Vec<u8> {
        bytemuck::allocation::pod_collect_to_vec(&self.pixels)
    }

    /// The pixels as RGBA bytes with straight alpha.
    pub fn take_demultiplied(mut self) -> Vec<u8> {
        for pixel in &mut self.pixels {
            let c = pixel.demultiply();
            *pixel = PremultipliedColorU8::from_bytes([c.red(), c.green(), c.blue(), c.alpha()]);
        }
        bytemuck::allocation::pod_collect_to_vec(&self.pixels)
    }

    pub fn fill_rect(
        &mut self,
        rect: Rect,
        paint: &Paint<'_>,
        transform: Transform,
        mask: Option<&Mask>,
    ) {
        self.as_mut().fill_rect(rect, paint, transform, mask);
    }

    pub fn fill_path(
        &mut self,
        path: &Path,
        paint: &Paint<'_>,
        fill_rule: FillRule,
        transform: Transform,
        mask: Option<&Mask>,
    ) {
        self.as_mut()
            .fill_path(path, paint, fill_rule, transform, mask);
    }

    pub fn stroke_path(
        &mut self,
        path: &Path,
        paint: &Paint<'_>,
        stroke: &Stroke,
        transform: Transform,
        mask: Option<&Mask>,
    ) {
        self.as_mut()
            .stroke_path(path, paint, stroke, transform, mask);
    }

    pub fn draw_pixmap(
        &mut self,
        x: i32,
        y: i32,
        pixmap: PixmapRef<'_>,
        paint: &PixmapPaint,
        transform: Transform,
        mask: Option<&Mask>,
    ) {
        self.as_mut()
            .draw_pixmap(x, y, pixmap, paint, transform, mask);
    }
}

#[derive(Clone, Copy, PartialEq)]
pub struct PixmapRef<'a> {
    pixels: &'a [PremultipliedColorU8],
    width: u32,
    height: u32,
}

impl std::fmt::Debug for PixmapRef<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PixmapRef({}x{})", self.width, self.height)
    }
}

impl<'a> PixmapRef<'a> {
    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn data(&self) -> &'a [u8] {
        bytemuck::cast_slice(self.pixels)
    }

    pub fn pixels(&self) -> &'a [PremultipliedColorU8] {
        self.pixels
    }

    pub fn pixel(&self, x: u32, y: u32) -> Option<PremultipliedColorU8> {
        if x >= self.width || y >= self.height {
            return None;
        }
        self.pixels
            .get(y as usize * self.width as usize + x as usize)
            .copied()
    }
}

/// What a row of coverage is painted with.
struct Painter<'a> {
    source: Source<'a>,
    mask: Option<&'a [u8]>,
    /// The paint covers what is under it wherever it covers a whole pixel.
    replaces: bool,
    width: u32,
    colors: Vec<[u8; 4]>,
}

/// tiny-skia's division by 255.
fn div255(v: u16) -> u8 {
    ((v + 255) >> 8) as u8
}

fn scale([r, g, b, a]: [u8; 4], by: u8) -> [u8; 4] {
    let f = |c: u8| div255(u16::from(c) * u16::from(by));
    [f(r), f(g), f(b), f(a)]
}

/// Source over, on premultiplied pixels.
fn over(source: [u8; 4], under: [u8; 4]) -> [u8; 4] {
    let keep = 255 - source[3];
    let rest = scale(under, keep);
    std::array::from_fn(|i| source[i].saturating_add(rest[i]))
}

fn mix(source: [u8; 4], under: [u8; 4], by: u8) -> [u8; 4] {
    let (by, keep) = (u16::from(by), 255 - u16::from(by));
    std::array::from_fn(|i| div255(u16::from(under[i]) * keep + u16::from(source[i]) * by))
}

impl Painter<'_> {
    /// Paints the pixels from `(x, y)` rightwards, one for each coverage.
    fn row(&mut self, pixels: &mut [PremultipliedColorU8], x: u32, y: u32, coverage: &[u8]) {
        let start = y as usize * self.width as usize + x as usize;
        let end = start + coverage.len();
        let under: &mut [[u8; 4]] = bytemuck::cast_slice_mut(&mut pixels[start..end]);
        if let Source::Solid(color) = self.source
            && self.mask.is_none()
            && self.replaces
            && coverage.iter().all(|&c| c == 255)
        {
            under.fill(color);
            return;
        }
        // Runs of nothing are not sampled.
        let Some(first) = coverage.iter().position(|&c| c != 0) else {
            return;
        };
        let last = coverage.iter().rposition(|&c| c != 0).unwrap_or(first) + 1;
        self.colors.resize(last - first, [0; 4]);
        self.source.row(x + first as u32, y, &mut self.colors);
        let under = &mut under[first..last];
        let coverage = &coverage[first..last];
        let pixels = under.iter_mut().zip(&self.colors).zip(coverage);
        match self.mask {
            None if self.replaces => {
                for ((under, &color), &c) in pixels {
                    *under = mix(color, *under, c);
                }
            }
            None => {
                for ((under, &color), &c) in pixels {
                    let color = if c == 255 { color } else { scale(color, c) };
                    *under = over(color, *under);
                }
            }
            Some(mask) => {
                for (((under, &color), &c), &m) in pixels.zip(&mask[start + first..]) {
                    let color = scale(color, m);
                    let color = if c == 255 { color } else { scale(color, c) };
                    *under = over(color, *under);
                }
            }
        }
    }
}

fn kurbo_rect(rect: Rect) -> kurbo::Rect {
    kurbo::Rect::new(
        rect.left().into(),
        rect.top().into(),
        rect.right().into(),
        rect.bottom().into(),
    )
}

/// The rectangle `rect` becomes, when `transform` keeps its sides upright.
fn upright(rect: kurbo::Rect, transform: Transform) -> Option<kurbo::Rect> {
    (transform.kx == 0.0 && transform.ky == 0.0)
        .then(|| transform.affine().transform_rect_bbox(rect))
}

/// The path as a rectangle, when it is one closed subpath along four sides.
fn as_rect(path: &BezPath) -> Option<kurbo::Rect> {
    use kurbo::PathEl::{ClosePath, LineTo, MoveTo};
    let [MoveTo(a), LineTo(b), LineTo(c), LineTo(d), ClosePath] = path.elements() else {
        return None;
    };
    let flat_first = a.y == b.y && b.x == c.x && c.y == d.y && d.x == a.x;
    let tall_first = a.x == b.x && b.y == c.y && c.x == d.x && d.y == a.y;
    (flat_first || tall_first).then(|| kurbo::Rect::from_points(*a, *c))
}

pub struct PixmapMut<'a> {
    pixels: &'a mut [PremultipliedColorU8],
    width: u32,
    height: u32,
}

impl PixmapMut<'_> {
    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    fn size(&self) -> Size {
        Size {
            width: self.width,
            height: self.height,
        }
    }

    /// `None` when nothing would be drawn.
    fn painter<'p>(
        &self,
        shader: &'p Shader<'_>,
        transform: Transform,
        mask: Option<&'p Mask>,
    ) -> Option<Painter<'p>> {
        // A mask of another size draws nothing.
        if mask.is_some_and(|m| m.width != self.width || m.height != self.height) {
            return None;
        }
        let source = Source::new(shader, transform)?;
        if matches!(source, Source::Solid([_, _, _, 0])) {
            return None;
        }
        Some(Painter {
            source,
            mask: mask.map(|m| m.data.as_slice()),
            replaces: mask.is_none() && shader.is_opaque(),
            width: self.width,
            colors: Vec::new(),
        })
    }

    /// `path` is in surface coordinates, the shader placed by `transform`.
    #[allow(clippy::too_many_arguments)]
    fn fill_placed(
        &mut self,
        path: BezPath,
        shader: &Shader<'_>,
        anti_alias: bool,
        fill_rule: FillRule,
        transform: Transform,
        mask: Option<&Mask>,
    ) {
        let Some(mut painter) = self.painter(shader, transform, mask) else {
            return;
        };
        let size = self.size();
        let row = |x, y, coverage: &[u8]| painter.row(self.pixels, x, y, coverage);
        match as_rect(&path) {
            Some(rect) => cover_rect(rect, anti_alias, size, row),
            None => cover_path(path, fill_rule.peniko(), anti_alias, size, row),
        }
    }

    pub fn fill_rect(
        &mut self,
        rect: Rect,
        paint: &Paint<'_>,
        transform: Transform,
        mask: Option<&Mask>,
    ) {
        let mut bounds = kurbo_rect(rect);
        if !paint.anti_alias && transform.is_identity() {
            // tiny-skia's `Rect::round` takes each side down to a whole pixel
            // here, and keeps at least one pixel.
            let low = |v: f64| (v.floor() + 0.5).trunc();
            let (x, y) = (low(bounds.x0), low(bounds.y0));
            bounds = kurbo::Rect::new(
                x,
                y,
                low(bounds.x1).max(x + 1.0),
                low(bounds.y1).max(y + 1.0),
            );
        }
        match upright(bounds, transform) {
            Some(placed) => {
                if let Some(mut painter) = self.painter(&paint.shader, transform, mask) {
                    let size = self.size();
                    cover_rect(placed, paint.anti_alias, size, |x, y, coverage| {
                        painter.row(self.pixels, x, y, coverage);
                    });
                }
            }
            None => {
                let path = PathBuilder::from_rect(rect);
                self.fill_path(&path, paint, FillRule::Winding, transform, mask);
            }
        }
    }

    pub fn fill_path(
        &mut self,
        path: &Path,
        paint: &Paint<'_>,
        fill_rule: FillRule,
        transform: Transform,
        mask: Option<&Mask>,
    ) {
        let mut placed = path.to_bez();
        placed.apply_affine(transform.affine());
        self.fill_placed(
            placed,
            &paint.shader,
            paint.anti_alias,
            fill_rule,
            transform,
            mask,
        );
    }

    pub fn stroke_path(
        &mut self,
        path: &Path,
        paint: &Paint<'_>,
        stroke: &Stroke,
        transform: Transform,
        mask: Option<&Mask>,
    ) {
        if !(stroke.width >= 0.0 && stroke.width.is_finite()) || !transform.is_finite() {
            return;
        }
        let resolution = PathStroker::compute_resolution_scale(&transform);
        let path = match &stroke.dash {
            Some(dash) => {
                // The surface in the path's coordinates, and as much around it
                // as the line, its caps and its joins reach.
                let surface = kurbo::Rect::new(
                    -2.0,
                    -2.0,
                    f64::from(self.width) + 2.0,
                    f64::from(self.height) + 2.0,
                );
                let reach = f64::from(stroke.width) * f64::from(stroke.miter_limit.max(1.5));
                // Not finite when the transform cannot be undone.
                let back = transform.affine().inverse().transform_rect_bbox(surface);
                let area = if back.is_finite() {
                    back.inflate(reach, reach)
                } else {
                    kurbo::Rect::new(-f64::MAX, -f64::MAX, f64::MAX, f64::MAX)
                };
                match path.dash_within(dash, area) {
                    Some(dashed) => Cow::Owned(dashed),
                    None => return,
                }
            }
            None => Cow::Borrowed(path),
        };
        let Some(coverage) = hairline(paint, stroke.width, transform) else {
            if let Some(outline) = path.stroke(stroke, resolution) {
                self.fill_path(&outline, paint, FillRule::Winding, transform, mask);
            }
            return;
        };
        // A line of one pixel, as faint as the width asked for is thin.
        let mut shader = paint.shader.clone();
        if coverage != 1.0 {
            let alpha = (255 * (coverage * 256.0) as i32) >> 8;
            shader.apply_opacity(alpha as f32 / 255.0);
        }
        let Some(placed) = path.into_owned().transform(transform) else {
            super::leave_out();
            return;
        };
        let thin = Stroke {
            width: 1.0,
            dash: None,
            ..stroke.clone()
        };
        if let Some(outline) = placed.stroke(&thin, 1.0) {
            self.fill_placed(
                outline.to_bez(),
                &shader,
                paint.anti_alias,
                FillRule::Winding,
                transform,
                mask,
            );
        }
    }

    pub fn draw_pixmap(
        &mut self,
        x: i32,
        y: i32,
        pixmap: PixmapRef<'_>,
        paint: &PixmapPaint,
        transform: Transform,
        mask: Option<&Mask>,
    ) {
        let Some(rect) = Rect::from_xywh(
            x as f32,
            y as f32,
            pixmap.width() as f32,
            pixmap.height() as f32,
        ) else {
            return;
        };
        let paint = Paint {
            shader: Pattern::new(
                pixmap,
                SpreadMode::Pad,
                paint.quality,
                paint.opacity,
                Transform::from_translate(x as f32, y as f32),
            ),
            blend_mode: paint.blend_mode,
            anti_alias: false,
        };
        self.fill_rect(rect, &paint, transform, mask);
    }
}

/// How faint a one pixel line stands for a stroke of `width`, when it is at
/// most a pixel wide on the surface.
fn hairline(paint: &Paint<'_>, width: f32, transform: Transform) -> Option<f32> {
    if width == 0.0 {
        return Some(1.0);
    }
    if !paint.anti_alias {
        return None;
    }
    let mut sides = [Point::from_xy(width, 0.0), Point::from_xy(0.0, width)];
    Transform {
        tx: 0.0,
        ty: 0.0,
        ..transform
    }
    .map_points(&mut sides);
    let [a, b] = sides.map(|p| {
        let (x, y) = (p.x.abs(), p.y.abs());
        x.max(y) + x.min(y) * 0.5
    });
    (a <= 1.0 && b <= 1.0).then_some((a + b) * 0.5)
}

/// One byte of coverage a pixel.
#[derive(Clone, PartialEq)]
pub struct Mask {
    data: Vec<u8>,
    width: u32,
    height: u32,
}

impl std::fmt::Debug for Mask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Mask({}x{})", self.width, self.height)
    }
}

impl Mask {
    /// An empty mask. `None` for no pixels, too many, or a spent budget.
    pub fn new(width: u32, height: u32) -> Option<Self> {
        IntSize::from_wh(width, height)?;
        let len = (width as usize).checked_mul(height as usize)?;
        if !raster::pixels(width, height) {
            return None;
        }
        Some(Mask {
            data: zeroed(len, 0)?,
            width,
            height,
        })
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    pub fn data_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }

    pub fn clear(&mut self) {
        self.data.fill(0);
    }

    /// Calls `row` with the coverage of `path` and where it goes.
    fn cover(
        &self,
        path: &Path,
        fill_rule: FillRule,
        anti_alias: bool,
        transform: Transform,
        row: impl FnMut(u32, u32, &[u8]),
    ) {
        let mut placed = path.to_bez();
        placed.apply_affine(transform.affine());
        let size = Size {
            width: self.width,
            height: self.height,
        };
        match as_rect(&placed) {
            Some(rect) => cover_rect(rect, anti_alias, size, row),
            None => cover_path(placed, fill_rule.peniko(), anti_alias, size, row),
        }
    }

    /// Adds `path` to what the mask covers.
    pub fn fill_path(
        &mut self,
        path: &Path,
        fill_rule: FillRule,
        anti_alias: bool,
        transform: Transform,
    ) {
        let width = self.width as usize;
        let mut data = std::mem::take(&mut self.data);
        self.cover(path, fill_rule, anti_alias, transform, |x, y, coverage| {
            let start = y as usize * width + x as usize;
            for (held, &c) in data[start..].iter_mut().zip(coverage) {
                *held += mul_u8(255 - *held, c);
            }
        });
        self.data = data;
    }

    /// Keeps of the mask what `path` covers.
    pub fn intersect_path(
        &mut self,
        path: &Path,
        fill_rule: FillRule,
        anti_alias: bool,
        transform: Transform,
    ) {
        // As tiny-skia does, through a second mask; with no room for one,
        // nothing is kept.
        let Some(mut other) = Mask::new(self.width, self.height) else {
            self.clear();
            return;
        };
        other.fill_path(path, fill_rule, anti_alias, transform);
        for (held, &c) in self.data.iter_mut().zip(&other.data) {
            *held = mul_u8(*held, c);
        }
    }
}
