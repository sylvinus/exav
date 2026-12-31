// Gradient stop normalisation, degenerate gradients, the pattern filters and
// their weights follow tiny-skia 0.12.0 (src/shaders/*.rs and the `bilinear`,
// `bicubic`, `repeat` and `reflect` stages of src/pipeline/highp.rs).
// Copyright 2006 The Android Open Source Project
// Copyright 2020 Yevhenii Reizner
// Use of this source code is governed by a BSD-style license (BSD-3-Clause).

//! Paints, and the colour each gives a row of pixels.

use super::color::{Color, bound, to_u8};
use super::geom::{Point, Transform};
use super::pixmap::PixmapRef;

/// Two points or radii closer than this are the same.
const DEGENERATE: f32 = 1.0 / 32768.0;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum SpreadMode {
    #[default]
    Pad,
    Reflect,
    Repeat,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum FilterQuality {
    #[default]
    Nearest,
    Bilinear,
    Bicubic,
}

/// The only blend mode drawn.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum BlendMode {
    #[default]
    SourceOver,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub struct GradientStop {
    position: f32,
    color: Color,
}

impl GradientStop {
    /// `position` is brought into `0..=1`.
    pub fn new(position: f32, color: Color) -> Self {
        GradientStop {
            position: bound(position),
            color,
        }
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct Gradient {
    stops: Vec<GradientStop>,
    spread: SpreadMode,
    transform: Transform,
}

impl Gradient {
    /// Positions are made to run from 0 to 1 without going back.
    fn new(mut stops: Vec<GradientStop>, spread: SpreadMode, transform: Transform) -> Self {
        if let Some(&first) = stops.first()
            && first.position != 0.0
        {
            stops.insert(0, GradientStop::new(0.0, first.color));
        }
        if let Some(&last) = stops.last()
            && last.position != 1.0
        {
            stops.push(GradientStop::new(1.0, last.color));
        }
        let mut previous = 0.0;
        let count = stops.len();
        for (i, stop) in stops.iter_mut().enumerate() {
            stop.position = if i + 1 == count {
                1.0
            } else {
                stop.position.max(previous).min(1.0)
            };
            previous = stop.position;
        }
        Gradient {
            stops,
            spread,
            transform,
        }
    }

    fn apply_opacity(&mut self, opacity: f32) {
        for stop in &mut self.stops {
            stop.color.apply_opacity(opacity);
        }
    }

    fn is_opaque(&self) -> bool {
        self.stops.iter().all(|s| s.color.is_opaque())
    }

    /// The premultiplied colour at `t`, before the spread mode.
    fn color_at(&self, t: f32) -> [u8; 4] {
        let t = match self.spread {
            SpreadMode::Pad => t,
            SpreadMode::Repeat => bound(t - t.floor()),
            SpreadMode::Reflect => bound(((t - 1.0) - 2.0 * ((t - 1.0) * 0.5).floor() - 1.0).abs()),
        };
        // The stop after `t`; a NaN takes the first colour.
        let after = self.stops.partition_point(|s| s.position <= t);
        let channels = |c: Color| [c.red(), c.green(), c.blue(), c.alpha()];
        let [r, g, b, a] = match (after.checked_sub(1), self.stops.get(after)) {
            (Some(i), Some(next)) => {
                let from = self.stops[i];
                let at = (t - from.position) / (next.position - from.position);
                let (from, to) = (channels(from.color), channels(next.color));
                std::array::from_fn(|c| from[c] + (to[c] - from[c]) * at)
            }
            (Some(i), None) => channels(self.stops[i].color),
            (None, _) => self.stops.first().map_or([0.0; 4], |s| channels(s.color)),
        };
        [to_u8(r * a), to_u8(g * a), to_u8(b * a), to_u8(a)]
    }
}

fn invertible(ts: Transform) -> Option<[f64; 6]> {
    let [a, b, c, d, e, f] = ts.affine().as_coeffs();
    let det = a * d - b * c;
    // tiny-skia's bound: a determinant of nearly nothing is no inverse.
    if det.is_nan() || det.abs() <= 1.0 / (4096.0 * 4096.0 * 4096.0) {
        return None;
    }
    let inv = [
        d / det,
        -b / det,
        -c / det,
        a / det,
        (c * f - d * e) / det,
        (b * e - a * f) / det,
    ];
    inv.iter().all(|v| v.is_finite()).then_some(inv)
}

/// The colour of a gradient's stops, averaged over `0..=1`.
fn average(stops: &[GradientStop]) -> Color {
    let ramp = Gradient::new(stops.to_vec(), SpreadMode::Pad, Transform::identity());
    let mut sum = [0.0_f32; 4];
    for pair in ramp.stops.windows(2) {
        let weight = 0.5 * (pair[1].position - pair[0].position);
        for stop in pair {
            let c = stop.color;
            for (sum, v) in sum
                .iter_mut()
                .zip([c.red(), c.green(), c.blue(), c.alpha()])
            {
                *sum += v * weight;
            }
        }
    }
    let [r, g, b, a] = sum.map(bound);
    Color::from_rgba(r, g, b, a).unwrap_or(Color::TRANSPARENT)
}

#[derive(Clone, PartialEq, Debug)]
pub struct LinearGradient {
    base: Gradient,
    start: Point,
    end: Point,
}

impl LinearGradient {
    #[allow(clippy::new_ret_no_self)]
    pub fn new(
        start: Point,
        end: Point,
        stops: Vec<GradientStop>,
        mode: SpreadMode,
        transform: Transform,
    ) -> Option<Shader<'static>> {
        match stops.as_slice() {
            [] => return None,
            [only] => return Some(Shader::SolidColor(only.color)),
            _ => {}
        }
        let length = (end.x - start.x).hypot(end.y - start.y);
        if !length.is_finite() {
            return None;
        }
        if length <= DEGENERATE {
            return Some(Shader::SolidColor(match mode {
                SpreadMode::Pad => stops.last()?.color,
                SpreadMode::Reflect | SpreadMode::Repeat => average(&stops),
            }));
        }
        invertible(transform)?;
        Some(Shader::LinearGradient(LinearGradient {
            base: Gradient::new(stops, mode, transform),
            start,
            end,
        }))
    }
}

/// The gradient between two circles, as HTML canvas defines it.
#[derive(Clone, PartialEq, Debug)]
pub struct RadialGradient {
    base: Gradient,
    start: Point,
    start_radius: f32,
    end: Point,
    end_radius: f32,
}

impl RadialGradient {
    #[allow(clippy::new_ret_no_self)]
    pub fn new(
        start_point: Point,
        start_radius: f32,
        end_point: Point,
        end_radius: f32,
        mut stops: Vec<GradientStop>,
        mode: SpreadMode,
        transform: Transform,
    ) -> Option<Shader<'static>> {
        if start_radius < 0.0 || end_radius < 0.0 {
            return None;
        }
        match stops.as_slice() {
            [] => return None,
            [only] => return Some(Shader::SolidColor(only.color)),
            _ => {}
        }
        invertible(transform)?;
        let length = (start_point.x - end_point.x).hypot(start_point.y - end_point.y);
        if !(length.is_finite() && start_radius.is_finite() && end_radius.is_finite()) {
            return None;
        }
        let mut start_radius = start_radius;
        if length <= DEGENERATE {
            if (start_radius - end_radius).abs() <= DEGENERATE {
                if mode != SpreadMode::Pad || end_radius <= DEGENERATE {
                    return None;
                }
                // A disc of the first colour, the last one outside.
                let (first, last) = (stops.first()?.color, stops.last()?.color);
                stops.clear();
                stops.extend([
                    GradientStop::new(0.0, first),
                    GradientStop::new(1.0, first),
                    GradientStop::new(1.0, last),
                ]);
                start_radius = 0.0;
            } else if start_radius <= DEGENERATE {
                start_radius = 0.0;
            }
        }
        Some(Shader::RadialGradient(RadialGradient {
            base: Gradient::new(stops, mode, transform),
            start: start_point,
            start_radius,
            end: end_point,
            end_radius,
        }))
    }

    /// The largest `t` whose circle passes through `(x, y)` with a radius of
    /// nothing or more.
    fn t_at(&self, x: f32, y: f32) -> Option<f32> {
        let (dx, dy) = (self.end.x - self.start.x, self.end.y - self.start.y);
        let dr = self.end_radius - self.start_radius;
        let (qx, qy) = (x - self.start.x, y - self.start.y);
        let r0 = self.start_radius;
        // a t^2 - 2 b t + c = 0
        let a = dx * dx + dy * dy - dr * dr;
        let b = qx * dx + qy * dy + r0 * dr;
        let c = qx * qx + qy * qy - r0 * r0;
        let shows = |t: f32| r0 + t * dr >= 0.0;
        if a.abs() <= f32::EPSILON * (dx * dx + dy * dy + dr * dr) {
            let t = c / (2.0 * b);
            return (t.is_finite() && shows(t)).then_some(t);
        }
        let under = b * b - a * c;
        if under.is_nan() || under < 0.0 {
            return None;
        }
        let root = under.sqrt();
        let (p, q) = ((b + root) / a, (b - root) / a);
        [p.max(q), p.min(q)].into_iter().find(|&t| shows(t))
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct Pattern<'a> {
    pixmap: PixmapRef<'a>,
    spread: SpreadMode,
    quality: FilterQuality,
    opacity: f32,
    transform: Transform,
}

impl<'a> Pattern<'a> {
    #[allow(clippy::new_ret_no_self)]
    pub fn new(
        pixmap: PixmapRef<'a>,
        spread_mode: SpreadMode,
        quality: FilterQuality,
        opacity: f32,
        transform: Transform,
    ) -> Shader<'a> {
        Shader::Pattern(Pattern {
            pixmap,
            spread: spread_mode,
            quality,
            opacity: bound(opacity),
            transform,
        })
    }
}

#[derive(Clone, PartialEq, Debug)]
pub enum Shader<'a> {
    SolidColor(Color),
    LinearGradient(LinearGradient),
    RadialGradient(RadialGradient),
    Pattern(Pattern<'a>),
}

impl Shader<'_> {
    /// Applies `ts` after the shader's own transform.
    pub fn transform(&mut self, ts: Transform) {
        let own = match self {
            Shader::SolidColor(_) => return,
            Shader::LinearGradient(g) => &mut g.base.transform,
            Shader::RadialGradient(g) => &mut g.base.transform,
            Shader::Pattern(p) => &mut p.transform,
        };
        *own = own.post_concat(ts);
    }

    pub fn apply_opacity(&mut self, opacity: f32) {
        match self {
            Shader::SolidColor(c) => c.apply_opacity(opacity),
            Shader::LinearGradient(g) => g.base.apply_opacity(opacity),
            Shader::RadialGradient(g) => g.base.apply_opacity(opacity),
            Shader::Pattern(p) => p.opacity = bound(p.opacity * bound(opacity)),
        }
    }

    /// Whether drawing it can leave nothing of what is under.
    pub(super) fn is_opaque(&self) -> bool {
        match self {
            Shader::SolidColor(c) => c.is_opaque(),
            Shader::LinearGradient(g) => g.base.is_opaque(),
            Shader::RadialGradient(_) | Shader::Pattern(_) => false,
        }
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct Paint<'a> {
    pub shader: Shader<'a>,
    pub blend_mode: BlendMode,
    pub anti_alias: bool,
}

impl Default for Paint<'_> {
    fn default() -> Self {
        Paint {
            shader: Shader::SolidColor(Color::BLACK),
            blend_mode: BlendMode::SourceOver,
            anti_alias: true,
        }
    }
}

impl Paint<'_> {
    pub fn set_color(&mut self, color: Color) {
        self.shader = Shader::SolidColor(color);
    }

    pub fn set_color_rgba8(&mut self, r: u8, g: u8, b: u8, a: u8) {
        self.set_color(Color::from_rgba8(r, g, b, a));
    }
}

/// A shader placed on the surface: what colour each pixel takes from it.
pub(super) enum Source<'a> {
    Solid([u8; 4]),
    Gradient {
        /// Surface to gradient coordinates.
        back: [f32; 6],
        base: &'a Gradient,
        shape: Shape<'a>,
    },
    Image {
        back: [f32; 6],
        image: PixmapRef<'a>,
        spread: SpreadMode,
        quality: FilterQuality,
        opacity: f32,
    },
}

pub(super) enum Shape<'a> {
    /// `t` is `(x - start) . along`.
    Linear {
        start: Point,
        along: (f32, f32),
    },
    Radial(&'a RadialGradient),
}

impl<'a> Source<'a> {
    /// `ts` takes what is drawn to the surface. `None` draws nothing.
    pub(super) fn new(shader: &'a Shader<'_>, ts: Transform) -> Option<Self> {
        let back = |own: Transform| invertible(own.post_concat(ts)).map(|m| m.map(|v| v as f32));
        Some(match shader {
            Shader::SolidColor(c) => Source::Solid(c.premultiplied_u8()),
            Shader::LinearGradient(g) => {
                let (dx, dy) = (g.end.x - g.start.x, g.end.y - g.start.y);
                let length = dx.hypot(dy);
                Source::Gradient {
                    back: back(g.base.transform)?,
                    base: &g.base,
                    shape: Shape::Linear {
                        start: g.start,
                        along: (dx / length / length, dy / length / length),
                    },
                }
            }
            Shader::RadialGradient(g) => Source::Gradient {
                back: back(g.base.transform)?,
                base: &g.base,
                shape: Shape::Radial(g),
            },
            Shader::Pattern(p) => {
                let back = back(p.transform)?;
                let [a, b, c, d, ..] = back;
                let moved_only = a == 1.0 && b == 0.0 && c == 0.0 && d == 1.0;
                // As tiny-skia: an image that is only moved is not filtered,
                // whole pixels or not.
                let quality = if moved_only {
                    FilterQuality::Nearest
                } else {
                    p.quality
                };
                Source::Image {
                    back,
                    image: p.pixmap,
                    spread: p.spread,
                    quality,
                    opacity: p.opacity,
                }
            }
        })
    }

    /// The premultiplied colours of the pixels from `(x, y)` rightwards.
    pub(super) fn row(&self, x: u32, y: u32, out: &mut [[u8; 4]]) {
        match *self {
            Source::Solid(color) => out.fill(color),
            Source::Gradient {
                back,
                base,
                ref shape,
            } => {
                for (i, pixel) in out.iter_mut().enumerate() {
                    let (u, v) = place(back, x + i as u32, y);
                    let t = match *shape {
                        Shape::Linear { start, along } => {
                            Some((u - start.x) * along.0 + (v - start.y) * along.1)
                        }
                        Shape::Radial(radial) => radial.t_at(u, v),
                    };
                    *pixel = t.map_or([0; 4], |t| base.color_at(t));
                }
            }
            Source::Image {
                back,
                image,
                spread,
                quality,
                opacity,
            } => {
                for (i, pixel) in out.iter_mut().enumerate() {
                    let (u, v) = place(back, x + i as u32, y);
                    *pixel = match quality {
                        FilterQuality::Nearest => {
                            let color = fetch(image, spread, u, v);
                            if opacity == 1.0 {
                                color
                            } else {
                                color.map(|c| (f32::from(c) * opacity + 0.5) as u8)
                            }
                        }
                        FilterQuality::Bilinear => {
                            let (fx, fy) = (fract(u + 0.5), fract(v + 0.5));
                            sample(image, spread, u, v, [1.0 - fx, fx], [1.0 - fy, fy], opacity)
                        }
                        FilterQuality::Bicubic => {
                            let (fx, fy) = (fract(u + 0.5), fract(v + 0.5));
                            sample(image, spread, u, v, cubic(fx), cubic(fy), opacity)
                        }
                    };
                }
            }
        }
    }
}

/// The centre of the pixel `(x, y)` taken by `back`.
fn place([a, b, c, d, e, f]: [f32; 6], x: u32, y: u32) -> (f32, f32) {
    let (x, y) = (x as f32 + 0.5, y as f32 + 0.5);
    (x * a + y * c + e, x * b + y * d + f)
}

/// How far `v` is past the whole number under it.
fn fract(v: f32) -> f32 {
    v - v.floor()
}

/// The weights of the four pixels around a point `t` past the second one.
fn cubic(t: f32) -> [f32; 4] {
    let near = |t: f32| ((-21.0 / 18.0 * t + 27.0 / 18.0) * t + 9.0 / 18.0) * t + 1.0 / 18.0;
    let far = |t: f32| (t * t) * (7.0 / 18.0 * t - 6.0 / 18.0);
    [far(1.0 - t), near(1.0 - t), near(t), far(t)]
}

/// The index along a side of `size` pixels of the coordinate `v`.
fn index(spread: SpreadMode, v: f32, size: u32) -> usize {
    let side = size as f32;
    let v = match spread {
        SpreadMode::Pad => v,
        SpreadMode::Repeat => v - (v / side).floor() * side,
        SpreadMode::Reflect => {
            let v = v - side;
            (v - (side + side) * (v / (side + side)).floor() - side).abs()
        }
    };
    // Negative values and NaN become 0.
    (v as usize).min(size as usize - 1)
}

fn fetch(image: PixmapRef<'_>, spread: SpreadMode, u: f32, v: f32) -> [u8; 4] {
    let x = index(spread, u, image.width());
    let y = index(spread, v, image.height());
    image.pixels()[y * image.width() as usize + x].bytes()
}

fn sample<const N: usize>(
    image: PixmapRef<'_>,
    spread: SpreadMode,
    u: f32,
    v: f32,
    wx: [f32; N],
    wy: [f32; N],
    opacity: f32,
) -> [u8; 4] {
    let start = (N as f32 - 1.0) * -0.5;
    let width = image.width() as usize;
    let columns: [usize; N] =
        std::array::from_fn(|i| index(spread, u + start + i as f32, image.width()));
    let mut sum = [0.0_f32; 4];
    for (j, &wy) in wy.iter().enumerate() {
        let row = index(spread, v + start + j as f32, image.height()) * width;
        for (&column, &wx) in columns.iter().zip(&wx) {
            let pixel = image.pixels()[row + column].bytes();
            let weight = wx * wy;
            for (sum, c) in sum.iter_mut().zip(pixel) {
                *sum += f32::from(c) * weight;
            }
        }
    }
    // The cubic filter overshoots on both sides.
    let alpha = sum[3].clamp(0.0, 255.0);
    let out = |c: f32| (c.clamp(0.0, alpha) * opacity + 0.5) as u8;
    [out(sum[0]), out(sum[1]), out(sum[2]), out(alpha)]
}
