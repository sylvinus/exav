//! How much of each pixel a shape covers. Rectangles with upright sides are
//! computed here; `vello_cpu` rasterizes the rest, a tile at a time.

use std::cell::RefCell;

use kurbo::{Affine, BezPath, ParamCurve, PathEl, PathSeg, Point, Rect, Shape};
use vello_cpu::color::AlphaColor;
use vello_cpu::peniko::Fill;
use vello_cpu::{PixmapMut, RenderContext, Resources};

use super::super::guard;

/// The largest tile rasterized at once: 8 MiB of scratch.
const TILE_WIDTH: u32 = 2048;
const TILE_HEIGHT: u32 = 1024;

/// A scratch that grew past this many pixels or path elements is freed after
/// use.
const KEPT_PIXELS: usize = 1 << 20;
const KEPT_ELEMENTS: usize = 1 << 14;

/// Halvings of the curves of one far path.
const SPLITS: u32 = 1 << 16;

/// The lines a curve is taken to become, on top of its length.
const CURVE_LINES: u64 = 16;

/// The pixels of a surface, from the top left corner.
#[derive(Clone, Copy)]
pub(super) struct Size {
    pub(super) width: u32,
    pub(super) height: u32,
}

struct Scratch {
    context: RenderContext,
    resources: Resources,
    pixels: Vec<u8>,
    row: Vec<u8>,
}

thread_local! {
    static SCRATCH: RefCell<Option<Scratch>> = const { RefCell::new(None) };
}

/// The pixel columns or lines `low..high` falls in, held to `0..size`.
fn span(low: f64, high: f64, size: u32) -> (u32, u32) {
    let size = f64::from(size);
    let low = low.floor().clamp(0.0, size);
    let high = high.ceil().clamp(low, size);
    (low as u32, high as u32)
}

/// Charges the painting of `width` by `height` pixels.
pub(super) fn pixels(width: u32, height: u32) -> bool {
    guard::work(1 + u64::from(width) * u64::from(height) / 8)
}

/// Coverage of the upright rectangle `rect`, a row at a time. With hard edges a
/// pixel is in when its centre is.
pub(super) fn cover_rect(
    rect: Rect,
    anti_alias: bool,
    size: Size,
    mut row: impl FnMut(u32, u32, &[u8]),
) {
    if !rect.is_finite() {
        return;
    }
    let rect = if anti_alias {
        rect
    } else {
        let edge = |v: f64| (v + 0.5).floor();
        Rect::new(edge(rect.x0), edge(rect.y0), edge(rect.x1), edge(rect.y1))
    };
    let (left, right) = span(rect.x0, rect.x1, size.width);
    let (top, bottom) = span(rect.y0, rect.y1, size.height);
    if left >= right || top >= bottom || !pixels(right - left, bottom - top) {
        return;
    }
    let part = |at: u32, low: f64, high: f64| {
        let at = f64::from(at);
        ((at + 1.0).min(high) - at.max(low)).max(0.0)
    };
    let across: Vec<f64> = (left..right).map(|x| part(x, rect.x0, rect.x1)).collect();
    let mut line = vec![0u8; across.len()];
    let mut made = f64::NAN;
    for y in top..bottom {
        let down = part(y, rect.y0, rect.y1);
        if down != made {
            for (out, &across) in line.iter_mut().zip(&across) {
                *out = (across * down * 255.0 + 0.5) as u8;
            }
            made = down;
        }
        row(left, y, &line);
    }
}

/// Coverage of `path`, in surface coordinates, a row at a time.
pub(super) fn cover_path(
    path: BezPath,
    rule: Fill,
    anti_alias: bool,
    size: Size,
    mut row: impl FnMut(u32, u32, &[u8]),
) {
    let bounds = path.control_box();
    if !bounds.is_finite() || size.width == 0 || size.height == 0 {
        return;
    }
    let (left, right) = span(bounds.x0, bounds.x1, size.width);
    let (top, bottom) = span(bounds.y0, bounds.y1, size.height);
    if left >= right || top >= bottom || !pixels(right - left, bottom - top) {
        return;
    }
    let area = Rect::new(left.into(), top.into(), right.into(), bottom.into()).inflate(16.0, 16.0);
    let reach = 16.0 * area.width().max(area.height()).max(1024.0);
    let path = if bounds.x0 < area.x0 - reach
        || bounds.y0 < area.y0 - reach
        || bounds.x1 > area.x1 + reach
        || bounds.y1 > area.y1 + reach
    {
        cut(&path, area)
    } else {
        path
    };
    if !guard::work(path.elements().len() as u64) {
        return;
    }
    let path = on_grid(path);
    let most = guard::limits().path_squares.unwrap_or(u64::MAX);
    let Some(Bands {
        rows: bands,
        fullest,
        total,
    }) = bands(&path, (left, right), (top, bottom), most)
    else {
        guard::left_out(guard::Reason::PathSquares);
        return;
    };
    // The rasterizer keeps 8 bytes a square, all of a band at once.
    let Ok(_strips) = guard::hold(fullest.saturating_mul(8)) else {
        return;
    };
    // The whole path goes through the rasterizer for each tile.
    let tiles = bands.len() as u64 * u64::from((right - left).div_ceil(TILE_WIDTH));
    let lines = tiles.saturating_mul(path.elements().len() as u64);
    if !guard::work(total.saturating_add(lines)) {
        return;
    }
    SCRATCH.with_borrow_mut(|held| {
        let scratch = held.get_or_insert_with(|| Scratch {
            context: RenderContext::new(1, 1),
            resources: Resources::new(),
            pixels: Vec::new(),
            row: Vec::new(),
        });
        for &(tile_top, tile_bottom) in &bands {
            let height = (tile_bottom - tile_top) as u16;
            for tile_left in (left..right).step_by(TILE_WIDTH as usize) {
                let width = TILE_WIDTH.min(right - tile_left) as u16;
                let bytes = usize::from(width) * usize::from(height) * 4;
                scratch.pixels.resize(bytes, 0);
                let context = &mut scratch.context;
                context.reset_and_resize(width, height);
                context.set_transform(Affine::translate((
                    -f64::from(tile_left),
                    -f64::from(tile_top),
                )));
                context.set_fill_rule(rule);
                context.set_paint(AlphaColor::from_rgba8(255, 255, 255, 255));
                context.fill_path(&path);
                context.flush();
                let Some(target) = PixmapMut::new(width, height, &mut scratch.pixels) else {
                    return;
                };
                context.render(target, &mut scratch.resources);
                let lines = scratch.pixels.chunks_exact(usize::from(width) * 4);
                for (y, line) in (tile_top..).zip(lines) {
                    scratch.row.clear();
                    let alphas = line.as_chunks::<4>().0.iter().map(|p| p[3]);
                    if anti_alias {
                        scratch.row.extend(alphas);
                    } else {
                        let hard = |a: u8| if a >= 128 { 255 } else { 0 };
                        scratch.row.extend(alphas.map(hard));
                    }
                    row(tile_left, y, &scratch.row);
                }
            }
        }
        if scratch.pixels.capacity() > KEPT_PIXELS * 4 || path.elements().len() > KEPT_ELEMENTS {
            *held = None;
        }
    });
}

/// `path` with its points on a grid of 1/256 of a pixel. The rasterizer covers
/// too much where an edge leaves a column of pixels by a rounding error.
fn on_grid(mut path: BezPath) -> BezPath {
    let snap = |p: &mut Point| {
        p.x = (p.x * 256.0).round() / 256.0;
        p.y = (p.y * 256.0).round() / 256.0;
    };
    for element in path.elements_mut() {
        match element {
            PathEl::MoveTo(a) | PathEl::LineTo(a) => snap(a),
            PathEl::QuadTo(a, b) => {
                snap(a);
                snap(b);
            }
            PathEl::CurveTo(a, b, c) => {
                snap(a);
                snap(b);
                snap(c);
            }
            PathEl::ClosePath => {}
        }
    }
    path
}

struct Bands {
    rows: Vec<(u32, u32)>,
    /// Squares of 4 by 4 pixels the lines cross in the fullest band, and in all.
    fullest: u64,
    total: u64,
}

/// The rows `top..bottom` cut into bands, each of at most `TILE_HEIGHT` rows
/// and, by the length of the lines in it, `most` squares. `None` when four rows
/// alone are over that.
fn bands(
    path: &BezPath,
    (left, right): (u32, u32),
    (top, bottom): (u32, u32),
    most: u64,
) -> Option<Bands> {
    let tall = |from: u32| {
        (from..bottom)
            .step_by(TILE_HEIGHT as usize)
            .map(|y| (y, bottom.min(y + TILE_HEIGHT)))
            .collect::<Vec<_>>()
    };
    let legs = |run: &mut dyn FnMut(Point, Point, u64)| {
        let (mut at, mut start) = (Point::ORIGIN, Point::ORIGIN);
        for &element in path.elements() {
            match element {
                PathEl::MoveTo(p) => {
                    run(at, start, 0);
                    (at, start) = (p, p);
                }
                PathEl::LineTo(p) => {
                    run(at, p, 0);
                    at = p;
                }
                PathEl::QuadTo(a, p) => {
                    run(at, a, CURVE_LINES);
                    run(a, p, 0);
                    at = p;
                }
                PathEl::CurveTo(a, b, p) => {
                    run(at, a, CURVE_LINES);
                    run(a, b, 0);
                    run(b, p, 0);
                    at = p;
                }
                PathEl::ClosePath => {
                    run(at, start, 0);
                    at = start;
                }
            }
        }
        run(at, start, 0);
    };
    let (x0, x1) = (f64::from(left), f64::from(right));
    let (y0, y1) = (f64::from(top), f64::from(bottom));
    // Rows of squares, each four pixels high.
    let rows = (bottom - top).div_ceil(4) as usize;
    let mut steps = vec![0_i64; rows + 1];
    let mut total = 0_u64;
    legs(&mut |from, to, extra| {
        // The part of the leg in the rows asked for, its ends brought inside
        // the columns.
        let (low, high) = (from.y.min(to.y).max(y0), from.y.max(to.y).min(y1));
        if low > high || from == to {
            return;
        }
        let across = (to.x.clamp(x0, x1) - from.x.clamp(x0, x1)).abs();
        let first = ((low - y0) / 4.0) as usize;
        let last = (((high - y0) / 4.0) as usize).min(rows - 1);
        let count = (last.saturating_sub(first) + 1) as u64;
        let each = (across / 4.0 / count as f64) as u64 + 2 + extra.div_ceil(count);
        total = total.saturating_add(each.saturating_mul(count));
        steps[first.min(rows - 1)] += each as i64;
        steps[last + 1] -= each as i64;
    });
    if total <= most {
        return Some(Bands {
            rows: tall(top),
            fullest: total,
            total,
        });
    }
    let mut bands = Vec::new();
    let (mut held, mut sum, mut at, mut fullest) = (0_i64, 0_u64, top, 0_u64);
    for (row, step) in steps.iter().take(rows).enumerate() {
        held += step;
        let cost = u64::try_from(held).unwrap_or(0);
        if cost > most {
            return None;
        }
        let y = top + 4 * row as u32;
        if sum + cost > most || y - at >= TILE_HEIGHT {
            bands.push((at, y));
            (at, sum) = (y, 0);
        }
        sum += cost;
        fullest = fullest.max(sum);
    }
    bands.push((at, bottom));
    Some(Bands {
        rows: bands,
        fullest,
        total,
    })
}

/// `path`, to be filled, with what lies outside `area` moved onto its edges.
/// Inside `area` it fills the same pixels. The rasterizer makes every line of a
/// curve, seen or not, so a curve far larger than the surface must not reach it.
fn cut(path: &BezPath, area: Rect) -> BezPath {
    let mut cut = Cut {
        out: BezPath::new(),
        area,
        splits: SPLITS,
    };
    let (mut start, mut at) = (Point::ORIGIN, Point::ORIGIN);
    for &element in path.elements() {
        match element {
            PathEl::MoveTo(p) => {
                // A fill closes what is open.
                cut.line(at, start);
                (start, at) = (p, p);
                cut.out.move_to(cut.near(p));
            }
            PathEl::LineTo(p) => {
                cut.line(at, p);
                at = p;
            }
            PathEl::QuadTo(a, p) => {
                cut.curve(kurbo::QuadBez::new(at, a, p).into(), 48);
                at = p;
            }
            PathEl::CurveTo(a, b, p) => {
                cut.curve(kurbo::CubicBez::new(at, a, b, p).into(), 48);
                at = p;
            }
            PathEl::ClosePath => {
                cut.line(at, start);
                cut.out.close_path();
                at = start;
            }
        }
    }
    cut.line(at, start);
    cut.out
}

struct Cut {
    out: BezPath,
    area: Rect,
    splits: u32,
}

impl Cut {
    fn near(&self, p: Point) -> Point {
        Point::new(
            p.x.clamp(self.area.x0, self.area.x1),
            p.y.clamp(self.area.y0, self.area.y1),
        )
    }

    /// A line, broken where it crosses the edges so that each part keeps to one
    /// side of them.
    fn line(&mut self, from: Point, to: Point) {
        if from == to || self.out.elements().is_empty() {
            return;
        }
        let area = self.area;
        let mut at = [1.0; 4];
        for (i, (from, to, edge)) in [
            (from.x, to.x, area.x0),
            (from.x, to.x, area.x1),
            (from.y, to.y, area.y0),
            (from.y, to.y, area.y1),
        ]
        .into_iter()
        .enumerate()
        {
            if (from < edge) != (to < edge) {
                at[i] = ((edge - from) / (to - from)).clamp(0.0, 1.0);
            }
        }
        at.sort_by(f64::total_cmp);
        for t in at {
            let p = if t == 1.0 { to } else { from.lerp(to, t) };
            self.out.line_to(self.near(p));
        }
    }

    fn curve(&mut self, curve: PathSeg, depth: u32) {
        let hull = curve.bounding_box();
        let area = self.area;
        if hull.x0 >= area.x0 && hull.x1 <= area.x1 && hull.y0 >= area.y0 && hull.y1 <= area.y1 {
            match curve {
                PathSeg::Line(l) => self.out.line_to(l.p1),
                PathSeg::Quad(q) => self.out.quad_to(q.p1, q.p2),
                PathSeg::Cubic(c) => self.out.curve_to(c.p1, c.p2, c.p3),
            }
            return;
        }
        let beyond_one_edge =
            hull.x1 <= area.x0 || hull.x0 >= area.x1 || hull.y1 <= area.y0 || hull.y0 >= area.y1;
        if beyond_one_edge || depth == 0 || self.splits == 0 {
            if !beyond_one_edge && self.splits == 0 {
                super::leave_out();
            }
            self.line(curve.start(), curve.end());
            return;
        }
        self.splits -= 1;
        let (first, second) = curve.subdivide();
        self.curve(first, depth - 1);
        self.curve(second, depth - 1);
    }
}
