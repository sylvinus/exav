// The path builder's rules (empty paths, moves, ovals, dash arrays, the
// resolution scale) follow tiny-skia-path 0.12.0 (src/path.rs,
// src/path_builder.rs, src/dash.rs, src/stroker.rs).
// Copyright 2006 The Android Open Source Project
// Copyright 2020 Yevhenii Reizner
// Use of this source code is governed by a BSD-style license (BSD-3-Clause).

//! Paths, and their strokes and dashes made by `kurbo`.

use kurbo::{BezPath, ParamCurve, PathEl, PathSeg};

use super::geom::{Point, Rect, Transform};
use super::guard::{self, Reason};

/// Dash elements made while looking for those in sight.
const MADE: usize = 4_000_000;

/// A path reaching further than this has its curves cut into a bounded number
/// of lines before it is stroked: a curve is stroked by halving it until it is
/// close enough, which its size bounds.
const WIDE: f64 = 1_048_576.0;

/// The most lines one curve of such a path is cut into, and what all its
/// curves share. Each curve keeps at least one.
const WIDE_CURVE_LINES: u32 = 256;
const WIDE_LINES: u32 = 65_536;

/// A path longer than this has its curves cut into lines before it is dashed:
/// `kurbo` overflows when it looks for a place on a curve of about 9e12.
const LONG: f64 = 1e12;

/// Curve halves in a quarter circle.
const KAPPA: f32 = 0.552_284_8;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Verb {
    Move,
    Line,
    Quad,
    Cubic,
    Close,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum PathSegment {
    MoveTo(Point),
    LineTo(Point),
    QuadTo(Point, Point),
    CubicTo(Point, Point, Point),
    Close,
}

/// A path of at least one drawing command, every coordinate finite.
#[derive(Clone, PartialEq, Debug)]
pub struct Path {
    verbs: Vec<Verb>,
    points: Vec<Point>,
    bounds: Rect,
}

impl Path {
    pub fn len(&self) -> usize {
        self.verbs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.verbs.is_empty()
    }

    /// The box of all points, control points included.
    pub fn bounds(&self) -> Rect {
        self.bounds
    }

    pub fn points(&self) -> &[Point] {
        &self.points
    }

    pub fn segments(&self) -> impl Iterator<Item = PathSegment> + '_ {
        let mut at = 0;
        self.verbs.iter().map(move |verb| {
            let mut next = || {
                at += 1;
                self.points[at - 1]
            };
            match verb {
                Verb::Move => PathSegment::MoveTo(next()),
                Verb::Line => PathSegment::LineTo(next()),
                Verb::Quad => PathSegment::QuadTo(next(), next()),
                Verb::Cubic => PathSegment::CubicTo(next(), next(), next()),
                Verb::Close => PathSegment::Close,
            }
        })
    }

    pub fn transform(mut self, ts: Transform) -> Option<Self> {
        if !ts.is_identity() {
            ts.map_points(&mut self.points);
            self.bounds = Rect::from_points(&self.points)?;
        }
        Some(self)
    }

    pub(super) fn to_bez(&self) -> BezPath {
        let p = |p: Point| kurbo::Point::new(f64::from(p.x), f64::from(p.y));
        let mut out = BezPath::new();
        for segment in self.segments() {
            out.push(match segment {
                PathSegment::MoveTo(a) => PathEl::MoveTo(p(a)),
                PathSegment::LineTo(a) => PathEl::LineTo(p(a)),
                PathSegment::QuadTo(a, b) => PathEl::QuadTo(p(a), p(b)),
                PathSegment::CubicTo(a, b, c) => PathEl::CurveTo(p(a), p(b), p(c)),
                PathSegment::Close => PathEl::ClosePath,
            });
        }
        out
    }

    fn from_bez(elements: impl IntoIterator<Item = PathEl>) -> Option<Path> {
        let mut out = PathBuilder::new();
        let f = |v: f64| v as f32;
        for element in elements {
            match element {
                PathEl::MoveTo(a) => out.move_to(f(a.x), f(a.y)),
                PathEl::LineTo(a) => out.line_to(f(a.x), f(a.y)),
                PathEl::QuadTo(a, b) => out.quad_to(f(a.x), f(a.y), f(b.x), f(b.y)),
                PathEl::CurveTo(a, b, c) => {
                    out.cubic_to(f(a.x), f(a.y), f(b.x), f(b.y), f(c.x), f(c.y));
                }
                PathEl::ClosePath => out.close(),
            }
        }
        out.finish()
    }

    /// No shorter than the path: a curve is no longer than its control polygon.
    fn control_length(&self) -> f64 {
        let mut total = 0.0;
        let (mut at, mut start) = (Point::zero(), Point::zero());
        let mut step = |a: Point, b: Point| {
            total += f64::from(b.x - a.x).hypot(f64::from(b.y - a.y));
        };
        for segment in self.segments() {
            match segment {
                PathSegment::MoveTo(a) => (at, start) = (a, a),
                PathSegment::LineTo(a) => {
                    step(at, a);
                    at = a;
                }
                PathSegment::QuadTo(a, b) => {
                    step(at, a);
                    step(a, b);
                    at = b;
                }
                PathSegment::CubicTo(a, b, c) => {
                    step(at, a);
                    step(a, b);
                    step(b, c);
                    at = c;
                }
                PathSegment::Close => {
                    step(at, start);
                    at = start;
                }
            }
        }
        total
    }

    /// The path as `kurbo` can dash it.
    fn to_dash(&self) -> BezPath {
        let path = self.to_bez();
        if self.control_length() > LONG {
            return chords(&path);
        }
        path
    }

    /// The "on" parts of the path. `None` when there are none, or more than the
    /// limits allow.
    pub fn dash(&self, dash: &StrokeDash, _resolution_scale: f32) -> Option<Path> {
        let period: f64 = dash.array.iter().sum();
        let count = self.control_length() / period * (dash.array.len() / 2) as f64;
        let limit = guard::limits().path_dashes;
        if count.is_nan() || limit.is_some_and(|limit| count > limit as f64) {
            guard::left_out(Reason::PathDashes);
            return None;
        }
        if !guard::work(count as u64) {
            return None;
        }
        Path::from_bez(kurbo::dash(
            self.to_dash().into_iter(),
            dash.offset,
            &dash.array,
        ))
    }

    /// The "on" parts that reach into `area`, in the path's coordinates. They
    /// are made one at a time, so those out of sight take no memory. Stops and
    /// reports what was left out past the limit of dashes kept or `MADE`
    /// elements made.
    pub(super) fn dash_within(&self, dash: &StrokeDash, area: kurbo::Rect) -> Option<Path> {
        let limit = guard::limits().path_dashes;
        let mut kept = Vec::new();
        let mut one: Vec<PathEl> = Vec::new();
        let mut dashes = 0_u64;
        let mut keep = |one: &mut Vec<PathEl>| {
            let mut bounds: Option<kurbo::Rect> = None;
            for element in one.iter() {
                let points = match *element {
                    PathEl::MoveTo(a) | PathEl::LineTo(a) => [a, a, a],
                    PathEl::QuadTo(a, b) => [a, b, b],
                    PathEl::CurveTo(a, b, c) => [a, b, c],
                    PathEl::ClosePath => continue,
                };
                for p in points {
                    let at = kurbo::Rect::from_points(p, p);
                    bounds = Some(bounds.map_or(at, |b| b.union(at)));
                }
            }
            let seen = bounds.is_some_and(|b| {
                b.x1 >= area.x0 && b.x0 <= area.x1 && b.y1 >= area.y0 && b.y0 <= area.y1
            });
            if seen {
                dashes += 1;
                kept.append(one);
            }
            one.clear();
            limit.is_none_or(|limit| dashes <= limit)
        };
        for (made, element) in
            kurbo::dash(self.to_dash().into_iter(), dash.offset, &dash.array).enumerate()
        {
            if matches!(element, PathEl::MoveTo(_)) && !keep(&mut one) || made >= MADE {
                guard::left_out(Reason::PathDashes);
                break;
            }
            if !guard::work(1) {
                break;
            }
            one.push(element);
        }
        keep(&mut one);
        Path::from_bez(kept)
    }

    /// The outline of the path's stroke, to be filled with the nonzero rule.
    /// `stroke.dash` is not applied.
    pub fn stroke(&self, stroke: &Stroke, resolution_scale: f32) -> Option<Path> {
        let width = f64::from(stroke.width);
        if !(width > 0.0 && width.is_finite() && resolution_scale > 0.0) {
            return None;
        }
        let tolerance = 0.1 / f64::from(resolution_scale.min(1e6));
        let cap = match stroke.line_cap {
            LineCap::Butt => kurbo::Cap::Butt,
            LineCap::Round => kurbo::Cap::Round,
            LineCap::Square => kurbo::Cap::Square,
        };
        let style = kurbo::Stroke::new(width)
            .with_caps(cap)
            .with_join(match stroke.line_join {
                LineJoin::Miter => kurbo::Join::Miter,
                LineJoin::Round => kurbo::Join::Round,
                LineJoin::Bevel => kurbo::Join::Bevel,
            })
            .with_miter_limit(f64::from(stroke.miter_limit));
        let mut source = self.to_bez();
        let reach = [
            self.bounds.left(),
            self.bounds.top(),
            self.bounds.right(),
            self.bounds.bottom(),
        ]
        .iter()
        .fold(0.0_f32, |m, v| m.max(v.abs()));
        if f64::from(reach) * f64::from(resolution_scale) > WIDE {
            source = chords(&source);
        }
        let outline = kurbo::stroke(source, &style, &kurbo::StrokeOpts::default(), tolerance);
        Path::from_bez(outline)
    }
}

fn chords(path: &BezPath) -> BezPath {
    let curves = path
        .elements()
        .iter()
        .filter(|e| matches!(e, PathEl::QuadTo(..) | PathEl::CurveTo(..)))
        .count();
    let each =
        (WIDE_LINES / u32::try_from(curves).unwrap_or(u32::MAX).max(1)).clamp(1, WIDE_CURVE_LINES);
    let mut out = BezPath::new();
    let mut at = kurbo::Point::ORIGIN;
    let mut start = at;
    for &element in path.elements() {
        let curve: PathSeg = match element {
            PathEl::MoveTo(p) => {
                (at, start) = (p, p);
                out.move_to(p);
                continue;
            }
            PathEl::LineTo(p) => {
                at = p;
                out.line_to(p);
                continue;
            }
            PathEl::ClosePath => {
                at = start;
                out.close_path();
                continue;
            }
            PathEl::QuadTo(a, b) => kurbo::QuadBez::new(at, a, b).into(),
            PathEl::CurveTo(a, b, c) => kurbo::CubicBez::new(at, a, b, c).into(),
        };
        for i in 1..=each {
            out.line_to(curve.eval(f64::from(i) / f64::from(each)));
        }
        at = curve.end();
    }
    out
}

pub struct PathBuilder {
    verbs: Vec<Verb>,
    points: Vec<Point>,
    last_move: usize,
    move_required: bool,
}

impl Default for PathBuilder {
    fn default() -> Self {
        PathBuilder::new()
    }
}

impl PathBuilder {
    pub fn new() -> Self {
        PathBuilder {
            verbs: Vec::new(),
            points: Vec::new(),
            last_move: 0,
            move_required: true,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.verbs.is_empty()
    }

    pub fn len(&self) -> usize {
        self.verbs.len()
    }

    pub fn move_to(&mut self, x: f32, y: f32) {
        if self.verbs.last() == Some(&Verb::Move) {
            if let Some(last) = self.points.last_mut() {
                *last = Point::from_xy(x, y);
            }
        } else {
            self.last_move = self.points.len();
            self.move_required = false;
            self.verbs.push(Verb::Move);
            self.points.push(Point::from_xy(x, y));
        }
    }

    fn start_if_needed(&mut self) {
        if self.move_required {
            let p = self.points.get(self.last_move).copied().unwrap_or_default();
            self.move_to(p.x, p.y);
        }
    }

    pub fn line_to(&mut self, x: f32, y: f32) {
        self.start_if_needed();
        self.verbs.push(Verb::Line);
        self.points.push(Point::from_xy(x, y));
    }

    pub fn quad_to(&mut self, x1: f32, y1: f32, x: f32, y: f32) {
        self.start_if_needed();
        self.verbs.push(Verb::Quad);
        self.points
            .extend([Point::from_xy(x1, y1), Point::from_xy(x, y)]);
    }

    pub fn cubic_to(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, x: f32, y: f32) {
        self.start_if_needed();
        self.verbs.push(Verb::Cubic);
        self.points.extend([
            Point::from_xy(x1, y1),
            Point::from_xy(x2, y2),
            Point::from_xy(x, y),
        ]);
    }

    pub fn close(&mut self) {
        if self.verbs.last().is_some_and(|&v| v != Verb::Close) {
            self.verbs.push(Verb::Close);
        }
        self.move_required = true;
    }

    pub fn push_rect(&mut self, rect: Rect) {
        self.move_to(rect.left(), rect.top());
        self.line_to(rect.right(), rect.top());
        self.line_to(rect.right(), rect.bottom());
        self.line_to(rect.left(), rect.bottom());
        self.close();
    }

    /// Clockwise from the rightmost point, as four cubics.
    pub fn push_oval(&mut self, oval: Rect) {
        let (l, t, r, b) = (oval.left(), oval.top(), oval.right(), oval.bottom());
        let (cx, cy) = (l * 0.5 + r * 0.5, t * 0.5 + b * 0.5);
        let (kx, ky) = ((r - cx) * KAPPA, (b - cy) * KAPPA);
        self.move_to(r, cy);
        self.cubic_to(r, cy + ky, cx + kx, b, cx, b);
        self.cubic_to(cx - kx, b, l, cy + ky, l, cy);
        self.cubic_to(l, cy - ky, cx - kx, t, cx, t);
        self.cubic_to(cx + kx, t, r, cy - ky, r, cy);
        self.close();
    }

    pub fn push_circle(&mut self, x: f32, y: f32, r: f32) {
        if r > 0.0
            && let Some(oval) = Rect::from_xywh(x - r, y - r, r + r, r + r)
        {
            self.push_oval(oval);
        }
    }

    pub fn push_path(&mut self, other: &Path) {
        self.last_move = self.points.len();
        self.verbs.extend_from_slice(&other.verbs);
        self.points.extend_from_slice(&other.points);
    }

    pub fn from_rect(rect: Rect) -> Path {
        let (l, t, r, b) = (rect.left(), rect.top(), rect.right(), rect.bottom());
        Path {
            verbs: vec![Verb::Move, Verb::Line, Verb::Line, Verb::Line, Verb::Close],
            points: vec![
                Point::from_xy(l, t),
                Point::from_xy(r, t),
                Point::from_xy(r, b),
                Point::from_xy(l, b),
            ],
            bounds: rect,
        }
    }

    pub fn from_circle(cx: f32, cy: f32, radius: f32) -> Option<Path> {
        let mut out = PathBuilder::new();
        out.push_circle(cx, cy, radius);
        out.finish()
    }

    pub fn from_oval(oval: Rect) -> Option<Path> {
        let mut out = PathBuilder::new();
        out.push_oval(oval);
        out.finish()
    }

    /// `None` for no command, a lone move, or a coordinate that is not finite.
    pub fn finish(self) -> Option<Path> {
        if self.verbs.len() <= 1 {
            return None;
        }
        let bounds = Rect::from_points(&self.points)?;
        Some(Path {
            verbs: self.verbs,
            points: self.points,
            bounds,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum LineCap {
    #[default]
    Butt,
    Round,
    Square,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum LineJoin {
    #[default]
    Miter,
    Round,
    Bevel,
}

/// An even number of lengths, on and off in turn, and where in them to start.
#[derive(Clone, PartialEq, Debug)]
pub struct StrokeDash {
    array: Vec<f64>,
    offset: f64,
}

impl StrokeDash {
    pub fn new(dash_array: Vec<f32>, dash_offset: f32) -> Option<Self> {
        let total: f32 = dash_array.iter().sum();
        if !dash_offset.is_finite()
            || dash_array.len() < 2
            || !dash_array.len().is_multiple_of(2)
            || dash_array.iter().any(|&v| v.is_nan() || v < 0.0)
            || total <= 0.0
            || !total.is_finite()
        {
            return None;
        }
        // `kurbo` drops a dash of no length, which tiny-skia draws as its
        // caps: it is given a length too small to see.
        let array = dash_array
            .into_iter()
            .enumerate()
            .map(|(i, v)| {
                if v == 0.0 && i % 2 == 0 {
                    1e-3
                } else {
                    f64::from(v)
                }
            })
            .collect();
        Some(StrokeDash {
            array,
            offset: f64::from(dash_offset).rem_euclid(f64::from(total)),
        })
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct Stroke {
    pub width: f32,
    pub miter_limit: f32,
    pub line_cap: LineCap,
    pub line_join: LineJoin,
    pub dash: Option<StrokeDash>,
}

impl Default for Stroke {
    fn default() -> Self {
        Stroke {
            width: 1.0,
            miter_limit: 4.0,
            line_cap: LineCap::Butt,
            line_join: LineJoin::Miter,
            dash: None,
        }
    }
}

pub struct PathStroker;

impl PathStroker {
    /// How much `ts` enlarges, for the accuracy of strokes and dashes.
    pub fn compute_resolution_scale(ts: &Transform) -> f32 {
        let (sx, sy) = (ts.sx.hypot(ts.kx), ts.ky.hypot(ts.sy));
        if sx.is_finite() && sy.is_finite() && sx.max(sy) > 0.0 {
            sx.max(sy)
        } else {
            1.0
        }
    }
}
