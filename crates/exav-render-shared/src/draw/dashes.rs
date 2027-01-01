//! The dashes of a line that show. The rasterizer makes every dash of a path,
//! those outside the page included, all in memory at once.

use kurbo::{BezPath, Line, ParamCurve, ParamCurveArclen, PathEl, PathSeg, Point, Rect};
use kurbo::{Stroke, dash};

use super::far::{SPLITS, hull, is_far};

/// The dashes a path may have before those out of sight are left out.
const FEW: f64 = 4096.0;

/// A path with more dashes in sight than this is drawn as a solid line.
const MOST: f64 = 1_000_000.0;

/// In an area larger than this, a path with curves is drawn as a solid line:
/// `kurbo` overflows when it looks for a place on a curve of about 9e12, and
/// one that shows may be some hundred times as long as its area.
const WIDEST: f64 = 1e10;

/// The elements of a piece of [`Runs::each`].
const PIECE: usize = 16_384;

pub(super) enum Dashes {
    /// The rasterizer makes them.
    Few,
    /// Too many to tell apart.
    Solid,
    Cut(Runs),
}

/// The parts of a path in sight, each with its distance from the start of its
/// subpath.
pub(super) struct Runs {
    runs: Vec<(f64, BezPath)>,
    /// How far along its subpath the path is.
    at: f64,
    /// Whether the next segment continues the last run.
    joined: bool,
    /// The length in sight.
    length: f64,
}

/// The dashes of `path`, of which `area` can show, in the path's coordinates
/// and with room for the width of the line.
pub(super) fn dashes(path: &BezPath, stroke: &Stroke, area: Rect) -> Dashes {
    let period: f64 = stroke.dash_pattern.iter().sum();
    if stroke.dash_pattern.is_empty() {
        return Dashes::Few;
    }
    let curved = || {
        let curve = |e: &PathEl| matches!(e, PathEl::QuadTo(..) | PathEl::CurveTo(..));
        path.elements().iter().any(curve)
    };
    if area.width().max(area.height()) > WIDEST && curved() {
        return Dashes::Solid;
    }
    let many = |length: f64| length / period * stroke.dash_pattern.len() as f64 / 2.0;
    // No path is longer than its control points make it.
    let longest: f64 = path.segments().map(|s| control_length(&s)).sum();
    if many(longest) <= FEW && !is_far(path, area) {
        return Dashes::Few;
    }
    if !many(longest).is_finite() || !area.is_finite() {
        return Dashes::Solid;
    }
    let mut runs = Runs {
        runs: Vec::new(),
        at: 0.0,
        joined: false,
        length: 0.0,
    };
    let (mut start, mut last) = (Point::ORIGIN, Point::ORIGIN);
    for element in path.elements() {
        let segment = match *element {
            PathEl::MoveTo(p) => {
                (start, last) = (p, p);
                runs.at = 0.0;
                runs.joined = false;
                continue;
            }
            PathEl::LineTo(p) => PathSeg::Line(Line::new(last, p)),
            PathEl::QuadTo(a, p) => PathSeg::Quad(kurbo::QuadBez::new(last, a, p)),
            PathEl::CurveTo(a, b, p) => PathSeg::Cubic(kurbo::CubicBez::new(last, a, b, p)),
            PathEl::ClosePath => PathSeg::Line(Line::new(last, start)),
        };
        last = segment.end();
        match segment {
            PathSeg::Line(line) => runs.line(line, area),
            curve => runs.curve(curve, area, SPLITS),
        }
        if matches!(element, PathEl::ClosePath) {
            runs.at = 0.0;
            runs.joined = false;
        }
        if many(runs.length) > MOST {
            return Dashes::Solid;
        }
    }
    Dashes::Cut(runs)
}

fn control_length(segment: &PathSeg) -> f64 {
    match segment {
        PathSeg::Line(l) => l.p0.distance(l.p1),
        PathSeg::Quad(q) => q.p0.distance(q.p1) + q.p1.distance(q.p2),
        PathSeg::Cubic(c) => c.p0.distance(c.p1) + c.p1.distance(c.p2) + c.p2.distance(c.p3),
    }
}

impl Runs {
    fn line(&mut self, line: Line, area: Rect) {
        let length = line.p0.distance(line.p1);
        let (mut from, mut to) = (0.0f64, 1.0f64);
        let step = line.p1 - line.p0;
        for (start, step, low, high) in [
            (line.p0.x, step.x, area.x0, area.x1),
            (line.p0.y, step.y, area.y0, area.y1),
        ] {
            if step == 0.0 {
                if start < low || start > high {
                    to = -1.0;
                }
                continue;
            }
            let (a, b) = ((low - start) / step, (high - start) / step);
            from = from.max(a.min(b));
            to = to.min(a.max(b));
        }
        if from < to {
            self.joined &= from == 0.0;
            self.add(
                PathSeg::Line(line.subsegment(from..to)),
                self.at + from * length,
                (to - from) * length,
            );
            self.joined = to == 1.0;
        } else {
            self.joined = false;
        }
        self.at += length;
    }

    fn curve(&mut self, curve: PathSeg, area: Rect, splits: u32) {
        let bounds = hull(&curve);
        let large = bounds.width() > 4.0 * area.width() || bounds.height() > 4.0 * area.height();
        let seen = bounds.overlaps(area) && (!large || splits > 0);
        if seen && large {
            let (a, b) = curve.subdivide();
            self.curve(a, area, splits - 1);
            self.curve(b, area, splits - 1);
            return;
        }
        let length = curve.arclen(control_length(&curve) * 1e-6 + 1e-9);
        if seen {
            self.add(curve, self.at, length);
        }
        self.joined = seen;
        self.at += length;
    }

    fn add(&mut self, segment: PathSeg, at: f64, length: f64) {
        if !self.joined {
            let mut run = BezPath::new();
            run.move_to(segment.start());
            self.runs.push((at, run));
        }
        self.length += length;
        if let Some((_, run)) = self.runs.last_mut() {
            run.push(segment.as_path_el());
        }
    }

    /// Calls `draw` with the dashes, some at a time.
    pub(super) fn each(&self, stroke: &Stroke, mut draw: impl FnMut(&BezPath)) {
        let mut piece = BezPath::new();
        for (at, run) in &self.runs {
            for element in dash(run.iter(), stroke.dash_offset + at, &stroke.dash_pattern) {
                if matches!(element, PathEl::MoveTo(_)) && piece.elements().len() >= PIECE {
                    draw(&piece);
                    piece.truncate(0);
                }
                piece.push(element);
            }
        }
        if !piece.elements().is_empty() {
            draw(&piece);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stroke() -> Stroke {
        Stroke::new(1.0).with_dashes(0.7, [2.0, 1.0, 0.5])
    }

    fn starts(elements: impl Iterator<Item = PathEl>) -> Vec<Point> {
        elements
            .filter_map(|e| match e {
                PathEl::MoveTo(p) => Some(p),
                _ => None,
            })
            .collect()
    }

    fn cut(path: &BezPath, area: Rect) -> Vec<Point> {
        let Dashes::Cut(runs) = dashes(path, &stroke(), area) else {
            panic!("not cut");
        };
        let mut found = Vec::new();
        runs.each(&stroke(), |piece| {
            assert!(piece.elements().len() < PIECE + 64);
            found.extend(starts(piece.iter()));
        });
        found
    }

    #[test]
    fn the_dashes_in_sight_are_where_they_are_in_the_whole_path() {
        let mut path = BezPath::from_svg(
            "M0 0 L9000 0 L9000 50 C6000 4000 3000 -4000 10 50 Q5000 900 9000 60 L0 60 Z",
        )
        .unwrap();
        path.extend(BezPath::from_svg("M0 70 L9000 71").unwrap().iter());
        let whole = starts(dash(path.iter(), 0.7, &stroke().dash_pattern));
        for area in [
            Rect::new(-10.0, -9999.0, 9999.0, 9999.0),
            Rect::new(4000.0, -20.0, 4400.0, 100.0),
        ] {
            let found = cut(&path, area);
            let inside = area.inset(-4.0);
            let mut compared = 0;
            for p in whole.iter().filter(|p| inside.contains(**p)) {
                compared += 1;
                assert!(found.iter().any(|q| q.distance(*p) < 0.01), "{p:?}");
            }
            assert!(compared > 300);
            assert!(found.len() < compared * 2, "{} {compared}", found.len());
        }
    }

    #[test]
    fn a_curve_too_long_to_search_is_solid() {
        let path = BezPath::from_svg("M0 0 C3e14 9e14 6e14 -9e14 9e14 0").unwrap();
        let stroke = Stroke::new(1e12).with_dashes(0.0, [1e14]);
        let area = Rect::new(-1e15, -1e15, 1e15, 1e15);
        assert!(matches!(dashes(&path, &stroke, area), Dashes::Solid));
        // What of it is in a small area is dashed.
        let Dashes::Cut(runs) = dashes(&path, &stroke, Rect::new(-9.0, -9.0, 9.0, 9.0)) else {
            panic!("not cut");
        };
        runs.each(&stroke, |_| {});
    }

    #[test]
    fn few_or_too_many_dashes() {
        let line = |x: f64| {
            BezPath::from_vec(vec![
                PathEl::MoveTo(Point::ORIGIN),
                PathEl::LineTo(Point::new(x, 0.0)),
            ])
        };
        let area = Rect::new(-1.0, -1.0, 1e9, 1.0);
        assert!(matches!(dashes(&line(900.0), &stroke(), area), Dashes::Few));
        assert!(matches!(dashes(&line(1e9), &stroke(), area), Dashes::Solid));
        assert!(matches!(
            dashes(&line(f64::INFINITY), &stroke(), area),
            Dashes::Solid
        ));
    }
}
