//! Paths that go far out of sight. The rasterizer cuts a curve into lines by
//! its size, all of them in memory, whether they show or not, and its
//! coordinates are too coarse for a line that ends far away.

use std::borrow::Cow;

use kurbo::{BezPath, CubicBez, ParamCurve, PathEl, PathSeg, Point, QuadBez, Rect, Shape};

/// A path over this many times the size of what shows is cut to it.
pub(super) const LARGE: f64 = 64.0;

/// Halvings of one curve: enough for any number a file can hold.
pub(super) const SPLITS: u32 = 96;

/// Whether `path` is far larger than `area`.
pub(super) fn is_far(path: &BezPath, area: Rect) -> bool {
    if path.elements().is_empty() {
        return false;
    }
    let bounds = path.control_box();
    let small = area.is_finite()
        && bounds.width() <= LARGE * area.width()
        && bounds.height() <= LARGE * area.height();
    !small
}

/// `path`, to be filled, with its lines, and the parts of its curves that
/// cannot show in `area` as lines, brought to the edges of `area`. What shows
/// is the same. `area` is in the path's coordinates.
pub(super) fn near(path: &BezPath, area: Rect) -> Cow<'_, BezPath> {
    cut_to(path, area, true)
}

/// [`near`] for a path to be stroked: an open part stays open. `area` has room
/// for the width of the line.
pub(super) fn near_line(path: &BezPath, area: Rect) -> Cow<'_, BezPath> {
    cut_to(path, area, false)
}

fn cut_to(path: &BezPath, area: Rect, filled: bool) -> Cow<'_, BezPath> {
    if !is_far(path, area) {
        return Cow::Borrowed(path);
    }
    let mut cut = Cut {
        out: BezPath::new(),
        area,
        at: Point::ORIGIN,
    };
    let (mut start, mut last) = (Point::ORIGIN, Point::ORIGIN);
    for &element in path.elements() {
        match element {
            PathEl::MoveTo(p) => {
                // A fill closes what is open, by a line that is cut too.
                if filled && last != start {
                    cut.line(last, start);
                }
                (start, cut.at) = (p, cut.near(p));
                cut.out.move_to(cut.at);
            }
            PathEl::LineTo(p) => cut.line(last, p),
            PathEl::QuadTo(a, p) => cut.curve(QuadBez::new(last, a, p).into(), SPLITS),
            PathEl::CurveTo(a, b, p) => cut.curve(CubicBez::new(last, a, b, p).into(), SPLITS),
            PathEl::ClosePath => {
                cut.line(last, start);
                cut.out.close_path();
            }
        }
        last = match element {
            PathEl::ClosePath => start,
            other => other.end_point().unwrap_or(last),
        };
    }
    if filled && last != start {
        cut.line(last, start);
    }
    Cow::Owned(cut.out)
}

/// The path being made, and where it has got to.
struct Cut {
    out: BezPath,
    area: Rect,
    at: Point,
}

impl Cut {
    /// The point of `area` nearest to `p`; `p` itself where neither is a place.
    fn near(&self, p: Point) -> Point {
        let area = self.area;
        if !(area.is_finite() && p.is_finite()) {
            return p;
        }
        Point::new(p.x.max(area.x0).min(area.x1), p.y.max(area.y0).min(area.y1))
    }

    fn to(&mut self, p: Point) {
        if p != self.at {
            self.out.line_to(p);
            self.at = p;
        }
    }

    /// The line from `from` to `to`, split where it crosses the lines of the
    /// edges of `area` and each point brought to `area`: no point of `area` is
    /// passed over by that, so what is wound round it stays.
    fn line(&mut self, from: Point, to: Point) {
        let area = self.area;
        let step = to - from;
        let mut crossings = [1.0; 4];
        let edges = [
            (from.x, step.x, area.x0),
            (from.x, step.x, area.x1),
            (from.y, step.y, area.y0),
            (from.y, step.y, area.y1),
        ];
        for (crossing, (start, step, edge)) in crossings.iter_mut().zip(edges) {
            let t = (edge - start) / step;
            if t > 0.0 && t < 1.0 {
                *crossing = t;
            }
        }
        crossings.sort_by(f64::total_cmp);
        for t in crossings {
            if t < 1.0 {
                self.to(self.near(from + step * t));
            }
        }
        self.to(self.near(to));
    }

    fn curve(&mut self, curve: PathSeg, splits: u32) {
        let area = self.area;
        let bounds = hull(&curve);
        if splits == 0 || !bounds.overlaps(area) {
            self.line(curve.start(), curve.end());
        } else if bounds.width() > 4.0 * area.width() || bounds.height() > 4.0 * area.height() {
            let (a, b) = curve.subdivide();
            self.curve(a, splits - 1);
            self.curve(b, splits - 1);
        } else {
            self.to(curve.start());
            self.out.push(curve.as_path_el());
            self.at = curve.end();
            self.to(self.near(curve.end()));
        }
    }
}

/// The box of the control points, which the curve does not leave.
pub(super) fn hull(curve: &PathSeg) -> Rect {
    match curve {
        PathSeg::Line(l) => l.bounding_box(),
        PathSeg::Quad(q) => Rect::from_points(q.p0, q.p1).union_pt(q.p2),
        PathSeg::Cubic(c) => Rect::from_points(c.p0, c.p1).union_pt(c.p2).union_pt(c.p3),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn same_winding(path: &BezPath, cut: &BezPath) {
        for x in 0..50 {
            for y in 0..50 {
                let p = Point::new(f64::from(x) * 2.0 + 0.7, f64::from(y) * 2.0 + 0.3);
                assert_eq!(path.winding(p), cut.winding(p), "{p:?}");
            }
        }
    }

    #[test]
    fn what_shows_of_a_far_curve_is_unchanged() {
        let area = Rect::new(0.0, 0.0, 100.0, 100.0);
        let path = BezPath::from_svg(
            "M10 10 C1000000 40 -900000 60 90 10 Q50 7000000 20 20 C30 30 40 -8000000 80 90 Z",
        )
        .unwrap();
        let cut = near(&path, area);
        assert!(matches!(cut, Cow::Owned(_)));
        assert!(cut.elements().len() < 400, "{}", cut.elements().len());
        same_winding(&path, &cut);
    }

    #[test]
    fn a_far_line_ends_at_the_edge() {
        let area = Rect::new(0.0, 0.0, 100.0, 100.0);
        for path in [
            "M10 10 L1000000000 40 L10 70 Z",
            "M-900000000 -5000000 L50 900000000 L800000000 20 L5 5",
            "M50 50 L1e12 1e12 L0 5 Z M20 20 L30 -1e11 L40 20 Z",
        ] {
            let path = BezPath::from_svg(path).unwrap();
            let cut = near(&path, area);
            let bounds = cut.control_box();
            assert!(
                bounds.width() <= 100.0 && bounds.height() <= 100.0,
                "{bounds:?}"
            );
            // An open path is filled as if closed.
            let closed = |p: &BezPath| {
                let mut p = p.clone();
                p.close_path();
                p
            };
            same_winding(&closed(&path), &closed(&cut));
        }
    }

    #[test]
    fn a_path_of_the_page_is_left_alone() {
        let area = Rect::new(0.0, 0.0, 100.0, 100.0);
        for path in ["M0 0 C10 900 900 10 0 90 Z", "M0 0 L900 900 L0 5 Z"] {
            let path = BezPath::from_svg(path).unwrap();
            assert!(matches!(near(&path, area), Cow::Borrowed(_)));
        }
    }

    #[test]
    fn numbers_of_any_size_end() {
        let area = Rect::new(0.0, 0.0, 100.0, 100.0);
        let curve = |v: f64| {
            let mut path = BezPath::new();
            path.move_to((10.0, 10.0));
            path.curve_to((v, v), (-v, 60.0), (90.0, 10.0));
            path.quad_to((v, -v), (-v, v));
            path
        };
        for v in [1e9, 1e20, 1e38, 1e300, f64::INFINITY, f64::NAN] {
            let elements = near(&curve(v), area).elements().len();
            assert!(elements < 2000, "{v}: {elements}");
        }
        let nowhere = Rect::new(f64::NAN, 0.0, f64::INFINITY, 1.0);
        assert!(near(&curve(1e9), nowhere).elements().len() < 2000);
    }
}
