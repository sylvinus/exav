//! The path a scene keeps. A `BezPath` takes the room of a cubic curve for
//! each of its elements, three times what a line needs: here each element has
//! a byte that says what it is, and the points it has.

use kurbo::{BezPath, Cap, Join, PathEl, Point, Rect, Shape, Stroke, StrokeOpts};

#[derive(Debug, Clone, Copy, PartialEq)]
enum Verb {
    Move,
    Line,
    Quad,
    Curve,
    Close,
}

/// A path as it is held. [`PackedPath::to_path`] gives it back, point for
/// point.
#[derive(Debug, Clone, PartialEq)]
pub struct PackedPath {
    verbs: Box<[Verb]>,
    points: Box<[Point]>,
}

impl From<&BezPath> for PackedPath {
    fn from(path: &BezPath) -> Self {
        let elements = path.elements();
        let count: usize = elements.iter().map(|&e| points(e).1).sum();
        let mut held = Vec::with_capacity(count);
        let verbs = elements
            .iter()
            .map(|&e| {
                let (of, n) = points(e);
                held.extend_from_slice(&of[..n]);
                match e {
                    PathEl::MoveTo(..) => Verb::Move,
                    PathEl::LineTo(..) => Verb::Line,
                    PathEl::QuadTo(..) => Verb::Quad,
                    PathEl::CurveTo(..) => Verb::Curve,
                    PathEl::ClosePath => Verb::Close,
                }
            })
            .collect();
        Self {
            verbs,
            points: held.into_boxed_slice(),
        }
    }
}

/// The outline of `stroke` along `path`, its curves within `tolerance`, to be
/// filled with the non-zero rule. kurbo 0.13.1 makes NaN of some curves that
/// turn back on themselves or end on a control point, and what fills an outline
/// with a NaN drops all of it: such a path is stroked as the lines its curves
/// flatten to.
#[doc(hidden)]
pub fn stroke_outline(path: &BezPath, stroke: &Stroke, tolerance: f64) -> BezPath {
    let subpaths = || {
        path.elements()
            .chunk_by(|_, next| !matches!(next, PathEl::MoveTo(_)))
    };
    if !stroke.dash_pattern.is_empty() || !subpaths().any(there_and_back) {
        return outline_of(path.elements(), stroke, tolerance);
    }
    // A closed path of two points goes out and back over one line, and the two
    // sides would add their coverage at its edges: it is stroked once, with the
    // ends its joins give it.
    let cap = match stroke.join {
        Join::Round => Cap::Round,
        _ => Cap::Butt,
    };
    let once = Stroke {
        start_cap: cap,
        end_cap: cap,
        ..stroke.clone()
    };
    let mut outline = BezPath::new();
    let mut others = Vec::new();
    for sub in subpaths() {
        if there_and_back(sub) {
            outline.extend(outline_of(&sub[..2], &once, tolerance));
        } else {
            others.extend_from_slice(sub);
        }
    }
    outline.extend(outline_of(&others, stroke, tolerance));
    outline
}

/// More outlines than this are filled as they are: each is compared with every
/// other.
const NESTED_MAX: usize = 256;

/// `path`, to be filled with the even-odd rule, with each outline turned the
/// other way from the one around it. The rule paints the same area whatever
/// way they turn, but vello_cpu adds up the signed share of a pixel each edge
/// covers: two edges that lie together and turn the same way, half a pixel
/// each, would come to a whole one.
pub(crate) fn turned_by_depth(path: BezPath) -> BezPath {
    let outlines: Vec<&[PathEl]> = path
        .elements()
        .chunk_by(|_, next| !matches!(next, PathEl::MoveTo(_)))
        .collect();
    if !(2..=NESTED_MAX).contains(&outlines.len()) {
        return path;
    }
    let boxes: Vec<Rect> = outlines.iter().map(|o| control_box(o)).collect();
    let mut turned = BezPath::new();
    for (i, outline) in outlines.iter().enumerate() {
        let around = |(j, other): (usize, &Rect)| {
            // Of two equal ones, the first is around the second.
            j != i && other.contains_rect(boxes[i]) && (*other != boxes[i] || j < i)
        };
        let depth = boxes.iter().enumerate().filter(|&b| around(b)).count();
        let mut one = BezPath::from_vec(outline.to_vec());
        if !matches!(outline.last(), Some(PathEl::ClosePath)) {
            one.close_path();
        }
        let area = one.area();
        if area != 0.0 && (area > 0.0) != (depth % 2 == 0) {
            one = one.reverse_subpaths();
        }
        turned.extend(one);
    }
    turned
}

fn control_box(outline: &[PathEl]) -> Rect {
    let mut all = outline.iter().flat_map(|&e| {
        let (of, n) = points(e);
        of.into_iter().take(n)
    });
    let first = all.next().unwrap_or_default();
    all.fold(Rect::from_points(first, first), |b, p| b.union_pt(p))
}

fn there_and_back(subpath: &[PathEl]) -> bool {
    matches!(subpath, [PathEl::MoveTo(a), PathEl::LineTo(b), PathEl::ClosePath] if a != b)
}

fn outline_of(path: &[PathEl], stroke: &Stroke, tolerance: f64) -> BezPath {
    let expand = |elements: &[PathEl]| {
        let elements = elements.iter().copied();
        kurbo::stroke(elements, stroke, &StrokeOpts::default(), tolerance)
    };
    let outline = expand(path);
    if outline.is_finite() {
        return outline;
    }
    let mut lines = Vec::new();
    kurbo::flatten(path.iter().copied(), tolerance, |el| lines.push(el));
    expand(&lines)
}

/// The points of an element, and how many of the three are its.
fn points(element: PathEl) -> ([Point; 3], usize) {
    let none = Point::ZERO;
    match element {
        PathEl::MoveTo(a) | PathEl::LineTo(a) => ([a, none, none], 1),
        PathEl::QuadTo(a, b) => ([a, b, none], 2),
        PathEl::CurveTo(a, b, c) => ([a, b, c], 3),
        PathEl::ClosePath => ([none; 3], 0),
    }
}

impl PackedPath {
    /// A number that equal paths share, to find one held already.
    #[cfg(any(feature = "pdf", all(feature = "qr", feature = "text-pdf")))]
    #[doc(hidden)]
    pub fn digest(&self) -> u64 {
        use std::hash::{DefaultHasher, Hasher};
        let mut hasher = DefaultHasher::new();
        hasher.write_usize(self.verbs.len());
        for &verb in &self.verbs {
            hasher.write_u8(verb as u8);
        }
        for point in &self.points {
            hasher.write_u64(point.x.to_bits());
            hasher.write_u64(point.y.to_bits());
        }
        hasher.finish()
    }

    pub fn to_path(&self) -> BezPath {
        let mut at = self.points.iter().copied();
        let mut next = || at.next().unwrap_or_default();
        let elements = self.verbs.iter().map(|verb| match verb {
            Verb::Move => PathEl::MoveTo(next()),
            Verb::Line => PathEl::LineTo(next()),
            Verb::Quad => PathEl::QuadTo(next(), next()),
            Verb::Curve => PathEl::CurveTo(next(), next(), next()),
            Verb::Close => PathEl::ClosePath,
        });
        BezPath::from_vec(elements.collect())
    }

    /// The bytes it holds outside itself.
    pub fn held_bytes(&self) -> usize {
        size_of_val(&*self.verbs) + size_of_val(&*self.points)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_outline_turns_the_other_way_from_the_one_around_it() {
        let areas = |svg: &str| -> Vec<f64> {
            turned_by_depth(BezPath::from_svg(svg).unwrap())
                .elements()
                .chunk_by(|_, next| !matches!(next, PathEl::MoveTo(_)))
                .map(|o| BezPath::from_vec(o.to_vec()).area())
                .collect()
        };
        // One in another in another, and one beside them the wrong way round.
        assert_eq!(
            areas("M0 0 H9 V9 H0 Z M0 0 H8 V9 H0 Z M1 1 H7 V8 H1 Z M20 0 V9 H29 V0 Z"),
            [81.0, -72.0, 42.0, 81.0]
        );
        // The same twice paints nothing; an open outline is closed.
        assert_eq!(areas("M0 0 H9 V9 H0 M0 0 H9 V9 H0"), [81.0, -81.0]);
    }

    #[test]
    fn a_path_is_given_back_as_it_was_and_a_line_takes_17_bytes() {
        let path = BezPath::from_svg("M1 2 L3 4 Q5 6 7 8 C9 10 11 12 13 14 Z").unwrap();
        let packed = PackedPath::from(&path);
        assert_eq!(packed.to_path(), path);

        let mut lines = BezPath::new();
        lines.move_to((0.0, 0.0));
        lines.line_to((1.0, 1.0));
        lines.line_to((2.0, 0.5));
        assert_eq!(PackedPath::from(&lines).held_bytes(), 3 * 17);
    }
}
