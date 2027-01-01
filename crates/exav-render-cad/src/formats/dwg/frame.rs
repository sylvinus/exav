//! Which parts of a drawing the first view is fitted to.
//!
//! The geometry is cut at its wide gaps into parts. A part is left out of the
//! frame when it is so far off that no fit could show it together with the
//! rest, or when the drawing's saved view looks at the rest and it is a small
//! thing well away. What is left out is still drawn.

/// A gap this many times the size of both its sides cuts a drawing in two.
const SPLIT: f64 = 4.0;
/// Parts this many times their size apart would each be a speck in one view.
const FAR: f64 = 100.0;
/// Cuts inside cuts, at most.
const DEPTH: u32 = 24;

/// `[min_x, min_y, max_x, max_y]`.
pub type Bounds = [f64; 4];

pub struct Point {
    pub at: [f64; 2],
    pub text: bool,
}

/// The parts kept in the frame and those left out.
pub struct Parts {
    kept: Vec<Bounds>,
    left_out: Vec<Bounds>,
}

impl Parts {
    /// Whether `p` belongs to the frame: it is no nearer to a part left out
    /// than to a kept one.
    pub fn keeps(&self, p: [f64; 2]) -> bool {
        let nearest = |list: &[Bounds]| {
            list.iter()
                .map(|b| distance([p[0], p[1], p[0], p[1]], *b))
                .fold(f64::INFINITY, f64::min)
        };
        nearest(&self.kept) <= nearest(&self.left_out)
    }
}

/// The parts of `points` to leave out of the frame, if any. `views` are the
/// boxes the drawing was last saved looking at.
pub fn strays(points: &[Point], views: &[Bounds]) -> Option<Parts> {
    let mut groups = Vec::new();
    split(points, (0..points.len()).collect(), 0, &mut groups);
    if groups.len() < 2 {
        return None;
    }
    let seen = |p: &Point| {
        views
            .iter()
            .any(|v| distance([p.at[0], p.at[1], p.at[0], p.at[1]], *v) == 0.0)
    };
    // (bounds, whether the saved view shows any of it, texts, points)
    let groups: Vec<(Bounds, bool, usize, usize)> = groups
        .iter()
        .map(|g| {
            (
                bounds(points, g),
                g.iter().any(|&i| seen(&points[i])),
                g.iter().filter(|&&i| points[i].text).count(),
                g.len(),
            )
        })
        .collect();
    // A view left on next to nothing (a new drawing's looks at the origin)
    // does not say which part is the drawing.
    let biggest = groups.iter().map(|g| g.3).max()?;
    let main = *groups
        .iter()
        .max_by_key(|g| (g.1 && g.3 * 10 >= biggest, g.2, g.3))?;
    let mut parts = Parts {
        kept: Vec::new(),
        left_out: Vec::new(),
    };
    for g in &groups {
        let apart = distance(main.0, g.0);
        let far = apart > FAR * size(main.0).max(size(g.0)) && size(main.0).max(size(g.0)) > 0.0;
        let unseen =
            main.1 && !g.1 && apart > SPLIT * size(main.0) && size(g.0) * 3.0 < size(main.0);
        if far || unseen {
            parts.left_out.push(g.0);
        } else {
            parts.kept.push(g.0);
        }
    }
    (!parts.left_out.is_empty()).then_some(parts)
}

fn split(points: &[Point], mut group: Vec<usize>, depth: u32, out: &mut Vec<Vec<usize>>) {
    // The widest cut over both axes, as (gap over size, axis, index).
    let mut best: Option<(f64, usize, usize)> = None;
    if depth < DEPTH && group.len() > 1 {
        for axis in 0..2 {
            group.sort_unstable_by(|&a, &b| points[a].at[axis].total_cmp(&points[b].at[axis]));
            let gap = |i: usize| points[group[i + 1]].at[axis] - points[group[i]].at[axis];
            let Some(at) = (0..group.len() - 1).max_by(|&a, &b| gap(a).total_cmp(&gap(b))) else {
                continue;
            };
            let sides =
                size(bounds(points, &group[..=at])).max(size(bounds(points, &group[at + 1..])));
            let ratio = gap(at) / sides;
            if sides > 0.0 && ratio > SPLIT && best.is_none_or(|b| ratio > b.0) {
                best = Some((ratio, axis, at));
            }
        }
    }
    let Some((_, axis, at)) = best else {
        out.push(group);
        return;
    };
    group.sort_unstable_by(|&a, &b| points[a].at[axis].total_cmp(&points[b].at[axis]));
    let rest = group.split_off(at + 1);
    split(points, group, depth + 1, out);
    split(points, rest, depth + 1, out);
}

fn bounds(points: &[Point], group: &[usize]) -> Bounds {
    let mut b = [
        f64::INFINITY,
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::NEG_INFINITY,
    ];
    for &i in group {
        let p = points[i].at;
        b = [
            b[0].min(p[0]),
            b[1].min(p[1]),
            b[2].max(p[0]),
            b[3].max(p[1]),
        ];
    }
    b
}

/// The longer side.
fn size(b: Bounds) -> f64 {
    (b[2] - b[0]).max(b[3] - b[1])
}

/// Between the nearest points of two boxes.
fn distance(a: Bounds, b: Bounds) -> f64 {
    let gap = |k: usize| (a[k] - b[k + 2]).max(b[k] - a[k + 2]).max(0.0);
    gap(0).hypot(gap(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A square of `side`, its corner at `x`, as points.
    fn square(x: f64, side: f64, text: bool) -> impl Iterator<Item = Point> {
        (0..=4).flat_map(move |i| {
            (0..=4).map(move |j| Point {
                at: [x + side * f64::from(i) / 4.0, side * f64::from(j) / 4.0],
                text,
            })
        })
    }

    fn kept(points: &[Point], views: &[Bounds], x: f64) -> bool {
        strays(points, views).is_none_or(|p| p.keeps([x, 0.0]))
    }

    #[test]
    fn a_part_too_far_to_be_seen_with_the_rest_is_left_out() {
        let points: Vec<Point> = square(0.0, 50.0, true)
            .chain(square(500_000.0, 40.0, false))
            .collect();
        assert!(kept(&points, &[], 0.0));
        assert!(!kept(&points, &[], 500_000.0));
    }

    #[test]
    fn a_saved_view_on_next_to_nothing_does_not_choose_the_frame() {
        let mut points: Vec<Point> = square(500_000.0, 40.0, false)
            .chain(square(500_000.0, 40.0, false))
            .collect();
        points.extend([0.0, 1.0].map(|x| Point {
            at: [x, 0.0],
            text: false,
        }));
        let view = [-5.0, -5.0, 5.0, 5.0];
        assert!(kept(&points, &[view], 500_000.0));
        assert!(!kept(&points, &[view], 0.0));
    }

    #[test]
    fn two_distant_parts_are_both_shown() {
        let points: Vec<Point> = square(0.0, 50.0, true)
            .chain(square(2000.0, 40.0, false))
            .collect();
        assert!(kept(&points, &[], 2000.0));
        // Also when the drawing was saved looking at one of them.
        assert!(kept(&points, &[[0.0, 0.0, 50.0, 50.0]], 2000.0));
    }

    #[test]
    fn a_small_thing_away_from_the_saved_view_is_left_out() {
        let points: Vec<Point> = square(10_000.0, 1000.0, true)
            .chain(square(0.0, 5.0, false))
            .collect();
        let view = [10_000.0, 0.0, 11_000.0, 1000.0];
        assert!(!kept(&points, &[view], 0.0));
        assert!(
            kept(&points, &[], 0.0),
            "without the view there is no saying"
        );
    }

    #[test]
    fn many_strays_and_huge_coordinates_stay_bounded() {
        // Short segments, each a thousand times further off than the last:
        // every cut leaves another to make.
        let points: Vec<Point> = (0..100)
            .flat_map(|i| [1.0, 1.1].map(|k| k * 1000f64.powi(i)))
            .map(|x| Point {
                at: [x, 0.0],
                text: false,
            })
            .collect();
        let mut groups = Vec::new();
        split(&points, (0..points.len()).collect(), 0, &mut groups);
        assert_eq!(groups.len(), DEPTH as usize + 1);
        strays(&points, &[[0.0, 0.0, 1e300, 1e300]]);
    }
}
