//! Polygons with holes into triangles: holes joined to the outer loop by
//! bridges (Eberly, "Triangulation by Ear Clipping", 2002), then ear
//! clipping. The work is bounded, for one polygon and for a file: past it,
//! holes are left filled and the corners that remain are cut untested.

use std::cell::Cell;
use std::collections::HashMap;
use std::f64::consts::PI;

use super::math::{V2, V3, any_perpendicular, cross, dot, sub, unit};

/// Most point-in-triangle tests one polygon may cost before the rest of it
/// is cut untested.
const WORK: usize = 40_000_000;

/// The tests a file may cost, for each triangle of its work budget. By
/// default twelve times what the costliest model measured takes.
const TESTS_PER_TRIANGLE: usize = 16;

/// Rings longer than this look for the vertices near an ear in a grid; a
/// shorter one is scanned whole in less time than the grid takes to build.
const GRID_FROM: usize = 128;

thread_local! {
    static GIVEN_UP: Cell<u32> = const { Cell::new(0) };
    static LEFT: Cell<usize> = const { Cell::new(usize::MAX) };
}

/// Starts a file that may make `triangles`: its polygons, on this thread, may
/// cost [`TESTS_PER_TRIANGLE`] for each of them in all.
pub fn start(triangles: usize) {
    LEFT.set(triangles.saturating_mul(TESTS_PER_TRIANGLE));
    GIVEN_UP.set(0);
}

/// The polygons of this thread that reached [`WORK`] or the end of the file's
/// own, and so came out with holes filled or triangles forced, since this was
/// last called.
pub fn take_given_up() -> u32 {
    GIVEN_UP.take()
}

fn cross2(o: V2, a: V2, b: V2) -> f64 {
    (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0])
}

fn area(pts: &[V2], ring: &[u32]) -> f64 {
    let mut s = 0.0;
    for i in 0..ring.len() {
        let a = pts[ring[i] as usize];
        let b = pts[ring[(i + 1) % ring.len()] as usize];
        s += a[0] * b[1] - b[0] * a[1];
    }
    s / 2.0
}

/// Drops repeated and closing points; `None` when fewer than three remain.
fn clean(pts: &[V2], ring: &[u32], eps: f64) -> Option<Vec<u32>> {
    let mut out: Vec<u32> = Vec::with_capacity(ring.len());
    for &i in ring {
        let p = *pts.get(i as usize)?;
        if !(p[0].is_finite() && p[1].is_finite()) {
            return None;
        }
        if let Some(&l) = out.last() {
            let q = pts[l as usize];
            if (p[0] - q[0]).abs() <= eps && (p[1] - q[1]).abs() <= eps {
                continue;
            }
        }
        out.push(i);
    }
    while out.len() > 1 {
        let (a, b) = (pts[out[0] as usize], pts[out[out.len() - 1] as usize]);
        if (a[0] - b[0]).abs() <= eps && (a[1] - b[1]).abs() <= eps {
            out.pop();
        } else {
            break;
        }
    }
    (out.len() >= 3).then_some(out)
}

/// Triangles (counter-clockwise) covering the polygon `outer` minus
/// `holes`, as indices into `pts`. Either orientation of the loops is
/// accepted.
pub fn triangulate(pts: &[V2], outer: &[u32], holes: &[Vec<u32>]) -> Vec<[u32; 3]> {
    let mut lo = [f64::INFINITY; 2];
    let mut hi = [f64::NEG_INFINITY; 2];
    for &i in outer {
        if let Some(p) = pts.get(i as usize) {
            for k in 0..2 {
                lo[k] = lo[k].min(p[k]);
                hi[k] = hi[k].max(p[k]);
            }
        }
    }
    let size = (hi[0] - lo[0]).max(hi[1] - lo[1]);
    if !size.is_finite() || size <= 0.0 {
        return Vec::new();
    }
    let eps = size * 1e-10;
    let Some(mut ring) = clean(pts, outer, eps) else {
        return Vec::new();
    };
    let a = area(pts, &ring);
    if a.abs() <= size * size * 1e-14 {
        return Vec::new();
    }
    if a < 0.0 {
        ring.reverse();
    }
    let mut hs: Vec<Vec<u32>> = Vec::new();
    for h in holes {
        if let Some(mut h) = clean(pts, h, eps) {
            let ha = area(pts, &h);
            if ha.abs() <= size * size * 1e-14 {
                continue;
            }
            if ha > 0.0 {
                h.reverse();
            }
            hs.push(h);
        }
    }
    if hs.is_empty() && convex(pts, &ring) {
        return (1..ring.len() - 1)
            .map(|k| [ring[0], ring[k], ring[k + 1]])
            .collect();
    }
    // Rightmost holes first, each bridged to the ring as it stands.
    hs.sort_by(|a, b| {
        max_x(pts, b)
            .partial_cmp(&max_x(pts, a))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    // Each bridge scans the ring as it has grown: past the work bound the
    // remaining holes are left filled.
    let most = WORK.min(LEFT.get());
    let mut work = 0usize;
    let mut given_up = false;
    for h in hs {
        let cost = ring.len().saturating_mul(2);
        if work.saturating_add(cost) > most {
            given_up = true;
            break;
        }
        work += cost;
        bridge(pts, &mut ring, &h);
    }
    let (triangles, tests, forced) = clip(pts, ring, eps, most);
    LEFT.set(LEFT.get().saturating_sub(work.saturating_add(tests)));
    if given_up || forced {
        GIVEN_UP.set(GIVEN_UP.get().saturating_add(1));
    }
    triangles
}

/// A ring's vertices by the cell of a square grid each is in.
struct Grid {
    lo: V2,
    inv: V2,
    side: usize,
    /// Where each cell's vertices start in `items`, and one past the last.
    start: Vec<usize>,
    items: Vec<usize>,
}

impl Grid {
    fn new(n: usize, p: impl Fn(usize) -> V2) -> Grid {
        let mut lo = [f64::INFINITY; 2];
        let mut hi = [f64::NEG_INFINITY; 2];
        for i in 0..n {
            for k in 0..2 {
                lo[k] = lo[k].min(p(i)[k]);
                hi[k] = hi[k].max(p(i)[k]);
            }
        }
        // About a vertex a cell.
        let side = n.isqrt().max(1);
        let inv = [0, 1].map(|k| {
            let w = hi[k] - lo[k];
            if w > 0.0 { side as f64 / w } else { 0.0 }
        });
        let mut grid = Grid {
            lo,
            inv,
            side,
            start: vec![0; side * side + 1],
            items: vec![0; n],
        };
        let cells: Vec<usize> = (0..n)
            .map(|i| {
                let [x, y] = grid.cell(p(i));
                y * side + x
            })
            .collect();
        for &c in &cells {
            grid.start[c] += 1;
        }
        let mut end = 0;
        for s in &mut grid.start {
            end += *s;
            *s = end;
        }
        for (i, &c) in cells.iter().enumerate().rev() {
            grid.start[c] -= 1;
            grid.items[grid.start[c]] = i;
        }
        grid
    }

    fn cell(&self, v: V2) -> [usize; 2] {
        [0, 1].map(|k| (((v[k] - self.lo[k]) * self.inv[k]) as usize).min(self.side - 1))
    }

    /// Whether `f` holds for a vertex in the cells the triangle reaches.
    fn any(&self, t: [V2; 3], mut f: impl FnMut(usize) -> bool) -> bool {
        let lo = self.cell([0, 1].map(|k| t[0][k].min(t[1][k]).min(t[2][k])));
        let hi = self.cell([0, 1].map(|k| t[0][k].max(t[1][k]).max(t[2][k])));
        (lo[1]..=hi[1]).any(|y| {
            let row = y * self.side;
            self.items[self.start[row + lo[0]]..self.start[row + hi[0] + 1]]
                .iter()
                .any(|&i| f(i))
        })
    }
}

fn max_x(pts: &[V2], ring: &[u32]) -> f64 {
    ring.iter()
        .map(|&i| pts[i as usize][0])
        .fold(f64::NEG_INFINITY, f64::max)
}

fn convex(pts: &[V2], ring: &[u32]) -> bool {
    let n = ring.len();
    (0..n).all(|i| {
        cross2(
            pts[ring[i] as usize],
            pts[ring[(i + 1) % n] as usize],
            pts[ring[(i + 2) % n] as usize],
        ) >= 0.0
    })
}

/// Joins `hole` (clockwise) to `ring` (counter-clockwise) through a vertex
/// visible from the hole's rightmost one.
fn bridge(pts: &[V2], ring: &mut Vec<u32>, hole: &[u32]) {
    let (mi, &m) = match hole.iter().enumerate().max_by(|a, b| {
        let (pa, pb) = (pts[*a.1 as usize], pts[*b.1 as usize]);
        pa[0]
            .partial_cmp(&pb[0])
            .unwrap_or(std::cmp::Ordering::Equal)
    }) {
        Some(x) => x,
        None => return,
    };
    let mp = pts[m as usize];
    // The nearest edge crossed by the ray from M towards +x.
    let n = ring.len();
    let mut best: Option<(f64, usize)> = None;
    for i in 0..n {
        let a = pts[ring[i] as usize];
        let b = pts[ring[(i + 1) % n] as usize];
        if (a[1] > mp[1]) == (b[1] > mp[1]) {
            continue;
        }
        let t = (mp[1] - a[1]) / (b[1] - a[1]);
        let x = a[0] + t * (b[0] - a[0]);
        if x >= mp[0] && best.is_none_or(|(bx, _)| x < bx) {
            best = Some((x, i));
        }
    }
    let Some((ix, ei)) = best else {
        return;
    };
    let (a, b) = (ring[ei], ring[(ei + 1) % n]);
    let mut p = if pts[a as usize][0] > pts[b as usize][0] {
        (ei, a)
    } else {
        ((ei + 1) % n, b)
    };
    // A reflex vertex inside the triangle (M, I, P) would hide P: take the
    // one closest in angle to the ray.
    let ip = [ix, mp[1]];
    let pp = pts[p.1 as usize];
    let mut best_angle = f64::INFINITY;
    for k in 0..n {
        let v = ring[k];
        let q = pts[v as usize];
        if v == p.1 {
            continue;
        }
        let reflex = cross2(
            pts[ring[(k + n - 1) % n] as usize],
            q,
            pts[ring[(k + 1) % n] as usize],
        ) < 0.0;
        if !reflex || !in_triangle(mp, ip, pp, q) {
            continue;
        }
        let d = sub2(q, mp);
        let angle = d[1].abs().atan2(d[0]);
        if angle < best_angle {
            best_angle = angle;
            p = (k, v);
        }
    }
    // An earlier bridge leaves a vertex in the ring twice, each copy with
    // its own inner angle: the one M is in, else the bridge crosses the ring.
    let pp = pts[p.1 as usize];
    let holds_m = |k: usize| {
        let u = pts[ring[(k + n - 1) % n] as usize];
        let w = pts[ring[(k + 1) % n] as usize];
        let (left_in, left_out) = (cross2(u, pp, mp) > 0.0, cross2(pp, w, mp) > 0.0);
        if cross2(u, pp, w) > 0.0 {
            left_in && left_out
        } else {
            left_in || left_out
        }
    };
    if let Some(k) = (0..n).find(|&k| pts[ring[k] as usize] == pp && holds_m(k)) {
        p = (k, ring[k]);
    }
    let mut out = Vec::with_capacity(ring.len() + hole.len() + 2);
    out.extend_from_slice(&ring[..=p.0]);
    out.extend(hole[mi..].iter().chain(&hole[..mi]));
    out.push(m);
    out.push(p.1);
    out.extend_from_slice(&ring[p.0 + 1..]);
    *ring = out;
}

fn sub2(a: V2, b: V2) -> V2 {
    [a[0] - b[0], a[1] - b[1]]
}

/// Inside or on the border of the counter-clockwise or clockwise triangle.
fn in_triangle(a: V2, b: V2, c: V2, p: V2) -> bool {
    let d1 = cross2(a, b, p);
    let d2 = cross2(b, c, p);
    let d3 = cross2(c, a, p);
    let neg = d1 < 0.0 || d2 < 0.0 || d3 < 0.0;
    let pos = d1 > 0.0 || d2 > 0.0 || d3 > 0.0;
    !(neg && pos)
}

/// The triangles of the ring, the tests they took, and whether some were cut
/// untested, `most` tests being done.
fn clip(pts: &[V2], ring: Vec<u32>, eps: f64, most: usize) -> (Vec<[u32; 3]>, usize, bool) {
    let n = ring.len();
    let mut out = Vec::with_capacity(n.saturating_sub(2));
    let mut next: Vec<usize> = (0..n).map(|i| (i + 1) % n).collect();
    let mut prev: Vec<usize> = (0..n).map(|i| (i + n - 1) % n).collect();
    let mut left = n;
    let mut cur = 0;
    let mut stalled = 0;
    let mut work = 0usize;
    let p = |i: usize| pts[ring[i] as usize];
    let same = |a: V2, b: V2| (a[0] - b[0]).abs() <= eps && (a[1] - b[1]).abs() <= eps;
    let grid = (n > GRID_FROM).then(|| Grid::new(n, p));
    let mut clipped = vec![false; n];
    let mut past = false;
    while left > 3 {
        let (a, b, c) = (prev[cur], cur, next[cur]);
        let (pa, pb, pc) = (p(a), p(b), p(c));
        let turn = cross2(pa, pb, pc);
        let mut ear = turn > 0.0;
        let spent = work > most;
        past |= spent;
        if ear && !spent {
            let blocks =
                |q: V2| !same(q, pa) && !same(q, pb) && !same(q, pc) && in_triangle(pa, pb, pc, q);
            if let Some(grid) = &grid {
                ear = !grid.any([pa, pb, pc], |k| {
                    work += 1;
                    !clipped[k] && blocks(p(k))
                });
            } else {
                let mut k = next[c];
                while k != a {
                    work += 1;
                    if blocks(p(k)) {
                        ear = false;
                        break;
                    }
                    k = next[k];
                }
            }
        }
        // A spike (a bridge's doubled vertex) or a repeated point adds
        // nothing: dropped without a triangle. A vertex in the middle of a
        // straight edge stays, so that the triangles keep the edge's
        // points (no T-junction with the side faces).
        let flat = same(pa, pc) || same(pa, pb) || same(pb, pc);
        let forced = stalled > left || spent;
        if ear || flat || forced {
            if ear || (!flat && forced && turn > 0.0) {
                out.push([ring[a], ring[b], ring[c]]);
            }
            clipped[b] = true;
            next[a] = c;
            prev[c] = a;
            left -= 1;
            cur = c;
            stalled = 0;
        } else {
            cur = next[cur];
            stalled += 1;
        }
    }
    if left == 3 {
        let (a, b, c) = (prev[cur], cur, next[cur]);
        if cross2(p(a), p(b), p(c)) > 0.0 {
            out.push([ring[a], ring[b], ring[c]]);
        }
    }
    (out, work, past)
}

/// Flips the inner sides of counter-clockwise triangles towards the Delaunay
/// triangulation, `pts` stretched by `scale`: ear clipping leaves long thin
/// ones, which fold when they are bent over a surface. A side of one triangle
/// only is the polygon's and stays. At most `flips` sides are flipped.
#[cfg_attr(not(feature = "step"), allow(dead_code))]
pub fn delaunay(pts: &[V2], tris: &mut [[u32; 3]], scale: V2, mut flips: usize) {
    let at = |i: u32| {
        let p = pts[i as usize];
        [p[0] * scale[0], p[1] * scale[1]]
    };
    // The triangle on the left of each directed side.
    let mut left: HashMap<(u32, u32), usize> = HashMap::with_capacity(tris.len() * 3);
    let mut todo: Vec<(u32, u32)> = Vec::new();
    for (i, t) in tris.iter().enumerate() {
        for k in 0..3 {
            left.insert((t[k], t[(k + 1) % 3]), i);
            todo.push((t[k], t[(k + 1) % 3]));
        }
    }
    let third = |t: [u32; 3], a: u32, b: u32| t.into_iter().find(|&v| v != a && v != b);
    while let Some((a, b)) = todo.pop() {
        if flips == 0 {
            return;
        }
        let (Some(&i), Some(&j)) = (left.get(&(a, b)), left.get(&(b, a))) else {
            continue;
        };
        let (Some(c), Some(d)) = (third(tris[i], a, b), third(tris[j], b, a)) else {
            continue;
        };
        let (pa, pb, pc, pd) = (at(a), at(b), at(c), at(d));
        // The angles opposite the side add up to more than a half turn.
        let angle = |o: V2, p: V2, q: V2| {
            let (x, y) = (sub2(p, o), sub2(q, o));
            cross2(o, p, q).abs().atan2(x[0] * y[0] + x[1] * y[1])
        };
        if angle(pc, pa, pb) + angle(pd, pb, pa) <= PI + 1e-6 {
            continue;
        }
        // Only where the two make a convex quadrilateral.
        if cross2(pc, pa, pd) <= 0.0 || cross2(pd, pb, pc) <= 0.0 || left.contains_key(&(c, d)) {
            continue;
        }
        flips -= 1;
        for side in [(a, b), (b, a)] {
            left.remove(&side);
        }
        tris[i] = [c, a, d];
        tris[j] = [d, b, c];
        for (n, t) in [(i, tris[i]), (j, tris[j])] {
            for k in 0..3 {
                left.insert((t[k], t[(k + 1) % 3]), n);
            }
        }
        todo.extend([(a, d), (d, b), (b, c), (c, a)]);
    }
}

/// Triangles of a planar (or nearly) face in 3D: `loops[0]` the outer
/// boundary, the others holes. The triangles turn the way the outer loop
/// does.
pub fn triangulate_3d(pts: &[V3], loops: &[Vec<u32>]) -> Vec<[u32; 3]> {
    let Some(outer) = loops.first() else {
        return Vec::new();
    };
    if outer.len() < 3
        || outer
            .iter()
            .chain(loops.iter().skip(1).flatten())
            .any(|&i| i as usize >= pts.len())
    {
        return Vec::new();
    }
    if loops.len() == 1 && outer.len() == 3 {
        return vec![[outer[0], outer[1], outer[2]]];
    }
    // Newell's normal of the outer loop.
    let mut n = [0.0; 3];
    for i in 0..outer.len() {
        let a = pts[outer[i] as usize];
        let b = pts[outer[(i + 1) % outer.len()] as usize];
        n[0] += (a[1] - b[1]) * (a[2] + b[2]);
        n[1] += (a[2] - b[2]) * (a[0] + b[0]);
        n[2] += (a[0] - b[0]) * (a[1] + b[1]);
    }
    let Some(n) = unit(n) else {
        return Vec::new();
    };
    let u = any_perpendicular(n);
    let v = cross(n, u);
    let o = pts[outer[0] as usize];
    // Only this face's points, numbered locally.
    let mut global: Vec<u32> = Vec::new();
    let mut flat: Vec<V2> = Vec::new();
    let local: Vec<Vec<u32>> = loops
        .iter()
        .map(|l| {
            l.iter()
                .map(|&i| {
                    let d = sub(pts[i as usize], o);
                    flat.push([dot(d, u), dot(d, v)]);
                    global.push(i);
                    (global.len() - 1) as u32
                })
                .collect()
        })
        .collect();
    // Counter-clockwise in (u, v), whose normal is n: as the loop turns.
    triangulate(&flat, &local[0], &local[1..])
        .into_iter()
        .map(|t| t.map(|i| global[i as usize]))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn total(pts: &[V2], tris: &[[u32; 3]]) -> f64 {
        tris.iter()
            .map(|t| cross2(pts[t[0] as usize], pts[t[1] as usize], pts[t[2] as usize]) / 2.0)
            .sum()
    }

    #[test]
    fn a_square_with_a_square_hole() {
        let pts = vec![
            [0., 0.],
            [4., 0.],
            [4., 4.],
            [0., 4.],
            [1., 1.],
            [1., 3.],
            [3., 3.],
            [3., 1.],
        ];
        let t = triangulate(&pts, &[0, 1, 2, 3], &[vec![4, 5, 6, 7]]);
        assert!((total(&pts, &t) - 12.0).abs() < 1e-9);
        assert!(t.iter().all(|t| cross2(
            pts[t[0] as usize],
            pts[t[1] as usize],
            pts[t[2] as usize]
        ) > 0.0));
    }

    #[test]
    fn flipping_leaves_no_long_thin_triangle() {
        // A strip of ten squares, its sides' points and no other.
        let n = 10;
        let mut pts: Vec<V2> = (0..=n).map(|i| [f64::from(i), 0.0]).collect();
        pts.extend((0..=n).rev().map(|i| [f64::from(i), 1.0]));
        let ring: Vec<u32> = (0..pts.len() as u32).collect();
        let mut t = triangulate(&pts, &ring, &[]);
        let widest = |t: &[[u32; 3]]| {
            t.iter()
                .map(|t| {
                    let x = t.map(|i| pts[i as usize][0]);
                    x.iter().fold(0.0f64, |m, v| m.max(*v))
                        - x.iter().fold(99.0f64, |m, v| m.min(*v))
                })
                .fold(0.0f64, f64::max)
        };
        assert!(widest(&t) > 1.0);
        delaunay(&pts, &mut t, [1.0, 1.0], 1000);
        assert_eq!(widest(&t), 1.0, "{t:?}");
        assert_eq!(t.len(), 20);
        assert!((total(&pts, &t) - 10.0).abs() < 1e-9);
    }

    #[test]
    fn clockwise_concave_input() {
        // An L, clockwise.
        let pts = vec![[0., 0.], [0., 2.], [1., 2.], [1., 1.], [2., 1.], [2., 0.]];
        let t = triangulate(&pts, &[0, 1, 2, 3, 4, 5], &[]);
        assert_eq!(t.len(), 4);
        assert!((total(&pts, &t) - 3.0).abs() < 1e-9);
    }

    #[test]
    fn two_holes_and_collinear_points() {
        let pts = vec![
            [0., 0.],
            [5., 0.],
            [10., 0.],
            [10., 4.],
            [0., 4.],
            [1., 1.],
            [2., 1.],
            [2., 3.],
            [1., 3.],
            [6., 1.],
            [8., 1.],
            [8., 3.],
            [6., 3.],
        ];
        let t = triangulate(
            &pts,
            &[0, 1, 2, 3, 4],
            &[vec![5, 6, 7, 8], vec![9, 10, 11, 12]],
        );
        assert!((total(&pts, &t) - (40.0 - 2.0 - 4.0)).abs() < 1e-9);
    }

    #[test]
    fn a_second_hole_bridged_to_a_vertex_of_the_first_bridge() {
        // Both holes reach the same corner of the outline, the second from
        // the other side of the first one's bridge.
        let pts = vec![
            [0., 0.],
            [10., 0.],
            [10., 10.],
            [0., 10.],
            [7., 4.],
            [7., 5.],
            [8., 5.],
            [8., 4.],
            [1., 7.],
            [1., 8.],
            [2., 8.],
            [2., 7.],
        ];
        let t = triangulate(&pts, &[0, 1, 2, 3], &[vec![4, 5, 6, 7], vec![8, 9, 10, 11]]);
        assert!((total(&pts, &t) - 98.0).abs() < 1e-9, "{}", total(&pts, &t));
    }

    /// A comb of `n` teeth over a base 1 high: each tooth 1 wide and 1
    /// high, the gaps as wide.
    fn comb(n: u32) -> (Vec<V2>, Vec<u32>) {
        let mut pts: Vec<V2> = vec![[0., 0.], [f64::from(2 * n - 1), 0.]];
        for i in (0..n).rev() {
            let x = f64::from(2 * i);
            pts.extend([[x + 1., 1.], [x + 1., 2.], [x, 2.], [x, 1.]]);
        }
        // The first tooth's foot is the base's corner.
        let ring = (0..pts.len() as u32).collect();
        (pts, ring)
    }

    #[test]
    fn a_long_ring_is_covered_through_the_grid() {
        let (pts, ring) = comb(100);
        assert!(ring.len() > GRID_FROM);
        take_given_up();
        let t = triangulate(&pts, &ring, &[]);
        assert!(
            (total(&pts, &t) - 299.0).abs() < 1e-9,
            "{}",
            total(&pts, &t)
        );
        assert_eq!(take_given_up(), 0);
    }

    #[test]
    fn the_polygons_of_a_file_share_its_work() {
        let (pts, ring) = comb(100);
        start(usize::MAX);
        let whole = triangulate(&pts, &ring, &[]);
        let cost = usize::MAX - LEFT.get();
        // Enough for the first and not for the second.
        LEFT.set(cost + cost / 2);
        assert_eq!(triangulate(&pts, &ring, &[]), whole);
        assert_eq!(GIVEN_UP.get(), 0);
        triangulate(&pts, &ring, &[]);
        assert_eq!((GIVEN_UP.get(), LEFT.get()), (1, 0));
        start(usize::MAX);
        assert_eq!(triangulate(&pts, &ring, &[]), whole);
        assert_eq!(take_given_up(), 0);
    }

    #[test]
    fn a_polygon_past_the_work_bound_says_so() {
        // Ears are looked for long before the holes are all joined: the ring
        // outgrows the bound on joining them.
        let mut pts: Vec<V2> = vec![[0., 0.], [1000., 0.], [1000., 1000.], [0., 1000.]];
        let holes: Vec<Vec<u32>> = (0..3200u32)
            .map(|i| {
                let (x, y) = (f64::from(i % 60) * 16. + 1., f64::from(i / 60) * 18. + 1.);
                let base = pts.len() as u32;
                pts.extend([[x, y], [x + 8., y], [x + 8., y + 8.], [x, y + 8.]]);
                (base..base + 4).collect()
            })
            .collect();
        take_given_up();
        triangulate(&pts, &[0, 1, 2, 3], &holes);
        assert_eq!(take_given_up(), 1);
    }

    #[test]
    fn degenerate_input_gives_nothing() {
        let pts = vec![[0., 0.], [1., 1.], [2., 2.]];
        assert!(triangulate(&pts, &[0, 1, 2], &[]).is_empty());
        assert!(triangulate(&pts, &[0, 1, 9], &[]).is_empty());
        let nan = vec![[0., 0.], [f64::NAN, 1.], [2., 0.]];
        assert!(triangulate(&nan, &[0, 1, 2], &[]).is_empty());
    }

    #[test]
    fn a_t_section_is_covered_once() {
        // Web 0.01 wide, flange 0.2 wide on top: six triangles, no overlap.
        let (tw, wf, d, tf) = (0.01, 0.2, 0.25, 0.02);
        let pts = vec![
            [-tw / 2.0, -d / 2.0],
            [tw / 2.0, -d / 2.0],
            [tw / 2.0, d / 2.0 - tf],
            [wf / 2.0, d / 2.0 - tf],
            [wf / 2.0, d / 2.0],
            [-wf / 2.0, d / 2.0],
            [-wf / 2.0, d / 2.0 - tf],
            [-tw / 2.0, d / 2.0 - tf],
        ];
        let t = triangulate(&pts, &[0, 1, 2, 3, 4, 5, 6, 7], &[]);
        assert_eq!(t.len(), 6, "{t:?}");
        assert!((total(&pts, &t) - (wf * tf + (d - tf) * tw)).abs() < 1e-12);
    }

    #[test]
    fn a_face_in_3d_keeps_its_turn() {
        let pts = vec![[0., 0., 1.], [0., 2., 1.], [0., 2., 3.], [0., 0., 3.]];
        let t = triangulate_3d(&pts, &[vec![0, 1, 2, 3]]);
        assert_eq!(t.len(), 2);
        for t in t {
            let n = cross(
                sub(pts[t[1] as usize], pts[t[0] as usize]),
                sub(pts[t[2] as usize], pts[t[0] as usize]),
            );
            assert!(n[0] > 0.0);
        }
    }
}
