//! Faces on curved surfaces: the elementary ones (cylinder, cone, sphere,
//! torus), surfaces of revolution and of linear extrusion, and B-splines. A
//! face is meshed in its surface's parameters: its boundary is unrolled into
//! (u, v), and the polygon that bounds it is meshed there: a regular grid for
//! a rectangle, else its triangles, bisected until no side strays from the
//! surface by more than a chord of a 32-chord circle does.

use std::f64::consts::{FRAC_PI_2, TAU};

use super::math::{V2, V3, Xf, dot, len, scale, sub, unit};
use super::spline::Spline;
use super::triangulate::{delaunay, triangulate};
use super::{Budget, Mesh, SEGMENTS_PER_TURN, segments};

/// Most triangles one face is bisected into.
const MAX_FACE_TRIANGLES: usize = 1 << 16;
/// Most boundary points of one face projected on a B-spline surface.
const MAX_PROJECTED: usize = 1 << 14;
/// Fewest samples per side of the grid that starts the projection of a
/// boundary; a side has two per control point, up to sixteen times this.
const SEARCH_GRID: usize = 16;
/// Most points examined simplifying one loop.
const SIMPLIFY_WORK: usize = 1 << 24;

/// The angle `a`, a whole number of turns off, within half a turn of `prev`.
/// In one step: turns added one at a time take as many steps as the polyline
/// has wound, which a long spiral makes quadratic.
fn continuous(a: f64, prev: f64) -> f64 {
    a - TAU * ((a - prev) / TAU).round()
}

/// How far from its chord the surface may be at the middle of a triangle's
/// side, relative to the chord: that of a circle drawn with 32 chords, which
/// is how the curves that bound a face are sampled.
const MAX_SAG: f64 = 0.026;

/// How a polygon of parameters is meshed.
struct Tess<'f> {
    /// The grid for a rectangle of this extent: chords in `u` and in `v`.
    counts: &'f dyn Fn(V2) -> (usize, usize),
    /// A side of a triangle with a larger extent is split whatever its sag.
    max_extent: V2,
}

/// How long a unit of `u` and of `v` are on the surface, in the middle of
/// the polygon `uv`.
fn stretch(uv: &[V2], eval: &dyn Fn(f64, f64) -> Option<V3>) -> Option<V2> {
    let (lo, hi) = extent(uv);
    let mid = [(lo[0] + hi[0]) / 2.0, (lo[1] + hi[1]) / 2.0];
    let at = eval(mid[0], mid[1])?;
    let mut out = [1.0; 2];
    for k in 0..2 {
        let h = (hi[k] - lo[k]) * 1e-4;
        let mut p = mid;
        p[k] += h;
        let l = len(sub(eval(p[0], p[1])?, at)) / h;
        if l.is_finite() && l > 0.0 {
            out[k] = l;
        }
    }
    Some(out)
}

/// The indices of the points of the closed loop `uv` that stay when those
/// that lie within `tol` of the line between the two kept on either side
/// of them are dropped (Douglas-Peucker, from the first point and the
/// one furthest from it). The work is bounded: past it the rest is kept.
fn simplify(uv: &[V2], tol: f64) -> Vec<usize> {
    let n = uv.len();
    if n <= 4 || !tol.is_finite() || tol <= 0.0 {
        return (0..n).collect();
    }
    let far = (1..n)
        .max_by(|&i, &j| {
            let d = |k: usize| (uv[k][0] - uv[0][0]).hypot(uv[k][1] - uv[0][1]);
            d(i).total_cmp(&d(j))
        })
        .unwrap_or(1);
    let mut keep = vec![false; n];
    keep[0] = true;
    keep[far] = true;
    // Chains of indices a..b, the second one wrapping to the start.
    let mut stack = vec![(0usize, far), (far, n)];
    let mut work = 0usize;
    while let Some((a, b)) = stack.pop() {
        if b <= a + 1 {
            continue;
        }
        let (pa, pb) = (uv[a % n], uv[b % n]);
        let (dx, dy) = (pb[0] - pa[0], pb[1] - pa[1]);
        let l = dx.hypot(dy);
        let mut worst = (0.0f64, a);
        for k in a + 1..b {
            work += 1;
            let p = uv[k % n];
            let d = if l > 0.0 {
                ((p[0] - pa[0]) * dy - (p[1] - pa[1]) * dx).abs() / l
            } else {
                (p[0] - pa[0]).hypot(p[1] - pa[1])
            };
            if d > worst.0 {
                worst = (d, k);
            }
        }
        if worst.0 > tol && work < SIMPLIFY_WORK {
            keep[worst.1 % n] = true;
            stack.push((a, worst.1));
            stack.push((worst.1, b));
        } else if work >= SIMPLIFY_WORK {
            for k in a + 1..b {
                keep[k % n] = true;
            }
        }
    }
    let kept: Vec<usize> = (0..n).filter(|&i| keep[i]).collect();
    if kept.len() >= 3 {
        kept
    } else {
        (0..n).collect()
    }
}

/// The corners of the box round the points.
fn world_extent(pts: &[V3]) -> (V3, V3) {
    let mut lo = [f64::INFINITY; 3];
    let mut hi = [f64::NEG_INFINITY; 3];
    for p in pts {
        for k in 0..3 {
            lo[k] = lo[k].min(p[k]);
            hi[k] = hi[k].max(p[k]);
        }
    }
    (lo, hi)
}

/// The corners of the rectangle a boundary is, when its outer loop's points
/// all lie on the sides of the box round it and it has the box's area.
fn rectangle(b: &Boundary) -> Option<(V2, V2)> {
    if !b.holes.is_empty() {
        return None;
    }
    let pts: Vec<V2> = b.outer.iter().map(|&i| b.uv[i as usize]).collect();
    let (lo, hi) = extent(&pts);
    let (w, h) = (hi[0] - lo[0], hi[1] - lo[1]);
    if !(w > 0.0 && h > 0.0 && w.is_finite() && h.is_finite()) {
        return None;
    }
    // Projected points are a little off their sides.
    let tol = 1e-3 * w.max(h);
    let on_a_side = |p: &V2| {
        (p[0] - lo[0]).abs() <= tol
            || (hi[0] - p[0]).abs() <= tol
            || (p[1] - lo[1]).abs() <= tol
            || (hi[1] - p[1]).abs() <= tol
    };
    if !pts.iter().all(on_a_side) {
        return None;
    }
    ((signed_area(&pts).abs() - w * h).abs() <= 5e-3 * w * h).then_some((lo, hi))
}

/// The area of a polygon, positive when it runs counter-clockwise.
fn signed_area(pts: &[V2]) -> f64 {
    let n = pts.len();
    if n == 0 {
        return 0.0;
    }
    let (lo, _) = extent(pts);
    let at = |i: usize| [pts[i % n][0] - lo[0], pts[i % n][1] - lo[1]];
    (0..n)
        .map(|i| at(i)[0] * at(i + 1)[1] - at(i + 1)[0] * at(i)[1])
        .sum::<f64>()
        / 2.0
}

/// A sampled curve with a parameter that runs from 0 to a full turn along
/// it, whatever its length, so that a closed one wraps as an angle does.
pub(crate) struct Profile {
    points: Vec<V3>,
    at: Vec<f64>,
    closed: bool,
}

impl Profile {
    /// `None` for a curve of no length or of points that are not finite.
    #[cfg_attr(not(feature = "step"), allow(dead_code))]
    pub(crate) fn new(points: Vec<V3>) -> Option<Profile> {
        let mut at = Vec::with_capacity(points.len());
        let mut total = 0.0;
        let mut prev = *points.first()?;
        for &p in &points {
            total += len(sub(p, prev));
            at.push(total);
            prev = p;
        }
        if !(total > 0.0 && total.is_finite()) {
            return None;
        }
        for a in &mut at {
            *a *= TAU / total;
        }
        let closed = len(sub(points[0], prev)) <= 1e-7 * total;
        Some(Profile { points, at, closed })
    }

    fn point(&self, t: f64) -> V3 {
        let t = if self.closed {
            t.rem_euclid(TAU)
        } else {
            t.clamp(0.0, TAU)
        };
        let k = self
            .at
            .partition_point(|&a| a <= t)
            .clamp(1, self.points.len() - 1);
        let (a, b) = (self.at[k - 1], self.at[k]);
        let f = if b > a {
            ((t - a) / (b - a)).clamp(0.0, 1.0)
        } else {
            0.0
        };
        super::math::lerp(self.points[k - 1], self.points[k], f)
    }

    /// The parameter and distance of the point of the curve nearest `p`, both
    /// seen through `flat`.
    fn nearest(&self, p: V3, flat: impl Fn(V3) -> V3) -> f64 {
        let p = flat(p);
        let mut best = (f64::INFINITY, 0.0);
        for k in 1..self.points.len() {
            let (a, b) = (flat(self.points[k - 1]), flat(self.points[k]));
            let ab = sub(b, a);
            let l = dot(ab, ab);
            let f = if l > 0.0 {
                (dot(sub(p, a), ab) / l).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let d = len(sub(p, super::math::lerp(a, b, f)));
            if d < best.0 {
                best = (d, self.at[k - 1] + f * (self.at[k] - self.at[k - 1]));
            }
        }
        best.1
    }

    /// Chords for a stretch `extent` of the parameter.
    fn counts(&self, extent: f64) -> usize {
        let segments = (self.points.len() - 1) as f64;
        (segments * extent / TAU)
            .ceil()
            .clamp(1.0, 4.0 * SEGMENTS_PER_TURN) as usize
    }
}

/// A surface and its parametrisation (ISO 10303-42), in the placement `pos`.
/// `u` is the angle round the axis. All are turned so that `d/du x d/dv`
/// points the way the surface does.
#[cfg_attr(not(feature = "step"), allow(dead_code))]
pub(crate) enum Surf {
    /// P = pos(r cos u, r sin u, v).
    Cylinder { pos: Xf, inv: Xf, r: f64 },
    /// P = pos((r + v tan) cos u, (r + v tan) sin u, v).
    Cone { pos: Xf, inv: Xf, r: f64, tan: f64 },
    /// P = pos(r cos v cos u, r cos v sin u, r sin v), v in -pi/2..pi/2.
    Sphere { pos: Xf, inv: Xf, r: f64 },
    /// P = pos((R + r cos v) cos u, (R + r cos v) sin u, r sin v).
    Torus {
        pos: Xf,
        inv: Xf,
        big: f64,
        small: f64,
    },
    /// A curve turned round the z axis of `pos`: its points are
    /// `(distance from the axis, 0, height)`, and `v` runs along it.
    Revolved { pos: Xf, inv: Xf, profile: Profile },
    /// A curve swept along `dir`: `u` runs along the curve, `v` along `dir`.
    Extruded { profile: Profile, dir: V3 },
}

impl Surf {
    pub(crate) fn eval(&self, u: f64, v: f64) -> V3 {
        match self {
            Surf::Cylinder { pos, r, .. } => pos.point([r * u.cos(), r * u.sin(), v]),
            Surf::Cone { pos, r, tan, .. } => {
                let rho = (r + v * tan).max(0.0);
                pos.point([rho * u.cos(), rho * u.sin(), v])
            }
            Surf::Sphere { pos, r, .. } => {
                // The poles exactly, not a rounding error off.
                if v.abs() >= FRAC_PI_2 - 1e-12 {
                    return pos.point([0.0, 0.0, r * v.signum()]);
                }
                pos.point([r * v.cos() * u.cos(), r * v.cos() * u.sin(), r * v.sin()])
            }
            Surf::Torus {
                pos, big, small, ..
            } => {
                let rho = big + small * v.cos();
                pos.point([rho * u.cos(), rho * u.sin(), small * v.sin()])
            }
            Surf::Revolved { pos, profile, .. } => {
                let p = profile.point(v);
                pos.point([p[0] * u.cos(), p[0] * u.sin(), p[2]])
            }
            Surf::Extruded { profile, dir } => super::math::add(profile.point(u), scale(*dir, v)),
        }
    }

    /// The parameters of a point on the surface, `u` (and `v` where it wraps)
    /// within half a turn of those of the point before it.
    fn uv(&self, p: V3, prev: Option<V2>) -> V2 {
        let wraps = self.wraps();
        let near = |a: f64, k: usize| match prev {
            Some(q) if wraps[k] => continuous(a, q[k]),
            _ => a,
        };
        let (inv, r) = match self {
            Surf::Cylinder { inv, r, .. }
            | Surf::Sphere { inv, r, .. }
            | Surf::Cone { inv, r, .. } => (inv, *r),
            Surf::Torus { inv, big, .. } => (inv, *big),
            Surf::Revolved { inv, .. } => (inv, 0.0),
            Surf::Extruded { profile, dir } => {
                let flat = |q: V3| sub(q, scale(*dir, dot(q, *dir)));
                let u = near(profile.nearest(p, flat), 0);
                return [u, dot(sub(p, profile.point(u)), *dir)];
            }
        };
        let l = inv.point(p);
        let rho = l[0].hypot(l[1]);
        // On the axis the angle is any: that of the point before it.
        let u = if rho > 1e-9 * r.max(rho) {
            near(l[1].atan2(l[0]), 0)
        } else {
            prev.map_or(0.0, |q| q[0])
        };
        let v = match self {
            Surf::Cylinder { .. } | Surf::Cone { .. } => l[2],
            Surf::Sphere { .. } => l[2].atan2(rho),
            Surf::Torus { big, .. } => near(l[2].atan2(rho - big), 1),
            Surf::Revolved { profile, .. } => near(profile.nearest([rho, 0.0, l[2]], |q| q), 1),
            Surf::Extruded { .. } => 0.0,
        };
        [u, v]
    }

    /// The chords across a rectangle of parameters, as many as the curves
    /// that bound a face of that size are sampled with. A cylinder and a cone
    /// are straight along `v`.
    fn counts(&self, extent: V2) -> (usize, usize) {
        let nu = segments(extent[0]);
        match self {
            Surf::Cylinder { .. } | Surf::Cone { .. } => (nu, 1),
            Surf::Revolved { profile, .. } => (nu, profile.counts(extent[1])),
            Surf::Extruded { profile, .. } => (profile.counts(extent[0]), 1),
            _ => (nu, segments(extent[1])),
        }
    }

    /// The parameter extent past which a chord is always split: the curve
    /// of a surface is never straighter than its chord looks.
    fn max_extent(&self) -> V2 {
        let quarter = TAU / 4.0;
        match self {
            Surf::Cylinder { .. } | Surf::Cone { .. } => [quarter, f64::INFINITY],
            Surf::Extruded { .. } => [quarter, f64::INFINITY],
            _ => [quarter, quarter],
        }
    }

    /// Whether `u` and `v` come round to where they began.
    fn wraps(&self) -> [bool; 2] {
        match self {
            Surf::Cylinder { .. } | Surf::Cone { .. } | Surf::Sphere { .. } => [true, false],
            Surf::Torus { .. } => [true, true],
            Surf::Revolved { profile, .. } => [true, profile.closed],
            Surf::Extruded { profile, .. } => [profile.closed, false],
        }
    }

    /// Whether `p` is where all of `u` meet: a pole, an apex, a point of the
    /// axis of a surface of revolution.
    fn singular(&self, p: V3) -> bool {
        let (inv, size) = match self {
            Surf::Sphere { inv, r, .. } => (inv, *r),
            Surf::Cone { inv, r, .. } => (inv, *r),
            Surf::Revolved { inv, .. } => (inv, 0.0),
            _ => return false,
        };
        let l = inv.point(p);
        l[0].hypot(l[1]) <= 1e-6 * size.max(l[2].abs()).max(1e-6)
    }

    /// The `v` of the singular point above (`up`) or below the face, when the
    /// surface has one there.
    fn pole(&self, up: bool) -> Option<f64> {
        match self {
            Surf::Sphere { .. } => Some(if up { FRAC_PI_2 } else { -FRAC_PI_2 }),
            Surf::Cone { r, tan, .. } => (!up && *tan > 0.0).then(|| -r / tan),
            Surf::Revolved { profile, .. } => {
                let (first, last) = (profile.points[0], profile.points[profile.points.len() - 1]);
                let (end, at) = if (first[2] > last[2]) == up {
                    (first, 0.0)
                } else {
                    (last, TAU)
                };
                (end[0].abs() <= 1e-6 * end[2].abs().max(1.0) && !profile.closed).then_some(at)
            }
            _ => None,
        }
    }
}

/// A face's boundary in parameter space and in space: each point once,
/// the loops as indices into it.
struct Boundary {
    uv: Vec<V2>,
    world: Vec<V3>,
    outer: Vec<u32>,
    holes: Vec<Vec<u32>>,
}

impl Boundary {
    fn new() -> Self {
        Boundary {
            uv: Vec::new(),
            world: Vec::new(),
            outer: Vec::new(),
            holes: Vec::new(),
        }
    }

    fn push(&mut self, uv: V2, world: V3) -> u32 {
        self.uv.push(uv);
        self.world.push(world);
        (self.uv.len() - 1) as u32
    }
}

/// A closed loop unrolled: its parameters, each next to the one before, and
/// how many turns it makes round `u` and round `v` (where they wrap).
fn unroll(surf: &Surf, pts: &[V3]) -> (Vec<V2>, [i64; 2]) {
    let mut uv: Vec<V2> = Vec::with_capacity(pts.len());
    for &p in pts {
        uv.push(surf.uv(p, uv.last().copied()));
    }
    let wind = winding(surf, &uv);
    (uv, wind)
}

/// The turns of the step that closes an unrolled loop.
fn winding(surf: &Surf, uv: &[V2]) -> [i64; 2] {
    let (first, last) = (uv[0], uv[uv.len() - 1]);
    let wraps = surf.wraps();
    let turns = |k: usize| {
        if wraps[k] {
            (-((first[k] - last[k]) / TAU).round()) as i64
        } else {
            0
        }
    };
    [turns(0), turns(1)]
}

/// A loop with its parameters.
struct Unrolled {
    uv: Vec<V2>,
    world: Vec<V3>,
    wind: [i64; 2],
}

/// [`unroll`], for a loop that may go through singular points: each becomes
/// a side of the polygon, from the angle the loop arrives at to the one it
/// leaves at, the way round that a face on the loop's left takes. `left`: the
/// face is on the left of its loops.
fn unroll_through_poles(surf: &Surf, pts: &[V3], left: bool) -> Option<Unrolled> {
    let n = pts.len();
    let singular: Vec<bool> = pts.iter().map(|&p| surf.singular(p)).collect();
    if !singular.contains(&true) {
        let (uv, wind) = unroll(surf, pts);
        return Some(Unrolled {
            uv,
            world: pts.to_vec(),
            wind,
        });
    }
    // From the first point after a singular one.
    let start = (0..n).find(|&i| !singular[i] && singular[(i + n - 1) % n])?;
    let mean = pts
        .iter()
        .zip(&singular)
        .filter(|(_, s)| !**s)
        .map(|(&p, _)| surf.uv(p, None)[1])
        .sum::<f64>()
        / singular.iter().filter(|s| !**s).count() as f64;
    let mut uv: Vec<V2> = Vec::with_capacity(n + 4);
    let mut world: Vec<V3> = Vec::with_capacity(n + 4);
    let mut k = 0;
    while k < n {
        let i = (start + k) % n;
        if !singular[i] {
            uv.push(surf.uv(pts[i], uv.last().copied()));
            world.push(pts[i]);
            k += 1;
            continue;
        }
        let pole = surf.uv(pts[i], None)[1];
        while k < n && singular[(start + k) % n] {
            k += 1;
        }
        let from = uv.last()?[0];
        let to = if k < n {
            surf.uv(pts[(start + k) % n], None)[0]
        } else {
            uv[0][0]
        };
        let way = if (pole < mean) == left { 1.0 } else { -1.0 };
        let mut turn = ((to - from) * way).rem_euclid(TAU);
        if !(1e-6..=TAU - 1e-6).contains(&turn) {
            turn = TAU;
        }
        uv.push([from, pole]);
        uv.push([from + way * turn, pole]);
        world.extend([pts[i], pts[i]]);
    }
    let wind = winding(surf, &uv);
    Some(Unrolled { uv, world, wind })
}

/// The parameters' bounding box.
fn extent(uv: &[V2]) -> (V2, V2) {
    let mut lo = [f64::INFINITY; 2];
    let mut hi = [f64::NEG_INFINITY; 2];
    for p in uv {
        for k in 0..2 {
            lo[k] = lo[k].min(p[k]);
            hi[k] = hi[k].max(p[k]);
        }
    }
    (lo, hi)
}

/// `uv` moved by whole turns, in the parameters that wrap, to lie round
/// `target`.
fn near(uv: &mut [V2], target: V2, wraps: [bool; 2]) {
    let (lo, hi) = extent(uv);
    for k in 0..2 {
        if wraps[k] {
            let shift = TAU * (((target[k] - (lo[k] + hi[k]) / 2.0) / TAU).round());
            for p in uv.iter_mut() {
                p[k] += shift;
            }
        }
    }
}

/// A loop that winds once round parameter `c`, unrolled with `c` growing:
/// the loop reversed when it winds the other way.
fn rising(surf: &Surf, pts: &[V3], c: usize) -> Option<(Vec<V2>, Vec<V3>)> {
    let (uv, wind) = unroll(surf, pts);
    if wind[c] == 1 {
        return Some((uv, pts.to_vec()));
    }
    let back: Vec<V3> = pts.iter().rev().copied().collect();
    let (uv, wind) = unroll(surf, &back);
    (wind[c] == 1).then_some((uv, back))
}

/// The band between two loops that each wind once round parameter `c`: a
/// polygon that follows the lower loop once round, climbs the seam to the
/// upper one, and follows that back. The seam is at a point of the lower loop
/// that is in none of the angles `avoid` (the holes'), when there is one.
///
/// Where the other parameter comes round too (a torus), two such loops bound
/// either of two bands: the face is the one on the left of its loops, or on
/// their right when `left` is not set (ISO 10303-42, the bound orientation).
fn band(
    surf: &Surf,
    a: &[V3],
    b: &[V3],
    c: usize,
    left: bool,
    avoid: &[(f64, f64)],
) -> Option<Boundary> {
    let d = 1 - c;
    let ((a_uv, a_pts), (b_uv, b_pts)) = (rising(surf, a, c)?, rising(surf, b, c)?);
    let mean = |uv: &[V2]| uv.iter().map(|p| p[d]).sum::<f64>() / uv.len() as f64;
    let wraps = surf.wraps()[d];
    // Whether the face goes up in `d` from the loop: left of a loop that runs
    // with `u` is up in `v`, left of one that runs with `v` is down in `u`.
    let lower = |l: &[V3]| (unroll(surf, l).1[c] > 0) ^ !left ^ (c == 1);
    let (la, lb) = (lower(a), lower(b));
    // Loops that say the same of themselves are not believed.
    let a_low = if wraps && la != lb {
        la
    } else {
        mean(&a_uv) <= mean(&b_uv)
    };
    // The lower loop first.
    let ((mut lo_uv, mut lo_pts), (mut hi_uv, hi_pts)) = if a_low {
        ((a_uv, a_pts), (b_uv, b_pts))
    } else {
        ((b_uv, b_pts), (a_uv, a_pts))
    };
    let clear = |x: f64| {
        avoid
            .iter()
            .all(|&(lo, hi)| (x - lo).rem_euclid(TAU) > hi - lo)
    };
    if !avoid.is_empty()
        && let Some(k) = lo_uv.iter().position(|p| clear(p[c]))
        && k > 0
    {
        lo_pts.rotate_left(k);
        (lo_uv, lo_pts) = rising(surf, &lo_pts, c)?;
    }
    if wraps {
        // Up from the lower loop, less than a whole turn.
        let shift = TAU * ((mean(&hi_uv) - mean(&lo_uv)) / TAU).floor();
        for p in &mut hi_uv {
            p[d] -= shift;
        }
    }
    let start = lo_uv[0][c];
    // The upper loop with its parameter taken into one turn from `start`,
    // started where it wraps.
    let wrapped: Vec<f64> = hi_uv
        .iter()
        .map(|p| start + (p[c] - start).rem_euclid(TAU))
        .collect();
    let n = wrapped.len();
    let first = (0..n)
        .find(|&i| wrapped[i] < wrapped[(i + n - 1) % n])
        .unwrap_or(0);
    let order: Vec<usize> = (0..n).map(|k| (first + k) % n).collect();
    // Where the upper loop crosses the seam: between its last point before
    // the wrap and its first one after.
    let (last, next) = (order[n - 1], order[0]);
    let (cl, cn) = (wrapped[last], wrapped[next] + TAU);
    let t = if cn > cl {
        (start + TAU - cl) / (cn - cl)
    } else {
        0.0
    };
    let seam = hi_uv[last][d] + t * (hi_uv[next][d] - hi_uv[last][d]);
    let at = |cc: f64, dd: f64| -> V2 {
        let mut p = [0.0; 2];
        p[c] = cc;
        p[d] = dd;
        p
    };
    let mut out = Boundary::new();
    for (uv, w) in lo_uv.iter().zip(&lo_pts) {
        let i = out.push(*uv, *w);
        out.outer.push(i);
    }
    let end = at(start + TAU, lo_uv[0][d]);
    let i = out.push(end, lo_pts[0]);
    out.outer.push(i);
    let right = at(start + TAU, seam);
    let i = out.push(right, surf.eval(right[0], right[1]));
    out.outer.push(i);
    for &k in order.iter().rev() {
        let i = out.push(at(wrapped[k], hi_uv[k][d]), hi_pts[k]);
        out.outer.push(i);
    }
    let left = at(start, seam);
    let i = out.push(left, surf.eval(left[0], left[1]));
    out.outer.push(i);
    Some(out)
}

/// The area between a loop that winds once (`w`) round `u` and the singular
/// point on the side of the loop that the face is on.
fn cap(surf: &Surf, outer: &Unrolled, w: i64, left: bool) -> Option<Boundary> {
    // Seen from the face's side the loop runs one way round the axis; the
    // face is on its left.
    let up = (if left { w } else { -w }) > 0;
    let pole = surf.pole(up)?;
    let mut b = Boundary::new();
    let (u0, v0) = (outer.uv[0][0], outer.uv[0][1]);
    let u1 = u0 + TAU * w as f64;
    for (uv, p) in outer.uv.iter().zip(&outer.world) {
        let i = b.push(*uv, *p);
        b.outer.push(i);
    }
    let end = b.push([u1, v0], outer.world[0]);
    let pole_point = surf.eval(u0, pole);
    let (p1, p0) = (
        b.push([u1, pole], pole_point),
        b.push([u0, pole], pole_point),
    );
    b.outer.extend([end, p1, p0]);
    Some(b)
}

/// The loops that do not wind, added as holes turned into the turn of the
/// outer loop.
fn add_holes<'a>(surf: &Surf, b: &mut Boundary, holes: impl Iterator<Item = (&'a [V2], &'a [V3])>) {
    let (lo, hi) = extent(&b.uv);
    let centre = [(lo[0] + hi[0]) / 2.0, (lo[1] + hi[1]) / 2.0];
    for (uv, world) in holes {
        let mut uv = uv.to_vec();
        near(&mut uv, centre, surf.wraps());
        let ring: Vec<u32> = uv
            .iter()
            .zip(world)
            .map(|(uv, w)| b.push(*uv, *w))
            .collect();
        b.holes.push(ring);
    }
}

/// The boundary of a face on `surf` in its parameters. `left`: the face is
/// on the left of its outer loop in (u, v), which is the case when the face
/// faces the way the surface does. A loop that does not wind round the
/// surface bounds the area inside it; one that winds round a sphere once
/// (a cap) bounds the area between it and a pole. `None` for the rest.
///
/// With `any` (STEP), the loops come in no order, may go through singular
/// points, and two that wind may have holes between them. Without it (IFC)
/// the first loop is the outer one.
fn boundary(surf: &Surf, loops: &[Vec<V3>], left: bool, any: bool) -> Option<Boundary> {
    if any {
        return general_boundary(surf, loops, left);
    }
    let (outer_pts, hole_pts) = loops.split_first()?;
    let (outer_uv, wind) = unroll(surf, outer_pts);
    // Two loops that each wind once round the same parameter, without a
    // seam between them (as some writers leave a tube): the band between.
    if let [first, second] = loops {
        let (wa, wb) = (wind, unroll(surf, second).1);
        for c in 0..2 {
            let d = 1 - c;
            if surf.wraps()[c] && wa[c].abs() == 1 && wb[c].abs() == 1 && wa[d] == 0 && wb[d] == 0 {
                return band(surf, first, second, c, left, &[]);
            }
        }
    }
    let outer = Unrolled {
        uv: outer_uv,
        world: outer_pts.clone(),
        wind,
    };
    let mut b = match wind {
        [0, 0] => polygon(&outer),
        [w @ (-1 | 1), 0] if matches!(surf, Surf::Sphere { .. }) => cap(surf, &outer, w, left)?,
        _ => return None,
    };
    let mut holes = Vec::with_capacity(hole_pts.len());
    for h in hole_pts {
        let (uv, wind) = unroll(surf, h);
        if wind != [0, 0] {
            return None;
        }
        holes.push((uv, h));
    }
    add_holes(
        surf,
        &mut b,
        holes.iter().map(|(uv, w)| (uv.as_slice(), w.as_slice())),
    );
    Some(b)
}

fn polygon(l: &Unrolled) -> Boundary {
    let mut b = Boundary::new();
    for (uv, w) in l.uv.iter().zip(&l.world) {
        let i = b.push(*uv, *w);
        b.outer.push(i);
    }
    b
}

fn general_boundary(surf: &Surf, loops: &[Vec<V3>], left: bool) -> Option<Boundary> {
    let mut winding = Vec::new();
    let mut flat = Vec::new();
    for l in loops {
        let u = unroll_through_poles(surf, l, left)?;
        if u.wind == [0, 0] {
            flat.push(u);
        } else {
            winding.push((u, l));
        }
    }
    let angles = |c: usize| -> Vec<(f64, f64)> {
        flat.iter()
            .map(|h| {
                let (lo, hi) = extent(&h.uv);
                (lo[c], hi[c])
            })
            .collect()
    };
    let mut b = match winding.as_slice() {
        [] => {
            // The largest loop bounds the face, the others are its holes.
            let outer = (0..flat.len()).max_by(|&i, &j| {
                signed_area(&flat[i].uv)
                    .abs()
                    .total_cmp(&signed_area(&flat[j].uv).abs())
            })?;
            let outer = flat.swap_remove(outer);
            polygon(&outer)
        }
        [(l, _)] => {
            let [w @ (-1 | 1), 0] = l.wind else {
                return None;
            };
            cap(surf, l, w, left)?
        }
        [(a, a_pts), (b, b_pts)] => {
            let c = usize::from(a.wind[0] == 0);
            let d = 1 - c;
            if !(a.wind[c].abs() == 1 && b.wind[c].abs() == 1 && a.wind[d] == 0 && b.wind[d] == 0) {
                return None;
            }
            band(surf, a_pts, b_pts, c, left, &angles(c))?
        }
        _ => return None,
    };
    add_holes(
        surf,
        &mut b,
        flat.iter().map(|h| (h.uv.as_slice(), h.world.as_slice())),
    );
    Some(b)
}

/// The face that `loops` bound on `surf`, meshed facing the way the surface
/// does. See [`boundary`] for `left` and `any`.
pub(crate) fn surf_face(
    budget: &mut Budget,
    surf: &Surf,
    loops: &[Vec<V3>],
    left: bool,
    any: bool,
) -> Option<Mesh> {
    if any {
        // Finding a point's parameters walks a sampled profile.
        let per_point = match surf {
            Surf::Revolved { profile, .. } | Surf::Extruded { profile, .. } => {
                profile.points.len() / 64 + 1
            }
            _ => 0,
        };
        budget.charge(loops.iter().map(Vec::len).sum::<usize>() * per_point)?;
    }
    let b = boundary(surf, loops, left, any)?;
    let mut max_extent = surf.max_extent();
    // An angle is cut as finely as a circle is, or the long triangles
    // between a face's holes fold across the curve and shade as creases.
    if !matches!(surf, Surf::Extruded { .. }) {
        let step = 1.5 * TAU / SEGMENTS_PER_TURN;
        max_extent[0] = step;
        if matches!(surf, Surf::Sphere { .. } | Surf::Torus { .. }) {
            max_extent[1] = step;
        }
    }
    let tess = Tess {
        counts: &|extent| surf.counts(extent),
        max_extent,
    };
    tessellate(budget, b, &tess, &|u, v| Some(surf.eval(u, v)))
}

/// A surface of no boundary that closes on itself (a sphere, a torus), whole.
#[cfg_attr(not(feature = "step"), allow(dead_code))]
pub(crate) fn whole_surface(budget: &mut Budget, surf: &Surf) -> Option<Mesh> {
    let (lo, hi) = match surf {
        Surf::Sphere { .. } => ([0.0, -FRAC_PI_2], [TAU, FRAC_PI_2]),
        Surf::Torus { .. } => ([0.0, 0.0], [TAU, TAU]),
        Surf::Revolved { profile, .. }
            if profile.closed || (surf.pole(true).is_some() && surf.pole(false).is_some()) =>
        {
            ([0.0, 0.0], [TAU, TAU])
        }
        _ => return None,
    };
    let tess = Tess {
        counts: &|extent| surf.counts(extent),
        max_extent: surf.max_extent(),
    };
    grid(budget, lo, hi, &tess, &|u, v| Some(surf.eval(u, v)))
}

/// A face's polygon in parameter space as triangles on the surface
/// `eval` gives. A rectangle of parameters is a regular grid; any other
/// polygon is triangulated, and its triangles bisected across the side
/// that strays furthest from the surface (the midpoint of the chord
/// farther from the surface's point than a 32-chord circle's is) until
/// none does. The corners of the polygon keep their points in space,
/// the others are `eval` of their parameters.
fn tessellate(
    budget: &mut Budget,
    b: Boundary,
    tess: &Tess,
    eval: &dyn Fn(f64, f64) -> Option<V3>,
) -> Option<Mesh> {
    if let Some((lo, hi)) = rectangle(&b) {
        return grid(budget, lo, hi, tess, eval);
    }
    let mut first = triangulate(&b.uv, &b.outer, &b.holes);
    if first.is_empty() {
        return None;
    }
    // Towards Delaunay ones, `u` and `v` taken as long as they are on the
    // surface: long thin triangles fold across the curve.
    budget.charge(first.len())?;
    let flips = first.len() * 8;
    delaunay(&b.uv, &mut first, stretch(&b.uv, eval)?, flips);
    let (lo, hi) = world_extent(&b.world);
    // A side from a boundary point that lies off the surface stays off its
    // chord however short it is cut: a strayed side is one further than the
    // furthest such point, or splitting goes on up to the cap.
    budget.charge(b.uv.len())?;
    let eps =
        b.uv.iter()
            .zip(&b.world)
            .filter_map(|(u, w)| Some(len(sub(eval(u[0], u[1])?, *w))))
            .fold(len(sub(hi, lo)) * 1e-9, f64::max);
    let cap = MAX_FACE_TRIANGLES.min(budget.work).min(budget.ops / 8);
    let mut evals_left = budget.ops;
    let Boundary {
        mut uv, mut world, ..
    } = b;
    let mut leaves: Vec<[u32; 3]> = Vec::new();
    let mut stack: Vec<[u32; 3]> = first.into_iter().rev().collect();
    while let Some(t) = stack.pop() {
        // Past the budget the triangles stay as they are.
        if leaves.len() + stack.len() + 1 >= cap || evals_left < 3 {
            leaves.push(t);
            continue;
        }
        let side = |i: usize| (t[i], t[(i + 1) % 3]);
        // Sides longer than the extent are split, the longest first.
        let extents: Vec<f64> = (0..3)
            .map(|i| {
                let (a, b) = side(i);
                let (a, b) = (uv[a as usize], uv[b as usize]);
                ((a[0] - b[0]).abs() / tess.max_extent[0])
                    .max((a[1] - b[1]).abs() / tess.max_extent[1])
            })
            .collect();
        let longest = (0..3)
            .max_by(|&i, &j| extents[i].total_cmp(&extents[j]))
            .unwrap_or(0);
        let (k, mid_world, mid_uv) = if extents[longest] > 1.0 && extents[longest].is_finite() {
            let (a, b) = side(longest);
            let (a, b) = (uv[a as usize], uv[b as usize]);
            let mid = [(a[0] + b[0]) / 2.0, (a[1] + b[1]) / 2.0];
            evals_left -= 1;
            (longest, eval(mid[0], mid[1])?, mid)
        } else {
            // The side whose midpoint is furthest off its chord.
            let mut worst: Option<(usize, f64, V3, V2)> = None;
            for i in 0..3 {
                let (a, b) = side(i);
                let (ua, ub) = (uv[a as usize], uv[b as usize]);
                let mid = [(ua[0] + ub[0]) / 2.0, (ua[1] + ub[1]) / 2.0];
                let (pa, pb) = (world[a as usize], world[b as usize]);
                let on_surface = eval(mid[0], mid[1])?;
                evals_left -= 1;
                let chord = [
                    (pa[0] + pb[0]) / 2.0,
                    (pa[1] + pb[1]) / 2.0,
                    (pa[2] + pb[2]) / 2.0,
                ];
                let excess = len(sub(on_surface, chord)) - MAX_SAG * len(sub(pb, pa)) - eps;
                if excess > 0.0 && worst.is_none_or(|w| excess > w.1) {
                    worst = Some((i, excess, on_surface, mid));
                }
            }
            let Some((i, _, on_surface, mid)) = worst else {
                leaves.push(t);
                continue;
            };
            (i, on_surface, mid)
        };
        // The side from x to y is split, z is opposite.
        let (x, y, z) = (t[k], t[(k + 1) % 3], t[(k + 2) % 3]);
        let m = uv.len() as u32;
        uv.push(mid_uv);
        world.push(mid_world);
        stack.push([m, y, z]);
        stack.push([x, m, z]);
    }
    budget.charge(budget.ops - evals_left)?;
    Some(Mesh {
        p: world,
        t: leaves,
    })
}

/// The rectangle `lo`..`hi` of parameters as a regular grid.
fn grid(
    budget: &mut Budget,
    lo: V2,
    hi: V2,
    tess: &Tess,
    eval: &dyn Fn(f64, f64) -> Option<V3>,
) -> Option<Mesh> {
    let (nu, nv) = (tess.counts)([hi[0] - lo[0], hi[1] - lo[1]]);
    let (nu, nv) = (nu.max(1), nv.max(1));
    budget.item(nu.checked_mul(nv)?.checked_mul(2)?)?;
    budget.charge((nu + 1) * (nv + 1))?;
    let mut m = Mesh::default();
    for i in 0..=nu {
        let u = lo[0] + (hi[0] - lo[0]) * i as f64 / nu as f64;
        for k in 0..=nv {
            let v = lo[1] + (hi[1] - lo[1]) * k as f64 / nv as f64;
            m.p.push(eval(u, v)?);
        }
    }
    let stride = (nv + 1) as u32;
    for i in 0..nu as u32 {
        for k in 0..nv as u32 {
            let a = i * stride + k;
            m.t.push([a, a + stride, a + stride + 1]);
            m.t.push([a, a + stride + 1, a + 1]);
        }
    }
    Some(m)
}

/// The whole domain as a regular grid of points: four chords per
/// control point each way, at least 4 and at most 64.
pub(crate) fn whole_spline(budget: &mut Budget, s: &Spline) -> Option<Mesh> {
    let rectangle = Boundary {
        uv: vec![
            [s.u.0, s.v.0],
            [s.u.1, s.v.0],
            [s.u.1, s.v.1],
            [s.u.0, s.v.1],
        ],
        world: Vec::new(),
        outer: vec![0, 1, 2, 3],
        holes: Vec::new(),
    };
    spline_mesh(budget, s, rectangle)
}

/// A polygon of a B-spline surface's parameters as triangles.
fn spline_mesh(budget: &mut Budget, s: &Spline, b: Boundary) -> Option<Mesh> {
    let (su, sv) = (
        (s.nu_ctrl * 4).clamp(4, 64) as f64,
        (s.nv_ctrl * 4).clamp(4, 64) as f64,
    );
    let (du, dv) = (s.u.1 - s.u.0, s.v.1 - s.v.0);
    let counts = |e: V2| {
        let n = |chords: f64, share: f64| (chords * share).ceil().clamp(1.0, chords) as usize;
        (n(su, e[0] / du), n(sv, e[1] / dv))
    };
    // Past a control interval of parameters, a side is always split.
    let tess = Tess {
        counts: &counts,
        max_extent: [4.0 * du / su, 4.0 * dv / sv],
    };
    tessellate(budget, b, &tess, &|u, v| s.eval(u, v))
}

/// The face that `loops` bound on a B-spline surface: their points projected
/// on the surface give the polygon in its parameters. `None` when the loops
/// are not on the surface, or go round it where it is closed. With `any`
/// (STEP) the loop of the largest area is the outer one, without it the
/// first.
pub(crate) fn spline_face(
    budget: &mut Budget,
    s: &Spline,
    loops: &[Vec<V3>],
    any: bool,
) -> Option<Mesh> {
    match projected_boundary(budget, s, loops, any)? {
        Projected::Polygon(b) => spline_mesh(budget, s, b),
        Projected::Band(c, lower, upper) => spline_band(budget, s, c, lower, upper),
    }
}

/// A loop that goes once round a closed surface: its points' parameters,
/// rising in the closed one, and their positions.
type Loop = (Vec<V2>, Vec<V3>);

/// The boundary of a spline face in the surface's parameters.
enum Projected {
    Polygon(Boundary),
    /// The band between two loops that go round in parameter `c`, the lower
    /// one in the other parameter first.
    Band(usize, Loop, Loop),
}

/// A loop as a row of the band: its points from `start` to a period further,
/// in the order of parameter `c`. `None` when it turns back.
fn row((uv, world): &Loop, c: usize, start: f64, period: f64) -> Option<Loop> {
    let slack = 1e-3 * period;
    if uv.windows(2).any(|w| w[1][c] < w[0][c] - slack) {
        return None;
    }
    let mut pts: Vec<(V2, V3)> = uv
        .iter()
        .zip(world)
        .map(|(uv, w)| {
            let mut uv = *uv;
            uv[c] = start + (uv[c] - start).rem_euclid(period);
            (uv, *w)
        })
        .collect();
    pts.sort_by(|a, b| a.0[c].total_cmp(&b.0[c]));
    let (mut again, w) = *pts.first()?;
    again[c] += period;
    pts.push((again, w));
    Some(pts.into_iter().unzip())
}

/// The other parameter of a row at `at`, between its points or, before the
/// first one, between the last one of the turn before and the first.
fn height(uv: &[V2], c: usize, at: f64, period: f64) -> f64 {
    let d = 1 - c;
    let n = uv.len() - 1;
    let k = uv.partition_point(|p| p[c] <= at);
    let (a, b) = if k == 0 {
        let mut before = uv[n - 1];
        before[c] -= period;
        (before, uv[0])
    } else {
        (uv[k - 1], uv[k.min(n)])
    };
    let t = if b[c] > a[c] {
        ((at - a[c]) / (b[c] - a[c])).clamp(0.0, 1.0)
    } else {
        0.0
    };
    a[d] + t * (b[d] - a[d])
}

/// The band between two loops round a closed surface, as rows of points from
/// one to the other: the loops' own points, then even ones between, joined
/// row to row. Cutting the band open and triangulating it instead makes
/// slivers from side to side that no amount of bisecting closes up.
fn spline_band(
    budget: &mut Budget,
    s: &Spline,
    c: usize,
    lower: Loop,
    upper: Loop,
) -> Option<Mesh> {
    let d = 1 - c;
    let ranges = [s.u, s.v];
    let period = ranges[c].1 - ranges[c].0;
    let samples = [s.nu_ctrl, s.nv_ctrl].map(|n| (n * 4).clamp(4, 64));
    let start = lower.0.first()?[c];
    let lower = row(&lower, c, start, period)?;
    let upper = row(&upper, c, start, period)?;
    let columns = samples[c];
    let ends: Vec<(f64, f64)> = (0..=columns)
        .map(|i| {
            let at = start + period * i as f64 / columns as f64;
            (
                height(&lower.0, c, at, period),
                height(&upper.0, c, at, period),
            )
        })
        .collect();
    let span = ends.iter().map(|(lo, hi)| hi - lo).fold(0.0, f64::max);
    if ends.iter().any(|(lo, hi)| hi < lo) || span <= 0.0 {
        return None;
    }
    let share = span / (ranges[d].1 - ranges[d].0);
    let rows = ((share * samples[d] as f64).ceil() as usize).clamp(1, samples[d]);
    budget.item(2 * rows * columns + lower.0.len() + upper.0.len())?;

    let mut mesh = Mesh::default();
    let add = |mesh: &mut Mesh, (uv, world): Loop| -> Vec<(f64, u32)> {
        let base = mesh.p.len() as u32;
        mesh.p.extend(world);
        uv.iter().map(|p| p[c]).zip(base..).collect()
    };
    let mut below = add(&mut mesh, lower);
    let mut joined = Vec::with_capacity(rows);
    for j in 1..rows {
        let mut row = Vec::with_capacity(columns + 1);
        for (i, (lo, hi)) in ends.iter().enumerate() {
            // The last column is the first one a turn on, to the bit.
            let at = start + period * (i % columns) as f64 / columns as f64;
            let mut uv = [at; 2];
            uv[d] = lo + (hi - lo) * j as f64 / rows as f64;
            row.push((
                start + period * i as f64 / columns as f64,
                mesh.p.len() as u32,
            ));
            mesh.p.push(s.eval(uv[0], uv[1])?);
        }
        joined.push(row);
    }
    joined.push(add(&mut mesh, upper));
    for above in joined {
        let (mut i, mut k) = (0, 0);
        while i + 1 < below.len() || k + 1 < above.len() {
            let along =
                k + 1 == above.len() || (i + 1 < below.len() && below[i + 1].0 <= above[k + 1].0);
            let mut t = if along {
                i += 1;
                [below[i - 1].1, below[i].1, above[k].1]
            } else {
                k += 1;
                [below[i].1, above[k].1, above[k - 1].1]
            };
            // Counter-clockwise in `(u, v)`, so facing as the surface does.
            if c == 1 {
                t.swap(1, 2);
            }
            mesh.t.push(t);
        }
        below = above;
    }
    Some(mesh)
}

/// The loops, their points projected on the surface.
fn projected_boundary(
    budget: &mut Budget,
    s: &Spline,
    loops: &[Vec<V3>],
    any: bool,
) -> Option<Projected> {
    let total: usize = loops.iter().map(Vec::len).sum();
    if total > MAX_PROJECTED {
        return None;
    }
    // The points of a coarse grid start each search.
    // As fine as the surface has detail, or a search starts beside another
    // fold of it and ends there.
    let steps = |ctrl: usize| (ctrl * 2).clamp(SEARCH_GRID, 16 * SEARCH_GRID);
    let (nu, nv) = (steps(s.nu_ctrl), steps(s.nv_ctrl));
    budget.charge((nu + 1) * (nv + 1))?;
    let mut grid: Vec<(f64, f64, V3)> = Vec::new();
    for i in 0..=nu {
        for k in 0..=nv {
            let u = s.u.0 + (s.u.1 - s.u.0) * i as f64 / nu as f64;
            let v = s.v.0 + (s.v.1 - s.v.0) * k as f64 / nv as f64;
            grid.push((u, v, s.eval(u, v)?));
        }
    }
    let (lo, hi) = grid.iter().fold(
        ([f64::INFINITY; 3], [f64::NEG_INFINITY; 3]),
        |(mut lo, mut hi), g| {
            for k in 0..3 {
                lo[k] = lo[k].min(g.2[k]);
                hi[k] = hi[k].max(g.2[k]);
            }
            (lo, hi)
        },
    );
    // A boundary point is on the surface. A tenth of them may be off it
    // by a few percent of its size (a vertex that is not quite where
    // its edge ends); more, or any further, and the bounds are of
    // another surface.
    let size = len(sub(hi, lo)).max(1e-9);
    let (close, far) = (size * 1e-3, size * 5e-2);
    let mut off = 0usize;
    let mut b = Boundary::new();
    let mut evals = 0usize;
    let periods = [s.u.1 - s.u.0, s.v.1 - s.v.0];
    let mut rings: Vec<(Vec<u32>, f64)> = Vec::with_capacity(loops.len());
    // The loops that go once round the surface, and the direction each goes
    // round, turned to rise in it.
    let mut round: Vec<(usize, Loop)> = Vec::new();
    for l in loops {
        let mut found: Vec<(V2, V3)> = Vec::with_capacity(l.len());
        for &q in l {
            let (u, v, d) = s.nearest(q, &grid, &mut evals)?;
            if d > far {
                return None;
            }
            off += usize::from(d > close);
            found.push(([u, v], q));
        }
        let tips = split_poles(s, &mut found, size * 1e-6, &mut evals)?;
        let (mut uv, world): (Vec<V2>, Vec<V3>) = found.into_iter().unzip();
        // On a surface that closes on itself a point is at either end of
        // it: the one next to the point before.
        for i in 1..uv.len() {
            for k in 0..2 {
                if s.closed[k] && !tips.contains(&i) {
                    uv[i][k] -= periods[k] * ((uv[i][k] - uv[i - 1][k]) / periods[k]).round();
                }
            }
        }
        let (first, last) = (uv[0], uv[uv.len() - 1]);
        // A loop through a tip does not go round: the side it has there may
        // be of any length.
        let turns: [f64; 2] = std::array::from_fn(|k| {
            if s.closed[k] && tips.is_empty() {
                ((last[k] - first[k]) / periods[k]).round()
            } else {
                0.0
            }
        });
        if turns != [0.0; 2] {
            // Once round one direction, the other one open.
            let k = usize::from(turns[0] == 0.0);
            if turns[k].abs() != 1.0 || turns[1 - k] != 0.0 || s.closed[1 - k] {
                return None;
            }
            let mut world = world;
            if turns[k] < 0.0 {
                uv.reverse();
                world.reverse();
            }
            round.push((k, (uv, world)));
            continue;
        }
        // Sampled finely along curves: the points that keep the shape
        // to a thousandth of the loop's size are enough.
        let (lo, hi) = extent(&uv);
        let tol = 1e-3 * (hi[0] - lo[0]).max(hi[1] - lo[1]);
        let keep = simplify(&uv, tol);
        let ring: Vec<u32> = keep.iter().map(|&i| b.push(uv[i], world[i])).collect();
        rings.push((ring, signed_area(&uv).abs()));
    }
    if any {
        rings.sort_by(|a, b| b.1.total_cmp(&a.1));
    }
    budget.charge(evals)?;
    if off * 10 > total {
        return None;
    }
    let mut rings = rings.into_iter().map(|(ring, _)| ring);
    if round.is_empty() {
        b.outer = rings.next()?;
        b.holes = rings.collect();
        return Some(Projected::Polygon(b));
    }
    // Two loops round the same way bound a band. Holes in one are not cut.
    let Ok([(c, one), (c2, two)]) = <[(usize, Loop); 2]>::try_from(round) else {
        return None;
    };
    if c2 != c || rings.next().is_some() {
        return None;
    }
    let mean = |l: &Loop| l.0.iter().map(|p| p[1 - c]).sum::<f64>() / l.0.len() as f64;
    Some(if mean(&one) <= mean(&two) {
        Projected::Band(c, one, two)
    } else {
        Projected::Band(c, two, one)
    })
}

/// A point where the surface comes together, as at the tip of a cone, has
/// every value of one parameter: it is put in twice, with the value of the
/// point before it and that of the point after. Returns where the second of
/// each pair is: the way from the first to it is not a way on the surface.
fn split_poles(
    s: &Spline,
    loop_: &mut Vec<(V2, V3)>,
    near: f64,
    evals: &mut usize,
) -> Option<Vec<usize>> {
    let mut seconds = Vec::new();
    for k in 0..2 {
        if !s.closed[k] {
            continue;
        }
        let period = [s.u.1 - s.u.0, s.v.1 - s.v.0][k];
        let n = loop_.len();
        let mut pole = vec![false; n];
        for (i, (uv, _)) in loop_.iter().enumerate() {
            let at = |turn: f64| {
                let mut q = *uv;
                q[k] += turn * period;
                s.eval(q[0], q[1])
            };
            *evals += 3;
            let p = at(0.0)?;
            pole[i] = len(sub(at(1.0 / 3.0)?, p)) <= near && len(sub(at(2.0 / 3.0)?, p)) <= near;
        }
        if !pole.contains(&true) || pole.iter().all(|&p| p) {
            continue;
        }
        let old = std::mem::take(loop_);
        for (i, &(uv, p)) in old.iter().enumerate() {
            if !pole[i] {
                loop_.push((uv, p));
                continue;
            }
            for step in [n - 1, 1] {
                let next = (1..n).map(|j| (i + j * step) % n).find(|&j| !pole[j])?;
                let mut q = uv;
                q[k] = old[next].0[k];
                if step == 1 {
                    seconds.push(loop_.len());
                }
                loop_.push((q, p));
            }
        }
    }
    // Start after a tip, so that the side there is the one that closes the
    // loop.
    if let Some(&start) = seconds.first() {
        let n = loop_.len();
        loop_.rotate_left(start);
        for i in &mut seconds {
            *i = (*i + n - start) % n;
        }
    }
    Some(seconds)
}

/// The surface `profile` sweeps along `dir`.
#[cfg_attr(not(feature = "step"), allow(dead_code))]
pub(crate) fn extruded(profile: Vec<V3>, dir: V3) -> Option<Surf> {
    Some(Surf::Extruded {
        profile: Profile::new(profile)?,
        dir: unit(dir)?,
    })
}

#[cfg(test)]
mod tests {
    use super::super::math::cross;
    use super::*;

    /// The angle is brought next to the previous one by whole turns, however
    /// far apart they are: adding a turn at a time took a billion steps for
    /// a polyline wound a billion times.
    #[test]
    fn an_angle_is_unrolled_in_one_step_however_far_the_previous_one_is() {
        use std::f64::consts::PI;
        assert!((continuous(0.5, 0.5) - 0.5).abs() < 1e-12);
        assert!((continuous(3.0, -3.0) - (3.0 - TAU)).abs() < 1e-12);
        assert!((continuous(-3.0, 3.0) - (-3.0 + TAU)).abs() < 1e-12);
        for prev in [0.0, 7.0, -40.0, 1.0e6, -1.0e12] {
            for a in [-PI, -1.0, 0.0, 2.5, PI] {
                let c = continuous(a, prev);
                assert!((c - prev).abs() <= PI + 1e-6, "{a} next to {prev} gave {c}");
                let turns = (c - a) / TAU;
                assert!((turns - turns.round()).abs() < 1e-3, "{a} became {c}");
            }
        }
    }

    fn sphere() -> Surf {
        Surf::Sphere {
            pos: Xf::IDENTITY,
            inv: Xf::IDENTITY,
            r: 2.0,
        }
    }

    /// A circle of latitude `v`, counter-clockwise seen from +z.
    fn latitude(v: f64, n: usize) -> Vec<V3> {
        (0..n)
            .map(|k| sphere().eval(TAU * k as f64 / n as f64, v))
            .collect()
    }

    #[test]
    fn a_point_on_a_surface_goes_to_its_parameters_and_back() {
        let s = sphere();
        let p = s.eval(1.0, 0.5);
        let [u, v] = s.uv(p, None);
        assert!((u - 1.0).abs() < 1e-12 && (v - 0.5).abs() < 1e-12);
        let t = Surf::Torus {
            pos: Xf::IDENTITY,
            inv: Xf::IDENTITY,
            big: 3.0,
            small: 1.0,
        };
        let p = t.eval(-2.0, 2.5);
        let [u, v] = t.uv(p, None);
        assert!((u + 2.0).abs() < 1e-12 && (v - 2.5).abs() < 1e-12);
        // The poles are exact.
        assert_eq!(s.eval(0.3, FRAC_PI_2), [0.0, 0.0, 2.0]);
    }

    #[test]
    fn a_loop_round_a_pole_winds_once_and_the_face_is_on_its_left() {
        let s = sphere();
        let ring = latitude(1.0, 16);
        let (_, wind) = unroll(&s, &ring);
        assert_eq!(wind, [1, 0]);
        // Left of a loop that runs counter-clockwise seen from +z is the
        // north cap; the other way round, the south one.
        let of = |left| boundary(&s, std::slice::from_ref(&ring), left, false).unwrap();
        assert!(of(true).uv.iter().any(|p| (p[1] - FRAC_PI_2).abs() < 1e-12));
        assert!(
            of(false)
                .uv
                .iter()
                .any(|p| (p[1] + FRAC_PI_2).abs() < 1e-12)
        );
        // Reversed, the loop winds the other way.
        let mut back = ring;
        back.reverse();
        let (_, wind) = unroll(&s, &back);
        assert_eq!(wind, [-1, 0]);
    }

    #[test]
    fn a_small_loop_that_does_not_wind_bounds_the_area_inside_it() {
        let s = sphere();
        // A square of latitude and longitude around (1, 0.2).
        let pts: Vec<V3> = [(0.9, 0.1), (1.1, 0.1), (1.1, 0.3), (0.9, 0.3)]
            .iter()
            .map(|&(u, v)| s.eval(u, v))
            .collect();
        let b = boundary(&s, &[pts], true, false).unwrap();
        assert_eq!(b.outer.len(), 4);
        assert!(boundary(&s, &[], true, false).is_none());
    }

    #[test]
    fn a_loop_that_winds_twice_is_not_a_face_here() {
        let s = sphere();
        let mut ring = latitude(0.5, 8);
        ring.extend(latitude(0.5, 8));
        assert!(boundary(&s, &[ring], true, false).is_none());
    }

    fn area(m: &Mesh) -> f64 {
        m.t.iter()
            .map(|t| {
                let p = t.map(|i| m.p[i as usize]);
                len(cross(sub(p[1], p[0]), sub(p[2], p[0]))) / 2.0
            })
            .sum()
    }

    #[test]
    fn a_boundary_off_its_surface_does_not_split_without_end() {
        let s = Surf::Cylinder {
            pos: Xf::IDENTITY,
            inv: Xf::IDENTITY,
            r: 10.0,
        };
        // A triangle of parameters, its points 1% outside the cylinder.
        let corners = [[0.0, 0.0], [1.0, 0.0], [0.5, 8.0]];
        let ring: Vec<V3> = (0..3)
            .flat_map(|i| {
                let (a, b) = (corners[i], corners[(i + 1) % 3]);
                (0..8).map(move |k| {
                    let f = f64::from(k) / 8.0;
                    [a[0] + f * (b[0] - a[0]), a[1] + f * (b[1] - a[1])]
                })
            })
            .map(|[u, v]: V2| [10.1 * u.cos(), 10.1 * u.sin(), v])
            .collect();
        let mut budget = Budget::new(10_000, 1_000_000);
        let m = surf_face(&mut budget, &s, &[ring], true, true).unwrap();
        assert!(m.t.len() < 1000, "{}", m.t.len());
        assert!((area(&m) - 40.0).abs() < 1.0, "{}", area(&m));
    }

    #[test]
    fn a_boundary_is_found_on_a_surface_that_folds_back_near_itself() {
        // Three turns of a spiral band, half a unit apart.
        let rows: Vec<Vec<V3>> = (0..100)
            .map(|i| {
                let a = 3.0 * TAU * f64::from(i) / 99.0;
                let r = 10.0 + 0.5 * a / TAU;
                vec![
                    [r * a.cos(), r * a.sin(), 0.0],
                    [r * a.cos(), r * a.sin(), 1.0],
                ]
            })
            .collect();
        let mut ku = vec![0.0];
        ku.extend((0..100).map(f64::from));
        ku.push(99.0);
        let s = Spline::new(1, 1, &rows, ku, vec![0., 0., 1., 1.], None).unwrap();
        let ring: Vec<V3> = (0..=40)
            .map(|k| (20.3 + f64::from(k) * 0.7, 0.0))
            .chain((0..=40).map(|k| (48.3 - f64::from(k) * 0.7, 1.0)))
            .map(|(u, v)| s.eval(u, v).unwrap())
            .collect();
        let mut budget = Budget::new(10_000, 1_000_000);
        let m = spline_face(&mut budget, &s, &[ring], true).expect("on the surface");
        // 28 of the 99 steps of the spiral, at a radius of about 10.5.
        let want = 28.0 / 99.0 * 3.0 * TAU * 10.5;
        assert!((area(&m) / want - 1.0).abs() < 0.03, "{} {want}", area(&m));
    }

    /// A prism of 32 sides and radius 10 as a spline: from ring `a` to ring
    /// `b`, `turned` to run round in `u` and not in `v`.
    fn prism(a: (f64, f64), b: (f64, f64), turned: bool) -> Spline {
        let ring = |(z, r): (f64, f64)| -> Vec<V3> {
            (0..=32)
                .map(|k| {
                    let t = TAU * f64::from(k % 32) / 32.0;
                    [r * t.cos(), r * t.sin(), z]
                })
                .collect()
        };
        let mut rows = vec![ring(a), ring(b)];
        if turned {
            rows = (0..33).map(|k| vec![rows[0][k], rows[1][k]]).collect();
        }
        let mut long = vec![0.0];
        long.extend((0..=32).map(f64::from));
        long.push(32.0);
        let short = vec![0.0, 0.0, 1.0, 1.0];
        let (ku, kv) = if turned { (long, short) } else { (short, long) };
        Spline::new(1, 1, &rows, ku, kv, None).unwrap()
    }

    /// Whether each triangle faces as the surface does: out of the axis when
    /// `turned`, into it when not.
    fn faces_as_the_surface(m: &Mesh, turned: bool) -> bool {
        m.t.iter().all(|t| {
            let p = t.map(|i| m.p[i as usize]);
            let n = cross(sub(p[1], p[0]), sub(p[2], p[0]));
            let out = [
                p[0][0] + p[1][0] + p[2][0],
                p[0][1] + p[1][1] + p[2][1],
                0.0,
            ];
            (dot(n, out) > 0.0) == turned || len(n) < 1e-9
        })
    }

    #[test]
    fn two_loops_round_a_closed_spline_surface_bound_a_band() {
        for turned in [false, true] {
            let s = prism((0.0, 10.0), (10.0, 10.0), turned);
            let at = |angle: f64, z: f64| {
                let (u, v) = if turned { (angle, z) } else { (z, angle) };
                s.eval(u, v).unwrap()
            };
            // A wavy loop at z = 2 and a level one at z = 8, the other way
            // round, neither starting at the seam.
            let low: Vec<V3> = (0..400)
                .map(|k| {
                    let a = (7.5 + 32.0 * f64::from(k) / 400.0) % 32.0;
                    at(a, 0.2 + 0.1 * (TAU * 3.0 * a / 32.0).sin())
                })
                .collect();
            let high: Vec<V3> = (0..64)
                .rev()
                .map(|k| at((20.25 + f64::from(k) / 2.0) % 32.0, 0.8))
                .collect();
            let mut budget = Budget::new(10_000, 1_000_000);
            let m = spline_face(&mut budget, &s, &[high, low], true).expect("a band");
            let around = 64.0 * 10.0 * (TAU / 64.0).sin();
            assert!(
                (area(&m) / (around * 6.0) - 1.0).abs() < 0.01,
                "{}",
                area(&m)
            );
            assert!(m.t.len() < 2000, "{}", m.t.len());
            assert!(faces_as_the_surface(&m, turned), "{turned}");
        }
    }

    #[test]
    fn a_loop_through_the_tip_of_a_spline_cone_bounds_what_it_goes_round() {
        for turned in [false, true] {
            let s = prism((0.0, 0.0), (10.0, 10.0), turned);
            let at = |angle: f64, along: f64| {
                let (u, v) = if turned {
                    (angle, along)
                } else {
                    (along, angle)
                };
                s.eval(u, v).unwrap()
            };
            // Half the cone: the tip, down the seam, half way round.
            let mut ring = vec![at(0.0, 0.0)];
            ring.extend((0..=32).map(|k| at(f64::from(k) / 2.0, 1.0)));
            let mut budget = Budget::new(10_000, 1_000_000);
            let m = spline_face(&mut budget, &s, &[ring], true).expect("half the cone");
            let side = 20.0 * (TAU / 64.0).sin();
            let slant = (100.0 + (10.0 * (TAU / 64.0).cos()).powi(2)).sqrt();
            let half = 16.0 * side * slant / 2.0;
            assert!((area(&m) / half - 1.0).abs() < 0.01, "{} {half}", area(&m));
        }
    }

    #[test]
    fn two_circles_of_a_torus_bound_the_band_their_direction_says() {
        let s = Surf::Torus {
            pos: Xf::IDENTITY,
            inv: Xf::IDENTITY,
            big: 3.0,
            small: 1.0,
        };
        let circle = |v: f64, way: f64| -> Vec<V3> {
            (0..32)
                .map(|k| s.eval(way * TAU * f64::from(k) / 32.0, v))
                .collect()
        };
        // Between `a` and `b` in v.
        let band = |a: f64, b: f64| TAU * (3.0 * (b - a) + b.sin() - a.sin());
        for any in [false, true] {
            for (way, want) in [(1.0, band(0.0, FRAC_PI_2)), (-1.0, band(FRAC_PI_2, TAU))] {
                let loops = [circle(0.0, way), circle(FRAC_PI_2, -way)];
                let mut budget = Budget::new(10_000, 1_000_000);
                let m = surf_face(&mut budget, &s, &loops, true, any).unwrap();
                assert!((area(&m) / want - 1.0).abs() < 0.02, "{} {want}", area(&m));
            }
        }
    }

    #[test]
    fn the_cross_product_of_the_parameter_derivatives_points_outwards() {
        // Counter-clockwise in (u, v) must be outward for the meshes to be.
        let eps = 1e-6;
        let c = cross_at(&sphere(), 0.7, 0.4, eps);
        let p = sphere().eval(0.7, 0.4);
        assert!(dot(c, p) > 0.0);
        let t = Surf::Torus {
            pos: Xf::IDENTITY,
            inv: Xf::IDENTITY,
            big: 3.0,
            small: 1.0,
        };
        let c = cross_at(&t, 0.7, 2.0, eps);
        let centre = [3.0 * 0.7f64.cos(), 3.0 * 0.7f64.sin(), 0.0];
        assert!(dot(c, sub(t.eval(0.7, 2.0), centre)) > 0.0);
    }

    fn cross_at(s: &Surf, u: f64, v: f64, eps: f64) -> V3 {
        let p = s.eval(u, v);
        cross(sub(s.eval(u + eps, v), p), sub(s.eval(u, v + eps), p))
    }
}
