//! Boundary representation: the geometry the IFC and STEP readers share.
//! Meshes in `f64`, curves sampled into polylines, polygons with holes
//! triangulated, and faces on curved surfaces meshed in the surface's
//! parameters.

// IFC uses what STEP does not.
#![cfg_attr(not(feature = "ifc"), allow(dead_code))]

use std::f64::consts::TAU;

pub(crate) mod faces;
pub(crate) mod math;
pub(crate) mod spline;
pub(crate) mod triangulate;

use self::math::{V3, Xf, cross, dot, len, sub};

pub(crate) use self::math::first_proj_axis;

/// RGBA in 0..1.
pub(crate) type Color = [f32; 4];

/// Chords per full turn of a circle.
pub const SEGMENTS_PER_TURN: f64 = 32.0;

/// Chords for an arc of `sweep` radians.
/// At least four for any visible arc: a shallow arc of a large radius (a
/// curved curtain wall) would otherwise be one straight chord.
pub fn segments(sweep: f64) -> usize {
    let min = if sweep.abs() > 0.05 { 4.0 } else { 1.0 };
    ((sweep.abs() / TAU) * SEGMENTS_PER_TURN)
        .ceil()
        .clamp(min, 4.0 * SEGMENTS_PER_TURN) as usize
}

/// Most triangles one swept, sampled or gridded item may have before it is
/// made.
const MAX_ITEM_TRIANGLES: usize = 4_000_000;
/// Most surface and curve evaluations in one file (about 500 operations
/// each).
const MAX_OPS: usize = 20_000_000;

/// What a reader may still do while it makes triangles.
pub(crate) struct Budget {
    /// Triangles still allowed to be made, intermediate ones included.
    pub work: usize,
    /// Surface and curve evaluations still allowed, for the work that
    /// triangles do not count: projecting boundary points on a surface,
    /// sampling curves for a station.
    pub ops: usize,
}

impl Budget {
    /// `work` triangles, and evaluations for a file of `instances` records.
    pub fn new(instances: usize, work: usize) -> Self {
        Budget {
            work,
            ops: instances
                .saturating_add(64)
                .saturating_mul(256)
                .min(MAX_OPS),
        }
    }

    /// Takes `n` evaluations from the evaluation budget.
    pub fn charge(&mut self, n: usize) -> Option<()> {
        self.ops = self.ops.checked_sub(n)?;
        Some(())
    }

    /// Takes `n` triangles from the work budget.
    pub fn spend(&mut self, n: usize) -> Option<()> {
        self.work = self.work.checked_sub(n)?;
        Some(())
    }

    /// Whether an item of `n` triangles may be made.
    pub fn item(&self, n: usize) -> Option<()> {
        (n <= MAX_ITEM_TRIANGLES && n <= self.work).then_some(())
    }
}

/// Triangles in `f64`, in some coordinate system.
#[derive(Debug, Clone, Default)]
pub(crate) struct Mesh {
    pub p: Vec<V3>,
    pub t: Vec<[u32; 3]>,
}

impl Mesh {
    pub fn transform(&mut self, x: &Xf) {
        for p in &mut self.p {
            *p = x.point(*p);
        }
        if x.det() < 0.0 {
            for t in &mut self.t {
                t.swap(1, 2);
            }
        }
    }

    /// The triangles `t` of `list`, with the points of it they use when those
    /// are not most of it.
    pub fn of(list: &[V3], mut t: Vec<[u32; 3]>) -> Mesh {
        if t.len().saturating_mul(3) >= list.len() {
            return Mesh {
                p: list.to_vec(),
                t,
            };
        }
        let mut p = Vec::new();
        let mut at = std::collections::HashMap::new();
        for i in t.as_flattened_mut() {
            let from = *i;
            *i = *at.entry(from).or_insert_with(|| {
                p.push(list[from as usize]);
                (p.len() - 1) as u32
            });
        }
        Mesh { p, t }
    }

    pub fn append(&mut self, o: &Mesh) {
        let base = self.p.len() as u32;
        self.p.extend_from_slice(&o.p);
        self.t
            .extend(o.t.iter().map(|t| [t[0] + base, t[1] + base, t[2] + base]));
    }

    /// Six times the signed volume (divergence theorem).
    pub fn volume6(&self) -> f64 {
        self.t
            .iter()
            .map(|t| {
                let (a, b, c) = (
                    self.p[t[0] as usize],
                    self.p[t[1] as usize],
                    self.p[t[2] as usize],
                );
                dot(a, cross(b, c))
            })
            .sum()
    }

    /// Turns a closed mesh outward (positive volume).
    pub fn orient_outward(&mut self) {
        if self.volume6() < 0.0 {
            for t in &mut self.t {
                t.swap(1, 2);
            }
        }
    }

    /// Whether the mesh has triangles and every edge of it is on exactly two,
    /// which is what a solid is.
    pub fn is_closed(&self) -> bool {
        let mut edges: std::collections::HashMap<(u32, u32), u8> =
            std::collections::HashMap::with_capacity(self.t.len() * 3 / 2 + 1);
        for t in &self.t {
            for k in 0..3 {
                let (a, b) = (t[k], t[(k + 1) % 3]);
                let n = edges.entry((a.min(b), a.max(b))).or_insert(0);
                *n = n.saturating_add(1);
            }
        }
        !edges.is_empty() && edges.values().all(|&n| n == 2)
    }

    /// Makes the triangles that share edges face the same way round, as the
    /// faces of a shell written by a careless exporter do not, and then
    /// turns every closed piece outward. A piece that is not closed keeps the
    /// way its first triangle faces. Edges shared by other than two
    /// triangles join nothing.
    pub fn orient_consistently(&mut self) {
        let n = self.t.len();
        // Points at one place are one point: some writers give each face
        // its own.
        let mut first = std::collections::HashMap::with_capacity(self.p.len());
        let at: Vec<u32> = (0u32..)
            .zip(&self.p)
            .map(|(i, p)| *first.entry(p.map(f64::to_bits)).or_insert(i))
            .collect();
        // Edge (low, high) -> the triangles on it and whether each runs it
        // low to high.
        let mut edges: std::collections::HashMap<(u32, u32), Vec<(u32, bool)>> =
            std::collections::HashMap::with_capacity(n * 3 / 2 + 1);
        for (i, t) in self.t.iter().enumerate() {
            for k in 0..3 {
                let (a, b) = (at[t[k] as usize], at[t[(k + 1) % 3] as usize]);
                if a != b {
                    edges
                        .entry((a.min(b), a.max(b)))
                        .or_default()
                        .push((i as u32, a < b));
                }
            }
        }
        // Per triangle: the neighbours across its edges, with whether they
        // must be turned when it is not.
        let mut next: Vec<Vec<(u32, bool)>> = vec![Vec::new(); n];
        let mut open = vec![false; n];
        for users in edges.values() {
            if let [(a, da), (b, db)] = users[..] {
                // Two triangles agree when they run their edge in opposite ways.
                let opposite = da != db;
                next[a as usize].push((b, !opposite));
                next[b as usize].push((a, !opposite));
            } else {
                for &(i, _) in users {
                    open[i as usize] = true;
                }
            }
        }
        let mut turn = vec![None::<bool>; n];
        let mut stack = Vec::new();
        for seed in 0..n {
            if turn[seed].is_some() {
                continue;
            }
            turn[seed] = Some(false);
            let mut members = vec![seed];
            stack.push(seed);
            while let Some(i) = stack.pop() {
                let here = turn[i].unwrap_or(false);
                for &(j, flips) in &next[i] {
                    let j = j as usize;
                    if turn[j].is_none() {
                        turn[j] = Some(here != flips);
                        members.push(j);
                        stack.push(j);
                    }
                }
            }
            // A closed piece faces outward: six times its volume is positive.
            let closed = members.iter().all(|&i| !open[i]);
            if closed {
                let volume: f64 = members
                    .iter()
                    .map(|&i| {
                        let t = self.t[i];
                        let (a, b, c) = (
                            self.p[t[0] as usize],
                            self.p[t[1] as usize],
                            self.p[t[2] as usize],
                        );
                        let v = dot(a, cross(b, c));
                        if turn[i] == Some(true) { -v } else { v }
                    })
                    .sum();
                if volume < 0.0 {
                    for &i in &members {
                        turn[i] = turn[i].map(|x| !x);
                    }
                }
            }
        }
        for (t, turn) in self.t.iter_mut().zip(&turn) {
            if *turn == Some(true) {
                t.swap(1, 2);
            }
        }
    }

    pub fn bounds(&self) -> Option<(V3, V3)> {
        let mut lo = [f64::INFINITY; 3];
        let mut hi = [f64::NEG_INFINITY; 3];
        for p in &self.p {
            for k in 0..3 {
                lo[k] = lo[k].min(p[k]);
                hi[k] = hi[k].max(p[k]);
            }
        }
        (lo[0] <= hi[0]).then_some((lo, hi))
    }
}

/// A coloured mesh, closed (a solid) or not.
#[derive(Debug, Clone)]
pub(crate) struct Piece {
    pub color: Option<Color>,
    pub mesh: Mesh,
    pub solid: bool,
}

/// The part of a sampled curve from the sample nearest `a` to the one
/// nearest `b`, forwards (or backwards when `!same`), round the end for a
/// closed curve; its ends replaced by `a` and `b`.
pub(crate) fn between(c: &[V3], a: V3, b: V3, same: bool) -> Vec<V3> {
    let near = |q: V3| {
        (0..c.len())
            .min_by(|&i, &j| {
                len(sub(c[i], q))
                    .partial_cmp(&len(sub(c[j], q)))
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .unwrap_or(0)
    };
    let closed = c.len() > 2 && len(sub(c[0], c[c.len() - 1])) <= 1e-9 * (1.0 + len(c[0]));
    let n = if closed { c.len() - 1 } else { c.len() };
    if n == 0 {
        return vec![a, b];
    }
    let (ia, ib) = (near(a) % n, near(b) % n);
    let mut out = vec![a];
    let step = |i: usize| if same { (i + 1) % n } else { (i + n - 1) % n };
    let mut i = ia;
    let mut guard = 0;
    while i != ib && guard <= n {
        i = step(i);
        if !closed && ((same && i == 0) || (!same && i == n - 1)) {
            break;
        }
        if i != ib {
            out.push(c[i]);
        }
        guard += 1;
    }
    out.push(b);
    // A closed edge (one vertex at both ends) goes all the way round.
    if ia == ib && closed && len(sub(a, b)) <= 1e-9 * (1.0 + len(a)) {
        out = std::iter::once(a)
            .chain((1..n).map(|k| c[if same { (ia + k) % n } else { (ia + n - k) % n }]))
            .chain(std::iter::once(b))
            .collect();
    }
    out
}

/// A B-spline curve sampled, with each sample's parameter. `None` unless the
/// data is a valid curve.
pub(crate) fn sample_bspline(
    degree: usize,
    ctrl: &[V3],
    mults: &[usize],
    knots: &[f64],
    weights: Option<&[f64]>,
) -> Option<Vec<(f64, V3)>> {
    let n = ctrl.len();
    let total = mults.iter().try_fold(0usize, |a, &m| a.checked_add(m))?;
    if !(1..=spline::MAX_DEGREE).contains(&degree)
        || mults.len() != knots.len()
        || total > n + 3 * degree + 1
        || n <= degree
    {
        return None;
    }
    let u: Vec<f64> = knots
        .iter()
        .zip(mults)
        .flat_map(|(k, &m)| std::iter::repeat_n(*k, m))
        .collect();
    if u.len() < n + degree + 1 || u.array_windows().any(|[a, b]| b < a) {
        return None;
    }
    if weights.is_some_and(|w| w.len() != n || w.iter().any(|v| *v <= 0.0)) {
        return None;
    }
    let (lo, hi) = (u[degree], u[n]);
    // The parser keeps no NaN: knots are finite.
    if hi <= lo {
        return None;
    }
    let count = (n * 8).clamp(8, 1024);
    let mut out = Vec::with_capacity(count + 1);
    for k in 0..=count {
        let t = lo + (hi - lo) * k as f64 / count as f64;
        out.push((t, de_boor(degree, ctrl, weights, &u, t)?));
    }
    Some(out)
}

/// The point at `t` (de Boor's algorithm, in homogeneous coordinates when
/// weighted).
pub(crate) fn de_boor(p: usize, ctrl: &[V3], w: Option<&[f64]>, u: &[f64], t: f64) -> Option<V3> {
    let n = ctrl.len();
    // The span: u[k] <= t < u[k + 1], k in p..n.
    let mut k = p;
    while k + 1 < n && u[k + 1] <= t {
        k += 1;
    }
    let mut d: Vec<[f64; 4]> = (0..=p)
        .map(|j| {
            let i = k + j - p;
            let wi = w.map_or(1.0, |w| w[i]);
            let c = ctrl[i];
            [c[0] * wi, c[1] * wi, c[2] * wi, wi]
        })
        .collect();
    for r in 1..=p {
        for j in (r..=p).rev() {
            let i = k + j - p;
            let den = u[i + p + 1 - r] - u[i];
            let a = if den.abs() > 0.0 {
                (t - u[i]) / den
            } else {
                0.0
            };
            let prev = d[j - 1];
            for (c, v) in d[j].iter_mut().enumerate() {
                *v = (1.0 - a) * prev[c] + a * *v;
            }
        }
    }
    let h = d[p];
    (h[3].abs() > 1e-300)
        .then(|| [h[0] / h[3], h[1] / h[3], h[2] / h[3]])
        .filter(|q| q.iter().all(|v| v.is_finite()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sampled_circle_cut_between_two_points() {
        let n = 8;
        let c: Vec<V3> = (0..=n)
            .map(|k| {
                let t = TAU * (k % n) as f64 / n as f64;
                [t.cos(), t.sin(), 0.0]
            })
            .collect();
        let half = between(&c, [1.0, 0.0, 0.0], [-1.0, 0.0, 0.0], true);
        assert!(half.iter().all(|p| p[1] >= -1e-12));
        assert_eq!(half.len(), 5);
        let other = between(&c, [1.0, 0.0, 0.0], [-1.0, 0.0, 0.0], false);
        assert!(other.iter().all(|p| p[1] <= 1e-12));
    }

    #[test]
    fn a_quadratic_bspline_is_a_parabola() {
        // Bezier control points: (0,0), (1,2), (2,0): y = 2t(1-t)*2 at x = 2t.
        let ctrl = [[0.0, 0.0, 0.0], [1.0, 2.0, 0.0], [2.0, 0.0, 0.0]];
        let u = [0.0, 0.0, 0.0, 1.0, 1.0, 1.0];
        let p = de_boor(2, &ctrl, None, &u, 0.5).unwrap();
        assert!((p[0] - 1.0).abs() < 1e-12 && (p[1] - 1.0).abs() < 1e-12);
        // A rational quarter circle.
        let ctrl = [[1.0, 0.0, 0.0], [1.0, 1.0, 0.0], [0.0, 1.0, 0.0]];
        let w = [1.0, std::f64::consts::FRAC_1_SQRT_2, 1.0];
        for k in 0..=10 {
            let p = de_boor(2, &ctrl, Some(&w), &u, k as f64 / 10.0).unwrap();
            assert!((len(p) - 1.0).abs() < 1e-12);
        }
    }
}
