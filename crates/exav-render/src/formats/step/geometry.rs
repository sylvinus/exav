//! Shape representation items into triangles: curves, edges and loops, faces
//! on their surfaces, shells and solids. Attribute positions are those of ISO
//! 10303-42, whose entities all start with a name.

use std::collections::HashSet;
use std::f64::consts::TAU;
use std::rc::Rc;

use crate::formats::brep::faces::{
    Profile, Surf, extruded, spline_face, surf_face, whole_spline, whole_surface,
};
use crate::formats::brep::math::{V3, Xf, add, cross, dot, len, scale, sub, unit};
use crate::formats::brep::spline::{MAX_DEGREE, Spline, expand_knots};
use crate::formats::brep::triangulate::triangulate_3d;
use crate::formats::brep::{
    Color, Mesh, Piece, between, first_proj_axis, sample_bspline, segments,
};
use crate::formats::part21::Value;

use super::Reader;
use super::tessellated::is_tessellated;

/// Deepest chain of curves inside curves and of shells inside shells.
pub(super) const MAX_DEPTH: u32 = 16;

/// The pieces of one solid or surface model, one per colour.
#[derive(Default)]
pub(super) struct Coloured {
    parts: Vec<(Option<Color>, Mesh)>,
}

impl Coloured {
    pub(super) fn push(&mut self, color: Option<Color>, mesh: Mesh) {
        let same = |c: &Option<Color>| {
            c.map(|c| c.map(f32::to_bits)) == color.map(|c| c.map(f32::to_bits))
        };
        match self.parts.iter_mut().find(|p| same(&p.0)) {
            Some(p) => p.1.append(&mesh),
            None => self.parts.push((color, mesh)),
        }
    }

    fn pieces(self, solid: bool) -> impl Iterator<Item = Piece> {
        self.parts
            .into_iter()
            .map(move |(color, mesh)| Piece { color, mesh, solid })
    }
}

/// The reals of a list.
fn reals(v: Option<&Value>) -> Option<Vec<f64>> {
    v?.list()?.iter().map(Value::num).collect()
}

fn counts(v: Option<&Value>) -> Option<Vec<usize>> {
    v?.list()?
        .iter()
        .map(|x| usize::try_from(x.int()?).ok())
        .collect()
}

/// The knot values and their multiplicities that ISO 10303-42 implies for a
/// spline of `n` control points and degree `p` written as one of the types
/// that list none.
fn implied_knots(ty: &[u8], n: usize, p: usize) -> Option<(Vec<usize>, Vec<f64>)> {
    if p == 0 || n <= p {
        return None;
    }
    // How many knot values, the value of the first, and the multiplicity at
    // the ends and between them.
    let (count, first, end, inner) = match ty {
        b"QUASI_UNIFORM_CURVE" | b"QUASI_UNIFORM_SURFACE" => (n - p + 1, 0.0, p + 1, 1),
        b"UNIFORM_CURVE" | b"UNIFORM_SURFACE" => (n + p + 1, -(p as f64), 1, 1),
        b"BEZIER_CURVE" | b"BEZIER_SURFACE" if (n - 1).is_multiple_of(p) => {
            ((n - 1) / p + 1, 0.0, p + 1, p)
        }
        _ => return None,
    };
    let mut mults = vec![inner; count];
    mults[0] = end;
    mults[count - 1] = end;
    Some((mults, (0..count).map(|k| first + k as f64).collect()))
}

/// The knots of a spline's record: those it lists, else those its type
/// implies.
fn spline_knots(
    given: Option<(&Value, &Value)>,
    records: &[(&[u8], Vec<Value>)],
    n: usize,
    p: usize,
) -> Option<(Vec<usize>, Vec<f64>)> {
    match given {
        Some((mults, values)) => Some((counts(Some(mults))?, reals(Some(values))?)),
        None => records.iter().find_map(|r| implied_knots(r.0, n, p)),
    }
}

/// Whether `ty` is a B-spline surface written as one record.
fn spline_surface(ty: &[u8]) -> bool {
    matches!(
        ty,
        b"B_SPLINE_SURFACE_WITH_KNOTS"
            | b"QUASI_UNIFORM_SURFACE"
            | b"UNIFORM_SURFACE"
            | b"BEZIER_SURFACE"
    )
}

fn positive(v: Option<&Value>) -> Option<f64> {
    v.and_then(Value::num).filter(|r| *r > 0.0 && r.is_finite())
}

impl<'a> Reader<'a> {
    pub(super) fn point(&self, id: u32) -> Option<V3> {
        let (ty, p) = self.f.get(id)?;
        if ty != b"CARTESIAN_POINT" {
            return None;
        }
        let l = p.get(1)?.list()?;
        let c = |i: usize| l.get(i).and_then(Value::num);
        let q = [c(0)?, c(1)?, c(2).unwrap_or(0.0)];
        q.iter().all(|v| v.is_finite()).then_some(q)
    }

    fn direction(&self, id: u32) -> Option<V3> {
        let (ty, p) = self.f.get(id)?;
        if ty != b"DIRECTION" {
            return None;
        }
        let l = p.get(1)?.list()?;
        let c = |i: usize| l.get(i).and_then(Value::num);
        unit([c(0)?, c(1)?, c(2).unwrap_or(0.0)])
    }

    /// `VECTOR`: a direction times a magnitude.
    fn vector(&self, id: u32) -> Option<V3> {
        let (ty, p) = self.f.get(id)?;
        if ty != b"VECTOR" {
            return None;
        }
        Some(scale(self.direction(p.get(1)?.id()?)?, p.get(2)?.num()?))
    }

    /// `AXIS2_PLACEMENT_3D` (and 2D) or `AXIS1_PLACEMENT` as a transform.
    pub(super) fn axis(&self, id: u32) -> Option<Xf> {
        let (ty, p) = self.f.get(id)?;
        let o = self.point(p.get(1)?.id()?)?;
        let dir = |i: usize| p.get(i).and_then(Value::id).and_then(|d| self.direction(d));
        match ty {
            b"AXIS2_PLACEMENT_3D" | b"AXIS1_PLACEMENT" => {
                let z = dir(2).unwrap_or([0.0, 0.0, 1.0]);
                let x = first_proj_axis(z, dir(3));
                Some(Xf::new(x, cross(z, x), z, o))
            }
            b"AXIS2_PLACEMENT_2D" => {
                let x = dir(2).unwrap_or([1.0, 0.0, 0.0]);
                let x = unit([x[0], x[1], 0.0])?;
                Some(Xf::new(x, [-x[1], x[0], 0.0], [0.0, 0.0, 1.0], o))
            }
            _ => None,
        }
    }

    fn vertex(&self, id: u32) -> Option<V3> {
        let (ty, p) = self.f.get(id)?;
        if ty != b"VERTEX_POINT" {
            return None;
        }
        self.point(p.get(1)?.id()?)
    }

    /// A circle or ellipse: its placement and its two radii.
    fn conic(&self, ty: &[u8], p: &[Value]) -> Option<(Xf, f64, f64)> {
        let pos = self.axis(p.get(1)?.id()?)?;
        let a = positive(p.get(2))?;
        let b = if ty == b"CIRCLE" {
            a
        } else {
            positive(p.get(3))?
        };
        Some((pos, a, b))
    }

    /// The points of a bounded curve, or a whole circle or ellipse. A line
    /// has no ends of its own.
    fn curve(&mut self, id: u32, depth: u32) -> Option<Vec<V3>> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.visit()?;
        let records = self.f.records(id)?;
        if records.len() > 1 {
            return self.complex_curve(&records);
        }
        let (ty, p) = records.first().map(|(ty, p)| (*ty, p))?;
        let out = match ty {
            b"CIRCLE" | b"ELLIPSE" => {
                let (pos, a, b) = self.conic(ty, p)?;
                let n = segments(TAU);
                (0..=n)
                    .map(|k| {
                        let t = TAU * (k % n) as f64 / n as f64;
                        pos.point([a * t.cos(), b * t.sin(), 0.0])
                    })
                    .collect()
            }
            b"POLYLINE" => p
                .get(1)?
                .list()?
                .iter()
                .map(|q| self.point(q.id()?))
                .collect::<Option<_>>()?,
            b"B_SPLINE_CURVE_WITH_KNOTS" => {
                self.bspline(&records, p.get(1)?, p.get(2)?, p.get(6).zip(p.get(7)), None)?
            }
            b"QUASI_UNIFORM_CURVE" | b"UNIFORM_CURVE" | b"BEZIER_CURVE" => {
                self.bspline(&records, p.get(1)?, p.get(2)?, None, None)?
            }
            b"SURFACE_CURVE" | b"SEAM_CURVE" | b"INTERSECTION_CURVE" | b"BOUNDED_SURFACE_CURVE" => {
                self.curve(p.get(1)?.id()?, depth + 1)?
            }
            b"TRIMMED_CURVE" => {
                let basis = p.get(1)?.id()?;
                let sense = p.get(4).and_then(Value::boolean).unwrap_or(true);
                let end =
                    |r: &Self, v: Option<&Value>| v?.list()?.iter().find_map(|t| r.point(t.id()?));
                let (a, b) = (end(self, p.get(2)), end(self, p.get(3)));
                match (a, b) {
                    (Some(a), Some(b)) => self.edge_curve(basis, a, b, sense, depth + 1)?,
                    // Trimmed by parameters only: a conic's are angles.
                    _ => {
                        let (bty, bp) = self.f.get(basis)?;
                        if bty != b"CIRCLE" && bty != b"ELLIPSE" {
                            return None;
                        }
                        let (pos, ra, rb) = self.conic(bty, &bp)?;
                        let at = |v: Option<&Value>| {
                            v?.list()?
                                .iter()
                                .find_map(Value::num)
                                .map(|x| x * self.angle)
                        };
                        let (a, b) = (at(p.get(2))?, at(p.get(3))?);
                        let sweep = if sense {
                            (b - a).rem_euclid(TAU)
                        } else {
                            -(a - b).rem_euclid(TAU)
                        };
                        let n = segments(sweep);
                        (0..=n)
                            .map(|k| {
                                let t = a + sweep * k as f64 / n as f64;
                                pos.point([ra * t.cos(), rb * t.sin(), 0.0])
                            })
                            .collect()
                    }
                }
            }
            b"COMPOSITE_CURVE" => {
                let mut out: Vec<V3> = Vec::new();
                for seg in p.get(1)?.list()?.iter().filter_map(Value::id) {
                    let (sty, sp) = self.f.get(seg)?;
                    if sty != b"COMPOSITE_CURVE_SEGMENT" {
                        return None;
                    }
                    let mut pts = self.curve(sp.get(2)?.id()?, depth + 1)?;
                    if sp.get(1).and_then(Value::boolean) == Some(false) {
                        pts.reverse();
                    }
                    self.budget.charge(pts.len() / 8 + 1)?;
                    out.extend(pts);
                }
                out
            }
            _ => return None,
        };
        Some(out)
    }

    /// A rational or a plain B-spline curve written as a complex instance.
    fn complex_curve(&mut self, records: &[(&[u8], Vec<Value>)]) -> Option<Vec<V3>> {
        let of = |name: &[u8]| records.iter().find(|r| r.0 == name).map(|r| &r.1);
        let base = of(b"B_SPLINE_CURVE")?;
        let knots = of(b"B_SPLINE_CURVE_WITH_KNOTS");
        let given = knots.and_then(|k| k.first().zip(k.get(1)));
        let weights = match of(b"RATIONAL_B_SPLINE_CURVE") {
            Some(w) => Some(reals(w.first())?),
            None => None,
        };
        self.bspline(records, base.first()?, base.get(1)?, given, weights)
    }

    /// The points of a spline curve, `records` naming its type and `given`
    /// its knots where it lists them.
    fn bspline(
        &mut self,
        records: &[(&[u8], Vec<Value>)],
        degree: &Value,
        ctrl: &Value,
        given: Option<(&Value, &Value)>,
        weights: Option<Vec<f64>>,
    ) -> Option<Vec<V3>> {
        let degree = usize::try_from(degree.int()?).ok()?;
        let ctrl: Vec<V3> = ctrl
            .list()?
            .iter()
            .map(|q| self.point(q.id()?))
            .collect::<Option<_>>()?;
        let (mults, knots) = spline_knots(given, records, ctrl.len(), degree)?;
        let samples = sample_bspline(degree, &ctrl, &mults, &knots, weights.as_deref())?;
        self.budget.charge(samples.len() / 8 + 1)?;
        Some(samples.into_iter().map(|s| s.1).collect())
    }

    /// The points from `a` to `b` along the curve `id`, `same` saying whether
    /// that is the way the curve runs.
    fn edge_curve(&mut self, id: u32, a: V3, b: V3, same: bool, depth: u32) -> Option<Vec<V3>> {
        let (ty, p) = self
            .f
            .get(id)
            .map_or((None, Vec::new()), |(t, p)| (Some(t.to_vec()), p));
        match ty.as_deref() {
            Some(b"LINE") => Some(vec![a, b]),
            Some(t @ (b"CIRCLE" | b"ELLIPSE")) => {
                let (pos, ra, rb) = self.conic(t, &p)?;
                let inv = pos.inverse()?;
                let angle = |q: V3| {
                    let l = inv.point(q);
                    (l[1] / rb).atan2(l[0] / ra)
                };
                let (ta, tb) = (angle(a), angle(b));
                let closed = len(sub(a, b)) <= 1e-7 * ra.max(rb);
                let mut sweep = if same {
                    (tb - ta).rem_euclid(TAU)
                } else {
                    -(ta - tb).rem_euclid(TAU)
                };
                if closed {
                    sweep = if same { TAU } else { -TAU };
                }
                let n = segments(sweep);
                let mut out = vec![a];
                out.extend((1..n).map(|k| {
                    let t = ta + sweep * k as f64 / n as f64;
                    pos.point([ra * t.cos(), rb * t.sin(), 0.0])
                }));
                out.push(b);
                Some(out)
            }
            Some(b"SURFACE_CURVE" | b"SEAM_CURVE" | b"INTERSECTION_CURVE") if depth < MAX_DEPTH => {
                self.edge_curve(p.get(1)?.id()?, a, b, same, depth + 1)
            }
            _ => {
                let c = self.curve(id, depth)?;
                Some(between(&c, a, b, same))
            }
        }
    }

    /// The points of an `EDGE_CURVE` from its first vertex to its second,
    /// sampled once however many faces share it.
    fn edge(&mut self, id: u32) -> Option<Rc<Vec<V3>>> {
        if let Some(e) = self.edges.get(&id) {
            return Some(e.clone());
        }
        let (ty, p) = self.f.get(id)?;
        if ty != b"EDGE_CURVE" {
            return None;
        }
        let (a, b) = (self.vertex(p.get(1)?.id()?)?, self.vertex(p.get(2)?.id()?)?);
        let same = p.get(4).and_then(Value::boolean).unwrap_or(true);
        let geometry = p.get(3)?.id()?;
        let pts = match self.edge_curve(geometry, a, b, same, 0) {
            Some(pts) => pts,
            None => {
                let ty = self.f.type_name(geometry).unwrap_or(b"").to_vec();
                self.unsupported(&ty);
                vec![a, b]
            }
        };
        let pts = Rc::new(pts);
        self.edges.insert(id, pts.clone());
        Some(pts)
    }

    /// The points of a face bound, turned as it says; `None` in `Some` for a
    /// loop of one vertex, which bounds nothing.
    fn bound(&mut self, id: u32) -> Option<Option<Vec<V3>>> {
        let (ty, p) = self.f.get(id)?;
        if ty != b"FACE_BOUND" && ty != b"FACE_OUTER_BOUND" {
            return None;
        }
        let forward = p.get(2).and_then(Value::boolean).unwrap_or(true);
        let lid = p.get(1)?.id()?;
        let (lty, lp) = self.f.get(lid)?;
        let mut pts: Vec<V3> = match lty {
            b"VERTEX_LOOP" => return Some(None),
            b"POLY_LOOP" => lp
                .get(1)?
                .list()?
                .iter()
                .map(|q| self.point(q.id()?))
                .collect::<Option<_>>()?,
            b"EDGE_LOOP" => {
                let mut out: Vec<V3> = Vec::new();
                for oe in lp.get(1)?.list()?.iter().filter_map(Value::id) {
                    let (oty, op) = self.f.get(oe)?;
                    let (edge, way) = if oty == b"ORIENTED_EDGE" {
                        (
                            op.get(3)?.id()?,
                            op.get(4).and_then(Value::boolean).unwrap_or(true),
                        )
                    } else {
                        (oe, true)
                    };
                    let pts = self.edge(edge)?;
                    self.budget.charge(pts.len() / 8 + 1)?;
                    let mut pts = pts.to_vec();
                    if !way {
                        pts.reverse();
                    }
                    let skip = out
                        .last()
                        .zip(pts.first())
                        .is_some_and(|(l, f)| len(sub(*l, *f)) <= 1e-9 * (1.0 + len(*f)));
                    out.extend(pts.into_iter().skip(usize::from(skip)));
                }
                out
            }
            _ => return None,
        };
        while pts.len() > 1 && len(sub(pts[0], pts[pts.len() - 1])) <= 1e-9 * (1.0 + len(pts[0])) {
            pts.pop();
        }
        if !forward {
            pts.reverse();
        }
        Some((pts.len() >= 3).then_some(pts))
    }

    /// A profile for a swept surface from the curve `id`. A line, which has
    /// no ends, is cut to the stretch `param` puts the face's points at.
    fn profile(
        &mut self,
        id: u32,
        loops: &[Vec<V3>],
        param: impl Fn(V3, V3, V3) -> f64,
    ) -> Option<Vec<V3>> {
        let (ty, p) = self
            .f
            .get(id)
            .map_or((None, Vec::new()), |(t, p)| (Some(t.to_vec()), p));
        if ty.as_deref() != Some(b"LINE") {
            return self.curve(id, 0);
        }
        let o = self.point(p.get(1)?.id()?)?;
        let d = self.vector(p.get(2)?.id()?)?;
        let (mut lo, mut hi) = (f64::INFINITY, f64::NEG_INFINITY);
        for &q in loops.iter().flatten() {
            let t = param(o, d, q);
            lo = lo.min(t);
            hi = hi.max(t);
        }
        (lo < hi && (hi - lo).is_finite()).then(|| vec![add(o, scale(d, lo)), add(o, scale(d, hi))])
    }

    fn surface_of_revolution(&mut self, p: &[Value], loops: &[Vec<V3>]) -> Option<Surf> {
        let axis = self.axis(p.get(2)?.id()?)?;
        let (o, z) = (axis.c[3], axis.c[2]);
        // In the half plane of the axis: how far from it, and how high.
        let meridian = move |q: V3| {
            let r = sub(q, o);
            let h = dot(r, z);
            [len(sub(r, scale(z, h))), 0.0, h]
        };
        let points = self.profile(p.get(1)?.id()?, loops, |lo, d, q| {
            // The point of the line nearest `q` once turned into its plane.
            let (a, b, q) = (meridian(lo), meridian(add(lo, d)), meridian(q));
            let ab = sub(b, a);
            dot(sub(q, a), ab) / dot(ab, ab).max(1e-300)
        })?;
        // The x axis to where the curve is, so that it is at u = 0.
        let far = points
            .iter()
            .copied()
            .max_by(|&a, &b| meridian(a)[0].total_cmp(&meridian(b)[0]))?;
        let r = sub(far, o);
        let x = unit(sub(r, scale(z, dot(r, z))))?;
        let pos = Xf::new(x, cross(z, x), z, o);
        Some(Surf::Revolved {
            pos,
            inv: pos.inverse()?,
            profile: Profile::new(points.into_iter().map(meridian).collect())?,
        })
    }

    /// The elementary and swept surfaces a face may lie on.
    fn surface(&mut self, ty: &[u8], p: &[Value], loops: &[Vec<V3>]) -> Option<Surf> {
        if ty == b"SURFACE_OF_REVOLUTION" {
            return self.surface_of_revolution(p, loops);
        }
        if ty == b"SURFACE_OF_LINEAR_EXTRUSION" {
            let d = self.vector(p.get(2)?.id()?)?;
            let e = unit(d)?;
            let points = self.profile(p.get(1)?.id()?, loops, |o, line, q| {
                let flat = |v: V3| sub(v, scale(e, dot(v, e)));
                let l = flat(line);
                dot(flat(sub(q, o)), l) / dot(l, l).max(1e-300)
            })?;
            return extruded(points, d);
        }
        let pos = self.axis(p.get(1)?.id()?)?;
        let inv = pos.inverse()?;
        Some(match ty {
            b"CYLINDRICAL_SURFACE" => Surf::Cylinder {
                pos,
                inv,
                r: positive(p.get(2))?,
            },
            b"CONICAL_SURFACE" => {
                let r = p.get(2)?.num().filter(|r| *r >= 0.0 && r.is_finite())?;
                let half = p.get(3)?.num()? * self.angle;
                if !(half > 0.0 && half < std::f64::consts::FRAC_PI_2) {
                    return None;
                }
                Surf::Cone {
                    pos,
                    inv,
                    r,
                    tan: half.tan(),
                }
            }
            b"SPHERICAL_SURFACE" => Surf::Sphere {
                pos,
                inv,
                r: positive(p.get(2))?,
            },
            b"TOROIDAL_SURFACE" | b"DEGENERATE_TOROIDAL_SURFACE" => Surf::Torus {
                pos,
                inv,
                big: positive(p.get(2))?,
                small: positive(p.get(3))?,
            },
            _ => return None,
        })
    }

    /// A B-spline surface, written as one record or as a complex instance.
    fn spline(&mut self, id: u32) -> Option<Spline> {
        let records = self.f.records(id)?;
        let of = |name: &[u8]| records.iter().find(|r| r.0 == name).map(|r| &r.1);
        // Degrees and control points, the listed knots, weights.
        let knots = of(b"B_SPLINE_SURFACE_WITH_KNOTS");
        let (base, knots, weights): (&[Value], Option<&[Value]>, Option<&Value>) =
            if records.len() == 1 {
                let (ty, p) = records.first()?;
                if !spline_surface(ty) {
                    return None;
                }
                (p.get(1..4)?, knots.and_then(|k| k.get(8..12)), None)
            } else {
                (
                    of(b"B_SPLINE_SURFACE")?.get(0..3)?,
                    knots.and_then(|k| k.get(0..4)),
                    of(b"RATIONAL_B_SPLINE_SURFACE").and_then(|w| w.first()),
                )
            };
        let degree = |v: &Value| {
            usize::try_from(v.int()?)
                .ok()
                .filter(|d| (1..=MAX_DEGREE).contains(d))
        };
        let (du, dv) = (degree(&base[0])?, degree(&base[1])?);
        let rows: Vec<Vec<V3>> = base[2]
            .list()?
            .iter()
            .map(|r| r.list()?.iter().map(|q| self.point(q.id()?)).collect())
            .collect::<Option<_>>()?;
        let (nu, nv) = (rows.len(), rows.first()?.len());
        self.budget.charge(nu.checked_mul(nv)?)?;
        let (um, uk) = spline_knots(knots.map(|k| (&k[0], &k[2])), &records, nu, du)?;
        let (vm, vk) = spline_knots(knots.map(|k| (&k[1], &k[3])), &records, nv, dv)?;
        let ku = expand_knots(&um, &uk, nu, du)?;
        let kv = expand_knots(&vm, &vk, nv, dv)?;
        let weights = match weights {
            Some(w) => Some(
                w.list()?
                    .iter()
                    .map(|r| reals(Some(r)))
                    .collect::<Option<Vec<_>>>()?,
            ),
            None => None,
        };
        Spline::new(du, dv, &rows, ku, kv, weights)
    }

    /// One face, facing as it says. `None` when it cannot be drawn, which is
    /// counted.
    fn face(&mut self, id: u32) -> Option<Mesh> {
        let (ty, p) = self.f.get(id)?;
        if ty != b"ADVANCED_FACE" && ty != b"FACE_SURFACE" && ty != b"FACE" {
            let ty = ty.to_vec();
            self.unsupported(&ty);
            return None;
        }
        let mut loops = Vec::new();
        let mut broken = false;
        for b in p.get(1)?.list()?.iter().filter_map(Value::id) {
            match self.bound(b) {
                Some(Some(l)) => loops.push(l),
                Some(None) => {}
                None => broken = true,
            }
        }
        if broken {
            self.invalid();
            return None;
        }
        let same = p.get(3).and_then(Value::boolean).unwrap_or(true);
        let surface = p.get(2).and_then(Value::id);
        let records = surface.and_then(|s| self.f.records(s));
        let name: Vec<u8> = match &records {
            Some(r) if r.len() == 1 && spline_surface(r[0].0) => {
                b"B_SPLINE_SURFACE_WITH_KNOTS".to_vec()
            }
            Some(r) if r.len() == 1 => r[0].0.to_vec(),
            Some(r) if r.iter().any(|r| r.0 == b"B_SPLINE_SURFACE") => {
                b"B_SPLINE_SURFACE_WITH_KNOTS".to_vec()
            }
            // A plain `FACE` has no surface: its bounds are planar polygons.
            None if ty == b"FACE" => b"PLANE".to_vec(),
            _ => Vec::new(),
        };
        if name == b"PLANE" {
            return self.flat(loops);
        }
        let surface = surface?;
        let mesh = if name == b"B_SPLINE_SURFACE_WITH_KNOTS" {
            self.spline(surface).and_then(|s| {
                if !loops.is_empty() {
                    if let Some(m) = spline_face(&mut self.budget, &s, &loops, true) {
                        return Some(m);
                    }
                    self.unsupported(&name);
                }
                whole_spline(&mut self.budget, &s)
            })
        } else {
            let p = records.as_ref().filter(|r| r.len() == 1).map(|r| &r[0].1);
            p.and_then(|p| self.surface(&name, p, &loops))
                .and_then(|s| {
                    if loops.is_empty() {
                        whole_surface(&mut self.budget, &s)
                    } else {
                        surf_face(&mut self.budget, &s, &loops, same, true)
                    }
                })
        };
        let Some(mut mesh) = mesh else {
            self.unsupported(if name.is_empty() { b"SURFACE" } else { &name });
            return None;
        };
        // Meshed facing the way the surface does.
        if !same {
            for t in &mut mesh.t {
                t.swap(1, 2);
            }
        }
        Some(mesh)
    }

    /// A planar face: the largest loop is its outline, the others holes.
    fn flat(&mut self, mut loops: Vec<Vec<V3>>) -> Option<Mesh> {
        // Twice the area of a loop (Newell).
        let area = |l: &[V3]| {
            let mut n = [0.0; 3];
            for i in 0..l.len() {
                let (a, b) = (sub(l[i], l[0]), sub(l[(i + 1) % l.len()], l[0]));
                n = add(n, cross(a, b));
            }
            len(n)
        };
        let outer =
            (0..loops.len()).max_by(|&i, &j| area(&loops[i]).total_cmp(&area(&loops[j])))?;
        loops.swap(0, outer);
        let mut m = Mesh::default();
        let rings: Vec<Vec<u32>> = loops
            .iter()
            .map(|l| {
                let base = m.p.len() as u32;
                m.p.extend_from_slice(l);
                (base..m.p.len() as u32).collect()
            })
            .collect();
        m.t = triangulate_3d(&m.p, &rings);
        Some(m)
    }

    /// The faces of a shell, each in its own colour or else `color`.
    fn shell(
        &mut self,
        id: u32,
        color: Option<Color>,
        depth: u32,
        out: &mut Coloured,
    ) -> Option<()> {
        if depth > MAX_DEPTH {
            return None;
        }
        let (ty, p) = self.f.get(id)?;
        let color = self.styled(id).or(color);
        let mut made = false;
        match ty {
            b"ORIENTED_CLOSED_SHELL" | b"ORIENTED_OPEN_SHELL" => {
                let flip = p.get(3).and_then(Value::boolean) == Some(false);
                let mut inner = Coloured::default();
                self.shell(p.get(2)?.id()?, color, depth + 1, &mut inner)?;
                for (c, mut m) in inner.parts {
                    if flip {
                        for t in &mut m.t {
                            t.swap(1, 2);
                        }
                    }
                    made |= !m.t.is_empty();
                    out.push(c, m);
                }
            }
            b"CLOSED_SHELL" | b"OPEN_SHELL" | b"CONNECTED_FACE_SET" => {
                let mut seen = HashSet::new();
                for f in p.get(1)?.list()?.iter().filter_map(Value::id) {
                    // A face listed again is the same triangles again.
                    if !seen.insert(f) {
                        continue;
                    }
                    self.visit()?;
                    let color = self.styled(f).or(color);
                    let Some(m) = self.face(f) else { continue };
                    if self.budget.spend(m.t.len()).is_none() {
                        self.warnings.truncated = self.warnings.truncated.saturating_add(1);
                        break;
                    }
                    made |= !m.t.is_empty();
                    out.push(color, m);
                }
            }
            _ => {
                let ty = ty.to_vec();
                self.unsupported(&ty);
            }
        }
        if made {
            self.drawn.push(id);
        }
        Some(())
    }

    /// A solid or a surface model, in the file's units; nothing for an item
    /// that is not one.
    pub(super) fn solid(&mut self, id: u32, color: Option<Color>) -> Vec<Piece> {
        let Some((ty, p)) = self.f.get(id) else {
            return Vec::new();
        };
        let color = self.styled(id).or(color);
        let mut out = Coloured::default();
        let refs = |i: usize| -> Vec<u32> {
            p.get(i)
                .and_then(Value::list)
                .map(|l| l.iter().filter_map(Value::id).collect())
                .unwrap_or_default()
        };
        let one = |i: usize| p.get(i).and_then(Value::id);
        let solid = match ty {
            b"MANIFOLD_SOLID_BREP" | b"FACETED_BREP" | b"BREP_WITH_VOIDS" => {
                let mut shells: Vec<u32> = one(1).into_iter().collect();
                if ty == b"BREP_WITH_VOIDS" {
                    shells.extend(refs(2));
                }
                for s in shells {
                    if self.shell(s, color, 0, &mut out).is_none() {
                        self.invalid();
                    }
                }
                true
            }
            b"SHELL_BASED_SURFACE_MODEL" | b"FACE_BASED_SURFACE_MODEL" => {
                for s in refs(1) {
                    if self.shell(s, color, 0, &mut out).is_none() {
                        self.invalid();
                    }
                }
                false
            }
            t if is_tessellated(t) => {
                let solid = t == b"TESSELLATED_SOLID";
                self.tessellated(id, color, 0, &mut HashSet::new(), &mut out);
                solid
            }
            b"GEOMETRIC_SET" | b"GEOMETRIC_CURVE_SET" => {
                let ty = ty.to_vec();
                self.unsupported(&ty);
                return Vec::new();
            }
            _ => return Vec::new(),
        };
        out.pieces(solid).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_spline_curve_type_implies_its_knots() {
        // Degree 2 on five points: each form has points + degree + 1 knots.
        let knots = |ty: &[u8]| {
            let (m, k) = implied_knots(ty, 5, 2).expect("knots");
            expand_knots(&m, &k, 5, 2).expect("valid")
        };
        assert_eq!(
            knots(b"QUASI_UNIFORM_CURVE"),
            [0., 0., 0., 1., 2., 3., 3., 3.]
        );
        assert_eq!(knots(b"UNIFORM_CURVE"), [-2., -1., 0., 1., 2., 3., 4., 5.]);
        assert_eq!(knots(b"BEZIER_CURVE"), [0., 0., 0., 1., 1., 2., 2., 2.]);
        // Four points are not a whole number of quadratic Bezier pieces.
        assert!(implied_knots(b"BEZIER_CURVE", 4, 2).is_none());
        assert!(implied_knots(b"QUASI_UNIFORM_CURVE", 2, 2).is_none());
    }
}
