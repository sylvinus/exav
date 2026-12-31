//! Faces of advanced B-reps on curved surfaces: cylinders, spheres, tori and
//! B-spline surfaces, their data read and meshed by [`crate::formats::brep`].

use super::math::V3;
use super::spline::{MAX_DEGREE, Spline, expand_knots};
use super::step::Value;
use super::{Mesh, Reader};
use crate::formats::brep::faces::{Surf, spline_face, surf_face, whole_spline};

impl<'a> Reader<'a> {
    /// A face on a curved surface, `None` for a plane and for what is not
    /// handled (counted), which the caller draws flat from the face's loops.
    pub(super) fn surface_face(&mut self, p: &[Value], depth: u32) -> Option<Mesh> {
        let sid = p.get(1)?.id()?;
        let (sty, sp) = self.get(sid)?;
        let mut m = match sty {
            b"IFCBSPLINESURFACEWITHKNOTS" | b"IFCRATIONALBSPLINESURFACEWITHKNOTS" => {
                match self.spline_face(sty, &sp, p, depth) {
                    Some(m) => m,
                    None => {
                        self.unsupported(sty);
                        return None;
                    }
                }
            }
            b"IFCCYLINDRICALSURFACE" | b"IFCSPHERICALSURFACE" | b"IFCTOROIDALSURFACE" => {
                match self.quadric_face(sty, &sp, p, depth) {
                    Some(m) => m,
                    None => {
                        self.unsupported(sty);
                        return None;
                    }
                }
            }
            b"IFCPLANE" => return None,
            _ => {
                self.unsupported(sty);
                return None;
            }
        };
        // Meshed facing the way the surface does.
        if p.get(2).and_then(Value::boolean) == Some(false) {
            for t in &mut m.t {
                t.swap(1, 2);
            }
        }
        Some(m)
    }

    /// The loops of a face's bounds in space, the outer one first, each
    /// turned as its bound says.
    fn face_loops(&mut self, bounds: &[Value], depth: u32) -> Option<Vec<Vec<V3>>> {
        let mut loops: Vec<Vec<V3>> = Vec::new();
        let mut outer = None;
        for b in bounds.iter().filter_map(Value::id) {
            let (bty, bp) = self.get(b)?;
            let (lty, lp) = self.get(bp.first()?.id()?)?;
            let mut pts = match lty {
                b"IFCEDGELOOP" => {
                    let (pts, connected) = self.edge_loop_checked(&lp, depth)?;
                    // Edges flagged the wrong way round do not make a loop.
                    if !connected {
                        return None;
                    }
                    pts
                }
                b"IFCPOLYLOOP" => {
                    let pts: Vec<V3> = lp
                        .first()?
                        .list()?
                        .iter()
                        .map(|q| self.point(q.id()?))
                        .collect::<Option<_>>()?;
                    if pts.len() < 3 {
                        return None;
                    }
                    pts
                }
                _ => return None,
            };
            if bp.get(1).and_then(Value::boolean) == Some(false) {
                pts.reverse();
            }
            if bty == b"IFCFACEOUTERBOUND" && outer.is_none() {
                outer = Some(loops.len());
            }
            loops.push(pts);
        }
        if let Some(i) = outer {
            loops.swap(0, i);
        }
        (!loops.is_empty()).then_some(loops)
    }

    fn quadric_face(&mut self, sty: &[u8], sp: &[Value], p: &[Value], depth: u32) -> Option<Mesh> {
        let pos = self.axis2(sp.first()?.id()?)?;
        let inv = pos.inverse()?;
        let num = |i: usize| {
            sp.get(i)
                .and_then(Value::num)
                .filter(|v| *v > 0.0 && v.is_finite())
        };
        let surf = match sty {
            b"IFCCYLINDRICALSURFACE" => Surf::Cylinder {
                pos,
                inv,
                r: num(1)?,
            },
            b"IFCSPHERICALSURFACE" => Surf::Sphere {
                pos,
                inv,
                r: num(1)?,
            },
            _ => {
                let (big, small) = (num(1)?, num(2)?);
                // IfcToroidalSurface: MinorRadius < MajorRadius.
                if small >= big {
                    return None;
                }
                Surf::Torus {
                    pos,
                    inv,
                    big,
                    small,
                }
            }
        };
        let loops = self.face_loops(p.first()?.list()?, depth)?;
        let left = p.get(2).and_then(Value::boolean).unwrap_or(true);
        surf_face(&mut self.budget, &surf, &loops, left, false)
    }

    /// A face on a B-spline surface, cut by its bounds: their points
    /// projected on the surface give the polygon in its parameters. A face
    /// without bounds is the whole surface; so is one whose bounds are not
    /// on it, which is said.
    fn spline_face(&mut self, sty: &[u8], sp: &[Value], p: &[Value], depth: u32) -> Option<Mesh> {
        let spline = self.spline_surface(sp)?;
        let bounds = p.first().and_then(Value::list).unwrap_or(&[]);
        if bounds.iter().any(|b| b.id().is_some()) {
            let trimmed = self
                .face_loops(bounds, depth)
                .and_then(|loops| spline_face(&mut self.budget, &spline, &loops, false));
            if let Some(m) = trimmed {
                return Some(m);
            }
            self.unsupported(sty);
        }
        whole_spline(&mut self.budget, &spline)
    }

    /// The control net, knots and weights of `IfcBSplineSurfaceWithKnots`
    /// (or the rational one) as a [`Spline`].
    fn spline_surface(&mut self, p: &[Value]) -> Option<Spline> {
        let du = usize::try_from(p.first()?.int()?)
            .ok()
            .filter(|d| (1..=MAX_DEGREE).contains(d))?;
        let dv = usize::try_from(p.get(1)?.int()?)
            .ok()
            .filter(|d| (1..=MAX_DEGREE).contains(d))?;
        let rows: Vec<Vec<V3>> = p
            .get(2)?
            .list()?
            .iter()
            .map(|r| self.points(Some(r)))
            .collect::<Option<_>>()?;
        let (nu, nv) = (rows.len(), rows.first()?.len());
        let knots = |m: &Value, k: &Value, n: usize, d: usize| -> Option<Vec<f64>> {
            let mults: Vec<usize> = m
                .list()?
                .iter()
                .map(|x| usize::try_from(x.int()?).ok())
                .collect::<Option<_>>()?;
            let ks: Vec<f64> = k.list()?.iter().map(Value::num).collect::<Option<_>>()?;
            expand_knots(&mults, &ks, n, d)
        };
        let ku = knots(p.get(7)?, p.get(9)?, nu, du)?;
        let kv = knots(p.get(8)?, p.get(10)?, nv, dv)?;
        let weights: Option<Vec<Vec<f64>>> = match p.get(12) {
            Some(w) if !w.is_null() => Some(
                w.list()?
                    .iter()
                    .map(|r| {
                        r.list()?
                            .iter()
                            .map(Value::num)
                            .collect::<Option<Vec<f64>>>()
                    })
                    .collect::<Option<_>>()?,
            ),
            _ => None,
        };
        Spline::new(du, dv, &rows, ku, kv, weights)
    }
}
