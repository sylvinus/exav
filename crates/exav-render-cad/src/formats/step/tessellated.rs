//! Tessellated shapes (ISO 10303-42 `tessellated_item`, as AP242 writes
//! them): triangles over a list of coordinates.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::formats::brep::math::{V3, Xf, sub};
use crate::formats::brep::{Color, Mesh, Piece};
use crate::formats::part21::Value;

use super::Reader;
use super::geometry::{Coloured, MAX_DEPTH};

/// Whether an item of this type is read here.
pub(super) fn is_tessellated(ty: &[u8]) -> bool {
    matches!(
        ty,
        b"TESSELLATED_SOLID" | b"TESSELLATED_SHELL" | b"TESSELLATED_GEOMETRIC_SET"
    ) || ty.ends_with(b"TRIANGULATED_FACE")
        || ty.ends_with(b"TRIANGULATED_SURFACE_SET")
}

/// The lowest and highest corner of what an item shows.
pub(super) type Bounds = [V3; 2];

pub(super) fn bounds(points: impl Iterator<Item = V3>) -> Bounds {
    let mut b = [[f64::INFINITY; 3], [f64::NEG_INFINITY; 3]];
    for p in points {
        for (i, v) in p.into_iter().enumerate() {
            b[0][i] = b[0][i].min(v);
            b[1][i] = b[1][i].max(v);
        }
    }
    b
}

/// The box of `b` once placed.
fn placed(b: &Bounds, at: &Xf) -> Bounds {
    bounds((0..8).map(|k| at.point(std::array::from_fn(|i| b[(k >> i) & 1][i]))))
}

/// How far a side of a box may be from another's, as a share of its
/// diagonal, for the two to be the same.
const SAME_BOX: f64 = 0.02;

fn diagonal(b: &Bounds) -> f64 {
    let d = sub(b[1], b[0]);
    d[0].hypot(d[1]).hypot(d[2])
}

fn same_box(exact: &Bounds, other: &Bounds) -> bool {
    let tolerance = SAME_BOX * diagonal(exact);
    (0..2).all(|end| (0..3).all(|i| (exact[end][i] - other[end][i]).abs() <= tolerance))
}

/// What one representation's own items give.
#[derive(Default)]
pub(super) struct Rep {
    /// The pieces of its exact items, in metres.
    pub pieces: Rc<Vec<Piece>>,
    /// The box of each exact item that was drawn.
    pub bodies: Vec<Bounds>,
    /// The exact items and shells that were drawn.
    pub drawn: Vec<u32>,
    /// Its tessellated items.
    pub faceted: Vec<u32>,
}

/// A tessellated item met in a product.
pub(super) struct Faceted {
    pub rep: u32,
    pub item: u32,
    pub at: Xf,
    /// That of the mapped item showing it.
    pub color: Option<Color>,
}

/// What the representations of one product hold.
#[derive(Default)]
pub(super) struct Found {
    pub reps: HashSet<u32>,
    pub drawn: HashSet<u32>,
    /// Each placement of a representation with drawn exact items.
    pub exact: Vec<(Xf, Rc<Rep>)>,
    pub faceted: Vec<Faceted>,
}

/// The points of a face, from the indices its triangles hold: through
/// `pnindex` when it has one, both counted from 1.
struct Corners<'a> {
    pnindex: &'a [Value<'a>],
    coordinates: &'a [V3],
    /// Point of the list -> point of the mesh.
    used: HashMap<usize, u32>,
    mesh: Mesh,
}

impl Corners<'_> {
    /// The mesh point for index `v`; `None` when it leads nowhere.
    fn point(&mut self, v: &Value) -> Option<u32> {
        let mut i = usize::try_from(v.int()?).ok()?.checked_sub(1)?;
        if !self.pnindex.is_empty() {
            let through = self.pnindex.get(i)?.int()?;
            i = usize::try_from(through).ok()?.checked_sub(1)?;
        }
        let p = *self.coordinates.get(i)?;
        Some(*self.used.entry(i).or_insert_with(|| {
            self.mesh.p.push(p);
            self.mesh.p.len() as u32 - 1
        }))
    }

    fn triangle(&mut self, a: &Value, b: &Value, c: &Value) -> Option<()> {
        let t = [self.point(a)?, self.point(b)?, self.point(c)?];
        // A strip repeats an index to turn a corner.
        if t[0] != t[1] && t[1] != t[2] && t[2] != t[0] {
            self.mesh.t.push(t);
        }
        Some(())
    }
}

impl Reader<'_> {
    /// The pieces of a tessellated item of `rep`, in metres.
    fn facets(&mut self, rep: u32, item: u32) -> Rc<Vec<Piece>> {
        if let Some(p) = self.faceted.get(&(rep, item)) {
            return p.clone();
        }
        let units = self.units_of(rep);
        let color = self.styled(rep);
        let mut pieces = self.solid(item, color);
        let to_metres = Xf::scaling(units.length);
        for p in &mut pieces {
            p.mesh.transform(&to_metres);
        }
        let pieces = Rc::new(pieces);
        self.faceted.insert((rep, item), pieces.clone());
        pieces
    }

    /// The exact shape a tessellated solid or shell says it stands for.
    fn link(&self, item: u32) -> Option<u32> {
        let (ty, p) = self.f.get(item)?;
        matches!(ty, b"TESSELLATED_SOLID" | b"TESSELLATED_SHELL")
            .then(|| p.get(2)?.id())
            .flatten()
    }

    /// Appends the tessellated items that stand for no exact shape drawn:
    /// by their link, or by their box when they have none.
    pub(super) fn add_faceted(&mut self, found: Found, out: &mut Vec<(Xf, Rc<Vec<Piece>>)>) {
        if found.faceted.is_empty() {
            return;
        }
        // The boxes of the exact bodies, sorted, once an item needs them.
        let mut boxes: Option<Vec<Bounds>> = None;
        for f in found.faceted {
            let link = self.link(f.item);
            if link.is_some_and(|l| found.drawn.contains(&l)) {
                continue;
            }
            let mut pieces = self.facets(f.rep, f.item);
            if pieces.is_empty() {
                continue;
            }
            if link.is_none() {
                let boxes = boxes.get_or_insert_with(|| {
                    let mut all = Vec::new();
                    for (at, rep) in &found.exact {
                        // Past the budget, the items left are all shown.
                        if self.budget.charge(rep.bodies.len()).is_none() {
                            break;
                        }
                        all.extend(rep.bodies.iter().map(|b| placed(b, at)));
                    }
                    all.sort_unstable_by(|a, b| a[0][0].total_cmp(&b[0][0]));
                    all
                });
                let own = bounds(pieces.iter().flat_map(|p| p.mesh.p.iter().copied()));
                let own = placed(&own, &f.at);
                // Somewhat more than `SAME_BOX`: that share is of the exact
                // box, which is not known yet.
                let window = 1.5 * SAME_BOX * diagonal(&own);
                let from = boxes.partition_point(|b| b[0][0] < own[0][0] - window);
                let twin = boxes[from..]
                    .iter()
                    .take_while(|b| b[0][0] <= own[0][0] + window)
                    .any(|b| self.budget.charge(1).is_some() && same_box(b, &own));
                if twin {
                    continue;
                }
            }
            if let Some(c) = f.color {
                self.recolor(&mut pieces, c);
            }
            out.push((f.at, pieces));
        }
    }

    /// The points of a `COORDINATES_LIST`, in the file's units.
    fn coordinates(&mut self, id: u32) -> Option<Rc<Vec<V3>>> {
        if let Some(c) = self.coordinates.get(&id) {
            return c.clone();
        }
        let read = || {
            let (ty, p) = self.f.get(id)?;
            if ty != b"COORDINATES_LIST" {
                return None;
            }
            let points = p.get(2)?.list()?.iter().map(|v| {
                let l = v.list()?;
                let c = |i: usize| l.get(i).and_then(Value::num).filter(|v| v.is_finite());
                Some([c(0)?, c(1)?, c(2)?])
            });
            points.collect::<Option<Vec<V3>>>().map(Rc::new)
        };
        let points = read();
        self.coordinates.insert(id, points.clone());
        points
    }

    /// The triangles of the item `id`, each face in its own colour or else
    /// `color`. `seen` holds the items already added to `out`.
    pub(super) fn tessellated(
        &mut self,
        id: u32,
        color: Option<Color>,
        depth: u32,
        seen: &mut HashSet<u32>,
        out: &mut Coloured,
    ) {
        // An item listed again is the same triangles again.
        if !seen.insert(id) || self.visit().is_none() {
            return;
        }
        if self.listed == 0 {
            self.warnings.truncated = self.warnings.truncated.saturating_add(1);
            return;
        }
        let Some((ty, p)) = self.f.get(id) else {
            self.invalid();
            return;
        };
        let color = self.styled(id).or(color);
        // Where `pnindex` is: a face has a link to the exact geometry before
        // it, a surface set has none.
        let first = if ty.ends_with(b"_FACE") { 5 } else { 4 };
        let complex = ty.starts_with(b"COMPLEX_");
        match ty {
            b"TESSELLATED_SOLID" | b"TESSELLATED_SHELL" | b"TESSELLATED_GEOMETRIC_SET" => {
                let Some(items) = p.get(1).and_then(Value::list) else {
                    self.invalid();
                    return;
                };
                if depth >= MAX_DEPTH {
                    self.invalid();
                    return;
                }
                for item in items.iter().filter_map(Value::id) {
                    self.tessellated(item, color, depth + 1, seen, out);
                }
            }
            b"TRIANGULATED_FACE"
            | b"COMPLEX_TRIANGULATED_FACE"
            | b"TRIANGULATED_SURFACE_SET"
            | b"COMPLEX_TRIANGULATED_SURFACE_SET" => {
                let list = |i: usize| p.get(i).and_then(Value::list);
                let (Some(coordinates), Some(pnindex), Some(one)) =
                    (p.get(1).and_then(Value::id), list(first), list(first + 1))
                else {
                    self.invalid();
                    return;
                };
                // Triangles, or strips then fans.
                let two = if complex {
                    list(first + 2)
                } else {
                    Some(&[][..])
                };
                let Some(two) = two else {
                    self.invalid();
                    return;
                };
                let run = |v: &Value| v.list().map_or(0, <[Value]>::len);
                let values = pnindex.len() + one.iter().chain(two).map(run).sum::<usize>();
                self.listed = self.listed.saturating_sub(values);
                let triangles = if complex {
                    one.iter()
                        .chain(two)
                        .map(|v| run(v).saturating_sub(2))
                        .sum()
                } else {
                    one.len()
                };
                if self.budget.item(triangles).is_none() || self.budget.spend(triangles).is_none() {
                    self.warnings.truncated = self.warnings.truncated.saturating_add(1);
                    return;
                }
                let Some(coordinates) = self.coordinates(coordinates) else {
                    self.invalid();
                    return;
                };
                let mut c = Corners {
                    pnindex,
                    coordinates: &coordinates,
                    used: HashMap::new(),
                    mesh: Mesh::default(),
                };
                let read = if complex {
                    strips(&mut c, one).and_then(|()| fans(&mut c, two))
                } else {
                    one.iter().try_for_each(|t| match t.list()? {
                        [a, b, d] => c.triangle(a, b, d),
                        _ => None,
                    })
                };
                match read {
                    Some(()) if !c.mesh.t.is_empty() => out.push(color, c.mesh),
                    Some(()) => {}
                    None => self.invalid(),
                }
            }
            // Edges and points have no surface.
            b"TESSELLATED_EDGE"
            | b"TESSELLATED_VERTEX"
            | b"TESSELLATED_CURVE_SET"
            | b"TESSELLATED_POINT_SET" => {}
            _ => {
                let ty = ty.to_vec();
                self.unsupported(&ty);
            }
        }
    }
}

/// Every other triangle of a strip is written the other way round.
fn strips(c: &mut Corners, strips: &[Value]) -> Option<()> {
    for s in strips {
        for (i, w) in s.list()?.windows(3).enumerate() {
            let (a, b) = if i % 2 == 0 { (0, 1) } else { (1, 0) };
            c.triangle(&w[a], &w[b], &w[2])?;
        }
    }
    Some(())
}

fn fans(c: &mut Corners, fans: &[Value]) -> Option<()> {
    for f in fans {
        let l = f.list()?;
        if let Some((hub, rim)) = l.split_first() {
            for w in rim.windows(2) {
                c.triangle(hub, &w[0], &w[1])?;
            }
        }
    }
    Some(())
}
