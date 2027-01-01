//! Boolean operations on closed triangle meshes with binary space
//! partitioning trees (Naylor, Amanatides and Thibault, "Merging BSP trees
//! yields polyhedral set operations", SIGGRAPH 1990): each operand's
//! polygons are clipped by the other's tree. Trees live in an arena and are
//! walked without recursion; the work is bounded, and an operation past
//! its bound is given up (`None`), so that the caller draws the first
//! operand as it is.

use std::collections::{HashMap, HashSet};

use super::math::{V3, cross, dot, lerp, sub, unit};

/// Most polygon placements (into a tree or through one) per operation.
const WORK: usize = 30_000_000;
/// The placements a file may cost, for each triangle of its work budget. By
/// default eleven times what the costliest model measured takes.
pub const WORK_PER_TRIANGLE: usize = 8;
/// Operands larger than this, in triangles, are not combined.
pub const MAX_TRIANGLES: usize = 60_000;

#[derive(Debug, Clone, Copy)]
struct Plane {
    n: V3,
    w: f64,
}

impl Plane {
    fn flip(&mut self) {
        self.n = [-self.n[0], -self.n[1], -self.n[2]];
        self.w = -self.w;
    }
}

/// A convex polygon and which input mesh it came from.
#[derive(Debug, Clone)]
pub struct Poly {
    v: Vec<V3>,
    plane: Plane,
    pub tag: u32,
}

impl Poly {
    pub fn triangle(a: V3, b: V3, c: V3, tag: u32) -> Option<Poly> {
        let n = unit(cross(sub(b, a), sub(c, a)))?;
        Some(Poly {
            v: vec![a, b, c],
            plane: Plane { n, w: dot(n, a) },
            tag,
        })
    }

    fn flip(&mut self) {
        self.v.reverse();
        self.plane.flip();
    }

    pub fn vertices(&self) -> &[V3] {
        &self.v
    }
}

const NONE: u32 = u32::MAX;

struct Node {
    plane: Option<Plane>,
    front: u32,
    back: u32,
    polys: Vec<Poly>,
}

struct Tree {
    nodes: Vec<Node>,
}

struct Ctx {
    eps: f64,
    /// Placements still allowed.
    left: usize,
}

impl Ctx {
    fn spend(&mut self, n: usize) -> Option<()> {
        let enough = n <= self.left;
        self.left = self.left.saturating_sub(n);
        enough.then_some(())
    }
}

const COPLANAR: u8 = 0;
const FRONT: u8 = 1;
const BACK: u8 = 2;

/// Sorts `poly` against `plane` into the four lists; a coplanar polygon
/// goes to `co_front` or `co_back` by its facing.
fn split(
    plane: &Plane,
    poly: Poly,
    eps: f64,
    co_front: &mut Vec<Poly>,
    co_back: &mut Vec<Poly>,
    front: &mut Vec<Poly>,
    back: &mut Vec<Poly>,
) {
    let mut kind = COPLANAR;
    let types: Vec<u8> = poly
        .v
        .iter()
        .map(|&p| {
            let t = dot(plane.n, p) - plane.w;
            let k = if t < -eps {
                BACK
            } else if t > eps {
                FRONT
            } else {
                COPLANAR
            };
            kind |= k;
            k
        })
        .collect();
    match kind {
        COPLANAR => {
            if dot(plane.n, poly.plane.n) > 0.0 {
                co_front.push(poly)
            } else {
                co_back.push(poly)
            }
        }
        FRONT => front.push(poly),
        BACK => back.push(poly),
        _ => {
            let n = poly.v.len();
            let mut f = Vec::with_capacity(n + 1);
            let mut b = Vec::with_capacity(n + 1);
            for i in 0..n {
                let j = (i + 1) % n;
                let (ti, tj) = (types[i], types[j]);
                let (vi, vj) = (poly.v[i], poly.v[j]);
                if ti != BACK {
                    f.push(vi);
                }
                if ti != FRONT {
                    b.push(vi);
                }
                if (ti | tj) == FRONT | BACK {
                    let d = dot(plane.n, sub(vj, vi));
                    let t = if d != 0.0 {
                        (plane.w - dot(plane.n, vi)) / d
                    } else {
                        0.5
                    };
                    let v = lerp(vi, vj, t.clamp(0.0, 1.0));
                    f.push(v);
                    b.push(v);
                }
            }
            if f.len() >= 3 {
                front.push(Poly {
                    v: f,
                    plane: poly.plane,
                    tag: poly.tag,
                });
            }
            if b.len() >= 3 {
                back.push(Poly {
                    v: b,
                    plane: poly.plane,
                    tag: poly.tag,
                });
            }
        }
    }
}

impl Tree {
    fn new(polys: Vec<Poly>, cx: &mut Ctx) -> Option<Tree> {
        let mut t = Tree {
            nodes: vec![Node {
                plane: None,
                front: NONE,
                back: NONE,
                polys: Vec::new(),
            }],
        };
        t.build(polys, cx)?;
        Some(t)
    }

    fn add_node(&mut self) -> u32 {
        self.nodes.push(Node {
            plane: None,
            front: NONE,
            back: NONE,
            polys: Vec::new(),
        });
        (self.nodes.len() - 1) as u32
    }

    fn build(&mut self, polys: Vec<Poly>, cx: &mut Ctx) -> Option<()> {
        let mut stack = vec![(0u32, polys)];
        while let Some((id, polys)) = stack.pop() {
            if polys.is_empty() {
                continue;
            }
            cx.spend(polys.len())?;
            let node = &mut self.nodes[id as usize];
            let plane = *node.plane.get_or_insert(polys[0].plane);
            let (mut f, mut b) = (Vec::new(), Vec::new());
            let mut co = std::mem::take(&mut node.polys);
            let mut co_back = Vec::new();
            for p in polys {
                split(&plane, p, cx.eps, &mut co, &mut co_back, &mut f, &mut b);
            }
            co.append(&mut co_back);
            self.nodes[id as usize].polys = co;
            if !f.is_empty() {
                let child = match self.nodes[id as usize].front {
                    NONE => {
                        let c = self.add_node();
                        self.nodes[id as usize].front = c;
                        c
                    }
                    c => c,
                };
                stack.push((child, f));
            }
            if !b.is_empty() {
                let child = match self.nodes[id as usize].back {
                    NONE => {
                        let c = self.add_node();
                        self.nodes[id as usize].back = c;
                        c
                    }
                    c => c,
                };
                stack.push((child, b));
            }
        }
        Some(())
    }

    /// Solid becomes empty space and the reverse.
    fn invert(&mut self) {
        for n in &mut self.nodes {
            for p in &mut n.polys {
                p.flip();
            }
            if let Some(pl) = &mut n.plane {
                pl.flip();
            }
            std::mem::swap(&mut n.front, &mut n.back);
        }
    }

    /// The parts of `polys` outside this tree's solid.
    fn clip_polys(&self, polys: Vec<Poly>, cx: &mut Ctx) -> Option<Vec<Poly>> {
        let mut out = Vec::new();
        let mut stack = vec![(0u32, polys)];
        while let Some((id, polys)) = stack.pop() {
            cx.spend(polys.len())?;
            let node = &self.nodes[id as usize];
            let Some(plane) = node.plane else {
                out.extend(polys);
                continue;
            };
            let (mut f, mut b) = (Vec::new(), Vec::new());
            let (mut cf, mut cb) = (Vec::new(), Vec::new());
            for p in polys {
                split(&plane, p, cx.eps, &mut cf, &mut cb, &mut f, &mut b);
            }
            f.append(&mut cf);
            b.append(&mut cb);
            if node.front != NONE {
                stack.push((node.front, f));
            } else {
                out.extend(f);
            }
            if node.back != NONE {
                stack.push((node.back, b));
            }
        }
        Some(out)
    }

    /// Removes from this tree the polygons inside `other`'s solid.
    fn clip_to(&mut self, other: &Tree, cx: &mut Ctx) -> Option<()> {
        for i in 0..self.nodes.len() {
            let polys = std::mem::take(&mut self.nodes[i].polys);
            self.nodes[i].polys = other.clip_polys(polys, cx)?;
        }
        Some(())
    }

    fn all(self) -> Vec<Poly> {
        self.nodes.into_iter().flat_map(|n| n.polys).collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Union,
    Difference,
    Intersection,
}

fn bounds(p: &[Poly]) -> Option<(V3, V3)> {
    let mut lo = [f64::INFINITY; 3];
    let mut hi = [f64::NEG_INFINITY; 3];
    for v in p.iter().flat_map(|p| &p.v) {
        for k in 0..3 {
            lo[k] = lo[k].min(v[k]);
            hi[k] = hi[k].max(v[k]);
        }
    }
    (lo[0] <= hi[0]).then_some((lo, hi))
}

/// How far off a solid's own figures may be: the share of its area (or of
/// area times size) that may be missing for it still to count as closed, and
/// of its volume a difference may gain, or lose beyond the cutter's. A boolean of this
/// module is itself closed only to a few percent (coplanar faces), and is the
/// first operand of the next one; a shell written with faces left out is off
/// by far more.
const OPENNESS: f64 = 0.1;

/// What a set of triangles says of itself as the boundary of a solid. For a
/// closed one the area vectors add up to nothing and the first moments of
/// the area vectors are the volume, the same on each axis and nothing across
/// them (the divergence theorem), however its triangles meet: points shared
/// or not, T-junctions or not.
#[derive(Default, Clone, Copy)]
struct Flux {
    area: f64,
    sum: V3,
    moment: [V3; 3],
    size: f64,
}

impl Flux {
    /// Adds a polygon, its points taken from `o`.
    fn add(&mut self, p: &Poly, o: V3) {
        for k in 1..p.v.len() - 1 {
            let [a, b, c] = [p.v[0], p.v[k], p.v[k + 1]].map(|q| sub(q, o));
            let n = cross(sub(b, a), sub(c, a)).map(|x| x / 2.0);
            self.area += dot(n, n).sqrt();
            for i in 0..3 {
                let mid = (a[i] + b[i] + c[i]) / 3.0;
                self.sum[i] += n[i];
                for j in 0..3 {
                    self.moment[i][j] += mid * n[j];
                }
                self.size = self.size.max(a[i].abs()).max(b[i].abs()).max(c[i].abs());
            }
        }
    }

    fn volume(&self) -> f64 {
        (self.moment[0][0] + self.moment[1][1] + self.moment[2][2]) / 3.0
    }

    fn closed(&self) -> bool {
        let tol = OPENNESS * self.area;
        let v = self.volume();
        self.sum.iter().all(|s| s.abs() <= tol)
            && (0..3).all(|i| {
                (0..3).all(|j| {
                    let want = if i == j { v } else { 0.0 };
                    (self.moment[i][j] - want).abs() <= tol * self.size
                })
            })
    }
}

/// The operand with each of its solids facing outward (one written inside
/// out is turned, piece by piece as its tags say, then as a whole) and its
/// volume, or `None` when it does not close.
fn outward(mut polys: Vec<Poly>) -> Option<(Vec<Poly>, f64)> {
    let o = polys.first()?.v[0];
    let mut pieces: HashMap<u32, Flux> = HashMap::new();
    for p in &polys {
        pieces.entry(p.tag).or_default().add(p, o);
    }
    let inward: HashSet<u32> = pieces
        .iter()
        .filter(|(_, f)| f.closed() && f.volume() < 0.0)
        .map(|(&tag, _)| tag)
        .collect();
    let mut whole = Flux::default();
    for p in &mut polys {
        if inward.contains(&p.tag) {
            p.flip();
        }
        whole.add(p, o);
    }
    if !whole.closed() {
        return None;
    }
    let volume = whole.volume();
    if volume < 0.0 {
        polys.iter_mut().for_each(Poly::flip);
    }
    Some((polys, volume.abs()))
}

/// The volume a set of polygons encloses.
fn volume_of(polys: &[Poly]) -> f64 {
    let Some(o) = polys.first().map(|p| p.v[0]) else {
        return 0.0;
    };
    let mut flux = Flux::default();
    for p in polys {
        flux.add(p, o);
    }
    flux.volume()
}

/// `a op b`. `None` when an operand is not closed, a work bound is reached
/// ([`WORK`], or what is `left` for the file, which this takes from), or a
/// difference came out of a size it cannot have.
pub fn combine(op: Op, a: Vec<Poly>, b: Vec<Poly>, left: &mut usize) -> Option<Vec<Poly>> {
    let most = WORK.min(*left);
    let mut cx = Ctx {
        eps: 0.0,
        left: most,
    };
    let out = merge(op, a, b, &mut cx);
    *left -= most - cx.left;
    out
}

fn merge(op: Op, a: Vec<Poly>, b: Vec<Poly>, cx: &mut Ctx) -> Option<Vec<Poly>> {
    cx.spend(a.len() + b.len())?;
    let (Some(ba), Some(bb)) = (bounds(&a), bounds(&b)) else {
        return Some(match op {
            Op::Union => a.into_iter().chain(b).collect(),
            Op::Difference => a,
            Op::Intersection => Vec::new(),
        });
    };
    let size = (0..3)
        .map(|k| ba.1[k].max(bb.1[k]) - ba.0[k].min(bb.0[k]))
        .fold(0.0f64, f64::max);
    let eps = (size * 1e-7).max(1e-12);
    let apart = (0..3).any(|k| ba.1[k] < bb.0[k] - eps || bb.1[k] < ba.0[k] - eps);
    if apart {
        return Some(match op {
            Op::Union => a.into_iter().chain(b).collect(),
            Op::Difference => a,
            Op::Intersection => Vec::new(),
        });
    }
    let ((a, va), (b, vb)) = (outward(a)?, outward(b)?);
    cx.eps = eps;
    let mut ta = Tree::new(a, cx)?;
    let mut tb = Tree::new(b, cx)?;
    match op {
        Op::Union => {
            ta.clip_to(&tb, cx)?;
            tb.clip_to(&ta, cx)?;
            tb.invert();
            tb.clip_to(&ta, cx)?;
            tb.invert();
            ta.build(tb.all(), cx)?;
            Some(ta.all())
        }
        Op::Difference => {
            ta.invert();
            ta.clip_to(&tb, cx)?;
            tb.clip_to(&ta, cx)?;
            tb.invert();
            tb.clip_to(&ta, cx)?;
            tb.invert();
            ta.build(tb.all(), cx)?;
            ta.invert();
            let out = ta.all();
            // A cutter takes no more than its own volume, and adds none. A
            // tree built from faces with a gap or a fold in them, however
            // small, can do either.
            let v = volume_of(&out);
            let slack = OPENNESS * va;
            // Nor can it be inside out.
            (v >= (va - vb).max(0.0) - slack && v <= va + slack).then_some(out)
        }
        Op::Intersection => {
            ta.invert();
            tb.clip_to(&ta, cx)?;
            tb.invert();
            ta.clip_to(&tb, cx)?;
            tb.clip_to(&ta, cx)?;
            ta.build(tb.all(), cx)?;
            ta.invert();
            Some(ta.all())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn combine(op: Op, a: Vec<Poly>, b: Vec<Poly>) -> Option<Vec<Poly>> {
        super::combine(op, a, b, &mut { usize::MAX })
    }

    #[test]
    fn a_boolean_takes_from_what_the_file_has_left() {
        let run = |left: &mut usize| {
            let wall = bx([0.0, 0.0, 0.0], [4.0, 0.3, 3.0]);
            let hole = bx([1.0, -1.0, 1.0], [2.0, 1.0, 2.0]);
            super::combine(Op::Difference, wall, hole, left)
        };
        let mut left = 1_000_000;
        assert!(run(&mut left).is_some());
        let cost = 1_000_000 - left;
        // Twice what one takes, less one: the second is given up.
        let mut left = 2 * cost - 1;
        assert!(run(&mut left).is_some());
        assert_eq!(left, cost - 1);
        assert!(run(&mut left).is_none());
        assert_eq!(left, 0);
    }

    fn bx(lo: V3, hi: V3) -> Vec<Poly> {
        let c = |i: usize| {
            [
                if i & 1 == 0 { lo[0] } else { hi[0] },
                if i & 2 == 0 { lo[1] } else { hi[1] },
                if i & 4 == 0 { lo[2] } else { hi[2] },
            ]
        };
        let quads = [
            [0, 2, 3, 1],
            [4, 5, 7, 6],
            [0, 1, 5, 4],
            [2, 6, 7, 3],
            [0, 4, 6, 2],
            [1, 3, 7, 5],
        ];
        let mut out = Vec::new();
        for q in quads {
            out.push(Poly::triangle(c(q[0]), c(q[1]), c(q[2]), 0).unwrap());
            out.push(Poly::triangle(c(q[0]), c(q[2]), c(q[3]), 0).unwrap());
        }
        out
    }

    /// Signed volume by the divergence theorem.
    fn volume(p: &[Poly]) -> f64 {
        p.iter()
            .map(|p| {
                (1..p.v.len() - 1)
                    .map(|k| dot(p.v[0], cross(p.v[k], p.v[k + 1])) / 6.0)
                    .sum::<f64>()
            })
            .sum()
    }

    #[test]
    fn the_box_is_outward() {
        assert!((volume(&bx([0.0; 3], [1.0, 2.0, 3.0])) - 6.0).abs() < 1e-12);
    }

    #[test]
    fn a_hole_through_a_wall() {
        let wall = bx([0.0, 0.0, 0.0], [4.0, 0.3, 3.0]);
        let hole = bx([1.0, -1.0, 1.0], [2.0, 1.0, 2.0]);
        let r = combine(Op::Difference, wall, hole).unwrap();
        assert!((volume(&r) - (4.0 * 0.3 * 3.0 - 0.3)).abs() < 1e-9);
    }

    #[test]
    fn union_and_intersection_of_overlapping_boxes() {
        let a = bx([0.0; 3], [2.0; 3]);
        let b = bx([1.0; 3], [3.0; 3]);
        let u = combine(Op::Union, a.clone(), b.clone()).unwrap();
        assert!((volume(&u) - 15.0).abs() < 1e-9);
        let i = combine(Op::Intersection, a, b).unwrap();
        assert!((volume(&i) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn an_operand_written_inside_out_is_turned() {
        let mut wall = bx([0.0, 0.0, 0.0], [4.0, 0.3, 3.0]);
        let mut hole = bx([1.0, -1.0, 1.0], [2.0, 1.0, 2.0]);
        wall.iter_mut().chain(&mut hole).for_each(Poly::flip);
        let r = combine(Op::Difference, wall, hole).unwrap();
        assert!(
            (volume(&r) - (4.0 * 0.3 * 3.0 - 0.3)).abs() < 1e-9,
            "{}",
            volume(&r)
        );
    }

    #[test]
    fn an_operand_that_does_not_close_is_not_cut_with() {
        let wall = bx([0.0; 3], [4.0, 0.3, 3.0]);
        // Two facing sides of a box, which cancel as area vectors, and the
        // box with one side left out.
        let cube = bx([1.0, -1.0, 1.0], [2.0, 1.0, 2.0]);
        for open in [cube[..4].to_vec(), cube[2..].to_vec()] {
            assert!(combine(Op::Difference, wall.clone(), open.clone()).is_none());
            assert!(combine(Op::Difference, open, wall.clone()).is_none());
        }
    }

    #[test]
    fn a_difference_of_an_impossible_size_is_given_up() {
        // A wedge without its thin end: too little is missing for its figures
        // to show it, and the tree it makes has no end that way.
        let wall = bx([-100.0, 0.0, 0.0], [20.0, 0.05, 1.0]);
        let [a, b, c] = [[0.0, 0.0], [10.0, 0.0], [0.0, 0.01]].map(|p: [f64; 2]| {
            let at = |z| [p[0], p[1], z];
            (at(-1.0), at(2.0))
        });
        let wedge: Vec<Poly> = [
            (a.0, c.0, b.0),
            (a.1, b.1, c.1),
            (a.0, b.0, b.1),
            (a.0, b.1, a.1),
            (b.0, c.0, c.1),
            (b.0, c.1, b.1),
        ]
        .iter()
        .map(|&(p, q, r)| Poly::triangle(p, q, r, 0).unwrap())
        .collect();
        assert!(outward(wedge.clone()).is_some());
        assert!(combine(Op::Difference, wall, wedge).is_none());
    }

    #[test]
    fn disjoint_operands_are_not_split() {
        let a = bx([0.0; 3], [1.0; 3]);
        let b = bx([5.0; 3], [6.0; 3]);
        assert_eq!(
            combine(Op::Difference, a.clone(), b).unwrap().len(),
            a.len()
        );
    }
}
