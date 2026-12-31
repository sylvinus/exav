//! STEP parts and assemblies (AP203, AP214, AP242) into a [`Scene`]: the
//! solids and surface models of each product as triangles in metres, placed
//! as the assembly places them, with their colours and names.
//!
//! Each occurrence of a product is an element, its `class` the path of names
//! from below the root of the assembly, its `node` the assembly holding it.
//! A tessellated shape is drawn unless it stands for an exact one that is:
//! the one its link names, or without a link one with the same box.
//! Dimensions, tolerances and notes (PMI) and wireframes are not drawn, and
//! are counted in the warnings.
//!
//! Bounded on any input: references are followed to a fixed depth, an
//! assembly that holds itself is not entered again, occurrences are counted
//! against [`Limits::max_parts`], polygons give up past an amount of work, each
//! and all together, and all triangles made, kept or not, come out of one
//! budget.

mod geometry;
mod style;
mod tessellated;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::rc::Rc;

use super::brep::math::{V3, Xf, sub};
use super::brep::{Budget, Color, Piece, triangulate};
use super::mesh::{DEFAULT_MAX_TRIANGLES, Element, Node, Part, Scene, SceneBuilder, Warnings};
pub use super::part21::is_step_model;
use super::part21::{self, StepFile, Value};
use tessellated::{Faceted, Found, Rep, bounds, is_tessellated};

/// The most occurrences of parts and assemblies by default.
pub const DEFAULT_MAX_PARTS: usize = 100_000;

/// The key of `warnings.unsupported` that counts the dimensions, tolerances
/// and notes, which are not geometry.
pub const ANNOTATIONS: &str = "annotations";

/// Deepest chain of assemblies in assemblies, and of shapes mapped into
/// shapes.
const MAX_DEPTH: usize = 32;

/// Most bytes of a part's name, and of its path of names.
const MAX_NAME: usize = 128;
const MAX_PATH: usize = 512;

/// How much a reader may produce.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Most triangles in the scene; parts past it are left out and counted
    /// in `warnings.truncated`.
    pub max_triangles: usize,
    /// Most occurrences of parts and assemblies placed, `usize::MAX` for no
    /// limit; those past it are left out and counted in
    /// `warnings.truncated`.
    pub max_parts: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_triangles: DEFAULT_MAX_TRIANGLES,
            max_parts: DEFAULT_MAX_PARTS,
        }
    }
}

/// Why a file was not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Step(part21::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Step(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

/// Metres per length unit and radians per angle unit of a representation
/// context.
#[derive(Debug, Clone, Copy)]
struct Units {
    length: f64,
    angle: f64,
}

impl Default for Units {
    /// Millimetres and radians, what most writers use.
    fn default() -> Self {
        Units {
            length: 1e-3,
            angle: 1.0,
        }
    }
}

/// The state while one file is read.
struct Reader<'a> {
    f: &'a StepFile<'a>,
    warnings: Warnings,
    budget: Budget,
    /// Records still allowed to be followed: a curve or a shape that lists
    /// the next one twice, many levels down, is followed exponentially often.
    visits: usize,
    /// Radians per plane angle unit of the representation being meshed.
    angle: f64,
    /// Edge curve -> its points.
    edges: HashMap<u32, Rc<Vec<V3>>>,
    /// Item -> its `STYLED_ITEM`.
    styles: HashMap<u32, u32>,
    colors: HashMap<u32, Option<Color>>,
    units: HashMap<u32, Units>,
    /// Representation -> the ones a relationship without a transformation
    /// makes one with it.
    linked: HashMap<u32, Vec<u32>>,
    /// Representation -> what its own items give.
    items: HashMap<u32, Rc<Rep>>,
    /// (Representation, tessellated item of it) -> its pieces, in metres.
    faceted: HashMap<(u32, u32), Rc<Vec<Piece>>>,
    /// The shells that gave triangles since the list was last taken.
    drawn: Vec<u32>,
    /// `COORDINATES_LIST` -> its points, in the file's units.
    coordinates: HashMap<u32, Option<Rc<Vec<V3>>>>,
    /// Values still allowed to be read from the index lists of tessellated
    /// faces: a face listed by many items is read by each.
    listed: usize,
}

impl<'a> Reader<'a> {
    fn unsupported(&mut self, ty: &[u8]) {
        *self
            .warnings
            .unsupported
            .entry(String::from_utf8_lossy(ty).into_owned())
            .or_insert(0) += 1;
    }

    fn invalid(&mut self) {
        self.warnings.invalid = self.warnings.invalid.saturating_add(1);
    }

    fn visit(&mut self) -> Option<()> {
        self.follow(1)
    }

    /// Takes `n` records from those still allowed; past the last one, no
    /// other is followed.
    fn follow(&mut self, n: usize) -> Option<()> {
        let left = self.visits.checked_sub(n);
        self.visits = left.unwrap_or(0);
        left.map(|_| ())
    }

    /// The representations that are one with `reps`, those included.
    fn closure(&mut self, reps: &[u32]) -> Vec<u32> {
        let mut seen: HashSet<u32> = HashSet::new();
        let mut out = Vec::new();
        let mut stack: Vec<u32> = reps.iter().rev().copied().collect();
        while let Some(r) = stack.pop() {
            if self.visit().is_none() {
                self.invalid();
                break;
            }
            if seen.insert(r) {
                out.push(r);
                if let Some(l) = self.linked.get(&r) {
                    stack.extend(l.iter().rev());
                }
            }
        }
        out
    }

    /// The units of a representation's context.
    fn units_of(&mut self, rep: u32) -> Units {
        let Some(context) = self
            .f
            .records(rep)
            .and_then(|r| r.into_iter().find_map(|(_, p)| p.get(2)?.id()))
        else {
            return Units::default();
        };
        if let Some(u) = self.units.get(&context) {
            return *u;
        }
        let mut units = Units::default();
        let records = self.f.records(context).unwrap_or_default();
        let list = records
            .iter()
            .find(|r| r.0 == b"GLOBAL_UNIT_ASSIGNED_CONTEXT")
            .and_then(|r| r.1.first())
            .and_then(Value::list)
            .unwrap_or(&[]);
        for id in list.iter().filter_map(Value::id) {
            let Some(records) = self.f.records(id) else {
                continue;
            };
            let has = |n: &[u8]| records.iter().any(|r| r.0 == n);
            let Some(factor) = self.unit(id, 0).filter(|f| f.is_finite() && *f > 0.0) else {
                continue;
            };
            if has(b"LENGTH_UNIT") {
                units.length = factor;
            } else if has(b"PLANE_ANGLE_UNIT") {
                units.angle = factor;
            }
        }
        self.units.insert(context, units);
        units
    }

    /// The size of a unit in metres or radians.
    fn unit(&self, id: u32, depth: u32) -> Option<f64> {
        if depth > 4 {
            return None;
        }
        let records = self.f.records(id)?;
        let of = |name: &[u8]| records.iter().find(|r| r.0 == name).map(|r| &r.1);
        if let Some(si) = of(b"SI_UNIT") {
            // (prefix, name), after the dimensions in a simple instance.
            let prefix = si.iter().rev().nth(1).and_then(Value::enumeration);
            return Some(match prefix {
                Some(b"KILO") => 1e3,
                Some(b"DECI") => 1e-1,
                Some(b"CENTI") => 1e-2,
                Some(b"MILLI") => 1e-3,
                Some(b"MICRO") => 1e-6,
                Some(b"NANO") => 1e-9,
                _ => 1.0,
            });
        }
        // (name, measure with unit)
        let measure = of(b"CONVERSION_BASED_UNIT")?.last()?.id()?;
        let records = self.f.records(measure)?;
        let p = records.iter().find(|r| r.1.len() >= 2).map(|r| &r.1)?;
        let value = p.first()?.num()?;
        Some(value * self.unit(p.get(1)?.id()?, depth + 1)?)
    }

    /// What a representation's own items give: the exact ones meshed, the
    /// tessellated ones listed. Shapes mapped into it are followed by
    /// [`Reader::shape`].
    fn own(&mut self, rep: u32) -> Rc<Rep> {
        if let Some(r) = self.items.get(&rep) {
            return r.clone();
        }
        let units = self.units_of(rep);
        self.angle = units.angle;
        let color = self.styled(rep);
        let mut own = Rep::default();
        let mut pieces = Vec::new();
        let to_metres = Xf::scaling(units.length);
        self.drawn.clear();
        for item in self.list_of(rep) {
            if self.f.type_name(item).is_some_and(is_tessellated) {
                own.faceted.push(item);
                continue;
            }
            let mut made = self.solid(item, color);
            if made.is_empty() {
                continue;
            }
            for p in &mut made {
                p.mesh.transform(&to_metres);
            }
            own.bodies
                .push(bounds(made.iter().flat_map(|p| p.mesh.p.iter().copied())));
            own.drawn.push(item);
            pieces.append(&mut made);
        }
        own.drawn.append(&mut self.drawn);
        own.pieces = Rc::new(pieces);
        let own = Rc::new(own);
        self.items.insert(rep, own.clone());
        own
    }

    /// The items of a representation.
    fn list_of(&self, rep: u32) -> Vec<u32> {
        self.f
            .records(rep)
            .and_then(|r| {
                r.into_iter().find_map(|(_, p)| {
                    Some(p.get(1)?.list()?.iter().filter_map(Value::id).collect())
                })
            })
            .unwrap_or_default()
    }

    /// The placement of `id` in metres, in the context of `rep`.
    fn placed(&mut self, id: u32, rep: u32) -> Option<Xf> {
        let mut x = self.axis(id)?;
        let length = self.units_of(rep).length;
        x.c[3] = x.c[3].map(|v| v * length);
        x.is_finite().then_some(x)
    }

    /// The pieces of representations and of those mapped into them, each
    /// with its transform, appended to `out`: the exact ones, then the
    /// tessellated ones that stand for none of them.
    fn shape(&mut self, reps: &[u32], at: &Xf, out: &mut Vec<(Xf, Rc<Vec<Piece>>)>) {
        let mut found = Found::default();
        self.gather(reps, at, &mut Vec::new(), out, &mut found);
        self.add_faceted(found, out);
    }

    /// Gives `pieces` one colour, when the work budget allows the copy.
    fn recolor(&mut self, pieces: &mut Rc<Vec<Piece>>, color: Color) {
        let count = pieces.iter().map(|p| p.mesh.t.len()).sum();
        if self.budget.spend(count).is_some() {
            let mut own = pieces.to_vec();
            for p in &mut own {
                p.color = Some(color);
            }
            *pieces = Rc::new(own);
        }
    }

    /// `path` holds the representations being entered.
    fn gather(
        &mut self,
        reps: &[u32],
        at: &Xf,
        path: &mut Vec<u32>,
        out: &mut Vec<(Xf, Rc<Vec<Piece>>)>,
        found: &mut Found,
    ) {
        for rep in self.closure(reps) {
            if path.len() >= MAX_DEPTH || path.contains(&rep) || self.visit().is_none() {
                self.invalid();
                continue;
            }
            let own = self.own(rep);
            if !own.pieces.is_empty() {
                out.push((*at, own.pieces.clone()));
                found.exact.push((*at, own.clone()));
            }
            if found.reps.insert(rep) {
                found.drawn.extend(&own.drawn);
            }
            let items = self.list_of(rep);
            if self.follow(items.len()).is_none() {
                self.invalid();
                continue;
            }
            found
                .faceted
                .extend(own.faceted.iter().map(|&item| Faceted {
                    rep,
                    item,
                    at: *at,
                    color: None,
                }));
            for item in items {
                let Some((ty, p)) = self.f.get(item) else {
                    continue;
                };
                if ty != b"MAPPED_ITEM" {
                    continue;
                }
                let target = p.get(2).and_then(Value::id);
                let Some((source, origin)) = p
                    .get(1)
                    .and_then(Value::id)
                    .and_then(|m| self.f.params(m))
                    .and_then(|m| Some((m.get(1)?.id()?, m.first()?.id()?)))
                else {
                    self.invalid();
                    continue;
                };
                let placed = target
                    .and_then(|t| self.placed(t, rep))
                    .zip(self.placed(origin, source).and_then(|o| o.inverse()));
                let Some((target, back)) = placed else {
                    self.invalid();
                    continue;
                };
                let (from, aside) = (out.len(), found.faceted.len());
                path.push(rep);
                self.gather(&[source], &at.mul(&target).mul(&back), path, out, found);
                path.pop();
                // A colour given to the mapped item is that of all it shows.
                if let Some(c) = self.styled(item) {
                    for (_, pieces) in &mut out[from..] {
                        self.recolor(pieces, c);
                    }
                    for f in &mut found.faceted[aside..] {
                        f.color = Some(c);
                    }
                }
            }
        }
    }
}

/// A product occurring in an assembly.
struct Occurrence {
    /// The assembly usage.
    id: u32,
    child: u32,
}

/// What the file says of its products.
#[derive(Default)]
struct Products {
    /// Product definition -> its representations.
    shapes: HashMap<u32, Vec<u32>>,
    children: HashMap<u32, Vec<Occurrence>>,
    /// Product definitions used in an assembly.
    used: HashSet<u32>,
    /// Product definitions in file order.
    definitions: Vec<u32>,
    /// Assembly usage -> the relationship that places it.
    placements: HashMap<u32, u32>,
}

/// The name of a product definition's product.
fn name_of(f: &StepFile, definition: u32) -> String {
    let product = f
        .params(definition)
        .and_then(|p| f.params(p.get(2)?.id()?))
        .and_then(|p| f.params(p.get(2)?.id()?));
    let Some(p) = product else {
        return format!("#{definition}");
    };
    let text = |i: usize| {
        p.get(i)
            .and_then(Value::text)
            .filter(|s| !s.trim().is_empty())
    };
    let name = text(1)
        .or_else(|| text(0))
        .unwrap_or_else(|| format!("#{definition}"));
    cut(name, MAX_NAME)
}

/// `s` cut to at most `max` bytes: a name is repeated for every occurrence
/// of its product and every part below it.
fn cut(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// Reads the products, the colours and the links between representations.
/// Returns every representation that has items, in file order.
fn index(r: &mut Reader, products: &mut Products) -> Vec<u32> {
    let f = r.f;
    // Product definition shape -> the definition or assembly usage.
    let mut shapes_of: HashMap<u32, u32> = HashMap::new();
    let mut described: Vec<(u32, u32)> = Vec::new();
    let mut placed: Vec<(u32, u32)> = Vec::new();
    let mut representations = Vec::new();
    let mut annotations = 0u32;
    for id in f.ids() {
        let Some(ty) = f.type_name(id) else { continue };
        // `ADVANCED_BREP_SHAPE_REPRESENTATION` and its like, not what only
        // ends the same.
        if ty.ends_with(b"SHAPE_REPRESENTATION") && ty != b"CONTEXT_DEPENDENT_SHAPE_REPRESENTATION"
        {
            representations.push(id);
            continue;
        }
        if ty.is_empty() {
            // A complex instance: a relationship without a transformation
            // links two representations, as the simple form does.
            let Some(records) = f.records(id) else {
                continue;
            };
            let has = |n: &[u8]| records.iter().any(|r| r.0 == n);
            if has(b"SHAPE_REPRESENTATION_RELATIONSHIP")
                && !has(b"REPRESENTATION_RELATIONSHIP_WITH_TRANSFORMATION")
                && let Some(p) = records
                    .iter()
                    .find(|r| r.0 == b"REPRESENTATION_RELATIONSHIP")
                && let (Some(a), Some(b)) = (
                    p.1.get(2).and_then(Value::id),
                    p.1.get(3).and_then(Value::id),
                )
            {
                r.linked.entry(a).or_default().push(b);
                r.linked.entry(b).or_default().push(a);
            }
            continue;
        }
        const WANTED: [&[u8]; 8] = [
            b"SHAPE_REPRESENTATION_RELATIONSHIP",
            b"PRODUCT_DEFINITION",
            b"PRODUCT_DEFINITION_SHAPE",
            b"SHAPE_DEFINITION_REPRESENTATION",
            b"NEXT_ASSEMBLY_USAGE_OCCURRENCE",
            b"CONTEXT_DEPENDENT_SHAPE_REPRESENTATION",
            b"STYLED_ITEM",
            b"OVER_RIDING_STYLED_ITEM",
        ];
        if ty.starts_with(b"DIMENSIONAL_") && ty.ends_with(b"_REPRESENTATION")
            || ty.ends_with(b"_TOLERANCE")
            || ty == b"DRAUGHTING_CALLOUT"
        {
            annotations = annotations.saturating_add(1);
            continue;
        }
        if !WANTED.contains(&ty) {
            continue;
        }
        if ty == b"PRODUCT_DEFINITION" {
            products.definitions.push(id);
            continue;
        }
        let Some(p) = f.params(id) else { continue };
        let at = |i: usize| p.get(i).and_then(Value::id);
        match ty {
            b"SHAPE_REPRESENTATION_RELATIONSHIP" => {
                if let (Some(a), Some(b)) = (at(2), at(3)) {
                    r.linked.entry(a).or_default().push(b);
                    r.linked.entry(b).or_default().push(a);
                }
            }
            b"PRODUCT_DEFINITION_SHAPE" => {
                if let Some(d) = at(2) {
                    shapes_of.insert(id, d);
                }
            }
            b"SHAPE_DEFINITION_REPRESENTATION" => {
                if let (Some(s), Some(rep)) = (at(0), at(1)) {
                    described.push((s, rep));
                }
            }
            b"NEXT_ASSEMBLY_USAGE_OCCURRENCE" => {
                if let (Some(parent), Some(child)) = (at(3), at(4)) {
                    products
                        .children
                        .entry(parent)
                        .or_default()
                        .push(Occurrence { id, child });
                    products.used.insert(child);
                }
            }
            b"CONTEXT_DEPENDENT_SHAPE_REPRESENTATION" => {
                if let (Some(relation), Some(s)) = (at(0), at(1)) {
                    placed.push((relation, s));
                }
            }
            b"STYLED_ITEM" => {
                if let Some(item) = at(2) {
                    r.styles.entry(item).or_insert(id);
                }
            }
            b"OVER_RIDING_STYLED_ITEM" => {
                if let Some(item) = at(2) {
                    r.styles.insert(item, id);
                }
            }
            _ => {}
        }
    }
    for (s, rep) in described {
        if let Some(d) = shapes_of.get(&s) {
            products.shapes.entry(*d).or_default().push(rep);
        }
    }
    for (relation, s) in placed {
        if let Some(usage) = shapes_of.get(&s) {
            products.placements.insert(*usage, relation);
        }
    }
    if annotations > 0 {
        r.warnings
            .unsupported
            .insert(ANNOTATIONS.to_string(), annotations);
    }
    representations
}

impl Reader<'_> {
    /// Where a child of an assembly goes: from the relationship between
    /// their representations, whichever way round it names them.
    fn placement(&mut self, relation: u32, child: &[u32]) -> Option<Xf> {
        let records = self.f.records(relation)?;
        let of = |name: &[u8]| records.iter().find(|r| r.0 == name).map(|r| &r.1);
        let rel = of(b"REPRESENTATION_RELATIONSHIP")?;
        let (one, two) = (rel.get(2)?.id()?, rel.get(3)?.id()?);
        let transform = of(b"REPRESENTATION_RELATIONSHIP_WITH_TRANSFORMATION")?
            .last()?
            .id()?;
        let (ty, p) = self.f.get(transform)?;
        if ty != b"ITEM_DEFINED_TRANSFORMATION" {
            let ty = ty.to_vec();
            self.unsupported(&ty);
            return None;
        }
        let a = self.placed(p.get(2)?.id()?, one)?;
        let b = self.placed(p.get(3)?.id()?, two)?;
        // The first item is in the first representation, which is the
        // child's unless the second one is.
        let swapped = !child.contains(&one) && child.contains(&two);
        let (from, to) = if swapped { (b, a) } else { (a, b) };
        Some(to.mul(&from.inverse()?))
    }
}

/// Reads a STEP file.
pub fn read(bytes: &[u8], limits: &Limits) -> Result<Scene, Error> {
    let f = StepFile::parse(bytes).map_err(Error::Step)?;
    let work = limits
        .max_triangles
        .saturating_mul(4)
        .saturating_add(1_000_000);
    let mut r = Reader {
        f: &f,
        warnings: Warnings::default(),
        // A part is often one file of a few thousand records whose faces
        // take far more evaluations than that: the most there are.
        budget: Budget::new(usize::MAX, work),
        visits: f.len().saturating_add(64).saturating_mul(64),
        angle: 1.0,
        edges: HashMap::new(),
        styles: HashMap::new(),
        colors: HashMap::new(),
        units: HashMap::new(),
        linked: HashMap::new(),
        items: HashMap::new(),
        faceted: HashMap::new(),
        drawn: Vec::new(),
        coordinates: HashMap::new(),
        listed: bytes.len().saturating_mul(2),
    };
    r.warnings.damaged = f.damaged;
    triangulate::start(work);
    let mut products = Products::default();
    let representations = index(&mut r, &mut products);

    let mut out = SceneBuilder::new(limits.max_triangles);
    let mut origin: Option<V3> = None;
    assemble(&mut r, &products, limits, &mut out, &mut origin);
    // A file that describes no product, or none with a shape: what its
    // representations hold, where it is.
    if out.scene.elements.is_empty() && out.scene.warnings.truncated == 0 {
        let mut done: HashSet<u32> = HashSet::new();
        for rep in representations {
            if done.contains(&rep) {
                continue;
            }
            let reps = r.closure(&[rep]);
            done.extend(&reps);
            let mut shapes = Vec::new();
            r.shape(&reps, &Xf::IDENTITY, &mut shapes);
            let element = Element {
                id: rep,
                ..Element::default()
            };
            add(&mut out, &mut origin, element, &shapes);
        }
    }
    out.scene.origin = origin.unwrap_or([0.0; 3]);
    let mut warnings = r.warnings;
    warnings.truncated = warnings
        .truncated
        .saturating_add(out.scene.warnings.truncated);
    warnings.inexact_faces = triangulate::take_given_up();
    out.scene.warnings = warnings;
    Ok(out.scene)
}

/// One element of the scene from the placed pieces of its shapes.
fn add(
    out: &mut SceneBuilder,
    origin: &mut Option<V3>,
    element: Element,
    shapes: &[(Xf, Rc<Vec<Piece>>)],
) {
    let total: usize = shapes
        .iter()
        .flat_map(|s| s.1.iter())
        .map(|p| p.mesh.t.len())
        .sum();
    if total == 0 {
        return;
    }
    // Checked before the copies are made.
    if total > out.budget {
        out.scene.warnings.truncated = out.scene.warnings.truncated.saturating_add(1);
        return;
    }
    let mut parts = Vec::new();
    for (at, pieces) in shapes {
        for piece in pieces.iter() {
            let mut mesh = piece.mesh.clone();
            mesh.transform(at);
            let o = *origin
                .get_or_insert_with(|| mesh.p.first().map_or([0.0; 3], |p| p.map(f64::round)));
            parts.push(Part {
                color: piece.color,
                positions: mesh.p.iter().map(|p| sub(*p, o)).collect(),
                triangles: mesh.t,
                solid: piece.solid,
                edges: true,
            });
        }
    }
    out.add(element, parts);
}

/// A definition to place: it, where it goes, its parent node, the names
/// above it, and the definitions it is inside.
type ToPlace = (u32, Xf, Option<u32>, String, Vec<u32>);

/// The assemblies from their roots down.
fn assemble(
    r: &mut Reader,
    products: &Products,
    limits: &Limits,
    out: &mut SceneBuilder,
    origin: &mut Option<V3>,
) {
    let f = r.f;
    let mut names: HashMap<u32, String> = HashMap::new();
    let mut name = |d: u32| names.entry(d).or_insert_with(|| name_of(f, d)).clone();
    let mut stack: Vec<ToPlace> = products
        .definitions
        .iter()
        .rev()
        .filter(|d| !products.used.contains(d))
        .map(|&d| (d, Xf::IDENTITY, None, String::new(), Vec::new()))
        .collect();
    let mut placed = 0usize;
    while let Some((definition, at, parent, above, mut inside)) = stack.pop() {
        if placed >= limits.max_parts {
            out.scene.warnings.truncated = out
                .scene
                .warnings
                .truncated
                .saturating_add(1 + stack.len() as u32);
            return;
        }
        placed += 1;
        let own = name(definition);
        // The root's name is in every path, so it is in none.
        let path = match (parent, above.is_empty()) {
            (None, _) => String::new(),
            (Some(_), true) => own.clone(),
            (Some(_), false) => cut(format!("{above} / {own}"), MAX_PATH),
        };
        let reps = products
            .shapes
            .get(&definition)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let children = products
            .children
            .get(&definition)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let node = if children.is_empty() {
            parent
        } else {
            let index = out.scene.nodes.len() as u32;
            out.scene.nodes.push(Node {
                id: definition,
                class: "PRODUCT".to_string(),
                name: own.clone(),
                parent,
                elevation: None,
            });
            Some(index)
        };
        let mut shapes = Vec::new();
        r.shape(reps, &at, &mut shapes);
        let element = Element {
            id: definition,
            class: if path.is_empty() {
                own.clone()
            } else {
                path.clone()
            },
            name: own,
            node,
            ..Element::default()
        };
        add(out, origin, element, &shapes);
        inside.push(definition);
        // The representations `reps` show by a mapped item, once asked for.
        let mut mapped: Option<HashSet<u32>> = None;
        for o in children.iter().rev() {
            if inside.contains(&o.child) || inside.len() >= MAX_DEPTH {
                r.invalid();
                continue;
            }
            // More waiting than may be placed: the rest is counted, not kept.
            if stack.len() >= limits.max_parts - placed {
                out.scene.warnings.truncated = out.scene.warnings.truncated.saturating_add(1);
                continue;
            }
            let child_reps = r.closure(
                products
                    .shapes
                    .get(&o.child)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]),
            );
            // An occurrence placed by a mapped item of its parent's shape has
            // no relationship of its own, and is drawn there.
            let Some(&relation) = products.placements.get(&o.id) else {
                let mapped = mapped.get_or_insert_with(|| r.mapped_into(reps));
                if !child_reps.is_empty() && !child_reps.iter().any(|c| mapped.contains(c)) {
                    r.invalid();
                }
                continue;
            };
            let Some(x) = r.placement(relation, &child_reps) else {
                r.invalid();
                continue;
            };
            stack.push((o.child, at.mul(&x), node, path.clone(), inside.clone()));
        }
    }
}

impl Reader<'_> {
    /// The representations that `reps` show by a mapped item.
    fn mapped_into(&mut self, reps: &[u32]) -> HashSet<u32> {
        let mut sources = HashSet::new();
        for rep in self.closure(reps) {
            let items = self.list_of(rep);
            if self.follow(items.len()).is_none() {
                self.invalid();
                break;
            }
            sources.extend(items.into_iter().filter_map(|item| {
                let (ty, p) = self.f.get(item)?;
                (ty == b"MAPPED_ITEM")
                    .then(|| self.f.params(p.get(1)?.id()?)?.get(1)?.id())
                    .flatten()
            }));
        }
        sources
    }
}
