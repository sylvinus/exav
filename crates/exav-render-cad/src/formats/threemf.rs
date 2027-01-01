//! 3MF (3D Manufacturing Format) models into a [`Scene`], one element per
//! build item.
//!
//! Written from the 3MF Core Specification. A 3MF file is a ZIP package read
//! by exav-unpack's package reader; the 3D model part is the target of the
//! package's StartPart relationship (`3D/3dmodel.model` when it names none)
//! and is read as a stream of XML events (exav-unpack's XML reader), so a
//! model costs the memory of its vertices and triangles and no tree.
//!
//! Read: the model's `unit` (millimeter by default, see [`Scene::unit`]); the
//! objects with their meshes and components; the `basematerials` groups and
//! the materials extension's `colorgroup`s, and the `pid`, `pindex`, `p1`,
//! `p2`, `p3` of objects and triangles that point into them (a triangle of a
//! base material takes the colour of its first corner's material, one of a
//! colour group has the colour of each of its corners; the alpha of a colour
//! is not used); the materials extension's textures (`texture2d`, with its
//! tile styles and filter, and `texture2dgroup`, whose `tex2coord`s a
//! triangle's `p1`, `p2` and `p3` name), which are parts of the package: PNG,
//! JPEG or WebP, read by name within [`Limits::max_image_bytes`] and held to
//! [`Limits::textures`], the triangles of one texture being a batch of their
//! own with the texture's material; and the build items with their
//! `transform`, applied as the
//! specification says (row vectors, the last three numbers move) after the
//! transforms of the components above the mesh. A transform that mirrors
//! turns the triangles so that they keep facing out. Only what a build item
//! reaches is drawn: an object that no item refers to is not part of the
//! model. Both sides of every triangle are drawn.
//!
//! The texture coordinates of 3MF start at the bottom left of the image; they
//! are turned to start at the top, as the other formats' do. An image that is
//! not in the package, is not a PNG, JPEG or WebP, or would pass the room the
//! images have, is counted in `warnings.textures_unreadable` and the triangles that
//! name it have no colour.
//!
//! The production extension's `path`, on a build item or a component of the
//! root model, names the other model part of the package that holds the
//! object. Such a part is read as the root is, within what is left of
//! [`Limits::max_part_bytes`] (it is the most that all the model parts may
//! inflate to together); its objects and material groups are its own, its
//! build items are ignored, and its `unit` is converted to the root's. A part
//! that is missing, or is a component's that names a path itself (only the
//! root may), counts in `warnings.invalid`; one that is too large, or that
//! the budget has no room for, leaves the model partial (`warnings.truncated`).
//!
//! Left out and counted in `warnings.unsupported`: objects of type `support`
//! (a consumer may ignore them, and the figures of the part are those of the
//! part), objects of type `other` that a component names (key `other-object`;
//! the specification keeps them out of the build, directly or through
//! components, and some slicers write them as parts of their objects), and the
//! content of the extensions this reader does not draw (composite and multi
//! properties, slices, beam lattices and the others, which sit in namespaces
//! of their own; key `other` for one this reader has no name for).
//! A reference to an object that is missing, defined later in the file, or of
//! type `other` from a build item, or a transform that is not twelve finite
//! numbers, is counted in `warnings.invalid` and the item or component
//! dropped; a component can only name an object of its own part defined
//! before it, as the specification says, so the references have no cycle.
//!
//! A DTD is refused. The work is bounded: the triangles and components
//! visited, those of every instance of an object included, are limited to a
//! multiple of the triangle budget, and the vertices and triangles kept from
//! the file, in all its parts, are limited by the budget too.

use std::cell::Cell;
use std::collections::{BTreeMap, HashMap};
use std::fmt;

use exav_unpack::package::{Package, PartError};
use exav_unpack::xml;
use quick_xml::NsReader;
use quick_xml::events::attributes::Attribute;
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::ResolveResult;

use super::mesh::{
    DEFAULT_MAX_TRIANGLES, LengthUnit, Map, Material, Materials, Scene, TextureLimits, Wrap,
};
use super::soup::{Corner, MAX_NAME, NO_UV, Soup};

/// Why a file was not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Not a ZIP package.
    NotZip,
    /// A ZIP package with no 3D model part.
    NoModel,
    /// The 3D model part is in the package and cannot be read: a method of
    /// compression the package reader does not inflate, or a damaged stream.
    Unreadable,
    /// The model part is encrypted.
    Encrypted,
    /// Nothing can be drawn, and what the file holds is of these kinds,
    /// which are not drawn.
    Unsupported(String),
    /// The model part holds more than [`Limits::max_part_bytes`].
    TooLarge,
    /// The model part is not a 3MF model.
    Invalid(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotZip => f.write_str("not a 3MF file: not a ZIP package"),
            Error::NoModel => f.write_str("the 3MF file has no 3D model part"),
            Error::Unreadable => f.write_str("the 3MF model part cannot be read"),
            Error::Encrypted => f.write_str("the 3MF model part is encrypted"),
            Error::Unsupported(what) => {
                write!(f, "unsupported 3MF file: it needs {what}, not drawn")
            }
            Error::TooLarge => f.write_str("the 3MF model part is too large"),
            Error::Invalid(why) => write!(f, "invalid 3MF model: {why}"),
        }
    }
}

impl std::error::Error for Error {}

/// How much a reader may read and produce.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Most triangles in the scene; the rest is left out and
    /// `warnings.truncated` is 1.
    pub max_triangles: usize,
    /// Most bytes the model parts of the package may hold once inflated, the
    /// root and the others its `path`s name together: the viewer's
    /// `maxExtractedBytes`.
    pub max_part_bytes: u64,
    /// Most bytes the texture parts of the package may hold together once
    /// inflated; one that would pass it is left out, as one that is missing.
    pub max_image_bytes: u64,
    /// What the decoded textures may take.
    pub textures: TextureLimits,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_triangles: DEFAULT_MAX_TRIANGLES,
            max_part_bytes: 512 * 1024 * 1024,
            max_image_bytes: 1024 * 1024 * 1024,
            textures: TextureLimits::default(),
        }
    }
}

/// The namespace of the core specification.
const CORE: &str = "http://schemas.microsoft.com/3dmanufacturing/core/2015/02";
/// Old versions of Cura write their models with this as the default
/// namespace, and the core one under a prefix nothing uses.
const OLD_CURA: &str = "http://software.ultimaker.com/xml/cura/3mf/2015/10";
/// Components deep an old Cura model may go.
const MAX_CURA_DEPTH: usize = 64;
/// What the header of a part encrypted as the secure content extension says
/// starts with.
const ENCRYPTED_MAGIC: &[u8] = b"%3McF";
/// The elements that hold geometry this reader does not draw, and their name
/// in [`Error::Unsupported`].
const NOT_DRAWN: &[(&str, &str)] = &[
    ("beamlattice", "beam lattices"),
    ("booleanshape", "boolean shapes"),
    ("displacementmesh", "displacement meshes"),
];
/// The production extension's, whose `path` names an object in another part.
const PRODUCTION: &str = "http://schemas.microsoft.com/3dmanufacturing/production/2015/06";
/// The materials extension's, whose `colorgroup` colours triangles.
const MATERIALS: &str = "http://schemas.microsoft.com/3dmanufacturing/material/2015/02";
/// The key, in `warnings.unsupported`, of the objects of type `other` that a
/// component names. Not `other`, which counts the elements of extensions that
/// have no name here.
pub const OTHER_OBJECT: &str = "other-object";
/// The relationship from the package to its 3D model.
const START_PART: &str = "http://schemas.microsoft.com/3dmanufacturing/2013/01/3dmodel";
/// Where the model is when the package's relationships do not say.
const DEFAULT_PART: &str = "3D/3dmodel.model";
const RELATIONSHIPS: &str = "_rels/.rels";

/// A transform: the twelve numbers `m00 m01 m02 m10 m11 m12 m20 m21 m22 m30
/// m31 m32` of a 3MF matrix, row-major. A point is a row vector: `x' = x m00
/// + y m10 + z m20 + m30`, and so on.
type Mat = [f64; 12];

const IDENTITY: Mat = [1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0];

/// The transform that does `a` and then `b`.
fn then(a: &Mat, b: &Mat) -> Mat {
    let mut m = [0.0; 12];
    for row in 0..4 {
        for col in 0..3 {
            // Row 3 is the translation, whose fourth column is 1.
            let t = if row == 3 { b[9 + col] } else { 0.0 };
            let sum: f64 = (0..3)
                .map(|k| {
                    let ak = if row == 3 { a[9 + k] } else { a[row * 3 + k] };
                    ak * b[k * 3 + col]
                })
                .sum();
            m[row * 3 + col] = sum + t;
        }
    }
    m
}

fn apply(m: &Mat, p: [f32; 3]) -> [f32; 3] {
    let [x, y, z] = p.map(f64::from);
    [
        (x * m[0] + y * m[3] + z * m[6] + m[9]) as f32,
        (x * m[1] + y * m[4] + z * m[7] + m[10]) as f32,
        (x * m[2] + y * m[5] + z * m[8] + m[11]) as f32,
    ]
}

/// The determinant of the upper 3x3: negative when the transform mirrors.
fn det3(m: &Mat) -> f64 {
    m[0] * (m[4] * m[8] - m[5] * m[7]) - m[1] * (m[3] * m[8] - m[5] * m[6])
        + m[2] * (m[3] * m[7] - m[4] * m[6])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Model,
    SolidSupport,
    Support,
    Surface,
    Other,
}

/// What a triangle's corners are painted with.
#[derive(Clone, Copy)]
enum Paint {
    None,
    /// The colour of each corner.
    Colors([[u8; 3]; 3]),
    /// A texture: the number of the triangle's entry in [`Mesh::textured`].
    Texture(u32),
}

struct Tri {
    v: [u32; 3],
    paint: Paint,
}

/// The coordinates of a textured triangle: its texture group, and the
/// `tex2coord` of each corner.
#[derive(Clone, Copy)]
struct Textured {
    group: u32,
    p: [u32; 3],
}

#[derive(Default)]
struct Mesh {
    vertices: Vec<[f32; 3]>,
    triangles: Vec<Tri>,
    textured: Vec<Textured>,
}

struct Component {
    object: u32,
    transform: Mat,
    /// The part that holds the object, when the component names another:
    /// the number of its path (see [`Paths`]).
    part: Option<usize>,
}

struct Object {
    name: String,
    kind: Kind,
    pid: Option<u32>,
    pindex: Option<u32>,
    mesh: Option<Mesh>,
    components: Vec<Component>,
}

struct Item {
    object: u32,
    transform: Mat,
    /// The part that holds the object: 0 for the root, else the number of its
    /// path.
    part: usize,
}

/// The colours a `pid` names, by `pindex`.
struct Group {
    colors: Vec<Option<[u8; 3]>>,
    /// A colour group, whose triangles have a colour at each corner; a group
    /// of base materials gives a triangle the one of its first corner.
    per_corner: bool,
}

/// A `texture2d`: an image of the package, and how it is sampled.
struct Texture {
    /// The name of the part, as the model writes it.
    path: String,
    wrap_u: Wrap,
    wrap_v: Wrap,
    nearest: bool,
    /// The material it is, once made: `Some(None)` when its image cannot be
    /// used.
    made: Cell<Option<Option<u32>>>,
}

/// A `texture2dgroup`: the coordinates triangles name by position.
struct TextureGroup {
    /// The id of its `texture2d`.
    texture: u32,
    coords: Vec<[f32; 2]>,
}

/// What one part of the package holds of the model.
struct Part {
    unit: LengthUnit,
    /// Written by an old Cura, which lists a group before what it groups.
    old_cura: bool,
    objects: HashMap<u32, Object>,
    /// The groups of colours, by id.
    groups: HashMap<u32, Group>,
    textures: HashMap<u32, Texture>,
    texture_groups: HashMap<u32, TextureGroup>,
}

/// The other parts the root model names with `path`: part `n` is `names[n -
/// 1]`, and the root, which a path may name too, is 0.
struct Paths {
    root: Option<String>,
    names: Vec<String>,
    index: HashMap<String, usize>,
}

impl Paths {
    fn new(root: Option<&str>) -> Self {
        Paths {
            root: root.map(str::to_string),
            names: Vec::new(),
            index: HashMap::new(),
        }
    }

    /// The number of the part `path` names, among the parts of the package
    /// (the root's name is `root`, when it is known); `None` for a path that
    /// names none.
    fn part(&mut self, path: &str) -> Option<usize> {
        let name = path.trim_start_matches('/');
        if name.is_empty() {
            return None;
        }
        if self.root.as_deref() == Some(name) {
            return Some(0);
        }
        if let Some(&n) = self.index.get(name) {
            return Some(n);
        }
        self.names.push(name.to_string());
        self.index.insert(name.to_string(), self.names.len());
        Some(self.names.len())
    }
}

/// What the parts have left out or found wrong, over all of them.
#[derive(Default)]
struct Tally {
    unsupported: BTreeMap<String, u32>,
    invalid: u32,
    /// Something was left out of what is kept, for lack of room.
    truncated: bool,
    /// A part could not be read to its end.
    damaged: bool,
}

impl Tally {
    fn invalid(&mut self) {
        self.invalid = self.invalid.saturating_add(1);
    }

    fn unsupported(&mut self, what: &str) {
        let n = self.unsupported.entry(what.to_string()).or_insert(0);
        *n = n.saturating_add(1);
    }
}

/// Vertices, texture coordinates and triangles that may still be kept, in all
/// the parts.
struct Rooms {
    vertices: usize,
    coords: usize,
    triangles: usize,
}

/// Where the reader is in the document: the elements of the core
/// specification it reads, in the order they nest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ctx {
    Model,
    Resources,
    Build,
    BaseMaterials,
    Base,
    ColorGroup,
    Color,
    Texture,
    TextureGroup,
    Coord,
    Object,
    Mesh,
    Components,
    Component,
    Vertices,
    Vertex,
    Triangles,
    Triangle,
    Item,
}

/// The element `name` of the materials extension's namespace under `parent`
/// that this reader reads.
fn classify_material(parent: Option<Ctx>, name: &str) -> Option<Ctx> {
    Some(match (parent?, name) {
        (Ctx::Resources, "colorgroup") => Ctx::ColorGroup,
        (Ctx::ColorGroup, "color") => Ctx::Color,
        (Ctx::Resources, "texture2d") => Ctx::Texture,
        (Ctx::Resources, "texture2dgroup") => Ctx::TextureGroup,
        (Ctx::TextureGroup, "tex2coord") => Ctx::Coord,
        _ => return None,
    })
}

/// The element `name` of the core namespace under `parent`, if the
/// specification has it there.
fn classify(parent: Option<Ctx>, name: &str) -> Option<Ctx> {
    Some(match (parent?, name) {
        (Ctx::Model, "resources") => Ctx::Resources,
        (Ctx::Model, "build") => Ctx::Build,
        (Ctx::Resources, "object") => Ctx::Object,
        (Ctx::Resources, "basematerials") => Ctx::BaseMaterials,
        (Ctx::BaseMaterials, "base") => Ctx::Base,
        (Ctx::Object, "mesh") => Ctx::Mesh,
        (Ctx::Object, "components") => Ctx::Components,
        (Ctx::Components, "component") => Ctx::Component,
        (Ctx::Mesh, "vertices") => Ctx::Vertices,
        (Ctx::Vertices, "vertex") => Ctx::Vertex,
        (Ctx::Mesh, "triangles") => Ctx::Triangles,
        (Ctx::Triangles, "triangle") => Ctx::Triangle,
        (Ctx::Build, "item") => Ctx::Item,
        _ => return None,
    })
}

/// The elements of the extensions that hold what this reader does not draw,
/// for the count of what is left out. Any other is counted as `other`.
const EXTENSION_ELEMENTS: &[&str] = &[
    "alternatives",
    "compositematerials",
    "multiproperties",
    "slicestack",
    "beamlattice",
    "volumetricstack",
    "displacement2d",
    "displacementmesh",
    "booleanshape",
    "levelset",
];

/// The attributes of an element that can be read: a name or a value that is
/// not well-formed is left out.
fn attributes<'a>(e: &'a BytesStart<'a>) -> impl Iterator<Item = Attribute<'a>> {
    let mut all = e.attributes();
    all.with_checks(false);
    all.flatten()
}

/// The production extension's `path` of the element, if it has one: its
/// `objectid` then names an object in another part of the package.
fn path_of(e: &BytesStart, r: &NsReader<&[u8]>) -> Option<String> {
    let a = attributes(e).find(|a| {
        let (ns, local) = r.resolver().resolve_attribute(a.key);
        local.as_ref() == "path"
            && matches!(ns, ResolveResult::Bound(n) if n.as_ref() == PRODUCTION)
    })?;
    let value = a
        .normalized_value(quick_xml::XmlVersion::Implicit1_0)
        .unwrap_or(a.value.clone());
    Some(value.into_owned())
}

/// A number as an attribute holds it, finite.
fn number(v: &str) -> Option<f64> {
    v.trim_ascii().parse::<f64>().ok().filter(|n| n.is_finite())
}

fn index(v: &str) -> Option<u32> {
    v.trim_ascii().parse().ok()
}

/// A matrix attribute: twelve finite numbers.
fn matrix(v: &str) -> Option<Mat> {
    let mut m = [0.0; 12];
    let mut parts = v.split_ascii_whitespace();
    for slot in &mut m {
        *slot = parts.next().and_then(|p| p.parse::<f64>().ok())?;
        if !slot.is_finite() {
            return None;
        }
    }
    parts.next().is_none().then_some(m)
}

/// `#RRGGBB` or `#RRGGBBAA`, in sRGB; the alpha is dropped.
fn color(v: &str) -> Option<[u8; 3]> {
    let hex = v.trim_ascii().strip_prefix('#')?;
    if !(hex.len() == 6 || hex.len() == 8) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let byte = |i: usize| u8::from_str_radix(&hex[i..i + 2], 16).ok();
    Some([byte(0)?, byte(2)?, byte(4)?])
}

fn unit(v: &str) -> Option<LengthUnit> {
    Some(match v {
        "micron" => LengthUnit::Micron,
        "millimeter" => LengthUnit::Millimeter,
        "centimeter" => LengthUnit::Centimeter,
        "inch" => LengthUnit::Inch,
        "foot" => LengthUnit::Foot,
        "meter" => LengthUnit::Meter,
        _ => return None,
    })
}

/// One part of the package, as it is read.
struct Model<'a> {
    part: Part,
    /// The root part: its build items are read, and its `path`s name the other
    /// parts.
    root: bool,
    items: Vec<Item>,
    paths: &'a mut Paths,
    tally: &'a mut Tally,
    rooms: &'a mut Rooms,
    /// The object, mesh and groups being read.
    object: Option<(u32, Object)>,
    mesh: Option<Mesh>,
    group: Option<(u32, Group)>,
    texture_group: Option<(u32, TextureGroup)>,
}

impl Model<'_> {
    /// Counts an element of an extension that is left out.
    fn count(&mut self, name: &str) {
        let key = if EXTENSION_ELEMENTS.contains(&name) {
            name
        } else {
            "other"
        };
        self.tally.unsupported(key);
    }

    /// The colours of a triangle's corners: those of the materials `p` name
    /// (the first when the second or third is not given or not there), in the
    /// group the triangle or else its object names.
    fn colors_of(
        &self,
        object: &Object,
        pid: Option<u32>,
        p: [Option<u32>; 3],
    ) -> Option<[[u8; 3]; 3]> {
        let group = self.part.groups.get(&pid.or(object.pid)?)?;
        let at = |i: u32| group.colors.get(i as usize).copied().flatten();
        let first = at(p[0].or(object.pindex)?)?;
        if !group.per_corner {
            return Some([first; 3]);
        }
        let corner = |p: Option<u32>| p.and_then(at).unwrap_or(first);
        Some([first, corner(p[1]), corner(p[2])])
    }

    /// The texture coordinates of a triangle's corners: those that `p` name
    /// (the first when the second or third is not given) in the texture group
    /// the triangle or else its object names, if it names one.
    fn textured_by(
        &self,
        object: &Object,
        pid: Option<u32>,
        p: [Option<u32>; 3],
    ) -> Option<Textured> {
        let group = pid.or(object.pid)?;
        if !self.part.texture_groups.contains_key(&group) {
            return None;
        }
        let first = p[0].or(object.pindex)?;
        Some(Textured {
            group,
            p: [first, p[1].unwrap_or(first), p[2].unwrap_or(first)],
        })
    }

    fn open(&mut self, ctx: Ctx, e: &BytesStart, r: &NsReader<&[u8]>) {
        let attrs = || attributes(e);
        match ctx {
            Ctx::Model => {
                for a in attrs() {
                    if a.key.as_ref() == "unit" {
                        self.part.unit = unit(&a.value).unwrap_or(LengthUnit::Millimeter);
                    }
                }
            }
            Ctx::Resources | Ctx::Build | Ctx::Components | Ctx::Triangles | Ctx::Vertices => {}
            Ctx::BaseMaterials | Ctx::ColorGroup => {
                let id = attrs()
                    .find(|a| a.key.as_ref() == "id")
                    .and_then(|a| index(&a.value));
                match id {
                    Some(id) => {
                        let per_corner = ctx == Ctx::ColorGroup;
                        self.group = Some((
                            id,
                            Group {
                                colors: Vec::new(),
                                per_corner,
                            },
                        ));
                    }
                    None => self.tally.invalid(),
                }
            }
            Ctx::Texture => {
                let (mut id, mut path) = (None, None);
                let (mut wrap_u, mut wrap_v, mut nearest) = (Wrap::Repeat, Wrap::Repeat, false);
                // `none` draws nothing outside the image, which a clamp comes
                // nearest to.
                let wrap = |v: &str| match v {
                    "mirror" => Wrap::Mirror,
                    "clamp" | "none" => Wrap::Clamp,
                    _ => Wrap::Repeat,
                };
                for a in attrs() {
                    match a.key.as_ref() {
                        "id" => id = index(&a.value),
                        "path" => {
                            path = Some(
                                a.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                                    .unwrap_or(a.value.clone())
                                    .into_owned(),
                            );
                        }
                        "tilestyleu" => wrap_u = wrap(&a.value),
                        "tilestylev" => wrap_v = wrap(&a.value),
                        "filter" => nearest = a.value == "nearest",
                        _ => {}
                    }
                }
                match (id, path) {
                    (Some(id), Some(path)) if !self.part.textures.contains_key(&id) => {
                        self.part.textures.insert(
                            id,
                            Texture {
                                path,
                                wrap_u,
                                wrap_v,
                                nearest,
                                made: Cell::new(None),
                            },
                        );
                    }
                    _ => self.tally.invalid(),
                }
            }
            Ctx::TextureGroup => {
                let (mut id, mut texture) = (None, None);
                for a in attrs() {
                    match a.key.as_ref() {
                        "id" => id = index(&a.value),
                        "texid" => texture = index(&a.value),
                        _ => {}
                    }
                }
                match (id, texture) {
                    (Some(id), Some(texture)) => {
                        self.texture_group = Some((
                            id,
                            TextureGroup {
                                texture,
                                coords: Vec::new(),
                            },
                        ));
                    }
                    _ => self.tally.invalid(),
                }
            }
            Ctx::Coord => {
                let (mut u, mut v) = (None, None);
                for a in attrs() {
                    match a.key.as_ref() {
                        "u" => u = number(&a.value),
                        "v" => v = number(&a.value),
                        _ => {}
                    }
                }
                if self.rooms.coords == 0 {
                    self.tally.truncated = true;
                    return;
                }
                let Some((_, group)) = &mut self.texture_group else {
                    return;
                };
                self.rooms.coords -= 1;
                // The origin is at the bottom of the image; the maps'
                // coordinates start at the top. A coordinate that is not a
                // number is kept as one no triangle can use, so that the
                // indices after it still hold.
                group.coords.push(match (u, v) {
                    (Some(u), Some(v)) => [u as f32, (1.0 - v) as f32],
                    _ => [f32::NAN; 2],
                });
            }
            Ctx::Base | Ctx::Color => {
                let name = if ctx == Ctx::Base {
                    "displaycolor"
                } else {
                    "color"
                };
                let c = attrs()
                    .find(|a| a.key.as_ref() == name)
                    .and_then(|a| color(&a.value));
                if let Some((_, group)) = &mut self.group {
                    group.colors.push(c);
                }
            }
            Ctx::Object => {
                let mut o = Object {
                    name: String::new(),
                    kind: Kind::Model,
                    pid: None,
                    pindex: None,
                    mesh: None,
                    components: Vec::new(),
                };
                let mut id = None;
                for a in attrs() {
                    match a.key.as_ref() {
                        "id" => id = index(&a.value),
                        "type" => {
                            o.kind = match &*a.value {
                                "solidsupport" => Kind::SolidSupport,
                                "support" => Kind::Support,
                                "surface" => Kind::Surface,
                                "other" => Kind::Other,
                                _ => Kind::Model,
                            }
                        }
                        "name" => {
                            let name = a
                                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                                .unwrap_or(a.value.clone());
                            o.name = name.chars().take(MAX_NAME).collect();
                        }
                        "pid" => o.pid = index(&a.value),
                        "pindex" => o.pindex = index(&a.value),
                        _ => {}
                    }
                }
                // The object is kept under its id when it closes; one with
                // no usable id, or an id taken, is not.
                self.mesh = None;
                match id {
                    Some(id) if !self.part.objects.contains_key(&id) => self.object = Some((id, o)),
                    _ => {
                        self.tally.invalid();
                        self.object = None;
                    }
                }
            }
            Ctx::Mesh => {
                if self.object.is_some() {
                    self.mesh = Some(Mesh::default());
                }
            }
            Ctx::Vertex => {
                let (mut x, mut y, mut z) = (None, None, None);
                for a in attrs() {
                    match a.key.as_ref() {
                        "x" => x = number(&a.value),
                        "y" => y = number(&a.value),
                        "z" => z = number(&a.value),
                        _ => {}
                    }
                }
                if self.rooms.vertices == 0 {
                    self.tally.truncated = true;
                    return;
                }
                let Some(mesh) = &mut self.mesh else { return };
                self.rooms.vertices -= 1;
                // A vertex that is not a number is kept as a point no
                // triangle can use, so that the indices after it still hold.
                let p = match (x, y, z) {
                    (Some(x), Some(y), Some(z)) => [x as f32, y as f32, z as f32],
                    _ => [f32::NAN; 3],
                };
                mesh.vertices.push(p);
            }
            Ctx::Triangle => {
                let mut v = [None; 3];
                let mut p = [None; 3];
                let mut pid = None;
                for a in attrs() {
                    match a.key.as_ref() {
                        "v1" => v[0] = index(&a.value),
                        "v2" => v[1] = index(&a.value),
                        "v3" => v[2] = index(&a.value),
                        "p1" => p[0] = index(&a.value),
                        "p2" => p[1] = index(&a.value),
                        "p3" => p[2] = index(&a.value),
                        "pid" => pid = index(&a.value),
                        _ => {}
                    }
                }
                if self.rooms.triangles == 0 {
                    self.tally.truncated = true;
                    return;
                }
                let Some((_, object)) = &self.object else {
                    return;
                };
                if self.mesh.is_none() {
                    return;
                }
                let (Some(a), Some(b), Some(c)) = (v[0], v[1], v[2]) else {
                    self.tally.invalid();
                    return;
                };
                let colors = self.colors_of(object, pid, p);
                let textured = self.textured_by(object, pid, p);
                self.rooms.triangles -= 1;
                if let Some(mesh) = &mut self.mesh {
                    let paint = match (textured, colors) {
                        (Some(t), _) => {
                            mesh.textured.push(t);
                            Paint::Texture(mesh.textured.len() as u32 - 1)
                        }
                        (None, Some(c)) => Paint::Colors(c),
                        (None, None) => Paint::None,
                    };
                    mesh.triangles.push(Tri {
                        v: [a, b, c],
                        paint,
                    });
                }
            }
            Ctx::Component => {
                let mut id = None;
                let mut transform = Some(IDENTITY);
                for a in attrs() {
                    match a.key.as_ref() {
                        "objectid" => id = index(&a.value),
                        "transform" => transform = matrix(&a.value),
                        _ => {}
                    }
                }
                if self.object.is_none() {
                    return;
                }
                // Only the root part may name another, and the root itself
                // is one like the others: an object defined before.
                let part = match path_of(e, r) {
                    None => None,
                    Some(_) if !self.root => {
                        self.tally.invalid();
                        return;
                    }
                    Some(path) => match self.paths.part(&path) {
                        Some(0) => None,
                        Some(n) => Some(n),
                        None => {
                            self.tally.invalid();
                            return;
                        }
                    },
                };
                // Only an object defined before: no cycle can be made. In
                // another part, it is found when the model is built, and that
                // part has no way back.
                match (id, transform) {
                    (Some(id), Some(transform))
                        if part.is_some()
                            || self.part.old_cura
                            || self.part.objects.contains_key(&id) =>
                    {
                        if let Some((_, o)) = &mut self.object {
                            o.components.push(Component {
                                object: id,
                                transform,
                                part,
                            });
                        }
                    }
                    _ => self.tally.invalid(),
                }
            }
            Ctx::Item => {
                // The build section of any part but the root is ignored.
                if !self.root {
                    return;
                }
                let mut id = None;
                let mut transform = Some(IDENTITY);
                for a in attrs() {
                    match a.key.as_ref() {
                        "objectid" => id = index(&a.value),
                        "transform" => transform = matrix(&a.value),
                        _ => {}
                    }
                }
                let part = match path_of(e, r) {
                    None => Some(0),
                    Some(path) => self.paths.part(&path),
                };
                match (id, transform, part) {
                    (Some(object), Some(transform), Some(part)) => self.items.push(Item {
                        object,
                        transform,
                        part,
                    }),
                    _ => self.tally.invalid(),
                }
            }
        }
    }

    fn close(&mut self, ctx: Ctx) {
        match ctx {
            Ctx::BaseMaterials | Ctx::ColorGroup => {
                if let Some((id, group)) = self.group.take() {
                    self.part.groups.entry(id).or_insert(group);
                }
            }
            Ctx::TextureGroup => {
                if let Some((id, group)) = self.texture_group.take() {
                    self.part.texture_groups.entry(id).or_insert(group);
                }
            }
            Ctx::Mesh => {
                if let (Some((_, o)), Some(m)) = (&mut self.object, self.mesh.take()) {
                    o.mesh = Some(m);
                }
            }
            Ctx::Object => {
                if let Some((id, o)) = self.object.take() {
                    self.part.objects.insert(id, o);
                }
                self.mesh = None;
            }
            _ => {}
        }
    }
}

/// Reads the XML of a part: the root's, whose build items and paths are kept,
/// or another's.
fn parse(
    xml: &[u8],
    root: bool,
    paths: &mut Paths,
    tally: &mut Tally,
    rooms: &mut Rooms,
) -> Result<(Part, Vec<Item>), Error> {
    let mut m = Model {
        part: Part {
            unit: LengthUnit::Millimeter,
            old_cura: false,
            objects: HashMap::new(),
            groups: HashMap::new(),
            textures: HashMap::new(),
            texture_groups: HashMap::new(),
        },
        root,
        items: Vec::new(),
        paths,
        tally,
        rooms,
        object: None,
        mesh: None,
        group: None,
        texture_group: None,
    };
    let mut r = xml::ns_reader(xml);
    // End names are not checked. `path` keeps the elements this reads, which
    // nest six deep, and `skipping` counts the levels inside one it does not.
    let mut path: Vec<Ctx> = Vec::new();
    let mut skipping: u64 = 0;
    let mut seen = false;
    loop {
        // The events borrow the bytes: none is copied.
        let (ns, event) = r
            .read_resolved_event()
            .map_err(|_| Error::Invalid("not well-formed XML"))?;
        let core = matches!(
            ns,
            ResolveResult::Bound(n) if n.as_ref() == CORE || n.as_ref() == OLD_CURA
        );
        let materials = matches!(ns, ResolveResult::Bound(n) if n.as_ref() == MATERIALS);
        match event {
            Event::Start(ref e) | Event::Empty(ref e) => {
                let empty = matches!(event, Event::Empty(_));
                if skipping > 0 {
                    skipping += u64::from(!empty);
                } else if !seen {
                    if !(core && e.local_name().as_ref() == "model") {
                        return Err(Error::Invalid("the root element is not a 3MF model"));
                    }
                    seen = true;
                    m.part.old_cura =
                        matches!(ns, ResolveResult::Bound(n) if n.as_ref() == OLD_CURA);
                    m.open(Ctx::Model, e, &r);
                    if empty {
                        m.close(Ctx::Model);
                    } else {
                        path.push(Ctx::Model);
                    }
                } else if path.is_empty() {
                    // Past the end of the root element.
                    skipping += u64::from(!empty);
                } else {
                    let parent = path.last().copied();
                    let local = e.local_name();
                    let known = if core {
                        classify(parent, local.as_ref())
                    } else if materials {
                        classify_material(parent, local.as_ref())
                    } else {
                        None
                    };
                    match known {
                        Some(ctx) => {
                            m.open(ctx, e, &r);
                            if empty {
                                m.close(ctx);
                            } else {
                                path.push(ctx);
                            }
                        }
                        None => {
                            if !core
                                && matches!(parent, Some(Ctx::Resources | Ctx::Object | Ctx::Mesh))
                            {
                                m.count(local.as_ref());
                            }
                            skipping += u64::from(!empty);
                        }
                    }
                }
            }
            Event::End(_) => {
                if skipping > 0 {
                    skipping -= 1;
                } else if let Some(ctx) = path.pop() {
                    m.close(ctx);
                } else {
                    return Err(Error::Invalid("not well-formed XML"));
                }
            }
            Event::DocType(_) => return Err(Error::Invalid("a DTD, which 3MF forbids")),
            Event::Eof => break,
            _ => {}
        }
    }
    if !seen {
        return Err(Error::Invalid("no model element"));
    }
    Ok((m.part, m.items))
}

/// What became of the part a path names.
enum Slot {
    Loaded(Part),
    /// No package to read it from.
    NotRead,
    /// The package has no such part.
    Missing,
    /// It is there and was not loaded, which was counted when it was tried.
    Failed,
}

/// What the build items make: the triangles of every instance of every
/// object they reach, within the budgets.
struct Builder<'a, 'p> {
    /// The parts, the root first, then those the paths name.
    parts: &'a [Slot],
    /// The root's unit, which the scene is in.
    unit: LengthUnit,
    soup: Soup,
    /// Triangles and components still allowed to be visited.
    work: u64,
    tally: Tally,
    /// The work ran out.
    spent: bool,
    /// The package the textures are read from, if there is one.
    package: Option<&'a mut Package<'p>>,
    /// Bytes of texture parts that may still be read.
    left: u64,
    /// The textures' materials and images.
    all: Materials,
    /// The image each texture part is, by name.
    images: HashMap<String, Option<u32>>,
}

/// A step of the walk down an object's components.
struct Frame<'a> {
    object: &'a Object,
    /// The part the object is in, whose objects its components name.
    part: &'a Part,
    transform: Mat,
    started: bool,
    next: usize,
}

/// The scale that takes the coordinates of a part of unit `from` to those of
/// one of unit `to`.
fn scale(from: LengthUnit, to: LengthUnit) -> Mat {
    let f = from.metres() / to.metres();
    [f, 0.0, 0.0, 0.0, f, 0.0, 0.0, 0.0, f, 0.0, 0.0, 0.0]
}

impl<'a> Builder<'a, '_> {
    /// The image the package part `path` is, read once.
    fn image(&mut self, path: &str) -> Option<u32> {
        let name = path.trim_start_matches('/');
        if let Some(&known) = self.images.get(name) {
            return known;
        }
        let bytes = match &mut self.package {
            Some(package) => match package.read(name, self.left) {
                Ok(Some(b)) => {
                    self.left = self.left.saturating_sub(b.len() as u64);
                    Some(b)
                }
                _ => None,
            },
            None => None,
        };
        let id = self.all.image(bytes.as_deref());
        self.images.insert(name.to_string(), id);
        id
    }

    /// The material of the texture group `group` of `part`: `None` when its
    /// texture is not there or its image cannot be used.
    fn texture(&mut self, part: &Part, group: u32) -> Option<u32> {
        let texture = part
            .textures
            .get(&part.texture_groups.get(&group)?.texture)?;
        if let Some(made) = texture.made.get() {
            return made;
        }
        let made = self.image(&texture.path).map(|image| {
            self.all.add(Material {
                base: Some(Map {
                    image,
                    coord: 0,
                    wrap_s: texture.wrap_u,
                    wrap_t: texture.wrap_v,
                    nearest: texture.nearest,
                    transform: None,
                }),
                ..Material::default()
            })
        });
        texture.made.set(Some(made));
        made
    }

    fn charge(&mut self) -> bool {
        match self.work.checked_sub(1) {
            Some(w) => {
                self.work = w;
                true
            }
            None => {
                self.spent = true;
                false
            }
        }
    }

    /// Whether an object of this kind is drawn when it is reached, by a build
    /// item or (`item` false) by a component; counts the ones that are not.
    fn drawn(&mut self, kind: Kind, item: bool) -> bool {
        match kind {
            // A build item may not name one: invalid. A component may, in
            // the files of slicers, and it is not drawn.
            Kind::Other if item => {
                self.tally.invalid();
                false
            }
            Kind::Other => {
                self.tally.unsupported(OTHER_OBJECT);
                false
            }
            Kind::Support => {
                self.tally.unsupported("support");
                false
            }
            Kind::Model | Kind::SolidSupport | Kind::Surface => true,
        }
    }

    /// The part a reference names (the root is 0); a reference to one that
    /// cannot be used is counted, unless the part's own failure was.
    fn part(&mut self, n: usize) -> Option<&'a Part> {
        let parts: &'a [Slot] = self.parts;
        match parts.get(n) {
            Some(Slot::Loaded(p)) => Some(p),
            Some(Slot::NotRead) => {
                self.tally.unsupported("path");
                None
            }
            Some(Slot::Missing) | None => {
                self.tally.invalid();
                None
            }
            Some(Slot::Failed) => None,
        }
    }

    /// `outer`, which takes the coordinates of the root's unit where they
    /// belong, after the ones of `part` are brought to that unit.
    fn in_scene(&self, part: &Part, outer: Mat) -> Mat {
        if part.unit == self.unit {
            outer
        } else {
            then(&scale(part.unit, self.unit), &outer)
        }
    }

    /// One build item. False once nothing more can be drawn.
    fn item(&mut self, item: &Item) -> bool {
        let Some(part) = self.part(item.part) else {
            return true;
        };
        let Some(root) = part.objects.get(&item.object) else {
            self.tally.invalid();
            return true;
        };
        if !self.drawn(root.kind, true) {
            return true;
        }
        self.soup.begin(&root.name);
        // An explicit stack: a chain of components as long as the file is
        // not a chain of calls.
        let mut stack = vec![Frame {
            object: root,
            part,
            transform: self.in_scene(part, item.transform),
            started: false,
            next: 0,
        }];
        while let Some(top) = stack.last_mut() {
            if !top.started {
                top.started = true;
                if !self.charge() {
                    return false;
                }
                if let Some(mesh) = &top.object.mesh
                    && !self.mesh(mesh, top.part, &top.transform)
                {
                    return false;
                }
            }
            let Some(component) = top.object.components.get(top.next) else {
                stack.pop();
                continue;
            };
            top.next += 1;
            let outer = then(&component.transform, &top.transform);
            let home = top.part;
            let (part, transform) = match component.part {
                None => (home, outer),
                Some(n) => {
                    let Some(part) = self.part(n) else {
                        continue;
                    };
                    (part, self.in_scene(part, outer))
                }
            };
            // In its own part, an object is defined before the one that
            // names it, so it is there; in another, or in an old Cura file,
            // it may not be.
            let Some(object) = part.objects.get(&component.object) else {
                if component.part.is_some() || part.old_cura {
                    self.tally.invalid();
                }
                continue;
            };
            // Forward references can make a cycle, which the other files
            // cannot.
            if part.old_cura
                && (stack.len() > MAX_CURA_DEPTH
                    || stack.iter().any(|f| std::ptr::eq(f.object, object)))
            {
                self.tally.invalid();
                continue;
            }
            if self.drawn(object.kind, false) {
                stack.push(Frame {
                    object,
                    part,
                    transform,
                    started: false,
                    next: 0,
                });
            }
        }
        true
    }

    /// The triangles of one instance of a mesh. False once the budget is
    /// spent.
    fn mesh(&mut self, mesh: &Mesh, part: &Part, transform: &Mat) -> bool {
        let mirrored = det3(transform) < 0.0;
        for t in &mesh.triangles {
            if !self.charge() {
                return false;
            }
            let corners = t.v.map(|i| mesh.vertices.get(i as usize));
            let [Some(a), Some(b), Some(c)] = corners else {
                self.tally.invalid();
                continue;
            };
            // The colours or coordinates of its corners, and the material of
            // the batch it is in.
            let mut colors = None;
            let mut coords = None;
            let mut material = None;
            match t.paint {
                Paint::None => {}
                Paint::Colors(c) => colors = Some(c),
                Paint::Texture(i) => {
                    if let Some(tx) = mesh.textured.get(i as usize)
                        && let Some(group) = part.texture_groups.get(&tx.group)
                        && let Some(id) = self.texture(part, tx.group)
                    {
                        let uv = tx.p.map(|k| {
                            group
                                .coords
                                .get(k as usize)
                                .copied()
                                .filter(|c| c.iter().all(|v| v.is_finite()))
                        });
                        if let [Some(a), Some(b), Some(c)] = uv {
                            coords = Some([a, b, c]);
                            material = Some(id);
                        } else {
                            self.tally.invalid();
                        }
                    }
                }
            }
            self.soup.material(material, u8::from(material.is_some()));
            let at = |p: &[f32; 3], k: usize| Corner {
                p: apply(transform, *p),
                n: None,
                c: colors.map(|c| c[k]),
                uv: coords.map_or(NO_UV, |c| [c[k], [0.0; 2]]),
            };
            let mut polygon = [at(a, 0), at(b, 1), at(c, 2)];
            // A mirror turns the face; the order of the corners follows, so
            // that it still faces out.
            if mirrored {
                polygon.swap(1, 2);
            }
            if !self.soup.polygon(&polygon) {
                return false;
            }
        }
        true
    }
}

/// The part of the package that is the 3D model: the target of the StartPart
/// relationship, else the default name.
fn model_part(package: &mut Package, max: u64) -> Result<String, Error> {
    let named = match package.read(RELATIONSHIPS, max) {
        Ok(Some(xml)) => start_part(&xml),
        Ok(None) => None,
        Err(PartError::Encrypted) => return Err(Error::Encrypted),
        Err(PartError::TooLarge) => return Err(Error::TooLarge),
    };
    Ok(named
        .filter(|n| package.size(n).is_some())
        .unwrap_or_else(|| DEFAULT_PART.to_string()))
}

/// The name of the part a package's `.rels` file gives the StartPart
/// relationship, without its leading slash.
fn start_part(xml: &[u8]) -> Option<String> {
    let mut r = xml::ns_reader(xml);
    loop {
        let (_, event) = r.read_resolved_event().ok()?;
        match event {
            Event::Start(ref e) | Event::Empty(ref e)
                if e.local_name().as_ref() == "Relationship" =>
            {
                let (mut kind, mut target, mut external) = (false, None, false);
                for a in attributes(e) {
                    match a.key.as_ref() {
                        "Type" => kind = a.value == START_PART,
                        "Target" => target = Some(a.value.to_string()),
                        "TargetMode" => external = a.value == "External",
                        _ => {}
                    }
                }
                if kind && !external {
                    return target.map(|t| t.trim_start_matches('/').to_string());
                }
            }
            Event::Eof => return None,
            Event::DocType(_) => return None,
            _ => {}
        }
    }
}

/// Reads a 3MF file.
pub fn read(bytes: &[u8], limits: &Limits) -> Result<Scene, Error> {
    let mut package = Package::from_bytes(bytes).map_err(|_| Error::NotZip)?;
    let name = model_part(&mut package, limits.max_part_bytes)?;
    let xml = match package.read(&name, limits.max_part_bytes) {
        Ok(Some(xml)) => xml,
        // The package lists it: its method is one the reader does not
        // inflate, or its stream is damaged.
        Ok(None) if package.size(&name).is_some() => return Err(Error::Unreadable),
        Ok(None) => return Err(Error::NoModel),
        Err(PartError::Encrypted) => return Err(Error::Encrypted),
        Err(PartError::TooLarge) => return Err(Error::TooLarge),
    };
    if xml.starts_with(ENCRYPTED_MAGIC) {
        return Err(Error::Encrypted);
    }
    build(&xml, limits, Some((&mut package, &name)))
}

/// Reads the XML of a 3D model part, which has no package to name other
/// parts in: a reference to one is counted as not read.
pub fn read_model(xml: &[u8], limits: &Limits) -> Result<Scene, Error> {
    build(xml, limits, None)
}

/// The part the package has under `name`, read and parsed, within what is
/// `left` of the bytes allowed for model parts.
fn load(
    package: &mut Package,
    name: &str,
    left: &mut u64,
    tally: &mut Tally,
    rooms: &mut Rooms,
) -> Slot {
    match package.read(name, *left) {
        Ok(Some(xml)) if xml.starts_with(ENCRYPTED_MAGIC) => {
            tally.unsupported("encrypted");
            Slot::Failed
        }
        Ok(Some(xml)) => {
            *left = left.saturating_sub(xml.len() as u64);
            // Another part names no part of its own: its paths are not kept.
            let mut unused = Paths::new(None);
            match parse(&xml, false, &mut unused, tally, rooms) {
                Ok((part, _)) => Slot::Loaded(part),
                Err(_) => {
                    tally.invalid();
                    Slot::Failed
                }
            }
        }
        // The package lists it: its method is one the reader does not
        // inflate, or its stream is damaged.
        Ok(None) if package.size(name).is_some() => {
            tally.damaged = true;
            Slot::Failed
        }
        Ok(None) => Slot::Missing,
        Err(PartError::Encrypted) => {
            tally.unsupported("encrypted");
            Slot::Failed
        }
        Err(PartError::TooLarge) => {
            tally.truncated = true;
            Slot::Failed
        }
    }
}

/// The scene of a root model, with the other parts of its package, if there
/// is one, that it names.
fn build(
    xml: &[u8],
    limits: &Limits,
    mut package: Option<(&mut Package<'_>, &str)>,
) -> Result<Scene, Error> {
    let mut tally = Tally::default();
    let mut rooms = Rooms {
        vertices: limits.max_triangles.saturating_mul(3),
        coords: limits.max_triangles.saturating_mul(3),
        triangles: limits.max_triangles,
    };
    let mut paths = Paths::new(package.as_ref().map(|(_, name)| *name));
    let (root, items) = parse(xml, true, &mut paths, &mut tally, &mut rooms)?;
    let unit = root.unit;
    let mut parts = vec![Slot::Loaded(root)];
    match &mut package {
        None => parts.extend(paths.names.iter().map(|_| Slot::NotRead)),
        Some((package, _)) => {
            let mut left = limits.max_part_bytes.saturating_sub(xml.len() as u64);
            for name in &paths.names {
                parts.push(load(package, name, &mut left, &mut tally, &mut rooms));
            }
        }
    }
    let mut b = Builder {
        parts: &parts,
        unit,
        soup: Soup::new(limits.max_triangles),
        work: (limits.max_triangles as u64)
            .saturating_mul(4)
            .saturating_add(1_000_000),
        tally,
        spent: false,
        package: package.map(|(package, _)| package),
        left: limits.max_image_bytes,
        all: Materials::with_room(limits.textures.max_bytes),
        images: HashMap::new(),
    };
    for item in &items {
        if !b.item(item) {
            break;
        }
    }
    let Builder {
        soup,
        tally,
        spent,
        all,
        ..
    } = b;
    let mut scene = soup.finish();
    scene.unit = Some(unit);
    scene.warnings.unsupported = tally.unsupported;
    scene.warnings.invalid = scene.warnings.invalid.saturating_add(tally.invalid);
    scene.warnings.truncated = scene
        .warnings
        .truncated
        .max(u32::from(tally.truncated || spent));
    scene.warnings.damaged |= tally.damaged;
    if scene.batches.is_empty()
        && scene.undrawn.is_empty()
        && scene.warnings.truncated == 0
        && !scene.warnings.damaged
    {
        let unsupported = &scene.warnings.unsupported;
        let names: Vec<&str> = NOT_DRAWN
            .iter()
            .filter(|(key, _)| unsupported.contains_key(*key))
            .map(|&(_, name)| name)
            .collect();
        if !names.is_empty() {
            return Err(Error::Unsupported(names.join(", ")));
        }
    }
    all.dress(&mut scene, &limits.textures);
    Ok(scene)
}
