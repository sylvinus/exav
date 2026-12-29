//! glTF 2.0, `.gltf` and `.glb`, into a [`Scene`] with one element per
//! node that has a mesh.
//!
//! Read: the scene's node tree with its transforms (`matrix`, or
//! `translation`, `rotation` and `scale`), the instances
//! `EXT_mesh_gpu_instancing` gives a node, the meshes' primitives of
//! triangles, strips and fans with their `POSITION`, `NORMAL`, `COLOR_0` and
//! indices (8, 16 or 32 bits), the morph targets at their default `weights`
//! (the node's, else the mesh's),
//! positions and normals as floats or as small integers (what
//! `KHR_mesh_quantization` says the node's scale restores), sparse accessors,
//! and the material's colour, which with `COLOR_0` colours the vertices: the
//! `baseColorFactor` (or, with `KHR_materials_pbrSpecularGlossiness`, the
//! `diffuseFactor`, converted to a base colour when the material has no map),
//! plus the `emissiveFactor` (times `KHR_materials_emissive_strength`) of a
//! material with no map. Coordinates
//! are returned as written: glTF is Y up, in metres.
//!
//! The triangles of a material that is more than a colour (a map, `MASK` or
//! `BLEND` alpha, `KHR_materials_unlit`) are a batch of their own, with the
//! texture coordinates its maps use, and the scene's `materials` and
//! `images` say how to dress it (see the `material` module for what is read
//! of a material). The images are PNG, JPEG or WebP from a buffer view, a
//! `data:` URI or one of the files given, held to the [`TextureLimits`] by
//! their headers; none is decoded here.
//!
//! A node with `"KHR_node_visibility": {"visible": false}` and the nodes
//! below it are left out. A node with a skin is placed as the specification
//! says: by its joints, as they stand in the file (the rest pose), each
//! vertex by the weighted sum of its joints' world matrix times inverse bind
//! matrix, and the node's own transform ignored. Two sets of joints and
//! weights are read, eight influences a vertex.
//!
//! Ignored: animations, cameras, lights, vertex alpha, and every extension
//! not named here. Primitives drawn as points or lines, or compressed
//! (`KHR_draco_mesh_compression`, `EXT_meshopt_compression`), are counted in
//! `warnings.unsupported`. A file that requires an extension not read and of
//! which no triangle can be drawn is [`Error::Requires`]. A primitive whose
//! accessors do not fit the buffers is dropped and counted in
//! `warnings.invalid`.
//!
//! Nothing is fetched: a buffer behind a URI other than a base64 `data:` one
//! is [`Error::External`] if a mesh needs it. The scene's nodes must form a
//! forest, no deeper than [`MAX_DEPTH`]; a node with two parents or a cycle
//! is refused. The work is bounded: triangles looked at, instances of a
//! mesh included, are limited to a multiple of the triangle budget.

use super::json;
mod material;

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::rc::Rc;

use json::Value;

use super::mesh::{Scene, TextureLimits, UV_SETS};
use super::soup::{Corner, Soup};

/// Why a file was not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Neither a glTF document nor a GLB container.
    NotGltf,
    /// Damaged or inconsistent.
    Invalid(&'static str),
    /// A glTF this reader does not read (a version, a compression).
    Unsupported(&'static str),
    /// A mesh's data is in a file or at an address, and nothing is fetched.
    External,
    /// Nothing can be drawn without these required extensions, which are not
    /// read.
    Requires(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotGltf => f.write_str("not a glTF file"),
            Error::Invalid(what) => write!(f, "invalid glTF file: {what}"),
            Error::Unsupported(what) => write!(f, "unsupported glTF file: {what}"),
            Error::External => f.write_str("the glTF file references external files"),
            Error::Requires(names) => write!(
                f,
                "unsupported glTF file: it requires extensions that are not read: {names}"
            ),
        }
    }
}

impl std::error::Error for Error {}

/// Levels of nodes below the scene's roots.
pub const MAX_DEPTH: usize = 256;

/// Elements of an accessor that has no bytes of its own to bound it.
const MAX_ZERO_COUNT: usize = 1 << 22;

/// Most triangles looked at, for each of the budget's, and in all.
const WORK_FACTOR: u64 = 4;
const WORK_CAP: u64 = 1 << 26;
const WORK_MIN: u64 = 1 << 20;

/// Elements of an accessor decoded for the work of one triangle. Three
/// corners with every attribute read make 27 elements a triangle, and the
/// budget allows four units of work for each.
const ELEMENTS_PER_WORK: u64 = 16;

/// Numbers of decoded accessors kept for the next primitive that names them,
/// for each unit of work: past it they are let go and decoded again.
const KEPT_PER_WORK: u64 = 4;

/// The extensions that, when a file requires them, do not keep it from being
/// drawn as it means.
const READ_EXTENSIONS: &[&str] = &[
    "EXT_mesh_gpu_instancing",
    "EXT_texture_webp",
    "KHR_materials_clearcoat",
    "KHR_materials_emissive_strength",
    "KHR_materials_ior",
    "KHR_materials_pbrSpecularGlossiness",
    "KHR_materials_specular",
    "KHR_materials_unlit",
    "KHR_mesh_quantization",
    "KHR_node_visibility",
    "KHR_texture_transform",
];

/// Required extensions named in an error, and characters of each name.
const MAX_NAMED: usize = 8;
const MAX_EXTENSION_NAME: usize = 64;

/// The required extensions of a document that are not read, as one string.
fn unread_extensions(root: &Value) -> Option<String> {
    let names: Vec<String> = root
        .get("extensionsRequired")
        .map_or(&[][..], Value::array)
        .iter()
        .filter_map(Value::str)
        .filter(|n| !READ_EXTENSIONS.contains(n))
        .take(MAX_NAMED)
        .map(|n| {
            n.chars()
                .filter(|c| !c.is_control())
                .take(MAX_EXTENSION_NAME)
                .collect()
        })
        .collect();
    (!names.is_empty()).then(|| names.join(", "))
}

/// A 4x4 matrix, column-major as glTF writes it.
type Mat = [f64; 16];

const IDENTITY: Mat = [
    1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0,
];

fn mul(a: &Mat, b: &Mat) -> Mat {
    let mut m = [0.0; 16];
    for col in 0..4 {
        for row in 0..4 {
            m[col * 4 + row] = (0..4).map(|k| a[k * 4 + row] * b[col * 4 + k]).sum();
        }
    }
    m
}

fn apply(m: &Mat, p: [f64; 3]) -> [f64; 3] {
    [
        m[0] * p[0] + m[4] * p[1] + m[8] * p[2] + m[12],
        m[1] * p[0] + m[5] * p[1] + m[9] * p[2] + m[13],
        m[2] * p[0] + m[6] * p[1] + m[10] * p[2] + m[14],
    ]
}

/// The transpose of the inverse of the matrix's upper 3x3, row-major: the
/// cofactors over the determinant, which keep the sign a mirror flips.
fn normal_matrix(m: &Mat, det: f64) -> [f64; 9] {
    let a = |r: usize, c: usize| m[c * 4 + r];
    [
        a(1, 1) * a(2, 2) - a(1, 2) * a(2, 1),
        a(1, 2) * a(2, 0) - a(1, 0) * a(2, 2),
        a(1, 0) * a(2, 1) - a(1, 1) * a(2, 0),
        a(0, 2) * a(2, 1) - a(0, 1) * a(2, 2),
        a(0, 0) * a(2, 2) - a(0, 2) * a(2, 0),
        a(0, 1) * a(2, 0) - a(0, 0) * a(2, 1),
        a(0, 1) * a(1, 2) - a(0, 2) * a(1, 1),
        a(0, 2) * a(1, 0) - a(0, 0) * a(1, 2),
        a(0, 0) * a(1, 1) - a(0, 1) * a(1, 0),
    ]
    .map(|v| v / det)
}

/// The determinant of the matrix's upper 3x3.
fn det3(m: &Mat) -> f64 {
    m[0] * (m[5] * m[10] - m[6] * m[9]) - m[4] * (m[1] * m[10] - m[2] * m[9])
        + m[8] * (m[1] * m[6] - m[2] * m[5])
}

const IDENTITY3: [f64; 9] = [1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0];

fn rotate(n: &[f64; 9], v: [f64; 3]) -> [f64; 3] {
    [
        n[0] * v[0] + n[1] * v[1] + n[2] * v[2],
        n[3] * v[0] + n[4] * v[1] + n[5] * v[2],
        n[6] * v[0] + n[7] * v[1] + n[8] * v[2],
    ]
}

/// A linear component as an sRGB byte.
fn srgb(v: f32) -> u8 {
    let v = f64::from(v.clamp(0.0, 1.0));
    let s = if v <= 0.003_130_8 {
        12.92 * v
    } else {
        1.055 * v.powf(1.0 / 2.4) - 0.055
    };
    (s * 255.0).round() as u8
}

/// Reads at most `max_triangles`; past them the rest is left out and
/// `warnings.truncated` is 1.
pub fn read(bytes: &[u8], max_triangles: usize) -> Result<Scene, Error> {
    read_with(bytes, max_triangles, &[])
}

/// The JSON of a document and the binary chunk of a GLB file.
fn document(bytes: &[u8]) -> Result<(Value, Option<&[u8]>), Error> {
    let (json_bytes, bin) = if bytes.starts_with(GLB_MAGIC) {
        container(bytes)?
    } else {
        (bytes, None)
    };
    // A chunk may be padded with zeros.
    let end = json_bytes
        .iter()
        .rposition(|&b| b != 0)
        .map_or(0, |i| i + 1);
    let json_bytes = &json_bytes[..end];
    if !json_bytes
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|&b| b == b'{' || b == 0xEF)
    {
        return Err(Error::NotGltf);
    }
    let root = json::parse(json_bytes).map_err(|_| Error::NotGltf)?;
    let version = root
        .get("asset")
        .and_then(|a| a.get("version"))
        .and_then(Value::str)
        .ok_or(Error::NotGltf)?;
    if !version.starts_with("2.") {
        return Err(Error::Unsupported("version"));
    }
    Ok((root, bin))
}

/// The files the document's buffers are in, as the document writes them (a
/// relative URI, percent-encoded), in the order of the buffers: those with a
/// URI that is not a `data:` one. [`read_with`] is given what they hold.
pub fn external_buffers(bytes: &[u8]) -> Result<Vec<String>, Error> {
    let (root, _) = document(bytes)?;
    Ok(root
        .get("buffers")
        .map_or(&[][..], Value::array)
        .iter()
        .filter_map(|b| b.get("uri").and_then(Value::str))
        .filter(|u| !u.starts_with("data:"))
        .map(str::to_string)
        .collect())
}

/// The files the document's images are in, as it writes them, in the order
/// of the images: those with a URI that is not a `data:` one, once each.
/// [`read_with`] is given what they hold.
pub fn external_images(bytes: &[u8]) -> Result<Vec<String>, Error> {
    let (root, _) = document(bytes)?;
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for uri in root
        .get("images")
        .map_or(&[][..], Value::array)
        .iter()
        .filter_map(|i| i.get("uri").and_then(Value::str))
        .filter(|u| !u.starts_with("data:"))
    {
        if seen.insert(uri) {
            out.push(uri.to_string());
        }
    }
    Ok(out)
}

/// [`read`], with the contents of the files the buffers and the images are
/// in: each `(uri, bytes)` is the file whose `uri` is that, as written. The
/// images are held to the default [`TextureLimits`].
pub fn read_with(
    bytes: &[u8],
    max_triangles: usize,
    files: &[(&str, &[u8])],
) -> Result<Scene, Error> {
    read_with_limits(bytes, max_triangles, files, &TextureLimits::default())
}

/// [`read_with`], with the limits the images of the model are held to.
pub fn read_with_limits(
    bytes: &[u8],
    max_triangles: usize,
    files: &[(&str, &[u8])],
    textures: &TextureLimits,
) -> Result<Scene, Error> {
    let (root, bin) = document(bytes)?;
    let mut doc = Doc {
        buffers: buffers(&root, bin, files)?,
        files,
        table: material::Table::with_room(textures.max_bytes),
        root: &root,
        floats: HashMap::new(),
        indices: HashMap::new(),
        kept: 0,
        soup: Soup::new(max_triangles),
        unsupported: BTreeMap::new(),
        done: false,
        parents: None,
        worlds: HashMap::new(),
        work: 0,
        max_work: (max_triangles as u64)
            .saturating_mul(WORK_FACTOR)
            .clamp(WORK_MIN, WORK_CAP),
    };
    let unread = unread_extensions(&root);
    match (doc.walk(), &unread) {
        (Err(Error::External), Some(names)) => return Err(Error::Requires(names.clone())),
        (walked, _) => walked?,
    }
    let invalid = doc.soup.invalid;
    let triangles = doc.soup.triangles();
    let unsupported = std::mem::take(&mut doc.unsupported);
    let table = std::mem::take(&mut doc.table);
    let mut scene = doc.soup.finish();
    if triangles == 0
        && scene.warnings.truncated == 0
        && let Some(names) = unread
    {
        return Err(Error::Requires(names));
    }
    if triangles == 0 && invalid > 0 && scene.warnings.truncated == 0 {
        return Err(Error::Invalid("no mesh can be drawn"));
    }
    scene.warnings.unsupported = unsupported;
    table.all.dress(&mut scene, textures);
    Ok(scene)
}

/// The magic of a GLB file.
const GLB_MAGIC: &[u8] = b"glTF";
/// The only GLB version this reader reads.
const GLB_VERSION: u32 = 2;

/// The little-endian word at `at`, if the bytes reach it.
fn word(bytes: &[u8], at: usize) -> Option<u32> {
    let b = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(b.try_into().ok()?))
}

/// Whether `head`, the start of a file, is the header of a GLB file of the
/// version this reader reads. Cheap: the chunks are not looked at.
pub fn is_glb(head: &[u8]) -> bool {
    head.starts_with(GLB_MAGIC) && word(head, 4) == Some(GLB_VERSION)
}

/// The JSON and the first binary chunk of a GLB file.
fn container(bytes: &[u8]) -> Result<(&[u8], Option<&[u8]>), Error> {
    let word = |at: usize| word(bytes, at);
    if word(4) != Some(GLB_VERSION) {
        return Err(Error::Unsupported("GLB version"));
    }
    let length = word(8).ok_or(Error::Invalid("GLB header"))? as usize;
    if length < 12 || length > bytes.len() {
        return Err(Error::Invalid("GLB length"));
    }
    let (mut json, mut bin) = (None, None);
    let mut at = 12usize;
    while at < length {
        if at + 8 > length {
            return Err(Error::Invalid("GLB chunk"));
        }
        let size = word(at).ok_or(Error::Invalid("GLB chunk"))? as usize;
        let kind = word(at + 4).ok_or(Error::Invalid("GLB chunk"))?;
        let start = at + 8;
        let end = start
            .checked_add(size)
            .filter(|&e| e <= length)
            .ok_or(Error::Invalid("GLB chunk length"))?;
        let data = &bytes[start..end];
        match kind {
            0x4E4F_534A if json.is_none() => json = Some(data),
            0x004E_4942 if bin.is_none() && json.is_some() => bin = Some(data),
            _ => {}
        }
        // A chunk's length includes its padding to four bytes. Some writers
        // leave the padding out of the length, or out of the file; the next
        // chunk is where one starts that is a JSON or binary chunk.
        let padded = end
            .checked_add(3)
            .ok_or(Error::Invalid("GLB chunk length"))?
            & !3;
        let starts_chunk = |p: usize| {
            matches!(
                (word(p), word(p + 4)),
                (Some(n), Some(0x4E4F_534A | 0x004E_4942))
                    if p.saturating_add(8).saturating_add(n as usize) <= length
            )
        };
        at = if padded != end && !starts_chunk(padded) && starts_chunk(end) {
            end
        } else {
            padded
        };
    }
    Ok((json.ok_or(Error::Invalid("GLB without JSON"))?, bin))
}

enum Buffer<'a> {
    Data(Cow<'a, [u8]>),
    /// A URI that is not a `data:` one, or no data at all.
    External,
}

fn buffers<'a>(
    root: &Value,
    bin: Option<&'a [u8]>,
    files: &[(&str, &'a [u8])],
) -> Result<Vec<Buffer<'a>>, Error> {
    let mut out = Vec::new();
    for (i, b) in root
        .get("buffers")
        .map_or(&[][..], Value::array)
        .iter()
        .enumerate()
    {
        let length = b
            .get("byteLength")
            .and_then(Value::usize)
            .ok_or(Error::Invalid("buffer length"))?;
        let file = b
            .get("uri")
            .and_then(Value::str)
            .and_then(|u| files.iter().find(|(f, _)| *f == u))
            .map(|(_, d)| *d);
        let data: Cow<[u8]> = match (b.get("uri").map(Value::str), bin) {
            (None, Some(bin)) if i == 0 => Cow::Borrowed(bin),
            (Some(Some(uri)), _) if uri.starts_with("data:") => {
                let (_, payload) = uri
                    .split_once(";base64,")
                    .ok_or(Error::Invalid("data URI"))?;
                Cow::Owned(base64(payload.as_bytes()).ok_or(Error::Invalid("base64"))?)
            }
            _ => match file {
                Some(d) => Cow::Borrowed(d),
                None => {
                    out.push(Buffer::External);
                    continue;
                }
            },
        };
        if data.len() < length {
            return Err(Error::Invalid("buffer shorter than its length"));
        }
        out.push(Buffer::Data(match data {
            Cow::Borrowed(d) => Cow::Borrowed(&d[..length]),
            Cow::Owned(mut d) => {
                d.truncate(length);
                Cow::Owned(d)
            }
        }));
    }
    Ok(out)
}

/// Standard base64, padded or not.
fn base64(text: &[u8]) -> Option<Vec<u8>> {
    let text = text
        .strip_suffix(b"==")
        .or_else(|| text.strip_suffix(b"="))
        .unwrap_or(text);
    let mut out = Vec::with_capacity(text.len() / 4 * 3 + 3);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &c in text {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // A last symbol alone says less than a byte.
    (text.len() % 4 != 1).then_some(out)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Comp {
    I8,
    U8,
    I16,
    U16,
    U32,
    F32,
}

impl Comp {
    fn from(code: usize) -> Option<Comp> {
        Some(match code {
            5120 => Comp::I8,
            5121 => Comp::U8,
            5122 => Comp::I16,
            5123 => Comp::U16,
            5125 => Comp::U32,
            5126 => Comp::F32,
            _ => return None,
        })
    }

    fn size(self) -> usize {
        match self {
            Comp::I8 | Comp::U8 => 1,
            Comp::I16 | Comp::U16 => 2,
            Comp::U32 | Comp::F32 => 4,
        }
    }

    /// One component of an unsigned type, which [`Comp::U8`], [`Comp::U16`]
    /// and [`Comp::U32`] are. `b` holds at least `size()` bytes.
    fn unsigned(self, b: &[u8]) -> u32 {
        match self {
            Comp::U8 => u32::from(b[0]),
            Comp::U16 => u32::from(u16::from_le_bytes([b[0], b[1]])),
            _ => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        }
    }

    /// One component, scaled to 0..1 or -1..1 when `normalized`. `b` holds
    /// at least `size()` bytes.
    fn float(self, b: &[u8], normalized: bool) -> f32 {
        let scale = |max: f32| if normalized { max } else { 1.0 };
        let v = match self {
            Comp::I8 => f32::from(b[0] as i8) / scale(127.0),
            Comp::U8 => f32::from(b[0]) / scale(255.0),
            Comp::I16 => f32::from(i16::from_le_bytes([b[0], b[1]])) / scale(32767.0),
            Comp::U16 => f32::from(u16::from_le_bytes([b[0], b[1]])) / scale(65535.0),
            Comp::U32 => u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as f32,
            Comp::F32 => return f32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        };
        if normalized { v.max(-1.0) } else { v }
    }
}

/// A checked run of `count` elements of `elem` bytes, `stride` apart.
struct Run<'a> {
    bytes: &'a [u8],
    stride: usize,
    elem: usize,
    count: usize,
}

impl Run<'_> {
    fn at(&self, i: usize) -> &[u8] {
        let start = i * self.stride;
        &self.bytes[start..start + self.elem]
    }
}

struct Doc<'a> {
    root: &'a Value,
    buffers: Vec<Buffer<'a>>,
    /// The files given, for the images that are in one.
    files: &'a [(&'a str, &'a [u8])],
    /// The materials and images met so far.
    table: material::Table,
    floats: HashMap<usize, Rc<Vec<f32>>>,
    indices: HashMap<usize, Rc<Vec<u32>>>,
    /// The numbers held in `floats` and `indices`.
    kept: u64,
    soup: Soup,
    unsupported: BTreeMap<String, u32>,
    done: bool,
    /// The parent of each node, once a skin needs a joint's place.
    parents: Option<Vec<Option<usize>>>,
    /// World matrices of the nodes asked for (joints and their parents).
    worlds: HashMap<usize, Mat>,
    work: u64,
    max_work: u64,
}

/// Sets of joints and weights read for a skinned vertex, four influences each.
const SKIN_SETS: usize = 2;

/// What a primitive draws with.
struct Prim {
    /// Its `mode`: triangles (4), a strip (5) or a fan (6).
    mode: usize,
    position: Rc<Vec<f32>>,
    normal: Option<Rc<Vec<f32>>>,
    /// And its components, 3 or 4.
    color: Option<(Rc<Vec<f32>>, usize)>,
    indices: Option<Rc<Vec<u32>>>,
    /// Linear, from the material.
    factor: [f32; 3],
    /// Linear, added to the colour.
    emissive: [f32; 3],
    /// What it is drawn with (an index into the scene's materials), and the
    /// sets of texture coordinates that material's maps use.
    material: Option<u32>,
    sets: u8,
    /// `TEXCOORD_n`, of the sets in `sets` the primitive has.
    uv: [Option<Rc<Vec<f32>>>; UV_SETS],
    /// `JOINTS_n` and `WEIGHTS_n`, four per vertex, for a node with a skin.
    skin: Vec<SkinSet>,
}

/// `JOINTS_n` and `WEIGHTS_n` of a primitive, four influences a vertex.
type SkinSet = (Rc<Vec<f32>>, Rc<Vec<f32>>);

/// A joint's matrix for a skinned vertex: its world matrix times its inverse
/// bind matrix, and what carries a normal along.
struct Joint {
    m: Mat,
    normals: [f64; 9],
    det: f64,
}

/// Where a primitive's vertices go.
enum Place {
    /// The node's world matrix.
    Rigid {
        world: Mat,
        normals: [f64; 9],
        det: f64,
    },
    /// The joints: `slots` says, for each influence of each set (the layout
    /// of the weights), which of `joints` it is, or `u32::MAX` for none.
    Skinned {
        joints: Vec<Joint>,
        slots: Vec<Vec<u32>>,
    },
}

/// The attributes of `EXT_mesh_gpu_instancing`, each for `count` instances.
struct Instances {
    count: usize,
    translation: Option<Rc<Vec<f32>>>,
    rotation: Option<Rc<Vec<f32>>>,
    scale: Option<Rc<Vec<f32>>>,
}

impl Instances {
    /// The matrix of instance `i`, under the node's.
    fn matrix(&self, i: usize) -> Option<Mat> {
        fn part<const N: usize>(v: &Option<Rc<Vec<f32>>>, i: usize, default: [f64; N]) -> [f64; N] {
            v.as_ref().map_or(default, |v| {
                std::array::from_fn(|k| f64::from(v[i * N + k]))
            })
        }
        trs(
            part(&self.translation, i, [0.0; 3]),
            part(&self.rotation, i, [0.0, 0.0, 0.0, 1.0]),
            part(&self.scale, i, [1.0; 3]),
        )
    }
}

/// The matrix of a translation, a rotation as a quaternion and a scale;
/// `None` for a quaternion that is not finite.
fn trs(t: [f64; 3], q: [f64; 4], s: [f64; 3]) -> Option<Mat> {
    let len = q.iter().map(|v| v * v).sum::<f64>().sqrt();
    if !len.is_finite() {
        return None;
    }
    // All zeros is not a rotation; some exporters write it for none.
    let (x, y, z, w) = if len <= 1e-9 {
        (0.0, 0.0, 0.0, 1.0)
    } else {
        (q[0] / len, q[1] / len, q[2] / len, q[3] / len)
    };
    let r = [
        [
            1.0 - 2.0 * (y * y + z * z),
            2.0 * (x * y + z * w),
            2.0 * (x * z - y * w),
        ],
        [
            2.0 * (x * y - z * w),
            1.0 - 2.0 * (x * x + z * z),
            2.0 * (y * z + x * w),
        ],
        [
            2.0 * (x * z + y * w),
            2.0 * (y * z - x * w),
            1.0 - 2.0 * (x * x + y * y),
        ],
    ];
    let mut m = IDENTITY;
    for (c, col) in r.iter().enumerate() {
        for (row, v) in col.iter().enumerate() {
            m[c * 4 + row] = v * s[c];
        }
    }
    m[12..15].copy_from_slice(&t);
    Some(m)
}

/// Joints of one skin. A joint index is at most a `u16`'s.
const MAX_JOINTS: usize = 1 << 16;

fn optional(v: Option<&Value>) -> Result<usize, Error> {
    v.map_or(Ok(0), |v| v.usize().ok_or(Error::Invalid("offset")))
}

impl<'a> Doc<'a> {
    fn list(&self, key: &str) -> &'a [Value] {
        self.root.get(key).map_or(&[][..], Value::array)
    }

    fn unsupported(&mut self, what: &str) {
        let n = self.unsupported.entry(what.to_string()).or_insert(0);
        *n = n.saturating_add(1);
    }

    /// Charges `n` triangles looked at; false once the work is spent.
    fn charge(&mut self, n: u64) -> bool {
        self.work = self.work.saturating_add(n);
        if self.work > self.max_work {
            self.soup.truncated = true;
            self.done = true;
            return false;
        }
        true
    }

    /// Charges an accessor of `count` elements about to be decoded into
    /// `numbers` numbers, and makes room to keep them.
    fn decode(&mut self, count: usize, numbers: usize) {
        self.charge(count as u64 / ELEMENTS_PER_WORK);
        self.kept = self.kept.saturating_add(numbers as u64);
        if self.kept > self.max_work.saturating_mul(KEPT_PER_WORK) {
            self.floats.clear();
            self.indices.clear();
            self.kept = numbers as u64;
        }
    }

    /// `count` elements of `elem` bytes at `offset` in a buffer view,
    /// `stride` apart (the view's, if none is given), checked against the
    /// view and the buffer.
    fn run(
        &self,
        view: usize,
        offset: usize,
        elem: usize,
        count: usize,
        stride: Option<usize>,
    ) -> Result<Run<'_>, Error> {
        let bad = Error::Invalid("accessor out of bounds");
        let v = self.list("bufferViews").get(view).ok_or(bad.clone())?;
        if v.get("extensions")
            .is_some_and(|e| e.get("EXT_meshopt_compression").is_some())
        {
            return Err(Error::Unsupported("EXT_meshopt_compression"));
        }
        let buffer = v.get("buffer").and_then(Value::usize).ok_or(bad.clone())?;
        let data = match self.buffers.get(buffer) {
            Some(Buffer::Data(data)) => data,
            Some(Buffer::External) => return Err(Error::External),
            None => return Err(bad),
        };
        let start = optional(v.get("byteOffset"))?;
        let length = v
            .get("byteLength")
            .and_then(Value::usize)
            .ok_or(bad.clone())?;
        let stride = match (stride, v.get("byteStride")) {
            (Some(s), _) => s,
            (None, Some(s)) => s.usize().ok_or(bad.clone())?,
            (None, None) => elem,
        };
        if stride < elem {
            return Err(bad);
        }
        // In u64, so that a 32-bit build agrees with a 64-bit one.
        let used = match count as u64 {
            0 => 0,
            n => (n - 1)
                .checked_mul(stride as u64)
                .and_then(|s| s.checked_add(elem as u64))
                .ok_or(bad.clone())?,
        };
        let last = (offset as u64).checked_add(used).ok_or(bad.clone())?;
        let end = (start as u64)
            .checked_add(length as u64)
            .ok_or(bad.clone())?;
        if last > length as u64 || end > data.len() as u64 {
            return Err(bad);
        }
        // Each is within the buffer now.
        let from = start + offset;
        Ok(Run {
            bytes: &data[from..from + used as usize],
            stride,
            elem,
            count,
        })
    }

    /// An accessor's components as floats, `count * width` of them.
    fn floats(&mut self, index: usize, widths: &[usize]) -> Result<(Rc<Vec<f32>>, usize), Error> {
        let a = self
            .list("accessors")
            .get(index)
            .ok_or(Error::Invalid("accessor index"))?;
        let width = match a.get("type").and_then(Value::str) {
            Some("SCALAR") => 1,
            Some("VEC2") => 2,
            Some("VEC3") => 3,
            Some("VEC4") => 4,
            Some("MAT4") => 16,
            _ => return Err(Error::Invalid("accessor type")),
        };
        let comp = a
            .get("componentType")
            .and_then(Value::usize)
            .and_then(Comp::from)
            .ok_or(Error::Invalid("component type"))?;
        if !widths.contains(&width) {
            return Err(Error::Invalid("accessor type"));
        }
        if let Some(c) = self.floats.get(&index) {
            return Ok((c.clone(), width));
        }
        let normalized = matches!(a.get("normalized"), Some(Value::Bool(true)));
        let count = a
            .get("count")
            .and_then(Value::usize)
            .ok_or(Error::Invalid("accessor count"))?;
        let offset = optional(a.get("byteOffset"))?;
        let elem = width * comp.size();
        let mut out: Vec<f32>;
        match a.get("bufferView") {
            Some(view) => {
                let view = view.usize().ok_or(Error::Invalid("bufferView"))?;
                let run = self.run(view, offset, elem, count, None)?;
                out = Vec::with_capacity(count * width);
                for i in 0..run.count {
                    let e = run.at(i);
                    for k in 0..width {
                        out.push(comp.float(&e[k * comp.size()..], normalized));
                    }
                }
            }
            None => {
                if count > MAX_ZERO_COUNT {
                    return Err(Error::Invalid("accessor count"));
                }
                out = vec![0.0; count * width];
            }
        }
        if let Some(s) = a.get("sparse") {
            let (targets, values) = self.sparse(s, count, elem)?;
            for (j, target) in targets.into_iter().enumerate() {
                let e = values.at(j);
                for k in 0..width {
                    out[target * width + k] = comp.float(&e[k * comp.size()..], normalized);
                }
            }
        }
        self.decode(count, out.len());
        let out = Rc::new(out);
        self.floats.insert(index, out.clone());
        Ok((out, width))
    }

    /// What a sparse accessor of `count` elements of `elem` bytes writes
    /// over: the elements' numbers, each below `count`, and their values.
    fn sparse(
        &self,
        sparse: &Value,
        count: usize,
        elem: usize,
    ) -> Result<(Vec<usize>, Run<'_>), Error> {
        let bad = Error::Invalid("sparse accessor");
        let n = sparse
            .get("count")
            .and_then(Value::usize)
            .ok_or(bad.clone())?;
        if n > count {
            return Err(bad);
        }
        let ix = sparse.get("indices").ok_or(bad.clone())?;
        let vx = sparse.get("values").ok_or(bad.clone())?;
        let ix_comp = ix
            .get("componentType")
            .and_then(Value::usize)
            .and_then(Comp::from)
            .filter(|c| matches!(c, Comp::U8 | Comp::U16 | Comp::U32))
            .ok_or(bad.clone())?;
        let view_of = |v: &Value| {
            v.get("bufferView")
                .and_then(Value::usize)
                .ok_or(bad.clone())
        };
        let positions = self.run(
            view_of(ix)?,
            optional(ix.get("byteOffset"))?,
            ix_comp.size(),
            n,
            Some(ix_comp.size()),
        )?;
        let values = self.run(
            view_of(vx)?,
            optional(vx.get("byteOffset"))?,
            elem,
            n,
            Some(elem),
        )?;
        let targets = (0..n)
            .map(|j| {
                let target = ix_comp.unsigned(positions.at(j)) as usize;
                (target < count).then_some(target).ok_or(bad.clone())
            })
            .collect::<Result<_, _>>()?;
        Ok((targets, values))
    }

    /// A SCALAR accessor of unsigned integers.
    fn index_list(&mut self, index: usize) -> Result<Rc<Vec<u32>>, Error> {
        if let Some(c) = self.indices.get(&index) {
            return Ok(c.clone());
        }
        let bad = Error::Invalid("index accessor");
        let a = self.list("accessors").get(index).ok_or(bad.clone())?;
        if a.get("type").and_then(Value::str) != Some("SCALAR") {
            return Err(bad);
        }
        let comp = a
            .get("componentType")
            .and_then(Value::usize)
            .and_then(Comp::from)
            .filter(|c| matches!(c, Comp::U8 | Comp::U16 | Comp::U32))
            .ok_or(bad.clone())?;
        let count = a.get("count").and_then(Value::usize).ok_or(bad.clone())?;
        let offset = optional(a.get("byteOffset"))?;
        let mut list: Vec<u32> = match a.get("bufferView") {
            Some(view) => {
                let view = view.usize().ok_or(bad)?;
                let run = self.run(view, offset, comp.size(), count, None)?;
                (0..run.count).map(|i| comp.unsigned(run.at(i))).collect()
            }
            // Zeros, for a sparse list to write over.
            None if count <= MAX_ZERO_COUNT => vec![0; count],
            None => return Err(bad),
        };
        if let Some(s) = a.get("sparse") {
            let (targets, values) = self.sparse(s, count, comp.size())?;
            for (j, target) in targets.into_iter().enumerate() {
                list[target] = comp.unsigned(values.at(j));
            }
        }
        self.decode(count, list.len());
        let list = Rc::new(list);
        self.indices.insert(index, list.clone());
        Ok(list)
    }

    /// A primitive's data; `None` where it is not drawn here.
    fn prim(&mut self, p: &Value, skinned: bool, weights: &[f64]) -> Result<Option<Prim>, Error> {
        let mode = match p.get("mode") {
            Some(m) => m.usize().ok_or(Error::Invalid("mode"))?,
            None => 4,
        };
        if !(4..=6).contains(&mode) {
            self.unsupported(match mode {
                0 => "points",
                1..=3 => "lines",
                _ => "mode",
            });
            return Ok(None);
        }
        if p.get("extensions")
            .is_some_and(|e| e.get("KHR_draco_mesh_compression").is_some())
        {
            self.unsupported("KHR_draco_mesh_compression");
            return Ok(None);
        }
        let attributes = p
            .get("attributes")
            .ok_or(Error::Invalid("primitive without attributes"))?;
        let attribute = |name: &str| attributes.get(name).and_then(Value::usize);
        let at = attribute("POSITION").ok_or(Error::Invalid("primitive without positions"))?;
        // Positions and normals may be small integers (KHR_mesh_quantization,
        // which gltfpack writes): the node's scale puts them back.
        let (position, _) = self.floats(at, &[3])?;
        let vertices = position.len() / 3;
        // A normal or a colour for another count of vertices is left out.
        let normal = attribute("NORMAL")
            .and_then(|i| self.floats(i, &[3]).ok())
            .map(|(n, _)| n)
            .filter(|n| n.len() / 3 == vertices);
        let (mut position, mut normal) = (position, normal);
        let targets = p.get("targets").map_or(&[][..], Value::array);
        for (target, &weight) in targets.iter().zip(weights) {
            if weight == 0.0 || !weight.is_finite() {
                continue;
            }
            // Each instance of the mesh is morphed again.
            if !self.charge(1 + vertices as u64 / ELEMENTS_PER_WORK) {
                return Ok(None);
            }
            let by = |name: &str| target.get(name).and_then(Value::usize);
            if let Some(i) = by("POSITION") {
                self.morph(&mut position, i, weight as f32)?;
            }
            if let (Some(i), Some(normal)) = (by("NORMAL"), normal.as_mut()) {
                self.morph(normal, i, weight as f32)?;
            }
        }
        let color = attribute("COLOR_0")
            .and_then(|i| self.floats(i, &[3, 4]).ok())
            .filter(|(c, w)| c.len() / w == vertices);
        let indices = match p.get("indices") {
            Some(i) => Some(self.index_list(i.usize().ok_or(Error::Invalid("indices"))?)?),
            None => None,
        };
        let resolved = self.resolve(p.get("material").and_then(Value::usize));
        // A set another count of vertices has is left out.
        let uv = std::array::from_fn(|set| {
            (resolved.sets >> set & 1 == 1)
                .then(|| attribute(&format!("TEXCOORD_{set}")))
                .flatten()
                .and_then(|i| self.floats(i, &[2]).ok())
                .map(|(uv, _)| uv)
                .filter(|uv| uv.len() / 2 == vertices)
        });
        // Joints and weights, for a node with a skin; a set that does not
        // fit the vertices drops the primitive.
        let mut skin = Vec::new();
        for set in 0..SKIN_SETS {
            if !skinned {
                break;
            }
            let (Some(j), Some(w)) = (
                attribute(&format!("JOINTS_{set}")),
                attribute(&format!("WEIGHTS_{set}")),
            ) else {
                break;
            };
            let (joints, _) = self.floats(j, &[4])?;
            let (weights, _) = self.floats(w, &[4])?;
            if joints.len() / 4 != vertices || weights.len() / 4 != vertices {
                return Err(Error::Invalid("joints and weights"));
            }
            skin.push((joints, weights));
        }
        Ok(Some(Prim {
            mode,
            position,
            normal,
            color,
            indices,
            factor: resolved.factor,
            emissive: resolved.emissive,
            material: resolved.id,
            sets: resolved.sets,
            uv,
            skin,
        }))
    }

    /// Adds `weight` times the accessor `target` to `values`, which gets a
    /// copy of its own: the decoded accessor is shared.
    fn morph(
        &mut self,
        values: &mut Rc<Vec<f32>>,
        target: usize,
        weight: f32,
    ) -> Result<(), Error> {
        let (delta, _) = self.floats(target, &[3])?;
        if delta.len() != values.len() {
            return Err(Error::Invalid("morph target"));
        }
        for (v, d) in Rc::make_mut(values).iter_mut().zip(delta.iter()) {
            *v += weight * d;
        }
        Ok(())
    }

    /// The instances of a node's `EXT_mesh_gpu_instancing`.
    fn instances(&mut self, instancing: &Value) -> Result<Instances, Error> {
        let bad = Error::Invalid("instancing");
        let attributes = instancing.get("attributes").ok_or(bad.clone())?;
        let mut count = None;
        let mut read = |doc: &mut Self, name: &str, width: usize| {
            let Some(index) = attributes.get(name) else {
                return Ok(None);
            };
            let index = index.usize().ok_or(bad.clone())?;
            let (values, _) = doc.floats(index, &[width])?;
            if *count.get_or_insert(values.len() / width) != values.len() / width {
                return Err(bad.clone());
            }
            Ok(Some(values))
        };
        let translation = read(self, "TRANSLATION", 3)?;
        let rotation = read(self, "ROTATION", 4)?;
        let scale = read(self, "SCALE", 3)?;
        Ok(Instances {
            count: count.ok_or(bad)?,
            translation,
            rotation,
            scale,
        })
    }

    /// The parent of each node, as the `children` say.
    fn parent_of(&mut self, node: usize) -> Option<usize> {
        let nodes = self.list("nodes");
        self.parents
            .get_or_insert_with(|| {
                let mut parents = vec![None; nodes.len()];
                for (i, n) in nodes.iter().enumerate() {
                    for c in n.get("children").map_or(&[][..], Value::array) {
                        if let Some(c) = c.usize().filter(|&c| c < nodes.len()) {
                            parents[c].get_or_insert(i);
                        }
                    }
                }
                parents
            })
            .get(node)
            .copied()
            .flatten()
    }

    /// The world matrix of a node, whether or not the scene reaches it.
    fn world_of(&mut self, node: usize) -> Result<Mat, Error> {
        let nodes = self.list("nodes");
        let mut chain = Vec::new();
        let mut at = Some(node);
        let mut world = IDENTITY;
        while let Some(n) = at {
            if let Some(w) = self.worlds.get(&n) {
                world = *w;
                break;
            }
            // A cycle in the parents is a chain without an end.
            if chain.len() > MAX_DEPTH {
                return Err(Error::Invalid("nodes nested too deep"));
            }
            chain.push(n);
            at = self.parent_of(n);
        }
        for n in chain.into_iter().rev() {
            let node = nodes.get(n).ok_or(Error::Invalid("node index"))?;
            world = mul(&world, &Self::local(node)?);
            self.worlds.insert(n, world);
        }
        Ok(world)
    }

    /// Where a skinned primitive's vertices go: its joints' matrices, for the
    /// joints that carry a weight.
    fn skinned(&mut self, skin: usize, prim: &Prim) -> Result<Place, Error> {
        let bad = Error::Invalid("skin");
        let skin = self.list("skins").get(skin).ok_or(bad.clone())?;
        let nodes = skin.get("joints").map_or(&[][..], Value::array);
        if nodes.len() > MAX_JOINTS {
            return Err(bad);
        }
        let inverse = match skin.get("inverseBindMatrices") {
            Some(a) => {
                let (m, _) = self.floats(a.usize().ok_or(bad.clone())?, &[16])?;
                if m.len() / 16 < nodes.len() {
                    return Err(bad);
                }
                Some(m)
            }
            None => None,
        };
        let vertices = prim.position.len() / 3;
        let mut known: HashMap<usize, u32> = HashMap::new();
        let mut joints: Vec<Joint> = Vec::new();
        let mut slots = Vec::new();
        for (j, w) in &prim.skin {
            let mut set = vec![u32::MAX; vertices * 4];
            for (k, slot) in set.iter_mut().enumerate() {
                let (index, weight) = (j[k], w[k]);
                if weight.is_nan() || weight <= 0.0 {
                    continue;
                }
                if index < 0.0 || index.fract() != 0.0 || index as usize >= nodes.len() {
                    return Err(bad);
                }
                let index = index as usize;
                if let Some(&s) = known.get(&index) {
                    *slot = s;
                    continue;
                }
                let node = nodes[index].usize().ok_or(bad.clone())?;
                let mut m = self.world_of(node)?;
                if let Some(inverse) = &inverse {
                    let b: Mat = std::array::from_fn(|i| f64::from(inverse[index * 16 + i]));
                    m = mul(&m, &b);
                }
                let det = det3(&m);
                let normals = if det.is_finite() && det != 0.0 {
                    normal_matrix(&m, det)
                } else {
                    IDENTITY3
                };
                *slot = joints.len() as u32;
                known.insert(index, *slot);
                joints.push(Joint { m, normals, det });
            }
            slots.push(set);
        }
        Ok(Place::Skinned { joints, slots })
    }

    /// What a failed read of a primitive's data comes to: `None` to go on
    /// with the next one, an error for a file the reader cannot give.
    fn skip<T>(&mut self, read: Result<T, Error>) -> Result<Option<T>, Error> {
        match read {
            Ok(v) => Ok(Some(v)),
            Err(Error::External) => Err(Error::External),
            Err(Error::Unsupported(what)) => {
                self.unsupported(what);
                Ok(None)
            }
            Err(_) => {
                self.soup.invalid = self.soup.invalid.saturating_add(1);
                Ok(None)
            }
        }
    }

    /// Triangulates the primitives of a mesh under `world`, or, for a node
    /// with a `skin`, by the skin's joints.
    fn mesh(
        &mut self,
        mesh: usize,
        world: &Mat,
        skin: Option<usize>,
        weights: &[f64],
    ) -> Result<(), Error> {
        let primitives = self
            .list("meshes")
            .get(mesh)
            .ok_or(Error::Invalid("mesh index"))?
            .get("primitives")
            .map_or(&[][..], Value::array);
        let det = det3(world);
        // A skinned primitive is not placed by the node's matrix.
        if skin.is_none() {
            if !det.is_finite() {
                self.soup.invalid = self.soup.invalid.saturating_add(1);
                return Ok(());
            }
            // Scaled to nothing: nothing to draw.
            if det == 0.0 {
                return Ok(());
            }
        }
        for p in primitives {
            if !self.charge(1) {
                break;
            }
            let read = self.prim(p, skin.is_some(), weights);
            let Some(Some(prim)) = self.skip(read)? else {
                continue;
            };
            let vertices = prim.position.len() / 3;
            let place = match skin {
                Some(s) if !prim.skin.is_empty() => {
                    if !self.charge(vertices as u64) {
                        break;
                    }
                    let read = self.skinned(s, &prim);
                    let Some(place) = self.skip(read)? else {
                        continue;
                    };
                    place
                }
                _ => {
                    if !det.is_finite() {
                        self.soup.invalid = self.soup.invalid.saturating_add(1);
                        continue;
                    }
                    if det == 0.0 {
                        continue;
                    }
                    Place::Rigid {
                        world: *world,
                        normals: normal_matrix(world, det),
                        det,
                    }
                }
            };
            self.soup.material(prim.material, prim.sets);
            let listed = prim.indices.as_ref().map_or(vertices, |i| i.len());
            let total = if prim.mode == 4 {
                listed / 3
            } else {
                listed.saturating_sub(2)
            };
            let corner = |i: u32| -> Option<Corner> {
                let i = i as usize;
                if i >= vertices {
                    return None;
                }
                let v = &prim.position[i * 3..i * 3 + 3];
                let v = [f64::from(v[0]), f64::from(v[1]), f64::from(v[2])];
                let normal = prim.normal.as_ref().map(|n| {
                    let n = &n[i * 3..i * 3 + 3];
                    [f64::from(n[0]), f64::from(n[1]), f64::from(n[2])]
                });
                let (p, n) = match &place {
                    Place::Rigid { world, normals, .. } => {
                        (apply(world, v), normal.map(|n| rotate(normals, n)))
                    }
                    Place::Skinned { joints, slots } => {
                        let (mut p, mut n, mut sum) = ([0.0; 3], [0.0; 3], 0.0);
                        for (set, (_, weights)) in prim.skin.iter().enumerate() {
                            for k in 0..4 {
                                let slot = slots[set][i * 4 + k];
                                if slot == u32::MAX {
                                    continue;
                                }
                                let w = f64::from(weights[i * 4 + k]);
                                let joint = &joints[slot as usize];
                                let moved = apply(&joint.m, v);
                                let turned = normal.map(|n| rotate(&joint.normals, n));
                                for c in 0..3 {
                                    p[c] += w * moved[c];
                                    n[c] += w * turned.map_or(0.0, |t| t[c]);
                                }
                                sum += w;
                            }
                        }
                        // No joint holds the vertex: it stays where it is.
                        if sum > 0.0 {
                            (p.map(|c| c / sum), normal.map(|_| n))
                        } else {
                            (v, normal)
                        }
                    }
                };
                let mut linear = prim.factor;
                let mut coloured = linear != [1.0; 3];
                if let Some((c, w)) = &prim.color {
                    for (k, l) in linear.iter_mut().enumerate() {
                        *l *= c[i * w + k];
                    }
                    coloured = true;
                }
                if prim.emissive != [0.0; 3] {
                    for (l, e) in linear.iter_mut().zip(prim.emissive) {
                        *l = (*l + e).min(1.0);
                    }
                    coloured = true;
                }
                let uv = std::array::from_fn(|set| {
                    prim.uv[set]
                        .as_ref()
                        .map_or([0.0; 2], |uv| [uv[i * 2], uv[i * 2 + 1]])
                });
                Some(Corner {
                    p: p.map(|v| v as f32),
                    n: n.map(|v| v.map(|c| c as f32)),
                    c: coloured.then(|| linear.map(srgb)),
                    uv,
                })
            };
            // Whether the primitive turns the triangles inside out: a
            // mirror, or the joint that holds the vertex most.
            let mirrored = |i: u32| -> bool {
                let i = i as usize;
                match &place {
                    Place::Rigid { det, .. } => *det < 0.0,
                    Place::Skinned { joints, slots } => {
                        let mut lead = (0.0f32, None);
                        for (set, (_, weights)) in prim.skin.iter().enumerate() {
                            for k in 0..4 {
                                let slot = slots[set].get(i * 4 + k).copied();
                                let w = weights.get(i * 4 + k).copied().unwrap_or(0.0);
                                if let Some(s) = slot.filter(|&s| s != u32::MAX)
                                    && w > lead.0
                                {
                                    lead = (w, Some(s));
                                }
                            }
                        }
                        lead.1.is_some_and(|s| joints[s as usize].det < 0.0)
                    }
                }
            };
            for k in 0..total {
                if !self.charge(1) {
                    break;
                }
                let at = match prim.mode {
                    4 => [3 * k, 3 * k + 1, 3 * k + 2],
                    5 => [k, k + 1 + k % 2, k + 2 - k % 2],
                    _ => [k + 1, k + 2, 0],
                };
                let t = match &prim.indices {
                    Some(list) => at.map(|i| list[i]),
                    None => at.map(|i| i as u32),
                };
                // Strips are stitched together with triangles that name a
                // vertex twice.
                if prim.mode != 4 && (t[0] == t[1] || t[1] == t[2] || t[0] == t[2]) {
                    continue;
                }
                let t = if mirrored(t[0]) {
                    [t[0], t[2], t[1]]
                } else {
                    t
                };
                let [Some(a), Some(b), Some(c)] = t.map(corner) else {
                    self.soup.invalid = self.soup.invalid.saturating_add(1);
                    continue;
                };
                if !self.soup.polygon(&[a, b, c]) {
                    self.done = true;
                    break;
                }
            }
            if self.done {
                break;
            }
        }
        Ok(())
    }

    /// The matrix of a node.
    fn local(node: &Value) -> Result<Mat, Error> {
        let bad = Error::Invalid("node transform");
        if let Some(m) = node.get("matrix") {
            let v = m.numbers(16).ok_or(bad)?;
            return Ok(std::array::from_fn(|i| v[i]));
        }
        let vector = |key: &str, n: usize, default: &[f64]| -> Result<Vec<f64>, Error> {
            match node.get(key) {
                Some(v) => v.numbers(n).ok_or(Error::Invalid("node transform")),
                None => Ok(default.to_vec()),
            }
        };
        let t = vector("translation", 3, &[0.0, 0.0, 0.0])?;
        let q = vector("rotation", 4, &[0.0, 0.0, 0.0, 1.0])?;
        let s = vector("scale", 3, &[1.0, 1.0, 1.0])?;
        // `vector` gave each the length it was asked for.
        trs(
            std::array::from_fn(|i| t[i]),
            std::array::from_fn(|i| q[i]),
            std::array::from_fn(|i| s[i]),
        )
        .ok_or(bad)
    }

    fn walk(&mut self) -> Result<(), Error> {
        let root = self.root;
        let nodes = self.list("nodes");
        let scenes = self.list("scenes");
        let roots: Vec<usize> = if scenes.is_empty() {
            let mut child = vec![false; nodes.len()];
            for n in nodes {
                for c in n.get("children").map_or(&[][..], Value::array) {
                    if let Some(i) = c.usize().filter(|&i| i < nodes.len()) {
                        child[i] = true;
                    }
                }
            }
            (0..nodes.len()).filter(|&i| !child[i]).collect()
        } else {
            let i = match root.get("scene") {
                Some(s) => s.usize().ok_or(Error::Invalid("scene"))?,
                None => 0,
            };
            scenes
                .get(i)
                .ok_or(Error::Invalid("scene"))?
                .get("nodes")
                .map_or(&[][..], Value::array)
                .iter()
                .map(|n| n.usize().ok_or(Error::Invalid("node index")))
                .collect::<Result<_, _>>()?
        };
        // Depth first, on a stack of the nodes being walked rather than by
        // recursion. The scene's roots are the children of a node of no
        // number at the bottom.
        struct Frame {
            node: Option<usize>,
            next: usize,
            world: Mat,
        }
        let mut seen = vec![false; nodes.len()];
        let mut stack = vec![Frame {
            node: None,
            next: 0,
            world: IDENTITY,
        }];
        while let Some(top) = stack.last_mut() {
            let next = match top.node {
                None => roots.get(top.next).map(|&i| Ok(i)),
                Some(n) => nodes[n]
                    .get("children")
                    .map_or(&[][..], Value::array)
                    .get(top.next)
                    .map(|c| c.usize().ok_or(Error::Invalid("child index"))),
            };
            let Some(next) = next else {
                stack.pop();
                continue;
            };
            top.next += 1;
            let parent = top.world;
            if self.done {
                break;
            }
            let index = next?;
            let node = nodes.get(index).ok_or(Error::Invalid("node index"))?;
            if std::mem::replace(&mut seen[index], true) {
                return Err(Error::Invalid("a node with two parents, or a cycle"));
            }
            // The root below counts as a level.
            if stack.len() > MAX_DEPTH {
                return Err(Error::Invalid("nodes nested too deep"));
            }
            let world = mul(&parent, &Self::local(node)?);
            // A hidden node hides what is below it.
            if node
                .get("extensions")
                .and_then(|e| e.get("KHR_node_visibility"))
                .and_then(|v| v.get("visible"))
                .is_some_and(|v| matches!(v, Value::Bool(false)))
            {
                continue;
            }
            if let Some(m) = node.get("mesh") {
                let m = m.usize().ok_or(Error::Invalid("mesh index"))?;
                let skin = node.get("skin").and_then(Value::usize);
                let name = node
                    .get("name")
                    .or_else(|| self.list("meshes").get(m).and_then(|m| m.get("name")))
                    .and_then(Value::str)
                    .unwrap_or("");
                self.soup.begin(name);
                let weights: Vec<f64> = node
                    .get("weights")
                    .or_else(|| self.list("meshes").get(m).and_then(|m| m.get("weights")))
                    .map_or(&[][..], Value::array)
                    .iter()
                    .map(|w| w.f64().unwrap_or(0.0))
                    .collect();
                let instancing = node
                    .get("extensions")
                    .and_then(|e| e.get("EXT_mesh_gpu_instancing"));
                let instances = match instancing {
                    // Joints place a skinned mesh, not its node.
                    Some(_) if skin.is_some() => {
                        self.unsupported("EXT_mesh_gpu_instancing");
                        None
                    }
                    Some(i) => {
                        let read = self.instances(i);
                        self.skip(read)?
                    }
                    None => None,
                };
                match instances {
                    Some(instances) => {
                        for i in 0..instances.count {
                            if self.done || !self.charge(1) {
                                break;
                            }
                            let Some(local) = instances.matrix(i) else {
                                self.soup.invalid = self.soup.invalid.saturating_add(1);
                                continue;
                            };
                            self.mesh(m, &mul(&world, &local), None, &weights)?;
                        }
                    }
                    None => self.mesh(m, &world, skin, &weights)?,
                }
            }
            stack.push(Frame {
                node: Some(index),
                next: 0,
                world,
            });
        }
        Ok(())
    }
}
