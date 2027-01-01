//! Wavefront OBJ into a [`Scene`] with one element per group or object.
//!
//! Read: `v` (with the `r g b` some exporters add), `vt`, `vn` and `f`, in the
//! `v`, `v/vt`, `v//vn` and `v/vt/vn` forms, with negative indices counted
//! back from the vertices read so far; `g` and `o` start an element; a line
//! may continue on the next with a trailing backslash. Polygons are
//! triangulated, see [`Soup`].
//!
//! Materials: `mtllib` names material libraries (`.mtl`, see the `mtl`
//! module for what is read of one) and `usemtl` picks the material of the
//! faces that follow. Nothing is fetched: the libraries and the images they
//! name are among the `files` [`read_with`] is given, by the names the file
//! and the libraries write them, which [`libraries`] and [`images`] list. A
//! material gives its faces its `Kd` colour, or its `map_Kd` image on the
//! `vt` coordinates (the colour then is the image's), and its opacity; a
//! face's own vertex colours win over `Kd`. An image that is not there or is
//! not a PNG, JPEG or WebP is counted in `warnings.textures_unreadable` and
//! the faces take `Kd`. A library that is not there is counted in
//! `warnings.libraries_missing`, when the file uses a material, and its
//! materials are unknown: their faces have no colour. Both sides of every
//! face are drawn.
//!
//! Ignored: smoothing groups (`s`) and every other statement. Lines, points
//! and free-form curves and surfaces are counted in `warnings.unsupported`.
//! A face that names a vertex not yet defined, or index 0, is dropped and
//! counted in `warnings.invalid`; a normal that does not exist is replaced by
//! the face's, and a texture coordinate that does not exist is the origin.
//!
//! The file has no up axis: coordinates are returned as written. The
//! texture coordinates start at the bottom left of the image, and are turned
//! to start at the top as the other formats' do.

mod mtl;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::slice::Split;

use super::mesh::{AlphaMode, Map, Material, Materials, Scene, TextureLimits, Wrap};
use super::soup::{Corner, NO_UV, Soup, number, unit_byte};

/// Why a file was not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Binary, or without a single vertex or face.
    NotObj,
    /// Faces, but none that could be drawn.
    NoValidFaces,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotObj => f.write_str("not an OBJ file"),
            Error::NoValidFaces => f.write_str("no face of the OBJ file can be drawn"),
        }
    }
}

impl std::error::Error for Error {}

/// The statements of a file: its lines, and a line that ends with a
/// backslash with the lines it continues on.
struct Statements<'a> {
    lines: Split<'a, u8, fn(&u8) -> bool>,
    joined: Vec<u8>,
}

fn newline(b: &u8) -> bool {
    *b == b'\n'
}

impl<'a> Statements<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            lines: bytes.split(newline as fn(&u8) -> bool),
            joined: Vec::new(),
        }
    }

    fn statement(&mut self) -> Option<&[u8]> {
        let first = self.lines.next()?;
        if !ends_with_backslash(first) {
            return Some(first);
        }
        self.joined.clear();
        let mut part = first;
        loop {
            self.joined.extend_from_slice(trim_backslash(part));
            self.joined.push(b' ');
            if !ends_with_backslash(part) {
                break;
            }
            match self.lines.next() {
                Some(next) => part = next,
                None => break,
            }
        }
        Some(&self.joined)
    }
}

/// The first token of `s`, and what follows it.
fn token(s: &[u8]) -> (&[u8], &[u8]) {
    let s = s.trim_ascii_start();
    let end = s
        .iter()
        .position(u8::is_ascii_whitespace)
        .unwrap_or(s.len());
    s.split_at(end)
}

/// What follows the keyword of a statement, without the spaces around it.
fn after_keyword(line: &[u8]) -> &[u8] {
    token(line).1.trim_ascii()
}

/// The files a `mtllib` statement's value names: the whole of it, which may
/// be a name with spaces, and, when it has any, each word of it (the
/// specification lists several names on a line).
fn library_names(value: &[u8]) -> Vec<String> {
    let whole = String::from_utf8_lossy(value).into_owned();
    if whole.is_empty() {
        return Vec::new();
    }
    let words: Vec<String> = value
        .split(u8::is_ascii_whitespace)
        .filter(|w| !w.is_empty())
        .map(|w| String::from_utf8_lossy(w).into_owned())
        .collect();
    if words.len() > 1 {
        let mut out = vec![whole];
        out.extend(words);
        out
    } else {
        vec![whole]
    }
}

/// The files the material libraries the file names are in, as it writes them
/// (`mtllib` statements), once each; [`images`] and [`read_with`] are given
/// what they hold.
pub fn libraries(bytes: &[u8]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut statements = Statements::new(bytes);
    while let Some(line) = statements.statement() {
        if token(line).0 != b"mtllib" {
            continue;
        }
        for name in library_names(after_keyword(line)) {
            if seen.insert(name.clone()) {
                out.push(name);
            }
        }
    }
    out
}

/// The files the images of the material libraries are in, as the libraries
/// write them (`map_Kd`), once each, in the order met. `libraries` are the
/// contents of the libraries [`libraries`] listed, which [`read_with`] is
/// given with the images.
pub fn images(libraries: &[(&str, &[u8])]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (_, bytes) in libraries {
        for (_, m) in mtl::read(bytes) {
            if let Some(map) = m.map
                && seen.insert(map.file.clone())
            {
                out.push(map.file);
            }
        }
    }
    out
}

/// What the faces of a material are drawn with.
#[derive(Clone, Copy)]
struct Surface {
    /// Index into the scene's materials, `None` for the colour alone.
    id: Option<u32>,
    /// The sets of texture coordinates it uses.
    sets: u8,
    color: Option<[u8; 3]>,
}

/// The material libraries read so far, and the materials made of them.
struct Library<'a> {
    files: &'a [(&'a str, &'a [u8])],
    all: Materials,
    /// The materials of the libraries read, by name: the first wins.
    defined: HashMap<String, mtl::Mtl>,
    /// The image files met: the number of the image each is, or `None`.
    images: HashMap<String, Option<u32>>,
    /// The libraries asked for, read or not.
    asked: HashSet<String>,
    missing: u32,
    surfaces: HashMap<Vec<u8>, Surface>,
}

impl<'a> Library<'a> {
    fn file(&self, name: &str) -> Option<&'a [u8]> {
        self.files.iter().find(|(f, _)| *f == name).map(|(_, d)| *d)
    }

    /// Reads the library or libraries a `mtllib` statement names.
    fn load(&mut self, value: &[u8]) {
        let names = library_names(value);
        let Some(whole) = names.first() else {
            return;
        };
        // The whole value as one name, else each word as a name.
        let wanted = match self.file(whole) {
            Some(_) => &names[..1],
            None if names.len() > 1 => &names[1..],
            None => &names[..1],
        };
        for name in wanted {
            if !self.asked.insert(name.clone()) {
                continue;
            }
            match self.file(name) {
                Some(bytes) => {
                    for (n, m) in mtl::read(bytes) {
                        self.defined.entry(n).or_insert(m);
                    }
                }
                None => self.missing = self.missing.saturating_add(1),
            }
        }
    }

    /// The image file `name` is, made once.
    fn image(&mut self, name: &str) -> Option<u32> {
        if let Some(&known) = self.images.get(name) {
            return known;
        }
        let bytes = self.file(name);
        let id = self.all.image(bytes);
        self.images.insert(name.to_string(), id);
        id
    }

    /// What the faces of the material `name` are drawn with.
    fn surface(&mut self, name: &[u8]) -> Surface {
        if let Some(s) = self.surfaces.get(name) {
            return *s;
        }
        let made = match self.defined.get(&*String::from_utf8_lossy(name)).cloned() {
            None => Surface {
                id: None,
                sets: 0,
                color: None,
            },
            Some(m) => {
                let wrap = |clamp: bool| if clamp { Wrap::Clamp } else { Wrap::Repeat };
                let image = m
                    .map
                    .as_ref()
                    .and_then(|r| self.image(&r.file).map(|i| (i, wrap(r.clamp))));
                let material = Material {
                    alpha: if m.opacity < 1.0 {
                        AlphaMode::Blend
                    } else {
                        AlphaMode::Opaque
                    },
                    opacity: m.opacity,
                    base: image.map(|(image, wrap)| Map {
                        image,
                        coord: 0,
                        wrap_s: wrap,
                        wrap_t: wrap,
                        nearest: false,
                        transform: None,
                    }),
                    ..Material::default()
                };
                Surface {
                    id: (material != Material::default()).then(|| self.all.add(material)),
                    sets: u8::from(image.is_some()),
                    // The image's own colours are the surface's.
                    color: if image.is_some() { None } else { m.color },
                }
            }
        };
        self.surfaces.insert(name.to_vec(), made);
        made
    }
}

/// Reads at most `max_triangles`; past them the rest is left out and
/// `warnings.truncated` is 1. No material library is read: see [`read_with`].
pub fn read(bytes: &[u8], max_triangles: usize) -> Result<Scene, Error> {
    read_with(bytes, max_triangles, &[], &TextureLimits::default())
}

/// [`read`], with the contents of the files that the material libraries and
/// their images are in: each `(name, bytes)` is the file named `name` in the
/// OBJ file or in a library, as written. The images are held to `textures`.
pub fn read_with(
    bytes: &[u8],
    max_triangles: usize,
    files: &[(&str, &[u8])],
    textures: &TextureLimits,
) -> Result<Scene, Error> {
    if bytes[..bytes.len().min(8192)].contains(&0) {
        return Err(Error::NotObj);
    }
    let mut soup = Soup::new(max_triangles);
    let mut positions: Vec<[f32; 3]> = Vec::new();
    // Per vertex, alpha 0 for none; empty until a vertex has a colour.
    let mut colors: Vec<[u8; 4]> = Vec::new();
    let mut normals: Vec<[f32; 3]> = Vec::new();
    // Kept when there are libraries to dress the faces with.
    let mut coords: Vec<[f32; 2]> = Vec::new();
    let mut corners: Vec<Corner> = Vec::new();
    let mut unsupported = std::collections::BTreeMap::<String, u32>::new();
    let (mut seen, mut faces, mut damaged, mut dressed) = (false, false, false, false);
    let mut library = Library {
        files,
        all: Materials::with_room(textures.max_bytes),
        defined: HashMap::new(),
        images: HashMap::new(),
        asked: HashSet::new(),
        missing: 0,
        surfaces: HashMap::new(),
    };
    let mut surface = Surface {
        id: None,
        sets: 0,
        color: None,
    };

    let mut statements = Statements::new(bytes);
    while let Some(line) = statements.statement() {
        let mut tokens = line
            .split(|b| b.is_ascii_whitespace())
            .filter(|t| !t.is_empty());
        let Some(keyword) = tokens.next() else {
            continue;
        };
        match keyword {
            b"v" => {
                let values: Vec<Option<f64>> = tokens.take(7).map(number).collect();
                seen = true;
                let ok = values.len() >= 3 && values[..3].iter().all(Option::is_some);
                if !ok {
                    damaged = true;
                }
                let at = |i: usize| values.get(i).copied().flatten().unwrap_or(f64::NAN);
                // NaN placeholders keep the indices of the vertices after it.
                positions.push(if ok {
                    [at(0) as f32, at(1) as f32, at(2) as f32]
                } else {
                    [f32::NAN; 3]
                });
                // Six values are x y z r g b; four are x y z w.
                let rgb = values.len() >= 6 && values[3..6].iter().all(Option::is_some);
                if rgb || !colors.is_empty() {
                    colors.resize(positions.len() - 1, [0; 4]);
                    colors.push(if rgb {
                        [unit_byte(at(3)), unit_byte(at(4)), unit_byte(at(5)), 1]
                    } else {
                        [0; 4]
                    });
                }
            }
            b"vn" => {
                let v: Vec<f64> = tokens.take(3).filter_map(number).collect();
                normals.push(if v.len() == 3 {
                    [v[0] as f32, v[1] as f32, v[2] as f32]
                } else {
                    [f32::NAN; 3]
                });
            }
            b"vt" if !files.is_empty() => {
                let u = tokens.next().and_then(number);
                let v = tokens.next().and_then(number);
                coords.push(match (u, v) {
                    // The origin is at the bottom of the image; the maps'
                    // coordinates start at the top.
                    (Some(u), v) if u.is_finite() => [u as f32, 1.0 - v.unwrap_or(0.0) as f32],
                    _ => [f32::NAN; 2],
                });
            }
            b"mtllib" => library.load(after_keyword(line)),
            b"usemtl" => {
                dressed = true;
                surface = library.surface(after_keyword(line));
                soup.material(surface.id, surface.sets);
            }
            b"f" => {
                seen = true;
                faces = true;
                corners.clear();
                let mut valid = true;
                for t in tokens {
                    let mut parts = t.split(|&b| b == b'/');
                    let v = parts.next().and_then(|s| index(s, positions.len()));
                    let uv = parts
                        .next()
                        .and_then(|s| index(s, coords.len()))
                        .and_then(|i| coords.get(i).copied())
                        .filter(|c| c.iter().all(|v| v.is_finite()));
                    let n = parts
                        .next()
                        .and_then(|s| index(s, normals.len()))
                        .and_then(|i| normals.get(i).copied());
                    match v.and_then(|i| positions.get(i).map(|p| (i, *p))) {
                        Some((i, p)) => {
                            let c = colors
                                .get(i)
                                .filter(|c| c[3] != 0)
                                .map(|c| [c[0], c[1], c[2]])
                                .or(surface.color);
                            let uv = if surface.sets & 1 == 1 {
                                [uv.unwrap_or([0.0; 2]), [0.0; 2]]
                            } else {
                                NO_UV
                            };
                            corners.push(Corner { p, n, c, uv });
                        }
                        None => {
                            valid = false;
                            break;
                        }
                    }
                }
                if !valid || corners.len() < 3 {
                    soup.invalid = soup.invalid.saturating_add(1);
                } else if !soup.polygon(&corners) {
                    break;
                }
            }
            b"g" | b"o" => {
                let rest: Vec<u8> = tokens.collect::<Vec<_>>().join(&b' ');
                soup.begin(&String::from_utf8_lossy(&rest));
            }
            b"l" | b"p" | b"curv" | b"curv2" | b"surf" => {
                let key = String::from_utf8_lossy(keyword).into_owned();
                let n = unsupported.entry(key).or_insert(0);
                *n = n.saturating_add(1);
            }
            _ => {}
        }
    }
    if !seen {
        return Err(Error::NotObj);
    }
    let invalid = soup.invalid;
    let truncated = soup.truncated;
    let triangles = soup.triangles();
    let mut scene = soup.finish();
    if faces && triangles == 0 && invalid > 0 && !truncated {
        return Err(Error::NoValidFaces);
    }
    scene.warnings.unsupported = unsupported;
    scene.warnings.damaged = damaged;
    if dressed {
        scene.warnings.libraries_missing = library.missing;
    }
    library.all.dress(&mut scene, textures);
    Ok(scene)
}

fn ends_with_backslash(line: &[u8]) -> bool {
    line.trim_ascii_end().last() == Some(&b'\\')
}

fn trim_backslash(line: &[u8]) -> &[u8] {
    let t = line.trim_ascii_end();
    t.strip_suffix(b"\\").unwrap_or(t)
}

/// A 1-based index, or a negative one counted back from `count`, as an
/// offset into the `count` items read so far.
fn index(token: &[u8], count: usize) -> Option<usize> {
    let n: i64 = std::str::from_utf8(token).ok()?.parse().ok()?;
    let at = match n {
        1.. => n - 1,
        0 => return None,
        _ => i64::try_from(count).ok()?.checked_add(n)?,
    };
    usize::try_from(at).ok().filter(|&i| i < count)
}
