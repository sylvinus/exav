//! From a document to the tree: the elements `betteroffice-metafile` writes,
//! with their attributes. Anything else is an error, so that no picture is
//! drawn in part and taken for the whole.
//!
//! Elements: `svg`, `g`, `defs`, `clipPath`, `pattern`, `linearGradient`,
//! `stop`, `path`, `rect`, `image` and `text`. No `use`, no style sheet, no
//! reference out of the document, lengths as plain user units only.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use super::fonts::{Database, Wanted};
use super::guard::{self, Reason};
use super::jpeg_decoder;
use super::roxmltree::{Document, Node};
use super::text::{Anchor, Request, Shaper};
use super::tiny_skia::{
    ColorU8, Path as SkiaPath, PathBuilder, Pixmap, Rect, SpreadMode, Transform,
};
use super::tree::Node as Drawn;
use super::tree::*;

/// Groups inside groups. Reading and drawing recurse this deep.
const MAX_DEPTH: usize = 64;
/// Clip paths clipped by clip paths.
const MAX_CLIP_DEPTH: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Something this reader does not draw.
    Unsupported(&'static str),
    /// Past one of the bounds in [`Options`].
    TooLarge,
    /// Not a picture: a bad number, a missing size, a reference to nothing.
    Invalid(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Unsupported(what) => write!(f, "not supported: {what}"),
            Error::TooLarge => f.write_str("the picture is too large"),
            Error::Invalid(what) => write!(f, "invalid: {what}"),
        }
    }
}

impl std::error::Error for Error {}

type DataResolver<'a> =
    Box<dyn Fn(&str, Arc<Vec<u8>>, &Options<'_>) -> Option<ImageKind> + Send + Sync + 'a>;
type StringResolver<'a> = Box<dyn Fn(&str, &Options<'_>) -> Option<ImageKind> + Send + Sync + 'a>;

/// Who is asked for the pictures a document holds.
pub struct ImageHrefResolver<'a> {
    pub resolve_data: DataResolver<'a>,
    /// Never asked: a picture outside the document is an error.
    pub resolve_string: StringResolver<'a>,
}

impl Default for ImageHrefResolver<'_> {
    fn default() -> Self {
        ImageHrefResolver {
            resolve_data: Box::new(|mime, data, _| match mime {
                "image/png" => Some(ImageKind::PNG(data)),
                "image/jpeg" => Some(ImageKind::JPEG(data)),
                _ => None,
            }),
            resolve_string: Box::new(|_, _| None),
        }
    }
}

pub struct Options<'a> {
    /// Never read: nothing is loaded from disk.
    pub resources_dir: Option<PathBuf>,
    pub image_href_resolver: ImageHrefResolver<'a>,
    pub fontdb: Arc<Database>,
    /// Segments of the outlines all the texts of a picture may make.
    pub max_text_segments: usize,
    /// Pixels of all the pictures a document holds, each counted once.
    pub max_image_pixels: u64,
}

/// The limits are those of the file being drawn.
impl Default for Options<'_> {
    fn default() -> Self {
        let limits = guard::limits();
        let segments = limits.svg_text_segments.unwrap_or(u64::MAX);
        Options {
            resources_dir: None,
            image_href_resolver: ImageHrefResolver::default(),
            fontdb: Arc::new(Database::new()),
            max_text_segments: usize::try_from(segments).unwrap_or(usize::MAX),
            max_image_pixels: limits.svg_image_pixels.unwrap_or(u64::MAX),
        }
    }
}

/// A paint and how much of the opacity it carries itself.
type Resolved = Option<(Paint, f32)>;

struct Reader<'d, 'i, 'o, 'r> {
    ids: HashMap<&'d str, Node<'d, 'i>>,
    options: &'o Options<'r>,
    paints: HashMap<&'d str, Resolved>,
    clips: HashMap<&'d str, Arc<ClipPath>>,
    /// Clip paths being read, to stop loops.
    open: Vec<&'d str>,
    /// Decoded pictures, by the address of their bytes, which are kept.
    pictures: HashMap<usize, (Arc<Vec<u8>>, Arc<Pixmap>)>,
    decoded: u64,
    shaper: Shaper,
    /// Where the drawing's own units go.
    root: Transform,
}

impl Tree {
    pub fn from_xmltree(document: &Document<'_>, options: &Options<'_>) -> Result<Tree, Error> {
        let svg = document.root_element();
        if svg.tag_name().name() != "svg" || !svg.is_plain() {
            return Err(Error::Invalid("not an SVG document"));
        }
        attributes(
            svg,
            &[
                "width",
                "height",
                "viewBox",
                "preserveAspectRatio",
                "version",
            ],
        )?;
        let width = required(svg, "width")?;
        let height = required(svg, "height")?;
        if !(width > 0.0 && height > 0.0) {
            return Err(Error::Invalid("an empty picture"));
        }
        let mut reader = Reader {
            ids: HashMap::new(),
            options,
            paints: HashMap::new(),
            clips: HashMap::new(),
            open: Vec::new(),
            pictures: HashMap::new(),
            decoded: 0,
            shaper: Shaper::default(),
            root: view_box(svg, width, height)?,
        };
        for node in document.descendants().filter(|n| n.is_element()) {
            if let Some(id) = node.attribute("id")
                && reader.ids.insert(id, node).is_some()
            {
                return Err(Error::Invalid("an id used twice"));
            }
        }
        let children = reader.children(svg, reader.root, 0)?;
        let bounds = union(&children);
        Ok(Tree {
            size: Size { width, height },
            root: Group {
                children,
                clip_path: None,
                bounds,
            },
        })
    }
}

/// Refuses an attribute that is not in `known`: it could change the drawing.
fn attributes(node: Node<'_, '_>, known: &[&str]) -> Result<(), Error> {
    for attribute in node.attributes() {
        let name = attribute.name();
        let fine = match attribute.namespace() {
            None => name == "id" || known.contains(&name),
            Some("http://www.w3.org/XML/1998/namespace") => name == "space",
            Some("http://www.w3.org/1999/xlink") => name == "href" && known.contains(&"href"),
            Some(_) => false,
        };
        if !fine {
            return Err(Error::Unsupported("an attribute"));
        }
    }
    Ok(())
}

fn number(value: &str) -> Result<f32, Error> {
    let value = value.trim();
    value
        .parse::<f32>()
        .ok()
        .filter(|v| v.is_finite())
        .ok_or(Error::Unsupported("a number"))
}

fn optional(node: Node<'_, '_>, name: &str, or: f32) -> Result<f32, Error> {
    node.attribute(name).map_or(Ok(or), number)
}

fn required(node: Node<'_, '_>, name: &str) -> Result<f32, Error> {
    number(
        node.attribute(name)
            .ok_or(Error::Invalid("a missing size"))?,
    )
}

fn numbers(value: &str) -> Result<Vec<f32>, Error> {
    value
        .split([' ', ',', '\t', '\n', '\r'])
        .filter(|s| !s.is_empty())
        .map(number)
        .collect()
}

/// An opacity, from nothing to all.
fn opacity(node: Node<'_, '_>, name: &str) -> Result<f32, Error> {
    Ok(optional(node, name, 1.0)?.clamp(0.0, 1.0))
}

fn view_box(svg: Node<'_, '_>, width: f32, height: f32) -> Result<Transform, Error> {
    let aspect = svg.attribute("preserveAspectRatio").unwrap_or("xMidYMid");
    let Some(value) = svg.attribute("viewBox") else {
        return Ok(Transform::identity());
    };
    let [x, y, w, h] = numbers(value)?[..] else {
        return Err(Error::Invalid("a view box"));
    };
    if !(w > 0.0 && h > 0.0) {
        return Err(Error::Invalid("a view box"));
    }
    let (sx, sy) = (width / w, height / h);
    if aspect != "none" && (sx - sy).abs() > sx * 1e-4 {
        return Err(Error::Unsupported("an aspect ratio to keep"));
    }
    Ok(Transform::from_scale(sx, sy).pre_translate(-x, -y))
}

/// `matrix()`, `translate()` and `scale()`, applied from the right.
fn transform(value: &str) -> Result<Transform, Error> {
    let mut out = Transform::identity();
    let mut rest = value.trim();
    while !rest.is_empty() {
        let bad = Error::Unsupported("a transform");
        let (name, after) = rest.split_once('(').ok_or(bad)?;
        let (arguments, after) = after.split_once(')').ok_or(bad)?;
        let v = numbers(arguments)?;
        out = out.pre_concat(match (name.trim(), v[..].len()) {
            ("matrix", 6) => Transform::from_row(v[0], v[1], v[2], v[3], v[4], v[5]),
            ("translate", 1) => Transform::from_translate(v[0], 0.0),
            ("translate", 2) => Transform::from_translate(v[0], v[1]),
            ("scale", 1) => Transform::from_scale(v[0], v[0]),
            ("scale", 2) => Transform::from_scale(v[0], v[1]),
            _ => return Err(bad),
        });
        rest = after.trim_start_matches([' ', ',', '\t', '\n', '\r']);
    }
    Ok(out)
}

fn hex(value: &str) -> Option<Color> {
    let digits = value.strip_prefix('#')?;
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let pair = |at: usize| u8::from_str_radix(digits.get(at..at + 2)?, 16).ok();
    match digits.len() {
        6 => Some(Color {
            red: pair(0)?,
            green: pair(2)?,
            blue: pair(4)?,
        }),
        3 => {
            let one = |at: usize| Some(u8::from_str_radix(digits.get(at..=at)?, 16).ok()? * 17);
            Some(Color {
                red: one(0)?,
                green: one(1)?,
                blue: one(2)?,
            })
        }
        _ => None,
    }
}

/// The id a `url(#id)` points at.
fn reference(value: &str) -> Option<&str> {
    value.trim().strip_prefix("url(#")?.strip_suffix(')')
}

/// The path of a `d` attribute: absolute `M`, `L`, `H`, `V`, `Q`, `C` and `Z`.
fn path_data(d: &str) -> Result<Option<SkiaPath>, Error> {
    let bad = Error::Unsupported("path data");
    let mut out = PathBuilder::new();
    let bytes = d.as_bytes();
    let mut at = 0;
    let (mut x, mut y, mut start) = (0.0, 0.0, (0.0, 0.0));
    let mut command = 0;
    let skip = |at: &mut usize| {
        while *at < bytes.len() && matches!(bytes[*at], b' ' | b',' | b'\t' | b'\n' | b'\r') {
            *at += 1;
        }
    };
    let take = |at: &mut usize| -> Result<f32, Error> {
        skip(at);
        let from = *at;
        if matches!(bytes.get(*at), Some(b'+' | b'-')) {
            *at += 1;
        }
        let mut dot = false;
        while let Some(&c) = bytes.get(*at) {
            match c {
                b'0'..=b'9' => {}
                b'.' if !dot => dot = true,
                b'e' | b'E' => {
                    dot = true;
                    if matches!(bytes.get(*at + 1), Some(b'+' | b'-')) {
                        *at += 1;
                    }
                }
                _ => break,
            }
            *at += 1;
        }
        number(d.get(from..*at).ok_or(bad)?)
    };
    loop {
        skip(&mut at);
        let Some(&next) = bytes.get(at) else {
            break;
        };
        if next.is_ascii_alphabetic() {
            command = next;
            at += 1;
        } else if matches!(command, 0 | b'Z' | b'z') {
            return Err(bad);
        }
        if command != b'M' && out.is_empty() {
            return Err(bad);
        }
        match command {
            b'M' => {
                (x, y) = (take(&mut at)?, take(&mut at)?);
                start = (x, y);
                out.move_to(x, y);
                // Pairs after the first are lines.
                command = b'L';
            }
            b'L' => {
                (x, y) = (take(&mut at)?, take(&mut at)?);
                out.line_to(x, y);
            }
            b'H' => {
                x = take(&mut at)?;
                out.line_to(x, y);
            }
            b'V' => {
                y = take(&mut at)?;
                out.line_to(x, y);
            }
            b'Q' => {
                let (cx, cy) = (take(&mut at)?, take(&mut at)?);
                (x, y) = (take(&mut at)?, take(&mut at)?);
                out.quad_to(cx, cy, x, y);
            }
            b'C' => {
                let (ax, ay) = (take(&mut at)?, take(&mut at)?);
                let (bx, by) = (take(&mut at)?, take(&mut at)?);
                (x, y) = (take(&mut at)?, take(&mut at)?);
                out.cubic_to(ax, ay, bx, by, x, y);
            }
            b'Z' | b'z' => {
                out.close();
                (x, y) = start;
            }
            _ => return Err(bad),
        }
    }
    Ok(out.finish())
}

/// The bounds of `nodes` in the picture.
fn union(nodes: &[Drawn]) -> LayerBox {
    let mut held: Option<[f32; 4]> = None;
    for node in nodes {
        let r = match node {
            Drawn::Group(g) => g.bounds.0,
            Drawn::Path(p) => p.abs_stroke_bounding_box(),
            Drawn::Image(i) => i.abs_bounding_box(),
            Drawn::Text(t) => t.flattened.bounds.0,
        };
        let r = [r.left(), r.top(), r.right(), r.bottom()];
        held = Some(held.map_or(r, |h| {
            [
                h[0].min(r[0]),
                h[1].min(r[1]),
                h[2].max(r[2]),
                h[3].max(r[3]),
            ]
        }));
    }
    let [l, t, r, b] = held.unwrap_or([0.0; 4]);
    LayerBox(
        Rect::from_ltrb(l, t, r, b)
            .unwrap_or_else(|| Rect::from_xywh(0.0, 0.0, 0.0, 0.0).expect("an empty rectangle")),
    )
}

impl<'d, 'i> Reader<'d, 'i, '_, '_> {
    fn children(
        &mut self,
        parent: Node<'d, 'i>,
        place: Transform,
        depth: usize,
    ) -> Result<Vec<Drawn>, Error> {
        let mut out = Vec::new();
        for node in self.elements(parent)? {
            if depth >= MAX_DEPTH {
                return Err(Error::TooLarge);
            }
            match node.tag_name().name() {
                "g" => {
                    attributes(node, &["clip-path"])?;
                    let clip_path = match node.attribute("clip-path") {
                        Some(value) => Some(self.clip(value)?),
                        None => None,
                    };
                    let children = self.children(node, place, depth + 1)?;
                    if children.is_empty() {
                        continue;
                    }
                    let bounds = union(&children);
                    out.push(Drawn::Group(Box::new(Group {
                        children,
                        clip_path,
                        bounds,
                    })));
                }
                // Definitions are read when something points at them.
                "defs" | "clipPath" | "pattern" | "linearGradient" => {}
                _ => out.extend(self.shape(node, place, true)?),
            }
        }
        Ok(out)
    }

    /// The element children, refusing text between them and prefixed names.
    fn elements(&self, parent: Node<'d, 'i>) -> Result<Vec<Node<'d, 'i>>, Error> {
        let mut out = Vec::new();
        for node in parent.children() {
            if node.is_element() {
                if !node.is_plain() {
                    return Err(Error::Unsupported("an element of another kind"));
                }
                out.push(node);
            } else if node.text().is_some_and(|t| !t.trim().is_empty()) {
                return Err(Error::Unsupported("text outside a text element"));
            }
        }
        Ok(out)
    }

    /// What one drawing element makes, if anything.
    fn shape(
        &mut self,
        node: Node<'d, 'i>,
        place: Transform,
        paints: bool,
    ) -> Result<Option<Drawn>, Error> {
        match node.tag_name().name() {
            "path" => {
                attributes(node, &PATH)?;
                self.no_children(node)?;
                let data = path_data(node.attribute("d").unwrap_or(""))?;
                self.painted(node, data, place, paints)
            }
            "rect" => {
                attributes(node, &RECT)?;
                self.no_children(node)?;
                let data = Rect::from_xywh(
                    optional(node, "x", 0.0)?,
                    optional(node, "y", 0.0)?,
                    required(node, "width")?,
                    required(node, "height")?,
                )
                .filter(|r| r.width() > 0.0 && r.height() > 0.0)
                .map(PathBuilder::from_rect);
                self.painted(node, data, place, paints)
            }
            "image" => self.image(node, place),
            "text" if paints => self.text(node, place),
            _ => Err(Error::Unsupported("an element")),
        }
    }

    fn no_children(&self, node: Node<'d, 'i>) -> Result<(), Error> {
        if self.elements(node)?.is_empty() {
            Ok(())
        } else {
            Err(Error::Unsupported("an element inside a shape"))
        }
    }

    /// `paints` is off inside a pattern, whose shapes have plain colours.
    fn painted(
        &mut self,
        node: Node<'d, 'i>,
        data: Option<SkiaPath>,
        place: Transform,
        paints: bool,
    ) -> Result<Option<Drawn>, Error> {
        let fill = match self.paint(node.attribute("fill").unwrap_or("#000000"), paints)? {
            Some((paint, own)) => Some(Fill {
                paint,
                opacity: opacity(node, "fill-opacity")? * own,
                rule: match node.attribute("fill-rule") {
                    None | Some("nonzero") => FillRule::NonZero,
                    Some("evenodd") => FillRule::EvenOdd,
                    _ => return Err(Error::Unsupported("a fill rule")),
                },
            }),
            None => None,
        };
        let stroke = self.stroke(node, paints)?;
        Ok(data
            .filter(|_| fill.is_some() || stroke.is_some())
            .map(|data| {
                Drawn::Path(Box::new(Path {
                    fill,
                    stroke,
                    data: Arc::new(data),
                    transform: place,
                }))
            }))
    }

    fn stroke(&mut self, node: Node<'d, 'i>, paints: bool) -> Result<Option<Stroke>, Error> {
        let Some((paint, own)) = self.paint(node.attribute("stroke").unwrap_or("none"), paints)?
        else {
            return Ok(None);
        };
        let width = optional(node, "stroke-width", 1.0)?;
        if width <= 0.0 {
            return Ok(None);
        }
        let dasharray = match node.attribute("stroke-dasharray") {
            None | Some("none") => None,
            Some(value) => {
                let mut list = numbers(value)?;
                if list.iter().any(|&v| v < 0.0) || list.iter().sum::<f32>() <= 0.0 {
                    None
                } else {
                    if list.len() % 2 == 1 {
                        list.extend_from_within(..);
                    }
                    Some(list)
                }
            }
        };
        Ok(Some(Stroke {
            paint,
            opacity: opacity(node, "stroke-opacity")? * own,
            width: Positive(width),
            miter_limit: Positive(optional(node, "stroke-miterlimit", 4.0)?.max(1.0)),
            cap: match node.attribute("stroke-linecap") {
                None | Some("butt") => LineCap::Butt,
                Some("round") => LineCap::Round,
                Some("square") => LineCap::Square,
                _ => return Err(Error::Unsupported("a line cap")),
            },
            join: match node.attribute("stroke-linejoin") {
                None | Some("miter") => LineJoin::Miter,
                Some("round") => LineJoin::Round,
                Some("bevel") => LineJoin::Bevel,
                _ => return Err(Error::Unsupported("a line join")),
            },
            dasharray,
            dashoffset: optional(node, "stroke-dashoffset", 0.0)?,
        }))
    }

    fn paint(&mut self, value: &'d str, references: bool) -> Result<Resolved, Error> {
        if value == "none" {
            return Ok(None);
        }
        if let Some(color) = hex(value) {
            return Ok(Some((Paint::Color(color), 1.0)));
        }
        let id = reference(value).ok_or(Error::Unsupported("a paint"))?;
        if !references {
            return Err(Error::Unsupported("a paint server inside a paint server"));
        }
        if let Some(held) = self.paints.get(id) {
            return Ok(held.clone());
        }
        let node = *self
            .ids
            .get(id)
            .ok_or(Error::Invalid("a reference to nothing"))?;
        let made = match node.tag_name().name() {
            "linearGradient" => self.gradient(node)?,
            "pattern" => Some((Paint::Pattern(Arc::new(self.pattern(node)?)), 1.0)),
            _ => return Err(Error::Unsupported("a paint server")),
        };
        self.paints.insert(id, made.clone());
        Ok(made)
    }

    fn gradient(&mut self, node: Node<'d, 'i>) -> Result<Resolved, Error> {
        attributes(
            node,
            &["gradientUnits", "x1", "y1", "x2", "y2", "spreadMethod"],
        )?;
        if node.attribute("gradientUnits") != Some("userSpaceOnUse") {
            return Err(Error::Unsupported("gradient units"));
        }
        let mut stops = Vec::new();
        for stop in self.elements(node)? {
            if stop.tag_name().name() != "stop" {
                return Err(Error::Unsupported("an element in a gradient"));
            }
            attributes(stop, &["offset", "stop-color", "stop-opacity"])?;
            stops.push(GradientStop {
                offset: optional(stop, "offset", 0.0)?.clamp(0.0, 1.0),
                color: hex(stop.attribute("stop-color").unwrap_or("#000000"))
                    .ok_or(Error::Unsupported("a stop colour"))?,
                opacity: opacity(stop, "stop-opacity")?,
            });
        }
        let spread = match node.attribute("spreadMethod") {
            None | Some("pad") => SpreadMode::Pad,
            Some("repeat") => SpreadMode::Repeat,
            Some("reflect") => SpreadMode::Reflect,
            _ => return Err(Error::Unsupported("a spread method")),
        };
        // No stop paints nothing, one stop paints its colour.
        Ok(match stops.len() {
            0 => None,
            1 => Some((Paint::Color(stops[0].color), stops[0].opacity)),
            _ => Some((
                Paint::LinearGradient(Arc::new(LinearGradient {
                    from: (optional(node, "x1", 0.0)?, optional(node, "y1", 0.0)?),
                    to: (required(node, "x2")?, optional(node, "y2", 0.0)?),
                    spread,
                    stops,
                })),
                1.0,
            )),
        })
    }

    fn pattern(&mut self, node: Node<'d, 'i>) -> Result<Pattern, Error> {
        attributes(node, &["patternUnits", "x", "y", "width", "height"])?;
        if node.attribute("patternUnits") != Some("userSpaceOnUse") {
            return Err(Error::Unsupported("pattern units"));
        }
        let rect = Rect::from_xywh(
            optional(node, "x", 0.0)?,
            optional(node, "y", 0.0)?,
            required(node, "width")?,
            required(node, "height")?,
        )
        .filter(|r| r.width() > 0.0 && r.height() > 0.0)
        .ok_or(Error::Invalid("a pattern with no size"))?;
        let mut children = Vec::new();
        for child in self.elements(node)? {
            children.extend(self.shape(child, Transform::identity(), false)?);
        }
        let bounds = union(&children);
        Ok(Pattern {
            rect,
            root: Group {
                children,
                clip_path: None,
                bounds,
            },
        })
    }

    fn clip(&mut self, value: &'d str) -> Result<Arc<ClipPath>, Error> {
        let id = reference(value).ok_or(Error::Unsupported("a clip path"))?;
        if let Some(held) = self.clips.get(id) {
            return Ok(Arc::clone(held));
        }
        if self.open.contains(&id) {
            return Err(Error::Invalid("a clip path clipped by itself"));
        }
        if self.open.len() == MAX_CLIP_DEPTH {
            return Err(Error::TooLarge);
        }
        let node = *self
            .ids
            .get(id)
            .filter(|n| n.tag_name().name() == "clipPath")
            .ok_or(Error::Invalid("a reference to nothing"))?;
        attributes(node, &["clip-path", "clipPathUnits"])?;
        if !matches!(
            node.attribute("clipPathUnits"),
            None | Some("userSpaceOnUse")
        ) {
            return Err(Error::Unsupported("clip path units"));
        }
        self.open.push(id);
        let clip_path = match node.attribute("clip-path") {
            Some(value) => Some(self.clip(value)?),
            None => None,
        };
        self.open.pop();
        let mut children = Vec::new();
        for child in self.elements(node)? {
            if child.tag_name().name() != "path" {
                return Err(Error::Unsupported("an element in a clip path"));
            }
            attributes(child, &["d", "clip-rule"])?;
            self.no_children(child)?;
            let rule = match child.attribute("clip-rule") {
                None | Some("nonzero") => FillRule::NonZero,
                Some("evenodd") => FillRule::EvenOdd,
                _ => return Err(Error::Unsupported("a clip rule")),
            };
            if let Some(data) = path_data(child.attribute("d").unwrap_or(""))? {
                children.push(Drawn::Path(Box::new(Path {
                    fill: Some(Fill {
                        paint: Paint::Color(Color {
                            red: 0,
                            green: 0,
                            blue: 0,
                        }),
                        opacity: 1.0,
                        rule,
                    }),
                    stroke: None,
                    data: Arc::new(data),
                    transform: self.root,
                })));
            }
        }
        let bounds = union(&children);
        let made = Arc::new(ClipPath {
            clip_path,
            root: Group {
                children,
                clip_path: None,
                bounds,
            },
        });
        self.clips.insert(id, Arc::clone(&made));
        Ok(made)
    }

    fn image(&mut self, node: Node<'d, 'i>, place: Transform) -> Result<Option<Drawn>, Error> {
        attributes(
            node,
            &[
                "x",
                "y",
                "width",
                "height",
                "preserveAspectRatio",
                "transform",
                "opacity",
                "href",
            ],
        )?;
        self.no_children(node)?;
        let href = node
            .attributes()
            .find(|a| a.name() == "href")
            .map(|a| a.value())
            .ok_or(Error::Invalid("a picture with no data"))?;
        let (mime, data) = data_url(href)?;
        // Read here so that a broken picture is an error, and only a resolver
        // that will not have it leaves it out.
        let size = picture_size(mime, &data)?;
        let Some(kind) =
            (self.options.image_href_resolver.resolve_data)(mime, Arc::new(data), self.options)
        else {
            return Ok(None);
        };
        let (ImageKind::PNG(data) | ImageKind::JPEG(data)) = &kind else {
            return Err(Error::Unsupported("a kind of picture"));
        };
        // The bytes are held with what was made of them: an address alone
        // could be given to other bytes.
        let key = Arc::as_ptr(data) as usize;
        let pixels = match self.pictures.get(&key) {
            Some((_, held)) => Arc::clone(held),
            None => {
                self.decoded = self
                    .decoded
                    .saturating_add(u64::from(size.0) * u64::from(size.1));
                if self.decoded > self.options.max_image_pixels {
                    guard::left_out(Reason::SvgImagePixels);
                    return Err(Error::TooLarge);
                }
                let made = Arc::new(decode(mime, data)?);
                self.pictures
                    .insert(key, (Arc::clone(data), Arc::clone(&made)));
                made
            }
        };
        let width = required(node, "width")?;
        let height = required(node, "height")?;
        if !(width > 0.0 && height > 0.0) {
            return Ok(None);
        }
        let (sx, sy) = (
            width / pixels.width() as f32,
            height / pixels.height() as f32,
        );
        let aspect = node.attribute("preserveAspectRatio").unwrap_or("xMidYMid");
        if aspect != "none" && (sx - sy).abs() > sx * 1e-4 {
            return Err(Error::Unsupported("an aspect ratio to keep"));
        }
        let own = node
            .attribute("transform")
            .map_or(Ok(Transform::identity()), transform)?;
        let placed = place
            .pre_concat(own)
            .pre_translate(optional(node, "x", 0.0)?, optional(node, "y", 0.0)?)
            .pre_scale(sx, sy);
        Ok(Some(Drawn::Image(Box::new(Image {
            kind,
            pixels,
            transform: placed,
            opacity: opacity(node, "opacity")?,
        }))))
    }

    fn text(&mut self, node: Node<'d, 'i>, place: Transform) -> Result<Option<Drawn>, Error> {
        attributes(
            node,
            &[
                "transform",
                "x",
                "y",
                "font-family",
                "font-size",
                "font-weight",
                "font-style",
                "text-decoration",
                "fill",
                "fill-opacity",
                "text-anchor",
            ],
        )?;
        let mut content = String::new();
        for child in node.children() {
            content.push_str(
                child
                    .text()
                    .ok_or(Error::Unsupported("an element inside a text"))?,
            );
        }
        let preserve = node
            .attributes()
            .any(|a| a.name() == "space" && a.namespace().is_some() && a.value() == "preserve");
        let content = if preserve {
            content.replace(['\t', '\n', '\r'], " ")
        } else {
            content.split_whitespace().collect::<Vec<_>>().join(" ")
        };
        let Some((paint, own)) = self.paint(node.attribute("fill").unwrap_or("#000000"), true)?
        else {
            return Ok(None);
        };
        let families: Vec<String> = node
            .attribute("font-family")
            .unwrap_or("Times New Roman")
            .split(',')
            .map(|f| f.trim().trim_matches(['\'', '"']).to_owned())
            .filter(|f| !f.is_empty())
            .collect();
        let size = optional(node, "font-size", 12.0)?;
        if size.is_nan() || size <= 0.0 {
            return Ok(None);
        }
        let weight = match node.attribute("font-weight") {
            None | Some("normal") => 400.0,
            Some("bold") => 700.0,
            Some(value) => number(value)?,
        };
        let italic = match node.attribute("font-style") {
            None | Some("normal") => false,
            Some("italic" | "oblique") => true,
            _ => return Err(Error::Unsupported("a font style")),
        };
        let anchor = match node.attribute("text-anchor") {
            None | Some("start") => Anchor::Start,
            Some("middle") => Anchor::Middle,
            Some("end") => Anchor::End,
            _ => return Err(Error::Unsupported("a text anchor")),
        };
        let (mut underline, mut line_through) = (false, false);
        for word in node
            .attribute("text-decoration")
            .unwrap_or("")
            .split_whitespace()
        {
            match word {
                "none" => {}
                "underline" => underline = true,
                "line-through" => line_through = true,
                _ => return Err(Error::Unsupported("a text decoration")),
            }
        }
        let x = numbers(node.attribute("x").unwrap_or("0"))?;
        let y = numbers(node.attribute("y").unwrap_or("0"))?;
        let outlines = self.shaper.layout(
            &self.options.fontdb,
            &Request {
                text: &content,
                families: &families,
                size,
                wanted: Wanted { weight, italic },
                anchor,
                x: &x,
                y: &y,
                underline,
                line_through,
            },
            self.options.max_text_segments,
        )?;
        let fill_opacity = opacity(node, "fill-opacity")? * own;
        let placed = place.pre_concat(
            node.attribute("transform")
                .map_or(Ok(Transform::identity()), transform)?,
        );
        let children: Vec<Drawn> = [outlines.under, outlines.glyphs, outlines.over]
            .into_iter()
            .filter_map(PathBuilder::finish)
            .map(|data| {
                Drawn::Path(Box::new(Path {
                    fill: Some(Fill {
                        paint: paint.clone(),
                        opacity: fill_opacity,
                        rule: FillRule::NonZero,
                    }),
                    stroke: None,
                    data: Arc::new(data),
                    transform: placed,
                }))
            })
            .collect();
        if children.is_empty() {
            return Ok(None);
        }
        let bounds = union(&children);
        Ok(Some(Drawn::Text(Box::new(Text {
            flattened: Group {
                children,
                clip_path: None,
                bounds,
            },
        }))))
    }
}

const PATH: [&str; 11] = [
    "d",
    "fill",
    "fill-opacity",
    "fill-rule",
    "stroke",
    "stroke-width",
    "stroke-opacity",
    "stroke-linecap",
    "stroke-linejoin",
    "stroke-miterlimit",
    "stroke-dasharray",
];

const RECT: [&str; 14] = [
    "x",
    "y",
    "width",
    "height",
    "fill",
    "fill-opacity",
    "fill-rule",
    "stroke",
    "stroke-width",
    "stroke-opacity",
    "stroke-linecap",
    "stroke-linejoin",
    "stroke-miterlimit",
    "stroke-dasharray",
];

/// The type and bytes of a base64 `data:` URL.
fn data_url(href: &str) -> Result<(&str, Vec<u8>), Error> {
    let rest = href
        .strip_prefix("data:")
        .ok_or(Error::Unsupported("a reference out of the document"))?;
    let (head, body) = rest.split_once(',').ok_or(Error::Invalid("a data URL"))?;
    let mime = head
        .strip_suffix(";base64")
        .ok_or(Error::Unsupported("a data URL not in base64"))?;
    let mut out = Vec::new();
    out.try_reserve_exact(body.len() / 4 * 3 + 3)
        .map_err(|_| Error::TooLarge)?;
    let (mut held, mut bits, mut padded) = (0_u32, 0, false);
    for c in body.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                padded = true;
                continue;
            }
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => return Err(Error::Invalid("a data URL")),
        };
        if padded {
            return Err(Error::Invalid("a data URL"));
        }
        held = (held << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((held >> bits) as u8);
        }
    }
    Ok((mime, out))
}

fn png_reader(data: &[u8]) -> Result<png::Reader<std::io::Cursor<&[u8]>>, Error> {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(data));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    decoder.read_info().map_err(|_| Error::Invalid("a PNG"))
}

/// The size a picture declares.
fn picture_size(mime: &str, data: &[u8]) -> Result<(u32, u32), Error> {
    match mime {
        "image/png" => {
            let info = png_reader(data)?;
            Ok((info.info().width, info.info().height))
        }
        "image/jpeg" => {
            let mut decoder = jpeg_decoder::Decoder::new(data);
            decoder.read_info().map_err(|_| Error::Invalid("a JPEG"))?;
            let info = decoder.info().ok_or(Error::Invalid("a JPEG"))?;
            Ok((info.width.into(), info.height.into()))
        }
        _ => Err(Error::Unsupported("a kind of picture")),
    }
}

fn decode(mime: &str, data: &[u8]) -> Result<Pixmap, Error> {
    let too_large = Error::TooLarge;
    if mime == "image/jpeg" {
        let mut decoder = jpeg_decoder::Decoder::new(data);
        decoder.read_info().map_err(|_| Error::Invalid("a JPEG"))?;
        let info = decoder.info().ok_or(Error::Invalid("a JPEG"))?;
        let samples = decoder.decode().map_err(|_| Error::Invalid("a JPEG"))?;
        let channels = match info.pixel_format {
            jpeg_decoder::PixelFormat::L8 => 1,
            _ => 3,
        };
        let mut out = Pixmap::new(info.width.into(), info.height.into()).ok_or(too_large)?;
        if samples.len() != out.pixels().len() * channels {
            return Err(Error::Unsupported("the colours of a JPEG"));
        }
        set_pixels(&mut out, &samples, channels);
        return Ok(out);
    }
    let mut reader = png_reader(data)?;
    let size = reader.output_buffer_size().ok_or(too_large)?;
    let mut raw = Vec::new();
    raw.try_reserve_exact(size).map_err(|_| too_large)?;
    raw.resize(size, 0);
    let frame = reader
        .next_frame(&mut raw)
        .map_err(|_| Error::Invalid("a PNG"))?;
    let mut out = Pixmap::new(frame.width, frame.height).ok_or(too_large)?;
    let channels = match frame.color_type {
        png::ColorType::Grayscale => 1,
        png::ColorType::GrayscaleAlpha => 2,
        png::ColorType::Rgb => 3,
        png::ColorType::Rgba => 4,
        png::ColorType::Indexed => return Err(Error::Invalid("a PNG")),
    };
    set_pixels(&mut out, &raw, channels);
    Ok(out)
}

/// Fills `out` from samples of 1 to 4 `channels`: grey or RGB, with or without
/// alpha.
fn set_pixels(out: &mut Pixmap, samples: &[u8], channels: usize) {
    for (pixel, c) in out
        .pixels_mut()
        .iter_mut()
        .zip(samples.chunks_exact(channels))
    {
        let [r, g, b, a] = match *c {
            [v] => [v, v, v, 255],
            [v, a] => [v, v, v, a],
            [r, g, b] => [r, g, b, 255],
            [r, g, b, a] => [r, g, b, a],
            _ => [0; 4],
        };
        *pixel = ColorU8::from_rgba(r, g, b, a).premultiply();
    }
}
