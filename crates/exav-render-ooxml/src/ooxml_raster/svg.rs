// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Sandboxed SVG rasterisation into the straight-alpha RGBA buffer the other
//! image formats produce. The sandbox bounds what conversion and rendering cost
//! by construction: the bytes are scanned before `roxmltree` parses them, the
//! document is audited before `usvg` builds anything, and the tree `usvg` builds
//! is priced before `resvg` paints it. Every bound below is a share of one
//! envelope, and a document past any of them is refused.

mod audit;
mod cost;
mod geometry;
mod markup;
mod reference;
mod sanitize;
mod style;

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::shim::tiny_skia::{IntSize, Pixmap, PremultipliedColorU8, Transform};

pub use crate::shim::resvg::usvg;

/// Largest raster one picture may decode to.
pub const MAX_IMAGE_PIXELS: u64 = 33_554_432;

/// Peak memory one SVG decode may use beyond its output raster and group
/// layers, which the caller charges to the slide's image budget.
pub const SVG_MEMORY_ENVELOPE: u64 = 100 << 20;
/// Single-core time one SVG decode may take, in nanoseconds of a release
/// build; the work units below are each about a nanosecond.
pub const SVG_TIME_ENVELOPE: u64 = 1_000_000_000;

/// Bytes `roxmltree` keeps per node or attribute, its final shrink included.
const XML_ITEM_BYTES: u64 = 80;
/// Bytes of `usvg`'s element and tree node per expanded element; a `use` of a
/// `symbol` with its viewport clip, the costliest, measures about 970.
const NODE_BYTES: u64 = 1_024;
/// Bytes per expanded markup byte: `usvg` stores each attribute instance in
/// 32 bytes and each byte of path data as up to 4.5 bytes of points.
const BYTE_BYTES: u64 = 8;
/// Bytes of the declaration lists `simplecss` copies per selector and byte of
/// a block: 40 per declaration of at least four bytes.
const STYLE_COPY_BYTES: u64 = 10;
/// Bytes of outline per byte of path data, which `usvg` strokes whole to
/// measure a shape: about 190 per segment with round joins, and at most one
/// segment per byte.
const STROKE_BYTES: u64 = 256;
/// Bytes of path data each cubic an arc becomes is charged as: its 25 bytes
/// of points, and the copies `svgtypes` makes draining up to 64 of them, stay
/// within what 8 bytes buy at [`BYTE_BYTES`] and [`BYTE_NS`].
const ARC_CUBIC_BYTES: u64 = 8;
/// Time the byte scan, both `roxmltree` parses, the sanitizer and the audit
/// take per source byte: about 27 ns measured over 4 MiB of path data.
const SOURCE_NS: u64 = 32;
/// Time `usvg` takes to build one expanded element.
const NODE_NS: u64 = 1_024;
/// Time `usvg` takes per expanded markup byte: path data parses and strokes
/// its outline for bounds at about 30 ns a byte.
const BYTE_NS: u64 = 32;
/// Time `resvg` takes per unit of [`MAX_SVG_RENDER_WORK`]: an anti-aliased,
/// alpha-blended pixel.
const RENDER_NS: u64 = 4;
/// Time the stroker takes per piece it may emit: 35 to 40 ns a piece measured
/// on long outlines, which the bound on pieces overstates at least twofold.
const VERB_NS: u64 = 32;

/// One document's bytes, twice what [`MAX_SVG_EXPANDED_BYTES`] lets it draw
/// so an editor's private markup, which the sanitizer drops, still fits: the
/// byte scan, both parses, the sanitizer and the audit take about 134 ms over
/// them, and `roxmltree` copies at most as many bytes again.
pub const MAX_SVG_BYTES: usize = 1 << 22;
/// The document `usvg` reads, re-serialised from the source, which is held
/// alongside it while `usvg` converts it: 3 MiB of the memory envelope, room
/// for everything [`MAX_SVG_EXPANDED_BYTES`] lets a document draw once.
pub const MAX_SVG_SANITIZED_BYTES: usize = 3 << 20;
/// Bytes of any one attribute value but path data, points and `style`, as
/// written: every inherited value is parsed anew for each element under it.
pub const MAX_SVG_VALUE_BYTES: usize = 1_024;
/// Elements one document may nest, in its markup or once its references are
/// expanded. The parsers, `usvg`'s converter and `resvg` recurse over it at
/// about 3 KiB of stack a level: 64 levels fit a 512 KiB thread stack twice.
pub const MAX_SVG_DEPTH: usize = 64;
/// Nodes `roxmltree` will build, and the `<` it reserves one for before
/// parsing: 10 MiB of the memory envelope.
pub const MAX_SVG_NODES: u32 = 1 << 17;
/// Attributes across the markup, and the `=` `roxmltree` reserves one for:
/// 10 MiB of the memory envelope.
pub const MAX_SVG_ATTRIBUTES: usize = 1 << 17;
/// Attributes on one element. `roxmltree` compares each with every earlier
/// one, so the markup costs at most 64 comparisons an attribute.
pub const MAX_SVG_ELEMENT_ATTRIBUTES: usize = 64;
/// Namespace declarations in scope at one element, and distinct ones in the
/// document: `roxmltree` looks each element and prefixed attribute up across
/// those in scope, and inserts each distinct one into a sorted list.
pub const MAX_SVG_NAMESPACES: usize = 64;
/// Elements a document expands into once every `use` and clip path
/// instantiates its target: 32 MiB of the memory envelope and 34 ms.
pub const MAX_SVG_EXPANDED_NODES: u64 = 1 << 15;
/// Markup bytes expansion hands `usvg`, which re-reads a target's attributes
/// and path data once per instance, and walks its markup once per `use`:
/// 16 MiB of the memory envelope and 67 ms.
pub const MAX_SVG_EXPANDED_BYTES: u64 = 1 << 21;
/// Path data one shape may carry, each cubic its arcs become weighed as
/// [`ARC_CUBIC_BYTES`], which `usvg` strokes whole to measure it: 16 MiB of
/// outline, the envelope's share for any one path's transients.
pub const MAX_SVG_PATH_BYTES: usize = 1 << 16;
/// That share: what the edges, outline and dashes of any one path may take
/// while `usvg` measures it or `resvg` paints it.
pub(super) const SVG_TRANSIENT_BYTES: u64 = MAX_SVG_PATH_BYTES as u64 * STROKE_BYTES;
/// Stops one gradient may carry. `usvg` drops equal offsets by shifting the
/// list, quadratic in its length, and `tiny-skia` tests every stop per pixel.
pub const MAX_SVG_GRADIENT_STOPS: usize = 256;
/// Bytes of the gradient copies `usvg` makes per shape: one for every shape
/// or `use` that paints with a gradient in its own box's units, each ~256
/// bytes plus 12 a stop. 6 MiB of the envelope.
pub const MAX_SVG_PAINT_BYTES: u64 = 6 << 20;
/// What `usvg` spends collecting distinct gradients and clip paths, which it
/// compares each reference against every one collected so far at about a
/// quarter nanosecond each: 34 ms of the time envelope.
pub const MAX_SVG_COLLECT_WORK: u64 = 1 << 25;
/// `<style>` elements plus the rules they declare. `simplecss` re-sorts every
/// rule after each sheet, so the sorts stay under ten million comparisons.
pub const MAX_SVG_STYLE_RULES: usize = 1_024;
/// Simple selectors (a type, `.class` or `#id`) one rule may compound, each
/// an attribute lookup when `simplecss` tests the rule.
pub const MAX_SVG_SELECTOR_PARTS: usize = 16;
/// Bytes of one selector, which bounds the names each lookup compares.
pub const MAX_SVG_SELECTOR_BYTES: usize = 256;
/// Selectors times the bytes of the block they share: `simplecss` copies a
/// block's declarations once per selector of its list. 2.5 MiB of the
/// envelope.
pub const MAX_SVG_STYLE_COPIES: u64 = 1 << 18;
/// What `simplecss` and `usvg` spend on CSS, in units of about a nanosecond:
/// rescans of every stylesheet and `style` attribute, selector tests, and
/// declarations applied, across the expanded document. 101 ms of the time
/// envelope.
pub const MAX_SVG_STYLE_WORK: u64 = 3 << 25;
/// Pieces the stroker may emit while `usvg` strokes every shape instance whole
/// to measure it, bounded before conversion; and, separately, the pieces it
/// emits while the render is priced by stroking what `resvg` will stroke,
/// each stroke started only while its bound still fits. 50 ms each.
pub const MAX_SVG_STROKE_VERBS: u64 = 3 << 19;
/// What `usvg` spends looking up inherited properties, in nanoseconds: each
/// instance looks through every ancestor's attributes up to the root. 34 ms
/// of the time envelope.
pub const MAX_SVG_INHERIT_WORK: u64 = 1 << 25;
/// How far from the origin, in multiples of its tolerance, the stroker may
/// meet a curve or reach with its width. Past `2^17` tolerances an `f32` step
/// is more than a sixty-fourth of one, and the stroker, splitting until its
/// arithmetic agrees with itself, emits millions of pieces for one curve.
pub const MAX_SVG_STROKE_SPAN: f64 = 131_072.0;
/// Group layers (opacity, clip, blend, isolation) one render may stack. Each
/// is a raster charged to the slide's image budget with the output.
pub const MAX_SVG_LAYER_DEPTH: usize = 8;
/// Painted pixels, gradient stops weighted in, as a multiple of the output
/// raster: a cheap first refusal before [`MAX_SVG_RENDER_WORK`] is summed.
pub const MAX_SVG_OVERDRAW: u64 = 64;
/// Painting work in painted-pixel units, each about 4 ns: 470 ms, the rest of
/// the time envelope. Past it the raster supersamples less, and a render still
/// past it at its intrinsic size is refused.
pub const MAX_SVG_RENDER_WORK: u64 = 7 * MAX_IMAGE_PIXELS / 2;
/// One rasterised SVG's longest side, and any layer's. The raster is outside
/// the envelope: the caller charges it, with its layers, to the slide's image
/// budget. Past 8191 `tiny-skia` draws a pixmap in tiles, every path per tile.
pub const MAX_SVG_RASTER_DIM: u32 = 8_191;
/// How far above its intrinsic size an SVG rasterises, so a picture frame
/// larger than the document still has pixels to stretch.
const SVG_SUPERSAMPLE: u32 = 4;

const _: () = assert!(
    MAX_SVG_BYTES as u64
        + MAX_SVG_SANITIZED_BYTES as u64
        + (MAX_SVG_NODES as u64 + MAX_SVG_ATTRIBUTES as u64) * XML_ITEM_BYTES
        + MAX_SVG_EXPANDED_NODES * NODE_BYTES
        + MAX_SVG_EXPANDED_BYTES * BYTE_BYTES
        + MAX_SVG_PATH_BYTES as u64 * STROKE_BYTES
        + MAX_SVG_PAINT_BYTES
        + MAX_SVG_STYLE_COPIES * STYLE_COPY_BYTES
        <= SVG_MEMORY_ENVELOPE
);
const _: () = assert!(
    MAX_SVG_BYTES as u64 * SOURCE_NS
        + MAX_SVG_EXPANDED_NODES * NODE_NS
        + MAX_SVG_EXPANDED_BYTES * BYTE_NS
        + MAX_SVG_STYLE_WORK
        + MAX_SVG_COLLECT_WORK
        + 2 * MAX_SVG_STROKE_VERBS * VERB_NS
        + MAX_SVG_INHERIT_WORK
        + MAX_SVG_RENDER_WORK * RENDER_NS
        <= SVG_TIME_ENVELOPE
);

/// Why the sandbox declined a document. Structural only: no markup, no
/// attribute value and no reference target is carried out of the decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SvgRefusal {
    /// Not UTF-8, or the root element is not `svg`.
    NotSvg,
    /// Past [`MAX_SVG_BYTES`], or markup past [`MAX_SVG_NODES`],
    /// [`MAX_SVG_ELEMENT_ATTRIBUTES`], [`MAX_SVG_ATTRIBUTES`] or
    /// [`MAX_SVG_NAMESPACES`].
    DocumentTooLarge,
    /// Carries a `<!DOCTYPE>`, so it may declare entities.
    DoctypeDeclared,
    /// Past [`MAX_SVG_DEPTH`], in the markup or once references are expanded.
    TooDeeplyNested,
    /// References something outside itself: a network or filesystem href, or a
    /// `url()` that is not a same-document fragment.
    ExternalReference,
    /// Malformed, past [`MAX_SVG_NODES`], or without a usable intrinsic size.
    Unparsable,
    /// Rasterises past [`MAX_SVG_RASTER_DIM`].
    RasterTooLarge,
    /// An element outside the drawing allowlist, an attribute in the SVG, XLink
    /// or XML namespace other than `xlink:href`, `xlink:title`, `xml:space` and
    /// `xml:lang`, a reference into content the audit skips, or a mask, filter,
    /// pattern, image or text node in the tree.
    UnsupportedElement,
    /// A stylesheet past [`MAX_SVG_STYLE_RULES`] or beyond plain type, class and
    /// id rules within [`MAX_SVG_SELECTOR_PARTS`] and [`MAX_SVG_SELECTOR_BYTES`],
    /// a `filter` in any form, `inherit` in any CSS, or a clip path inherited
    /// from whatever element a copy lands under.
    UnsupportedStyle,
    /// A reference that leads back to itself.
    ReferenceCycle,
    /// Past [`MAX_SVG_EXPANDED_NODES`], [`MAX_SVG_EXPANDED_BYTES`],
    /// [`MAX_SVG_STYLE_WORK`], [`MAX_SVG_STYLE_COPIES`], [`MAX_SVG_PAINT_BYTES`],
    /// [`MAX_SVG_COLLECT_WORK`], [`MAX_SVG_STROKE_VERBS`] or
    /// [`MAX_SVG_INHERIT_WORK`] once references are expanded; a gradient past
    /// [`MAX_SVG_GRADIENT_STOPS`], a shape past [`MAX_SVG_PATH_BYTES`] or an
    /// arc of more than 64 cubics; a curved shape, stroke width or dash list in
    /// relative units; or, where anything is stroked, a rotation or skew, or a
    /// curve or width past [`MAX_SVG_STROKE_SPAN`].
    ExpansionTooLarge,
    /// Group layers past [`MAX_SVG_LAYER_DEPTH`], or a clip path that is
    /// itself clipped.
    TooManyLayers,
    /// Paints past [`MAX_SVG_OVERDRAW`], or even at its intrinsic size past
    /// [`MAX_SVG_RENDER_WORK`] or with a path whose edges, outline and dashes
    /// would outgrow the envelope's share for one path; or a stroke too wide
    /// for the rasteriser's fixed point.
    RenderTooCostly,
    /// `usvg` or `resvg` panicked.
    Panicked,
}

/// A parsed SVG and the raster it will render into.
pub struct SvgImage {
    tree: usvg::Tree,
    size: IntSize,
    pixels: u64,
    work: u64,
}

/// Whether `bytes` are worth handing to [`parse`]. `image`'s sniffer never
/// claims SVG, so this is the only thing that routes a picture here.
pub fn looks_like_svg(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(1024)];
    let head = head.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(head);
    let start = head.iter().position(|byte| !byte.is_ascii_whitespace());
    start.is_some_and(|start| head[start] == b'<')
        && head.windows(4).any(|window| window == b"<svg")
}

/// Parses under the sandbox: no DTD, no external reference, an allowlisted and
/// bounded document, and a render priced before it runs.
pub fn parse(bytes: &[u8]) -> Result<SvgImage, SvgRefusal> {
    parse_within(bytes, MAX_IMAGE_PIXELS)
}

/// [`parse`], supersampling only as far as `pixels` of raster and layers.
pub fn parse_within(bytes: &[u8], pixels: u64) -> Result<SvgImage, SvgRefusal> {
    parse_within_work(bytes, pixels, MAX_SVG_RENDER_WORK)
}

/// [`parse_within`], rendering within `work` of the caller's budget too.
pub fn parse_within_work(bytes: &[u8], pixels: u64, work: u64) -> Result<SvgImage, SvgRefusal> {
    if bytes.len() > MAX_SVG_BYTES {
        return Err(SvgRefusal::DocumentTooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| SvgRefusal::NotSvg)?;
    markup::scan(bytes)?;
    let document = usvg::roxmltree::Document::parse_with_options(
        text,
        usvg::roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_SVG_NODES,
            ..Default::default()
        },
    )
    .map_err(|error| match error {
        usvg::roxmltree::Error::DtdDetected => SvgRefusal::DoctypeDeclared,
        _ => SvgRefusal::Unparsable,
    })?;
    if document.root_element().tag_name().name() != "svg" {
        return Err(SvgRefusal::NotSvg);
    }
    let sanitized = sanitize::sanitize(&document)?;
    drop(document);
    markup::scan(sanitized.as_bytes())?;
    let document = usvg::roxmltree::Document::parse_with_options(
        &sanitized,
        usvg::roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_SVG_NODES,
            ..Default::default()
        },
    )
    .map_err(|_| SvgRefusal::Unparsable)?;
    audit::audit(&document)?;
    let tree = guarded(|| usvg::Tree::from_xmltree(&document, &sandbox()))?
        .map_err(|_| SvgRefusal::Unparsable)?;
    let (size, pixels, work) = guarded(|| raster(&tree, pixels, work))??;
    Ok(SvgImage {
        tree,
        size,
        pixels,
        work,
    })
}

pub fn metafile_fontdb(fonts: &crate::ooxml_text::FontStore) -> Arc<usvg::fontdb::Database> {
    let mut fontdb = usvg::fontdb::Database::new();
    for index in 0..fonts.font_count() {
        if let Ok(bytes) = fonts.font_bytes(crate::ooxml_text::FontId::from_u32(index as u32)) {
            fontdb.load_font_data(bytes.to_vec());
        }
    }
    Arc::new(fontdb)
}

pub fn has_text_element(bytes: &[u8]) -> bool {
    bytes.windows(5).any(|window| window == b"<text")
}

/// Accepts only output of the bounded metafile player.
pub fn parse_metafile(
    bytes: &[u8],
    budget: u64,
    fontdb: Option<Arc<usvg::fontdb::Database>>,
) -> Result<SvgImage, SvgRefusal> {
    parse_metafile_within(bytes, budget, MAX_SVG_RENDER_WORK, fontdb)
}

/// [`parse_metafile`], rendering within `work_left` of the caller's budget.
/// Priced node by node; past the budget at its own size it renders at half
/// or a quarter of it, and past that it is refused.
pub fn parse_metafile_within(
    bytes: &[u8],
    budget: u64,
    work_left: u64,
    fontdb: Option<Arc<usvg::fontdb::Database>>,
) -> Result<SvgImage, SvgRefusal> {
    if bytes.len() > MAX_SVG_BYTES {
        return Err(SvgRefusal::DocumentTooLarge);
    }
    markup::scan(bytes)?;
    let text = std::str::from_utf8(bytes).map_err(|_| SvgRefusal::NotSvg)?;
    let document = usvg::roxmltree::Document::parse_with_options(
        text,
        usvg::roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_SVG_NODES,
            ..Default::default()
        },
    )
    .map_err(|_| SvgRefusal::Unparsable)?;
    let depth = document
        .descendants()
        .map(|node| node.ancestors().count())
        .max()
        .unwrap_or(0);
    if depth > MAX_SVG_DEPTH {
        return Err(SvgRefusal::RenderTooCostly);
    }
    let image_pixels = Arc::new(AtomicU64::new(0));
    let image_refused = Arc::new(AtomicBool::new(false));
    let mut options = sandbox();
    let decoded_pixels = Arc::clone(&image_pixels);
    let decode_refused = Arc::clone(&image_refused);
    let kept = Mutex::new(HashMap::<u64, Vec<(bool, Arc<Vec<u8>>)>>::new());
    options.image_href_resolver.resolve_data = Box::new(move |mime, data, _| {
        if !matches!(mime, "image/png" | "image/jpeg") {
            return None;
        }
        let png = mime == "image/png";
        let kind = |data| {
            if png {
                usvg::ImageKind::PNG(data)
            } else {
                usvg::ImageKind::JPEG(data)
            }
        };
        let mut hasher = DefaultHasher::new();
        data.hash(&mut hasher);
        let mut kept = kept.lock().ok()?;
        let same = kept.entry(hasher.finish()).or_default();
        if let Some((_, earlier)) = same
            .iter()
            .find(|(earlier_png, earlier)| *earlier_png == png && **earlier == *data)
        {
            return Some(kind(Arc::clone(earlier)));
        }
        let dimensions = crate::shim::image::ImageReader::new(std::io::Cursor::new(data.as_slice()))
            .with_guessed_format()
            .ok()?
            .into_dimensions()
            .ok()?;
        let pixels = u64::from(dimensions.0) * u64::from(dimensions.1);
        let total = decoded_pixels
            .load(Ordering::Relaxed)
            .saturating_add(pixels);
        if total > budget {
            decode_refused.store(true, Ordering::Relaxed);
            return None;
        }
        decoded_pixels.store(total, Ordering::Relaxed);
        same.push((png, Arc::clone(&data)));
        Some(kind(data))
    });
    if let Some(fontdb) = fontdb {
        options.fontdb = fontdb;
    }
    let tree = guarded(|| usvg::Tree::from_xmltree(&document, &options))?
        .map_err(|_| SvgRefusal::Unparsable)?;
    let size = tree.size().to_int_size();
    if size.width() > MAX_SVG_RASTER_DIM || size.height() > MAX_SVG_RASTER_DIM {
        return Err(SvgRefusal::RasterTooLarge);
    }
    if image_refused.load(Ordering::Relaxed) {
        return Err(SvgRefusal::RenderTooCostly);
    }
    let images = image_pixels.load(Ordering::Relaxed);
    let limit = work_left.min(MAX_SVG_RENDER_WORK);
    for divisor in [1, 2, 4] {
        let scaled = IntSize::from_wh(
            size.width().div_ceil(divisor),
            size.height().div_ceil(divisor),
        )
        .ok_or(SvgRefusal::Unparsable)?;
        let mut strokes = (MAX_SVG_STROKE_VERBS / 2) as f64;
        let cost = guarded(|| cost::measure(&tree, scaled, Some(&mut strokes), true))??;
        let charged = cost.pixels.saturating_add(images);
        let work = cost.work;
        if work <= limit && charged <= budget {
            return Ok(SvgImage {
                tree,
                size: scaled,
                pixels: charged,
                work,
            });
        }
    }
    Err(SvgRefusal::RenderTooCostly)
}

impl SvgImage {
    /// The render work this image was priced at, for the slide's budget.
    pub fn work(&self) -> u64 {
        self.work
    }

    /// Pixels the render will allocate, for the caller's decode budget: the
    /// output raster plus the deepest stack of group layers and clip masks.
    pub fn pixels(&self) -> u64 {
        self.pixels
    }

    /// The document's own size in CSS px, which a tiled fill repeats at.
    pub fn intrinsic(&self) -> (f32, f32) {
        (self.tree.size().width(), self.tree.size().height())
    }

    /// Straight-alpha RGBA, matching what the raster formats hand back.
    pub fn render(&self) -> Result<(Vec<u8>, IntSize), SvgRefusal> {
        let mut pixmap =
            Pixmap::new(self.size.width(), self.size.height()).ok_or(SvgRefusal::RasterTooLarge)?;
        let scale = Transform::from_scale(
            self.size.width() as f32 / self.tree.size().width(),
            self.size.height() as f32 / self.tree.size().height(),
        );
        guarded(|| crate::shim::resvg::render(&self.tree, scale, &mut pixmap.as_mut()))?;
        let mut data = pixmap.take();
        let (pixels, _) = data.as_chunks_mut::<4>();
        for pixel in pixels {
            let straight = PremultipliedColorU8::from_rgba(pixel[0], pixel[1], pixel[2], pixel[3])
                .map(|color| color.demultiply());
            if let Some(color) = straight {
                *pixel = [color.red(), color.green(), color.blue(), color.alpha()];
            }
        }
        Ok((data, self.size))
    }
}

/// Neither resolver may reach a file or a network, whatever the audit missed.
fn sandbox() -> usvg::Options<'static> {
    usvg::Options {
        resources_dir: None,
        image_href_resolver: usvg::ImageHrefResolver {
            resolve_data: Box::new(|_, _, _| None),
            resolve_string: Box::new(|_, _| None),
        },
        ..usvg::Options::default()
    }
}

/// Runs a `usvg` or `resvg` step with a panic mapped to a refusal. The panic
/// hook is left alone, so the panic is still reported the usual way.
fn guarded<T>(step: impl FnOnce() -> T) -> Result<T, SvgRefusal> {
    catch_unwind(AssertUnwindSafe(step)).map_err(|_| SvgRefusal::Panicked)
}

/// The raster an intrinsic size renders into and the pixels it allocates: the
/// largest supersample whose output and layers fit `budget` and whose
/// painting fits [`MAX_SVG_RENDER_WORK`]. Sizes are priced first without
/// stroking anything; the largest that fits and then the intrinsic one are
/// priced again with their strokes drawn, out of [`MAX_SVG_STROKE_VERBS`]
/// pieces split between the two. At the intrinsic size only the painting
/// refuses; a raster too large for the budget is the caller's to skip.
fn raster(tree: &usvg::Tree, budget: u64, work: u64) -> Result<(IntSize, u64, u64), SvgRefusal> {
    let width = tree.size().width();
    let height = tree.size().height();
    if !width.is_finite() || !height.is_finite() || width <= 0.0 || height <= 0.0 {
        return Err(SvgRefusal::Unparsable);
    }
    let limit = MAX_SVG_RASTER_DIM as f32;
    let (width, height) = (width.ceil().max(1.0), height.ceil().max(1.0));
    if width > limit || height > limit {
        return Err(SvgRefusal::RasterTooLarge);
    }
    let mut sizes = Vec::new();
    for factor in (1..=SVG_SUPERSAMPLE).rev() {
        let (scaled_width, scaled_height) = (width * factor as f32, height * factor as f32);
        if factor == 1 || (scaled_width <= limit && scaled_height <= limit) {
            let size = IntSize::from_wh(scaled_width as u32, scaled_height as u32);
            sizes.push(size.ok_or(SvgRefusal::Unparsable)?);
        }
    }
    let intrinsic = sizes[sizes.len() - 1];
    let fits = |cost: &cost::Cost, size: IntSize| {
        cost.work <= work.min(MAX_SVG_RENDER_WORK) && (cost.pixels <= budget || size == intrinsic)
    };
    let mut first = intrinsic;
    for &size in &sizes {
        if fits(&cost::measure(tree, size, None, false)?, size) {
            first = size;
            break;
        }
    }
    let share = (MAX_SVG_STROKE_VERBS / 2) as f64;
    let mut strokes = share;
    for size in [first, intrinsic] {
        let cost = cost::measure(tree, size, Some(&mut strokes), false)?;
        if fits(&cost, size) {
            return Ok((size, cost.pixels, cost.work));
        }
        if size == intrinsic {
            break;
        }
        strokes += share;
    }
    Err(SvgRefusal::RenderTooCostly)
}

/// SVG documents the bound tests in this crate and the raster backends share.
#[doc(hidden)]
pub mod fixtures {
    pub fn document(body: &str) -> String {
        format!(r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96">{body}</svg>"##)
    }

    pub fn marker_chain(vertices: usize, levels: usize) -> String {
        let mut d = String::from("M0 0");
        for index in 1..vertices {
            d.push_str(&format!(" L{} {}", index % 10, index / 10));
        }
        let mut defs = String::from(
            r##"<marker id="m0" markerWidth="1" markerHeight="1" overflow="visible"><rect width="1" height="1" fill="#f00"/></marker>"##,
        );
        for level in 1..=levels {
            defs.push_str(&format!(
                r##"<marker id="m{level}" markerWidth="1" markerHeight="1" overflow="visible" markerUnits="userSpaceOnUse"><path d="{d}" fill="none" stroke="#000" marker-mid="url(#m{})"/></marker>"##,
                level - 1
            ));
        }
        document(&format!(
            r##"<defs>{defs}</defs><path d="{d}" fill="none" stroke="#000" marker-mid="url(#m{levels})"/>"##
        ))
    }

    pub fn use_fan_out(levels: usize, uses: usize) -> String {
        let mut defs = String::from(r##"<rect id="l0" width="1" height="1" fill="#f00"/>"##);
        for level in 1..=levels {
            let copies = format!(r##"<use href="#l{}"/>"##, level - 1).repeat(uses);
            defs.push_str(&format!(r##"<g id="l{level}">{copies}</g>"##));
        }
        document(&format!(r##"<defs>{defs}</defs><use href="#l{levels}"/>"##))
    }

    pub fn use_chain(hops: usize) -> String {
        let mut defs = String::from(r##"<g id="g0"><rect width="9" height="9" fill="#f00"/></g>"##);
        for hop in 1..=hops {
            defs.push_str(&format!(
                r##"<g id="g{hop}"><use href="#g{}"/></g>"##,
                hop - 1
            ));
        }
        document(&format!(r##"<defs>{defs}</defs><use href="#g{hops}"/>"##))
    }

    pub fn opacity_nest(depth: usize) -> String {
        document(&format!(
            r##"{}<rect width="96" height="96" fill="#0000ff"/>{}"##,
            r#"<g opacity="0.99">"#.repeat(depth),
            "</g>".repeat(depth)
        ))
    }
}

