//! Walk a drawing model and turn drawable entities into GPU buffers.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::Instant;

use crate::cad::{
    Color, Drawing as CadDrawing, Edge, Entity, EntityKind, HAlign, Handle, LineWeight,
    MODEL_SPACE, PAPER_SPACE, PolylineKind, Transparency, VAlign,
};

use super::clip::ClipShape;
use super::curves;
use super::dimension;
use super::fill;
use super::font;
use super::gradient::{self, Gradient};
use super::hatch;
use super::linetype::{self, Pattern, dash_polyline};
use super::palette::Palette;
use super::proxy;
use super::scene::{
    Affine, FILL_FLAG_BACKGROUND, FLAG_CONTRAST, Scene, encode_fade_spacing, pack_attr, pack_rgba,
};
use super::text::{self, next_tab_stop};
use super::wide::{self, WideVertex};

fn h_align_of(a: HAlign) -> text::HAlign {
    match a {
        HAlign::Left => text::HAlign::Left,
        HAlign::Center => text::HAlign::Center,
        HAlign::Right => text::HAlign::Right,
        HAlign::Aligned => text::HAlign::Aligned,
        HAlign::Middle => text::HAlign::Middle,
        HAlign::Fit => text::HAlign::Fit,
    }
}

fn v_align_of(a: VAlign) -> text::VAlign {
    match a {
        VAlign::Baseline => text::VAlign::Baseline,
        VAlign::Bottom => text::VAlign::Bottom,
        VAlign::Middle => text::VAlign::Middle,
        VAlign::Top => text::VAlign::Top,
    }
}

/// Object-coordinate transform for an entity, or None if it is already in
/// world coordinates.
///
/// Only some entity types are stored in OCS. LINE, POINT, SPLINE, ELLIPSE,
/// 3DFACE and MLINE carry an extrusion vector but their coordinates are
/// already world-space, so applying the transform to them would mirror
/// geometry that was correct to begin with. MTEXT is world-space too, with
/// its own plane (`mtext_plane`).
fn ocs_of(e: &EntityKind) -> Option<Affine> {
    let (n, elevation) = match e {
        EntityKind::Circle(x) => (x.plane.extrusion, x.center.z),
        EntityKind::Arc(x) => (x.plane.extrusion, x.center.z),
        EntityKind::LwPolyline(x) => (x.plane.extrusion, x.elevation),
        EntityKind::Polyline(x) if x.kind() == PolylineKind::Polyline2D => {
            (x.plane.extrusion, x.elevation)
        }
        EntityKind::Solid(x) | EntityKind::Trace(x) => (x.plane.extrusion, x.corners[0].z),
        EntityKind::Text(x) => (x.plane.extrusion, x.insertion.z),
        EntityKind::MText(x) => return mtext_plane(x),
        EntityKind::Attribute(x) | EntityKind::AttributeDefinition(x) => {
            (x.text.plane.extrusion, x.text.insertion.z)
        }
        EntityKind::Insert(x) => (x.extrusion, x.insertion.z),
        EntityKind::Hatch(x) => (x.extrusion, x.elevation),
        EntityKind::Dimension(d) => (d.extrusion, 0.0),
        _ => return None,
    };
    if n.z > 0.0 && n.x.abs() < 1e-12 && n.y.abs() < 1e-12 {
        return None;
    }
    Some(Affine::from_extrusion(n.x, n.y, n.z, elevation))
}

/// An MTEXT is not in OCS: its insertion point and text direction are world
/// coordinates, and its extrusion is the normal of the plane the text lies in
/// (ezdxf reads it so, tested against AutoCAD's own files). `None` for the
/// plain plane, the drawing's own. Otherwise the map of the text's own
/// (along, up) to the plan view, with the insertion point as its origin.
fn mtext_plane(m: &crate::cad::MText) -> Option<Affine> {
    let n = m.extrusion;
    let len = (n.x * n.x + n.y * n.y + n.z * n.z).sqrt();
    if !len.is_finite()
        || len < 1e-12
        || (n.z > 0.0 && n.x.abs() / len < 1e-12 && n.y.abs() / len < 1e-12)
    {
        return None;
    }
    let x_axis = match m.x_direction {
        Some(d) if d.x != 0.0 || d.y != 0.0 || d.z != 0.0 => [d.x, d.y, d.z],
        // A rotation is an angle in the plane's own frame: the arbitrary axis
        // algorithm's X and Y, as ezdxf takes it.
        _ => {
            let unit = [n.x / len, n.y / len, n.z / len];
            let cross = |a: [f64; 3], b: [f64; 3]| {
                [
                    a[1] * b[2] - a[2] * b[1],
                    a[2] * b[0] - a[0] * b[2],
                    a[0] * b[1] - a[1] * b[0],
                ]
            };
            let ax = if unit[0].abs() < 1.0 / 64.0 && unit[1].abs() < 1.0 / 64.0 {
                cross([0.0, 1.0, 0.0], unit)
            } else {
                cross([0.0, 0.0, 1.0], unit)
            };
            let al = ax.iter().map(|v| v * v).sum::<f64>().sqrt();
            let ax = ax.map(|v| v / al);
            let ay = cross(unit, ax);
            let (s, c) = m.rotation.sin_cos();
            [
                c * ax[0] + s * ay[0],
                c * ax[1] + s * ay[1],
                c * ax[2] + s * ay[2],
            ]
        }
    };
    Affine::from_plane(x_axis, [n.x, n.y, n.z], [m.insertion.x, m.insertion.y])
}

/// How a hatch wants its islands treated (group 75).
///
/// The drawing says so per hatch, and it changes what gets drawn: a rooflight
/// band modelled as an island containing a second island is blank under
/// `Outer` but hatched again in the middle under `Normal`.
fn island_style(h: &crate::cad::Hatch) -> fill::IslandStyle {
    match h.style {
        1 => fill::IslandStyle::Outer,
        2 => fill::IslandStyle::Ignore,
        _ => fill::IslandStyle::Normal,
    }
}

/// An arrowhead one unit long, its tip at the origin pointing along +x:
/// triangles to fill and lines to stroke.
struct ArrowShape {
    filled: Vec<[f64; 2]>,
    lines: Vec<Vec<[f64; 2]>>,
}

/// AutoCAD's built-in arrowheads by block name (`_OPEN`...); an empty or
/// unknown name is the closed filled one.
fn arrow_shape(name: &str) -> ArrowShape {
    let circle = |r: f64, cx: f64| -> Vec<[f64; 2]> {
        let mut c = curves::flatten_circle(cx, 0.0, r);
        if let Some(&first) = c.first() {
            c.push(first);
        }
        c
    };
    let disc = |r: f64| -> Vec<[f64; 2]> {
        let ring = curves::flatten_circle(0.0, 0.0, r);
        (0..ring.len())
            .flat_map(|i| [[0.0, 0.0], ring[i], ring[(i + 1) % ring.len()]])
            .collect()
    };
    let triangle = |w: f64, l: f64| vec![[0.0, 0.0], [-l, w], [-l, -w]];
    let (filled, lines) = match name {
        "_NONE" => (vec![], vec![]),
        "_OPEN" => (
            vec![],
            vec![vec![[-1.0, 1.0 / 6.0], [0.0, 0.0], [-1.0, -1.0 / 6.0]]],
        ),
        "_OPEN30" => (
            vec![],
            vec![vec![[-1.0, 0.268], [0.0, 0.0], [-1.0, -0.268]]],
        ),
        "_OPEN90" => (vec![], vec![vec![[-0.5, 0.5], [0.0, 0.0], [-0.5, -0.5]]]),
        "_CLOSEDBLANK" => (
            vec![],
            vec![{
                let mut t = triangle(1.0 / 6.0, 1.0);
                t.push([0.0, 0.0]);
                t
            }],
        ),
        "_CLOSED" => (
            vec![],
            vec![
                {
                    let mut t = triangle(1.0 / 6.0, 1.0);
                    t.push([0.0, 0.0]);
                    t
                },
                vec![[-1.0, 0.0], [0.0, 0.0]],
            ],
        ),
        "_SMALL" => (triangle(1.0 / 12.0, 0.5), vec![]),
        "_DOT" => (disc(0.25), vec![]),
        "_DOTSMALL" => (disc(1.0 / 16.0), vec![]),
        "_DOTBLANK" => (vec![], vec![circle(0.25, 0.0)]),
        "_ORIGIN" => (vec![], vec![circle(0.5, 0.0)]),
        "_ORIGIN2" => (vec![], vec![circle(0.5, 0.0), circle(0.25, 0.0)]),
        "_OBLIQUE" | "_ARCHTICK" => (vec![], vec![vec![[-0.5, -0.5], [0.5, 0.5]]]),
        "_BOXFILLED" => (
            vec![
                [-0.5, -0.5],
                [0.5, -0.5],
                [0.5, 0.5],
                [-0.5, -0.5],
                [0.5, 0.5],
                [-0.5, 0.5],
            ],
            vec![],
        ),
        "_BOXBLANK" => (
            vec![],
            vec![vec![
                [-0.5, -0.5],
                [0.5, -0.5],
                [0.5, 0.5],
                [-0.5, 0.5],
                [-0.5, -0.5],
            ]],
        ),
        "_DATUMFILLED" => (vec![[0.0, 0.577], [0.0, -0.577], [-1.0, 0.0]], vec![]),
        "_DATUMBLANK" => (
            vec![],
            vec![vec![[0.0, 0.577], [0.0, -0.577], [-1.0, 0.0], [0.0, 0.577]]],
        ),
        _ => (triangle(1.0 / 6.0, 1.0), vec![]),
    };
    ArrowShape { filled, lines }
}

/// A tolerance box's text with its GD&T font runs (`{\Fgdt;j}`, the font
/// code in any case) as the symbols they stand for, the braces gone.
fn gdt_codes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(at) = rest.to_ascii_lowercase().find("\\fgdt;") {
        let before = &rest[..at];
        out.push_str(before.strip_suffix('{').unwrap_or(before));
        let after = &rest[at + "\\fgdt;".len()..];
        let end = after.find('}').unwrap_or(after.len());
        out.push_str(&font::map_symbols(&after[..end], font::Symbols::Gdt));
        rest = after.get(end + 1..).unwrap_or("");
    }
    out.push_str(rest);
    out
}

/// A polygon mesh's lines: along M and along N, closed as its flags say
/// (1 in M, 32 in N).
fn polygon_mesh_edges(p: &crate::cad::Polyline) -> Vec<Vec<[f64; 2]>> {
    let (m, n) = (p.m_count.max(0) as usize, p.n_count.max(0) as usize);
    let pts: Vec<[f64; 2]> = p
        .vertices
        .iter()
        .map(|v| [v.location.x, v.location.y])
        .collect();
    if m < 1 || n < 1 || pts.len() < m * n {
        return Vec::new();
    }
    let at = |i: usize, j: usize| pts[i * n + j];
    let mut out = Vec::new();
    for i in 0..m {
        let mut row: Vec<[f64; 2]> = (0..n).map(|j| at(i, j)).collect();
        if p.flags & 32 != 0 && n > 2 {
            row.push(at(i, 0));
        }
        out.push(row);
    }
    for j in 0..n {
        let mut column: Vec<[f64; 2]> = (0..m).map(|i| at(i, j)).collect();
        if p.flags & 1 != 0 && m > 2 {
            column.push(at(0, j));
        }
        out.push(column);
    }
    out
}

/// A polyface mesh's visible edges: each face's sides, but those whose
/// starting index is negative, each side once.
fn polyface_edges(p: &crate::cad::Polyline) -> Vec<Vec<[f64; 2]>> {
    let corners: Vec<[f64; 2]> = p
        .vertices
        .iter()
        .filter(|v| v.flags & 64 != 0)
        .map(|v| [v.location.x, v.location.y])
        .collect();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for face in p
        .vertices
        .iter()
        .filter(|v| v.flags & 64 == 0 && v.flags & 128 != 0)
    {
        let ids: Vec<i32> = face
            .indices
            .iter()
            .copied()
            .take_while(|&i| i != 0)
            .collect();
        for k in 0..ids.len() {
            let (a, b) = (ids[k], ids[(k + 1) % ids.len()]);
            if a < 0 || ids.len() < 2 {
                continue;
            }
            let (a, b) = (a.unsigned_abs() as usize, b.unsigned_abs() as usize);
            let (Some(&pa), Some(&pb)) = (corners.get(a - 1), corners.get(b - 1)) else {
                continue;
            };
            if seen.insert((a.min(b), a.max(b))) {
                out.push(vec![pa, pb]);
            }
        }
    }
    out
}

/// Opacity of the fill drawn for a pattern too dense to draw: about what
/// sub-pixel lines, faded by their spacing, add up to on screen.
const TRUNCATED_PATTERN_TONE: f64 = 0.5;

/// The scale, turn and mirroring of a transform that keeps circles round
/// (rotation, uniform scale, perhaps a mirror); None for any other.
fn similarity(xf: &Affine) -> Option<(f64, f64, bool)> {
    let scale = xf.a.hypot(xf.b);
    let tolerance = 1e-9 * scale.max(1e-300);
    let turn = xf.b.atan2(xf.a);
    if (xf.a - xf.d).abs() <= tolerance && (xf.b + xf.c).abs() <= tolerance {
        return (scale > 0.0).then_some((scale, turn, false));
    }
    if (xf.a + xf.d).abs() <= tolerance && (xf.b - xf.c).abs() <= tolerance {
        return (scale > 0.0).then_some((scale, turn, true));
    }
    None
}

/// A stack's parts against the text height: AutoCAD's default (`TSTACKSIZE`).
const STACK_SIZE: f64 = 0.7;

/// How far a stroke glyph is narrowed and widened to the advance of the font it
/// stands in for.
const GLYPH_STRETCH: (f64, f64) = (0.75, 1.4);

/// The last draw order dashes take for themselves. The viewer's depth buffer
/// tells 2^23 orders apart, and the entities need room too.
const MAX_DASH_ORDER: u32 = 1 << 22;

/// A run's height: the entity's, times a `\H...x` factor, or a `\H` height.
fn span_height(s: &text::Span, base: f64) -> f64 {
    match s.height {
        text::SpanHeight::Factor(f) if f > 0.0 => base * f,
        text::SpanHeight::Absolute(h) if h > 0.0 => h,
        _ => base,
    }
}

/// How wide a stack is drawn: its wider part, or both parts and the slash
/// of a diagonal one.
fn stack_width(s: &text::Stack, metrics: &font::Metrics, height: f64, w: f64) -> f64 {
    let part = height * STACK_SIZE;
    let (upper, lower) = (
        metrics.measure(&s.upper) * part * w,
        metrics.measure(&s.lower) * part * w,
    );
    match s.kind {
        text::StackKind::Diagonal => upper + 0.5 * part + lower,
        _ => upper.max(lower),
    }
}

/// Resolve a colour to RGB against the palette the background calls for.
///
/// An indexed colour has no single RGB value: AutoCAD resolves it against the
/// drawing area's background. See the palette module.
fn colour_rgb(c: &Color, palette: Palette) -> Option<(u8, u8, u8)> {
    match *c {
        Color::Index(i) if i > 0 => Some(palette.rgb(i)),
        Color::Rgb(r, g, b) => Some((r, g, b)),
        _ => None,
    }
}

/// Whether a colour is AutoCAD's colour 7, the one that flips to stay legible.
///
/// Index 7 is "white or black, whichever contrasts". Index 0 (ByBlock) and 256
/// (ByLayer) are resolved before this is reached, and a true colour is taken
/// literally however close to white it is.
fn is_contrast_color(c: &Color) -> bool {
    matches!(c, Color::Index(7))
}

/// A linetype definition: its run lengths plus any text it stamps along a line.
#[derive(Default)]
struct LineTypeDef {
    runs: Vec<f64>,
    labels: Vec<linetype::Label>,
}

/// The text and shapes a complex linetype embeds, ready to scale.
///
/// A shape names a glyph in an SHX shape file, which cannot be shipped any
/// more than an SHX font can (DESIGN.md section 5.3): only ltypeshp.shx's,
/// which AutoCAD's own linetypes use, are drawn, redrawn here.
fn embedded_labels(doc: &CadDrawing, lt: &crate::cad::Linetype) -> Vec<linetype::Label> {
    let mut out = Vec::new();
    for (run, e) in lt.elements.iter().enumerate() {
        if !e.scale.is_finite() || e.scale <= 0.0 {
            continue;
        }
        let style = doc
            .text_styles
            .iter()
            .find(|s| !e.style.is_null() && s.handle == e.style);
        let (mark, height) = if e.has_text() && !e.text.is_empty() {
            // The element's scale multiplies the style's fixed height, or is
            // the height itself when the style leaves it free, which is the
            // usual case.
            let style_height = style.map(|s| s.height).unwrap_or(0.0);
            let height = if style_height > 0.0 {
                style_height * e.scale
            } else {
                e.scale
            };
            let face = style
                .map(font::resolve_style)
                .unwrap_or(font::Face::Stroke(font::ShapeFont::Other));
            (
                linetype::Mark::Text {
                    text: text::decode_special(&e.text),
                    face,
                },
                height,
            )
        } else if e.has_shape() {
            let Some(shape) = style
                .filter(|s| is_ltypeshp(&s.font_file))
                .and_then(|_| linetype::ltypeshp_shape(e.shape_number))
            else {
                continue;
            };
            (linetype::Mark::Shape(shape), e.scale)
        } else {
            continue;
        };
        out.push(linetype::Label {
            run,
            mark,
            height,
            offset: [e.offset.x, e.offset.y],
            rotation: e.rotation,
            absolute_rotation: e.absolute_rotation(),
        });
    }
    out
}

/// A style's font file is ltypeshp.shx, under any path or case.
fn is_ltypeshp(file: &str) -> bool {
    let name = file.rsplit(['/', '\\']).next().unwrap_or(file);
    let stem = name.split('.').next().unwrap_or(name);
    stem.eq_ignore_ascii_case("ltypeshp")
}

/// A RAY or XLINE, held back until the drawing's extents are known.
struct InfiniteLine {
    base: [f64; 2],
    dir: [f64; 2],
    /// An XLINE runs both ways; a RAY only forwards.
    both_ways: bool,
    rgba: u32,
    attr: u32,
}

/// Model space to paper space, for one layout viewport.
///
/// The view centre is stored in display coordinates, whose origin sits at the
/// view target, so the model point shown in the middle of the window is the sum
/// of the two. Taking the view centre on its own aims the window at empty
/// space, which is how a sheet comes out holding nothing but its title block.
pub fn viewport_transform(
    paper_center: [f64; 2],
    paper_height: f64,
    view_center: [f64; 2],
    view_target: [f64; 2],
    view_height: f64,
    twist: f64,
) -> Affine {
    let scale = paper_height / view_height;
    // The twist angle turns the view, so the model turns the other way.
    let place = Affine::new(paper_center[0], paper_center[1], scale, scale, -twist);
    let recenter = Affine {
        a: 1.0,
        b: 0.0,
        c: 0.0,
        d: 1.0,
        e: -(view_center[0] + view_target[0]),
        f: -(view_center[1] + view_target[1]),
    };
    place.mul(&recenter)
}

/// Guards against block reference cycles in damaged files.
const MAX_BLOCK_DEPTH: u32 = 32;

/// The placements one MINSERT may make, whatever its block draws.
const MAX_MINSERT_CELLS: usize = 1 << 20;

/// One of the drawing's tabs: model space, or a paper-space sheet.
pub struct LayoutInfo {
    pub name: String,
    /// Block record holding the tab's own entities.
    pub block: String,
    pub is_model: bool,
    /// Position of the tab in AutoCAD's tab bar.
    pub tab_order: i16,
    /// The sheet, as `[min_x, min_y, max_x, max_y]` in paper units.
    pub limits: Option<[f64; 4]>,
    /// Millimetres per paper unit: 25.4 for a sheet set up in inches.
    pub mm_per_unit: f64,
}

/// What a tab is drawn on, beyond its geometry.
#[derive(Clone, Debug, PartialEq)]
pub struct Sheet {
    /// Millimetres per drawing unit, which a lineweight on a layout is a
    /// width in: 25.4 for a sheet in inches. 0 for model space, where a
    /// lineweight is a width on the screen.
    pub mm_per_unit: f64,
    /// `$LWDISPLAY`: the drawing is shown with its lineweights.
    pub lineweights: bool,
    /// A layout's paper, `[min_x, min_y, max_x, max_y]` in drawing units:
    /// its limits. None for model space.
    pub paper: Option<[f64; 4]>,
}

impl Default for Sheet {
    fn default() -> Self {
        Sheet {
            mm_per_unit: 0.0,
            lineweights: true,
            paper: None,
        }
    }
}

pub struct LayerInfo {
    pub name: String,
    pub rgba: u32,
    pub lineweight: u8,
    pub off: bool,
    pub frozen: bool,
    /// Layer is on colour 7, so its geometry flips with the background.
    pub contrast: bool,
    /// Index into the tessellator's pattern table. 0 means continuous.
    pub linetype: usize,
}

/// What we could not draw. Surfaced to the host so gaps are visible rather than
/// silently missing.
#[derive(Default, Clone)]
pub struct Warnings {
    pub unknown_entities: u32,
    pub missing_blocks: u32,
    /// Text runs emitted. Not a gap in itself, but every one is drawn with a
    /// substituted font: SHX shapes cannot be shipped (DESIGN.md section 5.3).
    pub text_runs: u32,
    /// Glyphs of the count above drawn here as stroke geometry rather than
    /// handed to the host, because their style names a stroke font.
    pub stroke_glyphs: u32,
    /// Pattern hatches whose definition carried no line families.
    pub hatch_patterns_missing: u32,
    /// Pattern hatches cut short by the segment cap.
    pub hatch_patterns_truncated: u32,
    /// Images, underlays and OLE objects whose content lives in another file.
    /// Only their frame is drawn.
    pub external_references: u32,
    pub depth_exceeded: u32,
    /// Entities left out once the scene reached [`Tessellator::budget`].
    pub scene_truncated: u32,
    /// Custom entities (ACAD_PROXY_ENTITY, an application's own types) saved
    /// without proxy graphics, or with graphics that draw nothing: only the
    /// application that made them can show them.
    pub proxy_without_graphics: u32,
    /// What `unknown_entities` counts, by DXF type, at most
    /// [`MAX_NAMED`] types.
    pub not_drawn: BTreeMap<String, u32>,
    /// The files external references name (xrefs, images, underlays), at
    /// most [`MAX_NAMED`].
    pub external_files: BTreeSet<String>,
    /// Model space entities wholly outside the first view. They are in the
    /// buffers, so this is no gap in the drawing.
    pub outside_view: u32,
    /// How far past the view's edge the farthest of them starts, in drawing
    /// units.
    pub outside_reach: f64,
}

/// Most names a warning lists.
pub const MAX_NAMED: usize = 16;

impl Warnings {
    fn not_drawn(&mut self, kind: &str) {
        self.unknown_entities = self.unknown_entities.saturating_add(1);
        if let Some(n) = self.not_drawn.get_mut(kind) {
            *n = n.saturating_add(1);
        } else if self.not_drawn.len() < MAX_NAMED {
            self.not_drawn.insert(kind.to_string(), 1);
        }
    }

    fn external(&mut self, file: &str) {
        self.external_references = self.external_references.saturating_add(1);
        if !file.is_empty() && self.external_files.len() < MAX_NAMED {
            self.external_files.insert(file.to_string());
        }
    }
}

/// Default for [`Tessellator::budget`]: strokes and fill vertices one layout
/// may produce. The caps on each entity (pattern segments, dashes, gradient
/// triangles) do not compose: a MINSERT of a hatched block, blocks nested in
/// blocks, or many viewports onto the same model space multiply them. Four
/// times the largest real drawing measured (2.17M strokes); about 220 MB of
/// buffers.
pub const SCENE_BUDGET: usize = 8_000_000;

/// Entities that may be walked for each primitive of the budget. Blocks nested
/// in blocks that draw nothing never fill the scene, and multiply as those
/// that draw do.
const VISITS_PER_PRIMITIVE: usize = 4;

/// The name of a missing reference, waiting for the frame.
struct Label {
    text: String,
    ctx: Ctx,
    rgba: u32,
    attr: u32,
    face: font::Face,
    order: u32,
}

/// Inherited state as the block stack is walked.
#[derive(Clone, Copy)]
struct Ctx {
    xf: Affine,
    layer: u16,
    rgba: u32,
    /// Inherited colour is colour 7, for entities whose colour is ByBlock.
    contrast: bool,
    lw: u8,
    /// Inherited pattern index, for entities whose linetype is ByBlock.
    lt: usize,
    /// Extra factor on dash lengths. One everywhere except inside a viewport
    /// under PSLTSCALE, where it cancels the viewport's own scale.
    lt_scale: f64,
    depth: u32,
}

pub struct Tessellator<'a> {
    doc: &'a CadDrawing,
    /// Block index in `doc.blocks` by upper-case name, the first of a name
    /// winning as in [`CadDrawing::block`].
    block_index: HashMap<String, usize>,
    pub scene: Scene,
    /// Strokes and fill vertices the scene may hold. Once reached, the
    /// entities left are counted in `warnings.scene_truncated` and not drawn.
    /// [`SCENE_BUDGET`] unless set before the walk.
    pub budget: usize,
    /// When to stop the walk, looked at before each entity: the entities left
    /// are counted as those past `budget`. None unless set before the walk.
    pub deadline: Option<Instant>,
    /// Entities walked, each time one is: see [`VISITS_PER_PRIMITIVE`].
    visited: usize,
    pub layers: Vec<LayerInfo>,
    layer_index: HashMap<String, u16>,
    pub warnings: Warnings,
    /// Linetype definitions, in drawing units. Index 0 is continuous.
    patterns: Vec<LineTypeDef>,
    linetype_index: HashMap<String, usize>,
    /// LTSCALE, the drawing's global linetype scale.
    global_ltscale: f64,
    /// Entity handle to sort handle, from the drawing's SORTENTSTABLE objects.
    sort_keys: HashMap<u64, u64>,
    /// Rays and xlines, drawn once the extents they must be clipped to exist.
    pending_infinite: Vec<InfiniteLine>,
    pending_labels: Vec<Label>,
    /// Model space is being drawn through a paper viewport.
    through_viewport: bool,
    /// Layer record handle to layer id, for per-viewport freezing.
    layer_by_handle: HashMap<u64, u16>,
    /// Layers frozen in the viewport currently being drawn. A layer can be
    /// frozen in one viewport and visible in the next, which the host's
    /// per-layer visibility cannot express, so it is baked in here.
    vp_frozen: HashSet<u16>,
    /// Face each text style resolves to, by upper-case style name. Built once,
    /// because a drawing names a handful of styles and uses them thousands of
    /// times.
    style_faces: HashMap<String, font::Face>,
    /// Styles whose font draws symbols for letters (symbol.ttf, gdt.shx).
    style_symbols: HashMap<String, font::Symbols>,
    /// Which ACI table indexed colours resolve through.
    palette: Palette,
    /// Block names currently being expanded, to break reference cycles.
    stack: Vec<String>,
    /// What the tab drawn last is drawn on.
    pub sheet: Sheet,
}

/// The paper limits a layout has until someone sets them.
const STOCK_LIMITS: [f64; 4] = [0.0, 0.0, 12.0, 9.0];

/// The sheet a layout's page setup plots on, in paper units: its origin is at
/// the corner of the printable area, moved by the plot origin, and the paper
/// is turned by the plot rotation (quarter turns, counterclockwise).
fn plotted_paper(plot: &crate::cad::PlotSettings, mm_per_unit: f64) -> Option<[f64; 4]> {
    let [left, bottom, right, top] = plot.margins;
    let (w, h) = (plot.paper_width, plot.paper_height);
    let (w, h, left, bottom) = match plot.rotation {
        1 => (h, w, top, left),
        2 => (w, h, right, top),
        3 => (h, w, bottom, right),
        _ => (w, h, left, bottom),
    };
    let x = -(left + plot.origin.x) / mm_per_unit;
    let y = -(bottom + plot.origin.y) / mm_per_unit;
    let sheet = [x, y, x + w / mm_per_unit, y + h / mm_per_unit];
    (w > 0.0 && h > 0.0 && sheet.iter().all(|v| v.is_finite())).then_some(sheet)
}

/// The boxes of the views model space was last saved looking at, for those
/// that look straight down.
fn saved_views(doc: &CadDrawing) -> Vec<[f64; 4]> {
    doc.vports
        .iter()
        .filter(|v| v.name.eq_ignore_ascii_case("*Active"))
        .filter(|v| {
            let d = v.view_direction;
            d.z > 0.0 && d.x.abs() < 1e-6 && d.y.abs() < 1e-6 && v.twist.abs() < 1e-6
        })
        .filter_map(|v| {
            let (x, y) = (v.target.x + v.center.x, v.target.y + v.center.y);
            let h = v.height / 2.0;
            let w = h * if v.aspect_ratio > 0.0 {
                v.aspect_ratio
            } else {
                1.0
            };
            let view = [x - w, y - h, x + w, y + h];
            (h > 0.0 && view.iter().all(|c| c.is_finite())).then_some(view)
        })
        .collect()
}

fn normalize(name: &str) -> String {
    name.to_ascii_uppercase()
}

impl<'a> Tessellator<'a> {
    fn scene_full(&self) -> bool {
        self.scene.strokes.len() + self.scene.fills.len() >= self.budget
            || self.visited >= self.budget.saturating_mul(VISITS_PER_PRIMITIVE)
            || self.deadline.is_some_and(|end| Instant::now() >= end)
    }

    pub fn new(doc: &'a CadDrawing) -> Tessellator<'a> {
        Tessellator::with_palette(doc, Palette::default())
    }

    /// Build against a particular ACI palette.
    ///
    /// Indexed colours resolve differently depending on the background they are
    /// read against, and layer colours are resolved here, so the palette has to
    /// be known before the walk starts.
    pub fn with_palette(doc: &'a CadDrawing, palette: Palette) -> Tessellator<'a> {
        let mut layers = Vec::new();
        let mut layer_index = HashMap::new();

        // Index 0 is the continuous pattern, which every solid line points at.
        let mut patterns: Vec<LineTypeDef> = vec![LineTypeDef::default()];
        let mut linetype_index: HashMap<String, usize> = HashMap::new();
        for lt in doc.linetypes.iter() {
            let runs: Vec<f64> = lt.elements.iter().map(|e| e.length).collect();
            let labels = embedded_labels(doc, lt);
            // A definition with no gaps draws solid; point it at index 0 so the
            // hot path skips the dashing machinery entirely. One that stamps
            // text along the line still has work to do either way.
            let idx = if runs.iter().any(|r| *r <= 0.0) || !labels.is_empty() {
                patterns.push(LineTypeDef { runs, labels });
                patterns.len() - 1
            } else {
                0
            };
            linetype_index.insert(normalize(&lt.name), idx);
        }
        let global_ltscale = if doc.header.ltscale > 0.0 {
            doc.header.ltscale
        } else {
            1.0
        };

        let mut layer_by_handle: HashMap<u64, u16> = HashMap::new();
        for layer in doc.layers.iter() {
            // The id is a u16 and the table would overflow it: the rest of
            // the layers fall back to the inherited one.
            if layers.len() >= u16::MAX as usize {
                break;
            }
            let (r, g, b) = colour_rgb(&layer.color, palette).unwrap_or((255, 255, 255));
            let idx = layers.len() as u16;
            layer_index.entry(normalize(&layer.name)).or_insert(idx);
            layer_by_handle.insert(layer.handle.0, idx);
            layers.push(LayerInfo {
                name: layer.name.clone(),
                rgba: pack_rgba(r, g, b, layer.alpha),
                lineweight: lineweight_value(layer.lineweight, 0),
                off: layer.off,
                frozen: layer.is_frozen(),
                contrast: is_contrast_color(&layer.color),
                linetype: linetype_index
                    .get(&normalize(&layer.linetype))
                    .copied()
                    .unwrap_or(0),
            });
        }

        // Every drawing has layer "0"; synthesise it if the table is odd.
        if !layer_index.contains_key("0") {
            let idx = layers.len() as u16;
            layer_index.insert("0".to_string(), idx);
            layers.push(LayerInfo {
                name: "0".to_string(),
                rgba: pack_rgba(255, 255, 255, 255),
                lineweight: 0,
                off: false,
                frozen: false,
                // The standard layer 0 is colour 7.
                contrast: true,
                linetype: 0,
            });
        }

        // AutoCAD's DRAWORDER command ("bring to front", "send to back") writes
        // a SORTENTSTABLE that overrides the natural entity order. Architects
        // lean on it constantly, most visibly to float a masking fill above a
        // hatch, so ignoring it paints those entities underneath instead.
        let mut sort_keys: HashMap<u64, u64> = HashMap::new();
        for t in &doc.sort_tables {
            for (entity, sort) in &t.entries {
                sort_keys.insert(entity.0, sort.0);
            }
        }

        let mut block_index: HashMap<String, usize> = HashMap::new();
        for (i, b) in doc.blocks.iter().enumerate() {
            block_index.entry(normalize(&b.name)).or_insert(i);
        }

        Tessellator {
            doc,
            block_index,
            scene: Scene::new(),
            budget: SCENE_BUDGET,
            deadline: None,
            visited: 0,
            layers,
            layer_index,
            warnings: Warnings::default(),
            patterns,
            linetype_index,
            global_ltscale,
            sort_keys,
            pending_infinite: Vec::new(),
            pending_labels: Vec::new(),
            through_viewport: false,
            layer_by_handle,
            vp_frozen: HashSet::new(),
            style_faces: doc
                .text_styles
                .iter()
                .map(|s| (normalize(&s.name), font::resolve_style(s)))
                .collect(),
            style_symbols: doc
                .text_styles
                .iter()
                .filter_map(|s| Some((normalize(&s.name), font::symbols_of(&s.font_file)?)))
                .collect(),
            palette,
            stack: Vec::new(),
            sheet: Sheet {
                lineweights: doc.header.lwdisplay,
                ..Sheet::default()
            },
        }
    }

    /// Draw the held-back rays and xlines, clipped to the drawing's extents.
    ///
    /// They have to wait: an unbounded line has no extent of its own, and
    /// tessellating it first would stretch the drawing's bounds to wherever it
    /// happened to be cut off.
    fn flush_infinite_lines(&mut self) {
        if self.pending_infinite.is_empty() {
            return;
        }
        let origin = self.scene.origin();
        let ext = self.scene.extents_local();
        let (mut minx, mut miny) = (origin[0] + ext[0] as f64, origin[1] + ext[1] as f64);
        let (mut maxx, mut maxy) = (origin[0] + ext[2] as f64, origin[1] + ext[3] as f64);

        // With nothing else in the drawing there are no extents to clip against,
        // and a box at the world origin would discard every line that does not
        // pass through it. Fall back to the span of the base points.
        if self.scene.is_empty() {
            minx = f64::INFINITY;
            miny = f64::INFINITY;
            maxx = f64::NEG_INFINITY;
            maxy = f64::NEG_INFINITY;
            for line in &self.pending_infinite {
                if !line.base[0].is_finite() || !line.base[1].is_finite() {
                    continue;
                }
                minx = minx.min(line.base[0]);
                miny = miny.min(line.base[1]);
                maxx = maxx.max(line.base[0]);
                maxy = maxy.max(line.base[1]);
            }
            if !minx.is_finite() {
                return;
            }
        }

        // A margin keeps the clipped ends outside the visible drawing, and gives
        // the fallback box above a length to draw across.
        let pad = ((maxx - minx).max(maxy - miny) * 0.05).max(1.0);
        minx -= pad;
        miny -= pad;
        maxx += pad;
        maxy += pad;

        for line in std::mem::take(&mut self.pending_infinite) {
            self.push_infinite(&line, [minx, miny], [maxx, maxy]);
        }
    }

    /// The part of a ray or xline inside a box, as a stroke.
    fn push_infinite(&mut self, line: &InfiniteLine, min: [f64; 2], max: [f64; 2]) {
        let len = (line.dir[0] * line.dir[0] + line.dir[1] * line.dir[1]).sqrt();
        if !len.is_finite() || len < 1e-12 {
            return;
        }
        let u = [line.dir[0] / len, line.dir[1] / len];

        // Slab clip: the parameter range where the line is inside the box.
        let mut t0 = if line.both_ways {
            f64::NEG_INFINITY
        } else {
            0.0
        };
        let mut t1 = f64::INFINITY;
        for (p, d, lo, hi) in [
            (line.base[0], u[0], min[0], max[0]),
            (line.base[1], u[1], min[1], max[1]),
        ] {
            if d.abs() < 1e-12 {
                if p < lo || p > hi {
                    return;
                }
                continue;
            }
            let (a, b) = ((lo - p) / d, (hi - p) / d);
            let (a, b) = if a <= b { (a, b) } else { (b, a) };
            t0 = t0.max(a);
            t1 = t1.min(b);
        }
        if !(t1 > t0) || !t0.is_finite() || !t1.is_finite() {
            return;
        }

        self.scene.push_stroke(
            line.base[0] + u[0] * t0,
            line.base[1] + u[1] * t0,
            line.base[0] + u[0] * t1,
            line.base[1] + u[1] * t1,
            line.rgba,
            line.attr,
        );
    }

    /// Leader lines plus the label they point at.
    fn multi_leader(&mut self, m: &crate::cad::MultiLeader, ctx: &Ctx, rgba: u32, attr: u32) {
        let c = &m.context;

        // Every leader root contributes one or more polylines, each with
        // its arrowhead at its first vertex.
        // The context's arrowhead size is in drawing units already; the
        // entity's is before the content scale.
        let scale = if c.scale > 0.0 { c.scale } else { 1.0 };
        let size = if c.arrowhead_size > 0.0 && c.arrowhead_size.is_finite() {
            c.arrowhead_size
        } else {
            m.arrowhead_size * scale
        };
        for root in &c.leaders {
            for line in &root.lines {
                // From the arrow's tip through the line's vertices to where
                // the root lands.
                let mut pts: Vec<[f64; 2]> = line.vertices.iter().map(|p| [p.x, p.y]).collect();
                let landing = [root.connection_point.x, root.connection_point.y];
                if pts.last() != Some(&landing) && (root.has_connection_point || pts.len() < 2) {
                    pts.push(landing);
                }
                if pts.len() >= 2 {
                    self.push_transformed(&pts, false, &ctx.xf, rgba, attr, None);
                    self.arrowhead(m.arrowhead, pts[0], pts[1], size, ctx, rgba, attr);
                }
            }
            // The landing runs from the last leader point to the content.
            if root.dogleg_length.abs() > 1e-9 {
                let a = [root.connection_point.x, root.connection_point.y];
                let b = [
                    a[0] + root.direction.x * root.dogleg_length,
                    a[1] + root.direction.y * root.dogleg_length,
                ];
                self.push_transformed(&[a, b], false, &ctx.xf, rgba, attr, None);
            }
        }

        if c.has_text && !c.text.trim().is_empty() {
            let rotation = if c.text_direction.x != 0.0 || c.text_direction.y != 0.0 {
                c.text_direction.y.atan2(c.text_direction.x)
            } else {
                c.text_rotation
            };
            let height = if c.text_height > 0.0 {
                c.text_height
            } else {
                2.5
            };
            let text_rgba = match c.text_color {
                Color::ByLayer | Color::ByBlock => rgba,
                ref col => colour_rgb(col, self.palette)
                    .map(|(r, g, b)| pack_rgba(r, g, b, (rgba >> 24) as u8))
                    .unwrap_or(rgba),
            };
            // The content is MTEXT, drawn as one (attachment codes match).
            let style = self
                .doc
                .text_styles
                .iter()
                .find(|s| s.handle == c.text_style && !c.text_style.is_null())
                .map(|s| s.name.clone())
                .unwrap_or_default();
            let content = crate::cad::MText {
                insertion: c.text_location,
                height,
                reference_width: c.text_width,
                attachment: c.text_attachment,
                style,
                rotation,
                line_spacing_factor: c.line_spacing_factor,
                text: c.text.clone(),
                ..crate::cad::MText::default()
            };
            self.mtext(&content, ctx, text_rgba, attr);
        }
    }

    /// Entities in the order the drawing wants them painted.
    ///
    /// Entities listed in a sort table use their sort handle; the rest keep
    /// their own handle, which is the order they were created in.
    fn in_draw_order<'e>(&self, entities: &'e [Entity]) -> Vec<&'e Entity> {
        let mut entities: Vec<&'e Entity> = entities.iter().collect();
        if self.sort_keys.is_empty() {
            return entities;
        }
        entities.sort_by_key(|e| {
            let h = e.handle.0;
            self.sort_keys.get(&h).copied().unwrap_or(h)
        });
        entities
    }

    /// A dimension style's arrowhead size in drawing units: DIMASZ scaled by
    /// DIMSCALE (0 there means "fit to the viewport", taken as 1). A style
    /// the drawing does not have falls back to the header's variables.
    fn arrow_size(&self, style: &str) -> f64 {
        let (size, scale) = match self
            .doc
            .dim_styles
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(style))
        {
            Some(s) => (s.dimasz, s.dimscale),
            None => (self.doc.header.dimasz, self.doc.header.dimscale),
        };
        let scale = if scale > 0.0 && scale.is_finite() {
            scale
        } else {
            1.0
        };
        let size = size * scale;
        if size.is_finite() && size > 0.0 {
            size
        } else {
            0.0
        }
    }

    /// A block by name, ignoring ASCII case.
    fn block(&self, name: &str) -> Option<&'a crate::cad::Block> {
        let doc: &'a CadDrawing = self.doc;
        self.block_index
            .get(&normalize(name))
            .and_then(|&i| doc.blocks.get(i))
    }

    /// Resolve an entity's linetype to a pattern index, following ByLayer and
    /// ByBlock through the block stack.
    fn linetype_of(&self, name: &str, layer: &LayerInfo, ctx: &Ctx) -> usize {
        match normalize(name).as_str() {
            "" | "BYLAYER" => layer.linetype,
            "BYBLOCK" => ctx.lt,
            other => self.linetype_index.get(other).copied().unwrap_or(0),
        }
    }

    /// Build the scaled pattern for an entity, or None when it draws solid.
    fn pattern_for(&self, idx: usize, entity_scale: f64, transform_scale: f64) -> Option<Pattern> {
        let def = self.patterns.get(idx)?;
        if def.runs.is_empty() {
            return None;
        }
        let entity_scale = if entity_scale > 0.0 {
            entity_scale
        } else {
            1.0
        };
        Pattern::with_labels(
            &def.runs,
            &def.labels,
            self.global_ltscale * entity_scale * transform_scale,
        )
    }

    fn layer_id(&self, name: &str) -> Option<u16> {
        self.layer_index.get(&normalize(name)).copied()
    }

    /// The face a text style resolves to. An unknown style name is AutoCAD's
    /// default, which is a stroke font.
    fn style_face(&self, style: &str) -> font::Face {
        self.style_faces
            .get(&normalize(style))
            .copied()
            .unwrap_or(font::Face::Stroke(font::ShapeFont::Other))
    }

    /// A TEXT's or ATTRIB's string as its style shows it: the `%%` codes
    /// decoded, then a symbol font's letters as the symbols they draw.
    fn style_text(&self, style: &str, raw: &str) -> String {
        let s = text::decode_special(raw);
        match self.style_symbols.get(&normalize(style)) {
            Some(&set) => font::map_symbols(&s, set),
            None => s,
        }
    }

    /// MTEXT content as the lines it is drawn on: the explicit `\P` breaks,
    /// then each paragraph broken to the entity's box width.
    fn wrap_mtext(
        &self,
        raw: &str,
        box_width: f64,
        height: f64,
        width_factor: f64,
        face: font::Face,
    ) -> Vec<text::Line> {
        let lines = text::mtext_spans(raw);
        if !(box_width > 0.0) || !(height > 0.0) {
            return lines;
        }
        // Widths are measured in cap heights and the DWG text height is one.
        let size = height * width_factor;
        lines
            .iter()
            .flat_map(|l| {
                // One face measures the whole line: the one most of its
                // characters are in, not that of a leading bullet.
                let main = l.spans.iter().max_by_key(|s| s.text.chars().count());
                let m = font::Metrics::for_face(main.and_then(|s| s.face).unwrap_or(face));
                text::wrap_spans(l, box_width, height, size, &m)
            })
            .collect()
    }

    /// A style's width factor and oblique angle, which MTEXT takes unless
    /// `\W` and `\Q` say otherwise.
    fn style_shape(&self, style: &str) -> (f64, f64) {
        self.doc
            .text_styles
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(style))
            .map(|s| {
                let w = if s.width_factor > 0.0 {
                    s.width_factor
                } else {
                    1.0
                };
                (w, s.oblique)
            })
            .unwrap_or((1.0, 0.0))
    }

    /// An MTEXT, or a multiline attribute: its lines wrapped to its box and
    /// stacked from the attachment point, each aligned as its paragraph
    /// says, over its background mask when it has one.
    fn mtext(&mut self, m: &crate::cad::MText, ctx: &Ctx, rgba: u32, attr: u32) {
        let height = if m.height > 0.0 { m.height } else { 1.0 };
        let face = self.style_face(&m.style);
        let shape = self.style_shape(&m.style);
        let mut lines = self.wrap_mtext(&m.text, m.reference_width, height, shape.0, face);
        if let Some(&set) = self.style_symbols.get(&normalize(&m.style)) {
            for s in lines
                .iter_mut()
                .flat_map(|l| l.spans.iter_mut())
                .filter(|s| s.face.is_none())
            {
                s.text = font::map_symbols(&s.text, set);
            }
        }
        // How far each line's baseline is under the first: a paragraph's own
        // spacing replaces the entity's factor.
        let factor = if m.line_spacing_factor > 0.0 {
            m.line_spacing_factor
        } else {
            1.0
        };
        // Between two paragraphs the upper one's space after and the lower
        // one's space before add up; the first also has its space before.
        // Held to 100 text heights each.
        let space = |v: f64, p: &text::Paragraph| (v * p.unit(height)).min(height * 100.0);
        let mut below = 0.0;
        let mut drops = Vec::with_capacity(lines.len());
        for (i, l) in lines.iter().enumerate() {
            if i > 0 {
                below += height * text::MTEXT_LINE_SPACING * l.paragraph.spacing.unwrap_or(factor);
                if l.first {
                    let above = &lines[i - 1].paragraph;
                    below += space(above.after, above);
                }
            }
            if l.first {
                below += space(l.paragraph.before, &l.paragraph);
            }
            drops.push(below);
        }

        // DWG stores the text direction as a vector when it has one.
        let in_plane = mtext_plane(m).is_some();
        let rotation = match m.x_direction {
            _ if in_plane => 0.0,
            Some(d) if d.x != 0.0 || d.y != 0.0 => d.y.atan2(d.x),
            _ => m.rotation,
        };
        // Out of the drawing's plane the text is laid out in its own frame
        // from the origin, and the entity's map places it.
        let origin = if in_plane {
            [0.0, 0.0]
        } else {
            [m.insertion.x, m.insertion.y]
        };
        let (h_align, dy0) = text::mtext_layout(m.attachment as u8, height, below);
        let (sin_r, cos_r) = rotation.sin_cos();
        let at = |along: f64, up: f64| {
            [
                origin[0] + along * cos_r - up * sin_r,
                origin[1] + along * sin_r + up * cos_r,
            ]
        };

        // The box lines align in and the mask covers: the entity's width,
        // else its widest line.
        let realigned = lines
            .iter()
            .any(|l| l.paragraph.align.is_some_and(|a| a != h_align));
        let masked = m.background_fill & 0x13 != 0;
        let box_width = if m.reference_width > 0.0 {
            m.reference_width
        } else if realigned || masked {
            lines
                .iter()
                .map(|l| self.mtext_line_layout(l, height, face, shape.0, None).1)
                .fold(0.0, f64::max)
        } else {
            0.0
        };
        let left = match h_align {
            text::HAlign::Center | text::HAlign::Middle => -box_width / 2.0,
            text::HAlign::Right => -box_width,
            _ => 0.0,
        };

        if masked {
            // A border of (scale - 1) heights around the lines, from the
            // first line's capitals to the last line's baseline.
            let scale = if m.background_scale > 0.0 {
                m.background_scale
            } else {
                1.5
            };
            let border = height * (scale - 1.0).max(0.0);
            let top = dy0 + height + border;
            let bottom = dy0 - below - border;
            let corners: Vec<[f64; 2]> = [
                (left - border, bottom),
                (left + box_width + border, bottom),
                (left + box_width + border, top),
                (left - border, top),
            ]
            .iter()
            .map(|&(a, b)| {
                let p = at(a, b);
                ctx.xf.apply(p[0], p[1])
            })
            .collect();
            self.mtext_background(m, &corners, rgba, attr);
            // The text over its own mask: one step later in draw order.
            self.scene.order = self.scene.order.saturating_add(1);
            if m.background_fill & 0x10 != 0 {
                self.scene.push_polyline(&corners, true, rgba, attr);
            }
        }

        for (i, line) in lines.iter().enumerate() {
            if line.spans.is_empty() {
                continue;
            }
            // Lines stack along the text's own down direction.
            let dy = dy0 - drops[i];
            let (align, along) = match line.paragraph.align {
                Some(a) if a != h_align && box_width > 0.0 => (
                    a,
                    left + match a {
                        text::HAlign::Center => box_width / 2.0,
                        text::HAlign::Right => box_width,
                        _ => 0.0,
                    },
                ),
                _ => (h_align, 0.0),
            };
            let p = at(along, dy);
            let justify_to =
                (line.paragraph.justified && line.continued && m.reference_width > 0.0)
                    .then(|| box_width - line.paragraph.right * line.paragraph.unit(height));
            self.mtext_line(
                line, height, p, rotation, align, shape, ctx, rgba, attr, face, justify_to,
            );
        }
    }

    /// An MTEXT's background: its colour (group 90 bit 1) or the drawing
    /// area's (bit 2), as a WIPEOUT paints it.
    fn mtext_background(
        &mut self,
        m: &crate::cad::MText,
        corners: &[[f64; 2]],
        rgba: u32,
        attr: u32,
    ) {
        let base = attr & 0x00FF_FFFF;
        let colour = (m.background_fill & 2 == 0)
            .then(|| colour_rgb(&m.background_color, self.palette))
            .flatten();
        let (fill, fill_attr) = match colour {
            Some((r, g, b)) => (pack_rgba(r, g, b, 255), base),
            None => (rgba, base | u32::from(FILL_FLAG_BACKGROUND) << 24),
        };
        for t in fill::fill_even_odd(&[corners.to_vec()]).chunks(3) {
            if t.len() == 3 {
                self.scene.push_triangle(t[0], t[1], t[2], fill, fill_attr);
            }
        }
    }

    /// Where each run of an MTEXT line goes, from the line's left edge: the
    /// runs as (span, text, start, width), and the line's width. A tab stop
    /// is measured from that edge, so alignment comes after.
    fn mtext_line_layout(
        &self,
        line: &text::Line,
        base_height: f64,
        face: font::Face,
        base_width: f64,
        justify_to: Option<f64>,
    ) -> (Vec<(usize, String, f64, f64)>, f64) {
        let mut placed = Vec::new();
        // To justify, words are placed one by one. Each run keeps the number
        // of word gaps before it since the last tab, which stays put.
        let mut gaps_before: Vec<usize> = Vec::new();
        let (mut gaps, mut word_seen, mut blank) = (0, false, false);
        // The paragraph's indents; a first line can be indented differently
        // from the rest, which is what makes a numbered list hang.
        let mut cursor = line.paragraph.unit(base_height)
            * (line.paragraph.indent
                + if line.first {
                    line.paragraph.first_indent
                } else {
                    0.0
                });
        for (i, span) in line.spans.iter().enumerate() {
            let height = span_height(span, base_height);
            let w = span.width.unwrap_or(base_width);
            // Each run is measured in its own face, since a `\f` in the
            // middle of a line changes how wide the rest of it sits.
            let metrics = font::Metrics::for_face(span.face.unwrap_or(face));
            if let Some(stack) = &span.stack {
                let width = stack_width(stack, &metrics, height, w);
                gaps += usize::from(blank && word_seen);
                (word_seen, blank) = (true, false);
                gaps_before.push(gaps);
                placed.push((i, String::new(), cursor, width));
                cursor += width;
                continue;
            }
            let advance = |s: &str| metrics.measure(s) * height * w * span.tracking.unwrap_or(1.0);
            for (n, piece) in span.text.split('\t').enumerate() {
                if n > 0 {
                    cursor = next_tab_stop(cursor, &line.paragraph, base_height);
                    gaps_before.fill(0);
                    (gaps, word_seen, blank) = (0, false, false);
                }
                if piece.is_empty() {
                    continue;
                }
                if justify_to.is_none() {
                    let width = advance(piece);
                    placed.push((i, piece.to_string(), cursor, width));
                    cursor += width;
                    continue;
                }
                for (k, word) in piece.split(' ').enumerate() {
                    if k > 0 {
                        cursor += advance(" ");
                        blank = true;
                    }
                    if word.is_empty() {
                        continue;
                    }
                    gaps += usize::from(blank && word_seen);
                    (word_seen, blank) = (true, false);
                    gaps_before.push(gaps);
                    let width = advance(word);
                    placed.push((i, word.to_string(), cursor, width));
                    cursor += width;
                }
            }
        }
        if let Some(target) = justify_to
            && gaps > 0
            && target > cursor
        {
            let each = (target - cursor) / gaps as f64;
            for (run, before) in placed.iter_mut().zip(gaps_before) {
                run.2 += each * before as f64;
            }
            cursor = target;
        }
        (placed, cursor)
    }

    /// Draw one laid-out MTEXT line, honouring per-run colour, height, width
    /// factor, slant, tracking, stacks and rules.
    ///
    /// A line of plain text is handed to the renderer to align, which
    /// measures the string with the real font. Any other has to be placed
    /// here, because each run starts where the one before it ended.
    #[allow(clippy::too_many_arguments)]
    fn mtext_line(
        &mut self,
        line: &text::Line,
        base_height: f64,
        [x, y]: [f64; 2],
        rotation: f64,
        h_align: text::HAlign,
        (base_width, base_oblique): (f64, f64),
        ctx: &Ctx,
        rgba: u32,
        attr: u32,
        face: font::Face,
        justify_to: Option<f64>,
    ) {
        let spans = &line.spans;
        let plain = |s: &text::Span| {
            s.color.is_none()
                && !s.underline
                && !s.overline
                && !s.strike
                && s.width.is_none()
                && s.oblique.is_none()
                && s.tracking.is_none()
                && s.stack.is_none()
                && !s.text.contains('\t')
        };
        let indented =
            line.paragraph.indent != 0.0 || line.first && line.paragraph.first_indent != 0.0;
        let first = &spans[0];
        let one_style = spans.iter().all(|s| {
            s.face.unwrap_or(face) == first.face.unwrap_or(face)
                && span_height(s, base_height) == span_height(first, base_height)
        });

        // Nothing to place: hand the whole line over as one run.
        if !indented && justify_to.is_none() && one_style && spans.iter().all(plain) {
            let text: String = spans.iter().map(|s| s.text.as_str()).collect();
            self.push_text_run(
                text,
                x,
                y,
                text::frame(
                    span_height(first, base_height),
                    rotation,
                    base_width,
                    base_oblique,
                ),
                h_align,
                text::VAlign::Baseline,
                ctx,
                rgba,
                attr,
                first.face.unwrap_or(face),
            );
            return;
        }

        let (placed, total) =
            self.mtext_line_layout(line, base_height, face, base_width, justify_to);
        let offset = match h_align {
            text::HAlign::Center | text::HAlign::Middle => -total / 2.0,
            text::HAlign::Right => -total,
            _ => 0.0,
        };

        let (sin_r, cos_r) = rotation.sin_cos();
        let at = |along: f64, up: f64| {
            [
                x + along * cos_r - up * sin_r,
                y + along * sin_r + up * cos_r,
            ]
        };
        for (i, piece, start, width) in placed {
            let span = &spans[i];
            let along = start + offset;
            let height = span_height(span, base_height);
            let (rgba, attr) = match span.color {
                Some(c) => self.span_colour(c, rgba, attr),
                None => (rgba, attr),
            };
            let face = span.face.unwrap_or(face);
            let w = span.width.unwrap_or(base_width);
            let frame = text::frame(height, rotation, w, span.oblique.unwrap_or(base_oblique));
            if let Some(stack) = &span.stack {
                let shape = (w, span.oblique.unwrap_or(base_oblique));
                self.mtext_stack(
                    stack,
                    at(along, 0.0),
                    rotation,
                    height,
                    shape,
                    width,
                    ctx,
                    rgba,
                    attr,
                    face,
                );
            } else if let Some(t) = span.tracking.filter(|t| *t != 1.0) {
                // Each character at its advance times the tracking.
                let metrics = font::Metrics::for_face(face);
                let mut pen = along;
                for c in piece.chars() {
                    let p = at(pen, 0.0);
                    let (l, b) = (text::HAlign::Left, text::VAlign::Baseline);
                    self.push_text_run(
                        c.to_string(),
                        p[0],
                        p[1],
                        frame,
                        l,
                        b,
                        ctx,
                        rgba,
                        attr,
                        face,
                    );
                    pen += metrics.advance(c) * height * w * t;
                }
            } else {
                let p = at(along, 0.0);
                let (l, b) = (text::HAlign::Left, text::VAlign::Baseline);
                self.push_text_run(piece, p[0], p[1], frame, l, b, ctx, rgba, attr, face);
            }

            // The three rules, as strokes along the run at the usual offsets.
            for (on, dy) in [
                (span.underline, -0.25 * height),
                (span.overline, 1.15 * height),
                (span.strike, 0.4 * height),
            ] {
                if !on {
                    continue;
                }
                let (a, b) = (at(along, dy), at(along + width, dy));
                let (a, b) = (ctx.xf.apply(a[0], a[1]), ctx.xf.apply(b[0], b[1]));
                self.scene.push_stroke(a[0], a[1], b[0], b[1], rgba, attr);
            }
        }
    }

    /// A stack on the baseline at `p`, `width` wide (`stack_width`): its
    /// parts at [`STACK_SIZE`] of the height, one above the other about the
    /// capitals' middle (across a bar for a fraction, left-aligned for a
    /// tolerance), or side by side across a slash.
    #[allow(clippy::too_many_arguments)]
    fn mtext_stack(
        &mut self,
        s: &text::Stack,
        p: [f64; 2],
        rotation: f64,
        height: f64,
        (w, oblique): (f64, f64),
        width: f64,
        ctx: &Ctx,
        rgba: u32,
        attr: u32,
        face: font::Face,
    ) {
        let part = height * STACK_SIZE;
        let metrics = font::Metrics::for_face(face);
        let wide = |t: &str| metrics.measure(t) * part * w;
        let (sin_r, cos_r) = rotation.sin_cos();
        let at = |along: f64, up: f64| {
            [
                p[0] + along * cos_r - up * sin_r,
                p[1] + along * sin_r + up * cos_r,
            ]
        };
        let frame = text::frame(part, rotation, w, oblique);
        // Where each part's baseline starts, and the bar or slash.
        let (upper, lower, line) = match s.kind {
            text::StackKind::Diagonal => {
                let slant = 0.5 * part;
                let wu = wide(&s.upper);
                (
                    (0.0, height - part),
                    (wu + slant, 0.0),
                    Some(((wu, 0.0), (wu + slant, height))),
                )
            }
            kind => {
                let (bar, gap) = (0.5 * height, 0.2 * part);
                let centre = kind == text::StackKind::Fraction;
                let x = |t: &str| if centre { (width - wide(t)) / 2.0 } else { 0.0 };
                (
                    (x(&s.upper), bar + gap),
                    (x(&s.lower), bar - gap - part),
                    centre.then_some(((0.0, bar), (width, bar))),
                )
            }
        };
        for (t, (along, up)) in [(&s.upper, upper), (&s.lower, lower)] {
            let q = at(along, up);
            let (l, b) = (text::HAlign::Left, text::VAlign::Baseline);
            self.push_text_run(t.clone(), q[0], q[1], frame, l, b, ctx, rgba, attr, face);
        }
        if let Some(((a0, a1), (b0, b1))) = line {
            let (a, b) = (at(a0, a1), at(b0, b1));
            let (a, b) = (ctx.xf.apply(a[0], a[1]), ctx.xf.apply(b[0], b[1]));
            self.scene.push_stroke(a[0], a[1], b[0], b[1], rgba, attr);
        }
    }

    /// Resolve an MTEXT colour escape against the entity's own colour.
    fn span_colour(&self, c: text::SpanColor, rgba: u32, attr: u32) -> (u32, u32) {
        let alpha = (rgba >> 24) as u8;
        let contrast_bit = (FLAG_CONTRAST as u32) << 24;
        match c {
            text::SpanColor::Index(i) => match colour_rgb(&Color::Index(i), self.palette) {
                Some((r, g, b)) => (
                    pack_rgba(r, g, b, alpha),
                    // Only colour 7 flips with the background.
                    if i == 7 {
                        attr | contrast_bit
                    } else {
                        attr & !contrast_bit
                    },
                ),
                None => (rgba, attr),
            },
            text::SpanColor::Rgb(r, g, b) => (pack_rgba(r, g, b, alpha), attr & !contrast_bit),
        }
    }

    /// Tessellate model space.
    pub fn run(&mut self) {
        self.run_block(MODEL_SPACE, false);
    }

    /// The drawing's layout tabs, model first then by tab order.
    pub fn layouts(&self) -> Vec<LayoutInfo> {
        let mut by_handle: HashMap<u64, &str> = HashMap::new();
        for b in self.doc.blocks.iter().rev() {
            by_handle.insert(b.record.0, b.name.as_str());
        }

        let mut out: Vec<LayoutInfo> = Vec::new();
        for l in &self.doc.layouts {
            let block = match by_handle.get(&l.block_record.0).copied() {
                Some(name) if !name.is_empty() && !l.block_record.is_null() => name.to_string(),
                // A layout whose block record did not resolve is only usable if
                // it is the model tab, whose block name is fixed.
                _ if l.name.eq_ignore_ascii_case("Model") => MODEL_SPACE.to_string(),
                _ => continue,
            };
            if out.iter().any(|o| o.block == block) {
                continue;
            }
            // Group 72: 0 inches, 1 millimetres, 2 pixels (no physical
            // size, taken as millimetres).
            let mm_per_unit = if l.plot.paper_units == 0 { 25.4 } else { 1.0 };
            let mut limits = [
                l.limits_min.x,
                l.limits_min.y,
                l.limits_max.x,
                l.limits_max.y,
            ];
            if limits == STOCK_LIMITS
                && let Some(paper) = plotted_paper(&l.plot, mm_per_unit)
            {
                limits = paper;
            }
            out.push(LayoutInfo {
                is_model: block.eq_ignore_ascii_case(MODEL_SPACE),
                name: l.name.clone(),
                block,
                tab_order: l.tab_order,
                limits: (limits.iter().all(|v| v.is_finite())
                    && limits[2] > limits[0]
                    && limits[3] > limits[1])
                    .then_some(limits),
                mm_per_unit,
            });
        }
        // Without LAYOUT objects, the sheet is in the drawing's own system.
        let mm_per_unit = if self.doc.header.measurement == 0 {
            25.4
        } else {
            1.0
        };

        // Some drawings carry no LAYOUT objects at all (R13 and R14 DWG
        // saved by AutoCAD before layouts): model space still draws, and so
        // does paper space when it has something, as the tab DXF's readers
        // give it (Layout1, with the header's paper-space limits).
        if !out.iter().any(|o| o.is_model) {
            out.push(LayoutInfo {
                name: "Model".to_string(),
                block: MODEL_SPACE.to_string(),
                is_model: true,
                tab_order: 0,
                limits: None,
                mm_per_unit,
            });
        }
        let paper = self
            .doc
            .block(PAPER_SPACE)
            .is_some_and(|b| !b.entities.is_empty());
        if self.doc.layouts.is_empty() && paper {
            let h = &self.doc.header;
            let limits = [h.plimmin.x, h.plimmin.y, h.plimmax.x, h.plimmax.y];
            out.push(LayoutInfo {
                name: "Layout1".to_string(),
                block: PAPER_SPACE.to_string(),
                is_model: false,
                tab_order: 1,
                limits: (limits.iter().all(|v| v.is_finite())
                    && limits[2] > limits[0]
                    && limits[3] > limits[1])
                    .then_some(limits),
                mm_per_unit,
            });
        }
        out.sort_by_key(|l| (!l.is_model, l.tab_order));
        out
    }

    /// Tessellate one layout tab by its name, as `layouts()` reports it.
    pub fn run_layout(&mut self, name: &str) -> bool {
        let Some(layout) = self
            .layouts()
            .into_iter()
            .find(|l| l.name.eq_ignore_ascii_case(name))
        else {
            return false;
        };
        let block = layout.block.clone();
        if !layout.is_model {
            self.sheet.mm_per_unit = layout.mm_per_unit;
        }
        // The paper is known first: what is drawn on it is sized by it.
        let limits = layout.limits.filter(|_| !layout.is_model);
        self.sheet.paper = limits;
        self.run_block(&block, !layout.is_model);
        // The sheet, not the contents: see `Scene::set_extents`.
        if let Some(l) = limits {
            // Limits nobody set are not the sheet when the contents run off
            // them: the contents are framed instead.
            let off = |b: [f64; 4]| {
                b[0] < -0.6 || b[1] < -0.45 || b[2] > STOCK_LIMITS[2] * 1.05 || b[3] > 9.45
            };
            if l == STOCK_LIMITS && self.scene.bounds().is_some_and(off) {
                self.sheet.paper = None;
            } else {
                self.scene.set_extents([l[0], l[1]], [l[2], l[3]]);
            }
        }
        true
    }

    /// Walk one space's entities.
    ///
    /// `paper` turns on viewport handling: in a layout a VIEWPORT is a window
    /// onto model space and has to be drawn through, while in model space the
    /// same entity is just a saved screen split and draws nothing.
    fn run_block(&mut self, block: &str, paper: bool) {
        let ctx = self.root_ctx();
        let entities: &'a [Entity] = match self.block(block) {
            Some(b) => &b.entities,
            None => &[],
        };

        // The first VIEWPORT of a layout stands for the sheet as a whole rather
        // than a window onto the model, and drawing through it would paste
        // model space across the whole page. It is identified by position, in
        // document order: the viewport id that would name it is assigned at
        // runtime and reads back as zero here.
        let sheet_view = paper
            .then(|| {
                entities
                    .iter()
                    .find(|e| matches!(e.kind, EntityKind::Viewport(_)))
                    .map(|e| e.handle.0)
            })
            .flatten();

        let roots = self.in_draw_order(entities);
        for e in roots {
            if paper && let EntityKind::Viewport(v) = &e.kind {
                self.scene.order = self.scene.order.saturating_add(1);
                if Some(e.handle.0) != sheet_view {
                    self.through_viewport = true;
                    self.viewport(v);
                    self.through_viewport = false;
                }
                continue;
            }
            self.entity(e, &ctx);
        }
        self.flush_infinite_lines();
        // The viewport walk emits model geometry and then throws most of it
        // away, so the bounds it grew along the way are far too large.
        if paper {
            self.scene.recompute_extents();
        }
        let hidden: Vec<bool> = self.layers.iter().map(|l| l.off || l.frozen).collect();
        let views = if paper {
            Vec::new()
        } else {
            saved_views(self.doc)
        };
        self.scene.focus_on_core(&hidden, &views);
        // What is off a paper layout's sheet is not meant to be seen.
        if !paper && let Some((count, reach)) = self.scene.outside_extents(&hidden) {
            self.warnings.outside_view = count;
            self.warnings.outside_reach = reach;
        }
        self.flush_labels();
    }

    /// Draw the held-back names of missing references: after the frame is set,
    /// which they neither enlarge nor outgrow.
    fn flush_labels(&mut self) {
        let frame = self.scene.bounds();
        // A hundredth of the sheet, else of the drawing.
        let most = self.sheet.paper.or(frame).map(|b| {
            let (w, h) = (b[2] - b[0], b[3] - b[1]);
            if w.min(h) > 0.0 {
                w.min(h) / 100.0
            } else {
                w.max(h) / 100.0
            }
        });
        let order = self.scene.order;
        for label in std::mem::take(&mut self.pending_labels) {
            let mut height = self.doc.header.textsize;
            if let Some(most) = most.filter(|m| *m > 0.0) {
                height = height.min(most / label.ctx.xf.scale_magnitude());
            }
            self.scene.order = label.order;
            self.push_text_run(
                label.text,
                0.0,
                0.0,
                text::frame(height, 0.0, 1.0, 0.0),
                text::HAlign::Left,
                text::VAlign::Baseline,
                &label.ctx,
                label.rgba,
                label.attr,
                label.face,
            );
        }
        self.scene.order = order;
        // With nothing else drawn the names are what there is to frame.
        if let Some(b) = frame {
            self.scene.set_bounds(b);
        }
    }

    fn root_ctx(&self) -> Ctx {
        Ctx {
            xf: Affine::IDENTITY,
            layer: self.layer_id("0").unwrap_or(0),
            // Nothing is inside a block at the root, so ByBlock falls back to
            // colour 7, which is what AutoCAD shows for a stray ByBlock entity.
            rgba: pack_rgba(255, 255, 255, 255),
            contrast: true,
            lw: 0,
            lt: 0,
            lt_scale: 1.0,
            depth: 0,
        }
    }

    /// Draw model space through one layout viewport.
    fn viewport(&mut self, v: &crate::cad::Viewport) {
        if !v.is_on() {
            return;
        }
        if !(v.view_height.is_finite() && v.view_height > 0.0) {
            return;
        }
        if !(v.width.is_finite() && v.height.is_finite() && v.width > 0.0 && v.height > 0.0) {
            return;
        }
        // A view along anything but the Z axis is a 3D projection, which this
        // viewer does not do. Drawing the plan into it would be wrong, not
        // merely incomplete.
        if v.view_direction.z.abs() < 1e-9
            || (v.view_direction.x.abs() + v.view_direction.y.abs()) > 1e-6
        {
            return;
        }

        let xf = viewport_transform(
            [v.center.x, v.center.y],
            v.height,
            [v.view_center.x, v.view_center.y],
            [v.view_target.x, v.view_target.y],
            v.view_height,
            v.twist,
        );

        let shape = self.clip_shape(v);
        self.vp_frozen = v
            .frozen_layers
            .iter()
            .filter_map(|h| self.layer_by_handle.get(&h.0).copied())
            .collect();

        // PSLTSCALE 1, which is AutoCAD's default, means dash lengths are
        // measured in paper units even for model-space objects seen through a
        // viewport: a dashed line looks the same on the sheet whatever scale
        // each viewport is at. Cancelling the viewport's scale here is what
        // makes that true, since the transform would otherwise stretch the
        // dashes along with the geometry.
        let view_scale = xf.scale_magnitude();
        let lt_scale = if self.doc.header.psltscale && view_scale > 1e-12 {
            1.0 / view_scale
        } else {
            1.0
        };

        let ctx = Ctx {
            xf,
            lt_scale,
            ..self.root_ctx()
        };
        let mark = self.scene.mark();
        let model: &'a [Entity] = match self.block(MODEL_SPACE) {
            Some(b) => &b.entities,
            None => &[],
        };
        let roots = self.in_draw_order(model);
        for e in roots {
            self.entity(e, &ctx);
        }
        self.flush_infinite_lines();
        self.scene.clip_since(mark, &shape);
        self.vp_frozen.clear();
    }

    /// The region a viewport keeps: its own rectangle, or the boundary entity
    /// a clipped viewport points at.
    fn clip_shape(&self, v: &crate::cad::Viewport) -> ClipShape {
        let rect = ClipShape::rect([v.center.x, v.center.y], v.width, v.height);
        if v.clip_boundary.is_null() {
            return rect;
        }
        // The boundary is an entity of the same layout as a rule; viewports
        // are few, so a walk over the blocks to find it is cheap.
        let Some(e) = self
            .doc
            .blocks
            .iter()
            .flat_map(|b| b.entities.iter())
            .find(|e| e.handle == v.clip_boundary)
        else {
            return rect;
        };
        let outline = match &e.kind {
            EntityKind::LwPolyline(p) => {
                let pts: Vec<([f64; 2], f64)> = p
                    .vertices
                    .iter()
                    .map(|x| ([x.point.x, x.point.y], x.bulge))
                    .collect();
                expand_bulges(&pts, true)
            }
            EntityKind::Polyline(p) if p.kind() == PolylineKind::Polyline2D => {
                let pts: Vec<([f64; 2], f64)> = p
                    .vertices
                    .iter()
                    .map(|x| ([x.location.x, x.location.y], x.bulge))
                    .collect();
                expand_bulges(&pts, true)
            }
            EntityKind::Circle(c) => curves::flatten_circle(c.center.x, c.center.y, c.radius),
            EntityKind::Ellipse(el) => curves::flatten_ellipse_in_space(
                [el.center.x, el.center.y, el.center.z],
                [el.major_axis.x, el.major_axis.y, el.major_axis.z],
                [el.extrusion.x, el.extrusion.y, el.extrusion.z],
                el.ratio,
                el.start_param,
                el.end_param,
            ),
            _ => return rect,
        };
        ClipShape::polygon(outline).unwrap_or(rect)
    }

    /// The key this entity is sorted by when painting. Exposed for diagnostics.
    pub fn draw_key(&self, e: &Entity) -> u64 {
        let h = e.handle.0;
        self.sort_keys.get(&h).copied().unwrap_or(h)
    }

    /// Drop the accumulated geometry, keeping the parsed tables.
    ///
    /// Building a tessellator resolves the layer, linetype and draw-order
    /// tables, which is linear in the size of the drawing. Diagnostics that
    /// inspect one entity at a time must reuse a single tessellator and clear
    /// between entities; constructing one per entity is quadratic and, on a
    /// drawing with a 100k-entry draw-order table, unusably slow.
    pub fn clear_scene(&mut self) {
        self.scene = Scene::new();
        self.warnings = Warnings::default();
        self.stack.clear();
    }

    /// Tessellate a single entity at the root context, block expansion
    /// included. Exposed for diagnostics and tests that need to attribute
    /// emitted geometry back to the entity that produced it.
    pub fn tessellate_entity(&mut self, e: &Entity) {
        let ctx = self.root_ctx();
        self.entity(e, &ctx);
    }

    /// Resolve layer, colour, lineweight and flags for an entity in a given
    /// context. Returns None when the entity should not be drawn at all.
    fn resolve(&self, common: &Entity, ctx: &Ctx) -> Option<(u16, u32, u8, u8)> {
        if common.invisible {
            return None;
        }

        // Inside a block, geometry on layer "0" adopts the insert's layer.
        // At the root, ctx.layer *is* layer "0", so this is a no-op there.
        let lid = if common.layer == "0" || common.layer.is_empty() {
            ctx.layer
        } else {
            match self.layer_id(&common.layer) {
                Some(id) => id,
                // Reference to a layer that is not in the table: fall back to
                // the inherited one rather than dropping the geometry.
                None => ctx.layer,
            }
        };

        // VPLAYER freeze: off in this viewport only.
        if !self.vp_frozen.is_empty() && self.vp_frozen.contains(&lid) {
            return None;
        }

        let layer = &self.layers[lid as usize];

        // Colour 7 flips with the background; every other colour, including a
        // true colour that happens to be white, is drawn as stored.
        let (rgb, contrast) = match common.color {
            Color::ByLayer => (layer.rgba & 0x00ff_ffff, layer.contrast),
            Color::ByBlock => (ctx.rgba & 0x00ff_ffff, ctx.contrast),
            ref c => {
                let (r, g, b) = colour_rgb(c, self.palette)?;
                (pack_rgba(r, g, b, 0), is_contrast_color(c))
            }
        };
        // Transparency resolves on its own, whatever the colour does.
        let alpha = match common.transparency {
            Transparency::Alpha(a) => a,
            Transparency::ByBlock => (ctx.rgba >> 24) as u8,
            Transparency::ByLayer => (layer.rgba >> 24) as u8,
        };
        let rgba = rgb | u32::from(alpha) << 24;
        let flags = if contrast { FLAG_CONTRAST } else { 0 };

        let lw = match common.lineweight {
            LineWeight::ByLayer => layer.lineweight,
            LineWeight::ByBlock => ctx.lw,
            other => lineweight_value(other, 0),
        };

        Some((lid, rgba, lw, flags))
    }

    fn entity(&mut self, e: &Entity, outer: &Ctx) {
        self.entity_geometry(e, outer);
        self.scene.edge_fills();
    }

    fn entity_geometry(&mut self, e: &Entity, outer: &Ctx) {
        // Advance the draw order for every entity, drawn or not, so the
        // sequence matches the document's own.
        self.scene.order = self.scene.order.saturating_add(1);
        if self.scene_full() {
            self.warnings.scene_truncated = self.warnings.scene_truncated.saturating_add(1);
            return;
        }
        self.visited += 1;

        let Some((lid, rgba, lw, flags)) = self.resolve(e, outer) else {
            return;
        };
        let attr = pack_attr(lid, lw, flags);
        let contrast = flags & FLAG_CONTRAST != 0;

        let lt = self.linetype_of(&e.linetype, &self.layers[lid as usize], outer);

        // Fold the entity's own object-coordinate frame into the transform, so
        // every arm below can work in world coordinates.
        let owned;
        let ctx = match ocs_of(&e.kind) {
            Some(ocs) => {
                owned = Ctx {
                    xf: outer.xf.mul(&ocs),
                    ..*outer
                };
                &owned
            }
            None => outer,
        };
        let xf = &ctx.xf;

        // Dash pattern in world units. Block scaling stretches it, the way
        // AutoCAD scales a linetype with the block it lives in.
        let pattern = self.pattern_for(lt, e.linetype_scale, xf.scale_magnitude() * ctx.lt_scale);
        let pattern = pattern.as_ref();

        match &e.kind {
            EntityKind::Line(l) => {
                let a = xf.apply(l.start.x, l.start.y);
                let b = xf.apply(l.end.x, l.end.y);
                self.push_path(&[a, b], false, rgba, attr, pattern);
            }

            EntityKind::Circle(c) => {
                let tau = std::f64::consts::TAU;
                self.push_curve(
                    c.center.x, c.center.y, c.radius, 0.0, tau, xf, rgba, attr, pattern,
                );
            }

            EntityKind::Arc(a) => {
                // DWG arcs always run counter-clockwise from start to end.
                let sweep = (a.end_angle - a.start_angle).rem_euclid(std::f64::consts::TAU);
                let sweep = if sweep > 0.0 {
                    sweep
                } else {
                    std::f64::consts::TAU
                };
                let (c, r) = (a.center, a.radius);
                self.push_curve(c.x, c.y, r, a.start_angle, sweep, xf, rgba, attr, pattern);
            }

            EntityKind::Ellipse(el) => {
                let pts = curves::flatten_ellipse_in_space(
                    [el.center.x, el.center.y, el.center.z],
                    [el.major_axis.x, el.major_axis.y, el.major_axis.z],
                    [el.extrusion.x, el.extrusion.y, el.extrusion.z],
                    el.ratio,
                    el.start_param,
                    el.end_param,
                );
                self.push_transformed(&pts, false, xf, rgba, attr, pattern);
            }

            EntityKind::LwPolyline(p) => {
                // Group 43, the constant width, stands for every vertex's.
                let wide: Vec<WideVertex> = p
                    .vertices
                    .iter()
                    .map(|v| {
                        let (w0, w1) = if p.constant_width > 0.0 {
                            (p.constant_width, p.constant_width)
                        } else {
                            (v.start_width, v.end_width)
                        };
                        WideVertex {
                            p: [v.point.x, v.point.y],
                            bulge: v.bulge,
                            start_width: w0,
                            end_width: w1,
                        }
                    })
                    .collect();
                let pattern = pattern.map(|q| (q, p.flags & 128 != 0));
                self.polyline(&wide, p.is_closed(), xf, rgba, attr, pattern);
            }

            EntityKind::Polyline(p) if p.kind() == PolylineKind::Polyline2D => {
                // A vertex without widths of its own takes the polyline's.
                let wide: Vec<WideVertex> = p
                    .vertices
                    .iter()
                    .map(|v| {
                        let (w0, w1) = if v.start_width == 0.0 && v.end_width == 0.0 {
                            (p.default_start_width, p.default_end_width)
                        } else {
                            (v.start_width, v.end_width)
                        };
                        WideVertex {
                            p: [v.location.x, v.location.y],
                            bulge: v.bulge,
                            start_width: w0,
                            end_width: w1,
                        }
                    })
                    .collect();
                let pattern = pattern.map(|q| (q, p.flags & 128 != 0));
                self.polyline(&wide, p.is_closed(), xf, rgba, attr, pattern);
            }

            EntityKind::Polyline(p) if p.kind() == PolylineKind::Polyline3D => {
                let pts: Vec<[f64; 2]> = p
                    .vertices
                    .iter()
                    .map(|v| [v.location.x, v.location.y])
                    .collect();
                self.push_transformed(&pts, p.is_closed(), xf, rgba, attr, pattern);
            }

            EntityKind::Spline(s) => {
                let pts = spline_points(s);
                self.push_transformed(&pts, false, xf, rgba, attr, pattern);
            }

            // A dimension's definition points show as dots whatever the
            // drawing's point symbol is.
            EntityKind::Point(p) => {
                let definition = e.layer.eq_ignore_ascii_case("Defpoints");
                let mode = if definition {
                    0
                } else {
                    self.doc.header.pdmode
                };
                self.point(p, mode, xf, rgba, attr);
            }

            EntityKind::Solid(s) | EntityKind::Trace(s) => {
                // SOLID and TRACE store their corners in Z order, so corners 3
                // and 4 are swapped relative to polygon winding.
                let c = &s.corners;
                let q = [
                    xf.apply(c[0].x, c[0].y),
                    xf.apply(c[1].x, c[1].y),
                    xf.apply(c[3].x, c[3].y),
                    xf.apply(c[2].x, c[2].y),
                ];
                self.scene.push_triangle(q[0], q[1], q[2], rgba, attr);
                self.scene.push_triangle(q[0], q[2], q[3], rgba, attr);
            }

            EntityKind::Face3D(f) => {
                let c = &f.corners;
                let q = [
                    xf.apply(c[0].x, c[0].y),
                    xf.apply(c[1].x, c[1].y),
                    xf.apply(c[2].x, c[2].y),
                    xf.apply(c[3].x, c[3].y),
                ];
                // 3DFACE is an outline in a 2D view, not a filled region,
                // without the edges its flags hide.
                if f.invisible_edges & 0x0F == 0 {
                    self.push_path(&q, true, rgba, attr, pattern);
                } else {
                    for i in 0..4 {
                        if f.invisible_edges & (1 << i) == 0 {
                            self.push_path(&[q[i], q[(i + 1) % 4]], false, rgba, attr, pattern);
                        }
                    }
                }
            }

            // Meshes in plan: their edges.
            EntityKind::Mesh(m) => {
                let mut seen = HashSet::new();
                for f in &m.faces {
                    for (k, &a) in f.iter().enumerate() {
                        let b = f[(k + 1) % f.len()];
                        if !seen.insert((a.min(b), a.max(b))) {
                            continue;
                        }
                        let (pa, pb) = (m.vertices[a as usize], m.vertices[b as usize]);
                        self.push_transformed(
                            &[[pa.x, pa.y], [pb.x, pb.y]],
                            false,
                            xf,
                            rgba,
                            attr,
                            pattern,
                        );
                    }
                }
            }
            EntityKind::Tolerance(t) => self.tolerance(t, ctx, rgba, attr),
            EntityKind::Polyline(p) if p.kind() == PolylineKind::PolygonMesh => {
                for edge in polygon_mesh_edges(p) {
                    self.push_transformed(&edge, false, xf, rgba, attr, pattern);
                }
            }
            EntityKind::Polyline(p) if p.kind() == PolylineKind::PolyfaceMesh => {
                for edge in polyface_edges(p) {
                    self.push_transformed(&edge, false, xf, rgba, attr, pattern);
                }
            }

            EntityKind::MLine(m) => {
                // Each style element is its own parallel run, offset from the
                // vertex along that vertex's miter direction.
                let elements = m
                    .vertices
                    .iter()
                    .map(|v| v.elements.len())
                    .max()
                    .unwrap_or(0);
                if elements == 0 {
                    // No element data: fall back to the spine.
                    let pts: Vec<[f64; 2]> = m
                        .vertices
                        .iter()
                        .map(|v| [v.position.x, v.position.y])
                        .collect();
                    self.push_transformed(&pts, m.is_closed(), xf, rgba, attr, pattern);
                } else {
                    for e in 0..elements {
                        let pts: Vec<[f64; 2]> = m
                            .vertices
                            .iter()
                            .map(|v| {
                                let off = v
                                    .elements
                                    .get(e)
                                    .and_then(|s| s.parameters.first().copied())
                                    .unwrap_or(0.0)
                                    * m.scale;
                                [
                                    v.position.x + v.miter.x * off,
                                    v.position.y + v.miter.y * off,
                                ]
                            })
                            .collect();
                        self.push_transformed(&pts, m.is_closed(), xf, rgba, attr, pattern);
                    }
                }
            }

            EntityKind::Helix(h) => {
                // A helix carries its own spline; in plan view that is the
                // projected spiral.
                let pts = if !h.spline.control_points.is_empty() {
                    let ctrl: Vec<[f64; 2]> =
                        h.spline.control_points.iter().map(|p| [p.x, p.y]).collect();
                    curves::flatten_spline(
                        h.spline.degree.max(0) as usize,
                        &h.spline.knots,
                        &ctrl,
                        &h.spline.weights,
                        h.spline.is_closed(),
                    )
                } else {
                    // Rebuild it parametrically when the spline is absent.
                    helix_points(h)
                };
                self.push_transformed(&pts, false, xf, rgba, attr, pattern);
            }

            EntityKind::Hatch(h) => self.hatch(h, ctx, rgba, attr),

            EntityKind::Insert(ins) => self.insert(ins, ctx, lid, rgba, contrast, lw, lt),

            EntityKind::Dimension(d)
                if d.block_name.is_empty() || self.block(&d.block_name).is_none() =>
            {
                self.dimension(d, ctx, rgba, attr);
            }

            EntityKind::Dimension(d) => {
                // AutoCAD bakes dimension graphics into an anonymous block.
                // Render that instead of reimplementing the dimension engine.
                let base = d;
                let child = Affine::new(
                    base.insertion_point.x,
                    base.insertion_point.y,
                    if base.insertion_scale.x != 0.0 {
                        base.insertion_scale.x
                    } else {
                        1.0
                    },
                    if base.insertion_scale.y != 0.0 {
                        base.insertion_scale.y
                    } else {
                        1.0
                    },
                    base.insertion_rotation,
                );
                self.expand_block(
                    &base.block_name,
                    &ctx.xf.mul(&child),
                    lid,
                    rgba,
                    contrast,
                    lw,
                    lt,
                    ctx.lt_scale,
                    ctx.depth,
                );
            }

            EntityKind::Text(t) => self.text(t, ctx, rgba, attr),

            // A multiline attribute (2018 on) is an MTEXT.
            EntityKind::Attribute(a) => match &a.mtext {
                Some(m) => self.mtext(m, ctx, rgba, attr),
                None => self.attribute_text(&a.text, ctx, rgba, attr),
            },

            EntityKind::MText(m) => self.mtext(m, ctx, rgba, attr),

            // An ATTDEF that is not yet part of a block shows its tag.
            EntityKind::AttributeDefinition(a) if ctx.depth == 0 && !a.is_invisible() => {
                let mut tag = a.text.clone();
                tag.value = a.tag.clone();
                self.attribute_text(&tag, ctx, rgba, attr);
            }

            // In a block, an ordinary ATTDEF is the template for an ATTRIB
            // carried by the insert, so drawing it too would double the text.
            // A *constant* attribute has no ATTRIB: the definition is the only
            // copy, and AutoCAD draws it, unless it is invisible too.
            EntityKind::AttributeDefinition(a) if a.is_constant() && !a.is_invisible() => {
                match &a.mtext {
                    Some(m) => self.mtext(m, ctx, rgba, attr),
                    None => self.attribute_text(&a.text, ctx, rgba, attr),
                }
            }
            EntityKind::AttributeDefinition(_) => {}

            // Unbounded geometry cannot be tessellated before the drawing's
            // own extents are known, so it is held back and clipped to them
            // once the rest of the walk is done.
            EntityKind::Ray(r) => self.pending_infinite.push(InfiniteLine {
                base: xf.apply(r.base.x, r.base.y),
                dir: [
                    xf.a * r.direction.x + xf.c * r.direction.y,
                    xf.b * r.direction.x + xf.d * r.direction.y,
                ],
                both_ways: false,
                rgba,
                attr,
            }),
            EntityKind::XLine(l) => self.pending_infinite.push(InfiniteLine {
                base: xf.apply(l.base.x, l.base.y),
                dir: [
                    xf.a * l.direction.x + xf.c * l.direction.y,
                    xf.b * l.direction.x + xf.d * l.direction.y,
                ],
                both_ways: true,
                rgba,
                attr,
            }),

            // A WIPEOUT blanks everything beneath it. Its boundary is given in
            // image pixel coordinates along the u and v vectors, from the top
            // left with y down, of a 1 by 1 image.
            EntityKind::Wipeout(w) => {
                let to_world = |p: [f64; 2]| {
                    let (a, b) = (p[0] + 0.5, 0.5 - p[1]);
                    let x = w.insertion.x + w.u_vector.x * a + w.v_vector.x * b;
                    let y = w.insertion.y + w.u_vector.y * a + w.v_vector.y * b;
                    xf.apply(x, y)
                };
                let v = &w.clip_vertices;
                let poly: Vec<[f64; 2]> = if v.len() == 2 {
                    // Two vertices means opposite corners of a rectangle.
                    let (a, b) = (v[0], v[1]);
                    vec![[a.x, a.y], [b.x, a.y], [b.x, b.y], [a.x, b.y]]
                } else {
                    v.iter().map(|p| [p.x, p.y]).collect()
                };
                if poly.len() >= 3 {
                    let world: Vec<[f64; 2]> = poly.into_iter().map(to_world).collect();
                    let masked = pack_attr(lid, lw, FILL_FLAG_BACKGROUND);
                    for t in fill::fill_even_odd(&[world]).chunks(3) {
                        if t.len() == 3 {
                            self.scene.push_triangle(t[0], t[1], t[2], rgba, masked);
                        }
                    }
                }
            }

            // A TABLE draws through an anonymous block, the same trick
            // dimensions use.
            EntityKind::Table(t) => {
                let child = Affine::new(
                    t.insertion.x,
                    t.insertion.y,
                    1.0,
                    1.0,
                    t.horizontal_direction.y.atan2(t.horizontal_direction.x),
                );
                self.expand_block(
                    &t.block_name,
                    &ctx.xf.mul(&child),
                    lid,
                    rgba,
                    contrast,
                    lw,
                    lt,
                    ctx.lt_scale,
                    ctx.depth,
                );
            }

            EntityKind::MultiLeader(m) => self.multi_leader(m, ctx, rgba, attr),

            // The pre-2007 LEADER: a path, an optional arrowhead, and an
            // annotation that is a separate entity drawn on its own.
            EntityKind::Leader(l) => {
                let pts: Vec<[f64; 2]> = l.vertices.iter().map(|v| [v.x, v.y]).collect();
                if pts.len() < 2 {
                    return;
                }
                // Group 72: 1 is a spline path.
                if l.path_type == 1 {
                    let curve = curves::fit_spline(&pts, None, None, false);
                    self.push_transformed(&curve, false, xf, rgba, attr, pattern);
                } else {
                    self.push_transformed(&pts, false, xf, rgba, attr, pattern);
                }

                if l.arrowhead {
                    // At the first vertex, pointing back along the first
                    // segment, the dimension style's arrow size (DIMASZ
                    // times DIMSCALE) long, in its leader arrow (DIMLDRBLK).
                    let size = self.arrow_size(&l.style);
                    let block = self
                        .doc
                        .dim_styles
                        .iter()
                        .find(|s| s.name.eq_ignore_ascii_case(&l.style))
                        .map_or(Handle::NULL, |s| s.dimldrblk);
                    self.arrowhead(block, pts[0], pts[1], size, ctx, rgba, attr);
                }
            }

            // The three that reference a file this viewer was never given. All
            // that can be drawn is the frame, which is what AutoCAD shows for
            // an image it cannot load, and the count so the host can say so.
            EntityKind::Image(img) => {
                let file = self
                    .doc
                    .image_defs
                    .iter()
                    .find(|d| d.handle == img.image_def);
                self.warnings
                    .external(file.map_or("", |d| d.file_name.as_str()));
                let u = [img.u_vector.x, img.u_vector.y];
                let v = [img.v_vector.x, img.v_vector.y];
                let o = [img.insertion.x, img.insertion.y];
                let (w, h) = (img.size.x, img.size.y);
                let corner = |a: f64, b: f64| {
                    [
                        o[0] + u[0] * a * w + v[0] * b * h,
                        o[1] + u[1] * a * w + v[1] * b * h,
                    ]
                };
                let mut frame = vec![
                    corner(0.0, 0.0),
                    corner(1.0, 0.0),
                    corner(1.0, 1.0),
                    corner(0.0, 1.0),
                ];
                // A crop shows only its boundary. Its pixels count from the
                // top left, y down, and the first pixel is centred on 0.
                let v = &img.clip_vertices;
                if img.clipping && !img.clip_inverted && v.len() >= 2 && w > 0.0 && h > 0.0 {
                    let at = |p: [f64; 2]| corner((p[0] + 0.5) / w, 1.0 - (p[1] + 0.5) / h);
                    // Two vertices are opposite corners of a rectangle.
                    let mut poly: Vec<[f64; 2]> = if v.len() == 2 {
                        let (a, b) = (v[0], v[1]);
                        vec![[a.x, a.y], [b.x, a.y], [b.x, b.y], [a.x, b.y]]
                    } else {
                        v.iter().map(|p| [p.x, p.y]).collect()
                    };
                    // A path may repeat its first point to close; the frame
                    // closes itself.
                    if poly.len() > 3 && poly.first() == poly.last() {
                        poly.pop();
                    }
                    frame = poly.into_iter().map(at).collect();
                }
                self.push_transformed(&frame, true, xf, rgba, attr, pattern);
                if let Some(d) = file {
                    let at = Ctx { xf: *xf, ..*ctx };
                    self.image_name(&d.file_name, &frame, u, &at, rgba, attr);
                }
            }

            EntityKind::Underlay(u) => {
                let file = self
                    .doc
                    .underlay_defs
                    .iter()
                    .find(|d| d.handle == u.definition);
                self.warnings
                    .external(file.map_or("", |d| d.file_name.as_str()));
                if u.clip_vertices.len() >= 2 {
                    let pts: Vec<[f64; 2]> = u.clip_vertices.iter().map(|p| [p.x, p.y]).collect();
                    // Two points are the corners of a rectangle, more are a path.
                    let frame = if pts.len() == 2 {
                        vec![
                            pts[0],
                            [pts[1][0], pts[0][1]],
                            pts[1],
                            [pts[0][0], pts[1][1]],
                        ]
                    } else {
                        pts
                    };
                    let placed = Affine::new(
                        u.insertion.x,
                        u.insertion.y,
                        if u.scale.x != 0.0 { u.scale.x } else { 1.0 },
                        if u.scale.y != 0.0 { u.scale.y } else { 1.0 },
                        u.rotation,
                    );
                    self.push_transformed(&frame, true, &xf.mul(&placed), rgba, attr, pattern);
                }
            }

            EntityKind::Ole2Frame(o) => {
                self.warnings.external("");
                let (a, b) = (o.upper_left, o.lower_right);
                let frame = [[a.x, a.y], [b.x, a.y], [b.x, b.y], [a.x, b.y]];
                self.push_transformed(&frame, true, xf, rgba, attr, pattern);
            }

            // A viewport is structural, not drawable in model space.
            EntityKind::Viewport(_) => {}

            // A custom entity draws what its application saved with it.
            EntityKind::Unknown(u) if u.graphics.as_ref().is_some_and(|g| g.draws()) => {
                if let Some(g) = &u.graphics {
                    let pieces = Ctx {
                        depth: ctx.depth + 1,
                        ..*ctx
                    };
                    self.proxy(g, e, &pieces);
                }
            }
            EntityKind::Unknown(u) if u.is_custom() => {
                self.warnings.proxy_without_graphics =
                    self.warnings.proxy_without_graphics.saturating_add(1);
            }

            // SHAPE (a glyph of an SHX file, which cannot be shipped) and
            // every other type the model does not hold.
            EntityKind::Polyline(_) => self.warnings.not_drawn("POLYLINE"),
            EntityKind::Shape(_) => self.warnings.not_drawn("SHAPE"),
            EntityKind::Unknown(u) => self.warnings.not_drawn(&u.type_name),
        }
    }

    /// Proxy graphics, as the pieces [`proxy::explode`] makes of them, in
    /// the custom entity's own context.
    fn proxy(&mut self, g: &crate::cad::ProxyGraphics, owner: &Entity, ctx: &Ctx) {
        for piece in proxy::explode(g, owner, self.doc) {
            if self.scene_full() {
                break;
            }
            match piece.fill {
                None => self.entity(&piece.entity, ctx),
                Some(loops) => {
                    let Some((lid, rgba, lw, flags)) = self.resolve(&piece.entity, ctx) else {
                        continue;
                    };
                    let attr = pack_attr(lid, lw, flags);
                    let world: Vec<Vec<[f64; 2]>> = loops
                        .iter()
                        .map(|l| l.iter().map(|p| ctx.xf.apply(p[0], p[1])).collect())
                        .collect();
                    for t in fill::fill_even_odd(&world).chunks(3) {
                        if let [a, b, c] = t {
                            self.scene.push_triangle(*a, *b, *c, rgba, attr);
                        }
                    }
                }
            }
        }
    }

    /// TEXT. Any alignment other than the default measures from the second
    /// alignment point rather than the insertion point.
    fn text(&mut self, t: &crate::cad::Text, ctx: &Ctx, rgba: u32, attr: u32) {
        let default_align = t.h_align == HAlign::Left && t.v_align == VAlign::Baseline;
        let anchor = if default_align {
            t.insertion
        } else {
            t.alignment_point.unwrap_or(t.insertion)
        };
        let value = self.style_text(&t.style, &t.value);

        // Aligned and Fit stretch the string between two points rather than
        // anchoring it at one, so they need its width. Aligned scales the
        // height with it; Fit keeps the height and squeezes the glyphs
        // instead.
        let stretched = matches!(t.h_align, HAlign::Aligned | HAlign::Fit);
        let face = self.style_face(&t.style);
        let width_factor = if t.width_factor > 0.0 {
            t.width_factor
        } else {
            1.0
        };
        if stretched && let Some(second) = t.alignment_point {
            let first = t.insertion;
            let span = (second.x - first.x).hypot(second.y - first.y);
            let natural = font::Metrics::for_face(face).measure(&value) * t.height * width_factor;
            if span > 1e-9 && natural > 1e-9 {
                let factor = span / natural;
                let fit = t.h_align == HAlign::Fit;
                let frame = text::generated_frame(
                    if fit { t.height } else { t.height * factor },
                    (second.y - first.y).atan2(second.x - first.x),
                    if fit {
                        width_factor * factor
                    } else {
                        width_factor
                    },
                    t.oblique,
                    t.generation,
                );
                self.push_text_run(
                    value,
                    first.x,
                    first.y,
                    frame,
                    text::HAlign::Left,
                    text::VAlign::Baseline,
                    ctx,
                    rgba,
                    attr,
                    face,
                );
                return;
            }
        }

        self.push_text_run(
            value,
            anchor.x,
            anchor.y,
            text::generated_frame(
                t.height,
                t.rotation,
                t.width_factor,
                t.oblique,
                t.generation,
            ),
            h_align_of(t.h_align),
            v_align_of(t.v_align),
            ctx,
            rgba,
            attr,
            face,
        );
    }

    /// The text of an ATTRIB, or of a constant ATTDEF: anchored like TEXT,
    /// without its Aligned and Fit stretching.
    fn attribute_text(&mut self, t: &crate::cad::Text, ctx: &Ctx, rgba: u32, attr: u32) {
        let default_align = t.h_align == HAlign::Left && t.v_align == VAlign::Baseline;
        let anchor = if default_align {
            t.insertion
        } else {
            t.alignment_point.unwrap_or(t.insertion)
        };
        let face = self.style_face(&t.style);
        self.push_text_run(
            self.style_text(&t.style, &t.value),
            anchor.x,
            anchor.y,
            text::generated_frame(
                t.height,
                t.rotation,
                t.width_factor,
                t.oblique,
                t.generation,
            ),
            h_align_of(t.h_align),
            v_align_of(t.v_align),
            ctx,
            rgba,
            attr,
            face,
        );
    }

    /// Record a text run, carrying the block transform into its placement.
    ///
    /// A run on a stroke face is drawn here as geometry rather than handed to
    /// the host, which is what lets the drawing's lineweight decide how thick
    /// its letters are.
    #[allow(clippy::too_many_arguments)]
    fn push_text_run(
        &mut self,
        value: String,
        x: f64,
        y: f64,
        (u, v): ([f64; 2], [f64; 2]),
        h_align: text::HAlign,
        v_align: text::VAlign,
        ctx: &Ctx,
        rgba: u32,
        attr: u32,
        face: font::Face,
    ) {
        if value.trim().is_empty() {
            return;
        }
        // The stroke font has no CJK and few symbols: a run with characters
        // it lacks goes to an outline face, which the browser completes from
        // the system's fonts where the bundle has none.
        let stroke = super::stroke_font::newstroke();
        let face = if matches!(face, font::Face::Stroke(_))
            && value
                .chars()
                .any(|c| !c.is_whitespace() && stroke.glyph(c).is_none())
        {
            font::Face::default()
        } else {
            face
        };
        let p = ctx.xf.apply(x, y);
        // Blocks rotate, scale and mirror their contents, so the text
        // follows, its frame with them.
        let xf = &ctx.xf;
        let linear = |w: [f64; 2]| [xf.a * w[0] + xf.c * w[1], xf.b * w[0] + xf.d * w[1]];
        self.warnings.text_runs = self.warnings.text_runs.saturating_add(1);
        let run = text::TextRun {
            x: p[0],
            y: p[1],
            u: linear(u),
            v: linear(v),
            rgba,
            attr,
            h_align,
            v_align,
            text: value,
            face,
            order: self.scene.order,
            clip: 0,
        };
        match face {
            font::Face::Stroke(_) => self.push_stroke_run(run),
            font::Face::TrueType(_) => self.scene.push_text(run),
        }
    }

    /// A stroke-font run: drawn as lines, and kept for the page to search.
    fn push_stroke_run(&mut self, run: text::TextRun) {
        self.push_stroke_text(&run);
        if run.height() > 0.0 {
            self.scene.push_search_text(run);
        }
    }

    /// Draw a run with the bundled stroke font, as geometry.
    ///
    /// This repeats the placement the host does for an outline run (anchor,
    /// width factor, oblique slant, rotation) because a stroke run never
    /// reaches the host to have it done there. The payoff is that every
    /// attribute already on the run applies for free: lineweight, colour, draw
    /// order, layer visibility and viewport clipping all come from `attr`.
    fn push_stroke_text(&mut self, run: &text::TextRun) {
        let stroke = super::stroke_font::newstroke();
        if !(run.height() > 0.0) {
            return;
        }
        // Everything is in cap heights until the frame places it. The advances
        // are those of the font the run stands in for.
        let metrics = font::Metrics::for_face(run.face);
        let width = metrics.measure(&run.text);

        // Aligned and Fit arrive stretched and left-aligned (`text`); here
        // they centre, as the host's path does.
        let dx = match run.h_align {
            text::HAlign::Center
            | text::HAlign::Middle
            | text::HAlign::Aligned
            | text::HAlign::Fit => -width / 2.0,
            text::HAlign::Right => -width,
            text::HAlign::Left => 0.0,
        };
        let dy = text::baseline_offset(run.h_align, run.v_align, run.face);
        let at = |a: f64, b: f64| {
            [
                run.x + a * run.u[0] + b * run.v[0],
                run.y + a * run.u[1] + b * run.v[1],
            ]
        };

        let mut pen = dx;
        let mut points: Vec<[f64; 2]> = Vec::new();
        self.warnings.stroke_glyphs = self
            .warnings
            .stroke_glyphs
            .saturating_add(u32::try_from(run.text.chars().count()).unwrap_or(u32::MAX));
        for c in run.text.chars() {
            let advance = metrics.advance(c);
            // A character the font lacks draws its "?" rather than a hole.
            if let Some(glyph) = stroke.glyph(c).or_else(|| stroke.glyph('?')) {
                // The glyph is widened or narrowed to its advance, as far as
                // it keeps its look, and centred in what is left.
                let own = f64::from(glyph.advance());
                let (least, most) = GLYPH_STRETCH;
                let stretch = if own > 0.0 {
                    (advance / own).clamp(least, most)
                } else {
                    1.0
                };
                let left = pen + (advance - own * stretch) / 2.0;
                for polyline in glyph.polylines() {
                    points.clear();
                    for p in polyline.points() {
                        points.push(at(left + f64::from(p[0]) * stretch, dy + f64::from(p[1])));
                    }
                    self.scene.push_polyline(&points, false, run.rgba, run.attr);
                }
            }
            pen += advance;
        }
    }

    /// An LWPOLYLINE or 2D POLYLINE: a line through its bulges, or, where its
    /// segments have width, the band they fill (outlined under `$FILLMODE`
    /// 0). The band is in object coordinates and transformed corner by
    /// corner, so a scaled block widens it too.
    ///
    /// A dashed one carries whether its linetype runs on across its vertices
    /// (group 70 bit 128, PLINEGEN); without it each segment starts its
    /// pattern afresh, as AutoCAD draws it.
    fn polyline(
        &mut self,
        verts: &[WideVertex],
        closed: bool,
        xf: &Affine,
        rgba: u32,
        attr: u32,
        dashes: Option<(&Pattern, bool)>,
    ) {
        let pattern = dashes.map(|(p, _)| p);
        if !verts
            .iter()
            .any(|v| v.start_width > 0.0 || v.end_width > 0.0)
        {
            let pts: Vec<([f64; 2], f64)> = verts.iter().map(|v| (v.p, v.bulge)).collect();
            if pattern.is_none()
                && pts.iter().any(|p| p.1 != 0.0)
                && self.push_bulged(&pts, closed, xf, rgba, attr)
            {
                return;
            }
            if let Some((p, false)) = dashes {
                let segments = if closed {
                    pts.len()
                } else {
                    pts.len().saturating_sub(1)
                };
                for i in 0..segments {
                    let piece = expand_bulges(&[pts[i], pts[(i + 1) % pts.len()]], false);
                    self.push_transformed(&piece, false, xf, rgba, attr, Some(p));
                }
                return;
            }
            let flat = expand_bulges(&pts, closed);
            self.push_transformed(&flat, closed, xf, rgba, attr, pattern);
            return;
        }
        let band = wide::band(verts, closed);
        for run in &band.thin {
            self.push_transformed(run, false, xf, rgba, attr, pattern);
        }
        if self.doc.header.fillmode {
            for [a, b, c] in &band.triangles {
                self.scene.push_triangle(
                    xf.apply(a[0], a[1]),
                    xf.apply(b[0], b[1]),
                    xf.apply(c[0], c[1]),
                    rgba,
                    attr,
                );
            }
        } else {
            for outline in &band.outlines {
                self.push_transformed(outline, true, xf, rgba, attr, None);
            }
        }
    }

    /// A circular arc in object coordinates (centre, radius, start angle,
    /// signed sweep): arc strokes, exact at any zoom, when nothing dashes it
    /// and the transform keeps circles round; else its flattened points.
    #[allow(clippy::too_many_arguments)]
    fn push_curve(
        &mut self,
        cx: f64,
        cy: f64,
        r: f64,
        start: f64,
        sweep: f64,
        xf: &Affine,
        rgba: u32,
        attr: u32,
        pattern: Option<&Pattern>,
    ) {
        if pattern.is_none()
            && let Some((scale, turn, mirrored)) = similarity(xf)
        {
            let c = xf.apply(cx, cy);
            let (start, sweep) = if mirrored {
                (turn - start, -sweep)
            } else {
                (start + turn, sweep)
            };
            self.scene
                .push_arc(c[0], c[1], r * scale, start, sweep, rgba, attr);
            return;
        }
        let pts = curves::arc_points(cx, cy, r, start, sweep);
        self.push_transformed(&pts, false, xf, rgba, attr, pattern);
    }

    /// A polyline's straight and bulged segments, the bulged ones as arc
    /// strokes, under a transform that keeps circles round; false, drawing
    /// nothing, under any other.
    fn push_bulged(
        &mut self,
        pts: &[([f64; 2], f64)],
        closed: bool,
        xf: &Affine,
        rgba: u32,
        attr: u32,
    ) -> bool {
        let Some((_, _, mirrored)) = similarity(xf) else {
            return false;
        };
        let n = pts.len();
        let segments = if closed { n } else { n.saturating_sub(1) };
        for i in 0..segments {
            let ((a, bulge), (b, _)) = (pts[i], pts[(i + 1) % n]);
            let (wa, wb) = (xf.apply(a[0], a[1]), xf.apply(b[0], b[1]));
            let bulge = if mirrored { -bulge } else { bulge };
            if bulge == 0.0 || !bulge.is_finite() {
                self.scene
                    .push_stroke(wa[0], wa[1], wb[0], wb[1], rgba, attr);
            } else if let Some((cx, cy, r, start, sweep)) = curves::bulge_arc(wa, wb, bulge) {
                self.scene.push_arc(cx, cy, r, start, sweep, rgba, attr);
            }
        }
        true
    }

    fn push_transformed(
        &mut self,
        pts: &[[f64; 2]],
        closed: bool,
        xf: &Affine,
        rgba: u32,
        attr: u32,
        pattern: Option<&Pattern>,
    ) {
        if pts.len() < 2 {
            return;
        }
        let t: Vec<[f64; 2]> = pts.iter().map(|p| xf.apply(p[0], p[1])).collect();
        self.push_path(&t, closed, rgba, attr, pattern);
    }

    /// Emit a world-space path, dashed if the entity's linetype calls for it.
    fn push_path(
        &mut self,
        pts: &[[f64; 2]],
        closed: bool,
        rgba: u32,
        attr: u32,
        pattern: Option<&Pattern>,
    ) {
        if let Some(p) = pattern {
            // None means the pattern was too fine to be worth resolving, so
            // fall through to a solid line rather than emit millions of dashes.
            if let Some(segments) = dash_polyline(pts, closed, p) {
                // Each opaque dash takes its own place in the draw order. The
                // viewer's depth test keeps one stroke a pixel at one place,
                // so dashes under a pixel apart would fade to nearly nothing
                // instead of adding up to a line. Translucent ones must not
                // add up.
                let opaque = rgba >> 24 == 0xff;
                let mut end = None;
                for seg in segments {
                    let next_dash = end.replace(seg[1]).is_some_and(|e| e != seg[0]);
                    if opaque && next_dash && self.scene.order < MAX_DASH_ORDER {
                        self.scene.order += 1;
                    }
                    self.scene
                        .push_stroke(seg[0][0], seg[0][1], seg[1][0], seg[1][1], rgba, attr);
                }
                self.push_line_labels(pts, closed, p, rgba, attr);
                return;
            }
        }
        self.scene.push_polyline(pts, closed, rgba, attr);
    }

    /// Stamp a complex linetype's text and shapes along a path it has just
    /// dashed.
    fn push_line_labels(
        &mut self,
        pts: &[[f64; 2]],
        closed: bool,
        pattern: &Pattern,
        rgba: u32,
        attr: u32,
    ) {
        if pattern.labels.is_empty() {
            return;
        }
        for place in linetype::dash_labels(pts, closed, pattern) {
            let label = &pattern.labels[place.label];
            match &label.mark {
                linetype::Mark::Text { text, face } => {
                    let (u, v) = text::frame(label.height, place.angle, 1.0, 0.0);
                    let run = text::TextRun {
                        x: place.x,
                        y: place.y,
                        u,
                        v,
                        rgba,
                        attr,
                        h_align: text::HAlign::Left,
                        v_align: text::VAlign::Baseline,
                        text: text.clone(),
                        face: *face,
                        order: self.scene.order,
                        clip: 0,
                    };
                    self.warnings.text_runs = self.warnings.text_runs.saturating_add(1);
                    match face {
                        font::Face::Stroke(_) => self.push_stroke_run(run),
                        font::Face::TrueType(_) => self.scene.push_text(run),
                    }
                }
                linetype::Mark::Shape(parts) => {
                    let (sin, cos) = place.angle.sin_cos();
                    let k = label.height;
                    let at = |p: [f64; 2]| {
                        [
                            place.x + k * (p[0] * cos - p[1] * sin),
                            place.y + k * (p[0] * sin + p[1] * cos),
                        ]
                    };
                    for part in *parts {
                        match part {
                            linetype::ShapePart::Line(ps) => {
                                for &[p, q] in ps.array_windows() {
                                    let (a, b) = (at(p), at(q));
                                    self.scene.push_stroke(a[0], a[1], b[0], b[1], rgba, attr);
                                }
                            }
                            linetype::ShapePart::Arc(c, r, start, sweep) => {
                                let c = at(*c);
                                self.scene.push_arc(
                                    c[0],
                                    c[1],
                                    r * k,
                                    start + place.angle,
                                    *sweep,
                                    rgba,
                                    attr,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    /// An arrowhead `size` long at `tip`, pointing away from `from`: the
    /// arrow block `block` names, drawn from the drawing's block of that
    /// name when it has one (AutoCAD saves `_Open` and the like there), else
    /// the built-in shape of that name, else the closed filled default.
    #[allow(clippy::too_many_arguments)]
    fn arrowhead(
        &mut self,
        block: Handle,
        tip: [f64; 2],
        from: [f64; 2],
        size: f64,
        ctx: &Ctx,
        rgba: u32,
        attr: u32,
    ) {
        let d = [tip[0] - from[0], tip[1] - from[1]];
        if !(size > 0.0) || !(d[0].hypot(d[1]) > 1e-9) {
            return;
        }
        let angle = d[1].atan2(d[0]);
        let place = ctx.xf.mul(&Affine::new(tip[0], tip[1], size, size, angle));
        let name = (!block.is_null())
            .then(|| self.doc.blocks.iter().find(|b| b.record == block))
            .flatten();
        if let Some(b) = name.filter(|b| !b.entities.is_empty()) {
            let (lid, lw) = (attr as u16, (attr >> 16) as u8);
            let contrast = (attr >> 24) as u8 & FLAG_CONTRAST != 0;
            let name = b.name.clone();
            self.expand_block(
                &name,
                &place,
                lid,
                rgba,
                contrast,
                lw,
                0,
                ctx.lt_scale,
                ctx.depth,
            );
            return;
        }
        let kind = name.map_or(String::new(), |b| b.name.to_ascii_uppercase());
        let shape = arrow_shape(&kind);
        let world = |p: &[f64; 2]| place.apply(p[0], p[1]);
        for t in shape.filled.chunks(3) {
            if let [a, b, c] = t {
                self.scene
                    .push_triangle(world(a), world(b), world(c), rgba, attr);
            }
        }
        for line in shape.lines {
            let pts: Vec<[f64; 2]> = line.iter().map(world).collect();
            self.scene.push_polyline(&pts, false, rgba, attr);
        }
    }

    /// A dimension saved without its block, drawn from its definition points
    /// and its style (`dimension.rs`). A style the drawing does not have
    /// falls back to the header's variables.
    fn dimension(&mut self, d: &crate::cad::Dimension, ctx: &Ctx, rgba: u32, attr: u32) {
        let h = &self.doc.header;
        let style = self
            .doc
            .dim_styles
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(&d.style))
            .cloned()
            .unwrap_or_else(|| crate::cad::DimStyle {
                dimscale: h.dimscale,
                dimasz: h.dimasz,
                dimtxt: h.dimtxt,
                dimgap: h.dimgap,
                ..crate::cad::DimStyle::default()
            });
        let text_style = self
            .doc
            .text_styles
            .iter()
            .find(|ts| ts.handle == style.dimtxsty && !style.dimtxsty.is_null())
            .map(|ts| ts.name.clone())
            .unwrap_or_default();
        let face = self.style_face(&text_style);
        let metrics = font::Metrics::for_face(face);
        let s = dimension::Style::new(&style);
        let measure = |t: &str| metrics.measure(&text::decode_special(t));
        let Some(g) = dimension::graphics(d, &s, &measure) else {
            return;
        };
        for [a, b] in &g.lines {
            let (a, b) = (ctx.xf.apply(a[0], a[1]), ctx.xf.apply(b[0], b[1]));
            self.scene.push_stroke(a[0], a[1], b[0], b[1], rgba, attr);
        }
        for (c, r, start, sweep) in &g.arcs {
            self.push_curve(c[0], c[1], *r, *start, *sweep, &ctx.xf, rgba, attr, None);
        }
        for (tip, from) in &g.arrows {
            self.arrowhead(style.dimblk, *tip, *from, s.asz, ctx, rgba, attr);
        }
        if let Some(label) = g.label {
            let content = crate::cad::MText {
                insertion: crate::cad::Vec3::new(label.at[0], label.at[1], 0.0),
                height: s.txt,
                attachment: 5,
                style: text_style,
                rotation: label.rotation,
                text: label.text,
                ..crate::cad::MText::default()
            };
            self.mtext(&content, ctx, rgba, attr);
        }
    }

    /// A TOLERANCE's feature control frame: a row per `^J`, a box per
    /// `%%v`, each its text and the style's gap around it, the GD&T codes as
    /// the symbols they stand for; hung from the middle of the first row's
    /// left side, along its direction.
    fn tolerance(&mut self, t: &crate::cad::Tolerance, ctx: &Ctx, rgba: u32, attr: u32) {
        let style = self
            .doc
            .dim_styles
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(&t.dimstyle));
        let header = &self.doc.header;
        let (txt, gap, scale) = match style {
            Some(s) => (s.dimtxt, s.dimgap, s.dimscale),
            None => (header.dimtxt, header.dimgap, header.dimscale),
        };
        let scale = if scale > 0.0 && scale.is_finite() {
            scale
        } else {
            1.0
        };
        let height = if txt > 0.0 { txt * scale } else { 0.18 };
        let gap = gap.abs() * scale;
        let face = style
            .and_then(|s| {
                self.doc
                    .text_styles
                    .iter()
                    .find(|ts| ts.handle == s.dimtxsty && !s.dimtxsty.is_null())
            })
            .map_or(font::Face::Stroke(font::ShapeFont::Other), |ts| {
                self.style_face(&ts.name)
            });
        let metrics = font::Metrics::for_face(face);
        let rotation = t.x_direction.y.atan2(t.x_direction.x);
        let (sin_r, cos_r) = rotation.sin_cos();
        let at = |a: f64, b: f64| {
            ctx.xf.apply(
                t.insertion.x + a * cos_r - b * sin_r,
                t.insertion.y + a * sin_r + b * cos_r,
            )
        };
        let row_height = height + 2.0 * gap;
        for (r, row) in t.text.split("^J").enumerate() {
            // The first row's middle is on the insertion point.
            let top = row_height / 2.0 - r as f64 * row_height;
            let mut left = 0.0;
            for cell in row.split("%%v") {
                let shown = text::decode_special(&gdt_codes(cell));
                if shown.is_empty() {
                    continue;
                }
                let width = metrics.measure(&shown) * height + 2.0 * gap;
                let corners = [
                    (left, top),
                    (left + width, top),
                    (left + width, top - row_height),
                    (left, top - row_height),
                ]
                .map(|(a, b)| at(a, b));
                self.scene.push_polyline(&corners, true, rgba, attr);
                let (x, y) = (
                    t.insertion.x + (left + gap) * cos_r - (top - gap - height) * sin_r,
                    t.insertion.y + (left + gap) * sin_r + (top - gap - height) * cos_r,
                );
                let frame = text::frame(height, rotation, 1.0, 0.0);
                let (l, b) = (text::HAlign::Left, text::VAlign::Baseline);
                self.push_text_run(shown, x, y, frame, l, b, ctx, rgba, attr, face);
                left += width;
            }
        }
    }

    /// A missing image's file name, inside its frame and sized to it, so
    /// that it never reaches past what the frame already covers.
    fn image_name(
        &mut self,
        path: &str,
        frame: &[[f64; 2]],
        u: [f64; 2],
        ctx: &Ctx,
        rgba: u32,
        attr: u32,
    ) {
        let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
        // No file system takes a longer name, and every image of a definition
        // would hold its own copy.
        if name.len() > 255 {
            return;
        }
        // The frame in the image's own axes.
        let length = u[0].hypot(u[1]);
        if !(length > 0.0 && length.is_finite()) {
            return;
        }
        let (cos, sin) = (u[0] / length, u[1] / length);
        let mut lo = [f64::INFINITY; 2];
        let mut hi = [f64::NEG_INFINITY; 2];
        for p in frame {
            let q = [p[0] * cos + p[1] * sin, p[1] * cos - p[0] * sin];
            for k in 0..2 {
                lo[k] = lo[k].min(q[k]);
                hi[k] = hi[k].max(q[k]);
            }
        }
        let face = self.style_face(&self.doc.header.textstyle);
        let measure = font::Metrics::for_face(face).measure(name);
        if !(measure > 0.0) {
            return;
        }
        let height = ((hi[1] - lo[1]) * 0.1).min((hi[0] - lo[0]) * 0.9 / measure);
        if !(height > 0.0 && height.is_finite()) {
            return;
        }
        let q = [lo[0] + (hi[0] - lo[0]) * 0.05, lo[1] + height * 0.5];
        self.push_text_run(
            name.to_string(),
            q[0] * cos - q[1] * sin,
            q[0] * sin + q[1] * cos,
            text::frame(height, sin.atan2(cos), 1.0, 0.0),
            text::HAlign::Left,
            text::VAlign::Baseline,
            ctx,
            rgba,
            attr,
            face,
        );
    }

    /// A POINT in the point symbol `mode`, as `$PDMODE` gives it: a dot (0),
    /// nothing (1), a plus (2), a cross (3), a tick up (4), and around it a
    /// circle (+32) or a square (+64), `$PDSIZE` across: units when above 0,
    /// else a share of the drawing's height (5% at 0, -n for n%), as AutoCAD
    /// takes the window's.
    fn point(&mut self, p: &crate::cad::Point, mode: i16, xf: &Affine, rgba: u32, attr: u32) {
        let h = &self.doc.header;
        let at = xf.apply(p.location.x, p.location.y);
        if mode & 7 == 0 {
            // A zero-length stroke, which the renderer draws as a round dot.
            self.scene
                .push_stroke(at[0], at[1], at[0], at[1], rgba, attr);
        }
        if mode & !(7 | 32 | 64) != 0 || matches!(mode & 7, 0 | 1) && mode & 96 == 0 {
            return;
        }
        let tall = h.extmax.y - h.extmin.y;
        let tall = if tall.is_finite() && tall > 0.0 {
            tall
        } else {
            20.0
        };
        let size = match h.pdsize {
            s if s > 0.0 => s,
            s if s < 0.0 => tall * -s / 100.0,
            _ => tall * 0.05,
        };
        let r = size / 2.0;
        let (sin_a, cos_a) = p.x_axis_angle.sin_cos();
        let local = |x: f64, y: f64| {
            xf.apply(
                p.location.x + x * cos_a - y * sin_a,
                p.location.y + x * sin_a + y * cos_a,
            )
        };
        let segments: &[[(f64, f64); 2]] = match mode & 7 {
            2 => &[[(-r, 0.0), (r, 0.0)], [(0.0, -r), (0.0, r)]],
            3 => &[[(-r, -r), (r, r)], [(-r, r), (r, -r)]],
            4 => &[[(0.0, 0.0), (0.0, r)]],
            _ => &[],
        };
        for [(x0, y0), (x1, y1)] in segments {
            let (a, b) = (local(*x0, *y0), local(*x1, *y1));
            self.scene.push_stroke(a[0], a[1], b[0], b[1], rgba, attr);
        }
        if mode & 32 != 0 {
            let ring: Vec<[f64; 2]> = curves::flatten_circle(0.0, 0.0, r)
                .into_iter()
                .map(|q| local(q[0], q[1]))
                .collect();
            self.scene.push_polyline(&ring, true, rgba, attr);
        }
        if mode & 64 != 0 {
            let square = [(-r, -r), (r, -r), (r, r), (-r, r)].map(|(x, y)| local(x, y));
            self.scene.push_polyline(&square, true, rgba, attr);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn insert(
        &mut self,
        ins: &crate::cad::Insert,
        ctx: &Ctx,
        lid: u16,
        rgba: u32,
        contrast: bool,
        lw: u8,
        lt: usize,
    ) {
        let sx = if ins.scale.x != 0.0 { ins.scale.x } else { 1.0 };
        let sy = if ins.scale.y != 0.0 { ins.scale.y } else { 1.0 };

        // MINSERT repeats the block on a grid; a plain insert yields one point.
        // Walked rather than collected (65535 by 65535 points on a damaged
        // file), and left as soon as the scene is full.
        let (sin_r, cos_r) = ins.rotation.sin_cos();
        let columns = ins.columns;
        let grid = (0..ins.rows).flat_map(|row| (0..columns).map(move |col| (row, col)));
        // A block with nothing in it adds nothing to the scene, so the scene
        // never fills: one placement says all there is to say about it.
        let empty = self
            .block(&ins.block_name)
            .is_none_or(|b| b.entities.is_empty());
        for (visited, (row, col)) in grid.enumerate() {
            if empty && visited > 0 {
                break;
            }
            if visited >= MAX_MINSERT_CELLS || self.scene_full() {
                self.warnings.scene_truncated = self.warnings.scene_truncated.saturating_add(1);
                break;
            }
            let (dx, dy) = (
                col as f64 * ins.column_spacing,
                row as f64 * ins.row_spacing,
            );
            let p = [
                ins.insertion.x + dx * cos_r - dy * sin_r,
                ins.insertion.y + dx * sin_r + dy * cos_r,
            ];
            let child = Affine::new(p[0], p[1], sx, sy, ins.rotation);
            let xf = ctx.xf.mul(&child);
            let mark = self.scene.mark();
            let infinite = self.pending_infinite.len();
            self.expand_block(
                &ins.block_name,
                &xf,
                lid,
                rgba,
                contrast,
                lw,
                lt,
                ctx.lt_scale,
                ctx.depth,
            );
            if let Some(outline) = self.xclip_outline(ins, &xf) {
                if let Some(shape) = ClipShape::polygon(outline.clone()) {
                    // The block's rays and xlines end at the boundary rather
                    // than at the drawing's extents.
                    let (min, max) = shape.bounds();
                    for line in self.pending_infinite.split_off(infinite) {
                        self.push_infinite(&line, min, max);
                    }
                    self.scene.clip_since(mark, &shape);
                }
                if self.doc.header.xclipframe != 0 {
                    let flags = if contrast { FLAG_CONTRAST } else { 0 };
                    let attr = pack_attr(lid, lw, flags);
                    self.push_path(&outline, true, rgba, attr, None);
                }
            }
        }

        // The insert's attributes (title-block fields, room tags) are not in
        // the block: each carries its own placement, in the insert's own
        // space, and takes the insert's properties where it says ByBlock.
        let attr_ctx = Ctx {
            xf: ctx.xf,
            layer: lid,
            rgba,
            contrast,
            lw,
            lt,
            lt_scale: ctx.lt_scale,
            depth: ctx.depth + 1,
        };
        for a in &ins.attributes {
            if let EntityKind::Attribute(at) = &a.kind
                && !at.is_invisible()
            {
                self.entity(a, &attr_ctx);
            }
        }
    }

    /// An insert's XCLIP boundary in world coordinates, when clipping is on:
    /// it is in block coordinates, so the block's base point comes off as
    /// for its entities. Two points are the corners of a rectangle.
    fn xclip_outline(&self, ins: &crate::cad::Insert, xf: &Affine) -> Option<Vec<[f64; 2]>> {
        let clip = ins.clip.as_ref().filter(|c| c.enabled)?;
        let base = self.block(&ins.block_name)?.base_point;
        let local: Vec<[f64; 2]> = match clip.boundary.as_slice() {
            [a, b] => {
                let (x0, x1) = (a.x.min(b.x), a.x.max(b.x));
                let (y0, y1) = (a.y.min(b.y), a.y.max(b.y));
                vec![[x0, y0], [x1, y0], [x1, y1], [x0, y1]]
            }
            ps if ps.len() >= 3 => ps.iter().map(|p| [p.x, p.y]).collect(),
            _ => return None,
        };
        Some(
            local
                .iter()
                .map(|p| xf.apply(p[0] - base.x, p[1] - base.y))
                .collect(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn expand_block(
        &mut self,
        block_name: &str,
        xf: &Affine,
        lid: u16,
        rgba: u32,
        contrast: bool,
        lw: u8,
        lt: usize,
        lt_scale: f64,
        depth: u32,
    ) {
        if block_name.is_empty() {
            return;
        }
        if depth >= MAX_BLOCK_DEPTH {
            self.warnings.depth_exceeded = self.warnings.depth_exceeded.saturating_add(1);
            return;
        }
        let key = normalize(block_name);
        if self.stack.contains(&key) {
            // Cyclic block reference in a damaged file.
            self.warnings.depth_exceeded = self.warnings.depth_exceeded.saturating_add(1);
            return;
        }

        let Some(block) = self.block(block_name) else {
            self.warnings.missing_blocks = self.warnings.missing_blocks.saturating_add(1);
            return;
        };

        // An xref's content is in another file, which this viewer was not
        // given: its path is drawn at the insertion point, as AutoCAD shows
        // an xref it cannot find.
        if block.is_xref() && block.entities.is_empty() {
            let file = if block.xref_path.is_empty() {
                &block.name
            } else {
                &block.xref_path
            };
            self.warnings.external(file);
            let at = Ctx {
                xf: *xf,
                layer: lid,
                rgba,
                contrast,
                lw,
                lt,
                lt_scale,
                depth,
            };
            let flags = if contrast { FLAG_CONTRAST } else { 0 };
            let face = self.style_face(&self.doc.header.textstyle);
            if !self.through_viewport {
                self.pending_labels.push(Label {
                    text: file.clone(),
                    ctx: at,
                    rgba,
                    attr: pack_attr(lid, lw, flags),
                    face,
                    order: self.scene.order,
                });
                return;
            }
            // Inside a viewport's window: the label is clipped with it.
            // $TEXTSIZE through the insert's scale is a label metres tall on
            // a sheet whose title block is a scaled xref: on a layout it is
            // held to a hundredth of the paper.
            let mut height = self.doc.header.textsize;
            if let Some(p) = self.sheet.paper {
                let cap = (p[2] - p[0]).min(p[3] - p[1]) / 100.0;
                height = height.min(cap / xf.scale_magnitude());
            }
            self.push_text_run(
                file.clone(),
                0.0,
                0.0,
                text::frame(height, 0.0, 1.0, 0.0),
                text::HAlign::Left,
                text::VAlign::Baseline,
                &at,
                rgba,
                pack_attr(lid, lw, flags),
                face,
            );
            return;
        }

        // Block geometry is defined relative to the block's base point.
        let base = block.base_point;
        let local = xf.mul(&Affine {
            a: 1.0,
            b: 0.0,
            c: 0.0,
            d: 1.0,
            e: -base.x,
            f: -base.y,
        });

        // Blocks carry their own sort table, so order them too.
        let children = self.in_draw_order(&block.entities);
        if children.is_empty() {
            return;
        }

        let child_ctx = Ctx {
            xf: local,
            layer: lid,
            rgba,
            contrast,
            lw,
            lt,
            lt_scale,
            depth: depth + 1,
        };

        self.stack.push(key);
        for e in children {
            self.entity(e, &child_ctx);
        }
        self.stack.pop();
    }

    fn hatch(&mut self, h: &crate::cad::Hatch, ctx: &Ctx, rgba: u32, attr: u32) {
        use crate::cad::BoundaryData;

        // Flatten every loop to a point list in drawing coordinates.
        let mut loops: Vec<hatch::Loop> = Vec::new();
        for path in &h.paths {
            let mut pts: Vec<[f64; 2]> = Vec::new();
            let edges: &[Edge] = match &path.data {
                BoundaryData::Polyline { closed, vertices } => {
                    let vs: Vec<([f64; 2], f64)> =
                        vertices.iter().map(|(p, b)| ([p.x, p.y], *b)).collect();
                    pts.extend(expand_bulges(&vs, *closed));
                    &[]
                }
                BoundaryData::Edges(edges) => edges,
            };
            for edge in edges {
                match edge {
                    Edge::Line { start, end } => {
                        if pts.is_empty() {
                            pts.push([start.x, start.y]);
                        }
                        pts.push([end.x, end.y]);
                    }
                    Edge::Arc {
                        center,
                        radius,
                        start_angle,
                        end_angle,
                        counter_clockwise,
                    } => {
                        // A clockwise boundary arc is stored in a frame mirrored
                        // about the centre's horizontal axis, so its angles are
                        // negated. Taking them at face value puts the arc on the
                        // opposite side of its centre: for a kerb radius of
                        // 42564 that lands the "boundary" 85000 units from the
                        // lines it is supposed to join, and the solid fill
                        // becomes a disc covering the sheet. Negating makes the
                        // endpoints meet the adjoining edges exactly.
                        let (s, e) = if *counter_clockwise {
                            (*start_angle, *end_angle)
                        } else {
                            (-end_angle, -start_angle)
                        };
                        let mut seg = curves::flatten_arc(center.x, center.y, *radius, s, e);
                        if !counter_clockwise {
                            seg.reverse();
                        }
                        pts.extend(seg);
                    }
                    Edge::Ellipse {
                        center,
                        major_axis,
                        ratio,
                        start_angle,
                        end_angle,
                        ..
                    } => {
                        // The model has the end points' angles; the curve
                        // is flattened between its parameters there.
                        let seg = curves::flatten_ellipse(
                            center.x,
                            center.y,
                            major_axis.x,
                            major_axis.y,
                            *ratio,
                            crate::cad::ellipse_param(*start_angle, *ratio),
                            crate::cad::ellipse_param(*end_angle, *ratio),
                        );
                        pts.extend(seg);
                    }
                    Edge::Spline {
                        degree,
                        rational,
                        knots,
                        control_points,
                        weights,
                        ..
                    } => {
                        let ctrl: Vec<[f64; 2]> =
                            control_points.iter().map(|p| [p.x, p.y]).collect();
                        let seg = curves::flatten_spline(
                            (*degree).max(0) as usize,
                            knots,
                            &ctrl,
                            if *rational { weights } else { &[] },
                            false,
                        );
                        pts.extend(seg);
                    }
                }
            }
            // Drop the duplicated closing vertex; loops are implicitly closed.
            if pts.len() > 2 {
                let first = pts[0];
                let last = pts[pts.len() - 1];
                if (first[0] - last[0]).abs() < 1e-9 && (first[1] - last[1]).abs() < 1e-9 {
                    pts.pop();
                }
            }
            if pts.len() >= 3 {
                loops.push(pts);
            }
        }

        if loops.is_empty() {
            return;
        }

        // Boundary paths are never stroked; see the hatch module header.

        let gradient_fill = h.gradient.as_ref().filter(|g| g.kind != 0);
        if h.solid || gradient_fill.is_some() {
            // Band decomposition rather than ear clipping: it applies the
            // even-odd rule to all the loops at once, so islands need no
            // bridging and a boundary that ear clipping chokes on still fills
            // exactly. See the fill module.
            let tris = fill::fill_region(&loops, island_style(h));

            // A gradient is the same fill with a colour that varies across it,
            // evaluated per vertex in the entity's own coordinates.
            let palette = self.palette;
            let gradient = gradient_fill
                .and_then(|g| Gradient::new(g, rgba, palette))
                .map(|mut g| {
                    g.fit(&loops);
                    g
                });

            // A gradient names its own colours, so it never flips with the
            // background.
            let grad_attr = attr & !((FLAG_CONTRAST as u32) << 24);
            let mut pieces: Vec<[[f64; 2]; 3]> = Vec::new();
            let depth = gradient::depth_for(tris.len() / 3);

            for t in tris.chunks(3) {
                if t.len() < 3 {
                    continue;
                }
                let Some(g) = &gradient else {
                    self.scene.push_triangle(
                        ctx.xf.apply(t[0][0], t[0][1]),
                        ctx.xf.apply(t[1][0], t[1][1]),
                        ctx.xf.apply(t[2][0], t[2][1]),
                        rgba,
                        attr,
                    );
                    continue;
                };

                pieces.clear();
                gradient::subdivide([t[0], t[1], t[2]], g.max_edge(), depth, &mut pieces);
                for p in &pieces {
                    self.scene.push_triangle_shaded(
                        [
                            ctx.xf.apply(p[0][0], p[0][1]),
                            ctx.xf.apply(p[1][0], p[1][1]),
                            ctx.xf.apply(p[2][0], p[2][1]),
                        ],
                        [
                            g.color_at(p[0][0], p[0][1]),
                            g.color_at(p[1][0], p[1][1]),
                            g.color_at(p[2][0], p[2][1]),
                        ],
                        grad_attr,
                    );
                }
            }
            return;
        }

        // Pattern fill: draw the pattern's line families clipped to the region.
        let lines: Vec<hatch::PatternLine> = h
            .pattern_lines
            .iter()
            .map(|l| hatch::PatternLine {
                angle: l.angle,
                base: [l.base.x, l.base.y],
                offset: [l.offset.x, l.offset.y],
                dashes: l.dashes.clone(),
            })
            .collect();

        if lines.is_empty() {
            self.warnings.hatch_patterns_missing =
                self.warnings.hatch_patterns_missing.saturating_add(1);
            return;
        }

        let (segments, truncated) = hatch::pattern_segments(&loops, &lines, island_style(h));
        if truncated {
            self.warnings.hatch_patterns_truncated =
                self.warnings.hatch_patterns_truncated.saturating_add(1);
            // Too dense to draw line by line: the region in the tone so many
            // lines average out to, rather than some of them and a gap.
            let alpha = ((rgba >> 24) as f64 * TRUNCATED_PATTERN_TONE).round() as u32;
            let tone = (rgba & 0x00FF_FFFF) | (alpha << 24);
            for t in fill::fill_region(&loops, island_style(h)).chunks(3) {
                if t.len() == 3 {
                    let [a, b, c] = [t[0], t[1], t[2]].map(|p| ctx.xf.apply(p[0], p[1]));
                    self.scene.push_triangle(a, b, c, tone, attr);
                }
            }
            return;
        }

        // Record the pattern's spacing so the renderer can fade these lines
        // once they crowd below a pixel, instead of letting them saturate.
        let spacing = hatch::min_spacing(&lines) * ctx.xf.scale_magnitude();
        let fade = encode_fade_spacing(spacing);
        // The fade code shares the flags byte with the contrast flag, which
        // colour 7 needs to be drawn black on white: keep it.
        let attr = pack_attr(
            attr as u16,
            (attr >> 16) as u8,
            ((attr >> 24) as u8 & FLAG_CONTRAST) | fade,
        );

        for seg in segments {
            let a = ctx.xf.apply(seg[0][0], seg[0][1]);
            let b = ctx.xf.apply(seg[1][0], seg[1][1]);
            self.scene.push_stroke(a[0], a[1], b[0], b[1], rgba, attr);
        }
    }
}

/// Sample a helix in plan view from its axis parameters.
fn helix_points(h: &crate::cad::Helix) -> Vec<[f64; 2]> {
    let turns = h.turns.abs();
    if !turns.is_finite() || turns <= 0.0 || h.radius <= 0.0 {
        return Vec::new();
    }
    let n = ((turns * 64.0).ceil() as usize).clamp(8, 4096);
    let (sx, sy) = (
        h.start_point.x - h.axis_base.x,
        h.start_point.y - h.axis_base.y,
    );
    let a0 = sy.atan2(sx);
    let dir = if h.right_handed { 1.0 } else { -1.0 };
    (0..=n)
        .map(|i| {
            let a = a0 + dir * std::f64::consts::TAU * turns * (i as f64 / n as f64);
            [
                h.axis_base.x + h.radius * a.cos(),
                h.axis_base.y + h.radius * a.sin(),
            ]
        })
        .collect()
}

/// A SPLINE flattened: from its control points, or, for a spline drawn
/// through points that keeps none, the cubic that interpolates its fit
/// points.
fn spline_points(s: &crate::cad::Spline) -> Vec<[f64; 2]> {
    if s.control_points.is_empty() {
        let fit: Vec<[f64; 2]> = s.fit_points.iter().map(|p| [p.x, p.y]).collect();
        let tangent = |v: Option<crate::cad::Vec3>| {
            let v = v?;
            let len = (v.x * v.x + v.y * v.y).sqrt();
            (len > 1e-9).then_some([v.x / len, v.y / len])
        };
        return curves::fit_spline(
            &fit,
            tangent(s.start_tangent),
            tangent(s.end_tangent),
            s.is_closed(),
        );
    }
    let ctrl: Vec<[f64; 2]> = s.control_points.iter().map(|p| [p.x, p.y]).collect();
    curves::flatten_spline(
        s.degree.max(0) as usize,
        &s.knots,
        &ctrl,
        &s.weights,
        s.is_closed(),
    )
}

/// What "Default" stands for: AutoCAD's `LWDEFAULT`, 0.25 mm unless a user
/// changed it, which is a setting of their AutoCAD, not of the drawing.
const DEFAULT_LINEWEIGHT: u8 = 25;

/// Resolve a lineweight to hundredths of a millimetre, 0 meaning hairline.
fn lineweight_value(lw: LineWeight, inherited: u8) -> u8 {
    match lw {
        LineWeight::Value(v) if v > 0 => v.min(211) as u8,
        LineWeight::Value(_) => 0,
        LineWeight::Default => DEFAULT_LINEWEIGHT,
        LineWeight::ByLayer | LineWeight::ByBlock => inherited,
    }
}

/// Expand a vertex list carrying per-vertex bulges into a flat point list.
pub fn expand_bulges(verts: &[([f64; 2], f64)], closed: bool) -> Vec<[f64; 2]> {
    if verts.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(verts.len() + 8);
    out.push(verts[0].0);
    for i in 0..verts.len().saturating_sub(1) {
        let (p0, bulge) = verts[i];
        let p1 = verts[i + 1].0;
        out.extend(curves::flatten_bulge(p0, p1, bulge));
    }
    // Two vertices is enough to close: a circle is classically stored as a
    // closed polyline of two points, each bulging a half turn. Requiring three
    // dropped the second half, so every such circle came out as a semicircle:
    // as a hatch island that let the hatch run on into the hole.
    if closed && verts.len() >= 2 {
        let (p0, bulge) = verts[verts.len() - 1];
        let p1 = verts[0].0;
        let seg = curves::flatten_bulge(p0, p1, bulge);
        // The caller closes the loop, so drop the duplicated final point.
        if seg.len() > 1 {
            out.extend(&seg[..seg.len() - 1]);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A block holding one circle, inserted as a `rows` by `columns` MINSERT.
    fn minsert(rows: u16, columns: u16) -> CadDrawing {
        use crate::cad::{Block, Circle, Insert};
        let ring = Entity {
            kind: EntityKind::Circle(Circle {
                radius: 1.0,
                ..Circle::default()
            }),
            ..Entity::default()
        };
        let grid = Entity {
            kind: EntityKind::Insert(Box::new(Insert {
                block_name: "RING".to_string(),
                rows,
                columns,
                row_spacing: 3.0,
                column_spacing: 3.0,
                ..Insert::default()
            })),
            ..Entity::default()
        };
        CadDrawing {
            blocks: vec![
                Block {
                    name: MODEL_SPACE.to_string(),
                    entities: vec![grid],
                    ..Block::default()
                },
                Block {
                    name: "RING".to_string(),
                    entities: vec![ring],
                    ..Block::default()
                },
            ],
            ..CadDrawing::default()
        }
    }

    /// Dashes closer than a pixel add up in the viewer only if each has its
    /// own draw order; the pieces of one dash round a corner share it, and so
    /// do the dashes of a translucent line.
    #[test]
    fn each_opaque_dash_has_its_own_draw_order() {
        let doc = minsert(1, 1);
        let pattern = Pattern::new(&[6.0, -1.0], 1.0).unwrap();
        let orders = |rgba: u32| -> Vec<u32> {
            let mut t = Tessellator::new(&doc);
            let corner = [[0.0, 0.0], [4.0, 0.0], [4.0, 16.0]];
            t.push_path(&corner, false, rgba, 0, Some(&pattern));
            t.scene.strokes.iter().map(|s| s.order).collect()
        };
        let opaque = orders(0xff00_0000);
        let first = opaque[0];
        // 0..6 bends at the corner, then 7..13 and 14..20.
        assert_eq!(opaque, [first, first, first + 1, first + 2]);
        assert_eq!(orders(0x8000_0000), [first; 4]);
    }

    /// An R13 or R14 drawing AutoCAD saved has no LAYOUT objects: its paper
    /// space is a tab still, when it holds something, as DXF's readers give
    /// it.
    #[test]
    fn paper_space_without_a_layout_object_is_a_tab() {
        use crate::cad::{Block, Line};
        let mut doc = minsert(1, 1);
        let line = Entity {
            kind: EntityKind::Line(Line::default()),
            ..Entity::default()
        };
        doc.header.plimmax = crate::cad::Vec2::new(420.0, 297.0);
        doc.blocks.push(Block {
            name: PAPER_SPACE.to_string(),
            ..Block::default()
        });
        let names = |d: &CadDrawing| -> Vec<String> {
            Tessellator::new(d)
                .layouts()
                .into_iter()
                .map(|l| l.name)
                .collect()
        };
        assert_eq!(names(&doc), ["Model"], "an empty paper space");
        doc.blocks.last_mut().unwrap().entities.push(line);
        assert_eq!(names(&doc), ["Model", "Layout1"]);
        let l = Tessellator::new(&doc).layouts().pop().unwrap();
        assert!(!l.is_model);
        assert_eq!(l.limits, Some([0.0, 0.0, 420.0, 297.0]));
    }

    #[test]
    fn a_minsert_asking_past_the_budget_is_drawn_up_to_it() {
        // 810,000 cells of three rings of four arc strokes: 9.7 million
        // asked for, under the cell cap.
        let mut doc = minsert(900, 900);
        let ring = doc.blocks[1].entities[0].clone();
        doc.blocks[1].entities.extend([ring.clone(), ring]);
        let mut t = Tessellator::new(&doc);
        t.run();
        // Stopped between entities: over by one circle at most, and not short.
        let n = t.scene.strokes.len();
        assert!(
            (SCENE_BUDGET..SCENE_BUDGET + MAX_SEGMENTS_PER_CIRCLE).contains(&n),
            "{n} strokes"
        );
        assert!(t.warnings.scene_truncated > 0);
    }

    /// `array_points` allocated the whole grid first: 4.3 billion points.
    #[test]
    fn a_minsert_of_65535_by_65535_is_cut_short_at_once() {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let doc = minsert(u16::MAX, u16::MAX);
            let mut t = Tessellator::new(&doc);
            t.run();
            let _ = tx.send((t.warnings.scene_truncated, t.scene.strokes.len()));
        });
        let (truncated, n) = rx
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("did not return within 20 s");
        assert!(truncated > 0 && n < SCENE_BUDGET + MAX_SEGMENTS_PER_CIRCLE);
    }

    /// The grid of an empty (or missing) block never fills the scene, which
    /// is what stopped the walk of the grid above.
    #[test]
    fn a_minsert_of_an_empty_block_is_cut_short_at_once() {
        for empty in [true, false] {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let mut doc = minsert(u16::MAX, u16::MAX);
                if empty {
                    doc.blocks[1].entities.clear();
                } else {
                    doc.blocks.truncate(1); // the block is not there at all
                }
                let mut t = Tessellator::new(&doc);
                t.run();
                let _ = tx.send(t.scene.strokes.len());
            });
            let n = rx
                .recv_timeout(std::time::Duration::from_secs(20))
                .expect("did not return within 20 s");
            assert_eq!(n, 0);
        }
    }

    #[test]
    fn a_walk_past_its_deadline_stops_and_says_so() {
        let doc = minsert(10, 10);
        let walk = |deadline| {
            let mut t = Tessellator::new(&doc);
            t.deadline = deadline;
            t.run();
            (t.scene.strokes.len(), t.warnings.scene_truncated)
        };
        let whole = walk(None);
        assert!(whole.0 > 0 && whole.1 == 0, "{whole:?}");
        let hour = std::time::Duration::from_secs(3600);
        assert_eq!(walk(Some(Instant::now() + hour)), whole);
        let (strokes, left) = walk(Some(Instant::now()));
        assert!(strokes == 0 && left > 0, "{strokes} {left}");
    }

    /// Ten inserts of a block that has ten of the next, twenty deep, draw
    /// nothing: the walk ends all the same, and says so.
    #[test]
    fn nested_blocks_that_draw_nothing_are_held_to_the_budget() {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut doc = minsert(1, 1);
            let insert = doc.blocks[0].entities[0].clone();
            let naming = |name: String| {
                let mut e = insert.clone();
                if let EntityKind::Insert(i) = &mut e.kind {
                    i.block_name = name;
                }
                e
            };
            doc.blocks[0].entities = vec![naming("B0".to_string())];
            doc.blocks[1].entities.clear();
            for i in 0..20 {
                let next = if i == 19 {
                    "RING".to_string()
                } else {
                    format!("B{}", i + 1)
                };
                doc.blocks.push(crate::cad::Block {
                    name: format!("B{i}"),
                    entities: vec![naming(next); 10],
                    ..crate::cad::Block::default()
                });
            }
            let mut t = Tessellator::new(&doc);
            t.budget = 10_000;
            t.run();
            let _ = tx.send(t.warnings.scene_truncated);
        });
        let truncated = rx
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("did not return within 20 s");
        assert!(truncated > 0);
    }

    const MAX_SEGMENTS_PER_CIRCLE: usize = 513;

    fn tessellated(kind: EntityKind) -> Scene {
        let doc = CadDrawing::default();
        let mut t = Tessellator::new(&doc);
        t.tessellate_entity(&Entity {
            kind,
            ..Entity::default()
        });
        t.scene
    }

    fn fill_area(s: &Scene) -> f64 {
        s.fills
            .chunks(3)
            .map(|t| {
                ((t[1].x - t[0].x) * (t[2].y - t[0].y) - (t[2].x - t[0].x) * (t[1].y - t[0].y))
                    .abs()
                    / 2.0
            })
            .sum()
    }

    /// A polyline with width fills its band, constant width standing for
    /// every vertex's; one without stays strokes.
    #[test]
    fn a_wide_polyline_is_a_filled_band() {
        use crate::cad::{LwPolyline, LwVertex, Vec2};
        let line = |w: f64| LwPolyline {
            constant_width: w,
            vertices: vec![
                LwVertex {
                    point: Vec2::new(0.0, 0.0),
                    ..LwVertex::default()
                },
                LwVertex {
                    point: Vec2::new(10.0, 0.0),
                    ..LwVertex::default()
                },
            ],
            ..LwPolyline::default()
        };
        let wide = tessellated(EntityKind::LwPolyline(line(2.0)));
        // Only the band's four edges, which anti-alias it.
        assert_eq!(wide.strokes.len(), 4);
        assert!(
            wide.strokes
                .iter()
                .all(|s| (s.attr >> 16) as u8 == super::super::scene::FILL_EDGE)
        );
        assert!(
            (fill_area(&wide) - 20.0).abs() < 1e-9,
            "{}",
            fill_area(&wide)
        );
        let thin = tessellated(EntityKind::LwPolyline(line(0.0)));
        assert_eq!((thin.strokes.len(), thin.fills.len()), (1, 0));
    }

    /// `$FILLMODE` 0 draws the band's edges instead.
    #[test]
    fn without_fillmode_a_wide_polyline_is_its_outline() {
        use crate::cad::{LwPolyline, LwVertex, Vec2};
        let mut doc = CadDrawing::default();
        doc.header.fillmode = false;
        let mut t = Tessellator::new(&doc);
        t.tessellate_entity(&Entity {
            kind: EntityKind::LwPolyline(LwPolyline {
                constant_width: 2.0,
                vertices: vec![
                    LwVertex {
                        point: Vec2::new(0.0, 0.0),
                        ..LwVertex::default()
                    },
                    LwVertex {
                        point: Vec2::new(10.0, 0.0),
                        ..LwVertex::default()
                    },
                ],
                ..LwPolyline::default()
            }),
            ..Entity::default()
        });
        assert!(t.scene.fills.is_empty());
        assert_eq!(t.scene.strokes.len(), 4);
    }

    /// TRACE is filled like SOLID, its corners in the same Z order.
    #[test]
    fn a_trace_is_filled_like_a_solid() {
        use crate::cad::{Quad, Vec3};
        let quad = Quad {
            corners: [
                Vec3::new(0.0, 0.0, 0.0),
                Vec3::new(4.0, 0.0, 0.0),
                Vec3::new(0.0, 1.0, 0.0),
                Vec3::new(4.0, 1.0, 0.0),
            ],
            ..Quad::default()
        };
        let solid = tessellated(EntityKind::Solid(quad.clone()));
        let trace = tessellated(EntityKind::Trace(quad));
        assert_eq!(trace.fills.len(), 6);
        let points = |s: &Scene| s.fills.iter().map(|v| [v.x, v.y]).collect::<Vec<_>>();
        assert_eq!(points(&trace), points(&solid));
    }

    /// A constant ATTDEF is drawn, and in its object coordinates like an
    /// ATTRIB: under an extrusion of -Z, X is mirrored.
    #[test]
    fn a_constant_attribute_definition_is_placed_in_its_ocs() {
        use crate::cad::{Attribute, Plane, Text, Vec3};
        let attdef = |extrusion| {
            EntityKind::AttributeDefinition(Box::new(Attribute {
                flags: 2,
                tag: "FIXED".to_string(),
                text: Text {
                    value: "FIXED".to_string(),
                    insertion: Vec3::new(10.0, 0.0, 0.0),
                    plane: Plane {
                        thickness: 0.0,
                        extrusion,
                    },
                    ..Text::default()
                },
                ..Attribute::default()
            }))
        };
        // The stroke font draws it, so the strokes say where it went.
        let xs = |s: Scene| {
            let x: Vec<f64> = s.strokes.iter().flat_map(|s| [s.x0, s.x1]).collect();
            assert!(!x.is_empty());
            (
                x.iter().copied().fold(f64::INFINITY, f64::min),
                x.iter().copied().fold(f64::NEG_INFINITY, f64::max),
            )
        };
        let (lo, _) = xs(tessellated(attdef(Vec3::Z)));
        assert!((lo - 10.0).abs() < 0.5, "{lo}");
        let (_, hi) = xs(tessellated(attdef(Vec3::new(0.0, 0.0, -1.0))));
        assert!((hi + 10.0).abs() < 0.5, "{hi}");
    }

    #[test]
    fn bulge_free_vertices_pass_through() {
        let v = [([0.0, 0.0], 0.0), ([1.0, 0.0], 0.0), ([1.0, 1.0], 0.0)];
        let out = expand_bulges(&v, false);
        assert_eq!(out, vec![[0.0, 0.0], [1.0, 0.0], [1.0, 1.0]]);
    }

    #[test]
    fn bulged_segment_expands_to_an_arc() {
        let v = [([0.0, 0.0], 1.0), ([2.0, 0.0], 0.0)];
        let out = expand_bulges(&v, false);
        assert!(out.len() > 3, "expected an arc, got {} points", out.len());
        // A positive bulge sweeps counter-clockwise, dipping below the chord.
        let min_y = out.iter().map(|p| p[1]).fold(f64::MAX, f64::min);
        assert!((min_y + 1.0).abs() < 1e-3, "min_y {min_y}");
        assert_eq!(out[0], [0.0, 0.0]);
        assert_eq!(*out.last().unwrap(), [2.0, 0.0]);
    }

    #[test]
    fn closed_bulge_does_not_duplicate_the_seam_point() {
        let v = [([0.0, 0.0], 0.0), ([1.0, 0.0], 0.0), ([1.0, 1.0], 0.0)];
        let out = expand_bulges(&v, true);
        // Closing is the caller's job, so the first point must not reappear.
        assert_ne!(*out.last().unwrap(), out[0]);
    }

    #[test]
    fn lineweight_resolution() {
        assert_eq!(lineweight_value(LineWeight::Value(50), 9), 50);
        assert_eq!(lineweight_value(LineWeight::Default, 9), DEFAULT_LINEWEIGHT);
        assert_eq!(lineweight_value(LineWeight::ByLayer, 9), 9);
        assert_eq!(lineweight_value(LineWeight::ByBlock, 13), 13);
        // Out-of-range values clamp rather than wrapping through the u8 cast.
        assert_eq!(lineweight_value(LineWeight::Value(9999), 0), 211);
        assert_eq!(lineweight_value(LineWeight::Value(0), 9), 0);
    }
}

#[cfg(test)]
mod tab_stops {
    use super::*;

    #[test]
    fn a_declared_stop_is_used() {
        let p = text::Paragraph {
            tabs: vec![4.0, 12.0].into(),
            ..Default::default()
        };
        assert_eq!(next_tab_stop(0.0, &p, 2.5), 4.0);
        assert_eq!(next_tab_stop(4.0, &p, 2.5), 12.0);
        // Past the last declared stop, the default step takes over.
        assert!(next_tab_stop(12.0, &p, 2.5) > 12.0);
    }

    #[test]
    fn without_declared_stops_it_steps_by_four_text_heights() {
        let p = text::Paragraph::default();
        assert_eq!(next_tab_stop(0.0, &p, 2.5), 10.0);
        assert_eq!(next_tab_stop(3.0, &p, 2.5), 10.0);
        assert_eq!(next_tab_stop(10.0, &p, 2.5), 20.0);
    }

    #[test]
    fn it_always_moves_forward() {
        let p = text::Paragraph {
            tabs: vec![1.0].into(),
            ..Default::default()
        };
        for cursor in [0.0f64, 0.5, 1.0, 7.3, 99.0] {
            assert!(
                next_tab_stop(cursor, &p, 2.5) > cursor,
                "stalled at {cursor}"
            );
        }
    }
}

#[cfg(test)]
mod contrast_colour {
    use super::*;

    #[test]
    fn an_indexed_colour_resolves_through_the_chosen_palette() {
        // The same index is a different grey depending on the background it is
        // read against; a true colour is itself either way.
        assert_eq!(
            colour_rgb(&Color::Index(8), Palette::Light),
            Some((65, 65, 65))
        );
        assert_eq!(
            colour_rgb(&Color::Index(8), Palette::Dark),
            Some((128, 128, 128))
        );

        let white = Color::Rgb(255, 255, 255);
        assert_eq!(colour_rgb(&white, Palette::Light), Some((255, 255, 255)));
        assert_eq!(colour_rgb(&white, Palette::Dark), Some((255, 255, 255)));

        // ByLayer and ByBlock are resolved before a lookup gets here.
        assert_eq!(colour_rgb(&Color::ByLayer, Palette::Light), None);
    }

    #[test]
    fn only_colour_seven_flips_with_the_background() {
        assert!(is_contrast_color(&Color::Index(7)));
        // A true colour is taken literally, however white it is: a solid white
        // hatch is a mask, and flipping it paints a black box over the sheet.
        assert!(!is_contrast_color(&Color::Rgb(255, 255, 255)));
        assert!(!is_contrast_color(&Color::Index(1)));
        assert!(!is_contrast_color(&Color::Index(250)));
    }
}

#[cfg(test)]
mod viewport_view {
    use super::*;

    /// The second viewport of an A0 layout, from a real drawing.
    const PAPER_CENTER: [f64; 2] = [229.4, 566.9];
    const PAPER_HEIGHT: f64 = 379.2;
    const VIEW_CENTER: [f64; 2] = [32811.1, 785.3];
    const VIEW_TARGET: [f64; 2] = [-7226.9, -2950.6];
    const VIEW_HEIGHT: f64 = 1896.1;

    #[test]
    fn the_model_point_at_the_view_centre_lands_in_the_middle_of_the_window() {
        let xf = viewport_transform(
            PAPER_CENTER,
            PAPER_HEIGHT,
            VIEW_CENTER,
            VIEW_TARGET,
            VIEW_HEIGHT,
            0.0,
        );
        // The display-coordinate centre, resolved back to the model.
        let p = xf.apply(
            VIEW_CENTER[0] + VIEW_TARGET[0],
            VIEW_CENTER[1] + VIEW_TARGET[1],
        );
        assert!((p[0] - PAPER_CENTER[0]).abs() < 1e-6, "{p:?}");
        assert!((p[1] - PAPER_CENTER[1]).abs() < 1e-6, "{p:?}");

        // Ignoring the target would put the window 7.2 km off in model terms,
        // which on this sheet is roughly 1445 mm of paper: right off the page.
        let wrong = xf.apply(VIEW_CENTER[0], VIEW_CENTER[1]);
        assert!((wrong[0] - PAPER_CENTER[0]).abs() > 1000.0, "{wrong:?}");
    }

    #[test]
    fn the_view_height_sets_the_scale() {
        let xf = viewport_transform(
            PAPER_CENTER,
            PAPER_HEIGHT,
            VIEW_CENTER,
            VIEW_TARGET,
            VIEW_HEIGHT,
            0.0,
        );
        // A run of one view height in the model spans the window's height.
        let a = xf.apply(0.0, 0.0);
        let b = xf.apply(0.0, VIEW_HEIGHT);
        assert!((b[1] - a[1] - PAPER_HEIGHT).abs() < 1e-6, "{a:?} {b:?}");
    }

    #[test]
    fn a_viewport_scales_model_space_by_its_window_over_its_view() {
        // That A0 sheet: a 379.2 mm window onto 1896.1 model units, a fifth.
        // PSLTSCALE divides dash lengths by this scale, so it has to be right.
        let xf = viewport_transform(
            PAPER_CENTER,
            PAPER_HEIGHT,
            VIEW_CENTER,
            VIEW_TARGET,
            VIEW_HEIGHT,
            0.0,
        );
        let view_scale = xf.scale_magnitude();
        assert!(
            (view_scale - PAPER_HEIGHT / VIEW_HEIGHT).abs() < 1e-9,
            "scale {view_scale}"
        );
        assert!((view_scale - 0.2).abs() < 1e-4, "scale {view_scale}");
    }

    #[test]
    fn twist_turns_the_model_the_other_way() {
        // A view twisted a quarter turn shows model +X running down the sheet.
        let xf = viewport_transform(
            [0.0, 0.0],
            2.0,
            [0.0, 0.0],
            [0.0, 0.0],
            2.0,
            std::f64::consts::FRAC_PI_2,
        );
        let p = xf.apply(1.0, 0.0);
        assert!(p[0].abs() < 1e-9 && (p[1] + 1.0).abs() < 1e-9, "{p:?}");
    }
}

#[cfg(test)]
mod two_vertex_circle {
    use super::*;

    /// A circle stored the way DWG usually stores one: a closed polyline of two
    /// points, each with a half-turn bulge.
    fn circle_polyline(cx: f64, cy: f64, r: f64) -> Vec<([f64; 2], f64)> {
        vec![([cx - r, cy], 1.0), ([cx + r, cy], 1.0)]
    }

    #[test]
    fn a_two_point_closed_polyline_makes_a_whole_circle() {
        let pts = expand_bulges(&circle_polyline(0.0, 0.0, 70.0), true);
        let min_y = pts.iter().map(|p| p[1]).fold(f64::MAX, f64::min);
        let max_y = pts.iter().map(|p| p[1]).fold(f64::MIN, f64::max);

        // Both halves must be present, not just the one below the chord.
        assert!(
            (min_y + 70.0).abs() < 0.2,
            "missing lower half, min_y {min_y}"
        );
        assert!(
            (max_y - 70.0).abs() < 0.2,
            "missing upper half, max_y {max_y}"
        );

        // And every point sits on the circle.
        for p in &pts {
            let d = (p[0] * p[0] + p[1] * p[1]).sqrt();
            assert!((d - 70.0).abs() < 0.2, "point {p:?} off the circle");
        }
    }

    #[test]
    fn leaving_it_open_still_gives_only_one_half() {
        // Guards the premise: this is exactly what the bug produced.
        let pts = expand_bulges(&circle_polyline(0.0, 0.0, 70.0), false);
        let max_y = pts.iter().map(|p| p[1]).fold(f64::MIN, f64::max);
        assert!(max_y < 1.0, "an open polyline should not close the circle");
    }

    #[test]
    fn a_two_point_closed_straight_polyline_is_harmless() {
        let pts = expand_bulges(&[([0.0, 0.0], 0.0), ([10.0, 0.0], 0.0)], true);
        for p in &pts {
            assert!(p[1].abs() < 1e-9, "should stay on the line, got {p:?}");
            assert!(p[0] >= -1e-9 && p[0] <= 10.0 + 1e-9);
        }
    }

    #[test]
    fn a_three_point_closed_polyline_is_unchanged() {
        let pts = expand_bulges(
            &[([0.0, 0.0], 0.0), ([10.0, 0.0], 0.0), ([10.0, 10.0], 0.0)],
            true,
        );
        // Still open at the seam; the caller draws the closing edge.
        assert_ne!(*pts.last().unwrap(), pts[0]);
        assert_eq!(pts[0], [0.0, 0.0]);
    }
}
