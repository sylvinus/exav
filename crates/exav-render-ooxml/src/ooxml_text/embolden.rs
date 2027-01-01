// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Synthetic bold — real contour widening for faces without a bold cut.
//!
//! The outline is flattened and resolved under the non-zero fill rule before
//! `i_overlay` widens the ink and shrinks the counters.
//!
//! Output coordinates stay in the input's font-unit space (including any
//! advance widening) and are lines only — offsetting is a polygon operation,
//! so the original curve commands cannot survive it.

use crate::shim::i_overlay::core::fill_rule::FillRule;
use crate::shim::i_overlay::float::simplify::SimplifyShape;
use crate::shim::i_overlay::mesh::float::outline::offset::OutlineOffset;
use crate::shim::i_overlay::mesh::float::style::{LineJoin, OutlineStyle};

use crate::ooxml_text::outline::{GlyphOutline, PathCmd};

/// Ink growth on each side of every contour, as a fraction of the em.
/// A stem gains `2 / 64` em, the weight jump synthetic bold is expected to
/// show, and counters close at the same absolute rate.
pub const EMBOLDEN_EM_PER_SIDE: f32 = 1.0 / 64.0;

/// Curve flattening tolerance in em units, ~1 font unit at a 2048 upem.
const FLATTEN_EM: f32 = 1.0 / 2048.0;

/// Largest angle (radians) between segments of the rounded corner joins.
const JOIN_STEP_RADIANS: f32 = 0.25;

const MAX_FLATTEN_DEPTH: u8 = 10;
const MAX_COORDINATE_EM: f32 = 256.0;

/// Guard against hostile outlines fanning out into a huge polygon set.
const MAX_FLATTENED_POINTS: usize = 16_384;

/// A widened copy of `outline`'s glyph, or `None` when no widened geometry is
/// available.
///
/// The result is in the same design-unit space as the input and fills solid
/// under the non-zero rule; callers paint it instead of the crisp outline when
/// they synthesize bold.
pub fn embolden_glyph_outline(outline: &GlyphOutline) -> Option<Vec<PathCmd>> {
    if outline.cmds.is_empty() || outline.upem == 0 {
        return None;
    }

    let upem = f32::from(outline.upem);
    let contours = flatten(outline)?;
    if contours.is_empty() {
        return None;
    }
    let shapes = contours.simplify_shape(FillRule::NonZero);

    let style = OutlineStyle::new(upem * EMBOLDEN_EM_PER_SIDE)
        .line_join(LineJoin::Round(JOIN_STEP_RADIANS));
    let mut cmds = Vec::new();
    for shape in shapes.outline(&style) {
        for contour in shape {
            emit_contour(&contour, &mut cmds);
        }
    }

    (!cmds.is_empty()).then_some(cmds)
}

/// Flattens the path into closed contours; curves are subdivided until they
/// deviate from a chord by less than `tolerance`.
fn flatten(outline: &GlyphOutline) -> Option<Vec<Vec<[f32; 2]>>> {
    let upem = f32::from(outline.upem);
    let tolerance = upem * FLATTEN_EM;
    let bound = upem * MAX_COORDINATE_EM;
    let point = |x: f32, y: f32| (x.abs() <= bound && y.abs() <= bound).then_some([x, y]);
    let mut contours = Vec::new();
    let mut current = ContourBuilder {
        points: Vec::new(),
        remaining: MAX_FLATTENED_POINTS,
    };

    for cmd in &outline.cmds {
        match *cmd {
            PathCmd::MoveTo { x, y } => {
                current.finish(&mut contours);
                current.push(point(x, y)?)?;
            }
            PathCmd::LineTo { x, y } => {
                if current.points.is_empty() {
                    return None;
                }
                current.push(point(x, y)?)?;
            }
            PathCmd::QuadTo { cx, cy, x, y } => {
                let start = *current.points.last()?;
                flatten_quad(
                    start,
                    point(cx, cy)?,
                    point(x, y)?,
                    tolerance,
                    0,
                    &mut current,
                )?;
            }
            PathCmd::CubicTo {
                c1x,
                c1y,
                c2x,
                c2y,
                x,
                y,
            } => {
                let start = *current.points.last()?;
                flatten_cubic(
                    start,
                    point(c1x, c1y)?,
                    point(c2x, c2y)?,
                    point(x, y)?,
                    tolerance,
                    0,
                    &mut current,
                )?;
            }
            PathCmd::Close => current.finish(&mut contours),
        }
    }
    current.finish(&mut contours);

    Some(contours)
}

fn flatten_quad(
    p0: [f32; 2],
    control: [f32; 2],
    p1: [f32; 2],
    tolerance: f32,
    depth: u8,
    out: &mut ContourBuilder,
) -> Option<()> {
    if depth >= MAX_FLATTEN_DEPTH || 0.25 * norm(sub(add(p0, p1), scale(control, 2.0))) <= tolerance
    {
        return out.push(p1);
    }
    let a = midpoint(p0, control);
    let b = midpoint(control, p1);
    let middle = midpoint(a, b);
    flatten_quad(p0, a, middle, tolerance, depth + 1, out)?;
    flatten_quad(middle, b, p1, tolerance, depth + 1, out)
}

fn flatten_cubic(
    p0: [f32; 2],
    c1: [f32; 2],
    c2: [f32; 2],
    p1: [f32; 2],
    tolerance: f32,
    depth: u8,
    out: &mut ContourBuilder,
) -> Option<()> {
    let deviation =
        0.75 * norm(sub(add(p0, c2), scale(c1, 2.0))).max(norm(sub(add(c1, p1), scale(c2, 2.0))));
    if depth >= MAX_FLATTEN_DEPTH || deviation <= tolerance {
        return out.push(p1);
    }
    let a = midpoint(p0, c1);
    let b = midpoint(c1, c2);
    let c = midpoint(c2, p1);
    let ab = midpoint(a, b);
    let bc = midpoint(b, c);
    let middle = midpoint(ab, bc);
    flatten_cubic(p0, a, ab, middle, tolerance, depth + 1, out)?;
    flatten_cubic(middle, bc, c, p1, tolerance, depth + 1, out)
}

fn emit_contour(contour: &[[f32; 2]], cmds: &mut Vec<PathCmd>) {
    let contour = match contour.split_last() {
        Some((last, rest)) if !rest.is_empty() && *last == rest[0] => rest,
        _ => contour,
    };
    let Some((first, rest)) = contour.split_first() else {
        return;
    };
    if rest.len() < 2 {
        return;
    }
    cmds.push(PathCmd::MoveTo {
        x: first[0],
        y: first[1],
    });
    for point in rest {
        cmds.push(PathCmd::LineTo {
            x: point[0],
            y: point[1],
        });
    }
    cmds.push(PathCmd::Close);
}

struct ContourBuilder {
    points: Vec<[f32; 2]>,
    remaining: usize,
}

impl ContourBuilder {
    fn push(&mut self, point: [f32; 2]) -> Option<()> {
        self.remaining = self.remaining.checked_sub(1)?;
        self.points.push(point);
        Some(())
    }

    fn finish(&mut self, contours: &mut Vec<Vec<[f32; 2]>>) {
        if self.points.len() >= 3 {
            contours.push(std::mem::take(&mut self.points));
        } else {
            self.points.clear();
        }
    }
}

fn add(a: [f32; 2], b: [f32; 2]) -> [f32; 2] {
    [a[0] + b[0], a[1] + b[1]]
}

fn sub(a: [f32; 2], b: [f32; 2]) -> [f32; 2] {
    [a[0] - b[0], a[1] - b[1]]
}

fn scale(point: [f32; 2], factor: f32) -> [f32; 2] {
    [point[0] * factor, point[1] * factor]
}

fn midpoint(a: [f32; 2], b: [f32; 2]) -> [f32; 2] {
    [(a[0] + b[0]) * 0.5, (a[1] + b[1]) * 0.5]
}

fn norm(point: [f32; 2]) -> f32 {
    point[0].hypot(point[1])
}

