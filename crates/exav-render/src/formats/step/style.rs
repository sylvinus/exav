//! The colour a `STYLED_ITEM` gives, through its presentation styles.

use crate::formats::brep::Color;
use crate::formats::part21::Value;

use super::Reader;

/// Deepest chain of styles, lists counted: the usual one is eleven deep.
const MAX_DEPTH: u32 = 16;

/// The styles that lead to a surface's colour: not those of curves, points
/// and edges.
const SURFACE: [&[u8]; 8] = [
    b"PRESENTATION_STYLE_ASSIGNMENT",
    b"PRESENTATION_STYLE_BY_CONTEXT",
    b"SURFACE_STYLE_USAGE",
    b"SURFACE_SIDE_STYLE",
    b"SURFACE_STYLE_FILL_AREA",
    b"FILL_AREA_STYLE",
    b"FILL_AREA_STYLE_COLOUR",
    b"SURFACE_STYLE_RENDERING",
];

#[derive(Default)]
struct Look {
    rgb: Option<[f32; 3]>,
    transparency: f32,
}

impl Reader<'_> {
    /// The colour given to `item`, if any.
    pub(super) fn styled(&mut self, item: u32) -> Option<Color> {
        let styled = *self.styles.get(&item)?;
        if let Some(c) = self.colors.get(&styled) {
            return *c;
        }
        let mut look = Look::default();
        if let Some(p) = self.f.params(styled)
            && let Some(styles) = p.get(1)
        {
            self.look(styles, &mut look, 0);
        }
        let color = look.rgb.map(|[r, g, b]| [r, g, b, 1.0 - look.transparency]);
        self.colors.insert(styled, color);
        color
    }

    fn look(&mut self, v: &Value, out: &mut Look, depth: u32) {
        if depth > MAX_DEPTH || self.visit().is_none() {
            return;
        }
        if let Some(list) = v.list() {
            for v in list {
                self.look(v, out, depth + 1);
            }
            return;
        }
        let Some(records) = v.id().and_then(|id| self.f.records(id)) else {
            return;
        };
        for (ty, p) in records {
            let part = |i: usize| {
                p.get(i)
                    .and_then(Value::num)
                    .filter(|v| v.is_finite())
                    .map(|v| v.clamp(0.0, 1.0) as f32)
            };
            match ty {
                b"COLOUR_RGB" => {
                    if let (Some(r), Some(g), Some(b)) = (part(1), part(2), part(3)) {
                        out.rgb.get_or_insert([r, g, b]);
                    }
                }
                b"DRAUGHTING_PRE_DEFINED_COLOUR" => {
                    let rgb = match p.first().and_then(Value::text).as_deref() {
                        Some("red") => [1.0, 0.0, 0.0],
                        Some("green") => [0.0, 1.0, 0.0],
                        Some("blue") => [0.0, 0.0, 1.0],
                        Some("yellow") => [1.0, 1.0, 0.0],
                        Some("magenta") => [1.0, 0.0, 1.0],
                        Some("cyan") => [0.0, 1.0, 1.0],
                        Some("black") => [0.0, 0.0, 0.0],
                        Some("white") => [1.0, 1.0, 1.0],
                        _ => continue,
                    };
                    out.rgb.get_or_insert(rgb);
                }
                b"SURFACE_STYLE_TRANSPARENT" => {
                    if let Some(t) = part(0) {
                        out.transparency = t;
                    }
                }
                t if SURFACE.contains(&t) || t == b"SURFACE_STYLE_RENDERING_WITH_PROPERTIES" => {
                    for v in &p {
                        self.look(v, out, depth + 1);
                    }
                }
                _ => {}
            }
        }
    }
}
