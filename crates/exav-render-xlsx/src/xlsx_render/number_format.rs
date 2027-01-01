// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use serde::{Deserialize, Serialize};
use crate::xlsx_model::numfmt::{FormatPart, FormatPartKind};

use crate::xlsx_render::Align;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NumberFormatLayout {
    pub left: f32,
    pub width: f32,
    pub parts: Vec<FormatPart>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub general: Option<f64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub overflow: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

pub fn paint_number_format(
    text: &str,
    layout: &NumberFormatLayout,
    align: Align,
    mut measure: impl FnMut(&str) -> f32,
    mut paint: impl FnMut(&str, f32),
) {
    let mut cursor = 0;
    let mut fixed = 0.0;
    let mut has_fill = false;
    for part in &layout.parts {
        fixed += measure(&text[cursor..part.offset]);
        if part.kind == FormatPartKind::Padding {
            fixed += measure(part.character.encode_utf8(&mut [0; 4]));
            cursor = part.offset + 1;
        } else {
            has_fill = true;
            cursor = part.offset;
        }
    }
    fixed += measure(&text[cursor..]);
    if layout.overflow && fixed > layout.width {
        let fitted = layout
            .general
            .and_then(|value| crate::xlsx_model::numfmt::fit_general(value, layout.width, &mut measure));
        let fitted = fitted.unwrap_or_else(|| {
            let advance = measure("#");
            let count = if advance > 0.0 && layout.width > 0.0 {
                (layout.width / advance).floor().max(1.0) as usize
            } else {
                0
            };
            "#".repeat(count)
        });
        let width = measure(&fitted);
        let x = layout.left
            + match align {
                Align::Left => 0.0,
                Align::Center => (layout.width - width) / 2.0,
                Align::Right => layout.width - width,
            };
        paint(&fitted, x);
        return;
    }
    let extra = if has_fill {
        (layout.width - fixed).max(0.0)
    } else {
        0.0
    };
    let width = fixed + extra;
    let mut x = layout.left
        + match align {
            Align::Left => 0.0,
            Align::Center => (layout.width - width) / 2.0,
            Align::Right => layout.width - width,
        };
    cursor = 0;
    for part in &layout.parts {
        let literal = &text[cursor..part.offset];
        if !literal.is_empty() {
            paint(literal, x);
            x += measure(literal);
        }
        let mut buffer = [0; 4];
        let character = part.character.encode_utf8(&mut buffer);
        if part.kind == FormatPartKind::Padding {
            x += measure(character);
            cursor = part.offset + 1;
        } else {
            let advance = measure(character);
            if advance > 0.0 && extra >= advance {
                let count = ((extra / advance).floor() as usize).min(32_767);
                paint(&character.repeat(count), x);
            }
            x += extra;
            cursor = part.offset;
        }
    }
    if cursor < text.len() {
        paint(&text[cursor..], x);
    }
}

