// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
#![cfg_attr(not(any()), allow(dead_code))]

use std::collections::{HashMap, HashSet};

use crate::docx_parse::serializer::{SectionEdit, SectionEdits};
use crate::docx_parse::{BlockContent, DocumentBody, Paragraph, SectionProperties};
use serde::Serialize;
use serde_json::{Map, Value};
use exav_render_ooxml::shim::sha2::{Digest, Sha256};

use crate::docx_edit::SectionInfo;
use crate::docx_edit::identity::{ParagraphIdentities, ParagraphRef, ParagraphSavePlan};

fn properties(section: &SectionProperties) -> Value {
    serde_json::to_value(section).expect("section properties serialize to JSON")
}

pub(super) fn json_equal(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Number(left), Value::Number(right)) => left.as_f64() == right.as_f64(),
        (Value::Array(left), Value::Array(right)) => {
            left.len() == right.len() && left.iter().zip(right).all(|(a, b)| json_equal(a, b))
        }
        (Value::Object(left), Value::Object(right)) => {
            left.len() == right.len()
                && left
                    .iter()
                    .all(|(key, a)| right.get(key).is_some_and(|b| json_equal(a, b)))
        }
        _ => left == right,
    }
}

fn changed(before: &Value, after: &Value) -> Option<Value> {
    const SUPPORTED: &[&str] = &[
        "orientation",
        "pageWidth",
        "pageHeight",
        "marginTop",
        "marginBottom",
        "marginLeft",
        "marginRight",
        "headerDistance",
        "footerDistance",
        "gutter",
        "sectionStart",
    ];
    let before = before.as_object()?;
    let after = after.as_object()?;
    if before.keys().any(|key| !after.contains_key(key)) {
        return None;
    }
    let mut patch = Map::new();
    for (key, value) in after {
        if before.get(key).is_some_and(|old| json_equal(old, value)) {
            continue;
        }
        if !SUPPORTED.contains(&key.as_str()) {
            return None;
        }
        patch.insert(key.clone(), value.clone());
    }
    Some(Value::Object(patch))
}

fn visit<'a>(
    blocks: &'a [BlockContent],
    mut body_index: Option<usize>,
    paragraphs: &mut Vec<(&'a Paragraph, Option<usize>)>,
) {
    for block in blocks {
        match block {
            BlockContent::Paragraph(paragraph) => {
                paragraphs.push((paragraph, body_index));
                body_index = body_index.map(|index| index + 1);
            }
            BlockContent::Table(table) => {
                for row in &table.rows {
                    for cell in &row.cells {
                        visit(&cell.content, None, paragraphs);
                    }
                }
            }
            BlockContent::BlockSdt(sdt) => visit(&sdt.content, None, paragraphs),
            BlockContent::RawXml(_) => {}
        }
    }
}

