// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::{self, Write};
use std::sync::Arc;
#[cfg(not(any()))]
use std::time::{Duration, Instant};

use crate::docx_parse::block::BlockContent;
use crate::docx_parse::inline::{InlineNode, Run, RunContent, RunPropertyChange, StructuredFieldContent, StructuredFieldTree};
use crate::docx_parse::paragraph::{Paragraph, ParagraphContent, TrackedInline};
use crate::docx_parse::shape::{DrawingSceneNode, Shape};
use crate::docx_parse::table::Table;
use serde_json::Value;

mod collect;

const MAX_ID: u32 = 1 << 31;
const PLACEHOLDER_LIMIT: f64 = (1u64 << 53) as f64;
const SAVE_PLACEHOLDER_TAG: u64 = 0x7ff8_0000_0000_0000;
const HYPERLINK_FIELDS: [&str; 2] = ["children", "structuredChildren"];
const STRUCTURED_FIELDS: [&str; 2] = ["inline", "blocks"];
const FIELD_TREE_FIELDS: [&str; 3] = ["code", "result", "children"];
const SCENE_NODE_FIELDS: [&str; 2] = ["shape", "children"];
type FastMap<K, V> = HashMap<K, V, foldhash::fast::RandomState>;
type FastSet<T> = HashSet<T, foldhash::fast::RandomState>;

#[cfg(any())]
thread_local! {
    static WORK: std::cell::RefCell<Work> = std::cell::RefCell::new(Work::default());
}

#[derive(Debug, PartialEq, Eq)]
pub enum RevisionIdsError {
    Exhausted,
    Unassigned(u64),
}

impl fmt::Display for RevisionIdsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exhausted => formatter.write_str("no Word revision ids left in range"),
            Self::Unassigned(id) => write!(formatter, "unassigned session revision id {id}"),
        }
    }
}

impl std::error::Error for RevisionIdsError {}

#[derive(Default)]
pub(crate) struct SaveRevisionIds(BTreeMap<String, u64>);

impl SaveRevisionIds {
    pub(crate) fn placeholder(&mut self, revision_id: &str) -> (u64, f64) {
        let next = self.0.len() as u64 + 1;
        let id = *self.0.entry(revision_id.to_owned()).or_insert(next);
        // A NaN payload keeps the handle outside the space of numeric source IDs.
        (id, f64::from_bits(SAVE_PLACEHOLDER_TAG | id))
    }
}

struct SessionIds {
    first: f64,
    ids: FastSet<u64>,
    projected: bool,
}

impl SessionIds {
    fn placeholder(&self, number: f64) -> Option<u64> {
        if self.projected {
            let id = number.to_bits() ^ SAVE_PLACEHOLDER_TAG;
            return self.ids.contains(&id).then_some(id);
        }
        if number < self.first {
            return None;
        }
        placeholder(number).filter(|id| self.ids.contains(id))
    }

}

fn placeholder(id: f64) -> Option<u64> {
    ((0.0..PLACEHOLDER_LIMIT).contains(&id) && id.fract() == 0.0).then_some(id as u64)
}

pub(crate) fn js_space(character: char) -> bool {
    matches!(
        character,
        '\u{0009}'..='\u{000D}'
            | ' '
            | '\u{00A0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200A}'
            | '\u{2028}'..='\u{2029}'
            | '\u{202F}'
            | '\u{205F}'
            | '\u{3000}'
            | '\u{FEFF}'
    )
}

#[derive(Default)]
struct SiteCount {
    remaining: usize,
    assigned: u32,
}

#[derive(Default)]
struct Collected {
    max: u32,
    used: FastSet<u32>,
    sites: FastMap<u64, SiteCount>,
    reservations: BTreeMap<(String, u32), usize>,
    string_paths: BTreeSet<String>,
    site_count: usize,
    blocks_with_sites: FastSet<*const ()>,
    body_blocks_with_sites: Vec<usize>,
}

fn block_key(block: &BlockContent) -> Option<*const ()> {
    match block {
        BlockContent::Paragraph(block) => Some(Arc::as_ptr(block).cast()),
        BlockContent::Table(block) => Some(Arc::as_ptr(block).cast()),
        BlockContent::BlockSdt(block) => Some(Arc::as_ptr(block).cast()),
        BlockContent::RawXml(_) => None,
    }
}

fn push_pointer(pointer: &mut String, key: &str) {
    pointer.push('/');
    let mut start = 0;
    for (index, character) in key.match_indices(['~', '/']) {
        pointer.push_str(&key[start..index]);
        pointer.push_str(if character == "~" { "~0" } else { "~1" });
        start = index + 1;
    }
    pointer.push_str(&key[start..]);
}

fn field_if_not_skipped<'v>(
    path: &mut String,
    skipped_views: &BTreeSet<String>,
    key: &str,
    value: Option<&'v Value>,
) -> Option<&'v Value> {
    let value = value?;
    let length = path.len();
    push_pointer(path, key);
    let skipped = skipped_views.contains(path.as_str());
    path.truncate(length);
    (!skipped).then_some(value)
}

#[derive(Clone, Copy)]
enum ModelKind {
    Any,
    Paragraph,
    Table,
    Row,
    Cell,
    Tracked,
    Run,
    Hyperlink,
    SimpleField,
    ComplexField,
    Structured,
    FieldTree,
    Shape,
    Scene,
    SceneNode,
}

impl ModelKind {
    fn for_record(self, record: &serde_json::Map<String, Value>) -> Self {
        if !matches!(self, Self::Any) {
            return self;
        }
        match record.get("type").and_then(Value::as_str) {
            Some("paragraph") => Self::Paragraph,
            Some("table") => Self::Table,
            Some("tableRow") => Self::Row,
            Some("tableCell") => Self::Cell,
            Some("insertion" | "deletion" | "moveFrom" | "moveTo") => Self::Tracked,
            Some("run") => Self::Run,
            Some("hyperlink") => Self::Hyperlink,
            Some("simpleField") => Self::SimpleField,
            Some("complexField") => Self::ComplexField,
            Some("shape") => Self::Shape,
            _ => Self::Any,
        }
    }

    fn fields(self, record: &serde_json::Map<String, Value>) -> &'static [&'static str] {
        match self {
            Self::Paragraph => &["content", "pPrIns", "pPrDel", "propertyChanges"],
            Self::Table => &["rows", "propertyChanges"],
            Self::Row => &["cells", "structuralChange", "propertyChanges"],
            Self::Cell => &["content", "structuralChange", "propertyChanges"],
            Self::Tracked => &["info", "content"],
            Self::Run => {
                let drawing = record
                    .get("content")
                    .and_then(Value::as_array)
                    .and_then(|content| match content.as_slice() {
                        [child] => child.get("type").and_then(Value::as_str),
                        _ => None,
                    });
                if matches!(drawing, Some("shape" | "opaqueDrawing")) {
                    &["content", "propertyChanges"]
                } else {
                    &["propertyChanges", "content"]
                }
            }
            Self::Hyperlink => &HYPERLINK_FIELDS,
            Self::SimpleField => &["content", "structuredResult", "fieldTree"],
            Self::ComplexField => &[
                "fieldCode",
                "fieldResult",
                "structuredCode",
                "structuredResult",
                "fieldTree",
            ],
            Self::Structured => &STRUCTURED_FIELDS,
            Self::FieldTree => &FIELD_TREE_FIELDS,
            Self::Shape => &["drawingModel", "textBody", "children", "scene"],
            Self::SceneNode => &SCENE_NODE_FIELDS,
            Self::Any | Self::Scene => &[],
        }
    }

    fn child(self, key: &str) -> Self {
        match (self, key) {
            (Self::SimpleField | Self::ComplexField, "structuredCode" | "structuredResult")
            | (Self::FieldTree, "code" | "result") => Self::Structured,
            (Self::SimpleField | Self::ComplexField, "fieldTree")
            | (Self::FieldTree, "children") => Self::FieldTree,
            (Self::Shape, "scene") => Self::Scene,
            (Self::Scene, "root") | (Self::SceneNode, "children") => Self::SceneNode,
            _ => Self::Any,
        }
    }
}

