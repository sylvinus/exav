// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! Versioned paragraph projections and the target resolver shared by reads, edit batches and the
//! legacy agent helpers.
//!
//! A projection gives each paragraph of a story its text in one revision view. Offsets are
//! half-open UTF-16 positions into that text: every inline atom (hard break, image, control, note
//! reference, field, other embed) occupies one U+FFFC, tabs stay `\t`, and neither the paragraph
//! mark nor the block embeds leading a paragraph are part of it. The accepted view shows pending
//! insertions and hides pending deletions; the original view does the reverse.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use serde::{Deserialize, Serialize};
use exav_office_base::shim::yrs::{Any, Map, MapRef, Out, ReadTxn, Transact};

use crate::docx_edit::batch::{DocumentVersion, EditFailureCode};
use crate::docx_edit::content_controls::Inventory;
use crate::docx_edit::format::{RPR_CHANGE};
use crate::docx_edit::ops::{ChunkKind, capture_pilcrow, utf16_len};
use crate::docx_edit::policy::Ownership;
use crate::docx_edit::segments::is_block_embed;
use crate::docx_edit::sticky_positions::sticky_offset;
use crate::docx_edit::{DEL, EditCtx, EditingDoc, INS, KIND_KEY, Loc, LocRange, OpError, OpResult, PPR_CHANGE, PPR_DEL, PPR_INS, RawOp, StoryRange, map_string, story_ref};

pub use crate::docx_parse::image::DrawingProperties;

/// Which revision projection a read or target uses.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum EditTextView {
    /// Pending insertions included, pending deletions excluded.
    #[default]
    Accepted,
    /// Pending deletions included, pending insertions excluded.
    Original,
}

/// One paragraph addressed by story and paragraph id.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ParagraphTarget {
    pub story: String,
    pub para_id: String,
}

/// A UTF-16 offset into one paragraph's projected text.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TextPosition {
    pub para_id: String,
    pub offset: u32,
}

/// A half-open range of projected text in one story and view.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TextRange {
    pub story: String,
    pub start: TextPosition,
    pub end: TextPosition,
    pub view: EditTextView,
}

/// Where a search looks.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
#[non_exhaustive]
pub enum SearchScope {
    Story { story: String },
    Paragraph(ParagraphTarget),
}

/// The text a step addresses.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
#[non_exhaustive]
pub enum TextTarget {
    /// The paragraph's whole accepted-view text.
    Paragraph(ParagraphTarget),
    /// An explicit range within one paragraph.
    Range(TextRange),
    /// The one exact, case-sensitive, paragraph-local match of `text` in `within`.
    Search {
        text: String,
        within: SearchScope,
        view: EditTextView,
    },
}

impl TextTarget {
}

/// What an inline atom in projected text stands for.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum AtomKind {
    LineBreak,
    Image,
    ContentControl,
    NoteReference,
    Field,
    Other,
}

/// One U+FFFC in projected text that stands for an inline atom.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TextAtom {
    pub offset: u32,
    pub kind: AtomKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drawing: Option<DrawingProperties>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drawings: Vec<DrawingProperties>,
}

pub(crate) fn drawing_from_payload(
    payload: &HashMap<String, Any>,
    image: bool,
) -> Option<DrawingProperties> {
    let Any::Map(properties) = payload.get("docPr")? else {
        return None;
    };
    let text = |key: &str| match properties.get(key) {
        Some(Any::String(value)) if !value.is_empty() => Some(value.to_string()),
        _ => None,
    };
    let live = |key: &str| match payload.get(key) {
        Some(Any::String(value)) if !value.is_empty() => Some(value.to_string()),
        _ => None,
    };
    let (title, descr) = if image {
        (live("title"), live("alt"))
    } else {
        (text("title"), text("descr"))
    };
    let wrap = if image {
        Some(live("wrapType").unwrap_or_else(|| "inline".to_owned()))
    } else {
        None
    };
    let flag = |key: &str| matches!(properties.get(key), Some(Any::Bool(true)));
    let placement = match (wrap.as_deref(), text("placement").as_deref()) {
        (Some("inline"), _) => crate::docx_parse::image::DrawingPlacement::Inline,
        (Some(_), _) | (None, Some("anchor")) => crate::docx_parse::image::DrawingPlacement::Anchor,
        _ => crate::docx_parse::image::DrawingPlacement::Inline,
    };
    let drawing_type = match text("type").as_deref() {
        Some("picture") => crate::docx_parse::image::DrawingType::Picture,
        Some("shape") => crate::docx_parse::image::DrawingType::Shape,
        Some("textBox") => crate::docx_parse::image::DrawingType::TextBox,
        Some("group") => crate::docx_parse::image::DrawingType::Group,
        Some("chart") => crate::docx_parse::image::DrawingType::Chart,
        Some("diagram") => crate::docx_parse::image::DrawingType::Diagram,
        _ => crate::docx_parse::image::DrawingType::Other,
    };
    Some(DrawingProperties {
        doc_pr_id: text("docPrId"),
        name: text("name"),
        title,
        descr,
        hidden: flag("hidden"),
        decorative: flag("decorative"),
        placement,
        drawing_type,
    })
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ParagraphList {
    pub marker: Option<String>,
    pub level: u8,
    pub num_id: String,
    pub format: String,
}

/// Visible units whose view and raw offsets advance together.
#[derive(Clone, Copy, Debug)]
struct Span {
    view: u32,
    raw: u32,
    len: u32,
    stamped: bool,
    atom: bool,
}

/// A paragraph mark's properties and whether it carries a revision.
pub(crate) struct Mark {
    pub properties: BTreeMap<String, Any>,
    pub revision: bool,
}

impl Mark {
}

/// One paragraph of a story projection.
pub(crate) struct ParagraphView {
    pub para_id: String,
    pub style_id: Option<String>,
    pub text: String,
    pub atoms: Vec<TextAtom>,
    spans: Vec<Span>,
    /// Raw intervals of inline units carrying revisions, visible or hidden.
    stamped: Vec<(u32, u32)>,
    suggested_formatting: Vec<(u32, u32)>,
    /// Story index after the previous paragraph mark.
    pub start: u32,
    /// Story index of the first inline unit, after any leading block embeds.
    pub node_start: u32,
    /// Story index of this paragraph's mark.
    pub pilcrow: u32,
    pub mark: Mark,
    /// Its runs carry tracked formatting changes that editing its text would drop.
    pub run_revisions: bool,
    /// Embeds in the inline region, visible or hidden, with their kind.
    pub embeds: Vec<(String, Option<MapRef>)>,
}

impl ParagraphView {
}

/// One story's paragraphs in one view.
pub(crate) struct StoryView {
    pub story: String,
    pub view: EditTextView,
    pub paragraphs: Vec<ParagraphView>,
}

impl StoryView {
}

impl EditingDoc {
}

