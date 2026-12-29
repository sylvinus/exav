// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex, OnceLock};

use crate::docx_parse::serializer::{XmlWriter, js_number};
use exav_office_base::ooxml_opc::PackageBytes;
use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use exav_office_base::shim::yrs::types::Attrs;
use exav_office_base::shim::yrs::{Any, Array as _, Assoc, BranchID, ID, IndexedSequence, Map as YrsMap, Out, ReadTxn, StickyIndex, Text as _, TextRef, Transact};

use crate::docx_edit::control_source::safety_key;
use crate::docx_edit::identity::{OOXML_PARA_ID, PARA_ORIGIN, SOURCE_PARA_ID, SYNTHETIC, SeededParagraph, SourceIndex, SourcePackage, SourcePartInput, SourceStory, SourceStoryKind};
use crate::docx_edit::list_marker::{LEVELS, numbering_level};
use crate::docx_edit::script_fonts::ScriptFontUse;
use crate::docx_edit::structured::source::{CellLayout, CommentWrites, InlineRecord, InlineSource, Pin, Provenance, RawSource, ReadSource, Relocated, Represented, RowLayout, SourceMerge, SourceParts, Step, TableLayout, Witness, story_root};
use crate::docx_edit::structured::{BreakType, Revision, RevisionKind, StoryKind};
use crate::docx_edit::{EditCtx, EditingDoc, RawOp};

type JsonObject = BTreeMap<String, Value>;
pub(crate) type PatchTableStyles = BTreeMap<String, (Option<Value>, Option<Value>)>;

/// Marks state seeded with sequence metadata. State written before sequence numbering
/// lacks this key and keeps cached SEQ results.
pub(crate) const OPAQUE_SEQUENCES: &str = "opaqueSequences";

/// `_kind` of the embed a kept inline element holding content seeds as: its `xml` is written back
/// as it was, and it shows and searches as nothing.
pub(crate) const RAW_INLINE_KIND: &str = "rawInline";

/// Writes the first marker, so a seed keeps the operation ids an earlier seed of the same
/// document gave its stories and session: replicas that seeded it before still converge.
const SEQUENCE_METADATA_CLIENT: u64 = 0x1_0000_05e9;

pub(crate) fn seed_opaque_sequences(document: &EditingDoc, names: &[String], seeded: Option<bool>) {
    let mut txn = document.transact_for(&EditCtx::system(""));
    let session = txn
        .get_map(crate::docx_edit::identity::SESSION)
        .expect("session root is declared by EditingDoc::new");
    let previous = session.get(&txn, OPAQUE_SEQUENCES);
    let depth = document.package_depth.get();
    if let Some(seeded) = seeded {
        debug_assert_eq!(seeded, holds_sequence_fields(&txn, depth));
    }
    if previous.is_none()
        && names.is_empty()
        && !seeded.unwrap_or_else(|| holds_sequence_fields(&txn, depth))
    {
        return;
    }
    let mut opaque_sequences: BTreeSet<String> = names.iter().cloned().collect();
    if let Some(Out::Any(Any::Array(previous))) = &previous {
        opaque_sequences.extend(previous.iter().filter_map(|value| match value {
            Any::String(name) => Some(name.to_string()),
            _ => None,
        }));
    }
    let names = Any::Array(
        opaque_sequences
            .into_iter()
            .map(Any::from)
            .collect::<Vec<_>>()
            .into(),
    );
    if previous.is_some() {
        if previous != Some(Out::Any(names.clone())) {
            session.insert(&mut txn, OPAQUE_SEQUENCES, names);
        }
        return;
    }
    drop(txn);
    let marker = exav_office_base::shim::yrs::Doc::with_client_id(SEQUENCE_METADATA_CLIENT);
    let root = marker.get_or_insert_map(crate::docx_edit::identity::SESSION);
    let mut marker_txn = marker.transact_mut();
    root.insert(&mut marker_txn, OPAQUE_SEQUENCES, names);
    let update = marker_txn.encode_update_v1();
    drop(marker_txn);
    document
        .apply_verbatim_v1(&update)
        .expect("a one-entry session update applies");
}

/// Whether a story embeds anything that names a SEQ field (a field instruction, nested
/// sequence names, shape text). A document without one seeds exactly as before.
fn holds_sequence_fields<T: ReadTxn>(txn: &T, depth: usize) -> bool {
    let Some(stories) = txn.get_map(crate::docx_edit::STORIES) else {
        return false;
    };
    let mut pending: Vec<Out> = crate::docx_edit::live_stories(&stories, txn)
        .map(|(_, value)| value)
        .collect();
    let mut anys: Vec<Any> = Vec::new();
    while let Some(value) = pending.pop() {
        match value {
            Out::YText(text) => pending.extend(
                text.diff(txn, exav_office_base::shim::yrs::types::text::YChange::identity)
                    .into_iter()
                    .map(|chunk| chunk.insert)
                    .filter(|insert| !matches!(insert, Out::Any(Any::String(_)))),
            ),
            Out::YMap(map) => pending.extend(map.iter(txn).map(|(_, value)| value)),
            Out::YArray(array) => pending.extend(array.iter(txn)),
            Out::Any(any) => anys.push(any),
            _ => {}
        }
    }
    for any in &anys {
        let mut values = vec![any];
        while let Some(value) = values.pop() {
            match value {
                Any::String(text) if names_sequence(text, depth) => return true,
                Any::Array(items) => values.extend(items.iter()),
                Any::Map(entries) => values.extend(entries.values()),
                _ => {}
            }
        }
    }
    false
}

/// Whether the embed values a fresh seed writes hold a string with SEQ, as
/// [`holds_sequence_fields`] reads them back; `None` for ops a seed never writes.
fn seeded_sequence_fields<'a>(
    ops: impl IntoIterator<Item = &'a RawOp>,
    depth: usize,
) -> Option<bool> {
    let mut found = false;
    for op in ops {
        match op {
            RawOp::InsertEmbed { kind, payload, .. } if !found => {
                let pilcrow = kind == crate::docx_edit::PILCROW_KIND;
                let mut values: Vec<&Any> = payload
                    .iter()
                    .filter(|(key, _)| {
                        !pilcrow
                            || !matches!(key.as_str(), OOXML_PARA_ID | SOURCE_PARA_ID | PARA_ORIGIN)
                    })
                    .map(|(_, value)| value)
                    .collect();
                found =
                    !payload.iter().any(|(key, _)| key == crate::docx_edit::KIND_KEY) && kind.contains("SEQ");
                while !found && let Some(value) = values.pop() {
                    match value {
                        Any::String(text) => found = names_sequence(text, depth),
                        Any::Array(items) => values.extend(items.iter()),
                        Any::Map(entries) => values.extend(entries.values()),
                        _ => {}
                    }
                }
            }
            RawOp::Insert { .. } | RawOp::Format { .. } | RawOp::InsertEmbed { .. } => {}
            RawOp::SetComment { .. } | RawOp::RemoveComment { .. } | RawOp::SetRawMark { .. } => {}
            RawOp::Delete { .. } | RawOp::SetEmbedAttr { .. } => return None,
        }
    }
    Some(found)
}

/// Whether an embed string names SEQ, leaving out the run a complex field keeps as read.
fn names_sequence(text: &str, depth: usize) -> bool {
    if !text.contains("SEQ") {
        return false;
    }
    if !text.contains("\"sourceRunXml\"") {
        return true;
    }
    let Ok(mut value) = crate::docx_parse::json::reparse_scanned_model::<Value>(text, depth) else {
        return true;
    };
    drop_field_runs(&mut value);
    value.to_string().contains("SEQ")
}

fn drop_field_runs(value: &mut Value) {
    match value {
        Value::Object(object) => {
            object.remove("sourceRunXml");
            object.values_mut().for_each(drop_field_runs);
        }
        Value::Array(items) => items.iter_mut().for_each(drop_field_runs),
        _ => {}
    }
}

/// A parsed node's `w:p` occurrence in its part: read for identity, never seeded.
const SOURCE_ORDINAL: &str = "sourceOrdinal";

#[derive(Clone)]
struct Mark {
    name: String,
    attrs: Vec<(String, Value)>,
}

#[derive(Clone)]
enum UnitContent {
    Text(String),
    Embed { kind: String, payload: JsonObject },
}

#[derive(Clone)]
struct InlineUnit {
    content: UnitContent,
    attrs: JsonObject,
    pm_size: u32,
    marks: Vec<Mark>,
    direct_formatting: Option<Arc<Value>>,
}

#[derive(Debug, PartialEq, Eq)]
struct CommentMark {
    unit: usize,
    start: bool,
    id: String,
}

struct StoryPlan {
    story_id: String,
    units: Vec<InlineUnit>,
    comment_marks: Vec<CommentMark>,
    raw_marks: Vec<RawMark>,
    comment_coverage: Vec<(String, Vec<(u32, u32)>)>,
    /// How many units [`StoryPlan::width`] has measured, and their width.
    measured: (usize, u32),
}

impl StoryPlan {
    /// The story index the next unit gets.
    fn width(&mut self) -> u32 {
        let (count, width) = self.measured;
        let width = width + self.units[count..].iter().map(unit_width).sum::<u32>();
        self.measured = (self.units.len(), width);
        width
    }
}

struct ProjectedCell<'a> {
    paragraph_formatting: Option<Value>,
    run_formatting: Option<Value>,
    attrs: JsonObject,
    content: Cow<'a, [Value]>,
}

struct ProjectedRow<'a> {
    attrs: JsonObject,
    cells: Vec<ProjectedCell<'a>>,
}

struct ProjectedTable<'a> {
    attrs: JsonObject,
    rows: Vec<ProjectedRow<'a>>,
}

#[derive(Clone, Copy)]
struct StoryOptions {
    include_page_breaks: bool,
    append_body_tail: bool,
    seed_comments: bool,
}

struct LoweringContext {
    package_depth: usize,
    styles: StyleResolver,
    theme: Option<Value>,
    source_json: Arc<BTreeMap<String, String>>,
    plans: Vec<StoryPlan>,
    compatibility_mode: u8,
    /// The root story being lowered, for [`Self::paragraphs`].
    root: String,
    /// Every lowered paragraph in document order, nested stories in place.
    paragraphs: Vec<SeededParagraph>,
    opaque_sequences: Vec<String>,
    source: SourceStructure,
    provenance: Provenance,
    /// Each source story's steps from its part's root element.
    locators: HashMap<String, Vec<Step>>,
}

/// A story's source blocks as the save projection sees them when it puts raw XML back: each raw
/// block goes in front of the first following source paragraph that still exists.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum SourceBlock {
    Raw,
    Bookmark,
    /// A paragraph with a source id, which a raw block can be restored in front of.
    Anchor(String),
    /// A table, control or id-less paragraph, which that search skips over.
    Other,
}

/// Source structure the story stream does not carry, retained for batch planning.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceStructure {
    /// Source block order of the stories that hold raw XML blocks.
    #[serde(with = "crate::docx_edit::peer_bootstrap::sorted_map")]
    blocks: HashMap<String, Vec<SourceBlock>>,
    /// Paragraphs whose runs carry tracked formatting changes.
    #[serde(with = "crate::docx_edit::peer_bootstrap::sorted_set")]
    run_revisions: HashSet<(String, String)>,
    #[serde(
        default,
        skip_serializing_if = "HashMap::is_empty",
        with = "crate::docx_edit::peer_bootstrap::sorted_map"
    )]
    restyle_runs: HashMap<(String, String), Vec<Value>>,
    #[serde(skip)]
    seeded_content: HashMap<String, (u32, u32)>,
    #[serde(skip)]
    body_inline_slots: HashMap<String, BTreeMap<u32, BodyInlineSlot>>,
    #[serde(skip)]
    body_paragraph_properties: HashMap<String, BTreeMap<String, Any>>,
    #[serde(skip)]
    raw_marks: HashMap<String, Any>,
    #[serde(skip)]
    patch_table_styles: PatchTableStyles,
}

struct BodyInlineSlot {
    node: usize,
    run_item: Option<usize>,
    field_payload: Option<BTreeMap<String, Any>>,
    attributes: BTreeMap<String, Any>,
}

const RETAINED_PARAGRAPH_PROPERTIES: [&str; 3] = ["tabs", "borders", "shading"];

/// Package context retained after lowering, for planning host edits and exporting in Rust.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SourceMetadata {
    styles: StyleResolver,
    structure: SourceStructure,
    read: ReadSource,
    #[serde(skip)]
    peer_patch_table_styles: OnceLock<PatchTableStyles>,
    #[serde(skip)]
    patch_paragraph_styles: OnceLock<Option<PatchParagraphStyles>>,
    #[serde(skip)]
    pub(crate) preview_shape_sources: Option<crate::docx_edit::bridge::GroupPictureSources>,
}

struct PatchParagraphStyles {
    defaults_supported: bool,
    unsupported: BTreeSet<String>,
    numbered_defaults_supported: bool,
    numbered_styles: BTreeMap<String, bool>,
}

impl PatchParagraphStyles {
}

/// Pilcrow keys seeded from direct formatting with a paragraph-style fallback.
const STYLE_FALLBACK_KEYS: [&str; 24] = [
    "alignment",
    "spaceBefore",
    "spaceAfter",
    "spaceBeforeLines",
    "spaceAfterLines",
    "beforeAutospacing",
    "afterAutospacing",
    "lineSpacing",
    "lineSpacingRule",
    "indentRight",
    "borders",
    "shading",
    "tabs",
    "pageBreakBefore",
    "keepNext",
    "keepLines",
    "widowControl",
    "contextualSpacing",
    "snapToGrid",
    "autoSpaceDE",
    "autoSpaceDN",
    "adjustRightInd",
    "outlineLevel",
    "bidi",
];

/// Every pilcrow key a seeded paragraph resolves through its style.
pub(crate) fn style_resolved_keys() -> impl Iterator<Item = &'static str> {
    STYLE_FALLBACK_KEYS.into_iter().chain([
        "spacingExplicit",
        "indentLeft",
        "indentFirstLine",
        "hangingIndent",
        "defaultTextFormatting",
    ])
}

/// The sides of a `cellMargins` value in twips, `[top, right, bottom, left]`,
/// with `start`/`end` read as left/right (right/left in a `bidi` table).
pub(crate) fn cell_margin_sides(margins: Option<&Value>, bidi: bool) -> [Option<f64>; 4] {
    let margins = margins.filter(|margins| !margins.is_null());
    let (logical_left, logical_right) = if bidi {
        ("end", "start")
    } else {
        ("start", "end")
    };
    let side = |keys: &[&str]| {
        keys.iter().find_map(|key| {
            let side = field(margins, key);
            field(side, "value")
                .or(side)
                .and_then(Value::as_f64)
                .filter(|value| value.is_finite() && *value >= 0.0)
        })
    };
    [
        side(&["top"]),
        side(&["right", logical_right]),
        side(&["bottom"]),
        side(&["left", logical_left]),
    ]
}

/// A table's style resolved for cells the seed never projected.
pub(crate) struct UnseededTableStyle<'a> {
    styles: &'a StyleResolver,
    table: Value,
    theme: Option<Value>,
    columns: usize,
    edge_columns: usize,
}

impl UnseededTableStyle<'_> {
    /// The borders and background color the table's style gives the cell in grid columns
    /// `start_column..end_column` of row `row_index`, as seeding projects them.
    pub(crate) fn cell(
        &self,
        row_index: usize,
        start_column: usize,
        end_column: usize,
        rowspan: usize,
    ) -> (Option<Value>, Option<String>) {
        let table = &self.table;
        let formatting = field(Some(table), "formatting");
        let (style, borders) = table_style_borders(formatting, self.styles);
        let rows = array(field(Some(table), "rows")).len();
        let outer = cell_outer_edges(rows, row_index, start_column, end_column, self.edge_columns);
        let style_cell = table_cell_style_properties(
            table,
            style,
            row_index,
            start_column,
            end_column,
            self.columns,
            rowspan,
            outer,
        );
        let mut attrs = project_cell(
            &json!({}),
            CellOptions {
                is_header: false,
                rowspan,
                grid_width: None,
                first_row: outer[0],
                last_row: outer[1],
                first_column: outer[2],
                last_column: outer[3],
                table_borders: borders,
                style_cell: style_cell.as_ref(),
                default_margins: None,
                theme: self.theme.as_ref(),
                table_bidi: truthy(field(formatting, "bidi")),
            },
        )
        .attrs;
        let background = attrs
            .remove("backgroundColor")
            .and_then(|value| value.as_str().map(str::to_owned));
        (attrs.remove("borders"), background)
    }

    /// Whether the table has a style: its own, else the default table style.
    pub(crate) fn styled(&self) -> bool {
        table_style_borders(field(Some(&self.table), "formatting"), self.styles)
            .0
            .is_some()
    }

    /// The paragraph and run properties the table's style gives the text of the cell in grid
    /// columns `start_column..end_column` of row `row_index`, as seeding projects them.
    pub(crate) fn cell_text(
        &self,
        row_index: usize,
        start_column: usize,
        end_column: usize,
    ) -> (Option<Value>, Option<Value>) {
        let (style, _) = table_style_borders(field(Some(&self.table), "formatting"), self.styles);
        let formatting = |property: &str| {
            table_cell_style_formatting(
                &self.table,
                style,
                row_index,
                start_column,
                end_column,
                self.columns,
                property,
            )
        };
        (formatting("pPr"), formatting("rPr"))
    }
}

/// Style resolution for the text of a cell of a table the seed never projected: what an export
/// writes for it is compared against the styles alone, and what reopening that export seeds
/// resolves through the cell's table style properties as well.
pub(crate) struct CellTextStyle {
    source: Arc<SourceMetadata>,
    styles: StyleResolver,
}

impl std::fmt::Debug for CellTextStyle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CellTextStyle").finish_non_exhaustive()
    }
}

impl CellTextStyle {
    pub(crate) fn new(source: Arc<SourceMetadata>) -> Self {
        let styles = source.styles.clone();
        Self { source, styles }
    }

    /// Resolves through the table style paragraph and run properties of one cell.
    pub(crate) fn set_cell(&mut self, (paragraph, run): (Option<Value>, Option<Value>)) {
        self.styles.set_table_paragraph_formatting(paragraph);
        self.styles.set_table_run_formatting(run);
    }

    /// What an export compares a run of `run_style` in a paragraph of `paragraph_style` against.
    pub(crate) fn exported_run_inheritance(
        &self,
        paragraph_style: Option<&str>,
        run_style: Option<&str>,
    ) -> JsonObject {
        self.source.styles.run_attrs(paragraph_style, run_style)
    }

    /// What an export compares the properties of a paragraph of `paragraph_style` against.
    pub(crate) fn exported_paragraph_inheritance(
        &self,
        paragraph_style: Option<&str>,
    ) -> Option<Value> {
        self.source
            .styles
            .resolve_paragraph_style(paragraph_style)
            .paragraph
            .clone()
    }

    /// The attributes seeding gives a run saved with `formatting` in a paragraph of
    /// `paragraph_style` in the cell.
    pub(crate) fn run_attrs(
        &self,
        paragraph_style: Option<&str>,
        formatting: Value,
    ) -> Result<Vec<(String, Any)>, String> {
        payload(seed_run_attrs(&self.styles, paragraph_style, formatting))
    }

    /// The pilcrow properties seeding gives a paragraph saved with `formatting` in the cell.
    pub(crate) fn paragraph_values(&self, formatting: Value) -> Result<Vec<(String, Any)>, String> {
        let paragraph = json!({ "type": "paragraph", "formatting": formatting, "content": [] });
        payload(para_attrs_to_ppr(paragraph_attrs(
            &paragraph,
            &self.styles,
            &[],
            &[],
            None,
        )))
    }
}

impl SourceMetadata {
    /// Style resolution for the cells of `table`, a table the seed never projected, in the parsed
    /// model shape: `formatting`, `columnWidths` and `rows` with their `formatting` and `cells`.
    pub(crate) fn unseeded_table_style(
        &self,
        table: Value,
        theme: Option<Value>,
    ) -> UnseededTableStyle<'_> {
        let columns = table_column_count(&table);
        let edge_columns = row_total_columns(&table);
        UnseededTableStyle {
            styles: &self.styles,
            table,
            theme,
            columns,
            edge_columns,
        }
    }

    pub(crate) fn table_cell_margins(
        &self,
        style_id: Option<&str>,
        bidi: bool,
    ) -> [Option<f64>; 4] {
        self.styles.table_cell_margins(style_id, bidi)
    }

    pub(crate) fn seed_identity(&self, story: &str) -> Option<(u32, u32)> {
        self.structure.seeded_content.get(story).copied()
    }

    pub(crate) fn body_inline_slot(
        &self,
        paragraph: &str,
        offset: u32,
        field_payload: Option<&BTreeMap<String, Any>>,
        attributes: &BTreeMap<String, Any>,
    ) -> Option<(usize, Option<usize>)> {
        let slot = self
            .structure
            .body_inline_slots
            .get(paragraph)?
            .get(&offset)?;
        (slot.field_payload.as_ref() == field_payload && slot.attributes == *attributes)
            .then_some((slot.node, slot.run_item))
    }

    pub(crate) fn changed_body_paragraph_property(
        &self,
        paragraph: &str,
        attributes: &BTreeMap<String, Any>,
    ) -> Option<&'static str> {
        let seeded = self.structure.body_paragraph_properties.get(paragraph);
        RETAINED_PARAGRAPH_PROPERTIES.into_iter().find(|key| {
            let live = attributes
                .get(*key)
                .filter(|value| !matches!(value, Any::Null | Any::Undefined));
            live != seeded.and_then(|seeded| seeded.get(*key))
        })
    }

    pub(crate) fn patch_table_styles(&self) -> &PatchTableStyles {
        &self.structure.patch_table_styles
    }

    pub(crate) fn read(&self) -> &ReadSource {
        &self.read
    }

    /// The document's numbering definitions.
    pub(crate) fn numbering(&self) -> Arc<crate::docx_parse::NumberingMap> {
        Arc::clone(&self.read.numbering)
    }

    /// The stories holding a paragraph whose source runs carry tracked formatting changes.
    pub(crate) fn run_revision_stories(&self) -> impl Iterator<Item = &str> {
        self.structure
            .run_revisions
            .iter()
            .map(|(story, _)| story.as_str())
    }
}

fn has_run_property_changes(value: &Value) -> bool {
    match value {
        Value::Object(object) => {
            (string(object.get("type")) == Some("run")
                && !array(object.get("propertyChanges")).is_empty())
                || object.values().any(has_run_property_changes)
        }
        Value::Array(values) => values.iter().any(has_run_property_changes),
        _ => false,
    }
}

fn compatibility_mode_from_package(package: Option<&Value>) -> u8 {
    field(field(package, "settings"), "compatibilityFlags")
        .and_then(|flags| field(Some(flags), "compatibilityMode"))
        .and_then(|value| value.as_f64())
        .filter(|value| value.is_finite() && (0.0..=255.0).contains(value))
        .map(|value| value as u8)
        .unwrap_or(12)
}

enum OrderedValue {
    Null,
    Bool(bool),
    Number(serde_json::Number),
    String(String),
    Array(Vec<OrderedValue>),
    Object(Vec<(String, OrderedValue)>),
}

struct OrderedValueVisitor;

impl<'de> Visitor<'de> for OrderedValueVisitor {
    type Value = OrderedValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(OrderedValue::Null)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(OrderedValue::Null)
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(OrderedValue::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(OrderedValue::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(OrderedValue::Number(value.into()))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        serde_json::Number::from_f64(value)
            .map(OrderedValue::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(OrderedValue::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(OrderedValue::String(value))
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element()? {
            values.push(value);
        }
        Ok(OrderedValue::Array(values))
    }

    fn visit_map<A>(self, mut object: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut entries = Vec::new();
        while let Some(entry) = object.next_entry::<String, OrderedValue>()? {
            if entry.0 != SOURCE_ORDINAL {
                entries.push(entry);
            }
        }
        Ok(OrderedValue::Object(entries))
    }
}

impl<'de> Deserialize<'de> for OrderedValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(OrderedValueVisitor)
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StyleResolver {
    enabled: bool,
    styles: BTreeMap<String, Value>,
    #[serde(deserialize_with = "crate::docx_edit::peer_bootstrap::required_option")]
    doc_defaults: Option<Value>,
    #[serde(deserialize_with = "crate::docx_edit::peer_bootstrap::required_option")]
    default_paragraph: Option<String>,
    #[serde(deserialize_with = "crate::docx_edit::peer_bootstrap::required_option")]
    default_table: Option<String>,
    #[serde(deserialize_with = "crate::docx_edit::peer_bootstrap::required_option")]
    default_character: Option<String>,
    #[serde(deserialize_with = "crate::docx_edit::peer_bootstrap::required_option")]
    table_paragraph_formatting: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    table_run_formatting: Option<Value>,
    #[serde(skip)]
    memo: StyleMemo,
}

struct ResolvedParagraphStyle {
    paragraph: Option<Value>,
    run: Option<Arc<Value>>,
    default_run: Option<Arc<Value>>,
}

/// Maximum approximate retained value size across both style memos.
const STYLE_MEMO_BYTES: usize = 4 << 20;

/// Approximate fixed cost charged for every memo entry.
const STYLE_MEMO_ENTRY_BYTES: usize = 64;

/// Paragraph styles grouped by exact lookup result.
#[derive(Default)]
struct ParagraphStyleMemo {
    absent: Option<Arc<ResolvedParagraphStyle>>,
    undefined: Option<Arc<ResolvedParagraphStyle>>,
    styles: HashMap<String, Arc<ResolvedParagraphStyle>>,
}

/// Run styles grouped by exact lookup result.
#[derive(Default)]
struct RunStyleMemo {
    unstyled: Option<Option<Arc<Value>>>,
    styles: HashMap<String, Option<Arc<Value>>>,
}

/// Style memos sharing one retained value budget.
#[derive(Default)]
struct MemoState {
    paragraphs: ParagraphStyleMemo,
    runs: RunStyleMemo,
    bytes: usize,
}

#[derive(Default)]
struct StyleMemo {
    state: Mutex<MemoState>,
}

impl Clone for StyleMemo {
    fn clone(&self) -> Self {
        Self::default()
    }
}

/// Estimates JSON storage from nodes, strings, and object keys.
fn approx_bytes(value: &Value) -> usize {
    32 + match value {
        Value::String(value) => value.len(),
        Value::Array(values) => values.iter().map(approx_bytes).sum(),
        Value::Object(values) => values
            .iter()
            .map(|(key, value)| key.len() + approx_bytes(value))
            .sum(),
        _ => 0,
    }
}

fn object(value: Option<&Value>) -> Option<&Map<String, Value>> {
    value?.as_object()
}

fn array(value: Option<&Value>) -> &[Value] {
    value
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

fn identical_json(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Number(left), Value::Number(right)) => {
            left == right && left.as_f64().map(f64::to_bits) == right.as_f64().map(f64::to_bits)
        }
        (Value::Array(left), Value::Array(right)) => {
            left.len() == right.len()
                && left
                    .iter()
                    .zip(right)
                    .all(|(left, right)| identical_json(left, right))
        }
        (Value::Object(left), Value::Object(right)) => {
            left.len() == right.len()
                && left
                    .iter()
                    .zip(right)
                    .all(|((left_key, left), (right_key, right))| {
                        left_key == right_key && identical_json(left, right)
                    })
        }
        _ => left == right,
    }
}

fn field<'a>(value: Option<&'a Value>, key: &str) -> Option<&'a Value> {
    object(value)?.get(key)
}

fn string(value: Option<&Value>) -> Option<&str> {
    value?.as_str()
}

fn number(value: Option<&Value>) -> Option<f64> {
    value?.as_f64()
}

fn boolean(value: Option<&Value>) -> Option<bool> {
    value?.as_bool()
}

fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(Value::Number(value)) => value.as_f64().is_some_and(|value| value != 0.0),
        Some(Value::String(value)) => !value.is_empty(),
        Some(Value::Array(_) | Value::Object(_)) => true,
    }
}

fn nullish(value: Option<&Value>) -> Value {
    value.cloned().unwrap_or(Value::Null)
}

fn js_string(value: &Value) -> String {
    match value {
        Value::String(value) => value.clone(),
        Value::Number(value) => {
            if let Some(number) = value.as_f64()
                && number.fract() == 0.0
                && number.abs() <= 9_007_199_254_740_991.0
            {
                return format!("{number:.0}");
            }
            value.to_string()
        }
        Value::Bool(value) => value.to_string(),
        Value::Null => "null".to_owned(),
        _ => serde_json::to_string(value).unwrap_or_default(),
    }
}

fn utf16_len(value: &str) -> u32 {
    value.encode_utf16().count() as u32
}

/// Aggregate xml-byte cap for opaque drawing payloads seeded into yrs state.
pub const OPAQUE_SEED_BUDGET_BYTES: u64 = 8 * 1024 * 1024;

pub fn opaque_seed_budget_exceeded(total: u64) -> String {
    format!(
        "opaque drawing seed budget exceeded ({} bytes of opaque xml, budget {} bytes)",
        total, OPAQUE_SEED_BUDGET_BYTES
    )
}

fn opaque_xml_bytes(value: &Value) -> u64 {
    match value {
        Value::Array(items) => items.iter().map(opaque_xml_bytes).sum(),
        Value::Object(map) => {
            let own = match map.get("type").and_then(Value::as_str) {
                Some("opaqueDrawing") => map
                    .get("xml")
                    .and_then(Value::as_str)
                    .map_or(0, |xml| xml.len() as u64),
                _ => 0,
            };
            own + map.values().map(opaque_xml_bytes).sum::<u64>()
        }
        _ => 0,
    }
}

fn ordered_object(
    entries: impl IntoIterator<Item = (impl Into<String>, Value)>,
) -> Vec<(String, Value)> {
    entries
        .into_iter()
        .map(|(key, value)| (key.into(), value))
        .collect()
}

fn ordered_json(entries: &[(String, Value)]) -> String {
    let mut output = String::from("{");
    for (index, (key, value)) in entries.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        output.push_str(&serde_json::to_string(key).unwrap());
        output.push(':');
        js_json_into(value, &mut output);
    }
    output.push('}');
    output
}

fn js_json(value: &Value) -> String {
    let mut out = String::new();
    js_json_into(value, &mut out);
    out
}

/// Appends JSON with JavaScript number formatting.
fn js_json_into(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(value) => out.push_str(&value.to_string()),
        Value::Number(value) => {
            let value = value.as_f64().unwrap_or_default();
            if value == 0.0 {
                out.push('0');
            } else {
                out.push_str(exav_office_base::shim::ryu_js::Buffer::new().format(value));
            }
        }
        Value::String(value) => out.push_str(&serde_json::to_string(value).unwrap()),
        Value::Array(values) => {
            out.push('[');
            for (index, value) in values.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                js_json_into(value, out);
            }
            out.push(']');
        }
        Value::Object(values) => {
            out.push('{');
            for (index, (key, value)) in values.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key).unwrap());
                out.push(':');
                js_json_into(value, out);
            }
            out.push('}');
        }
    }
}

impl OrderedValue {
    fn value(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Bool(value) => Value::Bool(*value),
            Self::Number(value) => Value::Number(value.clone()),
            Self::String(value) => Value::String(value.clone()),
            Self::Array(values) => Value::Array(values.iter().map(Self::value).collect()),
            Self::Object(entries) => Value::Object(
                entries
                    .iter()
                    .map(|(key, value)| (key.clone(), value.value()))
                    .collect(),
            ),
        }
    }

    fn js_json(&self) -> String {
        let mut out = String::new();
        self.js_json_into(&mut out);
        out
    }

    /// Appends JSON in source order with JavaScript number formatting.
    fn js_json_into(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(value) => out.push_str(&value.to_string()),
            Self::Number(value) => {
                let value = value.as_f64().unwrap_or_default();
                if value == 0.0 {
                    out.push('0');
                } else {
                    out.push_str(exav_office_base::shim::ryu_js::Buffer::new().format(value));
                }
            }
            Self::String(value) => out.push_str(&serde_json::to_string(value).unwrap()),
            Self::Array(values) => {
                out.push('[');
                for (index, value) in values.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    value.js_json_into(out);
                }
                out.push(']');
            }
            Self::Object(entries) => {
                out.push('{');
                for (index, (key, value)) in entries.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::to_string(key).unwrap());
                    out.push(':');
                    value.js_json_into(out);
                }
                out.push('}');
            }
        }
    }

    fn insert_source_json(&self, output: &mut BTreeMap<String, String>) {
        output
            .entry(serde_json::to_string(&self.value()).unwrap())
            .or_insert_with(|| self.js_json());
    }

    fn collect_source_json(&self, output: &mut BTreeMap<String, String>) {
        match self {
            Self::Array(values) => {
                for value in values {
                    value.collect_source_json(output);
                }
            }
            Self::Object(entries) => {
                let node_type = entries.iter().find_map(|(key, value)| {
                    (key == "type")
                        .then_some(value)
                        .and_then(|value| match value {
                            Self::String(value) => Some(value.as_str()),
                            _ => None,
                        })
                });
                if matches!(
                    node_type,
                    Some("simpleField" | "complexField" | "shape" | "chart")
                ) {
                    self.insert_source_json(output);
                }
                if matches!(node_type, Some("inlineSdt" | "blockSdt"))
                    && let Some((_, properties)) =
                        entries.iter().find(|(key, _)| key == "properties")
                {
                    properties.insert_source_json(output);
                    if let Self::Object(properties) = properties {
                        for (_, value) in properties
                            .iter()
                            .filter(|(key, _)| matches!(key.as_str(), "listItems" | "dataBinding"))
                        {
                            value.insert_source_json(output);
                        }
                    }
                }
                for (_, value) in entries {
                    value.collect_source_json(output);
                }
            }
            _ => {}
        }
    }
}

fn needs_source_json(value: &Value) -> bool {
    match value {
        Value::Array(values) => values.iter().any(needs_source_json),
        Value::Object(values) => {
            matches!(
                string(values.get("type")),
                Some("simpleField" | "complexField" | "shape" | "chart" | "inlineSdt" | "blockSdt")
            ) || values.values().any(needs_source_json)
        }
        _ => false,
    }
}

fn source_json(value: &Value, values: &BTreeMap<String, String>) -> String {
    let mut value = value.clone();
    strip_source_ordinals(&mut value);
    serde_json::to_string(&value)
        .ok()
        .and_then(|key| values.get(&key).cloned())
        .unwrap_or_else(|| js_json(&value))
}

fn strip_source_ordinals(value: &mut Value) {
    match value {
        Value::Array(values) => values.iter_mut().for_each(strip_source_ordinals),
        Value::Object(values) => {
            values.remove(SOURCE_ORDINAL);
            values.values_mut().for_each(strip_source_ordinals);
        }
        _ => {}
    }
}

/// Removes object nulls recursively while retaining array nulls.
fn drop_nulls_in_place(value: &mut Value) {
    match value {
        Value::Array(values) => values.iter_mut().for_each(drop_nulls_in_place),
        Value::Object(values) => {
            values.retain(|_, value| !value.is_null());
            values.values_mut().for_each(drop_nulls_in_place);
        }
        _ => {}
    }
}

fn drop_nulls(mut value: Value) -> Value {
    drop_nulls_in_place(&mut value);
    value
}

fn map_from_value(value: Value) -> JsonObject {
    match value {
        Value::Object(values) => values
            .into_iter()
            .filter(|(_, value)| !value.is_null())
            .map(|(key, mut value)| {
                drop_nulls_in_place(&mut value);
                (key, value)
            })
            .collect(),
        _ => JsonObject::new(),
    }
}

fn value_from_map(value: &JsonObject) -> Value {
    Value::Object(
        value
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect(),
    )
}

pub(crate) fn any_from_value(value: Value) -> Result<Any, String> {
    match value {
        Value::Null => Ok(Any::Null),
        Value::Bool(value) => Ok(Any::Bool(value)),
        Value::Number(value) if value.is_i64() => Ok(Any::from(value.as_i64().unwrap())),
        Value::Number(value) if value.is_u64() => Any::try_from(value.as_u64().unwrap())
            .map_err(|value| format!("JSON number {value} exceeds the yrs integer range")),
        Value::Number(value) => Ok(Any::Number(
            value
                .as_f64()
                .ok_or_else(|| format!("invalid JSON number {value}"))?,
        )),
        Value::String(value) => Ok(Any::String(Arc::from(value))),
        Value::Array(values) => values
            .into_iter()
            .map(any_from_value)
            .collect::<Result<Vec<_>, _>>()
            .map(Arc::from)
            .map(Any::Array),
        Value::Object(values) => {
            let mut entries = values
                .into_iter()
                .map(|(key, value)| Ok((key, any_from_value(value)?)))
                .collect::<Result<Vec<_>, String>>()?;
            entries.sort_unstable_by(|left, right| left.0.cmp(&right.0));
            Ok(Any::Map(Arc::new(entries.into_iter().collect())))
        }
    }
}

/// One seed's attribute and embed keys and values, so equal ones share an allocation.
#[derive(Default)]
pub(crate) struct SeedAttrs {
    strings: HashSet<Arc<str>>,
    composites: HashMap<String, Any>,
    #[cfg(any())]
    unshared: bool,
}

#[cfg(any())]
thread_local! {
    static UNSHARED_SEED_ATTRS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

impl SeedAttrs {
    #[cfg(not(any()))]
    pub(crate) fn for_seed() -> Self {
        Self::default()
    }

    #[cfg(not(any()))]
    fn unshared(&self) -> bool {
        false
    }

    pub(crate) fn text(&mut self, value: String) -> Arc<str> {
        if self.unshared() {
            return Arc::from(value);
        }
        if let Some(shared) = self.strings.get(value.as_str()) {
            return Arc::clone(shared);
        }
        let shared = Arc::<str>::from(value);
        self.strings.insert(Arc::clone(&shared));
        shared
    }

    fn value(&mut self, value: Value) -> Result<Any, String> {
        if self.unshared() {
            return any_from_value(value);
        }
        match value {
            Value::String(value) => Ok(Any::String(self.text(value))),
            Value::Array(_) | Value::Object(_) => {
                // JSON text keeps 1, 1.0, -0.0, "1" and true apart.
                let text = value.to_string();
                if let Some(shared) = self.composites.get(&text) {
                    return Ok(shared.clone());
                }
                let shared = any_from_value(value)?;
                self.composites.insert(text, shared.clone());
                Ok(shared)
            }
            value => any_from_value(value),
        }
    }

    fn attrs(&mut self, values: JsonObject) -> Result<Attrs, String> {
        let mut entries = values
            .into_iter()
            .map(|(key, value)| Ok((self.text(key), self.value(value)?)))
            .collect::<Result<Vec<_>, String>>()?;
        entries.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        Ok(entries.into_iter().collect())
    }

    /// An embed's payload; its keys are shared when the embed is written.
    fn payload(&mut self, values: JsonObject) -> Result<Vec<(String, Any)>, String> {
        values
            .into_iter()
            .map(|(key, value)| Ok((key, self.value(value)?)))
            .collect()
    }
}

pub(crate) fn payload(values: JsonObject) -> Result<Vec<(String, Any)>, String> {
    values
        .into_iter()
        .map(|(key, value)| Ok((key, any_from_value(value)?)))
        .collect()
}

fn merge_plain(target: Option<&Value>, source: Option<&Value>) -> Option<Value> {
    match (object(target), object(source)) {
        (None, None) => None,
        (Some(target), None) => Some(Value::Object(target.clone())),
        (None, Some(source)) => Some(Value::Object(source.clone())),
        (Some(target), Some(source)) => {
            let mut result = target.clone();
            for (key, value) in source {
                result.insert(key.clone(), value.clone());
            }
            Some(Value::Object(result))
        }
    }
}

fn merge_font_family(target: Option<&Value>, source: &Value) -> Value {
    let mut result = object(target).cloned().unwrap_or_default();
    let source = source.as_object().cloned().unwrap_or_default();
    for (explicit, theme) in [
        ("ascii", "asciiTheme"),
        ("hAnsi", "hAnsiTheme"),
        ("eastAsia", "eastAsiaTheme"),
        ("cs", "csTheme"),
    ] {
        if source.contains_key(explicit) || source.contains_key(theme) {
            result.remove(explicit);
            result.remove(theme);
            if let Some(value) = source.get(explicit) {
                result.insert(explicit.to_owned(), value.clone());
            }
            if let Some(value) = source.get(theme) {
                result.insert(theme.to_owned(), value.clone());
            }
        }
    }
    for (key, value) in source {
        if ![
            "ascii",
            "asciiTheme",
            "hAnsi",
            "hAnsiTheme",
            "eastAsia",
            "eastAsiaTheme",
            "cs",
            "csTheme",
        ]
        .contains(&key.as_str())
        {
            result.insert(key, value);
        }
    }
    Value::Object(result)
}

fn merge_text_formatting(target: Option<&Value>, source: Option<&Value>) -> Option<Value> {
    if object(source).is_none() {
        return target.cloned();
    }
    if object(target).is_none() {
        return source.cloned();
    }
    merge_text_formatting_owned(target.cloned(), source)
}

fn merge_text_formatting_owned(target: Option<Value>, source: Option<&Value>) -> Option<Value> {
    let Some(source_object) = object(source) else {
        return target;
    };
    let Some(Value::Object(mut result)) = target else {
        return source.cloned();
    };
    for (key, value) in source_object {
        if key == "fontFamily" && value.is_object() {
            result.insert(key.clone(), merge_font_family(result.get(key), value));
        } else if key == "color" && value.is_object() {
            let explicit = truthy(field(Some(value), "rgb"))
                || truthy(field(Some(value), "themeColor"))
                || truthy(field(Some(value), "themeTint"))
                || truthy(field(Some(value), "themeShade"));
            if !truthy(field(Some(value), "auto")) || explicit {
                result.insert(key.clone(), value.clone());
            }
        } else if value.is_object() {
            result.insert(
                key.clone(),
                merge_plain(result.get(key), Some(value)).unwrap(),
            );
        } else {
            result.insert(key.clone(), value.clone());
        }
    }
    Some(Value::Object(result))
}

fn merge_style_run_formatting(target: Option<&Value>, source: Option<&Value>) -> Option<Value> {
    let mut result = merge_text_formatting(target, source)?;
    for key in [
        "bold",
        "boldCs",
        "italic",
        "italicCs",
        "allCaps",
        "smallCaps",
        "strike",
        "doubleStrike",
        "outline",
        "shadow",
        "emboss",
        "imprint",
        "hidden",
    ] {
        if let Some(value) = field(source, key).and_then(Value::as_bool) {
            result.as_object_mut()?.insert(
                key.to_owned(),
                Value::Bool(truthy(field(target, key)) ^ value),
            );
        }
    }
    Some(result)
}

fn merge_paragraph_formatting(target: Option<&Value>, source: Option<&Value>) -> Option<Value> {
    let Some(source) = object(source) else {
        return target.cloned();
    };
    let mut result = object(target).cloned().unwrap_or_default();
    if let Some(value) = source
        .get("indentFirstLine")
        .filter(|value| !value.is_null())
    {
        result.insert("indentFirstLine".to_owned(), value.clone());
        match source.get("hangingIndent").filter(|value| !value.is_null()) {
            Some(hanging) => {
                result.insert("hangingIndent".to_owned(), hanging.clone());
            }
            None => {
                result.remove("hangingIndent");
            }
        }
    }
    for (key, value) in source {
        if key == "runProperties" {
            if let Some(merged) = merge_text_formatting(result.get(key), Some(value)) {
                result.insert(key.clone(), merged);
            }
        } else if ["borders", "numPr", "frame"].contains(&key.as_str()) {
            result.insert(
                key.clone(),
                merge_plain(result.get(key), Some(value)).unwrap_or_else(|| value.clone()),
            );
        } else if matches!(key.as_str(), "indentFirstLine" | "hangingIndent") {
            continue;
        } else {
            result.insert(key.clone(), value.clone());
        }
    }
    Some(Value::Object(result))
}

pub(crate) fn package_styles(
    parts: &[(String, Vec<u8>)],
) -> Result<(crate::docx_parse::Theme, Option<Value>), String> {
    let part = |name: &str| {
        parts
            .iter()
            .find(|(path, _)| path == name)
            .map(|(_, bytes)| bytes.as_slice())
    };
    let limits = crate::docx_parse::ParseLimits::default();
    let mut budget = crate::docx_parse::ParseBudget::new(&limits);
    let failed = |error: crate::docx_parse::ParseError| error.to_string();
    let settings =
        crate::docx_parse::parse_settings(part("word/settings.xml"), "word/settings.xml", &mut budget)
            .map_err(failed)?;
    let mut theme = crate::docx_parse::parse_theme(
        part("word/theme/theme1.xml"),
        "word/theme/theme1.xml",
        &mut budget,
    )
    .map_err(failed)?;
    crate::docx_parse::apply_theme_font_lang(&mut theme, settings.theme_font_lang.as_ref());
    let definitions = part("word/styles.xml")
        .filter(|xml| !xml.is_empty())
        .map(|xml| {
            crate::docx_parse::parse_style_definitions(xml, Some(&theme), "word/styles.xml", &mut budget)
                .map_err(failed)
                .and_then(|styles| serde_json::to_value(styles).map_err(|error| error.to_string()))
        })
        .transpose()?;
    Ok((theme, definitions))
}

impl StyleResolver {
    /// Cell margins in twips, `[top, right, bottom, left]`, that the document's
    /// table styles give a table naming `style_id`: that style's
    /// `w:tblCellMar`, else the default table style's, as seeding resolves them.
    pub(crate) fn table_cell_margins(
        &self,
        style_id: Option<&str>,
        bidi: bool,
    ) -> [Option<f64>; 4] {
        let default_style = self.default_style("table");
        let table_style = style_id
            .filter(|id| !id.is_empty())
            .and_then(|id| self.style(id))
            .or(default_style);
        let margins = field(field(table_style, "tblPr"), "cellMargins")
            .filter(|margins| !margins.is_null())
            .or_else(|| field(field(default_style, "tblPr"), "cellMargins"));
        cell_margin_sides(margins, bidi)
    }

    pub(crate) fn render_paragraph(&self, paragraph: &Value) -> (JsonObject, Option<Arc<Value>>) {
        (
            paragraph_attrs(paragraph, self, &[], &[], None),
            paragraph_style_formatting(paragraph, self, None),
        )
    }

    pub(crate) fn render_shape_run_attrs(
        &self,
        run: &Value,
        paragraph_formatting: Option<&Value>,
    ) -> JsonObject {
        let direct = field(Some(run), "formatting");
        let character = self.run_style_own(string(field(direct, "styleId")));
        let merged = self.run_formatting(paragraph_formatting, direct);
        let mut attrs = marks_to_attrs(&run_marks_from_formatting(
            run,
            paragraph_formatting,
            self,
            merged.as_ref(),
        ));
        for key in ["boldCs", "italicCs"] {
            if let Some(value) = field(merged.as_ref(), key).and_then(Value::as_bool) {
                attrs.insert(key.to_owned(), Value::Bool(value));
            }
        }
        if let Some(value) = field(merged.as_ref(), "cs").and_then(Value::as_bool) {
            attrs.insert("complexScript".to_owned(), Value::Bool(value));
        }
        if let Some(hint) = field(field(merged.as_ref(), "fontFamily"), "hint")
            && let Some(fonts) = attrs.get_mut("fontFamily").and_then(Value::as_object_mut)
        {
            fonts.insert("hint".to_owned(), hint.clone());
        }
        if let Some(language) = field(merged.as_ref(), "language").and_then(Value::as_object) {
            let own_language: serde_json::Map<String, Value> = language
                .iter()
                .filter(|(slot, _)| {
                    field(field(direct, "language"), slot).is_some()
                        || field(field(character, "language"), slot).is_some()
                })
                .map(|(slot, value)| (slot.clone(), value.clone()))
                .collect();
            if !own_language.is_empty() {
                attrs.insert("language".to_owned(), Value::Object(own_language));
            }
        }
        attrs
    }

    pub(crate) fn run_attrs(
        &self,
        paragraph_style: Option<&str>,
        run_style: Option<&str>,
    ) -> JsonObject {
        let mut attrs = inherited_run_attrs(self, paragraph_style, run_style);
        let direct = run_style.map(|id| json!({ "styleId": id }));
        let resolved = self.effective_run_formatting(paragraph_style, direct.as_ref());
        for key in ["boldCs", "italicCs"] {
            if let Some(value) = field(resolved.as_ref(), key).and_then(Value::as_bool) {
                attrs.insert(key.to_owned(), Value::Bool(value));
            }
        }
        attrs
    }

    pub(crate) fn new(definitions: Option<&Value>) -> Self {
        let Some(definitions) = object(definitions) else {
            return Self::default();
        };
        let mut resolver = Self {
            enabled: true,
            doc_defaults: definitions.get("docDefaults").cloned(),
            ..Self::default()
        };
        for style in array(definitions.get("styles")) {
            let Some(style_id) = string(field(Some(style), "styleId")) else {
                continue;
            };
            resolver.styles.insert(style_id.to_owned(), style.clone());
        }
        resolver.default_paragraph = resolver.find_default("paragraph").or_else(|| {
            resolver
                .styles
                .contains_key("Normal")
                .then(|| "Normal".to_owned())
        });
        resolver.default_table = resolver.find_default("table");
        resolver.default_character = resolver.find_default("character");
        resolver
    }

    pub(crate) fn for_shape_styles(&self) -> Self {
        let mut styles = self.clone();
        styles.styles.retain(|_, style| {
            matches!(
                style.get("type").and_then(Value::as_str),
                Some("paragraph" | "character")
            )
        });
        styles.default_table = None;
        styles.table_paragraph_formatting = None;
        styles.table_run_formatting = None;
        styles.memo = StyleMemo::default();
        styles
    }

    fn find_default(&self, style_type: &str) -> Option<String> {
        self.styles.iter().find_map(|(id, style)| {
            (string(field(Some(style), "type")) == Some(style_type)
                && truthy(field(Some(style), "default")))
            .then(|| id.clone())
        })
    }

    fn style(&self, style_id: &str) -> Option<&Value> {
        self.styles.get(style_id)
    }

    fn style_chain_contains(&self, style_id: Option<&str>, ancestor_id: &str) -> bool {
        let mut current = style_id;
        let mut seen = HashSet::new();
        while let Some(id) = current {
            if id == ancestor_id {
                return true;
            }
            if !seen.insert(id) {
                break;
            }
            current = string(field(self.style(id), "basedOn"));
        }
        false
    }

    /// The paragraph style a break at the end of a `style_id` paragraph starts (`w:next`): `None`
    /// when it names the same style or no known paragraph style. `None` means the default style.
    #[cfg_attr(not(any()), allow(dead_code))]
    pub(crate) fn next_paragraph_style(&self, style_id: Option<&str>) -> Option<String> {
        let current = style_id.or(self.default_paragraph.as_deref())?;
        let next = string(field(self.style(current), "next"))?;
        (next != current && string(field(self.style(next), "type")) == Some("paragraph"))
            .then(|| next.to_owned())
    }

    fn default_style(&self, style_type: &str) -> Option<&Value> {
        let id = match style_type {
            "paragraph" => self.default_paragraph.as_deref(),
            "table" => self.default_table.as_deref(),
            "character" => self.default_character.as_deref(),
            _ => None,
        };
        id.and_then(|id| self.style(id))
    }

    fn set_table_paragraph_formatting(&mut self, formatting: Option<Value>) -> Option<Value> {
        let previous = std::mem::replace(&mut self.table_paragraph_formatting, formatting);
        let unchanged = match (&previous, &self.table_paragraph_formatting) {
            (None, None) => true,
            (Some(previous), Some(current)) => identical_json(previous, current),
            _ => false,
        };
        if !unchanged {
            self.memo = StyleMemo::default();
        }
        previous
    }

    fn restore_table_paragraph_formatting(&mut self, state: Option<Value>) {
        let _ = self.set_table_paragraph_formatting(state);
    }

    fn set_table_run_formatting(&mut self, formatting: Option<Value>) -> Option<Value> {
        let previous = std::mem::replace(&mut self.table_run_formatting, formatting);
        if previous != self.table_run_formatting {
            self.memo = StyleMemo::default();
        }
        previous
    }

    fn resolve_paragraph_style(&self, style_id: Option<&str>) -> Arc<ResolvedParagraphStyle> {
        let defined_id = style_id.filter(|id| self.style(id).is_some());
        let mut memo = self
            .memo
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let cached = match (style_id, defined_id) {
            (None, _) => memo.paragraphs.absent.as_ref(),
            (_, Some(id)) => memo.paragraphs.styles.get(id),
            _ => memo.paragraphs.undefined.as_ref(),
        };
        if let Some(cached) = cached {
            return Arc::clone(cached);
        }
        let (paragraph, run) = self.resolve_paragraph_style_uncached(style_id);
        let run = run.map(Arc::new);
        let default_character = self
            .default_style("character")
            .and_then(|style| field(Some(style), "rPr"));
        let default_run = if default_character.is_some() {
            merge_style_run_formatting(run.as_deref(), default_character).map(Arc::new)
        } else {
            run.clone()
        };
        let shared_default = default_character.is_none();
        let size = STYLE_MEMO_ENTRY_BYTES
            + defined_id.map_or(0, str::len)
            + [
                paragraph.as_ref(),
                run.as_deref(),
                default_run.as_deref().filter(|_| !shared_default),
            ]
            .into_iter()
            .flatten()
            .map(approx_bytes)
            .sum::<usize>();
        let resolved = Arc::new(ResolvedParagraphStyle {
            paragraph,
            run,
            default_run,
        });
        if memo.bytes + size <= STYLE_MEMO_BYTES {
            memo.bytes += size;
            match (style_id, defined_id) {
                (None, _) => memo.paragraphs.absent = Some(Arc::clone(&resolved)),
                (_, Some(id)) => {
                    memo.paragraphs
                        .styles
                        .insert(id.to_owned(), Arc::clone(&resolved));
                }
                _ => memo.paragraphs.undefined = Some(Arc::clone(&resolved)),
            }
        }
        resolved
    }

    fn resolve_paragraph_style_uncached(
        &self,
        style_id: Option<&str>,
    ) -> (Option<Value>, Option<Value>) {
        let mut paragraph = merge_paragraph_formatting(
            field(self.doc_defaults.as_ref(), "pPr"),
            self.table_paragraph_formatting.as_ref(),
        );
        let mut run = merge_style_run_formatting(
            field(self.doc_defaults.as_ref(), "rPr"),
            self.table_run_formatting.as_ref(),
        );
        let style = style_id
            .and_then(|id| self.style(id))
            .or_else(|| self.default_style("paragraph"));
        if let Some(style) = style {
            paragraph = merge_paragraph_formatting(paragraph.as_ref(), field(Some(style), "pPr"));
            run = merge_style_run_formatting(run.as_ref(), field(Some(style), "rPr"));
        }
        if style_id.is_some() && style.is_none() {
            if let Some(style) = self.default_style("paragraph") {
                paragraph =
                    merge_paragraph_formatting(paragraph.as_ref(), field(Some(style), "pPr"));
                run = merge_style_run_formatting(run.as_ref(), field(Some(style), "rPr"));
            }
        }
        if style_id.is_none() && style.is_none() && self.doc_defaults.is_none() {
            paragraph = merge_paragraph_formatting(
                Some(&json!({
                    "spaceAfter": 160,
                    "lineSpacing": 259,
                    "lineSpacingRule": "auto"
                })),
                self.table_paragraph_formatting.as_ref(),
            );
        }
        (paragraph, run)
    }

    fn resolve_run_style(&self, style_id: Option<&str>) -> Option<Arc<Value>> {
        let defined_id = style_id.filter(|id| self.style(id).is_some());
        let mut memo = self
            .memo
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let cached = match defined_id {
            Some(id) => memo.runs.styles.get(id),
            None => memo.runs.unstyled.as_ref(),
        };
        if let Some(cached) = cached {
            return cached.clone();
        }
        let resolved = self.resolve_run_style_uncached(style_id).map(Arc::new);
        let size = STYLE_MEMO_ENTRY_BYTES
            + defined_id.map_or(0, str::len)
            + resolved.as_deref().map_or(0, approx_bytes);
        if memo.bytes + size <= STYLE_MEMO_BYTES {
            memo.bytes += size;
            match defined_id {
                Some(id) => {
                    memo.runs.styles.insert(id.to_owned(), resolved.clone());
                }
                None => memo.runs.unstyled = Some(resolved.clone()),
            }
        }
        resolved
    }

    fn resolve_run_style_uncached(&self, style_id: Option<&str>) -> Option<Value> {
        let mut result = field(self.doc_defaults.as_ref(), "rPr").cloned();
        result = merge_text_formatting(
            result.as_ref(),
            self.default_style("character")
                .and_then(|style| field(Some(style), "rPr")),
        );
        if let Some(style) = style_id.and_then(|id| self.style(id)) {
            result = merge_text_formatting(result.as_ref(), field(Some(style), "rPr"));
        }
        result
    }

    fn run_style_own(&self, style_id: Option<&str>) -> Option<&Value> {
        style_id
            .and_then(|id| self.style(id))
            .and_then(|style| field(Some(style), "rPr"))
    }

    fn run_formatting(
        &self,
        paragraph_run: Option<&Value>,
        direct: Option<&Value>,
    ) -> Option<Value> {
        let style_id = string(field(direct, "styleId"));
        let inherited = merge_style_run_formatting(paragraph_run, self.run_style_own(style_id));
        merge_text_formatting_owned(inherited, direct)
    }

    pub(crate) fn effective_run_formatting(
        &self,
        paragraph_style: Option<&str>,
        direct: Option<&Value>,
    ) -> Option<Value> {
        let paragraph = self.resolve_paragraph_style(paragraph_style);
        self.run_formatting(paragraph.run.as_deref(), direct)
    }
}

fn mark(name: &str, attrs: Vec<(String, Value)>) -> Mark {
    Mark {
        name: name.to_owned(),
        attrs,
    }
}

fn formatting_to_marks(formatting: Option<&Value>) -> Vec<Mark> {
    let mut marks = Vec::new();
    let Some(formatting) = object(formatting) else {
        return marks;
    };
    if truthy(formatting.get("bold")) {
        marks.push(mark("bold", vec![]));
    }
    if truthy(formatting.get("italic")) {
        marks.push(mark("italic", vec![]));
    }
    if let Some(underline) = object(formatting.get("underline"))
        && string(underline.get("style")) != Some("none")
    {
        marks.push(mark(
            "underline",
            ordered_object([
                (
                    "style",
                    underline.get("style").cloned().unwrap_or(Value::Null),
                ),
                ("color", nullish(underline.get("color"))),
            ]),
        ));
    }
    if truthy(formatting.get("strike")) || truthy(formatting.get("doubleStrike")) {
        marks.push(mark(
            "strike",
            ordered_object([(
                "double",
                Value::Bool(truthy(formatting.get("doubleStrike"))),
            )]),
        ));
    }
    if let Some(color) = object(formatting.get("color"))
        && !truthy(color.get("auto"))
    {
        marks.push(mark(
            "textColor",
            ordered_object([
                ("rgb", nullish(color.get("rgb"))),
                ("themeColor", nullish(color.get("themeColor"))),
                ("themeTint", nullish(color.get("themeTint"))),
                ("themeShade", nullish(color.get("themeShade"))),
            ]),
        ));
    }
    let shading_fill =
        object(formatting.get("shading")).and_then(|shading| object(shading.get("fill")));
    let shading_highlight = shading_fill.and_then(|fill| {
        let pattern =
            string(object(formatting.get("shading")).and_then(|shading| shading.get("pattern")));
        (pattern.is_none() || pattern == Some("clear"))
            .then(|| string(fill.get("rgb")))
            .flatten()
            .filter(|_| !truthy(fill.get("auto")))
            .map(|rgb| {
                if rgb.starts_with('#') {
                    rgb.to_owned()
                } else {
                    format!("#{rgb}")
                }
            })
    });
    let highlight = string(formatting.get("highlight"))
        .filter(|value| *value != "none")
        .map(str::to_owned)
        .or(shading_highlight);
    if let Some(highlight) = highlight {
        marks.push(mark(
            "highlight",
            ordered_object([("color", Value::String(highlight))]),
        ));
    }
    if formatting.contains_key("fontSize") || formatting.contains_key("fontSizeCs") {
        marks.push(mark(
            "fontSize",
            ordered_object([
                ("size", nullish(formatting.get("fontSize"))),
                ("sizeCs", nullish(formatting.get("fontSizeCs"))),
            ]),
        ));
    }
    if let Some(font) = object(formatting.get("fontFamily")) {
        marks.push(mark(
            "fontFamily",
            ordered_object([
                ("ascii", nullish(font.get("ascii"))),
                ("hAnsi", nullish(font.get("hAnsi"))),
                ("eastAsia", nullish(font.get("eastAsia"))),
                ("cs", nullish(font.get("cs"))),
                ("asciiTheme", nullish(font.get("asciiTheme"))),
                ("hAnsiTheme", nullish(font.get("hAnsiTheme"))),
                ("eastAsiaTheme", nullish(font.get("eastAsiaTheme"))),
                ("csTheme", nullish(font.get("csTheme"))),
            ]),
        ));
    }
    match string(formatting.get("vertAlign")) {
        Some("superscript") => marks.push(mark("superscript", vec![])),
        Some("subscript") => marks.push(mark("subscript", vec![])),
        _ => {}
    }
    for (key, name) in [
        ("allCaps", "allCaps"),
        ("smallCaps", "smallCaps"),
        ("emboss", "emboss"),
        ("imprint", "imprint"),
        ("shadow", "textShadow"),
        ("outline", "textOutline"),
        ("hidden", "hidden"),
        ("rtl", "rtl"),
    ] {
        if truthy(formatting.get(key)) {
            marks.push(mark(name, vec![]));
        }
    }
    // Document-grid opt-out (w:snapToGrid, default on): only an authored off
    // becomes a mark, mirroring documentToYrs.
    if formatting.get("snapToGrid") == Some(&Value::Bool(false)) {
        marks.push(mark("snapToGrid", vec![]));
    }
    if ["spacing", "position", "scale", "kerning"]
        .iter()
        .any(|key| formatting.contains_key(*key))
    {
        marks.push(mark(
            "characterSpacing",
            ordered_object([
                ("spacing", nullish(formatting.get("spacing"))),
                ("position", nullish(formatting.get("position"))),
                ("scale", nullish(formatting.get("scale"))),
                ("kerning", nullish(formatting.get("kerning"))),
            ]),
        ));
    }
    if ["ligatures", "contextualAlternates"]
        .iter()
        .any(|key| formatting.contains_key(*key))
    {
        marks.push(mark(
            "typography",
            ordered_object([
                ("ligatures", nullish(formatting.get("ligatures"))),
                (
                    "contextualAlternates",
                    nullish(formatting.get("contextualAlternates")),
                ),
            ]),
        ));
    }
    if let Some(value) = string(formatting.get("emphasisMark")).filter(|value| *value != "none") {
        marks.push(mark(
            "emphasisMark",
            ordered_object([("type", Value::String(value.to_owned()))]),
        ));
    }
    if let Some(value) = string(formatting.get("effect")).filter(|value| *value != "none") {
        marks.push(mark(
            "textEffect",
            ordered_object([("effect", Value::String(value.to_owned()))]),
        ));
    }
    if let Some(value) = formatting.get("modernEffects") {
        marks.push(mark(
            "modernTextEffects",
            ordered_object([("effects", value.clone())]),
        ));
    }
    if let Some(value) = formatting.get("styleId") {
        marks.push(mark(
            "runStyle",
            ordered_object([("styleId", value.clone())]),
        ));
    }
    marks
}

/// The story attributes of a paragraph mark's run defaults (`defaultTextFormatting`), lowered as
/// seeding lowers a run's formatting.
pub(crate) fn mark_run_attrs(defaults: &Any) -> Vec<(String, Any)> {
    serde_json::to_value(defaults)
        .ok()
        .and_then(|value| payload(marks_to_attrs(&formatting_to_marks(Some(&value)))).ok())
        .unwrap_or_default()
}

/// Run attributes held as one field of a mark: (attribute, field, `defaultTextFormatting` key).
const MARK_FIELDS: [(&str, &str, &str); 12] = [
    ("typography", "ligatures", "ligatures"),
    ("typography", "contextualAlternates", "contextualAlternates"),
    ("fontSize", "size", "fontSize"),
    ("fontSize", "sizeCs", "fontSizeCs"),
    ("characterSpacing", "spacing", "spacing"),
    ("characterSpacing", "position", "position"),
    ("characterSpacing", "scale", "scale"),
    ("characterSpacing", "kerning", "kerning"),
    ("emphasisMark", "type", "emphasisMark"),
    ("textEffect", "effect", "effect"),
    ("modernTextEffects", "effects", "modernEffects"),
    ("runStyle", "styleId", "styleId"),
];

/// Boolean run attributes that `defaultTextFormatting` spells the same.
const RUN_FLAGS: [&str; 8] = [
    "bold",
    "italic",
    "allCaps",
    "smallCaps",
    "emboss",
    "imprint",
    "hidden",
    "rtl",
];

fn without_nulls(value: &Any) -> Any {
    match value {
        Any::Map(map) => Any::Map(Arc::new(
            map.iter()
                .filter(|(_, value)| **value != Any::Null)
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
        )),
        _ => value.clone(),
    }
}

/// The inverse of [`mark_run_attrs`]: the `defaultTextFormatting` that lowers to the run
/// formatting in `attrs`, kept to what a typed run saves: revisions, hyperlinks and the grid
/// opt-out drop.
pub(crate) fn mark_run_formatting<'a>(
    attrs: impl IntoIterator<Item = (&'a String, &'a Any)>,
) -> Option<Any> {
    let mut formatting: HashMap<String, Any> = HashMap::new();
    for (key, value) in attrs {
        if *value == Any::Null || *value == Any::Bool(false) {
            continue;
        }
        let field = |name: &str| match value {
            Any::Map(map) => map.get(name).filter(|value| **value != Any::Null).cloned(),
            _ => None,
        };
        let (name, carried) = match key.as_str() {
            flag if RUN_FLAGS.contains(&flag) => (flag, Any::Bool(true)),
            "textShadow" => ("shadow", Any::Bool(true)),
            "textOutline" => ("outline", Any::Bool(true)),
            "superscript" | "subscript" => ("vertAlign", Any::from(key.as_str())),
            "underline" | "fontFamily" => (key.as_str(), without_nulls(value)),
            "textColor" => ("color", without_nulls(value)),
            "strike" if field("double") == Some(Any::Bool(true)) => {
                ("doubleStrike", Any::Bool(true))
            }
            "strike" => ("strike", Any::Bool(true)),
            "highlight" => match value {
                Any::Map(_) => match field("color") {
                    Some(color) => ("highlight", color),
                    None => continue,
                },
                Any::String(color) => match color.strip_prefix('#') {
                    Some(rgb) => {
                        let fill = HashMap::from([("rgb".to_owned(), Any::from(rgb))]);
                        let shading =
                            HashMap::from([("fill".to_owned(), Any::Map(Arc::new(fill)))]);
                        ("shading", Any::Map(Arc::new(shading)))
                    }
                    None => (key.as_str(), value.clone()),
                },
                _ => continue,
            },
            _ => {
                for &(_, from, to) in MARK_FIELDS.iter().filter(|(mark, ..)| *mark == key) {
                    if let Some(value) = field(from) {
                        formatting.insert(to.to_owned(), value);
                    }
                }
                continue;
            }
        };
        formatting.insert(name.to_owned(), carried);
    }
    (!formatting.is_empty()).then(|| Any::Map(Arc::new(formatting)))
}

fn mark_attrs(mark: &Mark) -> Value {
    Value::Object(mark.attrs.iter().cloned().collect())
}

fn marks_to_attrs(marks: &[Mark]) -> JsonObject {
    let boolean_marks = [
        "bold",
        "italic",
        "superscript",
        "subscript",
        "allCaps",
        "smallCaps",
        "emboss",
        "imprint",
        "textShadow",
        "textOutline",
        "hidden",
        "rtl",
    ];
    let mut attrs = JsonObject::new();
    for mark in marks {
        if mark.name == "comment" || mark.name == "footnoteRef" {
            continue;
        }
        if boolean_marks.contains(&mark.name.as_str()) {
            attrs.insert(mark.name.clone(), Value::Bool(true));
        } else if mark.name == "snapToGrid" {
            attrs.insert("snapToGrid".to_owned(), Value::Bool(false));
        } else if mark.name == crate::docx_edit::format::RPR_CHANGE {
            attrs.insert(
                mark.name.clone(),
                mark.attrs
                    .iter()
                    .find(|(key, _)| key == "changes")
                    .map(|(_, value)| value.clone())
                    .unwrap_or(Value::Null),
            );
        } else if mark.name == "highlight" {
            attrs.insert(
                "highlight".to_owned(),
                mark.attrs
                    .iter()
                    .find(|(key, _)| key == "color")
                    .map(|(_, value)| value.clone())
                    .unwrap_or(Value::Null),
            );
        } else if mark.name == crate::docx_edit::format::DIRECTION_SCOPES {
            attrs.insert(
                mark.name.clone(),
                mark.attrs
                    .iter()
                    .find(|(key, _)| key == "scopes")
                    .map(|(_, value)| value.clone())
                    .unwrap_or(Value::Null),
            );
        } else if mark.name == "insertion" || mark.name == "deletion" {
            let get = |name: &str| {
                mark.attrs
                    .iter()
                    .find(|(key, _)| key == name)
                    .map(|(_, value)| value.clone())
                    .unwrap_or(Value::Null)
            };
            attrs.insert(
                if mark.name == "insertion" {
                    "ins".to_owned()
                } else {
                    "del".to_owned()
                },
                drop_nulls(json!({
                    "id": get("revisionId"),
                    "author": get("author"),
                    "date": get("date"),
                    "isMovePair": get("isMovePair").as_bool().filter(|value| *value),
                })),
            );
        } else {
            attrs.insert(mark.name.clone(), drop_nulls(mark_attrs(mark)));
        }
    }
    attrs
}

fn marks_key(marks: &[Mark]) -> String {
    let mut values: Vec<String> = marks
        .iter()
        .filter(|mark| mark.name != "hyperlink" && mark.name != "comment")
        .map(|mark| format!("{}:{}", mark.name, ordered_json(&mark.attrs)))
        .collect();
    values.sort();
    values.join("|")
}

fn with_mark(marks: &[Mark], next: Mark) -> Vec<Mark> {
    let name = next.name.clone();
    marks
        .iter()
        .filter(|mark| mark.name != name)
        .cloned()
        .chain(std::iter::once(next))
        .collect()
}

fn text_unit(text: String, marks: &[Mark]) -> InlineUnit {
    InlineUnit {
        pm_size: utf16_len(&text),
        content: UnitContent::Text(text),
        attrs: marks_to_attrs(marks),
        marks: marks.to_vec(),
        direct_formatting: None,
    }
}

fn embed_unit(kind: &str, payload: JsonObject, marks: &[Mark], pm_size: u32) -> InlineUnit {
    InlineUnit {
        content: UnitContent::Embed {
            kind: kind.to_owned(),
            payload,
        },
        attrs: marks_to_attrs(marks),
        pm_size,
        marks: marks.to_vec(),
        direct_formatting: None,
    }
}

fn run_marks(run: &Value, style_formatting: Option<&Value>, styles: &StyleResolver) -> Vec<Mark> {
    let merged = styles.run_formatting(style_formatting, field(Some(run), "formatting"));
    let mut marks = run_marks_from_formatting(run, style_formatting, styles, merged.as_ref());
    if let Some(Value::Array(scopes)) = field(Some(run), crate::docx_edit::format::DIRECTION_SCOPES)
        && !scopes.is_empty()
    {
        let scopes = vec![("scopes".to_owned(), Value::Array(scopes.clone()))];
        marks.push(mark(crate::docx_edit::format::DIRECTION_SCOPES, scopes));
    }
    marks
}

fn run_marks_from_formatting(
    run: &Value,
    style_formatting: Option<&Value>,
    styles: &StyleResolver,
    merged: Option<&Value>,
) -> Vec<Mark> {
    let formatting = field(Some(run), "formatting");
    let style_id = string(field(formatting, "styleId"));
    let run_style = styles.run_style_own(style_id);
    let mut marks = formatting_to_marks(merged);
    let hyperlink_style = style_id.is_some_and(is_hyperlink_style_name)
        || style_id
            .and_then(|id| styles.style(id))
            .and_then(|style| string(field(Some(style), "name")))
            .is_some_and(is_hyperlink_style_name);
    if hyperlink_style {
        for (property, name) in [("color", "textColor"), ("underline", "underline")] {
            if field(formatting, property).is_none()
                && field(run_style, property).is_some()
                && let Some(mark) = marks.iter_mut().find(|mark| mark.name == name)
            {
                mark.attrs
                    .push(("inheritedHyperlink".to_owned(), Value::Bool(true)));
            }
        }
    }
    if let Some(Value::Array(changes)) = field(Some(run), "propertyChanges") {
        let changes: Vec<_> = changes
            .iter()
            .map(|change| {
                let mut change = change.clone();
                let previous =
                    styles.run_formatting(style_formatting, change.get("previousFormatting"));
                let attrs = marks_to_attrs(&formatting_to_marks(previous.as_ref()));
                if let Some(change) = change.as_object_mut() {
                    change.insert(
                        "previousAttributes".to_owned(),
                        serde_json::to_value(attrs).unwrap(),
                    );
                }
                change
            })
            .collect();
        marks.push(mark(
            crate::docx_edit::format::RPR_CHANGE,
            ordered_object([("changes", Value::Array(changes))]),
        ));
    }
    marks
}

/// The attributes seeding gives a run of `formatting` in a paragraph of `paragraph_style`.
fn seed_run_attrs(
    styles: &StyleResolver,
    paragraph_style: Option<&str>,
    formatting: Value,
) -> JsonObject {
    let paragraph = json!({ "type": "paragraph", "formatting": { "styleId": paragraph_style } });
    let run = json!({ "type": "run", "formatting": formatting });
    let style = paragraph_style_formatting(&paragraph, styles, None);
    marks_to_attrs(&run_marks(&run, style.as_deref(), styles))
}

/// What seeding gives an unformatted run carrying only `run_style` in a paragraph of
/// `paragraph_style`, without the run style reference.
fn inherited_run_attrs(
    styles: &StyleResolver,
    paragraph_style: Option<&str>,
    run_style: Option<&str>,
) -> JsonObject {
    let styled = |id: Option<&str>| id.map_or_else(|| json!({}), |id| json!({ "styleId": id }));
    let paragraph = json!({ "type": "paragraph", "formatting": styled(paragraph_style) });
    let run = json!({ "type": "run", "formatting": styled(run_style) });
    let style = paragraph_style_formatting(&paragraph, styles, None);
    let mut attrs = marks_to_attrs(&run_marks(&run, style.as_deref(), styles));
    attrs.remove("runStyle");
    attrs
}

/// What runs inherit under one package's styles.
#[doc(hidden)]
pub struct RunInheritance(StyleResolver);

impl RunInheritance {
    /// What seeding merges into the marks of a run of `run_style` in a paragraph of
    /// `paragraph_style` before the run's direct formatting.
    #[doc(hidden)]
    pub fn run_attrs(&self, paragraph_style: Option<&str>, run_style: Option<&str>) -> JsonObject {
        self.0.run_attrs(paragraph_style, run_style)
    }

    #[cfg_attr(not(any()), allow(dead_code))]
    #[doc(hidden)]
    pub fn table_run_attrs(
        &mut self,
        paragraph_style: Option<&str>,
        run_style: Option<&str>,
        table_formatting: Value,
    ) -> JsonObject {
        let previous = self.0.set_table_run_formatting(Some(table_formatting));
        let attrs = self.run_attrs(paragraph_style, run_style);
        self.0.set_table_run_formatting(previous);
        attrs
    }

    #[doc(hidden)]
    pub fn paragraph_formatting(
        &mut self,
        paragraph_style: Option<&str>,
        table_formatting: Option<Value>,
    ) -> Option<Value> {
        let previous = self.0.set_table_paragraph_formatting(table_formatting);
        let resolved = self.0.resolve_paragraph_style(paragraph_style);
        let formatting = resolved.paragraph.clone();
        self.0.restore_table_paragraph_formatting(previous);
        formatting
    }

}

fn is_hyperlink_style_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("Hyperlink") || name.eq_ignore_ascii_case("FollowedHyperlink")
}

fn emu_to_pixels(value: f64) -> f64 {
    value / 914_400.0 * 96.0
}

fn with_doc_pr(mut payload: JsonObject, content: &Value) -> JsonObject {
    if let Some(properties) = field(Some(content), "drawing").filter(|value| value.is_object()) {
        payload.insert("docPr".to_owned(), properties.clone());
    }
    payload
}

pub(crate) fn image_payload(image: &Value) -> JsonObject {
    let size = field(Some(image), "size");
    let wrap = field(Some(image), "wrap");
    let position = field(Some(image), "position");
    let transform = field(Some(image), "transform");
    let outline = field(Some(image), "outline");
    let wrap_type = string(field(wrap, "type")).unwrap_or_default();
    let wrap_text = string(field(wrap, "wrapText"));
    let horizontal = field(position, "horizontal");
    let vertical = field(position, "vertical");
    let alignment = string(field(horizontal, "alignment"));
    let css_float = if wrap_type == "inline" || wrap_type == "topAndBottom" {
        "none"
    } else if ["square", "tight", "through"].contains(&wrap_type) {
        if wrap_text == Some("left") {
            "right"
        } else if wrap_text == Some("right") {
            "left"
        } else if matches!(alignment, Some("left" | "right")) {
            alignment.unwrap()
        } else {
            "none"
        }
    } else {
        "none"
    };
    let display_mode = if wrap_type == "inline" {
        "inline"
    } else if wrap_type == "topAndBottom" {
        "block"
    } else if matches!(wrap_type, "behind" | "inFront") || css_float != "none" {
        "float"
    } else {
        "block"
    };
    let mut transforms = Vec::new();
    if let Some(rotation) = number(field(transform, "rotation")).filter(|value| *value != 0.0) {
        transforms.push(format!("rotate({rotation}deg)"));
    }
    if truthy(field(transform, "flipH")) {
        transforms.push("scaleX(-1)".to_owned());
    }
    if truthy(field(transform, "flipV")) {
        transforms.push("scaleY(-1)".to_owned());
    }
    let outline_width = number(field(outline, "width")).filter(|value| *value != 0.0);
    let border_width =
        outline_width.map(|value| (value / 914_400.0 * 96.0 * 100.0).round() / 100.0);
    let border_color =
        string(field(field(outline, "color"), "rgb")).map(|value| format!("#{value}"));
    let border_style = outline_width.map(|_| match string(field(outline, "style")) {
        Some("dot" | "sysDot") => "dotted",
        Some(
            "dash" | "lgDash" | "dashDot" | "lgDashDot" | "lgDashDotDot" | "sysDash" | "sysDashDot"
            | "sysDashDotDot",
        ) => "dashed",
        _ => "solid",
    });
    let axis = |axis: Option<&Value>| {
        axis.map(|axis| {
            json!({
                "relativeTo": nullish(field(Some(axis), "relativeTo")),
                "posOffset": nullish(field(Some(axis), "posOffset")),
                "align": nullish(field(Some(axis), "alignment"))
            })
        })
    };
    map_from_value(json!({
        "src": string(field(Some(image), "src")).unwrap_or_default(),
        "alt": nullish(field(Some(image), "alt")),
        "title": nullish(field(Some(image), "title")),
        "width": number(field(size, "width")).filter(|value| *value != 0.0).map(emu_to_pixels),
        "height": number(field(size, "height")).filter(|value| *value != 0.0).map(emu_to_pixels),
        "rId": nullish(field(Some(image), "rId")),
        "wrapType": wrap_type,
        "displayMode": display_mode,
        "cssFloat": css_float,
        "transform": (!transforms.is_empty()).then(|| transforms.join(" ")),
        "distTop": number(field(wrap, "distT")).map(emu_to_pixels),
        "distBottom": number(field(wrap, "distB")).map(emu_to_pixels),
        "distLeft": number(field(wrap, "distL")).map(emu_to_pixels),
        "distRight": number(field(wrap, "distR")).map(emu_to_pixels),
        "position": position.map(|_| json!({
            "horizontal": axis(horizontal),
            "vertical": axis(vertical),
            "relativeHeight": nullish(field(position, "relativeHeight")),
            "behindDoc": nullish(field(position, "behindDoc"))
        })),
        "borderWidth": border_width,
        "borderColor": border_color,
        "borderColorValue": nullish(field(outline, "color")),
        "borderStyle": border_style,
        "wrapText": wrap_text,
        "hlinkHref": nullish(field(Some(image), "hlinkHref")),
        "cropTop": nullish(field(field(Some(image), "crop"), "top")),
        "cropRight": nullish(field(field(Some(image), "crop"), "right")),
        "cropBottom": nullish(field(field(Some(image), "crop"), "bottom")),
        "cropLeft": nullish(field(field(Some(image), "crop"), "left")),
        "shapeType": nullish(field(Some(image), "shapeType")),
        "opacity": nullish(field(Some(image), "opacity")),
        "effectExtentTop": number(field(field(Some(image), "padding"), "top"))
            .map(emu_to_pixels),
        "effectExtentBottom": number(field(field(Some(image), "padding"), "bottom"))
            .map(emu_to_pixels),
        "effectExtentLeft": number(field(field(Some(image), "padding"), "left"))
            .map(emu_to_pixels),
        "effectExtentRight": number(field(field(Some(image), "padding"), "right"))
            .map(emu_to_pixels),
        "layoutInCell": nullish(field(Some(image), "layoutInCell")),
        "noChangeAspect": nullish(field(Some(image), "noChangeAspect")),
        "allowOverlap": nullish(field(Some(image), "allowOverlap")),
        "horizontalRule": nullish(field(Some(image), "horizontalRule"))
    }))
}

fn shape_payload(shape: &Value, source: &BTreeMap<String, String>) -> JsonObject {
    map_from_value(json!({ "shapeJson": source_json(shape, source) }))
}

pub(crate) fn chart_payload(chart: &Value, source: &BTreeMap<String, String>) -> JsonObject {
    let size = field(Some(chart), "size");
    map_from_value(json!({
        "chartJson": source_json(chart, source),
        "chartType": nullish(field(Some(chart), "chartType")),
        "title": nullish(field(Some(chart), "title")),
        "width": number(field(size, "width")).map(emu_to_pixels).filter(|value| *value > 0.0).unwrap_or(320.0),
        "height": number(field(size, "height")).map(emu_to_pixels).filter(|value| *value > 0.0).unwrap_or(220.0),
        "rId": nullish(field(Some(chart), "rId")),
        "path": nullish(field(Some(chart), "path"))
    }))
}

pub(crate) fn numeric_field_instruction(instruction: &str) -> bool {
    let instruction = instruction.trim();
    !instruction.is_empty() && instruction.bytes().all(|byte| byte.is_ascii_digit())
}

fn flat_field_result(field_value: &Value) -> &[Value] {
    let key = if string(field(Some(field_value), "type")) == Some("simpleField") {
        "content"
    } else {
        "fieldResult"
    };
    array(field(Some(field_value), key))
}

fn structured_field_result(field_value: &Value) -> Option<&[Value]> {
    field(field(Some(field_value), "structuredResult"), "inline")?
        .as_array()
        .map(Vec::as_slice)
}

pub(crate) fn is_closed_pageref(value: &Value) -> bool {
    value["type"] == "complexField"
        && value["fieldType"] == "PAGEREF"
        && ["structuredCode", "structuredResult"]
            .into_iter()
            .all(|key| part_block_count(value, key) == Some(None))
}

pub(crate) fn unlinked_toc_entry_runs(value: &Value) -> Option<&[Value]> {
    if value["type"] != "complexField"
        || value["fieldType"] != "TOC"
        || part_block_count(value, "structuredCode")?.is_some()
        || part_block_count(value, "structuredResult")?.is_none()
    {
        return None;
    }
    let (page, label) = structured_field_result(value)?.split_last()?;
    (is_closed_pageref(page)
        && label.last()?.get("content")?.as_array()?.last()?["type"] == "tab"
        && label.iter().all(|run| {
            run["type"] == "run"
                && array(run.get("content"))
                    .iter()
                    .all(|item| matches!(item["type"].as_str(), Some("text" | "tab")))
        }))
    .then_some(label)
}

fn field_result_runs(field_value: &Value, projected: bool) -> &[Value] {
    match projected {
        true if unlinked_toc_entry_runs(field_value).is_some() => &[],
        true => structured_field_result(field_value).unwrap_or(&[]),
        false => flat_field_result(field_value),
    }
}

fn field_formatting_from_runs<'a>(field_value: &'a Value, runs: &'a [Value]) -> Option<&'a Value> {
    first_field_run_formatting(runs).or_else(|| {
        (string(field(Some(field_value), "type")) == Some("complexField"))
            .then(|| field(Some(field_value), "formatting"))
            .flatten()
    })
}

fn first_field_run_formatting(runs: &[Value]) -> Option<&Value> {
    runs.iter()
        .filter(|child| string(field(Some(child), "type")) == Some("run"))
        .find_map(|child| field(Some(child), "formatting"))
}

fn cached_run_texts(run: &Value) -> impl Iterator<Item = &str> {
    array(field(Some(run), "content"))
        .iter()
        .filter(|content| string(field(Some(content), "type")) == Some("text"))
        .filter_map(|content| string(field(Some(content), "text")))
}

fn cached_result_children(field_value: &Value) -> impl DoubleEndedIterator<Item = &Value> {
    let structured = structured_field_result(field_value);
    structured
        .unwrap_or_else(|| flat_field_result(field_value))
        .iter()
        .filter(move |child| {
            structured.is_some() || string(field(Some(child), "type")) == Some("run")
        })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CachedResultScope {
    Owner,
    OwnerHyperlink,
    OwnerSimpleField,
    Container,
    Nested,
}

fn cached_result_text(
    field_value: &Value,
    runs: &[Value],
    style_formatting: Option<&Value>,
    styles: Option<&StyleResolver>,
    projected: bool,
    show_hidden_text: bool,
) -> (String, Option<String>) {
    let owner_runs = runs
        .iter()
        .filter(|run| string(field(Some(run), "type")) == Some("run"));
    let cached_text: String = owner_runs.clone().flat_map(cached_run_texts).collect();
    let Some(inline) = structured_field_result(field_value) else {
        return (cached_text, None);
    };
    let default_character = styles.and_then(|styles| styles.default_style("character"));
    let default_character_id = string(field(default_character, "styleId"));
    let default_run = field(default_character, "rPr")
        .and_then(|formatting| merge_style_run_formatting(style_formatting, Some(formatting)));
    let flattened_complex_result =
        !projected && string(field(Some(field_value), "type")) == Some("complexField");
    let mut owner_runs = owner_runs.peekable();
    let mut pending: Vec<_> = inline
        .iter()
        .rev()
        .map(|child| (child, CachedResultScope::Owner))
        .collect();
    let mut fragments = Vec::new();
    let mut has_nested_result = false;
    while let Some((node, scope)) = pending.pop() {
        let kind = string(field(Some(node), "type"));
        let (children, child_scope) = match kind {
            Some("run") => {
                if matches!(
                    scope,
                    CachedResultScope::Owner
                        | CachedResultScope::OwnerHyperlink
                        | CachedResultScope::OwnerSimpleField
                ) && let Some(run) =
                    owner_runs.next_if(|run| cached_run_texts(run).eq(cached_run_texts(node)))
                {
                    fragments.extend(cached_run_texts(run));
                } else if matches!(
                    scope,
                    CachedResultScope::Nested | CachedResultScope::OwnerSimpleField
                ) {
                    if !show_hidden_text {
                        let direct = field(Some(node), "formatting");
                        let style_id = string(field(direct, "styleId"));
                        let inherited = if let (Some(styles), Some(default_id)) =
                            (styles, default_character_id)
                            && boolean(field(styles.run_style_own(style_id), "hidden"))
                                == Some(true)
                            && styles.style_chain_contains(style_id, default_id)
                        {
                            style_formatting
                        } else {
                            default_run.as_ref().or(style_formatting)
                        };
                        let formatting =
                            styles.and_then(|styles| styles.run_formatting(inherited, direct));
                        if boolean(field(formatting.as_ref().or(direct), "hidden")) == Some(true) {
                            continue;
                        }
                    }
                    fragments.extend(cached_run_texts(node));
                }
                continue;
            }
            Some("complexField" | "simpleField") => {
                let owner_simple_field =
                    scope == CachedResultScope::Owner && kind == Some("simpleField");
                if projected && owner_simple_field {
                    continue;
                }
                has_nested_result = true;
                let result_scope = if flattened_complex_result && owner_simple_field {
                    CachedResultScope::OwnerSimpleField
                } else {
                    CachedResultScope::Nested
                };
                pending.extend(
                    cached_result_children(node)
                        .rev()
                        .map(|child| (child, result_scope)),
                );
                continue;
            }
            Some("inlineSdt") => (field(Some(node), "content"), CachedResultScope::Container),
            Some("hyperlink") => {
                let children = field(Some(node), "structuredChildren")
                    .filter(|value| !value.is_null())
                    .or_else(|| field(Some(node), "children"));
                if projected && scope == CachedResultScope::Owner {
                    pending.extend(
                        array(children)
                            .iter()
                            .rev()
                            .filter(|child| {
                                string(field(Some(child), "type")) == Some("inlineSdt")
                                    && !has_tracked_control(child, false, false)
                            })
                            .map(|child| (child, CachedResultScope::Container)),
                    );
                    continue;
                }
                let child_scope = if flattened_complex_result && scope == CachedResultScope::Owner {
                    CachedResultScope::OwnerHyperlink
                } else {
                    CachedResultScope::Container
                };
                (children, child_scope)
            }
            _ => continue,
        };
        let child_scope = if matches!(
            scope,
            CachedResultScope::Nested | CachedResultScope::OwnerSimpleField
        ) {
            CachedResultScope::Nested
        } else {
            child_scope
        };
        pending.extend(
            array(children)
                .iter()
                .rev()
                .map(|child| (child, child_scope)),
        );
    }
    let nested_text = has_nested_result.then(|| {
        fragments.extend(owner_runs.flat_map(cached_run_texts));
        fragments.into_iter().collect()
    });
    (cached_text, nested_text)
}

pub(crate) fn nested_field_display_text(
    field_value: &Value,
    projected_children: bool,
) -> Option<String> {
    cached_result_text(
        field_value,
        field_result_runs(field_value, projected_children),
        None,
        None,
        projected_children,
        true,
    )
    .1
}

fn field_payload(
    field_value: &Value,
    style_formatting: Option<&Value>,
    styles: &StyleResolver,
    source: &BTreeMap<String, String>,
) -> (JsonObject, Vec<Mark>) {
    field_payload_with_projection(field_value, style_formatting, styles, source, false)
}

fn field_payload_with_projection(
    field_value: &Value,
    style_formatting: Option<&Value>,
    styles: &StyleResolver,
    source: &BTreeMap<String, String>,
    projected: bool,
) -> (JsonObject, Vec<Mark>) {
    let kind = string(field(Some(field_value), "type")).unwrap_or_default();
    let runs = field_result_runs(field_value, projected);
    let (cached_text, nested_text) = cached_result_text(
        field_value,
        runs,
        style_formatting,
        Some(styles),
        projected,
        false,
    );
    let has_cached_result = !cached_text.is_empty();
    let display_text = nested_text.unwrap_or(cached_text);
    let formatting = field_formatting_from_runs(field_value, runs);
    let merged = merge_text_formatting(style_formatting, formatting);
    (
        map_from_value(json!({
            "fieldType": nullish(field(Some(field_value), "fieldType")),
            "instruction": nullish(field(Some(field_value), "instruction")),
            "displayText": display_text,
            "fieldKind": if kind == "simpleField" { "simple" } else { "complex" },
            "fldLock": boolean(field(Some(field_value), "fldLock")).unwrap_or(false),
            "dirty": boolean(field(Some(field_value), "dirty")).unwrap_or(false),
            "displayMode": string(field(field(Some(field_value), "fieldTree"), "displayMode")).unwrap_or("result"),
            "hasCachedResult": has_cached_result,
            "fieldData": source_json(field_value, source),
            "modelKind": "field"
        })),
        formatting_to_marks(merged.as_ref()),
    )
}

/// The sequences of SEQ fields nested anywhere in a field's code or result.
pub(crate) fn nested_sequence_names(field_value: &Value) -> Vec<String> {
    let mut names = Vec::new();
    let mut seen = HashSet::new();
    let mut pending = Vec::new();
    if let Value::Object(map) = field_value {
        pending.extend(map.values().rev().map(|value| (value, false)));
    }
    while let Some((value, scanned_hyperlink)) = pending.pop() {
        match value {
            Value::Object(map) => {
                if matches!(
                    string(map.get("type")),
                    Some("complexField" | "simpleField")
                ) && let Some(name) = string(map.get("instruction"))
                    .and_then(crate::docx_layout::sequence_fields::sequence_name)
                    && seen.insert(name.clone())
                {
                    names.push(name);
                }
                // Fields nested past the parser's limit stay raw runs of their parent field.
                if string(map.get("type")) == Some("complexField") {
                    for runs in [map.get("fieldCode"), map.get("fieldResult")] {
                        let (mut instructions, mut raw) = (Vec::new(), Vec::new());
                        for run in array(runs) {
                            raw_field_sequence_names(run, &mut instructions, &mut raw);
                        }
                        names.extend(raw.into_iter().filter(|name| seen.insert(name.clone())));
                    }
                }
                if string(map.get("type")) == Some("hyperlink") && !scanned_hyperlink {
                    names.extend(
                        hyperlink_sequence_names(value)
                            .into_iter()
                            .filter(|name| seen.insert(name.clone())),
                    );
                }
                let scanned_hyperlink =
                    scanned_hyperlink || string(map.get("type")) == Some("hyperlink");
                pending.extend(map.values().rev().map(|value| (value, scanned_hyperlink)));
            }
            Value::Array(values) => {
                pending.extend(values.iter().rev().map(|value| (value, scanned_hyperlink)))
            }
            _ => {}
        }
    }
    names
}

pub(crate) fn hyperlink_sequence_names(hyperlink: &Value) -> Vec<String> {
    let mut pending = vec![hyperlink];
    let mut instructions: Vec<Option<String>> = Vec::new();
    let mut names = Vec::new();
    while let Some(node) = pending.pop() {
        let kind = string(field(Some(node), "type"));
        match kind {
            Some("hyperlink") => {
                let children = field(Some(node), "structuredChildren")
                    .or_else(|| field(Some(node), "children"));
                pending.extend(array(children).iter().rev());
            }
            Some("inlineSdt" | "insertion" | "deletion" | "moveFrom" | "moveTo") => {
                pending.extend(array(field(Some(node), "content")).iter().rev());
            }
            Some("simpleField" | "complexField") => {
                names.extend(
                    string(field(Some(node), "instruction"))
                        .and_then(crate::docx_layout::sequence_fields::sequence_name),
                );
                let tree = field(Some(node), "fieldTree");
                let result = field(field(Some(node), "structuredResult"), "inline")
                    .or_else(|| field(field(tree, "result"), "inline"))
                    .or_else(|| {
                        field(
                            Some(node),
                            if kind == Some("simpleField") {
                                "content"
                            } else {
                                "fieldResult"
                            },
                        )
                    });
                pending.extend(array(result).iter().rev());
                if kind == Some("complexField") {
                    let code = field(field(Some(node), "structuredCode"), "inline")
                        .or_else(|| field(field(tree, "code"), "inline"))
                        .or_else(|| field(Some(node), "fieldCode"));
                    pending.extend(array(code).iter().rev());
                }
            }
            Some("run") => {}
            _ => continue,
        }
        if kind != Some("run") {
            continue;
        }
        raw_field_sequence_names(node, &mut instructions, &mut names);
    }
    names
}

/// SEQ names of the fields a run opens as raw `fldChar` and `instrText` content.
fn raw_field_sequence_names(
    run: &Value,
    instructions: &mut Vec<Option<String>>,
    names: &mut Vec<String>,
) {
    for content in array(field(Some(run), "content")) {
        let instruction = match string(field(Some(content), "type")) {
            Some("fieldChar") => match string(field(Some(content), "charType")) {
                Some("begin") => {
                    instructions.push(Some(String::new()));
                    None
                }
                Some("separate") => instructions.last_mut().and_then(Option::take),
                Some("end") => instructions.pop().flatten(),
                _ => None,
            },
            Some("instrText") => {
                if let Some(Some(instruction)) = instructions.last_mut() {
                    instruction.push_str(string(field(Some(content), "text")).unwrap_or_default());
                }
                None
            }
            _ => None,
        };
        names.extend(
            instruction
                .as_deref()
                .and_then(crate::docx_layout::sequence_fields::sequence_name),
        );
    }
}

fn math_payload(math: &Value) -> JsonObject {
    map_from_value(json!({
        "display": nullish(field(Some(math), "display")),
        "ommlXml": nullish(field(Some(math), "ommlXml")),
        "plainText": string(field(Some(math), "plainText")).unwrap_or_default()
    }))
}

fn hyperlink_mark(hyperlink: &Value) -> Mark {
    let href = string(field(Some(hyperlink), "href"))
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            string(field(Some(hyperlink), "anchor"))
                .filter(|value| !value.is_empty())
                .map(|value| format!("#{value}"))
        })
        .unwrap_or_default();
    let mut attrs = ordered_object([
        ("href", Value::String(href)),
        ("tooltip", nullish(field(Some(hyperlink), "tooltip"))),
        ("rId", nullish(field(Some(hyperlink), "rId"))),
    ]);
    if let Some(Value::Bool(history)) = field(Some(hyperlink), "history") {
        attrs.push(("history".to_owned(), Value::Bool(*history)));
    }
    mark("hyperlink", attrs)
}

fn note_ref_unit(id: &Value, note_type: &str, marks: &[Mark]) -> InlineUnit {
    let note_mark = mark(
        "footnoteRef",
        ordered_object([
            ("id", Value::String(js_string(id))),
            ("noteType", Value::String(note_type.to_owned())),
        ]),
    );
    let all_marks: Vec<Mark> = marks
        .iter()
        .cloned()
        .chain(std::iter::once(note_mark))
        .collect();
    embed_unit(
        "noteRef",
        map_from_value(if note_type == "endnote" {
            json!({ "endnoteRefId": id })
        } else {
            json!({ "footnoteRefId": id })
        }),
        &all_marks,
        1,
    )
}

/// The marks a drawing keeps: hidden text and its tracked insertion or deletion.
fn drawing_marks(marks: &[Mark]) -> Vec<Mark> {
    marks
        .iter()
        .filter(|mark| {
            matches!(
                mark.name.as_str(),
                "hidden" | "insertion" | "deletion" | "hyperlink"
            )
        })
        .cloned()
        .collect()
}

/// Returns nonempty text emitted by a run content node.
fn run_content_text(content: &Value) -> Option<&str> {
    string(field(Some(content), "text")).filter(|text| !text.is_empty())
}

/// Whether a run break emits an inline unit.
fn run_content_is_text_wrapping_break(content: &Value) -> bool {
    string(field(Some(content), "breakType")).is_none_or(|kind| kind == "textWrapping")
}

/// Parses a run symbol's Unicode scalar value.
fn run_content_symbol_char(content: &Value) -> Option<char> {
    string(field(Some(content), "char"))
        .and_then(|value| u32::from_str_radix(value, 16).ok())
        .and_then(char::from_u32)
}

/// Counts emitted units without lowering a run content node.
fn run_content_unit_count(content: &Value) -> usize {
    match string(field(Some(content), "type")).unwrap_or_default() {
        "text" => usize::from(run_content_text(content).is_some()),
        "break" => usize::from(run_content_is_text_wrapping_break(content)),
        "symbol" => usize::from(run_content_symbol_char(content).is_some()),
        "footnoteRef" | "endnoteRef" => usize::from(field(Some(content), "id").is_some()),
        "tab" | "softHyphen" | "noBreakHyphen" | "commentReference" | "drawing"
        | "horizontalRule" | "shape" | "chart" | "opaqueDrawing" => 1,
        _ => 0,
    }
}

/// Measures emitted UTF-16 text and single-width embeds without lowering.
fn run_content_width(content: &Value) -> u32 {
    match string(field(Some(content), "type")).unwrap_or_default() {
        "text" => run_content_text(content).map(utf16_len).unwrap_or_default(),
        "symbol" => run_content_symbol_char(content)
            .map(|codepoint| codepoint.len_utf16() as u32)
            .unwrap_or_default(),
        _ => run_content_unit_count(content) as u32,
    }
}

fn run_content_to_units(
    content: &Value,
    marks: &[Mark],
    source: &BTreeMap<String, String>,
) -> Vec<InlineUnit> {
    match string(field(Some(content), "type")).unwrap_or_default() {
        "text" => run_content_text(content)
            .map(|text| vec![text_unit(text.to_owned(), marks)])
            .unwrap_or_default(),
        "tab" => vec![text_unit("\t".to_owned(), marks)],
        "break" if run_content_is_text_wrapping_break(content) => {
            vec![embed_unit("break", JsonObject::new(), marks, 1)]
        }
        "softHyphen" => vec![text_unit("\u{00ad}".to_owned(), marks)],
        "noBreakHyphen" => vec![text_unit("\u{2011}".to_owned(), marks)],
        "symbol" => {
            let Some(codepoint) = run_content_symbol_char(content) else {
                return vec![];
            };
            let font = string(field(Some(content), "font"))
                .filter(|value| !value.is_empty())
                .map(|value| Value::String(value.to_owned()))
                .unwrap_or(Value::Null);
            let symbol_mark = mark(
                "fontFamily",
                ordered_object([
                    ("ascii", font.clone()),
                    ("hAnsi", font.clone()),
                    ("eastAsia", font.clone()),
                    ("cs", font),
                    ("asciiTheme", Value::Null),
                    ("hAnsiTheme", Value::Null),
                    ("eastAsiaTheme", Value::Null),
                    ("csTheme", Value::Null),
                ]),
            );
            vec![text_unit(
                codepoint.to_string(),
                &with_mark(marks, symbol_mark),
            )]
        }
        "commentReference" => {
            let mut value = json!({
                "fieldType": "COMMENT",
                "instruction": "",
                "displayText": "",
                "fieldKind": "simple",
                "fldLock": false,
                "dirty": false,
                "displayMode": "result",
                "hasCachedResult": false,
                "modelKind": "commentReference"
            });
            if let Some(id) = field(Some(content), "id") {
                value
                    .as_object_mut()
                    .unwrap()
                    .insert("commentId".to_owned(), id.clone());
            }
            let revisions: Vec<Mark> = marks
                .iter()
                .filter(|mark| matches!(mark.name.as_str(), "insertion" | "deletion"))
                .cloned()
                .collect();
            vec![embed_unit("field", map_from_value(value), &revisions, 1)]
        }
        "drawing" => vec![embed_unit(
            "image",
            with_doc_pr(
                image_payload(field(Some(content), "image").unwrap_or(&Value::Null)),
                content,
            ),
            &drawing_marks(marks),
            1,
        )],
        "horizontalRule" => vec![embed_unit(
            "horizontalRule",
            map_from_value(json!({"rule": field(Some(content), "rule")})),
            marks,
            1,
        )],
        "shape" => vec![embed_unit(
            "shape",
            with_doc_pr(
                shape_payload(
                    field(Some(content), "shape").unwrap_or(&Value::Null),
                    source,
                ),
                content,
            ),
            &drawing_marks(marks),
            1,
        )],
        "chart" => vec![embed_unit(
            "chart",
            with_doc_pr(
                chart_payload(
                    field(Some(content), "chart").unwrap_or(&Value::Null),
                    source,
                ),
                content,
            ),
            &drawing_marks(marks),
            1,
        )],
        "opaqueDrawing" => {
            let mut payload = map_from_value(json!({
                "kind": field(Some(content), "kind").cloned().unwrap_or(Value::Null),
                "xml": field(Some(content), "xml").cloned().unwrap_or(Value::Null),
            }));
            if let Some(preview) = field(Some(content), "preview").filter(|value| value.is_object())
            {
                payload.insert("preview".to_owned(), json!(image_payload(preview)));
            }
            if let Some(previews) = field(Some(content), "previews").and_then(Value::as_array) {
                payload.insert(
                    "previews".to_owned(),
                    json!(previews.iter().map(image_payload).collect::<Vec<_>>()),
                );
            }
            if let Some(text_box) =
                field(Some(content), "textBox").filter(|value| value.is_object())
            {
                payload.insert(
                    "textBoxJson".to_owned(),
                    Value::String(source_json(text_box, source)),
                );
            }
            vec![embed_unit(
                "opaqueDrawing",
                with_doc_pr(payload, content),
                &drawing_marks(marks),
                1,
            )]
        }
        "footnoteRef" => field(Some(content), "id")
            .map(|id| note_ref_unit(id, "footnote", marks))
            .into_iter()
            .collect(),
        "endnoteRef" => field(Some(content), "id")
            .map(|id| note_ref_unit(id, "endnote", marks))
            .into_iter()
            .collect(),
        _ => vec![],
    }
}

fn run_to_units(
    run: &Value,
    style_formatting: Option<&Value>,
    styles: &StyleResolver,
    extra_marks: &[Mark],
    source: &BTreeMap<String, String>,
) -> Vec<InlineUnit> {
    let marks: Vec<Mark> = run_marks(run, style_formatting, styles)
        .into_iter()
        .chain(extra_marks.iter().cloned())
        .collect();
    let direct = field(Some(run), "formatting").map(|formatting| Arc::new(formatting.clone()));
    array(field(Some(run), "content"))
        .iter()
        .flat_map(|content| {
            let mut units = run_content_to_units(content, &marks, source);
            let replayed = match string(field(Some(content), "type")) {
                Some("shape") => field(field(Some(content), "shape"), "drawingRunXml")
                    .and_then(Value::as_str)
                    .is_some(),
                Some("opaqueDrawing") => string(field(Some(content), "kind")) == Some("drawingRun"),
                _ => false,
            };
            if replayed {
                for unit in &mut units {
                    if let UnitContent::Embed { payload, .. } = &mut unit.content {
                        payload.insert(
                            "sourceRun".to_owned(),
                            json!({
                                "formatting": field(Some(run), "formatting").cloned().unwrap_or_else(|| json!({})),
                                "attributes": unit.attrs,
                                "propertyChanges": field(Some(run), "propertyChanges"),
                            }),
                        );
                    }
                }
            }
            units
        })
        .map(|mut unit| {
            unit.direct_formatting = direct.clone();
            unit
        })
        .collect()
}

fn has_tracked_control(value: &Value, control: bool, revision: bool) -> bool {
    let mut pending = vec![(value, control, revision)];
    while let Some((node, control, revision)) = pending.pop() {
        let kind = string(field(Some(node), "type"));
        let control = control || kind == Some("inlineSdt");
        let revision =
            revision || matches!(kind, Some("insertion" | "deletion" | "moveFrom" | "moveTo"));
        if control && revision {
            return true;
        }
        let children = match kind {
            Some("inlineSdt" | "insertion" | "deletion" | "moveFrom" | "moveTo") => {
                field(Some(node), "content")
            }
            Some("hyperlink") => {
                field(Some(node), "structuredChildren").or_else(|| field(Some(node), "children"))
            }
            _ => None,
        };
        pending.extend(
            array(children)
                .iter()
                .map(|child| (child, control, revision)),
        );
    }
    false
}

fn hyperlink_to_units(
    hyperlink: &Value,
    style_formatting: Option<&Value>,
    styles: &StyleResolver,
    extra_marks: &[Mark],
    source: &BTreeMap<String, String>,
    opaque_sequences: &mut Vec<String>,
) -> Vec<InlineUnit> {
    let mut units = Vec::new();
    let link = hyperlink_mark(hyperlink);
    let children =
        field(Some(hyperlink), "structuredChildren").or_else(|| field(Some(hyperlink), "children"));
    for child in array(children) {
        match string(field(Some(child), "type")).unwrap_or_default() {
            "run" => {
                let marks: Vec<Mark> = extra_marks
                    .iter()
                    .cloned()
                    .chain(std::iter::once(link.clone()))
                    .collect();
                units.extend(run_to_units(
                    child,
                    style_formatting,
                    styles,
                    &marks,
                    source,
                ));
            }
            "simpleField" | "complexField" => {
                opaque_sequences.extend(nested_sequence_names(child));
                let (payload, marks) = field_payload(child, style_formatting, styles, source);
                let marks: Vec<Mark> = marks
                    .into_iter()
                    .chain(extra_marks.iter().cloned())
                    .chain(std::iter::once(link.clone()))
                    .collect();
                units.push(embed_unit("field", payload, &marks, 1));
            }
            "mathEquation" => {
                let marks: Vec<Mark> = extra_marks
                    .iter()
                    .cloned()
                    .chain(std::iter::once(link.clone()))
                    .collect();
                units.push(embed_unit("math", math_payload(child), &marks, 1));
            }
            "inlineSdt"
                if extra_marks
                    .iter()
                    .any(|mark| matches!(mark.name.as_str(), "insertion" | "deletion"))
                    || has_tracked_control(child, false, false) =>
            {
                let marks: Vec<Mark> = extra_marks
                    .iter()
                    .cloned()
                    .chain(std::iter::once(link.clone()))
                    .collect();
                units.push(embed_unit(
                    "sdt",
                    sdt_payload(child, style_formatting, styles, source, opaque_sequences),
                    &marks,
                    2,
                ));
            }
            _ => {}
        }
    }
    units
}

fn field_to_units(
    value: &Value,
    style_formatting: Option<&Value>,
    styles: &StyleResolver,
    source: &BTreeMap<String, String>,
    projection_id: usize,
    opaque_sequences: &mut Vec<String>,
) -> Vec<InlineUnit> {
    if numeric_field_instruction(string(field(Some(value), "instruction")).unwrap_or_default())
        || string(field(Some(value), "type")) != Some("complexField")
    {
        opaque_sequences.extend(nested_sequence_names(value));
        let (payload, marks) = field_payload(value, style_formatting, styles, source);
        return vec![embed_unit("field", payload, &marks, 1)];
    }
    let result = structured_field_result(value).unwrap_or(&[]);
    let code = array(field(field(Some(value), "structuredCode"), "inline"));
    let entry_runs = unlinked_toc_entry_runs(value).map_or(0, |runs| runs.len());
    let projected_children = code
        .iter()
        .enumerate()
        .map(|(index, child)| (-(index as isize) - 1, child))
        .chain(
            result
                .iter()
                .enumerate()
                .map(|(index, child)| (index as isize, child)),
        );
    let mut units = Vec::new();
    let mut children = Vec::new();
    for (index, child) in projected_children {
        let mut projected = match string(field(Some(child), "type")) {
            Some("run") if index >= 0 && (index as usize) < entry_runs => {
                run_to_units(child, style_formatting, styles, &[], source)
            }
            Some("hyperlink") => {
                opaque_sequences.extend(hyperlink_sequence_names(child));
                hyperlink_to_units(
                    child,
                    style_formatting,
                    styles,
                    &[],
                    source,
                    opaque_sequences,
                )
            }
            Some("simpleField") => {
                opaque_sequences.extend(nested_sequence_names(child));
                let (payload, marks) = field_payload(child, style_formatting, styles, source);
                vec![embed_unit("field", payload, &marks, 1)]
            }
            _ => continue,
        };
        let items: Vec<Value> = projected.iter().map(|unit| match &unit.content {
            UnitContent::Text(text) => json!({"kind":"text", "text":text, "attributes":unit.attrs}),
            UnitContent::Embed {kind, payload} => json!({"kind":"embed", "embedKind":kind, "payload":payload, "attributes":unit.attrs}),
        }).collect();
        children.push(json!({"index":index, "items":items}));
        for unit in &mut projected {
            unit.attrs.insert(
                "fieldResult".to_owned(),
                json!({"id":projection_id, "index":index}),
            );
        }
        units.extend(projected);
    }
    let sequence_owner = string(field(Some(value), "instruction"))
        .and_then(crate::docx_layout::sequence_fields::sequence_name)
        .is_some();
    if children.is_empty() || sequence_owner {
        opaque_sequences.extend(nested_sequence_names(value));
    } else {
        let mut visible = value.clone();
        visible["fieldResult"] = Value::Array(
            result
                .iter()
                .filter(|child| string(field(Some(child), "type")) == Some("run"))
                .cloned()
                .collect(),
        );
        opaque_sequences.extend(nested_sequence_names(&visible));
    }
    let (mut payload, marks) = field_payload_with_projection(
        value,
        style_formatting,
        styles,
        source,
        !children.is_empty(),
    );
    if !children.is_empty() {
        payload.insert(
            "resultProjection".to_owned(),
            json!({"id":projection_id, "children":children}),
        );
    }
    if ["structuredCode", "structuredResult"]
        .iter()
        .any(|key| matches!(part_block_count(value, key), Some(Some(_))))
    {
        let projection = if entry_runs > 0 {
            "unlinkedToc"
        } else {
            "standard"
        };
        payload.insert("spanningFieldProjection".to_owned(), json!(projection));
    }
    units.push(embed_unit("field", payload, &marks, 1));
    units
}

fn tracked_mark(info: &Value, kind: &str, is_move_pair: bool) -> Mark {
    mark(
        kind,
        ordered_object([
            ("revisionId", nullish(field(Some(info), "id"))),
            ("author", nullish(field(Some(info), "author"))),
            ("date", nullish(field(Some(info), "date"))),
            ("isMovePair", Value::Bool(is_move_pair)),
        ]),
    )
}

fn tracked_to_units(
    content: &Value,
    style_formatting: Option<&Value>,
    styles: &StyleResolver,
    source: &BTreeMap<String, String>,
    opaque_sequences: &mut Vec<String>,
) -> Vec<InlineUnit> {
    tracked_to_units_in_control(
        content,
        style_formatting,
        styles,
        source,
        opaque_sequences,
        false,
    )
}

fn tracked_to_units_in_control(
    content: &Value,
    style_formatting: Option<&Value>,
    styles: &StyleResolver,
    source: &BTreeMap<String, String>,
    opaque_sequences: &mut Vec<String>,
    in_control: bool,
) -> Vec<InlineUnit> {
    let content_type = string(field(Some(content), "type")).unwrap_or_default();
    let kind = if matches!(content_type, "insertion" | "moveTo") {
        "insertion"
    } else {
        "deletion"
    };
    let marker = tracked_mark(
        field(Some(content), "info").unwrap_or(&Value::Null),
        kind,
        matches!(content_type, "moveFrom" | "moveTo"),
    );
    let mut units = Vec::new();
    for child in array(field(Some(content), "content")) {
        if string(field(Some(child), "type")) == Some("run") {
            units.extend(run_to_units(
                child,
                style_formatting,
                styles,
                std::slice::from_ref(&marker),
                source,
            ));
        } else if string(field(Some(child), "type")) == Some("hyperlink") {
            opaque_sequences.extend(hyperlink_sequence_names(child));
            let linked = hyperlink_to_units(
                child,
                style_formatting,
                styles,
                std::slice::from_ref(&marker),
                source,
                opaque_sequences,
            );
            units.extend(linked);
        } else if in_control
            || string(field(Some(child), "type")) == Some("inlineSdt")
            || has_tracked_control(child, false, true)
        {
            let inherited = marks_to_attrs(std::slice::from_ref(&marker));
            for mut unit in inline_container_units(
                child,
                style_formatting,
                styles,
                source,
                opaque_sequences,
                in_control,
            ) {
                let mut attrs = inherited.clone();
                attrs.extend(unit.attrs);
                unit.attrs = attrs;
                if !unit.marks.iter().any(|mark| mark.name == marker.name) {
                    unit.marks.push(marker.clone());
                }
                units.push(unit);
            }
        }
    }
    units
}

fn inline_container_units(
    child: &Value,
    style_formatting: Option<&Value>,
    styles: &StyleResolver,
    source: &BTreeMap<String, String>,
    opaque_sequences: &mut Vec<String>,
    in_control: bool,
) -> Vec<InlineUnit> {
    match string(field(Some(child), "type")).unwrap_or_default() {
        "run" => run_to_units(child, style_formatting, styles, &[], source),
        "hyperlink" => {
            opaque_sequences.extend(hyperlink_sequence_names(child));
            hyperlink_to_units(
                child,
                style_formatting,
                styles,
                &[],
                source,
                opaque_sequences,
            )
        }
        "simpleField" | "complexField" => {
            opaque_sequences.extend(nested_sequence_names(child));
            let (payload, marks) = field_payload(child, style_formatting, styles, source);
            vec![embed_unit("field", payload, &marks, 1)]
        }
        "inlineSdt" => vec![embed_unit(
            "sdt",
            sdt_payload(child, style_formatting, styles, source, opaque_sequences),
            &[],
            2,
        )],
        "mathEquation" => vec![embed_unit("math", math_payload(child), &[], 1)],
        "insertion" | "deletion" | "moveFrom" | "moveTo" => tracked_to_units_in_control(
            child,
            style_formatting,
            styles,
            source,
            opaque_sequences,
            in_control,
        ),
        _ => Vec::new(),
    }
}

fn sdt_properties_attrs(properties: &Value, source: &BTreeMap<String, String>) -> JsonObject {
    map_from_value(json!({
        "sdtType": nullish(field(Some(properties), "sdtType")),
        "id": nullish(field(Some(properties), "id")),
        "alias": nullish(field(Some(properties), "alias")),
        "tag": nullish(field(Some(properties), "tag")),
        "lock": nullish(field(Some(properties), "lock")),
        "placeholder": nullish(field(Some(properties), "placeholder")),
        "showingPlaceholder": boolean(field(Some(properties), "showingPlaceholder")).unwrap_or(false),
        "dateFormat": nullish(field(Some(properties), "dateFormat")),
        "listItems": field(Some(properties), "listItems").map(|value| source_json(value, source)),
        "checked": nullish(field(Some(properties), "checked")),
        "dataBinding": field(Some(properties), "dataBinding").map(|value| source_json(value, source)),
        "multiLine": nullish(field(Some(properties), "multiLine")),
        "rawPropertiesXml": nullish(field(Some(properties), "rawPropertiesXml")),
        "rawEndPropertiesXml": nullish(field(Some(properties), "rawEndPropertiesXml"))
    }))
}

fn sdt_payload(
    sdt: &Value,
    style_formatting: Option<&Value>,
    styles: &StyleResolver,
    source: &BTreeMap<String, String>,
    opaque_sequences: &mut Vec<String>,
) -> JsonObject {
    let mut content = Vec::new();
    let append = |content: &mut Vec<Value>, unit: InlineUnit| match unit.content {
        UnitContent::Text(text) if text == "\t" => {
            content.push(json!({ "kind": "tab", "attrs": value_from_map(&unit.attrs) }));
        }
        UnitContent::Text(text) => {
            if let Some(previous) = content.last_mut()
                && string(field(Some(&*previous), "kind")) == Some("text")
                && field(Some(&*previous), "attrs") == Some(&value_from_map(&unit.attrs))
            {
                if let Some(Value::String(previous_text)) = previous
                    .as_object_mut()
                    .and_then(|value| value.get_mut("text"))
                {
                    previous_text.push_str(&text);
                }
            } else {
                content.push(json!({
                    "kind": "text",
                    "text": text,
                    "attrs": value_from_map(&unit.attrs)
                }));
            }
        }
        UnitContent::Embed { kind, payload } => {
            content.push(json!({
                "kind": kind,
                "payload": value_from_map(&payload),
                "attrs": value_from_map(&unit.attrs)
            }));
        }
    };
    for child in array(field(Some(sdt), "content")) {
        match string(field(Some(child), "type")).unwrap_or_default() {
            "run" => {
                for unit in run_to_units(child, style_formatting, styles, &[], source) {
                    append(&mut content, unit);
                }
            }
            "hyperlink" => {
                opaque_sequences.extend(hyperlink_sequence_names(child));
                for unit in hyperlink_to_units(
                    child,
                    style_formatting,
                    styles,
                    &[],
                    source,
                    opaque_sequences,
                ) {
                    append(&mut content, unit);
                }
            }
            "simpleField" | "complexField" => {
                opaque_sequences.extend(nested_sequence_names(child));
                let (payload, marks) = field_payload(child, style_formatting, styles, source);
                append(&mut content, embed_unit("field", payload, &marks, 1));
            }
            "inlineSdt" => append(
                &mut content,
                embed_unit(
                    "sdt",
                    sdt_payload(child, style_formatting, styles, source, opaque_sequences),
                    &[],
                    1,
                ),
            ),
            "mathEquation" => append(
                &mut content,
                embed_unit("math", math_payload(child), &[], 1),
            ),
            "insertion" | "deletion" | "moveFrom" | "moveTo" => {
                for unit in tracked_to_units_in_control(
                    child,
                    style_formatting,
                    styles,
                    source,
                    opaque_sequences,
                    true,
                ) {
                    append(&mut content, unit);
                }
            }
            _ => {}
        }
    }
    let properties = field(Some(sdt), "properties").unwrap_or(&Value::Null);
    let mut result = sdt_properties_attrs(properties, source);
    result.insert(
        "propertiesJson".to_owned(),
        Value::String(source_json(properties, source)),
    );
    result.insert("content".to_owned(), Value::Array(content));
    result
}

fn paragraph_style_formatting(
    paragraph: &Value,
    styles: &StyleResolver,
    extra: Option<&Value>,
) -> Option<Arc<Value>> {
    let style_id = string(field(field(Some(paragraph), "formatting"), "styleId"));
    let style = styles
        .enabled
        .then(|| styles.resolve_paragraph_style(style_id).run.clone())
        .flatten();
    if object(extra).is_none() {
        return style;
    }
    merge_text_formatting(style.as_deref(), extra).map(Arc::new)
}

/// Note number marks carry no story unit, so the run boundary cache is the only
/// place a saved paragraph can learn they were there.
fn note_ref_mark_types(run: &Value) -> Vec<Value> {
    array(field(Some(run), "content"))
        .iter()
        .filter_map(
            |content| match string(field(Some(content), "type")).unwrap_or_default() {
                "footnoteRefMark" => Some(Value::String("footnote".to_owned())),
                "endnoteRefMark" => Some(Value::String("endnote".to_owned())),
                _ => None,
            },
        )
        .collect()
}

fn units_text(units: &[InlineUnit]) -> String {
    units
        .iter()
        .map(|unit| match &unit.content {
            UnitContent::Text(text) => text.clone(),
            UnitContent::Embed { payload, .. } => payload
                .get("footnoteRefId")
                .or_else(|| payload.get("endnoteRefId"))
                .map(js_string)
                .unwrap_or_default(),
        })
        .collect()
}

fn unit_story_text(unit: &InlineUnit) -> &str {
    match &unit.content {
        UnitContent::Text(text) => text,
        UnitContent::Embed { .. } => "\u{fffc}",
    }
}

/// `w:br w:type="page"|"column"`, which the story carries as a block embed
/// beside the paragraph instead of as an inline unit.
fn flow_break_type(content: &Value) -> Option<&'static str> {
    if string(field(Some(content), "type")) != Some("break") {
        return None;
    }
    match string(field(Some(content), "breakType")) {
        Some("page") => Some("page"),
        Some("column") => Some("column"),
        _ => None,
    }
}

/// Where a run's flow breaks sit in its text. They occupy no story unit, so
/// the save projection rebuilds them from these offsets.
fn flow_break_offsets(run: &Value, source: &BTreeMap<String, String>) -> Vec<Value> {
    let contents = array(field(Some(run), "content"));
    if !contents.iter().any(|item| flow_break_type(item).is_some()) {
        return Vec::new();
    }
    let mut breaks = Vec::new();
    let mut offset = 0usize;
    for content in contents {
        if let Some(kind) = flow_break_type(content) {
            breaks.push(json!({ "offset": offset, "type": kind }));
            continue;
        }
        offset += units_text(&run_content_to_units(content, &[], source))
            .encode_utf16()
            .count();
    }
    breaks
}

fn run_boundary(
    run: &Value,
    units: &[InlineUnit],
    source: &BTreeMap<String, String>,
) -> Option<Value> {
    if units
        .iter()
        .any(|unit| matches!(&unit.content, UnitContent::Embed { kind, .. } if kind != "noteRef"))
    {
        return None;
    }
    let keys: Vec<_> = units.iter().map(|unit| marks_key(&unit.marks)).collect();
    if keys
        .first()
        .is_some_and(|first| keys.iter().any(|key| key != first))
    {
        return None;
    }
    let note_marks = note_ref_mark_types(run);
    let breaks = flow_break_offsets(run, source);
    let mut boundary = Map::new();
    let text = units_text(units);
    let story_text: String = units.iter().map(unit_story_text).collect();
    if story_text != text {
        boundary.insert("storyText".to_owned(), Value::String(story_text));
    }
    boundary.insert("text".to_owned(), Value::String(text));
    if !note_marks.is_empty() {
        boundary.insert("noteMarks".to_owned(), Value::Array(note_marks));
    }
    if !breaks.is_empty() {
        boundary.insert("breaks".to_owned(), Value::Array(breaks));
    }
    if let Some(key) = keys.first() {
        boundary.insert("marksKey".to_owned(), Value::String(key.clone()));
    }
    if let Some(formatting) = field(Some(run), "formatting") {
        boundary.insert("formatting".to_owned(), formatting.clone());
    }
    if let Some(changes) = field(Some(run), "propertyChanges") {
        boundary.insert("propertyChanges".to_owned(), changes.clone());
    }
    Some(Value::Object(boundary))
}

fn resolved_text_formatting(formatting: Option<&Value>, styles: &StyleResolver) -> Option<Value> {
    let style = formatting
        .and_then(|formatting| string(field(Some(formatting), "styleId")))
        .and_then(|style_id| styles.resolve_run_style(Some(style_id)));
    merge_text_formatting(style.as_deref(), formatting)
}

/// The list attributes seeding stores for a paragraph whose `listRendering` is `list`; an
/// attribute the rendering gives no value is left out.
fn list_rendering_attrs(list: Option<&Value>) -> JsonObject {
    let mut attrs = JsonObject::new();
    for (key, value) in [
        ("listNumFmt", field(list, "numFmt")),
        ("listIsBullet", field(list, "isBullet")),
        ("listMarker", field(list, "marker")),
        (
            "listMarkerHidden",
            field(list, "markerHidden").filter(|value| truthy(Some(value))),
        ),
        ("listMarkerBold", field(list, "markerBold")),
        ("listMarkerItalic", field(list, "markerItalic")),
        ("listMarkerColor", field(list, "markerColor")),
        (
            "listLevelNumFmts",
            field(list, "levelNumFmts").filter(|value| truthy(Some(value))),
        ),
        ("listAbstractNumId", field(list, "abstractNumId")),
        ("listStartOverride", field(list, "startOverride")),
    ] {
        if let Some(value) = value.filter(|value| !value.is_null()) {
            attrs.insert(key.to_owned(), drop_nulls(value.clone()));
        }
    }
    for (key, value) in [
        (
            "listMarkerFontFamily",
            string(field(list, "markerFontFamily")).filter(|value| !value.is_empty()),
        ),
        (
            "listMarkerSuffix",
            string(field(list, "markerSuffix")).filter(|value| !value.is_empty()),
        ),
    ] {
        if let Some(value) = value {
            attrs.insert(key.to_owned(), Value::String(value.to_owned()));
        }
    }
    if let Some(size) = number(field(list, "markerFontSize")).filter(|value| *value != 0.0) {
        attrs.insert("listMarkerFontSize".to_owned(), json!(size));
    }
    attrs
}

fn paragraph_attrs(
    paragraph: &Value,
    styles: &StyleResolver,
    units: &[InlineUnit],
    unit_counts: &[usize],
    run_boundaries: Option<Vec<Value>>,
) -> JsonObject {
    let formatting = field(Some(paragraph), "formatting");
    let style_id = string(field(formatting, "styleId"));
    let list = field(Some(paragraph), "listRendering");
    let num_id = number(field(field(formatting, "numPr"), "numId"));
    let cancels_style_indents = num_id == Some(0.0)
        && field(formatting, "numPrFromStyle").is_none_or(Value::is_null)
        && style_id
            .filter(|id| !id.is_empty())
            .and_then(|id| styles.style(id))
            .is_some_and(|style| string(field(Some(style), "type")) == Some("paragraph"));
    let list_indent = if cancels_style_indents { None } else { list };
    let direct_value = field(formatting, "indentFirstLine");
    let direct_nonzero = direct_value.filter(|value| number(Some(value)) != Some(0.0));
    let list_value = field(list_indent, "indentFirstLine");
    let (selected_first, selected_hanging) = if let Some(value) = direct_nonzero {
        (Some(value), field(formatting, "hangingIndent"))
    } else if let Some(value) = list_value {
        (Some(value), field(list_indent, "hangingIndent"))
    } else if let Some(value) = direct_value {
        (Some(value), field(formatting, "hangingIndent"))
    } else {
        (None, None)
    };
    let mut attrs = list_rendering_attrs(list);
    for (key, value) in [
        ("paraId", field(Some(paragraph), "paraId")),
        ("textId", field(Some(paragraph), "textId")),
        ("numPr", field(formatting, "numPr")),
        ("numPrFromStyle", field(formatting, "numPrFromStyle")),
        ("_originalFormatting", formatting),
        ("cnfStyle", field(formatting, "cnfStyle")),
    ] {
        if let Some(value) = value.filter(|value| !value.is_null()) {
            attrs.insert(key.to_owned(), drop_nulls(value.clone()));
        }
    }
    if let Some(style_id) = style_id {
        attrs.insert("styleId".to_owned(), Value::String(style_id.to_owned()));
    }
    if styles.enabled {
        let style = styles.resolve_paragraph_style(style_id);
        let style_ppr_ref = style.paragraph.as_ref();
        for key in STYLE_FALLBACK_KEYS {
            attrs.insert(
                key.to_owned(),
                field(formatting, key)
                    .or_else(|| field(style_ppr_ref, key))
                    .cloned()
                    .unwrap_or(Value::Null),
            );
        }
        attrs.insert(
            "spacingExplicit".to_owned(),
            truthy(field(formatting, "spacingExplicit"))
                .then(|| field(formatting, "spacingExplicit").cloned())
                .flatten()
                .unwrap_or(Value::Null),
        );
        let numbering_removed = num_id == Some(0.0)
            && field(style_ppr_ref, "numPr").is_some()
            && number(field(field(style_ppr_ref, "numPr"), "numId")) != Some(0.0);
        let paragraph_style = if cancels_style_indents {
            style_id.and_then(|id| styles.style(id))
        } else {
            None
        };
        let style_indents = field(paragraph_style, "pPr");
        let zero = Value::from(0);
        let inherited_left = if number(field(style_indents, "indentLeft")).is_some() {
            Some(&zero)
        } else {
            field(style_ppr_ref, "indentLeft")
        };
        let cancels_first = number(field(style_indents, "indentFirstLine")).is_some();
        let (inherited_first, inherited_hanging) = if cancels_first {
            (Some(&zero), None)
        } else if numbering_removed {
            (None, None)
        } else {
            (
                field(style_ppr_ref, "indentFirstLine"),
                field(style_ppr_ref, "hangingIndent"),
            )
        };
        attrs.insert(
            "indentLeft".to_owned(),
            field(formatting, "indentLeft")
                .or_else(|| field(list_indent, "indentLeft"))
                .or(inherited_left)
                .cloned()
                .unwrap_or(Value::Null),
        );
        attrs.insert(
            "indentFirstLine".to_owned(),
            selected_first
                .or(inherited_first)
                .cloned()
                .unwrap_or(Value::Null),
        );
        attrs.insert(
            "hangingIndent".to_owned(),
            if selected_first.is_some() {
                selected_hanging
            } else {
                inherited_hanging
            }
            .cloned()
            .unwrap_or(Value::Bool(false)),
        );
        let direct = resolved_text_formatting(field(formatting, "runProperties"), styles);
        attrs.insert(
            "defaultTextFormatting".to_owned(),
            merge_text_formatting(style.default_run.as_deref(), direct.as_ref())
                .unwrap_or(Value::Null),
        );
        if field(formatting, "numPr").is_none()
            && field(style_ppr_ref, "numPr").is_some()
            && number(field(field(style_ppr_ref, "numPr"), "numId")) != Some(0.0)
        {
            let num_pr = field(style_ppr_ref, "numPr").unwrap().clone();
            attrs.insert("numPr".to_owned(), num_pr.clone());
            attrs.insert("numPrFromStyle".to_owned(), num_pr);
        }
    } else {
        for key in [
            "alignment",
            "spaceBefore",
            "spaceAfter",
            "spaceBeforeLines",
            "spaceAfterLines",
            "beforeAutospacing",
            "afterAutospacing",
            "lineSpacing",
            "lineSpacingRule",
            "indentRight",
            "borders",
            "shading",
            "tabs",
            "pageBreakBefore",
            "keepNext",
            "keepLines",
            "widowControl",
            "snapToGrid",
            "autoSpaceDE",
            "autoSpaceDN",
            "adjustRightInd",
            "outlineLevel",
            "bidi",
        ] {
            attrs.insert(
                key.to_owned(),
                field(formatting, key).cloned().unwrap_or(Value::Null),
            );
        }
        attrs.insert(
            "spacingExplicit".to_owned(),
            truthy(field(formatting, "spacingExplicit"))
                .then(|| field(formatting, "spacingExplicit").cloned())
                .flatten()
                .unwrap_or(Value::Null),
        );
        attrs.insert(
            "indentLeft".to_owned(),
            field(formatting, "indentLeft")
                .or_else(|| field(list_indent, "indentLeft"))
                .cloned()
                .unwrap_or(Value::Null),
        );
        attrs.insert(
            "indentFirstLine".to_owned(),
            selected_first.cloned().unwrap_or(Value::Null),
        );
        attrs.insert(
            "hangingIndent".to_owned(),
            selected_hanging.cloned().unwrap_or(Value::Bool(false)),
        );
        attrs.insert(
            "defaultTextFormatting".to_owned(),
            field(formatting, "runProperties")
                .cloned()
                .unwrap_or(Value::Null),
        );
    }
    if field(formatting, "frame").is_some_and(|frame| !frame.is_null())
        || (styles.enabled
            && field(
                styles.resolve_paragraph_style(style_id).paragraph.as_ref(),
                "frame",
            )
            .is_some_and(|frame| !frame.is_null()))
    {
        attrs.insert("hasSourceContent".to_owned(), Value::Bool(true));
    }
    if let Some(section) = field(Some(paragraph), "sectionProperties") {
        attrs.insert("_sectionProperties".to_owned(), section.clone());
        if let Some(start @ ("nextPage" | "continuous" | "oddPage" | "evenPage" | "nextColumn")) =
            string(field(Some(section), "sectionStart"))
        {
            attrs.insert(
                "sectionBreakType".to_owned(),
                Value::String(start.to_owned()),
            );
        }
    }
    if truthy(field(Some(paragraph), "renderedPageBreakBefore")) {
        attrs.insert("renderedPageBreakBefore".to_owned(), Value::Bool(true));
    }
    if paragraph_starts_with_page_break(paragraph) {
        attrs.insert("pageBreakBeforeRun".to_owned(), Value::Bool(true));
    }
    for (source, target) in [("pPrIns", "pPrIns"), ("pPrDel", "pPrDel")] {
        if let Some(info) = field(Some(paragraph), source) {
            attrs.insert(
                target.to_owned(),
                json!({
                    "revisionId": nullish(field(Some(info), "id")),
                    "author": nullish(field(Some(info), "author")),
                    "date": nullish(field(Some(info), "date"))
                }),
            );
        }
    }
    if !array(field(Some(paragraph), "propertyChanges")).is_empty() {
        attrs.insert(
            "pPrChange".to_owned(),
            field(Some(paragraph), "propertyChanges").unwrap().clone(),
        );
    }
    let mut bookmarks = Vec::new();
    let mut unit_index = 0usize;
    let mut pm_offset = 0u32;
    for (content_index, content) in array(field(Some(paragraph), "content")).iter().enumerate() {
        match string(field(Some(content), "type")).unwrap_or_default() {
            "bookmarkStart" => {
                let mut bookmark = json!({
                    "id": nullish(field(Some(content), "id")),
                    "name": nullish(field(Some(content), "name")),
                    "kind": "start",
                    "offset": pm_offset
                });
                for key in ["colFirst", "colLast"] {
                    if let Some(value) = field(Some(content), key) {
                        bookmark
                            .as_object_mut()
                            .unwrap()
                            .insert(key.to_owned(), value.clone());
                    }
                }
                bookmarks.push(bookmark);
            }
            "bookmarkEnd" => bookmarks.push(json!({
                "id": nullish(field(Some(content), "id")),
                "kind": "end",
                "offset": pm_offset
            })),
            _ => {
                for _ in 0..unit_counts.get(content_index).copied().unwrap_or_default() {
                    pm_offset += units.get(unit_index).map(|unit| unit.pm_size).unwrap_or(0);
                    unit_index += 1;
                }
            }
        }
    }
    if !bookmarks.is_empty() {
        attrs.insert("bookmarks".to_owned(), Value::Array(bookmarks));
    }
    if let Some(boundaries) = run_boundaries.filter(|boundaries| !boundaries.is_empty()) {
        attrs.insert(
            "_originalRunBoundaries".to_owned(),
            Value::Array(boundaries),
        );
    }
    attrs
}

fn para_attrs_to_ppr(attrs: JsonObject) -> JsonObject {
    attrs
        .into_iter()
        .filter(|(key, value)| {
            ![
                "paraId",
                "textId",
                "renderedPageBreakBefore",
                "numPrFromStyle",
            ]
            .contains(&key.as_str())
                && !value.is_null()
        })
        .map(|(key, value)| {
            (
                match key.as_str() {
                    "styleId" => "pStyle".to_owned(),
                    "_sectionProperties" => "sectPr".to_owned(),
                    _ => key,
                },
                drop_nulls(value),
            )
        })
        .collect()
}

/// A paragraph content node seeding leaves out, before the unit at `unit`.
struct Omitted {
    unit: usize,
    element: String,
    /// Inside the content control whose embed is the unit at `unit`.
    in_control: bool,
}

/// Where a paragraph's page or column break sits in the source.
#[derive(Clone, Copy, Eq, PartialEq)]
enum BreakPlace {
    Paragraph,
    /// Inside the content control whose embed is the unit.
    Control,
    /// Inside a field, whose cached result carries it.
    Field,
}

/// A page or column break of a paragraph, listed in the order [`inline_tokens`] meets it.
struct FlowBreak {
    kind: BreakType,
    /// The index into the paragraph's units of the unit the break precedes.
    unit: usize,
    place: BreakPlace,
    revision: Option<Revision>,
    /// For a break inside a content control: its UTF-16 offset into the control's content,
    /// then into each nested control's.
    control_offset: Option<Vec<u32>>,
}

fn break_kind(content: &Value) -> Option<BreakType> {
    match flow_break_type(content)? {
        "column" => Some(BreakType::Column),
        _ => Some(BreakType::Page),
    }
}

fn tracked_revision(content: &Value) -> Revision {
    let info = field(Some(content), "info");
    let text = |key: &str| {
        field(info, key).and_then(|value| match value {
            Value::String(value) if !value.is_empty() => Some(value.clone()),
            Value::Number(number) => Some(crate::docx_edit::structured::source::number_text(number)),
            _ => None,
        })
    };
    Revision {
        kind: match string(field(Some(content), "type")).unwrap_or_default() {
            "insertion" => RevisionKind::Insertion,
            "moveTo" => RevisionKind::MoveTo,
            "moveFrom" => RevisionKind::MoveFrom,
            _ => RevisionKind::Deletion,
        },
        id: text("id"),
        author: text("author"),
        date: text("date"),
    }
}

/// The breaks of one run's content, placed after the units before them.
fn run_breaks(
    run: &Value,
    start: usize,
    place: BreakPlace,
    revision: Option<&Revision>,
    output: &mut Vec<FlowBreak>,
) -> usize {
    let mut offset = 0;
    for content in array(field(Some(run), "content")) {
        match break_kind(content) {
            Some(kind) => output.push(FlowBreak {
                kind,
                unit: start + offset,
                place,
                revision: revision.cloned(),
                control_offset: None,
            }),
            None => offset += run_content_unit_count(content),
        }
    }
    offset
}

fn units_width(units: &[InlineUnit]) -> u32 {
    units.iter().map(unit_width).sum()
}

/// Where each break inside an inline content control sits in the control's frozen content, in
/// [`inline_tokens`] order: UTF-16 offsets that count tabs and embeds as one, as
/// [`sdt_payload`] lowers the content, followed by the offsets into each nested control. Also
/// how many breaks [`inline_tokens`] finds in the control, read in the same single pass.
fn control_break_offsets(
    sdt: &Value,
    styles: &StyleResolver,
    source: &BTreeMap<String, String>,
) -> (Vec<Vec<u32>>, usize) {
    let mut offsets = Vec::new();
    let mut count = 0usize;
    let mut offset = 0u32;
    let run = |run: &Value, mut at: u32, offsets: &mut Vec<Vec<u32>>| {
        for item in array(field(Some(run), "content")) {
            match break_kind(item) {
                Some(_) => offsets.push(vec![at]),
                None => at += run_content_width(item),
            }
        }
        at
    };
    let breaks_below = |node: &Value| {
        let mut tokens = Vec::new();
        inline_tokens(std::slice::from_ref(node), &mut tokens);
        tokens
            .iter()
            .filter(|token| matches!(**token, "pageBreak" | "columnBreak"))
            .count()
    };
    for child in array(field(Some(sdt), "content")) {
        let kind = string(field(Some(child), "type")).unwrap_or_default();
        let below = if kind == "inlineSdt" {
            0
        } else {
            breaks_below(child)
        };
        count += below;
        match kind {
            "run" => offset = run(child, offset, &mut offsets),
            "hyperlink" => {
                let mut at = offset;
                for inner in array(field(Some(child), "children")) {
                    if string(field(Some(inner), "type")) == Some("run") {
                        at = run(inner, at, &mut offsets);
                    }
                }
                offset += units_width(&hyperlink_to_units(
                    child,
                    None,
                    styles,
                    &[],
                    source,
                    &mut Vec::new(),
                ));
            }
            "inlineSdt" => {
                let (nested, below) = control_break_offsets(child, styles, source);
                count += below;
                if nested.len() == below {
                    offsets.extend(
                        nested
                            .into_iter()
                            .map(|path| std::iter::once(offset).chain(path).collect::<Vec<u32>>()),
                    );
                } else {
                    offsets.extend(std::iter::repeat_n(vec![offset], below));
                }
                offset += 1;
            }
            "simpleField" | "complexField" | "mathEquation" => {
                offsets.extend(std::iter::repeat_n(vec![offset], below));
                offset += 1;
            }
            "insertion" | "deletion" | "moveFrom" | "moveTo" => {
                let (nested, _) = control_break_offsets(child, styles, source);
                offsets.extend(nested.into_iter().map(|mut path| {
                    if let Some(first) = path.first_mut() {
                        *first += offset;
                    }
                    path
                }));
                offset += units_width(&tracked_to_units_in_control(
                    child,
                    None,
                    styles,
                    source,
                    &mut Vec::new(),
                    true,
                ));
            }
            _ => {}
        }
    }
    (offsets, count)
}

/// The breaks of one paragraph content node, in [`inline_tokens`] order; `start` is the index of
/// the node's first unit. Breaks inside a control get their offsets into it when `positions`;
/// a control nested in another leaves that to the outermost.
fn content_breaks(
    content: &Value,
    start: usize,
    styles: &StyleResolver,
    source: &BTreeMap<String, String>,
    output: &mut Vec<FlowBreak>,
    positions: bool,
    in_control: bool,
) {
    let runs = |key: &str, output: &mut Vec<FlowBreak>| {
        let mut found = Vec::new();
        for child in array(field(Some(content), key)) {
            if string(field(Some(child), "type")) == Some("run") {
                run_breaks(child, start, BreakPlace::Field, None, &mut found);
            }
        }
        output.extend(found.into_iter().map(|found| FlowBreak {
            unit: start,
            ..found
        }));
    };
    match string(field(Some(content), "type")).unwrap_or_default() {
        "run" => {
            run_breaks(content, start, BreakPlace::Paragraph, None, output);
        }
        "hyperlink" => {
            let mut offset = 0;
            for child in array(field(Some(content), "children")) {
                if string(field(Some(child), "type")) == Some("run") {
                    offset +=
                        run_breaks(child, start + offset, BreakPlace::Paragraph, None, output);
                }
            }
        }
        "simpleField" => runs("content", output),
        "complexField" => {
            runs("fieldCode", output);
            runs("fieldResult", output);
        }
        "inlineSdt" => {
            let mut nested = Vec::new();
            for child in array(field(Some(content), "content")) {
                content_breaks(child, start, styles, source, &mut nested, false, true);
            }
            let offsets = positions
                .then(|| control_break_offsets(content, styles, source).0)
                .filter(|offsets| offsets.len() == nested.len());
            output.extend(
                nested
                    .into_iter()
                    .enumerate()
                    .map(|(index, found)| FlowBreak {
                        unit: start,
                        place: if found.place == BreakPlace::Field {
                            BreakPlace::Field
                        } else {
                            BreakPlace::Control
                        },
                        control_offset: offsets.as_ref().map(|offsets| offsets[index].clone()),
                        ..found
                    }),
            );
        }
        "insertion" | "deletion" | "moveFrom" | "moveTo" => {
            let revision = tracked_revision(content);
            let mut offset = 0;
            for child in array(field(Some(content), "content")) {
                if string(field(Some(child), "type")) == Some("run") {
                    offset += run_breaks(
                        child,
                        start + offset,
                        BreakPlace::Paragraph,
                        Some(&revision),
                        output,
                    );
                } else if in_control
                    || string(field(Some(child), "type")) == Some("inlineSdt")
                    || has_tracked_control(child, false, true)
                {
                    let first = output.len();
                    content_breaks(
                        child,
                        start + offset,
                        styles,
                        source,
                        output,
                        positions,
                        in_control,
                    );
                    for found in &mut output[first..] {
                        if found.revision.is_none() {
                            found.revision = Some(revision.clone());
                        }
                    }
                    offset += inline_container_units(
                        child,
                        None,
                        styles,
                        source,
                        &mut Vec::new(),
                        in_control,
                    )
                    .len();
                } else {
                    offset +=
                        hyperlink_to_units(child, None, styles, &[], source, &mut Vec::new()).len();
                }
            }
        }
        _ => {}
    }
}

/// The unmodelled source nodes inside one paragraph content node, in source order.
fn unmodelled_nodes(content: &Value, output: &mut Vec<String>) {
    let children = |key: &str| array(field(Some(content), key));
    match string(field(Some(content), "type")).unwrap_or_default() {
        "run" => {}
        "hyperlink" => {
            let nodes = field(Some(content), "structuredChildren")
                .or_else(|| field(Some(content), "children"));
            for child in array(nodes) {
                unmodelled_nodes(child, output);
            }
        }
        "insertion" | "deletion" | "moveFrom" | "moveTo" => {
            for child in children("content") {
                unmodelled_nodes(child, output);
            }
        }
        "simpleField" => {
            for child in children("content") {
                unmodelled_nodes(child, output);
            }
        }
        "complexField" => {
            for child in children("fieldResult") {
                unmodelled_nodes(child, output);
            }
        }
        "inlineSdt" => {
            for child in children("content") {
                match string(field(Some(child), "type")).unwrap_or_default() {
                    "run" | "hyperlink" | "simpleField" | "complexField" | "inlineSdt"
                    | "insertion" | "deletion" | "moveFrom" | "moveTo" => {
                        unmodelled_nodes(child, output)
                    }
                    "mathEquation" | "bookmarkStart" | "bookmarkEnd" | "commentRangeStart"
                    | "commentRangeEnd" => {}
                    "rawXml" => output.push(crate::docx_edit::structured::source::element_name(
                        string(field(Some(child), "xml")).unwrap_or_default(),
                    )),
                    other => output.push(other.to_owned()),
                }
            }
        }
        "rawXml" => output.push(crate::docx_edit::structured::source::element_name(
            string(field(Some(content), "xml")).unwrap_or_default(),
        )),
        _ => {}
    }
}

/// A paragraph's units and pilcrow properties, with the content seeding leaves out of them.
struct ParagraphUnits {
    units: Vec<InlineUnit>,
    unit_counts: Vec<usize>,
    comment_marks: Vec<CommentMark>,
    raw_marks: Vec<RawMark>,
    ppr: JsonObject,
    omitted: Vec<Omitted>,
    breaks: Vec<FlowBreak>,
    opaque_sequences: Vec<String>,
}

/// A kept inline element written without content, before the unit at `unit`.
struct RawMark {
    unit: usize,
    assoc: exav_office_base::shim::yrs::Assoc,
    xml: String,
}

pub(crate) fn kept_word_inline(xml: &str) -> bool {
    let xml = xml.trim_start();
    xml.starts_with("<w:")
        || xml.split([' ', '\n', '\r', '\t', '/', '>']).next() == Some("<mc:AlternateContent")
}

/// The side a kept inline element's anchor sticks to when it is written without content: the
/// unit before it for an element whose name ends in `End`, the unit after it otherwise. `None`
/// for an element holding content, which seeds as one embed.
fn raw_mark_assoc(xml: &str) -> Option<exav_office_base::shim::yrs::Assoc> {
    let tag = xml.trim().strip_prefix('<')?;
    let mut quote = None;
    let mut close = None;
    for (index, ch) in tag.char_indices() {
        match quote {
            Some(open) if ch == open => quote = None,
            Some(_) => {}
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch == '>' => {
                close = Some(index);
                break;
            }
            None => {}
        }
    }
    let close = close?;
    let head = tag[..close].strip_suffix('/')?;
    if close + 1 != tag.len() {
        return None;
    }
    let name = head
        .split(|ch: char| ch.is_whitespace() || ch == '/')
        .next()
        .filter(|name| !name.is_empty())?;
    Some(if name.ends_with("End") {
        exav_office_base::shim::yrs::Assoc::Before
    } else {
        exav_office_base::shim::yrs::Assoc::After
    })
}

fn paragraph_units(
    paragraph: &Value,
    styles: &StyleResolver,
    extra_run_formatting: Option<&Value>,
    source: &BTreeMap<String, String>,
) -> ParagraphUnits {
    let mut units = Vec::new();
    let mut omitted = Vec::new();
    let mut breaks = Vec::new();
    let mut opaque_sequences = Vec::new();
    let mut comment_marks = Vec::new();
    let mut raw_marks = Vec::new();
    let mut move_range_starts = HashMap::new();
    let mut boundaries = Some(Vec::new());
    let mut unit_counts = Vec::new();
    let style_formatting = paragraph_style_formatting(paragraph, styles, extra_run_formatting);
    for content in array(field(Some(paragraph), "content")) {
        let start = units.len();
        let mut seeded_raw = false;
        match string(field(Some(content), "type")).unwrap_or_default() {
            "commentRangeStart" | "commentRangeEnd" => {
                if let Some(id) = field(Some(content), "id") {
                    comment_marks.push(CommentMark {
                        unit: start,
                        start: string(field(Some(content), "type")) == Some("commentRangeStart"),
                        id: js_string(id),
                    });
                }
            }
            kind @ ("moveFromRangeStart" | "moveToRangeStart" | "moveFromRangeEnd"
            | "moveToRangeEnd") => {
                let element = match kind {
                    "moveFromRangeStart" => "w:moveFromRangeStart",
                    "moveToRangeStart" => "w:moveToRangeStart",
                    "moveFromRangeEnd" => "w:moveFromRangeEnd",
                    _ => "w:moveToRangeEnd",
                };
                if let Some(id) = field(Some(content), "id").and_then(Value::as_f64) {
                    let range = (kind.starts_with("moveFrom"), js_number(id));
                    let mut writer = XmlWriter::with_capacity(80);
                    writer.start_element(element).attribute("w:id", &range.1);
                    let assoc = if kind.ends_with("Start") {
                        move_range_starts.insert(range, start);
                        for (key, attribute) in [
                            ("author", "w:author"),
                            ("date", "w:date"),
                            ("name", "w:name"),
                        ] {
                            if let Some(value) = string(field(Some(content), key)) {
                                writer.attribute(attribute, value);
                            }
                        }
                        Assoc::After
                    } else if move_range_starts.get(&range) == Some(&start) {
                        Assoc::After
                    } else {
                        Assoc::Before
                    };
                    writer.end_element();
                    raw_marks.push(RawMark {
                        unit: start,
                        assoc,
                        xml: writer.finish(),
                    });
                }
            }
            "run" => {
                let run_units =
                    run_to_units(content, style_formatting.as_deref(), styles, &[], source);
                if let Some(run_boundaries) = &mut boundaries {
                    if let Some(boundary) = run_boundary(content, &run_units, source) {
                        run_boundaries.push(boundary);
                    } else {
                        boundaries = None;
                    }
                }
                units.extend(run_units);
            }
            "hyperlink" => {
                boundaries = None;
                opaque_sequences.extend(hyperlink_sequence_names(content));
                let linked = hyperlink_to_units(
                    content,
                    style_formatting.as_deref(),
                    styles,
                    &[],
                    source,
                    &mut opaque_sequences,
                );
                units.extend(linked);
            }
            "simpleField" | "complexField" => {
                boundaries = None;
                units.extend(field_to_units(
                    content,
                    style_formatting.as_deref(),
                    styles,
                    source,
                    unit_counts.len(),
                    &mut opaque_sequences,
                ));
            }
            "inlineSdt" => {
                boundaries = None;
                units.push(embed_unit(
                    "sdt",
                    sdt_payload(
                        content,
                        style_formatting.as_deref(),
                        styles,
                        source,
                        &mut opaque_sequences,
                    ),
                    &[],
                    2,
                ));
            }
            "insertion" | "deletion" | "moveFrom" | "moveTo" => {
                boundaries = None;
                units.extend(tracked_to_units(
                    content,
                    style_formatting.as_deref(),
                    styles,
                    source,
                    &mut opaque_sequences,
                ));
            }
            "mathEquation" => {
                boundaries = None;
                units.push(embed_unit("math", math_payload(content), &[], 1));
            }
            "rawXml"
                if !kept_word_inline(string(field(Some(content), "xml")).unwrap_or_default()) => {}
            "rawXml" => {
                let xml = string(field(Some(content), "xml")).unwrap_or_default();
                if let Some(assoc) = raw_mark_assoc(xml) {
                    raw_marks.push(RawMark {
                        unit: start,
                        assoc,
                        xml: xml.to_owned(),
                    });
                } else {
                    seeded_raw = true;
                    let payload = JsonObject::from([("xml".to_owned(), json!(xml))]);
                    units.push(embed_unit(RAW_INLINE_KIND, payload, &[], 1));
                    if let Some(run_boundaries) = &mut boundaries {
                        run_boundaries.push(json!({ "text": "\u{fffc}", "formatsRun": false }));
                    }
                }
            }
            "bookmarkStart" | "bookmarkEnd" => {}
            _ => boundaries = None,
        }
        content_breaks(content, start, styles, source, &mut breaks, true, false);
        let mut elements = Vec::new();
        if !seeded_raw {
            unmodelled_nodes(content, &mut elements);
        }
        if !elements.is_empty() {
            let kind = string(field(Some(content), "type")).unwrap_or_default();
            let (unit, in_control) = match kind {
                "inlineSdt" => (units.len() - 1, true),
                "run" => (start + run_prefix_units(content), false),
                "rawXml" => (start, false),
                _ => (units.len(), false),
            };
            omitted.extend(elements.into_iter().map(|element| Omitted {
                unit,
                element,
                in_control,
            }));
        }
        unit_counts.push(units.len() - start);
    }
    let attrs = paragraph_attrs(paragraph, styles, &units, &unit_counts, boundaries);
    ParagraphUnits {
        ppr: para_attrs_to_ppr(attrs),
        units,
        unit_counts,
        comment_marks,
        raw_marks,
        omitted,
        breaks,
        opaque_sequences,
    }
}

/// Units a run seeds before its first unmodelled drawing.
fn run_prefix_units(run: &Value) -> usize {
    array(field(Some(run), "content"))
        .iter()
        .map(run_content_unit_count)
        .sum()
}

fn floating_run_content(content: &Value) -> bool {
    match string(field(Some(content), "type")) {
        Some("drawing") => {
            let wrap = field(field(Some(content), "image"), "wrap");
            string(field(wrap, "type")).is_some_and(|kind| !crate::docx_edit::bridge::inline_wrap(Some(kind)))
        }
        Some("shape") => {
            let shape = field(Some(content), "shape");
            field(shape, "wrap").is_some_and(|wrap| {
                !wrap.is_null() && !crate::docx_edit::bridge::inline_wrap(string(field(Some(wrap), "type")))
            }) || field(shape, "position").is_some_and(|position| !position.is_null())
        }
        _ => false,
    }
}

fn run_tokens(run: &Value, tokens: &mut Vec<&'static str>) {
    for content in array(field(Some(run), "content")) {
        if string(field(Some(content), "type")) == Some("break")
            && matches!(
                string(field(Some(content), "breakType")),
                Some("page" | "column")
            )
        {
            tokens.push(
                if string(field(Some(content), "breakType")) == Some("column") {
                    "columnBreak"
                } else {
                    "pageBreak"
                },
            );
        } else if floating_run_content(content) {
            tokens.push("floating");
        } else if string(field(Some(content), "type")) != Some("text")
            || !string(field(Some(content), "text"))
                .unwrap_or_default()
                .is_empty()
        {
            tokens.push("visible");
        }
    }
}

fn inline_tokens(content: &[Value], tokens: &mut Vec<&'static str>) {
    for item in content {
        match string(field(Some(item), "type")).unwrap_or_default() {
            "run" => run_tokens(item, tokens),
            "hyperlink" => {
                for child in array(field(Some(item), "children")) {
                    if string(field(Some(child), "type")) == Some("run") {
                        run_tokens(child, tokens);
                    }
                }
            }
            "simpleField" => {
                for child in array(field(Some(item), "content")) {
                    if string(field(Some(child), "type")) == Some("run") {
                        run_tokens(child, tokens);
                    }
                }
            }
            "complexField" => {
                for key in ["fieldCode", "fieldResult"] {
                    for child in array(field(Some(item), key)) {
                        run_tokens(child, tokens);
                    }
                }
            }
            "inlineSdt" => inline_tokens(array(field(Some(item), "content")), tokens),
            "insertion" | "deletion" | "moveFrom" | "moveTo" => {
                for child in array(field(Some(item), "content")) {
                    if string(field(Some(child), "type")) == Some("run") {
                        run_tokens(child, tokens);
                    }
                }
            }
            "mathEquation" => tokens.push("visible"),
            _ => {}
        }
    }
}

/// A paragraph's flow tokens. Floating content before the first break takes
/// no line room, so it drops out; after a break it is content on the next page.
fn paragraph_tokens(paragraph: &Value) -> Vec<&'static str> {
    let mut tokens = Vec::new();
    inline_tokens(array(field(Some(paragraph), "content")), &mut tokens);
    let first_break = tokens
        .iter()
        .position(|token| matches!(*token, "pageBreak" | "columnBreak"));
    tokens
        .into_iter()
        .enumerate()
        .filter_map(|(index, token)| match token {
            "floating" => first_break
                .is_some_and(|first| index > first)
                .then_some("visible"),
            _ => Some(token),
        })
        .collect()
}

fn paragraph_starts_with_page_break(paragraph: &Value) -> bool {
    let tokens = paragraph_tokens(paragraph);
    tokens.first() == Some(&"pageBreak") && tokens.contains(&"visible")
}

fn paragraph_flow_breaks(paragraph: &Value) -> (Vec<&'static str>, Vec<&'static str>) {
    let tokens = paragraph_tokens(paragraph);
    if !tokens.contains(&"visible") {
        let split = tokens
            .iter()
            .rposition(|token| *token == "columnBreak")
            .map_or(0, |index| index + 1);
        return (tokens[..split].to_vec(), tokens[split..].to_vec());
    }
    let mut leading = None;
    let mut trailing = Vec::new();
    let mut visible = false;
    for token in tokens {
        if matches!(token, "pageBreak" | "columnBreak") {
            if visible || leading.is_some() {
                trailing.push(token);
            } else {
                leading = Some(token);
            }
        } else {
            visible = true;
        }
    }
    (
        leading
            .filter(|kind| *kind == "columnBreak")
            .into_iter()
            .collect(),
        trailing,
    )
}

fn modifier(value: &str) -> f64 {
    let prefix: String = value
        .chars()
        .take_while(|character| character.is_ascii_hexdigit())
        .collect();
    u8::from_str_radix(&prefix, 16)
        .map(|value| f64::from(value) / 255.0)
        .unwrap_or(1.0)
}

fn rgb_channels(value: &str) -> [u8; 3] {
    if !value.is_ascii() {
        return [0; 3];
    }
    let mut normalized = value.trim_start_matches('#').to_owned();
    while normalized.len() < 6 {
        normalized.insert(0, '0');
    }
    normalized.truncate(6);
    [
        u8::from_str_radix(&normalized[0..2], 16).unwrap_or(0),
        u8::from_str_radix(&normalized[2..4], 16).unwrap_or(0),
        u8::from_str_radix(&normalized[4..6], 16).unwrap_or(0),
    ]
}

fn resolve_color_to_hex(color: Option<&Value>, theme: Option<&Value>) -> Option<String> {
    let color = object(color)?;
    if truthy(color.get("auto")) {
        return None;
    }
    if let Some(theme_color) = string(color.get("themeColor"))
        && let Some(theme) = theme
    {
        let slot = match theme_color {
            "dark1" | "text1" | "tx1" => "dk1",
            "light1" | "background1" | "bg1" => "lt1",
            "dark2" | "text2" | "tx2" => "dk2",
            "light2" | "background2" | "bg2" => "lt2",
            "hyperlink" => "hlink",
            "followedHyperlink" => "folHlink",
            value => value,
        };
        let known = [
            "dk1", "lt1", "dk2", "lt2", "accent1", "accent2", "accent3", "accent4", "accent5",
            "accent6", "hlink", "folHlink",
        ];
        let mut hex = if known.contains(&slot) {
            string(field(field(Some(theme), "colorScheme"), slot))
                .or_else(|| string(color.get("rgb")))
                .unwrap_or("000000")
                .to_owned()
        } else {
            string(color.get("rgb")).unwrap_or("000000").to_owned()
        };
        let mut channels = rgb_channels(&hex);
        if let Some(tint) = string(color.get("themeTint")) {
            let tint = modifier(tint);
            channels = channels
                .map(|channel| (f64::from(channel) * tint + 255.0 * (1.0 - tint)).round() as u8);
        } else if let Some(shade) = string(color.get("themeShade")) {
            let shade = modifier(shade);
            channels = channels.map(|channel| (f64::from(channel) * shade).round() as u8);
        }
        hex = format!("{:02X}{:02X}{:02X}", channels[0], channels[1], channels[2]);
        return Some(hex);
    }
    string(color.get("rgb"))
        .filter(|value| *value != "auto")
        .map(|value| value.trim_start_matches('#').to_ascii_uppercase())
}

fn row_grid_before(row: &Value) -> usize {
    number(field(field(Some(row), "formatting"), "gridBefore"))
        .filter(|value| value.is_finite())
        .unwrap_or(0.0)
        .clamp(0.0, f64::from(u16::MAX)) as usize
}

fn cell_grid_span(cell: &Value) -> usize {
    number(field(field(Some(cell), "formatting"), "gridSpan")).unwrap_or(1.0) as usize
}

fn calculate_row_spans(table: &Value) -> BTreeMap<(usize, usize), (usize, bool)> {
    let mut result = BTreeMap::new();
    let mut active = BTreeMap::<usize, usize>::new();
    for (row_index, row) in array(field(Some(table), "rows")).iter().enumerate() {
        let mut column = row_grid_before(row);
        let cells: Vec<_> = array(field(Some(row), "cells"))
            .iter()
            .map(|cell| {
                let current = column;
                column = column.saturating_add(cell_grid_span(cell));
                (
                    current,
                    string(field(field(Some(cell), "formatting"), "vMerge")),
                )
            })
            .collect();
        let empty = !cells.is_empty()
            && cells
                .iter()
                .all(|(column, merge)| *merge == Some("continue") && active.contains_key(column));
        if empty {
            for (column, _) in cells {
                active.remove(&column);
                result.insert((row_index, column), (1, false));
            }
            continue;
        }
        for (column, merge) in cells {
            match merge {
                Some("restart") => {
                    active.insert(column, row_index);
                    result.insert((row_index, column), (1, false));
                }
                Some("continue") => {
                    if let Some(start) = active.get(&column).copied() {
                        if let Some(owner) = result.get_mut(&(start, column)) {
                            owner.0 += 1;
                        }
                        result.insert((row_index, column), (1, true));
                    } else {
                        result.insert((row_index, column), (1, false));
                    }
                }
                _ => {
                    active.remove(&column);
                    result.insert((row_index, column), (1, false));
                }
            }
        }
    }
    result
}

fn revision_attrs(info: &Value) -> Value {
    json!({
        "revisionId": nullish(field(Some(info), "id")),
        "author": nullish(field(Some(info), "author")),
        "date": nullish(field(Some(info), "date"))
    })
}

/// Maps each physical cell edge to the border side that feeds it: the matching
/// outer side where the cell sits on the boundary, `insideH`/`insideV` within.
pub(crate) fn border_side_sources(
    first_row: bool,
    last_row: bool,
    first_column: bool,
    last_column: bool,
) -> [(&'static str, &'static str); 4] {
    [
        ("top", if first_row { "top" } else { "insideH" }),
        ("bottom", if last_row { "bottom" } else { "insideH" }),
        ("left", if first_column { "left" } else { "insideV" }),
        ("right", if last_column { "right" } else { "insideV" }),
    ]
}

fn cell_borders(
    formatting: Option<&Value>,
    table_borders: Option<&Value>,
    style_borders: Option<&Value>,
    first_row: bool,
    last_row: bool,
    first_column: bool,
    last_column: bool,
) -> Option<Value> {
    let inherited = object(table_borders).map(|borders| {
        Value::Object(
            border_side_sources(first_row, last_row, first_column, last_column)
                .into_iter()
                .map(|(edge, source)| (edge.to_owned(), nullish(borders.get(source))))
                .collect(),
        )
    });
    let inherited = merge_plain(inherited.as_ref(), style_borders);
    merge_plain(inherited.as_ref(), field(formatting, "borders"))
}

pub(crate) fn synthesized_cell_width(
    widths: &[Option<f64>],
    total_width: f64,
    start_column: usize,
    colspan: usize,
) -> Option<f64> {
    (!widths.is_empty() && total_width > 0.0).then(|| {
        let cell_width: f64 = widths
            .iter()
            .skip(start_column)
            .take(colspan)
            .flatten()
            .sum();
        (cell_width / total_width * 100.0).round()
    })
}

struct CellOptions<'a> {
    is_header: bool,
    rowspan: usize,
    grid_width: Option<f64>,
    first_row: bool,
    last_row: bool,
    first_column: bool,
    last_column: bool,
    table_borders: Option<&'a Value>,
    style_cell: Option<&'a Value>,
    default_margins: Option<&'a Value>,
    theme: Option<&'a Value>,
    table_bidi: bool,
}

fn structural_attrs(mut attrs: JsonObject, skipped: &[&str]) -> JsonObject {
    attrs.retain(|key, value| !skipped.contains(&key.as_str()) && !value.is_null());
    attrs.values_mut().for_each(drop_nulls_in_place);
    attrs
}

fn project_cell<'a>(cell: &'a Value, options: CellOptions<'_>) -> ProjectedCell<'a> {
    let formatting = field(Some(cell), "formatting");
    let shading = field(formatting, "shading")
        .filter(|value| !value.is_null())
        .or_else(|| field(options.style_cell, "shading"));
    let background = if string(field(shading, "pattern")) == Some("solid") {
        Some(
            resolve_color_to_hex(field(shading, "color"), options.theme)
                .unwrap_or_else(|| "000000".to_string()),
        )
    } else {
        resolve_color_to_hex(field(shading, "fill"), options.theme)
    };
    let width = field(field(formatting, "width"), "value")
        .cloned()
        .or_else(|| options.grid_width.map(|value| json!(value)));
    let width_type = field(field(formatting, "width"), "type")
        .cloned()
        .or_else(|| options.grid_width.map(|_| Value::String("pct".to_owned())));
    let margins = if let Some(margins) = field(formatting, "margins") {
        Some(json!({
            "top": nullish(field(field(Some(margins), "top"), "value")),
            "bottom": nullish(field(field(Some(margins), "bottom"), "value")),
            "left": nullish(
                field(field(Some(margins), "left"), "value").or_else(|| {
                    field(
                        field(Some(margins), if options.table_bidi { "end" } else { "start" }),
                        "value",
                    )
                })
            ),
            "right": nullish(
                field(field(Some(margins), "right"), "value").or_else(|| {
                    field(
                        field(Some(margins), if options.table_bidi { "start" } else { "end" }),
                        "value",
                    )
                })
            )
        }))
    } else {
        options.default_margins.cloned()
    };
    let mut attrs = map_from_value(json!({
        "colspan": number(field(formatting, "gridSpan")).unwrap_or(1.0),
        "rowspan": options.rowspan,
        "width": width,
        "widthType": width_type,
        "verticalAlign": nullish(field(formatting, "verticalAlign")),
        "backgroundColor": background,
        "borders": cell_borders(
            formatting,
            options.table_borders,
            field(options.style_cell, "borders"),
            options.first_row,
            options.last_row,
            options.first_column,
            options.last_column,
        ),
        "margins": margins,
        "textDirection": nullish(field(formatting, "textDirection")),
        "noWrap": boolean(field(formatting, "noWrap")).unwrap_or(false),
        "_originalFormatting": nullish(formatting),
        "_originalResolvedFill": background
    }));
    if let Some(change) = field(Some(cell), "structuralChange") {
        let info = revision_attrs(field(Some(change), "info").unwrap_or(&Value::Null));
        match string(field(Some(change), "type")).unwrap_or_default() {
            "tableCellInsertion" => {
                attrs.insert(
                    "cellMarker".to_owned(),
                    json!({ "kind": "ins", "info": info }),
                );
            }
            "tableCellDeletion" => {
                attrs.insert(
                    "cellMarker".to_owned(),
                    json!({ "kind": "del", "info": info }),
                );
            }
            "tableCellMerge" => {
                let mut marker = json!({
                    "kind": "merge",
                    "info": info,
                    "vMerge": string(field(Some(change), "vMerge")).unwrap_or("cont")
                });
                if let Some(value) =
                    string(field(Some(change), "vMergeOrig")).filter(|value| !value.is_empty())
                {
                    marker
                        .as_object_mut()
                        .unwrap()
                        .insert("vMergeOrig".to_owned(), Value::String(value.to_owned()));
                }
                attrs.insert("cellMarker".to_owned(), marker);
            }
            _ => {}
        }
    }
    if !array(field(Some(cell), "propertyChanges")).is_empty() {
        attrs.insert(
            "tcPrChange".to_owned(),
            field(Some(cell), "propertyChanges").unwrap().clone(),
        );
    }
    let mut attrs = structural_attrs(attrs, &[]);
    if options.is_header {
        attrs.insert("header".to_owned(), Value::Bool(true));
    }
    let content = array(field(Some(cell), "content"));
    ProjectedCell {
        paragraph_formatting: None,
        run_formatting: None,
        attrs,
        content: if content.is_empty() {
            Cow::Owned(vec![json!({ "type": "paragraph", "content": [] })])
        } else {
            Cow::Borrowed(content)
        },
    }
}

/// Whether the ranges of comments are marked in the text.
const SEED_COMMENTS: bool = false;

struct TableStyleContext<'a> {
    widths: &'a [Option<f64>],
    total_width: f64,
    total_columns: usize,
    column_count: usize,
    style: Option<&'a Value>,
    borders: Option<&'a Value>,
    margins: Option<&'a Value>,
    theme: Option<&'a Value>,
}

fn table_column_count(table: &Value) -> usize {
    array(field(Some(table), "rows"))
        .iter()
        .map(|row| {
            let row_formatting = field(Some(row), "formatting");
            let omitted = number(field(row_formatting, "gridBefore")).unwrap_or(0.0) as usize
                + number(field(row_formatting, "gridAfter")).unwrap_or(0.0) as usize;
            omitted
                + array(field(Some(row), "cells"))
                    .iter()
                    .map(|cell| {
                        number(field(field(Some(cell), "formatting"), "gridSpan")).unwrap_or(1.0)
                            as usize
                    })
                    .sum::<usize>()
        })
        .max()
        .unwrap_or(0)
        .max(array(field(Some(table), "columnWidths")).len())
}

fn table_cell_style_formatting(
    table: &Value,
    style: Option<&Value>,
    row_index: usize,
    start_column: usize,
    end_column: usize,
    columns: usize,
    property: &str,
) -> Option<Value> {
    let merge = |target: Option<&Value>, source: Option<&Value>| {
        if property == "rPr" {
            merge_text_formatting(target, source)
        } else {
            merge_paragraph_formatting(target, source)
        }
    };
    let mut result = field(style, property).cloned();
    let parts = array(field(style, "tblStylePr"));
    if !parts
        .iter()
        .any(|part| field(Some(part), property).is_some())
    {
        return result;
    }
    for (region, _) in table_style_regions(
        table,
        style,
        row_index,
        start_column,
        end_column,
        columns,
        1,
    ) {
        if region == "wholeTable" && property != "rPr" {
            continue;
        }
        let conditional = parts
            .iter()
            .find(|part| string(field(Some(part), "type")) == Some(region));
        result = merge(result.as_ref(), field(conditional, property));
    }
    result
}

/// Whether a cell takes its top, bottom, left and right border from the table's outer sides.
fn cell_outer_edges(
    rows: usize,
    row_index: usize,
    start_column: usize,
    end_column: usize,
    total_columns: usize,
) -> [bool; 4] {
    [
        row_index == 0,
        row_index + 1 == rows,
        start_column == 0,
        end_column == total_columns,
    ]
}

/// The shading and edge borders a cell takes from its table style's `tcPr` and active
/// conditional parts.
fn table_cell_style_properties(
    table: &Value,
    style: Option<&Value>,
    row_index: usize,
    start_column: usize,
    end_column: usize,
    columns: usize,
    rowspan: usize,
    outer: [bool; 4],
) -> Option<Value> {
    let parts = array(field(style, "tblStylePr"));
    if field(style, "tcPr").is_none()
        && !parts.iter().any(|part| field(Some(part), "tcPr").is_some())
    {
        return None;
    }
    let regions = table_style_regions(
        table,
        style,
        row_index,
        start_column,
        end_column,
        columns,
        rowspan,
    );
    let ltr = !truthy(field(field(Some(table), "formatting"), "bidi"));
    let outer = [outer[0], outer[1], outer[2] && ltr, outer[3] && ltr];
    let mut shading = field(field(style, "tcPr"), "shading");
    let layers = regions
        .into_iter()
        .filter(|(region, _)| *region != "wholeTable")
        .map(|(region, edges)| {
            let conditional = parts
                .iter()
                .find(|part| string(field(Some(part), "type")) == Some(region));
            (
                field(conditional, "tcPr"),
                edges,
                region.starts_with("band"),
            )
        });
    let mut borders = Map::new();
    for (properties, [top, bottom, left, right], band) in layers {
        if let Some(value) = field(properties, "shading") {
            shading = Some(value);
        }
        if let Some(sides) = object(field(properties, "borders")) {
            for ((edge, side), on_outer) in border_side_sources(top, bottom, left, right)
                .into_iter()
                .zip(outer)
            {
                let Some(border) = sides.get(side) else {
                    continue;
                };
                let cleared = matches!(string(field(Some(border), "style")), Some("nil" | "none"));
                if band && on_outer && cleared {
                    borders.remove(edge);
                } else {
                    borders.insert(edge.to_owned(), border.clone());
                }
            }
        }
    }
    (shading.is_some() || !borders.is_empty()).then(|| {
        json!({
            "shading": nullish(shading),
            "borders": (!borders.is_empty()).then_some(Value::Object(borders))
        })
    })
}

/// The table style regions active for a cell in precedence order, each with whether the cell
/// sits on the region's top, bottom, left and right edge.
fn table_style_regions(
    table: &Value,
    style: Option<&Value>,
    row_index: usize,
    start_column: usize,
    end_column: usize,
    columns: usize,
    rowspan: usize,
) -> Vec<(&'static str, [bool; 4])> {
    let formatting = field(Some(table), "formatting");
    let style_formatting = field(style, "tblPr");
    let look = field(formatting, "look").or_else(|| field(style_formatting, "look"));
    let mask = string(field(look, "value"))
        .and_then(|value| u32::from_str_radix(value, 16).ok())
        .unwrap_or(if look.is_none() { 0x04a0 } else { 0 });
    let named = [
        "firstRow",
        "lastRow",
        "firstColumn",
        "lastColumn",
        "noHBand",
        "noVBand",
    ]
    .into_iter()
    .any(|key| boolean(field(look, key)).is_some());
    let flag = |key, bit| {
        if named {
            boolean(field(look, key)) == Some(true)
        } else {
            mask & bit != 0
        }
    };
    let first_row = flag("firstRow", 0x20);
    let last_row = flag("lastRow", 0x40);
    let first_column = flag("firstColumn", 0x80);
    let last_column = flag("lastColumn", 0x100);
    let rows = array(field(Some(table), "rows"));
    let grid_before = number(field(
        field(rows.get(row_index), "formatting"),
        "gridBefore",
    ))
    .unwrap_or(0.0) as usize;
    let start_column = start_column + grid_before;
    let end_column = end_column + grid_before;
    let at_first_row = first_row && row_index == 0;
    let at_last_row = last_row && row_index + 1 == rows.len();
    let at_first_column = first_column && start_column == 0;
    let at_last_column = last_column && end_column == columns;
    let band_size = |key| {
        number(field(formatting, key).or_else(|| field(style_formatting, key))).unwrap_or(0.0)
    };
    let row_band_size = band_size("styleRowBandSize");
    let column_band_size = band_size("styleColBandSize");
    let top = row_index == 0;
    let last_spanned_row = row_index + rowspan.max(1) - 1;
    let bottom = last_spanned_row + 1 >= rows.len();
    let left = start_column == 0;
    let right = end_column == columns;
    let band_of = |position: usize, size: f64| (position as f64 / size).floor();
    let mut regions = vec![("wholeTable", [top, bottom, left, right])];
    if !flag("noHBand", 0x200) && !at_first_row && !at_last_row && row_band_size > 0.0 {
        let position = row_index.saturating_sub(usize::from(first_row));
        let band = band_of(position, row_band_size);
        let body_end = rows.len().saturating_sub(usize::from(last_row));
        regions.push((
            if band % 2.0 == 0.0 {
                "band1Horz"
            } else {
                "band2Horz"
            },
            [
                position == 0 || band_of(position - 1, row_band_size) != band,
                last_spanned_row + 1 >= body_end
                    || band_of(position + last_spanned_row - row_index + 1, row_band_size)
                        != band_of(position + last_spanned_row - row_index, row_band_size),
                left,
                right,
            ],
        ));
    }
    if !flag("noVBand", 0x400) && !at_first_column && !at_last_column && column_band_size > 0.0 {
        let position = start_column.saturating_sub(usize::from(first_column));
        let band = band_of(position, column_band_size);
        let last = end_column.saturating_sub(usize::from(first_column) + 1);
        let body_end = columns.saturating_sub(usize::from(last_column));
        regions.push((
            if band % 2.0 == 0.0 {
                "band1Vert"
            } else {
                "band2Vert"
            },
            [
                top,
                bottom,
                position == 0 || band_of(position - 1, column_band_size) != band,
                end_column >= body_end
                    || band_of(last + 1, column_band_size) != band_of(last, column_band_size),
            ],
        ));
    }
    for (region, active, edges) in [
        ("firstCol", at_first_column, [top, bottom, true, true]),
        ("lastCol", at_last_column, [top, bottom, true, true]),
        ("firstRow", at_first_row, [true, true, left, right]),
        ("lastRow", at_last_row, [true, true, left, right]),
        ("nwCell", at_first_row && at_first_column, [true; 4]),
        ("neCell", at_first_row && at_last_column, [true; 4]),
        ("swCell", at_last_row && at_first_column, [true; 4]),
        ("seCell", at_last_row && at_last_column, [true; 4]),
    ] {
        if active {
            regions.push((region, edges));
        }
    }
    regions
}

/// The grid columns a row's cells measure their outer edges against.
fn row_total_columns(table: &Value) -> usize {
    let widths = array(field(Some(table), "columnWidths")).len();
    if widths > 0 {
        return widths;
    }
    array(field(Some(table), "rows"))
        .iter()
        .map(|row| {
            array(field(Some(row), "cells"))
                .iter()
                .map(|cell| {
                    number(field(field(Some(cell), "formatting"), "gridSpan")).unwrap_or(1.0)
                        as usize
                })
                .sum()
        })
        .max()
        .unwrap_or(0)
}

fn project_row<'a>(
    row: &'a Value,
    table: &Value,
    row_index: usize,
    row_spans: &BTreeMap<(usize, usize), (usize, bool)>,
    style_context: &TableStyleContext<'_>,
) -> ProjectedRow<'a> {
    let formatting = field(Some(row), "formatting");
    let mut attrs = map_from_value(json!({
        "height": nullish(field(field(formatting, "height"), "value")),
        "heightRule": nullish(field(formatting, "heightRule")),
        "isHeader": truthy(field(formatting, "header")),
        "_originalFormatting": nullish(formatting)
    }));
    if let Some(change) = field(Some(row), "structuralChange") {
        let value = revision_attrs(field(Some(change), "info").unwrap_or(&Value::Null));
        match string(field(Some(change), "type")).unwrap_or_default() {
            "tableRowInsertion" => {
                attrs.insert("trIns".to_owned(), value);
            }
            "tableRowDeletion" => {
                attrs.insert("trDel".to_owned(), value);
            }
            _ => {}
        }
    }
    if !array(field(Some(row), "propertyChanges")).is_empty() {
        attrs.insert(
            "trPrChange".to_owned(),
            field(Some(row), "propertyChanges").unwrap().clone(),
        );
    }
    if let Some(attributes) = field(Some(row), "extraAttributes") {
        attrs.insert("_extraAttributes".to_owned(), attributes.clone());
    }
    let (widths, total_width, total_columns) = (
        style_context.widths,
        style_context.total_width,
        style_context.total_columns,
    );
    let rows = array(field(Some(table), "rows"));
    let grid_before = row_grid_before(row);
    let cells_source = array(field(Some(row), "cells"));
    let mut column = 0usize;
    let mut cells = Vec::new();
    for cell in cells_source {
        let colspan =
            number(field(field(Some(cell), "formatting"), "gridSpan")).unwrap_or(1.0) as usize;
        let start_column = column;
        let span = row_spans.get(&(row_index, start_column.saturating_add(grid_before)));
        let grid_width = synthesized_cell_width(&widths, total_width, start_column, colspan);
        column = column.saturating_add(colspan);
        if span.is_some_and(|(_, skip)| *skip) {
            continue;
        }
        let outer = cell_outer_edges(rows.len(), row_index, start_column, column, total_columns);
        let style_cell = table_cell_style_properties(
            table,
            style_context.style,
            row_index,
            start_column,
            column,
            style_context.column_count,
            span.map(|(rowspan, _)| *rowspan).unwrap_or(1),
            outer,
        );
        let mut projected = project_cell(
            cell,
            CellOptions {
                is_header: row_index == 0
                    && truthy(field(
                        field(field(Some(table), "formatting"), "look"),
                        "firstRow",
                    )),
                rowspan: span.map(|(rowspan, _)| *rowspan).unwrap_or(1),
                grid_width,
                first_row: outer[0],
                last_row: outer[1],
                first_column: outer[2],
                last_column: outer[3],
                table_borders: style_context.borders,
                style_cell: style_cell.as_ref(),
                default_margins: style_context.margins,
                theme: style_context.theme,
                table_bidi: truthy(field(field(Some(table), "formatting"), "bidi")),
            },
        );
        projected.paragraph_formatting = table_cell_style_formatting(
            table,
            style_context.style,
            row_index,
            start_column,
            column,
            style_context.column_count,
            "pPr",
        );
        projected.run_formatting = table_cell_style_formatting(
            table,
            style_context.style,
            row_index,
            start_column,
            column,
            style_context.column_count,
            "rPr",
        );
        cells.push(projected);
    }
    if cells.is_empty() {
        let synthetic = if total_columns > 1 {
            json!({
                "type": "tableCell",
                "formatting": { "gridSpan": total_columns },
                "content": [{ "type": "paragraph", "content": [] }]
            })
        } else {
            json!({
                "type": "tableCell",
                "content": [{ "type": "paragraph", "content": [] }]
            })
        };
        let outer = cell_outer_edges(rows.len(), row_index, 0, total_columns, total_columns);
        let style_cell = table_cell_style_properties(
            table,
            style_context.style,
            row_index,
            0,
            total_columns,
            style_context.column_count,
            1,
            outer,
        );
        let projected = project_cell(
            &synthetic,
            CellOptions {
                is_header: row_index == 0
                    && truthy(field(
                        field(field(Some(table), "formatting"), "look"),
                        "firstRow",
                    )),
                rowspan: 1,
                grid_width: (total_width > 0.0).then_some(100.0),
                first_row: outer[0],
                last_row: outer[1],
                first_column: outer[2],
                last_column: outer[3],
                table_borders: style_context.borders,
                style_cell: style_cell.as_ref(),
                default_margins: style_context.margins,
                theme: style_context.theme,
                table_bidi: truthy(field(field(Some(table), "formatting"), "bidi")),
            },
        );
        cells.push(ProjectedCell {
            paragraph_formatting: table_cell_style_formatting(
                table,
                style_context.style,
                row_index,
                0,
                total_columns,
                style_context.column_count,
                "pPr",
            ),
            run_formatting: table_cell_style_formatting(
                table,
                style_context.style,
                row_index,
                0,
                total_columns,
                style_context.column_count,
                "rPr",
            ),
            attrs: projected.attrs,
            content: Cow::Owned(projected.content.into_owned()),
        });
    }
    ProjectedRow {
        attrs: structural_attrs(attrs, &[]),
        cells,
    }
}

/// A table's effective style, its own else the default table style, and its borders: its own,
/// else its style's, else the default table style's.
fn table_style_borders<'a>(
    formatting: Option<&'a Value>,
    styles: &'a StyleResolver,
) -> (Option<&'a Value>, Option<&'a Value>) {
    let default_style = styles.default_style("table");
    let table_style = string(field(formatting, "styleId"))
        .or_else(|| default_style.and_then(|style| string(field(Some(style), "styleId"))))
        .and_then(|id| styles.style(id));
    let borders = field(formatting, "borders")
        .or_else(|| field(field(table_style, "tblPr"), "borders"))
        .or_else(|| field(field(default_style, "tblPr"), "borders"));
    (table_style.or(default_style), borders)
}

fn project_table<'a>(
    table: &'a Value,
    styles: &StyleResolver,
    theme: Option<&Value>,
    compatibility_mode: u8,
) -> ProjectedTable<'a> {
    let formatting = field(Some(table), "formatting");
    let default_style = styles.default_style("table");
    let style_id = string(field(formatting, "styleId"));
    let effective_style_id =
        style_id.or_else(|| default_style.and_then(|style| string(field(Some(style), "styleId"))));
    let table_style = effective_style_id.and_then(|id| styles.style(id));
    let (style, borders) = table_style_borders(formatting, styles);
    let margin_layers: Vec<&Value> = [
        field(formatting, "cellMargins"),
        field(field(table_style, "tblPr"), "cellMargins")
            .filter(|margins| !margins.is_null())
            .or_else(|| field(field(default_style, "tblPr"), "cellMargins")),
    ]
    .into_iter()
    .flatten()
    .filter(|margins| !margins.is_null())
    .collect();
    let margin_side = |keys: &[&str]| {
        margin_layers.iter().find_map(|margins| {
            keys.iter().find_map(|key| {
                field(field(Some(*margins), key), "value").filter(|value| !value.is_null())
            })
        })
    };
    let (logical_left, logical_right) = if truthy(field(formatting, "bidi")) {
        ("end", "start")
    } else {
        ("start", "end")
    };
    let default_margins = (!margin_layers.is_empty()).then(|| {
        drop_nulls(json!({
            "top": nullish(margin_side(&["top"])),
            "bottom": nullish(margin_side(&["bottom"])),
            "left": nullish(margin_side(&["left", logical_left])),
            "right": nullish(margin_side(&["right", logical_right]))
        }))
    });
    let mut based_on = Vec::new();
    let mut visited = BTreeSet::new();
    let mut inherited = table_style;
    while let Some(parent_id) = inherited.and_then(|style| string(field(Some(style), "basedOn"))) {
        if based_on.len() >= 32 || !visited.insert(parent_id.to_owned()) {
            break;
        }
        based_on.insert(0, Value::String(parent_id.to_owned()));
        inherited = styles.style(parent_id);
    }
    let mut original_formatting = object(formatting).cloned().unwrap_or_default();
    original_formatting.insert(
        "styleCascade".to_owned(),
        drop_nulls(json!({
            "selectedStyleId": style_id.filter(|value| !value.is_empty()),
            "defaultStyleId": default_style
                .and_then(|style| string(field(Some(style), "styleId")))
                .filter(|value| !value.is_empty()),
            "basedOnStyleIds": (!based_on.is_empty()).then_some(based_on)
        })),
    );
    let mut attrs = map_from_value(json!({
        "styleId": style_id,
        "width": nullish(field(field(formatting, "width"), "value")),
        "widthType": nullish(field(field(formatting, "width"), "type")),
        "justification": nullish(field(formatting, "justification")),
        "columnWidths": nullish(field(Some(table), "columnWidths")),
        "tableLayout": nullish(field(formatting, "layout")),
        "floating": nullish(field(formatting, "floating")),
        "cellMargins": default_margins,
        "look": nullish(field(formatting, "look")),
        "bidi": truthy(field(formatting, "bidi")).then_some(true),
        "compatibilityMode": if compatibility_mode == 12 {
            Value::Null
        } else {
            json!(compatibility_mode as f64)
        },
        "_originalFormatting": Value::Object(original_formatting)
    }));
    if !array(field(Some(table), "propertyChanges")).is_empty() {
        attrs.insert(
            "tblPrChange".to_owned(),
            field(Some(table), "propertyChanges").unwrap().clone(),
        );
    }
    let row_spans = calculate_row_spans(table);
    let column_count = table_column_count(table);
    let widths: Vec<Option<f64>> = array(field(Some(table), "columnWidths"))
        .iter()
        .map(Value::as_f64)
        .collect();
    let total_width: f64 = widths.iter().flatten().sum();
    let total_columns = row_total_columns(table);
    let rows = array(field(Some(table), "rows"))
        .iter()
        .enumerate()
        .map(|(row_index, row)| {
            project_row(
                row,
                table,
                row_index,
                &row_spans,
                &TableStyleContext {
                    widths: &widths,
                    total_width,
                    total_columns,
                    column_count,
                    style,
                    borders,
                    margins: default_margins.as_ref(),
                    theme,
                },
            )
        })
        .collect();
    ProjectedTable { attrs, rows }
}

fn table_cell_story_id(parent: &str, table: usize, row: usize, cell: usize) -> String {
    format!("{parent}:t{table}:r{row}c{cell}")
}

/// Hands each block of a story the identity `visit_story` seeds it with.
#[derive(Clone, Copy, Default)]
struct BlockCursor {
    paragraph: usize,
    table: usize,
    sdt: usize,
}

impl BlockCursor {
    fn take(&mut self, story_id: &str, block: &Value) -> Option<String> {
        match string(field(Some(block), "type")).unwrap_or_default() {
            "rawXml" => None,
            "paragraph" => {
                let id = string(field(Some(block), "paraId"))
                    .filter(|value| {
                        !value.is_empty() && !truthy(field(Some(block), "repeatedParaId"))
                    })
                    .map_or_else(|| format!("{story_id}:p{}", self.paragraph), str::to_owned);
                self.paragraph += 1;
                Some(id)
            }
            "table" => {
                let id = format!("{story_id}:t{}", self.table);
                self.table += 1;
                Some(id)
            }
            _ => {
                let id = format!("{story_id}:sdt{}", self.sdt);
                self.sdt += 1;
                Some(id)
            }
        }
    }
}

/// A field embed's data when it may span paragraphs.
fn spanning_field_data(payload: &JsonObject, depth: usize) -> Option<Value> {
    payload
        .get("fieldData")
        .and_then(Value::as_str)
        .filter(|data| data.contains("\"block"))
        .and_then(|data| crate::docx_parse::json::reparse_scanned_model(data, depth).ok())
}

/// How many story blocks a field's structured code or result spans after the field's paragraph:
/// its count, or the number of copies of those blocks a model holding them carries. `Some(None)`
/// when it does not span paragraphs, `None` when its count is not a block count.
fn part_block_count(data: &Value, key: &str) -> Option<Option<usize>> {
    let part = field(Some(data), key);
    let copies = field(part, "blocks").and_then(Value::as_array);
    match field(part, "blockCount").filter(|count| !count.is_null()) {
        Some(count) => count
            .as_u64()
            .and_then(|count| usize::try_from(count).ok())
            .map(Some),
        None => Some(copies.map(Vec::len)),
    }
}

/// The story blocks a field's structured code and result span after the field's paragraph at
/// `owner`, checked against `blocks`: `None` when neither spans paragraphs, a count is not a
/// block count, or the span runs past the story.
fn field_spans(data: &Value, blocks: &[Value], owner: usize) -> Option<(usize, usize)> {
    let code = part_block_count(data, "structuredCode")?;
    let result = part_block_count(data, "structuredResult")?;
    if code.is_none() && result.is_none() {
        return None;
    }
    let (code, result) = (code.unwrap_or(0), result.unwrap_or(0));
    let end = owner
        .checked_add(1)?
        .checked_add(code)?
        .checked_add(result)?;
    (end <= blocks.len()).then_some((code, result))
}

/// The sequences of SEQ fields in the story blocks the fields of a paragraph span.
fn spanned_sequence_names(
    units: &[InlineUnit],
    blocks: &[Value],
    owner: usize,
    depth: usize,
) -> Vec<String> {
    let mut names = Vec::new();
    for unit in units {
        let UnitContent::Embed { kind, payload } = &unit.content else {
            continue;
        };
        if kind.as_str() != "field" {
            continue;
        }
        let Some((code, result)) =
            spanning_field_data(payload, depth).and_then(|data| field_spans(&data, blocks, owner))
        else {
            continue;
        };
        for block in &blocks[owner + 1..owner + 1 + code + result] {
            names.extend(nested_sequence_names(block));
        }
    }
    names
}

/// Where the story blocks a suppressed field's cached result spans start, and how many it spans.
fn cached_result_blocks(data: &Value, blocks: &[Value], owner: usize) -> Option<(usize, usize)> {
    let (code, count) = field_spans(data, blocks, owner)?;
    let start = owner + 1 + code;
    let last = blocks.get(start + count.checked_sub(1)?)?;
    let empty_paragraph = string(field(Some(last), "type")) == Some("paragraph")
        && array(field(Some(last), "content")).is_empty();
    empty_paragraph.then_some((start, count))
}

/// Binds each suppressed field to the story blocks its cached result spans.
fn bind_field_result_blocks(
    units: &mut [InlineUnit],
    story_id: &str,
    blocks: &[Value],
    owner: usize,
    after_owner: BlockCursor,
    table_ids: &mut BTreeMap<usize, String>,
    depth: usize,
) {
    for unit in units {
        let UnitContent::Embed { kind, payload } = &mut unit.content else {
            continue;
        };
        // `instruction` is the key the render side suppresses on.
        if kind.as_str() != "field"
            || !numeric_field_instruction(
                payload
                    .get("instruction")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            )
        {
            continue;
        }
        let Some((start, count)) = spanning_field_data(payload, depth)
            .and_then(|data| cached_result_blocks(&data, blocks, owner))
        else {
            continue;
        };
        let mut cursor = after_owner;
        let mut ids = Vec::with_capacity(count);
        for (offset, block) in blocks[owner + 1..start + count].iter().enumerate() {
            let index = owner + 1 + offset;
            let is_table = string(field(Some(block), "type")) == Some("table");
            let Some(id) = cursor.take(story_id, block).filter(|_| index >= start) else {
                continue;
            };
            if is_table {
                table_ids.insert(index, id.clone());
            }
            ids.push(Value::String(id));
        }
        if ids.is_empty() {
            continue;
        }
        payload.insert("fieldResultBlocks".to_owned(), Value::Array(ids));
    }
}

/// Binds each field whose code runs past its paragraph's mark to the paragraph that paragraph
/// joins (`fieldCodeTarget`) and the paragraphs in between whose marks the code hides
/// (`fieldCodeMarks`), with the fields each of those holds (`fieldCodeFields`). Word shows the
/// field's paragraph and the target, the paragraph holding the field's separator or, when the
/// field ends within its code, its code's last paragraph, as one paragraph. Tables among those
/// blocks leave the field unbound.
fn bind_field_code_blocks(
    units: &mut [InlineUnit],
    story_id: &str,
    blocks: &[Value],
    owner: usize,
    after_owner: BlockCursor,
    depth: usize,
) {
    for unit in units {
        let UnitContent::Embed { kind, payload } = &mut unit.content else {
            continue;
        };
        if kind.as_str() != "field" {
            continue;
        }
        let Some((code, result)) =
            spanning_field_data(payload, depth).and_then(|data| field_spans(&data, blocks, owner))
        else {
            continue;
        };
        let hidden = match (code, result > 0) {
            (0, true)
                if blocks
                    .get(owner + 1)
                    .is_some_and(opens_with_field_separator) =>
            {
                0
            }
            (0, _) => continue,
            (code, true) => code,
            (code, false) => code - 1,
        };
        let Some(joined) = blocks.get(owner + 1..owner + 1 + hidden + 1) else {
            continue;
        };
        if joined
            .iter()
            .any(|block| string(field(Some(block), "type")) != Some("paragraph"))
        {
            continue;
        }
        let mut cursor = after_owner;
        let mut ids: Vec<Value> = joined
            .iter()
            .filter_map(|block| cursor.take(story_id, block))
            .map(Value::String)
            .collect();
        let Some(target) = ids.pop() else {
            continue;
        };
        let fields = joined[..ids.len()]
            .iter()
            .map(|block| {
                let mut found = Vec::new();
                if let Some(content) = field(Some(block), "content") {
                    crate::docx_edit::bridge::nested_code_fields(content, &mut found);
                }
                let found = found
                    .into_iter()
                    .map(|(kind, instruction)| Value::from(vec![kind, instruction]));
                Value::Array(found.collect())
            })
            .collect();
        payload.insert("fieldCodeMarks".to_owned(), Value::Array(ids));
        payload.insert("fieldCodeTarget".to_owned(), target);
        payload.insert("fieldCodeFields".to_owned(), Value::Array(fields));
    }
}

/// Whether a paragraph holds, outside any field of its own, the separator of a field that began
/// before it.
fn opens_with_field_separator(block: &Value) -> bool {
    array(field(Some(block), "content")).iter().any(|content| {
        string(field(Some(content), "type")) == Some("run")
            && array(field(Some(content), "content")).iter().any(|item| {
                string(field(Some(item), "type")) == Some("fieldChar")
                    && string(field(Some(item), "charType")) == Some("separate")
            })
    })
}

fn add_comment_coverage(plan: &mut StoryPlan) {
    let add_range =
        |coverage: &mut Vec<(String, Vec<(u32, u32)>)>, id: &str, start: u32, end: u32| {
            if end <= start {
                return;
            }
            let ranges = &mut coverage.iter_mut().find(|(key, _)| key == id).unwrap().1;
            if let Some(previous) = ranges.last_mut()
                && previous.1 == start
            {
                previous.1 = end;
            } else {
                ranges.push((start, end));
            }
        };
    let mut offset = 0u32;
    let mut open: Vec<(String, u32, Option<u32>)> = Vec::new();
    let mut marks = plan.comment_marks.iter().peekable();
    for unit_index in 0..=plan.units.len() {
        while marks.peek().is_some_and(|mark| mark.unit == unit_index) {
            let mark = marks.next().unwrap();
            if mark.start {
                if open.iter().any(|(id, _, _)| id == &mark.id) {
                    continue;
                }
                if !plan.comment_coverage.iter().any(|(id, _)| id == &mark.id) {
                    plan.comment_coverage.push((mark.id.clone(), Vec::new()));
                }
                open.push((mark.id.clone(), offset, None));
            } else if let Some(index) = open.iter().position(|(id, _, _)| id == &mark.id) {
                let (id, start, _) = open.remove(index);
                add_range(&mut plan.comment_coverage, &id, start, offset);
            }
        }
        if let Some(unit) = plan.units.get(unit_index) {
            if matches!(&unit.content, UnitContent::Embed { kind, .. } if kind == "pilcrow") {
                for (_, _, paragraph_end) in &mut open {
                    paragraph_end.get_or_insert(offset);
                }
            }
            offset += unit_width(unit);
        }
    }
    for (id, start, paragraph_end) in open {
        add_range(
            &mut plan.comment_coverage,
            &id,
            start,
            paragraph_end.unwrap_or(offset),
        );
    }
    plan.comment_coverage
        .retain(|(_, ranges)| !ranges.is_empty());
}

/// For each row of `table`, the source index of every cell seeding keeps as a cell story.
pub(crate) fn source_cells(table: &Value) -> Vec<Vec<usize>> {
    let spans = calculate_row_spans(table);
    array(field(Some(table), "rows"))
        .iter()
        .enumerate()
        .map(|(row_index, row)| {
            let mut column = row_grid_before(row);
            array(field(Some(row), "cells"))
                .iter()
                .enumerate()
                .filter_map(|(index, cell)| {
                    let start = column;
                    column = column.saturating_add(cell_grid_span(cell));
                    (!spans
                        .get(&(row_index, start))
                        .is_some_and(|(_, skipped)| *skipped))
                    .then_some(index)
                })
                .collect()
        })
        .collect()
}

fn unit_width(unit: &InlineUnit) -> u32 {
    match &unit.content {
        UnitContent::Text(text) => utf16_len(text),
        UnitContent::Embed { .. } => 1,
    }
}

/// Whether a source block subtree holds any text or drawing.
fn has_content(value: &Value) -> bool {
    match value {
        Value::Object(object) => match string(object.get("type")) {
            Some("text") => string(object.get("text")).is_some_and(|text| !text.is_empty()),
            Some("drawing" | "shape" | "chart" | "opaqueDrawing" | "mathEquation") => true,
            _ => object.values().any(has_content),
        },
        Value::Array(values) => values.iter().any(has_content),
        _ => false,
    }
}

/// Where each source cell of `table` sits on its grid, with the cell story seeding made for it.
fn table_layout(table: &Value, story_id: &str, table_index: usize) -> TableLayout {
    let sources = source_cells(table);
    let count = |value: Option<&Value>, default: f64| {
        number(value)
            .filter(|value| value.is_finite())
            .unwrap_or(default)
            .clamp(0.0, f64::from(u16::MAX)) as u32
    };
    let mut grid_columns = array(field(Some(table), "columnWidths")).len() as u32;
    let rows = array(field(Some(table), "rows"))
        .iter()
        .enumerate()
        .map(|(row_index, row)| {
            let formatting = field(Some(row), "formatting");
            let grid_before = count(field(formatting, "gridBefore"), 0.0);
            let grid_after = count(field(formatting, "gridAfter"), 0.0);
            let mut column = grid_before;
            let cells = array(field(Some(row), "cells"))
                .iter()
                .enumerate()
                .map(|(index, cell)| {
                    let formatting = field(Some(cell), "formatting");
                    let span = count(field(formatting, "gridSpan"), 1.0).max(1);
                    let story = sources
                        .get(row_index)
                        .and_then(|kept| kept.binary_search(&index).ok())
                        .map(|projected| {
                            table_cell_story_id(story_id, table_index, row_index, projected)
                        });
                    let layout = CellLayout {
                        column,
                        span,
                        merge: match string(field(formatting, "vMerge")) {
                            Some("restart") => SourceMerge::Restart,
                            Some("continue") => SourceMerge::Continue,
                            _ => SourceMerge::None,
                        },
                        story,
                        content: has_content(field(Some(cell), "content").unwrap_or(&Value::Null)),
                    };
                    column = column.saturating_add(span);
                    layout
                })
                .collect();
            grid_columns = grid_columns.max(column.saturating_add(grid_after));
            RowLayout {
                grid_before,
                grid_after,
                cells,
            }
        })
        .collect();
    TableLayout { grid_columns, rows }
}

/// Records the revision identity of every move below `value`.
fn record_moves(value: &Value, moves: &mut HashSet<String>) {
    match value {
        Value::Object(object) => {
            if let Some(kind @ ("moveFrom" | "moveTo")) = string(object.get("type")) {
                let revision = tracked_revision(value);
                moves.insert(crate::docx_edit::structured::source::move_key(
                    kind == "moveTo",
                    revision.id.as_deref().unwrap_or_default(),
                    revision.author.as_deref().unwrap_or_default(),
                    revision.date.as_deref().unwrap_or_default(),
                ));
            }
            for child in object.values() {
                record_moves(child, moves);
            }
        }
        Value::Array(values) => {
            for child in values {
                record_moves(child, moves);
            }
        }
        _ => {}
    }
}

/// Records where a paragraph's page and column breaks sat, and which break embeds seeding moved
/// out of the paragraph stand for them. `embeds` are the story indices of those embeds, in order.
fn record_breaks(
    context: &mut LoweringContext,
    paragraph: &Value,
    story_id: &str,
    para_id: &str,
    breaks: Vec<FlowBreak>,
    embeds: Vec<u32>,
) {
    let tokens = paragraph_tokens(paragraph);
    let expected = tokens
        .iter()
        .filter(|token| matches!(**token, "pageBreak" | "columnBreak"))
        .count();
    if breaks.len() != expected || breaks.is_empty() {
        return;
    }
    let leading = tokens.first() == Some(&"pageBreak") && tokens.contains(&"visible");
    let mut embeds = embeds.into_iter();
    for (index, found) in breaks.into_iter().enumerate() {
        let witness = if index == 0 && leading {
            Witness::Leading
        } else {
            match embeds.next() {
                Some(unit) => {
                    context.provenance.relocated.push(Relocated {
                        pin: Pin::new(story_id, unit),
                        para_id: para_id.to_owned(),
                    });
                    Witness::Embed(context.provenance.relocated.len() - 1)
                }
                None => Witness::Invisible,
            }
        };
        if found.place == BreakPlace::Field {
            continue;
        }
        context.provenance.inline.push(InlineRecord {
            pin: Pin::new(story_id, found.unit as u32),
            para_id: para_id.to_owned(),
            in_control: found.place == BreakPlace::Control,
            control_offset: found.control_offset,
            content: InlineSource::Break {
                kind: found.kind,
                revision: found.revision,
            },
            witness,
        });
    }
}

fn visit_story(
    context: &mut LoweringContext,
    story_id: String,
    source_blocks: &[Value],
    options: StoryOptions,
) {
    if context.styles.table_paragraph_formatting.is_some()
        || context.styles.table_run_formatting.is_some()
    {
        context.source.patch_table_styles.insert(
            story_id.clone(),
            (
                context.styles.table_paragraph_formatting.clone(),
                context.styles.table_run_formatting.clone(),
            ),
        );
    }
    let plan_index = context.plans.len();
    context.plans.push(StoryPlan {
        story_id: story_id.clone(),
        units: Vec::new(),
        comment_marks: Vec::new(),
        raw_marks: Vec::new(),
        comment_coverage: Vec::new(),
        measured: (0, 0),
    });
    let empty_story;
    let source = !source_blocks.is_empty();
    let blocks = if source_blocks.is_empty() {
        empty_story = [json!({ "type": "paragraph", "content": [] })];
        &empty_story[..]
    } else {
        source_blocks
    };
    let mut cursor = BlockCursor::default();
    let mut result_table_ids = BTreeMap::new();
    let mut last_kind = None;
    let mut block_order = Vec::new();
    let mut source_order = Vec::new();
    for (block_index, block) in blocks.iter().enumerate() {
        exav_office_base::ooxml_opc::progress::tick();
        let position = cursor;
        let Some(block_id) = cursor.take(&story_id, block) else {
            let xml = string(field(Some(block), "xml")).unwrap_or_default();
            block_order.push(
                if matches!(
                    crate::docx_edit::structured::source::element_name(xml).as_str(),
                    "w:bookmarkStart" | "w:bookmarkEnd"
                ) {
                    SourceBlock::Bookmark
                } else {
                    SourceBlock::Raw
                },
            );
            source_order.push(None);
            let raws = context
                .provenance
                .raw_blocks
                .entry(story_id.clone())
                .or_default();
            raws.push(crate::docx_edit::structured::source::element_name(xml));
            let index = raws.len() - 1;
            if let Some(steps) = context.locators.get(&story_id) {
                let mut steps = steps.clone();
                steps.push(Step::Block(block_index));
                context.provenance.raw_sources.push(RawSource {
                    story: story_id.clone(),
                    index,
                    steps,
                    xml: xml.to_owned(),
                });
            }
            continue;
        };
        let kind = string(field(Some(block), "type")).unwrap_or_default();
        source_order.push(Some(block_id.clone()));
        block_order.push(
            if kind == "paragraph"
                && string(field(Some(block), "paraId")).is_some_and(|id| !id.is_empty())
            {
                SourceBlock::Anchor(block_id.clone())
            } else {
                SourceBlock::Other
            },
        );
        match kind {
            "paragraph" => {
                context
                    .provenance
                    .paragraph_sources
                    .entry(story_id.clone())
                    .or_default()
                    .push((!source_blocks.is_empty()).then_some(block_index));
                if has_run_property_changes(field(Some(block), "content").unwrap_or(&Value::Null)) {
                    context
                        .source
                        .run_revisions
                        .insert((story_id.clone(), block_id.clone()));
                }
                record_moves(block, &mut context.provenance.moves);
                let (leading_breaks, trailing_breaks) = paragraph_flow_breaks(block);
                let mut embeds = Vec::new();
                if options.include_page_breaks {
                    for kind in leading_breaks {
                        embeds.push(context.plans[plan_index].width());
                        context.plans[plan_index].units.push(embed_unit(
                            kind,
                            JsonObject::new(),
                            &[],
                            1,
                        ));
                    }
                }
                let ParagraphUnits {
                    mut units,
                    unit_counts,
                    comment_marks,
                    raw_marks,
                    mut ppr,
                    omitted,
                    breaks,
                    opaque_sequences,
                } = paragraph_units(block, &context.styles, None, &context.source_json);
                if ppr.contains_key("numPr") && !ppr.contains_key("_originalRunBoundaries") {
                    let runs = units
                        .iter()
                        .map(|unit| {
                            json!({
                                "text": unit_story_text(unit),
                                "formatting": unit.direct_formatting.as_deref(),
                                "formatsRun": matches!(&unit.content, UnitContent::Text(_))
                                    || matches!(&unit.content, UnitContent::Embed { kind, .. } if kind == "noteRef")
                            })
                        })
                        .collect();
                    context
                        .source
                        .restyle_runs
                        .insert((story_id.clone(), block_id.clone()), runs);
                }
                context.opaque_sequences.extend(opaque_sequences);
                let base = context.plans[plan_index].width();
                let offsets: Vec<u32> = std::iter::once(0)
                    .chain(units.iter().scan(0, |width, unit| {
                        *width += unit_width(unit);
                        Some(*width)
                    }))
                    .collect();
                let end = offsets.last().copied().unwrap_or_default();
                for omission in omitted {
                    let at = offsets.get(omission.unit).copied().unwrap_or(end);
                    context.provenance.inline.push(InlineRecord {
                        pin: Pin::new(&story_id, base + at),
                        para_id: block_id.clone(),
                        in_control: omission.in_control,
                        control_offset: None,
                        content: InlineSource::Omitted {
                            element: omission.element,
                        },
                        witness: Witness::Invisible,
                    });
                }
                let source_para_id = string(field(Some(block), "paraId"))
                    .filter(|value| source && !value.is_empty())
                    .map(str::to_owned);
                if let Some(id) = &source_para_id {
                    ppr.insert(SOURCE_PARA_ID.to_owned(), Value::String(id.clone()));
                }
                if !source {
                    ppr.insert(PARA_ORIGIN.to_owned(), Value::String(SYNTHETIC.to_owned()));
                }
                ppr.insert("paraId".to_owned(), Value::String(block_id.clone()));
                context.paragraphs.push(SeededParagraph {
                    root: context.root.clone(),
                    key: block_id.clone(),
                    source_para_id,
                    ordinal: number(field(Some(block), SOURCE_ORDINAL))
                        .map(|ordinal| ordinal as u32),
                    source,
                });
                context.opaque_sequences.extend(spanned_sequence_names(
                    &units,
                    blocks,
                    block_index,
                    context.package_depth,
                ));
                bind_field_result_blocks(
                    &mut units,
                    &story_id,
                    blocks,
                    block_index,
                    cursor,
                    &mut result_table_ids,
                    context.package_depth,
                );
                bind_field_code_blocks(
                    &mut units,
                    &story_id,
                    blocks,
                    block_index,
                    cursor,
                    context.package_depth,
                );
                if story_id == "body" && source {
                    let retained = RETAINED_PARAGRAPH_PROPERTIES
                        .into_iter()
                        .filter_map(|key| {
                            let value = ppr.get(key).filter(|value| !value.is_null())?;
                            Some((key.to_owned(), any_from_value(value.clone()).ok()?))
                        })
                        .collect::<BTreeMap<_, _>>();
                    if !retained.is_empty() {
                        context
                            .source
                            .body_paragraph_properties
                            .insert(block_id.clone(), retained);
                    }
                    record_body_inline_slots(
                        &mut context.source,
                        &block_id,
                        block,
                        base,
                        &offsets,
                        &unit_counts,
                        &units,
                    );
                }
                let unit_base = context.plans[plan_index].units.len();
                context.plans[plan_index]
                    .comment_marks
                    .extend(comment_marks.into_iter().map(|mark| CommentMark {
                        unit: unit_base + mark.unit,
                        ..mark
                    }));
                context.plans[plan_index]
                    .raw_marks
                    .extend(raw_marks.into_iter().map(|mark| RawMark {
                        unit: unit_base + mark.unit,
                        ..mark
                    }));
                context.plans[plan_index].units.extend(units);
                context.plans[plan_index]
                    .units
                    .push(embed_unit("pilcrow", ppr, &[], 1));
                if options.include_page_breaks {
                    for kind in trailing_breaks {
                        embeds.push(context.plans[plan_index].width());
                        context.plans[plan_index].units.push(embed_unit(
                            kind,
                            JsonObject::new(),
                            &[],
                            1,
                        ));
                    }
                }
                let breaks: Option<Vec<FlowBreak>> = breaks
                    .into_iter()
                    .map(|found| {
                        Some(FlowBreak {
                            unit: (base + offsets.get(found.unit)?) as usize,
                            ..found
                        })
                    })
                    .collect();
                record_breaks(
                    context,
                    block,
                    &story_id,
                    &block_id,
                    breaks.unwrap_or_default(),
                    embeds,
                );
                last_kind = Some("paragraph");
            }
            "table" => {
                let current_table = position.table;
                context.provenance.tables.insert(
                    format!("{story_id}:t{current_table}"),
                    table_layout(block, &story_id, current_table),
                );
                let ProjectedTable {
                    mut attrs,
                    mut rows,
                } = project_table(
                    block,
                    &context.styles,
                    context.theme.as_ref(),
                    context.compatibility_mode,
                );
                let payload_rows = rows
                    .iter_mut()
                    .enumerate()
                    .map(|(row_index, row)| {
                        let cells = row
                            .cells
                            .iter_mut()
                            .enumerate()
                            .map(|(cell_index, cell)| {
                                Value::Object(Map::from_iter([
                                    (
                                        "tcPr".to_owned(),
                                        Value::Object(
                                            std::mem::take(&mut cell.attrs).into_iter().collect(),
                                        ),
                                    ),
                                    (
                                        "story".to_owned(),
                                        Value::String(table_cell_story_id(
                                            &story_id,
                                            current_table,
                                            row_index,
                                            cell_index,
                                        )),
                                    ),
                                ]))
                            })
                            .collect();
                        Value::Object(Map::from_iter([
                            (
                                "trPr".to_owned(),
                                Value::Object(std::mem::take(&mut row.attrs).into_iter().collect()),
                            ),
                            ("cells".to_owned(), Value::Array(cells)),
                        ]))
                    })
                    .collect();
                let mut grid = match attrs.remove("columnWidths") {
                    Some(Value::Array(grid)) => grid,
                    _ => Vec::new(),
                };
                let tbl_pr = structural_attrs(attrs, &[]);
                grid.iter_mut().for_each(drop_nulls_in_place);
                let mut payload = JsonObject::from([
                    (
                        "tblPr".to_owned(),
                        Value::Object(tbl_pr.into_iter().collect()),
                    ),
                    ("grid".to_owned(), Value::Array(grid)),
                    ("rows".to_owned(), Value::Array(payload_rows)),
                ]);
                payload.values_mut().for_each(drop_nulls_in_place);
                if let Some(id) = result_table_ids.remove(&block_index) {
                    payload.insert("blockId".to_owned(), Value::String(id));
                }
                context.plans[plan_index]
                    .units
                    .push(embed_unit("table", payload, &[], 1));
                let previous_table_state = context.styles.set_table_paragraph_formatting(None);
                let previous_run_state = context.styles.set_table_run_formatting(None);
                let sources = source_cells(block);
                for (row_index, row) in rows.into_iter().enumerate() {
                    for (cell_index, cell) in row.cells.into_iter().enumerate() {
                        context
                            .styles
                            .set_table_paragraph_formatting(cell.paragraph_formatting);
                        context.styles.set_table_run_formatting(cell.run_formatting);
                        let source_cell = sources
                            .get(row_index)
                            .and_then(|cells| cells.get(cell_index))
                            .copied();
                        if let (Some(steps), Some(source_cell)) =
                            (context.locators.get(&story_id), source_cell)
                        {
                            let mut steps = steps.clone();
                            steps.extend([
                                Step::Block(block_index),
                                Step::Row(row_index),
                                Step::Cell(source_cell),
                            ]);
                            context.locators.insert(
                                table_cell_story_id(
                                    &story_id,
                                    current_table,
                                    row_index,
                                    cell_index,
                                ),
                                steps,
                            );
                        }
                        visit_story(
                            context,
                            table_cell_story_id(&story_id, current_table, row_index, cell_index),
                            &cell.content,
                            StoryOptions {
                                include_page_breaks: false,
                                append_body_tail: false,
                                seed_comments: options.seed_comments,
                            },
                        );
                    }
                }
                context
                    .styles
                    .restore_table_paragraph_formatting(previous_table_state);
                context.styles.set_table_run_formatting(previous_run_state);
                last_kind = Some("table");
            }
            _ => {
                let child_story = block_id;
                let mut properties = sdt_properties_attrs(
                    field(Some(block), "properties").unwrap_or(&Value::Null),
                    &context.source_json,
                );
                properties.insert("story".to_owned(), Value::String(child_story.clone()));
                context.plans[plan_index]
                    .units
                    .push(embed_unit("blockSdt", properties, &[], 1));
                if let Some(steps) = context.locators.get(&story_id) {
                    let mut steps = steps.clone();
                    steps.extend([Step::Block(block_index), Step::Content]);
                    context.locators.insert(child_story.clone(), steps);
                }
                visit_story(
                    context,
                    child_story,
                    array(field(Some(block), "content")),
                    StoryOptions {
                        include_page_breaks: options.include_page_breaks,
                        append_body_tail: false,
                        seed_comments: options.seed_comments,
                    },
                );
                last_kind = Some("blockSdt");
            }
        }
    }
    if block_order
        .iter()
        .any(|block| matches!(block, SourceBlock::Raw | SourceBlock::Bookmark))
    {
        context.source.blocks.insert(story_id.clone(), block_order);
        context
            .provenance
            .block_order
            .insert(story_id.clone(), source_order);
    }

    if options.append_body_tail && matches!(last_kind, Some("table" | "blockSdt")) {
        context
            .provenance
            .paragraph_sources
            .entry(story_id.clone())
            .or_default()
            .push(None);
        let key = format!("{story_id}:p{}", cursor.paragraph);
        context.plans[plan_index].units.push(embed_unit(
            "pilcrow",
            map_from_value(json!({
                "hangingIndent": false,
                "paraId": key,
                (PARA_ORIGIN): SYNTHETIC
            })),
            &[],
            1,
        ));
        context.paragraphs.push(SeededParagraph {
            root: context.root.clone(),
            key,
            source_para_id: None,
            ordinal: None,
            source: false,
        });
    }
    if SEED_COMMENTS && options.seed_comments {
        add_comment_coverage(&mut context.plans[plan_index]);
    }
}

fn record_body_inline_slots(
    source: &mut SourceStructure,
    paragraph: &str,
    block: &Value,
    base: u32,
    offsets: &[u32],
    counts: &[usize],
    units: &[InlineUnit],
) {
    let mut slots = BTreeMap::new();
    let mut start = 0;
    for (node, (content, &count)) in array(field(Some(block), "content"))
        .iter()
        .zip(counts)
        .enumerate()
    {
        match string(field(Some(content), "type")) {
            Some("run") => {
                let mut offset = base + offsets[start];
                let mut unit = start;
                for (child, item) in array(field(Some(content), "content")).iter().enumerate() {
                    let width = run_content_width(item);
                    if width == 1
                        && matches!(
                            string(field(Some(item), "type")),
                            Some("tab" | "break" | "footnoteRef" | "endnoteRef")
                        )
                        && let Some(unit) = units.get(unit)
                        && let Ok(attributes) = payload(unit.attrs.clone())
                    {
                        slots.insert(
                            offset,
                            BodyInlineSlot {
                                node,
                                run_item: Some(child),
                                field_payload: None,
                                attributes: attributes.into_iter().collect(),
                            },
                        );
                    }
                    offset += width;
                    unit += run_content_unit_count(item);
                }
            }
            Some("simpleField" | "complexField") if count > 0 => {
                let owner = start + count - 1;
                if let UnitContent::Embed {
                    kind,
                    payload: values,
                } = &units[owner].content
                    && kind == "field"
                    && let Ok(values) = payload(values.clone())
                    && let Ok(attributes) = payload(units[owner].attrs.clone())
                {
                    slots.insert(
                        base + offsets[owner],
                        BodyInlineSlot {
                            node,
                            run_item: None,
                            field_payload: Some(values.into_iter().collect()),
                            attributes: attributes.into_iter().collect(),
                        },
                    );
                }
            }
            _ => {}
        }
        start += count;
    }
    if !slots.is_empty() {
        source.body_inline_slots.insert(paragraph.to_owned(), slots);
    }
}

fn collect_font_entry(key: &str, value: &Value, fonts: &mut BTreeSet<String>) {
    if matches!(
        key,
        "fontFamily" | "listMarkerFontFamily" | "markerFontFamily"
    ) {
        match value {
            Value::String(name) if !name.trim().is_empty() => {
                fonts.insert(name.trim().to_owned());
            }
            Value::Object(slots) => {
                for key in ["ascii", "hAnsi", "eastAsia", "cs"] {
                    if let Some(name) = slots
                        .get(key)
                        .and_then(Value::as_str)
                        .filter(|name| !name.trim().is_empty())
                    {
                        fonts.insert(name.trim().to_owned());
                    }
                }
            }
            _ => {}
        }
    }
}

fn collect_fonts_from_value(value: &Value, fonts: &mut BTreeSet<String>) {
    match value {
        Value::Array(values) => {
            for value in values {
                collect_fonts_from_value(value, fonts);
            }
        }
        Value::Object(values) => {
            for (key, value) in values {
                collect_font_entry(key, value, fonts);
                collect_fonts_from_value(value, fonts);
            }
        }
        _ => {}
    }
}

fn collect_font_table_fonts(envelope: &crate::docx_parse::S9WireEnvelope, fonts: &mut BTreeSet<String>) {
    for font in &envelope.document.package.font_table.fonts {
        if !font.name.trim().is_empty() {
            fonts.insert(font.name.trim().to_owned());
        }
        if let Some(name) = font
            .alt_name
            .as_deref()
            .filter(|name| !name.trim().is_empty())
        {
            fonts.insert(name.trim().to_owned());
        }
    }
}

fn units_to_raw_ops(
    units: Vec<InlineUnit>,
    referenced_fonts: &mut BTreeSet<String>,
    mut script_fonts: Option<&mut ScriptFontUse>,
    shared: &mut SeedAttrs,
) -> Result<Vec<RawOp>, String> {
    let mut ops = vec![RawOp::Delete { index: 0, len: 1 }];
    let mut index = 0u32;
    let mut text = String::new();
    let mut attrs = JsonObject::new();
    let flush = |ops: &mut Vec<RawOp>,
                 index: &mut u32,
                 text: &mut String,
                 attrs: &mut JsonObject,
                 shared: &mut SeedAttrs|
     -> Result<(), String> {
        if text.is_empty() {
            return Ok(());
        }
        let inserted = std::mem::take(text);
        let len = utf16_len(&inserted);
        ops.push(RawOp::Insert {
            index: *index,
            text: inserted,
            attrs: shared.attrs(std::mem::take(attrs))?,
        });
        *index += len;
        Ok(())
    };
    for unit in units {
        exav_office_base::ooxml_opc::progress::tick();
        if let Some(script_fonts) = script_fonts.as_deref_mut() {
            match &unit.content {
                UnitContent::Text(value) => script_fonts.text(value, &unit.attrs),
                UnitContent::Embed { payload, .. } => script_fonts.embed(payload, &unit.attrs),
            }
        }
        for (key, value) in &unit.attrs {
            collect_font_entry(key, value, referenced_fonts);
            collect_fonts_from_value(value, referenced_fonts);
        }
        if let UnitContent::Embed { payload, .. } = &unit.content {
            for (key, value) in payload {
                collect_font_entry(key, value, referenced_fonts);
                collect_fonts_from_value(value, referenced_fonts);
            }
        }
        match unit.content {
            UnitContent::Text(value) => {
                if text.is_empty() {
                    attrs = unit.attrs;
                } else if unit.attrs != attrs {
                    flush(&mut ops, &mut index, &mut text, &mut attrs, shared)?;
                    attrs = unit.attrs;
                }
                text.push_str(&value);
            }
            UnitContent::Embed {
                kind,
                payload: values,
            } => {
                flush(&mut ops, &mut index, &mut text, &mut attrs, shared)?;
                ops.push(RawOp::InsertEmbed {
                    index,
                    kind,
                    payload: shared.payload(values)?,
                    attrs: shared.attrs(unit.attrs)?,
                });
                index += 1;
            }
        }
    }
    flush(&mut ops, &mut index, &mut text, &mut attrs, shared)?;
    Ok(ops)
}

fn seed_plan_sharing(
    plan: StoryPlan,
    script_fonts: Option<&mut ScriptFontUse>,
    shared: &mut SeedAttrs,
) -> Result<(String, Vec<RawOp>, BTreeSet<String>), String> {
    let StoryPlan {
        story_id,
        units,
        raw_marks,
        comment_coverage,
        ..
    } = plan;
    let mut marks = Vec::with_capacity(raw_marks.len());
    let (mut offset, mut measured) = (0u32, 0usize);
    for (ordinal, mark) in raw_marks.into_iter().enumerate() {
        while measured < mark.unit.min(units.len()) {
            offset += unit_width(&units[measured]);
            measured += 1;
        }
        marks.push(RawOp::SetRawMark {
            id: format!("{story_id}#{ordinal}"),
            at: offset,
            assoc: mark.assoc,
            ordinal: ordinal as u32,
            xml: mark.xml,
        });
    }
    let mut referenced_fonts = BTreeSet::new();
    let mut ops = units_to_raw_ops(units, &mut referenced_fonts, script_fonts, shared)?;
    if !comment_coverage.is_empty() {
        ops.extend(
            comment_coverage
                .into_iter()
                .map(|(id, ranges)| RawOp::SetComment {
                    id,
                    ranges,
                    author: String::new(),
                    date: String::new(),
                    body: Any::Null,
                }),
        );
    }
    ops.extend(marks);
    Ok((story_id, ops, referenced_fonts))
}

fn entry_parts(entry: &Value) -> Option<(&str, &Value)> {
    let entry = entry.as_array()?;
    Some((entry.first()?.as_str()?, entry.get(1)?))
}

/// The SHA-256 of a whole package, hex encoded: the seed of its generated
/// IDs and the identity of its source index.
pub(crate) fn package_digest(bytes: &[u8]) -> String {
    use exav_office_base::shim::sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}

pub(crate) fn parse_docx_package_with_depth(
    bytes: PackageBytes,
    digest: String,
    limits: &crate::docx_parse::ParseLimits,
) -> Result<
    (
        crate::docx_parse::S9WireEnvelope,
        Vec<(String, Vec<u8>)>,
        crate::docx_parse::media::MediaTable,
        usize,
    ),
    crate::docx_parse::ParseError,
> {
    crate::docx_parse::s9::parse_docx_s9_wire_with_media_and_depth(
        bytes,
        crate::docx_parse::S9ParseOptions {
            source_ordinals: true,
            determinism_seed: Some(digest),
            ..crate::docx_parse::S9ParseOptions::default()
        },
        limits,
    )
}

type SourceRoot = (String, SourceStoryKind, Option<String>);

/// One package lowered into story plans, with what its identity index and structured reads
/// need.
struct LoweredDocx {
    context: LoweringContext,
    shape_styles: Option<StyleResolver>,
    referenced_fonts: BTreeSet<String>,
    /// `None` for a seed whose caller does not report unused script fonts.
    script_fonts: Option<ScriptFontUse>,
    roots: Vec<SourceRoot>,
    relationships: Vec<(String, crate::docx_parse::Relationship)>,
    read: ReadSource,
    preview_shape_sources: Option<crate::docx_edit::bridge::GroupPictureSources>,
}

/// Lowers `envelope`, resolving source provenance against `parts` when the package's parts are
/// at hand.
fn lower_docx(
    envelope: crate::docx_parse::S9WireEnvelope,
    parts: Option<&SourceParts>,
    depth: usize,
) -> Result<LoweredDocx, String> {
    lower_docx_with(envelope, parts, true, depth)
}

/// [`lower_docx`], without the retained source JSON that only seeded payloads carry when
/// `payloads` is `false`.
fn resolve_seed_font_names(value: &mut Value, theme: &crate::docx_parse::Theme) {
    let untouched = untouched_field_run(value);
    match value {
        Value::Array(values) => {
            for value in values {
                resolve_seed_font_names(value, theme);
            }
        }
        Value::Object(values) => {
            if let Some(fonts) = values.get_mut("fontFamily").and_then(Value::as_object_mut) {
                for (explicit, reference) in [
                    ("ascii", "asciiTheme"),
                    ("hAnsi", "hAnsiTheme"),
                    ("eastAsia", "eastAsiaTheme"),
                    ("cs", "csTheme"),
                ] {
                    if fonts
                        .get(explicit)
                        .and_then(Value::as_str)
                        .is_none_or(str::is_empty)
                        && let Some(reference) = fonts.get(reference).and_then(Value::as_str)
                    {
                        let name = crate::docx_parse::resolve_theme_font_ref(Some(theme), reference);
                        fonts.insert(explicit.to_owned(), Value::String(name));
                    }
                }
            }
            for value in values.values_mut() {
                resolve_seed_font_names(value, theme);
            }
        }
        _ => {}
    }
    if untouched && let Some(digest) = kept_run_digest(value) {
        value["sourceRunDigest"] = Value::String(digest);
    }
}

/// The digest of `value` when it is a complex field that carries the run it was read from.
fn kept_run_digest(value: &Value) -> Option<String> {
    if string(field(Some(value), "type")) != Some("complexField")
        || field(Some(value), "sourceRunXml").is_none()
    {
        return None;
    }
    let complex: crate::docx_parse::ComplexField = serde_json::from_value(value.clone()).ok()?;
    Some(crate::docx_parse::field_run_digest(&complex))
}

/// Whether `value` is a complex field that still digests to the digest it was read with.
fn untouched_field_run(value: &Value) -> bool {
    let stored = string(field(Some(value), "sourceRunDigest"));
    stored.is_some() && kept_run_digest(value).as_deref() == stored
}

/// Whether `value` is a complex field object that carries a source run digest.
fn ordered_field_run(value: &OrderedValue) -> bool {
    let OrderedValue::Object(entries) = value else {
        return false;
    };
    let kind = entries.iter().find(|(key, _)| key == "type");
    matches!(kind, Some((_, OrderedValue::String(name))) if name == "complexField")
        && entries.iter().any(|(key, _)| key == "sourceRunDigest")
}

fn resolve_seed_ordered_fonts(value: &mut OrderedValue, theme: &crate::docx_parse::Theme) {
    let untouched = ordered_field_run(value) && untouched_field_run(&value.value());
    match value {
        OrderedValue::Array(values) => {
            for value in values {
                resolve_seed_ordered_fonts(value, theme);
            }
        }
        OrderedValue::Object(values) => {
            for (key, value) in values {
                if key == "fontFamily" && matches!(value, OrderedValue::Object(_)) {
                    let mut wrapper = json!({ "fontFamily": value.value() });
                    resolve_seed_font_names(&mut wrapper, theme);
                    *value = serde_json::from_value(wrapper["fontFamily"].take())
                        .expect("font family remains valid JSON");
                    if let OrderedValue::Object(fonts) = value {
                        let order = [
                            "ascii",
                            "hAnsi",
                            "eastAsia",
                            "cs",
                            "asciiTheme",
                            "hAnsiTheme",
                            "eastAsiaTheme",
                            "csTheme",
                            "hint",
                        ];
                        fonts.sort_by_key(|(key, _)| {
                            order
                                .iter()
                                .position(|name| *name == key.as_str())
                                .unwrap_or(order.len())
                        });
                    }
                } else {
                    resolve_seed_ordered_fonts(value, theme);
                }
            }
        }
        _ => {}
    }
    if untouched
        && let Some(digest) = kept_run_digest(&value.value())
        && let OrderedValue::Object(entries) = value
        && let Some((_, stored)) = entries.iter_mut().find(|(key, _)| key == "sourceRunDigest")
    {
        *stored = OrderedValue::String(digest);
    }
}

fn lower_docx_with(
    mut envelope: crate::docx_parse::S9WireEnvelope,
    parts: Option<&SourceParts>,
    payloads: bool,
    depth: usize,
) -> Result<LoweredDocx, String> {
    envelope.document.package.media_entries.clear();
    let relationships = envelope.document.package.relationship_entries.clone();
    let mut referenced_fonts = BTreeSet::new();
    collect_font_table_fonts(&envelope, &mut referenced_fonts);
    let mut script_fonts = ScriptFontUse::new(depth);
    script_fonts.font_table(&envelope.document.package.font_table.fonts);
    let mut parsed = serde_json::to_value(&envelope.document).map_err(|error| error.to_string())?;
    resolve_seed_font_names(&mut parsed, &envelope.document.package.theme);
    let opaque_total = opaque_xml_bytes(&parsed);
    if opaque_total > OPAQUE_SEED_BUDGET_BYTES
        && !exav_office_base::shim::guard::memory(4 * opaque_total)
    {
        return Err(opaque_seed_budget_exceeded(opaque_total));
    }
    collect_fonts_from_value(&parsed, &mut referenced_fonts);
    let source_json = if payloads && needs_source_json(&parsed) {
        let serialized =
            serde_json::to_string(&envelope.document).map_err(|error| error.to_string())?;
        let mut ordered: OrderedValue = crate::docx_parse::json::reparse_scanned_model(&serialized, depth)
            .map_err(|error| error.to_string())?;
        resolve_seed_ordered_fonts(&mut ordered, &envelope.document.package.theme);
        let mut values = BTreeMap::new();
        ordered.collect_source_json(&mut values);
        values
    } else {
        BTreeMap::new()
    };
    drop(envelope);
    let package =
        field(Some(&parsed), "package").ok_or_else(|| "parsed DOCX has no package".to_owned())?;
    let mut read = read_source(package, &parsed, parts);
    let (mut context, roots) = lower_package(package, source_json, depth);
    let shape_styles = crate::docx_edit::shape_styles::for_package(package, &context.styles);
    drop(parsed);
    read.provenance = std::mem::take(&mut context.provenance);
    read.seeded_comments = seeded_comments(&context.plans);
    if let Some(parts) = parts {
        let comment_raw = comment_raw_sources(&context.styles, &read, depth);
        let represented = represented_controls(&context.plans, &read);
        read.resolve_sources(parts, comment_raw, &represented);
    }
    Ok(LoweredDocx {
        context,
        shape_styles,
        referenced_fonts,
        script_fonts: Some(script_fonts),
        roots,
        relationships,
        read,
        preview_shape_sources: None,
    })
}

/// The fonts a seeded document references, and those of them it names only
/// for East Asian or complex-script text it does not contain.
pub(crate) struct SeededFonts {
    pub(crate) referenced: Vec<String>,
    #[cfg_attr(not(any()), allow(dead_code))]
    pub(crate) unused_script: Vec<String>,
}

/// How seeding writes the images of a package parsed against a media table.
pub(crate) enum SeedMedia<'a> {
    /// As parsed: `media:{n}` tokens, which only a reader holding the
    /// package resolves.
    AsParsed,
    /// As their parts' `data:` URLs, which every replica reads; with
    /// `layout_tokens`, layout still carries the tokens.
    DataUrls {
        table: &'a crate::docx_parse::media::MediaTable,
        layout_tokens: bool,
    },
}

/// Seeds every lowered story into `document` and retains the package context, with the identity
/// index when there is one.
fn seed_lowered(
    document: &EditingDoc,
    lowered: LoweredDocx,
    index: Option<SourceIndex>,
    media: SeedMedia<'_>,
    seed_shape_styles: bool,
) -> Result<SeededFonts, String> {
    let LoweredDocx {
        context,
        shape_styles,
        mut referenced_fonts,
        mut script_fonts,
        mut read,
        preview_shape_sources,
        ..
    } = lowered;
    let scan_sequences = context.opaque_sequences.is_empty() && {
        let txn = document.yrs_doc().transact();
        let stories = txn
            .get_map(crate::docx_edit::STORIES)
            .expect("stories root is declared by EditingDoc::new");
        crate::docx_edit::live_stories(&stories, &txn).next().is_none()
            && txn
                .get_map(crate::docx_edit::identity::SESSION)
                .expect("session root is declared by EditingDoc::new")
                .get(&txn, OPAQUE_SEQUENCES)
                .is_none()
    };
    document
        .create_empty_stories(
            &context
                .plans
                .iter()
                .map(|plan| plan.story_id.clone())
                .collect::<Vec<_>>(),
        )
        .map_err(|error| error.to_string())?;
    let mut batches = Vec::with_capacity(context.plans.len());
    let mut deletes = Vec::with_capacity(context.plans.len());
    let mut shared = SeedAttrs::for_seed();
    for plan in context.plans {
        let (story_id, mut ops, fonts) =
            seed_plan_sharing(plan, script_fonts.as_mut(), &mut shared)?;
        deletes.push((story_id.clone(), vec![ops.remove(0)]));
        batches.push((story_id, ops));
        referenced_fonts.extend(fonts);
    }
    let sources = match media {
        SeedMedia::AsParsed => crate::docx_edit::media::MediaSources::default(),
        SeedMedia::DataUrls {
            table,
            layout_tokens,
        } => crate::docx_edit::media::write_data_urls(
            batches.iter_mut().flat_map(|(_, ops)| ops.iter_mut()),
            table,
            layout_tokens,
        )?,
    };
    let seeded = scan_sequences
        .then(|| {
            seeded_sequence_fields(
                batches.iter().flat_map(|(_, ops)| ops),
                context.package_depth,
            )
        })
        .flatten();
    let ctx = EditCtx::local(String::new(), String::new());
    document
        .apply_raw_story_batches(deletes, &ctx)
        .map_err(|error| error.to_string())?;
    if let Some(styles) = shape_styles.as_ref().filter(|_| seed_shape_styles) {
        crate::docx_edit::shape_styles::seed(document, styles);
    }
    let ranges = document
        .apply_raw_seed_batches(batches, &ctx)
        .map_err(|error| error.to_string())?;
    document.package_depth.set(context.package_depth);
    seed_opaque_sequences(document, &context.opaque_sequences, seeded);
    document.set_media_sources(sources);
    read.pin(document, &ranges);
    let mut structure = context.source;
    {
        let txn = document.yrs_doc().transact();
        structure.seeded_content = ranges
            .into_iter()
            .filter_map(|(story, range)| {
                let text = crate::docx_edit::story_ref(&txn, &story).ok()?;
                match AsRef::<exav_office_base::shim::yrs::branch::Branch>::as_ref(&text).id() {
                    BranchID::Nested(id) if id.client == range.client && id.clock < range.clock => {
                        Some((story, (range.clock, range.len)))
                    }
                    _ => None,
                }
            })
            .collect();
        if let Some(marks) = txn.get_map(crate::docx_edit::RAW_INLINES) {
            structure.raw_marks = marks
                .iter(&txn)
                .filter_map(|(id, value)| match value {
                    Out::Any(value) => Some((id.to_owned(), value)),
                    _ => None,
                })
                .collect();
        }
    }
    read.comment_writes = CommentWrites::watch(document);
    if let Some(index) = index {
        document.retain_source(SourcePackage::Ready(Arc::new(index)));
    }
    document.install_source(
        SourceMetadata {
            styles: context.styles,
            structure,
            read,
            peer_patch_table_styles: OnceLock::new(),
            patch_paragraph_styles: OnceLock::new(),
            preview_shape_sources,
        },
        0,
    );
    if let Some(source) = document.source_metadata()
        && !source.read().ambiguous_safety.is_empty()
    {
        let txn = document.yrs_doc().transact();
        if let Ok(inventory) = crate::docx_edit::content_controls::Inventory::build(document, &txn) {
            let _ = source
                .read()
                .embed_safety
                .set(inventory.occurrence_safety(source.read()));
        }
    }
    Ok(SeededFonts {
        unused_script: script_fonts
            .map(|scan| scan.unused(&referenced_fonts))
            .unwrap_or_default(),
        referenced: referenced_fonts.into_iter().collect(),
    })
}

/// Where the raw XML blocks of every source comment body sit in the comments part, as lowering
/// the body into a story of its own records them.
fn comment_raw_sources(styles: &StyleResolver, read: &ReadSource, depth: usize) -> Vec<RawSource> {
    let mut context = scratch_context(styles.clone(), depth);
    for comment in &read.comments {
        let story = format!("comment:{}", comment.id);
        context
            .locators
            .insert(story.clone(), vec![Step::Comment(comment.id.clone())]);
        visit_story(&mut context, story, &comment.body, scratch_options());
    }
    context.provenance.raw_sources
}

fn scratch_context(styles: StyleResolver, depth: usize) -> LoweringContext {
    LoweringContext {
        package_depth: depth,
        styles,
        theme: None,
        source_json: Arc::new(BTreeMap::new()),
        plans: Vec::new(),
        compatibility_mode: 12,
        root: String::new(),
        paragraphs: Vec::new(),
        opaque_sequences: Vec::new(),
        source: SourceStructure::default(),
        provenance: Provenance::default(),
        locators: HashMap::new(),
    }
}

fn scratch_options() -> StoryOptions {
    StoryOptions {
        include_page_breaks: false,
        append_body_tail: false,
        seed_comments: false,
    }
}

/// How many controls with each captured `w:sdtPr` seeding represents in each source part:
/// control embeds, the controls nested in them and block controls. A header or footer part that
/// several relationships reference counts once; every other story, each note included, counts.
fn represented_controls(plans: &[StoryPlan], read: &ReadSource) -> Represented {
    fn count(raw: Option<&Value>, part: &str, represented: &mut Represented) {
        let key = safety_key(string(raw));
        *represented.entry((part.to_owned(), key)).or_default() += 1;
    }
    fn nested(content: Option<&Value>, part: &str, represented: &mut Represented) {
        for item in array(content) {
            if string(field(Some(item), "kind")) == Some("sdt") {
                let payload = field(Some(item), "payload");
                count(field(payload, "rawPropertiesXml"), part, represented);
                nested(field(payload, "content"), part, represented);
            }
        }
    }
    let mut readers: HashMap<String, &str> = HashMap::new();
    let mut represented = Represented::new();
    for plan in plans {
        let root = story_root(&plan.story_id);
        let Some(part) = read.story_part(root) else {
            continue;
        };
        let alias = read
            .story(root)
            .is_some_and(|story| matches!(story.kind, StoryKind::Header | StoryKind::Footer));
        if alias && *readers.entry(part.clone()).or_insert(root) != root {
            continue;
        }
        for unit in &plan.units {
            let UnitContent::Embed { kind, payload } = &unit.content else {
                continue;
            };
            if matches!(kind.as_str(), "sdt" | "blockSdt") {
                count(payload.get("rawPropertiesXml"), &part, &mut represented);
                nested(payload.get("content"), &part, &mut represented);
            }
        }
    }
    represented
}

fn read_source(package: &Value, parsed: &Value, parts: Option<&SourceParts>) -> ReadSource {
    let document = parts.map_or(crate::docx_edit::structured::source::DOCUMENT_PART, |parts| {
        parts.document.as_str()
    });
    ReadSource::from_package(package, document, warnings(parsed))
}

fn seeded_comments(plans: &[StoryPlan]) -> HashSet<String> {
    plans
        .iter()
        .flat_map(|plan| plan.comment_coverage.iter().map(|(id, _)| id.clone()))
        .collect()
}

fn warnings(parsed: &Value) -> Vec<String> {
    array(field(Some(parsed), "warnings"))
        .iter()
        .filter_map(|warning| warning.as_str().map(str::to_owned))
        .collect()
}

/// Lowers each `(story, blocks)` into `doc` as its own story with `source`'s styles, for content
/// the session does not hold, such as comment bodies and field results. Returns what lowering
/// left out, pinned to `doc`.
pub(crate) fn seed_blocks(
    doc: &EditingDoc,
    source: Option<&SourceMetadata>,
    stories: &[(String, &[Value])],
) -> Result<Provenance, String> {
    let mut context = scratch_context(
        source
            .map(|source| source.styles.clone())
            .unwrap_or_default(),
        doc.package_depth.get(),
    );
    for (story, blocks) in stories {
        visit_story(&mut context, story.clone(), blocks, scratch_options());
    }
    doc.create_empty_stories(
        &context
            .plans
            .iter()
            .map(|plan| plan.story_id.clone())
            .collect::<Vec<_>>(),
    )
    .map_err(|error| error.to_string())?;
    let mut provenance = std::mem::take(&mut context.provenance);
    let mut batches = Vec::with_capacity(context.plans.len());
    let mut shared = SeedAttrs::for_seed();
    for plan in context.plans {
        let (story_id, ops, _) = seed_plan_sharing(plan, None, &mut shared)?;
        batches.push((story_id, ops));
    }
    let ranges = doc
        .apply_raw_seed_batches(batches, &EditCtx::local(String::new(), String::new()))
        .map_err(|error| error.to_string())?;
    provenance.pin(doc, &ranges);
    Ok(provenance)
}

fn lower_package(
    package: &Value,
    source_json: BTreeMap<String, String>,
    depth: usize,
) -> (LoweringContext, Vec<SourceRoot>) {
    let compatibility_mode = compatibility_mode_from_package(Some(package));
    let mut context = LoweringContext {
        package_depth: depth,
        styles: StyleResolver::new(field(Some(package), "styles")),
        theme: field(Some(package), "theme").cloned(),
        source_json: Arc::new(source_json),
        plans: Vec::new(),
        compatibility_mode,
        root: "body".to_owned(),
        paragraphs: Vec::new(),
        opaque_sequences: Vec::new(),
        source: SourceStructure::default(),
        provenance: Provenance::default(),
        locators: HashMap::from([("body".to_owned(), vec![Step::Body])]),
    };
    let mut roots = vec![("body".to_owned(), SourceStoryKind::Body, None)];
    visit_story(
        &mut context,
        "body".to_owned(),
        array(field(field(Some(package), "document"), "content")),
        StoryOptions {
            include_page_breaks: true,
            append_body_tail: true,
            seed_comments: true,
        },
    );
    let mut seeded = HashSet::new();
    for (key, kind) in [
        ("headerEntries", SourceStoryKind::Header),
        ("footerEntries", SourceStoryKind::Footer),
    ] {
        for entry in array(field(Some(package), key)) {
            let Some((relationship_id, part)) = entry_parts(entry) else {
                continue;
            };
            let story_id = format!("hf:{relationship_id}");
            if !seeded.insert(story_id.clone()) {
                continue;
            }
            context.root = story_id.clone();
            context.locators.insert(story_id.clone(), Vec::new());
            roots.push((story_id.clone(), kind, Some(relationship_id.to_owned())));
            visit_story(
                &mut context,
                story_id,
                array(field(Some(part), "content")),
                StoryOptions {
                    include_page_breaks: false,
                    append_body_tail: false,
                    seed_comments: true,
                },
            );
        }
    }
    for (key, prefix, element, kind) in [
        ("footnotes", "fn", "footnote", SourceStoryKind::Footnote),
        ("endnotes", "en", "endnote", SourceStoryKind::Endnote),
    ] {
        for note in array(field(Some(package), key)) {
            let Some(id) = field(Some(note), "id") else {
                continue;
            };
            let story_id = format!("{prefix}:{}", js_string(id));
            context.root = story_id.clone();
            context
                .locators
                .insert(story_id.clone(), vec![Step::Note(element, js_string(id))]);
            roots.push((story_id.clone(), kind, Some(js_string(id))));
            visit_story(
                &mut context,
                story_id,
                array(field(Some(note), "content")),
                StoryOptions {
                    include_page_breaks: false,
                    append_body_tail: false,
                    seed_comments: true,
                },
            );
        }
    }
    (context, roots)
}

const COMMENT_COMPANIONS: [&str; 2] = ["word/commentsExtended.xml", "word/commentsIds.xml"];

/// What the identity index reads from every part of a package, before its parts narrow to the
/// stories: every paragraph ID an XML part uses, and the IDs the comment companion parts
/// reference.
struct PackageIds {
    occupied: BTreeSet<u32>,
    comment_references: BTreeSet<u32>,
}

impl PackageIds {
    fn scan(parts: &[(String, Vec<u8>)]) -> Self {
        Self {
            occupied: crate::docx_parse::paragraph_identity::package_paragraph_ids(parts),
            comment_references: COMMENT_COMPANIONS
                .iter()
                .filter_map(|path| {
                    parts
                        .iter()
                        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(path))
                })
                .flat_map(|(_, xml)| crate::docx_parse::paragraph_identity::paragraph_id_attributes(xml))
                .collect(),
        }
    }
}

/// Indexes the package's paragraph identities: every story part with the
/// root stories seeded from it, and the IDs `ids` read from the whole package.
fn build_source_index(
    bytes: PackageBytes,
    digest: String,
    parts: &SourceParts,
    ids: PackageIds,
    roots: Vec<SourceRoot>,
    relationships: &[(String, crate::docx_parse::Relationship)],
    paragraphs: Vec<SeededParagraph>,
) -> SourceIndex {
    use crate::docx_edit::structured::source::{COMMENTS_PART, ENDNOTES_PART, FOOTNOTES_PART};
    let document_path = &parts.document;
    let find = |path: &str| {
        parts
            .parts
            .iter()
            .find(|(candidate, _)| candidate.eq_ignore_ascii_case(path))
    };
    let mut inputs: Vec<SourcePartInput> = Vec::new();
    let mut add = |path: &str, kind: SourceStoryKind, root: Option<(String, Option<String>)>| {
        let Some((path, xml)) = find(path) else {
            return;
        };
        if let Some(input) = inputs.iter_mut().find(|input| input.path == *path) {
            input.roots.extend(root);
            return;
        }
        let Ok(xml) = std::str::from_utf8(xml) else {
            return;
        };
        inputs.push(SourcePartInput {
            path: path.clone(),
            kind,
            xml: xml.to_owned(),
            roots: root.into_iter().collect(),
        });
    };
    for (story_id, source) in source_story_roots(roots, document_path, relationships) {
        add(
            &source.part_uri,
            source.kind,
            Some((story_id, source.item_id)),
        );
    }
    add(FOOTNOTES_PART, SourceStoryKind::Footnote, None);
    add(ENDNOTES_PART, SourceStoryKind::Endnote, None);
    add(COMMENTS_PART, SourceStoryKind::Comment, None);
    SourceIndex::new(
        digest,
        bytes,
        ids.occupied,
        inputs,
        ids.comment_references,
        paragraphs,
    )
}

fn source_story_roots<'a>(
    roots: Vec<SourceRoot>,
    document_path: &'a str,
    relationships: &'a [(String, crate::docx_parse::Relationship)],
) -> impl Iterator<Item = (String, SourceStory)> + 'a {
    use crate::docx_edit::structured::source::{COMMENTS_PART, ENDNOTES_PART, FOOTNOTES_PART};

    roots.into_iter().filter_map(move |(story_id, kind, item)| {
        let part_uri = match kind {
            SourceStoryKind::Body => Some(document_path.to_owned()),
            SourceStoryKind::Footnote => Some(FOOTNOTES_PART.to_owned()),
            SourceStoryKind::Endnote => Some(ENDNOTES_PART.to_owned()),
            SourceStoryKind::Comment => Some(COMMENTS_PART.to_owned()),
            SourceStoryKind::Header | SourceStoryKind::Footer => relationships
                .iter()
                .find(|(id, _)| Some(id) == item.as_ref())
                .and_then(|(_, relationship)| {
                    match crate::docx_parse::resolve_relationship_target(document_path, relationship) {
                        Ok(crate::docx_parse::RelationshipTarget::Internal(path)) => Some(path),
                        _ => None,
                    }
                }),
        }?;
        let item_id =
            item.filter(|_| matches!(kind, SourceStoryKind::Footnote | SourceStoryKind::Endnote));
        Some((
            story_id,
            SourceStory {
                part_uri,
                kind,
                item_id,
            },
        ))
    })
}

/// The identity index of a package, lowered without seeding.
pub(crate) fn source_index(
    bytes: PackageBytes,
    digest: Option<String>,
) -> Result<SourceIndex, String> {
    let digest = digest.unwrap_or_else(|| package_digest(&bytes));
    let (envelope, parts, _, depth) = parse_docx_package_with_depth(
        bytes.clone(),
        digest.clone(),
        &crate::docx_parse::ParseLimits::default(),
    )
    .map_err(|error| error.to_string())?;
    crate::docx_parse::nesting::with_nesting_stack(depth, || {
        let ids = PackageIds::scan(&parts);
        let parts = SourceParts::new(parts);
        let lowered = lower_docx(envelope, None, depth)?;
        Ok(build_source_index(
            bytes,
            digest,
            &parts,
            ids,
            lowered.roots,
            &lowered.relationships,
            lowered.context.paragraphs,
        ))
    })
}

/// Seeds every story of the parsed package, resolving source provenance against `parts`, and
/// retains its identity index.
/// `digest` is the package's [`package_digest`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn seed_parsed_docx(
    document: &EditingDoc,
    envelope: crate::docx_parse::S9WireEnvelope,
    parts: Vec<(String, Vec<u8>)>,
    bytes: PackageBytes,
    digest: String,
    media: SeedMedia<'_>,
    depth: usize,
    limits: &crate::docx_parse::ParseLimits,
) -> Result<SeededFonts, String> {
    let ids = PackageIds::scan(&parts);
    let parts = SourceParts::new(parts);
    let mut lowered = lower_docx(envelope, Some(&parts), depth)?;
    let mut index = build_source_index(
        bytes,
        digest,
        &parts,
        ids,
        std::mem::take(&mut lowered.roots),
        &lowered.relationships,
        std::mem::take(&mut lowered.context.paragraphs),
    );
    index.parse_limits = limits.clone();
    seed_lowered(document, lowered, Some(index), media, true)
}

/// [`seed_from_docx`] from a parsed package of `bytes` with its images inline, and the parts `bytes` inflate to.
// Used by betteroffice-docx; not part of the stable API.
#[doc(hidden)]
pub fn seed_from_parsed_docx(
    document: &EditingDoc,
    envelope: crate::docx_parse::S9WireEnvelope,
    parts: Vec<(String, Vec<u8>)>,
    bytes: &[u8],
    depth: usize,
) -> Result<(), String> {
    seed_parsed_docx(
        document,
        envelope,
        parts,
        PackageBytes::from(bytes),
        package_digest(bytes),
        SeedMedia::AsParsed,
        depth,
        &crate::docx_parse::ParseLimits::default(),
    )?;
    document.begin_opening(None);
    Ok(())
}

/// Seeds a preview parse and keeps the media its images name; returns the
/// fonts it references, and those of them it names only for East Asian or
/// complex-script text its cut does not contain.
pub(crate) fn seed_preview_envelope(
    document: &EditingDoc,
    envelope: crate::docx_parse::S9WireEnvelope,
    media: crate::docx_parse::media::MediaTable,
    document_path: &str,
    connectors: crate::docx_parse::s9::PreviewConnectorSources,
    depth: usize,
) -> Result<SeededFonts, String> {
    let mut lowered = lower_docx(envelope, None, depth)?;
    retain_referenced_body_stories(&mut lowered.context.plans);
    if !connectors.is_empty() {
        let roots = source_story_roots(
            std::mem::take(&mut lowered.roots),
            document_path,
            &lowered.relationships,
        );
        lowered.preview_shape_sources = Some(
            crate::docx_edit::bridge::group_pictures::preview_connector_sources(connectors, roots),
        );
    }
    let fonts = seed_lowered(
        document,
        lowered,
        None,
        SeedMedia::DataUrls {
            table: &media,
            layout_tokens: false,
        },
        true,
    )?;
    document.install_media(media);
    Ok(fonts)
}

/// Drops the body's nested stories, such as table cells, that the (cut) body
/// no longer reaches. Headers, footers, notes and comments stay whole.
fn retain_referenced_body_stories(plans: &mut Vec<StoryPlan>) {
    fn reach<'a>(value: &'a Value, found: &mut Vec<&'a str>) {
        match value {
            Value::String(text) => found.push(text),
            Value::Array(values) => values.iter().for_each(|value| reach(value, found)),
            Value::Object(fields) => fields.values().for_each(|value| reach(value, found)),
            _ => {}
        }
    }
    let nested = |id: &str| id.starts_with("body:");
    let index: HashMap<String, usize> = plans
        .iter()
        .enumerate()
        .map(|(position, plan)| (plan.story_id.clone(), position))
        .collect();
    let mut keep: HashSet<usize> = plans
        .iter()
        .enumerate()
        .filter(|(_, plan)| !nested(&plan.story_id))
        .map(|(position, _)| position)
        .collect();
    let mut queue: Vec<usize> = keep.iter().copied().collect();
    while let Some(position) = queue.pop() {
        let mut found = Vec::new();
        for unit in &plans[position].units {
            if let UnitContent::Embed { payload, .. } = &unit.content {
                payload.values().for_each(|value| reach(value, &mut found));
            }
        }
        for id in found {
            if let Some(&child) = index.get(id)
                && keep.insert(child)
            {
                queue.push(child);
            }
        }
    }
    let mut position = 0;
    plans.retain(|_| {
        position += 1;
        keep.contains(&(position - 1))
    });
}

pub(crate) fn seed_stories_with_limits(
    document: &EditingDoc,
    bytes: &[u8],
    limits: &crate::docx_parse::ParseLimits,
) -> Result<(), String> {
    let digest = package_digest(bytes);
    let bytes = PackageBytes::from(bytes);
    let (envelope, parts, media, depth) =
        parse_docx_package_with_depth(bytes.clone(), digest.clone(), limits)
            .map_err(|error| error.to_string())?;
    crate::docx_parse::nesting::with_nesting_stack(depth, || {
        seed_parsed_docx(
            document,
            envelope,
            parts,
            bytes,
            digest,
            SeedMedia::DataUrls {
                table: &media,
                layout_tokens: false,
            },
            depth,
            limits,
        )?;
        document.install_media(media);
        Ok(())
    })
}

