// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, OnceLock};

use crate::docx_parse::paragraph::{Paragraph, ParagraphContent};
use crate::docx_parse::s9::{S9PackageWire, S9SectionWire, S9WireEnvelope};
use crate::docx_parse::{BlockContent, S9DocumentWire};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use exav_office_base::shim::yrs::{Any, ReadTxn, Transact, Transaction};

use crate::docx_edit::identity::{SourceIndex, SourcePackage};
use crate::docx_edit::save::revision_ids::SaveRevisionIds;
use crate::docx_edit::seed::{RunInheritance, SourceMetadata};
use crate::docx_edit::{EditError, EditingDoc, ParagraphProperties, StorySegment};

mod fields_dispatch;
mod marker_index;
mod markers_dispatch;
mod paragraph;
mod runs;
mod stories_aux_dispatch;
mod story;
mod tables_dispatch;

pub(crate) use marker_index::MarkerIndex;

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectionInput {
    pub root_stories: Option<BTreeSet<String>>,
    pub host: ProjectionHostMetadata,
    pub comment_ids: Vec<(f64, String)>,
    pub crossing_comment_fallback_ids: Vec<f64>,
    pub revision_ids: BTreeMap<String, ProjectionRevisionIds>,
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectionRevisionIds {
    pub insertion: Option<f64>,
    pub deletion: Option<f64>,
}

type Override<T> = Option<Option<T>>;

fn deserialize_override<'de, D, T>(deserializer: D) -> Result<Override<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectionHostMetadata {
    #[serde(deserialize_with = "deserialize_override")]
    pub styles: Override<crate::docx_parse::styles::StyleDefinitions>,
    #[serde(deserialize_with = "deserialize_override")]
    pub theme: Override<crate::docx_parse::theme::Theme>,
    #[serde(deserialize_with = "deserialize_override")]
    pub settings: Override<crate::docx_parse::settings::DocumentSettings>,
    #[serde(deserialize_with = "deserialize_override")]
    pub font_table: Override<crate::docx_parse::fonts::FontTable>,
    #[serde(deserialize_with = "deserialize_override")]
    pub relationships: Override<Vec<(String, crate::docx_parse::relationships::Relationship)>>,
    #[serde(deserialize_with = "deserialize_override")]
    pub warnings: Override<Vec<String>>,
    #[serde(deserialize_with = "deserialize_override")]
    pub comments: Override<Vec<crate::docx_parse::comments::Comment>>,
    #[serde(deserialize_with = "deserialize_override")]
    pub headers: Override<Vec<(String, crate::docx_parse::header_footer::HeaderFooter)>>,
    #[serde(deserialize_with = "deserialize_override")]
    pub footers: Override<Vec<(String, crate::docx_parse::header_footer::HeaderFooter)>>,
    #[serde(deserialize_with = "deserialize_override")]
    pub footnotes: Override<Vec<crate::docx_parse::notes::Note>>,
    #[serde(deserialize_with = "deserialize_override")]
    pub endnotes: Override<Vec<crate::docx_parse::notes::Note>>,
    #[serde(deserialize_with = "deserialize_override")]
    pub footnote_separators: Override<Vec<crate::docx_parse::notes::Note>>,
    #[serde(deserialize_with = "deserialize_override")]
    pub endnote_separators: Override<Vec<crate::docx_parse::notes::Note>>,
    #[serde(deserialize_with = "deserialize_override")]
    pub sections: Override<Vec<S9SectionWire>>,
    #[serde(deserialize_with = "deserialize_override")]
    pub final_section_properties: Override<crate::docx_parse::section::SectionProperties>,
    pub media_urls: Option<BTreeMap<String, String>>,
}

#[derive(Debug)]
pub enum ProjectionError {
    MissingSource,
    SourceParse(String),
    StoryRead { story_id: String, error: EditError },
    InvalidInput(String),
    Json(serde_json::Error),
}

impl std::fmt::Display for ProjectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingSource => f.write_str("the DOCX session has no retained source package"),
            Self::SourceParse(error) => {
                write!(f, "could not parse the retained DOCX source: {error}")
            }
            Self::StoryRead { story_id, error } => {
                write!(f, "could not read projection story {story_id}: {error}")
            }
            Self::InvalidInput(error) => write!(f, "invalid projection input: {error}"),
            Self::Json(error) => write!(f, "invalid projection data: {error}"),
        }
    }
}

impl std::error::Error for ProjectionError {}

impl From<serde_json::Error> for ProjectionError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatedListSite {
    pub paragraph: usize,
    pub slot: ListSlot,
    pub key: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ListSlot {
    Current,
    Previous,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectionDeferral {
    pub family: ProjectionFamily,
    pub kind: String,
    pub story_id: String,
    pub paragraph: Option<usize>,
    /// Set for a source block kept verbatim before `paragraph`, not content inside it.
    #[serde(skip)]
    pub block: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ProjectionFamily {
    Fields,
    Tables,
    Markers,
    StoriesAux,
}

#[doc(hidden)]
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoryProjection {
    pub story_id: String,
    pub blocks: Vec<crate::docx_parse::BlockContent>,
    pub paragraph_session_keys: Vec<String>,
    pub session_revision_placeholders: BTreeSet<u64>,
    pub created_list_sites: Vec<CreatedListSite>,
    pub deferred: Vec<ProjectionDeferral>,
}

impl StoryProjection {
    fn defer(
        &mut self,
        family: ProjectionFamily,
        kind: &str,
        story_id: &str,
        paragraph: Option<usize>,
    ) {
        self.deferred.push(ProjectionDeferral {
            family,
            kind: kind.to_owned(),
            story_id: story_id.to_owned(),
            paragraph,
            block: false,
        });
    }

    fn defer_block(
        &mut self,
        family: ProjectionFamily,
        kind: &str,
        story_id: &str,
        paragraph: Option<usize>,
    ) {
        self.defer(family, kind, story_id, paragraph);
        if let Some(deferral) = self.deferred.last_mut() {
            deferral.block = true;
        }
    }

    fn append(&mut self, mut child: Self) {
        self.append_side_tables(&child);
        self.blocks.append(&mut child.blocks);
    }

    fn append_side_tables(&mut self, child: &Self) {
        let offset = self.paragraph_session_keys.len();
        self.created_list_sites
            .extend(child.created_list_sites.iter().cloned().map(|mut site| {
                site.paragraph += offset;
                site
            }));
        self.paragraph_session_keys
            .extend_from_slice(&child.paragraph_session_keys);
        self.session_revision_placeholders
            .extend(&child.session_revision_placeholders);
        self.deferred.extend_from_slice(&child.deferred);
    }
}

#[derive(Clone, Copy)]
enum SourceRoot {
    Header(usize),
    Footer(usize),
    Footnote(usize),
    Endnote(usize),
}

struct SourceCache {
    envelope: Arc<S9WireEnvelope>,
    roots: OnceLock<BTreeMap<String, SourceRoot>>,
    stories: BTreeMap<String, Arc<SourceStory>>,
    materialize_media: bool,
    media: Option<Arc<crate::docx_parse::media::MediaTable>>,
    materialized_document: Option<Arc<S9DocumentWire>>,
}

impl SourceCache {
}

#[derive(Default)]
struct SourceStory {
    blocks: Vec<BlockContent>,
    paragraphs: BTreeMap<String, Arc<Paragraph>>,
    containers: BTreeMap<String, BlockContent>,
    children: Mutex<BTreeMap<String, Arc<SourceStory>>>,
    table_cells: Mutex<BTreeMap<String, Vec<Vec<usize>>>>,
    has_comment_ranges: bool,
    has_revision_ranges: bool,
}

impl SourceStory {
    fn index(&mut self, story_id: &str) {
        let (mut paragraph, mut table, mut sdt) = (0, 0, 0);
        for block in &self.blocks {
            match block {
                BlockContent::Paragraph(source) => {
                    let key = source
                        .para_id
                        .as_ref()
                        .filter(|id| !id.is_empty() && source.repeated_para_id != Some(true))
                        .cloned()
                        .unwrap_or_else(|| format!("{story_id}:p{paragraph}"));
                    self.paragraphs
                        .entry(key)
                        .or_insert_with(|| Arc::clone(source));
                    self.has_comment_ranges |= story::has_comment_ranges(block);
                    self.has_revision_ranges |= story::has_revision_ranges(block);
                    paragraph += 1;
                }
                BlockContent::Table(_) => {
                    self.containers
                        .insert(format!("{story_id}:t{table}"), block.clone());
                    table += 1;
                }
                BlockContent::BlockSdt(_) => {
                    self.containers
                        .insert(format!("{story_id}:sdt{sdt}"), block.clone());
                    sdt += 1;
                }
                BlockContent::RawXml(_) => {}
            }
        }
    }

    fn child(&self, id: &str) -> Result<Option<Arc<Self>>, ProjectionError> {
        let mut children = self.children.lock().unwrap();
        if let Some(child) = children.get(id) {
            return Ok(Some(Arc::clone(child)));
        }
        let blocks = if let Some(BlockContent::BlockSdt(source)) = self.containers.get(id) {
            &source.content
        } else {
            let Some((table_id, table, row, cell)) = self.cell_location(id) else {
                return Ok(None);
            };
            let mut table_cells = self.table_cells.lock().unwrap();
            let cells = match table_cells.entry(table_id.to_owned()) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(crate::docx_edit::seed::source_cells(&json_value(table)?))
                }
            };
            let Some(cell) = cells
                .get(row)
                .and_then(|cells| cells.get(cell))
                .and_then(|&cell| table.rows.get(row)?.cells.get(cell))
            else {
                return Ok(None);
            };
            &cell.content
        };
        let mut child = Self {
            blocks: blocks.clone(),
            ..Self::default()
        };
        child.index(id);
        let child = Arc::new(child);
        children.insert(id.to_owned(), Arc::clone(&child));
        Ok(Some(child))
    }

    fn cell_location<'a>(
        &self,
        id: &'a str,
    ) -> Option<(&'a str, &crate::docx_parse::table::Table, usize, usize)> {
        let table_id = crate::docx_edit::structured::source::cell_table(id)?;
        let BlockContent::Table(table) = self.containers.get(table_id)? else {
            return None;
        };
        let (row, cell) = id.get(table_id.len() + 2..)?.split_once('c')?;
        Some((table_id, table, row.parse().ok()?, cell.parse().ok()?))
    }
}

#[derive(Default)]
pub(crate) struct ProjectionCache {
    source: Option<Result<SourceCache, String>>,
    source_is_ready: bool,
    generation: Option<String>,
    aliases: crate::docx_edit::header_footer::ProjectionAliases,
    styles: Option<(
        Override<crate::docx_parse::styles::StyleDefinitions>,
        RunInheritance,
    )>,
    theme: Option<Override<crate::docx_parse::theme::Theme>>,
    sections: Option<bool>,
    body_source_index: Option<Arc<SourceIndex>>,
    stories: BTreeMap<String, CachedStory>,
}

struct CachedStory {
    revision: u64,
    markers_revision: u64,
    native_save: bool,
    projection: StoryProjection,
    save_revision_ids: Option<Arc<SaveRevisionIds>>,
}

impl ProjectionCache {
    pub(crate) fn reset_opening(&mut self) {
        *self = Self::default();
    }

    pub(crate) fn invalidate_stories(&mut self) {
        self.stories.clear();
        self.styles = None;
        self.theme = None;
        self.sections = None;
    }

}

struct ProjectionContext<'a, 'doc> {
    doc: &'a EditingDoc,
    txn: &'a Transaction<'doc>,
    input: &'a ProjectionInput,
    save_revision_ids: Option<&'a mut SaveRevisionIds>,
    source: &'a SourceStory,
    package_body_has_sections: bool,
    markers: &'a MarkerIndex,
    source_index: Option<&'a SourceIndex>,
    source_metadata: Option<&'a SourceMetadata>,
    native_save: bool,
    inheritance: &'a mut RunInheritance,
    theme: &'a crate::docx_parse::theme::Theme,
    visiting: BTreeSet<String>,
}

impl ProjectionContext<'_, '_> {
    #[allow(dead_code)]
    fn project_content_story(
        &mut self,
        id: &str,
        state: StoryState,
    ) -> Result<Arc<StoryProjection>, ProjectionError> {
        if !self.visiting.insert(id.to_owned()) {
            return Err(ProjectionError::InvalidInput(format!("cyclic story {id}")));
        }
        let source = self.source.child(id)?;
        let empty = SourceStory::default();
        let mut child = ProjectionContext {
            doc: self.doc,
            txn: self.txn,
            input: self.input,
            save_revision_ids: self.save_revision_ids.as_deref_mut(),
            source: source.as_deref().unwrap_or(&empty),
            package_body_has_sections: false,
            markers: self.markers,
            source_index: self.source_index,
            source_metadata: self.source_metadata,
            native_save: self.native_save,
            inheritance: self.inheritance,
            theme: self.theme,
            visiting: std::mem::take(&mut self.visiting),
        };
        let result = story::project(&mut child, id, state);
        self.visiting = child.visiting;
        self.visiting.remove(id);
        result.map(Arc::new)
    }
}

type Attrs = BTreeMap<String, Any>;

#[derive(Default)]
#[allow(dead_code)]
struct StoryState {
    paragraph_index: usize,
    offset: usize,
    paragraph_start: usize,
    table_index: usize,
    sdt_index: usize,
    table_paragraph_formatting: Option<Value>,
    table_run_formatting: Option<Value>,
    attributes: Attrs,
    fields: fields_dispatch::StoryData,
    tables: tables_dispatch::StoryData,
    markers: markers_dispatch::StoryData,
    aux: stories_aux_dispatch::StoryData,
}

#[derive(Default)]
struct StoryPosition<'a> {
    id: &'a str,
    state: StoryState,
    result: StoryProjection,
}

enum Lowered {
    Inline(Vec<ParagraphContent>),
    Blocks(StoryProjection),
    Deferred,
}

#[allow(dead_code)]
struct LoweringInput<'a> {
    kind: &'a str,
    payload: &'a Attrs,
    segment: &'a StorySegment,
}

#[allow(dead_code)]
impl LoweringInput<'_> {
    fn control_metadata(&self, control_id: String) -> crate::docx_edit::read_types::ControlMetadata {
        crate::docx_edit::read_types::control_metadata(control_id, |key| self.payload.get(key))
    }

    fn drawing(&self, image: bool) -> Option<crate::docx_edit::DrawingProperties> {
        let payload = self
            .payload
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        crate::docx_edit::target::drawing_from_payload(&payload, image)
    }

    fn payload_json(&self, key: &str) -> Result<Option<Value>, ProjectionError> {
        self.payload
            .get(key)
            .map(|value| {
                let Any::String(json) = value else {
                    return Err(ProjectionError::InvalidInput(format!(
                        "{key} must be a JSON string"
                    )));
                };
                crate::docx_edit::json_tree::parse(json)
                    .map(crate::docx_edit::json_tree::OrderedValue::into_value)
                    .map_err(ProjectionError::InvalidInput)
            })
            .transpose()
    }
}

trait ProjectionHooks: Sync {
    fn family(&self) -> ProjectionFamily;

    fn setup_story(
        &self,
        _context: &mut ProjectionContext<'_, '_>,
        _story: &mut StoryPosition<'_>,
        _segments: &[StorySegment],
    ) -> Result<(), ProjectionError> {
        Ok(())
    }

    fn lower(
        &self,
        _context: &mut ProjectionContext<'_, '_>,
        _story: &mut StoryPosition<'_>,
        _input: LoweringInput<'_>,
    ) -> Result<Lowered, ProjectionError> {
        Ok(Lowered::Deferred)
    }

    fn wrap(
        &self,
        _context: &mut ProjectionContext<'_, '_>,
        _story: &mut StoryPosition<'_>,
        _segment: &StorySegment,
        _lowered: &mut Lowered,
    ) -> Result<(), ProjectionError> {
        Ok(())
    }

    fn finish_paragraph(
        &self,
        _context: &mut ProjectionContext<'_, '_>,
        _story: &mut StoryPosition<'_>,
        _properties: Option<&ParagraphProperties>,
        _source: Option<&Paragraph>,
        _paragraph: &mut Paragraph,
    ) -> Result<(), ProjectionError> {
        Ok(())
    }

    fn finish_story(
        &self,
        _context: &mut ProjectionContext<'_, '_>,
        _story: &mut StoryPosition<'_>,
    ) -> Result<(), ProjectionError> {
        Ok(())
    }
}

const HOOKS: [&dyn ProjectionHooks; 4] = [
    &fields_dispatch::Hooks,
    &tables_dispatch::Hooks,
    &markers_dispatch::Hooks,
    &stories_aux_dispatch::Hooks,
];

fn embed_hook(kind: &str, payload: &Attrs) -> &'static dyn ProjectionHooks {
    match kind {
        "table" => &tables_dispatch::Hooks,
        "blockSdt" => &stories_aux_dispatch::Hooks,
        "opaque" if story::opaque_type(payload) == Some("blockSdt") => &stories_aux_dispatch::Hooks,
        "rawInline" => &markers_dispatch::Hooks,
        "field" if attr_string(payload, "modelKind") == Some("commentReference") => {
            &markers_dispatch::Hooks
        }
        _ => &fields_dispatch::Hooks,
    }
}

pub(crate) fn projection_root(id: &str) -> Option<&str> {
    let mut parts = id.splitn(3, ':');
    match (parts.next()?, parts.next()) {
        ("body", _) => Some("body"),
        ("hf" | "fn" | "en", Some(item)) if !item.is_empty() => Some(&id[..3 + item.len()]),
        _ => None,
    }
}

/// The run properties an export writes for a run with `attrs` in the paragraph of pilcrow
/// `paragraph`, where the run inherits `inherited` and the paragraph has no saved run boundaries.
pub(crate) fn written_run_formatting(
    paragraph: &BTreeMap<String, Any>,
    attrs: &serde_json::Map<String, Value>,
    inherited: &serde_json::Map<String, Value>,
    theme: &crate::docx_parse::theme::Theme,
) -> Result<Option<crate::docx_parse::formatting::TextFormatting>, ProjectionError> {
    runs::written_in(paragraph, attrs, inherited, theme)
}

/// The paragraph properties an export writes for a new paragraph of pilcrow `values` in
/// `story_id`, whose style resolves to `inherited`.
pub(crate) fn written_paragraph_formatting(
    story_id: &str,
    values: &BTreeMap<String, Any>,
    inherited: Option<Value>,
) -> Result<Option<crate::docx_parse::formatting::ParagraphFormatting>, ProjectionError> {
    paragraph::written(story_id, values, inherited, None)
}

fn attr_string<'a>(attrs: &'a Attrs, key: &str) -> Option<&'a str> {
    crate::docx_edit::read_types::payload_str(attrs.get(key))
}

fn json_value<T: Serialize>(value: &T) -> Result<Value, ProjectionError> {
    Ok(serde_json::to_value(value)?)
}

fn decode<T: serde::de::DeserializeOwned>(
    value: Option<&Value>,
) -> Result<Option<T>, ProjectionError> {
    value
        .map(|value| T::deserialize(value).map_err(ProjectionError::from))
        .transpose()
}

impl EditingDoc {
}

impl ProjectionHostMetadata {
}

