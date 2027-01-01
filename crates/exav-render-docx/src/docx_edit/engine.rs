// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Resident editor-engine state.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::hash::{DefaultHasher, Hasher as _};
use std::rc::Rc;
use std::sync::Arc;

use crate::docx_layout::display_list::DisplayList;
use crate::docx_layout::endnote_flow::{EndnoteFlow, attach_flowed_endnote_areas, flow_column_width, flow_endnotes, flow_target_page, flows_with_body, remove_flowed, take_flowed_fragments};
use crate::docx_layout::footnotes::{FOOTNOTE_COLUMN_GAP_PX, NoteKind, NoteSeparatorHeights, OrderedMap, apply_note_presentation, assign_note_presentations, attach_note_areas, attach_note_areas_with, build_note_presentations, calculate_note_reserved_heights, collect_note_refs, map_note_anchors_to_pages, map_notes_to_pages, note_item_content, note_item_outline, reservation_surplus_pages, stabilize_note_layout_retiring, stamp_note_pages};
use crate::docx_layout::header_footer::{HeaderFooterKind, HeaderFooterMetrics, HeaderFooterPayload, HeaderFooterType, HeaderFooterVariant, extend_body_margins, header_footer_float_bands, measure_header_footer, resolve_header_footer_field_widths};
use crate::docx_layout::hit::{CaretRect, VerticalDirection};
use crate::docx_layout::measure_blocks::{ColumnWidthBand, FloatFlowStep, FloatWidthPolicy, TableMeasurementFrame};
use crate::docx_layout::paragraph_spacing::PlacementSpacing;
use crate::docx_layout::paragraph_spacing::resolve_doc_grid_pitch;
use crate::docx_layout::paragraph_spacing::resolve_line_unit_spacing;
use crate::docx_layout::place::LayoutCheckpoint;
use crate::docx_layout::prescan::SectionLayoutConfig;
use crate::docx_layout::regions::{DocumentRegions, RegionLayoutInput, advances_region_section, apply_document_regions, apply_document_regions_tracked, apply_section_geometry, apply_section_geometry_to_blocks, effective_header_footer_refs, section_region_indices};
use crate::docx_layout::types::{BlockExtent, BlockId, ColumnLayout, Fragment, HeaderFooterRefs, Input as LayoutInput, Layout, LayoutBlock, MeasuredBlock, NoteAreaContract, NoteLayoutItemContract, ParagraphExtent, Run, SectionBreakType, SectionPageMargins};
use exav_render_ooxml::ooxml_text::measure::{FontChainDependencies, FontChains};
use serde::Serialize;
use serde::ser::{self, Serializer};
use exav_render_ooxml::shim::yrs::{StickyIndex, Transact};

mod retain;

use retain::{BlockCertificate, BlockSource, SharedBlocks};

use crate::docx_edit::EditingDoc;
use crate::docx_edit::bridge::{BridgeError, LoweringMap, RenderEnv, RevisionPreview};
use crate::docx_edit::fingerprint::Fingerprint;
use crate::docx_edit::frame_delta::{FramePageSnapshot};
use crate::docx_edit::structured::pages::{self};
use crate::docx_edit::structured::{ExportFailure, ExportFailureCode, StoryKind};

#[derive(Debug)]
struct LoweredStory {
    generation: u64,
    doc_epoch: u64,
    env: RenderEnv,
    /// The document's media sources the lowering read.
    media: crate::docx_edit::media::MediaSources,
    /// Shared so a reader can hold the lowering it asked for without the cache
    /// borrow, and without copying the story.
    blocks: Rc<SharedBlocks>,
    /// Where the blocks' positions came from, recorded by the same lowering.
    map: Rc<LoweringMap>,
    /// Blocks the lowering left out that a revision preview can reveal.
    revealable_blocks: Rc<Vec<LayoutBlock>>,
    /// Lazily serialized layout blocks.
    serialized_blocks: Option<String>,
    local: crate::docx_edit::bridge::local::LocalLowering,
    preview: Option<Rc<crate::docx_edit::bridge::preview::PreviewUnits>>,
    preview_edit: Option<crate::docx_edit::bridge::preview::TextEdit>,
    preview_paragraph_edits: Vec<crate::docx_edit::bridge::preview::ParagraphEdit>,
    /// The top-level table embeds this lowering read, by table block id.
    table_embeds: HashMap<String, exav_render_ooxml::shim::yrs::MapRef>,
    /// The plain text edit of a body cell story since this lowering, which
    /// re-lowering only that cell's table absorbs.
    cell_edit: Option<CellTextEdit>,
    /// The cell story the last table patch edited and its index in
    /// `map.stories`, which the next keystroke in that cell reads again.
    cell_story_slot: Option<(String, usize)>,
}

/// A plain text edit of a body cell story: no paragraph or revision created.
#[derive(Debug)]
struct CellTextEdit {
    story: String,
    epochs: (u64, u64),
    /// How many UTF-16 units the story grew by.
    delta: i64,
}

impl LoweredStory {
}

#[derive(Debug, Default)]
struct RenderState {
    generation: u64,
    stories: HashMap<String, LoweredStory>,
    cache_hits: u64,
    cache_misses: u64,
    preview_patches: u64,
    preview_fallbacks: u64,
    notes: NoteMeasurements,
}

/// Note stories lowered, presented and measured, kept while nothing they read changes.
#[derive(Debug, Default)]
struct NoteMeasurements {
    /// What every entry was lowered and measured against.
    basis: Option<NoteMeasurementBasis>,
    /// The story revision the entries were last checked against.
    revision: u64,
    entries: HashMap<String, MeasuredNote>,
}

/// What lowering and measuring a note reads besides its own stories and presentation.
#[derive(Debug, PartialEq)]
struct NoteMeasurementBasis {
    /// Commits that changed the document outside its stories.
    context: u64,
    env: RenderEnv,
    media: crate::docx_edit::media::MediaSources,
    sources: crate::docx_edit::bridge::local::LoweringSources,
    measurement: (
        serde_json::Value,
        serde_json::Value,
        bool,
        BTreeMap<String, Vec<u32>>,
    ),
    fonts: (u64, usize),
}

/// The width, line units, grid pitch, number and label a note was presented and measured
/// at.
#[derive(Debug, PartialEq)]
struct NotePresentationKey {
    width: u64,
    line_px: u64,
    grid_pitch: Option<u64>,
    number: i64,
    label: String,
}

#[derive(Debug)]
struct MeasuredNote {
    /// The stories the lowering read: the note's own and those nested in it.
    stories: Vec<String>,
    presentation: NotePresentationKey,
    blocks: Vec<LayoutBlock>,
    measures: Vec<BlockExtent>,
    height: f64,
    /// Names this content: no other measurement shares it.
    serial: u64,
}

/// Whether a commit changed nothing outside the document's stories: every root type it
/// changed is the stories map.
fn changes_only_stories(txn: &exav_render_ooxml::shim::yrs::TransactionMut) -> bool {
    let mut roots = txn
        .changed_parent_types()
        .iter()
        .filter_map(|branch| match branch.id() {
            exav_render_ooxml::shim::yrs::BranchID::Root(name) => Some(name),
            exav_render_ooxml::shim::yrs::BranchID::Nested(_) => None,
        })
        .peekable();
    roots.peek().is_some() && roots.all(|name| &*name == crate::docx_edit::STORIES)
}

struct LoweredNoteSeparators {
    state: Arc<[u8]>,
    doc: EditingDoc,
    env: RenderEnv,
    blocks: HashMap<String, Rc<Vec<LayoutBlock>>>,
    revealable: HashMap<String, Rc<Vec<LayoutBlock>>>,
}

#[derive(Debug)]
struct PreviewFontRequirements {
    doc_epoch: u64,
    request_fingerprint: u64,
    source: std::sync::Weak<crate::docx_edit::seed::SourceMetadata>,
    /// `None` when the superset needs script fallbacks and each preview takes the exact path.
    json: Option<String>,
}

#[derive(Debug)]
struct MeasureTemplate {
    envelope: serde_json::Value,
    resident_safe: bool,
}

#[derive(Debug, Default)]
struct MeasurementState {
    templates: HashMap<String, MeasureTemplate>,
    compatibility_calls: u64,
    resident_measure_calls: u64,
    resident_reused_blocks: u64,
}

#[derive(Debug)]
struct PlainWorkerMeasurement {
    configuration: u64,
    layout_epoch: u64,
    blocks: Vec<Rc<LayoutBlock>>,
    fingerprints: Vec<Fingerprint>,
}

#[derive(Debug)]
struct ResidentRegionState {
    /// The measurement configuration of `request_json`, which the typing echo resolves the
    /// faces of typed characters through.
    measurement: Rc<crate::docx_layout::measure_blocks::MeasurementConfig>,
    request_json: String,
    /// [`layout_options_fingerprint`] of `request_json`.
    request_fingerprint: String,
    region_request_fingerprint: Option<String>,
    fonts: (u64, usize),
    headers_footers: Option<serde_json::Value>,
    notes_converged: bool,
    provisional: bool,
    /// Inputs retained from the last full region pass so a plain body-text
    /// edit can relayout residently. `None` when the pass was not
    /// resident-body or the document shape rules the fast path out.
    fast_path: Option<RegionFastPathState>,
}

/// Retained region-pass configuration consumed by
/// [`EngineSession::apply_and_layout_regions_resident`]. `Rc` keeps the
/// per-keystroke handoff clone-free.
#[derive(Debug)]
struct RegionFastPathState {
    cached_page_totals: bool,
    skipped_header_footer_ids: Vec<String>,
    regions: Rc<DocumentRegions>,
    measurement: Rc<crate::docx_layout::measure_blocks::MeasurementConfig>,
    /// Non-font measurement config and font-store identity hashed once.
    measurement_fingerprint: u64,
    /// The measurement fonts' generation the fast path may keep measuring with.
    fonts: (u64, usize),
    /// The header and footer stories the retained bands were measured from, fingerprinted
    /// by [`EngineSession::regional_fingerprint`]; the fast path keeps those bands only
    /// while it is unchanged.
    regional: u64,
    /// True when the last full pass had no normal footnote/endnote contents
    /// and no note references — the fast path skips note stabilization
    /// entirely, so it requires a note-free document.
    notes_clear: bool,
    /// The environment the pass lowered the body with. A body lowered since
    /// with another one, as by a region layout begun and then abandoned, is not
    /// the pass's.
    render_env: RenderEnv,
}

/// What a completed region layout of the session's own stories was computed from, published
/// together with it so a paged export can tell whether the retained layout still describes the
/// document. Only a pass that lowered the body, headers, footers and notes from the session
/// publishes one.
#[derive(Debug)]
struct LayoutCapture {
    /// The document version the layout lowered.
    version: crate::docx_edit::batch::DocumentVersion,
    /// The pagination serial of the layout.
    serial: u64,
    /// The generation of the measurement fonts the layout measured with.
    fonts: (u64, usize),
    note_settlement: NoteSettlement,
    /// The environment every story of the pass was lowered with.
    render_env: RenderEnv,
    headers_footers: Option<Rc<HeaderFooterPayload>>,
    notes: Rc<Vec<crate::docx_layout::footnotes::NoteContent>>,
}

/// How the note reservations of a layout pass settled.
#[derive(Debug)]
enum NoteSettlement {
    /// The reservations are a fixed point of the layout.
    Converged,
    /// The note passes alternated, and the layout keeps a reservation that covers every page's
    /// notes; these page indexes reserve more than their notes take.
    Covering(Vec<usize>),
    /// Some page's notes take more space than the layout reserves for them.
    Unsettled,
}

struct RegionPass {
    notes_converged: bool,
    /// The layout covers only a leading part of the body.
    provisional: bool,
    /// The widest page of the whole body, when an exact prefix pass kept only
    /// its certified pages.
    certified_width: Option<f64>,
}

/// A region pass over only as much of the body as fills the first `pages`
/// pages. An `exact` prefix is taken only where nothing after it can change
/// those pages, and keeps no others.
#[derive(Clone, Copy)]
struct PagePrefix {
    pages: usize,
    exact: bool,
}

/// The pages an exact prefix pass keeps once it lays out two past them, the
/// widest page of the whole body, and the body section the cut ends in when
/// that is not the final one.
#[derive(Clone, Copy)]
struct ExactCut {
    pages: usize,
    document_width: f64,
    section: Option<usize>,
}

/// The page size pagination takes when a request names none.
const DEFAULT_PAGE_SIZE: crate::docx_layout::types::Size = crate::docx_layout::types::Size {
    w: 816.0,
    h: 1056.0,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RelayoutTrigger {
    Interactive,
    Preview,
    Bulk,
    Open,
}

impl RelayoutTrigger {
    fn uses_region_path(self) -> bool {
        let _ = self;
        false
    }
}

#[cfg(any())]
thread_local! {
    /// Note stories lowered and measured afresh, not reused.
    static NOTE_STORY_MEASUREMENTS: Cell<usize> = const { Cell::new(0) };
}

#[cfg(any())]
thread_local! {
    pub(crate) static TYPING_EXTRA_WORK: Cell<TypingExtraWork> = const { Cell::new(TypingExtraWork {
        seeds: 0,
        seed_scans: 0,
        preview_certifications: 0,
        seed_validations: 0,
        seed_materializations: 0,
        seed_removals: 0,
        preflight_text_units: 0,
        preflight_chunks: 0,
        preview_position_steps: 0,
        seed_refreshes: 0,
        certificate_snapshots: 0,
        measurement_attempts: 0,
        preview_shifts: 0,
    }) };
    /// Deferred body patches applied, and those that fell back to a full lowering.
    pub(crate) static DEFERRED_PATCHES: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
    static BODY_MEASUREMENT_WORK: RefCell<(Vec<usize>, u64)> = const { RefCell::new((Vec::new(), 0)) };
    static HEADER_FOOTER_MEASUREMENTS: Cell<usize> = const { Cell::new(0) };
    static REGION_FULL_PASSES: Cell<usize> = const { Cell::new(0) };
    /// Note passes of plain relayouts placed in full and resumed from a retained pass.
    static NOTE_PASS_PLACEMENTS: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
    /// Whether a resumed note pass is checked against a full placement.
    static NOTE_PASS_FULL_CHECK: Cell<bool> = const { Cell::new(true) };
    /// Table patches applied in place and by copy.
    static TABLE_PATCHES: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
    static SHIFT_SAFETY_WORK: Cell<usize> = const { Cell::new(0) };
    static CERTIFIED_FLOAT_WORK: RefCell<(Vec<usize>, Vec<usize>, Vec<usize>, Vec<usize>)> = const { RefCell::new((Vec::new(), Vec::new(), Vec::new(), Vec::new())) };
    static OPEN_REGION_PATH_OVERRIDE: Cell<Option<bool>> = const { Cell::new(None) };
    static PREVIEW_REGION_PATH_OVERRIDE: Cell<Option<bool>> = const { Cell::new(None) };
    static REGION_WORK_COUNTS: Cell<RegionWorkCounts> = const { Cell::new(RegionWorkCounts {
        certification: 0,
        placement: 0,
        compaction: 0,
        fingerprint: 0,
        locality: 0,
    }) };
}

/// A region layout pass up to the end of body measurement, which
/// [`EngineSession::finish_region_layout`] completes.
struct PreparedRegionLayout {
    trigger: RelayoutTrigger,
    input_json: String,
    request_fingerprint: String,
    region_request_fingerprint: Option<String>,
    input: LayoutInput,
    regions: DocumentRegions,
    skipped_header_footer_ids: Vec<String>,
    notes: crate::docx_layout::footnotes::NoteLayoutInput,
    measurement: crate::docx_layout::measure_blocks::MeasurementConfig,
    parsed_render_env: Option<RenderEnv>,
    revision_preview_key: u64,
    measurement_fingerprint: u64,
    fonts: (u64, usize),
    resident_body: bool,
    /// Whether the pass lowers the `body` story, the one preview changes are traced in.
    main_body: bool,
    block_fingerprints: Option<Vec<Fingerprint>>,
    measured_spacing: Vec<BlockSpacing>,
    lowered_from: Option<Rc<SharedBlocks>>,
    lowered_generation: Option<u64>,
    retain_matches: Vec<Option<BlockCertificate>>,
    input_lowering: Option<(u64, Rc<LoweringMap>)>,
    has_floats: bool,
    float_width_policy: FloatWidthPolicy,
    measured_widths: Vec<f64>,
    measured_font_dependencies: Vec<FontChainDependencies>,
    measured_table_wrap_frames: Vec<TableMeasurementFrame>,
    measured_side_margin_changes: Vec<bool>,
    measured_float_geometry: Option<[f64; 5]>,
    float_flow: FloatFlowSteps,
    provisional: bool,
    exact_cut: Option<ExactCut>,
    cached_page_totals: bool,
    /// Body blocks still being measured; `input.measured` is final without them.
    body: Option<BodyMeasure>,
}

struct BodyMeasure {
    blocks: Vec<LayoutBlock>,
    widths: Vec<f64>,
    flow: crate::docx_layout::measure_blocks::FloatFlow,
    /// Fingerprints of the measured blocks, taken as they are measured.
    fingerprints: Vec<Fingerprint>,
}

impl PreparedRegionLayout {
    /// Measures up to `blocks` more body blocks; true once the body is measured.
    fn measure(&mut self, blocks: usize) -> Result<bool, String> {
        let Some(body) = self.body.as_mut() else {
            return Ok(true);
        };
        let end = body.flow.measured().saturating_add(blocks);
        #[cfg(any())]
        let start = body.flow.measured();
        body.flow
            .measure_until(&mut body.blocks, &body.widths, &self.measurement, end)?;
        #[cfg(any())]
        BODY_MEASUREMENT_WORK.with(|work| {
            work.borrow_mut().0.extend(start..body.flow.measured());
        });
        for (block, measure) in body.blocks[body.fingerprints.len()..]
            .iter()
            .zip(&body.flow.extents()[body.fingerprints.len()..])
        {
            body.fingerprints
                .push(measured_parts_fingerprint(block, measure)?);
        }
        if body.flow.measured() < body.blocks.len() {
            return Ok(false);
        }
        let mut body = self.body.take().expect("body measure present");
        // Header and footer measurement later widens only the section breaks,
        // which the pass fingerprints again.
        self.measured_font_dependencies = body.flow.font_dependencies().to_vec();
        self.float_flow = body
            .flow
            .take_steps()
            .map_or_else(Vec::new, |steps| steps.into_iter().map(Some).collect());
        self.block_fingerprints = Some(body.fingerprints);
        self.input.measured = body
            .blocks
            .into_iter()
            .zip(body.flow.into_extents())
            .map(|(block, measure)| MeasuredBlock { block, measure })
            .collect();
        Ok(true)
    }
}

/// A region layout left between two measurement steps, valid only while the
/// document and the measurement fonts are as they were when it began.
struct ResumableRegionLayout {
    version: crate::docx_edit::batch::DocumentVersion,
    prepared: PreparedRegionLayout,
}

struct MovedArenaGuard<'a>(&'a RefCell<PaginationState>);

impl Drop for MovedArenaGuard<'_> {
    fn drop(&mut self) {
        let mut pagination = self.0.borrow_mut();
        pagination.measurement_patch = None;
        if !pagination.moved_blocks.is_empty() {
            pagination.input = None;
            pagination.measured_spacing.clear();
            pagination.invalidate_measured_reuse();
            pagination.measured_float_width_policy = None;
            pagination.set_font_dependencies(Vec::new(), None);
            pagination.retain_matches.clear();
            pagination.float_flow.clear();
            pagination.moved_blocks.clear();
        }
    }
}

fn reservation_options(reserved: &OrderedMap<u32, f64>) -> Option<BTreeMap<String, f64>> {
    (!reserved.is_empty()).then(|| {
        reserved
            .iter()
            .map(|(page, height)| (page.to_string(), *height))
            .collect()
    })
}

fn layout_error_message(error: crate::docx_layout::LayoutError) -> String {
    match error {
        crate::docx_layout::LayoutError::Unsupported(_) => "UNSUPPORTED".to_owned(),
        crate::docx_layout::LayoutError::Invalid(reason) => reason,
    }
}

fn column_measurement_width(
    page_width: f64,
    margins: &crate::docx_layout::types::PageMargins,
    columns: Option<&ColumnLayout>,
    column_index: usize,
) -> f64 {
    let content_width = (page_width - margins.left - margins.right).max(1.0);
    let Some(columns) = columns.filter(|columns| columns.count > 1.0) else {
        return content_width;
    };
    if columns.equal_width == Some(false)
        && let Some(width) = columns
            .columns
            .as_ref()
            .and_then(|authored| authored.get(column_index))
            .and_then(|column| column.width)
            .filter(|width| width.is_finite() && *width > 0.0)
    {
        return width;
    }
    let width = (content_width - (columns.count - 1.0) * columns.gap) / columns.count;
    if columns.equal_width == Some(false) {
        width
    } else {
        width.floor()
    }
}

/// [`region_table_measurement_frames`], plus whether each block lies in a
/// continuous section whose start moved either side margin or changed the
/// page width, or follows one in a run of continuous sections.
fn region_frames_with_side_margin_changes<'a>(
    blocks: impl IntoIterator<Item = &'a LayoutBlock>,
    input: &LayoutInput,
    regions: &DocumentRegions,
) -> (Vec<f64>, Vec<TableMeasurementFrame>, Vec<bool>) {
    let blocks: Vec<_> = blocks.into_iter().collect();
    let region_indices = section_region_indices(blocks.iter().copied());
    let section_breaks: Vec<_> = blocks
        .iter()
        .copied()
        .filter_map(|block| match block {
            LayoutBlock::SectionBreak(section_break) => Some(section_break),
            _ => None,
        })
        .collect();
    let fallback_size = input
        .options
        .page_size
        .clone()
        .unwrap_or(crate::docx_layout::types::Size {
            w: 816.0,
            h: 1056.0,
        });
    let fallback_margins =
        crate::docx_layout::section_breaks::resolve_page_margins(input.options.margins.as_ref());
    let initial = crate::docx_layout::prescan::SectionLayoutConfig {
        page_size: fallback_size.clone(),
        margins: fallback_margins.clone(),
        columns: input.options.columns.clone(),
    };
    let final_config = crate::docx_layout::prescan::SectionLayoutConfig {
        page_size: input
            .options
            .final_page_size
            .clone()
            .unwrap_or_else(|| initial.page_size.clone()),
        margins: input
            .options
            .final_margins
            .clone()
            .unwrap_or_else(|| initial.margins.clone()),
        columns: input.options.columns.clone(),
    };
    let measured_breaks: Vec<_> = section_breaks
        .iter()
        .map(|section_break| MeasuredBlock {
            block: LayoutBlock::SectionBreak((*section_break).clone()),
            measure: BlockExtent::SectionBreak,
        })
        .collect();
    let (fallback_sections, _) =
        crate::docx_layout::prescan::collect_section_configs(&measured_breaks, &initial, final_config);
    let mut section_index = 0;
    let mut column_index = 0;
    let mut previous_section = None;
    let mut placement_page_width = fallback_size.w;
    let mut placement_margins = &fallback_margins;
    let mut side_margins_changed = false;
    let negative_flows = crate::docx_layout::measure_blocks::negative_indent_float_flows(&blocks);
    let (widths, (frames, side_margin_changes)): (Vec<_>, (Vec<_>, Vec<_>)) = blocks
        .into_iter()
        .zip(negative_flows)
        .map(|(block, negative_flow)| {
            if matches!(block, LayoutBlock::PageBreak(_))
                || matches!(
                    block,
                    LayoutBlock::Paragraph(p)
                        if p.attrs.as_ref().and_then(|a| a.page_break_before) == Some(true)
                )
            {
                column_index = 0;
            }
            let region_index = region_indices
                .as_ref()
                .map_or(section_index, |indices| indices[section_index]);
            let section = section_breaks
                .get(section_index)
                .is_none_or(|section| !section.is_self_describing())
                .then(|| {
                    regions
                        .sections
                        .get(region_index)
                        .or_else(|| regions.sections.last())
                })
                .flatten();
            let fallback = &fallback_sections[section_index];
            let size = section
                .and_then(|section| section.page_size.as_ref())
                .unwrap_or(&fallback.page_size);
            let margins = section
                .and_then(|section| section.margins.as_ref())
                .unwrap_or(&fallback.margins);
            let columns = section
                .and_then(|section| section.columns.as_ref())
                .or(fallback.columns.as_ref());
            let width = column_measurement_width(size.w, margins, columns, column_index);
            let section_break = section_breaks.get(section_index);
            let placement_columns = match section_break {
                Some(section_break) => section
                    .and_then(|section| section.columns.as_ref())
                    .or(section_break.columns.as_ref()),
                None => input.options.columns.as_ref(),
            };
            if previous_section != Some(section_index) {
                let previous_frame = (
                    placement_page_width,
                    placement_margins.left,
                    placement_margins.right,
                );
                let (placement_size, margins) = match section_break {
                    Some(section_break) => (
                        section
                            .and_then(|section| section.page_size.as_ref())
                            .or(section_break.page_size.as_ref()),
                        section
                            .and_then(|section| section.margins.as_ref())
                            .or(section_break.margins.as_ref()),
                    ),
                    None => (
                        Some(
                            input
                                .options
                                .final_page_size
                                .as_ref()
                                .unwrap_or(&fallback_size),
                        ),
                        Some(
                            input
                                .options
                                .final_margins
                                .as_ref()
                                .unwrap_or(&fallback_margins),
                        ),
                    ),
                };
                if let Some(size) = placement_size {
                    placement_page_width = size.w;
                }
                if let Some(margins) = margins {
                    placement_margins = margins;
                }
                let frame = (
                    placement_page_width,
                    placement_margins.left,
                    placement_margins.right,
                );
                let break_type = match section_break {
                    Some(section_break) => section_break.break_type,
                    None => input.options.body_break_type,
                };
                let continuous = break_type == Some(SectionBreakType::Continuous)
                    || section.and_then(|section| section.section_start)
                        == Some(SectionBreakType::Continuous);
                side_margins_changed = section_index > 0
                    && continuous
                    && (side_margins_changed || previous_frame != frame);
                previous_section = Some(section_index);
            }
            let section_width_known = (regions.sections.is_empty()
                || regions.sections.get(region_index).is_some())
                && columns.is_none_or(|columns| columns.count == 1.0)
                && placement_columns.is_none_or(|columns| columns.count == 1.0)
                && width == placement_page_width - placement_margins.left - placement_margins.right;
            let table_frame = TableMeasurementFrame {
                horizontal_frame: None,
                page_width: None,
                section_width_known,
                allow_side_switch: section_width_known && !negative_flow,
            };
            if matches!(block, LayoutBlock::ColumnBreak(_)) {
                let count = columns.map_or(1, |c| (c.count.round() as usize).max(1));
                column_index = if count > 1 && column_index + 1 < count {
                    column_index + 1
                } else {
                    0
                };
            }
            if matches!(block, LayoutBlock::SectionBreak(_)) {
                section_index += 1;
                column_index = 0;
            }
            (width, (table_frame, side_margins_changed))
        })
        .unzip();
    (widths, frames, side_margin_changes)
}

fn initial_float_page_geometry(
    input: &LayoutInput,
    regions: &DocumentRegions,
) -> crate::docx_layout::measure_blocks::FloatPageGeometry {
    let section = regions.sections.first();
    let size = section
        .and_then(|section| section.page_size.clone())
        .or_else(|| input.options.page_size.clone())
        .unwrap_or(crate::docx_layout::types::Size {
            w: 816.0,
            h: 1056.0,
        });
    let margins = crate::docx_layout::section_breaks::resolve_page_margins(
        section
            .and_then(|section| section.margins.as_ref())
            .or(input.options.margins.as_ref()),
    );
    crate::docx_layout::measure_blocks::FloatPageGeometry {
        page_width: size.w,
        margin_left: margins.left,
        page_height: size.h,
        margin_top: margins.top,
        content_height: size.h - margins.top - margins.bottom,
    }
}

/// A block index a measured prefix may end at. The extent of a bare paragraph
/// mark depends on whether a section break follows it, so no prefix ends just
/// before one, or just before a mark that precedes one. A keep-with-next run
/// is placed by its height through its follower, so no prefix ends inside one.
fn prefix_boundary(blocks: &[LayoutBlock], mut end: usize) -> usize {
    let breaks_at = |index: usize| matches!(blocks.get(index), Some(LayoutBlock::SectionBreak(_)));
    let keeps_with_next = |index: usize| {
        matches!(
            blocks.get(index),
            Some(LayoutBlock::Paragraph(paragraph))
                if paragraph.attrs.as_ref().and_then(|attrs| attrs.keep_next) == Some(true)
        )
    };
    while end < blocks.len()
        && (breaks_at(end) || breaks_at(end + 1) || (end > 0 && keeps_with_next(end - 1)))
    {
        end += 1;
    }
    end
}

fn exact_prefix_shape(shape: &crate::docx_layout::types::ShapeBlock) -> bool {
    shape.position.is_none()
        && matches!(shape.wrap_type.as_deref(), None | Some("inline"))
        && shape.nested_sequences.is_empty()
        && shape
            .inner_text
            .iter()
            .flatten()
            .all(exact_prefix_paragraph)
        && shape.children.iter().all(exact_prefix_shape)
}

fn exact_prefix_paragraph(paragraph: &crate::docx_layout::types::ParagraphBlock) -> bool {
    let local = |fmt: &crate::docx_layout::types::RunFormatting| {
        fmt.footnote_ref_id.is_none() && fmt.endnote_ref_id.is_none()
    };
    paragraph.runs.iter().all(|run| match run {
        Run::Text(run) => local(&run.fmt),
        Run::Tab(run) => local(&run.fmt),
        Run::LineBreak(_) => true,
        Run::Image(run) => {
            run.position.is_none()
                && matches!(run.wrap_type.as_deref(), None | Some("inline"))
                && matches!(run.display_mode.as_deref(), None | Some("inline"))
                && matches!(run.css_float.as_deref(), None | Some("none"))
                && run.inline_shape.as_deref().is_none_or(exact_prefix_shape)
        }
        Run::Field(run) => {
            run.field_type == "PAGE"
                && run.nested_sequences.is_empty()
                && run.instruction.as_deref().is_none_or(|instruction| {
                    !instruction.contains(['{', '}'])
                        && instruction.split_whitespace().all(|token| {
                            !matches!(
                                token.to_ascii_uppercase().as_str(),
                                "NUMPAGES" | "SECTIONPAGES" | "DATE" | "TIME"
                            )
                        })
                })
                && local(&run.fmt)
        }
        Run::Reserved(_) | Run::Unsupported => false,
    })
}

/// Whether the pages before `block` lay out and paint as they do in the whole
/// document whatever follows it. Page totals, note references, floats, columns
/// and continuous section breaks couple earlier pages to later content.
fn exact_prefix_block(block: &LayoutBlock) -> bool {
    match block {
        LayoutBlock::Paragraph(paragraph) => exact_prefix_paragraph(paragraph),
        LayoutBlock::Table(table) => {
            table.floating.is_none()
                && table.rows.iter().all(|row| {
                    row.cells
                        .iter()
                        .all(|cell| cell.blocks.iter().all(exact_prefix_block))
                })
        }
        LayoutBlock::SectionBreak(section) => {
            section.break_type != Some(SectionBreakType::Continuous)
                && section
                    .columns
                    .as_ref()
                    .is_none_or(|columns| columns.count == 1.0)
        }
        LayoutBlock::Image(image) => image.anchor.is_none(),
        LayoutBlock::PageBreak(_) => true,
        _ => false,
    }
}

/// Whether every body block passes [`exact_prefix_block`] and the supplied regions
/// describe every section, or none. Header extension gives each supplied section its
/// region's margins and the body's final section the last region's, so a cut ending in
/// a section past them would not lay it out as the whole body does.
fn exact_prefix_body(regions: &DocumentRegions, blocks: &[LayoutBlock]) -> bool {
    blocks.iter().all(exact_prefix_block)
        && (regions.sections.is_empty() || regions.sections.len() > section_breaks(blocks))
}

fn section_breaks(blocks: &[LayoutBlock]) -> usize {
    blocks
        .iter()
        .filter(|block| matches!(block, LayoutBlock::SectionBreak(_)))
        .count()
}

/// The layout options of the document cut after section `last`, which then
/// lays out as the final section.
fn options_through_section(
    request: &crate::docx_layout::types::LayoutOptions,
    regions: &DocumentRegions,
    last: usize,
) -> crate::docx_layout::types::LayoutOptions {
    let through = DocumentRegions {
        sections: regions.sections.iter().take(last + 1).cloned().collect(),
        even_and_odd_headers: regions.even_and_odd_headers,
        ..DocumentRegions::default()
    };
    let mut options = request.clone();
    apply_section_geometry_to_blocks::<LayoutBlock>(&mut [], &mut options, &through);
    options
}

/// Each section of the whole body as its pagination opens it, so a body cut
/// inside any section lays that section out as the whole body does.
struct BodySections {
    options: crate::docx_layout::types::LayoutOptions,
    /// The geometry and start of each section a body break ends.
    ended: Vec<(SectionLayoutConfig, Option<SectionBreakType>)>,
}

impl BodySections {
    fn new(blocks: &[LayoutBlock], options: &crate::docx_layout::types::LayoutOptions) -> Self {
        let mut size = options.page_size.clone().unwrap_or(DEFAULT_PAGE_SIZE);
        let mut margins =
            crate::docx_layout::section_breaks::resolve_page_margins(options.margins.as_ref());
        let ended = blocks
            .iter()
            .filter_map(|block| match block {
                LayoutBlock::SectionBreak(section) => Some(section),
                _ => None,
            })
            .map(|section| {
                size = section.page_size.clone().unwrap_or_else(|| size.clone());
                margins = section.margins.clone().unwrap_or_else(|| margins.clone());
                let config = SectionLayoutConfig {
                    page_size: size.clone(),
                    margins: margins.clone(),
                    columns: section.columns.clone(),
                };
                (config, section.break_type)
            })
            .collect();
        Self {
            options: options.clone(),
            ended,
        }
    }

    /// The options of the body cut inside section `last`, which then lays
    /// out as its final section.
    fn through(&self, last: usize) -> crate::docx_layout::types::LayoutOptions {
        let mut options = self.options.clone();
        if let Some((config, start)) = self.ended.get(last) {
            options.final_page_size = Some(config.page_size.clone());
            options.final_margins = Some(config.margins.clone());
            options.columns.clone_from(&config.columns);
            options.body_break_type = *start;
        }
        options
    }

    fn widest_page(&self) -> f64 {
        let last = self
            .options
            .final_page_size
            .as_ref()
            .or(self.options.page_size.as_ref())
            .map_or(DEFAULT_PAGE_SIZE.w, |size| size.w);
        self.ended
            .iter()
            .map(|(config, _)| config.page_size.w)
            .fold(last, f64::max)
    }
}

/// Keeps the first `pages` pages of an exact prefix pass and the damage it
/// records on them; false, leaving the pass whole, when it did not lay out two
/// pages past them.
fn cut_exact_prefix(pagination: &mut PaginationState, pages: usize) -> bool {
    let layout = pagination
        .layout
        .as_mut()
        .expect("layout retained after successful pagination");
    if layout.pages.len() < pages + 2 {
        return false;
    }
    layout.pages.truncate(pages);
    pagination.rebuilt_page_start = pagination.rebuilt_page_start.min(pages);
    pagination.rebuilt_page_end = pagination.rebuilt_page_end.min(pages);
    for range in &mut pagination.rebuilt_page_ranges {
        range.start = range.start.min(pages);
        range.end = range.end.min(pages);
    }
    pagination
        .rebuilt_page_ranges
        .retain(|range| !range.is_empty());
    pagination
        .display_rebuilt_pages
        .retain(|&page| page < pages);
    pagination.note_changed_pages.retain(|&page| page < pages);
    pagination.note_anchor_pages.retain(|&page| page < pages);
    if let Some(restamped) = &mut pagination.restamped_pages {
        restamped.retain(|&page| page < pages);
    }
    true
}

/// Measures leading blocks until their pagination runs two pages past
/// `pages` outside a section with columns, far enough that no later block
/// moves the first `pages` pages.
/// Returns the extents of the measured prefix; all blocks when it never does.
/// With `anchored` objects the prefix is measured whole each time it grows: a
/// float applies from its anchor on, using the complete document's width policy.
#[allow(clippy::too_many_arguments)]
fn measure_page_prefix_plain(
    blocks: &mut [LayoutBlock],
    widths: &[f64],
    float_width_policy: FloatWidthPolicy,
    table_wrap_frames: &[impl Copy + Into<TableMeasurementFrame>],
    measurement: &crate::docx_layout::measure_blocks::MeasurementConfig,
    geometry: &crate::docx_layout::measure_blocks::FloatPageGeometry,
    through: &dyn Fn(usize) -> crate::docx_layout::types::LayoutOptions,
    pages: usize,
    anchored: bool,
) -> Result<(Vec<BlockExtent>, Vec<FontChainDependencies>), String> {
    let mut measures = Vec::new();
    let mut dependencies = Vec::new();
    let mut step = 32;
    loop {
        let start = measures.len();
        let end = prefix_boundary(blocks, (start + step).min(blocks.len()));
        if anchored {
            let mut prefix = blocks[..end].to_vec();
            let mut flow = crate::docx_layout::measure_blocks::FloatFlow::with_width_policy(
                &prefix,
                &widths[..end],
                float_width_policy,
                &table_wrap_frames[..end],
                measurement,
                Some(geometry),
            )?;
            flow.measure_until(&mut prefix, &widths[..end], measurement, end)?;
            dependencies = flow.font_dependencies().to_vec();
            measures = flow.into_extents();
            for (block, measured) in blocks.iter_mut().zip(prefix) {
                *block = measured;
            }
        } else {
            let mut flow = crate::docx_layout::measure_blocks::FloatFlow::with_width_policy(
                &blocks[start..end],
                &widths[start..end],
                float_width_policy,
                &table_wrap_frames[start..end],
                measurement,
                Some(geometry),
            )?;
            flow.measure_until(
                &mut blocks[start..end],
                &widths[start..end],
                measurement,
                end - start,
            )?;
            dependencies.extend_from_slice(flow.font_dependencies());
            measures.extend(flow.into_extents());
        }
        if end == blocks.len() {
            return Ok((measures, dependencies));
        }
        let options = through(section_breaks(&blocks[..end]));
        // Columns are balanced over their whole section, so no prefix ends inside one.
        if options
            .columns
            .as_ref()
            .is_some_and(|columns| columns.count > 1.0)
        {
            step *= 2;
            continue;
        }
        let mut probe = LayoutInput {
            measured: blocks[..end]
                .iter()
                .zip(&measures)
                .map(|(block, measure)| MeasuredBlock {
                    block: block.clone(),
                    measure: measure.clone(),
                })
                .collect(),
            options,
        };
        let probed =
            crate::docx_layout::place::layout_document(&mut probe).map_err(layout_error_message)?;
        if probed.pages.len() >= pages + 2 {
            return Ok((measures, dependencies));
        }
        step *= 2;
    }
}

#[allow(clippy::too_many_arguments)]
fn measure_page_prefix(
    blocks: &mut [LayoutBlock],
    widths: &[f64],
    float_width_policy: FloatWidthPolicy,
    table_wrap_frames: &[impl Copy + Into<TableMeasurementFrame>],
    measurement: &crate::docx_layout::measure_blocks::MeasurementConfig,
    geometry: &crate::docx_layout::measure_blocks::FloatPageGeometry,
    through: &dyn Fn(usize) -> crate::docx_layout::types::LayoutOptions,
    pages: usize,
    anchored: bool,
    trigger: RelayoutTrigger,
) -> Result<(Vec<BlockExtent>, Vec<FontChainDependencies>), String> {
    let _ = trigger;
    measure_page_prefix_plain(
        blocks,
        widths,
        float_width_policy,
        table_wrap_frames,
        measurement,
        geometry,
        through,
        pages,
        anchored,
    )
}

/// A wrapped shape whose horizontal position depends on the page it lands on.
fn wraps_by_page_side(shape: &crate::docx_layout::types::ShapeBlock) -> bool {
    let Some(horizontal) = shape
        .position
        .as_ref()
        .and_then(|position| position.horizontal.as_ref())
    else {
        return false;
    };
    matches!(
        shape.wrap_type.as_deref(),
        Some("square" | "tight" | "through" | "topAndBottom")
    ) && (horizontal.align.as_deref() == Some("inside")
        || matches!(
            horizontal.relative_to.as_deref(),
            Some("insideMargin" | "outsideMargin")
        ))
}

/// What each page's note areas show, which an edit elsewhere can change.
fn note_page_keys_plain(layout: Option<&Layout>) -> Vec<Option<Vec<NoteAreaContract>>> {
    layout.map_or_else(Vec::new, |layout| {
        layout
            .pages
            .iter()
            .map(|page| page.note_areas.clone())
            .collect()
    })
}

/// The note areas of a layout's pages, taken out of it, and the serial of the measured content
/// each note's item carries when known.
#[derive(Default)]
struct PreviousNoteAreas {
    pages: Vec<Option<Vec<NoteAreaContract>>>,
    serials: Option<HashMap<i64, u64>>,
}

/// Takes the retained layout's note areas out, with their serials when they describe it.
fn take_note_areas(pagination: &mut PaginationState) -> PreviousNoteAreas {
    let serials = pagination
        .note_item_serials
        .take()
        .and_then(|(epoch, serials)| (epoch == pagination.layout_epoch).then_some(serials));
    let pages = pagination.layout.as_mut().map_or_else(Vec::new, |layout| {
        layout
            .pages
            .iter_mut()
            .map(|page| page.note_areas.take())
            .collect()
    });
    PreviousNoteAreas { pages, serials }
}

/// Serials for measured note content, unique across engines.
static NOTE_CONTENT_SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn next_note_content_serial() -> u64 {
    NOTE_CONTENT_SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// The map id of the note a note area's item shows.
fn note_item_map_id(item: &crate::docx_layout::types::NoteLayoutItemContract) -> Option<i64> {
    let kind = match item.kind.as_deref()? {
        "footnote" => NoteKind::Footnote,
        "endnote" => NoteKind::Endnote,
        _ => return None,
    };
    Some(crate::docx_layout::footnotes::note_reference_map_id(
        item.id?, kind,
    ))
}

type NoteItemContent = (Vec<serde_json::Value>, Vec<serde_json::Value>);

/// [`attach_note_areas`] for a layout whose pages carry no note areas yet, which takes each
/// item's blocks and measures from `previous` when they were made from the content of the
/// same serial, `serials` giving each of `contents`' own. Returns, against the note areas
/// `previous` held at the same index, the pages whose note areas differ and those whose notes'
/// references alone moved (see [`note_area_changes`]), and the serials the items now carry.
fn attach_note_areas_reusing(
    layout: &mut Layout,
    page_note_map: &OrderedMap<u32, Vec<i64>>,
    contents: &[crate::docx_layout::footnotes::NoteContent],
    serials: &[Option<u64>],
    separator_heights: &NoteSeparatorHeights,
    regions: &DocumentRegions,
    previous: PreviousNoteAreas,
) -> ((Vec<usize>, Vec<usize>), HashMap<i64, u64>) {
    let PreviousNoteAreas {
        pages: mut previous_pages,
        serials: previous_serials,
    } = previous;
    let mut by_id = HashMap::new();
    let mut current = HashMap::new();
    for (content, serial) in contents.iter().zip(serials) {
        by_id.insert(content.map_id(), content);
        match serial {
            Some(serial) => current.insert(content.map_id(), *serial),
            None => current.remove(&content.map_id()),
        };
    }
    let reusable = |map_id: i64| {
        current.get(&map_id).is_some_and(|serial| {
            previous_serials
                .as_ref()
                .and_then(|serials| serials.get(&map_id))
                == Some(serial)
        })
    };
    let mut previous_content: Vec<Vec<Vec<(Option<i64>, Option<NoteItemContent>)>>> =
        previous_pages
            .iter_mut()
            .map(|areas| {
                areas
                    .iter_mut()
                    .flatten()
                    .map(|area| {
                        area.notes
                            .iter_mut()
                            .flatten()
                            .map(|item| {
                                let content = match (item.blocks.take(), item.measures.take()) {
                                    (Some(blocks), Some(measures)) => Some((blocks, measures)),
                                    (blocks, measures) => {
                                        item.blocks = blocks;
                                        item.measures = measures;
                                        None
                                    }
                                };
                                (note_item_map_id(item), content)
                            })
                            .collect()
                    })
                    .collect()
            })
            .collect();
    attach_note_areas_with(
        layout,
        page_note_map,
        contents,
        separator_heights,
        regions,
        note_item_outline,
    );
    let mut converted: HashMap<i64, NoteItemContent> = HashMap::new();
    let convert = |converted: &mut HashMap<i64, NoteItemContent>, map_id: i64| {
        if !converted.contains_key(&map_id)
            && let Some(content) = by_id.get(&map_id)
        {
            converted.insert(map_id, note_item_content(content));
        }
    };
    let mut changed = Vec::new();
    let mut moved_anchors = Vec::new();
    let mut occurrences: HashMap<i64, usize> = HashMap::new();
    for (index, page) in layout.pages.iter().enumerate() {
        let new_items = page
            .note_areas
            .iter()
            .flatten()
            .map(|area| area.notes.iter().flatten().filter_map(note_item_map_id));
        for map_id in new_items.flatten() {
            *occurrences.entry(map_id).or_default() += 1;
        }
        // The outlines carry no content: compare them, then the content apart.
        let outlines = previous_pages
            .get(index)
            .map_or(NoteAreasChange::Changed, |areas| {
                note_areas_change(areas, &page.note_areas)
            });
        let same_content =
            outlines != NoteAreasChange::Changed
                && previous_pages.get(index).is_some_and(|_| {
                    page.note_areas
                        .iter()
                        .flatten()
                        .zip(&previous_content[index])
                        .all(|(area, previous)| {
                            area.notes.iter().flatten().zip(previous).all(
                                |(item, (_, previous))| {
                                    let Some(map_id) = note_item_map_id(item) else {
                                        return previous.is_none();
                                    };
                                    reusable(map_id) || {
                                        convert(&mut converted, map_id);
                                        converted.get(&map_id) == previous.as_ref()
                                    }
                                },
                            )
                        })
                });
        match outlines {
            _ if !same_content => changed.push(index),
            NoteAreasChange::Same => {}
            NoteAreasChange::AnchorsMoved => moved_anchors.push(index),
            NoteAreasChange::Changed => changed.push(index),
        }
    }
    let mut previous_by_id: HashMap<i64, NoteItemContent> = HashMap::new();
    for (map_id, content) in previous_content.iter_mut().flatten().flatten() {
        if let Some(map_id) = *map_id
            && reusable(map_id)
            && !previous_by_id.contains_key(&map_id)
            && let Some(content) = content.take()
        {
            previous_by_id.insert(map_id, content);
        }
    }
    for item in layout
        .pages
        .iter_mut()
        .flat_map(|page| page.note_areas.iter_mut().flatten())
        .flat_map(|area| area.notes.iter_mut().flatten())
    {
        let Some(map_id) = note_item_map_id(item) else {
            continue;
        };
        let remaining = occurrences.entry(map_id).or_default();
        *remaining = remaining.saturating_sub(1);
        let last = *remaining == 0;
        let content = if previous_by_id.contains_key(&map_id) {
            if last {
                previous_by_id.remove(&map_id)
            } else {
                previous_by_id.get(&map_id).cloned()
            }
        } else {
            convert(&mut converted, map_id);
            if last {
                converted.remove(&map_id)
            } else {
                converted.get(&map_id).cloned()
            }
        };
        let (blocks, measures) = content.unwrap_or_default();
        item.blocks = Some(blocks);
        item.measures = Some(measures);
    }
    ((changed, moved_anchors), current)
}

/// How a page's note areas changed between two layouts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NoteAreasChange {
    Same,
    /// Only where the notes' references sit: the same areas, notes, content, labels,
    /// windows and heights, each anchor present in both or neither. The display builds such
    /// areas alike but for the backlink anchors, which
    /// [`docx_layout::display_list::refresh_note_region_anchors`] rewrites in place.
    AnchorsMoved,
    Changed,
}

fn note_areas_change(
    previous: &Option<Vec<NoteAreaContract>>,
    next: &Option<Vec<NoteAreaContract>>,
) -> NoteAreasChange {
    /// Whether two notes match but for their anchors, and if so whether those moved.
    fn note_change(
        previous: &NoteLayoutItemContract,
        next: &NoteLayoutItemContract,
    ) -> Option<bool> {
        let NoteLayoutItemContract {
            kind,
            id,
            display_label,
            blocks,
            measures,
            blocks_from,
            height,
            anchor_doc_start,
            anchor_doc_end,
            custom_mark_follows,
            block_start,
            line_start,
            block_end,
            line_end,
        } = previous;
        (*kind == next.kind
            && *id == next.id
            && *display_label == next.display_label
            && *height == next.height
            && *blocks_from == next.blocks_from
            && anchor_doc_start.is_some() == next.anchor_doc_start.is_some()
            && anchor_doc_end.is_some() == next.anchor_doc_end.is_some()
            && *custom_mark_follows == next.custom_mark_follows
            && *block_start == next.block_start
            && *line_start == next.line_start
            && *block_end == next.block_end
            && *line_end == next.line_end
            && *blocks == next.blocks
            && *measures == next.measures)
            .then(|| {
                *anchor_doc_start != next.anchor_doc_start || *anchor_doc_end != next.anchor_doc_end
            })
    }
    fn area_change(previous: &NoteAreaContract, next: &NoteAreaContract) -> Option<bool> {
        let NoteAreaContract {
            page_index,
            section_id,
            kind,
            placement,
            y,
            height,
            columns,
            separator,
            notes,
            continuation,
            x,
            width,
        } = previous;
        let same_frame = *page_index == next.page_index
            && *section_id == next.section_id
            && *kind == next.kind
            && *placement == next.placement
            && *y == next.y
            && *height == next.height
            && *columns == next.columns
            && *continuation == next.continuation
            && *x == next.x
            && *width == next.width
            && *separator == next.separator;
        match (notes, &next.notes) {
            _ if !same_frame => None,
            (Some(previous), Some(next)) if previous.len() == next.len() => previous
                .iter()
                .zip(next)
                .try_fold(false, |moved, (previous, next)| {
                    Some(note_change(previous, next)? | moved)
                }),
            (None, None) => Some(false),
            _ => None,
        }
    }
    let moved = match (previous, next) {
        (None, None) => Some(false),
        (Some(previous), Some(next)) if previous.len() == next.len() => previous
            .iter()
            .zip(next)
            .try_fold(false, |moved, (previous, next)| {
                Some(area_change(previous, next)? | moved)
            }),
        _ => None,
    };
    match moved {
        Some(false) => NoteAreasChange::Same,
        Some(true) => NoteAreasChange::AnchorsMoved,
        None => NoteAreasChange::Changed,
    }
}

/// Of `pages` pages, given how each one's note areas changed, those the display rebuilds,
/// and those whose notes' references alone moved, whose regions take the new anchors in place.
fn note_area_changes(
    pages: usize,
    change: impl Fn(usize) -> NoteAreasChange,
) -> (Vec<usize>, Vec<usize>) {
    let mut changed = Vec::new();
    let mut moved_anchors = Vec::new();
    for index in 0..pages {
        match change(index) {
            NoteAreasChange::Same => {}
            NoteAreasChange::AnchorsMoved => moved_anchors.push(index),
            NoteAreasChange::Changed => changed.push(index),
        }
    }
    (changed, moved_anchors)
}

/// [`note_area_changes`] between two pages' lists of note areas, by index.
fn note_area_changes_between(
    previous: &[Option<Vec<NoteAreaContract>>],
    next: &[Option<Vec<NoteAreaContract>>],
) -> (Vec<usize>, Vec<usize>) {
    note_area_changes(next.len(), |index| {
        previous
            .get(index)
            .map_or(NoteAreasChange::Changed, |areas| {
                note_areas_change(areas, &next[index])
            })
    })
}

fn float_geometry_key(geometry: &crate::docx_layout::measure_blocks::FloatPageGeometry) -> [f64; 5] {
    [
        geometry.page_width,
        geometry.margin_left,
        geometry.page_height,
        geometry.margin_top,
        geometry.content_height,
    ]
}

/// Whether any block holds an object that may float, whether or not it forms
/// a zone at the body's first width.
fn anchors_objects(blocks: &[LayoutBlock]) -> bool {
    blocks.iter().any(|block| match block {
        LayoutBlock::Paragraph(paragraph) => paragraph.runs.iter().any(|run| {
            matches!(
                run,
                crate::docx_layout::types::Run::Image(image)
                    if image.position.is_some()
                        || image.wrap_type.is_some()
                        || image.display_mode.as_deref() == Some("float")
            )
        }),
        LayoutBlock::Table(table) => table.floating.is_some(),
        LayoutBlock::TextBox(_) | LayoutBlock::Shape(_) => true,
        _ => false,
    })
}

/// Whether every float in `blocks` hangs from the text before it, so a float
/// past a prefix cannot reach back into its pages, and no float waits on the
/// page-side wrapping that settles only after the whole body is placed.
fn floats_follow_the_text(blocks: &[LayoutBlock]) -> bool {
    fn text_relative(position: Option<&crate::docx_layout::types::ImageRunPosition>) -> bool {
        position.is_none_or(|position| {
            position
                .vertical
                .as_ref()
                .and_then(|vertical| vertical.relative_to.as_deref())
                .is_some_and(|relative_to| matches!(relative_to, "paragraph" | "line"))
        })
    }
    blocks.iter().all(|block| match block {
        LayoutBlock::Paragraph(paragraph) => paragraph.runs.iter().all(|run| match run {
            crate::docx_layout::types::Run::Image(image) => text_relative(image.position.as_ref()),
            _ => true,
        }),
        LayoutBlock::Table(table) => table
            .floating
            .as_ref()
            .is_none_or(|floating| floating.vert_anchor.as_deref() == Some("text")),
        LayoutBlock::TextBox(text_box) => text_relative(text_box.position.as_ref()),
        LayoutBlock::Shape(shape) => {
            text_relative(shape.position.as_ref()) && !wraps_by_page_side(shape)
        }
        _ => true,
    })
}

fn unequal_column_blocks<'a>(
    blocks: impl Iterator<Item = &'a LayoutBlock> + Clone,
    options: &crate::docx_layout::types::LayoutOptions,
    regions: &DocumentRegions,
) -> Vec<bool> {
    let region_indices = section_region_indices(blocks.clone());
    let breaks: Vec<_> = blocks
        .clone()
        .filter_map(|block| match block {
            LayoutBlock::SectionBreak(section) => Some(section),
            _ => None,
        })
        .collect();
    let mut section_index = 0;
    blocks
        .map(|block| {
            let region_index = region_indices
                .as_ref()
                .map_or(section_index, |indices| indices[section_index]);
            let columns = breaks
                .get(section_index)
                .is_none_or(|section| !section.is_self_describing())
                .then(|| regions.sections.get(region_index))
                .flatten()
                .and_then(|section| section.columns.as_ref())
                .or_else(|| {
                    breaks
                        .get(section_index)
                        .and_then(|section| section.columns.as_ref())
                })
                .or(options.columns.as_ref());
            let unequal = columns
                .is_some_and(|columns| columns.count > 1.0 && columns.equal_width == Some(false));
            if matches!(block, LayoutBlock::SectionBreak(_)) {
                section_index += 1;
            }
            unequal
        })
        .collect()
}

fn placed_column_measurement_frames(
    input: &LayoutInput,
    layout: &Layout,
    recorded: &[(BlockId, f64)],
    unequal: &[bool],
    widths: &mut [f64],
) -> BTreeMap<usize, Vec<ColumnWidthBand>> {
    let indices: HashMap<_, _> = input
        .measured
        .iter()
        .enumerate()
        .filter_map(|(index, measured)| {
            measured
                .block
                .block_id()
                .map(|id| (block_key(id).into_owned(), index))
        })
        .collect();
    let mut seen = HashSet::new();
    for (id, width) in recorded {
        if let Some(&index) = indices.get(block_key(id).as_ref())
            && unequal[index]
            && seen.insert(index)
        {
            widths[index] = *width;
        }
    }
    let mut bands = BTreeMap::<usize, Vec<ColumnWidthBand>>::new();
    for fragment in layout.pages.iter().flat_map(|page| &page.fragments) {
        let crate::docx_layout::types::Fragment::Paragraph(fragment) = fragment else {
            continue;
        };
        let Some(&index) = indices.get(block_key(&fragment.block_id).as_ref()) else {
            continue;
        };
        if !unequal[index] {
            continue;
        }
        let BlockExtent::Paragraph(measure) = &input.measured[index].measure else {
            continue;
        };
        let before = match &input.measured[index].block {
            LayoutBlock::Paragraph(block) => {
                crate::docx_layout::paragraph_spacing::get_spacing_before(block)
            }
            _ => 0.0,
        };
        let height = |end: usize| {
            measure
                .lines
                .iter()
                .take(end)
                .map(|line| line.line_height + line.float_skip_before.unwrap_or(0.0))
                .sum::<f64>()
        };
        widths[index] = widths[index].max(fragment.width);
        bands.entry(index).or_default().push(ColumnWidthBand {
            top: if fragment.from_line == 0 {
                0.0
            } else {
                height(fragment.from_line) + before
            },
            bottom: height(fragment.to_line) + before,
            width: fragment.width,
        });
    }
    bands.retain(|index, bands| {
        if bands.iter().all(|band| band.width == widths[*index]) {
            return false;
        }
        if let Some(last) = bands.last_mut() {
            last.bottom = f64::INFINITY;
        }
        true
    });
    bands
}

/// Wrap phases each pinned picture frame adds to the phase budget.
const PIN_RECOVERY_PHASES: usize = 2;

/// Whether wrapping stabilization can remeasure these blocks.
fn flow_wrapping_remeasures<'a>(
    blocks: impl Iterator<Item = &'a LayoutBlock> + Clone,
    options: &crate::docx_layout::types::LayoutOptions,
    regions: &DocumentRegions,
) -> bool {
    blocks
        .clone()
        .any(|block| matches!(block, LayoutBlock::Shape(shape) if wraps_by_page_side(shape)))
        || unequal_column_blocks(blocks.clone(), options, regions).contains(&true)
        || continuous_pictures(blocks, options)
}

/// Whether the body holds a continuous section break and a picture.
fn continuous_pictures<'a>(
    mut blocks: impl Iterator<Item = &'a LayoutBlock> + Clone,
    options: &crate::docx_layout::types::LayoutOptions,
) -> bool {
    let has_continuous = options.body_break_type == Some(SectionBreakType::Continuous)
        || blocks.clone().any(|block| {
            matches!(
                block,
                LayoutBlock::SectionBreak(section)
                    if section.break_type == Some(SectionBreakType::Continuous)
            )
        });
    has_continuous && blocks.any(|block| picture_paragraph(block).is_some())
}

/// The id of `block` when it is a paragraph holding a picture.
fn picture_paragraph(block: &LayoutBlock) -> Option<Cow<'_, str>> {
    match block {
        LayoutBlock::Paragraph(paragraph)
            if paragraph
                .runs
                .iter()
                .any(|run| matches!(run, Run::Image(_))) =>
        {
            Some(block_key(&paragraph.id))
        }
        _ => None,
    }
}

/// Whether a picture paragraph of `blocks` lies where `side_margin_changes`
/// marks a continuous section that moved a side margin or changed the page
/// width: only there does a picture take the frame it lands in.
fn feeds_back_pictures<'a>(
    blocks: impl IntoIterator<Item = &'a LayoutBlock>,
    side_margin_changes: &[bool],
) -> bool {
    blocks
        .into_iter()
        .zip(side_margin_changes)
        .any(|(block, &changed)| changed && picture_paragraph(block).is_some())
}

/// The frame and page width each picture paragraph of a body with continuous
/// sections was measured in, by block id. A picture without an entry measured in
/// no frame, as [`region_table_measurement_frames`] leaves every block.
type PictureFrames = HashMap<String, (crate::docx_layout::types::HorizontalFrame, f64)>;

/// Gives each picture paragraph in `frames` that `side_margin_changes` marks the
/// frame `pictures` records for it, or no frame when it records none.
fn seed_picture_frames<'a>(
    blocks: impl IntoIterator<Item = &'a LayoutBlock>,
    frames: &mut [TableMeasurementFrame],
    pictures: &PictureFrames,
    side_margin_changes: &[bool],
) {
    for ((block, frame), &changed) in blocks.into_iter().zip(frames).zip(side_margin_changes) {
        if !changed {
            continue;
        }
        if let Some(id) = picture_paragraph(block) {
            let placed = pictures.get(id.as_ref());
            frame.horizontal_frame = placed.map(|(frame, _)| *frame);
            frame.page_width = placed.map(|(_, width)| *width);
        }
    }
}

/// The frame and page width the first fragment of each picture paragraph that
/// `side_margin_changes` marks lands in on `layout`.
fn placed_pictures(
    input: &LayoutInput,
    layout: &Layout,
    side_margin_changes: &[bool],
) -> PictureFrames {
    let ids: HashSet<_> = input
        .measured
        .iter()
        .zip(side_margin_changes)
        .filter(|(_, changed)| **changed)
        .filter_map(|(measured, _)| picture_paragraph(&measured.block))
        .collect();
    let mut first = HashMap::new();
    for page in &layout.pages {
        for fragment in &page.fragments {
            if let crate::docx_layout::types::Fragment::Paragraph(fragment) = fragment {
                let id = block_key(&fragment.block_id);
                if ids.contains(&id) && !first.contains_key(id.as_ref()) {
                    first.insert(id.into_owned(), (fragment.horizontal_frame, page.size.w));
                }
            }
        }
    }
    first
        .into_iter()
        .filter_map(|(id, (frame, width))| Some((id, (frame?, width))))
        .collect()
}

fn can_seed_picture_frames<'a>(
    blocks: impl Iterator<Item = &'a LayoutBlock> + Clone,
    options: &crate::docx_layout::types::LayoutOptions,
    regions: &DocumentRegions,
    side_margin_changes: &[bool],
) -> bool {
    continuous_pictures(blocks.clone(), options)
        && feeds_back_pictures(blocks.clone(), side_margin_changes)
        && !blocks.clone().any(|block| {
            matches!(block, LayoutBlock::Shape(shape) if wraps_by_page_side(shape))
                || couples_picture_flow(block)
                || !collect_note_refs(std::slice::from_ref(block)).is_empty()
        })
        && !unequal_column_blocks(blocks, options, regions).contains(&true)
}

fn couples_picture_flow(block: &LayoutBlock) -> bool {
    let LayoutBlock::Paragraph(paragraph) = block else {
        return false;
    };
    paragraph.runs.iter().any(|run| {
        let Run::Image(image) = run else {
            return false;
        };
        image
            .position
            .as_ref()
            .and_then(|position| position.vertical.as_ref())
            .is_some_and(|vertical| {
                matches!(vertical.relative_to.as_deref(), Some("margin" | "page"))
            })
    })
}

/// `frames`, with the frame and page width each picture paragraph that
/// `side_margin_changes` marks lands in on `layout`.
fn placed_picture_frames(
    input: &LayoutInput,
    layout: &Layout,
    frames: &[TableMeasurementFrame],
    side_margin_changes: &[bool],
) -> Vec<TableMeasurementFrame> {
    let mut placed_frames = frames.to_vec();
    seed_picture_frames(
        input.measured.iter().map(|measured| &measured.block),
        &mut placed_frames,
        &placed_pictures(input, layout, side_margin_changes),
        side_margin_changes,
    );
    placed_frames
}

#[cfg(any())]
thread_local! {
    /// Continuous-section picture checks against a pass's pagination: those
    /// that settled, and those that settled and paginated again.
    pub(crate) static PICTURE_SETTLES: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
}

/// The frames `frames` gives the picture paragraphs of `blocks`, by block id.
fn picture_frames_of<'a>(
    blocks: impl IntoIterator<Item = &'a LayoutBlock>,
    frames: &[TableMeasurementFrame],
) -> PictureFrames {
    blocks
        .into_iter()
        .zip(frames)
        .filter_map(|(block, frame)| {
            let id = picture_paragraph(block)?;
            Some((
                id.into_owned(),
                (frame.horizontal_frame?, frame.page_width?),
            ))
        })
        .collect()
}

struct UnframedPictureProbe {
    input: LayoutInput,
    matches_seed: bool,
    side_margin_changes: Vec<bool>,
}

/// Measures and places the first pass of a cold layout.
fn probe_unframed_pictures(
    input: &LayoutInput,
    measured_spacing: &[BlockSpacing],
    regions: &DocumentRegions,
    measurement: &crate::docx_layout::measure_blocks::MeasurementConfig,
    pictures: &PictureFrames,
) -> Result<UnframedPictureProbe, String> {
    let (widths, frames, side_margin_changes) = region_frames_with_side_margin_changes(
        input.measured.iter().map(|measured| &measured.block),
        input,
        regions,
    );
    let mut blocks: Vec<_> = input
        .measured
        .iter()
        .enumerate()
        .map(|(index, measured)| {
            let mut block = measured.block.clone();
            measured_spacing[index].restore(&mut block);
            block
        })
        .collect();
    let measures = crate::docx_layout::measure_blocks::measure_blocks_with_column_frames(
        &mut blocks,
        &widths,
        &frames,
        measurement,
        Some(&initial_float_page_geometry(input, regions)),
        &BTreeMap::new(),
        &BTreeMap::new(),
    )?;
    let spacing = PlacementSpacing::record(&blocks);
    let mut unframed = LayoutInput {
        measured: blocks
            .into_iter()
            .zip(measures)
            .map(|(block, measure)| MeasuredBlock { block, measure })
            .collect(),
        options: input.options.clone(),
    };
    let layout =
        crate::docx_layout::place::layout_document(&mut unframed).map_err(layout_error_message)?;
    let matches_seed = placed_pictures(&unframed, &layout, &side_margin_changes) == *pictures;
    spacing.restore(
        unframed
            .measured
            .iter_mut()
            .map(|measured| &mut measured.block),
    );
    Ok(UnframedPictureProbe {
        input: unframed,
        matches_seed,
        side_margin_changes,
    })
}

/// Re-measures the body until page-side shape offsets, unequal column widths
/// and the frames of pictures in continuous sections are those its blocks were
/// measured in. `pictures` holds the frames the pictures were measured in, and
/// on return the frames they settled in.
fn stabilize_flow_wrapping<F>(
    input: &mut LayoutInput,
    regions: &DocumentRegions,
    measurement: &crate::docx_layout::measure_blocks::MeasurementConfig,
    pictures: &mut PictureFrames,
    mut place: F,
) -> Result<bool, crate::docx_layout::LayoutError>
where
    F: FnMut(&mut LayoutInput, usize) -> Result<Layout, crate::docx_layout::LayoutError>,
{
    let shapes = input
        .measured
        .iter()
        .enumerate()
        .filter_map(|(index, measured)| match &measured.block {
            LayoutBlock::Shape(shape) if wraps_by_page_side(shape) => {
                Some((index, shape.id.clone()))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    let blocks = input.measured.iter().map(|measured| &measured.block);
    let unequal = unequal_column_blocks(blocks.clone(), &input.options, regions);
    let has_unequal = unequal.iter().any(|unequal| *unequal);
    let has_continuous_pictures = continuous_pictures(blocks, &input.options);
    if shapes.is_empty() && !has_unequal && !has_continuous_pictures {
        pictures.clear();
        return Ok(false);
    }
    // Re-measurement starts from the blocks as they were before placement, which
    // zeroes paragraph spacing in place. Most calls settle on the first placement,
    // so only that spacing is kept up front, and the blocks are copied when a
    // phase first re-measures.
    let spacing = PlacementSpacing::record(input.measured.iter().map(|measured| &measured.block));
    let mut blocks: Option<Vec<LayoutBlock>> = None;
    let (mut widths, mut table_wrap_frames, side_margin_changes) =
        region_frames_with_side_margin_changes(
            input.measured.iter().map(|measured| &measured.block),
            input,
            regions,
        );
    // Only pictures in a continuous section that moved a side margin or changed
    // the page width take the frame they land in; elsewhere they lay out as placed.
    let has_continuous_floats = has_continuous_pictures
        && feeds_back_pictures(
            input.measured.iter().map(|measured| &measured.block),
            &side_margin_changes,
        );
    if !has_continuous_floats {
        pictures.clear();
    }
    if shapes.is_empty() && !has_unequal && !has_continuous_floats {
        return Ok(false);
    }
    if has_continuous_floats {
        seed_picture_frames(
            input.measured.iter().map(|measured| &measured.block),
            &mut table_wrap_frames,
            pictures,
            &side_margin_changes,
        );
    }
    let settled = |input: &LayoutInput, frames: &[TableMeasurementFrame]| {
        if has_continuous_floats {
            picture_frames_of(
                input.measured.iter().map(|measured| &measured.block),
                frames,
            )
        } else {
            PictureFrames::new()
        }
    };
    let geometry = initial_float_page_geometry(input, regions);
    let mut previous_offsets = BTreeMap::new();
    let mut previous_bands = BTreeMap::new();
    let mut visited = if has_unequal || has_continuous_floats {
        vec![(
            previous_offsets.clone(),
            widths.clone(),
            previous_bands.clone(),
            table_wrap_frames.clone(),
        )]
    } else {
        Vec::new()
    };
    let picture_indices = if has_continuous_floats {
        input
            .measured
            .iter()
            .enumerate()
            .filter_map(|(index, measured)| picture_paragraph(&measured.block).map(|_| index))
            .filter(|&index| side_margin_changes[index])
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let mut pinned = BTreeSet::<usize>::new();
    let mut touched = false;
    let max_phases = if has_unequal || has_continuous_floats {
        MAX_WRAP_PHASES
    } else {
        (shapes.len() + 2).min(MAX_WRAP_PHASES)
    };
    #[cfg(any())]
    let max_phases = WRAP_PHASE_LIMIT.with(Cell::get).unwrap_or(max_phases);
    let mut recovery = 0;
    for phase in 0.. {
        if phase == max_phases + recovery {
            break;
        }
        let (layout, recorded) = if has_unequal {
            crate::docx_layout::place::layout_document_with_column_widths(input)?
        } else {
            (place(input, phase)?, Vec::new())
        };
        let mut next_widths = widths.clone();
        let mut bands =
            placed_column_measurement_frames(input, &layout, &recorded, &unequal, &mut next_widths);
        let offsets = shapes
            .iter()
            .filter_map(|(index, id)| {
                layout
                    .pages
                    .iter()
                    .flat_map(|page| &page.fragments)
                    .find_map(|fragment| {
                        let crate::docx_layout::types::Fragment::Shape(shape) = fragment else {
                            return None;
                        };
                        (shape.block_id == *id)
                            .then_some(shape.wrap_offset_x)
                            .flatten()
                            .map(|x| (*index, x))
                    })
            })
            .collect::<BTreeMap<_, _>>();
        let mut next_wrap_frames = if has_continuous_floats {
            placed_picture_frames(input, &layout, &table_wrap_frames, &side_margin_changes)
        } else {
            table_wrap_frames.clone()
        };
        for &index in &pinned {
            next_wrap_frames[index] = table_wrap_frames[index];
        }
        let frames_changed = next_wrap_frames != table_wrap_frames;
        if offsets == previous_offsets
            && next_widths == widths
            && bands == previous_bands
            && !frames_changed
        {
            *pictures = settled(input, &table_wrap_frames);
            return Ok(touched);
        }
        let repeated =
            visited
                .iter()
                .position(|(seen_offsets, seen_widths, seen_bands, seen_frames)| {
                    *seen_offsets == offsets
                        && *seen_widths == next_widths
                        && *seen_bands == bands
                        && *seen_frames == next_wrap_frames
                });
        let accept =
            has_unequal && !frames_changed && (repeated.is_some() || phase + 1 == max_phases);
        if let Some(first) = repeated.filter(|_| has_continuous_floats && !has_unequal) {
            let cycling = picture_indices
                .iter()
                .copied()
                .filter(|index| {
                    visited[first..]
                        .iter()
                        .any(|(_, _, _, frames)| frames[*index] != next_wrap_frames[*index])
                })
                .collect::<Vec<_>>();
            if cycling.is_empty() {
                break;
            }
            for index in cycling {
                pinned.insert(index);
                next_wrap_frames[index].horizontal_frame = None;
                next_wrap_frames[index].page_width = None;
            }
            visited.clear();
            recovery += PIN_RECOVERY_PHASES;
        }
        if accept {
            for (index, unequal) in unequal.iter().enumerate() {
                if !unequal {
                    continue;
                }
                let candidates = &visited[repeated.unwrap_or(0)..];
                if !candidates.iter().any(|(_, widths, previous_bands, _)| {
                    widths[index] != next_widths[index]
                        || previous_bands.get(&index) != bands.get(&index)
                }) {
                    continue;
                }
                let mut narrowest = next_widths[index];
                for (_, widths, bands, _) in candidates {
                    narrowest = narrowest.min(widths[index]);
                    for band in bands.get(&index).into_iter().flatten() {
                        narrowest = narrowest.min(band.width);
                    }
                }
                for band in bands.remove(&index).into_iter().flatten() {
                    narrowest = narrowest.min(band.width);
                }
                next_widths[index] = narrowest;
            }
        }
        if has_unequal || has_continuous_floats {
            visited.push((
                offsets.clone(),
                next_widths.clone(),
                bands.clone(),
                next_wrap_frames.clone(),
            ));
        }
        widths = next_widths;
        table_wrap_frames = next_wrap_frames;
        let blocks = blocks.get_or_insert_with(|| {
            let mut blocks = input
                .measured
                .iter()
                .map(|measured| measured.block.clone())
                .collect::<Vec<_>>();
            spacing.restore(&mut blocks);
            blocks
        });
        let measures = crate::docx_layout::measure_blocks::measure_blocks_with_column_frames(
            blocks,
            &widths,
            &table_wrap_frames,
            measurement,
            Some(&geometry),
            &offsets,
            &bands,
        )
        .map_err(crate::docx_layout::LayoutError::Invalid)?;
        for (measured, (block, measure)) in
            input.measured.iter_mut().zip(blocks.iter().zip(measures))
        {
            measured.block = block.clone();
            measured.measure = measure;
        }
        touched = true;
        if accept {
            *pictures = settled(input, &table_wrap_frames);
            return Ok(touched);
        }
        previous_offsets = offsets;
        previous_bands = bands;
    }
    exav_render_ooxml::shim::guard::left_out(exav_render_ooxml::shim::guard::Reason::LeftOut);
    *pictures = settled(input, &table_wrap_frames);
    Ok(touched)
}

/// Rounds of layout to settle the text around drawings.
const MAX_WRAP_PHASES: usize = 32;

/// Each header and footer variant `section` shows, with the story it takes.
fn header_footer_descriptors(
    section: &crate::docx_layout::regions::RegionSection,
    refs: HeaderFooterRefs,
) -> [(HeaderFooterKind, HeaderFooterType, Option<String>); 6] {
    let title_page = section.title_pg;
    let first_fallback = section.header_footer_refs.as_ref().filter(|_| !title_page);
    [
        (
            HeaderFooterKind::Header,
            HeaderFooterType::Default,
            refs.header_default
                .or_else(|| first_fallback?.header_first.clone()),
        ),
        (
            HeaderFooterKind::Header,
            HeaderFooterType::First,
            title_page.then_some(refs.header_first).flatten(),
        ),
        (
            HeaderFooterKind::Header,
            HeaderFooterType::Even,
            refs.header_even,
        ),
        (
            HeaderFooterKind::Footer,
            HeaderFooterType::Default,
            refs.footer_default
                .or_else(|| first_fallback?.footer_first.clone()),
        ),
        (
            HeaderFooterKind::Footer,
            HeaderFooterType::First,
            title_page.then_some(refs.footer_first).flatten(),
        ),
        (
            HeaderFooterKind::Footer,
            HeaderFooterType::Even,
            refs.footer_even,
        ),
    ]
}

/// Widens each section's margins by its headers and footers. An input cut inside
/// body section `cut` lays that section out as its final one.
fn extend_input_for_header_footer(
    input: &mut LayoutInput,
    regions: &DocumentRegions,
    variants: &[HeaderFooterVariant],
    cut: Option<usize>,
) {
    if regions.sections.is_empty() {
        return;
    }
    let fallback_size = input
        .options
        .page_size
        .clone()
        .unwrap_or(crate::docx_layout::types::Size {
            w: 816.0,
            h: 1056.0,
        });
    let fallback_margins =
        crate::docx_layout::section_breaks::resolve_page_margins(input.options.margins.as_ref());
    let mut refs = HeaderFooterRefs::default();
    let extended: Vec<_> = regions
        .sections
        .iter()
        .enumerate()
        .map(|(section_index, section)| {
            if let Some(authored) = &section.header_footer_refs {
                refs.inherit(authored);
            }
            let page_size = section
                .page_size
                .clone()
                .unwrap_or_else(|| fallback_size.clone());
            let requested = section.margins.as_ref().or(input.options.margins.as_ref());
            let margins = match requested {
                Some(signed) => {
                    let mut base = signed.clone();
                    if base.header.is_none() {
                        base.header = Some(signed.top.abs());
                    }
                    if base.footer.is_none() {
                        base.footer = Some(signed.bottom.abs());
                    }
                    base
                }
                None => fallback_margins.clone(),
            };
            let variant = |kind: HeaderFooterKind, hf_type: HeaderFooterType| {
                variants.iter().rfind(|variant| {
                    variant.sections.binary_search(&section_index).is_ok()
                        && variant.kind == kind
                        && variant.hf_type == hf_type
                })
            };
            let descriptors = header_footer_descriptors(section, refs.clone());
            let height = |kind: HeaderFooterKind, hf_type: HeaderFooterType| {
                variant(kind, hf_type)
                    .map(|variant| variant.flow_height)
                    .or_else(|| {
                        descriptors
                            .iter()
                            .any(|(candidate_kind, candidate_type, r_id)| {
                                *candidate_kind == kind
                                    && *candidate_type == hf_type
                                    && r_id.is_some()
                            })
                            .then_some(0.0)
                    })
            };
            let extend = |hf_type: HeaderFooterType| {
                let header = height(HeaderFooterKind::Header, hf_type);
                let footer = height(HeaderFooterKind::Footer, hf_type);
                extend_body_margins(&page_size, &margins, header, footer)
            };
            let float_bands = |hf_type: HeaderFooterType| {
                let mut bands: Vec<_> = [HeaderFooterKind::Header, HeaderFooterKind::Footer]
                    .into_iter()
                    .filter_map(|kind| variant(kind, hf_type))
                    .flat_map(|variant| {
                        header_footer_float_bands(
                            variant,
                            HeaderFooterMetrics {
                                kind: variant.kind,
                                page_size: &page_size,
                                margins: &margins,
                            },
                        )
                    })
                    .collect();
                bands.sort_by(|a, b| a.top.total_cmp(&b.top));
                bands
            };
            let even_and_odd =
                regions.even_and_odd_headers || section.even_and_odd_headers == Some(true);
            (
                extend(HeaderFooterType::Default),
                SectionPageMargins {
                    first: section.title_pg.then(|| extend(HeaderFooterType::First)),
                    even: even_and_odd.then(|| extend(HeaderFooterType::Even)),
                    restart: section.page_number_start(),
                },
                crate::docx_layout::types::SectionPageFloatBands {
                    default: float_bands(HeaderFooterType::Default),
                    first: section
                        .title_pg
                        .then(|| float_bands(HeaderFooterType::First)),
                    even: even_and_odd.then(|| float_bands(HeaderFooterType::Even)),
                    anchor_margins: Some(margins.clone()),
                },
            )
        })
        .collect();
    let (extended, bands): (Vec<_>, Vec<_>) = extended
        .into_iter()
        .map(|(margins, page_margins, float_bands)| (margins, (page_margins, float_bands)))
        .unzip();
    let (page_margins, float_bands): (Vec<_>, Vec<_>) = bands.into_iter().unzip();
    input.options.section_page_margins = page_margins
        .iter()
        .any(|margins| *margins != SectionPageMargins::default())
        .then_some(page_margins);
    input.options.section_page_float_bands = float_bands
        .iter()
        .any(|bands| {
            !bands.default.is_empty()
                || bands.first.as_ref().is_some_and(|bands| !bands.is_empty())
                || bands.even.as_ref().is_some_and(|bands| !bands.is_empty())
        })
        .then_some(float_bands);
    input.options.margins = input
        .measured
        .iter()
        .find_map(|measured| match &measured.block {
            LayoutBlock::SectionBreak(section) => Some(section),
            _ => None,
        })
        .filter(|section| section.is_self_describing())
        .and_then(|section| section.margins.clone())
        .or_else(|| extended.first().cloned());
    input.options.final_margins = cut
        .map_or(extended.last(), |section| extended.get(section))
        .cloned();
    let mut section_index = 0;
    let mut first_break = true;
    let mut section_size = fallback_size;
    let mut section_margins = fallback_margins;
    let mut physical_float_bands =
        section_region_indices(input.measured.iter().map(|measured| &measured.block))
            .map(|_| Vec::new());
    let caller_float_bands = physical_float_bands
        .as_ref()
        .and_then(|_| input.options.section_page_float_bands.clone());
    let mut physical_page_margins = physical_float_bands.as_ref().map(|_| Vec::new());
    let caller_page_margins = physical_page_margins
        .as_ref()
        .and_then(|_| input.options.section_page_margins.clone());
    for measured in &mut input.measured {
        let LayoutBlock::SectionBreak(section_break) = &mut measured.block else {
            continue;
        };
        let ends_first_section = first_break;
        first_break = false;
        if let Some(size) = &section_break.page_size {
            section_size.clone_from(size);
        }
        if let Some(margins) = &section_break.margins {
            section_margins.clone_from(margins);
        }
        if section_break.is_self_describing() {
            let section = regions
                .sections
                .get(section_index)
                .or_else(|| regions.sections.last());
            let mut margins = section_margins.clone();
            margins.header = section_break
                .margins
                .as_ref()
                .and_then(|margins| margins.header)
                .or_else(|| section.and_then(|section| section.margins.as_ref()?.header))
                .or_else(|| section.and_then(|section| section.header_distance))
                .or(margins.header)
                .or(Some(margins.top.abs()));
            margins.footer = section_break
                .margins
                .as_ref()
                .and_then(|margins| margins.footer)
                .or_else(|| section.and_then(|section| section.margins.as_ref()?.footer))
                .or_else(|| section.and_then(|section| section.footer_distance))
                .or(margins.footer)
                .or(Some(margins.bottom.abs()));
            if let Some(physical_float_bands) = &mut physical_float_bands {
                let bands = |hf_type| {
                    let mut bands: Vec<_> = variants
                        .iter()
                        .filter(|variant| {
                            variant.sections.binary_search(&section_index).is_ok()
                                && variant.hf_type == hf_type
                        })
                        .flat_map(|variant| {
                            header_footer_float_bands(
                                variant,
                                HeaderFooterMetrics {
                                    kind: variant.kind,
                                    page_size: &section_size,
                                    margins: &margins,
                                },
                            )
                        })
                        .collect();
                    bands.sort_by(|a, b| a.top.total_cmp(&b.top));
                    bands
                };
                physical_float_bands.push(crate::docx_layout::types::SectionPageFloatBands {
                    default: bands(HeaderFooterType::Default),
                    first: section
                        .is_some_and(|section| section.title_pg)
                        .then(|| bands(HeaderFooterType::First)),
                    even: (regions.even_and_odd_headers
                        || section
                            .is_some_and(|section| section.even_and_odd_headers == Some(true)))
                    .then(|| bands(HeaderFooterType::Even)),
                    anchor_margins: Some(margins.clone()),
                });
            }
            let extend = |hf_type| {
                let height = |kind| {
                    variants
                        .iter()
                        .rfind(|variant| {
                            variant.sections.binary_search(&section_index).is_ok()
                                && variant.kind == kind
                                && variant.hf_type == hf_type
                        })
                        .map_or(0.0, |variant| variant.flow_height)
                };
                extend_body_margins(
                    &section_size,
                    &margins,
                    height(HeaderFooterKind::Header),
                    height(HeaderFooterKind::Footer),
                )
            };
            if let Some(physical_page_margins) = &mut physical_page_margins {
                physical_page_margins.push(SectionPageMargins {
                    first: section
                        .is_some_and(|section| section.title_pg)
                        .then(|| extend(HeaderFooterType::First)),
                    even: (regions.even_and_odd_headers
                        || section
                            .is_some_and(|section| section.even_and_odd_headers == Some(true)))
                    .then(|| extend(HeaderFooterType::Even)),
                    restart: None,
                });
            }
            let extended_margins = extend(HeaderFooterType::Default);
            section_break.margins = Some(extended_margins.clone());
            if ends_first_section {
                input.options.margins = Some(extended_margins);
            }
            continue;
        }
        if let Some(margins) = extended.get(section_index) {
            section_break.margins = Some(margins.clone());
        }
        if let Some(physical_float_bands) = &mut physical_float_bands {
            physical_float_bands.push(
                caller_float_bands
                    .as_ref()
                    .and_then(|bands| bands.get(section_index))
                    .cloned()
                    .unwrap_or_default(),
            );
        }
        if let Some(physical_page_margins) = &mut physical_page_margins {
            physical_page_margins.push(
                caller_page_margins
                    .as_ref()
                    .and_then(|margins| margins.get(section_index))
                    .cloned()
                    .unwrap_or_default(),
            );
        }
        section_index += 1;
    }
    if let Some(mut physical_float_bands) = physical_float_bands {
        physical_float_bands.push(
            caller_float_bands
                .as_ref()
                .and_then(|bands| bands.get(section_index))
                .cloned()
                .unwrap_or_default(),
        );
        input.options.section_page_float_bands = physical_float_bands
            .iter()
            .any(|bands| {
                !bands.default.is_empty()
                    || bands.first.as_ref().is_some_and(|bands| !bands.is_empty())
                    || bands.even.as_ref().is_some_and(|bands| !bands.is_empty())
            })
            .then_some(physical_float_bands);
    }
    if let Some(mut physical_page_margins) = physical_page_margins {
        physical_page_margins.push(
            caller_page_margins
                .as_ref()
                .and_then(|margins| margins.get(section_index))
                .cloned()
                .unwrap_or_default(),
        );
        input.options.physical_section_page_margins = physical_page_margins
            .iter()
            .any(|margins| margins.first.is_some() || margins.even.is_some())
            .then_some(physical_page_margins);
    }
}

#[derive(Debug)]
struct MeasurementPatch {
    base_generation: u64,
    current_generation: u64,
    epochs: (u64, u64),
    block_count_before: usize,
    block_count_after: usize,
    replaced: std::ops::Range<usize>,
    old_blocks: Vec<Rc<LayoutBlock>>,
    shift: crate::docx_edit::bridge::preview::ParagraphEdit,
    shifted_version: Option<(usize, u64)>,
}

impl MeasurementPatch {
    fn advance(
        mut self,
        generations: (u64, u64),
        epochs: (u64, u64),
        block_count: usize,
        replaced: &std::ops::Range<usize>,
        shift: &crate::docx_edit::bridge::preview::ParagraphEdit,
    ) -> Option<Self> {
        if self.base_generation == self.current_generation
            || self.current_generation != generations.0
            || self.epochs.1 != epochs.0
            || self.block_count_before != self.block_count_after
            || self.block_count_after != block_count
            || self.replaced != *replaced
            || self.old_blocks.len() != replaced.len()
            || self.shift.raw.start != shift.raw.start
            || self.shift.pm.start != shift.pm.start
            || i64::from(self.shift.raw.end).checked_add(self.shift.delta)
                != Some(i64::from(shift.raw.end))
            || self.shift.pm.end.checked_add_signed(self.shift.delta) != Some(shift.pm.end)
        {
            return None;
        }
        self.shift.delta = self.shift.delta.checked_add(shift.delta)?;
        self.current_generation = generations.1;
        self.epochs.1 = epochs.1;
        Some(self)
    }
}

/// Each arena block's replay record, or `None` if its float state is unknown.
type FloatFlowSteps = Vec<Option<FloatFlowStep>>;

type ResidentMeasured = (Vec<MeasuredBlock>, Vec<Fingerprint>, FloatFlowSteps);

#[derive(Debug, Default)]
struct PaginationState {
    input: Option<LayoutInput>,
    /// Non-font measurement config and font-store identity of `input`.
    measured_with: Option<u64>,
    /// The body lowering a float document's `input` arena was measured from.
    lowered_from: Option<Rc<SharedBlocks>>,
    lowered_generation: Option<u64>,
    measurement_patch: Option<MeasurementPatch>,
    measured_shift_safe: Vec<Option<bool>>,
    /// The doc epoch and lowering map a resident edit path built `input` from.
    input_lowering: Option<(u64, Rc<LoweringMap>)>,
    retain_matches: Vec<Option<BlockCertificate>>,
    moved_blocks: BTreeSet<usize>,
    #[cfg(any())]
    retain_match_calls: u64,
    /// The widths, table frames, float geometry and width policy used to measure the arena,
    /// and whether floating zones shaped it.
    measured_widths: Vec<f64>,
    measured_grid_pitches: Vec<Option<f64>>,
    measured_font_dependencies: Vec<FontChainDependencies>,
    measured_font_chains: Option<BTreeMap<String, Vec<u32>>>,
    measured_table_wrap_frames: Vec<TableMeasurementFrame>,
    measured_side_margin_changes: Vec<bool>,
    measured_float_geometry: Option<[f64; 5]>,
    measured_float_width_policy: Option<FloatWidthPolicy>,
    measured_with_floats: bool,
    float_flow: FloatFlowSteps,
    /// The frames the arena's continuous-section pictures were measured and
    /// settled in, which the next pass measures its edited pictures in and settles
    /// them against.
    settled_picture_frames: PictureFrames,
    /// Pages whose note areas changed since the last display build.
    note_changed_pages: Vec<usize>,
    /// The serial of the measured content each note's item in the retained layout carries, by
    /// note map id, and the layout epoch they describe.
    note_item_serials: Option<(u64, HashMap<i64, u64>)>,
    /// Pages whose note areas, since the last display build, changed only in where their
    /// notes' references sit; the display rewrites their backlink anchors in place.
    note_anchor_pages: Vec<usize>,
    layout: Option<Layout>,
    checkpoints: Vec<LayoutCheckpoint>,
    region_placements: Vec<RegionPlacementState>,
    /// The note passes of the last plain relayout.
    note_passes: Option<RetainedNotePasses>,
    block_fingerprints: Vec<Fingerprint>,
    measured_spacing: Vec<BlockSpacing>,
    /// The flowed endnote blocks that end the last pass's arena, kept aside while the arena
    /// holds the body alone.
    flowed_tail: Option<FlowedTail>,
    options_fingerprint: u64,
    revision_preview_key: u64,
    /// The decisions [`Self::revision_preview_key`] identifies.
    revision_preview: BTreeMap<String, RevisionPreview>,
    /// The document epoch the retained input was lowered at.
    doc_epoch: u64,
    rebuilt_page_start: usize,
    rebuilt_page_end: usize,
    /// The pages the last pass placed afresh, within the range above.
    rebuilt_page_ranges: Vec<std::ops::Range<usize>>,
    display_rebuilt_pages: BTreeSet<usize>,
    display_layout_pending: bool,
    display_reuse_pending: bool,
    display_uses_region_path: bool,
    display_full_rebuild: bool,
    position_deltas: HashMap<String, i64>,
    last_incremental: bool,
    /// Pages whose stamps changed since the last display build, when known.
    restamped_pages: Option<BTreeSet<usize>>,
    layout_epoch: u64,
    pagination_calls: u64,
    incremental_pagination_calls: u64,
    pagination_blocks_placed: u64,
}

#[derive(Debug)]
struct FlowedTail {
    body_len: usize,
    /// Each flowed block with its fingerprint, at its index in the full arena, ascending.
    blocks: Vec<(usize, MeasuredBlock, Fingerprint)>,
    /// Each flowed block's fragment, at its page and its index among the page's fragments.
    fragments: Vec<(usize, usize, Fragment)>,
}

impl PaginationState {
    fn invalidate_measured_reuse(&mut self) {
        self.note_passes = None;
        self.measured_with = None;
        self.measured_table_wrap_frames.clear();
        self.settled_picture_frames.clear();
    }

    fn invalidate_checkpoints(&mut self) {
        self.checkpoints.clear();
        self.note_passes = None;
    }

    /// Takes the flowed endnote blocks out of the retained arena, so the next edit walks and
    /// measures the body alone; [`Self::restore_flowed_tail`] puts them back before that edit
    /// places, so placement still resumes from this pass.
    fn retain_body_only(&mut self, flow: &EndnoteFlow) {
        self.flowed_tail = None;
        let Some(input) = self.input.as_mut().filter(|_| !flow.is_empty()) else {
            return;
        };
        let len = input.measured.len();
        if self.block_fingerprints.len() != len
            || self.measured_spacing.len() != len
            || flow.inserted().last().is_some_and(|&last| last >= len)
        {
            remove_flowed(&mut input.measured, flow.inserted());
            remove_flowed(&mut self.block_fingerprints, flow.inserted());
            remove_flowed(&mut self.measured_spacing, flow.inserted());
            self.invalidate_checkpoints();
            self.region_placements.clear();
            return;
        }
        let mut blocks = Vec::with_capacity(flow.inserted().len());
        for &index in flow.inserted().iter().rev() {
            self.measured_spacing.remove(index);
            blocks.push((
                index,
                input.measured.remove(index),
                self.block_fingerprints.remove(index),
            ));
        }
        blocks.reverse();
        self.flowed_tail = Some(FlowedTail {
            body_len: input.measured.len(),
            blocks,
            fragments: Vec::new(),
        });
    }

    fn keep_flowed_fragments(&mut self, fragments: Vec<(usize, usize, Fragment)>) {
        match self.flowed_tail.as_mut() {
            Some(tail) => tail.fragments = fragments,
            None if !fragments.is_empty() => {
                self.invalidate_checkpoints();
                self.region_placements.clear();
            }
            None => {}
        }
    }

    /// Puts the blocks and fragments [`Self::retain_body_only`] took out back, so placement
    /// compares the retained pass with one that flows endnotes too.
    fn restore_flowed_tail(&mut self) {
        let Some(tail) = self.flowed_tail.take() else {
            return;
        };
        let restorable = self.input.as_ref().is_some_and(|input| {
            input.measured.len() == tail.body_len
                && self.block_fingerprints.len() == tail.body_len
                && self.measured_spacing.len() == tail.body_len
        }) && self.layout.as_ref().is_some_and(|layout| {
            tail.fragments.iter().all(|(page, index, _)| {
                layout
                    .pages
                    .get(*page)
                    .is_some_and(|page| *index <= page.fragments.len() + tail.fragments.len())
            })
        });
        if !restorable {
            self.invalidate_checkpoints();
            self.region_placements.clear();
            return;
        }
        let input = self.input.as_mut().expect("restorable input");
        let inserted: Vec<usize> = tail.blocks.iter().map(|(index, ..)| *index).collect();
        for (index, block, fingerprint) in tail.blocks {
            input.measured.insert(index, block);
            self.block_fingerprints.insert(index, fingerprint);
            self.measured_spacing.insert(index, BlockSpacing::None);
        }
        self.moved_blocks = std::mem::take(&mut self.moved_blocks)
            .into_iter()
            .map(|mut moved| {
                for &index in &inserted {
                    if index <= moved {
                        moved += 1;
                    }
                }
                moved
            })
            .collect();
        let layout = self.layout.as_mut().expect("restorable layout");
        for (page, index, fragment) in tail.fragments {
            let fragments = &mut layout.pages[page].fragments;
            fragments.insert(index.min(fragments.len()), fragment);
        }
    }

    fn set_font_dependencies(
        &mut self,
        dependencies: Vec<FontChainDependencies>,
        chains: Option<&BTreeMap<String, Vec<u32>>>,
    ) {
        self.measured_font_dependencies = dependencies;
        if self.measured_font_chains.as_ref() != chains {
            self.measured_font_chains = chains.cloned();
        }
    }

    fn limit_display_damage(&mut self) {
        if self.display_full_rebuild
            || self.display_rebuilt_pages.len() > MAX_RETAINED_DISPLAY_REBUILT_PAGES
        {
            self.display_full_rebuild = true;
            self.display_rebuilt_pages.clear();
            self.position_deltas.clear();
        }
    }

}

#[derive(Debug, Default)]
struct DisplayState {
    list: Option<DisplayList>,
    resident_input: Option<crate::docx_layout::display_list::ResidentDisplayInput>,
    frame_epoch: u64,
    display_builds: u64,
    binary_frame_epoch: u64,
    encoded_doc_epoch: u64,
    encoded_layout_epoch: u64,
    pages: Vec<FramePageSnapshot>,
    next_page_id: u64,
    font_cache_identity: Option<(u64, u64)>,
    font_chains: BTreeMap<String, Vec<u32>>,
    extras_fingerprint: u64,
    extras_json: Option<String>,
    /// The next frame is full whatever epoch the caller holds.
    fresh_base: bool,
    incremental_display_builds: u64,
    rebuilt_display_pages: u64,
    window: Option<std::ops::Range<usize>>,
    retain_built_pages: bool,
    windowed_incremental_builds: bool,
    /// Body range rect indexes kept between batches while their pages are unchanged.
    range_rect_pages: RefCell<crate::docx_layout::hit::RangeRectPages>,
}

/// Long-lived owner of the authoritative editing document and its retained
/// render projections.
///
/// The yrs transaction observer advances `doc_epoch` for every store-changing
/// local or remote commit. Render caches are generation-tagged instead of being
/// eagerly cleared, so an in-flight read can never publish blocks from a
/// different document generation.
pub struct EngineSession {
    doc: EditingDoc,
    doc_epoch: Rc<Cell<u64>>,
    typing_epoch: Cell<Option<u64>>,
    /// The document epoch a plain paragraph split through
    /// [`Self::split_resident_paragraph`] produced.
    split_epoch: Cell<Option<u64>>,
    typing_preserves_seeds: Cell<bool>,
    /// Whether the last resident keystroke was the first since a layout and
    /// landed in a body paragraph whose seed an earlier edit dropped.
    typing_reseeds: Cell<bool>,
    #[cfg(any())]
    force_legacy_lowering: Cell<bool>,
    certified_measurement_epoch: Cell<Option<u64>>,
    /// Whether the last pass verified its picture seeds against both placements.
    pictures_settled: Cell<bool>,
    measurement_patch_invalidated: Rc<Cell<bool>>,
    relayout_trigger: Rc<Cell<RelayoutTrigger>>,
    interactive_pending: Rc<Cell<bool>>,
    region_retention_valid: Rc<Cell<bool>>,
    // Kept alive for the lifetime of the document. Dropping it unregisters the
    // observer before the Rc epoch source is released.
    _doc_epoch_observer: crate::docx_edit::CommitHook,
    /// Commits that changed the document outside its stories, which note measurements
    /// outlive only while it holds.
    note_context: Rc<Cell<u64>>,
    _note_context_observer: crate::docx_edit::CommitHook,
    render: RefCell<RenderState>,
    note_separators: RefCell<Option<LoweredNoteSeparators>>,
    preview_font_requirements: RefCell<Option<PreviewFontRequirements>>,
    preview_locality: RefCell<Option<PreviewLocality>>,
    measurement: RefCell<MeasurementState>,
    #[cfg(any())]
    font_dependency_work: RefCell<FontDependencyWork>,
    regions: RefCell<Option<ResidentRegionState>>,
    plain_worker_measurement: RefCell<Option<PlainWorkerMeasurement>>,
    plain_headers_footers: RefCell<Option<serde_json::Value>>,
    pagination: Rc<RefCell<PaginationState>>,
    display: RefCell<DisplayState>,
    /// The resident caret head and the body or nested body story it lies in.
    resident_caret_head: RefCell<Option<(String, StickyIndex)>>,
    capture: RefCell<Option<LayoutCapture>>,
    /// A region layout measured a step at a time, between two of its steps.
    resumable: RefCell<Option<ResumableRegionLayout>>,
    /// Content fingerprints of measurement fonts, by font store and font id.
    font_fingerprints: RefCell<HashMap<(u64, u32), String>>,
    /// The document holds part of a package, such as a preview's first blocks.
    partial_document: Cell<bool>,
    /// Resident text edits re-lower only their paragraph when eligible.
    local_lowering: Cell<bool>,
    /// Body heading levels by paragraph id, for the document version they were read at.
    /// The body's headings, by the document version and body revision they were read at.
    page_text_headings: RefCell<Option<(PageTextHeadingsRead, Rc<HashMap<String, u8>>)>>,
    #[cfg(any())]
    preview_refresh: Cell<bool>,
}

struct RelayoutTriggerReset<'a>(&'a EngineSession);

impl Drop for RelayoutTriggerReset<'_> {
    fn drop(&mut self) {
        self.0.consume_relayout_trigger();
    }
}

/// Fingerprints global region layout configuration.
fn layout_options_fingerprint(
    mut request: serde_json::Value,
    local_preview_ids: &BTreeSet<String>,
) -> String {
    if let Some(fields) = request.as_object_mut() {
        fields.remove("measurement");
        fields.remove("measured");
        if let Some(env) = fields
            .get_mut("renderEnv")
            .and_then(serde_json::Value::as_object_mut)
        {
            if let Some(preview) = env
                .get_mut("revisionPreview")
                .and_then(serde_json::Value::as_object_mut)
            {
                preview.retain(|id, value| {
                    !local_preview_ids.contains(id)
                        || !matches!(value.as_str(), Some("accepted" | "rejected"))
                });
                if preview.is_empty() {
                    env.remove("revisionPreview");
                }
            }
        }
        if let Some(options) = fields
            .get_mut("options")
            .and_then(serde_json::Value::as_object_mut)
        {
            options.remove("pageGap");
        }
    }
    pages::sha256_hex(canonical_json(&request).as_bytes())
}

fn plain_layout_options_fingerprint(mut request: serde_json::Value) -> String {
    if let Some(fields) = request.as_object_mut() {
        fields.remove("measurement");
        fields.remove("measured");
        if let Some(options) = fields
            .get_mut("options")
            .and_then(serde_json::Value::as_object_mut)
        {
            options.remove("pageGap");
        }
    }
    pages::sha256_hex(canonical_json(&request).as_bytes())
}

/// Identifies the revision preview a pass lays out under; 0 is none.
fn revision_preview_key(env: &RenderEnv) -> Result<u64, String> {
    if env.revision_preview.is_empty() {
        return Ok(0);
    }
    serde_json::to_vec(&env.revision_preview)
        .map(|bytes| hash_bytes(&bytes))
        .map_err(|error| format!("fingerprint revision preview: {error}"))
}

fn font_requirements_fingerprint(mut request: serde_json::Value) -> Result<u64, String> {
    if let Some(env) = request
        .get_mut("renderEnv")
        .and_then(serde_json::Value::as_object_mut)
    {
        env.remove("revisionPreview");
    }
    serde_json::to_vec(&request)
        .map(|bytes| hash_bytes(&bytes))
        .map_err(|error| format!("fingerprint font requirements: {error}"))
}

/// `value` as JSON with object keys sorted, whatever order they were read in.
fn canonical_json(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(fields) => {
            let sorted: BTreeMap<&String, String> = fields
                .iter()
                .map(|(key, value)| (key, canonical_json(value)))
                .collect();
            let body = sorted
                .into_iter()
                .map(|(key, value)| format!("{}:{value}", serde_json::Value::from(key.as_str())))
                .collect::<Vec<_>>()
                .join(",");
            format!("{{{body}}}")
        }
        serde_json::Value::Array(items) => format!(
            "[{}]",
            items
                .iter()
                .map(canonical_json)
                .collect::<Vec<_>>()
                .join(",")
        ),
        other => other.to_string(),
    }
}

fn hash_bytes(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// A whole-document placement pass, as one rebuilt page range.
fn full_pass(input: &mut LayoutInput) -> Result<crate::docx_layout::place::IncrementalLayout, String> {
    let run =
        crate::docx_layout::place::layout_document_checkpointed(input).map_err(|error| match error {
            crate::docx_layout::LayoutError::Unsupported(_) => "UNSUPPORTED".to_owned(),
            crate::docx_layout::LayoutError::Invalid(reason) => reason,
        })?;
    Ok(crate::docx_layout::place::IncrementalLayout {
        rebuilt_page_ranges: std::iter::once(run.rebuilt_page_start..run.rebuilt_page_end)
            .collect(),
        checkpointed: run,
    })
}

#[cfg(any())]
thread_local! {
    /// Table cell blocks the resident caret looked through for its paragraph.
    static CELL_BLOCKS_WALKED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn measured_fingerprint(measured: &MeasuredBlock) -> Result<Fingerprint, String> {
    let _ = measured;
    Ok(Default::default())
}

/// What the body's headings were read from: they hold at a later read with
/// the same document version, or with the same source and no change to the
/// body since but plain text typed into it, which keeps every paragraph and
/// its properties.
struct PageTextHeadingsRead {
    version: crate::docx_edit::DocumentVersion,
    body: Option<u64>,
    source: Option<Arc<crate::docx_edit::seed::SourceMetadata>>,
}

impl PageTextHeadingsRead {
}

/// [`measured_fingerprint`] of a block and its measure held apart.
fn measured_parts_fingerprint(
    block: &LayoutBlock,
    measure: &BlockExtent,
) -> Result<Fingerprint, String> {
    let _ = (block, measure);
    Ok(Default::default())
}

/// `dirty`, or the start of the section whose closing break changed first, if
/// that is earlier: a section break carries geometry (margins a header
/// widens, page size, columns) that the whole section was laid out under, so
/// pagination has to resume where the section begins.
fn section_start_of_first_changed_break(
    measured: &[MeasuredBlock],
    previous: &[Fingerprint],
    next: &[Fingerprint],
    dirty: usize,
) -> usize {
    let Some(changed) = (dirty..measured.len()).find(|&index| {
        matches!(measured[index].block, LayoutBlock::SectionBreak(_))
            && previous.get(index) != next.get(index)
    }) else {
        return dirty;
    };
    // From the break that opens the section: the section's first page starts there.
    let section_start = measured[..changed]
        .iter()
        .rposition(|block| matches!(block.block, LayoutBlock::SectionBreak(_)))
        .unwrap_or(0);
    dirty.min(section_start)
}

/// Adds the flowing endnotes to every arena the note passes replay; each gets the same blocks.
fn flow_endnotes_into<'a>(
    inputs: impl Iterator<Item = &'a mut LayoutInput>,
    layout: &Layout,
    refs: &[crate::docx_layout::footnotes::NoteRefLocation],
    contents: &[crate::docx_layout::footnotes::NoteContent],
    separator_heights: &NoteSeparatorHeights,
    regions: &DocumentRegions,
) -> EndnoteFlow {
    let mut flow = EndnoteFlow::default();
    for input in inputs {
        flow = flow_endnotes(
            &mut input.measured,
            &layout.pages,
            refs,
            contents,
            separator_heights,
            regions,
        );
    }
    flow
}

fn insert_flowed_spacing(spacing: &mut Vec<BlockSpacing>, flow: &EndnoteFlow) {
    for &index in flow.inserted() {
        spacing.insert(index.min(spacing.len()), BlockSpacing::None);
    }
}

/// Splices the flowed blocks' fingerprints into the body's, which keep any refinement.
fn insert_flowed_fingerprints(
    fingerprints: &mut Vec<Fingerprint>,
    input: Option<&LayoutInput>,
    flow: &EndnoteFlow,
) -> Result<(), String> {
    let Some(input) = input else {
        return Ok(());
    };
    for &index in flow.inserted() {
        let fingerprint = measured_fingerprint(&input.measured[index])?;
        fingerprints.insert(index.min(fingerprints.len()), fingerprint);
    }
    Ok(())
}

fn measured_fingerprints(input: &LayoutInput) -> Result<Vec<Fingerprint>, String> {
    input.measured.iter().map(measured_fingerprint).collect()
}

fn options_fingerprint(input: &LayoutInput) -> Result<u64, String> {
    serde_json::to_vec(&input.options)
        .map(|bytes| hash_bytes(&bytes))
        .map_err(|error| format!("fingerprint layout options: {error}"))
}

fn block_key(id: &BlockId) -> Cow<'_, str> {
    match id {
        BlockId::Num(value) if value.fract() == 0.0 => Cow::Owned(format!("{}", *value as i64)),
        BlockId::Num(value) => Cow::Owned(value.to_string()),
        BlockId::Str(value) => Cow::Borrowed(value),
    }
}

fn paragraph_identity(block: &LayoutBlock) -> Option<(&BlockId, Option<f64>)> {
    match block {
        LayoutBlock::Paragraph(paragraph)
            if paragraph
                .runs
                .iter()
                .all(|run| !matches!(run, Run::Image(_) | Run::Reserved(_) | Run::Unsupported)) =>
        {
            Some((&paragraph.id, paragraph.pm_start))
        }
        _ => None,
    }
}

fn fragment_identity(block: &LayoutBlock) -> Option<&BlockId> {
    match block {
        LayoutBlock::Paragraph(block) => Some(&block.id),
        LayoutBlock::Table(block) => Some(&block.id),
        LayoutBlock::Image(block) => Some(&block.id),
        LayoutBlock::TextBox(block) => Some(&block.id),
        LayoutBlock::Shape(block) => Some(&block.id),
        LayoutBlock::Chart(block) => Some(&block.id),
        LayoutBlock::Reserved(block) => Some(&block.id),
        _ => None,
    }
}

fn resident_fragment_keys_match(previous: &LayoutBlock, next: &LayoutBlock) -> bool {
    match (fragment_identity(previous), fragment_identity(next)) {
        (Some(previous_id), Some(next_id)) => block_key(previous_id) == block_key(next_id),
        (None, None) => true,
        _ => false,
    }
}

fn effective_paragraph_style(paragraph: &crate::docx_layout::types::ParagraphBlock) -> &str {
    let Some(attrs) = paragraph.attrs.as_ref() else {
        return "";
    };
    attrs
        .effective_style_id
        .as_deref()
        .filter(|style| !style.is_empty())
        .or_else(|| attrs.style_id.as_deref().filter(|style| !style.is_empty()))
        .unwrap_or("")
}

fn empty_paragraph_runs(paragraph: &crate::docx_layout::types::ParagraphBlock) -> bool {
    paragraph.runs.is_empty()
        || matches!(paragraph.runs.as_slice(), [Run::Text(run)] if run.text.is_empty())
}

fn contextual_spacing_enabled(paragraph: &crate::docx_layout::types::ParagraphBlock) -> bool {
    paragraph
        .attrs
        .as_ref()
        .is_some_and(|attrs| attrs.contextual_spacing.unwrap_or(false))
}

#[derive(Clone, Debug)]
enum BlockSpacing {
    None,
    Paragraph(Option<u64>, Option<u64>),
    Table(Vec<Self>),
}

impl BlockSpacing {
    fn restore(&self, block: &mut LayoutBlock) {
        match (self, block) {
            (Self::Paragraph(before, after), LayoutBlock::Paragraph(paragraph)) => {
                if let Some(spacing) = paragraph
                    .attrs
                    .as_mut()
                    .and_then(|attrs| attrs.spacing.as_mut())
                {
                    spacing.before = before.map(f64::from_bits);
                    spacing.after = after.map(f64::from_bits);
                }
            }
            (Self::Table(entries), LayoutBlock::Table(table)) => {
                for (spacing, block) in entries.iter().zip(
                    table
                        .rows
                        .iter_mut()
                        .flat_map(|row| &mut row.cells)
                        .flat_map(|cell| &mut cell.blocks),
                ) {
                    spacing.restore(block);
                }
            }
            _ => {}
        }
    }

    fn capture_blocks<'a>(
        blocks: impl IntoIterator<Item = &'a LayoutBlock>,
        regions: Option<&DocumentRegions>,
    ) -> Vec<Self> {
        let mut section = 0;
        blocks
            .into_iter()
            .map(|block| {
                let spacing = Self::capture(
                    block,
                    regions.map(|regions| regions.paragraph_spacing_line_px(section)),
                );
                if advances_region_section(block) {
                    section += 1;
                }
                spacing
            })
            .collect()
    }

    fn paragraph(
        paragraph: &crate::docx_layout::types::ParagraphBlock,
        line_px: Option<f64>,
    ) -> Option<(Option<u64>, Option<u64>)> {
        let spacing = paragraph.attrs.as_ref()?.spacing.as_ref()?;
        if !contextual_spacing_enabled(paragraph)
            && spacing.before_auto != Some(true)
            && spacing.after_auto != Some(true)
        {
            return None;
        }
        let resolve = |value: Option<f64>, lines: Option<f64>| {
            line_px
                .zip(lines.filter(|lines| lines.is_finite() && *lines > 0.0))
                .map(|(line_px, lines)| lines * line_px / 100.0)
                .or(value)
                .map(f64::to_bits)
        };
        Some((
            resolve(spacing.before, spacing.before_lines),
            resolve(spacing.after, spacing.after_lines),
        ))
    }

    fn capture(block: &LayoutBlock, line_px: Option<f64>) -> Self {
        match block {
            LayoutBlock::Paragraph(paragraph) => Self::paragraph(paragraph, line_px)
                .map_or(Self::None, |(before, after)| Self::Paragraph(before, after)),
            LayoutBlock::Table(table) => {
                let entries: Vec<_> = table
                    .rows
                    .iter()
                    .flat_map(|row| &row.cells)
                    .flat_map(|cell| &cell.blocks)
                    .map(|block| Self::capture(block, line_px))
                    .collect();
                if entries.iter().all(|entry| matches!(entry, Self::None)) {
                    Self::None
                } else {
                    Self::Table(entries)
                }
            }
            _ => Self::None,
        }
    }

    fn matches(&self, block: &LayoutBlock, line_px: Option<f64>) -> bool {
        match (self, block) {
            (Self::Paragraph(before, after), LayoutBlock::Paragraph(paragraph)) => {
                Self::paragraph(paragraph, line_px) == Some((*before, *after))
            }
            (Self::None | Self::Table(_), LayoutBlock::Table(table)) => {
                let mut entries = match self {
                    Self::Table(entries) => Some(entries.iter()),
                    _ => None,
                };
                table
                    .rows
                    .iter()
                    .flat_map(|row| &row.cells)
                    .flat_map(|cell| &cell.blocks)
                    .all(|block| {
                        entries.as_mut().map_or_else(
                            || Self::None.matches(block, line_px),
                            |entries| {
                                entries
                                    .next()
                                    .is_some_and(|entry| entry.matches(block, line_px))
                            },
                        )
                    })
                    && entries.is_none_or(|mut entries| entries.next().is_none())
            }
            (Self::None, LayoutBlock::Paragraph(paragraph)) => {
                Self::paragraph(paragraph, line_px).is_none()
            }
            (Self::None, _) => true,
            _ => false,
        }
    }
}

/// First paragraph of a table's leading cell, used by the empty-paragraph +
/// table arm of the contextual-spacing rule.
fn first_cell_paragraph(
    table: &crate::docx_layout::types::TableBlock,
) -> Option<&crate::docx_layout::types::ParagraphBlock> {
    table
        .rows
        .first()
        .and_then(|row| row.cells.first())
        .and_then(|cell| cell.blocks.first())
        .and_then(|block| match block {
            LayoutBlock::Paragraph(paragraph) => Some(paragraph),
            _ => None,
        })
}

#[cfg(any())]
thread_local! {
    /// Reused tables the plain walk copied from the new lowering, and those it moved out of the
    /// retained arena instead.
    static PLAIN_WALK_REUSE: Cell<(u64, u64)> = const { Cell::new((0, 0)) };
    static PLAIN_WALK_TABLE_COPIES: Cell<u64> = const { Cell::new(0) };
}

/// Mirror `contextual_spacing_pair`'s writes for a freshly lowered `owned`
/// block before it can compare equal to a retained one: `before` vs the
/// previous sibling and `after` vs the next (the table arm uses the first
/// cell paragraph for the style check only — canonical writes `after` on the
/// empty paragraph and never touches the table's `before`).
fn suppress_contextual_spacing(
    blocks: &(impl BlockSource + ?Sized),
    index: usize,
    owned: &mut LayoutBlock,
) {
    if index == 0 {
        crate::docx_layout::paragraph_spacing::suppress_document_auto_before(owned);
    }
    crate::docx_layout::paragraph_spacing::suppress_break_auto_before(
        owned,
        index.checked_sub(1).and_then(|i| blocks.get(i)),
    );
    crate::docx_layout::paragraph_spacing::suppress_list_auto_spacing(
        owned,
        index.checked_sub(1).and_then(|i| blocks.get(i)),
        blocks.get(index + 1),
    );
    if let Some(LayoutBlock::Paragraph(previous)) = index.checked_sub(1).and_then(|i| blocks.get(i))
    {
        let suppress_before = match &*owned {
            LayoutBlock::Paragraph(paragraph) => {
                effective_paragraph_style(paragraph) == effective_paragraph_style(previous)
                    && contextual_spacing_enabled(paragraph)
            }
            _ => false,
        };
        if suppress_before
            && let LayoutBlock::Paragraph(paragraph) = owned
            && let Some(spacing) = paragraph
                .attrs
                .as_mut()
                .and_then(|attrs| attrs.spacing.as_mut())
        {
            spacing.before = Some(0.0);
        }
    }
    let LayoutBlock::Paragraph(current) = owned else {
        return;
    };
    let suppress_after = match blocks.get(index + 1) {
        Some(LayoutBlock::Paragraph(next)) => {
            effective_paragraph_style(next) == effective_paragraph_style(current)
                && contextual_spacing_enabled(current)
        }
        Some(LayoutBlock::Table(table))
            if table.floating.is_none() && empty_paragraph_runs(current) =>
        {
            first_cell_paragraph(table).is_some_and(|inner| {
                effective_paragraph_style(inner) == effective_paragraph_style(current)
                    && contextual_spacing_enabled(current)
            })
        }
        _ => false,
    };
    if suppress_after
        && let Some(spacing) = current
            .attrs
            .as_mut()
            .and_then(|attrs| attrs.spacing.as_mut())
    {
        spacing.after = Some(0.0);
    }
}

fn section_grid_pitches(regions: &DocumentRegions) -> Vec<Option<f64>> {
    (0..regions.sections.len())
        .map(|section| regions.doc_grid_snap_pitch_px(section))
        .collect()
}

fn resident_float_kinds(
    blocks: &SharedBlocks,
    widths: &[f64],
    float_width_policy: FloatWidthPolicy,
    frames: &[TableMeasurementFrame],
    measurement: &crate::docx_layout::measure_blocks::MeasurementConfig,
    geometry: &crate::docx_layout::measure_blocks::FloatPageGeometry,
) -> Result<(bool, bool), String> {
    let mut kinds = (false, false);
    let default_width = widths.first().copied().unwrap_or(0.0);
    for (index, block) in blocks.iter().enumerate() {
        let width = widths.get(index).copied().unwrap_or(default_width);
        let picture_frame = frames
            .get(index)
            .filter(|frame| frame.horizontal_frame.is_some())
            .map_or(&[][..], std::slice::from_ref);
        let next = crate::docx_layout::measure_blocks::floating_zone_kinds_with_column_frames(
            std::slice::from_ref(block),
            default_width,
            &[width],
            float_width_policy,
            picture_frame,
            measurement,
            Some(geometry),
        )?;
        kinds.0 |= next.0;
        kinds.1 |= next.1;
    }
    Ok(kinds)
}

fn nested_block_keys(block: &LayoutBlock, out: &mut Vec<String>) {
    fn paragraph(block: &crate::docx_layout::types::ParagraphBlock, out: &mut Vec<String>) {
        for run in &block.runs {
            if let Run::Image(image) = run
                && let Some(inline) = &image.inline_shape
            {
                out.push(block_key(&inline.id).into_owned());
                shape(inline, out);
            }
        }
    }

    fn shape(block: &crate::docx_layout::types::ShapeBlock, out: &mut Vec<String>) {
        for inner in block.inner_text.iter().flatten() {
            out.push(block_key(&inner.id).into_owned());
            paragraph(inner, out);
        }
        for child in &block.children {
            out.push(block_key(&child.id).into_owned());
            shape(child, out);
        }
    }

    match block {
        LayoutBlock::Paragraph(block) => paragraph(block, out),
        LayoutBlock::Table(table) => {
            for row in &table.rows {
                for cell in &row.cells {
                    for nested in &cell.blocks {
                        if let Some(id) = nested.block_id() {
                            out.push(block_key(id).into_owned());
                        }
                        nested_block_keys(nested, out);
                    }
                }
            }
        }
        LayoutBlock::TextBox(textbox) => {
            for block in &textbox.content {
                out.push(block_key(&block.id).into_owned());
                paragraph(block, out);
            }
        }
        LayoutBlock::Shape(block) => shape(block, out),
        _ => {}
    }
}

fn position_deltas(previous: &LayoutInput, next: &LayoutInput) -> HashMap<String, i64> {
    previous
        .measured
        .iter()
        .zip(&next.measured)
        .filter_map(|(previous, next)| {
            let previous_id = previous.block.block_id()?;
            let next_id = next.block.block_id()?;
            let key = block_key(previous_id);
            if key != block_key(next_id) {
                return None;
            }
            let previous_start = previous.block.pm_start();
            let next_start = next.block.pm_start();
            let delta = next_start? as i64 - previous_start? as i64;
            if delta == 0 {
                return None;
            }
            let mut entries = vec![(key.into_owned(), delta)];
            // Nested paragraphs (table cells, text boxes, shape text) carry
            // their own ids on display primitives but shift with the
            // enclosing block.
            let mut nested = Vec::new();
            nested_block_keys(&next.block, &mut nested);
            entries.extend(nested.into_iter().map(|key| (key, delta)));
            Some(entries)
        })
        .flatten()
        .collect()
}

fn incremental_structure_eligible(
    previous: &PaginationState,
    next: &LayoutInput,
    next_fingerprints: Option<&[Fingerprint]>,
) -> bool {
    let Some(previous_input) = previous.input.as_ref() else {
        return false;
    };
    previous.layout.is_some()
        && !previous.checkpoints.is_empty()
        && previous_input.measured.len() == next.measured.len()
        && next
            .options
            .columns
            .as_ref()
            .is_none_or(|columns| columns.count <= 1.0)
        && previous_input
            .measured
            .iter()
            .zip(&next.measured)
            .enumerate()
            .all(|(index, (retained, next))| {
                previous.moved_blocks.contains(&index)
                    || resident_fragment_keys_match(&retained.block, &next.block)
                    || next_fingerprints.is_some_and(|fingerprints| {
                        matches!(
                            (&retained.block, &next.block),
                            (LayoutBlock::Shape(_), LayoutBlock::Shape(_))
                                | (LayoutBlock::Chart(_), LayoutBlock::Chart(_))
                        ) && previous
                            .block_fingerprints
                            .get(index)
                            .zip(fingerprints.get(index))
                            .is_some_and(|(retained, next)| retained != next)
                    })
            })
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum RegionPlacementPhase {
    Body,
    Shape(usize),
    /// The body with flowed endnotes.
    Notes,
}

const MAX_RETAINED_REGION_ENTRIES: usize = 1024;
const MAX_RETAINED_REGION_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
const MAX_RETAINED_DISPLAY_REBUILT_PAGES: usize = 256;

#[derive(Debug)]
struct RegionPlacementState {
    phase: RegionPlacementPhase,
    options: serde_json::Value,
    layout: Layout,
    fragment_pages: Vec<Option<Rc<Vec<Fragment>>>>,
    shared_fragment_pages: Vec<usize>,
    checkpoints: Vec<LayoutCheckpoint>,
    fingerprints: Vec<Fingerprint>,
    coupled_blocks: Vec<bool>,
    incremental: bool,
    rebuilt_page_start: usize,
    rebuilt_page_end: usize,
    rebuilt_page_ranges: Vec<std::ops::Range<usize>>,
    compact: Option<CompactRegionPlacement>,
}

#[derive(Debug)]
struct CompactRegionPlacement {
    page_runs: Vec<(usize, crate::docx_layout::types::Page)>,
    fragment_pages: Vec<(usize, Rc<Vec<Fragment>>)>,
    reservations: Option<Arc<BTreeMap<String, f64>>>,
    checkpoints: Vec<(usize, LayoutCheckpoint)>,
    fingerprints: Vec<(usize, Fingerprint)>,
    coupled_blocks: Vec<usize>,
}

struct RegionPlacementBudget(usize);

impl std::fmt::Write for RegionPlacementBudget {
    fn write_str(&mut self, value: &str) -> std::fmt::Result {
        self.0 = self.0.checked_sub(value.len()).ok_or(std::fmt::Error)?;
        Ok(())
    }
}

impl RegionPlacementState {
    fn retained_entries(&self) -> usize {
        self.layout.pages.len()
            + self.fragment_pages.len()
            + self.shared_fragment_pages.len()
            + self.checkpoints.len()
            + self.fingerprints.len()
            + self.coupled_blocks.len()
            + self.rebuilt_page_ranges.len()
            + self.compact.as_ref().map_or(0, |compact| {
                compact.page_runs.len()
                    + compact.fragment_pages.len()
                    + compact.checkpoints.len()
                    + compact.fingerprints.len()
                    + compact.coupled_blocks.len()
                    + usize::from(compact.reservations.is_some())
            })
    }

    fn within_budget(&self) -> bool {
        self.retained_entries() <= MAX_RETAINED_REGION_ENTRIES
            && std::fmt::Write::write_fmt(
                &mut RegionPlacementBudget(MAX_RETAINED_REGION_PAYLOAD_BYTES),
                format_args!("{self:?}"),
            )
            .is_ok()
    }

    fn compact(&mut self, primary: &PaginationState) -> bool {
        let Some(layout) = primary.layout.as_ref() else {
            return false;
        };
        if self.layout.pages.len() != layout.pages.len()
            || self.checkpoints.len() != primary.checkpoints.len()
            || self.fingerprints.len() != primary.block_fingerprints.len()
            || self.coupled_blocks.len() != primary.block_fingerprints.len()
        {
            return false;
        }
        let mut page_runs: Vec<(usize, crate::docx_layout::types::Page)> = Vec::new();
        let mut previous_shell = String::new();
        for (index, (page, base)) in self.layout.pages.iter().zip(&layout.pages).enumerate() {
            if page.number != base.number {
                return false;
            }
            let mut page = page.clone();
            page.number = 0;
            let shell = format!("{page:?}");
            if shell == previous_shell {
                page_runs.last_mut().expect("previous page shell").0 = index + 1;
            } else {
                page_runs.push((index + 1, page));
                previous_shell = shell;
                if page_runs.len() > MAX_RETAINED_REGION_ENTRIES {
                    return false;
                }
            }
        }
        let reservations = self
            .checkpoints
            .first()
            .and_then(|checkpoint| checkpoint.flow.footnote_reserved_heights.clone());
        let mut verified_reservations = HashSet::new();
        let mut checkpoints = Vec::new();
        for (index, (checkpoint, base)) in self
            .checkpoints
            .iter_mut()
            .zip(&primary.checkpoints)
            .enumerate()
        {
            if match (&checkpoint.flow.footnote_reserved_heights, &reservations) {
                (Some(left), Some(right)) => {
                    !Arc::ptr_eq(left, right)
                        && verified_reservations.insert(Arc::as_ptr(left))
                        && (left.len() != right.len()
                            || !left.iter().zip(right.iter()).all(
                                |((left_key, left_height), (right_key, right_height))| {
                                    left_key == right_key
                                        && left_height.to_bits() == right_height.to_bits()
                                },
                            ))
                }
                (None, None) => false,
                _ => true,
            } {
                return false;
            }
            let checkpoint_reservations = checkpoint.flow.footnote_reserved_heights.take();
            let mut base = base.clone();
            base.flow.footnote_reserved_heights = None;
            let differs = *checkpoint != base || format!("{checkpoint:?}") != format!("{base:?}");
            checkpoint.flow.footnote_reserved_heights = checkpoint_reservations;
            if differs {
                checkpoints.push((index, checkpoint.clone()));
                if checkpoints.len() > MAX_RETAINED_REGION_ENTRIES {
                    return false;
                }
            }
        }
        let fingerprints: Vec<_> = self
            .fingerprints
            .iter()
            .zip(&primary.block_fingerprints)
            .enumerate()
            .filter_map(|(index, (fingerprint, base))| {
                (fingerprint != base).then_some((index, *fingerprint))
            })
            .take(MAX_RETAINED_REGION_ENTRIES + 1)
            .collect();
        let coupled_blocks: Vec<_> = self
            .coupled_blocks
            .iter()
            .enumerate()
            .filter_map(|(index, &coupled)| coupled.then_some(index))
            .take(MAX_RETAINED_REGION_ENTRIES + 1)
            .collect();
        let fragment_pages = std::mem::take(&mut self.fragment_pages)
            .into_iter()
            .enumerate()
            .filter_map(|(index, fragments)| fragments.map(|fragments| (index, fragments)))
            .collect();
        self.layout.pages = Vec::new();
        self.shared_fragment_pages = Vec::new();
        self.checkpoints = Vec::new();
        self.fingerprints = Vec::new();
        self.coupled_blocks = Vec::new();
        self.compact = Some(CompactRegionPlacement {
            page_runs,
            fragment_pages,
            reservations,
            checkpoints,
            fingerprints,
            coupled_blocks,
        });
        self.within_budget()
    }

}

/// The note passes of a plain relayout, kept so the next relayout places each pass from the
/// pass that ran with the same options, as its final pass resumes from the retained layout.
#[derive(Debug)]
struct RetainedNotePasses {
    /// The retained pagination's `layout_epoch` when the passes were kept. They were placed
    /// from that pagination's arena, and describe it while no other pass replaced it.
    layout_epoch: u64,
    /// The placement fingerprints of that arena.
    fingerprints: Vec<Fingerprint>,
    passes: Vec<RetainedNotePass>,
}

#[derive(Debug)]
struct RetainedNotePass {
    options: Vec<u8>,
    layout: Layout,
    checkpoints: Vec<LayoutCheckpoint>,
}

fn note_pass_prefix_matches(previous: &LayoutInput, next: &LayoutInput, end: usize) -> bool {
    fn fragment_positions(block: &LayoutBlock) -> [Option<f64>; 4] {
        match block {
            LayoutBlock::Paragraph(block) => [block.pm_start, None, None, None],
            LayoutBlock::Table(block) => [block.pm_start, block.pm_end, None, None],
            LayoutBlock::Image(block) => [block.pm_start, block.pm_end, None, None],
            LayoutBlock::Shape(block) => {
                [block.pm_start, block.pm_end, block.doc_start, block.doc_end]
            }
            LayoutBlock::Chart(block) => {
                [block.pm_start, block.pm_end, block.doc_start, block.doc_end]
            }
            LayoutBlock::TextBox(block) => [block.pm_start, block.pm_end, None, None],
            LayoutBlock::SectionBreak(_)
            | LayoutBlock::PageBreak(_)
            | LayoutBlock::ColumnBreak(_)
            | LayoutBlock::Reserved(_)
            | LayoutBlock::Unsupported => [None; 4],
        }
    }

    fn position_is_safe(position: Option<f64>) -> bool {
        const POSITION_LIMIT: f64 = (1_u64 << 52) as f64;
        position.is_none_or(|value| {
            value.is_finite() && value.fract() == 0.0 && (0.0..POSITION_LIMIT).contains(&value)
        })
    }

    fn paragraph_positions_are_safe(block: &LayoutBlock) -> bool {
        let LayoutBlock::Paragraph(paragraph) = block else {
            return true;
        };
        position_is_safe(paragraph.pm_end)
            && paragraph.runs.iter().all(|run| {
                let has_nested_positions = match run {
                    Run::Image(run) => run.inline_shape.is_some() || run.inline_chart.is_some(),
                    Run::Text(run) => run.inline_sdt_widget.is_some(),
                    Run::Tab(_)
                    | Run::LineBreak(_)
                    | Run::Field(_)
                    | Run::Reserved(_)
                    | Run::Unsupported => false,
                };
                !has_nested_positions
                    && position_is_safe(run.pm_start())
                    && position_is_safe(run.pm_end())
            })
    }

    previous
        .measured
        .get(..end)
        .zip(next.measured.get(..end))
        .is_some_and(|(previous, next)| {
            previous.iter().zip(next).all(|(previous, next)| {
                let previous_positions = fragment_positions(&previous.block);
                let next_positions = fragment_positions(&next.block);
                previous_positions == next_positions
                    && previous_positions
                        .into_iter()
                        .chain(next_positions)
                        .all(position_is_safe)
                    && paragraph_positions_are_safe(&previous.block)
                    && paragraph_positions_are_safe(&next.block)
            })
        })
}

/// Places the note passes of one plain relayout. A pass whose options a retained pass shares
/// resumes from it where the final pass would resume from the retained layout (the same
/// eligibility, dirty block and incremental placement), so it lays out what a full placement
/// does; every other pass is placed in full. The note fixpoint still starts from no
/// reservation and takes the passes it always took.
struct NotePassPlacer {
    previous: Option<RetainedNotePasses>,
    /// The placement fingerprints of this relayout's arena, refined as the final pass refines
    /// them; `None` when its passes neither resume nor are kept.
    fingerprints: Option<Vec<Fingerprint>>,
    /// The options and checkpoints of each placed pass whose layout is still in use.
    placed: VecDeque<(Vec<u8>, Vec<LayoutCheckpoint>)>,
    kept: Vec<RetainedNotePass>,
    kept_pages: usize,
}

impl NotePassPlacer {
    /// Places `input`; no pass resumes from another.
    fn place(
        &mut self,
        input: &mut LayoutInput,
        retained: &PaginationState,
    ) -> Result<(Layout, bool), crate::docx_layout::LayoutError> {
        let _ = retained;
        let run = crate::docx_layout::place::layout_document_checkpointed(input)?;
        Ok((run.layout, false))
    }

    fn resume(
        &mut self,
        input: &mut LayoutInput,
        options: &[u8],
        retained: &PaginationState,
    ) -> Option<Result<crate::docx_layout::place::IncrementalLayout, crate::docx_layout::LayoutError>> {
        let next = self.fingerprints.as_ref()?;
        let previous = self.previous.as_mut()?;
        let index = previous
            .passes
            .iter()
            .position(|pass| pass.options.as_slice() == options)?;
        let mut pass = previous.passes.swap_remove(index);
        if pass.checkpoints.is_empty()
            || previous.fingerprints.len() != next.len()
            || !incremental_structure_eligible(retained, input, None)
        {
            return None;
        }
        let dirty = previous
            .fingerprints
            .iter()
            .zip(next)
            .position(|(previous, next)| previous != next)?;
        let dirty = section_start_of_first_changed_break(
            &input.measured,
            &previous.fingerprints,
            next,
            dirty,
        );
        if !note_pass_prefix_matches(retained.input.as_ref()?, input, dirty) {
            return None;
        }
        let mut ids = HashSet::with_capacity(input.measured.len());
        if input
            .measured
            .iter()
            .filter_map(|measured| measured.block.block_id())
            .any(|id| {
                let key = match id {
                    BlockId::Str(id) => (Some(id.as_str()), 0),
                    BlockId::Num(id) => (None, if *id == 0.0 { 0 } else { id.to_bits() }),
                };
                !ids.insert(key)
            })
        {
            return None;
        }
        Some(crate::docx_layout::place::layout_document_incremental_ranges(
            input,
            &mut pass.layout,
            &pass.checkpoints,
            &previous.fingerprints,
            next,
            dirty,
        ))
    }

    /// Takes back a placed layout the note fixpoint no longer uses, in placement order.
    fn retire(&mut self, mut layout: Layout) {
        let _ = &mut layout;
    }

    /// The passes to keep for a pagination whose arena has `fingerprints`.
    fn keep(self, pagination: &PaginationState) -> Option<RetainedNotePasses> {
        let _ = pagination;
        None
    }
}

fn embedded_revision_ids(value: &exav_render_ooxml::shim::yrs::Any, ids: &mut BTreeSet<String>) {
    match value {
        exav_render_ooxml::shim::yrs::Any::Map(fields) => {
            if fields
                .keys()
                .any(|key| matches!(key.as_str(), "info" | "revisionId" | "author" | "date"))
                && let Some((id, ..)) = crate::docx_edit::queries::revision_parts(value)
            {
                ids.insert(id);
            }
            for value in fields.values() {
                embedded_revision_ids(value, ids);
            }
        }
        exav_render_ooxml::shim::yrs::Any::Array(values) => {
            for value in values.iter() {
                embedded_revision_ids(value, ids);
            }
        }
        _ => {}
    }
}

#[derive(Default)]
struct PreviewLocality {
    doc_epoch: u64,
    local_ids: BTreeSet<String>,
}

impl EngineSession {
    pub fn new(client_id: u64) -> Self {
        let doc = EditingDoc::new(client_id);
        let doc_epoch = Rc::new(Cell::new(0_u64));
        let measurement_patch_invalidated = Rc::new(Cell::new(false));
        let relayout_trigger = Rc::new(Cell::new(RelayoutTrigger::Open));
        let interactive_pending = Rc::new(Cell::new(false));
        let region_retention_valid = Rc::new(Cell::new(false));
        let pagination = Rc::new(RefCell::new(PaginationState::default()));
        let observer_epoch = Rc::clone(&doc_epoch);
        let observer_trigger = Rc::clone(&relayout_trigger);
        let observer_interactive = Rc::clone(&interactive_pending);
        let observer_retention = Rc::clone(&region_retention_valid);
        let observer_measurement_patch = Rc::clone(&measurement_patch_invalidated);
        let host_edit_depth = Arc::clone(&doc.host_edit_depth);
        let observer = doc.observe_commit(move |txn| {
            if !txn.delete_set().is_empty() || txn.after_state() != txn.before_state() {
                observer_measurement_patch.set(true);
                observer_epoch.set(observer_epoch.get().wrapping_add(1));
                let bulk = host_edit_depth.load(std::sync::atomic::Ordering::Relaxed) != 0
                    || txn.origin() == Some(&exav_render_ooxml::shim::yrs::Origin::from(crate::docx_edit::batch::HOST_ORIGIN));
                if !bulk {
                    observer_trigger.set(RelayoutTrigger::Interactive);
                    observer_interactive.set(true);
                    observer_retention.set(false);
                } else if !observer_interactive.get()
                    && observer_trigger.get() != RelayoutTrigger::Open
                {
                    observer_trigger.set(RelayoutTrigger::Bulk);
                }
            }
        });
        let note_context = Rc::new(Cell::new(0_u64));
        let observer_note_context = Rc::clone(&note_context);
        let note_context_observer = doc.observe_commit(move |txn| {
            if (!txn.delete_set().is_empty() || txn.after_state() != txn.before_state())
                && !changes_only_stories(txn)
            {
                observer_note_context.set(observer_note_context.get().wrapping_add(1));
            }
        });
        Self {
            doc,
            doc_epoch,
            typing_epoch: Cell::new(None),
            split_epoch: Cell::new(None),
            typing_preserves_seeds: Cell::new(false),
            typing_reseeds: Cell::new(false),
            #[cfg(any())]
            force_legacy_lowering: Cell::new(false),
            certified_measurement_epoch: Cell::new(None),
            pictures_settled: Cell::new(false),
            measurement_patch_invalidated,
            relayout_trigger,
            interactive_pending,
            region_retention_valid,
            _doc_epoch_observer: observer,
            note_context,
            _note_context_observer: note_context_observer,
            render: RefCell::new(RenderState::default()),
            note_separators: RefCell::new(None),
            preview_font_requirements: RefCell::new(None),
            preview_locality: RefCell::new(None),
            measurement: RefCell::new(MeasurementState::default()),
            #[cfg(any())]
            font_dependency_work: RefCell::new(FontDependencyWork::default()),
            regions: RefCell::new(None),
            plain_worker_measurement: RefCell::new(None),
            plain_headers_footers: RefCell::new(None),
            pagination,
            display: RefCell::new(DisplayState::default()),
            resident_caret_head: RefCell::new(None),
            capture: RefCell::new(None),
            resumable: RefCell::new(None),
            font_fingerprints: RefCell::new(HashMap::new()),
            partial_document: Cell::new(false),
            local_lowering: Cell::new(false),
            page_text_headings: RefCell::new(None),
            #[cfg(any())]
            preview_refresh: Cell::new(true),
        }
    }

    fn consume_relayout_trigger(&self) {
        self.relayout_trigger.set(RelayoutTrigger::Interactive);
        self.interactive_pending.set(false);
    }

    fn take_region_relayout_trigger(&self, input_json: &str) -> Result<RelayoutTrigger, String> {
        let trigger = self.region_relayout_trigger(input_json);
        self.consume_relayout_trigger();
        trigger
    }

    fn region_relayout_trigger(&self, input_json: &str) -> Result<RelayoutTrigger, String> {
        let _ = input_json;
        Ok(self.relayout_trigger.get())
    }

    fn clear_region_retention(&self) {
        self.reset_region_retention(false);
    }

    fn reset_region_retention(&self, preserve_moved: bool) {
        self.region_retention_valid.set(false);
        let mut pagination = self.pagination.borrow_mut();
        if !preserve_moved && !pagination.moved_blocks.is_empty() {
            pagination.measurement_patch = None;
            pagination.input = None;
            pagination.invalidate_measured_reuse();
            pagination.measured_float_width_policy = None;
            pagination.set_font_dependencies(Vec::new(), None);
            pagination.invalidate_checkpoints();
            pagination.block_fingerprints.clear();
            pagination.measured_spacing.clear();
            pagination.float_flow.clear();
        }
        pagination.retain_matches = Vec::new();
        pagination.region_placements = Vec::new();
        if !preserve_moved {
            pagination.moved_blocks = BTreeSet::new();
        }
        self.preview_locality.replace(None);
        self.resumable.replace(None);
        if let Some(state) = self.regions.borrow_mut().as_mut() {
            state.region_request_fingerprint = None;
        }
    }

    fn ensure_region_retention(&self) {
        if self.region_retention_valid.replace(true) {
            return;
        }
        let preserve_patch = {
            drop(self.measurement_patch());
            let pagination = self.pagination.borrow();
            let render = self.render.borrow();
            pagination.measurement_patch.as_ref().is_some_and(|patch| {
                render.stories.get("body").is_some_and(|lowered| {
                    patch.current_generation == lowered.generation
                        && patch.epochs == (pagination.doc_epoch, self.doc_epoch())
                        && patch.block_count_after == lowered.blocks.len()
                        && pagination
                            .input
                            .as_ref()
                            .is_some_and(|input| patch.block_count_before == input.measured.len())
                        && pagination.moved_blocks.is_empty()
                })
            })
        };
        self.render.borrow_mut().stories.retain(|story, _| {
            story == "body" && (preserve_patch || self.typing_epoch.get() == Some(self.doc_epoch()))
        });
        self.measurement.borrow_mut().templates = HashMap::new();
        self.note_separators.borrow_mut().take();
        self.preview_locality.borrow_mut().take();
        let mut pagination = self.pagination.borrow_mut();
        if preserve_patch {
            pagination.input_lowering = None;
            pagination.retain_matches.clear();
            pagination.invalidate_checkpoints();
            pagination.region_placements.clear();
            return;
        }
        pagination.input = None;
        pagination.invalidate_measured_reuse();
        pagination.lowered_from = None;
        pagination.lowered_generation = None;
        pagination.measurement_patch = None;
        pagination.measured_shift_safe.clear();
        pagination.input_lowering = None;
        pagination.retain_matches = Vec::new();
        pagination.moved_blocks = BTreeSet::new();
        pagination.measured_widths = Vec::new();
        pagination.measured_grid_pitches = Vec::new();
        pagination.set_font_dependencies(Vec::new(), None);
        pagination.measured_side_margin_changes = Vec::new();
        pagination.measured_float_geometry = None;
        pagination.measured_float_width_policy = None;
        pagination.measured_with_floats = false;
        pagination.float_flow = Vec::new();
        pagination.layout = None;
        pagination.checkpoints = Vec::new();
        pagination.region_placements = Vec::new();
        pagination.block_fingerprints = Vec::new();
        pagination.measured_spacing.clear();
        pagination.options_fingerprint = 0;
        pagination.revision_preview_key = 0;
        pagination.revision_preview = BTreeMap::new();
    }

    /// Marks whether the document is part of a package, such as a preview's
    /// first blocks: such a document's layouts count only its own pages, so
    /// they render NUMPAGES empty.
    pub fn set_partial_document(&self, partial: bool) {
        self.partial_document.set(partial);
    }

    /// Editing document.
    pub fn doc(&self) -> &EditingDoc {
        &self.doc
    }

    pub fn doc_epoch(&self) -> u64 {
        self.doc_epoch.get()
    }

    fn measurement_patch(&self) -> std::cell::RefMut<'_, Option<MeasurementPatch>> {
        let mut pagination = self.pagination.borrow_mut();
        if self.measurement_patch_invalidated.replace(false) {
            pagination.measurement_patch = None;
        }
        std::cell::RefMut::map(pagination, |pagination| &mut pagination.measurement_patch)
    }

    fn with_resident_story<T>(
        &self,
        story: &str,
        env: &RenderEnv,
        read: impl FnOnce(&[Rc<LayoutBlock>]) -> T,
    ) -> Result<T, BridgeError> {
        self.with_lowered_story_observed(story, env, &mut || {}, read)
    }

    /// Whether `story` is already lowered for this document epoch and
    /// environment.
    fn story_is_resident(&self, story: &str, epoch: u64, env: &RenderEnv) -> bool {
        self.render
            .borrow()
            .stories
            .get(story)
            .is_some_and(|cached| {
                cached.doc_epoch == epoch
                    && cached.env == *env
                    && cached.media == self.doc.media_sources()
                    && cached.local.matches_source(&self.doc)
            })
    }

    fn lower_story_into_cache(
        &self,
        story: &str,
        epoch: u64,
        env: &RenderEnv,
    ) -> Result<(), BridgeError> {
        if story == "body" {
            self.pagination.borrow_mut().measurement_patch = None;
            self.certified_measurement_epoch.set(None);
        }
        let typing = self.typing_epoch.get() == Some(epoch)
            && self
                .render
                .borrow()
                .stories
                .get(story)
                .is_none_or(|lowered| lowered.doc_epoch != epoch);
        let retained_local =
            if typing && self.typing_preserves_seeds.get() && self.local_lowering.get() {
                self.render
                    .borrow_mut()
                    .stories
                    .get_mut(story)
                    .filter(|lowered| {
                        lowered.env == *env
                            && lowered.media == self.doc.media_sources()
                            && lowered.local.matches_source(&self.doc)
                    })
                    .map(|lowered| {
                        let mut local = std::mem::replace(
                            &mut lowered.local,
                            crate::docx_edit::bridge::local::LocalLowering::new(false),
                        );
                        local.discard_pending();
                        local
                    })
            } else {
                None
            };
        // Legacy seeds need every block of the body to shift. Over a picture
        // or a break they block, and the lowering keeps the seeds it had,
        // without the one an earlier edit dropped: every keystroke in that
        // paragraph would lower the whole body again. The first one after a
        // layout records seeds as the lowering on open does.
        let fallback = typing
            && !(story == "body"
                && self.typing_reseeds.get()
                && self
                    .render
                    .borrow()
                    .stories
                    .get(story)
                    .is_some_and(|lowered| {
                        !crate::docx_edit::bridge::local::legacy_seeds_hold(lowered.blocks.shared())
                    }));
        #[cfg(any())]
        let fallback = fallback || self.force_legacy_lowering.get();
        let mut local = if fallback {
            crate::docx_edit::bridge::local::LocalLowering::fallback(self.local_lowering.get())
        } else {
            crate::docx_edit::bridge::local::LocalLowering::new(self.local_lowering.get())
        };
        let record = self.render.borrow().stories.contains_key(story)
            || (story == "body" && self.region_retention_valid.get());
        let refreshed = self.render.borrow().stories.get(story).and_then(|lowered| {
            #[cfg(any())]
            if !self.preview_refresh.get() {
                return None;
            }
            let edit = lowered.preview_edit.as_ref()?;
            (edit.epochs == (lowered.doc_epoch, epoch)
                && lowered.env == *env
                && lowered.media == self.doc.media_sources()
                && retained_local
                    .as_ref()
                    .unwrap_or(&lowered.local)
                    .matches_source(&self.doc))
            .then(|| {
                crate::docx_edit::bridge::preview::refresh(
                    lowered.preview.as_ref()?,
                    edit,
                    &lowered.preview_paragraph_edits,
                )
            })
            .flatten()
        });
        let lowered = if let Some(units) = refreshed {
            crate::docx_edit::bridge::preview::lower_refreshed(&self.doc, story, env, &mut local, units)
        } else {
            crate::docx_edit::bridge::preview::lower_recorded(&self.doc, story, env, &mut local, record)
        };
        let (blocks, map, revealable_blocks, preview) = match lowered {
            Ok(lowered) => lowered,
            Err(error) => {
                let mut render = self.render.borrow_mut();
                let Some(stale) = render
                    .stories
                    .get_mut(story)
                    .filter(|_| self.doc.holds_pending_update())
                else {
                    return Err(error);
                };
                if let Some(retained) = retained_local {
                    stale.local = retained;
                }
                return Ok(());
            }
        };
        let table_embeds = std::mem::take(&mut local.table_embeds);
        if let Some(mut retained) = retained_local {
            if local.blocked {
                retained.resume();
                local = retained;
            } else {
                local.deferred = true;
            }
        }
        let mut render = self.render.borrow_mut();
        render.generation = render.generation.wrapping_add(1);
        let generation = render.generation;
        render.cache_misses = render.cache_misses.wrapping_add(1);
        render.stories.insert(
            story.to_owned(),
            LoweredStory {
                generation,
                doc_epoch: epoch,
                env: env.clone(),
                media: self.doc.media_sources(),
                blocks: Rc::new(blocks.into()),
                map: Rc::new(map),
                revealable_blocks: Rc::new(revealable_blocks),
                serialized_blocks: None,
                local,
                preview: preview.map(Rc::new),
                preview_edit: None,
                preview_paragraph_edits: Vec::new(),
                table_embeds,
                cell_edit: None,
                cell_story_slot: None,
            },
        );
        Ok(())
    }

    /// [`Self::with_lowered_story`] with a hook between lowering and the read.
    /// The lowering is claimed before `after_lower` fires, so an observer
    /// supplied by the host may re-enter the engine — even re-lowering this
    /// story — without disturbing what the caller reads.
    fn with_lowered_story_observed<T>(
        &self,
        story: &str,
        env: &RenderEnv,
        after_lower: &mut dyn FnMut(),
        read: impl FnOnce(&[Rc<LayoutBlock>]) -> T,
    ) -> Result<T, BridgeError> {
        self.with_lowered_story_mapped(story, env, after_lower, |blocks, _| read(blocks))
    }

    /// [`Self::with_lowered_story_observed`], also handing `read` the doc epoch and lowering
    /// map of the same lowering as the blocks.
    fn with_lowered_story_mapped<T>(
        &self,
        story: &str,
        env: &RenderEnv,
        after_lower: &mut dyn FnMut(),
        read: impl FnOnce(&[Rc<LayoutBlock>], (u64, Rc<LoweringMap>)) -> T,
    ) -> Result<T, BridgeError> {
        self.with_shared_lowered_story_mapped(story, env, after_lower, |blocks, lowering| {
            read(blocks.shared(), lowering)
        })
    }

    fn with_shared_lowered_story_mapped<T>(
        &self,
        story: &str,
        env: &RenderEnv,
        after_lower: &mut dyn FnMut(),
        read: impl FnOnce(&SharedBlocks, (u64, Rc<LoweringMap>)) -> T,
    ) -> Result<T, BridgeError> {
        let epoch = self.doc_epoch();
        if self.story_is_resident(story, epoch, env) {
            let mut render = self.render.borrow_mut();
            render.cache_hits = render.cache_hits.wrapping_add(1);
        } else {
            self.lower_story_into_cache(story, epoch, env)?;
        }
        let (blocks, map) = {
            let render = self.render.borrow();
            let lowered = render
                .stories
                .get(story)
                .expect("resident story exists after lowering");
            (Rc::clone(&lowered.blocks), Rc::clone(&lowered.map))
        };
        after_lower();
        Ok(read(&blocks, (epoch, map)))
    }

    fn apply_tracked_change_options(
        &self,
        options: &mut crate::docx_layout::types::LayoutOptions,
        env: &RenderEnv,
    ) {
        let word = env.tracked_change_appearance.is_word();
        options.tracked_change_appearance = word.then(|| "word".to_owned());
        options.mirror_margins = (word
            && self
                .doc
                .source_index()
                .is_some_and(|source| source.mirror_margins()))
        .then_some(true);
    }

    pub fn layout_font_requirements_json(&self, input_json: &str) -> Result<String, String> {
        self.layout_font_requirements(input_json, true)
    }

    fn layout_font_requirements(
        &self,
        input_json: &str,
        use_preview_superset: bool,
    ) -> Result<String, String> {
        let mut request: RegionLayoutInput =
            serde_json::from_str(input_json).map_err(|error| format!("parse: {error}"))?;
        let source = self
            .doc
            .source_metadata()
            .as_ref()
            .map(Arc::downgrade)
            .unwrap_or_default();
        if use_preview_superset
            && !self.region_retention_valid.get()
            && !self.interactive_pending.get()
            && {
                let pagination = self.pagination.borrow();
                pagination.doc_epoch == self.doc_epoch()
                    && pagination.revision_preview
                        != RenderEnv::parse_revision_preview(&request.render_env["revisionPreview"])
            }
            && self.region_relayout_trigger(input_json)?.uses_region_path()
        {
            self.ensure_region_retention();
        }
        let cache_key = if use_preview_superset
            && !RenderEnv::parse_revision_preview(&request.render_env["revisionPreview"]).is_empty()
        {
            let raw_request =
                serde_json::from_str(input_json).map_err(|error| format!("parse: {error}"))?;
            let separators = self
                .doc
                .note_separator_state()?
                .map_or(0, |state| hash_bytes(&state));
            let fingerprint = hash_bytes(
                &serde_json::to_vec(&(
                    font_requirements_fingerprint(raw_request)?,
                    separators,
                    crate::docx_edit::bridge::source_font_theme(&self.doc).map(|theme| theme.font_scheme),
                ))
                .map_err(|error| format!("fingerprint font requirements: {error}"))?,
            );
            let epoch = self.doc_epoch();
            let cached = self
                .preview_font_requirements
                .borrow()
                .as_ref()
                .filter(|cached| {
                    cached.doc_epoch == epoch
                        && cached.request_fingerprint == fingerprint
                        && cached.source.ptr_eq(&source)
                })
                .map(|cached| cached.json.clone());
            match cached {
                Some(Some(json)) => return Ok(json),
                Some(None) => return self.layout_font_requirements(input_json, false),
                None => {}
            }
            Some((epoch, fingerprint))
        } else {
            None
        };
        if request.body_story.is_some() {
            self.skip_missing_header_footer_refs(&mut request.regions);
        }
        let (input, regions, notes, measurement, render_env, body_story) = request.split();
        let default_family =
            crate::docx_layout::measure_blocks::default_font_family(&measurement.defaults);
        let mut collector = crate::docx_layout::measure_blocks::FontRequirementCollector::default();
        collector.prefer_east_asian_language(render_env["docDefaultLanguage"]["eastAsia"].as_str());
        let mut stable_markers = true;
        if cache_key.is_some() {
            stable_markers &= collector.collect_preview(
                input.measured.iter().map(|measured| &measured.block),
                default_family,
            );
        } else {
            collector.collect(
                input.measured.iter().map(|measured| &measured.block),
                default_family,
            );
        }
        if let Some(body_story) = body_story {
            let render_env_json = serde_json::to_string(&render_env)
                .map_err(|error| format!("serialize render environment: {error}"))?;
            let mut render_env: RenderEnv = serde_json::from_str(&render_env_json)
                .map_err(|error| format!("parse render environment: {error}"))?;
            if cache_key.is_some() {
                render_env.revision_preview.clear();
            }
            render_env.note_numbering =
                Arc::new(crate::docx_layout::footnotes::SectionNoteNumbering::for_regions(&regions));
            let mut stories = BTreeSet::from([body_story]);
            for section_index in 0..regions.sections.len() {
                let Some(refs) = effective_header_footer_refs(&regions, section_index) else {
                    continue;
                };
                stories.extend(
                    [
                        refs.header_default,
                        refs.header_first,
                        refs.header_even,
                        refs.footer_default,
                        refs.footer_first,
                        refs.footer_even,
                    ]
                    .into_iter()
                    .flatten()
                    .map(|r_id| self.doc.header_footer_story(&r_id)),
                );
            }
            for (kind, name) in [
                (NoteKind::Footnote, "footnote"),
                (NoteKind::Endnote, "endnote"),
            ] {
                if notes
                    .contents
                    .iter()
                    .any(|content| content.note_kind == kind)
                    && let Some(blocks) = self.lower_note_separator(name, &render_env)?
                {
                    if cache_key.is_some() {
                        stable_markers &= collector.collect_preview(blocks.iter(), default_family);
                        if let Some(revealable) =
                            self.note_separator_revealable(name, &render_env)?
                        {
                            stable_markers &=
                                collector.collect_preview(revealable.iter(), default_family);
                        }
                    } else {
                        collector.collect(blocks.iter(), default_family);
                    }
                }
            }
            let note_stories: BTreeMap<_, _> = notes
                .contents
                .into_iter()
                .map(|content| {
                    let prefix = match content.note_kind {
                        crate::docx_layout::footnotes::NoteKind::Footnote => "fn",
                        crate::docx_layout::footnotes::NoteKind::Endnote => "en",
                    };
                    (format!("{prefix}:{}", content.id), content)
                })
                .collect();
            stories.extend(note_stories.keys().cloned());
            for story in stories {
                self.with_resident_story(&story, &render_env, |blocks| {
                    if let Some(content) = note_stories.get(&story) {
                        let mut blocks: Vec<_> =
                            blocks.iter().map(|block| block.as_ref().clone()).collect();
                        apply_note_presentation(
                            &mut blocks,
                            content.display_number.unwrap_or(1),
                            content.display_label.as_deref().unwrap_or("1"),
                        );
                        if cache_key.is_some() {
                            stable_markers &=
                                collector.collect_preview(blocks.iter(), default_family);
                        } else {
                            collector.collect(blocks.iter(), default_family);
                        }
                    } else if cache_key.is_some() {
                        stable_markers &= collector
                            .collect_preview(blocks.iter().map(Rc::as_ref), default_family);
                    } else {
                        collector.collect(blocks.iter().map(Rc::as_ref), default_family);
                    }
                })
                .map_err(|error| error.to_string())?;
                if cache_key.is_some() {
                    let revealable = Rc::clone(
                        &self
                            .render
                            .borrow()
                            .stories
                            .get(&story)
                            .expect("resident story exists after lowering")
                            .revealable_blocks,
                    );
                    stable_markers &= collector.collect_preview(revealable.iter(), default_family);
                }
            }
        }
        for watermark in regions.header_watermarks.values() {
            collector.collect_watermark(watermark);
        }
        let requirements = collector.finish();
        let preview_superset_safe = stable_markers
            && requirements
                .values()
                .all(|requirement| requirement.scripts.is_empty());
        if let Some((doc_epoch, request_fingerprint)) = cache_key
            && !preview_superset_safe
        {
            self.preview_font_requirements
                .replace(Some(PreviewFontRequirements {
                    doc_epoch,
                    request_fingerprint,
                    source,
                    json: None,
                }));
            return self.layout_font_requirements(input_json, false);
        }
        let json = serde_json::to_string(&requirements.into_values().collect::<Vec<_>>())
            .map_err(|error| format!("serialize: {error}"))?;
        if let Some((doc_epoch, request_fingerprint)) = cache_key {
            self.preview_font_requirements
                .replace(Some(PreviewFontRequirements {
                    doc_epoch,
                    request_fingerprint,
                    source,
                    json: Some(json.clone()),
                }));
        }
        Ok(json)
    }

    /// [`Self::layout_document_with_regions_retained_json`] for a caller that
    /// reads only the retained state: the layout is not serialized.
    pub fn layout_document_with_regions_retained(&self, input_json: &str) -> Result<(), String> {
        self.layout_document_with_regions_value(input_json)
            .map(|_| ())
    }

    /// [`Self::layout_document_with_regions_retained_json`] over only as much
    /// of the body as fills the first `pages` pages. A reply marked
    /// `provisional` holds a layout of that prefix: its page count is the
    /// prefix's, NUMPAGES fields render empty, and retained state serves only
    /// display and caret reads until a full pass replaces it. Edits made
    /// meanwhile take the full region pass.
    pub fn layout_document_with_regions_prefix_retained_json(
        &self,
        input_json: &str,
        pages: usize,
    ) -> Result<String, String> {
        self.layout_regions_retained_json(
            input_json,
            Some(PagePrefix {
                pages,
                exact: false,
            }),
        )
    }

    /// Whether nothing outside the body can make a prefix's pages differ from
    /// the whole document's: no notes, columns or continuous sections, and
    /// headers and footers whose blocks all pass [`exact_prefix_block`].
    fn exact_prefix_context(
        &self,
        options: &crate::docx_layout::types::LayoutOptions,
        regions: &DocumentRegions,
        notes: &crate::docx_layout::footnotes::NoteLayoutInput,
        env: &RenderEnv,
    ) -> bool {
        use exav_render_ooxml::shim::yrs::ReadTxn;
        let single_column =
            |columns: Option<&ColumnLayout>| columns.is_none_or(|columns| columns.count == 1.0);
        if !notes.contents.is_empty()
            || regions.note_areas.is_some()
            || regions.headers_footers.is_some()
            || !single_column(options.columns.as_ref())
            || regions.sections.iter().any(|section| {
                section.section_start == Some(SectionBreakType::Continuous)
                    || !single_column(section.columns.as_ref())
            })
        {
            return false;
        }
        let notes_present = {
            let txn = self.doc.yrs_doc().transact();
            txn.get_map(crate::docx_edit::STORIES).is_some_and(|stories| {
                crate::docx_edit::live_stories(&stories, &txn)
                    .any(|(id, _)| id.starts_with("fn:") || id.starts_with("en:"))
            })
        };
        if notes_present {
            return false;
        }
        let mut stories = BTreeSet::new();
        for refs in regions
            .sections
            .iter()
            .filter_map(|section| section.header_footer_refs.clone())
        {
            stories.extend(
                [
                    refs.header_default,
                    refs.header_first,
                    refs.header_even,
                    refs.footer_default,
                    refs.footer_first,
                    refs.footer_even,
                ]
                .into_iter()
                .flatten()
                .map(|r_id| self.doc.header_footer_story(&r_id)),
            );
        }
        stories.iter().all(|story| {
            self.with_resident_story(story, env, |blocks| {
                blocks.iter().all(|block| exact_prefix_block(block))
            })
            .unwrap_or(false)
        })
    }

    fn layout_regions_retained_json(
        &self,
        input_json: &str,
        prefix: Option<PagePrefix>,
    ) -> Result<String, String> {
        let pass = self.layout_regions(input_json, prefix)?;
        self.retained_region_layout_json(&pass)
    }

    fn retained_region_layout_json(&self, pass: &RegionPass) -> Result<String, String> {
        let notes_converged = pass.notes_converged;
        let pagination = self.pagination.borrow();
        let regions_state = self.regions.borrow();
        let state = regions_state
            .as_ref()
            .expect("region state retained after successful region layout");
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct RetainedRegionLayoutOutput<'a> {
            layout: &'a Layout,
            #[serde(skip_serializing_if = "Option::is_none")]
            headers_footers: Option<&'a serde_json::Value>,
            notes_converged: bool,
            #[serde(skip_serializing_if = "std::ops::Not::not")]
            provisional: bool,
        }
        serde_json::to_string(&RetainedRegionLayoutOutput {
            layout: pagination
                .layout
                .as_ref()
                .expect("layout retained after successful pagination"),
            headers_footers: state.headers_footers.as_ref(),
            notes_converged,
            provisional: pass.provisional,
        })
        .map_err(|error| format!("serialize: {error}"))
    }

    /// The full region pass minus the JSON envelope: pagination, note
    /// stabilization, and header/footer measurement all land in retained
    /// state. `apply_input`'s fallback consumes this directly so a keystroke
    /// never serializes a layout nobody reads. Returns `notes_converged`.
    fn layout_document_with_regions_value(&self, input_json: &str) -> Result<bool, String> {
        Ok(self.layout_regions(input_json, None)?.notes_converged)
    }

    fn layout_regions(
        &self,
        input_json: &str,
        prefix: Option<PagePrefix>,
    ) -> Result<RegionPass, String> {
        let trigger = self.take_region_relayout_trigger(input_json)?;
        self.layout_regions_for_trigger(input_json, prefix, trigger)
    }

    fn layout_regions_for_trigger(
        &self,
        input_json: &str,
        prefix: Option<PagePrefix>,
        trigger: RelayoutTrigger,
    ) -> Result<RegionPass, String> {
        #[cfg(any())]
        REGION_FULL_PASSES.with(|count| count.set(count.get() + 1));
        let _trigger_reset = RelayoutTriggerReset(self);
        self.consume_relayout_trigger();
        self.resumable.replace(None);
        let mut prepared = self.prepare_region_layout(input_json, prefix, trigger)?;
        prepared.measure(usize::MAX)?;
        self.finish_region_layout(prepared)
    }

    fn region_layout_fingerprint(&self, request: serde_json::Value) -> String {
        use exav_render_ooxml::shim::yrs::{Map, ReadTxn};
        #[cfg(any())]
        REGION_WORK_COUNTS.with(|counts| {
            let mut value = counts.get();
            value.fingerprint += 1;
            counts.set(value);
        });
        if request["bodyStory"] != "body"
            || !request
                .get("renderEnv")
                .and_then(|env| env.get("revisionPreview"))
                .and_then(serde_json::Value::as_object)
                .is_some_and(|preview| {
                    preview
                        .values()
                        .any(|value| matches!(value.as_str(), Some("accepted" | "rejected")))
                })
        {
            return layout_options_fingerprint(request, &BTreeSet::new());
        }
        let mut locality = self.preview_locality.borrow_mut();
        if locality
            .as_ref()
            .is_none_or(|locality| locality.doc_epoch != self.doc_epoch())
        {
            #[cfg(any())]
            REGION_WORK_COUNTS.with(|counts| {
                let mut value = counts.get();
                value.locality += 1;
                counts.set(value);
            });
            let mut local_ids = BTreeSet::new();
            let mut global_ids = BTreeSet::new();
            let txn = self.doc.yrs_doc().transact();
            if let Some(stories) = txn.get_map(crate::docx_edit::STORIES) {
                for (id, value) in crate::docx_edit::live_stories(&stories, &txn) {
                    let Ok(story) = value.cast::<exav_render_ooxml::shim::yrs::TextRef>() else {
                        continue;
                    };
                    let target = if id == "body" || id.starts_with("body:t") {
                        &mut local_ids
                    } else {
                        &mut global_ids
                    };
                    target.extend(
                        self.doc
                            .story_raw_changes(id, &story, &txn)
                            .into_iter()
                            .map(|change| change.id),
                    );
                    for chunk in self.doc.chunk_snapshot(id, &story, &txn).iter() {
                        if let crate::docx_edit::ops::ChunkKind::Embed(Some(map)) = &chunk.kind
                            && !matches!(
                                crate::docx_edit::map_string(map, &txn, crate::docx_edit::KIND_KEY).as_deref(),
                                Some("table" | "sdt")
                            )
                        {
                            for (key, value) in map.iter(&txn) {
                                if let exav_render_ooxml::shim::yrs::Out::Any(value) = value {
                                    if matches!(key, "shapeJson" | "chartJson" | "fieldData")
                                        && let exav_render_ooxml::shim::yrs::Any::String(json) = &value
                                        && let Ok(parsed) = crate::docx_parse::json::reparse_scanned_model(
                                            json,
                                            self.doc.package_depth.get(),
                                        )
                                    {
                                        embedded_revision_ids(&parsed, &mut global_ids);
                                    }
                                    embedded_revision_ids(&value, &mut global_ids);
                                }
                            }
                        }
                    }
                }
            }
            local_ids.retain(|id| !global_ids.contains(id));
            *locality = Some(PreviewLocality {
                doc_epoch: self.doc_epoch(),
                local_ids,
            });
        }
        layout_options_fingerprint(
            request,
            &locality.as_ref().expect("locality populated").local_ids,
        )
    }

    /// A region layout pass through lowering the body; its measurement is left
    /// to [`PreparedRegionLayout::measure`] when the body is measured afresh.
    fn prepare_region_layout(
        &self,
        input_json: &str,
        prefix: Option<PagePrefix>,
        trigger: RelayoutTrigger,
    ) -> Result<PreparedRegionLayout, String> {
        self.certified_measurement_epoch.set(None);
        if trigger != RelayoutTrigger::Interactive {
            self.pagination.borrow_mut().note_passes = None;
        }
        if !trigger.uses_region_path() {
            self.clear_region_retention();
        } else {
            self.ensure_region_retention();
        }
        let request: serde_json::Value =
            serde_json::from_str(input_json).map_err(|error| format!("parse: {error}"))?;
        let (request_fingerprint, region_request_fingerprint) = if trigger.uses_region_path() {
            (String::new(), Some(self.region_layout_fingerprint(request)))
        } else {
            (plain_layout_options_fingerprint(request), None)
        };
        let previous_request_fingerprint = if !trigger.uses_region_path() {
            self.regions
                .borrow()
                .as_ref()
                .filter(|state| {
                    state.request_fingerprint.is_empty() && state.request_json != input_json
                })
                .map(|state| {
                    serde_json::from_str(&state.request_json)
                        .map(plain_layout_options_fingerprint)
                        .map_err(|error| format!("parse: {error}"))
                })
                .transpose()?
        } else {
            None
        };
        // Reused pages keep the section stamps and page labels of the regions
        // they were laid out under, so a regions change paginates afresh.
        if self.regions.borrow().as_ref().is_none_or(|state| {
            if let Some(fingerprint) = &region_request_fingerprint {
                state.region_request_fingerprint.as_ref() != Some(fingerprint)
            } else {
                state.request_json != input_json
                    && previous_request_fingerprint
                        .as_ref()
                        .unwrap_or(&state.request_fingerprint)
                        != &request_fingerprint
            }
        }) {
            let mut pagination = self.pagination.borrow_mut();
            pagination.invalidate_checkpoints();
            pagination.region_placements.clear();
        }
        let mut request: RegionLayoutInput =
            serde_json::from_str(input_json).map_err(|error| format!("parse: {error}"))?;
        let cached_page_totals = request.cached_page_totals;
        let skipped_header_footer_ids = if request.render_env.is_null() {
            Vec::new()
        } else {
            self.skip_missing_header_footer_refs(&mut request.regions)
        };
        let (mut input, mut regions, notes, measurement, render_env, body_story) = request.split();
        if body_story.as_deref() == Some("body") {
            self.remove_inherited_first_ref_copies(&mut regions);
        }
        let mut parsed_render_env = if render_env.is_null() {
            None
        } else {
            Some({
                let json = serde_json::to_string(&render_env)
                    .map_err(|error| format!("serialize render environment: {error}"))?;
                serde_json::from_str::<RenderEnv>(&json)
                    .map_err(|error| format!("parse render environment: {error}"))?
            })
        };
        if let Some(env) = &parsed_render_env {
            self.apply_tracked_change_options(&mut input.options, env);
        }
        let request_options = input.options.clone();
        let revision_preview_key = parsed_render_env
            .as_ref()
            .map_or(Ok(0), revision_preview_key)?;
        if regions.sections.len() <= 1
            && let Some(env) = &mut parsed_render_env
        {
            let line_px = regions.paragraph_spacing_line_px(0);
            env.paragraph_spacing_line_px = (line_px != 16.0).then_some(line_px);
            env.doc_grid_pitch_px = regions.doc_grid_snap_pitch_px(0);
        }
        if let Some(env) = &mut parsed_render_env {
            env.note_numbering =
                Arc::new(crate::docx_layout::footnotes::SectionNoteNumbering::for_regions(&regions));
        }
        let prefix = match prefix {
            Some(PagePrefix { exact: true, .. })
                if body_story.as_deref() != Some("body")
                    || !parsed_render_env.as_ref().is_some_and(|env| {
                        self.exact_prefix_context(&input.options, &regions, &notes, env)
                    }) =>
            {
                None
            }
            prefix => prefix,
        };
        let fonts = crate::docx_layout::measure_fonts_generation();
        let measurement_fingerprint = serde_json::to_vec(&(
            &measurement.defaults,
            &measurement.compat,
            measurement.authoritative_shaping,
            crate::docx_layout::measure_font_cache_identity(&measurement.font_chains),
        ))
        .map(|bytes| hash_bytes(&bytes))
        .map_err(|error| format!("fingerprint measurement config: {error}"))?;
        let has_measurement_patch = self.measurement_patch().is_some();
        {
            let mut pagination = self.pagination.borrow_mut();
            if has_measurement_patch
                && (pagination.measured_with != Some(measurement_fingerprint)
                    || pagination.measured_font_chains.as_ref() != Some(&measurement.font_chains)
                    || self.regions.borrow().as_ref().is_some_and(|state| {
                        state.fonts != fonts || state.request_json != input_json
                    }))
            {
                pagination.measurement_patch = None;
            }
        }
        let resident_body = body_story.is_some();
        let main_body = body_story.as_deref() == Some("body");
        let mut block_fingerprints: Option<Vec<Fingerprint>> = None;
        let mut measured_spacing = Vec::new();
        let mut lowered_from = None;
        let mut lowered_generation = None;
        let mut retain_matches = Vec::new();
        let mut input_lowering = None;
        let mut has_floats = false;
        let mut float_width_policy = FloatWidthPolicy::FirstBlock;
        let mut measured_widths = Vec::new();
        let mut measured_font_dependencies = Vec::new();
        let mut measured_table_wrap_frames = Vec::new();
        let mut measured_side_margin_changes = Vec::new();
        let mut measured_float_geometry = None;
        let mut float_flow = Vec::new();
        let mut provisional = false;
        let mut exact_cut = None;
        let mut body = None;
        if let Some(story) = body_story.as_deref() {
            let render_env = parsed_render_env
                .as_ref()
                .ok_or_else(|| "resident body layout requires a render environment".to_owned())?;
            enum Arena {
                Reused(ResidentMeasured),
                /// Blocks to measure, and whether floats couple the whole flow.
                Full(Vec<LayoutBlock>, bool),
            }
            let arena = self
                .with_shared_lowered_story_mapped(
                    story,
                    render_env,
                    &mut || {},
                    |blocks, lowering| -> Result<Arena, String> {
                        input_lowering = Some(lowering);
                        measured_spacing =
                            BlockSpacing::capture_blocks(blocks.iter(), Some(&regions));
                        apply_section_geometry(&mut input, &regions);
                        let (widths, mut table_wrap_frames, side_margin_changes) =
                            region_frames_with_side_margin_changes(blocks.iter(), &input, &regions);
                        if !trigger.uses_region_path() && prefix.is_none() {
                            self.seed_settled_pictures(
                                &input.options,
                                blocks.shared().iter().map(Rc::as_ref),
                                &mut table_wrap_frames,
                                &side_margin_changes,
                                &regions,
                            );
                        }
                        let geometry = initial_float_page_geometry(&input, &regions);
                        measured_widths.clone_from(&widths);
                        measured_table_wrap_frames.clone_from(&table_wrap_frames);
                        measured_side_margin_changes.clone_from(&side_margin_changes);
                        measured_float_geometry = Some(float_geometry_key(&geometry));
                        float_width_policy = FloatWidthPolicy::for_document(blocks.iter());
                        let (floats, margin_floats) = resident_float_kinds(
                            blocks,
                            &widths,
                            float_width_policy,
                            &table_wrap_frames,
                            &measurement,
                            &geometry,
                        )?;
                        has_floats = floats
                            || table_wrap_frames.iter().any(|frame| frame.horizontal_frame.is_some());
                        // margin-relative zones couple the whole flow; re-measure all
                        if margin_floats || (floats && blocks.iter().any(|block| matches!(block, LayoutBlock::Shape(shape) if wraps_by_page_side(shape)))) {
                            return Ok(Arena::Full(blocks.to_vec(), true));
                        }
                        Ok(Arena::Full(blocks.to_vec(), false))
                    },
                )
                .map_err(|error| error.to_string())??;
            if (trigger.uses_region_path() || has_floats)
                && let Some(lowered) = self.render.borrow().stories.get(story)
            {
                lowered_from = Some(Rc::clone(&lowered.blocks));
                lowered_generation = Some(lowered.generation);
            }
            match arena {
                Arena::Reused((measured, fingerprints, records)) => {
                    if trigger.uses_region_path() {
                        retain_matches =
                            std::mem::take(&mut self.pagination.borrow_mut().retain_matches);
                    }
                    measured_font_dependencies =
                        self.pagination.borrow().measured_font_dependencies.clone();
                    input.measured = measured;
                    block_fingerprints = Some(fingerprints);
                    apply_section_geometry(&mut input, &regions);
                    if !records.is_empty()
                        && !flow_wrapping_remeasures(
                            input.measured.iter().map(|measured| &measured.block),
                            &input.options,
                            &regions,
                        )
                    {
                        float_flow = records;
                    }
                }
                Arena::Full(mut blocks, coupled) => {
                    self.pagination.borrow_mut().measured_shift_safe.clear();
                    #[cfg(any())]
                    BODY_MEASUREMENT_WORK.with(|work| work.borrow_mut().1 += 1);
                    let mut section_index = 0;
                    for block in &mut blocks {
                        resolve_line_unit_spacing(
                            block,
                            regions.paragraph_spacing_line_px(section_index),
                        );
                        resolve_doc_grid_pitch(
                            block,
                            regions.doc_grid_snap_pitch_px(section_index),
                        );
                        if advances_region_section(block) {
                            section_index += 1;
                        }
                    }
                    apply_section_geometry_to_blocks(&mut blocks, &mut input.options, &regions);
                    let (widths, mut table_wrap_frames, side_margin_changes) =
                        region_frames_with_side_margin_changes(blocks.iter(), &input, &regions);
                    if !trigger.uses_region_path() && prefix.is_none() {
                        self.seed_settled_pictures(
                            &input.options,
                            blocks.iter(),
                            &mut table_wrap_frames,
                            &side_margin_changes,
                            &regions,
                        );
                        measured_table_wrap_frames.clone_from(&table_wrap_frames);
                        measured_side_margin_changes.clone_from(&side_margin_changes);
                    }
                    let geometry = initial_float_page_geometry(&input, &regions);
                    match prefix {
                        // Floats whose zones only settle later, such as shapes that page-side
                        // wrapping brings into the body, rule a prefix out too.
                        Some(PagePrefix { pages, exact })
                            if !coupled
                                && floats_follow_the_text(&blocks)
                                && (!exact || exact_prefix_body(&regions, &blocks)) =>
                        {
                            let anchored = anchors_objects(&blocks);
                            let region_indices = section_region_indices(blocks.iter());
                            let wrapped_sections = region_indices
                                .as_ref()
                                .map(|_| BodySections::new(&blocks, &input.options));
                            let sections =
                                exact.then(|| BodySections::new(&blocks, &input.options));
                            let through = |last: usize| match &sections {
                                Some(sections) => sections.through(last),
                                None => wrapped_sections.as_ref().map_or_else(
                                    || options_through_section(&request_options, &regions, last),
                                    |sections| sections.through(last),
                                ),
                            };
                            let (mut measures, mut dependencies) = measure_page_prefix(
                                &mut blocks,
                                &widths,
                                float_width_policy,
                                &table_wrap_frames,
                                &measurement,
                                &geometry,
                                &through,
                                pages,
                                anchored,
                                trigger,
                            )?;
                            let cut_is_wrapped = blocks[measures.len()..]
                                .iter()
                                .find_map(|block| match block {
                                    LayoutBlock::SectionBreak(section) => {
                                        Some(section.is_self_describing())
                                    }
                                    _ => None,
                                })
                                .unwrap_or(false);
                            if cut_is_wrapped {
                                let mut flow =
                                    crate::docx_layout::measure_blocks::FloatFlow::with_width_policy(
                                        &blocks,
                                        &widths,
                                        float_width_policy,
                                        &table_wrap_frames,
                                        &measurement,
                                        Some(&geometry),
                                    )?;
                                let end = blocks.len();
                                flow.measure_until(&mut blocks, &widths, &measurement, end)?;
                                dependencies = flow.font_dependencies().to_vec();
                                measures = flow.into_extents();
                            }
                            measured_font_dependencies = dependencies;
                            #[cfg(any())]
                            BODY_MEASUREMENT_WORK.with(|work| {
                                work.borrow_mut().0.extend(0..measures.len());
                            });
                            provisional = measures.len() < blocks.len();
                            blocks.truncate(measures.len());
                            measured_spacing.truncate(measures.len());
                            if provisional {
                                let last = section_breaks(&blocks);
                                input.options = through(last);
                                match sections {
                                    Some(sections) => {
                                        exact_cut = Some(ExactCut {
                                            pages,
                                            document_width: sections.widest_page(),
                                            section: (last < sections.ended.len()).then_some(last),
                                        });
                                    }
                                    None => {
                                        let last = region_indices
                                            .as_ref()
                                            .map_or(last, |indices| indices[last]);
                                        regions.sections.truncate(last + 1);
                                    }
                                }
                            }
                            input.measured = blocks
                                .into_iter()
                                .zip(measures)
                                .map(|(block, measure)| MeasuredBlock { block, measure })
                                .collect();
                        }
                        _ => {
                            let flow = crate::docx_layout::measure_blocks::FloatFlow::with_width_policy(
                                &blocks,
                                &widths,
                                float_width_policy,
                                &table_wrap_frames,
                                &measurement,
                                Some(&geometry),
                            )?;
                            let flow = if has_floats
                                && !coupled
                                && !flow_wrapping_remeasures(
                                    blocks.iter(),
                                    &input.options,
                                    &regions,
                                ) {
                                flow.record_steps()
                            } else {
                                flow
                            };
                            body = Some(BodyMeasure {
                                blocks,
                                widths,
                                flow,
                                fingerprints: Vec::new(),
                            });
                        }
                    }
                }
            }
        } else {
            apply_section_geometry(&mut input, &regions);
            measured_spacing = BlockSpacing::capture_blocks(
                input.measured.iter().map(|entry| &entry.block),
                Some(&regions),
            );
        }
        Ok(PreparedRegionLayout {
            trigger,
            input_json: input_json.to_owned(),
            request_fingerprint,
            region_request_fingerprint,
            input,
            regions,
            skipped_header_footer_ids,
            notes,
            measurement,
            parsed_render_env,
            revision_preview_key,
            measurement_fingerprint,
            fonts,
            resident_body,
            main_body,
            block_fingerprints,
            measured_spacing,
            lowered_from,
            lowered_generation,
            retain_matches,
            input_lowering,
            has_floats,
            float_width_policy,
            measured_widths,
            measured_font_dependencies,
            measured_table_wrap_frames,
            measured_side_margin_changes,
            measured_float_geometry,
            float_flow,
            provisional,
            exact_cut,
            cached_page_totals,
            body,
        })
    }

    /// Gives the pictures of a body with continuous sections the frames the last
    /// pass settled them in, which the arena's retained pictures were measured in.
    fn seed_settled_pictures<'a>(
        &self,
        options: &crate::docx_layout::types::LayoutOptions,
        blocks: impl Iterator<Item = &'a LayoutBlock> + Clone,
        frames: &mut [TableMeasurementFrame],
        side_margin_changes: &[bool],
        regions: &DocumentRegions,
    ) {
        let pagination = self.pagination.borrow();
        let pictures = &pagination.settled_picture_frames;
        if !pictures.is_empty()
            && pagination.input.as_ref().is_some_and(|input| {
                input
                    .measured
                    .iter()
                    .all(|measured| !couples_picture_flow(&measured.block))
            })
            && can_seed_picture_frames(blocks.clone(), options, regions, side_margin_changes)
        {
            seed_picture_frames(blocks, frames, pictures, side_margin_changes);
        }
    }

    /// Checks that both placements agree on the seed, or settles from the cold arena.
    fn settle_continuous_pictures(
        &self,
        mut probe: UnframedPictureProbe,
        pictures: &mut PictureFrames,
        regions: &DocumentRegions,
        measurement: &crate::docx_layout::measure_blocks::MeasurementConfig,
        revision_preview: Option<(u64, &BTreeMap<String, RevisionPreview>, bool)>,
        cached_page_totals: bool,
    ) -> Result<(), String> {
        let measured_spacing = {
            let mut pagination = self.pagination.borrow_mut();
            let input = pagination
                .input
                .as_ref()
                .expect("input retained after successful pagination");
            let layout = pagination
                .layout
                .as_ref()
                .expect("layout retained after successful pagination");
            let settled = probe.matches_seed
                && placed_pictures(input, layout, &probe.side_margin_changes) == *pictures;
            #[cfg(any())]
            PICTURE_SETTLES.with(|count| {
                let (settled_count, again) = count.get();
                count.set(if settled {
                    (settled_count + 1, again)
                } else {
                    (settled_count, again + 1)
                });
            });
            self.pictures_settled.set(settled);
            if settled {
                return Ok(());
            }
            // Without a retained input the next pagination is a full one.
            pagination.input = None;
            pagination.invalidate_measured_reuse();
            std::mem::take(&mut pagination.measured_spacing)
        };
        pictures.clear();
        stabilize_flow_wrapping(
            &mut probe.input,
            regions,
            measurement,
            pictures,
            |input, _| crate::docx_layout::place::layout_document(input),
        )
        .map_err(layout_error_message)?;
        let fingerprints = measured_fingerprints(&probe.input)?;
        self.layout_document_value_with_fingerprints(
            probe.input,
            fingerprints,
            measured_spacing,
            revision_preview,
            cached_page_totals,
            RelayoutTrigger::Interactive,
        )
    }

    /// Everything a region layout pass does after body measurement: header and
    /// footer measurement, pagination and notes, and the retained state.
    fn finish_region_layout_plain(
        &self,
        prepared: PreparedRegionLayout,
    ) -> Result<RegionPass, String> {
        let _moved = (!self.pagination.borrow().moved_blocks.is_empty())
            .then(|| MovedArenaGuard(&self.pagination));
        let PreparedRegionLayout {
            trigger,
            input_json,
            request_fingerprint,
            mut input,
            regions,
            skipped_header_footer_ids,
            mut notes,
            measurement,
            parsed_render_env,
            revision_preview_key,
            measurement_fingerprint,
            fonts,
            resident_body,
            main_body,
            mut block_fingerprints,
            mut measured_spacing,
            lowered_from,
            lowered_generation,
            input_lowering,
            has_floats,
            float_width_policy,
            measured_widths,
            measured_font_dependencies,
            measured_table_wrap_frames,
            measured_side_margin_changes,
            measured_float_geometry,
            float_flow,
            provisional,
            exact_cut,
            cached_page_totals,
            body,
            ..
        } = prepared;
        debug_assert!(
            body.is_none(),
            "the body is measured before a pass finishes"
        );
        let body_section_breaks = input
            .measured
            .iter()
            .filter(|measured| matches!(measured.block, LayoutBlock::SectionBreak(_)))
            .count();
        let revision_preview = parsed_render_env
            .as_ref()
            .map(|env| env.revision_preview.clone())
            .unwrap_or_default();
        let mut measured_headers_footers = if let Some(render_env) = parsed_render_env.as_ref() {
            let cut = exact_cut.and_then(|cut| cut.section);
            self.measure_header_footer_payload(&mut input, &regions, &measurement, render_env, cut)?
        } else {
            None
        };
        let mut pictures = picture_frames_of(
            input.measured.iter().map(|measured| &measured.block),
            &measured_table_wrap_frames,
        );
        let seeded = !pictures.is_empty();
        let mut probe = seeded
            .then(|| {
                probe_unframed_pictures(
                    &input,
                    &measured_spacing,
                    &regions,
                    &measurement,
                    &pictures,
                )
            })
            .transpose()?;
        if probe.is_some() && self.pictures_settled.get() {
            crate::docx_layout::paragraph_spacing::apply_contextual_spacing_measured(&mut input.measured);
        } else if resident_body {
            let mut settled = false;
            if let Some(probe) = probe.take() {
                if probe.matches_seed {
                    let layout = crate::docx_layout::place::layout_document(&mut input)
                        .map_err(layout_error_message)?;
                    settled =
                        placed_pictures(&input, &layout, &probe.side_margin_changes) == pictures;
                }
                if !settled {
                    input = probe.input;
                    pictures.clear();
                    block_fingerprints = None;
                }
            }
            self.pictures_settled.set(settled);
            if !settled
                && stabilize_flow_wrapping(
                    &mut input,
                    &regions,
                    &measurement,
                    &mut pictures,
                    |input, _| crate::docx_layout::place::layout_document(input),
                )
                .map_err(layout_error_message)?
            {
                block_fingerprints = None;
            }
        }
        let mut block_fingerprints = match block_fingerprints {
            // Header and footer extents widen the section breaks' margins after the
            // reuse walk: fingerprint them as a full pass does, as paginated.
            Some(mut fingerprints) => {
                for (fingerprint, measured) in fingerprints.iter_mut().zip(&input.measured) {
                    if matches!(measured.block, LayoutBlock::SectionBreak(_)) {
                        *fingerprint = measured_fingerprint(measured)?;
                    }
                }
                fingerprints
            }
            None => measured_fingerprints(&input)?,
        };
        let refs = input
            .measured
            .iter()
            .flat_map(|measured| collect_note_refs(std::slice::from_ref(&measured.block)))
            .collect::<Vec<_>>();
        let mut previous_notes = PreviousNoteAreas {
            pages: if refs.is_empty() {
                note_page_keys_plain(self.pagination.borrow().layout.as_ref())
            } else {
                Vec::new()
            },
            serials: None,
        };
        // The note fixpoint replays `base_input`. Without notes `input` is the
        // final pass; with notes the final pass carries reserved heights, so
        // the reservation-free pass stays out of the retained pagination state
        // that the next edit paginates against.
        // Placement only zeroes contextual spacing, which every pass applies
        // again, so the note passes replay the body arena in place. Page-side
        // wrapping rewrites shapes per pass, so it replays a copy instead.
        let physical_note_widths =
            section_region_indices(input.measured.iter().map(|entry| &entry.block)).is_some();
        let mut separator_heights = input
            .options
            .note_separator_heights
            .clone()
            .unwrap_or_default();
        let mut base_input = (!refs.is_empty()
            && resident_body
            && input.measured.iter().any(|measured| {
                matches!(&measured.block, LayoutBlock::Shape(shape) if wraps_by_page_side(shape))
            }))
        .then(|| input.clone());
        // what the copy's pictures were measured in
        let base_pictures = base_input
            .as_ref()
            .map(|_| pictures.clone())
            .unwrap_or_default();
        let mut restamped_pages = Vec::new();
        self.pagination.borrow_mut().restore_flowed_tail();
        // Note passes resume from the last relayout's passes over an arena every pass shares
        // and the final pass keeps: no page-side wrapping that reshapes it per pass, no
        // prefix cut, and fingerprints refined as the final pass refines them.
        let note_placer = if refs.is_empty() {
            self.pagination.borrow_mut().note_passes = None;
            None
        } else {
            let retained = self.pagination.borrow_mut().note_passes.take();
            let pagination = self.pagination.borrow();
            let fingerprints = (trigger != RelayoutTrigger::Preview
                && base_input.is_none()
                && !provisional
                && exact_cut.is_none()
                && revision_preview_key == pagination.revision_preview_key
                && !flow_wrapping_remeasures(
                    input.measured.iter().map(|measured| &measured.block),
                    &input.options,
                    &regions,
                ))
            .then(|| {
                let mut fingerprints = block_fingerprints.clone();
                self.prepare_placement_fingerprints_plain(
                    &pagination,
                    &input,
                    &mut fingerprints,
                    Some((revision_preview_key, &revision_preview, main_body)),
                    pagination.options_fingerprint,
                )
                .map(|()| fingerprints)
            })
            .transpose()?;
            let previous = retained.filter(|retained| {
                fingerprints.is_some()
                    && retained.layout_epoch == pagination.layout_epoch
                    && retained.fingerprints == pagination.block_fingerprints
            });
            drop(pagination);
            Some(RefCell::new(NotePassPlacer {
                previous,
                fingerprints,
                placed: VecDeque::new(),
                kept: Vec::new(),
                kept_pages: 0,
            }))
        };
        let (mut initial_layout, mut arena) = if refs.is_empty() {
            self.layout_document_value_with_fingerprints(
                input,
                std::mem::take(&mut block_fingerprints),
                std::mem::take(&mut measured_spacing),
                Some((revision_preview_key, &revision_preview, main_body)),
                cached_page_totals,
                RelayoutTrigger::Interactive,
            )?;
            if let Some(probe) = probe {
                self.settle_continuous_pictures(
                    probe,
                    &mut pictures,
                    &regions,
                    &measurement,
                    Some((revision_preview_key, &revision_preview, main_body)),
                    cached_page_totals,
                )?;
            }
            let layout = self
                .pagination
                .borrow_mut()
                .layout
                .take()
                .expect("layout retained after successful pagination");
            (layout, None)
        } else {
            let (layout, _resumed) = note_placer
                .as_ref()
                .expect("a note placer with notes")
                .borrow_mut()
                .place(&mut input, &self.pagination.borrow())
                .map_err(layout_error_message)?;
            #[cfg(any())]
            if _resumed && NOTE_PASS_FULL_CHECK.with(Cell::get) {
                let mut stamped = layout.clone();
                apply_document_regions(&mut stamped, &regions);
                assert_note_pass_matches_full(&input, &stamped, &regions);
            }
            (layout, Some(input))
        };
        apply_document_regions_tracked(&mut initial_layout, &regions, &mut restamped_pages);
        let presentations = build_note_presentations(&refs, &initial_layout.pages, &regions);
        assign_note_presentations(&mut notes.contents, &presentations);
        let mut note_serials = Vec::new();
        if resident_body {
            let measured_separator_heights = self.measure_resident_notes(
                &mut notes.contents,
                &refs,
                &initial_layout,
                physical_note_widths,
                &regions,
                &measurement,
                parsed_render_env
                    .as_ref()
                    .expect("resident body required render environment"),
                Some(&mut note_serials),
            )?;
            separator_heights
                .footnote
                .extend(measured_separator_heights.footnote);
            separator_heights
                .endnote
                .extend(measured_separator_heights.endnote);
            separator_heights
                .footnote_widths
                .extend(measured_separator_heights.footnote_widths);
            separator_heights
                .endnote_widths
                .extend(measured_separator_heights.endnote_widths);
        }
        if separator_heights != NoteSeparatorHeights::default() {
            for input in base_input.iter_mut().chain(arena.iter_mut()) {
                input.options.note_separator_heights = Some(separator_heights.clone());
            }
        }
        let arenas: Vec<&mut LayoutInput> = if provisional {
            Vec::new()
        } else {
            base_input.iter_mut().chain(arena.iter_mut()).collect()
        };
        let flow = flow_endnotes_into(
            arenas.into_iter(),
            &initial_layout,
            &refs,
            &notes.contents,
            &separator_heights,
            &regions,
        );
        insert_flowed_spacing(&mut measured_spacing, &flow);
        insert_flowed_fingerprints(
            &mut block_fingerprints,
            base_input.as_ref().or(arena.as_ref()),
            &flow,
        )?;
        if !flow.is_empty()
            && let Some(placer) = &note_placer
        {
            // Flowed endnotes change the arena after the initial pass.
            placer.borrow_mut().fingerprints = None;
        }
        let mut note_pass_reshaped = false;
        let stabilized = stabilize_note_layout_retiring(
            |reserved| {
                let mut copy;
                let mut copied_pictures;
                let (pass, pass_pictures) = match (&base_input, arena.as_mut()) {
                    (Some(base), _) => {
                        copy = base.clone();
                        copied_pictures = base_pictures.clone();
                        (&mut copy, &mut copied_pictures)
                    }
                    (None, Some(arena)) => (arena, &mut pictures),
                    (None, None) => {
                        return Err(crate::docx_layout::LayoutError::Invalid(
                            "note passes without a body arena".to_owned(),
                        ));
                    }
                };
                pass.options.footnote_reserved_heights = reservation_options(reserved);
                let reshaped = resident_body
                    && stabilize_flow_wrapping(
                        pass,
                        &regions,
                        &measurement,
                        pass_pictures,
                        |input, _| crate::docx_layout::place::layout_document(input),
                    )?;
                note_pass_reshaped |= base_input.is_none() && reshaped;
                let (mut layout, _resumed) = note_placer
                    .as_ref()
                    .expect("a note placer with notes")
                    .borrow_mut()
                    .place(pass, &self.pagination.borrow())?;
                apply_document_regions_tracked(&mut layout, &regions, &mut restamped_pages);
                #[cfg(any())]
                if _resumed && NOTE_PASS_FULL_CHECK.with(Cell::get) {
                    assert_note_pass_matches_full(pass, &layout, &regions);
                }
                Ok(layout)
            },
            |layout| {
                if let Some(placer) = &note_placer {
                    placer.borrow_mut().retire(layout);
                }
            },
            &refs,
            &notes.contents,
            &separator_heights,
            initial_layout,
            &regions,
        )
        .map_err(layout_error_message)?;
        let notes_converged = stabilized.converged;
        if base_input.is_some() {
            pictures = base_pictures;
        }
        if let Some(mut final_input) = base_input.or(arena) {
            if let Some(placer) = &note_placer {
                placer.borrow_mut().retire(stabilized.layout);
            }
            final_input.options.footnote_reserved_heights =
                reservation_options(&stabilized.reserved_heights);
            let reshaped = resident_body
                && stabilize_flow_wrapping(
                    &mut final_input,
                    &regions,
                    &measurement,
                    &mut pictures,
                    |input, _| crate::docx_layout::place::layout_document(input),
                )
                .map_err(layout_error_message)?;
            let fingerprints = if reshaped || note_pass_reshaped {
                measured_fingerprints(&final_input)?
            } else {
                block_fingerprints
            };
            let taken = take_note_areas(&mut self.pagination.borrow_mut());
            let placed = self.layout_document_value_with_fingerprints(
                final_input,
                fingerprints,
                std::mem::take(&mut measured_spacing),
                Some((revision_preview_key, &revision_preview, main_body)),
                cached_page_totals,
                RelayoutTrigger::Interactive,
            );
            if let Err(error) = placed {
                if let Some(layout) = self.pagination.borrow_mut().layout.as_mut() {
                    for (page, areas) in layout.pages.iter_mut().zip(taken.pages) {
                        page.note_areas = areas;
                    }
                }
                return Err(error);
            }
            previous_notes = taken;
            restamped_pages.clear();
            if let Some(placer) = note_placer {
                let mut pagination = self.pagination.borrow_mut();
                pagination.note_passes = (!reshaped)
                    .then(|| placer.into_inner().keep(&pagination))
                    .flatten();
            }
        } else {
            self.pagination.borrow_mut().layout = Some(stabilized.layout);
        }
        let mut pagination = self.pagination.borrow_mut();
        pagination.retain_body_only(&flow);
        let certified = exact_cut.filter(|cut| cut_exact_prefix(&mut pagination, cut.pages));
        let layout = pagination
            .layout
            .as_mut()
            .expect("layout retained after successful pagination");
        // Pages an incremental pass reused still carry the previous pass's notes.
        for page in &mut layout.pages {
            page.footnote_ids = None;
            page.footnote_columns = None;
            page.note_areas = None;
        }
        layout.partial = provisional || self.partial_document.get();
        layout.cached_page_totals = cached_page_totals;
        apply_document_regions_tracked(layout, &regions, &mut restamped_pages);
        let page_note_map = map_notes_to_pages(&layout.pages, &refs, &regions);
        stamp_note_pages(layout, &page_note_map, &regions);
        let reuse_note_content = resident_body
            && regions.note_areas.is_none()
            && flow.is_empty()
            && note_serials.len() == notes.contents.len();
        let mut note_item_serials = None;
        let (note_changed_pages, note_anchor_pages) = if reuse_note_content {
            let (changed, serials) = attach_note_areas_reusing(
                layout,
                &page_note_map,
                &notes.contents,
                &note_serials,
                &separator_heights,
                &regions,
                previous_notes,
            );
            note_item_serials = Some(serials);
            changed
        } else {
            attach_note_areas(
                layout,
                &page_note_map,
                &notes.contents,
                &separator_heights,
                &regions,
            );
            attach_flowed_endnote_areas(layout, &flow, &notes.contents, &separator_heights);
            note_area_changes_between(&previous_notes.pages, &note_page_keys_plain(Some(layout)))
        };
        let flowed_fragments = take_flowed_fragments(layout, &flow);
        let note_settlement = if notes_converged {
            NoteSettlement::Converged
        } else {
            let required = calculate_note_reserved_heights(
                &page_note_map,
                &notes.contents,
                &layout.pages,
                &separator_heights,
                &regions,
            );
            match reservation_surplus_pages(&stabilized.reserved_heights, &required) {
                Some(numbers) => NoteSettlement::Covering(
                    layout
                        .pages
                        .iter()
                        .enumerate()
                        .filter(|(_, page)| numbers.contains(&page.number))
                        .map(|(index, _)| index)
                        .collect(),
                ),
                None => NoteSettlement::Unsettled,
            }
        };
        let measured_value = measured_headers_footers
            .as_mut()
            .map(|payload| {
                resolve_header_footer_field_widths(payload, layout, &measurement)?;
                let json = serde_json::to_string(&*payload)
                    .map_err(|error| format!("serialize headers/footers: {error}"))?;
                crate::docx_parse::json::reparse_scanned_model(&json, self.doc.package_depth.get())
                    .map_err(|error| match error {
                        crate::docx_parse::ParseError::Canonical(message) => {
                            format!("serialize headers/footers: {message}")
                        }
                        error => error.to_string(),
                    })
            })
            .transpose()?;
        pagination.note_item_serials =
            note_item_serials.map(|serials| (pagination.layout_epoch, serials));
        // Both accumulate until the display is built: a page whose notes changed in an
        // earlier pass and whose anchors alone moved in this one must still be rebuilt.
        pagination.note_changed_pages.extend(note_changed_pages);
        pagination.note_changed_pages.sort_unstable();
        pagination.note_changed_pages.dedup();
        pagination.note_anchor_pages.extend(note_anchor_pages);
        pagination.note_anchor_pages.sort_unstable();
        pagination.note_anchor_pages.dedup();
        pagination.keep_flowed_fragments(flowed_fragments);
        let page_count = certified.map_or(usize::MAX, |cut| cut.pages);
        restamped_pages.retain(|&page| page < page_count);
        if let Some(pages) = &mut pagination.restamped_pages {
            pages.extend(restamped_pages);
        }
        let serial = pagination.layout_epoch;
        let headers_footers = measured_value.or_else(|| regions.headers_footers.clone());
        let notes_clear = notes.contents.is_empty() && refs.is_empty();
        // Multi-section documents are excluded: an edit can move a section
        // boundary without changing the total page count, which changes
        // section-relative page labels and the PAGE/NUMPAGES field widths
        // baked into the retained headers/footers payload. With one section,
        // an unchanged page count implies unchanged labels.
        let single_section = self.lays_out_as_one_section(&regions, body_section_breaks);
        // Unequal columns re-measure blocks at the width of the column they
        // land in, which only the full pass resolves.
        let unequal_columns = pagination.input.as_ref().is_some_and(|input| {
            unequal_column_blocks(
                input.measured.iter().map(|measured| &measured.block),
                &input.options,
                &regions,
            )
            .contains(&true)
        });
        drop(pagination);
        let regional = match (
            resident_body && single_section && !unequal_columns && !provisional,
            parsed_render_env.as_ref(),
        ) {
            (true, Some(env)) => Some((self.regional_fingerprint(&regions, env), env.clone())),
            _ => None,
        };
        self.pagination.borrow_mut().set_font_dependencies(
            measured_font_dependencies,
            resident_body.then_some(&measurement.font_chains),
        );
        let measured_grid_pitches = section_grid_pitches(&regions);
        let measurement = Rc::new(measurement);
        self.regions.replace(Some(ResidentRegionState {
            measurement: Rc::clone(&measurement),
            request_json: input_json,
            request_fingerprint,
            region_request_fingerprint: None,
            fonts,
            headers_footers,
            notes_converged,
            provisional,
            fast_path: regional.map(|(regional, render_env)| RegionFastPathState {
                cached_page_totals,
                skipped_header_footer_ids,
                regions: Rc::new(regions),
                measurement,
                measurement_fingerprint,
                fonts,
                regional,
                notes_clear,
                render_env,
            }),
        }));
        // Only the region-measured arena may seed the next pass's reuse walk.
        let mut pagination = self.pagination.borrow_mut();
        let mut measured_table_wrap_frames = measured_table_wrap_frames;
        if seeded || !pictures.is_empty() {
            // The pictures measured in the frames they settled in.
            if let Some(input) = pagination.input.as_ref() {
                seed_picture_frames(
                    input.measured.iter().map(|measured| &measured.block),
                    &mut measured_table_wrap_frames,
                    &pictures,
                    &measured_side_margin_changes,
                );
            }
        }
        if resident_body && !provisional {
            pagination.settled_picture_frames = pictures;
            pagination.measured_table_wrap_frames = measured_table_wrap_frames;
            pagination.measured_with = Some(measurement_fingerprint);
        }
        pagination.lowered_from = lowered_from;
        pagination.lowered_generation = lowered_generation;
        pagination.measurement_patch = None;
        pagination.input_lowering = input_lowering;
        pagination.measured_widths = measured_widths;
        pagination.measured_grid_pitches = measured_grid_pitches;
        pagination.measured_side_margin_changes = measured_side_margin_changes;
        pagination.measured_float_geometry = measured_float_geometry;
        pagination.float_flow = float_flow;
        pagination.measured_float_width_policy =
            pagination.measured_with.map(|_| float_width_policy);
        pagination.measured_with_floats = has_floats;
        // Checkpoints of a prefix pass describe a cut document.
        if provisional {
            pagination.invalidate_checkpoints();
        }
        drop(pagination);
        if let (true, Some(render_env)) = (resident_body && !provisional, parsed_render_env) {
            self.capture.replace(Some(LayoutCapture {
                version: self.doc.version(),
                serial,
                fonts,
                note_settlement,
                render_env,
                headers_footers: measured_headers_footers.map(Rc::new),
                notes: Rc::new(notes.contents),
            }));
        }
        self.region_retention_valid.set(false);
        Ok(RegionPass {
            notes_converged,
            provisional,
            certified_width: certified.map(|cut| cut.document_width),
        })
    }

    fn finish_region_layout(&self, prepared: PreparedRegionLayout) -> Result<RegionPass, String> {
        self.finish_region_layout_plain(prepared)
    }

    /// Whether a body with `section_breaks` lays out as one section of `regions`. Hosts repeat
    /// the final section after the parsed ones, which local lowering reads as one section when
    /// the body has no section break.
    fn lays_out_as_one_section(&self, regions: &DocumentRegions, section_breaks: usize) -> bool {
        section_breaks == 0 && (regions.sections.len() <= 1 || self.local_lowering.get())
    }

    /// A fingerprint of the header and footer stories `regions` reference, lowered in `env`,
    /// cell and control content included; a story that cannot be lowered counts as absent.
    fn regional_fingerprint(&self, regions: &DocumentRegions, env: &RenderEnv) -> u64 {
        let mut stories = BTreeSet::new();
        for section_index in 0..regions.sections.len() {
            if let Some(refs) = effective_header_footer_refs(regions, section_index) {
                stories.extend(
                    [
                        refs.header_default,
                        refs.header_first,
                        refs.header_even,
                        refs.footer_default,
                        refs.footer_first,
                        refs.footer_even,
                    ]
                    .into_iter()
                    .flatten()
                    .map(|r_id| {
                        (
                            crate::docx_edit::header_footer::story_id(&r_id),
                            self.doc.header_footer_story(&r_id),
                        )
                    }),
                );
            }
        }
        let mut bytes = Vec::new();
        for (identity, story) in stories {
            let lowered = self
                .with_resident_story(&story, env, |blocks| serde_json::to_vec(blocks).ok())
                .ok()
                .flatten();
            bytes.extend_from_slice(identity.as_bytes());
            bytes.push(0);
            bytes.extend_from_slice(
                &hash_bytes(lowered.as_deref().unwrap_or_default()).to_le_bytes(),
            );
            bytes.push(u8::from(lowered.is_some()));
        }
        hash_bytes(&bytes)
    }

    fn lower_note_separator(
        &self,
        kind: &str,
        render_env: &RenderEnv,
    ) -> Result<Option<Rc<Vec<LayoutBlock>>>, String> {
        let Some(state) = self.doc.note_separator_state()? else {
            self.note_separators.borrow_mut().take();
            return Ok(None);
        };
        let sourced_env = RenderEnv {
            font_theme: render_env
                .font_theme
                .clone()
                .or_else(|| crate::docx_edit::bridge::source_font_theme(&self.doc)),
            group_pictures: crate::docx_edit::bridge::group_picture_sources(&self.doc, render_env),
            ..render_env.clone()
        };
        let render_env = &sourced_env;
        let depth = self.doc.package_depth.get();
        let mut cache = self.note_separators.borrow_mut();
        if cache.as_ref().is_none_or(|cached| {
            !Arc::ptr_eq(&cached.state, &state)
                || cached.env != *render_env
                || cached.doc.package_depth.get() != depth
        }) {
            let scratch = EditingDoc::new(1);
            scratch.package_depth.set(depth);
            let stories: Vec<(String, Vec<serde_json::Value>)> =
                serde_json::from_slice(&state).map_err(|error| error.to_string())?;
            let stories: Vec<_> = stories
                .iter()
                .map(|(kind, paragraphs)| (kind.clone(), paragraphs.as_slice()))
                .collect();
            crate::docx_edit::seed::seed_blocks(
                &scratch,
                self.doc.source_metadata().as_deref(),
                &stories,
            )?;
            *cache = Some(LoweredNoteSeparators {
                state,
                doc: scratch,
                env: render_env.clone(),
                blocks: HashMap::new(),
                revealable: HashMap::new(),
            });
        }
        let cached = cache.as_mut().expect("separator cache initialized");
        if let Some(blocks) = cached.blocks.get(kind) {
            return Ok(Some(Rc::clone(blocks)));
        }
        if cached.doc.story_len(kind).is_err() {
            return Ok(None);
        }
        let blocks = Rc::new(
            crate::docx_edit::bridge::yrs_doc_to_layout_blocks(&cached.doc, kind, render_env)
                .map_err(|error| error.to_string())?,
        );
        cached.blocks.insert(kind.to_owned(), Rc::clone(&blocks));
        Ok(Some(blocks))
    }

    /// The separator blocks a revision preview can reveal, for the preview font superset.
    fn note_separator_revealable(
        &self,
        kind: &str,
        render_env: &RenderEnv,
    ) -> Result<Option<Rc<Vec<LayoutBlock>>>, String> {
        if self.lower_note_separator(kind, render_env)?.is_none() {
            return Ok(None);
        }
        let mut cache = self.note_separators.borrow_mut();
        let cached = cache.as_mut().expect("separator cache initialized");
        if let Some(blocks) = cached.revealable.get(kind) {
            return Ok(Some(Rc::clone(blocks)));
        }
        let mut local = crate::docx_edit::bridge::local::LocalLowering::new(false);
        let (_, _, revealable, _) = crate::docx_edit::bridge::preview::lower_recorded(
            &cached.doc,
            kind,
            &cached.env,
            &mut local,
            false,
        )
        .map_err(|error| error.to_string())?;
        let revealable = Rc::new(revealable);
        cached
            .revealable
            .insert(kind.to_owned(), Rc::clone(&revealable));
        Ok(Some(revealable))
    }

    fn measure_note_separators(
        &self,
        contents: &[crate::docx_layout::footnotes::NoteContent],
        layout: &Layout,
        physical_widths: bool,
        regions: &DocumentRegions,
        measurement: &crate::docx_layout::measure_blocks::MeasurementConfig,
        render_env: &RenderEnv,
    ) -> Result<NoteSeparatorHeights, String> {
        use crate::docx_layout::paragraph_spacing::{
            apply_contextual_spacing_blocks, get_spacing_after, get_spacing_before,
        };

        let mut heights = NoteSeparatorHeights::default();
        let Some(first_page) = layout.pages.first() else {
            return Ok(heights);
        };
        let sections: BTreeSet<_> = (0..regions.sections.len())
            .chain(layout.pages.iter().map(|page| page.region_section_index))
            .collect();
        let mut first_pages = HashMap::new();
        for page in &layout.pages {
            first_pages.entry(page.region_section_index).or_insert(page);
        }
        let mut frames: Vec<_> = sections
            .iter()
            .map(|&section| (section, first_pages.get(&section).copied(), false))
            .collect();
        if physical_widths {
            frames.extend(
                layout
                    .pages
                    .iter()
                    .map(|page| (page.region_section_index, Some(page), true)),
            );
        }
        for (kind, name) in [
            (NoteKind::Footnote, "footnote"),
            (NoteKind::Endnote, "endnote"),
        ] {
            if !contents.iter().any(|content| content.note_kind == kind) {
                continue;
            }
            let Some(lowered) = self.lower_note_separator(name, render_env)? else {
                continue;
            };
            let mut measured_heights = HashMap::new();
            for &(section_index, page, physical) in &frames {
                let section = regions
                    .sections
                    .get(section_index)
                    .or_else(|| regions.sections.last());
                let size = page
                    .map(|page| &page.size)
                    .or_else(|| section.and_then(|section| section.page_size.as_ref()))
                    .unwrap_or(&first_page.size);
                let margins = page
                    .map(|page| page.body_margins.as_ref().unwrap_or(&page.margins))
                    .or_else(|| section.and_then(|section| section.margins.as_ref()))
                    .unwrap_or(&first_page.margins);
                let width = (size.w - margins.left - margins.right).max(1.0);
                let line_px = regions.paragraph_spacing_line_px(section_index);
                let grid_pitch = regions.doc_grid_snap_pitch_px(section_index);
                let key = (
                    width.to_bits(),
                    line_px.to_bits(),
                    grid_pitch.map(f64::to_bits),
                );
                let height = if let Some(&height) = measured_heights.get(&key) {
                    height
                } else {
                    exav_render_ooxml::shim::guard::check(100 * lowered.len() as u64)
                        .map_err(|spent| spent.to_string())?;
                    let mut blocks = lowered.as_ref().clone();
                    for block in &mut blocks {
                        resolve_line_unit_spacing(block, line_px);
                        resolve_doc_grid_pitch(block, grid_pitch);
                    }
                    apply_contextual_spacing_blocks(&mut blocks);
                    let measures =
                        crate::docx_layout::measure_blocks::measure_blocks_without_table_compat_shift(
                            &mut blocks,
                            width,
                            measurement,
                        )?;
                    let mut height = 0.0;
                    let mut previous_after = 0.0_f64;
                    for (block, measure) in blocks.iter().zip(&measures) {
                        if let (LayoutBlock::Paragraph(paragraph), BlockExtent::Paragraph(extent)) =
                            (block, measure)
                        {
                            height += previous_after.max(get_spacing_before(paragraph))
                                + extent
                                    .lines
                                    .iter()
                                    .map(|line| line.line_height)
                                    .sum::<f64>();
                            previous_after = get_spacing_after(paragraph);
                        } else {
                            height += previous_after
                                + crate::docx_layout::measure_blocks::extent_height(measure);
                            previous_after = 0.0;
                        }
                    }
                    height += previous_after;
                    measured_heights.insert(key, height);
                    height
                };
                if physical {
                    heights.insert_for_width(kind, section_index, width, height);
                } else {
                    match kind {
                        NoteKind::Footnote => &mut heights.footnote,
                        NoteKind::Endnote => &mut heights.endnote,
                    }
                    .insert(section_index, height);
                }
            }
        }
        Ok(heights)
    }

    /// Drops the note measurements a change since the last call may have left stale: all of
    /// them when the document changed outside its stories or the environment, sources or
    /// measurement differ, and otherwise those whose stories changed.
    fn retain_note_measurements(
        &self,
        render_env: &RenderEnv,
        measurement: &crate::docx_layout::measure_blocks::MeasurementConfig,
    ) {
        let basis = NoteMeasurementBasis {
            context: self.note_context.get(),
            env: render_env.clone(),
            media: self.doc.media_sources(),
            sources: crate::docx_edit::bridge::local::LoweringSources::of(&self.doc),
            measurement: (
                measurement.defaults.clone(),
                measurement.compat.clone(),
                measurement.authoritative_shaping,
                measurement.font_chains.clone(),
            ),
            fonts: crate::docx_layout::measure_fonts_generation(),
        };
        let mut render = self.render.borrow_mut();
        let notes = &mut render.notes;
        let (revision, changed) = self.doc.stories_changed_since(notes.revision);
        if notes.basis.as_ref() != Some(&basis) {
            notes.entries.clear();
            notes.basis = Some(basis);
        } else if !changed.is_empty() {
            notes.entries.retain(|_, note| {
                !note
                    .stories
                    .iter()
                    .any(|story| changed.binary_search(story).is_ok())
            });
        }
        notes.revision = revision;
    }

    #[allow(clippy::too_many_arguments)]
    fn measure_resident_notes(
        &self,
        contents: &mut [crate::docx_layout::footnotes::NoteContent],
        refs: &[crate::docx_layout::footnotes::NoteRefLocation],
        layout: &Layout,
        physical_widths: bool,
        regions: &DocumentRegions,
        measurement: &crate::docx_layout::measure_blocks::MeasurementConfig,
        render_env: &RenderEnv,
        mut serials: Option<&mut Vec<Option<u64>>>,
    ) -> Result<NoteSeparatorHeights, String> {
        if let Some(serials) = serials.as_deref_mut() {
            serials.clear();
            serials.resize(contents.len(), None);
        }
        let separator_heights = self.measure_note_separators(
            contents,
            layout,
            physical_widths,
            regions,
            measurement,
            render_env,
        )?;
        self.retain_note_measurements(render_env, measurement);
        let cache_measurements = !contents.is_empty() && !self.doc.holds_pending_update();
        let mut anchors = HashMap::new();
        for (page, ids) in map_note_anchors_to_pages(&layout.pages, refs).iter() {
            for id in ids {
                anchors.entry(*id).or_insert(*page);
            }
        }
        let mut numbered = HashMap::new();
        for page in &layout.pages {
            numbered.entry(page.number).or_insert(page);
        }
        for (index, content) in contents.iter_mut().enumerate() {
            let Some(&page_number) = anchors.get(&content.map_id()) else {
                continue;
            };
            let Some(&anchor) = numbered.get(&page_number) else {
                continue;
            };
            let flowed = flows_with_body(content.note_kind, regions, anchor.region_section_index);
            let page = flowed
                .then(|| flow_target_page(&layout.pages, regions, anchor.region_section_index))
                .flatten()
                .unwrap_or(anchor);
            let width = if flowed {
                flow_column_width(page)
            } else {
                let columns = regions.footnote_columns(page.region_section_index);
                let content_width = page.size.w - page.margins.left - page.margins.right;
                ((content_width - (columns.saturating_sub(1) as f64) * FOOTNOTE_COLUMN_GAP_PX)
                    / columns as f64)
                    .max(1.0)
            };
            let prefix = match content.note_kind {
                crate::docx_layout::footnotes::NoteKind::Footnote => "fn",
                crate::docx_layout::footnotes::NoteKind::Endnote => "en",
            };
            let story = format!("{prefix}:{}", content.id);
            let line_px = regions.paragraph_spacing_line_px(page.region_section_index);
            let grid_pitch = regions.doc_grid_snap_pitch_px(page.region_section_index);
            let presentation = NotePresentationKey {
                width: width.to_bits(),
                line_px: line_px.to_bits(),
                grid_pitch: grid_pitch.map(f64::to_bits),
                number: content.display_number.unwrap_or(1),
                label: content.display_label.as_deref().unwrap_or("1").to_owned(),
            };
            if let Some(note) = self
                .render
                .borrow()
                .notes
                .entries
                .get(&story)
                .filter(|note| note.presentation == presentation)
            {
                content.blocks.clone_from(&note.blocks);
                content.measures.clone_from(&note.measures);
                content.height = note.height;
                if let Some(serials) = serials.as_deref_mut() {
                    serials[index] = Some(note.serial);
                }
                continue;
            }
            #[cfg(any())]
            NOTE_STORY_MEASUREMENTS.with(|count| count.set(count.get() + 1));
            let (mut blocks, stories) = self
                .with_lowered_story_mapped(&story, render_env, &mut || {}, |blocks, (_, map)| {
                    (
                        blocks
                            .iter()
                            .map(|block| block.as_ref().clone())
                            .collect::<Vec<_>>(),
                        cache_measurements.then(|| map.stories.clone()),
                    )
                })
                .map_err(|error| error.to_string())?;
            for block in &mut blocks {
                resolve_line_unit_spacing(block, line_px);
                resolve_doc_grid_pitch(block, grid_pitch);
            }
            apply_note_presentation(&mut blocks, presentation.number, &presentation.label);
            let measures = crate::docx_layout::measure_blocks::measure_blocks_without_table_compat_shift(
                &mut blocks,
                width,
                measurement,
            )?;
            content.height = measures
                .iter()
                .map(crate::docx_layout::measure_blocks::extent_height)
                .sum();
            if let Some(stories) = stories {
                let serial = next_note_content_serial();
                if let Some(serials) = serials.as_deref_mut() {
                    serials[index] = Some(serial);
                }
                self.render.borrow_mut().notes.entries.insert(
                    story,
                    MeasuredNote {
                        stories,
                        presentation,
                        blocks: blocks.clone(),
                        measures: measures.clone(),
                        height: content.height,
                        serial,
                    },
                );
            }
            content.blocks = blocks;
            content.measures = measures;
        }
        Ok(separator_heights)
    }

    /// Tells whether a header/footer id has no story; remembers each answer.
    fn missing_header_footer_part(&self) -> impl FnMut(&str) -> bool + '_ {
        let aliases = std::cell::LazyCell::new(|| self.doc.header_footer_aliases());
        let mut known = HashMap::<String, bool>::new();
        move |id| {
            if let Some(missing) = known.get(id) {
                return *missing;
            }
            let absent = |id: &str| {
                let txn = self.doc.yrs_doc().transact();
                crate::docx_edit::story_text(&txn, &format!("hf:{id}")).is_none()
            };
            let missing = absent(id)
                && aliases
                    .iter()
                    .find(|(alias, _)| alias == id)
                    .is_none_or(|(_, canonical)| absent(canonical));
            known.insert(id.to_owned(), missing);
            missing
        }
    }

    fn skip_missing_header_footer_refs(&self, regions: &mut DocumentRegions) -> Vec<String> {
        let mut missing = self.missing_header_footer_part();
        let mut skipped = Vec::new();
        let mut available = |id: &str| {
            let missing = missing(id);
            if missing {
                skipped.push(id.to_owned());
            }
            !missing
        };
        for section in &mut regions.sections {
            if let Some(properties) = &mut section.properties {
                for refs in [
                    &mut properties.header_references,
                    &mut properties.footer_references,
                ]
                .into_iter()
                .flatten()
                {
                    refs.retain(|reference| available(&reference.r_id));
                }
            }
            if let Some(refs) = &mut section.header_footer_refs {
                for slot in [
                    &mut refs.header_default,
                    &mut refs.header_first,
                    &mut refs.header_even,
                    &mut refs.footer_default,
                    &mut refs.footer_first,
                    &mut refs.footer_even,
                ] {
                    if slot.as_deref().is_some_and(|id| !available(id)) {
                        *slot = None;
                    }
                }
            }
        }
        skipped.sort_unstable();
        skipped.dedup();
        if let Some(variants) = regions
            .headers_footers
            .as_mut()
            .and_then(|payload| payload.get_mut("variants")?.as_array_mut())
        {
            variants.retain(|variant| {
                variant["rId"]
                    .as_str()
                    .is_none_or(|id| !skipped.iter().any(|skipped| skipped == id))
            });
        }
        skipped
    }

    fn remove_inherited_first_ref_copies(&self, regions: &mut DocumentRegions) {
        let count = regions.sections.len();
        let mut resident_sections = None;
        for index in (1..count).rev() {
            let (prior, following) = regions.sections.split_at_mut(index);
            let section = &mut following[0];
            if section.title_pg || section.properties.is_none() {
                continue;
            }
            let (Some(previous), Some(refs)) = (
                prior[index - 1].header_footer_refs.as_ref(),
                section.header_footer_refs.as_mut(),
            ) else {
                continue;
            };
            for (reference, previous, default, key) in [
                (
                    &mut refs.header_first,
                    &previous.header_first,
                    &refs.header_default,
                    "headerReferences",
                ),
                (
                    &mut refs.footer_first,
                    &previous.footer_first,
                    &refs.footer_default,
                    "footerReferences",
                ),
            ] {
                let Some(r_id) = reference
                    .as_ref()
                    .filter(|r_id| default.is_none() && Some(*r_id) == previous.as_ref())
                else {
                    continue;
                };
                let sections =
                    resident_sections.get_or_insert_with(|| self.doc.list_sections().ok());
                let Some(sections) = sections
                    .as_ref()
                    .filter(|sections| (sections.len()..=sections.len() + 1).contains(&count))
                else {
                    return;
                };
                let Some(section) = sections.get(index).or_else(|| sections.last()) else {
                    return;
                };
                let contains_first = |properties: &serde_json::Value| {
                    properties[key].as_array().is_some_and(|references| {
                        references.iter().any(|reference| {
                            reference["type"] == "first"
                                && reference["rId"].as_str() == Some(r_id.as_str())
                        })
                    })
                };
                if contains_first(&section.resolved) && !contains_first(&section.authored) {
                    *reference = None;
                }
            }
        }
    }

    /// Whether a section from `from` on shows a header or footer, as measuring
    /// it would find; header extension then applies to every section.
    fn shows_header_or_footer_from(
        &self,
        regions: &DocumentRegions,
        from: usize,
        render_env: &RenderEnv,
    ) -> Result<bool, String> {
        if from >= regions.sections.len() {
            return Ok(false);
        }
        let mut refs = HeaderFooterRefs::default();
        let mut stories: HashMap<String, bool> = HashMap::new();
        for (index, section) in regions.sections.iter().enumerate() {
            if let Some(authored) = &section.header_footer_refs {
                refs.inherit(authored);
            }
            if index < from {
                continue;
            }
            for (.., r_id) in header_footer_descriptors(section, refs.clone()) {
                let Some(r_id) = r_id else {
                    continue;
                };
                let shown = match stories.get(&r_id) {
                    Some(&shown) => shown,
                    None => {
                        let story = self.doc.header_footer_story(&r_id);
                        self.with_resident_story(&story, render_env, |blocks| !blocks.is_empty())
                            .map_err(|error| error.to_string())?
                    }
                };
                if shown {
                    return Ok(true);
                }
                stories.insert(r_id, shown);
            }
        }
        Ok(false)
    }

    fn measure_header_footer_payload(
        &self,
        input: &mut LayoutInput,
        regions: &DocumentRegions,
        measurement: &crate::docx_layout::measure_blocks::MeasurementConfig,
        render_env: &RenderEnv,
        cut: Option<usize>,
    ) -> Result<Option<HeaderFooterPayload>, String> {
        let cut = cut.map(|cut| {
            section_region_indices(input.measured.iter().map(|measured| &measured.block))
                .and_then(|indices| indices.get(cut).copied())
                .unwrap_or(cut)
        });
        let mut variants: Vec<HeaderFooterVariant> = Vec::new();
        let sections = regions.sections.len();
        let measured = cut.map_or(sections, |cut| (cut + 1).min(sections));
        let mut descriptors = Vec::new();
        for section_index in 0..measured {
            let Some(refs) = effective_header_footer_refs(regions, section_index) else {
                continue;
            };
            for (kind, hf_type, r_id) in
                header_footer_descriptors(&regions.sections[section_index], refs)
            {
                if let Some(r_id) = r_id {
                    descriptors.push((section_index, kind, hf_type, r_id));
                }
            }
        }
        if measured < sections && !descriptors.is_empty() {
            let used: HashSet<_> = descriptors
                .iter()
                .map(|(_, kind, _, r_id)| (r_id.clone(), *kind == HeaderFooterKind::Header))
                .collect();
            let mut refs = measured
                .checked_sub(1)
                .and_then(|index| effective_header_footer_refs(regions, index))
                .unwrap_or_default();
            let mut last = HashMap::new();
            for (section_index, section) in regions.sections.iter().enumerate().skip(measured) {
                if let Some(authored) = &section.header_footer_refs {
                    refs.inherit(authored);
                }
                for (order, (kind, hf_type, r_id)) in
                    header_footer_descriptors(section, refs.clone())
                        .into_iter()
                        .enumerate()
                {
                    let Some(r_id) = r_id else {
                        continue;
                    };
                    if used.contains(&(r_id.clone(), kind == HeaderFooterKind::Header)) {
                        last.insert(
                            (r_id, kind == HeaderFooterKind::Header),
                            (section_index, order, kind, hf_type),
                        );
                    }
                }
            }
            let mut later: Vec<_> = last
                .into_iter()
                .map(|((r_id, _), (section_index, order, kind, hf_type))| {
                    (section_index, order, kind, hf_type, r_id)
                })
                .collect();
            later.sort_by_key(|(section_index, order, ..)| (*section_index, *order));
            descriptors.extend(
                later
                    .into_iter()
                    .map(|(section_index, _, kind, hf_type, r_id)| {
                        (section_index, kind, hf_type, r_id)
                    }),
            );
        }
        // The variant of each story and geometry, `None` when it shows nothing.
        let mut shared: HashMap<_, Option<usize>> = HashMap::new();
        for (section_index, kind, hf_type, r_id) in descriptors {
            let section = &regions.sections[section_index];
            let page_size = section
                .page_size
                .clone()
                .or_else(|| input.options.page_size.clone())
                .unwrap_or(crate::docx_layout::types::Size {
                    w: 816.0,
                    h: 1056.0,
                });
            let margins = crate::docx_layout::section_breaks::resolve_page_margins(
                section.margins.as_ref().or(input.options.margins.as_ref()),
            );
            let key = (
                r_id.clone(),
                kind == HeaderFooterKind::Header,
                hf_type as u8,
                [page_size.w, page_size.h].map(f64::to_bits),
                [margins.top, margins.right, margins.bottom, margins.left].map(f64::to_bits),
                [margins.header, margins.footer].map(|distance| distance.map(f64::to_bits)),
                regions.paragraph_spacing_line_px(section_index).to_bits(),
                regions.doc_grid_snap_pitch_px(section_index).map(f64::to_bits),
            );
            if let Some(known) = shared.get(&key) {
                if let Some(position) = *known {
                    let variant: &mut HeaderFooterVariant = &mut variants[position];
                    variant.sections.push(section_index);
                }
                continue;
            }
            let content_width = (page_size.w - margins.left - margins.right).max(1.0);
            let mut blocks = self
                .with_resident_story(&self.doc.header_footer_story(&r_id), render_env, |blocks| {
                    blocks
                        .iter()
                        .map(|block| block.as_ref().clone())
                        .collect::<Vec<_>>()
                })
                .map_err(|error| error.to_string())?;
            for block in &mut blocks {
                resolve_line_unit_spacing(block, regions.paragraph_spacing_line_px(section_index));
                resolve_doc_grid_pitch(block, regions.doc_grid_snap_pitch_px(section_index));
            }
            let metrics = HeaderFooterMetrics {
                kind,
                page_size: &page_size,
                margins: &margins,
            };
            #[cfg(any())]
            HEADER_FOOTER_MEASUREMENTS.with(|count| count.set(count.get() + 1));
            let watermark = regions.header_watermarks.get(&r_id).cloned();
            let blank = watermark.is_some().then(|| HeaderFooterVariant {
                r_id: r_id.clone(),
                kind,
                hf_type,
                sections: vec![section_index],
                measured: Vec::new(),
                height: 0.0,
                flow_height: 0.0,
                visual_top: 0.0,
                visual_bottom: 0.0,
                field_widths: Vec::new(),
                watermark: None,
            });
            if let Some(mut variant) = measure_header_footer(
                r_id,
                kind,
                hf_type,
                section_index,
                blocks,
                content_width,
                metrics,
                measurement,
            )?
            .or(blank)
            {
                variant.watermark = watermark;
                shared.insert(key, Some(variants.len()));
                variants.push(variant);
            } else {
                shared.insert(key, None);
            }
        }
        if variants.is_empty()
            && regions.watermark.is_none()
            && !self.shows_header_or_footer_from(regions, measured, render_env)?
        {
            return Ok(None);
        }
        extend_input_for_header_footer(input, regions, &variants, cut);
        Ok(Some(HeaderFooterPayload {
            title_pg: false,
            even_and_odd_headers: regions.even_and_odd_headers,
            title_page_sections: regions
                .sections
                .iter()
                .enumerate()
                .filter_map(|(index, section)| section.title_pg.then_some(index))
                .collect(),
            even_and_odd_sections: regions
                .sections
                .iter()
                .enumerate()
                .filter_map(|(index, section)| {
                    section
                        .even_and_odd_headers
                        .unwrap_or(regions.even_and_odd_headers)
                        .then_some(index)
                })
                .collect(),
            variants,
            watermark: regions.watermark.clone(),
            header_watermarks: regions
                .header_watermarks
                .values()
                .any(|watermark| watermark["kind"] == "text"),
        }))
    }

    fn prepare_placement_fingerprints_plain(
        &self,
        previous: &PaginationState,
        input: &LayoutInput,
        block_fingerprints: &mut [Fingerprint],
        revision_preview: Option<(u64, &BTreeMap<String, RevisionPreview>, bool)>,
        input_options_fingerprint: u64,
    ) -> Result<(), String> {
        let _ = (previous, input, block_fingerprints);
        let _ = (revision_preview, input_options_fingerprint);
        Ok(())
    }

    fn layout_document_value_with_fingerprints(
        &self,
        mut input: LayoutInput,
        mut block_fingerprints: Vec<Fingerprint>,
        measured_spacing: Vec<BlockSpacing>,
        revision_preview: Option<(u64, &BTreeMap<String, RevisionPreview>, bool)>,
        cached_page_totals: bool,
        trigger: RelayoutTrigger,
    ) -> Result<(), String> {
        self.consume_relayout_trigger();
        if !trigger.uses_region_path() {
            self.reset_region_retention(true);
        }
        let _moved = (trigger.uses_region_path()
            || !self.pagination.borrow().moved_blocks.is_empty())
        .then(|| MovedArenaGuard(&self.pagination));
        if block_fingerprints.len() != input.measured.len() {
            return Err("resident pagination fingerprints do not match measured blocks".to_owned());
        }
        if measured_spacing.len() != input.measured.len() {
            return Err("resident pagination spacing does not match measured blocks".to_owned());
        }
        self.resumable.replace(None);
        self.capture.borrow_mut().take();
        let input_options_fingerprint = options_fingerprint(&input)?;
        let previous_page_count = self
            .pagination
            .borrow()
            .layout
            .as_ref()
            .map(|layout| layout.pages.len());
        let (incremental, deltas) = (false, HashMap::new());
        let run = full_pass(&mut input)?;
        self.retain_placement(
            input,
            block_fingerprints,
            measured_spacing,
            revision_preview,
            cached_page_totals,
            run,
            (incremental, deltas, previous_page_count),
            input_options_fingerprint,
            trigger,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn retain_placement(
        &self,
        input: LayoutInput,
        block_fingerprints: Vec<Fingerprint>,
        measured_spacing: Vec<BlockSpacing>,
        revision_preview: Option<(u64, &BTreeMap<String, RevisionPreview>, bool)>,
        cached_page_totals: bool,
        run: crate::docx_layout::place::IncrementalLayout,
        (incremental, deltas, previous_page_count): (bool, HashMap<String, i64>, Option<usize>),
        input_options_fingerprint: u64,
        trigger: RelayoutTrigger,
    ) -> Result<(), String> {
        if measured_spacing.len() != input.measured.len() {
            return Err("resident pagination spacing does not match measured blocks".to_owned());
        }
        if trigger.uses_region_path() {
            self.resumable.replace(None);
            self.capture.borrow_mut().take();
        }
        let crate::docx_layout::place::IncrementalLayout {
            checkpointed: run,
            rebuilt_page_ranges,
        } = run;
        let mut pagination = self.pagination.borrow_mut();
        pagination.input = Some(input);
        pagination.float_flow.clear();
        pagination.flowed_tail = None;
        pagination.measured_spacing = measured_spacing;
        pagination.moved_blocks.clear();
        if trigger.uses_region_path() {
            pagination.retain_matches.clear();
        }
        pagination.invalidate_measured_reuse();
        pagination.measured_float_width_policy = None;
        pagination.set_font_dependencies(Vec::new(), None);
        pagination.lowered_from = None;
        pagination.lowered_generation = None;
        pagination.measurement_patch = None;
        pagination.input_lowering = None;
        if trigger.uses_region_path() {
            pagination.region_placements.clear();
        }
        let mut layout = run.layout;
        // Every pass over part of a package, the resident edit paths' too.
        layout.partial = self.partial_document.get();
        layout.cached_page_totals = cached_page_totals;
        let same_page_count = previous_page_count == Some(layout.pages.len());
        pagination.layout = Some(layout);
        pagination.checkpoints = run.checkpoints;
        pagination.block_fingerprints = block_fingerprints;
        pagination.options_fingerprint = input_options_fingerprint;
        pagination.doc_epoch = self.doc_epoch();
        if let Some((key, preview, _)) = revision_preview {
            pagination.revision_preview_key = key;
            pagination.revision_preview = preview.clone();
        }
        if trigger.uses_region_path() {
            pagination.display_full_rebuild |= !incremental
                || !same_page_count
                || (pagination.display_layout_pending && !pagination.display_uses_region_path);
            if !pagination.display_full_rebuild {
                let state = &mut *pagination;
                if state.display_layout_pending {
                    if state.rebuilt_page_ranges.is_empty() {
                        state
                            .display_rebuilt_pages
                            .extend(state.rebuilt_page_start..state.rebuilt_page_end);
                    } else {
                        state
                            .display_rebuilt_pages
                            .extend(state.rebuilt_page_ranges.iter().flat_map(Clone::clone));
                    }
                }
                for (key, delta) in deltas {
                    let pending = state.position_deltas.entry(key).or_default();
                    match pending.checked_add(delta) {
                        Some(delta) => *pending = delta,
                        None => {
                            state.display_full_rebuild = true;
                            break;
                        }
                    }
                }
            }
            pagination.limit_display_damage();
        } else {
            pagination.display_full_rebuild |= pagination.display_layout_pending;
            pagination.position_deltas = deltas;
            pagination.note_changed_pages.clear();
            pagination.note_anchor_pages.clear();
            pagination.display_rebuilt_pages.clear();
            pagination.limit_display_damage();
        }
        pagination.display_uses_region_path = trigger.uses_region_path();
        pagination.rebuilt_page_start = run.rebuilt_page_start;
        pagination.rebuilt_page_end = run.rebuilt_page_end;
        pagination.rebuilt_page_ranges = rebuilt_page_ranges;
        pagination.display_layout_pending = true;
        pagination.last_incremental = incremental;
        if !incremental || !same_page_count {
            pagination.restamped_pages = None;
        }
        pagination.layout_epoch = pagination.layout_epoch.wrapping_add(1);
        pagination.pagination_calls = pagination.pagination_calls.wrapping_add(1);
        pagination.incremental_pagination_calls = pagination
            .incremental_pagination_calls
            .wrapping_add(u64::from(incremental));
        pagination.pagination_blocks_placed = pagination
            .pagination_blocks_placed
            .wrapping_add(run.placed_blocks as u64);
        Ok(())
    }

    #[doc(hidden)]
    pub fn retained_pages_display_list(
        &self,
        font_chains: &BTreeMap<String, Vec<u32>>,
        build: &dyn Fn(usize) -> bool,
    ) -> Result<
        (
            DisplayList,
            Vec<crate::docx_layout::display_list::UnreadableDisplayInput>,
        ),
        String,
    > {
        let pagination = self.pagination.borrow();
        let input = pagination
            .input
            .as_ref()
            .ok_or_else(|| "resident pagination input is not built".to_owned())?;
        let layout = pagination
            .layout
            .as_ref()
            .ok_or_else(|| "resident layout is not built".to_owned())?;
        let regions = self.regions.borrow();
        let extras = serde_json::json!({
            "headersFooters": regions.as_ref().and_then(|state| state.headers_footers.as_ref()),
            "fontChains": font_chains,
        });
        crate::docx_layout::build_resident_display_list_partial_observed(
            input,
            layout,
            &extras.to_string(),
            build,
            &mut || {},
        )
        .map(|(resident, list)| (list, resident.unreadable().to_vec()))
    }

}

