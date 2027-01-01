// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
pub(crate) mod batch;
pub mod charts;
mod formula_entry;
mod geometry;
pub(crate) mod hidden_sizes;
mod merge_overlap;
mod preserved_fragments;
#[path = "../xlsx_view.rs"]
pub(crate) mod view;
#[path = "../xlsx_marks.rs"]
pub(crate) mod marks;
mod proposal_preview;
mod proposals;
pub(crate) mod reads;
pub(crate) mod recovery;
mod rich_text;
pub mod selection;
#[path = "snapshot/assembly.rs"]
pub(crate) mod snapshot_assembly;
mod staging;
pub(crate) mod target;
use self::hidden_sizes::{
    AuthoredDimensions, HiddenSizes, LocalDimensions, adopt_authored_sizes,
    derive_replica_hidden_sizes, derive_source_hidden_sizes, dimension_changes, with_shared_model,
};
use self::proposals::{StagedProposal, proposal_edit_is_stale, proposal_targets};
use self::staging::PreparedCommit;

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::{Range, RangeInclusive};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use exav_render_ooxml::ooxml_drawingml::chart::ChartSpace;
use serde::{Deserialize, Serialize};
use crate::xlsx_calc::graph::DepGraph;
use crate::xlsx_calc::{
    RecalcResult, rebuild_and_recalc_all_after, rebuild_and_recalc_all_with_seed,
    recalc_after_with_recomputed, recalc_after_with_seed,
};
use crate::xlsx_model::{
    Border, BorderEdge, BorderStyle, CellFormat, CellRange, CellRef, CellValue, ChartAnchor,
    DefinedName, Fill, FreezePane, HAlign, Hyperlink, MAX_COLS, MAX_ROWS, NumberFormat, Sheet,
    SheetChart, SheetId, SheetPicture, Stylesheet, VAlign, Workbook as WorkbookModel,
};
use crate::xlsx_ops::{
    BorderLineStyle, BorderPreset, CapturedFormat, CellState, HorizontalAlignment,
    NumberFormatMutation, Op, OpError, Proposal, ProposalGhost, ProposalSet, ProposedEdit,
    Provenance, StylePatch, TextWrapping, Transaction, UndoStack, VerticalAlignment,
    insertion_keeps_chart_anchor_on_grid,
};
use crate::xlsx_parse::{
    ChartRefresh, ChartRefreshPlan, DefinedFunctionNames, FormulaNames, display_formula, saves_as,
};
use crate::xlsx_render::chart::chart_regions_with_geometry;
use crate::xlsx_render::region::{
    viewport_for_range_with_geometry, viewport_for_used_range_with_geometry,
};
use crate::xlsx_render::scaled;
use crate::xlsx_render::{
    ChartRegion, ChartResize, DisplayList, GhostEdit, GridGeometry, PrintMetrics, RenderError,
    Viewport, build_display_list_with_geometry_and_formats, build_print_display_list_with_geometry,
    chart_at_point, display_text, display_viewport_with_geometry, moved_chart_anchor,
    resized_chart_anchor, resolve_chart_anchor, visible_merged_ranges_with_geometry,
};

#[cfg(all())]
use crate::xlsx::RenderedPng;
use crate::xlsx::authority::{
    AuthorityError, FILTER_DATABASE_NAME, HistoryUpdate, LocalHistory, MAX_STATE_VECTOR_ENTRIES,
    SnapshotAdoption, StagedLocalUpdate, StagedUpdate, SyncOrigin, WorkbookAuthority,
    WorkbookStructure, is_collaborative_local_layout_op, is_structural_op,
    validate_hyperlink_edit_baseline,
};
use crate::xlsx::conditional::Budget;
use crate::xlsx::move_range::{
    MoveBudget, MoveError, MovedAnswer, move_range_ops, preserved_move_unsupported_part,
};
use crate::xlsx::sheet_json::{
    MAX_CHART_ANCHORS_PER_DRAWING, MAX_CHART_FIELD_BYTES, MAX_CHART_REFS_PER_CHART,
    MAX_CHARTS_PER_SHEET, MAX_HYPERLINK_FIELD_BYTES, MAX_HYPERLINKS_PER_SHEET,
};
use crate::xlsx::snapshot::package::PackageSlot;
use crate::xlsx::structured::ExportSource;
use crate::xlsx::{
    CalculationOptions, CalculationResult, CellAddress, CellEdit, CellInput, EditProfile,
    EditStage, Error, HistoryState, MutationResult, NumberFormatKind, ProposalAcceptance,
    ProposalRequest, ProtectedSheets, RenderOptions, Result, SelectionFormatting, SheetInfo,
    TextSearchMatch, UnevaluatedCell, UpdateEvent, UpdateOrigin,
};
use batch::DocumentVersion;
use staging::CommitHistory;

pub(crate) const MAX_RANGE_CELLS: u64 = 100_000;
pub const DEFAULT_TEXT_SEARCH_LIMIT: usize = 1_000;
const MAX_COL_WIDTH: f64 = 255.0;
const MAX_ROW_HEIGHT: f64 = 409.5;
/// Maximum accepted encoded update or state-vector size: 64 MiB.
pub const MAX_COLLABORATION_BYTES: usize = 64 * 1024 * 1024;
/// Largest browser-safe collaboration client identifier.
pub const MAX_COLLABORATION_CLIENT_ID: u64 = (1_u64 << 53) - 1;
/// Maximum client entries accepted in a collaboration state vector.
pub const MAX_COLLABORATION_STATE_VECTOR_ENTRIES: u32 = MAX_STATE_VECTOR_ENTRIES;
pub const MAX_DISPLAY_CELLS: u64 = 250_000;
pub const MAX_PIXMAP_DIM: u32 = 16_384;
pub const MAX_PIXMAP_PIXELS: u64 = 16_777_216;

fn source_style_xml_markers(source: &[u8]) -> Option<Stylesheet> {
    let rels =
        exav_render_ooxml::ooxml_opc::unzip_parts_where(source, exav_render_ooxml::ooxml_opc::MAX_TOTAL_UNCOMPRESSED_BYTES, |name| {
            name.trim_start_matches('/') == "xl/_rels/workbook.xml.rels"
        })
        .ok()?;
    let path =
        crate::xlsx_parse::styles_part_name(rels.first().map(|(_, bytes)| bytes.as_slice())).ok()?;
    let parts =
        exav_render_ooxml::ooxml_opc::unzip_parts_where(source, exav_render_ooxml::ooxml_opc::MAX_TOTAL_UNCOMPRESSED_BYTES, |name| {
            name.trim_start_matches('/') == path.trim_start_matches('/')
        })
        .ok()?;
    let (_, bytes) = parts.first()?;
    let markers = crate::xlsx_parse::source_style_xml_markers(bytes).ok()?;
    let mut styles = Stylesheet::default();
    for index in markers {
        styles.mark_xf_extra_xml(index);
    }
    styles.inherit_xf_xml_markers(&Stylesheet::default());
    Some(styles)
}

#[must_use = "dropping the subscription stops update delivery"]
pub struct UpdateSubscription {
    observers: Weak<Mutex<UpdateObservers>>,
    id: u64,
}

impl Drop for UpdateSubscription {
    fn drop(&mut self) {
        if let Some(observers) = self.observers.upgrade() {
            observers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .listeners
                .remove(&self.id);
        }
    }
}

type UpdateListener = dyn Fn(UpdateEvent) + Send + Sync + 'static;

#[derive(Default)]
struct UpdateObservers {
    listeners: BTreeMap<u64, Arc<UpdateListener>>,
    next_id: u64,
}

enum WorkbookMode {
    Standalone,
    Collaborative { structure: Box<WorkbookStructure> },
}

/// Package identity the model does not carry: per current sheet, the source
/// sheet it came from and the shared-string entry each of its cells was
/// authored against.
#[derive(Default)]
pub(crate) struct PreservedSheetState {
    pub(crate) origins: Vec<Option<usize>>,
    pub(crate) shared_string_cells: Arc<Vec<crate::xlsx_parse::SharedStringCells>>,
    /// Where each sheet's source rows and columns sit after the row and column
    /// edits made since the package was read. `None` for a sheet with no source,
    /// or once a replay changed the structure and replaced the model wholesale,
    /// which reserializes edited sheets.
    pub(crate) axes: Vec<Option<crate::xlsx_parse::SheetAxes>>,
    /// Whether each sheet was added in this session, so its properties are the
    /// defaults of a new sheet rather than unknown ones.
    pub(crate) created: Vec<bool>,
}

impl Clone for PreservedSheetState {
    fn clone(&self) -> Self {
        #[cfg(any())]
        let shared_string_cells = if crate::xlsx::authority::force_full_materialization() {
            Arc::new(self.shared_string_cells.as_ref().clone())
        } else {
            self.shared_string_cells.clone()
        };
        #[cfg(not(any()))]
        let shared_string_cells = self.shared_string_cells.clone();
        Self {
            origins: self.origins.clone(),
            shared_string_cells,
            axes: self.axes.clone(),
            created: self.created.clone(),
        }
    }
}

impl PreservedSheetState {
    /// Reorders the per-sheet state from the sheets `before` named to the ones
    /// `after` names, so a sheet keeps its own wherever it now sits. A sheet
    /// that only `after` holds was added in this session.
    fn rekey(&mut self, before: &[String], after: &[String]) {
        if before == after {
            return;
        }
        let source = after
            .iter()
            .map(|key| before.iter().position(|known| known == key))
            .collect::<Vec<_>>();
        let take = |sheet: &Option<usize>| sheet.and_then(|index| self.origins.get(index).copied());
        self.origins = source.iter().map(|sheet| take(sheet).flatten()).collect();
        let cells = &self.shared_string_cells;
        self.shared_string_cells = Arc::new(
            source
                .iter()
                .map(|sheet| {
                    sheet
                        .and_then(|index| cells.get(index).cloned())
                        .unwrap_or_default()
                })
                .collect(),
        );
        self.axes = source
            .iter()
            .map(|sheet| sheet.and_then(|index| self.axes.get(index).cloned().flatten()))
            .collect();
        self.created = source
            .iter()
            .map(|sheet| {
                sheet.is_none_or(|index| self.created.get(index).copied().unwrap_or(false))
            })
            .collect();
    }

    /// Sheets a restored state added carry no package identity.
    fn resize(&mut self, sheets: usize) {
        self.origins.resize(sheets, None);
        Arc::make_mut(&mut self.shared_string_cells).resize_with(sheets, Default::default);
        self.axes.resize(sheets, None);
        self.created.resize(sheets, false);
    }

    /// Drops shared-string provenance after identity-less replay.
    fn forget_shared_strings(&mut self) {
        for cells in Arc::make_mut(&mut self.shared_string_cells) {
            cells.clear();
        }
    }

    /// Drops source-address tracking after identity-less replay.
    fn forget_axes(&mut self) {
        self.axes.fill(None);
    }

    fn forget_after_replay(&mut self, previous_generation: Option<i64>, generation: i64) {
        if previous_generation != Some(generation) {
            self.forget_shared_strings();
            self.forget_axes();
        }
    }

    fn insert(&mut self, index: usize) {
        let index = index.min(self.origins.len());
        self.origins.insert(index, None);
        Arc::make_mut(&mut self.shared_string_cells)
            .insert(index, crate::xlsx_parse::SharedStringCells::new());
        self.axes.insert(index, None);
        self.created.insert(index.min(self.created.len()), true);
    }

    fn move_sheet(&mut self, from: usize, to: usize) {
        let origin = self.origins.remove(from);
        self.origins.insert(to, origin);
        let cells = Arc::make_mut(&mut self.shared_string_cells).remove(from);
        Arc::make_mut(&mut self.shared_string_cells).insert(to, cells);
        let axes = self.axes.remove(from);
        self.axes.insert(to, axes);
        let created = self.created.remove(from);
        self.created.insert(to, created);
    }

    fn remove(&mut self, index: usize) {
        if index < self.origins.len() {
            self.origins.remove(index);
            Arc::make_mut(&mut self.shared_string_cells).remove(index);
        }
        if index < self.axes.len() {
            self.axes.remove(index);
        }
        if index < self.created.len() {
            self.created.remove(index);
        }
    }

    /// Carries each cell's shared-string provenance to the address the op moves
    /// it to; a cell inside a deleted span loses it with the cell.
    fn shift(&mut self, sheet: SheetId, op: &Op) {
        if sheet.0 as usize >= self.shared_string_cells.len() {
            return;
        }
        let cells = &mut Arc::make_mut(&mut self.shared_string_cells)[sheet.0 as usize];
        *cells = cells
            .iter()
            .filter_map(|(&(row, col), &index)| {
                let moved = crate::xlsx_ops::remap_ref(CellRef::new(row, col), op)?;
                Some(((moved.row, moved.col), index))
            })
            .collect();
        if let Some(axes) = self
            .axes
            .get_mut(sheet.0 as usize)
            .and_then(|axes| axes.as_mut())
        {
            match *op {
                Op::InsertRows { at, count, .. } => axes.rows.insert(at, count),
                Op::DeleteRows { at, count, .. } => axes.rows.delete(at, count),
                Op::InsertCols { at, count, .. } => axes.cols.insert(at, count),
                Op::DeleteCols { at, count, .. } => axes.cols.delete(at, count),
                // a move permutes tracks instead of shifting them; the map
                // carries that permutation so the save still reads each source
                // row and column (and every attribute it holds) back once
                Op::MoveRows {
                    row, count, before, ..
                } => axes.rows.move_block(row, count, before),
                Op::MoveCols {
                    col, count, before, ..
                } => axes.cols.move_block(col, count, before),
                _ => {}
            }
        }
    }
}

/// Undo-issued identity token: the preserved sheet state on both sides of one
/// committed transaction. Only replaying history restores a sheet's package
/// identity; a fresh add never inherits one.
#[derive(Clone)]
struct PreservedStateHistory {
    before: PreservedSheetState,
    after: PreservedSheetState,
    proposals_before: Option<Vec<Proposal>>,
    proposals_after: Option<Vec<Proposal>>,
    active_sheet: Option<ActiveSheetHistory>,
}

#[derive(Clone, Copy)]
struct ActiveSheetHistory {
    before: SheetId,
    after: SheetId,
}

struct SheetInfoCache {
    info: SheetInfo,
    bounds: Option<CellRange>,
    geometry_generation: Option<u64>,
}

impl SheetInfoCache {
    fn extend_bounds(&mut self, at: CellRef) {
        if self.bounds.is_some_and(|bounds| bounds.contains(at)) {
            return;
        }
        let bounds = self.bounds.get_or_insert(CellRange::new(at, at));
        *bounds = CellRange::new(
            CellRef::new(bounds.start.row.min(at.row), bounds.start.col.min(at.col)),
            CellRef::new(bounds.end.row.max(at.row), bounds.end.col.max(at.col)),
        );
        self.geometry_generation = None;
    }

}

fn freeze_pane_counts(pane: Option<FreezePane>) -> (u32, u32) {
    pane.map_or((0, 0), |pane| (pane.rows, pane.cols))
}

/// A reported cell by sheet, row and column, with the functions it names.
type ReportedCell = (u32, u32, u32, Vec<String>);

/// The cycle, limited and unevaluated cells of a calculation, order aside.
fn calculation_status(result: &CalculationResult) -> [BTreeSet<ReportedCell>; 3] {
    let cells = |cells: &[CellAddress]| {
        cells
            .iter()
            .map(|address| {
                (
                    address.sheet.0,
                    address.cell.row,
                    address.cell.col,
                    Vec::new(),
                )
            })
            .collect()
    };
    let unevaluated = result
        .unevaluated_cells
        .iter()
        .map(|cell| {
            let CellAddress { sheet, cell: at } = cell.address;
            (sheet.0, at.row, at.col, cell.functions.clone())
        })
        .collect();
    [
        cells(&result.cycle_cells),
        cells(&result.limited_cells),
        unevaluated,
    ]
}

/// On the used range's edge — the only place removing a cell can shrink it.
fn on_used_edge(bounds: Option<CellRange>, at: CellRef) -> bool {
    bounds.is_some_and(|bounds| {
        bounds.contains(at)
            && (at.row == bounds.start.row
                || at.row == bounds.end.row
                || at.col == bounds.start.col
                || at.col == bounds.end.col)
    })
}

/// How full recalculations came by their dependency graph.
#[derive(Default)]
struct GraphReuse {
    /// The model epoch at which the graph last matched a build over the model.
    current_at: Option<u64>,
    #[cfg(any(any(), any()))]
    keeps: u64,
    #[cfg(any(any(), any()))]
    rebuilds: u64,
}

pub struct Workbook {
    #[cfg(any())]
    pub(crate) font_manager: exav_render_ooxml::fonts::FontManager,
    #[cfg(all(any(), all()))]
    pub(crate) fonts: Mutex<crate::xlsx::font::FontRegistry>,
    authority: AuthoritySlot,
    mode: WorkbookMode,
    pending_remote_updates: Vec<Vec<u8>>,
    model: WorkbookModel,
    source_package: Option<PackageSlot>,
    snapshot_package_lineage: Option<snapshot_assembly::Lineage>,
    /// Source bytes for verbatim member passthrough on save.
    source_container: Option<exav_render_ooxml::ooxml_opc::SourceContainer>,
    preserved: PreservedSheetState,
    invalidated_text_sources: Option<BTreeSet<(usize, u32, u32)>>,
    preserved_undo: Vec<PreservedStateHistory>,
    preserved_redo: Vec<PreservedStateHistory>,
    edited_since_open: bool,
    recalculated_since_open: bool,
    calculations_since_open: u64,
    moved_references_since_open: bool,
    active_sheet: SheetId,
    undo: UndoStack,
    graph: Option<DepGraph>,
    graph_reuse: GraphReuse,
    rand_seed: Option<u32>,
    /// The clock the last recalculation gave TODAY and NOW, which conditional
    /// rules reading them are decided with; `None` until a recalculation with one.
    calculated_now: Option<f64>,
    proposals: ProposalSet,
    last_calculation: CalculationResult,
    update_observers: Arc<Mutex<UpdateObservers>>,
    /// Anchor of each chart frame in the source package, by `frame_id`.
    opened_anchors: BTreeMap<String, ChartAnchor>,
    /// `sheet_info` walks the whole model; memoized between edits because the
    /// ops a commit applies almost always prove it unchanged.
    sheet_info_cache: Mutex<Option<SheetInfoCache>>,
    /// Mutation counter; chart resolutions cache against it.
    model_epoch: u64,
    geometry_cache: Mutex<HashMap<SheetId, geometry::GeometryState>>,
    /// Rotated whenever the authority is replaced; half of [`Workbook::version`].
    version_nonce: String,
    /// Changes committed since the nonce was minted; the other half.
    committed_changes: u64,
    /// Chart plans by part path and resolutions by part path and owner sheet.
    chart_cache: Mutex<ChartCache>,
    conditional_cache: Mutex<crate::xlsx::conditional::Cache>,
    marks: marks::Cache,
    /// SHA-256 of retained source parts that exports have cited.
    source_part_hashes: Mutex<BTreeMap<String, String>>,
}

/// A standalone workbook opened from a package builds its authority the first time something
/// needs it, from the model that package parsed and the readings an open would have used.
struct AuthoritySlot {
    built: OnceLock<WorkbookAuthority>,
    deferred: Option<Box<DeferredAuthority>>,
}

enum AuthorityBuild {
    Eager,
    Deferred,
    RecoverySource,
}

struct DeferredAuthority {
    legacy_dimensions: Vec<crate::xlsx_parse::LegacySheetDimensions>,
    legacy_styles: Option<Stylesheet>,
    /// Committed changes the authority has not seen, replayed in order when it is built.
    changes: Vec<DeferredChange>,
    styles: Option<Arc<Stylesheet>>,
}

/// A change committed while the authority was deferred, with what staging it would have taken.
enum DeferredChange {
    Commit {
        ops: Vec<Op>,
        origin: SyncOrigin,
        styles: Arc<Stylesheet>,
        history: LocalHistory,
    },
    Apply {
        ops: Vec<Op>,
        origin: SyncOrigin,
        styles: Arc<Stylesheet>,
    },
}

impl DeferredAuthority {
    fn shared_styles(&mut self, styles: &Stylesheet) -> Arc<Stylesheet> {
        match &self.styles {
            Some(last) if last.same_state(styles) => Arc::clone(last),
            _ => {
                let styles = Arc::new(styles.clone());
                self.styles = Some(Arc::clone(&styles));
                styles
            }
        }
    }

    /// Stages each change exactly as the commit that made it would have.
    fn replay(&self, authority: &mut WorkbookAuthority) -> Result<()> {
        for change in &self.changes {
            match change {
                DeferredChange::Commit {
                    ops,
                    origin,
                    styles,
                    history,
                } => {
                    if let Some(sync) = authority.prepare_range_format_sync(ops, *origin) {
                        authority
                            .commit_range_format_sync(sync, *history)
                            .map_err(authority_error)?;
                    } else {
                        let staged = authority
                            .stage_standalone_ops_v1(ops, *origin, styles, None)
                            .map_err(authority_error)?;
                        authority
                            .adopt_local_update(staged, *history)
                            .map_err(authority_error)?;
                    }
                }
                DeferredChange::Apply {
                    ops,
                    origin,
                    styles,
                } => {
                    authority
                        .apply_ops_with_update(ops, *origin, styles, false)
                        .map_err(authority_error)?;
                }
            }
        }
        Ok(())
    }
}

impl AuthoritySlot {
    fn built(authority: WorkbookAuthority) -> Self {
        Self {
            built: OnceLock::from(authority),
            deferred: None,
        }
    }

    fn get(&self) -> Result<&WorkbookAuthority> {
        self.built.get().ok_or_else(missing_authority)
    }

    fn get_mut(&mut self) -> Result<&mut WorkbookAuthority> {
        self.built.get_mut().ok_or_else(missing_authority)
    }

    fn has_pending_updates(&self) -> bool {
        self.built
            .get()
            .is_some_and(WorkbookAuthority::has_pending_updates)
    }
}

#[cfg(any())]
thread_local! {
    pub(crate) static EAGER_AUTHORITY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(any())]
thread_local! {
    /// Removes one edge from a kept graph before it recalculates.
    pub(crate) static CORRUPT_KEPT_EDGE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn missing_authority() -> Error {
    Error::CollaborativeState("the workbook's authority was not built".into())
}

#[derive(Default)]
struct ChartCache {
    plans: HashMap<String, Arc<ChartRefreshPlan>>,
    spaces: HashMap<(String, String), CachedChartSpace>,
    edited_epoch: u64,
    edited: HashMap<(String, String), Option<Arc<ChartSpace>>>,
    /// the pictures each source sheet draws, as authored.
    pictures: HashMap<usize, Arc<Vec<SheetPicture>>>,
}

struct CachedChartSpace {
    plan: Arc<ChartRefreshPlan>,
    refresh: ChartRefresh,
    theme: crate::xlsx_model::styles::Theme,
    epoch: u64,
    space: Arc<ChartSpace>,
}

type PeerHydrationCell = (CellRef, CellValue, Option<String>, Option<u32>);

#[derive(Serialize, Deserialize)]
#[doc(hidden)]
pub struct PeerHydration {
    cells: Vec<Vec<PeerHydrationCell>>,
    delta: bool,
    deleted_cells: Vec<Vec<CellRef>>,
    arrays: Vec<Vec<(CellRef, CellRange)>>,
    last_calculation: CalculationResult,
    recalculated_since_open: bool,
    calculations_since_open: u64,
    rand_seed: Option<u32>,
    active_sheet: SheetId,
    version_nonce: String,
    committed_changes: u64,
    client_id: Option<u64>,
    #[serde(default)]
    proposal_id_counter: u64,
}

impl Workbook {
    pub fn open(bytes: &[u8]) -> Result<Self> {
        Self::open_internal(bytes, true, None)
    }

    /// Opens to draw: formulas keep the results the file holds.
    pub fn open_for_drawing(bytes: &[u8]) -> Result<Self> {
        Self::open_source(bytes, false, None, AuthorityBuild::RecoverySource)
    }

    pub fn open_for_read(bytes: &[u8]) -> Result<Self> {
        let mut workbook = Self::open_internal(bytes, false, None)?;
        workbook.derive_unevaluated(None);
        Ok(workbook)
    }

    fn open_internal(bytes: &[u8], build_graph: bool, client_id: Option<u64>) -> Result<Self> {
        Self::open_source(bytes, build_graph, client_id, AuthorityBuild::Deferred)
    }

    fn open_source(
        bytes: &[u8],
        build_graph: bool,
        client_id: Option<u64>,
        authority_build: AuthorityBuild,
    ) -> Result<Self> {
        crate::xlsx_model::open_timing! {
            let timing_parse = crate::xlsx_model::open_timing::span("package_parse");
        }
        let parts = exav_render_ooxml::ooxml_opc::unzip_parts(bytes).map_err(Error::Package)?;
        let mut names = HashSet::with_capacity(parts.len());
        for (name, _) in &parts {
            if !names.insert(name) {
                return Err(Error::DuplicatePart(name.clone()));
            }
        }
        let parsed = crate::xlsx_parse::parse_workbook_with_owned_package(parts)?;
        crate::xlsx_model::open_timing! { drop(timing_parse); }
        let mut workbook = Self::from_source_deferring(
            parsed.workbook,
            Some(parsed.package),
            parsed.active_sheet,
            build_graph,
            client_id,
            &parsed.legacy_dimensions,
            (parsed.legacy_styles.as_ref(), &[]),
            authority_build,
        )?;
        Ok(workbook)
    }

    pub fn rand_seed(&self) -> Option<u32> {
        self.rand_seed
    }

    fn from_parts(
        model: WorkbookModel,
        source_package: Option<crate::xlsx_parse::PreservedPackage>,
        active_sheet: SheetId,
        build_graph: bool,
        client_id: Option<u64>,
    ) -> Result<Self> {
        Self::from_source(
            model,
            source_package,
            active_sheet,
            build_graph,
            client_id,
            &[],
            (None, &[]),
        )
    }

    fn from_source(
        model: WorkbookModel,
        source_package: Option<crate::xlsx_parse::PreservedPackage>,
        active_sheet: SheetId,
        build_graph: bool,
        client_id: Option<u64>,
        legacy_dimensions: &[crate::xlsx_parse::LegacySheetDimensions],
        legacy_styles: (Option<&Stylesheet>, &[Stylesheet]),
    ) -> Result<Self> {
        Self::from_source_deferring(
            model,
            source_package,
            active_sheet,
            build_graph,
            client_id,
            legacy_dimensions,
            legacy_styles,
            AuthorityBuild::Eager,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_source_deferring(
        mut model: WorkbookModel,
        source_package: Option<crate::xlsx_parse::PreservedPackage>,
        active_sheet: SheetId,
        build_graph: bool,
        client_id: Option<u64>,
        legacy_dimensions: &[crate::xlsx_parse::LegacySheetDimensions],
        legacy_styles: (Option<&Stylesheet>, &[Stylesheet]),
        authority_build: AuthorityBuild,
    ) -> Result<Self> {
        model.styles.read_declared_number_formats();
        model.styles.num_fmts.sort_by_key(|(id, _)| *id);
        if model.sheets.is_empty() {
            return Err(Error::NoSheets);
        }
        keep_drawable(&mut model);
        let active_sheet = if (active_sheet.0 as usize) < model.sheets.len() {
            active_sheet
        } else {
            SheetId(0)
        };
        if let Some(client_id) = client_id {
            validate_collaboration_client_id(client_id)?;
        }
        let deferred_source = source_package.as_ref().filter(|_| {
            !matches!(authority_build, AuthorityBuild::Eager)
                && client_id.is_none()
                && legacy_styles.1.is_empty()
        });
        let (authority, model, structure) = if let Some(package) = deferred_source {
            if matches!(authority_build, AuthorityBuild::Deferred) {
                WorkbookAuthority::check_source_admission(package.original_workbook())
                    .map_err(Error::CollaborativeState)?;
            }
            let slot = AuthoritySlot {
                built: OnceLock::new(),
                deferred: Some(Box::new(DeferredAuthority {
                    legacy_dimensions: legacy_dimensions.to_vec(),
                    legacy_styles: legacy_styles.0.cloned(),
                    changes: Vec::new(),
                    styles: None,
                })),
            };
            (slot, model, None)
        } else {
            return Err(missing_authority());
        };
        let opened_anchors = model.sheets.iter().flat_map(|sheet| &sheet.charts).fold(
            BTreeMap::new(),
            |mut anchors, chart| {
                anchors.insert(chart.frame_id(), chart.anchor);
                anchors
            },
        );
        let graph = build_graph.then(|| DepGraph::build(&model));
        let mode = match (client_id, structure) {
            (Some(_), Some(structure)) => WorkbookMode::Collaborative {
                structure: Box::new(structure),
            },
            _ => WorkbookMode::Standalone,
        };
        let preserved = match &source_package {
            Some(package) => PreservedSheetState {
                origins: (0..model.sheets.len())
                    .map(|index| (index < package.source_sheet_count()).then_some(index))
                    .collect(),
                shared_string_cells: Arc::new(
                    (0..model.sheets.len())
                        .map(|index| package.source_shared_string_cells(index))
                        .collect(),
                ),
                axes: vec![Some(crate::xlsx_parse::SheetAxes::default()); model.sheets.len()],
                created: vec![false; model.sheets.len()],
            },
            None => PreservedSheetState {
                origins: vec![None; model.sheets.len()],
                shared_string_cells: Arc::new(vec![Default::default(); model.sheets.len()]),
                axes: vec![None; model.sheets.len()],
                created: vec![false; model.sheets.len()],
            },
        };
        let version_nonce = batch::mint_nonce();
        let mut workbook = Self {
            authority,
            mode,
            pending_remote_updates: Vec::new(),
            model,
            source_package: source_package.map(PackageSlot::Present),
            snapshot_package_lineage: None,
            source_container: None,
            preserved,
            invalidated_text_sources: Some(BTreeSet::new()),
            preserved_undo: Vec::new(),
            preserved_redo: Vec::new(),
            edited_since_open: false,
            recalculated_since_open: false,
            calculations_since_open: 0,
            moved_references_since_open: false,
            active_sheet,
            undo: UndoStack::new(),
            graph,
            graph_reuse: GraphReuse::default(),
            rand_seed: None,
            calculated_now: None,
            proposals: ProposalSet::new(),
            last_calculation: CalculationResult::default(),
            update_observers: Arc::new(Mutex::new(UpdateObservers::default())),
            opened_anchors,
            sheet_info_cache: Mutex::new(None),
            model_epoch: 0,
            geometry_cache: Mutex::new(HashMap::new()),
            version_nonce,
            committed_changes: 0,
            chart_cache: Mutex::new(ChartCache::default()),
            conditional_cache: Mutex::new(crate::xlsx::conditional::Cache::default()),
            marks: Default::default(),
            source_part_hashes: Mutex::new(BTreeMap::new()),
            #[cfg(any())]
            font_manager: exav_render_ooxml::fonts::FontManager::new(
                &crate::xlsx::OpenOptions::default().font_source,
                crate::xlsx::OpenOptions::default().font_loading,
            )?,
            #[cfg(all(any(), all()))]
            fonts: Mutex::new(crate::xlsx::font::FontRegistry::default()),
        };
        if build_graph {
            workbook.mark_graph_current();
            workbook.derive_unevaluated(None);
        }
        Ok(workbook)
    }

    fn require_snapshot_standalone(&self) -> crate::xlsx::snapshot::SnapshotResult<()> {
        if matches!(self.mode, WorkbookMode::Standalone) {
            Ok(())
        } else {
            Err(crate::xlsx::snapshot::SnapshotError::new(
                "collaborative workbooks cannot be snapshotted",
            ))
        }
    }

    /// # Panics
    ///
    /// When a standalone workbook's deferred authority cannot be built; see
    /// [`Workbook::try_client_id`].
    pub fn client_id(&self) -> u64 {
        self.built_authority().client_id()
    }

    /// The authority, built from the opened package the first time anything needs it.
    fn authority(&self) -> Result<&WorkbookAuthority> {
        if let Some(authority) = self.authority.built.get() {
            return Ok(authority);
        }
        let (Some(deferred), Some(package)) = (&self.authority.deferred, &self.source_package)
        else {
            return Err(missing_authority());
        };
        let (mut authority, _, _) = WorkbookAuthority::from_source_with_projection(
            package.materialize()?.original_workbook(),
            None,
            &deferred.legacy_dimensions,
            deferred.legacy_styles.as_ref(),
            &[],
        )
        .map_err(authority_error)?;
        deferred.replay(&mut authority)?;
        Ok(self.authority.built.get_or_init(|| authority))
    }

    /// Whether a standalone commit leaves the authority unbuilt and logs the change instead:
    /// only while nothing observes the updates the authority would encode.
    fn defers_staging(&self) -> bool {
        self.authority.built.get().is_none()
            && self.authority.deferred.is_some()
            && !self.has_update_consumers()
    }

    fn defer_apply(&mut self, ops: &[Op], origin: SyncOrigin) -> Result<()> {
        let deferred = self
            .authority
            .deferred
            .as_deref_mut()
            .ok_or_else(missing_authority)?;
        let styles = deferred.shared_styles(&self.model.styles);
        deferred.changes.push(DeferredChange::Apply {
            ops: ops.to_vec(),
            origin,
            styles,
        });
        Ok(())
    }

    fn ensure_authority(&mut self) -> Result<()> {
        self.authority()?;
        self.authority.deferred = None;
        Ok(())
    }

    fn built_authority(&self) -> &WorkbookAuthority {
        match self.authority() {
            Ok(authority) => authority,
            Err(error) => panic!("{error}"),
        }
    }

    /// The session-scoped token of the committed document state. Every committed change,
    /// remote update, undo, redo and value-changing recalculation moves it; selection, the
    /// active sheet and proposals do not.
    pub fn version(&self) -> DocumentVersion {
        DocumentVersion::new(&self.version_nonce, self.committed_changes)
    }

    pub fn is_collaborative(&self) -> bool {
        matches!(self.mode, WorkbookMode::Collaborative { .. })
    }

    /// # Panics
    ///
    /// As [`Workbook::client_id`]; see [`Workbook::try_encode_state_vector_v1`].
    pub fn encode_state_vector_v1(&self) -> Vec<u8> {
        self.built_authority().encode_state_vector_v1()
    }

    /// # Panics
    ///
    /// As [`Workbook::client_id`]; see [`Workbook::try_encode_state_as_update_v1`].
    pub fn encode_state_as_update_v1(&self) -> Vec<u8> {
        self.built_authority().encode_state_as_update_v1()
    }

    pub fn encode_diff_v1(&self, remote_state_vector: &[u8]) -> Result<Vec<u8>> {
        validate_collaboration_size(remote_state_vector)?;
        let update = self
            .authority()?
            .encode_diff_v1(remote_state_vector)
            .map_err(authority_error)?;
        validate_collaboration_size(&update)?;
        Ok(update)
    }

    /// Rezips saved parts, copying the opened container's compressed member
    /// verbatim for any part whose bytes are unchanged.
    fn rezip<S: AsRef<[u8]>>(&self, parts: &[(String, S)]) -> Result<Vec<u8>> {
        match &self.source_container {
            Some(source) => exav_render_ooxml::ooxml_opc::rezip_parts_preserving(parts, source.as_bytes()),
            None => exav_render_ooxml::ooxml_opc::rezip_parts_borrowed(parts),
        }
        .map_err(Error::Package)
    }

    pub fn save(&self) -> Result<Vec<u8>> {
        validate_model_sheets(&self.model)?;
        validate_chart_source(&self.model, self.source_package.is_some())?;
        match &self.source_package {
            Some(package) => {
                let package = package.materialize()?;
                let parts = crate::xlsx_parse::serialize_workbook_with_package_and_axes(
                    &self.model,
                    package,
                    &self.preserved.origins,
                    &self.preserved.shared_string_cells,
                    &self.preserved.axes,
                    crate::xlsx_parse::SaveEdits {
                        changed: self.edited_since_open,
                        moved_references: self.moved_references_since_open,
                    },
                    self.active_sheet,
                    false,
                )?;
                if parts
                    .iter()
                    .all(|(_, bytes)| matches!(bytes, Cow::Borrowed(_)))
                    && let Some(source) = &self.source_container
                    && source.holds_exactly(parts.iter().map(|(name, _)| name.as_str()))
                {
                    return Ok(source.as_bytes().to_vec());
                }
                self.rezip(&parts)
            }
            None => self.rezip(&crate::xlsx_parse::serialize_workbook_with_active_sheet(
                &self.model,
                self.active_sheet,
            )?),
        }
    }

    pub fn model(&self) -> &WorkbookModel {
        &self.model
    }

    fn has_uncached_source_formulas(&self) -> bool {
        self.source_package
            .as_ref()
            .is_some_and(|package| package.facts().has_uncached_source_formulas())
    }

    /// The committed state a structured export reads.
    pub(crate) fn try_export_source(&self) -> Result<ExportSource<'_>> {
        Ok(ExportSource {
            model: &self.model,
            package: self
                .source_package
                .as_ref()
                .map(PackageSlot::materialize)
                .transpose()?,
            origins: &self.preserved.origins,
            shared_string_cells: &self.preserved.shared_string_cells,
            axes: &self.preserved.axes,
            calculation: &self.last_calculation,
            created: &self.preserved.created,
            edited: self.edited_since_open || self.recalculated_since_open,
            part_hashes: &self.source_part_hashes,
            sheet_ids: self.sheet_keys(),
        })
    }

    pub fn sheet(&self, sheet: SheetId) -> Result<&Sheet> {
        self.model.sheet(sheet).ok_or(Error::SheetOutOfRange(sheet))
    }

    pub fn sheet_count(&self) -> usize {
        self.model.sheets.len()
    }

    /// The `sheet_ids` of [`Workbook::sheet_info`], without computing the rest of it.
    pub fn sheet_ids(&self) -> Vec<String> {
        self.sheet_keys()
    }

    pub fn sheet_id(&self, name: &str) -> Option<SheetId> {
        self.model.sheet_by_name(name).map(|(id, _)| id)
    }

    pub fn active_sheet(&self) -> SheetId {
        self.active_sheet
    }

    fn saved_scroll_cell(&self, sheet: SheetId) -> Option<CellRef> {
        let origin = self
            .preserved
            .origins
            .get(sheet.0 as usize)
            .copied()
            .flatten()?;
        self.source_package
            .as_ref()?
            .facts()
            .source_sheet_saved_scroll_cell(origin)
    }

    pub fn cell(&self, sheet: SheetId, cell: CellRef) -> Result<CellEdit> {
        let names = DefinedFunctionNames::new(&self.model.defined_names);
        self.cell_shown(sheet, cell, names.visible_from(Some(sheet)))
    }

    fn cell_shown(
        &self,
        sheet: SheetId,
        cell: CellRef,
        names: FormulaNames<'_>,
    ) -> Result<CellEdit> {
        self.validate_cell(cell)?;
        self.sheet(sheet)?;
        let (input, is_formula) = shown_input(&self.model, sheet, cell, names);
        Ok(CellEdit {
            cell,
            input,
            is_formula,
        })
    }

    pub fn range_cells(&self, sheet: SheetId, range: CellRange) -> Result<Vec<Vec<CellEdit>>> {
        let (rows, cols) = self.validate_bounded_range(sheet, range)?;
        let names = DefinedFunctionNames::new(&self.model.defined_names);
        let names = names.visible_from(Some(sheet));
        let mut cells = Vec::with_capacity(rows as usize);
        for row in range.start.row..=range.end.row {
            let mut row_cells = Vec::with_capacity(cols as usize);
            for col in range.start.col..=range.end.col {
                row_cells.push(self.cell_shown(sheet, CellRef::new(row, col), names)?);
            }
            cells.push(row_cells);
        }
        Ok(cells)
    }

    pub fn capture_format(&self, sheet: SheetId, range: CellRange) -> Result<CapturedFormat> {
        let (rows, columns) = self.validate_bounded_range(sheet, range)?;
        let formats = self.range_formats(sheet, range)?;
        let mut defaults =
            crate::xlsx_model::workbook::ColumnDefaults::new(&self.model.sheets[sheet.0 as usize]);
        let source_styles: Vec<_> = formats
            .iter()
            .map(|(at, _)| defaults.effective_style(*at))
            .collect();
        Ok(CapturedFormat {
            rows: rows as u32,
            columns: columns as u32,
            source_formats: source_styles
                .iter()
                .map(|style| crate::xlsx_ops::PreservedCellFormat::from_style(&self.model.styles, *style))
                .collect(),
            source_styles,
            formats: formats.into_iter().map(|(_, format)| format).collect(),
            kept: Vec::new(),
        })
    }

    fn plan_fill_range(
        &self,
        sheet: SheetId,
        source: CellRange,
        destination: CellRange,
        protection: ProtectedSheets,
    ) -> std::result::Result<Vec<Op>, crate::xlsx::fill::FillError> {
        self.validate_bounded_range(sheet, source)?;
        self.validate_bounded_range(sheet, destination)?;
        self.ensure_cells_writable(
            sheet,
            cells_in(destination).filter(|at| !source.contains(*at)),
            protection,
        )?;
        let ops = crate::xlsx::fill::fill_range_ops(&self.model, sheet, source, destination)?;
        if let Some(package) = self.source_package.as_ref()
            && let Some(error) =
                crate::xlsx::fill::preserved_fill_refusal(package.materialize()?, &self.preserved, sheet)
        {
            return Err(error);
        }
        let target = self.sheet(sheet)?;
        let restyled = ops.iter().any(|op| match op {
            Op::SetCell { at, cell, .. } => {
                cell.style.unwrap_or(0) != target.effective_style(*at).unwrap_or(0)
            }
            _ => true,
        });
        if restyled {
            self.ensure_cells_formattable(sheet, protection)?;
        }
        Ok(ops)
    }

    /// Moves a bounded range within one worksheet in one undoable transaction.
    /// Formulas that refer to the moved cells follow them; partially moved
    /// ranges and package features that cannot be rewritten are refused.
    pub fn move_range(
        &mut self,
        sheet: SheetId,
        source: CellRange,
        destination: CellRef,
        options: CalculationOptions,
    ) -> Result<MutationResult> {
        let target = self.move_range_target(sheet, source, destination)?;
        let ops = self
            .plan_move_range(sheet, source, target, ProtectedSheets::Refuse, None)
            .map_err(|error| match error {
                MoveError::Unsupported(error) | MoveError::Workbook(error) => error,
                MoveError::TextLimit | MoveError::CellLimit => {
                    Error::InvalidOperation("range move exceeds the edit budget".to_owned())
                }
            })?;
        if ops.is_empty() {
            return Ok(MutationResult::default());
        }
        let moved_answers = self.moved_answers(sheet, source, target, &ops);
        self.apply_ops_marked(
            ops,
            options,
            FormulaEntry::Carried,
            &moved_answers,
            &mut |_| {},
        )
    }

    fn move_range_target(
        &self,
        sheet: SheetId,
        source: CellRange,
        destination: CellRef,
    ) -> Result<CellRange> {
        let (rows, cols) = self.validate_bounded_range(sheet, source)?;
        self.validate_target(sheet, destination)?;
        let end_row = destination
            .row
            .checked_add(rows as u32 - 1)
            .ok_or(Error::CellOutOfRange(destination))?;
        let end_col = destination
            .col
            .checked_add(cols as u32 - 1)
            .ok_or(Error::CellOutOfRange(destination))?;
        let target = CellRange::new(destination, CellRef::new(end_row, end_col));
        self.validate_bounded_range(sheet, target)?;
        Ok(target)
    }

    fn plan_move_range(
        &self,
        sheet: SheetId,
        source: CellRange,
        target: CellRange,
        protection: ProtectedSheets,
        budget: Option<MoveBudget>,
    ) -> std::result::Result<Vec<Op>, MoveError> {
        self.ensure_cells_writable(sheet, cells_in(source).chain(cells_in(target)), protection)?;
        if source.start.row == target.start.row && source.start.col == target.start.col {
            return Ok(Vec::new());
        }
        crate::xlsx_ops::ensure_conditional_formats_allow_move(&self.model, sheet, source, target)
            .map_err(|error| {
                if matches!(error, OpError::InvalidConditionalFormat(_)) {
                    MoveError::Unsupported(error.into())
                } else {
                    MoveError::Workbook(error.into())
                }
            })?;
        if let Some(package) = self.source_package.as_ref() {
            let package = package.materialize()?;
            if let Some(part) = preserved_move_unsupported_part(
                package,
                &self.model,
                &self.preserved,
                sheet,
                source,
                target,
            ) {
                return Err(MoveError::Unsupported(Error::InvalidOperation(format!(
                    "{part} contains worksheet features a cell move cannot safely preserve"
                ))));
            }
            let name = &self.sheet(sheet)?.name;
            let stranded = package
                .reference_moved_by_rows(name, source.start.row)
                .or_else(|| package.reference_moved_by_cols(name, source.start.col));
            if let Some(part) = stranded {
                return Err(MoveError::Unsupported(Error::InvalidOperation(format!(
                    "{part} references cells this move would relocate, and it cannot be rewritten"
                ))));
            }
        }
        move_range_ops(&self.model, sheet, source, target, budget)
    }

    /// a move writes the cells it changes as plain values and formulas, and
    /// none where a moved cell equals what it lands on, so what the graph holds
    /// as answers has to be told where every formula in `source` went.
    fn moved_answers(
        &self,
        moved: SheetId,
        source: CellRange,
        target: CellRange,
        ops: &[Op],
    ) -> Vec<MovedAnswer> {
        if self.graph.is_none() {
            return Vec::new();
        }
        let written: HashMap<_, _> = ops
            .iter()
            .filter_map(|op| match op {
                Op::SetCell { sheet, at, cell } => Some(((*sheet, *at), cell.formula.as_deref()?)),
                _ => None,
            })
            .collect();
        let mut moves: Vec<_> = written
            .iter()
            .filter(|((sheet, at), _)| *sheet != moved || !target.contains(*at))
            .map(|(&(sheet, at), formula)| (sheet, at, at, (*formula).to_owned()))
            .collect();
        let cells = self.model.sheet(moved).into_iter();
        moves.extend(
            cells
                .flat_map(|cells| cells.cells_in_range(source))
                .filter_map(|(from, cell)| {
                    let stored = cell.formula.as_deref()?;
                    let to = CellRef::new(
                        from.row - source.start.row + target.start.row,
                        from.col - source.start.col + target.start.col,
                    );
                    let formula = written.get(&(moved, to)).copied().unwrap_or(stored);
                    Some((moved, from, to, formula.to_owned()))
                }),
        );
        moves
    }

    fn graph_with_moved_answers(&self, moved_answers: &[MovedAnswer]) -> Option<DepGraph> {
        self.graph.as_ref().map(|previous| {
            let graph = DepGraph::build(&self.model);
            graph.adopt_unevaluated(previous);
            graph.carry_answers(moved_answers);
            graph
        })
    }

    /// Applies `ops` as one undoable edit. A `SetCell` whose formula text is
    /// new for its cell, compared with the cell as the earlier ops leave it,
    /// is entered as typed text is ([`entered_formula`]): a control character
    /// in a text literal is written as `CHAR(n)`. [`Workbook::move_range`] and a
    /// paste with `copyFrom` carry opened formulas as they are.
    pub fn apply_ops(
        &mut self,
        ops: Vec<Op>,
        options: CalculationOptions,
    ) -> Result<MutationResult> {
        self.apply_ops_marked(ops, options, FormulaEntry::Introduced, &[], &mut |_| {})
    }

    fn apply_ops_marked(
        &mut self,
        mut ops: Vec<Op>,
        options: CalculationOptions,
        entry: FormulaEntry,
        moved_answers: &[MovedAnswer],
        mark: &mut dyn FnMut(EditStage),
    ) -> Result<MutationResult> {
        if ops.is_empty() {
            return Ok(MutationResult::default());
        }
        self.check_ops_available(&ops)?;
        let preview = self.with_staged_model(WorkbookModel::clone);
        let StagedOps {
            apply,
            origins,
            axes,
            auxiliary_changed,
        } = self.stage_ops(&mut ops, entry, preview, false)?;
        let StagedApply { mut model, inverse } = apply;
        if !auxiliary_changed && self.with_staged_model(|baseline| *baseline == model) {
            if axes != self.preserved.axes || origins != self.preserved.origins {
                self.validate_alternate_projection(&self.model, &origins, &axes)?;
            }
            if self.is_collaborative() {
                let dimensions = dimension_changes(&ops);
                if !dimensions.is_empty() {
                    for &index in dimensions.keys() {
                        let prior = &self.model.sheets[index];
                        let sheet = &mut model.sheets[index];
                        sheet
                            .hidden_row_heights
                            .clone_from(&prior.hidden_row_heights);
                        sheet.hidden_col_widths.clone_from(&prior.hidden_col_widths);
                    }
                    let mut batch = crate::xlsx_ops::InPlaceBatch::without_inverse(&mut model);
                    for op in &ops {
                        batch.apply(op)?;
                    }
                    let mut candidate = self
                        .needs_alternate_preview_in(&origins)
                        .then(|| self.model.clone());
                    let target = candidate.as_mut().unwrap_or(&mut self.model);
                    for (index, changes) in dimensions {
                        adopt_authored_sizes(
                            &mut target.sheets[index],
                            AuthoredDimensions {
                                sizes: HiddenSizes::take(&mut model.sheets[index]),
                                changes,
                            },
                        );
                    }
                    if let Some(candidate) = candidate {
                        self.validate_alternate_projection(&candidate, &origins, &axes)?;
                        self.model = candidate;
                    }
                }
            }
            return Ok(MutationResult::default());
        }
        mark(EditStage::Validated);
        let prepared = self.prepare_ops(
            ops,
            StagedApply::new(model, inverse),
            options,
            moved_answers,
        )?;
        self.commit_ops(prepared, options, moved_answers, mark)
    }

    fn check_ops_available(&self, ops: &[Op]) -> Result<()> {
        for op in ops {
            crate::xlsx_ops::ensure_op_available(op)?;
        }
        if self.is_collaborative() {
            refuse_collaborative_structure(ops, self.model.sheets.len())?;
        }
        Ok(())
    }

    fn stage_ops(
        &self,
        ops: &mut [Op],
        entry: FormulaEntry,
        mut preview: WorkbookModel,
        allow_protected: bool,
    ) -> Result<StagedOps> {
        let mut origins = self.preserved.origins.clone();
        let mut axes = self.preserved.axes.clone();
        let mut drawings_move = false;
        let mut rewrote_table_names = false;
        let mut names = self.sheet_names();
        let defined = DefinedFunctionNames::new(&preview.defined_names);
        let mut batch = crate::xlsx_ops::InPlaceBatch::new(&mut preview);
        for op in ops.iter_mut() {
            keep_stored_formula(&mut batch, &defined, op);
            if entry == FormulaEntry::Introduced
                && let Op::SetCell { sheet, at, cell } = op
                && cell.formula.as_deref() != stored_formula(batch.workbook(), *sheet, *at)
            {
                cell.formula = entered_formula(batch.workbook(), *sheet, *at, cell.formula.take())?;
            }
            let staged = batch.workbook();
            if let Some(sheet) = worksheet_edit_target(op) {
                self.ensure_worksheet_sheet_in(staged, &origins, sheet)?;
            }
            if !allow_protected {
                self.ensure_structure_allowed(staged, &origins, op)?;
            }
            self.ensure_references_stay_valid(&names, op)?;
            drawings_move |= self.ensure_drawings_follow(&origins, &axes, op)?;

            self.ensure_move_keeps_inline_text(&origins, op)?;
            self.ensure_table_header_write(staged, &origins, op)?;
            validate_op(staged, op)?;
            validate_insert_capacity(staged, op)?;
            batch.apply_with_inverse(op, |inverse| {
                rewrote_table_names |= matches!(op, Op::SetCell { .. })
                    && inverse.iter().any(|op| {
                        matches!(
                            op,
                            Op::RestoreTableColumn { defined_names, .. }
                                if !defined_names.is_empty()
                        )
                    });
            })?;
            match *op {
                Op::AddSheet { index, .. } => {
                    origins.insert(index, None);
                    axes.insert(index.min(axes.len()), None);
                }
                Op::RemoveSheet { index } => {
                    origins.remove(index);
                    if index < axes.len() {
                        axes.remove(index);
                    }
                }
                Op::MoveSheet { from, to } => {
                    let origin = origins.remove(from);
                    origins.insert(to, origin);
                    if from < axes.len() {
                        let moved = axes.remove(from);
                        axes.insert(to.min(axes.len()), moved);
                    }
                }
                Op::InsertRows { sheet, at, count }
                | Op::DeleteRows { sheet, at, count }
                | Op::InsertCols { sheet, at, count }
                | Op::DeleteCols { sheet, at, count } => {
                    if let Some(Some(sheet_axes)) = axes.get_mut(sheet.0 as usize) {
                        let map = if matches!(op, Op::InsertRows { .. } | Op::DeleteRows { .. }) {
                            &mut sheet_axes.rows
                        } else {
                            &mut sheet_axes.cols
                        };
                        if matches!(op, Op::InsertRows { .. } | Op::InsertCols { .. }) {
                            map.insert(at, count);
                        } else {
                            map.delete(at, count);
                        }
                    }
                }
                Op::MoveRows {
                    sheet,
                    row,
                    count,
                    before,
                } => {
                    if let Some(Some(axes)) = axes.get_mut(sheet.0 as usize) {
                        axes.rows.move_block(row, count, before);
                    }
                }
                Op::MoveCols {
                    sheet,
                    col,
                    count,
                    before,
                } => {
                    if let Some(Some(axes)) = axes.get_mut(sheet.0 as usize) {
                        axes.cols.move_block(col, count, before);
                    }
                }
                _ => {}
            }
            rename_sheet_view(&mut names, op);
        }
        let inverse = batch.finish();
        validate_model_sheets(&preview)?;
        validate_shared_drawings(&preview)?;
        self.ensure_charts_follow(&preview, &inverse)?;
        self.ensure_preserved_fragments_follow(&preview, &origins)?;
        let annotations_move = self.ensure_annotations_follow(&preview, &origins, &axes)?;
        if self.is_collaborative() {
            refuse_rule_growth(&self.model, &preview)?;
        }
        if preview.defined_names != self.model.defined_names
            && let Some(package) = &self.source_package
            && let Err(error) = package.validate_defined_name_edits(&preview, &origins)
        {
            return Err(if rewrote_table_names {
                crate::xlsx_ops::OpError::TableHeaderUnsupported(error.to_string()).into()
            } else {
                error
            });
        }
        let proposals_changed = self
            .rebased_proposals(ops)
            .is_some_and(|proposals| proposals != self.proposals.list());
        Ok(StagedOps {
            apply: StagedApply::new(preview, inverse),
            origins,
            axes,
            auxiliary_changed: proposals_changed || drawings_move || annotations_move,
        })
    }

    fn prepare_ops(
        &self,
        ops: Vec<Op>,
        staged: StagedApply,
        options: CalculationOptions,
        moved_answers: &[MovedAnswer],
    ) -> Result<PreparedOps> {
        // replicas holding stale results converge only through the full
        // recalculation every one of them runs on each exchange
        let scope = if self.is_collaborative() {
            CalculationScope::Full
        } else {
            CalculationScope::of(&self.model, &ops)
        };
        let reached = reached_sheets(&ops);
        let active_sheet = self.active_sheet_after_ops(&ops);
        let rewritten = rewritten_formulas(&staged.inverse);
        let mut prepared =
            self.prepare_commit(ops, staged, SyncOrigin::User, CommitHistory::Separate, None)?;
        let inputs = CalculationInputs::of(&self.model, &reached);
        let scope = scope.confirmed(&inputs, &prepared.model);
        let staged_calculation =
            if scope != CalculationScope::Kept && self.needs_alternate_preview() {
                let previous = self.graph_with_moved_answers(moved_answers);
                if let Some(graph) = &previous {
                    Self::rebase_graph_answers(graph, &self.sheet_names(), &prepared.ops);
                }
                match (scope, previous) {
                    (CalculationScope::Renamed, Some(mut graph)) => {
                        let seeds = graph.rename_sheets(&prepared.model, &rewritten);
                        let (recalc, recomputed) = recalc_after_with_recomputed(
                            &mut prepared.model,
                            &mut graph,
                            &seeds,
                            options.now_serial,
                            self.rand_seed,
                        );
                        let result = self.renamed_calculation_result(&recalc, recomputed);
                        Some((graph, recalc, Some(result)))
                    }
                    (_, previous) => {
                        let (graph, recalc) = rebuild_and_recalc_all_after(
                            &mut prepared.model,
                            previous.as_ref(),
                            options.now_serial,
                            self.rand_seed,
                        );
                        Some((graph, recalc, None))
                    }
                }
            } else {
                None
            };
        Ok(PreparedOps {
            commit: prepared,
            active_sheet,
            active_sheet_history: None,
            scope,
            rewritten,
            staged_calculation,
        })
    }

    fn commit_ops(
        &mut self,
        prepared: PreparedOps,
        options: CalculationOptions,
        moved_answers: &[MovedAnswer],
        mark: &mut dyn FnMut(EditStage),
    ) -> Result<MutationResult> {
        let PreparedOps {
            commit,
            active_sheet,
            active_sheet_history,
            scope,
            rewritten,
            staged_calculation,
        } = prepared;
        let update = self.commit_prepared(commit)?;
        if let Some(active) = active_sheet_history
            && let Some(history) = self.preserved_undo.last_mut()
        {
            history.active_sheet = Some(active);
        }
        self.restore_active_sheet(active_sheet);
        mark(EditStage::Applied);
        let result = match staged_calculation {
            Some((graph, recalc, Some(result))) => {
                self.bump_model_epoch_keeping_results();
                self.dirty_geometry_cells(&recalc.changed);
                self.graph = Some(graph);
                self.mark_graph_current();
                self.last_calculation = result.clone();
                self.calculated_now = options.now_serial;
                result
            }
            Some((graph, recalc, None)) => self.adopt_calculated_preview(graph, &recalc, options),
            None => {
                if !moved_answers.is_empty()
                    && let Some(graph) = &self.graph
                {
                    graph.carry_answers(moved_answers);
                }
                self.recalculate_scope(scope, &rewritten, options)
            }
        };
        mark(EditStage::Recalculated);
        self.publish(update);
        Ok(MutationResult {
            applied: true,
            changed: result.changed,
            cycle_cells: result.cycle_cells,
            limited_cells: result.limited_cells,
        })
    }

    fn recalculate(&mut self, options: CalculationOptions) -> CalculationResult {
        let first = !(self.edited_since_open || self.recalculated_since_open)
            && self.has_uncached_source_formulas();
        let before = calculation_status(&self.last_calculation);
        let result = self.rebuild_and_recalculate(options);
        if let Some(package) = &mut self.source_package {
            package.record_unchecked_calculation(&self.preserved.origins, &result.changed);
        }
        if !result.changed.is_empty() || first || calculation_status(&result) != before {
            self.committed_changes += 1;
            self.emit_update(UpdateEvent {
                update: Vec::new(),
                origin: UpdateOrigin::Recalculation,
            });
        }
        result
    }

    pub fn can_undo(&self) -> bool {
        if self.is_collaborative() {
            self.built_authority().can_undo()
        } else {
            self.undo.can_undo()
        }
    }

    pub fn can_redo(&self) -> bool {
        if self.is_collaborative() {
            self.built_authority().can_redo()
        } else {
            self.undo.can_redo()
        }
    }

    pub fn undo(&mut self, options: CalculationOptions) -> Result<MutationResult> {
        if self.is_collaborative() {
            return self.collaborative_history_step(options, false);
        }
        let names_before = self.sheet_names();
        let Some(ops) = self.undo.next_undo().map(<[Op]>::to_vec) else {
            return Ok(MutationResult::default());
        };
        self.ensure_table_header_history(
            &ops,
            self.preserved_undo.last().map(|entry| &entry.before),
        )?;
        let active_sheet = self
            .preserved_undo
            .last()
            .and_then(|history| history.active_sheet)
            .map(|active| active.before)
            .or_else(|| self.active_sheet_after_ops(&ops));
        let scope = CalculationScope::of(&self.model, &ops);
        let reached = reached_sheets(&ops);
        let before = (scope != CalculationScope::Full)
            .then(|| CalculationInputs::of(&self.model, &reached).into_owned());
        let preserved = self
            .preserved_undo
            .last()
            .map_or(&self.preserved, |history| &history.before);
        let staged_calculation = if self.needs_alternate_preview_in(&preserved.origins) {
            let mut preview = self.model.clone();
            let mut batch =
                crate::xlsx_ops::InPlaceBatch::without_inverse(&mut preview).with_cell_restoration(true);
            for op in &ops {
                batch.apply(op)?;
            }
            let scope = before
                .as_ref()
                .map_or(scope, |inputs| scope.confirmed(inputs, &preview));
            let calculation = (scope != CalculationScope::Kept).then(|| {
                let previous = self.graph.as_ref().map(|previous| {
                    let graph = DepGraph::build(&self.model);
                    graph.adopt_unevaluated(previous);
                    Self::rebase_graph_answers(&graph, &names_before, &ops);
                    graph
                });
                rebuild_and_recalc_all_after(
                    &mut preview,
                    previous.as_ref(),
                    options.now_serial,
                    self.rand_seed,
                )
            });
            self.validate_alternate_preview(&preview, preserved)?;
            calculation.map(|(graph, recalc)| (preview, graph, recalc))
        } else {
            None
        };
        let deferred = self.defers_staging();
        let update = if deferred {
            self.defer_apply(&ops, SyncOrigin::Undo)?;
            None
        } else {
            let consumers = self.has_update_consumers();
            self.ensure_authority()?;
            self.authority
                .get_mut()?
                .apply_ops_with_update(&ops, SyncOrigin::Undo, &self.model.styles, consumers)
                .map_err(authority_error)?
        };
        let prior_styles = self.pre_edit_cell_styles(&ops);
        let delta = self.geometry_delta(&ops);
        let rebased = self.rebased_proposals(&ops);
        self.apply_model_history(deferred, |undo, model| undo.undo(model))?;
        self.rebase_answers(&names_before, &ops);
        self.bump_model_epoch();
        self.queue_geometry_delta(delta);
        self.edited_since_open = true;
        self.update_sheet_info_cache(&ops, &prior_styles);
        if let Some(mut history) = self.preserved_undo.pop() {
            self.restore_rebased_proposals(
                rebased,
                &history.proposals_before,
                &mut history.proposals_after,
            );
            if history.proposals_after.is_some() {
                history.proposals_before = Some(self.proposals.list().to_vec());
            }
            self.preserved = history.before.clone();
            self.preserved_redo.push(history);
        } else {
            self.adopt_rebased_proposals(rebased);
            self.apply_preserved_state_ops(&names_before, &ops);
        }
        self.restore_active_sheet(active_sheet);
        let scope = match before {
            Some(before) => scope.confirmed(&before, &self.model),
            None => CalculationScope::Full,
        };
        let rewritten = rewritten_formulas(self.undo.next_redo().unwrap_or_default());
        let result = match staged_calculation {
            Some((model, graph, recalc)) => {
                self.model = model;
                self.adopt_calculated_preview(graph, &recalc, options)
            }
            None => self.recalculate_scope(scope, &rewritten, options),
        };
        self.publish(update);
        Ok(MutationResult {
            applied: true,
            changed: result.changed,
            cycle_cells: result.cycle_cells,
            limited_cells: result.limited_cells,
        })
    }

    pub fn redo(&mut self, options: CalculationOptions) -> Result<MutationResult> {
        if self.is_collaborative() {
            return self.collaborative_history_step(options, true);
        }
        let names_before = self.sheet_names();
        let Some(ops) = self.undo.next_redo().map(<[Op]>::to_vec) else {
            return Ok(MutationResult::default());
        };
        self.ensure_table_header_history(
            &ops,
            self.preserved_redo.last().map(|entry| &entry.after),
        )?;
        let active_sheet = self
            .preserved_redo
            .last()
            .and_then(|history| history.active_sheet)
            .map(|active| active.after)
            .or_else(|| self.active_sheet_after_ops(&ops));
        let scope = CalculationScope::of(&self.model, &ops);
        let reached = reached_sheets(&ops);
        let before = (scope != CalculationScope::Full)
            .then(|| CalculationInputs::of(&self.model, &reached).into_owned());
        let preserved = self
            .preserved_redo
            .last()
            .map_or(&self.preserved, |history| &history.after);
        let staged_calculation = if self.needs_alternate_preview_in(&preserved.origins) {
            let mut preview = self.model.clone();
            let mut batch =
                crate::xlsx_ops::InPlaceBatch::without_inverse(&mut preview).with_cell_restoration(true);
            for op in &ops {
                batch.apply(op)?;
            }
            let scope = before
                .as_ref()
                .map_or(scope, |inputs| scope.confirmed(inputs, &preview));
            let calculation = (scope != CalculationScope::Kept).then(|| {
                let previous = self.graph.as_ref().map(|previous| {
                    let graph = DepGraph::build(&self.model);
                    graph.adopt_unevaluated(previous);
                    Self::rebase_graph_answers(&graph, &names_before, &ops);
                    graph
                });
                rebuild_and_recalc_all_after(
                    &mut preview,
                    previous.as_ref(),
                    options.now_serial,
                    self.rand_seed,
                )
            });
            self.validate_alternate_preview(&preview, preserved)?;
            calculation.map(|(graph, recalc)| (preview, graph, recalc))
        } else {
            None
        };
        let deferred = self.defers_staging();
        let update = if deferred {
            self.defer_apply(&ops, SyncOrigin::Redo)?;
            None
        } else {
            let consumers = self.has_update_consumers();
            self.ensure_authority()?;
            self.authority
                .get_mut()?
                .apply_ops_with_update(&ops, SyncOrigin::Redo, &self.model.styles, consumers)
                .map_err(authority_error)?
        };
        let prior_styles = self.pre_edit_cell_styles(&ops);
        let delta = self.geometry_delta(&ops);
        let rebased = self.rebased_proposals(&ops);
        self.apply_model_history(deferred, |undo, model| undo.redo(model))?;
        self.rebase_answers(&names_before, &ops);
        self.bump_model_epoch();
        self.queue_geometry_delta(delta);
        self.edited_since_open = true;
        self.update_sheet_info_cache(&ops, &prior_styles);
        if let Some(mut history) = self.preserved_redo.pop() {
            self.restore_rebased_proposals(
                rebased,
                &history.proposals_after,
                &mut history.proposals_before,
            );
            if history.proposals_before.is_some() {
                history.proposals_after = Some(self.proposals.list().to_vec());
            }
            self.preserved = history.after.clone();
            self.preserved_undo.push(history);
        } else {
            self.adopt_rebased_proposals(rebased);
            self.apply_preserved_state_ops(&names_before, &ops);
        }
        self.restore_active_sheet(active_sheet);
        let scope = match before {
            Some(before) => scope.confirmed(&before, &self.model),
            None => CalculationScope::Full,
        };
        let rewritten = rewritten_formulas(self.undo.next_undo().unwrap_or_default());
        let result = match staged_calculation {
            Some((model, graph, recalc)) => {
                self.model = model;
                self.adopt_calculated_preview(graph, &recalc, options)
            }
            None => self.recalculate_scope(scope, &rewritten, options),
        };
        self.publish(update);
        Ok(MutationResult {
            applied: true,
            changed: result.changed,
            cycle_cells: result.cycle_cells,
            limited_cells: result.limited_cells,
        })
    }

    /// A history step moves the shared document before anyone can see what it
    /// produced, so a rejected result has to put that document back. Leaving it
    /// advanced would publish a step the workbook itself refused: peers would
    /// stage later updates onto state this replica does not hold.
    fn collaborative_history_step(
        &mut self,
        options: CalculationOptions,
        redo: bool,
    ) -> Result<MutationResult> {
        if self.needs_alternate_preview() {
            let mut candidate = self.authority()?.fork_history().map_err(authority_error)?;
            let history = match if redo {
                candidate.redo()
            } else {
                candidate.undo()
            } {
                Ok(history) => history,
                Err(AuthorityError::UndoRefused) => {
                    self.authority = AuthoritySlot::built(candidate);
                    return Err(Error::CollaborativeUndoRefused);
                }
                Err(error) => return Err(authority_error(error)),
            };
            return self.apply_collaborative_history(history, options, Some(candidate));
        }
        let authority = self.authority.get_mut()?;
        let checkpoint = authority.checkpoint();
        let stepped = if redo {
            authority.redo()
        } else {
            authority.undo()
        };
        let outcome = match stepped {
            Ok(history) => self.apply_collaborative_history(history, options, None),
            Err(AuthorityError::UndoRefused) => return Err(Error::CollaborativeUndoRefused),
            Err(error) => Err(authority_error(error)),
        };
        match outcome {
            Ok(result) => Ok(result),
            Err(error) => {
                self.authority
                    .get_mut()?
                    .restore(checkpoint)
                    .map_err(authority_error)?;
                Err(error)
            }
        }
    }

    fn apply_collaborative_history(
        &mut self,
        history: Option<HistoryUpdate>,
        options: CalculationOptions,
        candidate: Option<WorkbookAuthority>,
    ) -> Result<MutationResult> {
        let Some(history) = history else {
            if let Some(candidate) = candidate {
                self.authority = AuthoritySlot::built(candidate);
            }
            return Ok(MutationResult::default());
        };
        let structure = match &self.mode {
            WorkbookMode::Collaborative { structure } => structure,
            WorkbookMode::Standalone => return Err(Error::NotCollaborative),
        };
        if !structure.allows_transition(&history.structure) {
            return Err(Error::CollaborativeStructureChanged);
        }
        let previous_generation = structure.generation();
        let new_structure = history.structure;
        let previous_keys = structure.sheet_keys.clone();
        let before = self.with_staged_model(WorkbookModel::clone);
        let mut restored = history.model;
        retain_array_formulas(&self.model, &mut restored);
        let mut derived_hidden_sizes = false;
        let staged_calculation = if let Some(candidate) = candidate {
            let (graph, recalc) = rebuild_and_recalc_all_after(
                &mut restored,
                self.graph.as_ref(),
                options.now_serial,
                self.rand_seed,
            );
            derived_hidden_sizes =
                self.prepare_alternate_replay(&mut restored, &previous_keys, &new_structure)?;
            self.authority = AuthoritySlot::built(candidate);
            Some((graph, recalc))
        } else {
            None
        };
        if !derived_hidden_sizes {
            self.derive_replica_hidden_sizes(&mut restored, &new_structure, None);
        }
        self.install_model(restored)?;
        self.rebase_sheet_positions(&previous_keys, &new_structure.sheet_keys);
        self.preserved
            .forget_after_replay(Some(previous_generation), new_structure.generation());
        self.mode = WorkbookMode::Collaborative {
            structure: Box::new(new_structure),
        };
        self.invalidate_sheet_info();
        self.edited_since_open = true;
        let result = match staged_calculation {
            Some((graph, recalc)) => self.adopt_calculated_preview(graph, &recalc, options),
            None => self.rebuild_and_recalculate(options),
        };
        let changed = changed_cells_between(&before, &self.model);
        self.publish(Some(history.update));
        Ok(MutationResult {
            applied: true,
            changed,
            cycle_cells: result.cycle_cells,
            limited_cells: result.limited_cells,
        })
    }

    pub fn proposals(&self) -> &[Proposal] {
        self.proposals.list()
    }

    /// Whether this pending edit's target moved, so a plain accept refuses it. A changed
    /// dependency of the target is only found at accept.
    pub fn proposal_edit_is_stale(&self, edit: &ProposedEdit) -> bool {
        proposal_edit_is_stale(&self.model, edit)
    }

    /// Prints one range without changing workbook data or viewport state.
    pub fn print_display_list(
        &self,
        sheet: SheetId,
        range: CellRange,
        metrics: &PrintMetrics,
        gridlines: bool,
    ) -> Result<DisplayList> {
        validate_cell_ref(range.start)?;
        validate_cell_ref(range.end)?;
        if range.start.row > range.end.row || range.start.col > range.end.col || !metrics.is_valid()
        {
            return Err(Error::InvalidViewport);
        }
        let sheet_ref = self.sheet(sheet)?;
        let index = sheet.0 as usize;
        let source_row_rules = match (
            self.source_package.as_ref(),
            self.preserved.origins.get(index).copied().flatten(),
            self.preserved.axes.get(index).and_then(Option::as_ref),
        ) {
            (Some(PackageSlot::Present(package)), Some(origin), Some(axes)) => package
                .source_print_custom_rows(origin)
                .map(|(family, rows)| {
                    let custom = move |row| {
                        axes.rows
                            .source(row)
                            .is_some_and(|source| rows.contains(&source))
                    };
                    (family, custom)
                }),
            _ => None,
        };
        let use_source_row_rules = source_row_rules.is_some();
        let mut geometry = GridGeometry::for_print_with_custom_rows(
            sheet_ref,
            &self.model.styles,
            metrics,
            source_row_rules,
        );
        let print_viewport = |geometry: &GridGeometry| -> Result<Viewport> {
            let x = geometry.col_x(range.start.col);
            let y = geometry.row_y(range.start.row);
            let viewport = Viewport {
                x,
                y,
                width: geometry.col_x(range.end.col + 1) - x,
                height: geometry.row_y(range.end.row + 1) - y,
            };
            validate_viewport(&viewport)?;
            let (rows, columns) = geometry.viewport_range(&viewport);
            validate_display_cells(
                visible_count(rows, |rows| sheet_ref.hidden_row_spans(rows)),
                visible_count(columns, |columns| sheet_ref.hidden_col_spans(columns)),
            )?;
            Ok(viewport)
        };
        let viewport = match print_viewport(&geometry) {
            Err(_) if use_source_row_rules => {
                geometry = GridGeometry::for_print(sheet_ref, &self.model.styles, metrics);
                print_viewport(&geometry)?
            }
            result => result?,
        };
        let mut frame = build_print_display_list_with_geometry(
            &self.model,
            sheet,
            &viewport,
            &geometry,
            metrics,
            gridlines,
            &self.sheet_pictures(sheet),
            self.text_runs_lookup(&|at: CellRef| self.painted_text_runs(sheet, at)),
            |chart| self.resolve_chart_space(&sheet_ref.name, chart),
            |rows, cols| {
                let mut formats = self
                    .conditional_effects(sheet, rows, cols, Budget::Complete)
                    .0;
                marks::fill(self, sheet, rows, cols, &mut formats);
                formats
            },
        )
        .map_err(Error::from)?;
        marks::draw(self, sheet, &geometry, &viewport, &mut frame);
        if gridlines {
            frame.width += 96.0 / metrics.dpi;
            frame.height += 96.0 / metrics.dpi;
        }
        Ok(frame)
    }

    pub fn display_list(&self, viewport: &Viewport) -> Result<DisplayList> {
        self.display_list_for(self.active_sheet, viewport)
    }

    /// display list for `sheet` with ghost pairs for pending proposals; a
    /// proposal cell whose base drifted paints its committed text instead.
    pub fn display_list_for(&self, sheet: SheetId, viewport: &Viewport) -> Result<DisplayList> {
        self.display_list_within(sheet, viewport, Budget::Complete)
            .map(|(display_list, _)| display_list)
    }

    fn display_list_within(
        &self,
        sheet: SheetId,
        viewport: &Viewport,
        budget: Budget<'_>,
    ) -> Result<(DisplayList, u32)> {
        let sheet_ref = self.sheet(sheet)?;
        validate_viewport(viewport)?;
        let geometry = self.sheet_geometry(sheet)?;
        let mut ghosts: BTreeMap<(u32, u32), GhostEdit> = BTreeMap::new();
        for proposal in self.proposals.list() {
            let drifted: BTreeSet<_> = proposal
                .edits
                .iter()
                .filter_map(|edit| {
                    proposal_edit_is_stale(&self.model, edit)
                        .then_some((edit.sheet, edit.row, edit.col))
                })
                .collect();
            let direct: BTreeSet<_> = proposal
                .edits
                .iter()
                .map(|edit| (edit.sheet, edit.row, edit.col))
                .collect();
            for ghost in &proposal.ghosts {
                let address = (ghost.sheet, ghost.row, ghost.col);
                let is_direct = direct.contains(&address);
                if ghost.sheet != sheet.0
                    || drifted.contains(&address)
                    || (!is_direct && !drifted.is_empty())
                {
                    continue;
                }
                ghosts.insert(
                    (ghost.row, ghost.col),
                    GhostEdit {
                        row: ghost.row,
                        col: ghost.col,
                        old_text: ghost.old_text.clone(),
                        new_text: ghost.new_text.clone(),
                        alignment_value: ghost.alignment_value.clone(),
                    },
                );
            }
        }
        let ghosts: Vec<GhostEdit> = ghosts.into_values().collect();
        let owner = sheet_ref.name.clone();
        let mut pending = 0;
        let display_list = build_display_list_with_geometry_and_formats(
            &self.model,
            sheet,
            viewport,
            &ghosts,
            &geometry,
            Some(MAX_DISPLAY_CELLS),
            &self.sheet_pictures(sheet),
            self.text_runs_lookup(&|at: CellRef| self.painted_text_runs(sheet, at)),
            |chart| self.resolve_chart_space(&owner, chart),
            |rows, cols| {
                let (mut formats, undecided) = self.conditional_effects(sheet, rows, cols, budget);
                marks::fill(self, sheet, rows, cols, &mut formats);
                pending = undecided;
                formats
            },
        )?;
        Ok((display_list, pending))
    }

    #[cfg(all())]
    pub fn render_png(
        &self,
        target: crate::xlsx::PngTarget,
        options: &RenderOptions,
    ) -> Result<RenderedPng> {
        self.render_png_with_faces(target, options, None)
    }

    /// [`Self::render_png`]. `Some` paints with those faces alone, for this export only; `None` resolves bundled faces.
    #[cfg(all())]
    pub fn render_png_with_faces(
        &self,
        target: crate::xlsx::PngTarget,
        options: &RenderOptions,
        faces: Option<&[crate::xlsx::PngFontFace<'_>]>,
    ) -> Result<RenderedPng> {
        if !(options.scale.is_finite() && options.scale > 0.0) {
            return Err(Error::InvalidScale(options.scale));
        }
        match target {
            crate::xlsx::PngTarget::Viewport {
                sheet,
                mut viewport,
            } => {
                validate_viewport(&viewport)?;
                viewport.width = capped_extent(viewport.width, options.max_width, options.scale);
                viewport.height = capped_extent(viewport.height, options.max_height, options.scale);
                validate_viewport(&viewport)?;
                let width = (viewport.width * options.scale).ceil().max(1.0) as u32;
                let height = (viewport.height * options.scale).ceil().max(1.0) as u32;
                validate_render_size(width, height)?;
                let geometry = self.sheet_geometry(sheet)?;
                validate_display_region(self.sheet(sheet)?, &geometry, &viewport)?;
                let display_list = self.display_list_for(sheet, &viewport)?;
                let display_list = if options.scale == 1.0 {
                    display_list
                } else {
                    scaled(display_list, options.scale)
                };
                self.rasterize_display_list(&display_list, width, height, faces, options.fonts)
            }
            crate::xlsx::PngTarget::Range { sheet, range } => self.render_sheet_with_faces(
                sheet,
                &RenderOptions {
                    range: Some(range),
                    ..options.clone()
                },
                faces,
            ),
            crate::xlsx::PngTarget::UsedRange { sheet } => self.render_sheet_with_faces(
                sheet,
                &RenderOptions {
                    range: None,
                    ..options.clone()
                },
                faces,
            ),
        }
    }

    #[cfg(all())]
    fn rasterize_display_list(
        &self,
        display_list: &DisplayList,
        width: u32,
        height: u32,
        faces: Option<&[crate::xlsx::PngFontFace<'_>]>,
        policy: exav_render_ooxml::fonts::FontPolicy,
    ) -> Result<RenderedPng> {
        let media: Vec<(&str, Vec<u8>)> = display_list
            .commands
            .iter()
            .filter_map(|command| match command {
                crate::xlsx_render::DrawCmd::Image { asset_id, .. } => Some(&**asset_id),
                _ => None,
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter_map(|asset_id| Some((asset_id, self.media_bytes(asset_id).ok()?)))
            .collect();
        let images: crate::xlsx_raster::ImageMap<'_> = media
            .iter()
            .map(|(asset_id, bytes)| (*asset_id, bytes.as_slice()))
            .collect();
        #[cfg(any())]
        let (bytes, substitutions) = match faces {
            Some(faces) => {
                let report = crate::xlsx::font::supplied_report(display_list, faces, policy)?;
                (
                    crate::xlsx_raster::render_png_with_fonts_and_images(
                        display_list,
                        &crate::xlsx::font::supplied_fonts(display_list, faces)?,
                        &images,
                    ),
                    report,
                )
            }
            None => {
                let fonts = self.raster_fonts_with(display_list, policy)?;
                (
                    crate::xlsx_raster::render_png_with_fonts_and_images(
                        display_list,
                        fonts.fonts(),
                        &images,
                    ),
                    fonts.substitutions(),
                )
            }
        };
        #[cfg(any())]
        let bytes = bytes.map_err(Error::Raster)?;
        #[cfg(not(any()))]
        let substitutions = crate::xlsx::embedded_report::embedded_report(
            display_list,
            policy,
            |family, bold, italic, _| {
                faces.unwrap_or_default().iter().any(|face| {
                    face.family.eq_ignore_ascii_case(family)
                        && (face.bold, face.italic) == (bold, italic)
                })
            },
        )?;
        #[cfg(not(any()))]
        let bytes = {
            let mut fonts = crate::xlsx_raster::RasterFonts::default();
            for face in faces.unwrap_or_default() {
                fonts
                    .register_font(
                        face.family,
                        face.bold,
                        face.italic,
                        face.bytes.to_vec(),
                        face.bold,
                        face.italic,
                    )
                    .map_err(Error::Raster)?;
                fonts
                    .add_glyph_fallback(face.bold, face.italic, face.bytes.to_vec())
                    .map_err(Error::Raster)?;
            }
            crate::xlsx_raster::render_png_with_fonts_and_images(display_list, &fonts, &images)
                .map_err(Error::Raster)?
        };
        Ok(RenderedPng {
            bytes,
            width,
            height,
            substitutions,
        })
    }

    #[cfg(all())]
    pub fn render_sheet(&self, sheet: SheetId, options: &RenderOptions) -> Result<RenderedPng> {
        self.render_sheet_with_faces(sheet, options, None)
    }

    /// [`Self::render_sheet`], with `faces` as in [`Self::render_png_with_faces`].
    #[cfg(all())]
    pub fn render_sheet_with_faces(
        &self,
        sheet: SheetId,
        options: &RenderOptions,
        faces: Option<&[crate::xlsx::PngFontFace<'_>]>,
    ) -> Result<RenderedPng> {
        let (display_list, width, height) = self.range_png_display_list_for(sheet, options)?;
        self.rasterize_display_list(&display_list, width, height, faces, options.fonts)
    }

    #[doc(hidden)]
    pub fn range_png_display_list_for(
        &self,
        sheet: SheetId,
        options: &RenderOptions,
    ) -> Result<(DisplayList, u32, u32)> {
        if !(options.scale.is_finite() && options.scale > 0.0) {
            return Err(Error::InvalidScale(options.scale));
        }
        let sheet_ref = self.sheet(sheet)?;
        if let Some(range) = options.range {
            validate_range(range)?;
        }
        let geometry = self.sheet_geometry(sheet)?;
        let (viewport, width, height) = png_viewport(sheet_ref, &geometry, options)?;
        let owner = sheet_ref.name.clone();
        let display_list = build_display_list_with_geometry_and_formats(
            &self.model,
            sheet,
            &viewport,
            &[],
            &geometry,
            None,
            &self.sheet_pictures(sheet),
            self.text_runs_lookup(&|at: CellRef| self.painted_text_runs(sheet, at)),
            |chart| self.resolve_chart_space(&owner, chart),
            |rows, cols| {
                use exav_render_ooxml::shim::guard;
                let budget = self
                    .conditional_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .budget();
                let limits = guard::Limits {
                    file_work: Some(budget),
                    ..guard::Limits::OFF
                };
                guard::file(limits, || {
                    let (formats, pending) =
                        self.conditional_effects(sheet, rows, cols, Budget::Frame(None));
                    if pending > 0 {
                        guard::left_out(guard::Reason::LeftOut);
                    }
                    formats
                })
                .0
            },
        )?;
        let display_list = if options.scale == 1.0 {
            display_list
        } else {
            scaled(display_list, options.scale)
        };
        Ok((display_list, width, height))
    }

    pub fn format_address(&self, address: CellAddress) -> String {
        if address.sheet == self.active_sheet {
            address.cell.to_a1()
        } else {
            let name = self
                .model
                .sheet(address.sheet)
                .map(|sheet| sheet.name.as_str())
                .unwrap_or_default();
            format!("{name}!{}", address.cell.to_a1())
        }
    }

    fn validate_target(&self, sheet: SheetId, cell: CellRef) -> Result<()> {
        self.ensure_worksheet_sheet(sheet)?;
        self.validate_cell(cell)
    }

    fn validate_bounded_range(&self, sheet: SheetId, range: CellRange) -> Result<(u64, u64)> {
        validate_range(range)?;
        self.ensure_worksheet_sheet(sheet)?;
        let rows = u64::from(range.end.row - range.start.row + 1);
        let columns = u64::from(range.end.col - range.start.col + 1);
        if rows * columns > MAX_RANGE_CELLS {
            return Err(Error::RangeTooLarge {
                rows,
                cols: columns,
                max: MAX_RANGE_CELLS,
            });
        }
        Ok((rows, columns))
    }

    fn range_formats(
        &self,
        sheet: SheetId,
        range: CellRange,
    ) -> Result<Vec<(CellRef, CellFormat)>> {
        let sheet_ref = self.sheet(sheet)?;
        let mut defaults = crate::xlsx_model::workbook::ColumnDefaults::new(sheet_ref);
        let mut formats = Vec::new();
        for row in range.start.row..=range.end.row {
            for col in range.start.col..=range.end.col {
                let at = CellRef::new(row, col);
                let style = defaults.effective_style(at);
                formats.push((at, self.model.styles.cell_format(Some(style.unwrap_or(0)))));
            }
        }
        Ok(formats)
    }

    fn validate_cell(&self, cell: CellRef) -> Result<()> {
        validate_cell_ref(cell)
    }

    /// Pivot caches, pivot tables and the charts the model does not cover name
    /// sheets and cells by address, and neither this crate nor the model can
    /// rewrite them. Refuse the ops that would move what one of them names,
    /// rather than write a workbook whose parts disagree. An op that leaves
    /// every named cell where it was goes through, whatever sheet it lands on.
    ///
    /// `names` are the sheet names as this op sees them, which in a batch is
    /// what the ops before it left behind rather than what the workbook opened
    /// with.
    fn ensure_references_stay_valid(&self, names: &[String], op: &Op) -> Result<()> {
        let Some(package) = self.source_package.as_ref().map(PackageSlot::facts) else {
            return Ok(());
        };
        let at = |sheet: SheetId| {
            names
                .get(sheet.0 as usize)
                .ok_or(Error::SheetOutOfRange(sheet))
        };
        let stranded = match op {
            Op::RenameSheet { sheet, name } => {
                let current = at(*sheet)?;
                (current != name)
                    .then(|| package.reference_naming_sheet(current))
                    .flatten()
            }
            Op::RemoveSheet { index } => {
                package.reference_naming_sheet(at(SheetId(*index as u32))?)
            }
            Op::MoveSheet { from, to } => names
                .get((*from).min(*to)..=(*from).max(*to))
                .ok_or_else(|| Error::InvalidOperation("sheet move index out of range".into()))?
                .iter()
                .find_map(|name| package.reference_naming_sheet(name)),
            Op::InsertRows { sheet, at: row, .. } | Op::DeleteRows { sheet, at: row, .. } => {
                package.reference_moved_by_rows(at(*sheet)?, *row)
            }
            Op::InsertCols { sheet, at: col, .. } | Op::DeleteCols { sheet, at: col, .. } => {
                package.reference_moved_by_cols(at(*sheet)?, *col)
            }
            // a move relocates every track from the run or its destination,
            // whichever comes first, so a preserved part naming a cell there
            // is stranded just as an insert would strand it. A move whose
            // destination falls inside the run keeps every track in place.
            Op::MoveRows {
                sheet,
                row,
                count,
                before,
            } => {
                if move_is_noop(*row, *count, *before) {
                    None
                } else {
                    package.reference_moved_by_rows(at(*sheet)?, (*row).min(*before))
                }
            }
            Op::MoveCols {
                sheet,
                col,
                count,
                before,
            } => {
                if move_is_noop(*col, *count, *before) {
                    None
                } else {
                    package.reference_moved_by_cols(at(*sheet)?, (*col).min(*before))
                }
            }
            _ => return Ok(()),
        };
        match stranded {
            Some(part) => Err(Error::InvalidOperation(format!(
                "{part} references cells this edit would move, and it cannot be rewritten"
            ))),
            None => Ok(()),
        }
    }

    /// Refuses a row or column edit that would leave a picture or shape of the sheet's source
    /// drawing where a save cannot place it, with the sheet's rows and columns where `axes` puts
    /// them at this op of the batch, and says whether one moves. A drawing two current sheets
    /// share, through a copied sheet, cannot move for one of them alone.
    fn ensure_drawings_follow(
        &self,
        origins: &[Option<usize>],
        axes: &[Option<crate::xlsx_parse::SheetAxes>],
        op: &Op,
    ) -> Result<bool> {
        let (sheet, rows, at, count, inserting) = match *op {
            Op::InsertRows { sheet, at, count } => (sheet, true, at, count, true),
            Op::DeleteRows { sheet, at, count } => (sheet, true, at, count, false),
            Op::InsertCols { sheet, at, count } => (sheet, false, at, count, true),
            Op::DeleteCols { sheet, at, count } => (sheet, false, at, count, false),
            _ => return Ok(false),
        };
        let (Some(Some(origin)), Some(slot)) =
            (origins.get(sheet.0 as usize), self.source_package.as_ref())
        else {
            return Ok(false);
        };
        let shift = crate::xlsx_parse::GridShift {
            rows,
            at,
            count,
            inserting,
        };
        if !slot.sheet_may_hold_drawing(*origin) {
            return Ok(false);
        }
        let package = slot.materialize()?;
        let sheet_axes = axes.get(sheet.0 as usize).and_then(Option::as_ref);
        let copied = origins
            .iter()
            .filter(|other| **other == Some(*origin))
            .count()
            > 1;
        let refused = |part: &str| {
            Error::InvalidOperation(format!(
                "{part} references cells this edit would move, and it cannot be rewritten"
            ))
        };
        match package.drawings_after_shift(*origin, sheet_axes, shift) {
            Err(part) => Err(refused(part)),
            Ok(true) if copied => Err(refused(package.drawing_part(*origin).unwrap_or_default())),
            Ok(moves) => Ok(moves),
        }
    }

    /// Refuses row and column edits that leave a comment or data validation of a source sheet
    /// where a save cannot place it, with every sheet's rows and columns where `axes` puts them
    /// after the batch, and says whether one moves.
    fn ensure_annotations_follow(
        &self,
        preview: &WorkbookModel,
        origins: &[Option<usize>],
        axes: &[Option<crate::xlsx_parse::SheetAxes>],
    ) -> Result<bool> {
        let Some(slot) = self.source_package.as_ref() else {
            return Ok(false);
        };
        if axes == self.preserved.axes.as_slice()
            || axes
                .iter()
                .chain(&self.preserved.axes)
                .flatten()
                .all(crate::xlsx_parse::SheetAxes::is_identity)
            || !slot.may_hold_annotations()
        {
            return Ok(false);
        }
        let package = slot.materialize()?;
        package
            .annotations_follow(preview, origins, axes)
            .and_then(|moves| {
                if moves {
                    return Ok(true);
                }
                package.annotations_follow(
                    &self.model,
                    &self.preserved.origins,
                    &self.preserved.axes,
                )
            })
            .map_err(|error| match error {
                crate::xlsx_parse::ParseError::UnsupportedEdit(message) => {
                    Error::InvalidOperation(message)
                }
                error => error.into(),
            })
    }

    /// A track move is a permutation, which `AxisMap` — monotone by
    /// construction — cannot express, so the save drops the sheet's source
    /// coordinates and reserializes its `sheetData` from the model. The model
    /// keeps inline text but not its runs, and an undo can bring a source value
    /// back after a content write hid its runs, so any inline run in the
    /// sheet's source is at risk; a picture or shape is anchored to cells only
    /// the source drawing holds. Refuse the move rather than drop either; the
    /// applier already reports moves it cannot preserve this way.
    fn ensure_move_keeps_inline_text(&self, origins: &[Option<usize>], op: &Op) -> Result<()> {
        let sheet = match *op {
            Op::MoveRows {
                sheet,
                row,
                count,
                before,
            } => {
                if move_is_noop(row, count, before) {
                    return Ok(());
                }
                sheet
            }
            Op::MoveCols {
                sheet,
                col,
                count,
                before,
            } => {
                if move_is_noop(col, count, before) {
                    return Ok(());
                }
                sheet
            }
            _ => return Ok(()),
        };
        let Some(package) = &self.source_package else {
            return Ok(());
        };
        let Some(origin) = origins.get(sheet.0 as usize).copied().flatten() else {
            return Ok(());
        };
        let package = package.materialize()?;
        let holds_runs = package
            .source_cell_facts(origin)
            .is_some_and(|facts| !facts.rich_inline.is_empty());
        if holds_runs {
            return Err(Error::Operation(OpError::MoveNotSupported {
                sheet,
                reason: "the worksheet holds inline text with formatting runs, and a move \
                         would make the save rewrite it as plain text"
                    .into(),
            }));
        }
        // pictures and shapes follow the move through the sheet's axes: a
        // permutation is now part of the map, so their anchors keep naming the
        // cells they were anchored to without a reserialized sheet
        Ok(())
    }

    fn sheet_names(&self) -> Vec<String> {
        self.model
            .sheets
            .iter()
            .map(|sheet| sheet.name.clone())
            .collect()
    }

    /// Whether an op moves cells a preserved part names and no save rewrites,
    /// which is what a save has to be told about.
    fn moves_referenced_cells(&self, names: &[String], op: &Op) -> bool {
        let Some(package) = self.source_package.as_ref().map(PackageSlot::facts) else {
            return false;
        };
        let (sheet, at, by_rows) = match *op {
            Op::InsertRows { sheet, at, .. } | Op::DeleteRows { sheet, at, .. } => {
                (sheet, at, true)
            }
            Op::InsertCols { sheet, at, .. } | Op::DeleteCols { sheet, at, .. } => {
                (sheet, at, false)
            }
            // a move disturbs every track from the run or its destination,
            // whichever comes first, so the save has to rewrite the preserved
            // references an insert or delete would make it rewrite. A move that
            // keeps every track in place disturbs none of them.
            Op::MoveRows {
                sheet,
                row,
                count,
                before,
            } => {
                if move_is_noop(row, count, before) {
                    return false;
                }
                (sheet, row.min(before), true)
            }
            Op::MoveCols {
                sheet,
                col,
                count,
                before,
            } => {
                if move_is_noop(col, count, before) {
                    return false;
                }
                (sheet, col.min(before), false)
            }
            _ => return false,
        };
        let Some(name) = names.get(sheet.0 as usize) else {
            return true;
        };
        if by_rows {
            package.reference_moved_by_rows(name, at).is_some()
        } else {
            package.reference_moved_by_cols(name, at).is_some()
        }
    }

    /// Rejects edits aimed at a preserved chartsheet or dialogsheet.
    fn ensure_worksheet_sheet(&self, sheet: SheetId) -> Result<()> {
        self.ensure_worksheet_sheet_in(&self.model, &self.preserved.origins, sheet)
    }

    fn ensure_worksheet_sheet_in(
        &self,
        model: &WorkbookModel,
        origins: &[Option<usize>],
        sheet: SheetId,
    ) -> Result<()> {
        model.sheet(sheet).ok_or(Error::SheetOutOfRange(sheet))?;
        let origin = origins.get(sheet.0 as usize).copied().flatten();
        if origin.is_some_and(|origin| {
            self.source_package
                .as_ref()
                .is_some_and(|package| !package.facts().source_sheet_is_worksheet(origin))
        }) {
            return Err(Error::InvalidOperation(format!(
                "sheet {} is not an editable worksheet",
                sheet.0
            )));
        }
        Ok(())
    }

    fn needs_alternate_preview(&self) -> bool {
        self.needs_alternate_preview_in(&self.preserved.origins)
    }

    fn needs_alternate_preview_in(&self, origins: &[Option<usize>]) -> bool {
        self.source_package.as_ref().is_some_and(|package| {
            origins
                .iter()
                .flatten()
                .any(|&origin| package.sheet_may_have_alternate_content(origin))
        })
    }

    fn validate_alternate_preview(
        &self,
        model: &WorkbookModel,
        preserved: &PreservedSheetState,
    ) -> Result<()> {
        self.validate_alternate_projection(model, &preserved.origins, &preserved.axes)
    }

    fn validate_prepared_alternate_preview(
        &self,
        model: &WorkbookModel,
        ops: &[Op],
    ) -> Result<bool> {
        if !self.needs_alternate_preview() {
            return Ok(false);
        }
        let mut preserved = self.preserved.clone();
        for op in ops {
            match *op {
                Op::AddSheet { index, .. } => preserved.insert(index),
                Op::RemoveSheet { index } => preserved.remove(index),
                Op::MoveSheet { from, to } => preserved.move_sheet(from, to),
                Op::InsertRows { sheet, .. }
                | Op::DeleteRows { sheet, .. }
                | Op::InsertCols { sheet, .. }
                | Op::DeleteCols { sheet, .. }
                | Op::MoveRows { sheet, .. }
                | Op::MoveCols { sheet, .. } => preserved.shift(sheet, op),
                _ => {}
            }
        }
        self.validate_alternate_preview(model, &preserved)?;
        Ok(true)
    }

    fn validate_alternate_projection(
        &self,
        model: &WorkbookModel,
        origins: &[Option<usize>],
        axes: &[Option<crate::xlsx_parse::SheetAxes>],
    ) -> Result<()> {
        if let Some(package) = &self.source_package
            && self.needs_alternate_preview_in(origins)
        {
            if package.materialized().is_some() {
                return package.validate_alternate_content(
                    model,
                    origins,
                    axes,
                    std::iter::empty(),
                );
            }
            let before_by_origin: HashMap<_, _> = self
                .preserved
                .origins
                .iter()
                .zip(&self.model.sheets)
                .filter_map(|(&origin, sheet)| Some((origin?, sheet)))
                .collect();
            let source_sheets_changed = before_by_origin.len() != origins.iter().flatten().count()
                || origins.iter().zip(&model.sheets).any(|(&origin, sheet)| {
                    origin.is_some_and(|origin| {
                        before_by_origin
                            .get(&origin)
                            .is_none_or(|before| before.name != sheet.name)
                    })
                });
            let all_sheets_may_change = model.shared_strings != self.model.shared_strings
                || source_sheets_changed
                || ((axes != self.preserved.axes.as_slice()
                    || origins != self.preserved.origins.as_slice())
                    && axes
                        .iter()
                        .chain(&self.preserved.axes)
                        .flatten()
                        .any(|axes| !axes.is_identity()));
            let styles_changed = model.styles != self.model.styles;
            let changed_origins =
                origins
                    .iter()
                    .zip(&model.sheets)
                    .filter_map(|(&origin, sheet)| {
                        let origin = origin?;
                        (package.sheet_may_have_alternate_content(origin)
                            && (all_sheets_may_change
                                || package
                                    .sheet_needs_alternate_validation(origin, styles_changed)
                                || before_by_origin.get(&origin).copied() != Some(sheet)))
                        .then_some(origin)
                    });
            package.validate_alternate_content(model, origins, axes, changed_origins)?;
        }
        Ok(())
    }

    fn ensure_table_header_write(
        &self,
        model: &WorkbookModel,
        origins: &[Option<usize>],
        op: &Op,
    ) -> Result<()> {
        let (sheet, at, table, column, name) = match op {
            Op::SetCell { sheet, at, cell } => {
                if self.is_collaborative()
                    && crate::xlsx_ops::table_header_write_at(model, *sheet, *at, cell).is_some()
                {
                    return Err(shared_table_header_edit());
                }
                let Some((table, column, name)) =
                    crate::xlsx_ops::normalize_table_header(model, *sheet, *at, cell)?
                else {
                    return Ok(());
                };
                (*sheet, *at, table, column, Cow::Owned(name))
            }
            Op::RestoreTableColumn {
                sheet,
                at,
                table,
                caption,
                ..
            } => {
                let Some((index, column)) = crate::xlsx_ops::table_header_at(&model.tables, *sheet, *at)
                    .filter(|(index, column)| {
                        let found = &model.tables[*index];
                        found.name == *table && *column < found.columns.len()
                    })
                else {
                    return Ok(());
                };
                (*sheet, *at, index, column, Cow::Borrowed(caption.as_str()))
            }
            _ => return Ok(()),
        };
        let Some(package) = &self.source_package else {
            return Ok(());
        };
        let unsupported = |error: crate::xlsx_parse::ParseError| {
            crate::xlsx_ops::OpError::TableHeaderUnsupported(error.to_string())
        };
        let package = package
            .materialize()
            .map_err(|error| crate::xlsx_ops::OpError::TableHeaderUnsupported(error.to_string()))?;
        let origin = origins.get(sheet.0 as usize).copied().flatten();
        if let Some(origin) = origin {
            package
                .validate_table_header_cell(origin, at)
                .map_err(unsupported)?;
        }
        let table = &model.tables[table];
        let old = &table.columns[column];
        if old == name.as_ref() {
            return Ok(());
        }
        package
            .validate_table_column_rename(model, origins, table, column, &name)
            .map_err(unsupported)?;
        if old.to_lowercase() == name.to_lowercase() {
            return Ok(());
        }
        let source_sheet = origin
            .and_then(|index| package.source_sheet_name(index))
            .unwrap_or(&model.sheets[sheet.0 as usize].name);
        let source_range = package
            .original_workbook()
            .table(&table.name)
            .map_or(table.range, |table| table.range);
        let table_sheet = &model.sheets[sheet.0 as usize].name;
        let references = |formula: &str, sheet_name: &str, local| {
            crate::xlsx_ops::references_table_column(formula, &table.name, sheet_name, local, old)
        };
        let location = package
            .table_header_reference(
                origin,
                source_range,
                |formula, local| references(formula, source_sheet, local),
                |index| {
                    let Some(current) = origins.iter().position(|origin| *origin == Some(index))
                    else {
                        return false;
                    };
                    let is_table_sheet = current == sheet.0 as usize;
                    model.sheets[current].iter_cells().any(|(cell_ref, cell)| {
                        let local = is_table_sheet && table.range.contains(cell_ref);
                        !(is_table_sheet && cell_ref == at)
                            && cell
                                .formula
                                .as_deref()
                                .is_some_and(|formula| references(formula, table_sheet, local))
                    })
                },
            )
            .map_err(unsupported)?;
        if let Some(location) = location {
            return Err(crate::xlsx_ops::OpError::TableHeaderUnsupported(format!(
                "cannot rename table {} column {old}: a reference in {location} \
                 cannot be safely rewritten",
                table.name
            ))
            .into());
        }
        Ok(())
    }

    fn prepare_alternate_replay(
        &self,
        model: &mut WorkbookModel,
        before: &[String],
        after: &WorkbookStructure,
    ) -> Result<bool> {
        if self.needs_alternate_preview() {
            self.preview_replica_hidden_sizes(model, after, None);
            let mut preserved = self.preserved.clone();
            preserved.rekey(before, &after.sheet_keys);
            preserved.forget_axes();
            self.validate_alternate_preview(model, &preserved)?;
            return Ok(true);
        }
        Ok(false)
    }

    fn ensure_table_header_history(
        &self,
        ops: &[Op],
        target: Option<&PreservedSheetState>,
    ) -> Result<()> {
        if !ops
            .iter()
            .any(|op| matches!(op, Op::RestoreTableColumn { .. }))
        {
            return Ok(());
        }
        let mut restored_origins = Vec::new();
        if let Some(target) = target
            && ops.iter().any(|op| matches!(op, Op::AddSheet { .. }))
        {
            let mut target_origins = target.origins.clone();
            for op in ops.iter().rev() {
                let len = target_origins.len();
                match *op {
                    Op::AddSheet { index, .. } if index < len => {
                        restored_origins.push(target_origins.remove(index));
                    }
                    Op::RemoveSheet { index } if index <= len => {
                        target_origins.insert(index, None);
                    }
                    Op::MoveSheet { from, to } if from < len && to < len => {
                        let origin = target_origins.remove(to);
                        target_origins.insert(from, origin);
                    }
                    Op::AddSheet { .. } | Op::RemoveSheet { .. } | Op::MoveSheet { .. } => {
                        return Err(Error::InvalidOperation(
                            "sheet history index out of range".into(),
                        ));
                    }
                    _ => {}
                }
            }
        }
        let mut preview = self.model.clone();
        let mut origins = self.preserved.origins.clone();
        let mut batch =
            crate::xlsx_ops::InPlaceBatch::without_inverse(&mut preview).with_cell_restoration(true);
        for op in ops {
            if matches!(op, Op::RestoreTableColumn { .. }) {
                self.ensure_table_header_write(batch.workbook(), &origins, op)?;
            }
            batch.apply(op)?;
            match *op {
                Op::AddSheet { index, .. } => {
                    origins.insert(index.min(origins.len()), restored_origins.pop().flatten());
                }
                Op::RemoveSheet { index } => {
                    origins.remove(index);
                }
                Op::MoveSheet { from, to } => {
                    let origin = origins.remove(from);
                    origins.insert(to, origin);
                }
                _ => {}
            }
        }
        if preview.defined_names != self.model.defined_names
            && let Some(package) = &self.source_package
        {
            crate::xlsx_parse::validate_defined_name_edits(&preview, package.materialize()?, &origins)
                .map_err(|error| crate::xlsx_ops::OpError::TableHeaderUnsupported(error.to_string()))?;
        }
        Ok(())
    }

    fn copy_cell_graph(&self, previous: Option<&DepGraph>) -> DepGraph {
        let graph = DepGraph::build(&self.model);
        match previous {
            Some(previous) => graph.adopt_unevaluated(previous),
            None => assume_unevaluated(&graph, &self.last_calculation),
        }
        graph
    }

    fn apply_model_history<T>(
        &mut self,
        deferred: bool,
        apply: impl FnOnce(
            &mut UndoStack,
            &mut WorkbookModel,
        ) -> std::result::Result<T, crate::xlsx_ops::OpError>,
    ) -> std::result::Result<T, crate::xlsx_ops::OpError> {
        #[cfg(any())]
        let result = if crate::xlsx::authority::force_full_materialization() {
            let mut model = self.model.clone();
            let result = apply(&mut self.undo, &mut model);
            if result.is_ok() {
                self.model = model;
            }
            result
        } else {
            apply(&mut self.undo, &mut self.model)
        };
        #[cfg(not(any()))]
        let result = apply(&mut self.undo, &mut self.model);
        if result.is_err()
            && deferred
            && let Some(deferred) = self.authority.deferred.as_deref_mut()
        {
            deferred.changes.pop();
        }
        result
    }

    /// Makes a committed change visible: advances [`Workbook::version`], then hands observers
    /// the update, so they see the recalculated state it produced.
    fn publish(&mut self, update: Option<Vec<u8>>) {
        self.committed_changes += 1;
        if let Some(update) = update {
            self.emit_update(UpdateEvent {
                update,
                origin: UpdateOrigin::Local,
            });
        }
    }

    fn has_update_consumers(&self) -> bool {
        self.is_collaborative()
            || !self
                .update_observers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .listeners
                .is_empty()
    }

    fn emit_update(&self, event: UpdateEvent) {
        let listeners = self
            .update_observers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .listeners
            .values()
            .cloned()
            .collect::<Vec<_>>();
        for listener in listeners {
            let event = event.clone();
            let _ = catch_unwind(AssertUnwindSafe(|| listener(event)));
        }
    }

    /// Forget the memoized `sheet_info`: the model or the active sheet moved
    /// in a way ops alone cannot describe.
    fn invalidate_sheet_info(&self) {
        *self
            .sheet_info_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }

    /// Style indices `SetCell` ops overwrite, read before a commit mutates the
    /// model — after it, the prior style is gone. `prior_styles` maps each
    /// `SetCell` target on the active sheet to its pre-commit style; an absent
    /// key means the cell didn't exist.
    fn pre_edit_cell_styles(&self, ops: &[Op]) -> HashMap<CellRef, Option<u32>> {
        if self
            .sheet_info_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_none()
        {
            return HashMap::new();
        }
        ops.iter()
            .filter_map(|op| match op {
                Op::SetCell { sheet, at, .. } if *sheet == self.active_sheet => Some(*at),
                _ => None,
            })
            .filter_map(|at| {
                self.model
                    .sheet(self.active_sheet)
                    .and_then(|sheet| sheet.cell(at))
                    .map(|cell| (at, cell.style))
            })
            .collect()
    }

    fn update_sheet_info_cache(&self, ops: &[Op], prior_styles: &HashMap<CellRef, Option<u32>>) {
        let mut slot = self
            .sheet_info_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(cache) = slot.as_mut() else {
            return;
        };
        for op in ops {
            match op {
                Op::AddSheet { .. }
                | Op::RemoveSheet { .. }
                | Op::MoveSheet { .. }
                | Op::RenameSheet { .. }
                | Op::RestoreSheet { .. }
                | Op::RestoreTableColumn { .. } => {
                    *slot = None;
                    return;
                }
                Op::InsertRows { sheet, .. }
                | Op::DeleteRows { sheet, .. }
                | Op::InsertCols { sheet, .. }
                | Op::DeleteCols { sheet, .. }
                // a move permutes the row heights and column widths the memo's
                // content size is measured from, so the sheet's geometry has to
                // be re-read even though its bounds did not change
                | Op::MoveRows { sheet, .. }
                | Op::MoveCols { sheet, .. }
                | Op::SetColWidth { sheet, .. }
                | Op::SetColVisibility { sheet, .. }
                | Op::SetColsVisibility { sheet, .. }
                | Op::RestoreColDimension { sheet, .. }
                | Op::SetRowHeight { sheet, .. }
                | Op::SetRowVisibility { sheet, .. }
                | Op::SetRowsVisibility { sheet, .. }
                | Op::RestoreRowDimension { sheet, .. }
                | Op::SetFreezePane { sheet, .. }
                | Op::SetHyperlinks { sheet, .. }
                | Op::SetHyperlink { sheet, .. }
                | Op::RemoveHyperlink { sheet, .. }
                | Op::RestoreColStyles { sheet, .. }
                | Op::RestoreRowStyles { sheet, .. }
                | Op::RestoreArrayFormula { sheet, .. }
                | Op::ClipArrayFormula { sheet, .. }
                | Op::MergeCells { sheet, .. }
                | Op::UnmergeCells { sheet, .. }
                | Op::PatchRangeStyle { sheet, .. }
                | Op::SetRangeNumberFormat { sheet, .. }
                | Op::ApplyRangeFormat { sheet, .. } => {
                    if *sheet == self.active_sheet {
                        *slot = None;
                        return;
                    }
                }
                Op::SetCell { sheet, at, cell } => {
                    if *sheet != self.active_sheet {
                        continue;
                    }
                    if prior_styles.get(at).copied().flatten() != cell.style {
                        *slot = None;
                        return;
                    }
                    if self
                        .model
                        .sheet(*sheet)
                        .and_then(|sheet| sheet.cell(*at))
                        .is_some()
                    {
                        cache.extend_bounds(*at);
                    } else if prior_styles.contains_key(at) && on_used_edge(cache.bounds, *at) {
                        *slot = None;
                        return;
                    }
                }
                Op::SetCharts { .. }
                | Op::SetChartAnchor { .. }
                | Op::SetDefinedNames { .. }
                | Op::SetTables { .. }
                | Op::AddConditionalFormat { .. }
                | Op::RemoveConditionalFormat { .. }
                | Op::SetConditionalFormats { .. }
                | Op::SetAutoFilter { .. }
                | Op::RestoreAutoFilter { .. }
                | Op::SetDefinedName { .. }
                | Op::DeleteDefinedName { .. } => {}
            }
        }
    }

    /// A kept batch moves no value, so the last calculation keeps its cycle and
    /// limited cells and reports nothing changed. `rewritten` are the formula
    /// cells the batch's renames rewrote.
    fn recalculate_scope(
        &mut self,
        scope: CalculationScope,
        rewritten: &[(SheetId, CellRef)],
        options: CalculationOptions,
    ) -> CalculationResult {
        match scope {
            CalculationScope::Kept => {
                self.bump_model_epoch_keeping_results();
                self.last_calculation.changed.clear();
                CalculationResult::default()
            }
            CalculationScope::Renamed if self.graph.is_some() => {
                self.recalculate_renamed(rewritten, options)
            }
            _ => self.rebuild_and_recalculate(options),
        }
    }

    /// The run re-evaluates only what the rename reaches, so every formula
    /// outside it keeps the cycle or limited status it last had.
    fn recalculate_renamed(
        &mut self,
        rewritten: &[(SheetId, CellRef)],
        options: CalculationOptions,
    ) -> CalculationResult {
        self.bump_model_epoch_keeping_results();
        let graph = self.graph.as_mut().expect("graph initialized");
        let seeds = graph.rename_sheets(&self.model, rewritten);
        let (result, recomputed) = recalc_after_with_recomputed(
            &mut self.model,
            graph,
            &seeds,
            options.now_serial,
            self.rand_seed,
        );
        self.dirty_geometry_cells(&result.changed);
        let result = self.renamed_calculation_result(&result, recomputed);
        self.last_calculation = result.clone();
        self.calculated_now = options.now_serial;
        result
    }

    fn renamed_calculation_result(
        &self,
        recalc: &RecalcResult,
        recomputed: Vec<(SheetId, CellRef)>,
    ) -> CalculationResult {
        let recomputed: HashSet<_> = recomputed
            .into_iter()
            .map(|(sheet, cell)| (sheet.0, cell.row, cell.col))
            .collect();
        let untouched = |address: &&CellAddress| {
            !recomputed.contains(&(address.sheet.0, address.cell.row, address.cell.col))
        };
        let previous = &self.last_calculation;
        let mut result = calculation_result(recalc);
        result.cycle_cells = previous
            .cycle_cells
            .iter()
            .filter(untouched)
            .copied()
            .chain(result.cycle_cells)
            .collect();
        let kept: Vec<CellAddress> = previous
            .limited_cells
            .iter()
            .filter(untouched)
            .copied()
            .collect();
        result.budget_exhausted |= previous.budget_exhausted && !kept.is_empty();
        result.limited_cells = kept.into_iter().chain(result.limited_cells).collect();
        result
    }

    fn adopt_calculated_preview(
        &mut self,
        graph: DepGraph,
        recalc: &RecalcResult,
        options: CalculationOptions,
    ) -> CalculationResult {
        self.recalculated_since_open = true;
        self.calculations_since_open = self.calculations_since_open.saturating_add(1);
        self.count_graph_reuse(false);
        self.dirty_geometry_cells(&recalc.changed);
        self.graph = Some(graph);
        self.mark_graph_current();
        let result = calculation_result(recalc);
        self.last_calculation = result.clone();
        self.calculated_now = options.now_serial;
        result
    }

    /// Keeps a current graph; tests check a kept one against a fresh build.
    fn rebuild_and_recalculate(&mut self, options: CalculationOptions) -> CalculationResult {
        let keep = self.graph_current();
        #[cfg(any())]
        let fresh = keep.then(|| self.fresh_full_recalculation(options));
        self.bump_model_epoch_keeping_results();
        self.recalculated_since_open = true;
        self.calculations_since_open = self.calculations_since_open.saturating_add(1);
        self.count_graph_reuse(keep);
        let result = if keep {
            let graph = self.graph.as_mut().expect("graph initialized");
            #[cfg(any())]
            if CORRUPT_KEPT_EDGE.get() {
                assert!(graph.drop_one_edge());
            }
            crate::xlsx_calc::engine::recalc_all_kept(
                &mut self.model,
                graph,
                options.now_serial,
                self.rand_seed,
            )
        } else {
            let (graph, result) = rebuild_and_recalc_all_after(
                &mut self.model,
                self.graph.as_ref(),
                options.now_serial,
                self.rand_seed,
            );
            self.graph = Some(graph);
            result
        };
        self.mark_graph_current();
        self.dirty_geometry_cells(&result.changed);
        let result = calculation_result(&result);
        #[cfg(any())]
        if let Some(fresh) = &fresh
            && let Some(difference) = self.fresh_difference(fresh, &result, options)
        {
            panic!("a kept dependency graph diverged from a fresh build: {difference}");
        }
        self.last_calculation = result.clone();
        self.calculated_now = options.now_serial;
        crate::xlsx_model::progress::pulse();
        result
    }

    #[cfg(not(any(any(), any())))]
    fn count_graph_reuse(&mut self, _kept: bool) {}

    fn graph_current(&self) -> bool {
        self.graph.is_some() && self.graph_reuse.current_at == Some(self.model_epoch)
    }

    fn mark_graph_current(&mut self) {
        self.graph_reuse.current_at = Some(self.model_epoch);
    }

    /// Derives what a recalculation would leave unevaluated, for a session
    /// opened or restored without one, under the calculation context it was
    /// saved with, if any: the uncomputable and unknown calls the formulas
    /// reach over the values held and the cells reading them, not the engine's
    /// other gaps.
    pub(crate) fn derive_unevaluated(&mut self, context: Option<CalculationOptions>) {
        if self.may_call_uncomputable() {
            self.ensure_graph();
            let graph = self.graph.as_ref().expect("graph initialized");
            let now_serial = context.and_then(|context| context.now_serial);
            crate::xlsx_calc::derive_unevaluated(&self.model, graph, now_serial, self.rand_seed);
            self.adopt_derived_unevaluated();
        }
    }

    /// takes the list a derivation marked on the graph as the session's.
    pub(crate) fn adopt_derived_unevaluated(&mut self) {
        if let Some(graph) = &self.graph {
            self.last_calculation.unevaluated_cells = unevaluated_cells(&graph.unevaluated_cells());
        }
    }

    /// whether any formula's text may call an uncomputable or unknown
    /// function, so a workbook without one derives nothing and builds no graph
    /// for it.
    fn may_call_uncomputable(&self) -> bool {
        let may_call = crate::xlsx_calc::functions::may_call_uncomputable;
        self.model
            .defined_names
            .iter()
            .any(|defined| may_call(&defined.formula))
            || self.model.sheets.iter().any(|sheet| {
                sheet
                    .iter_cells()
                    .any(|(_, cell)| cell.formula.as_deref().is_some_and(may_call))
            })
    }

    fn ensure_graph(&mut self) {
        if self.graph.is_none() {
            self.graph = Some(self.copy_cell_graph(None));
            self.mark_graph_current();
        }
    }

    fn active_sheet_after_ops(&self, ops: &[Op]) -> Option<SheetId> {
        let mut index = self.active_sheet.0 as usize;
        for op in ops {
            match *op {
                Op::AddSheet { index: added, .. } if index >= added => index += 1,
                Op::RemoveSheet { index: removed } => {
                    if index == removed {
                        return None;
                    }
                    if index > removed {
                        index -= 1;
                    }
                }
                Op::MoveSheet { from, to } => {
                    if index == from {
                        index = to;
                    } else if from < to && index > from && index <= to {
                        index -= 1;
                    } else if from > to && index >= to && index < from {
                        index += 1;
                    }
                }
                _ => {}
            }
        }
        Some(SheetId(index as u32))
    }

    /// `before` are the sheet names as they stood when `ops` were applied, so
    /// each op is read against the names it actually named rather than the ones
    /// the batch left behind.
    fn apply_preserved_state_ops(&mut self, before: &[String], ops: &[Op]) {
        let mut names = before.to_vec();
        for op in ops {
            self.moved_references_since_open |= self.moves_referenced_cells(&names, op);
            rename_sheet_view(&mut names, op);
        }
        for op in ops {
            match *op {
                Op::SetCell { sheet, at, .. } => self.invalidate_text_source(sheet, at),
                Op::AddSheet { index, .. } => self.preserved.insert(index),
                Op::RemoveSheet { index } => self.preserved.remove(index),
                Op::MoveSheet { from, to } => self.preserved.move_sheet(from, to),
                Op::InsertRows { sheet, .. }
                | Op::DeleteRows { sheet, .. }
                | Op::InsertCols { sheet, .. }
                | Op::DeleteCols { sheet, .. }
                // a move carries each cell's shared-string provenance to its new
                // address the way an insert or delete does, and drops the
                // sheet's source coordinates, which a permutation cannot express
                | Op::MoveRows { sheet, .. }
                | Op::MoveCols { sheet, .. } => self.preserved.shift(sheet, op),
                _ => {}
            }
        }
    }

    /// A sheet leaving or joining the appended tail shifts the ones after it,
    /// so whatever this replica holds by position follows the sheet it meant.
    fn rebase_sheet_positions(&mut self, before: &[String], after: &[String]) {
        if before == after {
            return;
        }
        self.preserved.rekey(before, after);
        let moved = |sheet: u32| {
            let key = before.get(sheet as usize)?;
            after.iter().position(|known| known == key)
        };
        let active = moved(self.active_sheet.0).map(|index| SheetId(index as u32));
        self.restore_active_sheet(active);
        let mut proposals = self.proposals.list().to_vec();
        for edit in proposals
            .iter_mut()
            .flat_map(|proposal| &mut proposal.edits)
        {
            match moved(edit.sheet) {
                Some(index) => edit.sheet = index as u32,
                None => edit.stale = Some(true),
            }
        }
        self.adopt_rebased_proposals(Some(proposals));
    }

    fn restore_active_sheet(&mut self, previous: Option<SheetId>) {
        let last = self.model.sheets.len().saturating_sub(1) as u32;
        self.active_sheet = SheetId(previous.unwrap_or(self.active_sheet).0.min(last));
    }

    pub fn last_calculation(&self) -> &CalculationResult {
        &self.last_calculation
    }
}

fn uniform<T: PartialEq + Clone>(mut values: impl Iterator<Item = T>) -> Option<T> {
    let first = values.next()?;
    values.all(|value| value == first).then_some(first)
}

fn ranges_intersect(left: CellRange, right: CellRange) -> bool {
    left.start.row <= right.end.row
        && left.end.row >= right.start.row
        && left.start.col <= right.end.col
        && left.end.col >= right.start.col
}

fn authority_error(error: AuthorityError) -> Error {
    match error {
        AuthorityError::UndoRefused => Error::CollaborativeUndoRefused,
        AuthorityError::ClientIdConflict(client_id) => Error::ClientIdConflict(client_id),
        AuthorityError::InvalidStateVector(error) => Error::InvalidStateVector(error),
        AuthorityError::InvalidUpdate(error) => Error::InvalidUpdate(error),
        AuthorityError::InvalidState(error) => Error::CollaborativeState(error),
    }
}

fn validate_collaboration_client_id(client_id: u64) -> Result<()> {
    if client_id > MAX_COLLABORATION_CLIENT_ID {
        Err(Error::InvalidClientId {
            client_id,
            max: MAX_COLLABORATION_CLIENT_ID,
        })
    } else {
        Ok(())
    }
}

fn validate_collaboration_size(bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_COLLABORATION_BYTES {
        Err(Error::CollaborationDataTooLarge {
            bytes: bytes.len(),
            max: MAX_COLLABORATION_BYTES,
        })
    } else {
        Ok(())
    }
}

fn validate_collaboration_state(bytes: usize, state_vector_entries: usize) -> Result<()> {
    if bytes > MAX_COLLABORATION_BYTES {
        return Err(Error::CollaborationDataTooLarge {
            bytes,
            max: MAX_COLLABORATION_BYTES,
        });
    }
    validate_collaboration_state_entries(state_vector_entries)
}

fn validate_collaboration_state_entries(entries: usize) -> Result<()> {
    if entries > MAX_COLLABORATION_STATE_VECTOR_ENTRIES as usize {
        Err(Error::CollaborativeState(format!(
            "state vector contains {entries} entries, exceeds the {MAX_COLLABORATION_STATE_VECTOR_ENTRIES}-entry limit"
        )))
    } else {
        Ok(())
    }
}

/// marks on `graph` the cells `calculation` left unevaluated.
fn assume_unevaluated(graph: &DepGraph, calculation: &CalculationResult) {
    graph.assume_unevaluated(calculation.unevaluated_cells.iter().map(|cell| {
        crate::xlsx_calc::UnevaluatedCell {
            sheet: cell.address.sheet,
            cell: cell.address.cell,
            functions: cell.functions.clone(),
        }
    }));
}

fn recalculate_committed_cell_inputs(
    model: &mut WorkbookModel,
    graph: &mut Option<DepGraph>,
    touched: &[(SheetId, CellRef, Option<String>)],
    seeds: &[(SheetId, CellRef)],
    tables_changed: bool,
    options: CalculationOptions,
    rand_seed: Option<u32>,
) -> RecalcResult {
    if tables_changed {
        let (rebuilt, result) =
            rebuild_and_recalc_all_after(model, graph.as_ref(), options.now_serial, rand_seed);
        *graph = Some(rebuilt);
        result
    } else {
        recalculate_changed_cell_inputs(
            model,
            graph.as_mut().expect("graph initialized"),
            touched,
            seeds,
            options,
            rand_seed,
        )
    }
}

fn recalculate_changed_cell_inputs(
    model: &mut WorkbookModel,
    graph: &mut DepGraph,
    touched: &[(SheetId, CellRef, Option<String>)],
    seeds: &[(SheetId, CellRef)],
    options: CalculationOptions,
    rand_seed: Option<u32>,
) -> RecalcResult {
    for (sheet, cell, formula) in touched {
        graph.set_formula(*sheet, *cell, formula.as_deref());
    }
    recalc_after_with_seed(model, graph, seeds, options.now_serial, rand_seed)
}

fn calculation_result(result: &RecalcResult) -> CalculationResult {
    CalculationResult {
        changed: result
            .changed
            .iter()
            .map(|&(sheet, cell)| CellAddress { sheet, cell })
            .collect(),
        cycle_cells: result
            .cycle_cells
            .iter()
            .map(|&(sheet, cell)| CellAddress { sheet, cell })
            .collect(),
        limited_cells: result
            .limited_cells
            .iter()
            .map(|&(sheet, cell)| CellAddress { sheet, cell })
            .collect(),
        budget_exhausted: result.budget_exhausted,
        unevaluated_cells: unevaluated_cells(&result.unevaluated_cells),
    }
}

fn unevaluated_cells(cells: &[crate::xlsx_calc::UnevaluatedCell]) -> Vec<UnevaluatedCell> {
    cells
        .iter()
        .map(|cell| UnevaluatedCell {
            address: CellAddress {
                sheet: cell.sheet,
                cell: cell.cell,
            },
            functions: cell.functions.clone(),
        })
        .collect()
}

/// the collaboration document carries cells, not the rectangle a `t="array"`
/// formula fills, so each projection re-adopts the anchors it still holds.
fn retain_array_formulas(current: &WorkbookModel, projected: &mut WorkbookModel) {
    for (index, sheet) in projected.sheets.iter_mut().enumerate() {
        let Some(source) = current.sheets.get(index) else {
            continue;
        };
        let anchors: Vec<_> = source
            .array_formulas()
            .filter(|(at, _)| {
                let formula = sheet.cell(*at).and_then(|cell| cell.formula.as_deref());
                formula.is_some()
                    && formula == source.cell(*at).and_then(|cell| cell.formula.as_deref())
            })
            .collect();
        for (at, range) in anchors {
            sheet.set_array_formula(at, range);
        }
    }
}

fn retain_formula_caches(current: &WorkbookModel, projected: &mut WorkbookModel) {
    for (sheet_index, sheet) in projected.sheets.iter_mut().enumerate() {
        let Some(current_sheet) = current.sheets.get(sheet_index) else {
            continue;
        };
        let caches = sheet
            .iter_cells()
            .filter_map(|(at, cell)| {
                let formula = cell.formula.as_deref()?;
                let current_cell = current_sheet.cell(at)?;
                (current_cell.formula.as_deref() == Some(formula))
                    .then(|| (at, current_cell.value.clone()))
            })
            .collect::<Vec<_>>();
        for (at, value) in caches {
            let mut cell = sheet.cell(at).cloned().expect("cache target exists");
            cell.value = value;
            sheet.set_cell(at, cell);
        }
    }
}

fn changed_cells_between(before: &WorkbookModel, after: &WorkbookModel) -> Vec<CellAddress> {
    let mut changed = Vec::new();
    for sheet_index in 0..before.sheets.len().max(after.sheets.len()) {
        let sheet = SheetId(sheet_index as u32);
        let mut cells = BTreeSet::new();
        if let Some(before_sheet) = before.sheets.get(sheet_index) {
            cells.extend(
                before_sheet
                    .iter_cells()
                    .map(|(cell, _)| (cell.row, cell.col)),
            );
        }
        if let Some(after_sheet) = after.sheets.get(sheet_index) {
            cells.extend(
                after_sheet
                    .iter_cells()
                    .map(|(cell, _)| (cell.row, cell.col)),
            );
        }
        for (row, col) in cells {
            let cell = CellRef::new(row, col);
            let before_cell = before
                .sheets
                .get(sheet_index)
                .and_then(|sheet| sheet.cell(cell));
            let after_cell = after
                .sheets
                .get(sheet_index)
                .and_then(|sheet| sheet.cell(cell));
            if before_cell != after_cell {
                changed.push(CellAddress { sheet, cell });
            }
        }
    }
    changed
}

/// What a collaborative batch may not do. `sheets` is the sheet count the batch
/// starts from, so a batch can append more than one sheet.
fn refuse_collaborative_structure(ops: &[Op], mut sheets: usize) -> Result<()> {
    for op in ops {
        match op {
            Op::AddSheet { index, .. } if *index == sheets => sheets += 1,
            Op::AddSheet { .. } => return Err(Error::CollaborativeSheetPosition),
            Op::SetDefinedName { name, .. } | Op::DeleteDefinedName { name, .. }
                if !name.eq_ignore_ascii_case(FILTER_DATABASE_NAME) => {}
            Op::AddConditionalFormat { .. }
            | Op::RemoveConditionalFormat { .. }
            | Op::SetAutoFilter { .. } => {}
            op if is_structural_op(op) && !is_collaborative_local_layout_op(op) => {
                return Err(Error::CollaborativeStructureOperation);
            }
            _ => {}
        }
    }
    Ok(())
}

/// The rules a sheet may grow to in a collaborative session, the most the
/// reader takes back from a file. Replicas may pass it together, so only local
/// growth stops here.
const MAX_SHARED_RULES_PER_SHEET: usize = 65_536;

fn refuse_rule_growth(before: &WorkbookModel, after: &WorkbookModel) -> Result<()> {
    let rules = |sheet: &crate::xlsx_model::Sheet| {
        sheet
            .conditional_formats
            .iter()
            .map(|group| group.rules.len())
            .sum::<usize>()
    };
    for (index, sheet) in after.sheets.iter().enumerate() {
        let count = rules(sheet);
        if count > MAX_SHARED_RULES_PER_SHEET
            && before
                .sheets
                .get(index)
                .is_none_or(|sheet| rules(sheet) < count)
        {
            return Err(Error::InvalidOperation(
                "this sheet holds the most conditional formats a collaborative session keeps"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}

/// Leaves out the links and charts that could not be placed.
fn keep_drawable(model: &mut WorkbookModel) {
    for sheet in &mut model.sheets {
        let before = sheet.hyperlinks.len() + sheet.charts.len();
        sheet
            .hyperlinks
            .retain(|link| validate_hyperlinks(std::slice::from_ref(link)).is_ok());
        sheet
            .charts
            .retain(|chart| validate_charts(std::slice::from_ref(chart)).is_ok());
        if sheet.hyperlinks.len() + sheet.charts.len() != before {
            exav_render_ooxml::shim::guard::left_out(exav_render_ooxml::shim::guard::Reason::LeftOut);
        }
    }
}

/// A batch applied to a scratch model plus its inverse; committing adopts the
/// scratch model instead of replaying.
struct StagedApply {
    model: WorkbookModel,
    inverse: Vec<Op>,
}

struct StagedOps {
    apply: StagedApply,
    origins: Vec<Option<usize>>,
    axes: Vec<Option<crate::xlsx_parse::SheetAxes>>,
    auxiliary_changed: bool,
}

struct PreparedOps {
    commit: PreparedCommit,
    active_sheet: Option<SheetId>,
    active_sheet_history: Option<ActiveSheetHistory>,
    scope: CalculationScope,
    rewritten: Vec<(SheetId, CellRef)>,
    staged_calculation: Option<(DepGraph, RecalcResult, Option<CalculationResult>)>,
}

enum PreviousDimensions<'a> {
    Take(&'a mut WorkbookModel),
    Copy(&'a WorkbookModel),
}

impl StagedApply {
    fn new(model: WorkbookModel, inverse: Vec<Op>) -> Self {
        Self { model, inverse }
    }
}

impl Workbook {
    /// Model writes funnel through here, `commit_*` or `rebuild_and_recalculate`;
    /// charts revalidate against their refresh value after the bump. Screen
    /// frames paint no conditional result from before it.
    fn bump_model_epoch(&mut self) {
        self.model_epoch = self.model_epoch.wrapping_add(1);
        self.conditional_cells_moved();
    }

    /// [`Self::bump_model_epoch`] for cell inputs written in place, typed into
    /// one cell or sent as a batch, or a recalculation, after which screen
    /// frames may paint a cell's conditional result from before it until the
    /// cell is decided again.
    fn bump_model_epoch_keeping_results(&mut self) {
        self.model_epoch = self.model_epoch.wrapping_add(1);
    }

    fn conditional_cells_moved(&mut self) {
        self.conditional_cache
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .cells_moved();
    }

    /// The one way a model becomes this workbook's own. Per-op commit paths
    /// fold their op list into the `sheet_info` memo after this; wholesale
    /// replacements (snapshot restore, remote state, replayed history) must
    /// `invalidate_sheet_info` instead — there is no op list that explains
    /// what changed.
    fn install_model(&mut self, model: WorkbookModel) -> Result<()> {
        self.bump_model_epoch();
        self.clear_geometry();
        self.invalidate_sheet_info();
        self.model = model;
        Ok(())
    }

    fn with_staged_model<T>(&mut self, read: impl FnOnce(&WorkbookModel) -> T) -> T {
        if self.is_collaborative() {
            with_shared_model(&mut self.model, read)
        } else {
            read(&self.model)
        }
    }

    fn derive_replica_hidden_sizes(
        &mut self,
        model: &mut WorkbookModel,
        next: &WorkbookStructure,
        authored: Option<LocalDimensions>,
    ) {
        if let WorkbookMode::Collaborative { structure } = &self.mode {
            derive_replica_hidden_sizes(
                (model, &next.sheet_keys),
                (
                    PreviousDimensions::Take(&mut self.model),
                    &structure.sheet_keys,
                ),
                authored,
            );
        }
    }

    fn preview_replica_hidden_sizes(
        &self,
        model: &mut WorkbookModel,
        next: &WorkbookStructure,
        authored: Option<LocalDimensions>,
    ) {
        if let WorkbookMode::Collaborative { structure } = &self.mode {
            derive_replica_hidden_sizes(
                (model, &next.sheet_keys),
                (PreviousDimensions::Copy(&self.model), &structure.sheet_keys),
                authored,
            );
        }
    }
}

/// Everything a single sheet must satisfy on its own. A batch of ops passes
/// through states no finished model may hold, so the cross-sheet invariants
/// are checked once the batch is whole rather than after every op.
fn validate_model_sheets(model: &WorkbookModel) -> Result<()> {
    if model.sheets.is_empty() {
        return Err(Error::NoSheets);
    }
    for defined in &model.defined_names {
        if defined
            .local_sheet
            .is_some_and(|sheet| sheet.0 as usize >= model.sheets.len())
        {
            return Err(Error::InvalidOperation(format!(
                "defined name {} has an invalid sheet scope",
                defined.name
            )));
        }
        if defined.formula.len() > crate::xlsx_calc::lexer::MAX_FORMULA_BYTES {
            return Err(Error::InvalidOperation(format!(
                "defined name {} has a formula above the length limit",
                defined.name
            )));
        }
    }
    let mut names = HashSet::with_capacity(model.sheets.len());
    for sheet in &model.sheets {
        if let Some(pane) = sheet.freeze_pane
            && (pane.rows > MAX_ROWS
                || pane.cols > MAX_COLS
                || pane.top_left.row >= MAX_ROWS
                || pane.top_left.col >= MAX_COLS)
        {
            return Err(Error::InvalidOperation(format!(
                "sheet {} has an invalid freeze pane",
                sheet.name
            )));
        }
        validate_hyperlinks(&sheet.hyperlinks)?;
        validate_charts(&sheet.charts)?;
        validate_sheet_name(&sheet.name)?;
        if !names.insert(sheet.name.to_lowercase()) {
            return Err(Error::InvalidOperation(format!(
                "duplicate sheet name: {}",
                sheet.name
            )));
        }
        for (cell, stored) in sheet.iter_cells() {
            crate::xlsx_model::progress::tick();
            validate_cell_ref(cell)?;
            if matches!(stored.value, CellValue::Number { value } if !value.is_finite()) {
                return Err(Error::InvalidOperation(
                    "workbook contains a non-finite cell number".to_string(),
                ));
            }
            if matches!(&stored.value, CellValue::Text { value } if value.chars().count() > crate::xlsx_calc::eval::MAX_CELL_TEXT_CHARS)
            {
                return Err(Error::InvalidOperation(
                    "workbook contains cell text above Excel's length limit".to_string(),
                ));
            }
            if stored
                .formula
                .as_ref()
                .is_some_and(|formula| formula.len() > crate::xlsx_calc::lexer::MAX_FORMULA_BYTES)
            {
                return Err(Error::InvalidOperation(
                    "workbook contains a formula above the length limit".to_string(),
                ));
            }
            if stored
                .style
                .is_some_and(|style| style as usize >= model.styles.cell_xfs.len().max(1))
            {
                return Err(Error::InvalidOperation(
                    "workbook contains an invalid cell style index".to_string(),
                ));
            }
        }
        for (&column, &width) in &sheet.col_widths {
            if column >= MAX_COLS || !width.is_finite() || !(0.0..=MAX_COL_WIDTH).contains(&width) {
                return Err(Error::InvalidOperation(
                    "workbook contains an invalid column width".to_string(),
                ));
            }
        }
        for (&row, &height) in &sheet.row_heights {
            if row >= MAX_ROWS || !height.is_finite() || !(0.0..=MAX_ROW_HEIGHT).contains(&height) {
                return Err(Error::InvalidOperation(
                    "workbook contains an invalid row height".to_string(),
                ));
            }
        }
        for (&column, &width) in &sheet.hidden_col_widths {
            if column >= MAX_COLS
                || !width.is_finite()
                || !(0.0..=MAX_COL_WIDTH).contains(&width)
                || width == 0.0
                || sheet.col_widths.get(&column) != Some(&0.0)
            {
                return Err(Error::InvalidOperation(
                    "workbook contains an invalid hidden column width".to_string(),
                ));
            }
        }
        for (&row, &height) in &sheet.hidden_row_heights {
            if row >= MAX_ROWS
                || !height.is_finite()
                || !(0.0..=MAX_ROW_HEIGHT).contains(&height)
                || height == 0.0
                || sheet.row_heights.get(&row) != Some(&0.0)
            {
                return Err(Error::InvalidOperation(
                    "workbook contains an invalid hidden row height".to_string(),
                ));
            }
        }
        for range in &sheet.merges {
            validate_range(*range)?;
        }
        if merge_overlap::any_overlap(&sheet.merges) {
            return Err(Error::InvalidOperation(
                "workbook contains overlapping merged ranges".to_string(),
            ));
        }
    }
    Ok(())
}

/// One anchor in one drawing is a single element, whatever number of sheets
/// point at it. A local batch that repins only some of them would build a
/// workbook that saves nowhere, so it is refused before it is committed.
///
/// This is a local decision about a local edit. It cannot be asked of an
/// arriving update: two replicas can each hold a legal half and only disagree
/// once merged, and a merge that can be refused is a merge that depends on
/// delivery order. What arrives is projected instead.
fn validate_shared_drawings(model: &WorkbookModel) -> Result<()> {
    match crate::xlsx_parse::conflicting_drawing_anchor(model) {
        Some((drawing, index, _, _)) => Err(Error::InvalidOperation(format!(
            "anchor {index} of {drawing} is held by two sheets that disagree on where it sits"
        ))),
        None => Ok(()),
    }
}

fn worksheet_edit_target(op: &Op) -> Option<SheetId> {
    match op {
        Op::SetCell { sheet, .. }
        | Op::InsertRows { sheet, .. }
        | Op::DeleteRows { sheet, .. }
        | Op::InsertCols { sheet, .. }
        | Op::DeleteCols { sheet, .. }
        | Op::MoveRows { sheet, .. }
        | Op::MoveCols { sheet, .. }
        | Op::RestoreArrayFormula { sheet, .. }
        | Op::ClipArrayFormula { sheet, .. }
        | Op::SetColWidth { sheet, .. }
        | Op::SetColVisibility { sheet, .. }
        | Op::SetColsVisibility { sheet, .. }
        | Op::RestoreColDimension { sheet, .. }
        | Op::SetRowHeight { sheet, .. }
        | Op::SetRowVisibility { sheet, .. }
        | Op::SetRowsVisibility { sheet, .. }
        | Op::RestoreRowDimension { sheet, .. }
        | Op::SetFreezePane { sheet, .. }
        | Op::SetHyperlinks { sheet, .. }
        | Op::SetHyperlink { sheet, .. }
        | Op::RemoveHyperlink { sheet, .. }
        | Op::AddConditionalFormat { sheet, .. }
        | Op::RemoveConditionalFormat { sheet, .. }
        | Op::SetConditionalFormats { sheet, .. }
        | Op::SetAutoFilter { sheet, .. }
        | Op::RestoreAutoFilter { sheet, .. }
        | Op::RestoreColStyles { sheet, .. }
        | Op::RestoreRowStyles { sheet, .. }
        | Op::SetCharts { sheet, .. }
        | Op::SetChartAnchor { sheet, .. }
        | Op::MergeCells { sheet, .. }
        | Op::UnmergeCells { sheet, .. }
        | Op::PatchRangeStyle { sheet, .. }
        | Op::SetRangeNumberFormat { sheet, .. }
        | Op::ApplyRangeFormat { sheet, .. } => Some(*sheet),
        Op::AddSheet { .. }
        | Op::RemoveSheet { .. }
        | Op::MoveSheet { .. }
        | Op::RenameSheet { .. }
        | Op::RestoreSheet { .. }
        | Op::SetDefinedNames { .. }
        | Op::SetTables { .. }
        | Op::RestoreTableColumn { .. }
        | Op::SetDefinedName { .. }
        | Op::DeleteDefinedName { .. } => None,
    }
}

fn validate_op(model: &WorkbookModel, op: &Op) -> Result<()> {
    match op {
        Op::SetCell { sheet, at, .. } => {
            require_sheet(model, *sheet)?;
            validate_cell_ref(*at)?;
        }
        Op::InsertRows {
            sheet, at, count, ..
        }
        | Op::DeleteRows {
            sheet, at, count, ..
        } => {
            require_sheet(model, *sheet)?;
            validate_axis("row", *at, *count, MAX_ROWS)?;
        }
        Op::InsertCols {
            sheet, at, count, ..
        }
        | Op::DeleteCols {
            sheet, at, count, ..
        } => {
            require_sheet(model, *sheet)?;
            validate_axis("column", *at, *count, MAX_COLS)?;
        }
        // a move is a structural track edit like an insert or delete, but its
        // run and destination are both user coordinates, so both are checked
        // here. `before` may name the gap after the last track, which is where
        // a move past the end lands and the applier accepts. Whether the moved
        // tracks can carry the sheet's merges and tables is the applier's
        // call: `MoveNotSupported` from `apply`.
        Op::MoveRows {
            sheet,
            row,
            count,
            before,
        } => {
            require_sheet(model, *sheet)?;
            validate_axis("row", *row, *count, MAX_ROWS)?;
            if *before > MAX_ROWS {
                return Err(Error::InvalidOperation(format!(
                    "row move destination {} is out of range",
                    u64::from(*before) + 1
                )));
            }
        }
        Op::MoveCols {
            sheet,
            col,
            count,
            before,
        } => {
            require_sheet(model, *sheet)?;
            validate_axis("column", *col, *count, MAX_COLS)?;
            if *before > MAX_COLS {
                return Err(Error::InvalidOperation(format!(
                    "column move destination {} is out of range",
                    u64::from(*before) + 1
                )));
            }
        }
        Op::RestoreArrayFormula {
            sheet,
            anchor,
            spill,
        } => {
            require_sheet(model, *sheet)?;
            validate_range(*spill)?;
            validate_cell_ref(*anchor)?;
            if !spill.contains(*anchor) {
                return Err(Error::InvalidOperation(format!(
                    "array formula anchor {anchor:?} is outside its restored range"
                )));
            }
        }
        Op::ClipArrayFormula {
            sheet,
            anchor,
            spill,
        } => {
            require_sheet(model, *sheet)?;
            validate_range(*spill)?;
            validate_cell_ref(*anchor)?;
            if !spill.contains(*anchor) {
                return Err(Error::InvalidOperation(format!(
                    "array formula anchor {anchor:?} is outside its clipped range"
                )));
            }
        }
        Op::SetColWidth { sheet, col, width } => {
            require_sheet(model, *sheet)?;
            if *col >= MAX_COLS {
                return Err(Error::InvalidOperation(format!(
                    "column {} is out of range",
                    u64::from(*col) + 1
                )));
            }
            if width
                .is_some_and(|width| !width.is_finite() || !(0.0..=MAX_COL_WIDTH).contains(&width))
            {
                return Err(Error::InvalidOperation(format!(
                    "column width must be between 0 and {MAX_COL_WIDTH}"
                )));
            }
        }
        Op::SetColVisibility { sheet, col, .. } => {
            require_sheet(model, *sheet)?;
            if *col >= MAX_COLS {
                return Err(Error::InvalidOperation(format!(
                    "column {} is out of range",
                    u64::from(*col) + 1
                )));
            }
        }
        // a visibility range is refused the way an insert or delete of the
        // same span is: a zero count or a span past the sheet edge is not a
        // range the sheet can hold
        Op::SetColsVisibility {
            sheet, col, count, ..
        } => {
            require_sheet(model, *sheet)?;
            validate_axis("column", *col, *count, MAX_COLS)?;
        }
        Op::SetRowsVisibility {
            sheet, row, count, ..
        } => {
            require_sheet(model, *sheet)?;
            validate_axis("row", *row, *count, MAX_ROWS)?;
        }
        Op::RestoreColDimension {
            sheet,
            col,
            width,
            hidden_width,
        } => {
            require_sheet(model, *sheet)?;
            if *col >= MAX_COLS
                || width.is_some_and(|value| {
                    !value.is_finite() || !(0.0..=MAX_COL_WIDTH).contains(&value)
                })
                || hidden_width.is_some_and(|value| {
                    !value.is_finite() || !(0.0..=MAX_COL_WIDTH).contains(&value) || value == 0.0
                })
                || hidden_width.is_some() && *width != Some(0.0)
            {
                return Err(Error::InvalidOperation(
                    "invalid column dimension restore".to_string(),
                ));
            }
        }
        Op::SetRowHeight { sheet, row, height } => {
            require_sheet(model, *sheet)?;
            if *row >= MAX_ROWS {
                return Err(Error::InvalidOperation(format!(
                    "row {} is out of range",
                    u64::from(*row) + 1
                )));
            }
            if height.is_some_and(|height| {
                !height.is_finite() || !(0.0..=MAX_ROW_HEIGHT).contains(&height)
            }) {
                return Err(Error::InvalidOperation(format!(
                    "row height must be between 0 and {MAX_ROW_HEIGHT}"
                )));
            }
        }
        Op::SetRowVisibility { sheet, row, .. } => {
            require_sheet(model, *sheet)?;
            if *row >= MAX_ROWS {
                return Err(Error::InvalidOperation(format!(
                    "row {} is out of range",
                    u64::from(*row) + 1
                )));
            }
        }
        Op::RestoreRowDimension {
            sheet,
            row,
            height,
            hidden_height,
        } => {
            require_sheet(model, *sheet)?;
            if *row >= MAX_ROWS
                || height.is_some_and(|value| {
                    !value.is_finite() || !(0.0..=MAX_ROW_HEIGHT).contains(&value)
                })
                || hidden_height.is_some_and(|value| {
                    !value.is_finite() || !(0.0..=MAX_ROW_HEIGHT).contains(&value) || value == 0.0
                })
                || hidden_height.is_some() && *height != Some(0.0)
            {
                return Err(Error::InvalidOperation(
                    "invalid row dimension restore".to_string(),
                ));
            }
        }
        Op::SetAutoFilter { sheet, range } => {
            require_sheet(model, *sheet)?;
            if let Some(range) = range {
                validate_cell_ref(range.start)?;
                validate_cell_ref(range.end)?;
            }
        }
        Op::SetFreezePane { sheet, pane } => {
            require_sheet(model, *sheet)?;
            if pane.is_some_and(|pane| {
                pane.rows > MAX_ROWS
                    || pane.cols > MAX_COLS
                    || pane.top_left.row >= MAX_ROWS
                    || pane.top_left.col >= MAX_COLS
            }) {
                return Err(Error::InvalidOperation(
                    "freeze pane is out of range".to_string(),
                ));
            }
        }
        Op::SetHyperlinks { sheet, hyperlinks } => {
            require_sheet(model, *sheet)?;
            validate_hyperlinks(hyperlinks)?;
        }
        Op::SetHyperlink { sheet, hyperlink } => {
            validate_hyperlink_edit_baseline(&require_sheet(model, *sheet)?.hyperlinks)
                .map_err(Error::InvalidOperation)?;
            validate_hyperlinks(std::slice::from_ref(hyperlink))?;
            if [
                &hyperlink.external_target,
                &hyperlink.location,
                &hyperlink.tooltip,
                &hyperlink.display,
            ]
            .into_iter()
            .flatten()
            .any(String::is_empty)
            {
                return Err(Error::InvalidOperation(
                    "hyperlink field must not be empty".to_string(),
                ));
            }
        }
        Op::RemoveHyperlink { sheet, range } => {
            validate_hyperlink_edit_baseline(&require_sheet(model, *sheet)?.hyperlinks)
                .map_err(Error::InvalidOperation)?;
            validate_range(*range)?;
        }
        Op::AddConditionalFormat { sheet, range, .. } => {
            require_sheet(model, *sheet)?;
            validate_range(*range)?;
        }
        Op::RemoveConditionalFormat { sheet, id } => {
            require_sheet(model, *sheet)?;
            if id.is_empty() {
                return Err(Error::InvalidOperation(
                    "conditional format id must not be empty".to_string(),
                ));
            }
        }
        Op::SetChartAnchor {
            sheet,
            frame,
            part,
            from,
            to,
        } => {
            let sheet_ref = require_sheet(model, *sheet)?;
            let chart = sheet_ref
                .charts
                .iter()
                .find(|chart| chart.frame_id() == *frame)
                .ok_or_else(|| chart_frame_not_found(frame))?;
            if !chart.is_recorded_frame(part, *from) {
                return Err(Error::ChartFrameShifted {
                    frame: frame.clone(),
                });
            }
            validate_anchor_change(*from, *to, frame)?;
            // a peer judges this anchor on its own terms, so this replica has
            // to as well: anything it accepts that they refuse would be
            // published and dropped, taking the rest of the session with it.
            validate_intrinsic_anchor(*to)?;
            resolve_chart_anchor(*to, &GridGeometry::new(sheet_ref, &model.styles), 0, 0)
                .map_err(|error| Error::InvalidOperation(error.to_string()))?;
        }
        Op::MergeCells { sheet, range } | Op::UnmergeCells { sheet, range } => {
            require_sheet(model, *sheet)?;
            validate_range(*range)?;
            if matches!(op, Op::MergeCells { .. })
                && range.start.row == range.end.row
                && range.start.col == range.end.col
            {
                return Err(Error::InvalidOperation(
                    "merged range must contain at least two cells".to_string(),
                ));
            }
        }
        Op::PatchRangeStyle { sheet, range, .. }
        | Op::SetRangeNumberFormat { sheet, range, .. }
        | Op::ApplyRangeFormat { sheet, range, .. } => {
            require_sheet(model, *sheet)?;
            validate_range(*range)?;
            validate_range_size(*range)?;
        }
        Op::AddSheet { index, .. } => {
            if *index > model.sheets.len() {
                return Err(Error::InvalidOperation(format!(
                    "sheet index {index} out of range"
                )));
            }
        }
        Op::RemoveSheet { index } => {
            if *index >= model.sheets.len() {
                return Err(Error::InvalidOperation(format!(
                    "sheet index {index} out of range"
                )));
            }
        }
        Op::MoveSheet { from, to } => {
            require_sheet(model, SheetId(*from as u32))?;
            require_sheet(model, SheetId(*to as u32))?;
        }
        Op::RenameSheet { sheet, .. } => {
            require_sheet(model, *sheet)?;
        }
        Op::SetDefinedName { .. } | Op::DeleteDefinedName { .. } => {}
        Op::RestoreSheet { .. }
        | Op::SetDefinedNames { .. }
        | Op::SetTables { .. }
        | Op::RestoreTableColumn { .. }
        | Op::SetCharts { .. }
        | Op::SetConditionalFormats { .. }
        | Op::RestoreAutoFilter { .. }
        | Op::RestoreColStyles { .. }
        | Op::RestoreRowStyles { .. } => {
            return Err(Error::InvalidOperation(
                "restore sheet operations are internal".to_string(),
            ));
        }
    }
    Ok(())
}

fn validate_insert_capacity(model: &WorkbookModel, op: &Op) -> Result<()> {
    match *op {
        Op::InsertRows {
            sheet, at, count, ..
        } => {
            let sheet = require_sheet(model, sheet)?;
            let cutoff = MAX_ROWS - count;
            let loses_cells = sheet
                .iter_cells()
                .any(|(cell, _)| cell.row >= at && cell.row >= cutoff);
            let loses_merges = sheet
                .merges
                .iter()
                .any(|range| range.end.row >= at && range.end.row >= cutoff);
            let loses_hyperlinks = sheet
                .hyperlinks
                .iter()
                .any(|link| link.range.end.row >= at && link.range.end.row >= cutoff);
            if loses_cells || loses_merges || loses_hyperlinks {
                return Err(Error::InvalidOperation(
                    "row insertion would discard content at the sheet boundary".to_string(),
                ));
            }
            refuse_off_grid_chart_anchors(sheet, op, "row")?;
        }
        Op::InsertCols {
            sheet, at, count, ..
        } => {
            let sheet = require_sheet(model, sheet)?;
            let cutoff = MAX_COLS - count;
            let loses_cells = sheet
                .iter_cells()
                .any(|(cell, _)| cell.col >= at && cell.col >= cutoff);
            let loses_merges = sheet
                .merges
                .iter()
                .any(|range| range.end.col >= at && range.end.col >= cutoff);
            let loses_hyperlinks = sheet
                .hyperlinks
                .iter()
                .any(|link| link.range.end.col >= at && link.range.end.col >= cutoff);
            if loses_cells || loses_merges || loses_hyperlinks {
                return Err(Error::InvalidOperation(
                    "column insertion would discard content at the sheet boundary".to_string(),
                ));
            }
            refuse_off_grid_chart_anchors(sheet, op, "column")?;
        }
        _ => {}
    }
    Ok(())
}

/// An insertion that would push a marker a chart must move off the grid is
/// refused: clamping it would resize an object whose `editAs` forbids resizing.
fn refuse_off_grid_chart_anchors(sheet: &Sheet, op: &Op, axis: &str) -> Result<()> {
    if sheet
        .charts
        .iter()
        .all(|chart| insertion_keeps_chart_anchor_on_grid(chart.anchor, op))
    {
        return Ok(());
    }
    Err(Error::InvalidOperation(format!(
        "{axis} insertion would push a chart anchor past the sheet boundary"
    )))
}

fn require_sheet(model: &WorkbookModel, sheet: SheetId) -> Result<&Sheet> {
    model.sheet(sheet).ok_or(Error::SheetOutOfRange(sheet))
}

fn validate_sheet_name(name: &str) -> Result<()> {
    let invalid = name.is_empty()
        || name.chars().count() > 31
        || name.starts_with('\'')
        || name.ends_with('\'')
        || name
            .chars()
            .any(|character| matches!(character, ':' | '\\' | '/' | '?' | '*' | '[' | ']'));
    if invalid {
        return Err(Error::InvalidOperation(format!(
            "invalid sheet name: {name:?}"
        )));
    }
    Ok(())
}

fn validate_cell_ref(cell: CellRef) -> Result<()> {
    if cell.row >= MAX_ROWS || cell.col >= MAX_COLS {
        return Err(Error::CellOutOfRange(cell));
    }
    Ok(())
}

fn validate_range(range: CellRange) -> Result<()> {
    validate_cell_ref(range.start)?;
    validate_cell_ref(range.end)?;
    if range.start.row > range.end.row || range.start.col > range.end.col {
        return Err(Error::InvalidOperation(
            "range start must be above and left of range end".to_string(),
        ));
    }
    Ok(())
}

/// Row-major cells of a validated range.
fn cells_in(range: CellRange) -> impl Iterator<Item = CellRef> {
    (range.start.row..=range.end.row).flat_map(move |row| {
        (range.start.col..=range.end.col).map(move |col| CellRef::new(row, col))
    })
}

/// A chart part is only ever preserved from the package it was read with;
/// this crate cannot create one. A chart-bearing model with no source package
/// would save as a workbook that lost every chart, so it is refused instead.
fn validate_chart_source(model: &WorkbookModel, has_source_package: bool) -> Result<()> {
    if has_source_package || model.sheets.iter().all(|sheet| sheet.charts.is_empty()) {
        return Ok(());
    }
    Err(Error::InvalidOperation(
        "charts can only be preserved from a source package, and this workbook has none"
            .to_string(),
    ))
}

fn validate_charts(charts: &[SheetChart]) -> Result<()> {
    if charts.len() > MAX_CHARTS_PER_SHEET {
        return Err(Error::InvalidOperation(
            "sheet contains too many charts".to_string(),
        ));
    }
    let mut identities = HashSet::with_capacity(charts.len());
    for chart in charts {
        if chart.part.is_empty() || chart.drawing.is_empty() {
            return Err(Error::InvalidOperation(
                "chart must name its part and drawing".to_string(),
            ));
        }
        if chart.part.len() > MAX_CHART_FIELD_BYTES
            || chart.drawing.len() > MAX_CHART_FIELD_BYTES
            || chart.refs.len() > MAX_CHART_REFS_PER_CHART
        {
            return Err(Error::InvalidOperation(
                "chart exceeds the supported size".to_string(),
            ));
        }
        for path in [&chart.part, &chart.drawing] {
            if !is_package_part_path(path) {
                return Err(Error::InvalidOperation(format!(
                    "chart names {path}, which is not a package part path"
                )));
            }
        }
        if chart.anchor_index >= MAX_CHART_ANCHORS_PER_DRAWING {
            return Err(Error::InvalidOperation(
                "chart anchor index is out of range".to_string(),
            ));
        }
        if !identities.insert((&chart.drawing, chart.anchor_index)) {
            return Err(Error::InvalidOperation(
                "two charts claim the same drawing anchor".to_string(),
            ));
        }
        if let Some(xml) = &chart.raw_xml
            && xml.len() > crate::xlsx_parse::MAX_TREE_BYTES
        {
            return Err(Error::InvalidOperation(
                "chart XML exceeds the supported size".into(),
            ));
        }
        validate_chart_anchor(chart.anchor)?;
        for reference in &chart.refs {
            if reference.formula.len() > MAX_CHART_FIELD_BYTES {
                return Err(Error::InvalidOperation(
                    "chart reference exceeds the supported length".to_string(),
                ));
            }
        }
    }
    Ok(())
}

fn chart_frame_not_found(frame: &str) -> Error {
    Error::InvalidOperation(format!("no chart frame on this sheet is named {frame}"))
}

/// Exactly what a save can express when a chart's anchor changes, so an op is
/// refused here rather than written back with part of it dropped. A save writes
/// a grid-anchored marker whole, cell and offset alike, so both corners of a
/// two-cell anchor are free: it may be moved and resized. A one-cell anchor's
/// size lives in `xdr:ext`, which is never patched, so only its corner moves.
/// An absolute anchor carries its position in attributes the writer cannot
/// rewrite, and no anchor may change kind, which would rename the element.
fn validate_anchor_change(authored: ChartAnchor, moved: ChartAnchor, frame: &str) -> Result<()> {
    match (authored, moved) {
        (
            ChartAnchor::TwoCell { edit_as, .. },
            ChartAnchor::TwoCell {
                edit_as: moved_edit_as,
                ..
            },
        ) if edit_as == moved_edit_as => Ok(()),
        (
            ChartAnchor::OneCell { extent, .. },
            ChartAnchor::OneCell {
                extent: moved_extent,
                ..
            },
        ) if extent == moved_extent => Ok(()),
        (ChartAnchor::Absolute { .. }, _) | (_, ChartAnchor::Absolute { .. }) => {
            Err(Error::InvalidOperation(format!(
                "chart {frame} is pinned to the sheet and cannot be moved"
            )))
        }
        (ChartAnchor::TwoCell { .. }, ChartAnchor::TwoCell { .. }) => Err(Error::InvalidOperation(
            format!("chart {frame} cannot change how it follows a grid edit"),
        )),
        (ChartAnchor::OneCell { .. }, ChartAnchor::OneCell { .. }) => Err(Error::InvalidOperation(
            format!("chart {frame} cannot be resized: a one-cell extent is not written back"),
        )),
        _ => Err(Error::InvalidOperation(format!(
            "chart {frame} cannot change its anchor kind"
        ))),
    }
}

/// Both corners of an anchor must land on the grid; an off-grid one would be
/// written back as an address no consumer can read.
fn validate_chart_anchor(anchor: ChartAnchor) -> Result<()> {
    let cells = match anchor {
        ChartAnchor::TwoCell { from, to, .. } => vec![from, to],
        ChartAnchor::OneCell { from, .. } => vec![from],
        ChartAnchor::Absolute { .. } => Vec::new(),
    };
    for cell in cells {
        if cell.row >= MAX_ROWS || cell.col >= MAX_COLS {
            return Err(Error::InvalidOperation(
                "chart anchor is off the sheet grid".to_string(),
            ));
        }
    }
    Ok(())
}

/// Beyond any sheet: an offset this large is not a position, it is a number
/// that got somewhere it should not have. Bounding it keeps the pixel
/// arithmetic downstream finite.
const MAX_ANCHOR_OFFSET_EMU: i64 = 1 << 40;

/// What an anchor must satisfy on its own, whatever grid it sits over. These
/// are the properties a peer cannot make true or false by resizing a column,
/// so they are the only ones a merge may be decided on — and they are what the
/// drawing writer needs, since it writes grid markers rather than pixels.
fn validate_intrinsic_anchor(anchor: ChartAnchor) -> Result<()> {
    let offset = |value: i64| {
        (0..=MAX_ANCHOR_OFFSET_EMU)
            .contains(&value)
            .then_some(())
            .ok_or_else(|| Error::InvalidOperation("anchor offset is out of range".to_string()))
    };
    let extent = |value: i64| {
        (1..=MAX_ANCHOR_OFFSET_EMU)
            .contains(&value)
            .then_some(())
            .ok_or_else(|| Error::InvalidOperation("anchor extent is not positive".to_string()))
    };
    match anchor {
        ChartAnchor::TwoCell { from, to, .. } => {
            for cell in [from, to] {
                offset(cell.col_off)?;
                offset(cell.row_off)?;
            }
            if (to.col, to.col_off) <= (from.col, from.col_off)
                || (to.row, to.row_off) <= (from.row, from.row_off)
            {
                return Err(Error::InvalidOperation(
                    "anchor corners are inverted or coincident".to_string(),
                ));
            }
        }
        ChartAnchor::OneCell { from, extent: size } => {
            offset(from.col_off)?;
            offset(from.row_off)?;
            extent(size.cx)?;
            extent(size.cy)?;
        }
        ChartAnchor::Absolute { pos, extent: size } => {
            offset(pos.x)?;
            offset(pos.y)?;
            extent(size.cx)?;
            extent(size.cy)?;
        }
    }
    Ok(())
}

/// A relative, traversal-free package path, so a peer cannot name a part
/// outside the package or one whose name the writer cannot round-trip.
fn is_package_part_path(path: &str) -> bool {
    !path.starts_with('/')
        && !path.contains('\\')
        && path
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
        && path.chars().all(|character| {
            !character.is_control() && character != '"' && character != '<' && character != '>'
        })
}

fn validate_hyperlinks(hyperlinks: &[Hyperlink]) -> Result<()> {
    if hyperlinks.len() > MAX_HYPERLINKS_PER_SHEET {
        return Err(Error::InvalidOperation(
            "sheet contains too many hyperlinks".to_string(),
        ));
    }
    for hyperlink in hyperlinks {
        validate_range(hyperlink.range)?;
        if hyperlink
            .external_target
            .as_deref()
            .is_none_or(|value| value.is_empty())
            && hyperlink
                .location
                .as_deref()
                .is_none_or(|value| value.is_empty())
        {
            return Err(Error::InvalidOperation(
                "hyperlink must have a destination".to_string(),
            ));
        }
        for value in [
            &hyperlink.external_target,
            &hyperlink.location,
            &hyperlink.tooltip,
            &hyperlink.display,
        ]
        .into_iter()
        .flatten()
        {
            if value.len() > MAX_HYPERLINK_FIELD_BYTES {
                return Err(Error::InvalidOperation(
                    "hyperlink field exceeds its length limit".to_string(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_range_size(range: CellRange) -> Result<()> {
    let rows = u64::from(range.end.row - range.start.row + 1);
    let cols = u64::from(range.end.col - range.start.col + 1);
    if rows * cols > MAX_RANGE_CELLS {
        return Err(Error::RangeTooLarge {
            rows,
            cols,
            max: MAX_RANGE_CELLS,
        });
    }
    Ok(())
}

/// Whether a formula's text reaches the workbook as new entry, written in a
/// form a file can store ([`entered_formula`]), or carried from content it
/// already holds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FormulaEntry {
    Introduced,
    Carried,
}

/// `formula` as entered into `at`: the formula the cell already holds in
/// `model` stays as it is, and new text goes through
/// [`formula_entry::storable_formula`]. Callers pass text already normalized
/// against the stored formula ([`committed_formula`]), so a re-commit as
/// displayed counts as the stored formula.
pub(crate) fn entered_formula(
    model: &WorkbookModel,
    sheet: SheetId,
    at: CellRef,
    formula: Option<String>,
) -> Result<Option<String>> {
    if formula.is_some() && crate::xlsx_ops::table_header_at(&model.tables, sheet, at).is_some() {
        return Err(crate::xlsx_ops::OpError::TableHeaderUnsupported(
            "formulas are not supported in Excel table headers".into(),
        )
        .into());
    }
    match formula {
        Some(formula) if stored_formula(model, sheet, at) != Some(formula.as_str()) => {
            formula_entry::storable_formula(formula).map(Some)
        }
        formula => Ok(formula),
    }
}

fn validate_cell_state(state: &CellState) -> Result<()> {
    validate_cell_input_state(state, false)
}

fn validate_cell_input_state(state: &CellState, table_header: bool) -> Result<()> {
    if matches!(state.value, CellValue::Number { value } if !value.is_finite()) {
        return Err(Error::InvalidOperation(
            "cell number must be finite".to_string(),
        ));
    }
    if !table_header
        && let CellValue::Text { value } = &state.value
        && value.chars().count() > crate::xlsx_calc::eval::MAX_CELL_TEXT_CHARS
    {
        return Err(Error::InvalidOperation(
            "cell text exceeds Excel's length limit".to_string(),
        ));
    }
    if state
        .formula
        .as_ref()
        .is_some_and(|formula| formula.len() > crate::xlsx_calc::lexer::MAX_FORMULA_BYTES)
    {
        return Err(Error::InvalidOperation(
            "formula exceeds the length limit".to_string(),
        ));
    }
    Ok(())
}

/// The style a write leaves on `cell`: its own, or for a missing cell its row's or column's
/// default. A clear leaves a missing cell missing and pins an unstyled cell to the default
/// style where a row or column default would otherwise take over.
fn written_cell_style(
    workbook: &WorkbookModel,
    sheet: SheetId,
    cell: CellRef,
    clears: bool,
) -> Option<u32> {
    let sheet = workbook.sheet(sheet);
    let inherited = sheet.and_then(|sheet| sheet.inherited_style(cell));
    match sheet.and_then(|sheet| sheet.cell(cell)) {
        None if clears => None,
        None => inherited,
        Some(existing) if clears && existing.style.is_none() => inherited
            .is_some_and(|inherited| inherited != 0)
            .then_some(0),
        Some(existing) => existing.style,
    }
}

fn edit_cell_state(
    workbook: &WorkbookModel,
    names: &DefinedFunctionNames,
    sheet: SheetId,
    cell: CellRef,
    input: &str,
    now_serial: Option<f64>,
) -> (CellState, Option<Op>) {
    if crate::xlsx_ops::table_header_at(&workbook.tables, sheet, cell).is_some() {
        let style = written_cell_style(workbook, sheet, cell, false);
        let state = match input.strip_prefix('=') {
            Some(formula) => CellState {
                formula: Some(formula.to_owned()),
                style,
                ..CellState::default()
            },
            None => CellState {
                value: CellValue::Text {
                    value: input.strip_prefix('\'').unwrap_or(input).to_owned(),
                },
                formula: None,
                style,
            },
        };
        return (state, None);
    }
    let style = workbook
        .sheet(sheet)
        .and_then(|sheet| sheet.effective_style(cell));
    let number_format = workbook
        .styles
        .resolved_format(Some(style.unwrap_or(0)))
        .number_format;
    let (parsed, inferred) =
        crate::xlsx_ops::parse_input_with_context(input, number_format, workbook.date_system, now_serial);
    let kept = match &parsed {
        crate::xlsx_ops::ParsedInput::Formula(text) => kept_formula(workbook, sheet, cell, text),
        _ => None,
    };
    let mut state = match kept {
        Some(stored) => CellState {
            formula: Some(stored.to_owned()),
            ..CellState::default()
        },
        None => match parsed {
            crate::xlsx_ops::ParsedInput::Formula(text) => {
                if crate::xlsx_ops::is_formula_source(&text)
                    || crate::xlsx_calc::parser::parse_formula_for_cell(&text, workbook, sheet).is_ok()
                {
                    CellState {
                        formula: Some(text),
                        ..CellState::default()
                    }
                } else {
                    CellState {
                        value: CellValue::Text {
                            value: input.to_owned(),
                        },
                        ..CellState::default()
                    }
                }
            }
            parsed => crate::xlsx_ops::cell_state_from_parsed(input, parsed),
        },
    };
    state.formula = state.formula.map(|typed| {
        committed_formula(
            typed,
            stored_formula(workbook, sheet, cell),
            names.visible_from(Some(sheet)),
        )
    });
    state.style = written_cell_style(workbook, sheet, cell, input.is_empty());
    let format = inferred.map(|id| {
        let mut format = workbook.styles.cell_format(Some(style.unwrap_or(0)));
        format.number_format = NumberFormat::Builtin { id };
        Op::ApplyRangeFormat {
            sheet,
            range: CellRange::new(cell, cell),
            format: CapturedFormat {
                rows: 1,
                columns: 1,
                source_formats: vec![crate::xlsx_ops::PreservedCellFormat {
                    format: format.clone(),
                    source_xf: None,
                    derived_from: Some(style.unwrap_or(0)),
                }],
                formats: vec![format],
                kept: Vec::new(),
                source_styles: Vec::new(),
            },
        }
    });
    (state, format)
}

fn stored_formula(workbook: &WorkbookModel, sheet: SheetId, cell: CellRef) -> Option<&str> {
    workbook.sheet(sheet)?.cell(cell)?.formula.as_deref()
}

/// `typed`, or `stored` when `typed` saves as exactly that text with the
/// defined `names` in its scope, so committing shown formula text unchanged
/// leaves the stored text as it was.
fn committed_formula(typed: String, stored: Option<&str>, names: FormulaNames<'_>) -> String {
    match stored {
        Some(stored) if typed != stored && saves_as(&typed, stored, names) => stored.to_owned(),
        _ => typed,
    }
}

/// An op that re-commits a cell formula or defined name in a form that saves
/// as exactly the stored text keeps the stored text.
fn keep_stored_formula(
    batch: &mut crate::xlsx_ops::InPlaceBatch<'_>,
    names: &DefinedFunctionNames,
    op: &mut Op,
) {
    match op {
        Op::SetCell { sheet, at, cell } => {
            cell.formula = cell.formula.take().map(|typed| {
                committed_formula(
                    typed,
                    stored_formula(batch.workbook(), *sheet, *at),
                    names.visible_from(Some(*sheet)),
                )
            });
        }
        Op::SetDefinedName {
            name,
            refers_to,
            scope,
            ..
        } => {
            let stored = batch
                .defined_name(name, *scope)
                .map(|defined| defined.formula.as_str());
            *refers_to = committed_formula(
                std::mem::take(refers_to),
                stored,
                names.visible_from(*scope),
            );
        }
        _ => {}
    }
}

/// The formula `cell` stores when `typed` is that text, or that text without the leading `=`
/// some producers store; re-committing keeps it even when the engine cannot parse it.
fn kept_formula<'a>(
    workbook: &'a WorkbookModel,
    sheet: SheetId,
    cell: CellRef,
    typed: &str,
) -> Option<&'a str> {
    stored_formula(workbook, sheet, cell)
        .filter(|stored| *stored == typed || stored.strip_prefix('=') == Some(typed))
}

fn current_cell_state(workbook: &WorkbookModel, sheet: SheetId, cell: CellRef) -> CellState {
    workbook
        .sheet(sheet)
        .and_then(|sheet| sheet.cell(cell))
        .map(CellState::from)
        .unwrap_or_default()
}

fn cell_states_semantically_equal(left: &CellState, right: &CellState) -> bool {
    match (&left.formula, &right.formula) {
        (Some(left_formula), Some(right_formula)) => {
            left_formula == right_formula && left.style == right.style
        }
        _ => left == right,
    }
}

fn shared_table_header_edit() -> Error {
    crate::xlsx_ops::OpError::TableHeaderUnsupported(
        "table header edits are not supported in a shared session".into(),
    )
    .into()
}

#[cfg(any())]
thread_local! {
    static CELL_WRITE_CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn cell_write_is_unchanged(
    model: &WorkbookModel,
    sheet: SheetId,
    at: CellRef,
    cell: &CellState,
) -> Result<bool> {
    #[cfg(any())]
    CELL_WRITE_CHECKS.set(CELL_WRITE_CHECKS.get() + 1);
    let old = current_cell_state(model, sheet, at);
    if let Some((table, column, name)) = crate::xlsx_ops::normalize_table_header(model, sheet, at, cell)? {
        if model.tables[table].columns[column] != name {
            return Ok(false);
        }
        let cell = CellState {
            value: CellValue::Text { value: name },
            formula: None,
            style: cell.style,
        };
        return Ok(cell_states_semantically_equal(&old, &cell));
    }
    Ok(cell_states_semantically_equal(&old, cell))
}

fn models_semantically_equal(left: &WorkbookModel, right: &WorkbookModel) -> bool {
    if left.date_system != right.date_system
        || left.shared_strings != right.shared_strings
        || left.styles != right.styles
        || left.defined_names != right.defined_names
        || left.tables != right.tables
        || left.sheets.len() != right.sheets.len()
    {
        return false;
    }
    left.sheets.iter().zip(&right.sheets).all(|(left, right)| {
        if left.name != right.name
            || left.merges != right.merges
            || left.col_widths != right.col_widths
            || left.row_heights != right.row_heights
            || left.hidden_col_widths != right.hidden_col_widths
            || left.hidden_row_heights != right.hidden_row_heights
        {
            return false;
        }
        let mut left_cells = left.iter_cells();
        let mut right_cells = right.iter_cells();
        loop {
            match (left_cells.next(), right_cells.next()) {
                (Some((left_at, left_cell)), Some((right_at, right_cell))) => {
                    if left_at != right_at
                        || !cell_states_semantically_equal(
                            &CellState::from(left_cell),
                            &CellState::from(right_cell),
                        )
                    {
                        return false;
                    }
                }
                (None, None) => return true,
                _ => return false,
            }
        }
    })
}

fn display_text_at(workbook: &WorkbookModel, sheet: SheetId, cell: CellRef) -> Result<String> {
    let sheet_ref = workbook.sheet(sheet).ok_or(Error::SheetOutOfRange(sheet))?;
    Ok(match sheet_ref.cell(cell) {
        Some(cell) => display_text(&workbook.styles, workbook.date_system, cell),
        None => String::new(),
    })
}

fn proposal_ghosts(
    committed: &WorkbookModel,
    preview: &WorkbookModel,
    edits: &[ProposedEdit],
) -> Result<Vec<ProposalGhost>> {
    let direct: BTreeSet<_> = edits
        .iter()
        .map(|edit| (edit.sheet, edit.row, edit.col))
        .collect();
    let mut ghosts = edits
        .iter()
        .map(|edit| ProposalGhost {
            sheet: edit.sheet,
            row: edit.row,
            col: edit.col,
            old_text: edit.old_text.clone(),
            new_text: edit.new_text.clone(),
            alignment_value: proposal_alignment_value(
                committed,
                preview,
                SheetId(edit.sheet),
                CellRef::new(edit.row, edit.col),
            ),
        })
        .collect::<Vec<_>>();

    for address in changed_cells_between(committed, preview) {
        let key = (address.sheet.0, address.cell.row, address.cell.col);
        if direct.contains(&key) {
            continue;
        }
        let committed_formula = committed
            .sheet(address.sheet)
            .and_then(|sheet| sheet.cell(address.cell))
            .is_some_and(|cell| cell.formula.is_some());
        let preview_formula = preview
            .sheet(address.sheet)
            .and_then(|sheet| sheet.cell(address.cell))
            .is_some_and(|cell| cell.formula.is_some());
        if !committed_formula || !preview_formula {
            continue;
        }
        let old_text = display_text_at(committed, address.sheet, address.cell)?;
        let new_text = display_text_at(preview, address.sheet, address.cell)?;
        if old_text == new_text {
            continue;
        }
        ghosts.push(ProposalGhost {
            sheet: address.sheet.0,
            row: address.cell.row,
            col: address.cell.col,
            old_text,
            new_text,
            alignment_value: proposal_alignment_value(
                committed,
                preview,
                address.sheet,
                address.cell,
            ),
        });
    }
    ghosts.sort_by_key(|ghost| (ghost.sheet, ghost.row, ghost.col));
    Ok(ghosts)
}

fn proposal_alignment_value(
    committed: &WorkbookModel,
    preview: &WorkbookModel,
    sheet: SheetId,
    cell: CellRef,
) -> CellValue {
    let new_value = preview
        .sheet(sheet)
        .and_then(|sheet| sheet.cell(cell))
        .map(|cell| cell.value.clone())
        .unwrap_or_default();
    if !matches!(new_value, CellValue::Empty) {
        return new_value;
    }
    committed
        .sheet(sheet)
        .and_then(|sheet| sheet.cell(cell))
        .map(|cell| cell.value.clone())
        .unwrap_or_default()
}

const LEAP_YEAR_SERIAL: f64 = 45_292.0;

/// The input a cell shows for editing, and whether it is a formula.
fn shown_input(
    model: &WorkbookModel,
    sheet: SheetId,
    cell: CellRef,
    names: FormulaNames<'_>,
) -> (String, bool) {
    match model.sheet(sheet).and_then(|sheet| sheet.cell(cell)) {
        Some(stored) => match &stored.formula {
            Some(formula) => (format!("={}", display_formula(formula, names)), true),
            None => (value_to_input(model, sheet, cell, &stored.value), false),
        },
        None => (String::new(), false),
    }
}

fn value_to_input(
    workbook: &WorkbookModel,
    sheet: SheetId,
    cell: CellRef,
    value: &CellValue,
) -> String {
    match value {
        CellValue::Empty => String::new(),
        CellValue::Number { value } => value.to_string(),
        CellValue::Bool { value } => if *value { "TRUE" } else { "FALSE" }.to_string(),
        CellValue::Text { value } => {
            let style = workbook
                .sheet(sheet)
                .and_then(|sheet| sheet.effective_style(cell));
            let format = workbook
                .styles
                .resolved_format(Some(style.unwrap_or(0)))
                .number_format;
            let stays_text = [format, crate::xlsx_model::FormatCode::Builtin(0)]
                .into_iter()
                .all(|format| {
                    [None, Some(LEAP_YEAR_SERIAL)].into_iter().all(|now| {
                        matches!(
                            crate::xlsx_ops::parse_input_with_context(value, format.clone(), workbook.date_system, now).0,
                            crate::xlsx_ops::ParsedInput::Text(text) if text == *value
                        )
                    })
                });
            if stays_text {
                value.clone()
            } else {
                format!("'{value}")
            }
        }
        CellValue::Error { value } => value.as_str().to_string(),
    }
}

/// The formula bar's text for `stored`, split into the `'` that keeps text typed as text and the rest.
fn entered_text(
    workbook: &WorkbookModel,
    sheet: SheetId,
    cell: CellRef,
    stored: &crate::xlsx_model::Cell,
    names: FormulaNames<'_>,
) -> (&'static str, String) {
    if let Some(formula) = &stored.formula {
        return ("", format!("={}", display_formula(formula, names)));
    }
    let input = value_to_input(workbook, sheet, cell, &stored.value);
    match input.strip_prefix('\'') {
        Some(text) if matches!(stored.value, CellValue::Text { .. }) => ("'", text.to_owned()),
        _ => ("", input),
    }
}

/// Whether `input` typed into `cell` reads as a formula the engine cannot parse.
fn typed_formula_fails(
    workbook: &WorkbookModel,
    sheet: SheetId,
    cell: CellRef,
    input: &str,
) -> bool {
    let style = workbook
        .sheet(sheet)
        .and_then(|sheet| sheet.effective_style(cell));
    let number_format = workbook
        .styles
        .resolved_format(Some(style.unwrap_or(0)))
        .number_format;
    matches!(
        crate::xlsx_ops::parse_input_with_context(input, number_format, workbook.date_system, None).0,
        crate::xlsx_ops::ParsedInput::Formula(source)
            if !crate::xlsx_ops::is_formula_source(&source)
                && crate::xlsx_calc::parser::parse_formula_for_cell(&source, workbook, sheet).is_err()
    )
}

/// The largest unscaled extent within `extent` whose scaled, rounded-up pixel size stays within `cap`.
fn capped_extent(extent: f32, cap: Option<u32>, scale: f32) -> f32 {
    let Some(cap) = cap else {
        return extent;
    };
    let mut limit = cap as f32 / scale;
    while limit > 0.0 && (limit * scale).ceil() > cap as f32 {
        limit = limit.next_down();
    }
    extent.min(limit)
}

fn validate_viewport(viewport: &Viewport) -> Result<()> {
    if !viewport.x.is_finite()
        || !viewport.y.is_finite()
        || !viewport.width.is_finite()
        || !viewport.height.is_finite()
        || viewport.width <= 0.0
        || viewport.height <= 0.0
        || !(viewport.x + viewport.width).is_finite()
        || !(viewport.y + viewport.height).is_finite()
    {
        return Err(Error::InvalidViewport);
    }
    Ok(())
}

impl Workbook {
    /// The conditional-format effects on the `rows` by `cols` cells of
    /// `sheet`, and how many of them `budget` left undecided. A cell with rich
    /// text runs takes only the fill.
    fn conditional_effects(
        &self,
        sheet: SheetId,
        rows: &[std::ops::Range<u32>],
        cols: &[std::ops::Range<u32>],
        budget: Budget<'_>,
    ) -> (crate::xlsx_render::CellFormats, u32) {
        let mut cache = self
            .conditional_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (mut formats, pending) = cache.effects(
            (self.model_epoch, self.calculated_now),
            &self.last_calculation.limited_cells,
            &self.model,
            sheet,
            rows,
            cols,
            budget,
        );
        cache.set_withheld_rich_text(self.keep_rich_text_fonts(sheet, &mut formats));
        (formats, pending)
    }

    fn chart_part(&self, chart: &SheetChart) -> std::result::Result<&[u8], RenderError> {
        self.source_package
            .as_ref()
            .ok_or_else(|| RenderError::ChartSourceUnavailable {
                part: chart.part.clone(),
            })?
            .facts()
            .chart_part_bytes(&chart.part)
            .ok_or_else(|| RenderError::ChartPartMissing {
                part: chart.part.clone(),
            })
    }

    /// Resolves a chart against `owner`, revalidating its refresh value per epoch.
    fn resolve_chart_space(
        &self,
        owner: &str,
        chart: &SheetChart,
    ) -> std::result::Result<Arc<ChartSpace>, RenderError> {
        let epoch = self.model_epoch;
        let key = (chart.part.clone(), owner.to_owned());
        let mut cache = self.chart_cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.edited_epoch != epoch {
            cache.edited.clear();
            cache.edited_epoch = epoch;
        }
        let failed = || RenderError::ChartParseFailed {
            part: chart.part.clone(),
        };
        if let Some(space) = cache.edited.get(&key) {
            return space.clone().ok_or_else(failed);
        }
        let theme = &self.model.styles.theme;
        if chart.raw_xml.is_some() {
            let space = self
                .chart_bytes(chart, &self.model, owner)
                .ok()
                .and_then(|bytes| crate::xlsx_parse::edited_chart_space(&bytes, &self.model, owner, theme))
                .map(|space| Arc::new(self.with_user_shapes(chart, space)));
            cache.edited.insert(key, space.clone());
            return space.ok_or_else(failed);
        }
        let (plan, source) = if let Some(hit) = cache.spaces.get(&key) {
            if hit.epoch == epoch {
                return Ok(Arc::clone(&hit.space));
            }
            (Arc::clone(&hit.plan), None)
        } else {
            let bytes = self.chart_part(chart)?;
            let plan = Arc::clone(
                cache
                    .plans
                    .entry(chart.part.clone())
                    .or_insert_with(|| Arc::new(ChartRefreshPlan::new(bytes))),
            );
            (plan, Some(bytes))
        };
        if plan.references_moved(&chart.refs)
            && let Ok(bytes) = self.chart_bytes(chart, &self.model, owner)
        {
            let space = crate::xlsx_parse::preserved_chart_space(&bytes, &self.model, owner, theme)
                .map(|space| Arc::new(self.with_user_shapes(chart, space)));
            cache.edited.insert(key, space.clone());
            return space.ok_or_else(failed);
        }
        let refresh = plan.refresh(&self.model, owner);
        if let Some(hit) = cache.spaces.get_mut(&key)
            && refresh == hit.refresh
            && hit.theme == *theme
        {
            hit.epoch = epoch;
            return Ok(Arc::clone(&hit.space));
        }
        let bytes = match source {
            Some(bytes) => bytes,
            None => self.chart_part(chart)?,
        };
        let space = plan
            .chart_space(&refresh, bytes, theme)
            .map(|space| Arc::new(self.with_user_shapes(chart, space)));
        let Some(space) = space else {
            cache.edited.insert(key, None);
            return Err(failed());
        };
        let sheets = &self.model.sheets;
        cache
            .spaces
            .retain(|(_, owner), _| sheets.iter().any(|sheet| sheet.name == *owner));
        cache.spaces.insert(
            key,
            CachedChartSpace {
                plan,
                refresh,
                theme: self.model.styles.theme.clone(),
                epoch,
                space: Arc::clone(&space),
            },
        );
        Ok(space)
    }

    /// `space` with the shapes of the chart's `c:userShapes` part.
    fn with_user_shapes(&self, chart: &SheetChart, mut space: ChartSpace) -> ChartSpace {
        space.user_shapes = self
            .source_package
            .as_ref()
            .and_then(|package| package.facts().chart_user_shapes_bytes(&chart.part))
            .map(|bytes| crate::xlsx_parse::chart_user_shapes(bytes, &self.model.styles.theme))
            .unwrap_or_default();
        space
    }

    /// The pictures `sheet` draws, anchored where a save places them.
    fn sheet_pictures(&self, sheet: SheetId) -> Vec<SheetPicture> {
        let index = sheet.0 as usize;
        let (Some(origin), Some(package)) = (
            self.preserved.origins.get(index).copied().flatten(),
            self.source_package.as_ref(),
        ) else {
            return Vec::new();
        };
        let authored = self.source_pictures(package, origin);
        match self.preserved.axes.get(index).and_then(Option::as_ref) {
            Some(axes) => authored
                .iter()
                .filter_map(|picture| {
                    Some(SheetPicture {
                        anchor: crate::xlsx_parse::followed_anchor(&picture.anchor, axes)?,
                        ..picture.clone()
                    })
                })
                .collect(),
            None => authored.to_vec(),
        }
    }

    fn source_pictures(&self, package: &PackageSlot, origin: usize) -> Arc<Vec<SheetPicture>> {
        let mut cache = self.chart_cache.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            cache
                .pictures
                .entry(origin)
                .or_insert_with(|| Arc::new(package.source_sheet_pictures(origin))),
        )
    }

    /// The encoded bytes of the image an `image` draw command names by `asset_id`.
    pub fn media_bytes(&self, asset_id: &str) -> Result<Vec<u8>> {
        let missing = || Error::InvalidOperation(format!("no picture draws {asset_id}"));
        let package = self.source_package.as_ref().ok_or_else(missing)?;
        package.part_bytes(asset_id).ok_or_else(missing)
    }
}

fn validate_display_region(
    sheet: &Sheet,
    geometry: &GridGeometry,
    viewport: &Viewport,
) -> Result<()> {
    validate_viewport(viewport)?;
    let (rows, columns) = geometry.viewport_range(viewport);
    let (frozen_rows, frozen_cols) = sheet
        .freeze_pane
        .map_or((0, 0), |pane| (pane.rows, pane.cols));
    let row_count =
        visible_count(rows, |rows| sheet.hidden_row_spans(rows))
            .saturating_add(visible_count(0..frozen_rows, |rows| {
                sheet.hidden_row_spans(rows)
            }));
    let column_count = visible_count(columns, |columns| sheet.hidden_col_spans(columns))
        .saturating_add(visible_count(0..frozen_cols, |columns| {
            sheet.hidden_col_spans(columns)
        }));
    validate_display_cells(row_count, column_count)
}

fn visible_count<I: Iterator<Item = (u32, u32)>>(
    range: Range<u32>,
    hidden: impl FnOnce(RangeInclusive<u32>) -> I,
) -> u64 {
    if range.is_empty() {
        return 0;
    }
    let count = u64::from(range.end - range.start);
    let hidden = hidden(range.start..=range.end - 1)
        .map(|(first, last)| u64::from(last - first) + 1)
        .sum::<u64>();
    count - hidden
}

fn validate_display_cells(row_count: u64, column_count: u64) -> Result<()> {
    let cells = row_count.saturating_mul(column_count);
    if cells > MAX_DISPLAY_CELLS {
        return Err(Error::DisplayTooLarge {
            cells,
            max: MAX_DISPLAY_CELLS,
        });
    }
    Ok(())
}

/// Whether a default-range render of `viewport` would clear every guard
/// the PNG export applies. The used range itself is the caller's
/// to answer for; this decides only whether a chart may widen the frame.
fn renderable(sheet: &Sheet, geometry: &GridGeometry, viewport: &Viewport, scale: f32) -> bool {
    let width = ((viewport.width * scale).ceil() as u32).max(1);
    let height = ((viewport.height * scale).ceil() as u32).max(1);
    validate_render_size(width, height).is_ok()
        && validate_display_region(sheet, geometry, viewport).is_ok()
}

/// The viewport `options` render of `sheet`, and its size in pixels.
fn png_viewport(
    sheet: &Sheet,
    geometry: &GridGeometry,
    options: &RenderOptions,
) -> Result<(Viewport, u32, u32)> {
    let mut viewport = match options.range {
        Some(range) => viewport_for_range_with_geometry(geometry, range),
        None => viewport_for_used_range_with_geometry(sheet, geometry, |grown| {
            renderable(sheet, geometry, grown, options.scale)
        }),
    };
    if options.range.is_none()
        && let Some(pane) = sheet.freeze_pane
    {
        if pane.rows > 0 {
            viewport.height += std::mem::take(&mut viewport.y);
        }
        if pane.cols > 0 {
            viewport.width += std::mem::take(&mut viewport.x);
        }
    }
    viewport.width = capped_extent(viewport.width, options.max_width, options.scale);
    viewport.height = capped_extent(viewport.height, options.max_height, options.scale);
    validate_viewport(&viewport)?;
    if options.range.is_none() && !renderable(sheet, geometry, &viewport, options.scale) {
        exav_render_ooxml::shim::guard::left_out(exav_render_ooxml::shim::guard::Reason::LeftOut);
        viewport.width = capped_extent(viewport.width, Some(MAX_PIXMAP_DIM), options.scale);
        let width = ((viewport.width * options.scale).ceil() as u64).max(1);
        let rows = (MAX_PIXMAP_PIXELS / width).clamp(1, u64::from(MAX_PIXMAP_DIM)) as u32;
        viewport.height = capped_extent(viewport.height, Some(rows), options.scale);
        while viewport.height > 1.0 && !renderable(sheet, geometry, &viewport, options.scale) {
            viewport.height /= 2.0;
        }
    }
    let width = ((viewport.width * options.scale).ceil() as u32).max(1);
    let height = ((viewport.height * options.scale).ceil() as u32).max(1);
    validate_render_size(width, height)?;
    validate_display_region(sheet, geometry, &viewport)?;
    Ok((viewport, width, height))
}

fn validate_render_size(width: u32, height: u32) -> Result<()> {
    if width > MAX_PIXMAP_DIM || height > MAX_PIXMAP_DIM {
        return Err(Error::RenderTooLarge {
            width,
            height,
            max: MAX_PIXMAP_DIM,
        });
    }
    if u64::from(width) * u64::from(height) > MAX_PIXMAP_PIXELS {
        return Err(Error::RenderAreaTooLarge {
            width,
            height,
            max_pixels: MAX_PIXMAP_PIXELS,
        });
    }
    Ok(())
}

fn validate_axis(axis: &str, at: u32, count: u32, limit: u32) -> Result<()> {
    if count == 0 {
        return Err(Error::InvalidOperation(format!(
            "{axis} operation count must be positive"
        )));
    }
    if at >= limit || count > limit - at {
        return Err(Error::InvalidOperation(format!(
            "{axis} operation exceeds sheet bounds"
        )));
    }
    Ok(())
}

/// Whether a track move leaves every track where it was: no tracks to move, or
/// a destination inside the run it would move, which is where the run already
/// sits. Mirrors the applier's own test, so a no-op is not refused for moving
/// references it never moves.
fn move_is_noop(at: u32, count: u32, before: u32) -> bool {
    count == 0 || (before >= at && before <= at.saturating_add(count))
}

/// Carries a sheet-name view across one op, so the next op in a batch resolves
/// its sheet ids the way the model will.
fn rename_sheet_view(names: &mut Vec<String>, op: &Op) {
    match op {
        Op::AddSheet { index, name } => names.insert((*index).min(names.len()), name.clone()),
        Op::RemoveSheet { index } if *index < names.len() => {
            names.remove(*index);
        }
        Op::MoveSheet { from, to } => {
            let name = names.remove(*from);
            names.insert(*to, name);
        }
        Op::RenameSheet { sheet, name } | Op::RestoreSheet { sheet, name, .. } => {
            if let Some(slot) = names.get_mut(sheet.0 as usize) {
                *slot = name.clone();
            }
        }
        _ => {}
    }
}

/// How much of the workbook a committed batch recalculates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum CalculationScope {
    /// Nothing the engine reads moved, so the graph and every value stand.
    Kept,
    /// Sheet names moved: references re-resolve, and the formulas whose
    /// result the new names can change re-evaluate with the volatile cells.
    Renamed,
    Full,
}

impl CalculationScope {
    /// What `ops` require of the engine, judged against `model` before they
    /// apply. The engine reads values, formulas, sheet names, defined names,
    /// tables, array extents and used extents; merges, panes and charts never
    /// reach it, and styles reach it only through the number formats a
    /// workbook that calculates with precision as displayed rounds to.
    fn of(model: &WorkbookModel, ops: &[Op]) -> Self {
        ops.iter()
            .map(|op| Self::of_op(model, op))
            .max()
            .unwrap_or(Self::Kept)
    }

    fn of_op(model: &WorkbookModel, op: &Op) -> Self {
        match op {
            Op::PatchRangeStyle { .. }
            | Op::SetRangeNumberFormat { .. }
            | Op::ApplyRangeFormat { .. }
            | Op::RestoreColStyles { .. }
            | Op::RestoreRowStyles { .. }
                if !model.full_precision =>
            {
                Self::Full
            }
            Op::PatchRangeStyle { .. }
            | Op::SetRangeNumberFormat { .. }
            | Op::ApplyRangeFormat { .. }
            | Op::MergeCells { .. }
            | Op::UnmergeCells { .. }
            | Op::SetFreezePane { .. }
            | Op::SetHyperlinks { .. }
            | Op::SetHyperlink { .. }
            | Op::RemoveHyperlink { .. }
            | Op::AddConditionalFormat { .. }
            | Op::RemoveConditionalFormat { .. }
            | Op::SetConditionalFormats { .. }
            | Op::SetAutoFilter { .. }
            | Op::RestoreAutoFilter { .. }
            | Op::RestoreColStyles { .. }
            | Op::RestoreRowStyles { .. }
            | Op::SetCharts { .. }
            | Op::SetChartAnchor { .. } => Self::Kept,
            Op::SetCell { sheet, at, cell } => {
                let style = model
                    .sheet(*sheet)
                    .and_then(|sheet| sheet.cell(*at))
                    .and_then(|cell| cell.style);
                if cell_content(model, *sheet, *at) == (&cell.value, cell.formula.as_deref())
                    && (model.full_precision || style == cell.style)
                {
                    Self::Kept
                } else {
                    Self::Full
                }
            }
            Op::RenameSheet { .. } => Self::Renamed,
            // undo and redo of a rename restore formulas that an edit outside
            // history may have changed in more than their sheet names
            Op::RestoreSheet { .. } => Self::Full,
            // a zero size hides a row or column, which hidden-aware functions read
            Op::SetColWidth { .. }
            | Op::SetColVisibility { .. }
            | Op::SetColsVisibility { .. }
            | Op::RestoreColDimension { .. }
            | Op::SetRowHeight { .. }
            | Op::SetRowVisibility { .. }
            | Op::SetRowsVisibility { .. }
            | Op::RestoreRowDimension { .. } => Self::Full,
            Op::SetDefinedNames { .. }
            | Op::SetTables { .. }
            | Op::RestoreTableColumn { .. }
            | Op::SetDefinedName { .. }
            | Op::DeleteDefinedName { .. }
            | Op::AddSheet { .. }
            | Op::RemoveSheet { .. }
            | Op::MoveSheet { .. }
            | Op::InsertRows { .. }
            | Op::DeleteRows { .. }
            | Op::InsertCols { .. }
            | Op::DeleteCols { .. }
            // a move relocates cell values, formulas and their references the
            // way an insert or delete does, so the engine's graph and answers
            // are rebuilt rather than carried
            | Op::MoveRows { .. }
            | Op::MoveCols { .. }
            // an array restore or clip rewrites the extent the engine spills
            // from
            | Op::RestoreArrayFormula { .. }
            | Op::ClipArrayFormula { .. } => Self::Full,
        }
    }

    /// The scope once the batch has applied: one that kept every value still
    /// recalculates in full when it moved anything else the engine reads.
    fn confirmed(self, before: &CalculationInputs<'_>, after: &WorkbookModel) -> Self {
        if self != Self::Full && before.kept_in(after, self == Self::Renamed) {
            self
        } else {
            Self::Full
        }
    }
}

/// The sheets `ops` name. A kept batch moves nothing the engine reads on any
/// other sheet, and a rename only rewrites formula text there, which
/// [`DepGraph::rename_sheets`] re-resolves.
fn reached_sheets(ops: &[Op]) -> BTreeSet<SheetId> {
    let mut sheets = BTreeSet::new();
    for op in ops {
        match op {
            Op::RenameSheet { sheet, .. } => {
                sheets.insert(*sheet);
            }
            Op::RestoreSheet {
                sheet, formulas, ..
            } => {
                sheets.insert(*sheet);
                sheets.extend(formulas.iter().map(|(sheet, ..)| *sheet));
            }
            Op::RestoreTableColumn {
                sheet, formulas, ..
            } => {
                sheets.insert(*sheet);
                sheets.extend(formulas.iter().map(|(sheet, ..)| *sheet));
            }
            op => sheets.extend(worksheet_edit_target(op)),
        }
    }
    sheets
}

/// The formula cells whose text a batch's renames rewrote: its inverse
/// restores each of them.
fn rewritten_formulas(inverse: &[Op]) -> Vec<(SheetId, CellRef)> {
    let mut rewritten = Vec::new();
    for op in inverse {
        match op {
            Op::RestoreSheet { formulas, .. } => {
                rewritten.extend(formulas.iter().map(|(sheet, at, _)| (*sheet, *at)));
            }
            Op::RestoreTableColumn {
                sheet,
                at,
                formulas,
                ..
            } => {
                rewritten.push((*sheet, *at));
                rewritten.extend(formulas.iter().map(|(sheet, at, _)| (*sheet, *at)));
            }
            _ => {}
        }
    }
    rewritten
}

/// What the engine reads that a batch can reach: the workbook-level inputs
/// and the sheets its ops name.
struct CalculationInputs<'a> {
    defined_names: Cow<'a, [crate::xlsx_model::DefinedName]>,
    tables: Cow<'a, [crate::xlsx_model::Table]>,
    date_system: crate::xlsx_model::DateSystem,
    sheet_names: Vec<Cow<'a, str>>,
    sheets: Vec<(SheetId, Option<Cow<'a, Sheet>>)>,
    /// currency text coercion follows the workbook's formats, so a batch
    /// that changes these symbols moves results anywhere
    currency_symbols: Vec<char>,
}

impl<'a> CalculationInputs<'a> {
    fn of(model: &'a WorkbookModel, sheets: &BTreeSet<SheetId>) -> Self {
        Self {
            defined_names: Cow::Borrowed(&model.defined_names),
            tables: Cow::Borrowed(&model.tables),
            date_system: model.date_system,
            sheet_names: model
                .sheets
                .iter()
                .map(|sheet| Cow::Borrowed(sheet.name.as_str()))
                .collect(),
            sheets: sheets
                .iter()
                .map(|&id| (id, model.sheet(id).map(Cow::Borrowed)))
                .collect(),
            currency_symbols: crate::xlsx_calc::currency_symbols(model),
        }
    }

    /// A copy for history, which replays a batch in place.
    fn into_owned(self) -> CalculationInputs<'static> {
        CalculationInputs {
            defined_names: Cow::Owned(self.defined_names.into_owned()),
            tables: Cow::Owned(self.tables.into_owned()),
            date_system: self.date_system,
            sheet_names: self
                .sheet_names
                .into_iter()
                .map(|name| Cow::Owned(name.into_owned()))
                .collect(),
            sheets: self
                .sheets
                .into_iter()
                .map(|(id, sheet)| (id, sheet.map(|sheet| Cow::Owned(sheet.into_owned()))))
                .collect(),
            currency_symbols: self.currency_symbols,
        }
    }

    /// Whether `after` holds everything the engine read here. A rename
    /// rewrites the formulas and defined names that name the renamed sheet, so
    /// with `renamed` only their presence has to match.
    fn kept_in(&self, after: &WorkbookModel, renamed: bool) -> bool {
        keeps_defined_names(&self.defined_names, &after.defined_names, renamed)
            && self.date_system == after.date_system
            && self.tables[..] == after.tables[..]
            && self.currency_symbols == crate::xlsx_calc::currency_symbols(after)
            && self.sheet_names.len() == after.sheets.len()
            && (renamed || keeps_sheet_names(&self.sheet_names, &after.sheets))
            && self
                .sheets
                .iter()
                .all(|(id, sheet)| match (sheet, after.sheet(*id)) {
                    (Some(old), Some(new)) => keeps_sheet_inputs(old, new, renamed),
                    _ => false,
                })
    }
}

fn keeps_sheet_names(names: &[Cow<'_, str>], sheets: &[Sheet]) -> bool {
    names
        .iter()
        .zip(sheets)
        .all(|(name, sheet)| **name == *sheet.name)
}

/// The value and formula `model` holds at a cell; an absent cell holds neither.
fn cell_content(model: &WorkbookModel, sheet: SheetId, at: CellRef) -> (&CellValue, Option<&str>) {
    match model.sheet(sheet).and_then(|sheet| sheet.cell(at)) {
        Some(cell) => (&cell.value, cell.formula.as_deref()),
        None => (&CellValue::Empty, None),
    }
}

fn keeps_defined_names(
    before: &[crate::xlsx_model::DefinedName],
    after: &[crate::xlsx_model::DefinedName],
    renamed: bool,
) -> bool {
    if !renamed {
        return before == after;
    }
    before.len() == after.len()
        && before
            .iter()
            .zip(after)
            .all(|(old, new)| old.name == new.name && old.local_sheet == new.local_sheet)
}

/// One pass over both sheets' cells in address order. Cells holding only a
/// style read as empty, but they still count toward the used extent, which
/// whole-row and whole-column reads are cut to; that extent is scanned only
/// when a cell or hyperlink came or went.
fn keeps_sheet_inputs(before: &Sheet, after: &Sheet, renamed: bool) -> bool {
    let mut before_cells = before.iter_cells().peekable();
    let mut after_cells = after.iter_cells().peekable();
    let mut moved = before.hyperlinks != after.hyperlinks;
    loop {
        let next = match (before_cells.peek(), after_cells.peek()) {
            (None, None) => break,
            (Some((at, _)), Some((to, _))) => (at.row, at.col).cmp(&(to.row, to.col)),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
        };
        let kept = match next {
            Ordering::Less => before_cells.next().is_some_and(|(_, cell)| !reads(cell)),
            Ordering::Greater => after_cells.next().is_some_and(|(_, cell)| !reads(cell)),
            Ordering::Equal => before_cells
                .next()
                .zip(after_cells.next())
                .is_some_and(|((_, old), (_, new))| reads_same(old, new, renamed)),
        };
        if !kept {
            return false;
        }
        moved |= next != Ordering::Equal;
    }
    let end = |sheet: &Sheet| sheet.used_range().map(|range| range.end);
    before.array_formulas().eq(after.array_formulas()) && (!moved || end(before) == end(after))
}

fn reads(cell: &crate::xlsx_model::Cell) -> bool {
    cell.formula.is_some() || cell.value != CellValue::Empty
}

fn reads_same(old: &crate::xlsx_model::Cell, new: &crate::xlsx_model::Cell, renamed: bool) -> bool {
    let formulas = if renamed {
        old.formula.is_some() == new.formula.is_some()
    } else {
        old.formula == new.formula
    };
    old.value == new.value && formulas
}

