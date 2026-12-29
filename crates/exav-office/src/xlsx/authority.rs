// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::xlsx::sheet_json::{
    check_chart_state_size, check_hyperlink_state_size, decode_charts, decode_hyperlinks,
    encode_charts, encode_hyperlinks,
};
use crate::xlsx::workbook::hidden_sizes::{
    AuthoredDimensions, HiddenSizes, LocalDimensions, dimension_changes,
};
use serde::Serialize;
use exav_office_base::shim::sha2::{Digest, Sha256};
use crate::xlsx_model::{
    AnchorEditAs, AnchorExtent, AnchorPos, Cell, CellFormat, CellRange, CellRef, CellValue,
    ChartAnchor, ChartRef, ColStyle, ConditionalFormatting, DateSystem, DefinedName, ErrorValue,
    FreezePane, Hyperlink, MAX_COLS, MAX_ROWS, Sheet, SheetChart, SheetFormat, SheetId, Stylesheet,
    Table, Workbook as WorkbookModel,
};
use crate::xlsx_ops::{CellState, Op, PreservedCellFormat as StoredCellFormat};
use exav_office_base::shim::yrs::block::{
    BLOCK_GC_REF_NUMBER, BLOCK_ITEM_ANY_REF_NUMBER, BLOCK_ITEM_DELETED_REF_NUMBER,
    BLOCK_ITEM_TYPE_REF_NUMBER, BLOCK_SKIP_REF_NUMBER, ClientID,
};
use exav_office_base::shim::yrs::encoding::read::{Error as DecodeError, Read};
use exav_office_base::shim::yrs::encoding::write::Write;
use exav_office_base::shim::yrs::sync::time::Clock;
use exav_office_base::shim::yrs::types::{TYPE_REFS_ARRAY, TYPE_REFS_MAP};
use exav_office_base::shim::yrs::undo::{Options as UndoOptions, StackItem, UndoManager};
use exav_office_base::shim::yrs::updates::decoder::{Decode, Decoder, DecoderV1};
use exav_office_base::shim::yrs::updates::encoder::{Encode, Encoder, EncoderV1};
use exav_office_base::shim::yrs::{
    Any, Array, ArrayRef, Assoc, BranchID, Doc, ID, IndexedSequence, Map, MapPrelim, MapRef,
    Options, Origin, Out, ReadTxn, StateVector, Transact, TransactionMut, Update, WriteTxn,
};

mod auto_filters;
mod conditional_formats;
mod defined_names;
mod fingerprints;
mod hyperlinks;
mod merges;
#[cfg_attr(not(any()), allow(dead_code))]
pub(crate) mod snapshot;
pub(crate) mod snapshot_validation;
use auto_filters::{
    project_filter_names, stored_auto_filter, sync_auto_filter, validate_stored_auto_filter,
};
use conditional_formats::{
    RULE_PREFIX, RuleIds, RuleOverlay, baseline_conditional_formats, sync_conditional_formats,
};
pub(crate) use defined_names::FILTER_DATABASE_NAME;
use defined_names::{
    NameOverlay, dormant_names, same_except_filter_names, scoped_name_keys, sync_defined_names,
};
use fingerprints::Fingerprints;
pub(crate) use hyperlinks::validate_hyperlink_edit_baseline;
use hyperlinks::{
    HYPERLINK_PREFIX, HyperlinkBaseline, HyperlinkEdits, HyperlinkProjection,
    clear_hyperlink_edits, insert_hyperlink_edit, project_hyperlinks, sync_hyperlinks,
};
use merges::{
    MERGE_PREFIX, MergeEdits, MergeProjection, clear_merge_edits, clear_sheet_edits,
    insert_merge_edit, project_merges,
};

const META: &str = "xlsx";
const CELL_FORMATS: &str = "xlsx:cell-formats";
/// Edits over the source's name table. Optional: a document nobody edited a name
/// in has no such root, and an older replica refuses one that does.
const DEFINED_NAMES: &str = "xlsx:defined-names";
const SHEET_ORDER: &str = "xlsx:sheet-order";
const SHEETS: &str = "xlsx:sheets";
const MIN_SUPPORTED_SCHEMA_VERSION: i64 = 3;
/// The schema each feature first appeared in. These are frozen: gating a
/// feature on the current version instead would silently reclassify the
/// newest schema as predating it the moment the current version moves on.
const FREEZE_PANE_SCHEMA_VERSION: i64 = 4;
const HYPERLINK_SCHEMA_VERSION: i64 = 5;
const CHARTS_SCHEMA_VERSION: i64 = 6;
const SHEET_APPEND_SCHEMA_VERSION: i64 = 7;
const NUMBER_FORMATS_SCHEMA_VERSION: i64 = 8;
const SCHEMA_VERSION: i64 = NUMBER_FORMATS_SCHEMA_VERSION;
/// The newest schema a fingerprint can tell apart. Schema 7 changed nothing a
/// fingerprint hashes, so a state at it pairs with the same base as one at 6.
/// Schema 8 moves only the current fingerprint of a workbook declaring its own
/// entry for a builtin id, under [`NUMBER_FORMATS_FINGERPRINT_DOMAIN`].
const FINGERPRINT_SCHEMA_VERSION: i64 = CHARTS_SCHEMA_VERSION;
/// What a seed writes first. Its later writes keep the identifiers a schema 6
/// bootstrap gave them, so such a replica receives the current version as the
/// one struct it lacks and refuses, instead of treating the two seeds as equal.
const SEED_SCHEMA_VERSION: i64 = CHARTS_SCHEMA_VERSION;
const APPENDED_SHEET_PREFIX: &str = "replica:";
const BASE_FINGERPRINT: &str = "baseFingerprint";
const STRUCTURE_GENERATION: &str = "structureGeneration";
const CHARTS: &str = "charts";
const CONTENTS: &str = "contents";
const COL_WIDTHS: &str = "colWidths";
const COL_STYLES: &str = "colStyles";
const ROW_STYLES: &str = "rowStyles";
const FREEZE_PANE: &str = "freezePane";
const HYPERLINKS: &str = "hyperlinks";
const CONDITIONAL_FORMATS: &str = "conditionalFormats";
const AUTO_FILTER: &str = "autoFilter";
const MERGES: &str = "merges";
const NAME: &str = "name";
const ROW_HEIGHTS: &str = "rowHeights";
const STYLES: &str = "styles";
const BOOTSTRAP_ORIGIN: &str = "xlsx:bootstrap";
const HYDRATE_ORIGIN: &str = "xlsx:hydrate";
const REMOTE_ORIGIN: &str = "xlsx:remote";
/// Local adoptions no undo manager captures.
const UNTRACKED_ORIGIN: &str = "xlsx:untracked";
const MAX_SAFE_CLIENT_ID: u64 = (1_u64 << 53) - 1;
const MAX_SAFE_CLOCK: u32 = i32::MAX as u32;
const MAX_UPDATE_BLOCKS: usize = 1_000_000;
const MAX_UPDATE_VALUES: usize = 1_000_000;
const MAX_UPDATE_DELETE_RANGES: usize = 1_000_000;
/// upper bound on one encoded cell format. the canonical form of any format a
/// workbook can hold is three orders of magnitude smaller.
const MAX_CELL_FORMAT_BYTES: usize = 64 * 1024;
const UNDO_CAPTURE_TIMEOUT_MS: u64 = 500;
const MAX_SHEET_NAME_CHARS: usize = 31;
pub(crate) const MAX_STATE_VECTOR_ENTRIES: u32 = 65_536;

#[cfg(any())]
thread_local! {
    static FORCE_FULL_MATERIALIZATION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAST_SET_CELL_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static FAST_RANGE_FORMAT_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static FULL_MATERIALIZATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static LOCAL_HYDRATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static FINGERPRINT_PASSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static FORCE_FULL_STACK_UNDO: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static PARTIAL_STACK_UNDOS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SyncOrigin {
    User,
    Agent,
    Undo,
    Redo,
}

impl SyncOrigin {
    fn as_str(self) -> &'static str {
        match self {
            Self::User => "xlsx:user",
            Self::Agent => "xlsx:agent",
            Self::Undo => "xlsx:undo",
            Self::Redo => "xlsx:redo",
        }
    }
}

#[derive(Debug)]
pub(crate) enum AuthorityError {
    /// An undo that would delete an appended sheet holding structs its step
    /// did not insert. Only that step has left the undo stack.
    UndoRefused,
    ClientIdConflict(u64),
    InvalidStateVector(String),
    InvalidUpdate(String),
    InvalidState(String),
}

#[derive(Clone)]
struct WorkbookBase {
    bootstrap_client_id: u64,
    date_system: DateSystem,
    full_precision: Option<bool>,
    iterate: bool,
    defined_names: Vec<DefinedName>,
    fingerprint: String,
    fingerprints: Fingerprints,
    freeze_panes: Vec<Option<FreezePane>>,
    formats: Vec<SheetFormat>,
    col_styles: Vec<Vec<ColStyle>>,
    row_styles: Vec<BTreeMap<u32, u32>>,
    hyperlinks: Vec<Vec<Hyperlink>>,
    conditional_formats: Vec<Vec<ConditionalFormatting>>,
    auto_filters: Vec<Option<crate::xlsx_model::AutoFilter>>,
    charts: Vec<Vec<SheetChart>>,
    hidden_dimensions: Vec<HiddenDimensions>,
    shared_strings: Vec<String>,
    styles: Stylesheet,
    /// table parts; read-only reference data, not shared state.
    tables: Vec<Table>,
}

impl WorkbookBase {
    fn from_model_with_style_readings(
        model: &WorkbookModel,
        legacy_dimensions: &[crate::xlsx_parse::LegacySheetDimensions],
        legacy_styles: Option<&Stylesheet>,
        legacy_style_readings: &[Stylesheet],
    ) -> Result<Self, String> {
        crate::xlsx_model::open_timing! {
            let _timing = crate::xlsx_model::open_timing::span("workbook_base");
        }
        let mut builder = FingerprintBuilder::new(model, legacy_dimensions);
        let fingerprints = builder.plan(|builder| {
            let styles = FingerprintStyles::new(&model.styles);
            builder.current(if released_styles(&model.styles) {
                styles
            } else {
                styles.with_written_fills()
            })?;
            let mut fingerprints = builder.style_fingerprints(&model.styles, legacy_styles)?;
            for reading in legacy_style_readings {
                for (version, accepted) in builder.style_fingerprints(reading, None)? {
                    for fingerprint in accepted {
                        append_fingerprint(&mut fingerprints, version, fingerprint);
                    }
                }
            }
            Ok(fingerprints)
        })?;
        let (fingerprint, bootstrap_client_id, fingerprints) = builder.finish(fingerprints)?;
        let declared = declares_builtin_number_formats(&model.styles);
        let (fingerprint, bootstrap_client_id) = if declared {
            number_formats_fingerprint(&fingerprint)
        } else {
            (fingerprint, bootstrap_client_id)
        };
        Ok(Self {
            bootstrap_client_id,
            date_system: model.date_system,
            full_precision: Some(model.full_precision),
            iterate: model.iterate,
            defined_names: model.defined_names.clone(),
            fingerprint,
            fingerprints,
            freeze_panes: model.sheets.iter().map(|sheet| sheet.freeze_pane).collect(),
            formats: model.sheets.iter().map(|sheet| sheet.format).collect(),
            col_styles: model
                .sheets
                .iter()
                .map(|sheet| sheet.col_styles.clone())
                .collect(),
            row_styles: base_row_styles(model),
            conditional_formats: model
                .sheets
                .iter()
                .map(|sheet| sheet.conditional_formats.clone())
                .collect(),
            auto_filters: model
                .sheets
                .iter()
                .map(|sheet| sheet.auto_filter.clone())
                .collect(),
            hyperlinks: model
                .sheets
                .iter()
                .map(|sheet| sheet.hyperlinks.clone())
                .collect(),
            charts: model
                .sheets
                .iter()
                .map(|sheet| sheet.charts.clone())
                .collect(),
            hidden_dimensions: hidden_dimensions(model, legacy_dimensions),
            shared_strings: model.shared_strings.clone(),
            styles: model.styles.clone(),
            tables: model.tables.clone(),
        })
    }

    fn accepts_fingerprint(&self, version: i64, fingerprint: &str) -> bool {
        if version >= NUMBER_FORMATS_SCHEMA_VERSION && declares_builtin_number_formats(&self.styles)
        {
            return fingerprint == self.fingerprint;
        }
        self.fingerprints
            .accepts(version.min(FINGERPRINT_SCHEMA_VERSION), fingerprint)
    }

    /// The fingerprint a state reading the workbook's own entries for builtin
    /// ids as the builtins carries: the current one, hashed without
    /// [`NUMBER_FORMATS_FINGERPRINT_DOMAIN`].
    fn builtin_reading_fingerprint(&self) -> Option<String> {
        let fingerprints = &self.fingerprints;
        if fingerprints.accepts(FINGERPRINT_SCHEMA_VERSION, &self.fingerprint) {
            return Some(self.fingerprint.clone());
        }
        fingerprints.first(FINGERPRINT_SCHEMA_VERSION)
    }

    fn workbook(&self) -> WorkbookModel {
        WorkbookModel {
            sheets: Vec::new(),
            date_system: self.date_system,
            full_precision: self.full_precision.unwrap_or(true),
            iterate: self.iterate,
            defined_names: self.defined_names.clone(),
            shared_strings: self.shared_strings.clone(),
            styles: self.styles.clone(),
            tables: self.tables.clone(),
        }
    }
}

/// The part of an anchor no move may rewrite: its kind, plus whatever the
/// drawing writer cannot patch. Only the grid markers a save writes whole stay
/// free, so this mirrors `only_grid_position_moved` in the writer.
#[derive(Clone, Debug, PartialEq, Eq)]
enum AnchorShape {
    TwoCell {
        edit_as: AnchorEditAs,
    },
    OneCell {
        extent: AnchorExtent,
    },
    Absolute {
        pos: AnchorPos,
        extent: AnchorExtent,
    },
}

impl AnchorShape {
    fn of(anchor: &ChartAnchor) -> Self {
        match anchor {
            ChartAnchor::TwoCell { edit_as, .. } => Self::TwoCell { edit_as: *edit_as },
            ChartAnchor::OneCell { extent, .. } => Self::OneCell { extent: *extent },
            ChartAnchor::Absolute { pos, extent } => Self::Absolute {
                pos: *pos,
                extent: *extent,
            },
        }
    }
}

/// What the freeze pins about a chart: which drawing anchors which part, what
/// the part reads, and the shape of that anchor. Only where a grid-anchored
/// chart sits is replicated content, so a peer may slide one without changing
/// the structure this describes.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ChartIdentity {
    raw_xml: Option<String>,
    part: String,
    drawing: String,
    anchor_index: usize,
    refs: Vec<ChartRef>,
    anchor: AnchorShape,
}

impl ChartIdentity {
    fn of(chart: &SheetChart) -> Self {
        Self {
            part: chart.part.clone(),
            drawing: chart.drawing.clone(),
            anchor_index: chart.anchor_index,
            refs: chart.refs.clone(),
            raw_xml: chart.raw_xml.clone(),
            anchor: AnchorShape::of(&chart.anchor),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WorkbookStructure {
    generation: i64,
    pub(crate) sheet_keys: Vec<String>,
    /// The names the document stores, which two appended sheets may share. The
    /// model holds what each projects to.
    sheet_names: Vec<String>,
    freeze_panes: Vec<Option<FreezePane>>,
    hyperlinks: Vec<Vec<Hyperlink>>,
    baseline_hyperlinks: BTreeMap<String, Vec<Hyperlink>>,
    conditional_formats: Vec<Vec<ConditionalFormatting>>,
    baseline_conditional_formats: BTreeMap<String, Vec<ConditionalFormatting>>,
    auto_filters: Vec<Option<crate::xlsx_model::AutoFilter>>,
    /// Whether a sheet, shown or not, stores a filter no operation can have
    /// written over its source. Filters are the one per-sheet value a replica
    /// may change and still have to refuse by what it holds.
    foreign_auto_filter: bool,
    charts: Vec<Vec<ChartIdentity>>,
    merges: Vec<Vec<CellRange>>,
    baseline_merges: BTreeMap<String, Vec<CellRange>>,
    shared_types: BTreeMap<String, SheetSharedTypes>,
}

impl WorkbookStructure {
    pub(crate) fn generation(&self) -> i64 {
        self.generation
    }

    /// Whether a collaborating replica may move from this structure to `next`.
    /// Sheet-local layout is free, sheets may join or leave the appended tail,
    /// and every other structural identity stays pinned.
    pub(crate) fn allows_transition(&self, next: &Self) -> bool {
        self.allows_change(next) && self.keeps_shared_types(next)
    }

    /// [`Self::allows_transition`] for a snapshot, whose shared types belong to
    /// the bootstrap it was seeded from.
    pub(crate) fn allows_snapshot_transition(&self, next: &Self) -> bool {
        self.allows_change(next)
    }

    fn allows_change(&self, next: &Self) -> bool {
        self.generation == next.generation
            && !next.foreign_auto_filter
            && appended_tail_changed_alone(&self.sheet_keys, &next.sheet_keys)
            && next.sheet_keys.iter().enumerate().all(|(at, key)| {
                match self.sheet_keys.iter().position(|known| known == key) {
                    Some(before) => {
                        self.sheet_names[before] == next.sheet_names[at]
                            && self.charts[before] == next.charts[at]
                    }
                    None => next.charts[at].is_empty(),
                }
            })
            && keeps_every_sheet(&self.baseline_hyperlinks, &next.baseline_hyperlinks)
            && keeps_every_sheet(&self.baseline_merges, &next.baseline_merges)
            && keeps_every_sheet(
                &self.baseline_conditional_formats,
                &next.baseline_conditional_formats,
            )
            && next
                .baseline_conditional_formats
                .iter()
                .all(|(key, rules)| rules.is_empty() || !key.starts_with(APPENDED_SHEET_PREFIX))
    }

    /// Undoing and redoing an add replaces the appended sheet's map under the
    /// same key, so only the other sheets keep their branches.
    fn keeps_shared_types(&self, next: &Self) -> bool {
        fn pinned(
            structure: &WorkbookStructure,
        ) -> impl Iterator<Item = (&String, &SheetSharedTypes)> {
            structure
                .shared_types
                .iter()
                .filter(|(key, _)| !key.starts_with(APPENDED_SHEET_PREFIX))
        }
        pinned(self).eq(pinned(next))
    }

    /// Whether two structures describe the same workbook, disregarding the Yrs
    /// branch identities. Replacing a bootstrap rebuilds every shared type, so
    /// those always differ and cannot say whether the structure itself did.
    pub(crate) fn describes_same_workbook(&self, other: &Self) -> bool {
        self.sheet_keys == other.sheet_keys
            && self.sheet_names == other.sheet_names
            && self.freeze_panes == other.freeze_panes
            && self.hyperlinks == other.hyperlinks
            && self.baseline_hyperlinks == other.baseline_hyperlinks
            && self.conditional_formats == other.conditional_formats
            && self.baseline_conditional_formats == other.baseline_conditional_formats
            && self.auto_filters == other.auto_filters
            && self.foreign_auto_filter == other.foreign_auto_filter
            && self.charts == other.charts
            && self.merges == other.merges
            && self.baseline_merges == other.baseline_merges
    }
}

/// Whether the sheet orders differ only past their common start, in sheets a
/// replica appended, with the sheets both hold still in the same order. Two
/// appends land next to each other in either order, and undoing one closes the
/// gap, so a retained appended sheet may shift but never passes another.
fn appended_tail_changed_alone(before: &[String], after: &[String]) -> bool {
    let start = before
        .iter()
        .zip(after)
        .take_while(|(left, right)| left == right)
        .count();
    let (before, after) = (&before[start..], &after[start..]);
    let retained = |keys: &[String], other: &[String]| {
        keys.iter()
            .filter(|key| other.contains(key))
            .cloned()
            .collect::<Vec<_>>()
    };
    before
        .iter()
        .chain(after)
        .all(|key| key.starts_with(APPENDED_SHEET_PREFIX))
        && retained(before, after) == retained(after, before)
}

/// Whether a per-sheet baseline held on both sides is unchanged and any sheet
/// only one side holds is an appended one.
fn keeps_every_sheet<T: PartialEq>(
    before: &BTreeMap<String, T>,
    after: &BTreeMap<String, T>,
) -> bool {
    before.iter().all(|(key, value)| match after.get(key) {
        Some(next) => value == next,
        None => key.starts_with(APPENDED_SHEET_PREFIX),
    }) && after
        .keys()
        .all(|key| before.contains_key(key) || key.starts_with(APPENDED_SHEET_PREFIX))
}

/// Two replicas can append sheets under one name before either sees the other,
/// and a document holding that has to read the same everywhere: the earliest
/// sheet in the shared order keeps the name and each later one takes the lowest
/// free `Name (2)`, which a sheet's own stored name is never displaced by.
fn project_unique_sheet_names(sheets: &mut [Sheet]) {
    let mut taken = HashSet::with_capacity(sheets.len());
    let duplicates = sheets
        .iter()
        .enumerate()
        .filter(|(_, sheet)| !taken.insert(sheet.name.to_lowercase()))
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    for index in duplicates {
        let mut ordinal = 2_usize;
        let name = loop {
            let name = numbered_sheet_name(&sheets[index].name, ordinal);
            if taken.insert(name.to_lowercase()) {
                break name;
            }
            ordinal += 1;
        };
        sheets[index].name = name;
    }
}

fn numbered_sheet_name(name: &str, ordinal: usize) -> String {
    let suffix = format!(" ({ordinal})");
    let room = MAX_SHEET_NAME_CHARS.saturating_sub(suffix.chars().count());
    let stem = name.chars().take(room).collect::<String>();
    format!("{stem}{suffix}")
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SheetSharedTypes {
    sheet: BranchID,
    col_widths: BranchID,
    contents: BranchID,
    row_heights: BranchID,
    styles: BranchID,
}

/// What a replica can do with an update offered as its whole state.
pub(crate) enum SnapshotAdoption {
    /// Not a whole document, or this replica already holds more than its own
    /// bootstrap. The update is an ordinary one; merge it.
    NotApplicable,
    /// A whole document this replica cannot take on.
    Incompatible(String),
    Replacement(Box<WorkbookAuthority>),
}

pub(crate) struct StagedUpdate {
    pub(crate) commit_update: Vec<u8>,
    pub(crate) dormant_names: Vec<DefinedName>,
    pub(crate) effective: bool,
    pub(crate) model: WorkbookModel,
    pub(crate) pending: bool,
    pub(crate) state_bytes: usize,
    pub(crate) state_vector_entries: usize,
    pub(crate) structure: WorkbookStructure,
    pub(crate) update: Vec<u8>,
}

pub(crate) struct StagedLocalUpdate {
    pub(crate) model: WorkbookModel,
    pub(crate) hidden_sizes: LocalDimensions,
    pub(crate) state_bytes: usize,
    pub(crate) state_vector_entries: usize,
    pub(crate) structure: WorkbookStructure,
    pub(crate) update: Vec<u8>,
    carried: CarriedState,
}

/// What staging changed beside the document, handed to the live authority on adoption.
struct CarriedState {
    base: Arc<WorkbookBase>,
    next_sheet_id: u64,
    sheet_order: Option<SheetOrderEntry>,
}

struct ReplicaOverlay<'a> {
    model: &'a WorkbookModel,
    keys: &'a [String],
    hidden_sizes: &'a mut LocalDimensions,
}

/// Which history an adopted local update enters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LocalHistory {
    /// One collaborative undo item.
    Undo,
    /// The sheet-order entry a standalone undo replays against.
    SheetOrder,
    /// Neither; existing undo and redo entries stay.
    None,
}

/// One appended sheet's own structs: its entries in the sheet order and its
/// map, which an undo removing the sheet deletes.
struct AppendedSheetItems {
    key: String,
    order_entries: Vec<ID>,
    map: Option<ID>,
}

impl AppendedSheetItems {
    fn removed_by(&self, step: &StackItem<()>) -> bool {
        let inserted = step.insertions();
        self.order_entries
            .iter()
            .all(|entry| inserted.contains(entry))
            || self.map.is_some_and(|map| inserted.contains(&map))
    }
}

pub(crate) struct AuthorityCheckpoint {
    state: Vec<u8>,
    undo_stack: Vec<StackItem<()>>,
    redo_stack: Vec<StackItem<()>>,
}

pub(crate) struct HistoryUpdate {
    pub(crate) model: WorkbookModel,
    pub(crate) structure: WorkbookStructure,
    pub(crate) update: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SheetOrderEntry {
    before: Vec<String>,
    after: Vec<String>,
}

#[derive(Clone, Default)]
pub(crate) struct SheetOrderHistory {
    undo: Vec<SheetOrderEntry>,
    redo: Vec<SheetOrderEntry>,
}

enum HistoryAction {
    Push(SheetOrderEntry),
    Undo(SheetOrderEntry),
    Redo(SheetOrderEntry),
}

#[cfg(any())]
thread_local! {
    pub(crate) static SNAPSHOT_VECTOR_ENCODINGS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static SCHEMA_SIX_KEY_VALIDATION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static SCHEMA_SIX_SEED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(crate) static LOCAL_UPDATE_ENCODINGS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(crate) struct WorkbookAuthority {
    doc: Doc,
    projection_valid: Arc<AtomicBool>,
    /// Authored styles needing a synthesized plain xf; `u64::MAX` means unknown.
    plain_style_cells: AtomicU64,
    snapshot_revision: Arc<AtomicU64>,
    base: Arc<WorkbookBase>,
    history: SheetOrderHistory,
    next_sheet_id: u64,
    undo_stack: Vec<StackItem<()>>,
    redo_stack: Vec<StackItem<()>>,
    /// A standalone table follows its edits in the base, so only a shared
    /// document derives filter names and holds incoming filters to the source.
    collaborative: bool,
}

struct SetCellSync {
    keys: Vec<String>,
    sheet_map: MapRef,
    cell_formats: MapRef,
    styles: Stylesheet,
    sheet: Sheet,
    at: CellRef,
    formatted: bool,
    plain_style_cells: Option<u64>,
}

pub(crate) struct RangeFormatSync {
    revision: u64,
    cell_formats: MapRef,
    formats: Vec<(String, String)>,
    styles: MapRef,
    cells: Vec<(String, Option<Any>)>,
    sheet_order: SheetOrderEntry,
    plain_style_cells: u64,
}

impl WorkbookAuthority {
    pub(crate) fn recovery_sheet_order_history(&self) -> SheetOrderHistory {
        self.history.clone()
    }

    pub(crate) fn restore_recovery_sheet_order_history(
        &mut self,
        history: SheetOrderHistory,
        undo_depth: usize,
        redo_depth: usize,
    ) -> crate::xlsx::snapshot::SnapshotResult<()> {
        if history.undo.len() != undo_depth || history.redo.len() != redo_depth {
            return Err(crate::xlsx::snapshot::SnapshotError::new(
                "Recovery sheet-order history depth mismatch",
            ));
        }
        self.history = history;
        Ok(())
    }

    /// The recovery state in pieces whose concatenation is the state, so the
    /// caller frames the Yrs update without copying it into a buffer of its own.
    pub(crate) fn recovery_state_parts(&self) -> crate::xlsx::snapshot::SnapshotResult<[Vec<u8>; 3]> {
        use crate::xlsx::snapshot::wire::Writer;
        use snapshot::Codec;
        let base = &self.base;
        if base
            .charts
            .iter()
            .flatten()
            .any(|chart| chart.raw_xml.is_some())
        {
            return Err(crate::xlsx::snapshot::SnapshotError::new(
                "Recovery cannot carry edited chart XML in the authority base",
            ));
        }
        let mut writer = Writer::new();
        base.bootstrap_client_id.write(&mut writer);
        snapshot::CalculationSettings(base.date_system, base.full_precision, base.iterate)
            .write(&mut writer);
        base.defined_names.write(&mut writer);
        base.fingerprint.write(&mut writer);
        base.fingerprints.write(&mut writer);
        base.freeze_panes.write(&mut writer);
        base.formats
            .iter()
            .map(snapshot::LegacyFormat::from)
            .collect::<Vec<_>>()
            .write(&mut writer);
        base.col_styles.write(&mut writer);
        base.hyperlinks.write(&mut writer);
        base.charts.write(&mut writer);
        base.hidden_dimensions.write(&mut writer);
        base.shared_strings.write(&mut writer);
        base.tables.write(&mut writer);
        let styles = serde_json::to_vec(&base.styles)
            .map_err(|error| crate::xlsx::snapshot::SnapshotError::new(error.to_string()))?;
        writer.bytes(&styles);
        let update = self.encode_state_as_update_v1();
        writer.var_usize(update.len());
        let mut tail = Writer::new();
        base.row_styles.write(&mut tail);
        let gridless = base.formats.iter().any(|format| format.hide_gridlines);
        let sized = gridless
            || base.formats.iter().any(|format| {
                format.default_col_width.is_some() || format.base_col_width.is_some()
            });
        if sized
            || base.auto_filters.iter().any(Option::is_some)
            || base
                .conditional_formats
                .iter()
                .any(|formats| !formats.is_empty())
        {
            let formats = serde_json::to_vec(&base.conditional_formats)
                .map_err(|error| crate::xlsx::snapshot::SnapshotError::new(error.to_string()))?;
            tail.bytes(&formats);
            if sized || base.auto_filters.iter().any(Option::is_some) {
                let filters = serde_json::to_vec(&base.auto_filters)
                    .map_err(|error| crate::xlsx::snapshot::SnapshotError::new(error.to_string()))?;
                tail.bytes(&filters);
            }
            if sized {
                base.formats
                    .iter()
                    .map(|format| (format.default_col_width, format.base_col_width))
                    .collect::<Vec<_>>()
                    .write(&mut tail);
            }
            if gridless {
                base.formats
                    .iter()
                    .map(|format| format.hide_gridlines)
                    .collect::<Vec<_>>()
                    .write(&mut tail);
            }
        }
        Ok([writer.into_bytes(), update, tail.into_bytes()])
    }

    pub(crate) fn restore_full_precision(&mut self, full_precision: bool) {
        if self.base.full_precision != Some(full_precision) {
            Arc::make_mut(&mut self.base).full_precision = Some(full_precision);
        }
    }

    pub(crate) fn full_precision_setting(&self) -> Option<bool> {
        self.base.full_precision
    }

    pub(crate) fn iterate_setting(&self) -> Option<bool> {
        self.base.iterate.then_some(true)
    }

    pub(crate) fn restore_iterate(&mut self, iterate: bool) {
        if self.base.iterate != iterate {
            Arc::make_mut(&mut self.base).iterate = iterate;
        }
    }

    /// `row_styles` reads the row defaults that follow the Yrs state; a state
    /// releases before them encoded ends there.
    pub(crate) fn restore_recovery_state(
        bytes: &[u8],
        client_id: u64,
        next_sheet_id: u64,
        row_styles: bool,
        collaborative: bool,
    ) -> crate::xlsx::snapshot::SnapshotResult<Self> {
        use crate::xlsx::snapshot::SnapshotError;
        use crate::xlsx::snapshot::wire::Reader;
        use snapshot::Codec;
        if client_id > MAX_SAFE_CLIENT_ID {
            return Err(SnapshotError::new("Recovery client id is out of range"));
        }
        let mut reader = Reader::new(bytes);
        let bootstrap_client_id = Codec::read(&mut reader)?;
        let snapshot::CalculationSettings(date_system, full_precision, iterate) =
            Codec::read(&mut reader)?;
        let mut base = WorkbookBase {
            bootstrap_client_id,
            date_system,
            full_precision,
            iterate,
            defined_names: Codec::read(&mut reader)?,
            fingerprint: Codec::read(&mut reader)?,
            fingerprints: Codec::read(&mut reader)?,
            freeze_panes: Codec::read(&mut reader)?,
            formats: Vec::<snapshot::LegacyFormat>::read(&mut reader)?
                .into_iter()
                .map(SheetFormat::from)
                .collect(),
            col_styles: Codec::read(&mut reader)?,
            row_styles: Vec::new(),
            conditional_formats: Vec::new(),
            auto_filters: Vec::new(),
            hyperlinks: Codec::read(&mut reader)?,
            charts: Codec::read(&mut reader)?,
            hidden_dimensions: Codec::read(&mut reader)?,
            shared_strings: Codec::read(&mut reader)?,
            tables: Codec::read(&mut reader)?,
            styles: serde_json::from_str(reader.str()?)
                .map_err(|error| SnapshotError::new(error.to_string()))?,
        };
        if client_id == base.bootstrap_client_id {
            return Err(SnapshotError::new(
                "Recovery client id conflicts with the base",
            ));
        }
        let update = reader.bytes()?;
        if row_styles {
            base.row_styles = Codec::read(&mut reader)?;
            if !reader.is_empty() {
                base.conditional_formats = serde_json::from_str(reader.str()?)
                    .map_err(|error| SnapshotError::new(error.to_string()))?;
            }
        }
        if !reader.is_empty() {
            base.auto_filters = serde_json::from_str(reader.str()?)
                .map_err(|error| SnapshotError::new(error.to_string()))?;
        }
        if !reader.is_empty() {
            let defaults = Vec::<(Option<f64>, Option<u32>)>::read(&mut reader)?;
            if defaults.len() != base.formats.len() {
                return Err(SnapshotError::new(
                    "Recovery column defaults do not match the sheets",
                ));
            }
            for (format, (width, digits)) in base.formats.iter_mut().zip(defaults) {
                format.default_col_width = width;
                format.base_col_width = digits;
            }
        }
        if !reader.is_empty() {
            let gridless: Vec<bool> = Codec::read(&mut reader)?;
            if gridless.len() != base.formats.len() {
                return Err(SnapshotError::new(
                    "Recovery gridlines sheet count mismatch",
                ));
            }
            for (format, hidden) in base.formats.iter_mut().zip(gridless) {
                format.hide_gridlines = hidden;
            }
        }
        reader.finish()?;
        let doc = loop {
            let candidate = Doc::new();
            let id = candidate.client_id();
            if id.get() == client_id || id.get() == base.bootstrap_client_id {
                continue;
            }
            hydrate_local_doc(&candidate, update).map_err(SnapshotError::new)?;
            let existing_client = candidate.transact().state_vector().contains_client(&id);
            if !existing_client {
                break candidate;
            }
        };
        if has_pending(&doc) {
            return Err(SnapshotError::new(
                "Recovery authority has unresolved Yrs state",
            ));
        }
        let mut authority = Self::hydrated(doc, Arc::new(base), next_sheet_id);
        authority.collaborative = collaborative;
        authority.strict_materialize().map_err(SnapshotError::new)?;
        Ok(authority)
    }

    fn hydrated(doc: Doc, base: Arc<WorkbookBase>, next_sheet_id: u64) -> Self {
        let snapshot_revision = Arc::new(AtomicU64::new(0));
        let projection_valid = observe_projection(&doc, snapshot_revision.clone());
        Self {
            doc,
            projection_valid,
            plain_style_cells: AtomicU64::new(u64::MAX),
            snapshot_revision,
            base,
            history: SheetOrderHistory::default(),
            next_sheet_id,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            collaborative: false,
        }
    }

    /// A replica of this one's document kind and base over `doc`.
    fn hydrated_alike(&self, doc: Doc) -> Self {
        Self {
            collaborative: self.collaborative,
            ..Self::hydrated(doc, self.base.clone(), self.next_sheet_id)
        }
    }

    #[cfg_attr(not(any()), allow(dead_code))]
    pub(crate) fn from_source(
        model: &WorkbookModel,
        client_id: Option<u64>,
        legacy_dimensions: &[crate::xlsx_parse::LegacySheetDimensions],
        legacy_styles: Option<&Stylesheet>,
    ) -> Result<Self, AuthorityError> {
        Self::from_source_with_projection(model, client_id, legacy_dimensions, legacy_styles, &[])
            .map(|(authority, _, _)| authority)
    }

    pub(crate) fn check_source_admission(model: &WorkbookModel) -> Result<(), String> {
        let (key, payload) = cell_format_entry(&CellFormat::default())?;
        decode_cell_format_entry(&key, &payload)?;
        for entry in source_style_entries(&model.styles, style_entry) {
            let (key, payload) = entry?;
            decode_cell_format_entry(&key, &payload)?;
        }
        for sheet in &model.sheets {
            check_hyperlink_state_size(&encode_hyperlinks(&sheet.hyperlinks)?)?;
            check_chart_state_size(&encode_charts(&sheet.charts)?)?;
        }
        Ok(())
    }

    pub(crate) fn from_source_with_projection(
        model: &WorkbookModel,
        client_id: Option<u64>,
        legacy_dimensions: &[crate::xlsx_parse::LegacySheetDimensions],
        legacy_styles: Option<&Stylesheet>,
        legacy_style_readings: &[Stylesheet],
    ) -> Result<(Self, WorkbookModel, WorkbookStructure), AuthorityError> {
        Self::from_source_with_seed_chunk(
            model,
            client_id,
            legacy_dimensions,
            legacy_styles,
            legacy_style_readings,
            SEED_CHUNK,
        )
    }

    fn from_source_with_seed_chunk(
        model: &WorkbookModel,
        client_id: Option<u64>,
        legacy_dimensions: &[crate::xlsx_parse::LegacySheetDimensions],
        legacy_styles: Option<&Stylesheet>,
        legacy_style_readings: &[Stylesheet],
        chunk: usize,
    ) -> Result<(Self, WorkbookModel, WorkbookStructure), AuthorityError> {
        let base = WorkbookBase::from_model_with_style_readings(
            model,
            legacy_dimensions,
            legacy_styles,
            legacy_style_readings,
        )
        .map_err(AuthorityError::InvalidState)?;
        crate::xlsx_model::open_timing! {
            let _timing = crate::xlsx_model::open_timing::span("authority_rest");
        }
        if client_id == Some(base.bootstrap_client_id) {
            return Err(AuthorityError::ClientIdConflict(base.bootstrap_client_id));
        }

        let doc = match client_id {
            Some(client_id) => Doc::with_client_id(client_id),
            None => loop {
                let candidate = Doc::new();
                if candidate.client_id().get() != base.bootstrap_client_id {
                    break candidate;
                }
            },
        };
        let bootstrap = Doc::with_client_id(base.bootstrap_client_id);
        let keys = (0..model.sheets.len())
            .map(|index| format!("sheet:{index}"))
            .collect::<Vec<_>>();
        let mut updates = Vec::new();
        let flush = |update: Vec<u8>| {
            updates.push(update);
            Ok(())
        };
        crate::xlsx_model::open_timing! {
            let timing_seed = crate::xlsx_model::open_timing::span("authority_seed");
        }
        seed_in_chunks(&bootstrap, &base, model, &keys, style_entry, chunk, flush)
            .map_err(AuthorityError::InvalidState)?;
        drop(bootstrap);
        crate::xlsx_model::open_timing! {
            drop(timing_seed);
            let timing_hydrate = crate::xlsx_model::open_timing::span("authority_hydrate");
        }
        for update in updates {
            hydrate_local_doc(&doc, &update).map_err(AuthorityError::InvalidState)?;
            crate::xlsx_model::progress::pulse();
        }
        let mut authority = Self::hydrated(doc, Arc::new(base), 0);
        authority.collaborative = client_id.is_some();
        crate::xlsx_model::open_timing! {
            drop(timing_hydrate);
            let _timing_projection = crate::xlsx_model::open_timing::span("authority_projection");
        }
        let (model, structure) = authority
            .strict_materialize()
            .map_err(AuthorityError::InvalidState)?;
        Ok((authority, model, structure))
    }

    pub(crate) fn client_id(&self) -> u64 {
        self.doc.client_id().get()
    }

    /// The name table every replica opened, which a collaborative edit leaves
    /// alone.
    pub(crate) fn source_defined_names(&self) -> &[DefinedName] {
        &self.base.defined_names
    }

    /// The filter the source holds for the sheet at `index`. Appended sheets
    /// follow every source sheet, so past those there is none.
    pub(crate) fn source_auto_filter(&self, index: usize) -> Option<&crate::xlsx_model::AutoFilter> {
        self.base.auto_filters.get(index)?.as_ref()
    }

    pub(crate) fn keeps_table_headers(&self, model: &WorkbookModel) -> Result<bool, String> {
        if self.base.tables.iter().all(|table| table.header_rows == 0) {
            return Ok(true);
        }
        let txn = self.doc.transact();
        let order = txn.get_array(SHEET_ORDER).ok_or("missing sheet order")?;
        let keys = sheet_keys(&order, &txn)?;
        let sheets = txn.get_map(SHEETS).ok_or("missing sheet map")?;
        for table in self
            .base
            .tables
            .iter()
            .filter(|table| table.header_rows != 0)
        {
            let sheet = keys
                .get(table.sheet.0 as usize)
                .and_then(|key| sheets.get(&txn, key))
                .and_then(|sheet| sheet.cast::<MapRef>().ok())
                .ok_or("missing table worksheet")?;
            let contents = nested_map(&sheet, &txn, CONTENTS)?;
            let projected = model.sheet(table.sheet).ok_or("missing table worksheet")?;
            for col in table.range.start.col..=table.range.end.col {
                let at = CellRef::new(table.range.start.row, col);
                let before = match contents.get(&txn, &cell_key(at)) {
                    Some(Out::Any(value)) => Some(content_from_any(&value)?),
                    Some(_) => return Err("table header content is not an atomic value".into()),
                    None => None,
                };
                let after = projected
                    .cell(at)
                    .filter(|cell| cell.formula.is_some() || cell.value != CellValue::Empty);
                if !authored_content_equal(before.as_ref(), after) {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// What a sheet's rules read as with no overlay.
    fn baseline_rules<T: ReadTxn>(
        &self,
        sheet: &MapRef,
        txn: &T,
        key: &str,
    ) -> Result<Vec<ConditionalFormatting>, String> {
        let fallback = base_sheet_index(key)
            .and_then(|base| self.base.conditional_formats.get(base))
            .map(Vec::as_slice)
            .unwrap_or_default();
        baseline_conditional_formats(sheet, txn, fallback)
    }

    /// The names stored under a scope none of `keys` is. Each carries a sheet index
    /// past the table's, one apiece: nothing shows them, and any of them shows with
    /// no further check once its sheet arrives.
    pub(crate) fn dormant_defined_names(
        &self,
        keys: &[String],
    ) -> Result<Vec<DefinedName>, AuthorityError> {
        dormant_names(&self.doc.transact(), keys).map_err(AuthorityError::InvalidState)
    }

    /// Whether this state reads the workbook's own entries for builtin ids as
    /// the builtins.
    pub(crate) fn reads_builtin_number_formats(&self) -> bool {
        self.schema_version()
            .is_ok_and(|version| reads_builtins(version, &self.base.styles))
    }

    pub(crate) fn inherit_xf_xml_markers(&mut self, source: &Stylesheet) {
        if !self.base.styles.has_xf_xml_markers() {
            Arc::make_mut(&mut self.base)
                .styles
                .inherit_xf_xml_markers(source);
        }
    }

    pub(crate) fn snapshot_revision(&self) -> u64 {
        self.snapshot_revision.load(Ordering::Relaxed)
    }

    pub(crate) fn snapshot_projection_valid(&self) -> crate::xlsx::snapshot::SnapshotResult<bool> {
        let _transaction = self.doc.try_transact().map_err(|_| {
            crate::xlsx::snapshot::SnapshotError::new("snapshot authority has an active transaction")
        })?;
        if !self.history.undo.is_empty()
            || !self.history.redo.is_empty()
            || !self.undo_stack.is_empty()
            || !self.redo_stack.is_empty()
            || self.next_sheet_id != 0
            || has_pending(&self.doc)
        {
            return Err(crate::xlsx::snapshot::SnapshotError::new(
                "snapshot authority is not at the initial boundary",
            ));
        }
        self.base.styles.snapshot_field_counts();
        Ok(self.projection_valid.load(Ordering::Relaxed))
    }

    pub(crate) fn set_snapshot_projection_valid(&mut self, valid: bool) {
        if valid
            && (!self.projection_valid.load(Ordering::Relaxed)
                || self.plain_style_cells.load(Ordering::Relaxed) == u64::MAX)
        {
            let count = self.count_plain_style_cells().unwrap_or(u64::MAX);
            self.plain_style_cells.store(count, Ordering::Relaxed);
        } else if !valid {
            self.plain_style_cells.store(u64::MAX, Ordering::Relaxed);
        }
        self.projection_valid.store(valid, Ordering::Relaxed);
    }

    fn count_plain_style_cells(&self) -> Result<u64, String> {
        let version = self.schema_version()?;
        let txn = self.doc.transact();
        let cell_formats = txn
            .get_map(CELL_FORMATS)
            .ok_or_else(|| "missing cell format catalog".to_string())?;
        let (_, indices) =
            materialize_cell_formats(&cell_formats, &txn, &self.base.styles, version)?;
        let order = txn
            .get_array(SHEET_ORDER)
            .ok_or_else(|| "missing sheet order".to_string())?;
        let sheets = txn
            .get_map(SHEETS)
            .ok_or_else(|| "missing sheet map".to_string())?;
        let mut count = 0u64;
        for key in sheet_keys(&order, &txn)? {
            let sheet = sheets
                .get(&txn, &key)
                .and_then(|value| value.cast::<MapRef>().ok())
                .ok_or_else(|| format!("missing sheet {key}"))?;
            let styles = nested_map(&sheet, &txn, STYLES)?;
            for (key, value) in styles.iter(&txn) {
                let style = value
                    .cast::<String>()
                    .map_err(|_| format!("cell style {key} is not a string"))?;
                let index = indices
                    .get(&style)
                    .ok_or_else(|| format!("cell style {key} references an unknown format"))?;
                if index.is_none() {
                    count = count
                        .checked_add(1)
                        .ok_or_else(|| "plain style cell count is too large".to_string())?;
                }
            }
        }
        Ok(count)
    }

    pub(crate) fn state_vector_entries(&self) -> usize {
        self.doc.transact().state_vector().len()
    }

    pub(crate) fn materialize(&self) -> Result<WorkbookModel, AuthorityError> {
        self.materialize_internal(false)
            .map(|(model, _)| model)
            .map_err(AuthorityError::InvalidState)
    }

    pub(crate) fn structure(&self) -> Result<WorkbookStructure, AuthorityError> {
        self.materialize_internal(false)
            .map(|(_, structure)| structure)
            .map_err(AuthorityError::InvalidState)
    }

    pub(crate) fn apply_ops_with_update(
        &mut self,
        ops: &[Op],
        origin: SyncOrigin,
        styles: &Stylesheet,
        encode_update: bool,
    ) -> Result<Option<Vec<u8>>, AuthorityError> {
        self.apply_ops_with_merge_edits(ops, origin, styles, encode_update, false, None)
    }

    fn apply_ops_with_merge_edits(
        &mut self,
        ops: &[Op],
        origin: SyncOrigin,
        styles: &Stylesheet,
        encode_update: bool,
        collaborative: bool,
        replica: Option<ReplicaOverlay<'_>>,
    ) -> Result<Option<Vec<u8>>, AuthorityError> {
        let state_vector =
            encode_update.then(|| (self.doc.transact().state_vector(), self.snapshot_revision()));
        if let Some(prepared) = self.prepare_set_cell_sync(ops, styles)
            && let Ok((keys, history)) =
                self.plan_sheet_keys(&prepared.keys, ops, prepared.keys.len(), origin)
            && keys == prepared.keys
            && self.validate_sync_state(&prepared.keys, &keys).is_ok()
        {
            let mut txn = self.doc.transact_mut_with(origin.as_str());
            sync_cell_formats(&prepared.cell_formats, &mut txn, &prepared.styles)
                .map_err(AuthorityError::InvalidState)?;
            sync_authored_cell(&prepared.sheet_map, &mut txn, &prepared.sheet, prepared.at)
                .map_err(AuthorityError::InvalidState)?;
            if prepared.formatted {
                sync_cell_format(
                    &prepared.sheet_map,
                    &mut txn,
                    &prepared.sheet,
                    &prepared.styles,
                    prepared.at,
                )
                .map_err(AuthorityError::InvalidState)?;
            }
            drop(txn);
            self.apply_history(history);
            if let Some(count) = prepared.plain_style_cells {
                self.plain_style_cells.store(count, Ordering::Relaxed);
            }
            self.projection_valid.store(true, Ordering::Relaxed);
            #[cfg(any())]
            FAST_SET_CELL_COUNT.set(FAST_SET_CELL_COUNT.get() + 1);
            return Ok(self.encode_ops_update(state_vector));
        }
        let (mut model, structure) = self
            .materialize_internal(false)
            .map_err(AuthorityError::InvalidState)?;
        let dimensions = replica.as_ref().map(|_| dimension_changes(ops));
        if let (Some(replica), Some(dimensions)) = (&replica, &dimensions) {
            for &index in dimensions.keys() {
                let Some(key) = structure.sheet_keys.get(index) else {
                    continue;
                };
                let prior = if replica.keys.get(index) == Some(key) {
                    Some(index)
                } else {
                    replica.keys.iter().position(|prior| prior == key)
                };
                if let Some(prior) = prior.and_then(|index| replica.model.sheets.get(index)) {
                    model.sheets[index].hidden_row_heights = prior.hidden_row_heights.clone();
                    model.sheets[index].hidden_col_widths = prior.hidden_col_widths.clone();
                }
            }
        }
        let plain_cell_baseline = if let [Op::SetCell { sheet, at, .. }] = ops {
            let was_plain = model
                .sheet(*sheet)
                .and_then(|sheet| sheet.cell(*at))
                .and_then(|cell| cell.style)
                .map(|index| style_needs_plain(&model.styles, index, &self.base.styles))
                .transpose()
                .map_err(AuthorityError::InvalidState)?
                .unwrap_or(false);
            self.plain_style_cells
                .load(Ordering::Relaxed)
                .checked_sub(u64::from(was_plain))
        } else {
            None
        };
        model.styles.bind_plain_xf();
        let ops =
            remap_styles(ops, styles, &mut model.styles).map_err(AuthorityError::InvalidState)?;
        let ops = ops.as_ref();
        let authored_styles = ops
            .iter()
            .filter_map(|op| match op {
                Op::SetCell { sheet, at, .. } => Some((
                    (sheet.0, *at),
                    model
                        .sheet(*sheet)
                        .and_then(|sheet| sheet.cell(*at))
                        .and_then(|cell| cell.style),
                )),
                _ => None,
            })
            .collect::<HashMap<_, _>>();
        let mut rewritten = HashSet::new();
        let mut batch = crate::xlsx_ops::InPlaceBatch::without_inverse(&mut model)
            .with_cell_restoration(matches!(origin, SyncOrigin::Undo | SyncOrigin::Redo));
        for op in ops {
            batch
                .apply_with_inverse(op, |inverse| {
                    for restored in inverse {
                        if let Op::RestoreTableColumn { formulas, .. } = restored {
                            rewritten.extend(formulas.iter().map(|(sheet, at, _)| (*sheet, *at)));
                        }
                    }
                })
                .map_err(|error| {
                    AuthorityError::InvalidState(format!(
                        "cannot apply local operation to authored state: {error}"
                    ))
                })?;
        }
        if !collaborative && self.base.defined_names != model.defined_names {
            Arc::make_mut(&mut self.base).defined_names = model.defined_names.clone();
        }
        let plain_style_cells =
            if let (Some(count), [Op::SetCell { cell, .. }]) = (plain_cell_baseline, ops) {
                let is_plain = cell
                    .style
                    .map(|index| style_needs_plain(&model.styles, index, &self.base.styles))
                    .transpose()
                    .map_err(AuthorityError::InvalidState)?
                    .unwrap_or(false);
                count.checked_add(u64::from(is_plain))
            } else {
                None
            };
        self.sync_model(
            &model,
            ops,
            origin,
            &authored_styles,
            &rewritten,
            collaborative,
        )
        .map_err(AuthorityError::InvalidState)?;
        if let (Some(replica), Some(dimensions)) = (replica, dimensions) {
            for (index, changes) in dimensions {
                let sizes = HiddenSizes::take(&mut model.sheets[index]);
                replica
                    .hidden_sizes
                    .insert(index, AuthoredDimensions { sizes, changes });
            }
        }
        if !collaborative && self.base.tables != model.tables {
            Arc::make_mut(&mut self.base).tables = model.tables.clone();
        }
        if let [Op::SetCell { at, cell, .. }] = ops
            && at.row < MAX_ROWS
            && at.col < MAX_COLS
            && !matches!(cell.value, CellValue::Number { value } if !value.is_finite())
        {
            self.plain_style_cells
                .store(plain_style_cells.unwrap_or(u64::MAX), Ordering::Relaxed);
            self.projection_valid.store(true, Ordering::Relaxed);
        }
        Ok(self.encode_ops_update(state_vector))
    }

    /// A diff always carries the document's whole delete set, which the seed
    /// makes non-empty, so only the revision says whether anything happened.
    fn encode_ops_update(&self, before: Option<(StateVector, u64)>) -> Option<Vec<u8>> {
        let (state_vector, revision) = before?;
        #[cfg(any())]
        LOCAL_UPDATE_ENCODINGS.set(LOCAL_UPDATE_ENCODINGS.get() + 1);
        let update = self.doc.transact().encode_diff_v1(&state_vector);
        (self.snapshot_revision() != revision).then_some(update)
    }

    fn prepare_set_cell_sync(&self, ops: &[Op], source: &Stylesheet) -> Option<SetCellSync> {
        #[cfg(any())]
        if force_full_materialization() {
            return None;
        }
        let [Op::SetCell { sheet, at, cell }] = ops else {
            return None;
        };
        if crate::xlsx_ops::table_header_at(&self.base.tables, *sheet, *at).is_some() {
            return None;
        }
        let count = self.plain_style_cells.load(Ordering::Relaxed);
        let version = self.schema_version().ok()?;
        if !self.projection_valid.load(Ordering::Relaxed)
            || count == u64::MAX
            || at.row >= MAX_ROWS
            || at.col >= MAX_COLS
            || matches!(cell.value, CellValue::Number { value } if !value.is_finite())
            || version != current_schema_version(&self.base.styles)
            || !self.has_current_base_fingerprint()
        {
            return None;
        }
        let txn = self.doc.transact();
        let cell_formats = txn.get_map(CELL_FORMATS)?;
        let (mut styles, indices) =
            materialize_cell_formats(&cell_formats, &txn, &self.base.styles, version).ok()?;
        let plain = (count != 0).then(|| styles.plain_xf());
        styles.bind_plain_xf();
        let order = txn.get_array(SHEET_ORDER)?;
        let keys = sheet_keys(&order, &txn).ok()?;
        let key = keys.get(sheet.0 as usize)?;
        let sheets = txn.get_map(SHEETS)?;
        let sheet_map = sheets.get(&txn, key)?.cast::<MapRef>().ok()?;
        let contents = nested_map(&sheet_map, &txn, CONTENTS).ok()?;
        let key = cell_key(*at);
        match contents.get(&txn, &key) {
            Some(Out::Any(value)) => {
                content_from_any(&value).ok()?;
            }
            Some(_) => return None,
            None => {}
        }
        let authored_styles = nested_map(&sheet_map, &txn, STYLES).ok()?;
        let authored_style = match authored_styles.get(&txn, &key) {
            Some(value) => Some(value.cast::<String>().ok()?),
            None => None,
        };
        let current_style = match authored_style.as_ref() {
            Some(key) => Some((*indices.get(key)?).or(plain)?),
            None => None,
        };
        let remapped = remap_styles(ops, source, &mut styles).ok()?;
        let Op::SetCell { cell, .. } = &remapped[0] else {
            return None;
        };
        cell_format_entry(&CellFormat::default()).ok()?;
        for index in 0..styles.cell_xfs.len() {
            style_entry(&styles, u32::try_from(index).ok()?).ok()?;
        }
        let formatted = cell.style != current_style;
        let was_plain = authored_style
            .as_ref()
            .is_some_and(|key| indices.get(key) == Some(&None));
        let is_plain = if formatted {
            cell.style
                .map(|index| style_needs_plain(&styles, index, &self.base.styles))
                .transpose()
                .ok()?
                .unwrap_or(false)
        } else {
            was_plain
        };
        let plain_style_cells = Some(
            count
                .checked_sub(u64::from(was_plain))?
                .checked_add(u64::from(is_plain))?,
        );
        let mut target = Sheet::default();
        target.set_cell(*at, cell.clone().into());
        Some(SetCellSync {
            keys,
            sheet_map,
            cell_formats,
            styles,
            sheet: target,
            at: *at,
            formatted,
            plain_style_cells,
        })
    }

    pub(crate) fn prepare_range_format_sync(
        &self,
        ops: &[Op],
        origin: SyncOrigin,
    ) -> Option<RangeFormatSync> {
        #[cfg(any())]
        if force_full_materialization() {
            return None;
        }
        let [op] = ops else {
            return None;
        };
        let (sheet, range) = match op {
            Op::PatchRangeStyle { sheet, range, .. }
            | Op::SetRangeNumberFormat { sheet, range, .. } => (*sheet, *range),
            _ => return None,
        };
        let plain_style_cells = self.plain_style_cells.load(Ordering::Relaxed);
        let version = self.schema_version().ok()?;
        if !matches!(origin, SyncOrigin::User | SyncOrigin::Agent)
            || !self.projection_valid.load(Ordering::Relaxed)
            || plain_style_cells == u64::MAX
            || version != current_schema_version(&self.base.styles)
            || !self.has_current_base_fingerprint()
            || range.start.row > range.end.row
            || range.start.col > range.end.col
            || range.end.row >= MAX_ROWS
            || range.end.col >= MAX_COLS
            || (u64::from(range.end.row - range.start.row) + 1)
                * (u64::from(range.end.col - range.start.col) + 1)
                > crate::xlsx::workbook::MAX_RANGE_CELLS
        {
            return None;
        }
        let txn = self.doc.transact();
        let cell_formats = txn.get_map(CELL_FORMATS)?;
        let (mut stylesheet, indices) =
            materialize_cell_formats(&cell_formats, &txn, &self.base.styles, version).ok()?;
        let plain = (plain_style_cells != 0).then(|| stylesheet.plain_xf());
        stylesheet.bind_plain_xf();
        let order = txn.get_array(SHEET_ORDER)?;
        let keys = sheet_keys(&order, &txn).ok()?;
        self.validate_sync_state(&keys, &keys).ok()?;
        let key = keys.get(sheet.0 as usize)?;
        let sheets = txn.get_map(SHEETS)?;
        let sheet_map = sheets.get(&txn, key)?.cast::<MapRef>().ok()?;
        let contents = nested_map(&sheet_map, &txn, CONTENTS).ok()?;
        let styles = nested_map(&sheet_map, &txn, STYLES).ok()?;
        let mut target = Sheet::default();
        if let Some(base) = base_sheet_index(key) {
            target.col_styles = self.base.col_styles.get(base).cloned().unwrap_or_default();
            target.row_styles = self.base.row_styles.get(base).cloned().unwrap_or_default();
        }
        materialize_style_defaults(&mut target, &sheet_map, &txn).ok()?;
        let mut previous_plain = 0;
        for row in range.start.row..=range.end.row {
            for col in range.start.col..=range.end.col {
                let at = CellRef::new(row, col);
                let key = cell_key(at);
                let mut cell = match contents.get(&txn, &key) {
                    Some(Out::Any(value)) => Some(content_from_any(&value).ok()?),
                    Some(_) => return None,
                    None => None,
                };
                if let Some(value) = styles.get(&txn, &key) {
                    let key = value.cast::<String>().ok()?;
                    let index = *indices.get(&key)?;
                    let style = match index {
                        Some(index) => index,
                        None => {
                            previous_plain += 1;
                            plain?
                        }
                    };
                    cell.get_or_insert_default().style = Some(style);
                }
                if let Some(cell) = cell {
                    target.set_cell(at, cell);
                }
            }
        }
        let mut model = WorkbookModel {
            styles: stylesheet,
            sheets: vec![target],
            ..WorkbookModel::default()
        };
        let mut op = op.clone();
        match &mut op {
            Op::PatchRangeStyle { sheet, .. } | Op::SetRangeNumberFormat { sheet, .. } => {
                *sheet = SheetId(0);
            }
            _ => return None,
        }
        crate::xlsx_ops::apply_in_place(&mut model, &op).ok()?;
        let mut formats = vec![cell_format_entry(&CellFormat::default()).ok()?];
        for index in 0..model.styles.cell_xfs.len() {
            let index = u32::try_from(index).ok()?;
            formats.push(style_entry(&model.styles, index).ok()?);
        }
        let mut catalog = read_cell_format_catalog(&cell_formats, &txn).ok()?;
        for (key, payload) in &formats {
            catalog.insert(key.clone(), decode_cell_format_entry(key, payload).ok()?);
        }
        let (_, next_indices) =
            materialize_cell_format_catalog(catalog, &self.base.styles, version).ok()?;
        let mut cells = Vec::new();
        let mut next_plain = 0;
        for row in range.start.row..=range.end.row {
            for col in range.start.col..=range.end.col {
                let at = CellRef::new(row, col);
                let index = model.sheets[0].cell(at).and_then(|cell| cell.style);
                let style = index
                    .map(|index| style_key(&model.styles, index))
                    .transpose()
                    .ok()?;
                if style
                    .as_ref()
                    .is_some_and(|key| next_indices.get(key) == Some(&None))
                {
                    next_plain += 1;
                }
                cells.push((cell_key(at), style.map(Any::from)));
            }
        }
        Some(RangeFormatSync {
            revision: self.snapshot_revision.load(Ordering::Relaxed),
            cell_formats,
            formats,
            styles,
            cells,
            sheet_order: SheetOrderEntry {
                before: keys.clone(),
                after: keys,
            },
            plain_style_cells: plain_style_cells
                .checked_sub(previous_plain)?
                .checked_add(next_plain)?,
        })
    }

    pub(crate) fn commit_range_format_sync(
        &mut self,
        prepared: RangeFormatSync,
        history: LocalHistory,
    ) -> Result<Option<Vec<u8>>, AuthorityError> {
        if self.snapshot_revision.load(Ordering::Relaxed) != prepared.revision {
            return Err(AuthorityError::InvalidState(
                "prepared range format baseline changed".into(),
            ));
        }
        let before = (self.doc.transact().state_vector(), self.snapshot_revision());
        let mut txn = self.doc.transact_mut_with(UNTRACKED_ORIGIN);
        for (key, payload) in prepared.formats {
            prepared.cell_formats.try_update(&mut txn, key, payload);
        }
        for (key, style) in prepared.cells {
            sync_optional(&prepared.styles, &mut txn, &key, style);
        }
        drop(txn);
        if history == LocalHistory::SheetOrder {
            self.apply_history(HistoryAction::Push(prepared.sheet_order));
        }
        self.plain_style_cells
            .store(prepared.plain_style_cells, Ordering::Relaxed);
        self.projection_valid.store(true, Ordering::Relaxed);
        #[cfg(any())]
        FAST_RANGE_FORMAT_COUNT.set(FAST_RANGE_FORMAT_COUNT.get() + 1);
        Ok(self.encode_ops_update(Some(before)))
    }

    pub(crate) fn encode_state_vector_v1(&self) -> Vec<u8> {
        #[cfg(any())]
        SNAPSHOT_VECTOR_ENCODINGS.set(SNAPSHOT_VECTOR_ENCODINGS.get() + 1);
        let state_vector = self.doc.transact().state_vector();
        let mut entries = state_vector
            .iter()
            .map(|(client, clock)| (client.get(), *clock))
            .collect::<Vec<_>>();
        entries.sort_unstable();
        let mut encoder = EncoderV1::new();
        encoder.write_var(entries.len());
        for (client, clock) in entries {
            encoder.write_var(client);
            encoder.write_var(clock);
        }
        encoder.to_vec()
    }

    pub(crate) fn encode_state_as_update_v1(&self) -> Vec<u8> {
        self.doc
            .transact()
            .encode_state_as_update_v1(&StateVector::default())
    }

    pub(crate) fn encode_diff_v1(
        &self,
        remote_state_vector: &[u8],
    ) -> Result<Vec<u8>, AuthorityError> {
        let state_vector = decode_state_vector_v1(remote_state_vector)
            .map_err(AuthorityError::InvalidStateVector)?;
        Ok(self.doc.transact().encode_diff_v1(&state_vector))
    }

    pub(crate) fn snapshot_replacement_with_legacy_styles(
        &self,
        update: &[u8],
        legacy_styles: impl FnOnce() -> Option<crate::xlsx_parse::LegacyStyleReadings>,
    ) -> SnapshotAdoption {
        if !self.is_pristine() {
            return SnapshotAdoption::NotApplicable;
        }
        let doc = Doc::with_client_id(self.client_id());
        if hydrate_doc(&doc, update).is_err() {
            return SnapshotAdoption::NotApplicable;
        }
        let mut candidate = self.hydrated_alike(doc);
        if !candidate.is_whole_document() {
            return SnapshotAdoption::NotApplicable;
        }
        let accepted = candidate
            .schema_version()
            .ok()
            .zip(candidate.state_fingerprint())
            .is_some_and(|(version, fingerprint)| {
                self.base.accepts_fingerprint(version, &fingerprint)
            });
        if !accepted
            && let Some(legacy) = legacy_styles()
            && let Ok(base) = WorkbookBase::from_model_with_style_readings(
                &legacy.workbook,
                &legacy.dimensions,
                None,
                &legacy.styles,
            )
        {
            Arc::make_mut(&mut candidate.base)
                .fingerprints
                .merge(base.fingerprints);
        }
        let released = candidate.holds_released_reading();
        if let Err(error) = candidate.upgrade_schema_from(Some(&self.doc)) {
            return SnapshotAdoption::Incompatible(error);
        }
        if released && let Err(error) = candidate.keep_released_source_formats(self) {
            return SnapshotAdoption::Incompatible(error);
        }
        if let Err(error) = candidate.keep_source_italic(self) {
            return SnapshotAdoption::Incompatible(error);
        }
        match candidate.strict_materialize() {
            Err(error) => SnapshotAdoption::Incompatible(error),
            Ok(_) => SnapshotAdoption::Replacement(Box::new(candidate)),
        }
    }

    fn holds_released_reading(&self) -> bool {
        fingerprint_reading(&self.base.fingerprint).as_written()
            && !self
                .state_fingerprint()
                .is_some_and(|fingerprint| fingerprint_reading(&fingerprint).as_written())
    }

    /// Points each sheet's conditional formats back at the source's where an
    /// earlier release wrote them without italic or a bare fill, so the state
    /// reads as the source does.
    fn keep_source_italic(&self, source: &Self) -> Result<(), String> {
        let mut txn = self.doc.transact_mut_with(HYDRATE_ORIGIN);
        let source_txn = source.doc.transact();
        let source_sheets = source_txn
            .get_map(SHEETS)
            .ok_or_else(|| "missing sheet map".to_string())?;
        let sheets = txn
            .get_map(SHEETS)
            .ok_or_else(|| "missing sheet map".to_string())?;
        for key in sheets.keys(&txn).map(str::to_string).collect::<Vec<_>>() {
            let Some(sheet) = sheets
                .get(&txn, &key)
                .and_then(|value| value.cast::<MapRef>().ok())
            else {
                continue;
            };
            let Some(Out::Any(Any::String(restored))) = sheet.get(&txn, CONDITIONAL_FORMATS) else {
                continue;
            };
            let Some(Out::Any(Any::String(own))) = source_sheets
                .get(&source_txn, &key)
                .and_then(|value| value.cast::<MapRef>().ok())
                .and_then(|sheet| sheet.get(&source_txn, CONDITIONAL_FORMATS))
            else {
                continue;
            };
            if restored == own {
                continue;
            }
            let read = |json: &str| serde_json::from_str::<Vec<ConditionalFormatting>>(json).ok();
            if let (Some(restored), Some(original)) = (read(&restored), read(&own))
                && crate::xlsx_parse::keeps_source_conditional_formats(&restored, &original)
            {
                sheet.try_update(&mut txn, CONDITIONAL_FORMATS, own.to_string());
            }
        }
        Ok(())
    }

    /// Points each cell of a state a release before patterned fills wrote back
    /// at its own source format where that release held the format's released
    /// reading. The reading keeps its catalog entry, which that release's
    /// writers still reference.
    fn keep_released_source_formats(&self, source: &Self) -> Result<(), String> {
        use snapshot::ReleasedLayout;
        let base = styles_read_at(&self.base.styles, self.schema_version()?);
        let base = &*base;
        let renamed = keys_as_read(&self.base.styles, base)?;
        let mut sources = HashMap::new();
        for index in 0..base.cell_xfs.len() {
            let index =
                u32::try_from(index).map_err(|_| "cell format table is too large".to_string())?;
            let format = base.cell_format(Some(index));
            if format.fill.released_layout() && format.border.released_layout() {
                continue;
            }
            let (key, payload) = style_entry(base, index)?;
            sources.entry(key).or_insert((format, payload));
        }
        if sources.is_empty() {
            return Ok(());
        }
        let mut txn = self.doc.transact_mut_with(HYDRATE_ORIGIN);
        let catalog = txn
            .get_map(CELL_FORMATS)
            .ok_or_else(|| "missing cell format catalog".to_string())?;
        let source_txn = source.doc.transact();
        let source_sheets = source_txn
            .get_map(SHEETS)
            .ok_or_else(|| "missing sheet map".to_string())?;
        let sheets = txn
            .get_map(SHEETS)
            .ok_or_else(|| "missing sheet map".to_string())?;
        let mut restored_formats = HashMap::new();
        for key in sheets.keys(&txn).map(str::to_string).collect::<Vec<_>>() {
            let styles = sheets
                .get(&txn, &key)
                .and_then(|value| value.cast::<MapRef>().ok())
                .ok_or_else(|| format!("sheet {key} is not a map"))
                .and_then(|sheet| nested_map(&sheet, &txn, STYLES))?;
            let source_styles = source_sheets
                .get(&source_txn, &key)
                .and_then(|value| value.cast::<MapRef>().ok())
                .and_then(|sheet| nested_map(&sheet, &source_txn, STYLES).ok());
            let mut kept = Vec::new();
            for (cell, value) in styles.iter(&txn) {
                let restored = value
                    .cast::<String>()
                    .map_err(|_| format!("cell style {cell} is not a string"))?;
                let own = source_styles
                    .as_ref()
                    .and_then(|styles| styles.get(&source_txn, cell))
                    .and_then(|value| value.cast::<String>().ok())
                    .map(|own| renamed.get(&own).cloned().unwrap_or(own))
                    .filter(|own| *own != restored);
                let Some((own, (format, _))) =
                    own.and_then(|own| sources.get(&own).map(|source| (own, source)))
                else {
                    continue;
                };
                let current = restored_formats.entry(restored.clone()).or_insert_with(|| {
                    match catalog.get(&txn, &restored) {
                        Some(Out::Any(Any::String(payload))) => {
                            serde_json::from_str::<CellFormat>(&payload).ok()
                        }
                        _ => None,
                    }
                });
                let keeps = current.as_ref().is_some_and(|current| {
                    crate::xlsx_parse::keeps_source(current, format, true, released_format)
                });
                if keeps {
                    kept.push((cell.to_string(), own));
                }
            }
            for (cell, own) in kept {
                catalog.try_update(&mut txn, own.clone(), sources[&own].1.clone());
                styles.try_update(&mut txn, cell, own);
            }
        }
        Ok(())
    }

    /// Whether `update` holds a whole workbook seeded by another bootstrap
    /// than the one this replica's document grew from, which only
    /// `snapshot_replacement` may take into a pristine replica. Merged into an
    /// edited one, its seed would race this replica's seed for every shared
    /// key.
    pub(crate) fn seeds_another_bootstrap(&self, update: &[u8]) -> bool {
        let Ok(incoming) = decode_update_v1(update) else {
            return false;
        };
        let known = self.doc.transact().state_vector();
        if incoming
            .state_vector()
            .iter()
            .all(|(client, _)| known.contains_client(client))
        {
            return false;
        }
        let seeds = self.seed_clients(&known);
        let doc = Doc::with_client_id(self.client_id());
        if hydrate_doc(&doc, update).is_err() {
            return false;
        }
        let candidate = self.hydrated_alike(doc);
        candidate.is_whole_document()
            && !candidate
                .doc
                .transact()
                .state_vector()
                .iter()
                .any(|(client, _)| seeds.contains(&client.get()))
    }

    /// The bootstraps `state_vector` holds: this replica's own, or the one
    /// that seeded a snapshot it adopted, under any reading of the base it
    /// accepts.
    fn seed_clients(&self, state_vector: &StateVector) -> Vec<u64> {
        state_vector
            .iter()
            .map(|(client, _)| client.get())
            .filter(|client| {
                *client == self.base.bootstrap_client_id
                    || self.base.fingerprints.contains_client(*client)
            })
            .collect()
    }

    /// True while the replica still holds nothing but its own bootstrap, whose
    /// one deletion is the seed version the schema marker replaced.
    fn is_pristine(&self) -> bool {
        let txn = self.doc.transact();
        let state_vector = txn.state_vector();
        if state_vector.len() != 1
            || !state_vector
                .iter()
                .all(|(client, _)| client.get() == self.base.bootstrap_client_id)
        {
            return false;
        }
        let deleted = txn.snapshot().delete_set;
        if deleted.is_empty() {
            return true;
        }
        let Some(catalog) = txn.get_map(CELL_FORMATS) else {
            return false;
        };
        let seed_version = ID::new(
            ClientID::new(self.base.bootstrap_client_id),
            catalog.len(&txn) + 1,
        );
        deleted.len() == 1
            && deleted.contains(&seed_version)
            && deleted
                .iter()
                .all(|(_, ranges)| ranges.len() == 1 && ranges.iter().all(|range| range.len() == 1))
    }

    /// True when the document stands on its own rather than being the tail of
    /// someone else's — an incremental update hydrates into neither the roots
    /// nor the metadata a whole workbook carries.
    fn is_whole_document(&self) -> bool {
        let txn = self.doc.transact();
        if require_root_keys(&txn).is_err() {
            return false;
        }
        txn.get_map(META).is_some_and(|meta| {
            require_map_keys(
                &meta,
                &txn,
                &[BASE_FINGERPRINT, "schemaVersion", STRUCTURE_GENERATION],
                "workbook metadata",
            )
            .is_ok()
        })
    }

    /// `baseline` may carry this replica's already-encoded current state.
    pub(crate) fn stage_updates_v1(
        &self,
        updates: &[&[u8]],
        baseline: Option<&[u8]>,
    ) -> Result<StagedUpdate, AuthorityError> {
        if updates.is_empty() {
            return Err(AuthorityError::InvalidUpdate(
                "no updates were provided".to_string(),
            ));
        }
        let merged;
        let (bytes, local) = match updates {
            [update] => (*update, false),
            _ => {
                let decoded = updates
                    .iter()
                    .map(|update| decode_update_v1(update).map_err(AuthorityError::InvalidUpdate))
                    .collect::<Result<Vec<_>, _>>()?;
                merged = Update::merge_updates(decoded).encode_v1();
                (merged.as_slice(), true)
            }
        };
        let (incoming, layout) =
            decode_update_layout_v1(bytes, local).map_err(AuthorityError::InvalidUpdate)?;
        let before_vector = self.doc.transact().state_vector();
        let owned;
        let before = match baseline {
            Some(baseline) => baseline,
            None => {
                owned = self.encode_state_as_update_v1();
                &owned
            }
        };
        let staged_doc = Doc::with_client_id(self.client_id());
        hydrate_local_doc(&staged_doc, before).map_err(AuthorityError::InvalidState)?;
        let known = staged_doc.transact().state_vector();
        let (held_back, applied_deletes) = match hold_back_unreachable_v1(bytes, &layout, &known) {
            Some(reachable) => {
                let reachable =
                    decode_local_update_v1(&reachable).map_err(AuthorityError::InvalidUpdate)?;
                (true, apply_remote(&staged_doc, reachable)?)
            }
            None => (false, apply_remote(&staged_doc, incoming)?),
        };

        let staged = self.hydrated_alike(staged_doc);
        let pending = held_back || has_pending(&staged.doc);
        if let Err(error) = staged.upgrade_schema_from(Some(&self.doc))
            && !pending
        {
            return Err(AuthorityError::InvalidState(error));
        }
        let after = staged.encode_state_as_update_v1();
        let integrated = staged.doc.transact().encode_diff_v1(&before_vector);
        let after_vector = staged.doc.transact().state_vector();
        let state_vector_entries = after_vector.len();
        if pending {
            let mut current = None;
            if integrated.as_slice() != Update::EMPTY_V1
                && let Ok((model, structure)) = staged.strict_materialize()
            {
                let effective = after_vector != before_vector || applied_deletes || {
                    let state = self
                        .strict_materialize()
                        .map_err(AuthorityError::InvalidState)?;
                    let effective = model != state.0 || structure != state.1;
                    current = Some(state);
                    effective
                };
                if effective {
                    let dormant_names = staged.dormant_defined_names(&structure.sheet_keys)?;
                    return Ok(StagedUpdate {
                        commit_update: integrated.clone(),
                        dormant_names,
                        effective: true,
                        model,
                        pending: true,
                        state_bytes: after.len(),
                        state_vector_entries,
                        structure,
                        update: integrated,
                    });
                }
            }
            let (current_model, current_structure) = match current {
                Some(state) => state,
                None => self
                    .strict_materialize()
                    .map_err(AuthorityError::InvalidState)?,
            };
            return Ok(StagedUpdate {
                commit_update: Update::EMPTY_V1.to_vec(),
                dormant_names: Vec::new(),
                effective: false,
                model: current_model,
                pending: true,
                state_bytes: before.len(),
                state_vector_entries: self.state_vector_entries(),
                structure: current_structure,
                update: Update::EMPTY_V1.to_vec(),
            });
        }
        let (model, structure) = staged
            .strict_materialize()
            .map_err(AuthorityError::InvalidState)?;
        let effective = after_vector != before_vector || applied_deletes || {
            let (current_model, current_structure) = self
                .strict_materialize()
                .map_err(AuthorityError::InvalidState)?;
            model != current_model || structure != current_structure
        };
        let dormant_names = staged.dormant_defined_names(&structure.sheet_keys)?;
        Ok(StagedUpdate {
            commit_update: integrated.clone(),
            dormant_names,
            effective,
            model,
            pending,
            state_bytes: after.len(),
            state_vector_entries,
            structure,
            update: integrated,
        })
    }

    pub(crate) fn stage_replica_ops_v1(
        &self,
        ops: &[Op],
        origin: SyncOrigin,
        styles: &Stylesheet,
        baseline: Option<&[u8]>,
        replica: (&WorkbookModel, &[String]),
    ) -> Result<StagedLocalUpdate, AuthorityError> {
        self.stage_ops_v1(ops, origin, styles, baseline, true, Some(replica))
    }

    pub(crate) fn stage_standalone_ops_v1(
        &self,
        ops: &[Op],
        origin: SyncOrigin,
        styles: &Stylesheet,
        baseline: Option<&[u8]>,
    ) -> Result<StagedLocalUpdate, AuthorityError> {
        self.stage_ops_v1(ops, origin, styles, baseline, false, None)
    }

    fn stage_ops_v1(
        &self,
        ops: &[Op],
        origin: SyncOrigin,
        styles: &Stylesheet,
        baseline: Option<&[u8]>,
        collaborative: bool,
        replica: Option<(&WorkbookModel, &[String])>,
    ) -> Result<StagedLocalUpdate, AuthorityError> {
        let projection_valid = baseline.is_none() && self.projection_valid.load(Ordering::Relaxed);
        let encoded;
        let baseline = match baseline {
            Some(baseline) => baseline,
            None => {
                encoded = self.encode_state_as_update_v1();
                &encoded
            }
        };
        let staged_doc = Doc::with_client_id(self.client_id());
        hydrate_local_doc(&staged_doc, baseline).map_err(AuthorityError::InvalidState)?;
        let mut staged = self.hydrated_alike(staged_doc);
        if projection_valid {
            staged.plain_style_cells.store(
                self.plain_style_cells.load(Ordering::Relaxed),
                Ordering::Relaxed,
            );
        }
        staged
            .projection_valid
            .store(projection_valid, Ordering::Relaxed);
        // `apply_ops` already encoded the same diff: the staged doc is the
        // hydrated baseline, so its pre-op state vector is this replica's own.
        let mut hidden_sizes = BTreeMap::new();
        let replica = replica.map(|(model, keys)| ReplicaOverlay {
            model,
            keys,
            hidden_sizes: &mut hidden_sizes,
        });
        let update = staged
            .apply_ops_with_merge_edits(ops, origin, styles, true, collaborative, replica)?
            .unwrap_or_else(|| Update::EMPTY_V1.to_vec());
        let state = staged.encode_state_as_update_v1();
        let state_vector_entries = staged.doc.transact().state_vector().len();
        let (model, structure) = staged
            .materialize_internal(false)
            .map_err(AuthorityError::InvalidState)?;
        Ok(StagedLocalUpdate {
            model,
            hidden_sizes,
            state_bytes: state.len(),
            state_vector_entries,
            structure,
            update,
            carried: CarriedState {
                sheet_order: staged.history.undo.pop(),
                base: staged.base,
                next_sheet_id: staged.next_sheet_id,
            },
        })
    }

    /// Adopts a staged local update, returning its bytes unless it was empty. They are decoded
    /// before anything changes, so a failure leaves this replica as it was.
    pub(crate) fn adopt_local_update(
        &mut self,
        staged: StagedLocalUpdate,
        history: LocalHistory,
    ) -> Result<Option<Vec<u8>>, AuthorityError> {
        let StagedLocalUpdate {
            update: bytes,
            carried,
            ..
        } = staged;
        let update = decode_local_update_v1(&bytes).map_err(AuthorityError::InvalidUpdate)?;
        let undo = match history {
            LocalHistory::Undo => Some(
                build_undo_manager(&self.doc, self.undo_stack.clone(), self.redo_stack.clone())
                    .map_err(AuthorityError::InvalidState)?,
            ),
            LocalHistory::SheetOrder | LocalHistory::None => None,
        };
        match undo {
            Some(mut undo) => {
                undo.reset();
                self.doc
                    .transact_mut_with(self.client_id())
                    .apply_update(update)
                    .map_err(|error| AuthorityError::InvalidUpdate(error.to_string()))?;
                self.undo_stack = undo.undo_stack().to_vec();
                self.redo_stack = undo.redo_stack().to_vec();
            }
            None => self
                .doc
                .transact_mut_with(UNTRACKED_ORIGIN)
                .apply_update(update)
                .map_err(|error| AuthorityError::InvalidUpdate(error.to_string()))?,
        }
        let CarriedState {
            base,
            next_sheet_id,
            sheet_order,
        } = carried;
        self.base = base;
        self.next_sheet_id = next_sheet_id;
        if history == LocalHistory::SheetOrder
            && let Some(entry) = sheet_order
        {
            self.apply_history(HistoryAction::Push(entry));
        }
        Ok((bytes.as_slice() != Update::EMPTY_V1).then_some(bytes))
    }

    /// Whether `update` integrates completely into a fresh replica of `baseline`, this
    /// replica's encoded state.
    pub(crate) fn rehearse_local_update(
        &self,
        baseline: &[u8],
        update: &[u8],
    ) -> Result<bool, AuthorityError> {
        let doc = Doc::with_client_id(self.client_id());
        hydrate_local_doc(&doc, baseline).map_err(AuthorityError::InvalidState)?;
        let update = decode_local_update_v1(update).map_err(AuthorityError::InvalidUpdate)?;
        doc.transact_mut_with(UNTRACKED_ORIGIN)
            .apply_update(update)
            .map_err(|error| AuthorityError::InvalidUpdate(error.to_string()))?;
        Ok(!has_pending(&doc))
    }

    /// Whether this replica holds update structs it has not integrated yet.
    pub(crate) fn has_pending_updates(&self) -> bool {
        has_pending(&self.doc)
    }

    pub(crate) fn apply_local_update_v1(
        &mut self,
        update: &[u8],
        origin: SyncOrigin,
    ) -> Result<(), AuthorityError> {
        let update = decode_local_update_v1(update).map_err(AuthorityError::InvalidUpdate)?;
        if origin == SyncOrigin::User {
            let mut undo =
                build_undo_manager(&self.doc, self.undo_stack.clone(), self.redo_stack.clone())
                    .map_err(AuthorityError::InvalidState)?;
            undo.reset();
            self.doc
                .transact_mut_with(self.client_id())
                .apply_update(update)
                .map_err(|error| AuthorityError::InvalidUpdate(error.to_string()))?;
            self.undo_stack = undo.undo_stack().to_vec();
            self.redo_stack = undo.redo_stack().to_vec();
            Ok(())
        } else {
            self.doc
                .transact_mut_with(origin.as_str())
                .apply_update(update)
                .map_err(|error| AuthorityError::InvalidUpdate(error.to_string()))
        }
    }

    pub(crate) fn apply_staged_update_v1(&self, update: &[u8]) -> Result<(), AuthorityError> {
        let update = decode_local_update_v1(update).map_err(AuthorityError::InvalidUpdate)?;
        self.doc
            .transact_mut_with(REMOTE_ORIGIN)
            .apply_update(update)
            .map_err(|error| AuthorityError::InvalidUpdate(error.to_string()))
    }

    pub(crate) fn can_undo(&self) -> bool {
        !self.undo_stack.is_empty()
    }

    pub(crate) fn can_redo(&self) -> bool {
        !self.redo_stack.is_empty()
    }

    pub(crate) fn undo_depth(&self) -> usize {
        self.undo_stack.len()
    }

    pub(crate) fn redo_depth(&self) -> usize {
        self.redo_stack.len()
    }

    /// The document and history as they stand, so a caller that rejects what a
    /// history step produced can put the authority back. The step itself is
    /// only half the change: the caller validates the other half.
    pub(crate) fn checkpoint(&self) -> AuthorityCheckpoint {
        AuthorityCheckpoint {
            state: self.encode_state_as_update_v1(),
            undo_stack: self.undo_stack.clone(),
            redo_stack: self.redo_stack.clone(),
        }
    }

    pub(crate) fn fork_history(&self) -> Result<Self, AuthorityError> {
        let mut options = Options::with_guid_and_client_id(self.doc.guid(), self.doc.client_id());
        options.skip_gc = true;
        let doc = Doc::with_options(options);
        hydrate_local_doc(&doc, &self.encode_state_as_update_v1())
            .map_err(AuthorityError::InvalidState)?;
        let mut fork = self.hydrated_alike(doc);
        fork.snapshot_revision
            .store(self.snapshot_revision(), Ordering::Relaxed);
        fork.history = self.history.clone();
        fork.undo_stack = self.undo_stack.clone();
        fork.redo_stack = self.redo_stack.clone();
        Ok(fork)
    }

    pub(crate) fn restore(
        &mut self,
        checkpoint: AuthorityCheckpoint,
    ) -> Result<(), AuthorityError> {
        self.rollback(
            &checkpoint.state,
            checkpoint.undo_stack,
            checkpoint.redo_stack,
        )
    }

    pub(crate) fn undo(&mut self) -> Result<Option<HistoryUpdate>, AuthorityError> {
        self.apply_history_change(false)
    }

    pub(crate) fn redo(&mut self) -> Result<Option<HistoryUpdate>, AuthorityError> {
        self.apply_history_change(true)
    }

    /// Moves the document and both stacks. Every failure here leaves that half
    /// done, so the caller holds a checkpoint and puts it back — one checkpoint
    /// for the whole step rather than one here and another there, since this
    /// runs on a keystroke and each costs a copy of the document. A refused
    /// undo is decided before its step moves anything, and the step only leaves
    /// the stack.
    fn apply_history_change(
        &mut self,
        redo: bool,
    ) -> Result<Option<HistoryUpdate>, AuthorityError> {
        let removal = if redo {
            None
        } else {
            self.newest_sheet_removal()
                .map_err(AuthorityError::InvalidState)?
        };
        #[cfg(any())]
        let removal = removal.filter(|_| !FORCE_FULL_STACK_UNDO.get());
        let state_vector = self.doc.transact().state_vector();
        let applied = match removal {
            Some((index, keys)) => self.undo_through_removal(index, &keys)?,
            None => self.step_history(redo)?,
        };
        if !applied {
            return Ok(None);
        }
        let (model, structure) = self
            .strict_materialize()
            .map_err(AuthorityError::InvalidState)?;
        let update = self.doc.transact().encode_diff_v1(&state_vector);
        Ok(Some(HistoryUpdate {
            model,
            structure,
            update,
        }))
    }

    fn step_history(&mut self, redo: bool) -> Result<bool, AuthorityError> {
        let mut undo =
            build_undo_manager(&self.doc, self.undo_stack.clone(), self.redo_stack.clone())
                .map_err(AuthorityError::InvalidState)?;
        let applied = if redo {
            undo.redo_blocking()
        } else {
            undo.undo_blocking()
        };
        self.undo_stack = undo.undo_stack().to_vec();
        self.redo_stack = undo.redo_stack().to_vec();
        Ok(applied)
    }

    /// The newest undo step that removes appended sheets, with their keys.
    fn newest_sheet_removal(&self) -> Result<Option<(usize, Vec<String>)>, String> {
        let appended = self.appended_sheet_items()?;
        if appended.is_empty() {
            return Ok(None);
        }
        Ok(self
            .undo_stack
            .iter()
            .enumerate()
            .rev()
            .find_map(|(index, step)| {
                let removed = appended
                    .iter()
                    .filter(|sheet| sheet.removed_by(step))
                    .map(|sheet| sheet.key.clone())
                    .collect::<Vec<_>>();
                (!removed.is_empty()).then_some((index, removed))
            }))
    }

    /// Undoes through the step at `index`, which removes the appended sheets
    /// under `keys`. The steps newer than it go first, and the undo manager
    /// reaches it only when none of them has anything left to undo. Only then
    /// is the step checked: undo runs newest first, so this replica's later
    /// edits in those sheets are gone by then, and anything else they hold came
    /// from another replica or from an edit kept out of history. Such a step is
    /// refused and dropped before anything of it is applied.
    ///
    /// The newer steps undo with only themselves on the manager's stack. This
    /// assumes yrs reads the rest of the stack only through `s1.is_deleted` in
    /// the map-entry walk of `Item::redo`: the older steps would matter there
    /// only through values they deleted that lie past a value a newer step
    /// restores, and a value an older step deleted was written before any
    /// newer step ran. `partial_stack_undo_matches_the_full_stack` pins it, so
    /// a yrs change that breaks the assumption fails there.
    fn undo_through_removal(
        &mut self,
        index: usize,
        keys: &[String],
    ) -> Result<bool, AuthorityError> {
        let mut older = self.undo_stack.drain(..=index).collect::<Vec<_>>();
        #[cfg(any())]
        if !self.undo_stack.is_empty() {
            PARTIAL_STACK_UNDOS.set(PARTIAL_STACK_UNDOS.get() + 1);
        }
        if !self.undo_stack.is_empty() && self.step_history(false)? {
            older.append(&mut self.undo_stack);
            self.undo_stack = older;
            return Ok(true);
        }
        let keys = keys.iter().map(String::as_str).collect::<Vec<_>>();
        let held = older
            .last()
            .map(|step| self.holds_content_beyond(step, &keys))
            .transpose();
        match held {
            Ok(Some(true)) => {
                older.pop();
                self.undo_stack = older;
                Err(AuthorityError::UndoRefused)
            }
            Ok(_) => {
                self.undo_stack = older;
                self.step_history(false)
            }
            Err(error) => {
                self.undo_stack = older;
                Err(AuthorityError::InvalidState(error))
            }
        }
    }

    fn appended_sheet_items(&self) -> Result<Vec<AppendedSheetItems>, String> {
        let txn = self.doc.transact();
        let order = txn
            .get_array(SHEET_ORDER)
            .ok_or_else(|| "missing sheet order".to_string())?;
        let sheets = txn
            .get_map(SHEETS)
            .ok_or_else(|| "missing sheet map".to_string())?;
        let mut appended: Vec<AppendedSheetItems> = Vec::new();
        for (index, key) in sheet_keys(&order, &txn)?.into_iter().enumerate() {
            if !key.starts_with(APPENDED_SHEET_PREFIX) {
                continue;
            }
            let entry = u32::try_from(index)
                .ok()
                .and_then(|index| order.sticky_index(&txn, index, Assoc::After))
                .and_then(|position| position.id().copied())
                .ok_or_else(|| format!("sheet order entry {index} has no identifier"))?;
            if let Some(sheet) = appended.iter_mut().find(|sheet| sheet.key == key) {
                sheet.order_entries.push(entry);
                continue;
            }
            let map = match sheets.get(&txn, &key) {
                Some(Out::YMap(map)) => match map.as_ref().id() {
                    BranchID::Nested(id) => Some(id),
                    BranchID::Root(_) => None,
                },
                _ => None,
            };
            appended.push(AppendedSheetItems {
                key,
                order_entries: vec![entry],
                map,
            });
        }
        Ok(appended)
    }

    /// Whether the sheets under `keys` hold a live struct `step` did not
    /// insert. Deleting a sheet's map deletes everything live beneath it, so
    /// doing that to a copy of the document lists those structs without
    /// touching this one. A name scoped to one of the sheets lives outside its
    /// map and goes the same way. A sheet setting that holds what an empty sheet
    /// holds carries nothing to lose, and undoing a later change to it writes
    /// the step's own value back as a new struct, so those settings are left out.
    fn holds_content_beyond(&self, step: &StackItem<()>, keys: &[&str]) -> Result<bool, String> {
        let probe = Doc::new();
        let state = decode_local_update_v1(&self.encode_state_as_update_v1())?;
        probe
            .transact_mut_with(HYDRATE_ORIGIN)
            .apply_update(state)
            .map_err(|error| error.to_string())?;
        let mut txn = probe.transact_mut_with(UNTRACKED_ORIGIN);
        let sheets = txn
            .get_map(SHEETS)
            .ok_or_else(|| "missing sheet map".to_string())?;
        for key in keys {
            let Some(Out::YMap(sheet)) = sheets.get(&txn, key) else {
                continue;
            };
            let empty = sheet
                .iter(&txn)
                .filter(|(setting, value)| match value {
                    Out::Any(value) => empty_sheet_setting(setting).as_ref() == Some(value),
                    _ => false,
                })
                .map(|(setting, _)| setting.to_string())
                .collect::<Vec<_>>();
            for setting in empty {
                sheet.remove(&mut txn, &setting);
            }
        }
        drop(txn);
        let mut txn = probe.transact_mut_with(UNTRACKED_ORIGIN);
        for key in keys {
            sheets.remove(&mut txn, key);
        }
        if let Some(names) = txn.get_map(DEFINED_NAMES) {
            for key in scoped_name_keys(&names, &txn, keys) {
                names.remove(&mut txn, &key);
            }
        }
        let held = txn.delete_set().diff(step.insertions());
        Ok(held.iter().any(|(_, ranges)| !ranges.is_empty()))
    }

    /// Rebuilds the document from a checkpoint. The GUID is carried over
    /// because a history entry names the document it came from: a fresh one
    /// orphans every restored entry, and the undo manager discards orphans
    /// silently, one whole stack at a time.
    fn rollback(
        &mut self,
        restore: &[u8],
        undo_stack: Vec<StackItem<()>>,
        redo_stack: Vec<StackItem<()>>,
    ) -> Result<(), AuthorityError> {
        let doc = Doc::with_options(Options::with_guid_and_client_id(
            self.doc.guid().clone(),
            self.doc.client_id(),
        ));
        hydrate_local_doc(&doc, restore).map_err(AuthorityError::InvalidState)?;
        self.doc = doc;
        self.snapshot_revision.fetch_add(1, Ordering::Relaxed);
        self.projection_valid = observe_projection(&self.doc, self.snapshot_revision.clone());
        self.plain_style_cells.store(u64::MAX, Ordering::Relaxed);
        self.undo_stack = undo_stack;
        self.redo_stack = redo_stack;
        Ok(())
    }

    pub(crate) fn clear_history(&mut self) {
        self.history = SheetOrderHistory::default();
    }

    fn strict_materialize(&self) -> Result<(WorkbookModel, WorkbookStructure), String> {
        self.materialize_internal(true)
    }

    /// `source` is the replica adopting this state, whose cells hold the
    /// formats a state persisted before format facets keyed only by its
    /// reading of them. A state reading the workbook's own entries for builtin
    /// ids as the builtins keeps that reading: it moves no further than the
    /// last schema made with it.
    fn upgrade_schema_from(&self, source: Option<&Doc>) -> Result<bool, String> {
        let version = self.schema_version()?;
        validate_schema_version(version)?;
        self.deduplicate_sheet_order()?;
        let builtins = reads_builtins(version, &self.base.styles);
        let (target, base_fingerprint) = if builtins {
            let fingerprint = self
                .base
                .builtin_reading_fingerprint()
                .ok_or_else(|| "missing workbook base fingerprint".to_string())?;
            (SHEET_APPEND_SCHEMA_VERSION, fingerprint)
        } else {
            let target = current_schema_version(&self.base.styles).max(version);
            (target, self.base.fingerprint.clone())
        };
        let fingerprint = self.state_fingerprint();
        let current = fingerprint.as_deref() == Some(base_fingerprint.as_str());
        if version == target && current {
            return Ok(false);
        }
        let (model, structure) = self.materialize_internal(false)?;
        let mut features = BTreeMap::new();
        for (key, sheet) in structure.sheet_keys.iter().zip(&model.sheets) {
            let hyperlinks = serde_json::to_string(&sheet.hyperlinks)
                .map_err(|error| format!("cannot encode sheet hyperlinks: {error}"))?;
            let charts = serde_json::to_string(&sheet.charts)
                .map_err(|error| format!("cannot encode sheet charts: {error}"))?;
            features.insert(
                key.clone(),
                (
                    sheet.freeze_pane,
                    hyperlinks,
                    charts,
                    sheet.col_widths.clone(),
                    sheet.row_heights.clone(),
                ),
            );
        }
        let mut txn = self.doc.transact_mut_with(HYDRATE_ORIGIN);
        if !current && fingerprint.as_deref().is_some_and(released_fingerprint) {
            let styles = styles_read_at(&self.base.styles, version);
            migrate_pre_facet_formats(
                &mut txn,
                &styles,
                &keys_as_read(&self.base.styles, &styles)?,
                source,
                fingerprint_reading(fingerprint.as_deref().unwrap_or_default()),
            )?;
        }
        let sheets = txn
            .get_map(SHEETS)
            .ok_or_else(|| "missing sheet map".to_string())?;
        let keys = sheets.keys(&txn).map(str::to_string).collect::<Vec<_>>();
        for key in keys {
            let sheet = sheets
                .get(&txn, &key)
                .and_then(|value| value.cast::<MapRef>().ok())
                .ok_or_else(|| format!("sheet {key} is not a map"))?;
            if let Some((.., col_widths, row_heights)) = features.get(&key) {
                let widths: MapRef = sheet.get_or_init(&mut txn, COL_WIDTHS);
                sync_numbers(&widths, &mut txn, col_widths);
                let heights: MapRef = sheet.get_or_init(&mut txn, ROW_HEIGHTS);
                sync_numbers(&heights, &mut txn, row_heights);
            }
            let (freeze_pane, hyperlinks, charts) = features
                .get(&key)
                .map(|(freeze_pane, hyperlinks, charts, ..)| {
                    (*freeze_pane, hyperlinks.as_str(), charts.as_str())
                })
                .unwrap_or((None, "[]", "[]"));
            if version < FREEZE_PANE_SCHEMA_VERSION {
                sheet.try_update(&mut txn, FREEZE_PANE, freeze_pane_to_any(freeze_pane));
            }
            if version < HYPERLINK_SCHEMA_VERSION {
                sheet.try_update(&mut txn, HYPERLINKS, hyperlinks);
            }
            if version < CHARTS_SCHEMA_VERSION {
                sheet.try_update(&mut txn, CHARTS, charts);
            }
        }
        let meta = txn
            .get_map(META)
            .ok_or_else(|| "missing workbook metadata".to_string())?;
        meta.try_update(&mut txn, BASE_FINGERPRINT, base_fingerprint.as_str());
        meta.try_update(&mut txn, "schemaVersion", target);
        Ok(true)
    }

    fn deduplicate_sheet_order(&self) -> Result<(), String> {
        let mut txn = self.doc.transact_mut_with(HYDRATE_ORIGIN);
        let order = txn
            .get_array(SHEET_ORDER)
            .ok_or_else(|| "missing sheet order".to_string())?;
        let keys = sheet_keys(&order, &txn)?;
        let mut seen = HashSet::with_capacity(keys.len());
        let duplicates = keys
            .iter()
            .enumerate()
            .filter_map(|(index, key)| (!seen.insert(key)).then_some(index))
            .collect::<Vec<_>>();
        for index in duplicates.into_iter().rev() {
            order.remove(&mut txn, yrs_index(index)?);
        }
        Ok(())
    }

    fn schema_version(&self) -> Result<i64, String> {
        let txn = self.doc.transact();
        txn.get_map(META)
            .and_then(|meta| meta.get(&txn, "schemaVersion"))
            .and_then(|value| value.cast::<i64>().ok())
            .ok_or_else(|| "missing schema version".to_string())
    }

    fn has_current_base_fingerprint(&self) -> bool {
        self.state_fingerprint()
            .is_some_and(|fingerprint| fingerprint == self.base.fingerprint)
    }

    fn state_fingerprint(&self) -> Option<String> {
        let txn = self.doc.transact();
        txn.get_map(META)
            .and_then(|meta| meta.get(&txn, BASE_FINGERPRINT))
            .and_then(|value| value.cast::<String>().ok())
    }

    fn materialize_internal(
        &self,
        strict: bool,
    ) -> Result<(WorkbookModel, WorkbookStructure), String> {
        #[cfg(any())]
        FULL_MATERIALIZATIONS.set(FULL_MATERIALIZATIONS.get() + 1);
        let txn = self.doc.transact();
        if strict {
            require_root_keys(&txn)?;
        }
        let meta = txn
            .get_map(META)
            .ok_or_else(|| "missing workbook metadata".to_string())?;
        if strict {
            require_map_keys(
                &meta,
                &txn,
                &[BASE_FINGERPRINT, "schemaVersion", STRUCTURE_GENERATION],
                "workbook metadata",
            )?;
        }
        let version = meta
            .get(&txn, "schemaVersion")
            .and_then(|value| value.cast::<i64>().ok())
            .ok_or_else(|| "missing schema version".to_string())?;
        validate_schema_version(version)?;
        let fingerprint = meta
            .get(&txn, BASE_FINGERPRINT)
            .and_then(|value| value.cast::<String>().ok())
            .ok_or_else(|| "missing workbook base fingerprint".to_string())?;
        if !self.base.accepts_fingerprint(version, &fingerprint) {
            return Err("workbook base fingerprint does not match shared state".to_string());
        }
        let generation = structure_generation(&meta, &txn)?;
        let cell_formats = txn
            .get_map(CELL_FORMATS)
            .ok_or_else(|| "missing cell format catalog".to_string())?;
        let (styles, style_indices) =
            materialize_cell_formats(&cell_formats, &txn, &self.base.styles, version)?;

        let order = txn
            .get_array(SHEET_ORDER)
            .ok_or_else(|| "missing sheet order".to_string())?;
        let sheets = txn
            .get_map(SHEETS)
            .ok_or_else(|| "missing sheet map".to_string())?;
        let keys = sheet_keys(&order, &txn)?;
        let mut seen = HashSet::with_capacity(keys.len());
        let mut model = self.base.workbook();
        model.styles = styles;
        let mut plain = None;
        let mut plain_style_cells = 0;
        let mut foreign_auto_filter = false;
        let expected_sheet_keys = sheet_schema_keys(version);
        let optional_sheet_keys = sheet_schema_optional_keys(version);
        for key in keys.iter() {
            if !seen.insert(key.clone()) {
                return Err(format!("duplicate sheet key {key}"));
            }
            let sheet_map = sheets
                .get(&txn, key)
                .and_then(|value| value.cast::<MapRef>().ok())
                .ok_or_else(|| format!("missing sheet {key}"))?;
            if strict {
                require_sheet_keys(
                    &sheet_map,
                    &txn,
                    version,
                    expected_sheet_keys,
                    optional_sheet_keys,
                    &format!("sheet {key}"),
                )?;
            }
            let base_sheet = base_sheet_index(key);
            let freeze_pane = base_sheet
                .and_then(|base| self.base.freeze_panes.get(base))
                .copied()
                .flatten();
            let format = base_sheet
                .and_then(|base| self.base.formats.get(base))
                .copied()
                .unwrap_or_default();
            let col_styles = base_sheet
                .and_then(|base| self.base.col_styles.get(base))
                .map(Vec::as_slice)
                .unwrap_or_default();
            let row_styles = base_sheet
                .and_then(|base| self.base.row_styles.get(base))
                .unwrap_or(&EMPTY_ROW_STYLES);
            let hyperlinks = base_sheet
                .and_then(|base| self.base.hyperlinks.get(base))
                .map(Vec::as_slice)
                .unwrap_or_default();
            let auto_filter = base_sheet
                .and_then(|base| self.base.auto_filters.get(base))
                .and_then(Option::as_ref);
            let conditional_formats = base_sheet
                .and_then(|base| self.base.conditional_formats.get(base))
                .map(Vec::as_slice)
                .unwrap_or_default();
            let charts = base_sheet
                .and_then(|base| self.base.charts.get(base))
                .map(Vec::as_slice)
                .unwrap_or_default();
            let hidden_dimensions = base_sheet
                .and_then(|base| self.base.hidden_dimensions.get(base))
                .unwrap_or(&EMPTY_HIDDEN_DIMENSIONS);
            let sheet = materialize_sheet(
                &sheet_map,
                &txn,
                &style_indices,
                &mut || {
                    plain_style_cells += 1;
                    *plain.get_or_insert_with(|| model.styles.plain_xf())
                },
                version,
                SheetFallbacks {
                    freeze_pane,
                    format,
                    col_styles,
                    row_styles,
                    hyperlinks,
                    charts,
                    hidden_dimensions,
                    conditional_formats,
                    auto_filter,
                },
            )?;
            foreign_auto_filter |= strict
                && self.collaborative
                && validate_stored_auto_filter(sheet.auto_filter.as_ref(), auto_filter).is_err();
            model.sheets.push(sheet);
        }
        project_shared_frame_anchors(&mut model.sheets);
        let sheet_names = model
            .sheets
            .iter()
            .map(|sheet| sheet.name.clone())
            .collect();
        project_unique_sheet_names(&mut model.sheets);
        NameOverlay::read(&txn)?.apply(&mut model.defined_names, &keys)?;
        if self.collaborative {
            project_filter_names(&mut model, &keys, &self.base)?;
        }
        let active = keys.iter().cloned().collect::<BTreeSet<_>>();
        let all_keys = sheets
            .keys(&txn)
            .map(str::to_string)
            .collect::<BTreeSet<_>>();
        let mut shared_types = BTreeMap::new();
        let mut baseline_hyperlinks = BTreeMap::new();
        let mut baseline_merges = BTreeMap::new();
        let mut baseline_rules = BTreeMap::new();
        for key in all_keys {
            let sheet_map = sheets
                .get(&txn, &key)
                .and_then(|value| value.cast::<MapRef>().ok())
                .ok_or_else(|| format!("sheet {key} is not a map"))?;
            if strict && !active.contains(&key) {
                require_sheet_keys(
                    &sheet_map,
                    &txn,
                    version,
                    expected_sheet_keys,
                    optional_sheet_keys,
                    &format!("inactive sheet {key}"),
                )?;
                let sheet = materialize_sheet(
                    &sheet_map,
                    &txn,
                    &style_indices,
                    &mut || 0,
                    version,
                    SheetFallbacks::default(),
                )?;
                foreign_auto_filter |= self.collaborative
                    && validate_stored_auto_filter(sheet.auto_filter.as_ref(), None).is_err();
            }
            let Some(Out::Any(baseline)) = sheet_map.get(&txn, MERGES) else {
                return Err(format!("sheet {key} is missing merges"));
            };
            let link_baseline = match sheet_map.get(&txn, HYPERLINKS) {
                Some(Out::Any(Any::String(json))) => decode_hyperlinks(&json)?,
                None if version < HYPERLINK_SCHEMA_VERSION => base_sheet_index(&key)
                    .and_then(|index| self.base.hyperlinks.get(index))
                    .cloned()
                    .unwrap_or_default(),
                _ => return Err(format!("sheet {key} is missing hyperlinks")),
            };
            baseline_hyperlinks.insert(key.clone(), link_baseline);
            baseline_merges.insert(key.clone(), merges_from_any(&baseline)?);
            baseline_rules.insert(key.clone(), self.baseline_rules(&sheet_map, &txn, &key)?);
            shared_types.insert(key, sheet_shared_types(&sheet_map, &txn)?);
        }
        let structure = WorkbookStructure {
            generation,
            sheet_keys: keys,
            sheet_names,
            freeze_panes: model.sheets.iter().map(|sheet| sheet.freeze_pane).collect(),
            hyperlinks: model
                .sheets
                .iter()
                .map(|sheet| sheet.hyperlinks.clone())
                .collect(),
            baseline_hyperlinks,
            conditional_formats: model
                .sheets
                .iter()
                .map(|sheet| sheet.conditional_formats.clone())
                .collect(),
            baseline_conditional_formats: baseline_rules,
            auto_filters: model
                .sheets
                .iter()
                .map(|sheet| sheet.auto_filter.clone())
                .collect(),
            foreign_auto_filter,
            charts: model
                .sheets
                .iter()
                .map(|sheet| sheet.charts.iter().map(ChartIdentity::of).collect())
                .collect(),
            merges: model
                .sheets
                .iter()
                .map(|sheet| sheet.merges.clone())
                .collect(),
            baseline_merges,
            shared_types,
        };
        self.plain_style_cells
            .store(plain_style_cells, Ordering::Relaxed);
        self.projection_valid.store(true, Ordering::Relaxed);
        Ok((model, structure))
    }

    /// `authored_styles` holds the pre-batch style of every `SetCell` target.
    fn sync_model(
        &mut self,
        model: &WorkbookModel,
        ops: &[Op],
        origin: SyncOrigin,
        authored_styles: &HashMap<(u32, CellRef), Option<u32>>,
        rewritten: &HashSet<(SheetId, CellRef)>,
        collaborative: bool,
    ) -> Result<(), String> {
        let current_keys = self.current_sheet_keys()?;
        let (keys, history) =
            self.plan_sheet_keys(&current_keys, ops, model.sheets.len(), origin)?;
        self.validate_sync_state(&current_keys, &keys)?;

        let topology_changed = current_keys != keys;
        // a SetCell after AddSheet targets the post-insert index, so its
        // pre-batch baseline lookup would read the wrong sheet. A collaborative
        // append moves no sheet, and a full write would fold every sheet's
        // merge and hyperlink edits into the baselines peers build on.
        let full_sync = ops.iter().any(requires_full_semantic_sync)
            || (!collaborative
                && (ops.iter().any(|op| matches!(op, Op::SetChartAnchor { .. }))
                    || (ops.iter().any(|op| matches!(op, Op::AddSheet { .. }))
                        && ops.iter().any(|op| matches!(op, Op::SetCell { .. })))
                    || (ops
                        .iter()
                        .any(|op| matches!(op, Op::AddSheet { .. } | Op::RemoveSheet { .. }))
                        && ops.iter().any(|op| {
                            matches!(
                                op,
                                Op::MergeCells { .. }
                                    | Op::UnmergeCells { .. }
                                    | Op::SetHyperlink { .. }
                                    | Op::RemoveHyperlink { .. }
                            )
                        }))));
        let structure_delta = i64::try_from(
            ops.iter()
                .filter(|op| {
                    is_structural_op(op)
                        && !(collaborative
                            && matches!(
                                op,
                                Op::AddSheet { .. }
                                    | Op::SetDefinedName { .. }
                                    | Op::DeleteDefinedName { .. }
                                    | Op::AddConditionalFormat { .. }
                                    | Op::RemoveConditionalFormat { .. }
                                    | Op::SetAutoFilter { .. }
                            ))
                        && (!is_collaborative_local_layout_op(op)
                            || (!collaborative
                                && matches!(
                                    op,
                                    Op::MergeCells { .. }
                                        | Op::UnmergeCells { .. }
                                        | Op::SetHyperlink { .. }
                                        | Op::RemoveHyperlink { .. }
                                )))
                })
                .count(),
        )
        .map_err(|_| "too many structural operations".to_string())?;
        let mut authored_cells = HashSet::new();
        let mut formatted_cells = HashSet::new();
        let mut col_widths = HashSet::new();
        let mut row_heights = HashSet::new();
        let mut freeze_panes = HashSet::new();
        let mut merges = HashSet::new();
        let mut hyperlinks = HashSet::new();
        let mut conditional_formats = BTreeSet::new();
        let mut auto_filters = BTreeSet::new();
        let mut chart_anchors = BTreeSet::new();
        if !full_sync {
            authored_cells.extend(
                rewritten
                    .iter()
                    .filter_map(|(sheet, at)| Some((keys.get(sheet.0 as usize)?.clone(), *at))),
            );
            let targets = targeted_sheet_keys(&current_keys, &keys, ops)?;
            for (op, target) in ops.iter().zip(targets) {
                match (op, target) {
                    (Op::SetCell { sheet, at, cell }, Some(key)) => {
                        let current_style = authored_styles.get(&(sheet.0, *at)).copied().flatten();
                        if cell.style != current_style {
                            formatted_cells.insert((key.clone(), *at));
                        }
                        authored_cells.insert((key, *at));
                    }
                    (
                        Op::SetColWidth { col, .. }
                        | Op::SetColVisibility { col, .. }
                        | Op::RestoreColDimension { col, .. },
                        Some(key),
                    ) => {
                        col_widths.insert((key, *col));
                    }
                    (
                        Op::SetRowHeight { row, .. }
                        | Op::SetRowVisibility { row, .. }
                        | Op::RestoreRowDimension { row, .. },
                        Some(key),
                    ) => {
                        row_heights.insert((key, *row));
                    }
                    // the range names only its first track and its count, so
                    // every track it can reach is a width or height the
                    // incremental sync has to write
                    (Op::SetColsVisibility { col, count, .. }, Some(key)) => {
                        col_widths.extend(
                            ((*col).min(MAX_COLS)..col.saturating_add(*count).min(MAX_COLS))
                                .map(|col| (key.clone(), col)),
                        );
                    }
                    (Op::SetRowsVisibility { row, count, .. }, Some(key)) => {
                        row_heights.extend(
                            ((*row).min(MAX_ROWS)..row.saturating_add(*count).min(MAX_ROWS))
                                .map(|row| (key.clone(), row)),
                        );
                    }
                    (Op::SetFreezePane { .. }, Some(key)) => {
                        freeze_panes.insert(key);
                    }
                    (Op::MergeCells { .. } | Op::UnmergeCells { .. }, Some(key)) => {
                        merges.insert(key);
                    }
                    (Op::SetHyperlink { .. } | Op::RemoveHyperlink { .. }, Some(key)) => {
                        hyperlinks.insert(key);
                    }
                    (
                        Op::AddConditionalFormat { .. }
                        | Op::RemoveConditionalFormat { .. }
                        | Op::SetConditionalFormats { .. },
                        Some(key),
                    ) => {
                        conditional_formats.insert(key);
                    }
                    (Op::SetAutoFilter { .. } | Op::RestoreAutoFilter { .. }, Some(key)) => {
                        auto_filters.insert(key);
                    }
                    (Op::SetChartAnchor { frame, .. }, Some(key)) => {
                        chart_anchors.insert((key, frame.clone()));
                    }
                    (
                        Op::PatchRangeStyle { range, .. }
                        | Op::SetRangeNumberFormat { range, .. }
                        | Op::ApplyRangeFormat { range, .. },
                        Some(key),
                    ) => {
                        for row in range.start.row..=range.end.row {
                            for col in range.start.col..=range.end.col {
                                formatted_cells.insert((key.clone(), CellRef::new(row, col)));
                            }
                        }
                    }
                    (Op::AddSheet { .. } | Op::RemoveSheet { .. }, None) => {}
                    (_, None) => {}
                    _ => return Err("semantic operation requires a full sync".to_string()),
                }
            }
        }
        let names_before = if collaborative {
            let mut names = self.base.defined_names.clone();
            NameOverlay::read(&self.doc.transact())?.apply(&mut names, &current_keys)?;
            Some(names).filter(|names| !same_except_filter_names(names, &model.defined_names))
        } else {
            None
        };
        let current_key_set = current_keys
            .iter()
            .map(String::as_str)
            .collect::<HashSet<_>>();
        let newly_active = keys
            .iter()
            .filter(|key| !current_key_set.contains(key.as_str()))
            .cloned()
            .collect::<HashSet<_>>();
        if !topology_changed
            && !full_sync
            && structure_delta == 0
            && authored_cells.is_empty()
            && formatted_cells.is_empty()
            && col_widths.is_empty()
            && row_heights.is_empty()
            && freeze_panes.is_empty()
            && merges.is_empty()
            && hyperlinks.is_empty()
            && chart_anchors.is_empty()
            && conditional_formats.is_empty()
            && auto_filters.is_empty()
            && names_before.is_none()
        {
            self.apply_history(history);
            return Ok(());
        }

        let stored_names = self.stored_sheet_names(&current_keys)?;
        let mut projected = stored_names
            .iter()
            .map(|name| Sheet::new(name.clone()))
            .collect::<Vec<_>>();
        project_unique_sheet_names(&mut projected);
        let name_to_store = |key: &str, sheet: &Sheet| -> String {
            match current_keys.iter().position(|known| known == key) {
                Some(index) if projected[index].name == sheet.name => stored_names[index].clone(),
                _ => sheet.name.clone(),
            }
        };
        let client = self.client_id();
        let clock = self
            .doc
            .transact()
            .state_vector()
            .get(&ClientID::new(client));
        let mut rule_ids = RuleIds::new(client, clock);
        let mut txn = self.doc.transact_mut_with(origin.as_str());
        let cell_formats = txn
            .get_map(CELL_FORMATS)
            .ok_or_else(|| "missing cell format catalog".to_string())?;
        sync_cell_formats(&cell_formats, &mut txn, &model.styles)?;
        let order = txn
            .get_array(SHEET_ORDER)
            .ok_or_else(|| "missing sheet order".to_string())?;
        let sheets = txn
            .get_map(SHEETS)
            .ok_or_else(|| "missing sheet map".to_string())?;
        if structure_delta != 0 {
            let meta = txn
                .get_map(META)
                .ok_or_else(|| "missing workbook metadata".to_string())?;
            let next = structure_generation(&meta, &txn)?
                .checked_add(structure_delta)
                .ok_or_else(|| "structure generation overflow".to_string())?;
            meta.try_update(&mut txn, STRUCTURE_GENERATION, next);
        }
        if topology_changed {
            patch_sheet_order(&order, &mut txn, &current_keys, &keys)?;
        }
        if let Some(before) = &names_before {
            sync_defined_names(
                &mut txn,
                &self.base.defined_names,
                (before, &current_keys),
                (&model.defined_names, &keys),
            )?;
        }
        if full_sync {
            for (key, sheet) in keys.iter().zip(&model.sheets) {
                let sheet_map = sheet_map_for_sync(&sheets, &mut txn, key)?;
                let name = name_to_store(key, sheet);
                sync_sheet(
                    &sheet_map,
                    &mut txn,
                    sheet,
                    &name,
                    &model.styles,
                    collaborative,
                )?;
            }
        } else {
            for (key, sheet) in keys.iter().zip(&model.sheets) {
                if newly_active.contains(key) {
                    let sheet_map = sheet_map_for_sync(&sheets, &mut txn, key)?;
                    let name = name_to_store(key, sheet);
                    sync_sheet(
                        &sheet_map,
                        &mut txn,
                        sheet,
                        &name,
                        &model.styles,
                        collaborative,
                    )?;
                }
            }
            let order_cells = |targets: HashSet<(String, CellRef)>| {
                let mut targets = targets.into_iter().collect::<Vec<_>>();
                targets.sort_unstable_by(|(left_key, left), (right_key, right)| {
                    (left_key, left.row, left.col, left.abs_row, left.abs_col).cmp(&(
                        right_key,
                        right.row,
                        right.col,
                        right.abs_row,
                        right.abs_col,
                    ))
                });
                targets
            };
            let mut col_widths = col_widths.into_iter().collect::<Vec<_>>();
            col_widths.sort_unstable();
            let mut row_heights = row_heights.into_iter().collect::<Vec<_>>();
            row_heights.sort_unstable();
            let mut merges = merges.into_iter().collect::<Vec<_>>();
            merges.sort_unstable();
            for (key, at) in order_cells(authored_cells) {
                let (sheet_map, sheet_model) =
                    sheet_parts_by_key(&sheets, &txn, &keys, model, &key)?;
                sync_authored_cell(&sheet_map, &mut txn, sheet_model, at)?;
            }
            for (key, at) in order_cells(formatted_cells) {
                let (sheet_map, sheet_model) =
                    sheet_parts_by_key(&sheets, &txn, &keys, model, &key)?;
                sync_cell_format(&sheet_map, &mut txn, sheet_model, &model.styles, at)?;
            }
            for (key, col) in col_widths {
                let (sheet_map, sheet_model) =
                    sheet_parts_by_key(&sheets, &txn, &keys, model, &key)?;
                let map: MapRef = sheet_map.get_or_init(&mut txn, COL_WIDTHS);
                sync_number(
                    &map,
                    &mut txn,
                    col,
                    sheet_model.col_widths.get(&col).copied(),
                );
            }
            for (key, row) in row_heights {
                let (sheet_map, sheet_model) =
                    sheet_parts_by_key(&sheets, &txn, &keys, model, &key)?;
                let map: MapRef = sheet_map.get_or_init(&mut txn, ROW_HEIGHTS);
                sync_number(
                    &map,
                    &mut txn,
                    row,
                    sheet_model.row_heights.get(&row).copied(),
                );
            }
            for key in freeze_panes {
                let (sheet_map, sheet_model) =
                    sheet_parts_by_key(&sheets, &txn, &keys, model, &key)?;
                sheet_map.try_update(
                    &mut txn,
                    FREEZE_PANE,
                    freeze_pane_to_any(sheet_model.freeze_pane),
                );
            }
            for key in merges {
                let (sheet_map, sheet_model) =
                    sheet_parts_by_key(&sheets, &txn, &keys, model, &key)?;
                if !collaborative {
                    sheet_map.try_update(&mut txn, MERGES, merges_to_any(&sheet_model.merges));
                    clear_merge_edits(&sheet_map, &mut txn);
                    continue;
                }
                let Some(Out::Any(baseline)) = sheet_map.get(&txn, MERGES) else {
                    return Err(format!("sheet {key} is missing merges"));
                };
                let baseline_keys = merges_from_any(&baseline)?
                    .iter()
                    .map(CellRange::to_a1)
                    .collect::<BTreeSet<_>>();
                let current_keys = sheet_model
                    .merges
                    .iter()
                    .map(CellRange::to_a1)
                    .collect::<BTreeSet<_>>();
                let mut edit_keys = sheet_map
                    .keys(&txn)
                    .filter_map(|key| key.strip_prefix(MERGE_PREFIX).map(str::to_string))
                    .collect::<BTreeSet<_>>();
                edit_keys.extend(baseline_keys.iter().cloned());
                edit_keys.extend(current_keys.iter().cloned());
                for range_key in edit_keys {
                    let edit_key = format!("{MERGE_PREFIX}{range_key}");
                    match (
                        baseline_keys.contains(&range_key),
                        current_keys.contains(&range_key),
                    ) {
                        (true, true) | (false, false) => {
                            sheet_map.remove(&mut txn, &edit_key);
                        }
                        (_, present) => {
                            sheet_map.try_update(&mut txn, edit_key, present);
                        }
                    }
                }
            }
            for key in hyperlinks {
                let (sheet_map, sheet_model) =
                    sheet_parts_by_key(&sheets, &txn, &keys, model, &key)?;
                sync_hyperlinks(&sheet_map, &mut txn, sheet_model, collaborative)?;
            }
            if collaborative {
                for key in conditional_formats {
                    let (sheet_map, sheet_model) =
                        sheet_parts_by_key(&sheets, &txn, &keys, model, &key)?;
                    let fallback = base_sheet_index(&key)
                        .and_then(|base| self.base.conditional_formats.get(base))
                        .map(Vec::as_slice)
                        .unwrap_or_default();
                    sync_conditional_formats(
                        &mut txn,
                        &sheet_map,
                        sheet_model,
                        fallback,
                        &mut rule_ids,
                    )?;
                }
                for key in auto_filters {
                    let (sheet_map, sheet_model) =
                        sheet_parts_by_key(&sheets, &txn, &keys, model, &key)?;
                    let fallback = base_sheet_index(&key)
                        .and_then(|base| self.base.auto_filters.get(base))
                        .and_then(Option::as_ref);
                    sync_auto_filter(&mut txn, &sheet_map, sheet_model, fallback)?;
                }
            } else {
                for key in conditional_formats.union(&auto_filters) {
                    let (sheet_map, sheet_model) =
                        sheet_parts_by_key(&sheets, &txn, &keys, model, key)?;
                    let json = serde_json::to_string(&sheet_model.conditional_formats).map_err(
                        |error| format!("cannot encode sheet conditional formats: {error}"),
                    )?;
                    sheet_map.try_update(&mut txn, CONDITIONAL_FORMATS, json);
                    let json = serde_json::to_string(&sheet_model.auto_filter)
                        .map_err(|error| format!("cannot encode sheet auto filter: {error}"))?;
                    sheet_map.try_update(&mut txn, AUTO_FILTER, json);
                }
            }
            for (key, frame) in chart_anchors {
                let (sheet_map, sheet_model) =
                    sheet_parts_by_key(&sheets, &txn, &keys, model, &key)?;
                let fallback = base_sheet_index(&key)
                    .and_then(|base| self.base.charts.get(base))
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                sync_chart_anchor(&sheet_map, &mut txn, sheet_model, &frame, fallback)?;
            }
        }
        drop(txn);
        self.apply_history(history);
        Ok(())
    }

    /// The names `keys` store, which the model shows projected when two
    /// appended sheets share one. A write that leaves a sheet's projected name
    /// as it was keeps the stored one, so no replica turns a projection into a
    /// rename.
    fn stored_sheet_names(&self, keys: &[String]) -> Result<Vec<String>, String> {
        let txn = self.doc.transact();
        let sheets = txn
            .get_map(SHEETS)
            .ok_or_else(|| "missing sheet map".to_string())?;
        keys.iter()
            .map(|key| {
                sheets
                    .get(&txn, key)
                    .and_then(|sheet| sheet.cast::<MapRef>().ok())
                    .and_then(|sheet| sheet.get(&txn, NAME))
                    .and_then(|name| name.cast::<String>().ok())
                    .ok_or_else(|| format!("sheet {key} has no stored name"))
            })
            .collect()
    }

    fn current_sheet_keys(&self) -> Result<Vec<String>, String> {
        let txn = self.doc.transact();
        let order = txn
            .get_array(SHEET_ORDER)
            .ok_or_else(|| "missing sheet order".to_string())?;
        sheet_keys(&order, &txn)
    }

    fn validate_sync_state(&self, current: &[String], desired: &[String]) -> Result<(), String> {
        let txn = self.doc.transact();
        let sheets = txn
            .get_map(SHEETS)
            .ok_or_else(|| "missing sheet map".to_string())?;
        for key in current {
            match sheets.get(&txn, key) {
                Some(Out::YMap(_)) => {}
                Some(_) => return Err(format!("sheet {key} is not a map")),
                None => return Err(format!("missing sheet {key}")),
            }
        }
        for key in desired {
            if let Some(value) = sheets.get(&txn, key)
                && !matches!(value, Out::YMap(_))
            {
                return Err(format!("sheet {key} is not a map"));
            }
        }
        Ok(())
    }

    fn plan_sheet_keys(
        &mut self,
        current: &[String],
        ops: &[Op],
        final_len: usize,
        origin: SyncOrigin,
    ) -> Result<(Vec<String>, HistoryAction), String> {
        match origin {
            SyncOrigin::User | SyncOrigin::Agent => {
                let keys = self.reconcile_sheet_keys(current.to_vec(), ops, final_len)?;
                let entry = SheetOrderEntry {
                    before: current.to_vec(),
                    after: keys.clone(),
                };
                Ok((keys, HistoryAction::Push(entry)))
            }
            SyncOrigin::Undo => {
                let entry = self
                    .history
                    .undo
                    .last()
                    .cloned()
                    .ok_or_else(|| "sheet-order undo history is empty".to_string())?;
                if entry.after != current {
                    return Err("sheet-order undo history does not match current state".to_string());
                }
                if entry.before.len() != final_len {
                    return Err("sheet-order undo result does not match workbook".to_string());
                }
                Ok((entry.before.clone(), HistoryAction::Undo(entry)))
            }
            SyncOrigin::Redo => {
                let entry = self
                    .history
                    .redo
                    .last()
                    .cloned()
                    .ok_or_else(|| "sheet-order redo history is empty".to_string())?;
                if entry.before != current {
                    return Err("sheet-order redo history does not match current state".to_string());
                }
                if entry.after.len() != final_len {
                    return Err("sheet-order redo result does not match workbook".to_string());
                }
                Ok((entry.after.clone(), HistoryAction::Redo(entry)))
            }
        }
    }

    fn reconcile_sheet_keys(
        &mut self,
        mut keys: Vec<String>,
        ops: &[Op],
        final_len: usize,
    ) -> Result<Vec<String>, String> {
        for op in ops {
            match op {
                Op::AddSheet { index, .. } => {
                    if *index > keys.len() {
                        return Err(format!("sheet insertion index {index} is out of range"));
                    }
                    let key = self.allocate_sheet_key();
                    keys.insert(*index, key);
                }
                Op::MoveSheet { from, to } => {
                    let key = keys.remove(*from);
                    keys.insert(*to, key);
                }
                Op::RemoveSheet { index } => {
                    if *index >= keys.len() {
                        return Err(format!("sheet removal index {index} is out of range"));
                    }
                    keys.remove(*index);
                }
                _ => {}
            }
        }
        if keys.len() != final_len {
            return Err("sheet order does not match workbook projection".to_string());
        }
        Ok(keys)
    }

    fn apply_history(&mut self, action: HistoryAction) {
        match action {
            HistoryAction::Push(entry) => {
                self.history.undo.push(entry);
                self.history.redo.clear();
            }
            HistoryAction::Undo(entry) => {
                self.history.undo.pop();
                self.history.redo.push(entry);
            }
            HistoryAction::Redo(entry) => {
                self.history.redo.pop();
                self.history.undo.push(entry);
            }
        }
    }

    /// The key carries this client's clock before the batch writes anything.
    /// Every batch that mints one writes at least the key itself, so the next
    /// batch reads a later clock, and a replica that reopens under the same
    /// client id resumes from the clock its own earlier structs reached. The
    /// counter only separates sheets one batch adds. No key repeats, even one
    /// whose sheet an undo deleted.
    fn allocate_sheet_key(&mut self) -> String {
        let clock = self
            .doc
            .transact()
            .state_vector()
            .get(&ClientID::new(self.client_id()));
        let key = format!(
            "{APPENDED_SHEET_PREFIX}{}:{clock}:{}",
            self.client_id(),
            self.next_sheet_id
        );
        self.next_sheet_id += 1;
        key
    }
}

fn observe_projection(doc: &Doc, revision: Arc<AtomicU64>) -> Arc<AtomicBool> {
    let valid = Arc::new(AtomicBool::new(false));
    let observed = valid.clone();
    doc.observe_after_transaction_with("projection", move |transaction| {
        observed.store(false, Ordering::Relaxed);
        if !transaction.insert_set().is_empty() || !transaction.delete_set().is_empty() {
            revision.fetch_add(1, Ordering::Relaxed);
        }
    })
    .expect("authority document has no active transaction");
    valid
}

/// The base-model sheet a stable key names. Bootstrap mints `sheet:N` from the
/// base order and a replica mints `replica:...`, so a legacy state whose sheets
/// were reordered still reads its own fallback features rather than whichever
/// sheet now sits at that position.
pub(crate) fn base_sheet_index(key: &str) -> Option<usize> {
    key.strip_prefix("sheet:")?.parse().ok()
}

pub(crate) fn is_structural_op(op: &Op) -> bool {
    matches!(
        op,
        Op::InsertRows { .. }
            | Op::DeleteRows { .. }
            | Op::InsertCols { .. }
            | Op::DeleteCols { .. }
            // a move permutes rows or columns the way an insert or delete
            // shifts them: it relocates cells without a per-cell op, so it is
            // refused in a collaborative session and counted against the
            // structure exactly as they are
            | Op::MoveRows { .. }
            | Op::MoveCols { .. }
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
            | Op::MergeCells { .. }
            | Op::UnmergeCells { .. }
            | Op::AddSheet { .. }
            | Op::RemoveSheet { .. }
            | Op::MoveSheet { .. }
            | Op::RenameSheet { .. }
            | Op::RestoreSheet { .. }
            | Op::SetCharts { .. }
            | Op::SetDefinedName { .. }
            | Op::DeleteDefinedName { .. }
            | Op::SetDefinedNames { .. }
            | Op::SetTables { .. }
            | Op::RestoreTableColumn { .. }
    )
}

pub(crate) fn is_collaborative_local_layout_op(op: &Op) -> bool {
    matches!(
        op,
        Op::SetFreezePane { .. }
            | Op::MergeCells { .. }
            | Op::UnmergeCells { .. }
            | Op::SetHyperlink { .. }
            | Op::RemoveHyperlink { .. }
    )
}

type FormatEntryWriter = fn(&Stylesheet, u32) -> Result<(String, String), String>;

fn source_style_entries(
    styles: &Stylesheet,
    entry: FormatEntryWriter,
) -> impl Iterator<Item = Result<(String, String), String>> + '_ {
    (0..styles.cell_xfs.len()).map(move |index| {
        let index =
            u32::try_from(index).map_err(|_| "cell format table is too large".to_string())?;
        entry(styles, index)
    })
}

/// Cell entries one bootstrap transaction holds at most when an open seeds in
/// chunks, so no single local apply grows with the workbook.
const SEED_CHUNK: usize = 200_000;

/// Makes the insertions of one bootstrap transaction, in the same order, but
/// commits after every `chunk` cell entries and hands `flush` the update of
/// each committed transaction, the last one included.
fn seed_in_chunks(
    doc: &Doc,
    base: &WorkbookBase,
    model: &WorkbookModel,
    keys: &[String],
    entry: FormatEntryWriter,
    chunk: usize,
    mut flush: impl FnMut(Vec<u8>) -> Result<(), String>,
) -> Result<(), String> {
    let mut txn = doc.transact_mut_with(BOOTSTRAP_ORIGIN);
    let cell_formats = txn.get_or_insert_map(CELL_FORMATS);
    let (key, payload) = cell_format_entry(&CellFormat::default())?;
    cell_formats.try_update(&mut txn, key, payload);
    let mut style_keys = Vec::with_capacity(model.styles.cell_xfs.len());
    for entry in source_style_entries(&model.styles, entry) {
        let (key, payload) = entry?;
        style_keys.push(key.clone());
        cell_formats.try_update(&mut txn, key, payload);
    }
    let meta = txn.get_or_insert_map(META);
    meta.insert(&mut txn, BASE_FINGERPRINT, base.fingerprint.as_str());
    meta.insert(&mut txn, "schemaVersion", SEED_SCHEMA_VERSION);
    meta.insert(&mut txn, STRUCTURE_GENERATION, 0_i64);
    let order = txn.get_or_insert_array(SHEET_ORDER);
    order.insert_range(&mut txn, 0, keys.iter().cloned());
    let sheets = txn.get_or_insert_map(SHEETS);
    let style_key = |style: u32| {
        style_keys
            .get(style as usize)
            .cloned()
            .ok_or_else(|| format!("cell style index {style} is out of range"))
    };
    let mut room = chunk;
    for (key, sheet) in keys.iter().zip(&model.sheets) {
        let sheet_map = sheets.insert(&mut txn, key.as_str(), MapPrelim::default());
        let maps = sync_sheet_frame(&sheet_map, &mut txn, sheet, &sheet.name, false)?;
        for (part, map) in maps.iter().enumerate() {
            let entries: Box<dyn Iterator<Item = (String, Any)> + '_> = match part {
                0 => Box::new(number_entries(&sheet.col_widths)),
                1 => Box::new(desired_contents(sheet).into_iter()),
                2 => Box::new(number_entries(&sheet.row_heights)),
                _ => Box::new(desired_styles(sheet, style_key)?.into_iter()),
            };
            for (key, value) in entries {
                map.try_update(&mut txn, key, value);
                crate::xlsx_model::progress::tick();
                room -= 1;
                if room == 0 {
                    let update = txn.encode_update_v1();
                    drop(txn);
                    flush(update)?;
                    txn = doc.transact_mut_with(BOOTSTRAP_ORIGIN);
                    room = chunk;
                }
            }
        }
    }
    #[cfg(any())]
    let marked = !SCHEMA_SIX_SEED.get();
    #[cfg(not(any()))]
    let marked = true;
    if marked {
        meta.insert(
            &mut txn,
            "schemaVersion",
            current_schema_version(&base.styles),
        );
    }
    let update = txn.encode_update_v1();
    drop(txn);
    flush(update)
}

fn hydrate_doc(doc: &Doc, update: &[u8]) -> Result<(), String> {
    let update = decode_update_v1(update)?;
    doc.transact_mut_with(HYDRATE_ORIGIN)
        .apply_update(update)
        .map_err(|error| error.to_string())
}

fn hydrate_local_doc(doc: &Doc, update: &[u8]) -> Result<(), String> {
    #[cfg(any())]
    LOCAL_HYDRATIONS.set(LOCAL_HYDRATIONS.get() + 1);
    let update = decode_local_update_v1(update)?;
    doc.transact_mut_with(HYDRATE_ORIGIN)
        .apply_update(update)
        .map_err(|error| error.to_string())
}

fn apply_remote(doc: &Doc, update: Update) -> Result<bool, AuthorityError> {
    let mut txn = doc.transact_mut_with(REMOTE_ORIGIN);
    txn.apply_update(update)
        .map_err(|error| AuthorityError::InvalidUpdate(error.to_string()))?;
    Ok(!txn.delete_set().is_empty())
}

/// Re-encodes `bytes` without each client's blocks from the first one past
/// what `known` and the update's own earlier blocks reach, as Yjs holds them,
/// keeping the whole delete set; `None` when every block is reachable.
fn hold_back_unreachable_v1(
    bytes: &[u8],
    layout: &UpdateLayout,
    known: &StateVector,
) -> Option<Vec<u8>> {
    let mut frontiers = HashMap::new();
    let kept = layout
        .clients
        .iter()
        .map(|section| {
            let frontier = frontiers
                .entry(section.client)
                .or_insert_with(|| Some(known.get(&section.client)));
            let mut kept = 0;
            for (index, block) in section.blocks.iter().enumerate() {
                match *frontier {
                    Some(_) if block.skip => {}
                    Some(clock) if block.clock <= clock => {
                        *frontier = Some(clock.max(block.end_clock));
                        kept = index + 1;
                    }
                    _ => {
                        *frontier = None;
                        break;
                    }
                }
            }
            kept
        })
        .collect::<Vec<_>>();
    let held = layout
        .clients
        .iter()
        .zip(&kept)
        .any(|(section, &kept)| section.blocks[kept..].iter().any(|block| !block.skip));
    if !held {
        return None;
    }
    let mut encoder = EncoderV1::new();
    encoder.write_var(kept.iter().filter(|&&kept| kept > 0).count() as u32);
    for (section, &kept) in layout.clients.iter().zip(&kept) {
        if kept == 0 {
            continue;
        }
        encoder.write_var(kept as u32);
        encoder.write_client(section.client);
        encoder.write_var(section.blocks[0].clock);
        encoder.write_all(&bytes[section.blocks[0].start..section.blocks[kept - 1].end]);
    }
    encoder.write_all(&bytes[layout.deletes..]);
    Some(encoder.to_vec())
}

fn has_pending(doc: &Doc) -> bool {
    let txn = doc.transact();
    txn.store().pending_update().is_some() || txn.store().pending_ds().is_some()
}

fn build_undo_manager(
    doc: &Doc,
    undo_stack: Vec<StackItem<()>>,
    redo_stack: Vec<StackItem<()>>,
) -> Result<UndoManager<()>, String> {
    let txn = doc.transact();
    let sheets = txn
        .get_map(SHEETS)
        .ok_or_else(|| "missing sheet map".to_string())?;
    let order = txn
        .get_array(SHEET_ORDER)
        .ok_or_else(|| "missing sheet order".to_string())?;
    drop(txn);
    // A root hydrated from an update has no type until one is asked for, and an
    // untyped root raises no change event, so the manager would never see a
    // sheet join or leave it.
    let mut txn = doc.transact_mut_with(HYDRATE_ORIGIN);
    txn.get_or_insert_map(SHEETS);
    txn.get_or_insert_array(SHEET_ORDER);
    let names = txn.get_or_insert_map(DEFINED_NAMES);
    drop(txn);
    let options = UndoOptions {
        capture_timeout_millis: UNDO_CAPTURE_TIMEOUT_MS,
        tracked_origins: HashSet::from([Origin::from(doc.client_id().get())]),
        capture_transaction: None,
        timestamp: undo_clock(),
        init_undo_stack: undo_stack,
        init_redo_stack: redo_stack,
    };
    let mut undo = UndoManager::with_options(options);
    undo.expand_scope(doc, &sheets);
    undo.expand_scope(doc, &order);
    undo.expand_scope(doc, &names);
    Ok(undo)
}

fn undo_clock() -> Arc<dyn Clock> {
    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    {
        Arc::new(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_millis() as u64)
                .unwrap_or_default()
        })
    }
    #[cfg(all(target_family = "wasm", target_os = "unknown"))]
    {
        use std::sync::atomic::{AtomicU64, Ordering};
        let ticks = AtomicU64::new(0);
        Arc::new(move || ticks.fetch_add(UNDO_CAPTURE_TIMEOUT_MS + 1, Ordering::Relaxed))
    }
}

fn decode_state_vector_v1(bytes: &[u8]) -> Result<StateVector, String> {
    validate_state_vector_entry_count(bytes)?;
    let mut decoder = CheckedDecoderV1::new(bytes);
    let entries = decoder
        .read_var_u32_checked()
        .map_err(|error| error.to_string())?;
    let mut state_vector = StateVector::default();
    for _ in 0..entries {
        let client = decoder
            .read_var_u64_checked()
            .map_err(|error| error.to_string())?;
        let client = checked_client_id(client).map_err(|error| error.to_string())?;
        if state_vector.contains_client(&client) {
            return Err("state vector contains a duplicate client".to_string());
        }
        let clock = decoder
            .read_var_u32_checked()
            .map_err(|error| error.to_string())?;
        checked_clock(clock).map_err(|error| error.to_string())?;
        state_vector.set_max(client, clock);
    }
    if !decoder
        .read_to_end()
        .map_err(|error| error.to_string())?
        .is_empty()
    {
        return Err("state vector contains trailing bytes".to_string());
    }
    Ok(state_vector)
}

fn decode_update_v1(bytes: &[u8]) -> Result<Update, String> {
    decode_checked_update(&mut CheckedDecoderV1::new_update(bytes))
}

/// Decodes an update along with where each block sits; `local` bounds counts
/// by the encoded size, for bytes merged from already-validated updates.
fn decode_update_layout_v1(bytes: &[u8], local: bool) -> Result<(Update, UpdateLayout), String> {
    let mut decoder = CheckedDecoderV1::new_update(bytes);
    if local {
        decoder.max_blocks = bytes.len();
        decoder.max_values = bytes.len();
        decoder.max_delete_ranges = bytes.len();
    }
    decoder.layout = Some(UpdateLayout::default());
    let update = decode_checked_update(&mut decoder)?;
    Ok((update, decoder.layout.unwrap_or_default()))
}

/// Decodes authority-generated bytes with counts bounded by their encoded size.
fn decode_local_update_v1(bytes: &[u8]) -> Result<Update, String> {
    let mut decoder = CheckedDecoderV1::new_update(bytes);
    decoder.max_blocks = bytes.len();
    decoder.max_values = bytes.len();
    decoder.max_delete_ranges = bytes.len();
    decode_checked_update(&mut decoder)
}

fn decode_checked_update(decoder: &mut CheckedDecoderV1<'_>) -> Result<Update, String> {
    catch_unwind(AssertUnwindSafe(|| {
        let update = Update::decode(&mut *decoder).map_err(|error| error.to_string())?;
        if !decoder
            .read_to_end()
            .map_err(|error| error.to_string())?
            .is_empty()
        {
            return Err("update contains trailing bytes".to_string());
        }
        Ok(update)
    }))
    .map_err(|_| "update decoder panicked".to_string())?
}

#[derive(Clone, Copy)]
enum CaptureKind {
    BlockClock,
    BlockCount,
    ClientCount,
    DeleteClient,
    DeleteClientCount,
    DeleteRangeCount,
    SkipLength,
}

struct VarCapture {
    kind: CaptureKind,
    bytes: u8,
    shift: u32,
    value: u64,
}

impl VarCapture {
    fn new(kind: CaptureKind) -> Self {
        Self {
            kind,
            bytes: 0,
            shift: 0,
            value: 0,
        }
    }
}

#[derive(Clone, Copy)]
enum PendingLength {
    Any,
    Deleted,
    Gc,
    Type,
}

#[derive(Default)]
struct UpdateLayout {
    clients: Vec<ClientLayout>,
    deletes: usize,
}

struct ClientLayout {
    client: ClientID,
    blocks: Vec<BlockLayout>,
}

struct BlockLayout {
    start: usize,
    end: usize,
    clock: u32,
    end_clock: u32,
    skip: bool,
}

struct CheckedDecoderV1<'a> {
    inner: DecoderV1<'a>,
    len: usize,
    remaining: usize,
    layout: Option<UpdateLayout>,
    max_blocks: usize,
    max_values: usize,
    max_delete_ranges: usize,
    clock: Option<u32>,
    delete_clock: Option<u32>,
    capture: Option<VarCapture>,
    pending_length: Option<PendingLength>,
    update_mode: bool,
    update_clients_remaining: u32,
    blocks_remaining: u32,
    total_blocks: usize,
    any_items_remaining: u32,
    any_block_len: u32,
    declared_any_items: usize,
    decoded_any_values: usize,
    delete_clients_remaining: u32,
    delete_ranges_remaining: u32,
    total_delete_ranges: usize,
}

impl<'a> CheckedDecoderV1<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            inner: DecoderV1::from(bytes),
            len: bytes.len(),
            remaining: bytes.len(),
            layout: None,
            max_blocks: MAX_UPDATE_BLOCKS,
            max_values: MAX_UPDATE_VALUES,
            max_delete_ranges: MAX_UPDATE_DELETE_RANGES,
            clock: None,
            delete_clock: None,
            capture: None,
            pending_length: None,
            update_mode: false,
            update_clients_remaining: 0,
            blocks_remaining: 0,
            total_blocks: 0,
            any_items_remaining: 0,
            any_block_len: 0,
            declared_any_items: 0,
            decoded_any_values: 0,
            delete_clients_remaining: 0,
            delete_ranges_remaining: 0,
            total_delete_ranges: 0,
        }
    }

    fn new_update(bytes: &'a [u8]) -> Self {
        let mut decoder = Self::new(bytes);
        decoder.update_mode = true;
        decoder.capture = Some(VarCapture::new(CaptureKind::ClientCount));
        decoder
    }

    fn offset(&self) -> usize {
        self.len - self.remaining
    }

    fn begin_capture(&mut self, kind: CaptureKind) -> Result<(), DecodeError> {
        if self.capture.is_some() {
            return Err(decode_error("overlapping update varints"));
        }
        let offset = self.offset();
        if let CaptureKind::DeleteClientCount = kind
            && let Some(layout) = &mut self.layout
        {
            layout.deletes = offset;
        }
        self.capture = Some(VarCapture::new(kind));
        Ok(())
    }

    fn feed_capture(&mut self, byte: u8) -> Result<(), DecodeError> {
        let Some(mut capture) = self.capture.take() else {
            return Ok(());
        };
        capture.bytes = capture
            .bytes
            .checked_add(1)
            .ok_or(DecodeError::InvalidVarInt)?;
        let payload = u64::from(byte & 0x7f);
        if capture.shift >= 64 || payload > (u64::MAX >> capture.shift) {
            return Err(DecodeError::InvalidVarInt);
        }
        capture.value |= payload << capture.shift;
        if byte & 0x80 != 0 {
            if capture.shift >= 63 {
                return Err(DecodeError::InvalidVarInt);
            }
            capture.shift += 7;
            self.capture = Some(capture);
            return Ok(());
        }
        if capture.bytes > 1 && payload == 0 {
            return Err(DecodeError::InvalidVarInt);
        }

        match capture.kind {
            CaptureKind::BlockClock => {
                let clock = u32::try_from(capture.value).map_err(|_| DecodeError::InvalidVarInt)?;
                checked_clock(clock)?;
                self.clock = Some(clock);
            }
            CaptureKind::BlockCount => {
                let blocks =
                    u32::try_from(capture.value).map_err(|_| DecodeError::InvalidVarInt)?;
                if self.update_clients_remaining == 0 || blocks == 0 {
                    return Err(decode_error("update contains an empty client block set"));
                }
                let blocks = blocks as usize;
                self.total_blocks = self
                    .total_blocks
                    .checked_add(blocks)
                    .ok_or_else(|| decode_error("update block count overflow"))?;
                if self.total_blocks > self.max_blocks || blocks > self.remaining {
                    return Err(decode_error("update contains too many blocks"));
                }
                self.blocks_remaining = blocks as u32;
            }
            CaptureKind::ClientCount => {
                let clients =
                    u32::try_from(capture.value).map_err(|_| DecodeError::InvalidVarInt)?;
                if clients > MAX_STATE_VECTOR_ENTRIES {
                    return Err(decode_error("update contains too many clients"));
                }
                self.update_clients_remaining = clients;
                self.begin_capture(if clients == 0 {
                    CaptureKind::DeleteClientCount
                } else {
                    CaptureKind::BlockCount
                })?;
            }
            CaptureKind::DeleteClient => {
                checked_client_id(capture.value)?;
                self.begin_capture(CaptureKind::DeleteRangeCount)?;
            }
            CaptureKind::DeleteClientCount => {
                let clients =
                    u32::try_from(capture.value).map_err(|_| DecodeError::InvalidVarInt)?;
                if clients > MAX_STATE_VECTOR_ENTRIES {
                    return Err(decode_error("update delete set contains too many clients"));
                }
                self.delete_clients_remaining = clients;
            }
            CaptureKind::DeleteRangeCount => {
                let ranges =
                    u32::try_from(capture.value).map_err(|_| DecodeError::InvalidVarInt)?;
                let total = self
                    .total_delete_ranges
                    .checked_add(ranges as usize)
                    .ok_or_else(|| decode_error("update delete range count overflow"))?;
                if total > self.max_delete_ranges || ranges as usize > self.remaining {
                    return Err(decode_error("update contains too many delete ranges"));
                }
                self.total_delete_ranges = total;
                self.delete_ranges_remaining = ranges;
                if ranges == 0 {
                    self.finish_delete_client()?;
                }
            }
            CaptureKind::SkipLength => {
                let len = u32::try_from(capture.value).map_err(|_| DecodeError::InvalidVarInt)?;
                if len == 0 {
                    return Err(decode_error("update contains an empty skip block"));
                }
                self.advance_clock(len)?;
                self.finish_block()?;
            }
        }
        Ok(())
    }

    fn advance_clock(&mut self, len: u32) -> Result<(), DecodeError> {
        let clock = self
            .clock
            .ok_or_else(|| decode_error("update block is missing its initial clock"))?;
        let next = clock
            .checked_add(len)
            .ok_or_else(|| decode_error("update block clock overflows u32"))?;
        checked_clock(next)?;
        self.clock = Some(next);
        Ok(())
    }

    fn finish_block(&mut self) -> Result<(), DecodeError> {
        if self.blocks_remaining == 0 {
            return Err(decode_error("update contains more blocks than declared"));
        }
        let (end, end_clock) = (self.offset(), self.clock.unwrap_or_default());
        if let Some(block) = self
            .layout
            .as_mut()
            .and_then(|layout| layout.clients.last_mut())
            .and_then(|section| section.blocks.last_mut())
        {
            block.end = end;
            block.end_clock = end_clock;
        }
        self.blocks_remaining -= 1;
        if self.blocks_remaining == 0 {
            self.clock = None;
            self.update_clients_remaining = self
                .update_clients_remaining
                .checked_sub(1)
                .ok_or_else(|| decode_error("update client count underflow"))?;
            self.begin_capture(if self.update_clients_remaining == 0 {
                CaptureKind::DeleteClientCount
            } else {
                CaptureKind::BlockCount
            })?;
        }
        Ok(())
    }

    fn finish_delete_client(&mut self) -> Result<(), DecodeError> {
        self.delete_clients_remaining = self
            .delete_clients_remaining
            .checked_sub(1)
            .ok_or_else(|| decode_error("update delete client count underflow"))?;
        Ok(())
    }

    fn read_var_u64_checked(&mut self) -> Result<u64, DecodeError> {
        if self.capture.is_some() {
            return Err(decode_error(
                "unexpected checked varint during update framing",
            ));
        }
        let mut value = 0_u64;
        let mut shift = 0_u32;
        let mut bytes = 0_u8;
        loop {
            let byte = self.read_u8()?;
            bytes += 1;
            let payload = u64::from(byte & 0x7f);
            if shift >= 64 || payload > (u64::MAX >> shift) {
                return Err(DecodeError::InvalidVarInt);
            }
            value |= payload << shift;
            if byte & 0x80 == 0 {
                if bytes > 1 && payload == 0 {
                    return Err(DecodeError::InvalidVarInt);
                }
                return Ok(value);
            }
            if shift >= 63 {
                return Err(DecodeError::InvalidVarInt);
            }
            shift += 7;
        }
    }

    fn read_var_u32_checked(&mut self) -> Result<u32, DecodeError> {
        u32::try_from(self.read_var_u64_checked()?).map_err(|_| DecodeError::InvalidVarInt)
    }

    fn read_var_usize_checked(&mut self) -> Result<usize, DecodeError> {
        usize::try_from(self.read_var_u64_checked()?).map_err(|_| DecodeError::InvalidVarInt)
    }

    fn read_var_i64_checked(&mut self) -> Result<i64, DecodeError> {
        let first = self.read_u8()?;
        let negative = first & 0x40 != 0;
        let mut magnitude = u64::from(first & 0x3f);
        let mut byte = first;
        let mut shift = 6_u32;
        while byte & 0x80 != 0 {
            byte = self.read_u8()?;
            let payload = u64::from(byte & 0x7f);
            if shift >= 63 || payload > (i64::MAX as u64 >> shift) {
                return Err(DecodeError::InvalidVarInt);
            }
            magnitude |= payload << shift;
            if byte & 0x80 == 0 {
                if payload == 0 {
                    return Err(DecodeError::InvalidVarInt);
                }
                break;
            }
            shift += 7;
        }
        if negative && magnitude == 0 {
            return Err(DecodeError::InvalidVarInt);
        }
        let value = i64::try_from(magnitude).map_err(|_| DecodeError::InvalidVarInt)?;
        Ok(if negative { -value } else { value })
    }

    fn read_id(&mut self) -> Result<ID, DecodeError> {
        let client = checked_client_id(self.read_var_u64_checked()?)?;
        let clock = self.read_var_u32_checked()?;
        checked_clock(clock)?;
        Ok(ID::new(client, clock))
    }

    fn decode_any(&mut self, depth: u8) -> Result<Any, DecodeError> {
        if depth >= 64 {
            return Err(decode_error("update value nesting exceeds 64 levels"));
        }
        self.decoded_any_values = self
            .decoded_any_values
            .checked_add(1)
            .ok_or_else(|| decode_error("update value count overflow"))?;
        if self.decoded_any_values > self.max_values {
            return Err(decode_error("update contains too many values"));
        }
        Ok(match self.read_u8()? {
            127 => Any::Undefined,
            126 => Any::Null,
            125 => Any::Number(self.read_var_i64_checked()? as f64),
            124 => Any::Number(self.read_f32()? as f64),
            123 => Any::Number(self.read_f64()?),
            122 => Any::BigInt(self.read_i64()?),
            121 => Any::Bool(false),
            120 => Any::Bool(true),
            119 => Any::String(Arc::from(self.read_string()?)),
            118 => {
                let len = self.read_var_usize_checked()?;
                if len > self.remaining
                    || len > self.max_values.saturating_sub(self.decoded_any_values)
                {
                    return Err(decode_error("update map length exceeds its payload"));
                }
                let mut map = HashMap::new();
                map.try_reserve(len)?;
                for _ in 0..len {
                    let key = self.read_string()?.to_owned();
                    map.insert(key, self.decode_any(depth + 1)?);
                }
                Any::Map(Arc::new(map))
            }
            117 => {
                let len = self.read_var_usize_checked()?;
                if len > self.remaining
                    || len > self.max_values.saturating_sub(self.decoded_any_values)
                {
                    return Err(decode_error("update array length exceeds its payload"));
                }
                let mut values = Vec::new();
                values.try_reserve(len)?;
                for _ in 0..len {
                    values.push(self.decode_any(depth + 1)?);
                }
                Any::Array(Arc::from(values))
            }
            116 => {
                let len = self.read_var_u32_checked()? as usize;
                Any::Buffer(Arc::from(self.read_exact(len)?))
            }
            _ => return Err(DecodeError::UnexpectedValue),
        })
    }
}

impl Read for CheckedDecoderV1<'_> {
    fn read_exact(&mut self, len: usize) -> Result<&[u8], DecodeError> {
        if len > self.remaining {
            return Err(DecodeError::EndOfBuffer(len));
        }
        let bytes = self.inner.read_exact(len)?;
        self.remaining -= len;
        Ok(bytes)
    }

    fn read_u8(&mut self) -> Result<u8, DecodeError> {
        if self.remaining == 0 {
            return Err(DecodeError::EndOfBuffer(1));
        }
        let byte = self.inner.read_u8()?;
        self.remaining -= 1;
        self.feed_capture(byte)?;
        Ok(byte)
    }

    fn read_string(&mut self) -> Result<&str, DecodeError> {
        let len = self.read_var_u32_checked()? as usize;
        let bytes = self.read_exact(len)?;
        std::str::from_utf8(bytes).map_err(|error| decode_error(error.to_string()))
    }
}

impl Decoder for CheckedDecoderV1<'_> {
    fn reset_ds_cur_val(&mut self) {
        self.delete_clock = None;
        if self.capture.is_none()
            && self.delete_clients_remaining > 0
            && self.delete_ranges_remaining == 0
        {
            self.capture = Some(VarCapture::new(CaptureKind::DeleteClient));
        }
    }

    fn read_ds_clock(&mut self) -> Result<u32, DecodeError> {
        if self.delete_ranges_remaining == 0 {
            return Err(decode_error("update contains an undeclared delete range"));
        }
        let clock = self.read_var_u32_checked()?;
        checked_clock(clock)?;
        self.delete_clock = Some(clock);
        Ok(clock)
    }

    fn read_ds_len(&mut self) -> Result<u32, DecodeError> {
        let len = self.read_var_u32_checked()?;
        if len == 0 {
            return Err(decode_error("update contains an empty delete range"));
        }
        let end = self
            .delete_clock
            .ok_or_else(|| decode_error("delete range is missing its clock"))?
            .checked_add(len)
            .ok_or_else(|| decode_error("delete range clock overflows u32"))?;
        checked_clock(end)?;
        self.delete_ranges_remaining -= 1;
        if self.delete_ranges_remaining == 0 {
            self.finish_delete_client()?;
        }
        Ok(len)
    }

    fn read_left_id(&mut self) -> Result<ID, DecodeError> {
        self.read_id()
    }

    fn read_right_id(&mut self) -> Result<ID, DecodeError> {
        self.read_id()
    }

    fn read_client(&mut self) -> Result<ClientID, DecodeError> {
        if self.blocks_remaining == 0 {
            return Err(decode_error("update client is missing its block count"));
        }
        let client = checked_client_id(self.read_var_u64_checked()?)?;
        if let Some(layout) = &mut self.layout {
            layout.clients.push(ClientLayout {
                client,
                blocks: Vec::new(),
            });
        }
        self.begin_capture(CaptureKind::BlockClock)?;
        Ok(client)
    }

    fn read_info(&mut self) -> Result<u8, DecodeError> {
        if self.pending_length.is_some() {
            return Err(decode_error("update block is missing its content length"));
        }
        let (start, clock) = (self.offset(), self.clock.unwrap_or_default());
        let info = self.read_u8()?;
        if let Some(section) = self
            .layout
            .as_mut()
            .and_then(|layout| layout.clients.last_mut())
        {
            section.blocks.push(BlockLayout {
                start,
                end: start,
                clock,
                end_clock: clock,
                skip: info == BLOCK_SKIP_REF_NUMBER,
            });
        }
        if info == BLOCK_SKIP_REF_NUMBER {
            self.begin_capture(CaptureKind::SkipLength)?;
        } else if info == BLOCK_GC_REF_NUMBER {
            self.pending_length = Some(PendingLength::Gc);
        } else {
            match info & 0x0f {
                BLOCK_ITEM_DELETED_REF_NUMBER => {
                    self.pending_length = Some(PendingLength::Deleted);
                }
                BLOCK_ITEM_TYPE_REF_NUMBER => {
                    self.pending_length = Some(PendingLength::Type);
                }
                BLOCK_ITEM_ANY_REF_NUMBER => {
                    self.pending_length = Some(PendingLength::Any);
                }
                _ => return Err(decode_error("update contains an unsupported block type")),
            }
        }
        Ok(info)
    }

    fn read_parent_info(&mut self) -> Result<bool, DecodeError> {
        match self.read_var_u32_checked()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(decode_error("update contains invalid parent info")),
        }
    }

    fn read_type_ref(&mut self) -> Result<u8, DecodeError> {
        if !matches!(self.pending_length.take(), Some(PendingLength::Type)) {
            return Err(decode_error("update contains an unexpected shared type"));
        }
        let type_ref = self.read_u8()?;
        if type_ref != TYPE_REFS_ARRAY && type_ref != TYPE_REFS_MAP {
            return Err(decode_error("update contains an unsupported shared type"));
        }
        self.advance_clock(1)?;
        self.finish_block()?;
        Ok(type_ref)
    }

    fn read_len(&mut self) -> Result<u32, DecodeError> {
        let len = self.read_var_u32_checked()?;
        let pending = self
            .pending_length
            .take()
            .ok_or_else(|| decode_error("update contains an unexpected block length"))?;
        match pending {
            PendingLength::Gc => {
                if len == 0 {
                    return Err(decode_error("update contains an empty GC block"));
                }
                self.advance_clock(len)?;
                self.finish_block()?;
            }
            PendingLength::Deleted => {
                self.advance_clock(len)?;
                self.finish_block()?;
            }
            PendingLength::Any => {
                self.declared_any_items = self
                    .declared_any_items
                    .checked_add(len as usize)
                    .ok_or_else(|| decode_error("update value count overflow"))?;
                if self.declared_any_items > self.max_values || len as usize > self.remaining {
                    return Err(decode_error("update contains too many values"));
                }
                self.any_items_remaining = len;
                self.any_block_len = len;
                if len == 0 {
                    self.finish_block()?;
                }
            }
            PendingLength::Type => {
                return Err(decode_error("shared type block contains a length"));
            }
        }
        Ok(len)
    }

    fn read_any(&mut self) -> Result<Any, DecodeError> {
        if self.any_items_remaining == 0 {
            return Err(decode_error("update contains an undeclared value"));
        }
        let value = self.decode_any(0)?;
        self.any_items_remaining -= 1;
        if self.any_items_remaining == 0 {
            self.advance_clock(self.any_block_len)?;
            self.any_block_len = 0;
            self.finish_block()?;
        }
        Ok(value)
    }

    fn read_json(&mut self) -> Result<Any, DecodeError> {
        Ok(Any::from_json(self.read_string()?)?)
    }

    fn read_key(&mut self) -> Result<Arc<str>, DecodeError> {
        Ok(Arc::from(self.read_string()?))
    }

    fn read_to_end(&mut self) -> Result<&[u8], DecodeError> {
        if self.update_mode
            && (self.capture.is_some()
                || self.update_clients_remaining != 0
                || self.blocks_remaining != 0
                || self.pending_length.is_some()
                || self.any_items_remaining != 0
                || self.delete_clients_remaining != 0
                || self.delete_ranges_remaining != 0)
        {
            return Err(decode_error("update ended before its declared content"));
        }
        let bytes = self.inner.read_to_end()?;
        if bytes.len() != self.remaining {
            return Err(decode_error("update decoder length mismatch"));
        }
        Ok(bytes)
    }
}

fn checked_client_id(client: u64) -> Result<ClientID, DecodeError> {
    if client > MAX_SAFE_CLIENT_ID {
        Err(decode_error("client ID exceeds the 53-bit Yjs limit"))
    } else {
        Ok(ClientID::new(client))
    }
}

fn checked_clock(clock: u32) -> Result<(), DecodeError> {
    if clock > MAX_SAFE_CLOCK {
        Err(decode_error("clock exceeds the supported i32 range"))
    } else {
        Ok(())
    }
}

fn decode_error(message: impl Into<String>) -> DecodeError {
    DecodeError::Custom(message.into())
}

fn validate_state_vector_entry_count(bytes: &[u8]) -> Result<(), String> {
    let Some((&first, _)) = bytes.split_first() else {
        return Err("state vector is empty".to_string());
    };
    let mut value = u32::from(first & 0x7f);
    let mut shift = 7;
    let mut used = 1;
    let mut byte = first;
    while byte & 0x80 != 0 {
        if used == 5 || used >= bytes.len() {
            return Err("invalid state vector entry count".to_string());
        }
        byte = bytes[used];
        if used == 4 && byte > 0x0f {
            return Err("invalid state vector entry count".to_string());
        }
        value |= u32::from(byte & 0x7f) << shift;
        shift += 7;
        used += 1;
    }
    if value > MAX_STATE_VECTOR_ENTRIES {
        return Err(format!(
            "state vector contains {value} entries, exceeds the {MAX_STATE_VECTOR_ENTRIES}-entry limit"
        ));
    }
    if value as usize > bytes.len().saturating_sub(used) / 2 {
        return Err("state vector entry count exceeds its payload".to_string());
    }
    Ok(())
}

fn requires_full_semantic_sync(op: &Op) -> bool {
    matches!(
        op,
        Op::InsertRows { .. }
            | Op::DeleteRows { .. }
            | Op::InsertCols { .. }
            | Op::DeleteCols { .. }
            // the incremental path folds each op into the baseline features it
            // names by track index; a move rewrites merges, hyperlinks,
            // conditional formats and filters on tracks it never names, which
            // only a whole-model write republishes
            | Op::MoveRows { .. }
            | Op::MoveCols { .. }
            | Op::SetHyperlinks { .. }
            | Op::RestoreColStyles { .. }
            | Op::RestoreRowStyles { .. }
            | Op::SetCharts { .. }
            | Op::RemoveSheet { .. }
            | Op::MoveSheet { .. }
            | Op::RenameSheet { .. }
            | Op::RestoreSheet { .. }
            | Op::SetTables { .. }
            | Op::RestoreTableColumn { .. }
    )
}

#[derive(Clone)]
enum SheetToken {
    Existing(String),
    Added(usize),
}

fn targeted_sheet_keys(
    current: &[String],
    desired: &[String],
    ops: &[Op],
) -> Result<Vec<Option<String>>, String> {
    let mut tokens = current
        .iter()
        .cloned()
        .map(SheetToken::Existing)
        .collect::<Vec<_>>();
    let mut targets = Vec::with_capacity(ops.len());
    let mut next_added = 0;
    for op in ops {
        match op {
            Op::AddSheet { index, .. } => {
                if *index > tokens.len() {
                    return Err(format!("sheet insertion index {index} is out of range"));
                }
                tokens.insert(*index, SheetToken::Added(next_added));
                next_added += 1;
                targets.push(None);
            }
            Op::RemoveSheet { index } => {
                if *index >= tokens.len() {
                    return Err(format!("sheet removal index {index} is out of range"));
                }
                tokens.remove(*index);
                targets.push(None);
            }
            Op::MoveSheet { from, to } => {
                let token = tokens.remove(*from);
                tokens.insert(*to, token);
                targets.push(None);
            }
            Op::SetDefinedNames { .. }
            | Op::SetTables { .. }
            | Op::RestoreTableColumn { .. }
            | Op::SetDefinedName { .. }
            | Op::DeleteDefinedName { .. } => targets.push(None),
            op => {
                let sheet = op_sheet(op)
                    .ok_or_else(|| "operation has no sheet target".to_string())?
                    .0 as usize;
                let token = tokens
                    .get(sheet)
                    .cloned()
                    .ok_or_else(|| format!("sheet {sheet} is out of range"))?;
                targets.push(Some(token));
            }
        }
    }
    if tokens.len() != desired.len() {
        return Err("sheet operation plan does not match final order".to_string());
    }
    let mut added = HashMap::new();
    for (token, key) in tokens.iter().zip(desired) {
        match token {
            SheetToken::Existing(existing) if existing != key => {
                return Err("sheet operation plan changed retained identity".to_string());
            }
            SheetToken::Existing(_) => {}
            SheetToken::Added(id) => {
                added.insert(*id, key.clone());
            }
        }
    }
    let active = desired.iter().map(String::as_str).collect::<HashSet<_>>();
    Ok(targets
        .into_iter()
        .map(|target| match target {
            Some(SheetToken::Existing(key)) if active.contains(key.as_str()) => Some(key),
            Some(SheetToken::Added(id)) => added.get(&id).cloned(),
            _ => None,
        })
        .collect())
}

fn op_sheet(op: &Op) -> Option<SheetId> {
    match op {
        Op::SetCell { sheet, .. }
        | Op::RestoreArrayFormula { sheet, .. }
        | Op::ClipArrayFormula { sheet, .. }
        | Op::InsertRows { sheet, .. }
        | Op::DeleteRows { sheet, .. }
        | Op::InsertCols { sheet, .. }
        | Op::DeleteCols { sheet, .. }
        // a move edits one sheet's tracks, so it resolves its target sheet the
        // same way every other sheet-local op does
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
        | Op::ApplyRangeFormat { sheet, .. }
        | Op::RenameSheet { sheet, .. }
        | Op::RestoreSheet { sheet, .. } => Some(*sheet),
        Op::AddSheet { .. }
        | Op::RemoveSheet { .. }
        | Op::MoveSheet { .. }
        | Op::SetDefinedName { .. }
        | Op::DeleteDefinedName { .. }
        | Op::SetDefinedNames { .. }
        | Op::SetTables { .. }
        | Op::RestoreTableColumn { .. } => None,
    }
}

fn patch_sheet_order(
    order: &ArrayRef,
    txn: &mut TransactionMut<'_>,
    existing: &[String],
    desired: &[String],
) -> Result<(), String> {
    let mut working = existing.to_vec();
    let mut index = 0;
    while index < desired.len() {
        if working.get(index) == desired.get(index) {
            index += 1;
            continue;
        }
        if let Some(offset) = working[index..]
            .iter()
            .position(|key| key == &desired[index])
        {
            order.remove_range(txn, yrs_index(index)?, yrs_index(offset)?);
            working.drain(index..index + offset);
        } else {
            order.insert(txn, yrs_index(index)?, desired[index].clone());
            working.insert(index, desired[index].clone());
            index += 1;
        }
    }
    if working.len() > desired.len() {
        order.remove_range(
            txn,
            yrs_index(desired.len())?,
            yrs_index(working.len() - desired.len())?,
        );
    }
    Ok(())
}

fn yrs_index(index: usize) -> Result<u32, String> {
    u32::try_from(index).map_err(|_| "sheet order exceeds Yrs index range".to_string())
}

fn sheet_map_for_sync(
    sheets: &MapRef,
    txn: &mut TransactionMut<'_>,
    key: &str,
) -> Result<MapRef, String> {
    match sheets.get(txn, key) {
        Some(Out::YMap(map)) => Ok(map),
        Some(_) => Err(format!("sheet {key} is not a map")),
        None => Ok(sheets.insert(txn, key, MapPrelim::default())),
    }
}

fn sheet_parts_by_key<'a, T: ReadTxn>(
    sheets: &MapRef,
    txn: &T,
    keys: &[String],
    model: &'a WorkbookModel,
    key: &str,
) -> Result<(MapRef, &'a Sheet), String> {
    let index = keys
        .iter()
        .position(|candidate| candidate == key)
        .ok_or_else(|| format!("sheet {key} is not active"))?;
    let sheet_map = sheets
        .get(txn, key)
        .and_then(|value| value.cast::<MapRef>().ok())
        .ok_or_else(|| format!("missing sheet {key}"))?;
    let sheet_model = model
        .sheets
        .get(index)
        .ok_or_else(|| format!("sheet {key} is missing from the projection"))?;
    Ok((sheet_map, sheet_model))
}

fn sync_sheet(
    sheet_map: &MapRef,
    txn: &mut TransactionMut<'_>,
    sheet: &Sheet,
    name: &str,
    stylesheet: &Stylesheet,
    collaborative: bool,
) -> Result<(), String> {
    sync_sheet_with_style_key(sheet_map, txn, sheet, name, collaborative, |style| {
        style_key(stylesheet, style)
    })
}

fn sync_sheet_with_style_key(
    sheet_map: &MapRef,
    txn: &mut TransactionMut<'_>,
    sheet: &Sheet,
    name: &str,
    collaborative: bool,
    style_key: impl Fn(u32) -> Result<String, String>,
) -> Result<(), String> {
    let [col_widths, contents, row_heights, styles] =
        sync_sheet_frame(sheet_map, txn, sheet, name, collaborative)?;
    sync_numbers(&col_widths, txn, &sheet.col_widths);
    sync_map(&contents, txn, desired_contents(sheet));
    sync_numbers(&row_heights, txn, &sheet.row_heights);
    sync_map(&styles, txn, desired_styles(sheet, style_key)?);
    Ok(())
}

/// Writes every key of a sheet but its per-cell entries, and returns the maps
/// those go in: column widths, contents, row heights and styles. Under
/// `collaborative`, rules and filters keep to their own writes, because storing
/// the projection would fold rules into the baseline and overwrite a filter a
/// peer set at the same time.
fn sync_sheet_frame(
    sheet_map: &MapRef,
    txn: &mut TransactionMut<'_>,
    sheet: &Sheet,
    name: &str,
    collaborative: bool,
) -> Result<[MapRef; 4], String> {
    let col_widths: MapRef = sheet_map.get_or_init(txn, COL_WIDTHS);
    let contents: MapRef = sheet_map.get_or_init(txn, CONTENTS);
    if !sheet.row_styles.is_empty() || sheet_map.get(txn, ROW_STYLES).is_some() {
        let rows = sheet
            .row_styles
            .iter()
            .map(|(&row, &style)| Any::Array(vec![Any::from(row), Any::from(style)].into()))
            .collect::<Vec<_>>();
        sheet_map.try_update(txn, ROW_STYLES, Any::Array(rows.into()));
    }
    if !sheet.col_styles.is_empty() || sheet_map.get(txn, COL_STYLES).is_some() {
        let columns = sheet
            .col_styles
            .iter()
            .map(|run| {
                Any::Array(
                    vec![Any::from(run.first), Any::from(run.last), Any::from(run.xf)].into(),
                )
            })
            .collect::<Vec<_>>();
        sheet_map.try_update(txn, COL_STYLES, Any::Array(columns.into()));
    }
    sheet_map.try_update(txn, FREEZE_PANE, freeze_pane_to_any(sheet.freeze_pane));
    let hyperlinks = encode_hyperlinks(&sheet.hyperlinks)?;
    sheet_map.try_update(txn, HYPERLINKS, hyperlinks);
    clear_hyperlink_edits(sheet_map, txn);
    if !collaborative && (sheet.auto_filter.is_some() || sheet_map.get(txn, AUTO_FILTER).is_some())
    {
        let json = serde_json::to_string(&sheet.auto_filter)
            .map_err(|error| format!("cannot encode sheet auto filter: {error}"))?;
        sheet_map.try_update(txn, AUTO_FILTER, json);
    }
    if !collaborative
        && (!sheet.conditional_formats.is_empty()
            || sheet_map.get(txn, CONDITIONAL_FORMATS).is_some())
    {
        let conditional_formats = serde_json::to_string(&sheet.conditional_formats)
            .map_err(|error| format!("cannot encode sheet conditional formats: {error}"))?;
        sheet_map.try_update(txn, CONDITIONAL_FORMATS, conditional_formats);
    }
    let charts = encode_charts(&sheet.charts)?;
    sheet_map.try_update(txn, CHARTS, charts);
    sheet_map.try_update(txn, MERGES, merges_to_any(&sheet.merges));
    clear_merge_edits(sheet_map, txn);
    sheet_map.try_update(txn, NAME, name);
    let row_heights: MapRef = sheet_map.get_or_init(txn, ROW_HEIGHTS);
    let styles: MapRef = sheet_map.get_or_init(txn, STYLES);
    Ok([col_widths, contents, row_heights, styles])
}

fn desired_contents(sheet: &Sheet) -> BTreeMap<String, Any> {
    sheet
        .iter_cells()
        .filter_map(|(at, cell)| content_to_any(cell).map(|value| (cell_key(at), value)))
        .collect()
}

fn desired_styles(
    sheet: &Sheet,
    style_key: impl Fn(u32) -> Result<String, String>,
) -> Result<BTreeMap<String, Any>, String> {
    sheet
        .iter_cells()
        .filter_map(|(at, cell)| cell.style.map(|style| (at, style)))
        .map(|(at, style)| style_key(style).map(|key| (cell_key(at), Any::from(key))))
        .collect()
}

fn number_entries(values: &BTreeMap<u32, f64>) -> impl Iterator<Item = (String, Any)> + '_ {
    values
        .iter()
        .map(|(index, &value)| (index.to_string(), Any::from(value)))
}

fn sync_map(map: &MapRef, txn: &mut TransactionMut<'_>, desired: BTreeMap<String, Any>) {
    let mut stale = map
        .keys(txn)
        .filter(|key| !desired.contains_key(*key))
        .map(str::to_string)
        .collect::<Vec<_>>();
    stale.sort();
    for key in stale {
        map.remove(txn, &key);
    }
    for (key, value) in desired {
        map.try_update(txn, key, value);
    }
}

/// Repins one frame in a sheet's stored chart state. The model's other anchors
/// can be projections of another sheet's, so only this frame takes its value.
fn sync_chart_anchor(
    sheet_map: &MapRef,
    txn: &mut TransactionMut<'_>,
    sheet: &Sheet,
    frame: &str,
    fallback: &[SheetChart],
) -> Result<(), String> {
    let mut stored = match sheet_map.get(txn, CHARTS) {
        Some(Out::Any(Any::String(json))) => decode_charts(&json)?,
        Some(_) => return Err("sheet charts are not a string".to_string()),
        None => fallback.to_vec(),
    };
    let moved = sheet.charts.iter().find(|chart| chart.frame_id() == frame);
    let held = stored.iter_mut().find(|chart| chart.frame_id() == frame);
    let (Some(moved), Some(held)) = (moved, held) else {
        return Err(format!("sheet does not store chart {frame}"));
    };
    held.anchor = moved.anchor;
    let charts = serde_json::to_string(&stored)
        .map_err(|error| format!("cannot encode sheet charts: {error}"))?;
    sheet_map.try_update(txn, CHARTS, charts);
    Ok(())
}

fn sync_authored_cell(
    sheet_map: &MapRef,
    txn: &mut TransactionMut<'_>,
    sheet: &Sheet,
    at: CellRef,
) -> Result<(), String> {
    let contents: MapRef = sheet_map.get_or_init(txn, CONTENTS);
    let key = cell_key(at);
    match sheet.cell(at) {
        Some(cell) => {
            let current = match contents.get(txn, &key) {
                Some(Out::Any(value)) => Some(content_from_any(&value)?),
                Some(_) => return Err(format!("cell content {key} is not an atomic value")),
                None => None,
            };
            if !authored_content_equal(current.as_ref(), Some(cell)) {
                sync_optional(&contents, txn, &key, content_to_any(cell));
            }
        }
        None => {
            contents.remove(txn, &key);
        }
    }
    Ok(())
}

fn sync_cell_format(
    sheet_map: &MapRef,
    txn: &mut TransactionMut<'_>,
    sheet: &Sheet,
    stylesheet: &Stylesheet,
    at: CellRef,
) -> Result<(), String> {
    let styles: MapRef = sheet_map.get_or_init(txn, STYLES);
    let key = cell_key(at);
    let style = sheet
        .cell(at)
        .and_then(|cell| cell.style)
        .map(|style| style_key(stylesheet, style).map(Any::from))
        .transpose()?;
    sync_optional(&styles, txn, &key, style);
    Ok(())
}

fn sync_cell_formats(
    map: &MapRef,
    txn: &mut TransactionMut<'_>,
    stylesheet: &Stylesheet,
) -> Result<(), String> {
    let (key, payload) = cell_format_entry(&CellFormat::default())?;
    map.try_update(txn, key, payload);
    for index in 0..stylesheet.cell_xfs.len() {
        let index =
            u32::try_from(index).map_err(|_| "cell format table is too large".to_string())?;
        let (key, payload) = style_entry(stylesheet, index)?;
        map.try_update(txn, key, payload);
    }
    Ok(())
}

fn materialize_cell_formats<T: ReadTxn>(
    map: &MapRef,
    txn: &T,
    base: &Stylesheet,
    version: i64,
) -> Result<(Stylesheet, BTreeMap<String, Option<u32>>), String> {
    materialize_cell_format_catalog(read_cell_format_catalog(map, txn)?, base, version)
}

fn decode_cell_format_entry(key: &str, payload: &str) -> Result<StoredCellFormat, String> {
    if payload.len() > MAX_CELL_FORMAT_BYTES {
        return Err(format!("cell format {key} exceeds its size limit"));
    }
    let stored = serde_json::from_str::<StoredCellFormat>(payload)
        .map_err(|error| format!("invalid cell format {key}: {error}"))?;
    let (expected, canonical) = stored_format_entry(&stored)?;
    if key != expected || payload != canonical {
        return Err(format!("cell format {key} is not canonical"));
    }
    Ok(stored)
}

fn read_cell_format_catalog<T: ReadTxn>(
    map: &MapRef,
    txn: &T,
) -> Result<BTreeMap<String, StoredCellFormat>, String> {
    let mut catalog = BTreeMap::new();
    for (key, value) in map.iter(txn) {
        let Out::Any(Any::String(payload)) = value else {
            return Err(format!("cell format {key} is not a string"));
        };
        catalog.insert(key.to_string(), decode_cell_format_entry(key, &payload)?);
    }
    Ok(catalog)
}

fn materialize_cell_format_catalog(
    catalog: BTreeMap<String, StoredCellFormat>,
    base: &Stylesheet,
    version: i64,
) -> Result<(Stylesheet, BTreeMap<String, Option<u32>>), String> {
    let mut styles = styles_read_at(base, version).into_owned();
    styles.preserve_style_identity();
    let mut known = BTreeMap::new();
    for index in 0..base.cell_xfs.len() {
        let index =
            u32::try_from(index).map_err(|_| "cell format table is too large".to_string())?;
        known
            .entry(style_key(&styles, index)?)
            .or_insert(Some(index));
    }
    let mut indices = BTreeMap::new();
    for (key, stored) in catalog {
        let index = match known.get(&key) {
            Some(index) => *index,
            None => {
                let index = match stored.derived_from {
                    Some(source) => Some(
                        styles
                            .intern_derived_cell_format(source, &stored.format)
                            .map_err(|_| "number format table is full".to_string())?,
                    ),
                    None => styles
                        .intern_cell_format(&stored.format)
                        .map_err(|_| "number format table is full".to_string())?,
                };
                if stored.source_xf.is_none()
                    && stored.derived_from.is_none()
                    && let Some(index) = index
                {
                    styles.mark_generated_format(index);
                }
                known.insert(key.clone(), index);
                index
            }
        };
        indices.insert(key, index);
    }
    Ok((styles, indices))
}

/// Maps authored style indices between tables.
fn remap_styles<'a>(
    ops: &'a [Op],
    source: &Stylesheet,
    target: &mut Stylesheet,
) -> Result<Cow<'a, [Op]>, String> {
    let mut mapped: HashMap<u32, Option<u32>> = HashMap::new();
    let mut resolve = |style: Option<u32>| -> Result<Option<u32>, String> {
        let Some(index) = style else {
            return Ok(None);
        };
        if let Some(&known) = mapped.get(&index) {
            return Ok(known);
        }
        if index != 0 && source.xf(index).is_none() {
            return Err(format!("cell style index {index} is out of range"));
        }
        let format = source.cell_format(Some(index));
        let source_key = style_key(source, index)?;
        let resolved = if target.xf(index).is_some() && style_key(target, index)? == source_key {
            Some(index)
        } else if target.binds_plain() && format == CellFormat::default() {
            Some(target.plain_edit_xf())
        } else {
            let found = match (0..target.cell_xfs.len() as u32)
                .find(|&candidate| style_key(target, candidate).is_ok_and(|key| key == source_key))
            {
                Some(found) => Some(found),
                None => match source.format_source(index).1 {
                    Some(source) => Some(
                        target
                            .intern_derived_cell_format(source, &format)
                            .map_err(|_| "number format table is full".to_string())?,
                    ),
                    None if format == CellFormat::default() => (0..target.cell_xfs.len() as u32)
                        .find(|&candidate| target.cell_format(Some(candidate)) == format),
                    None => target
                        .intern_cell_format(&format)
                        .map_err(|_| "number format table is full".to_string())?,
                },
            };
            Some(found.unwrap_or_else(|| target.plain_xf()))
        };
        mapped.insert(index, resolved);
        Ok(resolved)
    };
    let mut remapped: Option<Vec<Op>> = None;
    for (position, op) in ops.iter().enumerate() {
        let rewritten = match op {
            Op::SetCell { sheet, at, cell } => {
                let style = resolve(cell.style)?;
                (style != cell.style).then(|| Op::SetCell {
                    sheet: *sheet,
                    at: *at,
                    cell: CellState {
                        style,
                        ..cell.clone()
                    },
                })
            }
            Op::RestoreSheet {
                sheet,
                name,
                formulas,
            } => {
                let mut changed = false;
                let mut restored = Vec::with_capacity(formulas.len());
                for (formula_sheet, at, state) in formulas {
                    let style = resolve(state.style)?;
                    changed |= style != state.style;
                    restored.push((
                        *formula_sheet,
                        *at,
                        CellState {
                            style,
                            ..state.clone()
                        },
                    ));
                }
                changed.then(|| Op::RestoreSheet {
                    sheet: *sheet,
                    name: name.clone(),
                    formulas: restored,
                })
            }
            Op::RestoreTableColumn { cell, .. } => {
                let style = resolve(cell.style)?;
                (style != cell.style).then(|| {
                    let mut rewritten = op.clone();
                    if let Op::RestoreTableColumn { cell, .. } = &mut rewritten {
                        cell.style = style;
                    }
                    rewritten
                })
            }
            _ => None,
        };
        if let Some(rewritten) = rewritten {
            remapped
                .get_or_insert_with(|| ops[..position].to_vec())
                .push(rewritten);
        } else if let Some(remapped) = &mut remapped {
            remapped.push(op.clone());
        }
    }
    Ok(match remapped {
        Some(remapped) => Cow::Owned(remapped),
        None => Cow::Borrowed(ops),
    })
}

/// Whether `format` fits the size a shared cell format may take.
pub(crate) fn cell_format_fits(format: &CellFormat) -> bool {
    cell_format_entry(format).is_ok_and(|(_, payload)| payload.len() <= MAX_CELL_FORMAT_BYTES)
}

fn style_key(stylesheet: &Stylesheet, style: u32) -> Result<String, String> {
    if style != 0 && stylesheet.xf(style).is_none() {
        return Err(format!("cell style index {style} is out of range"));
    }
    style_entry(stylesheet, style).map(|(key, _)| key)
}

fn style_needs_plain(
    stylesheet: &Stylesheet,
    index: u32,
    base: &Stylesheet,
) -> Result<bool, String> {
    let key = style_key(stylesheet, index)?;
    if stylesheet.format_source(index).1.is_some()
        || stylesheet.cell_format(Some(index)) != CellFormat::default()
    {
        return Ok(false);
    }
    for index in 0..base.cell_xfs.len() {
        let index =
            u32::try_from(index).map_err(|_| "cell format table is too large".to_string())?;
        if style_key(base, index)? == key {
            return Ok(false);
        }
    }
    Ok(true)
}

fn style_entry(stylesheet: &Stylesheet, index: u32) -> Result<(String, String), String> {
    stored_format_entry(&StoredCellFormat::from_style(stylesheet, Some(index)))
}

fn cell_format_entry(format: &CellFormat) -> Result<(String, String), String> {
    stored_format_entry(&StoredCellFormat {
        format: format.clone(),
        source_xf: None,
        derived_from: None,
    })
}

fn stored_format_entry(stored: &StoredCellFormat) -> Result<(String, String), String> {
    let payload = serde_json::to_string(stored)
        .map_err(|error| format!("cannot encode cell format: {error}"))?;
    let digest = Sha256::digest(payload.as_bytes());
    Ok((format!("{digest:x}"), payload))
}

/// `format` as releases before format facets resolved it.
fn pre_facet_format(format: &CellFormat) -> CellFormat {
    CellFormat {
        font: format.font.clone(),
        fill: format.fill.clone(),
        border: format.border.clone(),
        number_format: format.number_format.clone(),
        alignment: crate::xlsx_model::Alignment {
            h: format.alignment.h,
            v: format.alignment.v,
            wrap_text: format.alignment.wrap_text,
            shrink_to_fit: format.alignment.shrink_to_fit,
            ..crate::xlsx_model::Alignment::default()
        },
        ..CellFormat::default()
    }
}

/// Moves cells keyed by a release before format facets onto the formats of
/// `styles`. A cell takes its counterpart's format in `source`, keyed through
/// `renamed`, when that reads the same, and otherwise the first one that does,
/// as such a release resolved it.
fn migrate_pre_facet_formats(
    txn: &mut TransactionMut<'_>,
    styles: &Stylesheet,
    renamed: &HashMap<String, String>,
    source: Option<&Doc>,
    reading: FingerprintReading,
) -> Result<(), String> {
    let mut entries = Vec::with_capacity(styles.cell_xfs.len());
    let mut first = HashMap::new();
    let mut readings = HashMap::new();
    for index in 0..styles.cell_xfs.len() {
        let index =
            u32::try_from(index).map_err(|_| "cell format table is too large".to_string())?;
        let format = styles.cell_format(Some(index));
        let pre_facet = pre_facet_format(&format);
        let released = if reading.as_written() {
            pre_facet
        } else {
            released_format(&pre_facet)
        };
        let (released, _) = cell_format_entry(&released)?;
        let entry = style_entry(styles, index)?;
        first.entry(released.clone()).or_insert(entries.len());
        readings.insert(entry.0.clone(), released);
        entries.push(entry);
    }
    if readings.iter().all(|(key, released)| key == released) {
        return Ok(());
    }
    let source = source.map(Doc::transact);
    let sheets = txn
        .get_map(SHEETS)
        .ok_or_else(|| "missing sheet map".to_string())?;
    let catalog = txn
        .get_map(CELL_FORMATS)
        .ok_or_else(|| "missing cell format catalog".to_string())?;
    let legacy_readings = catalog
        .iter(&*txn)
        .map(|(key, value)| {
            let payload = value
                .cast::<String>()
                .map_err(|_| format!("cell format {key} is not a string"))?;
            let stored = serde_json::from_str::<StoredCellFormat>(&payload)
                .map_err(|error| format!("invalid cell format {key}: {error}"))?;
            let (reading, _) = cell_format_entry(&stored.format)?;
            Ok((key.to_string(), reading))
        })
        .collect::<Result<HashMap<_, _>, String>>()?;
    let keys = sheets.keys(&*txn).map(str::to_string).collect::<Vec<_>>();
    let mut used = HashSet::new();
    for key in keys {
        let sheet = sheets
            .get(&*txn, &key)
            .and_then(|value| value.cast::<MapRef>().ok())
            .ok_or_else(|| format!("sheet {key} is not a map"))?;
        let cell_styles = nested_map(&sheet, &*txn, STYLES)?;
        let counterparts = source.as_ref().and_then(|source| {
            let sheet = source
                .get_map(SHEETS)?
                .get(source, &key)?
                .cast::<MapRef>()
                .ok()?;
            nested_map(&sheet, source, STYLES).ok()
        });
        let cells = cell_styles
            .iter(&*txn)
            .filter_map(|(cell, value)| Some((cell.to_string(), value.cast::<String>().ok()?)))
            .collect::<Vec<_>>();
        for (cell, released) in cells {
            let released_reading = legacy_readings.get(&released).unwrap_or(&released);
            let counterpart = counterparts
                .as_ref()
                .zip(source.as_ref())
                .and_then(|(styles, source)| styles.get(source, &cell))
                .and_then(|value| value.cast::<String>().ok())
                .map(|key| renamed.get(&key).cloned().unwrap_or(key));
            let target = match counterpart {
                Some(counterpart) if readings.get(&counterpart) == Some(released_reading) => {
                    counterpart
                }
                _ => match first.get(released_reading) {
                    Some(&index) => entries[index].0.clone(),
                    None => continue,
                },
            };
            if target != released {
                cell_styles.try_update(txn, cell, Any::from(target.clone()));
            }
            used.insert(target);
        }
    }
    for (key, payload) in &entries {
        if used.contains(key) {
            catalog.try_update(txn, key.clone(), payload.clone());
        }
    }
    let (default, _) = cell_format_entry(&CellFormat::default())?;
    for (key, reading) in &legacy_readings {
        if first.contains_key(reading) && !readings.contains_key(key) && *key != default {
            catalog.remove(txn, key);
        }
    }
    Ok(())
}

fn authored_content_equal(left: Option<&Cell>, right: Option<&Cell>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => match (&left.formula, &right.formula) {
            (Some(left), Some(right)) => left == right,
            (None, None) => left.value == right.value,
            _ => false,
        },
        _ => false,
    }
}

fn sync_optional(map: &MapRef, txn: &mut TransactionMut<'_>, key: &str, value: Option<Any>) {
    if let Some(value) = value {
        map.try_update(txn, key, value);
    } else {
        map.remove(txn, key);
    }
}

fn sync_numbers(map: &MapRef, txn: &mut TransactionMut<'_>, values: &BTreeMap<u32, f64>) {
    let retained = values.keys().map(u32::to_string).collect::<HashSet<_>>();
    let mut stale = map
        .keys(txn)
        .filter(|key| !retained.contains(*key))
        .map(str::to_string)
        .collect::<Vec<_>>();
    stale.sort();
    for key in stale {
        map.remove(txn, &key);
    }
    for (&index, &value) in values {
        map.try_update(txn, index.to_string(), value);
    }
}

fn sync_number(map: &MapRef, txn: &mut TransactionMut<'_>, index: u32, value: Option<f64>) {
    let key = index.to_string();
    match value {
        Some(value) => {
            map.try_update(txn, key, value);
        }
        None => {
            map.remove(txn, &key);
        }
    }
}

/// What a sheet reads from the workbook it was parsed from rather than from
/// the shared document, because the document's schema cannot express it.
#[derive(Clone, Copy)]
struct SheetFallbacks<'a> {
    freeze_pane: Option<FreezePane>,
    format: SheetFormat,
    col_styles: &'a [ColStyle],
    row_styles: &'a BTreeMap<u32, u32>,
    hyperlinks: &'a [Hyperlink],
    charts: &'a [SheetChart],
    hidden_dimensions: &'a HiddenDimensions,
    conditional_formats: &'a [ConditionalFormatting],
    auto_filter: Option<&'a crate::xlsx_model::AutoFilter>,
}

impl Default for SheetFallbacks<'_> {
    fn default() -> Self {
        Self {
            freeze_pane: None,
            format: SheetFormat::default(),
            col_styles: &[],
            row_styles: &EMPTY_ROW_STYLES,
            hyperlinks: &[],
            charts: &[],
            hidden_dimensions: &EMPTY_HIDDEN_DIMENSIONS,
            conditional_formats: &[],
            auto_filter: None,
        }
    }
}

fn materialize_sheet<T: ReadTxn>(
    sheet_map: &MapRef,
    txn: &T,
    style_indices: &BTreeMap<String, Option<u32>>,
    plain: &mut dyn FnMut() -> u32,
    version: i64,
    fallbacks: SheetFallbacks<'_>,
) -> Result<Sheet, String> {
    let name = sheet_map
        .get(txn, NAME)
        .and_then(|value| value.cast::<String>().ok())
        .ok_or_else(|| "sheet is missing its name".to_string())?;
    let mut sheet = Sheet::new(name);
    let mut cells = BTreeMap::<(u32, u32), Cell>::new();
    let contents = nested_map(sheet_map, txn, CONTENTS)?;
    for (key, value) in contents.iter(txn) {
        crate::xlsx_model::progress::tick();
        let at = parse_cell_key(key)?;
        let Out::Any(value) = value else {
            return Err(format!("cell content {key} is not an atomic value"));
        };
        cells.insert((at.row, at.col), content_from_any(&value)?);
    }
    let styles = nested_map(sheet_map, txn, STYLES)?;
    for (key, value) in styles.iter(txn) {
        crate::xlsx_model::progress::tick();
        let at = parse_cell_key(key)?;
        let style_key = value
            .cast::<String>()
            .map_err(|_| format!("cell style {key} is not a string"))?;
        let style = style_indices
            .get(&style_key)
            .ok_or_else(|| format!("cell style {key} references an unknown format"))?;
        let style = match *style {
            Some(style) => style,
            None => plain(),
        };
        cells.entry((at.row, at.col)).or_default().style = Some(style);
    }
    sheet.adopt_cells(cells);
    sheet.col_widths = materialize_numbers(
        &nested_map(sheet_map, txn, COL_WIDTHS)?,
        txn,
        MAX_COLS,
        "column width",
    )?;
    sheet.row_heights = materialize_numbers(
        &nested_map(sheet_map, txn, ROW_HEIGHTS)?,
        txn,
        MAX_ROWS,
        "row height",
    )?;
    if version < CHARTS_SCHEMA_VERSION {
        for (&at, &size) in &fallbacks.hidden_dimensions.col_widths {
            sheet.col_widths.entry(at).or_insert(size);
        }
        for (&at, &size) in &fallbacks.hidden_dimensions.row_heights {
            sheet.row_heights.entry(at).or_insert(size);
        }
    }
    sheet.format = fallbacks.format;
    sheet.col_styles = fallbacks.col_styles.to_vec();
    sheet.row_styles = fallbacks.row_styles.clone();
    materialize_style_defaults(&mut sheet, sheet_map, txn)?;
    sheet.freeze_pane = match (version, sheet_map.get(txn, FREEZE_PANE)) {
        (CHARTS_SCHEMA_VERSION.., None) => fallbacks.freeze_pane,
        (FREEZE_PANE_SCHEMA_VERSION.., Some(Out::Any(value))) => freeze_pane_from_any(&value)?,
        (FREEZE_PANE_SCHEMA_VERSION.., _) => {
            return Err("sheet is missing freeze pane".to_string());
        }
        _ => fallbacks.freeze_pane,
    };
    let baseline_hyperlinks = match (version, sheet_map.get(txn, HYPERLINKS)) {
        (HYPERLINK_SCHEMA_VERSION.., Some(Out::Any(Any::String(json)))) => {
            decode_hyperlinks(&json)?
        }
        (HYPERLINK_SCHEMA_VERSION.., Some(_)) => {
            return Err("sheet hyperlinks are not a string".to_string());
        }
        (HYPERLINK_SCHEMA_VERSION.., None) => {
            return Err("sheet is missing hyperlinks".to_string());
        }
        _ => fallbacks.hyperlinks.to_vec(),
    };
    sheet.hyperlinks = project_hyperlinks(baseline_hyperlinks, sheet_map, txn)?;
    sheet.auto_filter = stored_auto_filter(sheet_map, txn, fallbacks.auto_filter)?;
    sheet.conditional_formats = RuleOverlay::read(sheet_map, txn)?.apply(
        baseline_conditional_formats(sheet_map, txn, fallbacks.conditional_formats)?,
    )?;
    sheet.charts = match (version, sheet_map.get(txn, CHARTS)) {
        (CHARTS_SCHEMA_VERSION.., Some(Out::Any(Any::String(json)))) => decode_charts(&json)?,
        (CHARTS_SCHEMA_VERSION.., Some(_)) => {
            return Err("sheet charts are not a string".to_string());
        }
        _ => fallbacks.charts.to_vec(),
    };
    let baseline_merges = match sheet_map.get(txn, MERGES) {
        Some(Out::Any(value)) => merges_from_any(&value)?,
        _ => return Err("sheet is missing merges".to_string()),
    };
    sheet.merges = project_merges(baseline_merges, sheet_map, txn)?;
    Ok(sheet)
}

/// One drawing anchor is one element however many sheets point at it, but each
/// sheet's chart state is assigned on its own. Two replicas can each write a
/// legal value for a different sheet and only disagree once the two are merged,
/// so the disagreement is settled on the way out rather than refused on the way
/// in: refusing it would make integration depend on delivery order, and the
/// replicas would never meet again. Sheet order is shared, so first-in-order
/// wins is the same answer everywhere.
///
/// Removing a sheet is structural and refused while collaborative. Were that
/// ever allowed, dropping the donor would hand the frame to whatever the
/// surviving sheet's blob holds — which may be a value this has been quietly
/// covering for, and which nothing has checked since it arrived.
fn project_shared_frame_anchors(sheets: &mut [Sheet]) {
    let mut chosen = BTreeMap::new();
    for sheet in sheets.iter() {
        for chart in &sheet.charts {
            chosen.entry(chart.frame_id()).or_insert(chart.anchor);
        }
    }
    for sheet in sheets.iter_mut() {
        for chart in &mut sheet.charts {
            if let Some(anchor) = chosen.get(&chart.frame_id()) {
                chart.anchor = *anchor;
            }
        }
    }
}

fn nested_map<T: ReadTxn>(parent: &MapRef, txn: &T, key: &str) -> Result<MapRef, String> {
    parent
        .get(txn, key)
        .and_then(|value| value.cast::<MapRef>().ok())
        .ok_or_else(|| format!("sheet is missing {key}"))
}

fn sheet_shared_types<T: ReadTxn>(sheet_map: &MapRef, txn: &T) -> Result<SheetSharedTypes, String> {
    Ok(SheetSharedTypes {
        sheet: sheet_map.as_ref().id(),
        col_widths: nested_map(sheet_map, txn, COL_WIDTHS)?.as_ref().id(),
        contents: nested_map(sheet_map, txn, CONTENTS)?.as_ref().id(),
        row_heights: nested_map(sheet_map, txn, ROW_HEIGHTS)?.as_ref().id(),
        styles: nested_map(sheet_map, txn, STYLES)?.as_ref().id(),
    })
}

fn materialize_numbers<T: ReadTxn>(
    map: &MapRef,
    txn: &T,
    limit: u32,
    label: &str,
) -> Result<BTreeMap<u32, f64>, String> {
    let mut values = BTreeMap::new();
    for (key, value) in map.iter(txn) {
        let index = key
            .parse::<u32>()
            .map_err(|_| format!("invalid numeric key {key}"))?;
        if key != index.to_string() {
            return Err(format!("noncanonical numeric key {key}"));
        }
        if index >= limit {
            return Err(format!("{label} key {key} is out of bounds"));
        }
        let value = value
            .cast::<f64>()
            .map_err(|_| format!("invalid numeric value at {key}"))?;
        if !value.is_finite() {
            return Err(format!("nonfinite {label} at {key}"));
        }
        values.insert(index, value);
    }
    Ok(values)
}

fn sheet_keys<T: ReadTxn>(order: &ArrayRef, txn: &T) -> Result<Vec<String>, String> {
    order
        .iter(txn)
        .map(|value| {
            value
                .cast::<String>()
                .map_err(|_| "sheet order contains a non-string key".to_string())
        })
        .collect()
}

fn structure_generation<T: ReadTxn>(meta: &MapRef, txn: &T) -> Result<i64, String> {
    let generation = meta
        .get(txn, STRUCTURE_GENERATION)
        .and_then(|value| value.cast::<i64>().ok())
        .ok_or_else(|| "missing structure generation".to_string())?;
    if generation < 0 {
        return Err("structure generation is negative".to_string());
    }
    Ok(generation)
}

fn validate_schema_version(version: i64) -> Result<(), String> {
    if (MIN_SUPPORTED_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&version) {
        Ok(())
    } else {
        Err(format!(
            "unsupported schema version {version}; supported versions are {MIN_SUPPORTED_SCHEMA_VERSION} through {SCHEMA_VERSION}"
        ))
    }
}

fn sheet_schema_keys(version: i64) -> &'static [&'static str] {
    const V3: &[&str] = &[COL_WIDTHS, CONTENTS, MERGES, NAME, ROW_HEIGHTS, STYLES];
    const V4: &[&str] = &[
        COL_WIDTHS,
        CONTENTS,
        FREEZE_PANE,
        MERGES,
        NAME,
        ROW_HEIGHTS,
        STYLES,
    ];
    const V5: &[&str] = &[
        COL_WIDTHS,
        CONTENTS,
        FREEZE_PANE,
        HYPERLINKS,
        MERGES,
        NAME,
        ROW_HEIGHTS,
        STYLES,
    ];
    const V6: &[&str] = &[
        COL_WIDTHS,
        CONTENTS,
        HYPERLINKS,
        MERGES,
        NAME,
        ROW_HEIGHTS,
        STYLES,
    ];
    match version {
        MIN_SUPPORTED_SCHEMA_VERSION => V3,
        FREEZE_PANE_SCHEMA_VERSION => V4,
        HYPERLINK_SCHEMA_VERSION => V5,
        _ => V6,
    }
}

/// Chart state and the freeze pane are the sheet keys two replicas can assign
/// at once, because repinning a chart and freezing panes are ordinary edits.
/// Undoing the assignment that won deletes the key outright, so it reads as
/// absent and falls back to what the source package holds rather than failing
/// the whole workbook.
fn sheet_schema_optional_keys(version: i64) -> &'static [&'static str] {
    const NONE: &[&str] = &[];
    const V6: &[&str] = &[
        CHARTS,
        FREEZE_PANE,
        ROW_STYLES,
        COL_STYLES,
        CONDITIONAL_FORMATS,
        AUTO_FILTER,
    ];
    if version >= CHARTS_SCHEMA_VERSION {
        V6
    } else {
        NONE
    }
}

/// A root exists only once it has items, so the optional one may be absent.
fn require_root_keys<T: ReadTxn>(txn: &T) -> Result<(), String> {
    let mut actual = txn
        .root_refs()
        .map(|(key, _)| key.to_string())
        .collect::<BTreeSet<_>>();
    actual.remove(DEFINED_NAMES);
    let expected = [CELL_FORMATS, META, SHEET_ORDER, SHEETS]
        .into_iter()
        .map(str::to_string)
        .collect::<BTreeSet<_>>();
    if actual == expected {
        Ok(())
    } else {
        Err("collaborative document roots do not match the schema".to_string())
    }
}

fn require_map_keys<T: ReadTxn>(
    map: &MapRef,
    txn: &T,
    expected: &[&str],
    label: &str,
) -> Result<(), String> {
    require_map_keys_with_optional(map, txn, expected, &[], label)
}

/// `optional` keys may be present or absent. A key two replicas assign at once
/// is deleted outright when the winning assignment is undone, so any such key
/// has to read as absent rather than as a broken document.
fn require_map_keys_with_optional<T: ReadTxn>(
    map: &MapRef,
    txn: &T,
    expected: &[&str],
    optional: &[&str],
    label: &str,
) -> Result<(), String> {
    let actual = map.keys(txn).map(str::to_string).collect::<BTreeSet<_>>();
    let expected = expected
        .iter()
        .map(|key| (*key).to_string())
        .collect::<BTreeSet<_>>();
    let optional = optional
        .iter()
        .map(|key| (*key).to_string())
        .collect::<BTreeSet<_>>();
    if expected.is_subset(&actual)
        && actual
            .difference(&expected)
            .all(|key| optional.contains(key))
    {
        Ok(())
    } else {
        Err(format!("{label} keys do not match the schema"))
    }
}

fn require_sheet_keys<T: ReadTxn>(
    map: &MapRef,
    txn: &T,
    version: i64,
    expected: &[&str],
    optional: &[&str],
    label: &str,
) -> Result<(), String> {
    #[cfg(any())]
    if SCHEMA_SIX_KEY_VALIDATION.get() {
        return require_map_keys_with_optional(map, txn, expected, optional, label);
    }
    if expected.iter().any(|key| map.get(txn, key).is_none()) {
        return Err(format!("{label} keys do not match the schema"));
    }
    let mut edits = MergeEdits::new();
    let mut hyperlinks = HyperlinkEdits::new();
    for (key, value) in map.iter(txn) {
        if key.starts_with(MERGE_PREFIX) {
            insert_merge_edit(&mut edits, key, &value)?;
        } else if key.starts_with(HYPERLINK_PREFIX) {
            if version < CHARTS_SCHEMA_VERSION {
                return Err(format!("{label} keys do not match the schema"));
            }
            insert_hyperlink_edit(&mut hyperlinks, key, &value)?;
        } else if key.starts_with(RULE_PREFIX) {
            if version < CHARTS_SCHEMA_VERSION {
                return Err(format!("{label} keys do not match the schema"));
            }
        } else if !expected.contains(&key) && !optional.contains(&key) {
            return Err(format!("{label} keys do not match the schema"));
        }
    }
    Ok(())
}

fn cell_key(at: CellRef) -> String {
    format!("{}:{}", at.row, at.col)
}

fn parse_cell_key(key: &str) -> Result<CellRef, String> {
    let (row, col) = key
        .split_once(':')
        .ok_or_else(|| format!("invalid cell key {key}"))?;
    let row = row
        .parse::<u32>()
        .map_err(|_| format!("invalid cell row in {key}"))?;
    let col = col
        .parse::<u32>()
        .map_err(|_| format!("invalid cell column in {key}"))?;
    let at = CellRef::new(row, col);
    if key != cell_key(at) {
        return Err(format!("noncanonical cell key {key}"));
    }
    if row >= MAX_ROWS || col >= MAX_COLS {
        return Err(format!("cell key {key} is out of bounds"));
    }
    Ok(at)
}

fn content_to_any(cell: &Cell) -> Option<Any> {
    if let Some(formula) = &cell.formula {
        Some(any_array(vec![
            Any::BigInt(1),
            Any::from(formula.as_str()),
            value_to_any(&cell.value),
        ]))
    } else if !matches!(&cell.value, CellValue::Empty) {
        Some(any_array(vec![Any::BigInt(0), value_to_any(&cell.value)]))
    } else {
        None
    }
}

fn content_from_any(value: &Any) -> Result<Cell, String> {
    let values = any_values(value, "cell content")?;
    let kind = values
        .first()
        .ok_or_else(|| "cell content is empty".to_string())?;
    match any_i64(kind, "cell content kind")? {
        0 if values.len() == 2 => {
            let value = value_from_any(&values[1])?;
            if matches!(&value, CellValue::Empty) {
                return Err("empty literal cell content must be omitted".to_string());
            }
            Ok(Cell {
                value,
                ..Cell::default()
            })
        }
        1 if values.len() == 3 => {
            let Any::String(formula) = &values[1] else {
                return Err("formula cell content is missing formula text".to_string());
            };
            Ok(Cell {
                value: value_from_any(&values[2])?,
                formula: Some(formula.to_string()),
                ..Cell::default()
            })
        }
        0 | 1 => Err("cell content has the wrong payload length".to_string()),
        kind => Err(format!("unsupported cell content kind {kind}")),
    }
}

fn value_to_any(value: &CellValue) -> Any {
    match value {
        CellValue::Empty => any_array(vec![Any::BigInt(0)]),
        CellValue::Number { value } => any_array(vec![Any::BigInt(1), Any::Number(*value)]),
        CellValue::Text { value } => any_array(vec![Any::BigInt(2), Any::from(value.as_str())]),
        CellValue::Bool { value } => any_array(vec![Any::BigInt(3), Any::Bool(*value)]),
        CellValue::Error { value } => any_array(vec![Any::BigInt(4), Any::from(value.as_str())]),
    }
}

fn value_from_any(value: &Any) -> Result<CellValue, String> {
    let values = any_values(value, "cell value")?;
    let kind = values
        .first()
        .ok_or_else(|| "cell value is empty".to_string())?;
    match any_i64(kind, "cell value kind")? {
        0 if values.len() == 1 => Ok(CellValue::Empty),
        1 if values.len() == 2 => match &values[1] {
            Any::Number(value) if value.is_finite() => Ok(CellValue::Number { value: *value }),
            _ => Err("numeric cell has a non-number value".to_string()),
        },
        2 if values.len() == 2 => match &values[1] {
            Any::String(value) => Ok(CellValue::Text {
                value: value.to_string(),
            }),
            _ => Err("text cell has a non-string value".to_string()),
        },
        3 if values.len() == 2 => match &values[1] {
            Any::Bool(value) => Ok(CellValue::Bool { value: *value }),
            _ => Err("boolean cell has a non-boolean value".to_string()),
        },
        4 if values.len() == 2 => match &values[1] {
            Any::String(value) => Ok(CellValue::Error {
                value: error_from_str(value)?,
            }),
            _ => Err("error cell has a non-string value".to_string()),
        },
        0..=4 => Err("cell value has the wrong payload length".to_string()),
        kind => Err(format!("unsupported cell value kind {kind}")),
    }
}

fn any_array(values: Vec<Any>) -> Any {
    Any::Array(Arc::from(values))
}

fn any_values<'a>(value: &'a Any, label: &str) -> Result<&'a [Any], String> {
    match value {
        Any::Array(values) => Ok(values),
        _ => Err(format!("{label} is not an array")),
    }
}

fn any_i64(value: &Any, label: &str) -> Result<i64, String> {
    match value {
        Any::BigInt(value) => Ok(*value),
        _ => Err(format!("{label} is not an integer")),
    }
}

fn error_from_str(value: &str) -> Result<ErrorValue, String> {
    match value {
        "#DIV/0!" => Ok(ErrorValue::Div0),
        "#N/A" => Ok(ErrorValue::NA),
        "#NAME?" => Ok(ErrorValue::Name),
        "#NULL!" => Ok(ErrorValue::Null),
        "#NUM!" => Ok(ErrorValue::Num),
        "#REF!" => Ok(ErrorValue::Ref),
        "#VALUE!" => Ok(ErrorValue::Value),
        "#SPILL!" => Ok(ErrorValue::Spill),
        "#CALC!" => Ok(ErrorValue::Calc),
        _ => Err(format!("unsupported cell error {value}")),
    }
}

fn merges_to_any(merges: &[CellRange]) -> Any {
    Any::Array(Arc::from(
        merges
            .iter()
            .map(|range| {
                any_array(vec![
                    Any::from(range.start.row),
                    Any::from(range.start.col),
                    Any::Bool(range.start.abs_row),
                    Any::Bool(range.start.abs_col),
                    Any::from(range.end.row),
                    Any::from(range.end.col),
                    Any::Bool(range.end.abs_row),
                    Any::Bool(range.end.abs_col),
                ])
            })
            .collect::<Vec<_>>(),
    ))
}

/// What a sheet setting holds on a sheet without that feature.
fn empty_sheet_setting(setting: &str) -> Option<Any> {
    match setting {
        FREEZE_PANE => Some(freeze_pane_to_any(None)),
        MERGES => Some(merges_to_any(&[])),
        ROW_STYLES | COL_STYLES => Some(Any::Array(Arc::from(Vec::new()))),
        HYPERLINKS | CHARTS | CONDITIONAL_FORMATS => Some(Any::from("[]")),
        AUTO_FILTER => Some(Any::from("null")),
        _ => None,
    }
}

fn freeze_pane_to_any(pane: Option<FreezePane>) -> Any {
    match pane {
        None => Any::Null,
        Some(pane) => any_array(vec![
            Any::from(pane.rows),
            Any::from(pane.cols),
            Any::from(pane.top_left.row),
            Any::from(pane.top_left.col),
            Any::Bool(pane.top_left.abs_row),
            Any::Bool(pane.top_left.abs_col),
        ]),
    }
}

fn freeze_pane_from_any(value: &Any) -> Result<Option<FreezePane>, String> {
    let Any::Array(values) = value else {
        return if matches!(value, Any::Null) {
            Ok(None)
        } else {
            Err("sheet freeze pane is not an array".to_string())
        };
    };
    if values.len() != 6 {
        return Err("sheet freeze pane must contain six values".to_string());
    }
    let pane = FreezePane::new(
        any_u32(&values[0], "frozen row count")?,
        any_u32(&values[1], "frozen column count")?,
        CellRef {
            row: any_u32(&values[2], "freeze pane top row")?,
            col: any_u32(&values[3], "freeze pane left column")?,
            abs_row: any_bool(&values[4], "freeze pane absolute row")?,
            abs_col: any_bool(&values[5], "freeze pane absolute column")?,
        },
    );
    if pane.rows > MAX_ROWS
        || pane.cols > MAX_COLS
        || pane.top_left.row >= MAX_ROWS
        || pane.top_left.col >= MAX_COLS
    {
        return Err("sheet freeze pane is out of bounds".to_string());
    }
    Ok(Some(pane))
}

fn merges_from_any(value: &Any) -> Result<Vec<CellRange>, String> {
    let Any::Array(merges) = value else {
        return Err("sheet merges are not an array".to_string());
    };
    let mut projection = MergeProjection::new(MergeEdits::new());
    merges
        .iter()
        .map(|merge| {
            let Any::Array(values) = merge else {
                return Err("merge entry is not an array".to_string());
            };
            if values.len() != 8 {
                return Err("merge entry must contain eight values".to_string());
            }
            let range = CellRange {
                start: CellRef {
                    row: any_u32(&values[0], "merge start row")?,
                    col: any_u32(&values[1], "merge start column")?,
                    abs_row: any_bool(&values[2], "merge start absolute row")?,
                    abs_col: any_bool(&values[3], "merge start absolute column")?,
                },
                end: CellRef {
                    row: any_u32(&values[4], "merge end row")?,
                    col: any_u32(&values[5], "merge end column")?,
                    abs_row: any_bool(&values[6], "merge end absolute row")?,
                    abs_col: any_bool(&values[7], "merge end absolute column")?,
                },
            };
            let _ = projection.baseline(range)?;
            Ok(range)
        })
        .collect()
}

fn any_u32(value: &Any, label: &str) -> Result<u32, String> {
    match value {
        Any::Number(value)
            if value.is_finite()
                && *value >= 0.0
                && *value <= u32::MAX as f64
                && value.fract() == 0.0 =>
        {
            Ok(*value as u32)
        }
        Any::BigInt(value) if *value >= 0 && *value <= i64::from(u32::MAX) => Ok(*value as u32),
        _ => Err(format!("{label} is not a u32")),
    }
}

fn any_bool(value: &Any, label: &str) -> Result<bool, String> {
    match value {
        Any::Bool(value) => Ok(*value),
        _ => Err(format!("{label} is not a boolean")),
    }
}

/// Dimensions only this build's parser records: a hidden row or column with no
/// authored size. A state written before it did carries no entry at all, so
/// materializing one has to put them back or the row silently unhides.
#[derive(Clone, Debug, Default)]
struct HiddenDimensions {
    col_widths: BTreeMap<u32, f64>,
    row_heights: BTreeMap<u32, f64>,
}

static EMPTY_ROW_STYLES: BTreeMap<u32, u32> = BTreeMap::new();

/// Each sheet's row defaults, or none at all when no sheet has any, as a base
/// releases before them recorded.
fn base_row_styles(model: &WorkbookModel) -> Vec<BTreeMap<u32, u32>> {
    if model.sheets.iter().all(|sheet| sheet.row_styles.is_empty()) {
        return Vec::new();
    }
    model
        .sheets
        .iter()
        .map(|sheet| sheet.row_styles.clone())
        .collect()
}

fn materialize_style_defaults<T: ReadTxn>(
    sheet: &mut Sheet,
    map: &MapRef,
    txn: &T,
) -> Result<(), String> {
    crate::xlsx_model::open_timing! {
        let _timing = crate::xlsx_model::open_timing::span("style_materialize");
    }
    if let Some(Out::Any(value)) = map.get(txn, ROW_STYLES) {
        let rows = any_values(&value, "row styles")?;
        if rows.len() > crate::xlsx_parse::MAX_ROW_STYLES {
            return Err("row style count exceeded cap".into());
        }
        sheet.row_styles.clear();
        for value in rows {
            crate::xlsx_model::open_timing! {
                crate::xlsx_model::open_timing::count("style_materialize_rows", 1);
            }
            let row = any_values(value, "row style")?;
            if row.len() != 2 {
                return Err("invalid row style".into());
            }
            let index = any_u32(&row[0], "row index")?;
            let style = any_u32(&row[1], "row style")?;
            if index >= MAX_ROWS
                || sheet
                    .row_styles
                    .last_key_value()
                    .is_some_and(|(&last, _)| index <= last)
            {
                return Err("row styles are out of range or reordered".into());
            }
            sheet.row_styles.insert(index, style);
        }
    } else if map.get(txn, ROW_STYLES).is_some() {
        return Err("invalid row styles".into());
    }
    if let Some(Out::Any(value)) = map.get(txn, COL_STYLES) {
        let columns = any_values(&value, "column styles")?;
        if columns.len() > crate::xlsx_parse::MAX_COL_STYLES {
            return Err("column style count exceeded cap".into());
        }
        sheet.col_styles.clear();
        for value in columns {
            crate::xlsx_model::open_timing! {
                crate::xlsx_model::open_timing::count("style_materialize_col_runs", 1);
            }
            let run = any_values(value, "column style")?;
            if run.len() != 3 {
                return Err("invalid column style".into());
            }
            let first = any_u32(&run[0], "first column")?;
            let last = any_u32(&run[1], "last column")?;
            let xf = any_u32(&run[2], "column style")?;
            if first > last || last >= MAX_COLS {
                return Err("column styles are out of range".into());
            }
            sheet.col_styles.push(ColStyle { first, last, xf });
        }
    } else if map.get(txn, COL_STYLES).is_some() {
        return Err("invalid column styles".into());
    }
    Ok(())
}

static EMPTY_HIDDEN_DIMENSIONS: HiddenDimensions = HiddenDimensions {
    col_widths: BTreeMap::new(),
    row_heights: BTreeMap::new(),
};

fn hidden_dimensions(
    model: &WorkbookModel,
    legacy_dimensions: &[crate::xlsx_parse::LegacySheetDimensions],
) -> Vec<HiddenDimensions> {
    model
        .sheets
        .iter()
        .enumerate()
        .map(|(index, sheet)| {
            let Some(legacy) = legacy_dimensions.get(index) else {
                return HiddenDimensions::default();
            };
            let only_current = |current: &BTreeMap<u32, f64>, before: &BTreeMap<u32, f64>| {
                current
                    .iter()
                    .filter(|(at, _)| !before.contains_key(at))
                    .map(|(at, size)| (*at, *size))
                    .collect()
            };
            HiddenDimensions {
                col_widths: only_current(&sheet.col_widths, &legacy.col_widths),
                row_heights: only_current(&sheet.row_heights, &legacy.row_heights),
            }
        })
        .collect()
}

#[derive(Clone, Copy)]
struct FingerprintStyles<'a> {
    styles: &'a Stylesheet,
    indexed_colors: &'a [String],
    xf_facets: bool,
    as_written: bool,
}

impl<'a> FingerprintStyles<'a> {
    fn new(styles: &'a Stylesheet) -> Self {
        Self {
            styles,
            indexed_colors: &styles.indexed_colors,
            xf_facets: true,
            as_written: false,
        }
    }

    fn with_written_fills(self) -> Self {
        Self {
            as_written: true,
            ..self
        }
    }

    fn without_indexed_colors(self) -> Self {
        Self {
            indexed_colors: &[],
            ..self
        }
    }

    fn without_xf_facets(self) -> Self {
        Self {
            xf_facets: false,
            ..self
        }
    }

    fn cell_xfs(&self) -> Cow<'a, [crate::xlsx_model::Xf]> {
        if self.xf_facets {
            Cow::Borrowed(&self.styles.cell_xfs)
        } else {
            let xfs = &self.styles.cell_xfs;
            Cow::Owned(xfs.iter().map(crate::xlsx_model::Xf::released_reading).collect())
        }
    }
}

impl PartialEq for FingerprintStyles<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.styles.fonts == other.styles.fonts
            && self.styles.fills == other.styles.fills
            && self.styles.borders == other.styles.borders
            && self.cell_xfs() == other.cell_xfs()
            && self.styles.num_fmts == other.styles.num_fmts
            && self.styles.theme == other.styles.theme
            && self.indexed_colors == other.indexed_colors
            && self.as_written == other.as_written
    }
}

impl serde::Serialize for FingerprintStyles<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;

        let mut state = serializer.serialize_struct(
            "Stylesheet",
            if self.indexed_colors.is_empty() { 6 } else { 7 },
        )?;
        state.serialize_field("fonts", &self.styles.fonts)?;
        if self.as_written {
            state.serialize_field("fills", &self.styles.fills)?;
            state.serialize_field("borders", &self.styles.borders)?;
        } else {
            let fills: Vec<_> = self.styles.fills.iter().map(released_fill).collect();
            state.serialize_field("fills", &fills)?;
            let borders: Vec<_> = self.styles.borders.iter().map(released_border).collect();
            state.serialize_field("borders", &borders)?;
        }
        state.serialize_field("cell_xfs", &*self.cell_xfs())?;
        state.serialize_field("num_fmts", &self.styles.num_fmts)?;
        state.serialize_field("theme", &self.styles.theme)?;
        if !self.indexed_colors.is_empty() {
            state.serialize_field("indexed_colors", self.indexed_colors)?;
        }
        state.end()
    }
}

/// The domain of the current fingerprint of styles holding patterned fills or
/// extended border styles, hashed as written. Releases before them hashed their
/// reading under the per-schema domains.
const PATTERN_FILLS_FINGERPRINT_DOMAIN: &[u8] = b"betteroffice-xlsx-yrs-v7-pattern-fills";

/// Heads the text of a fingerprint hashed under that domain, so a state says
/// its writer read the fills and borders as written.
const PATTERN_FILLS_FINGERPRINT_TAG: &str = "pattern-fills:";

/// The domain the current fingerprint of styles declaring their own entry for
/// a builtin id is hashed again under. States before schema 8 read those
/// entries as the builtins and pair with the fingerprints hashed without it.
const NUMBER_FORMATS_FINGERPRINT_DOMAIN: &[u8] = b"betteroffice-xlsx-yrs-v8-number-formats";

/// Whether `styles` declares its own entry for a builtin id other than General.
fn declares_builtin_number_formats(styles: &Stylesheet) -> bool {
    styles.num_fmts.iter().any(|(id, _)| (1..164).contains(id))
}

/// The schema a seed of `styles` writes: schema 8 only where `styles` declares
/// its own entry for a builtin id.
fn current_schema_version(styles: &Stylesheet) -> i64 {
    if declares_builtin_number_formats(styles) {
        NUMBER_FORMATS_SCHEMA_VERSION
    } else {
        SHEET_APPEND_SCHEMA_VERSION
    }
}

/// Whether a state at `version` reads the entries `styles` declares for
/// builtin ids as the builtins, as states before schema 8 were made.
fn reads_builtins(version: i64, styles: &Stylesheet) -> bool {
    version < NUMBER_FORMATS_SCHEMA_VERSION && declares_builtin_number_formats(styles)
}

/// `styles` as a state at `version` reads them.
fn styles_read_at(styles: &Stylesheet, version: i64) -> Cow<'_, Stylesheet> {
    if !reads_builtins(version, styles) {
        return Cow::Borrowed(styles);
    }
    let mut styles = styles.clone();
    styles.read_builtin_number_formats();
    Cow::Owned(styles)
}

/// Each key `written` gives a cell format, mapped to the key `read`, the same
/// table as a state reads it, gives that format where the two differ.
fn keys_as_read(
    written: &Stylesheet,
    read: &Stylesheet,
) -> Result<HashMap<String, String>, String> {
    let mut keys = HashMap::new();
    if std::ptr::eq(written, read) {
        return Ok(keys);
    }
    for index in 0..read.cell_xfs.len() {
        let index =
            u32::try_from(index).map_err(|_| "cell format table is too large".to_string())?;
        let (key, _) = style_entry(written, index)?;
        let (own, _) = style_entry(read, index)?;
        if key != own {
            keys.insert(key, own);
        }
    }
    Ok(keys)
}

/// `fingerprint` hashed again under [`NUMBER_FORMATS_FINGERPRINT_DOMAIN`],
/// keeping its reading's tag, and the bootstrap client it seeds.
fn number_formats_fingerprint(fingerprint: &str) -> (String, u64) {
    let mut hasher = Sha256::new();
    hasher.update(NUMBER_FORMATS_FINGERPRINT_DOMAIN);
    hasher.update(fingerprint.as_bytes());
    let digest = hasher.finalize();
    let mut head = [0; 8];
    head.copy_from_slice(&digest[..8]);
    (
        fingerprint_text(fingerprint_reading(fingerprint), format!("{digest:x}")),
        client_id_of_digest(u64::from_be_bytes(head)),
    )
}

/// Whether releases before patterned fills read `styles` as written.
pub(crate) fn released_styles(styles: &Stylesheet) -> bool {
    use snapshot::ReleasedLayout;
    styles.fills.iter().all(ReleasedLayout::released_layout)
        && styles.borders.iter().all(ReleasedLayout::released_layout)
}

/// A format as releases before patterned fills read it.
fn released_format(format: &CellFormat) -> CellFormat {
    CellFormat {
        fill: released_fill(&format.fill).into_owned(),
        border: released_border(&format.border).into_owned(),
        ..format.clone()
    }
}

/// A fill as releases before patterned fills read it: a pattern as its solid
/// foreground. Base fingerprints hash fills this way, so a source keeps the
/// fingerprint and bootstrap client that those releases persisted.
fn released_fill(fill: &crate::xlsx_model::Fill) -> Cow<'_, crate::xlsx_model::Fill> {
    match fill {
        crate::xlsx_model::Fill::Pattern { fg, .. } => Cow::Owned(crate::xlsx_model::Fill::Solid(
            fg.clone().unwrap_or(crate::xlsx_model::Color::Auto),
        )),
        fill => Cow::Borrowed(fill),
    }
}

/// A border as releases before the extended dash styles read it.
fn released_border(border: &crate::xlsx_model::Border) -> Cow<'_, crate::xlsx_model::Border> {
    let edges = [&border.left, &border.right, &border.top, &border.bottom];
    if edges
        .into_iter()
        .flatten()
        .all(|edge| released_border_style(edge.style) == edge.style)
    {
        return Cow::Borrowed(border);
    }
    let edge = |edge: &Option<crate::xlsx_model::BorderEdge>| {
        edge.as_ref().map(|edge| crate::xlsx_model::BorderEdge {
            style: released_border_style(edge.style),
            color: edge.color.clone(),
        })
    };
    Cow::Owned(crate::xlsx_model::Border {
        left: edge(&border.left),
        right: edge(&border.right),
        top: edge(&border.top),
        bottom: edge(&border.bottom),
    })
}

fn released_border_style(style: crate::xlsx_model::BorderStyle) -> crate::xlsx_model::BorderStyle {
    use crate::xlsx_model::BorderStyle;
    match style {
        BorderStyle::MediumDashed | BorderStyle::MediumDashDot | BorderStyle::MediumDashDotDot => {
            BorderStyle::Medium
        }
        BorderStyle::DashDot | BorderStyle::DashDotDot | BorderStyle::SlantDashDot => {
            BorderStyle::Dashed
        }
        style => style,
    }
}

type FingerprintKey = (usize, i64, bool, bool, bool, bool, FingerprintReading);

struct FingerprintBuilder<'a> {
    model: &'a WorkbookModel,
    legacy_dimensions: &'a [crate::xlsx_parse::LegacySheetDimensions],
    has_style_defaults: bool,
    styles: Vec<(FingerprintStyles<'a>, usize)>,
    style_bytes: Vec<Vec<u8>>,
    hashes: BTreeMap<FingerprintKey, (String, u64)>,
    planned: Option<Vec<(FingerprintKey, FingerprintStyles<'a>)>>,
}

impl<'a> FingerprintBuilder<'a> {
    fn new(
        model: &'a WorkbookModel,
        legacy_dimensions: &'a [crate::xlsx_parse::LegacySheetDimensions],
    ) -> Self {
        let differs = model
            .sheets
            .iter()
            .zip(legacy_dimensions)
            .any(|(sheet, legacy)| {
                sheet.col_widths != legacy.col_widths || sheet.row_heights != legacy.row_heights
            });
        Self {
            model,
            legacy_dimensions: if differs { legacy_dimensions } else { &[] },
            has_style_defaults: has_style_defaults(model),
            styles: Vec::new(),
            style_bytes: Vec::new(),
            hashes: BTreeMap::new(),
            planned: None,
        }
    }

    fn style_fingerprints(
        &mut self,
        stylesheet: &'a Stylesheet,
        legacy_styles: Option<&'a Stylesheet>,
    ) -> Result<BTreeMap<i64, Vec<String>>, String> {
        let styles = FingerprintStyles::new(stylesheet);
        let current_styles = if released_styles(stylesheet) {
            styles
        } else {
            styles.with_written_fills()
        };
        let mut fingerprints =
            self.accepted_fingerprints(styles.without_xf_facets(), legacy_styles)?;
        let released = fingerprints
            .remove(&FINGERPRINT_SCHEMA_VERSION)
            .unwrap_or_default();
        let mut accepted = self.current_fingerprints(current_styles, legacy_styles)?;
        if current_styles.as_written {
            for reading in [styles, current_styles.without_xf_facets()] {
                for fingerprint in self.current_fingerprints(reading, legacy_styles)? {
                    if !accepted.contains(&fingerprint) {
                        accepted.push(fingerprint);
                    }
                }
            }
        }
        for fingerprint in released {
            if !accepted.contains(&fingerprint) {
                accepted.push(fingerprint);
            }
        }
        fingerprints.insert(FINGERPRINT_SCHEMA_VERSION, accepted);
        Ok(fingerprints)
    }

    fn plan<T>(&mut self, build: impl FnOnce(&mut Self) -> Result<T, String>) -> Result<T, String> {
        crate::xlsx_model::open_timing! {
            let _timing = crate::xlsx_model::open_timing::span("fingerprint_plan");
        }
        self.planned = Some(Vec::new());
        build(self)
    }

    fn compute(
        &mut self,
        planned: Vec<(FingerprintKey, FingerprintStyles<'a>)>,
    ) -> Result<(), String> {
        crate::xlsx_model::open_timing! {
            let _timing = crate::xlsx_model::open_timing::span("fingerprint_compute");
            crate::xlsx_model::open_timing::count("fingerprint_planned_keys", planned.len() as u64);
        }
        if planned.is_empty() {
            return Ok(());
        }
        let hashes = fingerprints::compute(self, &planned)?;
        for ((key, _), hash) in planned.into_iter().zip(hashes) {
            self.hashes.insert(key, hash);
        }
        Ok(())
    }

    fn current(&mut self, styles: FingerprintStyles<'a>) -> Result<(String, u64), String> {
        self.hash(styles, FINGERPRINT_SCHEMA_VERSION, true, true, true, false)
    }

    fn fingerprint(
        &mut self,
        styles: FingerprintStyles<'a>,
        version: i64,
        include_defined_names: bool,
        include_col_styles: bool,
        include_row_styles: bool,
        legacy_dimensions: bool,
    ) -> Result<(String, u64), String> {
        let defaults = include_col_styles
            && include_row_styles
            && version >= CHARTS_SCHEMA_VERSION
            && self.has_style_defaults;
        let reading =
            FingerprintReading::of(styles.xf_facets, styles.as_written).with_defaults(defaults);
        self.hash_as(
            styles,
            version,
            include_defined_names,
            (include_col_styles, include_row_styles, legacy_dimensions),
            reading.legacy().unwrap_or(reading),
        )
    }

    fn hash(
        &mut self,
        styles: FingerprintStyles<'a>,
        version: i64,
        include_defined_names: bool,
        include_col_styles: bool,
        include_row_styles: bool,
        legacy_dimensions: bool,
    ) -> Result<(String, u64), String> {
        let defaults = include_col_styles
            && include_row_styles
            && version >= CHARTS_SCHEMA_VERSION
            && self.has_style_defaults;
        let reading =
            FingerprintReading::of(styles.xf_facets, styles.as_written).with_defaults(defaults);
        self.hash_as(
            styles,
            version,
            include_defined_names,
            (include_col_styles, include_row_styles, legacy_dimensions),
            reading,
        )
    }

    fn hash_as(
        &mut self,
        styles: FingerprintStyles<'a>,
        version: i64,
        include_defined_names: bool,
        (include_col_styles, include_row_styles, legacy_dimensions): (bool, bool, bool),
        reading: FingerprintReading,
    ) -> Result<(String, u64), String> {
        validate_schema_version(version)?;
        let style_index = match self.styles.iter().find(|(known, _)| {
            std::ptr::eq(known.styles, styles.styles)
                && std::ptr::eq(known.indexed_colors, styles.indexed_colors)
                && known.xf_facets == styles.xf_facets
                && known.as_written == styles.as_written
        }) {
            Some((_, index)) => *index,
            None => {
                let bytes = serde_json::to_vec(&styles)
                    .map_err(|error| format!("cannot fingerprint workbook base: {error}"))?;
                let index = match self.style_bytes.iter().position(|known| *known == bytes) {
                    Some(index) => index,
                    None => {
                        self.style_bytes.push(bytes);
                        self.style_bytes.len() - 1
                    }
                };
                self.styles.push((styles, index));
                index
            }
        };
        let include_col_styles =
            include_col_styles && version >= CHARTS_SCHEMA_VERSION && self.has_style_defaults;
        let include_row_styles = include_row_styles && include_col_styles;
        let legacy_dimensions = legacy_dimensions && !self.legacy_dimensions.is_empty();
        let key = (
            style_index,
            version,
            include_defined_names,
            include_col_styles,
            include_row_styles,
            legacy_dimensions,
            reading,
        );
        if let Some(hash) = self.hashes.get(&key) {
            return Ok(hash.clone());
        }
        if let Some(planned) = &mut self.planned {
            let index = planned
                .iter()
                .position(|(known, _)| *known == key)
                .unwrap_or_else(|| {
                    planned.push((key, styles));
                    planned.len() - 1
                });
            return Ok((index.to_string(), 0));
        }
        self.compute(vec![(key, styles)])?;
        Ok(self.hashes[&key].clone())
    }

    /// The current schema's readings for column styles, applyX flags and the
    /// palette, under the current domain: the exact fingerprint comes first.
    fn current_fingerprints(
        &mut self,
        styles: FingerprintStyles<'a>,
        legacy_styles: Option<&'a Stylesheet>,
    ) -> Result<Vec<String>, String> {
        let mut accepted = Vec::new();
        let mut readings = Vec::new();
        for (columns, rows) in [(true, true), (false, false), (true, false)] {
            let (current, _) = self.hash(
                styles,
                FINGERPRINT_SCHEMA_VERSION,
                true,
                columns,
                rows,
                false,
            )?;
            if !accepted.contains(&current) {
                accepted.push(current);
            }
            let defaults = columns && rows && self.has_style_defaults;
            if let Some(legacy) = FingerprintReading::of(styles.xf_facets, styles.as_written)
                .with_defaults(defaults)
                .legacy()
            {
                let (fingerprint, _) = self.hash_as(
                    styles,
                    FINGERPRINT_SCHEMA_VERSION,
                    true,
                    (columns, rows, false),
                    legacy,
                )?;
                if !accepted.contains(&fingerprint) {
                    accepted.push(fingerprint);
                }
            }
        }
        if let Some(legacy) = legacy_styles
            .map(|legacy| FingerprintStyles {
                styles: legacy,
                indexed_colors: &legacy.indexed_colors,
                xf_facets: styles.xf_facets,
                as_written: styles.as_written,
            })
            .filter(|legacy| *legacy != styles)
        {
            readings.extend(self.current_fingerprints(legacy, None)?);
        }
        if !styles.indexed_colors.is_empty() {
            let colorless =
                self.current_fingerprints(styles.without_indexed_colors(), legacy_styles)?;
            readings.extend(colorless);
        }
        for fingerprint in readings {
            if !accepted.contains(&fingerprint) {
                accepted.push(fingerprint);
            }
        }
        Ok(accepted)
    }

    fn accepted_fingerprints(
        &mut self,
        styles: FingerprintStyles<'a>,
        legacy_styles: Option<&'a Stylesheet>,
    ) -> Result<BTreeMap<i64, Vec<String>>, String> {
        let mut fingerprints = BTreeMap::new();
        for version in MIN_SUPPORTED_SCHEMA_VERSION..=FINGERPRINT_SCHEMA_VERSION {
            let (fingerprint, _) =
                self.fingerprint(styles, version, version >= 4, true, true, false)?;
            fingerprints.insert(version, vec![fingerprint]);
        }
        let (defined_names_v3, _) = self.fingerprint(styles, 3, true, true, true, false)?;
        append_fingerprint(&mut fingerprints, 3, defined_names_v3);
        for version in MIN_SUPPORTED_SCHEMA_VERSION..=FINGERPRINT_SCHEMA_VERSION {
            let (without_col_styles, _) =
                self.fingerprint(styles, version, version >= 4, false, false, false)?;
            append_fingerprint(&mut fingerprints, version, without_col_styles);
            let (without_row_styles, _) =
                self.fingerprint(styles, version, version >= 4, true, false, false)?;
            append_fingerprint(&mut fingerprints, version, without_row_styles);
        }
        if !self.legacy_dimensions.is_empty() {
            for version in MIN_SUPPORTED_SCHEMA_VERSION..FINGERPRINT_SCHEMA_VERSION {
                let (legacy_fingerprint, _) =
                    self.fingerprint(styles, version, version >= 4, true, true, true)?;
                let (without_col_styles, _) =
                    self.fingerprint(styles, version, version >= 4, false, false, true)?;
                for fingerprint in [legacy_fingerprint, without_col_styles] {
                    append_fingerprint(&mut fingerprints, version, fingerprint);
                }
            }
            let (defined_names_v3, _) = self.fingerprint(styles, 3, true, true, true, true)?;
            append_fingerprint(&mut fingerprints, 3, defined_names_v3);
        }
        if let Some(legacy) = legacy_styles
            .map(|legacy| FingerprintStyles::new(legacy).without_xf_facets())
            .filter(|legacy| *legacy != styles)
        {
            let legacy_fingerprints = self.accepted_fingerprints(legacy, None)?;
            for (version, accepted) in legacy_fingerprints {
                for fingerprint in accepted {
                    append_fingerprint(&mut fingerprints, version, fingerprint);
                }
            }
        }
        if !styles.indexed_colors.is_empty() {
            let legacy_fingerprints =
                self.accepted_fingerprints(styles.without_indexed_colors(), legacy_styles)?;
            for (version, accepted) in legacy_fingerprints {
                for fingerprint in accepted {
                    append_fingerprint(&mut fingerprints, version, fingerprint);
                }
            }
        }
        Ok(fingerprints)
    }
}

/// The domain of a base fingerprint that vouches for a shared state carrying
/// row and column defaults. Releases before them hashed the same workbooks under
/// the per-schema domains, which stay accepted for the states they persisted.
const LEGACY_STYLE_DEFAULTS_FINGERPRINT_DOMAIN: &[u8] = b"betteroffice-xlsx-yrs-v6-style-defaults";
const LEGACY_FACETS_FINGERPRINT_DOMAIN: &[u8] = b"betteroffice-xlsx-yrs-v6-xf-facets";
const LEGACY_PATTERN_FILLS_FINGERPRINT_DOMAIN: &[u8] = b"betteroffice-xlsx-yrs-v6-pattern-fills";
const LEGACY_FACETS_PATTERN_FILLS_FINGERPRINT_DOMAIN: &[u8] =
    b"betteroffice-xlsx-yrs-v6-xf-facets-pattern-fills";
const STYLE_DEFAULTS_FINGERPRINT_DOMAIN: &[u8] = b"betteroffice-xlsx-yrs-v7-style-defaults";
const FACETS_STYLE_DEFAULTS_FINGERPRINT_DOMAIN: &[u8] =
    b"betteroffice-xlsx-yrs-v7-xf-facets-style-defaults";
const PATTERNS_STYLE_DEFAULTS_FINGERPRINT_DOMAIN: &[u8] =
    b"betteroffice-xlsx-yrs-v7-pattern-fills-style-defaults";
const FACETS_PATTERNS_STYLE_DEFAULTS_FINGERPRINT_DOMAIN: &[u8] =
    b"betteroffice-xlsx-yrs-v7-xf-facets-pattern-fills-style-defaults";

fn has_style_defaults(model: &WorkbookModel) -> bool {
    model
        .sheets
        .iter()
        .any(|sheet| !sheet.col_styles.is_empty() || !sheet.row_styles.is_empty())
}

const FACETS_FINGERPRINT_DOMAIN: &[u8] = b"betteroffice-xlsx-yrs-v7-xf-facets";
const FACETS_FINGERPRINT_TAG: &str = "xf-facets:";
const FACETS_PATTERN_FILLS_FINGERPRINT_DOMAIN: &[u8] =
    b"betteroffice-xlsx-yrs-v7-xf-facets-pattern-fills";
const FACETS_PATTERN_FILLS_FINGERPRINT_TAG: &str = "xf-facets-pattern-fills:";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum FingerprintReading {
    Released,
    Facets,
    Patterns,
    FacetsPatterns,
    Defaults,
    FacetsDefaults,
    PatternsDefaults,
    FacetsPatternsDefaults,
    LegacyDefaults,
    LegacyFacets,
    LegacyPatterns,
    LegacyFacetsPatterns,
}

impl FingerprintReading {
    fn of(facets: bool, patterns: bool) -> Self {
        match (facets, patterns) {
            (false, false) => Self::Released,
            (true, false) => Self::Facets,
            (false, true) => Self::Patterns,
            (true, true) => Self::FacetsPatterns,
        }
    }

    fn with_defaults(self, defaults: bool) -> Self {
        match (self, defaults) {
            (Self::Released, true) => Self::Defaults,
            (Self::Facets, true) => Self::FacetsDefaults,
            (Self::Patterns, true) => Self::PatternsDefaults,
            (Self::FacetsPatterns, true) => Self::FacetsPatternsDefaults,
            _ => self,
        }
    }

    fn legacy(self) -> Option<Self> {
        match self {
            Self::Released => Some(Self::Released),
            Self::Defaults => Some(Self::LegacyDefaults),
            Self::Facets => Some(Self::LegacyFacets),
            Self::Patterns => Some(Self::LegacyPatterns),
            Self::FacetsPatterns => Some(Self::LegacyFacetsPatterns),
            _ => None,
        }
    }

    fn has_facets(self) -> bool {
        matches!(
            self,
            Self::Facets
                | Self::FacetsPatterns
                | Self::FacetsDefaults
                | Self::FacetsPatternsDefaults
                | Self::LegacyFacets
                | Self::LegacyFacetsPatterns
        )
    }

    fn as_written(self) -> bool {
        matches!(
            self,
            Self::Patterns
                | Self::FacetsPatterns
                | Self::PatternsDefaults
                | Self::FacetsPatternsDefaults
                | Self::LegacyPatterns
                | Self::LegacyFacetsPatterns
        )
    }

    fn tag(self) -> &'static str {
        match self {
            Self::Released | Self::LegacyDefaults => "",
            Self::Facets | Self::LegacyFacets => FACETS_FINGERPRINT_TAG,
            Self::Patterns | Self::LegacyPatterns => PATTERN_FILLS_FINGERPRINT_TAG,
            Self::FacetsPatterns | Self::LegacyFacetsPatterns => {
                FACETS_PATTERN_FILLS_FINGERPRINT_TAG
            }
            Self::Defaults => "style-defaults:",
            Self::FacetsDefaults => "xf-facets-style-defaults:",
            Self::PatternsDefaults => "pattern-fills-style-defaults:",
            Self::FacetsPatternsDefaults => "xf-facets-pattern-fills-style-defaults:",
        }
    }
}

const TAGGED_FINGERPRINT_READINGS: [FingerprintReading; 7] = [
    FingerprintReading::FacetsPatternsDefaults,
    FingerprintReading::FacetsDefaults,
    FingerprintReading::PatternsDefaults,
    FingerprintReading::Defaults,
    FingerprintReading::FacetsPatterns,
    FingerprintReading::Facets,
    FingerprintReading::Patterns,
];

fn fingerprint_reading(fingerprint: &str) -> FingerprintReading {
    TAGGED_FINGERPRINT_READINGS
        .into_iter()
        .find(|reading| fingerprint.starts_with(reading.tag()))
        .unwrap_or(FingerprintReading::Released)
}

fn fingerprint_text(reading: FingerprintReading, digest: String) -> String {
    format!("{}{digest}", reading.tag())
}

fn released_fingerprint(fingerprint: &str) -> bool {
    !fingerprint_reading(fingerprint).has_facets()
}

fn fingerprint_domain(schema_version: i64, reading: FingerprintReading) -> &'static [u8] {
    match reading {
        FingerprintReading::Facets => FACETS_FINGERPRINT_DOMAIN,
        FingerprintReading::Patterns => PATTERN_FILLS_FINGERPRINT_DOMAIN,
        FingerprintReading::FacetsPatterns => FACETS_PATTERN_FILLS_FINGERPRINT_DOMAIN,
        FingerprintReading::Defaults => STYLE_DEFAULTS_FINGERPRINT_DOMAIN,
        FingerprintReading::FacetsDefaults => FACETS_STYLE_DEFAULTS_FINGERPRINT_DOMAIN,
        FingerprintReading::PatternsDefaults => PATTERNS_STYLE_DEFAULTS_FINGERPRINT_DOMAIN,
        FingerprintReading::FacetsPatternsDefaults => {
            FACETS_PATTERNS_STYLE_DEFAULTS_FINGERPRINT_DOMAIN
        }
        FingerprintReading::LegacyDefaults => LEGACY_STYLE_DEFAULTS_FINGERPRINT_DOMAIN,
        FingerprintReading::LegacyFacets => LEGACY_FACETS_FINGERPRINT_DOMAIN,
        FingerprintReading::LegacyPatterns => LEGACY_PATTERN_FILLS_FINGERPRINT_DOMAIN,
        FingerprintReading::LegacyFacetsPatterns => LEGACY_FACETS_PATTERN_FILLS_FINGERPRINT_DOMAIN,
        FingerprintReading::Released => match schema_version {
            3 => b"betteroffice-xlsx-yrs-v3",
            4 => b"betteroffice-xlsx-yrs-v4",
            5 => b"betteroffice-xlsx-yrs-v5",
            _ => b"betteroffice-xlsx-yrs-v6",
        },
    }
}

fn append_fingerprint(fingerprints: &mut BTreeMap<i64, Vec<String>>, version: i64, hash: String) {
    let accepted = fingerprints.entry(version).or_default();
    if !accepted.contains(&hash) {
        accepted.push(hash);
    }
}

fn client_id_of_digest(head: u64) -> u64 {
    match head & MAX_SAFE_CLIENT_ID {
        0 => 1,
        client => client,
    }
}

/// The bootstrap client a base fingerprint seeds: the head of its digest.
fn fingerprint_client_id(fingerprint: &str) -> Option<u64> {
    let digest = fingerprint.strip_prefix(fingerprint_reading(fingerprint).tag())?;
    let head = u64::from_str_radix(digest.get(..16)?, 16).ok()?;
    Some(client_id_of_digest(head))
}

fn sheet_json<T: Serialize>(
    needed: bool,
    value: &T,
    what: &str,
) -> Result<Option<Vec<u8>>, String> {
    needed
        .then(|| serde_json::to_vec(value))
        .transpose()
        .map_err(|error| format!("cannot fingerprint sheet {what}: {error}"))
}

/// Where fingerprint bytes go: a hasher, or a buffer several hashers share.
trait FingerprintSink {
    fn feed(&mut self, bytes: &[u8]);
}

impl FingerprintSink for Sha256 {
    fn feed(&mut self, bytes: &[u8]) {
        self.update(bytes);
    }
}

impl FingerprintSink for Vec<u8> {
    fn feed(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

fn hash_cell_value(sink: &mut impl FingerprintSink, value: &CellValue) {
    match value {
        CellValue::Empty => sink.feed(&[0]),
        CellValue::Number { value } => {
            sink.feed(&[1]);
            hash_u64(sink, value.to_bits());
        }
        CellValue::Text { value } => {
            sink.feed(&[2]);
            hash_bytes(sink, value.as_bytes());
        }
        CellValue::Bool { value } => sink.feed(&[3, u8::from(*value)]),
        CellValue::Error { value } => {
            sink.feed(&[4]);
            hash_bytes(sink, value.as_str().as_bytes());
        }
    }
}

fn hash_cell_ref(sink: &mut impl FingerprintSink, cell: CellRef) {
    hash_u32(sink, cell.row);
    hash_u32(sink, cell.col);
    sink.feed(&[u8::from(cell.abs_row), u8::from(cell.abs_col)]);
}

fn hash_bytes(sink: &mut impl FingerprintSink, bytes: &[u8]) {
    hash_u64(sink, bytes.len() as u64);
    sink.feed(bytes);
}

fn hash_u32(sink: &mut impl FingerprintSink, value: u32) {
    sink.feed(&value.to_le_bytes());
}

fn hash_u64(sink: &mut impl FingerprintSink, value: u64) {
    sink.feed(&value.to_le_bytes());
}

