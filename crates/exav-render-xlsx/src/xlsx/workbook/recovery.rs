// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use crate::xlsx::authority::SheetOrderHistory;
use crate::xlsx::authority::snapshot::Codec;
use crate::xlsx::snapshot::preserved::{PreservedSnapshotBuilder, PreservedSnapshotEncoder};
use crate::xlsx::snapshot::wire::{Reader, Writer};
use crate::xlsx::snapshot::{SnapshotBudget, SnapshotResult};
use exav_render_ooxml::shim::sha2::{Digest, Sha256};
use crate::xlsx_model::progress::pulse;

use super::*;

mod binary;

/// Bytes one capture may encode. wasm32 caps a `Vec` at 2 GiB and the heap at
/// 4 GiB, and a capture holds its encoded parts and the framed output at once.
const CAPTURE_BUDGET: usize = 1 << 30;
/// Upper bound on a section's length prefix.
const SECTION_PREFIX_BYTES: usize = 10;

#[cfg(any())]
thread_local! {
    static CAPTURE_BUDGET_OVERRIDE: std::cell::Cell<usize> = const { std::cell::Cell::new(CAPTURE_BUDGET) };
}

struct RecoveryCheckpoint {
    engine: String,
    through_seq: u64,
    header: RecoveryHeader,
    calculation: RecoveryCalculation,
    collaborative: bool,
    proposals: Vec<Proposal>,
    proposal_id_counter: u64,
    axes: Vec<Option<RecoveryAxes>>,
    history: Option<RecoveryHistory>,
}

struct RecoveryHistory {
    undo: UndoStack,
    sheet_order: SheetOrderHistory,
    preserved_undo: Vec<RecoveryPreservedHistory>,
    preserved_redo: Vec<RecoveryPreservedHistory>,
}

struct RecoveryPreservedHistory {
    before: RecoveryPreserved,
    after: RecoveryPreserved,
    proposals_before: Option<Vec<Proposal>>,
    proposals_after: Option<Vec<Proposal>>,
    active_sheet: Option<ActiveSheetHistory>,
}

struct RecoveryPreserved {
    state: usize,
    axes: Vec<Option<RecoveryAxes>>,
}

impl RecoveryPreserved {
    fn capture<'a>(
        state: &'a PreservedSheetState,
        states: &mut PreservedStates<'a>,
    ) -> Result<Self> {
        Ok(Self {
            state: states.index(state),
            axes: capture_axes(&state.axes)?,
        })
    }

    fn restore(self, states: &[PreservedSheetState]) -> Result<PreservedSheetState> {
        let mut state = states
            .get(self.state)
            .cloned()
            .ok_or_else(|| invalid("Recovery history state is out of range"))?;
        if self.axes.len() != state.axes.len()
            || self
                .axes
                .iter()
                .zip(&state.axes)
                .any(|(axes, marker)| axes.is_some() != marker.is_some())
            || [
                state.origins.len(),
                state.shared_string_cells.len(),
                state.created.len(),
            ]
            .iter()
            .any(|length| *length != state.axes.len())
        {
            return Err(invalid("Recovery history sheet count mismatch"));
        }
        state.axes = self
            .axes
            .into_iter()
            .map(|axes| axes.map(RecoveryAxes::restore).transpose())
            .collect::<Result<_>>()?;
        Ok(state)
    }
}

impl RecoveryPreservedHistory {
    fn capture<'a>(
        history: &'a PreservedStateHistory,
        states: &mut PreservedStates<'a>,
    ) -> Result<Self> {
        let history = Self {
            before: RecoveryPreserved::capture(&history.before, states)?,
            after: RecoveryPreserved::capture(&history.after, states)?,
            proposals_before: history.proposals_before.clone(),
            proposals_after: history.proposals_after.clone(),
            active_sheet: history.active_sheet,
        };
        pulse();
        Ok(history)
    }

    fn restore(self, states: &[PreservedSheetState]) -> Result<PreservedStateHistory> {
        let history = PreservedStateHistory {
            before: self.before.restore(states)?,
            after: self.after.restore(states)?,
            proposals_before: self.proposals_before,
            proposals_after: self.proposals_after,
            active_sheet: self.active_sheet,
        };
        pulse();
        Ok(history)
    }
}

/// The distinct preserved states a checkpoint writes. Each history entry
/// holds one on either side, almost always shared with its neighbours and the
/// live state, so each is encoded once and entries refer to it by index.
#[derive(Default)]
struct PreservedStates<'a>(Vec<&'a PreservedSheetState>);

impl<'a> PreservedStates<'a> {
    fn index(&mut self, state: &'a PreservedSheetState) -> usize {
        let encodes_alike = |known: &&PreservedSheetState| {
            Arc::ptr_eq(&known.shared_string_cells, &state.shared_string_cells)
                && known.origins == state.origins
                && known.created == state.created
                && known
                    .axes
                    .iter()
                    .map(Option::is_some)
                    .eq(state.axes.iter().map(Option::is_some))
        };
        self.0.iter().position(encodes_alike).unwrap_or_else(|| {
            self.0.push(state);
            self.0.len() - 1
        })
    }

    fn encode(&self, limit: &mut CaptureLimit) -> Result<Vec<Vec<Vec<u8>>>> {
        let budget = budget().map_err(invalid)?;
        self.0
            .iter()
            .map(|state| {
                let mut markers = (*state).clone();
                markers.axes = state
                    .axes
                    .iter()
                    .map(|axes| axes.as_ref().map(|_| crate::xlsx_parse::SheetAxes::default()))
                    .collect();
                limit.take(SECTION_PREFIX_BYTES)?;
                let mut encoder = PreservedSnapshotEncoder::new();
                let mut chunks = Vec::new();
                while let Some(chunk) = encoder.next(&markers, budget).map_err(invalid)? {
                    limit.take(chunk.len() + SECTION_PREFIX_BYTES)?;
                    chunks.push(chunk);
                    pulse();
                }
                Ok(chunks)
            })
            .collect()
    }
}

/// The bytes a capture has committed to encode, refused past the budget.
struct CaptureLimit {
    used: usize,
    max: usize,
}

impl CaptureLimit {
    fn check(&self, bytes: usize) -> Result<()> {
        let bytes = self.used.saturating_add(bytes);
        if bytes > self.max {
            return Err(Error::RecoveryCheckpointTooLarge {
                bytes,
                max: self.max,
            });
        }
        Ok(())
    }

    fn take(&mut self, bytes: usize) -> Result<()> {
        self.check(bytes)?;
        self.used += bytes;
        Ok(())
    }
}

fn capture_axes(axes: &[Option<crate::xlsx_parse::SheetAxes>]) -> Result<Vec<Option<RecoveryAxes>>> {
    axes.iter()
        .map(|axes| axes.as_ref().map(RecoveryAxes::capture).transpose())
        .collect()
}

struct RecoveryHeader {
    edited_since_open: bool,
    recalculated_since_open: bool,
    moved_references_since_open: bool,
    active_sheet: SheetId,
    rand_seed: Option<u32>,
    version_nonce: String,
    committed_changes: u64,
    last_calculation: RecoveryDiagnostics,
    calculation_context: Option<CalculationOptions>,
    client_id: u64,
    next_sheet_id: u64,
}

struct RecoveryDiagnostics {
    cycle_cells: Vec<CellAddress>,
    limited_cells: Vec<CellAddress>,
    budget_exhausted: bool,
}

struct RecoveryAxes {
    rows: Vec<(u32, u32, u32)>,
    cols: Vec<(u32, u32, u32)>,
}

impl RecoveryAxes {
    fn capture(axes: &crate::xlsx_parse::SheetAxes) -> Result<Self> {
        fn segments(
            ranges: Vec<std::ops::Range<u32>>,
            source: impl Fn(u32) -> Option<u32>,
        ) -> Result<Vec<(u32, u32, u32)>> {
            ranges
                .into_iter()
                .map(|range| {
                    let start = source(range.start)
                        .ok_or_else(|| invalid("Recovery axis has no source"))?;
                    Ok((start, range.start, range.end - range.start))
                })
                .collect()
        }
        Ok(Self {
            rows: segments(axes.rows.current_ranges(0..MAX_ROWS), |at| {
                axes.rows.source(at)
            })?,
            cols: segments(axes.cols.current_ranges(0..MAX_COLS), |at| {
                axes.cols.source(at)
            })?,
        })
    }

    fn restore(self) -> Result<crate::xlsx_parse::SheetAxes> {
        fn restore_axis(
            segments: &[(u32, u32, u32)],
            limit: u32,
            mut edit: impl FnMut(bool, u32, u32),
        ) -> Result<()> {
            let mut source_end = 0;
            let mut current_end = 0;
            for &(source, current, len) in segments {
                if len == 0
                    || source < source_end
                    || current < current_end
                    || source >= limit
                    || current >= limit
                    || len > limit - source
                    || len > limit - current
                {
                    return Err(invalid("Invalid recovery axis segment"));
                }
                source_end = source + len;
                current_end = current + len;
            }
            let mut source_end = 0;
            let mut cursor = 0;
            for &(source, _, len) in segments {
                if source > source_end {
                    edit(false, cursor, source - source_end);
                }
                cursor += len;
                source_end = source + len;
            }
            if source_end < limit {
                edit(false, cursor, limit - source_end);
            }
            let mut cursor = 0;
            for &(_, current, len) in segments {
                if current > cursor {
                    edit(true, cursor, current - cursor);
                }
                cursor = current + len;
            }
            Ok(())
        }
        let mut axes = crate::xlsx_parse::SheetAxes::default();
        restore_axis(&self.rows, MAX_ROWS, |insert, at, count| {
            if insert {
                axes.rows.insert(at, count);
            } else {
                axes.rows.delete(at, count);
            }
        })?;
        restore_axis(&self.cols, MAX_COLS, |insert, at, count| {
            if insert {
                axes.cols.insert(at, count);
            } else {
                axes.cols.delete(at, count);
            }
        })?;
        Ok(axes)
    }
}

struct RecoveryCalculation {
    cells: Vec<Vec<(CellRef, CellState)>>,
    deleted_cells: Vec<Vec<CellRef>>,
    arrays: Vec<Vec<(CellRef, CellRange)>>,
    styles: Option<Stylesheet>,
    /// Sizes hidden rows and columns return to; a standalone authority omits them.
    hidden_sizes: Vec<RecoveryHiddenSizes>,
}

struct RecoveryHiddenSizes {
    cols: BTreeMap<u32, f64>,
    rows: BTreeMap<u32, f64>,
}

impl RecoveryCalculation {
    fn capture(
        model: &WorkbookModel,
        projection: WorkbookModel,
        collaborative: bool,
    ) -> Result<Self> {
        if model.sheets.len() != projection.sheets.len() {
            return Err(invalid("Recovery authority sheet count mismatch"));
        }
        let mut cells = Vec::new();
        let mut deleted_cells = Vec::new();
        let mut arrays = Vec::new();
        for (sheet, projected) in model.sheets.iter().zip(&projection.sheets) {
            cells.push(
                sheet
                    .iter_cells()
                    .filter(|&(at, cell)| projected.cell(at) != Some(cell))
                    .map(|(at, cell)| (at, CellState::from(cell)))
                    .collect(),
            );
            deleted_cells.push(
                projected
                    .iter_cells()
                    .filter_map(|(at, _)| sheet.cell(at).is_none().then_some(at))
                    .collect(),
            );
            arrays.push(sheet.array_formulas().collect());
        }
        let hidden_differs = !collaborative
            && model
                .sheets
                .iter()
                .zip(&projection.sheets)
                .any(|(sheet, projected)| {
                    sheet.hidden_col_widths != projected.hidden_col_widths
                        || sheet.hidden_row_heights != projected.hidden_row_heights
                });
        let state = Self {
            cells,
            deleted_cells,
            arrays,
            styles: (model.styles != projection.styles).then(|| model.styles.clone()),
            hidden_sizes: if hidden_differs {
                model
                    .sheets
                    .iter()
                    .map(|sheet| RecoveryHiddenSizes {
                        cols: sheet.hidden_col_widths.clone(),
                        rows: sheet.hidden_row_heights.clone(),
                    })
                    .collect()
            } else {
                Vec::new()
            },
        };
        let mut applied = state.apply(projection)?;
        if collaborative {
            for (sheet, applied) in model.sheets.iter().zip(&mut applied.sheets) {
                applied
                    .hidden_row_heights
                    .clone_from(&sheet.hidden_row_heights);
                applied
                    .hidden_col_widths
                    .clone_from(&sheet.hidden_col_widths);
            }
        }
        if applied != *model {
            return Err(invalid(format!(
                "Recovery projection cannot be reconstructed: {}",
                first_difference(model, &applied, collaborative)
            )));
        }
        Ok(state)
    }

    fn apply(&self, mut model: WorkbookModel) -> Result<WorkbookModel> {
        let count = model.sheets.len();
        if [
            self.cells.len(),
            self.deleted_cells.len(),
            self.arrays.len(),
        ]
        .iter()
        .any(|length| *length != count)
        {
            return Err(invalid("Recovery calculation sheet count mismatch"));
        }
        if !self.hidden_sizes.is_empty() && self.hidden_sizes.len() != count {
            return Err(invalid("Recovery hidden size sheet count mismatch"));
        }
        if let Some(styles) = &self.styles {
            model.styles = styles.clone();
        }
        for (sheet, sizes) in model.sheets.iter_mut().zip(&self.hidden_sizes) {
            sheet.hidden_col_widths = sizes.cols.clone();
            sheet.hidden_row_heights = sizes.rows.clone();
        }
        for (index, sheet) in model.sheets.iter_mut().enumerate() {
            for (at, cell) in &self.cells[index] {
                validate_cell_ref(*at)?;
                validate_cell_state(cell)?;
                sheet.set_cell(*at, cell.clone().into());
            }
            for at in &self.deleted_cells[index] {
                validate_cell_ref(*at)?;
                sheet.set_cell(*at, crate::xlsx_model::Cell::default());
            }
            let previous: Vec<_> = sheet.array_formulas().map(|(at, _)| at).collect();
            for at in previous {
                sheet.clear_array_formula(at);
            }
            for (at, range) in &self.arrays[index] {
                validate_cell_ref(*at)?;
                validate_range(*range)?;
                sheet.set_array_formula(*at, *range);
            }
        }
        validate_model_sheets(&model)?;
        Ok(model)
    }
}

fn first_difference(left: &WorkbookModel, right: &WorkbookModel, collaborative: bool) -> String {
    let workbook = [
        ("sheet count", left.sheets.len() != right.sheets.len()),
        ("date system", left.date_system != right.date_system),
        (
            "calculation precision",
            left.full_precision != right.full_precision,
        ),
        ("iterative calculation", left.iterate != right.iterate),
        ("defined names", left.defined_names != right.defined_names),
        (
            "shared strings",
            left.shared_strings != right.shared_strings,
        ),
        ("styles", left.styles != right.styles),
        ("tables", left.tables != right.tables),
    ];
    if let Some((field, _)) = workbook.iter().find(|(_, differs)| *differs) {
        return (*field).into();
    }
    for (index, (left, right)) in left.sheets.iter().zip(&right.sheets).enumerate() {
        let fields = [
            ("name", left.name != right.name),
            ("cells", left.iter_cells().ne(right.iter_cells())),
            (
                "array formulas",
                left.array_formulas().ne(right.array_formulas()),
            ),
            ("freeze pane", left.freeze_pane != right.freeze_pane),
            ("hyperlinks", left.hyperlinks != right.hyperlinks),
            (
                "conditional formats",
                left.conditional_formats != right.conditional_formats,
            ),
            ("auto filter", left.auto_filter != right.auto_filter),
            ("merges", left.merges != right.merges),
            ("column widths", left.col_widths != right.col_widths),
            ("row heights", left.row_heights != right.row_heights),
            (
                "hidden column widths",
                !collaborative && left.hidden_col_widths != right.hidden_col_widths,
            ),
            (
                "hidden row heights",
                !collaborative && left.hidden_row_heights != right.hidden_row_heights,
            ),
            ("sheet format", left.format != right.format),
            ("column styles", left.col_styles != right.col_styles),
            ("row styles", left.row_styles != right.row_styles),
            ("charts", left.charts != right.charts),
        ];
        if let Some((field, _)) = fields.iter().find(|(_, differs)| *differs) {
            return format!("sheet {index} {field}");
        }
    }
    "unlisted field".into()
}

fn invalid(message: impl ToString) -> Error {
    Error::InvalidRequest(message.to_string())
}

fn budget() -> SnapshotResult<SnapshotBudget> {
    SnapshotBudget::new(64, crate::xlsx::snapshot::yrs_split::whole_update_limit() + 12)
}

const DIGEST_CHUNK: usize = 16 << 20;

fn digest(payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for chunk in payload.chunks(DIGEST_CHUNK) {
        hasher.update(chunk);
        pulse();
    }
    hasher.finalize().into()
}

impl Workbook {
}

