// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use crate::xlsx::authority::SheetOrderHistory;
use crate::xlsx::authority::snapshot::Codec;
use crate::xlsx::snapshot::preserved::{PreservedSnapshotBuilder, PreservedSnapshotEncoder};
use crate::xlsx::snapshot::wire::{Reader, Writer};
use crate::xlsx::snapshot::{SnapshotBudget, SnapshotResult};
use exav_office_base::shim::sha2::{Digest, Sha256};
use crate::xlsx_model::progress::pulse;

use super::*;

mod binary;

const MAGIC: &[u8; 8] = b"XLSXRECV";
const CODEC_VERSION: u8 = 8;
/// Bytes one capture may encode. wasm32 caps a `Vec` at 2 GiB and the heap at
/// 4 GiB, and a capture holds its encoded parts and the framed output at once.
const CAPTURE_BUDGET: usize = 1 << 30;
/// Upper bounds on the encoded bytes of one preserved shared-string cell and
/// of one sheet's other preserved records, chunk framing included.
const PRESERVED_CELL_BYTES: usize = 25;
const PRESERVED_SHEET_BYTES: usize = 64;
/// Upper bound on a section's length prefix.
const SECTION_PREFIX_BYTES: usize = 10;

#[cfg(any())]
thread_local! {
    static CAPTURE_BUDGET_OVERRIDE: std::cell::Cell<usize> = const { std::cell::Cell::new(CAPTURE_BUDGET) };
}

fn capture_budget() -> usize {
    #[cfg(any())]
    {
        CAPTURE_BUDGET_OVERRIDE.get()
    }
    #[cfg(not(any()))]
    {
        CAPTURE_BUDGET
    }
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

fn capture_history_stack(model: &WorkbookModel, stack: &[Vec<Op>]) -> Result<Vec<Vec<Op>>> {
    let Some(first_rename) = stack.iter().position(|step| {
        step.iter()
            .any(|op| matches!(op, Op::RestoreTableColumn { .. }))
    }) else {
        return Ok(stack.to_vec());
    };
    let mut preview = model.clone();
    let mut batch =
        crate::xlsx_ops::InPlaceBatch::without_inverse(&mut preview).with_cell_restoration(true);
    let mut captured = Vec::with_capacity(stack.len());
    for step in stack[first_rename..].iter().rev() {
        let mut ops = Vec::with_capacity(step.len());
        for op in step {
            if let Op::RestoreTableColumn { sheet, at, .. } = op {
                let mut cells = vec![(*sheet, *at)];
                let mut names_changed = false;
                batch.apply_with_inverse(op, |inverse| {
                    if let [
                        Op::RestoreTableColumn {
                            formulas,
                            defined_names,
                            ..
                        },
                    ] = inverse
                    {
                        cells.extend(formulas.iter().map(|(sheet, at, _)| (*sheet, *at)));
                        names_changed = !defined_names.is_empty();
                    }
                })?;
                let model = batch.workbook();
                ops.push(Op::SetTables {
                    tables: model.tables.clone(),
                });
                ops.extend(cells.into_iter().map(|(sheet, at)| Op::SetCell {
                    sheet,
                    at,
                    cell: current_cell_state(model, sheet, at),
                }));
                if names_changed {
                    ops.push(Op::SetDefinedNames {
                        defined_names: model.defined_names.clone(),
                    });
                }
            } else {
                batch.apply(op)?;
                ops.push(op.clone());
            }
        }
        captured.push(ops);
        pulse();
    }
    captured.extend(stack[..first_rename].iter().rev().cloned());
    captured.reverse();
    Ok(captured)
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

    fn estimated_bytes(&self) -> usize {
        self.0.iter().fold(0, |total: usize, state| {
            let cells = state
                .shared_string_cells
                .iter()
                .map(crate::xlsx_parse::SharedStringCells::len)
                .fold(0, usize::saturating_add);
            total
                .saturating_add(cells.saturating_mul(PRESERVED_CELL_BYTES))
                .saturating_add((state.origins.len() + 1).saturating_mul(PRESERVED_SHEET_BYTES))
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

fn decode_preserved<'a>(chunks: impl IntoIterator<Item = &'a [u8]>) -> Result<PreservedSheetState> {
    let budget = budget().map_err(invalid)?;
    let mut builder = PreservedSnapshotBuilder::new();
    for chunk in chunks {
        while !builder
            .advance_bounded(chunk, budget)
            .map_err(invalid)?
            .is_ready()
        {
            pulse();
        }
    }
    builder.finish().map_err(invalid)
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

fn read_state_table<'a>(reader: &mut Reader<'a>) -> Result<Vec<Vec<&'a [u8]>>> {
    let count = reader.var_usize().map_err(invalid)?;
    if count == 0 || count > reader.clone().rest().len() {
        return Err(invalid("Recovery preserved state count is invalid"));
    }
    (0..count).map(|_| read_sections(reader)).collect()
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

fn read_sections<'a>(reader: &mut Reader<'a>) -> Result<Vec<&'a [u8]>> {
    let count = reader.var_usize().map_err(invalid)?;
    if count > reader.clone().rest().len() {
        return Err(invalid("Recovery section count exceeds payload"));
    }
    (0..count)
        .map(|_| reader.bytes().map_err(invalid))
        .collect()
}

impl Workbook {
    /// Checkpoints are only restorable by the same engine version and codec.
    pub fn recovery_checkpoint(
        &self,
        through_seq: u64,
        calculation_context: Option<CalculationOptions>,
    ) -> Result<Vec<u8>> {
        self.recovery_checkpoint_with_history(through_seq, calculation_context, false)
    }

    /// Checkpoints are only restorable by the same engine version and codec.
    pub fn recovery_checkpoint_with_history(
        &self,
        through_seq: u64,
        calculation_context: Option<CalculationOptions>,
        preserve_history: bool,
    ) -> Result<Vec<u8>> {
        if preserve_history && self.is_collaborative() {
            return Err(invalid("History recovery requires a standalone workbook"));
        }
        if self.source_package.is_some() && self.source_container.is_none() {
            return Err(invalid("Recovery requires retained package source"));
        }
        let mut states = PreservedStates::default();
        states.index(&self.preserved);
        let history = if preserve_history {
            Some((
                self.preserved_undo
                    .iter()
                    .map(|history| RecoveryPreservedHistory::capture(history, &mut states))
                    .collect::<Result<Vec<_>>>()?,
                self.preserved_redo
                    .iter()
                    .map(|history| RecoveryPreservedHistory::capture(history, &mut states))
                    .collect::<Result<Vec<_>>>()?,
            ))
        } else {
            None
        };
        let source = self
            .source_container
            .as_ref()
            .map(|source| source.as_bytes());
        let mut limit = CaptureLimit {
            used: 0,
            max: capture_budget(),
        };
        limit.take(
            self.pending_remote_updates
                .iter()
                .map(|update| update.len() + SECTION_PREFIX_BYTES)
                .fold(
                    42 + 5 * SECTION_PREFIX_BYTES
                        + source.map_or(0, |source| source.len() + SECTION_PREFIX_BYTES),
                    usize::saturating_add,
                ),
        )?;
        limit.check(states.estimated_bytes())?;
        let built = self.authority()?;
        let (client_id, _, next_sheet_id) = built.snapshot_identity();
        let header = RecoveryHeader {
            edited_since_open: self.edited_since_open,
            recalculated_since_open: self.recalculated_since_open,
            moved_references_since_open: self.moved_references_since_open,
            active_sheet: self.active_sheet,
            rand_seed: self.rand_seed,
            version_nonce: self.version_nonce.clone(),
            committed_changes: self.committed_changes,
            last_calculation: RecoveryDiagnostics {
                cycle_cells: self.last_calculation.cycle_cells.clone(),
                limited_cells: self.last_calculation.limited_cells.clone(),
                budget_exhausted: self.last_calculation.budget_exhausted,
            },
            calculation_context,
            client_id,
            next_sheet_id,
        };
        let projection = built.materialize().map_err(authority_error)?;
        pulse();
        let calculation =
            RecoveryCalculation::capture(&self.model, projection, self.is_collaborative())?;
        pulse();
        let history = if let Some((preserved_undo, preserved_redo)) = history {
            let (undo, redo) = self.undo.recovery_stacks();
            Some(RecoveryHistory {
                undo: UndoStack::from_recovery_stacks(
                    capture_history_stack(&self.model, undo)?,
                    capture_history_stack(&self.model, redo)?,
                ),
                sheet_order: built.recovery_sheet_order_history(),
                preserved_undo,
                preserved_redo,
            })
        } else {
            None
        };
        let checkpoint = RecoveryCheckpoint {
            engine: "0.7.1".into(),
            through_seq,
            header,
            calculation,
            collaborative: self.is_collaborative(),
            proposals: self.proposals.list().to_vec(),
            proposal_id_counter: self.proposals.id_counter(),
            axes: capture_axes(&self.preserved.axes)?,
            history,
        };
        let mut metadata = Writer::bounded(limit.max - limit.used);
        checkpoint.write(&mut metadata);
        limit.take(metadata.len())?;
        let metadata = metadata.into_bytes();
        drop(checkpoint);
        pulse();
        let authority = built.recovery_state_parts().map_err(invalid)?;
        pulse();
        let authority_len = authority.iter().map(Vec::len).sum();
        limit.take(authority_len)?;
        let states = states.encode(&mut limit)?;
        let mut writer = Writer::with_capacity(limit.used);
        writer.raw(MAGIC);
        writer.u8(CODEC_VERSION);
        writer.raw(&[0; 32]);
        writer.bool(self.is_collaborative());
        writer.bytes(&metadata);
        drop(metadata);
        writer.var_usize(authority_len);
        for part in authority {
            writer.raw(&part);
        }
        writer.var_usize(states.len());
        for chunks in states {
            writer.var_usize(chunks.len());
            for chunk in chunks {
                writer.bytes(&chunk);
            }
        }
        writer.option(source, |writer, source| writer.bytes(source));
        writer.var_usize(self.pending_remote_updates.len());
        for update in &self.pending_remote_updates {
            writer.bytes(update);
        }
        let mut bytes = writer.into_bytes();
        let digest = digest(&bytes[41..]);
        bytes[9..41].copy_from_slice(&digest);
        Ok(bytes)
    }

    /// Checkpoints are only restorable by the same engine version and codec.
    pub fn restore_recovery_checkpoint(
        bytes: &[u8],
    ) -> Result<(Self, u64, Option<CalculationOptions>, bool)> {
        if bytes.len() < 41 || &bytes[..8] != MAGIC || bytes[8] != CODEC_VERSION {
            return Err(invalid("Unsupported workbook recovery codec"));
        }
        let payload = &bytes[41..];
        if digest(payload)[..] != bytes[9..41] {
            return Err(invalid("Corrupt workbook recovery checkpoint"));
        }
        let mut reader = Reader::new(payload);
        let collaborative = reader.bool().map_err(invalid)?;
        let mut metadata = Reader::new(reader.bytes().map_err(invalid)?);
        let mut checkpoint = RecoveryCheckpoint::read(&mut metadata).map_err(invalid)?;
        metadata.finish().map_err(invalid)?;
        checkpoint.collaborative = collaborative;
        pulse();
        if checkpoint.engine != "0.7.1" {
            return Err(invalid("Workbook recovery engine version mismatch"));
        }
        let authority_bytes = reader.bytes().map_err(invalid)?;
        let preserved_states = read_state_table(&mut reader)?;
        let source = reader.option(|reader| reader.bytes()).map_err(invalid)?;
        let pending_remote_updates = read_sections(&mut reader)?;
        reader.finish().map_err(invalid)?;
        let header = checkpoint.header;
        let source_markers = source.and_then(source_style_xml_markers);
        let mut authority = WorkbookAuthority::restore_recovery_state(
            authority_bytes,
            header.client_id,
            header.next_sheet_id,
            true,
            checkpoint.collaborative,
        )
        .map_err(invalid)?;
        if let Some(styles) = &source_markers {
            authority.inherit_xf_xml_markers(styles);
        }
        pulse();
        let source_workbook = source
            .map(|source| Self::open_source(source, false, None, AuthorityBuild::RecoverySource))
            .transpose()?;
        let source_model = source_workbook.as_ref().map(Self::model);
        let full_precision = authority
            .full_precision_setting()
            .unwrap_or_else(|| source_model.is_none_or(|model| model.full_precision));
        let iterate = authority
            .iterate_setting()
            .unwrap_or_else(|| source_model.is_some_and(|model| model.iterate));
        authority.restore_full_precision(full_precision);
        authority.restore_iterate(iterate);
        let projection = authority.materialize().map_err(authority_error)?;
        pulse();
        let mut model = checkpoint.calculation.apply(projection)?;
        if authority.reads_builtin_number_formats() {
            model.styles.read_builtin_number_formats();
        }
        if let Some(styles) = &source_markers {
            model.styles.inherit_xf_xml_markers(styles);
        }
        let structure = if checkpoint.collaborative {
            let structure = authority.structure().map_err(authority_error)?;
            derive_source_hidden_sizes(&mut model, &structure.sheet_keys, source_model);
            Some(structure)
        } else {
            None
        };
        pulse();
        authority.set_snapshot_projection_valid(true);
        let states = preserved_states
            .into_iter()
            .map(decode_preserved)
            .collect::<Result<Vec<_>>>()?;
        let mut preserved = states[0].clone();
        if checkpoint.axes.len() != preserved.axes.len()
            || checkpoint
                .axes
                .iter()
                .zip(&preserved.axes)
                .any(|(captured, marker)| captured.is_some() != marker.is_some())
        {
            return Err(invalid("Recovery axis sheet count mismatch"));
        }
        preserved.axes = checkpoint
            .axes
            .into_iter()
            .map(|axes| axes.map(RecoveryAxes::restore).transpose())
            .collect::<Result<_>>()?;
        let count = model.sheets.len();
        if [
            preserved.origins.len(),
            preserved.shared_string_cells.len(),
            preserved.axes.len(),
            preserved.created.len(),
        ]
        .iter()
        .any(|length| *length != count)
        {
            return Err(invalid("Recovery preservation sheet count mismatch"));
        }
        let mut workbook = match source_workbook {
            Some(workbook) => workbook,
            None => Self::from_parts(model.clone(), None, SheetId(0), false, None)?,
        };
        pulse();
        validate_chart_source(&model, workbook.source_package.is_some())?;
        workbook.graph = Some(DepGraph::build(&model));
        workbook.model = model;
        workbook.authority = AuthoritySlot::built(authority);
        if let Some(structure) = structure {
            workbook.mode = WorkbookMode::Collaborative {
                structure: Box::new(structure),
            };
        } else if !pending_remote_updates.is_empty() {
            return Err(invalid("Standalone recovery has remote updates"));
        }
        for update in pending_remote_updates {
            validate_collaboration_size(update)?;
            workbook.validate_pending_remote_update(update)?;
            workbook
                .authority
                .get()?
                .stage_updates_v1(&[update], None)
                .map_err(authority_error)?;
            workbook.pending_remote_updates.push(update.to_vec());
        }
        workbook.preserved = preserved;
        workbook.invalidated_text_sources = None;
        workbook.edited_since_open = header.edited_since_open;
        workbook.recalculated_since_open = header.recalculated_since_open;
        workbook.moved_references_since_open = header.moved_references_since_open;
        workbook.set_active_sheet(header.active_sheet)?;
        workbook.rand_seed = header.rand_seed;
        workbook.version_nonce = header.version_nonce;
        workbook.committed_changes = header.committed_changes;
        workbook.last_calculation = CalculationResult {
            changed: Vec::new(),
            cycle_cells: header.last_calculation.cycle_cells,
            limited_cells: header.last_calculation.limited_cells,
            budget_exhausted: header.last_calculation.budget_exhausted,
            unevaluated_cells: Vec::new(),
        };
        workbook.derive_unevaluated(header.calculation_context);
        workbook.proposals = ProposalSet::with_id_counter(checkpoint.proposal_id_counter);
        for proposal in checkpoint.proposals {
            workbook.proposals.add(proposal);
        }
        let history_reset = checkpoint.history.is_none();
        if let Some(history) = checkpoint.history {
            if checkpoint.collaborative
                || history.undo.undo_depth() != history.preserved_undo.len()
                || history.undo.redo_depth() != history.preserved_redo.len()
            {
                return Err(invalid("Recovery history depth mismatch"));
            }
            workbook
                .authority
                .get_mut()?
                .restore_recovery_sheet_order_history(
                    history.sheet_order,
                    history.undo.undo_depth(),
                    history.undo.redo_depth(),
                )
                .map_err(invalid)?;
            workbook.undo = history.undo;
            let states = states.as_slice();
            workbook.preserved_undo = history
                .preserved_undo
                .into_iter()
                .map(|entry| entry.restore(states))
                .collect::<Result<_>>()?;
            workbook.preserved_redo = history
                .preserved_redo
                .into_iter()
                .map(|entry| entry.restore(states))
                .collect::<Result<_>>()?;
        }
        Ok((
            workbook,
            checkpoint.through_seq,
            header.calculation_context,
            history_reset,
        ))
    }
}

