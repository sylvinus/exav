// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::{LinkedList, VecDeque};
use std::ops::Bound::{Excluded, Unbounded};

use crate::xlsx_model::{
    Alignment, AnchorCell, AnchorEditAs, AnchorExtent, AnchorPos, Border, BorderEdge, BorderStyle,
    Cell, CellRef, ChartAnchor, ChartRef, ChartRefKind, ColStyle, Color, DefinedName, Fill, Font,
    FreezePane, HAlign, Hyperlink, PatternType, Protection, RunUnderline, Sheet, SheetChart,
    SheetFormat, SheetId, Table, TableStyleElement, Theme, VAlign, Workbook, Xf,
};

use super::cells::{CellCursor, read_cell, read_range, read_ref, write_range, write_ref};
use super::growth::Growth;
use super::wire::{ChunkKind, Reader, Writer, frame, frame_records, packed_record, unframe};
use super::{SnapshotBudget, SnapshotError, SnapshotProgress, SnapshotResult};
use crate::xlsx::authority::snapshot::{
    CalculationSettings, Codec, ConditionalFormatSnapshot, LegacyConditionalFormatSnapshot,
    Released, released, released_conditional_formats, sets_italic,
    write_released_conditional_formats,
};

const HEADER: u8 = 0;
const NAME: u8 = 1;
const STRING: u8 = 2;
const FONT: u8 = 3;
const FILL: u8 = 4;
const BORDER: u8 = 5;
const XF: u8 = 6;
const NUM_FMT: u8 = 7;
const THEME: u8 = 8;
const INDEXED: u8 = 9;
const TABLE: u8 = 10;
const TABLE_COLUMN: u8 = 11;
const SHEET: u8 = 12;
const HYPERLINK: u8 = 13;
const MERGE: u8 = 14;
const COL_WIDTH: u8 = 15;
const ROW_HEIGHT: u8 = 16;
const COL_STYLE: u8 = 17;
const CHART: u8 = 18;
const CHART_REF: u8 = 19;
const ARRAY: u8 = 20;
const ROW_STYLE: u8 = 24;
/// A sheet record that also counts its row defaults; a sheet without any keeps
/// the `SHEET` layout.
const STYLED_SHEET: u8 = 25;
const HIDDEN_COL_WIDTH: u8 = 26;
const HIDDEN_ROW_HEIGHT: u8 = 27;
const HIDDEN_SHEET: u8 = 28;
const CONDITIONAL_HEADER: u8 = 29;
const CONDITIONAL_FORMATS: u8 = 30;
const AUTO_FILTER_HEADER: u8 = 31;
const AUTO_FILTERS: u8 = 32;
/// A conditional formats record laid out with italic; one tagged
/// `CONDITIONAL_FORMATS` predates it.
const CONDITIONAL_FORMATS_V2: u8 = 33;
/// A chart record that also carries the edited part XML it saves; a chart
/// without any keeps the `CHART` layout.
const CHART_XML: u8 = 34;
/// A sheet record laid out as `HIDDEN_SHEET` whose format also carries the
/// default column widths; a sheet without any keeps its other layouts.
const SIZED_SHEET: u8 = 35;
/// A sheet record laid out as `SIZED_SHEET` whose sheet hides its gridlines.
const GRIDLESS_SHEET: u8 = 36;
/// A table record that also carries the table's style; a table without one
/// keeps the `TABLE` layout.
const STYLED_TABLE: u8 = 37;

/// A `STYLED_TABLE` record: the `TABLE` layout, then the style.
type StyledTableRecord = (
    (
        String,
        (SheetId, (crate::xlsx_model::CellRange, (u32, (u32, usize)))),
    ),
    Vec<TableStyleElement>,
);

const XF_V2: u8 = 21;
const FILL_V2: u8 = 22;
const BORDER_V2: u8 = 23;

fn run_tag(tag: u8) -> u8 {
    match tag {
        CONDITIONAL_HEADER | AUTO_FILTER_HEADER => HEADER,
        STYLED_SHEET | HIDDEN_SHEET | SIZED_SHEET | GRIDLESS_SHEET => SHEET,
        CHART_XML => CHART,
        STYLED_TABLE => TABLE,
        XF_V2 => XF,
        CONDITIONAL_FORMATS_V2 => CONDITIONAL_FORMATS,
        FILL_V2 => FILL,
        BORDER_V2 => BORDER,
        tag => tag,
    }
}

#[cfg(any())]
thread_local! {
    static ANCHOR_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(crate) struct ModelSnapshotEncoder {
    ordinal: u64,
    started: bool,
    metadata_done: bool,
    metadata: MetadataCursor,
    cells: CellCursor,
}

impl ModelSnapshotEncoder {
    pub(crate) fn new() -> Self {
        Self {
            ordinal: 0,
            started: false,
            metadata_done: false,
            metadata: MetadataCursor::default(),
            cells: CellCursor::default(),
        }
    }

    pub(crate) fn next(
        &mut self,
        model: &Workbook,
        budget: SnapshotBudget,
    ) -> SnapshotResult<Option<Vec<u8>>> {
        if !self.metadata_done {
            let mut payload = Writer::new();
            let mut count = 0;
            let mut lengths = Vec::new();
            if !self.started {
                write_header(&mut payload, model)?;
                if frame(ChunkKind::Model, self.ordinal, &[]).len() + payload.len()
                    > budget.max_bytes()
                {
                    return Err(SnapshotError::new(
                        "snapshot model header exceeds byte budget",
                    ));
                }
                self.started = true;
                count = 1;
                lengths.push(payload.len());
            }
            while count < budget.max_records().min(64) {
                let mut cursor = self.metadata;
                let mut record = Writer::new();
                if !cursor.write_next(&mut record, model)? {
                    self.metadata_done = true;
                    break;
                }
                lengths.push(record.len());
                let length = frame_records(ChunkKind::Model, self.ordinal, &[], &lengths).len()
                    + payload.len()
                    + record.len();
                if length > budget.max_bytes().min(1024) && count != 0 {
                    lengths.pop();
                    break;
                }
                if length > budget.max_bytes() {
                    if count != 0 {
                        break;
                    }
                    return Err(SnapshotError::new(
                        "snapshot metadata record exceeds byte budget",
                    ));
                }
                payload.raw(&record.into_bytes());
                self.metadata = cursor;
                count += 1;
            }
            if !payload.is_empty() {
                let chunk = frame_records(
                    ChunkKind::Model,
                    self.ordinal,
                    &payload.into_bytes(),
                    &lengths,
                );
                self.ordinal += 1;
                return Ok(Some(chunk));
            }
        }
        let chunk = self.cells.next(model, budget, self.ordinal)?;
        if chunk.is_some() {
            self.ordinal += 1;
        }
        Ok(chunk)
    }
}

fn exact_len(iter: impl Iterator) -> SnapshotResult<usize> {
    let (lower, upper) = iter.size_hint();
    if upper == Some(lower) {
        Ok(lower)
    } else {
        Err(SnapshotError::new(
            "snapshot model iterator has no exact size",
        ))
    }
}

fn global_counts(model: &Workbook) -> [usize; 10] {
    let Workbook {
        sheets,
        date_system: _,
        full_precision: _,
        iterate: _,
        defined_names,
        shared_strings,
        styles,
        tables,
    } = model;
    [
        defined_names.len(),
        shared_strings.len(),
        styles.fonts.len(),
        styles.fills.len(),
        styles.borders.len(),
        styles.cell_xfs.len(),
        styles.num_fmts.len(),
        styles.indexed_colors.len(),
        tables.len(),
        sheets.len(),
    ]
}

fn has_auto_filters(model: &Workbook) -> bool {
    model.sheets.iter().any(|sheet| sheet.auto_filter.is_some())
}

fn has_conditional_formats(model: &Workbook) -> bool {
    has_auto_filters(model)
        || !model.styles.dxfs.is_empty()
        || model
            .sheets
            .iter()
            .any(|sheet| !sheet.conditional_formats.is_empty())
}

fn sheet_counts(sheet: &Sheet) -> SnapshotResult<[usize; 11]> {
    Ok([
        sheet.hyperlinks.len(),
        sheet.merges.len(),
        sheet.col_widths.len(),
        sheet.row_heights.len(),
        sheet.col_styles.len(),
        sheet.charts.len(),
        exact_len(sheet.array_formulas())?,
        exact_len(sheet.iter_cells())?,
        sheet.row_styles.len(),
        sheet.hidden_col_widths.len(),
        sheet.hidden_row_heights.len(),
    ])
}

fn add_count(total: &mut usize, value: usize) -> SnapshotResult<()> {
    *total = total
        .checked_add(value)
        .ok_or_else(|| SnapshotError::new("snapshot model count overflows usize"))?;
    Ok(())
}

fn write_header(w: &mut Writer, model: &Workbook) -> SnapshotResult<()> {
    let Workbook {
        sheets,
        date_system,
        full_precision,
        iterate,
        defined_names: _,
        shared_strings: _,
        styles: _,
        tables,
    } = model;
    let counts = global_counts(model);
    let mut records =
        13 + usize::from(has_conditional_formats(model)) + usize::from(has_auto_filters(model));
    for count in counts {
        add_count(&mut records, count)?;
    }
    for table in tables {
        add_count(&mut records, table.columns.len())?;
    }
    let mut cells = 0;
    for sheet in sheets {
        let counts = sheet_counts(sheet)?;
        for count in &counts[..7] {
            add_count(&mut records, *count)?;
        }
        for count in &counts[8..] {
            add_count(&mut records, *count)?;
        }
        add_count(&mut cells, counts[7])?;
        for chart in &sheet.charts {
            add_count(&mut records, chart.refs.len())?;
        }
    }
    w.u8(if has_auto_filters(model) {
        AUTO_FILTER_HEADER
    } else if has_conditional_formats(model) {
        CONDITIONAL_HEADER
    } else {
        HEADER
    });
    CalculationSettings(*date_system, Some(*full_precision), *iterate).write(w);
    w.var_usize(records);
    w.var_usize(cells);
    for count in counts {
        w.var_usize(count);
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct MetadataCursor {
    phase: u8,
    index: usize,
    child: usize,
    sheet: usize,
    sheet_phase: u8,
    map_key: Option<u32>,
    array_key: Option<(u32, u32)>,
}

impl Default for MetadataCursor {
    fn default() -> Self {
        Self {
            phase: AUTO_FILTERS,
            index: 0,
            child: 0,
            sheet: 0,
            sheet_phase: SHEET,
            map_key: None,
            array_key: None,
        }
    }
}

impl MetadataCursor {
    fn write_next(&mut self, w: &mut Writer, model: &Workbook) -> SnapshotResult<bool> {
        loop {
            if self.phase == AUTO_FILTERS {
                self.phase = CONDITIONAL_FORMATS;
                if has_auto_filters(model) {
                    w.u8(AUTO_FILTERS);
                    w.var_usize(model.sheets.len());
                    for sheet in &model.sheets {
                        sheet.auto_filter.write(w);
                    }
                    return Ok(true);
                }
            }
            if self.phase == CONDITIONAL_FORMATS {
                self.phase = NAME;
                if has_conditional_formats(model) {
                    let formats = model.sheets.iter().map(|sheet| &sheet.conditional_formats);
                    if !sets_italic(&model.styles.dxfs, formats.clone().flatten()) {
                        w.u8(CONDITIONAL_FORMATS);
                        write_released_conditional_formats(
                            w,
                            &model.styles.dxfs,
                            formats.map(Vec::as_slice),
                        );
                        return Ok(true);
                    }
                    w.u8(CONDITIONAL_FORMATS_V2);
                    model.styles.dxfs.write(w);
                    w.var_usize(model.sheets.len());
                    for sheet in &model.sheets {
                        sheet.conditional_formats.write(w);
                    }
                    return Ok(true);
                }
            }
            if self.phase == SHEET {
                let Some(sheet) = model.sheets.get(self.sheet) else {
                    return Ok(false);
                };
                if self.write_sheet(w, sheet)? {
                    return Ok(true);
                }
                self.sheet += 1;
                self.sheet_phase = SHEET;
                continue;
            }
            let length = match self.phase {
                NAME => model.defined_names.len(),
                STRING => model.shared_strings.len(),
                FONT => model.styles.fonts.len(),
                FILL => model.styles.fills.len(),
                BORDER => model.styles.borders.len(),
                XF => model.styles.cell_xfs.len(),
                NUM_FMT => model.styles.num_fmts.len(),
                THEME => 12,
                INDEXED => model.styles.indexed_colors.len(),
                TABLE => model.tables.len(),
                _ => unreachable!(),
            };
            if self.index == length {
                self.phase = if self.phase == TABLE {
                    SHEET
                } else {
                    self.phase + 1
                };
                self.index = 0;
                continue;
            }
            let tag = match self.phase {
                TABLE if self.child != 0 => TABLE_COLUMN,
                TABLE if !model.tables[self.index].style.is_empty() => STYLED_TABLE,
                FILL => FILL_V2,
                BORDER => BORDER_V2,
                XF if model.styles.is_released_xf(self.index) => XF,
                XF => XF_V2,
                phase => phase,
            };
            w.u8(tag);
            match self.phase {
                NAME => write_name(w, &model.defined_names[self.index]),
                STRING => w.str(&model.shared_strings[self.index]),
                FONT => write_font(w, &model.styles.fonts[self.index]),
                FILL => write_fill(w, &model.styles.fills[self.index]),
                BORDER => write_border(w, &model.styles.borders[self.index]),
                XF if tag == XF => write_released_xf(w, &model.styles.cell_xfs[self.index]),
                XF => write_xf(w, &model.styles.cell_xfs[self.index]),
                NUM_FMT => {
                    let (id, code) = &model.styles.num_fmts[self.index];
                    w.var_u32(u32::from(*id));
                    w.str(code);
                }
                THEME => {
                    let Theme { colors } = &model.styles.theme;
                    w.str(&colors[self.index]);
                }
                INDEXED => w.str(&model.styles.indexed_colors[self.index]),
                TABLE => {
                    let table = &model.tables[self.index];
                    if self.child == 0 {
                        write_table(w, table);
                        if tag == STYLED_TABLE {
                            table.style.write(w);
                        }
                    } else {
                        w.str(&table.columns[self.child - 1]);
                    }
                    self.child += 1;
                    if self.child <= table.columns.len() {
                        return Ok(true);
                    }
                    self.child = 0;
                }
                _ => unreachable!(),
            }
            self.index += 1;
            return Ok(true);
        }
    }

    fn write_sheet(&mut self, w: &mut Writer, sheet: &Sheet) -> SnapshotResult<bool> {
        loop {
            let length = match self.sheet_phase {
                SHEET => 1,
                HYPERLINK => sheet.hyperlinks.len(),
                MERGE => sheet.merges.len(),
                COL_WIDTH => sheet.col_widths.len(),
                ROW_HEIGHT => sheet.row_heights.len(),
                HIDDEN_COL_WIDTH => sheet.hidden_col_widths.len(),
                HIDDEN_ROW_HEIGHT => sheet.hidden_row_heights.len(),
                COL_STYLE => sheet.col_styles.len(),
                CHART => sheet.charts.len(),
                ARRAY => exact_len(sheet.array_formulas())?,
                ROW_STYLE => sheet.row_styles.len(),
                _ => return Ok(false),
            };
            if self.index == length {
                self.sheet_phase = match self.sheet_phase {
                    CHART => ARRAY,
                    ARRAY => ROW_STYLE,
                    ROW_STYLE => HIDDEN_COL_WIDTH,
                    phase => phase + 1,
                };
                self.index = 0;
                self.map_key = None;
                self.array_key = None;
                continue;
            }
            w.u8(if self.sheet_phase == CHART && self.child != 0 {
                CHART_REF
            } else if self.sheet_phase == CHART && sheet.charts[self.index].raw_xml.is_some() {
                CHART_XML
            } else if self.sheet_phase == SHEET && sheet.format.hide_gridlines {
                GRIDLESS_SHEET
            } else if self.sheet_phase == SHEET && sized(&sheet.format) {
                SIZED_SHEET
            } else if self.sheet_phase == SHEET
                && (!sheet.hidden_col_widths.is_empty() || !sheet.hidden_row_heights.is_empty())
            {
                HIDDEN_SHEET
            } else if self.sheet_phase == SHEET && !sheet.row_styles.is_empty() {
                STYLED_SHEET
            } else {
                self.sheet_phase
            });
            match self.sheet_phase {
                SHEET => {
                    w.str(&sheet.name);
                    w.option(sheet.freeze_pane.as_ref(), write_pane);
                    write_format(w, &sheet.format);
                    let sized = sheet.format.hide_gridlines || sized(&sheet.format);
                    if sized {
                        w.option(sheet.format.default_col_width, Writer::f64);
                        w.option(sheet.format.base_col_width, Writer::var_u32);
                    }
                    let counts = sheet_counts(sheet)?;
                    let count = if sized
                        || !sheet.hidden_col_widths.is_empty()
                        || !sheet.hidden_row_heights.is_empty()
                    {
                        11
                    } else if sheet.row_styles.is_empty() {
                        8
                    } else {
                        9
                    };
                    for value in &counts[..count] {
                        w.var_usize(*value);
                    }
                }
                HYPERLINK => write_hyperlink(w, &sheet.hyperlinks[self.index]),
                MERGE => write_range(w, &sheet.merges[self.index]),
                COL_WIDTH | ROW_HEIGHT | HIDDEN_COL_WIDTH | HIDDEN_ROW_HEIGHT => {
                    let map = match self.sheet_phase {
                        COL_WIDTH => &sheet.col_widths,
                        ROW_HEIGHT => &sheet.row_heights,
                        HIDDEN_COL_WIDTH => &sheet.hidden_col_widths,
                        _ => &sheet.hidden_row_heights,
                    };
                    let lower = self.map_key.map_or(Unbounded, Excluded);
                    let (&key, &value) = map
                        .range((lower, Unbounded))
                        .next()
                        .ok_or_else(|| SnapshotError::new("snapshot dimension cursor is stale"))?;
                    w.var_u32(key);
                    w.f64(value);
                    self.map_key = Some(key);
                }
                COL_STYLE => {
                    let ColStyle { first, last, xf } = &sheet.col_styles[self.index];
                    w.var_u32(*first);
                    w.var_u32(*last);
                    w.var_u32(*xf);
                }
                ROW_STYLE => {
                    let lower = self.map_key.map_or(Unbounded, Excluded);
                    let (&row, &xf) = sheet
                        .row_styles
                        .range((lower, Unbounded))
                        .next()
                        .ok_or_else(|| SnapshotError::new("snapshot row style cursor is stale"))?;
                    w.var_u32(row);
                    w.var_u32(xf);
                    self.map_key = Some(row);
                }
                CHART => {
                    let chart = &sheet.charts[self.index];
                    if self.child == 0 {
                        write_chart(w, chart);
                    } else {
                        write_chart_ref(w, &chart.refs[self.child - 1]);
                    }
                    self.child += 1;
                    if self.child <= chart.refs.len() {
                        return Ok(true);
                    }
                    self.child = 0;
                }
                ARRAY => {
                    let (at, range) = sheet
                        .array_formulas_after(self.array_key)
                        .inspect(|_| {
                            #[cfg(any())]
                            ANCHOR_VISITS.set(ANCHOR_VISITS.get() + 1);
                        })
                        .next()
                        .ok_or_else(|| SnapshotError::new("snapshot array cursor is stale"))?;
                    write_ref(w, &at);
                    write_range(w, &range);
                    self.array_key = Some((at.row, at.col));
                }
                _ => unreachable!(),
            }
            self.index += 1;
            return Ok(true);
        }
    }
}

pub(crate) struct ModelSnapshotBuilder {
    model: Workbook,
    full_precision: Option<bool>,
    conditional_formats: std::vec::IntoIter<Vec<crate::xlsx_model::ConditionalFormatting>>,
    auto_filters: std::vec::IntoIter<Option<crate::xlsx_model::AutoFilter>>,
    ordinal: u64,
    started: bool,
    failed: bool,
    remaining_records: usize,
    remaining_cells: usize,
    declared_cells: usize,
    expected_sheets: usize,
    runs: VecDeque<(u8, usize)>,
    sheet_cells: LinkedList<(usize, usize)>,
    cell_cursor: CellCursor,
    theme_index: usize,
    array_key: Option<(u32, u32)>,
    growth: Growth<Workbook>,
    offset: usize,
    cell_chunk_remaining: usize,
    decode: crate::xlsx::authority::snapshot::BaseDecode,
}

impl ModelSnapshotBuilder {
    pub(crate) fn full_precision_setting(&self) -> Option<bool> {
        self.full_precision
    }

    pub(crate) fn iterate_setting(&self) -> Option<bool> {
        self.model.iterate.then_some(true)
    }

    pub(crate) fn new() -> Self {
        Self {
            model: Workbook::default(),
            full_precision: None,
            conditional_formats: Vec::new().into_iter(),
            auto_filters: Vec::new().into_iter(),
            ordinal: 0,
            started: false,
            failed: false,
            remaining_records: 0,
            remaining_cells: 0,
            declared_cells: 0,
            expected_sheets: 0,
            runs: VecDeque::new(),
            sheet_cells: LinkedList::new(),
            cell_cursor: CellCursor::default(),
            theme_index: 0,
            array_key: None,
            growth: Growth::default(),
            offset: 0,
            cell_chunk_remaining: 0,
            decode: crate::xlsx::authority::snapshot::BaseDecode::default(),
        }
    }

    pub(crate) fn advance_bounded(
        &mut self,
        chunk: &[u8],
        budget: SnapshotBudget,
    ) -> SnapshotResult<SnapshotProgress> {
        if self.failed {
            return Err(SnapshotError::new("snapshot model builder has failed"));
        }
        let result = self.advance_inner(chunk, budget);
        self.failed |= result.as_ref().err().is_some_and(|failure| {
            (!budget.is_partial() || !failure.is_budget_refusal())
                && failure.to_string() != "snapshot decoding exceeds advance byte budget"
        });
        result
    }

    fn advance_inner(
        &mut self,
        chunk: &[u8],
        budget: SnapshotBudget,
    ) -> SnapshotResult<SnapshotProgress> {
        let (kind, ordinal, payload) = unframe(chunk)?;
        if ordinal != self.ordinal || payload.is_empty() {
            return Err(SnapshotError::new(
                "snapshot model chunk is missing or reordered",
            ));
        }
        let decoding = self.decode.is_pending_for((ordinal, self.offset))?;
        if kind == ChunkKind::Cells {
            return self.advance_cells(chunk, payload, budget);
        }
        if kind != ChunkKind::Model {
            return Err(SnapshotError::new("wrong snapshot model chunk kind"));
        }
        let packed = packed_record(chunk, self.offset)?;
        let record = packed.unwrap_or(&payload[self.offset..]);
        let framing = if self.offset == 0 {
            chunk.len() - payload.len()
        } else {
            0
        };
        let extent = if packed.is_some() {
            record.len() + framing
        } else {
            chunk.len() - self.offset
        };
        let mut r = Reader::new(record);
        let raw = r.u8()?;
        let tag = run_tag(raw);
        if self.started {
            if self.runs.front().map(|&(expected, _)| expected) != Some(run_tag(tag))
                || self.remaining_records == 0
            {
                return Err(SnapshotError::new(
                    "snapshot metadata records are reordered",
                ));
            }
            if (packed.is_some() || budget.is_partial()) && extent > budget.max_bytes() {
                return Err(SnapshotError::new(
                    "snapshot model exceeds advance byte budget",
                ));
            }
            if decoding
                || matches!(
                    raw,
                    CONDITIONAL_FORMATS | CONDITIONAL_FORMATS_V2 | AUTO_FILTERS
                )
                || extent > budget.max_bytes()
            {
                self.preflight_large_record(raw, budget)?;
            }
            if !self.advance_capacity(tag, budget)? {
                return Ok(SnapshotProgress::pending());
            }
            if decoding
                || matches!(
                    raw,
                    CONDITIONAL_FORMATS | CONDITIONAL_FORMATS_V2 | AUTO_FILTERS
                )
                || extent > budget.max_bytes()
            {
                let Some(consumed) = self.read_large_record(raw, r.rest(), budget)? else {
                    return Ok(SnapshotProgress::pending());
                };
                self.offset += 1 + consumed;
                if self.offset == payload.len() {
                    self.offset = 0;
                    self.ordinal += 1;
                    return Ok(SnapshotProgress::ready());
                }
                return Ok(SnapshotProgress::pending());
            }
            self.read_record(raw, &mut r)?;
        } else {
            if extent > budget.max_bytes() {
                return Err(SnapshotError::new(
                    "snapshot model exceeds advance byte budget",
                ));
            }
            if tag != HEADER {
                return Err(SnapshotError::new("snapshot model header is missing"));
            }
            self.read_header(
                &mut r,
                matches!(raw, CONDITIONAL_HEADER | AUTO_FILTER_HEADER),
                raw == AUTO_FILTER_HEADER,
            )?;
        }
        let consumed = record.len() - r.clone().rest().len();
        if packed.is_some() {
            r.finish()?;
        }
        self.offset += consumed;
        super::step::record(1, consumed + framing);
        if self.offset == payload.len() {
            self.offset = 0;
            self.ordinal += 1;
            Ok(SnapshotProgress::ready())
        } else {
            Ok(SnapshotProgress::pending())
        }
    }

    fn preflight_large_record(&self, tag: u8, budget: SnapshotBudget) -> SnapshotResult<()> {
        use crate::xlsx::authority::snapshot::{LegacyXf, preflight_record};
        macro_rules! preflight {
            ($ty:ty) => {
                preflight_record::<$ty>(&self.decode, (self.ordinal, self.offset), budget)
            };
        }
        match tag {
            NAME => preflight!(DefinedName),
            STRING | THEME | INDEXED | TABLE_COLUMN => preflight!(String),
            FONT => preflight!(Font),
            FILL => preflight!(Released<Fill>),
            FILL_V2 => preflight!(Fill),
            BORDER => preflight!(Released<Border>),
            BORDER_V2 => preflight!(Border),
            XF => preflight!(LegacyXf),
            XF_V2 => preflight!(Xf),
            NUM_FMT => preflight!((u16, String)),
            HYPERLINK => preflight!(Hyperlink),
            CHART_REF => preflight!(ChartRef),
            CONDITIONAL_FORMATS => preflight!(LegacyConditionalFormatSnapshot),
            CONDITIONAL_FORMATS_V2 => preflight!(ConditionalFormatSnapshot),
            AUTO_FILTERS => preflight!(Vec<Option<crate::xlsx_model::AutoFilter>>),
            TABLE => preflight!((
                String,
                (SheetId, (crate::xlsx_model::CellRange, (u32, (u32, usize))))
            )),
            STYLED_TABLE => preflight!(StyledTableRecord),
            CHART => preflight!((String, (String, (usize, (ChartAnchor, usize))))),
            CHART_XML => preflight!((String, (String, (usize, (ChartAnchor, (usize, String)))))),
            _ => Err(SnapshotError::new(
                "snapshot model exceeds advance byte budget",
            )),
        }
    }

    fn read_large_record(
        &mut self,
        tag: u8,
        payload: &[u8],
        budget: SnapshotBudget,
    ) -> SnapshotResult<Option<usize>> {
        use crate::xlsx::authority::snapshot::{LegacyXf, decode_record};
        macro_rules! decoded {
            ($ty:ty) => {
                match decode_record::<$ty>(
                    &mut self.decode,
                    (self.ordinal, self.offset),
                    payload,
                    budget,
                )? {
                    Some(value) => value,
                    None => return Ok(None),
                }
            };
        }
        let consumed = match tag {
            AUTO_FILTERS => {
                let (value, end) = decoded!(Vec<Option<crate::xlsx_model::AutoFilter>>);
                self.adopt_auto_filters(value)?;
                end
            }
            CONDITIONAL_FORMATS => {
                let (value, end) = decoded!(LegacyConditionalFormatSnapshot);
                self.adopt_conditional_formats(released_conditional_formats(value))?;
                end
            }
            CONDITIONAL_FORMATS_V2 => {
                let (value, end) = decoded!(ConditionalFormatSnapshot);
                self.adopt_conditional_formats(value)?;
                end
            }
            NAME => {
                let (value, end) = decoded!(DefinedName);
                self.model.defined_names.push(value);
                end
            }
            STRING => {
                let (value, end) = decoded!(String);
                self.model.shared_strings.push(value);
                end
            }
            FONT => {
                let (value, end) = decoded!(Font);
                self.model.styles.fonts.push(value);
                end
            }
            FILL => {
                let (Released(value), end) = decoded!(Released<Fill>);
                self.model.styles.fills.push(value);
                end
            }
            FILL_V2 => {
                let (value, end) = decoded!(Fill);
                self.model.styles.fills.push(value);
                end
            }
            BORDER => {
                let (Released(value), end) = decoded!(Released<Border>);
                self.model.styles.borders.push(value);
                end
            }
            BORDER_V2 => {
                let (value, end) = decoded!(Border);
                self.model.styles.borders.push(value);
                end
            }
            XF => {
                let (value, end) = decoded!(LegacyXf);
                self.model.styles.push_released_xf(value.into());
                end
            }
            XF_V2 => {
                let (value, end) = decoded!(Xf);
                self.model.styles.cell_xfs.push(value);
                end
            }
            NUM_FMT => {
                let (value, end) = decoded!((u16, String));
                self.model.styles.num_fmts.push(value);
                end
            }
            THEME => {
                let (value, end) = decoded!(String);
                self.model.styles.theme.colors[self.theme_index] = value;
                self.theme_index += 1;
                end
            }
            INDEXED => {
                let (value, end) = decoded!(String);
                self.model.styles.indexed_colors.push(value);
                end
            }
            TABLE_COLUMN => {
                let (value, end) = decoded!(String);
                self.model
                    .tables
                    .last_mut()
                    .ok_or_else(|| SnapshotError::new("snapshot table column has no table"))?
                    .columns
                    .push(value);
                end
            }
            HYPERLINK => {
                let (value, end) = decoded!(Hyperlink);
                self.model
                    .sheets
                    .last_mut()
                    .ok_or_else(|| SnapshotError::new("snapshot sheet metadata has no sheet"))?
                    .hyperlinks
                    .push(value);
                end
            }
            CHART_REF => {
                let (value, end) = decoded!(ChartRef);
                self.model
                    .sheets
                    .last_mut()
                    .and_then(|sheet| sheet.charts.last_mut())
                    .ok_or_else(|| SnapshotError::new("snapshot chart reference has no chart"))?
                    .refs
                    .push(value);
                end
            }
            TABLE | STYLED_TABLE => {
                let ((name, (sheet, (range, (header_rows, (totals_rows, columns))))), style, end) =
                    if tag == STYLED_TABLE {
                        let ((table, style), end) = decoded!(StyledTableRecord);
                        (table, style, end)
                    } else {
                        let (table, end) = decoded!((
                            String,
                            (SheetId, (crate::xlsx_model::CellRange, (u32, (u32, usize))))
                        ));
                        (table, Vec::new(), end)
                    };
                self.model.tables.push(Table {
                    name,
                    sheet,
                    range,
                    header_rows,
                    totals_rows,
                    columns: Vec::new(),
                    style,
                });
                if columns != 0 {
                    self.runs.push_front((TABLE_COLUMN, columns));
                }
                end
            }
            CHART | CHART_XML => {
                let ((part, (drawing, (anchor_index, (anchor, refs)))), raw_xml, end) = if tag
                    == CHART_XML
                {
                    let ((part, (drawing, (anchor_index, (anchor, (refs, xml))))), end) =
                        decoded!((String, (String, (usize, (ChartAnchor, (usize, String))))));
                    (
                        (part, (drawing, (anchor_index, (anchor, refs)))),
                        Some(chart_xml(xml)?),
                        end,
                    )
                } else {
                    let (value, end) = decoded!((String, (String, (usize, (ChartAnchor, usize)))));
                    (value, None, end)
                };
                self.model
                    .sheets
                    .last_mut()
                    .ok_or_else(|| SnapshotError::new("snapshot sheet metadata has no sheet"))?
                    .charts
                    .push(SheetChart {
                        raw_xml,
                        part,
                        drawing,
                        anchor_index,
                        anchor,
                        refs: Vec::new(),
                    });
                if refs != 0 {
                    self.runs.push_front((CHART_REF, refs));
                }
                end
            }
            _ => {
                return Err(SnapshotError::new(
                    "snapshot model exceeds advance byte budget",
                ));
            }
        };
        let index = if matches!(tag, TABLE | STYLED_TABLE | CHART | CHART_XML) {
            usize::from(
                self.runs
                    .front()
                    .is_some_and(|&(next, _)| next != run_tag(tag)),
            )
        } else {
            0
        };
        let (_, remaining) = self
            .runs
            .get_mut(index)
            .ok_or_else(|| SnapshotError::new("extra snapshot metadata record"))?;
        *remaining -= 1;
        if *remaining == 0 {
            self.runs.remove(index);
        }
        self.remaining_records -= 1;
        self.validate_counts()?;
        if self.remaining_records == 0 {
            self.validate_metadata_complete()?;
        } else if self.runs.is_empty() {
            return Err(SnapshotError::new(
                "snapshot model has excess metadata count",
            ));
        }
        Ok(Some(consumed))
    }

    fn validate_metadata_complete(&self) -> SnapshotResult<()> {
        if !self.runs.is_empty()
            || self.model.sheets.len() != self.expected_sheets
            || self.declared_cells != self.remaining_cells
        {
            return Err(SnapshotError::new("snapshot model counts do not match"));
        }
        Ok(())
    }

    fn advance_capacity(&mut self, tag: u8, budget: SnapshotBudget) -> SnapshotResult<bool> {
        let g = &mut self.growth;
        let m = &mut self.model;
        match tag {
            NAME => g.ensure(m, |m| Ok(&mut m.defined_names), budget),
            STRING => g.ensure(m, |m| Ok(&mut m.shared_strings), budget),
            FONT => g.ensure(m, |m| Ok(&mut m.styles.fonts), budget),
            FILL | FILL_V2 => g.ensure(m, |m| Ok(&mut m.styles.fills), budget),
            BORDER | BORDER_V2 => g.ensure(m, |m| Ok(&mut m.styles.borders), budget),
            XF => g.ensure(m, |m| Ok(&mut m.styles.cell_xfs), budget),
            NUM_FMT => g.ensure(m, |m| Ok(&mut m.styles.num_fmts), budget),
            INDEXED => g.ensure(m, |m| Ok(&mut m.styles.indexed_colors), budget),
            TABLE => g.ensure(m, |m| Ok(&mut m.tables), budget),
            TABLE_COLUMN => g.ensure(m, |m| Ok(&mut m.tables.last_mut().unwrap().columns), budget),
            SHEET | STYLED_SHEET | HIDDEN_SHEET | SIZED_SHEET | GRIDLESS_SHEET => {
                g.ensure(m, |m| Ok(&mut m.sheets), budget)
            }
            HYPERLINK => g.ensure(
                m,
                |m| Ok(&mut m.sheets.last_mut().unwrap().hyperlinks),
                budget,
            ),
            MERGE => g.ensure(m, |m| Ok(&mut m.sheets.last_mut().unwrap().merges), budget),
            COL_STYLE => g.ensure(
                m,
                |m| Ok(&mut m.sheets.last_mut().unwrap().col_styles),
                budget,
            ),
            CHART => g.ensure(m, |m| Ok(&mut m.sheets.last_mut().unwrap().charts), budget),
            CHART_REF => g.ensure(
                m,
                |m| Ok(&mut m.sheets.last_mut().unwrap().charts.last_mut().unwrap().refs),
                budget,
            ),
            _ => Ok(true),
        }
    }

    fn read_header(
        &mut self,
        r: &mut Reader<'_>,
        conditional: bool,
        auto_filters: bool,
    ) -> SnapshotResult<()> {
        let CalculationSettings(date, precision, iterate) = CalculationSettings::read(r)?;
        self.model.date_system = date;
        self.model.full_precision = precision.unwrap_or(true);
        self.model.iterate = iterate;
        self.full_precision = precision;
        self.remaining_records = r
            .var_usize()?
            .checked_sub(1)
            .ok_or_else(|| SnapshotError::new("snapshot metadata count is zero"))?;
        self.remaining_cells = r.var_usize()?;
        let mut counts = [0; 10];
        for count in &mut counts {
            *count = r.var_usize()?;
        }
        self.expected_sheets = counts[9];
        if auto_filters {
            self.runs.push_back((AUTO_FILTERS, 1));
        }
        if conditional {
            self.runs.push_back((CONDITIONAL_FORMATS, 1));
        }
        for (tag, count) in [
            (NAME, counts[0]),
            (STRING, counts[1]),
            (FONT, counts[2]),
            (FILL, counts[3]),
            (BORDER, counts[4]),
            (XF, counts[5]),
            (NUM_FMT, counts[6]),
            (THEME, 12),
            (INDEXED, counts[7]),
            (TABLE, counts[8]),
            (SHEET, counts[9]),
        ] {
            if count != 0 {
                self.runs.push_back((tag, count));
            }
        }
        self.validate_counts()?;
        self.started = true;
        Ok(())
    }

    fn adopt_auto_filters(
        &mut self,
        filters: Vec<Option<crate::xlsx_model::AutoFilter>>,
    ) -> SnapshotResult<()> {
        if filters.len() != self.expected_sheets {
            return Err(SnapshotError::new(
                "snapshot auto filter sheet count differs",
            ));
        }
        self.auto_filters = filters.into_iter();
        Ok(())
    }

    fn adopt_conditional_formats(
        &mut self,
        (dxfs, formats): ConditionalFormatSnapshot,
    ) -> SnapshotResult<()> {
        if formats.len() != self.expected_sheets {
            return Err(SnapshotError::new(
                "snapshot conditional format sheet count differs",
            ));
        }
        self.model.styles.dxfs = dxfs;
        self.conditional_formats = formats.into_iter();
        Ok(())
    }

    fn read_record(&mut self, raw: u8, r: &mut Reader<'_>) -> SnapshotResult<()> {
        let tag = run_tag(raw);
        let Some((expected, remaining)) = self.runs.front_mut() else {
            return Err(SnapshotError::new("extra snapshot metadata record"));
        };
        if run_tag(tag) != *expected || self.remaining_records == 0 {
            return Err(SnapshotError::new(
                "snapshot metadata records are reordered",
            ));
        }
        *remaining -= 1;
        if *remaining == 0 {
            self.runs.pop_front();
        }
        self.remaining_records -= 1;
        match raw {
            AUTO_FILTERS => self.adopt_auto_filters(Codec::read(r)?)?,
            CONDITIONAL_FORMATS => self.adopt_conditional_formats(released_conditional_formats(
                LegacyConditionalFormatSnapshot::read(r)?,
            ))?,
            CONDITIONAL_FORMATS_V2 => self.adopt_conditional_formats(Codec::read(r)?)?,
            NAME => self.model.defined_names.push(read_name(r)?),
            STRING => self.model.shared_strings.push(r.str()?.to_owned()),
            FONT => self.model.styles.fonts.push(read_font(r)?),
            FILL => self.model.styles.fills.push(released(read_fill(r)?)?),
            FILL_V2 => self.model.styles.fills.push(read_fill(r)?),
            BORDER => self.model.styles.borders.push(released(read_border(r)?)?),
            BORDER_V2 => self.model.styles.borders.push(read_border(r)?),
            XF => self.model.styles.push_released_xf(read_released_xf(r)?),
            XF_V2 => self.model.styles.cell_xfs.push(read_xf(r)?),
            NUM_FMT => self
                .model
                .styles
                .num_fmts
                .push((read_u16(r)?, r.str()?.to_owned())),
            THEME => {
                self.model.styles.theme.colors[self.theme_index] = r.str()?.to_owned();
                self.theme_index += 1;
            }
            INDEXED => self.model.styles.indexed_colors.push(r.str()?.to_owned()),
            TABLE | STYLED_TABLE => {
                let (mut table, columns) = read_table(r)?;
                if raw == STYLED_TABLE {
                    table.style = Codec::read(r)?;
                }
                self.model.tables.push(table);
                if columns != 0 {
                    self.runs.push_front((TABLE_COLUMN, columns));
                }
            }
            TABLE_COLUMN => self
                .model
                .tables
                .last_mut()
                .ok_or_else(|| SnapshotError::new("snapshot table column has no table"))?
                .columns
                .push(r.str()?.to_owned()),
            SHEET | STYLED_SHEET | HIDDEN_SHEET | SIZED_SHEET | GRIDLESS_SHEET => {
                self.read_sheet(r, raw)?
            }
            CHART_XML => self.read_sheet_record(raw, r)?,
            _ => self.read_sheet_record(tag, r)?,
        }
        self.validate_counts()?;
        if self.remaining_records == 0 {
            if !self.runs.is_empty()
                || self.model.sheets.len() != self.expected_sheets
                || self.declared_cells != self.remaining_cells
            {
                return Err(SnapshotError::new("snapshot model counts do not match"));
            }
        } else if self.runs.is_empty() {
            return Err(SnapshotError::new(
                "snapshot model has excess metadata count",
            ));
        }
        Ok(())
    }

    fn read_sheet(&mut self, r: &mut Reader<'_>, tag: u8) -> SnapshotResult<()> {
        let mut sheet = Sheet::new(r.str()?);
        sheet.conditional_formats = self.conditional_formats.next().unwrap_or_default();
        sheet.auto_filter = self.auto_filters.next().unwrap_or_default();
        sheet.freeze_pane = r.option(read_pane)?;
        sheet.format = read_format(r)?;
        sheet.format.hide_gridlines = tag == GRIDLESS_SHEET;
        if matches!(tag, SIZED_SHEET | GRIDLESS_SHEET) {
            sheet.format.default_col_width = r.option(Reader::f64)?;
            sheet.format.base_col_width = r.option(Reader::var_u32)?;
        }
        let mut counts = [0; 11];
        let count = match tag {
            HIDDEN_SHEET | SIZED_SHEET | GRIDLESS_SHEET => 11,
            STYLED_SHEET => 9,
            _ => 8,
        };
        for count in &mut counts[..count] {
            *count = r.var_usize()?;
        }
        add_count(&mut self.declared_cells, counts[7])?;
        if self.declared_cells > self.remaining_cells {
            return Err(SnapshotError::new(
                "snapshot model cell counts do not match",
            ));
        }
        if counts[7] != 0 {
            self.sheet_cells
                .push_back((self.model.sheets.len(), counts[7]));
        }
        self.model.sheets.push(sheet);
        self.array_key = None;
        for (tag, count) in [
            (HIDDEN_ROW_HEIGHT, counts[10]),
            (HIDDEN_COL_WIDTH, counts[9]),
            (ROW_STYLE, counts[8]),
            (ARRAY, counts[6]),
            (CHART, counts[5]),
            (COL_STYLE, counts[4]),
            (ROW_HEIGHT, counts[3]),
            (COL_WIDTH, counts[2]),
            (MERGE, counts[1]),
            (HYPERLINK, counts[0]),
        ] {
            if count != 0 {
                self.runs.push_front((tag, count));
            }
        }
        Ok(())
    }

    fn read_sheet_record(&mut self, tag: u8, r: &mut Reader<'_>) -> SnapshotResult<()> {
        let sheet = self
            .model
            .sheets
            .last_mut()
            .ok_or_else(|| SnapshotError::new("snapshot sheet metadata has no sheet"))?;
        match tag {
            HYPERLINK => sheet.hyperlinks.push(read_hyperlink(r)?),
            MERGE => sheet.merges.push(read_range(r)?),
            COL_WIDTH | ROW_HEIGHT | HIDDEN_COL_WIDTH | HIDDEN_ROW_HEIGHT => {
                let key = r.var_u32()?;
                let value = r.f64()?;
                let map = match tag {
                    COL_WIDTH => &mut sheet.col_widths,
                    ROW_HEIGHT => &mut sheet.row_heights,
                    HIDDEN_COL_WIDTH => &mut sheet.hidden_col_widths,
                    _ => &mut sheet.hidden_row_heights,
                };
                if map
                    .last_key_value()
                    .is_some_and(|(&previous, _)| key <= previous)
                {
                    return Err(SnapshotError::new("snapshot dimensions are reordered"));
                }
                map.insert(key, value);
            }
            COL_STYLE => sheet.col_styles.push(ColStyle {
                first: r.var_u32()?,
                last: r.var_u32()?,
                xf: r.var_u32()?,
            }),
            ROW_STYLE => {
                let row = r.var_u32()?;
                let xf = r.var_u32()?;
                if row >= crate::xlsx_model::MAX_ROWS
                    || sheet.row_styles.len() >= crate::xlsx_parse::MAX_ROW_STYLES
                    || sheet
                        .row_styles
                        .last_key_value()
                        .is_some_and(|(&last, _)| row <= last)
                {
                    return Err(SnapshotError::new(
                        "snapshot row styles are out of range or reordered",
                    ));
                }
                sheet.row_styles.insert(row, xf);
            }
            CHART | CHART_XML => {
                let (chart, refs) = read_chart(r, tag == CHART_XML)?;
                sheet.charts.push(chart);
                if refs != 0 {
                    self.runs.push_front((CHART_REF, refs));
                }
            }
            CHART_REF => sheet
                .charts
                .last_mut()
                .ok_or_else(|| SnapshotError::new("snapshot chart reference has no chart"))?
                .refs
                .push(read_chart_ref(r)?),
            ARRAY => {
                let at = read_ref(r)?;
                if at.abs_row || at.abs_col {
                    return Err(SnapshotError::new("snapshot array key has absolute flags"));
                }
                let key = (at.row, at.col);
                if self.array_key.is_some_and(|previous| key <= previous) {
                    return Err(SnapshotError::new("snapshot array keys are reordered"));
                }
                sheet.set_array_formula(at, read_range(r)?);
                self.array_key = Some(key);
            }
            _ => return Err(SnapshotError::new("invalid snapshot metadata tag")),
        }
        Ok(())
    }

    fn validate_counts(&self) -> SnapshotResult<()> {
        let mut minimum = 0;
        for &(_, count) in &self.runs {
            add_count(&mut minimum, count)?;
        }
        if minimum > self.remaining_records {
            return Err(SnapshotError::new("snapshot model counts do not match"));
        }
        Ok(())
    }

    pub(crate) fn validate_complete(&self) -> SnapshotResult<()> {
        if !self.started
            || self.remaining_records != 0
            || self.remaining_cells != 0
            || !self.runs.is_empty()
            || !self.sheet_cells.is_empty()
            || self.cell_chunk_remaining != 0
            || self.offset != 0
            || self.growth.is_pending()
        {
            return Err(SnapshotError::new("snapshot model is incomplete"));
        }
        Ok(())
    }

    fn advance_cells(
        &mut self,
        chunk: &[u8],
        payload: &[u8],
        budget: SnapshotBudget,
    ) -> SnapshotResult<SnapshotProgress> {
        let packed = packed_record(chunk, self.offset)?;
        let record = packed.unwrap_or(&payload[self.offset..]);
        let framing = if self.offset == 0 {
            chunk.len() - payload.len()
        } else {
            0
        };
        let extent = if packed.is_some() {
            record.len() + framing
        } else {
            chunk.len()
        };
        if extent > budget.max_bytes() {
            return Err(SnapshotError::new(
                "snapshot model exceeds advance byte budget",
            ));
        }
        if !self.started || self.remaining_records != 0 || !self.runs.is_empty() {
            return Err(SnapshotError::new(
                "snapshot cells precede complete metadata",
            ));
        }
        let mut r = Reader::new(record);
        if self.offset == 0 {
            self.cell_chunk_remaining = self.start_cells(&mut r)?;
        }
        self.read_cell_record(&mut r)?;
        self.cell_chunk_remaining -= 1;
        let consumed = record.len() - r.clone().rest().len();
        if packed.is_some() {
            r.finish()?;
        }
        self.offset += consumed;
        super::step::record(1, consumed + framing);
        if self.cell_chunk_remaining == 0 {
            if self.offset != payload.len() {
                return Err(SnapshotError::new("snapshot payload has trailing bytes"));
            }
            self.offset = 0;
            self.ordinal += 1;
            Ok(SnapshotProgress::ready())
        } else if self.offset == payload.len() {
            Err(SnapshotError::new("snapshot payload is truncated"))
        } else {
            Ok(SnapshotProgress::pending())
        }
    }

    fn start_cells(&mut self, r: &mut Reader<'_>) -> SnapshotResult<usize> {
        let sheet_index = r.var_usize()?;
        let base = (r.var_u32()?, r.var_u32()?);
        let count = r.var_usize()?;
        let Some(&(expected_sheet, remaining)) = self.sheet_cells.front() else {
            return Err(SnapshotError::new("extra snapshot cell block"));
        };
        if sheet_index != expected_sheet || count == 0 || count > remaining {
            return Err(SnapshotError::new(
                "snapshot cell block is missing or reordered",
            ));
        }
        if sheet_index != self.cell_cursor.sheet {
            self.cell_cursor.sheet = sheet_index;
            self.cell_cursor.after = None;
        }
        if base != self.cell_cursor.after.unwrap_or((0, 0)) {
            return Err(SnapshotError::new(
                "snapshot cell block is missing or reordered",
            ));
        }
        Ok(count)
    }

    fn read_cell_record(&mut self, r: &mut Reader<'_>) -> SnapshotResult<()> {
        let sheet = self
            .model
            .sheets
            .get_mut(self.cell_cursor.sheet)
            .ok_or_else(|| SnapshotError::new("snapshot cell sheet is missing"))?;
        let row_delta = r.var_u32()?;
        let col_delta = r.var_u32()?;
        let previous = self.cell_cursor.after.unwrap_or((0, 0));
        let row = previous
            .0
            .checked_add(row_delta)
            .ok_or_else(|| SnapshotError::new("snapshot cell row overflows u32"))?;
        let col = if row_delta == 0 {
            previous
                .1
                .checked_add(col_delta)
                .ok_or_else(|| SnapshotError::new("snapshot cell column overflows u32"))?
        } else {
            col_delta
        };
        let key = (row, col);
        if self.cell_cursor.after.is_some_and(|after| key <= after) {
            return Err(SnapshotError::new("snapshot cells are reordered"));
        }
        let at = CellRef::new(row, col);
        let cell = read_cell(r)?;
        if cell == Cell::default() {
            sheet.set_cell(
                at,
                Cell {
                    value: crate::xlsx_model::CellValue::Empty,
                    formula: None,
                    style: Some(0),
                },
            );
            *sheet
                .cell_mut(at)
                .ok_or_else(|| SnapshotError::new("snapshot cell was not inserted"))? = cell;
        } else {
            sheet.set_cell(at, cell);
        }
        self.cell_cursor.after = Some(key);
        let remaining = &mut self
            .sheet_cells
            .front_mut()
            .ok_or_else(|| SnapshotError::new("snapshot cell sheet is missing"))?
            .1;
        *remaining -= 1;
        if *remaining == 0 {
            self.sheet_cells.pop_front();
        }
        self.remaining_cells -= 1;
        Ok(())
    }

    pub(crate) fn finish(self) -> SnapshotResult<Workbook> {
        if self.offset != 0 || self.cell_chunk_remaining != 0 || self.growth.is_pending() {
            return Err(SnapshotError::new("snapshot model storage is incomplete"));
        }
        if self.failed
            || !self.started
            || self.remaining_records != 0
            || self.remaining_cells != 0
            || !self.runs.is_empty()
            || !self.sheet_cells.is_empty()
        {
            return Err(SnapshotError::new("snapshot model is incomplete"));
        }
        Ok(self.model)
    }
}

fn read_u16(r: &mut Reader<'_>) -> SnapshotResult<u16> {
    u16::try_from(r.var_u32()?).map_err(|_| SnapshotError::new("snapshot integer overflows u16"))
}

fn read_i32(r: &mut Reader<'_>) -> SnapshotResult<i32> {
    i32::try_from(r.var_i64()?).map_err(|_| SnapshotError::new("snapshot integer overflows i32"))
}

fn write_name(w: &mut Writer, value: &DefinedName) {
    let DefinedName {
        name,
        formula,
        local_sheet,
        hidden,
    } = value;
    w.str(name);
    w.str(formula);
    w.option(*local_sheet, |w, sheet| {
        let SheetId(index) = sheet;
        w.var_u32(index);
    });
    w.bool(*hidden);
}

fn read_name(r: &mut Reader<'_>) -> SnapshotResult<DefinedName> {
    Ok(DefinedName {
        name: r.str()?.to_owned(),
        formula: r.str()?.to_owned(),
        local_sheet: r.option(|r| Ok(SheetId(r.var_u32()?)))?,
        hidden: r.bool()?,
    })
}

fn write_table(w: &mut Writer, value: &Table) {
    let Table {
        name,
        sheet,
        range,
        header_rows,
        totals_rows,
        columns,
        style: _,
    } = value;
    let SheetId(index) = sheet;
    w.str(name);
    w.var_u32(*index);
    write_range(w, range);
    w.var_u32(*header_rows);
    w.var_u32(*totals_rows);
    w.var_usize(columns.len());
}

fn read_table(r: &mut Reader<'_>) -> SnapshotResult<(Table, usize)> {
    let table = Table {
        name: r.str()?.to_owned(),
        sheet: SheetId(r.var_u32()?),
        range: read_range(r)?,
        header_rows: r.var_u32()?,
        totals_rows: r.var_u32()?,
        columns: Vec::new(),
        style: Vec::new(),
    };
    Ok((table, r.var_usize()?))
}

fn write_pane(w: &mut Writer, value: &FreezePane) {
    let FreezePane {
        rows,
        cols,
        top_left,
    } = value;
    w.var_u32(*rows);
    w.var_u32(*cols);
    write_ref(w, top_left);
}

fn read_pane(r: &mut Reader<'_>) -> SnapshotResult<FreezePane> {
    Ok(FreezePane {
        rows: r.var_u32()?,
        cols: r.var_u32()?,
        top_left: read_ref(r)?,
    })
}

fn write_format(w: &mut Writer, value: &SheetFormat) {
    let SheetFormat {
        default_row_height_pt,
        custom_height,
        zero_height,
        default_col_width: _,
        base_col_width: _,
        hide_gridlines: _,
    } = value;
    w.option(*default_row_height_pt, Writer::f64);
    w.bool(*custom_height);
    w.bool(*zero_height);
}

fn read_format(r: &mut Reader<'_>) -> SnapshotResult<SheetFormat> {
    Ok(SheetFormat {
        default_row_height_pt: r.option(Reader::f64)?,
        custom_height: r.bool()?,
        zero_height: r.bool()?,
        ..SheetFormat::default()
    })
}

fn sized(format: &SheetFormat) -> bool {
    format.default_col_width.is_some() || format.base_col_width.is_some()
}

fn write_hyperlink(w: &mut Writer, value: &Hyperlink) {
    let Hyperlink {
        range,
        external_target,
        location,
        tooltip,
        display,
    } = value;
    write_range(w, range);
    for value in [external_target, location, tooltip, display] {
        w.option(value.as_deref(), Writer::str);
    }
}

fn read_hyperlink(r: &mut Reader<'_>) -> SnapshotResult<Hyperlink> {
    Ok(Hyperlink {
        range: read_range(r)?,
        external_target: r.option(|r| Ok(r.str()?.to_owned()))?,
        location: r.option(|r| Ok(r.str()?.to_owned()))?,
        tooltip: r.option(|r| Ok(r.str()?.to_owned()))?,
        display: r.option(|r| Ok(r.str()?.to_owned()))?,
    })
}

fn write_color(w: &mut Writer, value: &Color) {
    match value {
        Color::Rgb(value) => {
            w.u8(0);
            w.str(value);
        }
        Color::Theme { idx, tint } => {
            w.u8(1);
            w.u8(*idx);
            w.f64(*tint);
        }
        Color::Indexed(value) => {
            w.u8(2);
            w.u8(*value);
        }
        Color::Auto => w.u8(3),
    }
}

fn read_color(r: &mut Reader<'_>) -> SnapshotResult<Color> {
    Ok(match r.u8()? {
        0 => Color::Rgb(r.str()?.to_owned()),
        1 => Color::Theme {
            idx: r.u8()?,
            tint: r.f64()?,
        },
        2 => Color::Indexed(r.u8()?),
        3 => Color::Auto,
        _ => return Err(SnapshotError::new("invalid snapshot color")),
    })
}

fn write_font(w: &mut Writer, value: &Font) {
    let Font {
        name,
        size_pt,
        bold,
        italic,
        underline,
        strike,
        color,
    } = value;
    w.option(name.as_deref(), Writer::str);
    w.option(*size_pt, Writer::f64);
    w.bool(*bold);
    w.bool(*italic);
    write_underline(w, underline);
    w.bool(*strike);
    w.option(color.as_ref(), write_color);
}

fn read_font(r: &mut Reader<'_>) -> SnapshotResult<Font> {
    Ok(Font {
        name: r.option(|r| Ok(r.str()?.to_owned()))?,
        size_pt: r.option(Reader::f64)?,
        bold: r.bool()?,
        italic: r.bool()?,
        underline: read_underline(r)?,
        strike: r.bool()?,
        color: r.option(read_color)?,
    })
}

fn write_fill(w: &mut Writer, value: &Fill) {
    match value {
        Fill::None => w.u8(0),
        Fill::Solid(color) => {
            w.u8(1);
            write_color(w, color);
        }
        Fill::Pattern { pattern, fg, bg } => {
            w.u8(2);
            write_pattern(w, pattern);
            w.option(fg.as_ref(), write_color);
            w.option(bg.as_ref(), write_color);
        }
    }
}

fn read_fill(r: &mut Reader<'_>) -> SnapshotResult<Fill> {
    Ok(match r.u8()? {
        0 => Fill::None,
        1 => Fill::Solid(read_color(r)?),
        2 => Fill::Pattern {
            pattern: read_pattern(r)?,
            fg: r.option(read_color)?,
            bg: r.option(read_color)?,
        },
        _ => return Err(SnapshotError::new("invalid snapshot fill")),
    })
}

macro_rules! enum_codec {
    ($write:ident, $read:ident, $ty:ident, {$($variant:ident => $tag:literal),+ $(,)?}) => {
        fn $write(w: &mut Writer, value: &$ty) {
            w.u8(match value {
                $($ty::$variant => $tag),+
            });
        }

        fn $read(r: &mut Reader<'_>) -> SnapshotResult<$ty> {
            Ok(match r.u8()? {
                $($tag => $ty::$variant),+,
                _ => return Err(SnapshotError::new(concat!("invalid snapshot ", stringify!($ty)))),
            })
        }
    };
}

enum_codec!(write_border_style, read_border_style, BorderStyle, {
    Thin => 0,
    Medium => 1,
    Thick => 2,
    Dashed => 3,
    Dotted => 4,
    Double => 5,
    Hair => 6,
    MediumDashed => 7,
    DashDot => 8,
    MediumDashDot => 9,
    DashDotDot => 10,
    MediumDashDotDot => 11,
    SlantDashDot => 12,
});

enum_codec!(write_pattern, read_pattern, PatternType, {
    Gray125 => 0, Gray0625 => 1, MediumGray => 2, DarkGray => 3, LightGray => 4,
    DarkHorizontal => 5, DarkVertical => 6, DarkDown => 7, DarkUp => 8, DarkGrid => 9,
    DarkTrellis => 10, LightHorizontal => 11, LightVertical => 12, LightDown => 13,
    LightUp => 14, LightGrid => 15, LightTrellis => 16,
});

enum_codec!(write_halign, read_halign, HAlign, {
    General => 0,
    Left => 1,
    Center => 2,
    Right => 3,
    Fill => 4,
    Justify => 5,
    CenterContinuous => 6,
    Distributed => 7,
});

enum_codec!(write_valign, read_valign, VAlign, {
    Top => 0,
    Center => 1,
    Bottom => 2,
    Justify => 3,
    Distributed => 4,
});

// none and single keep the bytes of the boolean they replace.
enum_codec!(write_underline, read_underline, RunUnderline, {
    None => 0,
    Single => 1,
    Double => 2,
    SingleAccounting => 3,
    DoubleAccounting => 4,
});

enum_codec!(write_edit_as, read_edit_as, AnchorEditAs, {
    TwoCell => 0,
    OneCell => 1,
    Absolute => 2,
});

enum_codec!(write_ref_kind, read_ref_kind, ChartRefKind, {
    SeriesName => 0,
    Categories => 1,
    Values => 2,
    BubbleSize => 3,
    Title => 4,
    DataLabels => 5,
    Other => 6,
});

fn write_edge(w: &mut Writer, value: &BorderEdge) {
    let BorderEdge { style, color } = value;
    write_border_style(w, style);
    w.option(color.as_ref(), write_color);
}

fn read_edge(r: &mut Reader<'_>) -> SnapshotResult<BorderEdge> {
    Ok(BorderEdge {
        style: read_border_style(r)?,
        color: r.option(read_color)?,
    })
}

fn write_border(w: &mut Writer, value: &Border) {
    let Border {
        left,
        right,
        top,
        bottom,
    } = value;
    for edge in [left, right, top, bottom] {
        w.option(edge.as_ref(), write_edge);
    }
}

fn read_border(r: &mut Reader<'_>) -> SnapshotResult<Border> {
    Ok(Border {
        left: r.option(read_edge)?,
        right: r.option(read_edge)?,
        top: r.option(read_edge)?,
        bottom: r.option(read_edge)?,
    })
}

fn write_alignment(w: &mut Writer, value: &Alignment) {
    let Alignment {
        h,
        v,
        wrap_text,
        shrink_to_fit,
        text_rotation,
        indent,
        relative_indent,
        justify_last_line,
        reading_order,
    } = value;
    w.option(h.as_ref(), write_halign);
    w.option(v.as_ref(), write_valign);
    w.bool(*wrap_text);
    w.bool(*shrink_to_fit);
    w.option(*text_rotation, |w, value| w.var_u32(u32::from(value)));
    w.option(*indent, Writer::var_u32);
    w.option(*relative_indent, |w, value| w.var_i64(i64::from(value)));
    w.option(*justify_last_line, Writer::bool);
    w.option(*reading_order, Writer::var_u32);
}

fn read_released_alignment(r: &mut Reader<'_>) -> SnapshotResult<Alignment> {
    Ok(Alignment {
        h: r.option(read_halign)?,
        v: r.option(read_valign)?,
        wrap_text: r.bool()?,
        shrink_to_fit: r.bool()?,
        ..Alignment::default()
    })
}

fn read_alignment(r: &mut Reader<'_>) -> SnapshotResult<Alignment> {
    Ok(Alignment {
        h: r.option(read_halign)?,
        v: r.option(read_valign)?,
        wrap_text: r.bool()?,
        shrink_to_fit: r.bool()?,
        text_rotation: r.option(read_u16)?,
        indent: r.option(Reader::var_u32)?,
        relative_indent: r.option(read_i32)?,
        justify_last_line: r.option(Reader::bool)?,
        reading_order: r.option(Reader::var_u32)?,
    })
}

fn write_xf(w: &mut Writer, value: &Xf) {
    let Xf {
        font,
        fill,
        border,
        num_fmt_id,
        alignment,
        protection,
        xf_id,
        quote_prefix,
        pivot_button,
    } = value;
    w.option(*font, Writer::var_u32);
    w.option(*fill, Writer::var_u32);
    w.option(*border, Writer::var_u32);
    w.option(*num_fmt_id, |w, id| w.var_u32(u32::from(id)));
    w.option(alignment.as_ref(), write_alignment);
    w.option(protection.as_ref(), |w, value| {
        w.bool(value.locked);
        w.bool(value.hidden);
    });
    w.option(*xf_id, Writer::var_u32);
    w.bool(*quote_prefix);
    w.bool(*pivot_button);
}

/// An `XF` record in the layout releases before format facets wrote.
fn write_released_xf(w: &mut Writer, value: &Xf) {
    w.option(value.font, Writer::var_u32);
    w.option(value.fill, Writer::var_u32);
    w.option(value.border, Writer::var_u32);
    w.option(value.num_fmt_id, |w, id| w.var_u32(u32::from(id)));
    w.option(value.alignment.as_ref(), |w, alignment| {
        w.option(alignment.h.as_ref(), write_halign);
        w.option(alignment.v.as_ref(), write_valign);
        w.bool(alignment.wrap_text);
        w.bool(alignment.shrink_to_fit);
    });
}

fn read_released_xf(r: &mut Reader<'_>) -> SnapshotResult<Xf> {
    Ok(Xf {
        font: r.option(Reader::var_u32)?,
        fill: r.option(Reader::var_u32)?,
        border: r.option(Reader::var_u32)?,
        num_fmt_id: r.option(read_u16)?,
        alignment: r.option(read_released_alignment)?,
        ..Xf::default()
    })
}

fn read_xf(r: &mut Reader<'_>) -> SnapshotResult<Xf> {
    Ok(Xf {
        font: r.option(Reader::var_u32)?,
        fill: r.option(Reader::var_u32)?,
        border: r.option(Reader::var_u32)?,
        num_fmt_id: r.option(read_u16)?,
        alignment: r.option(read_alignment)?,
        protection: r.option(|r| {
            Ok(Protection {
                locked: r.bool()?,
                hidden: r.bool()?,
            })
        })?,
        xf_id: r.option(Reader::var_u32)?,
        quote_prefix: r.bool()?,
        pivot_button: r.bool()?,
    })
}

fn write_anchor_cell(w: &mut Writer, value: &AnchorCell) {
    let AnchorCell {
        col,
        col_off,
        row,
        row_off,
    } = value;
    w.var_u32(*col);
    w.var_i64(*col_off);
    w.var_u32(*row);
    w.var_i64(*row_off);
}

fn read_anchor_cell(r: &mut Reader<'_>) -> SnapshotResult<AnchorCell> {
    Ok(AnchorCell {
        col: r.var_u32()?,
        col_off: r.var_i64()?,
        row: r.var_u32()?,
        row_off: r.var_i64()?,
    })
}

fn write_extent(w: &mut Writer, value: &AnchorExtent) {
    let AnchorExtent { cx, cy } = value;
    w.var_i64(*cx);
    w.var_i64(*cy);
}

fn read_extent(r: &mut Reader<'_>) -> SnapshotResult<AnchorExtent> {
    Ok(AnchorExtent {
        cx: r.var_i64()?,
        cy: r.var_i64()?,
    })
}

fn write_anchor(w: &mut Writer, value: &ChartAnchor) {
    match value {
        ChartAnchor::TwoCell { from, to, edit_as } => {
            w.u8(0);
            write_anchor_cell(w, from);
            write_anchor_cell(w, to);
            write_edit_as(w, edit_as);
        }
        ChartAnchor::OneCell { from, extent } => {
            w.u8(1);
            write_anchor_cell(w, from);
            write_extent(w, extent);
        }
        ChartAnchor::Absolute { pos, extent } => {
            let AnchorPos { x, y } = pos;
            w.u8(2);
            w.var_i64(*x);
            w.var_i64(*y);
            write_extent(w, extent);
        }
    }
}

fn read_anchor(r: &mut Reader<'_>) -> SnapshotResult<ChartAnchor> {
    Ok(match r.u8()? {
        0 => ChartAnchor::TwoCell {
            from: read_anchor_cell(r)?,
            to: read_anchor_cell(r)?,
            edit_as: read_edit_as(r)?,
        },
        1 => ChartAnchor::OneCell {
            from: read_anchor_cell(r)?,
            extent: read_extent(r)?,
        },
        2 => ChartAnchor::Absolute {
            pos: AnchorPos {
                x: r.var_i64()?,
                y: r.var_i64()?,
            },
            extent: read_extent(r)?,
        },
        _ => return Err(SnapshotError::new("invalid snapshot chart anchor")),
    })
}

fn write_chart(w: &mut Writer, value: &SheetChart) {
    let SheetChart {
        raw_xml,
        part,
        drawing,
        anchor_index,
        anchor,
        refs,
    } = value;
    w.str(part);
    w.str(drawing);
    w.var_usize(*anchor_index);
    write_anchor(w, anchor);
    w.var_usize(refs.len());
    if let Some(xml) = raw_xml {
        w.str(xml);
    }
}

/// `edited` reads the part XML a `CHART_XML` record carries after the chart.
fn read_chart(r: &mut Reader<'_>, edited: bool) -> SnapshotResult<(SheetChart, usize)> {
    let mut chart = SheetChart {
        raw_xml: None,
        part: r.str()?.to_owned(),
        drawing: r.str()?.to_owned(),
        anchor_index: r.var_usize()?,
        anchor: read_anchor(r)?,
        refs: Vec::new(),
    };
    let refs = r.var_usize()?;
    if edited {
        chart.raw_xml = Some(chart_xml(r.str()?.to_owned())?);
    }
    Ok((chart, refs))
}

fn chart_xml(xml: String) -> SnapshotResult<String> {
    if xml.len() > crate::xlsx_parse::MAX_TREE_BYTES {
        return Err(SnapshotError::new(
            "snapshot chart XML exceeds its size limit",
        ));
    }
    Ok(xml)
}

fn write_chart_ref(w: &mut Writer, value: &ChartRef) {
    let ChartRef { kind, formula } = value;
    write_ref_kind(w, kind);
    w.str(formula);
}

fn read_chart_ref(r: &mut Reader<'_>) -> SnapshotResult<ChartRef> {
    Ok(ChartRef {
        kind: read_ref_kind(r)?,
        formula: r.str()?.to_owned(),
    })
}

