// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! applying ops mutably to a workbook, returning the inverse for undo, plus
//! `remap_ref` — the shared address-remapping primitive.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use crate::xlsx_model::addr::{MAX_COLS, MAX_ROWS};
use crate::xlsx_model::workbook::{DEFINED_NAME_ENTRY_BYTES, MAX_DEFINED_NAME_BYTES, defined_names_bytes};
use crate::xlsx_model::{
    Cell, CellRange, CellRef, CellValue, ColId, ConditionalFormatRule, ConditionalFormatting,
    DefinedName, DifferentialFormat, Hyperlink, RowId, Sheet, SheetId, Workbook,
};

use crate::xlsx_ops::formatting::{mutate_number_format, patch_cell_format};
use crate::xlsx_ops::op::{CellState, Op};
use crate::xlsx_ops::remap::{
    remap_auto_filter, remap_charts, remap_defined_names, remap_formulas,
    remap_hyperlink_locations, remap_hyperlink_range, rename_chart_refs, rename_defined_names,
    rename_hyperlink_location, rename_sheet_references, strand_chart_refs,
};
use crate::xlsx_ops::table_header::{normalize_table_header, rename_table_column, restore_table_column};

/// the inverse of an applied op: a base-vocabulary op list that, replayed in
/// order, restores the prior workbook state.
#[derive(Debug, Clone, PartialEq)]
pub struct InvertedOp(pub Vec<Op>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpError {
    SheetNotFound(SheetId),
    SheetIndexOutOfRange(usize),
    FormulaNotRewritable {
        sheet: SheetId,
        cell: CellRef,
    },
    TableHeaderUnsupported(String),
    DefinedNameNotRewritable {
        name: String,
    },
    /// A rename would write a sheet name holding a character xml 1.0 cannot
    /// carry into formula text, which has no escape for one.
    SheetNameNotWritable,
    ChartRefNotRewritable {
        part: String,
    },
    ChartAnchorNotMovable {
        part: String,
    },
    ChartNotFound {
        frame: String,
    },
    ChartFrameShifted {
        frame: String,
    },
    /// A track move that cannot preserve the workbook: a merged range or an
    /// array formula would straddle the moved run, a table covers it, or the
    /// span is off-grid.
    MoveNotSupported {
        sheet: SheetId,
        reason: String,
    },
    /// A track move in a build without the `unstable-track-moves` feature.
    TrackMovesUnavailable {
        sheet: SheetId,
    },
    /// A track visibility range in a build without the `unstable-track-visibility` feature.
    TrackVisibilityUnavailable {
        sheet: SheetId,
    },
    NumFmtTableFull,
    InvalidStyle(String),
    InvalidConditionalFormat(String),
    InvalidAutoFilter(String),
    ConditionalFormatNotFound(String),
    InvalidDefinedName(String),
    TooManyDefinedNames,
}

impl fmt::Display for OpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpError::SheetNotFound(id) => write!(f, "sheet {} not found", id.0),
            OpError::NumFmtTableFull => write!(f, "number format table is full"),
            OpError::TooManyDefinedNames => write!(f, "defined name table exceeded cap"),
            OpError::SheetIndexOutOfRange(i) => write!(f, "sheet index {i} out of range"),
            OpError::FormulaNotRewritable { sheet, cell } => write!(
                f,
                "formula at sheet {}, {} cannot be safely rewritten",
                sheet.0,
                cell.to_a1()
            ),
            OpError::TableHeaderUnsupported(reason) => {
                write!(f, "table header edit is unsupported: {reason}")
            }
            OpError::SheetNameNotWritable => write!(
                f,
                "sheet name contains a character xml cannot carry, and the workbook references the sheet"
            ),
            OpError::DefinedNameNotRewritable { name } => {
                write!(f, "defined name {name} cannot be safely rewritten")
            }
            OpError::ChartRefNotRewritable { part } => {
                write!(f, "chart reference in {part} cannot be safely rewritten")
            }
            OpError::ChartAnchorNotMovable { part } => {
                write!(f, "the anchor of {part} would leave the sheet grid")
            }
            OpError::ChartNotFound { frame } => {
                write!(f, "no chart frame on this sheet is named {frame}")
            }
            OpError::ChartFrameShifted { frame } => write!(
                f,
                "chart frame {frame} does not hold the chart part and anchor this op was recorded against; its drawing has changed"
            ),
            OpError::MoveNotSupported { sheet, reason } => {
                write!(f, "cannot move sheet {} tracks: {reason}", sheet.0)
            }
            OpError::TrackMovesUnavailable { sheet } => write!(
                f,
                "cannot move sheet {} tracks: moving rows or columns is not supported yet",
                sheet.0
            ),
            OpError::TrackVisibilityUnavailable { sheet } => write!(
                f,
                "cannot hide or unhide sheet {} tracks: hiding or unhiding rows or columns is not supported yet",
                sheet.0
            ),
            OpError::InvalidStyle(message) | OpError::InvalidDefinedName(message) => {
                f.write_str(message)
            }
            OpError::InvalidAutoFilter(message) | OpError::InvalidConditionalFormat(message) => {
                f.write_str(message)
            }
            OpError::ConditionalFormatNotFound(id) => {
                write!(f, "conditional format {id} not found")
            }
        }
    }
}

impl std::error::Error for OpError {}

/// apply one op, returning its inverse; refused structural ops leave `wb`
/// untouched.
pub fn apply(wb: &mut Workbook, op: &Op) -> Result<InvertedOp, OpError> {
    ensure_op_available(op)?;
    match op {
        Op::InsertRows { .. }
        | Op::DeleteRows { .. }
        | Op::InsertCols { .. }
        | Op::DeleteCols { .. }
        | Op::MoveRows { .. }
        | Op::MoveCols { .. } => apply_atomically(wb, |next| apply_in_place(next, op)),
        _ => apply_in_place(wb, op),
    }
}

/// Refuses a track move unless built with `unstable-track-moves`, and a track
/// visibility range unless built with `unstable-track-visibility`.
#[cfg_attr(
    all(
        any(),
        any()
    ),
    allow(unused_variables)
)]
pub fn ensure_op_available(op: &Op) -> Result<(), OpError> {
    #[cfg(not(any()))]
    if let Op::MoveRows { sheet, .. } | Op::MoveCols { sheet, .. } = op {
        return Err(OpError::TrackMovesUnavailable { sheet: *sheet });
    }
    #[cfg(not(any()))]
    if let Op::SetColsVisibility { sheet, .. } | Op::SetRowsVisibility { sheet, .. } = op {
        return Err(OpError::TrackVisibilityUnavailable { sheet: *sheet });
    }
    Ok(())
}

/// apply one op directly with no rollback clone; only for models the caller
/// drops on error.
pub fn apply_in_place(wb: &mut Workbook, op: &Op) -> Result<InvertedOp, OpError> {
    apply_in_place_with_cell_restoration(wb, op, false)
}

fn apply_in_place_with_cell_restoration(
    wb: &mut Workbook,
    op: &Op,
    restore_cells: bool,
) -> Result<InvertedOp, OpError> {
    ensure_op_available(op)?;
    crate::xlsx_ops::conditional_formats::ensure_conditional_formats_allow_edit(wb, op)?;
    match op {
        Op::SetCell { sheet, at, cell } => {
            let old = wb
                .sheet(*sheet)
                .ok_or(OpError::SheetNotFound(*sheet))?
                .cell(*at)
                .map(CellState::from)
                .unwrap_or_default();
            let (state, inverse) = if !restore_cells
                && let Some((table, column, name)) = normalize_table_header(wb, *sheet, *at, cell)?
            {
                let inverse = rename_table_column(wb, table, column, *at, &name, old)?;
                (
                    CellState {
                        value: CellValue::Text { value: name },
                        formula: None,
                        style: cell.style,
                    },
                    vec![inverse],
                )
            } else {
                (
                    cell.clone(),
                    vec![Op::SetCell {
                        sheet: *sheet,
                        at: *at,
                        cell: old,
                    }],
                )
            };
            wb.styles.preserve_style_identity();
            wb.sheets[sheet.0 as usize].set_cell(*at, state.into());
            Ok(InvertedOp(inverse))
        }
        Op::SetColWidth { sheet, col, width } => {
            let s = sheet_mut(wb, *sheet)?;
            let old = s.col_widths.get(col).copied();
            let old_hidden = s.hidden_col_widths.get(col).copied();
            match width {
                Some(w) => {
                    if *w == 0.0 {
                        if let Some(previous) = old.filter(|previous| *previous > 0.0) {
                            s.hidden_col_widths.insert(*col, previous);
                        }
                    } else {
                        s.hidden_col_widths.remove(col);
                    }
                    s.col_widths.insert(*col, *w);
                }
                None => {
                    s.col_widths.remove(col);
                    s.hidden_col_widths.remove(col);
                }
            }
            Ok(InvertedOp(vec![Op::RestoreColDimension {
                sheet: *sheet,
                col: *col,
                width: old,
                hidden_width: old_hidden,
            }]))
        }
        Op::SetColVisibility { sheet, col, hidden } => {
            let s = sheet_mut(wb, *sheet)?;
            let (old, old_hidden) = set_col_visibility(s, *col, *hidden);
            Ok(InvertedOp(vec![Op::RestoreColDimension {
                sheet: *sheet,
                col: *col,
                width: old,
                hidden_width: old_hidden,
            }]))
        }
        Op::SetColsVisibility {
            sheet,
            col,
            count,
            hidden,
        } => {
            let s = sheet_mut(wb, *sheet)?;
            let mut inv = Vec::new();
            for track in track_span(*col, *count, MAX_COLS) {
                let (width, hidden_width) = set_col_visibility(s, track, *hidden);
                inv.push(Op::RestoreColDimension {
                    sheet: *sheet,
                    col: track,
                    width,
                    hidden_width,
                });
            }
            Ok(InvertedOp(inv))
        }
        Op::RestoreColDimension {
            sheet,
            col,
            width,
            hidden_width,
        } => {
            let s = sheet_mut(wb, *sheet)?;
            let old = s.col_widths.get(col).copied();
            let old_hidden = s.hidden_col_widths.get(col).copied();
            if let Some(width) = width {
                s.col_widths.insert(*col, *width);
            } else {
                s.col_widths.remove(col);
            }
            if let Some(width) = hidden_width {
                s.hidden_col_widths.insert(*col, *width);
            } else {
                s.hidden_col_widths.remove(col);
            }
            Ok(InvertedOp(vec![Op::RestoreColDimension {
                sheet: *sheet,
                col: *col,
                width: old,
                hidden_width: old_hidden,
            }]))
        }
        Op::SetRowHeight { sheet, row, height } => {
            let s = sheet_mut(wb, *sheet)?;
            let old = s.row_heights.get(row).copied();
            let old_hidden = s.hidden_row_heights.get(row).copied();
            match height {
                Some(h) => {
                    if *h == 0.0 {
                        if let Some(previous) = old.filter(|previous| *previous > 0.0) {
                            s.hidden_row_heights.insert(*row, previous);
                        }
                    } else {
                        s.hidden_row_heights.remove(row);
                    }
                    s.row_heights.insert(*row, *h);
                }
                None => {
                    s.row_heights.remove(row);
                    s.hidden_row_heights.remove(row);
                }
            }
            Ok(InvertedOp(vec![Op::RestoreRowDimension {
                sheet: *sheet,
                row: *row,
                height: old,
                hidden_height: old_hidden,
            }]))
        }
        Op::SetRowVisibility { sheet, row, hidden } => {
            let s = sheet_mut(wb, *sheet)?;
            let (old, old_hidden) = set_row_visibility(s, *row, *hidden);
            Ok(InvertedOp(vec![Op::RestoreRowDimension {
                sheet: *sheet,
                row: *row,
                height: old,
                hidden_height: old_hidden,
            }]))
        }
        Op::SetRowsVisibility {
            sheet,
            row,
            count,
            hidden,
        } => {
            let s = sheet_mut(wb, *sheet)?;
            let mut inv = Vec::new();
            for track in track_span(*row, *count, MAX_ROWS) {
                let (height, hidden_height) = set_row_visibility(s, track, *hidden);
                inv.push(Op::RestoreRowDimension {
                    sheet: *sheet,
                    row: track,
                    height,
                    hidden_height,
                });
            }
            Ok(InvertedOp(inv))
        }
        Op::RestoreRowDimension {
            sheet,
            row,
            height,
            hidden_height,
        } => {
            let s = sheet_mut(wb, *sheet)?;
            let old = s.row_heights.get(row).copied();
            let old_hidden = s.hidden_row_heights.get(row).copied();
            if let Some(height) = height {
                s.row_heights.insert(*row, *height);
            } else {
                s.row_heights.remove(row);
            }
            if let Some(height) = hidden_height {
                s.hidden_row_heights.insert(*row, *height);
            } else {
                s.hidden_row_heights.remove(row);
            }
            Ok(InvertedOp(vec![Op::RestoreRowDimension {
                sheet: *sheet,
                row: *row,
                height: old,
                hidden_height: old_hidden,
            }]))
        }
        Op::SetFreezePane { sheet, pane } => {
            let sheet_ref = sheet_mut(wb, *sheet)?;
            let old = sheet_ref.freeze_pane;
            sheet_ref.freeze_pane = *pane;
            Ok(InvertedOp(vec![Op::SetFreezePane {
                sheet: *sheet,
                pane: old,
            }]))
        }
        Op::SetHyperlinks { sheet, hyperlinks } => {
            let sheet_ref = sheet_mut(wb, *sheet)?;
            let old = std::mem::replace(&mut sheet_ref.hyperlinks, hyperlinks.clone());
            Ok(InvertedOp(vec![Op::SetHyperlinks {
                sheet: *sheet,
                hyperlinks: old,
            }]))
        }
        Op::SetHyperlink { sheet, hyperlink } => {
            let mut hyperlink = hyperlink.clone();
            hyperlink.range = CellRange {
                start: CellRef::new(hyperlink.range.start.row, hyperlink.range.start.col),
                end: CellRef::new(hyperlink.range.end.row, hyperlink.range.end.col),
            };
            let links = &mut sheet_mut(wb, *sheet)?.hyperlinks;
            let replaced = links
                .iter()
                .filter(|existing| existing.range.overlaps(&hyperlink.range))
                .collect::<Vec<_>>();
            if replaced.as_slice() == [&hyperlink] {
                return Ok(InvertedOp(vec![]));
            }
            let exact = replaced.len() == 1 && replaced[0].range == hyperlink.range;
            let old = links.clone();
            if exact {
                let index = links
                    .iter()
                    .position(|link| link.range == hyperlink.range)
                    .unwrap();
                links[index] = hyperlink;
            } else {
                links.retain(|existing| !existing.range.overlaps(&hyperlink.range));
                links.push(hyperlink);
            }
            Ok(InvertedOp(vec![Op::SetHyperlinks {
                sheet: *sheet,
                hyperlinks: old,
            }]))
        }
        Op::RemoveHyperlink { sheet, range } => {
            let range = CellRange {
                start: CellRef::new(range.start.row, range.start.col),
                end: CellRef::new(range.end.row, range.end.col),
            };
            let links = &mut sheet_mut(wb, *sheet)?.hyperlinks;
            if !links.iter().any(|link| link.range == range) {
                return Ok(InvertedOp(vec![]));
            }
            let old = links.clone();
            links.retain(|link| link.range != range);
            Ok(InvertedOp(vec![Op::SetHyperlinks {
                sheet: *sheet,
                hyperlinks: old,
            }]))
        }
        Op::AddConditionalFormat {
            sheet,
            range,
            kind,
            operator,
            formulas,
            format,
        } => {
            let formulas =
                validate_conditional_format(kind, operator.as_deref(), formulas, format)?;
            let s = sheet_mut(wb, *sheet)?;
            if range.end.row >= MAX_ROWS || range.end.col >= MAX_COLS {
                return Err(OpError::InvalidConditionalFormat(
                    "conditional format range is outside the sheet grid".into(),
                ));
            }
            let old = s.conditional_formats.clone();
            let priority = old
                .iter()
                .flat_map(|group| &group.rules)
                .map(|rule| rule.priority)
                .max()
                .unwrap_or(0)
                .checked_add(1)
                .ok_or_else(|| {
                    OpError::InvalidConditionalFormat("conditional format priority overflow".into())
                })?;
            let rule = ConditionalFormatRule {
                id: next_conditional_format_id(&old),
                rule_type: kind.clone(),
                operator: operator.clone(),
                formulas,
                priority,
                dxf_id: None,
                format: format.clone(),
                raw_xml: None,
            };
            let sqref = range.to_a1();
            match s
                .conditional_formats
                .iter_mut()
                .find(|group| group.sqref == sqref)
            {
                Some(group) => group.rules.push(rule),
                None => s.conditional_formats.push(ConditionalFormatting {
                    sqref,
                    rules: vec![rule],
                }),
            }
            Ok(InvertedOp(vec![Op::SetConditionalFormats {
                sheet: *sheet,
                formats: old,
            }]))
        }
        Op::RemoveConditionalFormat { sheet, id } => {
            let s = sheet_mut(wb, *sheet)?;
            let found = s
                .conditional_formats
                .iter()
                .flat_map(|group| &group.rules)
                .find(|rule| &rule.id == id);
            match found {
                None => return Err(OpError::ConditionalFormatNotFound(id.clone())),
                Some(rule) if !rule.editable() => {
                    return Err(OpError::InvalidConditionalFormat(format!(
                        "conditional format {id} of type {} is not editable",
                        rule.rule_type
                    )));
                }
                _ => {}
            }
            let old = s.conditional_formats.clone();
            for group in &mut s.conditional_formats {
                group.rules.retain(|rule| &rule.id != id);
            }
            s.conditional_formats
                .retain(|group| !group.rules.is_empty());
            Ok(InvertedOp(vec![Op::SetConditionalFormats {
                sheet: *sheet,
                formats: old,
            }]))
        }
        Op::SetAutoFilter { sheet, range } => {
            let current = wb.sheet(*sheet).ok_or(OpError::SheetNotFound(*sheet))?;
            let previous = current.auto_filter.clone();
            if previous
                .as_ref()
                .is_some_and(|filter| filter.source_count > 1)
            {
                return Err(OpError::InvalidAutoFilter("This sheet has multiple autoFilter elements; repair the source before setting its filter.".into()));
            }
            if previous.is_none() && range.is_none() {
                return Ok(InvertedOp(Vec::new()));
            }
            if let Some(range) = range {
                validate_auto_filter_range(range, previous.as_ref())?;
                if wb
                    .tables
                    .iter()
                    .any(|table| table.sheet == *sheet && range.overlaps(&table.range))
                {
                    return Err(OpError::InvalidAutoFilter("The auto filter range overlaps a table. Choose a range outside tables; table filters belong to the table part.".into()));
                }
            }
            let name_op = match range {
                Some(range) => Op::SetDefinedName {
                    name: "_xlnm._FilterDatabase".into(),
                    refers_to: filter_database_formula(&current.name, *range),
                    scope: Some(*sheet),
                    hidden: Some(true),
                },
                None => Op::DeleteDefinedName {
                    name: "_xlnm._FilterDatabase".into(),
                    scope: Some(*sheet),
                },
            };
            let names_inverse = apply_in_place(wb, &name_op)?;
            let filter = range.map(|range| {
                let mut filter = previous.clone().unwrap_or(crate::xlsx_model::AutoFilter {
                    range,
                    raw_xml: None,
                    source_count: 1,
                    filter_columns: Vec::new(),
                    has_sort_state: false,
                });
                filter.range = range;
                filter
            });
            sheet_mut(wb, *sheet)?.auto_filter = filter;
            let mut inverse = vec![Op::RestoreAutoFilter {
                sheet: *sheet,
                filter: previous,
            }];
            inverse.extend(names_inverse.0);
            Ok(InvertedOp(inverse))
        }
        Op::RestoreAutoFilter { sheet, filter } => {
            let previous =
                std::mem::replace(&mut sheet_mut(wb, *sheet)?.auto_filter, filter.clone());
            Ok(InvertedOp(vec![Op::RestoreAutoFilter {
                sheet: *sheet,
                filter: previous,
            }]))
        }
        Op::SetConditionalFormats { sheet, formats } => {
            let s = sheet_mut(wb, *sheet)?;
            let old = std::mem::replace(&mut s.conditional_formats, formats.clone());
            Ok(InvertedOp(vec![Op::SetConditionalFormats {
                sheet: *sheet,
                formats: old,
            }]))
        }
        Op::RestoreColStyles { sheet, styles } => {
            let s = sheet_mut(wb, *sheet)?;
            let old = std::mem::replace(&mut s.col_styles, styles.clone());
            Ok(InvertedOp(vec![Op::RestoreColStyles {
                sheet: *sheet,
                styles: old,
            }]))
        }
        Op::RestoreRowStyles { sheet, styles } => {
            let s = sheet_mut(wb, *sheet)?;
            let old = std::mem::replace(&mut s.row_styles, styles.clone());
            Ok(InvertedOp(vec![Op::RestoreRowStyles {
                sheet: *sheet,
                styles: old,
            }]))
        }
        Op::SetCharts { sheet, charts } => {
            let sheet_ref = sheet_mut(wb, *sheet)?;
            let old = std::mem::replace(&mut sheet_ref.charts, charts.clone());
            Ok(InvertedOp(vec![Op::SetCharts {
                sheet: *sheet,
                charts: old,
            }]))
        }
        Op::SetChartAnchor {
            sheet,
            frame,
            part,
            from,
            to,
        } => {
            let sheet_ref = sheet_mut(wb, *sheet)?;
            let chart = sheet_ref
                .charts
                .iter_mut()
                .find(|chart| chart.frame_id() == *frame)
                .ok_or_else(|| OpError::ChartNotFound {
                    frame: frame.clone(),
                })?;
            if !chart.is_recorded_frame(part, *from) {
                return Err(OpError::ChartFrameShifted {
                    frame: frame.clone(),
                });
            }
            chart.anchor = *to;
            Ok(InvertedOp(vec![Op::SetChartAnchor {
                sheet: *sheet,
                frame: frame.clone(),
                part: part.clone(),
                from: *to,
                to: *from,
            }]))
        }
        Op::MergeCells { sheet, range } => {
            let range = &CellRange {
                start: CellRef::new(range.start.row, range.start.col),
                end: CellRef::new(range.end.row, range.end.col),
            };
            let s = sheet_mut(wb, *sheet)?;
            let replaced = s
                .merges
                .iter()
                .copied()
                .filter(|merged| ranges_intersect(*merged, *range))
                .collect::<Vec<_>>();
            if replaced.as_slice() == [*range] {
                return Ok(InvertedOp(vec![]));
            }
            s.merges.retain(|merged| !ranges_intersect(*merged, *range));
            s.merges.push(*range);
            let mut inverse = Vec::with_capacity(replaced.len() + 1);
            inverse.push(Op::UnmergeCells {
                sheet: *sheet,
                range: *range,
            });
            inverse.extend(replaced.into_iter().map(|range| Op::MergeCells {
                sheet: *sheet,
                range,
            }));
            Ok(InvertedOp(inverse))
        }
        Op::UnmergeCells { sheet, range } => {
            let range = &CellRange {
                start: CellRef::new(range.start.row, range.start.col),
                end: CellRef::new(range.end.row, range.end.col),
            };
            let s = sheet_mut(wb, *sheet)?;
            match s.merges.iter().position(|m| m == range) {
                Some(pos) => {
                    s.merges.remove(pos);
                    Ok(InvertedOp(vec![Op::MergeCells {
                        sheet: *sheet,
                        range: *range,
                    }]))
                }
                None => Ok(InvertedOp(vec![])),
            }
        }
        Op::PatchRangeStyle {
            sheet,
            range,
            patch,
        } => apply_range_formats(wb, *sheet, *range, true, None, |format, row, col| {
            patch_cell_format(format, patch, *range, row, col)
        }),
        Op::SetRangeNumberFormat {
            sheet,
            range,
            format,
        } => apply_range_formats(wb, *sheet, *range, true, None, |cell_format, _, _| {
            mutate_number_format(cell_format, format);
            Ok(())
        }),
        Op::ApplyRangeFormat {
            sheet,
            range,
            format,
        } => {
            wb.styles.preserve_style_identity();
            if format.rows == 0
                || format.columns == 0
                || format.formats.len() != (format.rows as usize) * (format.columns as usize)
                || !(format.kept.is_empty() || format.kept.len() == format.formats.len())
            {
                return Err(OpError::InvalidStyle(
                    "captured format dimensions do not match its cells".into(),
                ));
            }
            apply_range_formats(
                wb,
                *sheet,
                *range,
                false,
                Some(format),
                |cell_format, row, col| {
                    let source_row = (row - range.start.row) % format.rows;
                    let source_col = (col - range.start.col) % format.columns;
                    let index = (source_row * format.columns + source_col) as usize;
                    let mut applied = format.formats[index].clone();
                    if let Some(kept) = format.kept.get(index) {
                        kept.keep(cell_format, &mut applied);
                    }
                    *cell_format = applied;
                    Ok(())
                },
            )
        }
        Op::AddSheet { index, name } => {
            let idx = (*index).min(wb.sheets.len());
            wb.sheets.insert(idx, Sheet::new(name.clone()));
            shift_defined_name_scopes(wb, idx);
            shift_tables(wb, idx);
            Ok(InvertedOp(vec![Op::RemoveSheet { index: idx }]))
        }
        Op::RemoveSheet { index } => remove_sheet(wb, *index),
        Op::MoveSheet { from, to } => {
            if *from >= wb.sheets.len() || *to >= wb.sheets.len() {
                return Err(OpError::SheetIndexOutOfRange((*from).max(*to)));
            }
            let sheet = wb.sheets.remove(*from);
            wb.sheets.insert(*to, sheet);
            let remap = |old: SheetId| {
                let index = old.0 as usize;
                SheetId(if index == *from {
                    *to
                } else if from < to && index > *from && index <= *to {
                    index - 1
                } else if from > to && index >= *to && index < *from {
                    index + 1
                } else {
                    index
                } as u32)
            };
            for name in &mut wb.defined_names {
                name.local_sheet = name.local_sheet.map(remap);
            }
            for table in wb.tables.iter_mut() {
                table.sheet = remap(table.sheet);
            }
            Ok(InvertedOp(vec![Op::MoveSheet {
                from: *to,
                to: *from,
            }]))
        }
        Op::RenameSheet { sheet, name } => {
            let old = wb
                .sheet(*sheet)
                .ok_or(OpError::SheetNotFound(*sheet))?
                .name
                .clone();
            if old != *name {
                crate::xlsx_ops::remap::ensure_sheet_edit_references_rewritable(wb, &old, None)?;
            }
            let renamed_names = rename_defined_names(wb, &old, name)?;
            let renamed_hyperlinks = renamed_hyperlink_locations(wb, &old, name)?;
            let renamed_formats = crate::xlsx_ops::remap::renamed_conditional_formats(wb, &old, name)?;
            let formulas = rename_sheet_references(wb, &old, name)?;
            let hyperlinks = set_hyperlink_locations(wb, renamed_hyperlinks);
            let defined_names = renamed_names.map(|names| replace_defined_names(wb, names));
            let charts = rename_chart_refs(wb, &old, name);
            let mut conditional_formats = Vec::with_capacity(renamed_formats.len());
            for (format_sheet, formats) in renamed_formats {
                let previous = std::mem::replace(
                    &mut sheet_mut(wb, format_sheet)?.conditional_formats,
                    formats,
                );
                conditional_formats.push(Op::SetConditionalFormats {
                    sheet: format_sheet,
                    formats: previous,
                });
            }
            sheet_mut(wb, *sheet)?.name = name.clone();
            let mut inverse = vec![Op::RestoreSheet {
                sheet: *sheet,
                name: old,
                formulas,
            }];
            inverse.extend(hyperlinks);
            inverse.extend(defined_names);
            inverse.extend(charts);
            inverse.extend(conditional_formats);
            Ok(InvertedOp(inverse))
        }
        Op::RestoreSheet {
            sheet,
            name,
            formulas,
        } => {
            let old_name = wb
                .sheet(*sheet)
                .ok_or(OpError::SheetNotFound(*sheet))?
                .name
                .clone();
            let mut old_formulas = Vec::with_capacity(formulas.len());
            for (formula_sheet, cell, _) in formulas {
                let sheet_ref = wb
                    .sheet(*formula_sheet)
                    .ok_or(OpError::SheetNotFound(*formula_sheet))?;
                let state = sheet_ref
                    .cell(*cell)
                    .map(CellState::from)
                    .unwrap_or_default();
                old_formulas.push((*formula_sheet, *cell, state));
            }
            // names are left as they are: the rename's inverse restores its
            // saved table, and rewriting it here could pass the byte bound
            let charts = if old_name == *name {
                Vec::new()
            } else {
                let charts = rename_chart_refs(wb, &old_name, name);
                sheet_mut(wb, *sheet)?.name = name.clone();
                charts
            };
            for (formula_sheet, cell, state) in formulas {
                sheet_mut(wb, *formula_sheet)?.set_cell(*cell, state.clone().into());
            }
            let mut inverse = vec![Op::RestoreSheet {
                sheet: *sheet,
                name: old_name,
                formulas: old_formulas,
            }];
            inverse.extend(charts);
            Ok(InvertedOp(inverse))
        }
        Op::SetDefinedName {
            name,
            refers_to,
            scope,
            hidden,
        } => {
            let existing = defined_name_index(wb, name, *scope)?;
            set_defined_name(wb, existing, None, true, name, refers_to, *scope, *hidden)
        }
        Op::DeleteDefinedName { name, scope } => {
            let existing = defined_name_index(wb, name, *scope)?;
            Ok(delete_defined_name(wb, existing, true))
        }
        Op::SetDefinedNames { defined_names } => {
            if defined_names_bytes(defined_names) > MAX_DEFINED_NAME_BYTES {
                return Err(OpError::TooManyDefinedNames);
            }
            Ok(InvertedOp(vec![replace_defined_names(
                wb,
                defined_names.clone(),
            )]))
        }
        Op::SetTables { tables } => {
            if let Some(table) = tables
                .iter()
                .find(|table| table.sheet.0 as usize >= wb.sheets.len())
            {
                return Err(OpError::SheetNotFound(table.sheet));
            }
            Ok(InvertedOp(vec![Op::SetTables {
                tables: std::mem::replace(&mut wb.tables, tables.clone()),
            }]))
        }
        Op::RestoreTableColumn { .. } => Ok(InvertedOp(vec![restore_table_column(wb, op)?])),
        Op::InsertRows { sheet, at, count } => insert_rows(wb, *sheet, *at, *count, op),
        Op::DeleteRows { sheet, at, count } => delete_rows(wb, *sheet, *at, *count, op),
        Op::InsertCols { sheet, at, count } => insert_cols(wb, *sheet, *at, *count, op),
        Op::DeleteCols { sheet, at, count } => delete_cols(wb, *sheet, *at, *count, op),
        Op::MoveRows {
            sheet,
            row,
            count,
            before,
        } => move_rows(wb, *sheet, *row, *count, *before, op),
        Op::MoveCols {
            sheet,
            col,
            count,
            before,
        } => move_cols(wb, *sheet, *col, *count, *before, op),
        Op::RestoreArrayFormula {
            sheet,
            anchor,
            spill,
        } => {
            let s = sheet_mut(wb, *sheet)?;
            let old = s.array_formula(*anchor);
            s.set_array_formula(*anchor, *spill);
            Ok(InvertedOp(vec![Op::RestoreArrayFormula {
                sheet: *sheet,
                anchor: *anchor,
                spill: old.unwrap_or(*spill),
            }]))
        }
        Op::ClipArrayFormula {
            sheet,
            anchor,
            spill,
        } => {
            let s = sheet_mut(wb, *sheet)?;
            let Some(old) = s.array_formula(*anchor) else {
                return Ok(InvertedOp(Vec::new()));
            };
            if old == *spill {
                return Ok(InvertedOp(Vec::new()));
            }
            // The cells the rectangle leaves behind are spill results. A
            // static array's authored members are captured so its redo inverse
            // returns them, the same contract `clip_arrays_to_moved_run` keeps
            // for a move.
            let retired: Vec<(CellRef, Cell)> = s
                .cells_in_range(old)
                .filter(|(at, _)| !spill.contains(*at))
                .filter(|(_, cell)| {
                    cell.formula
                        .as_deref()
                        .is_none_or(|formula| formula.trim().is_empty())
                })
                .map(|(at, cell)| (at, cell.clone()))
                .collect();
            for (at, _) in &retired {
                s.set_calculated_value(*at, CellValue::Empty);
            }
            s.set_array_formula(*anchor, *spill);
            let mut inverse = vec![Op::RestoreArrayFormula {
                sheet: *sheet,
                anchor: *anchor,
                spill: old,
            }];
            inverse.extend(retired.into_iter().map(|(at, cell)| Op::SetCell {
                sheet: *sheet,
                at,
                cell: CellState::from(&cell),
            }));
            Ok(InvertedOp(inverse))
        }
    }
}

/// The tracks an op spanning `count` tracks at `at` reaches: out-of-range
/// tracks fall off the same way an insert or delete of that range leaves them
/// alone, and `count == 0` touches nothing.
fn track_span(at: u32, count: u32, limit: u32) -> std::ops::Range<u32> {
    at.min(limit)..at.saturating_add(count).min(limit)
}

/// Hide or reveal one column; the single-track rule [`Op::SetColVisibility`]
/// and every track of [`Op::SetColsVisibility`] share. Returns the pre-op
/// `(width, hidden_width)` for the caller's inverse.
fn set_col_visibility(s: &mut Sheet, col: ColId, hidden: bool) -> (Option<f64>, Option<f64>) {
    let old = s.col_widths.get(&col).copied();
    let old_hidden = s.hidden_col_widths.get(&col).copied();
    if hidden {
        if let Some(size) = old.filter(|size| *size > 0.0) {
            s.hidden_col_widths.insert(col, size);
        }
        s.col_widths.insert(col, 0.0);
    } else if old == Some(0.0) {
        if let Some(size) = s.hidden_col_widths.remove(&col) {
            s.col_widths.insert(col, size);
        } else {
            s.col_widths.remove(&col);
        }
    }
    (old, old_hidden)
}

/// The row-axis counterpart of [`set_col_visibility`].
fn set_row_visibility(s: &mut Sheet, row: RowId, hidden: bool) -> (Option<f64>, Option<f64>) {
    let old = s.row_heights.get(&row).copied();
    let old_hidden = s.hidden_row_heights.get(&row).copied();
    if hidden {
        if let Some(size) = old.filter(|size| *size > 0.0) {
            s.hidden_row_heights.insert(row, size);
        }
        s.row_heights.insert(row, 0.0);
    } else if s.row_hidden(row) {
        if let Some(size) = s.hidden_row_heights.remove(&row) {
            s.row_heights.insert(row, size);
        } else {
            s.row_heights.remove(&row);
            if s.row_hidden(row) {
                let height = s
                    .format
                    .default_row_height_pt
                    .filter(|height| *height > 0.0)
                    .unwrap_or(15.0);
                s.row_heights.insert(row, height);
            }
        }
    }
    (old, old_hidden)
}

/// [`Op::SetDefinedName`] once its `existing` entry is found. `bytes` is what the table charges
/// against [`MAX_DEFINED_NAME_BYTES`] when the caller already knows it. With `snapshot` the
/// inverse restores the table as it was; without, it is empty.
#[allow(clippy::too_many_arguments)]
fn set_defined_name(
    wb: &mut Workbook,
    existing: Option<usize>,
    bytes: Option<usize>,
    snapshot: bool,
    name: &str,
    refers_to: &str,
    scope: Option<SheetId>,
    hidden: Option<bool>,
) -> Result<InvertedOp, OpError> {
    let grown = match existing {
        Some(index) => refers_to
            .len()
            .saturating_sub(wb.defined_names[index].formula.len()),
        None => DEFINED_NAME_ENTRY_BYTES
            .saturating_add(name.len())
            .saturating_add(refers_to.len()),
    };
    if grown > 0
        && bytes
            .unwrap_or_else(|| defined_names_bytes(&wb.defined_names))
            .saturating_add(grown)
            > MAX_DEFINED_NAME_BYTES
    {
        return Err(OpError::TooManyDefinedNames);
    }
    if existing.is_none_or(|index| {
        let defined = &wb.defined_names[index];
        defined.formula != refers_to || hidden.is_some_and(|hidden| hidden != defined.hidden)
    }) {
        validate_defined_name(wb, name, scope, existing.is_none())?;
    }
    if existing.is_none_or(|index| wb.defined_names[index].formula != refers_to) {
        validate_defined_name_formula_in(wb, scope, refers_to)?;
    }
    let previous = snapshot.then(|| wb.defined_names.clone());
    if let Some(index) = existing {
        let defined = &mut wb.defined_names[index];
        defined.formula = refers_to.to_owned();
        if let Some(hidden) = hidden {
            defined.hidden = hidden;
        }
    } else {
        wb.defined_names.push(DefinedName {
            name: name.to_owned(),
            formula: refers_to.to_owned(),
            local_sheet: scope,
            hidden: hidden.unwrap_or(false),
        });
    }
    Ok(names_inverse(previous))
}

/// [`Op::DeleteDefinedName`] once its `existing` entry is found, with the inverse
/// [`set_defined_name`] returns.
fn delete_defined_name(wb: &mut Workbook, existing: Option<usize>, snapshot: bool) -> InvertedOp {
    let previous = snapshot.then(|| wb.defined_names.clone());
    if let Some(index) = existing {
        wb.defined_names.remove(index);
    }
    names_inverse(previous)
}

fn names_inverse(previous: Option<Vec<DefinedName>>) -> InvertedOp {
    InvertedOp(
        previous
            .map(|defined_names| Op::SetDefinedNames { defined_names })
            .into_iter()
            .collect(),
    )
}

fn defined_name_index(
    wb: &Workbook,
    name: &str,
    scope: Option<SheetId>,
) -> Result<Option<usize>, OpError> {
    if let Some(sheet) = scope {
        wb.sheet(sheet).ok_or(OpError::SheetNotFound(sheet))?;
    }
    let mut matches = wb.defined_names.iter().enumerate().filter(|(_, defined)| {
        defined.local_sheet == scope && defined.name.eq_ignore_ascii_case(name)
    });
    let index = matches.next().map(|(index, _)| index);
    if matches.next().is_some() {
        return Err(OpError::InvalidDefinedName(
            "ambiguous defined name in this scope".into(),
        ));
    }
    Ok(index)
}

#[doc(hidden)]
pub fn validate_defined_name(
    wb: &Workbook,
    name: &str,
    scope: Option<SheetId>,
    creating: bool,
) -> Result<(), OpError> {
    let invalid = || OpError::InvalidDefinedName("invalid or reserved defined name".into());
    let mut chars = name.chars();
    if name.encode_utf16().count() > 255
        || !chars
            .next()
            .is_some_and(|c| c.is_alphabetic() || c == '_' || c == '\\')
        || !chars.all(|c| c.is_alphabetic() || c.is_ascii_digit() || c == '_' || c == '.')
    {
        return Err(invalid());
    }
    let upper = name.to_ascii_uppercase();
    let r1c1 = upper
        .strip_prefix('R')
        .and_then(|rest| rest.split_once('C'))
        .is_some_and(|(row, col)| {
            row.bytes().all(|b| b.is_ascii_digit()) && col.bytes().all(|b| b.is_ascii_digit())
        });
    if upper == "R" || upper == "C" || CellRef::parse_a1(&upper).is_ok() || r1c1 {
        return Err(invalid());
    }
    if creating
        && upper.starts_with("_XLNM.")
        && !(scope.is_some()
            && matches!(
                upper.as_str(),
                "_XLNM.PRINT_AREA" | "_XLNM.PRINT_TITLES" | "_XLNM._FILTERDATABASE"
            ))
    {
        return Err(invalid());
    }
    if wb
        .tables
        .iter()
        .any(|table| table.name.eq_ignore_ascii_case(name))
    {
        return Err(OpError::InvalidDefinedName(
            "defined name conflicts with a table name".into(),
        ));
    }
    Ok(())
}

#[doc(hidden)]
pub fn validate_defined_name_formula(source: &str) -> Result<(), OpError> {
    validate_name_formula(source, crate::xlsx_calc::parse_formula)
}

#[doc(hidden)]
pub fn validate_defined_name_formula_in(
    workbook: &Workbook,
    scope: Option<SheetId>,
    source: &str,
) -> Result<(), OpError> {
    validate_name_formula(source, |source| {
        if let Some(sheet) = scope {
            return crate::xlsx_calc::parser::parse_formula_for_cell(source, workbook, sheet);
        }
        crate::xlsx_calc::parse_formula(source).or_else(|error| {
            (0..workbook.sheets.len())
                .find_map(|index| {
                    crate::xlsx_calc::parser::parse_formula_for_cell(
                        source,
                        workbook,
                        SheetId(index as u32),
                    )
                    .ok()
                })
                .ok_or(error)
        })
    })
}

pub(crate) fn validate_rewritten_defined_name_formula(source: &str) -> Result<(), OpError> {
    validate_name_formula(source, crate::xlsx_calc::parser::parse_formula_for_rewrite)
}

fn validate_name_formula(
    source: &str,
    parse: impl FnOnce(&str) -> Result<crate::xlsx_calc::Expr, crate::xlsx_calc::ParseError>,
) -> Result<(), OpError> {
    if source.is_empty() || source.starts_with('=')
        || source.len() > crate::xlsx_calc::lexer::MAX_FORMULA_BYTES
        || !source.chars().all(|c| matches!(c, '\u{9}' | '\u{a}' | '\u{d}' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}'))
    {
        return Err(OpError::InvalidDefinedName("invalid defined name formula".into()));
    }
    parse(source).map(|_| ()).map_err(|error| {
        OpError::InvalidDefinedName(format!("invalid defined name formula: {error}"))
    })
}

fn replace_defined_names(wb: &mut Workbook, defined_names: Vec<DefinedName>) -> Op {
    Op::SetDefinedNames {
        defined_names: std::mem::replace(&mut wb.defined_names, defined_names),
    }
}

fn apply_atomically(
    wb: &mut Workbook,
    apply: impl FnOnce(&mut Workbook) -> Result<InvertedOp, OpError>,
) -> Result<InvertedOp, OpError> {
    let mut next = wb.clone();
    let inverse = apply(&mut next)?;
    *wb = next;
    Ok(inverse)
}

fn apply_range_formats(
    wb: &mut Workbook,
    sheet: SheetId,
    range: CellRange,
    partial: bool,
    captured: Option<&crate::xlsx_ops::formatting::CapturedFormat>,
    mut update: impl FnMut(&mut crate::xlsx_model::CellFormat, u32, u32) -> Result<(), OpError>,
) -> Result<InvertedOp, OpError> {
    if wb.sheet(sheet).is_none() {
        return Err(OpError::SheetNotFound(sheet));
    }
    let marks = wb.styles.pool_marks();
    let rows = range
        .end
        .row
        .checked_sub(range.start.row)
        .map_or(0, |rows| u64::from(rows) + 1);
    let cols = range
        .end
        .col
        .checked_sub(range.start.col)
        .map_or(0, |cols| u64::from(cols) + 1);
    let range_cells = rows.saturating_mul(cols);
    let mut staged = Vec::with_capacity(usize::try_from(range_cells).unwrap_or(0));
    let mut resolved_formats = BTreeMap::new();
    {
        let sheet_ref = &wb.sheets[sheet.0 as usize];
        let styles = &mut wb.styles;
        let plain_default = styles.cell_format(Some(0)) == crate::xlsx_model::CellFormat::default();
        let mut plain = None;
        let mut defaults = crate::xlsx_model::workbook::ColumnDefaults::new(sheet_ref);
        for row in range.start.row..=range.end.row {
            for col in range.start.col..=range.end.col {
                let at = CellRef::new(row, col);
                let stored = sheet_ref.cell(at).map(|cell| cell.style);
                let old_style = match stored {
                    Some(style) => style,
                    None => defaults.inherited_style(at),
                };
                let before = styles.cell_format(Some(old_style.unwrap_or(0)));
                let mut format = before.clone();
                if let Err(error) = update(&mut format, at.row, at.col) {
                    styles.restore_pools(marks);
                    return Err(error);
                }
                if let Some(captured) = captured {
                    let source_row = (row - range.start.row) % captured.rows;
                    let source_col = (col - range.start.col) % captured.columns;
                    let index = (source_row * captured.columns + source_col) as usize;
                    if let Some(source) = captured.source_formats.get(index) {
                        let captured_style = captured.source_styles.get(index).copied().flatten();
                        if source.source_xf.is_none()
                            && source.derived_from.is_none()
                            && format == styles.cell_format(Some(0))
                            && (captured_style.is_none() || !styles.xf_has_extra_xml(0))
                        {
                            staged.push(
                                defaults
                                    .inherited_style(at)
                                    .is_some_and(|inherited| inherited != 0)
                                    .then_some(0),
                            );
                            continue;
                        }
                        let matches = |style: Option<u32>| {
                            (source.source_xf.is_some()
                                || source.derived_from.is_some()
                                || style.is_none_or(|index| !styles.xf_has_extra_xml(index)))
                                && crate::xlsx_ops::formatting::PreservedCellFormat::from_style(styles, style)
                                    == *source
                        };
                        let selected = if source.format == format {
                            resolved_formats.get(&index).copied().or_else(|| {
                                captured
                                    .source_styles
                                    .get(index)
                                    .copied()
                                    .filter(|style| {
                                        style.is_none_or(|index| styles.xf(index).is_some())
                                            && matches(*style)
                                    })
                                    .or_else(|| {
                                        (0..styles.cell_xfs.len() as u32)
                                            .find(|&index| matches(Some(index)))
                                            .map(Some)
                                    })
                            })
                        } else {
                            None
                        };
                        let selected = match selected {
                            Some(style) => Ok(style),
                            None if format == crate::xlsx_model::CellFormat::default() => Ok(None),
                            None => match source.derived_from {
                                Some(base) if styles.xf(base).is_some() => {
                                    styles.intern_derived_cell_format(base, &format).map(Some)
                                }
                                _ => styles.intern_cell_format(&format),
                            },
                        };
                        match selected {
                            Ok(style) => {
                                if source.format == format {
                                    resolved_formats.insert(index, style);
                                }
                                let style = style.or_else(|| {
                                    if !plain_default {
                                        Some(*plain.get_or_insert_with(|| styles.plain_edit_xf()))
                                    } else {
                                        defaults
                                            .inherited_style(at)
                                            .is_some_and(|inherited| inherited != 0)
                                            .then_some(0)
                                    }
                                });
                                staged.push(style);
                            }
                            Err(_) => {
                                styles.restore_pools(marks);
                                return Err(OpError::NumFmtTableFull);
                            }
                        }
                        continue;
                    }
                }
                if format == before {
                    staged.push(stored.flatten());
                    continue;
                }
                let style = if format == crate::xlsx_model::CellFormat::default() {
                    Ok(None)
                } else if partial {
                    styles
                        .intern_derived_cell_format(old_style.unwrap_or(0), &format)
                        .map(Some)
                } else {
                    styles.intern_cell_format(&format)
                };
                match style {
                    Ok(Some(style)) => staged.push(Some(style)),
                    Ok(None) if !plain_default => {
                        staged.push(Some(*plain.get_or_insert_with(|| styles.plain_edit_xf())));
                    }
                    Ok(None) => staged.push(
                        defaults
                            .inherited_style(at)
                            .is_some_and(|inherited| inherited != 0)
                            .then_some(0),
                    ),
                    Err(_) => {
                        styles.restore_pools(marks);
                        return Err(OpError::NumFmtTableFull);
                    }
                }
            }
        }
    }
    let mut inverse = Vec::with_capacity(staged.len());
    let sheet_ref = wb.sheet_mut(sheet).ok_or(OpError::SheetNotFound(sheet))?;
    let mut staged = staged.into_iter();
    for row in range.start.row..=range.end.row {
        for col in range.start.col..=range.end.col {
            let at = CellRef::new(row, col);
            let style = staged.next().expect("stage covers the range");
            let (old, remove) = match sheet_ref.cell_mut(at) {
                Some(cell) if style != cell.style => {
                    let old = CellState::from(&*cell);
                    cell.style = style;
                    (old, *cell == Cell::default())
                }
                Some(_) => continue,
                None if style.is_some() => {
                    sheet_ref.set_cell(
                        at,
                        Cell {
                            style,
                            ..Cell::default()
                        },
                    );
                    (CellState::default(), false)
                }
                None => continue,
            };
            if remove {
                sheet_ref.set_cell(at, Cell::default());
            }
            inverse.push(Op::SetCell {
                sheet,
                at,
                cell: old,
            });
        }
    }
    Ok(InvertedOp(inverse))
}

/// apply a sequence of ops, returning the combined inverse (per-op inverses
/// concatenated in reverse order).
pub fn apply_ops(wb: &mut Workbook, ops: &[Op]) -> Result<Vec<Op>, OpError> {
    apply_batch(wb, ops, false)
}

pub(crate) fn apply_history_ops(wb: &mut Workbook, ops: &[Op]) -> Result<Vec<Op>, OpError> {
    apply_batch(wb, ops, true)
}

fn apply_batch(wb: &mut Workbook, ops: &[Op], restore_cells: bool) -> Result<Vec<Op>, OpError> {
    if let [op @ Op::SetCell { .. }] = ops {
        #[cfg(any())]
        if FORCE_CLONE_ROLLBACK.get() {
            return apply_ops_cloned(wb, ops, restore_cells);
        }
        let inverse = apply_in_place_with_cell_restoration(wb, op, restore_cells)?;
        return Ok(inverse.0);
    }
    apply_ops_cloned(wb, ops, restore_cells)
}

#[cfg(any())]
thread_local! {
    static FORCE_CLONE_ROLLBACK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn apply_ops_cloned(
    wb: &mut Workbook,
    ops: &[Op],
    restore_cells: bool,
) -> Result<Vec<Op>, OpError> {
    let mut next = wb.clone();
    let mut batch = InPlaceBatch::new(&mut next).with_cell_restoration(restore_cells);
    for op in ops {
        batch.apply(op)?;
    }
    let inverse = batch.finish();
    *wb = next;
    Ok(inverse)
}

/// Ops applied in sequence to one workbook as [`apply_in_place`] applies each, with no rollback
/// clone, and their combined inverse. Consecutive defined-name edits share one lookup of the
/// name table and one snapshot of it, so a batch editing every name of a large table takes
/// time and memory linear in its size.
///
/// For the workspace crates; not part of the supported API.
#[doc(hidden)]
pub struct InPlaceBatch<'a> {
    wb: &'a mut Workbook,
    per_op: Option<Vec<Vec<Op>>>,
    names: Option<NameIndex>,
    restore_cells: bool,
    /// the defined-name edits just applied started from a table their inverse restores
    in_name_run: bool,
}

/// A name table's entries by scope and ASCII-folded name: the first, and whether another
/// shares it; and what the table charges against [`MAX_DEFINED_NAME_BYTES`].
struct NameIndex {
    entries: HashMap<(Option<SheetId>, String), (usize, bool)>,
    bytes: usize,
}

impl NameIndex {
    fn of(names: &[DefinedName]) -> Self {
        let mut entries = HashMap::with_capacity(names.len());
        for (index, defined) in names.iter().enumerate() {
            entries
                .entry((defined.local_sheet, defined.name.to_ascii_lowercase()))
                .and_modify(|(_, shared)| *shared = true)
                .or_insert((index, false));
        }
        Self {
            entries,
            bytes: defined_names_bytes(names),
        }
    }

    fn find(&self, name: &str, scope: Option<SheetId>) -> Option<(usize, bool)> {
        self.entries
            .get(&(scope, name.to_ascii_lowercase()))
            .copied()
    }
}

impl<'a> InPlaceBatch<'a> {
    pub fn new(wb: &'a mut Workbook) -> Self {
        Self {
            wb,
            per_op: Some(Vec::new()),
            names: None,
            restore_cells: false,
            in_name_run: false,
        }
    }

    /// A batch whose [`InPlaceBatch::finish`] is empty, for a caller that drops the inverse.
    pub fn without_inverse(wb: &'a mut Workbook) -> Self {
        Self {
            per_op: None,
            ..Self::new(wb)
        }
    }

    pub fn with_cell_restoration(mut self, restore_cells: bool) -> Self {
        self.restore_cells = restore_cells;
        self
    }

    pub fn workbook(&self) -> &Workbook {
        self.wb
    }

    /// The first defined name `scope` holds under `name`, ignoring ASCII case.
    pub fn defined_name(&mut self, name: &str, scope: Option<SheetId>) -> Option<&DefinedName> {
        let (index, _) = self.name_index().find(name, scope)?;
        self.wb.defined_names.get(index)
    }

    fn name_index(&mut self) -> &NameIndex {
        let names = &self.wb.defined_names;
        self.names.get_or_insert_with(|| NameIndex::of(names))
    }

    /// Applies `op` as [`apply_in_place`] does. After an error the workbook is only fit to
    /// drop, as there.
    pub fn apply(&mut self, op: &Op) -> Result<(), OpError> {
        self.apply_with_inverse(op, |_| {})
    }

    pub fn apply_with_inverse(
        &mut self,
        op: &Op,
        visit: impl FnOnce(&[Op]),
    ) -> Result<(), OpError> {
        let snapshot = self.per_op.is_some() && !self.in_name_run;
        let inverse = match op {
            Op::SetDefinedName {
                name,
                refers_to,
                scope,
                hidden,
            } => {
                crate::xlsx_ops::conditional_formats::ensure_conditional_formats_allow_edit(self.wb, op)?;
                if let Some(sheet) = *scope {
                    self.wb.sheet(sheet).ok_or(OpError::SheetNotFound(sheet))?;
                }
                let (existing, bytes) = {
                    let index = self.name_index();
                    let existing = match index.find(name, *scope) {
                        Some((_, true)) => {
                            return Err(OpError::InvalidDefinedName(
                                "ambiguous defined name in this scope".into(),
                            ));
                        }
                        found => found.map(|(index, _)| index),
                    };
                    (existing, index.bytes)
                };
                let before = existing.map(|index| self.wb.defined_names[index].retained_bytes());
                let inverse = set_defined_name(
                    self.wb,
                    existing,
                    Some(bytes),
                    snapshot,
                    name,
                    refers_to,
                    *scope,
                    *hidden,
                )?;
                let at = existing.unwrap_or(self.wb.defined_names.len() - 1);
                let after = self.wb.defined_names[at].retained_bytes();
                if let Some(index) = &mut self.names {
                    index.bytes = index.bytes - before.unwrap_or(0) + after;
                    if existing.is_none() {
                        index
                            .entries
                            .insert((*scope, name.to_ascii_lowercase()), (at, false));
                    }
                }
                inverse
            }
            Op::DeleteDefinedName { name, scope } => {
                crate::xlsx_ops::conditional_formats::ensure_conditional_formats_allow_edit(self.wb, op)?;
                let existing = defined_name_index(self.wb, name, *scope)?;
                self.names = None;
                delete_defined_name(self.wb, existing, snapshot)
            }
            _ => {
                self.names = None;
                self.in_name_run = false;
                apply_in_place_with_cell_restoration(self.wb, op, self.restore_cells)?
            }
        };
        visit(&inverse.0);
        self.in_name_run = matches!(op, Op::SetDefinedName { .. } | Op::DeleteDefinedName { .. });
        if let Some(per_op) = &mut self.per_op {
            per_op.push(inverse.0);
        }
        Ok(())
    }

    /// The inverse of every op applied: replayed in order, it restores the workbook as it was
    /// before the first.
    pub fn finish(self) -> Vec<Op> {
        let mut inverse = Vec::new();
        for chunk in self.per_op.into_iter().flatten().rev() {
            inverse.extend(chunk);
        }
        inverse
    }
}

fn ranges_intersect(left: CellRange, right: CellRange) -> bool {
    left.start.row <= right.end.row
        && left.end.row >= right.start.row
        && left.start.col <= right.end.col
        && left.end.col >= right.start.col
}

/// remap an address through a structural op; `None` when it falls inside a
/// deleted span. non-structural ops leave the address unchanged.
pub fn remap_ref(at: CellRef, structural_op: &Op) -> Option<CellRef> {
    match *structural_op {
        Op::InsertRows { at: p, count, .. } => {
            shift_row(at, |r| insert_axis(r, p, count, MAX_ROWS))
        }
        Op::DeleteRows { at: p, count, .. } => shift_row(at, |r| delete_axis(r, p, count)),
        Op::InsertCols { at: p, count, .. } => {
            shift_col(at, |c| insert_axis(c, p, count, MAX_COLS))
        }
        Op::DeleteCols { at: p, count, .. } => shift_col(at, |c| delete_axis(c, p, count)),
        Op::MoveRows {
            row: p,
            count,
            before,
            ..
        } => shift_row(at, |r| Some(move_axis(r, p, count, before))),
        Op::MoveCols {
            col: p,
            count,
            before,
            ..
        } => shift_col(at, |c| Some(move_axis(c, p, count, before))),
        _ => Some(at),
    }
}

/// The index `index` takes after moving the `count` tracks at `at` to sit
/// immediately before `before`, all in pre-move coordinates. The run and the
/// tracks it passes close up behind it; everything outside shifts by the run
/// width at most. `before` inside `at..=at + count` is a no-op.
pub(crate) fn move_axis(index: u32, at: u32, count: u32, before: u32) -> u32 {
    let end = at.saturating_add(count);
    if count == 0 || (before >= at && before <= end) {
        return index;
    }
    if before > end {
        let target = before - count;
        if index < at {
            index
        } else if index < end {
            index + (target - at)
        } else if index < before {
            index - count
        } else {
            index
        }
    } else if index < before {
        index
    } else if index < at {
        index + count
    } else if index < end {
        index - at + before
    } else {
        index
    }
}

/// remap both corners of a range; `None` if either corner is deleted.
fn remap_range(range: CellRange, op: &Op) -> Option<CellRange> {
    let start = remap_ref(range.start, op)?;
    let end = remap_ref(range.end, op)?;
    Some(CellRange::new(start, end))
}

/// index shift under an insert at `p` of `count`. indices at or after `p` move
/// up by `count`; anything pushed past `limit` is dropped (`None`).
fn insert_axis(idx: u32, p: u32, count: u32, limit: u32) -> Option<u32> {
    if idx < p {
        return Some(idx);
    }
    let shifted = u64::from(idx) + u64::from(count);
    if shifted > u64::from(limit - 1) {
        None
    } else {
        Some(shifted as u32)
    }
}

/// index shift under a delete at `p` of `count`. indices inside `[p, p+count)`
/// are deleted (`None`); later indices move down by `count`.
fn delete_axis(idx: u32, p: u32, count: u32) -> Option<u32> {
    if idx < p {
        Some(idx)
    } else if idx < p.saturating_add(count) {
        None
    } else {
        Some(idx - count)
    }
}

fn shift_row(mut at: CellRef, f: impl Fn(u32) -> Option<u32>) -> Option<CellRef> {
    at.row = f(at.row)?;
    Some(at)
}

fn shift_col(mut at: CellRef, f: impl Fn(u32) -> Option<u32>) -> Option<CellRef> {
    at.col = f(at.col)?;
    Some(at)
}

fn insert_rows(
    wb: &mut Workbook,
    sheet: SheetId,
    at: RowId,
    count: u32,
    op: &Op,
) -> Result<InvertedOp, OpError> {
    wb.sheet(sheet).ok_or(OpError::SheetNotFound(sheet))?;
    let restores = remap_formulas(wb, op)?;
    let defined_name_restore = remap_defined_names(wb, op)?;
    let chart_restores = remap_charts(wb, op)?;
    let hyperlink_restores = remap_hyperlink_locations(wb, op);
    let s = sheet_mut(wb, sheet)?;
    let old_hyperlinks = s.hyperlinks.clone();
    let dropped = shift_cells(s, op);
    let old_row_styles = s.row_styles.clone();
    let inherited = at
        .checked_sub(1)
        .and_then(|row| s.row_styles.get(&row))
        .copied();
    let retained = s
        .row_styles
        .keys()
        .filter(|&&row| insert_axis(row, at, count, MAX_ROWS).is_some())
        .count();
    let added = if inherited.is_some() {
        count.min(MAX_ROWS.saturating_sub(at)) as usize
    } else {
        0
    };
    if retained.saturating_add(added) > crate::xlsx_model::workbook::MAX_ROW_STYLES {
        return Err(OpError::InvalidStyle("row style count exceeded cap".into()));
    }
    s.row_styles = std::mem::take(&mut s.row_styles)
        .into_iter()
        .filter_map(|(row, style)| insert_axis(row, at, count, MAX_ROWS).map(|row| (row, style)))
        .collect();
    if let Some(style) = inherited {
        for row in at..at.saturating_add(count).min(MAX_ROWS) {
            s.row_styles.insert(row, style);
        }
    }
    let overflow = drop_dimensions_past_grid(
        &mut s.row_heights,
        &mut s.hidden_row_heights,
        at,
        count,
        MAX_ROWS,
    );
    shift_row_heights_up(s, at, count);
    remap_merges_keep(s, op);
    remap_hyperlinks(s, op);
    let auto_filter_restore = remap_auto_filter(s, sheet, op);

    let mut inv = vec![Op::DeleteRows { sheet, at, count }];
    inv.extend(
        overflow
            .into_iter()
            .map(|(row, height, hidden_height)| Op::RestoreRowDimension {
                sheet,
                row,
                height,
                hidden_height,
            }),
    );
    if !old_row_styles.is_empty() {
        inv.push(Op::RestoreRowStyles {
            sheet,
            styles: old_row_styles,
        });
    }
    for (r, c) in dropped {
        inv.push(Op::SetCell {
            sheet,
            at: r,
            cell: CellState::from(&c),
        });
    }
    inv.push(Op::SetHyperlinks {
        sheet,
        hyperlinks: old_hyperlinks,
    });
    inv.extend(auto_filter_restore);
    inv.extend(restores);
    inv.extend(defined_name_restore);
    inv.extend(chart_restores);
    inv.extend(hyperlink_restores);
    Ok(InvertedOp(inv))
}

fn delete_rows(
    wb: &mut Workbook,
    sheet: SheetId,
    at: RowId,
    count: u32,
    op: &Op,
) -> Result<InvertedOp, OpError> {
    wb.sheet(sheet).ok_or(OpError::SheetNotFound(sheet))?;
    let restores = remap_formulas(wb, op)?;
    let defined_name_restore = remap_defined_names(wb, op)?;
    let chart_restores = remap_charts(wb, op)?;
    let hyperlink_restores = remap_hyperlink_locations(wb, op);
    let s = sheet_mut(wb, sheet)?;
    let old_hyperlinks = s.hyperlinks.clone();
    let deleted = shift_cells(s, op);
    let old_row_styles = s.row_styles.clone();
    s.row_styles = std::mem::take(&mut s.row_styles)
        .into_iter()
        .filter_map(|(row, style)| delete_axis(row, at, count).map(|row| (row, style)))
        .collect();
    let dropped_heights = shift_row_heights_down(s, at, count);
    let dropped_hidden = shift_number_map_down(&mut s.hidden_row_heights, at, count)
        .into_iter()
        .collect::<BTreeMap<_, _>>();
    let dropped_merges = remap_merges_drop(s, op);
    remap_hyperlinks(s, op);
    let auto_filter_restore = remap_auto_filter(s, sheet, op);

    let mut inv = Vec::new();
    if !old_row_styles.is_empty() {
        // the restore after the insert sets the map, so the insert must neither
        // inherit nor count rows against the cap
        inv.push(Op::RestoreRowStyles {
            sheet,
            styles: BTreeMap::new(),
        });
    }
    inv.push(Op::InsertRows { sheet, at, count });
    if !old_row_styles.is_empty() {
        inv.push(Op::RestoreRowStyles {
            sheet,
            styles: old_row_styles,
        });
    }
    for (r, c) in deleted {
        inv.push(Op::SetCell {
            sheet,
            at: r,
            cell: CellState::from(&c),
        });
    }
    for (row, h) in dropped_heights {
        inv.push(Op::RestoreRowDimension {
            sheet,
            row,
            height: Some(h),
            hidden_height: dropped_hidden.get(&row).copied(),
        });
    }
    for range in dropped_merges {
        inv.push(Op::MergeCells { sheet, range });
    }
    inv.push(Op::SetHyperlinks {
        sheet,
        hyperlinks: old_hyperlinks,
    });
    inv.extend(auto_filter_restore);
    inv.extend(restores);
    inv.extend(defined_name_restore);
    inv.extend(chart_restores);
    inv.extend(hyperlink_restores);
    Ok(InvertedOp(inv))
}

fn insert_cols(
    wb: &mut Workbook,
    sheet: SheetId,
    at: ColId,
    count: u32,
    op: &Op,
) -> Result<InvertedOp, OpError> {
    wb.sheet(sheet).ok_or(OpError::SheetNotFound(sheet))?;
    let restores = remap_formulas(wb, op)?;
    let defined_name_restore = remap_defined_names(wb, op)?;
    let chart_restores = remap_charts(wb, op)?;
    let hyperlink_restores = remap_hyperlink_locations(wb, op);
    let s = sheet_mut(wb, sheet)?;
    let old_hyperlinks = s.hyperlinks.clone();
    let old_col_styles = s.col_styles.clone();
    let dropped = shift_cells(s, op);
    let within_run = run_around(&s.col_widths, &s.hidden_col_widths, at);
    let overflow = drop_dimensions_past_grid(
        &mut s.col_widths,
        &mut s.hidden_col_widths,
        at,
        count,
        MAX_COLS,
    );
    shift_col_widths_up(s, at, count);
    if let Some((width, hidden)) = within_run {
        for col in at..at.saturating_add(count).min(MAX_COLS) {
            s.col_widths.insert(col, width);
            if let Some(hidden) = hidden {
                s.hidden_col_widths.insert(col, hidden);
            }
        }
    }
    shift_col_styles_up(s, at, count);
    remap_merges_keep(s, op);
    remap_hyperlinks(s, op);
    let auto_filter_restore = remap_auto_filter(s, sheet, op);

    let mut inv = vec![Op::DeleteCols { sheet, at, count }];
    inv.extend(
        overflow
            .into_iter()
            .map(|(col, width, hidden_width)| Op::RestoreColDimension {
                sheet,
                col,
                width,
                hidden_width,
            }),
    );
    if !old_col_styles.is_empty() {
        inv.push(Op::RestoreColStyles {
            sheet,
            styles: old_col_styles,
        });
    }
    for (r, c) in dropped {
        inv.push(Op::SetCell {
            sheet,
            at: r,
            cell: CellState::from(&c),
        });
    }
    inv.push(Op::SetHyperlinks {
        sheet,
        hyperlinks: old_hyperlinks,
    });
    inv.extend(auto_filter_restore);
    inv.extend(restores);
    inv.extend(defined_name_restore);
    inv.extend(chart_restores);
    inv.extend(hyperlink_restores);
    Ok(InvertedOp(inv))
}

fn delete_cols(
    wb: &mut Workbook,
    sheet: SheetId,
    at: ColId,
    count: u32,
    op: &Op,
) -> Result<InvertedOp, OpError> {
    wb.sheet(sheet).ok_or(OpError::SheetNotFound(sheet))?;
    let restores = remap_formulas(wb, op)?;
    let defined_name_restore = remap_defined_names(wb, op)?;
    let chart_restores = remap_charts(wb, op)?;
    let hyperlink_restores = remap_hyperlink_locations(wb, op);
    let s = sheet_mut(wb, sheet)?;
    let old_hyperlinks = s.hyperlinks.clone();
    let old_col_styles = s.col_styles.clone();
    let deleted = shift_cells(s, op);
    let dropped_widths = shift_col_widths_down(s, at, count);
    let dropped_hidden = shift_number_map_down(&mut s.hidden_col_widths, at, count)
        .into_iter()
        .collect::<BTreeMap<_, _>>();
    shift_col_styles_down(s, at, count);
    let dropped_merges = remap_merges_drop(s, op);
    remap_hyperlinks(s, op);
    let auto_filter_restore = remap_auto_filter(s, sheet, op);

    let mut inv = vec![Op::InsertCols { sheet, at, count }];
    if !old_col_styles.is_empty() {
        inv.push(Op::RestoreColStyles {
            sheet,
            styles: old_col_styles,
        });
    }
    for (r, c) in deleted {
        inv.push(Op::SetCell {
            sheet,
            at: r,
            cell: CellState::from(&c),
        });
    }
    for (col, w) in dropped_widths {
        inv.push(Op::RestoreColDimension {
            sheet,
            col,
            width: Some(w),
            hidden_width: dropped_hidden.get(&col).copied(),
        });
    }
    for range in dropped_merges {
        inv.push(Op::MergeCells { sheet, range });
    }
    inv.push(Op::SetHyperlinks {
        sheet,
        hyperlinks: old_hyperlinks,
    });
    inv.extend(auto_filter_restore);
    inv.extend(restores);
    inv.extend(defined_name_restore);
    inv.extend(chart_restores);
    inv.extend(hyperlink_restores);
    Ok(InvertedOp(inv))
}

/// remap every occupied cell through `op` in place. returns the cells whose
/// address was dropped, for the inverse.
fn shift_cells(s: &mut Sheet, op: &Op) -> Vec<(CellRef, Cell)> {
    s.remap_cells(|at| remap_ref(at, op))
}

/// The size of the run an insert at `at` lands inside: the entries either side of it, when they are
/// equal. Columns inserted there take it, so a run (a whole-sheet one included) stays whole, with the
/// left column's remembered hidden size. The decision reads sizes only: an authority that does not
/// hold remembered hidden sizes replays the same op to the same sizes.
fn run_around(
    sizes: &BTreeMap<u32, f64>,
    hidden: &BTreeMap<u32, f64>,
    at: u32,
) -> Option<(f64, Option<f64>)> {
    let before = at.checked_sub(1)?;
    let size = *sizes.get(&before)?;
    (sizes.get(&at) == Some(&size)).then(|| (size, hidden.get(&before).copied()))
}

/// The sizes an insert would push past the grid's last row or column: formatting only, so they are
/// dropped, as Excel drops them, and returned for the inverse to restore.
fn drop_dimensions_past_grid(
    sizes: &mut BTreeMap<u32, f64>,
    hidden: &mut BTreeMap<u32, f64>,
    at: u32,
    count: u32,
    max: u32,
) -> Vec<(u32, Option<f64>, Option<f64>)> {
    let from = at.max(max.saturating_sub(count));
    let keys = sizes
        .range(from..)
        .chain(hidden.range(from..))
        .map(|(&key, _)| key)
        .collect::<std::collections::BTreeSet<_>>();
    keys.into_iter()
        .map(|key| (key, sizes.remove(&key), hidden.remove(&key)))
        .collect()
}
/// one axis of a whole-track move.
#[derive(Clone, Copy, PartialEq, Eq)]
enum MoveAxis {
    Row,
    Col,
}

impl MoveAxis {
    fn limit(self) -> u32 {
        match self {
            Self::Row => MAX_ROWS,
            Self::Col => MAX_COLS,
        }
    }

    fn tracks(self, at: u32, count: u32) -> CellRange {
        match self {
            Self::Row => CellRange::new(
                CellRef::new(at, 0),
                CellRef::new(at.saturating_add(count.saturating_sub(1)), MAX_COLS - 1),
            ),
            Self::Col => CellRange::new(
                CellRef::new(0, at),
                CellRef::new(MAX_ROWS - 1, at.saturating_add(count.saturating_sub(1))),
            ),
        }
    }

    fn interval(self, range: CellRange) -> (u32, u32) {
        match self {
            Self::Row => (range.start.row, range.end.row),
            Self::Col => (range.start.col, range.end.col),
        }
    }

    /// `range` with its span on this axis set to `first..=last`.
    fn with_interval(self, range: CellRange, first: u32, last: u32) -> CellRange {
        match self {
            Self::Row => CellRange::new(
                CellRef::new(first, range.start.col),
                CellRef::new(last, range.end.col),
            ),
            Self::Col => CellRange::new(
                CellRef::new(range.start.row, first),
                CellRef::new(range.end.row, last),
            ),
        }
    }
}

/// A run that carries an array's anchor also carries the array. Recalculation
/// may have grown the rectangle past the run since the last move, and the
/// cells past it are spill results, not the array's authored extent: retire
/// them, then clip the rectangle to the run so it travels with its anchor
/// instead of claiming addresses the move leaves behind. Recalculation rebuilds
/// the rectangle at the destination, and the move's mirror rebuilds it at the
/// origin with nothing left in the retired cells.
/// Retired cells, and the authored and clipped extents of each touched array.
type ClippedArrays = (Vec<(CellRef, Cell)>, Vec<(CellRef, CellRange, CellRange)>);

fn clip_arrays_to_moved_run(s: &mut Sheet, axis: MoveAxis, at: u32, count: u32) -> ClippedArrays {
    let end = at.saturating_add(count);
    let mut plan = Vec::new();
    for (anchor, spill) in s.array_formulas() {
        let (first, last) = axis.interval(spill);
        if first < at || first >= end || last < end {
            continue;
        }
        let overflow = match axis {
            MoveAxis::Row => CellRange::new(
                CellRef::new(end, spill.start.col),
                CellRef::new(last, spill.end.col),
            ),
            MoveAxis::Col => CellRange::new(
                CellRef::new(spill.start.row, end),
                CellRef::new(spill.end.row, last),
            ),
        };
        // the retired cells can hold authored results (a static array keeps its
        // values in its other cells); the inverse returns them, so an undo puts
        // back exactly what the move dropped.
        let retired: Vec<(CellRef, Cell)> = s
            .cells_in_range(overflow)
            .filter(|(_, cell)| {
                cell.formula
                    .as_deref()
                    .is_none_or(|formula| formula.trim().is_empty())
            })
            .map(|(at, cell)| (at, cell.clone()))
            .collect();
        plan.push((
            anchor,
            spill,
            axis.with_interval(spill, first, end - 1),
            retired,
        ));
    }
    let mut retired = Vec::new();
    let mut rects = Vec::new();
    for (anchor, original, spill, dropped) in plan {
        for (at, _) in &dropped {
            s.set_calculated_value(*at, CellValue::Empty);
        }
        retired.extend(dropped);
        rects.push((anchor, original, spill));
        s.set_array_formula(anchor, spill);
    }
    (retired, rects)
}

/// Validate a track move and refuse it when a merge, an array formula or a
/// table cannot follow. Returns `true` when the move is a no-op. Nothing is
/// mutated here.
fn ensure_move_tracks_ok(
    wb: &Workbook,
    sheet: SheetId,
    axis: MoveAxis,
    at: u32,
    count: u32,
    before: u32,
) -> Result<bool, OpError> {
    let limit = axis.limit();
    let sheet_ref = wb.sheet(sheet).ok_or(OpError::SheetNotFound(sheet))?;
    let end = at
        .checked_add(count)
        .ok_or_else(|| OpError::MoveNotSupported {
            sheet,
            reason: "the source run is outside the worksheet".into(),
        })?;
    if end > limit || before > limit {
        return Err(OpError::MoveNotSupported {
            sheet,
            reason: "the run or its destination is outside the worksheet".into(),
        });
    }
    if count == 0 || (before >= at && before <= end) {
        return Ok(true);
    }
    let target = if before > end { before - count } else { before };
    // Every track the permutation touches: the run, the tracks it steps over,
    // and the gap it opens where it lands.
    let (affected_at, affected_count) = if before > end {
        (at, before - at)
    } else {
        (before, end - before)
    };
    let affected = axis.tracks(affected_at, affected_count);
    let mut bounds = vec![0, at, end, before, limit];
    bounds.sort_unstable();
    bounds.dedup();
    for merge in &sheet_ref.merges {
        let (first, last) = axis.interval(*merge);
        let contained = bounds
            .windows(2)
            .any(|segment| first >= segment[0] && last < segment[1]);
        if !contained {
            return Err(OpError::MoveNotSupported {
                sheet,
                reason: format!("merged range {} crosses the moved tracks", merge.to_a1()),
            });
        }
    }
    // An array formula owns its whole rectangle: the saved span is remapped as
    // one block, so a move that tears a row or column out from between the
    // others would leave it claiming cells that no longer hold its results.
    // A run that carries the anchor is the one exception: recalculation may
    // have grown the rectangle past the run since the last move, and those
    // cells are spill results, not the array's authored extent.
    // [`clip_arrays_to_moved_run`] retires them and clips the rectangle to the
    // run before the cells move, which leaves the move exactly invertible.
    for (anchor, spill) in sheet_ref.array_formulas() {
        let (first, last) = axis.interval(spill);
        let contained = bounds
            .windows(2)
            .any(|segment| first >= segment[0] && last < segment[1]);
        let carried = first >= at && first < end;
        if !contained && !carried {
            return Err(OpError::MoveNotSupported {
                sheet,
                reason: format!(
                    "array formula {} spanning {} crosses the moved tracks",
                    anchor.to_a1(),
                    spill.to_a1()
                ),
            });
        }
    }
    for table in &wb.tables {
        if table.sheet == sheet && table.range.overlaps(&affected) {
            return Err(OpError::MoveNotSupported {
                sheet,
                reason: format!("table {} covers the moved tracks", table.name),
            });
        }
    }
    let destination = axis.tracks(target, count);
    crate::xlsx_ops::conditional_formats::ensure_conditional_formats_allow_move(
        wb,
        sheet,
        affected,
        destination,
    )?;
    Ok(false)
}

/// The op that undoes `op`: the same run moved back across the tracks it
/// skipped, with `before` expressed in the moved sheet's coordinates.
fn mirror_move(op: &Op) -> Op {
    match *op {
        Op::MoveCols {
            sheet,
            col,
            count,
            before,
        } => {
            let target = if before > col.saturating_add(count) {
                before - count
            } else {
                before
            };
            let before = if before > col.saturating_add(count) {
                col
            } else {
                col.saturating_add(count)
            };
            Op::MoveCols {
                sheet,
                col: target,
                count,
                before,
            }
        }
        Op::MoveRows {
            sheet,
            row,
            count,
            before,
        } => {
            let target = if before > row.saturating_add(count) {
                before - count
            } else {
                before
            };
            let before = if before > row.saturating_add(count) {
                row
            } else {
                row.saturating_add(count)
            };
            Op::MoveRows {
                sheet,
                row: target,
                count,
                before,
            }
        }
        _ => unreachable!("mirror_move is only called for track moves"),
    }
}

/// Move every key of a per-track number map through the same permutation.
fn permute_number_map(map: &mut BTreeMap<u32, f64>, at: u32, count: u32, before: u32) {
    *map = std::mem::take(map)
        .into_iter()
        .map(|(track, value)| (move_axis(track, at, count, before), value))
        .collect();
}

/// Column style runs through a move. Runs are cut at every discontinuity of
/// the permutation, mapped, then merged when neighbours end up adjacent.
fn moved_col_styles(
    runs: &[crate::xlsx_model::ColStyle],
    at: u32,
    count: u32,
    before: u32,
) -> Vec<crate::xlsx_model::ColStyle> {
    let mut pieces = Vec::new();
    for run in runs {
        if run.first > run.last {
            continue;
        }
        let mut cuts = vec![run.first, run.last.saturating_add(1)];
        for cut in [at, at.saturating_add(count), before] {
            if cut > run.first && cut <= run.last {
                cuts.push(cut);
            }
        }
        cuts.sort_unstable();
        cuts.dedup();
        for pair in cuts.windows(2) {
            let (first, end) = (pair[0], pair[1]);
            if first >= end {
                continue;
            }
            pieces.push(crate::xlsx_model::ColStyle {
                first: move_axis(first, at, count, before),
                last: move_axis(end - 1, at, count, before),
                xf: run.xf,
            });
        }
    }
    pieces.sort_by_key(|run| run.first);
    let mut out: Vec<crate::xlsx_model::ColStyle> = Vec::with_capacity(pieces.len());
    for run in pieces {
        match out.last_mut() {
            Some(last) if last.xf == run.xf && last.last.saturating_add(1) == run.first => {
                last.last = run.last;
            }
            _ => out.push(run),
        }
    }
    out
}

fn move_cols(
    wb: &mut Workbook,
    sheet: SheetId,
    at: ColId,
    count: u32,
    before: ColId,
    op: &Op,
) -> Result<InvertedOp, OpError> {
    if ensure_move_tracks_ok(wb, sheet, MoveAxis::Col, at, count, before)? {
        return Ok(InvertedOp(Vec::new()));
    }
    let restores = remap_formulas(wb, op)?;
    let defined_name_restore = remap_defined_names(wb, op)?;
    let chart_restores = remap_charts(wb, op)?;
    let hyperlink_restores = remap_hyperlink_locations(wb, op);
    let s = sheet_mut(wb, sheet)?;
    let old_hyperlinks = s.hyperlinks.clone();
    let old_col_styles = s.col_styles.clone();
    // An array anchor the move relocates can be grown by a recalculation that
    // lands after the move was recorded. Its inverse clips that grown rectangle
    // back to the extent this move leaves before the mirror runs, so the
    // containment guard sees the rectangle the forward move actually produced.
    let moved_arrays: Vec<CellRef> = s
        .array_formulas()
        .filter_map(|(anchor, _)| {
            let moved = remap_ref(anchor, op).expect("a track move is total");
            (moved != anchor).then_some(moved)
        })
        .collect();
    let (clipped, clipped_rects) = clip_arrays_to_moved_run(s, MoveAxis::Col, at, count);
    s.remap_cells(|cell| Some(remap_ref(cell, op).expect("a track move is total")));
    permute_number_map(&mut s.col_widths, at, count, before);
    permute_number_map(&mut s.hidden_col_widths, at, count, before);
    let normalized_styles = s.col_style_runs();
    s.col_styles = moved_col_styles(&normalized_styles, at, count, before);
    remap_merges_keep(s, op);
    remap_hyperlinks(s, op);
    let auto_filter_restore = remap_auto_filter(s, sheet, op);

    let mut inv: Vec<Op> = moved_arrays
        .into_iter()
        .filter_map(|anchor| {
            s.array_formula(anchor).map(|spill| Op::ClipArrayFormula {
                sheet,
                anchor,
                spill,
            })
        })
        .collect();
    inv.push(mirror_move(op));
    inv.extend(
        clipped_rects
            .into_iter()
            .map(|(anchor, original, _)| Op::RestoreArrayFormula {
                sheet,
                anchor,
                spill: original,
            }),
    );
    inv.extend(clipped.into_iter().map(|(at, cell)| Op::SetCell {
        sheet,
        at,
        cell: CellState::from(&cell),
    }));
    if !old_col_styles.is_empty() {
        inv.push(Op::RestoreColStyles {
            sheet,
            styles: old_col_styles,
        });
    }
    inv.push(Op::SetHyperlinks {
        sheet,
        hyperlinks: old_hyperlinks,
    });
    inv.extend(auto_filter_restore);
    inv.extend(restores);
    inv.extend(defined_name_restore);
    inv.extend(chart_restores);
    inv.extend(hyperlink_restores);
    Ok(InvertedOp(inv))
}

fn move_rows(
    wb: &mut Workbook,
    sheet: SheetId,
    at: RowId,
    count: u32,
    before: RowId,
    op: &Op,
) -> Result<InvertedOp, OpError> {
    if ensure_move_tracks_ok(wb, sheet, MoveAxis::Row, at, count, before)? {
        return Ok(InvertedOp(Vec::new()));
    }
    let restores = remap_formulas(wb, op)?;
    let defined_name_restore = remap_defined_names(wb, op)?;
    let chart_restores = remap_charts(wb, op)?;
    let hyperlink_restores = remap_hyperlink_locations(wb, op);
    let s = sheet_mut(wb, sheet)?;
    let old_hyperlinks = s.hyperlinks.clone();
    let old_row_styles = s.row_styles.clone();
    // An array anchor the move relocates can be grown by a recalculation that
    // lands after the move was recorded. Its inverse clips that grown rectangle
    // back to the extent this move leaves before the mirror runs, so the
    // containment guard sees the rectangle the forward move actually produced.
    let moved_arrays: Vec<CellRef> = s
        .array_formulas()
        .filter_map(|(anchor, _)| {
            let moved = remap_ref(anchor, op).expect("a track move is total");
            (moved != anchor).then_some(moved)
        })
        .collect();
    let (clipped, clipped_rects) = clip_arrays_to_moved_run(s, MoveAxis::Row, at, count);
    s.remap_cells(|cell| Some(remap_ref(cell, op).expect("a track move is total")));
    permute_number_map(&mut s.row_heights, at, count, before);
    permute_number_map(&mut s.hidden_row_heights, at, count, before);
    s.row_styles = std::mem::take(&mut s.row_styles)
        .into_iter()
        .map(|(row, xf)| (move_axis(row, at, count, before), xf))
        .collect();
    remap_merges_keep(s, op);
    remap_hyperlinks(s, op);
    let auto_filter_restore = remap_auto_filter(s, sheet, op);

    let mut inv: Vec<Op> = moved_arrays
        .into_iter()
        .filter_map(|anchor| {
            s.array_formula(anchor).map(|spill| Op::ClipArrayFormula {
                sheet,
                anchor,
                spill,
            })
        })
        .collect();
    inv.push(mirror_move(op));
    inv.extend(
        clipped_rects
            .into_iter()
            .map(|(anchor, original, _)| Op::RestoreArrayFormula {
                sheet,
                anchor,
                spill: original,
            }),
    );
    inv.extend(clipped.into_iter().map(|(at, cell)| Op::SetCell {
        sheet,
        at,
        cell: CellState::from(&cell),
    }));
    if !old_row_styles.is_empty() {
        inv.push(Op::RestoreRowStyles {
            sheet,
            styles: old_row_styles,
        });
    }
    inv.push(Op::SetHyperlinks {
        sheet,
        hyperlinks: old_hyperlinks,
    });
    inv.extend(auto_filter_restore);
    inv.extend(restores);
    inv.extend(defined_name_restore);
    inv.extend(chart_restores);
    inv.extend(hyperlink_restores);
    Ok(InvertedOp(inv))
}

fn shift_row_heights_up(s: &mut Sheet, at: RowId, count: u32) {
    shift_number_map_up(&mut s.row_heights, at, count);
    shift_number_map_up(&mut s.hidden_row_heights, at, count);
}

fn shift_number_map_up(map: &mut BTreeMap<u32, f64>, at: u32, count: u32) {
    let shifted: BTreeMap<u32, f64> = map
        .iter()
        .map(|(&row, &h)| {
            (
                if row >= at {
                    row.saturating_add(count)
                } else {
                    row
                },
                h,
            )
        })
        .collect();
    *map = shifted;
}

fn shift_row_heights_down(s: &mut Sheet, at: RowId, count: u32) -> Vec<(RowId, f64)> {
    shift_number_map_down(&mut s.row_heights, at, count)
}

fn shift_number_map_down(map: &mut BTreeMap<u32, f64>, at: u32, count: u32) -> Vec<(u32, f64)> {
    let mut kept = BTreeMap::new();
    let mut dropped = Vec::new();
    for (&row, &h) in map.iter() {
        if row < at {
            kept.insert(row, h);
        } else if row >= at.saturating_add(count) {
            kept.insert(row - count, h);
        } else {
            dropped.push((row, h));
        }
    }
    *map = kept;
    dropped
}

fn shift_col_widths_up(s: &mut Sheet, at: ColId, count: u32) {
    shift_number_map_up(&mut s.col_widths, at, count);
    shift_number_map_up(&mut s.hidden_col_widths, at, count);
}

fn shift_col_widths_down(s: &mut Sheet, at: ColId, count: u32) -> Vec<(ColId, f64)> {
    shift_number_map_down(&mut s.col_widths, at, count)
}

fn shift_col_styles_up(s: &mut Sheet, at: ColId, count: u32) {
    if count == 0 {
        return;
    }
    let inherited = at.checked_sub(1).and_then(|col| s.col_style(col));
    s.col_styles.retain_mut(|run| {
        if run.last < at {
            return true;
        }
        if run.first >= at {
            let Some(first) = insert_axis(run.first, at, count, MAX_COLS) else {
                return false;
            };
            run.first = first;
        }
        run.last = run.last.saturating_add(count).min(MAX_COLS - 1);
        true
    });
    if let Some(xf) = inherited
        && at < MAX_COLS
        && s.col_style(at) != Some(xf)
    {
        s.col_styles.push(crate::xlsx_model::ColStyle {
            first: at,
            last: at.saturating_add(count - 1).min(MAX_COLS - 1),
            xf,
        });
    }
}

fn shift_col_styles_down(s: &mut Sheet, at: ColId, count: u32) {
    let end = at.saturating_add(count);
    s.col_styles.retain_mut(|run| {
        if run.first >= at && run.last < end {
            return false;
        }
        if run.first >= end {
            run.first -= count;
        } else if run.first >= at {
            run.first = at;
        }
        if run.last >= end {
            run.last -= count;
        } else if run.last >= at {
            run.last = at - 1;
        }
        true
    });
}

/// remap merges under an insert (no corner is ever deleted).
fn remap_merges_keep(s: &mut Sheet, op: &Op) {
    let remapped: Vec<CellRange> = s
        .merges
        .iter()
        .filter_map(|m| remap_range(*m, op))
        .collect();
    s.merges = remapped;
}

/// remap merges under a delete; any merge with a deleted corner is dropped and
/// returned for the inverse to restore.
fn remap_merges_drop(s: &mut Sheet, op: &Op) -> Vec<CellRange> {
    let mut kept = Vec::new();
    let mut dropped = Vec::new();
    for m in &s.merges {
        match remap_range(*m, op) {
            Some(nm) => kept.push(nm),
            None => dropped.push(*m),
        }
    }
    s.merges = kept;
    dropped
}

fn remap_hyperlinks(sheet: &mut Sheet, op: &Op) {
    sheet.hyperlinks = sheet
        .hyperlinks
        .drain(..)
        .filter_map(|mut hyperlink| {
            hyperlink.range = remap_hyperlink_range(hyperlink.range, op)?;
            Some(hyperlink)
        })
        .collect();
}

/// Each sheet's hyperlinks after a sheet rename, for the sheets it changes.
/// Nothing is written yet, so a refused rename leaves every sheet as it was.
fn renamed_hyperlink_locations(
    wb: &Workbook,
    old_name: &str,
    new_name: &str,
) -> Result<Vec<(usize, Vec<Hyperlink>)>, OpError> {
    let mut renamed = Vec::new();
    for (index, sheet) in wb.sheets.iter().enumerate() {
        let mut changed = false;
        let mut hyperlinks = sheet.hyperlinks.clone();
        for hyperlink in &mut hyperlinks {
            let Some(location) = &hyperlink.location else {
                continue;
            };
            let rewritten = rename_hyperlink_location(location, old_name, new_name)?;
            if rewritten != *location {
                hyperlink.location = Some(rewritten);
                changed = true;
            }
        }
        if changed {
            renamed.push((index, hyperlinks));
        }
    }
    Ok(renamed)
}

/// Writes [`renamed_hyperlink_locations`] and returns the ops restoring them.
fn set_hyperlink_locations(wb: &mut Workbook, renamed: Vec<(usize, Vec<Hyperlink>)>) -> Vec<Op> {
    renamed
        .into_iter()
        .map(|(index, hyperlinks)| Op::SetHyperlinks {
            sheet: SheetId(index as u32),
            hyperlinks: std::mem::replace(&mut wb.sheets[index].hyperlinks, hyperlinks),
        })
        .collect()
}

fn remove_sheet(wb: &mut Workbook, index: usize) -> Result<InvertedOp, OpError> {
    if index >= wb.sheets.len() {
        return Err(OpError::SheetIndexOutOfRange(index));
    }
    let order_before = wb
        .sheets
        .iter()
        .map(|sheet| sheet.name.clone())
        .collect::<Vec<_>>();
    let removed_name = wb.sheets[index].name.clone();
    crate::xlsx_ops::remap::ensure_sheet_edit_references_rewritable(
        wb,
        &removed_name,
        Some((index, &order_before)),
    )?;
    let dropped_tables = wb
        .tables
        .iter()
        .filter(|table| table.sheet.0 as usize == index)
        .map(|table| table.name.clone())
        .collect::<Vec<_>>();
    let lost = |text: &str| {
        let tables = crate::xlsx_ops::remap::remove_table_references(text, &dropped_tables, &order_before);
        crate::xlsx_model::sheet_qualifier::remove_sheet_references(
            tables.as_deref().unwrap_or(text),
            &removed_name,
            &order_before,
        )
        .or(tables)
    };
    crate::xlsx_ops::remap::ensure_table_references_rewritable(wb, index, &dropped_tables, &order_before)?;
    let cell_edits = crate::xlsx_ops::remap::removed_sheet_cell_edits(wb, index, &lost)?;
    let formats = crate::xlsx_ops::remap::rewritten_conditional_formats(
        wb,
        Some(index),
        &|formula| {
            if crate::xlsx_ops::remap::names_unrewritable_table(formula, &dropped_tables, &order_before) {
                return Err(OpError::InvalidConditionalFormat(
                    "a conditional format names a table on the deleted sheet in a form that cannot be rewritten".into(),
                ));
            }
            Ok(lost(formula).unwrap_or_else(|| formula.to_owned()))
        },
        &|text| lost(text).unwrap_or_else(|| text.to_owned()),
    )?;
    let previous_names = wb.defined_names.clone();
    let mut names = previous_names.clone();
    names.retain(|defined| defined.local_sheet.map(|sheet| sheet.0 as usize) != Some(index));
    for defined in &mut names {
        if let Some(sheet) = defined.local_sheet
            && sheet.0 as usize > index
        {
            defined.local_sheet = Some(SheetId(sheet.0 - 1));
        }
        if let Some(formula) = lost(&defined.formula) {
            defined.formula = formula;
        }
    }
    if defined_names_bytes(&names) > MAX_DEFINED_NAME_BYTES {
        return Err(OpError::TooManyDefinedNames);
    }
    let removed = wb.sheets.remove(index);
    wb.defined_names = names;
    let previous_defined_names = (previous_names != wb.defined_names).then_some(previous_names);
    let previous_tables = wb.tables.clone();
    wb.tables.retain(|table| table.sheet.0 as usize != index);
    for table in &mut wb.tables {
        if table.sheet.0 as usize > index {
            table.sheet = SheetId(table.sheet.0 - 1);
        }
    }
    let previous_tables = (previous_tables != wb.tables).then_some(previous_tables);
    let after = |before: usize| SheetId((if before > index { before - 1 } else { before }) as u32);
    let mut reference_restores = Vec::new();
    for (before, at, formula, previous) in cell_edits {
        let sheet = wb.sheet_mut(after(before)).expect("a remaining sheet");
        if let Some(mut cell) = sheet.cell(at).cloned() {
            cell.formula = Some(formula);
            sheet.set_cell(at, cell);
        }
        reference_restores.push(Op::SetCell {
            sheet: SheetId(before as u32),
            at,
            cell: previous,
        });
    }
    for (SheetId(before), formats) in formats {
        let sheet = wb
            .sheet_mut(after(before as usize))
            .expect("a remaining sheet");
        let previous = std::mem::replace(&mut sheet.conditional_formats, formats);
        reference_restores.push(Op::SetConditionalFormats {
            sheet: SheetId(before),
            formats: previous,
        });
    }
    let chart_restores = strand_chart_refs(wb, &removed.name, &order_before)
        .into_iter()
        .map(|restore| rebase_chart_restore(restore, index))
        .collect::<Vec<_>>();
    let sheet = SheetId(index as u32);
    let mut inv = vec![Op::AddSheet {
        index,
        name: removed.name.clone(),
    }];
    for (at, cell) in removed.iter_cells() {
        inv.push(Op::SetCell {
            sheet,
            at,
            cell: CellState::from(cell),
        });
    }
    for range in &removed.merges {
        inv.push(Op::MergeCells {
            sheet,
            range: *range,
        });
    }
    for (&col, &w) in &removed.col_widths {
        inv.push(Op::RestoreColDimension {
            sheet,
            col,
            width: Some(w),
            hidden_width: removed.hidden_col_widths.get(&col).copied(),
        });
    }
    for (&row, &h) in &removed.row_heights {
        inv.push(Op::RestoreRowDimension {
            sheet,
            row,
            height: Some(h),
            hidden_height: removed.hidden_row_heights.get(&row).copied(),
        });
    }
    if let Some(pane) = removed.freeze_pane {
        inv.push(Op::SetFreezePane {
            sheet,
            pane: Some(pane),
        });
    }
    if removed.auto_filter.is_some() {
        inv.push(Op::RestoreAutoFilter {
            sheet,
            filter: removed.auto_filter,
        });
    }
    if !removed.hyperlinks.is_empty() {
        inv.push(Op::SetHyperlinks {
            sheet,
            hyperlinks: removed.hyperlinks,
        });
    }
    if !removed.col_styles.is_empty() {
        inv.push(Op::RestoreColStyles {
            sheet,
            styles: removed.col_styles,
        });
    }
    if !removed.row_styles.is_empty() {
        inv.push(Op::RestoreRowStyles {
            sheet,
            styles: removed.row_styles,
        });
    }
    if !removed.charts.is_empty() {
        inv.push(Op::SetCharts {
            sheet,
            charts: removed.charts,
        });
    }
    if !removed.conditional_formats.is_empty() {
        inv.push(Op::SetConditionalFormats {
            sheet,
            formats: removed.conditional_formats,
        });
    }
    if let Some(defined_names) = previous_defined_names {
        inv.push(Op::SetDefinedNames { defined_names });
    }
    if let Some(tables) = previous_tables {
        inv.push(Op::SetTables { tables });
    }
    inv.extend(chart_restores);
    inv.extend(reference_restores);
    Ok(InvertedOp(inv))
}

/// Rebases chart restores after sheet insertion.
fn rebase_chart_restore(restore: Op, removed_index: usize) -> Op {
    match restore {
        Op::SetCharts {
            sheet: SheetId(at),
            charts,
        } if at as usize >= removed_index => Op::SetCharts {
            sheet: SheetId(at + 1),
            charts,
        },
        other => other,
    }
}

/// Keeps tables on their own sheets after a sheet is inserted at `index`.
fn shift_tables(wb: &mut Workbook, index: usize) {
    for table in &mut wb.tables {
        if table.sheet.0 as usize >= index {
            table.sheet = SheetId(table.sheet.0 + 1);
        }
    }
}

/// Widens sheet scopes at or after an inserted sheet.
fn shift_defined_name_scopes(wb: &mut Workbook, index: usize) {
    for defined in &mut wb.defined_names {
        if let Some(sheet) = defined.local_sheet
            && sheet.0 as usize >= index
        {
            defined.local_sheet = Some(SheetId(sheet.0 + 1));
        }
    }
}

const CELL_IS_OPERATORS: &[&str] = &[
    "equal",
    "notEqual",
    "greaterThan",
    "lessThan",
    "greaterThanOrEqual",
    "lessThanOrEqual",
    "between",
    "notBetween",
];

#[doc(hidden)]
pub fn validate_conditional_format(
    kind: &str,
    operator: Option<&str>,
    formulas: &[String],
    format: &DifferentialFormat,
) -> Result<Vec<String>, OpError> {
    let invalid = |message: &str| OpError::InvalidConditionalFormat(message.into());
    let expected = match kind {
        "expression" => {
            if operator.is_some() {
                return Err(invalid("expression rules take no operator"));
            }
            1
        }
        "cellIs" => match operator {
            Some(operator) if CELL_IS_OPERATORS.contains(&operator) => {
                if matches!(operator, "between" | "notBetween") {
                    2
                } else {
                    1
                }
            }
            Some(_) => return Err(invalid("unsupported cellIs operator")),
            None => return Err(invalid("cellIs rules require an operator")),
        },
        _ => return Err(invalid("only cellIs and expression rules can be authored")),
    };
    if formulas.len() != expected {
        return Err(invalid("wrong number of formulas for this rule"));
    }
    let mut cleaned = Vec::with_capacity(formulas.len());
    for formula in formulas {
        let valid_xml = formula.chars().all(|ch| {
            matches!(ch, '\u{9}' | '\u{a}' | '\u{d}' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}')
        });
        if !valid_xml {
            return Err(invalid("formulas contain XML 1.0 forbidden characters"));
        }
        let formula = formula.strip_prefix('=').unwrap_or(formula).trim();
        if formula.is_empty() || formula.len() > 8192 {
            return Err(invalid("formulas must be 1 to 8192 characters"));
        }
        cleaned.push(formula.to_owned());
    }
    for color in [&format.font_color, &format.fill].into_iter().flatten() {
        let hex = color.strip_prefix('#').unwrap_or("");
        if hex.len() != 6 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(invalid("colors must be in #RRGGBB format"));
        }
    }
    Ok(cleaned)
}

/// Whether `range` can hold a filter that replaces `previous`, which keeps its
/// filtered columns and sort state through the change.
#[doc(hidden)]
pub fn validate_auto_filter_range(
    range: &CellRange,
    previous: Option<&crate::xlsx_model::AutoFilter>,
) -> Result<(), OpError> {
    if range.start.row > range.end.row
        || range.start.col > range.end.col
        || range.end.row >= MAX_ROWS
        || range.end.col >= MAX_COLS
    {
        return Err(OpError::InvalidAutoFilter(
            "Use a valid worksheet range for the auto filter.".into(),
        ));
    }
    if let Some(filter) = previous
        && ((range.start.col != filter.range.start.col
            && (!filter.filter_columns.is_empty() || filter.has_sort_state))
            || filter
                .filter_columns
                .iter()
                .any(|col| *col > range.end.col - range.start.col))
    {
        return Err(OpError::InvalidAutoFilter("Keep the filter's first column and include all filtered columns, or remove the filter before creating a new range.".into()));
    }
    Ok(())
}

/// The formula of the hidden name a filter over `range` on `sheet` carries.
#[doc(hidden)]
pub fn filter_database_formula(sheet: &str, range: CellRange) -> String {
    let absolute = |mut at: CellRef| {
        at.abs_row = true;
        at.abs_col = true;
        at.to_a1()
    };
    format!(
        "'{}'!{}:{}",
        sheet.replace('\'', "''"),
        absolute(range.start),
        absolute(range.end)
    )
}

fn next_conditional_format_id(groups: &[ConditionalFormatting]) -> String {
    let mut next = 0u64;
    for rule in groups.iter().flat_map(|group| &group.rules) {
        if let Some(n) = rule
            .id
            .strip_prefix("cf")
            .and_then(|rest| rest.parse::<u64>().ok())
        {
            next = next.max(n);
        }
    }
    format!("cf{}", next + 1)
}

fn sheet_mut(wb: &mut Workbook, sheet: SheetId) -> Result<&mut Sheet, OpError> {
    wb.sheet_mut(sheet).ok_or(OpError::SheetNotFound(sheet))
}

