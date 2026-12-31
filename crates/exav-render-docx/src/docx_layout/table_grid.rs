// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! DOCX table-grid geometry and column-width resolution.
//!
//! [`resolve_cell_grid`] is the single source of truth for which grid column a
//! cell occupies: measurement, painting and the row-break paginator all read it,
//! so they cannot disagree. It is deliberately width-free — callers multiply a
//! column index by their own (possibly scaled) widths.
//!
//! Column widths come from one of three algorithms, chosen by
//! `w:tblLayout`/the block's width algorithm:
//!
//! - **fixed** — normalize the declared grid, then apply the first row's
//!   preferred cell widths before fitting any explicit table width.
//! - **autofit** — accumulate per-column minimum and maximum content widths
//!   from every cell, bounded by preferred cell widths and the content budget.
//!   In a table that states no width, cell widths and a grid that both exceed
//!   the budget widen it, as in Word.
//!   Distribute room above minimums in proportion to column flex (`max - min`),
//!   or shrink minimums proportionally when they exceed the budget.
//! - otherwise — normalize the declared grid and uniformly scale it to an
//!   explicit table width when the two differ by more than a pixel. A table
//!   that declares no width of its own then lets [`content_sized_columns`] and
//!   [`grow_content_sized_columns`] widen the columns no cell prices, which is
//!   where Word re-measures and the stored `w:gridCol` goes stale.
//!
//! A width pair resolves through the preferred-width element, then the flat
//! value/type pair, then a raw pixel width. `pct` units are 50ths of a percent
//! (ECMA-376 §17.18.111, so 5000 means 100%); `dxa` and an absent type are twips
//! at 96 DPI. Automatic, zero, negative and NaN widths never resolve.

use std::ops::Range;

pub use exav_render_ooxml::ooxml_drawingml::normalize_table_column_widths;

use serde::Serialize;

use crate::docx_layout::cell_layout::table_compat_leading_shift;
use crate::docx_layout::types::{LayoutBlock, Run, TableBlock, TableCell, TableRow};

/// Twips per inch.
const TWIPS_PER_INCH: f64 = 1440.0;
/// Pixels per inch at the standard 96 DPI assumption.
const PIXELS_PER_INCH: f64 = 96.0;

/// Converts twips to pixels at 96 DPI without reassociating arithmetic.
fn twips_to_pixels(twips: f64) -> f64 {
    (twips / TWIPS_PER_INCH) * PIXELS_PER_INCH
}

/// JS truthiness for a number: `0`, `-0` and `NaN` are falsy.
fn js_truthy(v: f64) -> bool {
    v != 0.0 && !v.is_nan()
}

/// Resolves twips or a percentage in 50ths of a percent to pixels.
pub fn resolve_table_width_px(
    value: Option<f64>,
    width_type: Option<&str>,
    parent_width: f64,
) -> Option<f64> {
    let value = value?;
    if !(value > 0.0) {
        return None;
    }
    if width_type == Some("pct") {
        return Some((parent_width * value) / 5000.0);
    }
    if width_type.is_none() || width_type == Some("dxa") {
        return Some(twips_to_pixels(value));
    }
    None
}

/// A cell with its resolved grid position (column index honoring spans).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedGridCell {
    pub row_index: usize,
    pub cell_index: usize,
    pub column_index: usize,
    pub col_span: usize,
    pub row_span: usize,
}

/// The columns that vertical merges from earlier rows take in the current row.
///
/// A merge is one rectangle however many rows and columns it claims, so its
/// cost does not grow with `w:gridSpan` or the number of merged rows.
#[derive(Default)]
pub(crate) struct MergedColumns {
    merges: Vec<VerticalMerge>,
    /// Disjoint, ascending column ranges taken in the current row.
    taken: Vec<Range<usize>>,
}

struct VerticalMerge {
    row_end: usize,
    columns: Range<usize>,
}

impl MergedColumns {
    /// Moves to `row`, the one after the rows whose merges were added so far.
    pub(crate) fn enter_row(&mut self, row: usize) {
        self.merges.retain(|merge| merge.row_end > row);
        self.taken.clear();
        self.taken
            .extend(self.merges.iter().map(|merge| merge.columns.clone()));
        self.taken.sort_unstable_by_key(|columns| columns.start);
        self.taken.dedup_by(|next, kept| {
            let joined = next.start <= kept.end;
            if joined {
                kept.end = kept.end.max(next.end);
            }
            joined
        });
    }

    /// The first column at or after `column` that no earlier row's merge takes.
    pub(crate) fn next_free(&self, column: usize) -> usize {
        let after = self.taken.partition_point(|columns| columns.end <= column);
        match self.taken.get(after) {
            Some(columns) if columns.start <= column => columns.end,
            _ => column,
        }
    }

    /// Takes `columns` from the row after the current one up to `row_end`.
    pub(crate) fn add(&mut self, row_end: usize, columns: Range<usize>) {
        self.merges.push(VerticalMerge { row_end, columns });
    }
}

/// Resolve every cell's grid column index.
///
/// A row starts at its `w:gridBefore` offset and skips any column a
/// vertically-merged cell from an earlier row still occupies; each cell then
/// claims `w:gridSpan` columns, or starts at its explicit grid position when
/// one is given. Spans are truncated and clamped (columns to 16384 rows to
/// 32768), so malformed input cannot blow up the grid.
pub fn resolve_cell_grid(table_block: &TableBlock) -> Vec<ResolvedGridCell> {
    let mut merged = MergedColumns::default();
    let mut out: Vec<ResolvedGridCell> = Vec::new();
    for row_index in 0..table_block.rows.len() {
        let cells = &table_block.rows[row_index].cells;
        if !exav_render_ooxml::shim::guard::work(merged.merges.len() as u64) {
            merged.merges.clear();
        }
        merged.enter_row(row_index);
        let grid_before = table_block.rows[row_index].grid_before.unwrap_or(0);
        let mut column_index = merged.next_free(grid_before.min(16_384) as usize);
        for (cell_index, cell) in cells.iter().enumerate() {
            if let Some(grid_start) = cell.grid_start {
                column_index = column_index.max(grid_start.min(16_384) as usize);
            }
            let col_span = (cell.col_span.unwrap_or(1.0).trunc() as usize).clamp(1, 16_384);
            let row_span = (cell.row_span.unwrap_or(1.0).trunc() as usize).clamp(1, 32_768);
            out.push(ResolvedGridCell {
                row_index,
                cell_index,
                column_index,
                col_span,
                row_span,
            });
            if row_span > 1 {
                merged.add(row_index + row_span, column_index..column_index + col_span);
            }
            column_index = merged.next_free(column_index + col_span);
        }
    }
    out
}

/// Removes rows marked `w:hidden` (§17.4.20) that held only vanished runs when
/// read and still show nothing, as Word does when hidden text is not shown:
/// they take no height, paint nothing and leave the borders of the rows around
/// them as if they were never there. The mark only hides the end-of-row mark,
/// so a marked row with visible content stays, as does one that starts a
/// vertical merge continuing into a row that stays. A merge through a removed
/// row shrinks by it. A table left with no rows takes no space.
pub fn drop_hidden_rows(table: &mut TableBlock) {
    let mut dropped: Vec<bool> = table
        .rows
        .iter()
        .map(|row| {
            row.hidden == Some(true)
                && row.hidden_content_only == Some(true)
                && !row_shows_content(row)
        })
        .collect();
    if !dropped.contains(&true) {
        return;
    }
    let grid = resolve_cell_grid(table);
    // spans only reach down, so walking up settles each row once
    for cell in grid.iter().rev().filter(|cell| cell.row_span > 1) {
        let end = (cell.row_index + cell.row_span).min(dropped.len());
        if (cell.row_index + 1..end).any(|row| !dropped[row]) {
            dropped[cell.row_index] = false;
        }
    }
    if !dropped.contains(&true) {
        return;
    }
    for cell in grid
        .iter()
        .filter(|cell| cell.row_span > 1 && !dropped[cell.row_index])
    {
        let end = (cell.row_index + cell.row_span).min(dropped.len());
        let kept = (cell.row_index..end).filter(|row| !dropped[*row]).count();
        table.rows[cell.row_index].cells[cell.cell_index].row_span = Some(kept as f64);
    }
    let mut index = 0;
    table.rows.retain_mut(|row| {
        index += 1;
        row.source_row.get_or_insert(index as u64 - 1);
        !dropped[index - 1]
    });
}

fn row_shows_content(row: &TableRow) -> bool {
    row.cells
        .iter()
        .any(|cell| cell.blocks.iter().any(block_shows_content))
}

fn block_shows_content(block: &LayoutBlock) -> bool {
    match block {
        LayoutBlock::Paragraph(paragraph) => {
            paragraph.runs.iter().any(|run| match run {
                Run::Text(run) => !run.text.is_empty(),
                // a field with an empty result paints nothing unless layout computes it
                Run::Field(field) => {
                    matches!(field.field_type.as_str(), "PAGE" | "NUMPAGES")
                        || field
                            .raw_type
                            .as_deref()
                            .is_some_and(|kind| kind.eq_ignore_ascii_case("SEQ"))
                        || field
                            .fallback
                            .as_deref()
                            .is_some_and(|text| !text.is_empty())
                }
                _ => true,
            }) || paragraph.attrs.as_ref().is_some_and(|attrs| {
                attrs.shading.is_some()
                    || attrs.borders.is_some()
                    || (attrs.list_marker_hidden != Some(true)
                        && attrs
                            .list_marker
                            .as_deref()
                            .is_some_and(|marker| !marker.is_empty()))
            })
        }
        LayoutBlock::Table(table) => table
            .rows
            .iter()
            .any(|row| row_shows_content(row) || row.cells.iter().any(cell_paints)),
        LayoutBlock::SectionBreak(_) | LayoutBlock::PageBreak(_) | LayoutBlock::ColumnBreak(_) => {
            false
        }
        _ => true,
    }
}

/// A nested cell paints shading or a border line even with no content, by the
/// same tests the display list applies.
fn cell_paints(cell: &TableCell) -> bool {
    cell.background.is_some()
        || cell.borders.as_ref().is_some_and(|borders| {
            [&borders.top, &borders.right, &borders.bottom, &borders.left]
                .into_iter()
                .flatten()
                .any(|border| {
                    crate::docx_layout::display_list::border_paints(
                        border.style.as_deref(),
                        border.ooxml_style.as_deref(),
                        border.width,
                    )
                })
        })
}

/// Total grid columns: the furthest column any cell reaches, and every row's
/// own end plus its `w:gridAfter` skip.
pub fn count_table_columns(table_block: &TableBlock) -> usize {
    let resolved = resolve_cell_grid(table_block);
    let mut count = 1usize;
    let mut row_ends: Vec<usize> = table_block
        .rows
        .iter()
        .map(|row| row.grid_before.unwrap_or(0) as usize)
        .collect();
    for cell in &resolved {
        let end = cell.column_index + cell.col_span;
        count = count.max(end);
        row_ends[cell.row_index] = row_ends[cell.row_index].max(end);
    }
    for (row, row_end) in table_block.rows.iter().zip(row_ends) {
        count = count.max(row_end.saturating_add(row.grid_after.unwrap_or(0) as usize));
    }
    // Callers hold several numbers for each column.
    let count = count.min(16_384);
    let _ = exav_render_ooxml::shim::guard::work(count as u64);
    count
}

/// Resolves a width through the preferred element, then the flat value/type
/// pair, then a raw pixel width.
pub(crate) fn preferred_width_px(
    preferred: Option<&crate::docx_layout::types::PreferredWidth>,
    legacy_value: Option<f64>,
    legacy_type: Option<&str>,
    parent_width: f64,
    legacy_px: Option<f64>,
) -> Option<f64> {
    if preferred.is_some_and(|width| width.r#type.as_deref() == Some("auto")) {
        return None;
    }
    preferred
        .and_then(|width| {
            resolve_table_width_px(width.value, width.r#type.as_deref(), parent_width)
        })
        .or_else(|| {
            if legacy_type == Some("auto") {
                return None;
            }
            resolve_table_width_px(legacy_value, legacy_type, parent_width)
                .or_else(|| legacy_px.filter(|value| *value > 0.0))
        })
}

pub(crate) fn legacy_preferred_width_px(
    preferred: Option<&crate::docx_layout::types::PreferredWidth>,
    legacy_value: Option<f64>,
    legacy_type: Option<&str>,
    parent_width: f64,
    legacy_px: Option<f64>,
) -> Option<f64> {
    let resolve = |value, width_type: Option<&str>| {
        resolve_table_width_px(
            value,
            width_type.filter(|kind| *kind != "auto"),
            parent_width,
        )
    };
    preferred
        .and_then(|width| resolve(width.value, width.r#type.as_deref()))
        .or_else(|| resolve(legacy_value, legacy_type))
        .or_else(|| legacy_px.filter(|value| *value > 0.0))
}

fn resolved_table_width_type(table_block: &TableBlock, content_width: f64) -> Option<&str> {
    table_block
        .preferred_width
        .as_ref()
        .filter(|width| {
            resolve_table_width_px(width.value, width.r#type.as_deref(), content_width).is_some()
        })
        .map_or(table_block.width_type.as_deref(), |width| {
            width.r#type.as_deref()
        })
}

pub(crate) fn table_percentage_basis(table_block: &TableBlock, content_width: f64) -> f64 {
    if table_block.floating.is_some() {
        return content_width;
    }
    let justification = table_block.justification.as_deref();
    content_width
        + table_compat_leading_shift(
            justification,
            table_block.compatibility_mode,
            table_block.cell_margin_left,
        )
        + table_compat_leading_shift(
            justification,
            table_block.compatibility_mode,
            table_block.cell_margin_right,
        )
}

/// Raises a span's columns until they total `required`, sharing the shortfall
/// evenly. Columns already wide enough are left alone.
/// Raises the per-column floors a noWrap cell needs. A single column takes the
/// whole requirement; a merged cell keeps the proportions its columns already
/// have and adds only the part of the requirement their combined width lacks.
fn add_span_floor(floors: &mut [f64], widths: &[f64], start: usize, span: usize, required: f64) {
    let end = floors.len().min(widths.len()).min(start + span.max(1));
    if end - start.min(end) <= 1 {
        add_span_constraint(floors, start, span, required);
        return;
    }
    if !(required > 0.0) {
        return;
    }
    let current: f64 = widths[start..end].iter().sum();
    let count = (end - start) as f64;
    for column in start..end {
        let floor = if current >= required && current > 0.0 {
            widths[column] * required / current
        } else {
            widths[column] + (required - current) / count
        };
        floors[column] = floors[column].max(floor);
    }
}

fn add_span_constraint(widths: &mut [f64], start: usize, span: usize, required: f64) {
    if !(required > 0.0) || start >= widths.len() {
        return;
    }
    let end = widths.len().min(start + span.max(1));
    let current: f64 = widths[start..end].iter().sum();
    let deficit = required - current;
    if deficit <= 0.0 {
        return;
    }
    let share = deficit / (end - start).max(1) as f64;
    for width in &mut widths[start..end] {
        *width += share;
    }
}

/// Grows every column equally up to `target`. Never shrinks.
fn distribute_to_target(mut widths: Vec<f64>, target: f64) -> Vec<f64> {
    let current: f64 = widths.iter().sum();
    if target > current && !widths.is_empty() {
        let share = (target - current) / widths.len() as f64;
        for width in &mut widths {
            *width += share;
        }
    }
    widths
}

/// Fixed layout: only the first row's cells constrain the grid.
fn resolve_fixed_column_widths(
    table_block: &TableBlock,
    content_width: f64,
    col_count: usize,
    explicit_width_px: Option<f64>,
) -> Vec<f64> {
    let source = table_block
        .grid_widths
        .as_deref()
        .or(table_block.column_widths.as_deref())
        .unwrap_or(&[]);
    let mut widths = normalize_table_column_widths(
        source,
        col_count,
        explicit_width_px.unwrap_or(content_width),
    );
    let table_width = explicit_width_px.unwrap_or_else(|| widths.iter().sum());
    let mut has_cell_preferences = false;
    for grid_cell in resolve_cell_grid(table_block)
        .into_iter()
        .filter(|cell| cell.row_index == 0)
    {
        let Some(cell) = table_block.rows[0].cells.get(grid_cell.cell_index) else {
            continue;
        };
        if let Some(preferred) = preferred_width_px(
            cell.preferred_width.as_ref(),
            cell.width_value,
            cell.width_type.as_deref(),
            table_width,
            cell.width,
        ) {
            let start = grid_cell.column_index;
            let end = widths.len().min(start + grid_cell.col_span);
            if start >= end {
                continue;
            }
            has_cell_preferences = true;
            let total: f64 = widths[start..end].iter().sum();
            if total > preferred {
                let scale = preferred / total;
                for width in &mut widths[start..end] {
                    *width *= scale;
                }
            } else {
                add_span_constraint(&mut widths, start, grid_cell.col_span, preferred);
            }
        }
    }
    if let Some(target) = explicit_width_px {
        let total: f64 = widths.iter().sum();
        if total > target || (!has_cell_preferences && total > 0.0) {
            let scale = target / total;
            return widths.into_iter().map(|width| width * scale).collect();
        }
        return distribute_to_target(widths, target);
    }
    widths
}

/// Per-column minimum and maximum widths, and the total of the columns a
/// cell's stated width prices.
fn autofit_content_widths(
    table_block: &TableBlock,
    content_width: f64,
    col_count: usize,
    explicit_width_px: Option<f64>,
    content_widths: Option<&[Vec<Option<(f64, f64)>>]>,
    nowrap_base_minimums: bool,
) -> (Vec<f64>, Vec<f64>, f64) {
    let source = table_block
        .grid_widths
        .as_deref()
        .or(table_block.column_widths.as_deref())
        .unwrap_or(&[]);
    let base = normalize_table_column_widths(
        source,
        col_count,
        explicit_width_px.unwrap_or(content_width),
    );
    let mut minimums = vec![0.0; col_count];
    let mut constraints = Vec::new();
    for grid_cell in resolve_cell_grid(table_block) {
        let Some(cell) = table_block
            .rows
            .get(grid_cell.row_index)
            .and_then(|row| row.cells.get(grid_cell.cell_index))
        else {
            continue;
        };
        let preferred = preferred_width_px(
            cell.preferred_width.as_ref(),
            cell.width_value,
            cell.width_type.as_deref(),
            explicit_width_px.unwrap_or(0.0),
            cell.width,
        )
        .filter(|width| *width > 0.0);
        let width_type = cell
            .preferred_width
            .as_ref()
            .filter(|width| {
                width.r#type.as_deref() == Some("auto")
                    || resolve_table_width_px(width.value, width.r#type.as_deref(), 1.0).is_some()
            })
            .map(|width| width.r#type.as_deref())
            .unwrap_or(cell.width_type.as_deref());
        let natural_nowrap = cell.no_wrap == Some(true)
            && !matches!(cell.text_direction.as_deref(), Some("btLr" | "tbRl"));
        let percentage = if width_type == Some("pct") && !natural_nowrap {
            preferred_width_px(
                cell.preferred_width.as_ref(),
                cell.width_value,
                cell.width_type.as_deref(),
                1.0,
                cell.width,
            )
        } else {
            None
        };
        let measured = content_widths
            .and_then(|rows| rows.get(grid_cell.row_index))
            .and_then(|cells| cells.get(grid_cell.cell_index))
            .copied()
            .flatten();
        let max_content_width = cell.max_content_width.or(measured.map(|widths| widths.1));
        let mut minimum = cell
            .min_content_width
            .or(measured.map(|widths| widths.0))
            .unwrap_or(0.0)
            .max(0.0);
        if cell.no_wrap.unwrap_or(false) {
            let absolute =
                width_type == Some("dxa") || (width_type.is_none() && preferred.is_some());
            if absolute {
                minimum = minimum.max(preferred.unwrap_or(0.0));
            } else if nowrap_base_minimums {
                minimum = minimum.max(max_content_width.unwrap_or(0.0));
            }
        }
        let maximum = minimum.max(preferred.or(max_content_width).unwrap_or(0.0));
        constraints.push((grid_cell, minimum, maximum, preferred, percentage));
    }
    constraints.sort_by_key(|(cell, _, _, _, _)| (cell.col_span, cell.column_index));
    for (grid_cell, minimum, _, _, _) in &constraints {
        add_span_constraint(
            &mut minimums,
            grid_cell.column_index,
            grid_cell.col_span,
            *minimum,
        );
    }
    let mut maximums = minimums.clone();
    let mut preferences = minimums.clone();
    let mut stated_widths = vec![0.0; col_count];
    let mut priced = vec![false; col_count];
    for (grid_cell, _, maximum, preferred, _) in &constraints {
        add_span_constraint(
            &mut maximums,
            grid_cell.column_index,
            grid_cell.col_span,
            *maximum,
        );
        if let Some(preferred) = preferred {
            add_span_constraint(
                &mut preferences,
                grid_cell.column_index,
                grid_cell.col_span,
                *preferred,
            );
            add_span_constraint(
                &mut stated_widths,
                grid_cell.column_index,
                grid_cell.col_span,
                *preferred,
            );
            let end = col_count.min(grid_cell.column_index + grid_cell.col_span);
            if grid_cell.column_index < end {
                priced[grid_cell.column_index..end].fill(true);
            }
        }
    }
    for column in 0..col_count {
        if priced[column] {
            maximums[column] = preferences[column];
        }
        if minimums[column] <= 0.0 {
            minimums[column] = base[column].min(if maximums[column] > 0.0 {
                maximums[column]
            } else {
                base[column]
            });
        }
        maximums[column] = maximums[column].max(minimums[column]);
        if maximums[column] <= 0.0 {
            maximums[column] = base[column];
        }
    }
    if explicit_width_px.is_none() && constraints.iter().any(|(_, _, _, _, pct)| pct.is_some()) {
        let mut table_width: f64 = maximums.iter().sum();
        let mut percentages = vec![0.0; col_count];
        for (cell, _, _, _, percentage) in &constraints {
            let Some(percentage) = percentage else {
                continue;
            };
            let start = cell.column_index;
            let end = col_count.min(start + cell.col_span);
            if start >= end {
                continue;
            }
            let natural: f64 = maximums[start..end].iter().sum();
            table_width = table_width.max(natural / percentage);
            add_span_constraint(&mut percentages, start, cell.col_span, *percentage);
        }
        let percentage_total: f64 = percentages.iter().sum();
        let remaining_columns: Vec<usize> = (0..col_count)
            .filter(|column| percentages[*column] <= 0.0)
            .collect();
        if percentage_total < 1.0 {
            let natural: f64 = remaining_columns
                .iter()
                .map(|column| maximums[*column])
                .sum();
            table_width = table_width.max(natural / (1.0 - percentage_total));
        }
        table_width = table_width.min(content_width);
        let (_, resolved, _) = autofit_content_widths(
            table_block,
            content_width,
            col_count,
            Some(table_width),
            content_widths,
            nowrap_base_minimums,
        );
        maximums = resolved;
        if !remaining_columns.is_empty() {
            let total: f64 = maximums.iter().sum();
            let share = (table_width - total).max(0.0) / remaining_columns.len() as f64;
            for column in remaining_columns {
                maximums[column] += share;
            }
        } else if percentage_total < 1.0
            && minimums
                .iter()
                .zip(&percentages)
                .all(|(minimum, percentage)| *minimum / *percentage <= table_width)
        {
            let total: f64 = maximums.iter().sum();
            let share = (table_width - total).max(0.0) / percentage_total;
            for (width, percentage) in maximums.iter_mut().zip(&percentages) {
                *width += share * percentage;
            }
        }
    }
    let stated = (0..col_count)
        .filter(|column| priced[*column])
        .map(|column| stated_widths[column])
        .sum();
    (minimums, maximums, stated)
}

fn legacy_fixed_column_widths(
    table_block: &TableBlock,
    content_width: f64,
    col_count: usize,
    explicit_width_px: Option<f64>,
) -> Vec<f64> {
    let source = table_block
        .grid_widths
        .as_deref()
        .or(table_block.column_widths.as_deref())
        .unwrap_or(&[]);
    let mut widths = normalize_table_column_widths(
        source,
        col_count,
        explicit_width_px.unwrap_or(content_width),
    );
    for grid_cell in resolve_cell_grid(table_block)
        .into_iter()
        .filter(|cell| cell.row_index == 0)
    {
        let Some(cell) = table_block.rows[0].cells.get(grid_cell.cell_index) else {
            continue;
        };
        if let Some(preferred) = legacy_preferred_width_px(
            cell.preferred_width.as_ref(),
            cell.width_value,
            cell.width_type.as_deref(),
            explicit_width_px.unwrap_or(content_width),
            cell.width,
        ) {
            add_span_constraint(
                &mut widths,
                grid_cell.column_index,
                grid_cell.col_span,
                preferred,
            );
        }
    }
    explicit_width_px.map_or(widths.clone(), |target| {
        distribute_to_target(widths, target)
    })
}

fn legacy_autofit_column_widths(
    table_block: &TableBlock,
    content_width: f64,
    col_count: usize,
    explicit_width_px: Option<f64>,
    percentage_basis: f64,
) -> Vec<f64> {
    let source = table_block
        .grid_widths
        .as_deref()
        .or(table_block.column_widths.as_deref())
        .unwrap_or(&[]);
    let base = normalize_table_column_widths(
        source,
        col_count,
        explicit_width_px.unwrap_or(content_width),
    );
    let mut minimums = vec![0.0; col_count];
    let mut maximums = vec![0.0; col_count];
    for grid_cell in resolve_cell_grid(table_block) {
        let Some(cell) = table_block
            .rows
            .get(grid_cell.row_index)
            .and_then(|row| row.cells.get(grid_cell.cell_index))
        else {
            continue;
        };
        let preferred = legacy_preferred_width_px(
            cell.preferred_width.as_ref(),
            cell.width_value,
            cell.width_type.as_deref(),
            explicit_width_px.unwrap_or(content_width),
            cell.width,
        );
        let minimum = cell.min_content_width.unwrap_or(0.0).max(0.0);
        let maximum = minimum.max(cell.max_content_width.or(preferred).unwrap_or(0.0));
        add_span_constraint(
            &mut minimums,
            grid_cell.column_index,
            grid_cell.col_span,
            minimum,
        );
        add_span_constraint(
            &mut maximums,
            grid_cell.column_index,
            grid_cell.col_span,
            maximum,
        );
        if let Some(preferred) = preferred {
            add_span_constraint(
                &mut maximums,
                grid_cell.column_index,
                grid_cell.col_span,
                preferred,
            );
        }
    }
    for column in 0..col_count {
        if minimums[column] <= 0.0 {
            minimums[column] = base[column].min(if maximums[column] > 0.0 {
                maximums[column]
            } else {
                base[column]
            });
        }
        maximums[column] = maximums[column].max(minimums[column]);
        if maximums[column] <= 0.0 {
            maximums[column] = base[column];
        }
    }
    let min_total: f64 = minimums.iter().sum();
    let max_total: f64 = maximums.iter().sum();
    let width_type = resolved_table_width_type(table_block, content_width);
    let width_limit = if width_type == Some("pct") && explicit_width_px.is_some() {
        percentage_basis
    } else {
        content_width
    };
    let target = min_total.max(
        width_limit.min(explicit_width_px.unwrap_or(if max_total > 0.0 {
            max_total
        } else {
            content_width
        })),
    );
    if target >= max_total {
        return distribute_to_target(maximums, target);
    }
    let flex: Vec<f64> = maximums
        .iter()
        .zip(&minimums)
        .map(|(max, min)| (max - min).max(0.0))
        .collect();
    let flex_total: f64 = flex.iter().sum();
    let extra = (target - min_total).max(0.0);
    if flex_total <= 0.0 {
        return distribute_to_target(minimums, target);
    }
    minimums
        .into_iter()
        .enumerate()
        .map(|(index, min)| min + extra * flex[index] / flex_total)
        .collect()
}

fn autofit_column_widths(
    table_block: &TableBlock,
    content_width: f64,
    col_count: usize,
    explicit_width_px: Option<f64>,
    content_widths: Option<&[Vec<Option<(f64, f64)>>]>,
    nowrap_base_minimums: bool,
) -> Option<Vec<f64>> {
    let budget = table_width_budget(table_block, content_width);
    let (minimums, maximums, stated) = autofit_content_widths(
        table_block,
        budget,
        col_count,
        explicit_width_px,
        content_widths,
        nowrap_base_minimums,
    );
    let min_total: f64 = minimums.iter().sum();
    let max_total: f64 = maximums.iter().sum();
    let grid_total: f64 = table_block
        .grid_widths
        .as_deref()
        .or(table_block.column_widths.as_deref())
        .map_or(0.0, |grid| grid.iter().sum());
    let absolute = resolved_table_width_type(table_block, content_width) != Some("pct");
    let limit = match explicit_width_px {
        Some(width) if absolute => budget.max(width),
        Some(_) => budget,
        None => budget.max(stated.min(grid_total)),
    };
    let target = limit.min(
        min_total.max(explicit_width_px.unwrap_or(if max_total > 0.0 {
            max_total
        } else {
            budget
        })),
    );
    if target < min_total {
        let scale = target / min_total;
        let widths: Vec<f64> = minimums.into_iter().map(|width| width * scale).collect();
        for grid_cell in resolve_cell_grid(table_block) {
            let cell = &table_block.rows[grid_cell.row_index].cells[grid_cell.cell_index];
            let minimum = cell.min_content_width.or(content_widths
                .and_then(|rows| rows.get(grid_cell.row_index))
                .and_then(|cells| cells.get(grid_cell.cell_index))
                .copied()
                .flatten()
                .map(|widths| widths.0));
            let width: f64 = widths
                .iter()
                .skip(grid_cell.column_index)
                .take(grid_cell.col_span)
                .sum();
            if minimum.is_some_and(|minimum| width < minimum) {
                return None;
            }
        }
        return Some(widths);
    }
    if target >= max_total {
        return Some(distribute_to_target(maximums, target));
    }
    let flex: Vec<f64> = maximums
        .iter()
        .zip(&minimums)
        .map(|(max, min)| (max - min).max(0.0))
        .collect();
    let flex_total: f64 = flex.iter().sum();
    let extra = (target - min_total).max(0.0);
    if flex_total <= 0.0 {
        return Some(distribute_to_target(minimums, target));
    }
    Some(
        minimums
            .into_iter()
            .enumerate()
            .map(|(index, min)| min + extra * flex[index] / flex_total)
            .collect(),
    )
}

fn table_indent(table_block: &TableBlock) -> f64 {
    if matches!(
        table_block.justification.as_deref(),
        Some("center" | "right")
    ) {
        return 0.0;
    }
    table_block
        .indent
        .filter(|value| value.is_finite())
        .unwrap_or(0.0)
        .max(0.0)
}

/// The available width after the table's applied indent.
fn table_width_budget(table_block: &TableBlock, content_width: f64) -> f64 {
    (content_width - table_indent(table_block)).max(0.0)
}

fn legacy_table_width_budget(table_block: &TableBlock, content_width: f64) -> f64 {
    (content_width - table_block.indent.unwrap_or(0.0).max(0.0)).max(0.0)
}

/// Grid columns whose width no cell states, for a table that states no width
/// of its own and whose resolved `widths` leave room in `content_width`.
///
/// Word sizes exactly these columns from their content, so the declared
/// `w:gridCol` is only a hint and goes stale whenever the content changes.
/// Empty under `w:tblLayout w:type="fixed"`, and whenever the declared
/// geometry already decides the answer.
pub fn content_sized_columns(
    table_block: &TableBlock,
    content_width: f64,
    widths: &[f64],
) -> Vec<usize> {
    if table_block.rows.is_empty() || widths.is_empty() {
        return Vec::new();
    }
    if table_block
        .width_algorithm
        .as_deref()
        .or(table_block.layout_mode.as_deref())
        == Some("fixed")
    {
        return Vec::new();
    }
    if legacy_preferred_width_px(
        table_block.preferred_width.as_ref(),
        table_block.width,
        table_block.width_type.as_deref(),
        content_width,
        None,
    )
    .is_some()
    {
        return Vec::new();
    }
    let total: f64 = widths.iter().sum();
    if !total.is_finite() || total >= legacy_table_width_budget(table_block, content_width) {
        return Vec::new();
    }
    let mut priced = vec![false; widths.len()];
    for grid_cell in resolve_cell_grid(table_block) {
        if grid_cell.col_span != 1 || grid_cell.column_index >= priced.len() {
            continue;
        }
        let Some(cell) = table_block
            .rows
            .get(grid_cell.row_index)
            .and_then(|row| row.cells.get(grid_cell.cell_index))
        else {
            continue;
        };
        if legacy_preferred_width_px(
            cell.preferred_width.as_ref(),
            cell.width_value,
            cell.width_type.as_deref(),
            content_width,
            cell.width,
        )
        .is_some()
        {
            priced[grid_cell.column_index] = true;
        }
    }
    (0..priced.len()).filter(|index| !priced[*index]).collect()
}

/// Raises each column toward `maximums[column]`, its widest unwrapped cell
/// content, spending only the room left inside the table's budget and sharing
/// that room in proportion to the demands when it cannot cover them all.
/// Columns never shrink, so a cell can only wrap onto fewer lines.
pub fn grow_content_sized_columns(
    table_block: &TableBlock,
    content_width: f64,
    maximums: &[f64],
    widths: &mut [f64],
) {
    let total: f64 = widths.iter().sum();
    let slack = legacy_table_width_budget(table_block, content_width) - total;
    if !(slack > 0.0) {
        return;
    }
    let demands: Vec<f64> = widths
        .iter()
        .enumerate()
        .map(|(index, width)| match maximums.get(index) {
            Some(maximum) if maximum.is_finite() => (maximum - width).max(0.0),
            _ => 0.0,
        })
        .collect();
    let demanded: f64 = demands.iter().sum();
    if !(demanded > 0.0) {
        return;
    }
    let share = (slack / demanded).min(1.0);
    for (width, demand) in widths.iter_mut().zip(&demands) {
        *width += demand * share;
    }
}

/// Whether the table's columns widen to fit their widest words, as Word's
/// autofit layout does: not under `w:tblLayout w:type="fixed"`, and only on
/// the legacy grid algorithm.
pub(crate) fn fits_columns_to_words(table_block: &TableBlock) -> bool {
    table_block
        .layout_mode
        .as_deref()
        .or(table_block.table_layout.as_deref())
        != Some("fixed")
        && table_block
            .width_algorithm
            .as_deref()
            .or(table_block.layout_mode.as_deref())
            .unwrap_or("legacy")
            == "legacy"
}

/// Raises each column narrower than `minimums[column]`, the widest word one of
/// its cells holds, and takes the room from the other columns in equal shares
/// that never cut one below its own minimum, so the table keeps its width. A
/// non-finite minimum pins its column: it neither grows nor gives. Returns
/// `false` and leaves `widths` alone when nothing needs room or the other
/// columns cannot spare it.
pub(crate) fn widen_columns_to_minimums(widths: &mut [f64], minimums: &[f64]) -> bool {
    let minimum = |column: usize| {
        minimums
            .get(column)
            .copied()
            .filter(|value| value.is_finite())
    };
    let needed: f64 = (0..widths.len())
        .filter_map(|column| Some((minimum(column)? - widths[column]).max(0.0)))
        .sum();
    if !(needed > WIDEN_TOLERANCE_PX) {
        return false;
    }
    let mut spare: Vec<f64> = (0..widths.len())
        .map(|column| match minimum(column) {
            Some(minimum) if minimum > widths[column] => 0.0,
            Some(minimum) => widths[column] - minimum,
            None => 0.0,
        })
        .collect();
    if spare.iter().sum::<f64>() < needed {
        return false;
    }
    for (column, width) in widths.iter_mut().enumerate() {
        if let Some(minimum) = minimum(column) {
            *width = width.max(minimum);
        }
    }
    let mut remaining = needed;
    while remaining > 1e-9 {
        let donors = spare.iter().filter(|room| **room > 1e-9).count();
        if donors == 0 {
            break;
        }
        let share = remaining / donors as f64;
        for (column, room) in spare.iter_mut().enumerate() {
            if *room > 1e-9 {
                let take = share.min(*room);
                widths[column] -= take;
                *room -= take;
                remaining -= take;
            }
        }
    }
    true
}

/// Shortfall below which a column is not widened: the line filler's own
/// rounding slack, not a word that fails to fit.
const WIDEN_TOLERANCE_PX: f64 = 0.001;

fn legacy_table_column_widths(
    table_block: &TableBlock,
    content_width: f64,
    percentage_basis: f64,
) -> Vec<f64> {
    let mut column_widths: Vec<f64> = table_block.column_widths.clone().unwrap_or_default();
    let explicit_width_px = legacy_preferred_width_px(
        table_block.preferred_width.as_ref(),
        table_block.width,
        table_block.width_type.as_deref(),
        percentage_basis,
        None,
    );
    let col_count = count_table_columns(table_block);
    let target_width = explicit_width_px.unwrap_or(content_width);

    let algorithm = table_block
        .width_algorithm
        .as_deref()
        .or(table_block.layout_mode.as_deref())
        .unwrap_or("legacy");
    if !table_block.rows.is_empty() && algorithm == "fixed" {
        return legacy_fixed_column_widths(
            table_block,
            content_width,
            col_count,
            explicit_width_px,
        );
    }
    if !table_block.rows.is_empty() && algorithm == "autofit" {
        return legacy_autofit_column_widths(
            table_block,
            content_width,
            col_count,
            explicit_width_px,
            percentage_basis,
        );
    }

    if !table_block.rows.is_empty() {
        column_widths = normalize_table_column_widths(&column_widths, col_count, target_width);
    }

    if !column_widths.is_empty()
        && let Some(explicit) = explicit_width_px
        && js_truthy(explicit)
    {
        let total: f64 = column_widths.iter().fold(0.0, |sum, &w| sum + w);
        if total > 0.0 && (total - explicit).abs() > 1.0 {
            let scale = explicit / total;
            column_widths = column_widths.into_iter().map(|w| w * scale).collect();
        }
    }

    column_widths
}

pub(crate) fn has_unknown_content_widths(
    table_block: &TableBlock,
    content_widths: Option<&[Vec<Option<(f64, f64)>>]>,
) -> bool {
    table_block.rows.iter().enumerate().any(|(row_index, row)| {
        row.cells.iter().enumerate().any(|(cell_index, cell)| {
            cell.grid_start.is_some()
                || match content_widths {
                    Some(rows) => rows
                        .get(row_index)
                        .and_then(|cells| cells.get(cell_index))
                        .is_none_or(Option::is_none),
                    None => cell.min_content_width.is_none() || cell.max_content_width.is_none(),
                }
        })
    })
}

pub(crate) fn resolve_content_fitted_column_widths_with_percentage_basis(
    table_block: &TableBlock,
    content_width: f64,
    percentage_basis: f64,
    content_widths: Option<&[Vec<Option<(f64, f64)>>]>,
) -> (Vec<f64>, bool) {
    let (mut widths, fitted) =
        resolve_base_column_widths(table_block, content_width, percentage_basis, content_widths);
    if has_unknown_content_widths(table_block, content_widths)
        || table_block
            .width_algorithm
            .as_deref()
            .or(table_block.layout_mode.as_deref())
            .or(table_block.table_layout.as_deref())
            == Some("fixed")
    {
        return (widths, fitted);
    }
    let source = table_block
        .grid_widths
        .as_deref()
        .or(table_block.column_widths.as_deref())
        .unwrap_or(&[]);
    let budget = table_width_budget(table_block, content_width).max(widths.iter().sum::<f64>());
    let mut transfer_ceilings = widths.clone();
    let mut minimums = widths.clone();
    let mut maximums = widths.clone();
    let mut donor_minimums = vec![0.0; widths.len()];
    let mut floors = vec![0.0; widths.len()];
    let mut declared = vec![false; widths.len()];
    let mut absolute = vec![false; widths.len()];
    let mut entries = resolve_cell_grid(table_block);
    entries.sort_by_key(|entry| (entry.col_span, entry.column_index));
    for entry in entries {
        let cell = &table_block.rows[entry.row_index].cells[entry.cell_index];
        let measured = content_widths
            .and_then(|rows| rows.get(entry.row_index))
            .and_then(|cells| cells.get(entry.cell_index))
            .copied()
            .flatten();
        let minimum = cell.min_content_width.or(measured.map(|widths| widths.0));
        if let Some(minimum) = minimum {
            add_span_constraint(
                &mut donor_minimums,
                entry.column_index,
                entry.col_span,
                minimum,
            );
        }
        let has_preference = cell.preferred_width.is_some()
            || cell.width_type.is_some()
            || cell.width_value.is_some()
            || cell.width.is_some();
        let width_type = cell
            .preferred_width
            .as_ref()
            .filter(|width| {
                matches!(width.r#type.as_deref(), Some("auto" | "nil"))
                    || resolve_table_width_px(width.value, width.r#type.as_deref(), 1.0).is_some()
            })
            .map(|width| width.r#type.as_deref())
            .unwrap_or(cell.width_type.as_deref());
        let preferred = preferred_width_px(
            cell.preferred_width.as_ref(),
            cell.width_value,
            cell.width_type.as_deref(),
            percentage_basis,
            cell.width,
        );
        let is_absolute =
            !matches!(width_type, Some("auto" | "nil" | "pct")) && preferred.is_some();
        if is_absolute {
            add_span_constraint(
                &mut transfer_ceilings,
                entry.column_index,
                entry.col_span,
                preferred.unwrap_or(0.0),
            );
        }
        let end = widths.len().min(entry.column_index + entry.col_span);
        for column in entry.column_index..end {
            declared[column] |= has_preference;
            absolute[column] |= is_absolute;
        }
        if cell.no_wrap != Some(true)
            || matches!(cell.text_direction.as_deref(), Some("btLr" | "tbRl"))
        {
            continue;
        }
        let maximum = cell.max_content_width.or(measured.map(|widths| widths.1));
        if let Some(minimum) = minimum {
            add_span_constraint(&mut minimums, entry.column_index, entry.col_span, minimum);
        }
        if let Some(maximum) = maximum {
            add_span_constraint(&mut maximums, entry.column_index, entry.col_span, maximum);
            add_span_floor(
                &mut floors,
                &widths,
                entry.column_index,
                entry.col_span,
                maximum,
            );
        }
    }
    for targets in [minimums, maximums] {
        let total: f64 = widths.iter().sum();
        let demand: f64 = targets
            .iter()
            .zip(&widths)
            .map(|(target, width)| (target - width).max(0.0))
            .sum();
        if demand > 0.0 {
            let share = ((budget - total).max(0.0) / demand).min(1.0);
            for (width, target) in widths.iter_mut().zip(targets) {
                *width += (target - *width).max(0.0) * share;
            }
        }
    }
    if !floors.iter().any(|floor| *floor > 0.0) {
        return (widths, fitted);
    }
    for column in 0..widths.len() {
        let grid_governs =
            !declared[column] && source.get(column).is_some_and(|width| *width > 0.0);
        if grid_governs {
            transfer_ceilings[column] = transfer_ceilings[column].max(source[column]);
        }
        donor_minimums[column] = if absolute[column] || grid_governs {
            widths[column].max(floors[column].min(transfer_ceilings[column]))
        } else {
            donor_minimums[column].max(floors[column])
        };
    }
    let needs_transfer = widths
        .iter()
        .zip(&donor_minimums)
        .any(|(width, minimum)| minimum - width > WIDEN_TOLERANCE_PX);
    if !widen_columns_to_minimums(&mut widths, &donor_minimums)
        && needs_transfer
        && floors.iter().sum::<f64>() > budget
        && resolved_table_width_type(table_block, content_width) == Some("pct")
        && table_block
            .width_algorithm
            .as_deref()
            .or(table_block.layout_mode.as_deref())
            .or(table_block.table_layout.as_deref())
            == Some("autofit")
        && absolute.iter().any(|absolute| !absolute)
        && table_block
            .rows
            .iter()
            .flat_map(|row| &row.cells)
            .all(|cell| {
                cell.no_wrap == Some(true)
                    && !matches!(cell.text_direction.as_deref(), Some("btLr" | "tbRl"))
            })
    {
        if source.len() == widths.len()
            && source.iter().all(|width| width.is_finite() && *width > 0.0)
            && source.iter().sum::<f64>() > budget
        {
            return (source.to_vec(), false);
        }
        return resolve_base_column_widths_with_nowrap_minimums(
            table_block,
            content_width,
            percentage_basis,
            content_widths,
            true,
        );
    }
    (widths, fitted)
}

fn resolve_base_column_widths(
    table_block: &TableBlock,
    content_width: f64,
    percentage_basis: f64,
    content_widths: Option<&[Vec<Option<(f64, f64)>>]>,
) -> (Vec<f64>, bool) {
    resolve_base_column_widths_with_nowrap_minimums(
        table_block,
        content_width,
        percentage_basis,
        content_widths,
        false,
    )
}

fn resolve_base_column_widths_with_nowrap_minimums(
    table_block: &TableBlock,
    content_width: f64,
    percentage_basis: f64,
    content_widths: Option<&[Vec<Option<(f64, f64)>>]>,
    nowrap_base_minimums: bool,
) -> (Vec<f64>, bool) {
    if has_unknown_content_widths(table_block, content_widths) {
        return (
            legacy_table_column_widths(table_block, content_width, percentage_basis),
            false,
        );
    }
    let mut column_widths: Vec<f64> = table_block.column_widths.clone().unwrap_or_default();
    let explicit_width_px = preferred_width_px(
        table_block.preferred_width.as_ref(),
        table_block.width,
        table_block.width_type.as_deref(),
        percentage_basis,
        None,
    );
    let col_count = count_table_columns(table_block);
    let target_width = explicit_width_px.unwrap_or(content_width);

    let algorithm = table_block
        .width_algorithm
        .as_deref()
        .or(table_block.layout_mode.as_deref())
        .or(table_block.table_layout.as_deref())
        .unwrap_or("legacy");
    if !table_block.rows.is_empty() && algorithm == "fixed" {
        return (
            resolve_fixed_column_widths(table_block, content_width, col_count, explicit_width_px),
            true,
        );
    }
    if !table_block.rows.is_empty() && algorithm == "autofit" {
        if let Some(widths) = autofit_column_widths(
            table_block,
            if resolved_table_width_type(table_block, content_width) == Some("pct")
                && explicit_width_px.is_some()
            {
                percentage_basis
            } else {
                content_width
            },
            col_count,
            explicit_width_px,
            content_widths,
            nowrap_base_minimums,
        ) {
            return (widths, true);
        }
        if column_widths.is_empty() {
            column_widths = table_block.grid_widths.clone().unwrap_or_default();
        }
    }

    if !table_block.rows.is_empty() {
        column_widths = normalize_table_column_widths(&column_widths, col_count, target_width);
    }

    if !column_widths.is_empty()
        && let Some(explicit) = explicit_width_px
        && js_truthy(explicit)
    {
        let total: f64 = column_widths.iter().fold(0.0, |sum, &w| sum + w);
        if total > 0.0 && (total - explicit).abs() > 1.0 {
            let scale = explicit / total;
            column_widths = column_widths.into_iter().map(|w| w * scale).collect();
        }
    }

    (column_widths, false)
}

