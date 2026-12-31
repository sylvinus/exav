// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Whole-line table row-break geometry.

use std::cell::{Cell, OnceCell};

use serde::Serialize;

use crate::docx_layout::cell_layout::{
    cell_vertical_offset, is_floating_image, layout_cell_content, nested_table_float_offset,
};
use crate::docx_layout::keep_together::{paragraph_is_unbreakable, paragraph_widow_control};
use crate::docx_layout::table_grid::{ResolvedGridCell, resolve_cell_grid};
use crate::docx_layout::types::{
    BlockExtent, CellClip, LayoutBlock, Run, TableBlock, TableCell, TableCellExtent, TableExtent,
};

/// Per-table break geometry consumed by `snap_row_break`.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TableRowBreakInfo {
    /// Cumulative y of the top of each row; `row_tops[rows.len()]` is the table height.
    pub row_tops: Vec<f64>,
    /// Per-row sorted, de-duplicated line-bottom offsets (relative to the row
    /// top) at which a break is clean. Always includes the row's full height
    /// as the final boundary.
    pub break_offsets: Vec<Vec<f64>>,
}

/// Inserts with SameValueZero semantics: NaN equals NaN and +0 equals -0.
fn add_unique(offsets: &mut Vec<f64>, value: f64) {
    let same = |a: f64, b: f64| a == b || (a.is_nan() && b.is_nan());
    if !offsets.iter().any(|&existing| same(existing, value)) {
        offsets.push(value);
    }
}

fn cell_unbreakable_ranges(
    blocks: &[LayoutBlock],
    measures: &[BlockExtent],
    start_y: f64,
    paragraph_rules: bool,
) -> Vec<(f64, f64)> {
    let mut ranges = Vec::new();
    let mut y = start_y;
    let mut previous_after = 0.0_f64;
    let mut keep_next_top: Option<f64> = None;
    for (index, measure) in measures.iter().enumerate() {
        let preceding_keep_top = keep_next_top.take();
        let block = blocks.get(index);
        if let (Some(LayoutBlock::Paragraph(paragraph)), BlockExtent::Paragraph(extent)) =
            (block, measure)
        {
            let spacing = paragraph
                .attrs
                .as_ref()
                .and_then(|attrs| attrs.spacing.as_ref());
            y += previous_after.max(spacing.and_then(|value| value.before).unwrap_or(0.0));
            let first = ranges.len();
            for line in &extent.lines {
                y += line.float_skip_before.unwrap_or(0.0);
                let top = y;
                y += line.line_height;
                ranges.push((top, y));
            }
            let lines = &ranges[first..];
            let first_bottom = lines.first().map(|&(_, bottom)| bottom);
            let last_top = lines.last().map(|&(top, _)| top);
            if paragraph_rules
                && let (Some(&(top, _)), Some(&(_, bottom))) = (lines.first(), lines.last())
            {
                if paragraph_is_unbreakable(paragraph, extent) {
                    ranges.push((top, bottom));
                } else if paragraph_widow_control(paragraph, extent) {
                    let (second_bottom, penultimate_top) = (lines[1].1, lines[lines.len() - 2].0);
                    ranges.push((top, second_bottom));
                    ranges.push((penultimate_top, bottom));
                }
            }
            if paragraph_rules {
                if let (Some(top), Some(bottom)) = (preceding_keep_top, first_bottom) {
                    ranges.push((top, bottom));
                }
                keep_next_top =
                    if paragraph.attrs.as_ref().and_then(|attrs| attrs.keep_next) == Some(true) {
                        last_top
                    } else {
                        None
                    };
            }
            previous_after = spacing.and_then(|value| value.after).unwrap_or(0.0);
            continue;
        }
        let height = match measure {
            BlockExtent::Image(value) => Some(value.height),
            BlockExtent::TextBox(value) => Some(value.height),
            BlockExtent::Table(value) => Some(value.total_height),
            BlockExtent::Shape(value) => Some(value.height),
            BlockExtent::Chart(value) => Some(value.height),
            _ => None,
        };
        if let Some(LayoutBlock::Shape(shape)) = block
            && crate::docx_layout::cell_layout::cell_overlay_drawing(
                shape.position.is_some(),
                shape.wrap_type.as_deref(),
            )
        {
            continue;
        }
        if let Some(height) = height {
            y += previous_after;
            if let Some(LayoutBlock::Table(table)) = block
                && let Some(offset) = nested_table_float_offset(table.floating.as_ref())
            {
                ranges.push((y + offset, y + offset + height));
                previous_after = 0.0;
                continue;
            }
            let top = y;
            y += height;
            ranges.push((top, y));
            previous_after = 0.0;
        }
    }
    ranges
}

/// The cells that cover a row, for rows asked for in order: the grid lists its
/// cells by their first row.
pub(crate) struct Covering<'a> {
    cells: Vec<&'a ResolvedGridCell>,
    coming: std::iter::Peekable<std::slice::Iter<'a, ResolvedGridCell>>,
}

impl<'a> Covering<'a> {
    pub(crate) fn new(resolved: &'a [ResolvedGridCell]) -> Self {
        Self {
            cells: Vec::new(),
            coming: resolved.iter().peekable(),
        }
    }

    pub(crate) fn row(&mut self, r: usize) -> &[&'a ResolvedGridCell] {
        self.cells.retain(|cell| cell.row_index + cell.row_span > r);
        while let Some(cell) = self.coming.next_if(|cell| cell.row_index <= r) {
            if cell.row_index + cell.row_span > r {
                self.cells.push(cell);
            }
        }
        if !exav_render_ooxml::shim::guard::work(self.cells.len() as u64) {
            self.cells.clear();
        }
        &self.cells
    }
}

/// A table's row break geometry under the paragraph rules, with every
/// whole-line bottom built on first use for a row those rules leave no break
/// in a whole column, which Word then breaks at any line. A floating table
/// keeps whole-line breaks throughout.
/// Whether row `r`'s `w:trHeight` minimum, not its cells' content, sets its
/// measured height. A row a vertically merged cell covers can grow with that
/// cell's content, so it keeps its line breaks.
fn minimum_height_governs(
    block: &TableBlock,
    measure: &TableExtent,
    covering: &[&ResolvedGridCell],
    r: usize,
) -> bool {
    let Some(minimum) = block
        .rows
        .get(r)
        .and_then(|row| row.height)
        .filter(|height| *height > 0.0)
    else {
        return false;
    };
    if covering.iter().any(|grid| grid.row_span > 1) {
        return false;
    }
    let (mut content, mut padding) = (0.0_f64, 0.0_f64);
    for grid in covering {
        let (Some(cell), Some(measured)) = (
            block.rows[r].cells.get(grid.cell_index),
            measure.rows[r].cells.get(grid.cell_index),
        ) else {
            continue;
        };
        content = content.max(measured.height);
        padding = padding.max(
            cell.padding
                .as_ref()
                .map_or(0.0, |padding| padding.top + padding.bottom),
        );
    }
    content > 0.0 && minimum + padding >= content
}

fn cell_has_drawing(blocks: &[LayoutBlock]) -> bool {
    blocks.iter().any(|block| match block {
        LayoutBlock::Paragraph(paragraph) => paragraph.runs.iter().any(|run| {
            matches!(run, Run::Image(image) if image.position.is_some()
                || is_floating_image(image.wrap_type.as_deref(), image.display_mode.as_deref()))
        }),
        LayoutBlock::Table(table) => {
            table.floating.is_some()
                || table
                    .rows
                    .iter()
                    .any(|row| row.cells.iter().any(|cell| cell_has_drawing(&cell.blocks)))
        }
        _ => true,
    })
}

pub(crate) struct RowBreaks<'a> {
    block: &'a TableBlock,
    measure: &'a TableExtent,
    pub(crate) kept: TableRowBreakInfo,
    lines: OnceCell<TableRowBreakInfo>,
    cells: OnceCell<Vec<Option<Vec<CellBreaks>>>>,
    every_cell_starts: Cell<bool>,
}

impl<'a> RowBreaks<'a> {
    pub(crate) fn new(block: &'a TableBlock, measure: &'a TableExtent) -> Self {
        Self {
            block,
            measure,
            kept: row_break_info(block, measure, block.floating.is_none()),
            lines: OnceCell::new(),
            cells: OnceCell::new(),
            every_cell_starts: Cell::new(true),
        }
    }

    /// Whether [`Self::every_cell_start`] may hold a row back for a later
    /// column; off on pages with float bands and where the next page can be
    /// shorter than the current column.
    pub(crate) fn set_every_cell_starts(&self, enabled: bool) {
        self.every_cell_starts.set(enabled);
    }

    pub(crate) fn every_cell_starts(&self) -> bool {
        self.every_cell_starts.get()
    }

    pub(crate) fn lines(&self) -> &TableRowBreakInfo {
        self.lines
            .get_or_init(|| row_break_info(self.block, self.measure, false))
    }

    fn cells(&self, row: usize) -> Option<&[CellBreaks]> {
        self.cells
            .get_or_init(|| {
                let resolved = resolve_cell_grid(self.block);
                let mut covering = Covering::new(&resolved);
                self.block
                    .rows
                    .iter()
                    .enumerate()
                    .map(|(r, row)| {
                        let covering = covering.row(r);
                        let measured = self.measure.rows.get(r)?;
                        if row.cant_split == Some(true)
                            || row.is_exact_height()
                            || row.is_header == Some(true)
                            || minimum_height_governs(self.block, self.measure, covering, r)
                            || covering.iter().any(|g| g.row_span > 1)
                            || row.cells.iter().any(|cell| {
                                cell.row_span.is_some_and(|span| span != 1.0)
                                    || !matches!(
                                        cell.vertical_align.as_deref(),
                                        None | Some("top" | "center" | "bottom")
                                    )
                                    || !matches!(
                                        cell.text_direction.as_deref(),
                                        None | Some("lrTb")
                                    )
                                    || !crate::docx_layout::footnotes::collect_note_refs(&cell.blocks).is_empty()
                                    || cell_has_drawing(&cell.blocks)
                            })
                        {
                            return None;
                        }
                        let mut cells: Vec<_> = row
                            .cells
                            .iter()
                            .enumerate()
                            .map(|(index, cell)| {
                                let measure = measured.cells.get(index)?;
                                let kept = cell_row_geometry(
                                    cell,
                                    measure,
                                    r,
                                    1,
                                    r,
                                    &self.kept.row_tops,
                                    self.block.floating.is_none(),
                                );
                                let lines = cell_row_geometry(
                                    cell,
                                    measure,
                                    r,
                                    1,
                                    r,
                                    &self.kept.row_tops,
                                    false,
                                );
                                let end = kept.end.min(measured.height).max(0.0);
                                Some(CellBreaks {
                                    kept: cell_offsets(&kept, end),
                                    lines: cell_offsets(&lines, end),
                                    start: kept.ranges.first().map_or(end, |&(top, _)| top),
                                    aligned: matches!(
                                        cell.vertical_align.as_deref(),
                                        Some("center" | "bottom")
                                    ),
                                    end,
                                })
                            })
                            .collect::<Option<Vec<_>>>()?;
                        if let Some(cell) = cells.iter_mut().max_by(|a, b| a.end.total_cmp(&b.end))
                            && cell.end < measured.height
                        {
                            cell.kept.retain(|offset| *offset != cell.end);
                            cell.lines.retain(|offset| *offset != cell.end);
                            cell.end = measured.height;
                            cell.kept.push(cell.end);
                            cell.lines.push(cell.end);
                        }
                        Some(cells)
                    })
                    .collect()
            })
            .get(row)?
            .as_deref()
    }

    pub(crate) fn cell_remaining(&self, row: usize, tops: &[f64]) -> f64 {
        self.cells(row)
            .into_iter()
            .flatten()
            .zip(tops)
            .map(|(cell, top)| (cell.end - top).max(0.0))
            .fold(0.0, f64::max)
    }

    /// The smallest per-cell slice of `row` from `consumed` on that the row loop
    /// places in a column `capacity` tall: [`Self::every_cell_start`], or where no
    /// such column starts every cell, the smallest slice any cell progresses in.
    pub(crate) fn first_cell_slice(&self, row: usize, consumed: f64, capacity: f64) -> Option<f64> {
        self.every_cell_start(row, consumed, capacity).or_else(|| {
            let minimum = self
                .cells(row)?
                .iter()
                .filter_map(|cell| {
                    let top = consumed.min(cell.end);
                    if cell.waiting(top) {
                        return Some((cell.start - top).min(capacity));
                    }
                    cell.kept
                        .iter()
                        .copied()
                        .find(|offset| *offset > top)
                        .map(|offset| offset - top)
                })
                .min_by(f64::total_cmp)?;
            let shared = snap_row_break(&self.kept, row, consumed, minimum);
            (minimum <= capacity
                && self
                    .cell_slice(row, consumed, None, minimum, shared, false, capacity)
                    .is_some())
            .then_some(minimum)
        })
    }

    /// The smallest per-cell slice of `row` from `consumed` on that holds the
    /// first unbreakable stretch of every cell with content left, when a column
    /// `capacity` tall holds it.
    pub(crate) fn every_cell_start(&self, row: usize, consumed: f64, capacity: f64) -> Option<f64> {
        if !self.every_cell_starts.get() {
            return None;
        }
        let minimum = self
            .cells(row)?
            .iter()
            .filter_map(|cell| {
                let top = consumed.min(cell.end);
                if cell.waiting(top) {
                    return None;
                }
                let offsets = if cell.kept_oversized(top, capacity) {
                    &cell.lines
                } else {
                    &cell.kept
                };
                offsets
                    .iter()
                    .copied()
                    .find(|offset| *offset > top)
                    .map(|offset| offset - top)
            })
            .max_by(f64::total_cmp)?;
        let shared = snap_row_break(&self.kept, row, consumed, minimum);
        (minimum <= capacity
            && (minimum - shared < 1e-6
                || self
                    .cell_slice(row, consumed, None, minimum, shared, false, capacity)
                    .is_some_and(|slice| !slice.starved)))
        .then_some(minimum)
    }

    pub(crate) fn cell_slice(
        &self,
        row: usize,
        consumed: f64,
        tops: Option<&[f64]>,
        budget: f64,
        shared_slice: f64,
        whole_lines: bool,
        capacity: f64,
    ) -> Option<CellRowSlice> {
        let cells = self.cells(row)?;
        let last_fitting = |offsets: &[f64], top: f64| {
            offsets
                .iter()
                .copied()
                .rfind(|offset| *offset > top && *offset <= top + budget)
                .unwrap_or(top)
        };
        let mut clips: Vec<_> = cells
            .iter()
            .enumerate()
            .map(|(index, cell)| {
                let top = tops
                    .and_then(|tops| tops.get(index))
                    .copied()
                    .unwrap_or(consumed)
                    .min(cell.end);
                let offsets = if whole_lines { &cell.lines } else { &cell.kept };
                CellClip {
                    row,
                    cell: index,
                    top,
                    bottom: last_fitting(offsets, top),
                }
            })
            .collect();
        let height = |clips: &[CellClip]| {
            clips
                .iter()
                .map(|clip| clip.bottom - clip.top)
                .fold(0.0, f64::max)
        };
        let advance_gaps = |clips: &mut [CellClip], height: f64| {
            for (cell, clip) in cells.iter().zip(clips) {
                if cell.waiting(clip.top) && clip.bottom <= cell.start {
                    clip.bottom = (clip.top + height).min(cell.start);
                }
            }
        };
        let first_height = height(&clips);
        advance_gaps(
            &mut clips,
            if first_height > 0.0 {
                first_height
            } else {
                budget
            },
        );
        if height(&clips) <= 0.0
            || (tops.is_none()
                && !cells.iter().zip(&clips).any(|(cell, clip)| {
                    cell.end > consumed + shared_slice && clip.bottom > consumed + shared_slice
                }))
        {
            return None;
        }
        // A cell its paragraph rules leave no break even on a fresh page cuts at
        // whole lines, as an oversized row does, while the other cells progress.
        for (cell, clip) in cells.iter().zip(&mut clips) {
            if !whole_lines && clip.bottom == clip.top && cell.kept_oversized(clip.top, capacity) {
                clip.bottom = last_fitting(&cell.lines, clip.top);
            }
        }
        let starved = tops.is_none()
            && cells.iter().zip(&clips).any(|(cell, clip)| {
                clip.bottom == clip.top && cell.end > clip.top && !cell.waiting(clip.top)
            });
        let height = height(&clips);
        advance_gaps(&mut clips, height);
        let complete = cells
            .iter()
            .zip(&clips)
            .all(|(cell, clip)| clip.bottom == cell.end);
        let gap_only = cells
            .iter()
            .zip(&clips)
            .all(|(cell, clip)| clip.bottom == clip.top || clip.bottom <= cell.start);
        Some(CellRowSlice {
            clips,
            height,
            complete,
            starved,
            gap_only,
        })
    }

    pub(crate) fn cell_fresh_slice(&self, row: usize, tops: &[f64], capacity: f64) -> f64 {
        let minimum = |whole_lines| {
            self.cells(row)
                .into_iter()
                .flatten()
                .zip(tops)
                .filter_map(|(cell, top)| {
                    if cell.waiting(*top) {
                        return Some((cell.start - top).min(capacity));
                    }
                    let offsets = if whole_lines { &cell.lines } else { &cell.kept };
                    offsets
                        .iter()
                        .copied()
                        .find(|offset| *offset > *top)
                        .map(|offset| offset - top)
                })
                .min_by(f64::total_cmp)
                .unwrap_or(0.0)
        };
        let kept = minimum(false);
        if kept > capacity { minimum(true) } else { kept }
    }

    pub(crate) fn cell_remainder(&self, row: usize, tops: &[f64]) -> CellRowSlice {
        let clips: Vec<_> = self
            .cells(row)
            .into_iter()
            .flatten()
            .zip(tops)
            .enumerate()
            .map(|(cell, (info, top))| CellClip {
                row,
                cell,
                top: *top,
                bottom: info.end,
            })
            .collect();
        CellRowSlice {
            clips,
            height: self.cell_remaining(row, tops),
            complete: true,
            starved: false,
            gap_only: false,
        }
    }

    /// Whether the paragraph rules alone leave `row` no break from `consumed`
    /// on in a column `capacity` tall.
    pub(crate) fn kept_oversized(&self, row: usize, consumed: f64, capacity: f64) -> bool {
        let kept = minimum_break_slice(self.measure, &self.kept, row, consumed);
        kept > capacity && minimum_break_slice(self.measure, self.lines(), row, consumed) < kept
    }

    /// The smallest slice of `row` from `consumed` on that a fresh column
    /// `capacity` tall places.
    pub(crate) fn fresh_slice(&self, row: usize, consumed: f64, capacity: f64) -> f64 {
        if self
            .block
            .rows
            .get(row)
            .is_some_and(|row| row.cant_split.unwrap_or(false))
        {
            return minimum_row_slice(self.block, self.measure, self.lines(), row, consumed);
        }
        let info = if self.kept_oversized(row, consumed, capacity) {
            self.lines()
        } else {
            &self.kept
        };
        minimum_break_slice(self.measure, info, row, consumed)
    }
}

struct CellBreaks {
    kept: Vec<f64>,
    lines: Vec<f64>,
    start: f64,
    aligned: bool,
    end: f64,
}

impl CellBreaks {
    fn waiting(&self, top: f64) -> bool {
        self.aligned && top < self.start
    }

    /// Whether the paragraph rules leave this cell no break from `top` on in a
    /// fresh column `capacity` tall while whole lines still break it sooner, so
    /// the cell falls back to whole lines as an oversized row does.
    fn kept_oversized(&self, top: f64, capacity: f64) -> bool {
        let next = |offsets: &[f64]| {
            offsets
                .iter()
                .copied()
                .find(|offset| *offset > top)
                .map(|offset| offset - top)
        };
        matches!((next(&self.kept), next(&self.lines)), (Some(kept), Some(line)) if kept > capacity && line < kept)
    }
}

pub(crate) struct CellRowSlice {
    pub(crate) clips: Vec<CellClip>,
    pub(crate) height: f64,
    pub(crate) complete: bool,
    /// A first slice that leaves a cell with content left no line on the page.
    pub(crate) starved: bool,
    pub(crate) gap_only: bool,
}

fn cell_offsets(geometry: &CellRowGeometry, end: f64) -> Vec<f64> {
    let mut offsets: Vec<_> = geometry
        .offsets
        .iter()
        .copied()
        .filter(|offset| {
            *offset > 0.0
                && *offset < end
                && geometry.ranges.iter().any(|(_, bottom)| *bottom > *offset)
                && !geometry
                    .ranges
                    .iter()
                    .any(|(top, bottom)| *offset > *top && *offset < *bottom)
        })
        .collect();
    add_unique(&mut offsets, end);
    offsets.sort_by(f64::total_cmp);
    offsets
}

struct CellRowGeometry {
    offsets: Vec<f64>,
    ranges: Vec<(f64, f64)>,
    end: f64,
}

fn cell_row_geometry(
    cell: &TableCell,
    measured: &TableCellExtent,
    source_row: usize,
    row_span: usize,
    r: usize,
    row_tops: &[f64],
    paragraph_rules: bool,
) -> CellRowGeometry {
    // OOXML TableNormal defaults top padding to zero.
    let pad_top = cell.padding.as_ref().map(|p| p.top).unwrap_or(0.0);
    let pad_bottom = cell.padding.as_ref().map(|p| p.bottom).unwrap_or(0.0);
    let border_width = |edge: Option<&crate::docx_layout::types::CellBorderSpec>| {
        edge.filter(|edge| !matches!(edge.style.as_deref(), Some("none" | "nil")))
            .map_or(0.0, |edge| edge.width.unwrap_or(1.0))
    };
    let border_top = if source_row == 0 {
        border_width(cell.borders.as_ref().and_then(|b| b.top.as_ref()))
    } else {
        0.0
    };
    let border_bottom = border_width(cell.borders.as_ref().and_then(|b| b.bottom.as_ref()));
    let layout = layout_cell_content(Some(&cell.blocks), Some(&measured.blocks), pad_top);
    let cell_end = (source_row + row_span).min(row_tops.len() - 1);
    let cell_height = row_tops[cell_end] - row_tops[source_row];
    let content_offset = border_top
        + cell_vertical_offset(
            cell.vertical_align.as_deref(),
            cell_height,
            measured.height,
            layout.content_height,
            pad_top + border_top,
            pad_bottom + border_bottom,
        );
    let shift = row_tops[r] - row_tops[source_row];

    CellRowGeometry {
        offsets: layout
            .flat_bottoms
            .iter()
            .map(|b| b + content_offset - shift)
            .collect(),
        ranges: cell_unbreakable_ranges(&cell.blocks, &measured.blocks, pad_top, paragraph_rules)
            .into_iter()
            .map(|(top, bottom)| {
                (
                    top + content_offset - shift,
                    bottom + content_offset - shift,
                )
            })
            .collect(),
        end: pad_top + content_offset + layout.content_height + pad_bottom + border_bottom - shift,
    }
}

fn row_break_info(
    block: &TableBlock,
    measure: &TableExtent,
    paragraph_rules: bool,
) -> TableRowBreakInfo {
    let row_count = measure.rows.len();
    // Pagination uses unrounded row offsets; border painting rounds separately.
    let mut row_tops: Vec<f64> = Vec::with_capacity(row_count + 1);
    let mut acc = 0.0f64;
    for r in 0..row_count {
        row_tops.push(acc);
        acc += measure.rows[r].height;
    }
    row_tops.push(acc);

    // Use the shared grid resolution so "which cells cover row r" agrees with
    // measurement and paint. A cell starting in row `sr` with rowSpan covers
    // rows [sr, sr + rowSpan); a merged cell spills its line bottoms into the
    // rows below its restart row.
    let resolved = resolve_cell_grid(block);
    let mut break_offsets: Vec<Vec<f64>> = Vec::with_capacity(row_count);
    let mut covering = Covering::new(&resolved);
    for r in 0..row_count {
        let covering = covering.row(r);
        let row_height = measure.rows[r].height;
        // Word treats an exact-height row as an indivisible fixed block
        // (measurement takes its height verbatim), so it offers only its
        // full-height boundary. Filtering here — rather than adding a second
        // check in the paginator — makes every downstream consumer
        // (`snap_row_break`, `minimum_row_slice`, `first_table_fragment_height`)
        // see the row as atomic by construction.
        // A row its minimum height sizes, taller than its content, moves whole
        // too: Word breaks a row only inside content that overflows it.
        if block.rows.get(r).is_some_and(|row| row.is_exact_height())
            || minimum_height_governs(block, measure, covering, r)
        {
            break_offsets.push(vec![row_height]);
            continue;
        }
        let mut offsets: Vec<f64> = Vec::new();
        let mut unbreakable_ranges: Vec<(f64, f64)> = Vec::new();
        add_unique(&mut offsets, row_height); // a row boundary is always a clean break

        for g in covering {
            let Some(source_cell) = block
                .rows
                .get(g.row_index)
                .and_then(|row| row.cells.get(g.cell_index))
            else {
                continue;
            };
            let Some(measured_cell) = measure
                .rows
                .get(g.row_index)
                .and_then(|row| row.cells.get(g.cell_index))
            else {
                continue;
            };
            if !exav_render_ooxml::shim::guard::work(50 * (1 + source_cell.blocks.len() as u64)) {
                break;
            }
            let geometry = cell_row_geometry(
                source_cell,
                measured_cell,
                g.row_index,
                g.row_span,
                r,
                &row_tops,
                paragraph_rules,
            );
            for off in geometry.offsets {
                if off > 0.0 && off < row_height {
                    add_unique(&mut offsets, off);
                }
            }
            unbreakable_ranges.extend(geometry.ranges);
        }
        offsets.retain(|offset| {
            *offset == row_height
                || (unbreakable_ranges
                    .iter()
                    .any(|(_, bottom)| *bottom > *offset)
                    && !unbreakable_ranges
                        .iter()
                        .any(|(top, bottom)| *offset > *top && *offset < *bottom))
        });
        offsets.sort_by(f64::total_cmp);
        break_offsets.push(offsets);
    }

    TableRowBreakInfo {
        row_tops,
        break_offsets,
    }
}

pub(crate) fn minimum_row_slice(
    block: &TableBlock,
    measure: &TableExtent,
    info: &TableRowBreakInfo,
    row: usize,
    consumed: f64,
) -> f64 {
    let remaining = measure.rows[row].height - consumed;
    if consumed == 0.0
        && block
            .rows
            .get(row)
            .is_some_and(|row| row.cant_split.unwrap_or(false))
    {
        return remaining;
    }
    minimum_break_slice(measure, info, row, consumed)
}

fn minimum_break_slice(
    measure: &TableExtent,
    info: &TableRowBreakInfo,
    row: usize,
    consumed: f64,
) -> f64 {
    let remaining = measure.rows[row].height - consumed;
    info.break_offsets[row]
        .iter()
        .copied()
        .find(|offset| *offset > consumed)
        .map_or(remaining, |offset| offset - consumed)
}

pub(crate) fn first_table_fragment_height(
    block: &TableBlock,
    measure: &TableExtent,
    info: &TableRowBreakInfo,
) -> f64 {
    let headers = block
        .rows
        .iter()
        .take_while(|row| row.is_header.unwrap_or(false))
        .count()
        .min(measure.rows.len());
    if headers == 0 {
        return measure.rows.first().map_or(0.0, |row| row.height);
    }
    let header_height: f64 = measure.rows[..headers].iter().map(|row| row.height).sum();
    header_height
        + if headers < measure.rows.len() {
            minimum_row_slice(block, measure, info, headers, 0.0)
        } else {
            0.0
        }
}

/// Given a row and how much of it has already been placed (`from_offset`),
/// return how many more px can be placed ending on a whole line, without
/// exceeding `max_slice`. Returns 0 when not even the first line fits.
pub fn snap_row_break(
    info: &TableRowBreakInfo,
    row_index: usize,
    from_offset: f64,
    max_slice: f64,
) -> f64 {
    let Some(offsets) = info.break_offsets.get(row_index) else {
        return 0.0;
    };
    if offsets.is_empty() {
        return 0.0;
    }
    let limit = from_offset + max_slice;
    let mut best = 0.0f64;
    for &off in offsets {
        if off <= from_offset {
            continue;
        }
        if off <= limit {
            best = off - from_offset;
        } else {
            break;
        }
    }
    best
}

