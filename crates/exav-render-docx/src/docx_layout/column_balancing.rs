// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Column balancing for a document's final continuous multi-column section.
//!
//! Word leaves the last continuous section's columns ragged unless it can even
//! them out. Balancing works by *shortening the region*: the content limit
//! drops so each column fills to roughly the same depth instead of the first
//! column running to the page bottom.
//!
//! The target is `ceil(total / columnCount)`, then snapped forward to the first
//! legal break at or past it, so a column boundary never lands mid-line. A break
//! between the exact `total / columnCount` and that ceiling wins instead when
//! all content still packs into the columns at it, so fractional lines split at
//! the half-way break. That packing model is only trusted where placement
//! follows it exactly: no table repeats a header row, no paragraph or table row
//! keeps with the next one, and no spacing is deferred into the region's top.
//! The exact comparison and the lowered limit carry `BOUNDARY_SLACK_PX`, so a
//! break that sits exactly on the target, or a column filled exactly to the
//! limit, is not lost to float drift. Legal breaks are:
//!
//! - inside a paragraph, after a line that is neither the first nor within two
//!   lines of the last, and only when the paragraph does not set `w:keepLines`;
//! - at a paragraph's end, unless it sets `w:keepNext`;
//! - after every table row, and after an image or text box.
//!
//! Balancing is abandoned — leaving the region at full height — when the
//! section has no content, when the range holds any block kind other than those
//! above (section breaks are simply skipped), when there is a single column,
//! when the content cannot fit the region even across all columns, or when the
//! snapped height is not actually shorter than the region.

use crate::docx_layout::hooks::row_keep_chains;
use crate::docx_layout::line_fit::trailing_leading;
use crate::docx_layout::measure_blocks::measured_section_break_marks;
use crate::docx_layout::paragraph_spacing::{get_spacing_after, get_spacing_before, is_empty_paragraph};
use crate::docx_layout::types::{BlockExtent, ColumnLayout, LayoutBlock, MeasuredBlock};

/// Tolerance for float drift between stacked heights and the placed pen.
const BOUNDARY_SLACK_PX: f64 = 1e-6;

/// Page-flow operations required by column balancing.
pub trait ColumnBalancePaginator {
    fn columns(&self) -> ColumnLayout;
    fn pen_y(&mut self) -> f64;
    fn content_limit(&mut self) -> f64;
    fn set_content_limit(&mut self, value: f64);
    fn has_float_band_in_region(&mut self, _top: f64, _bottom: f64) -> bool {
        false
    }
    fn deferred_spacing(&mut self) -> f64 {
        0.0
    }
}

/// Stacked height of the balanced range and the offsets a column may end at,
/// both measured from the top of the range.
struct SectionBalance {
    total_height: f64,
    legal_breaks: Vec<ColumnBreak>,
    fit_height: f64,
    /// No repeated table header or keep-with-next paragraph or row chain, so
    /// placement fills columns exactly as `content_packs` models them.
    packs_exactly: bool,
}

#[derive(Clone, Copy)]
struct ColumnBreak {
    advance: f64,
    fit: f64,
}

/// Stacks the range and collects its legal breaks, or `None` when the range
/// holds nothing to balance or a block kind balancing cannot reason about.
fn get_balanced_section_height(
    measured: &[MeasuredBlock],
    start: usize,
    end: usize,
    section_marks: &[bool],
) -> Option<SectionBalance> {
    let mut total_height = 0.0_f64;
    let mut fit_height = 0.0_f64;
    let mut has_content = false;
    let mut legal_breaks = Vec::new();
    let mut packs_exactly = true;

    for (index, mb) in measured.iter().enumerate().take(end).skip(start) {
        if section_marks[index] {
            continue;
        }
        if let (LayoutBlock::Paragraph(block), BlockExtent::Paragraph(measure)) =
            (&mb.block, &mb.measure)
        {
            total_height += get_spacing_before(block);
            let mut measured_line_height = 0.0_f64;
            for (line_index, line) in measure.lines.iter().enumerate() {
                let line_height = line.line_height + line.float_skip_before.unwrap_or(0.0);
                measured_line_height += line_height;
                total_height += line_height;
                fit_height = total_height - trailing_leading(block, line);
                let lines_after = measure.lines.len() - line_index - 1;
                let legal_inside = block.attrs.as_ref().and_then(|attrs| attrs.keep_lines)
                    != Some(true)
                    && line_index >= 1
                    && lines_after >= 2;
                if legal_inside {
                    legal_breaks.push(ColumnBreak {
                        advance: total_height,
                        fit: fit_height,
                    });
                }
            }
            if !is_empty_paragraph(block) {
                total_height += (measure.total_height - measured_line_height).max(0.0);
            }
            total_height += get_spacing_after(block);
            fit_height = total_height
                - measure
                    .lines
                    .last()
                    .map_or(0.0, |line| trailing_leading(block, line));
            if block.attrs.as_ref().and_then(|attrs| attrs.keep_next) == Some(true) {
                packs_exactly = false;
            } else {
                legal_breaks.push(ColumnBreak {
                    advance: total_height,
                    fit: fit_height,
                });
            }
            has_content = has_content || !measure.lines.is_empty();
            continue;
        }

        if matches!(mb.block, LayoutBlock::SectionBreak(_)) {
            continue;
        }

        match &mb.measure {
            BlockExtent::Table(table) => {
                if let LayoutBlock::Table(block) = &mb.block {
                    let repeats_header = block
                        .rows
                        .first()
                        .is_some_and(|row| row.is_header == Some(true));
                    let keeps_rows = row_keep_chains(block, table).iter().any(Option::is_some);
                    packs_exactly &= !repeats_header && !keeps_rows;
                }
                for row in &table.rows {
                    total_height += row.height;
                    fit_height = total_height;
                    legal_breaks.push(ColumnBreak {
                        advance: total_height,
                        fit: fit_height,
                    });
                }
                has_content = has_content || !table.rows.is_empty();
            }
            BlockExtent::Image(image) => {
                total_height += image.height;
                fit_height = total_height;
                legal_breaks.push(ColumnBreak {
                    advance: total_height,
                    fit: fit_height,
                });
                has_content = true;
            }
            BlockExtent::TextBox(text_box) => {
                total_height += text_box.height;
                fit_height = total_height;
                legal_breaks.push(ColumnBreak {
                    advance: total_height,
                    fit: fit_height,
                });
                has_content = true;
            }
            _ => return None,
        }
    }

    if has_content {
        Some(SectionBalance {
            total_height,
            legal_breaks,
            fit_height,
            packs_exactly,
        })
    } else {
        None
    }
}

/// Whether `columns` columns of `height`, each filled to the furthest legal
/// break that fits, reach the end of the content.
fn content_packs(
    legal_breaks: &[ColumnBreak],
    fit_height: f64,
    columns: usize,
    height: f64,
) -> bool {
    let mut start = 0.0_f64;
    for _ in 0..columns {
        let limit = start + height + BOUNDARY_SLACK_PX;
        if fit_height <= limit {
            return true;
        }
        match legal_breaks
            .iter()
            .rev()
            .copied()
            .find(|boundary| boundary.advance > start && boundary.fit <= limit)
        {
            Some(boundary) => start = boundary.advance,
            None => return false,
        }
    }
    false
}

/// Lowers the current region's content limit to the balanced depth, or leaves
/// it alone when any of the module's bail-out conditions holds.
fn balance_current_column_region<P: ColumnBalancePaginator>(
    paginator: &mut P,
    total_content_height: f64,
    legal_breaks: &[ColumnBreak],
    fit_height: f64,
    packs_exactly: bool,
) {
    let columns = paginator.columns();
    if columns.count <= 1.0 || !total_content_height.is_finite() || total_content_height <= 0.0 {
        return;
    }

    let column_region_top = paginator.pen_y();
    let content_limit = paginator.content_limit();
    if paginator.has_float_band_in_region(column_region_top, content_limit) {
        return;
    }
    let max_region_height = content_limit - column_region_top;
    if max_region_height <= 0.0 || total_content_height > max_region_height * columns.count {
        return;
    }

    let ideal = total_content_height / columns.count;
    let ceiled = ideal.ceil();
    let packs_exactly = packs_exactly && paginator.deferred_spacing() == 0.0;
    let half_way = legal_breaks
        .iter()
        .map(|boundary| boundary.advance)
        .filter(|boundary| *boundary >= ideal - BOUNDARY_SLACK_PX && *boundary < ceiled)
        .find(|height| {
            packs_exactly
                && content_packs(legal_breaks, fit_height, columns.column_count(), *height)
        });
    let balanced_height = half_way.unwrap_or_else(|| {
        legal_breaks
            .iter()
            .map(|boundary| boundary.advance)
            .find(|boundary| *boundary >= ceiled)
            .unwrap_or(ceiled)
    });
    if balanced_height <= 0.0 || balanced_height >= max_region_height {
        return;
    }

    paginator.set_content_limit(
        (column_region_top + balanced_height + BOUNDARY_SLACK_PX).min(content_limit),
    );
}

pub(crate) fn balance_terminal_continuous_text_columns_with_marks<P: ColumnBalancePaginator>(
    measured: &[MeasuredBlock],
    paginator: &mut P,
    start: usize,
    end: usize,
    section_marks: &[bool],
) {
    if let Some(balance) = get_balanced_section_height(measured, start, end, section_marks) {
        balance_current_column_region(
            paginator,
            balance.total_height,
            &balance.legal_breaks,
            balance.fit_height,
            balance.packs_exactly,
        );
    }
}

