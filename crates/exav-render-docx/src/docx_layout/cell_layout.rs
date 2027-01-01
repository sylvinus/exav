// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Vertical table-cell layout with collapsed paragraph spacing.

use serde::Serialize;

use crate::docx_layout::types::{BlockExtent, FloatingTablePosition, LayoutBlock};

pub(crate) fn is_floating_image(wrap_type: Option<&str>, display_mode: Option<&str>) -> bool {
    matches!(
        wrap_type,
        Some("square" | "tight" | "through" | "behind" | "inFront")
    ) || display_mode == Some("float")
}

pub(crate) fn nested_table_float_offset(position: Option<&FloatingTablePosition>) -> Option<f64> {
    let position = position?;
    (position.vert_anchor.as_deref() == Some("text")
        && matches!(
            position.horz_anchor.as_deref(),
            None | Some("text" | "margin")
        )
        && position.tblp_x.is_none_or(f64::is_finite)
        && matches!(
            position.tblp_x_spec.as_deref(),
            None | Some("left" | "center" | "right")
        )
        && position.tblp_y_spec.is_none())
    .then_some(position.tblp_y)
    .flatten()
    .filter(|offset| offset.is_finite() && *offset >= 0.0)
}

/// Whether a cell anchor only paints, reserving no row height.
pub(crate) fn cell_overlay_drawing(positioned: bool, wrap_type: Option<&str>) -> bool {
    positioned
        && !matches!(
            wrap_type,
            Some("square" | "tight" | "through" | "topAndBottom")
        )
}

/// Leading-edge shift for `w:tblInd` under pre-2013 compatibility.
///
/// Word 2013 changed what `w:tblInd` is measured to: in compatibilityMode <= 14
/// a left-aligned table's leading border sits at
/// `margin + tblInd - resolvedLeftCellMargin`, while in mode 15 it sits at
/// `margin + tblInd`. The resolved margin is the table-level `w:tblCellMar`
/// left (already cascaded table -> style -> default style by the seed).
/// Centered/right tables never shift; an absent mode defaults to 12 (shifts).
pub(crate) fn table_compat_leading_shift(
    justification: Option<&str>,
    compatibility_mode: Option<u8>,
    cell_margin_left: Option<f64>,
) -> f64 {
    if matches!(justification, Some("center" | "right")) {
        return 0.0;
    }
    if compatibility_mode.unwrap_or(12) > 14 {
        return 0.0;
    }
    match cell_margin_left {
        Some(margin) if margin.is_finite() && margin > 0.0 => margin,
        _ => 0.0,
    }
}

pub(crate) fn nested_table_horizontal_offset(
    position: Option<&FloatingTablePosition>,
    justification: Option<&str>,
    indent: Option<f64>,
    compatibility_mode: Option<u8>,
    cell_margin_left: Option<f64>,
    table_width: f64,
    content_width: f64,
) -> f64 {
    if let Some(position) = position
        && matches!(
            position.horz_anchor.as_deref(),
            None | Some("margin" | "text")
        )
    {
        match position.tblp_x_spec.as_deref() {
            Some("left") => return 0.0,
            Some("center") => return (content_width - table_width) / 2.0,
            Some("right") => return content_width - table_width,
            None => {
                if let Some(offset) = position.tblp_x.filter(|offset| offset.is_finite()) {
                    return offset;
                }
            }
            _ => {}
        }
    }
    match justification {
        Some("center") => ((content_width - table_width) / 2.0).max(0.0),
        Some("right") => (content_width - table_width).max(0.0),
        _ => {
            indent.unwrap_or(0.0).max(0.0)
                - table_compat_leading_shift(justification, compatibility_mode, cell_margin_left)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CellContentLayout {
    /// Per block, the top y of each line (relative to `start_y`). Atomic/non-paragraph blocks → [].
    pub line_tops: Vec<Vec<f64>>,
    /// All line bottoms in document order, plus one entry per atomic block (its
    /// bottom) — the clean break points for the paginator.
    pub flat_bottoms: Vec<f64>,
    /// Total stacked height incl. the last block's trailing space-after.
    pub content_height: f64,
}

pub(crate) fn cell_vertical_offset(
    alignment: Option<&str>,
    cell_height: f64,
    measured_height: f64,
    content_height: f64,
    top_inset: f64,
    bottom_inset: f64,
) -> f64 {
    if measured_height >= cell_height - 0.5 {
        return 0.0;
    }
    let slack = (cell_height - top_inset - bottom_inset - content_height).max(0.0);
    match alignment {
        Some("center") => slack / 2.0,
        Some("bottom") => slack,
        _ => 0.0,
    }
}

/// Returns a measured block's stacked height.
fn extent_total_height(measure: &BlockExtent) -> Option<f64> {
    match measure {
        BlockExtent::Paragraph(p) => Some(p.total_height),
        BlockExtent::Table(t) => Some(t.total_height),
        BlockExtent::Image(image) => Some(image.height),
        BlockExtent::TextBox(text_box) => Some(text_box.height),
        BlockExtent::Shape(shape) => Some(shape.height),
        BlockExtent::Chart(chart) => Some(chart.height),
        _ => None,
    }
}

/// Compute the collapsed vertical layout of a cell's blocks starting at `start_y`.
pub fn layout_cell_content(
    blocks: Option<&[LayoutBlock]>,
    block_measures: Option<&[BlockExtent]>,
    start_y: f64,
) -> CellContentLayout {
    let mut line_tops: Vec<Vec<f64>> = Vec::new();
    let mut flat_bottoms: Vec<f64> = Vec::new();
    let mut y = start_y;
    let mut prev_after = 0.0f64;
    let mut float_bottom = start_y;
    let n = block_measures.map(|m| m.len()).unwrap_or(0);

    for i in 0..n {
        let measure = &block_measures.unwrap()[i];
        let block = blocks.and_then(|b| b.get(i));
        if let (Some(LayoutBlock::Paragraph(paragraph)), BlockExtent::Paragraph(para_measure)) =
            (block, measure)
        {
            let spacing = paragraph.attrs.as_ref().and_then(|a| a.spacing.as_ref());
            let before = spacing.and_then(|s| s.before).unwrap_or(0.0);
            y += prev_after.max(before);
            let mut tops: Vec<f64> = Vec::new();
            for line in &para_measure.lines {
                y += line.float_skip_before.unwrap_or(0.0);
                tops.push(y);
                y += line.line_height;
                flat_bottoms.push(y);
            }
            line_tops.push(tops);
            prev_after = spacing.and_then(|s| s.after).unwrap_or(0.0);
        } else if let (Some(LayoutBlock::Table(table)), BlockExtent::Table(extent)) =
            (block, measure)
            && let Some(offset) = nested_table_float_offset(table.floating.as_ref())
        {
            y += prev_after;
            let bottom = y + offset + extent.total_height;
            float_bottom = float_bottom.max(bottom);
            line_tops.push(Vec::new());
            flat_bottoms.push(bottom);
            prev_after = 0.0;
        } else if let Some(LayoutBlock::Shape(shape)) = block
            && cell_overlay_drawing(shape.position.is_some(), shape.wrap_type.as_deref())
        {
            line_tops.push(Vec::new());
        } else if let Some(total_height) = extent_total_height(measure) {
            // Nested table / non-paragraph: one atomic block (break only at its bottom).
            y += prev_after;
            y += total_height;
            line_tops.push(Vec::new());
            flat_bottoms.push(y);
            prev_after = 0.0;
        } else {
            line_tops.push(Vec::new());
        }
    }

    // The final block's trailing space-after becomes the cell's bottom padding.
    CellContentLayout {
        line_tops,
        flat_bottoms,
        content_height: (y + prev_after).max(float_bottom) - start_y,
    }
}

