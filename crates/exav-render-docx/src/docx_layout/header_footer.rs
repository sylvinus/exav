// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::borrow::Cow;

use serde::Serialize;

use crate::docx_layout::display_list::border_paints;
use crate::docx_layout::measure_blocks::{
    MeasurementConfig, extent_height, measure_blocks_without_table_compat_shift, measure_paragraph,
};
use crate::docx_layout::paragraph_spacing::{apply_contextual_spacing_blocks, suppress_document_auto_before};
use crate::docx_layout::types::{
    AxisPosition, BlockExtent, BlockId, BorderStyle, BoxEdges, FieldRun, ImageRun,
    ImageRunPosition, Layout, LayoutBlock, MeasuredBlock, PageFloatBand, PageMargins,
    ParagraphBlock, ParagraphBorders, Run, Size,
};

const DEFAULT_HF_DISTANCE_PX: f64 = 48.0;
const MIN_CONTENT_HEIGHT_PX: f64 = 24.0;

#[derive(Default)]
pub(crate) struct HeaderFooterFlow {
    pub cursor: f64,
    after: f64,
}

impl HeaderFooterFlow {
    pub fn place(&mut self, height: f64, before: f64, after: f64) -> f64 {
        let y = self.cursor + self.after.max(before);
        self.cursor = y + height;
        self.after = after;
        y
    }

    pub fn height(&self) -> f64 {
        self.cursor + self.after
    }
}

fn block_spacing(block: &LayoutBlock) -> (f64, f64) {
    let spacing = match block {
        LayoutBlock::Paragraph(paragraph) => paragraph
            .attrs
            .as_ref()
            .and_then(|attrs| attrs.spacing.as_ref()),
        _ => None,
    };
    (
        spacing.and_then(|s| s.before).unwrap_or(0.0),
        spacing.and_then(|s| s.after).unwrap_or(0.0),
    )
}

fn paragraph_borders(block: &LayoutBlock) -> Option<&ParagraphBorders> {
    let LayoutBlock::Paragraph(paragraph) = block else {
        return None;
    };
    paragraph.attrs.as_ref()?.borders.as_ref()
}

fn borders_form_group(a: &ParagraphBorders, b: Option<&ParagraphBorders>) -> bool {
    let Some(b) = b else {
        return false;
    };
    [
        (&a.top, &b.top),
        (&a.bottom, &b.bottom),
        (&a.left, &b.left),
        (&a.right, &b.right),
        (&a.between, &b.between),
    ]
    .into_iter()
    .all(|(a, b)| match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => a.style == b.style && a.width == b.width && a.color == b.color,
        _ => false,
    })
}

fn border_extent(edge: Option<&BorderStyle>) -> f64 {
    edge.filter(|edge| border_paints(edge.style.as_deref(), None, edge.width))
        .map_or(0.0, |edge| {
            let extent = edge.space.unwrap_or(0.0).max(0.0) + edge.width.unwrap_or(1.0).max(0.0);
            if extent.is_finite() { extent } else { 0.0 }
        })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum HeaderFooterKind {
    Header,
    Footer,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum HeaderFooterType {
    Default,
    First,
    Even,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HeaderFooterVariant {
    pub r_id: String,
    pub kind: HeaderFooterKind,
    #[serde(rename = "type")]
    pub hf_type: HeaderFooterType,
    /// Ascending.
    pub sections: Vec<usize>,
    pub measured: Vec<MeasuredBlock>,
    pub height: f64,
    pub flow_height: f64,
    pub visual_top: f64,
    pub visual_bottom: f64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub field_widths: Vec<HeaderFooterFieldWidths>,
    /// The header part's own watermark.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watermark: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HeaderFooterFieldWidths {
    pub pm_start: i64,
    pub fallback_width: f64,
    pub per_page: Vec<f64>,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HeaderFooterPayload {
    pub title_pg: bool,
    pub even_and_odd_headers: bool,
    pub title_page_sections: Vec<usize>,
    pub even_and_odd_sections: Vec<usize>,
    pub variants: Vec<HeaderFooterVariant>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watermark: Option<serde_json::Value>,
    /// Some header part carries its own text watermark.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub header_watermarks: bool,
}

#[derive(Clone, Copy)]
pub struct HeaderFooterMetrics<'a> {
    pub kind: HeaderFooterKind,
    pub page_size: &'a Size,
    pub margins: &'a PageMargins,
}

pub fn measure_header_footer(
    r_id: String,
    kind: HeaderFooterKind,
    hf_type: HeaderFooterType,
    section_index: usize,
    blocks: Vec<LayoutBlock>,
    content_width: f64,
    metrics: HeaderFooterMetrics<'_>,
    config: &MeasurementConfig,
) -> Result<Option<HeaderFooterVariant>, String> {
    if blocks.is_empty() {
        return Ok(None);
    }
    let mut blocks = blocks;
    if kind == HeaderFooterKind::Header {
        for block in &mut blocks {
            if !contributes_to_flow(block) {
                continue;
            }
            suppress_document_auto_before(block);
            break;
        }
    }
    apply_contextual_spacing_blocks(&mut blocks);
    let mut detached = float_detached_top_and_bottom_images(&mut blocks);
    let mut measures =
        measure_blocks_without_table_compat_shift(&mut blocks, content_width, config)?;
    if restore_overlapping_detached_images(&mut blocks, &measures, &mut detached, metrics) {
        measures = measure_blocks_without_table_compat_shift(&mut blocks, content_width, config)?;
    }
    let height = measures.iter().map(extent_height).sum();
    let mut flow = HeaderFooterFlow::default();
    let mut border_height = 0.0;
    let mut prev_borders = None;
    let mut in_order = blocks.iter().zip(&measures).peekable();
    while let Some((block, measure)) = in_order.next() {
        if !contributes_to_flow(block) {
            prev_borders = None;
            continue;
        }
        let (before, after) = block_spacing(block);
        flow.place(
            (extent_height(measure) - before - after).max(0.0),
            before,
            after,
        );
        let borders = paragraph_borders(block).filter(|_| kind == HeaderFooterKind::Header);
        if let Some(borders) = borders {
            let top = if borders_form_group(borders, prev_borders) {
                borders.between.as_ref()
            } else {
                borders.top.as_ref()
            };
            border_height += border_extent(top);
            let next_borders = in_order
                .peek()
                .filter(|(block, _)| contributes_to_flow(block))
                .and_then(|(block, _)| paragraph_borders(block));
            if !borders_form_group(borders, next_borders) {
                border_height += border_extent(borders.bottom.as_ref());
            }
        }
        prev_borders = borders;
    }
    let (visual_top, visual_bottom) = visual_bounds(&blocks, &measures, flow.height(), metrics);
    let flow_height = flow.height() + border_height;
    let measured = blocks
        .into_iter()
        .zip(measures)
        .map(|(block, measure)| MeasuredBlock { block, measure })
        .collect();
    Ok(Some(HeaderFooterVariant {
        r_id,
        kind,
        hf_type,
        sections: vec![section_index],
        measured,
        height,
        flow_height,
        visual_top,
        visual_bottom,
        field_widths: Vec::new(),
        watermark: None,
    }))
}

/// Floats detached images, retaining their previous modes for overlap checks.
fn float_detached_top_and_bottom_images(
    blocks: &mut [LayoutBlock],
) -> Vec<(usize, usize, Option<String>)> {
    let mut detached_images = Vec::new();
    for (block_index, block) in blocks.iter_mut().enumerate() {
        let LayoutBlock::Paragraph(paragraph) = block else {
            continue;
        };
        for (run_index, run) in paragraph.runs.iter_mut().enumerate() {
            let Run::Image(image) = run else {
                continue;
            };
            let detached = image
                .position
                .as_ref()
                .and_then(|position| position.vertical.as_ref())
                .and_then(|vertical| vertical.relative_to.as_deref())
                .is_some_and(|relative| !matches!(relative, "paragraph" | "line"));
            if detached
                && image
                    .position
                    .as_ref()
                    .and_then(|position| position.behind_doc)
                    != Some(true)
                && image.wrap_type.as_deref() == Some("topAndBottom")
                && image.display_mode.as_deref() != Some("float")
            {
                let previous = image.display_mode.replace("float".to_owned());
                detached_images.push((block_index, run_index, previous));
            }
        }
    }
    if detached_images.len() > 16 {
        restore_detached_images(blocks, &mut detached_images);
    }
    detached_images
}

fn restore_detached_images(
    blocks: &mut [LayoutBlock],
    detached: &mut Vec<(usize, usize, Option<String>)>,
) {
    for (block_index, run_index, previous) in detached.drain(..) {
        let LayoutBlock::Paragraph(paragraph) = &mut blocks[block_index] else {
            unreachable!();
        };
        let Run::Image(image) = &mut paragraph.runs[run_index] else {
            unreachable!();
        };
        image.display_mode = previous;
    }
}

fn restore_overlapping_detached_images(
    blocks: &mut [LayoutBlock],
    measures: &[BlockExtent],
    detached: &mut Vec<(usize, usize, Option<String>)>,
    metrics: HeaderFooterMetrics<'_>,
) -> bool {
    if detached.is_empty() {
        return false;
    }
    let unmeasured_text = blocks.iter().any(|block| {
        matches!(block, LayoutBlock::TextBox(_))
            || (!contributes_to_flow(block)
                && matches!(block, LayoutBlock::Table(_) | LayoutBlock::Shape(_)))
    });
    let mut flow = HeaderFooterFlow::default();
    let bounds: Vec<_> = blocks
        .iter()
        .zip(measures)
        .map(|(block, measure)| {
            if !contributes_to_flow(block) {
                return None;
            }
            let (before, after) = block_spacing(block);
            let height = (extent_height(measure) - before - after).max(0.0);
            let top = flow.place(height, before, after);
            Some((top, top + height))
        })
        .collect();
    let flow_height = flow.height();
    let distance = match metrics.kind {
        HeaderFooterKind::Header => metrics.margins.header,
        HeaderFooterKind::Footer => metrics.margins.footer,
    }
    .unwrap_or(DEFAULT_HF_DISTANCE_PX);
    let flow_top = match metrics.kind {
        HeaderFooterKind::Header => distance,
        HeaderFooterKind::Footer => metrics.page_size.h - distance - flow_height,
    };
    let geom = float_geometry(metrics);
    let overlaps = detached.iter().any(|(block_index, run_index, _)| {
        let LayoutBlock::Paragraph(paragraph) = &blocks[*block_index] else {
            return false;
        };
        let Run::Image(image) = &paragraph.runs[*run_index] else {
            return false;
        };
        let (x, y) = crate::docx_layout::display_list::resolve_anchored_position(
            image.position.as_ref(),
            image.css_float.as_deref(),
            image.width,
            image.height,
            flow_top - geom.margin_top,
            &geom,
        );
        let top = crate::docx_layout::display_list::clamp_wrapped_float_y(
            geom.margin_top + y,
            image.height,
            image.wrap_type.as_deref(),
            geom.page_height,
        );
        let bottom = top + image.height + image.dist_bottom.unwrap_or(0.0).max(0.0);
        let top = top - image.dist_top.unwrap_or(0.0).max(0.0);
        unmeasured_text
            || image.rotation_bounds.is_some()
            || image.inline_shape.is_some()
            || !image.width.is_finite()
            || image.width <= 0.0
            || image.height <= 0.0
            || !x.is_finite()
            || !top.is_finite()
            || !bottom.is_finite()
            || bounds
                .iter()
                .flatten()
                .any(|&(y, end)| flow_top + y < bottom && flow_top + end > top)
    });
    if overlaps {
        restore_detached_images(blocks, detached);
    }
    overlaps
}

pub fn resolve_header_footer_field_widths(
    payload: &mut HeaderFooterPayload,
    layout: &Layout,
    config: &MeasurementConfig,
) -> Result<(), String> {
    let total_pages = if layout.partial {
        String::new()
    } else {
        layout.pages.len().to_string()
    };
    for variant in &mut payload.variants {
        let mut widths = Vec::new();
        for measured in &variant.measured {
            let mut fields = Vec::new();
            page_fields(&measured.block, &mut fields);
            for field in fields {
                let Some(pm_start) = integral_position(field.pm_start) else {
                    continue;
                };
                let fallback = field
                    .fallback
                    .as_deref()
                    .filter(|value| !value.is_empty())
                    .unwrap_or("1");
                let fallback_width = measure_field_text(field, fallback, config)?;
                let per_page = layout
                    .pages
                    .iter()
                    .map(|page| {
                        let text: Cow<'_, str> = if field.field_type == "NUMPAGES" {
                            Cow::Borrowed(total_pages.as_str())
                        } else {
                            crate::docx_layout::regions::page_field_text(
                                page.page_label.as_deref(),
                                u64::from(page.number),
                            )
                        };
                        if layout.partial && field.field_type == "NUMPAGES" {
                            match field.fallback.as_deref().filter(|value| !value.is_empty()) {
                                Some(text) if layout.cached_page_totals => {
                                    measure_field_text(field, text, config)
                                }
                                _ => Ok(0.0),
                            }
                        } else {
                            measure_field_text(field, &text, config)
                        }
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                widths.push(HeaderFooterFieldWidths {
                    pm_start,
                    fallback_width,
                    per_page,
                });
            }
        }
        variant.field_widths = widths;
    }
    Ok(())
}

/// The PAGE and NUMPAGES fields of a block, table cells included.
fn page_fields<'a>(block: &'a LayoutBlock, fields: &mut Vec<&'a FieldRun>) {
    match block {
        LayoutBlock::Paragraph(paragraph) => {
            fields.extend(paragraph.runs.iter().filter_map(|run| match run {
                Run::Field(field) if matches!(field.field_type.as_str(), "PAGE" | "NUMPAGES") => {
                    Some(field)
                }
                _ => None,
            }));
        }
        LayoutBlock::Table(table) => {
            for cell in table.rows.iter().flat_map(|row| &row.cells) {
                for block in &cell.blocks {
                    page_fields(block, fields);
                }
            }
        }
        _ => {}
    }
}

fn integral_position(value: Option<f64>) -> Option<i64> {
    let value = value?;
    (value.is_finite()
        && value.fract() == 0.0
        && value >= i64::MIN as f64
        && value <= i64::MAX as f64)
        .then_some(value as i64)
}

fn measure_field_text(
    field: &FieldRun,
    text: &str,
    config: &MeasurementConfig,
) -> Result<f64, String> {
    let paragraph = ParagraphBlock {
        sdt_groups: None,
        id: BlockId::Num(0.0),
        para_id: None,
        runs: vec![Run::Field(FieldRun {
            fmt: field.fmt.clone(),
            field_type: field.field_type.clone(),
            raw_type: None,
            instruction: None,
            fallback: Some(text.to_owned()),
            locked: false,
            nested_sequences: Vec::new(),
            pm_start: None,
            pm_end: None,
        })],
        attrs: None,
        pm_start: None,
        pm_end: None,
    };
    let extent = measure_paragraph(&paragraph, 1_000_000.0, config)?;
    Ok(extent.lines.first().map_or(0.0, |line| line.width))
}

pub fn contributes_to_flow(block: &LayoutBlock) -> bool {
    match block {
        LayoutBlock::Paragraph(_) => true,
        LayoutBlock::Table(table) => table.floating.is_none(),
        LayoutBlock::Image(image) => {
            image.anchor.as_ref().and_then(|anchor| anchor.is_anchored) != Some(true)
        }
        LayoutBlock::Shape(shape) => shape.position.is_none(),
        LayoutBlock::Chart(_) | LayoutBlock::Reserved(_) => true,
        LayoutBlock::TextBox(text_box) => {
            matches!(text_box.display_mode.as_deref(), None | Some("inline"))
        }
        _ => false,
    }
}

fn visual_bounds(
    blocks: &[LayoutBlock],
    measures: &[BlockExtent],
    height: f64,
    metrics: HeaderFooterMetrics<'_>,
) -> (f64, f64) {
    let mut visual_top = 0.0_f64;
    let mut visual_bottom = 0.0_f64;
    let mut flow = HeaderFooterFlow::default();
    for (block, measure) in blocks.iter().zip(measures) {
        let (before, after) = block_spacing(block);
        let block_height = (extent_height(measure) - before - after).max(0.0);
        let anchor_y = flow.cursor;
        let cursor = if contributes_to_flow(block) {
            flow.place(block_height, before, after)
        } else {
            flow.cursor
        };
        match block {
            LayoutBlock::Paragraph(paragraph) => {
                visual_top = visual_top.min(cursor);
                visual_bottom = visual_bottom.max(cursor + block_height);
                for run in &paragraph.runs {
                    let Run::Image(image) = run else {
                        continue;
                    };
                    if image.position.is_none() {
                        continue;
                    }
                    let top = image_visual_top(image, anchor_y, height, metrics);
                    visual_top = visual_top.min(top);
                    visual_bottom = visual_bottom.max(top + image.height);
                }
            }
            LayoutBlock::TextBox(_) => {
                visual_top = visual_top.min(cursor);
                visual_bottom = visual_bottom.max(cursor + block_height);
            }
            LayoutBlock::Shape(shape) if shape.position.is_some() => {
                let distance = match metrics.kind {
                    HeaderFooterKind::Header => metrics.margins.header,
                    HeaderFooterKind::Footer => metrics.margins.footer,
                }
                .unwrap_or(DEFAULT_HF_DISTANCE_PX);
                let flow_top = match metrics.kind {
                    HeaderFooterKind::Header => distance,
                    HeaderFooterKind::Footer => metrics.page_size.h - distance - height,
                };
                let (_, top) = crate::docx_layout::anchor::resolve_position(
                    shape.position.as_ref(),
                    shape.width,
                    shape.height,
                    &crate::docx_layout::anchor::AnchorFrame {
                        page_width: metrics.page_size.w,
                        page_height: metrics.page_size.h,
                        margin_left: metrics.margins.left,
                        margin_right: metrics.margins.right,
                        margin_top: metrics.margins.top,
                        margin_bottom: metrics.margins.bottom,
                        flow_x: metrics.margins.left,
                        flow_y: flow_top + cursor,
                        flow_width: metrics.page_size.w
                            - metrics.margins.left
                            - metrics.margins.right,
                        flow_height: 0.0,
                        odd_page: true,
                    },
                );
                visual_top = visual_top.min(top - flow_top);
                visual_bottom = visual_bottom.max(top - flow_top + block_height);
            }
            LayoutBlock::Table(_)
            | LayoutBlock::Image(_)
            | LayoutBlock::Shape(_)
            | LayoutBlock::Chart(_)
            | LayoutBlock::Reserved(_) => {
                visual_top = visual_top.min(cursor);
                visual_bottom = visual_bottom.max(cursor + block_height);
            }
            _ => {}
        }
    }
    (visual_top, visual_bottom.max(flow.height()))
}

fn image_visual_top(
    image: &ImageRun,
    paragraph_y: f64,
    flow_height: f64,
    metrics: HeaderFooterMetrics<'_>,
) -> f64 {
    let distance = match metrics.kind {
        HeaderFooterKind::Header => metrics.margins.header.unwrap_or(DEFAULT_HF_DISTANCE_PX),
        HeaderFooterKind::Footer => metrics.margins.footer.unwrap_or(DEFAULT_HF_DISTANCE_PX),
    };
    let flow_top = match metrics.kind {
        HeaderFooterKind::Header => distance,
        HeaderFooterKind::Footer => metrics.page_size.h - distance - flow_height,
    };
    let Some(vertical) = image
        .position
        .as_ref()
        .and_then(|position| position.vertical.as_ref())
    else {
        return paragraph_y;
    };
    let offset = vertical.pos_offset.map(emu_to_pixels);
    match vertical.relative_to.as_deref() {
        Some("page") => {
            if let Some(offset) = offset {
                return offset - flow_top;
            }
            match vertical.align.as_deref() {
                Some("top") => -flow_top,
                Some("bottom") => metrics.page_size.h - image.height - flow_top,
                Some("center") => (metrics.page_size.h - image.height) / 2.0 - flow_top,
                _ => paragraph_y,
            }
        }
        Some("margin") => {
            let margin_height = metrics.page_size.h - metrics.margins.top - metrics.margins.bottom;
            if let Some(offset) = offset {
                return metrics.margins.top + offset - flow_top;
            }
            match vertical.align.as_deref() {
                Some("top") => metrics.margins.top - flow_top,
                Some("bottom") => metrics.margins.top + margin_height - image.height - flow_top,
                Some("center") => {
                    metrics.margins.top + (margin_height - image.height) / 2.0 - flow_top
                }
                _ => paragraph_y,
            }
        }
        _ => offset.map_or(paragraph_y, |offset| paragraph_y + offset),
    }
}

fn emu_to_pixels(value: f64) -> f64 {
    value / 914_400.0 * 96.0
}

fn float_geometry(metrics: HeaderFooterMetrics<'_>) -> crate::docx_layout::display_list::PageFloatGeom {
    crate::docx_layout::display_list::PageFloatGeom {
        horizontal_frame: None,
        page_width: metrics.page_size.w,
        page_height: metrics.page_size.h,
        margin_left: metrics.margins.left,
        margin_top: metrics.margins.top.abs(),
        content_width: metrics.page_size.w - metrics.margins.left - metrics.margins.right,
        content_height: metrics.page_size.h
            - metrics.margins.top.abs()
            - metrics.margins.bottom.abs(),
    }
}

pub fn header_footer_float_bands(
    variant: &HeaderFooterVariant,
    metrics: HeaderFooterMetrics<'_>,
) -> Vec<PageFloatBand> {
    let distance = match metrics.kind {
        HeaderFooterKind::Header => metrics.margins.header,
        HeaderFooterKind::Footer => metrics.margins.footer,
    }
    .unwrap_or(DEFAULT_HF_DISTANCE_PX);
    let flow_top = match metrics.kind {
        HeaderFooterKind::Header => distance,
        HeaderFooterKind::Footer => metrics.page_size.h - distance - variant.flow_height,
    };
    let geom = float_geometry(metrics);
    let mut bands = Vec::new();
    let mut add = |position: Option<&ImageRunPosition>,
                   size: Size,
                   wrap: Option<&str>,
                   behind: bool,
                   distances: BoxEdges,
                   anchor_y: f64,
                   emu: bool,
                   image: bool,
                   css_float: Option<&str>| {
        let Some(position) = position else {
            return;
        };
        if behind
            || position.behind_doc == Some(true)
            || !matches!(wrap, Some("topAndBottom" | "square" | "tight" | "through"))
            || !size.w.is_finite()
            || !size.h.is_finite()
            || size.w <= 0.0
            || size.h <= 0.0
        {
            return;
        }
        let left = metrics.margins.left;
        let right = metrics.page_size.w - metrics.margins.right;
        let mut frame = crate::docx_layout::anchor::AnchorFrame {
            page_width: metrics.page_size.w,
            page_height: metrics.page_size.h,
            margin_left: left,
            margin_right: metrics.margins.right,
            margin_top: metrics.margins.top.abs(),
            margin_bottom: metrics.margins.bottom.abs(),
            flow_x: left,
            flow_y: flow_top + anchor_y,
            flow_width: right - left,
            flow_height: 0.0,
            odd_page: true,
        };
        let finite = |value: f64| {
            if value.is_finite() {
                value.max(0.0)
            } else {
                0.0
            }
        };
        for odd_page in [true, false] {
            frame.odd_page = odd_page;
            let (x, y) = if emu && image {
                let (x, y) = crate::docx_layout::display_list::resolve_anchored_position(
                    Some(position),
                    css_float,
                    size.w,
                    size.h,
                    flow_top + anchor_y - geom.margin_top,
                    &geom,
                );
                (geom.margin_left + x, geom.margin_top + y)
            } else if emu {
                crate::docx_layout::display_list::resolve_hf_box_position(
                    Some(position),
                    css_float,
                    size.w,
                    size.h,
                    flow_top + anchor_y - geom.margin_top,
                    &geom,
                )
            } else {
                crate::docx_layout::anchor::resolve_position(Some(position), size.w, size.h, &frame)
            };
            let y = if image {
                crate::docx_layout::display_list::clamp_wrapped_float_y(y, size.h, wrap, geom.page_height)
            } else {
                y
            };
            let full_width = x - finite(distances.left) - left
                < crate::docx_layout::floating_objects::MIN_WRAP_SEGMENT_WIDTH
                && right - x - size.w - finite(distances.right)
                    < crate::docx_layout::floating_objects::MIN_WRAP_SEGMENT_WIDTH;
            if y.is_finite() && (wrap == Some("topAndBottom") || full_width) {
                bands.push(PageFloatBand {
                    top: y - finite(distances.top),
                    bottom: y + size.h + finite(distances.bottom),
                    odd_page: Some(odd_page),
                });
            }
        }
    };
    let mut flow = HeaderFooterFlow::default();
    for measured in &variant.measured {
        let block = &measured.block;
        let anchor_y = flow.cursor;
        let (before, after) = block_spacing(block);
        let height = (extent_height(&measured.measure) - before - after).max(0.0);
        if contributes_to_flow(block) {
            flow.place(height, before, after);
        }
        let zero = || BoxEdges {
            top: 0.0,
            right: 0.0,
            bottom: 0.0,
            left: 0.0,
        };
        match block {
            LayoutBlock::Paragraph(paragraph) => {
                for run in &paragraph.runs {
                    if let Run::Image(image) = run {
                        let bound = |axis: &str| {
                            image
                                .rotation_bounds
                                .as_ref()
                                .and_then(|bounds| bounds.get(axis))
                                .and_then(serde_json::Value::as_f64)
                        };
                        add(
                            image.position.as_ref(),
                            Size {
                                w: bound("width").unwrap_or(image.width),
                                h: bound("height").unwrap_or(image.height),
                            },
                            image.wrap_type.as_deref(),
                            false,
                            BoxEdges {
                                top: image.dist_top.unwrap_or(0.0),
                                right: image.dist_right.unwrap_or(0.0),
                                bottom: image.dist_bottom.unwrap_or(0.0),
                                left: image.dist_left.unwrap_or(0.0),
                            },
                            anchor_y,
                            true,
                            true,
                            image.css_float.as_deref(),
                        );
                    }
                }
            }
            LayoutBlock::Shape(shape) => add(
                shape.position.as_ref(),
                Size {
                    w: shape.width,
                    h: shape.height,
                },
                shape.wrap_type.as_deref(),
                shape.behind_doc == Some(true),
                shape.wrap_distances.clone().unwrap_or_else(zero),
                anchor_y,
                false,
                false,
                None,
            ),
            LayoutBlock::TextBox(text_box) => add(
                text_box.position.as_ref(),
                Size {
                    w: text_box.width,
                    h: height,
                },
                text_box.wrap_type.as_deref(),
                false,
                BoxEdges {
                    top: text_box.dist_top.unwrap_or(0.0),
                    right: text_box.dist_right.unwrap_or(0.0),
                    bottom: text_box.dist_bottom.unwrap_or(0.0),
                    left: text_box.dist_left.unwrap_or(0.0),
                },
                anchor_y,
                true,
                false,
                text_box.css_float.as_deref(),
            ),
            LayoutBlock::Image(image) => {
                if let Some(anchor) = &image.anchor {
                    add(
                        anchor.position.as_ref(),
                        Size {
                            w: image.width,
                            h: image.height,
                        },
                        anchor.wrap_type.as_deref(),
                        anchor.behind_doc == Some(true),
                        zero(),
                        anchor_y,
                        false,
                        true,
                        None,
                    );
                }
            }
            LayoutBlock::Table(table) => {
                if let Some(floating) = &table.floating {
                    let axis = |relative: Option<&str>, offset, align: Option<&str>, fallback| {
                        Some(AxisPosition {
                            relative_to: Some(relative.unwrap_or(fallback).to_owned()),
                            pos_offset: offset,
                            align: align.map(str::to_owned),
                        })
                    };
                    let position = ImageRunPosition {
                        horizontal: axis(
                            floating.horz_anchor.as_deref(),
                            floating.tblp_x,
                            floating.tblp_x_spec.as_deref(),
                            "margin",
                        ),
                        vertical: axis(
                            floating.vert_anchor.as_deref(),
                            floating.tblp_y,
                            floating.tblp_y_spec.as_deref(),
                            "paragraph",
                        ),
                        use_simple_pos: None,
                        simple_pos: None,
                        relative_height: None,
                        behind_doc: None,
                    };
                    if let BlockExtent::Table(extent) = &measured.measure {
                        add(
                            Some(&position),
                            Size {
                                w: extent.total_width,
                                h: extent.total_height,
                            },
                            Some("square"),
                            false,
                            BoxEdges {
                                top: floating.top_from_text.unwrap_or(0.0),
                                right: floating.right_from_text.unwrap_or(0.0),
                                bottom: floating.bottom_from_text.unwrap_or(0.0),
                                left: floating.left_from_text.unwrap_or(0.0),
                            },
                            anchor_y,
                            false,
                            false,
                            None,
                        );
                    }
                }
            }
            _ => {}
        }
    }
    bands.sort_by(|a, b| a.top.total_cmp(&b.top));
    bands
}

pub fn extend_body_margins(
    page_size: &Size,
    margins: &PageMargins,
    header_height: impl Into<Option<f64>>,
    footer_height: impl Into<Option<f64>>,
) -> PageMargins {
    let header_distance = margins.header.unwrap_or(DEFAULT_HF_DISTANCE_PX);
    let footer_distance = margins.footer.unwrap_or(DEFAULT_HF_DISTANCE_PX);
    let suppress_header = margins.top < 0.0;
    let suppress_footer = margins.bottom < 0.0;
    let effective_top = margins.top.abs();
    let effective_bottom = margins.bottom.abs();
    let mut output = margins.clone();
    output.top = effective_top;
    output.bottom = effective_bottom;
    if !suppress_header
        && let Some(header_height) = header_height.into()
        && header_height > effective_top - header_distance
    {
        output.top = effective_top.max(header_distance + header_height);
    }
    if !suppress_footer
        && let Some(footer_height) = footer_height.into()
        && footer_height > effective_bottom - footer_distance
    {
        output.bottom = effective_bottom.max(footer_distance + footer_height);
    }
    let maximum = (page_size.h - MIN_CONTENT_HEIGHT_PX).max(0.0);
    if output.top + output.bottom > maximum {
        output.bottom = output.bottom.min((maximum - output.top).max(0.0));
        if output.top + output.bottom > maximum {
            output.top = (maximum - output.bottom).max(0.0);
        }
    }
    output
}

