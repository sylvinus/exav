// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! Shared story dispatcher for body and recursively nested block content.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::docx_parse::chart::ChartPartsMap;
use crate::docx_parse::inline::{
    ComplexField, DirectionScope, InlineNode, MathEquation, MathType, Run, RunContent,
    SdtProperties, StructuredFieldContent, inline_holds_field, parse_sdt_properties,
};
use crate::docx_parse::media::MediaMap;
use crate::docx_parse::numbering::NumberingMap;
use crate::docx_parse::paragraph::{
    DrawingContext, HexIdAllocator, Paragraph, ParagraphContent, parse_paragraph_with_story_context,
};
use crate::docx_parse::relationships::RelationshipMap;
use crate::docx_parse::shape::{RelativeRect, Shape, ShapeTextBody, ShapeTextBodyProperties};
use crate::docx_parse::smart_art::SmartArtContext;
use crate::docx_parse::styles::{DocDefaults, StyleMap};
use crate::docx_parse::table::{
    Table, TableCell, TableRow, infer_implicit_single_cell_row_spans,
    parse_document_table_cell_properties, parse_document_table_properties,
    parse_document_table_row_properties, parse_table_cell_property_changes,
    parse_table_cell_structural_change, parse_table_grid, parse_table_property_changes,
    parse_table_row_property_changes, parse_table_row_structural_change,
    row_is_hidden_content_only,
};
use crate::docx_parse::text_box::get_text_box_content_element;
use crate::docx_parse::theme::Theme;
use crate::docx_parse::xml::{ParseBudget, ParseError, XmlElement, XmlNode};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BlockSdt {
    #[serde(rename = "type")]
    pub node_type: String,
    pub properties: SdtProperties,
    pub content: Vec<BlockContent>,
}

/// Block payloads live behind `Arc` so derived views (section content,
/// structured field caches) share the parsed allocation instead of
/// deep-cloning it. Mutation goes through `Arc::make_mut` copy-on-write.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(untagged)]
pub enum BlockContent {
    Paragraph(Arc<Paragraph>),
    Table(Arc<Table>),
    BlockSdt(Arc<BlockSdt>),
    RawXml(Arc<crate::docx_parse::inline::RawInlineXml>),
}

impl<'de> Deserialize<'de> for BlockContent {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(deserializer)?;
        decode_block(value).map_err(serde::de::Error::custom)
    }
}

fn decode_block(value: serde_json::Value) -> serde_json::Result<BlockContent> {
    use serde_json::Value;

    enum Pending {
        Block(Value),
        Control(Arc<BlockSdt>, usize),
        Table(Arc<Table>, Vec<usize>),
    }

    let mut pending = vec![Pending::Block(value)];
    let mut blocks = Vec::new();
    while let Some(task) = pending.pop() {
        let block = match task {
            Pending::Block(mut value) => match value.get("type").and_then(Value::as_str) {
                Some("paragraph") => BlockContent::Paragraph(serde_json::from_value(value)?),
                Some("rawXml") => BlockContent::RawXml(serde_json::from_value(value)?),
                Some("blockSdt") => {
                    let children = value
                        .get_mut("content")
                        .and_then(Value::as_array_mut)
                        .map(std::mem::take)
                        .unwrap_or_default();
                    pending.push(Pending::Control(
                        serde_json::from_value(value)?,
                        children.len(),
                    ));
                    pending.extend(children.into_iter().rev().map(Pending::Block));
                    continue;
                }
                Some("table") => {
                    let cells = value
                        .get_mut("rows")
                        .and_then(Value::as_array_mut)
                        .into_iter()
                        .flatten()
                        .filter_map(|row| row.get_mut("cells").and_then(Value::as_array_mut))
                        .flatten();
                    let mut lengths = Vec::new();
                    let mut children = Vec::new();
                    for cell in cells {
                        if let Some(content) = cell.get_mut("content").and_then(Value::as_array_mut)
                        {
                            lengths.push(content.len());
                            children.append(content);
                        }
                    }
                    pending.push(Pending::Table(serde_json::from_value(value)?, lengths));
                    pending.extend(children.into_iter().rev().map(Pending::Block));
                    continue;
                }
                _ => return Err(serde::de::Error::custom("invalid block type")),
            },
            Pending::Control(mut control, length) => {
                Arc::make_mut(&mut control).content = blocks.split_off(blocks.len() - length);
                BlockContent::BlockSdt(control)
            }
            Pending::Table(mut table, lengths) => {
                let start = blocks.len() - lengths.iter().sum::<usize>();
                let mut children = blocks.drain(start..);
                for (cell, length) in Arc::make_mut(&mut table)
                    .rows
                    .iter_mut()
                    .flat_map(|row| &mut row.cells)
                    .zip(lengths)
                {
                    cell.content = children.by_ref().take(length).collect();
                }
                BlockContent::Table(table)
            }
        };
        blocks.push(block);
    }
    Ok(blocks.pop().unwrap())
}

impl BlockContent {
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FieldMode {
    Code,
    Result,
}

#[derive(Clone, Debug, Default)]
struct FieldEvents {
    external_separates: usize,
    external_ends: usize,
    unmatched_modes: Vec<FieldMode>,
}

#[derive(Clone, Debug)]
struct FieldRecord {
    owner_block: usize,
    owner_content: usize,
    code_end: Option<usize>,
    result_end: Option<usize>,
}

#[derive(Clone, Copy, Debug)]
struct OpenField {
    record: usize,
    mode: FieldMode,
}

/// Dispatches every recursive story boundary.
pub struct StoryParser<'a, 'limits> {
    pub relationships: Option<&'a RelationshipMap>,
    pub theme: Option<&'a Theme>,
    pub styles: Option<&'a StyleMap>,
    pub doc_defaults: Option<&'a DocDefaults>,
    pub numbering: Option<&'a NumberingMap>,
    pub media: &'a MediaMap,
    pub charts: &'a ChartPartsMap,
    pub smart_art: &'a mut SmartArtContext,
    pub budget: &'a mut ParseBudget<'limits>,
    pub ids: &'a mut HexIdAllocator,
    pub part: &'a str,
}

#[derive(Clone, Copy)]
pub(crate) struct StoryContext {
    pub in_header_footer: bool,
    pub watermark_claimed_separately: bool,
}

pub const PREVIEW_MIN_BLOCKS: usize = 32;

pub(crate) struct LegacyBodyCut {
    limit: usize,
    blocks: usize,
    open_fields: usize,
    stopped: bool,
}

impl LegacyBodyCut {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            limit,
            blocks: 0,
            open_fields: 0,
            stopped: false,
        }
    }

    pub(crate) fn read_child(&mut self, name: &str) {
        if is_story_block_name(name) {
            self.stopped |= self.blocks >= self.limit && self.open_fields == 0;
            self.blocks = self.blocks.saturating_add(1);
        }
    }

    pub(crate) fn finish_block(&mut self, external_ends: usize, unmatched_fields: usize) {
        if !self.stopped {
            // Unparsed field openings can only overestimate the fields the dispatcher retains.
            self.open_fields = self
                .open_fields
                .saturating_sub(external_ends)
                .saturating_add(unmatched_fields);
        }
    }

    pub(crate) fn is_partial(&self) -> bool {
        self.stopped
    }
}

impl StoryParser<'_, '_> {
    pub(crate) fn parse_header_footer_blocks(
        &mut self,
        parent: &XmlElement,
        is_header: bool,
    ) -> Result<Vec<BlockContent>, ParseError> {
        self.parse_blocks_with_context(
            parent,
            0,
            StoryContext {
                in_header_footer: true,
                watermark_claimed_separately: is_header,
            },
        )
    }

    fn parse_blocks_with_context(
        &mut self,
        parent: &XmlElement,
        depth: usize,
        context: StoryContext,
    ) -> Result<Vec<BlockContent>, ParseError> {
        self.parse_blocks_until_with_context(parent, depth, context, None, None, None, None)
            .map(|(content, _, _)| content)
    }

    pub fn parse_blocks(
        &mut self,
        parent: &XmlElement,
        depth: usize,
        in_header_footer: bool,
    ) -> Result<Vec<BlockContent>, ParseError> {
        self.parse_blocks_until(parent, depth, in_header_footer, None)
            .map(|(content, _)| content)
    }

    /// [`Self::parse_blocks`] that stops once it holds `limit` blocks and no
    /// field it opened is still open. Also returns how many of the parent's
    /// children it read.
    pub fn parse_blocks_until(
        &mut self,
        parent: &XmlElement,
        depth: usize,
        in_header_footer: bool,
        limit: Option<usize>,
    ) -> Result<(Vec<BlockContent>, usize), ParseError> {
        self.parse_blocks_until_with_read_limit(
            parent,
            depth,
            in_header_footer,
            limit,
            None,
            None,
            None,
        )
        .map(|(content, read, _)| (content, read))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn parse_blocks_until_with_read_limit(
        &mut self,
        parent: &XmlElement,
        depth: usize,
        in_header_footer: bool,
        limit: Option<usize>,
        read_limit: Option<usize>,
        paragraph_budget: Option<usize>,
        legacy_partial: Option<bool>,
    ) -> Result<(Vec<BlockContent>, usize, bool), ParseError> {
        self.parse_blocks_until_with_context(
            parent,
            depth,
            StoryContext {
                in_header_footer,
                watermark_claimed_separately: in_header_footer,
            },
            limit,
            read_limit,
            paragraph_budget,
            legacy_partial,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn parse_blocks_until_with_context(
        &mut self,
        parent: &XmlElement,
        depth: usize,
        context: StoryContext,
        limit: Option<usize>,
        read_limit: Option<usize>,
        paragraph_budget: Option<usize>,
        mut legacy_partial: Option<bool>,
    ) -> Result<(Vec<BlockContent>, usize, bool), ParseError> {
        self.budget.check_nesting_depth(depth, self.part)?;
        let mut content = Vec::new();
        let mut records: Vec<FieldRecord> = Vec::new();
        let mut open_fields: Vec<OpenField> = Vec::new();
        let mut beyond_fields = 0usize;
        let mut read = 0;
        let mut weight = 0usize;
        let mut budget_stopped = false;
        let mut legacy_cut = paragraph_budget
            .filter(|_| legacy_partial.is_none())
            .and_then(|_| limit.map(LegacyBodyCut::new));

        let children = transparent_children(parent, false);
        for child in &children {
            if read_limit.is_some_and(|limit| read >= limit) {
                break;
            }
            let budget_reached = paragraph_budget.is_some_and(|budget| weight >= budget)
                && content.len() >= PREVIEW_MIN_BLOCKS
                && is_story_block(child)
                && open_fields.is_empty()
                && *legacy_partial.get_or_insert_with(|| {
                    let Some(mut cut) = legacy_cut.take() else {
                        return false;
                    };
                    for child in children
                        .iter()
                        .take(read_limit.unwrap_or(children.len()))
                        .skip(read)
                    {
                        cut.read_child(&child.name);
                        if cut.is_partial() {
                            return true;
                        }
                        if typed_block(child) {
                            let events = scan_field_block_events(child);
                            cut.finish_block(events.external_ends, events.unmatched_modes.len());
                        }
                    }
                    false
                });
            if open_fields.is_empty()
                && (limit.is_some_and(|limit| content.len() >= limit) || budget_reached)
            {
                budget_stopped = budget_reached;
                break;
            }
            read += 1;
            exav_office_base::ooxml_opc::progress::tick();
            if let Some(cut) = &mut legacy_cut {
                cut.read_child(&child.name);
            }
            let paragraphs_before = self.budget.paragraph_count();
            if !typed_block(child) {
                let raw = if is_block_bookmark(parent, child) {
                    Some(crate::docx_parse::inline::RawInlineXml {
                        node_type: crate::docx_parse::inline::RawInlineXmlType::RawXml,
                        xml: bookmark_source(child),
                        source_ordinal: None,
                    })
                } else {
                    crate::docx_parse::inline::raw_foreign_node(child, self.budget)
                };
                if let Some(raw) = raw {
                    extend_open_fields(&mut records, &open_fields, content.len());
                    content.push(BlockContent::RawXml(Arc::new(raw)));
                    weight = weight.saturating_add(
                        self.budget
                            .paragraph_count()
                            .saturating_sub(paragraphs_before)
                            .max(1),
                    );
                }
                continue;
            }
            let events = scan_field_block_events(child);
            if let Some(cut) = &mut legacy_cut {
                cut.finish_block(events.external_ends, events.unmatched_modes.len());
            }
            if events.external_separates > 0
                && beyond_fields == 0
                && let Some(open) = open_fields.last_mut()
            {
                open.mode = FieldMode::Result;
            }
            self.budget.charge_block(self.part)?;
            let mut parsed = match child.local_name() {
                "p" => self.parse_story_paragraph(child, depth, context)?,
                "tbl" => BlockContent::Table(Arc::new(self.parse_table(child, depth, context)?)),
                "sdt" => {
                    BlockContent::BlockSdt(Arc::new(self.parse_block_sdt(child, depth, context)?))
                }
                "oMath" | "oMathPara" => {
                    self.budget.charge_paragraph(self.part)?;
                    BlockContent::Paragraph(Arc::new(math_paragraph(child)))
                }
                _ => unreachable!(),
            };

            remove_external_field_end_runs(&mut parsed, events.external_ends);
            let parsed_index = content.len();
            extend_open_fields(&mut records, &open_fields, parsed_index);
            for _ in 0..events.external_ends {
                if beyond_fields > 0 {
                    beyond_fields -= 1;
                    continue;
                }
                if open_fields.pop().is_none() {
                    break;
                }
            }
            content.push(parsed);
            weight = weight.saturating_add(
                self.budget
                    .paragraph_count()
                    .saturating_sub(paragraphs_before)
                    .max(1),
            );

            if !events.unmatched_modes.is_empty() {
                let candidates = top_level_complex_field_indices(&content[parsed_index]);
                let start = candidates
                    .len()
                    .saturating_sub(events.unmatched_modes.len());
                for (content_index, mode) in candidates[start..]
                    .iter()
                    .copied()
                    .zip(events.unmatched_modes.iter().copied())
                {
                    if open_fields.len() >= crate::docx_parse::inline::MAX_FIELD_NESTING {
                        beyond_fields += 1;
                        continue;
                    }
                    let record = records.len();
                    records.push(FieldRecord {
                        owner_block: parsed_index,
                        owner_content: content_index,
                        code_end: None,
                        result_end: None,
                    });
                    open_fields.push(OpenField { record, mode });
                }
            }
        }

        attach_recorded_field_blocks(&mut content, records);
        Ok((content, read, budget_stopped))
    }

    #[inline(never)]
    fn parse_story_paragraph(
        &mut self,
        child: &XmlElement,
        depth: usize,
        context: StoryContext,
    ) -> Result<BlockContent, ParseError> {
        let mut drawing = DrawingContext {
            media: self.media,
            charts: self.charts,
            smart_art: &mut *self.smart_art,
        };
        let mut paragraph = parse_paragraph_with_story_context(
            child,
            self.relationships,
            self.theme,
            self.styles,
            self.doc_defaults,
            self.numbering,
            self.part,
            self.budget,
            self.ids,
            Some(&mut drawing),
            context,
            depth,
        )?;
        self.enrich_paragraph_text_boxes(&mut paragraph, child, depth)?;
        Ok(BlockContent::Paragraph(Arc::new(paragraph)))
    }

    fn parse_block_sdt(
        &mut self,
        element: &XmlElement,
        depth: usize,
        context: StoryContext,
    ) -> Result<BlockSdt, ParseError> {
        let next_depth = depth.saturating_add(1);
        self.budget.check_nesting_depth(next_depth, self.part)?;
        let nested = match element.child("w", "sdtContent") {
            Some(container) => self.parse_blocks_with_context(container, next_depth, context)?,
            None => Vec::new(),
        };
        Ok(BlockSdt {
            node_type: "blockSdt".to_owned(),
            properties: parse_sdt_properties(
                element.child("w", "sdtPr"),
                element.child("w", "sdtEndPr"),
                self.theme,
            ),
            content: nested,
        })
    }

    fn parse_table(
        &mut self,
        element: &XmlElement,
        depth: usize,
        context: StoryContext,
    ) -> Result<Table, ParseError> {
        self.budget.charge_table(self.part)?;
        let properties = element.child("w", "tblPr");
        let formatting = parse_document_table_properties(properties);
        let mut table = Table {
            node_type: "table".to_owned(),
            property_changes: parse_table_property_changes(properties, formatting.as_ref()),
            formatting,
            column_widths: parse_table_grid(element.child("w", "tblGrid")),
            rows: Vec::new(),
            trailing_bookmarks: None,
        };
        let mut pending = Vec::new();
        for child in transparent_children(element, true) {
            if is_block_bookmark(element, child) {
                pending.push(bookmark_source(child));
            } else if child.matches_name("w", "tr") {
                self.budget.charge_table_row(self.part)?;
                let mut row = self.parse_table_row(child, depth, context)?;
                row.leading_bookmarks = take_bookmarks(&mut pending);
                table.rows.push(row);
            }
        }
        table.trailing_bookmarks = take_bookmarks(&mut pending);
        infer_implicit_single_cell_row_spans(&mut table);
        Ok(table)
    }

    fn parse_table_row(
        &mut self,
        element: &XmlElement,
        depth: usize,
        context: StoryContext,
    ) -> Result<TableRow, ParseError> {
        let properties = element.child("w", "trPr");
        let mut formatting = parse_document_table_row_properties(properties);
        let property_changes = parse_table_row_property_changes(properties, formatting.as_ref());
        if let Some(formatting) = formatting
            .as_mut()
            .filter(|value| value.hidden == Some(true))
        {
            formatting.hidden_content_only =
                row_is_hidden_content_only(element, self.styles, self.doc_defaults).then_some(true);
        }
        let mut row = TableRow {
            node_type: "tableRow".to_owned(),
            extra_attributes: (!element.attributes.is_empty()).then(|| {
                element
                    .attributes
                    .iter()
                    .map(|(name, value)| crate::docx_parse::paragraph::RawAttribute {
                        name: name.clone(),
                        value: value.clone(),
                    })
                    .collect()
            }),
            property_changes,
            structural_change: parse_table_row_structural_change(properties),
            formatting,
            cells: Vec::new(),
            leading_bookmarks: None,
            trailing_bookmarks: None,
        };
        let mut pending = Vec::new();
        for child in transparent_children(element, true) {
            if is_block_bookmark(element, child) {
                pending.push(bookmark_source(child));
            } else if child.matches_name("w", "tc") {
                self.budget.charge_table_cell(self.part)?;
                let mut cell = self.parse_table_cell(child, depth, context)?;
                cell.leading_bookmarks = take_bookmarks(&mut pending);
                row.cells.push(cell);
            }
        }
        row.trailing_bookmarks = take_bookmarks(&mut pending);
        Ok(row)
    }

    fn parse_table_cell(
        &mut self,
        element: &XmlElement,
        depth: usize,
        context: StoryContext,
    ) -> Result<TableCell, ParseError> {
        let properties = element.child("w", "tcPr");
        let formatting = parse_document_table_cell_properties(properties);
        let cell_depth = depth.saturating_add(1);
        self.budget.check_nesting_depth(cell_depth, self.part)?;
        let mut content = self.parse_blocks_with_context(element, cell_depth, context)?;
        if content.iter().all(is_bookmark_block) {
            self.budget.charge_block(self.part)?;
            self.budget.charge_paragraph(self.part)?;
            content.push(BlockContent::Paragraph(Arc::new(empty_paragraph())));
        }
        Ok(TableCell {
            node_type: "tableCell".to_owned(),
            property_changes: parse_table_cell_property_changes(properties, formatting.as_ref()),
            structural_change: parse_table_cell_structural_change(properties),
            formatting,
            content,
            leading_bookmarks: None,
        })
    }

    fn enrich_paragraph_text_boxes(
        &mut self,
        paragraph: &mut Paragraph,
        source: &XmlElement,
        depth: usize,
    ) -> Result<(), ParseError> {
        let runs = self.budget.take_paragraph_runs();
        if paragraph.content.is_empty() {
            return Ok(());
        }
        let mut run_index = 0usize;
        for run in direction_scoped_elements(source)
            .into_iter()
            .filter(|child| child.local_name() == "r")
        {
            let target = runs.get(run_index).copied().flatten().unwrap_or(run_index);
            for child in run.child_elements() {
                match child.local_name() {
                    "drawing" => {
                        self.enrich_text_box_drawing(paragraph, child, child, target, depth)?
                    }
                    "pict" => self.enrich_vml_text_box(paragraph, child, depth)?,
                    "AlternateContent" => {
                        let shared = crate::docx_parse::text_box::shares_a_bookmarked_branch(child);
                        if shared
                            && holds_whole_alternate_content(
                                paragraph,
                                &crate::docx_parse::text_box::source_xml(child),
                            )
                        {
                            continue;
                        }
                        let branch = child
                            .child_elements()
                            .find(|branch| branch.local_name() == "Choice")
                            .or_else(|| {
                                child
                                    .child_elements()
                                    .find(|branch| branch.local_name() == "Fallback")
                            });
                        if let Some(branch) = branch {
                            for item in branch.child_elements() {
                                match item.local_name() {
                                    "drawing" => self.enrich_text_box_drawing(
                                        paragraph,
                                        item,
                                        if shared { item } else { child },
                                        target,
                                        depth,
                                    )?,
                                    "pict" => self.enrich_vml_text_box(paragraph, item, depth)?,
                                    _ => {}
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            run_index = run_index.saturating_add(1);
        }
        Ok(())
    }

    fn enrich_text_box_drawing(
        &mut self,
        paragraph: &mut Paragraph,
        drawing: &XmlElement,
        source: &XmlElement,
        run_index: usize,
        depth: usize,
    ) -> Result<(), ParseError> {
        let Some(mut shape) = crate::docx_parse::text_box::text_box_shape(drawing, Vec::new()) else {
            return Ok(());
        };
        let content = if let Some(shape) = find_descendant_by_name(drawing, "wps:wsp", 0)
            && let Some(container) = get_text_box_content_element(shape)
        {
            self.parse_text_box_content(container, depth)?
        } else {
            Vec::new()
        };
        shape.text_body.as_mut().unwrap().content = content;
        crate::docx_parse::text_box::capture_bookmark_source(&mut shape, source);
        let mut target = run_index;
        if target >= paragraph.content.len() {
            let Some(last_run) = paragraph.content.iter().rposition(|content| {
                matches!(content, ParagraphContent::Inline(InlineNode::Run(_)))
            }) else {
                return Ok(());
            };
            target = last_run;
        }
        if let Some(ParagraphContent::Inline(InlineNode::Run(run))) =
            paragraph.content.get_mut(target)
        {
            run.content.push(RunContent::Shape {
                shape: Box::new(shape),
                drawing_properties: crate::docx_parse::image::parse_drawing_properties(drawing),
            });
        }
        Ok(())
    }

    pub(crate) fn parse_text_box_content(
        &mut self,
        container: &XmlElement,
        depth: usize,
    ) -> Result<Vec<serde_json::Value>, ParseError> {
        self.parse_blocks(container, depth.saturating_add(1), false)?
            .into_iter()
            .map(serde_json::to_value)
            .collect::<Result<_, _>>()
            .map_err(|error| ParseError::Canonical(error.to_string()))
    }

    fn enrich_vml_text_box(
        &mut self,
        paragraph: &mut Paragraph,
        pict: &XmlElement,
        depth: usize,
    ) -> Result<(), ParseError> {
        let Some(mut text_box) = crate::docx_parse::vml::parse_vml_text_box(pict) else {
            return Ok(());
        };
        let Some(container) = crate::docx_parse::vml::vml_text_box_content_element(pict) else {
            return Ok(());
        };
        let pict_xml = crate::docx_parse::text_box::source_xml(pict);
        let slot = paragraph
            .content
            .iter_mut()
            .filter_map(|content| match content {
                ParagraphContent::Inline(InlineNode::Run(run)) => Some(run),
                _ => None,
            })
            .flat_map(|run| run.content.iter_mut())
            .find_map(|content| match content {
                RunContent::OpaqueDrawing {
                    kind,
                    xml,
                    text_box: slot @ None,
                    ..
                } if (kind == "pict" && *xml == pict_xml)
                    || (kind == "alternateContent" && xml.contains(&pict_xml)) =>
                {
                    Some(slot)
                }
                _ => None,
            });
        let Some(slot) = slot else {
            return Ok(());
        };
        // The box is display-only: its paragraphs take no ids or budget
        // from the document the save writes.
        let ids = self.ids.clone();
        let budget = self.budget.clone();
        self.budget.connector_story = None;
        let content = self.parse_text_box_content(container, depth);
        *self.ids = ids;
        *self.budget = budget;
        let Ok(content) = content else {
            return Ok(());
        };
        let mut shape = Shape::empty("textBox".to_owned(), text_box.size);
        shape.text_box = Some(true);
        shape.id = text_box.id;
        shape.name = text_box.name;
        shape.hidden = text_box
            .position
            .as_ref()
            .and_then(|position| position.hidden);
        shape.position = text_box.position;
        shape.wrap = text_box.wrap;
        shape.fill = text_box.fill;
        shape.outline = text_box.outline;
        let rotation = text_box
            .body_properties
            .as_mut()
            .and_then(|body| body.rotation.take());
        shape.transform = rotation.map(|rotation| crate::docx_parse::drawingml::Transform2D {
            rotation: Some(rotation),
            flip_h: None,
            flip_v: None,
        });
        let body: Option<ShapeTextBodyProperties> = text_box.body_properties.map(Into::into);
        shape.text_body = Some(ShapeTextBody {
            vertical: None,
            rotation: None,
            anchor: body.as_ref().and_then(|body| body.anchor.clone()),
            anchor_center: None,
            auto_fit: None,
            margins: text_box.margins.map(|margins| RelativeRect {
                left: margins.left,
                top: margins.top,
                right: margins.right,
                bottom: margins.bottom,
            }),
            content,
        });
        shape.text_body_properties = body;
        *slot = Some(Box::new(shape));
        Ok(())
    }
}

/// `parent`'s children in document order, descending through `w:customXml`
/// and `w:smartTag` wrappers, and through `w:sdt`/`w:sdtContent` when `through_sdt`.
fn holds_whole_alternate_content(paragraph: &Paragraph, xml: &str) -> bool {
    paragraph.content.iter().any(|content| {
        matches!(content, ParagraphContent::Inline(InlineNode::Run(run))
            if run.content.iter().any(|item| matches!(item,
                RunContent::OpaqueDrawing { kind, xml: whole, .. }
                    if kind == "alternateContent" && whole == xml)))
    })
}

pub(crate) fn transparent_children(parent: &XmlElement, through_sdt: bool) -> Vec<&XmlElement> {
    let mut children = Vec::new();
    visit_transparent_children(parent, through_sdt, &mut Vec::new(), &mut |_, child| {
        children.push(child)
    });
    children
}

fn visit_transparent_children<'a>(
    parent: &'a XmlElement,
    through_sdt: bool,
    path: &mut Vec<u32>,
    visit: &mut impl FnMut(&[u32], &'a XmlElement),
) {
    for (ordinal, child) in parent.child_elements().enumerate() {
        path.push(ordinal as u32);
        if child.matches_name("w", "customXml") || child.matches_name("w", "smartTag") {
            visit_transparent_children(child, through_sdt, path, visit);
        } else if through_sdt && child.matches_name("w", "sdt") {
            if let Some((index, content)) = child
                .child_elements()
                .enumerate()
                .find(|(_, element)| element.matches_name("w", "sdtContent"))
            {
                path.push(index as u32);
                visit_transparent_children(content, through_sdt, path, visit);
                path.pop();
            }
        } else {
            visit(path, child);
        }
        path.pop();
    }
}

/// `parent`'s inline children in document order, descending through `w:customXml`,
/// `w:smartTag`, `w:dir` and `w:bdo`, each with the `w:dir`/`w:bdo` scopes around it inside
/// `parent`, outermost first.
pub(crate) fn direction_scoped_children<'a>(
    parent: &'a XmlElement,
    scope_budget: &mut impl DirectionScopeBudget,
) -> Result<Vec<(Vec<DirectionScope>, &'a XmlElement)>, ParseError> {
    let mut children = Vec::new();
    visit_direction_scoped_children(parent, &mut Vec::new(), scope_budget, &mut children)?;
    Ok(children)
}

/// The scope ids of a walk and the budget its copies of scope data are charged to.
pub(crate) trait DirectionScopeBudget {
    fn next_id(&mut self) -> u32;
    fn charge_copy(&mut self, scopes: &[DirectionScope]) -> Result<(), ParseError>;
}

/// Ids and charges from the document's parse budget.
pub(crate) struct BudgetScopes<'b, 'l> {
    pub(crate) budget: &'b mut ParseBudget<'l>,
    pub(crate) part: &'b str,
}

impl DirectionScopeBudget for BudgetScopes<'_, '_> {
    fn next_id(&mut self) -> u32 {
        self.budget.next_direction_scope()
    }

    fn charge_copy(&mut self, scopes: &[DirectionScope]) -> Result<(), ParseError> {
        self.budget
            .charge_direction_scope_bytes(crate::docx_parse::inline::scope_copy_bytes(scopes), self.part)
    }
}

/// Ids counted from zero, with copies charged to the document's parse budget.
pub(crate) struct LocalScopes<'b, 'l> {
    pub(crate) next: u32,
    pub(crate) budget: &'b ParseBudget<'l>,
    pub(crate) part: &'b str,
}

impl DirectionScopeBudget for LocalScopes<'_, '_> {
    fn next_id(&mut self) -> u32 {
        self.next += 1;
        self.next - 1
    }

    fn charge_copy(&mut self, scopes: &[DirectionScope]) -> Result<(), ParseError> {
        self.budget
            .charge_direction_scope_bytes(crate::docx_parse::inline::scope_copy_bytes(scopes), self.part)
    }
}

fn visit_direction_scoped_children<'a>(
    parent: &'a XmlElement,
    scopes: &mut Vec<DirectionScope>,
    scope_budget: &mut impl DirectionScopeBudget,
    children: &mut Vec<(Vec<DirectionScope>, &'a XmlElement)>,
) -> Result<(), ParseError> {
    for child in parent.child_elements() {
        if child.matches_name("w", "customXml") || child.matches_name("w", "smartTag") {
            visit_direction_scoped_children(child, scopes, scope_budget, children)?;
        } else if (child.matches_name("w", "dir") || child.matches_name("w", "bdo"))
            && let Some(scope) = crate::docx_parse::inline::direction_scope(child, scope_budget.next_id())
        {
            scopes.push(scope);
            visit_direction_scoped_children(child, scopes, scope_budget, children)?;
            scopes.pop();
        } else {
            if !scopes.is_empty() {
                scope_budget.charge_copy(scopes)?;
            }
            children.push((scopes.clone(), child));
        }
    }
    Ok(())
}

/// `parent`'s inline children in document order, descending as `direction_scoped_children`
/// does, without their scopes.
pub(crate) fn direction_scoped_elements(parent: &XmlElement) -> Vec<&XmlElement> {
    let mut children = Vec::new();
    visit_direction_scoped_elements(parent, &mut children);
    children
}

fn visit_direction_scoped_elements<'a>(parent: &'a XmlElement, children: &mut Vec<&'a XmlElement>) {
    for child in parent.child_elements() {
        if child.matches_name("w", "customXml")
            || child.matches_name("w", "smartTag")
            || ((child.matches_name("w", "dir") || child.matches_name("w", "bdo"))
                && crate::docx_parse::inline::direction_scope(child, 0).is_some())
        {
            visit_direction_scoped_elements(child, children);
        } else {
            children.push(child);
        }
    }
}

/// Whether the story dispatcher reads `element` as a typed block.
fn typed_block(element: &XmlElement) -> bool {
    typed_block_name(&element.name)
}

pub(crate) fn typed_block_name(name: &str) -> bool {
    matches!(
        crate::docx_parse::xml::local_name(name),
        "p" | "tbl" | "sdt" | "oMath" | "oMathPara"
    )
}

pub(crate) fn is_bookmark_block(block: &BlockContent) -> bool {
    let BlockContent::RawXml(raw) = block else {
        return false;
    };
    let name = raw
        .xml
        .trim_start()
        .strip_prefix('<')
        .unwrap_or_default()
        .split(|character: char| character.is_ascii_whitespace() || matches!(character, '/' | '>'))
        .next()
        .unwrap_or_default();
    matches!(name, "w:bookmarkStart" | "w:bookmarkEnd")
}

/// A bookmark boundary's XML for replay outside its source ancestors.
pub(crate) fn bookmark_source(element: &XmlElement) -> String {
    element
        .bookmark_replay_xml
        .clone()
        .or_else(|| element.bookmark_xml.clone())
        .unwrap_or_else(|| element.to_raw_inline_xml())
}

fn take_bookmarks(pending: &mut Vec<String>) -> Option<Vec<String>> {
    (!pending.is_empty()).then(|| std::mem::take(pending))
}

/// Whether `parent` holds a block bookmark directly or through `w:customXml` / `w:smartTag`.
pub(crate) fn has_direct_block_bookmark(parent: &XmlElement) -> bool {
    transparent_children(parent, false)
        .into_iter()
        .any(|child| is_block_bookmark(parent, child))
}

pub(crate) fn is_block_bookmark(parent: &XmlElement, element: &XmlElement) -> bool {
    matches!(
        parent.name.as_str(),
        "w:body"
            | "w:tbl"
            | "w:tr"
            | "w:tc"
            | "w:sdtContent"
            | "w:hdr"
            | "w:ftr"
            | "w:footnote"
            | "w:endnote"
            | "w:comment"
            | "w:txbxContent"
    ) && matches!(element.name.as_str(), "w:bookmarkStart" | "w:bookmarkEnd")
}

/// Whether the story dispatcher reads `element` as a block: a typed one, or foreign markup it
/// keeps as a raw block.
fn is_story_block(element: &XmlElement) -> bool {
    is_story_block_name(&element.name)
}

fn is_story_block_name(name: &str) -> bool {
    typed_block_name(name) || crate::docx_parse::inline::is_foreign_name(name)
}

/// The elements [`StoryParser::parse_blocks`] reads as blocks from `parent`, in order, each with
/// its element-child ordinals below `parent`.
pub fn story_block_elements(parent: &XmlElement) -> Vec<(Vec<u32>, &XmlElement)> {
    let mut blocks = Vec::new();
    visit_transparent_children(parent, false, &mut Vec::new(), &mut |path, child| {
        if is_story_block(child) || is_block_bookmark(parent, child) {
            blocks.push((path.to_vec(), child));
        }
    });
    blocks
}

/// The rows of a `w:tbl`, or the cells of a `w:tr`, as the table parser reads them, each with
/// its element-child ordinals below `parent`.
pub fn table_part_elements<'a>(
    parent: &'a XmlElement,
    local: &str,
) -> Vec<(Vec<u32>, &'a XmlElement)> {
    let mut parts = Vec::new();
    visit_transparent_children(parent, true, &mut Vec::new(), &mut |path, child| {
        if child.matches_name("w", local) {
            parts.push((path.to_vec(), child));
        }
    });
    parts
}

fn scan_field_block_events(root: &XmlElement) -> FieldEvents {
    let mut events = FieldEvents::default();
    let mut modes = Vec::new();
    let mut stack = vec![root];
    while let Some(element) = stack.pop() {
        if element.local_name() == "fldChar" {
            match element.attribute(Some("w"), "fldCharType") {
                Some("begin") => modes.push(FieldMode::Code),
                Some("separate") => match modes.last_mut() {
                    Some(mode) => *mode = FieldMode::Result,
                    None => events.external_separates += 1,
                },
                Some("end") => {
                    if modes.pop().is_none() {
                        events.external_ends += 1;
                    }
                }
                _ => {}
            }
        }
        let children: Vec<_> = element.child_elements().collect();
        stack.extend(children.into_iter().rev());
    }
    events.unmatched_modes = modes;
    events
}

fn top_level_complex_field_indices(block: &BlockContent) -> Vec<usize> {
    let BlockContent::Paragraph(paragraph) = block else {
        return Vec::new();
    };
    paragraph
        .content
        .iter()
        .enumerate()
        .filter_map(|(index, content)| {
            matches!(
                content,
                ParagraphContent::Inline(InlineNode::ComplexField(_))
            )
            .then_some(index)
        })
        .collect()
}

/// Extends every open field's span to the block at `index`, in the phase the field is in.
fn extend_open_fields(records: &mut [FieldRecord], open_fields: &[OpenField], index: usize) {
    for open in open_fields {
        let target = &mut records[open.record];
        match open.mode {
            FieldMode::Code => target.code_end = Some(index),
            FieldMode::Result => target.result_end = Some(index),
        }
    }
}

fn attach_recorded_field_blocks(content: &mut [BlockContent], records: Vec<FieldRecord>) {
    for record in records.into_iter().rev() {
        let owner = record.owner_block;
        let Some(end) = record.result_end.or(record.code_end) else {
            continue;
        };
        let (head, later) = content.split_at_mut(owner + 1);
        let Some(field) = complex_field_mut(head, owner, record.owner_content) else {
            continue;
        };
        if let Some(code_end) = record.code_end {
            let code = structured_or_runs(&mut field.structured_code, &field.field_code);
            code.block_count = Some(code_end - owner);
        }
        if let Some(result_end) = record.result_end {
            let result = structured_or_runs(&mut field.structured_result, &field.field_result);
            result.block_count = Some(result_end - record.code_end.unwrap_or(owner));
        }
        field.project_leaf_tree(&later[..end - owner]);
    }
}

fn structured_or_runs<'a>(
    content: &'a mut Option<StructuredFieldContent>,
    runs: &[Run],
) -> &'a mut StructuredFieldContent {
    content.get_or_insert_with(|| StructuredFieldContent {
        inline: Some(runs.iter().cloned().map(InlineNode::Run).collect()),
        blocks: None,
        block_count: None,
    })
}

pub(crate) fn blocks_hold_field(blocks: &[BlockContent]) -> bool {
    blocks.iter().any(|block| match block {
        BlockContent::Paragraph(paragraph) => {
            paragraph.content.iter().any(|content| match content {
                ParagraphContent::Inline(node) => inline_holds_field(std::slice::from_ref(node)),
                ParagraphContent::Tracked(change) => inline_holds_field(&change.content),
                _ => false,
            })
        }
        BlockContent::Table(table) => table
            .rows
            .iter()
            .flat_map(|row| &row.cells)
            .any(|cell| blocks_hold_field(&cell.content)),
        BlockContent::BlockSdt(sdt) => blocks_hold_field(&sdt.content),
        BlockContent::RawXml(_) => false,
    })
}

fn complex_field_mut(
    content: &mut [BlockContent],
    block_index: usize,
    content_index: usize,
) -> Option<&mut ComplexField> {
    let BlockContent::Paragraph(paragraph) = content.get_mut(block_index)? else {
        return None;
    };
    let ParagraphContent::Inline(InlineNode::ComplexField(field)) =
        Arc::make_mut(paragraph).content.get_mut(content_index)?
    else {
        return None;
    };
    Some(field)
}

fn remove_external_field_end_runs(block: &mut BlockContent, count: usize) {
    let BlockContent::Paragraph(paragraph) = block else {
        return;
    };
    let mut remaining = count;
    Arc::make_mut(paragraph).content.retain(|content| {
        if remaining == 0 {
            return true;
        }
        let ParagraphContent::Inline(InlineNode::Run(run)) = content else {
            return true;
        };
        let non_instruction: Vec<_> = run
            .content
            .iter()
            .filter(|content| !matches!(content, RunContent::InstrText { .. }))
            .collect();
        let end_only = !non_instruction.is_empty()
            && non_instruction.iter().all(|content| {
                matches!(
                    content,
                    RunContent::FieldChar { char_type, .. } if char_type == "end"
                )
            });
        if end_only {
            remaining -= 1;
            false
        } else {
            true
        }
    });
}

fn math_paragraph(element: &XmlElement) -> Paragraph {
    Paragraph {
        node_type: "paragraph".to_owned(),
        para_id: None,
        repeated_para_id: None,
        para_id_attribute: None,
        source_ordinal: None,
        text_id: None,
        extra_attributes: Vec::new(),
        formatting: None,
        property_changes: None,
        p_pr_ins: None,
        p_pr_del: None,
        content: vec![ParagraphContent::Inline(InlineNode::Math(MathEquation {
            node_type: MathType::MathEquation,
            display: if element.local_name() == "oMathPara" {
                "block"
            } else {
                "inline"
            }
            .to_owned(),
            omml_xml: element.to_raw_inline_xml(),
            plain_text: {
                let mut text = String::new();
                append_text(element, &mut text);
                (!text.is_empty()).then_some(text)
            },
        }))],
        list_rendering: None,
        rendered_page_break_before: None,
        section_properties: None,
    }
}

fn empty_paragraph() -> Paragraph {
    Paragraph {
        node_type: "paragraph".to_owned(),
        para_id: None,
        repeated_para_id: None,
        para_id_attribute: None,
        source_ordinal: None,
        text_id: None,
        extra_attributes: Vec::new(),
        formatting: None,
        property_changes: None,
        p_pr_ins: None,
        p_pr_del: None,
        content: Vec::new(),
        list_rendering: None,
        rendered_page_break_before: None,
        section_properties: None,
    }
}

fn append_text(element: &XmlElement, output: &mut String) {
    for child in &element.children {
        match child {
            XmlNode::Text(text) => output.push_str(text),
            XmlNode::Element(child) => append_text(child, output),
            XmlNode::CData(_) => {}
        }
    }
}

fn find_descendant_by_name<'a>(
    element: &'a XmlElement,
    full_name: &str,
    depth: usize,
) -> Option<&'a XmlElement> {
    if depth > 64 {
        return None;
    }
    if element.name == full_name {
        return Some(element);
    }
    element
        .child_elements()
        .find_map(|child| find_descendant_by_name(child, full_name, depth + 1))
}

