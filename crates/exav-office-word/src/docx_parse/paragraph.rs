// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! Paragraphs and tracked inline structures.

use exav_office_base::ooxml_drawingml::SymbolFont;
use serde::{Deserialize, Serialize};

use crate::docx_parse::block::{BudgetScopes, StoryContext, direction_scoped_children};
use crate::docx_parse::chart::{ChartPartsMap, DrawingChart, parse_chart_from_drawing};
use crate::docx_parse::formatting::{
    ParagraphFormatting, ParagraphFrame, SpacingExplicit, parse_paragraph_properties,
};
use crate::docx_parse::image::{is_text_box_drawing, parse_drawing};
use crate::docx_parse::inline::{
    ContentPosition, DirectionScope, Hyperlink, InlineNode, InlineSdt, InlineSdtType, MathEquation,
    MathType, OpenComplexField, Run, RunContent, SimpleField, SimpleFieldType,
    StructuredFieldContent, StructuredFieldTree, absorb_beyond_field_nesting,
    check_container_beyond_field_nesting, field_depth_error, field_run_source, has_bookmark_id,
    keep_field_run, parse_bookmark_end, parse_bookmark_start, parse_field_type, parse_hyperlink,
    parse_run, parse_sdt_properties, run_content_length, scope_copy_bytes,
};
use crate::docx_parse::media::MediaMap;
use crate::docx_parse::numbering::{ListRendering, NumberingMap, compute_list_rendering};
use crate::docx_parse::paragraph_identity::parse_paragraph_id;
use crate::docx_parse::relationships::RelationshipMap;
use crate::docx_parse::section::{SectionProperties, parse_section_properties};
use crate::docx_parse::shape::{
    Shape, is_shape_drawing, parse_shape_from_drawing, resolve_shape_fill_pictures,
};
use crate::docx_parse::smart_art::{SmartArtContext, is_smart_art_drawing, parse_smart_art};
use crate::docx_parse::styles::{DocDefaults, StyleMap};
use crate::docx_parse::text_box::with_bookmark_scope;
use crate::docx_parse::theme::Theme;
use crate::docx_parse::vml::{parse_horizontal_rule, vml_image_content, vml_image_contents};
use crate::docx_parse::xml::{ParseBudget, ParseError, XmlElement, XmlNode, parse_javascript_integer_prefix};

const MAX_HEX_ID_EXCLUSIVE: u32 = 0x7fff_ffff;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TrackedChangeInfo {
    pub id: f64,
    pub author: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParagraphPropertyChange {
    #[serde(rename = "type")]
    pub node_type: String,
    pub info: TrackedChangeInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_formatting: Option<ParagraphFormatting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_formatting: Option<ParagraphFormatting>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TrackedInline {
    #[serde(rename = "type")]
    pub node_type: String,
    pub info: TrackedChangeInfo,
    pub content: Vec<InlineNode>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RangeStart {
    #[serde(rename = "type")]
    pub node_type: String,
    pub id: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RangeEnd {
    #[serde(rename = "type")]
    pub node_type: String,
    pub id: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CommentRange {
    #[serde(rename = "type")]
    pub node_type: String,
    pub id: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(untagged)]
pub enum ParagraphContent {
    Inline(InlineNode),
    Tracked(TrackedInline),
    RangeStart(RangeStart),
    RangeEnd(RangeEnd),
    CommentRange(CommentRange),
}

impl<'de> Deserialize<'de> for ParagraphContent {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(deserializer)?;
        let node_type = value
            .get("type")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| serde::de::Error::custom("paragraph content requires a string type"))?;
        let decoded = match node_type {
            "insertion" | "deletion" | "moveFrom" | "moveTo" => {
                serde_json::from_value(value).map(Self::Tracked)
            }
            "moveFromRangeStart" | "moveToRangeStart" => {
                serde_json::from_value(value).map(Self::RangeStart)
            }
            "moveFromRangeEnd" | "moveToRangeEnd" => {
                serde_json::from_value(value).map(Self::RangeEnd)
            }
            "commentRangeStart" | "commentRangeEnd" => {
                serde_json::from_value(value).map(Self::CommentRange)
            }
            _ => serde_json::from_value(value).map(Self::Inline),
        };
        decoded.map_err(serde::de::Error::custom)
    }
}

impl ParagraphContent {
    pub fn node_type(&self) -> &str {
        match self {
            Self::Inline(node) => node.node_type(),
            Self::Tracked(node) => &node.node_type,
            Self::RangeStart(node) => &node.node_type,
            Self::RangeEnd(node) => &node.node_type,
            Self::CommentRange(node) => &node.node_type,
        }
    }
}

/// One attribute kept exactly as authored, prefixed name and all.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RawAttribute {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Paragraph {
    #[serde(rename = "type")]
    pub node_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub para_id: Option<String>,
    /// Set when `para_id` repeats a paragraph ID that occurs earlier in the
    /// package; it is still this paragraph's authored identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repeated_para_id: Option<bool>,
    /// The extra attribute that holds an invalid Word 2010 `paraId` under a
    /// prefix other than `w14`; a save that sets `para_id` replaces it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub para_id_attribute: Option<String>,
    /// This paragraph's `w:p` occurrence in its part, when the parse records
    /// source ordinals.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_ordinal: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text_id: Option<String>,
    /// Attributes the model does not type, kept in authored form so a save
    /// re-emits them; dropping an attribute the parser never read is a loss.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_attributes: Vec<RawAttribute>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formatting: Option<ParagraphFormatting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub property_changes: Option<Vec<ParagraphPropertyChange>>,
    #[serde(rename = "pPrIns", skip_serializing_if = "Option::is_none")]
    pub p_pr_ins: Option<TrackedChangeInfo>,
    #[serde(rename = "pPrDel", skip_serializing_if = "Option::is_none")]
    pub p_pr_del: Option<TrackedChangeInfo>,
    pub content: Vec<ParagraphContent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub list_rendering: Option<ListRendering>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rendered_page_break_before: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section_properties: Option<SectionProperties>,
}

#[derive(Clone, Debug)]
pub struct HexIdAllocator {
    state: u32,
}

pub struct DrawingContext<'a> {
    pub media: &'a MediaMap,
    pub charts: &'a ChartPartsMap,
    pub smart_art: &'a mut SmartArtContext,
}

struct ComposedDrawingContext<'a> {
    media: &'a MediaMap,
    charts: &'a ChartPartsMap,
    smart_art: &'a mut SmartArtContext,
    group_text_boxes: Option<&'a mut GroupTextBoxParser<'a>>,
}

type GroupTextBoxParser<'a> = dyn FnMut(
        &mut Shape,
        &XmlElement,
        &mut ParseBudget<'_>,
        &mut SmartArtContext,
    ) -> Result<(), ParseError>
    + 'a;

impl<'a> ComposedDrawingContext<'a> {
    fn new(context: &'a mut DrawingContext<'_>) -> Self {
        Self {
            media: context.media,
            charts: context.charts,
            smart_art: &mut *context.smart_art,
            group_text_boxes: None,
        }
    }
}

impl HexIdAllocator {
    pub fn from_sha256(seed: &str) -> Result<Self, ParseError> {
        if seed.len() != 64 || !seed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(ParseError::Canonical(
                "canonical determinism seed must be a SHA-256 hex digest".to_owned(),
            ));
        }
        let mut state = 0u32;
        for offset in (0..64).step_by(8) {
            let word = u32::from_str_radix(&seed[offset..offset + 8], 16)
                .map_err(|error| ParseError::Canonical(error.to_string()))?;
            state ^= word;
        }
        if state == 0 {
            state = 0x6d2b_79f5;
        }
        Ok(Self { state })
    }

    pub fn allocate(&mut self) -> String {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 17;
        self.state ^= self.state << 5;
        format!("{:08X}", self.state % MAX_HEX_ID_EXCLUSIVE)
    }
}

/// Everything on `w:p` the model does not consume itself. A paragraph ID the
/// model does not take as identity stays here verbatim, so a save keeps it.
fn extra_paragraph_attributes(element: &XmlElement, para_id: Option<&str>) -> Vec<RawAttribute> {
    element
        .attributes
        .iter()
        .filter(|(name, _)| {
            !matches!(name.as_str(), "w14:textId" | "w:textId") && Some(name.as_str()) != para_id
        })
        .map(|(name, value)| RawAttribute {
            name: name.clone(),
            value: value.clone(),
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn parse_paragraph_with_story_context(
    element: &XmlElement,
    relationships: Option<&RelationshipMap>,
    theme: Option<&Theme>,
    styles: Option<&StyleMap>,
    doc_defaults: Option<&DocDefaults>,
    numbering: Option<&NumberingMap>,
    part: &str,
    budget: &mut ParseBudget<'_>,
    ids: &mut HexIdAllocator,
    drawing: Option<&mut DrawingContext<'_>>,
    context: StoryContext,
    depth: usize,
) -> Result<Paragraph, ParseError> {
    budget.check_nesting_depth(depth, part)?;
    budget.charge_paragraph(part)?;
    let para_id = element
        .para_id_attribute
        .as_deref()
        .into_iter()
        .chain(["paraId", "w:paraId"])
        .find_map(|name| Some((name, element.attributes.get(name)?.as_str())))
        .filter(|(_, value)| parse_paragraph_id(value).is_some());
    let mut paragraph = Paragraph {
        node_type: "paragraph".to_owned(),
        extra_attributes: extra_paragraph_attributes(element, para_id.map(|(name, _)| name)),
        para_id: para_id.map(|(_, value)| value.to_owned()),
        repeated_para_id: None,
        para_id_attribute: element.para_id_attribute.clone().filter(|name| {
            name != "w14:paraId" && para_id.map(|(consumed, _)| consumed) != Some(name.as_str())
        }),
        source_ordinal: element
            .paragraph_ordinal
            .filter(|_| budget.records_source_ordinals()),
        text_id: normalize_hex_id(
            element
                .attribute(Some("w14"), "textId")
                .or_else(|| element.attribute(Some("w"), "textId")),
            ids,
        ),
        formatting: None,
        property_changes: None,
        p_pr_ins: None,
        p_pr_del: None,
        content: Vec::new(),
        list_rendering: None,
        rendered_page_break_before: (!context.in_header_footer
            && paragraph_starts_with_rendered_page_break(element))
        .then_some(true),
        section_properties: None,
    };
    let properties = element.child("w", "pPr");
    if let Some(properties) = properties {
        paragraph.formatting = parse_document_paragraph_properties(properties, theme, styles);
        paragraph.property_changes = parse_paragraph_property_changes(
            properties,
            theme,
            styles,
            paragraph.formatting.as_ref(),
        );
        if let Some(mark) = properties.child("w", "rPr") {
            paragraph.p_pr_ins = mark.child("w", "ins").and_then(parse_paragraph_mark_change);
            paragraph.p_pr_del = mark.child("w", "del").and_then(parse_paragraph_mark_change);
        }
        paragraph.section_properties = properties
            .child("w", "sectPr")
            .map(|section| parse_section_properties(Some(section)));
    }
    let resources = drawing
        .as_ref()
        .map(|context| (context.media, context.charts));
    let mut enrich = |shape: &mut Shape,
                      source: &XmlElement,
                      budget: &mut ParseBudget<'_>,
                      smart_art: &mut SmartArtContext|
     -> Result<(), ParseError> {
        let Some((media, charts)) = resources else {
            return Ok(());
        };
        let warnings =
            crate::docx_parse::shape::enrich_group_text_boxes(shape, source, budget, |container, budget| {
                let mut parser = crate::docx_parse::block::StoryParser {
                    relationships,
                    theme,
                    styles,
                    doc_defaults,
                    numbering,
                    media,
                    charts,
                    smart_art: &mut *smart_art,
                    budget,
                    ids: &mut *ids,
                    part,
                };
                parser.parse_text_box_content(container, depth)
            })?;
        for warning in warnings {
            if !smart_art.warnings.iter().any(|known| known == warning) {
                smart_art.warnings.push(warning.to_owned());
            }
        }
        Ok(())
    };
    let mut drawing = drawing.map(|context| ComposedDrawingContext {
        media: context.media,
        charts: context.charts,
        smart_art: &mut *context.smart_art,
        group_text_boxes: Some(&mut enrich),
    });
    let enclosing_scopes = budget.begin_direction_scopes();
    paragraph.content = with_bookmark_scope(element, || {
        parse_paragraph_contents(
            element,
            relationships,
            theme,
            styles,
            doc_defaults,
            part,
            budget,
            drawing.as_mut(),
            depth,
            false,
            false,
            false,
            context.watermark_claimed_separately,
            &[],
        )
    })?;
    budget.end_direction_scopes(enclosing_scopes);
    apply_list_rendering(&mut paragraph, properties, styles, numbering);
    Ok(paragraph)
}

pub fn parse_document_paragraph_properties(
    properties: &XmlElement,
    theme: Option<&Theme>,
    styles: Option<&StyleMap>,
) -> Option<ParagraphFormatting> {
    let mut value = parse_paragraph_properties(Some(properties), theme).unwrap_or_default();
    if let Some(spacing) = properties.child("w", "spacing") {
        let before = spacing
            .parse_numeric_attribute(Some("w"), "before", 1.0)
            .or(value.space_before_lines)
            .map(|_| true);
        let after = spacing
            .parse_numeric_attribute(Some("w"), "after", 1.0)
            .or(value.space_after_lines)
            .map(|_| true);
        if before.is_some() || after.is_some() {
            value.spacing_explicit = Some(SpacingExplicit { before, after });
        }
    }
    if let Some(indent) = properties.child("w", "ind") {
        if value.indent_left.is_none() {
            value.indent_left = indent.parse_numeric_attribute(Some("w"), "start", 1.0);
        }
        if value.indent_right.is_none() {
            value.indent_right = indent.parse_numeric_attribute(Some("w"), "end", 1.0);
        }
    }
    if let Some(frame) = properties.child("w", "framePr") {
        value.frame = parse_frame(frame);
    }
    if let Some(run_properties) = properties.child("w", "rPr") {
        let shell = XmlElement {
            name: "w:r".to_owned(),
            attributes: Default::default(),
            children: vec![XmlNode::Element(run_properties.clone())],
            paragraph_ordinal: None,
            para_id_attribute: None,
            bookmark_xml: None,
            bookmark_replay_xml: None,
            matches_local_names: run_properties.matches_local_names,
        };
        value.run_properties = parse_run(&shell, theme, styles, None).run.formatting;
    }
    let creates_empty_bag = properties.child("w", "shd").is_some()
        || properties.child("w", "tabs").is_some()
        || properties.child("w", "framePr").is_some()
        || properties.child("w", "rPr").is_some();
    (value != ParagraphFormatting::default() || creates_empty_bag).then_some(value)
}

fn parse_frame(element: &XmlElement) -> Option<ParagraphFrame> {
    let value = ParagraphFrame {
        width: element.parse_numeric_attribute(Some("w"), "w", 1.0),
        height: element.parse_numeric_attribute(Some("w"), "h", 1.0),
        h_anchor: enum_attribute(element, "hAnchor", &["text", "margin", "page"]),
        v_anchor: enum_attribute(element, "vAnchor", &["text", "margin", "page"]),
        x: element.parse_numeric_attribute(Some("w"), "x", 1.0),
        y: element.parse_numeric_attribute(Some("w"), "y", 1.0),
        x_align: nonempty_attribute(element, "xAlign"),
        y_align: nonempty_attribute(element, "yAlign"),
        wrap: nonempty_attribute(element, "wrap"),
    };
    (value != ParagraphFrame::default()).then_some(value)
}

fn parse_paragraph_property_changes(
    properties: &XmlElement,
    theme: Option<&Theme>,
    styles: Option<&StyleMap>,
    current: Option<&ParagraphFormatting>,
) -> Option<Vec<ParagraphPropertyChange>> {
    let changes: Vec<_> = properties
        .children_named("w", "pPrChange")
        .take(1)
        .filter_map(|change| {
            let previous = change.child("w", "pPr").and_then(|properties| {
                parse_document_paragraph_properties(properties, theme, styles)
            });
            let current = current.cloned();
            (previous.is_some() || current.is_some()).then(|| ParagraphPropertyChange {
                node_type: "paragraphPropertyChange".to_owned(),
                info: parse_tracked_change_info(change),
                previous_formatting: previous,
                current_formatting: current,
            })
        })
        .collect();
    (!changes.is_empty()).then_some(changes)
}

fn parse_paragraph_mark_change(element: &XmlElement) -> Option<TrackedChangeInfo> {
    let id = parse_javascript_integer_prefix(element.attribute(Some("w"), "id")?)?;
    Some(TrackedChangeInfo {
        id,
        author: element
            .attribute(Some("w"), "author")
            .unwrap_or_default()
            .to_owned(),
        date: element
            .attribute(Some("w"), "date")
            .filter(|date| !date.is_empty())
            .map(str::to_owned),
    })
}

pub(crate) fn parse_tracked_change_info(element: &XmlElement) -> TrackedChangeInfo {
    let parsed = element
        .attribute(Some("w"), "id")
        .and_then(parse_javascript_integer_prefix)
        .filter(|id| id.fract() == 0.0 && *id >= 0.0)
        .unwrap_or(0.0);
    let author = element
        .attribute(Some("w"), "author")
        .unwrap_or_default()
        .trim();
    let date = element
        .attribute(Some("w"), "date")
        .unwrap_or_default()
        .trim();
    TrackedChangeInfo {
        id: parsed,
        author: if author.is_empty() { "Unknown" } else { author }.to_owned(),
        date: (!date.is_empty()).then(|| date.to_owned()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TrackedContext {
    Default,
    Deletion,
}

#[allow(clippy::too_many_arguments)]
fn parse_paragraph_contents(
    element: &XmlElement,
    relationships: Option<&RelationshipMap>,
    theme: Option<&Theme>,
    styles: Option<&StyleMap>,
    doc_defaults: Option<&DocDefaults>,
    part: &str,
    budget: &mut ParseBudget<'_>,
    mut drawing: Option<&mut ComposedDrawingContext<'_>>,
    depth: usize,
    deletion: bool,
    in_control: bool,
    normalized_above: bool,
    watermark_claimed_separately: bool,
    scopes: &[DirectionScope],
) -> Result<Vec<ParagraphContent>, ParseError> {
    budget.check_inline_depth(depth, part)?;
    let tracked_context = if deletion {
        TrackedContext::Deletion
    } else {
        TrackedContext::Default
    };
    let mut output = Vec::new();
    let mut fields: Vec<OpenComplexField> = Vec::new();
    let mut beyond_nesting = 0;
    let mut runs = Vec::new();
    let children = direction_scoped_children(element, &mut BudgetScopes { budget, part })?;
    for (inner, child) in children {
        if !scopes.is_empty() {
            budget.charge_direction_scope_bytes(scope_copy_bytes(scopes), part)?;
        }
        let scopes = [scopes, inner.as_slice()].concat();
        let normalized;
        let normalize = tracked_context == TrackedContext::Deletion
            && !normalized_above
            && (in_control || matches!(child.local_name(), "r" | "sdt"));
        let normalized_below = normalized_above || normalize;
        let child = if normalize {
            normalized = normalize_deletion_element(child);
            &normalized
        } else if tracked_context == TrackedContext::Deletion
            && !normalized_above
            && child.local_name() == "hyperlink"
            && !holds_field(child)
        {
            let mut link = child.clone();
            normalize_deleted_link(&mut link);
            normalized = link;
            &normalized
        } else {
            child
        };
        check_container_beyond_field_nesting(beyond_nesting, child, part)?;
        if element.name == "w:p"
            && fields.is_empty()
            && scopes.is_empty()
            && let Some(raw) = crate::docx_parse::inline::raw_text_inline(child, budget)
        {
            if child.name == "w:r" {
                runs.push(None);
            }
            output.push(ParagraphContent::Inline(InlineNode::RawXml(Box::new(raw))));
            continue;
        }
        match child.local_name() {
            "r" => {
                let source = if element.matches_name("w", "p")
                    && !deletion
                    && !in_control
                    && fields.is_empty()
                {
                    field_run_source(child)
                } else {
                    None
                };
                let mut run = parse_run_with_context(
                    child,
                    relationships,
                    theme,
                    styles,
                    doc_defaults,
                    budget,
                    drawing.as_deref_mut(),
                    in_control || !element.matches_name("w", "p"),
                    watermark_claimed_separately,
                )?;
                run.direction_scopes = scopes;
                let before = output.len();
                process_field_run(run, &mut fields, &mut beyond_nesting, &mut output, part)?;
                if let Some(source) = source
                    && let Some(ParagraphContent::Inline(node)) = output.last_mut()
                    && let InlineNode::ComplexField(field) = node
                {
                    keep_field_run(field, source);
                }
                runs.push(
                    (output.len() == before + 1
                        && matches!(
                            output.last(),
                            Some(ParagraphContent::Inline(InlineNode::Run(_)))
                        ))
                    .then_some(before),
                );
            }
            "hyperlink" => {
                let hyperlink = parse_hyperlink_composed(
                    child,
                    relationships,
                    theme,
                    styles,
                    doc_defaults,
                    part,
                    budget,
                    drawing.as_deref_mut(),
                    depth + 1,
                    in_control,
                    watermark_claimed_separately,
                    &scopes,
                )?;
                if let Some(active) = fields.last_mut() {
                    active.absorb(InlineNode::Hyperlink(Box::new(hyperlink)));
                } else {
                    output.push(ParagraphContent::Inline(InlineNode::Hyperlink(Box::new(
                        hyperlink,
                    ))));
                }
            }
            "bookmarkStart" => {
                if !has_bookmark_id(child) {
                    continue;
                }
                let node = InlineNode::BookmarkStart(parse_bookmark_start(child));
                match fields.last_mut() {
                    Some(active) => active.absorb(node),
                    None => output.push(ParagraphContent::Inline(node)),
                }
            }
            "bookmarkEnd" => {
                if !has_bookmark_id(child) {
                    continue;
                }
                let node = InlineNode::BookmarkEnd(parse_bookmark_end(child));
                match fields.last_mut() {
                    Some(active) => active.absorb(node),
                    None => output.push(ParagraphContent::Inline(node)),
                }
            }
            "fldSimple" => {
                let field = parse_simple_field_composed(
                    child,
                    relationships,
                    theme,
                    styles,
                    doc_defaults,
                    part,
                    budget,
                    drawing.as_deref_mut(),
                    depth + 1,
                    in_control,
                    normalized_below,
                    watermark_claimed_separately,
                    &scopes,
                )?;
                if let Some(active) = fields.last_mut() {
                    active.absorb(InlineNode::SimpleField(Box::new(field)));
                } else {
                    output.push(ParagraphContent::Inline(InlineNode::SimpleField(Box::new(
                        field,
                    ))));
                }
            }
            "sdt" => {
                if let Some(container) = child.child("w", "sdtContent") {
                    let parsed = parse_paragraph_contents(
                        container,
                        relationships,
                        theme,
                        styles,
                        doc_defaults,
                        part,
                        budget,
                        drawing.as_deref_mut(),
                        depth + 1,
                        tracked_context == TrackedContext::Deletion,
                        true,
                        normalized_below,
                        watermark_claimed_separately,
                        &scopes,
                    )?;
                    output.push(ParagraphContent::Inline(InlineNode::InlineSdt(Box::new(
                        InlineSdt {
                            node_type: InlineSdtType::InlineSdt,
                            properties: parse_sdt_properties(
                                child.child("w", "sdtPr"),
                                child.child("w", "sdtEndPr"),
                                theme,
                            ),
                            content: filter_field_inline(parsed, true),
                        },
                    ))));
                }
            }
            "ins" | "del" | "moveFrom" | "moveTo" => {
                let is_deletion = matches!(child.local_name(), "del" | "moveFrom");
                let content = parse_paragraph_contents(
                    child,
                    relationships,
                    theme,
                    styles,
                    doc_defaults,
                    part,
                    budget,
                    drawing.as_deref_mut(),
                    depth + 1,
                    is_deletion,
                    in_control,
                    normalized_below,
                    watermark_claimed_separately,
                    &scopes,
                )?;
                let content = if in_control {
                    filter_field_inline(content, true)
                } else {
                    content
                        .into_iter()
                        .filter_map(|content| match content {
                            ParagraphContent::Inline(
                                node @ (InlineNode::Run(_)
                                | InlineNode::Hyperlink(_)
                                | InlineNode::InlineSdt(_)),
                            ) => Some(node),
                            ParagraphContent::Tracked(change) => {
                                let node = InlineNode::Tracked(Box::new(change));
                                node.has_tracked_control(false, true).then_some(node)
                            }
                            _ => None,
                        })
                        .collect()
                };
                let node_type = match child.local_name() {
                    "ins" => "insertion",
                    "del" => "deletion",
                    "moveFrom" => "moveFrom",
                    _ => "moveTo",
                };
                output.push(ParagraphContent::Tracked(TrackedInline {
                    node_type: node_type.to_owned(),
                    info: parse_tracked_change_info(child),
                    content,
                }));
            }
            "moveFromRangeStart" | "moveToRangeStart" => {
                if let Some(id) = range_id(child) {
                    output.push(ParagraphContent::RangeStart(RangeStart {
                        node_type: child.local_name().to_owned(),
                        id,
                        author: child.attribute(Some("w"), "author").map(str::to_owned),
                        date: child.attribute(Some("w"), "date").map(str::to_owned),
                        name: child
                            .attribute(Some("w"), "name")
                            .unwrap_or_default()
                            .to_owned(),
                    }));
                }
            }
            "moveFromRangeEnd" | "moveToRangeEnd" => {
                if let Some(id) = range_id(child) {
                    output.push(ParagraphContent::RangeEnd(RangeEnd {
                        node_type: child.local_name().to_owned(),
                        id,
                    }));
                }
            }
            "commentRangeStart" | "commentRangeEnd" => {
                if let Some(id) = range_id(child) {
                    output.push(ParagraphContent::CommentRange(CommentRange {
                        node_type: child.local_name().to_owned(),
                        id,
                        offset: None,
                    }));
                }
            }
            "oMath" | "oMathPara" => output.push(ParagraphContent::Inline(InlineNode::Math(
                parse_math(child),
            ))),
            // Paragraph properties are handled by the orchestrator.
            "pPr" | "proofErr" | "permStart" | "permEnd" => {}
            "smartTagPr" | "customXmlPr" if child.namespace_prefix() == Some("w") => {}
            _ => {
                let kept = element.matches_name("w", "p");
                if let Some(raw) = crate::docx_parse::inline::raw_foreign_node(child, budget) {
                    output.push(ParagraphContent::Inline(InlineNode::RawXml(Box::new(raw))));
                } else if let Some(raw) = crate::docx_parse::inline::unmodeled_word_node(child, budget, kept) {
                    let node = InlineNode::RawXml(Box::new(raw));
                    match fields.last_mut() {
                        Some(active) => active.absorb(node),
                        None => output.push(ParagraphContent::Inline(node)),
                    }
                }
            }
        }
    }
    if beyond_nesting > 0 {
        return Err(field_depth_error(part));
    }
    while let Some(field) = fields.pop() {
        let completed = field.finish();
        if let Some(parent) = fields.last_mut() {
            parent.absorb_nested(completed);
        } else {
            output.push(ParagraphContent::Inline(InlineNode::ComplexField(
                Box::new(completed),
            )));
        }
    }
    assign_marker_offsets(&mut output);
    if element.name == "w:p" {
        budget.record_paragraph_runs(runs);
    }
    Ok(output)
}

fn process_field_run(
    run: Run,
    fields: &mut Vec<OpenComplexField>,
    beyond_nesting: &mut usize,
    output: &mut Vec<ParagraphContent>,
    part: &str,
) -> Result<(), ParseError> {
    let mut has_begin = false;
    let mut has_separate = false;
    let mut has_end = false;
    let mut instruction = String::new();
    for content in &run.content {
        match content {
            RunContent::FieldChar { char_type, .. } if char_type == "begin" => has_begin = true,
            RunContent::FieldChar { char_type, .. } if char_type == "separate" => {
                has_separate = true
            }
            RunContent::FieldChar { char_type, .. } if char_type == "end" => has_end = true,
            RunContent::InstrText { text } => instruction.push_str(text),
            _ => {}
        }
    }
    let Some(run) = absorb_beyond_field_nesting(fields, beyond_nesting, run, part)? else {
        return Ok(());
    };
    if has_begin {
        fields.push(OpenComplexField::opening(&run));
    }
    if let Some(active) = fields.last_mut() {
        active.append_instruction(&instruction);
        active.adopt_formatting(&run);
        active.share_direction_scopes(&run);
        if (has_begin || has_separate) && !instruction.is_empty() {
            active.absorb_instruction(&run);
        }
        if has_separate {
            active.switch_to_result();
        }
        if !has_begin && !has_separate && !has_end {
            active.absorb(InlineNode::Run(run));
        }
        if has_end {
            let completed = fields.pop().unwrap().finish();
            if let Some(parent) = fields.last_mut() {
                parent.absorb_nested(completed);
            } else {
                output.push(ParagraphContent::Inline(InlineNode::ComplexField(
                    Box::new(completed),
                )));
            }
        }
    } else {
        output.push(ParagraphContent::Inline(InlineNode::Run(run)));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_simple_field_composed(
    element: &XmlElement,
    relationships: Option<&RelationshipMap>,
    theme: Option<&Theme>,
    styles: Option<&StyleMap>,
    doc_defaults: Option<&DocDefaults>,
    part: &str,
    budget: &mut ParseBudget<'_>,
    drawing: Option<&mut ComposedDrawingContext<'_>>,
    depth: usize,
    in_control: bool,
    normalized_above: bool,
    watermark_claimed_separately: bool,
    scopes: &[DirectionScope],
) -> Result<SimpleField, ParseError> {
    let instruction = element
        .attribute(Some("w"), "instr")
        .unwrap_or_default()
        .to_owned();
    let result = filter_field_inline(
        parse_paragraph_contents(
            element,
            relationships,
            theme,
            styles,
            doc_defaults,
            part,
            budget,
            drawing,
            depth,
            false,
            in_control,
            normalized_above,
            watermark_claimed_separately,
            scopes,
        )?,
        false,
    );
    let content = result
        .iter()
        .filter_map(|node| match node {
            InlineNode::Run(run) => Some(run.clone()),
            _ => None,
        })
        .collect();
    let structured_result = (!result.is_empty()).then(|| StructuredFieldContent {
        inline: Some(result),
        blocks: None,
        block_count: None,
    });
    let field_tree = structured_result
        .as_ref()
        .map(|result| StructuredFieldTree {
            version: Some(1.0),
            code: None,
            result: (!result.holds_field()).then(|| result.clone()),
            children: None,
            display_mode: None,
        });
    Ok(SimpleField {
        node_type: SimpleFieldType::SimpleField,
        field_type: parse_field_type(&instruction),
        instruction,
        content,
        fld_lock: (element.parse_boolean_attribute(Some("w"), "fldLock") == Some(true))
            .then_some(true),
        dirty: (element.parse_boolean_attribute(Some("w"), "dirty") == Some(true)).then_some(true),
        structured_result,
        field_tree,
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_hyperlink_composed(
    element: &XmlElement,
    relationships: Option<&RelationshipMap>,
    theme: Option<&Theme>,
    styles: Option<&StyleMap>,
    doc_defaults: Option<&DocDefaults>,
    part: &str,
    budget: &mut ParseBudget<'_>,
    mut drawing: Option<&mut ComposedDrawingContext<'_>>,
    depth: usize,
    in_control: bool,
    watermark_claimed_separately: bool,
    scopes: &[DirectionScope],
) -> Result<Hyperlink, ParseError> {
    budget.check_inline_depth(depth, part)?;
    let mut hyperlink = parse_hyperlink(
        element,
        relationships,
        theme,
        styles,
        doc_defaults,
        part,
        budget,
    )?;
    let mut children = Vec::new();
    let mut structured = Vec::new();
    let scoped = direction_scoped_children(element, &mut BudgetScopes { budget, part })?;
    for (inner, child) in scoped.into_iter().take(10_000) {
        if !scopes.is_empty() {
            budget.charge_direction_scope_bytes(scope_copy_bytes(scopes), part)?;
        }
        let scopes = [scopes, inner.as_slice()].concat();
        let node = match child.local_name() {
            "r" => {
                let mut run = parse_run_with_context(
                    child,
                    relationships,
                    theme,
                    styles,
                    doc_defaults,
                    budget,
                    drawing.as_deref_mut(),
                    true,
                    watermark_claimed_separately,
                )?;
                run.direction_scopes = scopes;
                Some(InlineNode::Run(run))
            }
            "bookmarkStart" => has_bookmark_id(child)
                .then(|| InlineNode::BookmarkStart(parse_bookmark_start(child))),
            "bookmarkEnd" => {
                has_bookmark_id(child).then(|| InlineNode::BookmarkEnd(parse_bookmark_end(child)))
            }
            "fldSimple" => Some(InlineNode::SimpleField(Box::new(
                parse_simple_field_composed(
                    child,
                    relationships,
                    theme,
                    styles,
                    doc_defaults,
                    part,
                    budget,
                    drawing.as_deref_mut(),
                    depth + 1,
                    in_control,
                    false,
                    watermark_claimed_separately,
                    &scopes,
                )?,
            ))),
            "sdt" => parse_inline_sdt_composed(
                child,
                relationships,
                theme,
                styles,
                doc_defaults,
                part,
                budget,
                drawing.as_deref_mut(),
                depth + 1,
                false,
                watermark_claimed_separately,
                &scopes,
            )?
            .map(|sdt| InlineNode::InlineSdt(Box::new(sdt))),
            "oMath" | "oMathPara" => Some(InlineNode::Math(parse_math(child))),
            "proofErr" | "permStart" | "permEnd" | "smartTagPr" | "customXmlPr"
            | "commentRangeStart" | "commentRangeEnd" => None,
            _ => crate::docx_parse::inline::unmodeled_word_node(child, budget, true)
                .map(|raw| InlineNode::RawXml(Box::new(raw))),
        };
        if let Some(node) = node {
            if matches!(
                node,
                InlineNode::Run(_)
                    | InlineNode::BookmarkStart(_)
                    | InlineNode::BookmarkEnd(_)
                    | InlineNode::RawXml(_)
            ) {
                children.push(node.clone());
            }
            structured.push(node);
        }
    }
    hyperlink.children = children;
    hyperlink.structured_children = structured
        .iter()
        .any(|node| !matches!(node, InlineNode::Run(_)))
        .then_some(structured);
    Ok(hyperlink)
}

#[allow(clippy::too_many_arguments)]
fn parse_inline_sdt_composed(
    element: &XmlElement,
    relationships: Option<&RelationshipMap>,
    theme: Option<&Theme>,
    styles: Option<&StyleMap>,
    doc_defaults: Option<&DocDefaults>,
    part: &str,
    budget: &mut ParseBudget<'_>,
    drawing: Option<&mut ComposedDrawingContext<'_>>,
    depth: usize,
    property_theme: bool,
    watermark_claimed_separately: bool,
    scopes: &[DirectionScope],
) -> Result<Option<InlineSdt>, ParseError> {
    let Some(container) = element.child("w", "sdtContent") else {
        return Ok(None);
    };
    let content = filter_field_inline(
        parse_paragraph_contents(
            container,
            relationships,
            theme,
            styles,
            doc_defaults,
            part,
            budget,
            drawing,
            depth,
            false,
            true,
            false,
            watermark_claimed_separately,
            scopes,
        )?,
        true,
    );
    Ok(Some(InlineSdt {
        node_type: InlineSdtType::InlineSdt,
        // Pinned hyperlink quirk: the SDT's own run properties omit theme.
        properties: parse_sdt_properties(
            element.child("w", "sdtPr"),
            element.child("w", "sdtEndPr"),
            property_theme.then_some(theme).flatten(),
        ),
        content,
    }))
}

fn filter_field_inline(content: Vec<ParagraphContent>, control: bool) -> Vec<InlineNode> {
    content
        .into_iter()
        .filter_map(|content| match content {
            ParagraphContent::Inline(
                node @ (InlineNode::Run(_)
                | InlineNode::Hyperlink(_)
                | InlineNode::SimpleField(_)
                | InlineNode::ComplexField(_)
                | InlineNode::InlineSdt(_)
                | InlineNode::Math(_)),
            ) => Some(node),
            ParagraphContent::Tracked(change) => {
                let node = InlineNode::Tracked(Box::new(change));
                (control || node.has_tracked_control(false, false)).then_some(node)
            }
            _ => None,
        })
        .collect()
}

fn holds_field(element: &XmlElement) -> bool {
    matches!(
        element.local_name(),
        "fldSimple" | "fldChar" | "instrText" | "delInstrText"
    ) || element
        .children
        .iter()
        .any(|node| matches!(node, XmlNode::Element(child) if holds_field(child)))
}

/// Normalizes the runs and controls of a deleted link; children the model keeps as raw XML,
/// such as a nested revision or link, stay as they are.
fn normalize_deleted_link(link: &mut XmlElement) {
    for node in &mut link.children {
        if let XmlNode::Element(child) = node {
            match child.local_name() {
                "r" | "sdt" => *child = normalize_deletion_element(child),
                "smartTag" | "customXml" | "dir" | "bdo" => normalize_deleted_link(child),
                _ => {}
            }
        }
    }
}

pub(crate) fn normalize_deletion_element(element: &XmlElement) -> XmlElement {
    let local = element.local_name();
    let mapped = match local {
        "delText" => Some("t"),
        "delInstrText" => Some("instrText"),
        _ => None,
    };
    let name = mapped.map_or_else(
        || element.name.clone(),
        |local| match element.name.split_once(':') {
            Some((prefix, _)) => format!("{prefix}:{local}"),
            None => local.to_owned(),
        },
    );
    XmlElement {
        name,
        attributes: element.attributes.clone(),
        paragraph_ordinal: element.paragraph_ordinal,
        para_id_attribute: element.para_id_attribute.clone(),
        bookmark_xml: element.bookmark_xml.clone(),
        bookmark_replay_xml: element.bookmark_replay_xml.clone(),
        matches_local_names: element.matches_local_names,
        children: element
            .children
            .iter()
            .map(|node| match node {
                XmlNode::Element(child)
                    if matches!(
                        child.local_name(),
                        "drawing" | "pict" | "object" | "AlternateContent"
                    ) =>
                {
                    node.clone()
                }
                XmlNode::Element(child) => XmlNode::Element(normalize_deletion_element(child)),
                _ => node.clone(),
            })
            .collect(),
    }
}

fn range_id(element: &XmlElement) -> Option<f64> {
    element
        .attribute(Some("w"), "id")
        .and_then(parse_javascript_integer_prefix)
}

fn parse_math(element: &XmlElement) -> MathEquation {
    let mut text = String::new();
    append_math_text(element, &mut text);
    MathEquation {
        node_type: MathType::MathEquation,
        display: if element.local_name() == "oMathPara" {
            "block"
        } else {
            "inline"
        }
        .to_owned(),
        omml_xml: element.to_raw_inline_xml(),
        plain_text: (!text.is_empty()).then_some(text),
    }
}

fn append_math_text(element: &XmlElement, output: &mut String) {
    for child in element.child_elements() {
        if child.local_name() == "t" {
            for node in &child.children {
                if let XmlNode::Text(text) = node {
                    output.push_str(text);
                }
            }
        } else {
            append_math_text(child, output);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_run_with_context(
    element: &XmlElement,
    relationships: Option<&RelationshipMap>,
    theme: Option<&Theme>,
    styles: Option<&StyleMap>,
    doc_defaults: Option<&DocDefaults>,
    budget: &mut ParseBudget<'_>,
    mut drawing: Option<&mut ComposedDrawingContext<'_>>,
    in_control: bool,
    watermark_claimed_separately: bool,
) -> Result<Run, ParseError> {
    let mut run = parse_run(element, theme, styles, doc_defaults).run;
    let mut replacements = Vec::new();
    for child in element.child_elements() {
        match child.local_name() {
            "drawing" | "pict" | "object" => {
                let mut parsed = parse_drawing_owned(
                    child,
                    relationships,
                    budget,
                    drawing.as_deref_mut(),
                    watermark_claimed_separately,
                )?;
                if in_control && parsed.is_empty() && is_text_box_drawing(child) {
                    parsed.push(RunContent::OpaqueDrawing {
                        kind: "drawing".to_owned(),
                        xml: crate::docx_parse::text_box::source_xml(child),
                        preview: None,
                        previews: Vec::new(),
                        text_box: None,
                        drawing_properties: crate::docx_parse::image::parse_drawing_properties(child),
                    });
                }
                replacements.push(parsed);
            }
            "AlternateContent" if contains_drawing_owned_content(child) => {
                let selected = parse_alternate_content(
                    child,
                    relationships,
                    budget,
                    drawing.as_deref_mut(),
                    watermark_claimed_separately,
                    in_control,
                )?;
                let (branch, mut parsed) = match selected {
                    Some((branch, parsed)) => (Some(branch), parsed),
                    None => (None, Vec::new()),
                };
                let modeled = parsed.iter().any(|content| match content {
                    RunContent::OpaqueDrawing { previews, .. } => !previews.is_empty(),
                    _ => true,
                });
                let has_text_box = alternate_content_has_text_box(child);
                let control_text_box = in_control
                    && (branch.and_then(single_text_box_drawing).is_some()
                        || (has_text_box && !modeled));
                if control_text_box || (!modeled && !has_text_box) {
                    let fallback_properties = if control_text_box {
                        branch
                            .and_then(single_text_box_drawing)
                            .and_then(crate::docx_parse::image::parse_drawing_properties)
                    } else {
                        parsed
                            .iter()
                            .find_map(|content| content.drawing_properties().cloned())
                    };
                    let (preview, previews) = if control_text_box {
                        let mut previews: Vec<_> = parsed
                            .into_iter()
                            .flat_map(|content| match content {
                                RunContent::Drawing { image, .. } => vec![*image],
                                RunContent::OpaqueDrawing {
                                    preview, previews, ..
                                } => preview
                                    .map(|image| *image)
                                    .into_iter()
                                    .chain(previews)
                                    .collect(),
                                _ => Vec::new(),
                            })
                            .collect();
                        if previews.len() == 1 {
                            (previews.pop().map(Box::new), previews)
                        } else {
                            (None, previews)
                        }
                    } else {
                        let preview = parsed.into_iter().find_map(|content| match content {
                            RunContent::OpaqueDrawing { preview, .. } => preview,
                            _ => None,
                        });
                        (preview, Vec::new())
                    };
                    replacements.push(vec![RunContent::OpaqueDrawing {
                        kind: "alternateContent".to_owned(),
                        xml: crate::docx_parse::text_box::source_xml(child),
                        preview,
                        previews,
                        text_box: None,
                        drawing_properties: fallback_properties,
                    }]);
                } else {
                    if let [RunContent::Shape { shape, .. }] = parsed.as_mut_slice()
                        && !crate::docx_parse::text_box::shares_a_bookmarked_branch(child)
                    {
                        crate::docx_parse::text_box::capture_bookmark_source(shape, child);
                    }
                    replacements.push(parsed);
                }
            }
            _ => {}
        }
    }
    let mut replacement = replacements.into_iter();
    let mut content = Vec::new();
    for item in run.content {
        if matches!(item, RunContent::OpaqueDrawing { .. }) {
            content.extend(replacement.next().unwrap_or_default());
        } else {
            content.push(item);
        }
    }
    run.content = content;
    if element
        .child_elements()
        .all(|child| matches!(child.local_name(), "rPr" | "drawing"))
    {
        match run.content.as_mut_slice() {
            [RunContent::Shape { shape, .. }] if shape.drawing_xml.is_some() => {
                shape.drawing_run_xml = Some(
                    if shape
                        .drawing_model
                        .as_ref()
                        .is_some_and(|model| model.get("textBoxContentSha256").is_some())
                    {
                        element.to_bookmarked_raw_inline_xml()
                    } else {
                        element.to_raw_inline_xml()
                    },
                );
                shape.drawing_xml = None;
            }
            [RunContent::OpaqueDrawing { kind, xml, .. }]
                if element
                    .child_by_local_name("drawing")
                    .is_some_and(is_smart_art_drawing) =>
            {
                *kind = "drawingRun".to_owned();
                *xml = element.to_raw_inline_xml();
            }
            _ => {}
        }
    }
    Ok(run)
}

fn parse_drawing_owned(
    element: &XmlElement,
    relationships: Option<&RelationshipMap>,
    budget: &mut ParseBudget<'_>,
    drawing: Option<&mut ComposedDrawingContext<'_>>,
    watermark_claimed_separately: bool,
) -> Result<Vec<RunContent>, ParseError> {
    let properties = crate::docx_parse::image::parse_drawing_properties(element);
    let mut parsed = parse_drawing_owned_inner(
        element,
        relationships,
        budget,
        drawing,
        watermark_claimed_separately,
    )?;
    if properties.is_some() {
        for content in &mut parsed {
            if content.drawing_properties().is_none() {
                content.set_drawing_properties(properties.clone());
            }
        }
    }
    Ok(parsed)
}

fn parse_drawing_owned_inner(
    element: &XmlElement,
    relationships: Option<&RelationshipMap>,
    budget: &mut ParseBudget<'_>,
    mut drawing: Option<&mut ComposedDrawingContext<'_>>,
    watermark_claimed_separately: bool,
) -> Result<Vec<RunContent>, ParseError> {
    if matches!(element.local_name(), "pict" | "object") {
        let bookmarked = crate::docx_parse::text_box::has_bookmarked_text_box(element);
        if !bookmarked && let Some(rule) = parse_horizontal_rule(element) {
            return Ok(vec![RunContent::HorizontalRule {
                rule: Box::new(rule),
            }]);
        }
        let media = drawing.as_ref().map(|context| context.media);
        if element.local_name() == "object" || has_ole_object(element, 0) {
            return Ok(vec![RunContent::OpaqueDrawing {
                kind: element.local_name().to_owned(),
                xml: crate::docx_parse::text_box::source_xml(element),
                preview: vml_image_content(element, relationships, media, Some(budget))
                    .map(Box::new),
                previews: Vec::new(),
                text_box: None,
                drawing_properties: None,
            }]);
        }
        let images = vml_image_contents(element, relationships, media, Some(budget));
        if !bookmarked
            && images.len() == 1
            && find_descendant_by_name(element, "v:group", 0).is_none()
        {
            return Ok(images
                .into_iter()
                .map(|image| RunContent::Drawing {
                    image: Box::new(image),
                    drawing_properties: None,
                })
                .collect());
        }
        if !images.is_empty() {
            return Ok(vec![RunContent::OpaqueDrawing {
                kind: element.local_name().to_owned(),
                xml: crate::docx_parse::text_box::source_xml(element),
                preview: None,
                previews: images,
                text_box: None,
                drawing_properties: None,
            }]);
        }
        if bookmarked || !has_vml_image_data(element, 0) || !watermark_claimed_separately {
            return Ok(vec![RunContent::OpaqueDrawing {
                kind: element.local_name().to_owned(),
                xml: crate::docx_parse::text_box::source_xml(element),
                preview: None,
                previews: Vec::new(),
                text_box: None,
                drawing_properties: None,
            }]);
        }
        return Ok(Vec::new());
    }
    if is_text_box_drawing(element) {
        return Ok(Vec::new());
    }
    let charts = drawing.as_ref().map(|context| context.charts);
    match parse_chart_from_drawing(element, relationships, charts)? {
        DrawingChart::Chart(chart) => {
            return Ok(vec![RunContent::Chart {
                chart,
                drawing_properties: None,
            }]);
        }
        DrawingChart::Unread => {
            return Ok(vec![RunContent::OpaqueDrawing {
                kind: "drawing".to_owned(),
                xml: crate::docx_parse::text_box::source_xml(element),
                preview: None,
                previews: Vec::new(),
                text_box: None,
                drawing_properties: None,
            }]);
        }
        DrawingChart::None => {}
    }
    if is_smart_art_drawing(element) {
        let mut guides = Vec::new();
        let capture = budget.connector_story.is_some().then_some(&mut guides);
        let shape = match drawing {
            Some(context) => parse_smart_art(
                element,
                relationships,
                Some(context.media),
                Some(&mut *context.smart_art),
                budget,
                false,
                capture,
            )?,
            None => None,
        };
        return Ok(vec![match shape {
            Some(mut shape) => {
                apply_shape_metadata(&mut shape, element);
                budget.record_connector(&shape, guides);
                RunContent::Shape {
                    shape: Box::new(shape),
                    drawing_properties: None,
                }
            }
            None => RunContent::OpaqueDrawing {
                kind: "drawing".to_owned(),
                xml: crate::docx_parse::text_box::source_xml(element),
                preview: None,
                previews: Vec::new(),
                text_box: None,
                drawing_properties: None,
            },
        }]);
    }
    if is_shape_drawing(element) {
        let mut guides = Vec::new();
        let parsed = if budget.connector_story.is_some() {
            crate::docx_parse::shape::parse_shape_with_connector_guides(element, &mut guides)
        } else {
            parse_shape_from_drawing(element)
        };
        if let Some(mut shape) = parsed {
            if shape.scene.is_some()
                && let Some(context) = drawing.as_deref_mut()
                && let Some(enrich) = context.group_text_boxes.as_deref_mut()
            {
                enrich(&mut shape, element, budget, context.smart_art)?;
            }
            let media = drawing.as_ref().map(|context| context.media);
            resolve_shape_fill_pictures(&mut shape, relationships, media);
            apply_shape_metadata(&mut shape, element);
            budget.record_connector(&shape, guides);
            crate::docx_parse::text_box::capture_bookmark_source(&mut shape, element);
            return Ok(vec![RunContent::Shape {
                shape: Box::new(shape),
                drawing_properties: None,
            }]);
        }
        return Ok(Vec::new());
    }
    let media = drawing.as_ref().map(|context| context.media);
    Ok(parse_drawing(element, relationships, media)
        .map(|image| RunContent::Drawing {
            image: Box::new(image),
            drawing_properties: None,
        })
        .into_iter()
        .collect())
}

fn parse_alternate_content<'a>(
    element: &'a XmlElement,
    relationships: Option<&RelationshipMap>,
    budget: &mut ParseBudget<'_>,
    drawing: Option<&mut ComposedDrawingContext<'_>>,
    watermark_claimed_separately: bool,
    preserve_text_box: bool,
) -> Result<Option<(&'a XmlElement, Vec<RunContent>)>, ParseError> {
    parse_alternate_content_branch_with_context(
        element,
        relationships,
        budget,
        drawing,
        watermark_claimed_separately,
        preserve_text_box,
    )
}

pub fn parse_alternate_content_branch<'a>(
    element: &'a XmlElement,
    relationships: Option<&RelationshipMap>,
    budget: &mut ParseBudget<'_>,
    drawing: Option<&mut DrawingContext<'_>>,
    in_header_footer: bool,
) -> Result<Option<(&'a XmlElement, Vec<RunContent>)>, ParseError> {
    let mut drawing = drawing.map(ComposedDrawingContext::new);
    parse_alternate_content_branch_with_context(
        element,
        relationships,
        budget,
        drawing.as_mut(),
        in_header_footer,
        false,
    )
}

fn parse_alternate_content_branch_with_context<'a>(
    element: &'a XmlElement,
    relationships: Option<&RelationshipMap>,
    budget: &mut ParseBudget<'_>,
    mut drawing: Option<&mut ComposedDrawingContext<'_>>,
    watermark_claimed_separately: bool,
    preserve_text_box: bool,
) -> Result<Option<(&'a XmlElement, Vec<RunContent>)>, ParseError> {
    let has_media = drawing.is_some();
    let is_resolved_image = |image: &crate::docx_parse::image::Image| {
        image.src.is_some() || (!has_media && !image.relationship_id.is_empty())
    };
    let mut saw_text_box = false;
    let mut text_box_branch = None;
    let mut unsupported = None;
    for branch_name in ["Choice", "Fallback"] {
        for branch in element
            .child_elements()
            .filter(|branch| branch.local_name() == branch_name)
        {
            let mut parsed = Vec::new();
            let mut branch_text_box = false;
            let mut unsupported_drawings_only = true;
            for child in branch.child_elements() {
                if child.local_name() == "drawing" && is_text_box_drawing(child) {
                    branch_text_box = true;
                }
                if matches!(child.local_name(), "drawing" | "pict" | "object") {
                    let child_parsed = match parse_drawing_owned(
                        child,
                        relationships,
                        budget,
                        drawing.as_deref_mut(),
                        watermark_claimed_separately,
                    ) {
                        Ok(parsed) => parsed,
                        Err(_) if unsupported.is_some() => return Ok(unsupported),
                        Err(error) => return Err(error),
                    };
                    if !child_parsed.is_empty() {
                        unsupported_drawings_only &= child_parsed.iter().all(|content| {
                            matches!(content, RunContent::Drawing { image, .. }
                                if !is_resolved_image(image))
                        });
                    }
                    parsed.extend(child_parsed);
                }
            }
            if !parsed.is_empty() {
                if saw_text_box && unsupported.is_none() {
                    parsed.retain(|content| {
                        !matches!(
                            content,
                            RunContent::OpaqueDrawing { kind, .. }
                                if kind == "pict" || kind == "object"
                        )
                    });
                    if parsed.is_empty() {
                        return Ok(unsupported);
                    }
                }
                if unsupported.is_some() {
                    let grouped = parsed.iter().any(|content| {
                        matches!(content, RunContent::OpaqueDrawing { previews, .. } if !previews.is_empty())
                    });
                    let grouped_properties = parsed
                        .iter()
                        .find_map(|content| content.drawing_properties().cloned());
                    let mut images = parsed
                        .into_iter()
                        .flat_map(|content| match content {
                            RunContent::Drawing { image, .. } => vec![*image],
                            RunContent::OpaqueDrawing {
                                preview, previews, ..
                            } => preview
                                .map(|image| *image)
                                .into_iter()
                                .chain(previews)
                                .collect(),
                            _ => Vec::new(),
                        })
                        .filter(|image| is_resolved_image(image));
                    let (preview, previews) = if grouped {
                        (None, images.collect::<Vec<_>>())
                    } else {
                        (images.next().map(Box::new), Vec::new())
                    };
                    if preview.is_some() || !previews.is_empty() {
                        return Ok(Some((
                            text_box_branch.unwrap_or(branch),
                            vec![RunContent::OpaqueDrawing {
                                kind: "alternateContent".to_owned(),
                                xml: crate::docx_parse::text_box::source_xml(element),
                                preview,
                                previews,
                                text_box: None,
                                drawing_properties: grouped_properties,
                            }],
                        )));
                    }
                } else if !unsupported_drawings_only {
                    return Ok(Some((branch, parsed)));
                } else {
                    unsupported = Some((branch, parsed));
                }
            }
            if preserve_text_box
                && single_text_box_drawing(branch).is_some()
                && text_box_branch.is_none()
            {
                text_box_branch = Some(branch);
                unsupported = Some((branch, Vec::new()));
            }
            saw_text_box |= branch_text_box;
        }
    }
    Ok(unsupported)
}

fn single_text_box_drawing(branch: &XmlElement) -> Option<&XmlElement> {
    let mut drawings = branch
        .child_elements()
        .filter(|child| matches!(child.local_name(), "drawing" | "pict" | "object"));
    let drawing = drawings.next()?;
    (drawings.next().is_none() && drawing.local_name() == "drawing" && is_text_box_drawing(drawing))
        .then_some(drawing)
}

fn contains_drawing_owned_content(element: &XmlElement) -> bool {
    element.child_elements().any(|child| {
        matches!(child.local_name(), "drawing" | "pict" | "object")
            || contains_drawing_owned_content(child)
    })
}

fn has_vml_image_data(element: &XmlElement, depth: usize) -> bool {
    if depth > 64 {
        return false;
    }
    element
        .child_elements()
        .any(|child| child.local_name() == "imagedata" || has_vml_image_data(child, depth + 1))
}

pub(crate) fn has_ole_object(element: &XmlElement, depth: usize) -> bool {
    if depth > 64 {
        return false;
    }
    element
        .child_elements()
        .any(|child| child.local_name() == "OLEObject" || has_ole_object(child, depth + 1))
}

fn alternate_content_has_text_box(element: &XmlElement) -> bool {
    element.child_elements().any(|branch| {
        matches!(branch.local_name(), "Choice" | "Fallback")
            && branch
                .child_elements()
                .any(|child| child.local_name() == "drawing" && is_text_box_drawing(child))
    })
}

pub fn apply_shape_metadata(shape: &mut Shape, drawing: &XmlElement) {
    let doc_properties = find_descendant_by_name(drawing, "wp:docPr", 0);
    let non_visual = find_descendant_by_name(drawing, "a:cNvPr", 0);
    let title = doc_properties
        .and_then(|element| element.attribute(None, "title"))
        .or_else(|| non_visual.and_then(|element| element.attribute(None, "title")))
        .filter(|value| !value.is_empty())
        .map(|value| value.chars().take(4096).collect::<String>());
    let description = doc_properties
        .and_then(|element| element.attribute(None, "descr"))
        .or_else(|| non_visual.and_then(|element| element.attribute(None, "descr")))
        .filter(|value| !value.is_empty())
        .map(|value| value.chars().take(4096).collect::<String>());
    let decorative = doc_properties
        .is_some_and(|element| element.parse_boolean_attribute(None, "decorative") == Some(true))
        || find_descendant_by_name(drawing, "adec:decorative", 0).is_some();
    let hidden = doc_properties
        .is_some_and(|element| element.parse_boolean_attribute(None, "hidden") == Some(true))
        || non_visual
            .is_some_and(|element| element.parse_boolean_attribute(None, "hidden") == Some(true));
    let relative_height = find_descendant_by_name(drawing, "wp:anchor", 0)
        .and_then(|anchor| anchor.attribute(None, "relativeHeight"))
        .and_then(|raw| raw.parse::<f64>().ok())
        .filter(|value| value.is_finite());
    if let Some(title) = title {
        shape.title = Some(title);
    }
    if let Some(description) = description {
        shape.description = Some(description);
    }
    if decorative {
        shape.decorative = Some(true);
    }
    if hidden {
        shape.hidden = Some(true);
    }
    if let Some(relative_height) = relative_height {
        shape.relative_height = Some(relative_height);
    }
    let mut scene = shape.scene.take().map(|scene| *scene).unwrap_or_default();
    scene.version = Some(1.0);
    scene.title.clone_from(&shape.title);
    scene.description.clone_from(&shape.description);
    scene.decorative = shape.decorative;
    scene.hidden = shape.hidden;
    shape.scene = Some(Box::new(scene));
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

fn assign_marker_offsets(content: &mut [ParagraphContent]) {
    let mut offset = 0usize;
    for node in content {
        match node {
            ParagraphContent::Inline(InlineNode::BookmarkStart(bookmark)) => {
                bookmark.position = Some(ContentPosition {
                    offset: Some(offset as f64),
                });
            }
            ParagraphContent::Inline(InlineNode::BookmarkEnd(bookmark)) => {
                bookmark.position = Some(ContentPosition {
                    offset: Some(offset as f64),
                });
            }
            ParagraphContent::CommentRange(marker) => marker.offset = Some(offset as f64),
            _ => offset = offset.saturating_add(paragraph_content_length(node)),
        }
    }
}

fn paragraph_content_length(content: &ParagraphContent) -> usize {
    match content {
        ParagraphContent::Inline(node) => inline_node_length(node),
        ParagraphContent::Tracked(change) => change.content.iter().map(inline_node_length).sum(),
        ParagraphContent::RangeStart(_)
        | ParagraphContent::RangeEnd(_)
        | ParagraphContent::CommentRange(_) => 0,
    }
}

fn inline_node_length(node: &InlineNode) -> usize {
    match node {
        InlineNode::RawXml(_) => 0,
        InlineNode::Run(run) => run.content.iter().map(run_content_length).sum(),
        InlineNode::Hyperlink(hyperlink) => hyperlink
            .children
            .iter()
            .filter(|child| matches!(child, InlineNode::Run(_)))
            .map(inline_node_length)
            .sum(),
        InlineNode::SimpleField(field) => field
            .content
            .iter()
            .cloned()
            .map(InlineNode::Run)
            .map(|node| inline_node_length(&node))
            .sum(),
        InlineNode::ComplexField(field) => field
            .field_result
            .iter()
            .cloned()
            .map(InlineNode::Run)
            .map(|node| inline_node_length(&node))
            .sum(),
        InlineNode::InlineSdt(sdt) => sdt.content.iter().map(inline_node_length).sum(),
        InlineNode::Tracked(change) => change.content.iter().map(inline_node_length).sum(),
        InlineNode::Math(_) => 1,
        InlineNode::BookmarkStart(_) | InlineNode::BookmarkEnd(_) => 0,
    }
}

fn apply_list_rendering(
    paragraph: &mut Paragraph,
    direct_properties: Option<&XmlElement>,
    styles: Option<&StyleMap>,
    numbering: Option<&NumberingMap>,
) {
    let mut effective = paragraph
        .formatting
        .as_ref()
        .and_then(|formatting| formatting.num_pr.clone());
    let mut from_style = false;
    if effective.is_none()
        && let (Some(style_id), Some(styles)) = (
            paragraph
                .formatting
                .as_ref()
                .and_then(|formatting| formatting.style_id.as_deref()),
            styles,
        )
        && let Some(numbering) = styles
            .get(style_id)
            .and_then(|style| style.p_pr.as_ref())
            .and_then(|formatting| formatting.num_pr.clone())
    {
        from_style = true;
        paragraph
            .formatting
            .get_or_insert_with(ParagraphFormatting::default)
            .num_pr = Some(numbering.clone());
        paragraph.formatting.as_mut().unwrap().num_pr_from_style = Some(numbering.clone());
        effective = Some(numbering);
    }
    let (Some(properties), Some(numbering)) = (effective, numbering) else {
        return;
    };
    let Some(mut rendering) = compute_list_rendering(properties.num_id, properties.ilvl, numbering)
    else {
        return;
    };
    if rendering.is_bullet {
        rendering.marker =
            convert_list_bullet(&rendering.marker, rendering.marker_font_family.as_deref());
    }
    let level = numbering.get_level(rendering.num_id, rendering.level);
    if let Some(level_properties) = level.and_then(|level| level.p_pr) {
        let style_indents = if from_style {
            style_chain_ind(
                paragraph
                    .formatting
                    .as_ref()
                    .and_then(|formatting| formatting.style_id.as_deref()),
                styles,
            )
        } else {
            (false, false)
        };
        let direct_indent = direct_properties.and_then(|properties| properties.child("w", "ind"));
        let direct_left = direct_indent.is_some_and(|indent| {
            ["left", "start", "leftChars", "startChars"]
                .iter()
                .any(|name| indent.attribute(Some("w"), name).is_some())
        });
        let direct_first = direct_indent.is_some_and(|indent| {
            ["firstLine", "hanging", "firstLineChars", "hangingChars"]
                .iter()
                .any(|name| {
                    indent.attribute(Some("w"), name).is_some_and(|raw| {
                        parse_javascript_integer_prefix(raw).is_none_or(|value| value != 0.0)
                    })
                })
        });
        if !direct_left && !style_indents.0 {
            rendering.indent_left = level_properties.indent_left;
        }
        if !direct_first && !style_indents.1 {
            rendering.indent_first_line = level_properties.indent_first_line;
            rendering.hanging_indent = level_properties.hanging_indent;
        }
    }
    paragraph.list_rendering = Some(rendering);
}

fn style_chain_ind(style_id: Option<&str>, styles: Option<&StyleMap>) -> (bool, bool) {
    let (Some(mut current), Some(styles)) = (style_id, styles) else {
        return (false, false);
    };
    let mut seen = Vec::new();
    let mut result = (false, false);
    while !seen.contains(&current) {
        seen.push(current);
        let Some(style) = styles.get(current) else {
            break;
        };
        if let Some(properties) = &style.p_pr {
            result.0 |= properties.indent_left.is_some() || properties.indent_left_chars.is_some();
            result.1 |= properties.indent_first_line.is_some()
                || properties.hanging_indent.is_some()
                || properties.indent_first_line_chars.is_some();
        }
        if result.0 && result.1 {
            break;
        }
        let Some(parent) = style.based_on.as_deref() else {
            break;
        };
        current = parent;
    }
    result
}

/// A symbol face addresses glyphs by font position, either the raw byte or `U+F0xx`, so the same
/// character means a different shape there than in a text face.
fn convert_list_bullet(value: &str, font: Option<&str>) -> String {
    let mut characters = value.trim_ascii().chars();
    if let Some(face) = font.and_then(SymbolFont::named)
        && let (Some(character), None) = (characters.next(), characters.next())
        && let Some(shape) = face.shape(character)
    {
        return shape.to_string();
    }
    convert_bullet_to_unicode(value)
}

pub fn convert_bullet_to_unicode(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return "•".to_owned();
    }
    let first = value.encode_utf16().next().unwrap_or_default();
    match first {
        0x00b7 | 0xf0b7 | 0x2022 => "•".to_owned(),
        0x006f | 0x0071 | 0xf06f | 0x25cb => "○".to_owned(),
        0x00a7 | 0x006e | 0xf06e | 0xf0a7 | 0x25a0 => "■".to_owned(),
        0x00fc | 0x00a8 | 0x00fb | 0x00fe | 0xf0fc => "✓".to_owned(),
        0x0075 | 0x25c6 => "◆".to_owned(),
        0x0076 | 0xf076 => "❖".to_owned(),
        0x25cf => "●".to_owned(),
        0x25a1 => "□".to_owned(),
        0x25c7 => "◇".to_owned(),
        0x2013 => "–".to_owned(),
        0x2014 => "—".to_owned(),
        0x003e => ">".to_owned(),
        0x002d => "-".to_owned(),
        0xe000..=0xf8ff | 0..=31 | 127..=159 => "•".to_owned(),
        _ => value.to_owned(),
    }
}

pub fn paragraph_starts_with_rendered_page_break(element: &XmlElement) -> bool {
    fn visit(element: &XmlElement, saw: &mut bool) -> Option<bool> {
        for child in element.child_elements() {
            let name = child.local_name();
            if matches!(
                name,
                "pPr"
                    | "proofErr"
                    | "bookmarkStart"
                    | "bookmarkEnd"
                    | "commentRangeStart"
                    | "commentRangeEnd"
                    | "commentReference"
                    | "permStart"
                    | "permEnd"
                    | "rsidR"
            ) {
                continue;
            }
            if name == "lastRenderedPageBreak" {
                *saw = true;
                continue;
            }
            if name == "r" {
                for run_child in child.child_elements() {
                    let run_name = run_child.local_name();
                    if run_name == "rPr" {
                        continue;
                    }
                    if run_name == "lastRenderedPageBreak" {
                        *saw = true;
                        continue;
                    }
                    if run_name == "br" && run_child.attribute(Some("w"), "type") == Some("page") {
                        return Some(true);
                    }
                    if matches!(
                        run_name,
                        "t" | "tab"
                            | "br"
                            | "cr"
                            | "sym"
                            | "drawing"
                            | "pict"
                            | "object"
                            | "softHyphen"
                            | "noBreakHyphen"
                            | "fldChar"
                            | "instrText"
                            | "pgNum"
                            | "separator"
                            | "continuationSeparator"
                            | "footnoteRef"
                            | "endnoteRef"
                            | "footnoteReference"
                            | "endnoteReference"
                            | "ptab"
                            | "monthShort"
                            | "monthLong"
                            | "yearShort"
                            | "yearLong"
                            | "dayShort"
                            | "dayLong"
                    ) {
                        return Some(false);
                    }
                }
                continue;
            }
            if matches!(
                name,
                "hyperlink"
                    | "smartTag"
                    | "sdt"
                    | "sdtContent"
                    | "fldSimple"
                    | "customXml"
                    | "dir"
                    | "bdo"
                    | "ins"
                    | "del"
                    | "moveFrom"
                    | "moveTo"
            ) && let Some(result) = visit(child, saw)
            {
                return Some(result);
            }
        }
        None
    }
    let mut saw = false;
    match visit(element, &mut saw) {
        Some(true) => true,
        Some(false) => saw,
        None => false,
    }
}

fn normalize_hex_id(value: Option<&str>, ids: &mut HexIdAllocator) -> Option<String> {
    let value = value?;
    let valid = value.len() == 8
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        && u32::from_str_radix(value, 16).is_ok_and(|value| value < MAX_HEX_ID_EXCLUSIVE);
    Some(if valid {
        value.to_owned()
    } else {
        ids.allocate()
    })
}

fn enum_attribute(element: &XmlElement, name: &str, allowed: &[&str]) -> Option<String> {
    element
        .attribute(Some("w"), name)
        .filter(|value| allowed.contains(value))
        .map(str::to_owned)
}

fn nonempty_attribute(element: &XmlElement, name: &str) -> Option<String> {
    element
        .attribute(Some("w"), name)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

