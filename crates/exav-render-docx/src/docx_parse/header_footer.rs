// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Header/footer story ownership built on the shared block dispatcher.

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::docx_parse::block::{BlockContent, StoryParser};
use crate::docx_parse::chart::ChartPartsMap;
use crate::docx_parse::media::MediaMap;
use crate::docx_parse::numbering::NumberingMap;
use crate::docx_parse::paragraph::HexIdAllocator;
use crate::docx_parse::relationships::{
    Relationship, RelationshipMap, RelationshipTarget, office_document_path, parse_relationships,
    relationship_part_path, relationship_types, resolve_relationship_target,
};
use crate::docx_parse::smart_art::SmartArtContext;
use crate::docx_parse::styles::{DocDefaults, StyleMap};
use crate::docx_parse::theme::Theme;
use crate::docx_parse::vml::{Watermark, WatermarkBox, extract_watermark, extract_watermark_box};
use crate::docx_parse::xml::{ParseBudget, ParseError, XmlElement, parse_xml};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeaderFooter {
    #[serde(rename = "type")]
    pub story_type: String,
    pub hdr_ftr_type: String,
    pub content: Vec<BlockContent>,
    /// Root namespace bindings and attributes retained outside the standard boilerplate.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_root_bindings: Vec<crate::docx_parse::paragraph::RawAttribute>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watermark: Option<Watermark>,
    /// The shape box of a text `watermark`, which layout stretches it to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watermark_box: Option<WatermarkBox>,
}

/// Relationships of one kind that target one part, in document.xml.rels order; the first is the canonical story.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeaderFooterAliasGroup {
    pub is_header: bool,
    pub part_path: String,
    pub relationship_ids: Vec<String>,
}

/// Parse one `w:hdr` or `w:ftr` root through the same dispatcher used by the
/// document body, tables, SDTs, notes, comments, and text boxes.
pub fn parse_header_footer(
    root: &XmlElement,
    is_header: bool,
    hdr_ftr_type: &str,
    parser: &mut StoryParser<'_, '_>,
) -> Result<HeaderFooter, ParseError> {
    let expected = if is_header { "hdr" } else { "ftr" };
    let content = if root.local_name() == expected {
        parser.parse_header_footer_blocks(root, is_header)?
    } else {
        Vec::new()
    };
    // VML watermarks are extracted only from headers. Footer VML remains
    // ordinary story content (where supported) and never becomes the
    // dedicated package watermark field.
    let watermark = is_header
        .then(|| extract_watermark(Some(root), parser.relationships, Some(parser.media)))
        .flatten();
    let watermark_box = watermark
        .is_some()
        .then(|| extract_watermark_box(root))
        .flatten();
    Ok(HeaderFooter {
        story_type: if is_header { "header" } else { "footer" }.to_owned(),
        hdr_ftr_type: normalize_header_footer_type(Some(hdr_ftr_type)).to_owned(),
        content,
        custom_root_bindings: crate::docx_parse::document::custom_root_bindings(root),
        watermark,
        watermark_box,
    })
}

pub fn normalize_header_footer_type(value: Option<&str>) -> &'static str {
    match value {
        Some("first") => "first",
        Some("even") => "even",
        _ => "default",
    }
}

/// Parses headers and footers in relationship order with document fallbacks.
#[allow(clippy::too_many_arguments)]
pub fn parse_related_header_footers(
    parts: &[(String, Vec<u8>)],
    document_relationships: &RelationshipMap,
    theme: Option<&Theme>,
    styles: Option<&StyleMap>,
    doc_defaults: Option<&DocDefaults>,
    numbering: Option<&NumberingMap>,
    media: &MediaMap,
    charts: &ChartPartsMap,
    smart_art: &mut SmartArtContext,
    budget: &mut ParseBudget<'_>,
    ids: &mut HexIdAllocator,
) -> Result<
    (
        IndexMap<String, HeaderFooter>,
        IndexMap<String, HeaderFooter>,
    ),
    ParseError,
> {
    let (headers, footers, _) = parse_related_header_footers_with_aliases(
        parts,
        document_relationships,
        theme,
        styles,
        doc_defaults,
        numbering,
        media,
        charts,
        smart_art,
        budget,
        ids,
    )?;
    Ok((headers, footers))
}

/// Parses related headers and footers with alias groups.
#[allow(clippy::too_many_arguments)]
pub fn parse_related_header_footers_with_aliases(
    parts: &[(String, Vec<u8>)],
    document_relationships: &RelationshipMap,
    theme: Option<&Theme>,
    styles: Option<&StyleMap>,
    doc_defaults: Option<&DocDefaults>,
    numbering: Option<&NumberingMap>,
    media: &MediaMap,
    charts: &ChartPartsMap,
    smart_art: &mut SmartArtContext,
    budget: &mut ParseBudget<'_>,
    ids: &mut HexIdAllocator,
) -> Result<
    (
        IndexMap<String, HeaderFooter>,
        IndexMap<String, HeaderFooter>,
        Vec<HeaderFooterAliasGroup>,
    ),
    ParseError,
> {
    let mut headers = IndexMap::new();
    let mut footers = IndexMap::new();
    let mut aliases = IndexMap::new();
    let document_path = office_document_path(parts, budget)?;
    for (relationship_id, relationship) in document_relationships {
        let Some((is_header, expected_path, part_path, xml)) =
            related_header_footer_part(parts, &document_path, relationship)?
        else {
            continue;
        };
        let relationships_path = relationship_part_path(part_path);
        let part_relationships = find_part_case_insensitive(parts, &relationships_path)
            .map(|(path, xml)| parse_relationships(xml, path, budget))
            .transpose()?;
        let relationships = part_relationships
            .as_ref()
            .unwrap_or(document_relationships);
        let document = parse_xml(xml, part_path, budget)?;
        let Some(root) = document.root() else {
            continue;
        };
        budget.connector_story(part_path, None);
        let mut parser = StoryParser {
            relationships: Some(relationships),
            theme,
            styles,
            doc_defaults,
            numbering,
            media,
            charts,
            smart_art: &mut *smart_art,
            budget,
            ids,
            part: part_path,
        };
        let story = parse_header_footer(root, is_header, "default", &mut parser)?;
        budget.connector_story = None;
        if is_header {
            headers.insert(relationship_id.clone(), story);
        } else {
            footers.insert(relationship_id.clone(), story);
        }
        record_alias(
            &mut aliases,
            parts,
            is_header,
            &expected_path,
            part_path,
            relationship_id,
        );
    }
    Ok((headers, footers, alias_groups(aliases)))
}

fn related_header_footer_part<'a>(
    parts: &'a [(String, Vec<u8>)],
    document_path: &str,
    relationship: &Relationship,
) -> Result<Option<(bool, String, &'a str, &'a [u8])>, ParseError> {
    let is_header = relationship.relationship_type == relationship_types::HEADER;
    if !is_header && relationship.relationship_type != relationship_types::FOOTER {
        return Ok(None);
    }
    let RelationshipTarget::Internal(expected_path) =
        resolve_relationship_target(document_path, relationship)?
    else {
        return Ok(None);
    };
    Ok(find_part_case_insensitive(parts, &expected_path)
        .map(|(part_path, xml)| (is_header, expected_path, part_path, xml)))
}

fn record_alias(
    aliases: &mut IndexMap<(bool, String), Vec<String>>,
    parts: &[(String, Vec<u8>)],
    is_header: bool,
    expected_path: &str,
    part_path: &str,
    relationship_id: &str,
) {
    if part_path != expected_path
        || parts
            .iter()
            .filter(|(path, _)| path.eq_ignore_ascii_case(part_path))
            .take(2)
            .count()
            != 1
    {
        return;
    }
    aliases
        .entry((is_header, part_path.to_owned()))
        .or_default()
        .push(relationship_id.to_owned());
}

fn alias_groups(aliases: IndexMap<(bool, String), Vec<String>>) -> Vec<HeaderFooterAliasGroup> {
    aliases
        .into_iter()
        .filter(|(_, relationship_ids)| relationship_ids.len() >= 2)
        .map(
            |((is_header, part_path), relationship_ids)| HeaderFooterAliasGroup {
                is_header,
                part_path,
                relationship_ids,
            },
        )
        .collect()
}

fn find_part_case_insensitive<'a>(
    parts: &'a [(String, Vec<u8>)],
    expected: &str,
) -> Option<(&'a str, &'a [u8])> {
    parts
        .iter()
        .find(|(path, _)| path.eq_ignore_ascii_case(expected))
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
}

