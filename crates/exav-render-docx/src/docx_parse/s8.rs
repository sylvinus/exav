// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! S8 complete content projection: sections, headers/footers, notes, comments,
//! and recursively dispatched text-box stories.

use base64::Engine as _;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use exav_render_ooxml::shim::sha2::{Digest, Sha256};

use crate::docx_parse::block::StoryParser;
use crate::docx_parse::canonical::{canonical_sha256, from_serializable, to_canonical_bytes};
use crate::docx_parse::chart::parse_chart_parts;
use crate::docx_parse::comments::{Comment, parse_comments, remove_orphan_comment_ranges};
use crate::docx_parse::document::{DocumentBody, extract_all_template_variables};
use crate::docx_parse::header_footer::{HeaderFooter, parse_related_header_footers};
use crate::docx_parse::notes::{Note, parse_notes};
use crate::docx_parse::numbering::parse_numbering;
use crate::docx_parse::paragraph::HexIdAllocator;
use crate::docx_parse::relationships::{RelationshipMap, parse_relationships};
use crate::docx_parse::settings::parse_settings;
use crate::docx_parse::smart_art::create_smart_art_context;
use crate::docx_parse::styles::{StyleMap, parse_style_definitions};
use crate::docx_parse::theme::{apply_theme_font_lang, parse_theme};
use crate::docx_parse::xml::{ParseBudget, ParseError, ParseLimits, parse_xml};

#[allow(clippy::too_many_arguments)]
pub(crate) fn parse_note_part(
    parts: &[(String, Vec<u8>)],
    owner_path: &str,
    footnotes: bool,
    document_relationships: &RelationshipMap,
    theme: Option<&crate::docx_parse::theme::Theme>,
    styles: Option<&StyleMap>,
    doc_defaults: Option<&crate::docx_parse::styles::DocDefaults>,
    numbering: Option<&crate::docx_parse::numbering::NumberingMap>,
    media: &crate::docx_parse::media::MediaMap,
    charts: &crate::docx_parse::chart::ChartPartsMap,
    smart_art: &mut crate::docx_parse::smart_art::SmartArtContext,
    budget: &mut ParseBudget<'_>,
    ids: &mut HexIdAllocator,
) -> Result<Vec<Note>, ParseError> {
    let Some((path, xml)) = find_part(parts, owner_path) else {
        return Ok(Vec::new());
    };
    let relationship_path = relationship_part_path(path);
    let part_relationships = find_part(parts, &relationship_path)
        .map(|(relationship_path, xml)| parse_relationships(xml, relationship_path, budget))
        .transpose()?;
    let relationships = part_relationships
        .as_ref()
        .unwrap_or(document_relationships);
    let document = parse_xml(xml, path, budget)?;
    let Some(root) = document.root() else {
        return Ok(Vec::new());
    };
    let mut parser = StoryParser {
        relationships: Some(relationships),
        theme,
        styles,
        doc_defaults,
        numbering,
        media,
        charts,
        smart_art,
        budget,
        ids,
        part: path,
    };
    parse_notes(root, footnotes, &mut parser)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn parse_comment_part(
    parts: &[(String, Vec<u8>)],
    document_relationships: &RelationshipMap,
    theme: Option<&crate::docx_parse::theme::Theme>,
    styles: Option<&StyleMap>,
    doc_defaults: Option<&crate::docx_parse::styles::DocDefaults>,
    media: &crate::docx_parse::media::MediaMap,
    charts: &crate::docx_parse::chart::ChartPartsMap,
    smart_art: &mut crate::docx_parse::smart_art::SmartArtContext,
    budget: &mut ParseBudget<'_>,
    ids: &mut HexIdAllocator,
) -> Result<Vec<Comment>, ParseError> {
    let Some((path, xml)) = find_part(parts, "word/comments.xml") else {
        return Ok(Vec::new());
    };
    let relationship_path = relationship_part_path(path);
    let part_relationships = find_part(parts, &relationship_path)
        .map(|(relationship_path, xml)| parse_relationships(xml, relationship_path, budget))
        .transpose()?;
    let relationships = part_relationships
        .as_ref()
        .unwrap_or(document_relationships);
    let document = parse_xml(xml, path, budget)?;
    let Some(root) = document.root() else {
        return Ok(Vec::new());
    };
    let mut parser = StoryParser {
        relationships: Some(relationships),
        theme,
        styles,
        doc_defaults,
        // Comment stories do not resolve numbering.
        numbering: None,
        media,
        charts,
        smart_art,
        budget,
        ids,
        part: path,
    };
    parse_comments(
        root,
        find_part(parts, "word/commentsExtensible.xml").map(|(_, bytes)| bytes),
        find_part(parts, "word/commentsExtended.xml").map(|(_, bytes)| bytes),
        find_part(parts, "word/commentsIds.xml").map(|(_, bytes)| bytes),
        &mut parser,
    )
}

pub(crate) fn partition_notes(notes: Vec<Note>) -> (Vec<Note>, Vec<Note>) {
    let mut normal = Vec::new();
    let mut separators = Vec::new();
    for note in notes {
        if note.is_separator() {
            separators.push(note);
        } else {
            normal.push(note);
        }
    }
    (normal, separators)
}

fn relationship_part_path(owner_path: &str) -> String {
    match owner_path.rsplit_once('/') {
        Some((directory, filename)) => format!("{directory}/_rels/{filename}.rels"),
        None => format!("_rels/{owner_path}.rels"),
    }
}

pub(crate) fn find_part<'a>(
    parts: &'a [(String, Vec<u8>)],
    path: &str,
) -> Option<(&'a str, &'a [u8])> {
    parts
        .iter()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(path))
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
}

