// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! S9 full package orchestration and the versioned read-facade wire model.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use base64::Engine as _;
use indexmap::IndexMap;
use exav_render_ooxml::ooxml_opc::PackageBytes;
use serde::{Deserialize, Serialize};
use exav_render_ooxml::shim::sha2::{Digest, Sha256};

use crate::docx_parse::block::{BlockContent, StoryParser};
use crate::docx_parse::canonical::{CanonicalValue, canonical_sha256, from_serializable, to_canonical_bytes};
use crate::docx_parse::chart::{Chart, parse_chart_parts};
use crate::docx_parse::comments::remove_orphan_comment_ranges;
use crate::docx_parse::document::{DocumentBody, extract_all_template_variables, parse_document_body_compact};
use crate::docx_parse::fonts::{FontTable, parse_font_table};
use crate::docx_parse::header_footer::{HeaderFooter, parse_related_header_footers};
use crate::docx_parse::media::{MediaFile, MediaScan, MediaTable, build_media_map_with_warnings};
use crate::docx_parse::nesting::{scan_package, with_nesting_stack};
use crate::docx_parse::notes::Note;
use crate::docx_parse::numbering::{NumberingDefinitions, parse_numbering};
use crate::docx_parse::paragraph::{HexIdAllocator, Paragraph};
use crate::docx_parse::paragraph_identity::parse_paragraph_id;
use crate::docx_parse::relationships::{Relationship, RelationshipMap, parse_relationships};
use crate::docx_parse::s8::{find_part, parse_comment_part, parse_note_part, partition_notes};
use crate::docx_parse::settings::{DocumentSettings, is_valid_utf8_xml_text, parse_settings};
use crate::docx_parse::shape::Shape;
use crate::docx_parse::smart_art::create_smart_art_context;
use crate::docx_parse::styles::{StyleDefinitions, StyleMap, parse_style_definitions};
use crate::docx_parse::theme::{Theme, apply_theme_font_lang, parse_theme};
use crate::docx_parse::xml::{ParseBudget, ParseError, ParseLimits, parse_xml};

#[doc(hidden)]
pub type PreviewConnectorGuides = Vec<(Vec<usize>, String, HashMap<String, f64>)>;

#[doc(hidden)]
pub type PreviewConnectorSources =
    BTreeMap<(String, Option<String>), Vec<(Shape, PreviewConnectorGuides)>>;

#[doc(hidden)]
pub type PreviewWithConnectors = (S9WireEnvelope, bool, PreviewConnectorSources);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct S9ParseOptions {
    pub parse_headers_footers: bool,
    pub parse_notes: bool,
    pub detect_variables: bool,
    pub determinism_seed: Option<String>,
    pub include_canonical: bool,
    /// Records each paragraph's `w:p` occurrence in its part as `sourceOrdinal`.
    pub source_ordinals: bool,
    pub cut_any_body: bool,
}

impl Default for S9ParseOptions {
    fn default() -> Self {
        Self {
            parse_headers_footers: true,
            parse_notes: true,
            detect_variables: true,
            determinism_seed: None,
            include_canonical: false,
            source_ordinals: false,
            cut_any_body: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct S9PackageWire {
    pub document: S9DocumentBodyWire,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub styles: Option<StyleDefinitions>,
    pub theme: Theme,
    pub numbering: NumberingDefinitions,
    pub settings: DocumentSettings,
    pub font_table: FontTable,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header_entries: Option<Vec<(String, HeaderFooter)>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub footer_entries: Option<Vec<(String, HeaderFooter)>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub footnotes: Option<Vec<Note>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endnotes: Option<Vec<Note>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub footnote_separators: Option<Vec<Note>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endnote_separators: Option<Vec<Note>>,
    pub relationship_entries: Vec<(String, Relationship)>,
    pub media_entries: Vec<(String, Arc<MediaFile>)>,
    pub chart_entries: Vec<(String, Chart)>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct S9DocumentBodyWire {
    pub content: Vec<BlockContent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sections: Option<Vec<S9SectionWire>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_section_properties: Option<crate::docx_parse::section::SectionProperties>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_root_bindings: Vec<crate::docx_parse::paragraph::RawAttribute>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comments: Option<Vec<crate::docx_parse::comments::Comment>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct S9SectionWire {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub properties: crate::docx_parse::section::SectionProperties,
    pub content_start: usize,
    pub content_end: usize,
}

impl From<DocumentBody> for S9DocumentBodyWire {
    fn from(body: DocumentBody) -> Self {
        let mut section_ends = Vec::new();
        for (index, block) in body.content.iter().enumerate() {
            if matches!(block, BlockContent::Paragraph(paragraph) if paragraph.section_properties.is_some())
            {
                section_ends.push(index + 1);
            }
        }
        if section_ends.last().copied() != Some(body.content.len()) || section_ends.is_empty() {
            section_ends.push(body.content.len());
        }
        let mut section_index = 0usize;
        let mut offset = 0usize;
        let sections = body.sections.map(|sections| {
            sections
                .into_iter()
                .map(|section| {
                    let content_start = offset;
                    offset = section_ends
                        .get(section_index)
                        .copied()
                        .unwrap_or(body.content.len());
                    section_index += 1;
                    S9SectionWire {
                        id: section.id,
                        properties: section.properties,
                        content_start,
                        content_end: offset,
                    }
                })
                .collect()
        });
        Self {
            content: body.content,
            sections,
            final_section_properties: body.final_section_properties,
            custom_root_bindings: body.custom_root_bindings,
            comments: body.comments,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct S9DocumentWire {
    pub package: S9PackageWire,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template_variables: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warnings: Option<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BinaryPartWire {
    pub path: String,
    pub base64: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct S9WireEnvelope {
    pub wire_version: u8,
    pub document: S9DocumentWire,
    pub embedded_font_parts: Vec<BinaryPartWire>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub font_table_relationships_xml: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canonical_base64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canonical_sha256: Option<String>,
}

#[doc(hidden)]
pub fn parse_docx_s9_wire_with_media_and_depth(
    data: PackageBytes,
    options: S9ParseOptions,
    limits: &ParseLimits,
) -> Result<(S9WireEnvelope, Vec<(String, Vec<u8>)>, MediaTable, usize), ParseError> {
    let (parts, table) = media_table_parts_bytes(&data)?;
    let (envelope, depth) = parse_s9_package(&parts, &data, options, limits, None, Some(&table))?;
    let envelope = envelope.ok_or_else(|| ParseError::Container("missing document body".into()))?;
    Ok((envelope, parts, table, depth))
}

/// [`media_table_parts`] with shared or owned package bytes.
pub fn media_table_parts_bytes(
    data: &PackageBytes,
) -> Result<(Vec<(String, Vec<u8>)>, MediaTable), ParseError> {
    media_table_parts_within_bytes(data, exav_render_ooxml::ooxml_opc::MAX_TOTAL_UNCOMPRESSED_BYTES)
}

/// [`media_table_parts_within`] with shared or owned package bytes.
#[doc(hidden)]
pub fn media_table_parts_within_bytes(
    data: &PackageBytes,
    budget: u64,
) -> Result<(Vec<(String, Vec<u8>)>, MediaTable), ParseError> {
    let package =
        exav_render_ooxml::ooxml_opc::RetainedPackage::from_bytes(data.clone()).map_err(ParseError::Container)?;
    let scan = MediaScan::new(package, budget).map_err(ParseError::Container)?;
    let mut parts = exav_render_ooxml::ooxml_opc::unzip_parts_where(data, scan.remaining_budget(), |path| {
        !scan.keeps_compressed(path)
    })
    .map_err(ParseError::Container)?;
    let table = scan.finish(&mut parts).map_err(ParseError::Container)?;
    Ok((parts, table))
}

#[doc(hidden)]
pub fn parse_docx_preview_with_connectors_and_depth(
    parts: &[(String, Vec<u8>)],
    table: &MediaTable,
    blocks: usize,
    options: S9ParseOptions,
    limits: &ParseLimits,
    paragraph_budget: Option<usize>,
) -> Result<(Option<PreviewWithConnectors>, usize), ParseError> {
    parse_media_preview(
        parts,
        table,
        blocks,
        options,
        limits,
        paragraph_budget,
        true,
    )
}

fn parse_media_preview(
    parts: &[(String, Vec<u8>)],
    table: &MediaTable,
    blocks: usize,
    options: S9ParseOptions,
    limits: &ParseLimits,
    paragraph_budget: Option<usize>,
    capture_connectors: bool,
) -> Result<(Option<PreviewWithConnectors>, usize), ParseError> {
    if options.determinism_seed.is_none() || options.include_canonical {
        return Err(ParseError::Canonical(
            "parsing parts needs a determinism seed and no canonical envelope".to_owned(),
        ));
    }
    parse_s9_package_impl(
        parts,
        &[],
        options,
        limits,
        Some(blocks),
        Some(table),
        true,
        paragraph_budget,
        capture_connectors,
    )
}

/// `None` only when `body_blocks` would cut a body the preview refuses; see
/// [`parse_docx_s9_preview_from_parts`].
fn parse_s9_package(
    parts: &[(String, Vec<u8>)],
    data: &[u8],
    options: S9ParseOptions,
    limits: &ParseLimits,
    body_blocks: Option<usize>,
    media_table: Option<&MediaTable>,
) -> Result<(Option<S9WireEnvelope>, usize), ParseError> {
    parse_s9_package_impl(
        parts,
        data,
        options,
        limits,
        body_blocks,
        media_table,
        true,
        None,
        false,
    )
    .map(|(preview, depth)| (preview.map(|(envelope, _, _)| envelope), depth))
}

fn validate_main_root(name: &str, namespace: Option<&str>, path: &str) -> Result<(), ParseError> {
    if crate::docx_parse::xml::local_name(name) != "document" {
        return Err(ParseError::Container(format!(
            "not a Word document: invalid main root in {path}: {name}"
        )));
    }
    if !matches!(
        namespace,
        Some(crate::docx_parse::xml::namespaces::W | "http://purl.oclc.org/ooxml/wordprocessingml/main")
    ) {
        return Err(ParseError::Container(format!(
            "not a Word document: unsupported main namespace in {path}: {}",
            namespace.unwrap_or("(missing)")
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_s9_package_impl(
    parts: &[(String, Vec<u8>)],
    data: &[u8],
    options: S9ParseOptions,
    limits: &ParseLimits,
    body_blocks: Option<usize>,
    media_table: Option<&MediaTable>,
    prefix_preview: bool,
    paragraph_budget: Option<usize>,
    capture_connectors: bool,
) -> Result<(Option<PreviewWithConnectors>, usize), ParseError> {
    if media_table.is_some() && options.include_canonical {
        return Err(ParseError::Canonical(
            "a canonical envelope needs the media inflated".to_owned(),
        ));
    }
    let mut budget = ParseBudget::new(limits);
    let document_path = crate::docx_parse::relationships::office_document_path(parts, &mut budget)?;
    let depth = scan_package(parts, false);
    with_nesting_stack(depth, || {
        parse_s9_package_inner(
            parts,
            data,
            options,
            limits,
            body_blocks,
            media_table,
            prefix_preview,
            paragraph_budget,
            capture_connectors,
            document_path,
            budget,
            depth,
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_s9_package_inner<'a>(
    parts: &[(String, Vec<u8>)],
    data: &[u8],
    options: S9ParseOptions,
    limits: &ParseLimits,
    body_blocks: Option<usize>,
    media_table: Option<&'a MediaTable>,
    prefix_preview: bool,
    paragraph_budget: Option<usize>,
    capture_connectors: bool,
    document_path: String,
    mut budget: ParseBudget<'a>,
    depth: usize,
) -> Result<(Option<PreviewWithConnectors>, usize), ParseError> {
    budget.counts_memory = true;
    budget.preview_connectors = capture_connectors.then(Default::default);
    if let Some(table) = media_table {
        budget.read_media_from(table);
    }
    if options.source_ordinals {
        budget.record_source_ordinals();
    }
    let document_relationships_path = crate::docx_parse::relationships::relationship_part_path(&document_path);

    let settings = parse_settings(
        find_part(parts, "word/settings.xml").map(|(_, bytes)| bytes),
        "word/settings.xml",
        &mut budget,
    )?;
    let mut theme = parse_theme(
        find_part(parts, "word/theme/theme1.xml").map(|(_, bytes)| bytes),
        "word/theme/theme1.xml",
        &mut budget,
    )?;
    apply_theme_font_lang(&mut theme, settings.theme_font_lang.as_ref());

    let styles = find_part(parts, "word/styles.xml")
        .filter(|(_, xml)| !xml.is_empty())
        .map(|(path, xml)| parse_style_definitions(xml, Some(&theme), path, &mut budget))
        .transpose()?;
    let style_map: StyleMap = styles
        .as_ref()
        .map(|definitions| {
            definitions
                .styles
                .iter()
                .map(|style| (style.style_id.clone(), style.clone()))
                .collect()
        })
        .unwrap_or_default();
    let doc_defaults = styles
        .as_ref()
        .and_then(|definitions| definitions.doc_defaults.as_ref());
    let numbering = parse_numbering(
        find_part(parts, "word/numbering.xml").map(|(_, bytes)| bytes),
        "word/numbering.xml",
        &mut budget,
    )?;
    let font_table = parse_font_table(
        find_part(parts, "word/fontTable.xml").map(|(_, bytes)| bytes),
        "word/fontTable.xml",
        &mut budget,
    )?;
    let relationships = match find_part(parts, &document_relationships_path) {
        Some((path, xml)) => parse_relationships(xml, path, &mut budget)?,
        None => RelationshipMap::new(),
    };
    let (media, media_warnings) = match media_table {
        Some(table) => (table.media_map(), table.warnings().to_vec()),
        None => build_media_map_with_warnings(parts),
    };
    let all_xml: IndexMap<_, _> = parts
        .iter()
        .filter(|(path, _)| {
            let lower = path.to_ascii_lowercase();
            lower.ends_with(".xml") || lower.ends_with(".rels")
        })
        .map(|(path, bytes)| (path.clone(), bytes.as_slice()))
        .collect::<IndexMap<String, &[u8]>>();
    let charts = parse_chart_parts(&all_xml, limits);
    let mut smart_art = create_smart_art_context(&all_xml);
    let digest = options
        .determinism_seed
        .clone()
        .unwrap_or_else(|| format!("{:x}", Sha256::digest(data)));
    let mut ids = HexIdAllocator::from_sha256(&digest)?;

    let document_part = find_part(parts, &document_path);
    let mut warnings = crate::docx_parse::package_integrity::package_warnings(parts, media_table, limits);
    let (mut body, budget_stopped) = match document_part {
        Some((path, xml)) => {
            let mut legacy_partial = None;
            let prefix = if let Some(blocks) = body_blocks.filter(|_| prefix_preview) {
                let mut scanned_budget = budget.clone();
                match crate::docx_parse::document::streaming_body_cut_with_limit(
                    xml,
                    &mut scanned_budget,
                    body_blocks.filter(|_| paragraph_budget.is_some()),
                ) {
                    Ok(cut) => {
                        if cut.refused && !options.cut_any_body {
                            validate_main_root(
                                cut.root_name.as_deref().unwrap_or_default(),
                                cut.root_namespace.as_deref(),
                                path,
                            )?;
                            return Ok((None, depth));
                        }
                        legacy_partial = paragraph_budget.map(|_| cut.partial);
                        let keep = blocks.saturating_mul(2).max(blocks.saturating_add(64));
                        crate::docx_parse::document::body_prefix(xml, keep)
                            .map(|xml| (xml, keep, scanned_budget))
                    }
                    _ => None,
                }
            } else {
                None
            };
            let (parsed, prefix_keep) = if let Some((prefix, keep, scanned_budget)) = prefix {
                let parsed = parse_xml(&prefix, path, &mut budget)?;
                budget = scanned_budget;
                (parsed, Some(keep))
            } else {
                (parse_xml(xml, path, &mut budget)?, None)
            };
            match parsed.root() {
                Some(root) => {
                    let namespace = match root.namespace_prefix() {
                        Some(prefix) => root.attributes.get(&format!("xmlns:{prefix}")),
                        None => root.attributes.get("xmlns"),
                    }
                    .map(String::as_str);
                    validate_main_root(&root.name, namespace, path)?;
                    if body_blocks.is_some() && !options.cut_any_body && crate::docx_parse::document::refuses_a_body_cut(root) {
                        return Ok((None, depth));
                    }
                    budget.connector_story(path, None);
                    let mut parser = StoryParser {
                        relationships: Some(&relationships),
                        theme: Some(&theme),
                        styles: Some(&style_map),
                        doc_defaults,
                        numbering: Some(&numbering),
                        media: &media,
                        charts: &charts,
                        smart_art: &mut smart_art,
                        budget: &mut budget,
                        ids: &mut ids,
                        part: path,
                    };
                    if let Some(keep) = prefix_keep {
                        let kept_children = root.child("w", "body").map_or(0, |body| {
                            body.child_elements()
                                .take(keep)
                                .map(|child| {
                                    if matches!(child.local_name(), "customXml" | "smartTag") {
                                        crate::docx_parse::block::transparent_children(child, false).len()
                                    } else {
                                        1
                                    }
                                })
                                .sum::<usize>()
                        });
                        let (body, read, budget_stopped) =
                            crate::docx_parse::document::parse_document_body_compact_with_read(
                                root,
                                &mut parser,
                                body_blocks,
                                kept_children,
                                paragraph_budget,
                                legacy_partial,
                            )?;
                        if read >= kept_children {
                            return parse_s9_package_impl(
                                parts,
                                data,
                                options,
                                limits,
                                body_blocks,
                                media_table,
                                false,
                                paragraph_budget,
                                capture_connectors,
                            );
                        }
                        (body, budget_stopped)
                    } else {
                        parse_document_body_compact(
                            root,
                            &mut parser,
                            body_blocks,
                            paragraph_budget,
                            legacy_partial,
                        )?
                    }
                }
                None => {
                    return Err(ParseError::Container(format!(
                        "not a Word document: main document root is missing in {path}"
                    )));
                }
            }
        }
        None => {
            return Err(ParseError::Container(format!(
                "not a Word document: main document part is missing: {document_path}"
            )));
        }
    };
    budget.connector_story = None;

    let (mut headers, mut footers) = if options.parse_headers_footers {
        let (headers, footers) = parse_related_header_footers(
            parts,
            &relationships,
            Some(&theme),
            Some(&style_map),
            doc_defaults,
            Some(&numbering),
            &media,
            &charts,
            &mut smart_art,
            &mut budget,
            &mut ids,
        )?;
        (Some(headers), Some(footers))
    } else {
        (None, None)
    };

    let (mut footnotes, mut endnotes, mut footnote_separators, mut endnote_separators) =
        if options.parse_notes {
            let all_footnotes = parse_note_part(
                parts,
                "word/footnotes.xml",
                true,
                &relationships,
                Some(&theme),
                Some(&style_map),
                doc_defaults,
                Some(&numbering),
                &media,
                &charts,
                &mut smart_art,
                &mut budget,
                &mut ids,
            )?;
            let all_endnotes = parse_note_part(
                parts,
                "word/endnotes.xml",
                false,
                &relationships,
                Some(&theme),
                Some(&style_map),
                doc_defaults,
                Some(&numbering),
                &media,
                &charts,
                &mut smart_art,
                &mut budget,
                &mut ids,
            )?;
            let (footnotes, footnote_separators) = partition_notes(all_footnotes);
            let (endnotes, endnote_separators) = partition_notes(all_endnotes);
            (
                Some(footnotes),
                Some(endnotes),
                Some(footnote_separators),
                Some(endnote_separators),
            )
        } else {
            (None, None, None, None)
        };

    let comments = parse_comment_part(
        parts,
        &relationships,
        Some(&theme),
        Some(&style_map),
        doc_defaults,
        &media,
        &charts,
        &mut smart_art,
        &mut budget,
        &mut ids,
    )?;
    let comment_ids: Vec<_> = comments.iter().map(|comment| comment.id).collect();
    if !comments.is_empty() {
        body.comments = Some(comments);
    }

    remove_orphan_comment_ranges(&mut body.content, &comment_ids);
    if let Some(sections) = &mut body.sections {
        for section in sections {
            remove_orphan_comment_ranges(&mut section.content, &comment_ids);
        }
    }
    for story in headers
        .iter_mut()
        .flat_map(IndexMap::values_mut)
        .chain(footers.iter_mut().flat_map(IndexMap::values_mut))
    {
        remove_orphan_comment_ranges(&mut story.content, &comment_ids);
    }
    for note in footnotes
        .iter_mut()
        .flat_map(|notes| notes.iter_mut())
        .chain(endnotes.iter_mut().flat_map(|notes| notes.iter_mut()))
        .chain(
            footnote_separators
                .iter_mut()
                .flat_map(|notes| notes.iter_mut()),
        )
        .chain(
            endnote_separators
                .iter_mut()
                .flat_map(|notes| notes.iter_mut()),
        )
    {
        remove_orphan_comment_ranges(&mut note.content, &comment_ids);
    }

    let repeated_para_ids = dedupe_package_paragraph_ids(
        &mut body,
        headers.as_mut(),
        footers.as_mut(),
        footnotes.as_mut(),
        endnotes.as_mut(),
        footnote_separators.as_mut(),
        endnote_separators.as_mut(),
    );
    if repeated_para_ids > 0 {
        warnings.push(format!(
            "BetterOffice found {repeated_para_ids} paragraphs sharing a `w14:paraId` on open. A host addressing paragraphs by that raw Word ID should not assume it is unique; prefer a session anchor with `resolveParagraphAnchor()` or call `persistParagraphIds()` to repair the duplicates."
        ));
    }

    let template_variables = options
        .detect_variables
        .then(|| extract_all_template_variables(&body.content));
    warnings.extend(media_warnings);
    warnings.extend(smart_art.warnings);
    warnings.extend(budget.take_unmodeled_inline_warnings());
    let warnings = (!warnings.is_empty()).then_some(warnings);

    let mut document = S9DocumentWire {
        package: S9PackageWire {
            document: body.into(),
            styles,
            theme,
            numbering: numbering.definitions,
            settings,
            font_table,
            header_entries: headers.map(|stories| stories.into_iter().collect()),
            footer_entries: footers.map(|stories| stories.into_iter().collect()),
            footnotes,
            endnotes,
            footnote_separators,
            endnote_separators,
            relationship_entries: relationships.into_iter().collect(),
            media_entries: match media_table {
                Some(_) => Vec::new(),
                None => media.into_iter().collect(),
            },
            chart_entries: charts.into_iter().collect(),
        },
        template_variables,
        warnings,
    };
    if let Some(error) = budget.media_read_error() {
        return Err(ParseError::Container(error));
    }
    let (canonical_base64, canonical_sha256) = if options.include_canonical {
        let canonical = canonical_document(&document, data)?;
        let canonical_bytes = to_canonical_bytes(&canonical)
            .map_err(|error| ParseError::Canonical(error.to_string()))?;
        let sha = canonical_sha256(&canonical)
            .map_err(|error| ParseError::Canonical(error.to_string()))?;
        (
            Some(base64::engine::general_purpose::STANDARD.encode(canonical_bytes)),
            Some(sha),
        )
    } else {
        (None, None)
    };
    let embedded_font_parts = parts
        .iter()
        .filter(|(path, _)| path.to_ascii_lowercase().starts_with("word/fonts/"))
        .map(|(path, bytes)| BinaryPartWire {
            path: path.clone(),
            base64: base64::engine::general_purpose::STANDARD.encode(bytes),
        })
        .collect();
    let font_table_relationships_xml = find_part(parts, "word/_rels/fontTable.xml.rels")
        .filter(|(_, xml)| is_valid_utf8_xml_text(xml))
        .map(|(_, xml)| String::from_utf8_lossy(xml).into_owned());

    let connectors = budget
        .preview_connectors
        .map(|sources| {
            sources
                .lock()
                .map(|mut sources| std::mem::take(&mut *sources))
                .map_err(|_| ParseError::Container("preview connectors unavailable".into()))
        })
        .transpose()?
        .unwrap_or_default();
    Ok((
        Some((
            S9WireEnvelope {
                wire_version: 1,
                document,
                embedded_font_parts,
                font_table_relationships_xml,
                canonical_base64,
                canonical_sha256,
            },
            budget_stopped,
            connectors,
        )),
        depth,
    ))
}

/// Flags every paragraph whose ID repeats one earlier in the package,
/// comparing values numerically; each keeps its authored ID.
fn dedupe_package_paragraph_ids(
    body: &mut DocumentBody,
    headers: Option<&mut IndexMap<String, HeaderFooter>>,
    footers: Option<&mut IndexMap<String, HeaderFooter>>,
    footnotes: Option<&mut Vec<Note>>,
    endnotes: Option<&mut Vec<Note>>,
    footnote_separators: Option<&mut Vec<Note>>,
    endnote_separators: Option<&mut Vec<Note>>,
) -> usize {
    let mut seen = HashSet::new();
    let mut repeated = dedupe_blocks(&mut body.content, &mut seen);
    for story in headers.into_iter().flat_map(IndexMap::values_mut) {
        repeated += dedupe_blocks(&mut story.content, &mut seen);
    }
    for story in footers.into_iter().flat_map(IndexMap::values_mut) {
        repeated += dedupe_blocks(&mut story.content, &mut seen);
    }
    for note in footnotes
        .into_iter()
        .flat_map(|notes| notes.iter_mut())
        .chain(endnotes.into_iter().flat_map(|notes| notes.iter_mut()))
        .chain(
            footnote_separators
                .into_iter()
                .flat_map(|notes| notes.iter_mut()),
        )
        .chain(
            endnote_separators
                .into_iter()
                .flat_map(|notes| notes.iter_mut()),
        )
    {
        repeated += dedupe_blocks(&mut note.content, &mut seen);
    }
    repeated
}

fn dedupe_blocks(blocks: &mut [BlockContent], seen: &mut HashSet<u32>) -> usize {
    let mut repeated = 0;
    for block in blocks {
        match block {
            BlockContent::Paragraph(paragraph) => {
                repeated += dedupe_paragraph(Arc::make_mut(paragraph), seen);
            }
            BlockContent::Table(table) => {
                for row in &mut Arc::make_mut(table).rows {
                    for cell in &mut row.cells {
                        repeated += dedupe_blocks(&mut cell.content, seen);
                    }
                }
            }
            BlockContent::BlockSdt(sdt) => {
                repeated += dedupe_blocks(&mut Arc::make_mut(sdt).content, seen);
            }
            BlockContent::RawXml(_) => {}
        }
    }
    repeated
}

fn dedupe_paragraph(paragraph: &mut Paragraph, seen: &mut HashSet<u32>) -> usize {
    if let Some(id) = paragraph.para_id.as_deref().and_then(parse_paragraph_id)
        && !seen.insert(id)
    {
        paragraph.repeated_para_id = Some(true);
        return 1;
    }
    0
}

fn canonical_document(
    document: &S9DocumentWire,
    original: &[u8],
) -> Result<CanonicalValue, ParseError> {
    let package = &document.package;
    let mut package_entries = vec![
        (
            "document".to_owned(),
            canonical_document_body(&package.document)?,
        ),
        serializable_entry("theme", &package.theme)?,
        serializable_entry("numbering", &package.numbering)?,
        serializable_entry("settings", &package.settings)?,
        serializable_entry("fontTable", &package.font_table)?,
        (
            "relationships".to_owned(),
            ordered_map(&package.relationship_entries)?,
        ),
        ("media".to_owned(), canonical_media(&package.media_entries)?),
        ("charts".to_owned(), ordered_map(&package.chart_entries)?),
    ];
    if let Some(styles) = &package.styles {
        package_entries.push(serializable_entry("styles", styles)?);
    }
    for (name, stories) in [
        ("headers", package.header_entries.as_ref()),
        ("footers", package.footer_entries.as_ref()),
    ] {
        if let Some(stories) = stories {
            package_entries.push((name.to_owned(), ordered_map(stories)?));
        }
    }
    for (name, notes) in [
        ("footnotes", package.footnotes.as_ref()),
        ("endnotes", package.endnotes.as_ref()),
        ("footnoteSeparators", package.footnote_separators.as_ref()),
        ("endnoteSeparators", package.endnote_separators.as_ref()),
    ] {
        if let Some(notes) = notes {
            package_entries.push(serializable_entry(name, notes)?);
        }
    }

    let mut document_entries = vec![
        (
            "package".to_owned(),
            CanonicalValue::Object(package_entries),
        ),
        (
            "originalBuffer".to_owned(),
            CanonicalValue::Binary(original.to_vec()),
        ),
    ];
    if let Some(variables) = &document.template_variables {
        document_entries.push(serializable_entry("templateVariables", variables)?);
    }
    if let Some(warnings) = &document.warnings {
        document_entries.push(serializable_entry("warnings", warnings)?);
    }
    Ok(CanonicalValue::Object(document_entries))
}

fn canonical_document_body(body: &S9DocumentBodyWire) -> Result<CanonicalValue, ParseError> {
    let mut entries = vec![serializable_entry("content", &body.content)?];
    if let Some(sections) = &body.sections {
        let sections = sections
            .iter()
            .map(|section| {
                if section.content_start > section.content_end
                    || section.content_end > body.content.len()
                {
                    return Err(ParseError::Canonical(
                        "S9 section content range is invalid".to_owned(),
                    ));
                }
                let mut section_entries = vec![
                    serializable_entry("properties", &section.properties)?,
                    serializable_entry(
                        "content",
                        &body.content[section.content_start..section.content_end],
                    )?,
                ];
                if let Some(id) = &section.id {
                    section_entries.push(serializable_entry("id", id)?);
                }
                Ok(CanonicalValue::Object(section_entries))
            })
            .collect::<Result<Vec<_>, ParseError>>()?;
        entries.push(("sections".to_owned(), CanonicalValue::Array(sections)));
    }
    if let Some(properties) = &body.final_section_properties {
        entries.push(serializable_entry("finalSectionProperties", properties)?);
    }
    if let Some(comments) = &body.comments {
        entries.push(serializable_entry("comments", comments)?);
    }
    Ok(CanonicalValue::Object(entries))
}

fn serializable_entry<T: Serialize + ?Sized>(
    name: &str,
    value: &T,
) -> Result<(String, CanonicalValue), ParseError> {
    Ok((
        name.to_owned(),
        from_serializable(value).map_err(|error| ParseError::Canonical(error.to_string()))?,
    ))
}

fn ordered_map<T: Serialize>(entries: &[(String, T)]) -> Result<CanonicalValue, ParseError> {
    entries
        .iter()
        .map(|(key, value)| {
            Ok((
                key.clone(),
                from_serializable(value)
                    .map_err(|error| ParseError::Canonical(error.to_string()))?,
            ))
        })
        .collect::<Result<Vec<_>, ParseError>>()
        .map(CanonicalValue::OrderedMap)
}

fn canonical_media(entries: &[(String, Arc<MediaFile>)]) -> Result<CanonicalValue, ParseError> {
    entries
        .iter()
        .map(|(key, file)| {
            let data = base64::engine::general_purpose::STANDARD
                .decode(&file.base64)
                .map_err(|error| ParseError::Canonical(error.to_string()))?;
            let mut values = vec![
                ("path".to_owned(), CanonicalValue::String(file.path.clone())),
                (
                    "mimeType".to_owned(),
                    CanonicalValue::String(file.mime_type.clone()),
                ),
                ("data".to_owned(), CanonicalValue::Binary(data)),
                (
                    "dataUrl".to_owned(),
                    CanonicalValue::String(file.data_url.clone()),
                ),
            ];
            if let Some(filename) = &file.filename {
                values.push((
                    "filename".to_owned(),
                    CanonicalValue::String(filename.clone()),
                ));
            }
            Ok((key.clone(), CanonicalValue::Object(values)))
        })
        .collect::<Result<Vec<_>, ParseError>>()
        .map(CanonicalValue::OrderedMap)
}

