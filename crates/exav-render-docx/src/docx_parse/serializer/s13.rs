// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! S13 package-save primitives.
//!
//! Selective document updates operate on exact UTF-8 spans. They never parse
//! and re-emit unchanged markup, so every byte outside an explicitly changed
//! paragraph remains authored exactly as it appeared in the source package.

use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use base64::Engine as _;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use exav_render_ooxml::shim::sha2::{Digest, Sha256};

use crate::docx_parse::block::BlockContent;
use crate::docx_parse::document::DocumentBody;
use crate::docx_parse::header_footer::HeaderFooter;
use crate::docx_parse::image::Image;
use crate::docx_parse::inline::{Hyperlink, InlineNode, Run, RunContent};
use crate::docx_parse::notes::Note;
use crate::docx_parse::numbering::NumberingDefinitions;
use crate::docx_parse::paragraph::{Paragraph, ParagraphContent};
use crate::docx_parse::paragraph_identity::parse_paragraph_id;
use crate::docx_parse::paragraph_patch::{PatchErrorCode};
use crate::docx_parse::relationships::{Relationship, TargetMode, relationship_part_path, relationship_types, resolve_relative_path};
use crate::docx_parse::table::{Table, TableCell};
use crate::docx_parse::vml::Watermark;
use crate::docx_parse::xml::ParseError;

use super::paragraph_ids::{S13ParagraphIds, S13SplicedPart, S13TouchedPart, S13WholePart};
use super::s10::SerializerDeterminism;
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct S13SaveOptions {
    #[serde(default = "default_true")]
    pub update_modified_date: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_by: Option<String>,
}

impl Default for S13SaveOptions {
    fn default() -> Self {
        Self {
            update_modified_date: true,
            modified_by: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct S13SelectiveSave {
    #[serde(default)]
    pub changed_para_ids: Vec<String>,
    /// Body paragraphs addressed by source location. When present, only their spans of the main
    /// document part change and every other part keeps its source bytes; `changed_para_ids`
    /// must then be empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_paragraphs: Option<S13SourceParagraphs>,
}

/// Main-document body paragraphs to replace, guarded by the digest of the part they address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct S13SourceParagraphs {
    /// Lowercase hex SHA-256 of the source main document part.
    pub part_sha256: String,
    pub paragraphs: Vec<S13SourceParagraph>,
}

/// A `w:p` at `path` (element-child ordinals from the part's root element) whose content is
/// written from the model paragraph at body block `block`, which must be the story block at that
/// path. The source start tag and `w:pPr` are kept.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct S13SourceParagraph {
    pub path: Vec<u32>,
    pub block: usize,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct S13SaveRequest {
    pub determinism: SerializerDeterminism,
    pub document: DocumentBody,
    #[serde(default)]
    pub header_entries: Vec<(String, HeaderFooter)>,
    #[serde(default)]
    pub footer_entries: Vec<(String, HeaderFooter)>,
    #[serde(default)]
    pub footnotes: Vec<Note>,
    #[serde(default)]
    pub endnotes: Vec<Note>,
    #[serde(default)]
    pub footnote_separators: Vec<Note>,
    #[serde(default)]
    pub endnote_separators: Vec<Note>,
    #[serde(default)]
    pub relationship_entries: Vec<(String, Relationship)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub numbering: Option<NumberingDefinitions>,
    #[serde(default)]
    pub options: S13SaveOptions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selective: Option<S13SelectiveSave>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paragraph_ids: Option<S13ParagraphIds>,
}

fn default_true() -> bool {
    true
}

#[cfg(any())]
thread_local! {
    static HELD_COMMENT_SEARCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// One tag, comment, CDATA section, processing instruction or declaration.
struct Markup {
    start: usize,
    end: usize,
    kind: MarkupKind,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum MarkupKind {
    Open { self_closing: bool },
    Close,
    Other,
}

fn next_markup(bytes: &[u8], from: usize) -> Option<Markup> {
    let start = from + bytes.get(from..)?.iter().position(|byte| *byte == b'<')?;
    let rest = &bytes[start..];
    let (end, kind) = if rest.starts_with(b"<!--") {
        (find_bytes(bytes, start + 4, b"-->")? + 3, MarkupKind::Other)
    } else if rest.starts_with(b"<![CDATA[") {
        (find_bytes(bytes, start + 9, b"]]>")? + 3, MarkupKind::Other)
    } else if rest.starts_with(b"<?") {
        (find_bytes(bytes, start + 2, b"?>")? + 2, MarkupKind::Other)
    } else if rest.starts_with(b"<!") {
        (find_tag_end(bytes, start)? + 1, MarkupKind::Other)
    } else if rest.starts_with(b"</") {
        (find_tag_end(bytes, start)? + 1, MarkupKind::Close)
    } else {
        let end = find_tag_end(bytes, start)?;
        (
            end + 1,
            MarkupKind::Open {
                self_closing: is_self_closing(&bytes[start..=end]),
            },
        )
    };
    Some(Markup { start, end, kind })
}

/// The byte span of the element `path` reaches by element-child ordinals from the root element
/// of `xml`, found lexically so the bytes around it can be kept exactly.
pub fn element_span(xml: &str, path: &[u32]) -> Option<std::ops::Range<usize>> {
    let bytes = xml.as_bytes();
    let mut cursor = 0;
    let mut current = loop {
        let markup = next_markup(bytes, cursor)?;
        match markup.kind {
            MarkupKind::Open { .. } => break markup,
            MarkupKind::Other => cursor = markup.end,
            MarkupKind::Close => return None,
        }
    };
    for &ordinal in path {
        if current.kind
            != (MarkupKind::Open {
                self_closing: false,
            })
        {
            return None;
        }
        let (mut cursor, mut depth, mut index) = (current.end, 0usize, 0u32);
        current = loop {
            let markup = next_markup(bytes, cursor)?;
            cursor = markup.end;
            match markup.kind {
                MarkupKind::Open { self_closing } => {
                    if depth == 0 {
                        if index == ordinal {
                            break markup;
                        }
                        index += 1;
                    }
                    if !self_closing {
                        depth += 1;
                    }
                }
                MarkupKind::Close if depth == 0 => return None,
                MarkupKind::Close => depth -= 1,
                MarkupKind::Other => {}
            }
        };
    }
    if current.kind == (MarkupKind::Open { self_closing: true }) {
        return Some(current.start..current.end);
    }
    let (mut cursor, mut depth) = (current.end, 0usize);
    loop {
        let markup = next_markup(bytes, cursor)?;
        cursor = markup.end;
        match markup.kind {
            MarkupKind::Open {
                self_closing: false,
            } => depth += 1,
            MarkupKind::Close if depth == 0 => return Some(current.start..markup.end),
            MarkupKind::Close => depth -= 1,
            _ => {}
        }
    }
}

fn is_self_closing(tag: &[u8]) -> bool {
    tag[..tag.len().saturating_sub(1)]
        .iter()
        .rev()
        .find(|byte| !byte.is_ascii_whitespace())
        == Some(&b'/')
}

fn find_tag_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut quote = None;
    for (offset, byte) in bytes.get(start + 1..)?.iter().copied().enumerate() {
        match (quote, byte) {
            (None, b'\'' | b'"') => quote = Some(byte),
            (Some(current), byte) if current == byte => quote = None,
            (None, b'>') => return Some(start + 1 + offset),
            _ => {}
        }
    }
    None
}

fn find_bytes(haystack: &[u8], start: usize, needle: &[u8]) -> Option<usize> {
    haystack
        .get(start..)?
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|offset| start + offset)
}

