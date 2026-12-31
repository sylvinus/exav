// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Story parts written as their source XML with only the paragraphs a save changed re-serialized.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Range;

use crate::docx_parse::block::BlockContent;
use crate::docx_parse::inline::{InlineNode, Run, RunContent};
use crate::docx_parse::notes::Note;
use crate::docx_parse::paragraph::ParagraphContent;
use crate::docx_parse::paragraph_identity::{ParagraphOccurrence, Tag, attribute, paragraph_occurrences, tags, unescaped};
use crate::docx_parse::shape::Shape;
use crate::docx_parse::xml::parse_javascript_integer_prefix;

use super::paragraph_ids::{S13SpliceAnchor, S13SplicedPart};
use super::s13::element_span;
use super::xml_writer::js_number;

/// The root element's start tag.
pub(crate) fn root_tag(xml: &str) -> Option<Tag<'_>> {
    let bytes = xml.as_bytes();
    let mut cursor = 0;
    loop {
        let start = cursor + xml[cursor..].find('<')?;
        let rest = &xml[start..];
        let terminator = if rest.starts_with("<?") {
            "?>"
        } else if rest.starts_with("<!--") {
            "-->"
        } else if rest.starts_with("<!") {
            ">"
        } else {
            let mut quote = None;
            for (offset, byte) in bytes[start + 1..].iter().enumerate() {
                match (quote, *byte) {
                    (None, b'"' | b'\'') => quote = Some(*byte),
                    (Some(current), byte) if current == byte => quote = None,
                    (None, b'>') => return tags(&xml[..start + offset + 2])?.pop(),
                    _ => {}
                }
            }
            return None;
        };
        cursor = start + rest.find(terminator)? + terminator.len();
    }
}

