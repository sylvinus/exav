// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Non-recursive footnote/endnote property leaves used by settings and sections.

use serde::{Deserialize, Serialize};

use crate::docx_parse::block::{BlockContent, StoryParser};
use crate::docx_parse::xml::XmlElement;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Note {
    #[serde(rename = "type")]
    pub story_type: String,
    pub id: f64,
    pub note_type: String,
    pub content: Vec<BlockContent>,
    /// Inherited root bindings required by foreign note content.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_root_bindings: Vec<crate::docx_parse::paragraph::RawAttribute>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verbatim_xml: Option<String>,
    /// The occurrence of the first `w:p` inside `verbatim_xml` in its part,
    /// when the parse records source ordinals.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_ordinal: Option<u32>,
}

impl Note {
    pub fn is_separator(&self) -> bool {
        matches!(
            self.note_type.as_str(),
            "separator" | "continuationSeparator" | "continuationNotice"
        )
    }
}

/// Parses a complete footnote or endnote story part.
pub fn parse_notes(
    root: &XmlElement,
    footnotes: bool,
    parser: &mut StoryParser<'_, '_>,
) -> Result<Vec<Note>, crate::docx_parse::xml::ParseError> {
    let root_name = if footnotes { "footnotes" } else { "endnotes" };
    let note_name = if footnotes { "footnote" } else { "endnote" };
    if root.local_name() != root_name {
        return Ok(Vec::new());
    }
    let mut notes = Vec::new();
    for element in root.children_named("w", note_name) {
        parser.budget.charge_note(parser.part)?;
        let Some(id) = element.parse_numeric_attribute(Some("w"), "id", 1.0) else {
            continue;
        };
        let note_type = parse_note_type(element.attribute(Some("w"), "type"));
        if parser.budget.preview_connectors.is_some() {
            parser.budget.connector_story(
                parser.part,
                (note_type != "separator").then(|| id.to_string()),
            );
        }
        let content = parser.parse_blocks(element, 0, false)?;
        parser.budget.connector_story = None;
        let bookmarked = has_block_bookmark(element);
        let mut custom_root_bindings = if has_foreign_content(element) {
            note_bindings(root, element)
        } else {
            Vec::new()
        };
        if bookmarked {
            for binding in bookmark_bindings(root, element) {
                if !custom_root_bindings
                    .iter()
                    .any(|existing| existing.name == binding.name)
                {
                    custom_root_bindings.push(binding);
                }
            }
        }
        let verbatim_xml = needs_verbatim(element).then(|| {
            let mut bound = element.clone();
            for attribute in &custom_root_bindings {
                bound
                    .attributes
                    .entry(attribute.name.clone())
                    .or_insert_with(|| attribute.value.clone());
            }
            if bookmarked {
                bound.to_bookmarked_raw_inline_xml()
            } else {
                bound.to_raw_inline_xml()
            }
        });
        let source_ordinal = verbatim_xml
            .as_ref()
            .filter(|_| parser.budget.records_source_ordinals())
            .and_then(|_| element.first_paragraph_ordinal());
        notes.push(Note {
            story_type: note_name.to_owned(),
            id,
            note_type: note_type.to_owned(),
            content,
            custom_root_bindings,
            verbatim_xml,
            source_ordinal,
        });
    }
    Ok(notes)
}

fn note_bindings(root: &XmlElement, note: &XmlElement) -> Vec<crate::docx_parse::paragraph::RawAttribute> {
    let mut bindings = crate::docx_parse::document::custom_root_bindings(root);
    for (name, value) in &note.attributes {
        if name.starts_with("xmlns:") && !bindings.iter().any(|binding| &binding.name == name) {
            bindings.push(crate::docx_parse::paragraph::RawAttribute {
                name: name.clone(),
                value: value.clone(),
            });
        }
    }
    bindings
}

fn bookmark_bindings(root: &XmlElement, note: &XmlElement) -> Vec<crate::docx_parse::paragraph::RawAttribute> {
    fn required<'a>(
        element: &'a XmlElement,
        scopes: &mut Vec<&'a str>,
        prefixes: &mut std::collections::HashSet<&'a str>,
        root: bool,
    ) {
        let mark = scopes.len();
        if !root {
            scopes.extend(
                element
                    .attributes
                    .keys()
                    .filter_map(|name| name.strip_prefix("xmlns:")),
            );
        }
        for name in std::iter::once(element.name.as_str())
            .chain(element.attributes.keys().map(String::as_str))
        {
            if let Some((prefix, _)) = name.split_once(':')
                && !matches!(prefix, "xml" | "xmlns")
                && !scopes.contains(&prefix)
            {
                prefixes.insert(prefix);
            }
        }
        for (name, value) in &element.attributes {
            if matches!(
                crate::docx_parse::xml::local_name(name),
                "Ignorable"
                    | "MustUnderstand"
                    | "Requires"
                    | "ProcessContent"
                    | "PreserveElements"
                    | "PreserveAttributes"
            ) {
                for token in value.split_whitespace() {
                    let prefix = token.split_once(':').map_or(token, |(prefix, _)| prefix);
                    if prefix != "xml" && !scopes.contains(&prefix) {
                        prefixes.insert(prefix);
                    }
                }
            }
        }
        for child in element.child_elements() {
            required(child, scopes, prefixes, false);
        }
        scopes.truncate(mark);
    }
    let mut prefixes = std::collections::HashSet::new();
    required(note, &mut Vec::new(), &mut prefixes, true);
    root.attributes
        .iter()
        .chain(&note.attributes)
        .filter(|(name, _)| name.starts_with("xmlns:"))
        .collect::<indexmap::IndexMap<_, _>>()
        .into_iter()
        .filter(|(name, value)| {
            prefixes.contains(name.strip_prefix("xmlns:").unwrap())
                && !crate::docx_parse::serializer::parts::note_root_declares(name, value)
        })
        .map(|(name, value)| crate::docx_parse::paragraph::RawAttribute {
            name: name.clone(),
            value: value.clone(),
        })
        .collect()
}

fn has_block_bookmark(element: &XmlElement) -> bool {
    crate::docx_parse::block::has_direct_block_bookmark(element)
        || element.child_elements().any(has_block_bookmark)
}

fn has_foreign_content(element: &XmlElement) -> bool {
    crate::docx_parse::inline::raw_foreign_inline(element).is_some()
        || element.child_elements().any(has_foreign_content)
}

pub fn parse_note_type(value: Option<&str>) -> &'static str {
    match value {
        Some("separator") => "separator",
        Some("continuationSeparator") => "continuationSeparator",
        Some("continuationNotice") => "continuationNotice",
        _ => "normal",
    }
}

fn needs_verbatim(note: &XmlElement) -> bool {
    note.child_elements().any(|child| {
        matches!(
            child.local_name(),
            "bookmarkStart" | "bookmarkEnd" | "customXml"
        )
    })
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NoteSeparatorReference {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note_id: Option<f64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NoteProperties {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub position: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub num_fmt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub num_start: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub num_restart: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_number_format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub separators: Option<Vec<NoteSeparatorReference>>,
}

pub fn parse_footnote_properties(element: Option<&XmlElement>) -> NoteProperties {
    parse_note_properties(element, true)
}

pub fn parse_endnote_properties(element: Option<&XmlElement>) -> NoteProperties {
    parse_note_properties(element, false)
}

fn parse_note_properties(element: Option<&XmlElement>, footnote: bool) -> NoteProperties {
    let Some(element) = element else {
        return NoteProperties::default();
    };
    let position = element
        .child("w", "pos")
        .and_then(|value| value.attribute(Some("w"), "val"))
        .filter(|value| {
            if footnote {
                matches!(*value, "pageBottom" | "beneathText" | "sectEnd" | "docEnd")
            } else {
                matches!(*value, "sectEnd" | "docEnd")
            }
        })
        .map(str::to_owned);
    let num_fmt_element = element.child("w", "numFmt");
    let num_fmt = num_fmt_element
        .and_then(|value| value.attribute(Some("w"), "val"))
        .filter(|value| {
            matches!(
                *value,
                "decimal"
                    | "upperRoman"
                    | "lowerRoman"
                    | "upperLetter"
                    | "lowerLetter"
                    | "ordinal"
                    | "cardinalText"
                    | "ordinalText"
                    | "bullet"
                    | "chicago"
                    | "none"
            )
        })
        .map(str::to_owned);
    let custom_number_format = num_fmt_element
        .and_then(|value| value.attribute(Some("w"), "format"))
        .filter(|value| !value.is_empty())
        .map(|value| truncate_utf16_scalars(value, 255));
    let num_start = element
        .child("w", "numStart")
        .and_then(|value| value.parse_numeric_attribute(Some("w"), "val", 1.0));
    let num_restart = element
        .child("w", "numRestart")
        .and_then(|value| value.attribute(Some("w"), "val"))
        .filter(|value| matches!(*value, "continuous" | "eachSect" | "eachPage"))
        .map(str::to_owned);
    let reference_name = if footnote { "footnote" } else { "endnote" };
    let separators: Vec<_> = element
        .children_named("w", reference_name)
        .take(32)
        .filter_map(|reference| reference.parse_numeric_attribute(Some("w"), "id", 1.0))
        .map(|note_id| NoteSeparatorReference {
            kind: Some(
                if note_id == -1.0 {
                    "separator"
                } else if note_id == 0.0 {
                    "continuationSeparator"
                } else {
                    "continuationNotice"
                }
                .to_owned(),
            ),
            note_id: Some(note_id),
        })
        .collect();

    NoteProperties {
        position,
        num_fmt,
        num_start,
        num_restart,
        custom_number_format,
        separators: (!separators.is_empty()).then_some(separators),
    }
}

fn truncate_utf16_scalars(value: &str, max_units: usize) -> String {
    let mut units = 0usize;
    value
        .chars()
        .take_while(|character| {
            let next = units + character.len_utf16();
            if next > max_units {
                false
            } else {
                units = next;
                true
            }
        })
        .collect()
}

