// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! List definitions the editor creates, beside the numbering definitions of the source package.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use exav_render_ooxml::shim::yrs::{Any, Map, MapRef, Out, ReadTxn, TextRef, Transact};

use crate::docx_edit::bridge::{any_bool, map_number};
use crate::docx_edit::list_marker::{LEVELS, ListState, numbering_level};
use crate::docx_edit::seed::SourceMetadata;
use crate::docx_edit::{EditCtx, EditError, EditResult, EditingDoc};

/// The shared root holding the list definitions the editor creates, by session id.
pub const LIST_DEFINITIONS: &str = "listDefinitions";

/// The paragraph attribute naming the created definition a paragraph is on, as
/// `{"key": <string>, "numId": <number>}`; honoured while `numPr.numId` still equals `numId`.
pub const LIST_DEF: &str = "listDef";

/// Paragraph attribute set on a paragraph put on its list in the editor: layout takes its indents
/// from the list level. Seeding never writes it and it is not saved.
pub(crate) const LIST_LEVEL_INDENTS: &str = "listLevelIndents";

/// The bullets of Word's default bullet list, in Symbol, Courier New and Wingdings, repeating.
const BULLET_TEXTS: [&str; 3] = ["\u{f0b7}", "o", "\u{f0a7}"];

/// The number formats of Word's default numbered list, repeating.
const NUMBER_FORMATS: [&str; 3] = ["decimal", "lowerLetter", "lowerRoman"];

/// The kind of list the editor creates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ListKind {
    Bullet,
    Numbered,
}

impl ListKind {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "bullet" => Some(Self::Bullet),
            "numbered" => Some(Self::Numbered),
            _ => None,
        }
    }

    /// The `w:numFmt` of `level` in a list of this kind the editor creates.
    pub fn level_format(self, level: usize) -> &'static str {
        match self {
            Self::Bullet => "bullet",
            Self::Numbered => NUMBER_FORMATS[level % NUMBER_FORMATS.len()],
        }
    }

    /// The `w:lvlText` of `level` in a list of this kind the editor creates.
    fn level_text(self, level: usize) -> String {
        match self {
            Self::Bullet => BULLET_TEXTS[level % BULLET_TEXTS.len()].to_owned(),
            Self::Numbered => format!("%{}.", level + 1),
        }
    }

}

/// A list definition the editor created.
#[derive(Clone, Debug, PartialEq)]
pub struct CreatedListDefinition {
    pub key: String,
    pub kind: ListKind,
    /// The `w:lvlText` of levels 0 to 8.
    pub level_texts: Vec<String>,
}

impl CreatedListDefinition {
    /// The `w:numFmt` of each level.
    pub fn level_formats(&self) -> Vec<String> {
        (0..self.level_texts.len())
            .map(|level| self.kind.level_format(level).to_owned())
            .collect()
    }
}

/// The list a paragraph is on.
#[derive(Clone, Debug, PartialEq)]
pub enum ListIdentity {
    /// A list of the source package, by its `w:numId`.
    Source { num_id: f64, level: f64 },
    /// A list the editor created, by its key in [`LIST_DEFINITIONS`].
    Created { key: String, level: f64 },
}

impl ListIdentity {
    /// The level the paragraph is at, as written.
    pub fn level(&self) -> f64 {
        match self {
            Self::Source { level, .. } | Self::Created { level, .. } => *level,
        }
    }
}

/// The key of the created definition `values` names in [`LIST_DEF`], while its `numPr` still
/// carries the numId recorded beside the key.
fn created_key(values: &BTreeMap<String, Any>) -> Option<&str> {
    let Some(Any::Map(num_pr)) = values.get("numPr") else {
        return None;
    };
    let Some(Any::Map(reference)) = values.get(LIST_DEF) else {
        return None;
    };
    let Some(Any::String(key)) = reference.get("key") else {
        return None;
    };
    let recorded = map_number(reference, "numId")?;
    (map_number(num_pr, "numId") == Some(recorded)).then_some(key.as_ref())
}

/// The numbering instance and level the `numPr` of `values` names, `(numId, ilvl)`, whatever list
/// the paragraph is on; `None` when it names none.
pub(crate) fn numbered_level(values: &BTreeMap<String, Any>) -> Option<(f64, f64)> {
    let Some(Any::Map(num_pr)) = values.get("numPr") else {
        return None;
    };
    let num_id = map_number(num_pr, "numId").filter(|id| *id != 0.0)?;
    Some((num_id, map_number(num_pr, "ilvl").unwrap_or(0.0)))
}

/// The list a paragraph with the attributes `values` is on, or `None` when it is on no list.
pub fn resolve_list_identity(values: &BTreeMap<String, Any>) -> Option<ListIdentity> {
    let (num_id, level) = numbered_level(values)?;
    Some(match created_key(values) {
        Some(key) => ListIdentity::Created {
            key: key.to_owned(),
            level,
        },
        None => ListIdentity::Source { num_id, level },
    })
}

/// The `numPr` of `values` as written, `(numId, ilvl)`, which layout reads.
pub(crate) fn written_numbering(
    values: &BTreeMap<String, Any>,
) -> Option<(Option<f64>, Option<f64>)> {
    let Some(Any::Map(num_pr)) = values.get("numPr") else {
        return None;
    };
    Some((map_number(num_pr, "numId"), map_number(num_pr, "ilvl")))
}

/// The list state over the effective definitions: the numbering of the source package and the
/// definitions the editor created, as `txn` reads them.
pub(crate) fn effective_list_state<T: ReadTxn>(
    source: Option<&SourceMetadata>,
    txn: &T,
) -> ListState {
    let numbering = source.map(|source| source.numbering());
    ListState::new(numbering).with_created(created_definitions(txn))
}

fn created_definitions<T: ReadTxn>(txn: &T) -> BTreeMap<String, CreatedListDefinition> {
    let Some(root) = txn.get_map(LIST_DEFINITIONS) else {
        return BTreeMap::new();
    };
    root.iter(txn)
        .filter_map(|(key, value)| {
            let Out::Any(Any::Map(entry)) = value else {
                return None;
            };
            let Some(Any::String(kind)) = entry.get("kind") else {
                return None;
            };
            let Some(Any::Array(texts)) = entry.get("levelTexts") else {
                return None;
            };
            let kind = ListKind::from_name(kind)?;
            let mut level_texts = texts
                .iter()
                .take(LEVELS)
                .map(|text| match text {
                    Any::String(text) => Some(xml_text(text)),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()?;
            for level in level_texts.len()..LEVELS {
                level_texts.push(kind.level_text(level));
            }
            let definition = CreatedListDefinition {
                key: key.to_owned(),
                kind,
                level_texts,
            };
            Some((key.to_owned(), definition))
        })
        .collect()
}

/// `text` without the characters XML 1.0 does not allow.
fn xml_text(text: &str) -> String {
    text.chars()
        .filter(|&character| {
            matches!(character, '\t' | '\n' | '\r' | ' '..='\u{d7ff}' | '\u{e000}'..='\u{fffd}')
                || character >= '\u{10000}'
        })
        .collect()
}

impl EditingDoc {
}
