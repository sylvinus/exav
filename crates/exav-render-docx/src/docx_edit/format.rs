// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Inline formatting operations.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;
use std::sync::Arc;

use serde_json::Value;
use exav_render_ooxml::shim::yrs::types::text::{Diff, YChange};
use exav_render_ooxml::shim::yrs::types::{Attrs, Delta};
use exav_render_ooxml::shim::yrs::{Any, In, Map, MapRef, Out, ReadTxn, Text, TextRef, TransactionMut};

use crate::docx_edit::op::{OpError, OpResult, Receipt};
use crate::docx_edit::{DEL, EditCtx, EditingDoc, INS, KIND_KEY, StoryRange, map_string, out_len, story_ref};

/// The hyperlink text attribute; retained by [`EditingDoc::clear_formatting`].
pub const HYPERLINK: &str = "hyperlink";

/// Attributes protected from formatting sweeps.
pub(crate) const RPR_CHANGE: &str = "rPrChange";

/// The `w:dir` and `w:bdo` elements around a run, outermost first, as the parsed run holds them.
pub(crate) const DIRECTION_SCOPES: &str = "directionScopes";

pub(crate) const PROTECTED_ATTRS: [&str; 5] = [INS, DEL, HYPERLINK, RPR_CHANGE, DIRECTION_SCOPES];

const STRUCTURAL_ATTRS: [&str; 1] = ["fieldResult"];

pub(crate) fn merge_language(previous: Option<&Any>, patch: &Any) -> Any {
    let mut slots = match previous {
        Some(Any::Map(slots)) => slots.as_ref().clone(),
        _ => HashMap::new(),
    };
    if let Some(value) = slots.remove("val") {
        slots.entry("latin".to_owned()).or_insert(value);
    }
    if let Any::Map(patch) = patch {
        for (key, value) in patch.iter() {
            slots.insert(
                if key == "val" {
                    "latin".to_owned()
                } else {
                    key.clone()
                },
                value.clone(),
            );
        }
    }
    Any::Map(Arc::new(slots))
}

/// Cursor formatting text typed at the cursor takes, as Word keeps it after Ctrl+B with nothing
/// selected: what [`EditingDoc::format_range`] of the typed text with a delta would set, written
/// as the text goes in so typing stays one edit.
#[derive(Clone, Debug)]
pub(crate) struct CaretMarks {
    attrs: Attrs,
    merge_fonts: bool,
}

impl CaretMarks {
    /// The formatting patch and resulting attributes for typed text, if they change.
    pub(crate) fn over(
        &self,
        formatting: &[(String, Any)],
        text: &str,
    ) -> Option<(Attrs, Vec<(String, Any)>)> {
        let value = |name: &str| {
            formatting
                .iter()
                .find_map(|(key, value)| (key == name).then_some(value))
        };
        let fonts = self
            .attrs
            .get("fontFamily")
            .filter(|_| self.merge_fonts)
            .map(|patch| {
                merge_font_family(
                    value("fontFamily"),
                    patch,
                    self.attrs
                        .get("complexScript")
                        .or_else(|| value("complexScript")),
                    text,
                    (0, crate::docx_edit::ops::utf16_len(text)),
                )
            });
        let font_patch = |name: &str| {
            if name == "fontFamily" {
                fonts.as_ref()
            } else {
                None
            }
        };
        if self.attrs.iter().all(|(name, wanted)| {
            value(name).unwrap_or(&Any::Null) == font_patch(name).unwrap_or(wanted)
        }) {
            return None;
        }
        let written: Attrs = self
            .attrs
            .iter()
            .map(|(name, wanted)| {
                let wanted = match font_patch(name).unwrap_or(wanted) {
                    language @ Any::Map(_) if name.as_ref() == "language" => {
                        merge_language(value(name), language)
                    }
                    wanted => wanted.clone(),
                };
                (name.clone(), wanted)
            })
            .collect();
        let mut marked: Vec<(String, Any)> = formatting
            .iter()
            .filter(|(key, _)| !written.contains_key(key.as_str()))
            .cloned()
            .collect();
        marked.extend(
            written
                .iter()
                .filter(|(_, value)| **value != Any::Null)
                .map(|(name, value)| (name.to_string(), value.clone())),
        );
        Some((written, marked))
    }
}

#[cfg(any())]
thread_local! {
    /// Calls of [`EditingDoc::formatting_keeps_field_paragraph`], which reads the paragraph's
    /// source.
    pub(crate) static FIELD_PARAGRAPH_CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl EditingDoc {
}

pub(crate) fn merge_font_family(
    previous: Option<&Any>,
    patch: &Any,
    complex_script: Option<&Any>,
    text: &str,
    part: (u32, u32),
) -> Any {
    let Any::Map(patch) = patch else {
        return patch.clone();
    };
    let mut fonts = match previous {
        Some(Any::Map(fonts)) => fonts.as_ref().clone(),
        _ => HashMap::new(),
    };
    fonts.extend(
        patch
            .iter()
            .map(|(key, value)| (key.clone(), value.clone())),
    );
    fonts.remove("asciiTheme");
    fonts.remove("hAnsiTheme");

    let flags = run_font_slot_flags(complex_script, previous);
    let used = selected_font_slots(text, flags, part);
    for (slot, theme, active) in [
        ("eastAsia", "eastAsiaTheme", used.east_asia),
        ("cs", "csTheme", used.complex_script),
    ] {
        if let Some(family) = patch.get(slot).or(patch.get("ascii").filter(|_| active)) {
            fonts.insert(slot.to_owned(), family.clone());
            fonts.remove(theme);
        }
    }
    Any::Map(Arc::new(fonts))
}

pub(crate) fn run_font_slot_flags(
    complex_script: Option<&Any>,
    fonts: Option<&Any>,
) -> (bool, bool) {
    let complex_script = match complex_script {
        Some(Any::Map(value)) => value.get("enabled") != Some(&Any::Bool(false)),
        Some(value) => *value != Any::Null && *value != Any::Bool(false),
        None => false,
    };
    let hint = matches!(fonts, Some(Any::Map(fonts))
        if matches!(fonts.get("hint"), Some(Any::String(hint)) if hint.as_ref() == "eastAsia"));
    (complex_script, hint)
}

fn selected_font_slots(
    text: &str,
    (complex_script, hint): (bool, bool),
    (from, to): (u32, u32),
) -> exav_render_ooxml::ooxml_text::FontSlotUse {
    let mut used = exav_render_ooxml::ooxml_text::FontSlotUse::default();
    if !complex_script && text.is_ascii() {
        return used;
    }
    let mut offset = 0;
    for (character, slot) in exav_render_ooxml::ooxml_text::font_slot_characters(text, complex_script, hint) {
        if offset >= to {
            break;
        }
        offset += character.len_utf16() as u32;
        if offset > from {
            used.east_asia |= slot == 2;
            used.complex_script |= slot == 3;
            if complex_script || (used.east_asia && used.complex_script) {
                break;
            }
        }
    }
    used
}

/// Formatting policy for [`EditingDoc::insert_text`].
#[derive(Clone, Debug, Default, PartialEq)]
pub enum FormatPolicy {
    /// Match typing: copy the formatting attributes of the character before the insertion point
    /// (or after it at a paragraph start). Tracked-change stamps are never inherited; a hyperlink
    /// is inherited only when the insertion point is strictly inside it.
    #[default]
    Inherit,
    /// Insert with exactly these formatting attributes.
    Explicit(BTreeMap<String, Any>),
    /// Insert with no formatting attributes.
    Plain,
}

/// Why formatting through a table or a block content control kept one of their paragraphs as it
/// was: saving the paragraph rewritten would drop content its source holds.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum KeptReason {
    /// Alternate content, such as a text box or drawing with its fallback.
    AlternateContent,
    /// A page or column break.
    Break,
    /// A content control inside the paragraph.
    ContentControl,
    /// A field nested in another field's result, or field characters inside a hyperlink.
    Field,
    /// A bookmark or permission anchor inside a hyperlink.
    HyperlinkMarker,
    /// Source XML that could not be read.
    Unreadable,
}

impl KeptReason {
}

/// The paragraphs a formatting edit kept unchanged, counted by reason.
pub type KeptUnchanged = BTreeMap<KeptReason, u32>;

struct Keeper<'d> {
    doc: &'d EditingDoc,
    sources: Option<Option<crate::docx_edit::identity::SourceParagraphs>>,
    kept: KeptUnchanged,
}

impl<'d> Keeper<'d> {
    fn new(doc: &'d EditingDoc) -> Self {
        Self {
            doc,
            sources: None,
            kept: KeptUnchanged::new(),
        }
    }

}

impl EditingDoc {
}

pub(crate) fn previous_run_properties(attrs: &BTreeMap<String, Any>, change: &Any) -> Attrs {
    let mut patch: Attrs = attrs
        .keys()
        .filter(|key| {
            !PROTECTED_ATTRS.contains(&key.as_str()) && !STRUCTURAL_ATTRS.contains(&key.as_str())
        })
        .map(|key| (Arc::from(key.as_str()), Any::Null))
        .collect();
    if let Any::Map(change) = change {
        let previous = match change.get("previousAttributes") {
            Some(Any::Map(previous)) => previous
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
            _ => change
                .get("previousFormatting")
                .map(crate::docx_edit::seed::mark_run_attrs)
                .unwrap_or_default(),
        };
        for (key, value) in previous {
            if !PROTECTED_ATTRS.contains(&key.as_str()) && !STRUCTURAL_ATTRS.contains(&key.as_str())
            {
                patch.insert(Arc::from(key), value);
            }
        }
    }
    patch
}

