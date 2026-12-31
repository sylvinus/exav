// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use exav_render_ooxml::shim::yrs::types::text::YChange;
use exav_render_ooxml::shim::yrs::{Any, Map, MapRef, Out, ReadTxn, Text};

use crate::docx_edit::batch::DocumentVersion;
use crate::docx_edit::list_definitions::{LIST_DEF, ListKind, effective_list_state};
use crate::docx_edit::list_marker::{ListState, Unrenderable, list_level_formats, numbering_level};
use crate::docx_edit::seed::SourceMetadata;
use crate::docx_edit::target::{EditTextView, Mark, ParagraphList};
use crate::docx_edit::{EditingDoc, KIND_KEY, map_string, story_text};

/// What a bullet level with the text `marker` in the face `font` shows, as parsing shows it.
pub(crate) fn shown_bullet(marker: &str, font: Option<&str>) -> String {
    let mut characters = marker.trim_ascii().chars();
    if let Some(face) = font.and_then(exav_render_ooxml::ooxml_text::SymbolFont::named)
        && let (Some(character), None) = (characters.next(), characters.next())
        && let Some(shape) = face.shape(character)
    {
        return shape.to_string();
    }
    crate::docx_parse::convert_bullet_to_unicode(marker)
}

#[derive(Clone, Default)]
pub(crate) struct ParagraphFacts {
    pub outline_level: Option<u8>,
    pub list: Option<ParagraphList>,
}

pub(crate) type RootFacts = HashMap<(String, String), ParagraphFacts>;

#[derive(Default)]
pub(crate) struct FactsCache {
    version: Option<DocumentVersion>,
    roots: HashMap<(String, EditTextView), Arc<RootFacts>>,
}

impl EditingDoc {
}

