// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! The paragraph ID plan a save carries: IDs for source paragraphs outside
//! the edited stories, applied by occurrence to serialized parts, and parts
//! written as their source bytes with only paragraph IDs patched in place.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::docx_parse::paragraph_identity::{paragraph_id_attributes, paragraph_occurrences, parse_paragraph_id};
use crate::docx_parse::xml::ParseError;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct S13ParagraphIds {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_comment_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section_edits: Option<super::section_patch::SectionEdits>,
    /// IDs of source paragraphs by part and occurrence, applied to the parts
    /// this save serializes.
    #[serde(default)]
    pub assignments: Vec<S13ParagraphId>,
    /// Parts written as their source bytes with only paragraph IDs patched.
    #[serde(default)]
    pub patched_parts: Vec<S13PatchedPart>,
    /// Story parts written as their source bytes with only some paragraphs re-serialized.
    #[serde(default)]
    pub spliced_parts: Vec<S13SplicedPart>,
    /// Parts written from the model, whose changes are all run formatting: each is kept as its
    /// source instead when the written XML would drop structure.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub whole_parts: Vec<S13WholePart>,
    /// The paragraphs an edit changed or removed in parts with no splice plan: structure a whole
    /// write loses from them is the edit's, and only what it loses elsewhere is reported.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub touched_parts: Vec<S13TouchedPart>,
}

/// A part of [`S13ParagraphIds::touched_parts`], with the ordinals of those paragraphs.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct S13TouchedPart {
    pub part: String,
    pub touched: Vec<u32>,
}

/// A part of [`S13ParagraphIds::whole_parts`], with the ordinals of its changed paragraphs.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct S13WholePart {
    pub part: String,
    /// Lowercase hex SHA-256 of the source the plan was made from: the part is kept only as that.
    pub sha256: String,
    pub changed: Vec<u32>,
}

/// A story part whose model paragraphs each come from one source `w:p`, in source order, or are
/// new: it is written as its source XML with only the paragraphs that changed, or whose written
/// XML no longer agrees with their source on comments, revisions, notes or relationships,
/// replaced, the removed ones dropped and the new ones inserted.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct S13SplicedPart {
    pub part: String,
    /// Lowercase hex SHA-256 of the source part the ordinals address.
    pub sha256: String,
    /// The `sourceOrdinal` of every model paragraph written from the part.
    #[serde(default)]
    pub paragraphs: Vec<u32>,
    /// Of those, the ones whose content changed since the source was opened.
    #[serde(default)]
    pub changed: Vec<u32>,
    /// Where each model paragraph written without a `sourceOrdinal` goes, in writing order.
    #[serde(default)]
    pub inserted: Vec<S13SpliceAnchor>,
    /// The source paragraphs the model no longer holds.
    #[serde(default)]
    pub removed: Vec<u32>,
    /// Edit scripts for changed paragraphs, applied to their source XML instead of
    /// re-serializing them.
    #[serde(default)]
    pub paragraph_patches: Vec<crate::docx_parse::paragraph_patch::ParagraphPatchV1>,
    /// Changed paragraphs no patch can express, written as today.
    #[serde(default)]
    pub legacy_paragraphs: Vec<crate::docx_parse::paragraph_patch::LegacyParagraphV1>,
    #[serde(default)]
    pub table_patches: Vec<S13TablePatch>,
    /// The ordinals among `changed` whose text, embeds and paragraph properties are as in the
    /// source, only their run formatting changed. Such a paragraph is kept as its source bytes
    /// when its written XML would drop structure the source holds.
    #[serde(default)]
    pub format_only: Vec<u32>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct S13TablePatch {
    pub ordinal: u32,
    pub before: Value,
    pub after: Value,
}

/// Where a spliced part takes a paragraph its source lacks: right before or right after the
/// source paragraph with this ordinal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum S13SpliceAnchor {
    Before(u32),
    After(u32),
}

impl S13SpliceAnchor {
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct S13ParagraphId {
    pub part: String,
    pub ordinal: u32,
    pub para_id: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct S13PatchedPart {
    pub part: String,
    /// `[ordinal, paraId]` pairs.
    #[serde(default)]
    pub para_ids: Vec<(u32, String)>,
}

impl S13ParagraphIds {
}

