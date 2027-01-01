// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Minimal patches for changed source paragraphs: an edit script in the seeded paragraph's
//! inline-unit coordinates, applied to the paragraph's source XML so that everything the edit
//! did not touch keeps its source bytes.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub type Attrs = BTreeMap<String, Value>;

/// A changed source paragraph's edit script. Offsets are half-open UTF-16 offsets into the
/// seeded paragraph's inline units, excluding its pilcrow; every atom occupies one unit.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ParagraphPatchV1 {
    pub ordinal: u32,
    pub session_key: String,
    pub seed: SeedV1,
    pub text_edits: Vec<TextEditV1>,
    pub run_edits: Vec<RunEditV1>,
    pub para_deltas: Vec<AttrDeltaV1>,
    pub para_inherit: Attrs,
    #[serde(default)]
    pub mark_inherit: Attrs,
    pub result_sha256: String,
    #[serde(default, skip_serializing_if = "InheritanceStateV1::is_current")]
    pub inheritance: InheritanceStateV1,
}

/// Whether the inherited values a patch carries are known to match the styles the paragraph
/// takes now. Where they are not, a changed run property keeps its explicit value instead of
/// being removed in favour of the inherited one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum InheritanceStateV1 {
    #[default]
    Current,
    Unknown,
}

impl InheritanceStateV1 {
    pub fn is_current(&self) -> bool {
        matches!(self, Self::Current)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SeedV1 {
    pub units: Vec<UnitV1>,
    pub properties: Attrs,
    pub unit_sha256: String,
    #[serde(default)]
    pub inherit: InheritanceV1,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InheritanceV1 {
    pub paragraph: Attrs,
    pub runs: Vec<Attrs>,
    pub paragraph_mark: Attrs,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum UnitV1 {
    Text {
        text: String,
        attrs: Attrs,
    },
    Atom {
        atom_kind: String,
        payload: Attrs,
        attrs: Attrs,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TextEditV1 {
    pub from: u32,
    pub to: u32,
    pub insert: Vec<InsertedTextV1>,
    pub donor: DonorV1,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InsertedTextV1 {
    pub text: String,
    pub attrs: Attrs,
    pub inherit: Attrs,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum DonorV1 {
    At { at: u32 },
    Pilcrow,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunEditV1 {
    pub from: u32,
    pub to: u32,
    pub deltas: Vec<AttrDeltaV1>,
    pub target: Attrs,
    pub inherit: Attrs,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AttrDeltaV1 {
    pub path: Vec<String>,
    pub before: SlotV1,
    pub after: SlotV1,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "camelCase", deny_unknown_fields)]
pub enum SlotV1 {
    Missing,
    Present { value: Value },
}

/// A changed source paragraph the producer could not express as a patch.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LegacyParagraphV1 {
    pub ordinal: u32,
    pub code: PatchErrorCode,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PatchErrorCode {
    MissingSource,
    SourceDigestMismatch,
    InvalidPlan,
    SeedMismatch,
    AmbiguousAlignment,
    AmbiguousDonor,
    InvalidBoundary,
    UnsupportedKey,
    UnsupportedStructure,
    PropertyConflict,
    PatchConflict,
    ResultMismatch,
}

impl PatchErrorCode {
}

pub fn canonical_json_v1(value: &Value) -> String {
    fn sorted(value: &Value) -> Value {
        match value {
            Value::Object(object) => {
                let entries: BTreeMap<_, _> = object
                    .iter()
                    .map(|(key, value)| (key.clone(), sorted(value)))
                    .collect();
                Value::Object(entries.into_iter().collect())
            }
            Value::Array(values) => Value::Array(values.iter().map(sorted).collect()),
            _ => value.clone(),
        }
    }
    serde_json::to_string(&sorted(value)).expect("JSON values are finite")
}

