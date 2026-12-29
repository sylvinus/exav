// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! Comparison of two DOCX packages into tracked changes. Only text in body paragraphs of
//! unchanged structure is compared; every other difference is a blocking diagnostic.

mod align;
mod format;
mod options;
mod package;
mod text;
mod verify;
mod xml;

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::json;
use exav_office_base::shim::yrs::{ReadTxn, Transact};

use self::format::{Formats};
use crate::docx_edit::save::session::{SessionSaveError};
use crate::docx_edit::structured::Severity;
use crate::docx_edit::structured::source::sha256;
use crate::docx_edit::target::{EditTextView, StoryView, TextAtom};
use crate::docx_edit::{EditError, EditResult, EditingDoc, UndoSession};
pub(crate) use crate::docx_edit::save::session::RevisionNumbers;
pub use options::{CompareLimits, UnsupportedPolicy};
pub(crate) use verify::ComparePostconditions;
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum CompareInput {
    Original,
    Revised,
    Output,
}

/// A place in one of the inputs or the output: a part, an element-child path in it, and a
/// paragraph-local UTF-16 range.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompareLocation {
    pub input: CompareInput,
    pub part: Option<String>,
    pub path: Option<Vec<u32>>,
    pub start: Option<u32>,
    pub end: Option<u32>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum CompareDiagnosticCode {
    InvalidOptions,
    InvalidDocx,
    ExistingRevisions,
    ParagraphInsertion,
    ParagraphDeletion,
    ParagraphMove,
    AmbiguousAlignment,
    TableChange,
    StructureChange,
    FieldChange,
    ObjectChange,
    ContentControlChange,
    FormattingChange,
    UnsupportedContent,
    UnsupportedFormatting,
    OutOfScopeChange,
    OpaquePartChange,
    ProvenanceUnavailable,
    AmbiguousIdentity,
    MetadataDifference,
    LimitExceeded,
    DiagnosticsTruncated,
    BatchRefused,
    SerializationFailed,
    RoundtripMismatch,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompareDiagnostic {
    pub code: CompareDiagnosticCode,
    pub severity: Severity,
    pub message: String,
    pub locations: Vec<CompareLocation>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ChangeKind {
    Insertion,
    Deletion,
    Replacement,
}

/// Paragraph-local UTF-16 range of an input's body paragraph.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompareTextSpan {
    pub part: String,
    pub part_sha256: String,
    pub path: Vec<u32>,
    pub start: u32,
    pub end: u32,
    pub text: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ComparedChange {
    pub id: String,
    pub kind: ChangeKind,
    pub original: CompareTextSpan,
    pub revised: CompareTextSpan,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SourceParagraphTarget {
    pub path: Vec<u32>,
    pub block: usize,
}

/// The main-document paragraphs a save may replace, each revision's serialized ids, and a fixed
/// seed and clock.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SaveManifest {
    pub part_sha256: String,
    pub paragraphs: Vec<SourceParagraphTarget>,
    pub revision_ids: BTreeMap<String, RevisionNumbers>,
    pub seed: String,
    pub now: String,
}

pub(crate) struct Diagnostics {
    pub(crate) items: Vec<CompareDiagnostic>,
    max: usize,
    policy: UnsupportedPolicy,
    blocked: bool,
}

impl Diagnostics {
}

/// Applied changes awaiting their saved bytes: what the save needs and the saved result must
/// satisfy.
pub(crate) struct CompareApplied {
    changes: Vec<ComparedChange>,
    diagnostics: Diagnostics,
    manifest: SaveManifest,
    postconditions: ComparePostconditions,
}

impl CompareApplied {
}

