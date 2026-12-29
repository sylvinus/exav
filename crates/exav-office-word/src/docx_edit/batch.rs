// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! Version-checked, all-or-nothing host edit batches.
//!
//! A batch resolves every step against one captured state, returns policy failures as data,
//! executes the resulting plan on a private fork that allocates identities as this replica would,
//! rehearses the fork's update against an untouched copy of the base, and adopts it as one
//! transaction.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use exav_office_base::shim::yrs::updates::decoder::Decode;
use exav_office_base::shim::yrs::{Any, Map, Out, ReadTxn, StateVector, Text, Transact, TransactionMut, Update};

use crate::docx_edit::content_controls::{ContentControlSelector, ControlRecord, ControlValue, Site, ValueUnavailable, content_items, item_stamped};
use crate::docx_edit::ops::text::{validate_text};
use crate::docx_edit::ops::utf16_len;
use crate::docx_edit::read_types::Anchor;
use crate::docx_edit::seed::{SourceMetadata, is_closed_pageref};
use crate::docx_edit::target::{EditTextView, ParagraphTarget, ParagraphView, SearchScope, StoryView, TextRange, TextTarget};
use crate::docx_edit::{EditCtx, EditError, EditResult, EditingDoc, FormatPolicy, Position, StoryRange, UndoSession, deterministic, story_ref};

/// Transaction origin of batches that stay out of local undo history.
pub(crate) const HOST_ORIGIN: &str = "host";

/// An opaque, session-scoped optimistic-concurrency token. Compare for equality only.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(transparent)]
pub struct DocumentVersion(String);

impl DocumentVersion {
}

impl From<String> for DocumentVersion {
    fn from(token: String) -> Self {
        Self(token)
    }
}

impl From<&str> for DocumentVersion {
    fn from(token: &str) -> Self {
        Self(token.to_owned())
    }
}

impl fmt::Display for DocumentVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

pub(crate) fn version_token(nonce: u64, epoch: u64) -> DocumentVersion {
    DocumentVersion(format!("{nonce:016x}-{epoch}"))
}

static NONCE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn clock_entropy() -> u64 {
    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos() as u64)
            .unwrap_or_default()
    }
    #[cfg(all(target_family = "wasm", target_os = "unknown"))]
    {
        0
    }
}

pub(crate) fn splitmix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

pub(crate) fn mint_nonce(client_id: u64, entropy: u64) -> u64 {
    let sequence = NONCE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    mix_nonce(client_id, sequence, entropy, clock_entropy())
}

pub(crate) fn mix_nonce(client_id: u64, sequence: u64, entropy: u64, clock: u64) -> u64 {
    splitmix64(
        splitmix64(sequence ^ client_id.rotate_left(32)) ^ splitmix64(entropy) ^ splitmix64(clock),
    )
}

/// Which end of a target an insertion goes to.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum TargetEdge {
    Start,
    End,
}

/// One run of inserted text: the formatting plain text gets at the same place, with `marks`
/// written over it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TextRun {
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marks: Option<serde_json::Map<String, Value>>,
}

/// One new paragraph; without `style_id` it takes the anchor paragraph's style. It carries
/// exactly one of `text` and `runs`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ParagraphInput {
    #[serde(default)]
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runs: Option<Vec<TextRun>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub style_id: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "op", rename_all = "camelCase", rename_all_fields = "camelCase")]
#[non_exhaustive]
pub enum EditOperation {
    /// Carries exactly one of `text` and `runs`.
    InsertText {
        target: TextTarget,
        at: TargetEdge,
        #[serde(default)]
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        runs: Option<Vec<TextRun>>,
    },
    /// Carries exactly one of `text` and `runs`.
    ReplaceText {
        target: TextTarget,
        #[serde(default)]
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        runs: Option<Vec<TextRun>>,
    },
    DeleteText {
        target: TextTarget,
    },
    InsertParagraphs {
        target: ParagraphTarget,
        at: TargetEdge,
        paragraphs: Vec<ParagraphInput>,
    },
    /// Deletes the inclusive, contiguous span of complete paragraphs.
    DeleteParagraphs {
        story: String,
        first_para_id: String,
        last_para_id: String,
    },
    /// Applies a paragraph style defined in the document, with its paragraph and run effects.
    SetParagraphStyle {
        target: ParagraphTarget,
        style_id: String,
    },
    InsertPageBreakAfter {
        target: ParagraphTarget,
    },
    InsertSectionBreakAfter {
        target: ParagraphTarget,
        kind: String,
    },
    SetSectionProperties {
        section: String,
        properties: Value,
    },
    /// Replaces the content of a plain- or rich-text content control with plain text and clears
    /// its placeholder state. LF is a line break, or a paragraph break in a rich-text block
    /// control.
    SetContentControlText {
        target: ContentControlSelector,
        text: String,
    },
    /// Returns the `clear` marks to what the styles give, then writes the `set` marks, over a
    /// non-empty range of one paragraph.
    FormatText {
        target: TextTarget,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        set: Option<serde_json::Map<String, Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        clear: Option<Value>,
        #[serde(default)]
        on_unsupported: OnUnsupported,
    },
}

/// What a `formatText` step does with a paragraph whose rewrite would lose content.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum OnUnsupported {
    /// Refuse the step.
    #[default]
    Refuse,
    /// Leave the paragraph as it is and list it in the receipt.
    Skip,
}

/// Text steps and new paragraphs carry exactly one of `text` and an array of `runs`.
fn text_xor_runs(object: &serde_json::Map<String, Value>, what: &str) -> Result<(), String> {
    match (object.get("text"), object.get("runs")) {
        (Some(_), None) | (None, Some(Value::Array(_))) => Ok(()),
        _ => Err(format!(
            "{what} takes exactly one of \"text\" or an array of \"runs\""
        )),
    }
}

impl<'de> Deserialize<'de> for ParagraphInput {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        if let Some(object) = value.as_object() {
            text_xor_runs(object, "a paragraph").map_err(D::Error::custom)?;
        }
        wire::ParagraphInputDef::deserialize(value).map_err(D::Error::custom)
    }
}

impl<'de> Deserialize<'de> for EditOperation {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        if let Some(object) = value.as_object()
            && matches!(
                object.get("op").and_then(Value::as_str),
                Some("insertText" | "replaceText")
            )
        {
            text_xor_runs(object, "a text step").map_err(D::Error::custom)?;
        }
        wire::EditOperationDef::deserialize(value).map_err(D::Error::custom)
    }
}

/// The derived wire formats, private so that only the checked [`Deserialize`] impls reach them.
mod wire {
    use serde::Deserialize;
    use serde_json::Value;

    use super::{ContentControlSelector, EditOperation, OnUnsupported, ParagraphInput, ParagraphTarget, TargetEdge, TextRun, TextTarget};

    #[derive(Deserialize)]
    #[serde(
        remote = "ParagraphInput",
        rename_all = "camelCase",
        deny_unknown_fields
    )]
    pub(super) struct ParagraphInputDef {
        #[serde(default)]
        text: String,
        #[serde(default)]
        runs: Option<Vec<TextRun>>,
        #[serde(default)]
        style_id: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(
        remote = "EditOperation",
        tag = "op",
        rename_all = "camelCase",
        rename_all_fields = "camelCase",
        deny_unknown_fields
    )]
    pub(super) enum EditOperationDef {
        InsertText {
            target: TextTarget,
            at: TargetEdge,
            #[serde(default)]
            text: String,
            #[serde(default)]
            runs: Option<Vec<TextRun>>,
        },
        ReplaceText {
            target: TextTarget,
            #[serde(default)]
            text: String,
            #[serde(default)]
            runs: Option<Vec<TextRun>>,
        },
        DeleteText {
            target: TextTarget,
        },
        InsertParagraphs {
            target: ParagraphTarget,
            at: TargetEdge,
            paragraphs: Vec<ParagraphInput>,
        },
        DeleteParagraphs {
            story: String,
            first_para_id: String,
            last_para_id: String,
        },
        SetParagraphStyle {
            target: ParagraphTarget,
            style_id: String,
        },
        InsertPageBreakAfter {
            target: ParagraphTarget,
        },
        InsertSectionBreakAfter {
            target: ParagraphTarget,
            kind: String,
        },
        SetSectionProperties {
            section: String,
            properties: Value,
        },
        SetContentControlText {
            target: ContentControlSelector,
            text: String,
        },
        FormatText {
            target: TextTarget,
            #[serde(default)]
            set: Option<serde_json::Map<String, Value>>,
            #[serde(default)]
            clear: Option<Value>,
            #[serde(default)]
            on_unsupported: OnUnsupported,
        },
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum EditFailureCode {
    StaleVersion,
    MissingTarget,
    AmbiguousTarget,
    ContentMismatch,
    OverlappingSteps,
    LockedTarget,
    TrackedRevisionConflict,
    Unsupported,
    InvalidStep,
    LimitExceeded,
}

impl EditingDoc {
}

