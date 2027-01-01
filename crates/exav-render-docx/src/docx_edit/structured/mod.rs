// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Read-only structured export of DOCX content: ordered stories of typed blocks and inlines, each
//! carrying the location it was read from, plus diagnostics for everything the export omits or
//! cannot represent. [`markdown`] renders the same content as Markdown.
//!
//! One walker reads every source: a live session ([`EditingDoc::export_structured`]), DOCX bytes
//! ([`export_docx_structured`]) and a parsed package ([`export_package_structured`], which the
//! native facade uses for its current model). Bytes and packages seed a private session, so all
//! three read the same editing stream and retained package context.

mod markdown;
pub(crate) mod pages;
pub(crate) mod source;
mod walk;

use std::fmt;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};

use crate::docx_edit::EditingDoc;
use crate::docx_edit::batch::DocumentVersion;

pub use crate::docx_edit::read_types::{Anchor, ControlMetadata, StorySelection, UnlocatedReason};
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum StoryKind {
    Body,
    Header,
    Footer,
    Footnote,
    Endnote,
    Comment,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum BreakType {
    Line,
    Page,
    Column,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Revision {
    pub kind: RevisionKind,
    pub id: Option<String>,
    pub author: Option<String>,
    pub date: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum RevisionKind {
    Insertion,
    Deletion,
    MoveFrom,
    MoveTo,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Diagnostic {
    pub code: DiagnosticCode,
    pub severity: Severity,
    pub anchor: Option<Anchor>,
    pub message: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiagnosticCode {
    UnsupportedContent,
    UnsupportedRevision,
    UnsupportedNumbering,
    UnresolvedStyle,
    UnresolvedReference,
    ProvenanceUnavailable,
    AmbiguousIdentity,
    ImageDataOmitted,
    FieldCachedResult,
    MissingFieldResult,
    FormattingOmitted,
    StoriesOmitted,
    RevisionContentExcluded,
    MergeContinuationContentOmitted,
    LegacyControlValue,
    ParseWarning,
    Truncated,
    MarkdownLossy,
}

/// Why an export was refused: options out of range (`InvalidOptions`) or above a hard maximum
/// (`LimitExceeded`), or a session with no document content to export (`Unsupported`).
/// Unsupported document content is diagnosed, never refused.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExportFailureCode {
    InvalidOptions,
    LimitExceeded,
    Unsupported,
    /// The document changed after the layout a paged export needs was computed.
    StaleDocument,
    /// The layout named or the fonts and options it was measured with changed.
    StaleLayout,
    /// No complete layout of the current document is retained.
    LayoutUnavailable,
    /// The revision view reflows differently from the markup the pages show.
    UnsupportedRevisionLayout,
    /// Note placement did not settle.
    LayoutNotConverged,
}

/// Why an export was refused, as data. `target` is the anchor the refusal concerns, if any.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportFailure {
    pub code: ExportFailureCode,
    pub target: Option<Box<Anchor>>,
    pub message: String,
}

impl fmt::Display for ExportFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = match self.code {
            ExportFailureCode::InvalidOptions => "invalid-options",
            ExportFailureCode::LimitExceeded => "limit-exceeded",
            ExportFailureCode::Unsupported => "unsupported",
            ExportFailureCode::StaleDocument => "stale-document",
            ExportFailureCode::StaleLayout => "stale-layout",
            ExportFailureCode::LayoutUnavailable => "layout-unavailable",
            ExportFailureCode::UnsupportedRevisionLayout => "unsupported-revision-layout",
            ExportFailureCode::LayoutNotConverged => "layout-not-converged",
        };
        write!(f, "{code}: {}", self.message)
    }
}

impl std::error::Error for ExportFailure {}

/// Why a bytes or package export produced nothing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExportError {
    /// The input is not a readable DOCX package.
    Parse(String),
    Refused(ExportFailure),
}

impl fmt::Display for ExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(message) => f.write_str(message),
            Self::Refused(failure) => failure.fmt(f),
        }
    }
}

impl std::error::Error for ExportError {}

impl ExportError {
}

impl From<ExportFailure> for ExportError {
    fn from(failure: ExportFailure) -> Self {
        Self::Refused(failure)
    }
}

pub(crate) fn limit_exceeded(message: impl Into<String>) -> ExportFailure {
    ExportFailure {
        code: ExportFailureCode::LimitExceeded,
        target: None,
        message: message.into(),
    }
}

impl EditingDoc {
}

