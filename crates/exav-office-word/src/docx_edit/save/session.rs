// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use std::cmp::Ordering::{Equal, Greater, Less};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use crate::docx_parse::document::{DocumentBody, Section};
use crate::docx_parse::inline::{InlineNode, Run, RunContent, RunType};
use crate::docx_parse::paragraph::{Paragraph, ParagraphContent};
use crate::docx_parse::paragraph_identity::{ParagraphOccurrence, paragraph_occurrences};
use crate::docx_parse::paragraph_patch::UnitV1;
use crate::docx_parse::s9::{S9DocumentBodyWire, S9PackageWire, S9SectionWire};
use crate::docx_parse::serializer::paragraph_ids::{S13TouchedPart, S13WholePart};
use crate::docx_parse::serializer::s13::{element_span};
use crate::docx_parse::serializer::{S13ParagraphId, S13ParagraphIds, S13PatchedPart, S13SpliceAnchor, S13SplicedPart};
use crate::docx_parse::xml::{ParseBudget, ParseLimits, XmlDocument, XmlElement, XmlNode, parse_xml};
use crate::docx_parse::{BlockContent, S9DocumentWire, story_block_elements};
use exav_office_base::ooxml_opc::RetainedPackage;
use serde::{Deserialize, Serialize};
use exav_office_base::shim::sha2::{Digest, Sha256};
use exav_office_base::shim::yrs::{Map, ReadTxn, Transact};

use super::revision_ids::{RevisionIdsError, SaveRevisionIds};
use super::sections::json_equal;
use crate::docx_edit::identity::{ParagraphIdentities, ParagraphOrigin, ParagraphRef, ParagraphSavePlan, SourceIndex, SpliceAnchor, SplicedPart};
use crate::docx_edit::projection::{ProjectionError, ProjectionFamily, ProjectionInput, ProjectionRevisionIds};
use crate::docx_edit::{EditingDoc, SegmentContent};

/// The Word ids of one session revision's deletion and insertion.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RevisionNumbers {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub insertion: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deletion: Option<u32>,
}

/// Why a session cannot be saved natively.
#[derive(Debug)]
#[non_exhaustive]
pub enum SessionSaveError {
    /// The session was not opened from DOCX bytes.
    NoSource,
    /// The session holds an edit the native save does not write yet.
    Unsupported(Unsupported),
    Projection(ProjectionError),
    RevisionIds(RevisionIdsError),
    Write(String),
}

/// An edit [`EditingDoc::save_docx`] refuses rather than regenerate markup for.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unsupported {
    /// An edit to a part other than the main document body, such as a header, note or comment.
    Part {
        part: String,
    },
    /// A body part the save would have to write whole rather than splice.
    WholePart {
        part: String,
    },
    /// An edit inside a table cell, text box or content control.
    NestedParagraph,
    /// An edited body paragraph holds content the native projection does not lower yet.
    Paragraph {
        family: ProjectionFamily,
        kind: String,
        paragraph: usize,
    },
    /// The body holds markers the native projection does not lower yet, such as move ranges.
    Story {
        family: ProjectionFamily,
        kind: String,
    },
    Comments,
    /// Metadata edits outside the stories or a stamp without a core properties part.
    PackageMetadata,
    Sections,
    CreatedLists,
    StyleLanguages,
}

impl fmt::Display for Unsupported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Part { part } => write!(f, "an edit to {part}"),
            Self::WholePart { part } => write!(f, "a whole write of {part}"),
            Self::NestedParagraph => f.write_str("an edit inside a table cell or content control"),
            Self::Paragraph {
                family,
                kind,
                paragraph,
            } => write!(
                f,
                "body paragraph {paragraph} holding unprojected {family:?}/{kind}"
            ),
            Self::Story { family, kind } => write!(f, "body holding unprojected {family:?}/{kind}"),
            Self::Comments => f.write_str("comments"),
            Self::PackageMetadata => f.write_str("package metadata edits"),
            Self::Sections => f.write_str("a section edit"),
            Self::CreatedLists => f.write_str("a created list definition"),
            Self::StyleLanguages => f.write_str("a style language edit"),
        }
    }
}

impl fmt::Display for SessionSaveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSource => f.write_str("the session was not opened from DOCX bytes"),
            Self::Unsupported(what) => write!(f, "the native session save does not write {what}"),
            Self::Projection(error) => write!(f, "{error}"),
            Self::RevisionIds(error) => write!(f, "{error}"),
            Self::Write(error) => f.write_str(error),
        }
    }
}

impl std::error::Error for SessionSaveError {}

impl From<Unsupported> for SessionSaveError {
    fn from(what: Unsupported) -> Self {
        Self::Unsupported(what)
    }
}

impl From<ProjectionError> for SessionSaveError {
    fn from(error: ProjectionError) -> Self {
        Self::Projection(error)
    }
}

impl From<ParagraphSavePlan> for S13ParagraphIds {
    fn from(plan: ParagraphSavePlan) -> Self {
        let spliced = |part: SplicedPart| S13SplicedPart {
            part: part.part,
            sha256: part.sha256,
            paragraphs: part
                .paragraphs
                .into_iter()
                .map(|(ordinal, _)| ordinal)
                .collect(),
            changed: part.changed,
            inserted: part
                .inserted
                .into_iter()
                .map(|anchor| match anchor {
                    SpliceAnchor::Before(ordinal) => S13SpliceAnchor::Before(ordinal),
                    SpliceAnchor::After(ordinal) => S13SpliceAnchor::After(ordinal),
                })
                .collect(),
            removed: part.removed,
            paragraph_patches: part.paragraph_patches,
            legacy_paragraphs: part.legacy_paragraphs,
            table_patches: part.table_patches,
            format_only: part.format_only,
        };
        Self {
            removed_comment_ids: Vec::new(),
            section_edits: None,
            assignments: plan
                .assignments
                .into_iter()
                .map(|(part, ordinal, para_id)| S13ParagraphId {
                    part,
                    ordinal,
                    para_id,
                })
                .collect(),
            patched_parts: plan
                .patched_parts
                .into_iter()
                .map(|(part, para_ids)| S13PatchedPart { part, para_ids })
                .collect(),
            spliced_parts: plan.spliced_parts.into_iter().map(spliced).collect(),
            whole_parts: plan
                .whole_parts
                .into_iter()
                .map(|part| S13WholePart {
                    part: part.part,
                    sha256: part.sha256,
                    changed: part.changed,
                })
                .collect(),
            touched_parts: plan
                .touched_parts
                .into_iter()
                .map(|(part, touched)| S13TouchedPart { part, touched })
                .collect(),
        }
    }
}

impl EditingDoc {
}

