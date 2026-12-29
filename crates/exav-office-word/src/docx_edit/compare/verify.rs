// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! Verification of a saved comparison against both inputs.

use std::collections::{BTreeMap, HashMap};
use std::ops::Range;

use exav_office_base::shim::yrs::{Any, Transact};

use super::format::{Formats};
use super::options::CompareLimits;
use super::text::{Hunk};
use super::{CompareDiagnostic, CompareDiagnosticCode, CompareInput, RevisionNumbers, package};
use crate::docx_edit::ops::{Chunk, ChunkKind, capture_pilcrow};
use crate::docx_edit::structured::Severity;
use crate::docx_edit::target::{EditTextView, ParagraphView, StoryView, TextAtom};
use crate::docx_edit::{DEL, EditingDoc, INS, story_ref};

/// A body paragraph a comparison changed, and what reading it back must show.
#[derive(Clone, Debug)]
pub(crate) struct ChangedParagraph {
    pub session: usize,
    pub block: usize,
    pub path: Vec<u32>,
    pub revised_text: String,
    pub revised_atoms: Vec<TextAtom>,
    /// The revised formatting of each UTF-16 unit, in comparable form.
    pub revised_attrs: Vec<String>,
    /// Effective run formatting from source XML: the original and the revised paragraph's.
    pub original_formats: Formats,
    pub revised_formats: Formats,
    /// The paragraph's changes, as positions in the change list.
    pub changes: Range<usize>,
    pub hunks: Vec<Hunk>,
}

/// What a saved comparison must satisfy.
pub(crate) struct ComparePostconditions {
    pub original: Vec<u8>,
    pub document_part: String,
    pub author: String,
    pub date: String,
    pub paragraphs: Vec<ChangedParagraph>,
    /// The serialized revision ids of each change, in change order.
    pub change_ids: Vec<RevisionNumbers>,
}

