// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! Aggregated read-state queries for host UI surfaces.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use exav_office_base::shim::yrs::{Any, Map, Out, ReadTxn, TextRef, Transact};

use crate::docx_edit::format::run_font_slot_flags;
use crate::docx_edit::op::{OpError, OpResult};
use crate::docx_edit::ops::{ChunkKind, capture_pilcrow};
use crate::docx_edit::{ChangeInfo, EditingDoc, KIND_KEY, ParagraphId, StoryId, StoryRange, map_string, story_ref};

#[cfg(any())]
thread_local! {
    /// Stories [`EditingDoc::list_revisions`] read rather than reused.
    static REVISION_LISTS_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The revisions [`EditingDoc::list_revisions`] last listed, which later calls
/// keep for every story not stamped since.
#[derive(Default)]
pub(crate) struct RevisionLists {
    /// The story revision of the last listing; `None` until a listing completes.
    read_at: Option<u64>,
    /// Each live story's revisions as of `read_at`, for the stories that list any.
    listed: BTreeMap<String, Arc<[RevisionInfo]>>,
}

impl RevisionLists {
}

/// One tracked-change revision entry from [`EditingDoc::list_revisions`].
///
/// Entries mirror [`EditingDoc::list_changes`] (adjacent same-revision runs
/// coalesced, ordered by position within each story); a revision whose runs
/// are non-adjacent yields one entry per run.
#[derive(Clone, Debug, PartialEq)]
pub struct RevisionInfo {
    pub story: StoryId,
    pub change: ChangeInfo,
    /// The raw text under the change's range (deleted text included), capped
    /// at `PREVIEW_MAX_CHARS` characters. Empty for paragraph-mark revisions.
    pub preview: String,
}

impl EditingDoc {
}

