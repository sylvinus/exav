// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
#![allow(
    clippy::cloned_ref_to_slice_refs,
    clippy::collapsible_if,
    clippy::collapsible_match,
    clippy::doc_lazy_continuation,
    clippy::excessive_precision,
    clippy::field_reassign_with_default,
    clippy::if_same_then_else,
    clippy::inconsistent_digit_grouping,
    clippy::items_after_test_module,
    clippy::large_enum_variant,
    clippy::manual_contains,
    clippy::manual_is_multiple_of,
    clippy::manual_pattern_char_comparison,
    clippy::manual_repeat_n,
    clippy::manual_unwrap_or,
    clippy::map_clone,
    clippy::int_plus_one,
    clippy::needless_lifetimes,
    clippy::nonminimal_bool,
    clippy::unnecessary_mut_passed,
    clippy::useless_asref,
    clippy::obfuscated_if_else,
    clippy::too_many_arguments,
    clippy::trim_split_whitespace,
    clippy::type_complexity,
    clippy::unnecessary_filter_map,
    clippy::unnecessary_lazy_evaluations,
    clippy::unnecessary_sort_by
)]

//! The collaborative editing schema used by every DOCX editing slice.
//!
//! The load-bearing rule is that a Word story is one continuous [`yrs::TextRef`].
//!
//! OOXML maps to yrs as follows:
//!
//! - a story's ordered `w:p` stream -> one Y.Text stored under its ID in the `stories` Y.Map;
//! - each `w:p` boundary -> one countable Y.Text embed whose nested Y.Map carries `paraId`,
//!   `pStyle`, `alignment`, and paragraph-change values;
//! - adjacent `w:r` properties -> Y.Text formatting attributes (`bold`, `italic`, `fontFamily`,
//!   `fontSize`, `color`, plus opaque attributes);
//! - `w:ins` / `w:del` -> `ins` / `del` Y.Text formatting attributes. A suggested deletion is
//!   retained text with a `del` attribute, never a CRDT deletion;
//! - `w:commentRangeStart` / `w:commentRangeEnd` -> encoded [`StickyIndex`] pairs in the side
//!   `comments` Y.Map. Starts use [`Assoc::After`], ends use [`Assoc::Before`].
//!
//! Internal IDs are `{clientID}:{counter}`. Dense integer `w:id` values are an export concern and
//! must be minted only while serializing OOXML. A paragraph's Word `w14:paraId` is a separate
//! binding on its pilcrow, never derived from its internal ID; see [`ParagraphIdentity`].

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::HashSet;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::rc::{Rc, Weak};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use exav_office_base::shim::yrs::types::text::YChange;
use exav_office_base::shim::yrs::types::{Attrs, Delta, Event, PathSegment};
use exav_office_base::shim::yrs::updates::decoder::Decode;
use exav_office_base::shim::yrs::updates::encoder::Encode;
use exav_office_base::shim::yrs::{Any, Assoc, ClientID, DeepObservable, Doc, In, Map, MapPrelim, MapRef, OffsetKind, Options, Out, ReadTxn, StateVector, StickyIndex, Subscription, Text, TextPrelim, TextRef, Transact, TransactionAcqError, Update};

use crate::docx_edit::sticky_positions::{sticky_index, sticky_offset};

mod batch;
mod checkpoint;
mod comment_references;
pub mod compare;
pub mod content_controls;
mod control_source;
mod control_values;
mod ctx;
mod deterministic;
mod document_properties;
mod empty_cells;
mod fingerprint;
mod fmath;
mod format;
mod geometry;
mod header_footer;
mod heading;
mod identity;
mod inline_content;
mod json_tree;
pub mod layout_request;
mod list_definitions;
mod list_marker;
pub mod media;
mod paragraph_facts;
mod resident_font;
#[cfg_attr(not(any()), allow(dead_code))]
mod resident_geometry;
mod sort;
mod style_languages;
mod op;
mod ops;
mod paragraph_patch_plan;
mod part_metadata;
mod peer_bootstrap;
mod policy;
mod presence;
#[doc(hidden)]
pub mod projection;
mod provenance;
mod queries;
mod raw;
mod read_state;
pub mod read_types;
mod remote_cleanup;
mod repeating_controls;
#[doc(hidden)]
pub mod save;
mod script_fonts;
mod search;
mod section_margins;
mod sections;
mod session_ids;
mod shape_styles;
pub use sections::SectionInfo;
mod seed;
pub(crate) use seed::seed_preview_envelope;
#[doc(hidden)]
pub use seed::RunInheritance;
mod segment_json;
mod segments;
mod sticky_positions;
mod stories;
pub mod structured;
mod target;
mod unavailable_tables;
mod undo;
mod update_chunks;

pub mod canonical;
pub mod engine;
pub mod frame_delta;
pub mod session;

pub use batch::{DocumentVersion, EditFailureCode, EditOperation, OnUnsupported, ParagraphInput, TargetEdge, TextRun};
pub use canonical::{CanonicalItem};
pub use ctx::{EditCtx, EditOrigin, SuggestCtx};
pub use engine::{EngineSession};
pub use format::{FormatPolicy, HYPERLINK, KeptReason, KeptUnchanged};
pub use geometry::{GeometryParagraphOutline, GeometryPositionOutline, GeometryRead, GeometrySentinel, GeometryStoryOutline};
pub use identity::{ParagraphIdOrigin, ParagraphIdentities, ParagraphIdentity, ParagraphOrigin, ParagraphRef, ParagraphSavePlan, SourceParagraphRef, SourceStory, SourceStoryKind, SpliceAnchor, SplicedPart};
pub use list_definitions::{CreatedListDefinition, LIST_DEF, LIST_DEFINITIONS, ListIdentity, ListKind, resolve_list_identity};
pub use op::{Loc, LocRange, OpError, OpResult, Receipt, SplitReceipt};
pub use ops::paragraph::{ResolvedStyleProjection, STYLE_CONTROLLED_PARA_ATTRS};
pub use ops::table::{CellLoc, TableLocator};
pub use peer_bootstrap::{PeerMetadataError};
pub use queries::{ChangeInfo, ChangeKind, LayoutBridge};
pub use raw::RawOp;
pub use read_state::{RevisionInfo};
pub use seed::{OPAQUE_SEED_BUDGET_BYTES, StyleResolver, opaque_seed_budget_exceeded};
// Used by betteroffice-docx; not part of the stable API.
#[doc(hidden)]
pub use checkpoint::SessionCheckpoint;
#[doc(hidden)]
pub use seed::{seed_from_parsed_docx};
use segments::{ParagraphIndex, SegmentIndex, build_indexes};
pub use target::{AtomKind, DrawingProperties, EditTextView, ParagraphList, ParagraphTarget, SearchScope, TextAtom, TextPosition, TextRange, TextTarget};
pub use undo::UndoSession;

const STORIES: &str = "stories";
const REMOVED_STORIES: &str = "removed_stories";
const COMMENTS: &str = "comments";
/// Kept empty inline elements of the source, each by a sticky anchor into its story.
const RAW_INLINES: &str = "rawInlines";
const PILCROW_KIND: &str = "pilcrow";
const KIND_KEY: &str = "_kind";
const PARA_ID: &str = "paraId";
const INS: &str = "ins";
const DEL: &str = "del";
/// Paragraph-mark insertion revision (suggested split), stored on the pilcrow map.
const PPR_INS: &str = "pPrIns";
/// Paragraph-mark deletion revision (suggested merge/delete), stored on the pilcrow map.
const PPR_DEL: &str = "pPrDel";
/// Paragraph-property revision, stored as OOXML-compatible change records on the pilcrow map.
const PPR_CHANGE: &str = "pPrChange";
pub type EditResult<T> = Result<T, EditError>;
pub type StoryId = String;
pub type ParagraphId = String;
pub type CommentId = String;
pub type RevisionId = String;

/// Cooperative durable authorship metadata for one suggested operation.
///
/// `date` is supplied by the host so native, WASM, and agent peers share one clock policy. yrs
/// transaction origins remain a separate concern used for local-only undo and authority policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Author {
    pub name: String,
    pub date: String,
}

impl Author {
    pub fn new(name: impl Into<String>, date: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            date: date.into(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Position {
    pub story: StoryId,
    /// UTF-16 units, with every embed (including a pilcrow) counting as one unit.
    pub index: u32,
}

impl Position {
    pub fn new(story: impl Into<StoryId>, index: u32) -> Self {
        Self {
            story: story.into(),
            index,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoryRange {
    pub story: StoryId,
    pub start: u32,
    pub end: u32,
}

impl StoryRange {
}

#[derive(Clone, Debug, PartialEq)]
pub struct ParagraphProperties {
    pub para_id: ParagraphId,
    pub values: BTreeMap<String, Any>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum SegmentContent {
    Text(String),
    Pilcrow(ParagraphProperties),
    /// A non-pilcrow map embed. The public read surface exposes the discriminator
    /// and payload so save can reconstruct structural tables and inline atoms.
    OtherEmbed {
        kind: String,
        payload: BTreeMap<String, Any>,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct StorySegment {
    pub content: SegmentContent,
    pub attributes: BTreeMap<String, Any>,
}

/// `segments` split after each pilcrow into units.
fn split_segment_units(segments: Vec<StorySegment>) -> Vec<Vec<StorySegment>> {
    let mut units = Vec::new();
    let mut unit = Vec::new();
    for segment in segments {
        let closes = matches!(segment.content, SegmentContent::Pilcrow(_));
        unit.push(segment);
        if closes {
            units.push(std::mem::take(&mut unit));
        }
    }
    if !unit.is_empty() {
        units.push(unit);
    }
    units
}

#[derive(Clone, Debug, PartialEq)]
pub struct ParagraphSnapshot {
    pub para_id: ParagraphId,
    pub text: String,
    pub properties: BTreeMap<String, Any>,
}

/// A story's segments still to read.
pub(crate) enum StorySegmentCursor {
    Diffs(std::vec::IntoIter<PendingSegment>),
    Segments(std::vec::IntoIter<StorySegment>),
}

/// One owned diff entry of a [`StorySegmentCursor`].
pub(crate) struct PendingSegment {
    insert: PendingInsert,
    attributes: Option<Box<Attrs>>,
}

enum PendingInsert {
    Value(Any),
    Map(exav_office_base::shim::yrs::Hook<MapRef>),
}

impl PendingSegment {
    fn new(diff: exav_office_base::shim::yrs::types::text::Diff<YChange>) -> Self {
        let insert = match diff.insert {
            Out::Any(value) => PendingInsert::Value(value),
            Out::YMap(map) => PendingInsert::Map(exav_office_base::shim::yrs::SharedRef::hook(&map)),
            _ => PendingInsert::Value(Any::Null),
        };
        Self {
            insert,
            attributes: diff.attributes,
        }
    }

}

impl StorySegmentCursor {
    /// The story's next `limit` segments.
    pub(crate) fn next_chunk<T: ReadTxn>(
        &mut self,
        txn: &T,
        limit: usize,
    ) -> Option<Vec<StorySegment>> {
        match self {
            Self::Diffs(diffs) => diffs
                .by_ref()
                .take(limit)
                .map(|pending| {
                    exav_office_base::ooxml_opc::progress::tick();
                    let insert = match pending.insert {
                        PendingInsert::Value(value) => Out::Any(value),
                        PendingInsert::Map(hook) => Out::YMap(hook.get(txn)?),
                    };
                    Some(StorySegment {
                        content: segment_content(insert, txn),
                        attributes: ordered_attrs(pending.attributes.as_deref()),
                    })
                })
                .collect(),
            Self::Segments(segments) => Some(segments.by_ref().take(limit).collect()),
        }
    }

    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Diffs(diffs) => diffs.len(),
            Self::Segments(segments) => segments.len(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommentAnchor {
    pub story: StoryId,
    pub start: StickyIndex,
    pub end: StickyIndex,
}

/// A kept empty inline element of the source where its anchor now sits: `offset` in story units,
/// `ordinal` its order among the story's kept elements in the source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedRawMark {
    pub story: StoryId,
    pub offset: u32,
    pub ordinal: u32,
    pub xml: String,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum EditError {
    StoryExists(String),
    StoryNotFound(String),
    /// A table of a live story names this cell while its story is missing or removed. The cell
    /// reads as one empty paragraph and takes no writes.
    CellHasNoStory(String),
    CommentNotFound(String),
    ParagraphNotFound(String),
    InvalidRange {
        start: u32,
        end: u32,
    },
    OutOfBounds {
        index: u32,
        len: u32,
    },
    ExpectedPilcrow {
        story: String,
        index: u32,
    },
    CannotMergeFinalParagraph {
        story: String,
        index: u32,
    },
    InvalidComment(String),
    InvalidStateVector(String),
    InvalidUpdate(String),
    ReservedParagraphKey(String),
}

impl fmt::Display for EditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StoryExists(id) => write!(f, "story {id:?} already exists"),
            Self::StoryNotFound(id) => write!(f, "story {id:?} was not found"),
            Self::CellHasNoStory(id) => write!(f, "table cell {id:?} has no story"),
            Self::CommentNotFound(id) => write!(f, "comment {id:?} was not found"),
            Self::ParagraphNotFound(id) => write!(f, "paragraph {id:?} was not found"),
            Self::InvalidRange { start, end } => write!(f, "invalid range {start}..{end}"),
            Self::OutOfBounds { index, len } => {
                write!(f, "index {index} is outside the story length {len}")
            }
            Self::ExpectedPilcrow { story, index } => {
                write!(f, "expected a pilcrow embed at {story}:{index}")
            }
            Self::CannotMergeFinalParagraph { story, index } => {
                write!(f, "cannot merge the final paragraph at {story}:{index}")
            }
            Self::InvalidComment(message) => write!(f, "invalid comment: {message}"),
            Self::InvalidStateVector(message) => write!(f, "invalid yrs state vector: {message}"),
            Self::InvalidUpdate(message) => write!(f, "invalid yrs update: {message}"),
            Self::ReservedParagraphKey(key) => {
                write!(f, "paragraph property {key:?} is managed by the schema")
            }
        }
    }
}

impl std::error::Error for EditError {}

static DOC_INSTANCES: AtomicU64 = AtomicU64::new(1);

/// Per-story values built at one committed epoch. Older values are never served, so the
/// first value of a newer epoch drops them all at once.
struct EpochCache<T> {
    epoch: u64,
    entries: HashMap<Box<str>, Arc<T>>,
}

impl<T> Default for EpochCache<T> {
    fn default() -> Self {
        Self {
            epoch: 0,
            entries: HashMap::new(),
        }
    }
}

/// The revision each story last changed at. Every committed change to the
/// stories map stamps the stories it touched (content, embedded maps, the
/// story entry itself) with the next revision.
#[derive(Default)]
struct StoryRevisions {
    current: u64,
    structure: u64,
    geometry: u64,
    sections: u64,
    stamped: HashMap<Arc<str>, u64>,
    projection_roots: HashMap<String, u64>,
    live_projection_roots: HashMap<String, HashSet<Arc<str>>>,
    projection_membership: u64,
    /// The revision that last changed each story by more than inserting plain
    /// text: deleting, formatting, embedding, a tracked change or its entry.
    /// Text inserted without revision marks leaves the story's paragraphs,
    /// their properties and its tracked changes as they were.
    marked: HashMap<Arc<str>, u64>,
    replacement: Option<(String, StoryTextChange)>,
    /// Changes with every commit that changes `structure`, except a deletion its caller proved
    /// removed only text inside one paragraph ([`EditingDoc::keep_table_structure`]): the
    /// stories' tables, cells and embeds are then as they were. A value is never reused, so two
    /// equal values always mean the same table structure.
    table_structure: u64,
    /// The last value `table_structure` was given.
    tables_minted: u64,
    /// What the latest commit that changed `table_structure` did to the stories.
    table_commit: Option<TableCommit>,
}

/// Classification of the Yrs text event for an indexed replacement.
#[derive(Clone, Copy)]
struct StoryTextChange {
    inserted_or_removed: bool,
    removed_units: u32,
    plain_insertion: bool,
}

/// One commit's changes to the stories, as far as [`StoryRevisions::keep_table_structure`] needs
/// them. Several stamps of one commit (one per observed root) add up here.
struct TableCommit {
    /// The committed epoch the commit started from: commits run their observers before the epoch
    /// moves on.
    epoch: u64,
    /// `table_structure` before the commit.
    before: u64,
    /// The one story whose own text the commit deleted from, and how many units it deleted.
    deleted: Option<(Arc<str>, u32)>,
    /// The commit did more than delete from that story's text: it inserted an embed, changed a
    /// table key or a story entry, or deleted from another story or a nested type.
    structural: bool,
}

/// Inserts plain text into a story's own text and nothing else: no deletion,
/// formatting, embed or revision mark.
fn inserts_plain_text(txn: &exav_office_base::shim::yrs::TransactionMut, event: &exav_office_base::shim::yrs::types::Event) -> bool {
    let exav_office_base::shim::yrs::types::Event::Text(event) = event else {
        return false;
    };
    event.path().len() == 1
        && event.delta(txn).iter().all(|delta| match delta {
            Delta::Retain(_, None) => true,
            Delta::Inserted(Out::Any(Any::String(_)), attrs) => {
                attrs.as_ref().is_none_or(|attrs| {
                    !attrs
                        .keys()
                        .any(|key| matches!(key.as_ref(), INS | DEL | format::RPR_CHANGE))
                })
            }
            _ => false,
        })
}

impl StoryRevisions {
    fn stamp_projection_root(&mut self, story: &Arc<str>) {
        if let Some(root) = projection::projection_root(story) {
            self.projection_roots.insert(root.to_owned(), self.current);
        }
    }

    fn stamp(
        &mut self,
        txn: &exav_office_base::shim::yrs::TransactionMut,
        events: &exav_office_base::shim::yrs::types::Events,
        stories: bool,
        epoch: u64,
    ) {
        let replacement = if stories {
            self.replacement.take()
        } else {
            None
        };
        let text_change = |event: &exav_office_base::shim::yrs::types::Event| {
            let (story, change) = replacement.as_ref()?;
            let path = event.path();
            (matches!(event, Event::Text(_)) && path.len() == 1
                && matches!(path.front(), Some(PathSegment::Key(key)) if key.as_ref() == story.as_str()))
                .then_some(*change)
        };
        self.current += 1;
        if events.iter().any(|event| matches!(event, exav_office_base::shim::yrs::types::Event::Map(event)
            if event.keys(txn).keys().any(|key| matches!(key.as_ref(), "sectPr" | "_sectionProperties" | "sectionBreakType")))) {
            self.sections += 1;
        }
        if events.iter().any(|event| {
            if let Some(change) = text_change(event) {
                return change.inserted_or_removed;
            }
            match event {
                Event::Text(event) => event
                    .delta(txn)
                    .iter()
                    .any(|delta| !matches!(delta, Delta::Retain(_, _))),
                Event::Map(event) => {
                    event.path().is_empty()
                        || event.keys(txn).keys().any(|key| {
                            matches!(
                                key.as_ref(),
                                KIND_KEY
                                    | PARA_ID
                                    | "tblPr"
                                    | "grid"
                                    | "rows"
                                    | "cells"
                                    | "story"
                                    | "tcPr"
                                    | "rowspan"
                                    | "colspan"
                                    | "content"
                            )
                        })
                }
                _ => true,
            }
        }) {
            self.geometry += 1;
        }
        // Text deletions are told apart from the rest: a deleted embed (a paragraph mark, a
        // table) arrives as the same `Deleted` as deleted text.
        let mut structural = false;
        let mut deleted: Vec<(Option<Arc<str>>, u32)> = Vec::new();
        for event in events.iter() {
            match event {
                Event::Text(text) => {
                    let units = if let Some(change) = text_change(event) {
                        change.removed_units
                    } else {
                        let mut units = 0u32;
                        for delta in text.delta(txn) {
                            match delta {
                                Delta::Inserted(Out::Any(Any::String(_)), _)
                                | Delta::Retain(_, _) => {}
                                Delta::Deleted(len) => units = units.saturating_add(*len),
                                Delta::Inserted(_, _) => structural = true,
                            }
                        }
                        units
                    };
                    if units > 0 {
                        let path = text.path();
                        let story = match path.front() {
                            Some(PathSegment::Key(story)) if path.len() == 1 => {
                                Some(Arc::clone(story))
                            }
                            _ => None,
                        };
                        deleted.push((story, units));
                    }
                }
                Event::Map(event) => {
                    if event.path().is_empty()
                        || event.keys(txn).keys().any(|key| {
                            matches!(
                                key.as_ref(),
                                KIND_KEY | "tblPr" | "grid" | "rows" | "cells" | "story"
                            )
                        })
                    {
                        structural = true;
                    }
                }
                _ => structural = true,
            }
        }
        if structural || !deleted.is_empty() {
            self.structure += 1;
            self.note_table_change(epoch, structural, deleted);
        }
        for event in events.iter() {
            match event.path().front() {
                Some(exav_office_base::shim::yrs::types::PathSegment::Key(story)) => {
                    self.stamped.insert(Arc::clone(story), self.current);
                    self.stamp_projection_root(story);
                    if !text_change(event).map_or_else(
                        || inserts_plain_text(txn, event),
                        |change| change.plain_insertion,
                    ) {
                        self.marked.insert(Arc::clone(story), self.current);
                    }
                }
                Some(exav_office_base::shim::yrs::types::PathSegment::Index(_)) => {}
                None => {
                    if let exav_office_base::shim::yrs::types::Event::Map(entries) = event {
                        for story in entries.keys(txn).keys() {
                            self.stamped.insert(Arc::clone(story), self.current);
                            self.stamp_projection_root(story);
                            if let Some(root) = projection::projection_root(story) {
                                let live = txn.get_map(STORIES).is_some_and(|stories| {
                                    stories.contains_key(txn, story)
                                        && !story_is_removed(txn, story)
                                });
                                if live {
                                    let members = self
                                        .live_projection_roots
                                        .entry(root.to_owned())
                                        .or_default();
                                    if members.is_empty() {
                                        self.projection_membership += 1;
                                    }
                                    members.insert(Arc::clone(story));
                                } else if let Some(members) =
                                    self.live_projection_roots.get_mut(root)
                                {
                                    members.remove(story);
                                    if members.is_empty() {
                                        self.live_projection_roots.remove(root);
                                        self.projection_membership += 1;
                                    }
                                }
                            }
                            self.marked.insert(Arc::clone(story), self.current);
                        }
                    }
                }
            }
        }
    }
}

impl StoryRevisions {
    /// Gives `table_structure` a new value for a commit that changed `structure`.
    fn note_table_change(
        &mut self,
        epoch: u64,
        structural: bool,
        deleted: Vec<(Option<Arc<str>>, u32)>,
    ) {
        let before = self.table_structure;
        let commit = match &mut self.table_commit {
            Some(commit) if commit.epoch == epoch => commit,
            slot => slot.insert(TableCommit {
                epoch,
                before,
                deleted: None,
                structural: false,
            }),
        };
        commit.structural |= structural;
        for (story, units) in deleted {
            match (story, &mut commit.deleted) {
                (Some(story), None) => commit.deleted = Some((story, units)),
                (Some(story), Some((seen, total))) if *seen == story => {
                    *total = total.saturating_add(units);
                }
                _ => commit.structural = true,
            }
        }
        self.tables_minted += 1;
        self.table_structure = self.tables_minted;
    }

    /// Takes back the new `table_structure` of the commit from `epoch` when that commit only
    /// deleted `units` units from `story`'s own text, which its caller proved were text inside
    /// one paragraph. Returns whether it did.
    fn keep_table_structure(&mut self, epoch: u64, story: &str, units: u32) -> bool {
        let kept = self.table_commit.as_ref().is_some_and(|commit| {
            commit.epoch == epoch
                && !commit.structural
                && commit
                    .deleted
                    .as_ref()
                    .is_some_and(|(seen, total)| seen.as_ref() == story && *total == units)
        });
        if kept {
            self.table_structure = self.table_commit.take().unwrap().before;
        }
        kept
    }
}

impl<T> EpochCache<T> {
    fn advance(&mut self, before: u64, after: u64) {
        if self.epoch == before {
            self.epoch = after;
        }
    }

    fn get(&self, story_id: &str, epoch: u64) -> Option<Arc<T>> {
        if self.epoch != epoch {
            return None;
        }
        self.entries.get(story_id).cloned()
    }

    fn take(&mut self, story_id: &str, epoch: u64) -> Option<Arc<T>> {
        if self.epoch != epoch {
            return None;
        }
        self.entries.remove(story_id)
    }

    fn insert(&mut self, story_id: &str, epoch: u64, value: Arc<T>) {
        if epoch < self.epoch {
            return;
        }
        if epoch > self.epoch {
            self.entries.clear();
            self.epoch = epoch;
        }
        self.entries.insert(story_id.into(), value);
    }
}

struct SourceNoteSeparators {
    source: Arc<seed::SourceMetadata>,
    state: Result<Option<Arc<[u8]>>, String>,
}

struct TableMembership {
    epoch: u64,
    structure: u64,
    cells: std::collections::HashSet<String>,
}

type CommitHookFn = Box<dyn Fn(&exav_office_base::shim::yrs::TransactionMut)>;

#[derive(Default)]
struct CommitHooks {
    next_id: u64,
    hooks: Vec<(u64, CommitHookFn)>,
}

/// Unregisters its commit hook when dropped.
pub(crate) struct CommitHook {
    hooks: Weak<RefCell<CommitHooks>>,
    id: u64,
}

impl Drop for CommitHook {
    fn drop(&mut self) {
        if let Some(hooks) = self.hooks.upgrade() {
            hooks.borrow_mut().hooks.retain(|(id, _)| *id != self.id);
        }
    }
}

#[derive(Default)]
struct WorkCounts {
    whole_story_reads: AtomicU64,
    paragraph_reads: AtomicU64,
    story_index_builds: AtomicU64,
    provenance_captures: AtomicU64,
    provenance_story_scans: AtomicU64,
}

/// A single yrs replica of the DOCX editing model.
pub struct EditingDoc {
    doc: Doc,
    pub(crate) package_depth: Cell<usize>,
    client_id: u64,
    joined_seed_clients: OnceCell<BTreeSet<u64>>,
    ids: session_ids::SessionIds,
    checkpoint_ids: Mutex<std::collections::BTreeMap<u64, Arc<session_ids::SessionIds>>>,
    saved_revision_ids: Mutex<Option<(DocumentVersion, BTreeMap<u32, String>)>>,
    direct_batches: AtomicBool,
    direct_batches_applied: AtomicU64,
    host_edit_depth: Arc<AtomicU32>,
    /// Bumped once per committed update (local ops, remote merges, undo/redo); segment
    /// indexes and chunk snapshots older than the current value are rebuilt on next lookup.
    epoch: Arc<AtomicU64>,
    /// Process-unique identity of this replica object.
    instance: u64,
    /// Rotated whenever the replica's content or retained source is replaced.
    version_nonce: AtomicU64,
    /// The epoch at which the stories held exactly what seeding the retained source writes, or
    /// `u64::MAX` when they never did since that source was retained.
    seeded_epoch: AtomicU64,
    shape_styles: Mutex<shape_styles::ResolverCache>,
    metadata: Mutex<Option<Arc<seed::SourceMetadata>>>,
    segment_indexes: Mutex<EpochCache<SegmentIndex>>,
    paragraph_indexes: Mutex<EpochCache<ParagraphIndex>>,
    work_counts: WorkCounts,
    save_story_states: Arc<Mutex<identity::StoryStateCache>>,
    provenance: Arc<Mutex<provenance::Provenance>>,
    /// A save seed state prime in progress; see [`EditingDoc::prime_save_seed_states_slice`].
    prime_progress: Mutex<Option<identity::PrimeProgress>>,
    prime_last_slice_cost: AtomicU64,
    /// The `max_bytes` the last prime slice left unspent.
    #[cfg(any())]
    prime_last_slice_left: AtomicU64,
    #[cfg(any())]
    save_story_cache_disabled: AtomicBool,
    sticky_positions: Mutex<sticky_positions::StickyPositions>,
    chunk_snapshots: Mutex<EpochCache<Vec<ops::Chunk>>>,
    revision_lists: Mutex<read_state::RevisionLists>,
    table_membership: Mutex<Option<TableMembership>>,
    resident_geometry: Mutex<HashMap<String, resident_geometry::ResidentGeometryIndex>>,
    shared_read_depth: AtomicU32,
    /// Story projections held only inside a shared-read scope.
    story_views: Mutex<EpochCache<target::StoryView>>,
    paragraph_facts: Mutex<paragraph_facts::FactsCache>,
    source: Arc<Mutex<Option<identity::SourcePackage>>>,
    projection: Mutex<Box<projection::ProjectionCache>>,
    projection_markers: Arc<Mutex<projection::MarkerIndex>>,
    media: Mutex<Option<Arc<crate::docx_parse::media::MediaTable>>>,
    media_sources: Mutex<media::MediaSources>,
    source_note_separators: Mutex<Option<SourceNoteSeparators>>,
    loaded_note_separator_state: Mutex<Option<Arc<[u8]>>>,
    seen: identity::SeenCell,
    scan_cache: identity::ScanCache,
    story_revisions: Arc<Mutex<StoryRevisions>>,
    remote_deletions: remote_cleanup::RemoteDeletions,
    keeps_deleted: Arc<AtomicBool>,
    commit_hooks: Rc<RefCell<CommitHooks>>,
    _update_sub: Subscription,
    _story_revision_subs: [Subscription; 2],
    _projection_marker_subs: [Subscription; 2],
    _seen_subs: Vec<Subscription>,
}

impl EditingDoc {
    /// Creates a browser-compatible replica. All public positions use UTF-16 offsets.
    pub fn new(client_id: u64) -> Self {
        Self::build(client_id, false)
    }

    fn build(client_id: u64, keeps_deleted: bool) -> Self {
        let mut options = Options::with_client_id(ClientID::new(client_id));
        options.offset_kind = OffsetKind::Utf16;
        // yrs fixes GC at construction; the observer below collects until `keep_deleted`.
        options.skip_gc = true;
        let doc = Doc::with_options(options);
        // Root shared types are schema declarations; their contents are still changed only in the
        // explicit transactions below.
        doc.get_or_insert_map(STORIES);
        doc.get_or_insert_map(REMOVED_STORIES);
        doc.get_or_insert_map(COMMENTS);
        doc.get_or_insert_map(RAW_INLINES);
        doc.get_or_insert_map(part_metadata::PART_METADATA);
        doc.get_or_insert_map(shape_styles::SHAPE_STYLES);
        doc.get_or_insert_map(document_properties::DOCUMENT_PROPERTIES);
        doc.get_or_insert_map(style_languages::STYLE_LANGUAGES);
        doc.get_or_insert_map(list_definitions::LIST_DEFINITIONS);
        doc.get_or_insert_map(section_margins::SECTION_MARGINS);
        doc.get_or_insert_map(identity::PARAGRAPH_IDS);
        doc.get_or_insert_map(identity::SOURCE_PARAGRAPH_IDS);
        doc.get_or_insert_map(identity::SESSION);
        let epoch = Arc::new(AtomicU64::new(0));
        let observed = Arc::clone(&epoch);
        let story_revisions = Arc::new(Mutex::new(StoryRevisions::default()));
        let revisions = Arc::clone(&story_revisions);
        let keeps_deleted = Arc::new(AtomicBool::new(keeps_deleted));
        let keeping = Arc::clone(&keeps_deleted);
        let commit_hooks = Rc::new(RefCell::new(CommitHooks::default()));
        let hooks = Rc::clone(&commit_hooks);
        // The doc's only after_transaction observer, since yrs runs those in no fixed order: bumps
        // on any store-changing commit without encoding an update, runs the commit hooks in
        // registration order, then collects last, where yrs would.
        let update_sub = doc
            .observe_after_transaction(move |txn| {
                revisions.lock().unwrap().replacement = None;
                if !txn.delete_set().is_empty() || txn.after_state() != txn.before_state() {
                    observed.fetch_add(1, Ordering::Relaxed);
                }
                for (_, hook) in &hooks.borrow().hooks {
                    hook(txn);
                }
                if !keeping.load(Ordering::Relaxed) && !txn.delete_set().is_empty() {
                    let deleted = txn.delete_set().clone();
                    txn.gc(Some(&deleted));
                }
            })
            .expect("a fresh doc accepts an update observer");
        let save_story_states = Arc::new(Mutex::new(identity::StoryStateCache::default()));
        let stamped = Arc::clone(&story_revisions);
        let cached = Arc::clone(&save_story_states);
        // yrs runs deep observers before the after_transaction observer above, so they read the
        // epoch the commit started from.
        let committed = Arc::clone(&epoch);
        let story_revision_sub = doc
            .get_or_insert_map(STORIES)
            .observe_deep(move |txn, events| {
                stamped
                    .lock()
                    .unwrap()
                    .stamp(txn, events, true, committed.load(Ordering::Relaxed));
                identity::StoryStateCache::evict_root_changes(&cached, txn, events);
            });
        let stamped = Arc::clone(&story_revisions);
        let cached = Arc::clone(&save_story_states);
        let committed = Arc::clone(&epoch);
        let removed_story_sub =
            doc.get_or_insert_map(REMOVED_STORIES)
                .observe_deep(move |txn, events| {
                    stamped.lock().unwrap().stamp(
                        txn,
                        events,
                        false,
                        committed.load(Ordering::Relaxed),
                    );
                    identity::StoryStateCache::evict_root_changes(&cached, txn, events);
                });
        let (projection_markers, projection_marker_subs) = projection::MarkerIndex::watch(&doc);
        let seen = identity::SeenCell::default();
        let seen_subs = identity::observe_seen(&doc, &seen);
        Self {
            doc,
            package_depth: Cell::new(0),
            client_id,
            joined_seed_clients: OnceCell::new(),
            ids: session_ids::SessionIds::new(client_id),
            checkpoint_ids: Mutex::default(),
            saved_revision_ids: Mutex::default(),
            direct_batches: AtomicBool::new(false),
            direct_batches_applied: AtomicU64::new(0),
            host_edit_depth: Arc::new(AtomicU32::new(0)),
            epoch,
            instance: DOC_INSTANCES.fetch_add(1, Ordering::Relaxed),
            version_nonce: AtomicU64::new(batch::mint_nonce(client_id, 0)),
            seeded_epoch: AtomicU64::new(u64::MAX),
            metadata: Mutex::new(None),
            shape_styles: Mutex::default(),
            segment_indexes: Mutex::default(),
            paragraph_indexes: Mutex::default(),
            work_counts: WorkCounts::default(),
            save_story_states,
            provenance: Arc::default(),
            prime_progress: Mutex::new(None),
            prime_last_slice_cost: AtomicU64::new(0),
            #[cfg(any())]
            prime_last_slice_left: AtomicU64::new(0),
            #[cfg(any())]
            save_story_cache_disabled: AtomicBool::new(false),
            sticky_positions: Mutex::default(),
            chunk_snapshots: Mutex::default(),
            revision_lists: Mutex::default(),
            table_membership: Mutex::default(),
            resident_geometry: Mutex::default(),
            shared_read_depth: AtomicU32::new(0),
            story_views: Mutex::default(),
            paragraph_facts: Mutex::default(),
            source: Arc::new(Mutex::new(None)),
            projection: Mutex::default(),
            projection_markers,
            media: Mutex::new(None),
            media_sources: Mutex::default(),
            source_note_separators: Mutex::default(),
            loaded_note_separator_state: Mutex::default(),
            seen,
            scan_cache: identity::ScanCache::default(),
            story_revisions,
            remote_deletions: remote_cleanup::RemoteDeletions::default(),
            keeps_deleted,
            commit_hooks,
            _update_sub: update_sub,
            _story_revision_subs: [story_revision_sub, removed_story_sub],
            _projection_marker_subs: projection_marker_subs,
            _seen_subs: seen_subs,
        }
    }

    /// Runs `hook` after every commit, in registration order and before the commit's deleted
    /// content is collected, until the returned handle drops.
    pub(crate) fn observe_commit(
        &self,
        hook: impl Fn(&exav_office_base::shim::yrs::TransactionMut) + 'static,
    ) -> CommitHook {
        let mut hooks = self.commit_hooks.borrow_mut();
        let id = hooks.next_id;
        hooks.next_id += 1;
        hooks.hooks.push((id, Box::new(hook)));
        CommitHook {
            hooks: Rc::downgrade(&self.commit_hooks),
            id,
        }
    }

    /// The optimistic-concurrency token of this replica's committed state.
    ///
    /// It changes with every committed change (local, remote, undo and redo) and whenever the
    /// document or its retained source is replaced. It is scoped to this replica: equal tokens
    /// from different replicas mean nothing.
    pub fn version(&self) -> DocumentVersion {
        batch::version_token(
            self.version_nonce.load(Ordering::Relaxed),
            self.epoch.load(Ordering::Relaxed),
        )
    }

    /// Invalidates every version handed out so far. `entropy` is mixed into the new nonce.
    pub(crate) fn rotate_version(&self, entropy: u64) {
        #[cfg(all(
            target_family = "wasm",
            target_os = "unknown",
            not(all(any(), any()))
        ))]
        let entropy = self.bare_wasm_version_entropy(entropy);
        self.save_story_states.lock().unwrap().clear();
        self.version_nonce.store(
            batch::mint_nonce(self.client_id, entropy),
            Ordering::Relaxed,
        );
    }

    #[cfg(any(
        any(),
        all(
            target_family = "wasm",
            target_os = "unknown",
            not(all(any(), any()))
        )
    ))]
    fn bare_wasm_version_entropy(&self, entropy: u64) -> u64 {
        batch::splitmix64(entropy ^ batch::splitmix64(self.opening_package_hash()))
    }

    /// Retains the opened package's style and structure context and rotates the version.
    pub(crate) fn install_source(&self, source: seed::SourceMetadata, entropy: u64) {
        let mut projection = self.projection.lock().unwrap();
        *self.metadata.lock().unwrap() = Some(Arc::new(source));
        projection.invalidate_stories();
        // Story projections read the source, so none built before it is served again.
        self.epoch.fetch_add(1, Ordering::Relaxed);
        self.rotate_version(entropy);
    }

    pub(crate) fn source_metadata(&self) -> Option<Arc<seed::SourceMetadata>> {
        self.metadata.lock().unwrap().clone()
    }

    #[doc(hidden)]
    pub fn committed_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Relaxed)
    }

    #[allow(dead_code)]
    pub(crate) fn invalidate_projections(&self) {
        self.save_story_states.lock().unwrap().clear();
        self.projection.lock().unwrap().invalidate_stories();
        self.epoch.fetch_add(1, Ordering::Relaxed);
    }

    /// Cached segment geometry for `story_id`, rebuilt when the doc changes.
    #[cfg_attr(not(any()), allow(dead_code))]
    pub(crate) fn segment_index(&self, story_id: &str) -> EditResult<Arc<SegmentIndex>> {
        let epoch = self.committed_epoch();
        if let Some(index) = self.segment_indexes.lock().unwrap().get(story_id, epoch)
            && !index.geometry_stale
        {
            return Ok(index);
        }
        self.build_story_indexes(story_id)
            .map(|(segments, _)| segments)
    }

    pub(crate) fn paragraph_index(&self, story_id: &str) -> EditResult<Arc<ParagraphIndex>> {
        let epoch = self.committed_epoch();
        if let Some(index) = self.paragraph_indexes.lock().unwrap().get(story_id, epoch) {
            return Ok(index);
        }
        match self.build_story_indexes(story_id) {
            Ok((_, paragraphs)) => Ok(paragraphs),
            Err(EditError::CellHasNoStory(_)) => empty_cells::EmptyCell::new(story_id)
                .doc()
                .paragraph_index(story_id),
            Err(error) => Err(error),
        }
    }

    fn build_story_indexes(
        &self,
        story_id: &str,
    ) -> EditResult<(Arc<SegmentIndex>, Arc<ParagraphIndex>)> {
        let txn = self.doc.transact();
        self.build_story_indexes_in(story_id, &txn)
    }

    fn build_story_indexes_in(
        &self,
        story_id: &str,
        txn: &impl ReadTxn,
    ) -> EditResult<(Arc<SegmentIndex>, Arc<ParagraphIndex>)> {
        // Commits bump the epoch while they hold the store's write lock, so this read txn pins it
        // to the snapshot being indexed.
        let epoch = self.committed_epoch();
        let story = story_ref(txn, story_id)?;
        self.work_counts
            .story_index_builds
            .fetch_add(1, Ordering::Relaxed);
        let (segments, paragraphs) = build_indexes(&story, txn);
        let segments = Arc::new(segments);
        let paragraphs = Arc::new(paragraphs);
        self.segment_indexes
            .lock()
            .unwrap()
            .insert(story_id, epoch, Arc::clone(&segments));
        self.paragraph_indexes
            .lock()
            .unwrap()
            .insert(story_id, epoch, Arc::clone(&paragraphs));
        Ok((segments, paragraphs))
    }

    fn formatted_story_indexes_in(
        &self,
        story_id: &str,
        txn: &impl ReadTxn,
    ) -> EditResult<(Arc<SegmentIndex>, Arc<ParagraphIndex>)> {
        let epoch = self.committed_epoch();
        let segments = self.segment_indexes.lock().unwrap().get(story_id, epoch);
        let paragraphs = self.paragraph_indexes.lock().unwrap().get(story_id, epoch);
        match (segments, paragraphs) {
            (Some(segments), Some(paragraphs)) if segments.formatted_segment_units().is_some() => {
                Ok((segments, paragraphs))
            }
            _ => self.build_story_indexes_in(story_id, txn),
        }
    }

    pub(crate) fn advance_indexes_after_text_insert(
        &self,
        story_id: &str,
        before: u64,
        after: u64,
        index: u32,
        text: &str,
    ) {
        self.advance_indexes_after_formatted_text_insert(
            story_id, before, after, index, text, None,
        );
    }

    pub(crate) fn advance_indexes_after_formatted_text_insert(
        &self,
        story_id: &str,
        before: u64,
        after: u64,
        index: u32,
        text: &str,
        attrs: Option<&Attrs>,
    ) {
        if before.checked_add(1) != Some(after) {
            return;
        }
        let index = self.text_insert_index(story_id, before, index);
        let at = self
            .paragraph_indexes
            .lock()
            .unwrap()
            .get(story_id, before)
            .and_then(|paragraphs| {
                paragraphs
                    .para_at(index)
                    .filter(|para| index >= para.node_start)
                    .map(|para| (para.para_id.to_string(), index - para.node_start))
            });
        self.advance_resident_geometry(
            story_id,
            before,
            after,
            at.as_ref()
                .map(|(id, offset)| {
                    [(
                        id.as_str(),
                        *offset,
                        text.encode_utf16().count() as i64,
                        true,
                    )]
                })
                .as_ref()
                .map(|moves| moves.as_slice()),
        );
        {
            let mut indexes = self.paragraph_indexes.lock().unwrap();
            if let Some(mut paragraphs) = indexes.take(story_id, before) {
                if Arc::make_mut(&mut paragraphs)
                    .shift_for_text_insert(index, text.encode_utf16().count() as u32)
                {
                    indexes.insert(story_id, after, paragraphs);
                }
            }
        }
        let mut indexes = self.segment_indexes.lock().unwrap();
        if let Some(mut segments) = indexes.take(story_id, before)
            && !segments.geometry_stale
        {
            let segments_mut = Arc::make_mut(&mut segments);
            let shifted = match attrs {
                Some(attrs) => {
                    segments_mut.shift_for_text_insert_formatted(index, text, Some(attrs))
                }
                None => segments_mut.shift_for_text_insert(index, text),
            };
            if shifted {
                indexes.insert(story_id, after, segments);
            }
        }
        self.advance_table_membership(before, after);
    }

    /// Where inline text inserted at `index` lands: past the block embeds leading its paragraph.
    pub(crate) fn text_insert_index(&self, story_id: &str, epoch: u64, index: u32) -> u32 {
        let cached = self.paragraph_indexes.lock().unwrap().get(story_id, epoch);
        if let Some(paragraphs) = cached {
            return paragraphs
                .para_at(index)
                .filter(|para| index < para.node_start)
                .map_or(index, |para| para.node_start);
        }
        let txn = self.yrs_doc().transact();
        let Some(story) = story_text(&txn, story_id) else {
            return index;
        };
        crate::docx_edit::ops::past_leading_blocks(&story, &txn, index)
    }

    /// Advances cached story indexes after a single plain text deletion.
    pub(crate) fn advance_indexes_after_text_delete(
        &self,
        story_id: &str,
        before: u64,
        after: u64,
        start: u32,
        end: u32,
    ) {
        if before.checked_add(1) != Some(after) {
            return;
        }
        let at = self
            .paragraph_indexes
            .lock()
            .unwrap()
            .get(story_id, before)
            .and_then(|paragraphs| {
                paragraphs
                    .para_at(start)
                    .filter(|para| start <= end && start >= para.node_start && end <= para.pilcrow)
                    .map(|para| (para.para_id.to_string(), end - para.node_start))
            });
        self.advance_resident_geometry(
            story_id,
            before,
            after,
            at.as_ref()
                .map(|(id, offset)| {
                    [(
                        id.as_str(),
                        *offset,
                        -i64::from(end.saturating_sub(start)),
                        false,
                    )]
                })
                .as_ref()
                .map(|moves| moves.as_slice()),
        );
        {
            let mut indexes = self.paragraph_indexes.lock().unwrap();
            if let Some(mut paragraphs) = indexes.take(story_id, before) {
                if Arc::make_mut(&mut paragraphs).shift_for_text_delete(start, end) {
                    indexes.insert(story_id, after, paragraphs);
                }
            }
        }
        let mut indexes = self.segment_indexes.lock().unwrap();
        if let Some(mut segments) = indexes.take(story_id, before) {
            if !segments.geometry_stale
                && Arc::make_mut(&mut segments).shift_for_text_delete(start, end)
            {
                indexes.insert(story_id, after, segments);
            }
        }
        drop(indexes);
        self.keep_table_structure(story_id, before, after, end.saturating_sub(start));
        self.advance_table_membership(before, after);
    }

    /// Keeps the table structure revision through the one commit from `before` to `after`, when
    /// the caller proved it deleted `units` units of text inside one paragraph of `story_id` (a
    /// plain deletion, or the deletion half of a plain replacement) and the commit did nothing
    /// else to the stories' structure.
    pub(crate) fn keep_table_structure(&self, story_id: &str, before: u64, after: u64, units: u32) {
        if before.checked_add(1) != Some(after) || units == 0 {
            return;
        }
        self.story_revisions
            .lock()
            .unwrap()
            .keep_table_structure(before, story_id, units);
    }

    fn advance_indexes_after_replacement(
        &self,
        story_id: &str,
        before: u64,
        after: u64,
        replacement: ops::text::IndexedReplacement,
        resident: bool,
    ) {
        if before.checked_add(1) != Some(after) {
            return;
        }
        if resident {
            let start = replacement.start;
            let end = start + replacement.removed;
            let paragraph = self
                .paragraph_indexes
                .lock()
                .unwrap()
                .get(story_id, before)
                .and_then(|index| index.para_at(start))
                .filter(|para| start >= para.node_start && end <= para.pilcrow);
            let moves = paragraph.as_ref().map(|para| {
                [
                    (
                        para.para_id.as_ref(),
                        end - para.node_start,
                        -i64::from(replacement.removed),
                        false,
                    ),
                    (
                        para.para_id.as_ref(),
                        start - para.node_start,
                        i64::from(replacement.inserted),
                        true,
                    ),
                ]
            });
            self.advance_resident_geometry(
                story_id,
                before,
                after,
                moves.as_ref().map(|moves| moves.as_slice()),
            );
            self.advance_table_membership(before, after);
        }
        let mut paragraph_cache = self.paragraph_indexes.lock().unwrap();
        let mut segment_cache = self.segment_indexes.lock().unwrap();
        let (Some(mut paragraphs), Some(mut segments)) = (
            paragraph_cache.take(story_id, before),
            segment_cache.take(story_id, before),
        ) else {
            return;
        };
        if replacement.advance(
            Arc::make_mut(&mut paragraphs),
            Arc::make_mut(&mut segments),
            resident,
        ) {
            paragraph_cache.advance(before, after);
            segment_cache.advance(before, after);
            paragraph_cache.insert(story_id, after, paragraphs);
            segment_cache.insert(story_id, after, segments);
        }
    }

    fn advance_table_membership(&self, before: u64, after: u64) {
        let structure = self.story_revisions.lock().unwrap().structure;
        let mut membership = self.table_membership.lock().unwrap();
        if let Some(membership) = membership.as_mut()
            && membership.epoch == before
        {
            membership.epoch = after;
            membership.structure = structure;
        }
    }

    /// Shared `ops::snapshot` for `story_id`, rebuilt per committed epoch.
    pub(crate) fn chunk_snapshot<T: ReadTxn>(
        &self,
        story_id: &str,
        story: &TextRef,
        txn: &T,
    ) -> Arc<Vec<ops::Chunk>> {
        let epoch = self.epoch.load(Ordering::Relaxed);
        if let Some(chunks) = self.chunk_snapshots.lock().unwrap().get(story_id, epoch) {
            return chunks;
        }
        let chunks = Arc::new(ops::snapshot(story, txn));
        self.chunk_snapshots
            .lock()
            .unwrap()
            .insert(story_id, epoch, Arc::clone(&chunks));
        chunks
    }

    pub fn client_id(&self) -> u64 {
        self.client_id
    }

    /// Retains the package the stories were, or will be, seeded from.
    pub(crate) fn retain_source(&self, source: identity::SourcePackage) {
        let mut projection = self.projection.lock().unwrap();
        projection.reset_opening();
        self.save_story_states.lock().unwrap().clear();
        *self.prime_progress.lock().unwrap() = None;
        self.seeded_epoch.store(u64::MAX, Ordering::Relaxed);
        *self.media.lock().unwrap() = None;
        *self.source.lock().unwrap() = Some(source);
    }

    /// Whether nothing has committed since [`Self::mark_seeded`] for the retained source.
    pub(crate) fn unchanged_since_seeded(&self) -> bool {
        let seeded = self.seeded_epoch.load(Ordering::Relaxed);
        seeded != u64::MAX && seeded == self.epoch.load(Ordering::Relaxed)
    }

    /// Keeps `media`, read from the retained package, as the table the
    /// stories' `media:{n}` image sources name.
    pub(crate) fn install_media(&self, media: crate::docx_parse::media::MediaTable) {
        let mut projection = self.projection.lock().unwrap();
        self.save_story_states.lock().unwrap().clear();
        *self.media.lock().unwrap() = Some(Arc::new(media));
        projection.reset_opening();
    }

    /// The fingerprints of the `data:` image sources seeding wrote in place
    /// of `media:{n}` tokens; see [`media::MediaSources`].
    pub fn media_sources(&self) -> media::MediaSources {
        self.media_sources.lock().unwrap().clone()
    }

    /// Replaces the media sources, keeping the current ones when equal so
    /// what was lowered with them stays valid.
    pub(crate) fn set_media_sources(&self, sources: media::MediaSources) {
        let mut current = self.media_sources.lock().unwrap();
        if *current != sources {
            *current = sources;
        }
    }

    /// The separator notes' paragraphs as JSON, seeded again where they are drawn.
    #[doc(hidden)]
    pub fn note_separator_state(&self) -> Result<Option<Arc<[u8]>>, String> {
        let Some(source) = self.source_metadata() else {
            return Ok(self.loaded_note_separator_state.lock().unwrap().clone());
        };
        let mut cache = self.source_note_separators.lock().unwrap();
        if cache
            .as_ref()
            .is_none_or(|cached| !Arc::ptr_eq(&cached.source, &source))
        {
            let state = Self::derive_note_separator_state(&source);
            *cache = Some(SourceNoteSeparators { source, state });
        }
        cache.as_ref().unwrap().state.clone()
    }

    fn derive_note_separator_state(
        source: &seed::SourceMetadata,
    ) -> Result<Option<Arc<[u8]>>, String> {
        fn replace_marks(value: &mut serde_json::Value) {
            if matches!(
                value.get("type").and_then(serde_json::Value::as_str),
                Some("separator" | "continuationSeparator")
            ) {
                *value = serde_json::json!({"type": "text", "text": "\u{200b}"});
            } else {
                match value {
                    serde_json::Value::Array(values) => values.iter_mut().for_each(replace_marks),
                    serde_json::Value::Object(values) => {
                        values.values_mut().for_each(replace_marks)
                    }
                    _ => {}
                }
            }
        }
        let mut stories = Vec::new();
        for kind in ["footnote", "endnote"] {
            if let Some(paragraphs) = source.read().note_separator_paragraphs.get(kind)
                && !paragraphs.is_empty()
            {
                let mut paragraphs = paragraphs.clone();
                paragraphs.iter_mut().for_each(replace_marks);
                stories.push((kind.to_owned(), paragraphs));
            }
        }
        if stories.is_empty() {
            return Ok(None);
        }
        let bytes = serde_json::to_vec(&stories).map_err(|error| error.to_string())?;
        Ok(Some(bytes.into()))
    }

    #[cfg_attr(not(any()), allow(dead_code))]
    pub(crate) fn has_note_separator_state(&self, state: &[u8]) -> bool {
        self.loaded_note_separator_state
            .lock()
            .unwrap()
            .as_deref()
            .unwrap_or_default()
            == state
    }

    /// The media behind the `media:{n}` image sources of the stories seeded
    /// from the retained package, read from that package on first use.
    pub fn media_table(&self) -> Option<Arc<crate::docx_parse::media::MediaTable>> {
        let mut media = self.media.lock().unwrap();
        if media.is_none() {
            let bytes = match self.source.lock().unwrap().as_ref()? {
                identity::SourcePackage::Pending(bytes, _) => bytes.clone(),
                identity::SourcePackage::Ready(index) => index.bytes(),
            };
            let package = exav_office_base::ooxml_opc::RetainedPackage::from_bytes(bytes).ok()?;
            *media = Some(Arc::new(crate::docx_parse::media::MediaTable::new(package).ok()?));
        }
        media.clone()
    }

    /// Runs `f` over the identities this replica has seen, building them from
    /// `txn` on first use. `f` must not commit a transaction.
    pub(crate) fn with_seen<T: ReadTxn, R>(
        &self,
        txn: &T,
        f: impl FnOnce(&mut identity::Seen) -> R,
    ) -> R {
        let mut seen = self.seen.lock().unwrap();
        f(seen.get_or_insert_with(|| identity::Seen::scan(txn)))
    }

    pub(crate) fn seen_cell(&self) -> identity::SeenCell {
        Arc::clone(&self.seen)
    }

    /// Drops the seen identities after seeding wrote stories wholesale, so
    /// the next use rebuilds them from the seeded state.
    pub(crate) fn forget_seen(&self) {
        *self.seen.lock().unwrap() = None;
    }

    /// The retained package's identity index, built on first use.
    pub(crate) fn source_index(&self) -> Option<Arc<identity::SourceIndex>> {
        identity::source_index(&self.source)
    }

    /// Low-level access for the transport, awareness, and undo bridges. Attach undo through
    /// [`Self::undo_manager`] or [`crate::UndoSession::track`], or call [`Self::keep_deleted`]
    /// before attaching a raw yrs `UndoManager` or `after_transaction` observer here.
    /// Cached projections assume store changes commit through observed transactions.
    /// After a GC-only transaction, call `EditingDoc::invalidate_projections` to bump the epoch.
    pub fn yrs_doc(&self) -> &Doc {
        &self.doc
    }

    pub(crate) fn create_empty_stories(&self, story_ids: &[String]) -> EditResult<()> {
        let mut txn = self.doc.transact_mut_with(self.client_id);
        let stories = txn
            .get_map(STORIES)
            .expect("stories root is declared by EditingDoc::new");
        for story_id in story_ids {
            let para_id = self.next_id(&txn);
            if story_id_taken(&stories, &txn, story_id) {
                return Err(EditError::StoryExists(story_id.clone()));
            }
            let story = insert_story(&mut txn, &stories, story_id.clone());
            let pilcrow = story.insert_embed_with_attributes(
                &mut txn,
                0,
                MapPrelim::default(),
                insertion_attrs(None, None),
            );
            write_pilcrow_properties(&pilcrow, &mut txn, &para_id, "Normal", "left");
        }
        Ok(())
    }

    pub(crate) fn resolve_raw_marks_in<T: ReadTxn>(&self, txn: &T) -> Vec<ResolvedRawMark> {
        let Some(marks) = txn.get_map(RAW_INLINES) else {
            return Vec::new();
        };
        let mut resolved: Vec<ResolvedRawMark> = marks
            .iter(txn)
            .filter_map(|(_, value)| {
                let Out::Any(Any::Map(mark)) = value else {
                    return None;
                };
                let text = |key: &str| match mark.get(key) {
                    Some(Any::String(value)) => Some(value.to_string()),
                    _ => None,
                };
                let story = text("story")?;
                let xml = text("xml")?;
                let Some(Any::Buffer(at)) = mark.get("at") else {
                    return None;
                };
                let Some(Any::Number(ordinal)) = mark.get("ordinal") else {
                    return None;
                };
                story_ref(txn, &story).ok()?;
                let offset = sticky_offset(&StickyIndex::decode_v1(at).ok()?, txn)?.index;
                Some(ResolvedRawMark {
                    story,
                    offset,
                    ordinal: *ordinal as u32,
                    xml,
                })
            })
            .collect();
        resolved.sort_by(|left, right| {
            (&left.story, left.offset, left.ordinal).cmp(&(
                &right.story,
                right.offset,
                right.ordinal,
            ))
        });
        resolved
    }

    pub fn story_len(&self, story_id: &str) -> EditResult<u32> {
        let txn = self.doc.transact();
        match story_ref(&txn, story_id) {
            Ok(story) => Ok(story.len(&txn)),
            Err(EditError::CellHasNoStory(_)) => Ok(1),
            Err(error) => Err(error),
        }
    }

    /// The current story revision, and the stories that changed after `since`
    /// (created, edited, or deleted), sorted.
    pub fn stories_changed_since(&self, since: u64) -> (u64, Vec<String>) {
        let revisions = self.story_revisions.lock().unwrap();
        // Stamps never exceed `current`, and geometry reads ask this once per story.
        if since >= revisions.current {
            return (revisions.current, Vec::new());
        }
        let mut stories: Vec<String> = revisions
            .stamped
            .iter()
            .filter(|(_, revision)| **revision > since)
            .map(|(story, _)| story.to_string())
            .collect();
        stories.sort();
        (revisions.current, stories)
    }

    /// [`Self::story_segments`] split after each pilcrow into units.
    pub fn story_segment_units(&self, story_id: &str) -> EditResult<Vec<Vec<StorySegment>>> {
        Ok(split_segment_units(self.story_segments(story_id)?))
    }

    #[cfg_attr(not(any()), allow(dead_code))]
    pub(crate) fn story_segment_units_at(
        &self,
        story_id: &str,
        units: &[u32],
    ) -> Result<Vec<Vec<StorySegment>>, String> {
        let index = match self.segment_index(story_id) {
            Ok(index) => index,
            Err(EditError::CellHasNoStory(_)) => {
                return empty_cells::EmptyCell::new(story_id)
                    .doc()
                    .story_segment_units_at(story_id, units);
            }
            Err(error) => return Err(error.to_string()),
        };
        let indexed = index.segment_units().expect("formatted index built");
        let txn = self.doc.transact();
        units
            .iter()
            .map(|&unit| {
                let segments = indexed
                    .get(unit as usize)
                    .ok_or_else(|| format!("no segment unit {unit} in {story_id}"))?;
                Ok(segments
                    .iter()
                    .map(|(insert, attributes)| StorySegment {
                        content: segment_content(insert.clone(), &txn),
                        attributes: ordered_attrs(attributes.as_deref()),
                    })
                    .collect())
            })
            .collect()
    }

    pub fn story_segments(&self, story_id: &str) -> EditResult<Vec<StorySegment>> {
        let txn = self.doc.transact();
        self.story_segments_in(&txn, story_id)
    }

    pub(crate) fn story_segments_in<T: ReadTxn>(
        &self,
        txn: &T,
        story_id: &str,
    ) -> EditResult<Vec<StorySegment>> {
        self.work_counts
            .whole_story_reads
            .fetch_add(1, Ordering::Relaxed);
        self.story_segment_cursor_in(txn, story_id)?
            .next_chunk(txn, usize::MAX)
            .ok_or_else(|| EditError::StoryNotFound(story_id.to_owned()))
    }

    /// [`Self::story_segments_in`], read a chunk at a time from the story's diff.
    pub(crate) fn story_segment_cursor_in<T: ReadTxn>(
        &self,
        txn: &T,
        story_id: &str,
    ) -> EditResult<StorySegmentCursor> {
        let story = match story_ref(txn, story_id) {
            Ok(story) => story,
            Err(EditError::CellHasNoStory(_)) => {
                return empty_cells::EmptyCell::new(story_id)
                    .doc()
                    .story_segments(story_id)
                    .map(|segments| StorySegmentCursor::Segments(segments.into_iter()));
            }
            Err(error) => return Err(error),
        };
        Ok(StorySegmentCursor::Diffs(
            story
                .diff(txn, YChange::identity)
                .into_iter()
                .map(PendingSegment::new)
                .collect::<Vec<_>>()
                .into_iter(),
        ))
    }

    pub fn paragraphs(&self, story_id: &str) -> EditResult<Vec<ParagraphSnapshot>> {
        let mut paragraphs = Vec::new();
        let mut text = String::new();
        for segment in self.story_segments(story_id)? {
            match segment.content {
                SegmentContent::Text(value) => text.push_str(&value),
                SegmentContent::Pilcrow(properties) => {
                    paragraphs.push(ParagraphSnapshot {
                        para_id: properties.para_id,
                        text: std::mem::take(&mut text),
                        properties: properties.values,
                    });
                }
                SegmentContent::OtherEmbed { .. } => {}
            }
        }
        Ok(paragraphs)
    }

    /// Whether yrs holds remote structs or deletions whose dependencies have not arrived.
    pub fn holds_pending_update(&self) -> bool {
        false
    }

    /// Applies an update as it is, without the identity repair [`Self::apply_update_v1`] runs.
    pub(crate) fn apply_verbatim_v1(&self, bytes: &[u8]) -> EditResult<()> {
        let update = Update::decode_v1(bytes)
            .map_err(|error| EditError::InvalidUpdate(error.to_string()))?;
        let _watch = self.watch_provenance(provenance::WatchKind::Recorded);
        let own_clock = self.own_clock();
        self.doc
            .transact_mut()
            .apply_update(update)
            .map_err(|error| EditError::InvalidUpdate(error.to_string()))?;
        if self.own_clock() > own_clock {
            self.ids.refloor();
        }
        Ok(())
    }

    fn next_id<T: ReadTxn>(&self, txn: &T) -> String {
        self.ids.draw(txn)
    }

    fn own_clock(&self) -> u32 {
        self.doc
            .transact()
            .state_vector()
            .get(&self.doc.client_id())
    }
}

/// The story `story_id`, or why it cannot be read or written: a cell that a table of a live
/// story names while its story is missing or removed is [`EditError::CellHasNoStory`], every
/// other absent story [`EditError::StoryNotFound`]. Every write resolves its story here first,
/// so such a cell refuses writes before anything changes.
fn story_ref<T: ReadTxn>(txn: &T, story_id: &str) -> EditResult<TextRef> {
    story_text(txn, story_id).ok_or_else(|| {
        if empty_cells::named_by_live_table(txn, story_id) {
            EditError::CellHasNoStory(story_id.to_owned())
        } else {
            EditError::StoryNotFound(story_id.to_owned())
        }
    })
}

/// The story `story_id` when it exists and is not removed. Callers that only skip an absent
/// story use this, so they never pay for the table scan [`story_ref`] classifies one with.
fn story_text<T: ReadTxn>(txn: &T, story_id: &str) -> Option<TextRef> {
    if story_is_removed(txn, story_id) {
        return None;
    }
    txn.get_map(STORIES)
        .and_then(|stories| stories.get(txn, story_id))
        .and_then(|value| value.cast::<TextRef>().ok())
}

fn story_is_removed<T: ReadTxn>(txn: &T, story_id: &str) -> bool {
    txn.get_map(REMOVED_STORIES)
        .is_some_and(|removed| removed.contains_key(txn, story_id))
}

fn story_id_taken<T: ReadTxn>(stories: &MapRef, txn: &T, story_id: &str) -> bool {
    stories.contains_key(txn, story_id) && !story_is_removed(txn, story_id)
}

fn insert_story(
    txn: &mut exav_office_base::shim::yrs::TransactionMut<'_>,
    stories: &MapRef,
    story_id: impl Into<Arc<str>>,
) -> TextRef {
    let story_id = story_id.into();
    txn.get_map(REMOVED_STORIES)
        .expect("removed stories root is declared by EditingDoc::new")
        .remove(txn, &story_id);
    stories.insert(txn, story_id, TextPrelim::new(""))
}

fn live_stories<'a, T: ReadTxn>(
    stories: &'a MapRef,
    txn: &'a T,
) -> impl Iterator<Item = (&'a str, Out)> + 'a {
    let removed = txn.get_map(REMOVED_STORIES);
    stories.iter(txn).filter(move |(id, _)| {
        !removed
            .as_ref()
            .is_some_and(|removed| removed.contains_key(txn, id))
    })
}

fn check_position<T: ReadTxn>(story: &TextRef, txn: &T, index: u32) -> EditResult<()> {
    let len = story.len(txn);
    if index <= len {
        Ok(())
    } else {
        Err(EditError::OutOfBounds { index, len })
    }
}

fn check_range<T: ReadTxn>(story: &TextRef, txn: &T, start: u32, len: u32) -> EditResult<()> {
    let story_len = story.len(txn);
    if start.checked_add(len).is_some_and(|end| end <= story_len) {
        Ok(())
    } else {
        Err(EditError::OutOfBounds {
            index: start.saturating_add(len),
            len: story_len,
        })
    }
}

fn insertion_attrs(ins: Option<Any>, del: Option<Any>) -> Attrs {
    Attrs::from([
        (Arc::from(INS), ins.unwrap_or(Any::Null)),
        (Arc::from(DEL), del.unwrap_or(Any::Null)),
    ])
}

fn revision_value(id: &str, author: &Author) -> Any {
    Any::Map(Arc::new(HashMap::from([
        ("id".into(), Any::from(id)),
        ("author".into(), Any::from(author.name.as_str())),
        ("date".into(), Any::from(author.date.as_str())),
    ])))
}

fn write_pilcrow_properties(
    pilcrow: &MapRef,
    txn: &mut exav_office_base::shim::yrs::TransactionMut<'_>,
    para_id: &str,
    p_style: &str,
    alignment: &str,
) {
    pilcrow.insert(txn, KIND_KEY, PILCROW_KIND);
    pilcrow.insert(txn, PARA_ID, para_id);
    pilcrow.insert(txn, "pStyle", p_style);
    pilcrow.insert(txn, "alignment", alignment);
}

/// Pilcrow keys the schema manages: identity and the embed discriminator.
fn is_identity_key(key: &str) -> bool {
    matches!(
        key,
        PARA_ID
            | KIND_KEY
            | identity::OOXML_PARA_ID
            | identity::SOURCE_PARA_ID
            | identity::PARA_ORIGIN
    )
}

fn map_string<T: ReadTxn>(map: &MapRef, txn: &T, key: &str) -> Option<String> {
    match map.get(txn, key) {
        Some(Out::Any(Any::String(value))) => Some(value.to_string()),
        _ => None,
    }
}

fn is_pilcrow<T: ReadTxn>(map: &MapRef, txn: &T) -> bool {
    map_string(map, txn, KIND_KEY).as_deref() == Some(PILCROW_KIND)
}

fn pilcrows<T: ReadTxn>(story: &TextRef, txn: &T) -> Vec<(u32, MapRef)> {
    #[cfg(any())]
    PILCROW_DIFFS_BUILT.with(|built| built.set(built.get() + 1));
    let mut offset = 0;
    let mut result = Vec::new();
    for diff in story.diff(txn, YChange::identity) {
        let len = out_len(&diff.insert);
        if let Out::YMap(map) = diff.insert
            && is_pilcrow(&map, txn)
        {
            result.push((offset, map));
        }
        offset += len;
    }
    result
}

fn next_pilcrow<T: ReadTxn>(story: &TextRef, txn: &T, from: u32) -> Option<(u32, MapRef)> {
    let mut offset = 0;
    for diff in story.diff(txn, YChange::identity) {
        let len = out_len(&diff.insert);
        if offset >= from
            && let Out::YMap(map) = diff.insert
            && is_pilcrow(&map, txn)
        {
            return Some((offset, map));
        }
        offset += len;
    }
    None
}

fn out_len(value: &Out) -> u32 {
    match value {
        Out::Any(Any::String(value)) => value.encode_utf16().count() as u32,
        _ => 1,
    }
}

fn ordered_attrs(attrs: Option<&Attrs>) -> BTreeMap<String, Any> {
    attrs
        .into_iter()
        .flat_map(|attrs| attrs.iter())
        .map(|(key, value)| (key.to_string(), value.clone()))
        .collect()
}

#[cfg(any())]
thread_local! {
    pub(crate) static STORY_SEGMENTS_BUILT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static STORY_INDEX_UNITS_BUILT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static SNAPSHOT_CHUNKS_BUILT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static SNAPSHOT_DIFFS_BUILT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static PILCROW_DIFFS_BUILT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static TABLE_MEMBERSHIP_STORIES_SCANNED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn segment_content<T: ReadTxn>(value: Out, txn: &T) -> SegmentContent {
    #[cfg(any())]
    STORY_SEGMENTS_BUILT.with(|built| built.set(built.get() + 1));
    match value {
        Out::Any(Any::String(value)) => SegmentContent::Text(value.to_string()),
        Out::YMap(map) if is_pilcrow(&map, txn) => {
            let para_id = map_string(&map, txn, PARA_ID).unwrap_or_default();
            let values = map
                .iter(txn)
                .filter_map(|(key, value)| {
                    if is_identity_key(key) {
                        return None;
                    }
                    let Out::Any(value) = value else {
                        return None;
                    };
                    Some((key.to_string(), value))
                })
                .collect();
            SegmentContent::Pilcrow(ParagraphProperties { para_id, values })
        }
        Out::YMap(map) => SegmentContent::OtherEmbed {
            kind: map_string(&map, txn, KIND_KEY).unwrap_or_default(),
            payload: embed_payload(&map, txn),
        },
        _ => SegmentContent::OtherEmbed {
            kind: String::new(),
            payload: BTreeMap::new(),
        },
    }
}

/// An embed's plain values other than its kind: a story segment's `payload`.
pub(crate) fn embed_payload<T: ReadTxn>(map: &MapRef, txn: &T) -> BTreeMap<String, Any> {
    map.iter(txn)
        .filter_map(|(key, value)| {
            if key == KIND_KEY {
                return None;
            }
            let Out::Any(value) = value else {
                return None;
            };
            Some((key.to_string(), value))
        })
        .collect()
}

fn anchor_value(story: &str, start: &StickyIndex, end: &StickyIndex) -> Any {
    Any::Map(Arc::new(HashMap::from([
        ("story".into(), Any::from(story)),
        ("start".into(), Any::from(start.encode_v1())),
        ("end".into(), Any::from(end.encode_v1())),
    ])))
}

fn raw_mark_value(story: &str, at: &StickyIndex, ordinal: u32, xml: &str) -> Any {
    Any::Map(Arc::new(HashMap::from([
        ("story".into(), Any::from(story)),
        ("at".into(), Any::from(at.encode_v1())),
        ("ordinal".into(), Any::Number(f64::from(ordinal))),
        ("xml".into(), Any::from(xml)),
    ])))
}

fn decode_anchor(value: &Any) -> EditResult<CommentAnchor> {
    let Any::Map(value) = value else {
        return Err(EditError::InvalidComment("anchor must be a map".into()));
    };
    let story = match value.get("story") {
        Some(Any::String(story)) => story.to_string(),
        _ => return Err(EditError::InvalidComment("anchor story is missing".into())),
    };
    let decode_sticky = |key: &str| -> EditResult<StickyIndex> {
        let Some(Any::Buffer(bytes)) = value.get(key) else {
            return Err(EditError::InvalidComment(format!(
                "anchor {key} is missing"
            )));
        };
        StickyIndex::decode_v1(bytes).map_err(|error| EditError::InvalidComment(error.to_string()))
    };
    Ok(CommentAnchor {
        story,
        start: decode_sticky("start")?,
        end: decode_sticky("end")?,
    })
}

pub mod bridge;
