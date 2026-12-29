// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! Read queries over transaction snapshots.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use unicode_segmentation::UnicodeSegmentation;
use exav_office_base::shim::yrs::{Any, Map, Out, ReadTxn, Transact};

use crate::docx_edit::empty_cells::EmptyCell;
use crate::docx_edit::op::{Loc, LocRange, OpError, OpResult};
use crate::docx_edit::ops::table::{TableRowChangeKind, push_table_row_changes, table_row_changes};
use crate::docx_edit::ops::{Chunk, ChunkKind};
use crate::docx_edit::{COMMENTS, DEL, EditError, EditingDoc, INS, KIND_KEY, PARA_ID, ParagraphId, RevisionId, map_string, story_ref};

/// A tracked change with its story-global `[start, end)`, before its paragraph
/// locations are resolved.
pub(crate) struct RawChange {
    pub(crate) id: String,
    kind: ChangeKind,
    author: String,
    date: String,
    pub(crate) start: u32,
    pub(crate) end: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChangeKind {
    Insertion,
    Deletion,
    ParagraphMarkInsertion,
    ParagraphMarkDeletion,
    ParagraphPropertiesChanged,
    RunPropertiesChanged,
    TableRowInsertion,
    TableRowDeletion,
    TableInsertion,
    TableDeletion,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ChangeInfo {
    pub revision_id: RevisionId,
    pub kind: ChangeKind,
    pub author: String,
    pub date: String,
    pub range: LocRange,
}

/// Pagination lives OUTSIDE the CRDT; the host injects the page → paragraph mapping.
pub trait LayoutBridge {
    fn page_count(&self) -> u32;
    /// Ordered paraIds of the paragraph fragments laid out on the 1-based page. A paragraph
    /// split across pages may repeat; `page_content` dedupes by paraId (first fragment wins).
    fn paragraphs_on_page(&self, page_number: u32) -> Vec<ParagraphId>;
}

/// Parses a `{id, author, date}` revision value (shared with the resolve ops).
pub(crate) fn revision_parts(value: &Any) -> Option<(String, String, String)> {
    let Any::Map(map) = value else {
        return None;
    };
    let identity = match map.get("info") {
        Some(Any::Map(info)) => info.as_ref(),
        _ => map.as_ref(),
    };
    let get_string = |key: &str| match identity.get(key) {
        Some(Any::String(value)) => Some(value.to_string()),
        _ => None,
    };
    // Imported OOXML revision IDs remain numeric.
    let id = match identity.get("id").or_else(|| identity.get("revisionId")) {
        Some(Any::String(value)) => value.to_string(),
        Some(Any::Number(value)) if value.is_finite() => value.to_string(),
        Some(Any::BigInt(value)) => value.to_string(),
        _ => return None,
    };
    Some((
        id,
        get_string("author").unwrap_or_default(),
        get_string("date").unwrap_or_default(),
    ))
}

fn visit_chunk_revisions<T: ReadTxn>(
    chunk: &Chunk,
    txn: &T,
    mut visit: impl FnMut(ChangeKind, (String, String, String)),
) {
    if let ChunkKind::Pilcrow(map) = &chunk.kind {
        for (key, kind) in [
            (crate::docx_edit::PPR_INS, ChangeKind::ParagraphMarkInsertion),
            (crate::docx_edit::PPR_DEL, ChangeKind::ParagraphMarkDeletion),
        ] {
            if let Some(Out::Any(value)) = map.get(txn, key)
                && let Some(stamp) = revision_parts(&value)
            {
                visit(kind, stamp);
            }
        }
        if let Some(Out::Any(Any::Array(changes))) = map.get(txn, crate::docx_edit::PPR_CHANGE) {
            for change in changes.iter() {
                if let Some(stamp) = revision_parts(change) {
                    visit(ChangeKind::ParagraphPropertiesChanged, stamp);
                }
            }
        }
    } else {
        if let Some(Any::Array(changes)) = chunk.attrs.get(crate::docx_edit::format::RPR_CHANGE) {
            for change in changes.iter() {
                if let Some(stamp) = revision_parts(change) {
                    visit(ChangeKind::RunPropertiesChanged, stamp);
                }
            }
        }
        for (key, kind) in [(INS, ChangeKind::Insertion), (DEL, ChangeKind::Deletion)] {
            if let Some(stamp) = chunk.attrs.get(key).and_then(revision_parts) {
                visit(kind, stamp);
            }
        }
        if let ChunkKind::Embed(Some(map)) = &chunk.kind
            && map_string(map, txn, KIND_KEY).as_deref() == Some("sdt")
            && let Some(Out::Any(content)) = map.get(txn, "content")
        {
            let mut seen: Vec<_> = [(INS, ChangeKind::Insertion), (DEL, ChangeKind::Deletion)]
                .into_iter()
                .filter_map(|(key, kind)| {
                    chunk
                        .attrs
                        .get(key)
                        .and_then(revision_parts)
                        .map(|stamp| (kind, stamp))
                })
                .collect();
            if let Some(Any::Array(changes)) = chunk.attrs.get(crate::docx_edit::format::RPR_CHANGE) {
                seen.extend(
                    changes
                        .iter()
                        .filter_map(revision_parts)
                        .map(|stamp| (ChangeKind::RunPropertiesChanged, stamp)),
                );
            }
            crate::docx_edit::inline_content::visit(&content, &mut |child| {
                let Some(Any::Map(attrs)) = child.get("attrs") else {
                    return;
                };
                if let Some(Any::Array(changes)) = attrs.get(crate::docx_edit::format::RPR_CHANGE) {
                    for change in changes.iter() {
                        if let Some(stamp) = revision_parts(change) {
                            let entry = (ChangeKind::RunPropertiesChanged, stamp);
                            if !seen.contains(&entry) {
                                seen.push(entry.clone());
                                visit(entry.0, entry.1);
                            }
                        }
                    }
                }
                for (key, kind) in [(INS, ChangeKind::Insertion), (DEL, ChangeKind::Deletion)] {
                    if let Some(stamp) = attrs.get(key).and_then(revision_parts) {
                        let entry = (kind, stamp);
                        if !seen.contains(&entry) {
                            seen.push(entry.clone());
                            visit(entry.0, entry.1);
                        }
                    }
                }
            });
        }
    }
}

/// The tracked changes of `chunks` and `tables` (one story's, in story order) as
/// [`EditingDoc::story_changes`] finds them, ordered by position. A run merges only
/// with the run of its kind ending where it starts, and paragraph marks start their own.
fn raw_changes<'a, T: ReadTxn>(
    chunks: impl IntoIterator<Item = &'a Chunk>,
    tables: Vec<crate::docx_edit::ops::table::TableRowChange>,
    txn: &T,
) -> Vec<RawChange> {
    let mut raw: Vec<RawChange> = Vec::new();
    for chunk in chunks {
        visit_chunk_revisions(chunk, txn, |kind, (id, author, date)| {
            let pilcrow = matches!(&chunk.kind, ChunkKind::Pilcrow(_));
            if !pilcrow
                && let Some(last) = raw
                    .iter_mut()
                    .rev()
                    .find(|change| change.kind == kind)
                    .filter(|change| change.id == id && change.end == chunk.start)
            {
                last.end = chunk.end();
            } else {
                raw.push(RawChange {
                    id,
                    kind,
                    author,
                    date,
                    start: chunk.start,
                    end: if pilcrow {
                        chunk.start + 1
                    } else {
                        chunk.end()
                    },
                });
            }
        });
    }
    raw.extend(tables.into_iter().map(|change| RawChange {
        id: change.revision_id,
        kind: match change.kind {
            TableRowChangeKind::Insertion => ChangeKind::TableRowInsertion,
            TableRowChangeKind::Deletion => ChangeKind::TableRowDeletion,
            TableRowChangeKind::TableInsertion => ChangeKind::TableInsertion,
            TableRowChangeKind::TableDeletion => ChangeKind::TableDeletion,
        },
        author: change.author,
        date: change.date,
        start: change.start,
        end: change.start + 1,
    }));
    crate::docx_edit::sort::sort_by_key(&mut raw, &|change| change.start);
    raw
}

impl EditingDoc {
    /// A story's tracked changes as [`Self::story_changes`] finds them, ordered by
    /// position, without resolving paragraph locations (a story may hold none).
    pub(crate) fn story_raw_changes<T: ReadTxn>(
        &self,
        story_id: &str,
        story: &exav_office_base::shim::yrs::TextRef,
        txn: &T,
    ) -> Vec<RawChange> {
        let chunks = self.chunk_snapshot(story_id, story, txn);
        raw_changes(chunks.iter(), table_row_changes(story, txn), txn)
    }

    /// Ids of the tracked changes of `story_id` whose range holds the caret at
    /// `para_id`/`offset`, in [`Self::list_changes`] order, both range ends
    /// resolved through the first paragraph carrying their paragraph's id. Reads
    /// the caret paragraph and the mark before it, or the whole story when an
    /// offset past the paragraph or a repeated paragraph id needs it.
    #[cfg_attr(not(any()), allow(dead_code))]
    pub(crate) fn revision_ids_at(
        &self,
        story_id: &str,
        para_id: &str,
        offset: u32,
    ) -> OpResult<Vec<String>> {
        let segments = match self.segment_index(story_id) {
            Ok(segments) => segments,
            Err(EditError::CellHasNoStory(_)) => {
                return EmptyCell::new(story_id)
                    .doc()
                    .revision_ids_at(story_id, para_id, offset);
            }
            Err(error) => return Err(error.into()),
        };
        let index = self.paragraph_index(story_id)?;
        let slot = index
            .para_slot(para_id)
            .ok_or_else(|| OpError::UnknownPara(para_id.to_owned()))? as usize;
        let (start, pilcrow) = index.para_span(para_id).expect("slot has a span");
        let position = u64::from(start) + u64::from(offset);
        let at = |index_at: u32| {
            let para = index.para_at_clamped(index_at)?;
            let offset = index_at
                .min(para.pilcrow)
                .saturating_sub(para.start)
                .min(para.pilcrow - para.start);
            index
                .para_span(&para.para_id)
                .map(|(start, _)| u64::from(start) + u64::from(offset))
        };
        // No change crosses a pilcrow: with unique paragraph ids only the previous mark,
        // the caret paragraph and any units past the last mark can hold the caret.
        let raw = if index.has_repeated() || offset > pilcrow - start {
            let txn = self.yrs_doc().transact();
            let story = story_ref(&txn, story_id)?;
            self.story_raw_changes(story_id, &story, &txn)
        } else {
            let lo = slot
                .checked_sub(1)
                .and_then(|previous| index.pilcrow_at(previous))
                .unwrap_or(0);
            let hi = if slot + 1 == index.para_count() {
                u32::MAX
            } else {
                pilcrow + 1
            };
            let txn = self.yrs_doc().transact();
            let story = story_ref(&txn, story_id)?;
            let indexed = crate::docx_edit::ops::IndexedStory::new(segments, Arc::clone(&index));
            let snapshot;
            let read;
            let chunks: &[Chunk] = match indexed.snapshot_window(&txn, lo, hi, false) {
                Some(window) => {
                    read = window;
                    &read
                }
                None => {
                    snapshot = self.chunk_snapshot(story_id, &story, &txn);
                    let first = snapshot.partition_point(|chunk| chunk.end() <= lo);
                    let last = snapshot.partition_point(|chunk| chunk.start < hi);
                    &snapshot[first..last]
                }
            };
            let mut tables = Vec::new();
            for chunk in chunks {
                if let ChunkKind::Embed(Some(map)) = &chunk.kind {
                    push_table_row_changes(map, &txn, chunk.start, &mut tables);
                }
            }
            raw_changes(chunks.iter(), tables, &txn)
        };
        Ok(raw
            .into_iter()
            .filter(|change| {
                at(change.start).is_some_and(|start| start <= position)
                    && at(change.end).is_some_and(|end| position <= end)
            })
            .map(|change| change.id)
            .collect())
    }

}

