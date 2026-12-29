// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! A table cell whose story a table of a live story names, while that story is missing (an undo
//! deleted its entry) or removed, reads as one empty paragraph and refuses every write with
//! [`crate::EditError::CellHasNoStory`]. Reads never write: they answer from a scratch document
//! holding exactly that paragraph.

use std::collections::HashSet;

use exav_office_base::shim::yrs::types::text::YChange;
use exav_office_base::shim::yrs::{Any, Map, MapPrelim, MapRef, Out, ReadTxn, Text, TextRef, Transact};

use crate::docx_edit::{
    EditError, EditResult, EditingDoc, KIND_KEY, OpError, PARA_ID, PILCROW_KIND, STORIES,
    map_string, out_len,
};

#[cfg(any())]
thread_local! {
    pub(crate) static LIVE_TABLE_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn names_cell<T: ReadTxn>(table: &MapRef, txn: &T, story_id: &str) -> bool {
    let Some(Out::Any(Any::Array(rows))) = table.get(txn, "rows") else {
        return false;
    };
    rows.iter().any(|row| {
        let Any::Map(row) = row else {
            return false;
        };
        let Some(Any::Array(cells)) = row.get("cells") else {
            return false;
        };
        cells.iter().any(|cell| {
            matches!(cell, Any::Map(cell)
                if matches!(cell.get("story"), Some(Any::String(named)) if named.as_ref() == story_id))
        })
    })
}

/// The first table embed of a live story that names `story_id` as a cell and that `accept`
/// takes: the story holding it and the embed's index there. Every live story is scanned, so a
/// table nested in a cell, a header or a note counts wherever its embed lives.
pub(crate) fn naming_table<T: ReadTxn>(
    txn: &T,
    story_id: &str,
    mut accept: impl FnMut(&TextRef, u32) -> bool,
) -> Option<(TextRef, u32)> {
    #[cfg(any())]
    LIVE_TABLE_SCANS.with(|scans| scans.set(scans.get() + 1));
    let stories = txn.get_map(STORIES)?;
    for (_, value) in crate::docx_edit::live_stories(&stories, txn) {
        let Out::YText(story) = value else {
            continue;
        };
        let mut offset = 0u32;
        for diff in story.diff(txn, YChange::identity) {
            if let Out::YMap(map) = &diff.insert
                && map_string(map, txn, KIND_KEY).as_deref() == Some("table")
                && names_cell(map, txn, story_id)
                && accept(&story, offset)
            {
                return Some((story, offset));
            }
            offset += out_len(&diff.insert);
        }
    }
    None
}

/// Every cell story id a table of a live story names, present or not: ids a new cell must not
/// take.
pub(crate) fn named_cell_ids<T: ReadTxn>(txn: &T) -> HashSet<String> {
    #[cfg(any())]
    LIVE_TABLE_SCANS.with(|scans| scans.set(scans.get() + 1));
    let mut named = HashSet::new();
    let Some(stories) = txn.get_map(STORIES) else {
        return named;
    };
    for (_, value) in crate::docx_edit::live_stories(&stories, txn) {
        let Out::YText(story) = value else {
            continue;
        };
        for diff in story.diff(txn, YChange::identity) {
            let Out::YMap(map) = &diff.insert else {
                continue;
            };
            if map_string(map, txn, KIND_KEY).as_deref() != Some("table") {
                continue;
            }
            let Some(Out::Any(Any::Array(rows))) = map.get(txn, "rows") else {
                continue;
            };
            for row in rows.iter() {
                let Any::Map(row) = row else { continue };
                let Some(Any::Array(cells)) = row.get("cells") else {
                    continue;
                };
                for cell in cells.iter() {
                    if let Any::Map(cell) = cell
                        && let Some(Any::String(story)) = cell.get("story")
                    {
                        named.insert(story.to_string());
                    }
                }
            }
        }
    }
    named
}

/// Whether a table of a live story names `story_id` as a cell.
pub(crate) fn named_by_live_table<T: ReadTxn>(txn: &T, story_id: &str) -> bool {
    naming_table(txn, story_id, |_, _| true).is_some()
}

/// Whether `story_id` is a cell that a table of a live story names while its own story is
/// missing or removed.
pub(crate) fn is_empty_cell<T: ReadTxn>(txn: &T, story_id: &str) -> bool {
    crate::docx_edit::story_text(txn, story_id).is_none() && named_by_live_table(txn, story_id)
}

/// Refuses a write into `story_id` when it is a cell that a table of a live story names while its
/// story is missing or removed. Write entries call this before they check their other arguments,
/// so a write aimed at such a cell has this one outcome.
pub(crate) fn refuse_write<T: ReadTxn>(txn: &T, story_id: &str) -> EditResult<()> {
    if is_empty_cell(txn, story_id) {
        return Err(EditError::CellHasNoStory(story_id.to_owned()));
    }
    Ok(())
}

impl EditingDoc {
    /// [`refuse_write`] in a read transaction of its own; call it before opening a write.
    pub(crate) fn refuse_cell_write(&self, story_id: &str) -> EditResult<()> {
        refuse_write(&self.yrs_doc().transact(), story_id)
    }
}

/// The key of the one paragraph an empty cell reads as: the same on every replica.
pub(crate) fn empty_cell_para_key(story_id: &str) -> String {
    format!("{story_id}#p0")
}

/// A scratch document whose only story is `story_id` holding one empty paragraph: what an empty
/// cell reads as.
pub(crate) struct EmptyCell {
    doc: EditingDoc,
}

impl EmptyCell {
    pub(crate) fn new(story_id: &str) -> Self {
        let doc = EditingDoc::new(1);
        {
            let mut txn = doc.yrs_doc().transact_mut();
            let stories = txn
                .get_map(STORIES)
                .expect("stories root is declared by EditingDoc::new");
            let story = crate::docx_edit::insert_story(&mut txn, &stories, story_id);
            let pilcrow = story.insert_embed_with_attributes(
                &mut txn,
                0,
                MapPrelim::default(),
                crate::docx_edit::insertion_attrs(None, None),
            );
            pilcrow.insert(&mut txn, KIND_KEY, PILCROW_KIND);
            pilcrow.insert(&mut txn, PARA_ID, empty_cell_para_key(story_id));
        }
        Self { doc }
    }

    pub(crate) fn doc(&self) -> &EditingDoc {
        &self.doc
    }
}

