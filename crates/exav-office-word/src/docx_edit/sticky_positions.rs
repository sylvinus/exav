// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
#![cfg_attr(not(any()), allow(dead_code))]

use std::collections::HashMap;

use exav_office_base::shim::yrs::branch::{Branch, BranchPtr};
use exav_office_base::shim::yrs::updates::decoder::Decode;
use exav_office_base::shim::yrs::{
    Assoc, ID, IndexScope, IndexedSequence, Offset, Out, ReadTxn, StickyIndex, TextRef, Transact,
};

use crate::docx_edit::{EditError, EditingDoc, story_text};

const POSITIONS_PER_STORY: usize = 32;

fn branch_of(text: &TextRef) -> BranchPtr {
    BranchPtr::from(<TextRef as AsRef<Branch>>::as_ref(text))
}

/// Whether `offset` is the embed of a live table that names `story` as a cell.
fn at_naming_table<T: ReadTxn>(txn: &T, story: &str, offset: &Offset) -> bool {
    crate::docx_edit::empty_cells::naming_table(txn, story, |parent, index| {
        index == offset.index && branch_of(parent) == offset.branch
    })
    .is_some()
}

/// Whether `offset` lies in the text of a live story.
fn in_live_story<T: ReadTxn>(txn: &T, offset: &Offset) -> bool {
    let Some(stories) = txn.get_map(crate::docx_edit::STORIES) else {
        return false;
    };
    for (_, value) in crate::docx_edit::live_stories(&stories, txn) {
        if let Out::YText(text) = value
            && branch_of(&text) == offset.branch
        {
            return true;
        }
    }
    false
}

pub(crate) fn sticky_index<T: ReadTxn>(
    text: &TextRef,
    txn: &T,
    index: u32,
    assoc: Assoc,
) -> Option<StickyIndex> {
    #[cfg(any())]
    STICKY_INDEX_WALKS.with(|walks| walks.set(walks.get() + 1));
    text.sticky_index(txn, index, assoc)
}

pub(crate) fn sticky_offset<T: ReadTxn>(position: &StickyIndex, txn: &T) -> Option<Offset> {
    #[cfg(any())]
    STICKY_OFFSET_WALKS.with(|walks| walks.set(walks.get() + 1));
    position.get_offset(txn)
}

#[derive(Default)]
pub(super) struct StickyPositions {
    epoch: u64,
    stories: HashMap<String, StoryPositions>,
}

#[derive(Default)]
struct StoryPositions {
    indexes: HashMap<(u32, Assoc), Option<StickyIndex>>,
    offsets: HashMap<StickyIndex, Option<u32>>,
}

impl StickyPositions {
    fn story(&mut self, story: &str, epoch: u64) -> &mut StoryPositions {
        if self.epoch != epoch {
            self.stories.clear();
            self.epoch = epoch;
        }
        self.stories.entry(story.to_owned()).or_default()
    }
}

impl EditingDoc {
    /// The pilcrow at `index` of `story`, from a paragraph index already built for this epoch:
    /// a sticky index after it names its item.
    fn indexed_pilcrow_id(&self, story: &str, index: u32) -> Option<ID> {
        self.paragraph_indexes
            .lock()
            .unwrap()
            .get(story, self.committed_epoch())?
            .pilcrow_id_at(index)
    }

    pub(crate) fn cached_sticky_index(
        &self,
        story: &str,
        index: u32,
        assoc: Assoc,
    ) -> Result<Option<StickyIndex>, String> {
        let txn = self
            .yrs_doc()
            .try_transact()
            .map_err(|error| error.to_string())?;
        let Some(text) = story_text(&txn, story) else {
            return match crate::docx_edit::empty_cells::naming_table(&txn, story, |_, _| true) {
                Some((parent, table)) => Ok(sticky_index(&parent, &txn, table, Assoc::After)),
                None => Err(EditError::StoryNotFound(story.to_owned()).to_string()),
            };
        };
        if assoc == Assoc::After
            && let Some(id) = self.indexed_pilcrow_id(story, index)
        {
            return Ok(Some(StickyIndex::new(IndexScope::Relative(id), assoc)));
        }
        let mut cache = self.sticky_positions.lock().unwrap();
        let cache = cache.story(story, self.committed_epoch());
        let key = (index, assoc);
        if let Some(position) = cache.indexes.get(&key) {
            return Ok(position.clone());
        }
        let position = sticky_index(&text, &txn, index, assoc);
        if cache.indexes.len() >= POSITIONS_PER_STORY {
            cache.indexes.clear();
        }
        cache.indexes.insert(key, position.clone());
        Ok(position)
    }

    /// The offset of `position` in `story`. A position at the embed of a live table that names
    /// `story` as a cell is offset 0 of that cell: the caret of a cell without its story sits
    /// there, and so is a position into the cell's former text or one that no longer resolves.
    /// A position in another live story is refused.
    pub(crate) fn cached_sticky_offset(
        &self,
        story: &str,
        position: &StickyIndex,
    ) -> Result<Option<u32>, String> {
        let txn = self
            .yrs_doc()
            .try_transact()
            .map_err(|error| error.to_string())?;
        let Some(text) = story_text(&txn, story) else {
            if !crate::docx_edit::empty_cells::named_by_live_table(&txn, story) {
                return Err(EditError::StoryNotFound(story.to_owned()).to_string());
            }
            return match sticky_offset(position, &txn) {
                Some(offset) if at_naming_table(&txn, story, &offset) => Ok(Some(0)),
                Some(offset) if in_live_story(&txn, &offset) => {
                    Err("selection sticky index belongs to another story".to_owned())
                }
                _ => Ok(Some(0)),
            };
        };
        let mut cache = self.sticky_positions.lock().unwrap();
        let cache = cache.story(story, self.committed_epoch());
        if let Some(index) = cache.offsets.get(position) {
            return Ok(*index);
        }
        let offset = sticky_offset(position, &txn);
        if let Some(offset) = offset.as_ref()
            && offset.branch != branch_of(&text)
        {
            if at_naming_table(&txn, story, offset) {
                return Ok(Some(0));
            }
            return Err("selection sticky index belongs to another story".to_owned());
        }
        let index = offset.map(|offset| offset.index);
        if cache.offsets.len() >= POSITIONS_PER_STORY {
            cache.offsets.clear();
        }
        cache.offsets.insert(position.clone(), index);
        Ok(index)
    }

    pub(crate) fn resolve_cached_sticky_position(
        &self,
        story: &str,
        position: &[u8],
    ) -> Result<u32, String> {
        let position = StickyIndex::decode_v1(position).map_err(|error| error.to_string())?;
        self.cached_sticky_offset(story, &position)?
            .ok_or_else(|| "selection anchor no longer resolves".to_owned())
    }

    pub(crate) fn resolve_cached_sticky_selection(
        &self,
        story: &str,
        anchor: &StickyIndex,
        head: &StickyIndex,
    ) -> Result<(u32, u32), String> {
        let anchor_index = self.cached_sticky_offset(story, anchor);
        let head_index = if anchor == head {
            anchor_index.clone()
        } else {
            self.cached_sticky_offset(story, head)
        };
        match (anchor_index, head_index) {
            (Ok(None), _) => Err("selection anchor no longer resolves".to_owned()),
            (_, Ok(None)) => Err("selection head no longer resolves".to_owned()),
            (Ok(Some(anchor)), Ok(Some(head))) => Ok((anchor, head)),
            (Err(error), _) | (_, Err(error)) => Err(error),
        }
    }
}

#[cfg(any())]
thread_local! {
    pub(crate) static STICKY_INDEX_WALKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static STICKY_OFFSET_WALKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

