// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
#![cfg_attr(not(any()), allow(dead_code))]

use std::collections::HashMap;

use exav_render_ooxml::shim::yrs::branch::{Branch, BranchPtr};
use exav_render_ooxml::shim::yrs::updates::decoder::Decode;
use exav_render_ooxml::shim::yrs::{
    Assoc, ID, IndexScope, IndexedSequence, Offset, Out, ReadTxn, StickyIndex, TextRef, Transact,
};

use crate::docx_edit::{EditError, EditingDoc, story_text};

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
}

#[cfg(any())]
thread_local! {
    pub(crate) static STICKY_INDEX_WALKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static STICKY_OFFSET_WALKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

