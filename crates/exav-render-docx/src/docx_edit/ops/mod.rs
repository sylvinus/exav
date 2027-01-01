// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Mutating editing operations.

pub(crate) mod bookmarks;
pub(crate) mod content_control;
pub mod embed;
pub mod paragraph;
pub mod resolve;
pub mod table;
pub mod text;

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use exav_render_ooxml::shim::yrs::types::Attrs;
use exav_render_ooxml::shim::yrs::types::text::YChange;
use exav_render_ooxml::shim::yrs::{Any, Map, MapRef, Out, ReadTxn, Text, TextRef, TransactionMut};

use crate::docx_edit::{
    DEL, INS, KIND_KEY, PARA_ID, PPR_CHANGE, PPR_DEL, PPR_INS, StoryRange, is_pilcrow, map_string,
    out_len,
};

/// One formatting-run chunk of a story, snapshotted for index-stable reverse walks.
pub(crate) struct Chunk {
    pub start: u32,
    pub len: u32,
    pub kind: ChunkKind,
    pub attrs: BTreeMap<String, Any>,
}

pub(crate) enum ChunkKind {
    Text(String),
    Pilcrow(MapRef),
    Embed(Option<MapRef>),
}

impl Chunk {
    pub fn end(&self) -> u32 {
        self.start + self.len
    }

    pub fn attr_active(&self, key: &str) -> bool {
        matches!(self.attrs.get(key), Some(value) if *value != Any::Null)
    }

    pub fn is_block_embed<T: ReadTxn>(&self, txn: &T) -> bool {
        matches!(&self.kind, ChunkKind::Embed(Some(map)) if map_string(map, txn, KIND_KEY)
            .is_some_and(|kind| crate::docx_edit::segments::is_block_embed(&kind)))
    }

}

fn is_move_pair(value: &Any) -> bool {
    matches!(value, Any::Map(stamp) if stamp.get("isMovePair") == Some(&Any::Bool(true)))
}

pub(crate) fn chunk_at<T: ReadTxn>(
    insert: &Out,
    attrs: Option<&Attrs>,
    offset: u32,
    txn: &T,
) -> Chunk {
    #[cfg(any())]
    crate::docx_edit::SNAPSHOT_CHUNKS_BUILT.with(|built| built.set(built.get() + 1));
    let kind = match insert {
        Out::Any(Any::String(value)) => ChunkKind::Text(value.to_string()),
        Out::YMap(map) if is_pilcrow(map, txn) => ChunkKind::Pilcrow(map.clone()),
        Out::YMap(map) => ChunkKind::Embed(Some(map.clone())),
        _ => ChunkKind::Embed(None),
    };
    let attrs = attrs
        .into_iter()
        .flat_map(|attrs| attrs.iter())
        .map(|(key, value)| (key.to_string(), value.clone()))
        .collect();
    Chunk {
        start: offset,
        len: out_len(insert),
        kind,
        attrs,
    }
}

pub(crate) fn snapshot<T: ReadTxn>(story: &TextRef, txn: &T) -> Vec<Chunk> {
    let mut offset = 0;
    story
        .diff(txn, YChange::identity)
        .into_iter()
        .map(|diff| {
            let chunk = chunk_at(&diff.insert, diff.attributes.as_deref(), offset, txn);
            offset += chunk.len;
            chunk
        })
        .collect()
}

/// Whether the chunks a removal gets still hold the units after it.
#[derive(Clone, Copy)]
pub(crate) enum After {
    /// Unchanged since the chunks were taken.
    Known,
    /// Possibly changed since, so they are read from the story.
    Changed,
}

pub(crate) fn utf16_len(text: &str) -> u32 {
    text.encode_utf16().count() as u32
}

