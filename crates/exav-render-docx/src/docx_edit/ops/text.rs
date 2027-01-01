// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Text editing operations.

use std::collections::BTreeMap;
use std::sync::Arc;

use exav_render_ooxml::shim::yrs::types::Attrs;
use exav_render_ooxml::shim::yrs::{Any, Map, MapPrelim, MapRef, Out, ReadTxn, Text, TextRef, TransactionMut};

use crate::docx_edit::content_controls::lock_state;
use crate::docx_edit::format::{FormatPolicy, HYPERLINK, PROTECTED_ATTRS};
use crate::docx_edit::op::{LocRange, OpError, OpResult, Receipt};
use crate::docx_edit::ops::bookmarks::{Change};
use crate::docx_edit::ops::{After, Chunk, ChunkKind, utf16_len};
use crate::docx_edit::segments::{ParagraphIndex, SegmentIndex, utf16_byte_offset};
use crate::docx_edit::{DEL, EditCtx, EditingDoc, INS, KIND_KEY, Position, StoryRange, StoryTextChange, story_ref};

impl EditingDoc {
}

/// Resolves inherited, explicit, or plain insertion attributes.
fn policy_attrs(chunks: &[Chunk], at: u32, policy: &FormatPolicy) -> Vec<(String, Any)> {
    match policy {
        FormatPolicy::Plain => Vec::new(),
        FormatPolicy::Explicit(map) => map
            .iter()
            .filter(|(key, _)| !matches!(key.as_str(), INS | DEL | crate::docx_edit::format::RPR_CHANGE))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect(),
        FormatPolicy::Inherit => {
            let unit_at = |index: u32| -> Option<&Chunk> {
                chunks
                    .iter()
                    .find(|chunk| chunk.start <= index && index < chunk.end())
            };
            let formatting_of = |chunk: &Chunk| -> Vec<(String, Any)> {
                chunk
                    .attrs
                    .iter()
                    .filter(|(key, value)| {
                        !matches!(key.as_str(), INS | DEL | crate::docx_edit::format::RPR_CHANGE)
                            && **value != Any::Null
                    })
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect()
            };
            let left = at
                .checked_sub(1)
                .and_then(unit_at)
                .filter(|chunk| !matches!(chunk.kind, ChunkKind::Pilcrow(_)));
            let right = unit_at(at).filter(|chunk| !matches!(chunk.kind, ChunkKind::Pilcrow(_)));
            let (source, other) = match (left, right) {
                (Some(left), right) => (left, right),
                (None, Some(right)) => (right, None),
                (None, None) => return Vec::new(),
            };
            let mut attrs = formatting_of(source);
            if let Some(index) = attrs.iter().position(|(key, _)| key == HYPERLINK) {
                let same_on_other =
                    other.is_some_and(|other| other.attrs.get(HYPERLINK) == Some(&attrs[index].1));
                if !same_on_other {
                    attrs.remove(index);
                }
            }
            attrs
        }
    }
}

/// [`policy_attrs`], except that inheriting into a paragraph without content takes its mark's run
/// formatting, as Word types into an empty paragraph.
fn insertion_attrs<T: ReadTxn>(
    chunks: &[Chunk],
    at: u32,
    policy: &FormatPolicy,
    txn: &T,
) -> Vec<(String, Any)> {
    if matches!(policy, FormatPolicy::Inherit) {
        let unit_at = |index: u32| {
            chunks
                .iter()
                .find(|chunk| chunk.start <= index && index < chunk.end())
        };
        let opens_paragraph = at
            .checked_sub(1)
            .and_then(unit_at)
            .is_none_or(|chunk| match &chunk.kind {
                ChunkKind::Pilcrow(_) => true,
                ChunkKind::Embed(Some(map)) => crate::docx_edit::map_string(map, txn, KIND_KEY)
                    .is_some_and(|kind| crate::docx_edit::segments::is_block_embed(&kind)),
                _ => false,
            });
        if opens_paragraph
            && let Some(ChunkKind::Pilcrow(mark)) = unit_at(at).map(|chunk| &chunk.kind)
            && let Some(Out::Any(defaults)) = mark.get(txn, "defaultTextFormatting")
        {
            return crate::docx_edit::seed::mark_run_attrs(&defaults);
        }
    }
    policy_attrs(chunks, at, policy)
}

impl EditingDoc {
}
