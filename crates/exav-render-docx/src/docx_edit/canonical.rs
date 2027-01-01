// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Deterministic `canonical-stream-v1` projection: one story's semantic
//! content rendered to bytes that any implementation can reproduce exactly.
//!
//! Byte format:
//!
//! 1. UTF-8 `canonical-stream-v1`, then LF (`0x0a`).
//! 2. One compact JSON object per item, each followed by LF (the final item
//!    included). Items are externally tagged:
//!    `{"CharItem":{"ch":"x","marks":{…}}}`, `{"ParaMark":{"ppr":{…}}}`,
//!    `{"Table":{"tblPr":{…},"grid":[…],"rows":[…]}}`,
//!    `{"Embed":{"kind":"break","payload":{…}}}`, `{"OpaqueBlk":{"blob":…}}`.
//! 3. Object keys at every depth are in Rust `str`/`BTreeMap` lexicographic
//!    order; arrays keep their input order. JSON is compact and uses
//!    `serde_json`'s escaping and number formatting.
//! 4. `null` (including yrs `Any::Undefined`) is stripped from objects at every
//!    depth. A null ARRAY slot survives, because removing it would shift the
//!    positions after it; an opaque blob may itself be `null`, because that
//!    field cannot be made absent.
//!
//! Text projects one [`CanonicalItem::CharItem`] per Unicode scalar (Rust
//! `char`) — never per UTF-16 code unit and never coalesced into runs; a tab is
//! an ordinary `"\t"` item. [`CanonicalItem::ParaMark`] excludes the pilcrow's
//! `_kind` discriminator, its volatile `paraId` and its paragraph identity
//! bindings, so two documents that differ only in paragraph identities
//! project identical bytes. Every
//! other atom — hard breaks, native `noteRef` anchors — is an
//! [`CanonicalItem::Embed`] whose `_kind` becomes `kind` and whose remaining
//! entries become `payload`.
//!
//! Comments project as presence and grouping, never identity: a char item
//! fully covered by a comment's resolved anchors carries a sorted `commentIds`
//! array of per-story ORDINALS. Ordinals rank the covering comments by their
//! covered story units (UTF-16 units, every embed counting one) compared
//! lexicographically, so volatile comment keys never reach the stream — the
//! same rule as the excluded `paraId`. The field is omitted when empty, so an
//! uncommented story projects exactly as if comments did not exist. Anchors
//! that no longer resolve, resolve empty, or belong to another story are
//! skipped.
//!
//! [`CanonicalItem::OpaqueBlk`] is part of the byte vocabulary, but the editing
//! schema carries no opaque-block discriminator, so [`project_story`] never
//! emits one.

use std::collections::{BTreeMap, HashMap};
use std::io::Write;

use serde_json::{Map as JsonMap, Value};
use exav_render_ooxml::shim::yrs::types::{ToJson, text::YChange};
use exav_render_ooxml::shim::yrs::{Any, Map, MapRef, Out, ReadTxn, Text, Transact};

use crate::docx_edit::identity::{OOXML_PARA_ID, PARA_ORIGIN, SOURCE_PARA_ID};
use crate::docx_edit::op::OpError;
use crate::docx_edit::sticky_positions::sticky_offset;
use crate::docx_edit::{EditingDoc, KIND_KEY, PARA_ID, is_pilcrow, map_string, story_ref};

/// One semantic canonical-stream unit.
#[derive(Clone, Debug, PartialEq)]
pub enum CanonicalItem {
    /// One Unicode scalar of story text and its active formatting attributes.
    /// `comment_ids` carries the sorted per-story ordinals of the comments covering
    /// this scalar (empty and omitted from the wire bytes when uncommented).
    CharItem {
        ch: String,
        marks: BTreeMap<String, Value>,
        comment_ids: Vec<u64>,
    },
    /// One paragraph boundary and its authored properties, excluding `_kind` and `paraId`.
    ParaMark { ppr: BTreeMap<String, Value> },
    /// One native table structure. Cell story references are volatile identity
    /// and are removed; each cell's authored content projects in its own story.
    Table {
        tbl_pr: Value,
        grid: Value,
        rows: Value,
    },
    /// A non-pilcrow inline atom. The `_kind` discriminator is not duplicated in `payload`.
    Embed {
        kind: String,
        payload: BTreeMap<String, Value>,
    },
    /// Sealed block JSON, projected verbatim apart from the shared null strip.
    OpaqueBlk { blob: Value },
}

/// Receives a story's canonical content in order: each text run whole, with its
/// marks and first story unit, and every other item as built.
trait StorySink {
    fn text(
        &mut self,
        text: &str,
        marks: BTreeMap<String, Value>,
        unit: u32,
        comments: &[Vec<(u32, u32)>],
    );
    fn item(&mut self, item: CanonicalItem);
}

impl StorySink for Vec<CanonicalItem> {
    fn text(
        &mut self,
        text: &str,
        marks: BTreeMap<String, Value>,
        mut unit: u32,
        comments: &[Vec<(u32, u32)>],
    ) {
        for ch in text.chars() {
            let width = ch.len_utf16() as u32;
            self.push(CanonicalItem::CharItem {
                ch: ch.to_string(),
                marks: marks.clone(),
                comment_ids: covering_ordinals(comments, unit, width),
            });
            unit += width;
        }
    }

    fn item(&mut self, item: CanonicalItem) {
        self.push(item);
    }
}

/// Each comment anchored in `story_id`, by comment key, with the sorted
/// `(start, end)` UTF-16 story-unit offsets its anchors there resolve to,
/// carets included.
pub(crate) fn story_comment_anchors<T: ReadTxn>(
    txn: &T,
    story_id: &str,
) -> BTreeMap<String, Vec<(u32, u32)>> {
    decoded_comment_anchors(txn, Some(story_id))
        .get(story_id)
        .map(|anchors| resolve_comment_anchors(txn, anchors))
        .unwrap_or_default()
}

/// The decoded anchors of each comment in one story, by comment key.
pub(crate) type CommentAnchors = BTreeMap<String, Vec<crate::docx_edit::CommentAnchor>>;

/// Every decodable comment anchor, by story.
pub(crate) fn comment_anchors_by_story<T: ReadTxn>(txn: &T) -> HashMap<String, CommentAnchors> {
    decoded_comment_anchors(txn, None)
}

fn decoded_comment_anchors<T: ReadTxn>(
    txn: &T,
    story_id: Option<&str>,
) -> HashMap<String, CommentAnchors> {
    let mut by_story: HashMap<String, CommentAnchors> = HashMap::new();
    let Some(comments) = txn.get_map(crate::docx_edit::COMMENTS) else {
        return by_story;
    };
    for (key, value) in comments.iter(txn) {
        let Out::YMap(comment) = value else {
            continue;
        };
        let Some(Out::Any(Any::Array(anchors))) = comment.get(txn, "anchors") else {
            continue;
        };
        for encoded in anchors.iter() {
            let Ok(anchor) = crate::docx_edit::decode_anchor(encoded) else {
                continue;
            };
            if story_id.is_some_and(|story_id| anchor.story != story_id) {
                continue;
            }
            by_story
                .entry(anchor.story.clone())
                .or_default()
                .entry(key.to_owned())
                .or_default()
                .push(anchor);
        }
    }
    by_story
}

/// [`story_comment_anchors`] of the story whose [`comment_anchors_by_story`] are `anchors`.
pub(crate) fn resolve_comment_anchors<T: ReadTxn>(
    txn: &T,
    anchors: &CommentAnchors,
) -> BTreeMap<String, Vec<(u32, u32)>> {
    anchors
        .iter()
        .filter_map(|(key, anchors)| {
            let mut offsets: Vec<(u32, u32)> = Vec::new();
            for anchor in anchors {
                if let (Some(start), Some(end)) = (
                    sticky_offset(&anchor.start, txn),
                    sticky_offset(&anchor.end, txn),
                ) {
                    offsets.push((start.index, end.index));
                }
            }
            if offsets.is_empty() {
                return None;
            }
            offsets.sort_unstable();
            Some((key.clone(), offsets))
        })
        .collect()
}

/// The sorted ordinals of every comment group fully covering `[unit, unit + width)`.
fn covering_ordinals(groups: &[Vec<(u32, u32)>], unit: u32, width: u32) -> Vec<u64> {
    groups
        .iter()
        .enumerate()
        .filter(|(_, intervals)| {
            intervals
                .iter()
                .any(|&(start, end)| start <= unit && unit + width <= end)
        })
        .map(|(ordinal, _)| ordinal as u64)
        .collect()
}

