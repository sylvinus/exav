// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
// Segment/paragraph accessors used only by the wasm helpers read as dead code in
// native builds; the invalidation and paragraph paths below are live on both.
#![cfg_attr(not(any()), allow(dead_code))]

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use exav_render_ooxml::shim::yrs::types::Attrs;
use exav_render_ooxml::shim::yrs::types::text::YChange;
use exav_render_ooxml::shim::yrs::{Any, Out, ReadTxn, Text, TextRef};

use crate::docx_edit::{KIND_KEY, PARA_ID, is_pilcrow, map_string, out_len};

/// Whether the layout gives an embed its own block.
pub(crate) fn is_block_embed(kind: &str) -> bool {
    matches!(kind, "table" | "blockSdt" | "pageBreak" | "columnBreak")
}

/// One paragraph's resolved geometry inside a story.
#[derive(Clone)]
pub(crate) struct ParaEntry {
    pub para_id: Box<str>,
    /// Story index of the paragraph's first unit (after the previous pilcrow).
    pub start: u32,
    /// Story index of the paragraph's own pilcrow embed.
    pub pilcrow: u32,
    /// First content unit after the paragraph's leading block embeds.
    pub node_start: u32,
    /// Item id of the pilcrow embed.
    pub pilcrow_id: Option<exav_render_ooxml::shim::yrs::ID>,
}

#[derive(Clone)]
pub(crate) enum SegKind {
    Text(Arc<str>),
    Pilcrow,
    Embed,
}

#[derive(Clone)]
pub(crate) struct Seg {
    pub start: u32,
    pub kind: SegKind,
}

type IndexedUnit = Vec<(Out, Option<Box<Attrs>>)>;

/// Text segments may split anywhere; cold builds follow formatting runs, advanced indexes preserve only per-unit kind and text.
#[derive(Clone)]
pub(crate) struct SegmentIndex {
    len: u32,
    segs: Vec<Seg>,
    units: Option<Vec<Arc<IndexedUnit>>>,
    formatting_current: bool,
    pub(crate) geometry_stale: bool,
}

#[derive(Clone)]
pub(crate) struct ParagraphIndex {
    paras: Vec<ParaEntry>,
    by_para: HashMap<Box<str>, u32>,
    /// Paragraph ids more than one paragraph of the story carries.
    repeated: HashSet<Box<str>>,
    /// Fenwick tree of changes to paragraph lengths.
    length_changes: Vec<i64>,
}

pub(crate) fn build_indexes<T: ReadTxn>(
    story: &TextRef,
    txn: &T,
) -> (SegmentIndex, ParagraphIndex) {
    let mut len = 0_u32;
    let mut para_start = 0_u32;
    let mut node_start = 0_u32;
    let mut segs = Vec::new();
    let mut units = Vec::new();
    let mut unit = Vec::new();
    let mut paras: Vec<ParaEntry> = Vec::new();
    let mut by_para = HashMap::new();
    let mut repeated = HashSet::new();
    for diff in story.diff(txn, YChange::identity) {
        #[cfg(any())]
        crate::docx_edit::STORY_INDEX_UNITS_BUILT.with(|built| built.set(built.get() + 1));
        let length = out_len(&diff.insert);
        if length == 0 {
            continue;
        }
        let kind = match &diff.insert {
            Out::Any(Any::String(text)) => SegKind::Text(Arc::clone(text)),
            Out::YMap(map) if is_pilcrow(map, txn) => {
                let para_id: Box<str> = map_string(map, txn, PARA_ID)
                    .unwrap_or_default()
                    .into_boxed_str();
                let slot = paras.len() as u32;
                if by_para.contains_key(&para_id) {
                    repeated.insert(para_id.clone());
                } else {
                    by_para.insert(para_id.clone(), slot);
                }
                paras.push(ParaEntry {
                    para_id,
                    start: para_start,
                    pilcrow: len,
                    node_start,
                    pilcrow_id: match <exav_render_ooxml::shim::yrs::MapRef as AsRef<exav_render_ooxml::shim::yrs::branch::Branch>>::as_ref(map).id()
                    {
                        exav_render_ooxml::shim::yrs::BranchID::Nested(id) => Some(id),
                        exav_render_ooxml::shim::yrs::BranchID::Root(_) => None,
                    },
                });
                para_start = len + 1;
                node_start = len + 1;
                SegKind::Pilcrow
            }
            insert => {
                let kind = match insert {
                    Out::YMap(map) => map_string(map, txn, KIND_KEY).unwrap_or_default(),
                    _ => String::new(),
                };
                let block = is_block_embed(&kind);
                if len == node_start && block {
                    node_start = len + 1;
                }
                SegKind::Embed
            }
        };
        let closes = matches!(kind, SegKind::Pilcrow);
        unit.push((diff.insert, diff.attributes));
        if closes {
            units.push(Arc::new(std::mem::take(&mut unit)));
        }
        segs.push(Seg { start: len, kind });
        len += length;
    }
    if !unit.is_empty() {
        units.push(Arc::new(unit));
    }
    (
        SegmentIndex {
            len,
            segs,
            units: Some(units),
            formatting_current: true,
            geometry_stale: false,
        },
        ParagraphIndex {
            length_changes: vec![0; paras.len() + 1],
            paras,
            by_para,
            repeated,
        },
    )
}

impl ParagraphIndex {
    fn shift_before(&self, mut slot: usize) -> i64 {
        let mut shift = 0;
        while slot != 0 {
            shift += self.length_changes[slot];
            slot &= slot - 1;
        }
        shift
    }

    fn paragraph(&self, slot: usize) -> Option<ParaEntry> {
        let original = self.paras.get(slot)?;
        let shift = self.shift_before(slot);
        Some(ParaEntry {
            para_id: original.para_id.clone(),
            start: (i64::from(original.start) + shift) as u32,
            pilcrow: (i64::from(original.pilcrow) + self.shift_before(slot + 1)) as u32,
            node_start: (i64::from(original.node_start) + shift) as u32,
            pilcrow_id: original.pilcrow_id,
        })
    }

    fn slot_at(&self, index: u32) -> usize {
        let mut slot = 0;
        let mut shift = 0;
        let mut step = self.paras.len().next_power_of_two();
        while step != 0 {
            let next = slot + step;
            if let Some(para) = self.paras.get(next - 1) {
                let next_shift = shift + self.length_changes[next];
                if i64::from(para.pilcrow) + next_shift < i64::from(index) {
                    slot = next;
                    shift = next_shift;
                }
            }
            step /= 2;
        }
        slot
    }

    pub(crate) fn unit_at(&self, index: u32) -> (usize, u32) {
        let slot = self.slot_at(index);
        let start = slot
            .checked_sub(1)
            .map_or(0, |previous| self.pilcrow_at(previous).unwrap() + 1);
        (slot, start)
    }

    pub(crate) fn unit_start(&self, unit: usize) -> Option<u32> {
        Some((i64::from(self.paras.get(unit)?.start) + self.shift_before(unit)) as u32)
    }

    pub(crate) fn pilcrow_at(&self, slot: usize) -> Option<u32> {
        Some((i64::from(self.paras.get(slot)?.pilcrow) + self.shift_before(slot + 1)) as u32)
    }

}

impl SegmentIndex {
    /// Whether `pos` does not fall between the two units of a surrogate pair.
    pub(crate) fn is_char_boundary(&self, pos: u32) -> bool {
        match self.segment_at(pos) {
            Some(Seg {
                start,
                kind: SegKind::Text(text),
            }) => utf16_byte_offset(text, pos - start).is_some(),
            _ => true,
        }
    }

    /// The segment covering `pos`, if any.
    pub(crate) fn segment_at(&self, pos: u32) -> Option<&Seg> {
        if pos >= self.len {
            return None;
        }
        self.segs
            .get(self.segs.partition_point(|seg| seg.start <= pos) - 1)
    }
}

pub(crate) fn utf16_byte_offset(text: &str, offset: u32) -> Option<usize> {
    let mut units = 0;
    for (byte, ch) in text.char_indices() {
        if units == offset {
            return Some(byte);
        }
        units += ch.len_utf16() as u32;
        if units > offset {
            return None;
        }
    }
    (units == offset).then_some(text.len())
}

