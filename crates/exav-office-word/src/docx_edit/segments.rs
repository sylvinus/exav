// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
// Segment/paragraph accessors used only by the wasm helpers read as dead code in
// native builds; the invalidation and paragraph paths below are live on both.
#![cfg_attr(not(any()), allow(dead_code))]

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use exav_office_base::shim::yrs::types::Attrs;
use exav_office_base::shim::yrs::types::text::YChange;
use exav_office_base::shim::yrs::{Any, Out, ReadTxn, Text, TextRef};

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
    pub pilcrow_id: Option<exav_office_base::shim::yrs::ID>,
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
                    pilcrow_id: match <exav_office_base::shim::yrs::MapRef as AsRef<exav_office_base::shim::yrs::branch::Branch>>::as_ref(map).id()
                    {
                        exav_office_base::shim::yrs::BranchID::Nested(id) => Some(id),
                        exav_office_base::shim::yrs::BranchID::Root(_) => None,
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

    pub(crate) fn para_at_clamped(&self, index: u32) -> Option<ParaEntry> {
        self.paragraph(self.slot_at(index).min(self.paras.len().saturating_sub(1)))
    }

    pub(crate) fn unit_range(&self, start: u32, end: u32) -> (usize, usize) {
        let first = self.slot_at(start);
        let last = self.slot_at(end);
        (first, last.min(self.paras.len().saturating_sub(1)))
    }

    pub(crate) fn unit_start(&self, unit: usize) -> Option<u32> {
        Some((i64::from(self.paras.get(unit)?.start) + self.shift_before(unit)) as u32)
    }

    /// `(start, pilcrow)` span of `para_id`, matching the first paragraph with that id.
    pub(crate) fn para_span(&self, para_id: &str) -> Option<(u32, u32)> {
        let slot = self.para_slot(para_id)? as usize;
        Some((self.unit_start(slot)?, self.pilcrow_at(slot)?))
    }

    /// Story index of the first content unit of the first paragraph with
    /// `para_id`, after the block embeds that lead it, where its lowered text
    /// starts.
    pub(crate) fn para_content_start(&self, para_id: &str) -> Option<u32> {
        let slot = self.para_slot(para_id)? as usize;
        Some((i64::from(self.paras.get(slot)?.node_start) + self.shift_before(slot)) as u32)
    }

    /// Index of the first paragraph with `para_id`.
    pub(crate) fn para_slot(&self, para_id: &str) -> Option<u32> {
        self.by_para.get(para_id).copied()
    }

    /// Whether some paragraph id is carried by more than one paragraph.
    pub(crate) fn has_repeated(&self) -> bool {
        !self.repeated.is_empty()
    }

    pub(crate) fn para_count(&self) -> usize {
        self.paras.len()
    }

    pub(crate) fn pilcrow_at(&self, slot: usize) -> Option<u32> {
        Some((i64::from(self.paras.get(slot)?.pilcrow) + self.shift_before(slot + 1)) as u32)
    }

    /// Item id of the pilcrow at story index `index`, if a pilcrow sits there.
    pub(crate) fn pilcrow_id_at(&self, index: u32) -> Option<exav_office_base::shim::yrs::ID> {
        self.para_at(index)
            .filter(|para| para.pilcrow == index)
            .and_then(|para| para.pilcrow_id)
    }

    /// How many paragraphs carry `para_id`: 0, 1, or 2 for two or more.
    pub(crate) fn para_id_count(&self, para_id: &str) -> u32 {
        if self.repeated.contains(para_id) {
            2
        } else {
            u32::from(self.by_para.contains_key(para_id))
        }
    }

    /// First paragraph whose pilcrow sits at or after `index` — the paragraph `index`
    /// resolves into.
    pub(crate) fn para_at(&self, index: u32) -> Option<ParaEntry> {
        self.paragraph(self.slot_at(index))
    }

    pub(crate) fn shift_for_text_insert(&mut self, index: u32, units: u32) -> bool {
        self.shift_for_text_replace(index, index, units)
    }

    /// Shifts paragraph positions after deleting content within one paragraph.
    pub(crate) fn shift_for_text_delete(&mut self, start: u32, end: u32) -> bool {
        if start >= end {
            return false;
        }
        self.shift_for_text_replace(start, end, 0)
    }

    pub(crate) fn shift_for_text_replace(&mut self, start: u32, end: u32, inserted: u32) -> bool {
        let slot = self.slot_at(start);
        let Some(para) = self.paragraph(slot) else {
            return false;
        };
        if start < para.node_start || start > end || end > para.pilcrow {
            return false;
        }
        let delta = i64::from(inserted) - i64::from(end - start);
        let mut at = slot + 1;
        while at < self.length_changes.len() {
            self.length_changes[at] += delta;
            at += at.isolate_lowest_one();
        }
        true
    }
}

impl SegmentIndex {
    pub(crate) fn formatted_segment_units(&self) -> Option<&[Arc<IndexedUnit>]> {
        self.formatting_current.then_some(())?;
        self.segment_units()
    }

    pub(crate) fn segment_units(&self) -> Option<&[Arc<IndexedUnit>]> {
        self.units.as_deref()
    }

    pub(crate) fn splice_unit_text(
        &mut self,
        start: u32,
        end: u32,
        text: &str,
        attrs: Option<&Attrs>,
    ) -> bool {
        let slot = self.segs.partition_point(|seg| seg.start < start);
        let paragraph = self.segs[..slot]
            .iter()
            .filter(|seg| matches!(seg.kind, SegKind::Pilcrow))
            .count();
        let paragraph_start = self.segs[..slot]
            .iter()
            .rev()
            .find(|seg| matches!(seg.kind, SegKind::Pilcrow))
            .map_or(0, |seg| seg.start + 1);
        self.splice_indexed_unit(paragraph, paragraph_start, start, end, text, attrs)
    }

    pub(crate) fn splice_indexed_unit(
        &mut self,
        paragraph: usize,
        paragraph_start: u32,
        start: u32,
        end: u32,
        text: &str,
        attrs: Option<&Attrs>,
    ) -> bool {
        let Some(unit) = self
            .units
            .as_mut()
            .and_then(|units| units.get_mut(paragraph))
        else {
            return false;
        };
        let mut replacement: IndexedUnit = Vec::new();
        let mut offset = paragraph_start;
        let mut inserted = text.is_empty();
        let attrs = attrs.map(|attrs| {
            let mut attrs = attrs.clone();
            attrs.retain(|_, value| *value != Any::Null);
            attrs
        });
        for (value, attributes) in unit.iter() {
            let length = out_len(value);
            let next = offset + length;
            let mut push_text = |value: &str, attributes: &Option<Box<Attrs>>| {
                if value.is_empty() {
                    return;
                }
                if let Some((Out::Any(Any::String(previous)), previous_attrs)) =
                    replacement.last_mut()
                    && previous_attrs.as_deref() == attributes.as_deref()
                {
                    *previous = Arc::from(format!("{previous}{value}"));
                } else {
                    replacement.push((Out::Any(Any::String(value.into())), attributes.clone()));
                }
            };
            if let Out::Any(Any::String(value)) = value {
                if offset < start {
                    let cut = utf16_byte_offset(value, (start - offset).min(length))
                        .expect("text boundary");
                    push_text(&value[..cut], attributes);
                }
                if !inserted && start <= next {
                    let inserted_attrs = attrs
                        .as_ref()
                        .map(|attrs| Box::new(attrs.clone()))
                        .or_else(|| attributes.clone())
                        .filter(|attrs| !attrs.is_empty());
                    push_text(text, &inserted_attrs);
                    inserted = true;
                }
                if next > end {
                    let cut = utf16_byte_offset(value, end.saturating_sub(offset))
                        .expect("text boundary");
                    push_text(&value[cut..], attributes);
                }
            } else {
                if !inserted && offset >= start {
                    let inserted_attrs = attrs
                        .as_ref()
                        .map(|attrs| Box::new(attrs.clone()))
                        .or_else(|| attributes.clone())
                        .filter(|attrs| !attrs.is_empty());
                    push_text(text, &inserted_attrs);
                    inserted = true;
                }
                replacement.push((value.clone(), attributes.clone()));
            }
            offset = next;
        }
        #[cfg(any())]
        crate::docx_edit::STORY_INDEX_UNITS_BUILT.with(|built| built.set(built.get() + replacement.len()));
        *unit = Arc::new(replacement);
        true
    }

    pub(crate) fn shift_for_text_insert(&mut self, index: u32, text: &str) -> bool {
        self.shift_for_text_insert_formatted(index, text, None)
    }

    pub(crate) fn shift_for_text_insert_formatted(
        &mut self,
        index: u32,
        text: &str,
        attrs: Option<&Attrs>,
    ) -> bool {
        let units = text.encode_utf16().count() as u32;
        if text.is_empty()
            || index > self.len
            || self.len.checked_add(units).is_none()
            || !self.is_char_boundary(index)
        {
            return false;
        }
        let spliced = self.splice_unit_text(index, index, text, attrs);
        self.formatting_current &= spliced && attrs.is_some();
        let slot = self.segs.partition_point(|seg| seg.start < index);
        let text_slot = slot
            .checked_sub(1)
            .filter(|&slot| matches!(self.segs[slot].kind, SegKind::Text(_)))
            .or_else(|| {
                self.segs.get(slot).and_then(|seg| {
                    (seg.start == index && matches!(seg.kind, SegKind::Text(_))).then_some(slot)
                })
            });
        let shifted_from = if let Some(slot) = text_slot {
            let seg = &mut self.segs[slot];
            let SegKind::Text(existing) = &seg.kind else {
                return false;
            };
            let Some(offset) = utf16_byte_offset(existing, index - seg.start) else {
                return false;
            };
            let mut replacement = existing.to_string();
            replacement.insert_str(offset, text);
            seg.kind = SegKind::Text(replacement.into());
            slot + 1
        } else {
            self.segs.insert(
                slot,
                Seg {
                    start: index,
                    kind: SegKind::Text(text.into()),
                },
            );
            slot + 1
        };
        for seg in &mut self.segs[shifted_from..] {
            seg.start += units;
        }
        self.len += units;
        true
    }

    pub(crate) fn shift_for_text_delete(&mut self, start: u32, end: u32) -> bool {
        if !self.is_text_range(start, end) {
            return false;
        }
        let first = self.segs.partition_point(|seg| seg.start <= start) - 1;
        let last = self.segs.partition_point(|seg| seg.start < end);
        let mut cuts = Vec::with_capacity(last - first);
        for slot in first..last {
            let seg = &self.segs[slot];
            let SegKind::Text(text) = &seg.kind else {
                return false;
            };
            let seg_end = self.segs.get(slot + 1).map_or(self.len, |seg| seg.start);
            let Some(from) = utf16_byte_offset(text, start.max(seg.start) - seg.start) else {
                return false;
            };
            let Some(to) = utf16_byte_offset(text, end.min(seg_end) - seg.start) else {
                return false;
            };
            cuts.push((slot, from, to));
        }
        if !self.splice_unit_text(start, end, "", None) {
            self.formatting_current = false;
        }
        for (slot, from, to) in cuts {
            let seg = &mut self.segs[slot];
            if let SegKind::Text(text) = &seg.kind {
                let mut replacement = text.to_string();
                replacement.replace_range(from..to, "");
                seg.kind = SegKind::Text(replacement.into());
            }
            seg.start = seg.start.min(start);
        }
        let units = end - start;
        for seg in &mut self.segs[last..] {
            seg.start -= units;
        }
        let mut slot = first;
        for _ in first..last {
            if matches!(&self.segs[slot].kind, SegKind::Text(text) if text.is_empty()) {
                self.segs.remove(slot);
            } else {
                slot += 1;
            }
        }
        self.len -= units;
        true
    }

    /// Whether a nonempty range contains only plain text units and splits no surrogate pair.
    pub(crate) fn is_text_range(&self, start: u32, end: u32) -> bool {
        if start >= end || end > self.len {
            return false;
        }
        let slot = self.segs.partition_point(|seg| seg.start <= start);
        slot > 0
            && self.segs[slot - 1..]
                .iter()
                .take_while(|seg| seg.start < end)
                .all(|seg| matches!(seg.kind, SegKind::Text(_)))
            && self.is_char_boundary(start)
            && self.is_char_boundary(end)
    }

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

