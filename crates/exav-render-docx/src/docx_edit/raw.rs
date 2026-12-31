// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Raw story mutations using UTF-16 story indices.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use exav_render_ooxml::shim::yrs::types::text::YChange;
use exav_render_ooxml::shim::yrs::types::{Attrs, Delta};
use exav_render_ooxml::shim::yrs::{
    Any, Assoc, ClientID, ID, In, IndexScope, Map, MapPrelim, MapRef, Out, ReadTxn, StickyIndex,
    Text, TextRef, TransactionMut,
};

use crate::docx_parse::paragraph_identity::parse_paragraph_id;

use crate::docx_edit::control_values::{guard_embed_insert, guard_embed_write};
use crate::docx_edit::identity::{OOXML_PARA_ID, PARA_ORIGIN, SOURCE_PARA_ID, SYNTHETIC};
use crate::docx_edit::op::{OpError, OpResult};
use crate::docx_edit::seed::SeedAttrs;
use crate::docx_edit::sticky_positions::sticky_index;
use crate::docx_edit::{
    COMMENTS, EditCtx, EditingDoc, KIND_KEY, PARA_ID, PILCROW_KIND, RAW_INLINES, anchor_value,
    is_pilcrow, map_string, out_len, raw_mark_value, story_ref,
};

/// One low-level story mutation. Indices are UTF-16 story units (every embed = 1).
#[derive(Clone, Debug, PartialEq)]
pub enum RawOp {
    /// Inserts text with explicit attributes.
    Insert {
        index: u32,
        text: String,
        attrs: Attrs,
    },
    /// Remove `len` units starting at `index` (text, embeds, or pilcrows alike).
    Delete { index: u32, len: u32 },
    /// Re-format `len` units at `index`; `Any::Null` values clear an attribute.
    Format { index: u32, len: u32, attrs: Attrs },
    /// Insert a map-backed embed at `index` with discriminator `kind` (`pilcrow`,
    /// `break`, `opaque`, …) and `payload` map entries. `attrs` are the embed's
    /// text-level formatting (usually just tracked-change stamps, if any). A
    /// pilcrow's `ooxmlParaId` binds its Word paragraph ID and is dropped when
    /// it is not one; its source identity and origin are seeding's to record.
    InsertEmbed {
        index: u32,
        kind: String,
        payload: Vec<(String, Any)>,
        attrs: Attrs,
    },
    /// Sets one key on the map-backed embed at the index. A pilcrow's Word
    /// paragraph ID, source identity and origin are schema-managed.
    SetEmbedAttr { index: u32, key: String, value: Any },
    /// Upserts a side-map comment with sticky UTF-16 ranges.
    SetComment {
        id: String,
        ranges: Vec<(u32, u32)>,
        author: String,
        date: String,
        body: Any,
    },
    /// Remove the side-map comment keyed by `id`. Errors when it does not exist.
    RemoveComment { id: String },
    /// Keeps an empty inline element of the source at `at` by one sticky anchor in the side map:
    /// `Assoc::After` sticks to the unit after it, `Assoc::Before` to the unit before it.
    /// `ordinal` is its source order among the story's kept elements.
    SetRawMark {
        id: String,
        at: u32,
        assoc: Assoc,
        ordinal: u32,
        xml: String,
    },
}

pub(crate) struct SeedRange {
    pub client: ClientID,
    pub clock: u32,
    pub len: u32,
}

fn valid_paragraph_id(value: &Any) -> bool {
    matches!(value, Any::String(id) if parse_paragraph_id(id).is_some())
}

/// Finds the map-backed embed sitting exactly at story `index`.
fn embed_at<T: ReadTxn>(story: &exav_render_ooxml::shim::yrs::TextRef, txn: &T, index: u32) -> OpResult<MapRef> {
    let mut offset = 0u32;
    for diff in story.diff(txn, YChange::identity) {
        if offset == index {
            if let Out::YMap(map) = diff.insert {
                return Ok(map);
            }
            break;
        }
        offset += out_len(&diff.insert);
        if offset > index {
            break;
        }
    }
    Err(OpError::OutOfBounds {
        index,
        len: story.len(txn),
    })
}

/// Refuses inserting a text content control that carries an authored value.
fn guard_inserted_values(ops: &[RawOp]) -> OpResult<()> {
    for op in ops {
        if let RawOp::InsertEmbed { kind, payload, .. } = op {
            guard_embed_insert(
                kind,
                payload.iter().map(|(key, value)| (key.as_str(), value)),
            )?;
        }
    }
    Ok(())
}

impl EditingDoc {
    pub(crate) fn apply_raw_story_batches(
        &self,
        batches: Vec<(String, Vec<RawOp>)>,
        ctx: &EditCtx,
    ) -> OpResult<()> {
        let _watch = self.watch_provenance(crate::docx_edit::provenance::WatchKind::All);
        self.apply_raw_seed_batches(batches, ctx).map(|_| ())
    }

    pub(crate) fn apply_raw_seed_batches(
        &self,
        batches: Vec<(String, Vec<RawOp>)>,
        ctx: &EditCtx,
    ) -> OpResult<HashMap<String, SeedRange>> {
        for (_, ops) in &batches {
            guard_inserted_values(ops)?;
        }
        let mut ranges = HashMap::new();
        {
            let mut txn = self.transact_for(ctx);
            let mut shared = SeedAttrs::for_seed();
            for (story_id, ops) in batches {
                let range = apply_raw_ops_to_story(
                    &mut txn,
                    &story_id,
                    ops,
                    true,
                    &mut Vec::new(),
                    &mut shared,
                )?;
                ranges
                    .entry(story_id)
                    .and_modify(|range| *range = None)
                    .or_insert(range);
            }
        }
        self.forget_seen();
        Ok(ranges
            .into_iter()
            .filter_map(|(story, range)| range.map(|range| (story, range)))
            .collect())
    }
}

struct InsertRun {
    deltas: Vec<Delta<In>>,
    /// The end of the last delta's text, not in it yet.
    tail: String,
    deterministic: bool,
    embeds: Vec<InsertedEmbed>,
    formats: BTreeMap<Arc<str>, Vec<FormatSpan>>,
    cursor: Option<u32>,
    seed_candidate: bool,
    seed_range: Option<SeedRange>,
}

struct InsertedEmbed {
    index: u32,
    kind: String,
    payload: Vec<(String, Any)>,
}

struct FormatSpan {
    index: u32,
    len: u32,
    value: Any,
}

impl InsertRun {
    fn new(deterministic: bool) -> Self {
        Self {
            deltas: Vec::new(),
            tail: String::new(),
            deterministic,
            embeds: Vec::new(),
            formats: BTreeMap::new(),
            cursor: None,
            seed_candidate: deterministic,
            seed_range: None,
        }
    }

    fn is_active(&self) -> bool {
        self.cursor.is_some()
    }

    fn is_contiguous(&self, index: u32) -> bool {
        self.cursor.is_none_or(|cursor| cursor == index)
    }

    fn attrs_match(trailing: &Option<Box<Attrs>>, attrs: &Attrs) -> bool {
        if attrs.is_empty() {
            trailing.is_none()
        } else {
            trailing.as_deref() == Some(attrs)
        }
    }

    fn trailing_text_attrs_match(&self, attrs: &Attrs) -> bool {
        match self.deltas.last() {
            Some(Delta::Inserted(In::Any(Any::String(_)), trailing)) => {
                Self::attrs_match(trailing, attrs)
            }
            _ => true,
        }
    }

    /// Puts the collected text into the last delta.
    fn settle_tail(&mut self) {
        if self.tail.is_empty() {
            return;
        }
        let tail = std::mem::take(&mut self.tail);
        if let Some(Delta::Inserted(In::Any(Any::String(last)), _)) = self.deltas.last_mut() {
            *last = if last.is_empty() {
                Arc::from(tail)
            } else {
                Arc::from(format!("{last}{tail}"))
            };
        }
    }

    fn flush(
        &mut self,
        story: &TextRef,
        txn: &mut TransactionMut<'_>,
        shared: &mut SeedAttrs,
    ) -> OpResult<()> {
        self.settle_tail();
        if !self.deltas.is_empty() {
            let range = if self.seed_candidate && story.len(txn) == 0 {
                let len = self.deltas.iter().try_fold(0u32, |len, delta| {
                    let inserted = match delta {
                        Delta::Inserted(In::Any(Any::String(text)), None) => {
                            u32::try_from(text.encode_utf16().count()).ok()?
                        }
                        Delta::Inserted(In::Map(map), None) if map.is_empty() => 1,
                        _ => return None,
                    };
                    len.checked_add(inserted)
                });
                len.filter(|len| self.cursor == Some(*len))
                    .map(|len| SeedRange {
                        client: txn.doc().client_id(),
                        clock: ReadTxn::store(txn).get_local_state(),
                        len,
                    })
            } else {
                None
            };
            story.apply_delta(txn, std::mem::take(&mut self.deltas));
            self.seed_range = range.filter(|range| {
                ReadTxn::store(txn)
                    .get_local_state()
                    .checked_sub(range.clock)
                    == Some(range.len)
                    && story.len(txn) == range.len
            });
            self.seed_candidate = false;
        }
        if self.deterministic {
            self.hydrate_embeds(story, txn, shared)?;
            self.apply_formats(story, txn);
        }
        self.cursor = None;
        Ok(())
    }

    fn start_delta(&mut self, index: u32) {
        if self.deltas.is_empty() && index > 0 {
            self.deltas.push(Delta::Retain(index, None));
        }
    }

    fn insert(&mut self, index: u32, text: String, attrs: Attrs) {
        let len = text.encode_utf16().count() as u32;
        self.cursor = Some(index + len);
        if len == 0 {
            return;
        }
        self.start_delta(index);
        if !self.deterministic {
            let attrs = (!attrs.is_empty()).then_some(Box::new(attrs));
            if let Some(Delta::Inserted(In::Any(Any::String(_)), trailing_attrs)) =
                self.deltas.last()
            {
                if trailing_attrs == &attrs {
                    self.tail.push_str(&text);
                    return;
                }
            }
            self.settle_tail();
            self.deltas.push(Delta::Inserted(
                In::Any(Any::String(Arc::from(""))),
                attrs,
            ));
            self.tail = text;
            return;
        }
        self.record_formats(index, len, attrs);
        if let Some(Delta::Inserted(In::Any(Any::String(_)), None)) = self.deltas.last() {
            self.tail.push_str(&text);
            return;
        }
        self.settle_tail();
        self.deltas
            .push(Delta::Inserted(In::Any(Any::String(Arc::from(""))), None));
        self.tail = text;
    }

    fn insert_embed(
        &mut self,
        index: u32,
        kind: String,
        payload: Vec<(String, Any)>,
        attrs: Attrs,
    ) {
        self.cursor = Some(index + 1);
        self.settle_tail();
        self.start_delta(index);
        if !self.deterministic {
            let entries = std::iter::once((KIND_KEY.to_owned(), Any::from(kind))).chain(payload);
            self.deltas.push(Delta::Inserted(
                In::Map(MapPrelim::from_iter(entries)),
                (!attrs.is_empty()).then_some(Box::new(attrs)),
            ));
            return;
        }
        self.record_formats(index, 1, attrs);
        self.embeds.push(InsertedEmbed {
            index,
            kind,
            payload,
        });
        self.deltas
            .push(Delta::Inserted(In::Map(MapPrelim::default()), None));
    }

    fn record_formats(&mut self, index: u32, len: u32, attrs: Attrs) {
        for (key, value) in attrs {
            let spans = self.formats.entry(key).or_default();
            if let Some(previous) = spans.last_mut()
                && previous.index + previous.len == index
                && previous.value == value
            {
                previous.len += len;
            } else {
                spans.push(FormatSpan { index, len, value });
            }
        }
    }

    fn hydrate_embeds(
        &mut self,
        story: &TextRef,
        txn: &mut TransactionMut<'_>,
        shared: &mut SeedAttrs,
    ) -> OpResult<()> {
        if self.embeds.is_empty() {
            return Ok(());
        }
        let embeds = std::mem::take(&mut self.embeds);
        let mut targets = Vec::with_capacity(embeds.len());
        let mut next = 0;
        let mut offset = 0;
        for diff in story.diff(txn, YChange::identity) {
            let len = out_len(&diff.insert);
            if next < embeds.len() && offset == embeds[next].index {
                let Out::YMap(map) = diff.insert else {
                    return Err(OpError::OutOfBounds {
                        index: offset,
                        len: story.len(txn),
                    });
                };
                targets.push(map);
                next += 1;
            }
            offset += len;
        }
        if targets.len() != embeds.len() {
            return Err(OpError::OutOfBounds {
                index: embeds[targets.len()].index,
                len: story.len(txn),
            });
        }
        for (map, embed) in targets.into_iter().zip(embeds) {
            map.insert(
                txn,
                shared.text(KIND_KEY.to_owned()),
                Any::String(shared.text(embed.kind)),
            );
            for (key, value) in embed.payload {
                map.insert(txn, shared.text(key), value);
            }
        }
        Ok(())
    }

    fn apply_formats(&mut self, story: &TextRef, txn: &mut TransactionMut<'_>) {
        for (key, spans) in std::mem::take(&mut self.formats) {
            let mut cursor = 0;
            let mut deltas: Vec<Delta<In>> = Vec::with_capacity(spans.len() * 2);
            for span in spans {
                if span.index > cursor {
                    deltas.push(Delta::Retain(span.index - cursor, None));
                }
                deltas.push(Delta::Retain(
                    span.len,
                    Some(Box::new(Attrs::from([(key.clone(), span.value)]))),
                ));
                cursor = span.index + span.len;
            }
            story.apply_delta(txn, deltas);
        }
    }
}

/// Applies `ops` to one story, collecting into `rekeyed` the pilcrows whose
/// `paraId` they set.
fn apply_raw_ops_to_story(
    txn: &mut TransactionMut<'_>,
    story_id: &str,
    ops: Vec<RawOp>,
    deterministic: bool,
    rekeyed: &mut Vec<MapRef>,
    shared: &mut SeedAttrs,
) -> OpResult<Option<SeedRange>> {
    let story = story_ref(txn, story_id).map_err(OpError::from)?;
    let mut run = InsertRun::new(deterministic);
    for mut op in ops {
        exav_render_ooxml::ooxml_opc::progress::tick();
        if let RawOp::InsertEmbed { kind, payload, .. } = &mut op
            && kind == PILCROW_KIND
        {
            payload.retain(|(key, value)| match key.as_str() {
                OOXML_PARA_ID => valid_paragraph_id(value),
                SOURCE_PARA_ID => deterministic && valid_paragraph_id(value),
                PARA_ORIGIN => deterministic && *value == Any::from(SYNTHETIC),
                _ => true,
            });
        }
        match op {
            RawOp::Insert { index, text, attrs }
                if run.is_contiguous(index)
                    && (deterministic
                        || text.is_empty()
                        || run.trailing_text_attrs_match(&attrs))
                    && (run.is_active() || is_utf16_boundary(&story, txn, index)) =>
            {
                if !run.is_active() {
                    guard_index(&story, txn, index)?;
                }
                run.insert(index, text, attrs);
            }
            RawOp::InsertEmbed {
                index,
                kind,
                payload,
                attrs,
            } if run.is_contiguous(index)
                && (deterministic || attrs.is_empty())
                && (run.is_active() || is_utf16_boundary(&story, txn, index)) =>
            {
                if !run.is_active() {
                    guard_index(&story, txn, index)?;
                }
                run.insert_embed(index, kind, payload, attrs);
            }
            op => {
                run.flush(&story, txn, shared)?;
                match &op {
                    RawOp::SetComment { .. }
                    | RawOp::RemoveComment { .. }
                    | RawOp::SetRawMark { .. } => {}
                    RawOp::Insert { .. } | RawOp::InsertEmbed { .. } => {
                        run.seed_candidate = false;
                        run.seed_range = None;
                    }
                    _ => run.seed_range = None,
                }
                apply_raw_op_absolute(
                    txn,
                    &story,
                    story_id,
                    op,
                    deterministic,
                    run.seed_range.as_ref(),
                    rekeyed,
                )?;
            }
        }
    }
    run.flush(&story, txn, shared)?;
    Ok(run.seed_range)
}

fn is_utf16_boundary<T: ReadTxn>(story: &TextRef, txn: &T, index: u32) -> bool {
    let mut offset = 0;
    for diff in story.diff(txn, YChange::identity) {
        if index == offset {
            return true;
        }
        if let Out::Any(Any::String(text)) = &diff.insert {
            for ch in text.chars() {
                offset += ch.len_utf16() as u32;
                if index == offset {
                    return true;
                }
                if index < offset {
                    return false;
                }
            }
        } else {
            offset += out_len(&diff.insert);
            if index < offset {
                return false;
            }
        }
    }
    index == offset
}

fn apply_raw_op_absolute(
    txn: &mut TransactionMut<'_>,
    story: &TextRef,
    story_id: &str,
    op: RawOp,
    seeding: bool,
    seed_range: Option<&SeedRange>,
    rekeyed: &mut Vec<MapRef>,
) -> OpResult<()> {
    match op {
        RawOp::Insert { index, text, attrs } => {
            guard_index(story, txn, index)?;
            story.insert_with_attributes(txn, index, &text, attrs);
        }
        RawOp::Delete { index, len } => {
            guard_range(story, txn, index, len)?;
            story.remove_range(txn, index, len);
        }
        RawOp::Format { index, len, attrs } => {
            guard_range(story, txn, index, len)?;
            if len > 0 {
                story.format(txn, index, len, attrs);
            }
        }
        RawOp::InsertEmbed {
            index,
            kind,
            payload,
            attrs,
        } => {
            guard_index(story, txn, index)?;
            let embed = story.insert_embed_with_attributes(txn, index, MapPrelim::default(), attrs);
            embed.insert(txn, KIND_KEY, kind.as_str());
            for (key, value) in payload {
                embed.insert(txn, key, value);
            }
        }
        RawOp::SetEmbedAttr { index, key, value } => {
            let embed = embed_at(story, txn, index)?;
            if is_pilcrow(&embed, txn) {
                if matches!(key.as_str(), OOXML_PARA_ID | SOURCE_PARA_ID | PARA_ORIGIN) {
                    return Err(OpError::ReservedKey(key));
                }
                if key == PARA_ID
                    && map_string(&embed, txn, PARA_ID).map(Any::from) != Some(value.clone())
                {
                    rekeyed.push(embed.clone());
                }
            }
            let retyped = guard_embed_write(&embed, txn, [(key.as_str(), &value)])?;
            embed.insert(txn, key, value);
            if retyped {
                embed.remove(txn, "value");
            }
        }
        RawOp::SetComment {
            id,
            ranges,
            author,
            date,
            body,
        } => {
            if ranges.is_empty() {
                return Err(OpError::InvalidComment(
                    "at least one anchored range is required".into(),
                ));
            }
            let mut anchors = Vec::with_capacity(ranges.len());
            for (start, end) in ranges {
                let len = end
                    .checked_sub(start)
                    .filter(|len| *len > 0)
                    .ok_or(OpError::InvalidRange { start, end })?;
                guard_range(story, txn, start, len)?;
                let (start_anchor, end_anchor) = if let Some(range) = seed_range
                    && end <= range.len
                {
                    let anchors = (
                        StickyIndex::new(
                            IndexScope::Relative(ID::new(range.client, range.clock + start)),
                            Assoc::After,
                        ),
                        StickyIndex::new(
                            IndexScope::Relative(ID::new(range.client, range.clock + end - 1)),
                            Assoc::Before,
                        ),
                    );
                    debug_assert_eq!(
                        (Some(&anchors.0), Some(&anchors.1)),
                        (
                            sticky_index(story, txn, start, Assoc::After).as_ref(),
                            sticky_index(story, txn, end, Assoc::Before).as_ref()
                        )
                    );
                    anchors
                } else {
                    let start_anchor =
                        sticky_index(story, txn, start, Assoc::After).ok_or_else(|| {
                            OpError::InvalidComment("start anchor could not be made".into())
                        })?;
                    let end_anchor =
                        sticky_index(story, txn, end, Assoc::Before).ok_or_else(|| {
                            OpError::InvalidComment("end anchor could not be made".into())
                        })?;
                    (start_anchor, end_anchor)
                };
                anchors.push(anchor_value(story_id, &start_anchor, &end_anchor));
            }
            let comments = txn
                .get_map(COMMENTS)
                .expect("comments root is declared by EditingDoc::new");
            if seeding
                && let Some(seeded) = comments
                    .get(txn, id.as_str())
                    .and_then(|value| value.cast::<MapRef>().ok())
            {
                if let Some(Out::Any(Any::Array(earlier))) = seeded.get(txn, "anchors") {
                    anchors.splice(0..0, earlier.iter().cloned());
                }
                seeded.insert(txn, "anchors", Any::Array(Arc::from(anchors)));
                return Ok(());
            }
            let comment = comments.insert(txn, id.as_str(), MapPrelim::default());
            comment.insert(txn, "author", author.as_str());
            comment.insert(txn, "date", date.as_str());
            comment.insert(txn, "parentId", Any::Null);
            comment.insert(txn, "done", false);
            comment.insert(txn, "body", body);
            comment.insert(txn, "anchors", Any::Array(Arc::from(anchors)));
        }
        RawOp::RemoveComment { id } => {
            let comments = txn
                .get_map(COMMENTS)
                .expect("comments root is declared by EditingDoc::new");
            if comments.remove(txn, &id).is_none() {
                return Err(OpError::UnknownComment(id));
            }
        }
        RawOp::SetRawMark {
            id,
            at,
            assoc,
            ordinal,
            xml,
        } => {
            guard_index(story, txn, at)?;
            let seeded = seed_range.and_then(|range| {
                let clock = match assoc {
                    Assoc::After if at < range.len => range.clock + at,
                    Assoc::Before if at > 0 && at <= range.len => range.clock + at - 1,
                    _ => return None,
                };
                Some(StickyIndex::new(
                    IndexScope::Relative(ID::new(range.client, clock)),
                    assoc,
                ))
            });
            debug_assert!(seeded.is_none() || seeded == sticky_index(story, txn, at, assoc));
            let anchor = match seeded {
                Some(anchor) => Some(anchor),
                None => sticky_index(story, txn, at, assoc),
            };
            let Some(anchor) = anchor else {
                return Err(OpError::OutOfBounds {
                    index: at,
                    len: story.len(txn),
                });
            };
            let marks = txn
                .get_map(RAW_INLINES)
                .expect("raw inlines root is declared by EditingDoc::new");
            marks.insert(
                txn,
                id.as_str(),
                raw_mark_value(story_id, &anchor, ordinal, &xml),
            );
        }
    }
    Ok(())
}

fn guard_index<T: ReadTxn>(story: &exav_render_ooxml::shim::yrs::TextRef, txn: &T, index: u32) -> OpResult<()> {
    if index <= story.len(txn) {
        Ok(())
    } else {
        Err(OpError::OutOfBounds {
            index,
            len: story.len(txn),
        })
    }
}

fn guard_range<T: ReadTxn>(story: &exav_render_ooxml::shim::yrs::TextRef, txn: &T, index: u32, len: u32) -> OpResult<()> {
    let story_len = story.len(txn);
    if index.checked_add(len).is_some_and(|end| end <= story_len) {
        Ok(())
    } else {
        Err(OpError::OutOfBounds {
            index: index.saturating_add(len),
            len: story_len,
        })
    }
}

