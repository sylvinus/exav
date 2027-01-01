// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;

use serde_json::Value;
use exav_render_ooxml::shim::yrs::branch::{Branch, BranchID, BranchPtr};
use exav_render_ooxml::shim::yrs::types::Attrs;
use exav_render_ooxml::shim::yrs::types::text::YChange;
use exav_render_ooxml::shim::yrs::{
    Any, Assoc, ClientID, Doc, ID, IdSet, IndexedSequence, Map, MapRef, Out, ReadTxn, Snapshot,
    StateVector, StickyIndex, Text, TextRef, Transact,
};

use crate::pptx_edit::deck::{SourceImport, map_string};
use crate::pptx_edit::story::style_from_attrs;
use crate::pptx_edit::{
    BOOTSTRAP_CLIENT_ID, DeckSession, DeckSnapshot, EditError, EditResult, META, MIGRATE_ORIGIN,
    PARA_ID, ShapeSnapshot, StorySnapshot, TextStyle,
};

#[derive(Clone, Copy)]
pub(crate) enum SourceProperty {
    Baseline,
    Spacing,
    Kern,
    Caps,
    Strike,
    Color,
}

impl SourceProperty {
    /// The pending flag, the package keys the source restores, and the run attribute.
    fn keys(self) -> (&'static str, &'static [&'static str], &'static str) {
        match self {
            Self::Baseline => ("baselinesPendingSource", &["baselinePct"], "baseline"),
            Self::Spacing => ("spacingPendingSource", &["spacingPt"], "spacing"),
            Self::Kern => ("kernPendingSource", &["kernPt"], "kern"),
            Self::Caps => ("capsPendingSource", &["caps"], "caps"),
            Self::Strike => ("strikePendingSource", &["strike"], "strike"),
            Self::Color => (
                "colorsPendingSource",
                &["colorMap", "colorMapOverride"],
                "color",
            ),
        }
    }

    fn value(self, style: &TextStyle) -> Option<Any> {
        match self {
            Self::Baseline => style.baseline_pct.map(Any::Number),
            Self::Spacing => style.spacing_pt.map(Any::Number),
            Self::Kern => style.kern_pt.map(Any::Number),
            Self::Caps => style.caps.map(|caps| Any::from(caps.as_attribute())),
            Self::Strike => style.strike.as_deref().map(Any::from),
            Self::Color => style.color.as_deref().map(Any::from),
        }
    }
}

/// Characters a pass could not recover, by story, as `(client, clock)`.
type Unresolved = BTreeMap<String, Vec<(u64, u32)>>;

/// Which stories a pass still has to recover: all of them after migration, or
/// only the characters an earlier pass left unresolved.
enum Pending {
    All,
    Only(Unresolved),
}

/// The run attribute, baseline or spacing, whose recovery from the source left
/// characters unresolved, still in the deck, that a save would strip it from.
/// Caps and colours were never kept before, so their unresolved characters save
/// as they are.
pub(crate) fn unrecovered_attribute(doc: &Doc, snapshot: &DeckSnapshot) -> Option<&'static str> {
    let txn = doc.transact();
    let meta = txn.get_map(META)?;
    let mut live = HashMap::new();
    for slide in &snapshot.slides {
        collect_stories(&slide.shapes, &mut live);
    }
    [SourceProperty::Baseline, SourceProperty::Spacing]
        .into_iter()
        .map(SourceProperty::keys)
        .find(|(pending_key, ..)| match meta.get(&txn, pending_key) {
            Some(Out::Any(Any::String(json))) => {
                serde_json::from_str::<Unresolved>(&json).map_or(true, |stories| {
                    stories
                        .iter()
                        .filter(|(id, _)| live.contains_key(id.as_str()))
                        .flat_map(|(_, items)| items)
                        .any(|&(client, clock)| alive(&txn, ID::new(ClientID::new(client), clock)))
                })
            }
            _ => false,
        })
        .map(|(_, _, attribute)| attribute)
}

/// Whether the character `id` is still in its story rather than deleted.
fn alive<T: ReadTxn>(txn: &T, id: ID) -> bool {
    StickyIndex::from_id(id, Assoc::After)
        .get_offset(txn)
        .is_some_and(|offset| {
            TextRef::from(offset.branch.clone())
                .sticky_index(txn, offset.index, Assoc::After)
                .and_then(|index| index.id().copied())
                == Some(id)
        })
}

#[derive(Clone, Copy, PartialEq)]
enum Token {
    Char(char),
    Paragraph(usize),
    Break,
}

struct SourceToken {
    token: Token,
    value: Option<Any>,
    legacy: Option<Any>,
}

/// A story's live content, read once per attachment and shared by every pass.
struct Story {
    text: TextRef,
    /// The clock of the item holding the story, when the seed created it.
    seed: Option<u32>,
    units: Vec<Unit>,
    styles: Vec<TextStyle>,
}

/// A character with the item that holds it, or a paragraph end.
struct Unit {
    token: Token,
    start: u32,
    end: u32,
    id: Option<ID>,
    style: usize,
}

/// A story as the seed wrote it: its tokens, by clock relative to the story.
struct Replayed {
    tokens: Vec<Token>,
    positions: HashMap<u32, usize>,
}

/// What the recovery passes of one attachment share.
#[derive(Default)]
pub(crate) struct RecoveryCache {
    visible: Option<Visible>,
    stories: HashMap<String, Option<Story>>,
    replay: Option<(Doc, Snapshot)>,
    replayed: HashMap<String, Option<Replayed>>,
}

/// The doc's state as a snapshot yrs 0.27.3 can split, which leaves out clients
/// with at most two clock ticks, and those clients' characters, located by id.
/// It carries no deletions: collected items hold no text, and anything a
/// snapshot shows that the plain diff does not fails the merge in `read_story`.
struct Visible {
    snapshot: Snapshot,
    tiny: Vec<(BranchPtr, u32, ID)>,
}

impl RecoveryCache {
    /// The story's live content and its replayed seed, the stored package
    /// seeded again to reproduce the legacy seed's ids.
    fn story(
        &mut self,
        doc: &Doc,
        package: &crate::pptx_parse::PptxPackage,
        story_id: &str,
    ) -> EditResult<Option<(&Story, Option<&Replayed>)>> {
        if self.replay.is_none() {
            #[cfg(any())]
            crate::pptx_edit::test_counters::bump(|work| work.replay_seeds += 1);
            let replay = crate::pptx_edit::doc_with_client_id(BOOTSTRAP_CLIENT_ID);
            crate::pptx_edit::deck::seed_doc(&replay, package, "")?;
            let state = replay.transact().state_vector();
            self.replay = Some((replay, Snapshot::new(state, IdSet::new())));
        }
        if !self.stories.contains_key(story_id) {
            let visible = self.visible.get_or_insert_with(|| visible(doc));
            let story = read_story(doc, story_id, visible);
            self.stories.insert(story_id.to_owned(), story);
        }
        if let Some((replay, snapshot)) = &self.replay {
            self.replayed
                .entry(story_id.to_owned())
                .or_insert_with(|| read_replayed(replay, snapshot, story_id));
        }
        Ok(self.stories[story_id]
            .as_ref()
            .map(|story| (story, self.replayed[story_id].as_ref())))
    }
}

fn visible(doc: &Doc) -> Visible {
    #[cfg(any())]
    crate::pptx_edit::test_counters::bump(|work| work.visible_builds += 1);
    let txn = doc.transact();
    let mut state = StateVector::default();
    let mut tiny = Vec::new();
    for (&client, &clock) in txn.state_vector().iter() {
        if clock > 2 {
            state.set_max(client, clock);
            continue;
        }
        for clock in 0..clock {
            let id = ID::new(client, clock);
            if let Some(offset) = StickyIndex::from_id(id, Assoc::After).get_offset(&txn)
                && TextRef::from(offset.branch.clone())
                    .sticky_index(&txn, offset.index, Assoc::After)
                    .and_then(|index| index.id().copied())
                    == Some(id)
            {
                tiny.push((offset.branch, offset.index, id));
            }
        }
    }
    Visible {
        snapshot: Snapshot::new(state, IdSet::new()),
        tiny,
    }
}

fn read_story(doc: &Doc, story_id: &str, visible: &Visible) -> Option<Story> {
    #[cfg(any())]
    crate::pptx_edit::test_counters::bump(|work| work.story_reads += 1);
    let mut txn = doc.transact_mut_with(MIGRATE_ORIGIN);
    let text = txn
        .get_map(crate::pptx_edit::STORIES)?
        .get(&txn, story_id)?
        .cast::<TextRef>()
        .ok()?;
    let seed = match <TextRef as AsRef<Branch>>::as_ref(&text).id() {
        BranchID::Nested(id) if id.client == ClientID::new(BOOTSTRAP_CLIENT_ID) => Some(id.clock),
        _ => None,
    };
    let mut identified = Vec::new();
    for diff in text.diff_range(
        &mut txn,
        Some(&visible.snapshot),
        Some(&Snapshot::default()),
        YChange::identity,
    ) {
        match (&diff.insert, diff.ychange) {
            (Out::Any(Any::String(chunk)), Some(change)) => {
                let mut clock = change.id.clock;
                for unit in chunk.chars() {
                    identified.push(Some((unit, ID::new(change.id.client, clock))));
                    clock += unit.len_utf16() as u32;
                }
            }
            _ => identified.push(None),
        }
    }
    let branch = BranchPtr::from(<TextRef as AsRef<Branch>>::as_ref(&text));
    let tiny: HashMap<_, _> = visible
        .tiny
        .iter()
        .filter(|(owner, ..)| *owner == branch)
        .map(|(_, index, id)| (*index, *id))
        .collect();
    let prefix = format!("para:{story_id}:");
    let mut identified = identified.into_iter();
    let mut matched = true;
    let mut units = Vec::new();
    let mut styles = Vec::new();
    let mut offset = 0;
    for diff in text.diff(&txn, YChange::identity) {
        match &diff.insert {
            Out::Any(Any::String(chunk)) => {
                styles.push(style_from_attrs(diff.attributes.as_deref()));
                for unit in chunk.chars() {
                    let end = offset + unit.len_utf16() as u32;
                    let id = match tiny.get(&offset) {
                        Some(id) => Some(*id),
                        None => match identified.next() {
                            Some(Some((found, id))) if found == unit => Some(id),
                            _ => {
                                matched = false;
                                None
                            }
                        },
                    };
                    units.push(Unit {
                        token: Token::Char(unit),
                        start: offset,
                        end,
                        id,
                        style: styles.len() - 1,
                    });
                    offset = end;
                }
            }
            other => {
                matched &= matches!(identified.next(), Some(None));
                let (token, id) = match other {
                    Out::YMap(pilcrow) => (pilcrow_token(pilcrow, &txn, &prefix), item_id(pilcrow)),
                    _ => (Token::Break, None),
                };
                units.push(Unit {
                    token,
                    start: offset,
                    end: offset + 1,
                    id,
                    style: 0,
                });
                offset += 1;
            }
        }
    }
    if !matched || identified.next().is_some() {
        for unit in units
            .iter_mut()
            .filter(|unit| matches!(unit.token, Token::Char(_)))
        {
            unit.id = text
                .sticky_index(&txn, unit.start, Assoc::After)
                .and_then(|index| index.id().copied());
        }
    }
    Some(Story {
        text,
        seed,
        units,
        styles,
    })
}

fn read_replayed(replay: &Doc, snapshot: &Snapshot, story_id: &str) -> Option<Replayed> {
    #[cfg(any())]
    crate::pptx_edit::test_counters::bump(|work| work.replayed_reads += 1);
    let mut txn = replay.transact_mut();
    let text = txn
        .get_map(crate::pptx_edit::STORIES)?
        .get(&txn, story_id)?
        .cast::<TextRef>()
        .ok()?;
    let BranchID::Nested(base) = <TextRef as AsRef<Branch>>::as_ref(&text).id() else {
        return None;
    };
    let prefix = format!("para:{story_id}:");
    let mut tokens = Vec::new();
    let mut positions = HashMap::new();
    for diff in text.diff_range(
        &mut txn,
        Some(snapshot),
        Some(&Snapshot::default()),
        YChange::identity,
    ) {
        match (&diff.insert, diff.ychange) {
            (Out::Any(Any::String(chunk)), Some(change)) => {
                let mut clock = change.id.clock;
                for unit in chunk.chars() {
                    positions.insert(clock - base.clock, tokens.len());
                    tokens.push(Token::Char(unit));
                    clock += unit.len_utf16() as u32;
                }
            }
            (Out::YMap(pilcrow), _) => {
                if let Some(id) = item_id(pilcrow) {
                    positions.insert(id.clock - base.clock, tokens.len());
                }
                tokens.push(pilcrow_token(pilcrow, &txn, &prefix));
            }
            _ => tokens.push(Token::Break),
        }
    }
    Some(Replayed { tokens, positions })
}

fn item_id(pilcrow: &MapRef) -> Option<ID> {
    match <MapRef as AsRef<Branch>>::as_ref(pilcrow).id() {
        BranchID::Nested(id) => Some(id),
        BranchID::Root(_) => None,
    }
}

fn pilcrow_token<T: ReadTxn>(pilcrow: &MapRef, txn: &T, prefix: &str) -> Token {
    map_string(pilcrow, txn, PARA_ID)
        .and_then(|id| id.strip_prefix(prefix)?.parse().ok())
        .map_or(Token::Break, Token::Paragraph)
}

fn push_range(ranges: &mut Vec<(u32, u32, Any)>, unit: &Unit, candidate: &SourceToken) {
    let value = candidate.value.clone().unwrap_or(Any::Null);
    match ranges.last_mut() {
        Some((_, end, last)) if *end == unit.start && *last == value => *end = unit.end,
        _ => ranges.push((unit.start, unit.end, value)),
    }
}

fn earliest(window: &[SourceToken], stretch: &[(&Unit, Option<Any>)]) -> Option<Vec<usize>> {
    let mut positions = Vec::with_capacity(stretch.len());
    let mut next = 0;
    for (unit, _) in stretch {
        next += window[next..]
            .iter()
            .position(|source| source.token == unit.token)?;
        positions.push(next);
        next += 1;
    }
    Some(positions)
}

fn collect_stories<'a>(
    shapes: &'a [ShapeSnapshot],
    stories: &mut HashMap<&'a str, &'a StorySnapshot>,
) {
    for shape in shapes {
        for story in &shape.text_stories {
            stories.insert(&story.id, story);
        }
        if let Some(structure) = &shape.table_structure {
            for (key, story) in structure.story_keys.iter().zip(&shape.text_stories) {
                stories.insert(key, story);
            }
        }
        collect_stories(&shape.children, stories);
    }
}

