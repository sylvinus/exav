//! The document's content. Everything lives in three arenas addressed by index, so
//! there are no reference cycles and nothing is dropped recursively.
//!
//! A sequence (text or array) is a linked list of items, the same items yrs would
//! make, format marks included. The list is cut into chunks which each keep their
//! length and net formatting, so that finding a position skips whole chunks.

use std::cell::{RefCell, RefMut};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use super::Any;
use super::ids::{ClientID, ID, IdSet, StateVector};
use super::shared::{Attrs, Branch, BranchID, Kind};
use super::txn::{OffsetKind, RegistryRef};

/// A chunk is halved when it grows past this many items.
const CHUNK_MAX: u32 = 64;

#[derive(Debug)]
pub enum Content {
    Str(Piece),
    /// An object embedded in a text.
    Embed(Any),
    /// An array element or a map value.
    Value(Any),
    Type(u32),
    Format(Arc<str>, Any),
    /// A deleted item whose content was collected.
    Gone,
}

impl Content {
    pub fn is_countable(&self) -> bool {
        !matches!(self, Content::Format(..))
    }
}

/// Part of an inserted string. The parts it is split into share it: a run after
/// the other formatted in a long paragraph would copy the rest each time.
#[derive(Debug)]
pub struct Piece {
    whole: Arc<str>,
    from: usize,
    to: usize,
}

impl Piece {
    pub fn new(text: String) -> Self {
        let to = text.len();
        Self {
            whole: text.into(),
            from: 0,
            to,
        }
    }

    /// Keeps the first `bytes` and returns the rest.
    fn split_off(&mut self, bytes: usize) -> Self {
        let at = self.from + bytes;
        let to = std::mem::replace(&mut self.to, at);
        Self {
            whole: self.whole.clone(),
            from: at,
            to,
        }
    }
}

impl std::ops::Deref for Piece {
    type Target = str;

    fn deref(&self) -> &str {
        &self.whole[self.from..self.to]
    }
}

#[derive(Debug)]
pub struct Item {
    pub id: ID,
    /// Clocks taken: UTF-16 units for a string, 1 for anything else.
    pub len: u32,
    /// Length in the document's offset kind.
    pub units: u32,
    pub content: Content,
    pub parent: u32,
    /// The map key, for a map entry.
    pub key: Option<Arc<str>>,
    /// The entry this one replaced under the same key.
    pub older: Option<u32>,
    pub prev: Option<u32>,
    pub next: Option<u32>,
    pub chunk: u32,
    pub deleted: bool,
    /// Inside a deleted shared type that was garbage collected.
    pub collected: bool,
}

#[derive(Debug, Default)]
pub struct Chunk {
    pub first: u32,
    pub count: u32,
    /// Live length in the document's offset kind.
    pub units: u32,
    /// For each key, the last live format item of the chunk.
    pub formats: Vec<u32>,
    /// Where the chunk stands in its branch.
    pub place: u32,
}

/// For each key in force, the format item that set it.
type Marks = HashMap<Arc<str>, u32>;

/// What is in force before a chunk.
#[derive(Debug, Clone, Default)]
pub struct Start {
    pub units: u32,
    pub marks: Arc<Marks>,
}

#[cfg(test)]
thread_local! {
    /// Chunks and items walked to find positions, for the tests of how it grows.
    pub static STEPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[inline]
fn step() {
    #[cfg(test)]
    STEPS.with(|steps| steps.set(steps.get() + 1));
}

#[derive(Debug)]
pub struct BranchData {
    pub handle: Branch,
    /// The item holding this type; `None` for a root.
    pub item: Option<u32>,
    pub head: Option<u32>,
    pub tail: Option<u32>,
    pub chunks: Vec<u32>,
    /// What is in force before each of the first chunks, and after the last
    /// one once all are there. Filled as positions are looked up, and cut back
    /// to a chunk when it changes, so that work at the end stays cheap.
    pub starts: RefCell<Vec<Start>>,
    pub map: BTreeMap<Arc<str>, u32>,
    /// Live length in the offset kind.
    pub content_len: u32,
}

#[derive(Debug)]
pub struct Store {
    pub client: ClientID,
    pub offset_kind: OffsetKind,
    pub skip_gc: bool,
    pub items: Vec<Item>,
    pub chunks: Vec<Chunk>,
    pub branches: Vec<BranchData>,
    pub roots: BTreeMap<Arc<str>, u32>,
    /// Item by client and first clock.
    pub clocks: HashMap<ClientID, BTreeMap<u32, u32>>,
    pub state: StateVector,
    /// Every item ever deleted.
    pub deleted: IdSet,
    /// From a deleted item to a later one of its sequence with only deleted
    /// items between them.
    pub skips: HashMap<u32, u32>,
}

pub fn str_units(s: &str, kind: OffsetKind) -> u32 {
    // A one-byte string is one unit either way.
    match kind {
        _ if s.len() == 1 => 1,
        OffsetKind::Bytes => s.len() as u32,
        OffsetKind::Utf16 => utf16_len(s),
    }
}

pub fn utf16_len(s: &str) -> u32 {
    s.chars().map(|c| c.len_utf16() as u32).sum()
}

/// The byte and UTF-16 lengths of the shortest prefix of whole characters covering
/// `offset` units. An offset inside a character moves to its end.
fn cut(s: &str, offset: u32, kind: OffsetKind) -> (usize, u32) {
    let (mut bytes, mut utf16, mut units) = (0, 0, 0);
    for c in s.chars() {
        if units >= offset {
            break;
        }
        bytes += c.len_utf8();
        utf16 += c.len_utf16() as u32;
        units += match kind {
            OffsetKind::Bytes => c.len_utf8() as u32,
            OffsetKind::Utf16 => c.len_utf16() as u32,
        };
    }
    (bytes, utf16)
}

/// Applies one format mark to the attributes in force.
pub fn apply_format(attrs: &mut Attrs, key: &Arc<str>, value: &Any) {
    if *value == Any::Null {
        attrs.remove(key);
    } else {
        attrs.insert(key.clone(), value.clone());
    }
}

/// A place in a sequence: before `right`, or at the end.
#[derive(Debug)]
pub struct Position {
    pub branch: u32,
    pub right: Option<u32>,
    /// The formatting in force, or `None` if no format mark has been seen.
    pub attrs: Option<Attrs>,
}

impl Store {
    /// The next clock of the document's own client.
    pub fn get_local_state(&self) -> u32 {
        self.state.get(&self.client)
    }

    pub fn left_of(&self, pos: &Position) -> Option<u32> {
        match pos.right {
            Some(right) => self.items[right as usize].prev,
            None => self.branches[pos.branch as usize].tail,
        }
    }

    /// Moves `pos` past the deleted items in front of it. Marks replaced at the
    /// end of a text pile up there, so the run is remembered, not walked anew
    /// by each operation.
    pub fn skip_deleted(&mut self, pos: &mut Position) {
        let Some(from) = pos.right.filter(|&at| self.items[at as usize].deleted) else {
            return;
        };
        let mut last = from;
        loop {
            step();
            if let Some(&to) = self.skips.get(&last) {
                last = to;
            }
            match self.items[last as usize].next {
                Some(next) if self.items[next as usize].deleted => last = next,
                _ => break,
            }
        }
        if last != from {
            self.skips.insert(from, last);
        }
        pos.right = self.items[last as usize].next;
    }

    /// Steps over `pos.right`; false at the end.
    pub fn forward(&self, pos: &mut Position) -> bool {
        let Some(right) = pos.right else {
            return false;
        };
        step();
        let item = &self.items[right as usize];
        if !item.deleted
            && let Content::Format(key, value) = &item.content
        {
            apply_format(pos.attrs.get_or_insert_default(), key, value);
        }
        pos.right = item.next;
        true
    }

    pub fn new_branch(&mut self, mut handle: Branch, item: Option<u32>) -> u32 {
        let idx = self.branches.len() as u32;
        handle.idx = idx;
        self.branches.push(BranchData {
            handle,
            item,
            head: None,
            tail: None,
            chunks: Vec::new(),
            starts: RefCell::default(),
            map: BTreeMap::new(),
            content_len: 0,
        });
        idx
    }

    pub fn root(&mut self, name: Arc<str>, kind: Kind, registry: &RegistryRef) -> u32 {
        if let Some(&idx) = self.roots.get(&name) {
            return idx;
        }
        let handle = Branch::new(kind, BranchID::Root(name.clone()), registry.clone());
        let idx = self.new_branch(handle, None);
        self.roots.insert(name, idx);
        idx
    }

    pub fn item_index(&self, id: &ID) -> Option<u32> {
        let (_, &idx) = self
            .clocks
            .get(&id.client)?
            .range(..=id.clock)
            .next_back()?;
        let item = &self.items[idx as usize];
        (id.clock - item.id.clock < item.len).then_some(idx)
    }

    /// Appends an unlinked item and registers its id.
    pub fn add_item(&mut self, item: Item) -> u32 {
        let idx = self.items.len() as u32;
        let id = item.id;
        self.state.set_max(id.client, id.clock + item.len);
        self.clocks
            .entry(id.client)
            .or_default()
            .insert(id.clock, idx);
        self.items.push(item);
        idx
    }

    /// Links item `idx` after `prev` in its parent's sequence, at the start if `None`.
    pub fn link_after(&mut self, idx: u32, prev: Option<u32>) {
        let branch = self.items[idx as usize].parent as usize;
        let next = match prev {
            Some(prev) => self.items[prev as usize].next,
            None => self.branches[branch].head,
        };
        // Linked inside a run of deleted items, it could be jumped over.
        let gone = |at: Option<u32>| at.is_some_and(|at| self.items[at as usize].deleted);
        if gone(prev) && gone(next) {
            self.skips.clear();
        }
        let chunk = match prev.or(next) {
            Some(neighbour) => self.items[neighbour as usize].chunk,
            None => {
                let chunk = self.chunks.len() as u32;
                self.chunks.push(Chunk {
                    place: self.branches[branch].chunks.len() as u32,
                    ..Chunk::default()
                });
                self.branches[branch].chunks.push(chunk);
                chunk
            }
        };
        let item = &mut self.items[idx as usize];
        item.prev = prev;
        item.next = next;
        item.chunk = chunk;
        match prev {
            Some(prev) => self.items[prev as usize].next = Some(idx),
            None => {
                self.branches[branch].head = Some(idx);
                self.chunks[chunk as usize].first = idx;
            }
        }
        match next {
            Some(next) => self.items[next as usize].prev = Some(idx),
            None => self.branches[branch].tail = Some(idx),
        }
        self.chunks[chunk as usize].count += 1;
        let item = &self.items[idx as usize];
        if matches!(item.content, Content::Format(..)) {
            self.summarise(chunk);
        } else if !item.deleted {
            self.chunks[chunk as usize].units += item.units;
            self.changed_from(chunk);
        }
        if self.chunks[chunk as usize].count > CHUNK_MAX {
            self.halve(branch, chunk);
        }
    }

    fn halve(&mut self, branch: usize, chunk: u32) {
        let count = self.chunks[chunk as usize].count;
        let keep = count / 2;
        let mut at = self.chunks[chunk as usize].first;
        for _ in 0..keep {
            // `count` items are linked from `first`.
            at = self.items[at as usize].next.expect("chunk item");
        }
        let new = self.chunks.len() as u32;
        self.chunks.push(Chunk {
            first: at,
            count: count - keep,
            ..Chunk::default()
        });
        self.chunks[chunk as usize].count = keep;
        let mut next = Some(at);
        for _ in keep..count {
            let idx = next.expect("chunk item");
            self.items[idx as usize].chunk = new;
            next = self.items[idx as usize].next;
        }
        let place = self.chunks[chunk as usize].place as usize + 1;
        let order = &mut self.branches[branch].chunks;
        order.insert(place, new);
        for (at, &moved) in order.iter().enumerate().skip(place) {
            self.chunks[moved as usize].place = at as u32;
        }
        self.summarise(chunk);
        self.summarise(new);
    }

    /// Recomputes a chunk's length and formats from its items.
    pub fn summarise(&mut self, chunk: u32) {
        let c = &self.chunks[chunk as usize];
        let mut next = Some(c.first);
        let mut units = 0;
        let mut formats: Vec<u32> = Vec::new();
        for _ in 0..c.count {
            let idx = next.expect("chunk item");
            let item = &self.items[idx as usize];
            next = item.next;
            if item.deleted {
                continue;
            }
            match &item.content {
                Content::Format(key, _) => {
                    let same = formats.iter_mut().find(|f| {
                        matches!(&self.items[**f as usize].content,
                            Content::Format(other, _) if other == key)
                    });
                    match same {
                        Some(slot) => *slot = idx,
                        None => formats.push(idx),
                    }
                }
                _ => units += item.units,
            }
        }
        let c = &mut self.chunks[chunk as usize];
        c.units = units;
        c.formats = formats;
        self.changed_from(chunk);
    }

    /// Forgets what was known to be in force after the start of `chunk`.
    fn changed_from(&mut self, chunk: u32) {
        let c = &self.chunks[chunk as usize];
        let branch = self.items[c.first as usize].parent as usize;
        let known = c.place as usize + 1;
        self.branches[branch].starts.get_mut().truncate(known);
    }

    /// The starts of `branch`, extended while `more` asks for the next one.
    fn starts(&self, branch: u32, more: impl Fn(&[Start]) -> bool) -> RefMut<'_, Vec<Start>> {
        let data = &self.branches[branch as usize];
        let mut starts = data.starts.borrow_mut();
        if starts.is_empty() {
            starts.push(Start::default());
        }
        while starts.len() <= data.chunks.len() && more(&starts) {
            step();
            let mut start = starts[starts.len() - 1].clone();
            let chunk = &self.chunks[data.chunks[starts.len() - 1] as usize];
            start.units += chunk.units;
            if !chunk.formats.is_empty() {
                let marks = Arc::make_mut(&mut start.marks);
                for &idx in &chunk.formats {
                    self.mark(marks, idx);
                }
            }
            starts.push(start);
        }
        starts
    }

    fn mark(&self, marks: &mut Marks, idx: u32) {
        if let Content::Format(key, value) = &self.items[idx as usize].content {
            if *value == Any::Null {
                marks.remove(key);
            } else {
                marks.insert(key.clone(), idx);
            }
        }
    }

    /// How many chunks end before `index`, and what is in force after them.
    fn skip_chunks(&self, branch: u32, index: u32) -> (usize, Start) {
        let starts = self.starts(branch, |s| s.last().is_some_and(|s| s.units < index));
        // The end of each chunk is the start of the next.
        let skipped = starts[1..].partition_point(|s| s.units < index);
        (skipped, starts[skipped].clone())
    }

    /// Splits a string item `offset` clocks in and returns the right part, or the
    /// next item if the offset reaches the end.
    pub fn split(&mut self, idx: u32, offset: u32) -> Option<u32> {
        let item = &mut self.items[idx as usize];
        let Content::Str(s) = &mut item.content else {
            return item.next;
        };
        let (bytes, taken) = cut(s, offset, OffsetKind::Utf16);
        if taken == 0 || taken >= item.len {
            return item.next;
        }
        let right = s.split_off(bytes);
        let left_units = str_units(s, self.offset_kind);
        let right_units = item.units - left_units;
        let right = Item {
            id: ID::new(item.id.client, item.id.clock + taken),
            len: item.len - taken,
            units: right_units,
            content: Content::Str(right),
            parent: item.parent,
            key: None,
            older: None,
            prev: None,
            next: None,
            chunk: 0,
            deleted: item.deleted,
            collected: item.collected,
        };
        item.len = taken;
        item.units = left_units;
        let chunk = item.chunk;
        // The left part shrank, and linking adds the right part back.
        self.summarise(chunk);
        let new = self.add_item(right);
        self.link_after(new, Some(idx));
        Some(new)
    }

    /// The position `index` units in, splitting a string if it falls inside one.
    /// Past the end, the end.
    pub fn find_position(&mut self, branch: u32, index: u32) -> Position {
        let (skipped, start) = self.skip_chunks(branch, index);
        let data = &self.branches[branch as usize];
        let mut right = data.head;
        let mut remaining = index - start.units;
        let mut marks = Arc::unwrap_or_clone(start.marks);
        if skipped > 0 {
            right = data
                .chunks
                .get(skipped)
                .map(|&c| self.chunks[c as usize].first);
        }
        while let Some(idx) = right {
            if remaining == 0 {
                break;
            }
            step();
            let item = &self.items[idx as usize];
            if !item.deleted {
                if let Content::Format(..) = item.content {
                    self.mark(&mut marks, idx);
                } else if remaining < item.units {
                    let offset = match &item.content {
                        Content::Str(s) => cut(s, remaining, self.offset_kind).1,
                        _ => remaining,
                    };
                    remaining = 0;
                    right = self.split(idx, offset);
                    continue;
                } else {
                    remaining -= item.units;
                }
            }
            right = self.items[idx as usize].next;
        }
        let attrs = (!marks.is_empty()).then(|| {
            let mut attrs = Attrs::new();
            for idx in marks.into_values() {
                if let Content::Format(key, value) = &self.items[idx as usize].content {
                    attrs.insert(key.clone(), value.clone());
                }
            }
            attrs
        });
        Position {
            branch,
            right,
            attrs,
        }
    }

    /// The live item holding the unit at `index`, and how far into it that is.
    pub fn unit_at(&self, branch: u32, index: u32) -> Option<(u32, u32)> {
        // The chunk holding the unit ends after it.
        let (skipped, start) = self.skip_chunks(branch, index.checked_add(1)?);
        let &chunk = self.branches[branch as usize].chunks.get(skipped)?;
        let mut rest = index - start.units;
        let mut next = Some(self.chunks[chunk as usize].first);
        while let Some(idx) = next {
            step();
            let item = &self.items[idx as usize];
            if !item.deleted && item.content.is_countable() {
                if rest < item.units {
                    return Some((idx, rest));
                }
                rest -= item.units;
            }
            next = item.next;
        }
        None
    }

    /// The offset in clock units of `offset` units into a string item.
    pub fn clock_offset(&self, idx: u32, offset: u32) -> u32 {
        match &self.items[idx as usize].content {
            Content::Str(s) => cut(s, offset, self.offset_kind).1,
            _ => offset,
        }
    }

    /// The live length of the sequence items before `idx`.
    pub fn units_before(&self, idx: u32) -> u32 {
        let item = &self.items[idx as usize];
        if item.key.is_some() {
            return 0;
        }
        let place = self.chunks[item.chunk as usize].place as usize;
        let mut total = self.starts(item.parent, |s| s.len() <= place)[place].units;
        let mut at = self.chunks[item.chunk as usize].first;
        while at != idx {
            step();
            let other = &self.items[at as usize];
            if !other.deleted && other.content.is_countable() {
                total += other.units;
            }
            at = other.next.expect("item in its chunk");
        }
        total
    }

    /// The index yrs gives in an event path: it counts clocks, which are the
    /// document's units unless offsets are in bytes.
    pub fn clocks_before(&self, idx: u32) -> u32 {
        if self.offset_kind == OffsetKind::Utf16 {
            return self.units_before(idx);
        }
        let branch = &self.branches[self.items[idx as usize].parent as usize];
        let mut total = 0;
        let mut next = branch.head;
        while let Some(at) = next.filter(|&at| at != idx) {
            let item = &self.items[at as usize];
            if !item.deleted && item.content.is_countable() {
                total += item.len;
            }
            next = item.next;
        }
        total
    }

    /// Whether the type held by `branch` has been deleted.
    pub fn branch_deleted(&self, branch: u32) -> bool {
        self.branches[branch as usize]
            .item
            .is_some_and(|item| self.items[item as usize].deleted)
    }

    pub fn find_branch(&self, id: &BranchID) -> Option<u32> {
        match id {
            BranchID::Root(name) => self.roots.get(name).copied(),
            BranchID::Nested(id) => {
                let item = &self.items[self.item_index(id)? as usize];
                match item.content {
                    Content::Type(branch) => Some(branch),
                    _ => None,
                }
            }
        }
    }
}
