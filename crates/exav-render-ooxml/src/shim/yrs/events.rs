//! What observers receive.

use std::cell::OnceCell;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::Arc;

use super::Any;
use super::shared::{ArrayRef, Attrs, Delta, Kind, MapRef, Out, TextRef};
use super::store::{Content, Store, apply_format};
use super::txn::TransactionMut;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathSegment {
    Key(Arc<str>),
    Index(u32),
}

pub type Path = VecDeque<PathSegment>;

#[derive(Debug, Clone, PartialEq)]
pub enum EntryChange {
    Inserted(Out),
    Updated(Out, Out),
    Removed(Out),
}

/// The steps from the observed type down to `branch`.
fn path_to(store: &Store, from: u32, mut branch: u32) -> Path {
    let mut path = Path::new();
    while branch != from {
        let Some(at) = store.branches[branch as usize].item else {
            break;
        };
        let item = &store.items[at as usize];
        branch = item.parent;
        match &item.key {
            Some(key) => path.push_front(PathSegment::Key(key.clone())),
            None => path.push_front(PathSegment::Index(store.clocks_before(at))),
        }
    }
    path
}

pub enum Event {
    Text(TextEvent),
    Array(ArrayEvent),
    Map(MapEvent),
}

impl Event {
    pub(crate) fn new(
        store: &Store,
        branch: u32,
        keys: &BTreeSet<Arc<str>>,
        from: Option<u32>,
    ) -> Event {
        let data = &store.branches[branch as usize];
        let handle = data.handle.clone();
        let path = from.map_or_else(Path::new, |from| path_to(store, from, branch));
        match handle.kind {
            Kind::Map => Event::Map(MapEvent {
                target: MapRef(handle),
                changed: keys.clone(),
                path,
                keys: OnceCell::new(),
            }),
            Kind::Text => Event::Text(TextEvent {
                target: TextRef(handle),
                path,
                delta: OnceCell::new(),
            }),
            Kind::Array => Event::Array(ArrayEvent {
                target: ArrayRef(handle),
                path,
            }),
        }
    }

    pub fn path(&self) -> Path {
        match self {
            Event::Text(e) => e.path(),
            Event::Array(e) => e.path(),
            Event::Map(e) => e.path(),
        }
    }
}

impl AsRef<TextEvent> for Event {
    fn as_ref(&self) -> &TextEvent {
        match self {
            Event::Text(e) => e,
            _ => panic!("subscribed callback expected TextRef collection"),
        }
    }
}

impl AsRef<ArrayEvent> for Event {
    fn as_ref(&self) -> &ArrayEvent {
        match self {
            Event::Array(e) => e,
            _ => panic!("subscribed callback expected ArrayRef collection"),
        }
    }
}

impl AsRef<MapEvent> for Event {
    fn as_ref(&self) -> &MapEvent {
        match self {
            Event::Map(e) => e,
            _ => panic!("subscribed callback expected MapRef collection"),
        }
    }
}

/// The events below an observed type, the shallowest first.
pub struct Events<'a>(Vec<&'a Event>);

impl<'a> Events<'a> {
    pub(crate) fn new(events: &'a [Event]) -> Self {
        let mut events: Vec<&Event> = events.iter().collect();
        events.sort_by_cached_key(|e| e.path().len());
        Events(events)
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = &'a Event> + '_ {
        self.0.iter().copied()
    }
}

pub struct ArrayEvent {
    target: ArrayRef,
    path: Path,
}

impl ArrayEvent {
    pub fn target(&self) -> &ArrayRef {
        &self.target
    }

    pub fn path(&self) -> Path {
        self.path.clone()
    }
}

pub struct MapEvent {
    target: MapRef,
    changed: BTreeSet<Arc<str>>,
    path: Path,
    keys: OnceCell<HashMap<Arc<str>, EntryChange>>,
}

impl MapEvent {
    pub fn target(&self) -> &MapRef {
        &self.target
    }

    pub fn path(&self) -> Path {
        self.path.clone()
    }

    pub fn keys(&self, txn: &TransactionMut) -> &HashMap<Arc<str>, EntryChange> {
        self.keys.get_or_init(|| {
            let store = &*txn.store;
            let data = &store.branches[self.target.0.idx as usize];
            let value = |idx: u32| Out::of(store, idx).unwrap_or_default();
            let mut keys = HashMap::new();
            for key in &self.changed {
                let Some(&idx) = data.map.get(key) else {
                    continue;
                };
                let item = &store.items[idx as usize];
                if !txn.has_added(&item.id) {
                    if txn.has_deleted(&item.id) {
                        keys.insert(key.clone(), EntryChange::Removed(value(idx)));
                    }
                    continue;
                }
                // The entry the key held when the transaction began.
                let mut old = item.older;
                while let Some(at) = old {
                    if !txn.has_added(&store.items[at as usize].id) {
                        break;
                    }
                    old = store.items[at as usize].older;
                }
                let old = old.filter(|&at| txn.has_deleted(&store.items[at as usize].id));
                let change = match (txn.has_deleted(&item.id), old) {
                    (true, Some(old)) => EntryChange::Removed(value(old)),
                    (true, None) => continue,
                    (false, Some(old)) => EntryChange::Updated(value(old), value(idx)),
                    (false, None) => EntryChange::Inserted(value(idx)),
                };
                keys.insert(key.clone(), change);
            }
            keys
        })
    }
}

pub struct TextEvent {
    target: TextRef,
    path: Path,
    delta: OnceCell<Vec<Delta>>,
}

impl TextEvent {
    pub fn target(&self) -> &TextRef {
        &self.target
    }

    pub fn path(&self) -> Path {
        self.path.clone()
    }

    pub fn delta(&self, txn: &TransactionMut) -> &[Delta] {
        self.delta
            .get_or_init(|| text_delta(self.target.0.idx, txn))
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Action {
    Insert,
    Retain,
    Delete,
}

#[derive(Default)]
struct DeltaAssembler {
    action: Option<Action>,
    insert: Option<Out>,
    insert_string: String,
    retain: u32,
    delete: u32,
    attrs: Attrs,
    current_attrs: Attrs,
    delta: Vec<Delta>,
}

impl DeltaAssembler {
    fn start(&mut self, action: Action) {
        if self.action != Some(action) {
            self.add_op();
            self.action = Some(action);
        }
    }

    fn add_op(&mut self) {
        let boxed = |attrs: &Attrs| (!attrs.is_empty()).then(|| Box::new(attrs.clone()));
        match self.action.take() {
            None => {}
            Some(Action::Delete) => self
                .delta
                .push(Delta::Deleted(std::mem::take(&mut self.delete))),
            Some(Action::Insert) => {
                let value = self.insert.take().unwrap_or_else(|| {
                    Out::Any(Any::from(std::mem::take(&mut self.insert_string)))
                });
                self.delta
                    .push(Delta::Inserted(value, boxed(&self.current_attrs)));
            }
            Some(Action::Retain) => {
                let len = std::mem::take(&mut self.retain);
                self.delta.push(Delta::Retain(len, boxed(&self.attrs)));
            }
        }
    }
}

fn text_delta(branch: u32, txn: &TransactionMut) -> Vec<Delta> {
    let store = &*txn.store;
    let mut old_attrs: HashMap<Arc<str>, Any> = HashMap::new();
    let mut asm = DeltaAssembler::default();
    let mut current = store.branches[branch as usize].head;
    while let Some(idx) = current {
        let item = &store.items[idx as usize];
        current = item.next;
        let added = txn.has_added(&item.id);
        let removed = txn.has_deleted(&item.id);
        match &item.content {
            Content::Type(_) | Content::Embed(_) | Content::Value(_) | Content::Str(_) => {
                if added {
                    if removed {
                    } else if let Content::Str(s) = &item.content {
                        asm.start(Action::Insert);
                        asm.insert_string.push_str(s);
                    } else {
                        asm.add_op();
                        asm.action = Some(Action::Insert);
                        asm.insert = Out::of(store, idx);
                        asm.add_op();
                    }
                } else if removed {
                    asm.start(Action::Delete);
                    asm.delete += item.units;
                } else if !item.deleted {
                    asm.start(Action::Retain);
                    asm.retain += item.units;
                }
            }
            Content::Format(key, value) => {
                if added {
                    if !removed && asm.current_attrs.get(key) != Some(value) {
                        if asm.action == Some(Action::Retain) {
                            asm.add_op();
                        }
                        match old_attrs.get(key) {
                            None if *value == Any::Null => {
                                asm.attrs.remove(key);
                            }
                            Some(v) if v == value => {
                                asm.attrs.remove(key);
                            }
                            _ => {
                                asm.attrs.insert(key.clone(), value.clone());
                            }
                        }
                    }
                } else if removed {
                    old_attrs.insert(key.clone(), value.clone());
                    let current = asm.current_attrs.get(key).unwrap_or(&Any::Null).clone();
                    if current != *value {
                        if asm.action == Some(Action::Retain) {
                            asm.add_op();
                        }
                        asm.attrs.insert(key.clone(), current);
                    }
                } else if !item.deleted {
                    old_attrs.insert(key.clone(), value.clone());
                    if asm.attrs.get(key).is_some_and(|attr| attr != value) {
                        if asm.action == Some(Action::Retain) {
                            asm.add_op();
                        }
                        apply_format(&mut asm.attrs, key, value);
                    }
                }
                if !item.deleted {
                    if asm.action == Some(Action::Insert) {
                        asm.add_op();
                    }
                    apply_format(&mut asm.current_attrs, key, value);
                }
            }
            Content::Gone => {}
        }
    }
    asm.add_op();
    while let Some(Delta::Retain(_, None)) = asm.delta.last() {
        asm.delta.pop();
    }
    asm.delta
}
