//! The document, its transactions and its observers.

use std::cell::{Ref, RefCell, RefMut};
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::rc::{Rc, Weak};
use std::sync::Arc;

use super::events::{Event, Events};
use super::ids::{ClientID, ID, IdSet, Snapshot, StateVector};
use super::shared::{
    ArrayRef, Branch, BranchID, BranchPtr, Kind, MapRef, NewContent, Out, Prelim, TextRef,
};
use super::store::{Content, Item, Piece, Store, str_units, utf16_len};

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum OffsetKind {
    Bytes,
    Utf16,
}

#[derive(Debug, Clone)]
pub struct Options {
    pub client_id: ClientID,
    pub guid: Arc<str>,
    pub offset_kind: OffsetKind,
    pub skip_gc: bool,
}

impl Options {
    pub fn with_client_id(client_id: ClientID) -> Self {
        Options {
            client_id,
            guid: format!("{:032x}", ClientID::random().get()).into(),
            offset_kind: OffsetKind::Bytes,
            skip_gc: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Origin(Vec<u8>);

impl AsRef<[u8]> for Origin {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<&[u8]> for Origin {
    fn from(v: &[u8]) -> Self {
        Origin(v.to_vec())
    }
}

impl From<&str> for Origin {
    fn from(v: &str) -> Self {
        Origin(v.as_bytes().to_vec())
    }
}

impl From<String> for Origin {
    fn from(v: String) -> Self {
        Origin(v.into_bytes())
    }
}

impl From<ClientID> for Origin {
    fn from(v: ClientID) -> Self {
        Origin(v.get().to_be_bytes().to_vec())
    }
}

macro_rules! origin_from_int {
    ($($t:ty),*) => {$(
        impl From<$t> for Origin {
            fn from(v: $t) -> Self {
                Origin(v.to_be_bytes().to_vec())
            }
        }
    )*};
}
origin_from_int!(u8, u16, u32, u64, usize, i8, i16, i32, i64, isize);

type ShallowFn = Rc<dyn Fn(&TransactionMut, &Event)>;
type DeepFn = Rc<dyn Fn(&TransactionMut, &Events)>;
type AfterFn = Rc<dyn Fn(&mut TransactionMut)>;

pub(crate) enum Callback {
    Shallow(u32, ShallowFn),
    Deep(u32, DeepFn),
    After(AfterFn),
}

#[derive(Default)]
pub struct Registry {
    next: u64,
    callbacks: Vec<(u64, Callback)>,
}

pub type RegistryRef = Weak<RefCell<Registry>>;

impl Registry {
    pub(crate) fn subscribe(registry: &RegistryRef, callback: Callback) -> Subscription {
        let mut id = 0;
        if let Some(registry) = registry.upgrade() {
            let mut registry = registry.borrow_mut();
            registry.next += 1;
            id = registry.next;
            registry.callbacks.push((id, callback));
        }
        Subscription {
            registry: registry.clone(),
            id,
        }
    }
}

/// Removes its observer when dropped.
#[must_use]
pub struct Subscription {
    registry: RegistryRef,
    id: u64,
}

impl Subscription {
    /// The observer stays as long as the document.
    pub(crate) fn detach(mut self) {
        self.registry = Weak::new();
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        if let Some(registry) = self.registry.upgrade() {
            // The callback is dropped after the borrow ends: it may own subscriptions.
            let removed = {
                let mut registry = registry.borrow_mut();
                let at = registry.callbacks.iter().position(|(id, _)| *id == self.id);
                at.map(|at| registry.callbacks.remove(at))
            };
            drop(removed);
        }
    }
}

struct DocInner {
    store: RefCell<Store>,
    registry: Rc<RefCell<Registry>>,
    client: ClientID,
    offset_kind: OffsetKind,
    guid: Arc<str>,
}

#[derive(Clone)]
pub struct Doc(Rc<DocInner>);

impl Default for Doc {
    fn default() -> Self {
        Doc::new()
    }
}

impl fmt::Debug for Doc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Doc(guid:{})", self.0.guid)
    }
}

impl PartialEq for Doc {
    fn eq(&self, other: &Self) -> bool {
        self.0.guid == other.0.guid
    }
}

impl Doc {
    pub fn new() -> Self {
        Doc::with_client_id(ClientID::random().get())
    }

    pub fn with_client_id(client_id: u64) -> Self {
        Doc::with_options(Options::with_client_id(ClientID::new(client_id)))
    }

    pub fn with_options(options: Options) -> Self {
        Doc(Rc::new(DocInner {
            client: options.client_id,
            offset_kind: options.offset_kind,
            guid: options.guid,
            registry: Rc::default(),
            store: RefCell::new(Store {
                client: options.client_id,
                offset_kind: options.offset_kind,
                skip_gc: options.skip_gc,
                items: Vec::new(),
                chunks: Vec::new(),
                branches: Vec::new(),
                roots: Default::default(),
                clocks: HashMap::new(),
                state: StateVector::default(),
                deleted: IdSet::new(),
                skips: HashMap::new(),
            }),
        }))
    }

    pub fn client_id(&self) -> ClientID {
        self.0.client
    }

    pub fn offset_kind(&self) -> OffsetKind {
        self.0.offset_kind
    }

    pub fn guid(&self) -> Arc<str> {
        self.0.guid.clone()
    }

    pub fn ptr_eq(a: &Doc, b: &Doc) -> bool {
        Rc::ptr_eq(&a.0, &b.0)
    }

    /// An existing root is returned without a write lock, as callbacks of a
    /// commit may ask for one.
    fn root(&self, name: Arc<str>, kind: Kind) -> Branch {
        let registry = Rc::downgrade(&self.0.registry);
        if let Some(branch) = root_of(&self.0.store.borrow(), &name) {
            return branch;
        }
        let mut store = self.0.store.borrow_mut();
        let idx = store.root(name, kind, &registry);
        store.branches[idx as usize].handle.clone()
    }

    pub fn get_or_insert_map<N: Into<Arc<str>>>(&self, name: N) -> MapRef {
        MapRef(self.root(name.into(), Kind::Map))
    }

    pub fn get_or_insert_text<N: Into<Arc<str>>>(&self, name: N) -> TextRef {
        TextRef(self.root(name.into(), Kind::Text))
    }

    pub fn get_or_insert_array<N: Into<Arc<str>>>(&self, name: N) -> ArrayRef {
        ArrayRef(self.root(name.into(), Kind::Array))
    }

    pub fn observe_after_transaction<F>(&self, f: F) -> Result<Subscription, TransactionAcqError>
    where
        F: Fn(&mut TransactionMut) + 'static,
    {
        Ok(Registry::subscribe(
            &Rc::downgrade(&self.0.registry),
            Callback::After(Rc::new(f)),
        ))
    }
}

#[derive(Debug)]
pub struct TransactionAcqError;

impl fmt::Display for TransactionAcqError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the document is already in use by a transaction")
    }
}

impl std::error::Error for TransactionAcqError {}

/// One writer or many readers at a time. As there is only one thread, where yrs
/// would block forever, `transact` and `transact_mut` panic.
pub trait Transact {
    fn try_transact(&self) -> Result<Transaction<'_>, TransactionAcqError>;
    fn try_transact_mut(&self) -> Result<TransactionMut<'_>, TransactionAcqError>;
    fn try_transact_mut_with<T: Into<Origin>>(
        &self,
        origin: T,
    ) -> Result<TransactionMut<'_>, TransactionAcqError>;

    fn transact(&self) -> Transaction<'_> {
        self.try_transact().expect("no write transaction is open")
    }

    fn transact_mut(&self) -> TransactionMut<'_> {
        self.try_transact_mut().expect("no transaction is open")
    }

    fn transact_mut_with<T: Into<Origin>>(&self, origin: T) -> TransactionMut<'_> {
        self.try_transact_mut_with(origin)
            .expect("no transaction is open")
    }
}

impl Transact for Doc {
    fn try_transact(&self) -> Result<Transaction<'_>, TransactionAcqError> {
        let store = self.0.store.try_borrow();
        Ok(Transaction {
            store: store.map_err(|_| TransactionAcqError)?,
        })
    }

    fn try_transact_mut(&self) -> Result<TransactionMut<'_>, TransactionAcqError> {
        TransactionMut::new(self, None)
    }

    fn try_transact_mut_with<T: Into<Origin>>(
        &self,
        origin: T,
    ) -> Result<TransactionMut<'_>, TransactionAcqError> {
        TransactionMut::new(self, Some(origin.into()))
    }
}

pub trait ReadTxn {
    fn store(&self) -> &Store;

    /// No updates are produced: there is no peer to send them to.
    fn encode_state_as_update_v1(&self, _: &StateVector) -> Vec<u8> {
        Vec::new()
    }

    fn encode_diff_v1(&self, _: &StateVector) -> Vec<u8> {
        Vec::new()
    }

    /// The root types by name.
    fn root_refs(&self) -> std::vec::IntoIter<(&str, Out)> {
        let store = self.store();
        let roots: Vec<_> = store
            .roots
            .iter()
            .map(|(name, &idx)| {
                let handle = store.branches[idx as usize].handle.clone();
                (&**name, Out::of_type(handle))
            })
            .collect();
        roots.into_iter()
    }

    fn get_map<N: Into<Arc<str>>>(&self, name: N) -> Option<MapRef> {
        root_of(self.store(), &name.into()).map(MapRef)
    }

    fn get_text<N: Into<Arc<str>>>(&self, name: N) -> Option<TextRef> {
        root_of(self.store(), &name.into()).map(TextRef)
    }

    fn get_array<N: Into<Arc<str>>>(&self, name: N) -> Option<ArrayRef> {
        root_of(self.store(), &name.into()).map(ArrayRef)
    }

    fn state_vector(&self) -> StateVector {
        self.store().state.clone()
    }

    fn snapshot(&self) -> Snapshot {
        Snapshot {
            state_map: self.store().state.clone(),
            delete_set: self.store().deleted.clone(),
        }
    }
}

fn root_of(store: &Store, name: &str) -> Option<Branch> {
    let idx = *store.roots.get(name)?;
    Some(store.branches[idx as usize].handle.clone())
}

pub trait WriteTxn: ReadTxn {
    fn get_or_insert_map<N: Into<Arc<str>>>(&mut self, name: N) -> MapRef;
    fn get_or_insert_text<N: Into<Arc<str>>>(&mut self, name: N) -> TextRef;
    fn get_or_insert_array<N: Into<Arc<str>>>(&mut self, name: N) -> ArrayRef;
}

pub struct Transaction<'doc> {
    store: Ref<'doc, Store>,
}

impl ReadTxn for Transaction<'_> {
    fn store(&self) -> &Store {
        &self.store
    }
}

/// Changes apply at once; observers run when the transaction ends.
pub struct TransactionMut<'doc> {
    doc: &'doc Doc,
    pub(crate) store: RefMut<'doc, Store>,
    origin: Option<Origin>,
    before: StateVector,
    after: StateVector,
    deleted: IdSet,
    /// Types changed that existed before this transaction, with the map keys.
    changed: Vec<(u32, BTreeSet<Arc<str>>)>,
    changed_at: HashMap<u32, usize>,
    changed_parents: Vec<BranchPtr>,
    committed: bool,
}

impl ReadTxn for TransactionMut<'_> {
    fn store(&self) -> &Store {
        &self.store
    }
}

impl WriteTxn for TransactionMut<'_> {
    fn get_or_insert_map<N: Into<Arc<str>>>(&mut self, name: N) -> MapRef {
        MapRef(self.root(name.into(), Kind::Map))
    }

    fn get_or_insert_text<N: Into<Arc<str>>>(&mut self, name: N) -> TextRef {
        TextRef(self.root(name.into(), Kind::Text))
    }

    fn get_or_insert_array<N: Into<Arc<str>>>(&mut self, name: N) -> ArrayRef {
        ArrayRef(self.root(name.into(), Kind::Array))
    }
}

impl<'doc> TransactionMut<'doc> {
    fn new(doc: &'doc Doc, origin: Option<Origin>) -> Result<Self, TransactionAcqError> {
        let store = doc.0.store.try_borrow_mut();
        let store = store.map_err(|_| TransactionAcqError)?;
        Ok(TransactionMut {
            before: store.state.clone(),
            doc,
            store,
            origin,
            after: StateVector::default(),
            deleted: IdSet::new(),
            changed: Vec::new(),
            changed_at: HashMap::new(),
            changed_parents: Vec::new(),
            committed: false,
        })
    }

    pub(crate) fn root_index(&mut self, name: Arc<str>, kind: Kind) -> u32 {
        let registry = Rc::downgrade(&self.doc.0.registry);
        self.store.root(name, kind, &registry)
    }

    fn root(&mut self, name: Arc<str>, kind: Kind) -> Branch {
        let idx = self.root_index(name, kind);
        self.store.branches[idx as usize].handle.clone()
    }

    pub fn origin(&self) -> Option<&Origin> {
        self.origin.as_ref()
    }

    pub fn doc(&self) -> &'doc Doc {
        self.doc
    }

    pub fn before_state(&self) -> &StateVector {
        &self.before
    }

    /// The state when the transaction was committed.
    pub fn after_state(&self) -> &StateVector {
        &self.after
    }

    pub fn delete_set(&self) -> &IdSet {
        &self.deleted
    }

    /// Every changed type and its ancestors, known once committed.
    pub fn changed_parent_types(&self) -> &[BranchPtr] {
        &self.changed_parents
    }

    pub(crate) fn has_added(&self, id: &ID) -> bool {
        id.clock >= self.before.get(&id.client)
    }

    pub(crate) fn has_deleted(&self, id: &ID) -> bool {
        self.deleted.contains(id)
    }

    pub(crate) fn add_changed(&mut self, branch: u32, key: Option<Arc<str>>) {
        let observable = match self.store.branches[branch as usize].item {
            Some(item) => {
                let item = &self.store.items[item as usize];
                !self.has_added(&item.id) && !item.deleted
            }
            None => true,
        };
        if !observable {
            return;
        }
        let at = *self.changed_at.entry(branch).or_insert(self.changed.len());
        if at == self.changed.len() {
            self.changed.push((branch, BTreeSet::new()));
        }
        if let Some(key) = key {
            self.changed[at].1.insert(key);
        }
    }

    /// Deletes an item and, for a shared type, everything in it.
    pub(crate) fn delete(&mut self, idx: u32) {
        let mut stack = vec![idx];
        while let Some(idx) = stack.pop() {
            let item = &mut self.store.items[idx as usize];
            if item.deleted {
                continue;
            }
            item.deleted = true;
            let (id, len, units) = (item.id, item.len, item.units);
            let (parent, key, chunk) = (item.parent, item.key.clone(), item.chunk);
            let countable = item.content.is_countable();
            let inner = match item.content {
                Content::Type(branch) => Some(branch),
                _ => None,
            };
            if key.is_none() {
                if countable {
                    self.store.branches[parent as usize].content_len -= units;
                }
                self.store.summarise(chunk);
            }
            self.deleted.insert(id, len);
            self.store.deleted.insert(id, len);
            self.add_changed(parent, key);
            if let Some(branch) = inner {
                if let Some(at) = self.changed_at.remove(&branch) {
                    self.changed[at].1.clear();
                    self.changed[at].0 = u32::MAX;
                }
                let data = &self.store.branches[branch as usize];
                let first = stack.len();
                let mut next = data.head;
                while let Some(child) = next {
                    stack.push(child);
                    next = self.store.items[child as usize].next;
                }
                stack.extend(data.map.values().copied());
                stack[first..].reverse();
            }
        }
    }

    /// Makes an item for `value` in `branch`: a map entry if `key` is given, else
    /// a sequence item after `left`. `None` for an empty string.
    pub(crate) fn create_item<P: Prelim>(
        &mut self,
        branch: u32,
        left: Option<u32>,
        key: Option<Arc<str>>,
        value: P,
    ) -> Option<u32> {
        let (content, rest) = value.into_content();
        let client = self.store.client;
        let id = ID::new(client, self.store.state.get(&client));
        let kind = self.store.offset_kind;
        let mut inner = None;
        let (content, len, units) = match content {
            NewContent::Str(s) if s.is_empty() => return None,
            NewContent::Str(s) => {
                let (len, units) = (utf16_len(&s), str_units(&s, kind));
                (Content::Str(Piece::new(s)), len, units)
            }
            NewContent::Embed(any) => (Content::Embed(any), 1, 1),
            NewContent::Value(any) => (Content::Value(any), 1, 1),
            NewContent::Format(k, v) => (Content::Format(k, v), 1, 1),
            NewContent::Type(kind) => {
                let registry = Rc::downgrade(&self.doc.0.registry);
                let handle = Branch::new(kind, BranchID::Nested(id), registry);
                let item = self.store.items.len() as u32;
                let idx = self.store.new_branch(handle, Some(item));
                inner = Some(idx);
                (Content::Type(idx), 1, 1)
            }
        };
        let older = key
            .as_ref()
            .and_then(|k| self.store.branches[branch as usize].map.get(k).copied());
        let countable = content.is_countable();
        let idx = self.store.add_item(Item {
            id,
            len,
            units,
            content,
            parent: branch,
            key: key.clone(),
            older,
            prev: None,
            next: None,
            chunk: 0,
            deleted: false,
            collected: false,
        });
        match &key {
            Some(key) => {
                let map = &mut self.store.branches[branch as usize].map;
                map.insert(key.clone(), idx);
                if let Some(older) = older {
                    self.delete(older);
                }
            }
            None => {
                if countable {
                    self.store.branches[branch as usize].content_len += units;
                }
                self.store.link_after(idx, left);
            }
        }
        if self.store.branch_deleted(branch) {
            self.delete(idx);
        }
        self.add_changed(branch, key);
        if let (Some(rest), Some(inner)) = (rest, inner) {
            rest.integrate(self, inner);
        }
        Some(idx)
    }

    /// Frees the content of the given deleted items.
    pub fn gc(&mut self, set: Option<&IdSet>) {
        let set = set.unwrap_or(&self.deleted).clone();
        let store = &mut *self.store;
        let mut stack = Vec::new();
        for (client, ranges) in set.iter() {
            let Some(clocks) = store.clocks.get(client) else {
                continue;
            };
            for range in ranges.ranges() {
                stack.extend(clocks.range(range.clone()).map(|(_, &idx)| idx));
            }
        }
        while let Some(idx) = stack.pop() {
            let item = &mut store.items[idx as usize];
            if !item.deleted {
                continue;
            }
            if let Content::Type(branch) = std::mem::replace(&mut item.content, Content::Gone) {
                let data = &mut store.branches[branch as usize];
                let mut next = data.head;
                let children: Vec<u32> = std::mem::take(&mut data.map).into_values().collect();
                let mut inside = Vec::new();
                while let Some(child) = next {
                    inside.push(child);
                    next = store.items[child as usize].next;
                }
                // Earlier map entries are reachable only through the latest.
                for mut child in children {
                    inside.push(child);
                    while let Some(older) = store.items[child as usize].older {
                        inside.push(older);
                        child = older;
                    }
                }
                for child in inside {
                    store.items[child as usize].collected = true;
                    stack.push(child);
                }
            }
        }
    }

    pub fn commit(&mut self) {
        if self.committed {
            return;
        }
        self.committed = true;
        self.after = self.store.state.clone();
        let registry = self.doc.0.registry.clone();
        self.notify_types(&registry);
        let after: Vec<AfterFn> = registry
            .borrow()
            .callbacks
            .iter()
            .filter_map(|(_, c)| match c {
                Callback::After(f) => Some(f.clone()),
                _ => None,
            })
            .collect();
        for f in after {
            f(self);
        }
        if !self.store.skip_gc && !self.deleted.is_empty() {
            self.gc(None);
        }
    }

    fn notify_types(&mut self, registry: &RefCell<Registry>) {
        if self.changed.is_empty() {
            return;
        }
        let changed = std::mem::take(&mut self.changed);
        let mut shallow: HashMap<u32, Vec<ShallowFn>> = HashMap::new();
        let mut deep: HashMap<u32, Vec<DeepFn>> = HashMap::new();
        for (_, callback) in &registry.borrow().callbacks {
            match callback {
                Callback::Shallow(b, f) => shallow.entry(*b).or_default().push(f.clone()),
                Callback::Deep(b, f) => deep.entry(*b).or_default().push(f.clone()),
                Callback::After(_) => {}
            }
        }
        // For each deeply observed type, the changes under it.
        let mut under: Vec<(u32, Vec<usize>)> = Vec::new();
        let mut under_at: HashMap<u32, usize> = HashMap::new();
        for (n, (branch, _)) in changed.iter().enumerate() {
            let mut current = *branch;
            if current == u32::MAX {
                continue;
            }
            loop {
                let data = &self.store.branches[current as usize];
                self.changed_parents
                    .push(BranchPtr::from(data.handle.clone()));
                if deep.contains_key(&current) {
                    let at = *under_at.entry(current).or_insert(under.len());
                    if at == under.len() {
                        under.push((current, Vec::new()));
                    }
                    under[at].1.push(n);
                }
                match data.item {
                    Some(item) => current = self.store.items[item as usize].parent,
                    None => break,
                }
            }
        }
        for (branch, keys) in &changed {
            if let Some(observers) = shallow.get(branch) {
                let event = Event::new(&self.store, *branch, keys, None);
                for f in observers {
                    f(self, &event);
                }
            }
        }
        for (target, changes) in under {
            let events: Vec<Event> = changes
                .into_iter()
                .map(|n| {
                    let (branch, keys) = &changed[n];
                    Event::new(&self.store, *branch, keys, Some(target))
                })
                .collect();
            let events = Events::new(&events);
            for f in &deep[&target] {
                f(self, &events);
            }
        }
    }
}

impl Drop for TransactionMut<'_> {
    fn drop(&mut self) {
        // Observers are not run while unwinding: a second panic would abort.
        if !std::thread::panicking() {
            self.commit();
        }
    }
}
