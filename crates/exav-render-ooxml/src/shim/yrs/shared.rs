//! Handles on shared types, values read from them and values put into them.

use std::collections::HashMap;
use std::convert::TryFrom;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;
use std::ops::{Deref, DerefMut};
use std::rc::Rc;
use std::sync::Arc;

use super::Any;
use super::events::{ArrayEvent, Event, Events, MapEvent, TextEvent};
use super::ids::ID;
use super::map::{Array, Map};
use super::store::{Content, Store};
use super::text::Text;
use super::txn::{Callback, ReadTxn, Registry, RegistryRef, Subscription, TransactionMut};

pub type Attrs = HashMap<Arc<str>, Any>;

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BranchID {
    Root(Arc<str>),
    Nested(ID),
}

impl BranchID {
    pub fn get_branch<T: ReadTxn>(&self, txn: &T) -> Option<BranchPtr> {
        let store = txn.store();
        let idx = store.find_branch(self)?;
        Some(BranchPtr(store.branches[idx as usize].handle.clone()))
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Kind {
    Map,
    Text,
    Array,
}

/// What a handle knows without a transaction. The content is in the document.
#[derive(Clone)]
pub struct Branch {
    pub(crate) idx: u32,
    pub(crate) kind: Kind,
    id: BranchID,
    registry: RegistryRef,
}

impl Branch {
    pub(crate) fn new(kind: Kind, id: BranchID, registry: RegistryRef) -> Self {
        Branch {
            idx: 0,
            kind,
            id,
            registry,
        }
    }

    pub fn id(&self) -> BranchID {
        self.id.clone()
    }

    fn subscribe(&self, callback: Callback) -> Subscription {
        Registry::subscribe(&self.registry, callback)
    }
}

impl std::fmt::Debug for Branch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}({:?})", self.kind, self.id)
    }
}

impl PartialEq for Branch {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id && self.registry.ptr_eq(&other.registry)
    }
}

impl Eq for Branch {}

impl Hash for Branch {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.id.hash(state);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BranchPtr(Branch);

impl Deref for BranchPtr {
    type Target = Branch;

    fn deref(&self) -> &Branch {
        &self.0
    }
}

impl AsRef<Branch> for BranchPtr {
    fn as_ref(&self) -> &Branch {
        &self.0
    }
}

impl From<Branch> for BranchPtr {
    fn from(branch: Branch) -> Self {
        BranchPtr(branch)
    }
}

impl From<&Branch> for BranchPtr {
    fn from(branch: &Branch) -> Self {
        BranchPtr(branch.clone())
    }
}

/// A logical reference to a shared type, resolved against a transaction.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Hook<S> {
    id: BranchID,
    shared: PhantomData<S>,
}

impl<S: From<BranchPtr>> Hook<S> {
    pub fn id(&self) -> &BranchID {
        &self.id
    }

    pub fn get<T: ReadTxn>(&self, txn: &T) -> Option<S> {
        let store = txn.store();
        let idx = store.find_branch(&self.id)?;
        let data = &store.branches[idx as usize];
        (!store.branch_deleted(idx)).then(|| S::from(BranchPtr(data.handle.clone())))
    }
}

pub trait SharedRef: AsRef<Branch> {
    fn hook(&self) -> Hook<Self>
    where
        Self: Sized,
    {
        Hook {
            id: self.as_ref().id(),
            shared: PhantomData,
        }
    }
}

macro_rules! shared_ref {
    ($name:ident, $event:ident) => {
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        pub struct $name(pub(crate) Branch);

        impl AsRef<Branch> for $name {
            fn as_ref(&self) -> &Branch {
                &self.0
            }
        }

        impl From<BranchPtr> for $name {
            fn from(branch: BranchPtr) -> Self {
                $name(branch.0)
            }
        }

        impl TryFrom<Out> for $name {
            type Error = Out;

            fn try_from(value: Out) -> Result<Self, Out> {
                match value {
                    Out::$event(v) => Ok(v),
                    other => Err(other),
                }
            }
        }

        impl SharedRef for $name {}
        impl DeepObservable for $name {}
    };
}

shared_ref!(MapRef, YMap);
shared_ref!(TextRef, YText);
shared_ref!(ArrayRef, YArray);

impl Map for MapRef {}
impl Text for TextRef {}
impl Array for ArrayRef {}

pub trait DeepObservable: AsRef<Branch> {
    /// Calls `f` after each transaction that changed this type or one inside it.
    fn observe_deep<F>(&self, f: F) -> Subscription
    where
        F: Fn(&TransactionMut, &Events) + 'static,
    {
        let branch = self.as_ref();
        branch.subscribe(Callback::Deep(branch.idx, Rc::new(f)))
    }

    /// As `observe_deep`, kept until the document goes. A second call with the
    /// same key adds an observer instead of replacing the first.
    fn observe_deep_with<F>(&self, _key: &str, f: F)
    where
        F: Fn(&TransactionMut, &Events) + 'static,
    {
        self.observe_deep(f).detach();
    }
}

pub trait Observable: AsRef<Branch> {
    type Event;

    /// Calls `f` after each transaction that changed this type itself.
    fn observe<F>(&self, f: F) -> Subscription
    where
        F: Fn(&TransactionMut, &Self::Event) + 'static,
        Event: AsRef<Self::Event>,
    {
        let branch = self.as_ref();
        branch.subscribe(Callback::Shallow(
            branch.idx,
            Rc::new(move |txn: &TransactionMut, event: &Event| f(txn, event.as_ref())),
        ))
    }
}

impl Observable for MapRef {
    type Event = MapEvent;
}

impl Observable for TextRef {
    type Event = TextEvent;
}

impl Observable for ArrayRef {
    type Event = ArrayEvent;
}

#[derive(Debug, Clone, PartialEq)]
pub enum Out {
    Any(Any),
    YText(TextRef),
    YArray(ArrayRef),
    YMap(MapRef),
}

impl Default for Out {
    fn default() -> Self {
        Out::Any(Any::Undefined)
    }
}

impl Out {
    pub fn cast<T>(self) -> Result<T, Self>
    where
        T: TryFrom<Self, Error = Self>,
    {
        T::try_from(self)
    }

    pub fn to_string<T: ReadTxn>(self, txn: &T) -> String {
        match self {
            Out::Any(a) => a.to_string(),
            Out::YText(v) => v.get_string(txn),
            other => other.to_json(txn).to_string(),
        }
    }

    /// The value an item holds, if it holds one.
    pub(crate) fn of(store: &Store, item: u32) -> Option<Out> {
        match &store.items[item as usize].content {
            Content::Str(s) => Some(Out::Any(Any::from(&**s))),
            Content::Embed(any) | Content::Value(any) => Some(Out::Any(any.clone())),
            Content::Type(branch) => Some(Out::of_type(
                store.branches[*branch as usize].handle.clone(),
            )),
            Content::Format(..) | Content::Gone => None,
        }
    }

    pub(crate) fn of_type(handle: Branch) -> Out {
        match handle.kind {
            Kind::Map => Out::YMap(MapRef(handle)),
            Kind::Text => Out::YText(TextRef(handle)),
            Kind::Array => Out::YArray(ArrayRef(handle)),
        }
    }
}

impl<T: Into<Any>> From<T> for Out {
    fn from(v: T) -> Self {
        Out::Any(v.into())
    }
}

macro_rules! out_try_from {
    ($($t:ty),*) => {$(
        impl TryFrom<Out> for $t {
            type Error = Out;

            fn try_from(value: Out) -> Result<Self, Out> {
                match value {
                    Out::Any(any) => <$t>::try_from(any).map_err(Out::Any),
                    other => Err(other),
                }
            }
        }
    )*};
}
out_try_from!(
    bool,
    f32,
    f64,
    i16,
    i32,
    u16,
    u32,
    i64,
    isize,
    String,
    Arc<str>,
    Vec<u8>,
    Arc<[u8]>
);

pub trait ToJson {
    fn to_json<T: ReadTxn>(&self, txn: &T) -> Any;
}

impl ToJson for Out {
    fn to_json<T: ReadTxn>(&self, txn: &T) -> Any {
        json(txn.store(), self.clone())
    }
}

impl ToJson for MapRef {
    fn to_json<T: ReadTxn>(&self, txn: &T) -> Any {
        json(txn.store(), Out::YMap(self.clone()))
    }
}

impl ToJson for ArrayRef {
    fn to_json<T: ReadTxn>(&self, txn: &T) -> Any {
        json(txn.store(), Out::YArray(self.clone()))
    }
}

/// A text becomes its string, a map or array the values in it. Uses its own stack:
/// types may be nested to any depth.
fn json(store: &Store, value: Out) -> Any {
    enum Step {
        Value(Out),
        Map(Vec<Arc<str>>),
        Array(usize),
    }
    let mut steps = vec![Step::Value(value)];
    let mut done: Vec<Any> = Vec::new();
    while let Some(step) = steps.pop() {
        match step {
            Step::Value(Out::Any(any)) => done.push(any),
            Step::Value(Out::YText(text)) => {
                done.push(Any::from(super::text::string_of(store, text.0.idx)));
            }
            Step::Value(Out::YMap(map)) => {
                let entries: Vec<(Arc<str>, Out)> = store.branches[map.0.idx as usize]
                    .map
                    .iter()
                    .filter(|&(_, &item)| !store.items[item as usize].deleted)
                    .filter_map(|(k, &item)| Some((k.clone(), Out::of(store, item)?)))
                    .collect();
                steps.push(Step::Map(entries.iter().map(|(k, _)| k.clone()).collect()));
                steps.extend(entries.into_iter().rev().map(|(_, v)| Step::Value(v)));
            }
            Step::Value(Out::YArray(array)) => {
                let values: Vec<Out> = super::map::live(store, array.0.idx)
                    .filter_map(|item| Out::of(store, item))
                    .collect();
                steps.push(Step::Array(values.len()));
                steps.extend(values.into_iter().rev().map(Step::Value));
            }
            Step::Map(keys) => {
                let values = done.split_off(done.len() - keys.len());
                done.push(Any::Map(Arc::new(
                    keys.iter().map(|k| k.to_string()).zip(values).collect(),
                )));
            }
            Step::Array(len) => {
                let values = done.split_off(done.len() - len);
                done.push(Any::Array(values.into()));
            }
        }
    }
    done.pop().unwrap_or(Any::Null)
}

/// What an inserted value becomes in the document.
pub enum NewContent {
    Str(String),
    Embed(Any),
    Value(Any),
    Format(Arc<str>, Any),
    Type(Kind),
}

pub trait Integrated: Sized {
    fn integrated(store: &Store, item: u32) -> Option<Self>;
}

/// A value on its way into the document.
pub trait Prelim: Sized {
    type Return: Integrated;

    /// The item to make, and what is left to fill it with.
    fn into_content(self) -> (NewContent, Option<Self>);

    fn integrate(self, txn: &mut TransactionMut, branch: u32) {
        let _ = (txn, branch);
    }
}

/// The return value of inserting something that has no handle.
#[derive(Debug)]
pub struct Unused;

impl Integrated for Unused {
    fn integrated(_: &Store, _: u32) -> Option<Self> {
        Some(Unused)
    }
}

impl Integrated for Out {
    fn integrated(store: &Store, item: u32) -> Option<Self> {
        Out::of(store, item)
    }
}

macro_rules! integrated_ref {
    ($($name:ident),*) => {$(
        impl Integrated for $name {
            fn integrated(store: &Store, item: u32) -> Option<Self> {
                $name::try_from(Out::of(store, item)?).ok()
            }
        }
    )*};
}
integrated_ref!(MapRef, TextRef, ArrayRef);

impl<T: Into<Any>> Prelim for T {
    type Return = Unused;

    fn into_content(self) -> (NewContent, Option<Self>) {
        (NewContent::Value(self.into()), None)
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct MapPrelim(HashMap<Arc<str>, In>);

impl Deref for MapPrelim {
    type Target = HashMap<Arc<str>, In>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for MapPrelim {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<S: Into<Arc<str>>, T: Into<In>> FromIterator<(S, T)> for MapPrelim {
    fn from_iter<I: IntoIterator<Item = (S, T)>>(iter: I) -> Self {
        MapPrelim(
            iter.into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        )
    }
}

impl<S: Into<Arc<str>>, T: Into<In>, const C: usize> From<[(S, T); C]> for MapPrelim {
    fn from(entries: [(S, T); C]) -> Self {
        entries.into_iter().collect()
    }
}

impl Prelim for MapPrelim {
    type Return = MapRef;

    fn into_content(self) -> (NewContent, Option<Self>) {
        (NewContent::Type(Kind::Map), Some(self))
    }

    fn integrate(self, txn: &mut TransactionMut, branch: u32) {
        let map = MapRef(txn.store.branches[branch as usize].handle.clone());
        // In key order, so that item ids do not depend on hashing.
        let mut entries: Vec<_> = self.0.into_iter().collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (key, value) in entries {
            map.insert(txn, key, value);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct ArrayPrelim(Vec<In>);

impl Deref for ArrayPrelim {
    type Target = Vec<In>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for ArrayPrelim {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<T: Into<In>> FromIterator<T> for ArrayPrelim {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        ArrayPrelim(iter.into_iter().map(Into::into).collect())
    }
}

impl<I, T> From<I> for ArrayPrelim
where
    I: IntoIterator<Item = T>,
    T: Into<In>,
{
    fn from(iter: I) -> Self {
        iter.into_iter().collect()
    }
}

impl Prelim for ArrayPrelim {
    type Return = ArrayRef;

    fn into_content(self) -> (NewContent, Option<Self>) {
        (NewContent::Type(Kind::Array), Some(self))
    }

    fn integrate(self, txn: &mut TransactionMut, branch: u32) {
        let array = ArrayRef(txn.store.branches[branch as usize].handle.clone());
        for value in self.0 {
            array.push_back(txn, value);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct TextPrelim(String);

/// yrs's deep copy of a value. Copying is editing, which drawing never does:
/// the copy made here is empty.
pub trait AsPrelim {
    type Prelim;

    fn as_prelim<T: ReadTxn>(&self, _txn: &T) -> Self::Prelim
    where
        Self::Prelim: Default,
    {
        Default::default()
    }
}

impl AsPrelim for MapRef {
    type Prelim = MapPrelim;
}

impl AsPrelim for TextRef {
    type Prelim = DeltaPrelim;
}

impl TextPrelim {
    pub fn new<S: Into<String>>(value: S) -> Self {
        TextPrelim(value.into())
    }
}

impl Deref for TextPrelim {
    type Target = String;

    fn deref(&self) -> &String {
        &self.0
    }
}

impl DerefMut for TextPrelim {
    fn deref_mut(&mut self) -> &mut String {
        &mut self.0
    }
}

impl Prelim for TextPrelim {
    type Return = TextRef;

    fn into_content(self) -> (NewContent, Option<Self>) {
        (NewContent::Type(Kind::Text), Some(self))
    }

    fn integrate(self, txn: &mut TransactionMut, branch: u32) {
        if !self.0.is_empty() {
            let text = TextRef(txn.store.branches[branch as usize].handle.clone());
            text.push(txn, &self.0);
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Delta<T = Out> {
    Inserted(T, Option<Box<Attrs>>),
    Deleted(u32),
    Retain(u32, Option<Box<Attrs>>),
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DeltaPrelim(Vec<Delta<In>>);

impl Deref for DeltaPrelim {
    type Target = [Delta<In>];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl From<TextPrelim> for DeltaPrelim {
    fn from(value: TextPrelim) -> Self {
        DeltaPrelim(vec![Delta::Inserted(In::Any(Any::from(value.0)), None)])
    }
}

impl Prelim for DeltaPrelim {
    type Return = TextRef;

    fn into_content(self) -> (NewContent, Option<Self>) {
        (NewContent::Type(Kind::Text), Some(self))
    }

    fn integrate(self, txn: &mut TransactionMut, branch: u32) {
        let text = TextRef(txn.store.branches[branch as usize].handle.clone());
        text.apply_delta(txn, self.0);
    }
}

/// A value to insert into any shared type.
#[derive(Debug, Clone, PartialEq)]
pub enum In {
    Any(Any),
    Text(DeltaPrelim),
    Array(ArrayPrelim),
    Map(MapPrelim),
}

macro_rules! in_from {
    ($($t:ty),*) => {$(
        impl From<$t> for In {
            fn from(value: $t) -> Self {
                In::Any(Any::from(value))
            }
        }
    )*};
}
in_from!(
    bool,
    i16,
    i32,
    i64,
    u16,
    u32,
    f32,
    f64,
    String,
    Arc<str>,
    &str,
    Vec<u8>,
    &[u8]
);

impl From<Any> for In {
    fn from(value: Any) -> Self {
        In::Any(value)
    }
}

impl From<MapPrelim> for In {
    fn from(value: MapPrelim) -> Self {
        In::Map(value)
    }
}

impl From<ArrayPrelim> for In {
    fn from(value: ArrayPrelim) -> Self {
        In::Array(value)
    }
}

impl From<TextPrelim> for In {
    fn from(value: TextPrelim) -> Self {
        In::Text(value.into())
    }
}

impl Prelim for In {
    type Return = Out;

    fn into_content(self) -> (NewContent, Option<Self>) {
        let kind = match &self {
            In::Any(any) => return (NewContent::Value(any.clone()), None),
            In::Text(_) => Kind::Text,
            In::Array(_) => Kind::Array,
            In::Map(_) => Kind::Map,
        };
        (NewContent::Type(kind), Some(self))
    }

    fn integrate(self, txn: &mut TransactionMut, branch: u32) {
        match self {
            In::Any(_) => {}
            In::Text(prelim) => prelim.integrate(txn, branch),
            In::Array(prelim) => prelim.integrate(txn, branch),
            In::Map(prelim) => prelim.integrate(txn, branch),
        }
    }
}

/// A value embedded in a text.
#[derive(Debug)]
pub enum EmbedPrelim<T> {
    Primitive(Any),
    Shared(T),
}

impl<T: Into<Any>> From<T> for EmbedPrelim<T> {
    fn from(value: T) -> Self {
        EmbedPrelim::Primitive(value.into())
    }
}

macro_rules! embed_shared {
    ($($t:ty),*) => {$(
        impl From<$t> for EmbedPrelim<$t> {
            fn from(value: $t) -> Self {
                EmbedPrelim::Shared(value)
            }
        }
    )*};
}
embed_shared!(MapPrelim, ArrayPrelim, TextPrelim, DeltaPrelim);

impl<T: Prelim> Prelim for EmbedPrelim<T> {
    type Return = T::Return;

    fn into_content(self) -> (NewContent, Option<Self>) {
        match self {
            EmbedPrelim::Primitive(any) => (NewContent::Embed(any), None),
            EmbedPrelim::Shared(shared) => {
                let (content, rest) = shared.into_content();
                (content, rest.map(EmbedPrelim::Shared))
            }
        }
    }

    fn integrate(self, txn: &mut TransactionMut, branch: u32) {
        if let EmbedPrelim::Shared(shared) = self {
            shared.integrate(txn, branch);
        }
    }
}
