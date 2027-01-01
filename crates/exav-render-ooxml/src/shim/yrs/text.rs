//! Text: the operations and the diff, following yrs 0.27.4 `types/text.rs`.

use std::sync::Arc;

use super::Any;
use super::ids::{ID, Snapshot};
use super::shared::{Attrs, Branch, Delta, Integrated, NewContent, Out, Prelim};
use super::store::{Content, Position, Store, apply_format};
use super::txn::{ReadTxn, TransactionMut};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    Added,
    Removed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YChange {
    pub kind: ChangeKind,
    pub id: ID,
}

impl YChange {
    pub fn identity(change: YChange) -> YChange {
        change
    }
}

/// A run of text, or one embed, with its formatting.
#[derive(Debug, Clone, PartialEq)]
pub struct Diff<T> {
    pub insert: Out,
    pub attributes: Option<Box<Attrs>>,
    pub ychange: Option<T>,
}

impl<T> Diff<T> {
    pub fn new(insert: Out, attributes: Option<Box<Attrs>>) -> Self {
        Diff::with_change(insert, attributes, None)
    }

    pub fn with_change(insert: Out, attributes: Option<Box<Attrs>>, ychange: Option<T>) -> Self {
        Diff {
            insert,
            attributes,
            ychange,
        }
    }
}

pub(crate) fn string_of(store: &Store, branch: u32) -> String {
    let mut out = String::new();
    let mut next = store.branches[branch as usize].head;
    while let Some(idx) = next {
        let item = &store.items[idx as usize];
        if !item.deleted
            && let Content::Str(s) = &item.content
        {
            out.push_str(s);
        }
        next = item.next;
    }
    out
}

fn diff_of<D>(store: &Store, branch: u32) -> Vec<Diff<D>> {
    let mut ops = Vec::new();
    let mut buf = String::new();
    let mut attrs = Attrs::new();
    let boxed = |attrs: &Attrs| (!attrs.is_empty()).then(|| Box::new(attrs.clone()));
    let pack = |buf: &mut String, attrs: &Attrs, ops: &mut Vec<Diff<D>>| {
        if !buf.is_empty() {
            let text = Out::Any(Any::from(std::mem::take(buf)));
            ops.push(Diff::new(text, boxed(attrs)));
        }
    };
    let mut next = store.branches[branch as usize].head;
    while let Some(idx) = next {
        let item = &store.items[idx as usize];
        next = item.next;
        if item.deleted {
            continue;
        }
        match &item.content {
            Content::Str(s) => buf.push_str(s),
            Content::Format(key, value) => {
                pack(&mut buf, &attrs, &mut ops);
                apply_format(&mut attrs, key, value);
            }
            _ => {
                pack(&mut buf, &attrs, &mut ops);
                if let Some(value) = Out::of(store, idx) {
                    ops.push(Diff::new(value, boxed(&attrs)));
                }
            }
        }
    }
    pack(&mut buf, &attrs, &mut ops);
    ops
}

/// A value inserted by a delta: a string joins the text, anything else is embedded.
struct DeltaChunk<P>(P);

impl<P: Prelim> Prelim for DeltaChunk<P> {
    type Return = super::shared::Unused;

    fn into_content(self) -> (NewContent, Option<Self>) {
        let (content, rest) = self.0.into_content();
        let content = match content {
            NewContent::Value(Any::String(s)) => NewContent::Str(s.to_string()),
            NewContent::Value(other) => NewContent::Embed(other),
            other => other,
        };
        (content, rest.map(DeltaChunk))
    }

    fn integrate(self, txn: &mut TransactionMut, branch: u32) {
        self.0.integrate(txn, branch);
    }
}

struct Chunk<'a>(&'a str);

impl Prelim for Chunk<'_> {
    type Return = super::shared::Unused;

    fn into_content(self) -> (NewContent, Option<Self>) {
        (NewContent::Str(self.0.to_owned()), None)
    }
}

/// Inserts a format mark before `pos.right` and steps over it.
fn push_format(txn: &mut TransactionMut, pos: &mut Position, key: Arc<str>, value: Any) {
    struct Mark(Arc<str>, Any);
    impl Prelim for Mark {
        type Return = super::shared::Unused;

        fn into_content(self) -> (NewContent, Option<Self>) {
            (NewContent::Format(self.0, self.1), None)
        }
    }
    let left = txn.store.left_of(pos);
    let item = txn.create_item(pos.branch, left, None, Mark(key, value));
    pos.right = item;
    txn.store.forward(pos);
}

/// Keys in order, so that item ids do not depend on hashing.
fn sorted(attrs: Attrs) -> Vec<(Arc<str>, Any)> {
    let mut attrs: Vec<_> = attrs.into_iter().collect();
    attrs.sort_by(|a, b| a.0.cmp(&b.0));
    attrs
}

/// Skips deleted items and marks that already say what `attrs` asks for.
fn minimize_attr_changes(store: &mut Store, pos: &mut Position, attrs: &Attrs) {
    loop {
        store.skip_deleted(pos);
        let Some(right) = pos.right else {
            break;
        };
        match &store.items[right as usize].content {
            Content::Format(k, v) if attrs.get(k) == Some(v) => {}
            _ => break,
        }
        store.forward(pos);
    }
}

/// Puts the marks that differ from the formatting in force, and returns what to
/// restore afterwards.
fn insert_attributes(txn: &mut TransactionMut, pos: &mut Position, attrs: Attrs) -> Attrs {
    let mut negated = Attrs::new();
    for (key, value) in sorted(attrs) {
        let current = pos.attrs.as_ref().and_then(|a| a.get(&key));
        let current = current.cloned().unwrap_or(Any::Null);
        if value != current {
            negated.insert(key.clone(), current);
            push_format(txn, pos, key, value);
        }
    }
    negated
}

fn insert_negated_attributes(txn: &mut TransactionMut, pos: &mut Position, mut attrs: Attrs) {
    loop {
        txn.store.skip_deleted(pos);
        let Some(right) = pos.right else {
            break;
        };
        match &txn.store.items[right as usize].content {
            Content::Format(key, value) if attrs.get(key) == Some(value) => {
                attrs.remove(key);
            }
            _ => break,
        }
        txn.store.forward(pos);
    }
    for (key, value) in sorted(attrs) {
        push_format(txn, pos, key, value);
    }
}

/// Inserts `value` with exactly the formatting in `attrs`.
fn insert<P: Prelim>(
    txn: &mut TransactionMut,
    pos: &mut Position,
    value: P,
    mut attrs: Attrs,
) -> Option<u32> {
    if let Some(current) = &pos.attrs {
        for key in current.keys() {
            attrs.entry(key.clone()).or_insert(Any::Null);
        }
    }
    minimize_attr_changes(&mut txn.store, pos, &attrs);
    let negated = insert_attributes(txn, pos, attrs);
    let left = txn.store.left_of(pos);
    let item = txn.create_item(pos.branch, left, None, value);
    if item.is_some() {
        pos.right = item;
        txn.store.forward(pos);
    }
    insert_negated_attributes(txn, pos, negated);
    item
}

fn remove(txn: &mut TransactionMut, pos: &mut Position, len: u32) {
    let mut remaining = len;
    let start = pos.right;
    let start_attrs = pos.attrs.clone();
    while let Some(right) = pos.right {
        if remaining == 0 {
            break;
        }
        let item = &txn.store.items[right as usize];
        if !item.deleted && item.content.is_countable() {
            if remaining < item.units {
                let offset = txn.store.clock_offset(right, remaining);
                remaining = 0;
                txn.store.split(right, offset);
            } else {
                remaining -= item.units;
            }
            txn.delete(right);
        }
        txn.store.forward(pos);
    }
    assert!(
        remaining == 0,
        "Couldn't remove {len} elements from an array. Only {} of them were successfully removed.",
        len - remaining
    );
    if let (Some(start), Some(start_attrs), Some(end_attrs)) = (start, start_attrs, &mut pos.attrs)
    {
        // The formats after the removal stay counted in `pos`.
        clean_format_gap(txn, start, pos.right, &start_attrs, end_attrs);
    }
}

/// Deletes the marks of a removed stretch that no longer change anything.
fn clean_format_gap(
    txn: &mut TransactionMut,
    start: u32,
    mut end: Option<u32>,
    start_attrs: &Attrs,
    end_attrs: &mut Attrs,
) {
    while let Some(idx) = end {
        let item = &txn.store.items[idx as usize];
        match &item.content {
            Content::Str(_) | Content::Embed(_) => break,
            Content::Format(key, value) if !item.deleted => {
                apply_format(end_attrs, key, value);
            }
            _ => {}
        }
        end = item.next;
    }
    let mut next = Some(start);
    while next != end {
        let Some(idx) = next else {
            break;
        };
        let item = &txn.store.items[idx as usize];
        next = item.next;
        if !item.deleted
            && let Content::Format(key, value) = &item.content
        {
            let after = end_attrs.get(key).unwrap_or(&Any::Null);
            let before = start_attrs.get(key).unwrap_or(&Any::Null);
            if after != value || before == value {
                txn.delete(idx);
            }
        }
    }
}

/// Applies `attrs` to the next `len` units.
fn insert_format(txn: &mut TransactionMut, pos: &mut Position, mut len: u32, attrs: Attrs) {
    minimize_attr_changes(&mut txn.store, pos, &attrs);
    let mut negated = insert_attributes(txn, pos, attrs.clone());
    loop {
        // Deleted items are passed over while there is anything left to do.
        if len > 0 || !negated.is_empty() {
            txn.store.skip_deleted(pos);
        }
        let Some(right) = pos.right else {
            break;
        };
        let item = &txn.store.items[right as usize];
        let is_mark = matches!(item.content, Content::Format(..));
        if !(len > 0 || (!negated.is_empty() && is_mark)) {
            break;
        }
        if let Content::Format(key, value) = &item.content {
            if let Some(wanted) = attrs.get(key) {
                if wanted == value {
                    negated.remove(key);
                } else {
                    negated.insert(key.clone(), value.clone());
                }
                txn.delete(right);
            }
        } else if len < item.units {
            let offset = txn.store.clock_offset(right, len);
            pos.right = txn.store.split(right, offset);
            break;
        } else {
            len -= item.units;
        }
        txn.store.forward(pos);
    }
    insert_negated_attributes(txn, pos, negated);
}

fn integrated<T: Integrated>(txn: &TransactionMut, item: Option<u32>) -> T {
    let value = item.and_then(|item| T::integrated(&txn.store, item));
    value.expect("an embedded value was inserted")
}

/// As in yrs, an index past the end means the end, except when removing.
pub trait Text: AsRef<Branch> + Sized {
    fn len<T: ReadTxn>(&self, txn: &T) -> u32 {
        txn.store().branches[self.as_ref().idx as usize].content_len
    }

    fn get_string<T: ReadTxn>(&self, txn: &T) -> String {
        string_of(txn.store(), self.as_ref().idx)
    }

    /// Inserts a string that takes the formatting before it.
    fn insert(&self, txn: &mut TransactionMut, index: u32, chunk: &str) {
        if chunk.is_empty() {
            return;
        }
        let mut pos = txn.store.find_position(self.as_ref().idx, index);
        txn.store.skip_deleted(&mut pos);
        let left = txn.store.left_of(&pos);
        txn.create_item(pos.branch, left, None, Chunk(chunk));
    }

    fn insert_with_attributes(
        &self,
        txn: &mut TransactionMut,
        index: u32,
        chunk: &str,
        attributes: Attrs,
    ) {
        if chunk.is_empty() {
            return;
        }
        let mut pos = txn.store.find_position(self.as_ref().idx, index);
        insert(txn, &mut pos, Chunk(chunk), attributes);
    }

    fn insert_embed<V>(&self, txn: &mut TransactionMut, index: u32, content: V) -> V::Return
    where
        V: Into<super::shared::EmbedPrelim<V>> + Prelim,
    {
        let pos = txn.store.find_position(self.as_ref().idx, index);
        let left = txn.store.left_of(&pos);
        let item = txn.create_item(pos.branch, left, None, content.into());
        integrated(txn, item)
    }

    fn insert_embed_with_attributes<V>(
        &self,
        txn: &mut TransactionMut,
        index: u32,
        embed: V,
        attributes: Attrs,
    ) -> V::Return
    where
        V: Into<super::shared::EmbedPrelim<V>> + Prelim,
    {
        let mut pos = txn.store.find_position(self.as_ref().idx, index);
        let item = insert(txn, &mut pos, embed.into(), attributes);
        integrated(txn, item)
    }

    fn apply_delta<D, P>(&self, txn: &mut TransactionMut, delta: D)
    where
        D: IntoIterator<Item = Delta<P>>,
        P: Prelim,
    {
        let branch = self.as_ref().idx;
        let mut pos = Position {
            branch,
            right: txn.store.branches[branch as usize].head,
            attrs: Some(Attrs::new()),
        };
        for delta in delta {
            match delta {
                Delta::Inserted(value, attrs) => {
                    let attrs = attrs.map(|a| *a).unwrap_or_default();
                    insert(txn, &mut pos, DeltaChunk(value), attrs);
                }
                Delta::Deleted(len) => remove(txn, &mut pos, len),
                Delta::Retain(len, attrs) => {
                    let attrs = attrs.map(|a| *a).unwrap_or_default();
                    insert_format(txn, &mut pos, len, attrs);
                }
            }
        }
    }

    fn push(&self, txn: &mut TransactionMut, chunk: &str) {
        let len = self.len(txn);
        self.insert(txn, len, chunk);
    }

    /// # Panics
    /// If the range reaches past the end.
    fn remove_range(&self, txn: &mut TransactionMut, index: u32, len: u32) {
        let mut pos = txn.store.find_position(self.as_ref().idx, index);
        remove(txn, &mut pos, len);
    }

    fn format(&self, txn: &mut TransactionMut, index: u32, len: u32, attributes: Attrs) {
        let mut pos = txn.store.find_position(self.as_ref().idx, index);
        insert_format(txn, &mut pos, len, attributes);
    }

    /// The content as runs of equal formatting. There is no history, so
    /// `_compute_ychange` is never called.
    fn diff<T, D, F>(&self, txn: &T, _compute_ychange: F) -> Vec<Diff<D>>
    where
        T: ReadTxn,
        F: Fn(YChange) -> D,
    {
        diff_of(txn.store(), self.as_ref().idx)
    }

    /// There is no history: the content now, whatever the snapshots say.
    fn diff_range<T, D, F>(
        &self,
        txn: &mut T,
        _hi: Option<&Snapshot>,
        _lo: Option<&Snapshot>,
        compute_ychange: F,
    ) -> Vec<Diff<D>>
    where
        T: ReadTxn,
        F: Fn(YChange) -> D,
    {
        self.diff(txn, compute_ychange)
    }
}

impl<T> From<Diff<T>> for Delta {
    fn from(value: Diff<T>) -> Self {
        Delta::Inserted(value.insert, value.attributes)
    }
}
