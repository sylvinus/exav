//! Maps and arrays. A map is read in key order.

use std::collections::btree_map;
use std::sync::Arc;

use super::Any;
use super::shared::{Branch, Integrated, Out, Prelim};
use super::store::Store;
use super::txn::{ReadTxn, TransactionMut};

fn integrated<T: Integrated>(txn: &TransactionMut, item: Option<u32>) -> T {
    let value = item.and_then(|item| T::integrated(&txn.store, item));
    value.expect("a value was inserted")
}

fn entry(store: &Store, branch: u32, key: &str) -> Option<u32> {
    let item = *store.branches[branch as usize].map.get(key)?;
    (!store.items[item as usize].deleted).then_some(item)
}

/// The live entries of a map, in key order.
pub struct MapIter<'a> {
    store: &'a Store,
    entries: btree_map::Iter<'a, Arc<str>, u32>,
}

impl<'a> Iterator for MapIter<'a> {
    type Item = (&'a str, Out);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let (key, &item) = self.entries.next()?;
            if !self.store.items[item as usize].deleted
                && let Some(value) = Out::of(self.store, item)
            {
                return Some((key, value));
            }
        }
    }
}

pub trait Map: AsRef<Branch> + Sized {
    fn len<T: ReadTxn>(&self, txn: &T) -> u32 {
        self.iter(txn).count() as u32
    }

    fn iter<'a, T: ReadTxn>(&self, txn: &'a T) -> MapIter<'a> {
        let store = txn.store();
        MapIter {
            store,
            entries: store.branches[self.as_ref().idx as usize].map.iter(),
        }
    }

    fn keys<'a, T: ReadTxn>(&self, txn: &'a T) -> impl Iterator<Item = &'a str> {
        self.iter(txn).map(|(key, _)| key)
    }

    fn values<T: ReadTxn>(&self, txn: &T) -> impl Iterator<Item = Out> {
        self.iter(txn).map(|(_, value)| value)
    }

    fn get<T: ReadTxn>(&self, txn: &T, key: &str) -> Option<Out> {
        let store = txn.store();
        Out::of(store, entry(store, self.as_ref().idx, key)?)
    }

    fn contains_key<T: ReadTxn>(&self, txn: &T, key: &str) -> bool {
        entry(txn.store(), self.as_ref().idx, key).is_some()
    }

    fn insert<K, V>(&self, txn: &mut TransactionMut, key: K, value: V) -> V::Return
    where
        K: Into<Arc<str>>,
        V: Prelim,
    {
        let item = txn.create_item(self.as_ref().idx, None, Some(key.into()), value);
        integrated(txn, item)
    }

    /// Inserts `value` unless the key already holds it.
    fn try_update<K, V>(&self, txn: &mut TransactionMut, key: K, value: V) -> bool
    where
        K: Into<Arc<str>>,
        V: Into<Any>,
    {
        let key = key.into();
        let value = value.into();
        if matches!(self.get(txn, &key), Some(Out::Any(old)) if old == value) {
            return false;
        }
        self.insert(txn, key, value);
        true
    }

    fn remove(&self, txn: &mut TransactionMut, key: &str) -> Option<Out> {
        let item = entry(&txn.store, self.as_ref().idx, key)?;
        let previous = Out::of(&txn.store, item);
        txn.delete(item);
        previous
    }

    fn clear(&self, txn: &mut TransactionMut) {
        let data = &txn.store.branches[self.as_ref().idx as usize];
        for item in data.map.values().copied().collect::<Vec<_>>() {
            txn.delete(item);
        }
    }
}

/// The live items of a sequence.
pub(crate) fn live(store: &Store, branch: u32) -> impl Iterator<Item = u32> {
    let mut next = store.branches[branch as usize].head;
    std::iter::from_fn(move || {
        while let Some(idx) = next {
            let item = &store.items[idx as usize];
            next = item.next;
            if !item.deleted && item.content.is_countable() {
                return Some(idx);
            }
        }
        None
    })
}

pub trait Array: AsRef<Branch> + Sized {
    fn len<T: ReadTxn>(&self, txn: &T) -> u32 {
        txn.store().branches[self.as_ref().idx as usize].content_len
    }

    fn iter<'a, T: ReadTxn>(&self, txn: &'a T) -> impl Iterator<Item = Out> + use<'a, Self, T> {
        let store = txn.store();
        live(store, self.as_ref().idx).filter_map(move |item| Out::of(store, item))
    }

    fn get<T: ReadTxn>(&self, txn: &T, index: u32) -> Option<Out> {
        // Every array element is its own item.
        let store = txn.store();
        let (item, _) = store.unit_at(self.as_ref().idx, index)?;
        Out::of(store, item)
    }

    /// # Panics
    /// If `index` is past the end.
    fn insert<V: Prelim>(&self, txn: &mut TransactionMut, index: u32, value: V) -> V::Return {
        assert!(
            index <= self.len(txn),
            "Index {index} is outside of the range of an array"
        );
        let branch = self.as_ref().idx;
        let left = if index == self.len(txn) {
            txn.store.branches[branch as usize].tail
        } else {
            let pos = txn.store.find_position(branch, index);
            txn.store.left_of(&pos)
        };
        let item = txn.create_item(branch, left, None, value);
        integrated(txn, item)
    }

    fn insert_range<T, V>(&self, txn: &mut TransactionMut, index: u32, values: T)
    where
        T: IntoIterator<Item = V>,
        V: Into<Any>,
    {
        for (at, value) in (index..).zip(values) {
            let value: Any = value.into();
            self.insert(txn, at, value);
        }
    }

    fn push_back<V: Prelim>(&self, txn: &mut TransactionMut, value: V) -> V::Return {
        let len = self.len(txn);
        self.insert(txn, len, value)
    }

    fn push_front<V: Prelim>(&self, txn: &mut TransactionMut, value: V) -> V::Return {
        self.insert(txn, 0, value)
    }

    /// # Panics
    /// If the range reaches past the end.
    fn remove_range(&self, txn: &mut TransactionMut, index: u32, len: u32) {
        assert!(
            index
                .checked_add(len)
                .is_some_and(|end| end <= self.len(txn)),
            "Length exceeded"
        );
        let items: Vec<u32> = live(&txn.store, self.as_ref().idx)
            .skip(index as usize)
            .take(len as usize)
            .collect();
        for item in items {
            txn.delete(item);
        }
    }

    fn remove(&self, txn: &mut TransactionMut, index: u32) {
        self.remove_range(txn, index, 1);
    }
}
