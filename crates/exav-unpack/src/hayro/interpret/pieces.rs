//! The triangles or patches of a mesh, in the memory all the meshes and
//! functions of a document may take: a piece takes a hundred times the bytes it
//! is coded in.

use crate::hayro::syntax::xref::XRef;
use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Bytes of the room meshes and functions share, taken until dropped.
#[derive(Debug)]
pub(crate) struct Room {
    held: Arc<AtomicU64>,
    bytes: u64,
}

impl Room {
    /// `None`: there is no room, which the document is told.
    pub(crate) fn take(xref: &XRef<'_>, bytes: u64) -> Option<Self> {
        let counters = xref.counters();
        let held = counters.held();
        if held.load(Ordering::Relaxed).saturating_add(bytes) > counters.max_decoded() {
            counters.set_cut();
            counters.set_crowded();
            return None;
        }
        held.fetch_add(bytes, Ordering::Relaxed);
        Some(Self {
            held: held.clone(),
            bytes,
        })
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        self.held.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

/// Pieces of a mesh, taken from the room they share until dropped.
#[derive(Debug)]
pub struct Pieces<T> {
    items: Vec<T>,
    bytes: u64,
    held: Arc<AtomicU64>,
    max: u64,
    /// A piece did not fit.
    pub(crate) cut: bool,
}

impl<T> Pieces<T> {
    /// `held` is what the meshes take now, and `max` the most they may.
    pub(crate) fn new(held: &Arc<AtomicU64>, max: u64) -> Self {
        Self {
            items: Vec::new(),
            bytes: 0,
            held: held.clone(),
            max,
            cut: false,
        }
    }

    /// Whether `bytes` more fit; notes the cut when they do not.
    pub(crate) fn fits(&mut self, bytes: usize) -> bool {
        let held = self.held.load(Ordering::Relaxed);
        let fits = held.saturating_add(bytes as u64) <= self.max;
        self.cut |= !fits;
        fits
    }

    /// Adds a piece that takes `more` bytes outside itself. `false`: it does
    /// not fit.
    pub(crate) fn push(&mut self, item: T, more: usize) -> bool {
        let bytes = size_of::<T>() + more;
        if !self.fits(bytes) {
            return false;
        }
        self.held.fetch_add(bytes as u64, Ordering::Relaxed);
        self.bytes += bytes as u64;
        self.items.push(item);
        true
    }

    pub(crate) fn finish(mut self) -> Self {
        self.items.shrink_to_fit();
        self
    }
}

impl<T> Deref for Pieces<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.items
    }
}

impl<T> Drop for Pieces<T> {
    fn drop(&mut self) {
        self.held.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}
