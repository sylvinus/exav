//! What one page may make the interpreter and its device hold at once.
//!
//! The device counts its scene in with [`PageMemory::add`] and stops itself.
//! The interpreter asks before it grows a collection, and a refusal ends the
//! reading of the page.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// The interpreter is given this much, or an eighth of a smaller bound,
/// however full the device has made it: a page with a large scene still has its
/// text read.
const FLOOR: u64 = 1 << 20;

/// See the module.
#[derive(Debug)]
pub struct PageMemory {
    max: u64,
    used: AtomicU64,
    /// What of `used` the interpreter took.
    taken: AtomicU64,
    refused: AtomicBool,
}

impl PageMemory {
    /// A bound of `max` bytes; `None` is no bound.
    pub fn new(max: Option<u64>) -> Arc<Self> {
        Arc::new(Self {
            max: max.unwrap_or(u64::MAX),
            used: AtomicU64::new(0),
            taken: AtomicU64::new(0),
            refused: AtomicBool::new(false),
        })
    }

    /// The bound.
    pub fn max(&self) -> u64 {
        self.max
    }

    /// What is held now.
    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Relaxed)
    }

    /// Whether the interpreter was refused room: the page is not read whole.
    pub fn is_refused(&self) -> bool {
        self.refused.load(Ordering::Relaxed)
    }

    /// Counts `bytes` the device holds. `false`: the bound is passed.
    pub fn add(&self, bytes: u64) -> bool {
        let used = self.used().saturating_add(bytes);
        self.used.store(used, Ordering::Relaxed);
        used <= self.max
    }

    /// Takes `bytes` for the interpreter. `false`: there is no room, and the
    /// page is over.
    pub fn take(&self, bytes: u64) -> bool {
        let taken = self.taken.load(Ordering::Relaxed).saturating_add(bytes);
        let fits =
            self.used().saturating_add(bytes) <= self.max || taken <= FLOOR.min(self.max / 8);
        if self.is_refused() || !fits {
            self.refused.store(true, Ordering::Relaxed);
            return false;
        }
        self.add(bytes);
        self.taken.store(taken, Ordering::Relaxed);
        true
    }

    /// Gives back what [`PageMemory::take`] granted.
    pub fn give(&self, bytes: u64) {
        self.used
            .store(self.used().saturating_sub(bytes), Ordering::Relaxed);
        let taken = self.taken.load(Ordering::Relaxed).saturating_sub(bytes);
        self.taken.store(taken, Ordering::Relaxed);
    }
}

/// Bytes taken until dropped.
#[derive(Debug)]
pub(crate) struct Held {
    memory: Arc<PageMemory>,
    bytes: u64,
}

impl Held {
    pub(crate) fn new(memory: &Arc<PageMemory>) -> Self {
        Self {
            memory: memory.clone(),
            bytes: 0,
        }
    }

    pub(crate) fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Takes `more` besides. `false`: refused.
    pub(crate) fn take(&mut self, more: usize) -> bool {
        let more = more as u64;
        // Most lists have the room already.
        let granted = more == 0 || self.memory.take(more);
        if granted {
            self.bytes += more;
        }
        granted
    }

    pub(crate) fn give(&mut self, less: usize) {
        let less = (less as u64).min(self.bytes);
        self.memory.give(less);
        self.bytes -= less;
    }

    /// Holds the room of a list about to have `len` items of `size` bytes: it
    /// grows by doubling. `false`: refused, and it is not to grow.
    pub(crate) fn room(&mut self, len: usize, size: usize) -> bool {
        let room = len
            .max(64)
            .checked_next_power_of_two()
            .unwrap_or(usize::MAX);
        let bytes = room.saturating_mul(size) as u64;
        bytes <= self.bytes || self.take((bytes - self.bytes) as usize)
    }

    /// Gives all of it back.
    pub(crate) fn release(&mut self) {
        self.memory.give(self.bytes);
        self.bytes = 0;
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.release();
    }
}
