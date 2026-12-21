//! A counting allocator for the tests that say how much a read holds at its
//! peak (`office_memory`, `dwg_memory`, `threemf_memory`): the one place it is
//! written. The counters are the process's, so a measure is taken with no
//! other test of the binary allocating: [`alone`] holds the others off for as
//! long as its guard lives (a test that builds its input first takes it
//! first), and [`peak_of`] and [`held_by`] take it themselves for the call.
#![allow(dead_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

struct Counting;

static NOW: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call is the system allocator's, with the sizes counted around
// it in atomics; nothing here panics.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract for `alloc` is `System.alloc`'s.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            let now = NOW.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(now, Ordering::Relaxed);
        }
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        // SAFETY: the caller passes a block of this allocator, that is of
        // `System`, with its layout: `System.dealloc`'s contract.
        unsafe { System.dealloc(p, layout) };
        NOW.fetch_sub(layout.size(), Ordering::Relaxed);
    }

    unsafe fn realloc(&self, p: *mut u8, layout: Layout, new: usize) -> *mut u8 {
        // SAFETY: as in `dealloc`, and the caller's `new` is `System.realloc`'s.
        let q = unsafe { System.realloc(p, layout, new) };
        if !q.is_null() {
            if new >= layout.size() {
                let now =
                    NOW.fetch_add(new - layout.size(), Ordering::Relaxed) + new - layout.size();
                PEAK.fetch_max(now, Ordering::Relaxed);
            } else {
                NOW.fetch_sub(layout.size() - new, Ordering::Relaxed);
            }
        }
        q
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

thread_local! {
    /// This thread holds [`ONE_AT_A_TIME`]: a measure inside a test that took
    /// [`alone`] does not wait for itself.
    static HOLDING: Cell<bool> = const { Cell::new(false) };
}

/// The guard of [`alone`]: while it lives, no other test of the binary runs
/// a measure or a guard of its own.
pub struct Alone(Option<MutexGuard<'static, ()>>);

impl Drop for Alone {
    fn drop(&mut self) {
        if self.0.is_some() {
            HOLDING.set(false);
        }
    }
}

/// Holds the other tests off until the guard is dropped, so that what they
/// allocate (the documents they build, above all) is not in a measure. A
/// guard taken while this thread holds one is a no-op.
pub fn alone() -> Alone {
    if HOLDING.get() {
        return Alone(None);
    }
    let guard = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    HOLDING.set(true);
    Alone(Some(guard))
}

/// What `f` allocated at its peak, beyond what was held when it began. What it
/// returns is kept alive until the measure is taken.
pub fn peak_of<T>(f: impl FnOnce() -> T) -> (usize, T) {
    let _alone = alone();
    let before = NOW.load(Ordering::Relaxed);
    PEAK.store(before, Ordering::Relaxed);
    let out = f();
    (PEAK.load(Ordering::Relaxed).saturating_sub(before), out)
}

/// What is still held when `f` returns, beyond what was held when it began:
/// what it returns, and whatever else it kept.
pub fn held_by<T>(f: impl FnOnce() -> T) -> (usize, T) {
    let _alone = alone();
    let before = NOW.load(Ordering::Relaxed);
    let out = f();
    (NOW.load(Ordering::Relaxed).saturating_sub(before), out)
}
