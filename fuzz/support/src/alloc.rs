//! A global allocator that counts the bytes held, so that a target can hold a
//! run to a ceiling: a limit that only the kernel enforces
//! (`-rss_limit_mb`) lets a case take a hundred times what it promises.
//!
//! It is the heap of every binary that uses this module: a target runs the
//! code under [`bounded`]. An allocation that passes the ceiling aborts at
//! once, so the report's stack is the one that made it. Only Rust allocations
//! are counted, those of every thread together.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static CEILING: AtomicUsize = AtomicUsize::new(usize::MAX);

struct Counting;

#[global_allocator]
static HEAP: Counting = Counting;

fn grew(bytes: usize) {
    let live = LIVE.fetch_add(bytes, Relaxed).saturating_add(bytes);
    PEAK.fetch_max(live, Relaxed);
    let ceiling = CEILING.load(Relaxed);
    if live > ceiling {
        // Off first: the message allocates.
        CEILING.store(usize::MAX, Relaxed);
        eprintln!(
            "exav-fuzz: memory bound passed by an allocation of {bytes} bytes \
             ({} over the ceiling)",
            live - ceiling
        );
        std::process::abort();
    }
}

// SAFETY: every call goes to `System` with the arguments it was given; the
// counting touches atomics only.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        grew(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        grew(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        match size.checked_sub(layout.size()) {
            Some(more) => grew(more),
            None => {
                LIVE.fetch_sub(layout.size() - size, Relaxed);
            }
        }
        unsafe { System.realloc(ptr, layout, size) }
    }
}

/// The ceiling taken off again, on a return or an unwind.
struct Lift;

impl Drop for Lift {
    fn drop(&mut self) {
        CEILING.store(usize::MAX, Relaxed);
    }
}

/// Runs `f`, which may hold at most `max` bytes more than are held now. With
/// `EXAV_FUZZ_PEAK` set, prints what it held, for choosing a ceiling.
pub fn bounded<R>(max: usize, f: impl FnOnce() -> R) -> R {
    static PRINT: OnceLock<bool> = OnceLock::new();
    let print = *PRINT.get_or_init(|| std::env::var_os("EXAV_FUZZ_PEAK").is_some());
    let start = LIVE.load(Relaxed);
    PEAK.store(start, Relaxed);
    CEILING.store(start.saturating_add(max), Relaxed);
    let lift = Lift;
    let out = f();
    drop(lift);
    if print {
        let peak = PEAK.load(Relaxed) - start;
        eprintln!("exav-fuzz: peak {peak} of {max}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Other tests of the crate allocate on their own threads, so the figure is
    // a floor, with a large block that nothing else there comes near.
    #[test]
    fn what_is_held_and_given_back_is_counted() {
        const BIG: usize = 64 << 20;
        let start = LIVE.load(Relaxed);
        bounded(usize::MAX / 2, || {
            let mut v: Vec<u8> = Vec::with_capacity(BIG);
            v.push(1);
            v.reserve_exact(2 * BIG);
            assert!(LIVE.load(Relaxed) - start >= 2 * BIG);
        });
        assert!(PEAK.load(Relaxed) - start >= 2 * BIG);
        assert!(LIVE.load(Relaxed) - start < BIG);
    }
}
