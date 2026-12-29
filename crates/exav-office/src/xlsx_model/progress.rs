// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! Liveness reporting for long synchronous workbook calls.
//!
//! Parsing and recalculation call [`tick`] once per unit of work (a cell read,
//! a formula evaluated); every [`EVERY`] ticks the registered hook runs, so a
//! host blocked in one call can report that it is still alive.

use std::cell::Cell;

/// Ticks between two hook calls.
pub const EVERY: u32 = 4096;

thread_local! {
    static HOOK: Cell<Option<fn()>> = const { Cell::new(None) };
    static TICKS: Cell<u32> = const { Cell::new(0) };
}

/// Registers the function [`tick`] and [`pulse`] call; `None` removes it.
/// The hook must not call back into the document: it can run while a
/// transaction is held.
pub fn set_hook(hook: Option<fn()>) {
    HOOK.with(|slot| slot.set(hook));
}

/// Counts one unit of work and calls the hook every [`EVERY`] units.
pub fn tick() {
    let due = TICKS.with(|count| {
        let next = count.get().wrapping_add(1);
        count.set(next);
        next % EVERY == 0
    });
    if due {
        pulse();
    }
}

/// Counts `n` units of work at once, calling the hook once for each [`EVERY`]
/// boundary the count crosses.
pub fn tick_n(n: u64) {
    let crossed = TICKS.with(|count| {
        let before = u64::from(count.get());
        let after = before.saturating_add(n);
        count.set(after as u32);
        after / u64::from(EVERY) - before / u64::from(EVERY)
    });
    for _ in 0..crossed {
        pulse();
    }
}

/// Calls the hook now, for coarse steps that may each take a while.
pub fn pulse() {
    if let Some(hook) = HOOK.with(Cell::get) {
        hook();
    }
}

