// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Liveness reporting for long synchronous engine calls.
//!
//! Long loops call [`tick`] once per unit of work; every [`EVERY`] ticks the
//! hook runs. In a wasm32 build with no hook registered, the hook is
//! `globalThis.__betterofficeEngineProgress` when the host installed one, so a
//! worker blocked in one call can report that it is still alive.

use std::cell::Cell;

/// Ticks between two hook calls.
pub const EVERY: u32 = 128;

thread_local! {
    static HOOK: Cell<Option<fn()>> = const { Cell::new(None) };
    static TICKS: Cell<u32> = const { Cell::new(0) };
}

/// Registers the function [`tick`] and [`pulse`] call; `None` restores the default.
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

/// Calls the hook now, for coarse units that may each take a while.
pub fn pulse() {
    match HOOK.with(Cell::get) {
        Some(hook) => hook(),
        None => host_progress(),
    }
}

#[cfg(any())]
fn host_progress() {
    let global = js_sys::global();
    let hook = js_sys::Reflect::get(
        &global,
        &js_sys::JsString::from("__betterofficeEngineProgress"),
    );
    if let Ok(hook) = hook
        && hook.is_function()
    {
        let _ = js_sys::Function::from(hook).call0(&global);
    }
}

#[cfg(not(any()))]
fn host_progress() {}

