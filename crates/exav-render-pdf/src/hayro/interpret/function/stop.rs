//! Gives up the evaluation of functions once the caller is out of time: one of
//! millions of operators may be evaluated for each pixel.

use crate::hayro::syntax::object::stream::StopCheck;
use std::cell::{Cell, RefCell};

/// The operators evaluated between two questions to the caller.
const STEPS: usize = 1 << 22;
/// A function of fewer operators is not counted.
const LONG: usize = 64;

thread_local! {
    static CHECK: RefCell<Option<StopCheck>> = const { RefCell::new(None) };
    static DONE: Cell<usize> = const { Cell::new(0) };
    static STOPPED: Cell<bool> = const { Cell::new(false) };
}

/// While it lives, functions evaluated on this thread are given up when `check`
/// says so.
pub struct StopScope {
    outer: Option<StopCheck>,
}

impl StopScope {
    /// `None` never gives up.
    pub fn new(check: Option<StopCheck>) -> Self {
        STOPPED.set(false);
        Self {
            outer: CHECK.replace(check),
        }
    }
}

impl Drop for StopScope {
    fn drop(&mut self) {
        STOPPED.set(false);
        CHECK.set(self.outer.take());
    }
}

/// Whether an evaluation of `steps` operators, or other work of as many steps,
/// is to be given up.
pub(crate) fn gives_up(steps: usize) -> bool {
    if steps < LONG {
        return false;
    }
    if !STOPPED.get() {
        let done = DONE.get().saturating_add(steps);
        if done < STEPS {
            DONE.set(done);
            return false;
        }
    }
    DONE.set(0);
    let stopped = CHECK.with_borrow(|check| check.as_ref().is_some_and(|check| check()));
    STOPPED.set(stopped);
    stopped
}

/// Whether the last evaluations were given up: what was made of them is not to
/// be kept.
pub(crate) fn gave_up() -> bool {
    STOPPED.get()
}
