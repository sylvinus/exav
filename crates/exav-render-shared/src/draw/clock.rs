//! The time, for the time limits and the slices. `std::time::Instant` panics on
//! `wasm32-unknown-unknown`, so there the host gives it.

use std::time::Duration;

/// Time since an arbitrary start, never going back.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
#[doc(hidden)]
pub fn now() -> Option<Duration> {
    use std::sync::LazyLock;
    use std::time::Instant;
    static START: LazyLock<Instant> = LazyLock::new(Instant::now);
    Some(START.elapsed())
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
static HOST: std::sync::OnceLock<fn() -> f64> = std::sync::OnceLock::new();

/// Gives the module its clock: milliseconds from an arbitrary start, never
/// going back. Without one there is no time limit. The first one stays.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub fn set_clock(milliseconds: fn() -> f64) {
    let _ = HOST.set(milliseconds);
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
#[doc(hidden)]
pub fn now() -> Option<Duration> {
    let milliseconds = HOST.get()?();
    Duration::try_from_secs_f64(milliseconds / 1000.0).ok()
}

/// A point in time to be reached. `None` when there is no clock or no limit.
#[derive(Clone, Copy)]
pub struct Deadline(Option<Duration>);

impl Deadline {
    #[doc(hidden)]
    pub fn after(limit: Option<Duration>) -> Self {
        Self(limit.and_then(|limit| now()?.checked_add(limit)))
    }

    pub fn passed(self) -> bool {
        self.0
            .is_some_and(|end| now().is_some_and(|now| now >= end))
    }
}
