//! `stacker::grow` cannot be had without `unsafe`: the closure runs on the
//! caller's stack. What bounds the recursion is upstream's nesting limit (an
//! error past it); the caller gives it room with [`on_large_stack`].

#![allow(dead_code)]

/// The stack upstream asks for around its nested parsing and layout.
pub const STACK_BYTES: usize = 16 << 20;

pub fn grow<R>(_stack_size: usize, f: impl FnOnce() -> R) -> R {
    f()
}

/// Runs `f` on a thread of its own with [`STACK_BYTES`] of stack; on
/// WebAssembly, which has no threads, on the caller's. A panic in `f` is passed
/// on; `Err` is a thread that could not be started.
pub fn on_large_stack<R: Send>(f: impl FnOnce() -> R + Send) -> std::io::Result<R> {
    #[cfg(target_arch = "wasm32")]
    {
        Ok(f())
    }
    #[cfg(not(target_arch = "wasm32"))]
    std::thread::scope(|scope| {
        let thread = std::thread::Builder::new()
            .stack_size(STACK_BYTES)
            .spawn_scoped(scope, f)?;
        match thread.join() {
            Ok(out) => Ok(out),
            Err(panic) => std::panic::resume_unwind(panic),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// About 8 MiB of frames: more than a thread gets by default.
    fn descend(n: u32) -> u64 {
        let frame = std::hint::black_box([n as u8; 4096]);
        if n == 0 {
            return 0;
        }
        descend(n - 1) + u64::from(frame[4095] != frame[0]) + 1
    }

    #[test]
    fn deep_recursion_has_room() {
        assert_eq!(on_large_stack(|| grow(0, || descend(2000))).unwrap(), 2000);
    }
}
