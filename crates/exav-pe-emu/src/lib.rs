//! A reader of PE executables, and a sandboxed x86-32 emulator for PE
//! runtime-packer stubs.
//!
//! [`pe`] is the reader: the headers, where an address in memory is in the
//! file, and the import, export and resource tables. It is always built and
//! has no dependency. The emulator is behind the `emu` feature (on by default);
//! it reads a PE with the same reader, which is why the reader is here and
//! not above the emulator.
//!
//! # The emulator
//!
//! A runtime packer replaces a program's code with a compressed or encrypted
//! blob plus a small stub that reconstructs it in memory at start-up. Static
//! unpacking means reimplementing each stub's format, version by version, and
//! the packers that matter defend against exactly that, with layouts that vary
//! per build. Running the stub instead is format-agnostic: whatever scheme it
//! uses, it must produce the original image in memory before it jumps to it,
//! and *that* is the moment worth capturing.
//!
//! The pieces:
//!
//! * `mem`: a sparse 32-bit address space that faults on unmapped access and
//!   remembers which pages the stub wrote.
//! * `cpu`: an x86-32 interpreter (decoding via `exav-x86`) that stops, by
//!   value, on anything it cannot faithfully execute.
//! * `win`: the minimum Windows a stub sees: a TEB/PEB, a loader module
//!   list, and synthetic `kernel32`/`ntdll` images whose exports are trap
//!   addresses. Both ways a stub resolves imports (calling `GetProcAddress`
//!   and walking the export directory by hand) therefore work.
//! * `image`: mapping the PE in, and dumping it back out once the stub has
//!   rebuilt it.
//! * [`run`]: the driver, with the budgets, the original-entry-point heuristics and
//!   the acceptance test a dump must pass before it is emitted.
//!
//! The emulator's public surface is [`run`] plus [`PAGE_SIZE`]; the rest is
//! internals.
//!
//! **Nothing escapes the sandbox.** The emulator has no syscalls, no file or
//! network access and no host memory beyond the page table; an emulated
//! `CreateFile` returns a handle that does nothing. Malware being unpacked here
//! is *interpreted*, never executed.

#![forbid(unsafe_code)]

/// Instructions one stub may run before the run is cut short. The default of
/// `EmuLimits::max_ticks`, of exav-unpack's `Limits::max_pe_stub_steps` (the
/// scanner's `--max-pe-stub-steps`) and of this crate's command line.
pub const DEFAULT_MAX_STUB_STEPS: u64 = 1_000_000_000;

/// Instructions a stub may run without writing a page it has not written
/// before. The default of `EmuLimits::max_idle_ticks`, of exav-unpack's
/// `Limits::max_pe_idle_steps` (the scanner's `--max-pe-idle-steps`) and of this
/// crate's command line.
pub const DEFAULT_MAX_IDLE_STEPS: u64 = 64_000_000;

#[cfg(feature = "emu")]
pub(crate) mod cpu;
#[cfg(feature = "emu")]
pub(crate) mod image;
#[cfg(feature = "emu")]
pub(crate) mod mem;
pub mod pe;
#[cfg(feature = "emu")]
pub(crate) mod rebuild;
#[cfg(feature = "emu")]
pub mod run;
#[cfg(feature = "emu")]
pub(crate) mod win;

#[cfg(feature = "emu")]
pub use mem::PAGE_SIZE;
#[cfg(feature = "emu")]
pub use run::{EmuLimits, End, Report, Unpacked, unpack};
