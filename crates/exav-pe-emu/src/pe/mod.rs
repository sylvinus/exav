//! Reading a PE executable: the one reader of its headers, of where an address
//! in memory is in the file, and of its import, export and resource tables,
//! for the scanner, the unpacker and the emulator.
//!
//! It sits in this crate because the emulator is below the unpacker, and the
//! emulator has to read a PE. It is always built, with no dependency and no
//! unsafe code; the emulator itself is behind the `emu` feature.
//!
//! The reader reports what the headers say and does not judge them. Every
//! function is a plain function of its inputs, and the parse is compiled once
//! whatever the source of the bytes: a [`Window`] (a function from an offset
//! and a length to those bytes) stands for a slice, a file or a cache of
//! blocks.

pub mod exports;
pub mod field;
mod header;
pub mod imports;
mod map;
pub mod resources;

pub use header::{
    Coff, DIRECTORIES, DataDirectory, Extent, LOADER_MAX_SECTIONS, Optional, PE32, PE32_PLUS, Pe,
    Section, Window, slice_window,
};
pub use map::{Reading, RvaMap, data_size, data_start};

#[cfg(test)]
mod tests;

/// Why a table of a PE could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unread {
    /// It does not parse: something it points to maps to no section or runs
    /// off the object.
    Malformed,
    /// Parsing it would take more memory than the caller allows.
    TooLarge,
}

/// The bytes of `rest` up to the first NUL, at most `cap` of them.
fn until_nul(rest: &[u8], cap: usize) -> &[u8] {
    let rest = &rest[..rest.len().min(cap)];
    rest.iter()
        .position(|&b| b == 0)
        .map_or(rest, |end| &rest[..end])
}
