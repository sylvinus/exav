//! AutoCAD drawings read into a model shaped for drawing them.
//!
//! [`read_dxf`] reads an ASCII or binary DXF file, R12 to 2018, into a
//! [`Drawing`]: the header variables a renderer needs, the layer, linetype,
//! text style, dimension style and viewport tables, every block with its
//! entities (model and paper space included), the layouts, and the objects
//! drawing depends on (dictionaries, draw order, image and underlay
//! definitions, multiline and multileader styles). The file's pairs,
//! records and strings come from `exav_unpack::dxf`; this module says what
//! they mean.
//!
//! [`read_dwg`] reads a DWG file, release 2.1 (`AC2.10`) to 2018, into the
//! same model: from R13 on from `exav_unpack::dwg`'s objects (the header, the
//! tables, the blocks with their entities and the objects DXF's reader
//! keeps), before R13 from the file's own tables and entity records.
//!
//! Both keep, for an entity of a type the model does not read, the proxy
//! graphics it was saved with ([`Unknown::graphics`]), and the drawing's
//! thumbnail ([`Drawing::preview`]), which [`preview`] reads without
//! reading the drawing.
//!
//! The model follows the DXF reference, not any reader's API. Angles are in
//! radians whatever unit the file stores them in; a handle is the number the
//! file writes in hexadecimal. Text is decoded to UTF-8, `\U+XXXX` and
//! `\M+nXXXX` escapes included; `%%` control codes and MTEXT formatting are
//! left in place for the renderer.
//!
//! Input is untrusted: every count and size is bounded by the input left and
//! by [`Limits`]. Nothing grows with the input faster than the input itself:
//! the reader does not recurse (block references are kept as names, not
//! expanded), and every count a file gives is capped by the groups left to
//! read. A damaged file gives an [`Error`], or a partial drawing whose
//! [`Drawing::warnings`] say what was dropped.

#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic
    )
)]

#[cfg(feature = "cad-draw")]
pub mod draw;
mod dwg;
mod dxf;
mod json;
pub mod model;
mod preview;
mod proxy;
mod xref;

pub use exav_unpack::dwg::pre_r13_version;
pub use exav_unpack::dxf::{Limits, looks_like_dxf};
pub use json::to_json;
pub use model::*;
pub use preview::preview;
pub use xref::MAX_BOUND_ENTITIES;

/// Whether `head` is the start of a DWG file [`read_dwg`] is for, by its
/// file header: one before R13 is told by [`pre_r13_version`].
pub fn looks_like_dwg(head: &[u8]) -> bool {
    exav_unpack::dwg::looks_like_dwg(head) || pre_r13_version(head).is_some()
}

/// Whether `head`, the first kilobyte of a file, is that of a DWG or DXF. The
/// header of an R2007 DWG (`AC1021` and five zero bytes) ends at 0x480, past
/// it: the whole file is checked when it is read.
pub fn may_be_drawing(head: &[u8]) -> bool {
    looks_like_dwg(head)
        || head.starts_with(b"AC1021") && head.get(6..11) == Some(&[0u8; 5][..])
        || looks_like_dxf(head)
}

/// The version ID of a DWG file of a release [`read_dwg`] does not read, from
/// its first bytes: `AC1.x`, or an ID before R13 that no release has.
pub fn unsupported_dwg_version(head: &[u8]) -> Option<&str> {
    pre_r13_version(head).filter(|id| !dwg::reads_before_r13(id))
}

/// What an entity takes in memory once read, as a line does, the commonest
/// (the room a list grows into while the drawing is read is not counted).
pub const ENTITY_BYTES: u64 = 512;

/// Limits for a drawing that may take about `memory` bytes: its entities (one
/// for [`ENTITY_BYTES`] of it) and what the compressed sections of a DWG
/// expand to are each bound by it, and the items of one entity, one string and
/// the warnings kept are shares of it that give [`Limits::default`] at
/// `exav_unpack::DEFAULT_MAX_BUFFER_BYTES` and grow and shrink in proportion
/// to `memory`. `u64::MAX` lifts them all.
pub fn limits_within(memory: u64) -> Limits {
    let default = Limits::default();
    let share = |at_default| exav_unpack::object_share_len(memory, at_default);
    Limits {
        max_entities: if memory == u64::MAX {
            usize::MAX
        } else {
            usize::try_from(memory / ENTITY_BYTES).unwrap_or(usize::MAX)
        },
        max_items: share(default.max_items),
        max_string_bytes: share(default.max_string_bytes),
        max_warnings: share(default.max_warnings),
        max_decompressed_bytes: memory,
    }
}

/// What the lists and names of a drawing take, held to
/// [`Limits::max_decompressed_bytes`] in all: a DWG writes a vertex in as few
/// as four bits, and any number of entities may have one long name.
#[derive(Debug, Default)]
pub(crate) struct Held {
    bytes: u64,
    full: bool,
}

impl Held {
    /// Counts `bytes` more. `Err` when they do not fit, with why the first
    /// time.
    fn take(&mut self, bytes: usize, limits: &Limits) -> Result<(), Option<String>> {
        let max = limits.max_decompressed_bytes;
        let after = self.bytes.saturating_add(bytes as u64);
        if after <= max {
            self.bytes = after;
            return Ok(());
        }
        let first = !std::mem::replace(&mut self.full, true);
        Err(first.then(|| format!("the drawing's lists and names take more than {max} bytes")))
    }
}

/// Why a file could not be read at all.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Neither the binary sentinel nor group-code/value pairs.
    NotDxf,
    /// No DWG file header.
    NotDwg,
    /// A DWG release the reader does not read, by its version ID: one
    /// before release 2.1 (`AC1.x`), or an ID no release has.
    Unsupported(String),
    /// The file ends, or stops making sense, before its first section (DXF),
    /// or the sections its header locates are not there (DWG).
    Damaged(String),
    /// A password-protected DWG: the sections it needs are encrypted.
    Encrypted,
    /// The compressed sections of a DWG file expand past
    /// [`Limits::max_decompressed_bytes`].
    LimitExceeded(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::NotDxf => f.write_str("not a DXF file"),
            Error::NotDwg => f.write_str("not a DWG file"),
            Error::Unsupported(v) => write!(
                f,
                "DWG version {v} is not supported: release 2.1 (AC2.10) to 2018 (AC1032) are"
            ),
            Error::Damaged(why) => write!(f, "damaged drawing: {why}"),
            Error::Encrypted => f.write_str("password-protected drawing"),
            Error::LimitExceeded(why) => write!(f, "drawing past the size limit: {why}"),
        }
    }
}

impl std::error::Error for Error {}

/// Read a DXF file, ASCII or binary, with the default [`Limits`].
pub fn read_dxf(bytes: &[u8]) -> Result<Drawing, Error> {
    read_dxf_with(bytes, &Limits::default())
}

/// Read a DXF file, ASCII or binary.
pub fn read_dxf_with(bytes: &[u8], limits: &Limits) -> Result<Drawing, Error> {
    dxf::read(bytes, limits)
}

/// Read a DWG file, release 2.1 to 2018, with the default [`Limits`].
pub fn read_dwg(bytes: &[u8]) -> Result<Drawing, Error> {
    read_dwg_with(bytes, &Limits::default())
}

/// Read a DWG file, release 2.1 to 2018: the header, the tables, the blocks
/// with their entities, and the objects the release has (layouts,
/// dictionaries, draw order, image and underlay definitions, multiline and
/// multileader styles).
pub fn read_dwg_with(bytes: &[u8], limits: &Limits) -> Result<Drawing, Error> {
    dwg::read(bytes, limits)
}
