/*!
A low-level library for reading PDF files.

This crate implements the `Syntax` chapter of the PDF reference, and therefore
serves as a very good basis for building various abstractions on top of it, without having to reimplement
the PDF parsing logic.

This crate does not provide more high-level functionality, such as parsing fonts or color spaces.
Such functionality is out-of-scope for `hayro-syntax`, since this crate is supposed to be
as *light-weight* and *application-agnostic* as possible.

Functionality-wise, this crate is therefore close to feature-complete, though more low-level
APIs might be added in the future.

This is a copy of hayro-syntax 0.10.0 that is exav's own code: see `README.md` beside
this file for what differs from upstream. It contains no `unsafe` code.

# Features
The supported features include:
- Parsing xref tables in all its possible formats, including xref streams.
- Best-effort attempt at repairing PDF files with broken xref tables.
- Parsing of all objects types (also in object streams).
- Parsing and decoding PDF streams.
- Iterating over pages as well as their content streams in a typed or untyped fashion.
- The crate is very lightweight, especially in comparison to other PDF crates.

# Limitations
- Many properties (like page annotations) are currently not exposed.
- This crate is for read-only processing, you cannot directly use it to manipulate PDF files.
  If you need to do that, there are other crates in the Rust ecosystem that are suitable for this.
*/

#![deny(missing_docs)]

pub(crate) mod sync;

mod data;
pub(crate) mod filter;
pub(crate) mod pdf;
#[cfg(any(feature = "decrypt", feature = "text-pdf"))]
pub(crate) mod pdf_doc;
pub(crate) mod startxref;
pub(crate) mod trivia;
pub(crate) mod util;

pub mod content;
pub(crate) mod crypto;
pub mod metadata;
pub mod object;
pub mod page;
pub mod transform;
pub mod walk;
pub mod xref;

// Public only for hayro-interpret.
#[doc(hidden)]
pub mod bit_reader;
#[doc(hidden)]
pub mod byte_reader;
#[doc(hidden)]
pub mod reader;

pub use data::{PdfData, Sparse};
pub use filter::*;
pub use pdf::*;
