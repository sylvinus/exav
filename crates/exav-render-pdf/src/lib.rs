//! A PDF renderer in safe Rust.
//!
//! - [`load`] and [`Document`] (feature `pdf`, default): a page read into a
//!   list of drawing operations, drawn into pixels by [`draw::draw`] for a part
//!   of a page or [`draw::draw_bands`] for a whole page of any size. What a page
//!   cannot show is listed with the pixels. Encrypted files open with their
//!   password.
//! - [`pdf_model`]: links, outline, page labels, layers, notes, form fields,
//!   the structure tree and document properties, as data.
//!
//! Feature `text-pdf` adds what exav-render's `text::extract_pdf` reads a
//! document's text with.
//!
//! The fonts, character maps and interpreter are a modified copy of
//! [hayro](https://github.com/LaurenzV/hayro), over the parser in exav-unpack.

#![forbid(unsafe_code)]

// For the copies in `hayro`.
extern crate alloc;

/// What works out the pages of a PDF: fonts, character maps and interpreter,
/// over exav-unpack's parser. Not a stable interface.
#[doc(hidden)]
pub mod hayro;
pub mod pdf_model;

#[cfg(any(feature = "pdf", all(feature = "qr", feature = "text-pdf")))]
pub use exav_render_shared::draw;
#[cfg(all(test, feature = "image"))]
use exav_render_shared::image;
use exav_render_shared::shared;

/// The readers, at the paths they have in exav-render.
pub mod formats {
    #[cfg(feature = "pdf")]
    pub(crate) use exav_render_shared::formats::json;
    #[cfg(any(feature = "pdf", all(feature = "qr", feature = "text-pdf")))]
    pub mod pdf;
    #[cfg(feature = "text-pdf")]
    #[doc(hidden)]
    pub mod text {
        pub mod pdf;
        mod pdf_screen;
    }
}

#[cfg(feature = "pdf")]
pub use formats::pdf::*;

/// The example of the README, compiled with the doc tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
