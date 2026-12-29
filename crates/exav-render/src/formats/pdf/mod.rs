//! A PDF's pages as scenes to draw, read by the reader of `exav-unpack`.
//!
//! Without feature `pdf` this module holds only the recorder of a page's scene,
//! which the QR search of drawn pages uses.

#[cfg(feature = "pdf")]
mod annots;
#[cfg(feature = "pdf")]
mod document;
#[cfg(feature = "pdf")]
mod fonts;
#[cfg(all(test, feature = "pdf"))]
mod ink_tests;
#[cfg(feature = "pdf")]
pub(crate) mod inks;
/// The QR search composites nothing in inks, so its recorder has no finder.
#[cfg(not(feature = "pdf"))]
mod inks {
    use kurbo::Rect;

    pub(super) enum Finder {}

    impl Finder {
        pub(super) fn open_group(&mut self, _: bool) {
            match *self {}
        }

        pub(super) fn close_group(&mut self) {
            match *self {}
        }

        pub(super) fn enter(&mut self) -> bool {
            match *self {}
        }

        pub(super) fn leave(&mut self, _: bool, _: u32) {
            match *self {}
        }

        pub(super) fn mark(
            &mut self,
            _: Rect,
            _: exav_unpack::hayro::interpret::Marks,
            _: bool,
            _: Option<u32>,
        ) {
            match *self {}
        }
    }
}
pub(crate) mod record;
#[cfg(all(test, feature = "pdf"))]
mod tests;
#[cfg(feature = "pdf")]
mod text;

#[cfg(feature = "pdf")]
pub use annots::Use;
#[cfg(feature = "pdf")]
pub use document::{Document, OpenError, PageRun, load};
#[cfg(feature = "pdf")]
pub use exav_unpack::hayro::font::{Character, Face, FaceId, FontSource, Found, GlyphQuery, Mask};
#[cfg(feature = "pdf")]
pub use exav_unpack::hayro::syntax::Pdf;
#[cfg(feature = "pdf")]
pub use fonts::{DirectoryFiles, FontSet, ReadFont};
#[cfg(feature = "pdf")]
pub use text::{FindOptions, Match, PageText, Run, Span};
