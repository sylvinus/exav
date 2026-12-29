//! The files of the caller's that reading a page looked up: the predefined
//! CMaps, and the substitutes of the standard fonts.

use exav_unpack::hayro::cmap;
use exav_unpack::hayro::font::handed;

use super::CMAPS;

#[derive(Debug, Default, Clone, Copy)]
pub(super) struct Lacked {
    /// The CMaps, not there: given or not.
    cmaps: bool,
    /// Fonts not given yet, a bit each.
    fonts: u16,
    /// A font that cannot be had.
    refused: bool,
}

impl Lacked {
    /// What was looked up since the last call.
    pub(super) fn take() -> Self {
        let (fonts, refused) = handed::take_asked();
        Self {
            cmaps: cmap::take_asked(),
            fonts,
            refused,
        }
    }

    pub(super) fn add(&mut self, other: Self) {
        self.cmaps |= other.cmaps;
        self.fonts |= other.fonts;
        self.refused |= other.refused;
    }

    /// Whether text is drawn or read without something it asked for.
    pub(super) fn any(self) -> bool {
        self.cmaps || self.fonts != 0 || self.refused
    }

    /// The files to ask the caller for.
    pub(super) fn files(self) -> impl Iterator<Item = &'static str> {
        let fonts = handed::FILES
            .iter()
            .enumerate()
            .filter(move |(at, _)| self.fonts & (1 << at) != 0)
            .map(|(_, &file)| file);
        self.cmaps.then_some(CMAPS).into_iter().chain(fonts)
    }
}
