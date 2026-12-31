//! The part of rustybuzz 0.20's API that text layout calls, over harfrust.
//!
//! One difference in the signatures: [`Face`] owns a copy of the font bytes,
//! so it borrows nothing and `from_slice` gives a face of any lifetime.

use std::marker::PhantomData;
use std::ops::RangeBounds;

use skrifa::raw::TableProvider;

pub use harfrust::{Direction, GlyphInfo, GlyphPosition, Language};

/// The `ttf-parser` names used with this API.
pub mod ttf_parser {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Tag(pub(crate) [u8; 4]);

    impl Tag {
        pub const fn from_bytes(bytes: &[u8; 4]) -> Self {
            Self(*bytes)
        }
    }

    /// Where an underline or a strikeout goes, in font units.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct LineMetrics {
        pub position: i16,
        pub thickness: i16,
    }
}

use ttf_parser::{LineMetrics, Tag};

/// A font prepared for shaping. Layout tables are parsed once and kept.
pub struct Face<'a> {
    font: harfrust::Font,
    units_per_em: u16,
    ascender: i16,
    descender: i16,
    underline: Option<LineMetrics>,
    strikeout: Option<LineMetrics>,
    data: PhantomData<&'a [u8]>,
}

impl<'a> Face<'a> {
    /// `None` for bytes rustybuzz would refuse: no font at `index`, or no
    /// usable `head`, `hhea` or `maxp`.
    pub fn from_slice(data: &[u8], index: u32) -> Option<Self> {
        let tables = skrifa::raw::FontRef::from_index(data, index).ok()?;
        let head = tables.head().ok()?;
        let hhea = tables.hhea().ok()?;
        if !(16..=16384).contains(&head.units_per_em())
            || !matches!(head.index_to_loc_format(), 0 | 1)
            || tables.maxp().ok()?.num_glyphs() == 0
        {
            return None;
        }
        let os2 = tables.os2().ok();
        // The order rustybuzz takes: the typographic pair when the font asks
        // for it, else `hhea`, else whatever `OS/2` has.
        let line = |hhea: i16, typo: fn(&Os2) -> i16, win: fn(&Os2) -> i16| match &os2 {
            Some(os2) if os2.version() >= 4 && os2.fs_selection().bits() & (1 << 7) != 0 => {
                typo(os2)
            }
            Some(os2) if hhea == 0 => match typo(os2) {
                0 => win(os2),
                value => value,
            },
            _ => hhea,
        };
        Some(Self {
            font: harfrust::Font::new(data.to_vec(), index)?,
            units_per_em: head.units_per_em(),
            ascender: line(
                hhea.ascender().to_i16(),
                |os2| os2.s_typo_ascender(),
                |os2| os2.us_win_ascent() as i16,
            ),
            descender: line(
                hhea.descender().to_i16(),
                |os2| os2.s_typo_descender(),
                |os2| 0i16.wrapping_sub(os2.us_win_descent() as i16),
            ),
            underline: tables.post().ok().map(|post| LineMetrics {
                position: post.underline_position().to_i16(),
                thickness: post.underline_thickness().to_i16(),
            }),
            strikeout: os2.map(|os2| LineMetrics {
                position: os2.y_strikeout_position(),
                thickness: os2.y_strikeout_size(),
            }),
            data: PhantomData,
        })
    }

    pub fn units_per_em(&self) -> i32 {
        i32::from(self.units_per_em)
    }

    pub fn ascender(&self) -> i16 {
        self.ascender
    }

    pub fn descender(&self) -> i16 {
        self.descender
    }

    pub fn underline_metrics(&self) -> Option<LineMetrics> {
        self.underline
    }

    pub fn strikeout_metrics(&self) -> Option<LineMetrics> {
        self.strikeout
    }
}

type Os2<'a> = skrifa::raw::tables::os2::Os2<'a>;

/// An OpenType feature over a range of clusters.
#[derive(Clone, Copy, Debug)]
pub struct Feature(harfrust::Feature);

impl Feature {
    pub fn new(tag: Tag, value: u32, range: impl RangeBounds<usize>) -> Self {
        Self(harfrust::Feature::new(
            harfrust::Tag::new(&tag.0),
            value,
            range,
        ))
    }
}

/// Text waiting to be shaped.
pub struct UnicodeBuffer(harfrust::Buffer);

impl Default for UnicodeBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl UnicodeBuffer {
    pub fn new() -> Self {
        Self(harfrust::Buffer::new())
    }

    pub fn push_str(&mut self, text: &str) {
        self.0.push_str(text);
    }

    pub fn add(&mut self, codepoint: char, cluster: u32) {
        self.0.push(u32::from(codepoint), cluster);
    }

    pub fn set_pre_context(&mut self, text: &str) {
        self.0.set_pre_context(text);
    }

    pub fn set_post_context(&mut self, text: &str) {
        self.0.set_post_context(text);
    }

    pub fn set_direction(&mut self, direction: Direction) {
        self.0.set_direction(direction);
    }

    pub fn set_language(&mut self, language: Language) {
        self.0.set_language(Some(language));
    }
}

/// Positioned glyphs, in visual order.
pub struct GlyphBuffer(harfrust::Buffer);

impl GlyphBuffer {
    pub fn glyph_infos(&self) -> &[GlyphInfo] {
        self.0.glyph_infos()
    }

    pub fn glyph_positions(&self) -> &[GlyphPosition] {
        self.0.glyph_positions()
    }
}

/// Shapes `buffer` in font units. Script and direction left unset are guessed
/// from the text.
pub fn shape(face: &Face<'_>, features: &[Feature], buffer: UnicodeBuffer) -> GlyphBuffer {
    let mut buffer = buffer.0;
    buffer.guess_segment_properties();
    // rustybuzz gives a Bengali vowel sign its word-initial form whatever text
    // precedes it; harfrust looks at the context first.
    if buffer.script() == Some(harfrust::Script::BENGALI) {
        buffer.set_pre_context("");
    }
    let mut features: Vec<harfrust::Feature> = features.iter().map(|feature| feature.0).collect();
    // rustybuzz shapes Hangul without `calt`. harfrust keeps it for all but the
    // jamo, which in CJK fonts widens the spaces of Korean text.
    if buffer.script() == Some(harfrust::Script::HANGUL) {
        features.push(harfrust::Feature::new(harfrust::Tag::new(b"calt"), 0, ..));
    }
    let font = harfrust::ShaperFont::new(&face.font);
    let options = harfrust::ShapeOptions::new().features(&features);
    // The errors are about a direction or plan that does not fit the buffer,
    // and neither can happen here.
    if harfrust::shape(&font, &mut buffer, options).is_err() {
        buffer.clear();
    }
    GlyphBuffer(buffer)
}

#[cfg(test)]
mod tests;
