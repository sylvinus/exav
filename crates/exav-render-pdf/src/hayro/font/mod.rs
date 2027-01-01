/*!
Parsing the fonts of PDF files.

This crate turns PDF font dictionaries, together with their embedded font programs,
into fonts that can map character codes to glyphs and draw the outlines of those glyphs.

## Safety
This module forbids unsafe code.

A copy of hayro-font 0.6.0 that is exav's own code: see `README.md` beside this file for what
differs from upstream. The substitutes for the 14 PDF standard fonts are always embedded.
*/

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use crate::hayro::cmap::{BfString, CMap, CMapName, CharacterCollection};
use crate::hayro::font::cid::Type0Font;
use crate::hayro::font::generated::{
    glyph_names, mac_expert, mac_os_roman, mac_roman, standard, tex_glyph_names, win_ansi,
    zapf_dings,
};
use crate::hayro::font::standard_font::{select_standard_font, style_from_name_and_descriptor};
use crate::hayro::font::true_type::TrueTypeFont;
use crate::hayro::font::type1::Type1Font;
pub(crate) use crate::hayro::font::util::Places;
use crate::hayro::font::util::{CacheKey, hash128};
use crate::hayro::syntax::object::Name;
use crate::hayro::syntax::object::dict::keys::SUBTYPE;
use crate::hayro::syntax::object::dict::keys::*;
use crate::hayro::syntax::object::{Dict, Stream};
use bitflags::bitflags;
use kurbo::{BezPath, Vec2};
use outline::OutlineFont;
use program::FontProgram;
use rustc_hash::FxHashMap;
use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::fmt::Debug;
use std::rc::Rc;
use std::sync::Arc;

mod cid;
mod fallback;
mod generated;
mod outline;
mod program;
mod standard_font;
mod true_type;
mod type1;
mod type3;
mod util;
mod windows_order;
mod wingdings;

use fallback::{Changes, Chars, Replacement, Shown, StandIn};

pub use crate::hayro::cmap as hayro_cmap;
pub use crate::hayro::syntax;
pub use fallback::{
    Character, Face, FaceHeader, FaceId, FontSource, Found, GlyphQuery, Mask, character_of,
};
pub use kurbo;
pub use outline::OutlineFontData;
pub use standard_font::StandardFont;
#[cfg(feature = "pdf-fonts-handed")]
pub use standard_font::handed;
pub use type3::{Type3Font, Type3Glyph};

/// A callback that resolves a font query to font data and its index in a collection.
pub type FontResolverFn = Arc<dyn Fn(&FontQuery) -> Option<(FontData, u32)> + Send + Sync>;
/// A callback function for resolving cmap names to their files.
pub type CMapResolverFn = Arc<dyn Fn(CMapName<'_>) -> Option<&'static [u8]> + Send + Sync>;

/// A container for the bytes of a font file.
pub type FontData = Arc<dyn AsRef<[u8]> + Send + Sync>;

/// The units per em that all outlines and metrics are scaled to.
pub const UNITS_PER_EM: f32 = 1000.0;

/// The Apple logo, at a code point of the private use area.
pub(crate) const APPLE_LOGO: char = '\u{F8FF}';

/// The ID of a glyph in a font.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GlyphId(u32);

impl GlyphId {
    /// The ID of the `.notdef` glyph.
    pub const NOTDEF: Self = Self(0);

    /// Create a new glyph ID.
    pub const fn new(id: u32) -> Self {
        Self(id)
    }

    /// Return the ID as a number.
    pub const fn to_u32(self) -> u32 {
        self.0
    }

    pub(crate) fn to_skrifa(self) -> skrifa::GlyphId {
        skrifa::GlyphId::new(self.0)
    }

    pub(crate) fn from_skrifa(glyph: skrifa::GlyphId) -> Self {
        Self(glyph.to_u32())
    }
}

/// A character code read from a string.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CharCode {
    /// The numeric value of the code.
    pub value: u32,
    /// The number of bytes the code was read from.
    pub len: u8,
}

impl CharCode {
    pub(crate) fn single_byte(byte: u8) -> Self {
        Self {
            value: byte as u32,
            len: 1,
        }
    }

    fn as_u8(self) -> u8 {
        debug_assert!(self.value <= u8::MAX as u32);

        self.value as u8
    }
}

/// A PDF font.
#[derive(Clone, Debug)]
pub struct Font<'a>(FontType<'a>, Option<Rc<StandIn>>, bool);

impl<'a> Font<'a> {
    /// What is drawn for `code` in place of the built-in font's glyph.
    fn replacement(&self, code: CharCode) -> Option<Rc<Replacement>> {
        self.1.as_ref()?.replacement(code, || self.shown(code))
    }

    fn shown(&self, code: CharCode) -> Shown {
        let unicode = match &self.0 {
            FontType::Type1(t) => t.char_code_to_unicode(code.value),
            FontType::TrueType(t) => t.char_code_to_unicode(code.value),
            FontType::Type0(t) => t.char_code_to_unicode(code),
            FontType::Type3(_) => None,
        };
        let ch = unicode.and_then(|text| match text {
            BfString::Char(c) => Some(c),
            BfString::String(s) => s.chars().next(),
        });
        let (width, vertical) = match &self.0 {
            FontType::Type0(t) => (t.width_of(code), t.takes_vertical_forms(code)),
            _ => (self.code_advance(code).x as f32, false),
        };
        Shown {
            ch,
            lacked: self.built_in_lacks(code, self.map_code(code)),
            width,
            vertical,
        }
    }

    /// The width the file gives `code`, when it gives one.
    fn declared_width(&self, code: CharCode) -> Option<f32> {
        match &self.0 {
            FontType::Type0(t) => t.declared_width(code),
            FontType::Type1(t) => t.glyph_width(code.as_u8()).filter(|w| *w > 0.0),
            _ => Some(self.code_advance(code).x as f32).filter(|w| *w > 0.0),
        }
    }

    /// Map a character code to a glyph.
    pub fn map_code(&self, code: CharCode) -> GlyphId {
        match &self.0 {
            FontType::Type1(f) => f.map_code(code.as_u8()),
            FontType::TrueType(t) => t.map_code(code.as_u8()),
            FontType::Type0(t) => t.map_code(code),
            FontType::Type3(t) => t.map_code(code.as_u8()),
        }
    }

    /// Return the glyph that a glyph ID refers to.
    pub fn glyph(&self, glyph: GlyphId, char_code: CharCode) -> FontGlyph<'a> {
        let font = match &self.0 {
            FontType::Type1(t) => OutlineFont::Type1(t.clone()),
            FontType::TrueType(t) => OutlineFont::TrueType(t.clone()),
            FontType::Type0(t) => OutlineFont::Type0(t.clone()),
            FontType::Type3(t) => {
                return FontGlyph::Type3(Type3Glyph::new(t.clone(), glyph, char_code.value));
            }
        };

        let mut made = OutlineGlyph::new(font, glyph, char_code);
        match self.replacement(char_code).as_deref() {
            Some(Replacement::Glyph {
                program,
                glyph,
                bold,
                slanted,
            }) => {
                made.program = program.clone();
                made.id = *glyph;
                made.hidden = false;
                made.changes.bold = *bold;
                made.changes.slanted = *slanted;
            }
            Some(Replacement::Keep { wanted }) => made.changes.wanted = Some(wanted.clone()),
            Some(Replacement::Mask { mask, character }) => {
                made.hidden = false;
                made.changes.mask = Some(mask.clone());
                made.changes.character = Some(character.clone());
            }
            Some(Replacement::Boxed {
                width,
                wanted,
                character,
            }) => {
                made.hidden = false;
                made.changes.boxed = Some(*width);
                made.changes.wanted = wanted.clone();
                made.changes.character = character.clone();
            }
            None => {}
        }

        FontGlyph::Outline(made)
    }

    /// Whether the font stands in for one that is not in the file and has no
    /// glyph for what `code` shows: none is drawn, or an empty box. A space is
    /// not missed, nor is the Apple logo, which only Apple's fonts have.
    pub(crate) fn lacks(&self, code: CharCode, glyph: GlyphId) -> bool {
        match self.replacement(code).as_deref() {
            Some(Replacement::Glyph { .. } | Replacement::Mask { .. }) => false,
            Some(Replacement::Boxed { .. }) => true,
            _ => self.built_in_lacks(code, glyph) && self.shown(code).ch != Some(APPLE_LOGO),
        }
    }

    /// Whether what `code` shows is a guess that is to be said as missing text.
    pub(crate) fn guesses(&self, code: CharCode) -> bool {
        matches!(&self.0, FontType::Type0(t) if t.guesses(code))
    }

    fn built_in_lacks(&self, code: CharCode, glyph: GlyphId) -> bool {
        match &self.0 {
            FontType::Type1(t) => t.lacks(code.as_u8(), glyph),
            FontType::TrueType(t) => t.lacks(code.as_u8(), glyph),
            FontType::Type0(t) => t.lacks(code),
            FontType::Type3(_) => false,
        }
    }

    /// Return the horizontal scale factor that fits a glyph to its expected width.
    pub fn glyph_stretch(&self, glyph: GlyphId, code: CharCode) -> f64 {
        match self.replacement(code).as_deref() {
            Some(Replacement::Glyph { program, glyph, .. }) => {
                return self.declared_width(code).map_or(1.0, |expected| {
                    stretch_factor(expected, program.advance_width(*glyph))
                });
            }
            Some(Replacement::Mask { mask, .. }) => {
                return self
                    .declared_width(code)
                    .map_or(1.0, |expected| stretch_factor(expected, mask.advance));
            }
            Some(Replacement::Boxed { .. }) => return 1.0,
            _ => {}
        }
        match &self.0 {
            FontType::Type1(t) => t.glyph_stretch(glyph, code.as_u8()),
            FontType::TrueType(t) => t.glyph_stretch(glyph, code.as_u8()),
            FontType::Type0(t) => t.glyph_stretch(glyph, code),
            FontType::Type3(_) => 1.0,
        }
    }

    /// Return the advance of a character code.
    pub fn code_advance(&self, code: CharCode) -> Vec2 {
        match &self.0 {
            FontType::Type1(t) => Vec2::new(t.advance(code.as_u8()) as f64, 0.0),
            FontType::TrueType(t) => Vec2::new(t.glyph_width(code.as_u8()) as f64, 0.0),
            FontType::Type0(t) => t.code_advance(code),
            FontType::Type3(t) => Vec2::new(t.glyph_width(code.value) as f64, 0.0),
        }
    }

    /// The width the file gives `code`, or else that of the glyph drawn for it.
    pub fn drawn_width(&self, code: CharCode) -> f32 {
        let drawn = || match (self.replacement(code).as_deref(), &self.0) {
            (Some(Replacement::Glyph { program, glyph, .. }), _) => {
                Some(program.advance_width(*glyph))
            }
            (Some(Replacement::Boxed { width, .. }), _) => Some(*width),
            (Some(Replacement::Mask { mask, .. }), _) => Some(mask.advance),
            (_, FontType::Type0(t)) => Some(t.glyph_width(t.map_code(code))),
            _ => None,
        };
        self.declared_width(code)
            .or_else(drawn)
            .unwrap_or_else(|| self.code_advance(code).x as f32)
    }

    /// Return the displacement of the glyph origin of a character code.
    pub fn origin_displacement(&self, code: CharCode) -> Vec2 {
        match &self.0 {
            FontType::Type1(_) => Vec2::default(),
            FontType::TrueType(_) => Vec2::default(),
            FontType::Type0(t) => t.origin_displacement(code),
            FontType::Type3(_) => Vec2::default(),
        }
    }

    /// Read the next character code from a string.
    pub fn read_code(&self, bytes: &[u8], offset: usize) -> CharCode {
        match &self.0 {
            FontType::Type0(t) => t.read_code(bytes, offset),
            FontType::Type1(_) | FontType::TrueType(_) | FontType::Type3(_) => {
                CharCode::single_byte(bytes[offset])
            }
        }
    }

    /// Whether the font is written horizontally.
    pub fn is_horizontal(&self) -> bool {
        match &self.0 {
            FontType::Type1(_) => true,
            FontType::TrueType(_) => true,
            FontType::Type0(t) => t.is_horizontal(),
            FontType::Type3(_) => true,
        }
    }

    fn new(dict: &Dict<'a>, loader: &FontLoader<'_>) -> Option<Self> {
        let chars = loader.chars.clone();
        let f_type = match dict.get::<Name<'_>>(SUBTYPE).as_deref() {
            // PDFBOX-5463: PDF viewers seem to accept OpenType as well.
            Some(TRUE_TYPE | OPEN_TYPE) => {
                FontType::TrueType(Rc::new(TrueTypeFont::new(dict, loader)?))
            }
            Some(TYPE0) => FontType::Type0(Rc::new(Type0Font::new(dict, loader)?)),
            Some(TYPE3) => FontType::Type3(Rc::new(Type3Font::new(dict, loader.cmap_resolver)?)),
            // Type1, MMType1, and a subtype that is missing or not known.
            _ => FontType::Type1(Rc::new(Type1Font::new(dict, loader)?)),
        };

        let stand_in = match &f_type {
            FontType::Type1(t) if t.is_standard() => Some(simple_stand_in(dict, chars)),
            FontType::TrueType(t) if t.is_standard() => Some(simple_stand_in(dict, chars)),
            FontType::Type0(t) => t
                .stand_in()
                .map(|(query, standard)| StandIn::new(query.clone(), standard, chars)),
            _ => None,
        };

        let stood_in = match &f_type {
            FontType::Type1(t) => t.is_standard(),
            FontType::TrueType(t) => t.is_standard(),
            FontType::Type0(t) => t.stand_in().is_some(),
            FontType::Type3(_) => false,
        };
        let unread = stood_in && embeds_program(dict);

        Some(Self(f_type, stand_in.map(Rc::new), unread))
    }

    /// Whether the font embeds a program that cannot be read, so another
    /// font's glyphs are drawn.
    pub(crate) fn program_unread(&self) -> bool {
        self.2
    }

    fn new_standard(standard_font: StandardFont, loader: &ProgramLoader<'_>) -> Option<Self> {
        let font = Type1Font::new_standard(standard_font, loader)?;

        Some(Self(FontType::Type1(Rc::new(font)), None, false))
    }
}

/// A cache for the fonts of a document and their font programs.
#[derive(Clone, Default)]
pub struct FontCache<'a>(Rc<FontCacheInner<'a>>);

impl<'a> FontCache<'a> {
    /// Create a new, empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the font described by a font dictionary.
    pub fn font(
        &self,
        dict: &Dict<'a>,
        font_resolver: &FontResolverFn,
        cmap_resolver: &CMapResolverFn,
    ) -> Option<Font<'a>> {
        let key = self.0.places.key(dict.data(), || dict.cache_key());

        if let Some(font) = self.0.fonts.borrow().get(&key) {
            return font.clone();
        }

        let counters = dict.ctx().xref().counters();
        if self.0.held.get() > counters.max_decoded() {
            self.0.fonts.borrow_mut().clear();
            self.0.programs.borrow_mut().clear();
            self.0.held.set(0);
        }
        let before = counters.work();

        let loader = FontLoader {
            programs: self.program_loader(font_resolver),
            cmap_resolver,
            chars: self.0.chars.borrow().clone(),
        };
        let font = Font::new(dict, &loader);
        let read = counters.work().saturating_sub(before);
        self.0.held.set(self.0.held.get().saturating_add(read));
        self.0.fonts.borrow_mut().insert(key, font.clone());

        font
    }

    /// Sets the caller's fonts for those not in the file, and drops the fonts
    /// read so far.
    pub(crate) fn set_font_source(&self, source: Option<Arc<dyn FontSource>>) {
        *self.0.chars.borrow_mut() = Rc::new(Chars::new(source));
        self.0.fonts.borrow_mut().clear();
        // A program not found may be one the caller has since been handed.
        self.0.programs.borrow_mut().retain(|_, p| p.is_some());
    }

    /// Return one of the 14 standard fonts.
    pub fn standard_font(
        &self,
        font: StandardFont,
        font_resolver: &FontResolverFn,
    ) -> Option<Font<'a>> {
        Font::new_standard(font, &self.program_loader(font_resolver))
    }

    fn program_loader<'l>(&'l self, font_resolver: &'l FontResolverFn) -> ProgramLoader<'l> {
        ProgramLoader {
            font_resolver,
            cache: &self.0.programs,
        }
    }
}

/// A glyph of a [`Font`].
#[derive(Clone, Debug)]
pub enum FontGlyph<'a> {
    /// A glyph defined by an outline.
    Outline(OutlineGlyph),
    /// A glyph of a Type 3 font, defined by a content stream of the font.
    Type3(Type3Glyph<'a>),
}

/// A glyph defined by an outline.
#[derive(Clone, Debug)]
pub struct OutlineGlyph {
    id: GlyphId,
    program: FontProgram,
    hidden: bool,
    font: OutlineFont,
    char_code: CharCode,
    changes: Changes,
}

impl OutlineGlyph {
    /// Return the outline of the glyph, assuming an upem value of 1000.
    pub fn outline(&self) -> BezPath {
        if let Some(width) = self.changes.boxed {
            return fallback::frame(width);
        }
        if let Some(mask) = &self.changes.mask {
            return mask.outline();
        }
        if self.hidden {
            return BezPath::new();
        }
        let mut path = self.program.outline(self.id);
        if self.changes.bold {
            path = fallback::emboldened(&path);
        }
        if self.changes.slanted {
            path.apply_affine(fallback::SLANT);
        }
        path
    }

    /// The file of the caller's [`FontSource`] that may draw this glyph better,
    /// which the source did not hold.
    pub fn wanted(&self) -> Option<&FaceId> {
        self.changes.wanted.as_ref()
    }

    /// The picture that is drawn in place of an outline.
    pub fn mask(&self) -> Option<&Arc<Mask>> {
        self.changes.mask.as_ref()
    }

    /// The character, when no font file has it: it is a box, or a picture.
    pub fn character(&self) -> Option<&Character> {
        self.changes.character.as_ref()
    }

    /// Return the identifier of the glyph.
    pub fn identifier(&self) -> GlyphIdentifier {
        GlyphIdentifier {
            program: self.program.clone(),
            glyph: (!self.hidden && self.changes.boxed.is_none() && self.changes.mask.is_none())
                .then_some(self.id),
            variant: self.changes.variant(),
        }
    }

    /// Returns the Unicode code point for this glyph, if available.
    pub fn as_unicode(&self) -> Option<BfString> {
        self.font
            .char_code_to_unicode(self.char_code)
            // Not part of `char_code_to_unicode`, which also picks the glyph
            // of a stand-in font: a guess is for reading only.
            .or_else(|| self.font.unnamed_to_unicode(self.char_code))
    }

    /// Return the raw font bytes and metadata, if available.
    pub fn font_data(&self) -> Option<OutlineFontData> {
        self.font.font_data()
    }

    /// Get the glyph ID within the font.
    pub fn glyph_id(&self) -> GlyphId {
        self.id
    }

    /// Get the original character code that selected this glyph.
    pub fn char_code(&self) -> u32 {
        self.char_code.value
    }

    /// Get the advance width for this glyph.
    pub fn advance_width(&self) -> Option<f32> {
        self.font.glyph_advance_width(self.char_code)
    }

    fn new(font: OutlineFont, id: GlyphId, char_code: CharCode) -> Self {
        Self {
            id,
            program: font.program(),
            hidden: id == GlyphId::NOTDEF && font.hides_notdef(),
            font,
            char_code,
            changes: Changes::default(),
        }
    }
}

/// An identifier for the outline of a glyph and the font program it belongs to.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GlyphIdentifier {
    program: FontProgram,
    glyph: Option<GlyphId>,
    variant: u64,
}

impl GlyphIdentifier {
    /// Return a key that uniquely identifies the outline of the glyph.
    pub fn glyph_key(&self) -> u128 {
        hash128(self)
    }

    /// Return a key that identifies the font program of the glyph.
    pub fn font_key(&self) -> u128 {
        self.program.content_hash()
    }
}

/// A query for a font.
#[derive(Hash)]
pub enum FontQuery {
    /// A query for one of the 14 PDF standard fonts.
    Standard(StandardFont),
    /// A query for a font that is not embedded in the PDF file.
    Fallback(FallbackFontQuery),
}

/// A query for a font with specific properties.
#[derive(Debug, Clone, Hash)]
pub struct FallbackFontQuery {
    /// The postscript name of the font.
    pub post_script_name: Option<String>,
    /// The name of the font.
    pub font_name: Option<String>,
    /// The family of the font.
    pub font_family: Option<String>,
    /// The stretch of the font.
    pub font_stretch: FontStretch,
    /// The weight of the font.
    pub font_weight: u32,
    /// Whether the font is monospaced.
    pub is_fixed_pitch: bool,
    /// Whether the font is serif.
    pub is_serif: bool,
    /// Whether the font is italic.
    pub is_italic: bool,
    /// Whether the font is bold.
    pub is_bold: bool,
    /// Whether the font is small cap.
    pub is_small_cap: bool,
    /// The character collection of a CID font.
    pub character_collection: Option<CharacterCollection>,
}

impl FallbackFontQuery {
    pub(crate) fn new(
        dict: &Dict<'_>,
        descriptor: &Dict<'_>,
        widths: impl IntoIterator<Item = f32>,
    ) -> Self {
        let post_script_name = dict
            .get::<Name<'_>>(BASE_FONT)
            .map(|n| strip_subset_prefix(n.as_str()).to_string());
        let flags = descriptor
            .get::<u32>(FLAGS)
            .map(FontFlags::from_bits_truncate)
            .unwrap_or(FontFlags::empty());
        let (is_bold, is_italic) =
            style_from_name_and_descriptor(post_script_name.as_deref().unwrap_or(""), descriptor);

        Self {
            font_name: descriptor
                .get::<Name<'_>>(FONT_NAME)
                .map(|n| strip_subset_prefix(n.as_str()).to_string()),
            font_family: descriptor
                .get::<Name<'_>>(FONT_FAMILY)
                .map(|n| n.as_str().to_string()),
            font_stretch: descriptor
                .get::<Name<'_>>(FONT_STRETCH)
                .map(|n| FontStretch::from_string(n.as_str()))
                .unwrap_or(FontStretch::Normal),
            font_weight: descriptor.get::<u32>(FONT_WEIGHT).unwrap_or(400),
            // Some files set the flag on proportional fonts, which their widths contradict.
            is_fixed_pitch: flags.contains(FontFlags::FIXED_PITCH) && has_uniform_widths(widths),
            is_serif: flags.contains(FontFlags::SERIF),
            is_italic: is_italic || flags.contains(FontFlags::ITALIC),
            is_bold,
            is_small_cap: flags.contains(FontFlags::SMALL_CAP),
            post_script_name,
            ..Default::default()
        }
    }

    /// Return the standard font that best matches the query.
    pub fn pick_standard_font(&self) -> StandardFont {
        if self.is_fixed_pitch {
            match (self.is_bold, self.is_italic) {
                (true, true) => StandardFont::CourierBoldOblique,
                (true, false) => StandardFont::CourierBold,
                (false, true) => StandardFont::CourierOblique,
                (false, false) => StandardFont::Courier,
            }
        } else if !self.is_serif {
            match (self.is_bold, self.is_italic) {
                (true, true) => StandardFont::HelveticaBoldOblique,
                (true, false) => StandardFont::HelveticaBold,
                (false, true) => StandardFont::HelveticaOblique,
                (false, false) => StandardFont::Helvetica,
            }
        } else {
            match (self.is_bold, self.is_italic) {
                (true, true) => StandardFont::TimesBoldItalic,
                (true, false) => StandardFont::TimesBold,
                (false, true) => StandardFont::TimesItalic,
                (false, false) => StandardFont::TimesRoman,
            }
        }
    }
}

impl Default for FallbackFontQuery {
    fn default() -> Self {
        Self {
            post_script_name: None,
            font_name: None,
            font_family: None,
            font_stretch: FontStretch::Normal,
            font_weight: 400,
            is_fixed_pitch: false,
            is_serif: false,
            is_italic: false,
            is_bold: false,
            is_small_cap: false,
            character_collection: None,
        }
    }
}

fn has_uniform_widths(widths: impl IntoIterator<Item = f32>) -> bool {
    let mut widths = widths.into_iter().filter(|w| *w != 0.0);
    let first = widths.next();
    widths.all(|w| Some(w) == first)
}

/// The font stretch.
#[derive(Debug, Copy, Clone, Hash)]
pub enum FontStretch {
    /// Normal.
    Normal,
    /// Ultra condensed.
    UltraCondensed,
    /// Extra condensed.
    ExtraCondensed,
    /// Condensed.
    Condensed,
    /// Semi condensed.
    SemiCondensed,
    /// Semi expanded.
    SemiExpanded,
    /// Expanded.
    Expanded,
    /// Extra expanded.
    ExtraExpanded,
    /// Ultra expanded.
    UltraExpanded,
}

impl FontStretch {
    fn from_string(s: &str) -> Self {
        match s {
            "UltraCondensed" => Self::UltraCondensed,
            "ExtraCondensed" => Self::ExtraCondensed,
            "Condensed" => Self::Condensed,
            "SemiCondensed" => Self::SemiCondensed,
            "SemiExpanded" => Self::SemiExpanded,
            "Expanded" => Self::Expanded,
            "ExtraExpanded" => Self::ExtraExpanded,
            "UltraExpanded" => Self::UltraExpanded,
            _ => Self::Normal,
        }
    }
}

#[derive(Default)]
struct FontCacheInner<'a> {
    fonts: RefCell<FxHashMap<u128, Option<Font<'a>>>>,
    programs: ProgramMap,
    chars: RefCell<Rc<Chars>>,
    places: Places,
    /// What was decoded to read `fonts` and `programs`. Any number of fonts
    /// may name one long stream.
    held: Cell<u64>,
}

type ProgramMap = RefCell<FxHashMap<u128, Option<FontProgram>>>;

pub(crate) struct FontLoader<'l> {
    pub(crate) programs: ProgramLoader<'l>,
    pub(crate) cmap_resolver: &'l CMapResolverFn,
    chars: Rc<Chars>,
}

/// Whether the font, or the one it descends to, embeds a program.
fn embeds_program(dict: &Dict<'_>) -> bool {
    let descendant = dict
        .get::<crate::hayro::syntax::object::Array<'_>>(DESCENDANT_FONTS)
        .and_then(|fonts| fonts.filter_iter::<Dict<'_>>().next());
    descendant
        .as_ref()
        .unwrap_or(dict)
        .get::<Dict<'_>>(FONT_DESC)
        .is_some_and(|descriptor| {
            [FONT_FILE, FONT_FILE2, FONT_FILE3]
                .iter()
                .any(|key| descriptor.contains_key(*key))
        })
}

fn simple_stand_in(dict: &Dict<'_>, chars: Rc<Chars>) -> StandIn {
    let descriptor = dict.get::<Dict<'_>>(FONT_DESC).unwrap_or_default();
    let standard = select_standard_font(dict, &descriptor).is_some();
    StandIn::new(
        FallbackFontQuery::new(dict, &descriptor, []),
        standard,
        chars,
    )
}

pub(crate) struct ProgramLoader<'l> {
    font_resolver: &'l FontResolverFn,
    cache: &'l ProgramMap,
}

impl ProgramLoader<'_> {
    pub(crate) fn load(&self, stream: &Stream<'_>) -> Option<FontProgram> {
        let key = hash128(&("font program", stream.cache_key()));

        self.get_or_insert_with(key, || {
            FontProgram::new(Arc::new(stream.decoded_data().ok()?.into_owned()), 0)
                .filter(FontProgram::is_readable)
        })
    }

    pub(crate) fn resolve(&self, query: &FontQuery) -> Option<FontProgram> {
        let key = hash128(&("resolved font program", query));

        self.get_or_insert_with(key, || {
            let (data, index) = (self.font_resolver)(query)?;
            FontProgram::new(data, index)
        })
    }

    fn get_or_insert_with(
        &self,
        key: u128,
        f: impl FnOnce() -> Option<FontProgram>,
    ) -> Option<FontProgram> {
        if let Some(program) = self.cache.borrow().get(&key) {
            return program.clone();
        }

        let program = f();
        self.cache.borrow_mut().insert(key, program.clone());

        program
    }
}

#[derive(Clone, Debug)]
enum FontType<'a> {
    Type1(Rc<Type1Font>),
    TrueType(Rc<TrueTypeFont>),
    Type0(Rc<Type0Font>),
    Type3(Rc<Type3Font<'a>>),
}

#[derive(Debug)]
enum Encoding {
    Standard,
    MacRoman,
    WinAnsi,
    MacExpert,
    BuiltIn,
}

impl Encoding {
    fn map_code(&self, code: u8) -> Option<&'static str> {
        if code == 0 {
            return Some(".notdef");
        }
        match self {
            Self::Standard => standard::get(code),
            Self::MacRoman => mac_roman::get(code).or_else(|| mac_os_roman::get(code)),
            Self::WinAnsi => win_ansi::get(code),
            Self::MacExpert => mac_expert::get(code),
            Self::BuiltIn => None,
        }
    }
}

bitflags! {
    #[derive(Debug)]
    pub(crate) struct FontFlags: u32 {
        const FIXED_PITCH = 1 << 0;
        const SERIF = 1 << 1;
        const SYMBOLIC = 1 << 2;
        const SCRIPT = 1 << 3;
        const NON_SYMBOLIC = 1 << 5;
        const ITALIC = 1 << 6;
        const ALL_CAP = 1 << 16;
        const SMALL_CAP = 1 << 17;
        const FORCE_BOLD = 1 << 18;
    }
}

/// Characters with no shape of their own. Some fonts have a picture of their
/// name for them, which is not what a page asks for.
pub(crate) fn is_format(c: char) -> bool {
    matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}' | '\u{FEFF}')
}

/// Whether `text` leaves nothing to see.
pub(crate) fn is_blank(text: &BfString) -> bool {
    let blank = |c: char| c != '\0' && (c.is_whitespace() || c.is_control() || is_format(c));
    match text {
        BfString::Char(c) => blank(*c),
        BfString::String(s) => !s.is_empty() && s.chars().all(blank),
    }
}

pub(crate) fn stretch_factor(expected_width: f32, actual_width: f32) -> f64 {
    if actual_width != 0.0 && actual_width != expected_width {
        f64::from(expected_width / actual_width)
    } else {
        1.0
    }
}

pub(crate) fn strip_subset_prefix(name: &str) -> &str {
    match name.split_once('+') {
        Some((prefix, rest)) if prefix.len() == 6 => rest,
        _ => name,
    }
}

/// The start of a glyph name, which is read again for each glyph shown:
/// PostScript's have at most 127 bytes.
pub(crate) fn short_name(name: &str) -> &str {
    &name[..name.floor_char_boundary(256)]
}

pub(crate) fn glyph_name_to_unicode(name: &str, is_zapf_dingbats: bool) -> Option<BfString> {
    let base = short_name(name).split('.').next().unwrap_or_default();
    let mut out = String::new();

    for component in base.split('_') {
        if let Some(c) = is_zapf_dingbats
            .then(|| zapf_dings::glyph_name_to_unicode(component))
            .flatten()
        {
            out.push(c);
        } else if let Some(unicode_str) =
            glyph_names::get(component).or_else(|| tex_glyph_names::get(component))
        {
            out.push_str(unicode_str);
        } else if let Some(unicode_str) = uni_component(component) {
            out.push_str(&unicode_str);
        } else if let Some(c) = u_component(component) {
            out.push(c);
        }
    }

    bf_string_from_str(&out)
}

fn uni_component(component: &str) -> Option<String> {
    let digits = component.strip_prefix("uni")?.as_bytes();

    if digits.is_empty() || digits.len() % 4 != 0 {
        return None;
    }

    digits
        .as_chunks::<4>()
        .0
        .iter()
        .map(|group| char::from_u32(parse_uppercase_hex(group)?))
        .collect()
}

fn u_component(component: &str) -> Option<char> {
    let digits = component.strip_prefix('u')?.as_bytes();

    if !(4..=6).contains(&digits.len()) {
        return None;
    }

    char::from_u32(parse_uppercase_hex(digits)?)
}

fn parse_uppercase_hex(digits: &[u8]) -> Option<u32> {
    digits.iter().try_fold(0_u32, |value, digit| {
        let digit = match digit {
            b'0'..=b'9' => digit - b'0',
            b'A'..=b'F' => digit - b'A' + 10,
            _ => return None,
        };

        Some(value * 16 + u32::from(digit))
    })
}

fn bf_string_from_str(s: &str) -> Option<BfString> {
    let mut chars = s.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) => Some(BfString::Char(c)),
        (Some(_), Some(_)) => Some(BfString::String(s.to_string())),
        (None, _) => None,
    }
}

/// A character that is text: not a control code.
fn printable(c: u32) -> Option<BfString> {
    char::from_u32(c)
        .filter(|c| !c.is_control())
        .map(BfString::Char)
}

/// The text of a code of a simple font whose glyph name says nothing, after
/// pdf.js's `_simpleFontToUnicode` (Apache-2.0): the number in a name such as
/// `G41` or `c72`, then the font's encoding, then the code.
fn unnamed_to_unicode(name: &str, code: u8, encoding: &Encoding) -> Option<BfString> {
    if name == ".notdef" {
        return None;
    }
    let digits = name.get(1..).unwrap_or_default();
    let hex = |n: &str| u32::from_str_radix(n, 16).ok();
    let number = match name.bytes().next() {
        Some(b'G') if name.len() == 3 => hex(digits),
        Some(b'g') if name.len() == 5 => hex(digits),
        Some(b'C' | b'c') if matches!(name.len(), 3 | 4) => {
            digits.parse().ok().or_else(|| hex(digits))
        }
        _ => None,
    }
    .filter(|&n| n > 0);
    let of_encoding = || {
        encoding
            .map_code(code)
            .and_then(|name| glyph_name_to_unicode(name, false))
    };
    match number {
        Some(n) if n == u32::from(code) => of_encoding().or_else(|| printable(n)),
        Some(n) => printable(n),
        None => of_encoding().or_else(|| printable(code.into())),
    }
}

/// Whether `name` is only the number of the code `code`: `a72`, or the two
/// base 36 digits of the code plus 360 that dvips also writes (`C0` for 72).
fn is_numbering(name: &str, code: u8) -> bool {
    let digit = |d: u16| char::from_digit(d.into(), 36).map(|c| c.to_ascii_uppercase());
    let sum = u16::from(code) + 360;
    name.strip_prefix('a') == Some(&code.to_string())
        || name
            .chars()
            .eq([digit(sum / 36), digit(sum % 36)].into_iter().flatten())
}

pub(crate) fn unicode_from_name(name: &str) -> Option<char> {
    let convert = |input: &str| u32::from_str_radix(input, 16).ok().and_then(char::from_u32);

    name.starts_with("uni")
        .then(|| name.get(3..).and_then(convert))
        .or_else(|| {
            name.starts_with("u")
                .then(|| name.get(1..).and_then(convert))
        })
        .flatten()
}

pub(crate) fn read_to_unicode(dict: &Dict<'_>, cmap_resolver: &CMapResolverFn) -> Option<CMap> {
    dict.get::<Stream<'_>>(TO_UNICODE)
        .and_then(|s| s.decoded_data().ok())
        // Some PDFs name a predefined CMap such as `Identity-H` as `ToUnicode` (PDFJS-11915).
        .or_else(|| {
            dict.get::<Name<'_>>(TO_UNICODE)
                .and_then(|name| (cmap_resolver)(CMapName::from_bytes(name.as_ref())))
                .map(|d| Cow::Owned(d.to_vec()))
        })
        .and_then(|data| {
            let cmap_resolver = cmap_resolver.clone();
            CMap::parse(&data, move |name| (cmap_resolver)(name))
        })
}

pub(crate) fn normalized_glyph_name(mut name: &str) -> &str {
    if name == "nbspace" {
        name = "space";
    }

    if name == "sfthyphen" {
        name = "hyphen";
    }

    name
}

#[cfg(test)]
mod tests {
    use super::true_type::{Width, read_encoding, read_widths};
    use super::{Arc, glyph_name_to_unicode};
    use super::{CMapResolverFn, FallbackFontQuery, FontCache, FontResolverFn, FontType};
    use crate::hayro::cmap::BfString;
    use crate::hayro::syntax::Pdf;
    use crate::hayro::syntax::object::Dict;

    /// The dictionary `font`, as a PDF reads it.
    fn with_font<T>(font: &str, read: impl FnOnce(&Dict<'_>) -> T) -> T {
        let pdf = format!(
            "%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n\
             2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n\
             3 0 obj << /Type /Page /Parent 2 0 R /Font {font} >> endobj\n\
             trailer << /Root 1 0 R >>\n%%EOF"
        );
        let pdf = Pdf::new(pdf.into_bytes()).unwrap();
        let dict = pdf.pages()[0].raw().get::<Dict<'_>>(b"Font").unwrap();
        read(&dict)
    }

    #[test]
    fn widths_are_one_per_byte_whatever_first_char_says() {
        let font = "<< /FirstChar 4000000 /LastChar 4000000 /Widths [100] >>";
        let widths = with_font(font, |d| read_widths(d, d).unwrap().0);
        assert_eq!(widths.len(), 256);
        assert!(widths.iter().all(|w| matches!(w, Width::Missing)));
    }

    #[test]
    fn a_last_char_before_the_first_does_not_drop_the_font() {
        let font = "<< /FirstChar 65 /LastChar 0 /Widths [100 200] >>";
        let (widths, _) = with_font(font, |d| read_widths(d, d)).expect("widths");
        assert!(matches!(widths[66], Width::Value(200.0)));
    }

    /// With no `/Widths`, the embedded program says how far each glyph moves.
    #[test]
    fn a_font_without_widths_takes_the_advances_of_its_program() {
        let program: &[u8] = include_bytes!("assets/FoxitSans.pfb");
        let mut pdf = format!(
            "%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n\
             2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n\
             3 0 obj << /Type /Page /Parent 2 0 R /Font << /Type /Font /Subtype /Type1 \
             /BaseFont /Embedded /FontDescriptor << /FontFile 4 0 R >> >> >> endobj\n\
             4 0 obj << /Length {} >> stream\n",
            program.len()
        )
        .into_bytes();
        pdf.extend_from_slice(program);
        pdf.extend_from_slice(b"\nendstream endobj\ntrailer << /Root 1 0 R >>\n%%EOF");
        let pdf = Pdf::new(pdf).unwrap();
        let dict = pdf.pages()[0].raw().get::<Dict<'_>>(b"Font").unwrap();
        let resolver: FontResolverFn = Arc::new(|_| None);
        let cmaps: CMapResolverFn = Arc::new(|_| None);
        let font = FontCache::new().font(&dict, &resolver, &cmaps).unwrap();
        let advance = |c| font.code_advance(super::CharCode::single_byte(c)).x;
        assert!(advance(b'H') > 500.0, "{}", advance(b'H'));
        assert!(advance(b'i') > 100.0 && advance(b'i') < 400.0);
    }

    #[test]
    fn a_subtype_that_is_not_known_is_read_as_type_1() {
        let program: &[u8] = include_bytes!("assets/FoxitFixed.pfb");
        for subtype in ["/Subtype /Nonsense", ""] {
            let mut pdf = format!(
                "%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n\
                 2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n\
                 3 0 obj << /Type /Page /Parent 2 0 R /Font << /Type /Font {subtype} \
                 /BaseFont /Embedded /FirstChar 65 /Widths [600] \
                 /FontDescriptor << /FontFile3 4 0 R >> >> >> endobj\n\
                 4 0 obj << /Subtype /Type1C /Length {} >> stream\n",
                program.len()
            )
            .into_bytes();
            pdf.extend_from_slice(program);
            pdf.extend_from_slice(b"\nendstream endobj\ntrailer << /Root 1 0 R >>\n%%EOF");
            let pdf = Pdf::new(pdf).unwrap();
            let dict = pdf.pages()[0].raw().get::<Dict<'_>>(b"Font").unwrap();
            let fonts: FontResolverFn = Arc::new(|_| None);
            let cmaps: CMapResolverFn = Arc::new(|_| None);
            let font = FontCache::new().font(&dict, &fonts, &cmaps).unwrap();
            assert!(
                matches!(&font.0, FontType::Type1(t) if !t.is_standard()),
                "{subtype}: the embedded program is not used"
            );
        }
    }

    #[test]
    fn differences_after_a_huge_code() {
        let font = "<< /Encoding << /Differences [9223372036854775807 /a /b] >> >>";
        let differences = with_font(font, |d| read_encoding(d).1);
        assert!(differences.is_empty());
    }

    #[test]
    fn fixed_pitch_wants_equal_widths() {
        let fixed = |widths: [f32; 2]| {
            with_font("<< /Flags 1 >>", |d| {
                FallbackFontQuery::new(d, d, widths).is_fixed_pitch
            })
        };
        assert!(fixed([600.0, 600.0]));
        assert!(!fixed([600.0, 500.0]));
    }

    fn map(name: &str) -> Option<String> {
        glyph_name_to_unicode(name, false).map(|unicode| match unicode {
            BfString::Char(c) => c.to_string(),
            BfString::String(s) => s,
        })
    }

    #[test]
    fn agl_specification_examples() {
        assert_eq!(map("Lcommaaccent").as_deref(), Some("\u{013B}"));
        assert_eq!(map("uni20AC0308").as_deref(), Some("\u{20AC}\u{0308}"));
        assert_eq!(map("u1040C").as_deref(), Some("\u{1040C}"));
        assert_eq!(map("uniD801DC0C"), None);
        assert_eq!(map("uni20ac"), None);
        assert_eq!(
            map("Lcommaaccent_uni20AC0308_u1040C.alternate").as_deref(),
            Some("\u{013B}\u{20AC}\u{0308}\u{1040C}")
        );
        assert_eq!(map("foo"), None);
        assert_eq!(map(".notdef"), None);
    }

    #[test]
    fn components() {
        assert_eq!(map("dalethatafpatah").as_deref(), Some("\u{05D3}\u{05B2}"));
        assert_eq!(map("hyphen.case").as_deref(), Some("-"));
        assert_eq!(map("f_f_l").as_deref(), Some("ffl"));
        assert_eq!(map("f_g102").as_deref(), Some("f"));
        assert_eq!(map("uni000A0020").as_deref(), Some("\n "));
        assert_eq!(map("u41"), None);
        assert_eq!(map("u110000"), None);
    }
}
