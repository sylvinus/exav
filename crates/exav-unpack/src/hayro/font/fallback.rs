//! What stands in for a font that is not in the file, a character at a time: a
//! face of the caller's [`FontSource`], a picture of its glyph, the built-in
//! Zapf Dingbats, or an empty box.

use crate::hayro::cmap::CidFamily;
use crate::hayro::font::generated::zapf_dings;
use crate::hayro::font::program::FontProgram;
use crate::hayro::font::{
    APPLE_LOGO, CharCode, FallbackFontQuery, FontData, GlyphId, StandardFont, UNITS_PER_EM,
};
use crate::hayro::interpret::InterpreterCache;
use kurbo::{Affine, BezPath, Rect, Shape, Stroke, StrokeOpts};
use rustc_hash::FxHashMap;
use skrifa::Tag;
use skrifa::raw::model::attribute::Style;
use skrifa::raw::types::NameId;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

/// The name of a font file of a [`FontSource`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FaceId(pub Arc<str>);

/// A face that has the character asked for.
#[derive(Clone)]
pub struct Face {
    /// The sfnt, or collection.
    pub data: FontData,
    /// The face of a collection.
    pub index: u32,
    /// The weight to draw it at: a variable font is set to it, and a face
    /// lighter than 600 standing for a bold one is thickened.
    pub weight: u16,
    /// Italic or oblique. A face that is not, standing for one that is, is
    /// slanted.
    pub italic: bool,
    /// Which file it is; faces of one id and weight are loaded once.
    pub id: FaceId,
}

/// What a [`FontSource`] has for a character.
pub enum Found {
    /// A face that has it.
    Face(Face),
    /// A file that may have it, which the source does not hold yet.
    Wanted(FaceId),
    /// A picture of the glyph, drawn outside, where no face has one.
    Mask(Arc<Mask>),
    /// Nothing.
    None,
}

/// A character and what is known of the look of its font: what a glyph drawn
/// outside is chosen by.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Character {
    /// The character.
    pub ch: char,
    /// Whether the font has serifs.
    pub serif: bool,
    /// Whether it is monospaced.
    pub fixed: bool,
    /// Whether it is bold.
    pub bold: bool,
    /// Whether it is italic.
    pub italic: bool,
    /// The Chinese, Japanese or Korean collection of the font.
    pub collection: Option<CidFamily>,
}

impl Character {
    /// `ch` as the font of `font` shows it.
    pub fn new(font: &FallbackFontQuery, ch: char) -> Self {
        let collection = font
            .character_collection
            .as_ref()
            .map(|c| c.family.clone())
            .filter(|f| {
                matches!(
                    f,
                    CidFamily::AdobeJapan1
                        | CidFamily::AdobeGB1
                        | CidFamily::AdobeCNS1
                        | CidFamily::AdobeKorea1
                )
            });
        Self {
            ch,
            serif: font.is_serif,
            fixed: font.is_fixed_pitch,
            bold: font.is_bold,
            italic: font.is_italic,
            collection,
        }
    }

    /// The look in one number, for a caller outside Rust: 1 serif, 2 fixed,
    /// 4 bold, 8 italic, and in the bits above the collection: 1 Japan1, 2 GB1,
    /// 3 CNS1, 4 Korea1.
    pub fn flags(&self) -> u32 {
        let collection = match self.collection {
            Some(CidFamily::AdobeJapan1) => 1,
            Some(CidFamily::AdobeGB1) => 2,
            Some(CidFamily::AdobeCNS1) => 3,
            Some(CidFamily::AdobeKorea1) => 4,
            _ => 0,
        };
        u32::from(self.serif)
            | u32::from(self.fixed) << 1
            | u32::from(self.bold) << 2
            | u32::from(self.italic) << 3
            | collection << 4
    }

    /// The character of [`Self::flags`].
    pub fn from_flags(ch: char, flags: u32) -> Self {
        Self {
            ch,
            serif: flags & 1 != 0,
            fixed: flags & 2 != 0,
            bold: flags & 4 != 0,
            italic: flags & 8 != 0,
            collection: match flags >> 4 {
                1 => Some(CidFamily::AdobeJapan1),
                2 => Some(CidFamily::AdobeGB1),
                3 => Some(CidFamily::AdobeCNS1),
                4 => Some(CidFamily::AdobeKorea1),
                _ => None,
            },
        }
    }
}

/// The coverage of a glyph, a byte a pixel, rows from the top.
#[derive(Debug)]
pub struct Mask {
    /// The coverage.
    pub alpha: Arc<[u8]>,
    /// Pixels a row.
    pub width: u16,
    /// Rows.
    pub height: u16,
    /// Where the left edge is, in pixels right of the origin.
    pub left: i32,
    /// Where the top edge is, in pixels above the baseline.
    pub top: i32,
    /// Pixels an em.
    pub em: u16,
    /// The glyph's advance, at 1000 units an em.
    pub advance: f32,
}

impl Mask {
    /// The pixels at least half covered, a rectangle for each run of a row: the
    /// shape of the glyph where one is asked for, as to clip with.
    pub(crate) fn outline(&self) -> BezPath {
        let unit = f64::from(UNITS_PER_EM) / f64::from(self.em.max(1));
        let mut path = BezPath::new();
        let wide = usize::from(self.width.max(1));
        for (y, row) in self.alpha.chunks(wide).enumerate() {
            let top = f64::from(self.top) - y as f64;
            let mut x = 0;
            while x < row.len() {
                let start = x;
                while x < row.len() && row[x] >= 128 {
                    x += 1;
                }
                if x > start {
                    let at = |x: usize| (f64::from(self.left) + x as f64) * unit;
                    let run = Rect::new(at(start), (top - 1.0) * unit, at(x), top * unit);
                    path.extend(run.to_path(0.1));
                }
                x += 1;
            }
        }
        path
    }
}

/// A character of a font that is not in the file.
pub struct GlyphQuery<'a> {
    /// The font the file names.
    pub font: &'a FallbackFontQuery,
    /// The character, by the font's own mapping to Unicode.
    pub ch: char,
    /// Whether the built-in font that stands in has a glyph for it.
    pub substituted: bool,
}

/// The fonts of the caller.
pub trait FontSource: Send + Sync {
    /// The face to draw a character with. A source that has nothing better
    /// than the built-in font answers [`Found::None`] when `substituted`.
    fn find(&self, query: &GlyphQuery<'_>) -> Found;
}

/// What a face says of itself, and the characters it has: for a
/// [`FontSource`] to choose by.
pub struct FaceHeader {
    font: skrifa::Font,
    /// The `name` table's family.
    pub family: String,
    /// Its PostScript name.
    pub postscript_name: String,
    /// The least and most weight: the same unless the font is variable.
    pub weight: (u16, u16),
    /// Italic or oblique.
    pub italic: bool,
}

impl FaceHeader {
    /// Reads face `index` of an sfnt or a collection.
    pub fn read(data: FontData, index: u32) -> Option<Self> {
        let font = skrifa::Font::new(data, index)?;
        let name = |id| {
            font.names()
                .get(id)
                .and_then(|n| n.english_or_first())
                .map(|n| n.name().to_string())
                .unwrap_or_default()
        };
        let family = name(NameId::FAMILY_NAME);
        let postscript_name = name(NameId::POSTSCRIPT_NAME);
        let attributes = font.default_attributes();
        let weight = attributes.weight.value().round() as u16;
        let axes = font.axes();
        let weight = (0..)
            .map_while(|i| axes.get(i))
            .find(|axis| axis.tag() == Tag::new(b"wght"))
            .map_or((weight, weight), |axis| {
                let least = axis.min_value() as u16;
                (least, (axis.max_value() as u16).max(least))
            });
        let italic = attributes.style != Style::Normal;
        Some(Self {
            font,
            family,
            postscript_name,
            weight,
            italic,
        })
    }

    /// Whether the face has a glyph for `ch`.
    pub fn has(&self, ch: char) -> bool {
        self.font.charmap().map_unicode(ch).is_some()
    }
}

/// The source of a document, and the faces loaded from it.
#[derive(Default)]
pub(crate) struct Chars {
    source: Option<Arc<dyn FontSource>>,
    programs: RefCell<FxHashMap<(FaceId, u16), Option<FontProgram>>>,
    /// The built-in Zapf Dingbats, once read.
    dingbats: RefCell<Option<FontProgram>>,
}

impl Chars {
    pub(crate) fn new(source: Option<Arc<dyn FontSource>>) -> Self {
        Self {
            source,
            programs: RefCell::default(),
            dingbats: RefCell::default(),
        }
    }

    /// The glyph of `ch` in the built-in Zapf Dingbats.
    fn dingbat(&self, ch: char) -> Option<Replacement> {
        let name = (0..=u8::MAX)
            .filter_map(zapf_dings::get)
            .find(|name| zapf_dings::glyph_name_to_unicode(name) == Some(ch))?;
        let mut cached = self.dingbats.borrow_mut();
        if cached.is_none() {
            let (data, index) = StandardFont::ZapfDingBats.get_font_data();
            *cached = FontProgram::new(data, index);
        }
        let program = cached.clone()?;
        let glyph = program.glyph_by_name(name)?;
        Some(Replacement::Glyph {
            program,
            glyph,
            bold: false,
            slanted: false,
        })
    }

    fn program(&self, face: &Face) -> Option<FontProgram> {
        self.programs
            .borrow_mut()
            .entry((face.id.clone(), face.weight))
            .or_insert_with(|| {
                FontProgram::new_at(face.data.clone(), face.index, Some(face.weight))
            })
            .clone()
    }
}

/// What is drawn for one character code.
pub(crate) enum Replacement {
    /// A glyph of a face of the source.
    Glyph {
        program: FontProgram,
        glyph: GlyphId,
        bold: bool,
        slanted: bool,
    },
    /// The built-in font's glyph, until a file is there.
    Keep { wanted: FaceId },
    /// A picture of the glyph.
    Mask {
        mask: Arc<Mask>,
        character: Character,
    },
    /// A frame as wide as the character.
    Boxed {
        width: f32,
        wanted: Option<FaceId>,
        /// Set when no file is to come.
        character: Option<Character>,
    },
}

/// What a glyph of an [`OutlineGlyph`](super::OutlineGlyph) has beyond its
/// program's.
#[derive(Clone, Debug, Default)]
pub(crate) struct Changes {
    pub(crate) boxed: Option<f32>,
    pub(crate) bold: bool,
    pub(crate) slanted: bool,
    pub(crate) wanted: Option<FaceId>,
    pub(crate) mask: Option<Arc<Mask>>,
    /// The character, when a picture of it may be drawn or drawn finer.
    pub(crate) character: Option<Character>,
}

impl Changes {
    /// Tells apart glyphs of one program that are drawn differently.
    pub(crate) fn variant(&self) -> u64 {
        let boxed = self.boxed.map_or(0, |w| 1 << 32 | u64::from(w.to_bits()));
        let mask = match (&self.mask, &self.character) {
            // 21 bits of character, 7 of flags.
            (Some(_), Some(c)) => {
                1 << 35 | u64::from(u32::from(c.ch)) << 36 | u64::from(c.flags()) << 57
            }
            _ => 0,
        };
        boxed | u64::from(self.bold) << 33 | u64::from(self.slanted) << 34 | mask
    }
}

/// The state of one font that is not in the file.
pub(crate) struct StandIn {
    query: FallbackFontQuery,
    /// The name is one of a built-in font, or of its family.
    standard: bool,
    chars: Rc<Chars>,
    memo: RefCell<FxHashMap<u32, Option<Rc<Replacement>>>>,
}

impl std::fmt::Debug for StandIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StandIn")
            .field("query", &self.query)
            .finish_non_exhaustive()
    }
}

/// What a font says of one character code.
pub(crate) struct Shown {
    pub(crate) ch: Option<char>,
    /// The built-in font has no glyph for it.
    pub(crate) lacked: bool,
    pub(crate) width: f32,
    pub(crate) vertical: bool,
}

impl StandIn {
    pub(crate) fn new(query: FallbackFontQuery, standard: bool, chars: Rc<Chars>) -> Self {
        Self {
            query,
            standard,
            chars,
            memo: RefCell::default(),
        }
    }

    pub(crate) fn replacement(
        &self,
        code: CharCode,
        shown: impl FnOnce() -> Shown,
    ) -> Option<Rc<Replacement>> {
        if let Some(found) = self.memo.borrow().get(&code.value) {
            return found.clone();
        }
        let found = self.choose(shown()).map(Rc::new);
        self.memo.borrow_mut().insert(code.value, found.clone());
        found
    }

    fn choose(&self, shown: Shown) -> Option<Replacement> {
        if self.standard && !shown.lacked {
            return None;
        }
        let ch = shown
            .ch
            .filter(|c| !(c.is_whitespace() || c.is_control() || *c == '\u{FFFD}'))?;
        let found = match &self.chars.source {
            Some(source) => source.find(&GlyphQuery {
                font: &self.query,
                ch,
                substituted: !shown.lacked,
            }),
            None => Found::None,
        };
        // Apple's own character: without a font that has it, nothing is drawn.
        let logo = ch == APPLE_LOGO;
        let boxed = |wanted: Option<FaceId>| {
            (shown.width > 0.0 && !logo).then(|| Replacement::Boxed {
                width: shown.width,
                character: wanted.is_none().then(|| Character::new(&self.query, ch)),
                wanted,
            })
        };
        // No file has it: a dingbat is in a built-in font all the same.
        let lacking = || self.chars.dingbat(ch).or_else(|| boxed(None));
        match found {
            Found::Face(face) => {
                let program = self.chars.program(&face);
                let glyph = program.as_ref().and_then(|p| p.cmap_glyph(ch));
                match (program, glyph) {
                    (Some(program), Some(glyph)) => {
                        let glyph = shown
                            .vertical
                            .then(|| program.vertical_glyph(glyph))
                            .flatten()
                            .unwrap_or(glyph);
                        Some(Replacement::Glyph {
                            program,
                            glyph,
                            bold: self.query.is_bold && face.weight < 600,
                            slanted: self.query.is_italic && !face.italic && !shown.vertical,
                        })
                    }
                    _ if shown.lacked => lacking(),
                    _ => None,
                }
            }
            Found::Wanted(wanted) if shown.lacked => boxed(Some(wanted)),
            Found::Wanted(wanted) => Some(Replacement::Keep { wanted }),
            Found::Mask(mask) if shown.lacked && !logo => Some(Replacement::Mask {
                mask,
                character: Character::new(&self.query, ch),
            }),
            Found::None if shown.lacked => lacking(),
            Found::Mask(_) | Found::None => None,
        }
    }
}

/// An empty frame on the baseline, `width` wide.
pub(crate) fn frame(width: f32) -> BezPath {
    let width = f64::from(width);
    let line = (width / 8.0).min(40.0);
    let outer = Rect::new(line, -80.0, width - line, 760.0);
    let inner = outer.inset(-line);
    let mut path = outer.to_path(0.1);
    // The other way round: a hole under the non-zero rule.
    path.extend(inner.to_path(0.1).reverse_subpaths());
    path
}

/// Leans an outline by 12 degrees, for an italic drawn from an upright face.
pub(crate) const SLANT: Affine = Affine::new([1.0, 0.0, 0.2126, 1.0, 0.0, 0.0]);

/// The outline thickened by 1/30 em, for a bold face drawn from a regular one.
pub(crate) fn emboldened(path: &BezPath) -> BezPath {
    let way = path.area().signum();
    let style = Stroke::new(f64::from(UNITS_PER_EM) / 30.0);
    let mut out = path.clone();
    let mut contour = BezPath::new();
    let mut thicken = |contour: &mut BezPath| {
        let mut taken = std::mem::take(contour);
        if taken.elements().len() < 2 {
            return;
        }
        // Every ring turns as the outline does, so that it only adds.
        if taken.area().signum() != way {
            taken = taken.reverse_subpaths();
        }
        let mut ring = kurbo::stroke(taken, &style, &StrokeOpts::default(), 0.5);
        if ring.area().signum() != way {
            ring = ring.reverse_subpaths();
        }
        out.extend(ring);
    };
    for element in path.elements() {
        if matches!(element, kurbo::PathEl::MoveTo(_)) {
            thicken(&mut contour);
        }
        contour.push(*element);
    }
    thicken(&mut contour);
    out
}

impl InterpreterCache<'_> {
    /// Sets the caller's fonts for the pages interpreted from now on. The fonts
    /// loaded so far are dropped.
    pub fn set_font_source(&self, source: Option<Arc<dyn FontSource>>) {
        self.font_cache.set_font_source(source);
    }
}
