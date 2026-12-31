use crate::hayro::cmap::{BfString, CMap};
use crate::hayro::font::GlyphId;
use crate::hayro::font::true_type::{Width, read_encoding, read_widths};
use crate::hayro::font::util::{CacheKey, hash128};
use crate::hayro::font::{
    CMapResolverFn, Encoding, UNITS_PER_EM, glyph_name_to_unicode, is_numbering, read_to_unicode,
    unnamed_to_unicode,
};
use crate::hayro::syntax::object::Dict;
use crate::hayro::syntax::object::Stream;
use crate::hayro::syntax::object::dict::keys::{CHAR_PROCS, FONT_MATRIX, RESOURCES};
use kurbo::Affine;
use rustc_hash::FxHashMap;
use std::rc::Rc;

/// What TeX's text fonts have at the codes 11 to 15.
const TEX_LIGATURES: [&str; 5] = ["ff", "fi", "fl", "ffi", "ffl"];

/// A glyph of a Type 3 font, defined by a content stream of the font.
#[derive(Clone, Debug)]
pub struct Type3Glyph<'a> {
    font: Rc<Type3Font<'a>>,
    id: GlyphId,
    char_code: u32,
}

impl<'a> Type3Glyph<'a> {
    /// Return the content stream that draws the glyph.
    pub fn program(&self) -> Option<&Stream<'a>> {
        self.font.glyph_program(self.id)
    }

    /// Return the font of the glyph.
    pub fn font(&self) -> &Type3Font<'a> {
        &self.font
    }

    /// Returns the Unicode code point for this glyph, if available.
    pub fn as_unicode(&self) -> Option<BfString> {
        self.font.char_code_to_unicode(self.char_code)
    }

    /// Get the glyph ID within the font.
    pub fn glyph_id(&self) -> GlyphId {
        self.id
    }

    /// Get the original character code that selected this glyph.
    pub fn char_code(&self) -> u32 {
        self.char_code
    }

    /// Get the advance width for this glyph, scaled to [`UNITS_PER_EM`].
    pub fn advance_width(&self) -> f32 {
        self.font.glyph_width(self.char_code)
    }

    /// Return the cache key of the glyph.
    pub fn cache_key(&self) -> u128 {
        hash128(&(self.font.cache_key(), self.id))
    }

    pub(crate) fn new(font: Rc<Type3Font<'a>>, id: GlyphId, char_code: u32) -> Self {
        Self {
            font,
            id,
            char_code,
        }
    }
}

/// A Type 3 font.
#[derive(Debug)]
pub struct Type3Font<'a> {
    widths: Vec<Width>,
    missing_width: f32,
    encoding: Encoding,
    encodings: FxHashMap<u8, String>,
    dict: Dict<'a>,
    char_procs: FxHashMap<String, Stream<'a>>,
    glyph_names: Vec<String>,
    matrix: Affine,
    to_unicode: Option<CMap>,
    /// Its glyph names are the numbers of its codes.
    numbered: bool,
    ligatures: bool,
}

impl<'a> Type3Font<'a> {
    /// Return the font matrix.
    pub fn matrix(&self) -> Affine {
        self.matrix
    }

    /// Return the resources of the font.
    pub fn resources(&self) -> Option<Dict<'a>> {
        self.dict.get(RESOURCES)
    }

    pub(crate) fn new(dict: &Dict<'a>, cmap_resolver: &CMapResolverFn) -> Option<Self> {
        let (encoding, encodings) = read_encoding(dict);
        let (widths, missing_width) = read_widths(dict, dict)?;

        let matrix = Affine::new(
            dict.get::<[f64; 6]>(FONT_MATRIX)
                .unwrap_or([0.001, 0.0, 0.0, 0.001, 0.0, 0.0]),
        );

        let char_procs = {
            let mut procs = FxHashMap::default();
            let dict = dict.get::<Dict<'_>>(CHAR_PROCS).unwrap_or_default();

            for name in dict.keys() {
                if let Some(prog) = dict.get::<Stream<'_>>(name.as_ref()) {
                    procs.insert(name.as_str().to_string(), prog);
                }
            }

            procs
        };

        let to_unicode = read_to_unicode(dict, cmap_resolver);

        // Glyph IDs are indices into `glyph_names` plus one, keeping 0 for `.notdef`.
        let mut glyph_names = char_procs.keys().cloned().collect::<Vec<_>>();
        glyph_names.sort_unstable();

        let mut font = Self {
            glyph_names,
            encoding,
            char_procs,
            widths,
            missing_width,
            encodings,
            matrix,
            dict: dict.clone(),
            to_unicode,
            numbered: false,
            ligatures: false,
        };
        font.read_numbering();
        Some(font)
    }

    pub(crate) fn glyph_program(&self, glyph: GlyphId) -> Option<&Stream<'a>> {
        let name = self
            .glyph_names
            .get((glyph.to_u32() as usize).checked_sub(1)?)?;
        self.char_procs.get(name)
    }

    pub(crate) fn glyph_width(&self, code: u32) -> f32 {
        let w = match self.widths.get(code as usize).copied() {
            Some(Width::Value(w)) => w,
            _ => self.missing_width,
        };
        (w * self.matrix.as_coeffs()[0] as f32) * UNITS_PER_EM
    }

    pub(crate) fn char_code_to_unicode(&self, char_code: u32) -> Option<BfString> {
        if let Some(to_unicode) = &self.to_unicode
            && let Some(c) = to_unicode.lookup_bf_string(char_code)
        {
            // Some PDFs wrongly map codes to U+0000 in `ToUnicode`.
            if c != BfString::Char('\0') {
                return Some(c);
            }
        }

        let code = u8::try_from(char_code).ok()?;
        let name = self.code_to_ps_name(code)?;
        let named = || glyph_name_to_unicode(name, false);
        if !self.numbered {
            return named().or_else(|| unnamed_to_unicode(name, code, &self.encoding));
        }
        // The names are numbers, whatever some of them happen to spell.
        let ligature = self
            .ligatures
            .then(|| TEX_LIGATURES.get(usize::from(code).checked_sub(11)?))
            .flatten();
        match ligature {
            Some(ligature) => Some(BfString::String((*ligature).to_string())),
            None => unnamed_to_unicode(name, code, &self.encoding).or_else(named),
        }
    }

    /// Finds whether the glyph names are the numbering of the codes, and
    /// whether the font is then one of TeX's text fonts, which have ligatures
    /// at the codes 11 to 15.
    fn read_numbering(&mut self) {
        let shown: Vec<(u8, &str)> = self
            .encodings
            .iter()
            .filter(|(_, name)| self.char_procs.contains_key(name.as_str()))
            .map(|(&code, name)| (code, name.as_str()))
            .collect();
        let has = |test: fn(u8) -> bool| shown.iter().any(|&(code, _)| test(code));
        let numbered =
            !shown.is_empty() && shown.iter().all(|&(code, name)| is_numbering(name, code));
        // Text has small letters and a comma or a full stop. A math font has
        // those two elsewhere, a font with the T1 encoding its ligatures at 27
        // to 31 and letters above 127, and a typewriter font letters of one
        // width and no ligatures.
        let mut widths = shown
            .iter()
            .filter(|(code, _)| code.is_ascii_alphabetic())
            .map(|&(code, _)| self.glyph_width(code.into()));
        let first = widths.next();
        let proportional = first.is_some_and(|first| widths.any(|w| w != first));
        let ligatures = numbered
            && has(|c| c.is_ascii_lowercase())
            && has(|c| c == b',' || c == b'.')
            && !has(|c| (27..=31).contains(&c) || c >= 128)
            && proportional;
        self.numbered = numbered;
        self.ligatures = ligatures;
    }

    pub(crate) fn cache_key(&self) -> u128 {
        self.dict.cache_key()
    }

    pub(crate) fn map_code(&self, code: u8) -> GlyphId {
        self.code_to_ps_name(code)
            .and_then(|name| {
                let index = self
                    .glyph_names
                    .binary_search_by(|n| n.as_str().cmp(name))
                    .ok()?;
                Some(GlyphId::new(index as u32 + 1))
            })
            .unwrap_or(GlyphId::NOTDEF)
    }

    fn code_to_ps_name(&self, code: u8) -> Option<&str> {
        self.encodings
            .get(&code)
            .map(|s| s.as_str())
            .or_else(|| self.encoding.map_code(code))
    }
}
