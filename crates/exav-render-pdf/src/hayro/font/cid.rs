use crate::hayro::cmap::{
    BfString, CMap, CharacterCollection, CidFamily, WritingMode, cid_family, ucs2_cmap,
};
use crate::hayro::font::CMapResolverFn;
use crate::hayro::font::CharCode;
use crate::hayro::font::FontLoader;
use crate::hayro::font::GlyphId;
use crate::hayro::font::generated::glyph_names;
use crate::hayro::font::program::{FontProgram, ProgramKind};
use crate::hayro::font::standard_font::{StandardMatch, select_standard_font};
use crate::hayro::font::{
    FallbackFontQuery, FontFlags, FontQuery, is_blank, is_format, read_to_unicode, stretch_factor,
    strip_subset_prefix, windows_order,
};
use crate::hayro::syntax::object;
use crate::hayro::syntax::object::Dict;
use crate::hayro::syntax::object::Name;
use crate::hayro::syntax::object::Stream;
use crate::hayro::syntax::object::dict::keys::*;
use crate::hayro::syntax::object::{Array, Object};
use kurbo::Vec2;
use rustc_hash::FxHashMap;
use std::collections::BTreeMap;
use std::ops::Deref;

#[derive(Debug)]
pub(crate) struct Type0Font {
    program: FontProgram,
    horizontal: bool,
    dw: f32,
    dw2: (f32, f32),
    widths: Widths<f32>,
    encoding: CMap,
    to_unicode: Option<CMap>,
    widths2: Widths<[f32; 3]>,
    cid_to_gid_map: CidToGIdMap,
    postscript_name: Option<String>,
    font_flags: Option<FontFlags>,
    fallback: bool,
    /// For a font not in the file: what it asks, and whether it names a
    /// built-in font.
    stand_in: Option<Box<(FallbackFontQuery, bool)>>,
    to_unicode_is_cid_indexed: bool,
    /// `ToUnicode` is `Identity-H` or `Identity-V`, by name or as a copy.
    to_unicode_is_identity: bool,
    /// The codes are glyph numbers: an identity encoding and CID to glyph map.
    identity_order: bool,
    /// The CMap the encoding is built on could not be read: a code it does not
    /// map itself is missed.
    lacks_base: bool,
}

impl Type0Font {
    pub(crate) fn new(dict: &Dict<'_>, loader: &FontLoader<'_>) -> Option<Self> {
        let cmap_resolver = loader.cmap_resolver;
        let (cmap, lacks_base) =
            read_encoding(&dict.get::<Object<'_>>(ENCODING)?, cmap_resolver, 0)?;

        let horizontal = cmap.metadata().writing_mode != Some(WritingMode::Vertical);

        let descendant_font = dict
            .get::<Array<'_>>(DESCENDANT_FONTS)?
            .filter_iter::<Dict<'_>>()
            .next()?;
        let font_descriptor = descendant_font
            .get::<Dict<'_>>(FONT_DESC)
            .unwrap_or_default();

        let character_collection = cmap
            .metadata()
            .character_collection
            .clone()
            .filter(|cc| cc.family != CidFamily::AdobeIdentity)
            .or_else(|| read_cid_system_info(&descendant_font));

        let widths = descendant_font
            .get::<Array<'_>>(W)
            .and_then(|a| read_widths(&a))
            .unwrap_or_default();

        let (program, fallback, stand_in) = match load_program(&font_descriptor, loader) {
            // A `CIDFontType2` goes by glyph number whatever its program is.
            Some(program) => {
                let by_cid = descendant_font
                    .get::<Name<'_>>(SUBTYPE)
                    .is_some_and(|name| name.deref() == b"CIDFontType0");
                let program = if by_cid { program.for_cids() } else { program };
                (program, false, None)
            }
            None => {
                let is_cjk = character_collection.as_ref().is_some_and(|cc| {
                    matches!(
                        cc.family,
                        CidFamily::AdobeJapan1
                            | CidFamily::AdobeGB1
                            | CidFamily::AdobeCNS1
                            | CidFamily::AdobeKorea1
                    )
                });
                // CJK font names often contain generic words like "Sans" or "Serif".
                let standard = select_standard_font(dict, &font_descriptor)
                    .filter(|(_, kind)| !is_cjk || *kind != StandardMatch::Generic);

                let mut asked = FallbackFontQuery::new(dict, &font_descriptor, widths.values());
                asked.character_collection = character_collection.clone();
                let is_standard = standard.is_some();
                let query = match standard {
                    Some((standard, _)) => FontQuery::Standard(standard),
                    None => FontQuery::Fallback(asked.clone()),
                };

                (
                    loader.programs.resolve(&query)?,
                    true,
                    Some(Box::new((asked, is_standard))),
                )
            }
        };

        let default_width = descendant_font.get::<f32>(DW).unwrap_or(1000.0);
        let dw2 = descendant_font
            .get::<[f32; 2]>(DW2)
            .map(|v| (v[0], v[1]))
            .unwrap_or((880.0, -1000.0));

        let widths2 = descendant_font
            .get::<Array<'_>>(W2)
            .and_then(|a| read_widths2(&a))
            .unwrap_or_default();
        let needs_inverse = program.kind() == ProgramKind::Cff && program.is_cid_keyed();
        let cid_to_gid_map = CidToGIdMap::new(&descendant_font, needs_inverse).unwrap_or_default();
        let mut to_unicode = read_to_unicode(dict, cmap_resolver);
        let mut to_unicode_is_cid_indexed = false;

        if to_unicode.is_none()
            && let Some(cc) = character_collection.as_ref()
            && let Some(ucs2_name) = ucs2_cmap(&cc.family)
            && let Some(data) = (cmap_resolver)(ucs2_name)
        {
            let resolver = cmap_resolver.clone();
            if let Some(ucs2_cmap) = CMap::parse(data, move |n| (resolver)(n)) {
                to_unicode = Some(ucs2_cmap);
                to_unicode_is_cid_indexed = true;
            }
        }

        let postscript_name = dict
            .get::<Name<'_>>(BASE_FONT)
            .map(|n| strip_subset_prefix(n.as_str()).to_string());

        let font_flags = font_descriptor
            .get::<u32>(FLAGS)
            .map(FontFlags::from_bits_truncate);

        let identity_order = matches!(cid_to_gid_map, CidToGIdMap::Identity)
            && character_collection
                .as_ref()
                .is_none_or(|cc| cc.family == CidFamily::AdobeIdentity);

        let to_unicode_is_identity = to_unicode
            .as_ref()
            .and_then(|cmap| cmap.metadata().name.as_deref())
            .is_some_and(|name| matches!(name, b"Identity-H" | b"Identity-V"));

        Some(Self {
            to_unicode_is_identity,
            identity_order,
            horizontal,
            encoding: cmap,
            to_unicode,
            program,
            dw: default_width,
            dw2,
            widths,
            widths2,
            cid_to_gid_map,
            postscript_name,
            font_flags,
            fallback,
            stand_in,
            to_unicode_is_cid_indexed,
            lacks_base,
        })
    }

    pub(crate) fn stand_in(&self) -> Option<(&FallbackFontQuery, bool)> {
        self.stand_in
            .as_deref()
            .map(|(query, standard)| (query, *standard))
    }

    /// The horizontal width of `code`, `W` or `DW`.
    pub(crate) fn width_of(&self, code: CharCode) -> f32 {
        self.horizontal_width(self.code_to_cid(code).unwrap_or(0))
    }

    /// The width `W` gives `code`.
    pub(crate) fn declared_width(&self, code: CharCode) -> Option<f32> {
        self.widths.get(self.code_to_cid(code)?)
    }

    /// Whether a substitute draws `code` with its vertical form. An encoding
    /// that is built on no horizontal one says nothing: each character asks.
    pub(crate) fn takes_vertical_forms(&self, code: CharCode) -> bool {
        !self.horizontal
            && (self.encoding.base().is_none()
                || self
                    .code_to_cid(code)
                    .is_some_and(|cid| self.wants_vertical_form(code, cid)))
    }

    pub(crate) fn map_code(&self, code: CharCode) -> GlyphId {
        let Some(cid) = self.code_to_cid(code) else {
            return self.glyph_without_cid(code).unwrap_or(GlyphId::NOTDEF);
        };

        if self.fallback {
            if let Some(glyph) = self.substitute_glyph(code, cid) {
                if self.wants_vertical_form(code, cid)
                    && let Some(vertical) = self.program.vertical_glyph(glyph)
                {
                    return vertical;
                }
                return glyph;
            }
            // A substitute numbers its glyphs its own way: the CID would draw
            // some other character.
            if self.program.kind() != ProgramKind::Sfnt && !self.program.is_cid_keyed() {
                return GlyphId::NOTDEF;
            }
        }

        match self.program.kind() {
            ProgramKind::Sfnt => self.cid_to_gid_map.map(cid as u16),
            ProgramKind::Cff => {
                if self.program.is_cid_keyed() {
                    // Acrobat applies `CIDToGIDMap`s to CFF fonts inversely (pdf.js PR 15563).
                    if matches!(self.cid_to_gid_map, CidToGIdMap::Identity) {
                        self.program.glyph_by_cid(cid).unwrap_or(GlyphId::NOTDEF)
                    } else {
                        GlyphId::new(self.cid_to_gid_map.inverse_map(GlyphId::new(cid)) as u32)
                    }
                } else {
                    self.cid_to_gid_map.map(cid as u16)
                }
            }
            ProgramKind::Type1 => GlyphId::new(cid),
        }
    }

    /// As [`Font::lacks`](crate::hayro::font::Font::lacks). A substitute is only
    /// asked by Unicode: its glyph numbers are not those of the named font.
    pub(crate) fn lacks(&self, code: CharCode) -> bool {
        if self.lacks_base && self.code_to_cid(code).is_none() {
            return true;
        }
        if !self.fallback
            || self
                .char_code_to_unicode(code)
                .is_some_and(|t| is_blank(&t))
        {
            return false;
        }
        let Some(cid) = self.code_to_cid(code) else {
            return self.glyph_without_cid(code).is_none();
        };
        self.substitute_glyph(code, cid)
            .is_none_or(|glyph| glyph == GlyphId::NOTDEF)
    }

    /// Whether a vertical CMap gives `code` another CID than the horizontal one
    /// it is built on: a substitute font then needs its vertical form.
    fn wants_vertical_form(&self, code: CharCode, cid: u32) -> bool {
        if self.horizontal {
            return false;
        }
        std::iter::successors(self.encoding.base(), |cmap| cmap.base())
            .find(|cmap| cmap.metadata().writing_mode != Some(WritingMode::Vertical))
            .is_some_and(|horizontal| horizontal.lookup_cid_code(code.value, code.len) != Some(cid))
    }

    /// The glyph of a substitute for a code that has no CID.
    fn glyph_without_cid(&self, code: CharCode) -> Option<GlyphId> {
        if !self.fallback {
            return None;
        }
        self.char_glyph(self.code_as_unicode(code)?)
    }

    fn map_via_unicode(&self, key: u32) -> Option<GlyphId> {
        let to_unicode = self.to_unicode.as_ref()?;

        let unicode = to_unicode.lookup_bf_string(key).or_else(|| {
            for len in 1..=4 {
                if let Some(code) = to_unicode.lookup_cid_code(key, len)
                    && let Some(code) = char::from_u32(code)
                {
                    return Some(BfString::Char(code));
                }
            }

            None
        })?;

        let string = match unicode {
            BfString::Char(c) => return self.char_glyph(c),
            BfString::String(s) => s,
        };

        if !self.to_unicode_is_cid_indexed || self.program.kind() != ProgramKind::Sfnt {
            return None;
        }

        let mut chars = string.chars();
        let glyph = match (chars.next(), chars.next(), chars.next()) {
            (Some(c), Some(selector), None) if is_variation_selector(selector) => self
                .program
                .cmap_variant_glyph(c, selector)
                .or_else(|| self.program.cmap_glyph(c)),
            _ => None,
        };

        Some(glyph.unwrap_or(GlyphId::NOTDEF))
    }

    /// The character of a code that is a glyph number of a known Windows font
    /// that is not in the file. A `ToUnicode` that says something of the code
    /// goes first, unless it is an identity: glyph numbers are no characters.
    fn windows_character(&self, code: CharCode) -> Option<char> {
        if !self.fallback
            || !self.identity_order
            || !self.to_unicode_is_identity && self.by_to_unicode(code).is_some()
        {
            return None;
        }
        windows_order::character(self.postscript_name.as_deref()?, self.code_to_cid(code)?)
    }

    /// Whether `code` shows a character guessed for a Chinese font, which is
    /// drawn and still said: the text of such a font is mostly not known.
    pub(crate) fn guesses(&self, code: CharCode) -> bool {
        self.postscript_name
            .as_deref()
            .is_some_and(windows_order::is_simsun)
            && self.windows_character(code).is_some_and(|c| c != ' ')
    }

    /// The glyph of a substitute, found by the character.
    fn substitute_glyph(&self, code: CharCode, cid: u32) -> Option<GlyphId> {
        let key = if self.to_unicode_is_cid_indexed {
            cid
        } else {
            code.value
        };
        match self.windows_character(code) {
            Some(c) => self.char_glyph(c),
            None => self.map_via_unicode(key),
        }
    }

    fn char_glyph(&self, c: char) -> Option<GlyphId> {
        // A substitute's `.notdef` is not drawn.
        if is_format(c) {
            return Some(GlyphId::NOTDEF);
        }
        self.exact_char_glyph(c).or_else(|| {
            let other = match c {
                '\u{00A0}' => ' ',
                '\u{00AD}' | '\u{2010}' | '\u{2011}' => '-',
                _ => return None,
            };
            self.exact_char_glyph(other)
        })
    }

    fn exact_char_glyph(&self, c: char) -> Option<GlyphId> {
        match self.program.kind() {
            ProgramKind::Sfnt => self.program.cmap_glyph(c),
            ProgramKind::Cff | ProgramKind::Type1 => {
                glyph_names::get_reverse(c).and_then(|name| self.program.glyph_by_name(name))
            }
        }
    }

    fn code_to_cid(&self, code: CharCode) -> Option<u32> {
        self.encoding.lookup_cid_code(code.value, code.len)
    }

    pub(crate) fn program(&self) -> FontProgram {
        self.program.clone()
    }

    /// Whether the font in the file is missing or unusable.
    pub(crate) fn is_fallback(&self) -> bool {
        self.fallback
    }

    pub(crate) fn glyph_stretch(&self, glyph: GlyphId, code: CharCode) -> f64 {
        if self.fallback
            && let Some(cid) = self.code_to_cid(code)
            // Stretching to `DW` gives bad results, so only explicit `W` entries count.
            && let Some(expected_width) = self.widths.get(cid)
        {
            return stretch_factor(expected_width, self.program.advance_width(glyph));
        }

        1.0
    }

    /// The width `glyph` has in its font.
    pub(crate) fn glyph_width(&self, glyph: GlyphId) -> f32 {
        self.program.advance_width(glyph)
    }

    pub(crate) fn font_data(&self) -> Option<crate::hayro::font::FontData> {
        match self.program.kind() {
            ProgramKind::Sfnt | ProgramKind::Cff => Some(self.program.data().clone()),
            ProgramKind::Type1 => None,
        }
    }

    pub(crate) fn postscript_name(&self) -> Option<&str> {
        self.postscript_name.as_deref()
    }

    pub(crate) fn weight(&self) -> Option<u32> {
        self.program.weight()
    }

    pub(crate) fn is_italic(&self) -> bool {
        if let Some(flags) = &self.font_flags
            && flags.contains(FontFlags::ITALIC)
        {
            return true;
        }
        self.program.is_italic()
    }

    pub(crate) fn is_serif(&self) -> bool {
        self.font_flags
            .as_ref()
            .is_some_and(|f| f.contains(FontFlags::SERIF))
    }

    pub(crate) fn is_monospace(&self) -> bool {
        if let Some(flags) = &self.font_flags
            && flags.contains(FontFlags::FIXED_PITCH)
        {
            return true;
        }
        self.program.is_monospace()
    }

    pub(crate) fn code_advance(&self, code: CharCode) -> Vec2 {
        let cid = self.code_to_cid(code).unwrap_or(0);
        if self.horizontal {
            Vec2::new(self.horizontal_width(cid) as f64, 0.0)
        } else if let Some([w, _, _]) = self.widths2.get(cid) {
            Vec2::new(0.0, w as f64)
        } else {
            Vec2::new(0.0, self.dw2.1 as f64)
        }
    }

    fn horizontal_width(&self, cid: u32) -> f32 {
        self.widths.get(cid).unwrap_or(self.dw)
    }

    pub(crate) fn is_horizontal(&self) -> bool {
        self.horizontal
    }

    pub(crate) fn read_code(&self, bytes: &[u8], offset: usize) -> CharCode {
        let mut value = 0_u32;

        for (len, byte) in (1..=4).zip(&bytes[offset..]) {
            value = (value << 8) | *byte as u32;

            if self.encoding.lookup_cid_code(value, len).is_some() {
                return CharCode { value, len };
            }
        }

        // A code without a CID is as long as its codespace range says, so that
        // the codes after it are read from where they start.
        let mut value = 0_u32;
        for (len, byte) in (1..=4).zip(&bytes[offset..]) {
            value = (value << 8) | *byte as u32;
            if self.in_codespace(value, len) {
                return CharCode { value, len };
            }
        }

        let rest = &bytes[offset..];
        let len = self.invalid_code_len(rest).min(rest.len().min(4) as u8);
        if len <= 1 {
            return CharCode::single_byte(rest[0]);
        }
        let value = rest[..len.into()]
            .iter()
            .fold(0, |value, &byte| (value << 8) | u32::from(byte));
        CharCode { value, len }
    }

    /// How many bytes a code outside the codespace takes (ISO 32000-1,
    /// 9.7.6.3): as many as the range that its first bytes match furthest, or
    /// else as the shortest code.
    fn invalid_code_len(&self, rest: &[u8]) -> u8 {
        let (mut shortest, mut best) = (None, (0, 0));
        for range in std::iter::successors(Some(&self.encoding), |cmap| cmap.base())
            .flat_map(|cmap| cmap.codespace_ranges())
        {
            let len = range.byte_len().clamp(1, 4);
            shortest = Some(shortest.map_or(len, |s: u8| s.min(len)));
            let from = 4 - usize::from(len);
            let (low, high) = (range.low().to_be_bytes(), range.high().to_be_bytes());
            let matched = rest
                .iter()
                .zip(low[from..].iter().zip(&high[from..]))
                .take_while(|&(byte, (low, high))| (low..=high).contains(&byte))
                .count();
            if matched > best.0 {
                best = (matched, len);
            }
        }
        if best.0 > 0 {
            best.1
        } else {
            shortest.unwrap_or(1)
        }
    }

    /// Whether each byte of a code of `len` bytes is within a codespace range
    /// of the encoding, or of one it is built on.
    fn in_codespace(&self, value: u32, len: u8) -> bool {
        std::iter::successors(Some(&self.encoding), |cmap| cmap.base())
            .flat_map(|cmap| cmap.codespace_ranges())
            .filter(|range| range.byte_len() == len)
            .any(|range| {
                let (low, high) = (range.low().to_be_bytes(), range.high().to_be_bytes());
                value
                    .to_be_bytes()
                    .iter()
                    .zip(low.iter().zip(&high))
                    .all(|(byte, (low, high))| (low..=high).contains(&byte))
            })
    }

    /// The character of a code the encoding gives no CID, when its codes are
    /// Unicode (`UniGB-UCS2-H`, `UniJIS-UTF16-H`...).
    fn code_as_unicode(&self, code: CharCode) -> Option<char> {
        let name = self.encoding.metadata().name.as_deref()?;
        let holds = |part: &[u8]| name.windows(part.len()).any(|w| w == part);
        if !name.starts_with(b"Uni") || !(holds(b"-UCS2-") || holds(b"-UTF16-")) {
            return None;
        }
        match code.len {
            2 => char::from_u32(code.value),
            4 => char::decode_utf16([(code.value >> 16) as u16, code.value as u16])
                .next()?
                .ok(),
            _ => None,
        }
    }

    pub(crate) fn origin_displacement(&self, code: CharCode) -> Vec2 {
        let cid = self.code_to_cid(code).unwrap_or(0);

        if self.is_horizontal() {
            Vec2::default()
        } else if let Some([_, v1, v2]) = self.widths2.get(cid) {
            Vec2::new(-v1 as f64, -v2 as f64)
        } else {
            Vec2::new(-self.horizontal_width(cid) as f64 / 2.0, -self.dw2.0 as f64)
        }
    }

    pub(crate) fn char_code_to_unicode(&self, code: CharCode) -> Option<BfString> {
        self.windows_character(code)
            .map(BfString::Char)
            .or_else(|| self.by_to_unicode(code))
    }

    fn by_to_unicode(&self, code: CharCode) -> Option<BfString> {
        let to_unicode = self.to_unicode.as_ref()?;

        if self.to_unicode_is_cid_indexed {
            return match self.code_to_cid(code) {
                Some(cid) => to_unicode.lookup_bf_string(cid),
                None => self
                    .code_as_unicode(code)
                    .map(BfString::Char)
                    .or_else(|| to_unicode.lookup_bf_string(0)),
            };
        }

        to_unicode.lookup_bf_string(code.value).or_else(|| {
            // Some `ToUnicode` maps use `cidrange` instead of `bfrange` (pdfjs_issue9367).
            let value = (1..=4).find_map(|len| to_unicode.lookup_cid_code(code.value, len))?;
            char::from_u32(value).map(BfString::Char)
        })
    }
}

#[derive(Debug, Default)]
enum CidToGIdMap {
    #[default]
    Identity,
    Mapped {
        forward: Vec<u16>,
        inverse: FxHashMap<GlyphId, u16>,
    },
}

impl CidToGIdMap {
    fn new(dict: &Dict<'_>, with_inverse: bool) -> Option<Self> {
        if let Some(name) = dict.get::<Name<'_>>(CID_TO_GID_MAP) {
            if name.deref() == IDENTITY {
                Some(Self::Identity)
            } else {
                None
            }
        } else if let Some(stream) = dict.get::<Stream<'_>>(CID_TO_GID_MAP) {
            let decoded = stream.decoded_data().ok()?;
            let forward: Vec<u16> = decoded
                .as_chunks::<2>()
                .0
                .iter()
                .take(usize::from(u16::MAX) + 1)
                .map(|gid| u16::from_be_bytes(*gid))
                .collect();

            let mut inverse = FxHashMap::default();
            if with_inverse {
                inverse.reserve(forward.len());
                for (cid, gid) in forward.iter().enumerate() {
                    inverse.insert(GlyphId::new(u32::from(*gid)), cid as u16);
                }
            }

            Some(Self::Mapped { forward, inverse })
        } else {
            None
        }
    }

    fn map(&self, code: u16) -> GlyphId {
        match self {
            Self::Identity => GlyphId::new(code as u32),
            Self::Mapped { forward, .. } => forward
                .get(usize::from(code))
                .map_or(GlyphId::NOTDEF, |gid| GlyphId::new(u32::from(*gid))),
        }
    }

    fn inverse_map(&self, gid: GlyphId) -> u16 {
        match self {
            Self::Identity => gid.to_u32() as u16,
            Self::Mapped { inverse, .. } => {
                inverse.get(&gid).copied().unwrap_or(gid.to_u32() as u16)
            }
        }
    }
}

fn load_program(descriptor: &Dict<'_>, loader: &FontLoader<'_>) -> Option<FontProgram> {
    // Ignore the CIDFont subtype, as some PDFs pair it with the wrong font file.
    let stream = descriptor
        .get::<Stream<'_>>(FONT_FILE2)
        .or_else(|| descriptor.get::<Stream<'_>>(FONT_FILE3))
        // `FontFile` is not allowed for CIDFonts, but Acrobat accepts it (PDFBOX-2599).
        .or_else(|| descriptor.get::<Stream<'_>>(FONT_FILE))?;

    loader.programs.load(&stream)
}

#[derive(Debug, Default)]
struct Widths<T> {
    ranges: BTreeMap<u32, (u32, T)>,
}

impl<T: Copy> Widths<T> {
    fn new(entries: Vec<(u32, u32, T)>) -> Self {
        let mut ranges = BTreeMap::new();

        for (first, last, value) in entries {
            if let Some((&start, &(end, old))) = ranges.range(..first).next_back()
                && end >= first
            {
                ranges.insert(start, (first - 1, old));

                if end > last {
                    ranges.insert(last + 1, (end, old));
                }
            }

            while let Some((&start, &(end, old))) = ranges.range(first..=last).next() {
                ranges.remove(&start);

                if end > last {
                    ranges.insert(last + 1, (end, old));
                }
            }

            ranges.insert(first, (last, value));
        }

        Self { ranges }
    }

    fn values(&self) -> impl Iterator<Item = T> + '_ {
        self.ranges.values().map(|(_, value)| *value)
    }

    fn get(&self, cid: u32) -> Option<T> {
        let (_, &(last, value)) = self.ranges.range(..=cid).next_back()?;

        (cid <= last).then_some(value)
    }
}

/// The last CID there is.
const MAX_CID: u32 = 0xFFFF;
/// The entries of a width table that are read: as many as it can use, some
/// times over. An array of widths may be named any number of times.
const MAX_WIDTHS: usize = 4 * (MAX_CID as usize + 1);

fn read_widths(arr: &Array<'_>) -> Option<Widths<f32>> {
    let mut ranges = vec![];
    let mut iter = arr.flex_iter();

    while ranges.len() < MAX_WIDTHS {
        if let Some((first, range)) = iter.next::<(u32, Array<'_>)>() {
            for (cid, width) in (first..=MAX_CID).zip(range.numbers()) {
                ranges.push((cid, cid, width.unwrap_or(0.0)));
            }
        } else if let Some((first, last, width)) = iter.next::<(u32, u32, f32)>() {
            if first <= last {
                ranges.push((first, last, width));
            }
        } else {
            break;
        }
    }

    arr.ctx()
        .xref()
        .counters()
        .add_work(size_of_val(&*ranges) as u64);
    Some(Widths::new(ranges))
}

fn read_widths2(arr: &Array<'_>) -> Option<Widths<[f32; 3]>> {
    let mut ranges = vec![];
    let mut iter = arr.flex_iter();

    while ranges.len() < MAX_WIDTHS {
        if let Some((first, range)) = iter.next::<(u32, Array<'_>)>() {
            let mut iter = range.numbers().map(|n| n.unwrap_or(0.0));

            for cid in first..=MAX_CID {
                // Numbers left over at the end are none of a CID.
                let (Some(w), Some(v1), Some(v2)) = (iter.next(), iter.next(), iter.next()) else {
                    break;
                };
                ranges.push((cid, cid, [w, v1, v2]));
            }
        } else if let Some((first, last, w, v1, v2)) = iter.next::<(u32, u32, f32, f32, f32)>() {
            if first <= last {
                ranges.push((first, last, [w, v1, v2]));
            }
        } else {
            break;
        }
    }

    arr.ctx()
        .xref()
        .counters()
        .add_work(size_of_val(&*ranges) as u64);
    Some(Widths::new(ranges))
}

fn read_cid_system_info(descendant_font: &Dict<'_>) -> Option<CharacterCollection> {
    let info = descendant_font.get::<Dict<'_>>(CIDSYSTEMINFO)?;
    let registry = info.get::<object::String<'_>>(REGISTRY)?;
    let ordering = info.get::<object::String<'_>>(ORDERING)?;
    let supplement = info.get::<i32>(SUPPLEMENT).unwrap_or(0);
    let family = cid_family(registry.deref(), ordering.deref());

    Some(CharacterCollection { family, supplement })
}

/// The CMap, and whether one it is built on could not be read: it then has
/// only the mappings it holds itself.
fn read_encoding(
    object: &Object<'_>,
    cmap_resolver: &CMapResolverFn,
    depth: u32,
) -> Option<(CMap, bool)> {
    const MAX_DEPTH: u32 = 16;
    if depth >= MAX_DEPTH {
        return None;
    }

    match object {
        Object::Name(n) => {
            let cmap_type = crate::hayro::cmap::CMapName::from_bytes(n.deref());
            let cmap = match cmap_type {
                crate::hayro::cmap::CMapName::IdentityH => Some(CMap::identity_h()),
                crate::hayro::cmap::CMapName::IdentityV => Some(CMap::identity_v()),
                _ => {
                    let data = (cmap_resolver)(cmap_type)?;
                    let resolver = cmap_resolver.clone();
                    CMap::parse(data, move |n| (resolver)(n))
                }
            };
            cmap.map(|cmap| (cmap, false))
        }
        Object::Stream(s) => {
            let mut lacks_base = false;
            if let Some(base @ (Object::Name(_) | Object::Stream(_))) =
                s.dict().get::<Object<'_>>(USE_CMAP)
            {
                if let Some((base, lacking)) = read_encoding(&base, cmap_resolver, depth + 1) {
                    let cmap = CMap::parse_with_base(&s.decoded_data().ok()?, base)?;
                    return Some((cmap, lacking));
                }
                lacks_base = true;
            }

            let decoded = s.decoded_data().ok()?;
            let resolver = cmap_resolver.clone();
            let cmap = CMap::parse(&decoded, move |n| (resolver)(n))?;
            Some((cmap, lacks_base))
        }
        _ => None,
    }
}

fn is_variation_selector(c: char) -> bool {
    matches!(u32::from(c), 0xFE00..=0xFE0F | 0xE0100..=0xE01EF)
}

#[cfg(test)]
mod tests {
    use crate::hayro::font::standard_font::StandardFont;
    use crate::hayro::font::{
        CMapResolverFn, FontCache, FontData, FontQuery, FontResolverFn, GlyphId,
    };
    use crate::hayro::syntax::Pdf;
    use crate::hayro::syntax::object::{Array, Dict, FromBytes, ObjectIdentifier};
    use std::sync::{Arc, Mutex};

    fn query_for(base_font: &str, ordering: &str) -> String {
        let data = format!(
            "<< /Type /Font /Subtype /Type0 /BaseFont /{base_font} /Encoding /Identity-H \
             /DescendantFonts [ << /Type /Font /Subtype /CIDFontType0 \
             /CIDSystemInfo << /Registry (Adobe) /Ordering ({ordering}) /Supplement 0 >> >> ] >>"
        );
        let dict = Dict::from_bytes(data.as_bytes()).unwrap();
        let queries = Arc::new(Mutex::new(vec![]));
        let recorded = queries.clone();
        let font_resolver: FontResolverFn = Arc::new(move |query| {
            recorded.lock().unwrap().push(match query {
                FontQuery::Standard(s) => format!("{s:?}"),
                FontQuery::Fallback(f) => format!("{:?}", f.character_collection.as_ref()?.family),
            });
            Some(StandardFont::Helvetica.get_font_data())
        });
        let cmap_resolver: CMapResolverFn = Arc::new(|_| None);

        let _ = FontCache::new().font(&dict, &font_resolver, &cmap_resolver);
        queries.lock().unwrap().join(", ")
    }

    /// Metrics cut in the middle of the three numbers of a CID leave those of
    /// the others.
    #[test]
    fn vertical_metrics_cut_short_keep_the_whole_ones() {
        let dict = Dict::from_bytes(b"<< /W2 [ 1 [ 5 6 7 8 ] 9 9 1 2 3 ] >>").unwrap();
        let widths = super::read_widths2(&dict.get::<Array<'_>>("W2").unwrap()).unwrap();
        assert_eq!(widths.get(1), Some([5.0, 6.0, 7.0]));
        assert_eq!(widths.get(2), None);
        assert_eq!(widths.get(9), Some([1.0, 2.0, 3.0]));
    }

    #[test]
    fn non_embedded_cjk_fonts() {
        assert_eq!(query_for("NotoSansKR-Regular", "Korea1"), "AdobeKorea1");
        assert_eq!(query_for("SourceHanSerifSC", "GB1"), "AdobeGB1");
        assert_eq!(query_for("TimesNewRomanPSMT", "GB1"), "TimesRoman");
        assert_eq!(query_for("ArialMT", "Japan1"), "Helvetica");
        assert_eq!(query_for("NotoSans-Regular", "Identity"), "Helvetica");
    }

    /// Gives `check` a Type 0 font whose encoding is `cmap`.
    fn with_cmap(cmap: &str, check: impl FnOnce(&crate::hayro::font::Font<'_>)) {
        // Any program will do: one in the file, so that nothing stands in.
        let program = StandardFont::Helvetica.get_font_data().0;
        let program: &[u8] = (*program).as_ref();
        let mut data = format!(
            "%PDF-1.7\n\
             1 0 obj <</Type /Catalog /Pages 2 0 R>> endobj\n\
             2 0 obj <</Type /Pages /Kids [3 0 R] /Count 1>> endobj\n\
             3 0 obj <</Type /Font /Subtype /Type0 /BaseFont /X /Encoding 4 0 R\n\
             /DescendantFonts [<</Type /Font /Subtype /CIDFontType0\n\
             /FontDescriptor <</FontFile3 5 0 R>>>>]>> endobj\n\
             4 0 obj <</Type /CMap /UseCMap /Nowhere /Length {}>>\nstream\n{cmap}\nendstream endobj\n\
             5 0 obj <</Subtype /CIDFontType0C /Length {}>>\nstream\n",
            cmap.len(),
            program.len()
        )
        .into_bytes();
        data.extend_from_slice(program);
        data.extend_from_slice(b"\nendstream endobj\ntrailer<</Root 1 0 R>>\n%%EOF");
        let pdf = Pdf::new(data).unwrap();
        let dict = pdf
            .xref()
            .get::<Dict<'_>>(ObjectIdentifier::new(3, 0))
            .unwrap();
        let font_resolver: FontResolverFn =
            Arc::new(|_| Some(StandardFont::Helvetica.get_font_data()));
        let cmap_resolver: CMapResolverFn = Arc::new(|_| None);
        let font = FontCache::new()
            .font(&dict, &font_resolver, &cmap_resolver)
            .expect("a font");
        check(&font);
    }

    #[test]
    fn a_cmap_whose_base_is_not_there_keeps_its_own_codes() {
        let cmap = "1 begincodespacerange <0000> <ffff> endcodespacerange \
                    1 begincidrange <0041> <0041> 34 endcidrange";
        with_cmap(cmap, |font| {
            let code = |c: [u8; 2]| font.read_code(&c, 0);
            let (mapped, unmapped) = (code([0, 0x41]), code([0, 0x42]));
            assert!(!font.lacks(mapped, font.map_code(mapped)));
            assert!(font.lacks(unmapped, font.map_code(unmapped)));
        });
    }

    /// A substitute with one glyph, for U+FEFF and `A` alike.
    #[test]
    fn a_character_with_no_shape_is_not_drawn_by_a_substitute() {
        // Format 4: the segment ends, a pad, the starts, the deltas, which send
        // both characters to glyph 1, and no range offsets.
        let subtable: [u16; 20] = [
            4, 40, 0, 6, 4, 1, 2, 0x41, 0xfeff, 0xffff, 0, 0x41, 0xfeff, 0xffff, 0xffc0, 0x102, 1,
            0, 0, 0,
        ];
        let mut cmap = vec![0, 0, 0, 1, 0, 3, 0, 1, 0, 0, 0, 12];
        cmap.extend(subtable.iter().flat_map(|w| w.to_be_bytes()));
        let mut font = vec![0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        font.extend_from_slice(b"cmap\0\0\0\0\0\0\0\x1c");
        font.extend((cmap.len() as u32).to_be_bytes());
        font.extend_from_slice(&cmap);
        let program: FontData = Arc::new(font);

        let to_unicode = "2 beginbfchar <0001> <FEFF> <0002> <0041> endbfchar";
        let data = format!(
            "%PDF-1.7\n\
             1 0 obj <</Type /Catalog /Pages 2 0 R>> endobj\n\
             2 0 obj <</Type /Pages /Kids [] /Count 0>> endobj\n\
             3 0 obj <</Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H\n\
             /ToUnicode 4 0 R /DescendantFonts [<</Type /Font /Subtype /CIDFontType0>>]>> endobj\n\
             4 0 obj <</Length {}>>\nstream\n{to_unicode}\nendstream endobj\n\
             trailer<</Root 1 0 R>>\n%%EOF",
            to_unicode.len()
        );
        let pdf = Pdf::new(data.into_bytes()).unwrap();
        let dict = pdf
            .xref()
            .get::<Dict<'_>>(ObjectIdentifier::new(3, 0))
            .unwrap();
        let font_resolver: FontResolverFn = Arc::new(move |_| Some((program.clone(), 0)));
        let cmap_resolver: CMapResolverFn = Arc::new(|_| None);
        let font = FontCache::new()
            .font(&dict, &font_resolver, &cmap_resolver)
            .expect("a font");
        let (nothing, a) = (font.read_code(&[0, 1], 0), font.read_code(&[0, 2], 0));
        assert_eq!(font.map_code(a), GlyphId::new(1));
        assert_eq!(font.map_code(nothing), GlyphId::NOTDEF);
        assert!(!font.lacks(nothing, font.map_code(nothing)));
    }

    #[test]
    fn a_code_outside_the_codespace_is_as_long_as_the_codes_around_it() {
        // A surrogate pair in UCS-2, whose codespace leaves surrogates out.
        let cmap = "2 begincodespacerange <0000> <d7ff> <e000> <ffff> endcodespacerange \
                    1 begincidrange <0041> <0041> 34 endcidrange";
        with_cmap(cmap, |font| {
            let text = [0xd8, 0x3d, 0xdc, 0x53, 0, 0x41];
            assert_eq!(font.read_code(&text, 0).len, 2);
            assert_eq!(font.read_code(&text, 2).len, 2);
            assert_eq!(font.read_code(&text, 4).value, 0x41);
            // The bytes that are there, at the end of a string.
            assert_eq!(font.read_code(&text[..1], 0).len, 1);
        });
    }

    #[test]
    fn a_fixed_pitch_sans_is_courier() {
        assert_eq!(query_for("DejaVuSansMono", "Identity"), "Courier");
    }
}
