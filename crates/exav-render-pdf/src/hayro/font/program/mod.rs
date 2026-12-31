use crate::hayro::font::FontData;
use crate::hayro::font::GlyphId;
use crate::hayro::font::UNITS_PER_EM;
use kurbo::BezPath;
use siphasher::sip128::{Hasher128, SipHasher13};
use skrifa::font::Kind;
use skrifa::raw::model::attribute::Style;
use skrifa::raw::model::charmap::Encoding;
use skrifa::raw::ps::cff::CffFontRef;
use skrifa::raw::tables::gsub::{SingleSubst, SubstitutionSubtables};
use skrifa::raw::{FontRef, TableProvider};
use skrifa::{DrawMemory, Font, GlyphSource, GlyphSourceOrder, ScalerFont, Tag};
use std::fmt::{Debug, Formatter};
use std::hash::{Hash, Hasher};
use std::ops::Range;
use std::sync::Arc;

mod pen;

use pen::OutlinePath;

#[derive(Clone)]
pub(crate) struct FontProgram(Arc<Inner>);

impl FontProgram {
    pub(crate) fn new(data: FontData, index: u32) -> Option<Self> {
        Self::new_at(data, index, None)
    }

    /// As [`Self::new`], a variable font set to `weight`.
    pub(crate) fn new_at(data: FontData, index: u32, weight: Option<u16>) -> Option<Self> {
        let data = repaired_loca(&data, index).unwrap_or(data);
        let mut font = Font::new(data.clone(), index)?;
        if let Some(weight) = weight {
            font = font
                .instance_builder()
                .variations([("wght", f32::from(weight))])
                .build();
        }

        // Some embedded OpenType fonts lack `maxp`, so skrifa finds no glyphs.
        if matches!(font.kind(), Kind::Sfnt(..))
            && font.num_glyphs() == 0
            && let Some(cff) = cff_table_font(&data, index)
        {
            font = cff;
        }

        let scaler = ScalerFont::unhinted(font.clone(), Some(UNITS_PER_EM));

        let mut hash = content_hash(data.as_ref().as_ref(), index);
        if !font.normalized_coords().is_empty() {
            hash = crate::hayro::font::util::hash128(&(hash, font.normalized_coords()));
        }

        Some(Self(Arc::new(Inner {
            hash,
            data,
            font,
            scaler,
        })))
    }

    /// The program whose glyphs a composite font names: an OpenType font with a
    /// CID-keyed `CFF ` table is that table alone, its glyphs found by CID
    /// (9.7.4.2), where skrifa goes by glyph number.
    pub(crate) fn for_cids(self) -> Self {
        if !self.cff().is_some_and(|cff| cff.is_cid()) || self.kind() != ProgramKind::Sfnt {
            return self;
        }
        let Some(font) = cff_table_font(self.data(), 0) else {
            return self;
        };
        Self(Arc::new(Inner {
            hash: self.content_hash(),
            data: self.data().clone(),
            scaler: ScalerFont::unhinted(font.clone(), Some(UNITS_PER_EM)),
            font,
        }))
    }

    pub(crate) fn kind(&self) -> ProgramKind {
        match self.font().kind() {
            Kind::Sfnt(..) => ProgramKind::Sfnt,
            Kind::Cff(..) => ProgramKind::Cff,
            Kind::Type1(_) => ProgramKind::Type1,
        }
    }

    /// Whether the program has glyphs, and a TrueType or OpenType one has a
    /// sound enough `head` and no outline table past the data (a cut file has
    /// the directory only).
    pub(crate) fn is_readable(&self) -> bool {
        if self.font().num_glyphs() == 0 {
            return false;
        }
        let Ok(tables) = FontRef::new(self.data().as_ref().as_ref()) else {
            return true;
        };
        // Either fault alone is met in fonts that draw; both together are a
        // damaged program, whose glyphs cannot be located.
        if tables.head().is_ok_and(|head| {
            head.magic_number() != 0x5F0F_3CF5 && !matches!(head.index_to_loc_format(), 0 | 1)
        }) {
            return false;
        }
        let named = tables.table_directory().table_records();
        [b"glyf", b"loca", b"CFF ", b"CFF2"].iter().all(|tag| {
            let tag = Tag::new(tag);
            !named.iter().any(|record| record.tag() == tag) || tables.table_data(tag).is_some()
        })
    }

    /// Whether a simple font can use the program. A `post` table of a version
    /// that does not exist only takes its glyph names away, unless the `maxp`
    /// table is not one either: then the file is damaged, and draws the wrong
    /// glyphs or none (pdf.js issue 9462, bug 1050040).
    pub(crate) fn is_usable(&self) -> bool {
        let font = self.font();
        if !matches!(font.kind(), Kind::Sfnt(..)) {
            return true;
        }
        let tables = font.tables();
        let sound_post = tables.post().map_or(true, |p| {
            matches!(
                p.version().to_major_minor(),
                (1, 0) | (2, 0) | (2, 5) | (3, 0)
            )
        });
        sound_post
            || tables
                .maxp()
                .is_ok_and(|m| matches!(m.version().to_major_minor(), (0, 5) | (1, 0)))
    }

    pub(crate) fn content_hash(&self) -> u128 {
        self.0.hash
    }

    pub(crate) fn data(&self) -> &FontData {
        &self.0.data
    }

    pub(crate) fn has_cff_outlines(&self) -> bool {
        self.cff().is_some()
    }

    pub(crate) fn is_cid_keyed(&self) -> bool {
        self.font().is_cid_keyed()
    }

    pub(crate) fn glyph_by_name(&self, name: &str) -> Option<GlyphId> {
        self.font().glyph_by_name(name).map(GlyphId::from_skrifa)
    }

    pub(crate) fn glyph_name(&self, glyph: GlyphId) -> Option<String> {
        let name = self.font().glyph_name(glyph.to_skrifa())?;
        if name.is_synthesized() {
            return None;
        }

        Some(name.as_str().to_string())
    }

    pub(crate) fn glyph_by_cid(&self, cid: u32) -> Option<GlyphId> {
        self.font().glyph_by_cid(cid).map(GlyphId::from_skrifa)
    }

    pub(crate) fn builtin_encoding_glyph(&self, code: u8) -> Option<GlyphId> {
        let font = self.font();
        let glyph = match font.kind() {
            Kind::Type1(t) => t.encoding()?.map(code),
            Kind::Cff(cff, _) => cff.encoding()?.map(code),
            Kind::Sfnt(..) => self.cff()?.encoding()?.map(code),
        };

        glyph.map(GlyphId::from_skrifa)
    }

    pub(crate) fn builtin_encoding_glyph_name(&self, code: u8) -> Option<&str> {
        let font = self.font();
        match font.kind() {
            Kind::Type1(t) => t.encoding()?.glyph_name(code),
            Kind::Cff(cff, _) => cff_glyph_name(&cff, cff.encoding()?.map(code)?),
            Kind::Sfnt(..) => {
                let cff = self.cff()?;
                cff_glyph_name(cff, cff.encoding()?.map(code)?)
            }
        }
    }

    pub(crate) fn cmap_glyph(&self, c: char) -> Option<GlyphId> {
        self.font()
            .charmap()
            .map_unicode(c)
            .map(GlyphId::from_skrifa)
    }

    /// The glyph the font's `vert` feature puts in place of `glyph`.
    pub(crate) fn vertical_glyph(&self, glyph: GlyphId) -> Option<GlyphId> {
        let gsub = self.font().tables().gsub().ok()?;
        let features = gsub.feature_list().ok()?;
        let lookups = gsub.lookup_list().ok()?.lookups();
        let glyph = glyph.to_skrifa();

        features
            .feature_records()
            .iter()
            .filter(|record| record.feature_tag() == Tag::new(b"vert"))
            .filter_map(|record| record.feature(features.offset_data()).ok())
            .flat_map(|feature| feature.lookup_list_indices())
            .filter_map(|index| lookups.get(usize::from(index.get())).ok()?.subtables().ok())
            .filter_map(|subtables| match subtables {
                SubstitutionSubtables::Single(subtables) => Some(subtables),
                _ => None,
            })
            .flat_map(|subtables| subtables.iter().flatten())
            .find_map(|subtable| single_substitute(&subtable, glyph))
            .map(|glyph| GlyphId::new(u32::from(glyph)))
    }

    pub(crate) fn cmap_variant_glyph(&self, c: char, selector: char) -> Option<GlyphId> {
        self.font()
            .charmap()
            .map_unicode_variant(c, selector)
            .map(GlyphId::from_skrifa)
    }

    pub(crate) fn cmap_subtables(&self) -> Vec<CmapSubtable<'_>> {
        let charmap = self.font().charmap();
        charmap
            .encodings()
            .filter_map(|encoding| {
                let (platform, encoding_id) = encoding.sfnt_ids()?;
                Some(CmapSubtable {
                    font: self.font(),
                    platform: match platform {
                        0 => CmapPlatform::Unicode,
                        1 => CmapPlatform::Macintosh,
                        3 => CmapPlatform::Windows,
                        _ => CmapPlatform::Other,
                    },
                    encoding_id,
                    encoding,
                })
            })
            .collect()
    }

    /// The program's own advance for `glyph`, in thousandths of an em. A CFF
    /// or Type 1 program says it in the glyph's charstring.
    pub(crate) fn advance_width(&self, glyph: GlyphId) -> f32 {
        let font = self.font();
        let advance = font.glyph_metrics().h_advance(glyph.to_skrifa());

        advance * UNITS_PER_EM / f32::from(font.units_per_em())
    }

    pub(crate) fn weight(&self) -> Option<u32> {
        let weight = self.sfnt()?.default_attributes().weight.value().round() as u32;
        (weight > 0).then_some(weight)
    }

    pub(crate) fn is_italic(&self) -> bool {
        self.sfnt()
            .is_some_and(|font| font.default_attributes().style != Style::Normal)
    }

    pub(crate) fn is_monospace(&self) -> bool {
        self.sfnt()
            .and_then(|font| font.style_metrics().is_fixed_pitch)
            .unwrap_or(false)
    }

    pub(crate) fn outline(&self, glyph: GlyphId) -> BezPath {
        let mut path = OutlinePath::new();
        if let Some(outline) = self.0.scaler.outline(glyph.to_skrifa()) {
            let _ = outline.draw(DrawMemory::Scratch, &mut path);
        }

        path.take()
    }

    fn font(&self) -> &Font {
        &self.0.font
    }

    fn cff(&self) -> Option<&CffFontRef<'_>> {
        self.font()
            .outline_glyphs_with(GlyphSourceOrder::new(&[GlyphSource::Cff]))
            .cff_font()
    }

    fn sfnt(&self) -> Option<&Font> {
        matches!(self.font().kind(), Kind::Sfnt(..)).then(|| self.font())
    }
}

impl Debug for FontProgram {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "FontProgram {{ .. }}")
    }
}

impl PartialEq for FontProgram {
    fn eq(&self, other: &Self) -> bool {
        self.content_hash() == other.content_hash()
    }
}

impl Eq for FontProgram {}

impl Hash for FontProgram {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u128(self.content_hash());
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProgramKind {
    Sfnt,
    Cff,
    Type1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CmapPlatform {
    Unicode,
    Macintosh,
    Windows,
    Other,
}

pub(crate) struct CmapSubtable<'a> {
    font: &'a Font,
    platform: CmapPlatform,
    encoding_id: u16,
    encoding: Encoding,
}

impl CmapSubtable<'_> {
    pub(crate) fn platform(&self) -> CmapPlatform {
        self.platform
    }

    pub(crate) fn encoding_id(&self) -> u16 {
        self.encoding_id
    }

    pub(crate) fn map(&self, code: u32) -> Option<GlyphId> {
        self.font
            .charmap()
            .map_code(self.encoding, code)
            .map(GlyphId::from_skrifa)
    }
}

struct Inner {
    hash: u128,
    data: FontData,
    font: Font,
    scaler: ScalerFont,
}

fn cff_table_font(data: &FontData, index: u32) -> Option<Font> {
    let bytes = data.as_ref().as_ref();
    let record = *FontRef::from_index(bytes, index)
        .ok()?
        .table_directory()
        .table_records()
        .iter()
        .find(|record| record.tag() == Tag::new(b"CFF "))?;
    let start = record.offset() as usize;
    let range = start..start.checked_add(record.length() as usize)?;
    bytes.get(range.clone())?;

    let table: FontData = Arc::new(TableData {
        font: data.clone(),
        range,
    });
    Font::new(table, 0)
}

/// A TrueType font whose `loca` offsets are out of order or cut short, with
/// `glyf` and `loca` written again. `None` when the font needs no repair or
/// cannot have one.
fn repaired_loca(data: &FontData, index: u32) -> Option<FontData> {
    let font = FontRef::from_index(data.as_ref().as_ref(), index).ok()?;
    if font.ttc_index().is_some() {
        return None;
    }

    let format = font.head().ok()?.index_to_loc_format();
    let num_glyphs = usize::from(font.maxp().ok()?.num_glyphs());
    let is_long = match format {
        0 => false,
        1 => true,
        _ => font.table_data(Tag::new(b"loca"))?.len() >= (num_glyphs + 1) * 4,
    };
    let loca = font.table_data(Tag::new(b"loca"))?.as_bytes();
    let glyf = font.table_data(Tag::new(b"glyf"))?.as_bytes();
    let mut offsets: Vec<usize> = if is_long {
        let entries = loca.as_chunks::<4>().0.iter().take(num_glyphs + 1);
        entries.map(|&e| u32::from_be_bytes(e) as usize).collect()
    } else {
        let entries = loca.as_chunks::<2>().0.iter().take(num_glyphs + 1);
        entries
            .map(|&e| usize::from(u16::from_be_bytes(e)) * 2)
            .collect()
    };
    // A table cut short is read as far as it goes: the glyphs past it are
    // empty.
    let short = offsets.len() <= num_glyphs;
    offsets.resize(num_glyphs + 1, *offsets.last()?);
    let ascending = offsets.is_sorted();
    // The last glyph of a subset may be said to end a padding byte or two past
    // the table, and would not be read.
    let past = offsets[num_glyphs].checked_sub(glyf.len());
    if format <= 1 && ascending && !short && !matches!(past, Some(1..=3)) {
        return None;
    }

    if ascending {
        for offset in &mut offsets {
            *offset = (*offset).min(glyf.len());
        }
    } else if offsets.iter().any(|&offset| offset > glyf.len()) {
        // Offsets past the table are not glyphs stored out of order: laying
        // the table out from them would cut sound glyphs apart.
        return None;
    }
    let mut ends = offsets.clone();
    ends.push(glyf.len());
    ends.sort_unstable();
    ends.dedup();

    let mut new_glyf = Vec::with_capacity(glyf.len());
    let mut new_loca = Vec::with_capacity((num_glyphs + 1) * 4);
    for pair in offsets.windows(2) {
        new_loca.extend_from_slice(&u32::try_from(new_glyf.len()).ok()?.to_be_bytes());
        let start = pair[0];
        let end = ends[ends.partition_point(|&o| o <= start)..]
            .first()
            .map_or(start, |&end| end.min(glyf.len()));
        // Glyphs may share data, so the copies need a bound.
        if pair[1] != start
            && let Some(data) = glyf.get(start..end)
            && new_glyf.len() + data.len() <= 2 * glyf.len()
        {
            new_glyf.extend_from_slice(data);
        }
    }
    new_loca.extend_from_slice(&u32::try_from(new_glyf.len()).ok()?.to_be_bytes());

    let mut new_head = font.table_data(Tag::new(b"head"))?.as_bytes().to_vec();
    new_head
        .get_mut(50..52)?
        .copy_from_slice(&1_u16.to_be_bytes());

    let tables = font
        .table_directory()
        .table_records()
        .iter()
        .map(|record| {
            let tag = record.tag();
            let table = match &tag.to_be_bytes() {
                b"head" => &new_head,
                b"loca" => &new_loca,
                b"glyf" => new_glyf.as_slice(),
                _ => font.table_data(tag)?.as_bytes(),
            };
            Some((tag, table))
        })
        .collect::<Option<Vec<_>>>()?;

    let bytes = font.data().as_bytes();
    // Table records may name the same bytes: the copy stays near the size read.
    let copied: usize = tables.iter().map(|(_, table)| table.len()).sum();
    if copied > bytes.len().saturating_mul(4) {
        return None;
    }
    let mut out = bytes.get(..12)?.to_vec();
    let mut offset = 12 + 16 * tables.len();
    for (tag, table) in &tables {
        out.extend_from_slice(&tag.to_be_bytes());
        out.extend_from_slice(&0_u32.to_be_bytes());
        out.extend_from_slice(&u32::try_from(offset).ok()?.to_be_bytes());
        out.extend_from_slice(&u32::try_from(table.len()).ok()?.to_be_bytes());
        offset += table.len().next_multiple_of(4);
    }
    for (_, table) in &tables {
        out.extend_from_slice(table);
        out.resize(out.len().next_multiple_of(4), 0);
    }

    Some(Arc::new(out))
}

struct TableData {
    font: FontData,
    range: Range<usize>,
}

impl AsRef<[u8]> for TableData {
    fn as_ref(&self) -> &[u8] {
        &self.font.as_ref().as_ref()[self.range.clone()]
    }
}

fn single_substitute(subtable: &SingleSubst<'_>, glyph: skrifa::GlyphId) -> Option<u16> {
    match subtable {
        SingleSubst::Format1(table) => {
            table.coverage().ok()?.get(glyph)?;
            Some((glyph.to_u32() as i32 + i32::from(table.delta_glyph_id())) as u16)
        }
        SingleSubst::Format2(table) => {
            let index = table.coverage().ok()?.get(glyph)?;
            let substitute = table.substitute_glyph_ids().get(index as usize)?;
            Some(substitute.get().to_u16())
        }
        // The formats for glyph ids past 16 bits.
        _ => None,
    }
}

fn cff_glyph_name<'a>(cff: &CffFontRef<'a>, glyph: skrifa::GlyphId) -> Option<&'a str> {
    if cff.is_cid() {
        return None;
    }

    let sid = cff.charset()?.string_id(glyph)?;
    std::str::from_utf8(cff.string(sid)?).ok()
}

pub(crate) fn content_hash(data: &[u8], index: u32) -> u128 {
    let mut state = SipHasher13::new();
    (data, index).hash(&mut state);
    state.finish128().as_u128()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hayro::font::{
        CMapResolverFn, Font as PdfFont, FontCache, FontResolverFn, FontType,
    };
    use crate::hayro::syntax::Pdf;
    use crate::hayro::syntax::object::Dict;

    /// A font of two glyphs in eight bytes of `glyf`, with this short `loca`.
    fn two_glyphs(loca: [u8; 6]) -> FontData {
        let mut head = vec![0; 54];
        head[..4].copy_from_slice(&[0, 1, 0, 0]);
        let maxp = [0, 0, 0x50, 0, 0, 2];
        sfnt(&[
            (b"glyf", b"AAAABBBB"),
            (b"head", &head),
            (b"loca", &loca),
            (b"maxp", &maxp),
        ])
    }

    fn sfnt(tables: &[(&[u8; 4], &[u8])]) -> FontData {
        let mut font = vec![0, 1, 0, 0, 0, tables.len() as u8, 0, 0, 0, 0, 0, 0];
        let mut offset = 12 + 16 * tables.len();
        for &(tag, table) in tables {
            font.extend_from_slice(tag);
            font.extend_from_slice(&[0; 4]);
            font.extend_from_slice(&(offset as u32).to_be_bytes());
            font.extend_from_slice(&(table.len() as u32).to_be_bytes());
            offset += table.len().next_multiple_of(4);
        }
        for &(_, table) in tables {
            font.extend_from_slice(table);
            font.resize(font.len().next_multiple_of(4), 0);
        }

        Arc::new(font)
    }

    #[test]
    fn a_program_cut_before_its_glyphs_is_not_readable() {
        let whole = two_glyphs([0, 0, 0, 2, 0, 4]);
        let cut: FontData = Arc::new(whole.as_ref().as_ref()[..80].to_vec());
        let program = |data| FontProgram::new(data, 0).unwrap();
        assert!(program(whole).is_readable());
        assert!(!program(cut).is_readable());

        // Inflated past a fault: the directory holds, `head` does not.
        let mut garbled = two_glyphs([0, 0, 0, 2, 0, 4]).as_ref().as_ref().to_vec();
        let head = 12 + 16 * 4 + 8;
        garbled[head + 50] = 0xf5;
        assert!(!program(Arc::new(garbled)).is_readable());
    }

    #[test]
    fn a_loca_that_points_past_the_glyphs_is_left_as_it_is() {
        // Glyph 0 is sound, and the last offset is far past the table.
        assert!(repaired_loca(&two_glyphs([0, 0, 0, 2, 0x7f, 0]), 0).is_none());
        assert!(repaired_loca(&two_glyphs([0, 2, 0x7f, 0, 0, 0]), 0).is_none());
    }

    #[test]
    fn a_long_loca_cut_inside_an_entry_keeps_the_glyphs_it_names() {
        // Long offsets for two glyphs, the last entry and a half missing.
        let mut head = vec![0; 54];
        head[..4].copy_from_slice(&[0, 1, 0, 0]);
        head[51] = 1;
        let data = sfnt(&[
            (b"glyf", b"AAAABBBB"),
            (b"head", &head),
            (b"loca", &[0, 0, 0, 0, 0, 0, 0, 4, 0, 0]),
            (b"maxp", &[0, 0, 0x50, 0, 0, 2]),
        ]);
        let repaired = repaired_loca(&data, 0).unwrap();
        let font = FontRef::from_index(repaired.as_ref().as_ref(), 0).unwrap();
        let loca = font.loca(true).unwrap();
        assert_eq!(
            [loca.get_raw(0), loca.get_raw(1), loca.get_raw(2)],
            [Some(0), Some(4), Some(4)]
        );
    }

    #[test]
    fn a_last_glyph_said_to_end_just_past_the_glyphs_is_read() {
        // Glyph 1 is at 4 and ends at 10 of 8 bytes.
        let repaired = repaired_loca(&two_glyphs([0, 0, 0, 2, 0, 5]), 0).unwrap();
        let font = FontRef::from_index(repaired.as_ref().as_ref(), 0).unwrap();
        let glyf = font.table_data(Tag::new(b"glyf")).unwrap();
        assert_eq!(glyf.as_bytes(), b"AAAABBBB");
    }

    /// A `post` table of a version that does not exist gives no glyph names,
    /// and the embedded program is still the one used, unless the `maxp`
    /// table is not one either.
    #[test]
    fn a_post_table_of_no_version_leaves_a_sound_font_in_use() {
        assert!(post_of_no_version_is_used([0, 0, 0x50, 0, 0, 2]));
        assert!(!post_of_no_version_is_used([1, 0, 0, 5, 0, 2]));
    }

    fn post_of_no_version_is_used(maxp: [u8; 6]) -> bool {
        let mut head = vec![0; 54];
        head[..4].copy_from_slice(&[0, 1, 0, 0]);
        let mut post = vec![0; 32];
        post[..4].copy_from_slice(&[0, 0, 0, 3]);
        let data = sfnt(&[
            (b"glyf", b"AAAABBBB"),
            (b"head", &head),
            (b"loca", &[0, 0, 0, 2, 0, 4]),
            (b"maxp", &maxp),
            (b"post", &post),
        ]);
        let program = FontProgram::new(data.clone(), 0).unwrap();
        assert_eq!(program.glyph_name(GlyphId::new(1)), None);

        // Without the program, and with no font to stand in, there is none.
        with_embedded(
            &data,
            &true_type(""),
            |font| matches!(&font.0, FontType::TrueType(t) if !t.is_standard()),
        )
        .unwrap_or(false)
    }

    /// The entries of a TrueType font whose program is object 4.
    fn true_type(entries: &str) -> String {
        format!(
            "/Subtype /TrueType /FirstChar 65 /Widths [600] {entries} \
             /FontDescriptor << /FontFile2 4 0 R >>"
        )
    }

    /// Calls `f` with the font of these `entries`, `data` being object 4.
    fn with_embedded<T>(
        data: &FontData,
        entries: &str,
        f: impl FnOnce(&PdfFont<'_>) -> T,
    ) -> Option<T> {
        let program: &[u8] = (**data).as_ref();
        let mut pdf = format!(
            "%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n\
             2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n\
             3 0 obj << /Type /Page /Parent 2 0 R /Font << /Type /Font \
             /BaseFont /Embedded {entries} >> >> endobj\n\
             4 0 obj << /Length {} >> stream\n",
            program.len()
        )
        .into_bytes();
        pdf.extend_from_slice(program);
        pdf.extend_from_slice(b"\nendstream endobj\ntrailer << /Root 1 0 R >>\n%%EOF");
        let pdf = Pdf::new(pdf).unwrap();
        let dict = pdf.pages()[0].raw().get::<Dict<'_>>(b"Font").unwrap();
        let fonts: FontResolverFn = Arc::new(|_| None);
        let cmaps: CMapResolverFn = Arc::new(|_| None);
        let font = FontCache::new().font(&dict, &fonts, &cmaps)?;
        Some(f(&font))
    }

    /// Without flags a font is symbolic.
    #[test]
    fn a_symbolic_font_that_names_an_encoding_goes_by_its_characters() {
        let mut head = vec![0; 54];
        head[..4].copy_from_slice(&[0, 1, 0, 0]);
        // 0xFC and 0x93 are glyph 1 in the Macintosh table; U+00FC and U+201C
        // are glyph 2 in the Windows one, with this encoding ID.
        let cmap = |windows: u8| {
            let mut cmap = vec![0, 0, 0, 2, 0, 1, 0, 0, 0, 0, 0, 20, 0, 3, 0, windows];
            let mut mac = vec![0; 262];
            mac[1..4].copy_from_slice(&[0, 1, 6]);
            mac[6 + 0xFC] = 1;
            mac[6 + 0x93] = 1;
            cmap.extend((20 + mac.len() as u32).to_be_bytes());
            cmap.extend(mac);
            let segments = [(0xFC_u16, 0xFC_u16), (0x201C, 0x201C), (0xFFFF, 0xFFFF)];
            let mut words = vec![4_u16, 40, 0, 6, 4, 1, 2];
            words.extend(segments.map(|s| s.1));
            words.push(0);
            words.extend(segments.map(|s| s.0));
            words.extend(segments.map(|s| {
                if s.0 == 0xFFFF {
                    1
                } else {
                    2_u16.wrapping_sub(s.0)
                }
            }));
            words.extend([0; 3]);
            cmap.extend(words.iter().flat_map(|w| w.to_be_bytes()));
            cmap
        };
        let glyphs = |windows: u8, entries: &str| {
            let data = sfnt(&[
                (b"cmap", &cmap(windows)),
                (b"glyf", b"AAAABBBBCCCC"),
                (b"head", &head),
                (b"loca", &[0, 0, 0, 2, 0, 4, 0, 6]),
                (b"maxp", &[0, 0, 0x50, 0, 0, 3]),
            ]);
            with_embedded(&data, &true_type(entries), |font| {
                [0xFC_u8, 0x93].map(|code| font.map_code(font.read_code(&[code], 0)).to_u32())
            })
            .unwrap()
        };
        assert_eq!(glyphs(1, "/Encoding /WinAnsiEncoding"), [2, 2]);
        assert_eq!(glyphs(1, ""), [1, 1]);
        assert_eq!(glyphs(0, "/Encoding /WinAnsiEncoding"), [1, 1]);
    }

    /// A CID-keyed CFF font of two glyphs, the second of CID 0xA911.
    fn cid_keyed() -> Vec<u8> {
        let number = |n: usize| {
            let mut bytes = vec![29];
            bytes.extend((n as u32).to_be_bytes());
            bytes
        };
        let index = |items: &[&[u8]]| {
            let mut bytes = (items.len() as u16).to_be_bytes().to_vec();
            bytes.push(1);
            let mut end = 1;
            bytes.push(end);
            for item in items {
                end += item.len() as u8;
                bytes.push(end);
            }
            bytes.extend(items.concat());
            bytes
        };
        let top = |charset, select, glyphs, dicts| {
            [
                number(391),
                number(392),
                number(0),
                vec![12, 30],
                number(charset),
                vec![15],
                number(select),
                vec![12, 37],
                number(glyphs),
                vec![17],
                number(dicts),
                vec![12, 36],
            ]
            .concat()
        };
        let before = |top: &[u8]| {
            [
                vec![1, 0, 4, 1],
                index(&[b"F"]),
                index(&[top]),
                index(&[b"Adobe", b"Identity"]),
                vec![0, 0],
            ]
            .concat()
        };
        let charset = before(&top(0, 0, 0, 0)).len();
        let select = charset + 3;
        let glyphs = select + 3;
        let shapes = index(&[&[14], &[14]]);
        let dicts = glyphs + shapes.len();
        [
            before(&top(charset, select, glyphs, dicts)),
            vec![0, 0xA9, 0x11],
            vec![0, 0, 0],
            shapes,
            index(&[&[139, 139, 18]]),
        ]
        .concat()
    }

    #[test]
    fn a_cid_keyed_table_of_an_opentype_font_is_asked_by_cid_for_a_cidfonttype0() {
        let mut head = vec![0; 54];
        head[..4].copy_from_slice(&[0, 1, 0, 0]);
        let data = sfnt(&[
            (b"CFF ", &cid_keyed()),
            (b"head", &head),
            (b"maxp", &[0, 0, 0x50, 0, 0, 2]),
        ]);
        let program = FontProgram::new(data.clone(), 0).unwrap();
        assert_eq!(program.kind(), ProgramKind::Sfnt);
        let glyphs = |subtype: &str| {
            let entries = format!(
                "/Subtype /Type0 /Encoding /Identity-H /DescendantFonts [<< /Type /Font \
                 /Subtype /{subtype} /FontDescriptor << /FontFile3 4 0 R >> >>]"
            );
            with_embedded(&data, &entries, |font| {
                [[0xA9_u8, 0x11], [0, 1]]
                    .map(|code| font.map_code(font.read_code(&code, 0)).to_u32())
            })
            .unwrap()
        };
        assert_eq!(glyphs("CIDFontType0"), [1, 0]);
        assert_eq!(glyphs("CIDFontType2"), [0xA911, 1]);
    }

    #[test]
    fn glyphs_out_of_order_are_laid_out_again() {
        // Glyph 0 is at 4, glyph 1 at 0.
        let data = two_glyphs([0, 2, 0, 0, 0, 4]);
        let repaired = repaired_loca(&data, 0).unwrap();
        let font = FontRef::from_index(repaired.as_ref().as_ref(), 0).unwrap();
        let glyf = font.table_data(Tag::new(b"glyf")).unwrap();
        assert_eq!(glyf.as_bytes(), b"BBBBAAAA");
    }
}
