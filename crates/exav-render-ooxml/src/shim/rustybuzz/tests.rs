//! Expected glyphs on the bundled fonts are what rustybuzz 0.20.1 gives.

use super::ttf_parser::{LineMetrics, Tag};
use super::{Direction, Face, Feature, UnicodeBuffer, shape};

const TINOS: &[u8] = include_bytes!("../../../../exav-render/fonts/pdf/Tinos-Regular.woff2");
const ARIMO: &[u8] = include_bytes!("../../../../exav-render/fonts/pdf/Arimo-wght.woff2");

fn sfnt(woff2: &[u8]) -> Vec<u8> {
    exav_unpack::woff2::decode(woff2, 1 << 24).unwrap()
}

/// `(glyph, cluster, x advance, x offset, y offset)`.
type Glyph = (u32, u32, i32, i32, i32);

fn glyphs(face: &Face<'_>, features: &[Feature], buffer: UnicodeBuffer) -> Vec<Glyph> {
    let out = shape(face, features, buffer);
    out.glyph_infos()
        .iter()
        .zip(out.glyph_positions())
        .map(|(i, p)| (i.glyph_id, i.cluster, p.x_advance, p.x_offset, p.y_offset))
        .collect()
}

fn text(text: &str) -> UnicodeBuffer {
    let mut buffer = UnicodeBuffer::new();
    buffer.push_str(text);
    buffer
}

#[test]
fn face_metrics_in_font_units() {
    let face = Face::from_slice(&sfnt(TINOS), 0).unwrap();
    assert_eq!(face.units_per_em(), 2048);
    assert_eq!((face.ascender(), face.descender()), (1825, -443));
    let line = |position, thickness| {
        Some(LineMetrics {
            position,
            thickness,
        })
    };
    assert_eq!(face.underline_metrics(), line(-223, 100));
    assert_eq!(face.strikeout_metrics(), line(420, 100));
}

#[test]
fn kerning_is_applied_unless_turned_off() {
    let face = Face::from_slice(&sfnt(TINOS), 0).unwrap();
    let advances = |features: &[Feature]| {
        glyphs(&face, features, text("AVATo"))
            .iter()
            .map(|g| g.2)
            .collect::<Vec<_>>()
    };
    assert_eq!(advances(&[]), [1215, 1215, 1252, 1108, 1024]);
    let off = Feature::new(Tag::from_bytes(b"kern"), 0, ..);
    assert_eq!(advances(&[off]), [1479, 1479, 1479, 1251, 1024]);
}

#[test]
fn marks_are_placed_on_their_base() {
    let face = Face::from_slice(&sfnt(ARIMO), 0).unwrap();
    assert_eq!(
        glyphs(&face, &[], text("q\u{323}\u{307}")),
        [
            (84, 0, 1139, 0, 0),
            (732, 0, 0, 41, -410),
            (1323, 0, 0, -639, -30)
        ]
    );
}

#[test]
fn right_to_left_comes_in_visual_order() {
    let face = Face::from_slice(&sfnt(TINOS), 0).unwrap();
    // Hebrew with points, guessed from the script.
    assert_eq!(
        glyphs(&face, &[], text("שָׁלוֹם")),
        [
            (2495, 12, 1278, 0, 0),
            (2556, 8, 524, 0, 0),
            (2494, 6, 958, 0, 0),
            (2466, 0, 0, 0, 0),
            (2528, 0, 1450, 0, 0)
        ]
    );
    let mut forced = text("ab(1)");
    forced.set_direction(Direction::RightToLeft);
    assert_eq!(
        glyphs(&face, &[], forced),
        [
            (11, 4, 682, 0, 0),
            (20, 3, 1024, 0, 0),
            (12, 2, 682, 0, 0),
            (69, 1, 1024, 0, 0),
            (68, 0, 909, 0, 0)
        ]
    );
}

#[test]
fn added_characters_keep_the_cluster_given() {
    let face = Face::from_slice(&sfnt(TINOS), 0).unwrap();
    let mut buffer = UnicodeBuffer::new();
    buffer.add('A', 5);
    buffer.add('V', 9);
    let clusters: Vec<u32> = glyphs(&face, &[], buffer).iter().map(|g| g.1).collect();
    assert_eq!(clusters, [5, 9]);
}

#[test]
fn bytes_that_are_no_usable_font_give_no_face() {
    let font = sfnt(TINOS);
    for data in [&b""[..], b"not a font", &font[..200]] {
        assert!(Face::from_slice(data, 0).is_none());
    }
    assert!(Face::from_slice(&font, 1).is_none());
    // rustybuzz refuses an em outside 16..=16384, and a font without glyphs.
    let good = Font::new(*b"latn", *b"liga", 'a', 'b');
    assert!(Face::from_slice(&good.bytes(), 0).is_some());
    let small_em = Font {
        units_per_em: 8,
        ..good
    };
    assert!(Face::from_slice(&small_em.bytes(), 0).is_none());
    let no_glyph = Font { glyphs: 0, ..good };
    assert!(Face::from_slice(&no_glyph.bytes(), 0).is_none());
}

#[test]
fn hangul_is_shaped_without_contextual_alternates() {
    let data = Font::new(*b"DFLT", *b"calt", ' ', '가').bytes();
    let face = Face::from_slice(&data, 0).unwrap();
    let ids =
        |run: &str| -> Vec<u32> { glyphs(&face, &[], text(run)).iter().map(|g| g.0).collect() };
    // The made-up font replaces the space under `calt`.
    assert_eq!(ids("a "), [0, SUBSTITUTE]);
    assert_eq!(ids("가 "), [2, 1]);
}

#[test]
fn context_selects_arabic_joining_forms() {
    // `fina` turns beh into the substitute.
    let data = Font::new(*b"arab", *b"fina", '\u{628}', ' ').bytes();
    let face = Face::from_slice(&data, 0).unwrap();
    let ids = |before: &str, after: &str| {
        let mut buffer = text("\u{628}");
        buffer.set_pre_context(before);
        buffer.set_post_context(after);
        glyphs(&face, &[], buffer)[0].0
    };
    assert_eq!(ids("", ""), 1);
    assert_eq!(ids("\u{628}", ""), SUBSTITUTE);
    assert_eq!(ids("\u{628}", "\u{628}"), 1);
}

#[test]
fn a_bengali_vowel_sign_is_word_initial_whatever_precedes_the_text() {
    // `init` turns the sign e into the substitute.
    let data = Font::new(*b"bng2", *b"init", '\u{9c7}', '\u{995}').bytes();
    let face = Face::from_slice(&data, 0).unwrap();
    let mut buffer = text("\u{995}\u{9c7}");
    buffer.set_pre_context("\u{995}");
    assert_eq!(glyphs(&face, &[], buffer)[0].0, SUBSTITUTE);
}

/// The glyph the made-up font's one feature puts in place of glyph 1.
const SUBSTITUTE: u32 = 3;

/// The smallest font with a feature: four glyphs, two characters on glyphs 1
/// and 2, and one substitution of glyph 1 under `script` and `feature`.
#[derive(Clone, Copy)]
struct Font {
    script: [u8; 4],
    feature: [u8; 4],
    chars: [char; 2],
    units_per_em: u16,
    glyphs: u16,
}

impl Font {
    fn new(script: [u8; 4], feature: [u8; 4], first: char, second: char) -> Self {
        Self {
            script,
            feature,
            chars: [first, second],
            units_per_em: 1000,
            glyphs: 4,
        }
    }

    fn bytes(&self) -> Vec<u8> {
        fn words(out: &mut Vec<u8>, values: &[u16]) {
            values
                .iter()
                .for_each(|v| out.extend_from_slice(&v.to_be_bytes()));
        }
        let mut head = vec![0; 54];
        head[18..20].copy_from_slice(&self.units_per_em.to_be_bytes());
        let mut hhea = vec![0; 36];
        hhea[1] = 1;
        hhea[34..36].copy_from_slice(&self.glyphs.to_be_bytes());
        let mut maxp = Vec::new();
        words(&mut maxp, &[0, 0x5000, self.glyphs]);
        let mut hmtx = Vec::new();
        for _ in 0..self.glyphs {
            words(&mut hmtx, &[500, 0]);
        }
        // cmap format 12, one group per character, in code point order.
        let mut map = [(self.chars[0] as u32, 1u32), (self.chars[1] as u32, 2u32)];
        map.sort_unstable();
        let mut cmap = Vec::new();
        words(&mut cmap, &[0, 1, 3, 10, 0, 12, 12, 0, 0, 40, 0, 0, 0, 2]);
        for (code, glyph) in map {
            for value in [code, code, glyph] {
                cmap.extend_from_slice(&value.to_be_bytes());
            }
        }
        let mut gsub = Vec::new();
        words(&mut gsub, &[1, 0, 10, 30, 44]);
        // script list, script, default language system
        words(&mut gsub, &[1]);
        gsub.extend_from_slice(&self.script);
        words(&mut gsub, &[8, 4, 0, 0, 0xFFFF, 1, 0]);
        // feature list and feature
        words(&mut gsub, &[1]);
        gsub.extend_from_slice(&self.feature);
        words(&mut gsub, &[8, 0, 1, 0]);
        // lookup list, lookup, single substitution, coverage
        words(&mut gsub, &[1, 4, 1, 0, 1, 8]);
        words(&mut gsub, &[2, 8, 1, SUBSTITUTE as u16, 1, 1, 1]);

        let tables: [(&[u8; 4], Vec<u8>); 6] = [
            (b"GSUB", gsub),
            (b"cmap", cmap),
            (b"head", head),
            (b"hhea", hhea),
            (b"hmtx", hmtx),
            (b"maxp", maxp),
        ];
        let mut font = Vec::new();
        words(&mut font, &[1, 0, tables.len() as u16, 0, 0, 0]);
        let mut offset = font.len() + 16 * tables.len();
        for (tag, data) in &tables {
            font.extend_from_slice(*tag);
            for value in [0, offset as u32, data.len() as u32] {
                font.extend_from_slice(&value.to_be_bytes());
            }
            offset += data.len().next_multiple_of(4);
        }
        for (_, data) in &tables {
            font.extend_from_slice(data);
            font.resize(font.len().next_multiple_of(4), 0);
        }
        font
    }
}
