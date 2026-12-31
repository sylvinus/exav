//! Pages whose fonts are not in the file, drawn with small fonts written for
//! these tests: `sans-jp.ttf` has U+3042, U+3002 and the latter's vertical
//! form, `sans-jp-rest.ttf` of the same family has U+4E9C, `serif-jp.ttf` has
//! U+3042 elsewhere.

use std::path::Path;
use std::sync::Arc;

use crate::hayro::font::hayro_cmap::CidFamily;

use super::{DirectoryFiles, FontSet};
use crate::draw::{DrawLimits, Drawn, Gap, Missing, View, draw};
use crate::formats::pdf::annots::tests::field;
use crate::formats::pdf::tests::page;
use crate::formats::pdf::{Character, Document, FaceId, Mask, Use, load};

const SANS: &[u8] = include_bytes!("../../../../../exav-render/tests/fixtures/fonts/sans-jp.ttf");
const REST: &[u8] =
    include_bytes!("../../../../../exav-render/tests/fixtures/fonts/sans-jp-rest.ttf");
const SERIF: &[u8] = include_bytes!("../../../../../exav-render/tests/fixtures/fonts/serif-jp.ttf");
const ARIMO: &[u8] = include_bytes!("../../../../../exav-viewer/assets/fonts/Arimo-wght.woff2");

const INDEX: &str = r#"{"fonts": [
 {"file": "sans", "family": "Noto Sans JP", "weight": 400, "aliases": ["NotoSansJP-Regular"]},
 {"file": "rest", "family": "Noto Sans JP", "weight": 400},
 {"file": "serif", "family": "Noto Serif JP", "weight": 400, "aliases": ["NotoSerifJP-Regular"]},
 {"file": "arimo", "family": "Arimo", "weight": [400, 700]}
]}"#;

/// The set of [`INDEX`], holding the files named.
fn set(files: &[&str]) -> Arc<FontSet> {
    let mut set = FontSet::new(1 << 24);
    set.add_index(INDEX.as_bytes()).unwrap();
    for &file in files {
        let bytes = match file {
            "sans" => SANS,
            "rest" => REST,
            "serif" => SERIF,
            _ => ARIMO,
        };
        assert!(set.add(file, bytes.to_vec()));
    }
    Arc::new(set)
}

fn all() -> Option<Arc<FontSet>> {
    Some(set(&["sans", "rest", "serif", "arimo"]))
}

fn drawn(data: &[u8], fonts: Option<Arc<FontSet>>) -> (Drawn, Vec<FaceId>) {
    let limits = DrawLimits::default();
    let pdf = load(data.to_vec(), None, &limits).unwrap();
    let document = Document::new(&pdf, limits.clone());
    if let Some(fonts) = fonts {
        document.set_font_source(Some(fonts));
    }
    let scene = document.scene(0, Use::Screen).unwrap();
    let out = draw(&scene, &View::page(scene.size, 1.0), &limits, &|| false).unwrap();
    (out, scene.wanted.clone())
}

/// `code` of a Japanese font `name` that is not in the file, at 80 points.
fn japanese(name: &str, encoding: &str, flags: u32, code: &str) -> Vec<u8> {
    let font = format!(
        "/Font << /F << /Type /Font /Subtype /Type0 /BaseFont /{name} /Encoding /{encoding} \
/DescendantFonts [<< /Type /Font /Subtype /CIDFontType0 /BaseFont /{name} \
/CIDSystemInfo << /Registry (Adobe) /Ordering (Japan1) /Supplement 6 >> \
/FontDescriptor << /Type /FontDescriptor /FontName /{name} /Flags {flags} >> >>] >> >>"
    );
    let at = if encoding.ends_with('V') {
        "50 90"
    } else {
        "10 20"
    };
    page(&format!("BT /F 80 Tf {at} Td <{code}> Tj ET"), &font, &[])
}

/// Whether the pixel is dark.
fn ink(out: &Drawn, x: usize, y: usize) -> bool {
    out.pixels[(y * usize::from(out.width) + x) * 4] < 128
}

fn ink_count(out: &Drawn) -> usize {
    out.pixels
        .as_chunks::<4>()
        .0
        .iter()
        .filter(|p| p[0] < 128)
        .count()
}

#[test]
fn a_japanese_page_has_its_glyphs_with_a_font_and_a_box_without() {
    let data = japanese("Unknown", "UniJIS-UCS2-H", 4, "3042");
    let (out, wanted) = drawn(&data, all());
    assert_eq!((out.gaps.as_slice(), wanted), (&[][..], vec![]));
    assert!(ink(&out, 30, 50) && !ink(&out, 14, 50));

    // The frame of the box, empty inside.
    let (out, _) = drawn(&data, None);
    assert_eq!(out.gaps, [Gap::Font]);
    assert!(ink(&out, 14, 50) && !ink(&out, 30, 50) && !ink(&out, 50, 50));
}

#[test]
fn faces_are_chosen_by_name_then_alias_then_collection() {
    // Where each face draws U+3042.
    let sans = |data: &[u8]| {
        let (out, _) = drawn(data, all());
        assert_eq!(out.gaps, []);
        (ink(&out, 30, 50), ink(&out, 70, 50))
    };
    let code = "3042";
    let h = "UniJIS-UCS2-H";
    assert_eq!(sans(&japanese("Unknown", h, 4, code)), (true, false));
    // The serif flag, a known name, the PostScript name.
    assert_eq!(sans(&japanese("Unknown", h, 6, code)), (false, true));
    assert_eq!(sans(&japanese("MS-Mincho", h, 4, code)), (false, true));
    assert_eq!(
        sans(&japanese("NotoSerifJP-Regular", h, 4, code)),
        (false, true)
    );
    assert_eq!(sans(&japanese("MS-Gothic", h, 6, code)), (true, false));

    // The second file of the family for what the first lacks.
    let (out, _) = drawn(&japanese("Unknown", h, 4, "4E9C"), all());
    assert_eq!(out.gaps, []);
    assert!(ink(&out, 50, 56));
    // Asked for when the set does not hold it.
    let (out, wanted) = drawn(&japanese("Unknown", h, 4, "4E9C"), Some(set(&["sans"])));
    assert_eq!(out.gaps, [Gap::Font]);
    assert_eq!(wanted, [FaceId("rest".into())]);
}

/// A file that could not be fetched, or is no font, is not asked for again:
/// the next font that may have the character is.
#[test]
fn a_file_that_cannot_be_had_gives_way_to_the_next() {
    let data = japanese("Unknown", "UniJIS-UCS2-H", 4, "3042");
    let fonts = set(&["serif"]);
    let (_, wanted) = drawn(&data, Some(fonts.clone()));
    assert_eq!(wanted, [FaceId("sans".into())]);
    assert!(!fonts.add("sans", Vec::new()));
    assert!(!fonts.add("rest", b"<html>".to_vec()));
    let (out, wanted) = drawn(&data, Some(fonts));
    assert_eq!((out.gaps.as_slice(), wanted), (&[][..], vec![]));
    assert!(ink(&out, 70, 50));
}

#[test]
fn a_weight_range_the_wrong_way_round_is_refused() {
    let mut set = FontSet::new(1 << 24);
    let index = br#"[{"file": "a", "family": "Arimo", "weight": [700, 400]}]"#;
    assert_eq!(set.add_index(index), Err("weight"));
}

#[test]
fn a_file_with_ranges_is_tried_for_the_characters_they_hold() {
    let index =
        br#"[{"file": "rest", "family": "Other", "weight": 400, "ranges": [[20124, 20124]]},
 {"file": "sans", "family": "Other", "weight": 400, "ranges": [[1, 2], [12354, 12354]]}]"#;
    let mut fonts = FontSet::new(1 << 24);
    fonts.add_index(index).unwrap();
    let fonts = Arc::new(fonts);
    let data = japanese("Unknown", "UniJIS-UCS2-H", 4, "3042");
    let (_, wanted) = drawn(&data, Some(fonts.clone()));
    assert_eq!(wanted, [FaceId("sans".into())]);
    assert!(fonts.add("sans", SANS.to_vec()));
    let (out, wanted) = drawn(&data, Some(fonts));
    assert_eq!((out.gaps.as_slice(), wanted), (&[][..], vec![]));
    assert!(ink(&out, 30, 50));

    let mut refused = FontSet::new(1 << 24);
    let index = br#"[{"file": "a", "family": "A", "weight": 400, "ranges": [[1]]}]"#;
    assert_eq!(refused.add_index(index), Err("ranges"));
}

#[test]
fn calibri_and_cambria_are_drawn_with_the_fonts_of_their_widths() {
    let index = br#"[{"file": "arimo", "family": "Arimo", "weight": 400},
 {"file": "exav", "family": "Exav Sans C", "weight": 400},
 {"file": "caladea", "family": "Caladea", "weight": 400},
 {"file": "math", "family": "STIX Two Math", "weight": 400}]"#;
    let mut fonts = FontSet::new(1 << 24);
    fonts.add_index(index).unwrap();
    let fonts = Arc::new(fonts);
    for (name, file) in [
        ("Calibri", "exav"),
        ("Calibri-Light", "exav"),
        ("Carlito-Bold", "exav"),
        ("Cambria,Bold", "caladea"),
        ("CambriaMath", "math"),
    ] {
        let data = japanese(name, "UniJIS-UCS2-H", 4, "0041");
        let (_, wanted) = drawn(&data, Some(fonts.clone()));
        assert_eq!(wanted.first(), Some(&FaceId(file.into())), "{name}");
    }
}

#[test]
fn vertical_text_has_the_vertical_form() {
    let (out, _) = drawn(&japanese("Unknown", "UniJIS-UCS2-V", 4, "3002"), all());
    assert_eq!(out.gaps, []);
    assert!(ink(&out, 66, 32) && !ink(&out, 26, 72));
}

#[test]
fn bold_is_thickened_from_the_regular() {
    let h = "UniJIS-UCS2-H";
    let (regular, _) = drawn(&japanese("MS-Gothic", h, 4, "3042"), all());
    let (bold, _) = drawn(&japanese("MS-Gothic,Bold", h, 4, "3042"), all());
    // A 24 by 56 point square, thickened by 80 / 60 points on each side.
    assert!(ink_count(&bold) > ink_count(&regular) + 150);
    assert!(ink(&bold, 30, 50));
}

#[test]
fn an_italic_is_slanted_from_the_upright() {
    let h = "UniJIS-UCS2-H";
    let (upright, _) = drawn(&japanese("Unknown", h, 4, "3042"), all());
    let (italic, _) = drawn(&japanese("Unknown", h, 4 | 64, "3042"), all());
    // The right edge of the square: further right at its top, not at its foot.
    let right = |out: &Drawn, y| (0..100).rev().find(|&x| ink(out, x, y)).unwrap();
    assert!(right(&italic, 30) >= right(&upright, 30) + 8);
    assert!(right(&italic, 75) <= right(&upright, 75) + 3);
}

#[test]
fn a_chinese_character_does_not_ask_for_the_latin_files() {
    let (out, wanted) = drawn(
        &japanese("Unknown", "UniJIS-UCS2-H", 4, "3042"),
        Some(set(&[])),
    );
    assert_eq!(out.gaps, [Gap::Font]);
    assert!(!wanted.is_empty() && !wanted.contains(&FaceId("arimo".into())));
    // A character no face has: all were asked, but Arimo.
    let (_, wanted) = drawn(
        &japanese("Unknown", "UniJIS-UCS2-H", 4, "4E00"),
        Some(set(&["sans", "rest", "serif"])),
    );
    assert_eq!(wanted, []);
}

#[test]
fn a_form_value_is_written_with_the_fonts_given() {
    // "M", U+3042 and "M", in a field whose font is Helvetica.
    let value = "/FT /Tx /V <FEFF004D3042004D> /DA (0 g /Helv 20 Tf)";
    let data = field(value, "0 20 120 80", false);
    let (out, wanted) = drawn(&data, all());
    assert_eq!((out.gaps.as_slice(), wanted), (&[][..], vec![]));
    // The second M comes after the whole width of the square's glyph, 20.
    let (two, _) = drawn(
        &field(&value.replace("3042", ""), "0 20 120 80", false),
        all(),
    );
    let right = |out: &Drawn| {
        let width = usize::from(out.width);
        (0..width).rev().find(|&x| (0..100).any(|y| ink(out, x, y)))
    };
    assert_eq!(right(&two).unwrap() + 20, right(&out).unwrap());
    // The narrow U+0142, which Helvetica's codes lack, takes a narrow place.
    let (narrow, _) = drawn(
        &field(&value.replace("3042", "0142"), "0 20 120 80", false),
        all(),
    );
    assert!((3..=6).contains(&(right(&narrow).unwrap() - right(&two).unwrap())));

    let (_, wanted) = drawn(&data, Some(set(&[])));
    assert!(wanted.contains(&FaceId("sans".into())));
    assert_eq!(drawn(&data, None).0.gaps, [Gap::Font]);
}

/// A picture of U+3042 as a whole cell half an em wide and high, on the
/// baseline, for a font of `serif`.
fn cell(serif: bool) -> (Character, Mask) {
    let character = Character {
        ch: '\u{3042}',
        serif,
        fixed: false,
        bold: false,
        italic: false,
        collection: Some(CidFamily::AdobeJapan1),
    };
    let mask = Mask {
        alpha: vec![255; 32 * 32].into(),
        width: 32,
        height: 32,
        left: 0,
        top: 32,
        em: 64,
        advance: 500.0,
    };
    (character, mask)
}

/// `data` with `from` replaced once. The offsets of its table are then wrong,
/// which the reader repairs.
fn edited(data: &[u8], from: &str, to: &str) -> Vec<u8> {
    let at = data
        .windows(from.len())
        .position(|w| w == from.as_bytes())
        .unwrap();
    let mut out = data[..at].to_vec();
    out.extend(to.as_bytes());
    out.extend(&data[at + from.len()..]);
    out
}

fn missing(data: &[u8], fonts: Arc<FontSet>) -> Vec<Missing> {
    let limits = DrawLimits::default();
    let pdf = load(data.to_vec(), None, &limits).unwrap();
    let document = Document::new(&pdf, limits.clone());
    document.set_font_source(Some(fonts));
    document.scene(0, Use::Screen).unwrap().missing.clone()
}

#[test]
fn a_picture_given_for_a_character_is_drawn_where_the_box_was() {
    // The character twice: listed once. A width in /W, which a stand-in is
    // fitted to.
    let data = edited(
        &japanese("Unknown", "UniJIS-UCS2-H", 4, "30423042"),
        "/FontDescriptor <<",
        "/W [0 9000 1000] /FontDescriptor <<",
    );
    let fonts = set(&[]);
    for file in ["sans", "rest", "serif"] {
        fonts.add(file, Vec::new());
    }
    let (character, mask) = cell(false);
    // 80 points, over what one picture is made at.
    let listed = Missing {
        character: character.clone(),
        em: 512,
    };
    assert_eq!(missing(&data, fonts.clone()), std::slice::from_ref(&listed));
    let (out, _) = drawn(&data, Some(fonts.clone()));
    assert_eq!(out.gaps, [Gap::Font]);
    assert!(!ink(&out, 80, 60));

    assert!(fonts.add_mask(character, mask));
    let (out, _) = drawn(&data, Some(fonts.clone()));
    assert_eq!(out.gaps, []);
    // Stretched from half an em to the whole the file gives, 80 pixels.
    assert!(ink(&out, 12, 60) && ink(&out, 87, 60));
    assert!(!ink(&out, 7, 60));
    assert!(!ink(&out, 50, 36) && !ink(&out, 50, 84));
    // Coarser than asked: still listed.
    assert_eq!(missing(&data, fonts), [listed]);
}

#[test]
fn a_picture_is_drawn_when_stroked_and_shapes_a_clip() {
    let fonts = set(&[]);
    for file in ["sans", "rest", "serif"] {
        fonts.add(file, Vec::new());
    }
    let (character, mask) = cell(false);
    assert!(fonts.add_mask(character, mask));
    let text = |mode: u32, then: &str| {
        let data = edited(
            &japanese("Unknown", "UniJIS-UCS2-H", 4, "3042"),
            "BT /F 80 Tf 10 20 Td <3042> Tj ET",
            &format!("BT {mode} Tr /F 80 Tf 10 20 Td <3042> Tj ET {then}"),
        );
        drawn(&data, Some(fonts.clone())).0
    };
    for mode in [1, 2] {
        let out = text(mode, "");
        assert!(ink(&out, 30, 60) && !ink(&out, 30, 30), "{mode}");
    }
    // Clipped to the cell, the rest of the square is not filled.
    let out = text(7, "0 0 100 100 re f");
    assert!(ink(&out, 30, 60) && !ink(&out, 30, 30) && !ink(&out, 5, 60));
}

#[test]
fn a_form_value_takes_the_width_of_a_picture() {
    let value = "/FT /Tx /V <FEFF004D3042004D> /DA (0 g /Helv 20 Tf)";
    let data = field(value, "0 20 120 80", false);
    let fonts = set(&[]);
    for file in ["sans", "rest", "serif"] {
        fonts.add(file, Vec::new());
    }
    let (mut character, mask) = cell(false);
    character.collection = None;
    assert!(fonts.add_mask(character, mask));
    let right = |data: &[u8]| {
        let (out, _) = drawn(data, Some(fonts.clone()));
        let width = usize::from(out.width);
        (0..width)
            .rev()
            .find(|&x| (0..100).any(|y| ink(&out, x, y)))
            .unwrap()
    };
    let two = field(&value.replace("3042", ""), "0 20 120 80", false);
    // The picture's advance, half an em of 20.
    assert_eq!(right(&two) + 10, right(&data));
}

#[test]
fn a_form_value_in_hebrew_is_read_from_the_right() {
    let shown = |value: &str| {
        let entries = format!("/FT /Tx /V <FEFF{value}> /DA (0 g /Helv 20 Tf)");
        let (out, _) = drawn(&field(&entries, "0 20 120 80", false), all());
        assert_eq!(out.gaps, []);
        out
    };
    // The wide final mem alone, then after the narrow yod: at the same place.
    let mem = shown("05DD");
    let two = shown("05D905DD");
    let width = usize::from(mem.width);
    let column = |out: &Drawn, x| (0..100).map(|y| ink(out, x, y)).collect::<Vec<_>>();
    let end = (0..width)
        .rev()
        .find(|&x| column(&mem, x).contains(&true))
        .unwrap();
    assert!((0..=end).all(|x| column(&mem, x) == column(&two, x)));
    assert!((end + 1..width).any(|x| column(&two, x).contains(&true)));
}

#[test]
fn letters_that_would_need_a_shaper_are_a_gap_in_a_form_value() {
    // A Devanagari letter, for which a picture is given.
    let value = "/FT /Tx /V <FEFF0915> /DA (0 g /Helv 20 Tf)";
    let fonts = set(&["arimo"]);
    let (mut character, mask) = cell(false);
    character.collection = None;
    character.ch = '\u{915}';
    assert!(fonts.add_mask(character, mask));
    let (out, _) = drawn(&field(value, "0 20 120 80", false), Some(fonts));
    assert_eq!(out.gaps, [Gap::Font]);
    assert!(ink_count(&out) > 20);
}

#[test]
fn a_picture_that_is_not_one_or_has_no_room_is_refused() {
    let fonts = FontSet::new(2000);
    let (character, mask) = cell(false);
    // 1,024 bytes and its entry: there is no room for two.
    assert!(fonts.add_mask(character.clone(), mask));
    // In place of the first, it takes its room.
    assert!(fonts.add_mask(character, cell(false).1));
    let (other, mask) = cell(true);
    assert!(!fonts.add_mask(other.clone(), mask));
    let short = Mask {
        width: 8,
        ..cell(false).1
    };
    assert!(!FontSet::new(1 << 20).add_mask(other, short));
}

#[test]
fn a_letter_the_built_in_font_lacks_comes_from_arimo_at_its_weight() {
    let simple = |base: &str, glyph: &str| {
        page(
            "BT /F 80 Tf 10 20 Td (A) Tj ET",
            &format!(
                "/Font << /F << /Type /Font /Subtype /Type1 /BaseFont /{base} \
/FirstChar 65 /Widths [700] /Encoding << /Differences [65 /{glyph}] >> >> >>"
            ),
            &[],
        )
    };
    // U+0414, which Helvetica has no glyph for.
    let (without, _) = drawn(&simple("Helvetica", "afii10021"), None);
    assert_eq!(without.gaps, [Gap::Font]);
    let (regular, _) = drawn(&simple("Helvetica", "afii10021"), all());
    let (bold, _) = drawn(&simple("Helvetica-Bold", "afii10021"), all());
    assert_eq!(regular.gaps, []);
    assert!(ink_count(&bold) * 10 > ink_count(&regular) * 13);

    // A letter Helvetica has is Helvetica's still.
    let (plain, _) = drawn(&simple("Helvetica", "B"), None);
    let (given, _) = drawn(&simple("Helvetica", "B"), all());
    assert_eq!(plain.pixels, given.pixels);
}

#[test]
fn a_directory_is_read_by_the_names_in_its_files() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../exav-render/tests/fixtures/fonts");
    let mut set = FontSet::new(1 << 24);
    let mut files = DirectoryFiles::default();
    assert_eq!(set.add_directory(&dir, &mut files).unwrap(), 3);
    set.read_with(files.reader(1 << 24));
    let (out, _) = drawn(
        &japanese("MS-Mincho", "UniJIS-UCS2-H", 4, "3042"),
        Some(Arc::new(set)),
    );
    assert_eq!(out.gaps, []);
    assert!(ink(&out, 70, 50));
}
