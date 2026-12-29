use kurbo::Point;

use super::{FindOptions, PageText};
use crate::draw::DrawLimits;
use crate::formats::pdf::annots::tests::{field, file};
use crate::formats::pdf::{Document, load};

fn text_of(data: Vec<u8>) -> PageText {
    let limits = DrawLimits::default();
    let pdf = load(data, None, &limits).unwrap();
    Document::new(&pdf, limits).text(0).unwrap()
}

fn page(content: &str) -> PageText {
    text_of(file("", content, &[], &[]))
}

fn count(text: &PageText, query: &str, options: FindOptions) -> usize {
    text.find(query, options).len()
}

const EXACT: FindOptions = FindOptions {
    ignore_case: false,
    ignore_accents: false,
    whole_word: false,
};

#[test]
fn glyphs_join_into_words_and_lines() {
    // Two show operators that touch, one far enough for a space, one a column
    // away, then a second line. `b` is drawn twice, as false bold is.
    let text = page(
        "BT /F 10 Tf 10 50 Td (a) Tj ET BT /F 10 Tf 15.56 50 Td (b) Tj ET \
BT /F 10 Tf 15.8 50 Td (b) Tj ET BT /F 10 Tf 24 50 Td (c) Tj ET \
BT /F 10 Tf 70 50 Td (d) Tj ET BT /F 10 Tf 10 30 Td (e) Tj ET",
    );
    assert_eq!(text.plain(), "ab c d\ne\n");
    assert_eq!(text.runs[0].text, "ab c");
    assert_eq!(text.runs[0].xs.len(), 4);
    assert!(!text.runs[0].eol && text.runs[1].space && text.runs[1].eol);
}

#[test]
fn a_predefined_cmap_tells_the_characters() {
    let text = |font: &str, encoding: &str, ordering: &str, codes: &str| {
        let data = file(
            "",
            &format!("BT /F 10 Tf 10 50 Td <{codes}> Tj ET"),
            &[],
            &[
                format!(
                    "<< /Type /Font /Subtype /Type0 /BaseFont /{font} /Encoding /{encoding} \
/DescendantFonts [6 0 R] >>"
                ),
                format!(
                    "<< /Type /Font /Subtype /CIDFontType0 /BaseFont /{font} /CIDSystemInfo \
<< /Registry (Adobe) /Ordering ({ordering}) /Supplement 2 >> >>"
                ),
            ],
        );
        // The page's font is that one: same length, so that the table stays
        // right.
        let helvetica = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>";
        let data = String::from_utf8(data).unwrap();
        let data = data.replacen(helvetica, &format!("{:1$}", "5 0 R", helvetica.len()), 1);
        text_of(data.into_bytes()).plain()
    };
    assert_eq!(
        text("None", "UniJIS-UCS2-H", "Japan1", "65E5672C"),
        "\u{65E5}\u{672C}\n"
    );
    // A code the collection has no glyph for is as long as the others.
    assert_eq!(
        text("None", "UniGB-UCS2-H", "GB1", "00A900320030"),
        "\u{A9}20\n"
    );
    // The glyph numbers of a font the file does not hold.
    assert_eq!(
        text("Calibri", "Identity-H", "Identity", "000403EC03ED"),
        "A01\n"
    );
}

#[test]
fn runs_of_one_line_are_read_from_its_start() {
    let text = page("BT /F 10 Tf 60 50 Td (two) Tj ET BT /F 10 Tf 10 50 Td (one) Tj ET");
    assert_eq!(text.plain(), "one two\n");
}

#[test]
fn case_accents_and_whole_words() {
    // `Été`, in WinAnsi.
    let text = text_of(file(
        "",
        "BT /F 10 Tf 10 50 Td (Hello hellos) Tj ET",
        &[],
        &[],
    ));
    let fold = |ignore_case, whole_word| FindOptions {
        ignore_case,
        ignore_accents: false,
        whole_word,
    };
    assert_eq!(count(&text, "hello", EXACT), 1);
    assert_eq!(count(&text, "hello", fold(true, false)), 2);
    assert_eq!(count(&text, "HELLO", fold(true, true)), 1);
    let accented = text_of(field(
        "/FT /Tx /V (\\311t\\351 \\351) /DA (0 g /Helv 10 Tf)",
        "0 40 100 60",
        false,
    ));
    let accents = FindOptions {
        ignore_case: true,
        ignore_accents: true,
        whole_word: false,
    };
    assert_eq!(count(&accented, "ete", accents), 1);
    assert_eq!(count(&accented, "ete", fold(true, false)), 0);
    // A plain letter is not an accented one.
    assert_eq!(count(&accented, "e", fold(true, false)), 0);
    assert_eq!(count(&accented, "\u{e9}", fold(true, false)), 3);
}

#[test]
fn a_search_crosses_line_ends_and_hyphens() {
    let text = page(
        "BT /F 10 Tf 10 80 Td (the end of) Tj ET BT /F 10 Tf 10 68 Td (the infor-) Tj ET \
BT /F 10 Tf 10 56 Td (mation, well-) Tj ET BT /F 10 Tf 10 44 Td (known) Tj ET",
    );
    assert_eq!(count(&text, "of the", EXACT), 1);
    assert_eq!(count(&text, "information", EXACT), 1);
    assert_eq!(count(&text, "well-known", EXACT), 1);
    assert_eq!(count(&text, "wellknown", EXACT), 1);
    // A match that does not cross the hyphen is found once.
    assert_eq!(count(&text, "infor", EXACT), 1);
    let found = text.find("information", EXACT);
    assert_eq!(found[0].spans.len(), 2);
    assert_eq!(found[0].quads.len(), 2);
}

#[test]
fn boxes_follow_advances_and_rotation() {
    // Helvetica's `i` is 222 units wide and its `M` 833.
    let text = page("BT /F 10 Tf 10 50 Td (iM) Tj ET");
    let quad = text.find("M", EXACT)[0].quads[0];
    assert!((quad[0].x - 12.22).abs() < 0.01, "{quad:?}");
    assert!((quad[1].x - 20.55).abs() < 0.01, "{quad:?}");
    // The page's y goes down: the baseline is at 50, the top 8 above it.
    assert!((quad[0].y - 42.0).abs() < 0.01 && (quad[2].y - 52.0).abs() < 0.01);
    // A quarter turn: the advance goes up the page.
    let turned = page("BT /F 10 Tf 0 1 -1 0 50 10 Tm (iM) Tj ET");
    let quad = turned.find("M", EXACT)[0].quads[0];
    let close = |a: Point, b: (f64, f64)| a.distance(b.into()) < 0.01;
    assert!(close(quad[0], (42.0, 87.78)), "{quad:?}");
    assert!(close(quad[1], (42.0, 79.45)), "{quad:?}");
}

#[test]
fn vertical_text_is_a_run_going_down() {
    let font = "<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-V \
/DescendantFonts [6 0 R] /ToUnicode 7 0 R >>";
    let cid = "<< /Type /Font /Subtype /CIDFontType0 /BaseFont /X \
/CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> >>";
    let map = "1 begincodespacerange <0000> <ffff> endcodespacerange \
2 beginbfchar <0001> <0041> <0002> <0042> endbfchar";
    let map = format!("<< /Length {} >>\nstream\n{map}\nendstream", map.len());
    let data = file(
        "",
        "BT /V 10 Tf 50 90 Td <00010002> Tj ET",
        &[],
        &[font.to_string(), cid.to_string(), map],
    );
    let data = String::from_utf8(data)
        .unwrap()
        .replace("/Font << /F <<", "/Font << /V 5 0 R /F <<");
    let text = text_of(data.into_bytes());
    assert_eq!(text.runs.len(), 1);
    let run = &text.runs[0];
    assert!(run.vertical);
    assert_eq!(run.text, "AB");
    let quad = text.find("B", EXACT)[0].quads[0];
    // The second character is below the first, an em down.
    let top = quad.iter().map(|p| p.y).fold(f64::INFINITY, f64::min);
    let bottom = quad.iter().map(|p| p.y).fold(0.0, f64::max);
    assert!((bottom - top - 10.0).abs() < 0.01 && top > 15.0, "{quad:?}");
}

#[test]
fn glyphs_with_no_characters_are_counted() {
    // A Type 3 glyph whose name says nothing, at a code that is no character.
    let font = "<< /Type /Font /Subtype /Type3 /FontBBox [0 0 1 1] /FontMatrix [1 0 0 1 0 0] \
/CharProcs << /g1 6 0 R >> /Encoding << /Differences [1 /g1] >> /FirstChar 1 /LastChar 1 \
/Widths [1] >>";
    let proc = "<< /Length 27 >>\nstream\n1 0 d0 0 0 0.5 0.5 re f\nendstream";
    let data = file(
        "",
        "BT /T 10 Tf 10 50 Td <0101> Tj ET",
        &[],
        &[font.to_string(), proc.to_string()],
    );
    let data = String::from_utf8(data)
        .unwrap()
        .replace("/Font << /F <<", "/Font << /T 5 0 R /F <<");
    let text = text_of(data.into_bytes());
    assert_eq!((text.runs.len(), text.unmapped), (0, 2));
}

#[test]
fn right_to_left_text_is_in_reading_order() {
    // Glyphs placed left to right: alef, bet, space, 1, 2.
    let font = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /ToUnicode 6 0 R >>";
    let map = "1 begincodespacerange <00> <ff> endcodespacerange \
2 beginbfchar <41> <05D0> <42> <05D1> endbfchar";
    let map = format!("<< /Length {} >>\nstream\n{map}\nendstream", map.len());
    let data = file(
        "",
        "BT /H 10 Tf 10 50 Td (12 BA) Tj ET",
        &[],
        &[font.to_string(), map],
    );
    let data = String::from_utf8(data)
        .unwrap()
        .replace("/Font << /F <<", "/Font << /H 5 0 R /F <<");
    let text = text_of(data.into_bytes());
    assert!(text.runs[0].rtl);
    assert_eq!(text.runs[0].text, "\u{5d0}\u{5d1} 12");
    // The first letter read is the right one drawn.
    let quad = text.find("\u{5d0}", EXACT)[0].quads[0];
    assert!(quad[0].x > 25.0, "{quad:?}");
}

#[test]
fn layers_marked_content_and_annotations() {
    let catalog = "/OCProperties << /OCGs [5 0 R] /D << /OFF [5 0 R] >> >>";
    let content = "/P << /MCID 3 >> BDC BT /F 10 Tf 10 80 Td (seen) Tj ET EMC \
/OC /L BDC BT /F 10 Tf 10 60 Td (unseen) Tj ET EMC BT /F 10 Tf 3 Tr 10 40 Td (scan) Tj ET";
    let data = file(
        catalog,
        content,
        &[],
        &["<< /Type /OCG /Name (x) >>".to_string()],
    );
    let data = String::from_utf8(data).unwrap().replace(
        "/Resources << ",
        "/Resources << /Properties << /L 5 0 R >> ",
    );
    let text = text_of(data.into_bytes());
    assert_eq!(text.runs[0].mcid, Some(3));
    assert!(text.runs[1].hidden && text.runs[1].layer.within.len() == 1);
    assert_eq!(count(&text, "unseen", EXACT), 0);
    // Invisible text is read.
    assert_eq!(count(&text, "scan", EXACT), 1);
    let value = text_of(field("/FT /Tx /V (typed)", "0 40 100 60", false));
    assert_eq!(count(&value, "typed", EXACT), 1);
}

#[test]
fn text_is_held_to_the_scene_limit() {
    let limits = DrawLimits {
        max_scene_bytes: Some(2_000),
        ..DrawLimits::default()
    };
    let data = file(
        "",
        &"BT /F 4 Tf 1 1 Td (abcdefgh) Tj ET ".repeat(50),
        &[],
        &[],
    );
    let many: String = (0..50)
        .map(|i| format!("BT /F 4 Tf 1 {} Td (abcdefgh) Tj ET ", 2 * i))
        .collect();
    let pdf = load(file("", &many, &[], &[]), None, &limits).unwrap();
    let text = Document::new(&pdf, limits).text(0).unwrap();
    assert_eq!(text.gaps, [crate::draw::Gap::SceneSize]);
    assert!(text.runs.len() < 50);
    // The same text drawn fifty times at one place is read once.
    assert_eq!(text_of(data).plain(), "abcdefgh\n");
}
