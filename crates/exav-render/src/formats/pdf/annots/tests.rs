//! A page of 100 by 100 points at one pixel a point: the point `(x, y)` of the
//! file is the pixel `(x, 100 - y)`.

use super::Use;
use crate::draw::{DrawLimits, Drawn, Gap, View, draw};
use crate::formats::pdf::{Document, load};

/// A page with `content` and the annotations `annots`, which are objects
/// numbered from 5 along with whatever else they name. `catalog` goes into the
/// catalog.
pub(crate) fn file(catalog: &str, content: &str, annots: &[usize], objects: &[String]) -> Vec<u8> {
    let annots: String = annots.iter().map(|n| format!("{n} 0 R ")).collect();
    let mut all = vec![
        format!("<< /Type /Catalog /Pages 2 0 R {catalog} >>"),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
        format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 4 0 R \
/Resources << /Font << /F << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> \
/Annots [{annots}] >>"
        ),
        format!(
            "<< /Length {} >>\nstream\n{content}\nendstream",
            content.len()
        ),
    ];
    all.extend_from_slice(objects);
    let mut out = b"%PDF-1.7\n".to_vec();
    let mut table = format!("xref\n0 {}\n0000000000 65535 f \n", all.len() + 1);
    for (i, object) in all.iter().enumerate() {
        table.push_str(&format!("{:010} 00000 n \n", out.len()));
        out.extend_from_slice(format!("{} 0 obj\n{object}\nendobj\n", i + 1).as_bytes());
    }
    let start = out.len();
    out.extend_from_slice(table.as_bytes());
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n",
            all.len() + 1
        )
        .as_bytes(),
    );
    out
}

fn one(annot: &str) -> Vec<u8> {
    file("", "", &[5], &[annot.to_string()])
}

fn render(data: Vec<u8>, use_: Use, limits: &DrawLimits) -> Drawn {
    let pdf = load(data, None, limits).unwrap();
    let document = Document::new(&pdf, limits.clone());
    let scene = document.scene(0, use_).unwrap();
    draw(&scene, &View::page(scene.size, 1.0), limits, &|| false).unwrap()
}

fn drawn(data: Vec<u8>) -> Drawn {
    let out = render(data, Use::Screen, &DrawLimits::default());
    assert_eq!(out.gaps, []);
    out
}

fn at(out: &Drawn, x: usize, y: usize) -> [u8; 3] {
    let i = ((100 - y) * usize::from(out.width) + x) * 4;
    [out.pixels[i], out.pixels[i + 1], out.pixels[i + 2]]
}

/// The pixel at the point `(x, y)` of the file.
#[track_caller]
fn near(out: &Drawn, x: usize, y: usize, want: [u8; 3]) {
    let got = at(out, x, y);
    assert!(
        got.iter().zip(want).all(|(&g, w)| g.abs_diff(w) <= 40),
        "({x}, {y}) is {got:?}, not {want:?}"
    );
}

/// How many pixels of the box of the file are not white.
fn marked(out: &Drawn, x: std::ops::Range<usize>, y: std::ops::Range<usize>) -> usize {
    x.flat_map(|x| y.clone().map(move |y| (x, y)))
        .filter(|&(x, y)| at(out, x, y).iter().any(|&c| c < 160))
        .count()
}

/// `/F 1` is `Invisible`: it hides a type the standard does not name, and no
/// other.
#[test]
fn an_invisible_annotation_of_an_unknown_type_is_not_shown() {
    let black = |subtype: &str, flags: u32| {
        let data = file(
            "",
            "",
            &[5],
            &[
                format!(
                    "<< /Type /Annot /Subtype /{subtype} /F {flags} /Rect [20 20 80 80] \
/AP << /N 6 0 R >> >>"
                ),
                "<< /Type /XObject /Subtype /Form /BBox [0 0 60 60] /Length 15 >>\n\
stream\n0 0 60 60 re f\n\nendstream"
                    .to_string(),
            ],
        );
        at(&drawn(data), 50, 50) == BLACK
    };
    assert!(!black("Unknown", 1));
    assert!(black("Unknown", 0));
    assert!(black("Square", 1));
}

/// The page is a group of its own, which an annotation is painted over: on
/// bare paper the difference of red and white is cyan for the one, and red
/// stays red for the content.
#[test]
fn an_annotation_blends_with_the_paper() {
    let paint = "/D gs 1 0 0 rg 0 0 40 40 re f";
    let state = "/ExtGState << /D << /BM /Difference >> >>";
    let data = file(
        "",
        "",
        &[5],
        &[
            "<< /Type /Annot /Subtype /Square /Rect [50 50 90 90] /AP << /N 6 0 R >> >>"
                .to_string(),
            format!(
                "<< /Type /XObject /Subtype /Form /BBox [0 0 40 40] /Resources << {state} >> \
/Length {} >>\nstream\n{paint}\nendstream",
                paint.len()
            ),
        ],
    );
    near(&drawn(data), 70, 70, [0, 255, 255]);
}

const WHITE: [u8; 3] = [255, 255, 255];
const BLACK: [u8; 3] = [0, 0, 0];
const RED: [u8; 3] = [255, 0, 0];
const GREEN: [u8; 3] = [0, 255, 0];
const BLUE: [u8; 3] = [0, 0, 255];
const YELLOW: [u8; 3] = [255, 255, 0];

#[test]
fn highlight_multiplies_and_is_yellow_by_default() {
    let out = drawn(file(
        "",
        "0 g 40 40 20 20 re f",
        &[5],
        &["<< /Type /Annot /Subtype /Highlight /Rect [10 40 90 60] \
/QuadPoints [10 60 90 60 10 40 90 40] >>"
            .to_string()],
    ));
    near(&out, 20, 50, YELLOW);
    near(&out, 50, 50, BLACK);
    near(&out, 20, 30, WHITE);
}

#[test]
fn underline_strikeout_and_squiggly() {
    let annot = |kind: &str, y: u32, high: u32| {
        format!(
            "<< /Type /Annot /Subtype /{kind} /Rect [10 {y} 90 {t}] /C [1 0 0] \
/QuadPoints [10 {t} 90 {t} 10 {y} 90 {y}] >>",
            t = y + high
        )
    };
    let out = drawn(file(
        "",
        "",
        &[5, 6, 7],
        &[
            annot("Underline", 70, 12),
            annot("StrikeOut", 40, 12),
            annot("Squiggly", 10, 24),
        ],
    ));
    assert!(marked(&out, 20..80, 69..72) > 40);
    assert_eq!(marked(&out, 20..80, 74..82), 0);
    assert!(marked(&out, 20..80, 45..48) > 40);
    assert_eq!(marked(&out, 20..80, 40..43), 0);
    // Teeth a sixth of the height high: more rows than a line of one point.
    assert!(marked(&out, 20..80, 11..12) > 0);
    assert!(marked(&out, 20..80, 14..15) > 0);
    assert_eq!(marked(&out, 20..80, 18..22), 0);
}

#[test]
fn square_and_circle_with_interior_and_differences() {
    let out = drawn(file(
        "",
        "",
        &[5, 6],
        &[
            "<< /Type /Annot /Subtype /Square /Rect [0 50 50 100] /C [1 0 0] /IC [0 1 0] \
/BS << /W 4 >> /RD [10 10 10 10] >>"
                .to_string(),
            "<< /Type /Annot /Subtype /Circle /Rect [50 0 100 50] /IC [0 0 1] /C [] >>".to_string(),
        ],
    ));
    near(&out, 25, 75, GREEN);
    near(&out, 12, 75, RED);
    near(&out, 5, 75, WHITE);
    near(&out, 75, 25, BLUE);
    near(&out, 53, 46, WHITE);
}

#[test]
fn a_line_has_its_endings_and_leader() {
    let out = drawn(one(
        "<< /Type /Annot /Subtype /Line /Rect [0 0 100 100] /L [20 50 80 50] /C [1 0 0] \
/LE [/None /ClosedArrow] /IC [0 0 1] /BS << /W 2 >> >>",
    ));
    near(&out, 40, 50, RED);
    // Inside the arrow head, away from the line.
    near(&out, 66, 55, BLUE);
    near(&out, 34, 55, WHITE);
}

/// `HHH` at 9 points is 19.5 wide and 6.5 high.
#[test]
fn a_line_has_its_caption() {
    let line = |ends: &str, more: &str| {
        drawn(one(&format!(
            "<< /Type /Annot /Subtype /Line /Rect [0 0 100 100] /L [{ends}] /Cap true \
/Contents (HHH) /C [1 0 0] /BS << /W 2 >> {more} >>"
        )))
    };
    // In the line, which is left out behind it, and as red as it.
    let inline = line("10 50 90 50", "");
    near(&inline, 20, 50, RED);
    near(&inline, 80, 50, RED);
    near(&inline, 38, 50, WHITE);
    near(&inline, 61, 50, WHITE);
    assert!(marked(&inline, 40..60, 51..54) > 3);
    assert!(marked(&inline, 40..60, 47..50) > 3);
    assert_eq!(marked(&inline, 40..60, 55..70), 0);
    let left = marked(&inline, 40..50, 47..54);
    assert!(left.abs_diff(marked(&inline, 50..60, 47..54)) < 12);
    // Over it.
    for over in [
        line("10 50 90 50", "/CP /Top"),
        line("42 50 58 50", ""),
        line("90 50 10 50", "/CP /Top"),
    ] {
        near(&over, 50, 50, RED);
        assert!(marked(&over, 40..60, 53..60) > 20);
        assert_eq!(marked(&over, 40..60, 36..47), 0);
    }
    // Moved along the line and to its side, and turned with it.
    let moved = line("10 50 90 50", "/CO [20 -20]");
    near(&moved, 50, 50, RED);
    assert!(marked(&moved, 60..80, 26..34) > 20);
    let up = line("50 10 50 90", "");
    near(&up, 50, 20, RED);
    near(&up, 50, 39, WHITE);
    assert!(marked(&up, 46..54, 40..60) > 20);
}

#[test]
fn a_cloudy_square_bulges_out() {
    let plain = "<< /Type /Annot /Subtype /Square /Rect [20 20 80 80] /C [1 0 0] /BS << /W 1 >> >>";
    let cloudy = "<< /Type /Annot /Subtype /Square /Rect [20 20 80 80] /C [1 0 0] \
/BS << /W 1 >> /BE << /S /C /I 1 >> >>";
    assert_eq!(marked(&drawn(one(plain)), 25..75, 81..90), 0);
    assert!(marked(&drawn(one(cloudy)), 25..75, 81..90) > 20);
}

#[test]
fn polyline_polygon_and_ink() {
    let out = drawn(file(
        "",
        "",
        &[5, 6, 7],
        &[
            "<< /Type /Annot /Subtype /PolyLine /Rect [0 0 100 100] /Vertices [10 90 40 90 40 60] \
/C [1 0 0] /BS << /W 3 >> >>"
                .to_string(),
            "<< /Type /Annot /Subtype /Polygon /Rect [0 0 100 100] /Vertices [60 90 90 90 90 60] \
/C [1 0 0] /IC [0 1 0] >>"
                .to_string(),
            "<< /Type /Annot /Subtype /Ink /Rect [0 0 100 100] /InkList [[10 20 50 20] [70 20]] \
/C [0 0 1] /BS << /W 5 >> >>"
                .to_string(),
        ],
    ));
    near(&out, 25, 90, RED);
    near(&out, 40, 75, RED);
    near(&out, 83, 83, GREEN);
    near(&out, 63, 63, WHITE);
    near(&out, 30, 20, BLUE);
    // A stroke of one point is a dot.
    near(&out, 70, 20, BLUE);
}

#[test]
fn free_text_has_its_background_text_and_callout() {
    let note = |intent: &str| {
        drawn(one(&format!(
            "<< /Type /Annot /Subtype /FreeText /Rect [0 0 100 100] /RD [0 60 0 0] \
/Contents (MMMM MMMM) /DA (0 0 1 rg /Helv 14 Tf) /C [1 1 0] /BS << /W 0 >> \
/CL [50 80 50 40] /LE /OpenArrow {intent} >>"
        )))
    };
    let out = note("/IT /FreeTextCallout");
    near(&out, 90, 60, WHITE);
    near(&out, 97, 5, YELLOW);
    let blue = (0..100)
        .flat_map(|x| (20..40).map(move |y| (x, y)))
        .filter(|&(x, y)| {
            let [r, _, b] = at(&out, x, y);
            r < 100 && b > 150
        })
        .count();
    assert!(blue > 60, "{blue}");
    // The callout, above the box.
    assert!(marked(&out, 48..52, 45..75) > 10);
    // `/CL` means nothing without the intent.
    for intent in ["", "/IT /FreeText"] {
        assert_eq!(marked(&note(intent), 48..52, 45..75), 0);
    }
}

#[test]
fn stamp_is_an_outline_and_a_gap_and_caret_is_drawn() {
    let stamp = one("<< /Type /Annot /Subtype /Stamp /Rect [20 20 80 80] /C [1 0 0] >>");
    let out = render(stamp, Use::Screen, &DrawLimits::default());
    assert_eq!(out.gaps, [Gap::Annotation]);
    near(&out, 20, 50, RED);
    near(&out, 50, 50, WHITE);
    let caret = drawn(one(
        "<< /Type /Annot /Subtype /Caret /Rect [20 20 80 80] /C [1 0 0] >>",
    ));
    near(&caret, 50, 30, RED);
    near(&caret, 25, 70, WHITE);
}

#[test]
fn opacity_is_the_annotations() {
    let out = drawn(one(
        "<< /Type /Annot /Subtype /Square /Rect [20 20 80 80] /IC [0 0 0] /C [] /CA 0.5 >>",
    ));
    near(&out, 50, 50, [128, 128, 128]);
}

#[test]
fn screen_and_print_take_their_flags() {
    let square = |x: u32, f: u32| {
        format!(
            "<< /Type /Annot /Subtype /Square /Rect [{x} 0 {} 20] /IC [0 0 0] /C [] /F {f} >>",
            x + 20
        )
    };
    // Plain, Print, NoView with Print, Hidden with Print.
    let data = || {
        file(
            "",
            "",
            &[5, 6, 7, 8],
            &[square(0, 0), square(25, 4), square(50, 36), square(75, 6)],
        )
    };
    let seen = |use_| {
        let out = render(data(), use_, &DrawLimits::default());
        [10, 35, 60, 85].map(|x| at(&out, x, 10) == BLACK)
    };
    assert_eq!(seen(Use::Screen), [true, true, false, false]);
    assert_eq!(seen(Use::Print), [false, true, true, false]);
    // One document keeps a scene for each.
    let limits = DrawLimits::default();
    let pdf = load(data(), None, &limits).unwrap();
    let document = Document::new(&pdf, limits);
    let screen = document.scene(0, Use::Screen).unwrap();
    let print = document.scene(0, Use::Print).unwrap();
    assert!(!std::rc::Rc::ptr_eq(&screen, &print));
}

#[test]
fn what_shows_nothing_is_no_gap() {
    let catalog = "/AcroForm << /Fields [8 0 R 9 0 R] >>";
    let objects = [
        "<< /Type /Annot /Subtype /Link /Rect [0 0 90 90] /C [1 0 0] >>".to_string(),
        "<< /Type /Annot /Subtype /Popup /Rect [0 0 90 90] >>".to_string(),
        "<< /Type /Annot /Subtype /Square /Rect [10 10 10 50] /IC [0 0 0] >>".to_string(),
        "<< /Type /Annot /Subtype /Widget /FT /Sig /T (s) /Rect [0 0 90 90] >>".to_string(),
        "<< /Type /Annot /Subtype /Widget /FT /Tx /T (t) /Rect [0 0 90 90] >>".to_string(),
        // Off, with an appearance for `Yes` only.
        "<< /Type /Annot /Subtype /Widget /AS /Off /Rect [0 0 90 90] \
/AP << /N << /Yes 11 0 R >> >> >>"
            .to_string(),
        "<< /Type /XObject /Subtype /Form /BBox [0 0 1 1] /Length 0 >>\nstream\n\nendstream"
            .to_string(),
    ];
    let out = drawn(file(catalog, "", &[5, 6, 7, 8, 9, 10], &objects));
    assert_eq!(marked(&out, 0..99, 1..100), 0);
    // What is not drawn still is one.
    let file = one("<< /Type /Annot /Subtype /FileAttachment /Rect [0 0 90 90] >>");
    let out = render(file, Use::Screen, &DrawLimits::default());
    assert_eq!(out.gaps, [Gap::Annotation]);
}

#[test]
fn a_note_has_an_icon_unless_notes_are_off() {
    let note = |more: &str| {
        one(&format!(
            "<< /Type /Annot /Subtype /Text /Rect [10 40 70 80] /C [0 1 0] {more} >>"
        ))
    };
    let out = drawn(note(""));
    near(&out, 13, 75, GREEN);
    assert!(marked(&out, 10..30, 60..80) > 40);
    assert_eq!(marked(&out, 31..99, 1..100), 0);
    // A small rectangle, or one of no size, still says where the note is.
    for rect in ["10 80 10 80", "10 78 12 80"] {
        let small = format!("<< /Type /Annot /Subtype /Text /Rect [{rect}] >>");
        assert!(marked(&drawn(one(&small)), 10..30, 60..80) > 40, "{rect}");
    }
    // A reply is no second icon.
    assert_eq!(marked(&drawn(note("/IRT 5 0 R")), 0..99, 1..100), 0);

    let limits = DrawLimits::default();
    let pdf = load(note(""), None, &limits).unwrap();
    let mut document = Document::new(&pdf, limits.clone());
    document.show_notes(false);
    let scene = document.scene(0, Use::Screen).unwrap();
    let out = draw(&scene, &View::page(scene.size, 1.0), &limits, &|| false).unwrap();
    assert_eq!(out.gaps, []);
    assert_eq!(marked(&out, 0..99, 1..100), 0);
}

#[test]
fn a_link_has_the_frame_it_asks_for() {
    let link = |more: &str| {
        drawn(one(&format!(
            "<< /Type /Annot /Subtype /Link /Rect [10 10 90 90] {more} >>"
        )))
    };
    let framed = link("/Border [0 0 4] /C [1 0 0]");
    for (x, y) in [(12, 50), (88, 50), (50, 12), (50, 88)] {
        near(&framed, x, y, RED);
    }
    near(&framed, 50, 50, WHITE);
    near(&link("/Border [0 0 200] /C [1 0 0]"), 50, 50, WHITE);
    // The first two numbers round the corners.
    near(&framed, 13, 13, RED);
    let rounded = link("/Border [30 30 4] /C [1 0 0]");
    for (x, y) in [(12, 50), (88, 50), (50, 12), (50, 88), (21, 21)] {
        near(&rounded, x, y, RED);
    }
    for (x, y) in [(13, 13), (87, 13), (13, 87), (87, 87)] {
        near(&rounded, x, y, WHITE);
    }
    let underlined = link("/BS << /W 4 /S /U >>");
    near(&underlined, 50, 12, BLACK);
    near(&underlined, 50, 88, WHITE);
    for none in ["", "/Border []", "/Border [0 0 0]", "/Border [0 0 4] /C []"] {
        assert_eq!(marked(&link(none), 0..99, 1..100), 0, "{none}");
    }
}

#[test]
fn a_thin_link_frame_lies_on_whole_pixels() {
    // The middle of the line is three quarters of the way across a pixel.
    let out = drawn(one(
        "<< /Type /Annot /Subtype /Link /Rect [10.25 10.25 90.25 90.25] /C [0 0 0] \
/Border [0 0 1] >>",
    ));
    for (x, y) in [(10, 50), (50, 11), (50, 90)] {
        near(&out, x, y, BLACK);
    }
    for (x, y) in [(11, 50), (50, 12), (50, 89)] {
        near(&out, x, y, WHITE);
    }
}

#[test]
fn a_link_whose_dash_array_is_only_zeros_has_no_frame() {
    let link = |more: &str| {
        drawn(one(&format!(
            "<< /Type /Annot /Subtype /Link /Rect [10 10 90 90] {more} >>"
        )))
    };
    // Gaps of no length leave a solid line.
    near(&link("/Border [0 0 4 [3 0]] /C [1 0 0]"), 50, 12, RED);
    for none in [
        "/Border [10 10 10 [0]]",
        "/Border [0 0 4 [0 0]] /C [1 0 0]",
        "/BS << /W 4 /S /D /D [0] >> /C [1 0 0]",
    ] {
        assert_eq!(marked(&link(none), 0..99, 1..100), 0, "{none}");
    }
}

/// The value of a field with no room inside its border stays in its box.
#[test]
fn a_narrow_field_does_not_spill_over_the_page() {
    let field = "<< /Type /Annot /Subtype /Widget /FT /Tx /T (f) /Rect [10 50 11.5 61] \
/V (WWWWWWWWWW) /DA (0 g /Helv 10 Tf) >>";
    let out = drawn(file(
        "/AcroForm << /Fields [5 0 R] >>",
        "",
        &[5],
        &[field.to_string()],
    ));
    assert_eq!(marked(&out, 13..99, 1..100), 0);
}

/// `/AP` has the ticked state only: the box is made from `/MK`, with no mark.
#[test]
fn a_button_that_is_off_with_no_appearance_for_it_has_its_box() {
    let entries = "/FT /Btn /AS /Off /MK << /BC [0 0 1] >> /BS << /W 4 >> \
/AP << /N << /Yes 6 0 R >> >>";
    let out = drawn(field(entries, "30 30 70 70", false));
    near(&out, 32, 50, BLUE);
    assert_eq!(marked(&out, 36..64, 36..64), 0);
    // A radio button the form does not list is round too, and says nothing: it
    // is off.
    let radio = "<< /Type /Annot /Subtype /Widget /FT /Btn /Ff 32768 /V /Other \
/Rect [30 30 70 70] /MK << /BC [0 0 1] >> /BS << /W 4 >> /AP << /N << /Yes 6 0 R >> >> >>";
    let out = drawn(one(radio));
    near(&out, 32, 50, BLUE);
    near(&out, 32, 68, WHITE);
}

/// The stream has no `/BBox`: the box and its mark are made as with no `/AP`.
#[test]
fn an_appearance_that_cannot_be_drawn_is_made_anew() {
    let entries = "/FT /Btn /AS /Yes /V /Yes /AP << /N << /Yes 4 0 R >> >>";
    let out = drawn(field(entries, "30 30 70 70", false));
    assert!(marked(&out, 30..70, 30..70) > 80);
}

#[test]
fn an_annotation_of_a_hidden_layer_is_not_drawn() {
    let catalog = "/OCProperties << /OCGs [6 0 R] /D << /OFF [6 0 R] >> >>";
    let out = drawn(file(
        catalog,
        "",
        &[5],
        &[
            "<< /Type /Annot /Subtype /Square /Rect [20 20 80 80] /IC [0 0 0] /OC 6 0 R >>"
                .to_string(),
            "<< /Type /OCG /Name (x) >>".to_string(),
        ],
    ));
    near(&out, 50, 50, WHITE);
}

const DR: &str = "/DR << /Font << /Helv << /Type /Font /Subtype /Type1 /BaseFont /Helvetica \
/Encoding /WinAnsiEncoding >> >> >>";

/// A form with one field, which is its own widget. `entries` go into it.
pub(crate) fn field(entries: &str, rect: &str, need: bool) -> Vec<u8> {
    let catalog = format!(
        "/AcroForm << /Fields [5 0 R] {DR} /NeedAppearances {need} /DA (0 g /Helv 0 Tf) >>"
    );
    let annot = format!("<< /Type /Annot /Subtype /Widget /T (f) /Rect [{rect}] {entries} >>");
    let form = "<< /Type /XObject /Subtype /Form /BBox [0 0 1 1] /Length 16 >>\n\
stream\n1 0 0 rg 0 0 1 1 re f\nendstream";
    file(&catalog, "", &[5], &[annot, form.to_string()])
}

const WIDE: &str = "0 40 100 60";

#[test]
fn numbers_of_no_use_do_not_lose_the_drawing() {
    let endless = drawn(field("/FT /Tx /V (MM) /DA (0 g /Helv inf Tf)", WIDE, false));
    assert!(marked(&endless, 2..40, 40..60) > 50);
    let cloud = drawn(one(
        "<< /Type /Annot /Subtype /Square /Rect [10 10 90 90] /BE << /S /C /I 0.0000001 >> >>",
    ));
    assert!(marked(&cloud, 1..99, 1..99) > 50);
}

#[test]
fn text_fields_are_aligned_fitted_and_multiline() {
    let left = drawn(field("/FT /Tx /V (MM) /DA (0 g /Helv 14 Tf)", WIDE, false));
    assert!(marked(&left, 2..30, 40..60) > 50);
    assert_eq!(marked(&left, 70..100, 40..60), 0);
    let right = drawn(field(
        "/FT /Tx /V (MM) /Q 2 /DA (0 g /Helv 14 Tf)",
        WIDE,
        false,
    ));
    assert_eq!(marked(&right, 2..30, 40..60), 0);
    assert!(marked(&right, 70..98, 40..60) > 50);
    // Size 0: as tall as the box allows, and narrower for a long value.
    let tall = drawn(field("/FT /Tx /V (M)", WIDE, false));
    assert!(marked(&tall, 2..18, 52..58) > 0);
    let long = drawn(field("/FT /Tx /V (MMMMMMMMMMMMMMMMMMMM)", WIDE, false));
    assert!(marked(&long, 80..96, 45..55) > 0);
    assert_eq!(marked(&long, 2..98, 55..60), 0);
    let lines = drawn(field(
        "/FT /Tx /Ff 4096 /V (MM\\rMM) /DA (0 g /Helv 14 Tf)",
        "0 0 100 100",
        false,
    ));
    assert!(marked(&lines, 2..30, 86..100) > 40);
    assert!(marked(&lines, 2..30, 70..84) > 40);
    assert_eq!(marked(&lines, 2..30, 1..60), 0);
    let wrapped = drawn(field(
        "/FT /Tx /Ff 4096 /V (MMM MMM) /DA (0 g /Helv 14 Tf)",
        "0 0 45 100",
        false,
    ));
    assert!(marked(&wrapped, 2..45, 70..84) > 40);
}

#[test]
fn comb_password_and_maximum_length() {
    // Ten cells of ten points: a letter in each of the first three.
    let comb = drawn(field(
        "/FT /Tx /Ff 16777216 /MaxLen 10 /V (III) /DA (0 g /Helv 14 Tf)",
        WIDE,
        false,
    ));
    for x in [5usize, 15, 25] {
        assert!(marked(&comb, x - 2..x + 3, 45..55) > 5, "{x}");
    }
    assert_eq!(marked(&comb, 30..100, 40..60), 0);
    let cut = drawn(field(
        "/FT /Tx /MaxLen 1 /V (MMMMM) /DA (0 g /Helv 14 Tf)",
        WIDE,
        false,
    ));
    assert_eq!(marked(&cut, 18..100, 40..60), 0);
    // Dots are low in weight and do not reach as high as capitals.
    let secret = drawn(field(
        "/FT /Tx /Ff 8192 /V (MMM) /DA (0 g /Helv 14 Tf)",
        WIDE,
        false,
    ));
    assert!(marked(&secret, 2..30, 40..60) > 8);
    assert_eq!(marked(&secret, 2..30, 54..60), 0);
}

#[test]
fn a_turned_field_writes_upwards() {
    let out = drawn(field(
        "/FT /Tx /V (MMM) /MK << /R 90 >> /DA (0 g /Helv 14 Tf)",
        "40 0 60 100",
        false,
    ));
    assert!(marked(&out, 40..60, 20..36) > 20);
    assert_eq!(marked(&out, 62..99, 1..40), 0);
    assert_eq!(marked(&out, 40..60, 60..100), 0);
}

#[test]
fn combo_and_list() {
    let combo = drawn(field(
        "/FT /Ch /Ff 131072 /V (b) /Opt [[(a) (x)] [(b) (MMMM)]] /DA (0 g /Helv 14 Tf)",
        WIDE,
        false,
    ));
    assert!(marked(&combo, 2..50, 40..60) > 100);
    let list = drawn(field(
        "/FT /Ch /V (two) /Opt [(one) (two) (three)] /DA (0 g /Helv 12 Tf)",
        "0 40 100 100",
        false,
    ));
    // The second line is marked, the first is not.
    near(&list, 90, 78, [153, 193, 218]);
    near(&list, 90, 92, WHITE);
    let same = drawn(field(
        "/FT /Ch /V (a) /I [1] /Opt [[(a) (one)] [(a) (two)]] /DA (0 g /Helv 12 Tf)",
        "0 40 100 100",
        false,
    ));
    near(&same, 90, 78, [153, 193, 218]);
    near(&same, 90, 92, WHITE);
}

#[test]
fn check_boxes_radio_buttons_and_captions() {
    let check = |state: &str, ff: u32| {
        drawn(field(
            &format!("/FT /Btn /Ff {ff} /AS /{state} /V /{state}"),
            "30 30 70 70",
            false,
        ))
    };
    assert!(marked(&check("Yes", 0), 30..70, 30..70) > 80);
    assert_eq!(marked(&check("Off", 0), 30..70, 30..70), 0);
    // A radio button's mark is a dot.
    near(&check("Yes", 32768), 50, 50, BLACK);
    near(&check("Off", 32768), 50, 50, WHITE);
    // With no /AS and no appearance, nothing tells which button of a group the
    // value names.
    let unnamed = drawn(field("/FT /Btn /Ff 32768 /V /value3", "30 30 70 70", false));
    near(&unnamed, 50, 50, WHITE);
    let button = drawn(field(
        "/FT /Btn /Ff 65536 /MK << /CA (MMMM) /BG [1 0 0] >> /DA (0 g /Helv 14 Tf)",
        WIDE,
        false,
    ));
    near(&button, 5, 50, RED);
    assert!(marked(&button, 25..75, 45..55) > 100);
}

#[test]
fn need_appearances_draws_the_value_over_the_appearance() {
    let entries = "/FT /Tx /V (MM) /AP << /N 6 0 R >> /DA (0 g /Helv 14 Tf)";
    let kept = drawn(field(entries, WIDE, false));
    near(&kept, 80, 50, RED);
    let made = drawn(field(entries, WIDE, true));
    near(&made, 80, 50, WHITE);
    assert!(marked(&made, 2..30, 40..60) > 50);
}

#[test]
fn a_character_no_font_has_is_a_gap() {
    let out = render(
        field("/FT /Tx /V <FEFF65E5672C>", WIDE, false),
        Use::Screen,
        &DrawLimits::default(),
    );
    assert_eq!(out.gaps, [Gap::Font]);
}

/// What is made from an annotation stays inside the scene's limit, however
/// much it asks for.
#[test]
fn what_is_made_is_held_to_the_scene_limit() {
    let limits = DrawLimits {
        max_scene_bytes: Some(1 << 20),
        ..DrawLimits::default()
    };
    let gaps = |data| render(data, Use::Screen, &limits).gaps;
    // Teeth every two points along far more than a page.
    let squiggle = "<< /Type /Annot /Subtype /Squiggly /Rect [0 0 100 10] \
/QuadPoints [-1000000000 10 1000000000 10 -1000000000 0 1000000000 0] >>";
    assert_eq!(gaps(one(squiggle)), []);
    let cloud = "<< /Type /Annot /Subtype /Square /Rect [0 0 1000000000 1000000000] /C [0 0 0] \
/BS << /W 1 >> /BE << /S /C /I 1 >> >>";
    assert_eq!(gaps(one(cloud)), [Gap::SceneSize]);
    // One value shown by many widgets.
    let kids: String = (0..200).map(|i| format!("{} 0 R ", 7 + i)).collect();
    let catalog = format!("/AcroForm << /Fields [5 0 R] {DR} >>");
    let mut objects = vec![
        format!("<< /FT /Tx /T (f) /V 6 0 R /DA (0 g /Helv 4 Tf) /Kids [{kids}] >>"),
        format!("({})", "M".repeat(20_000)),
    ];
    objects.extend(std::iter::repeat_n(
        "<< /Type /Annot /Subtype /Widget /Parent 5 0 R /Rect [0 0 100 10] >>".to_string(),
        200,
    ));
    let annots: Vec<usize> = (7..207).collect();
    assert_eq!(
        gaps(file(&catalog, "", &annots, &objects)),
        [Gap::SceneSize]
    );
    // A comb of a million cells: only the value's letters are placed.
    let comb = field(
        "/FT /Tx /Ff 16777216 /MaxLen 1000000 /V (III) /DA (0 g /Helv 14 Tf)",
        WIDE,
        false,
    );
    assert_eq!(gaps(comb), []);
}
