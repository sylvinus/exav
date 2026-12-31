//! Each test writes a page of 100 by 100 points and looks at a few pixels of it,
//! at one pixel a point. PDF coordinates have y up: a pixel at `(x, y)` shows
//! the point `(x, 100 - y)`.

use std::collections::HashSet;
use std::time::Duration;

use super::{Document, OpenError, Use, load};
use crate::draw::{Deadline, DrawLimits, Drawn, Gap, PageView, View, draw, in_tiles};

/// A page with `content`, `resources` and the objects `extra`, numbered from 5.
fn pdf(catalog: &str, content: &str, resources: &str, extra: &[String]) -> Vec<u8> {
    let mut objects = vec![
        format!("<< /Type /Catalog /Pages 2 0 R {catalog} >>"),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
        format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 4 0 R \
/Resources << {resources} >> >>"
        ),
        stream("", content),
    ];
    objects.extend_from_slice(extra);
    assemble(&objects)
}

/// A file of `objects`, numbered from 1, the first of them the catalog.
pub(super) fn assemble(objects: &[String]) -> Vec<u8> {
    let mut out = "%PDF-1.7\n".to_string();
    let mut table = format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1);
    for (i, object) in objects.iter().enumerate() {
        table.push_str(&format!("{:010} 00000 n \n", out.len()));
        out.push_str(&format!("{} 0 obj\n{object}\nendobj\n", i + 1));
    }
    let start = out.len();
    out.push_str(&table);
    out.push_str(&format!(
        "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n",
        objects.len() + 1
    ));
    out.into_bytes()
}

pub(super) fn stream(dict: &str, data: &str) -> String {
    format!(
        "<< {dict} /Length {} >>\nstream\n{data}\nendstream",
        data.len()
    )
}

pub(super) fn page(content: &str, resources: &str, extra: &[String]) -> Vec<u8> {
    pdf("", content, resources, extra)
}

/// As [`page`], with `entries` in the page's dictionary.
pub(super) fn pdf_with_page(
    entries: &str,
    content: &str,
    resources: &str,
    extra: &[String],
) -> Vec<u8> {
    let mut objects = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
        format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 4 0 R {entries} \
/Resources << {resources} >> >>"
        ),
        stream("", content),
    ];
    objects.extend_from_slice(extra);
    assemble(&objects)
}

pub(super) fn drawn_with(
    data: Vec<u8>,
    limits: DrawLimits,
    layers: Option<HashSet<crate::draw::LayerId>>,
) -> Drawn {
    let pdf = load(data, None, &limits).unwrap();
    let document = Document::new(&pdf, limits.clone());
    let scene = document.scene(0, Use::Screen).unwrap();
    let mut view = View::page(scene.size, 1.0);
    view.hidden_layers = layers;
    draw(&scene, &view, &limits, &|| false).unwrap()
}

pub(super) fn drawn(data: Vec<u8>) -> Drawn {
    let out = drawn_with(data, DrawLimits::default(), None);
    assert_eq!(out.gaps, []);
    out
}

pub(super) fn at(out: &Drawn, x: usize, y: usize) -> [u8; 3] {
    let i = (y * usize::from(out.width) + x) * 4;
    [out.pixels[i], out.pixels[i + 1], out.pixels[i + 2]]
}

#[track_caller]
pub(super) fn near(out: &Drawn, x: usize, y: usize, want: [u8; 3]) {
    let got = at(out, x, y);
    assert!(
        got.iter().zip(want).all(|(&g, w)| g.abs_diff(w) <= 3),
        "({x}, {y}) is {got:?}, not {want:?}"
    );
}

const WHITE: [u8; 3] = [255, 255, 255];
const BLACK: [u8; 3] = [0, 0, 0];
const RED: [u8; 3] = [255, 0, 0];
const GREEN: [u8; 3] = [0, 255, 0];
const BLUE: [u8; 3] = [0, 0, 255];

#[test]
fn fills_and_strokes() {
    let out = drawn(page(
        "1 0 0 rg 10 10 30 30 re f 0 1 0 RG 10 w 60 50 m 90 50 l S",
        "",
        &[],
    ));
    near(&out, 20, 80, RED);
    near(&out, 75, 47, GREEN);
    near(&out, 75, 60, WHITE);
    near(&out, 5, 5, WHITE);
}

/// As pdf.js, which draws nothing of the content past there.
#[test]
fn shapes_after_eleven_path_operators_without_operands_are_left_out() {
    for (damage, gaps, color) in [
        ("m ".repeat(10), vec![], RED),
        ("m ".repeat(11), vec![Gap::Skipped], WHITE),
        ("m ".repeat(10) + "0 0 m m ", vec![Gap::Skipped], WHITE),
        ("m ".repeat(10) + "0 G m ", vec![], RED),
    ] {
        let content = format!("1 0 0 rg {damage} 10 10 30 30 re f");
        let out = drawn_with(page(&content, "", &[]), DrawLimits::default(), None);
        assert_eq!(out.gaps, gaps, "{damage}");
        near(&out, 20, 80, color);
    }
}

/// One picture object on two pages, its colour space a name that each page's
/// resources give another meaning.
#[test]
fn a_picture_in_a_named_colour_space_is_decoded_for_each_page() {
    let page = |space: &str| {
        format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 5 0 R \
/Resources << /ColorSpace << /CS0 {space} >> /XObject << /Im 6 0 R >> >> >>"
        )
    };
    let data = assemble(&[
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        "<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>".to_string(),
        page("/DeviceRGB"),
        page("/DeviceGray"),
        stream("", "q 100 0 0 100 0 0 cm /Im Do Q"),
        stream(
            "/Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8 \
/ColorSpace /CS0 /Filter /ASCIIHexDecode",
            "FF0000>",
        ),
    ]);
    let limits = DrawLimits::default();
    let pdf = load(data, None, &limits).unwrap();
    let document = Document::new(&pdf, limits.clone());
    for (number, colour) in [(0, RED), (1, WHITE)] {
        let scene = document.scene(number, Use::Screen).unwrap();
        let view = View::page(scene.size, 1.0);
        let out = draw(&scene, &view, &limits, &|| false).unwrap();
        near(&out, 50, 50, colour);
    }
}

#[test]
fn clips() {
    let out = drawn(page(
        "q 0 0 m 50 0 l 50 100 l 0 100 l h W n 0 g 0 0 100 100 re f Q \
1 0 0 rg 70 0 30 30 re f",
        "",
        &[],
    ));
    near(&out, 25, 50, BLACK);
    near(&out, 75, 50, WHITE);
    near(&out, 80, 80, RED);
}

/// The top of a letter that ends between two rows of pixels is shared by them:
/// outlines are not fitted to the grid.
#[test]
fn glyph_outlines_are_not_hinted() {
    // The capitals of Helvetica at 30 points are 21.5 pixels tall.
    let out = drawn(page(
        "BT /F 30 Tf 10 20 Td (H) Tj ET",
        "/Font << /F << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >>",
        &[],
    ));
    near(&out, 14, 58, [117, 117, 117]);
    near(&out, 14, 59, [0, 0, 0]);
}

/// A matrix a hair off the axes, as producers write them, loses no part of a
/// shape whose side is on the edge between two blocks of pixels.
#[test]
fn a_matrix_barely_skewed_loses_no_shape() {
    let out = drawn(page("1 0 -0.0000001 1 0 0 cm 48 10 2 80 re f", "", &[]));
    for y in [15, 50, 85] {
        near(&out, 49, y, BLACK);
    }
    // The box of a form is moved to the page before it is recorded.
    let form = stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 2 80]",
        "0 0 100 100 re f",
    );
    let out = drawn(page(
        "1 0 -0.0000001 1 48 10 cm /F Do",
        "/XObject << /F 5 0 R >>",
        &[form],
    ));
    for y in [15, 50, 85] {
        near(&out, 49, y, BLACK);
    }
}

#[test]
fn glyph_outlines_filled_and_stroked() {
    let font = "/Font << /F << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >>";
    // A bar of an `I` at 80 points, filled, then stroked in red.
    let out = drawn(page(
        "BT /F 80 Tf 10 20 Td (I) Tj ET BT /F 80 Tf 60 20 Td 1 Tr 1 0 0 RG (I) Tj ET",
        font,
        &[],
    ));
    let dark = |xs: std::ops::Range<usize>, red: bool| {
        xs.flat_map(|x| (0..100).map(move |y| (x, y)))
            .filter(|&(x, y)| {
                let [r, g, _] = at(&out, x, y);
                g < 128 && (r > 200) == red
            })
            .count()
    };
    assert!(dark(10..40, false) > 300);
    // The outline only: a filled bar has several times as many pixels.
    assert!((50..250).contains(&dark(60..90, true)));
    assert_eq!(dark(40..55, false), 0);
}

#[test]
fn type3_glyphs() {
    let font = "/Font << /T 5 0 R >>";
    let out = drawn(page(
        "BT /T 100 Tf 0 0 Td (a) Tj ET",
        font,
        &[
            "<< /Type /Font /Subtype /Type3 /FontBBox [0 0 1 1] /FontMatrix [1 0 0 1 0 0] \
/CharProcs << /sq 6 0 R >> /Encoding << /Differences [97 /sq] >> /FirstChar 97 /LastChar 97 \
/Widths [1] >>"
                .to_string(),
            stream("", "1 0 d0 1 0 0 rg 0 0 0.5 0.5 re f"),
        ],
    ));
    near(&out, 25, 75, RED);
    near(&out, 75, 25, WHITE);
}

#[test]
fn pictures_and_stencils() {
    // Red, green over blue, black.
    let image = stream(
        "/Type /XObject /Subtype /Image /Width 2 /Height 2 /ColorSpace /DeviceRGB \
/BitsPerComponent 8 /Filter /ASCIIHexDecode",
        "ff0000 00ff00 0000ff 000000>",
    );
    // The left pixel is painted, the right one is not.
    let stencil = stream(
        "/Type /XObject /Subtype /Image /Width 2 /Height 1 /ImageMask true \
/Filter /ASCIIHexDecode",
        "40>",
    );
    let out = drawn(page(
        "q 100 0 0 50 0 50 cm /I Do Q 0 0 1 rg q 100 0 0 20 0 0 cm /S Do Q",
        "/XObject << /I 5 0 R /S 6 0 R >>",
        &[image, stencil],
    ));
    near(&out, 25, 12, RED);
    near(&out, 75, 12, GREEN);
    near(&out, 25, 37, BLUE);
    near(&out, 75, 37, BLACK);
    near(&out, 25, 90, BLUE);
    near(&out, 75, 90, WHITE);
}

/// One bit a sample, as other readers do.
#[test]
fn a_stencil_that_says_eight_bits_has_one() {
    let stencil = stream(
        "/Type /XObject /Subtype /Image /Width 2 /Height 1 /ImageMask true \
/BitsPerComponent 8 /Filter /ASCIIHexDecode",
        "40>",
    );
    let out = drawn(page(
        "1 0 0 rg q 100 0 0 100 0 0 cm /S Do Q",
        "/XObject << /S 5 0 R >>",
        &[stencil],
    ));
    near(&out, 25, 50, RED);
    near(&out, 75, 50, WHITE);
}

#[test]
fn a_colour_profile_that_does_not_decode_leaves_the_colours() {
    let profile = stream("/N 3 /Filter /FlateDecode", "not deflate");
    let out = drawn(page(
        "/C cs 1 0 0 sc 0 0 100 100 re f",
        "/ColorSpace << /C [/ICCBased 5 0 R] >>",
        &[profile],
    ));
    near(&out, 50, 50, RED);
}

/// `/SMaskInData 0` is no mask: the one of the graphics state stays.
#[test]
fn a_picture_with_no_mask_in_its_data_is_under_the_soft_mask() {
    let image = stream(
        "/Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceRGB \
/BitsPerComponent 8 /SMaskInData 0 /Filter /ASCIIHexDecode",
        "ff0000>",
    );
    let group = stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 100 100] \
/Group << /S /Transparency /CS /DeviceGray >>",
        "1 g 0 0 50 100 re f",
    );
    let out = drawn(page(
        "/M gs q 100 0 0 100 0 0 cm /I Do Q",
        "/XObject << /I 5 0 R >> \
/ExtGState << /M << /SMask << /S /Luminosity /G 6 0 R >> >> >>",
        &[image, group],
    ));
    near(&out, 25, 50, RED);
    near(&out, 75, 50, WHITE);
}

#[test]
fn a_picture_with_a_soft_mask() {
    let image = stream(
        "/Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceRGB \
/BitsPerComponent 8 /SMask 6 0 R /Filter /ASCIIHexDecode",
        "ff0000>",
    );
    let mask = stream(
        "/Type /XObject /Subtype /Image /Width 2 /Height 1 /ColorSpace /DeviceGray \
/BitsPerComponent 8 /Filter /ASCIIHexDecode",
        "ff00>",
    );
    let out = drawn(page(
        "q 100 0 0 100 0 0 cm /I Do Q",
        "/XObject << /I 5 0 R >>",
        &[image, mask],
    ));
    near(&out, 20, 50, RED);
    near(&out, 80, 50, WHITE);
}

#[test]
fn a_gradient_and_a_sampled_shading() {
    let axial = "<< /ShadingType 2 /ColorSpace /DeviceRGB /Coords [0 0 100 0] \
/Function << /FunctionType 2 /Domain [0 1] /C0 [1 0 0] /C1 [0 0 1] /N 1 >> >>";
    // Grey that follows x, from a function of the plane.
    let function = stream(
        "/FunctionType 4 /Domain [0 100 0 100] /Range [0 1]",
        "{ pop 100 div }",
    );
    let planar = "<< /ShadingType 1 /ColorSpace /DeviceGray /Domain [0 100 0 100] \
/Function 5 0 R >>";
    let out = drawn(page(
        "q 0 50 100 50 re W n /A sh Q q 0 0 100 50 re W n /P sh Q",
        &format!("/Shading << /A {axial} /P {planar} >>"),
        &[function],
    ));
    let [r, _, b] = at(&out, 2, 25);
    assert!(r > 240 && b < 15);
    let [r, _, b] = at(&out, 97, 25);
    assert!(r < 15 && b > 240);
    assert!(at(&out, 2, 75)[0] < 15);
    assert!(at(&out, 97, 75)[0] > 240);
}

/// A red triangle from (20, 20) to (80, 20) and (20, 80), as object 5.
fn red_triangle() -> String {
    stream(
        "/ShadingType 4 /ColorSpace /DeviceRGB /BitsPerFlag 8 /BitsPerCoordinate 8 \
/BitsPerComponent 8 /Decode [0 100 0 100 0 1 0 1 0 1] /Filter /ASCIIHexDecode",
        "003333ff0000 00cc33ff0000 0033ccff0000>",
    )
}

#[test]
fn a_mesh_sampled_where_it_and_the_clips_are_is_the_same_picture() {
    let shading = "/Shading << /M 5 0 R >>";
    let out = drawn(page(
        "q /M sh Q 0 g 0 90 10 10 re f",
        shading,
        &[red_triangle()],
    ));
    for (x, y) in [(20, 79), (78, 79), (20, 22), (48, 50)] {
        near(&out, x, y, RED);
    }
    for (x, y) in [(18, 50), (50, 81), (55, 40), (90, 90)] {
        near(&out, x, y, WHITE);
    }
    // Nothing clips what is drawn after it.
    near(&out, 5, 5, BLACK);
    let out = drawn(page(
        "q 30 30 20 20 re W n /M sh Q",
        shading,
        &[red_triangle()],
    ));
    for (x, y) in [(30, 69), (49, 50), (30, 50)] {
        near(&out, x, y, RED);
    }
    for (x, y) in [(29, 60), (50, 60), (40, 70), (40, 49)] {
        near(&out, x, y, WHITE);
    }
}

#[test]
fn a_soft_mask_made_only_inside_the_clips_is_the_same_picture() {
    let form = stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 100 100] \
/Group << /S /Transparency /CS /DeviceGray >>",
        "1 g 0 0 50 100 re f",
    );
    let out = drawn(page(
        "q 10 20 80 60 re W n /M gs 1 0 0 rg 0 0 100 100 re f Q",
        "/ExtGState << /M << /SMask << /S /Luminosity /G 5 0 R >> >> >>",
        &[form],
    ));
    for (x, y) in [(10, 20), (49, 79), (10, 79), (49, 20)] {
        near(&out, x, y, RED);
    }
    for (x, y) in [(9, 50), (50, 50), (30, 19), (30, 80)] {
        near(&out, x, y, WHITE);
    }
}

/// A cell's right border as a browser writes it: a box, and the same box less
/// the border. Three sides of the two lie together, across pixels.
#[test]
fn boxes_that_share_sides_leave_no_line_there() {
    let boxes = "20.5 20.5 60 60 re 20.5 20.5 50 60 re";
    for content in [
        format!("1 0 0 rg {boxes} f*"),
        format!("{boxes} W* n 1 0 0 rg 0 0 100 100 re f"),
    ] {
        let out = drawn(page(&content, "", &[]));
        near(&out, 75, 50, RED);
        for (x, y) in [(20, 50), (45, 19), (45, 79), (45, 50)] {
            near(&out, x, y, WHITE);
        }
    }
    // Less than a pixel between them inks its share.
    let out = drawn(page("20.2 20 60 60 re 20.5 20.3 59.4 59.4 re f*", "", &[]));
    near(&out, 20, 50, [179; 3]);
}

#[test]
fn dashes_too_fine_to_see_ink_their_share_of_the_line() {
    // A quarter of the line is inked, or three fifths of it.
    for (dashes, grey) in [
        ("[0.1 0.3]", 191),
        ("[0.2 0.1 0.1 0.1]", 102),
        ("[0.01 0.03]", 191),
    ] {
        let out = drawn(page(
            &format!("{dashes} 0 d 1 w 0 50.5 m 100 50.5 l S"),
            "",
            &[],
        ));
        near(&out, 40, 49, [grey; 3]);
    }
}

/// Round dots of half a pixel every two: widened to a pixel with square ends
/// they would be twice as long. They ink what round ends of the width asked for
/// do.
#[test]
fn dots_of_a_thin_line_keep_the_ink_of_its_own_width() {
    let out = drawn(page(
        "1 J [0.01 1.99] 0 d 0.5 w 0 50.5 m 100 50.5 l S",
        "",
        &[],
    ));
    // 0.01 + 0.5 * pi / 4 of a pixel in two, then a gap.
    for x in [20, 40, 62] {
        near(&out, x, 49, [154; 3]);
        near(&out, x + 1, 49, WHITE);
    }
}

/// The curve ends at its last control point and is tighter than the half width,
/// which kurbo strokes into NaN: the whole path went with it.
#[test]
fn a_stroke_with_a_curve_that_kurbo_cannot_expand_is_drawn() {
    let out = drawn(page(
        "1 j 5 w 1 0 0 RG 20 70 m 80 70 l \
         22.75 48.063 m 22.75 45.812 24.875 46.337 y S",
        "",
        &[],
    ));
    near(&out, 50, 30, RED);
    near(&out, 23, 52, RED);
}

/// The control points are on one line and the curve turns back twice along it,
/// which kurbo strokes into NaN although it ends on neither of them.
#[test]
fn a_stroke_with_a_curve_that_turns_back_on_itself_is_drawn() {
    let out = drawn(page(
        "5 w 1 0 0 RG 20 70 m 80 70 l 50 40 m 34 40 38 40 37 40 c S",
        "",
        &[],
    ));
    near(&out, 50, 30, RED);
    near(&out, 43, 60, RED);
}

#[test]
fn a_tiling_pattern() {
    let cell = stream(
        "/PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 20 20] /XStep 20 /YStep 20 \
/Resources << >>",
        "1 0 0 rg 0 0 10 10 re f",
    );
    let out = drawn(page(
        "/Pattern cs /P scn 0 0 100 100 re f",
        "/Pattern << /P 5 0 R >>",
        &[cell],
    ));
    for x in [5, 45, 85] {
        near(&out, x, 95, RED);
        near(&out, x + 10, 95, WHITE);
        near(&out, x, 85, WHITE);
    }
}

#[test]
fn a_line_under_a_pixel_is_paler_by_its_width_and_no_paler_than_three_quarters() {
    for (width, grey) in [("0", 0), ("1", 0), ("0.9", 26), ("0.5", 64), ("0.004", 64)] {
        let out = drawn(page(&format!("{width} w 0 50.5 m 100 50.5 l S"), "", &[]));
        near(&out, 50, 49, [grey; 3]);
        near(&out, 50, 47, WHITE);
    }
}

/// A path that goes to a point and comes back by `h` inks its line once: the
/// coverage of its edges is not added up.
#[test]
fn a_closed_path_of_two_points_is_covered_once() {
    let line = |paint: &str| {
        let content = format!("1 w 10 50.25 m 90 50.25 l {paint}");
        drawn(page(&content, "", &[])).pixels
    };
    // How many pixels of two drawings differ, and the first of them.
    let differ = |a: Vec<u8>, b: Vec<u8>| {
        let pairs = a.chunks(4).zip(b.chunks(4)).enumerate();
        let mut other = pairs.filter(|(_, (a, b))| a != b);
        let first = other
            .next()
            .map(|(i, (a, b))| (i % 100, i / 100, a[0], b[0]));
        first.map(|first| (other.count() + 1, first))
    };
    assert_eq!(differ(line("h S"), line("S")), None);
    // Round joins give the ends that the closed path has. A line of a pixel
    // or less is drawn with bevels for them.
    assert_eq!(differ(line("4 w 1 j h S"), line("4 w 1 J S")), None);
}

#[test]
fn the_apple_logo_without_a_font_that_has_it_draws_nothing() {
    let font = "/Subtype /Type1 /BaseFont /Times-Roman \
/Encoding << /Differences [65 /apple /uni4E00] >>";
    let out = simple_text(font, "(A)");
    assert_eq!((out.gaps.as_slice(), dark(&out)), (&[][..], 0));
    // Any other character no font has keeps its box.
    let other = simple_text(font, "(B)");
    assert_eq!(other.gaps, [Gap::Font]);
    assert!(dark(&other) > 0);
}

#[test]
fn a_page_the_tree_lists_and_that_cannot_be_read_keeps_its_place() {
    // Object 9 is not there: it is listed twice, and object 8 is a node with
    // children that cannot be read.
    let page_of = |content: u32| {
        format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents {content} 0 R >>")
    };
    let data = assemble(&[
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        "<< /Type /Pages /Kids [3 0 R 9 0 R 5 0 R 9 0 R 8 0 R] /Count 5 >>".to_string(),
        page_of(4),
        stream("", "1 0 0 rg 0 0 100 100 re f"),
        page_of(6),
        stream("", "0 0 0 rg 0 0 100 100 re f"),
        "<< >>".to_string(),
        "<< /Type /Pages /Kids 9 0 R >>".to_string(),
    ]);
    let limits = DrawLimits::default();
    let pdf = load(data, None, &limits).unwrap();
    let document = Document::new(&pdf, limits.clone());
    assert_eq!(document.page_count(), 5);
    for lost in [1, 3, 4] {
        assert_eq!(document.page_size(lost), Some([100.0, 100.0]));
        assert!(document.page_transform(lost).is_some());
        let scene = document.scene(lost, Use::Screen).unwrap();
        assert_eq!(scene.gaps, [Gap::PageLost]);
        assert!(scene.ops.is_empty());
        assert_eq!(document.text(lost).unwrap().gaps, [Gap::PageLost]);
    }
    let scene = document.scene(2, Use::Screen).unwrap();
    assert_eq!(scene.gaps, []);
    assert!(!scene.ops.is_empty());
    assert!(document.scene(5, Use::Screen).is_err());
    // The reader of the pages in the order they are first listed.
    let pages = pdf.pages();
    let numbers: Vec<_> = pages.numbered().map(|(n, _)| n).collect();
    assert_eq!(numbers, [0, 2]);
}

/// The pages are then looked for among the objects, and with none the file is
/// refused.
#[test]
fn a_page_tree_whose_every_page_is_lost_is_not_followed() {
    let file = |page: &str| {
        assemble(&[
            "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
            "<< /Type /Pages /Kids [8 0 R 9 0 R] /Count 2 >>".to_string(),
            page.to_string(),
            stream("", "1 0 0 rg 0 0 100 100 re f"),
        ])
    };
    let limits = DrawLimits::default();
    let page = "<< /Type /Page /MediaBox [0 0 100 100] /Contents 4 0 R >>";
    let pdf = load(file(page), None, &limits).unwrap();
    let document = Document::new(&pdf, limits.clone());
    assert_eq!(document.page_count(), 1);
    assert_eq!(document.scene(0, Use::Screen).unwrap().gaps, []);
    assert!(matches!(
        load(file("<< >>"), None, &limits),
        Err(OpenError::Damaged)
    ));
}

#[test]
fn a_thin_line_of_a_pattern_is_a_pixel_wide() {
    for (width, ink) in [("0", BLACK), ("0.004", [64; 3])] {
        let cell = stream(
            "/PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 20 20] /XStep 20 /YStep 20 \
/Resources << >>",
            &format!("{width} w 0 10.5 m 20 10.5 l S"),
        );
        let out = drawn(page(
            "/Pattern cs /P scn 0 0 100 100 re f",
            "/Pattern << /P 5 0 R >>",
            &[cell],
        ));
        for x in [5, 55] {
            near(&out, x, 89, ink);
            near(&out, x, 85, WHITE);
        }
    }
}

#[test]
fn a_thin_line_under_an_uneven_scale_is_a_pixel_wide_both_ways() {
    for (scale, corner, below, across) in [
        ("50 0 0 1", ".2 10.5", ".2 80.5", "1.8 80.5"),
        ("1 0 0 50", "10.5 .21", "10.5 1.61", "90.5 1.61"),
    ] {
        let out = drawn(page(
            &format!("{scale} 0 0 cm 0 w {corner} m {below} l {across} l S"),
            "",
            &[],
        ));
        near(&out, 50, 19, BLACK);
        near(&out, 50, 17, WHITE);
        near(&out, 50, 21, WHITE);
        assert!(at(&out, 10, 50)[0].min(at(&out, 9, 50)[0]) < 140, "{scale}");
        near(&out, 12, 50, WHITE);
    }
    // One with a width is as thin as the scale makes it.
    let out = drawn(page("50 0 0 .1 0 0 cm .02 w .2 805 m 1.8 805 l S", "", &[]));
    assert!(at(&out, 50, 19)[0] > 200);
}

/// Apple's writer gives a form without bounds such a box.
#[test]
fn a_form_whose_box_is_past_any_number_is_not_clipped() {
    let far = format!("8{}", "9".repeat(307));
    let form = stream(
        &format!("/Type /XObject /Subtype /Form /BBox [-{far} -{far} {far} {far}]"),
        "1 0 0 rg 10 10 80 80 re f",
    );
    let out = drawn(page(
        "2 0 0 2 0 0 cm .5 0 0 .5 0 0 cm /F Do",
        "/XObject << /F 5 0 R >>",
        &[form],
    ));
    near(&out, 50, 50, RED);
    near(&out, 5, 50, WHITE);
}

#[test]
fn a_soft_mask_that_gives_no_height_is_as_high_as_the_picture() {
    let picture = stream(
        "/Type /XObject /Subtype /Image /Width 2 /Height 2 /BitsPerComponent 8 \
/ColorSpace /DeviceGray /SMask 6 0 R /Filter /ASCIIHexDecode",
        "00000000>",
    );
    let mask = stream(
        "/Type /XObject /Subtype /Image /Width 2 /Height /None /BitsPerComponent 8 \
/ColorSpace /DeviceGray /Filter /ASCIIHexDecode",
        "FF00FF00>",
    );
    let out = drawn(page(
        "100 0 0 100 0 0 cm /I Do",
        "/XObject << /I 5 0 R >>",
        &[picture, mask],
    ));
    near(&out, 10, 50, BLACK);
    near(&out, 90, 50, WHITE);
}

#[test]
fn a_symbol_font_that_is_not_in_the_file_is_drawn_from_its_codes() {
    let shown = |font: &str, code: &str| {
        let font = format!("/Font << /F << /Type /Font /Subtype /TrueType {font} >> >>");
        drawn(page(
            &format!("BT /F 80 Tf 10 20 Td <{code}> Tj ET"),
            &font,
            &[],
        ))
    };
    let dingbat = |code: &str| shown("/BaseFont /ZapfDingbats", code);
    // A ticked box, an empty one and a pointing hand, whatever the encoding.
    for (code, like) in [("FE", "34"), ("A8", "6F"), ("46", "2B")] {
        for font in ["/Wingdings", "/Wingdings-Regular", "/ABCDEF+Wingdings,Bold"] {
            let font = format!("/BaseFont {font} /Encoding /MacRomanEncoding");
            let out = shown(&font, code);
            assert_eq!(out.gaps, [], "{font} {code}");
            assert!(dark(&out) > 100, "{font} {code}");
            assert_eq!(out.pixels, dingbat(like).pixels, "{font} {code}");
        }
    }
    // WinAnsi has a bullet at the codes it leaves out, Symbol nothing.
    let bullet = shown("/BaseFont /Symbol /Encoding /WinAnsiEncoding", "7F");
    assert!(dark(&bullet) > 100);
    assert_eq!(bullet.pixels, shown("/BaseFont /Symbol", "B7").pixels);
}

#[test]
fn a_dashed_line_far_longer_than_the_page() {
    // A dash from 0 to 20 every 40, whatever the distance it starts at.
    let line = |from: &str| {
        drawn(page(
            &format!("[20] 0 d 10 w {from} 50 m 2000000000 50 l S"),
            "",
            &[],
        ))
    };
    for out in [line("0"), line("-4000000")] {
        for x in [10, 50, 90] {
            near(&out, x, 50, BLACK);
        }
        for x in [30, 70] {
            near(&out, x, 50, WHITE);
        }
    }
}

#[test]
fn the_dashes_of_a_rectangle_start_where_its_path_does() {
    // From the right end of the lower side, going left.
    let out = drawn(page(
        "[20] 0 d 4 w 90 10 m 10 10 l 10 90 l 90 90 l h S",
        "",
        &[],
    ));
    near(&out, 80, 90, BLACK);
    near(&out, 60, 90, WHITE);
}

#[test]
fn a_reduced_picture_is_filtered_once() {
    // Six samples in two and a half pixels from the middle of one, stretched to
    // the three they touch: two samples each, filtered no further.
    let picture = stream(
        "/Subtype /Image /Width 6 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8 \
/Filter /ASCIIHexDecode",
        "0000ffff0000>",
    );
    let out = drawn(page(
        "2.5 0 0 1 10.5 50 cm /I Do",
        "/XObject << /I 5 0 R >>",
        &[picture],
    ));
    near(&out, 10, 49, BLACK);
    near(&out, 11, 49, WHITE);
    near(&out, 12, 49, BLACK);
    near(&out, 13, 49, WHITE);
}

#[test]
fn a_reduced_picture_is_stretched_to_the_pixels_no_clip_cuts() {
    // As below without the clip, and with a clip far from the picture: the top
    // row's 2.09 samples are half the dark one.
    let rows = format!("{}{}>", "00", "ff".repeat(22));
    let picture = stream(
        "/Subtype /Image /Width 1 /Height 23 /ColorSpace /DeviceGray /BitsPerComponent 8 \
/Filter /ASCIIHexDecode",
        &rows,
    );
    for clip in ["", "5 75 20 25 re W n"] {
        let out = drawn(page(
            &format!("{clip} 1 0 0 10 10 80.53 cm /I Do"),
            "/XObject << /I 5 0 R >>",
            std::slice::from_ref(&picture),
        ));
        let top = at(&out, 10, 9)[0];
        assert!((125..140).contains(&top), "{clip}: {top}");
    }
}

#[test]
fn the_outer_row_of_a_reduced_picture_is_left_under_a_clip_at_its_edge() {
    // A dark first row, 23 rows in 10 pixels from 9.47 down, clipped to the
    // picture's own box. The top pixel is 0.53 picture, most of it the dark row.
    let rows = format!("{}{}>", "00", "ff".repeat(22));
    let picture = stream(
        "/Subtype /Image /Width 1 /Height 23 /ColorSpace /DeviceGray /BitsPerComponent 8 \
/Filter /ASCIIHexDecode",
        &rows,
    );
    let out = drawn(page(
        "10 80.53 1 10 re W n 1 0 0 10 10 80.53 cm /I Do",
        "/XObject << /I 5 0 R >>",
        &[picture],
    ));
    let top = at(&out, 10, 9)[0];
    assert!(top < 165, "{top}");
}

/// A stencil keeps its place: stretched to the pixels it touches, its middle
/// third would fill one of them.
#[test]
fn a_reduced_stencil_is_not_stretched_to_whole_pixels() {
    let stencil = stream(
        "/Subtype /Image /Width 6 /Height 1 /ImageMask true /Filter /ASCIIHexDecode",
        "cc>",
    );
    let out = drawn(page(
        "2.5 0 0 1 10.45 50 cm /I Do",
        "/XObject << /I 5 0 R >>",
        &[stencil],
    ));
    let middle = at(&out, 11, 49)[0];
    assert!((20..235).contains(&middle), "{middle}");
}

/// A quarter turn and a mirror put each sample in its pixel.
#[test]
fn a_turned_picture_is_put_on_the_pixels() {
    let picture = stream(
        "/Subtype /Image /Width 3 /Height 1 /ColorSpace /DeviceRGB /BitsPerComponent 8 \
/Filter /ASCIIHexDecode",
        "ff000000ff000000ff>",
    );
    // The picture's first sample is at the low end of each.
    for (matrix, columns) in [("0 3 -1 0 16.25 50.25", false), ("-3 0 0 1 13.25 50", true)] {
        let out = drawn(page(
            &format!("{matrix} cm /I Do"),
            "/XObject << /I 5 0 R >>",
            std::slice::from_ref(&picture),
        ));
        for (i, colour) in [RED, GREEN, BLUE].into_iter().enumerate() {
            if columns {
                near(&out, 12 - i, 49, colour);
            } else {
                near(&out, 15, 49 - i, colour);
            }
        }
    }
}

/// Curves, widths and scales far past what a page can show. What is drawn of
/// most of them is not checked, only that they end, and in little memory.
#[test]
fn curves_with_numbers_of_any_size() {
    for v in ["1000000000", "1000000000000000", "99999999999999999999"] {
        for content in [
            format!("10 10 m {v} 40 50 60 90 10 c f"),
            format!("10 10 m {v} {v} -{v} 60 90 10 c 20 w S"),
            format!("10 10 m {v} {v} -{v} 60 90 10 c [3 {v}] 0 d 2 w 1 J S"),
            format!("10 10 m {v} {v} -{v} 60 90 10 c [{v}] 5 d 2 w S"),
            format!("10 10 m {v} {v} -{v} 60 90 10 c W n 0 0 100 100 re f"),
            format!("{v} w 1 J 1 j 10 10 m 50 60 l 90 10 l S"),
            format!("{v} w 1 J 1 j 10 10 m 50 60 70 20 90 10 c S"),
            format!("{v} 0 0 {v} 0 0 cm 0 0 m 1 4 5 6 9 1 c f"),
            format!("{v} 0 0 {v} 0 0 cm 1 J 0 0 m 1 4 5 6 9 1 c S"),
            format!("BT /F {v} Tf 1 Tr (S) Tj ET"),
            format!("BT /F {v} Tf (S) Tj ET"),
        ] {
            drawn_with(
                page(
                    &content,
                    "/Font << /F << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >>",
                    &[],
                ),
                DrawLimits::default(),
                None,
            );
        }
    }
    // The curve leaves the page through the left edge and comes back.
    let out = drawn(page(
        "50 90 m -4000000000 90 -4000000000 10 50 10 c 1 0 0 rg f",
        "",
        &[],
    ));
    near(&out, 25, 50, RED);
    near(&out, 25, 5, WHITE);
    near(&out, 75, 50, WHITE);
}

#[test]
fn a_line_far_wider_than_the_page() {
    for v in ["100000", "1000000000", "99999999999999999999"] {
        for content in [
            format!("{v} w 1 J 1 j 1 0 0 RG 10 10 m 50 60 70 20 90 10 c 50 50 l S"),
            // One dash.
            format!("{v} w 1 J 1 j [{v} 1] 0 d 1 0 0 RG 10 10 m 90 10 l 50 90 l S"),
        ] {
            let out = drawn(page(&content, "", &[]));
            near(&out, 5, 5, RED);
            near(&out, 95, 95, RED);
        }
        // A letter as wide, stroked.
        drawn_with(
            page(
                &format!("{v} w 1 j BT /F 500 Tf 5 Tr 1000000000 0 0 1 0 90 Tm (B8) Tj ET f"),
                "/Font << /F << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >>",
                &[],
            ),
            DrawLimits::default(),
            None,
        );
    }
    // The edge of one 20,000 wide is where it should be: the middle of the page.
    let out = drawn(page(
        "20000 w 1 j 1 0 0 RG 10050 -500 m 10050 50 l 10050 900 l S",
        "",
        &[],
    ));
    near(&out, 25, 50, WHITE);
    near(&out, 75, 50, RED);
}

#[test]
fn a_tiling_pattern_whose_cell_is_far_larger_than_what_it_draws() {
    let cell = stream(
        "/PatternType 1 /PaintType 1 /TilingType 1 /BBox [-2000000000 -20 2000000000 20] \
/XStep 20 /YStep 20 /Resources << >>",
        // The second reaches into the step above.
        "1 0 0 rg 0 0 10 10 re f 0 0 1 rg 10 -10 10 10 re f",
    );
    let data = page(
        "/Pattern cs /P scn 0 0 100 100 re f",
        "/Pattern << /P 5 0 R >>",
        &[cell],
    );
    let limits = limits(|l| l.max_page_time = Some(Duration::from_secs(5)));
    let out = drawn_with(data, limits, None);
    assert_eq!(out.gaps, []);
    for x in [5, 45, 85] {
        near(&out, x, 95, RED);
        near(&out, x + 10, 85, BLUE);
        near(&out, x + 10, 95, WHITE);
        near(&out, x, 85, WHITE);
    }
}

#[test]
fn a_pattern_that_does_not_load_paints_nothing() {
    // A mesh shading that is no stream.
    let broken = "<< /PatternType 2 /Shading << /ShadingType 6 /ColorSpace /DeviceRGB >> >>";
    let data = page(
        "/P scn /P SCN 20 w 0 0 100 100 re B",
        "/Pattern << /P 5 0 R >>",
        &[broken.to_string()],
    );
    let out = drawn_with(data, DrawLimits::default(), None);
    assert_eq!(out.gaps, [Gap::Skipped]);
    near(&out, 5, 50, WHITE);
    near(&out, 50, 50, WHITE);
}

#[test]
fn a_pattern_after_one_that_does_not_load_keeps_its_colour_space() {
    let broken = "<< /PatternType 2 /Shading << /ShadingType 6 /ColorSpace /DeviceRGB >> >>";
    let cell = stream(
        "/PatternType 1 /PaintType 2 /TilingType 1 /BBox [0 0 100 100] /XStep 100 /YStep 100 \
/Resources << >>",
        "0 0 100 100 re f",
    );
    let data = page(
        "/C cs /C CS 0 0 1 /P scn 0 0 1 /P SCN 0 0 1 /U scn 0 0 1 /U SCN \
0 0 50 100 re f 40 w 80 0 m 80 100 l S",
        "/ColorSpace << /C [/Pattern /DeviceRGB] >> /Pattern << /P 5 0 R /U 6 0 R >>",
        &[broken.to_string(), cell],
    );
    let out = drawn_with(data, DrawLimits::default(), None);
    assert_eq!(out.gaps, [Gap::Skipped]);
    near(&out, 25, 50, [0, 0, 255]);
    near(&out, 80, 50, [0, 0, 255]);
}

#[test]
fn a_shading_in_the_pattern_space_is_passed_over() {
    let shading = "<< /ShadingType 2 /ColorSpace /Pattern /Coords [0 0 100 0] \
/Function << /FunctionType 2 /Domain [0 1] /C0 [0] /C1 [0] /N 1 >> >>";
    let data = page("/S sh", "/Shading << /S 5 0 R >>", &[shading.to_string()]);
    let out = drawn_with(data, DrawLimits::default(), None);
    assert_eq!(out.gaps, [Gap::Skipped]);
    near(&out, 50, 50, WHITE);
}

#[test]
fn a_stencil_with_a_lone_decode_of_one_is_inverted() {
    let stencil = stream(
        "/Type /XObject /Subtype /Image /Width 2 /Height 1 /ImageMask true /Decode [1] \
/Filter /ASCIIHexDecode",
        "40>",
    );
    let out = drawn(page(
        "q 100 0 0 100 0 0 cm /S Do Q",
        "/XObject << /S 5 0 R >>",
        &[stencil],
    ));
    near(&out, 25, 50, WHITE);
    near(&out, 75, 50, BLACK);
}

/// A tiling cell of 1.28 pixels with a stencil of 0.15 in it: a fill with it is
/// all but white.
#[test]
fn a_stencil_under_a_pixel_both_ways_covers_only_its_share() {
    let cell = stream(
        "/PatternType 1 /PaintType 2 /TilingType 1 /BBox [0 0 8 8] /XStep 8 /YStep 8 \
/Matrix [0.16 0 0 0.16 0 0] /Resources << >>",
        "q 0.96 0 0 0.96 0 0 cm BI /IM true /W 1 /H 1 /BPC 1 /F /AHx ID 00> EI Q",
    );
    let out = drawn(page(
        "/C cs 1 0 0 /P scn 0 0 100 100 re f",
        "/ColorSpace << /C [/Pattern /DeviceRGB] >> /Pattern << /P 5 0 R >>",
        &[cell],
    ));
    let [r, g, b] = at(&out, 50, 50);
    assert!(r == 255 && g > 240 && b > 240, "{:?}", [r, g, b]);
}

/// Grey under a group that holds a red square blended with Multiply.
fn blended_group(isolated: bool, alpha: f32) -> Vec<u8> {
    let form = stream(
        &format!(
            "/Type /XObject /Subtype /Form /BBox [0 0 100 100] \
/Group << /S /Transparency /I {isolated} >> \
/Resources << /ExtGState << /M << /BM /Multiply >> >> >>"
        ),
        "/M gs 1 0 0 rg 0 0 100 100 re f",
    );
    page(
        "0.5 g 0 0 100 100 re f q /A gs /F Do Q",
        &format!("/XObject << /F 5 0 R >> /ExtGState << /A << /ca {alpha} >> >>"),
        &[form],
    )
}

#[test]
fn isolated_and_non_isolated_groups() {
    near(&drawn(blended_group(false, 1.0)), 50, 50, [128, 0, 0]);
    near(&drawn(blended_group(true, 1.0)), 50, 50, RED);
    near(&drawn(blended_group(false, 0.5)), 50, 50, [128, 64, 64]);
    near(&drawn(blended_group(true, 0.5)), 50, 50, [192, 64, 64]);
}

/// Half-transparent red, then half-transparent blue over part of it, in a group.
fn overlapping(isolated: bool, knockout: bool) -> Vec<u8> {
    let form = stream(
        &format!(
            "/Type /XObject /Subtype /Form /BBox [0 0 100 100] \
/Group << /S /Transparency /I {isolated} /K {knockout} >> \
/Resources << /ExtGState << /H << /ca 0.5 >> >> >>"
        ),
        "/H gs 1 0 0 rg 0 0 70 100 re f 0 0 1 rg 30 0 70 100 re f",
    );
    page("/F Do", "/XObject << /F 5 0 R >>", &[form])
}

#[test]
fn knockout_groups() {
    for isolated in [false, true] {
        near(&drawn(overlapping(isolated, false)), 50, 50, [128, 64, 191]);
        let out = drawn(overlapping(isolated, true));
        near(&out, 50, 50, [128, 128, 255]);
        near(&out, 10, 50, [255, 128, 128]);
    }
}

/// Red all over, then an element over part of it, in a knockout group.
fn knockout_over_red(element: &str, resources: &str, extra: &[String]) -> Vec<u8> {
    let form = stream(
        &format!(
            "/Type /XObject /Subtype /Form /BBox [0 0 100 100] \
/Group << /S /Transparency /I true /K true >> \
/Resources << /ExtGState << /H << /ca 0.5 >> /O << /ca 1 >> >> {resources} >>"
        ),
        &format!("/H gs 1 0 0 rg 0 0 100 100 re f {element}"),
    );
    let mut objects = vec![form];
    objects.extend_from_slice(extra);
    page("/F Do", "/XObject << /F 5 0 R >>", &objects)
}

/// Each of the 2,000 elements is a group, which a knockout group draws apart.
#[test]
fn an_element_of_a_knockout_group_is_drawn_on_its_own_box() {
    let mark = stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 2 2] /Group << /S /Transparency >>",
        "0 g 0 0 2 2 re f",
    );
    let marks: String = (0..2000)
        .map(|i| {
            let (x, y) = ((i % 50) * 2, (i / 50) * 2);
            format!("q 1 0 0 1 {x} {y} cm /N Do Q ")
        })
        .collect();
    let data = knockout_over_red(&marks, "/XObject << /N 6 0 R >>", &[mark]);
    crate::draw::FLUSHED.set(0);
    let out = drawn(data);
    // A mark is half black on the paper, with no red under it.
    near(&out, 1, 99, [127, 127, 127]);
    near(&out, 50, 5, [255, 128, 128]);
    let page = u64::from(out.width) * u64::from(out.height);
    let flushed = crate::draw::FLUSHED.get();
    // A few surfaces of 12 by 12 pixels a mark, not of the page.
    assert!(
        flushed > 0 && flushed < 200 * page,
        "{flushed} pixels for a page of {page}"
    );
}

#[test]
fn a_knockout_group_drawn_in_a_buffer_knocks_out() {
    // The nested group blends and is not isolated, so both need a buffer.
    let nested = stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 10 10] \
/Group << /S /Transparency >> \
/Resources << /ExtGState << /M << /BM /Multiply >> >> >>",
        "/M gs 0 g 0 0 10 10 re f",
    );
    let data = knockout_over_red(
        "0 0 1 rg 30 0 70 100 re f /N Do",
        "/XObject << /N 6 0 R >>",
        &[nested],
    );
    let out = drawn(data);
    near(&out, 50, 50, [128, 128, 255]);
    // The group replaces the red under it.
    near(&out, 5, 95, [128, 128, 128]);
}

#[test]
fn a_group_in_a_knockout_group_replaces_what_is_under_it() {
    // Two half-transparent squares that overlap: they lie on each other, and
    // the group on nothing.
    for attributes in ["/I true", ""] {
        let nested = stream(
            &format!(
                "/Type /XObject /Subtype /Form /BBox [0 0 100 100] \
/Group << /S /Transparency {attributes} >> \
/Resources << /ExtGState << /H << /ca 0.5 >> >> >>"
            ),
            "/H gs 0 g 0 0 40 100 re f 0 0 1 rg 20 0 40 100 re f",
        );
        let data = knockout_over_red("/O gs /N Do", "/XObject << /N 6 0 R >>", &[nested]);
        let out = drawn(data);
        near(&out, 10, 50, [128, 128, 128]);
        near(&out, 30, 50, [64, 64, 191]);
        near(&out, 50, 50, [128, 128, 255]);
        near(&out, 80, 50, [255, 128, 128]);
    }
}

/// `content` in a group over a yellow page.
fn group_over_yellow(group: &str, state: &str, content: &str, extra: &[String]) -> Drawn {
    let form = stream(
        &format!(
            "/Type /XObject /Subtype /Form /BBox [0 0 100 100] \
/Group << /S /Transparency {group} >> \
/Resources << /XObject << /N 6 0 R >> \
/ExtGState << /M << /BM /Multiply >> /H << /ca 0.5 >> >> >>"
        ),
        content,
    );
    let mut objects = vec![form];
    objects.extend_from_slice(extra);
    drawn(page(
        "1 1 0 rg 0 0 100 100 re f /S gs /F Do",
        &format!("/XObject << /F 5 0 R >> /ExtGState << /S << {state} >> >>"),
        &objects,
    ))
}

#[test]
fn the_elements_of_a_knockout_group_blend_with_what_is_under_it() {
    let content = "1 0 0 rg 0 0 50 100 re f /M gs 0 1 1 rg 0 0 100 100 re f";
    let out = group_over_yellow("/K true", "", content, &[]);
    near(&out, 25, 50, [0, 255, 0]);
    near(&out, 75, 50, [0, 255, 0]);
    // Half of it.
    let out = group_over_yellow("/K true", "/ca 0.5", content, &[]);
    near(&out, 25, 50, [128, 255, 0]);
    // Isolated, there is nothing to blend with.
    let out = group_over_yellow("/I true /K true", "", content, &[]);
    near(&out, 25, 50, [0, 255, 255]);
}

#[test]
fn a_group_in_a_knockout_group_blends_with_what_is_under_that_one() {
    let nested = |isolated: bool| {
        stream(
            &format!(
                "/Type /XObject /Subtype /Form /BBox [0 0 100 100] \
/Group << /S /Transparency /I {isolated} >> \
/Resources << /ExtGState << /M << /BM /Multiply >> >> >>"
            ),
            "/M gs 0 1 1 rg 0 0 60 100 re f 1 0 1 rg 40 0 60 100 re f",
        )
    };
    let content = "1 0 0 rg 0 0 100 100 re f /N Do";
    let out = group_over_yellow("/K true", "", content, &[nested(false)]);
    near(&out, 20, 50, [0, 255, 0]);
    near(&out, 50, 50, BLACK);
    near(&out, 80, 50, RED);
    let out = group_over_yellow("/K true", "", content, &[nested(true)]);
    near(&out, 20, 50, [0, 255, 255]);
    near(&out, 50, 50, BLUE);
}

#[test]
fn a_stencil_in_a_knockout_group_blends_where_it_covers() {
    // The left half is painted.
    let stencil = stream(
        "/Type /XObject /Subtype /Image /Width 2 /Height 1 /ImageMask true \
/Filter /ASCIIHexDecode",
        "40>",
    );
    let content = "1 0 0 rg 0 0 100 100 re f /M gs 0 1 1 rg q 100 0 0 100 0 0 cm /N Do Q";
    let out = group_over_yellow("/K true", "", content, &[stencil]);
    near(&out, 25, 50, [0, 255, 0]);
    near(&out, 75, 50, RED);
}

#[test]
fn a_group_that_blends_and_holds_what_blends() {
    // The group's own colour is cyan, without the yellow it was drawn on.
    let content = "/M gs 0 1 1 rg 0 0 100 100 re f";
    let out = group_over_yellow("", "/BM /Difference", content, &[]);
    // |yellow - (yellow x cyan)|
    near(&out, 50, 50, RED);
    let out = group_over_yellow("", "/BM /Difference", &format!("/H gs {content}"), &[]);
    // Half over yellow gives the same colour, at half the alpha.
    near(&out, 50, 50, [255, 128, 0]);
}

#[test]
fn a_stencil_erases_only_what_it_covers() {
    // The left half is painted.
    let stencil = stream(
        "/Type /XObject /Subtype /Image /Width 2 /Height 1 /ImageMask true \
/Filter /ASCIIHexDecode",
        "40>",
    );
    // At full opacity, where hayro's wrapper of the image is not a group.
    let out = drawn(knockout_over_red(
        "/O gs 0 0 1 rg q 100 0 0 100 0 0 cm /S Do Q",
        "/XObject << /S 6 0 R >>",
        &[stencil],
    ));
    near(&out, 25, 50, BLUE);
    near(&out, 75, 50, [255, 128, 128]);
}

/// A page of `mark` written `times` times, `/A` being an axial shading, drawn
/// with no limit and with `spare` bytes over what its scene takes.
fn painted_many_times(mark: &str, times: usize, in_group: bool, spare: u64) -> (Drawn, Drawn) {
    let axial = "<< /ShadingType 2 /ColorSpace /DeviceRGB /Coords [0 0 100 0] \
/Function << /FunctionType 2 /Domain [0 1] /C0 [1 0 0] /C1 [0 0 1] /N 1 >> >>";
    let content = mark.repeat(times);
    let resources = format!("/Shading << /A {axial} >>");
    let data = if in_group {
        let form = stream(
            &format!(
                "/Type /XObject /Subtype /Form /BBox [0 0 100 100] \
/Group << /S /Transparency >> /Resources << {resources} >>"
            ),
            &content,
        );
        page(
            "/H gs /G Do",
            "/ExtGState << /H << /ca 0.5 >> >> /XObject << /G 5 0 R >>",
            &[form],
        )
    } else {
        page(&content, &resources, &[])
    };
    let pdf = load(data, None, &DrawLimits::default()).unwrap();
    let document = Document::new(&pdf, DrawLimits::default());
    let scene = document.scene(0, Use::Screen).unwrap();
    let view = View::page(scene.size, 1.0);
    let at = |max: Option<u64>| {
        let limits = limits(|l| l.max_scene_bytes = max);
        draw(&scene, &view, &limits, &|| false).unwrap()
    };
    (at(None), at(Some(scene.bytes + spare)))
}

#[test]
fn what_the_rasterizer_builds_for_paints_is_held_to_the_scene_limit() {
    // Outside a group what was painted is drawn and let go, to the same pixels.
    let (whole, held) = painted_many_times("/A sh ", 300, false, 256 << 10);
    assert_eq!(held.gaps, []);
    assert_eq!(held.pixels, whole.pixels);
    // In a group nothing can be let go before the group ends: the gradient
    // tables, then the commands alone.
    for (mark, spare) in [("/A sh ", 256 << 10), ("0 0 100 100 re f ", 64 << 10)] {
        let (whole, held) = painted_many_times(mark, 300, true, spare);
        assert_eq!(whole.gaps, []);
        assert_eq!(held.gaps, [Gap::SceneSize], "{mark}");
    }
}

#[test]
fn glyph_shapes_are_held_to_the_scene_limit() {
    let font = "/Font << /F << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >>";
    let data = page("BT /F 20 Tf 10 20 Td (ABCDEFG) Tj ET", font, &[]);
    let pdf = load(data, None, &DrawLimits::default()).unwrap();
    let document = Document::new(&pdf, DrawLimits::default());
    let scene = document.scene(0, Use::Screen).unwrap();
    let held = |max: Option<u64>| {
        let limits = limits(|l| l.max_scene_bytes = max);
        for scale in 1..=10 {
            let view = View::page(scene.size, f64::from(scale) * 0.5);
            draw(&scene, &view, &limits, &|| false).unwrap();
        }
        scene.cached_bytes()
    };
    assert!(held(Some(2_000)) <= 2_000);
    assert!(held(None) > 2_000);
}

#[test]
fn a_page_drawn_in_bands_and_tiles_is_the_page_drawn_at_once() {
    let axial = "<< /ShadingType 2 /ColorSpace /DeviceRGB /Coords [0 0 100 100] \
/Function << /FunctionType 2 /Domain [0 1] /C0 [1 0 0] /C1 [0 0 1] /N 1 >> >>";
    let function = stream(
        "/FunctionType 4 /Domain [0 100 0 100] /Range [0 1]",
        "{ pop 100 div }",
    );
    let planar = "<< /ShadingType 1 /ColorSpace /DeviceGray /Domain [0 100 0 100] \
/Function 5 0 R >>";
    let cell = stream(
        "/PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 7 7] /XStep 7 /YStep 7 \
/Resources << >>",
        "1 0 0 rg 0 0 3 3 re f",
    );
    let image = stream(
        "/Type /XObject /Subtype /Image /Width 2 /Height 2 /ColorSpace /DeviceRGB \
/BitsPerComponent 8 /Interpolate true /Filter /ASCIIHexDecode",
        "ff0000 00ff00 0000ff 000000>",
    );
    let mask = stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 100 100] \
/Group << /S /Transparency /CS /DeviceGray >> /Resources << >>",
        "0.6 g 0 0 100 60 re f",
    );
    let group = stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 100 100] \
/Group << /S /Transparency >> \
/Resources << /ExtGState << /M << /BM /Multiply >> >> >>",
        "/M gs 0.5 g 20 20 60 60 re f",
    );
    let content = "q 0 0 100 50 re W n /A sh Q q 0 50 50 50 re W n /P sh Q \
/Pattern cs /T scn 50 50 m 100 70 l 60 100 l h f \
q 30 0 0 30 5.3 5.7 cm /I Do Q /G gs 1 0 1 rg 3.5 33 93 21 re f /N gs \
3 w 0 0 m 100 90 l 30 100 l S BT /F 23.5 Tf 4 40.5 Td (Hello, bands) Tj ET /B Do";
    let resources = "/Shading << /A 6 0 R /P 7 0 R >> /Pattern << /T 8 0 R >> \
/XObject << /I 9 0 R /B 11 0 R >> \
/ExtGState << /G << /SMask << /S /Luminosity /G 10 0 R >> >> /N << /SMask /None >> >> \
/Font << /F << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >>";
    let data = page(
        content,
        resources,
        &[
            function,
            axial.to_string(),
            planar.to_string(),
            cell,
            image,
            mask,
            group,
        ],
    );
    let pdf = load(data, None, &DrawLimits::default()).unwrap();
    let document = Document::new(&pdf, DrawLimits::default());
    let scene = document.scene(0, Use::Screen).unwrap();
    let limits = DrawLimits::default();
    for scale in [1.0, 2.37] {
        let page = PageView::new(scene.size, scale);
        let whole = draw(&scene, &View::page(scene.size, scale), &limits, &|| false).unwrap();
        let mut pieces = Vec::new();
        let mut bands = 0;
        let gaps = in_tiles(
            &scene,
            &page,
            &limits,
            &|| false,
            &mut |rows| {
                bands += 1;
                pieces.extend_from_slice(rows);
                true
            },
            64,
            page.width * 12,
        )
        .unwrap();
        assert!(bands > 5);
        assert_eq!(gaps, whole.gaps);
        let differ: Vec<(usize, usize)> = pieces
            .as_chunks::<4>()
            .0
            .iter()
            .zip(whole.pixels.as_chunks::<4>().0)
            .enumerate()
            .filter(|(_, (a, b))| a.iter().zip(*b).any(|(&a, &b)| a.abs_diff(b) > 1))
            .map(|(i, _)| (i % page.width as usize, i / page.width as usize))
            .collect();
        assert_eq!(pieces.len(), whole.pixels.len());
        assert!(
            differ.is_empty(),
            "{scale}: {:?}",
            &differ[..differ.len().min(20)]
        );
    }
}

#[test]
fn a_soft_mask() {
    // Luminosity: the left half of the mask is white.
    let mask = stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 100 100] \
/Group << /S /Transparency /CS /DeviceGray >> /Resources << >>",
        "1 g 0 0 50 100 re f",
    );
    let out = drawn(page(
        "/G gs 1 0 0 rg 0 0 100 100 re f",
        "/ExtGState << /G << /SMask << /S /Luminosity /G 5 0 R >> >> >>",
        &[mask],
    ));
    near(&out, 25, 50, RED);
    near(&out, 75, 50, WHITE);
}

#[test]
fn layers_hidden_by_default_and_by_the_view() {
    let catalog = "/OCProperties << /OCGs [5 0 R 6 0 R] /D << /OFF [6 0 R] >> >>";
    let data = || {
        pdf(
            catalog,
            "/OC /a BDC 1 0 0 rg 0 0 50 100 re f EMC /OC /b BDC 0 0 1 rg 50 0 50 100 re f EMC",
            "/Properties << /a 5 0 R /b 6 0 R >>",
            &[
                "<< /Type /OCG /Name (a) >>".to_string(),
                "<< /Type /OCG /Name (b) >>".to_string(),
            ],
        )
    };
    let out = drawn(data());
    near(&out, 25, 50, RED);
    near(&out, 75, 50, WHITE);
    let first = HashSet::from([crate::draw::LayerId(5, 0)]);
    let out = drawn_with(data(), DrawLimits::default(), Some(first));
    near(&out, 25, 50, WHITE);
    near(&out, 75, 50, BLUE);
}

/// A layer for the screen only, and one for print only.
#[test]
fn layers_follow_what_the_page_is_drawn_for() {
    let usage = |view: &str, print: &str| {
        format!(
            "<< /Type /OCG /Name (l) /Usage << /View << /ViewState /{view} >> \
/Print << /PrintState /{print} >> >> >>"
        )
    };
    let data = pdf(
        "/OCProperties << /OCGs [5 0 R 6 0 R] /D << /AS [\
<< /Event /View /Category [/View] /OCGs [5 0 R 6 0 R] >> \
<< /Event /Print /Category [/Print] /OCGs [5 0 R 6 0 R] >>] >> >>",
        "/OC /a BDC 1 0 0 rg 0 0 50 100 re f EMC /OC /b BDC 0 0 1 rg 50 0 50 100 re f EMC",
        "/Properties << /a 5 0 R /b 6 0 R >>",
        &[usage("ON", "OFF"), usage("OFF", "ON")],
    );
    let limits = DrawLimits::default();
    let pdf = load(data, None, &limits).unwrap();
    let document = Document::new(&pdf, limits.clone());
    for (use_, left, right) in [(Use::Screen, RED, WHITE), (Use::Print, WHITE, BLUE)] {
        let scene = document.scene(0, use_).unwrap();
        let out = draw(&scene, &View::page(scene.size, 1.0), &limits, &|| false).unwrap();
        near(&out, 25, 50, left);
        near(&out, 75, 50, right);
    }
}

#[test]
fn what_does_not_load_is_a_gap() {
    let out = drawn_with(
        page("BT /Missing 12 Tf (a) Tj ET /NoForm Do", "", &[]),
        DrawLimits::default(),
        None,
    );
    assert_eq!(out.gaps, [Gap::Font, Gap::Skipped]);
}

/// Forms inside each other as deep as the reader follows, the last of which
/// draws a glyph or a pattern, one level further.
#[test]
fn a_glyph_or_a_pattern_under_too_many_forms_is_a_gap() {
    let glyph = "BT /T 90 Tf (a) Tj ET";
    let pattern = "/Pattern cs /P scn 0 0 100 100 re f";
    for (last, forms, gaps) in [
        (glyph, 49, vec![]),
        (glyph, 50, vec![Gap::Skipped]),
        (pattern, 49, vec![]),
        (pattern, 50, vec![Gap::Skipped]),
    ] {
        let resources = "/Font << /T 5 0 R >> /Pattern << /P 7 0 R >>";
        let mut extra = vec![
            "<< /Type /Font /Subtype /Type3 /FontBBox [0 0 1 1] /FontMatrix [1 0 0 1 0 0] \
/CharProcs << /g 6 0 R >> /Encoding << /Differences [97 /g] >> /FirstChar 97 /LastChar 97 \
/Widths [1] >>"
                .to_string(),
            stream("", "1 0 d0 1 0 0 rg 0 0 1 1 re f"),
            stream(
                "/PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 100 100] /XStep 100 \
/YStep 100 /Resources << >>",
                "1 0 0 rg 0 0 100 100 re f",
            ),
        ];
        for i in 1..=forms {
            let (inner, content) = match i == forms {
                true => (resources.to_string(), last),
                false => (format!("/XObject << /X {} 0 R >>", 8 + i), "/X Do"),
            };
            extra.push(stream(
                &format!(
                    "/Type /XObject /Subtype /Form /BBox [0 0 100 100] /Resources << {inner} >>"
                ),
                content,
            ));
        }
        let file = page("/X Do", "/XObject << /X 8 0 R >>", &extra);
        let out = drawn_with(file, DrawLimits::default(), None);
        assert_eq!(out.gaps, gaps, "{last} in {forms} forms");
        near(&out, 50, 50, if gaps.is_empty() { RED } else { WHITE });
    }
}

#[test]
fn a_picture_drawn_smaller_is_averaged() {
    // Black, then three white, each half a point wide.
    let image = stream(
        "/Type /XObject /Subtype /Image /Width 4 /Height 1 /ColorSpace /DeviceGray \
/BitsPerComponent 8 /Filter /ASCIIHexDecode",
        "00ffffff>",
    );
    let out = drawn(page(
        "q 2 0 0 100 0 0 cm /I Do Q",
        "/XObject << /I 5 0 R >>",
        &[image],
    ));
    near(&out, 0, 50, [128, 128, 128]);
    near(&out, 1, 50, WHITE);
}

/// An image of two pixels in hex, drawn over the whole page.
fn two_pixels(dict: &str, data: &str) -> Drawn {
    let image = stream(
        &format!(
            "/Type /XObject /Subtype /Image /Width 2 /Height 1 {dict} /Filter /ASCIIHexDecode"
        ),
        &format!("{data}>"),
    );
    drawn(page(
        "q 100 0 0 100 0 0 cm /I Do Q",
        "/XObject << /I 5 0 R >>",
        &[image],
    ))
}

#[test]
fn pictures_of_every_depth_and_space() {
    let gray = |bits: u8, data: &str| {
        two_pixels(
            &format!("/ColorSpace /DeviceGray /BitsPerComponent {bits}"),
            data,
        )
    };
    for (bits, data) in [(2, "60"), (4, "5a"), (16, "5555aaaa")] {
        let out = gray(bits, data);
        near(&out, 20, 50, [85; 3]);
        near(&out, 80, 50, [170; 3]);
    }
    let out = gray(1, "40");
    near(&out, 20, 50, BLACK);
    near(&out, 80, 50, WHITE);
    let out = two_pixels(
        "/ColorSpace [/Indexed /DeviceRGB 1 <ff0000 00ff00>] /BitsPerComponent 8",
        "0100",
    );
    near(&out, 20, 50, GREEN);
    near(&out, 80, 50, RED);
    let out = two_pixels(
        "/ColorSpace /DeviceCMYK /BitsPerComponent 8",
        "00000000 000000ff",
    );
    near(&out, 20, 50, WHITE);
    let [r, g, b] = at(&out, 80, 50);
    assert!(r < 60 && g < 60 && b < 60, "{r} {g} {b}");
}

#[test]
fn a_mask_finer_than_its_picture_keeps_its_fineness() {
    let image = stream(
        "/Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceRGB \
/BitsPerComponent 8 /SMask 6 0 R /Filter /ASCIIHexDecode",
        "ff0000>",
    );
    let mask = stream(
        "/Type /XObject /Subtype /Image /Width 4 /Height 1 /ColorSpace /DeviceGray \
/BitsPerComponent 8 /Filter /ASCIIHexDecode",
        "ff00ff00>",
    );
    let out = drawn(page(
        "q 100 0 0 100 0 0 cm /I Do Q",
        "/XObject << /I 5 0 R >>",
        &[image, mask],
    ));
    for (x, want) in [(12, RED), (37, WHITE), (62, RED), (87, WHITE)] {
        near(&out, x, 50, want);
    }
}

#[test]
fn a_picture_cut_short_is_drawn_as_far_as_it_goes() {
    // Two rows of four.
    let image = stream(
        "/Type /XObject /Subtype /Image /Width 1 /Height 4 /ColorSpace /DeviceGray \
/BitsPerComponent 8 /Filter /ASCIIHexDecode",
        "0000>",
    );
    let data = page(
        "q 100 0 0 100 0 0 cm /I Do Q",
        "/XObject << /I 5 0 R >>",
        &[image],
    );
    let out = drawn_with(data, DrawLimits::default(), None);
    assert_eq!(out.gaps, [Gap::Picture]);
    near(&out, 50, 20, BLACK);
    near(&out, 50, 80, WHITE);
}

#[test]
fn a_picture_magnified_a_little_is_blended() {
    // Four columns of black and white, drawn half as wide again.
    let image = stream(
        "/Type /XObject /Subtype /Image /Width 4 /Height 2 /ColorSpace /DeviceGray \
/BitsPerComponent 8 /Filter /ASCIIHexDecode",
        "00ff00ff 00ff00ff>",
    );
    let out = drawn(page(
        "q 6 0 0 3 0 49 cm /I Do Q",
        "/XObject << /I 5 0 R >>",
        &[image],
    ));
    let row: Vec<u8> = (0..6).map(|x| at(&out, x, 50)[0]).collect();
    assert!(row.iter().any(|g| (60..200).contains(g)), "{row:?}");
}

/// The colours of a JPEG 2000 image come from its own palette.
#[test]
fn a_jpeg_2000_palette_is_applied() {
    let jp2 = "0000000c6a5020200d0a870a00000014667479706a703220000000006a703220\
000000556a703268000000166968647200000001000000020001070700000000000f636f6c7201\
0000000000100000001470636c72000203070707ff00000000ff00000014636d61700000010000\
00010100000102000000866a703263ff4fff510029000000000002000000010000000000000000\
000000020000000100000000000000000001070101ff52000c00000001000004040001ff5c0004\
4040ff640025000143726561746564206279204f70656e4a5045472076657273696f6e20322e35\
2e34ff90000a0000000000140001ff93df801805e857ffd9";
    let image = stream(
        "/Type /XObject /Subtype /Image /Width 2 /Height 1 \
/Filter [/ASCIIHexDecode /JPXDecode]",
        &format!("{jp2}>"),
    );
    let out = drawn(page(
        "q 100 0 0 100 0 0 cm /I Do Q",
        "/XObject << /I 5 0 R >>",
        &[image],
    ));
    near(&out, 20, 50, RED);
    near(&out, 80, 50, BLUE);
}

/// A grey JPEG of 64 by 64.
const JPEG_64: &str = "ffd8ffe000104a46494600010100000100010000ffdb0043001b12141714111b17\
16171e1c1b2028422b28252528513a3d3042605565645f555d5b6a7899816a7190735b5d85b586\
909ea3abadab6780bcc9baa6c799a8aba4ffc0000b080040004001011100ffc400150001010000\
0000000000000000000000000006ffc40014100100000000000000000000000000000000ffda00\
08010100003f009900000000000000000000000000000001ffd9";
/// A grey codestream of 64 by 64.
const JPX_64: &str = "ff4fff5100290000000000400000004000000000000000000000004000000040\
000000000000000000\
01070101ff52000c00000001000504040001ff5c00134040484\
850484850484850484850484850ff640025000143726561746564206279204f70656e4a504547\
2076657273696f6e20322e352e34ff90000a0000000000180001ff93df80100890808080808\
0ffd9";
/// The page information segment of a page of 64 by 64.
const JBIG2_64: &str = "00000000300001000000130000004000000040000000000000000000 0000";

/// The codestreams are of 64 by 64. A JPEG is cut to the size its dictionary
/// says, so only JPEG 2000 and JBIG2 can be larger than declared, or a JPEG with
/// the frame of another size in a segment before its own.
#[test]
fn codec_images_are_bounded() {
    let inner = "ffd8ff01000fffc0000b080008000801011100";
    let two_sizes = JPEG_64.replacen("ffd8", inner, 1);
    for (filter, side, key, data) in [
        ("DCTDecode", 64, "", JPEG_64),
        // A picture under a colour key is not decoded reduced.
        ("DCTDecode", 8, "/Mask [1 2]", &two_sizes),
        ("JPXDecode", 2, "", JPX_64),
        ("JBIG2Decode", 2, "", JBIG2_64),
    ] {
        let image = stream(
            &format!(
                "/Type /XObject /Subtype /Image /Width {side} /Height {side} {key} \
/ColorSpace /DeviceGray /BitsPerComponent 8 /Filter [/ASCIIHexDecode /{filter}]"
            ),
            &format!("{data}>"),
        );
        let data = page(
            "q 100 0 0 100 0 0 cm /I Do Q",
            "/XObject << /I 5 0 R >>",
            &[image],
        );
        let bounded = limits(|l| match filter {
            // 4,096 pixels of a byte each, over what one buffer may hold.
            "DCTDecode" => l.max_buffer_bytes = Some(1_000),
            _ => l.max_picture_pixels = Some(100),
        });
        let out = drawn_with(data, bounded, None);
        assert_eq!(out.gaps, [Gap::PictureSize], "{filter} {side}");
        near(&out, 50, 50, WHITE);
    }
}

#[test]
fn a_picture_drawn_at_another_size_is_not_decoded_again() {
    // Decoded whole down to 33 pixels.
    let image = stream(
        "/Type /XObject /Subtype /Image /Width 64 /Height 64 /ColorSpace /DeviceGray \
/BitsPerComponent 8 /Filter [/ASCIIHexDecode /DCTDecode]",
        &format!("{JPEG_64}>"),
    );
    let data = page(
        "q 100 0 0 100 0 0 cm /I Do Q",
        "/XObject << /I 5 0 R >>",
        &[image],
    );
    let limits = DrawLimits::default();
    let pdf = load(data, None, &limits).unwrap();
    let pixels = |document: &Document<'_>, scale: f64| {
        let scene = document.scene(0, Use::Screen).unwrap();
        let view = View::page(scene.size, scale);
        draw(&scene, &view, &limits, &|| false).unwrap().pixels
    };
    let document = Document::new(&pdf, limits.clone());
    let mut without = Document::new(&pdf, limits.clone());
    without.keep_pictures(Some(0));
    for scale in [0.4, 0.5, 2.0] {
        assert_eq!(pixels(&document, scale), pixels(&without, scale), "{scale}");
    }
    assert_eq!(without.kept_pictures(), (0, 0));
    // Decoded once, read from what was kept at the two other sizes.
    assert_eq!(document.kept_pictures(), (64 * 64, 2));
    document.forget_pictures(1);
    assert_eq!(document.kept_pictures().0, 64 * 64);
    document.forget_pictures(0);
    assert_eq!(document.kept_pictures().0, 0);
    let mut small = Document::new(&pdf, limits.clone());
    small.keep_pictures(Some(64 * 64 - 1));
    pixels(&small, 1.0);
    assert_eq!(small.kept_pictures().0, 0);
}

/// A grey JPEG 2000 of 64 by 64 with sizes of 32 and 16 in it: 14 bytes a
/// pixel to decode.
#[cfg(feature = "jp2")]
#[test]
fn a_jpeg_2000_over_the_buffer_bound_is_decoded_smaller() {
    let jpx = "ff4fff510029000000000040000000400000000000000000000000400000004000000000\
000000000001070101ff52000c00000001000204040001ff5c000a4040484850484850ff6400250001437265617465\
64206279204f70656e4a5045472076657273696f6e20322e352e33ff90000a00000000001a0001ff93c7d40e115054\
aff4c87f8080ffd9";
    let image = stream(
        "/Type /XObject /Subtype /Image /Width 64 /Height 64 /ColorSpace /DeviceGray \
/BitsPerComponent 8 /Filter [/ASCIIHexDecode /JPXDecode]",
        &format!("{jpx}>"),
    );
    let data = page(
        "q 100 0 0 100 0 0 cm /I Do Q",
        "/XObject << /I 5 0 R >>",
        &[image],
    );
    for (max, kept) in [(1 << 20, 64 * 64), (30_000, 32 * 32)] {
        let limits = limits(|l| l.max_buffer_bytes = Some(max));
        let pdf = load(data.clone(), None, &limits).unwrap();
        let document = Document::new(&pdf, limits.clone());
        let scene = document.scene(0, Use::Screen).unwrap();
        let out = draw(&scene, &View::page(scene.size, 1.0), &limits, &|| false).unwrap();
        assert_eq!(out.gaps, [], "{max}");
        near(&out, 50, 50, [96; 3]);
        assert_eq!(document.kept_pictures().0, kept, "{max}");
    }
}

/// A JPEG 2000 of four components is CMYK as a picture that says so, and RGB
/// with an alpha as a mask, which one channel is wanted of.
#[test]
fn a_picture_that_is_also_a_mask_keeps_its_colours() {
    let mut jpx = "ff4fff51003200000000004000000040000000000000000000000040000000400000\
0000000000000004"
        .to_string();
    jpx += &"070101".repeat(4);
    jpx += "ff52000c00000001000004040001ff5c00044040ff90000a0000000000000001ff93";
    let both = stream(
        "/Type /XObject /Subtype /Image /Width 64 /Height 64 /ColorSpace /DeviceCMYK \
/BitsPerComponent 8 /Filter [/ASCIIHexDecode /JPXDecode]",
        &format!("{jpx}>"),
    );
    let masked = stream(
        "/Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceRGB \
/BitsPerComponent 8 /SMask 5 0 R /Filter /ASCIIHexDecode",
        "ff0000>",
    );
    let data = page(
        "q 50 0 0 100 0 0 cm /M Do Q q 50 0 0 100 50 0 cm /I Do Q",
        "/XObject << /I 5 0 R /M 6 0 R >>",
        &[both, masked],
    );
    let limits = DrawLimits::default();
    let pdf = load(data, None, &limits).unwrap();
    let pixels = |keep| {
        let mut document = Document::new(&pdf, limits.clone());
        document.keep_pictures(keep);
        let scene = document.scene(0, Use::Screen).unwrap();
        let view = View::page(scene.size, 1.0);
        draw(&scene, &view, &limits, &|| false).unwrap()
    };
    let (without, with) = (pixels(Some(0)), pixels(None));
    assert_eq!((&without.gaps[..], &with.gaps[..]), (&[][..], &[][..]));
    // Not the grey of the first three channels as RGB.
    let at = (50 * usize::from(without.width) + 75) * 4;
    assert_ne!(without.pixels[at..at + 3], [128; 3]);
    assert_eq!(with.pixels, without.pixels);
}

/// 48 by 40 pixels of three bytes, and 54 blocks of 136 bytes.
#[test]
fn a_progressive_jpeg_counts_what_it_is_held_as() {
    let image = stream(
        "/Type /XObject /Subtype /Image /Width 48 /Height 40 /ColorSpace /DeviceRGB \
/BitsPerComponent 8 /Filter [/ASCIIHexDecode /DCTDecode]",
        &format!("{}>", hex_of(&picture_file("luma-2x2-progressive.jpg"))),
    );
    let data = page(
        "q 100 0 0 100 0 0 cm /I Do Q",
        "/XObject << /I 5 0 R >>",
        &[image],
    );
    let pdf = load(data, None, &DrawLimits::default()).unwrap();
    let document = Document::new(&pdf, DrawLimits::default());
    let scene = document.scene(0, Use::Screen).unwrap();
    let decode = |max| {
        let limits = limits(|l| l.max_buffer_bytes = Some(max));
        scene.pictures[0]
            .decode((48, 40), Default::default(), &limits, Deadline::after(None))
            .map(|pixels| pixels.gap)
    };
    let held = 48 * 40 * 3 + 54 * 136;
    assert_eq!(decode(held), Ok(None));
    assert_eq!(decode(held - 1), Err(Gap::PictureSize));
}

fn hex_of(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn picture_file(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../exav-render/tests/fixtures/images/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The codec stream `data` as an image of `width` by `height`, drawn in the
/// top left corner at a pixel a sample.
fn codec_picture(filter: &str, (width, height): (u32, u32), dict: &str, data: &[u8]) -> Drawn {
    let hex = hex_of(data);
    let image = stream(
        &format!(
            "/Type /XObject /Subtype /Image /Width {width} /Height {height} {dict} \
/Filter [/ASCIIHexDecode /{filter}]"
        ),
        &format!("{hex}>"),
    );
    let content = format!("q {width} 0 0 {height} 0 {} cm /I Do Q", 100 - height);
    let data = page(&content, "/XObject << /I 5 0 R >>", &[image]);
    drawn_with(data, DrawLimits::default(), None)
}

/// The generic region of `generic.jb2`, 83 by 37, as a PDF embeds it.
fn embedded_jbig2() -> Vec<u8> {
    picture_file("generic.jb2")[13..].to_vec()
}

/// What is decoded of it is drawn, and the page is not said to be whole.
#[test]
fn a_cut_codec_stream_is_a_gap() {
    let grey = "/ColorSpace /DeviceGray /BitsPerComponent 1";
    for (filter, size, dict, data, cut) in [
        ("JPXDecode", (37, 23), "", picture_file("rgb.j2k"), 1_200),
        ("JBIG2Decode", (83, 37), grey, embedded_jbig2(), 150),
    ] {
        let whole = codec_picture(filter, size, dict, &data);
        assert_eq!(whole.gaps, [], "{filter}");
        let part = codec_picture(filter, size, dict, &data[..cut]);
        assert_eq!(part.gaps, [Gap::Picture], "{filter}");
    }
}

/// zune-jpeg 0.5.15 put the blocks of 2x2 luma in the wrong places when each
/// component has a scan of its own.
#[test]
fn a_jpeg_with_2x2_luma_in_separate_scans_is_drawn() {
    let dict = "/ColorSpace /DeviceRGB /BitsPerComponent 8";
    let [one, each] = ["luma-2x2-interleaved.jpg", "luma-2x2-non-interleaved.jpg"]
        .map(|file| codec_picture("DCTDecode", (48, 40), dict, &picture_file(file)));
    assert_eq!(each.gaps, []);
    assert!(at(&one, 5, 12) != WHITE);
    assert!(one.pixels == each.pixels);
}

#[test]
fn an_arithmetic_coded_jpeg_is_drawn() {
    let dict = "/ColorSpace /DeviceRGB /BitsPerComponent 8";
    let [huffman, arithmetic] = ["luma-2x2-interleaved.jpg", "arithmetic.jpg"]
        .map(|file| codec_picture("DCTDecode", (48, 40), dict, &picture_file(file)));
    assert_eq!(arithmetic.gaps, []);
    assert!(at(&huffman, 5, 12) != WHITE);
    assert!(huffman.pixels == arithmetic.pixels);
}

#[test]
fn a_jpeg_over_the_buffer_bound_is_read_reduced_where_it_goes_by_rows() {
    // 48 by 40 RGB is 5760 bytes whole. At a quarter, the rows held are far
    // under the bound, unless each component has its own scan and the decoder
    // keeps the whole picture.
    let limits = DrawLimits {
        max_buffer_bytes: Some(4_500),
        ..DrawLimits::default()
    };
    let gaps = |file: &str| {
        let hex: String = picture_file(file)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let image = stream(
            "/Type /XObject /Subtype /Image /Width 48 /Height 40 /ColorSpace /DeviceRGB \
/BitsPerComponent 8 /Filter [/ASCIIHexDecode /DCTDecode]",
            &format!("{hex}>"),
        );
        let data = page(
            "q 48 0 0 40 0 0 cm /I Do Q",
            "/XObject << /I 5 0 R >>",
            &[image],
        );
        let pdf = load(data, None, &limits).unwrap();
        let document = Document::new(&pdf, limits.clone());
        let scene = document.scene(0, Use::Screen).unwrap();
        let view = View::page(scene.size, 0.25);
        draw(&scene, &view, &limits, &|| false).unwrap().gaps
    };
    assert_eq!(gaps("luma-2x2-interleaved.jpg"), []);
    assert_eq!(gaps("luma-2x2-non-interleaved.jpg"), [Gap::PictureSize]);
}

/// A JPEG drawn small is decoded at the half, the quarter or the eighth of its
/// size that is not smaller, and one whose samples are indices never is.
#[test]
fn a_jpeg_drawn_small_is_decoded_at_a_reduced_size() {
    let limits = DrawLimits::default();
    let kept = |hex: &str, (width, height): (u32, u32), space: &str, scale: f64| {
        let image = stream(
            &format!(
                "/Type /XObject /Subtype /Image /Width {width} /Height {height} \
/ColorSpace {space} /BitsPerComponent 8 /Filter [/ASCIIHexDecode /DCTDecode]"
            ),
            &format!("{hex}>"),
        );
        let content = format!("q {width} 0 0 {height} 0 0 cm /I Do Q");
        let data = page(&content, "/XObject << /I 5 0 R >>", &[image]);
        let pdf = load(data, None, &limits).unwrap();
        let document = Document::new(&pdf, limits.clone());
        let scene = document.scene(0, Use::Screen).unwrap();
        let view = View::page(scene.size, scale);
        let out = draw(&scene, &view, &limits, &|| false).unwrap();
        assert_eq!(out.gaps, [], "{scale}");
        document.kept_pictures().0
    };
    let data = picture_file("luma-2x2-interleaved.jpg");
    let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
    for (scale, size) in [
        (1.0, 48 * 40),
        (0.5, 24 * 20),
        (0.25, 12 * 10),
        (0.1, 6 * 5),
    ] {
        let bytes = kept(&hex, (48, 40), "/DeviceRGB", scale);
        assert_eq!(bytes, size * 3, "{scale}");
    }
    let indexed = "[/Indexed /DeviceGray 1 <00FF>]";
    assert_eq!(kept(JPEG_64, (64, 64), "/DeviceGray", 0.1), 8 * 8);
    assert_eq!(kept(JPEG_64, (64, 64), indexed, 0.1), 64 * 64);
}

/// Colours composited over a matte are undone with the mask sample they were
/// composited with, so the codec does not reduce them, unless the whole picture
/// is over the buffer bound.
#[test]
fn a_jpeg_over_a_matte_is_decoded_smaller_only_to_fit() {
    let whole = DrawLimits::default();
    let under = limits(|l| l.max_buffer_bytes = Some(3_000));
    for (limits, matte, side) in [
        (&whole, "", 8),
        (&whole, "/Matte [0]", 64),
        (&under, "/Matte [0]", 8),
    ] {
        let image = stream(
            "/Type /XObject /Subtype /Image /Width 64 /Height 64 /ColorSpace /DeviceGray \
/BitsPerComponent 8 /SMask 6 0 R /Filter [/ASCIIHexDecode /DCTDecode]",
            &format!("{JPEG_64}>"),
        );
        let mask = stream(
            &format!(
                "/Type /XObject /Subtype /Image /Width 64 /Height 64 /ColorSpace /DeviceGray \
/BitsPerComponent 8 /Filter /ASCIIHexDecode {matte}"
            ),
            &format!("{}>", "ff".repeat(64 * 64)),
        );
        let data = page(
            "q 64 0 0 64 0 0 cm /I Do Q",
            "/XObject << /I 5 0 R >>",
            &[image, mask],
        );
        let pdf = load(data, None, limits).unwrap();
        let document = Document::new(&pdf, limits.clone());
        let scene = document.scene(0, Use::Screen).unwrap();
        let out = draw(&scene, &View::page(scene.size, 0.1), limits, &|| false).unwrap();
        assert_eq!(out.gaps, [], "{matte} {side}");
        assert_eq!(document.kept_pictures().0, side * side, "{matte}");
    }
}

/// The samples of a JPEG 2000 picture are read as the channels it has, when
/// the color space of the dictionary has another number of them.
#[test]
fn a_jpeg_2000_picture_with_other_channels_than_its_color_space() {
    for (file, size, space) in [
        ("rgb.j2k", (37, 23), "DeviceGray"),
        ("grey.j2k", (29, 17), "DeviceRGB"),
    ] {
        let data = picture_file(file);
        let own = codec_picture("JPXDecode", size, "", &data);
        assert!(at(&own, 5, 12) != WHITE, "{file}");
        let dict = format!("/ColorSpace /{space} /BitsPerComponent 8");
        let out = codec_picture("JPXDecode", size, &dict, &data);
        assert_eq!(out.gaps, [], "{file}");
        assert!(out.pixels == own.pixels, "{file}");
    }
}

/// `/SMaskInData 2`: the colours are already multiplied by the alpha, so what
/// is under the picture is added to them.
#[cfg(feature = "image")]
#[test]
fn the_premultiplied_alpha_of_a_jpeg_2000_picture() {
    let data = picture_file("rgba.jp2");
    let source = crate::image::decode_any(&picture_file("rgba.png"), 1 << 20).unwrap();
    let crate::image::Samples::U8(samples) = &source.samples else {
        panic!("8-bit samples");
    };
    let out = codec_picture("JPXDecode", (21, 13), "/SMaskInData 2", &data);
    assert_eq!(out.gaps, []);
    let mut told_apart = 0;
    for y in 0..13 {
        for x in 0..21 {
            let i = (y * 21 + x) * 4;
            let a = u32::from(samples[i + 3]);
            if a == 0 {
                continue;
            }
            let want = [0, 1, 2].map(|c| {
                let v = u32::from(samples[i + c]);
                (v.min(a) + 255 - a) as u8
            });
            let got = at(&out, x, y);
            for (g, w) in got.iter().zip(want) {
                assert!(g.abs_diff(w) <= 3, "{x},{y}: {got:?} for {want:?}");
            }
            let plain = u32::from(samples[i]) * a / 255 + 255 - a;
            told_apart += u32::from(plain.abs_diff(u32::from(want[0])) > 10);
        }
    }
    assert!(told_apart > 20, "{told_apart}");
}

/// The height is the dictionary's: more rows are left out, fewer are said.
#[test]
fn a_jbig2_page_of_another_height_is_not_stretched() {
    let dict = "/ColorSpace /DeviceGray /BitsPerComponent 1";
    let data = embedded_jbig2();
    let draw = |height| codec_picture("JBIG2Decode", (83, height), dict, &data);
    let rows = |out: &Drawn, n: usize| out.pixels[..n * usize::from(out.width) * 4].to_vec();
    let whole = draw(37);
    let less = draw(20);
    assert_eq!(less.gaps, []);
    assert!(rows(&less, 19) == rows(&whole, 19));
    let more = draw(60);
    assert_eq!(more.gaps, [Gap::Picture]);
    assert!(rows(&more, 36) == rows(&whole, 36));
}

/// A codestream of `side` by `side` in one tile-part, with no coded data.
fn empty_codestream(side: u32, tile: u32, components: u16, layers: u16) -> Vec<u8> {
    let mut v = vec![0xFF, 0x4F, 0xFF, 0x51];
    v.extend((38 + 3 * components).to_be_bytes());
    v.extend([0, 0]);
    for n in [side, side, 0, 0, tile, tile, 0, 0] {
        v.extend(n.to_be_bytes());
    }
    v.extend(components.to_be_bytes());
    v.extend([7, 1, 1].repeat(components.into()));
    v.extend([0xFF, 0x52, 0, 12, 0, 0]);
    v.extend(layers.to_be_bytes());
    v.extend([0, 0, 0, 0, 0, 1, 0xFF, 0x5C, 0, 4, 0x40, 0x40]);
    v.extend([0xFF, 0x90, 0, 10, 0, 0, 0, 0, 0, 0, 0, 1, 0xFF, 0x93]);
    v.extend([0; 8]);
    v.extend([0xFF, 0xD9]);
    v
}

/// The tiles, layers and blocks of a JPEG 2000 header take memory whatever
/// the pixels do.
#[test]
fn the_structures_of_a_jpeg_2000_picture_are_bounded() {
    for (side, tile, components, layers, want) in [
        (3_000, 3_000, 1, 32, Gap::PictureSize),
        (1_020, 4, 200, 1, Gap::PictureSize),
        // More tiles than the format has numbers for.
        (1_500, 1, 1, 1, Gap::Picture),
    ] {
        let data = empty_codestream(side, tile, components, layers);
        let dict = "/ColorSpace /DeviceGray /BitsPerComponent 8";
        let out = codec_picture("JPXDecode", (100, 100), dict, &data);
        assert_eq!(out.gaps, [want], "{side} {tile} {components} {layers}");
        near(&out, 50, 50, WHITE);
    }
}

/// A small JPEG 2000, JBIG2 or progressive JPEG stream can take long to decode.
#[test]
fn the_page_time_stops_the_decoder_of_a_picture() {
    let jpeg = hex_of(&picture_file("progressive-2000.jpg"));
    for (filter, side, data) in [
        ("JPXDecode", 64, JPX_64),
        ("JBIG2Decode", 64, JBIG2_64),
        ("DCTDecode", 2000, &jpeg),
    ] {
        let image = stream(
            &format!(
                "/Type /XObject /Subtype /Image /Width {side} /Height {side} \
/ColorSpace /DeviceGray /BitsPerComponent 8 /Filter [/ASCIIHexDecode /{filter}]"
            ),
            &format!("{data}>"),
        );
        let data = page(
            "q 100 0 0 100 0 0 cm /I Do Q",
            "/XObject << /I 5 0 R >>",
            &[image],
        );
        let limits = DrawLimits::default();
        let pdf = load(data, None, &limits).unwrap();
        let document = Document::new(&pdf, limits.clone());
        let scene = document.scene(0, Use::Screen).unwrap();
        let decode = |time| {
            let deadline = Deadline::after(time);
            scene.pictures[0]
                .decode((64, 64), Default::default(), &limits, deadline)
                .map(|pixels| pixels.gap)
        };
        assert_eq!(decode(None), Ok(None), "{filter}");
        assert_eq!(decode(Some(Duration::ZERO)), Err(Gap::Time), "{filter}");
    }
}

/// The gaps of the first page's scene, before anything is drawn.
fn recorded_gaps(data: Vec<u8>, limits: DrawLimits) -> Vec<Gap> {
    let pdf = load(data, None, &limits).unwrap();
    let document = Document::new(&pdf, limits);
    document.scene(0, Use::Screen).unwrap().gaps.clone()
}

#[test]
fn an_annotation_with_no_appearance_is_a_gap() {
    let gaps = |annotation: &str| {
        let data = String::from_utf8(page("", "", &[annotation.to_string()])).unwrap();
        // The page names the annotation. The table is rebuilt from the objects.
        let data = data.replace("/Contents 4 0 R", "/Contents 4 0 R /Annots [5 0 R]");
        recorded_gaps(data.into_bytes(), DrawLimits::default())
    };
    let file = "<< /Type /Annot /Subtype /FileAttachment /Rect [0 0 10 10] /C [1 0 0] >>";
    assert_eq!(gaps(file), [Gap::Annotation]);
    let hidden = "<< /Type /Annot /Subtype /FileAttachment /Rect [0 0 10 10] /F 2 >>";
    assert_eq!(gaps(hidden), []);
    let link = "<< /Type /Annot /Subtype /Link /Rect [0 0 10 10] >>";
    assert_eq!(gaps(link), []);
}

/// The default limits, with one changed.
/// A JPEG of 8 by 8 pixels of one colour, its components coded as `samples`,
/// with an Adobe marker of the transform `adobe` if given.
fn flat_jpeg(samples: &[u8], adobe: Option<u8>) -> Vec<u8> {
    let mut out = vec![0xFF, 0xD8];
    let mut segment = |marker: u8, body: &[u8]| {
        out.extend([0xFF, marker]);
        out.extend((body.len() as u16 + 2).to_be_bytes());
        out.extend_from_slice(body);
    };
    if let Some(transform) = adobe {
        segment(0xEE, &[&b"Adobe\0\x64\0\0\0\0"[..], &[transform]].concat());
    }
    segment(0xDB, &[&[0][..], &[1; 64]].concat());
    let count = samples.len() as u8;
    let mut frame = vec![8, 0, 8, 0, 8, count];
    let mut scan = vec![count];
    for id in 1..=count {
        frame.extend([id, 0x11, 0]);
        scan.extend([id, 0]);
    }
    scan.extend([0, 63, 0]);
    segment(0xC0, &frame);
    // Every size of a DC difference in 4 bits, and for AC the end of a block
    // alone.
    let mut dc = vec![0, 0, 0, 0, 12];
    dc.extend([0; 12]);
    dc.extend(0..12);
    segment(0xC4, &dc);
    let mut ac = vec![0x10, 1];
    ac.extend([0; 15]);
    ac.push(0);
    segment(0xC4, &ac);
    segment(0xDA, &scan);
    let (mut bits, mut held) = (0u32, 0);
    let mut put = |value: u32, length: u32, out: &mut Vec<u8>| {
        bits = bits << length | value;
        held += length;
        while held >= 8 {
            held -= 8;
            let byte = (bits >> held) as u8;
            out.push(byte);
            if byte == 0xFF {
                out.push(0);
            }
        }
    };
    for &sample in samples {
        let dc = (i32::from(sample) - 128) * 8;
        let size = 32 - dc.unsigned_abs().leading_zeros();
        put(size, 4, &mut out);
        let value = if dc < 0 { dc - 1 } else { dc };
        put(value as u32 & ((1 << size) - 1), size, &mut out);
        put(0, 1, &mut out);
    }
    put(0x7F, 7, &mut out);
    out.extend([0xFF, 0xD9]);
    out
}

/// An Adobe JPEG of four components under a dictionary that says three: its
/// samples are inverted, as in the file it was.
#[test]
fn an_adobe_cmyk_jpeg_that_the_dictionary_calls_rgb_is_inverted() {
    let shown = |space: &str, adobe| {
        let dict = format!("/ColorSpace /{space} /BitsPerComponent 8");
        let jpeg = flat_jpeg(&[255, 0, 0, 255], adobe);
        let out = codec_picture("DCTDecode", (8, 8), &dict, &jpeg);
        assert_eq!(out.gaps, []);
        at(&out, 3, 3)
    };
    // Cyan 0, magenta and yellow full, no black.
    let [r, g, b] = shown("DeviceRGB", Some(0));
    assert!(r > 200 && g < 60 && b < 60, "{r} {g} {b}");
    // As the dictionary means them: cyan and black full.
    let [r, g, b] = shown("DeviceCMYK", Some(0));
    assert!(r.max(g).max(b) < 60, "{r} {g} {b}");
    // Without the marker nothing says the samples are inverted.
    let [r, g, b] = shown("DeviceRGB", None);
    assert!(r.max(g).max(b) < 60, "{r} {g} {b}");
}

/// ISO 32000-1, Table 13: the Adobe marker decides where there is one, and
/// `/ColorTransform` where there is none.
#[test]
fn the_colour_transform_of_a_jpeg_is_its_markers_or_the_dictionarys() {
    let dct = |samples: &[u8], space: &str, adobe: Option<u8>, transform: Option<u8>| {
        let parms = transform.map_or(String::new(), |t| {
            format!(" /DecodeParms [null << /ColorTransform {t} >>]")
        });
        let dict = format!("/ColorSpace /{space} /BitsPerComponent 8{parms}");
        let out = codec_picture("DCTDecode", (8, 8), &dict, &flat_jpeg(samples, adobe));
        assert_eq!(out.gaps, []);
        at(&out, 3, 3)
    };
    // As coded, and as YCbCr.
    for (adobe, transform, converted) in [
        (None, None, true),
        (None, Some(0), false),
        (None, Some(1), true),
        (Some(0), Some(1), false),
        (Some(1), Some(0), true),
    ] {
        let want = if converted {
            [201, 72, 0]
        } else {
            [100, 60, 200]
        };
        let got = dct(&[100, 60, 200], "DeviceRGB", adobe, transform);
        assert!(
            got.iter().zip(want).all(|(&g, w)| g.abs_diff(w) <= 3),
            "{adobe:?} {transform:?}: {got:?}"
        );
    }
    let cmyk = |hex: &str| {
        let out = two_pixels("/ColorSpace /DeviceCMYK /BitsPerComponent 8", hex);
        at(&out, 25, 50)
    };
    let (coded, converted) = (cmyk("643cc800643cc800"), cmyk("36b7ff0036b7ff00"));
    assert_ne!(coded, converted);
    for (adobe, transform, want) in [
        (None, None, coded),
        (None, Some(1), converted),
        (Some(0), Some(1), coded),
        (Some(2), Some(0), converted),
    ] {
        let got = dct(&[100, 60, 200, 0], "DeviceCMYK", adobe, transform);
        assert!(
            got.iter().zip(want).all(|(&g, w)| g.abs_diff(w) <= 3),
            "{adobe:?} {transform:?}: {got:?}, not {want:?}"
        );
    }
}

#[test]
fn a_shading_that_gives_no_colour_is_said() {
    // A function that asks more of the stack than it is given.
    let function = stream("/FunctionType 4 /Domain [0 1] /Range [0 1]", "{ add add }");
    let axial = "<< /ShadingType 2 /ColorSpace /DeviceGray /Coords [0 0 100 0] \
/Function 5 0 R >>";
    // A mesh with no bit for a coordinate.
    let mesh = stream(
        "/ShadingType 4 /ColorSpace /DeviceGray /BitsPerCoordinate 0 \
/BitsPerComponent 8 /BitsPerFlag 8 /Decode [0 100 0 100 0 1]",
        "000000",
    );
    for (name, object) in [("A", function), ("M", mesh)] {
        let resources = if name == "A" {
            format!("/Shading << /S {axial} >>")
        } else {
            "/Shading << /S 5 0 R >>".to_string()
        };
        let out = drawn_with(
            page("/S sh", &resources, &[object]),
            DrawLimits::default(),
            None,
        );
        assert_eq!(out.gaps, [Gap::Skipped], "{name}");
    }
}

fn limits(change: impl FnOnce(&mut DrawLimits)) -> DrawLimits {
    let mut limits = DrawLimits::default();
    change(&mut limits);
    limits
}

#[test]
fn output_pixel_limit() {
    let pdf = load(page("", "", &[]), None, &DrawLimits::default()).unwrap();
    let document = Document::new(&pdf, DrawLimits::default());
    let scene = document.scene(0, Use::Screen).unwrap();
    let view = View::page(scene.size, 1.0);
    let bounded = limits(|l| l.max_output_pixels = Some(9_999));
    assert_eq!(
        draw(&scene, &view, &bounded, &|| false).err(),
        Some(Gap::OutputSize)
    );
    let unbounded = limits(|l| l.max_output_pixels = None);
    assert!(draw(&scene, &view, &unbounded, &|| false).is_ok());
}

#[test]
fn picture_pixel_limit() {
    let image = stream(
        "/Type /XObject /Subtype /Image /Width 2 /Height 2 /ColorSpace /DeviceGray \
/BitsPerComponent 8 /Filter /ASCIIHexDecode",
        "00000000>",
    );
    let data = || {
        page(
            "q 100 0 0 100 0 0 cm /I Do Q",
            "/XObject << /I 5 0 R >>",
            std::slice::from_ref(&image),
        )
    };
    let bounded = limits(|l| l.max_picture_pixels = Some(3));
    // Refused before it is decoded.
    assert_eq!(recorded_gaps(data(), bounded.clone()), [Gap::PictureSize]);
    let out = drawn_with(data(), bounded, None);
    assert_eq!(out.gaps, [Gap::PictureSize]);
    near(&out, 50, 50, WHITE);
    let out = drawn_with(data(), limits(|l| l.max_picture_pixels = None), None);
    assert_eq!(out.gaps, []);
    near(&out, 50, 50, BLACK);
}

#[test]
fn stream_size_limit() {
    let form = stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 100 100] /Filter /ASCIIHexDecode",
        // `0 0 100 100 re f`, then spaces.
        &format!("30203020313030203130302072652066{}>", "20".repeat(200)),
    );
    let data = || {
        page(
            "/F Do",
            "/XObject << /F 5 0 R >>",
            std::slice::from_ref(&form),
        )
    };
    let out = drawn_with(data(), limits(|l| l.max_buffer_bytes = Some(100)), None);
    assert!(out.gaps.contains(&Gap::Truncated), "{:?}", out.gaps);
    let out = drawn_with(data(), limits(|l| l.max_buffer_bytes = None), None);
    assert_eq!(out.gaps, []);
    near(&out, 50, 50, BLACK);
}

#[test]
fn a_damaged_file_read_in_part_says_so() {
    let mut data = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
3 0 obj\n<< /Type /Page /Parent 2 0 R >>\nendobj\n"
        .to_vec();
    let gaps = |data: Vec<u8>| {
        let limits = DrawLimits::default();
        let pdf = load(data, None, &limits).unwrap();
        let document = Document::new(&pdf, limits);
        document.scene(0, Use::Screen).unwrap().gaps.clone()
    };
    assert_eq!(gaps(data.clone()), []);
    data.extend_from_slice(&b"<< ".repeat(200_000));
    assert_eq!(gaps(data), [Gap::Damaged]);
}

/// No password is known for the files attached to this one, which its pages do
/// not need.
#[test]
fn a_file_with_only_its_attachments_encrypted_opens() {
    let file = |streams: &str| {
        let filler = "o".repeat(32);
        format!(
            "%PDF-1.6\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
             2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
             3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 9 9] >>\nendobj\n\
             5 0 obj\n<< /Filter /Standard /V 4 /R 4 /Length 128 /P -4 /O ({filler}) \
             /U ({filler}) /CF << /StdCF << /CFM /AESV2 >> >> /StmF /{streams} \
             /StrF /Identity /EFF /StdCF >>\nendobj\n\
             trailer\n<< /Root 1 0 R /Encrypt 5 0 R /ID [(a) (a)] >>\n%%EOF"
        )
        .into_bytes()
    };
    let limits = DrawLimits::default();
    assert!(load(file("Identity"), None, &limits).is_ok());
    assert_eq!(
        load(file("StdCF"), None, &limits).err(),
        Some(OpenError::Password)
    );
}

#[test]
fn a_cut_page_says_so_each_time_it_is_read() {
    let hex: String = "0 0 100 100 re f "
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    let data = String::from_utf8(page(&(hex + &"20".repeat(200)), "", &[]))
        .unwrap()
        .replace("<<  /Length", "<< /Filter /ASCIIHexDecode /Length")
        .into_bytes();
    let limits = limits(|l| l.max_buffer_bytes = Some(100));
    let pdf = load(data, None, &limits).unwrap();
    let document = Document::new(&pdf, limits);
    assert_eq!(document.text(0).unwrap().gaps, [Gap::Truncated]);
    let scene = document.scene(0, Use::Screen).unwrap();
    assert_eq!(scene.gaps, [Gap::Truncated]);
}

#[test]
fn only_the_time_of_the_slices_counts() {
    let limits = limits(|l| l.max_page_time = Some(Duration::from_millis(500)));
    let data = page("0 0 10 10 re f 50 50 10 10 re f", "", &[]);
    let pdf = load(data, None, &limits).unwrap();
    let document = Document::new(&pdf, limits);
    let mut run = document.begin(0, Use::Screen).unwrap();
    assert!(run.resume(Some(Duration::ZERO)).unwrap().is_none());
    std::thread::sleep(Duration::from_millis(600));
    let scene = run.resume(None).unwrap().unwrap();
    assert_eq!(scene.gaps, []);
    assert_eq!(scene.ops.len(), 2);
}

/// A function of many operators is evaluated for each pixel of a shading or a
/// picture: the time runs out in the middle of it.
#[test]
fn page_time_limit_in_a_function() {
    let program = "dup sqrt pop ".repeat(400_000);
    let function = |inputs: usize| {
        stream(
            &format!(
                "/FunctionType 4 /Domain [{}] /Range [0 1 0 1 0 1]",
                "0 1 ".repeat(inputs)
            ),
            // Not smooth, or few of the points are evaluated.
            &format!(
                "{{ {}{program} 100000 mul sin abs dup dup }}",
                "pop ".repeat(inputs - 1)
            ),
        )
    };
    let shading = |kind: u8, more: &str| {
        format!(
            "/Shading << /S << /ShadingType {kind} /ColorSpace /DeviceRGB {more} \
/Function 5 0 R >> >>"
        )
    };
    let picture = stream(
        "/Type /XObject /Subtype /Image /Width 100 /Height 100 /BitsPerComponent 8 \
/ColorSpace [/DeviceN [/A /B] /DeviceRGB 5 0 R]",
        // Few pixels alike: a colour seen before is not evaluated again.
        &(0..10_000u32)
            .flat_map(|i| [i % 90, i / 90 % 90])
            .map(|n| char::from(b'!' + n as u8))
            .collect::<String>(),
    );
    let cases = [
        ("/S sh", shading(1, "/Matrix [100 0 0 100 0 0]"), 2),
        ("/S sh", shading(2, "/Coords [0 0 100 0]"), 1),
        (
            "q 100 0 0 100 0 0 cm /I Do Q",
            "/XObject << /I 6 0 R >>".to_string(),
            2,
        ),
    ];
    for (content, resources, inputs) in cases {
        let data = page(content, &resources, &[function(inputs), picture.clone()]);
        let limits = limits(|l| l.max_page_time = Some(Duration::from_millis(300)));
        let began = std::time::Instant::now();
        let out = drawn_with(data, limits, None);
        assert_eq!(out.gaps, [Gap::Time], "{resources}");
        assert!(began.elapsed() < Duration::from_secs(5), "{resources}");
    }
}

/// The pixel limit is checked for the last filter: a picture codec before it
/// is not run, whatever size it says.
#[test]
fn a_picture_codec_before_another_filter_is_not_run() {
    let picture = stream(
        "/Type /XObject /Subtype /Image /Width 100 /Height 300000 /BitsPerComponent 1 \
/ColorSpace /DeviceGray /Filter [/CCITTFaxDecode /ASCIIHexDecode] \
/DecodeParms [<< /K -1 /Columns 60000 >> null]",
        "0101",
    );
    let data = page(
        "q 100 0 0 100 0 0 cm /I Do Q",
        "/XObject << /I 5 0 R >>",
        &[picture],
    );
    let out = drawn_with(data, DrawLimits::default(), None);
    assert_eq!(out.gaps, [Gap::Picture]);
}

/// A mesh of vertices or patches of one byte a value, in grey.
fn mesh(kind: u8, more: &str, data: &[u8]) -> String {
    stream(
        &format!(
            "/ShadingType {kind} /ColorSpace /DeviceGray /BitsPerCoordinate 8 \
/BitsPerComponent 8 /BitsPerFlag 8 /Decode [0 255 0 255 0 1] {more} /Filter /ASCIIHexDecode"
        ),
        &data.iter().map(|b| format!("{b:02x}")).collect::<String>(),
    )
}

/// A black patch over the points 10 to 90, its flag first.
const PATCH: [u8; 29] = [
    0, 10, 10, 10, 40, 10, 60, 10, 90, 40, 90, 60, 90, 90, 90, 90, 60, 90, 40, 90, 10, 60, 10, 40,
    10, 0, 0, 0, 0,
];

#[test]
fn a_mesh_cut_short_is_drawn_up_to_there() {
    let triangle = [0, 10, 10, 0, 0, 90, 10, 0, 0, 50, 90, 0];
    let grid = [
        10, 10, 0, 90, 10, 0, 10, 50, 0, 90, 50, 0, 10, 90, 0, 90, 90, 0,
    ];
    for (name, mesh) in [
        ("patch", mesh(6, "", &[&PATCH[..], &[0]].concat())),
        ("patches", mesh(6, "", &[&PATCH[..], &PATCH[..20]].concat())),
        ("triangle", mesh(4, "", &[&triangle[..], &[0; 6]].concat())),
        (
            "no triangle before",
            mesh(4, "", &[&[1, 0, 99, 0], &triangle[..]].concat()),
        ),
        ("lattice", mesh(5, "/VerticesPerRow 2", &grid[..16])),
        // Only the low two bits of a flag count.
        ("flag", mesh(6, "", &[&[4], &PATCH[1..]].concat())),
    ] {
        let out = drawn(page("/S sh", "/Shading << /S 5 0 R >>", &[mesh]));
        assert_eq!(at(&out, 50, 70), BLACK, "{name}");
        assert_eq!(at(&out, 5, 5), WHITE, "{name}");
    }
}

/// A piece takes more memory than its bytes in the file: the meshes in use are
/// held to one buffer in all.
#[test]
fn the_meshes_of_a_document_are_bounded_in_all() {
    let limits = || limits(|l| l.max_buffer_bytes = Some(64 << 10));
    let patches = |count: usize| mesh(6, "", &PATCH.repeat(count));
    let resources = "/Shading << /A 5 0 R /B 6 0 R >> /Pattern << /A << /PatternType 2 \
/Shading 5 0 R >> /B << /PatternType 2 /Shading 6 0 R >> >>";
    let gaps = |content: &str, count: usize| {
        let data = page(content, resources, &[patches(count), patches(count)]);
        let out = drawn_with(data, limits(), None);
        near(&out, 50, 50, BLACK);
        out.gaps
    };
    assert_eq!(gaps("/A sh", 100), []);
    assert_eq!(gaps("/A sh", 1_000), [Gap::Truncated]);
    assert_eq!(gaps("/A sh /B sh", 100), [Gap::Truncated]);
    // One no longer in use gives its room back.
    let content = "/Pattern cs /A scn 0 g /Pattern cs /B scn 0 0 100 100 re f";
    assert_eq!(gaps(content, 100), []);
}

#[test]
fn page_time_limit_in_a_mesh() {
    let vertices = |i: usize| match i % 4 {
        0 => [1, 0, 0, 0],
        1 => [1, 100, 0, 0],
        2 => [1, 100, 100, 0],
        _ => [1, 0, 100, 0],
    };
    let mut data = vec![0, 0, 100, 0, 0, 0, 50, 0, 0, 50, 50, 0];
    data.extend((0..500_000).flat_map(vertices));
    let data = page("/S sh", "/Shading << /S 5 0 R >>", &[mesh(4, "", &data)]);
    let limits = limits(|l| l.max_page_time = Some(Duration::from_millis(300)));
    let pdf = load(data, None, &limits).unwrap();
    let document = Document::new(&pdf, limits.clone());
    let began = std::time::Instant::now();
    let scene = document.scene(0, Use::Screen).unwrap();
    let view = View::page(scene.size, 4.0);
    let out = draw(&scene, &view, &limits, &|| false).unwrap();
    assert_eq!(out.gaps, [Gap::Time]);
    assert!(began.elapsed() < Duration::from_secs(5));
}

#[test]
fn scene_size_limit() {
    let many = "0 0 10 10 re f ".repeat(200) + "1 0 0 rg 50 50 50 50 re f";
    let data = || page(&many, "", &[]);
    let out = drawn_with(data(), limits(|l| l.max_scene_bytes = Some(4_000)), None);
    assert_eq!(out.gaps, [Gap::SceneSize]);
    near(&out, 75, 25, WHITE);
    let out = drawn_with(data(), limits(|l| l.max_scene_bytes = None), None);
    assert_eq!(out.gaps, []);
    near(&out, 75, 25, RED);
}

/// The scene holds a line in 17 bytes. The interpreter holds the path it reads,
/// 1024 elements of 56 bytes: with both at 56 a thousand lines are over this.
#[test]
fn the_lines_of_a_path_are_held_in_17_bytes_each() {
    let lines = "0 0 m ".to_string() + &"90 90 l 10 0 l ".repeat(500) + "S";
    let out = drawn_with(
        page(&lines, "", &[]),
        limits(|l| l.max_scene_bytes = Some(90_000)),
        None,
    );
    assert_eq!(out.gaps, []);
}

/// A thousand lines filled and then stroked are inside a limit that two copies
/// of them are over.
#[test]
fn a_path_filled_and_stroked_is_held_once() {
    let lines = "0 0 m ".to_string() + &"90 90 l 10 0 l ".repeat(500) + "B";
    let out = drawn_with(
        page(&lines, "", &[]),
        limits(|l| l.max_scene_bytes = Some(85_000)),
        None,
    );
    assert_eq!(out.gaps, []);
}

/// The rasterizer is made to draw what it holds in the middle of a long page:
/// the clip open there goes on, and nothing drawn before is lost.
#[test]
fn a_page_drawn_in_several_turns_keeps_its_clip() {
    let long = "0 0 m ".to_string() + &"1 1 l 0 0 l ".repeat(1500) + "f ";
    let content = format!(
        "0 0 1 rg 0 0 10 10 re f 10 10 40 40 re W n {}1 0 0 rg 0 0 100 100 re f",
        long.repeat(200)
    );
    let out = drawn(page(&content, "", &[]));
    near(&out, 30, 70, RED);
    near(&out, 70, 30, WHITE);
    near(&out, 5, 95, BLUE);
}

#[test]
fn page_time_limit() {
    let data = || page("0 0 100 100 re f", "", &[]);
    let none_left = limits(|l| l.max_page_time = Some(Duration::ZERO));
    // The interpretation stops too, not only the drawing.
    assert_eq!(recorded_gaps(data(), none_left.clone()), [Gap::Time]);
    let out = drawn_with(data(), none_left, None);
    assert_eq!(out.gaps, [Gap::Time]);
    near(&out, 50, 50, WHITE);
    let out = drawn_with(data(), limits(|l| l.max_page_time = None), None);
    assert_eq!(out.gaps, []);
    near(&out, 50, 50, BLACK);
}

#[test]
fn drawing_stops_when_asked() {
    let pdf = load(
        page("0 0 100 100 re f", "", &[]),
        None,
        &DrawLimits::default(),
    )
    .unwrap();
    let document = Document::new(&pdf, DrawLimits::default());
    let scene = document.scene(0, Use::Screen).unwrap();
    let view = View::page(scene.size, 1.0);
    let out = draw(&scene, &view, &DrawLimits::default(), &|| true).unwrap();
    assert_eq!(out.gaps, [Gap::Time]);
    near(&out, 50, 50, WHITE);
}

#[test]
fn file_size_limit_damaged_and_encrypted_files() {
    let data = page("", "", &[]);
    let bounded = limits(|l| l.max_extracted_bytes = Some(10));
    assert_eq!(
        load(data.clone(), None, &bounded).err(),
        Some(OpenError::Limit)
    );
    assert!(load(data, None, &limits(|l| l.max_extracted_bytes = None)).is_ok());
    assert_eq!(
        load(b"%PDF-1.7\nnothing".to_vec(), None, &DrawLimits::default()).err(),
        Some(OpenError::Damaged)
    );
    let key = "41".repeat(32);
    let encrypted = String::from_utf8(page("", "", &[])).unwrap().replace(
        "/Root 1 0 R",
        &format!(
            "/Root 1 0 R /ID [<00> <00>] /Encrypt << /Filter /Standard /V 1 /R 2 \
/O <{key}> /U <{key}> /P -4 >>"
        ),
    );
    assert_eq!(
        load(
            encrypted.into_bytes(),
            Some("wrong"),
            &DrawLimits::default()
        )
        .err(),
        Some(OpenError::Password)
    );
}

/// The pixels darker than mid grey.
fn dark(out: &Drawn) -> usize {
    out.pixels
        .as_chunks::<4>()
        .0
        .iter()
        .filter(|p| p[0] < 128 && p[1] < 128 && p[2] < 128)
        .count()
}

/// The built-in serif's Euro is 722 units wide where Times gives it 500.
#[test]
fn a_built_in_glyph_is_fitted_to_the_width_it_stands_for() {
    let font = "/Font << /F << /Type /Font /Subtype /Type1 /BaseFont /Times-Roman \
/Encoding /WinAnsiEncoding >> >>";
    let out = drawn(page("BT /F 80 Tf 10 20 Td (\\200) Tj ET", font, &[]));
    assert!(dark(&out) > 0);
    // 10 + 80 * 0.5, and a column for the edge.
    for y in 0..100 {
        for x in 51..100 {
            near(&out, x, y, [255, 255, 255]);
        }
    }
}

/// The same by CID, where the file has no program and `W` gives the width.
#[test]
fn a_built_in_glyph_is_fitted_to_the_width_of_its_cid() {
    let font = "/Font << /F << /Type /Font /Subtype /Type0 /BaseFont /Times-Roman \
/Encoding /Identity-H /DescendantFonts [<< /Type /Font /Subtype /CIDFontType2 \
/BaseFont /Times-Roman /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> \
/FontDescriptor << /Flags 32 >> /W [1 [500]] >>] /ToUnicode 5 0 R >> >>";
    let cmap = "begincmap 1 beginbfchar <0001> <20AC> endbfchar endcmap";
    let data = page(
        "BT /F 80 Tf 10 20 Td <0001> Tj ET",
        font,
        &[stream("", cmap)],
    );
    // The font is not in the file, which is said.
    let out = drawn_with(data, DrawLimits::default(), None);
    assert!(dark(&out) > 0);
    for y in 0..100 {
        for x in 51..100 {
            near(&out, x, y, [255, 255, 255]);
        }
    }
}

#[test]
fn the_page_is_a_transparent_group() {
    // Over nothing, the difference of red is red. Over white it would be cyan.
    let out = drawn(page(
        "/D gs 1 0 0 rg 0 0 100 100 re f",
        "/ExtGState << /D << /BM /Difference >> >>",
        &[],
    ));
    near(&out, 50, 50, RED);
}

#[test]
fn a_luminosity_mask_whose_group_names_no_colour_space() {
    let mask = stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 100 100] \
/Group << /S /Transparency >> /Resources << >>",
        "1 g 0 0 50 100 re f",
    );
    let out = drawn(page(
        "/G gs 1 0 0 rg 0 0 100 100 re f",
        "/ExtGState << /G << /SMask << /S /Luminosity /G 5 0 R >> >> >>",
        &[mask],
    ));
    near(&out, 25, 50, RED);
    near(&out, 75, 50, WHITE);
}

#[test]
fn a_soft_mask_does_not_enter_a_form_it_was_set_in() {
    let form = stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 100 100] \
/Resources << /ExtGState << /G << /SMask << /S /Luminosity /G 6 0 R >> >> >> >>",
        "/G gs 1 0 0 rg 0 0 100 100 re f",
    );
    // White, then the form again, which would darken the mask.
    let mask = stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 100 100] \
/Group << /S /Transparency /CS /DeviceGray >> /Resources << /XObject << /Fm 5 0 R >> >>",
        "1 g 0 0 100 100 re f /Fm Do",
    );
    let data = page("/Fm Do", "/XObject << /Fm 5 0 R >>", &[form, mask]);
    near(&drawn_with(data, DrawLimits::default(), None), 50, 50, RED);
}

/// `(text)` in a substitute for the simple font `font` without a font file.
fn simple_text(font: &str, text: &str) -> Drawn {
    drawn_with(
        page(
            &format!("BT /F 80 Tf 10 20 Td {text} Tj ET"),
            &format!("/Font << /F << /Type /Font {font} >> >>"),
            &[],
        ),
        DrawLimits::default(),
        None,
    )
}

/// The code `0041`, or `code`, of a composite font without a font file.
fn composite_text(name: &str, encoding: &str, unicode: Option<&str>, code: &str) -> Drawn {
    let to_unicode = if unicode.is_some() {
        "/ToUnicode 5 0 R"
    } else {
        ""
    };
    let cmap = format!(
        "/CIDInit /ProcSet findresource begin 12 dict begin begincmap \
1 begincodespacerange <0000> <ffff> endcodespacerange \
1 beginbfchar <{code}> <{}> endbfchar endcmap end end",
        unicode.unwrap_or("0000")
    );
    let font = format!(
        "/Font << /F << /Type /Font /Subtype /Type0 /BaseFont /{name} /Encoding /{encoding} \
{to_unicode} /DescendantFonts [<< /Type /Font /Subtype /CIDFontType2 /BaseFont /{name} \
/CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> >>] >> >>"
    );
    drawn_with(
        page(
            &format!("BT /F 80 Tf 10 20 Td <{code}> Tj ET"),
            &font,
            &[stream("", &cmap)],
        ),
        DrawLimits::default(),
        None,
    )
}

/// Glyph 19 of SimSun is the figure 0, which its `ToUnicode` would say.
#[test]
fn a_figure_of_simsun_without_a_to_unicode_is_drawn_and_still_said() {
    let guessed = composite_text("SimSun", "Identity-H", None, "0013");
    let told = composite_text("SimSun", "Identity-H", Some("0030"), "0013");
    assert!(dark(&guessed) > 0);
    assert!(guessed.pixels == told.pixels, "not the figure drawn");
    assert_eq!(guessed.gaps, [Gap::Font]);
    assert_eq!(told.gaps, []);
}

/// The Lab profile the reader carries for `/Lab`, as hex.
fn lab_profile() -> String {
    include_bytes!("../../hayro/interpret/assets/LAB.icc")
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect()
}

#[test]
fn the_range_of_a_profile_that_is_not_lab_is_not_read() {
    let profile: String =
        include_bytes!("../../hayro/interpret/assets/CGATS001Compat-v2-micro.icc")
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
    let range = "-2147483648 2147483647 ".repeat(4);
    let extra = [stream(
        &format!("/N 4 /Filter /ASCIIHexDecode /Range [{range}]"),
        &format!("{profile}>"),
    )];
    // No ink.
    let out = drawn(page(
        "/C cs 0 0 0 0 sc 0 0 100 100 re f",
        "/ColorSpace << /C [/ICCBased 5 0 R] >>",
        &extra,
    ));
    near(&out, 50, 50, WHITE);
}

#[test]
fn a_picture_in_an_icc_lab_space_is_the_colour_a_fill_is() {
    // L* 50, a* 40, b* 0, with `/Decode` in Lab units, with and without
    // `/Range`. Then with none, where `/Range` is what the samples span.
    let lab = "/Decode [0 100 -128 127 -128 127]";
    for (range, decode, samples) in [
        ("", lab, "80A880>"),
        ("/Range [0 100 -128 127 -128 127]", lab, "80A880>"),
        ("/Range [0 100 0 40 -128 127]", "", "80FF80>"),
    ] {
        let extra = [
            stream(
                &format!("/N 3 /Filter /ASCIIHexDecode {range}"),
                &format!("{}>", lab_profile()),
            ),
            stream(
                &format!(
                    "/Type /XObject /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8 \
/ColorSpace [/ICCBased 5 0 R] {decode} /Filter /ASCIIHexDecode"
                ),
                samples,
            ),
        ];
        let out = drawn(page(
            "/L cs 50 40 0 sc 0 0 50 100 re f q 50 0 0 100 50 0 cm /I Do Q",
            "/ColorSpace << /L [/ICCBased 5 0 R] >> /XObject << /I 6 0 R >>",
            &extra,
        ));
        let fill = at(&out, 25, 50);
        assert!(fill != [255; 3] && fill[0] > fill[1]);
        near(&out, 75, 50, fill);
    }
}

#[test]
fn an_indexed_lookup_in_lab_spans_the_range_of_the_space() {
    let lab = "[/Lab << /WhitePoint [0.9505 1 1.089] /Range [-100 100 -100 100] >>]";
    let out = drawn(page(
        "/L cs 50.2 50.6 0.4 sc 0 0 50 100 re f /I cs 0 sc 50 0 50 100 re f",
        &format!("/ColorSpace << /L {lab} /I [/Indexed {lab} 0 <80C080>] >>"),
        &[],
    ));
    near(&out, 75, 50, at(&out, 25, 50));
}

#[test]
fn an_indexed_lookup_in_a_string_of_its_own_object() {
    let out = drawn(page(
        "/I cs 1 sc 0 0 100 100 re f",
        "/ColorSpace << /I [/Indexed /DeviceRGB 1 5 0 R] >>",
        &["<000000FF0000>".to_string()],
    ));
    near(&out, 50, 50, [255, 0, 0]);
}

#[test]
fn a_font_program_that_cannot_be_read_is_drawn_with_another_and_said() {
    for (kind, program) in [("TrueType", "FontFile2"), ("Type1", "FontFile")] {
        let font = format!(
            "/Font << /F << /Type /Font /Subtype /{kind} /BaseFont /Broken \
/FontDescriptor << /Flags 32 /{program} 5 0 R >> >> >>"
        );
        let out = drawn_with(
            page(
                "BT /F 60 Tf 10 20 Td (A) Tj ET",
                &font,
                &[stream("", "not a font")],
            ),
            DrawLimits::default(),
            None,
        );
        assert_eq!(out.gaps, [Gap::Font], "{kind}");
        assert!(dark(&out) > 0, "{kind}");
    }
    let font = "/Font << /F << /Type /Font /Subtype /Type0 /BaseFont /Broken /Encoding /Identity-H \
/DescendantFonts [<< /Type /Font /Subtype /CIDFontType2 /BaseFont /Broken \
/FontDescriptor << /Flags 32 /FontFile2 5 0 R >> >>] /ToUnicode 6 0 R >> >>";
    let cmap = "begincmap 1 beginbfchar <0001> <0041> endbfchar endcmap";
    let out = drawn_with(
        page(
            "BT /F 60 Tf 10 20 Td <0001> Tj ET",
            font,
            &[stream("", "not a font"), stream("", cmap)],
        ),
        DrawLimits::default(),
        None,
    );
    assert_eq!(out.gaps, [Gap::Font]);
    assert!(dark(&out) > 0);
}

#[test]
fn a_glyph_a_substitute_does_not_have_is_a_gap() {
    let unknown =
        "/Subtype /Type1 /BaseFont /Helvetica /Encoding << /Differences [65 /nosuchglyph] >>";
    assert_eq!(simple_text(unknown, "(A)").gaps, [Gap::Font]);
    // Neither a space nor text that is not seen.
    let plain = "/Subtype /Type1 /BaseFont /Helvetica";
    assert_eq!(simple_text(plain, "( )").gaps, []);
    assert_eq!(simple_text(unknown, "3 Tr (A)").gaps, []);

    // No Unicode: the code is not taken as a glyph number of the substitute.
    let out = composite_text("Foo", "Identity-H", None, "0041");
    assert_eq!((out.gaps.as_slice(), dark(&out)), (&[Gap::Font][..], 0));
    // A character the substitute does not have: an empty box of its width.
    let out = composite_text("Foo", "Identity-H", Some("65E5"), "0041");
    assert_eq!(out.gaps, [Gap::Font]);
    assert!(dark(&out) > 0 && at(&out, 50, 50) == WHITE);
    // An encoding that cannot be read.
    let out = composite_text("Foo", "NoSuch-H", None, "0041");
    assert_eq!((out.gaps.as_slice(), dark(&out)), (&[Gap::Font][..], 0));

    let out = composite_text("Foo", "Identity-H", Some("0041"), "0041");
    assert_eq!(out.gaps, []);
    assert!(dark(&out) > 200);
    assert_eq!(
        composite_text("Foo", "Identity-H", Some("0020"), "0041").gaps,
        []
    );
}

#[test]
fn a_dingbat_a_substitute_does_not_have_is_drawn_from_zapf_dingbats() {
    // A heavy check mark, which the stand-in for this font lacks.
    let out = composite_text("Foo", "Identity-H", Some("2714"), "0041");
    assert_eq!(out.gaps, []);
    assert!(dark(&out) > 200);
}

/// Adobe-GB1 has no copyright sign: the code, which is Unicode, says it.
#[test]
fn a_unicode_code_without_a_cid_is_its_character() {
    let out = composite_text("Foo", "UniGB-UCS2-H", None, "00A9");
    assert_eq!(out.gaps, []);
    assert!(dark(&out) > 200);
    // One no character set has stays a gap.
    let out = composite_text("Foo", "UniGB-UCS2-H", None, "D800");
    assert_eq!(out.gaps, [Gap::Font]);
}

#[test]
fn a_hyphen_of_another_code_point_is_drawn_as_a_hyphen() {
    for unicode in ["00AD", "2010", "2011"] {
        let out = composite_text("Foo", "Identity-H", Some(unicode), "0041");
        assert_eq!(out.gaps, [], "{unicode}");
        assert!(dark(&out) > 50, "{unicode}");
    }
}

#[test]
fn a_windows_font_without_unicode_is_read_in_the_order_of_its_glyphs() {
    // `A` in each, the em dash, and the long bar only Symbol has.
    for (font, glyph) in [
        ("SymbolMT", "007F"),
        ("Symbol,Italic", "007F"),
        ("TimesNewRoman", "0024"),
        ("TrebuchetMS", "0024"),
        ("Calibri", "0004"),
        ("ArialMT", "00B2"),
    ] {
        let out = composite_text(font, "Identity-H", None, glyph);
        assert_eq!(out.gaps, [], "{font}");
        assert!(dark(&out) > 200, "{font}");
    }
    // Calibri has another order, and what its glyph 7 is is not known.
    let out = composite_text("Calibri", "Identity-H", None, "0007");
    assert_eq!((out.gaps.as_slice(), dark(&out)), (&[Gap::Font][..], 0));
    // What the file says of the code goes first.
    let out = composite_text("ArialMT", "Identity-H", Some("0020"), "0024");
    assert_eq!((out.gaps.as_slice(), dark(&out)), (&[][..], 0));
}

#[test]
fn an_identity_to_unicode_does_not_hide_the_order_of_a_windows_font() {
    let with = |to_unicode: &str| {
        let font = format!(
            "/Font << /F << /Type /Font /Subtype /Type0 /BaseFont /ArialMT /Encoding /Identity-H \
{to_unicode} /DescendantFonts [<< /Type /Font /Subtype /CIDFontType2 /BaseFont /ArialMT \
/CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> >>] >> >>"
        );
        drawn(page("BT /F 80 Tf 10 20 Td <0024> Tj ET", &font, &[]))
    };
    // Glyph 0x24 is `A`; U+0024 is the dollar.
    let expected = with("");
    assert!(dark(&expected) > 200);
    assert_eq!(with("/ToUnicode /Identity-H").pixels, expected.pixels);
}

#[test]
fn an_indexed_table_some_bytes_short() {
    let out = two_pixels(
        "/ColorSpace [/Indexed /DeviceRGB 1 <ff0000 00ff>] /BitsPerComponent 8",
        "0100",
    );
    near(&out, 20, 50, GREEN);
    near(&out, 80, 50, RED);
}

#[test]
fn a_separation_tint_is_not_rounded_to_a_byte() {
    let tint = stream(
        "/FunctionType 4 /Domain [0 1] /Range [0 1 0 1 0 1]",
        "{ 0.5 le { 0 1 0 } { 1 0 0 } ifelse }",
    );
    let out = drawn(page(
        "/S cs 0.5 scn 0 0 100 100 re f",
        "/ColorSpace << /S [/Separation /Spot /DeviceRGB 5 0 R] >>",
        &[tint],
    ));
    near(&out, 50, 50, GREEN);
}

#[test]
fn a_transfer_function_array_with_identity() {
    let invert = stream(
        "/FunctionType 4 /Domain [0 1] /Range [0 1]",
        "{ 1 exch sub }",
    );
    let out = drawn(page(
        "/T gs 1 g 0 0 100 100 re f",
        "/ExtGState << /T << /TR [5 0 R /Identity /Identity /Identity] >> >>",
        &[invert],
    ));
    near(&out, 50, 50, [0, 255, 255]);
}

#[test]
fn a_picture_under_another_transfer_function_is_another_picture() {
    let invert = stream(
        "/FunctionType 4 /Domain [0 1] /Range [0 1]",
        "{ 1 exch sub }",
    );
    let picture = stream(
        "/Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceGray \
/BitsPerComponent 8 /Filter /ASCIIHexDecode",
        "ff>",
    );
    let out = drawn(page(
        "q 50 0 0 100 0 0 cm /I Do Q /T gs q 50 0 0 100 50 0 cm /I Do Q",
        "/XObject << /I 6 0 R >> /ExtGState << /T << /TR 5 0 R >> >>",
        &[invert, picture],
    ));
    near(&out, 25, 50, WHITE);
    near(&out, 75, 50, BLACK);
}

#[test]
fn a_fill_of_no_height_is_one_pixel_at_any_zoom() {
    let data = page("0 g 10 50 80 0 re f", "", &[]);
    let limits = DrawLimits::default();
    let pdf = load(data, None, &limits).unwrap();
    let document = Document::new(&pdf, limits.clone());
    let scene = document.scene(0, Use::Screen).unwrap();
    let out = draw(&scene, &View::page(scene.size, 4.0), &limits, &|| false).unwrap();
    let column = (0..usize::from(out.height))
        .filter(|&y| at(&out, 200, y)[0] < 240)
        .count();
    assert!((1..=2).contains(&column), "{column}");
}

#[test]
fn a_type3_font_keeps_its_own_resources_from_page_to_page() {
    let resources = |colour: &str| {
        format!(
            "<< /Font << /T 7 0 R >> /ColorSpace << /C [/Indexed /DeviceRGB 0 <{colour}>] >> >>"
        )
    };
    // The font's resources are those of the first page, not of the second.
    let data = page(
        "BT /T 100 Tf 0 0 Td (a) Tj ET",
        "",
        &[
            resources("00ff00"),
            resources("ff0000"),
            "<< /Type /Font /Subtype /Type3 /FontBBox [0 0 1 1] /FontMatrix [1 0 0 1 0 0] \
/CharProcs << /sq 8 0 R >> /Encoding << /Differences [97 /sq] >> /FirstChar 97 /LastChar 97 \
/Widths [1] /Resources 5 0 R >>"
                .to_string(),
            stream("", "1 0 d0 /C cs 0 scn 0 0 1 1 re f"),
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 4 0 R \
/Resources 6 0 R >>"
                .to_string(),
        ],
    );
    let data = String::from_utf8(data)
        .unwrap()
        .replace("/Resources <<  >>", "/Resources 5 0 R")
        .replace("[3 0 R] /Count 1", "[3 0 R 9 0 R] /Count 2");
    let limits = DrawLimits::default();
    let pdf = load(data.into_bytes(), None, &limits).unwrap();
    let document = Document::new(&pdf, limits.clone());
    for number in [0, 1] {
        let scene = document.scene(number, Use::Screen).unwrap();
        let out = draw(&scene, &View::page(scene.size, 1.0), &limits, &|| false).unwrap();
        near(&out, 50, 50, GREEN);
    }
}

#[test]
fn a_fill_of_no_area_is_a_line_of_a_quarter_of_the_ink() {
    let out = drawn(page(
        "10 50.5 80 0 re f 1 0 0 rg 10 30.5 80 0 re f 0 0 0 RG 0 w 10 10.5 m 90 10.5 l S",
        "",
        &[],
    ));
    near(&out, 50, 49, [191, 191, 191]);
    near(&out, 50, 69, [255, 191, 191]);
    near(&out, 50, 89, BLACK);
}

#[test]
fn a_subpath_of_no_length_is_a_dot_with_round_caps_only() {
    let out = drawn(page(
        "10 w 1 J 10 75 m 10 75 l S 30 75 m s 50 75 m h S \
q [10 15] 0 d 70 75 m 70 75 l S Q 90 75 m S \
2 J 10 50 m 10 50 l S 30 50 m h S \
0 J 10 25 m 10 25 l S 30 25 m h S",
        "",
        &[],
    ));
    for x in [10, 30, 50, 70] {
        near(&out, x, 25, BLACK);
    }
    near(&out, 90, 25, WHITE);
    for x in [10, 30] {
        near(&out, x, 50, WHITE);
        near(&out, x, 75, WHITE);
    }
}

#[test]
fn stroked_text_of_no_width_is_a_pixel_wide() {
    let font = "/Font << /F << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >>";
    let out = drawn(page("0 w 1 Tr BT /F 80 Tf 40 20 Td (I) Tj ET", font, &[]));
    let darkest = (0..100).map(|x| at(&out, x, 60)[0]).min().unwrap();
    assert!(darkest < 140, "{darkest}");
}

#[test]
fn letters_filled_and_outlined_in_one_colour_are_a_pixel_bolder() {
    let font = "/Font << /F << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >>";
    let ink = |state: &str| {
        let text = format!("{state} BT /F 30 Tf 10 40 Td (III) Tj ET");
        let out = drawn(page(&text, font, &[]));
        let blue = out.pixels.chunks(4).map(|p| u64::from(255 - p[2]));
        blue.sum::<u64>()
    };
    let plain = ink("");
    let pixel = ink("1 w 2 Tr");
    assert!(pixel > plain * 5 / 4, "{plain} {pixel}");
    for thin in [
        "0.004 w 2 Tr",
        "0.3 w 2 Tr",
        "0.3 w 0.5 g 0.5 G 0 g 0 G 2 Tr",
    ] {
        assert_eq!(ink(thin), pixel, "{thin}");
    }
    // An outline alone, or in another colour, keeps its width.
    assert!(ink("0.3 w 1 Tr") < ink("1 w 1 Tr") / 2);
    // Yellow takes all the blue, as black does.
    assert!(ink("0.3 w 1 1 0 RG 2 Tr") < ink("1 w 1 1 0 RG 2 Tr"));
}

#[test]
fn a_code_a_standard_font_has_no_character_for_moves_the_text_on() {
    let first = |font: &str, text: &str| {
        let font = format!("/Font << /F << /Type /Font /Subtype /Type1 /BaseFont /{font} >> >>");
        let text = format!("BT /F 20 Tf 0 20 Td {text} Tj ET");
        let out = drawn(page(&text, &font, &[]));
        (0..100)
            .find(|x| (60..80).any(|y| at(&out, *x, y)[0] < 128))
            .unwrap()
    };
    // Ten codes: 250 units each, 600 in Courier. A space is 278 in Helvetica.
    for (font, moved) in [("Times-Roman", 50), ("Helvetica", 50)] {
        let shown = first(font, "<0000000000000000000049>");
        assert_eq!(shown, first(font, "<49>") + moved, "{font}");
    }
    assert_eq!(
        first("Courier", "<000049>"),
        first("Courier", "<202049>"),
        "Courier"
    );
}

#[test]
fn a_stencil_written_in_the_resources_is_drawn() {
    let out = drawn(page(
        "0 0 1 rg q 100 0 0 100 0 0 cm /S Do Q",
        "/XObject << /S << /Type /XObject /Subtype /Image /Width 2 /Height 1 /ImageMask true \
/Filter /ASCIIHexDecode /Length 3 >>\nstream\n40>\nendstream >>",
        &[],
    ));
    near(&out, 25, 50, BLUE);
    near(&out, 75, 50, WHITE);
}

#[test]
fn a_picture_whose_colour_space_is_its_own_base_is_left_out() {
    let image = stream(
        "/Type /XObject /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8 \
/ColorSpace 6 0 R /Filter /ASCIIHexDecode",
        "00>",
    );
    let data = page(
        "q 100 0 0 100 0 0 cm /I Do Q",
        "/XObject << /I 5 0 R >>",
        &[image, "[/Indexed 6 0 R 1 <000000ff0000>]".to_string()],
    );
    let out = drawn_with(data, DrawLimits::default(), None);
    assert_eq!(out.gaps, [Gap::Skipped]);
    near(&out, 50, 50, WHITE);
}

#[test]
fn what_the_content_piles_up_is_held_to_the_scene_limit() {
    let form = stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 1 1]",
        &" ".repeat(400 << 10),
    );
    let contents = [
        // A path that is never painted.
        ("", format!("0 0 m {}", "1 1 l ".repeat(40_000))),
        // Dash patterns kept by the saved states.
        ("", format!("[{}] 0 d q ", "1 ".repeat(4_000)).repeat(100)),
        // Text set aside to clip with.
        (
            "/Font << /F << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >>",
            format!("BT /F 9 Tf 7 Tr {} ET", "(AAAAAAAAAA) Tj ".repeat(3_000)),
        ),
        // One string of many glyphs.
        (
            "/Font << /F << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >>",
            format!("BT /F 9 Tf ({}) Tj ET", "A".repeat(20_000)),
        ),
        // Marked content that never ends.
        ("", "/A BMC ".repeat(600_000)),
    ];
    for (resources, content) in contents {
        let data = || page(&content, resources, std::slice::from_ref(&form));
        let out = drawn_with(data(), limits(|l| l.max_scene_bytes = Some(1 << 20)), None);
        assert_eq!(out.gaps, [Gap::SceneSize], "{}", &content[..20]);
        let out = drawn_with(data(), DrawLimits::default(), None);
        assert_eq!(out.gaps, [], "{}", &content[..20]);
    }
}

#[test]
fn the_clips_open_at_once_are_held_to_the_scene_limit() {
    let data = || page(&"10 10 m 90 20 l 20 90 l W n ".repeat(1_500), "", &[]);
    let out = drawn_with(data(), limits(|l| l.max_scene_bytes = Some(1 << 20)), None);
    assert_eq!(out.gaps, [Gap::SceneSize]);
    let out = drawn_with(data(), DrawLimits::default(), None);
    assert_eq!(out.gaps, []);
}

#[test]
fn a_stroke_over_a_fill_lets_the_backdrop_through() {
    let out = drawn(page(
        "/H gs 0 1 0 rg 1 0 0 RG 20 w 30 30 40 40 re B",
        "/ExtGState << /H << /CA 0.5 >> >>",
        &[],
    ));
    near(&out, 35, 50, [255, 128, 128]);
    near(&out, 50, 50, GREEN);
    near(&out, 25, 50, [255, 128, 128]);
}

#[test]
fn an_annotation_that_does_not_rotate_stays_upright() {
    let form = stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 40 20]",
        "1 0 0 rg 0 0 40 20 re f",
    );
    let data = assemble(&[
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Rotate 90 /Annots [\
<< /Subtype /Stamp /F 16 /Rect [20 40 60 60] /AP << /N 4 0 R >> >>] >>"
            .to_string(),
        form,
    ]);
    // The upper left corner (20, 60) shows at (60, 20) and stays there.
    let out = drawn(data);
    near(&out, 80, 30, RED);
    near(&out, 50, 40, WHITE);
}

/// How many pixels of `out` inside the rectangle are not white.
fn marked(out: &Drawn, x: std::ops::Range<usize>, y: std::ops::Range<usize>) -> usize {
    y.flat_map(|y| x.clone().map(move |x| (x, y)))
        .filter(|&(x, y)| at(out, x, y) != WHITE)
        .count()
}

#[test]
fn a_stamp_and_an_attachment_without_appearance_show_a_sign() {
    let page_with = |annot: &str| {
        let data = assemble(&[
            "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
            format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Annots [{annot}] >>"),
        ]);
        let out = drawn_with(data, DrawLimits::default(), None);
        assert_eq!(out.gaps, [Gap::Annotation]);
        out
    };
    let out = page_with("<< /Subtype /Stamp /Rect [10 30 90 70] /Name /Approved >>");
    assert!(marked(&out, 15..85, 35..65) > 100);
    let out = page_with("<< /Subtype /FileAttachment /Rect [40 40 60 60] >>");
    assert!(marked(&out, 40..60, 40..60) > 30);
}

#[test]
fn a_shading_in_very_small_units_is_painted() {
    let out = drawn(page(
        "q 100000 0 0 100000 0 0 cm /S sh Q",
        "/Shading << /S << /ShadingType 2 /ColorSpace /DeviceRGB /Coords [0 0 0.001 0] \
/Function << /FunctionType 2 /Domain [0 1] /C0 [1 0 0] /C1 [0 0 1] /N 1 >> >> >>",
        &[],
    ));
    let (left, right) = (at(&out, 5, 50), at(&out, 95, 50));
    assert!(left[0] > 200 && left[2] < 60, "{left:?}");
    assert!(right[2] > 200 && right[0] < 60, "{right:?}");
}

#[test]
fn a_tiling_in_very_small_units_is_painted() {
    let cell = stream(
        "/Type /Pattern /PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 0.001 0.001] \
/XStep 0.001 /YStep 0.001 /Matrix [10000 0 0 10000 0 0] /Resources << >>",
        "1 0 0 rg 0 0 0.0005 0.001 re f",
    );
    let out = drawn(page(
        "/Pattern cs /P scn 0 0 100 100 re f",
        "/Pattern << /P 5 0 R >>",
        &[cell],
    ));
    near(&out, 2, 50, RED);
    near(&out, 7, 50, WHITE);
}

#[test]
fn a_line_to_a_point_far_away_fills_its_wedge() {
    let out = drawn(page("0 g 10 10 m 1000000000 20 l 10 30 l f", "", &[]));
    near(&out, 50, 80, BLACK);
    near(&out, 50, 40, WHITE);
    near(&out, 50, 95, WHITE);
}

#[test]
fn the_default_colour_spaces_of_the_resources_are_used() {
    let grey = "/ColorSpace << /DefaultGray [/Separation /X /DeviceRGB \
<< /FunctionType 2 /Domain [0 1] /C0 [1 0 0] /C1 [0 0 1] /N 1 >>] >>";
    let form = stream(
        &format!("/Type /XObject /Subtype /Form /BBox [0 0 100 100] /Resources << {grey} >>"),
        "0 g 0 0 50 50 re f",
    );
    let image = stream(
        "/Type /XObject /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8 \
/ColorSpace /DeviceGray /Filter /ASCIIHexDecode",
        "00>",
    );
    let out = drawn(page(
        "/F Do q 50 0 0 50 50 0 cm /I Do Q 0 g 0 50 50 50 re f /DeviceGray cs 1 sc \
50 50 50 50 re f",
        &format!("/XObject << /F 5 0 R /I 6 0 R >> {grey}"),
        &[form, image],
    ));
    near(&out, 25, 75, RED);
    near(&out, 75, 75, RED);
    near(&out, 25, 25, RED);
    near(&out, 75, 25, BLUE);
}

#[test]
fn a_reduced_stencil_between_pixels_has_the_ink_it_covers() {
    let out = drawn(page(
        "0 g q 2.5 0 0 2.5 10.25 10.25 cm /S Do Q",
        "/XObject << /S << /Type /XObject /Subtype /Image /Width 8 /Height 8 /ImageMask true \
/Filter /ASCIIHexDecode /Length 17 >>\nstream\n0000000000000000>\nendstream >>",
        &[],
    ));
    let ink: u32 = (80..96)
        .flat_map(|y| (5..20).map(move |x| (x, y)))
        .map(|(x, y)| 255 - u32::from(at(&out, x, y)[0]))
        .sum();
    assert!(ink.abs_diff(25 * 255 / 4) < 40, "{ink}");
}

#[test]
fn a_reduced_stencil_drawn_again_has_its_own_place_and_colour() {
    let out = drawn(page(
        "0 g q 2.5 0 0 2.5 10 10 cm /S Do Q q 2.5 0 0 2.5 40 10 cm /S Do Q \
1 0 0 rg q 2.5 0 0 2.5 70 10 cm /S Do Q",
        "/XObject << /S << /Type /XObject /Subtype /Image /Width 8 /Height 8 /ImageMask true \
/Filter /ASCIIHexDecode /Length 17 >>\nstream\n0000000000000000>\nendstream >>",
        &[],
    ));
    near(&out, 10, 88, BLACK);
    near(&out, 40, 88, BLACK);
    near(&out, 70, 88, [255, 0, 0]);
}

#[test]
fn stencil_strips_thinner_than_a_pixel_cover_what_is_under_them() {
    let strips: String = (0..100)
        .map(|i| {
            format!(
                "q 20 0 0 0.06 10 {:.2} cm /S Do Q ",
                20.0 + 0.06 * f64::from(i)
            )
        })
        .collect();
    let out = drawn(page(
        &format!("0 g 10 20 20 6 re f 1 g {strips}"),
        "/XObject << /S << /Type /XObject /Subtype /Image /Width 40 /Height 1 /ImageMask true \
/Filter /ASCIIHexDecode /Length 11 >>\nstream\n0000000000>\nendstream >>",
        &[],
    ));
    for y in 73..79 {
        assert!(at(&out, 20, y)[0] > 230, "{y} {:?}", at(&out, 20, y));
    }
}

#[test]
fn strips_thinner_than_a_pixel_each_clipped_to_itself_are_solid() {
    let strips: String = (0..20)
        .map(|i| {
            let y = 20.0 + 0.3 * f64::from(i);
            format!("q 10 {y:.2} 20 0.3 re W n 20 0 0 0.3 10 {y:.2} cm /P Do Q ")
        })
        .collect();
    let picture = stream(
        "/Type /XObject /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8 \
/ColorSpace /DeviceGray /Filter /ASCIIHexDecode",
        "00>",
    );
    let out = drawn(page(&strips, "/XObject << /P 5 0 R >>", &[picture]));
    for y in 75..79 {
        near(&out, 20, y, BLACK);
    }
}

/// The clips met after a group drawn apart are put on a context started again.
#[test]
fn thin_strips_after_a_group_drawn_apart_are_solid() {
    let strips: String = (0..20)
        .map(|i| {
            let y = 20.0 + 0.3 * f64::from(i);
            format!("q 10 {y:.2} 20 0.3 re W n 20 0 0 0.3 10 {y:.2} cm /P Do Q ")
        })
        .collect();
    let picture = stream(
        "/Type /XObject /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8 \
/ColorSpace /DeviceGray /Filter /ASCIIHexDecode",
        "00>",
    );
    // Not isolated, half transparent, with something that blends: it takes a
    // buffer. A group that changes nothing would not be kept.
    let group = stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 10 10] /Group << /S /Transparency >> \
/Resources << /ExtGState << /M << /BM /Multiply >> >> >>",
        "/M gs 0 g 0 0 10 10 re f 2 2 4 4 re f",
    );
    let resources = "/XObject << /P 5 0 R /G 6 0 R >> /ExtGState << /H << /ca 0.5 >> >>";
    let out = drawn(page(
        &format!("q /H gs /G Do Q {strips}"),
        resources,
        &[picture.clone(), group.clone()],
    ));
    // The first strip is the one a replayed clip is for. Its row of pixels
    // also holds the strips after it, so it is looked at alone.
    let first = drawn(page(
        "q /H gs /G Do Q q 10 20 20 0.3 re W n 20 0 0 0.3 10 20 cm /P Do Q",
        resources,
        &[picture, group],
    ));
    near(&first, 20, 79, BLACK);
    for y in 75..79 {
        near(&out, 20, y, BLACK);
    }
}

#[test]
fn a_thin_clip_of_separate_triangles_keeps_the_paper_between_them() {
    let triangles: String = (0..8)
        .map(|i| {
            let x = 10 + 10 * i;
            format!("{x} 50 m {} 50.4 l {} 50 l h ", x + 4, x + 4)
        })
        .collect();
    let picture = stream(
        "/Type /XObject /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8 \
/ColorSpace /DeviceGray /Filter /ASCIIHexDecode",
        "00>",
    );
    let content = format!("q {triangles}W* n 80 0 0 10 10 45 cm /P Do Q");
    let out = drawn(page(&content, "/XObject << /P 5 0 R >>", &[picture]));
    // Between the first two, on the row of the clip.
    near(&out, 17, 49, WHITE);
}

#[test]
fn a_picture_behind_an_unknown_filter_is_not_drawn() {
    let image = stream(
        "/Type /XObject /Subtype /Image /Width 2 /Height 2 /BitsPerComponent 8 \
/ColorSpace /DeviceGray /Filter [/ASCIIHexDecode /Nope]",
        "00000000>",
    );
    let data = page(
        "q 100 0 0 100 0 0 cm /I Do Q",
        "/XObject << /I 5 0 R >>",
        &[image],
    );
    let out = drawn_with(data, DrawLimits::default(), None);
    assert!(!out.gaps.is_empty());
    near(&out, 50, 50, WHITE);
}

#[test]
fn a_form_drawn_again_is_kept_once() {
    // Five bars and lines in the colour and width of whoever draws the form.
    let bars: String = (0..5)
        .map(|i| {
            let x = 2 * i;
            format!("{x} 0 1 4 re f {x} 7.5 m {} 7.5 l S ", x + 1)
        })
        .collect();
    let form = stream("/Type /XObject /Subtype /Form /BBox [0 0 10 10]", &bars);
    // Eight rows of it, and one turned a quarter turn.
    let mut content = String::new();
    for y in 0..8 {
        for x in 0..10 {
            content.push_str(&format!("q 1 0 0 1 {} {} cm /X Do Q ", x * 10, y * 10));
        }
    }
    for x in 0..10 {
        content.push_str(&format!("q 0 1 -1 0 {} 80 cm /X Do Q ", x * 10 + 10));
    }
    // And two that look otherwise.
    content.push_str("q 4 w 1 0 0 1 10 90 cm /X Do Q ");
    content.push_str("q 1 0 0 rg 1 0 0 1 0 90 cm /X Do Q ");
    let data = page(&content, "/XObject << /X 5 0 R >>", &[form]);
    let out = drawn_with(data, limits(|l| l.max_scene_bytes = Some(96 << 10)), None);
    assert_eq!(out.gaps, []);
    // A bar and the paper after it, in the first form, the last of the
    // unturned ones and a turned one.
    near(&out, 0, 98, BLACK);
    near(&out, 0, 93, WHITE);
    near(&out, 90, 28, BLACK);
    near(&out, 8, 19, BLACK);
    // The red one, and the one with wider lines.
    near(&out, 0, 8, RED);
    near(&out, 10, 3, BLACK);
    near(&out, 0, 3, WHITE);
}

#[test]
fn a_path_used_again_is_held_once() {
    // A clip of many points and a shape, two hundred times, one after the
    // other.
    let points: String = (0..200)
        .map(|i| format!("{} {} l ", i % 90, i % 7))
        .collect();
    let clip = format!("0 0 m {points}100 100 l 0 100 l h");
    let content = format!("q {clip} W n 0 0 100 100 re f Q ").repeat(200);
    let data = page(&content, "", &[]);
    let out = drawn_with(data, limits(|l| l.max_scene_bytes = Some(512 << 10)), None);
    assert_eq!(out.gaps, []);
    near(&out, 50, 50, BLACK);
}

/// The text of `shown`, in hex, in the font `font`.
fn text_in(font: &str, extra: &[String], shown: &str) -> String {
    let content = format!("BT /F 10 Tf 10 20 Td <{shown}> Tj ET");
    let data = page(&content, &format!("/Font << /F << {font} >> >>"), extra);
    let limits = DrawLimits::default();
    let pdf = load(data, None, &limits).unwrap();
    let text = Document::new(&pdf, limits).text(0).unwrap();
    text.plain().trim().to_string()
}

/// A Type 3 font with the glyphs `glyphs`, each a code, a name and a width in
/// thousandths, object 5 their one program.
fn type3(glyphs: &[(u8, &str, u32)], more: &str) -> String {
    let mut widths = [0; 256];
    let (mut names, mut procs) = (String::new(), String::new());
    for &(code, name, width) in glyphs {
        widths[usize::from(code)] = width;
        names.push_str(&format!("{code} /{name} "));
        procs.push_str(&format!("/{name} 5 0 R "));
    }
    let widths: Vec<String> = widths.iter().map(u32::to_string).collect();
    format!(
        "/Type /Font /Subtype /Type3 /FontBBox [0 0 1 1] /FontMatrix [0.001 0 0 0.001 0 0] \
/CharProcs << {procs}>> /Encoding << /Differences [{names}] >> /FirstChar 0 /LastChar 255 \
/Widths [{}] {more}",
        widths.join(" ")
    )
}

#[test]
fn glyph_names_that_say_nothing_still_give_text() {
    let glyph = stream("", "500 0 d0 0 0 500 500 re f");
    let read = |font: &str, shown: &str| text_in(font, std::slice::from_ref(&glyph), shown);
    // The code in a name, and numbers that are no name at all.
    let font = type3(&[(72, "a72", 700), (105, "a105", 300)], "");
    assert_eq!(read(&font, "4869"), "Hi");
    // A known name says it, whatever the code.
    let font = type3(&[(65, "B", 500), (66, "zz", 500)], "");
    assert_eq!(read(&font, "4142"), "BB");
    // What the font's /ToUnicode says stays.
    let cmap = stream("", "1 beginbfchar <48> <0058> endbfchar");
    let font = type3(&[(72, "a72", 700), (105, "a105", 300)], "/ToUnicode 6 0 R");
    let data = [glyph.clone(), cmap];
    assert_eq!(text_in(&font, &data, "4869"), "Xi");

    // TeX's numbering as dvips also writes it: the ligatures of a text font,
    // here fi at code 12, where one name happens to spell a glyph.
    let text = [
        (12, "AC", 560),
        (44, "B8", 280),
        (97, "CP", 500),
        (100, "CS", 560),
    ];
    assert_eq!(read(&type3(&text, ""), "610C642C"), "afid,");
    // A typewriter font has none.
    let fixed = text.map(|(code, name, _)| (code, name, 500));
    assert_eq!(read(&type3(&fixed, ""), "61642C"), "ad,");
    assert!(!read(&type3(&fixed, ""), "610C").contains("fi"));
    // Neither does a font with no comma and no full stop.
    let math = [(12, "AC", 560), (97, "CP", 500), (100, "CS", 560)];
    assert!(!read(&type3(&math, ""), "610C").contains("fi"));

    // Simple fonts that are not Type 3 have the same names.
    let simple = "/Type /Font /Subtype /Type1 /BaseFont /Helvetica \
/Encoding << /Differences [65 /a65 /G69 /nosuchglyph] >>";
    assert_eq!(read(simple, "414243"), "AiC");
}

/// Each pattern cell has its own soft masks, though they are numbered alike.
#[test]
fn pattern_cells_keep_their_own_soft_masks() {
    let cell = |mask: u32| {
        stream(
            &format!(
                "/PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 10 10] /XStep 10 \
/YStep 10 /Resources << /ExtGState << /G << /SMask << /S /Luminosity /G {mask} 0 R >> >> >> >>"
            ),
            "/G gs 0 g 0 0 10 10 re f",
        )
    };
    let mask = |gray: &str| {
        stream(
            "/Type /XObject /Subtype /Form /BBox [0 0 10 10] \
/Group << /S /Transparency /CS /DeviceGray >> /Resources << >>",
            &format!("{gray} g 0 0 10 10 re f"),
        )
    };
    let res = "/Pattern << /A 5 0 R /B 6 0 R >>";
    let content = "/Pattern cs /A scn 10 10 20 20 re f /B scn 60 60 20 20 re f";
    let out = drawn(page(
        content,
        res,
        &[cell(7), cell(8), mask("0.2"), mask("0.8")],
    ));
    near(&out, 20, 80, [204, 204, 204]);
    near(&out, 70, 30, [51, 51, 51]);
}
