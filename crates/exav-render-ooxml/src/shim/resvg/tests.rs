//! Expected pixels are written in: the drawings are chosen so that they can be
//! worked out by hand.

use std::sync::Arc;

use super::guard;
use super::render;
use super::tiny_skia::{Pixmap, Transform};
use super::usvg::{self, Error, Options, Tree, fontdb, roxmltree};

const TINOS: &[u8] = include_bytes!("../../../../exav-render/fonts/pdf/Tinos-Regular.woff2");

fn parse_with(body: &str, options: &Options<'_>) -> Result<Tree, Error> {
    let svg = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 20 20" preserveAspectRatio="none">{body}</svg>"#
    );
    let document = roxmltree::Document::parse(&svg).unwrap();
    Tree::from_xmltree(&document, options)
}

fn parse(body: &str) -> Result<Tree, Error> {
    parse_with(body, &Options::default())
}

fn draw_tree(tree: &Tree) -> Pixmap {
    let size = tree.size().to_int_size();
    let mut pixmap = Pixmap::new(size.width(), size.height()).unwrap();
    render(tree, Transform::identity(), &mut pixmap.as_mut());
    pixmap
}

fn draw(body: &str) -> Pixmap {
    draw_tree(&parse(body).unwrap())
}

/// `[r, g, b, a]`, premultiplied.
fn at(p: &Pixmap, x: u32, y: u32) -> [u8; 4] {
    let c = p.pixel(x, y).unwrap();
    [c.red(), c.green(), c.blue(), c.alpha()]
}

const NOTHING: [u8; 4] = [0, 0, 0, 0];
const RED: [u8; 4] = [255, 0, 0, 255];
const BLUE: [u8; 4] = [0, 0, 255, 255];

#[test]
fn paths_fill_and_stroke() {
    let p = draw(
        r##"<path d="M2 2H8V8H2Z" fill="#f00"/><path d="M10 5L18 5" fill="none" stroke="#0000ff" stroke-width="2"/>"##,
    );
    assert_eq!(at(&p, 4, 4), RED);
    assert_eq!(at(&p, 9, 4), NOTHING);
    assert_eq!(at(&p, 14, 4), BLUE);
    assert_eq!(at(&p, 14, 6), NOTHING);
    let p = draw(
        r##"<path d="M0 0H9V9H0ZM3 3H6V6H3Z" fill="#f00" fill-rule="evenodd" fill-opacity="0.5"/><path d="M0 12L20 12" stroke="#f00" stroke-width="2" stroke-dasharray="4 2 1"/>"##,
    );
    assert_eq!(at(&p, 1, 1), [128, 0, 0, 128]);
    assert_eq!(at(&p, 4, 4), NOTHING);
    // An odd list of dashes runs twice: 4 on, 2 off, 1 on, 4 off.
    let row: Vec<u8> = (0..14).map(|x| at(&p, x, 11)[3]).collect();
    assert_eq!(
        row,
        [255, 255, 255, 255, 0, 0, 255, 0, 0, 0, 0, 255, 255, 0]
    );
}

#[test]
fn clip_paths_cut_and_chain() {
    let p = draw(
        r##"<defs><clipPath id="c0"><path d="M0 0H10V20H0Z"/></clipPath></defs><defs><clipPath id="c1" clip-path="url(#c0)"><path d="M0 0H20V10H0Z"/></clipPath></defs><g clip-path="url(#c1)"><path d="M0 0H20V20H0Z" fill="#f00"/></g>"##,
    );
    assert_eq!(at(&p, 5, 5), RED);
    assert_eq!(at(&p, 15, 5), NOTHING);
    assert_eq!(at(&p, 5, 15), NOTHING);
}

#[test]
fn gradients_and_patterns() {
    let p = draw(
        r##"<defs><linearGradient id="p0" gradientUnits="userSpaceOnUse" x1="0" y1="0" x2="20" y2="0" spreadMethod="pad"><stop offset="0" stop-color="#000000"/><stop offset="1" stop-color="#ff0000"/></linearGradient></defs><path d="M0 0H20V4H0Z" fill="url(#p0)"/><defs><pattern id="p1" patternUnits="userSpaceOnUse" width="4" height="4"><rect width="2" height="4" fill="#0000ff"/></pattern></defs><path d="M0 8H20V12H0Z" fill="url(#p1)"/>"##,
    );
    assert_eq!(at(&p, 0, 1), [6, 0, 0, 255]);
    assert_eq!(at(&p, 19, 1), [249, 0, 0, 255]);
    let row: Vec<bool> = (0..8).map(|x| at(&p, x, 9)[2] > 128).collect();
    assert_eq!(row, [true, true, false, false, true, true, false, false]);
}

fn png_url(rgba: [u8; 4]) -> String {
    let mut bytes = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut bytes, 1, 1);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder
            .write_header()
            .unwrap()
            .write_image_data(&rgba)
            .unwrap();
    }
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::from("data:image/png;base64,");
    for chunk in bytes.chunks(3) {
        let mut group = [0; 4];
        group[1..=chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes(group);
        for i in 0..4 {
            text.push(if i <= chunk.len() {
                char::from(alphabet[(bits >> (18 - 6 * i)) as usize & 63])
            } else {
                '='
            });
        }
    }
    text
}

#[test]
fn pictures_are_placed_and_may_be_left_out_by_the_resolver() {
    let body = format!(
        r##"<image width="1" height="1" preserveAspectRatio="none" transform="matrix(10 0 0 10 5 5)" href="{}"/>"##,
        png_url([0, 255, 0, 255])
    );
    let p = draw(&body);
    assert_eq!(at(&p, 10, 10), [0, 255, 0, 255]);
    assert_eq!(at(&p, 2, 2), NOTHING);
    let mut options = Options::default();
    options.image_href_resolver.resolve_data = Box::new(|_, _, _| None);
    let p = draw_tree(&parse_with(&body, &options).unwrap());
    assert_eq!(at(&p, 10, 10), NOTHING);
    let options = Options {
        max_image_pixels: 0,
        ..Options::default()
    };
    assert_eq!(parse_with(&body, &options).err(), Some(Error::TooLarge));
}

fn fonts() -> Options<'static> {
    let mut database = fontdb::Database::new();
    database.load_font_data(exav_unpack::woff2::decode(TINOS, 1 << 24).unwrap());
    Options {
        fontdb: Arc::new(database),
        ..Options::default()
    }
}

/// The columns and rows that hold ink, as `(left, top, right, bottom)`.
fn ink(p: &Pixmap) -> Option<(u32, u32, u32, u32)> {
    let inked = (0..p.height())
        .flat_map(|y| (0..p.width()).map(move |x| (x, y)))
        .filter(|&(x, y)| at(p, x, y)[3] > 127);
    inked.fold(None, |held, (x, y)| {
        let (l, t, r, b) = held.unwrap_or((x, y, x, y));
        Some((l.min(x), t.min(y), r.max(x), b.max(y)))
    })
}

fn text(extra: &str, content: &str) -> Pixmap {
    let body = format!(
        r##"<text transform="matrix(1 0 0 1 10 15)" font-family="'Missing', serif" font-size="14" fill="#000000" xml:space="preserve" x="0" y="0"{extra}>{content}</text>"##
    );
    draw_tree(&parse_with(&body, &fonts()).unwrap())
}

#[test]
fn text_is_drawn_from_the_fonts_given() {
    // An L: a stem and a foot, from its origin, on the baseline at row 15.
    let start = ink(&text("", "L")).unwrap();
    assert!(start.0 >= 10 && start.0 <= 11, "{start:?}");
    assert!((5..=6).contains(&start.1) && start.3 == 14, "{start:?}");
    let end = ink(&text(r#" text-anchor="end""#, "L")).unwrap();
    assert!(end.2 < 10, "{end:?}");
    let middle = ink(&text(r#" text-anchor="middle""#, "L")).unwrap();
    assert!(middle.0 < 10 && middle.2 >= 10, "{middle:?}");
    // The underline is below the baseline, under the whole width.
    let under = ink(&text(r#" text-decoration="underline""#, "L")).unwrap();
    assert!(under.3 > start.3 && under.0 == 10, "{under:?}");
    // Markup characters arrive as themselves, and spaces take room.
    let spaced = ink(&text("", "  &lt;")).unwrap();
    assert!(spaced.0 >= 16, "{spaced:?}");
    // A family and fallbacks the database does not hold: its first face.
    assert!(start.0 >= 10, "{start:?}");
    // With no font at all the text would be lost, so the picture is refused.
    assert_eq!(
        parse(r#"<text font-size="14">L</text>"#).err(),
        Some(Error::Unsupported("text with no font"))
    );
}

#[test]
fn what_is_drawn_wrong_or_left_out_is_told() {
    let partial = |run: &dyn Fn()| guard::file(guard::Limits::OFF, run).1.is_partial();
    assert!(!partial(&|| drop(text("", "ab"))));
    assert!(partial(&|| drop(text("", "\u{5d0}\u{5d1}"))));
    // A pattern tile of less than a pixel.
    assert!(partial(&|| drop(draw(
        r##"<defs><pattern id="p" width="0.1" height="0.1" patternUnits="userSpaceOnUse"><rect width="1" height="1"/></pattern></defs><rect width="20" height="20" fill="url(#p)"/>"##
    ))));
}

#[test]
fn pictures_are_told_apart_after_one_is_dropped() {
    // The first resolver drops the bytes of a picture of no width, then the
    // next picture's bytes may take their address.
    let zero = format!(
        r##"<image width="0" height="1" href="{}"/><image width="10" height="10" preserveAspectRatio="none" href="{}"/>"##,
        png_url([255, 0, 0, 255]),
        png_url([0, 0, 255, 255])
    );
    for _ in 0..50 {
        assert_eq!(at(&draw(&zero), 5, 5), BLUE);
    }
}

#[test]
fn a_position_for_each_character() {
    let body = r##"<text transform="matrix(1 0 0 1 0 15)" font-family="serif" font-size="10" xml:space="preserve" x="1 12" y="0">ll</text>"##;
    let p = draw_tree(&parse_with(body, &fonts()).unwrap());
    let columns: Vec<u32> = (0..20).filter(|&x| at(&p, x, 11)[3] > 100).collect();
    assert!(columns.iter().any(|&x| x < 4), "{columns:?}");
    assert!(
        columns.iter().any(|&x| (12..15).contains(&x)),
        "{columns:?}"
    );
    assert!(
        !columns.iter().any(|&x| (5..12).contains(&x)),
        "{columns:?}"
    );
}

#[test]
fn what_is_not_read_is_refused() {
    let unsupported = |body: &str| matches!(parse(body), Err(Error::Unsupported(_)));
    for body in [
        r##"<use href="#a"/>"##,
        r##"<style>path{fill:red}</style>"##,
        r##"<circle r="4"/>"##,
        r##"<path d="M0 0H4V4Z" style="fill:red"/>"##,
        r##"<path d="M0 0a1 1 0 0 0 1 1Z"/>"##,
        r##"<path d="M0 0H4V4Z" fill="red"/>"##,
        r##"<path d="M0 0H4V4Z" transform="scale(2)"/>"##,
        r##"<image width="4" height="4" href="https://example.invalid/a.png"/>"##,
        r##"<image width="4" height="4" href="data:image/svg+xml;base64,PHN2Zy8+"/>"##,
        r##"<text><tspan>a</tspan></text>"##,
        r##"<path d="M0 0H4V4Z" fill="url(http://example.invalid/g#a)"/>"##,
        r##"<g>loose</g>"##,
    ] {
        assert!(unsupported(body), "{body}");
    }
    assert_eq!(
        parse(r##"<path d="M0 0H4V4Z" fill="url(#none)"/>"##).err(),
        Some(Error::Invalid("a reference to nothing"))
    );
    assert_eq!(
        parse(r##"<defs><clipPath id="a" clip-path="url(#a)"/></defs><g clip-path="url(#a)"/>"##)
            .err(),
        Some(Error::Invalid("a clip path clipped by itself"))
    );
    let deep = "<g>".repeat(80) + r##"<path d="M0 0H4V4Z"/>"## + &"</g>".repeat(80);
    assert_eq!(parse(&deep).err(), Some(Error::TooLarge));
    let looped = r##"<defs><pattern id="a" patternUnits="userSpaceOnUse" width="4" height="4"><rect width="2" height="2" fill="url(#a)"/></pattern></defs><path d="M0 0H4V4Z" fill="url(#a)"/>"##;
    assert!(unsupported(looped));
}

#[test]
fn the_xml_reader_is_strict() {
    use roxmltree::{Document, ParsingOptions};
    let error = |text: &str| Document::parse(text).err();
    assert_eq!(
        error(r#"<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>"#),
        Some(roxmltree::Error::DtdDetected)
    );
    for text in [
        "<a>&x;</a>",
        "<a></b>",
        "<a>",
        "<a/><a/>",
        "text",
        r#"<a k="1" k="2"/>"#,
    ] {
        assert_eq!(error(text), Some(roxmltree::Error::Malformed), "{text}");
    }
    let few = ParsingOptions {
        nodes_limit: 2,
        ..ParsingOptions::default()
    };
    assert_eq!(
        Document::parse_with_options("<a><b/><c/></a>", few).err(),
        Some(roxmltree::Error::NodesLimitReached)
    );
    let document = Document::parse(r#"<a x="&amp;&#65;"><b>&lt;c<![CDATA[>]]></b></a>"#).unwrap();
    let root = document.root_element();
    assert_eq!(root.attribute("x"), Some("&A"));
    let b = root.children().next().unwrap();
    assert_eq!(b.children().next().unwrap().text(), Some("<c>"));
    assert_eq!(b.ancestors().count(), 3);
    assert_eq!(document.descendants().count(), 4);
}

#[test]
fn the_limits_are_those_of_the_file() {
    let run = |limits, body: &str| {
        let (tree, report) = guard::file(limits, || parse_with(body, &fonts()));
        (tree.err(), report.reasons().collect::<Vec<_>>())
    };
    let picture = format!(
        r#"<image width="1" height="1" preserveAspectRatio="none" href="{}"/>"#,
        png_url([0, 255, 0, 255])
    );
    let limits = guard::Limits {
        svg_text_segments: Some(4),
        svg_image_pixels: Some(0),
        ..guard::Limits::OFF
    };
    let text = r#"<text font-family="serif">Text</text>"#;
    for (body, reason) in [
        (text, guard::Reason::SvgTextSegments),
        (picture.as_str(), guard::Reason::SvgImagePixels),
    ] {
        assert_eq!(run(limits, body), (Some(Error::TooLarge), vec![reason]));
        assert_eq!(run(guard::Limits::OFF, body), (None, vec![]));
    }
}

#[test]
fn text_outlines_are_bounded() {
    let options = Options {
        max_text_segments: 4,
        ..fonts()
    };
    let body = r#"<text font-family="serif">Text</text>"#;
    assert_eq!(parse_with(body, &options).err(), Some(Error::TooLarge));
    // The tree the cost estimate walks.
    let tree = parse_with(body, &fonts()).unwrap();
    let [usvg::Node::Text(held)] = tree.root().children() else {
        panic!("one text");
    };
    assert!(matches!(held.flattened().children(), [usvg::Node::Path(_)]));
}
