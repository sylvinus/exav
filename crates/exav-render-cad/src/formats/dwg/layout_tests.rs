//! What is framed, and where text and symbols land, on drawings built here.

use super::scene::Scene;
use super::tessellate::Tessellator;
use crate::cad::{
    Attribute, Block, Drawing, Entity, EntityKind, Image, ImageDef, Layer, Layout, Line,
    MLeaderContext, MLeaderLine, MLeaderRoot, MODEL_SPACE, MText, MultiLeader, PAPER_SPACE, Point,
    Text, Vec2, Vec3,
};

fn entity(kind: EntityKind) -> Entity {
    Entity {
        kind,
        ..Entity::default()
    }
}

fn block(name: &str, record: u64, entities: Vec<Entity>) -> Block {
    Block {
        name: name.to_string(),
        record: crate::cad::Handle(record),
        entities,
        ..Block::default()
    }
}

fn line(a: [f64; 2], b: [f64; 2]) -> Entity {
    entity(EntityKind::Line(Line {
        start: Vec3::new(a[0], a[1], 0.0),
        end: Vec3::new(b[0], b[1], 0.0),
        ..Line::default()
    }))
}

fn drawing(entities: Vec<Entity>) -> Drawing {
    Drawing {
        blocks: vec![block(MODEL_SPACE, 1, entities)],
        ..Drawing::default()
    }
}

fn model(doc: &Drawing) -> Scene {
    let mut t = Tessellator::new(doc);
    t.run();
    t.scene
}

fn mtext(text: &str, height: f64, width: f64) -> Entity {
    entity(EntityKind::MText(Box::new(MText {
        text: text.to_string(),
        height,
        reference_width: width,
        attachment: 1,
        ..MText::default()
    })))
}

/// Where each run of the drawing's stroke text starts.
fn starts(s: &Scene) -> Vec<(String, [f64; 2])> {
    s.search_texts
        .iter()
        .map(|r| (r.text.clone(), [r.x, r.y]))
        .collect()
}

fn at(s: &Scene, text: &str) -> [f64; 2] {
    let all = starts(s);
    all.iter()
        .find(|r| r.0 == text)
        .unwrap_or_else(|| panic!("no {text:?} in {all:?}"))
        .1
}

#[test]
fn indents_and_tabs_are_text_heights_with_x_and_units_without() {
    let s = model(&drawing(vec![mtext(r"\pxl4;ab", 2.0, 0.0)]));
    assert_eq!(at(&s, "ab")[0], 8.0);
    let s = model(&drawing(vec![mtext(r"\pl4;ab", 2.0, 0.0)]));
    assert_eq!(at(&s, "ab")[0], 4.0);
    let s = model(&drawing(vec![mtext("\\pxt5,9;a\tb\tc", 2.0, 0.0)]));
    assert_eq!((at(&s, "b")[0], at(&s, "c")[0]), (10.0, 18.0));
}

#[test]
fn wrapping_counts_the_indent_and_the_tabs() {
    let lines = |raw: &str| {
        let s = model(&drawing(vec![mtext(raw, 1.0, 12.0)]));
        starts(&s).len()
    };
    assert_eq!(lines("aaaa bbbb"), 1);
    assert_eq!(lines(r"\pxl10;aaaa bbbb"), 2);
    let s = model(&drawing(vec![mtext("\\pxt9;a\tbbbbbbb", 1.0, 12.0)]));
    assert!(at(&s, "bbbbbbb")[1] < at(&s, "a")[1], "{:?}", starts(&s));
}

#[test]
fn a_justified_paragraph_spreads_its_wrapped_lines() {
    let s = model(&drawing(vec![mtext(
        r"\pxqj;aa aa aa dddddddddddddddd",
        1.0,
        12.0,
    )]));
    let runs = starts(&s);
    let x: Vec<f64> = runs
        .iter()
        .filter(|r| r.0 == "aa")
        .map(|r| r.1[0])
        .collect();
    assert_eq!(x.len(), 3, "{runs:?}");
    // The two gaps take the same share, and the line ends at the box.
    assert!((x[2] - 2.0 * x[1]).abs() < 1e-9 && x[0] == 0.0, "{runs:?}");
    assert!(x[2] > 8.0 && x[2] < 12.0, "{runs:?}");
    // The last line of the paragraph is left as it is.
    let last = runs.iter().find(|r| r.0.starts_with("dd")).unwrap();
    assert!(last.1[0] == 0.0 && last.1[1] < -1.5, "{runs:?}");
}

/// The glyphs of a stroke run are fitted to the advances of the font named, so
/// the run is as long as in that font.
#[test]
fn stroke_glyphs_take_the_widths_of_the_shape_font_named() {
    let bounds = |font: &str, value: &str| {
        let mut doc = drawing(vec![entity(EntityKind::Text(Box::new(Text {
            value: value.to_string(),
            height: 1.0,
            width_factor: 1.0,
            style: "s".to_string(),
            ..Text::default()
        })))]);
        doc.text_styles = vec![crate::cad::TextStyle {
            name: "s".to_string(),
            font_file: font.to_string(),
            ..Default::default()
        }];
        model(&doc).bounds().expect("strokes")
    };
    let txt = bounds("txt", "AAAAAAAAAA")[2];
    let simplex = bounds("simplex.shx", "AAAAAAAAAA")[2];
    // Ten advances of 1.047 cap heights, less the last one's right side.
    assert!((10.0..10.47).contains(&simplex), "{simplex}");
    assert!(txt < 9.0, "{txt}");
    // The "A" itself is widened, from 6 ninths of the cap height.
    let one = bounds("simplex.shx", "A");
    assert!((one[2] - one[0] - 0.805).abs() < 0.01, "{one:?}");
}

#[test]
fn a_line_wraps_by_the_face_most_of_it_is_in() {
    // In Arial both words fit the box; in simplex they do not.
    let raw = r"{\fArial|b0|i0;.}\Fsimplex|c0;AAAA AAAA";
    let s = model(&drawing(vec![mtext(raw, 1.0, 9.0)]));
    let ys: Vec<f64> = starts(&s).iter().map(|r| r.1[1]).collect();
    assert!(ys.iter().any(|&y| y < ys[0] - 1.0), "{:?}", starts(&s));
}

#[test]
fn a_raw_line_feed_breaks_the_line() {
    let s = model(&drawing(vec![mtext("first\r\nsecond", 1.0, 0.0)]));
    assert!(
        at(&s, "second")[1] < at(&s, "first")[1] - 1.0,
        "{:?}",
        starts(&s)
    );
}

#[test]
fn paragraph_line_spacing_replaces_the_entitys() {
    let drop = |code: &str| {
        let s = model(&drawing(vec![mtext(&format!("{code}a\\Pb"), 3.0, 0.0)]));
        at(&s, "a")[1] - at(&s, "b")[1]
    };
    assert!((drop("") - 4.98).abs() < 1e-9);
    assert!((drop(r"\pxsm1.5;") - 7.47).abs() < 1e-9);
    assert!((drop(r"\pxse0.8;") - 3.984).abs() < 1e-9);
    // Held to the format's range.
    assert!((drop(r"\pxsm-3;") - 1.245).abs() < 1e-9);
}

#[test]
fn space_before_and_after_paragraphs_adds_up() {
    // Height 3: a line advances 4.98.
    let s = model(&drawing(vec![mtext(
        r"\pxb1,a0.5;a\Pb\P\pxb0.25,a*;c\Pd",
        3.0,
        0.0,
    )]));
    let y = |t: &str| at(&s, t)[1];
    // The first paragraph's own space before pushes it down.
    assert!((y("a") + 3.0 + 3.0).abs() < 1e-9, "{}", y("a"));
    assert!((y("a") - y("b") - (4.98 + 1.5 + 3.0)).abs() < 1e-9);
    assert!((y("b") - y("c") - (4.98 + 1.5 + 0.75)).abs() < 1e-9);
    assert!((y("c") - y("d") - (4.98 + 0.75)).abs() < 1e-9);
    // Wrapped lines of one paragraph have none between them.
    let s = model(&drawing(vec![mtext(r"\pxb1,a1;aaaa bbbb", 1.0, 4.0)]));
    assert!((at(&s, "aaaa")[1] - at(&s, "bbbb")[1] - 1.66).abs() < 1e-9);
}

#[test]
fn hostile_paragraph_codes_stay_bounded() {
    let raw = format!(
        "\\pxl1e300,i-1e300,r-1e300,sm1e999,se-5,b1e308,a1e308,t{};{}\\P\\plnan,inan,bnan,a-5,tnan,9;x",
        "3,".repeat(100_000),
        "\ta".repeat(1_000_000),
    );
    let s = model(&drawing(vec![mtext(&raw, 1.0, 5.0)]));
    let runs = starts(&s);
    assert!(runs.iter().any(|r| r.0 == "x"));
    assert!(
        runs.iter().all(|r| r.1.iter().all(|c| c.is_finite())),
        "a run is nowhere"
    );
}

#[test]
fn a_stacked_fraction_among_other_words_is_drawn_once() {
    let s = model(&drawing(vec![mtext(r"aa \S1/2; bb cc", 3.0, 100.0)]));
    let runs: Vec<_> = starts(&s).into_iter().map(|r| r.0).collect();
    let count = |t: &str| runs.iter().filter(|r| *r == t).count();
    assert_eq!((count("1"), count("2")), (1, 1), "{runs:?}");
}

#[test]
fn what_is_left_out_of_the_first_view_is_counted() {
    let square = |at: f64, side: f64| {
        let p = [[at, 0.0], [at + side, 0.0], [at + side, side], [at, side]];
        (0..4).map(move |i| line(p[i], p[(i + 1) % 4]))
    };
    let mut entities: Vec<Entity> = square(0.0, 50.0).chain(square(0.0, 40.0)).collect();
    entities.push(line([1e6, 0.0], [1e6 + 1.0, 0.0]));
    entities.push(line([1e6, 1.0], [1e6 + 1.0, 1.0]));
    // Reaching into the view, so seen.
    entities.push(line([1e6, 10.0], [10.0, 10.0]));
    let doc = drawing(entities);
    let mut t = Tessellator::new(&doc);
    t.run();
    assert_eq!(t.warnings.outside_view, 2);
    let reach = t.warnings.outside_reach;
    assert!((reach - (1e6 - 52.0)).abs() < 1.0, "{reach}");

    let doc = drawing(square(0.0, 50.0).collect());
    let mut t = Tessellator::new(&doc);
    t.run();
    assert_eq!(t.warnings.outside_view, 0);
}

#[test]
fn a_multileader_arrow_takes_the_size_of_its_context() {
    let leader = MultiLeader {
        arrowhead_size: 0.18,
        content_type: 2,
        context: MLeaderContext {
            scale: 7.0,
            arrowhead_size: 0.1,
            leaders: vec![MLeaderRoot {
                lines: vec![MLeaderLine {
                    vertices: vec![Vec3::new(0.0, 0.0, 0.0), Vec3::new(10.0, 0.0, 0.0)],
                    index: 0,
                }],
                ..MLeaderRoot::default()
            }],
            ..MLeaderContext::default()
        },
        ..MultiLeader::default()
    };
    let s = model(&drawing(vec![entity(EntityKind::MultiLeader(Box::new(
        leader,
    )))]));
    let length = s.fills.iter().map(|v| v.x).fold(0.0, f64::max);
    assert!((length - 0.1).abs() < 1e-9, "arrow {length}");
}

#[test]
fn a_loose_attribute_definition_shows_its_tag() {
    let attdef = entity(EntityKind::AttributeDefinition(Box::new(Attribute {
        tag: "TAG".to_string(),
        text: Text {
            value: "default".to_string(),
            height: 1.0,
            ..Text::default()
        },
        ..Attribute::default()
    })));
    let s = model(&drawing(vec![attdef.clone()]));
    assert_eq!(starts(&s)[0].0, "TAG");
    // Inside a block it is the template of an ATTRIB and draws nothing.
    let insert = entity(EntityKind::Insert(Box::new(crate::cad::Insert {
        block_name: "B".to_string(),
        ..crate::cad::Insert::default()
    })));
    let mut doc = drawing(vec![insert]);
    doc.blocks.push(block("B", 2, vec![attdef]));
    assert!(starts(&model(&doc)).is_empty());
}

#[test]
fn a_definition_point_is_a_dot_whatever_the_point_symbol() {
    let point = |layer: &str| Entity {
        layer: layer.to_string(),
        ..entity(EntityKind::Point(Point::default()))
    };
    let strokes = |layer: &str| {
        let mut doc = drawing(vec![point(layer)]);
        doc.header.pdmode = 35;
        model(&doc).strokes.len()
    };
    assert_eq!(strokes("Defpoints"), 1);
    assert!(strokes("0") > 2);
}

#[test]
fn a_missing_images_name_is_inside_its_frame() {
    let mut doc = drawing(vec![entity(EntityKind::Image(Box::new(Image {
        u_vector: Vec3::new(0.1, 0.0, 0.0),
        v_vector: Vec3::new(0.0, 0.1, 0.0),
        size: Vec2::new(200.0, 100.0),
        image_def: crate::cad::Handle(9),
        ..Image::default()
    })))]);
    doc.image_defs.push(ImageDef {
        handle: crate::cad::Handle(9),
        file_name: r"C:\plans\a_long_file_name_of_a_logo.png".to_string(),
        ..ImageDef::default()
    });
    let s = model(&doc);
    let p = at(&s, "a_long_file_name_of_a_logo.png");
    assert!(p[0] > 0.0 && p[1] > 0.0, "{p:?}");
    assert_eq!(s.bounds(), Some([0.0, 0.0, 20.0, 10.0]));
}

#[test]
fn a_missing_references_name_does_not_enlarge_the_frame() {
    let insert = entity(EntityKind::Insert(Box::new(crate::cad::Insert {
        block_name: "X".to_string(),
        ..crate::cad::Insert::default()
    })));
    let mut doc = drawing(vec![line([0.0, 0.0], [50.0, 30.0]), insert]);
    let mut xref = block("X", 2, Vec::new());
    xref.flags = 4;
    xref.xref_path = "a/very/long/path/to/the/drawing/it/refers/to.dwg".to_string();
    doc.blocks.push(xref);
    doc.header.textsize = 500.0;
    let s = model(&doc);
    assert_eq!(s.bounds(), Some([0.0, 0.0, 50.0, 30.0]));
    let run = &s.search_texts[0];
    assert!((run.height() - 0.3).abs() < 1e-9, "height {}", run.height());
}

#[test]
fn a_frozen_layer_does_not_count_in_the_frame() {
    let mut far = line([1000.0, 1000.0], [1001.0, 1001.0]);
    far.layer = "Cold".to_string();
    let mut doc = drawing(vec![line([0.0, 0.0], [50.0, 30.0]), far]);
    for (name, flags) in [("0", 0), ("Cold", 1)] {
        doc.layers.push(Layer {
            name: name.to_string(),
            flags,
            ..Layer::default()
        });
    }
    let s = model(&doc);
    assert_eq!(s.bounds(), Some([0.0, 0.0, 50.0, 30.0]));
    assert_eq!(s.strokes.len(), 2, "the frozen line is still drawn");
}

#[test]
fn leaving_a_stray_out_does_not_narrow_what_is_left() {
    let rect = |x: f64, w: f64, h: f64| {
        [[0.0, 0.0], [w, 0.0], [w, h], [0.0, h], [0.0, 0.0]]
            .windows(2)
            .map(|p| line([x + p[0][0], p[0][1]], [x + p[1][0], p[1][1]]))
            .collect::<Vec<_>>()
    };
    // A wide frame with few points around a detail with many.
    let mut entities = rect(0.0, 1000.0, 600.0);
    entities.extend((0..1000).map(|i| {
        let y = 10.0 + f64::from(i) / 1000.0;
        line([10.0, y], [11.0, y])
    }));
    for _ in 0..3 {
        entities.extend(rect(1e7, 1.0, 1.0));
    }
    assert_eq!(
        model(&drawing(entities)).bounds(),
        Some([0.0, 0.0, 1000.0, 600.0])
    );
}

fn sheet(entities: Vec<Entity>, paper: [f64; 2], rotation: i16) -> (Scene, Option<[f64; 4]>) {
    let mut doc = drawing(Vec::new());
    doc.blocks.push(block(PAPER_SPACE, 2, entities));
    let mut layout = Layout {
        name: "Layout1".to_string(),
        tab_order: 1,
        block_record: crate::cad::Handle(2),
        ..Layout::default()
    };
    layout.plot.paper_width = paper[0];
    layout.plot.paper_height = paper[1];
    layout.plot.paper_units = 1;
    layout.plot.rotation = rotation;
    layout.plot.margins = [1.0, 2.0, 3.0, 4.0];
    doc.layouts.push(layout);
    let mut t = Tessellator::new(&doc);
    assert!(t.run_layout("Layout1"));
    let paper = t.sheet.paper;
    (t.scene, paper)
}

#[test]
fn limits_nobody_set_give_way_to_the_page_setup_then_the_contents() {
    let big = || vec![line([0.0, 0.0], [200.0, 100.0])];
    let (s, paper) = sheet(big(), [210.0, 297.0], 1);
    assert_eq!(paper, Some([-4.0, -1.0, 293.0, 209.0]));
    assert_eq!(s.bounds(), paper);
    let (s, paper) = sheet(big(), [0.0, 0.0], 0);
    assert_eq!((paper, s.bounds()), (None, Some([0.0, 0.0, 200.0, 100.0])));
    let (s, paper) = sheet(vec![line([1.0, 1.0], [11.0, 8.0])], [0.0, 0.0], 0);
    assert_eq!(paper, Some([0.0, 0.0, 12.0, 9.0]));
    assert_eq!(s.bounds(), paper);
}
