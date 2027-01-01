//! `exav-render` on DWG and DXF drawings, run as built.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use exav_render::cad::draw::{Fonts, Lineweight, Picture, scene};
use exav_render::draw::{DrawLimits, Gap};
use exav_render::dwg::Document;

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("plan-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/dwg")
        .join(format!("{name}.gz"));
    let mut out = Vec::new();
    std::io::Read::read_to_end(
        &mut flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap()),
        &mut out,
    )
    .unwrap();
    out
}

fn pairs(pairs: &[(u16, &str)]) -> String {
    pairs.iter().map(|(c, v)| format!("{c}\n{v}\n")).collect()
}

/// A DXF of these entities, with layer `RIGHT` and text styles `ARIAL` and
/// `ROMANS`.
fn dxf(entities: &str) -> Vec<u8> {
    let style = |name, file| pairs(&[(0, "STYLE"), (2, name), (70, "0"), (3, file)]);
    format!(
        "{}{}{}{}{}{}{entities}{}",
        pairs(&[
            (0, "SECTION"),
            (2, "TABLES"),
            (0, "TABLE"),
            (2, "LAYER"),
            (0, "LAYER"),
            (2, "RIGHT"),
            (70, "0"),
            (0, "ENDTAB"),
        ]),
        pairs(&[(0, "TABLE"), (2, "STYLE")]),
        style("ARIAL", "arial.ttf"),
        style("ROMANS", "romans.shx"),
        pairs(&[(0, "ENDTAB"), (0, "ENDSEC")]),
        pairs(&[(0, "SECTION"), (2, "ENTITIES")]),
        pairs(&[(0, "ENDSEC"), (0, "EOF")]),
    )
    .into_bytes()
}

/// A line of an indexed colour on a layer.
fn line(layer: &str, colour: &str, a: [&str; 2], b: [&str; 2]) -> String {
    pairs(&[
        (0, "LINE"),
        (8, layer),
        (62, colour),
        (10, a[0]),
        (20, a[1]),
        (11, b[0]),
        (21, b[1]),
    ])
}

/// Text of height 10 at the origin, between lines that set the extents: a
/// text does not.
fn text(style: &str, value: &str) -> String {
    line("0", "7", ["0", "-5"], ["60", "-5"])
        + &line("0", "7", ["0", "20"], ["60", "20"])
        + &pairs(&[
            (0, "TEXT"),
            (8, "0"),
            (10, "0"),
            (20, "0"),
            (40, "10"),
            (1, value),
            (7, style),
        ])
}

/// A red line on the left of 0..100 and a blue one on the right, the blue one
/// on layer `RIGHT`.
fn two_lines() -> Vec<u8> {
    dxf(&(line("0", "1", ["0", "0"], ["40", "40"])
        + &line("RIGHT", "5", ["60", "0"], ["100", "40"])))
}

fn run(dir: &Path, data: &[u8], args: &[&str]) -> Output {
    std::fs::write(dir.join("in"), data).unwrap();
    Command::new(env!("CARGO_BIN_EXE_exav-render"))
        .current_dir(dir)
        .args(["in", "-o", "out.png", "-f"])
        .args(args)
        .output()
        .unwrap()
}

fn status(out: &Output) -> i32 {
    out.status.code().unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

struct Png {
    width: u32,
    height: u32,
    pixels: Vec<u8>,
}

impl Png {
    fn count(&self, test: impl Fn(&[u8]) -> bool) -> usize {
        self.pixels
            .as_chunks::<3>()
            .0
            .iter()
            .filter(|p| test(*p))
            .count()
    }

    fn red(&self) -> usize {
        self.count(|p| p[0] > 200 && p[2] < 180)
    }

    fn blue(&self) -> usize {
        self.count(|p| p[2] > 200 && p[0] < 180)
    }

    fn ink(&self) -> usize {
        self.count(|p| p[0] < 128)
    }
}

fn picture(dir: &Path) -> Png {
    let data = std::fs::read(dir.join("out.png")).unwrap();
    let mut reader = png::Decoder::new(std::io::Cursor::new(data))
        .read_info()
        .unwrap();
    let mut pixels = vec![0; reader.output_buffer_size().unwrap()];
    let info = reader.next_frame(&mut pixels).unwrap();
    assert_eq!(info.color_type, png::ColorType::Rgb);
    Png {
        width: info.width,
        height: info.height,
        pixels,
    }
}

/// The picture of a drawing that is drawn whole.
fn drawn(name: &str, data: &[u8], args: &[&str]) -> Png {
    let dir = scratch(name);
    let out = run(&dir, data, args);
    assert_eq!(status(&out), 0, "{}", stderr(&out));
    picture(&dir)
}

/// What the command says when it draws nothing.
fn refused(name: &str, data: &[u8], args: &[&str]) -> String {
    let dir = scratch(name);
    let out = run(&dir, data, args);
    assert_eq!(status(&out), 2, "{}", stderr(&out));
    assert!(!dir.join("out.png").exists());
    stderr(&out)
}

/// A DXF that inserts the drawings of these paths, each an external reference,
/// over a blue line from corner to corner.
fn refers(paths: &[&str]) -> Vec<u8> {
    let (mut blocks, mut inserts) = (String::new(), String::new());
    for (i, path) in paths.iter().enumerate() {
        let name = format!("REF{i}");
        blocks += &pairs(&[(0, "BLOCK"), (8, "0"), (2, &name), (70, "4"), (1, path)]);
        blocks += &pairs(&[(10, "0"), (20, "0"), (0, "ENDBLK"), (8, "0")]);
        inserts += &pairs(&[(0, "INSERT"), (8, "0"), (2, &name), (10, "0"), (20, "0")]);
    }
    let host = [
        pairs(&[(0, "SECTION"), (2, "BLOCKS")]),
        blocks,
        pairs(&[(0, "ENDSEC"), (0, "SECTION"), (2, "ENTITIES")]),
        inserts,
        line("0", "5", ["0", "0"], ["100", "40"]),
        pairs(&[(0, "ENDSEC"), (0, "EOF")]),
    ];
    host.concat().into_bytes()
}

/// A folder `refs` beside the drawing, `part.dxf` in it a red line, and the
/// same outside as `secret.dxf`.
fn referred(name: &str) -> PathBuf {
    let dir = scratch(name);
    std::fs::create_dir(dir.join("refs")).unwrap();
    let red = dxf(&line("0", "1", ["0", "40"], ["100", "0"]));
    std::fs::write(dir.join("refs/part.dxf"), &red).unwrap();
    std::fs::write(dir.join("secret.dxf"), &red).unwrap();
    dir
}

/// The exit status, the red pixels and what was said.
fn with_references(dir: &Path, paths: &[&str], args: &[&str]) -> (i32, usize, String) {
    let out = run(dir, &refers(paths), args);
    let said = stderr(&out);
    assert!(matches!(status(&out), 0 | 3), "{said}");
    (status(&out), picture(dir).red(), said)
}

#[test]
fn a_reference_is_read_from_the_folder_by_its_last_part() {
    let dir = referred("xref-found");
    let written = r"C:\Projects\old\PART.DXF";
    let (code, red, said) = with_references(&dir, &[written], &[]);
    assert_eq!((code, red), (3, 0), "{said}");
    assert!(said.contains("content in files not read: 1"), "{said}");
    for written in [
        written,
        "part.dxf",
        r"\\server\share\part.dxf",
        "D:part.dxf",
    ] {
        let (code, red, said) = with_references(&dir, &[written], &["--xrefs", "refs"]);
        assert!(code == 0 && red > 100, "{written}: {code} {red} {said}");
    }
}

#[test]
fn nothing_outside_the_folder_of_references_is_read() {
    let dir = referred("xref-outside");
    let absolute = dir.join("secret.dxf").display().to_string();
    for written in [
        "../secret.dxf",
        r"..\secret.dxf",
        &absolute,
        "..",
        "refs/..",
    ] {
        let (code, red, said) = with_references(&dir, &[written], &["--xrefs", "refs"]);
        assert_eq!((code, red), (3, 0), "{written}: {said}");
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("../secret.dxf", dir.join("refs/link.dxf")).unwrap();
        std::os::unix::fs::symlink("part.dxf", dir.join("refs/within.dxf")).unwrap();
        let (code, red, said) = with_references(&dir, &["link.dxf"], &["--xrefs", "refs"]);
        assert_eq!((code, red), (3, 0), "{said}");
        assert!(said.contains("a link out of the folder"), "{said}");
        let (code, _, said) = with_references(&dir, &["within.dxf"], &["--xrefs", "refs"]);
        assert_eq!(code, 0, "{said}");
    }
}

#[test]
fn a_drawing_referred_to_at_two_depths_is_drawn_at_both() {
    let dir = referred("xref-depths");
    std::fs::write(dir.join("refs/outer.dxf"), refers(&["part.dxf"])).unwrap();
    for paths in [["part.dxf", "outer.dxf"], ["outer.dxf", "part.dxf"]] {
        let (code, _, said) = with_references(&dir, &paths, &["--xrefs", "refs"]);
        assert_eq!(code, 0, "{paths:?}: {said}");
    }
}

#[test]
fn references_that_never_end_or_have_nothing_in_them_stop() {
    let dir = referred("xref-stop");
    let itself = ["a/loop.dxf", "b/loop.dxf", "c/loop.dxf"];
    std::fs::write(dir.join("refs/loop.dxf"), refers(&itself)).unwrap();
    std::fs::write(dir.join("refs/empty.dxf"), dxf("")).unwrap();
    for path in ["loop.dxf", "empty.dxf"] {
        let args = ["--xrefs", "refs", "--max-xrefs", "off"];
        let (code, _, said) = with_references(&dir, &[path], &args);
        assert_eq!(code, 3, "{path}: {said}");
    }
}

#[test]
fn a_reference_cut_at_the_entity_limit_is_told() {
    let dir = referred("xref-cut");
    let many = line("0", "1", ["0", "40"], ["100", "0"]).repeat(40);
    std::fs::write(dir.join("refs/many.dxf"), dxf(&many)).unwrap();
    let whole = ["--xrefs", "refs"];
    assert_eq!(with_references(&dir, &["many.dxf"], &whole).0, 0);
    let cut = ["--xrefs", "refs", "--max-entities", "20"];
    let (code, red, said) = with_references(&dir, &["many.dxf"], &cut);
    assert!(code == 3 && red > 100, "{code} {red} {said}");
}

#[test]
fn a_reference_over_the_input_limit_is_left_out() {
    let dir = referred("xref-big");
    let many = line("0", "1", ["0", "40"], ["100", "0"]).repeat(400);
    let big = dxf(&many);
    let max = refers(&["many.dxf"]).len();
    assert!(big.len() > max);
    std::fs::write(dir.join("refs/many.dxf"), big).unwrap();
    let max = max.to_string();
    let args = ["--xrefs", "refs", "--max-input-bytes", &max];
    let (code, red, said) = with_references(&dir, &["many.dxf"], &args);
    assert_eq!((code, red), (3, 0), "{said}");
    assert!(said.contains("over --max-input-bytes"), "{said}");
}

#[test]
fn max_xrefs_bounds_the_drawings_read_nested_ones_included() {
    let dir = referred("xref-bound");
    std::fs::write(dir.join("refs/outer.dxf"), refers(&["part.dxf"])).unwrap();
    let (code, red, said) = with_references(&dir, &["outer.dxf"], &["--xrefs", "refs"]);
    assert!(code == 0 && red > 100, "{code} {red} {said}");
    let args = ["--xrefs", "refs", "--max-xrefs", "1"];
    let (code, red, said) = with_references(&dir, &["outer.dxf"], &args);
    assert_eq!((code, red), (3, 0), "{said}");
    assert!(said.contains("--max-xrefs"), "{said}");
    let args = ["--xrefs", "refs", "--max-xrefs", "off"];
    assert_eq!(with_references(&dir, &["outer.dxf"], &args).0, 0);
}

#[test]
fn model_space_is_2048_pixels_on_its_longer_side() {
    let p = drawn("size", &two_lines(), &[]);
    // The extents, 100 by 40, with the margin of a fit.
    assert_eq!((p.width, p.height), (2048, 819));
    assert!(p.red() > 100 && p.blue() > 100);
    let p = drawn("width", &two_lines(), &["--width", "300"]);
    assert_eq!((p.width, p.height), (300, 120));
}

#[test]
fn a_region_shows_its_part_of_the_drawing() {
    let view = r#"{"region":{"x":0,"y":0,"width":50,"height":40},"width":200}"#;
    let p = drawn("region", &two_lines(), &["--view", view]);
    assert_eq!((p.width, p.height), (200, 160));
    assert!(p.red() > 50);
    assert_eq!(p.blue(), 0);
}

#[test]
fn a_hidden_layer_is_not_drawn() {
    let view = r#"{"layers":{"RIGHT":false},"width":200}"#;
    let p = drawn("hidden", &two_lines(), &["--view", view]);
    assert!(p.red() > 50);
    assert_eq!(p.blue(), 0);
    let said = refused(
        "no-layer",
        &two_lines(),
        &["--view", r#"{"layers":{"NONE":false}}"#],
    );
    assert!(said.contains("no layer \"NONE\""), "{said}");
}

#[test]
fn a_layout_is_drawn_when_asked_for() {
    let data = fixture("layouts.dxf");
    let model = drawn("model", &data, &["--width", "400"]);
    let a = drawn(
        "layout",
        &data,
        &["--view", r#"{"layout":"A","width":400}"#],
    );
    assert_ne!((model.width, model.height), (a.width, a.height));
    // A paper layout has points: 72 pixels an inch without a size.
    let at_72 = drawn("points", &data, &["--view", r#"{"layout":"A"}"#]);
    let at_144 = drawn(
        "scale",
        &data,
        &["--view", r#"{"layout":"A"}"#, "--dpi", "144"],
    );
    assert!(at_144.width.abs_diff(2 * at_72.width) <= 1);
    let said = refused("no-layout", &data, &["--view", r#"{"layout":"Z"}"#]);
    assert!(said.contains("no layout \"Z\""), "{said}");
}

#[test]
fn what_a_drawing_has_no_use_for_is_refused() {
    let data = two_lines();
    for (args, part) in [
        (vec!["--scale", "2"], "no physical size"),
        (vec!["--page", "1"], "--page"),
        (vec!["--view", r#"{"use":"print"}"#], "`use`"),
        (vec!["--view", r#"{"pages":"1"}"#], "`pages`"),
        (
            vec!["--view", r#"{"region":{"position":[0,0,0]}}"#],
            "camera",
        ),
        (vec!["--view", r#"{"region":"current"}"#], "current"),
    ] {
        let said = refused("refused", &data, &args);
        assert!(said.contains(part), "{args:?}: {said}");
    }
}

#[test]
fn a_named_font_has_outlines_and_a_stroke_font_its_strokes() {
    let at = ["--width", "600"];
    let arial = drawn("arial", &dxf(&text("ARIAL", "HELLO")), &at);
    let shx = drawn("shx", &dxf(&text("ROMANS", "HELLO")), &at);
    // Letters of the outline font are filled; strokes are a pixel wide.
    assert!(shx.ink() > 100, "{}", shx.ink());
    assert!(arial.ink() > 2 * shx.ink(), "{} {}", arial.ink(), shx.ink());
}

#[test]
fn a_character_no_font_has_is_said() {
    let dir = scratch("missing");
    let out = run(&dir, &dxf(&text("ARIAL", "A\\U+4E2D")), &["--width", "200"]);
    assert_eq!(status(&out), 3);
    assert!(
        stderr(&out).contains("no font has U+4E2D"),
        "{}",
        stderr(&out)
    );
    assert!(picture(&dir).ink() > 0);
    // A control character has no shape to miss.
    let p = drawn(
        "control",
        &dxf(&text("ARIAL", "A\\U+001FB")),
        &["--width", "200"],
    );
    assert!(p.ink() > 0);
}

#[test]
fn each_limit_is_an_option() {
    let data = two_lines();
    for (name, args, part) in [
        (
            "entities",
            ["--max-entities", "1"],
            "left out at a limit: 1",
        ),
        (
            "primitives",
            ["--max-primitives", "1"],
            "left out at a limit",
        ),
        ("scene", ["--max-scene-bytes", "1"], "exav-render:"),
    ] {
        let dir = scratch(name);
        let out = run(&dir, &data, &args);
        assert_eq!(status(&out), 3, "{name}: {}", stderr(&out));
        assert!(stderr(&out).contains(part), "{name}: {}", stderr(&out));
        let off = [args[0], "off", "--width", "100"];
        assert_eq!(status(&run(&dir, &data, &off)), 0, "{name}");
    }
    let said = refused(
        "pixels",
        &data,
        &["--max-output-pixels", "100", "--width", "300"],
    );
    assert!(said.contains("--max-output-pixels"), "{said}");
    // A size taken from the longer side is brought down to the limit instead.
    let p = drawn("fewer-pixels", &data, &["--max-output-pixels", "1000"]);
    assert!(p.width * p.height <= 1000);
    let said = refused("file", &data, &["--max-input-bytes", "10"]);
    assert!(said.contains("over --max-input-bytes"), "{said}");
    let dwg = fixture("plan.dwg");
    refused("sections", &dwg, &["--max-decompressed-bytes", "100"]);
    drawn("sections-off", &dwg, &["--max-decompressed-bytes", "off"]);
}

#[test]
fn a_drawing_past_its_time_says_so() {
    let document = Document::parse(&two_lines()).unwrap();
    let drawing = document.tessellate_within(None, Some([255; 3]), usize::MAX);
    let picture = Picture {
        width: 100,
        height: 40,
        center: [50.0, 20.0],
        units: 1.0,
        ground: [255; 3],
        opaque: true,
        lineweight: Lineweight::Screen,
        layers: Vec::new(),
    };
    let limits = DrawLimits {
        max_page_time: Some(std::time::Duration::ZERO),
        ..DrawLimits::default()
    };
    let (scene, _) = scene(&drawing, &picture, &mut Fonts::new(0), &limits);
    assert!(scene.gaps.contains(&Gap::Time), "{:?}", scene.gaps);
}
