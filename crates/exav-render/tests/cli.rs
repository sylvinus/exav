//! The `exav-render` command, run as built.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A new empty directory for one test.
fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Pages of 100 by 50 points, each filled with one of `colours` (`r g b`).
fn pdf(colours: &[&str], annotation: bool) -> Vec<u8> {
    let count = colours.len();
    let kids: Vec<String> = (0..count).map(|i| format!("{} 0 R", 3 + 2 * i)).collect();
    let mut objects = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        format!(
            "<< /Type /Pages /Kids [{}] /Count {count} >>",
            kids.join(" ")
        ),
    ];
    for (i, colour) in colours.iter().enumerate() {
        let content = format!("{colour} rg 0 0 100 50 re f");
        // A stamp with no appearance cannot be drawn as meant, and is said.
        let annots = if annotation {
            "/Annots [<< /Type /Annot /Subtype /Stamp /Rect [0 0 9 9] >>]"
        } else {
            ""
        };
        objects.push(format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 50] /Contents {} 0 R {annots} >>",
            4 + 2 * i
        ));
        objects.push(stream("", &content));
    }
    file_of(&objects)
}

fn stream(dictionary: &str, content: &str) -> String {
    format!(
        "<< {dictionary} /Length {} >>\nstream\n{content}\nendstream",
        content.len()
    )
}

/// A file of these objects, numbered from 1, the first the catalog.
fn file_of(objects: &[String]) -> Vec<u8> {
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

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_exav-render"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap()
}

fn status(out: &Output) -> i32 {
    out.status.code().unwrap()
}

/// Width, height and the first pixel of a PNG.
fn read(data: &[u8]) -> (u32, u32, [u8; 3]) {
    let mut reader = png::Decoder::new(std::io::Cursor::new(data))
        .read_info()
        .unwrap();
    let mut pixels = vec![0; reader.output_buffer_size().unwrap()];
    let info = reader.next_frame(&mut pixels).unwrap();
    (info.width, info.height, [pixels[0], pixels[1], pixels[2]])
}

fn png_at(path: &Path) -> (u32, u32, [u8; 3]) {
    read(&std::fs::read(path).unwrap())
}

fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn pages_are_picked_by_number_and_range() {
    let dir = scratch("pages");
    std::fs::write(
        dir.join("in.pdf"),
        pdf(&["1 0 0", "0 1 0", "0 0 1", "0 0 0"], false),
    )
    .unwrap();
    let out = run(&dir, &["in.pdf", "-o", "one.png"]);
    assert_eq!(status(&out), 0, "{out:?}");
    assert_eq!(png_at(&dir.join("one.png")), (100, 50, [255, 0, 0]));
    let out = run(&dir, &["in.pdf", "-o", "p%d.png", "--page", "2,3-4"]);
    assert_eq!(status(&out), 0, "{out:?}");
    assert_eq!(png_at(&dir.join("p2.png")).2, [0, 255, 0]);
    assert_eq!(png_at(&dir.join("p4.png")).2, [0, 0, 0]);
    let out = run(&dir, &["in.pdf", "-o", "-", "--page", "3"]);
    assert_eq!(read(&out.stdout).2, [0, 0, 255]);
    let out = run(&dir, &["in.pdf", "-o", "all.png", "--page", "1-2"]);
    assert_eq!(status(&out), 2);
    assert!(String::from_utf8_lossy(&out.stderr).contains("%d"));
    let out = run(&dir, &["in.pdf", "-o", "x%d.png", "--page", "5"]);
    assert_eq!(status(&out), 2);
}

#[test]
fn scale_dpi_and_width_set_the_size() {
    let dir = scratch("sizes");
    std::fs::write(dir.join("in.pdf"), pdf(&["1 0 0"], false)).unwrap();
    for (name, args, size) in [
        ("s.png", ["--scale", "2"], (200, 100)),
        ("d.png", ["--dpi", "144"], (200, 100)),
        ("w.png", ["--width", "33"], (33, 17)),
    ] {
        let out = run(&dir, &["in.pdf", "-o", name, args[0], args[1]]);
        assert_eq!(status(&out), 0, "{out:?}");
        let (w, h, _) = png_at(&dir.join(name));
        assert_eq!((w, h), size, "{name}");
    }
}

#[test]
fn exit_codes_say_whether_the_page_is_whole() {
    let dir = scratch("exit");
    std::fs::write(dir.join("whole.pdf"), pdf(&["1 0 0"], false)).unwrap();
    std::fs::write(dir.join("gap.pdf"), pdf(&["1 0 0"], true)).unwrap();
    std::fs::write(dir.join("text.pdf"), "hello").unwrap();
    assert_eq!(status(&run(&dir, &["whole.pdf", "-o", "a.png"])), 0);
    let out = run(&dir, &["gap.pdf", "-o", "b.png"]);
    assert_eq!(status(&out), 3);
    assert!(dir.join("b.png").exists());
    assert!(String::from_utf8_lossy(&out.stderr).contains("page 1: an annotation"));
    // A page not drawn wins over a later one drawn with gaps.
    std::fs::write(dir.join("two.pdf"), pdf(&["1 0 0", "0 1 0"], true)).unwrap();
    std::fs::create_dir(dir.join("p1.png")).unwrap();
    let args = ["two.pdf", "-o", "p%d.png", "--page", "1-2", "--force"];
    let out = run(&dir, &args);
    assert_eq!(status(&out), 2, "{out:?}");
    assert!(dir.join("p2.png").exists());
    let out = run(&dir, &["text.pdf", "-o", "c.png"]);
    assert_eq!(status(&out), 2);
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a PDF, DWG"));
}

#[test]
fn a_limit_is_set_by_its_flag_and_its_variable() {
    let dir = scratch("limit");
    std::fs::write(dir.join("in.pdf"), pdf(&["1 0 0"], false)).unwrap();
    let with = |env: Option<&str>, extra: &[&str], name: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_exav-render"));
        command
            .current_dir(&dir)
            .args(["in.pdf", "-o", name])
            .args(extra);
        if let Some(value) = env {
            command.env("EXAV_MAX_OUTPUT_PIXELS", value);
        }
        status(&command.output().unwrap())
    };
    assert_eq!(with(None, &["--max-output-pixels", "4999"], "a.png"), 2);
    assert_eq!(with(Some("4999"), &[], "b.png"), 2);
    assert_eq!(
        with(Some("4999"), &["--max-output-pixels", "off"], "c.png"),
        0
    );
    let out = Command::new(env!("CARGO_BIN_EXE_exav-render"))
        .current_dir(&dir)
        .args(["in.pdf", "-o", "d.png"])
        .env("EXAV_MAX_INPUT_BYTES", "10")
        .output()
        .unwrap();
    assert_eq!(status(&out), 2, "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("over --max-input-bytes"));
}

#[test]
fn a_password_from_a_file_opens_the_pdf() {
    let dir = scratch("password");
    let encrypted = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../exav-unpack/tests/fixtures/pdf/page_user_password_aes_256.pdf");
    std::fs::write(dir.join("list"), "nope\nuser\n").unwrap();
    let file = encrypted.to_str().unwrap();
    let out = run(&dir, &[file, "-o", "a.png"]);
    assert_eq!(status(&out), 2);
    assert!(String::from_utf8_lossy(&out.stderr).contains("password"));
    let out = run(&dir, &[file, "-o", "a.png", "--passwords-from", "list"]);
    assert_ne!(status(&out), 2, "{out:?}");
    assert!(dir.join("a.png").exists());
}

#[test]
fn a_thumbnail_of_a_picture_fits_the_box() {
    let dir = scratch("thumbnail");
    let jpeg =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../exav-imagehash/tests/fixtures/img/rgb.jpg");
    let out = run(
        &dir,
        &[
            jpeg.to_str().unwrap(),
            "-o",
            "out.png",
            "--thumbnail",
            "50x50",
        ],
    );
    assert_eq!(status(&out), 0, "{out:?}");
    let (width, height, _) = png_at(&dir.join("out.png"));
    assert_eq!((width, height), (50, 31));
}

#[test]
fn a_page_that_is_not_drawn_leaves_no_file() {
    let dir = scratch("failure");
    std::fs::write(dir.join("in.pdf"), pdf(&["1 0 0"], false)).unwrap();
    let out = run(&dir, &["in.pdf", "-o", "a.png", "--max-output-pixels", "1"]);
    assert_eq!(status(&out), 2);
    assert_eq!(entries(&dir), ["in.pdf"]);
}

#[test]
fn an_existing_file_is_kept_unless_forced() {
    let dir = scratch("exists");
    std::fs::write(dir.join("in.pdf"), pdf(&["1 0 0"], false)).unwrap();
    std::fs::write(dir.join("a.png"), "kept").unwrap();
    assert_eq!(status(&run(&dir, &["in.pdf", "-o", "a.png"])), 2);
    assert_eq!(std::fs::read(dir.join("a.png")).unwrap(), b"kept");
    assert_eq!(status(&run(&dir, &["in.pdf", "-o", "a.png", "--force"])), 0);
    assert_eq!(png_at(&dir.join("a.png")).2, [255, 0, 0]);
}

/// One page of 100 by 50 points with this content, and `extra` objects, from 5.
fn page_of(page: &str, content: &str, extra: &[String]) -> Vec<u8> {
    let mut objects = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
        format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 50] /Contents 4 0 R {page} >>"),
        stream("", content),
    ];
    objects.extend_from_slice(extra);
    file_of(&objects)
}

/// Red on the left half of the page, blue on the right.
fn halves() -> Vec<u8> {
    let content = "1 0 0 rg 0 0 50 50 re f 0 0 1 rg 50 0 50 50 re f";
    page_of("", content, &[])
}

/// Size, samples a pixel, and the pixels of a PNG.
fn picture(path: &Path) -> (u32, u32, usize, Vec<u8>) {
    let data = std::fs::read(path).unwrap();
    let mut reader = png::Decoder::new(std::io::Cursor::new(data))
        .read_info()
        .unwrap();
    let mut pixels = vec![0; reader.output_buffer_size().unwrap()];
    let info = reader.next_frame(&mut pixels).unwrap();
    pixels.truncate(info.buffer_size());
    let samples = info.color_type.samples();
    (info.width, info.height, samples, pixels)
}

/// The pixel `(x, y)` of a picture.
fn pixel(picture: &(u32, u32, usize, Vec<u8>), x: u32, y: u32) -> &[u8] {
    let at = (y * picture.0 + x) as usize * picture.2;
    &picture.3[at..at + picture.2]
}

/// Draws `in.pdf` with this view into `name`.
fn view(dir: &Path, name: &str, json: &str) -> (u32, u32, usize, Vec<u8>) {
    let out = run(dir, &["in.pdf", "-o", name, "--view", json]);
    assert_eq!(status(&out), 0, "{out:?}");
    picture(&dir.join(name))
}

#[test]
fn a_view_draws_a_region_fit_to_the_picture_on_its_ground() {
    let dir = scratch("view-region");
    std::fs::write(dir.join("in.pdf"), halves()).unwrap();
    let region = r#""region":{"x":0.5,"y":0,"width":0.5,"height":1}"#;
    let p = view(&dir, "a.png", &format!(r#"{{{region},"longEdge":20}}"#));
    assert_eq!((p.0, p.1), (20, 20));
    assert_eq!(pixel(&p, 0, 0), [0, 0, 255]);
    assert_eq!(pixel(&p, 19, 19), [0, 0, 255]);
    // Twice as wide as the region: "contain" shows what is beside it, and the
    // ground beyond the page.
    let wide = r##""width":40,"height":20,"background":"#00ff00""##;
    let p = view(&dir, "b.png", &format!("{{{region},{wide}}}"));
    assert_eq!(pixel(&p, 2, 10), [255, 0, 0]);
    assert_eq!(pixel(&p, 20, 10), [0, 0, 255]);
    assert_eq!(pixel(&p, 37, 10), [0, 255, 0]);
    let p = view(
        &dir,
        "c.png",
        &format!(r#"{{{region},{wide},"fit":"cover"}}"#),
    );
    assert_eq!(pixel(&p, 2, 10), [0, 0, 255]);
    assert_eq!(pixel(&p, 37, 10), [0, 0, 255]);
    let clear = r#""width":40,"height":20,"background":"transparent""#;
    let p = view(&dir, "d.png", &format!("{{{region},{clear}}}"));
    assert_eq!(p.2, 4);
    assert_eq!(pixel(&p, 20, 10), [0, 0, 255, 255]);
    assert_eq!(pixel(&p, 37, 10)[3], 0);
}

/// The PNG file of `picture`'s RGB pixels with one of png's own levels, written
/// as the command writes it.
fn encoded(picture: &(u32, u32, usize, Vec<u8>), level: png::Compression) -> Vec<u8> {
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, picture.0, picture.1);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.set_compression(level);
    let mut writer = encoder.write_header().unwrap();
    let mut stream = writer.stream_writer().unwrap();
    std::io::Write::write_all(&mut stream, &picture.3).unwrap();
    stream.finish().unwrap();
    drop(writer);
    out
}

#[test]
fn every_compression_level_writes_the_same_pixels() {
    let dir = scratch("compression");
    // Small squares of uneven colours, which the levels do not all pack alike.
    let content: String = (0..1250u32)
        .map(|i| {
            let n = i.wrapping_mul(2_654_435_761) >> 7;
            format!(
                "{} {} {} rg {} {} 2 2 re f ",
                f64::from(n % 7) / 6.0,
                f64::from(n % 11) / 10.0,
                f64::from(n % 5) / 4.0,
                (i % 50) * 2,
                (i / 50) * 2,
            )
        })
        .collect();
    std::fs::write(dir.join("in.pdf"), page_of("", &content, &[])).unwrap();
    let draw = |name: &str, level: &[&str]| {
        let out = run(
            &dir,
            &[&["in.pdf", "-o", name, "--scale", "4"], level].concat(),
        );
        assert_eq!(status(&out), 0, "{out:?}");
        let bytes = std::fs::read(dir.join(name)).unwrap();
        (bytes, picture(&dir.join(name)))
    };
    let (default, pixels) = draw("default.png", &[]);
    let mut files = std::collections::HashMap::new();
    for level in ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"] {
        let (bytes, p) = draw(&format!("{level}.png"), &["--compression", level]);
        assert_eq!(p, pixels, "{level}");
        files.insert(level, bytes);
    }
    assert_eq!(default, files["1"]);
    assert!(files["0"].len() > files["9"].len());
    assert_eq!(files["6"], encoded(&pixels, png::Compression::Balanced));
    assert_eq!(files["9"], encoded(&pixels, png::Compression::High));
    let out = run(&dir, &["in.pdf", "-o", "10.png", "--compression", "10"]);
    assert_eq!(status(&out), 2, "{out:?}");
    let out = Command::new(env!("CARGO_BIN_EXE_exav-render"))
        .current_dir(&dir)
        .args(["in.pdf", "-o", "env.png", "--scale", "4"])
        .env("EXAV_COMPRESSION", "0")
        .output()
        .unwrap();
    assert_eq!(status(&out), 0, "{out:?}");
    assert_eq!(std::fs::read(dir.join("env.png")).unwrap(), files["0"]);
}

#[test]
fn a_view_taller_than_a_band_is_whole() {
    let dir = scratch("view-bands");
    let content = "1 0 0 rg 0 0 100 25 re f";
    std::fs::write(dir.join("in.pdf"), page_of("", content, &[])).unwrap();
    // 3,000 by 3,000 pixels, drawn in bands of 1,396 rows.
    let p = view(
        &dir,
        "a.png",
        r#"{"region":{"x":0.5,"y":0,"width":0.5,"height":1},"width":3000}"#,
    );
    assert_eq!((p.0, p.1), (3000, 3000));
    for y in [10, 1400, 1499] {
        assert_eq!(pixel(&p, 2999, y), [255, 255, 255]);
    }
    for y in [1501, 2000, 2999] {
        assert_eq!(pixel(&p, 2999, y), [255, 0, 0]);
    }
}

#[test]
fn a_view_sizes_as_the_viewer_does() {
    let dir = scratch("view-sizes");
    std::fs::write(dir.join("in.pdf"), halves()).unwrap();
    for (name, json, size) in [
        ("l.png", r#"{"longEdge":50}"#, (50, 25)),
        ("h.png", r#"{"height":10}"#, (20, 10)),
        ("w.png", r#"{"width":33}"#, (33, 17)),
        ("b.png", r#"{"width":30,"height":30}"#, (30, 30)),
    ] {
        let p = view(&dir, name, json);
        assert_eq!((p.0, p.1), size, "{name}");
    }
    let limit = ["--max-output-pixels", "800"];
    let mut args = vec!["in.pdf", "-o", "m.png", "--view", r#"{"longEdge":100}"#];
    args.extend(limit);
    assert_eq!(status(&run(&dir, &args)), 0);
    let p = picture(&dir.join("m.png"));
    assert_eq!((p.0, p.1), (40, 20));
    args[2] = "n.png";
    args[4] = r#"{"width":100}"#;
    let out = run(&dir, &args);
    assert_eq!(status(&out), 2);
    assert!(String::from_utf8_lossy(&out.stderr).contains("--max-output-pixels"));
    let out = run(
        &dir,
        &["in.pdf", "-o", "s.png", "--view", r#"{"pages":"1"}"#],
    );
    // No size: 72 pixels an inch, as without a view.
    assert_eq!(status(&out), 0);
    run(&dir, &["in.pdf", "-o", "t.png"]);
    assert_eq!(picture(&dir.join("s.png")), picture(&dir.join("t.png")));
}

#[test]
fn flags_win_over_a_view() {
    let dir = scratch("view-flags");
    std::fs::write(dir.join("in.pdf"), pdf(&["1 0 0", "0 1 0"], false)).unwrap();
    let json = r#"{"width":10,"pages":"2"}"#;
    let p = view(&dir, "a.png", json);
    assert_eq!((p.0, p.1, pixel(&p, 0, 0)), (10, 5, &[0, 255, 0][..]));
    for (name, flag, value, size) in [
        ("w.png", "--width", "20", (20, 10)),
        ("s.png", "--scale", "2", (200, 100)),
        ("d.png", "--dpi", "36", (50, 25)),
    ] {
        let args = ["in.pdf", "-o", name, "--view", json, flag, value];
        let out = run(&dir, &[&args[..], &["--page", "1"]].concat());
        assert_eq!(status(&out), 0, "{out:?}");
        let p = picture(&dir.join(name));
        assert_eq!(
            (p.0, p.1, pixel(&p, 0, 0)),
            (size.0, size.1, &[255, 0, 0][..])
        );
    }
}

#[test]
fn a_view_is_read_from_a_file_and_standard_input() {
    let dir = scratch("view-from");
    std::fs::write(dir.join("in.pdf"), halves()).unwrap();
    std::fs::write(dir.join("v.json"), r#"{"width":10}"#).unwrap();
    assert_eq!(view(&dir, "f.png", "@v.json").0, 10);
    let out = Command::new(env!("CARGO_BIN_EXE_exav-render"))
        .current_dir(&dir)
        .args(["in.pdf", "-o", "s.png", "--view", "-"])
        .stdin(std::fs::File::open(dir.join("v.json")).unwrap())
        .output()
        .unwrap();
    assert_eq!(status(&out), 0, "{out:?}");
    assert_eq!(picture(&dir.join("s.png")).0, 10);
}

#[test]
fn what_a_view_of_a_pdf_has_not_is_refused_by_name() {
    let dir = scratch("view-refused");
    std::fs::write(dir.join("in.pdf"), halves()).unwrap();
    let camera = r#"{"position":[0,0,1],"target":[0,0,0],"aspect":1,
        "projection":{"type":"perspective","fov":45}}"#;
    let camera = format!(r#"{{"width":9,"region":{camera}}}"#);
    for (json, said) in [
        (r#"{"width":9,"zoom":2}"#, "`zoom`: not a name of a view"),
        (r#"{"width":9,"layout":"A"}"#, "`layout`: not for a PDF"),
        (
            r#"{"width":9,"lineweight":"screen"}"#,
            "`lineweight`: not for a PDF",
        ),
        (r#"{"width":9,"layers":[]}"#, "layers is a JSON object"),
        (r#"{"width":9,"signal":1}"#, "`signal`"),
        (camera.as_str(), "a camera is not for a PDF"),
        (r#"{"width":9,"region":"current"}"#, "nothing is in view"),
        (
            r#"{"width":9,"region":{"x":0,"y":0,"width":1,"height":1,"z":0}}"#,
            "`region.z`",
        ),
        (r#"{"width":9,"width":8}"#, "`width` is given twice"),
        (r#"{"width":9,"longEdge":8}"#, "not both"),
        (r#"{"width":9,"background":"red"}"#, "background"),
        (r#"{"width":9,"fit":"fill"}"#, "fit is contain or cover"),
        (r#"{"width":9"#, "not JSON"),
    ] {
        let out = run(&dir, &["in.pdf", "-o", "r.png", "--view", json]);
        assert_eq!(status(&out), 2, "{json}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(said), "{json}: {stderr}");
        assert!(!dir.join("r.png").exists());
    }
}

#[test]
fn a_view_shows_and_hides_the_layers_of_a_pdf_by_name() {
    let dir = scratch("view-layers");
    // Electricity on the left in red, shown by the file; Water on the right in
    // blue, off.
    let file = file_of(&[
        "<< /Type /Catalog /Pages 2 0 R /OCProperties << /OCGs [5 0 R 6 0 R] \
         /D << /OFF [6 0 R] >> >> >>"
            .to_string(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 50] /Contents 4 0 R \
         /Resources << /Properties << /E 5 0 R /W 6 0 R >> >> >>"
            .to_string(),
        stream(
            "",
            "/OC /E BDC 1 0 0 rg 0 0 50 50 re f EMC /OC /W BDC 0 0 1 rg 50 0 50 50 re f EMC",
        ),
        "<< /Type /OCG /Name (Electricity) >>".to_string(),
        "<< /Type /OCG /Name (Water) >>".to_string(),
    ]);
    std::fs::write(dir.join("in.pdf"), file).unwrap();
    let (white, red, blue) = ([255; 3], [255, 0, 0], [0, 0, 255]);
    for (name, json, left, right) in [
        ("file.png", "{}", red, white),
        (
            "off.png",
            r#"{"layers":{"Electricity":false}}"#,
            white,
            white,
        ),
        ("on.png", r#"{"layers":{"Water":true}}"#, red, blue),
    ] {
        let p = view(&dir, name, json);
        assert_eq!(
            (pixel(&p, 10, 10), pixel(&p, 90, 10)),
            (&left[..], &right[..]),
            "{json}"
        );
    }
    let json = r#"{"layers":{"Water":true,"Gas":false}}"#;
    let out = run(&dir, &["in.pdf", "-o", "gas.png", "--view", json]);
    assert_eq!(status(&out), 2, "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no layer \"Gas\""), "{stderr}");
    assert!(!dir.join("gas.png").exists());
}

#[test]
fn use_print_draws_what_is_for_paper() {
    let dir = scratch("view-print");
    // An annotation that prints and is not viewed.
    let annotation = "<< /Type /Annot /Subtype /Square /Rect [0 0 100 50] /F 36 \
                      /AP << /N 6 0 R >> >>"
        .to_string();
    let form = stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 100 50]",
        "1 0 0 rg 0 0 100 50 re f",
    );
    let file = page_of("/Annots [5 0 R]", "", &[annotation, form]);
    std::fs::write(dir.join("in.pdf"), file).unwrap();
    let p = view(&dir, "s.png", r#"{"width":10,"use":"screen"}"#);
    assert_eq!(pixel(&p, 5, 2), [255, 255, 255]);
    let p = view(&dir, "p.png", r#"{"width":10,"use":"print"}"#);
    assert_eq!(pixel(&p, 5, 2), [255, 0, 0]);
}

/// The names of the members of `export interface <of>` in the viewer's types.
fn typescript_names(of: &str) -> Vec<String> {
    let types = Path::new(env!("CARGO_MANIFEST_DIR")).join("../exav-viewer/ts/core/types.ts");
    let types = std::fs::read_to_string(types).unwrap();
    let start = format!("export interface {of} {{\n");
    let body = types.split_once(&start).unwrap().1;
    let body = body.split_once("\n}").unwrap().0;
    let mut names: Vec<String> = body
        .lines()
        .filter_map(|line| line.strip_prefix("  "))
        .map(|line| line.strip_prefix("readonly ").unwrap_or(line))
        .filter_map(|line| line.split_once(':'))
        .map(|(name, _)| name.trim_end_matches('?'))
        .filter(|name| name.chars().all(char::is_alphanumeric))
        .map(String::from)
        .collect();
    names.sort();
    names
}

#[test]
fn a_view_has_the_names_of_the_viewers_type() {
    use exav_render::view::{CAMERA, ELSEWHERE, OPTIONS, Of, RECT, parse};
    for (of, ours) in [
        ("RasterOptions", &OPTIONS[..]),
        ("RasterRect", &RECT[..]),
        ("CameraRegion", &CAMERA[..]),
    ] {
        let mut ours = ours.to_vec();
        ours.sort_unstable();
        assert_eq!(typescript_names(of), ours, "{of}");
    }
    for name in OPTIONS.iter().chain(&ELSEWHERE) {
        for of in [Of::Pdf, Of::Drawing, Of::Office] {
            let said = parse(format!(r#"{{"{name}":null}}"#).as_bytes(), of).unwrap_err();
            assert!(!said.contains("not a name"), "{name}: {said}");
        }
    }
}

/// Text in Helvetica, which is not in the file, of a Cyrillic letter the
/// built-in Helvetica lacks.
fn cyrillic() -> Vec<u8> {
    let font = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica \
                /Encoding << /Type /Encoding /Differences [65 /uni0414] >> >>"
        .to_string();
    page_of(
        "/Resources << /Font << /F 5 0 R >> >>",
        "BT /F 40 Tf 10 10 Td (A) Tj ET",
        &[font],
    )
}

/// A part too far off to be framed is said, and is no gap.
#[test]
fn what_a_drawing_has_outside_its_picture_is_said() {
    let dir = scratch("outside");
    let line = |x: f64, y: f64, x2: f64, y2: f64| {
        format!("0\nLINE\n8\n0\n10\n{x}\n20\n{y}\n11\n{x2}\n21\n{y2}\n")
    };
    let mut lines = String::new();
    for side in [50.0, 40.0] {
        lines += &line(0.0, 0.0, side, 0.0);
        lines += &line(side, 0.0, side, side);
        lines += &line(side, side, 0.0, side);
        lines += &line(0.0, side, 0.0, 0.0);
    }
    lines += &line(1e6, 0.0, 1e6 + 1.0, 0.0);
    let dxf = format!("0\nSECTION\n2\nENTITIES\n{lines}0\nENDSEC\n0\nEOF\n");
    std::fs::write(dir.join("in.dxf"), dxf).unwrap();
    let out = run(&dir, &["in.dxf", "-o", "a.png"]);
    assert_eq!(status(&out), 0, "{out:?}");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("entities outside the picture: 1, up to 999948 drawing units away"),
        "{said}"
    );
    // A region was asked for: what is outside it is meant to be.
    let view = r#"{"region":{"x":0,"y":0,"width":10,"height":10}}"#;
    let out = run(&dir, &["in.dxf", "-o", "b.png", "--view", view]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!said.contains("outside the picture"), "{said}");
}

#[test]
fn calibri_and_cambria_are_drawn_with_the_built_in_fonts_of_their_widths() {
    let dir = scratch("widths");
    let drawn = |name: &str| {
        let font = format!("<< /Type /Font /Subtype /TrueType /BaseFont /{name} >>");
        let data = page_of(
            "/Resources << /Font << /F 5 0 R >> >>",
            "BT /F 30 Tf 5 10 Td (Rag) Tj ET",
            &[font],
        );
        std::fs::write(dir.join("in.pdf"), data).unwrap();
        let out = run(&dir, &["in.pdf", "-o", "a.png", "--force"]);
        assert_eq!(status(&out), 0, "{out:?}");
        picture(&dir.join("a.png")).3
    };
    for (stands_for, own) in [
        // Exav Sans C is Carlito under another name.
        ("Calibri", "Carlito"),
        ("Calibri,Bold", "Carlito-Bold"),
        ("Cambria", "Caladea-Regular"),
        ("Cambria-Italic", "Caladea-Italic"),
    ] {
        let picture = drawn(stands_for);
        assert_eq!(picture, drawn(own), "{stands_for}");
        assert_ne!(picture, drawn("Arial"), "{stands_for}");
    }
}

#[test]
fn a_cyrillic_letter_is_drawn_with_a_built_in_font_or_one_of_a_directory() {
    let dir = scratch("fonts");
    std::fs::write(dir.join("in.pdf"), cyrillic()).unwrap();
    let out = run(&dir, &["in.pdf", "-o", "a.png"]);
    assert_eq!(status(&out), 0, "{out:?}");
    let built_in = picture(&dir.join("a.png"));
    assert!(built_in.3.iter().any(|&v| v < 64));
    // A directory whose Arimo is another face is drawn with that face.
    let fonts = dir.join("fonts");
    std::fs::create_dir(&fonts).unwrap();
    let cousine = Path::new(env!("CARGO_MANIFEST_DIR")).join("fonts/pdf/Cousine-Regular.woff2");
    std::fs::copy(cousine, fonts.join("other.woff2")).unwrap();
    std::fs::write(
        fonts.join("fonts.json"),
        r#"[{"file":"other.woff2","family":"Arimo","style":"normal","weight":400}]"#,
    )
    .unwrap();
    let out = run(&dir, &["in.pdf", "-o", "b.png", "--fonts", "fonts"]);
    assert_eq!(status(&out), 0, "{out:?}");
    assert_ne!(picture(&dir.join("b.png")).3, built_in.3);
}
