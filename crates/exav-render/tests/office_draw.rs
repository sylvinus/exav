//! Office files drawn by the `exav-render` command, run as built.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Two pages of 612 by 792 points, with a word on each.
const RTF: &[u8] = br"{\rtf1\ansi\paperw12240\paperh15840 One\page Two\par}";

/// A new directory for one test, with `file` in it.
fn scratch(name: &str, file: &str, data: &[u8]) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("office-draw-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(file), data).unwrap();
    dir
}

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_exav-render"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap()
}

/// Drawn, whole or not.
fn draws(dir: &Path, args: &[&str]) {
    let out = run(dir, args);
    assert!(matches!(out.status.code(), Some(0 | 3)), "{out:?}");
}

/// Not drawn, for a reason that holds `why`, and nothing written.
fn refuses(dir: &Path, args: &[&str], why: &str) {
    let out = run(dir, args);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(said.contains(why), "{said}");
    assert!(!dir.join("no.png").exists());
}

/// Width, height and RGB pixels.
fn picture(path: PathBuf) -> (u32, u32, Vec<u8>) {
    let data = std::fs::read(path).unwrap();
    let mut reader = png::Decoder::new(std::io::Cursor::new(data))
        .read_info()
        .unwrap();
    let mut pixels = vec![0; reader.output_buffer_size().unwrap()];
    let info = reader.next_frame(&mut pixels).unwrap();
    assert_eq!(info.color_type, png::ColorType::Rgb);
    pixels.truncate(info.buffer_size());
    (info.width, info.height, pixels)
}

fn size(path: PathBuf) -> (u32, u32) {
    let (width, height, _) = picture(path);
    (width, height)
}

#[test]
fn the_pages_asked_for_are_drawn_at_the_size_asked_for() {
    let dir = scratch("sizes", "in.rtf", RTF);
    draws(&dir, &["in.rtf", "-o", "p-%d.png", "--page", "1-2"]);
    let (width, height, first) = picture(dir.join("p-1.png"));
    assert_eq!((width, height), (612, 792));
    let (.., second) = picture(dir.join("p-2.png"));
    assert!(first.iter().any(|&v| v < 128), "the first page is blank");
    assert_ne!(first, second);

    draws(&dir, &["in.rtf", "-o", "dpi.png", "--dpi", "96"]);
    assert_eq!(size(dir.join("dpi.png")), (816, 1056));
    draws(&dir, &["in.rtf", "-o", "w.png", "--width", "300"]);
    assert_eq!(size(dir.join("w.png")).0, 300);
    let view = r#"{"longEdge":396,"pages":"2"}"#;
    draws(&dir, &["in.rtf", "-o", "edge.png", "--view", view]);
    assert_eq!(size(dir.join("edge.png")), (306, 396));
}

#[test]
fn a_region_is_cut_out_of_the_page() {
    let dir = scratch("region", "in.rtf", RTF);
    let view = r##"{"region":{"x":-0.5,"y":0,"width":1,"height":0.5},"background":"#f00"}"##;
    draws(&dir, &["in.rtf", "-o", "out.png", "--view", view]);
    let (width, height, pixels) = picture(dir.join("out.png"));
    assert_eq!((width, height), (612, 396));
    assert_eq!(pixels[..3], [255, 0, 0]);
    // The page's own corner.
    assert_eq!(pixels[306 * 3..307 * 3], [255, 255, 255]);
}

#[test]
fn what_an_office_file_does_not_have_is_refused() {
    let dir = scratch("refused", "in.rtf", RTF);
    let with = |more: &[&'static str], why: &str| {
        let args: Vec<&str> = ["in.rtf", "-o", "no.png"]
            .into_iter()
            .chain(more.iter().copied())
            .collect();
        refuses(&dir, &args, why);
    };
    // The last page asked for is not in the file; the first is not asked for.
    with(&["--page", "3"], "the file has 2 page(s)");
    with(&["--page", "1-2"], "%d");
    with(&["--xrefs", "."], "not for an Office file");
    with(&["--view", r#"{"layers":{"a":true}}"#], "`layers`");
    with(&["--view", r#"{"background":"transparent"}"#], "opaque");
    with(&["--scale", "0"], "over 0");
    with(&["--width", "8000"], "whole page");
    with(&["--max-output-pixels", "100"], "--max-output-pixels");
    with(&["--max-object-bytes", "64"], "limit");
}

/// A page that says "Hello", and one more stored part.
fn docx(more: Option<(&str, &[u8])>) -> Vec<u8> {
    use exav_unpack::zip_write::{FileOptions, Method, ZipWriter};
    use std::io::Write;

    let mut zip = ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, part) in [
        (
            "[Content_Types].xml",
            r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#,
        ),
        (
            "_rels/.rels",
            r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#,
        ),
        (
            "word/document.xml",
            r#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Hello</w:t></w:r></w:p><w:sectPr><w:pgSz w:w="12240" w:h="15840"/></w:sectPr></w:body></w:document>"#,
        ),
    ] {
        zip.start_file(name, FileOptions::default()).unwrap();
        zip.write_all(part.as_bytes()).unwrap();
    }
    if let Some((name, data)) = more {
        let stored = FileOptions::default().method(Method::Stored);
        zip.start_file(name, stored).unwrap();
        zip.write_all(data).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

#[test]
fn a_damaged_picture_part_does_not_refuse_the_document() {
    const PICTURE: &[u8] = b"\x89PNG\r\n\x1a\n, the bytes of a picture";
    let mut file = docx(Some(("word/media/image1.png", PICTURE)));
    // No longer the bytes its checksum was made of.
    let at = file.windows(PICTURE.len()).position(|w| w == PICTURE);
    file[at.unwrap() + 20] ^= 1;
    let dir = scratch("damaged-part", "in.docx", &file);
    std::fs::write(dir.join("plain.docx"), docx(None)).unwrap();
    let out = run(&dir, &["in.docx", "-o", "out.png"]);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    draws(&dir, &["plain.docx", "-o", "plain.png"]);
    assert_eq!(picture(dir.join("out.png")), picture(dir.join("plain.png")));
    // A page not drawn wins over the gap.
    std::fs::create_dir(dir.join("taken.png")).unwrap();
    let out = run(&dir, &["in.docx", "-o", "taken.png", "--force"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
}

#[test]
fn an_encrypted_docx_opens_with_the_passwords_given() {
    let docx = docx(None);
    let (info, package) = exav_unpack::encrypt_ooxml(&docx, "secret", true);
    let file = exav_unpack::cfb::build(&[
        ("EncryptionInfo", &info[..]),
        ("EncryptedPackage", &package[..]),
    ]);

    let dir = scratch("password", "in.docx", &file);
    std::fs::write(dir.join("plain.docx"), &docx).unwrap();
    std::fs::write(dir.join("list"), "wrong\nsecret\n").unwrap();
    refuses(&dir, &["in.docx", "-o", "no.png"], "password");
    let list = ["--passwords-from", "list"];
    draws(&dir, &["in.docx", "-o", "out.png", list[0], list[1]]);
    draws(&dir, &["plain.docx", "-o", "plain.png"]);
    assert_eq!(picture(dir.join("out.png")), picture(dir.join("plain.png")));
    assert_eq!(size(dir.join("out.png")), (612, 792));
}

/// Three black cells under each other, of 30 points, from row 2: rows 1 and 2
/// are frozen, and no grid line shows between the cells.
#[test]
fn rows_under_the_frozen_ones_are_drawn_whole() {
    const SHEET: &str = r##"<?xml version="1.0"?><?mso-application progid="Excel.Sheet"?><Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" xmlns:x="urn:schemas-microsoft-com:office:excel" xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet"><Styles><Style ss:ID="d"><Interior ss:Color="#000000" ss:Pattern="Solid"/></Style></Styles><Worksheet ss:Name="A"><Table><Row ss:AutoFitHeight="0" ss:Height="30"/><Row ss:AutoFitHeight="0" ss:Height="30"><Cell ss:StyleID="d"/></Row><Row ss:AutoFitHeight="0" ss:Height="30"><Cell ss:StyleID="d"/></Row><Row ss:AutoFitHeight="0" ss:Height="30"><Cell ss:StyleID="d"/></Row></Table><x:WorksheetOptions><x:FreezePanes/><x:FrozenNoSplit/><x:SplitHorizontal>2</x:SplitHorizontal><x:TopRowBottomPane>2</x:TopRowBottomPane></x:WorksheetOptions></Worksheet></Workbook>"##;
    let dir = scratch("frozen", "in.xml", SHEET.as_bytes());
    draws(&dir, &["in.xml", "-o", "out.png"]);
    let (width, height, pixels) = picture(dir.join("out.png"));
    assert_eq!(height, 120);
    let dark = |y: u32| pixels[((y * width + width / 2) * 3) as usize] < 40;
    // Row 60 to 61 holds the line under the frozen rows.
    let rows: Vec<u32> = (0..height)
        .filter(|&y| dark(y) && !(59..62).contains(&y))
        .collect();
    let want: Vec<u32> = (31..119).filter(|y| !(59..62).contains(y)).collect();
    assert!(want.iter().all(|y| rows.contains(y)), "{rows:?}");
}

/// Draws `file`, which holds `text`, and says what was on stderr.
fn drawn_with(name: &str, ext: &str, file: &str) -> (Vec<u8>, String) {
    let dir = scratch(name, ext, file.as_bytes());
    let out = run(&dir, &[ext, "-o", "out.png"]);
    assert!(matches!(out.status.code(), Some(0 | 3)), "{out:?}");
    let (.., pixels) = picture(dir.join("out.png"));
    (pixels, String::from_utf8_lossy(&out.stderr).into_owned())
}

/// A Hebrew letter is not in the default font and is in another built-in one;
/// a private-use character is in none.
fn drawn_from_another_face(name: &str, ext: &str, file: impl Fn(u32) -> String) {
    let (hebrew, said) = drawn_with(&format!("{name}-hebrew"), ext, &file(0x5D0));
    assert!(!said.contains("in no font"), "{said}");
    let (none, said) = drawn_with(&format!("{name}-none"), ext, &file(0xE000));
    assert!(said.contains("in no font"), "{said}");
    assert_ne!(hebrew, none, "{name}: the letter is drawn as a missing one");
}

#[test]
fn a_document_takes_a_character_from_another_face() {
    drawn_from_another_face("docx", "in.rtf", |c| {
        let c = c as u16 as i16;
        format!(r"{{\rtf1\ansi\paperw4000\paperh3000 A\u{c}? B\par}}")
    });
}

#[test]
fn a_sheet_takes_a_character_from_another_face() {
    drawn_from_another_face("xlsx", "in.xml", |c| {
        format!(
            r#"<?xml version="1.0"?><?mso-application progid="Excel.Sheet"?><Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet"><Styles><Style ss:ID="c"><Font ss:FontName="Calibri"/></Style></Styles><Worksheet ss:Name="A"><Table><Row><Cell ss:StyleID="c"><Data ss:Type="String">A&#{c}; B</Data></Cell></Row></Table></Worksheet></Workbook>"#
        )
    });
}

#[test]
fn a_slide_takes_a_character_from_another_face() {
    drawn_from_another_face("pptx", "in.xml", |c| {
        format!(
            r#"<office:document xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" office:version="1.2" office:mimetype="application/vnd.oasis.opendocument.presentation"><office:body><office:presentation><draw:page draw:name="p1"><draw:frame svg:x="1cm" svg:y="1cm" svg:width="10cm" svg:height="3cm"><draw:text-box><text:p>A&#{c}; B</text:p></draw:text-box></draw:frame></draw:page></office:presentation></office:body></office:document>"#
        )
    });
}

/// The office examples of the viewer's demo (CC0).
const PACKAGES: [(&str, &[u8]); 3] = [
    (
        "in.docx",
        include_bytes!("../../exav-viewer/demo/examples/files/office/handbook.docx"),
    ),
    (
        "in.xlsx",
        include_bytes!("../../exav-viewer/demo/examples/files/office/workbook.xlsx"),
    ),
    (
        "in.pptx",
        include_bytes!("../../exav-viewer/demo/examples/files/office/deck.pptx"),
    ),
];

#[test]
fn each_package_format_is_drawn() {
    for (name, file) in PACKAGES {
        let dir = scratch(name, name, file);
        // Whole: nothing of these is left out.
        let out = run(&dir, &[name, "-o", "out.png"]);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let (.., pixels) = picture(dir.join("out.png"));
        assert!(pixels.iter().any(|&v| v < 128), "{name} is blank");
        draws(&dir, &[name, "--thumbnail", "128", "-o", "small.png"]);
        assert!(dir.join("small.png").exists(), "{name}");
    }
}

#[test]
fn a_sheet_and_a_slide_are_drawn() {
    const SHEET: &str = r#"<?xml version="1.0"?><?mso-application progid="Excel.Sheet"?><Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet"><Worksheet ss:Name="A"><Table><Row><Cell><Data ss:Type="String">Hello</Data></Cell></Row></Table></Worksheet></Workbook>"#;
    const SLIDE: &str = r#"<office:document xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" office:version="1.2" office:mimetype="application/vnd.oasis.opendocument.presentation"><office:body><office:presentation><draw:page draw:name="p1"><draw:frame svg:x="1cm" svg:y="1cm" svg:width="10cm" svg:height="3cm"><draw:text-box><text:p>Hello</text:p></draw:text-box></draw:frame></draw:page></office:presentation></office:body></office:document>"#;
    for (name, file) in [("sheet", SHEET), ("slide", SLIDE)] {
        let dir = scratch(name, "in.xml", file.as_bytes());
        draws(&dir, &["in.xml", "-o", "out.png"]);
        let (.., pixels) = picture(dir.join("out.png"));
        assert!(pixels.iter().any(|&v| v < 128), "{name} is blank");
    }
}
