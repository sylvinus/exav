//! What the `office_*` targets share: a package made from the input, and the
//! checks on what the format crates draw of it.
//!
//! The input of the structured targets is a list of parts, each a line
//! `@@@ name` and the bytes up to the next such line. The target zips them
//! with the parts a package cannot do without and the relationships between
//! those it was given, so mutations reach the XML and not the ZIP. A part of
//! the input replaces the one the target would have written.
#![allow(dead_code)]

use std::io::{Cursor, Write};
use std::ops::ControlFlow;
use std::sync::Once;

use exav_fuzz_support::alloc::bounded;
use exav_render_ooxml::shim::guard::{self, Limits, Reason};
use exav_render_ooxml::{Face, Fallback, set_fallback};
use exav_unpack::zip_write::{FileOptions, Method, ZipWriter};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Docx,
    Xlsx,
    Pptx,
}

/// Pages, slides or sheets drawn of one file.
const PAGES: usize = 3;
/// The most pixels a drawn page may have.
const MAX_PAGE_PIXELS: u64 = 100_000_000;
const MAX_PARTS: usize = 64;

const REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/";
const RELS_NS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const MAIN_NS: &str = "application/vnd.openxmlformats-officedocument.";

type Parts = Vec<(String, Vec<u8>)>;

fn put(parts: &mut Parts, name: &str, data: Vec<u8>) {
    match parts.iter_mut().find(|(n, _)| n == name) {
        Some(part) => part.1 = data,
        None => parts.push((name.to_string(), data)),
    }
}

/// Adds `name` unless the input has it.
fn base(parts: &mut Parts, name: &str, data: String) {
    if !parts.iter().any(|(n, _)| n == name) {
        parts.push((name.to_string(), data.into_bytes()));
    }
}

fn parse(input: &[u8]) -> Parts {
    const MARK: &[u8] = b"@@@ ";
    let mut starts = Vec::new();
    for i in 0..input.len() {
        if input[i..].starts_with(MARK) && (i == 0 || input[i - 1] == b'\n') {
            starts.push(i);
        }
    }
    let mut parts = Parts::new();
    for (k, &start) in starts.iter().enumerate().take(MAX_PARTS) {
        // The newline before the next marker belongs to the marker.
        let end = starts.get(k + 1).map_or(input.len(), |&n| n - 1);
        let body = &input[start + MARK.len()..end.max(start + MARK.len())];
        let line = body.iter().position(|&b| b == b'\n').unwrap_or(body.len());
        let Ok(name) = std::str::from_utf8(&body[..line]) else {
            continue;
        };
        let data = body.get(line + 1..).unwrap_or(&[]);
        if !name.is_empty() && name.len() <= 200 {
            put(&mut parts, name, data.to_vec());
        }
    }
    parts
}

/// The relationships of a part, by the names of the targets. The id of one is
/// `r_` and the file name without its extension.
fn rels(targets: &[(&str, &str)]) -> String {
    let mut out = format!(r#"<?xml version="1.0"?><Relationships xmlns="{RELS_NS}">"#);
    for (kind, target) in targets {
        let file = target.rsplit('/').next().unwrap_or(target);
        let stem = file.split('.').next().unwrap_or(file);
        let kind = match *kind {
            "diagramDrawing" => {
                "http://schemas.microsoft.com/office/2007/relationships/diagramDrawing".to_string()
            }
            kind => format!("{REL}{kind}"),
        };
        out.push_str(&format!(
            r#"<Relationship Id="r_{stem}" Type="{kind}" Target="{target}"/>"#
        ));
    }
    out.push_str("</Relationships>");
    out
}

/// The relationship type of a part by its name under the format's folder.
fn rel_kind(name: &str) -> Option<&'static str> {
    let file = name.rsplit('/').next()?;
    let dir = name.rsplit_once('/').map_or("", |(d, _)| d);
    let kind = match (dir, file) {
        ("", "styles.xml") => "styles",
        ("", "numbering.xml") => "numbering",
        ("", "settings.xml") => "settings",
        ("", "fontTable.xml") => "fontTable",
        ("", "footnotes.xml") => "footnotes",
        ("", "endnotes.xml") => "endnotes",
        ("", "comments.xml") => "comments",
        ("", "sharedStrings.xml") => "sharedStrings",
        ("", f) if f.starts_with("header") => "header",
        ("", f) if f.starts_with("footer") => "footer",
        ("theme", _) => "theme",
        ("media", _) => "image",
        ("charts", _) => "chart",
        ("diagrams", f) if f.starts_with("data") => "diagramData",
        ("diagrams", f) if f.starts_with("layout") => "diagramLayout",
        ("diagrams", f) if f.starts_with("quickStyle") => "diagramQuickStyle",
        ("diagrams", f) if f.starts_with("colors") => "diagramColors",
        ("diagrams", f) if f.starts_with("drawing") => "diagramDrawing",
        _ => return None,
    };
    Some(kind)
}

/// The names under `root` that are numbered `prefix1`, `prefix2`, ...
fn numbered(parts: &Parts, prefix: &str) -> Vec<usize> {
    let mut found: Vec<usize> = parts
        .iter()
        .filter_map(|(n, _)| n.strip_prefix(prefix)?.strip_suffix(".xml")?.parse().ok())
        .collect();
    found.sort_unstable();
    found.dedup();
    found
}

fn content_types(parts: &Parts) -> String {
    let mut out = String::from(concat!(
        r#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">"#,
        r#"<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>"#,
        r#"<Default Extension="xml" ContentType="application/xml"/>"#,
        r#"<Default Extension="png" ContentType="image/png"/>"#,
        r#"<Default Extension="jpeg" ContentType="image/jpeg"/>"#,
        r#"<Default Extension="emf" ContentType="image/x-emf"/>"#,
        r#"<Default Extension="wmf" ContentType="image/x-wmf"/>"#,
    ));
    for (name, _) in parts {
        let kind = match name.as_str() {
            "word/document.xml" => "wordprocessingml.document.main+xml",
            "word/styles.xml" => "wordprocessingml.styles+xml",
            "word/numbering.xml" => "wordprocessingml.numbering+xml",
            "word/settings.xml" => "wordprocessingml.settings+xml",
            "word/footnotes.xml" => "wordprocessingml.footnotes+xml",
            "word/endnotes.xml" => "wordprocessingml.endnotes+xml",
            "xl/workbook.xml" => "spreadsheetml.sheet.main+xml",
            "xl/styles.xml" => "spreadsheetml.styles+xml",
            "xl/sharedStrings.xml" => "spreadsheetml.sharedStrings+xml",
            "ppt/presentation.xml" => "presentationml.presentation.main+xml",
            n if n.starts_with("word/header") => "wordprocessingml.header+xml",
            n if n.starts_with("word/footer") => "wordprocessingml.footer+xml",
            n if n.starts_with("xl/worksheets/sheet") => "spreadsheetml.worksheet+xml",
            n if n.starts_with("xl/drawings/drawing") => "drawing+xml",
            n if n.starts_with("ppt/slides/slide") => "presentationml.slide+xml",
            n if n.starts_with("ppt/slideLayouts/") => "presentationml.slideLayout+xml",
            n if n.starts_with("ppt/slideMasters/") => "presentationml.slideMaster+xml",
            n if n.starts_with("ppt/notesSlides/") => "presentationml.notesSlide+xml",
            n if n.contains("/theme/theme") => "theme+xml",
            n if n.contains("/charts/chart") => "drawingml.chart+xml",
            n if n.contains("/diagrams/data") => "drawingml.diagramData+xml",
            n if n.contains("/diagrams/layout") => "drawingml.diagramLayout+xml",
            _ => continue,
        };
        if name.ends_with(".xml") {
            out.push_str(&format!(
                r#"<Override PartName="/{name}" ContentType="{MAIN_NS}{kind}"/>"#
            ));
        }
    }
    out.push_str("</Types>");
    out
}

fn root_rels(main: &str) -> String {
    rels(&[("officeDocument", main)])
}

/// The relationships of `owner`'s folder to the parts of `shared`, which are
/// given with `up` before them.
fn shared(parts: &Parts, root: &str, up: &str, kinds: &[&str]) -> Vec<(&'static str, String)> {
    parts
        .iter()
        .filter_map(|(n, _)| {
            let under = n.strip_prefix(root)?;
            let kind = rel_kind(under)?;
            kinds
                .contains(&kind)
                .then(|| (kind, format!("{up}{under}")))
        })
        .collect()
}

fn put_rels(parts: &mut Parts, name: &str, targets: &[(&str, String)]) {
    let targets: Vec<(&str, &str)> = targets.iter().map(|(k, t)| (*k, t.as_str())).collect();
    base(parts, name, rels(&targets));
}

const DRAWN: &[&str] = &[
    "image",
    "chart",
    "diagramData",
    "diagramLayout",
    "diagramQuickStyle",
    "diagramColors",
    "diagramDrawing",
];

fn complete_docx(parts: &mut Parts) {
    base(
        parts,
        "word/document.xml",
        concat!(
            r#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">"#,
            r#"<w:body><w:p><w:r><w:t>a</w:t></w:r></w:p></w:body></w:document>"#
        )
        .into(),
    );
    let all = [
        "styles", "numbering", "settings", "fontTable", "footnotes", "endnotes", "comments",
        "header", "footer", "theme",
    ];
    let mut targets = shared(parts, "word/", "", &all);
    targets.extend(shared(parts, "word/", "", DRAWN));
    put_rels(parts, "word/_rels/document.xml.rels", &targets);
    let drawn = shared(parts, "word/", "", &["image"]);
    for kind in ["header", "footer"] {
        for n in numbered(parts, &format!("word/{kind}")) {
            put_rels(parts, &format!("word/_rels/{kind}{n}.xml.rels"), &drawn);
        }
    }
    base(parts, "_rels/.rels", root_rels("word/document.xml"));
}

fn complete_xlsx(parts: &mut Parts) {
    let mut sheets = numbered(parts, "xl/worksheets/sheet");
    if sheets.is_empty() {
        sheets.push(1);
        base(
            parts,
            "xl/worksheets/sheet1.xml",
            concat!(
                r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">"#,
                r#"<sheetData><row r="1"><c r="A1"><v>1</v></c></row></sheetData></worksheet>"#
            )
            .into(),
        );
    }
    let mut book = String::from(concat!(
        r#"<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" "#,
        r#"xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>"#
    ));
    let mut targets = shared(parts, "xl/", "", &["styles", "sharedStrings", "theme"]);
    for n in &sheets {
        book.push_str(&format!(
            r#"<sheet name="S{n}" sheetId="{n}" r:id="r_sheet{n}"/>"#
        ));
        targets.push(("worksheet", format!("worksheets/sheet{n}.xml")));
    }
    book.push_str("</sheets></workbook>");
    base(parts, "xl/workbook.xml", book);
    put_rels(parts, "xl/_rels/workbook.xml.rels", &targets);
    let drawings = numbered(parts, "xl/drawings/drawing");
    for &n in &drawings {
        if sheets.contains(&n) {
            put_rels(
                parts,
                &format!("xl/worksheets/_rels/sheet{n}.xml.rels"),
                &[("drawing", format!("../drawings/drawing{n}.xml"))],
            );
        }
        let drawn = shared(parts, "xl/", "../", DRAWN);
        put_rels(parts, &format!("xl/drawings/_rels/drawing{n}.xml.rels"), &drawn);
    }
    base(parts, "_rels/.rels", root_rels("xl/workbook.xml"));
}

fn complete_pptx(parts: &mut Parts) {
    let p_ns = concat!(
        r#"xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" "#,
        r#"xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" "#,
        r#"xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships""#
    );
    let tree = concat!(
        r#"<p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/>"#,
        r#"</p:nvGrpSpPr><p:grpSpPr/></p:spTree></p:cSld>"#
    );
    let mut slides = numbered(parts, "ppt/slides/slide");
    if slides.is_empty() {
        slides.push(1);
        base(parts, "ppt/slides/slide1.xml", format!("<p:sld {p_ns}>{tree}</p:sld>"));
    }
    let mut layouts = numbered(parts, "ppt/slideLayouts/slideLayout");
    if layouts.is_empty() {
        layouts.push(1);
        base(
            parts,
            "ppt/slideLayouts/slideLayout1.xml",
            format!("<p:sldLayout {p_ns}>{tree}</p:sldLayout>"),
        );
    }
    let mut masters = numbered(parts, "ppt/slideMasters/slideMaster");
    if masters.is_empty() {
        masters.push(1);
        let mut master = format!("<p:sldMaster {p_ns}>{tree}<p:sldLayoutIdLst>");
        for (i, n) in layouts.iter().enumerate() {
            master.push_str(&format!(
                r#"<p:sldLayoutId id="{}" r:id="r_slideLayout{n}"/>"#,
                2147483649u64 + i as u64
            ));
        }
        master.push_str("</p:sldLayoutIdLst></p:sldMaster>");
        base(parts, "ppt/slideMasters/slideMaster1.xml", master);
    }
    let mut targets = shared(parts, "ppt/", "", &["theme"]);
    let mut pres = format!("<p:presentation {p_ns}><p:sldMasterIdLst>");
    for (i, n) in masters.iter().enumerate() {
        pres.push_str(&format!(
            r#"<p:sldMasterId id="{}" r:id="r_slideMaster{n}"/>"#,
            2147483648u64 + i as u64
        ));
        targets.push(("slideMaster", format!("slideMasters/slideMaster{n}.xml")));
    }
    pres.push_str("</p:sldMasterIdLst><p:sldIdLst>");
    for (i, n) in slides.iter().enumerate() {
        pres.push_str(&format!(
            r#"<p:sldId id="{}" r:id="r_slide{n}"/>"#,
            256 + i
        ));
        targets.push(("slide", format!("slides/slide{n}.xml")));
    }
    pres.push_str(r#"</p:sldIdLst><p:sldSz cx="9144000" cy="6858000"/></p:presentation>"#);
    base(parts, "ppt/presentation.xml", pres);
    put_rels(parts, "ppt/_rels/presentation.xml.rels", &targets);

    let drawn = shared(parts, "ppt/", "../", DRAWN);
    let notes = numbered(parts, "ppt/notesSlides/notesSlide");
    for &n in &slides {
        let mut t = drawn.clone();
        let layout = layouts[(n.saturating_sub(1)) % layouts.len()];
        t.push(("slideLayout", format!("../slideLayouts/slideLayout{layout}.xml")));
        if notes.contains(&n) {
            t.push(("notesSlide", format!("../notesSlides/notesSlide{n}.xml")));
        }
        put_rels(parts, &format!("ppt/slides/_rels/slide{n}.xml.rels"), &t);
    }
    for &n in &layouts {
        let mut t = drawn.clone();
        t.push((
            "slideMaster",
            format!("../slideMasters/slideMaster{}.xml", masters[0]),
        ));
        put_rels(
            parts,
            &format!("ppt/slideLayouts/_rels/slideLayout{n}.xml.rels"),
            &t,
        );
    }
    for &n in &masters {
        let mut t = drawn.clone();
        t.extend(shared(parts, "ppt/", "../", &["theme"]));
        for &l in &layouts {
            t.push(("slideLayout", format!("../slideLayouts/slideLayout{l}.xml")));
        }
        put_rels(
            parts,
            &format!("ppt/slideMasters/_rels/slideMaster{n}.xml.rels"),
            &t,
        );
    }
    base(parts, "_rels/.rels", root_rels("ppt/presentation.xml"));
}

/// The package of the parts `input` lists.
pub fn package(kind: Kind, input: &[u8]) -> Option<Vec<u8>> {
    let mut parts = parse(input);
    match kind {
        Kind::Docx => complete_docx(&mut parts),
        Kind::Xlsx => complete_xlsx(&mut parts),
        Kind::Pptx => complete_pptx(&mut parts),
    }
    let types = content_types(&parts);
    base(&mut parts, "[Content_Types].xml", types);
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let stored = FileOptions::default().method(Method::Stored);
    for (name, data) in &parts {
        // A name the writer refuses is left out.
        if zip.start_file(name, stored).is_ok() {
            zip.write_all(data).ok()?;
        }
    }
    Some(zip.finish().ok()?.into_inner())
}

/// A built-in Exav Sans C face, out of its WOFF2.
macro_rules! font {
    ($name:literal) => {
        exav_unpack::woff2::decode(
            include_bytes!(concat!("../../packages/fonts/ExavSansC-", $name, ".woff2")),
            u64::MAX,
        )
        .expect("a font of the repository")
    };
}

fn fonts() {
    static SET: Once = Once::new();
    SET.call_once(|| {
        set_fallback(Fallback {
            regular: font!("Regular"),
            italic: font!("Italic"),
            bold: font!("Bold"),
            bold_italic: font!("BoldItalic"),
            sheet: font!("Regular"),
        })
        .expect("the fonts of the repository");
    });
}

/// The most one file may hold: the engine's fixed part (fonts, surfaces, the
/// thread's stack) and a multiple of the package. Below the engine's own
/// default limits, so that a small file that takes much is a finding. Print
/// what a run holds with `EXAV_FUZZ_PEAK=1`.
fn ceiling(len: usize) -> usize {
    (384 << 20) + 32 * len
}

/// The width and height of a PNG.
fn size(png: &[u8]) -> (u32, u32) {
    assert!(png.len() > 24 && png.starts_with(b"\x89PNG\r\n\x1a\n"), "not a PNG");
    let at = |i: usize| u32::from_be_bytes([png[i], png[i + 1], png[i + 2], png[i + 3]]);
    (at(16), at(20))
}

#[derive(PartialEq)]
struct Drawn {
    result: Result<usize, String>,
    /// Why the result is partial.
    stopped: Vec<Reason>,
    pages: Vec<Vec<u8>>,
}

/// The default limits for three packages in four, small budgets for the fourth,
/// so that what a spent budget leaves is drawn too.
fn limits(len: usize) -> Limits {
    if len % 16 < 12 {
        return Limits::default();
    }
    Limits {
        file_work: Some(5_000_000),
        page_work: Some(1_000_000),
        file_memory: Some(64 << 20),
        page_memory: Some(16 << 20),
        ..Limits::default()
    }
}

fn draw(kind: Kind, package: &[u8], scale: f32) -> Drawn {
    let mut pages = Vec::new();
    let faces: &[Face<'_>] = &[];
    let each = |_: usize, png: Vec<u8>| {
        let (w, h) = size(&png);
        assert!(w > 0 && h > 0, "an empty page: {w}x{h}");
        assert!(
            u64::from(w) * u64::from(h) <= MAX_PAGE_PIXELS,
            "a page of {w}x{h}"
        );
        pages.push(png);
        if pages.len() >= PAGES {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    // The entry points draw under the limits of the meter open here, and tell
    // it why they stopped.
    let wanted = &|number: usize| number < PAGES;
    let (result, report) = guard::file(limits(package.len()), || match kind {
        Kind::Docx => exav_render_docx::docx_pages(package, faces, scale, wanted, each),
        Kind::Xlsx => exav_render_xlsx::xlsx_sheets(package, faces, scale, wanted, each),
        Kind::Pptx => exav_render_pptx::pptx_slides(package, faces, scale, wanted, each),
    });
    Drawn {
        result: result.map_err(|e| e.to_string()),
        stopped: report.reasons().collect(),
        pages,
    }
}

/// Draws `package` twice. A panic, an abort, a hang (`-timeout`), memory past
/// the ceiling, a page of no size and a second drawing that differs from the
/// first are findings. Work is bounded by the engine's meter: its count stays
/// on the thread that draws, so only the time shows work it does not charge.
pub fn check(kind: Kind, package: &[u8]) {
    fonts();
    let scale = [1.0, 0.25, 0.5, 2.0][package.len() % 4];
    bounded(ceiling(package.len()), || {
        let first = draw(kind, package, scale);
        let second = draw(kind, package, scale);
        assert_eq!(first.result, second.result, "the second drawing ended differently");
        assert_eq!(first.stopped, second.stopped, "the second drawing stopped elsewhere");
        assert!(
            first.pages == second.pages,
            "the second drawing differs ({} and {} pages)",
            first.pages.len(),
            second.pages.len()
        );
    });
}

/// A structured input, drawn.
pub fn check_parts(kind: Kind, input: &[u8]) {
    if let Some(package) = package(kind, input) {
        check(kind, &package);
    }
}
