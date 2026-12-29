//! The calls a viewer makes on an open file, on made files.

#![forbid(unsafe_code)]
#![cfg(all(feature = "docx", feature = "pptx", feature = "xlsx"))]

use std::collections::BTreeMap;
use std::io::{Cursor, Write};
use std::sync::Once;

use exav_office::docx::{Cut, Document as Word};
use exav_office::{
    Fallback, Limits, PptxDocument as Deck, Target, TextData, XlsxWorkbook as Book, device,
    set_fallback,
};
use exav_unpack::zip_write::{FileOptions, ZipWriter};

const WHITE: u32 = 0xffff_ffff;

fn fonts() {
    static SET: Once = Once::new();
    SET.call_once(|| {
        macro_rules! font {
            ($name:literal) => {
                include_bytes!(concat!("../../exav-render/fonts/pdf/", $name, ".woff2")).to_vec()
            };
        }
        set_fallback(Fallback {
            regular: font!("Tinos-Regular"),
            italic: font!("Tinos-Italic"),
            bold: font!("Tinos-Bold"),
            bold_italic: font!("Tinos-BoldItalic"),
            sheet: font!("Tinos-Regular"),
        })
        .expect("the fonts of the repository");
    });
}

fn zip(parts: &[(&str, String)]) -> Vec<u8> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, part) in parts {
        zip.start_file(name, FileOptions::default()).unwrap();
        zip.write_all(part.as_bytes()).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

const RELS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

fn relationships(list: &[(&str, &str, &str)]) -> String {
    let mut xml = String::from(
        r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">"#,
    );
    for (id, kind, target) in list {
        let mode = if target.starts_with("https:") {
            r#" TargetMode="External""#
        } else {
            ""
        };
        xml +=
            &format!(r#"<Relationship Id="{id}" Type="{RELS}/{kind}" Target="{target}"{mode}/>"#);
    }
    xml + "</Relationships>"
}

fn package(main: &str, kind: &str, more: Vec<(&str, String)>) -> Vec<u8> {
    let types = format!(
        r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/{main}" ContentType="application/vnd.openxmlformats-officedocument.{kind}+xml"/></Types>"#
    );
    let mut parts = vec![
        ("[Content_Types].xml", types),
        (
            "_rels/.rels",
            relationships(&[("rId1", "officeDocument", main)]),
        ),
    ];
    parts.extend(more);
    zip(&parts)
}

fn word(body: &str) -> Vec<u8> {
    let w = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
    package(
        "word/document.xml",
        "wordprocessingml.document.main",
        vec![
            (
                "word/document.xml",
                format!(
                    r#"<w:document xmlns:w="{w}" xmlns:r="{RELS}"><w:body>{body}<w:sectPr><w:pgSz w:w="6000" w:h="4000"/><w:pgMar w:top="400" w:bottom="400" w:left="400" w:right="400"/></w:sectPr></w:body></w:document>"#
                ),
            ),
            (
                "word/_rels/document.xml.rels",
                relationships(&[("rId2", "hyperlink", "https://example.org/w")]),
            ),
        ],
    )
}

fn paragraph(text: &str) -> String {
    format!("<w:p><w:r><w:t xml:space=\"preserve\">{text}</w:t></w:r></w:p>")
}

/// Two slides: a title, and a box with a link to an address in its first
/// paragraph and one to the second slide in its second.
fn deck() -> Vec<u8> {
    deck_titled("Title here")
}

fn deck_titled(title: &str) -> Vec<u8> {
    deck_noted(title, None)
}

/// `notes`: the speaker notes of the first slide.
fn deck_noted(title: &str, notes: Option<&str>) -> Vec<u8> {
    let p = "http://schemas.openxmlformats.org/presentationml/2006/main";
    let a = "http://schemas.openxmlformats.org/drawingml/2006/main";
    let shape = |id: u32, ph: &str, y: u32, text: &str| {
        format!(
            r#"<p:sp><p:nvSpPr><p:cNvPr id="{id}" name="s{id}"/><p:cNvSpPr/><p:nvPr>{ph}</p:nvPr></p:nvSpPr><p:spPr><a:xfrm><a:off x="457200" y="{y}"/><a:ext cx="3657600" cy="914400"/></a:xfrm><a:prstGeom prst="rect"/></p:spPr><p:txBody><a:bodyPr wrap="square"/>{text}</p:txBody></p:sp>"#
        )
    };
    let slide = |shapes: String| {
        format!(
            r#"<p:sld xmlns:p="{p}" xmlns:a="{a}" xmlns:r="{RELS}"><p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>{shapes}</p:spTree></p:cSld></p:sld>"#
        )
    };
    let run = |text: &str, link: &str| {
        format!(
            r#"<a:p><a:r><a:rPr lang="en-US" sz="2000">{link}</a:rPr><a:t>{text}</a:t></a:r></a:p>"#
        )
    };
    let first = shape(2, r#"<p:ph type="title"/>"#, 457_200, &run(title, ""))
        + &shape(
            3,
            "",
            1_828_800,
            &(run("Out there", r#"<a:hlinkClick r:id="rId2"/>"#)
                + &run(
                    "Next one",
                    r#"<a:hlinkClick r:id="rId3" action="ppaction://hlinksldjump"/>"#,
                )),
        );
    let presentation = format!(
        r#"<p:presentation xmlns:p="{p}" xmlns:r="{RELS}"><p:sldIdLst><p:sldId id="256" r:id="rId1"/><p:sldId id="257" r:id="rId2"/></p:sldIdLst><p:sldSz cx="4572000" cy="3429000"/></p:presentation>"#
    );
    let mut of_first = vec![
        ("rId2", "hyperlink", "https://example.org/s"),
        ("rId3", "slide", "slide2.xml"),
    ];
    let mut parts = Vec::new();
    if let Some(notes) = notes {
        of_first.push(("rId4", "notesSlide", "../notesSlides/notesSlide1.xml"));
        parts.push((
            "ppt/notesSlides/notesSlide1.xml",
            slide(shape(
                2,
                r#"<p:ph type="body" idx="1"/>"#,
                457_200,
                &run(notes, ""),
            ))
            .replace("p:sld", "p:notes"),
        ));
    }
    parts.extend([
        ("ppt/presentation.xml", presentation),
        (
            "ppt/_rels/presentation.xml.rels",
            relationships(&[
                ("rId1", "slide", "slides/slide1.xml"),
                ("rId2", "slide", "slides/slide2.xml"),
            ]),
        ),
        ("ppt/slides/slide1.xml", slide(first)),
        ("ppt/slides/_rels/slide1.xml.rels", relationships(&of_first)),
        (
            "ppt/slides/slide2.xml",
            slide(shape(2, "", 457_200, &run("Second", ""))),
        ),
    ]);
    package(
        "ppt/presentation.xml",
        "presentationml.presentation.main",
        parts,
    )
}

/// One sheet of `rows`, with `view` in its `sheetView` and `after` its data.
fn book(view: &str, rows: &str, after: &str) -> Vec<u8> {
    book_with(view, rows, after, &[], Vec::new())
}

/// [`book`] with more relationships of the sheet, and more parts.
fn book_with(
    view: &str,
    rows: &str,
    after: &str,
    rels: &[(&str, &str, &str)],
    parts: Vec<(&str, String)>,
) -> Vec<u8> {
    let s = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let mut of_sheet = vec![("rId2", "hyperlink", "https://example.org/x")];
    of_sheet.extend(rels);
    let mut all = parts;
    all.extend(
        [
            (
                "xl/workbook.xml",
                format!(
                    r#"<workbook xmlns="{s}" xmlns:r="{RELS}"><sheets><sheet name="One" sheetId="1" r:id="rId1"/></sheets></workbook>"#
                ),
            ),
            (
                "xl/_rels/workbook.xml.rels",
                relationships(&[
                    ("rId1", "worksheet", "worksheets/sheet1.xml"),
                    ("rId2", "person", "persons/person.xml"),
                    ("rId3", "styles", "styles.xml"),
                ]),
            ),
            (
                "xl/worksheets/sheet1.xml",
                format!(
                    r#"<worksheet xmlns="{s}" xmlns:r="{RELS}"><sheetViews><sheetView workbookViewId="0">{view}</sheetView></sheetViews><sheetData>{rows}</sheetData>{after}</worksheet>"#
                ),
            ),
            (
                "xl/worksheets/_rels/sheet1.xml.rels",
                relationships(&of_sheet),
            ),
        ],
    );
    package("xl/workbook.xml", "spreadsheetml.sheet.main", all)
}

fn cell(at: &str, text: &str) -> String {
    format!(r#"<c r="{at}" t="inlineStr"><is><t>{text}</t></is></c>"#)
}

fn rows() -> String {
    let long = "A long line of words that goes well past the first column of the sheet";
    let mut rows = format!(r#"<row r="1">{}</row>"#, cell("A1", long));
    for row in 2..=40 {
        rows += &format!(
            r#"<row r="{row}">{}{}</row>"#,
            cell(&format!("A{row}"), &format!("row {row}")),
            cell(&format!("B{row}"), "x\tand &lt;y&gt;"),
        );
    }
    rows
}

/// The part of a `width` wide picture from `(x, y)`.
fn part(whole: &[u8], width: u32, x: u32, y: u32, w: u32, h: u32) -> Vec<u8> {
    (y..y + h)
        .flat_map(|row| {
            let start = ((row * width + x) * 4) as usize;
            whole[start..start + w as usize * 4].to_vec()
        })
        .collect()
}

fn dark(rgba: &[u8]) -> bool {
    rgba.as_chunks::<4>()
        .0
        .iter()
        .any(|p| p[3] > 0 && p[..3] != [255; 3])
}

/// The farthest a dark pixel reaches to the right, in `rows` of the picture.
fn right_of_ink(rgba: &[u8], width: u32, rows: std::ops::Range<u32>) -> u32 {
    rows.flat_map(|y| (0..width).map(move |x| (x, y)))
        .filter(|&(x, y)| rgba[((y * width + x) * 4) as usize] < 128)
        .map(|(x, _)| x)
        .max()
        .expect("ink")
}

/// The run that holds `text`: its origin, size and width in points, and the
/// edges of its characters.
fn run_of(data: &TextData, text: &str) -> ([f64; 2], f64, f64, Vec<[f32; 2]>) {
    let units: Vec<u16> = data.text.encode_utf16().collect();
    for (i, run) in data.runs.as_chunks::<10>().0.iter().enumerate() {
        let (from, to) = (data.starts[i] as usize, data.starts[i + 1] as usize);
        if String::from_utf16_lossy(&units[from..to]) == text {
            let edges = data.edges[from * 2..to * 2].as_chunks::<2>().0.to_vec();
            return ([run[4], run[5]], run[6], run[7], edges);
        }
    }
    panic!("no run {text:?} in {:?}", data.text);
}

/// The edges cover the run, one after another, up to where the ink ends.
fn edges_match_ink(data: &TextData, text: &str, rgba: &[u8], width: u32) {
    let (at, size, run_width, edges) = run_of(data, text);
    assert_eq!(edges.len(), text.chars().count());
    assert!(edges[0][0].abs() < 1.0, "{edges:?}");
    for pair in edges.windows(2) {
        assert!(pair[0][1] > pair[0][0], "{edges:?}");
        assert!((pair[1][0] - pair[0][1]).abs() < 0.5, "{edges:?}");
    }
    let end = f64::from(edges[edges.len() - 1][1]);
    assert!((end - run_width).abs() < 0.5, "{end} {run_width}");
    let rows = (at[1] - size * 0.6) as u32..at[1] as u32;
    let ink = f64::from(right_of_ink(rgba, width, rows));
    assert!((ink - (at[0] + end)).abs() < 3.0, "{ink} {}", at[0] + end);
}

#[test]
fn a_slide_region_is_that_part_of_the_slide() {
    fonts();
    let mut deck = Deck::open(&deck(), &Limits::default()).unwrap();
    assert_eq!(deck.layout().unwrap(), 2);
    assert_eq!(deck.page_size(0).unwrap(), (360.0, 270.0));
    let whole = deck.draw(0, 1.0, 0.0, 0.0, 360, 270, WHITE).unwrap().rgba;
    let region = deck.draw(0, 1.0, 40.0, 50.0, 120, 100, WHITE).unwrap().rgba;
    assert!(dark(&region));
    assert_eq!(region, part(&whole, 360, 40, 50, 120, 100));
    assert!(deck.draw(2, 1.0, 0.0, 0.0, 8, 8, WHITE).is_err());
    assert!(
        deck.draw(0, 1.0, 0.0, 0.0, 100_000, 100_000, WHITE)
            .is_err()
    );
}

#[test]
fn slide_text_edges_follow_the_ink() {
    fonts();
    let mut deck = Deck::open(&deck(), &Limits::default()).unwrap();
    let (data, _) = deck.text(0).unwrap();
    let rgba = deck.draw(0, 1.0, 0.0, 0.0, 360, 270, WHITE).unwrap().rgba;
    edges_match_ink(&data, "Title here", &rgba, 360);
}

#[test]
fn slide_links_go_to_an_address_and_to_a_slide() {
    fonts();
    let mut deck = Deck::open(&deck(), &Limits::default()).unwrap();
    let (data, _) = deck.text(0).unwrap();
    let links = deck.links(0).unwrap();
    assert_eq!(links.len(), 2, "{links:?}");
    for (link, (text, to)) in links.iter().zip([
        ("Out there", Target::Url("https://example.org/s".to_owned())),
        ("Next one", Target::Place { page: 1, y: 0.0 }),
    ]) {
        assert_eq!(link.to, to);
        let (at, _, width, _) = run_of(&data, text);
        let [x, y, w, h] = link.areas[0];
        assert!(
            (x - at[0]).abs() < 0.5 && (w - width).abs() < 0.5,
            "{link:?}"
        );
        assert!(y < at[1] && at[1] < y + h, "{link:?} {at:?}");
    }
}

#[test]
fn slide_titles_are_the_outline() {
    fonts();
    let mut deck = Deck::open(&deck(), &Limits::default()).unwrap();
    let outline = deck.outline(0, 0).unwrap();
    assert_eq!(outline.len(), 1, "{outline:?}");
    assert_eq!(
        (outline[0].title.as_str(), outline[0].page),
        ("Title here", 0)
    );
    assert!(outline[0].y > 30.0);
}

#[test]
fn slides_past_the_limit_are_left_out() {
    fonts();
    let limits = Limits {
        max_pages: 1,
        ..Limits::default()
    };
    let mut deck = Deck::open(&deck(), &limits).unwrap();
    assert_eq!(deck.layout().unwrap(), 1);
    assert!(deck.page_size(1).is_err());
    assert!(!deck.gaps().is_empty());
}

/// The same picture, but for the rounding of where a glyph starts.
fn close(a: &[u8], b: &[u8]) {
    assert_eq!(a.len(), b.len());
    let most = a.iter().zip(b).map(|(a, b)| a.abs_diff(*b)).max();
    assert!(most <= Some(2), "{most:?}");
}

/// Draws the sheet's `w` x `h` pixels from `(x, y)`.
fn sheet_part(book: &mut Book, x: u32, y: u32, w: u32, h: u32) -> Vec<u8> {
    book.draw(0, 1.0, f64::from(x), f64::from(y), w, h, WHITE)
        .unwrap()
        .rgba
}

#[test]
fn a_sheet_region_has_the_text_that_runs_into_it() {
    fonts();
    let mut book = Book::open(&book("", &rows(), ""), &Limits::default()).unwrap();
    let whole = sheet_part(&mut book, 0, 0, 600, 200);
    let first = book.sheet(0).unwrap().default_col_width as u32;
    // Starts in the second column, where only the first cell's text is.
    let region = sheet_part(&mut book, first + 40, 0, 200, 15);
    assert!(
        dark(&region),
        "the text of the cell to the left is not drawn"
    );
    close(&region, &part(&whole, 600, first + 40, 0, 200, 15));
}

#[test]
fn a_frozen_sheet_is_drawn_as_if_it_were_not() {
    fonts();
    let pane = r#"<pane xSplit="1" ySplit="3" topLeftCell="B4" state="frozen"/>"#;
    let mut frozen = Book::open(&book(pane, &rows(), ""), &Limits::default()).unwrap();
    let mut plain = Book::open(&book("", &rows(), ""), &Limits::default()).unwrap();
    let info = frozen.sheet(0).unwrap();
    assert_eq!((info.frozen_rows, info.frozen_cols), (3, 1));
    assert_eq!(
        sheet_part(&mut frozen, 30, 200, 300, 150),
        sheet_part(&mut plain, 30, 200, 300, 150)
    );
}

#[test]
fn a_sheet_gives_its_sizes_links_and_cells() {
    fonts();
    let links = r#"<hyperlinks><hyperlink ref="B2:B3" r:id="rId2"/><hyperlink ref="A5" location="One!A1"/></hyperlinks>"#;
    let cols = rows() + r#"<row r="41" ht="40" customHeight="1"/>"#;
    let file = book("", &cols, links);
    let mut book = Book::open(&file, &Limits::default()).unwrap();
    let tabs = book.sheets().unwrap();
    assert_eq!(
        (tabs.len(), tabs[0].name.as_str(), tabs[0].hidden),
        (1, "One", false)
    );
    assert_eq!((&tabs[0].color, book.active(&tabs)), (&None, 0));
    let sheet = book.sheet(0).unwrap();
    assert_eq!((sheet.rows, sheet.cols), (40, 2));
    assert_eq!((sheet.grid_rows, sheet.grid_cols), (100, 26));
    assert!(sheet.comments.is_empty());
    assert_eq!(sheet.links.len(), 2);
    assert_eq!(
        (
            sheet.links[0].top,
            sheet.links[0].left,
            sheet.links[0].bottom
        ),
        (1, 1, 2)
    );
    assert_eq!(sheet.links[0].url.as_deref(), Some("https://example.org/x"));
    assert_eq!(sheet.links[1].location.as_deref(), Some("One!A1"));
    assert_eq!(
        book.cells(0, 1, 0, 2, 9).unwrap(),
        "row 2\tx and <y>\nrow 3\tx and <y>"
    );
    assert!(book.sheet(1).is_err());

    book.set_column_width(0, 0, 200.0).unwrap();
    let wide = book.sheet(0).unwrap();
    let size = |sizes: &[(u32, f64)], at| sizes.iter().find(|s| s.0 == at).map(|s| s.1);
    let width = size(&wide.col_sizes, 0).expect("a width of its own");
    assert!((width - 200.0).abs() <= 1.0, "{width}");
    book.set_column_width(0, 0, 0.0).unwrap();
    assert_eq!(size(&book.sheet(0).unwrap().col_sizes, 0), Some(0.0));
}

#[test]
fn a_cell_gives_its_formula_and_all_it_holds() {
    fonts();
    let s = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let styles = format!(
        r#"<styleSheet xmlns="{s}"><fonts count="1"><font/></fonts><fills count="1"><fill/></fills><borders count="1"><border/></borders><cellXfs count="4"><xf numFmtId="0"/><xf numFmtId="1"/><xf numFmtId="14"/><xf numFmtId="9"/></cellXfs></styleSheet>"#
    );
    let rows = r#"<row r="1"><c r="A1" s="1"><v>1234.5678</v></c><c r="B1" s="2"><v>45000</v></c><c r="C1" s="3"><v>0.125</v></c><c r="D1"><v>0.30000000000000004</v></c></row>
        <row r="2"><c r="A2"><f t="shared" ref="A2:A3" si="0">A1*2</f><v>2469</v></c><c r="B2"><f>SUM(A1:A2)</f></c></row>
        <row r="3"><c r="A3"><f t="shared" si="0"/><v>4938</v></c><c r="B3" t="inlineStr"><is><t>two
lines</t></is></c></row>"#;
    let merges = r#"<mergeCells count="1"><mergeCell ref="B3:C4"/></mergeCells>"#;
    let file = book_with("", rows, merges, &[], vec![("xl/styles.xml", styles)]);
    let mut book = Book::open(&file, &Limits::default()).unwrap();
    let mut at = |row, col| {
        let (text, formula) = book.content(0, row, col).unwrap();
        (text, formula.unwrap_or_default())
    };
    let said = |text: &str, formula: &str| (text.to_owned(), formula.to_owned());
    assert_eq!(at(0, 0), said("1234.5678", ""));
    assert_eq!(at(0, 1).0, "3/15/2023");
    assert_eq!(at(0, 2), said("12.5%", ""));
    assert_eq!(at(0, 3), said("0.3", ""));
    assert_eq!(at(1, 0), said("2469", "A1*2"));
    assert_eq!(at(1, 1), said("", "SUM(A1:A2)"));
    assert_eq!(at(2, 0), said("4938", "A2*2"));
    assert_eq!(at(2, 1), said("two\nlines", ""));
    assert_eq!(at(50, 50), said("", ""));
    assert_eq!(book.sheet(0).unwrap().merges, [[2, 1, 3, 2]]);
}

#[test]
fn a_sheet_reaches_as_far_as_its_charts() {
    fonts();
    let c = "http://schemas.openxmlformats.org/drawingml/2006/chart";
    let a = "http://schemas.openxmlformats.org/drawingml/2006/main";
    let d = "http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing";
    let corner = |tag: &str, col: u32, row: u32| {
        format!(
            "<xdr:{tag}><xdr:col>{col}</xdr:col><xdr:colOff>0</xdr:colOff><xdr:row>{row}</xdr:row><xdr:rowOff>95250</xdr:rowOff></xdr:{tag}>"
        )
    };
    let drawing = format!(
        r#"<xdr:wsDr xmlns:xdr="{d}" xmlns:a="{a}"><xdr:twoCellAnchor>{}{}<xdr:graphicFrame macro=""><xdr:nvGraphicFramePr><xdr:cNvPr id="2" name="c"/><xdr:cNvGraphicFramePr/></xdr:nvGraphicFramePr><xdr:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/></xdr:xfrm><a:graphic><a:graphicData uri="{c}"><c:chart xmlns:c="{c}" xmlns:r="{RELS}" r:id="rId1"/></a:graphicData></a:graphic></xdr:graphicFrame><xdr:clientData/></xdr:twoCellAnchor></xdr:wsDr>"#,
        corner("from", 3, 90),
        corner("to", 30, 119),
    );
    let chart = format!(
        r#"<c:chartSpace xmlns:c="{c}"><c:chart><c:plotArea><c:barChart><c:barDir val="col"/><c:grouping val="clustered"/><c:ser><c:idx val="0"/><c:order val="0"/><c:val><c:numRef><c:f>One!$C$1:$C$2</c:f><c:numCache><c:ptCount val="2"/><c:pt idx="0"><c:v>1</c:v></c:pt><c:pt idx="1"><c:v>2</c:v></c:pt></c:numCache></c:numRef></c:val></c:ser><c:axId val="1"/><c:axId val="2"/></c:barChart><c:catAx><c:axId val="1"/><c:crossAx val="2"/></c:catAx><c:valAx><c:axId val="2"/><c:crossAx val="1"/></c:valAx></c:plotArea></c:chart></c:chartSpace>"#
    );
    let file = book_with(
        "",
        &rows(),
        r#"<drawing r:id="rId3"/>"#,
        &[("rId3", "drawing", "../drawings/drawing1.xml")],
        vec![
            ("xl/drawings/drawing1.xml", drawing),
            (
                "xl/drawings/_rels/drawing1.xml.rels",
                relationships(&[("rId1", "chart", "../charts/chart1.xml")]),
            ),
            ("xl/charts/chart1.xml", chart),
        ],
    );
    let mut book = Book::open(&file, &Limits::default()).unwrap();
    let sheet = book.sheet(0).unwrap();
    assert_eq!((sheet.rows, sheet.cols), (120, 31));
    assert_eq!((sheet.grid_rows, sheet.grid_cols), (140, 36));
}

#[test]
fn a_sheet_gives_its_comments_and_threads() {
    fonts();
    let s = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let t = "http://schemas.microsoft.com/office/spreadsheetml/2018/threadedcomments";
    let notes = format!(
        r#"<comments xmlns="{s}"><authors><author>Ann</author><author>tc={{1}}</author></authors><commentList><comment ref="B3" authorId="0"><text><r><rPr><b/></rPr><t>Ann:</t></r><r><t xml:space="preserve">
check &lt;this&gt;</t></r><rPh sb="0" eb="1"><t>no</t></rPh></text></comment><comment ref="A1" authorId="7"><text><t>plain</t></text></comment><comment ref="C2" authorId="1"><text><t>[Threaded comment] see a newer version</t></text></comment><comment ref="nowhere" authorId="0"><text><t>lost</t></text></comment></commentList></comments>"#
    );
    let threads = format!(
        r#"<ThreadedComments xmlns="{t}"><threadedComment ref="C2" personId="{{p1}}" id="{{1}}"><text>Is it right?</text></threadedComment><threadedComment ref="C2" personId="{{p2}}" id="{{2}}" parentId="{{1}}"><text>Yes</text></threadedComment></ThreadedComments>"#
    );
    let persons = format!(
        r#"<personList xmlns="{t}"><person displayName="Bea" id="{{p1}}"/><person displayName="Cy" id="{{p2}}"/></personList>"#
    );
    let file = book_with(
        "",
        &rows(),
        "",
        &[
            ("rId3", "comments", "../comments1.xml"),
            (
                "rId4",
                "threadedComment",
                "../threadedComments/threadedComment1.xml",
            ),
        ],
        vec![
            ("xl/comments1.xml", notes),
            ("xl/threadedComments/threadedComment1.xml", threads),
            ("xl/persons/person.xml", persons),
        ],
    );
    let mut book = Book::open(&file, &Limits::default()).unwrap();
    let sheet = book.sheet(0).unwrap();
    let found: Vec<_> = sheet
        .comments
        .iter()
        .map(|c| (c.row, c.col, c.author.as_str(), c.text.as_str()))
        .collect();
    assert_eq!(
        found,
        [
            (0, 0, "", "plain"),
            (1, 2, "Bea", "Is it right?\n\nCy: Yes"),
            (2, 1, "Ann", "check <this>"),
        ]
    );
}

#[test]
fn a_sheet_is_searched() {
    fonts();
    let mut book = Book::open(&book("", &rows(), ""), &Limits::default()).unwrap();
    let found = book.find(0, "ROW 3", 0).unwrap();
    assert_eq!(found.cells.len(), 11);
    assert_eq!(found.cells[0], (2, 0));
    assert!(!found.capped);
    let some = book.find(0, "row", 4).unwrap();
    assert_eq!((some.cells.len(), some.capped), (4, true));
}

#[test]
fn sheet_rows_past_the_limit_are_left_out() {
    fonts();
    let limits = Limits {
        max_sheet_cells: 20,
        ..Limits::default()
    };
    let mut book = Book::open(&book("", &rows(), ""), &limits).unwrap();
    assert_eq!(book.sheet(0).unwrap().rows, 10);
}

fn linked() -> String {
    let heading = |text: &str| {
        format!(
            r#"<w:p><w:pPr><w:outlineLvl w:val="0"/></w:pPr><w:r><w:t>{text}</w:t></w:r></w:p>"#
        )
    };
    heading("First part")
        + r#"<w:p><w:r><w:t xml:space="preserve">Go </w:t></w:r><w:hyperlink r:id="rId2"><w:r><w:t>out there</w:t></w:r></w:hyperlink></w:p>"#
        + &paragraph("Plain words of the body")
        + r#"<w:p><w:r><w:br w:type="page"/></w:r></w:p>"#
        + &heading("Second part")
}

#[test]
fn a_page_region_is_that_part_of_the_page() {
    fonts();
    let mut doc = Word::open(&word(&linked()), &Limits::default()).unwrap();
    assert_eq!(doc.layout().unwrap(), 2);
    let (width, height) = doc.page_size(0).unwrap();
    assert!((width - 300.0).abs() < 0.01 && (height - 200.0).abs() < 0.01);
    let whole = doc.draw(0, 2.0, 0.0, 0.0, 600, 400, WHITE).unwrap().rgba;
    let region = doc.draw(0, 2.0, 30.0, 40.0, 200, 120, WHITE).unwrap().rgba;
    assert!(dark(&region));
    assert_eq!(region, part(&whole, 600, 30, 40, 200, 120));
    // Past the paper is the background.
    let past = doc
        .draw(0, 2.0, 596.0, 0.0, 8, 1, 0x1020_30ff)
        .unwrap()
        .rgba;
    assert_eq!(past[..4], [255, 255, 255, 255]);
    assert_eq!(past[16..20], [0x10, 0x20, 0x30, 0xff]);
    assert!(doc.draw(2, 1.0, 0.0, 0.0, 8, 8, WHITE).is_err());
    assert!(doc.draw(0, 1.0, 0.0, 0.0, 100_000, 100_000, WHITE).is_err());
}

#[test]
fn page_text_edges_follow_the_ink() {
    fonts();
    let mut doc = Word::open(&word(&linked()), &Limits::default()).unwrap();
    let (data, _) = doc.text(0).unwrap();
    let rgba = doc.draw(0, 1.0, 0.0, 0.0, 300, 200, WHITE).unwrap().rgba;
    edges_match_ink(&data, "Plain words of the body", &rgba, 300);
}

#[test]
fn page_links_and_headings_are_placed() {
    fonts();
    let mut doc = Word::open(&word(&linked()), &Limits::default()).unwrap();
    let (data, _) = doc.text(0).unwrap();
    let links = doc.links(0).unwrap();
    assert_eq!(links.len(), 1, "{links:?}");
    assert_eq!(links[0].to, Target::Url("https://example.org/w".to_owned()));
    let (at, _, width, _) = run_of(&data, "out there");
    let [x, y, w, h] = links[0].areas[0];
    assert!(
        (x - at[0]).abs() < 0.5 && (w - width).abs() < 0.5,
        "{links:?}"
    );
    assert!(y < at[1] && at[1] < y + h);

    let outline = doc.outline(0, 0).unwrap();
    let found: Vec<(&str, usize)> = outline.iter().map(|e| (e.title.as_str(), e.page)).collect();
    assert_eq!(found, [("First part", 0), ("Second part", 1)]);
    assert_eq!(doc.outline(0, 1).unwrap().len(), 1);
}

#[test]
fn page_links_go_to_bookmarks() {
    fonts();
    let to = |anchor: &str, text: &str| {
        format!(
            r#"<w:p><w:hyperlink w:anchor="{anchor}"><w:r><w:t>{text}</w:t></w:r></w:hyperlink></w:p>"#
        )
    };
    let mark = |name: &str| {
        format!(r#"<w:bookmarkStart w:id="1" w:name="{name}"/><w:bookmarkEnd w:id="1"/>"#)
    };
    let body = to("second", "to the second")
        + &to("cell", "to the cell")
        + &to("between", "to the one between")
        + &to("_top", "to the top")
        + &to("missing", "to nothing")
        + &paragraph("The same words")
        + r#"<w:p><w:r><w:br w:type="page"/></w:r></w:p>"#
        + &paragraph("A line above")
        + &format!(r#"<w:p>{}</w:p>"#, mark("between"))
        + &format!(
            r#"<w:p>{}<w:r><w:t>The same words</w:t></w:r></w:p>"#,
            mark("second")
        )
        + &format!(
            r#"<w:tbl><w:tblPr/><w:tblGrid><w:gridCol w:w="3000"/></w:tblGrid><w:tr><w:tc><w:tcPr><w:tcW w:w="3000" w:type="dxa"/></w:tcPr><w:p>{}<w:r><w:t>In a cell</w:t></w:r></w:p></w:tc></w:tr></w:tbl>"#,
            mark("cell")
        );
    let mut doc = Word::open(&word(&body), &Limits::default()).unwrap();
    assert_eq!(doc.layout().unwrap(), 2);
    let places: Vec<(usize, f64)> = doc
        .links(0)
        .unwrap()
        .into_iter()
        .map(|link| match link.to {
            Target::Place { page, y } => (page, y),
            other => panic!("{other:?}"),
        })
        .collect();
    let (data, _) = doc.text(1).unwrap();
    let line = |text: &str| run_of(&data, text).0[1];
    let [second, cell, between, top] = places[..] else {
        panic!("{places:?}");
    };
    assert_eq!((second.0, between.0, cell.0), (1, 1, 1));
    // At the paragraph marked, not at its double on the first page.
    assert!(second.1 > line("A line above") && second.1 < line("The same words"));
    assert!(between.1 > line("A line above") - 1.0 && between.1 <= second.1);
    assert!(cell.1 > line("The same words") && cell.1 < line("In a cell"));
    assert_eq!(top, (0, 0.0));
}

#[test]
fn the_first_pages_are_opened_before_the_rest() {
    fonts();
    let body: String = (0..600)
        .map(|i| paragraph(&format!("Paragraph number {i}")))
        .collect();
    let file = word(&body);
    let limits = Limits::default();
    assert!(
        Word::open_early(&word(&linked()), &limits, 1)
            .unwrap()
            .is_none()
    );
    let (mut early, cut) = Word::open_early(&file, &limits, 2).unwrap().unwrap();
    assert_eq!(cut, Cut::Exact);
    let mut whole = Word::open(&file, &limits).unwrap();
    assert!(early.layout().unwrap() < whole.layout().unwrap());
    let same = |early: &mut Word, whole: &mut Word| {
        assert_eq!(
            early.draw(1, 1.0, 0.0, 0.0, 300, 200, WHITE).unwrap().rgba,
            whole.draw(1, 1.0, 0.0, 0.0, 300, 200, WHITE).unwrap().rgba
        );
    };
    same(&mut early, &mut whole);
    // A font given after the open is used by both.
    let font = include_bytes!("../../exav-render/fonts/pdf/Cousine-Regular.woff2");
    let before = whole.draw(1, 1.0, 0.0, 0.0, 300, 200, WHITE).unwrap().rgba;
    for doc in [&mut early, &mut whole] {
        for family in doc.font_needs().families {
            doc.register_font(&family, false, false, font).unwrap();
        }
        doc.register_font("Calibri", false, false, font).unwrap();
        doc.register_font("Times New Roman", false, false, font)
            .unwrap();
    }
    assert_ne!(
        whole.draw(1, 1.0, 0.0, 0.0, 300, 200, WHITE).unwrap().rgba,
        before
    );
    same(&mut early, &mut whole);
}

/// `word` has no styles: neither a font nor a look for links.
#[test]
fn text_without_a_style_is_times_new_roman_and_black() {
    fonts();
    let mut doc = Word::open(&word(&linked()), &Limits::default()).unwrap();
    let page = |doc: &mut Word| doc.draw(1, 1.0, 0.0, 0.0, 800, 600, WHITE).unwrap().rgba;
    assert_eq!(doc.font_needs().families, ["Times New Roman"]);
    let styles = r#"<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Arial"/></w:rPr></w:rPrDefault></w:docDefaults></w:styles>"#;
    let main = r#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p/></w:body></w:document>"#;
    let styled = package(
        "word/document.xml",
        "wordprocessingml.document.main",
        vec![
            ("word/document.xml", main.to_owned()),
            ("word/styles.xml", styles.to_owned()),
        ],
    );
    let styled = Word::open(&styled, &Limits::default()).unwrap();
    assert_eq!(styled.font_needs().families, ["Arial"]);
    let before = page(&mut doc);
    let pixels = before.as_chunks::<4>().0;
    assert!(pixels.iter().any(|p| dark(p)));
    assert!(pixels.iter().all(|p| p[0] == p[1] && p[1] == p[2]));
    let mono = include_bytes!("../../exav-render/fonts/pdf/Cousine-Regular.woff2");
    doc.register_font("Calibri", false, false, mono).unwrap();
    assert!(page(&mut doc) == before);
    doc.register_font("Times New Roman", false, false, mono)
        .unwrap();
    assert!(page(&mut doc) != before);
}

#[test]
fn the_first_page_alone_is_that_of_the_whole_document() {
    fonts();
    let long: String = (0..600)
        .map(|i| paragraph(&format!("Line {i} of the document")))
        .collect();
    for body in [long.as_str(), &paragraph("One line")] {
        let file = word(body);
        let mut whole = Vec::new();
        exav_office::docx_pages(&file, &[], 1.0, &|_| true, |_, png| {
            whole.push(png);
            std::ops::ControlFlow::Break(())
        })
        .unwrap();
        assert!(exav_office::docx_first_page(&file, &[], 1.0).unwrap() == whole[0]);
    }
}

/// The mark of a comment and that of an index entry.
#[test]
fn a_mark_that_shows_nothing_takes_no_room() {
    fonts();
    let after = |mark: &str| {
        let body =
            format!("<w:p><w:r><w:t>Before</w:t></w:r>{mark}<w:r><w:t>after</w:t></w:r></w:p>");
        let mut doc = Word::open(&word(&body), &Limits::default()).unwrap();
        doc.layout().unwrap();
        let data = doc.text(0).unwrap().0;
        assert!(data.text.ends_with("after"), "{:?}", data.text);
        // The last run is all of the line, or `after` alone.
        let run = data.runs.last_chunk::<10>().unwrap();
        run[4] + f64::from(data.edges[data.edges.len() - 2 * "after".len()])
    };
    let plain = after("");
    let entry = r#"<w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> XE "word" </w:instrText></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r>"#;
    for mark in [r#"<w:r><w:commentReference w:id="0"/></w:r>"#, entry] {
        let at = after(mark);
        assert!((at - plain).abs() < 0.5, "{at} and not {plain}: {mark}");
    }
    // A field that shows something still takes its room.
    let shown =
        after(r#"<w:fldSimple w:instr=" REF x "><w:r><w:t>shown</w:t></w:r></w:fldSimple>"#);
    assert!(shown > plain + 10.0, "{shown}");
}

/// Longer than the pages worked out at a time.
fn long_word() -> Vec<u8> {
    let heading =
        r#"<w:p><w:pPr><w:outlineLvl w:val="0"/></w:pPr><w:r><w:t>Last heading</w:t></w:r></w:p>"#;
    let lines: String = (0..1200).map(|i| paragraph(&format!("line{i}."))).collect();
    word(&(lines + heading))
}

#[test]
fn wanted_pages_are_those_of_all() {
    fonts();
    let file = long_word();
    let draw = |wanted: &(dyn Fn(usize) -> bool + Sync)| {
        let mut drawn = Vec::new();
        let count = exav_office::docx_pages(&file, &[], 0.5, wanted, |number, png| {
            drawn.push((number, png));
            std::ops::ControlFlow::Continue(())
        });
        (count.unwrap(), drawn)
    };
    let (count, all) = draw(&|_| true);
    assert!(count > 80, "{count} pages");
    let numbers: Vec<usize> = all.iter().map(|page| page.0).collect();
    assert_eq!(numbers, (0..count).collect::<Vec<_>>());
    let last = count - 1;
    let (again, some) = draw(&|page| page == 40 || page == last);
    assert_eq!(again, count);
    assert!(some == [all[40].clone(), all[last].clone()]);
    assert_eq!(draw(&|page| page > last), (count, Vec::new()));
}

#[test]
fn a_long_document_is_read_in_any_order() {
    fonts();
    let mut doc = Word::open(&long_word(), &Limits::default()).unwrap();
    let count = doc.layout().unwrap();
    let mut texts = vec![String::new(); count];
    for page in (0..count).rev().chain(0..count) {
        texts[page] = doc.text(page).unwrap().0.text;
    }
    let found = numbers_after(&texts.concat(), "line");
    assert_eq!(found, (0..1200).collect::<Vec<_>>());
    for page in [0, count - 1, 40, 70, 0] {
        assert!(dark(
            &doc.draw(page, 0.5, 0.0, 0.0, 150, 100, WHITE).unwrap().rgba
        ));
        let (width, height) = doc.page_size(page).unwrap();
        assert_eq!((width.round(), height.round()), (300.0, 200.0));
    }
    let outline = doc.outline(0, 0).unwrap();
    let titles: Vec<_> = outline.iter().map(|e| (e.title.as_str(), e.page)).collect();
    assert_eq!(titles, [("Last heading", count - 1)]);
}

/// `body` with `kind` notes, numbered from 1.
fn word_with_notes(body: &str, kind: &str, notes: &[String]) -> Vec<u8> {
    let w = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
    let part = format!("word/{kind}s.xml");
    let items: String = (1..)
        .zip(notes)
        .map(|(id, note)| format!(r#"<w:{kind} w:id="{id}">{note}</w:{kind}>"#))
        .collect();
    package(
        "word/document.xml",
        "wordprocessingml.document.main",
        vec![
            (
                "word/document.xml",
                format!(
                    r#"<w:document xmlns:w="{w}"><w:body>{body}<w:sectPr><w:pgSz w:w="6000" w:h="4000"/><w:pgMar w:top="400" w:bottom="400" w:left="400" w:right="400"/></w:sectPr></w:body></w:document>"#
                ),
            ),
            (
                "word/_rels/document.xml.rels",
                relationships(&[("rId1", &format!("{kind}s"), &format!("{kind}s.xml"))]),
            ),
            (
                &part,
                format!(r#"<w:{kind}s xmlns:w="{w}">{items}</w:{kind}s>"#),
            ),
        ],
    )
}

fn page_texts(file: &[u8]) -> Vec<String> {
    let mut doc = Word::open(file, &Limits::default()).unwrap();
    let count = doc.layout().unwrap();
    (0..count)
        .map(|page| doc.text(page).unwrap().0.text)
        .collect()
}

/// The numbers after each `word` of a text.
fn numbers_after(text: &str, word: &str) -> Vec<usize> {
    let digits = |s: &str| {
        s.chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
    };
    text.split(word)
        .skip(1)
        .filter_map(|rest| digits(rest).parse().ok())
        .collect()
}

#[test]
fn an_endnote_of_many_pages_has_each_line_once() {
    fonts();
    let lines: String = (0..200).map(|i| paragraph(&format!("line{i}."))).collect();
    let body = r#"<w:p><w:r><w:t>Body</w:t></w:r><w:r><w:endnoteReference w:id="1"/></w:r></w:p>"#;
    let pages = page_texts(&word_with_notes(body, "endnote", &[lines]));
    assert!(pages.len() > 5, "{} pages", pages.len());
    let found = numbers_after(&pages.concat(), "line");
    assert_eq!(found, (0..200).collect::<Vec<_>>());
}

#[test]
fn a_cell_of_many_pages_has_each_line_once() {
    fonts();
    let lines: String = (0..200).map(|i| paragraph(&format!("line{i}."))).collect();
    let body = format!(
        r#"<w:tbl><w:tblGrid><w:gridCol w:w="3000"/></w:tblGrid><w:tr><w:tc>{lines}</w:tc></w:tr></w:tbl><w:p/>"#
    );
    let pages = page_texts(&word(&body));
    assert!(pages.len() > 5, "{} pages", pages.len());
    let found = numbers_after(&pages.concat(), "line");
    assert_eq!(found, (0..200).collect::<Vec<_>>());
}

#[test]
fn a_footnote_is_on_the_page_of_its_reference() {
    fonts();
    let referring = |id: usize| {
        format!(
            r#"<w:p><w:r><w:t>text{id}.</w:t></w:r><w:r><w:footnoteReference w:id="{id}"/></w:r></w:p>"#
        )
    };
    // Every third reference is in a table row.
    let body: String = (1..=30)
        .map(|id| match id % 3 {
            0 => format!(
                r#"<w:tbl><w:tblGrid><w:gridCol w:w="3000"/></w:tblGrid><w:tr><w:tc>{}</w:tc></w:tr></w:tbl>"#,
                referring(id)
            ),
            _ => referring(id) + &paragraph("More words"),
        })
        .collect();
    let notes: Vec<String> = (1..=30)
        .map(|id| paragraph(&format!("note{id}.")))
        .collect();
    let pages = page_texts(&word_with_notes(&body, "footnote", &notes));
    assert!(pages.len() > 3, "{} pages", pages.len());
    for page in &pages {
        assert_eq!(numbers_after(page, "text"), numbers_after(page, "note"));
    }
    let all = numbers_after(&pages.concat(), "note");
    assert_eq!(all, (1..=30).collect::<Vec<_>>());
}

/// The rules of the first element share ranges of two areas.
#[test]
fn conditional_formats_apply_in_their_areas_by_priority() {
    fonts();
    let row = |r: u32, values: [u32; 3]| {
        let cells: String = ["A", "B", "C"]
            .iter()
            .zip(values)
            .map(|(col, value)| format!(r#"<c r="{col}{r}"><v>{value}</v></c>"#))
            .collect();
        format!(r#"<row r="{r}">{cells}</row>"#)
    };
    let equal = |value: u32, priority: u32, dxf: u32| {
        format!(
            r#"<cfRule type="cellIs" dxfId="{dxf}" priority="{priority}" operator="equal"><formula>{value}</formula></cfRule>"#
        )
    };
    let after = format!(
        r#"<conditionalFormatting sqref="B1:C2"><cfRule type="expression" dxfId="2" priority="3"><formula>TRUE</formula></cfRule></conditionalFormatting><conditionalFormatting sqref="A1:A2 C1:C2">{}{}</conditionalFormatting>"#,
        equal(1, 1, 0),
        equal(2, 2, 1)
    );
    let fill = |color: &str| {
        format!(r#"<dxf><fill><patternFill><bgColor rgb="{color}"/></patternFill></fill></dxf>"#)
    };
    let styles = format!(
        r#"<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fonts count="1"><font/></fonts><fills count="1"><fill/></fills><borders count="1"><border/></borders><cellXfs count="1"><xf/></cellXfs><dxfs count="3">{}{}{}</dxfs></styleSheet>"#,
        fill("FFFF0000"),
        fill("FF00FF00"),
        fill("FF0000FF")
    );
    let rows = row(1, [1, 1, 1]) + &row(2, [2, 2, 3]) + &row(3, [1, 1, 1]);
    let file = book_with("", &rows, &after, &[], vec![("xl/styles.xml", styles)]);
    let mut book = Book::open(&file, &Limits::default()).unwrap();
    let sheet = book.sheet(0).unwrap();
    let (wide, high) = (
        sheet.default_col_width as u32,
        sheet.default_row_height as u32,
    );
    let mut color = |col: u32, row: u32| {
        // Near the left edge: a number is on the right.
        let pixel = sheet_part(&mut book, col * wide + 4, row * high + high / 2, 1, 1);
        [pixel[0], pixel[1], pixel[2]]
    };
    let (red, green, blue, white) = ([255, 0, 0], [0, 255, 0], [0, 0, 255], [255; 3]);
    let found: Vec<[u8; 3]> = (0..3)
        .flat_map(|row| [0, 1, 2].map(|col| color(col, row)))
        .collect();
    assert_eq!(
        found,
        [red, blue, red, green, blue, blue, white, white, white]
    );
}

/// The glyph is a level bar, where the box of a missing one is tall.
#[test]
fn characters_no_font_has_are_drawn_from_pictures() {
    fonts();
    let bar = device::Picture {
        width: 90,
        height: 8,
        left: 3,
        top: 40,
        advance: 96.0,
        alpha: vec![255; 720],
    };
    let font = device::font_of(&BTreeMap::from([('一', bar)])).unwrap();
    // The rows with ink of the first line, four pixels a point or CSS pixel.
    let tall = |rgba: Vec<u8>| {
        let rows = rgba.as_chunks::<800>().0.iter();
        rows.filter(|row| row.as_chunks::<4>().0.iter().any(|p| dark(p)))
            .count()
    };
    let text = "一一";
    let mut word = Word::open(&word(&paragraph(text)), &Limits::default()).unwrap();
    let mut deck = Deck::open(&deck_titled(text), &Limits::default()).unwrap();
    let mut book = Book::open(
        &book("", &format!(r#"<row r="1">{}</row>"#, cell("A1", text)), ""),
        &Limits::default(),
    )
    .unwrap();
    let mut draw = |given: bool| {
        if given {
            word.register_font("device", false, false, &font).unwrap();
            deck.register_font("device", false, false, &font).unwrap();
            book.register_font("device", false, false, &font).unwrap();
        }
        [
            tall(word.draw(0, 4.0, 70.0, 70.0, 200, 200, WHITE).unwrap().rgba),
            tall(
                deck.draw(0, 4.0, 100.0, 140.0, 200, 200, WHITE)
                    .unwrap()
                    .rgba,
            ),
            // Within the first cell, whose edges are drawn.
            tall(book.draw(0, 4.0, 8.0, 4.0, 200, 70, WHITE).unwrap().rgba),
        ]
    };
    let boxes = draw(false);
    assert!(boxes.iter().all(|&rows| rows > 20), "{boxes:?}");
    let bars = draw(true);
    assert!(bars.iter().all(|rows| (3..12).contains(rows)), "{bars:?}");
}

/// Three sheets, the second hidden, saved on the sheet numbered `active`. The
/// first cell of the first has a run in red after one in black.
fn three_sheets(active: usize) -> Vec<u8> {
    let s = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let sheet = |tab: &str, rows: &str| {
        format!(
            r#"<worksheet xmlns="{s}"><sheetPr>{tab}</sheetPr><sheetData>{rows}</sheetData></worksheet>"#
        )
    };
    package(
        "xl/workbook.xml",
        "spreadsheetml.sheet.main",
        vec![
            (
                "xl/workbook.xml",
                format!(
                    r#"<workbook xmlns="{s}" xmlns:r="{RELS}"><bookViews><workbookView activeTab="{active}"/></bookViews><sheets><sheet name="One" sheetId="1" r:id="rId1"/><sheet name="Two" sheetId="2" state="hidden" r:id="rId2"/><sheet name="Three" sheetId="3" r:id="rId3"/></sheets></workbook>"#
                ),
            ),
            (
                "xl/_rels/workbook.xml.rels",
                relationships(&[
                    ("rId1", "worksheet", "worksheets/sheet1.xml"),
                    ("rId2", "worksheet", "worksheets/sheet2.xml"),
                    ("rId3", "worksheet", "worksheets/sheet3.xml"),
                    ("rId4", "sharedStrings", "sharedStrings.xml"),
                ]),
            ),
            (
                "xl/sharedStrings.xml",
                format!(
                    r#"<sst xmlns="{s}"><si><r><t>HH</t></r><r><rPr><b/><color rgb="FFFF0000"/></rPr><t>HH</t></r></si></sst>"#
                ),
            ),
            (
                "xl/worksheets/sheet1.xml",
                sheet(
                    r#"<tabColor rgb="FF12AB34"/>"#,
                    r#"<row r="1"><c r="A1" t="s"><v>0</v></c></row>"#,
                ),
            ),
            ("xl/worksheets/sheet2.xml", sheet("", "")),
            (
                "xl/worksheets/sheet3.xml",
                sheet(r#"<tabColor theme="4"/>"#, ""),
            ),
        ],
    )
}

#[test]
fn a_workbook_gives_its_tabs_and_the_sheet_it_was_saved_on() {
    let open = |active| Book::open(&three_sheets(active), &Limits::default()).unwrap();
    let mut book = open(2);
    let tabs = book.sheets().unwrap();
    let shown: Vec<_> = tabs.iter().map(|t| (t.name.as_str(), t.hidden)).collect();
    assert_eq!(shown, [("One", false), ("Two", true), ("Three", false)]);
    assert_eq!(tabs[0].color.as_deref(), Some("#12ab34"));
    assert_eq!(tabs[1].color, None);
    // The accent of the theme every file without one has.
    assert!(tabs[2].color.is_some());
    assert_eq!(book.active(&tabs), 2);
    // Not on a hidden sheet, nor on one that is not there.
    assert_eq!(open(1).active(&tabs), 0);
    assert_eq!(open(9).active(&tabs), 0);
}

#[test]
fn a_cell_is_drawn_in_the_format_of_each_part_of_its_text() {
    fonts();
    let mut book = Book::open(&three_sheets(0), &Limits::default()).unwrap();
    let picture = sheet_part(&mut book, 0, 0, 60, 18);
    let columns = |wanted: fn(&[u8; 4]) -> bool| {
        let pixels = picture.as_chunks::<4>().0;
        let mut at = (0..pixels.len()).filter(|&i| wanted(&pixels[i]));
        let first = at.next().map(|i| i % 60);
        at.fold(first, |least, i| least.map(|l| l.min(i % 60)))
    };
    let black = columns(|p| p[0] < 100 && p[1] < 100).expect("the first run");
    let red = columns(|p| p[0] > 200 && p[1] < 100).expect("the second run");
    assert!(black + 10 < red, "{black} {red}");
}

#[test]
fn a_slide_gives_its_speaker_notes() {
    let deck = Deck::open(&deck_noted("One", Some("Say hello")), &Limits::default()).unwrap();
    assert_eq!(deck.notes(), ["Say hello", ""]);
}

#[test]
fn a_document_with_much_drawing_xml_opens() {
    fonts();
    let data = "A".repeat(1 << 20);
    let object = format!(
        r#"<w:p><w:r><w:object><o:x xmlns:o="urn:schemas-microsoft-com:office:office" gfxdata="{data}"/></w:object></w:r></w:p>"#
    );
    let texts = page_texts(&word(&(object.repeat(9) + &paragraph("after them"))));
    assert!(texts.iter().any(|text| text.contains("after them")));
}

#[test]
fn a_file_over_a_limit_is_refused() {
    fonts();
    let limits = Limits {
        max_archive_entries: 2,
        ..Limits::default()
    };
    assert!(Word::open(&word(&linked()), &limits).is_err());
    assert!(Deck::open(&deck(), &limits).is_err());
    assert!(Book::open(&book("", &rows(), ""), &limits).is_err());
}
