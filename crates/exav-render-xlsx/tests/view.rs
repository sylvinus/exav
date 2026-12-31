//! The calls a viewer makes on an open workbook, on made files.

#![forbid(unsafe_code)]

#[path = "../../exav-render-ooxml/tests/common/mod.rs"]
mod common;

use common::{RELS, WHITE, dark, fonts, level_bar, package, part, relationships, tall};
use exav_render_ooxml::view;
use exav_render_xlsx::{Limits, XlsxWorkbook as Book};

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
    let drawn = book.draw(0, 1.0, 0.0, 0.0, 100, 100, WHITE).unwrap();
    assert_eq!(drawn.gaps, ["part of the content is not drawn"]);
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
    fonts();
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

/// No font given has the character.
#[test]
fn a_sheet_says_that_its_characters_are_in_no_font() {
    fonts();
    let row = format!(r#"<row r="1">{}</row>"#, cell("A1", "\u{4e2d}"));
    let mut book = Book::open(&book("", &row, ""), &Limits::default()).unwrap();
    let drawn = book.draw(0, 1.0, 0.0, 0.0, 100, 100, WHITE).unwrap();
    assert_eq!(drawn.gaps, [view::NO_FONT]);
}

/// The glyph is a level bar, where the box of a missing one is tall.
#[test]
fn characters_no_font_has_are_drawn_from_pictures() {
    fonts();
    let font = level_bar();
    let mut book = Book::open(
        &book(
            "",
            &format!(r#"<row r="1">{}</row>"#, cell("A1", "一一")),
            "",
        ),
        &Limits::default(),
    )
    .unwrap();
    // Within the first cell, whose edges are drawn.
    let boxed = tall(book.draw(0, 4.0, 8.0, 4.0, 200, 70, WHITE).unwrap().rgba);
    assert!(boxed > 20, "{boxed}");
    book.register_font("device", false, false, &font).unwrap();
    let bar = tall(book.draw(0, 4.0, 8.0, 4.0, 200, 70, WHITE).unwrap().rgba);
    assert!((3..12).contains(&bar), "{bar}");
}

#[test]
fn a_file_over_a_limit_is_refused() {
    fonts();
    let limits = Limits {
        max_archive_entries: 2,
        ..Limits::default()
    };
    assert!(Book::open(&book("", &rows(), ""), &limits).is_err());
}
