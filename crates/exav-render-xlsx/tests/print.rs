//! The printed pages of a sheet, on made files.

#![forbid(unsafe_code)]

use std::io::{Cursor, Write};
use std::sync::Once;
use std::time::Instant;

use exav_render_xlsx::{Fallback, Limits, XlsxWorkbook as Book, set_fallback};
use exav_unpack::zip_write::{FileOptions, ZipWriter};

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

const RELS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const MAIN: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";

fn relationships(list: &[(&str, &str, &str)]) -> String {
    let mut xml = String::from(
        r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">"#,
    );
    for (id, kind, target) in list {
        xml += &format!(r#"<Relationship Id="{id}" Type="{RELS}/{kind}" Target="{target}"/>"#);
    }
    xml + "</Relationships>"
}

#[derive(Default)]
struct Made {
    /// Defined names of the sheet, `(name, formula)`.
    names: Vec<(&'static str, &'static str)>,
    /// Before the data.
    before: String,
    rows: String,
    /// After the data.
    after: String,
}

/// A workbook of one sheet, `One`. Style 1 is a red fill, 2 writes a text twice.
fn file(made: &Made) -> Vec<u8> {
    let names: String = made
        .names
        .iter()
        .map(|(name, formula)| {
            format!(r#"<definedName name="{name}" localSheetId="0">{formula}</definedName>"#)
        })
        .collect();
    let types = r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/></Types>"#;
    let styles = format!(
        r#"<styleSheet xmlns="{MAIN}"><numFmts count="1"><numFmt numFmtId="164" formatCode="@@"/></numFmts><fonts count="1"><font><sz val="11"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FFFF0000"/></patternFill></fill></fills><borders count="1"><border/></borders><cellXfs count="3"><xf/><xf fillId="2" applyFill="1"/><xf numFmtId="164" applyNumberFormat="1"/></cellXfs><dxfs count="1"><dxf><fill><patternFill patternType="solid"><bgColor rgb="FFFF0000"/></patternFill></fill></dxf></dxfs></styleSheet>"#
    );
    let parts = [
        ("[Content_Types].xml", types.to_owned()),
        (
            "_rels/.rels",
            relationships(&[("rId1", "officeDocument", "xl/workbook.xml")]),
        ),
        (
            "xl/workbook.xml",
            format!(
                r#"<workbook xmlns="{MAIN}" xmlns:r="{RELS}"><sheets><sheet name="One" sheetId="1" r:id="rId1"/></sheets><definedNames>{names}</definedNames></workbook>"#
            ),
        ),
        (
            "xl/_rels/workbook.xml.rels",
            relationships(&[
                ("rId1", "worksheet", "worksheets/sheet1.xml"),
                ("rId2", "styles", "styles.xml"),
            ]),
        ),
        ("xl/styles.xml", styles),
        (
            "xl/worksheets/sheet1.xml",
            format!(
                r#"<worksheet xmlns="{MAIN}">{}<sheetData>{}</sheetData>{}</worksheet>"#,
                made.before, made.rows, made.after
            ),
        ),
    ];
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, part) in parts {
        zip.start_file(name, FileOptions::default()).unwrap();
        zip.write_all(part.as_bytes()).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

fn open_with(made: &Made, limits: &Limits) -> Book {
    fonts();
    Book::open(&file(made), limits).unwrap()
}

fn open(made: &Made) -> Book {
    open_with(made, &Limits::default())
}

fn text(at: &str, text: &str, style: u32) -> String {
    format!(r#"<c r="{at}" s="{style}" t="inlineStr"><is><t>{text}</t></is></c>"#)
}

/// `count` rows of one word in column A.
fn rows(count: u32) -> String {
    (1..=count)
        .map(|r| {
            format!(
                r#"<row r="{r}">{}</row>"#,
                text(&format!("A{r}"), "word", 0)
            )
        })
        .collect()
}

fn plain(count: u32) -> Made {
    Made {
        rows: rows(count),
        ..Made::default()
    }
}

/// Eight columns of 30 characters, `count` rows, red at the top of column F.
fn wide(count: u32) -> Made {
    let first = format!(
        r#"<row r="1">{}{}</row>"#,
        text("A1", "word", 0),
        text("F1", " ", 1)
    );
    let rest: String = (2..=count)
        .map(|r| {
            format!(
                r#"<row r="{r}">{}</row>"#,
                text(&format!("H{r}"), "word", 0)
            )
        })
        .collect();
    Made {
        before: r#"<cols><col min="1" max="8" width="30" customWidth="1"/></cols>"#.into(),
        rows: first + &rest,
        ..Made::default()
    }
}

struct Picture {
    width: u32,
    rgba: Vec<u8>,
}

impl Picture {
    fn pixel(&self, x: u32, y: u32) -> &[u8] {
        let at = ((y * self.width + x) * 4) as usize;
        &self.rgba[at..at + 3]
    }

    /// Whether anything is painted in the rows `top..bottom`.
    fn painted(&self, top: u32, bottom: u32) -> bool {
        let row = self.width as usize * 4;
        pixels(&self.rgba[top as usize * row..bottom as usize * row])
            .any(|pixel| pixel[..3] != [255, 255, 255])
    }

    fn has(&self, colour: [u8; 3]) -> bool {
        pixels(&self.rgba).any(|pixel| pixel[..3] == colour)
    }
}

fn pixels(rgba: &[u8]) -> impl Iterator<Item = &[u8; 4]> {
    rgba.as_chunks::<4>().0.iter()
}

/// Page `page` at one pixel a point.
fn page(book: &mut Book, page: usize) -> Picture {
    let (width, height) = book.print_pages(0).unwrap()[page];
    let (width, height) = (width.ceil() as u32, height.ceil() as u32);
    let drawn = book
        .draw_page(0, page, 1.0, 0.0, 0.0, width, height)
        .unwrap();
    Picture {
        width,
        rgba: drawn.rgba,
    }
}

fn pages(book: &mut Book) -> usize {
    book.print_pages(0).unwrap().len()
}

/// Inside the first cell, at the default margins.
const FIRST_CELL: (u32, u32) = (90, 60);
const RED: [u8; 3] = [255, 0, 0];

#[test]
fn the_paper_and_its_orientation_are_the_files() {
    assert_eq!(open(&plain(1)).print_pages(0).unwrap(), [(612.0, 792.0)]);
    let a4 = Made {
        after: r#"<pageSetup paperSize="9" orientation="landscape"/>"#.into(),
        ..plain(1)
    };
    let (width, height) = open(&a4).print_pages(0).unwrap()[0];
    assert!((width - 841.89).abs() < 0.01 && (height - 595.28).abs() < 0.01);
}

#[test]
fn an_empty_sheet_has_no_page() {
    assert_eq!(pages(&mut open(&Made::default())), 0);
}

#[test]
fn only_the_print_area_is_printed() {
    assert!(pages(&mut open(&plain(200))) > 1);
    let area = Made {
        names: vec![("_xlnm.Print_Area", "One!$A$1:$B$5")],
        ..plain(200)
    };
    assert_eq!(pages(&mut open(&area)), 1);
}

#[test]
fn title_rows_are_repeated_on_the_next_page() {
    let mut made = plain(100);
    made.rows = made.rows.replacen(r#"s="0""#, r#"s="1""#, 1);
    let mut without = open(&made);
    assert_eq!(page(&mut without, 0).pixel(FIRST_CELL.0, FIRST_CELL.1), RED);
    assert!(!page(&mut without, 1).has(RED));
    made.names = vec![("_xlnm.Print_Titles", "One!$1:$1")];
    let mut with = open(&made);
    assert_eq!(page(&mut with, 1).pixel(FIRST_CELL.0, FIRST_CELL.1), RED);
}

#[test]
fn manual_breaks_and_hidden_rows_count() {
    assert_eq!(pages(&mut open(&plain(20))), 1);
    let broken = Made {
        after: r#"<rowBreaks count="1" manualBreakCount="1"><brk id="10" max="16383" man="1"/></rowBreaks>"#.into(),
        ..plain(20)
    };
    assert_eq!(pages(&mut open(&broken)), 2);
    let mut hidden = plain(100);
    for r in 11..=100 {
        hidden.rows = hidden.rows.replace(
            &format!(r#"<row r="{r}">"#),
            &format!(r#"<row r="{r}" hidden="1">"#),
        );
    }
    assert_eq!(pages(&mut open(&hidden)), 1);
}

#[test]
fn fit_to_one_page_wide_and_a_width_set_in_the_view() {
    let mut book = open(&wide(3));
    let natural = pages(&mut book);
    assert!(natural > 1);
    for col in 0..8 {
        book.set_column_width(0, col, 10.0).unwrap();
    }
    assert_eq!(pages(&mut book), 1);
    let mut fitted = wide(3);
    fitted.before = format!(
        r#"<sheetPr><pageSetUpPr fitToPage="1"/></sheetPr>{}"#,
        fitted.before
    );
    fitted.after = r#"<pageSetup fitToWidth="1" fitToHeight="0"/>"#.into();
    assert_eq!(pages(&mut open(&fitted)), 1);
}

#[test]
fn the_page_order_is_followed() {
    // The red cell is at the top of a later column of pages; there are two
    // rows of pages.
    let red = |book: &mut Book| {
        (0..pages(book))
            .find(|&at| page(book, at).has(RED))
            .unwrap()
    };
    let mut made = wide(60);
    let down = red(&mut open(&made));
    made.after = r#"<pageSetup pageOrder="overThenDown"/>"#.into();
    let over = red(&mut open(&made));
    assert!(over > 0);
    assert_eq!(down, 2 * over);
}

fn headed(header_footer: &str) -> Made {
    Made {
        after: format!("<headerFooter{header_footer}</headerFooter>"),
        ..plain(100)
    }
}

#[test]
fn headers_are_on_their_pages() {
    // The top margin ends at 54 points.
    let mut none = open(&plain(100));
    assert!(!page(&mut none, 0).painted(0, 50));
    let first = r#" differentFirst="1"><firstHeader>&amp;LHello</firstHeader>"#;
    let mut book = open(&headed(first));
    assert!(page(&mut book, 0).painted(0, 50));
    assert!(!page(&mut book, 1).painted(0, 50));
}

#[test]
fn header_fields_are_resolved() {
    let header = |code: &str, extra: &str, at: usize| {
        let mut made = headed(&format!("><oddHeader>&amp;C{code}</oddHeader>"));
        made.after = format!("{extra}{}", made.after);
        let mut book = open(&made);
        book.set_print_fields("book.xlsx", "1/2/2026", "09:15");
        let picture = page(&mut book, at);
        picture.rgba[..picture.width as usize * 4 * 50].to_vec()
    };
    let count = pages(&mut open(&plain(100))).to_string();
    let same = |code: &str, literal: &str| {
        let field = header(code, "", 1);
        assert!(field.iter().any(|&b| b != 255), "{code} drew nothing");
        assert_eq!(field, header(literal, "", 1), "{code}");
    };
    same("&amp;P", "2");
    same("&amp;N", &count);
    same("&amp;A", "One");
    same("&amp;F", "book.xlsx");
    same("&amp;D", "1/2/2026");
    same("&amp;T", "09:15");
    let from = r#"<pageSetup firstPageNumber="7" useFirstPageNumber="1"/>"#;
    assert_eq!(header("&amp;P", from, 0), header("7", "", 0));
}

#[test]
fn grid_lines_headings_and_black_and_white_are_the_files() {
    let painted = |after: &str| {
        let mut made = plain(3);
        made.rows = made.rows.replacen(r#"s="0""#, r#"s="1""#, 1);
        made.after = after.into();
        page(&mut open(&made), 0)
    };
    let dark = |picture: &Picture| pixels(&picture.rgba).filter(|pixel| pixel[0] < 200).count();
    let bare = painted("");
    assert!(bare.has(RED));
    assert!(dark(&painted(r#"<printOptions gridLines="1"/>"#)) > dark(&bare));
    let headed = painted(r#"<printOptions headings="1"/>"#);
    assert!(dark(&headed) > dark(&bare));
    // The cells start right of the row numbers.
    assert_ne!(headed.pixel(60, 80), RED);
    assert!(!painted(r#"<pageSetup blackAndWhite="1"/>"#).has(RED));
}

#[test]
fn conditional_formats_show_on_paper() {
    let made = Made {
        rows: r#"<row r="1"><c r="A1"><v>5</v></c></row>"#.into(),
        after: r#"<conditionalFormatting sqref="A1"><cfRule type="cellIs" dxfId="0" priority="1" operator="greaterThan"><formula>1</formula></cfRule></conditionalFormatting>"#.into(),
        ..Made::default()
    };
    assert!(page(&mut open(&made), 0).has(RED));
}

/// The coloured pixels of a page, where they start and end from its left.
fn coloured(picture: &Picture, color: [u8; 3]) -> Option<(usize, usize)> {
    let width = picture.width as usize;
    let at = || {
        pixels(&picture.rgba)
            .enumerate()
            .filter(|(_, p)| p[..3].iter().zip(color).all(|(a, b)| a.abs_diff(b) < 8))
            .map(|(i, _)| i % width)
    };
    Some((at().min()?, at().max()?))
}

#[test]
fn colour_scales_and_data_bars_show_on_paper() {
    let rule = |sqref: &str, rule: &str| {
        format!(
            r#"<conditionalFormatting sqref="{sqref}"><cfRule priority="1" {rule}</cfRule></conditionalFormatting>"#
        )
    };
    let ends = r#"<cfvo type="min"/><cfvo type="max"/>"#;
    let made = Made {
        rows: r#"<row r="1"><c r="A1"><v>1</v></c><c r="B1"><v>1</v></c></row><row r="2"><c r="A2"><v>9</v></c><c r="B2"><v>9</v></c></row>"#.into(),
        after: rule("A1:A2", &format!(r#"type="colorScale"><colorScale>{ends}<color rgb="FF00FF00"/><color rgb="FFFF00FF"/></colorScale>"#))
            + &rule("B1:B2", &format!(r#"type="dataBar"><dataBar>{ends}<color rgb="FF0000FF"/></dataBar>"#)),
        ..Made::default()
    };
    let drawn = page(&mut open(&made), 0);
    let least = coloured(&drawn, [0, 255, 0]).expect("the least of the scale");
    let most = coloured(&drawn, [255, 0, 255]).expect("the most of the scale");
    assert_eq!(least, most, "one column");
    let bar = coloured(&drawn, [0, 0, 255]).expect("the bar");
    assert!(
        bar.0 > most.1 && bar.0 < most.1 + 12,
        "{bar:?} after {most:?}"
    );
}

#[test]
fn strips_of_a_page_meet_as_the_page_drawn_whole() {
    let mut made = plain(100);
    made.rows = made.rows.replace(r#"s="0""#, r#"s="1""#);
    made.after = r#"<printOptions gridLines="1" headings="1"/><headerFooter><oddHeader>&amp;CHeader</oddHeader><oddFooter>&amp;CPage &amp;P</oddFooter></headerFooter>"#.into();
    let mut book = open(&made);
    let scale = 300.0 / 72.0;
    let (width, height) = book.print_pages(0).unwrap()[0];
    let (width, height) = (
        (width * scale).ceil() as u32,
        (height * scale).ceil() as u32,
    );
    let mut draw = |x: u32, y: u32, width: u32, height: u32| {
        book.draw_page(0, 0, scale, f64::from(x), f64::from(y), width, height)
            .unwrap()
            .rgba
    };
    let whole = draw(0, 0, width, height);
    assert!(pixels(&whole).any(|pixel| pixel[..3] == RED));
    let strips: Vec<u8> = (0..height)
        .step_by(400)
        .flat_map(|top| draw(0, top, width, 400.min(height - top)))
        .collect();
    let right = draw(width / 2, 200, width / 4, 100);
    assert_eq!(strips.len(), whole.len());
    // An edge may round the other way where it is moved.
    let differ = |a: &[u8], b: &[u8]| a.iter().zip(b).filter(|(a, b)| a.abs_diff(**b) > 2).count();
    assert!(differ(&strips, &whole) < 100, "{}", differ(&strips, &whole));
    let row = (width * 4) as usize;
    let part: Vec<u8> = (200..300)
        .flat_map(|y| {
            let at = y * row + (width / 2 * 4) as usize;
            whole[at..at + (width / 4 * 4) as usize].to_vec()
        })
        .collect();
    assert!(differ(&right, &part) < 100, "{}", differ(&right, &part));
}

fn million() -> Made {
    Made {
        // One row short of whole columns, which would end at the content.
        names: vec![("_xlnm.Print_Area", "One!$A$1:$B$1048575")],
        ..plain(1)
    }
}

#[test]
fn a_million_row_area_ends_fast() {
    let start = Instant::now();
    let mut book = open(&million());
    let count = pages(&mut book);
    assert!(count > 10_000, "{count}");
    page(&mut book, count - 1);
    assert!(start.elapsed().as_secs() < 60, "{:?}", start.elapsed());
}

/// The page is composed once, and the second copy of its text is left out.
#[test]
fn each_part_of_a_page_says_what_the_page_lacks() {
    // Two bytes a character: one copy is past what a cell shows.
    let row = format!(
        r#"<row r="1">{}</row>"#,
        text("A1", &"\u{e9}".repeat(20_000), 2)
    );
    let mut book = open(&Made {
        rows: row,
        ..Made::default()
    });
    assert!(book.gaps().is_empty(), "{:?}", book.gaps());
    for y in [0.0, 10.0] {
        let drawn = book.draw_page(0, 0, 1.0, 0.0, y, 10, 10).unwrap();
        assert_eq!(drawn.gaps, ["part of the content is not drawn"]);
    }
}

#[test]
fn pages_past_the_bound_are_an_error() {
    let limits = Limits {
        max_pages: 3,
        ..Limits::default()
    };
    let mut book = open_with(&million(), &limits);
    let error = book.print_pages(0).unwrap_err().to_string();
    assert!(error.contains("limit 3"), "{error}");
    assert_eq!(pages(&mut open_with(&plain(100), &limits)), 3);
}
