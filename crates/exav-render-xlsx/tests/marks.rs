//! Colour scales, data bars and icon sets, on made workbooks.

#![forbid(unsafe_code)]

use std::io::{Cursor, Write};
use std::sync::Once;
use std::time::{Duration, Instant};

use exav_render_xlsx::{Fallback, Limits, XlsxWorkbook as Book, set_fallback};
use exav_unpack::zip_write::{FileOptions, ZipWriter};

const RED: [u8; 3] = [0xff, 0, 0];
const GREEN: [u8; 3] = [0, 0xff, 0];
const BLUE: [u8; 3] = [0, 0, 0xff];
const WHITE: [u8; 3] = [0xff; 3];
// The icons' own colours.
const ICON_RED: [u8; 3] = [0xd5, 0x49, 0x3a];
const ICON_YELLOW: [u8; 3] = [0xe8, 0xb4, 0x3a];
const ICON_GREEN: [u8; 3] = [0x3f, 0xa4, 0x5b];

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

/// A sheet with these rows, and this after them.
fn open(rows: &str, after: &str) -> Book {
    fonts();
    let s = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let r = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    let rels = |kind: &str, target: &str| {
        format!(
            r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="{r}/{kind}" Target="{target}"/></Relationships>"#
        )
    };
    let parts = [
        (
            "[Content_Types].xml",
            r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/></Types>"#.to_owned(),
        ),
        ("_rels/.rels", rels("officeDocument", "xl/workbook.xml")),
        (
            "xl/workbook.xml",
            format!(
                r#"<workbook xmlns="{s}" xmlns:r="{r}"><sheets><sheet name="One" sheetId="1" r:id="rId1"/></sheets></workbook>"#
            ),
        ),
        (
            "xl/_rels/workbook.xml.rels",
            rels("worksheet", "worksheets/sheet1.xml"),
        ),
        (
            "xl/worksheets/sheet1.xml",
            format!(
                r#"<worksheet xmlns="{s}" xmlns:x14="http://schemas.microsoft.com/office/spreadsheetml/2009/9/main" xmlns:xm="http://schemas.microsoft.com/office/excel/2006/main"><cols><col min="1" max="1" width="30" customWidth="1"/></cols><sheetData>{rows}</sheetData>{after}</worksheet>"#
            ),
        ),
    ];
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, part) in parts {
        zip.start_file(name, FileOptions::default()).unwrap();
        zip.write_all(part.as_bytes()).unwrap();
    }
    Book::open(&zip.finish().unwrap().into_inner(), &Limits::default()).unwrap()
}

/// Column A holds `values`.
fn column(values: &[i32]) -> String {
    values
        .iter()
        .enumerate()
        .map(|(i, v)| format!(r#"<row r="{0}"><c r="A{0}"><v>{v}</v></c></row>"#, i + 1))
        .collect()
}

/// The pixels of the cell of column A in `row`, from its left edge, by rows.
struct Cell {
    rgb: Vec<[u8; 3]>,
    width: u32,
    height: u32,
}

impl Cell {
    fn of(book: &mut Book, row: u32) -> Self {
        let sheet = book.sheet(0).unwrap();
        let width = sheet.col_sizes.iter().find(|c| c.0 == 0).unwrap().1 as u32;
        let height = sheet.default_row_height as u32;
        let drawn = book
            .draw(
                0,
                1.0,
                0.0,
                f64::from(row * height),
                width,
                height,
                0xffff_ffff,
            )
            .unwrap();
        let rgb = drawn.rgba.as_chunks::<4>().0;
        Self {
            rgb: rgb.iter().map(|p| [p[0], p[1], p[2]]).collect(),
            width,
            height,
        }
    }

    fn at(&self, x: u32) -> [u8; 3] {
        self.rgb[(self.height / 2 * self.width + x) as usize]
    }

    fn has(&self, color: [u8; 3]) -> bool {
        self.rgb.contains(&color)
    }

    fn ink(&self) -> bool {
        self.ink_from(0)
    }

    fn ink_from(&self, x: u32) -> bool {
        self.rgb
            .iter()
            .enumerate()
            .any(|(i, p)| i as u32 % self.width >= x && p.iter().all(|&c| c < 100))
    }

    /// The first and past the last column of the middle row in `color`.
    fn span(&self, color: [u8; 3]) -> Option<(u32, u32)> {
        let mut found = (0..self.width).filter(|&x| self.at(x) == color);
        let first = found.next()?;
        Some((first, found.next_back().unwrap_or(first) + 1))
    }
}

fn near(found: u32, expected: f64) {
    assert!(
        (f64::from(found) - expected).abs() <= 1.5,
        "{found} for {expected}"
    );
}

fn group(sqref: &str, rules: &str) -> String {
    format!(r#"<conditionalFormatting sqref="{sqref}">{rules}</conditionalFormatting>"#)
}

fn scale(priority: u32, cfvos: &str, colors: &[&str]) -> String {
    let colors: String = colors
        .iter()
        .map(|c| format!(r#"<color rgb="FF{c}"/>"#))
        .collect();
    format!(
        r#"<cfRule type="colorScale" priority="{priority}"><colorScale>{cfvos}{colors}</colorScale></cfRule>"#
    )
}

fn cfvo(kind: &str, value: &str) -> String {
    format!(r#"<cfvo type="{kind}" val="{value}"/>"#)
}

#[test]
fn colour_scales_fill_by_the_place_of_a_number() {
    let three = cfvo("min", "0") + &cfvo("percentile", "50") + &cfvo("max", "0");
    let after = group("A1:A5", &scale(1, &three, &["FF0000", "FFFF00", "00FF00"]));
    let mut rows = column(&[0, 50, 100, 25]);
    rows += r#"<row r="5"><c r="A5" t="inlineStr"><is><t> </t></is></c></row>"#;
    let mut book = open(&rows, &after);
    let found: Vec<_> = (0..5).map(|row| Cell::of(&mut book, row).at(4)).collect();
    // Percentile 50 of 0, 25, 50, 100 is 37.5.
    assert_eq!(found[0], RED);
    assert_eq!(found[2], GREEN);
    assert_eq!(found[1], [0xcc, 0xff, 0]);
    assert_eq!(found[3], [0xff, 0xaa, 0]);
    assert_eq!(found[4], WHITE);

    // A number, a reference to a cell, and a percent of the way.
    let two = cfvo("num", "$B$1") + &cfvo("percent", "50");
    let after = group("A1:A2", &scale(1, &two, &["000000", "FFFFFF"]));
    let rows = r#"<row r="1"><c r="A1"><v>25</v></c><c r="B1"><v>0</v></c></row><row r="2"><c r="A2"><v>100</v></c></row>"#;
    let mut book = open(rows, &after);
    // The percent is of 25 to 100: 62.5.
    assert_eq!(Cell::of(&mut book, 0).at(4), [102; 3]);
    assert_eq!(Cell::of(&mut book, 1).at(4), WHITE);
}

const BAR_ID: &str = "{11111111-1111-1111-1111-111111111111}";

#[test]
fn an_extended_data_bar_starts_at_its_axis() {
    let main = format!(
        r#"<cfRule type="dataBar" priority="1"><dataBar showValue="0"><cfvo type="min"/><cfvo type="max"/><color rgb="FF0000FF"/></dataBar><extLst><ext uri="{{B025F937-C7B1-47D3-B67F-A62EFF666E3E}}"><x14:id>{BAR_ID}</x14:id></ext></extLst></cfRule>"#
    );
    let extension = format!(
        r#"<extLst><ext uri="{{78C0D931-6437-407d-A8EE-F0AAD7539E65}}"><x14:conditionalFormattings><x14:conditionalFormatting><x14:cfRule type="dataBar" id="{BAR_ID}"><x14:dataBar minLength="0" maxLength="100" gradient="0"><x14:cfvo type="autoMin"/><x14:cfvo type="autoMax"/><x14:negativeFillColor rgb="FFFF0000"/></x14:dataBar></x14:cfRule><xm:sqref>A1:A3</xm:sqref></x14:conditionalFormatting></x14:conditionalFormattings></ext></extLst>"#
    );
    let after = group("A1:A3", &main) + &extension;
    let mut book = open(&column(&[-50, 50, 100]), &after);
    let negative = Cell::of(&mut book, 0);
    let width = f64::from(negative.width - 4);
    let zero = 2.0 + width / 3.0;
    let (from, to) = negative.span(RED).unwrap();
    near(from, 2.0);
    near(to, zero);
    assert_eq!(negative.span(BLUE), None);
    let (from, to) = Cell::of(&mut book, 1).span(BLUE).unwrap();
    near(from, zero + 1.0);
    near(to, zero + width / 3.0);
    let most = Cell::of(&mut book, 2);
    near(most.span(BLUE).unwrap().1, 2.0 + width);
    // Past the black axis, where the number would be.
    // The dashed axis, and past it no number.
    assert!(most.ink(), "no axis");
    assert!(!most.ink_from(most.width / 2), "the value is shown");
}

#[test]
fn a_data_bar_runs_from_its_least_to_its_most_length() {
    let after = group(
        "A1:A2",
        r#"<cfRule type="dataBar" priority="1"><dataBar><cfvo type="min"/><cfvo type="max"/><color rgb="FF0000FF"/></dataBar></cfRule>"#,
    );
    let mut book = open(&column(&[10, 20]), &after);
    for (row, part) in [(0, 0.1), (1, 0.9)] {
        let cell = Cell::of(&mut book, row);
        let width = f64::from(cell.width - 4);
        let start = cell.at(3);
        assert!(start[2] == 0xff && start[0] < 100, "{start:?}");
        // The tip is nearly white.
        let end = 2.0 + width * part;
        assert_ne!(cell.at(end as u32 - 2), WHITE);
        if part < 0.5 {
            assert_eq!(cell.at(end as u32 + 2), WHITE);
        }
        assert!(cell.ink(), "no value");
    }
}

fn icons(set: &str, more: &str, values: &[(&str, &str)]) -> String {
    let cfvos: String = values
        .iter()
        .map(|(kind, value)| cfvo(kind, value))
        .collect();
    format!(
        r#"<cfRule type="iconSet" priority="1"><iconSet iconSet="{set}" {more}>{cfvos}</iconSet></cfRule>"#
    )
}

fn icon_colors(book: &mut Book, rows: u32) -> Vec<[u8; 3]> {
    (0..rows)
        .map(|row| {
            let cell = Cell::of(book, row);
            let found: Vec<_> = [ICON_RED, ICON_YELLOW, ICON_GREEN]
                .into_iter()
                .filter(|&c| cell.has(c))
                .collect();
            assert_eq!(found.len(), 1, "row {row}");
            found[0]
        })
        .collect()
}

#[test]
fn icons_follow_their_thresholds() {
    let values = column(&[0, 32, 33, 66, 67, 100]);
    let steps = [("percent", "0"), ("percent", "33"), ("percent", "67")];
    let (r, y, g) = (ICON_RED, ICON_YELLOW, ICON_GREEN);
    let mut book = open(&values, &group("A1:A6", &icons("3Arrows", "", &steps)));
    assert_eq!(icon_colors(&mut book, 6), [r, r, y, y, g, g]);
    let reversed = icons("3TrafficLights1", r#"reverse="1""#, &steps);
    let mut book = open(&values, &group("A1:A6", &reversed));
    assert_eq!(icon_colors(&mut book, 6), [g, g, y, y, r, r]);

    let above = group(
        "A1:A6",
        r#"<cfRule type="iconSet" priority="1"><iconSet showValue="0"><cfvo type="num" val="0"/><cfvo type="num" val="33" gte="0"/><cfvo type="num" val="67"/></iconSet></cfRule>"#,
    );
    let mut book = open(&values, &above);
    assert_eq!(icon_colors(&mut book, 6), [r, r, r, y, g, g]);
    assert!(!Cell::of(&mut book, 5).ink(), "the value is shown");
}

#[test]
fn a_custom_icon_set_of_the_extension_is_drawn() {
    let step = |v: u32| format!(r#"<x14:cfvo type="num"><xm:f>{v}</xm:f></x14:cfvo>"#);
    let after = format!(
        r#"<extLst><ext uri="x"><x14:conditionalFormattings><x14:conditionalFormatting><x14:cfRule type="iconSet" priority="1" id="{BAR_ID}"><x14:iconSet iconSet="3Stars" custom="1">{}{}{}<x14:cfIcon iconSet="NoIcons" iconId="0"/><x14:cfIcon iconSet="3Flags" iconId="0"/><x14:cfIcon iconSet="3Signs" iconId="2"/></x14:iconSet></x14:cfRule><xm:sqref>A1:A3</xm:sqref></x14:conditionalFormatting></x14:conditionalFormattings></ext></extLst>"#,
        step(0),
        step(2),
        step(3)
    );
    let mut book = open(&column(&[1, 2, 3]), &after);
    let none = Cell::of(&mut book, 0);
    assert!(!none.has(ICON_RED) && !none.has(ICON_GREEN));
    assert!(Cell::of(&mut book, 1).has(ICON_RED));
    assert!(Cell::of(&mut book, 2).has(ICON_GREEN));
}

/// The areas take 1.6 MB; a copy for each of the 200 rules, 320.
#[cfg(target_os = "linux")]
#[test]
fn the_rules_of_a_group_share_its_areas() {
    let peak = || {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
        let kilobytes = line.split_whitespace().nth(1).unwrap();
        kilobytes.parse::<u64>().unwrap() >> 10
    };
    let ends = cfvo("min", "0") + &cfvo("max", "0");
    let rules: String = (1..=200)
        .map(|priority| scale(priority, &ends, &["FF0000", "0000FF"]))
        .collect();
    let mut book = open(
        &column(&[1, 2]),
        &group("A1 ".repeat(100_000).trim(), &rules),
    );
    let before = peak();
    assert_eq!(Cell::of(&mut book, 0).at(4), RED);
    let more = peak() - before;
    assert!(more < 160, "{more} MB");
}

#[test]
fn hostile_rules_end_and_draw_nothing_they_cannot() {
    let colors = ["FF0000", "0000FF"];
    let mut after = group(
        "A1:A3",
        &(scale(1, "", &colors)
            + &scale(2, &(cfvo("num", "NaN") + &cfvo("max", "0")), &colors)
            + &scale(
                3,
                &(cfvo("formula", "SUM(A1:A3)") + &cfvo("max", "0")),
                &colors,
            )
            + r#"<cfRule type="iconSet" priority="4"><iconSet/></cfRule><cfRule type="dataBar" priority="5"/>"#),
    );
    let mut book = open(&column(&[1, 2, 3]), &after);
    let cell = Cell::of(&mut book, 0);
    assert_eq!(cell.at(4), WHITE);
    assert!(!cell.has(ICON_RED));

    let ends = cfvo("min", "0") + &cfvo("max", "0");
    let everywhere = group("A1:XFD1048576", &scale(9, &ends, &colors));
    after = everywhere.repeat(1000);
    let start = Instant::now();
    let mut book = open(&column(&[1, 2, 3]), &after);
    for row in 0..3 {
        Cell::of(&mut book, row);
    }
    assert_eq!(Cell::of(&mut book, 0).at(4), RED);
    assert!(start.elapsed() < Duration::from_secs(30));
}
