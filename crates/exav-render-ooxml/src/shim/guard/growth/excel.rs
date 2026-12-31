//! Workbooks of one repetition each.

use super::package::{Package, png, times};
use super::{Case, Kind};

const NAMESPACES: &str = r#"xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships""#;
const DRAWING: &str = r#"xmlns:xdr="http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships""#;
const BOOK: &str = "xl/workbook.xml";
const SHEET: &str = "xl/worksheets/sheet1.xml";

fn workbook(names: &str, sheet: &str) -> Package {
    sheets(
        &format!(r#"<sheets><sheet name="S" sheetId="1" r:id="sheet"/></sheets>{names}"#),
        sheet,
    )
}

fn sheets(list: &str, sheet: &str) -> Package {
    Package::default()
        .part(
            BOOK,
            "spreadsheetml.sheet.main",
            &format!("<workbook {NAMESPACES}>{list}</workbook>"),
        )
        .part(
            SHEET,
            "spreadsheetml.worksheet",
            &format!("<worksheet {NAMESPACES}>{sheet}</worksheet>"),
        )
        .relation("", "rId1", "officeDocument", BOOK)
        .relation(BOOK, "sheet", "worksheet", "worksheets/sheet1.xml")
}

/// `before` and `after` are what a sheet has around its cells.
fn sheet(before: &str, rows: &str, after: &str) -> Vec<u8> {
    workbook("", &format!("{before}<sheetData>{rows}</sheetData>{after}")).zip()
}

/// `n` cells, ten to a row.
fn cells(n: usize, cell: impl Fn(usize, &str) -> String) -> String {
    times(n.div_ceil(10), |row| {
        let cells = times(10, |column| {
            let name = format!("{}{}", (b'A' + column as u8) as char, row + 1);
            cell(row * 10 + column, &name)
        });
        format!(r#"<row r="{}">{cells}</row>"#, row + 1)
    })
}

fn numbers(n: usize) -> String {
    cells(n, |i, name| format!(r#"<c r="{name}"><v>{i}</v></c>"#))
}

fn styled(fonts: &str, formats: &str, xfs: &str, rows: &str) -> Package {
    workbook("", &format!("<sheetData>{rows}</sheetData>"))
        .part(
            "xl/styles.xml",
            "spreadsheetml.styles",
            &format!(
                r#"<styleSheet {NAMESPACES}><numFmts>{formats}</numFmts><fonts>{fonts}</fonts><fills><fill/></fills><borders><border/></borders><cellStyleXfs><xf/></cellStyleXfs><cellXfs><xf/>{xfs}</cellXfs></styleSheet>"#
            ),
        )
        .relation(BOOK, "styles", "styles", "styles.xml")
}

const FONT: &str = r#"<font><sz val="11"/><name val="Arial"/></font>"#;

fn strings(book: Package, strings: &str) -> Vec<u8> {
    book.part(
        "xl/sharedStrings.xml",
        "spreadsheetml.sharedStrings",
        &format!("<sst {NAMESPACES}>{strings}</sst>"),
    )
    .relation(BOOK, "strings", "sharedStrings", "sharedStrings.xml")
    .zip()
}

fn uses_of_a_string(n: usize) -> Vec<u8> {
    let rows = cells(n, |_, name| format!(r#"<c r="{name}" t="s"><v>0</v></c>"#));
    let book = workbook("", &format!("<sheetData>{rows}</sheetData>"));
    strings(book, &format!("<si><t>{}</t></si>", "a".repeat(10 * n)))
}

fn different_strings(n: usize) -> Vec<u8> {
    let rows = cells(n, |i, name| {
        format!(r#"<c r="{name}" t="s"><v>{i}</v></c>"#)
    });
    let book = workbook("", &format!("<sheetData>{rows}</sheetData>"));
    strings(
        book,
        &times(n + 10, |i| format!("<si><t>text {i}</t></si>")),
    )
}

fn one_sheet_many_times(n: usize) -> Vec<u8> {
    let list = times(n / 10 + 1, |i| {
        format!(r#"<sheet name="s{i}" sheetId="{}" r:id="sheet"/>"#, i + 1)
    });
    let rows = numbers(n);
    sheets(
        &format!("<sheets>{list}</sheets>"),
        &format!("<sheetData>{rows}</sheetData>"),
    )
    .zip()
}

fn drawn(anchors: &str) -> Package {
    workbook(
        "",
        &format!(
            r#"<sheetData>{}</sheetData><drawing r:id="drawing"/>"#,
            numbers(100)
        ),
    )
    .part(
        "xl/drawings/drawing1.xml",
        "drawing",
        &format!("<xdr:wsDr {DRAWING}>{anchors}</xdr:wsDr>"),
    )
    .relation(SHEET, "drawing", "drawing", "../drawings/drawing1.xml")
}

fn anchor(content: &str) -> String {
    format!(
        "<xdr:twoCellAnchor><xdr:from><xdr:col>1</xdr:col><xdr:colOff>0</xdr:colOff><xdr:row>1</xdr:row><xdr:rowOff>0</xdr:rowOff></xdr:from><xdr:to><xdr:col>5</xdr:col><xdr:colOff>0</xdr:colOff><xdr:row>9</xdr:row><xdr:rowOff>0</xdr:rowOff></xdr:to>{content}<xdr:clientData/></xdr:twoCellAnchor>"
    )
}

/// `unknown` elements take reading and no drawing.
fn chart(series: usize, points: usize, unknown: usize) -> String {
    let unknown = "<c:ext/>".repeat(unknown);
    let values = times(points, |i| {
        format!(r#"<c:pt idx="{i}"><c:v>{i}</c:v></c:pt>"#)
    });
    let series = times(series, |i| {
        format!(
            r#"<c:ser><c:idx val="{i}"/><c:order val="{i}"/><c:val><c:numRef><c:f>S!A1:A9</c:f><c:numCache><c:ptCount val="{points}"/>{values}</c:numCache></c:numRef></c:val></c:ser>"#
        )
    });
    format!(
        r#"<c:chartSpace {DRAWING}><c:chart><c:plotArea><c:layout/><c:lineChart><c:grouping val="stacked"/>{series}<c:axId val="1"/><c:axId val="2"/></c:lineChart><c:catAx><c:axId val="1"/><c:crossAx val="2"/></c:catAx><c:valAx><c:axId val="2"/><c:crossAx val="1"/></c:valAx></c:plotArea></c:chart><c:extLst>{unknown}</c:extLst></c:chartSpace>"#
    )
}

fn charts(uses: usize, chart: &str) -> Vec<u8> {
    let frame = anchor(
        r#"<xdr:graphicFrame><xdr:nvGraphicFramePr><xdr:cNvPr id="2" name="c"/><xdr:cNvGraphicFramePr/></xdr:nvGraphicFramePr><xdr:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/></xdr:xfrm><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/chart"><c:chart r:id="chart"/></a:graphicData></a:graphic></xdr:graphicFrame>"#,
    );
    drawn(&frame.repeat(uses))
        .part("xl/charts/chart1.xml", "drawingml.chart", chart)
        .relation(
            "xl/drawings/drawing1.xml",
            "chart",
            "chart",
            "../charts/chart1.xml",
        )
        .zip()
}

fn uses_of_a_picture(n: usize) -> Vec<u8> {
    let picture = anchor(
        r#"<xdr:pic><xdr:nvPicPr><xdr:cNvPr id="2" name="p"/><xdr:cNvPicPr/></xdr:nvPicPr><xdr:blipFill><a:blip r:embed="image"/><a:stretch><a:fillRect/></a:stretch></xdr:blipFill><xdr:spPr><a:prstGeom prst="rect"/></xdr:spPr></xdr:pic>"#,
    );
    drawn(&picture.repeat(n))
        .data("xl/media/image1.png", png(2000 * n))
        .relation(
            "xl/drawings/drawing1.xml",
            "image",
            "image",
            "../media/image1.png",
        )
        .zip()
}

fn conditional_formats(n: usize) -> Vec<u8> {
    let ranges = times(n, |i| format!("A{} ", 2 * i + 1));
    let rules = times(n, |i| {
        format!(
            r#"<cfRule type="expression" priority="{}"><formula>A1&gt;{i}</formula></cfRule>"#,
            i + 1
        )
    });
    sheet(
        "",
        &numbers(100),
        &format!(
            r#"<conditionalFormatting sqref="{}">{rules}</conditionalFormatting>"#,
            ranges.trim()
        ),
    )
}

/// Each cell reads the whole column, which has as many cells.
fn conditional_formulas(n: usize) -> Vec<u8> {
    let formula = format!("SUMPRODUCT((A$1:A${n}=A1)*1)&gt;5");
    sheet(
        "",
        &numbers(10 * n),
        &format!(
            r#"<conditionalFormatting sqref="A1:A{n}"><cfRule type="expression" priority="1"><formula>{formula}</formula></cfRule></conditionalFormatting>"#
        ),
    )
}

fn merged_cells(n: usize) -> Vec<u8> {
    let merges = times(n, |i| {
        format!(r#"<mergeCell ref="A{}:B{}"/>"#, 70 * i + 1, 70 * i + 66)
    });
    sheet(
        "",
        &numbers(n),
        &format!("<mergeCells>{merges}</mergeCells>"),
    )
}

fn unknown_functions(n: usize) -> Vec<u8> {
    let rows = times(n, |i| {
        format!(
            r#"<row r="{0}"><c r="A{0}"><f>F{i}()+SUM(A:A)</f><v>1</v></c></row>"#,
            i + 1
        )
    });
    sheet("", &rows, "")
}

fn defined_names(n: usize) -> Vec<u8> {
    let names = times(n, |i| {
        format!(r#"<definedName name="N{i}">N{}+1</definedName>"#, i + 1)
    });
    let rows = times(n, |i| {
        format!(
            r#"<row r="{0}"><c r="A{0}"><f>N0</f><v>1</v></c></row>"#,
            i + 1
        )
    });
    workbook(
        &format!("<definedNames>{names}</definedNames>"),
        &format!("<sheetData>{rows}</sheetData>"),
    )
    .zip()
}

/// `cell` is the rest of the element of a cell, after its style.
fn one_format(code: &str, cell: &str) -> Vec<u8> {
    let rows = format!(r#"<row r="1"><c r="A1" s="1"{cell}</c></row>"#);
    let format = format!(r#"<numFmt numFmtId="164" formatCode="{code}"/>"#);
    styled(
        FONT,
        &format,
        r#"<xf numFmtId="164" applyNumberFormat="1"/>"#,
        &rows,
    )
    .zip()
}

fn number_formats(n: usize) -> Vec<u8> {
    let formats = times(n, |i| {
        format!(
            r#"<numFmt numFmtId="{}" formatCode="0.0&quot;{i}&quot;"/>"#,
            164 + i
        )
    });
    let xfs = times(n, |i| {
        format!(r#"<xf numFmtId="{}" applyNumberFormat="1"/>"#, 164 + i)
    });
    let rows = cells(n, |i, name| {
        format!(r#"<c r="{name}" s="{}"><v>1</v></c>"#, i % n + 1)
    });
    styled(FONT, &formats, &xfs, &rows).zip()
}

fn wrapped_text(n: usize) -> Vec<u8> {
    let rows = format!(
        r#"<row r="1"><c r="A1" s="1" t="inlineStr"><is><t>{}</t></is></c></row>"#,
        "a ".repeat(n)
    );
    let xf = r#"<xf applyAlignment="1"><alignment wrapText="1"/></xf>"#;
    styled(r#"<font><sz val="1"/></font>"#, "", xf, &rows).zip()
}

fn namespaces(n: usize) -> Vec<u8> {
    let names = times(n, |i| format!(r#" xmlns:a{i}="u""#));
    drawn(&format!("<xdr:x{names}>{}</xdr:x>", "<y/>".repeat(n))).zip()
}

const fn case(name: &'static str, n: usize, make: fn(usize) -> Vec<u8>) -> Case {
    Case {
        name,
        kind: Kind::Excel,
        n,
        make,
    }
}

pub const CASES: &[Case] = &[
    case("excel-cells", 20_000, |n| sheet("", &numbers(n), "")),
    case("excel-strings", 20_000, different_strings),
    case("excel-string-uses", 1000, uses_of_a_string),
    case("excel-sheet-uses", 1000, one_sheet_many_times),
    case("excel-chart-uses", 500, |n| {
        charts(n / 10 + 1, &chart(1, 1, n))
    }),
    case("excel-chart-points", 1000, |n| charts(1, &chart(1, n, 0))),
    case("excel-chart-series", 50, |n| charts(1, &chart(n, 10, 0))),
    case("excel-picture-uses", 50, uses_of_a_picture),
    case("excel-conditional-formats", 500, conditional_formats),
    case("excel-conditional-formulas", 300, conditional_formulas),
    case("excel-merged-cells", 2000, merged_cells),
    case("excel-links", 2000, |n| {
        let links = times(n, |i| {
            format!(r##"<hyperlink ref="A{}" location="S!A1"/>"##, i + 1)
        });
        sheet(
            "",
            &numbers(n),
            &format!("<hyperlinks>{links}</hyperlinks>"),
        )
    }),
    case("excel-columns", 2000, |n| {
        let columns = r#"<col min="1" max="16384" width="9"/>"#.repeat(n);
        sheet(&format!("<cols>{columns}</cols>"), &numbers(10), "")
    }),
    case("excel-unknown-functions", 30, unknown_functions),
    case("excel-defined-names", 100, defined_names),
    case("excel-format-letters", 2000, |n| {
        one_format(&"a".repeat(n), "><v>1</v>")
    }),
    case("excel-format-text", 1000, |n| {
        let text = "t".repeat(n);
        let cell = format!(r#" t="inlineStr"><is><t>{text}</t></is>"#);
        one_format(&"@".repeat(n), &cell)
    }),
    case("excel-number-formats", 2000, number_formats),
    case("excel-wrapped-text", 2000, wrapped_text),
    case("excel-namespaces", 1000, namespaces),
    case("excel-namespace-length", 1000, |n| {
        let uri = "u".repeat(20 * n);
        sheet(
            "",
            &numbers(n),
            &format!(r#"<x xmlns="{uri}">{}</x>"#, "<y/>".repeat(n)),
        )
    }),
];
