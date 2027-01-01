use super::*;
use crate::formats::office::sheets::limits::Limits;

fn book(styles: &str, sheets: &str) -> String {
    format!(
        r#"<?xml version="1.0"?>
<?mso-application progid="Excel.Sheet"?>
<Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" xmlns:o="urn:schemas-microsoft-com:office:office" xmlns:x="urn:schemas-microsoft-com:office:excel" xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet" xmlns:html="http://www.w3.org/TR/REC-html40">
<Styles>{styles}</Styles>
{sheets}
</Workbook>"#
    )
}

fn read_str(xml: &str) -> Workbook {
    read(xml.as_bytes(), &mut Budget::new(Limits::default())).unwrap()
}

fn value(s: &Sheet, r: u32, c: u32) -> &Value {
    s.cells.get(&(r, c)).map_or(&Value::Empty, |c| &c.value)
}

fn style<'a>(wb: &'a Workbook, s: &Sheet, r: u32, c: u32) -> &'a Style {
    wb.styles.get(s.cells[&(r, c)].style)
}

const STYLES: &str = r##"
<Style ss:ID="Default" ss:Name="Normal"><Alignment ss:Vertical="Bottom"/><Font ss:FontName="Calibri" ss:Size="11" ss:Color="#000000"/></Style>
<Style ss:ID="bold"><Font ss:Bold="1"/><Borders><Border ss:Position="Bottom" ss:LineStyle="Continuous" ss:Weight="2" ss:Color="#FF0000"/><Border ss:Position="Left" ss:LineStyle="Dash" ss:Weight="1"/></Borders></Style>
<Style ss:ID="pct" ss:Parent="bold"><Interior ss:Color="#FFFF00" ss:Pattern="Solid"/><NumberFormat ss:Format="Percent"/><Alignment ss:Horizontal="Center" ss:WrapText="1" ss:Rotate="-45"/></Style>
<Style ss:ID="date"><NumberFormat ss:Format="yyyy\-mm\-dd"/></Style>
<Style ss:ID="unbold" ss:Parent="pct"><Font ss:Bold="0" ss:Italic="1" ss:Underline="Double"/></Style>"##;

fn sample() -> String {
    book(
        STYLES,
        r##"<Worksheet ss:Name="Data">
<Names><NamedRange ss:Name="Print_Area" ss:RefersTo="=Data!R1C1:R4C3"/></Names>
<Table ss:DefaultColumnWidth="60" ss:DefaultRowHeight="15">
 <Column ss:Width="48"/>
 <Column ss:Index="3" ss:Width="96" ss:Span="1"/>
 <Column ss:Hidden="1"/>
 <Row ss:Height="30">
  <Cell ss:StyleID="bold" ss:MergeAcross="1"><Data ss:Type="String">Head</Data></Cell>
  <Cell><Data ss:Type="Number">2.5</Data></Cell>
  <Cell ss:Index="5" ss:StyleID="pct"><Data ss:Type="Number">0.25</Data></Cell>
 </Row>
 <Row ss:Index="3">
  <Cell ss:StyleID="date"><Data ss:Type="DateTime">2009-10-01T00:00:00.000</Data></Cell>
  <Cell><Data ss:Type="DateTime">1899-12-31T12:00:00.000</Data></Cell>
  <Cell><Data ss:Type="Boolean">1</Data></Cell>
  <Cell ss:Formula="=1/0"><Data ss:Type="Error">#DIV/0!</Data></Cell>
  <Cell ss:StyleID="unbold"><Data ss:Type="String" x:Ticked="1">007</Data></Cell>
 </Row>
 <Row>
  <Cell ss:Formula="=SUM(R[-3]C[1]:R[-1]C[1])+RC[2]"><Data ss:Type="Number">2.5</Data></Cell>
  <Cell ss:MergeDown="1" ss:HRef="https://example.com/" x:HRefScreenTip="tip"><Data ss:Type="String">link</Data><Comment ss:Author="Ann"><ss:Data>a <B>note</B></ss:Data></Comment></Cell>
  <Cell><ss:Data ss:Type="String" xmlns="http://www.w3.org/TR/REC-html40">plain <B>bold <I>both</I></B><Font html:Color="#FF0000">red</Font></ss:Data></Cell>
 </Row>
 <Row ss:Index="10" ss:Span="2" ss:Height="5" ss:Hidden="1"/>
 <Row ss:Index="13"><Cell ss:ArrayRange="RC:R[1]C" ss:Formula="={1;2}"><Data ss:Type="Number">1</Data></Cell></Row>
</Table>
<WorksheetOptions xmlns="urn:schemas-microsoft-com:office:excel">
 <FreezePanes/><FrozenNoSplit/><SplitHorizontal>1</SplitHorizontal><TopRowBottomPane>1</TopRowBottomPane>
 <DoNotDisplayGridlines/><Zoom>85</Zoom>
</WorksheetOptions>
<AutoFilter x:Range="R1C1:R4C3" xmlns="urn:schemas-microsoft-com:office:excel"/>
</Worksheet>
<Worksheet ss:Name="Hidden">
 <Table><Row><Cell><Data ss:Type="String">x</Data></Cell></Row></Table>
 <WorksheetOptions xmlns="urn:schemas-microsoft-com:office:excel"><Visible>SheetHidden</Visible><Selected/></WorksheetOptions>
</Worksheet>"##,
    )
}

/// Each style is applied once over its resolved parent, however long the
/// line of its parents.
#[test]
fn a_parent_style_is_resolved_once() {
    let mut styles = r#"<Style ss:ID="s0"><Font ss:Bold="1"/></Style>"#.to_string();
    for i in 1..200 {
        styles += &format!(
            r#"<Style ss:ID="s{i}" ss:Parent="s{}"><Font ss:Italic="1"/></Style>"#,
            i - 1
        );
    }
    // Two that name each other.
    styles += r#"<Style ss:ID="x" ss:Parent="y"><Font ss:Bold="1"/></Style><Style ss:ID="y" ss:Parent="x"><Font ss:Italic="1"/></Style>"#;
    let cell =
        |id: &str| format!(r#"<Cell ss:StyleID="{id}"><Data ss:Type="String">x</Data></Cell>"#);
    let sheet = format!(
        "<Worksheet ss:Name=\"S\"><Table><Row>{}{}</Row></Table></Worksheet>",
        cell("s199"),
        cell("x")
    );
    APPLIED.with(|a| a.set(0));
    let wb = read_str(&book(&styles, &sheet));
    assert_eq!(APPLIED.with(|a| a.get()), 202);
    let s = &wb.sheets[0];
    assert!(style(&wb, s, 0, 0).font.bold && style(&wb, s, 0, 0).font.italic);
    assert!(style(&wb, s, 0, 1).font.bold && style(&wb, s, 0, 1).font.italic);
}

/// Some writers leave the sheet out of a print area or print titles
/// (`=R1`); XLSX needs it (`'My data'!$1:$1`) and readers refuse the file
/// without.
#[test]
fn a_print_area_without_its_sheet_is_given_it() {
    let wb = read_str(&book(
        "",
        r#"<Worksheet ss:Name="My data"><Names>
<NamedRange ss:Name="Print_Titles" ss:RefersTo="=R1"/>
<NamedRange ss:Name="Print_Area" ss:RefersTo="='My data'!R1C1:R2C2"/>
<NamedRange ss:Name="mine" ss:RefersTo="=R3C3"/>
</Names><Table><Row><Cell><Data ss:Type="String">a</Data></Cell></Row></Table></Worksheet>"#,
    ));
    let names: Vec<(&str, &str)> = wb
        .names
        .iter()
        .map(|n| (n.name.as_str(), n.formula.as_str()))
        .collect();
    assert_eq!(
        names,
        [
            ("_xlnm.Print_Titles", "'My data'!$1:$1"),
            ("_xlnm.Print_Area", "'My data'!$A$1:$B$2"),
            ("mine", "$C$3"),
        ]
    );
}

#[test]
fn cells_indexes_and_types() {
    let wb = read_str(&sample());
    let s = &wb.sheets[0];
    assert_eq!(value(s, 0, 0), &Value::text("Head"));
    // After a merge across two cells, the next cell is the third.
    assert_eq!(value(s, 0, 2), &Value::Number(2.5));
    assert_eq!(value(s, 0, 4), &Value::Number(0.25));
    assert_eq!(value(s, 2, 0), &Value::Number(40087.0));
    // A time alone sits on day 0.
    assert_eq!(value(s, 2, 1), &Value::Number(0.5));
    assert_eq!(value(s, 2, 2), &Value::Bool(true));
    assert_eq!(value(s, 2, 3), &Value::Error(CellError::Div0));
    assert_eq!(value(s, 2, 4), &Value::text("'007"));
    assert_eq!(
        s.merges,
        [
            Range {
                r1: 0,
                c1: 0,
                r2: 0,
                c2: 1
            },
            Range {
                r1: 3,
                c1: 1,
                r2: 4,
                c2: 1
            }
        ]
    );
    let Value::Rich(runs) = value(s, 3, 2) else {
        panic!("{:?}", value(s, 3, 2))
    };
    let plain: Vec<(&str, bool, bool, Option<Rgb>)> = runs
        .iter()
        .map(|r| {
            (
                r.text.as_str(),
                r.font.as_ref().unwrap().bold,
                r.font.as_ref().unwrap().italic,
                r.font.as_ref().unwrap().color,
            )
        })
        .collect();
    assert_eq!(
        plain,
        [
            ("plain ", false, false, None),
            ("bold ", true, false, None),
            ("both", true, true, None),
            ("red", false, false, Some(0xFF0000))
        ]
    );
}

#[test]
fn formulas_names_links_notes() {
    let wb = read_str(&sample());
    let s = &wb.sheets[0];
    let f = |r, c| s.cells[&(r, c)].formula.as_deref().map(str::to_string);
    assert_eq!(f(3, 0).as_deref(), Some("SUM(B1:B3)+C4"));
    assert_eq!(f(2, 3).as_deref(), Some("1/0"));
    assert_eq!(f(12, 0).as_deref(), Some("{1;2}"));
    assert_eq!(
        s.arrays.get(&(12, 0)),
        Some(&Range {
            r1: 12,
            c1: 0,
            r2: 13,
            c2: 0
        })
    );
    assert_eq!(wb.names.len(), 1);
    assert_eq!(
        (
            wb.names[0].name.as_str(),
            wb.names[0].sheet,
            wb.names[0].formula.as_str()
        ),
        ("_xlnm.Print_Area", Some(0), "Data!$A$1:$C$4")
    );
    assert_eq!(s.hyperlinks[0].url.as_deref(), Some("https://example.com/"));
    assert_eq!(s.hyperlinks[0].tooltip.as_deref(), Some("tip"));
    assert_eq!(
        (s.comments[0].author.as_str(), s.comments[0].text.as_str()),
        ("Ann", "a note")
    );
    assert_eq!(
        s.autofilter,
        Some(Range {
            r1: 0,
            c1: 0,
            r2: 3,
            c2: 2
        })
    );
}

#[test]
fn styles_and_parents() {
    let wb = read_str(&sample());
    let s = &wb.sheets[0];
    assert_eq!(wb.styles.get(0).font.name, "Calibri");
    let bold = style(&wb, s, 0, 0);
    assert!(bold.font.bold);
    assert_eq!(
        bold.border.bottom,
        Edge {
            style: Some("medium"),
            color: Some(0xFF0000)
        }
    );
    assert_eq!(bold.border.left.style, Some("dashed"));
    let pct = style(&wb, s, 0, 4);
    // Its parent's bold and borders, its own fill, format and alignment.
    assert!(pct.font.bold && pct.border.bottom.style == Some("medium"));
    assert_eq!(pct.fill, Fill::solid(0xFFFF00));
    assert_eq!(pct.numfmt, "0.00%");
    assert_eq!(
        (pct.align.horizontal, pct.align.wrap, pct.align.rotation),
        (Some("center"), true, 135)
    );
    let unbold = style(&wb, s, 2, 4);
    assert!(!unbold.font.bold && unbold.font.italic && unbold.font.underline == Some("double"));
    assert_eq!(unbold.fill, Fill::solid(0xFFFF00));
    assert_eq!(style(&wb, s, 2, 0).numfmt, "yyyy\\-mm\\-dd");
    // Unstyled cells take the default style.
    assert_eq!(s.cells[&(0, 2)].style, 0);
}

#[test]
fn sizes_and_options() {
    let wb = read_str(&sample());
    let s = &wb.sheets[0];
    // 48pt is 64 pixels: 8.43 characters of a 7-pixel digit, stored with
    // the padding as 9.140625, as Excel stores its default width.
    assert_eq!(s.col_info(0).and_then(|c| c.width), Some(9.140625));
    assert_eq!(s.col_info(1).and_then(|c| c.width), None);
    assert_eq!(s.col_info(3).and_then(|c| c.width), Some(18.28125));
    assert!(s.col_info(4).unwrap().hidden);
    assert_eq!(s.default_col_width, Some(11.421875));
    assert_eq!(s.default_row_height, 15.0);
    assert_eq!(s.rows[&0].height, Some(30.0));
    assert!((9..=11).all(|r| s.rows[&r].hidden));
    assert!(!s.rows.contains_key(&12) || !s.rows[&12].hidden);
    assert_eq!(s.freeze, Some((1, 0)));
    assert!(!s.show_grid);
    assert_eq!(s.zoom, 85);
    assert_eq!(wb.sheets[1].state, SheetState::Hidden);
    assert_eq!(wb.active, 1);
}

#[test]
fn encodings() {
    let xml = book(
        "",
        r#"<Worksheet ss:Name="Лист"><Table><Row><Cell><Data ss:Type="String">Привет</Data></Cell></Row></Table></Worksheet>"#,
    );
    let declared = xml.replacen(
        "<?xml version=\"1.0\"?>",
        "<?xml version=\"1.0\" encoding=\"windows-1251\"?>",
        1,
    );
    let (cp, _, _) = encoding_rs::WINDOWS_1251.encode(&declared);
    let wb = read(&cp, &mut Budget::new(Limits::default())).unwrap();
    assert_eq!(wb.sheets[0].name, "Лист");
    assert_eq!(value(&wb.sheets[0], 0, 0), &Value::text("Привет"));
}

#[test]
fn refusals_and_limits() {
    let b = || Budget::new(Limits::default());
    assert!(matches!(
        read(b"<html/>", &mut b()),
        Err(Error::NotFormat(_))
    ));
    assert!(matches!(
        read(book("", "").as_bytes(), &mut b()),
        Err(Error::Unsupported(_))
    ));
    let few = Limits::default().with_max_cells(5);
    assert_eq!(
        read(sample().as_bytes(), &mut Budget::new(few)).unwrap_err(),
        Error::TooLarge("cells")
    );
}

#[test]
fn hostile_documents() {
    let xml = sample();
    for cut in (0..xml.len()).step_by(61) {
        let _ = read(&xml.as_bytes()[..cut], &mut Budget::new(Limits::default()));
    }
    for table in [
        r#"<Row ss:Index="1048576"><Cell ss:Index="16384" ss:MergeAcross="99" ss:MergeDown="4000000000"><Data ss:Type="Number">1</Data></Cell><Cell><Data ss:Type="Number">2</Data></Cell></Row><Row><Cell/></Row>"#,
        r#"<Row ss:Span="4294967295" ss:Height="1e308"/><Column ss:Span="4294967295" ss:Width="-1"/>"#,
        r#"<Row><Cell ss:Formula="=R[-99999999999]C+&quot;" ss:ArrayRange="R0C0"><Data ss:Type="DateTime">-0001-99-99</Data></Cell></Row>"#,
    ] {
        let doc = book(
            r#"<Style ss:ID="a" ss:Parent="b"/><Style ss:ID="b" ss:Parent="a"><Font ss:Size="-1"/></Style>"#,
            &format!(r#"<Worksheet ss:Name="S"><Table ss:StyleID="a">{table}</Table></Worksheet>"#),
        );
        let _ = read(doc.as_bytes(), &mut Budget::new(Limits::default()));
    }
}

/// 16,000 columns in three styles and two rows of 16,100 cells with none of
/// their own: a cell takes the style of its column by a search of the column
/// definitions, not by walking them from the first for each cell. The count of
/// what the search looked at stays a few for each cell, where a walk would look
/// at each definition before the column's.
#[test]
fn a_cell_finds_the_style_of_its_column_without_a_walk() {
    use crate::formats::office::common::covering::PROBES;
    const STYLED: u32 = 16_000;
    const CELLS: u32 = 16_100;
    let styles = r##"<Style ss:ID="Default" ss:Name="Normal"/><Style ss:ID="c0"><Font ss:Bold="1"/></Style><Style ss:ID="c1"><Font ss:Italic="1"/></Style><Style ss:ID="c2"><Interior ss:Color="#FFFF00" ss:Pattern="Solid"/></Style>"##;
    let columns: String = (0..STYLED)
        .map(|c| format!(r#"<Column ss:StyleID="c{}"/>"#, c % 3))
        .collect();
    let row = format!(
        "<Row>{}</Row>",
        r#"<Cell><Data ss:Type="Number">1</Data></Cell>"#.repeat(CELLS as usize)
    );
    let doc = book(
        styles,
        &format!(r#"<Worksheet ss:Name="S"><Table>{columns}{row}{row}</Table></Worksheet>"#),
    );
    PROBES.with(|c| c.set(0));
    let wb = read_str(&doc);
    let probes = PROBES.with(|c| c.get());
    let s = &wb.sheets[0];
    let style_of = |r: u32, c: u32| s.cells[&(r, c)].style;
    let (a, b, c) = (style_of(0, 0), style_of(0, 1), style_of(0, 2));
    assert!(a != b && b != c && a != c);
    for r in 0..2 {
        for col in 0..CELLS {
            let want = if col < STYLED {
                [a, b, c][(col % 3) as usize]
            } else {
                0
            };
            assert_eq!(style_of(r, col), want, "cell {r},{col}");
        }
    }
    let cells = u64::from(2 * CELLS);
    assert!(probes >= cells, "the count reaches the searches: {probes}");
    assert!(
        probes <= 32 * cells,
        "{probes} entries looked at for {cells} cells"
    );
}
