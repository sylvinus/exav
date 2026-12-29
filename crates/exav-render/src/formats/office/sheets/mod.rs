//! Spreadsheets to XLSX: XLS (BIFF2 to BIFF8), ODS, FODS, OTS, Apple
//! Numbers, and the text formats Excel opens from a .xls file (XML
//! Spreadsheet, HTML tables, SYLK), converted for an XLSX renderer to draw, or
//! read as text ([`text()`]). CSV and TSV ([`convert_csv`], feature
//! `office-csv`) are read into the same model and written by the same XLSX
//! writer; with that feature alone, none of the workbook readers is compiled.
// Without `office-sheets` the readers are compiled for the presentations'
// charts only (`office-slides`), and most of them is unused.
#![cfg_attr(not(feature = "office-sheets"), allow(dead_code, unused_imports))]

mod charts;
mod cost;
#[cfg(any(feature = "office-sheets", feature = "office-slides"))]
pub(crate) mod css;
#[cfg(feature = "office-csv")]
mod csv;
mod fonts;
mod geom;
#[cfg(any(feature = "office-sheets", feature = "office-slides"))]
pub(crate) mod html;
mod model;
#[cfg(any(feature = "office-sheets", feature = "office-slides"))]
mod numbers;
mod numtext;
#[cfg(any(feature = "office-sheets", feature = "office-slides"))]
mod ods;
#[cfg(any(feature = "office-sheets", feature = "office-slides"))]
mod r1c1;
#[cfg(any(feature = "office-sheets", feature = "office-slides"))]
mod sylk;
#[cfg(any(feature = "office-sheets", feature = "office-slides"))]
mod text;
#[cfg(any(feature = "office-sheets", feature = "office-slides"))]
mod xls;
mod xlsx;
#[cfg(any(feature = "office-sheets", feature = "office-slides"))]
mod xmlss;

// The error and the limits are shared with `docs` and `slides`.
use super::common::{error, limits};
pub use super::detect::{Detected, HEAD};
pub use error::Error;
pub use limits::Limits;

/// The formats this module converts.
#[cfg(any(feature = "office-sheets", feature = "office-slides"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Format {
    /// Excel 2.x to 2003 workbooks and templates (.xls, .xlt, .xlw).
    Xls,
    /// OpenDocument spreadsheets and templates (.ods, .ots).
    Ods,
    /// Flat OpenDocument spreadsheets (.fods).
    Fods,
    /// Apple Numbers documents saved as one file (.numbers), Numbers '08
    /// and later.
    Numbers,
    /// Excel 2002 and 2003 XML Spreadsheet (SpreadsheetML, .xml).
    SpreadsheetMl,
    /// HTML tables, Excel's "Web Page" among them (.htm, .html).
    Html,
    /// Symbolic Link (.slk).
    Sylk,
}

#[cfg(any(feature = "office-sheets", feature = "office-slides"))]
impl Format {
    /// The format of a file extension (without its dot, any case).
    pub fn from_extension(ext: &str) -> Option<Format> {
        Some(match ext.to_ascii_lowercase().as_str() {
            "xls" | "xlt" | "xlw" => Format::Xls,
            "ods" | "ots" => Format::Ods,
            "fods" => Format::Fods,
            "numbers" => Format::Numbers,
            "xml" => Format::SpreadsheetMl,
            "html" | "htm" => Format::Html,
            "slk" | "sylk" => Format::Sylk,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Format::Xls => "xls",
            Format::Ods => "ods",
            Format::Fods => "fods",
            Format::Numbers => "numbers",
            Format::SpreadsheetMl => "xml",
            Format::Html => "html",
            Format::Sylk => "slk",
        }
    }
}

/// What a file is to this converter, by its start (`head`, [`HEAD`] bytes of
/// it at most are looked at) and by what its container says it may be:
/// `kinds` are the formats of `officeKinds` of the viewer's sniff module
/// (`exav_viewer::sniff`), none for a compound file that could not be looked
/// into. A compound file or a ZIP is told by them alone; anything else by its
/// bytes: a BIFF2 to BIFF4 worksheet's first record, flat OpenDocument, SYLK,
/// SpreadsheetML 2003 and HTML tables. Not what Excel can open from a `.xls`
/// name (CSV, DIF, dBase and the like): another converter's.
#[cfg(any(feature = "office-sheets", feature = "office-slides"))]
pub fn detect(head: &[u8], kinds: Option<&[&str]>) -> Option<Detected<Format>> {
    use super::detect::{Container, ascii_head, container, flat_odf, has_html_tag, is_biff};
    let order = ["xls", "xlsx", "numbers", "ods"];
    match container(head, kinds, &order) {
        Container::Unread => return Some(Detected::Convert(Format::Xls)),
        Container::Kind(i) => {
            return i.map(|i| match i {
                0 => Detected::Convert(Format::Xls),
                1 => Detected::Package,
                2 => Detected::Convert(Format::Numbers),
                _ => Detected::Convert(Format::Ods),
            });
        }
        Container::Neither => {}
    }
    if is_biff(head) {
        return Some(Detected::Convert(Format::Xls));
    }
    if flat_odf(head, &["opendocument.spreadsheet"]) {
        return Some(Detected::Convert(Format::Fods));
    }
    // The text formats Excel opens whatever their name says.
    let text = ascii_head(head, 4096);
    if text.starts_with("id;") {
        return Some(Detected::Convert(Format::Sylk));
    }
    if text.contains("urn:schemas-microsoft-com:office:spreadsheet")
        && text.contains("workbook")
        && !text.contains("<html")
    {
        return Some(Detected::Convert(Format::SpreadsheetMl));
    }
    has_html_tag(&text).then_some(Detected::Convert(Format::Html))
}

/// A converted document.
#[derive(Debug)]
pub struct Converted {
    /// The XLSX package.
    pub xlsx: Vec<u8>,
    /// What was left out or could not be read, for diagnostics.
    pub warnings: Vec<String>,
}

/// Converts `input`, a document of `format`, to XLSX.
#[cfg(any(feature = "office-sheets", feature = "office-slides"))]
pub fn convert(input: &[u8], format: Format, limits: &Limits) -> Result<Converted, Error> {
    convert_with_passwords(input, format, limits, &[])
}

/// As [`convert`]; an encrypted XLS opens with one of `passwords` too, besides
/// the default password.
#[cfg(any(feature = "office-sheets", feature = "office-slides"))]
pub fn convert_with_passwords(
    input: &[u8],
    format: Format,
    limits: &Limits,
    passwords: &[String],
) -> Result<Converted, Error> {
    let (wb, budget) = read(input, format, limits, passwords)?;
    finish(wb, &budget)
}

/// The text of `input`, a workbook of `format`, cut at `cap` bytes: each
/// sheet's name and cells, its comments and its drawings' text, taken from
/// what the reader parsed, within the same [`Limits`] and with the same
/// refusals as [`convert`]. No XLSX is written.
#[cfg(any(feature = "office-sheets", feature = "office-slides"))]
pub fn text(
    input: &[u8],
    format: Format,
    limits: &Limits,
    cap: usize,
) -> Result<crate::formats::office::text::Text, Error> {
    let (wb, budget) = read(input, format, limits, &[])?;
    let out = crate::formats::office::text::Out::new(cap)
        .with_max_links(limits.max_links)
        .with_left_out(budget.left_out());
    Ok(text::of(&wb, out))
}

/// Reads `input` into the model, within `limits`, and gives what it used of
/// them.
#[cfg(any(feature = "office-sheets", feature = "office-slides"))]
fn read(
    input: &[u8],
    format: Format,
    limits: &Limits,
    passwords: &[String],
) -> Result<(model::Workbook, limits::Budget), Error> {
    if input.len() as u64 > limits.max_input {
        return Err(Error::TooLarge("input"));
    }
    let mut budget = limits::Budget::new(*limits).with_passwords(passwords);
    let wb = match format {
        Format::Xls => xls::read(input, &mut budget),
        Format::Ods => ods::read_ods(input, &mut budget),
        Format::Fods => ods::read_fods(input, &mut budget),
        Format::Numbers => numbers::read(input, &mut budget),
        Format::SpreadsheetMl => xmlss::read(input, &mut budget),
        Format::Html => html::read(input, &mut budget),
        Format::Sylk => sylk::read(input, &mut budget),
    }?;
    Ok((wb, budget))
}

/// Converts an Apple Numbers document saved as a package directory, given
/// as its files: paths relative to the package and contents.
#[cfg(any(feature = "office-sheets", feature = "office-slides"))]
pub fn convert_numbers_package(
    files: &[(&str, &[u8])],
    limits: &Limits,
) -> Result<Converted, Error> {
    let total: u64 = files.iter().map(|f| f.1.len() as u64).sum();
    if total > limits.max_input {
        return Err(Error::TooLarge("input"));
    }
    let mut budget = limits::Budget::new(*limits);
    let wb = numbers::read_package(files, &mut budget)?;
    finish(wb, &budget)
}

/// An ODF chart object's content (an office:chart holding its own data
/// table, as presentations and drawings embed them) as a DrawingML chart
/// part, its values written as literals. `None` when it is not a chart.
#[cfg(any(feature = "office-sheets", feature = "office-slides"))]
pub fn odf_chart_part(content: &[u8]) -> Option<String> {
    let anchor = model::Anchor {
        from: (0, 0, 0, 0),
        to: (0, 0, 0, 0),
    };
    let mut chart = ods::chart::read(content, anchor, &[], &mut |_| true).ok()??;
    for s in &mut chart.series {
        s.name_ref = None;
        s.cat_ref = None;
        s.val_ref = None;
        s.size_ref = None;
    }
    Some(xlsx::chart::chart_xml(&chart))
}

/// Converts `input`, a CSV or TSV, to an XLSX of one sheet, "Sheet1", whose
/// cells are all text. The encoding is read as exav-unpack reads a text file
/// (a UTF-16 byte-order mark, else UTF-8 when valid, else windows-1252) and
/// the separator is the comma, semicolon or tab that cuts the first rows into
/// the same number of fields. `limits.max_cells` counts every field, empty
/// ones included.
#[cfg(feature = "office-csv")]
pub fn convert_csv(input: &[u8], limits: &Limits) -> Result<Converted, Error> {
    if input.len() as u64 > limits.max_input {
        return Err(Error::TooLarge("input"));
    }
    let mut budget = limits::Budget::new(*limits);
    let wb = csv::read(input, &mut budget)?;
    finish(wb, &budget)
}

/// Writes the workbook, in what the model left of the memory limit: the
/// limit is for the model and the output together.
fn finish(mut wb: model::Workbook, budget: &limits::Budget) -> Result<Converted, Error> {
    if let Some(what) = budget.left_out() {
        wb.warnings.insert(0, limits::not_read(what));
    }
    let mut left = budget.limits.max_memory.saturating_sub(budget.used());
    // The caches charts keep of the cells they draw are copies, one per series.
    let fits = charts::fill(&mut wb, &mut |bytes| {
        if bytes > left {
            return false;
        }
        left -= bytes;
        true
    });
    if !fits {
        return Err(Error::TooLarge("memory"));
    }
    // An XLSX has a sheet at least: an empty workbook is one empty sheet.
    if wb.sheets.is_empty() {
        wb.sheets.push(model::Sheet::new("Sheet1".into()));
    }
    let xlsx = xlsx::write(&wb, left)?;
    Ok(Converted {
        xlsx,
        warnings: wb.warnings,
    })
}

#[cfg(all(test, any(feature = "office-sheets", feature = "office-slides")))]
mod detect_tests {
    use super::*;

    fn is(head: &[u8], format: Format) -> bool {
        detect(head, Some(&[])) == Some(Detected::Convert(format))
    }

    #[test]
    fn a_container_tells_a_compound_file_and_a_zip() {
        let cfb = [0xd0, 0xcf, 0x11, 0xe0, 0, 0];
        let xls = Some(Detected::Convert(Format::Xls));
        assert_eq!(detect(&cfb, Some(&["doc", "xls"])), xls);
        assert_eq!(detect(&cfb, Some(&["doc"])), None);
        assert_eq!(detect(&cfb, None), xls);
        let zip = |kinds: &[&str]| detect(b"PK\x03\x04", Some(kinds));
        assert_eq!(zip(&["xlsx"]), Some(Detected::Package));
        assert_eq!(
            zip(&["numbers", "pages"]),
            Some(Detected::Convert(Format::Numbers))
        );
        assert_eq!(zip(&["ods"]), Some(Detected::Convert(Format::Ods)));
        assert_eq!(zip(&["docx"]), None);
    }

    #[test]
    fn a_bare_worksheet_is_a_biff_record() {
        assert!(is(
            &[0x09, 0x00, 0x04, 0x00, 0x02, 0x00, 0x10, 0x00],
            Format::Xls
        ));
        assert!(is(
            &[0x09, 0x04, 0x06, 0x00, 0x00, 0x00, 0x10, 0x00],
            Format::Xls
        ));
        assert!(!is(&[0x09, 0x08, 0x06, 0x00], Format::Xls));
        assert!(!is(&[0x09, 0x04, 0x26, 0x00], Format::Xls));
    }

    #[test]
    fn the_text_formats_excel_opens_are_told_by_their_start() {
        let fods = br#"<?xml version="1.0"?><office:document office:mimetype="application/vnd.oasis.opendocument.spreadsheet">"#;
        assert!(is(fods, Format::Fods));
        assert!(is(b"\n<HTML><table>", Format::Html));
        assert!(is(b"<table border=1><tr>", Format::Html));
        let ssml = br#"<?xml version="1.0"?><?mso-application progid="Excel.Sheet"?><Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet">"#;
        assert!(is(ssml, Format::SpreadsheetMl));
        // UTF-16 with its byte order mark.
        let utf16: Vec<u8> = [
            &[0xFF, 0xFE][..],
            &ssml.iter().flat_map(|&b| [b, 0]).collect::<Vec<u8>>(),
        ]
        .concat();
        assert!(is(&utf16, Format::SpreadsheetMl));
        assert!(is(b"ID;PWXL;N;E\r\nC;Y1;X1;K1\r\nE\r\n", Format::Sylk));
        // A page with a workbook in it is a page.
        assert!(is(
            br#"<html><Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet">"#,
            Format::Html
        ));
        for no in [
            &b"ID,Name\n1,Ann"[..],
            b"a,b,c\n1,2,3",
            br#"<?xml version="1.0"?><svg/>"#,
            b"",
        ] {
            assert_eq!(detect(no, Some(&[])), None);
        }
    }
}
