#![no_main]
//! exav-render's CSV and TSV reader on hostile bytes: the encoding (a UTF-16
//! byte-order mark, else UTF-8, else windows-1252), the separator found from
//! the first rows, quoted fields, the line ends, the limits on the table's
//! size, then the XLSX writer. Every panic is a finding, and so is an output
//! that is not an XLSX of one sheet, "Sheet1", whose cells are all text (a
//! field that reads as a formula or a number is still text).
use exav_render::sheets::convert_csv;
use libfuzzer_sys::fuzz_target;

#[path = "sheets_check.rs"]
mod sheets_check;
#[path = "zip_parts.rs"]
mod zip_parts;

/// One sheet, named "Sheet1"; every cell a shared string, with no formula; and
/// the strings' count the cells'.
fn all_text(xlsx: &[u8]) {
    let parts = zip_parts::parts(xlsx);
    let text = |name: &str| {
        let (_, data) = parts
            .iter()
            .find(|(n, _)| n == name)
            .unwrap_or_else(|| panic!("{name}"));
        String::from_utf8(data.clone()).unwrap_or_else(|_| panic!("{name}: UTF-8"))
    };
    let book = text("xl/workbook.xml");
    assert_eq!(book.matches("<sheet ").count(), 1, "sheets");
    assert!(book.contains("<sheet name=\"Sheet1\" "), "the sheet's name");
    let sheet = text("xl/worksheets/sheet1.xml");
    assert!(
        !sheet.contains("<f>") && !sheet.contains("<f "),
        "a formula"
    );
    let cells = sheet.matches("<c ").count();
    assert_eq!(
        sheet.matches("<c r=\"").count(),
        cells,
        "a cell without its reference"
    );
    assert_eq!(
        sheet.matches("\" t=\"s\"><v>").count(),
        cells,
        "a cell that is not a shared string"
    );
    // A sheet with no cell has no strings part.
    if cells > 0 {
        let strings = text("xl/sharedStrings.xml");
        assert!(
            strings.contains(&format!(" count=\"{cells}\" ")),
            "the count of strings"
        );
    } else {
        assert!(
            !parts.iter().any(|(n, _)| n == "xl/sharedStrings.xml"),
            "strings of no cell"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let limits = sheets_check::limits();
    if let Ok(c) = sheets_check::held(&limits, || convert_csv(data, &limits)) {
        sheets_check::xlsx(&c.xlsx, &limits);
        all_text(&c.xlsx);
    }
});
