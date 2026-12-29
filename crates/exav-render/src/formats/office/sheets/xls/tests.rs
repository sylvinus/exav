//! Whole workbooks: the fixture as Excel 97 saved it, encrypted here with
//! the default password; and BIFF2 to BIFF5 files built record by record.

use crate::formats::office::common::key::COMPARED;
use crate::formats::office::sheets::error::Error;
use crate::formats::office::sheets::limits::{Budget, Limits};
use crate::formats::office::sheets::model::*;
use exav_unpack::cfb::Compound;
use exav_unpack::offcrypto::encrypt;

const SAMPLE: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/office/sheets/sample.xls"
));

fn read(bytes: &[u8]) -> Result<Workbook, Error> {
    super::read(bytes, &mut Budget::new(Limits::default()))
}

fn rec(id: u16, body: &[u8]) -> Vec<u8> {
    let mut r = id.to_le_bytes().to_vec();
    r.extend((body.len() as u16).to_le_bytes());
    r.extend(body);
    r
}

fn text(v: &Value) -> String {
    v.display()
}

/// The fixture's Workbook stream.
fn workbook_stream() -> Vec<u8> {
    Compound::open(SAMPLE)
        .unwrap()
        .stream(&["Workbook"])
        .unwrap()
}

/// `stream` with a FILEPASS for `method` after its BOF, the sheet positions
/// moved accordingly, then encrypted.
fn encrypted(method: &str) -> Vec<u8> {
    let s = workbook_stream();
    let bof_len = 4 + u16::from_le_bytes([s[2], s[3]]) as usize;
    let fp = rec(0x002F, &encrypt::filepass(method, true));
    let mut out = s[..bof_len].to_vec();
    out.extend(&fp);
    out.extend(&s[bof_len..]);
    // BOUNDSHEET: the substream's position, now further.
    let mut p = 0;
    while p + 4 <= out.len() {
        let id = u16::from_le_bytes([out[p], out[p + 1]]);
        let len = u16::from_le_bytes([out[p + 2], out[p + 3]]) as usize;
        if id == 0x0085 {
            let pos = u32::from_le_bytes(out[p + 4..p + 8].try_into().unwrap()) + fp.len() as u32;
            out[p + 4..p + 8].copy_from_slice(&pos.to_le_bytes());
        }
        p += 4 + len;
    }
    encrypt::encrypt_stream(method, &mut out, bof_len);
    out
}

/// What the fixture holds, read from any of its forms.
fn sample_content(wb: &Workbook) {
    let names: Vec<&str> = wb.sheets.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["Budget", "Notes"]);
    let s = &wb.sheets[0];
    assert_eq!(text(&s.cells[&(1, 0)].value), "Rent");
    assert_eq!(s.cells[&(2, 1)].value, Value::Number(345.5));
    assert_eq!(s.cells[&(4, 1)].formula.as_deref(), Some("SUM(B2:B4)"));
    assert_eq!(
        s.merges,
        [Range {
            r1: 5,
            c1: 0,
            r2: 5,
            c2: 2
        }]
    );
    let head = wb.styles.get(s.cells[&(0, 0)].style);
    assert!(head.font.bold);
    assert_eq!(head.fill.fg, Some(0x4472C4));
    assert_eq!(
        wb.styles.get(s.cells[&(1, 2)].style).numfmt,
        "yyyy\\-mm\\-dd"
    );
}

#[test]
fn the_fixture() {
    sample_content(&read(SAMPLE).unwrap());
    // The bare Workbook stream reads the same.
    sample_content(&read(&workbook_stream()).unwrap());
}

#[test]
fn encrypted_with_the_default_password() {
    for method in ["xor", "rc4", "cryptoapi40", "cryptoapi128"] {
        let data = encrypted(method);
        // Encrypted: the plain text is gone.
        assert!(!data.windows(4).any(|w| w == b"Rent"), "{method}");
        sample_content(&read(&data).unwrap_or_else(|e| panic!("{method}: {e}")));
    }
}

#[test]
fn another_password_is_refused() {
    let mut data = encrypted("rc4");
    // The verifier's hash, damaged: the password does not match.
    let fp = 4 + u16::from_le_bytes([data[2], data[3]]) as usize;
    data[fp + 4 + 6 + 16 + 3] ^= 0x55;
    assert_eq!(read(&data).unwrap_err(), Error::Encrypted);
}

/// The cells stay encrypted with the default password: only the opening is
/// looked at.
#[test]
fn a_password_given_is_tried() {
    use exav_unpack::offcrypto::xor_verifier;
    let mut data = encrypted("xor");
    let fp = 4 + u16::from_le_bytes([data[2], data[3]]) as usize;
    data[fp + 8..fp + 10].copy_from_slice(&xor_verifier(b"secret").to_le_bytes());
    let with = |password: &str| {
        let budget = Budget::new(Limits::default());
        super::read(&data, &mut budget.with_passwords(&[password.to_string()])).err()
    };
    assert_eq!(with("wrong"), Some(Error::Encrypted));
    assert_ne!(with("secret"), Some(Error::Encrypted));
}

/// A BIFF5 workbook: globals with two BOUNDSHEETs (8-bit names), then the
/// sheets' substreams.
fn biff5() -> Vec<u8> {
    let bof = |dt: u16| rec(0x0809, &[0x00, 0x05, dt as u8, (dt >> 8) as u8, 0, 0, 0, 0]);
    let eof = rec(0x000A, &[]);
    let sheet_a = {
        let mut s = bof(0x10);
        // LABEL A1 "Hello" (byte string), NUMBER B1 2.5, RK A2 10, FORMULA B2 = A2*B1.
        let mut label = vec![0, 0, 0, 0, 0x0F, 0, 5, 0];
        label.extend(b"Hello");
        s.extend(rec(0x0204, &label));
        let mut num = vec![0, 0, 1, 0, 0x0F, 0];
        num.extend(2.5f64.to_le_bytes());
        s.extend(rec(0x0203, &num));
        // RK 10: an integer, shifted left 2, flag 2.
        let mut rk = vec![1, 0, 0, 0, 0x0F, 0];
        rk.extend(((10u32 << 2) | 2).to_le_bytes());
        s.extend(rec(0x027E, &rk));
        // ptgRef A2 (BIFF5: row word with relative flags, column byte),
        // ptgRef B1, ptgMul.
        let rgce = [0x24, 0x01, 0xC0, 0x00, 0x24, 0x00, 0xC0, 0x01, 0x05];
        let mut f = vec![1, 0, 1, 0, 0x0F, 0];
        f.extend(25.0f64.to_le_bytes());
        f.extend([0, 0, 0, 0, 0, 0]);
        f.extend((rgce.len() as u16).to_le_bytes());
        f.extend(rgce);
        s.extend(rec(0x0006, &f));
        s.extend(&eof);
        s
    };
    let sheet_b = {
        let mut s = bof(0x10);
        let mut label = vec![0, 0, 0, 0, 0x0F, 0, 3, 0];
        label.extend(b"\xe9t\xe9");
        s.extend(rec(0x0204, &label));
        s.extend(&eof);
        s
    };
    let boundsheet = |pos: u32, name: &[u8]| {
        let mut b = pos.to_le_bytes().to_vec();
        b.extend([0, 0, name.len() as u8]);
        b.extend(name);
        rec(0x0085, &b)
    };
    // Code page 1252, then the BOUNDSHEETs at their final positions.
    let head_len = bof(5).len()
        + rec(0x0042, &[0, 0]).len()
        + boundsheet(0, b"First").len()
        + boundsheet(0, b"Second").len()
        + eof.len();
    let mut g = bof(5);
    g.extend(rec(0x0042, &1252u16.to_le_bytes()));
    g.extend(boundsheet(head_len as u32, b"First"));
    g.extend(boundsheet((head_len + sheet_a.len()) as u32, b"Second"));
    g.extend(&eof);
    assert_eq!(g.len(), head_len);
    g.extend(sheet_a);
    g.extend(sheet_b);
    g
}

#[test]
fn biff5_workbook() {
    let wb = read(&biff5()).unwrap();
    assert_eq!(
        wb.sheets
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>(),
        ["First", "Second"]
    );
    let s = &wb.sheets[0];
    assert_eq!(s.cells[&(0, 0)].value, Value::text("Hello"));
    assert_eq!(s.cells[&(0, 1)].value, Value::Number(2.5));
    assert_eq!(s.cells[&(1, 0)].value, Value::Number(10.0));
    assert_eq!(s.cells[&(1, 1)].formula.as_deref(), Some("A2*B1"));
    assert_eq!(s.cells[&(1, 1)].value, Value::Number(25.0));
    // Windows-1252 text.
    assert_eq!(wb.sheets[1].cells[&(0, 0)].value, Value::text("été"));
}

#[test]
fn biff2_to_biff4_worksheets() {
    // BIFF2: LABEL with 3 attribute bytes and an 8-bit length, INTEGER,
    // NUMBER; BIFF3 and BIFF4: LABEL and NUMBER with an XF index.
    let mut b2 = rec(0x0009, &[2, 0, 0x10, 0]);
    let mut label = vec![0, 0, 0, 0, 0, 0, 0, 2];
    label.extend(b"Hi");
    b2.extend(rec(0x0004, &label));
    b2.extend(rec(0x0002, &[1, 0, 0, 0, 0, 0, 0, 42, 0]));
    let mut num = vec![2, 0, 0, 0, 0, 0, 0];
    num.extend(0.5f64.to_le_bytes());
    b2.extend(rec(0x0003, &num));
    b2.extend(rec(0x000A, &[]));
    let wb = read(&b2).unwrap();
    let s = &wb.sheets[0];
    assert_eq!(s.cells[&(0, 0)].value, Value::text("Hi"));
    assert_eq!(s.cells[&(1, 0)].value, Value::Number(42.0));
    assert_eq!(s.cells[&(2, 0)].value, Value::Number(0.5));
    for bof in [0x0209u16, 0x0409] {
        let mut b = rec(bof, &[0, 3, 0x10, 0, 0, 0]);
        let mut label = vec![0, 0, 1, 0, 0, 0, 3, 0];
        label.extend(b"abc");
        b.extend(rec(0x0204, &label));
        let mut num = vec![1, 0, 1, 0, 0, 0];
        num.extend(7.25f64.to_le_bytes());
        b.extend(rec(0x0203, &num));
        b.extend(rec(0x000A, &[]));
        let wb = read(&b).unwrap();
        assert_eq!(
            wb.sheets[0].cells[&(0, 1)].value,
            Value::text("abc"),
            "{bof:x}"
        );
        assert_eq!(
            wb.sheets[0].cells[&(1, 1)].value,
            Value::Number(7.25),
            "{bof:x}"
        );
    }
}

#[test]
fn damaged_compound_files_are_read_leniently() {
    // The fixture cut short of its last sector, and with garbage where the
    // header's mini stream cutoff is: still read.
    let mut d = SAMPLE.to_vec();
    d[56..60].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    sample_content(&read(&d).unwrap());
    let short = &SAMPLE[..SAMPLE.len() - 100];
    let _ = read(short);
    // Bytes flipped one at a time across the file: never a panic.
    for i in (0..SAMPLE.len()).step_by(13) {
        let mut d = SAMPLE.to_vec();
        d[i] ^= 0xFF;
        let _ = read(&d);
    }
}

/// A shared string whose header ends with its record: the CONTINUE that holds
/// the characters starts with the width flag, which may differ from the
/// header's. Strings after it were read as 8-bit when they were 16-bit.
#[test]
fn a_string_whose_header_ends_its_record_takes_the_width_of_the_next() {
    use super::SplitReader;
    // 3 characters, flags 0 (8-bit) in the first record; the second says 16-bit.
    let mut d = vec![3, 0, 0];
    d.extend([1, b'x', 0, b'y', 0, b'z', 0]);
    let mut r = SplitReader {
        d: &d,
        breaks: &[3],
        p: 0,
    };
    assert_eq!(r.rich().0, "xyz");
    // The same string with the flag byte first in the record when 8-bit stays so.
    let mut d = vec![3, 0, 0];
    d.extend([0, b'a', b'b', b'c']);
    let mut r = SplitReader {
        d: &d,
        breaks: &[3],
        p: 0,
    };
    assert_eq!(r.rich().0, "abc");
}

/// The boundaries of a shared string table are searched, not walked from the
/// first for every string.
#[test]
fn strings_find_their_record_without_a_scan() {
    use super::{PROBES, SplitReader};
    const N: usize = 20_000;
    // Strings of one character, each in a record of its own.
    let d = [1, 0, 0, b'a'].repeat(N);
    let breaks: Vec<usize> = (1..N).map(|i| 4 * i).collect();
    let mut r = SplitReader {
        d: &d,
        breaks: &breaks,
        p: 0,
    };
    PROBES.with(|n| n.set(0));
    for _ in 0..N {
        assert_eq!(r.rich().0, "a");
    }
    let probes = PROBES.with(|n| n.get());
    assert!((N..=N * 17).contains(&probes), "{probes}");
}

/// A chart sheet's workbook: a bar chart whose Bar record is `bar`, of
/// `series` series with a cached value at the point `at` of each.
fn chart_book(bar: &[u8], series: u16, at: u16) -> Vec<u8> {
    let (begin, end) = (rec(0x1033, &[]), rec(0x1034, &[]));
    let mut body = [rec(0x1002, &[0; 16]), begin.clone()].concat();
    for _ in 0..series {
        body.extend(rec(0x1003, &[1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        body.extend([begin.clone(), end.clone()].concat());
    }
    body.extend([rec(0x1014, &[0; 20]), begin, rec(0x1017, bar), end.clone()].concat());
    // SIINDEX: values follow.
    body.extend(rec(0x1065, &[1, 0]));
    for s in 0..series {
        let mut n = [at.to_le_bytes(), s.to_le_bytes(), [0; 2]].concat();
        n.extend(7f64.to_le_bytes());
        body.extend(rec(0x0203, &n));
    }
    body.extend(end);
    let mut b = biff8(&body);
    // The sheet is a chart sheet: in its BOUNDSHEET and its BOF.
    let sheet = 20 + 4;
    b[sheet + 5] = 2;
    b
}

#[test]
fn stacked_bars_are_drawn_one_on_the_other() {
    // As Excel stores them: -100, a gap of 50, stacked.
    let mut bar = (-100i16).to_le_bytes().to_vec();
    bar.extend([50, 0, 2, 0]);
    let wb = read(&chart_book(&bar, 1, 0)).unwrap();
    let c = &wb.sheets[0].charts[0];
    assert_eq!(
        (c.grouping, c.overlap, c.gap_width),
        ("stacked", Some(100), Some(50))
    );
    assert_eq!(c.series[0].vals, vec![Some(7.0)]);
}

#[test]
fn the_points_of_a_chart_are_counted_in_the_memory() {
    // One value in each of 40 series, at the last point a series can have.
    let d = chart_book(&[0; 6], 40, 65_535);
    assert!(d.len() < 5_000);
    let read = |memory: u64| {
        let limits = Limits::default().with_max_memory(memory);
        super::read(&d, &mut Budget::new(limits))
    };
    assert_eq!(read(1 << 30).unwrap().sheets[0].charts[0].series.len(), 40);
    assert!(matches!(read(20 << 20), Err(Error::TooLarge(_))));
}

/// A BIFF8 workbook of one sheet holding `body`.
fn biff8(body: &[u8]) -> Vec<u8> {
    let bof = |dt: u16| {
        let mut b = vec![0x00, 0x06];
        b.extend(dt.to_le_bytes());
        b.extend([0; 12]);
        rec(0x0809, &b)
    };
    let eof = rec(0x000A, &[]);
    let boundsheet = |pos: u32| {
        let mut b = pos.to_le_bytes().to_vec();
        b.extend([0, 0, 1, 0, b'S']);
        rec(0x0085, &b)
    };
    let head_len = bof(5).len() + boundsheet(0).len() + eof.len();
    let mut g = bof(5);
    g.extend(boundsheet(head_len as u32));
    g.extend(&eof);
    g.extend(bof(0x10));
    g.extend(body);
    g.extend(&eof);
    g
}

#[test]
fn notes_find_their_objects_in_one_pass() {
    // Many objects, and many notes naming an object none of them is.
    let mut body = vec![];
    for _ in 0..1 << 16 {
        let mut o = vec![0x15, 0, 0x12, 0, 0x19, 0, 0, 0];
        o.extend([0; 14]);
        body.extend(rec(0x005D, &o));
    }
    for i in 0..1u32 << 16 {
        let mut n = (i as u16).to_le_bytes().to_vec();
        n.extend([1, 0, 0, 0, 1, 0, 1, 0, 0, b'a']);
        body.extend(rec(0x001C, &n));
    }
    COMPARED.with(|c| c.set(0));
    let wb = read(&biff8(&body)).unwrap();
    assert_eq!(wb.sheets[0].comments.len(), 1 << 16);
    // The objects are found by a hash map: one comparison for each object that
    // repeats an id (they all do), and now and then one for a note that meets
    // another id's tag; never one for each object made before it.
    let (objects, notes) = (1u64 << 16, 1u64 << 16);
    let compared = COMPARED.with(|c| c.get());
    assert!(
        compared >= objects - 1,
        "the count reaches the objects: {compared}"
    );
    assert!(
        compared <= objects + notes,
        "{compared} comparisons for {objects} objects and {notes} notes"
    );
}

#[test]
fn comments_find_their_authors_in_one_pass() {
    let mut wb = Workbook::new(Style::default());
    let mut s = Sheet::new("S".into());
    // Half as many authors as comments: the second half repeat the first.
    for i in 0..1u32 << 17 {
        s.comments.push(Comment {
            row: i,
            col: 0,
            author: (i % (1 << 16)).to_string(),
            text: String::new(),
            visible: false,
        });
    }
    wb.sheets.push(s);
    COMPARED.with(|c| c.set(0));
    crate::formats::office::sheets::xlsx::write(&wb, u64::MAX).unwrap();
    // The authors are numbered by a hash map: one comparison for each comment
    // that repeats an author, and now and then one for a comment that meets
    // another author's tag; never one for each author made before it.
    let compared = COMPARED.with(|c| c.get());
    assert!(
        compared >= 1 << 16,
        "the count reaches the authors: {compared}"
    );
    assert!(
        compared <= 2 << 17,
        "{compared} comparisons for {} comments",
        1 << 17
    );
}

/// An HLINK of the cell (`r`, `c`) with a location.
fn hlink(r: u16, c: u16) -> Vec<u8> {
    let mut d = vec![];
    for v in [r, r, c, c] {
        d.extend(v.to_le_bytes());
    }
    d.extend([0; 16]);
    d.extend(2u32.to_le_bytes());
    // Flags: a location, of one character and its end.
    d.extend(0x8u32.to_le_bytes());
    d.extend(2u32.to_le_bytes());
    d.extend([b'a', 0, 0, 0]);
    rec(0x01B8, &d)
}

/// The tooltip of the hyperlink at the cell (`r`, `c`).
fn tooltip(r: u16, c: u16) -> Vec<u8> {
    let mut d = vec![0, 0];
    for v in [r, r, c, c] {
        d.extend(v.to_le_bytes());
    }
    d.extend([b't', 0, 0, 0]);
    rec(0x0800, &d)
}

#[test]
fn tooltips_find_their_hyperlinks_in_one_pass() {
    // Many hyperlinks; a tooltip for each of the first half, and as many for
    // cells that have none.
    const LINKS: u16 = 20_000;
    let cell = |i: u16| (i / 256, i % 256);
    let mut body = vec![];
    for i in 0..LINKS {
        let (r, c) = cell(i);
        body.extend(hlink(r, c));
    }
    for i in 0..LINKS {
        let (r, c) = cell(i);
        body.extend(tooltip(if i < LINKS / 2 { r } else { r + 1000 }, c));
    }
    COMPARED.with(|c| c.set(0));
    let wb = read(&biff8(&body)).unwrap();
    let links = &wb.sheets[0].hyperlinks;
    assert_eq!(links.len(), LINKS as usize);
    for (i, h) in links.iter().enumerate() {
        let expected = (i < (LINKS / 2) as usize).then_some("t");
        assert_eq!(h.tooltip.as_deref(), expected, "hyperlink {i}");
    }
    // The hyperlinks are found by a hash map: one comparison for each tooltip
    // of a hyperlink there is, and now and then one for a tooltip that meets
    // another cell's tag; never one for each hyperlink before it.
    let compared = COMPARED.with(|c| c.get());
    assert!(
        compared >= u64::from(LINKS / 2),
        "the count reaches the hyperlinks: {compared}"
    );
    assert!(
        compared <= 2 * u64::from(LINKS),
        "{compared} comparisons for {LINKS} hyperlinks and tooltips"
    );
}

/// A CF header with the id `id` as BIFF8 stores it (shifted by one), of one
/// range, and a top 10 rule after it.
fn cf_header_and_rule(id: u16) -> Vec<u8> {
    let mut d = vec![1, 0];
    d.extend((id << 1).to_le_bytes());
    d.extend([0; 8]);
    d.extend(1u16.to_le_bytes());
    for v in [0u16, 0, 0, 0] {
        d.extend(v.to_le_bytes());
    }
    let mut out = rec(0x01B0, &d);
    // Type 5, no formulas, a DXF of no flags, three bytes, flags, the rank.
    let mut rule = vec![5, 0, 0, 0, 0, 0];
    rule.extend([0; 6]);
    rule.extend([0; 3]);
    rule.extend([1, 10, 0]);
    out.extend(rec(0x01B1, &rule));
    out
}

/// A CFEX naming the header `id` and giving its first rule `priority`.
fn cf_ext(id: u16, priority: u16) -> Vec<u8> {
    let mut d = vec![0; 12];
    d.extend(0u32.to_le_bytes());
    d.extend(id.to_le_bytes());
    d.extend(0u16.to_le_bytes());
    d.extend([0, 0]);
    d.extend(priority.to_le_bytes());
    d.extend([0, 0, 0]);
    rec(0x087B, &d)
}

#[test]
fn conditional_format_extensions_find_their_headers_in_one_pass() {
    // Many headers; an extension for each, and as many for ids no header has.
    const HEADERS: u16 = 20_000;
    let mut body = vec![];
    for i in 0..HEADERS {
        body.extend(cf_header_and_rule(i));
    }
    for i in 0..HEADERS {
        body.extend(cf_ext(i, 1 + i % 1000));
        body.extend(cf_ext(30_000 + i % 1000, 5));
    }
    COMPARED.with(|c| c.set(0));
    let wb = read(&biff8(&body)).unwrap();
    let formats = &wb.sheets[0].cond_formats;
    assert_eq!(formats.len(), HEADERS as usize);
    for (i, f) in formats.iter().enumerate() {
        assert_eq!(f.rules[0].priority, 1 + (i as u32) % 1000, "header {i}");
    }
    // The headers are found by a hash map: one comparison for each extension
    // of a header there is, and now and then one for an extension that meets
    // another id's tag; never one for each header before it.
    let compared = COMPARED.with(|c| c.get());
    assert!(
        compared >= u64::from(HEADERS),
        "the count reaches the headers: {compared}"
    );
    assert!(
        compared <= 4 * u64::from(HEADERS),
        "{compared} comparisons for {HEADERS} headers"
    );
}
