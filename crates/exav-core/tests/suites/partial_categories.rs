//! A partial report names every category the scan met, not only the one it is
//! reported under.

use exav_core::{
    AllMatchOutcome, ScanOptions, ScanReport, Scanner, Verdict, analyze, analyze_all_with_outcome,
    scan_seekable,
};

/// A ZIP of stored members, each `(name, general-purpose flags, method,
/// content)`. A member with flag 1 is encrypted and no password opens it; one
/// of method 97 cannot be decoded.
fn zip(members: &[(&str, u16, u16, &[u8])]) -> Vec<u8> {
    let (mut out, mut central) = (Vec::new(), Vec::new());
    for (name, flags, method, data) in members {
        let at = out.len() as u32;
        // Version needed, flags, method, time, date, CRC-32, both sizes, name
        // and extra lengths: the same in both headers. The CRC-32 is left 0.
        let mut fields = Vec::new();
        for v in [20, *flags, *method, 0, 0, 0, 0] {
            fields.extend_from_slice(&v.to_le_bytes());
        }
        for _ in 0..2 {
            fields.extend_from_slice(&(data.len() as u32).to_le_bytes());
        }
        fields.extend_from_slice(&(name.len() as u16).to_le_bytes());
        fields.extend_from_slice(&[0, 0]);
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&fields);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        central.extend_from_slice(b"PK\x01\x02\x14\x00");
        central.extend_from_slice(&fields);
        // Comment length, disk, both attributes, offset.
        central.extend_from_slice(&[0; 10]);
        central.extend_from_slice(&at.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let (at, len) = (out.len() as u32, central.len() as u32);
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    for _ in 0..2 {
        out.extend_from_slice(&(members.len() as u16).to_le_bytes());
    }
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&at.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out
}

const LOCKED: (&str, u16, u16, &[u8]) = ("locked", 1, 0, b"twelve bytes and more");
const ODD: (&str, u16, u16, &[u8]) = ("odd", 0, 97, b"of a method nobody reads");

/// The report's tag, then those of its other categories.
fn tags(report: &ScanReport) -> Vec<&'static str> {
    std::iter::once(&report.verdict)
        .chain(&report.also_partial)
        .map(Verdict::status_tag)
        .collect()
}

#[test]
fn a_report_names_every_category_the_walk_met() {
    let deep = zip(&[("deeper", 0, 0, &zip(&[("leaf", 0, 0, b"x")]))]);
    let blob = zip(&[LOCKED, ODD, ("deep.zip", 0, 0, &deep)]);
    let db = Scanner::builtin();
    let mut opts = ScanOptions::default();
    opts.limits.max_recursion = 1;
    let all = ["PASSWORD-PROTECTED", "LIMITS-EXCEEDED", "UNSCANNABLE"];

    assert_eq!(tags(&analyze(&db, &blob, &opts)), all);
    let (_, outcome) = analyze_all_with_outcome(&db, &blob, &opts);
    assert!(
        matches!(outcome, AllMatchOutcome::Several(_)),
        "{outcome:?}"
    );
    assert_eq!(tags(&outcome.report()), all);
}

/// A check that did not finish (here the cap on the assets of a page) counts
/// beside the reason the walk found.
#[test]
fn a_check_that_did_not_finish_is_named_too() {
    // An encrypted ZIP, then a second asset past the cap of one.
    let page = format!(
        "<html><body><a href=\"data:application/zip;base64,{}\">x</a>\
         <a href=\"data:image/png;base64,{}\">y</a></body></html>",
        base64(&zip(&[LOCKED])),
        base64(&[&b"\x89PNG\r\n\x1a\n"[..], &[7; 120]].concat()),
    );
    let mut opts = ScanOptions::default();
    opts.limits.max_page_assets = 1;

    let report = analyze(&Scanner::builtin(), page.as_bytes(), &opts);
    assert_eq!(tags(&report), ["PASSWORD-PROTECTED", "LIMITS-EXCEEDED"]);
}

/// A PDF with a value nested too deep to read, and streams a limit leaves out
/// (one for its size) or never gets to (all after the first member): the walk
/// ends with one of the two reasons and the other is named beside it.
#[test]
fn a_container_damaged_and_cut_by_a_limit_names_both() {
    let stream = format!(
        "<< /Length 5000 >>\nstream\n{}\nendstream",
        "A".repeat(5000)
    );
    let pdf = format!(
        "%PDF-1.5\n1 0 obj\n<< /X {}{} >>\nendobj\n2 0 obj\n{stream}\nendobj\n\
         3 0 obj\n{stream}\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF",
        "[".repeat(600),
        "]".repeat(600),
    );
    let db = Scanner::builtin();

    let mut opts = ScanOptions::default();
    opts.limits.max_buffer_bytes = 1000;
    let report = analyze(&db, pdf.as_bytes(), &opts);
    assert_eq!(tags(&report), ["UNSCANNABLE", "LIMITS-EXCEEDED"]);

    let mut opts = ScanOptions::default();
    opts.limits.max_members = 1;
    let report = analyze(&db, pdf.as_bytes(), &opts);
    assert_eq!(tags(&report), ["LIMITS-EXCEEDED", "UNSCANNABLE"]);
}

#[test]
fn a_scan_cut_by_the_input_limit_names_what_its_start_held() {
    let mut blob = zip(&[LOCKED]);
    let head = blob.len() as u64;
    blob.extend_from_slice(&[b'.'; 100]);
    let mut opts = ScanOptions::default();
    opts.max_scan_size = Some(head);

    let size = blob.len() as u64;
    let report =
        scan_seekable(&Scanner::builtin(), std::io::Cursor::new(blob), size, &opts).unwrap();
    assert_eq!(tags(&report), ["LIMITS-EXCEEDED", "PASSWORD-PROTECTED"]);
}

/// A ZIP in the middle of binary data whose member is not decodable counts
/// when its directory holds together. When it does not, the ZIP is taken for
/// chance and dropped: it leaves no category behind.
#[test]
fn an_archive_carved_and_dropped_leaves_no_category() {
    let junk: Vec<u8> = [0xf7, 0x01, 0x02, 0x00].repeat(64);
    let odd = zip(&[ODD]);
    // The offset of the member in its directory entry, the last one: the
    // field, the name, then the end record.
    let mut stray = odd.clone();
    let at = stray.len() - 22 - ODD.0.len() - 4;
    stray[at] = 1;
    for (second, want) in [
        (odd, &["PASSWORD-PROTECTED", "UNSCANNABLE"][..]),
        (stray, &["PASSWORD-PROTECTED"][..]),
    ] {
        let mut blob = [&junk[..], &zip(&[LOCKED]), &junk, &second].concat();
        blob.extend(junk.repeat(400));
        let report = analyze(&Scanner::builtin(), &blob, &ScanOptions::default());
        assert_eq!(tags(&report), want);
    }
}

fn base64(data: &[u8]) -> String {
    const SET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    data.chunks(3)
        .flat_map(|c| {
            let n = c.iter().fold(0u32, |n, &b| (n << 8) | u32::from(b)) << (8 * (3 - c.len()));
            (0..4).map(move |i| match i <= c.len() {
                true => char::from(SET[(n >> (18 - 6 * i)) as usize & 63]),
                false => '=',
            })
        })
        .collect()
}
