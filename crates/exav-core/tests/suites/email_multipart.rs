//! A multipart message is taken apart as its writer meant it, or the scan
//! says it was not.
//!
//! The cases are a multipart whose delimiter never comes, a boundary longer
//! than the 64 KiB piece a line is read in, a boundary folded onto the
//! next line or written in another form, and a message attached to a message.
//! Each is a message past `limits.max_buffer_bytes` (read part by part
//! from a block cache), a message within it in a mailbox past it (read in
//! memory, message by message), or both. The marker is in the body in plain
//! text, or in a base64 attachment, so that it is found only if the parts are
//! told apart and the attachment is decoded.

use exav_core::unpack::spill::MemSpill;
use exav_core::{ScanOptions, Scanner, Verdict, loader, scan_path, scan_seekable};
use std::io::Cursor;

const MARKER: &[u8] = b"EXAV-EMAIL-MARKER";
const SIGNATURE: &str = "Zzz.InEmail";
const FROM_LINE: &str = "From sender@example.com Mon Jan  1 00:00:00 2024\n";

fn db() -> Scanner {
    let hex: String = MARKER.iter().map(|b| format!("{b:02x}")).collect();
    let mut l = loader::Builder::new();
    l.add_named_bytes("t.ndb", format!("{SIGNATURE}:0:*:{hex}\n").as_bytes(), true);
    l.build().expect("build database")
}

fn b64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for k in 0..4 {
            if k <= c.len() {
                s.push(A[(n >> (18 - 6 * k) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

/// The marker in quoted-printable, so that it is not in the message's bytes.
fn marker_qp() -> String {
    let qp = format!("=45{}", &marker()[1..]);
    assert!(!qp.contains(marker()));
    qp
}

fn marker() -> &'static str {
    std::str::from_utf8(MARKER).unwrap()
}

/// A message of that `Content-Type` and body.
fn mime(content_type: &str, body: &str) -> String {
    format!(
        "From: a@example.com\nTo: b@example.com\nSubject: s\nMIME-Version: 1.0\n\
         Content-Type: {content_type}\n\n{body}"
    )
}

/// The same with a `Content-Transfer-Encoding` of its own.
fn mime_encoded(content_type: &str, encoding: &str, body: &str) -> String {
    format!(
        "From: a@example.com\nTo: b@example.com\nSubject: s\nMIME-Version: 1.0\n\
         Content-Type: {content_type}\nContent-Transfer-Encoding: {encoding}\n\n{body}"
    )
}

/// A text part of `filler` bytes, then an attachment whose base64 holds the
/// marker: found only if the two parts are told apart.
fn text_and_attachment(open: &str, close: &str, filler: usize) -> String {
    format!(
        "{open}\nContent-Type: text/plain\n\n{}\n{open}\n\
         Content-Type: application/octet-stream\nContent-Transfer-Encoding: base64\n\n{}\n{close}\n",
        "x".repeat(filler),
        b64(MARKER)
    )
}

/// A mailbox of small messages with `message` as the one after them.
fn mailbox(before: usize, message: &str) -> Vec<u8> {
    let mut out = String::new();
    for i in 0..before {
        out.push_str(&format!(
            "{FROM_LINE}From: s@example.com\nSubject: m{i}\n\n{}\n\n",
            "filler ".repeat(800)
        ));
    }
    out.push_str(FROM_LINE);
    out.push_str(message);
    out.push('\n');
    out.into_bytes()
}

fn options(hold: u64) -> ScanOptions {
    let mut o = ScanOptions::default();
    o.limits.max_buffer_bytes = hold;
    // A member past the limit is scanned whole, so that what a scan says of it
    // is what it holds, not that it was too large.
    o.spill = Some(std::sync::Arc::new(MemSpill::new()));
    o
}

/// The verdicts of the two entry points on `blob`; `tag` keeps the temporary
/// files of tests running together apart.
fn scan_both(blob: &[u8], limit: u64, tag: &str) -> Vec<Verdict> {
    assert!(
        blob.len() as u64 > limit,
        "{tag}: {} bytes is not past {limit}",
        blob.len()
    );
    let (db, opts) = (db(), options(limit));
    let seekable = scan_seekable(&db, Cursor::new(blob.to_vec()), blob.len() as u64, &opts)
        .expect("scan")
        .verdict;
    let dir = std::env::temp_dir().join(format!("exav-email-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let path = dir.join("mail.eml");
    std::fs::write(&path, blob).expect("write");
    let by_path = scan_path(&db, &path, &opts).expect("scan").verdict;
    let _ = std::fs::remove_dir_all(&dir);
    vec![seekable, by_path]
}

fn assert_infected(verdicts: &[Verdict]) {
    for v in verdicts {
        match v {
            Verdict::Infected { signature, .. } => assert_eq!(signature, SIGNATURE),
            other => panic!("the marker was not found: {other:?}"),
        }
    }
}

fn assert_unscannable(verdicts: &[Verdict]) {
    for v in verdicts {
        assert!(
            matches!(v, Verdict::Unscannable { .. }),
            "not reported as unread: {v:?}"
        );
    }
}

/// The delimiter of the multipart never comes, and the body, quoted-printable
/// as the message says, holds the marker.
fn no_delimiter(with_marker: bool, filler: usize) -> String {
    let tail = if with_marker {
        marker_qp()
    } else {
        "end".into()
    };
    mime_encoded(
        "multipart/mixed; boundary=\"NOPE\"",
        "quoted-printable",
        &format!("{}\n{tail}\n", "x".repeat(filler)),
    )
}

#[test]
fn a_message_past_the_limit_whose_multipart_has_no_delimiter_is_scanned() {
    let blob = no_delimiter(true, 20_000).into_bytes();
    assert_infected(&scan_both(&blob, 8192, "nodelim"));
}

#[test]
fn a_message_past_the_limit_whose_multipart_has_no_delimiter_is_not_clean() {
    let blob = no_delimiter(false, 20_000).into_bytes();
    assert_unscannable(&scan_both(&blob, 8192, "nodelim-clean"));
}

/// The message fits the limit, the mailbox does not: it is read in memory as
/// the third of the mailbox.
#[test]
fn a_mailbox_message_whose_multipart_has_no_delimiter_is_scanned() {
    let blob = mailbox(2, &no_delimiter(true, 100));
    assert_infected(&scan_both(&blob, 8192, "mbox-nodelim"));
}

#[test]
fn a_mailbox_message_whose_multipart_has_no_delimiter_is_not_clean() {
    let blob = mailbox(2, &no_delimiter(false, 100));
    assert_unscannable(&scan_both(&blob, 8192, "mbox-nodelim-clean"));
}

/// A boundary of 70,000 bytes: the delimiter lines are longer than the piece
/// a line is read in.
fn long_boundary() -> String {
    let boundary = "b".repeat(70_000);
    mime(
        &format!("multipart/mixed; boundary=\"{boundary}\""),
        &text_and_attachment(&format!("--{boundary}"), &format!("--{boundary}--"), 100),
    )
}

#[test]
fn a_message_past_the_limit_with_a_boundary_over_the_line_piece_is_scanned() {
    let blob = long_boundary().into_bytes();
    assert_infected(&scan_both(&blob, 200_000, "longb"));
}

#[test]
fn a_mailbox_message_with_a_boundary_over_the_line_piece_is_scanned() {
    let blob = mailbox(2, &long_boundary());
    assert_infected(&scan_both(&blob, 200_000, "mbox-longb"));
}

/// The boundary of a message, folded onto the next line after its `=`.
fn folded_boundary(filler: usize) -> String {
    mime(
        "multipart/mixed; boundary=\n \"XYZ\"",
        &text_and_attachment("--XYZ", "--XYZ--", filler),
    )
}

#[test]
fn a_message_past_the_limit_with_a_folded_boundary_is_scanned() {
    let blob = folded_boundary(20_000).into_bytes();
    assert_infected(&scan_both(&blob, 8192, "fold"));
}

/// The message fits the limit, the mailbox does not.
#[test]
fn a_mailbox_message_with_a_folded_boundary_is_scanned() {
    let blob = mailbox(2, &folded_boundary(100));
    assert_infected(&scan_both(&blob, 8192, "mbox-fold"));
}

/// Read in memory, with the default limit.
#[test]
fn a_message_within_the_limit_with_a_folded_boundary_is_scanned() {
    let blob = folded_boundary(100).into_bytes();
    let report = scan_seekable(
        &db(),
        Cursor::new(blob.clone()),
        blob.len() as u64,
        &ScanOptions::default(),
    )
    .expect("scan");
    assert_infected(&[report.verdict]);
}

/// A mailbox that fits in memory is read message by message too: the
/// attachment of its second message is decoded, as it is of the one after a
/// mailbox past the limit. The attachment is a ZIP whose member holds the
/// marker deflated, so that it is found only if the attachment is decoded and
/// opened; and the second message has no two header lines that make a message
/// of the text of the first, which the scan would read there as clamscan does.
#[test]
fn the_attachment_of_the_second_message_of_a_mailbox_in_memory_is_scanned() {
    use exav_core::unpack::zip_write::{FileOptions, ZipWriter};
    use std::io::Write;
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    zip.start_file("m.txt", FileOptions::default()).unwrap();
    zip.write_all(MARKER).unwrap();
    let zip = zip.finish().unwrap().into_inner();
    let second = format!(
        "Subject: s\nContent-Type: multipart/mixed; boundary=\"XYZ\"\n\n\
         --XYZ\nContent-Type: text/plain\n\nbody\n--XYZ\n\
         Content-Type: application/zip\nContent-Transfer-Encoding: base64\n\n{}\n--XYZ--\n",
        b64(&zip)
    );
    let blob = mailbox(1, &second);
    assert!((blob.len() as u64) < ScanOptions::default().limits.max_buffer_bytes);
    let report = scan_seekable(
        &db(),
        Cursor::new(blob.clone()),
        blob.len() as u64,
        &ScanOptions::default(),
    )
    .expect("scan");
    assert_infected(&[report.verdict]);
}

/// A line that starts with `From ` in the text of a message is not where the
/// next one starts, unless what follows it is a message: the text after it is
/// decoded as the part it belongs to (the marker is quoted-printable, found
/// only so), as in a message with no such line. A headerless text that was
/// cut off would be read as it lies.
#[test]
fn a_from_line_in_the_text_of_a_message_does_not_cut_its_part() {
    let message = format!(
        "Subject: s\nContent-Type: multipart/mixed; boundary=\"XYZ\"\n\n\
         --XYZ\nContent-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n\n\
         body\nFrom the start of the year\n{}\n--XYZ--\n",
        marker_qp()
    );
    // After a message of its own: a real `From ` line still splits.
    let blob = mailbox(1, &message);
    assert!((blob.len() as u64) < ScanOptions::default().limits.max_buffer_bytes);
    let report = scan_seekable(
        &db(),
        Cursor::new(blob.clone()),
        blob.len() as u64,
        &ScanOptions::default(),
    )
    .expect("scan");
    assert_infected(&[report.verdict]);
}

/// An attached message past the limit, its attachment's base64 holding the
/// marker.
fn attached_message(filler: usize, inner_headers: &str) -> String {
    let inner = format!(
        "{inner_headers}Content-Type: multipart/mixed; boundary=\"IN\"\n\n{}",
        text_and_attachment("--IN", "--IN--", 100)
    );
    mime(
        "multipart/mixed; boundary=\"OUT\"",
        &format!(
            "--OUT\nContent-Type: text/plain\n\n{f}\n--OUT\nContent-Type: message/rfc822\n\n{inner}\n--OUT\nContent-Type: text/plain\n\n{f}\n--OUT--\n",
            f = "x".repeat(filler)
        ),
    )
}

/// The part-by-part reader takes the attached message apart where it lies.
#[test]
fn a_message_attached_to_a_message_past_the_limit_is_scanned() {
    let blob = attached_message(5_000, "From: c@example.com\nMIME-Version: 1.0\n").into_bytes();
    assert_infected(&scan_both(&blob, 8192, "attached"));
}

/// Headers of the attached message that the scanner would not take for mail's
/// (no field only mail has, a type that is not the first field) are read as
/// the headers of a message all the same, as in memory.
#[test]
fn a_message_attached_to_a_message_past_the_limit_with_other_headers_is_scanned() {
    let blob = attached_message(5_000, "X-A: 1\n").into_bytes();
    assert_infected(&scan_both(&blob, 8192, "attached-untyped"));
}

/// Boundaries in the forms of RFC 2231, and a delimiter that is not at the
/// start of its line: read as the parser in memory reads them.
#[test]
fn a_message_past_the_limit_with_a_boundary_in_a_less_common_form_is_scanned() {
    for (what, content_type, open, close) in [
        (
            "continuations",
            "multipart/mixed; boundary*0=\"XY\"; boundary*1=\"Z\"",
            "--XYZ",
            "--XYZ--",
        ),
        (
            "extended",
            "multipart/mixed; boundary*=utf-8''XYZ",
            "--XYZ",
            "--XYZ--",
        ),
        (
            "semicolon in a name",
            "multipart/mixed; name=\"a; boundary=FAKE\"; boundary=XYZ",
            "--XYZ",
            "--XYZ--",
        ),
        (
            "inside a line",
            "multipart/mixed; boundary=XYZ",
            "text--XYZ",
            "text--XYZ--",
        ),
        (
            "followed by text",
            "multipart/mixed; boundary=XYZ",
            "--XYZ-extra",
            "--XYZ-extra--",
        ),
    ] {
        let blob = mime(content_type, &text_and_attachment(open, close, 20_000)).into_bytes();
        assert_infected(&scan_both(&blob, 8192, what));
    }
}

/// `depth` multiparts, each the only part of the one around it, the innermost
/// a text part of `filler` bytes and an attachment whose base64 holds the
/// marker. The boundaries have the same width.
fn nested_multiparts(depth: usize, filler: usize) -> Vec<u8> {
    let mut body = String::new();
    for i in 0..depth {
        body.push_str(&format!(
            "--B{i:03}\nContent-Type: multipart/mixed; boundary=\"B{:03}\"\n\n",
            i + 1
        ));
    }
    body.push_str(&text_and_attachment(
        &format!("--B{depth:03}"),
        &format!("--B{depth:03}--"),
        filler,
    ));
    for i in (0..depth).rev() {
        body.push_str(&format!("--B{i:03}--\n"));
    }
    mime("multipart/mixed; boundary=\"B000\"", &body).into_bytes()
}

/// `levels` messages, each attached to the one around it as the only part of
/// a multipart, the innermost with a text part of `filler` bytes and an
/// attachment whose base64 holds the marker.
fn attached_messages(levels: usize, filler: usize) -> Vec<u8> {
    let mut inner = format!(
        "From: z@example.com\nContent-Type: multipart/mixed; boundary=\"IN\"\n\n{}",
        text_and_attachment("--IN", "--IN--", filler)
    );
    for i in 0..levels {
        inner = format!(
            "From: a@example.com\nContent-Type: multipart/mixed; boundary=\"L{i:03}\"\n\n\
             --L{i:03}\nContent-Type: message/rfc822\n\n{inner}\n--L{i:03}--\n"
        );
    }
    inner.into_bytes()
}

/// A message nested past the nesting setting, in multiparts or in attached
/// messages, held or read part by part, alerts as a depth stop with
/// `--alert-exceeds-max`, not as a size one.
#[test]
fn a_message_nested_past_the_nesting_setting_alerts_as_a_depth_stop() {
    for (filler, limit) in [(100, 1 << 30), (20_000, 8192)] {
        let (db, mut opts) = (db(), options(limit));
        opts.alert_exceeds_max = true;
        for (what, blob) in [
            ("multiparts", nested_multiparts(17, filler)),
            ("attached messages", attached_messages(17, filler)),
        ] {
            let report = scan_seekable(&db, Cursor::new(blob.clone()), blob.len() as u64, &opts)
                .expect("scan");
            match report.verdict {
                Verdict::Infected { signature, .. } => assert_eq!(
                    signature, "Heuristics.Limits.Exceeded.MaxRecursion",
                    "{what}, {filler}"
                ),
                other => panic!("{what}, {filler}: {other:?}"),
            }
        }
        // Within the setting, the marker is found.
        let blob = attached_messages(16, filler);
        let verdict = scan_seekable(&db, Cursor::new(blob.clone()), blob.len() as u64, &opts)
            .expect("scan")
            .verdict;
        assert_infected(&[verdict]);
    }
}

/// Multiparts nested past the nesting setting (16 by default) are a limit,
/// held or read part by part, and not a part handed over whole to a scan that
/// finds nothing: within it, the marker in the attachment is found.
#[test]
fn multiparts_nested_past_the_nesting_setting_are_a_limit() {
    for (filler, limit) in [(100, 1 << 30), (20_000, 8192)] {
        let (db, opts) = (db(), options(limit));
        let scan = |blob: &[u8]| {
            scan_seekable(&db, Cursor::new(blob.to_vec()), blob.len() as u64, &opts)
                .expect("scan")
                .verdict
        };
        assert_infected(&[scan(&nested_multiparts(15, filler))]);
        // 16 multiparts open at once, then 17.
        match scan(&nested_multiparts(16, filler)) {
            Verdict::LimitsExceeded { reason } => {
                assert!(reason.contains("multiparts nested"), "{reason}")
            }
            other => panic!("{filler}: past the nesting setting: {other:?}"),
        }
    }
}
