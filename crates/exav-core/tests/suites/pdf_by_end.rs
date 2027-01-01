//! A file that ends as a PDF does keeps the type its start gives it, and is
//! read as a PDF as well.

use std::io::Write;

use exav_core::{ScanOptions, Scanner, Verdict, analyze, loader};

const TAIL: &[u8] = b"\ntrailer<<>>\nstartxref\n0\n%%EOF\n";

fn found(db: &Scanner, data: &[u8]) -> bool {
    matches!(
        analyze(db, data, &ScanOptions::default()).verdict,
        Verdict::Infected { .. }
    )
}

/// One `Target` signature over the text `word`.
fn scanner(target: u32, word: &str) -> Scanner {
    let hex: String = word.bytes().map(|b| format!("{b:02x}")).collect();
    let mut l = loader::Builder::new();
    l.add_named_bytes(
        "t.ndb",
        format!("Test.Kept:{target}:*:{hex}\n").as_bytes(),
        true,
    );
    l.build().expect("build database")
}

#[test]
fn a_script_with_a_pdf_tail_is_still_a_script() {
    let db = scanner(7, "evilfunction");
    let script = b"#!/bin/sh\nevilfunction --now\n".to_vec();
    assert!(found(&db, &script));
    assert!(found(&db, &[&script[..], TAIL].concat()));
}

#[test]
fn a_message_with_a_pdf_tail_is_still_a_message() {
    let db = scanner(0, "a member of a message");
    // The body is base64 of "a member of a message".
    let mail = b"From: a@example.org\nTo: b@example.org\nSubject: x\nMIME-Version: 1.0\n\
        Content-Type: application/octet-stream\nContent-Transfer-Encoding: base64\n\n\
        YSBtZW1iZXIgb2YgYSBtZXNzYWdl\n";
    assert!(found(&db, mail));
    assert!(found(&db, &[&mail[..], TAIL].concat()));
}

#[test]
fn a_binary_pdf_with_no_header_is_read() {
    let db = scanner(0, "the payload of a stream");
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(&[b"the payload of a stream".as_slice(), &[b' '; 500]].concat())
        .unwrap();
    let z = z.finish().unwrap();
    let mut pdf = vec![0x01, 0x02, 0x03, 0x00, 0xfe, 0xff, b'\n'];
    pdf.extend(
        format!(
            "1 0 obj\n<</Filter/FlateDecode/Length {}>>stream\n",
            z.len()
        )
        .bytes(),
    );
    pdf.extend(&z);
    pdf.extend(b"\nendstream\nendobj\n");
    pdf.extend(TAIL);
    assert!(found(&db, &pdf));
}
