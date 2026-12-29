//! A signed envelope (`.p7m`) is opened, and the file is read as any other is:
//! its reader stops where the envelope ends.

use std::io::Write;

use base64::Engine;
use exav_core::{ScanOptions, Scanner, Verdict, analyze};

/// One line signed by `openssl cms -sign -nodetach`.
const DER: &[u8] = include_bytes!("../../../exav-unpack/tests/fixtures/p7m/tiny.p7m");

fn base64_lines(data: &[u8]) -> Vec<u8> {
    let text = base64::engine::general_purpose::STANDARD.encode(data);
    let lines: Vec<&[u8]> = text.as_bytes().chunks(64).collect();
    [&lines.join(&b"\r\n"[..])[..], b"\r\n"].concat()
}

/// The envelope as base64, and the line that ends it.
fn text_envelope() -> Vec<u8> {
    [&base64_lines(DER)[..], b"-----\r\n"].concat()
}

fn payload() -> Vec<u8> {
    [exav_core::unpack::eicar(), &[b'A'; 2000]].concat()
}

fn found(db: &Scanner, data: &[u8]) -> bool {
    matches!(
        analyze(db, data, &ScanOptions::default()).verdict,
        Verdict::Infected { .. }
    )
}

#[test]
fn an_archive_after_an_envelope_is_opened() {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&payload()).unwrap();
    let gzip = gz.finish().unwrap();
    let db = Scanner::builtin();
    assert!(found(&db, &[DER, &gzip].concat()));
    assert!(found(&db, &[text_envelope(), gzip].concat()));
}

#[test]
fn a_message_after_an_envelope_is_read() {
    let head = b"From: a@example.org\r\nTo: b@example.org\r\nSubject: x\r\n\
        MIME-Version: 1.0\r\nContent-Type: application/octet-stream\r\n\
        Content-Transfer-Encoding: base64\r\n\r\n";
    let mail = [&head[..], &base64_lines(&payload())].concat();
    let db = Scanner::builtin();
    assert!(found(&db, &[DER, &mail].concat()));
    assert!(found(&db, &[text_envelope(), mail].concat()));
}
