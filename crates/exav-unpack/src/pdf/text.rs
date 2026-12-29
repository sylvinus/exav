//! Text strings (ISO 32000-2 7.9.2.2): UTF-16 or UTF-8 behind a byte order
//! mark, else PDFDocEncoding.

use crate::hayro::syntax::pdf_doc::char_of;

/// Decodes a text string. What has no character reads as U+FFFD.
pub fn decode(bytes: &[u8]) -> String {
    match bytes {
        [0xfe, 0xff, rest @ ..] => utf16(rest, u16::from_be_bytes),
        // Not in the standard; pdf.js reads it.
        [0xff, 0xfe, rest @ ..] => utf16(rest, u16::from_le_bytes),
        [0xef, 0xbb, 0xbf, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => bytes.iter().map(|&b| char_of(b)).collect(),
    }
}

/// UTF-16 without its language escapes (U+001B, a language code, U+001B).
fn utf16(bytes: &[u8], unit: fn([u8; 2]) -> u16) -> String {
    let mut escaped = false;
    let units = bytes.as_chunks::<2>().0.iter().map(|&c| unit(c));
    let mut out = String::new();
    for c in char::decode_utf16(units) {
        match c {
            Ok('\u{1b}') => escaped = !escaped,
            _ if escaped => {}
            Ok(c) => out.push(c),
            Err(_) => out.push('\u{fffd}'),
        }
    }
    out
}
