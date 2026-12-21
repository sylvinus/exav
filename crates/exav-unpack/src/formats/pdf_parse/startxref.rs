//! The trailer a reader that goes by the cross-reference data opens a PDF
//! with, found as pdf.js finds it (`PDFDocument.startXRef`,
//! `XRef.readXRef`, `Linearization.create`): the section the last `startxref`
//! names, or in a linearized file the one after its first object. That
//! trailer, the newest, is the one pdf.js reads `/Encrypt` and `/ID` from;
//! the `/Prev` sections behind it only locate objects and are not read.

use super::lex::{Lexer, Num, is_white, scan_number};
use super::parse::{parse_dictionary, parse_stream_head};
use super::types::Primitive;
use std::collections::HashMap;

type Dict = HashMap<String, Primitive>;

/// How far into the file pdf.js looks for the header and, in a linearized
/// file, for the end of the first object.
const WINDOW: usize = 1024;

/// The dictionary of the newest cross-reference section of `data`, or `None`
/// when the section cannot be read: a reader then recovers by looking at every
/// trailer.
///
/// Only what pdf.js checks of a section is checked: the entries of a table
/// are read, the data of a cross-reference stream is not.
pub(crate) fn newest_trailer(data: &[u8]) -> Option<Dict> {
    let start = memchr::memmem::find(&data[..data.len().min(WINDOW)], b"%PDF-").unwrap_or(0);
    let at = if is_linearized(data, start) {
        first_object_end(data, start)
    } else {
        start.checked_add(last_startxref(data)?)?
    };
    section_dict(data, at)
}

/// pdf.js's `Linearization.create`: the first object is a dictionary with a
/// positive `/Linearized`, an `/L` that is the length of the file (from its
/// header), a `/H` of two or four positive integers, positive `/O`, `/E`,
/// `/N` and `/T`, and a `/P` of 0 or more when it has one.
fn is_linearized(data: &[u8], start: usize) -> bool {
    let Some(dict) = first_object(data, start) else {
        return false;
    };
    let int = |key: &str, least: i64| match dict.get(key) {
        Some(Primitive::Integer(n)) if *n >= least => Some(*n),
        _ => None,
    };
    let linearized = match dict.get("Linearized") {
        Some(Primitive::Integer(n)) => *n > 0,
        Some(Primitive::Real(r)) => *r > 0.0,
        _ => false,
    };
    let hints = match dict.get("H") {
        Some(Primitive::Array(h)) => {
            matches!(h.len(), 2 | 4)
                && h.iter()
                    .all(|n| matches!(n, Primitive::Integer(n) if *n > 0))
        }
        _ => false,
    };
    linearized
        && int("L", 1) == i64::try_from(data.len() - start).ok()
        && hints
        && ["O", "E", "N", "T"].iter().all(|k| int(k, 1).is_some())
        && (!dict.contains_key("P") || int("P", 0).is_some())
}

/// The dictionary of the object that starts the file's body, `N G obj <<`.
fn first_object(data: &[u8], start: usize) -> Option<Dict> {
    let (_, p) = int_at(data, skip_blank(data, start))?;
    let (_, p) = int_at(data, skip_blank(data, p))?;
    let p = skip_blank(data, p);
    if !word_at(data, p, b"obj") {
        return None;
    }
    let mut lex = Lexer::new(data);
    lex.set_pos(p + 3);
    parse_dictionary(&mut lex)
}

/// Where a linearized file's first section is: after the first `endobj`, if
/// it is within the window, white space passed over; else the start.
fn first_object_end(data: &[u8], start: usize) -> usize {
    let window = &data[start..data.len().min(start + WINDOW)];
    let Some(at) = memchr::memmem::find(window, b"endobj") else {
        return start;
    };
    let mut p = start + at + b"endobj".len();
    while data
        .get(p)
        .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
    {
        p += 1;
    }
    p
}

/// The offset after the last `startxref` of the file, as JavaScript's
/// `parseInt` reads the run of bytes from space to `9` that follows it (none
/// is 0). `None` when there is no `startxref` or the offset is negative or too
/// large.
fn last_startxref(data: &[u8]) -> Option<usize> {
    let at = memchr::memmem::rfind(data, b"startxref")? + b"startxref".len();
    let rest = &data[at..];
    let skipped = rest
        .iter()
        .take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .count();
    let rest = &rest[skipped..];
    let text = &rest[..rest
        .iter()
        .position(|b| !(0x20..=0x39).contains(b))
        .unwrap_or(rest.len())];
    let (negative, digits) = match text.split_first() {
        Some((b'-', digits)) => (true, digits),
        Some((b'+', digits)) => (false, digits),
        _ => (false, text),
    };
    let digits = &digits[..digits
        .iter()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(digits.len())];
    let value = if digits.is_empty() {
        0
    } else {
        std::str::from_utf8(digits).ok()?.parse::<usize>().ok()?
    };
    (!negative || value == 0).then_some(value)
}

/// The dictionary of the cross-reference section that starts at `at`: a table
/// and the trailer after it, or a stream object.
fn section_dict(data: &[u8], at: usize) -> Option<Dict> {
    let p = skip_blank(data, at);
    if word_at(data, p, b"xref") {
        table_trailer(data, p + b"xref".len())
    } else {
        stream_dict(data, p)
    }
}

/// The trailer dictionary after the subsections of a table, which are read as
/// pdf.js reads them: two integers, then that many entries of an offset, a
/// generation and an `f` or an `n`.
fn table_trailer(data: &[u8], mut p: usize) -> Option<Dict> {
    // The first entry for object 0 read: it has to be a free one.
    let mut first_entry_free = None;
    loop {
        p = skip_blank(data, p);
        if word_at(data, p, b"trailer") {
            p += b"trailer".len();
            break;
        }
        let (mut first, next) = int_at(data, p)?;
        let (count, next) = int_at(data, skip_blank(data, next))?;
        p = next;
        let mut i = 0;
        while i < count {
            let (_, next) = int_at(data, skip_blank(data, p))?;
            let (_, next) = int_at(data, skip_blank(data, next))?;
            p = skip_blank(data, next);
            let free = if word_at(data, p, b"f") {
                true
            } else if word_at(data, p, b"n") {
                false
            } else {
                return None;
            };
            p += 1;
            // A table that starts at 1 with a free entry is read from 0.
            if i == 0 && free && first == 1 {
                first = 0;
            }
            if first.checked_add(i) == Some(0) {
                first_entry_free.get_or_insert(free);
            }
            i += 1;
        }
    }
    if first_entry_free == Some(false) {
        return None;
    }
    let mut lex = Lexer::new(data);
    lex.set_pos(p);
    parse_dictionary(&mut lex)
}

/// The dictionary of a cross-reference stream, `N G obj` and a stream whose
/// `/W` and `/Index` (or `/Size`) read as the widths and ranges of entries.
fn stream_dict(data: &[u8], p: usize) -> Option<Dict> {
    let (_, p) = int_at(data, p)?;
    let (_, p) = int_at(data, skip_blank(data, p))?;
    let p = skip_blank(data, p);
    if !word_at(data, p, b"obj") {
        return None;
    }
    let mut lex = Lexer::new(data);
    lex.set_pos(p + 3);
    let dict = parse_stream_head(&mut lex)?;
    let widths = match dict.get("W") {
        Some(Primitive::Array(w)) if w.len() >= 3 => w[..3]
            .iter()
            .map(Primitive::as_i64)
            .collect::<Option<Vec<_>>>(),
        _ => None,
    };
    let widths_ok = widths.is_some_and(|w| w.iter().all(|&n| n >= 0) && w.iter().any(|&n| n > 0));
    let whole = |p: &Primitive| matches!(p, Primitive::Integer(_));
    let ranges_ok = match dict.get("Index") {
        Some(Primitive::Array(r)) => r.len() % 2 == 0 && r.iter().all(whole),
        None => dict.get("Size").is_some_and(whole),
        _ => false,
    };
    (widths_ok && ranges_ok).then_some(dict)
}

/// The integer at `p` (a number with no fraction, read as everywhere), and
/// where it ends.
fn int_at(data: &[u8], p: usize) -> Option<(i64, usize)> {
    let scanned = scan_number(data, p)?;
    match scanned.num {
        Num::Int(n) if !scanned.lossy => Some((n, scanned.end)),
        _ => None,
    }
}

/// `p` past white space and comments.
fn skip_blank(data: &[u8], mut p: usize) -> usize {
    while let Some(&b) = data.get(p) {
        if is_white(b) {
            p += 1;
        } else if b == b'%' {
            while data.get(p).is_some_and(|b| !matches!(b, b'\r' | b'\n')) {
                p += 1;
            }
        } else {
            break;
        }
    }
    p
}

/// Whether the word `word` is at `p`: it ends at white space, a delimiter or
/// the end of the data.
fn word_at(data: &[u8], p: usize, word: &[u8]) -> bool {
    data.get(p..).is_some_and(|d| d.starts_with(word))
        && data.get(p + word.len()).is_none_or(|&b| {
            is_white(b)
                || matches!(
                    b,
                    b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
                )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trailer_of(fixture: &str) -> Dict {
        let path = format!(
            "{}/tests/fixtures/pdf/{fixture}",
            env!("CARGO_MANIFEST_DIR")
        );
        newest_trailer(&crate::read_fixture(&path).unwrap()).unwrap()
    }

    /// A table whose subsection header is not a number, and one whose count
    /// is more than it holds, are not sections: reading them ends.
    #[test]
    #[cfg_attr(target_family = "wasm", ignore = "needs a thread")]
    fn a_table_that_is_not_one_is_not_read_for_ever() {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let broken: [&[u8]; 3] = [
                b"%PDF-1.5\nxref\n(\nstartxref\n9\n%%EOF\n",
                b"%PDF-1.5\nxref\n<<\nstartxref\n9\n%%EOF\n",
                b"%PDF-1.5\nxref\n0 99999999999\n0000000000 65535 f \nstartxref\n9\n%%EOF\n",
            ];
            let _ = tx.send(broken.map(|data| newest_trailer(data).is_none()));
        });
        let none = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("did not return within 10 s");
        assert_eq!(none, [true; 3]);
    }

    /// The trailer of a file that has cross-reference streams is the
    /// dictionary of the stream its last `startxref` names.
    #[test]
    fn the_trailer_of_a_cross_reference_stream_is_its_dictionary() {
        let trailer = trailer_of("qpdf_xref_stream_aes128.pdf");
        assert!(matches!(trailer.get("Type"), Some(Primitive::Name(n)) if n == "XRef"));
        assert!(trailer.contains_key("Encrypt"));
    }

    /// The trailer of a linearized file is the first-page one, with the
    /// encryption and the catalog: the one at the end has neither.
    #[test]
    fn the_trailer_of_a_linearized_file_is_the_first_page_one() {
        for fixture in [
            "qpdf_linearized_aes128.pdf",
            "qpdf_linearized_objstm_aes128.pdf",
        ] {
            let trailer = trailer_of(fixture);
            assert!(trailer.contains_key("Encrypt"), "{fixture}");
            assert!(trailer.contains_key("Root"), "{fixture}");
        }
    }
}
