//! The trailer a reader that goes by the cross-reference data opens a PDF
//! with, found as pdf.js finds it (`PDFDocument.startXRef`,
//! `XRef.readXRef`, `Linearization.create`): the section the last `startxref`
//! names, or in a linearized file the one after its first object. That
//! trailer, the newest, is the one pdf.js reads `/Encrypt` and `/ID` from;
//! the `/Prev` sections behind it only locate objects and are not read.
// Only the encryption readings (`decrypt`) use it.
#![cfg_attr(not(feature = "decrypt"), allow(dead_code))]

use crate::hayro::syntax::object::dict::keys::{E, H, INDEX, L, LINEARIZED, N, O, P, SIZE, T, W};
use crate::hayro::syntax::object::stream::forward_keyword;
use crate::hayro::syntax::object::{Array, Dict, Object};
use crate::hayro::syntax::reader::{Reader, ReaderContext, ReaderExt};
use crate::hayro::syntax::util::{find_needle, findr_needle};
use crate::hayro::syntax::walk::{Num, is_blank, scan_number};
use alloc::vec::Vec;

/// How far into the file pdf.js looks for the header and, in a linearized
/// file, for the end of the first object.
const WINDOW: usize = 1024;

/// Where the dictionary of the newest cross-reference section of `data` is,
/// or `None` when the section cannot be read: a reader then recovers by
/// looking at every trailer.
///
/// Only what pdf.js checks of a section is checked: the entries of a table
/// are read, the data of a cross-reference stream is not.
pub(crate) fn newest_trailer(data: &[u8], ctx: &ReaderContext<'_>) -> Option<usize> {
    let start = find_needle(&data[..data.len().min(WINDOW)], b"%PDF-").unwrap_or(0);
    let at = if is_linearized(data, start, ctx) {
        first_object_end(data, start)
    } else {
        start.checked_add(last_startxref(data)?)?
    };
    section_dict(data, at, ctx)
}

/// pdf.js's `Linearization.create`: the first object is a dictionary with a
/// positive `/Linearized`, an `/L` that is the length of the file (from its
/// header), a `/H` of two or four positive integers, positive `/O`, `/E`,
/// `/N` and `/T`, and a `/P` of 0 or more when it has one.
fn is_linearized(data: &[u8], start: usize, ctx: &ReaderContext<'_>) -> bool {
    let Some(dict) = first_object(data, start, ctx) else {
        return false;
    };
    let int = |key: &[u8], least: i64| match dict.get::<Object<'_>>(key) {
        Some(Object::Number(n)) if n.is_integer() && n.as_i64() >= least => Some(n.as_i64()),
        _ => None,
    };
    let linearized = match dict.get::<Object<'_>>(LINEARIZED) {
        Some(Object::Number(n)) => n.as_f64() > 0.0,
        _ => false,
    };
    let hints = dict.get::<Array<'_>>(H).is_some_and(|h| {
        let items: Vec<Object<'_>> = h.iter::<Object<'_>>().collect();
        matches!(items.len(), 2 | 4)
            && items
                .iter()
                .all(|n| matches!(n, Object::Number(n) if n.is_integer() && n.as_i64() > 0))
    });
    linearized
        && int(L, 1) == i64::try_from(data.len() - start).ok()
        && hints
        && [O, E, N, T].iter().all(|k| int(k, 1).is_some())
        && (!dict.contains_key(P) || int(P, 0).is_some())
}

/// The dictionary of the object that starts the file's body, `N G obj <<`.
fn first_object<'a>(data: &'a [u8], start: usize, ctx: &ReaderContext<'a>) -> Option<Dict<'a>> {
    let (_, p) = int_at(data, skip_blank(data, start))?;
    let (_, p) = int_at(data, skip_blank(data, p))?;
    let p = skip_blank(data, p);
    if !word_at(data, p, b"obj") {
        return None;
    }
    let mut r = Reader::new(data);
    r.jump(p + 3);
    r.skip_white_spaces_and_comments();
    r.read_with_context::<Dict<'_>>(ctx)
}

/// Where a linearized file's first section is: after the first `endobj`, if
/// it is within the window, white space passed over; else the start.
fn first_object_end(data: &[u8], start: usize) -> usize {
    let window = &data[start..data.len().min(start + WINDOW)];
    let Some(at) = find_needle(window, b"endobj") else {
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
    let at = findr_needle(data, b"startxref")? + b"startxref".len();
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
        core::str::from_utf8(digits).ok()?.parse::<usize>().ok()?
    };
    (!negative || value == 0).then_some(value)
}

/// Where the dictionary of the cross-reference section that starts at `at`
/// is: a table and the trailer after it, or a stream object.
fn section_dict(data: &[u8], at: usize, ctx: &ReaderContext<'_>) -> Option<usize> {
    let p = skip_blank(data, at);
    if word_at(data, p, b"xref") {
        table_trailer(data, p + b"xref".len(), ctx)
    } else {
        stream_dict(data, p, ctx)
    }
}

/// Where the dictionary of a trailer may begin: past the white space and the
/// stray closing delimiters that damage leaves after the keyword at `at`.
pub(crate) fn past_strays(data: &[u8], at: usize) -> usize {
    at + data
        .get(at..)
        .unwrap_or_default()
        .iter()
        .take_while(|b| b" \t\r\n\x0c\0)]}{>".contains(*b))
        .count()
}

/// The trailer dictionary after the subsections of a table, which are read as
/// pdf.js reads them: two integers, then that many entries of an offset, a
/// generation and an `f` or an `n`.
fn table_trailer(data: &[u8], mut p: usize, ctx: &ReaderContext<'_>) -> Option<usize> {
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
    let p = past_strays(data, p);
    let mut r = Reader::new(data);
    r.jump(p);
    r.read_with_context::<Dict<'_>>(ctx)?;
    Some(p)
}

/// Where the dictionary of a cross-reference stream is: `N G obj` and a
/// stream whose `/W` and `/Index` (or `/Size`) read as the widths and ranges
/// of entries.
fn stream_dict(data: &[u8], p: usize, ctx: &ReaderContext<'_>) -> Option<usize> {
    let (_, p) = int_at(data, p)?;
    let (_, p) = int_at(data, skip_blank(data, p))?;
    let p = skip_blank(data, p);
    if !word_at(data, p, b"obj") {
        return None;
    }
    let mut r = Reader::new(data);
    r.jump(p + 3);
    r.skip_white_spaces_and_comments();
    let at = r.offset();
    let dict = r.read_with_context::<Dict<'_>>(ctx)?;
    r.skip_white_spaces_and_comments();
    forward_keyword(&mut r)?;
    let widths = dict.get::<Array<'_>>(W).and_then(|w| {
        let items: Vec<Object<'_>> = w.iter::<Object<'_>>().collect();
        if items.len() < 3 {
            return None;
        }
        items[..3]
            .iter()
            .map(|o| match o {
                Object::Number(n) if n.is_integer() => Some(n.as_i64()),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()
    });
    let widths_ok = widths.is_some_and(|w| w.iter().all(|&n| n >= 0) && w.iter().any(|&n| n > 0));
    let whole = |o: &Object<'_>| matches!(o, Object::Number(n) if n.is_integer());
    let ranges_ok = match dict.get::<Object<'_>>(INDEX) {
        Some(Object::Array(r)) => {
            let items: Vec<Object<'_>> = r.iter::<Object<'_>>().collect();
            items.len().is_multiple_of(2) && items.iter().all(whole)
        }
        None => dict.get::<Object<'_>>(SIZE).is_some_and(|o| whole(&o)),
        _ => false,
    };
    (widths_ok && ranges_ok).then_some(at)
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
        if is_blank(b) {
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
            is_blank(b)
                || matches!(
                    b,
                    b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
                )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dict_at<'a>(data: &'a [u8], at: usize, ctx: &ReaderContext<'a>) -> Dict<'a> {
        let mut r = Reader::new(data);
        r.jump(at);
        r.read_with_context::<Dict<'_>>(ctx).unwrap()
    }

    /// A table whose subsection header is not a number, and one whose count
    /// is more than it holds, are not sections: reading them ends.
    #[test]
    fn a_table_that_is_not_one_is_not_read_for_ever() {
        let ctx = ReaderContext::dummy();
        let broken: [&[u8]; 3] = [
            b"%PDF-1.5\nxref\n(\nstartxref\n9\n%%EOF\n",
            b"%PDF-1.5\nxref\n<<\nstartxref\n9\n%%EOF\n",
            b"%PDF-1.5\nxref\n0 99999999999\n0000000000 65535 f \nstartxref\n9\n%%EOF\n",
        ];
        for data in broken {
            assert!(newest_trailer(data, &ctx).is_none());
        }
    }

    #[test]
    fn the_trailer_is_the_one_the_last_startxref_names() {
        let ctx = ReaderContext::dummy();
        let data = b"%PDF-1.5\nxref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size 1 /Marker 1 >>\n\
                     startxref\n9\n%%EOF\ntrailer\n<< /Marker 2 >>\n";
        let at = newest_trailer(data, &ctx).unwrap();
        assert_eq!(dict_at(data, at, &ctx).get::<i32>(b"Marker"), Some(1));
    }

    #[test]
    fn a_cross_reference_stream_is_read_by_its_dictionary() {
        let ctx = ReaderContext::dummy();
        let data = b"%PDF-1.5\n7 0 obj\n<< /Type /XRef /W [1 2 1] /Size 8 /Encrypt 3 0 R >>\n\
                     stream\n\nendstream\nendobj\nstartxref\n9\n%%EOF\n";
        let at = newest_trailer(data, &ctx).unwrap();
        assert!(dict_at(data, at, &ctx).contains_key(b"Encrypt"));
    }
}
