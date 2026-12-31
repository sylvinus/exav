//! Finding the objects of a file by their `N G obj` headers, as a reader that
//! cannot rely on the cross-reference data does. The numbers of a header are
//! read as pdf.js reads numbers, so that an object a viewer shows is found
//! (`5 - obj` is `5 0 obj`).

use crate::hayro::syntax::byte_reader::StreamEnding;
use crate::hayro::syntax::object::dict::keys::LENGTH;
use crate::hayro::syntax::object::stream::forward_keyword;
use crate::hayro::syntax::object::{Dict, Number, Object, ObjectIdentifier, Stream};
use crate::hayro::syntax::reader::{Reader, ReaderContext, ReaderExt};
use crate::hayro::syntax::sync::Arc;
use crate::hayro::syntax::xref::XRef;
use alloc::vec::Vec;

/// An `N G obj` header found in the bytes of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// The object number and generation.
    pub id: ObjectIdentifier,
    /// Where the header begins.
    pub start: usize,
    /// Where the body of the object begins: after `obj`.
    pub body: usize,
}

/// The most bytes (digits, a dot and the minus signs between them) one number
/// is read from. A longer one is cut there, and a header does not take it.
const MAX_NUMBER_BYTES: usize = 32;

/// What [`scan_number`] reads.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Num {
    Int(i64),
    Real(f64),
}

/// A number read by [`scan_number`].
pub(crate) struct Scanned {
    pub(crate) num: Num,
    /// Where the number ends.
    pub(crate) end: usize,
    /// The value is not the number's: it was cut at [`MAX_NUMBER_BYTES`], or
    /// its digits do not fit (they read as 0).
    pub(crate) lossy: bool,
}

/// White space as a header is looked for past it: a comment is no reason to
/// miss an `N G obj` after it on the same line.
pub(crate) fn is_blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'\x0c' | b'\x00')
}

fn skip_blank(data: &[u8], mut p: usize) -> usize {
    while data.get(p).copied().is_some_and(is_blank) {
        p += 1;
    }
    p
}

/// The number at `start`, read as pdf.js reads one (`Lexer.getNumber`):
/// - skips a `-` (a second one too) or a `+`, then any CR and LF;
/// - reads a `.` before the digits;
/// - reads 0 for a sign or a `.` that no digit follows, before white space
///   (space, tab, CR, LF), `(`, `<` or the end of the data: `5 - R` is
///   `5 0 R`, `5 - obj` is `5 0 obj`;
/// - fails on any other byte there (`None`);
/// - then reads digits, one `.`, and `-` signs among them that it ignores:
///   `5-` is 5 and `1-2` is 12;
/// - reads a value that has no fraction, or only zeros in it, as an integer.
///
/// A negative number is read as it is (`-3`); `-0` is 0. `None` as well where
/// `start` is not at a sign, a dot or a digit.
pub(crate) fn scan_number(data: &[u8], start: usize) -> Option<Scanned> {
    let at = |p: usize| data.get(p).copied();
    let mut p = start;
    let mut negative = false;
    match at(p)? {
        b'-' => {
            negative = true;
            p += 1;
            if at(p) == Some(b'-') {
                p += 1;
            }
        }
        b'+' => p += 1,
        b'.' | b'0'..=b'9' => {}
        _ => return None,
    }
    while matches!(at(p), Some(b'\n' | b'\r')) {
        p += 1;
    }
    let mut dotted = at(p) == Some(b'.');
    if dotted {
        p += 1;
    }
    if !at(p).is_some_and(|b| b.is_ascii_digit()) {
        let zero = matches!(
            at(p),
            None | Some(b' ' | b'\t' | b'\r' | b'\n' | b'(' | b'<')
        );
        return zero.then_some(Scanned {
            num: Num::Int(0),
            end: p,
            lossy: false,
        });
    }
    // The digits before the dot as an integer (`None`: too many for one), all
    // the digits as a float, and how many follow the dot.
    let mut whole = Some(0i64);
    let mut value = 0f64;
    let (mut fraction_digits, mut fraction_is_zero) = (0i32, true);
    let (mut taken, mut cut) = (0, false);
    while let Some(b) = at(p) {
        if !matches!(b, b'0'..=b'9' | b'-') && !(b == b'.' && !dotted) {
            break;
        }
        if taken == MAX_NUMBER_BYTES {
            cut = true;
            break;
        }
        taken += 1;
        p += 1;
        match b {
            b'.' => dotted = true,
            b'-' => {}
            _ => {
                let digit = b - b'0';
                value = value * 10.0 + f64::from(digit);
                if dotted {
                    fraction_digits += 1;
                    fraction_is_zero &= digit == 0;
                } else {
                    whole = whole.and_then(|w| w.checked_mul(10)?.checked_add(i64::from(digit)));
                }
            }
        }
    }
    let (num, lossy) = if fraction_is_zero {
        let n = whole.unwrap_or(0);
        (
            Num::Int(if negative { -n } else { n }),
            whole.is_none() || cut,
        )
    } else {
        let r = value / 10f64.powi(fraction_digits);
        (Num::Real(if negative { -r } else { r }), cut)
    };
    Some(Scanned { num, end: p, lossy })
}

/// A number of a header: a whole number of 0 or more that does not lose
/// digits. Returns it and where it ends.
fn header_number(data: &[u8], p: usize) -> Option<(i64, usize)> {
    let scanned = scan_number(data, p)?;
    match scanned.num {
        Num::Int(n) if n >= 0 && !scanned.lossy => Some((n, scanned.end)),
        _ => None,
    }
}

/// A search for headers. One is to be kept for a pass over a file: it holds
/// the runs of comments last passed, which any number of headers may start in.
pub struct Headers<'a> {
    data: &'a [u8],
    /// From a `%` to the first byte that is neither blank nor in a comment.
    /// Two, for the two gaps of a header.
    passed: [(usize, usize); 2],
}

impl<'a> Headers<'a> {
    /// A search of `data`.
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            passed: [(0, 0); 2],
        }
    }

    /// Passes the white space and comments a reader takes between the parts of
    /// a header.
    fn skip_gap(&mut self, p: usize) -> usize {
        let from = skip_blank(self.data, p);
        let mut at = from;
        while self.data.get(at) == Some(&b'%') {
            // The rest of a run is the same from any `%` in it.
            if let Some(&(_, end)) = self.passed.iter().find(|r| (r.0..r.1).contains(&at)) {
                at = end;
                break;
            }
            let rest = &self.data[at..];
            let line = memchr::memchr2(b'\r', b'\n', rest).unwrap_or(rest.len());
            at = skip_blank(self.data, at + line);
        }
        if at > from && self.passed[1] != (from, at) {
            self.passed = [self.passed[1], (from, at)];
        }
        at
    }

    /// The header that begins at `p`, if there is one.
    fn at(&mut self, p: usize) -> Option<Header> {
        let (number, q) = header_number(self.data, p)?;
        let number = u32::try_from(number).ok()?;
        let q = self.skip_gap(q);
        let (generation, q) = header_number(self.data, q)?;
        let q = self.skip_gap(q);
        if !self.data.get(q..)?.starts_with(b"obj") {
            return None;
        }
        Some(Header {
            id: ObjectIdentifier::new(number, i32::try_from(generation).unwrap_or(0)),
            start: p,
            body: q + 3,
        })
    }

    /// The first header at or after `from`.
    pub fn find(&mut self, from: usize) -> Option<Header> {
        let data = self.data;
        let mut pos = from;
        while pos < data.len() {
            pos = skip_blank(data, pos);
            if pos >= data.len() {
                return None;
            }
            if let Some(found) = self.at(pos) {
                return Some(found);
            }
            // Skip forward looking for a number. A header number ends the run
            // of digits, dots and minus signs it is in, so in a long run only
            // the starts within a number's length of its end are tried.
            let mut next = pos + 1;
            if matches!(data[pos], b'0'..=b'9' | b'.' | b'+' | b'-') {
                let run_end = data[pos + 1..]
                    .iter()
                    .position(|b| !matches!(b, b'0'..=b'9' | b'.' | b'-'))
                    .map_or(data.len(), |n| pos + 1 + n);
                next = next.max(run_end.saturating_sub(MAX_NUMBER_BYTES));
            }
            pos = next;
        }
        None
    }
}

/// Whether a header begins at the next token of `data[p..]`, white space
/// passed over. A reader that parses an object takes no number of such a
/// header as part of the object.
pub(crate) fn header_ahead(data: &[u8], p: usize) -> bool {
    Headers::new(data).at(skip_blank(data, p)).is_some()
}

/// The first header at or after `from`, for one search; [`Headers`] for more.
pub(crate) fn find_header(data: &[u8], from: usize) -> Option<Header> {
    Headers::new(data).find(from)
}

/// Where the first header at or after `from` begins that starts a line, or
/// follows an `endobj` or `endstream` on one; the length of `data` when there
/// is none. No dictionary of a sound file holds one.
pub(crate) fn next_line_header(data: &[u8], from: usize) -> usize {
    let mut at = from;
    let mut search = Headers::new(data);
    while let Some(header) = search.find(at) {
        let mut before = &data[..header.start];
        while let [rest @ .., b' ' | b'\t' | b'\x0c' | b'\x00'] = before {
            before = rest;
        }
        if matches!(before, [] | [.., b'\n' | b'\r'])
            || before.ends_with(b"endobj")
            || before.ends_with(b"endstream")
        {
            return header.start;
        }
        at = header.body;
    }
    data.len()
}

/// Where a walk of the objects goes on after the object of `header`, read up to
/// `end`, its stream ending as `ending` says.
///
/// An object that does not end where it says (a string left open takes the rest
/// of the file for itself, and the dictionary round it still parses) must not
/// take the objects after it. Parsing resumes after the first `endobj` or
/// `endstream`, as a reader that goes by the cross-reference table finds each of
/// them, and as one that ends a stream at its first `endstream` does. A stream
/// that does not end where its `/Length` says may also hold objects with
/// neither keyword before them: parsing resumes at the first header then.
pub(crate) fn resume_after(
    data: &[u8],
    header: &Header,
    end: usize,
    ending: StreamEnding,
) -> usize {
    let next = (ending != StreamEnding::Declared)
        .then(|| find_header(&data[..end.min(data.len())], header.body))
        .flatten()
        .map(|h| h.start);
    first_end(data, header.start, next.unwrap_or(end))
        .or(next)
        .map_or(end, |stop| stop.min(end))
}

/// How many times over a walk may read the bytes of a file again, by default.
const AGAIN_PER_BYTE: u64 = 8;
/// A shorter file is read again as one of this length may be.
const AGAIN_FLOOR: u64 = 1 << 20;
/// The `max_extracted_bytes` at which the above hold; they follow it.
const AGAIN_AT: u64 = 1 << 30;

/// The bytes a walk of the objects of a file reads again. Objects can lie
/// inside one another, each value going on to the end of the file, and to read
/// each for its own sake takes quadratic time. A sound file has no such object.
pub struct Again {
    read: u64,
    most: u64,
    refused: bool,
}

impl Again {
    /// For a file of `len` bytes: a share of `max_extracted_bytes`.
    pub fn new(len: usize, max_extracted_bytes: u64) -> Self {
        Self {
            read: 0,
            most: Self::most(len, max_extracted_bytes),
            refused: false,
        }
    }

    /// The most bytes of a file of `len` bytes that may be read again.
    pub(crate) fn most(len: usize, max_extracted_bytes: u64) -> u64 {
        if max_extracted_bytes == u64::MAX {
            return u64::MAX;
        }
        let most = u128::from((len as u64).max(AGAIN_FLOOR) * AGAIN_PER_BYTE)
            * u128::from(max_extracted_bytes)
            / u128::from(AGAIN_AT);
        u64::try_from(most).unwrap_or(u64::MAX)
    }

    /// Counts `n` bytes to be read again. False, and nothing is counted, when
    /// they are more than is left.
    pub fn take(&mut self, n: usize) -> bool {
        let read = self.read.saturating_add(n as u64);
        if read > self.most {
            self.refused = true;
            return false;
        }
        self.read = read;
        true
    }

    /// Why a part of the file was not read again, if one was not.
    pub fn refusal(&self) -> Option<alloc::string::String> {
        self.refused.then(|| {
            alloc::format!(
                "PDF values inside one another: more than {} bytes to read again, \
                 a share of --max-extracted-bytes",
                crate::grouped(usize::try_from(self.most).unwrap_or(usize::MAX))
            )
        })
    }
}

/// `resume_after` for `object`, the one of `header`: parsing resumes at the
/// first header inside its value, if there is one. A string or a comment can
/// hold a whole object, which a reader that goes by the cross-reference table
/// finds. The data of a stream is no part of the value. What is then read again
/// is counted in `again`, and parsing resumes at `end` when it is too much.
pub fn resume_after_object(
    data: &[u8],
    header: &Header,
    object: &Object<'_>,
    end: usize,
    ending: StreamEnding,
    again: &mut Again,
) -> usize {
    let resume = resume_after(data, header, end, ending);
    let value_end = match object {
        Object::Stream(stream) => {
            let dict = stream.dict().data();
            (dict.as_ptr() as usize + dict.len()).saturating_sub(data.as_ptr() as usize)
        }
        _ => end,
    };
    let resume = find_header(&data[..value_end.min(resume).min(data.len())], header.body)
        .map_or(resume, |inner| inner.start);
    // The data of a stream that ends where it says is not read again.
    let read_to = match ending {
        StreamEnding::Declared => value_end,
        _ => end,
    };
    if again.take(read_to.saturating_sub(resume)) {
        resume
    } else {
        end
    }
}

/// Where the first `endobj` or `endstream` of `data[start..end]` ends.
fn first_end(data: &[u8], start: usize, end: usize) -> Option<usize> {
    let part = &data[start.min(data.len())..end.min(data.len())];
    // One search for both words: a search for each would read on to the end of
    // the part for the word it does not hold.
    memchr::memmem::find_iter(part, b"end").find_map(|at| {
        [&b"endobj"[..], b"endstream"]
            .into_iter()
            .find(|word| part[at..].starts_with(word))
            .map(|word| start + at + word.len())
    })
}

/// Every header of `data` in file order, the text of streams included: what a
/// reader that finds objects by their headers, with no regard for where a
/// stream ends, sees.
#[cfg_attr(not(feature = "decrypt"), allow(dead_code))]
pub(crate) fn every_header(data: &[u8]) -> impl Iterator<Item = Header> + '_ {
    let mut search = Headers::new(data);
    core::iter::successors(search.find(0), move |h| search.find(h.body))
}

/// Where the object of `header` ends when it is a stream that ends where its
/// `/Length` says (see [`Stream`]). `None` when it is not a stream, or one that
/// ends elsewhere: the headers inside its data are then found too. `end` is
/// where the next header is: the dictionary of the stream is read within it.
/// `indirect` is set when the length is a reference `ctx` does not resolve.
fn stream_end<'a>(
    data: &'a [u8],
    ctx: &ReaderContext<'a>,
    header: &Header,
    end: usize,
    indirect: &mut bool,
) -> Option<usize> {
    let mut window = Reader::new(&data[..end]);
    window.jump(header.body);
    window.skip_white_spaces_and_comments();
    let dict = window.read_with_context::<Dict<'_>>(ctx)?;
    window.skip_white_spaces_and_comments();
    forward_keyword(&mut window)?;
    let mut r = Reader::new(data);
    r.jump(header.body);
    r.skip_white_spaces_and_comments();
    r.read_indirect::<Stream<'_>>(ctx)?;
    if r.stream_ending == StreamEnding::Declared {
        return Some(r.offset());
    }
    // A length named by an object that is not known yet: with an `endstream`
    // after it, the stream is taken to end there.
    let unknown = dict.get::<u32>(LENGTH).is_none()
        && dict
            .get_raw::<Number>(LENGTH)
            .is_some_and(|l| l.as_obj_ref().is_some());
    if !unknown {
        return None;
    }
    if ctx.end_mark(data, header.body).is_some() {
        return Some(r.offset());
    }
    *indirect = true;
    None
}

/// The headers of a file, and whether a stream's length named an object that
/// could not be read (see [`index`]).
pub(crate) struct Walk {
    /// Every header, in file order, up to the most asked for.
    pub(crate) headers: Vec<Header>,
    /// A stream has a `/Length` that is a reference, and a walk with the
    /// objects known would find it differently.
    pub(crate) indirect_lengths: bool,
    /// There are more headers than `headers` holds.
    pub(crate) capped: bool,
}

/// Every header of `data`, in file order, `max` of them at most. The data of a
/// stream that ends where its `/Length` says (which `xref` may have to tell) is
/// not searched for headers: it is not an object of the file.
pub(crate) fn index(data: &[u8], xref: Option<&XRef>, max: usize) -> Walk {
    let mut ctx = match xref {
        Some(xref) => ReaderContext::new(xref, false),
        None => ReaderContext::dummy(),
    };
    // Of `data`, which need not be the bytes `xref` holds.
    ctx.set_end_marks(Arc::default());
    let mut indirect_lengths = false;
    let mut capped = false;
    let mut headers = Vec::new();
    let mut search = Headers::new(data);
    let mut next = search.find(0);
    while let Some(header) = next {
        if headers.len() >= max {
            capped = true;
            break;
        }
        headers.push(header);
        // An object's dictionary ends before the next header starts, so that
        // the bytes read for each are the ones it owns.
        let following = search.find(header.body);
        let end = following.map_or(data.len(), |f| f.start);
        let resume =
            stream_end(data, &ctx, &header, end, &mut indirect_lengths).unwrap_or(header.body);
        next = match following {
            Some(f) if f.start >= resume => Some(f),
            _ => search.find(resume.max(header.body)),
        };
    }
    Walk {
        headers,
        indirect_lengths,
        capped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(src: &[u8]) -> Option<(u32, i32)> {
        find_header(src, 0).map(|h| (h.id.obj_number, h.id.gen_number))
    }

    /// Whether the finder passes over `data`, which holds no header, within
    /// 10 s.
    fn finds_nothing_in_time(data: Vec<u8>) -> bool {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(find_header(&data, 0).is_none());
        });
        rx.recv_timeout(std::time::Duration::from_secs(10))
            .expect("did not return within 10 s")
    }

    /// Every start inside a run of digits used to read to the end of the run.
    #[test]
    #[cfg_attr(target_family = "wasm", ignore = "needs a thread")]
    fn a_megabyte_of_digits_is_scanned_in_one_pass() {
        assert!(finds_nothing_in_time(vec![b'1'; 1 << 20]));
    }

    /// A minus sign inside a number does not end it, so a run of digits and
    /// minus signs is one number to the starts inside it.
    #[test]
    #[cfg_attr(target_family = "wasm", ignore = "needs a thread")]
    fn a_megabyte_of_digits_and_minus_signs_is_scanned_in_one_pass() {
        assert!(finds_nothing_in_time(b"1-".repeat(1 << 19)));
    }

    /// The end of an object is the first of the two words, and the search for it
    /// reads no further: asked again and again of a long file, it stays short.
    #[test]
    #[cfg_attr(target_family = "wasm", ignore = "needs a thread")]
    fn the_end_of_an_object_is_searched_no_further_than_it_is() {
        let mut data = b"endstream".to_vec();
        data.resize(16 << 20, b' ');
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let found = (0..100_000).all(|_| first_end(&data, 0, data.len()) == Some(9));
            let _ = tx.send(found);
        });
        let found = rx.recv_timeout(std::time::Duration::from_secs(10));
        assert_eq!(found, Ok(true), "did not return within 10 s");
    }

    /// The numbers of a header are read as pdf.js reads them: a sign or a dot
    /// with no digit after it is 0, so a viewer that goes by the
    /// cross-reference table shows `5 - obj` as `5 0 obj`.
    #[test]
    fn header_numbers_are_read_as_pdf_js_reads_them() {
        for src in [
            &b"5 - obj"[..],
            b"5 . obj",
            b"5 +0 obj",
            b"5 -- obj",
            b"5 -\r\n obj",
            b"5 -0 obj",
        ] {
            assert_eq!(
                found(src),
                Some((5, 0)),
                "{:?}",
                String::from_utf8_lossy(src)
            );
        }
        assert_eq!(found(b"5.0 2 obj"), Some((5, 2)));
        assert_eq!(found(b"+5 3 obj"), Some((5, 3)));
        // A minus sign among the digits is skipped.
        assert_eq!(found(b"5 0- obj"), Some((5, 0)));
        assert_eq!(found(b"5- 0 obj"), Some((5, 0)));
        assert_eq!(found(b"1-2 3-4 obj"), Some((12, 34)));
        // A number past 32 bits is no object number, not one cut to 32 bits.
        assert_ne!(found(b"4294967297 0 obj"), Some((1, 0)));
        // What pdf.js does not read as a whole number of 0 or more.
        for src in [
            &b"5 -1 obj"[..],
            b"5 -x obj",
            b"5 .5 obj",
            b"5 +obj",
            b"5 -/ obj",
        ] {
            assert_eq!(found(src), None, "{:?}", String::from_utf8_lossy(src));
        }
    }

    /// A reader that goes by the cross-reference table passes comments between
    /// the parts of a header.
    #[test]
    fn a_header_with_comments_in_it_is_found() {
        for src in [
            &b"5%a\n0 obj"[..],
            b"5 0 %a\r%b\n obj",
            b"5% 9 %\n %\n0%x\nobj",
        ] {
            assert_eq!(found(src), Some((5, 0)), "{:?}", str::from_utf8(src));
        }
        // One written in a comment is found too.
        assert_eq!(found(b"5% 7 0 obj\n"), Some((7, 0)));
        assert_eq!(found(b"5% 0 ob\n"), None);
    }

    /// Any number may stand before the same long run of comments.
    #[test]
    #[cfg_attr(target_family = "wasm", ignore = "needs a thread")]
    fn a_megabyte_of_comments_is_scanned_in_one_pass() {
        assert!(finds_nothing_in_time(b"1%".repeat(1 << 19)));
        assert!(finds_nothing_in_time(b"%1\n".repeat(1 << 19)));
        assert!(finds_nothing_in_time(
            [&b"1%".repeat(1 << 18)[..], b"\n5 ", &b"%1".repeat(1 << 18)].concat()
        ));
    }

    #[test]
    fn an_object_after_a_long_digit_run_is_still_found() {
        let mut data = vec![b'9'; 5000];
        data.extend_from_slice(b"\n12 3 obj\n");
        assert_eq!(found(&data), Some((12, 3)));
    }

    #[test]
    fn the_text_of_a_stream_is_not_searched_for_headers() {
        let inner = "7 0 obj << /Length 0 >> stream\nendstream endobj\n";
        let data = format!(
            "1 0 obj << /Length {} >> stream\n{inner}endstream endobj\n2 0 obj << >> endobj",
            inner.len()
        );
        let numbers: Vec<u32> = index(data.as_bytes(), None, usize::MAX)
            .headers
            .iter()
            .map(|h| h.id.obj_number)
            .collect();
        assert_eq!(numbers, [1, 2]);
    }

    #[test]
    fn a_stream_with_a_length_that_does_not_fit_ends_at_its_first_endstream() {
        let data = b"1 0 obj << /Length 999 >> stream\nab\nendstream endobj\n2 0 obj << >> endobj";
        let numbers: Vec<u32> = index(data, None, usize::MAX)
            .headers
            .iter()
            .map(|h| h.id.obj_number)
            .collect();
        assert_eq!(numbers, [1, 2]);
    }
}
