//! Email read from its place in the source: a mailbox split message by message
//! at the `From ` lines that a message follows, whatever its size, a message
//! within the buffer limit read whole by [`super::email::extract_email`] as
//! one in memory is, and a larger one, or one that parser may lose parts of,
//! read part by part, each leaf's body decoded (base64, quoted-printable) as
//! it is read and handed over as it goes.
//!
//! What a message read part by part holds is one header block at a time,
//! under the buffer limit, the boundaries of the multiparts it is in, and a
//! line piece (see [`LINE_PIECE`]); with [`Budget::set_unheld_lines`], also
//! where the body of each part lies, to hand over the lines no part holds
//! once the message has been read.
//!
//! The headers of a part are read by the parser of the in-memory reader
//! ([`super::email::part_head`]), and a delimiter is `--boundary` anywhere in
//! a line, as that parser finds it. A message attached to a message is taken
//! apart where it lies: its headers are the next header block, down to the
//! depth of the nesting setting, and so are the multiparts nested in a message.

use super::email::{
    MULTIPART_NOT_FOUND, ParseCost, PartHead, TransferEncodings, delimiter_of, extract_email,
    parse_room, part_head, too_deep, too_nested,
};
use super::email_lines::{Rest, Unheld};
use crate::source::{ByteSource, Reader};
use crate::stream::{MemberMeta, Visit, emit_entry, emit_range, emit_stream, read_whole};
use crate::text_kind::{EMAIL_HEAD, is_message};
use crate::{Budget, Entry, Format, LimitHit};
use memchr::memmem::Finder;
use std::io::{self, BufRead, BufReader, Read};
use std::ops::Range;

/// The longest piece of a line read at once, plus what is held back at its
/// end (see [`Lines::hold_for`]). A longer line is body, handed over in
/// pieces; a delimiter cut by the end of a piece is found in the next.
const LINE_PIECE: u64 = 64 * 1024;

const ENCODINGS_DISAGREE: &str =
    "email: a part whose transfer encoding headers disagree, read as one of them";

pub(crate) fn walk(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let max = budget.limits.max_buffer_bytes;
    let mbox = is_mbox(src);
    if !mbox
        && (src.as_slice().is_some() || src.len() as u64 <= max)
        && in_memory(budget, src.len())
        && ParseCost::within(src, 0, src.len(), parse_room(max))
    {
        let data = read_whole(Format::Email, src, budget)?;
        return whole_message(src, &data, 0, 0, "", budget, visit);
    }
    let len = src.len();
    let mut at = 0usize;
    let mut k = 0usize;
    while at < len {
        let (from, to, prefix) = message_at(src, mbox, at, k);
        let stopped = if (to - from) as u64 <= max
            && in_memory(budget, to - from)
            && ParseCost::within(src, from, to, parse_room(max))
        {
            let data = src.window(from, to - from);
            whole_message(src, &data, at, from, &prefix, budget, visit)?
        } else {
            by_parts(src, at, from, to, &prefix, budget, visit)?
        };
        if stopped.is_some() {
            return Ok(stopped);
        }
        at = to;
        k += 1;
    }
    Ok(None)
}

/// Whether `src` starts as a mailbox does, with a `From ` line.
fn is_mbox(src: &dyn ByteSource) -> bool {
    src.window(0, 5).as_ref() == b"From "
}

/// Whether a message of `len` bytes that is within the buffer limit may be read
/// in memory. The parser gives the offsets of the parts as 32 bits, so a message
/// whose lines no part holds are asked for, and that is longer, is read part
/// by part.
fn in_memory(budget: &Budget, len: usize) -> bool {
    !budget.unheld_lines || len as u64 <= u64::from(u32::MAX)
}

/// The message number `k` of `src`, read from `at`: where its headers start,
/// where it ends, and what the names of its members start with. A message of
/// a mailbox starts after its `From ` line and ends where the next message
/// starts (see [`next_message`]); anything else is one message.
fn message_at(src: &dyn ByteSource, mbox: bool, at: usize, k: usize) -> (usize, usize, String) {
    let len = src.len();
    if !mbox {
        return (0, len, String::new());
    }
    let from = src.find(b"\n", at, len).map_or(len, |p| p + 1);
    let to = next_message(src, from);
    (from, to.max(from), format!("mbox-{k}/"))
}

/// Where the next message of a mailbox starts after `from`: the first `From `
/// line that what follows it starts as a message does, by the scanner's own
/// test ([`is_message`]), or the end. Any other `From ` line is part of the
/// message before it. What follows a line is read up to the next `From `
/// line, so that the lines are read once in all.
fn next_message(src: &dyn ByteSource, from: usize) -> usize {
    let len = src.len();
    let line = |at: usize| {
        src.find(b"\nFrom ", at.saturating_sub(1), len)
            .map(|p| p + 1)
    };
    let mut candidate = line(from);
    while let Some(at) = candidate {
        let after = src.find(b"\n", at, len).map_or(len, |p| p + 1);
        let next = line(after);
        // Another `From ` line is how the scanner types a message too.
        if next == Some(after) {
            return at;
        }
        let end = next.unwrap_or(len).min(after.saturating_add(EMAIL_HEAD));
        if is_message(&src.window(after, end - after)) {
            return at;
        }
        candidate = next;
    }
    len
}

/// A message read into memory, `data`, taken apart there, its members' names
/// after `prefix`, or part by part when its parser may lose parts of it. `at`
/// is where it starts in `src` and `from` where `data` does: the line of a
/// mailbox that starts the message is between them.
fn whole_message(
    src: &dyn ByteSource,
    data: &[u8],
    at: usize,
    from: usize,
    prefix: &str,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let lead = src.window(at, from - at);
    let read = extract_email(data, &lead, budget, &mut |mut e: Entry, budget| {
        e.name = format!("{prefix}{}", e.name);
        emit_entry(e, budget, visit).transpose()
    })?;
    match read {
        Some(stopped) => stopped.transpose(),
        None => by_parts(src, at, from, from + data.len(), prefix, budget, visit),
    }
}

/// A line break, or none where a piece of a long line or the input ends.
#[derive(Clone, Copy, PartialEq)]
enum Brk {
    Crlf,
    Lf,
    None,
}

impl Brk {
    fn bytes(self) -> &'static [u8] {
        match self {
            Brk::Crlf => b"\r\n",
            Brk::Lf => b"\n",
            Brk::None => b"",
        }
    }
}

/// The lines of a message, a long one in pieces.
struct Lines<R> {
    r: BufReader<R>,
    /// The last piece read ended a line, so the next one starts one.
    at_start: bool,
    line: Vec<u8>,
    /// The most a piece holds.
    piece: u64,
    /// The bytes of the end of a piece that stops short of its line, kept for
    /// the next one: a delimiter cut by the end of a piece starts in them. At
    /// least the longest delimiter and what closes it.
    hold: usize,
    carry: Vec<u8>,
    /// A line given back by [`Lines::unread`], the next one read.
    back: Option<(Vec<u8>, Brk)>,
    /// Bytes handed over so far, and where the last piece started.
    pos: u64,
    last: u64,
}

impl<R: Read> Lines<R> {
    fn new(r: R) -> Self {
        Lines::at(r, 0)
    }

    /// Lines read from `r`, which starts at `pos` of the message.
    fn at(r: R, pos: u64) -> Self {
        Lines {
            r: BufReader::with_capacity(64 * 1024, r),
            at_start: true,
            line: Vec::new(),
            piece: LINE_PIECE,
            hold: 0,
            carry: Vec::new(),
            back: None,
            pos,
            last: pos,
        }
    }

    /// Read again from `r`, which starts at `pos` of the message.
    fn restart(&mut self, r: R, pos: u64) {
        *self = Lines {
            piece: self.piece,
            hold: self.hold,
            ..Lines::at(r, pos)
        };
    }

    /// Delimiters of `len` bytes, and the `--` that closes one, are found
    /// where a long line is cut.
    fn hold_for(&mut self, len: usize) {
        self.hold = self.hold.max(len + 2);
        self.piece = self.piece.max(LINE_PIECE + self.hold as u64);
    }

    /// The next line or piece of one into `self.line`, without its break;
    /// `None` at the end. The flag says it starts a line.
    fn next(&mut self) -> io::Result<Option<(Brk, bool)>> {
        if let Some((rest, brk)) = self.back.take() {
            self.line = rest;
            self.last = self.pos;
            self.at_start = brk != Brk::None;
            return Ok(Some((brk, true)));
        }
        self.line.clear();
        self.line.append(&mut self.carry);
        let want = self.piece - self.line.len() as u64;
        let n = (&mut self.r).take(want).read_until(b'\n', &mut self.line)?;
        if self.line.is_empty() {
            return Ok(None);
        }
        let start = self.at_start;
        let brk = if self.line.last() == Some(&b'\n') {
            self.line.pop();
            if self.line.last() == Some(&b'\r') {
                self.line.pop();
                Brk::Crlf
            } else {
                Brk::Lf
            }
        } else {
            Brk::None
        };
        // A piece that is full and not the end of its line.
        if brk == Brk::None && n as u64 == want && self.line.len() > self.hold {
            self.carry = self.line.split_off(self.line.len() - self.hold);
        }
        self.last = self.pos;
        self.pos += (self.line.len() + brk.bytes().len()) as u64;
        self.at_start = brk != Brk::None;
        Ok(Some((brk, start)))
    }

    /// Give back the rest of the line just read, which the next call reads
    /// as a line of its own, ended by `brk`.
    fn unread(&mut self, rest: &[u8], brk: Brk) {
        self.back = Some((rest.to_vec(), brk));
    }

    /// The delimiter in the line just read, with the length of what comes
    /// before it in the line. What follows an opening one on the line, if it
    /// is not blank, is given back to be read as the first line after it, as
    /// the parser in memory reads it.
    fn find_delimiter(&mut self, brk: Brk, stack: &[Delim]) -> Option<(End, usize)> {
        let found = delimiter(&self.line, stack)?;
        if !found.close {
            let rest = self.line[found.rest..].trim_ascii_start();
            if !rest.trim_ascii_end().is_empty() {
                let rest = rest.to_vec();
                self.unread(&rest, brk);
            }
        }
        let end = End::Delim {
            depth: found.depth,
            close: found.close,
            at: self.last + found.at as u64,
        };
        Some((end, found.at))
    }
}

/// What ended a body: the delimiter of the multipart at that depth of the
/// stack, closing it or not, starting at that offset of the message, or the
/// end of the message.
#[derive(Clone, Copy)]
enum End {
    Delim { depth: usize, close: bool, at: u64 },
    Eof,
}

/// The delimiter of a multipart: `--` and its boundary.
struct Delim {
    token: Vec<u8>,
    finder: Finder<'static>,
}

impl Delim {
    fn new(boundary: &[u8]) -> Self {
        let token = [b"--", boundary].concat();
        let finder = Finder::new(&token).into_owned();
        Delim { token, finder }
    }
}

/// A delimiter in a line: where it starts, the multipart of the stack it
/// belongs to, whether it closes it, and where what follows it starts.
struct Found {
    at: usize,
    depth: usize,
    close: bool,
    rest: usize,
}

/// The first delimiter in `line`, of the innermost multipart it names, as
/// the parser in memory finds one: `--` and the boundary anywhere in the
/// line, closing the multipart when `--` follows.
fn delimiter(line: &[u8], stack: &[Delim]) -> Option<Found> {
    let mut best: Option<Found> = None;
    for (depth, d) in stack.iter().enumerate().rev() {
        let Some(at) = d.finder.find(line) else {
            continue;
        };
        if best.as_ref().is_some_and(|b| b.at <= at) {
            continue;
        }
        let end = at + d.token.len();
        let close = line[end..].starts_with(b"--");
        best = Some(Found {
            at,
            depth,
            close,
            rest: end + if close { 2 } else { 0 },
        });
    }
    best
}

/// The delimiter `line` is, of the innermost multipart it names, as a line of
/// its own: the parser in memory reads no delimiter in a header block, so only
/// the plainest one ends it.
fn delimiter_line(line: &[u8], stack: &[Delim]) -> Option<End> {
    stack.iter().enumerate().rev().find_map(|(depth, d)| {
        delimiter_of(line, &d.token).map(|close| End::Delim {
            depth,
            close,
            at: 0,
        })
    })
}

/// Base64 as mail readers decode it, fed a piece at a time: every byte outside
/// the alphabet is skipped, and padding ends a quantum, so that pieces encoded
/// apart and joined decode as they were. The in-memory reader decodes the
/// parts its parser could not with this too.
#[derive(Default)]
pub(super) struct LenientBase64 {
    acc: u32,
    bits: u32,
}

impl LenientBase64 {
    pub(super) fn feed(&mut self, data: &[u8], out: &mut Vec<u8>) {
        for &c in data {
            let v = match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' => {
                    (self.acc, self.bits) = (0, 0);
                    continue;
                }
                _ => continue,
            };
            self.acc = (self.acc << 6) | u32::from(v);
            self.bits += 6;
            if self.bits >= 8 {
                self.bits -= 8;
                out.push((self.acc >> self.bits) as u8);
                self.acc &= (1 << self.bits) - 1;
            }
        }
    }
}

/// A transfer encoding a body is decoded from.
#[derive(Clone, Copy, PartialEq)]
enum Enc {
    Base64,
    Qp,
    Plain,
}

impl Enc {
    fn of(encodings: TransferEncodings) -> Self {
        if encodings.base64 {
            Enc::Base64
        } else if encodings.qp {
            Enc::Qp
        } else {
            Enc::Plain
        }
    }
}

impl<'l, R> Body<'l, R> {
    fn new(lines: &'l mut Lines<R>, stack: &'l [Delim], enc: Enc) -> Self {
        Body {
            lines,
            stack,
            enc,
            out: Vec::new(),
            at: 0,
            pending: Brk::None,
            end: None,
            b64: LenientBase64::default(),
        }
    }
}

/// A leaf's body, decoded as it is read, up to the delimiter that ends it.
struct Body<'l, R> {
    lines: &'l mut Lines<R>,
    stack: &'l [Delim],
    enc: Enc,
    out: Vec<u8>,
    at: usize,
    /// The break of the last line, given once the next line is known not to
    /// be a delimiter: the break before one is the delimiter's.
    pending: Brk,
    end: Option<End>,
    b64: LenientBase64,
}

impl<R: Read> Body<'_, R> {
    /// Decode the next line into `out`, or note the end of the body.
    fn fill(&mut self) -> io::Result<()> {
        let Some((brk, _)) = self.lines.next()? else {
            self.end = Some(End::Eof);
            return Ok(());
        };
        // What comes before a delimiter in its line is the body's: the break
        // before the delimiter at the start of a line is the delimiter's.
        let (brk, before) = match self.lines.find_delimiter(brk, self.stack) {
            Some((end, at)) => {
                self.end = Some(end);
                if at == 0 {
                    return Ok(());
                }
                (Brk::None, at)
            }
            None => (brk, self.lines.line.len()),
        };
        let line = &self.lines.line[..before];
        match self.enc {
            Enc::Plain => {
                self.out.extend_from_slice(self.pending.bytes());
                self.out.extend_from_slice(line);
                self.pending = brk;
            }
            Enc::Base64 => self.b64.feed(line, &mut self.out),
            Enc::Qp => {
                self.out.extend_from_slice(self.pending.bytes());
                let line = match brk {
                    Brk::None => line,
                    _ => line.trim_ascii_end(),
                };
                let (line, soft) = match line.strip_suffix(b"=") {
                    Some(l) if brk != Brk::None => (l, true),
                    _ => (line, false),
                };
                qp_decode(line, &mut self.out);
                self.pending = if soft { Brk::None } else { brk };
            }
        }
        Ok(())
    }
}

/// A whole quoted-printable body in memory, decoded as [`Body`] decodes one
/// line by line.
pub(super) fn qp_decode_body(body: &[u8], out: &mut Vec<u8>) {
    for line in body.split_inclusive(|&c| c == b'\n') {
        let Some(text) = line.strip_suffix(b"\n") else {
            // The end of the body: a CR there is a byte of it.
            qp_decode(line, out);
            continue;
        };
        let text = text.strip_suffix(b"\r").unwrap_or(text);
        let ending = &line[text.len()..];
        let text = text.trim_ascii_end();
        match text.strip_suffix(b"=") {
            Some(soft) => qp_decode(soft, out),
            None => {
                qp_decode(text, out);
                out.extend_from_slice(ending);
            }
        }
    }
}

/// Quoted-printable: `=XX` is a byte, an `=` that is not one is kept.
fn qp_decode(line: &[u8], out: &mut Vec<u8>) {
    let hex = |c: u8| (c as char).to_digit(16);
    let mut i = 0;
    while i < line.len() {
        if line[i] == b'='
            && let (Some(h), Some(l)) = (
                line.get(i + 1).and_then(|&c| hex(c)),
                line.get(i + 2).and_then(|&c| hex(c)),
            )
        {
            out.push((h * 16 + l) as u8);
            i += 3;
        } else {
            out.push(line[i]);
            i += 1;
        }
    }
}

impl<R: Read> Read for Body<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.at >= self.out.len() {
            if self.end.is_some() {
                return Ok(0);
            }
            self.out.clear();
            self.at = 0;
            self.fill()?;
        }
        let n = (self.out.len() - self.at).min(buf.len());
        buf[..n].copy_from_slice(&self.out[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

/// Read lines up to a delimiter of `stack`, or the end, dropping them: a
/// multipart's preamble and epilogue. The flag says one of them was not
/// blank.
fn skip<R: Read>(lines: &mut Lines<R>, stack: &[Delim]) -> io::Result<(End, bool)> {
    let mut text = false;
    while let Some((brk, _)) = lines.next()? {
        if let Some((end, at)) = lines.find_delimiter(brk, stack) {
            return Ok((end, text || !lines.line[..at].trim_ascii().is_empty()));
        }
        text = text || !lines.line.trim_ascii().is_empty();
    }
    Ok((End::Eof, text))
}

/// A part's header block, up to the empty line that ends it, no larger than
/// `max`; or the delimiter that came first.
fn header_block<R: Read>(
    lines: &mut Lines<R>,
    stack: &[Delim],
    max: u64,
) -> Result<(Vec<u8>, Option<End>), LimitHit> {
    let mut block = Vec::new();
    loop {
        let Some((brk, start)) = lines.next().map_err(io_hit)? else {
            return Ok((block, Some(End::Eof)));
        };
        if start && lines.line.is_empty() && brk != Brk::None {
            return Ok((block, None));
        }
        if start && let Some(end) = delimiter_line(&lines.line, stack) {
            return Ok((block, Some(end)));
        }
        block.extend_from_slice(&lines.line);
        block.extend_from_slice(brk.bytes());
        if block.len() as u64 > max {
            return Err(LimitHit::new(format!(
                "email: a header block is over the {max}-byte buffer limit"
            )));
        }
    }
}

fn too_many_headers() -> LimitHit {
    LimitHit::new(
        "email: a header block lists more than the buffer limit (--max-object-bytes) leaves \
         room to read"
            .to_string(),
    )
}

/// Whether an empty line comes before the end.
fn has_empty_line<R: Read>(lines: &mut Lines<R>) -> io::Result<bool> {
    while let Some((brk, start)) = lines.next()? {
        if start && lines.line.is_empty() && brk != Brk::None {
            return Ok(true);
        }
    }
    Ok(false)
}

fn io_hit(e: io::Error) -> LimitHit {
    LimitHit::corrupt(format!("email: {e}"))
}

/// Whether the parser of a message in memory takes this part apart as a
/// message of its own: `message/rfc822` or `message/global` that is not
/// encoded, or a part of a digest with no type.
fn is_attached_message(head: &PartHead, in_digest: bool) -> bool {
    let plain = !head.encodings.any();
    let message = matches!(head.mime.as_str(), "message/rfc822" | "message/global")
        || (head.mime.is_empty() && in_digest);
    plain && message
}

/// Where a body ends that a delimiter starting at `at` of `src` ends, no
/// earlier than `start`: before the break that comes before the delimiter when
/// it starts a line, as the parser in memory ends it. The break is the
/// delimiter's.
fn held_end(src: &dyn ByteSource, at: usize, start: usize) -> usize {
    let before = src.window(at.saturating_sub(2), at.min(2));
    let cut = match &*before {
        b if b.ends_with(b"\r\n") => 2,
        b if b.ends_with(b"\n") => 1,
        _ => 0,
    };
    at.saturating_sub(cut).max(start)
}

/// A leaf's body read part by part: where it lies in the source and how it
/// reads, for what is read from the body as a whole once the message has been.
struct Leaf {
    body: Range<usize>,
    enc: Enc,
    /// Its decoded bytes hold `begin `, which a uuencoded file starts with.
    begins: bool,
}

/// What reading a leaf gave.
struct LeafRead {
    stopped: Option<()>,
    end: End,
    begins: bool,
}

/// A reader that notes whether `begin ` went by.
struct Watch<R> {
    inner: R,
    /// The end of what was read, for one across two reads.
    held: Vec<u8>,
    begins: bool,
}

impl<R: Read> Read for Watch<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        const BEGIN: &[u8] = b"begin ";
        let n = self.inner.read(buf)?;
        if !self.begins {
            self.held.extend_from_slice(&buf[..n]);
            self.begins = memchr::memmem::find(&self.held, BEGIN).is_some();
            let drop = self.held.len().saturating_sub(BEGIN.len() - 1);
            self.held.drain(..drop);
        }
        Ok(n)
    }
}

/// A leaf read from `lines` up to a delimiter of `stack` or the end, decoded
/// from `encodings` and handed over as `meta`: what the visitor stopped the
/// walk with, and what ended the body. The body is read as it goes by, so
/// headers that disagree are reported.
fn leaf<R: Read>(
    lines: &mut Lines<R>,
    stack: &[Delim],
    encodings: TransferEncodings,
    meta: MemberMeta,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<LeafRead, LimitHit> {
    budget.count_entry()?;
    let mut meta = meta;
    if encodings.any() && encodings.disagree() {
        meta.unsupported = meta.unsupported.or(Some(ENCODINGS_DISAGREE));
    }
    let mut body = Watch {
        inner: Body::new(lines, stack, Enc::of(encodings)),
        held: Vec::new(),
        begins: false,
    };
    if let Some(t) = emit_stream(&meta, &mut body, budget, visit)? {
        return Ok(LeafRead {
            stopped: Some(t),
            end: End::Eof,
            begins: body.begins,
        });
    }
    // What the visitor left of the body, to find where it ends: decoded, and
    // charged to the scan as it is.
    if let Some(e) = crate::stream::skip_decoded(&mut body, u64::MAX, budget)?.failed {
        return Err(io_hit(e));
    }
    Ok(LeafRead {
        stopped: None,
        end: body.inner.end.unwrap_or(End::Eof),
        begins: body.begins,
    })
}

/// Why a form is not all accounted for. The first one met is reported.
const FORM_NO_DELIMITER: &str = "form: no delimiter of its boundary";
const FORM_NOT_CLOSED: &str = "form: no closing delimiter";
const FORM_NO_HEADER_END: &str = "form: a part with no end to its headers";
const FORM_AMBIGUOUS: &str =
    "form: a line that starts as a delimiter and is not one, which servers read differently";

/// The next delimiter line of a form, one at the start of a line: where it
/// starts, the break that ends it and whether it closes the form.
///
/// Unlike a mail reader's ([`delimiter`]), `--boundary` elsewhere in a line is
/// content, as it is to the servers that read forms. A line that starts with
/// it and goes on with anything else sets `ambiguous`.
fn form_delimiter<R: Read>(
    lines: &mut Lines<R>,
    token: &[u8],
    ambiguous: &mut bool,
) -> io::Result<Option<(u64, Brk, bool)>> {
    while let Some((brk, start)) = lines.next()? {
        if !start || !lines.line.starts_with(token) {
            continue;
        }
        match delimiter_of(&lines.line, token) {
            Some(close) => return Ok(Some((lines.last, brk, close))),
            None => *ambiguous = true,
        }
    }
    Ok(None)
}

/// The break that ends at `at` of `src`, before a delimiter.
fn break_before(src: &dyn ByteSource, at: usize) -> Brk {
    let before = src.window(at.saturating_sub(2), at.min(2));
    match &*before {
        b if b.ends_with(b"\r\n") => Brk::Crlf,
        b if b.ends_with(b"\n") => Brk::Lf,
        _ => Brk::None,
    }
}

/// One part of a form, `[start, end)` of `src`: its bytes as they are, and,
/// with a transfer encoding, what a reader that honours it gets of them too.
fn form_part(
    src: &dyn ByteSource,
    start: usize,
    end: usize,
    k: usize,
    head: PartHead,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    budget.count_entry()?;
    let len = end - start;
    let mut meta = MemberMeta {
        name: head
            .disposition_name
            .unwrap_or_else(|| format!("form-part-{k}")),
        comp_size: len as u64,
        size: Some(len as u64),
        ..MemberMeta::default()
    };
    let mut raw = Reader::range(src, start, end);
    let range = (start as u64, len as u64);
    if let Some(t) = emit_range(&mut meta, range, &mut raw, budget, visit)? {
        return Ok(Some(t));
    }
    if !head.encodings.any() {
        return Ok(None);
    }
    let meta = MemberMeta {
        range: None,
        size: None,
        unsupported: head.encodings.disagree().then_some(ENCODINGS_DISAGREE),
        same_member: true,
        ..meta
    };
    let mut lines = Lines::new(Reader::range(src, start, end));
    let mut decoded = Body::new(&mut lines, &[], Enc::of(head.encodings));
    emit_stream(&meta, &mut decoded, budget, visit)
}

/// The parts of a `multipart/form-data` body (RFC 7578) of `boundary`, each a
/// member whose content is the bytes between its headers and the next
/// delimiter, the break before that one left out. What keeps the parts from
/// being all of the files of the form is reported at the end.
pub(crate) fn walk_form(
    src: &dyn ByteSource,
    boundary: &[u8],
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let max = budget.limits.max_buffer_bytes;
    let len = src.len();
    let stack = [Delim::new(boundary)];
    let token = &stack[0].token;
    let mut lines = Lines::new(Reader::range(src, 0, len));
    lines.hold_for(token.len());
    let mut ambiguous = false;
    let mut flaw = None;
    let Some((_, style, mut closed)) =
        form_delimiter(&mut lines, token, &mut ambiguous).map_err(io_hit)?
    else {
        return Err(LimitHit::corrupt(FORM_NO_DELIMITER.to_string()));
    };
    let mut k = 0usize;
    while !closed {
        let (block, cut) = header_block(&mut lines, &stack, max)?;
        if let Some(end) = cut {
            flaw = flaw.or(Some(FORM_NO_HEADER_END));
            match end {
                End::Delim { close, .. } => closed = close,
                End::Eof => break,
            }
            continue;
        }
        if ParseCost::of(&block) > parse_room(max) {
            return Err(too_many_headers());
        }
        let head = part_head(&block);
        let start = lines.pos as usize;
        let found = form_delimiter(&mut lines, token, &mut ambiguous).map_err(io_hit)?;
        let end = match found {
            Some((at, _, close)) => {
                closed = close;
                let at = at as usize;
                let before = break_before(src, at);
                // A CRLF form with a bare LF before a delimiter, or the
                // reverse: not every server ends the part there.
                ambiguous |= before != Brk::None && style != Brk::None && before != style;
                held_end(src, at, start)
            }
            None => len,
        };
        if let Some(t) = form_part(src, start.min(end), end, k, head, budget, visit)? {
            return Ok(Some(t));
        }
        k += 1;
        if found.is_none() {
            break;
        }
    }
    if !closed {
        flaw = flaw.or(Some(FORM_NOT_CLOSED));
    }
    if ambiguous {
        flaw = flaw.or(Some(FORM_AMBIGUOUS));
    }
    match flaw {
        Some(why) => Err(LimitHit::corrupt(why.to_string())),
        None => Ok(None),
    }
}

/// A message in the course of being read part by part: what names its parts,
/// how many multiparts were open where it began (the delimiters of those end
/// it), and which of the [`Messages`] it is.
struct Frame {
    name: String,
    next: usize,
    base: usize,
    message: usize,
}

/// A delimiter of the multipart at `depth` of the stack, that starts at `end`
/// of the source, ends the messages that began inside it.
fn leave(frames: &mut Vec<Frame>, depth: usize, messages: &mut Messages, end: usize) {
    while frames.len() > 1 && frames.last().is_some_and(|f| f.base > depth) {
        if let Some(child) = frames.pop() {
            let parent = frames.last().map_or(0, |f| f.message);
            messages.close(child.message, parent, end);
        }
    }
}

/// What is known, as a message is read part by part, of the lines no part of
/// it holds: kept only when they are asked for ([`Budget::set_unheld_lines`]).
/// The messages are the one being read and those attached to it, in the order
/// they start; the ranges are of the source.
struct Messages {
    keep: bool,
    list: Vec<Unheld>,
}

impl Messages {
    /// A message attached to the one that is being read, called `name` and
    /// starting at `start`: its index.
    fn open(&mut self, name: &str, start: usize) -> usize {
        if !self.keep {
            return 0;
        }
        self.list.push(Unheld::attached(name, start..start));
        self.list.len() - 1
    }

    /// The body of a part of `message` lies in `range`.
    fn hold(&mut self, message: usize, range: Range<usize>) {
        if self.keep {
            self.list[message].held.push(range);
        }
    }

    /// The message `child` ends at `end`: it is not the lines of `parent`, the
    /// message it is attached to.
    fn close(&mut self, child: usize, parent: usize, end: usize) {
        if !self.keep {
            return;
        }
        let region = &mut self.list[child].region;
        region.end = end.max(region.start);
        let region = region.clone();
        self.list[parent].held.push(region);
    }

    /// Every message still open ends at `end`.
    fn close_all(&mut self, frames: &mut Vec<Frame>, end: usize) {
        while frames.len() > 1 {
            if let Some(child) = frames.pop() {
                let parent = frames.last().map_or(0, |f| f.message);
                self.close(child.message, parent, end);
            }
        }
    }
}

/// A message past the buffer limit, `[from, to)` of `src`, read part by part.
/// Its leaves are named `email-part-N` after `prefix`, N counting every part
/// in the order they come, multiparts too; those of a message attached to
/// it, `email-part-N-M`.
///
/// A multipart that is not taken apart is a leaf, and says so: one with no
/// boundary that can be read, and one whose delimiter never comes before the
/// end or the delimiter of the multipart around it. A message attached to the
/// message is taken apart down to the nesting setting, as one in memory is,
/// and so are the multiparts open at once in one message (a deeper one is a
/// limit stop); one with no end to its headers before the next delimiter is a
/// text part, as there.
///
/// With [`Budget::set_unheld_lines`] the lines no part holds follow, a member
/// for each message; `at` is where the first starts (`from`, or the line of a
/// mailbox before it).
fn by_parts(
    src: &dyn ByteSource,
    at: usize,
    from: usize,
    to: usize,
    prefix: &str,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let mut messages = Messages {
        keep: budget.unheld_lines,
        list: vec![Unheld::first(prefix, at..to)],
    };
    let mut bodies = Vec::new();
    let stopped = read_parts(
        src,
        from,
        to,
        prefix,
        &mut messages,
        &mut bodies,
        budget,
        visit,
    )?;
    if stopped.is_some() {
        return Ok(stopped);
    }
    if let Some(t) = yenc_attachments(src, &bodies, budget, visit)? {
        return Ok(Some(t));
    }
    #[cfg(feature = "uuencode")]
    if let Some(t) = uuencoded(src, &bodies, budget, visit)? {
        return Ok(Some(t));
    }
    if !messages.keep {
        return Ok(None);
    }
    for message in messages.list {
        let meta = message.meta();
        let mut rest = Rest::new(src, &[], message.region, message.held);
        if rest.is_empty() {
            continue;
        }
        budget.count_entry()?;
        if let Some(t) = emit_stream(&meta, &mut rest, budget, visit)? {
            return Ok(Some(t));
        }
    }
    Ok(None)
}

/// The files uuencoded into the text of the parts `bodies`, each part decoded
/// again from where it lies.
#[cfg(feature = "uuencode")]
fn uuencoded(
    src: &dyn ByteSource,
    bodies: &[Leaf],
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    for leaf in bodies.iter().filter(|l| l.begins) {
        let mut lines = Lines::new(Reader::range(src, leaf.body.start, leaf.body.end));
        let mut text = BufReader::new(Body::new(&mut lines, &[], leaf.enc));
        let mut sink = |entry: Entry, budget: &mut Budget| match emit_entry(entry, budget, visit) {
            Ok(stopped) => stopped.map(Ok),
            Err(hit) => Some(Err(hit)),
        };
        if let Some(stopped) = super::uuencode::extract_uuencode(&mut text, budget, &mut sink)? {
            return stopped.map(Some);
        }
    }
    Ok(None)
}

/// The yEnc files of the part `bodies` of one message, each a range of `src`
/// read whole, decoded when it has a transfer encoding. One past the object
/// limit is not, which is said when it holds any.
fn yenc_attachments(
    src: &dyn ByteSource,
    bodies: &[Leaf],
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let max = budget.limits.max_buffer_bytes;
    let mut yenc = super::yenc::Collector::default();
    // `begins` holds for a yEnc file too: its first line starts `=ybegin `.
    for Leaf { body, enc, .. } in bodies.iter().filter(|l| l.begins) {
        if body.len() as u64 <= max {
            if *enc == Enc::Plain {
                yenc.add(&src.window(body.start, body.len()), budget);
                continue;
            }
            // Neither encoding decodes to more than it takes.
            let mut lines = Lines::new(Reader::range(src, body.start, body.end));
            let mut text = Vec::new();
            Body::new(&mut lines, &[], *enc)
                .read_to_end(&mut text)
                .map_err(io_hit)?;
            yenc.add(&text, budget);
        } else if *enc != Enc::Plain || src.find(b"=ybegin ", body.start, body.end).is_some() {
            budget.skip(format_args!(
                "yEnc attachment in a part past --max-object-bytes {max}"
            ));
        }
    }
    for entry in yenc.finish(budget)? {
        if let Some(t) = crate::stream::emit_entry(entry, budget, visit)? {
            return Ok(Some(t));
        }
    }
    Ok(None)
}

/// The parts of the message [`by_parts`] reads, handed over as they are read,
/// the places of their bodies noted in `messages` and `bodies`.
#[allow(clippy::too_many_arguments)]
fn read_parts(
    src: &dyn ByteSource,
    from: usize,
    to: usize,
    prefix: &str,
    messages: &mut Messages,
    bodies: &mut Vec<Leaf>,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let max = budget.limits.max_buffer_bytes;
    let nesting = budget.limits.max_recursion as usize;
    let mut lines = Lines::new(Reader::range(src, from, to));
    let mut stack: Vec<Delim> = Vec::new();
    // For each multipart of the stack, whether it is a digest.
    let mut digest: Vec<bool> = Vec::new();
    let mut frames = vec![Frame {
        name: format!("{prefix}email-part"),
        next: 0,
        base: 0,
        message: 0,
    }];
    // The header block of a message that is attached, already read.
    let mut ahead: Option<Vec<u8>> = None;
    loop {
        let (block, cut) = match ahead.take() {
            Some(block) => (block, None),
            None => match header_block(&mut lines, &stack, max) {
                // The message's own header block, and no empty line in all of
                // it: a text that starts as a message does. It has no body to
                // take apart, and its bytes are read where they lie.
                Err(e) if !e.is_corrupt() && stack.is_empty() && frames[0].next == 0 => {
                    if has_empty_line(&mut lines).map_err(io_hit)? {
                        return Err(e);
                    }
                    return Ok(None);
                }
                read => read?,
            },
        };
        if ParseCost::of(&block) > parse_room(max) {
            // As above, a text that starts as a message does.
            if matches!(cut, Some(End::Eof)) && stack.is_empty() && frames[0].next == 0 {
                return Ok(None);
            }
            return Err(too_many_headers());
        }
        let mut head = part_head(&block);
        drop(block);
        let frame = frames.last_mut().expect("the message itself");
        let name = format!("{}-{}", frame.name, frame.next);
        frame.next += 1;
        let frame_message = frame.message;
        // Only a digest of this message types a part as one.
        let in_digest = digest.last() == Some(&true) && stack.len() > frame.base;
        // The multiparts of this message that are open.
        let open = stack.len().saturating_sub(frame.base);
        if cut.is_none() && is_attached_message(&head, in_digest) {
            if frames.len() > nesting {
                return Err(too_deep(nesting));
            }
            let body_at = lines.pos;
            match header_block(&mut lines, &stack, max) {
                Ok((inner, None)) => {
                    let message = messages.open(&name, from + body_at as usize);
                    frames.push(Frame {
                        name,
                        next: 0,
                        base: stack.len(),
                        message,
                    });
                    ahead = Some(inner);
                    continue;
                }
                Err(e) if e.is_corrupt() => return Err(e),
                // No end to its headers before a delimiter or the buffer
                // limit: the parser in memory reads its bytes as a text
                // part, and so is it, from the start.
                _ => lines.restart(Reader::range(src, from + body_at as usize, to), body_at),
            }
        }
        let multipart = head.is_multipart();
        let mut end = match cut {
            Some(end) => end,
            None if multipart && head.boundary.is_some() => {
                if open >= nesting {
                    return Err(too_nested(nesting));
                }
                let boundary = head.boundary.take().unwrap_or_default();
                let delim = Delim::new(&boundary);
                lines.hold_for(delim.token.len());
                stack.push(delim);
                digest.push(head.mime == "multipart/digest");
                let body_at = lines.pos;
                let (end, text) = skip(&mut lines, &stack).map_err(io_hit)?;
                let own = matches!(end, End::Delim { depth, .. } if depth + 1 == stack.len());
                if text && !own {
                    // The delimiter of this multipart never came: what was
                    // read is its body, read again from where it lies.
                    let body_end = match end {
                        End::Eof => lines.pos,
                        End::Delim { at, .. } => at,
                    }
                    .clamp(body_at, (to - from) as u64);
                    let (a, b) = (from + body_at as usize, from + body_end as usize);
                    let held_to = match end {
                        End::Delim { .. } => held_end(src, b, a),
                        End::Eof => b,
                    };
                    messages.hold(frame_message, a..held_to);
                    let mut again = Lines::at(Reader::range(src, a, b), body_at);
                    let meta = MemberMeta {
                        name,
                        unsupported: Some(MULTIPART_NOT_FOUND),
                        ..MemberMeta::default()
                    };
                    let read = leaf(&mut again, &[], head.encodings, meta, budget, visit)?;
                    if read.stopped.is_some() {
                        return Ok(read.stopped);
                    }
                    bodies.push(Leaf {
                        body: a..b,
                        enc: Enc::of(head.encodings),
                        begins: read.begins,
                    });
                }
                end
            }
            None => {
                let meta = MemberMeta {
                    name,
                    unsupported: multipart.then_some(MULTIPART_NOT_FOUND),
                    ..MemberMeta::default()
                };
                let body_at = lines.pos;
                let read = leaf(&mut lines, &stack, head.encodings, meta, budget, visit)?;
                if read.stopped.is_some() {
                    return Ok(read.stopped);
                }
                let start = from + body_at as usize;
                let held_to = match read.end {
                    End::Delim { at, .. } => held_end(src, from + at as usize, start),
                    End::Eof => from + lines.pos as usize,
                };
                messages.hold(frame_message, start..held_to);
                bodies.push(Leaf {
                    body: start..held_to,
                    enc: Enc::of(head.encodings),
                    begins: read.begins,
                });
                read.end
            }
        };
        // A closing delimiter ends its multipart; what follows, up to a
        // delimiter of the one around it, is its epilogue.
        loop {
            match end {
                End::Eof => {
                    messages.close_all(&mut frames, to);
                    return Ok(None);
                }
                End::Delim {
                    depth,
                    close: false,
                    at,
                } => {
                    stack.truncate(depth + 1);
                    digest.truncate(depth + 1);
                    leave(
                        &mut frames,
                        depth,
                        messages,
                        held_end(src, from + at as usize, 0),
                    );
                    break;
                }
                End::Delim {
                    depth,
                    close: true,
                    at,
                } => {
                    stack.truncate(depth);
                    digest.truncate(depth);
                    leave(
                        &mut frames,
                        depth,
                        messages,
                        held_end(src, from + at as usize, 0),
                    );
                    if stack.is_empty() {
                        messages.close_all(&mut frames, to);
                        return Ok(None);
                    }
                    end = skip(&mut lines, &stack).map_err(io_hit)?.0;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Limits;

    /// A quoted-printable body decodes the same in memory and line by line,
    /// whatever ends it: only a line break makes a last `=` a soft break.
    #[test]
    fn both_readers_decode_the_end_of_a_quoted_printable_body_alike() {
        for (body, want) in [
            (&b"a=\r\nb"[..], &b"ab"[..]),
            (b"a=\nb", b"ab"),
            (b"a=\r", b"a=\r"),
            (b"a=", b"a="),
            (b"a \r", b"a \r"),
            (b"a =3D", b"a ="),
        ] {
            let mut held = Vec::new();
            qp_decode_body(body, &mut held);
            let mut lines = Lines::new(body);
            let mut read = Vec::new();
            Body::new(&mut lines, &[], Enc::Qp)
                .read_to_end(&mut read)
                .unwrap();
            assert_eq!(held, want, "in memory, {body:?}");
            assert_eq!(read, want, "line by line, {body:?}");
        }
    }

    /// The parser keeps many times what a list of tiny headers takes. One with
    /// more than the buffer limit has room for is not given to it: with a body
    /// it is a limit stop, and without one it is a text.
    #[test]
    fn a_message_of_too_many_headers_is_not_parsed() {
        let run = |file: &[u8]| {
            let limits = Limits {
                max_buffer_bytes: 1 << 20,
                ..Limits::default()
            };
            let mut names = Vec::new();
            let mut visit = |meta: &MemberMeta, _: Option<crate::Member<'_>>, _: &mut Budget| {
                names.push(meta.name.clone());
                None
            };
            let end = walk(&file, &mut Budget::new(limits), &mut visit);
            (end.map_err(|e| e.is_corrupt()), names)
        };
        let headers = b"X:\n".repeat(200_000);
        let start = &b"From: a\nSubject: b\n"[..];
        let message = [start, &headers, b"\nbody\n"].concat();
        assert_eq!(run(&message), (Err(false), vec![]));
        assert_eq!(run(&[start, &headers].concat()), (Ok(None), vec![]));
        // The commas of a body are no list of the parser's: it is read.
        let commas = [start, b"\n", &b",\n".repeat(400_000)[..]].concat();
        assert_eq!(run(&commas), (Ok(None), vec!["email-part-0".to_string()]));

        assert_eq!(ParseCost::of(&b"X: a: b\n".repeat(10)), 4000);
        assert_eq!(ParseCost::of(&b"QUJDRA==\n".repeat(10)), 0);
        assert_eq!(ParseCost::of(b"\n------a\n"), 400);
    }

    /// The parser gives offsets of 32 bits: a message longer than that is read
    /// part by part when its lines no part holds are asked for, and not else.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn a_message_the_parser_cannot_place_is_read_part_by_part_when_its_lines_are_asked_for() {
        let len = u32::MAX as usize + 1;
        let mut budget = Budget::new(Limits::default());
        assert!(in_memory(&budget, len));
        assert!(in_memory(&budget, len - 1));
        budget.set_unheld_lines(true);
        assert!(!in_memory(&budget, len));
        assert!(in_memory(&budget, len - 1));
    }
}
