#![allow(unused_imports)]
use super::email_lines::{Rest, Unheld};
use crate::source::ByteSource;
use crate::*;
use mail_parser::{
    Encoding, Header, HeaderName, Message, MessageParser, MessagePart, MimeHeaders, PartType,
};
use std::borrow::Cow;
use std::collections::HashSet;
use std::io::{BufReader, Cursor, Read, Seek, Write};
use std::ops::{Deref, Range};

/// The stop for messages attached to messages more than `depth` deep, where
/// `depth` is the nesting setting (`Limits::max_recursion`).
pub(super) fn too_deep(depth: usize) -> LimitHit {
    LimitHit::of_kind(
        LimitKind::MaxRecursion,
        format!("email: messages attached to messages more than {depth} deep"),
    )
}

/// The stop for more than `depth` multiparts open at once in one message,
/// where `depth` is the nesting setting (`Limits::max_recursion`).
pub(super) fn too_nested(depth: usize) -> LimitHit {
    LimitHit::of_kind(
        LimitKind::MaxRecursion,
        format!("email: multiparts nested in multiparts more than {depth} deep"),
    )
}

/// The most multiparts open at once in `parts`, the parts of one message: the
/// longest chain of them from the first part down.
fn multipart_depth(parts: &[MessagePart<'_>]) -> usize {
    let mut deepest = 0;
    let mut todo = vec![(0usize, 1usize)];
    while let Some((i, open)) = todo.pop() {
        if let Some(PartType::Multipart(children)) = parts.get(i).map(|p| &p.body) {
            deepest = deepest.max(open);
            // A part's children come after it, so the walk ends.
            todo.extend(
                children
                    .iter()
                    .filter_map(|&c| usize::try_from(c).ok())
                    .filter(|&c| c > i)
                    .map(|c| (c, open + 1)),
            );
        }
    }
    deepest
}

/// A parsed message that is taken apart without recursion when it is dropped.
/// A message holds the messages attached to it, and dropping a chain of them
/// one inside the other takes a frame of the stack for each: 40,000 levels is
/// a 1.4 MB file.
struct Parsed<'a>(Option<Message<'a>>);

impl<'a> Deref for Parsed<'a> {
    type Target = Message<'a>;
    fn deref(&self) -> &Message<'a> {
        self.0.as_ref().expect("held until dropped")
    }
}

impl Drop for Parsed<'_> {
    fn drop(&mut self) {
        let mut pending: Vec<Message<'_>> = self.0.take().into_iter().collect();
        while let Some(mut msg) = pending.pop() {
            for part in &mut msg.parts {
                if let PartType::Message(inner) =
                    std::mem::replace(&mut part.body, PartType::Binary(Default::default()))
                {
                    pending.push(inner);
                }
            }
        }
    }
}

/// Why a multipart that was not taken apart is reported.
pub const MULTIPART_NOT_FOUND: &str =
    "email: multipart whose parts were not found, its body read as one part";

/// A leaf of a message: its name, its part, its bytes, and the bytes its
/// part's offsets are in.
type Leaf<'a> = (String, &'a MessagePart<'a>, &'a [u8], &'a [u8]);

/// What the `Content-Transfer-Encoding` headers of a part name. Mail readers
/// pass over what comes around the token, and do not agree on which of two
/// headers counts, so every encoding named is one the part may be read in.
#[derive(Clone, Copy, Default)]
pub(super) struct TransferEncodings {
    pub base64: bool,
    pub qp: bool,
    /// A header names something else: `7bit`, `binary`, an unknown token.
    pub other: bool,
}

impl TransferEncodings {
    /// Whether the part is to be decoded.
    pub fn any(self) -> bool {
        self.base64 || self.qp
    }

    /// Whether the headers name different things.
    pub fn disagree(self) -> bool {
        u8::from(self.base64) + u8::from(self.qp) + u8::from(self.other) > 1
    }
}

/// The first token of a header value: after white space, control bytes, quotes,
/// separators and comments, up to the next of them.
fn first_token(value: &[u8]) -> &[u8] {
    let in_token =
        |c: u8| c.is_ascii_graphic() && !matches!(c, b'"' | b'\'' | b'(' | b')' | b';' | b',');
    let mut comments = 0usize;
    let mut at = 0;
    while let Some(&c) = value.get(at) {
        match c {
            b'(' => comments += 1,
            b')' => comments = comments.saturating_sub(1),
            b'\\' if comments > 0 => at += 1,
            c if comments == 0 && in_token(c) => break,
            _ => {}
        }
        at += 1;
    }
    let rest = value.get(at..).unwrap_or_default();
    let len = rest.iter().position(|&c| !in_token(c));
    &rest[..len.unwrap_or(rest.len())]
}

/// The transfer encodings `headers` name, `raw` being the bytes their offsets
/// are in. Read from the bytes and from the parser's text, which decodes an
/// encoded word.
pub(super) fn transfer_encodings(headers: &[Header<'_>], raw: &[u8]) -> TransferEncodings {
    let mut found = TransferEncodings::default();
    let named = headers
        .iter()
        .filter(|h| h.name == HeaderName::ContentTransferEncoding);
    for header in named {
        let bytes = usize::try_from(header.offset_start)
            .ok()
            .zip(usize::try_from(header.offset_end).ok())
            .and_then(|(from, to)| raw.get(from..to));
        let text = header.value.as_text().map(str::as_bytes);
        for value in [bytes, text].into_iter().flatten() {
            let token = first_token(value);
            if token.eq_ignore_ascii_case(b"base64") {
                found.base64 = true;
            } else if token.eq_ignore_ascii_case(b"quoted-printable") {
                found.qp = true;
            } else if !token.is_empty() {
                found.other = true;
            }
        }
    }
    found
}

/// The body of `part` in each encoding its headers name that the parser did
/// not decode it from. `raw` is the bytes its offsets are in. A body the parser
/// could not decode as base64 is decoded as far as it goes, as the streamed
/// reader decodes it (`LenientBase64`).
fn decode_again(part: &MessagePart<'_>, raw: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let named = transfer_encodings(&part.headers, raw);
    let wanted = [
        ("decoded", named.base64 && part.encoding != Encoding::Base64),
        (
            "unquoted",
            named.qp && part.encoding != Encoding::QuotedPrintable,
        ),
    ];
    if wanted.iter().all(|w| !w.1) {
        return Vec::new();
    }
    let body = raw.get(body_range(part)).unwrap_or_default();
    wanted
        .into_iter()
        .filter(|w| w.1)
        .map(|(suffix, _)| {
            let mut out = Vec::with_capacity(body.len());
            match suffix {
                "decoded" => super::email_stream::LenientBase64::default().feed(body, &mut out),
                _ => super::email_stream::qp_decode_body(body, &mut out),
            }
            (suffix, out)
        })
        .collect()
}

/// The bytes of `part`, its transfer encoding undone, where the parser gives
/// others. It makes text of every part whose type is text, whatever the part
/// holds: bytes that are not of its charset are replaced. It drops the last
/// bytes of base64 without its padding. `raw` is the bytes its offsets are in.
fn own_bytes<'a>(part: &MessagePart<'_>, raw: &'a [u8]) -> Option<Cow<'a, [u8]>> {
    let body = raw.get(body_range(part))?;
    let decoded = || {
        let mut out = Vec::new();
        match part.encoding {
            Encoding::None => return Cow::Borrowed(body),
            Encoding::Base64 => {
                super::email_stream::LenientBase64::default().feed(body, &mut out);
            }
            Encoding::QuotedPrintable => super::email_stream::qp_decode_body(body, &mut out),
        }
        Cow::Owned(out)
    };
    match &part.body {
        PartType::Text(t) | PartType::Html(t) => {
            // The parser ends lines its own way, and gives a later end to a
            // message of no part than to its text.
            let own = decoded();
            let printed = |b: &&u8| !b.is_ascii_whitespace();
            let same = own.starts_with(t.as_bytes())
                || own
                    .iter()
                    .filter(printed)
                    .eq(t.as_bytes().iter().filter(printed));
            (!same).then_some(own)
        }
        PartType::Binary(b) | PartType::InlineBinary(b)
            if part.encoding == Encoding::Base64 && body.trim_ascii_end().last() != Some(&b'=') =>
        {
            let own = decoded();
            (own.len() > b.len()).then_some(own)
        }
        _ => None,
    }
}

/// Whether the text the parser makes of `part` is from a charset of its own.
fn has_charset(part: &MessagePart<'_>) -> bool {
    matches!(part.body, PartType::Text(_) | PartType::Html(_))
        && part
            .content_type()
            .and_then(|ct| ct.attribute("charset"))
            .is_some_and(|c| {
                !c.eq_ignore_ascii_case("utf-8") && !c.eq_ignore_ascii_case("us-ascii")
            })
}

/// Whether a leaf calls itself a multipart: the parser found no delimiter of
/// its boundary, or no boundary, and left its body as one part.
fn is_lost_multipart(part: &MessagePart<'_>) -> bool {
    part.content_type()
        .is_some_and(|ct| ct.ctype().eq_ignore_ascii_case("multipart"))
}

/// The delimiter line of `token` (`--boundary`) that `line` is, as a line of
/// its own: `Some(false)` for an opening one, `Some(true)` for the closing one.
/// The parser reads no delimiter in a header block, so only the plainest one
/// ends it.
pub(super) fn delimiter_of(line: &[u8], token: &[u8]) -> Option<bool> {
    match line.trim_ascii_end().strip_prefix(token)? {
        b"" => Some(false),
        b"--" => Some(true),
        _ => None,
    }
}

/// The lines of an attached message `part` that the parser read as header
/// lines for want of the empty line that ends them, and dropped those with no
/// colon: its bytes up to the delimiter of one of `boundaries` that comes
/// before any empty line, or to its end. `None` when its headers end by an
/// empty line, or it is encoded (read from the decoded bytes). `raw` is the
/// bytes the offsets of `part` are in (`Message::raw_message`, the field: the
/// method gives the part of them that the message spans).
fn unended_message<'a>(
    raw: &'a [u8],
    part: &MessagePart<'_>,
    boundaries: &[Vec<u8>],
) -> Option<&'a [u8]> {
    if transfer_encodings(&part.headers, raw).any() {
        return None;
    }
    let from = usize::try_from(part.raw_body_offset()).ok()?;
    let to = usize::try_from(part.raw_end_offset()).ok()?.min(raw.len());
    let body = raw.get(from..to)?;
    let mut at = 0;
    for line in body.split_inclusive(|&c| c == b'\n') {
        let text = line.strip_suffix(b"\n").unwrap_or(line);
        let text = text.strip_suffix(b"\r").unwrap_or(text);
        if text.is_empty() && line.ends_with(b"\n") {
            return None;
        }
        if boundaries.iter().any(|b| delimiter_of(text, b).is_some()) {
            break;
        }
        at += line.len();
    }
    let kept = &body[..at];
    let kept = kept.strip_suffix(b"\n").unwrap_or(kept);
    let kept = kept.strip_suffix(b"\r").unwrap_or(kept);
    (!kept.is_empty()).then_some(kept)
}

/// A message of the mail whose lines no part holds are wanted: the bytes its
/// ranges are in (`None`: those the parser read, which a message attached as it
/// lies shares; `Some`: the decoded bytes of one that was encoded), and the
/// message.
struct Seen<'a> {
    own: Option<&'a [u8]>,
    message: Unheld,
}

/// Where the body of `part` lies in the bytes its offsets are in.
fn body_range(part: &MessagePart<'_>) -> Range<usize> {
    let at = |n: u32| usize::try_from(n).unwrap_or(usize::MAX);
    at(part.raw_body_offset())..at(part.raw_end_offset())
}

/// The leaves of `msg` and of the messages attached to it, in order, named by
/// where they are: `email-part-3` and, in the message that is part 3,
/// `email-part-3-0`. An attached message whose headers have no end before a
/// delimiter is also a leaf of its own, its lines as they stand: the parser
/// drops those of them that are not header lines. With them, the messages: the
/// one that is `msg` first, then each attached one, in the same order.
fn leaves<'a>(
    msg: &'a Message<'_>,
    depth: usize,
) -> Result<(Vec<Leaf<'a>>, Vec<Seen<'a>>), LimitHit> {
    let mut out = vec![];
    if multipart_depth(&msg.parts) > depth {
        return Err(too_nested(depth));
    }
    let tokens: Vec<Vec<u8>> = boundaries(msg)
        .iter()
        .map(|b| [b"--", b.as_bytes()].concat())
        .collect();
    let mut seen = vec![Seen {
        own: None,
        message: Unheld::first("", 0..msg.raw_message.len()),
    }];
    // The parts being read, the name of the message they belong to, the next
    // one to read, the bytes of the message, and which of `seen` it is.
    type Level<'a, 'b> = (&'a [MessagePart<'b>], String, usize, &'a [u8], usize);
    let mut stack: Vec<Level<'_, '_>> = vec![(
        &msg.parts,
        "email-part".to_string(),
        0,
        msg.raw_message.as_ref(),
        0,
    )];
    while let Some((parts, name, i, raw, owner)) = stack.pop() {
        let Some(part) = parts.get(i) else { continue };
        stack.push((parts, name.clone(), i + 1, raw, owner));
        let leaf = format!("{name}-{i}");
        match &part.body {
            PartType::Text(t) | PartType::Html(t) => {
                seen[owner].message.held.push(body_range(part));
                out.push((leaf, part, t.as_bytes(), raw));
            }
            PartType::Binary(b) | PartType::InlineBinary(b) => {
                seen[owner].message.held.push(body_range(part));
                out.push((leaf, part, b.as_ref(), raw));
            }
            PartType::Message(inner) => {
                if stack.len() > depth {
                    return Err(too_deep(depth));
                }
                if multipart_depth(&inner.parts) > depth {
                    return Err(too_nested(depth));
                }
                // Attached as it lies, the message is in the bytes of the one
                // it is attached to; encoded, it has bytes of its own.
                let body = body_range(part);
                let (own, region) = match inner.raw_message.len() == raw.len() {
                    true => (seen[owner].own, body.clone()),
                    false => (Some(inner.raw_message.as_ref()), 0..inner.raw_message.len()),
                };
                seen[owner].message.held.push(body.clone());
                let mut attached = Seen {
                    own,
                    message: Unheld::attached(&leaf, region),
                };
                if let Some(lines) = unended_message(raw, part, &tokens) {
                    attached
                        .message
                        .held
                        .push(body.start..body.start + lines.len());
                    out.push((leaf.clone(), part, lines, raw));
                } else if transfer_encodings(&part.headers, raw).any() {
                    // The parser read the encoded lines as a message: they are
                    // a part too, decoded with the others.
                    let lines = raw.get(body.clone()).unwrap_or_default();
                    out.push((leaf.clone(), part, lines, raw));
                }
                seen.push(attached);
                stack.push((
                    &inner.parts,
                    leaf,
                    0,
                    inner.raw_message.as_ref(),
                    seen.len() - 1,
                ));
            }
            // The parts of a multipart are the ones after it.
            PartType::Multipart(_) => {}
        }
    }
    Ok((out, seen))
}

/// The boundaries of the multiparts in `msg` and in the messages attached to
/// it, outer first. A multipart the parser found no delimiter of is a leaf,
/// not one of them: closing it would give it a delimiter and no parts.
fn boundaries(msg: &Message<'_>) -> Vec<String> {
    let mut out = Vec::new();
    let mut pending: Vec<&Message<'_>> = vec![msg];
    while let Some(m) = pending.pop() {
        for part in &m.parts {
            if matches!(part.body, PartType::Multipart(_))
                && let Some(b) = part.content_type().and_then(|ct| ct.attribute("boundary"))
            {
                out.push(b.to_string());
            }
            if let PartType::Message(inner) = &part.body {
                pending.push(inner);
            }
        }
    }
    out
}

/// Whether the whole body of `msg`, or of a message attached to it, is an
/// attached message as it lies. The delimiter that ends several messages at
/// once ends only the innermost for the parser (mail-parser 0.11.9), which
/// then takes the parts of one message for those of another and drops some.
fn is_message_in_message(msg: &Message<'_>) -> bool {
    let mut pending = vec![msg];
    while let Some(m) = pending.pop() {
        // By its headers: an empty one is given as a text.
        let attached = m.parts.first().is_some_and(|p| {
            matches!(p.encoding, Encoding::None)
                && p.content_type().is_some_and(|ct| {
                    ct.ctype().eq_ignore_ascii_case("message")
                        && ct.subtype().is_some_and(|s| {
                            s.eq_ignore_ascii_case("rfc822") || s.eq_ignore_ascii_case("global")
                        })
                })
        });
        if attached {
            return true;
        }
        pending.extend(m.parts.iter().filter_map(|p| match &p.body {
            PartType::Message(inner) => Some(inner),
            _ => None,
        }));
    }
    false
}

/// The closing delimiters a message lacks: a multipart that is cut short, or
/// that its writer never closed, has its last part dropped by the parser, and
/// a mail reader shows that part. Inner multiparts are closed first.
fn missing_closings(msg: &Message<'_>, data: &[u8]) -> Vec<u8> {
    let boundaries = boundaries(msg);
    // One pass over the lines for all of them: a search for each boundary in
    // turn reads the whole message once per multipart.
    let wanted: HashSet<&[u8]> = boundaries.iter().map(String::as_bytes).collect();
    let mut closed: HashSet<&[u8]> = HashSet::new();
    for line in data.split(|&c| c == b'\n') {
        crate::work::note(crate::work::Work::EmailLines, 1);
        if let Some(b) = line
            .trim_ascii_end()
            .strip_prefix(b"--")
            .and_then(|l| l.strip_suffix(b"--"))
            && wanted.contains(b)
        {
            closed.insert(b);
        }
    }
    let mut out = Vec::new();
    for b in boundaries.iter().rev() {
        if !closed.contains(b.as_bytes()) {
            out.extend_from_slice(format!("\r\n--{b}--\r\n").as_bytes());
        }
    }
    out
}

/// What [`unfold_parameters`] makes of a message, and where the line breaks it
/// removed were.
struct Unfolded {
    bytes: Vec<u8>,
    /// For each break removed: where in `bytes` it was, and how many bytes
    /// have been removed up to and with it.
    cuts: Vec<(usize, usize)>,
}

impl Unfolded {
    /// The offset in the bytes before the breaks were removed that `at` is
    /// (the start of a range) or ends at (`end`: a break removed at `at` comes
    /// after the range).
    fn original(&self, at: usize, end: bool) -> usize {
        let before = self
            .cuts
            .partition_point(|&(p, _)| if end { p < at } else { p <= at });
        at + before.checked_sub(1).map_or(0, |i| self.cuts[i].1)
    }
}

/// The white space before a `boundary=` in `line`, part of a `Content-Type`
/// header, that no `;` sets apart from what comes before it. `before` is the
/// last byte of the header's lines above that is not white space, `quoted`
/// whether they end inside quotes; both are brought to the end of `line`.
fn unseparated_boundary(line: &[u8], before: &mut Option<u8>, quoted: &mut bool) -> Option<usize> {
    const NAME: &[u8] = b"boundary";
    let mut found = None;
    for (i, &c) in line.iter().enumerate() {
        if c.is_ascii_whitespace() {
            continue;
        }
        let is_name = || {
            line.get(i..i + NAME.len())
                .is_some_and(|w| w.eq_ignore_ascii_case(NAME))
                && line[i + NAME.len()..].trim_ascii_start().first() == Some(&b'=')
        };
        if found.is_none()
            && !*quoted
            && i > 0
            && matches!(line[i - 1], b' ' | b'\t')
            && !matches!(before, None | Some(b';' | b'=' | b':'))
            && is_name()
        {
            found = Some(i - 1);
        }
        *quoted ^= c == b'"' && *before != Some(b'\\');
        *before = Some(c);
    }
    found
}

/// `data` with two faults of a header mended that hide the boundary of a
/// multipart from the parser, which then does not take it apart:
/// - a line break that folds a `Content-Type` or `Content-Disposition` header
///   next to the `=` of a parameter (`boundary=`, a break, then `"x"`) is
///   removed;
/// - a `;` is put in place of the white space before a `boundary=` of a
///   `Content-Type` header that has none (`multipart/mixed boundary=x`), and a
///   break there is removed.
///
/// `None` when there is neither. A line of a body that looks like such a header
/// is changed the same way.
fn unfold_parameters(data: &[u8]) -> Option<Unfolded> {
    let mut out: Option<Vec<u8>> = None;
    let mut cuts: Vec<(usize, usize)> = Vec::new();
    let mut removed = 0;
    let mut copied = 0;
    // The line being read is, or continues, one of those headers.
    let mut structured = false;
    // It is a `Content-Type`: its last byte that is not white space, and
    // whether it is inside quotes.
    let mut is_type = false;
    let (mut before, mut quoted) = (None, false);
    // The last line: where it starts, and where its break does.
    let (mut prev_start, mut prev_break) = (0, 0);
    let mut at = 0;
    while at < data.len() {
        let end = data[at..]
            .iter()
            .position(|&c| c == b'\n')
            .map_or(data.len(), |p| at + p + 1);
        let line = &data[at..end];
        let continues = matches!(line.first(), Some(b' ' | b'\t'));
        if !continues {
            let head = |name: &[u8]| {
                line.len() >= name.len() && line[..name.len()].eq_ignore_ascii_case(name)
            };
            is_type = head(b"content-type:");
            structured = is_type || head(b"content-disposition:");
            (before, quoted) = (None, false);
        }
        let missing = if is_type {
            unseparated_boundary(line, &mut before, &mut quoted)
        } else {
            None
        };
        if continues {
            let prev_ends = data[prev_start..prev_break].trim_ascii_end().last();
            let starts = line.trim_ascii_start().first();
            let at_start = missing.is_some_and(|p| line[..p].trim_ascii().is_empty());
            if structured && (prev_ends == Some(&b'=') || starts == Some(&b'=') || at_start) {
                let out = out.get_or_insert_with(Vec::new);
                out.extend_from_slice(&data[copied..prev_break]);
                removed += at - prev_break;
                cuts.push((out.len(), removed));
                copied = at;
            }
        }
        if let Some(p) = missing {
            let out = out.get_or_insert_with(Vec::new);
            out.extend_from_slice(&data[copied..at + p]);
            out.push(b';');
            copied = at + p + 1;
        }
        prev_start = at;
        prev_break = if line.ends_with(b"\r\n") {
            end - 2
        } else if line.ends_with(b"\n") {
            end - 1
        } else {
            end
        };
        at = end;
    }
    let mut bytes = out?;
    bytes.extend_from_slice(&data[copied..]);
    Some(Unfolded { bytes, cuts })
}

/// What the reader of a message part by part needs of the headers of a part,
/// as the parser of a message in memory reads them.
#[derive(Default)]
pub(super) struct PartHead {
    /// `type/subtype` (or `type`), lowercased; empty with no `Content-Type`.
    pub mime: String,
    /// The `boundary` parameter, in any form the parser reads it.
    pub boundary: Option<Vec<u8>>,
    pub encodings: TransferEncodings,
    /// What `Content-Disposition` names the part: its `filename`, else its
    /// `name` (a form field's).
    pub disposition_name: Option<String>,
}

impl PartHead {
    pub fn is_multipart(&self) -> bool {
        self.mime == "multipart" || self.mime.starts_with("multipart/")
    }
}

/// The most memory the parser may take for what a message lists: `max`, the
/// buffer limit, and no less than a small message needs.
pub(crate) fn parse_room(max: u64) -> u64 {
    max.max(64 << 20)
}

/// What the parser takes at most, about, for the headers and parts of the text
/// it is fed. It keeps a structure for each header, each part and each item of
/// a list, which are many times the few bytes they can be written in.
#[derive(Default)]
pub(crate) struct ParseCost {
    bytes: u64,
    /// The line has had a colon.
    colon: bool,
    /// The dashes that end what was fed.
    dashes: u8,
}

impl ParseCost {
    /// For a header or a part, measured: 340 bytes.
    const HEADER: u64 = 400;
    /// For an item of an address list, or a parameter.
    const ITEM: u64 = 200;

    pub(crate) fn of(text: &[u8]) -> u64 {
        let mut cost = Self::default();
        cost.feed(text);
        cost.bytes
    }

    pub(crate) fn feed(&mut self, text: &[u8]) {
        for &b in text {
            match b {
                b':' if !self.colon => {
                    self.colon = true;
                    self.bytes += Self::HEADER;
                }
                b',' | b';' | b'<' => self.bytes += Self::ITEM,
                b'\n' => self.colon = false,
                // A delimiter: counted once however long the run.
                b'-' if self.dashes == 1 => self.bytes += Self::HEADER,
                _ => {}
            }
            self.dashes = match b {
                b'-' => (self.dashes + 1).min(2),
                _ => 0,
            };
        }
    }

    /// Whether the cost of `[from, to)` of `src` is within `room`.
    pub(crate) fn within(src: &dyn ByteSource, from: usize, to: usize, room: u64) -> bool {
        // Even if every byte were a header.
        if (to.saturating_sub(from) as u64).saturating_mul(Self::HEADER) <= room {
            return true;
        }
        let mut cost = Self::default();
        src.chunks(from, to, &mut |_, chunk| {
            cost.feed(chunk);
            cost.bytes <= room
        });
        cost.bytes <= room
    }
}

/// `block`, the header lines of a part, read by the parser.
fn read_part_head(block: &[u8]) -> Option<PartHead> {
    let msg = MessageParser::default().parse_headers(block)?;
    let part = msg.parts.first()?;
    let ct = part.content_type();
    Some(PartHead {
        mime: ct
            .map(|c| match c.subtype() {
                Some(sub) => format!("{}/{sub}", c.ctype()),
                None => c.ctype().to_string(),
            })
            .unwrap_or_default()
            .to_ascii_lowercase(),
        boundary: ct
            .and_then(|c| c.attribute("boundary"))
            .filter(|b| !b.is_empty())
            .map(|b| b.as_bytes().to_vec()),
        encodings: transfer_encodings(&part.headers, block),
        disposition_name: part.content_disposition().and_then(|d| {
            ["filename", "name"]
                .into_iter()
                .find_map(|a| d.attribute(a).filter(|v| !v.is_empty()))
                .map(str::to_string)
        }),
    })
}

/// The headers of a part from its header block: read by the parser
/// [`extract_email`] uses, and mended ([`unfold_parameters`]) for a multipart
/// that has no boundary otherwise, as it does.
pub(super) fn part_head(block: &[u8]) -> PartHead {
    let head = read_part_head(block).unwrap_or_default();
    if head.is_multipart()
        && head.boundary.is_none()
        && let Some(unfolded) = unfold_parameters(block)
    {
        return read_part_head(&unfolded.bytes).unwrap_or(head);
    }
    head
}

/// The lines of the message in `region` of `src` that no range of `held`
/// covers (see [`Rest`]), after `lead`; `None` when there are none to give.
fn unheld_bytes(
    src: &dyn ByteSource,
    lead: &[u8],
    region: Range<usize>,
    held: Vec<Range<usize>>,
) -> Option<Vec<u8>> {
    let mut rest = Rest::new(src, lead, region, held);
    if rest.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    // Bytes in memory: there is nothing to fail.
    rest.read_to_end(&mut out).ok()?;
    Some(out)
}

/// MIME email: emit each text/binary part (already base64/QP-decoded by the
/// parser), so attachments and bodies are scanned, those of attached messages
/// too.
///
/// Five things are added to what the parser gives. Four are what a mail
/// reader shows: the last part of a multipart nothing closed, a base64 part
/// with a stray byte in it (read as far as it decodes), a file uuencoded into
/// a text part, and the lines of an attached message that has no end to its
/// headers (see [`leaves`]). The fifth is a report: a multipart the parser
/// found no delimiter of is handed over as one part, and says so.
///
/// With [`Budget::set_unheld_lines`] the lines of each message that none of
/// its parts holds follow the parts, as members of their own.
///
/// `lead` is the line that starts a message of a mailbox, which the parser is
/// not given, and with which the lines no part holds start. `Ok(None)`, with
/// nothing handed over, for a message the parser may have lost parts of (see
/// [`is_message_in_message`]).
pub(super) fn extract_email(
    file: &[u8],
    lead: &[u8],
    budget: &mut Budget,
    visit: Sink,
) -> Result<Option<Option<Stop>>, LimitHit> {
    fn parse(bytes: &[u8]) -> Result<Message<'_>, LimitHit> {
        MessageParser::default()
            .parse(bytes)
            .ok_or_else(|| LimitHit::corrupt("email: parse failed".to_string()))
    }
    let depth = budget.limits.max_recursion as usize;
    let first = Parsed(Some(parse(file)?));
    // A multipart the parser could not take apart may have a boundary it did
    // not see: read the message again with its headers mended.
    let unfolded = if leaves(&first, depth)?
        .0
        .iter()
        .any(|l| is_lost_multipart(l.1))
    {
        unfold_parameters(file)
    } else {
        None
    };
    let (data, first) = match &unfolded {
        Some(u) => {
            drop(first);
            (u.bytes.as_slice(), Parsed(Some(parse(&u.bytes)?)))
        }
        None => (file, first),
    };
    let closings = missing_closings(&first, data);
    let completed;
    let msg = if closings.is_empty() {
        first
    } else {
        completed = [data, closings.as_slice()].concat();
        drop(first);
        Parsed(Some(parse(&completed)?))
    };
    type Held<'a> = (
        String,
        std::borrow::Cow<'a, [u8]>,
        Option<&'static str>,
        bool,
        // The bytes of the entry before, read otherwise.
        bool,
    );
    let mut entries: Vec<Held<'_>> = Vec::new();
    if is_message_in_message(&msg) {
        return Ok(None);
    }
    let (found, seen) = leaves(&msg, depth)?;
    let mut yenc = super::yenc::Collector::default();
    for (name, part, bytes, raw) in found {
        for (suffix, decoded) in decode_again(part, raw) {
            yenc.add(&decoded, budget);
            let name = format!("{name}-{suffix}");
            entries.push((name, decoded.into(), None, false, false));
        }
        let lost = is_lost_multipart(part) && !bytes.trim_ascii().is_empty();
        let lost = lost.then_some(MULTIPART_NOT_FOUND);
        let Some(own) = own_bytes(part, raw) else {
            yenc.add(bytes, budget);
            entries.push((name, bytes.into(), lost, false, false));
            continue;
        };
        yenc.add(&own, budget);
        let text = has_charset(part).then(|| format!("{name}-text"));
        entries.push((name, own, lost, false, false));
        if let Some(name) = text {
            entries.push((name, bytes.into(), None, false, true));
        }
    }
    if budget.unheld_lines {
        // The ranges are in the bytes the parser read, less what was added or
        // removed from the file: back to the file's.
        let in_file = |r: Range<usize>| {
            let end = r.end.min(data.len());
            let start = r.start.min(end);
            let (start, end) = match &unfolded {
                Some(u) => (u.original(start, false), u.original(end, true)),
                None => (start, end),
            };
            start.min(file.len())..end.min(file.len())
        };
        for (n, s) in seen.into_iter().enumerate() {
            let lead: &[u8] = if n == 0 { lead } else { &[] };
            let Seen { own, message } = s;
            let name = message.name.clone();
            let bytes = match own {
                Some(own) => unheld_bytes(&own, lead, message.region, message.held),
                None => {
                    let region = if n == 0 {
                        0..file.len()
                    } else {
                        in_file(message.region)
                    };
                    let held = message.held.into_iter().map(&in_file).collect();
                    unheld_bytes(&file, lead, region, held)
                }
            };
            if let Some(bytes) = bytes {
                entries.push((name, bytes.into(), None, true, false));
            }
        }
    }
    for (name, bytes, unsupported, unheld_lines, same_member) in entries {
        budget.count_entry()?;
        let cap = budget.reserve()?;
        if bytes.len() as u64 > cap {
            let name = crate::tree::quoted(&name);
            budget.over_cap(cap, bytes.len() as u64, format_args!("email part '{name}'"))?;
            continue;
        }
        budget.commit(bytes.len() as u64);
        let mut entry = Entry::new(name, bytes.to_vec());
        entry.unsupported = unsupported;
        entry.unheld_lines = unheld_lines;
        entry.same_member = same_member;
        if let Some(r) = visit(entry, budget) {
            return Ok(Some(Some(r)));
        }
        // A file uuencoded into the text, as old mailers sent attachments.
        #[cfg(feature = "uuencode")]
        if !unheld_lines
            && memchr::memmem::find(&bytes, b"begin ").is_some()
            && let Some(r) =
                super::uuencode::extract_uuencode(&mut &bytes[..], budget, &mut *visit)?
        {
            return Ok(Some(Some(r)));
        }
    }
    for entry in yenc.finish(budget)? {
        if let Some(r) = visit(entry, budget) {
            return Ok(Some(Some(r)));
        }
    }
    Ok(Some(None))
}
