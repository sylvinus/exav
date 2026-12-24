#![allow(unused_imports)]
use super::email_lines::{Rest, Unheld};
use crate::source::ByteSource;
use crate::*;
use mail_parser::{
    Encoding, Header, HeaderName, Message, MessageParser, MessagePart, MimeHeaders, PartType,
};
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

/// `data` with the line breaks removed that fold a `Content-Type` or
/// `Content-Disposition` header next to the `=` of a parameter (`boundary=`,
/// a break, then `"x"`), and where they were.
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

/// `data` with the line breaks removed that fold a `Content-Type` or
/// `Content-Disposition` header next to the `=` of a parameter (`boundary=`,
/// a break, then `"x"`). The parser reads no value after such a fold, and a
/// multipart with no boundary is not taken apart. `None` when there is no such
/// fold. A line of a body that looks like such a header is changed the same
/// way.
fn unfold_parameters(data: &[u8]) -> Option<Unfolded> {
    let mut out: Option<Vec<u8>> = None;
    let mut cuts: Vec<(usize, usize)> = Vec::new();
    let mut removed = 0;
    let mut copied = 0;
    // The line being read is, or continues, one of those headers.
    let mut structured = false;
    // The last line: where it starts, and where its break does.
    let (mut prev_start, mut prev_break) = (0, 0);
    let mut at = 0;
    while at < data.len() {
        let end = data[at..]
            .iter()
            .position(|&c| c == b'\n')
            .map_or(data.len(), |p| at + p + 1);
        let line = &data[at..end];
        if matches!(line.first(), Some(b' ' | b'\t')) {
            let prev_ends = data[prev_start..prev_break].trim_ascii_end().last();
            let starts = line.trim_ascii_start().first();
            if structured && (prev_ends == Some(&b'=') || starts == Some(&b'=')) {
                let out = out.get_or_insert_with(Vec::new);
                out.extend_from_slice(&data[copied..prev_break]);
                removed += at - prev_break;
                cuts.push((out.len(), removed));
                copied = at;
            }
        } else {
            let head = |name: &[u8]| {
                line.len() >= name.len() && line[..name.len()].eq_ignore_ascii_case(name)
            };
            structured = head(b"content-type:") || head(b"content-disposition:");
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
}

impl PartHead {
    pub fn is_multipart(&self) -> bool {
        self.mime == "multipart" || self.mime.starts_with("multipart/")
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
    })
}

/// The headers of a part from its header block: read by the parser
/// [`extract_email`] uses, with the fold next to the `=` of a parameter
/// undone for a multipart that has no boundary otherwise, as it does.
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
pub(crate) fn extract_email(data: &[u8], budget: &mut Budget, visit: Sink) -> crate::Extracted {
    extract_email_with(data, &[], budget, visit)
}

/// [`extract_email`] for a message that follows `lead`: the line that starts a
/// message of a mailbox, which the parser is not given, and with which the
/// lines no part holds start.
pub(super) fn extract_email_with(
    file: &[u8],
    lead: &[u8],
    budget: &mut Budget,
    visit: Sink,
) -> crate::Extracted {
    fn parse(bytes: &[u8]) -> Parsed<'_> {
        let headless = || Message {
            raw_message: bytes.into(),
            ..Message::default()
        };
        let message = MessageParser::default().parse(bytes);
        Parsed(Some(message.unwrap_or_else(headless)))
    }
    let depth = budget.limits.max_recursion as usize;
    let first = parse(file);
    // A fold next to the `=` of a boundary hides it from the parser: read the
    // message again with the fold removed, if it was a multipart the parser
    // could not take apart.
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
            (u.bytes.as_slice(), parse(&u.bytes))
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
        parse(&completed)
    };
    type Held<'a> = (
        String,
        std::borrow::Cow<'a, [u8]>,
        Option<&'static str>,
        bool,
    );
    let mut entries: Vec<Held<'_>> = Vec::new();
    let (found, seen) = leaves(&msg, depth)?;
    for (name, part, bytes, raw) in found {
        for (suffix, decoded) in decode_again(part, raw) {
            entries.push((format!("{name}-{suffix}"), decoded.into(), None, false));
        }
        let lost = is_lost_multipart(part) && !bytes.trim_ascii().is_empty();
        entries.push((
            name,
            bytes.into(),
            lost.then_some(MULTIPART_NOT_FOUND),
            false,
        ));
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
                entries.push((name, bytes.into(), None, true));
            }
        }
    }
    for (name, bytes, unsupported, unheld_lines) in entries {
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
        if let Some(r) = visit(entry, budget) {
            return Ok(Some(r));
        }
        // A file uuencoded into the text, as old mailers sent attachments.
        #[cfg(feature = "uuencode")]
        if !unheld_lines
            && memchr::memmem::find(&bytes, b"begin ").is_some()
            && let Some(r) = super::uuencode::extract_uuencode(&bytes, budget, &mut *visit)?
        {
            return Ok(Some(r));
        }
    }
    Ok(None)
}
