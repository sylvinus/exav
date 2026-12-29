//! What a text is, going by its start: a script, a message, a page, or any
//! other text. These have no magic; the scanner types them to apply the
//! signatures of their type, and [`crate::tree::Typing`] reads a message as
//! one. The one place that tells them, so that the two cannot disagree.

use crate::Format;
use crate::source::ByteSource;

/// What a text is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextKind {
    /// A script with a `#!` line.
    Script,
    /// A message: a mail header first, or the headers of a MIME document.
    Message,
    /// A page of HTML.
    Page,
    /// Any other text.
    Plain,
}

/// The kind of text `head`, the start of an object, is. `None` for what is not
/// text. A page may be in UTF-16.
pub fn text_kind(head: &[u8]) -> Option<TextKind> {
    if head.starts_with(b"#!") {
        return Some(TextKind::Script);
    }
    // Before HTML: a message whose body is HTML is a message, however its
    // headers say so. The scanner gives it the views of a page.
    if is_message(head) {
        return Some(TextKind::Message);
    }
    if looks_like_html(head) || is_utf16_page(head) {
        return Some(TextKind::Page);
    }
    // Mostly-printable content with no more specific type is ASCII/UTF-8 text.
    // ClamAV distinguishes text from binary so `Target:7` (text) signatures apply
    // only to text; mirroring that keeps text sigs off binary blobs.
    looks_textual(head).then_some(TextKind::Plain)
}

/// Whether `head` is a message: not a script, and a mail header first or the
/// headers of a MIME document.
pub fn is_message(head: &[u8]) -> bool {
    !head.starts_with(b"#!") && (starts_like_mail(head) || looks_like_email(head))
}

/// The kind of text that keeps its kind, when [`crate::detect`] gives `fmt` for
/// a string it finds in the object ([`crate::is_found_by_string`]); `None`
/// when `fmt` is what the object is.
///
/// A string in a text is not a header: the text keeps its type, its
/// `Target` signatures and its views, and the format is read as well. Where
/// the string is a header ([`crate::string_is_header`]) the format is what the
/// object is, as clamscan 1.4.3 types the same bytes, but a page and a message
/// that starts with a mail header keep theirs (XDP, AutoIt). A PDF header near
/// the start is no header: it makes a text, a script and a message told by its
/// MIME headers a PDF, as it does for clamscan, and not a page or a message
/// that starts with a mail header.
pub fn text_keeps(fmt: Format, head: &[u8]) -> Option<TextKind> {
    let header = crate::string_is_header(fmt, head);
    if header && matches!(fmt, Format::Pdf | Format::Screnc | Format::Binhex) {
        return None;
    }
    let own = text_kind(head)?;
    let page_or_mail = own == TextKind::Page || starts_like_mail(head);
    let keeps = match fmt {
        Format::Pdf => page_or_mail,
        Format::Xdp | Format::Autoit => !header || page_or_mail,
        _ => true,
    };
    keeps.then_some(own)
}

/// A flat XML Office 2003 document, which is one file of text (no ZIP).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlatOffice {
    Word,
    Excel,
}

/// The flat XML Office document the text starting with `head` is, told by what
/// Office writes in its first 4096 bytes. Not the zipped `.docx` and `.xlsx`.
pub fn flat_office(head: &[u8]) -> Option<FlatOffice> {
    let head = &head[..head.len().min(4096)];
    let has = |needle: &[u8]| memchr::memmem::find(head, needle).is_some();
    if has(b"progid=\"Word.Document\"") || has(b"<w:wordDocument") {
        return Some(FlatOffice::Word);
    }
    if has(b"progid=\"Excel.Sheet\"") || has(b"<x:ExcelWorkbook") {
        return Some(FlatOffice::Excel);
    }
    None
}

/// Whether the object that starts with `head` is a page, a flat XML Office
/// document or an [`is_markup_document`], which carry images in their text (a
/// `data:` URI, a base64 element body) that the scanner decodes and reads as
/// objects of their own.
pub fn has_markup_assets(head: &[u8]) -> bool {
    match text_kind(head) {
        Some(TextKind::Page) => true,
        Some(TextKind::Plain | TextKind::Script) => {
            flat_office(head).is_some() || is_markup_document(head)
        }
        Some(TextKind::Message) | None => false,
    }
}

/// Whether `head` starts an XML document, SVG included, that names an element
/// as HTML does, in its first [`TYPE_HEAD`] bytes: `<style>` of an SVG,
/// `<table:table>` of a flat OpenDocument. It is no page, and carries images as
/// one does.
pub fn is_markup_document(head: &[u8]) -> bool {
    const NAMES: [&[u8]; 11] = [
        b"head", b"body", b"title", b"style", b"meta", b"div", b"span", b"script", b"iframe",
        b"table", b"img",
    ];
    let head = &head[..head.len().min(TYPE_HEAD)];
    is_xml(head)
        && memchr::memchr_iter(b'<', head).any(|at| {
            NAMES
                .iter()
                .any(|n| starts_ignoring_case(&head[at + 1..], n))
        })
}

/// Whether `head` starts as an XML document or an SVG does.
fn is_xml(head: &[u8]) -> bool {
    let text = head.strip_prefix(b"\xef\xbb\xbf").unwrap_or(head);
    let text = text.trim_ascii_start();
    starts_ignoring_case(text, b"<?xml") || is_tag(text.get(1..).unwrap_or(b""), b"svg")
}

/// True if the head looks like text (ASCII *or* UTF-8) rather than binary.
/// Generous on purpose: a NUL byte or a high density of non-whitespace control
/// bytes marks binary, but high bytes (0x80..=0xff) are accepted so non-ASCII
/// UTF-8 text still types as text. Otherwise non-English text malware would
/// type as binary and lose its `Target:7` (ASCII-text) coverage.
pub fn looks_textual(buf: &[u8]) -> bool {
    let head = &buf[..buf.len().min(8192)];
    if head.is_empty() {
        return false;
    }
    let mut ctrl = 0usize;
    for &b in head {
        if b == 0 {
            return false; // NUL => binary
        }
        if b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0c) {
            ctrl += 1;
        }
    }
    ctrl * 20 < head.len() // < 5% non-whitespace control bytes
}

/// How much of a text's start its type is told from.
const TYPE_HEAD: usize = 8192;

/// How far into an object that is not text clamscan 1.5.5 looks for HTML.
const BINARY_HTML_HEAD: usize = 1024;

/// The longest HTML signature, from its `<`.
const SIGNATURE_LEN: usize = 8;

/// Whether the start of a text makes it a page of HTML. HTML has no magic, so
/// this goes by tags, in the first [`TYPE_HEAD`] bytes of what is mostly text:
///
/// - those clamscan 1.5.5 types HTML by, measured as a black box: `<html>`,
///   `<head>`, an `<a ` with `href` anywhere after it, `<%@ LANGUAGE =` at the
///   start, and `script`, `iframe`, `table`, `img` or `object` followed by
///   `>`, `/` or white space. In any case here; clamscan takes fewer.
/// - elements a browser renders that clamscan does not type by: a doctype of
///   HTML and `<html` with attributes, and, in what is not an XML document,
///   `head`, `body`, `title`, `style`, `meta`, `div` and `span`.
///
/// A name that only starts with one of these is none of them. A signature of
/// clamscan's further into a text is [`has_html_signature`].
pub fn looks_like_html(buf: &[u8]) -> bool {
    let head = &buf[..buf.len().min(TYPE_HEAD)];
    let printable = head
        .iter()
        .filter(|&&b| b == b'\t' || b == b'\n' || b == b'\r' || (0x20..=0x7e).contains(&b))
        .count();
    if head.is_empty() || (printable * 10 < head.len() * 9 && !looks_textual(head)) {
        return false;
    }
    is_asp(head) || signature_in(head, &mut None) || has_browser_tag(head)
}

/// Whether clamscan 1.5.5 types an object that is not text as HTML: one of its
/// signatures lies in the first [`BINARY_HTML_HEAD`] bytes. For an object no
/// magic claims.
pub fn markup_at_start(buf: &[u8]) -> bool {
    let head = &buf[..buf.len().min(BINARY_HTML_HEAD)];
    is_asp(head) || signature_in(head, &mut None)
}

/// Whether one of the signatures clamscan 1.5.5 types HTML by is anywhere in
/// `data`. It reads a text so typed as HTML, wherever the signature is.
pub fn has_html_signature(data: &dyn ByteSource) -> bool {
    if let Some(all) = data.as_slice() {
        return signature_in(all, &mut None);
    }
    let mut search = HtmlSearch::default();
    data.chunks(0, data.len(), &mut |_, chunk| {
        search.feed(chunk);
        !search.found()
    });
    search.found()
}

/// [`has_html_signature`] over bytes that are fed in order, a chunk at a time.
#[derive(Default)]
pub struct HtmlSearch {
    /// The end of what was fed, for a signature across two chunks.
    held: Vec<u8>,
    anchor: Option<usize>,
    found: bool,
}

impl HtmlSearch {
    pub fn feed(&mut self, chunk: &[u8]) {
        if self.found {
            return;
        }
        self.held.extend_from_slice(chunk);
        self.found = signature_in(&self.held, &mut self.anchor);
        let drop = self.held.len().saturating_sub(SIGNATURE_LEN - 1);
        self.held.drain(..drop);
        self.anchor = self.anchor.map(|at| at.saturating_sub(drop));
    }

    pub fn found(&self) -> bool {
        self.found
    }
}

fn is_asp(head: &[u8]) -> bool {
    starts_ignoring_case(head, b"<%@ LANGUAGE =")
}

fn starts_ignoring_case(buf: &[u8], prefix: &[u8]) -> bool {
    buf.get(..prefix.len())
        .is_some_and(|b| b.eq_ignore_ascii_case(prefix))
}

/// Whether `buf` starts with the tag name `name`, ended.
fn is_tag(buf: &[u8], name: &[u8]) -> bool {
    starts_ignoring_case(buf, name)
        && matches!(
            buf.get(name.len()),
            Some(b'>' | b'/' | b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
        )
}

/// Whether `buf` holds one of clamscan's HTML signatures. `anchor` is where an
/// `<a ` seen so far ends, in `buf`: an `href` after it completes it.
fn signature_in(buf: &[u8], anchor: &mut Option<usize>) -> bool {
    for at in memchr::memchr_iter(b'<', buf) {
        let rest = &buf[at + 1..];
        let whole = [b"html>", b"head>"]
            .iter()
            .any(|n| starts_ignoring_case(rest, *n));
        let tags: [&[u8]; 5] = [b"script", b"iframe", b"table", b"img", b"object"];
        if whole || tags.iter().any(|n| is_tag(rest, n)) {
            return true;
        }
        if anchor.is_none() && starts_ignoring_case(rest, b"a ") {
            *anchor = Some(at + 3);
        }
    }
    anchor.is_some_and(|from| {
        let after = buf.get(from..).unwrap_or_default();
        memchr::memchr2_iter(b'h', b'H', after).any(|i| starts_ignoring_case(&after[i..], b"href"))
    })
}

/// Whether `head` has a tag that makes a browser's page and is none of
/// clamscan's signatures.
fn has_browser_tag(head: &[u8]) -> bool {
    let xml = is_xml(head);
    let tags: [&[u8]; 7] = [
        b"head", b"body", b"title", b"style", b"meta", b"div", b"span",
    ];
    memchr::memchr_iter(b'<', head).any(|at| {
        let rest = &head[at + 1..];
        is_tag(rest, b"!doctype html")
            || is_tag(rest, b"html")
            || (!xml && tags.iter().any(|n| is_tag(rest, n)))
    })
}

fn is_utf16_page(head: &[u8]) -> bool {
    let Some(order) = utf16_order(head) else {
        return false;
    };
    let mut text = Vec::new();
    let start = &head[..head.len().min(2 * TYPE_HEAD)];
    Utf16Decoder::new(order).feed(start, &mut text);
    looks_like_html(&text)
}

/// The byte order of a UTF-16 text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Utf16 {
    Le,
    Be,
}

/// The order of the UTF-16 text `head` starts: the one its byte order mark
/// gives, or little endian where its first four characters are ASCII. clamscan
/// types no big endian page without a mark.
pub fn utf16_order(head: &[u8]) -> Option<Utf16> {
    match head {
        [0xff, 0xfe, ..] => Some(Utf16::Le),
        [0xfe, 0xff, ..] => Some(Utf16::Be),
        _ => {
            let ascii = |&[c, high]: &[u8; 2]| {
                high == 0 && matches!(c, b'\t' | b'\n' | b'\r' | 0x20..=0x7e)
            };
            let start = head.get(..8)?;
            start.as_chunks().0.iter().all(ascii).then_some(Utf16::Le)
        }
    }
}

/// UTF-16 to UTF-8, a chunk at a time.
pub struct Utf16Decoder {
    order: Utf16,
    odd: Option<u8>,
    high: Option<u16>,
}

impl Utf16Decoder {
    pub fn new(order: Utf16) -> Self {
        Self {
            order,
            odd: None,
            high: None,
        }
    }

    /// Append to `out` the characters `chunk` completes. An unpaired surrogate
    /// is U+FFFD.
    pub fn feed(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        for &byte in chunk {
            let Some(first) = self.odd.take() else {
                self.odd = Some(byte);
                continue;
            };
            let unit = match self.order {
                Utf16::Le => u16::from_le_bytes([first, byte]),
                Utf16::Be => u16::from_be_bytes([first, byte]),
            };
            let high = self.high.take();
            if (0xd800..0xdc00).contains(&unit) {
                self.high = Some(unit);
                if high.is_some() {
                    push_char(out, char::REPLACEMENT_CHARACTER);
                }
                continue;
            }
            for c in char::decode_utf16(high.into_iter().chain([unit])) {
                push_char(out, c.unwrap_or(char::REPLACEMENT_CHARACTER));
            }
        }
    }
}

fn push_char(out: &mut Vec<u8>, c: char) {
    out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
}

/// What a file starts with for ClamAV to type it as mail (`MBox`, `Exim`,
/// `Raw`, `Maildir` and `Mail file` in `clamscan --debug`), whatever follows:
/// no MIME header, no body, no second header. Case counts, the colon is
/// followed by a space, and nothing may come before: a blank line, a space or a
/// byte order mark first make it text. Measured with clamscan 1.4.3 over 260
/// header names; the other names a message starts with (`Cc`, `Reply-To`,
/// `Content-Type`, `MIME-Version`, `X-Mailer`, `X-Mozilla-Status`) do not type
/// it, and are left to [`looks_like_email`].
const MAIL_MAGICS: &[&[u8]] = &[
    b"From ",
    b"From: ",
    b"Received: ",
    b"Received-SPF: ",
    b"Return-Path: ",
    b"Return-path: ",
    b"To: ",
    b"Subject: ",
    b"Message-ID: ",
    b"Message-Id: ",
    b"Date: ",
    b"Delivered-To: ",
    b"Envelope-to: ",
    b"X-Original-To: ",
    b"X-Envelope-From: ",
    b"X-Apparently-To: ",
    b"X-Real-To: ",
    b"X-Sieve: ",
    b"X-UIDL: ",
];

/// Whether `buf` starts with one of the headers that type a message by itself.
pub fn starts_like_mail(buf: &[u8]) -> bool {
    MAIL_MAGICS.iter().any(|m| buf.starts_with(m))
}

/// How much of the start is read to judge a message by its headers.
pub(crate) const EMAIL_HEAD: usize = 64 * 1024;

/// The length of the name of the header field `line` starts with, when it
/// starts with one: some visible characters and a colon.
pub fn field_name_len(line: &[u8]) -> Option<usize> {
    let colon = line.iter().position(|&b| b == b':')?;
    let name = &line[..colon];
    (!name.is_empty() && name.len() <= 64 && name.iter().all(|b| b.is_ascii_graphic()))
        .then_some(colon)
}

/// Heuristic RFC822/MIME detection (email has no magic bytes), for the messages
/// [`starts_like_mail`] does not catch.
///
/// A header block that starts with a header field and carries a MIME header and
/// a header only mail has. Names are not case sensitive and the first field is
/// any: a mail client writes its own (`X-Mozilla-Status`, `X-Account-Key`)
/// ahead of the rest, and a gateway adds a long run of `Received` fields before
/// the MIME headers.
pub fn looks_like_email(buf: &[u8]) -> bool {
    let head = &buf[..buf.len().min(EMAIL_HEAD)];
    // The header block: up to the first empty line.
    let end = head
        .windows(2)
        .position(|w| w == b"\n\n")
        .into_iter()
        .chain(head.windows(4).position(|w| w == b"\r\n\r\n"))
        .min()
        .unwrap_or(head.len());
    let block = &head[..end];
    let field_name = |line: &[u8]| -> Option<String> {
        let colon = field_name_len(line)?;
        Some(String::from_utf8_lossy(&line[..colon]).to_ascii_lowercase())
    };
    let mut lines = block.split(|&b| b == b'\n');
    let Some(first) = lines.next().and_then(field_name) else {
        return false;
    };
    // Folded lines start with white space and name nothing.
    let names: Vec<String> = std::iter::once(first.clone())
        .chain(lines.filter_map(field_name))
        .collect();
    let has = |n: &str| names.iter().any(|x| x == n);
    let mime = has("mime-version") || has("content-type");
    const ONLY_MAIL: &[&str] = &[
        "received",
        "return-path",
        "from",
        "to",
        "subject",
        "date",
        "message-id",
        "delivered-to",
        "mime-version",
    ];
    // A part on its own, as a signed message holds it, starts with a header
    // that only a MIME part has.
    const PART: &[&str] = &[
        "content-type",
        "content-transfer-encoding",
        "content-disposition",
    ];
    mime && (PART.contains(&first.as_str()) || ONLY_MAIL.iter().any(|n| has(n)))
}
