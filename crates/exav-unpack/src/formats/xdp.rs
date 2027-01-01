//! Adobe XDP (XML Data Package): an XML wrapper carrying a base64-encoded PDF.
//!
//! A malicious PDF is frequently smuggled inside an `.xdp`: the bytes live in one
//! or more `<chunk>…</chunk>` elements under `<pdf>` (itself under the `<xdp>`
//! root). We concatenate every chunk's base64 payload, decode it, and emit the
//! reconstructed PDF as a single member for the engine to recurse into.
//!
//! Parsing is a plain byte scan, fully bounds-checked so truncated/hostile
//! input cannot panic. An XDP in UTF-16 is scanned as its UTF-8 text. A chunk
//! is read as an XML reader reads it: its
//! character references resolved, the text of its CDATA sections kept, its
//! comments dropped.
//!
//! The format is also found by a string in a text ([`looks_like_xdp`]): a text
//! whose root is not an XDP's and whose chunks are not base64 has no PDF, and
//! is only a text.

use std::borrow::Cow;

use crate::*;
use base64::Engine;

/// The byte order of `data` when it is UTF-16 XML: `true` for big endian. By
/// its byte-order mark, or, without one, by a `<` and a NUL as its first two
/// characters (XML 1.0, appendix F). UTF-32's mark is not UTF-16's.
fn utf16_order(data: &[u8]) -> Option<bool> {
    match data {
        [0xFF, 0xFE, 0, 0, ..] => None,
        [0xFF, 0xFE, ..] => Some(false),
        [0xFE, 0xFF, ..] => Some(true),
        [b'<', 0, c, 0, ..] if *c != 0 => Some(false),
        [0, b'<', 0, c, ..] if *c != 0 => Some(true),
        _ => None,
    }
}

/// `data` as UTF-8 when it is UTF-16, from its byte-order mark on: the tags
/// and the base64 of an XDP are ASCII, which UTF-16 spreads over two bytes.
/// Any other `data` as it is. At most the first `max` bytes of a UTF-16 one.
fn utf8_of(data: &[u8], max: usize) -> Cow<'_, [u8]> {
    let Some(big) = utf16_order(data) else {
        return Cow::Borrowed(data);
    };
    let body = data.get(..max).unwrap_or(data);
    let body = match body {
        [0xFF, 0xFE, rest @ ..] | [0xFE, 0xFF, rest @ ..] => rest,
        _ => body,
    };
    let (pairs, _) = body.as_chunks::<2>();
    let units = pairs.iter().map(|&p| {
        if big {
            u16::from_be_bytes(p)
        } else {
            u16::from_le_bytes(p)
        }
    });
    let text: String = char::decode_utf16(units)
        .map(|c| c.unwrap_or('\u{fffd}'))
        .collect();
    Cow::Owned(text.into_bytes())
}

/// The first 64 KiB of `data` as UTF-8 (UTF-16 as characters, not bytes).
fn head_of(data: &[u8]) -> Cow<'_, [u8]> {
    let text = utf8_of(data, 2 * 65536);
    match text {
        Cow::Borrowed(d) => Cow::Borrowed(&d[..d.len().min(65536)]),
        Cow::Owned(mut o) => {
            o.truncate(65536);
            Cow::Owned(o)
        }
    }
}

/// Whether `data` names XDP's tags anywhere in its first 64 KiB: `<pdf` and
/// `<chunk`, or `<xdp`.
pub(crate) fn looks_like_xdp(data: &[u8]) -> bool {
    let head = head_of(data);
    let has = |needle: &[u8]| memchr::memmem::find(&head, needle).is_some();
    (has(b"<pdf") && has(b"<chunk")) || has(b"<xdp")
}

/// Whether `data` holds `<xdp:xdp` in its first 64 KiB: the namespaced tag of
/// the root element every XDP an Adobe tool writes opens with. A bare `<xdp`
/// is a string in a text.
pub(crate) fn has_adobe_root(data: &[u8]) -> bool {
    memchr::memmem::find(&head_of(data), b"<xdp:xdp").is_some()
}

/// Whether the root element of `data`, past the XML declaration, processing
/// instructions, comments and a doctype, is `xdp` under any prefix.
pub(crate) fn root_is_xdp(data: &[u8]) -> bool {
    let head = &data[..data.len().min(65536)];
    let mut rest = head.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(head);
    loop {
        rest = rest.trim_ascii_start();
        let skip = if rest.starts_with(b"<?") {
            memchr::memmem::find(&rest[2..], b"?>").map(|at| 2 + at + 2)
        } else if rest.starts_with(b"<!--") {
            memchr::memmem::find(&rest[4..], b"-->").map(|at| 4 + at + 3)
        } else if rest.starts_with(b"<!") {
            declaration_len(rest)
        } else {
            break;
        };
        let Some(skip) = skip else {
            return false;
        };
        rest = &rest[skip..];
    }
    let Some(tag) = rest.strip_prefix(b"<") else {
        return false;
    };
    let end = tag
        .iter()
        .position(|&b| b.is_ascii_whitespace() || matches!(b, b'>' | b'/'))
        .unwrap_or(tag.len());
    let name = &tag[..end];
    name.rsplit(|&b| b == b':').next() == Some(b"xdp")
}

/// The length of the markup declaration `s` starts with (`<!DOCTYPE …>`), to
/// its `>`: past quoted literals, and an internal subset in brackets with the
/// declarations and comments in it.
fn declaration_len(s: &[u8]) -> Option<usize> {
    let mut i = 2;
    let mut depth = 0usize;
    while i < s.len() {
        match s[i] {
            q @ (b'"' | b'\'') => i += 1 + memchr::memchr(q, &s[i + 1..])?,
            b'<' if s[i..].starts_with(b"<!--") => {
                i += 4 + memchr::memmem::find(&s[i + 4..], b"-->")? + 2;
            }
            b'[' => depth += 1,
            b']' => depth = depth.saturating_sub(1),
            b'>' if depth == 0 => return Some(i + 1),
            _ => {}
        }
        i += 1;
    }
    None
}

/// Whether `s` starts with a `<chunk>` start tag: `<chunk` then `>`, `/` or
/// whitespace, not `<chunks>` or `<chunk-id>`.
fn is_chunk_tag(s: &[u8]) -> bool {
    s.starts_with(b"<chunk")
        && s.get(6)
            .is_none_or(|&b| b == b'>' || b == b'/' || b.is_ascii_whitespace())
}

/// Where the next `<chunk>` start tag is in `data` from `pos`.
fn next_chunk(data: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let at = pos + memchr::memmem::find(&data[pos..], b"<chunk")?;
        if is_chunk_tag(&data[at..]) {
            return Some(at);
        }
        pos = at + 6;
    }
}

/// The comment or CDATA section `s` starts with: its length up to the end of
/// its close (or to the end of `s` when it is not closed), and for a CDATA
/// section the text in it.
fn markup(s: &[u8]) -> Option<(usize, Option<&[u8]>)> {
    let (open, close, cdata): (&[u8], &[u8], bool) = if s.starts_with(b"<!--") {
        (b"<!--", b"-->", false)
    } else if s.starts_with(b"<![CDATA[") {
        (b"<![CDATA[", b"]]>", true)
    } else {
        return None;
    };
    let inner = &s[open.len()..];
    let (text, len) = match memchr::memmem::find(inner, close) {
        Some(e) => (&inner[..e], open.len() + e + close.len()),
        None => (inner, s.len()),
    };
    Some((len, cdata.then_some(text)))
}

/// Where the body of a chunk that starts at `from` ends: `Ok` at its
/// `</chunk`, the comments and CDATA sections in it passed over, or at the
/// end of `data` for a truncated document; `Err` at a chunk start tag met
/// first, which is the element the one before only named.
fn body_end(data: &[u8], from: usize) -> Result<usize, usize> {
    let mut i = from;
    while let Some(r) = memchr::memchr(b'<', &data[i..]) {
        let at = i + r;
        let rest = &data[at..];
        if rest.starts_with(b"</chunk") {
            return Ok(at);
        }
        if is_chunk_tag(rest) {
            return Err(at);
        }
        i = at + markup(rest).map_or(1, |(len, _)| len);
    }
    Ok(data.len())
}

/// Appends the text of a chunk's body to `out`, as the base64 decoder reads
/// it: character references resolved, the text of CDATA sections taken as it
/// is, comments dropped, whitespace dropped. A reference that is not to an
/// ASCII character is kept as written, which does not decode.
fn chunk_text(body: &[u8], out: &mut Vec<u8>) {
    let mut i = 0;
    while i < body.len() {
        if body[i] == b'<'
            && let Some((len, text)) = markup(&body[i..])
        {
            let text = text.unwrap_or_default();
            out.extend(text.iter().filter(|b| !b.is_ascii_whitespace()));
            i += len;
            continue;
        }
        if body[i] == b'&'
            && let Some((c, len)) = char_ref(&body[i..])
        {
            if !c.is_ascii_whitespace() {
                out.push(c);
            }
            i += len;
            continue;
        }
        if !body[i].is_ascii_whitespace() {
            out.push(body[i]);
        }
        i += 1;
    }
}

fn is_base64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
}

/// The ASCII character of the character reference `s` starts with
/// (`&#65;`, `&#x41;`), and its length.
fn char_ref(s: &[u8]) -> Option<(u8, usize)> {
    let rest = s.strip_prefix(b"&#")?;
    let (digits, radix) = match rest.strip_prefix(b"x") {
        Some(hex) => (hex, 16),
        None => (rest, 10),
    };
    let n = digits
        .iter()
        .take_while(|&&b| char::from(b).is_digit(radix))
        .count();
    if digits.get(n) != Some(&b';') {
        return None;
    }
    let text = std::str::from_utf8(&digits[..n]).ok()?;
    let c = u8::try_from(u32::from_str_radix(text, radix).ok()?).ok()?;
    c.is_ascii().then_some((c, s.len() - digits.len() + n + 1))
}

pub(crate) fn extract_xdp(data: &[u8], budget: &mut Budget, visit: Sink) -> crate::Extracted {
    let text = utf8_of(data, usize::MAX);
    let data: &[u8] = &text;
    let rooted = root_is_xdp(data);
    // Collect the base64 text of every <chunk>…</chunk>.
    let mut b64: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    while let Some(tag_start) = next_chunk(data, pos) {
        // The chunk body begins after the '>' that closes the opening tag.
        let Some(gt) = memchr::memchr(b'>', &data[tag_start..]) else {
            break;
        };
        let body_start = tag_start + gt + 1;
        // `<chunk/>` has no body.
        if data[body_start - 2] == b'/' {
            pos = body_start;
            continue;
        }
        // The body ends at the next "</chunk" (or EOF for a truncated doc). A
        // chunk that starts before it is the element; the one before was a
        // string.
        let body_end = match body_end(data, body_start) {
            Ok(end) => end,
            Err(inner) => {
                pos = inner;
                continue;
            }
        };
        let from = b64.len();
        chunk_text(&data[body_start..body_end], &mut b64);
        // In a text, a chunk that is not base64 is words, not part of a PDF.
        if !rooted && !b64[from..].iter().all(|&b| is_base64(b)) {
            b64.truncate(from);
        }
        // Bound the accumulated base64 so an XDP bomb can't blow past the budget
        // before we decode (4 base64 chars -> 3 bytes).
        let cap_peek = budget
            .limits
            .max_buffer_bytes
            .min(budget.limits.max_extracted_bytes);
        if b64.len() as u64 > cap_peek.saturating_mul(2).saturating_add(64) {
            return Err(LimitHit::new(
                "xdp: embedded PDF exceeds budget".to_string(),
            ));
        }
        pos = body_end.saturating_add(7).min(data.len()); // past "</chunk"
    }

    if b64.is_empty() {
        return Ok(None);
    }

    let decoded = base64::engine::general_purpose::STANDARD.decode(&b64);
    if decoded.is_err() && !rooted {
        return Ok(None);
    }
    budget.count_entry()?;
    let cap = budget.reserve()?;
    let out = decoded.map_err(|e| LimitHit::corrupt(format!("xdp base64: {e}")))?;
    if out.len() as u64 > cap {
        return Err(LimitHit::new(
            "xdp: embedded PDF exceeds budget".to_string(),
        ));
    }
    budget.commit(out.len() as u64);
    if let Some(r) = visit(Entry::new("embedded.pdf".to_string(), out), budget) {
        return Ok(Some(r));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xdp_single_chunk_roundtrip() {
        let pdf = b"%PDF-1.4 MALWARETEST body \nendobj\n%%EOF";
        let b64 = base64::engine::general_purpose::STANDARD.encode(pdf);
        let xdp = format!(
            "<xdp:xdp xmlns:xdp=\"http://ns.adobe.com/xdp/\">\
             <pdf xmlns=\"http://ns.adobe.com/xdp/pdf/\"><document><chunk>{b64}</chunk>\
             </document></pdf></xdp:xdp>"
        )
        .into_bytes();
        assert!(looks_like_xdp(&xdp));
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Xdp, &xdp, &mut budget).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "embedded.pdf");
        assert_eq!(entries[0].data, pdf);
    }

    /// An XDP in UTF-16 is typed and read, by its byte-order mark or, without
    /// one, by its first characters.
    #[test]
    fn a_utf16_xdp_is_typed_and_read() {
        let pdf = b"%PDF-1.4 MALWARETEST in UTF-16";
        let b64 = base64::engine::general_purpose::STANDARD.encode(pdf);
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n\
             <xdp:xdp xmlns:xdp=\"http://ns.adobe.com/xdp/\"><pdf><document>\
             <chunk>{b64}</chunk></document></pdf></xdp:xdp>"
        );
        let le: Vec<u8> = xml.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let be: Vec<u8> = xml.encode_utf16().flat_map(u16::to_be_bytes).collect();
        for (what, bytes) in [
            (
                "little endian with a mark",
                [&[0xFF, 0xFE][..], &le].concat(),
            ),
            ("big endian with a mark", [&[0xFE, 0xFF][..], &be].concat()),
            ("little endian", le),
            ("big endian", be),
        ] {
            assert!(looks_like_xdp(&bytes) && has_adobe_root(&bytes), "{what}");
            assert_eq!(
                crate::detect_head(&bytes),
                crate::Settled::Is(Format::Xdp),
                "{what}"
            );
            let mut budget = Budget::new(Limits::default());
            let entries = extract(Format::Xdp, &bytes, &mut budget).unwrap();
            assert_eq!(entries.len(), 1, "{what}");
            assert_eq!(entries[0].data, pdf, "{what}");
        }
        // UTF-32's mark is not UTF-16's.
        assert!(!looks_like_xdp(b"\xFF\xFE\0\0<\0\0\0x\0\0\0d\0\0\0p\0\0\0"));
    }

    #[test]
    fn xdp_multi_chunk_concatenated() {
        // Two chunks whose base64 concatenates to the full PDF (whitespace and
        // newlines between/within chunks must be ignored).
        let pdf = b"%PDF-1.5 MALWARETEST split across chunks";
        let full = base64::engine::general_purpose::STANDARD.encode(pdf);
        let (a, b) = full.split_at(full.len() / 2);
        let xdp = format!("<xdp><pdf><chunk>\n  {a}\n</chunk><chunk>{b}\n</chunk></pdf></xdp>")
            .into_bytes();
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Xdp, &xdp, &mut budget).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].data, pdf);
    }

    #[test]
    fn character_references_in_a_chunk_are_read() {
        let pdf = b"%PDF-1.4 MALWARETEST with escaped line ends";
        let b64 = base64::engine::general_purpose::STANDARD.encode(pdf);
        let (a, b) = b64.split_at(8);
        let a = format!("&#{};&#x{:x};{}", a.as_bytes()[0], a.as_bytes()[1], &a[2..]);
        let xdp = format!(
            "<?xml version=\"1.0\"?>\n<xdp:xdp xmlns:xdp=\"http://ns.adobe.com/xdp/\">\
             <pdf><document><chunk>{a}&#10;&#xD;&#x0a;{b}&#13;</chunk></document></pdf></xdp:xdp>"
        );
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Xdp, &xdp.as_bytes(), &mut budget).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].data, pdf);
    }

    /// A chunk's text in a CDATA section is read, and a comment in it is
    /// dropped, as an XML reader has them, a `</chunk>` inside either too.
    #[test]
    fn cdata_and_comments_in_a_chunk_are_read_as_xml_has_them() {
        let pdf = b"%PDF-1.4 MALWARETEST in a CDATA section";
        let b64 = base64::engine::general_purpose::STANDARD.encode(pdf);
        let (a, b) = b64.split_at(12);
        let xdp = format!(
            "<xdp:xdp xmlns:xdp=\"http://ns.adobe.com/xdp/\"><pdf><document>\
             <chunk><![CDATA[{a}]]><!-- </chunk> not the end -->\n{b}\
             <![CDATA[]]></chunk></document></pdf></xdp:xdp>"
        );
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Xdp, &xdp.as_bytes(), &mut budget).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].data, pdf);
    }

    #[test]
    fn a_text_that_names_the_tags_is_only_a_text() {
        for text in [
            &b"let s = \"<xdp><pdf><chunk>{b64}</chunk></pdf></xdp>\";\n"[..],
            b"// <pdf> holds a <chunk>, and the root is <xdp:xdp ...>.\n",
            b"notes\n<pdf><chunk>&#x2603;</chunk> and <chunk>QU JD!</chunk>\n",
            b"an unclosed <xdp><pdf><chunk>QUJ",
        ] {
            let mut budget = Budget::new(Limits::default());
            let entries = extract(Format::Xdp, &text, &mut budget);
            assert!(entries.unwrap().is_empty(), "{}", text.escape_ascii());
        }
        // Before the budget: the rest of a long text is not a chunk.
        let small = Limits {
            max_buffer_bytes: 16,
            ..Limits::default()
        };
        let long = [&b"<pdf><chunk>"[..], &b"a text, not base64. ".repeat(10)].concat();
        let mut budget = Budget::new(small);
        assert!(extract(Format::Xdp, &long, &mut budget).unwrap().is_empty());
    }

    #[test]
    fn an_xdp_whose_chunk_does_not_decode_is_corrupt() {
        for xdp in [
            &b"<?xml version=\"1.0\"?><!-- <a> --><?xfa generator=\"x\"?>\n\
               <xdp:xdp xmlns:xdp=\"http://ns.adobe.com/xdp/\"><pdf><chunk>{b64}</chunk>"[..],
            b"\xEF\xBB\xBF<x:xdp xmlns:x=\"http://ns.adobe.com/xdp/\"><pdf><chunk>QUJD&#xE9;</chunk>",
            b"<xdp><pdf><chunk>QUJ\n", // no closing tag
        ] {
            let mut budget = Budget::new(Limits::default());
            let hit = extract(Format::Xdp, &xdp, &mut budget).unwrap_err();
            assert_eq!(hit.kind, LimitKind::Corrupt, "{}", xdp.escape_ascii());
        }
    }

    /// In a text, a chunk that is not base64 is left out and the others are
    /// read; a mention of the tag before a chunk does not hide it.
    #[test]
    fn a_text_keeps_the_chunks_that_decode() {
        let pdf = b"%PDF-1.4 x";
        let b64 = base64::engine::general_purpose::STANDARD.encode(pdf);
        for text in [
            format!("notes\n<pdf><chunk>{b64}</chunk> and <chunk>&#x2603;</chunk>\n"),
            format!("see the <chunk> tag. <pdf><chunk>{b64}</chunk></pdf>"),
            format!("<chunk>x y!</chunk> <pdf><chunk>{b64}</chunk>"),
        ] {
            let mut budget = Budget::new(Limits::default());
            let entries = extract(Format::Xdp, &text.as_bytes(), &mut budget).unwrap();
            assert_eq!(entries.len(), 1, "{text}");
            assert_eq!(entries[0].data, pdf, "{text}");
        }
    }

    /// The root is found past a doctype that holds a `>`, and only `<chunk>`
    /// elements are chunks.
    #[test]
    fn the_root_and_the_chunks_are_found_as_xml_has_them() {
        let pdf = b"%PDF-1.4 x";
        let b64 = base64::engine::general_purpose::STANDARD.encode(pdf);
        // The root is the XDP's, so a chunk that does not decode is damage.
        for prolog in [
            "<!DOCTYPE xdp [ <!ELEMENT a (b)> ]>",
            "<!DOCTYPE x SYSTEM \"a>b\">",
            "<!DOCTYPE x [ <!-- ] > --> ]>",
        ] {
            let xdp = format!("{prolog}\n<xdp:xdp><pdf><chunk>QUJ</chunk></pdf></xdp:xdp>");
            let mut budget = Budget::new(Limits::default());
            let hit = extract(Format::Xdp, &xdp.as_bytes(), &mut budget).unwrap_err();
            assert_eq!(hit.kind, LimitKind::Corrupt, "{prolog}");
        }
        // Elements whose names start with `chunk`, and an empty chunk.
        let xdp = format!(
            "<xdp:xdp><pdf><chunk-id>7</chunk-id><chunks><chunk/>\
             <chunk n=\"1\">{b64}</chunk></chunks></pdf></xdp:xdp>"
        );
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Xdp, &xdp.as_bytes(), &mut budget).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].data, pdf);
    }

    #[test]
    fn truncated_chunk_does_not_panic() {
        let xdp = b"<xdp><pdf><chunk>QUJD".to_vec(); // no closing tag
        let mut budget = Budget::new(Limits::default());
        let _ = extract(Format::Xdp, &xdp, &mut budget);
    }
}
