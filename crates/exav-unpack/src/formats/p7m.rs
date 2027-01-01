//! CMS envelopes (RFC 5652, PKCS#7): `.p7m` and `.p7z` files, S/MIME.
//! `SignedData` that carries what it signs and `CompressedData` (RFC 3274) give
//! their content; an enveloped, authenticated-enveloped or encrypted one is
//! reported as encrypted. DER, BER (indefinite lengths, a content in segments),
//! and either as base64, with or without PEM lines.
//!
//! Signatures are not checked.

use std::borrow::Cow;

use crate::der::{self, context, header};
use crate::source::ByteSource;
use crate::{Budget, Format, LimitHit, stream};
use base64::Engine;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

/// What an envelope's content type says it is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Signed,
    Compressed,
    Encrypted,
}

/// The content types, as the bytes of their object identifiers.
const TYPES: &[(&[u8], Kind)] = &[
    // signedData, 1.2.840.113549.1.7.2
    (
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02],
        Kind::Signed,
    ),
    // compressedData, 1.2.840.113549.1.9.16.1.9
    (
        &[
            0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x09,
        ],
        Kind::Compressed,
    ),
    // envelopedData, 1.2.840.113549.1.7.3
    (
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03],
        Kind::Encrypted,
    ),
    // encryptedData, 1.2.840.113549.1.7.6
    (
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x06],
        Kind::Encrypted,
    ),
    // authEnvelopedData, 1.2.840.113549.1.9.16.1.23
    (
        &[
            0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x17,
        ],
        Kind::Encrypted,
    ),
];
/// How deep values may nest where they are walked.
const MAX_DEPTH: u32 = 16;
/// How much of a base64 text is decoded to tell an envelope.
const PROBE_CHARS: usize = 8192;

/// What an envelope holds.
pub struct Content<'a> {
    /// The signed content. A slice of the input for DER with a content in one
    /// piece.
    pub data: Cow<'a, [u8]>,
    /// `false` when the envelope ends or is damaged before its content does:
    /// `data` is what could be read.
    pub complete: bool,
}

/// The content of `data`, a `SignedData` envelope. `None` when `data` is not
/// one, or signs a content it does not carry. The content is never longer than
/// `data`.
pub fn content(data: &[u8]) -> Option<Content<'_>> {
    match envelope(data)? {
        (Kind::Signed, found) => Some(found),
        _ => None,
    }
}

/// The kind of the envelope `data` and its content, which an encrypted one
/// does not give.
fn envelope(data: &[u8]) -> Option<(Kind, Content<'_>)> {
    if data.first() == Some(&der::SEQUENCE) {
        return der_content(data);
    }
    let body = base64_body(data)?;
    // Only an envelope is worth decoding in full.
    if !is_envelope(data) {
        return None;
    }
    let (decoded, whole) = decode(body, usize::MAX);
    let (kind, found) = der_content(&decoded)?;
    Some((
        kind,
        Content {
            complete: found.complete && whole,
            data: Cow::Owned(found.data.into_owned()),
        },
    ))
}

/// The envelope's content as its one member. A content that could not be read
/// to its end is handed on as far as it goes, then reported.
pub(crate) fn walk(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let data = stream::read_whole(Format::P7m, src, budget)?;
    let Some((kind, found)) = envelope(&data) else {
        return Ok(None);
    };
    if kind == Kind::Encrypted {
        budget.count_entry()?;
        let e = crate::Entry::unsupported(
            "smime-message".to_string(),
            data.len() as u64,
            true,
            "S/MIME or CMS encrypted data: exav cannot decrypt it",
        );
        return stream::emit_entry(e, budget, visit);
    }
    if kind == Kind::Compressed && !found.data.is_empty() {
        budget.count_entry()?;
        let meta = stream::MemberMeta {
            name: "content".to_string(),
            comp_size: found.data.len() as u64,
            ..stream::MemberMeta::default()
        };
        let mut inflated = flate2::read::ZlibDecoder::new(&found.data[..]);
        let out = stream::emit_stream(&meta, &mut inflated, budget, visit)?;
        if out.is_some() {
            return Ok(out);
        }
    } else if !found.data.is_empty() {
        budget.count_entry()?;
        let len = found.data.len() as u64;
        let mut meta = stream::MemberMeta {
            name: "content".to_string(),
            comp_size: len,
            size: Some(len),
            ..stream::MemberMeta::default()
        };
        let mut bytes = &found.data[..];
        let out = match &found.data {
            // In one piece: the bytes of the envelope as they stand.
            Cow::Borrowed(part) => {
                let at = part.as_ptr() as usize - data.as_ptr() as usize;
                stream::emit_range(&mut meta, (at as u64, len), &mut bytes, budget, visit)?
            }
            Cow::Owned(_) => stream::emit_stream(&meta, &mut bytes, budget, visit)?,
        };
        if out.is_some() {
            return Ok(out);
        }
    }
    if !found.complete {
        return Err(LimitHit::corrupt(
            "p7m: the envelope ends or is damaged inside its content".to_string(),
        ));
    }
    Ok(None)
}

/// Whether a file starting with `head` is an envelope with a content, or an
/// encrypted one. `true` as well when `head` ends after the content type and
/// before anything says otherwise.
pub(crate) fn is_envelope(head: &[u8]) -> bool {
    if head.first() == Some(&der::SEQUENCE) {
        return !matches!(to_content(head), Walk::No);
    }
    base64_body(head)
        .is_some_and(|body| !matches!(to_content(&decode(body, PROBE_CHARS).0), Walk::No))
}

/// The base64 of a text envelope: what follows a PEM opening line, or the
/// whole text. A DER `SEQUENCE` starts with `M` in base64.
fn base64_body(data: &[u8]) -> Option<&[u8]> {
    let mut text = data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data);
    text = text.trim_ascii_start();
    if let Some(rest) = text.strip_prefix(b"-----BEGIN ") {
        let rest = [&b"PKCS7-----"[..], b"CMS-----", b"PKCS #7 SIGNED DATA-----"]
            .iter()
            .find_map(|label| rest.strip_prefix(*label))?;
        text = rest.trim_ascii_start();
    }
    text.starts_with(b"M").then_some(text)
}

/// Decode at most `max` base64 characters of `body`, white space skipped. The
/// flag is `false` when the text stops being base64 before a `-----` line or
/// its end.
fn decode(body: &[u8], max: usize) -> (Vec<u8>, bool) {
    let mut chars = Vec::new();
    let mut whole = true;
    let mut padded = false;
    for &b in body {
        if chars.len() >= max {
            break;
        }
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' if !padded => chars.push(b),
            b'=' => padded = true,
            b'-' => break,
            _ if b.is_ascii_whitespace() || b == 0 => {}
            _ => {
                whole = false;
                break;
            }
        }
    }
    // One character past a group of four is no byte.
    if chars.len() % 4 == 1 {
        chars.pop();
        whole = false;
    }
    let engine = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(DecodePaddingMode::Indifferent),
    );
    match engine.decode(&chars) {
        Ok(out) => (out, whole),
        Err(_) => (Vec::new(), false),
    }
}

/// Where the walk to the content of an envelope ends.
enum Walk<'a> {
    /// At the content's `OCTET STRING`, which starts here.
    Content(Kind, &'a [u8]),
    /// At an encrypted envelope, which gives none.
    Encrypted,
    /// Past the end of the input, after the content type.
    RanOut,
    /// No envelope, or one with no content.
    No,
}

/// Enter the constructed value at the front of `input`: its body, cut to what
/// there is. An indefinite one runs on to the end of the input.
fn enter(input: &[u8], want: u8) -> Result<(&[u8], bool), Walk<'_>> {
    match header(input) {
        Some((tag, len, rest)) if tag == want => Ok(match len {
            Some(len) if len <= rest.len() => (&rest[..len], true),
            _ => (rest, false),
        }),
        Some(_) => Err(Walk::No),
        None => Err(Walk::RanOut),
    }
}

/// What follows the value at the front of `input`. `None` when it does not end
/// inside the input, or nests past [`MAX_DEPTH`].
fn skip(input: &[u8], depth: u32) -> Option<&[u8]> {
    let (tag, len, mut rest) = header(input)?;
    match len {
        Some(len) => rest.get(len..),
        None => {
            if tag & 0x20 == 0 || depth >= MAX_DEPTH {
                return None;
            }
            loop {
                if let Some(after) = rest.strip_prefix(&[0, 0]) {
                    return Some(after);
                }
                rest = skip(rest, depth + 1)?;
            }
        }
    }
}

/// `ContentInfo { signedData, [0] SignedData { version, digestAlgorithms,
/// ContentInfo { type, [0] OCTET STRING } .. } }`, and `CompressedData`, whose
/// algorithm stands where the digests are. An encrypted one is told by its
/// `version` alone.
fn to_content(data: &[u8]) -> Walk<'_> {
    // A value known to be there, or the walk is over.
    macro_rules! entered {
        ($input:expr, $tag:expr, $short:expr) => {
            match enter($input, $tag) {
                Ok(v) => v,
                Err(Walk::RanOut) => return $short,
                Err(other) => return other,
            }
        };
    }
    let (info, _) = entered!(data, der::SEQUENCE, Walk::No);
    let Some((der::OID, Some(len), rest)) = header(info) else {
        return Walk::No;
    };
    let Some(&(_, kind)) = TYPES
        .iter()
        .find(|(oid, _)| len == oid.len() && rest.starts_with(oid))
    else {
        return Walk::No;
    };
    let (explicit, _) = entered!(&rest[len..], context(0), Walk::RanOut);
    let (signed, _) = entered!(explicit, der::SEQUENCE, Walk::RanOut);
    if kind == Kind::Encrypted {
        return match signed.first() {
            Some(&der::INTEGER) => Walk::Encrypted,
            Some(_) => Walk::No,
            None => Walk::RanOut,
        };
    }
    let Some(rest) = skip(signed, 0).and_then(|algorithms| skip(algorithms, 0)) else {
        return Walk::RanOut;
    };
    let (encap, encap_whole) = entered!(rest, der::SEQUENCE, Walk::RanOut);
    let Some(rest) = skip(encap, 0) else {
        return Walk::RanOut;
    };
    // Nothing after the type, or the end-of-contents of an indefinite one: the
    // content is elsewhere.
    if (rest.is_empty() && encap_whole) || rest.starts_with(&[0, 0]) {
        return Walk::No;
    }
    let (explicit, _) = entered!(rest, context(0), Walk::RanOut);
    match explicit.first() {
        Some(&tag) if tag == der::OCTET_STRING || tag == der::OCTET_STRING | 0x20 => {
            Walk::Content(kind, explicit)
        }
        Some(_) => Walk::No,
        None => Walk::RanOut,
    }
}

fn der_content(data: &[u8]) -> Option<(Kind, Content<'_>)> {
    let nothing = |complete| Content {
        data: Cow::Borrowed(&[]),
        complete,
    };
    let (kind, octets) = match to_content(data) {
        Walk::Content(kind, at) => (kind, at),
        Walk::Encrypted => return Some((Kind::Encrypted, nothing(true))),
        // The type was read: what it signs or wraps did not come.
        Walk::RanOut => return Some((Kind::Signed, nothing(false))),
        Walk::No => return None,
    };
    if let Some((der::OCTET_STRING, Some(len), rest)) = header(octets) {
        let found = Content {
            data: Cow::Borrowed(&rest[..len.min(rest.len())]),
            complete: len <= rest.len(),
        };
        return Some((kind, found));
    }
    let mut out = Vec::new();
    let complete = segments(octets, 0, &mut out).is_some();
    let found = Content {
        data: Cow::Owned(out),
        complete,
    };
    Some((kind, found))
}

/// Append to `out` the `OCTET STRING` at the front of `input`, in one piece or
/// in segments, and return what follows it. `None` when it is cut short or
/// malformed, with what could be read in `out`.
fn segments<'a>(input: &'a [u8], depth: u32, out: &mut Vec<u8>) -> Option<&'a [u8]> {
    let (tag, len, mut rest) = header(input)?;
    if tag == der::OCTET_STRING {
        let len = len?;
        out.extend_from_slice(&rest[..len.min(rest.len())]);
        return rest.get(len..);
    }
    if tag != der::OCTET_STRING | 0x20 || depth >= MAX_DEPTH {
        return None;
    }
    match len {
        Some(len) => {
            let mut body = &rest[..len.min(rest.len())];
            while !body.is_empty() {
                body = segments(body, depth + 1, out)?;
            }
            rest.get(len..)
        }
        None => loop {
            if let Some(after) = rest.strip_prefix(&[0, 0]) {
                return Some(after);
            }
            rest = segments(rest, depth + 1, out)?;
        },
    }
}

#[cfg(test)]
mod tests {
    use crate::{Budget, Format, Limits, detect, extract};

    #[test]
    fn a_compressed_envelope_gives_its_content() {
        // `openssl cms -compress` of the EICAR test file.
        let data: &[u8] = include_bytes!("../../tests/fixtures/p7m/compressed.p7z");
        assert_eq!(detect(&data), Some(Format::P7m));
        let got = extract(Format::P7m, &data, &mut Budget::new(Limits::default())).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].data, crate::eicar());
    }
}
