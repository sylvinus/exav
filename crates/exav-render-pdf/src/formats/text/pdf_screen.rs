//! What a PDF declares before hayro is given it.
//!
//! hayro sizes its buffers by what an image says of itself, in its dictionary
//! or in the header of its JPEG, JPEG 2000 or JBIG2 data: a 123 KB file with
//! JBIG2 data for 100000 by 100000 pixels took it 8.9 GB. This reads those
//! numbers, and nothing else of the data, from every stream of the document,
//! and refuses a document in which one is past [`max_pixels`] or cannot be
//! read.

use crate::hayro::syntax::filter::Filter;
use crate::hayro::syntax::object::dict::keys::{HEIGHT, WIDTH};
use crate::hayro::syntax::object::{Dict, Object};
use crate::hayro::syntax::walk::{Again, Headers, resume_after_object};
use crate::hayro::syntax::xref::XRef;
use exav_unpack::{Limits, grouped, object_share};

/// Most pixels an image of the document may declare: a share of
/// `limits.max_buffer_bytes` (one pixel for two bytes of it, 1 << 27 at the
/// default, where an image is 536 MB of RGBA).
fn max_pixels(limits: &Limits) -> u64 {
    object_share(limits.max_buffer_bytes, 1 << 27)
}

/// Whether every image of `data` is within [`max_pixels`], by what it
/// declares. `limits.max_buffer_bytes` bounds what a stream decodes to before
/// its image codec; the streams of an encrypted file are read as `xref`
/// decrypts them. A `/Filter`, `/DecodeParms`, `/Width` or `/Height` that is a
/// reference is followed through the reader, and following them is held to
/// `limits.max_extracted_bytes` in all: past it the document is refused. A
/// document refused is `Err`, with why, naming the flag of the limit.
pub(super) fn images_are_small(xref: &XRef, limits: &Limits) -> Result<(), String> {
    let max = max_pixels(limits);
    let pixels = || {
        format!(
            "a picture of the PDF declares more than {} pixels, a share of --max-object-bytes",
            grouped(usize::try_from(max).unwrap_or(usize::MAX))
        )
    };
    let cap = limits.max_buffer_bytes;
    let counters = xref.counters();
    counters.set_max_decoded(cap);
    counters.set_room(limits.max_extracted_bytes);
    counters.set_entries(limits.max_members);
    let mut followed = 0u64;
    let mut pictures = 0u64;
    // The objects the scanner reads, where it reads them: what an object that
    // does not end where it says takes is not skipped (see `walk_objects` in
    // exav-unpack's PDF walk).
    let data = xref.bytes();
    let mut reached = 0;
    let mut again = Again::new(data.len(), limits.max_extracted_bytes);
    let mut search = Headers::new(data);
    while let Some(header) = search.find(reached) {
        let (parsed, end, _, ending) = xref.read_at(&header);
        reached = match &parsed {
            Some(object) => resume_after_object(data, &header, object, end, ending, &mut again),
            None => {
                again.take(end.saturating_sub(header.body));
                header.body
            }
        };
        // A picture could be in what is not read again.
        if let Some(why) = again.refusal() {
            return Err(why);
        }
        let (info, stream) = match &parsed {
            Some(Object::Stream(stream)) => (stream.dict(), Some(stream)),
            Some(Object::Dict(dict)) => (dict, None),
            _ => continue,
        };
        let size = declared(info);
        followed = followed.saturating_add(counters.take_parsed());
        if followed > limits.max_extracted_bytes {
            return Err(
                "the objects that the pictures of the PDF refer to come to more than \
                 --max-extracted-bytes"
                    .into(),
            );
        }
        if size.is_some_and(|(w, h)| w.saturating_mul(h) > max) {
            return Err(pixels());
        }
        let Some(stream) = stream else { continue };
        let Some(codec) = stream
            .chain()
            .into_iter()
            .find_map(|(filter, _)| filter.and_then(codec))
        else {
            continue;
        };
        // The data as the codec gets it, after the filters before it.
        let decoded = stream.decode_bounded(cap, false);
        followed = followed.saturating_add(counters.take_parsed());
        if decoded.truncated {
            return Err(
                "a picture of the PDF has a stream that decodes to more than --max-object-bytes"
                    .into(),
            );
        }
        pictures = pictures.saturating_add(decoded.data.len() as u64);
        if pictures > limits.max_extracted_bytes {
            return Err(
                "the streams of the pictures of the PDF decode to more than --max-extracted-bytes"
                    .into(),
            );
        }
        match header_dims(codec, &decoded.data) {
            Some((w, h)) if w.saturating_mul(h) <= max => {}
            Some(_) => return Err(pixels()),
            None => {
                return Err("the size of a picture of the PDF cannot be read from its data".into());
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Codec {
    Jpeg,
    Jpx,
    Jbig2,
}

/// The image codec a filter is, when it is one whose header is read.
fn codec(filter: Filter) -> Option<Codec> {
    match filter {
        Filter::DctDecode => Some(Codec::Jpeg),
        Filter::JpxDecode => Some(Codec::Jpx),
        Filter::Jbig2Decode => Some(Codec::Jbig2),
        _ => None,
    }
}

/// `/Width` and `/Height` of a dictionary, when it has both as integers or as
/// references to them.
fn declared(info: &Dict<'_>) -> Option<(u64, u64)> {
    let n = |k| info.get::<i64>(k).map(|v| u64::try_from(v).unwrap_or(0));
    Some((n(WIDTH)?, n(HEIGHT)?))
}

fn header_dims(codec: Codec, d: &[u8]) -> Option<(u64, u64)> {
    match codec {
        Codec::Jpeg => jpeg_dims(d),
        Codec::Jpx => jpx_dims(d),
        Codec::Jbig2 => jbig2_dims(d),
    }
}

fn be16(d: &[u8], at: usize) -> Option<u64> {
    Some(u64::from(u16::from_be_bytes(
        d.get(at..at + 2)?.try_into().ok()?,
    )))
}

fn be32(d: &[u8], at: usize) -> Option<u64> {
    Some(u64::from(u32::from_be_bytes(
        d.get(at..at + 4)?.try_into().ok()?,
    )))
}

/// A JPEG's size, from its first start-of-frame marker.
fn jpeg_dims(d: &[u8]) -> Option<(u64, u64)> {
    let mut at = 2;
    for _ in 0..4096 {
        if *d.get(at)? != 0xff {
            at += 1;
            continue;
        }
        let marker = *d.get(at + 1)?;
        match marker {
            0xff => at += 1,
            // Start of frame (not the Huffman table, the JPEG extension or the
            // arithmetic conditioning).
            0xc0..=0xcf if !matches!(marker, 0xc4 | 0xc8 | 0xcc) => {
                return Some((be16(d, at + 7)?, be16(d, at + 5)?));
            }
            // Markers without a length.
            0x00 | 0x01 | 0xd0..=0xd9 => at += 2,
            _ => at += 2 + usize::try_from(be16(d, at + 2)?).ok()?,
        }
    }
    None
}

/// A JPEG 2000 image's size: from the codestream's SIZ marker, or the `ihdr`
/// box of a JP2 file.
fn jpx_dims(d: &[u8]) -> Option<(u64, u64)> {
    let head = &d[..d.len().min(4096)];
    if let Some(at) = memchr::memmem::find(head, b"ihdr") {
        return Some((be32(d, at + 8)?, be32(d, at + 4)?));
    }
    let at = memchr::memmem::find(head, &[0xff, 0x4f, 0xff, 0x51])? + 2;
    let (x, y) = (be32(d, at + 6)?, be32(d, at + 10)?);
    let (xo, yo) = (be32(d, at + 14)?, be32(d, at + 18)?);
    Some((x.saturating_sub(xo), y.saturating_sub(yo)))
}

/// A JBIG2 page's size, from its page information segment (embedded
/// organisation, as PDF has it: a run of segments).
fn jbig2_dims(d: &[u8]) -> Option<(u64, u64)> {
    let mut at = 0usize;
    for _ in 0..64 {
        let number = be32(d, at)?;
        let flags = *d.get(at + 4)?;
        let kind = flags & 0x3f;
        let mut p = at + 5;
        // Referred-to segments: a count, retain bits, and their numbers.
        let first = *d.get(p)?;
        let count = if first >> 5 == 7 {
            let n = be32(d, p)? & 0x1fff_ffff;
            p += 4 + usize::try_from(n + 1).ok()?.div_ceil(8);
            n
        } else {
            p += 1;
            u64::from(first >> 5)
        };
        let size = if number <= 256 {
            1
        } else if number <= 65536 {
            2
        } else {
            4
        };
        p += usize::try_from(count).ok()?.checked_mul(size)?;
        // The page the segment belongs to, then its length.
        p += if flags & 0x40 != 0 { 4 } else { 1 };
        let length = be32(d, p)?;
        p += 4;
        if kind == 48 {
            return Some((be32(d, p)?, be32(d, p + 4)?));
        }
        if length == 0xffff_ffff {
            return None;
        }
        at = p.checked_add(usize::try_from(length).ok()?)?;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use exav_unpack::DEFAULT_MAX_BUFFER_BYTES;
    use exav_unpack::page_text::{Cipher, Doc};

    /// A file with one image of `w` by `h` pixels, by its dictionary.
    fn image(w: u64, h: u64) -> Vec<u8> {
        format!(
            "%PDF-1.4\n6 0 obj<</Type/XObject/Subtype/Image/Width {w}/Height {h}\
             /ColorSpace/DeviceGray/BitsPerComponent 8/Length 4>>\nstream\nabcd\nendstream\n\
             endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n"
        )
        .into_bytes()
    }

    fn screened(data: &[u8], max_buffer_bytes: u64) -> Result<(), String> {
        let mut limits = Limits::default();
        limits.max_buffer_bytes = max_buffer_bytes;
        let doc = Doc::new(data, &limits);
        images_are_small(&doc.reading(&Cipher::Plain), &limits)
    }

    /// Thousands of objects inside one another refuse the document; a few do
    /// not.
    #[test]
    fn objects_inside_one_another_are_screened_within_a_bound() {
        let nested = |n: usize| {
            let mut pdf: String = (1..=n).map(|i| format!("{i} 0 obj (")).collect();
            pdf.push_str(&")".repeat(n));
            screened(pdf.as_bytes(), DEFAULT_MAX_BUFFER_BYTES)
        };
        assert_eq!(nested(20), Ok(()));
        let why = nested(4000).unwrap_err();
        assert!(why.ends_with("a share of --max-extracted-bytes"), "{why}");
    }

    /// One pixel for two bytes of the object limit, round down, and none when
    /// it is lifted.
    #[test]
    fn the_bound_on_pixels_follows_the_object_limit() {
        let data = image(12_000, 12_000);
        assert_eq!(max_pixels(&Limits::default()), 134_217_728);
        let why = screened(&data, DEFAULT_MAX_BUFFER_BYTES).unwrap_err();
        assert!(
            why.ends_with("134,217,728 pixels, a share of --max-object-bytes"),
            "{why}"
        );
        assert_eq!(screened(&data, 288_000_000), Ok(()));
        let why = screened(&data, 287_999_999).unwrap_err();
        assert!(
            why.ends_with("143,999,999 pixels, a share of --max-object-bytes"),
            "{why}"
        );
        assert_eq!(screened(&data, u64::MAX), Ok(()));
    }
}
