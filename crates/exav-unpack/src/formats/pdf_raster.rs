//! The [`Raster`] of a PDF image XObject: how to read the bytes of its stream
//! as pixels, from the image dictionary. Data only, no pixels are built.

use std::collections::HashMap;
use std::sync::Arc;

use crate::hayro::syntax::filter::Filter;
use crate::hayro::syntax::object::dict::keys::{
    BITS_PER_COMPONENT, COLORSPACE, DECODE, HEIGHT, IMAGE_MASK, SUBTYPE, WIDTH,
};
use crate::hayro::syntax::object::{Array, Dict, Name, ObjRef, Object, Stream};
use crate::hayro::syntax::xref::XRef;
use crate::{Predictor, Raster, RasterCodec, RasterSpace};

/// The JBIG2 globals streams read so far, by object number: `None` for one
/// that could not be read. Several images name the same stream.
pub(crate) type Globals = HashMap<u32, Option<Arc<[u8]>>>;

/// Why a content stream is not read for the pictures it draws.
pub(super) const INLINE_IMAGE: &str =
    "PDF content stream holds an inline image, which is not read as a picture";

/// Whether the stream whose dictionary is `info` and whose decoded bytes are
/// `data` is a content stream (a page, a form, a pattern, a Type 3 glyph) that
/// holds an inline image: `BI`, the entries of its dictionary, `ID`. A stream
/// that says it is something else (an image, a font program, a profile, an
/// embedded file, a stream of objects) is not one.
pub(super) fn holds_inline_image(info: &Dict<'_>, data: &[u8]) -> bool {
    // Not followed: a `/Type` that is a reference is something else.
    let named = |key: &[u8], values: &[&str]| match info.get_raw::<Object<'_>>(key) {
        None => true,
        Some(crate::hayro::syntax::object::MaybeRef::NotRef(Object::Name(n))) => {
            values.contains(&n.as_str())
        }
        Some(_) => false,
    };
    // A page's content stream has a length and filters; a form says
    // `/XObject` `/Form`, a pattern `/Pattern`.
    let plain = named(b"Type", &["XObject", "Pattern"])
        && named(b"Subtype", &["Form"])
        && !["N", "Alternate", "Length1", "Length2", "Length3"]
            .iter()
            .any(|k| info.contains_key(k));
    plain && has_inline_image(data)
}

/// Whether the operators of a content stream have `BI` followed by a name,
/// as an inline image's dictionary starts. Strings, names and comments are
/// passed over, so that their text is not taken for an operator.
fn has_inline_image(data: &[u8]) -> bool {
    let blank = |b: u8| matches!(b, 0 | 9 | 10 | 12 | 13 | 32);
    let delimiter = |b: u8| {
        matches!(
            b,
            b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
        )
    };
    let mut i = 0;
    while let Some(&b) = data.get(i) {
        match b {
            b if blank(b) => i += 1,
            b'%' => {
                while data.get(i).is_some_and(|&c| c != b'\n' && c != b'\r') {
                    i += 1;
                }
            }
            b'(' => {
                let mut depth = 0usize;
                while let Some(&c) = data.get(i) {
                    i += 1;
                    match c {
                        b'\\' => i += 1,
                        b'(' => depth += 1,
                        b')' => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            }
            b'/' => {
                i += 1;
                while data.get(i).is_some_and(|&c| !blank(c) && !delimiter(c)) {
                    i += 1;
                }
            }
            b if delimiter(b) => i += 1,
            _ => {
                let start = i;
                while data.get(i).is_some_and(|&c| !blank(c) && !delimiter(c)) {
                    i += 1;
                }
                if &data[start..i] == b"BI" {
                    let mut j = i;
                    while data.get(j).is_some_and(|&c| blank(c)) {
                        j += 1;
                    }
                    if data.get(j) == Some(&b'/') {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// The raster of the image `stream`, when it is one whose bytes are samples or
/// a codec's stream that a consumer could decode. `None` for anything else:
/// not an image, a JPEG or JPEG 2000 file (read as the file it is), or a filter
/// no decoder here has. An image whose dictionary does not say how big it is
/// or how its samples are stored is a raster of the space
/// [`RasterSpace::Undescribed`] with no size, so that a consumer can say it
/// did not read it. `room` is the most the globals of a JBIG2 image may decode
/// to, when the document has not read them yet.
pub(super) fn raster_of(stream: &Stream<'_>, globals: &mut Globals, room: u64) -> Option<Raster> {
    let info = stream.dict();
    if !matches!(info.get::<Name<'_>>(SUBTYPE), Some(n) if n.as_str() == "Image") {
        return None;
    }
    let (predictor, codec) = coding(stream, globals, room)?;
    Some(described(info, predictor, codec).unwrap_or_else(|| Raster {
        space: RasterSpace::Undescribed,
        ..Raster::default()
    }))
}

/// The raster of an image whose bytes are coded as `predictor` and `codec`
/// say, or `None` when the dictionary leaves out or hides what a reader needs.
fn described(
    info: &Dict<'_>,
    predictor: Option<Predictor>,
    codec: Option<RasterCodec>,
) -> Option<Raster> {
    let size = |key: &[u8]| -> Option<u32> {
        u32::try_from(info.get::<i64>(key)?).ok().filter(|&n| n > 0)
    };
    let (width, height) = (size(WIDTH)?, size(HEIGHT)?);
    let mask = info.get::<bool>(IMAGE_MASK) == Some(true);
    let bits = if mask || codec.is_some() {
        1
    } else {
        match info.get::<i64>(BITS_PER_COMPONENT)? {
            n @ (1 | 2 | 4 | 8 | 16) => n as u8,
            _ => return None,
        }
    };
    let space = if mask {
        RasterSpace::Mask
    } else {
        let cs = info.get::<Object<'_>>(COLORSPACE)?;
        space(&cs, true)?
    };
    let decode = info.get::<Array<'_>>(DECODE).and_then(|a| {
        a.iter::<Object<'_>>()
            .take(8)
            .map(|o| match o {
                Object::Number(n) => Some(n.as_f32()).filter(|f| f.is_finite()),
                _ => None,
            })
            .collect::<Option<Vec<f32>>>()
    });
    Some(Raster {
        width,
        height,
        bits,
        space,
        decode,
        predictor,
        codec,
    })
}

/// What the filters leave of the stream: the predictor still to undo, or the
/// codec it still is. `None` when it is neither samples nor a codec's stream.
/// `room` is as for [`raster_of`].
fn coding(
    stream: &Stream<'_>,
    globals: &mut Globals,
    room: u64,
) -> Option<(Option<Predictor>, Option<RasterCodec>)> {
    let chain: Vec<(Option<Filter>, Dict<'_>)> = stream
        .chain()
        .into_iter()
        .filter(|(f, _)| *f != Some(Filter::Crypt))
        .collect();
    let Some(((last, parm), before)) = chain.split_last() else {
        return Some((None, None));
    };
    // Only a coding of the bytes may come before the last filter, and the
    // predictor is the last one's: a stream another filter works on after it
    // is not rows of samples.
    if before
        .iter()
        .any(|(f, p)| !f.is_some_and(is_decoder) || predictor_of(p).is_some())
    {
        return None;
    }
    match (*last)? {
        Filter::FlateDecode | Filter::LzwDecode | Filter::BrotliDecode => {
            Some((predictor_of(parm), None))
        }
        f if is_decoder(f) => Some((None, None)),
        Filter::CcittFaxDecode => Some((None, Some(ccitt(parm)))),
        Filter::Jbig2Decode => Some((
            None,
            Some(jbig2(parm, stream.dict().ctx().xref(), globals, room)),
        )),
        _ => None,
    }
}

/// Filters that only undo a coding of the bytes: what they leave is still the
/// image's samples, or the stream of its codec.
fn is_decoder(filter: Filter) -> bool {
    matches!(
        filter,
        Filter::FlateDecode
            | Filter::LzwDecode
            | Filter::BrotliDecode
            | Filter::Ascii85Decode
            | Filter::AsciiHexDecode
            | Filter::RunLengthDecode
    )
}

/// A JBIG2 stream with the globals `parm` names, when it names any.
fn jbig2(parm: &Dict<'_>, xref: &XRef, globals: &mut Globals, room: u64) -> RasterCodec {
    let Some(named) = parm.get_raw::<Object<'_>>(b"JBIG2Globals") else {
        return RasterCodec::Jbig2 {
            globals: None,
            globals_unread: false,
        };
    };
    let read = named
        .as_obj_ref()
        .and_then(|r| read_globals(r, xref, globals, room));
    RasterCodec::Jbig2 {
        globals_unread: read.is_none(),
        globals: read,
    }
}

/// The stream `named` refers to, decrypted and with its filters undone, when
/// that is a stream that decodes whole to at most `room` bytes. The bytes it
/// decodes to are counted with the ones parsed to reach it. A document reads
/// each stream once, whatever the number of images that name it, and the
/// answer (a failure too) is kept by its object number.
fn read_globals(named: ObjRef, xref: &XRef, globals: &mut Globals, room: u64) -> Option<Arc<[u8]>> {
    if let Some(read) = globals.get(&named.obj_number) {
        return read.clone();
    }
    let read = (|| {
        let stream = xref.get::<Stream<'_>>(named.into())?;
        let outcome = stream.decode_bounded(room, false);
        if outcome.truncated || outcome.failed || outcome.part_way || outcome.unknown_filter {
            return None;
        }
        xref.counters().add_parsed(outcome.data.len() as u64);
        Some(Arc::<[u8]>::from(outcome.data))
    })();
    globals.insert(named.obj_number, read.clone());
    read
}

/// The integer `key` of a `/DecodeParms` dictionary, or `default`.
fn int(parm: &Dict<'_>, key: &[u8], default: i64) -> i64 {
    parm.get::<i64>(key).unwrap_or(default)
}

fn flag(parm: &Dict<'_>, key: &[u8]) -> bool {
    parm.get::<bool>(key) == Some(true)
}

/// The predictor `parm` asks for. A value out of range is kept as one a
/// consumer refuses (0, or 255 for the kind).
fn predictor_of(parm: &Dict<'_>) -> Option<Predictor> {
    let kind = int(parm, b"Predictor", 1);
    (kind > 1).then(|| Predictor {
        kind: u8::try_from(kind).unwrap_or(u8::MAX),
        colors: u32::try_from(int(parm, b"Colors", 1)).unwrap_or(0),
        bits: u8::try_from(int(parm, b"BitsPerComponent", 8)).unwrap_or(0),
        columns: u32::try_from(int(parm, b"Columns", 1)).unwrap_or(0),
    })
}

fn ccitt(parm: &Dict<'_>) -> RasterCodec {
    RasterCodec::Ccitt {
        k: i32::try_from(int(parm, b"K", 0)).unwrap_or(0),
        end_of_line: flag(parm, b"EndOfLine"),
        encoded_byte_align: flag(parm, b"EncodedByteAlign"),
        black_is_1: flag(parm, b"BlackIs1"),
        columns: u32::try_from(int(parm, b"Columns", 1728)).unwrap_or(0),
        rows: u32::try_from(int(parm, b"Rows", 0)).unwrap_or(0),
    }
}

fn other(name: &str) -> RasterSpace {
    RasterSpace::Other(name.chars().take(32).collect())
}

fn named(name: &str) -> RasterSpace {
    match name {
        "DeviceGray" | "G" | "CalGray" => RasterSpace::Gray,
        "DeviceRGB" | "RGB" | "CalRGB" => RasterSpace::Rgb,
        "DeviceCMYK" | "CMYK" => RasterSpace::Cmyk,
        other_name => other(other_name),
    }
}

/// The color space `cs` names. `None` when it is not a name or an array, or a
/// reference to nothing.
fn space(cs: &Object<'_>, indexed_ok: bool) -> Option<RasterSpace> {
    match cs {
        Object::Name(n) => Some(named(n.as_str())),
        Object::Array(items) => {
            let mut parts = items.iter::<Object<'_>>();
            let Some(Object::Name(n)) = parts.next() else {
                return None;
            };
            Some(match n.as_str() {
                "Indexed" | "I" if indexed_ok => {
                    indexed(&mut parts).unwrap_or_else(|| other("Indexed"))
                }
                "ICCBased" => icc(parts.next()),
                n => named(n),
            })
        }
        _ => None,
    }
}

/// `[/ICCBased profile]`: by the profile's component count, else its
/// alternate space.
fn icc(profile: Option<Object<'_>>) -> RasterSpace {
    let Some(Object::Stream(profile)) = profile else {
        return other("ICCBased");
    };
    match profile.dict().get::<i64>(b"N") {
        Some(1) => RasterSpace::Gray,
        Some(3) => RasterSpace::Rgb,
        Some(4) => RasterSpace::Cmyk,
        _ => match profile.dict().get::<Name<'_>>(b"Alternate") {
            Some(n) => named(n.as_str()),
            None => other("ICCBased"),
        },
    }
}

/// `[/Indexed base hival lookup]`, the lookup a string or a stream, after the
/// name of the family.
fn indexed(parts: &mut dyn Iterator<Item = Object<'_>>) -> Option<RasterSpace> {
    // The base of an indexed space is not indexed, so it has no lookup.
    let base = space(&parts.next()?, false)?;
    let components = match base {
        RasterSpace::Gray => 1,
        RasterSpace::Rgb => 3,
        RasterSpace::Cmyk => 4,
        _ => return None,
    };
    let Object::Number(hival) = parts.next()? else {
        return None;
    };
    let hival = u8::try_from(hival.as_i64()).ok()?;
    let want = (usize::from(hival) + 1) * components;
    let mut palette = match parts.next()? {
        Object::String(s) => s.as_bytes().to_vec(),
        Object::Stream(s) => s.decode_bounded(want as u64, false).data,
        _ => return None,
    };
    palette.truncate(want);
    Some(RasterSpace::Indexed {
        base: Box::new(base),
        hival,
        palette,
    })
}
