//! DICOM files (PS3.10) and the data element headers of PS3.5.
//!
//! A scan needs one thing of them: the data set of the deflated transfer
//! syntax is a raw deflate stream, and its member. Every other DICOM file is
//! read as it lies, and is not typed here. The viewer's reader uses the
//! element headers.
//!
//! ```text
//! preamble  128 bytes, free (a program header can be there)
//! "DICM"
//! group 2   file meta elements, explicit VR little endian
//! data set  as the transfer syntax (0002,0010) says
//! ```

use crate::source::ByteSource;

/// The deflated explicit VR little endian transfer syntax.
pub const DEFLATED: &str = "1.2.840.10008.1.2.1.99";

/// The length of a value that a delimiter ends.
pub const UNDEFINED: u32 = 0xFFFF_FFFF;

/// The header of a data element, an item or a delimiter.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    pub group: u16,
    pub element: u16,
    /// `[0, 0]` when the header carries none (implicit VR, items, delimiters).
    pub vr: [u8; 2],
    /// The length of the value, or [`UNDEFINED`].
    pub len: u32,
    /// The bytes of the header itself.
    pub size: usize,
}

/// Value representations whose explicit header has two reserved bytes and a
/// length of 32 bits.
fn long_form(vr: [u8; 2]) -> bool {
    matches!(
        &vr,
        b"OB"
            | b"OD"
            | b"OF"
            | b"OL"
            | b"OV"
            | b"OW"
            | b"SQ"
            | b"SV"
            | b"UC"
            | b"UN"
            | b"UR"
            | b"UT"
            | b"UV"
    )
}

/// The header at the start of `d`, or `None` when `d` ends inside it. With
/// `explicit`, a header whose two bytes for the VR are not capitals is read as
/// an implicit one, as other readers do.
pub fn header(d: &[u8], explicit: bool, big: bool) -> Option<Header> {
    let u16_at = |at: usize| {
        let b: [u8; 2] = d.get(at..at + 2)?.try_into().ok()?;
        Some(if big {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        })
    };
    let u32_at = |at: usize| {
        let b: [u8; 4] = d.get(at..at + 4)?.try_into().ok()?;
        Some(if big {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        })
    };
    let group = u16_at(0)?;
    let element = u16_at(2)?;
    let vr: [u8; 2] = d.get(4..6)?.try_into().ok()?;
    if !explicit || group == 0xFFFE || !vr.iter().all(u8::is_ascii_uppercase) {
        return Some(Header {
            group,
            element,
            vr: [0, 0],
            len: u32_at(4)?,
            size: 8,
        });
    }
    let (len, size) = if long_form(vr) {
        (u32_at(8)?, 12)
    } else {
        (u32::from(u16_at(6)?), 8)
    };
    Some(Header {
        group,
        element,
        vr,
        len,
        size,
    })
}

/// What the file meta group of a DICOM file says.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Meta {
    /// Where the data set starts.
    pub dataset: usize,
    /// The transfer syntax, [`DEFLATED`] if any element names it, else the last
    /// one; empty when none is there.
    pub syntax: String,
}

/// Where the file meta group starts: after the preamble and `DICM`, or at the
/// start for a file written without them.
fn meta_start(window: &dyn Fn(usize, usize) -> Vec<u8>) -> Option<usize> {
    if window(128, 4) == b"DICM" {
        return Some(132);
    }
    // Else an element a file meta group starts with, and its VR.
    let head = window(0, 6);
    matches!(
        head[..],
        [2, 0, 0, 0, b'U', b'L'] | [2, 0, 1, 0, b'O', b'B'] | [2, 0, 2 | 3 | 0x10, 0, b'U', b'I']
    )
    .then_some(0)
}

/// The file meta group of the object `window` reads (offset, length; short at
/// its end) of `size` bytes, or `None` when it is not a DICOM file.
pub(crate) fn meta_in(window: &dyn Fn(usize, usize) -> Vec<u8>, size: usize) -> Option<Meta> {
    let mut pos = meta_start(window)?;
    let mut syntax = String::new();
    // Where the group length says the group ends: the walk stops there, so
    // that a data set starting with what reads as a group 2 element is not
    // taken for one.
    let mut end = None;
    while end != Some(pos) {
        let Some(h) = header(&window(pos, 12), true, false) else {
            break;
        };
        if h.group != 2 || h.len == UNDEFINED {
            break;
        }
        let at = pos.checked_add(h.size)?;
        let next = at.checked_add(usize::try_from(h.len).ok()?)?;
        if h.element == 0 && h.len == 4 {
            let n: Option<[u8; 4]> = window(at, 4).try_into().ok();
            end = n.and_then(|n| next.checked_add(usize::try_from(u32::from_le_bytes(n)).ok()?));
        }
        if h.element == 0x10 && syntax != DEFLATED {
            let value = window(at, (h.len as usize).min(65));
            syntax = String::from_utf8_lossy(&value)
                .trim_end_matches(['\0', ' '])
                .to_string();
        }
        if next > size {
            pos = size;
            break;
        }
        pos = next;
    }
    Some(Meta {
        dataset: pos,
        syntax,
    })
}

/// [`meta_in`] of a whole object.
pub fn meta(src: &dyn ByteSource) -> Option<Meta> {
    meta_in(&|off, len| src.window(off, len).into_owned(), src.len())
}

/// Whether `src` is a DICOM file whose data set is deflated.
pub fn is_deflated(src: &dyn ByteSource) -> bool {
    meta(src).is_some_and(|m| m.syntax == DEFLATED)
}

/// The data set `data` of the deflated transfer syntax, up to `max` bytes (0:
/// no limit). `Err` says why it was not decoded to its end.
#[cfg(feature = "dicom")]
pub fn inflate(data: &[u8], max: u64) -> Result<Vec<u8>, &'static str> {
    use std::io::Read;
    let mut out = Vec::new();
    let cap = if max == 0 {
        u64::MAX
    } else {
        max.saturating_add(1)
    };
    crate::inflate::Inflate::new(data)
        .take(cap)
        .read_to_end(&mut out)
        .map_err(|_| "the deflated data set is damaged or cut short")?;
    if max != 0 && out.len() as u64 > max {
        return Err("the deflated data set is over the size limit");
    }
    Ok(out)
}

#[cfg(feature = "dicom")]
pub(crate) fn walk(
    src: &dyn ByteSource,
    budget: &mut crate::Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, crate::LimitHit> {
    use crate::source::{Reader, Sub};
    let Some(meta) = meta(src).filter(|m| m.syntax == DEFLATED) else {
        return Ok(None);
    };
    let at = meta.dataset.min(src.len());
    let data = Sub::new(src, at, src.len() - at);
    // A stream cut short is damage the walk must report: elsewhere it counts
    // as hiding nothing.
    let short = std::cell::Cell::new(false);
    let out = crate::stream::stream_single(
        &mut Reader::new(&data),
        budget,
        visit,
        "dicom-dataset",
        &mut |r| {
            Ok(Box::new(NoteEnd(
                crate::inflate::Inflate::new(std::io::BufReader::new(r)),
                &short,
            )) as Box<dyn std::io::Read + '_>)
        },
    )?;
    if out.is_none() && short.get() {
        return Err(crate::LimitHit::corrupt(
            "DICOM deflated data set is cut short".to_string(),
        ));
    }
    Ok(out)
}

/// Sets the flag when the stream ends before its last block.
#[cfg(feature = "dicom")]
struct NoteEnd<'a, R>(R, &'a std::cell::Cell<bool>);

#[cfg(feature = "dicom")]
impl<R: std::io::Read> std::io::Read for NoteEnd<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let out = self.0.read(buf);
        if let Err(e) = &out
            && e.kind() == std::io::ErrorKind::UnexpectedEof
        {
            self.1.set(true);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An element of group 2, explicit VR little endian.
    fn element(element: u16, vr: &[u8; 2], value: &[u8]) -> Vec<u8> {
        let mut out = vec![2, 0];
        out.extend(element.to_le_bytes());
        out.extend(vr);
        out.extend((value.len() as u16).to_le_bytes());
        out.extend(value);
        out
    }

    #[test]
    fn the_meta_group_ends_where_its_length_says() {
        let uid = element(0x10, b"UI", b"1.2.840.10008.1.2.1.99");
        let mut file = element(0, b"UL", &(uid.len() as u32).to_le_bytes());
        file.extend(&uid);
        let end = file.len();
        // A data set that starts with what reads as a group 2 element.
        file.extend(element(0x16, b"AE", b"hidden"));
        let m = meta(&&file[..]).unwrap();
        assert_eq!((m.dataset, m.syntax.as_str()), (end, DEFLATED));
        // Without a group length, the group goes on as long as its number.
        let file = [uid.clone(), element(0x16, b"AE", b"name")].concat();
        assert_eq!(meta(&&file[..]).unwrap().dataset, file.len());
    }

    #[test]
    fn a_file_needs_its_preamble_or_a_meta_group_at_its_start() {
        let uid = element(0x10, b"UI", b"1.2.840.10008.1.2.1.99");
        assert!(is_deflated(&&uid[..]));
        let mut file = vec![0; 128];
        file.extend(b"DICM");
        file.extend(&uid);
        assert!(is_deflated(&&file[..]));
        assert_eq!(meta(&&file[4..]), None);
        assert_eq!(meta(&&b"\x02\0\x10\0 a text"[..]), None);
    }
}
