//! TNEF (`winmail.dat`) attachment extractor.
//!
//! Implemented from the public **[MS-OXTNEF]** specification. TNEF is the
//! container Outlook/Exchange uses to carry message properties and file
//! attachments; malware hides its payload in the embedded attachment, so we
//! carve attachment attributes out for the engine to recurse into.
//!
//! Structure (little-endian): a `u32` signature `0x223E9F78`, a `u16` key, then a
//! sequence of attribute records: a `u8` level (`1` = message, `2` = attachment),
//! a `u32` whose low 16 bits are the attribute id and high 16 the type, a `u32`
//! length, `length` data bytes, and a `u16` checksum (not verified). We emit the
//! attachment-level attributes `attAttachData` (`0x800F`, the file bytes) and
//! `attAttachment` (`0x9005`, a MAPI property list), named by the
//! `attAttachTitle` (`0x8010`) before them, and from the property lists of the
//! message (`attMsgProps`, `0x9003`) and of the attachments the compressed RTF
//! body and the attached objects.
//!
//! Every length is clamped to the bytes actually present, so hostile/truncated
//! input cannot panic or read out of bounds.

use crate::*;

/// Signature `0x223E9F78`, little-endian.
const TNEF_SIGNATURE_LE: [u8; 4] = [0x78, 0x9F, 0x3E, 0x22];

const LVL_ATTACHMENT: u8 = 0x02;
const ATT_MSGPROPS: u16 = 0x9003;
/// `PidTagRtfCompressed` and `PidTagAttachDataObject`/`Binary`.
const PID_RTF_COMPRESSED: u16 = 0x1009;
const PID_ATTACH_DATA: u16 = 0x3701;
const PT_OBJECT: u16 = 0x000D;
const PT_BINARY: u16 = 0x0102;
/// The flag of a multiple-valued property type.
const MULTIPLE: u16 = 0x1000;
/// The interface identifier that starts an object's value.
const IID_LEN: usize = 16;
const ATT_ATTACHDATA: u16 = 0x800F;
const ATT_ATTACHTITLE: u16 = 0x8010;
const ATT_ATTACHMENT: u16 = 0x9005;

/// A NUL-terminated attachment title → `String` (lossy UTF-8).
fn attachment_name(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Walk a TNEF blob, each attachment streamed from where it lies, then what
/// its property lists hold.
pub(crate) fn walk(
    src: &dyn crate::source::ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let mut source = crate::source::Reader::new(src);
    let found = records(&mut source, budget.limits().max_buffer_bytes)?;
    let members = crate::stream::Region::list(found.attachments);
    if let Some(t) = crate::stream::stream_stored_ranges(src, budget, visit, members)? {
        return Ok(Some(t));
    }
    for list in &found.properties {
        if let Some(t) = walk_properties(src, list, budget, visit)? {
            return Ok(Some(t));
        }
    }
    Ok(None)
}

/// A property list of the message or of an attachment.
struct Properties {
    /// The attachment's title, empty for the message's list.
    name: String,
    offset: u64,
    size: u64,
    /// Whether the file holds all of the attribute.
    whole: bool,
}

#[derive(Default)]
struct Records {
    /// Each attachment payload as `(name, offset, size)`.
    attachments: Vec<(String, u64, u64)>,
    properties: Vec<Properties>,
}

/// Walk the TLV records off a seekable source; titles are read to name the
/// attachments.
fn records<R: std::io::Read + std::io::Seek>(
    source: &mut R,
    max_buffer: u64,
) -> Result<Records, LimitHit> {
    use std::io::SeekFrom;
    let len = source
        .seek(SeekFrom::End(0))
        .map_err(|e| LimitHit::corrupt(format!("tnef: {e}")))?;
    let sig = crate::read_at(source, 0, 6)?;
    if sig.len() < 6 || sig[0..4] != TNEF_SIGNATURE_LE {
        return Ok(Records::default());
    }
    let mut out = Records::default();
    let mut name: Option<String> = None;
    let mut names = 0u64;
    let mut pos = 6u64;
    while pos < len {
        let hdr = crate::read_at(source, pos, 9)?; // level(1) + type_and_id(4) + length(4)
        if hdr.len() < 9 || hdr[0] == 0 {
            break;
        }
        let level = hdr[0];
        let tag = (u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) & 0xFFFF) as u16;
        let length = u32::from_le_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) as u64;
        pos += 9;
        if length == 0 {
            continue;
        }
        let data_start = pos;
        let clamped = length.min(len - data_start);
        let truncated = clamped < length;
        if level == LVL_ATTACHMENT {
            match tag {
                ATT_ATTACHTITLE => {
                    let n = clamped.min(max_buffer) as usize;
                    let buf = crate::read_at(source, data_start, n)?;
                    name = Some(attachment_name(&buf));
                }
                ATT_ATTACHDATA | ATT_ATTACHMENT => {
                    let name = name
                        .clone()
                        .unwrap_or_else(|| "tnef-attachment".to_string());
                    // One title can be followed by any number of attachments.
                    names = names.saturating_add(name.len() as u64);
                    if names > max_buffer {
                        return Err(LimitHit::new(
                            "tnef: the titles of the attachments are longer than \
                             --max-object-bytes in all"
                                .to_string(),
                        ));
                    }
                    if tag == ATT_ATTACHMENT {
                        out.properties.push(Properties {
                            name: name.clone(),
                            offset: data_start,
                            size: clamped,
                            whole: !truncated,
                        });
                    }
                    out.attachments.push((name, data_start, clamped));
                }
                _ => {}
            }
        } else if tag == ATT_MSGPROPS {
            out.properties.push(Properties {
                name: String::new(),
                offset: data_start,
                size: clamped,
                whole: !truncated,
            });
        }
        pos = data_start + clamped + 2; // skip data + checksum
        if truncated {
            break;
        }
    }
    Ok(out)
}

/// The members of a property list: a message's compressed RTF body, and the
/// data of an attachment.
fn walk_properties(
    src: &dyn crate::source::ByteSource,
    list: &Properties,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    use crate::stream::emit_entry;
    let cap = budget.limits.max_buffer_bytes;
    if list.size > cap {
        budget.skip(format_args!(
            "TNEF property list past --max-object-bytes {cap}"
        ));
    }
    let blob = src.window(
        crate::bytes::to_usize(list.offset),
        crate::bytes::to_usize(list.size.min(cap)),
    );
    let mut values = Vec::new();
    let read = property_values(&blob, &mut values);
    // An attachment has one object: the first takes the title.
    let mut title = list.name.as_str();
    for (id, kind, value) in values {
        let entry = match (id, kind) {
            (PID_RTF_COMPRESSED, PT_BINARY) => super::rtfcp::member(value, budget)?,
            // An object's data follows its interface identifier.
            (PID_ATTACH_DATA, PT_BINARY | PT_OBJECT) => {
                let skip = if kind == PT_OBJECT { IID_LEN } else { 0 };
                match value.get(skip..).filter(|d| !d.is_empty()) {
                    Some(data) => {
                        budget.count_entry()?;
                        let name = match std::mem::take(&mut title) {
                            "" => "tnef-attached-object",
                            name => name,
                        };
                        Some(held(name, data, budget)?)
                    }
                    None => None,
                }
            }
            _ => None,
        };
        if let Some(entry) = entry
            && let Some(t) = emit_entry(entry, budget, visit)?
        {
            return Ok(Some(t));
        }
    }
    if !read && list.whole && list.size <= cap {
        let entry = Entry::unsupported(
            "tnef-properties".to_string(),
            list.size,
            false,
            "TNEF message properties that cannot be read",
        );
        return emit_entry(entry, budget, visit);
    }
    Ok(None)
}

/// An attached object's data as a member, within the budget.
fn held(name: &str, data: &[u8], budget: &mut Budget) -> Result<Entry, LimitHit> {
    if data.len() as u64 > budget.reserve()? {
        return Ok(Entry::over_limit(
            name.to_string(),
            data.len() as u64,
            "TNEF attached object exceeds the per-member budget",
        ));
    }
    budget.commit(data.len() as u64);
    Ok(Entry::new(name.to_string(), data.to_vec()))
}

/// Collect the single binary and object values of a property list
/// ([MS-OXTNEF] 2.1.3.4) as `(id, type, value)`. False when the list cannot be
/// read to its end; a value that is cut is given as far as it goes.
fn property_values<'a>(mut blob: &'a [u8], found: &mut Vec<(u16, u16, &'a [u8])>) -> bool {
    /// The next `n` bytes, or what is left.
    fn take<'a>(blob: &mut &'a [u8], n: usize) -> (&'a [u8], bool) {
        let (head, tail) = blob.split_at(n.min(blob.len()));
        *blob = tail;
        (head, head.len() == n)
    }
    fn word(blob: &mut &[u8]) -> Option<u32> {
        take(blob, 4)
            .0
            .first_chunk()
            .copied()
            .map(u32::from_le_bytes)
    }
    fn padded(n: usize) -> usize {
        n.saturating_add(3) & !3
    }
    let Some(count) = word(&mut blob) else {
        return false;
    };
    for _ in 0..count {
        let Some(tag) = word(&mut blob) else {
            return false;
        };
        let (kind, id) = (tag as u16, (tag >> 16) as u16);
        if id >= 0x8000 {
            // A named property: a GUID, then a number or a name.
            take(&mut blob, 16);
            match (word(&mut blob), word(&mut blob)) {
                (Some(0), Some(_)) => {}
                (Some(1), Some(len)) => {
                    take(&mut blob, padded(len as usize));
                }
                _ => return false,
            }
        }
        let many = kind & MULTIPLE != 0;
        let fixed: Option<usize> = match kind & !MULTIPLE {
            0x0000 | 0x0001 => Some(0),
            // 16 and 32-bit integers, float, error and Boolean.
            0x0002 | 0x0003 | 0x0004 | 0x000A | 0x000B => Some(4),
            // Double, currency, application time, 64-bit integer, time.
            0x0005 | 0x0006 | 0x0007 | 0x0014 | 0x0040 => Some(8),
            0x0048 => Some(16),
            // Object, the two strings, binary.
            PT_OBJECT | 0x001E | 0x001F | PT_BINARY => None,
            _ => return false,
        };
        // A variable value is counted even when there is one.
        let values = match (many, fixed) {
            (false, Some(_)) => 1,
            _ => match word(&mut blob) {
                Some(n) => n,
                None => return false,
            },
        };
        if let Some(size) = fixed {
            if !take(&mut blob, size.saturating_mul(values as usize)).1 {
                return false;
            }
            continue;
        }
        for _ in 0..values {
            let Some(len) = word(&mut blob) else {
                return false;
            };
            let (value, whole) = take(&mut blob, len as usize);
            if !many {
                found.push((id, kind, value));
            }
            if !whole {
                return false;
            }
            take(&mut blob, padded(value.len()) - value.len());
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_record(out: &mut Vec<u8>, tag: u16, payload: &[u8]) {
        out.push(LVL_ATTACHMENT);
        out.extend_from_slice(&(tag as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        out.extend_from_slice(&0u16.to_le_bytes()); // checksum (ignored)
    }

    fn minimal_tnef() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&TNEF_SIGNATURE_LE);
        out.extend_from_slice(&0x1234u16.to_le_bytes());
        push_record(&mut out, ATT_ATTACHTITLE, b"evil.exe\0");
        push_record(&mut out, ATT_ATTACHDATA, b"MALWARETEST");
        out
    }

    #[test]
    fn extracts_named_attachment() {
        let blob = minimal_tnef();
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Tnef, &blob, &mut budget).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "evil.exe");
        assert_eq!(entries[0].data, b"MALWARETEST");
    }

    /// The message's list gives the RTF of a compressed body (here stored as
    /// it is, `MELA`), an attachment's list the object after its interface
    /// identifier, past a named property and a string.
    #[test]
    fn a_property_list_gives_the_rtf_body_and_the_attached_object() {
        fn value(out: &mut Vec<u8>, kind: u16, id: u16, data: &[u8]) {
            out.extend_from_slice(&kind.to_le_bytes());
            out.extend_from_slice(&id.to_le_bytes());
            if id >= 0x8000 {
                out.extend_from_slice(&[7; 16]);
                out.extend_from_slice(&1u32.to_le_bytes());
                out.extend_from_slice(&6u32.to_le_bytes());
                out.extend_from_slice(b"n\0m\0\0\0\0\0");
            }
            out.extend_from_slice(&1u32.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(data);
            out.resize(out.len().next_multiple_of(4), 0);
        }
        let mut body = 25u32.to_le_bytes().to_vec();
        body.extend_from_slice(&9u32.to_le_bytes());
        body.extend_from_slice(b"MELA\0\0\0\0{\\rtf1 x}");
        let mut message = 2u32.to_le_bytes().to_vec();
        value(&mut message, 0x001F, 0x8001, b"s\0\0\0");
        value(&mut message, PT_BINARY, PID_RTF_COMPRESSED, &body);
        let mut attachment = 1u32.to_le_bytes().to_vec();
        let object = [&[1u8; IID_LEN][..], b"an object"].concat();
        value(&mut attachment, PT_OBJECT, PID_ATTACH_DATA, &object);

        let mut blob = TNEF_SIGNATURE_LE.to_vec();
        blob.extend_from_slice(&0u16.to_le_bytes());
        for (level, tag, data) in [
            (1u8, ATT_MSGPROPS, &message),
            (LVL_ATTACHMENT, ATT_ATTACHMENT, &attachment),
        ] {
            blob.push(level);
            blob.extend_from_slice(&u32::from(tag).to_le_bytes());
            blob.extend_from_slice(&(data.len() as u32).to_le_bytes());
            blob.extend_from_slice(data);
            blob.extend_from_slice(&0u16.to_le_bytes());
        }
        let read = |blob: &[u8]| {
            let mut budget = Budget::new(Limits::default());
            extract(Format::Tnef, &blob, &mut budget).unwrap()
        };
        let entries = read(&blob);
        assert!(
            entries.iter().all(|e| e.unsupported.is_none()),
            "{entries:?}"
        );
        assert!(entries.iter().any(|e| e.data == b"{\\rtf1 x}"));
        assert!(entries.iter().any(|e| e.data == b"an object"));

        // A property type that is not known stops the list, which is said.
        let at = blob.windows(2).position(|w| w == [0x1F, 0x00]).unwrap();
        blob[at] = 0x33;
        assert!(read(&blob).iter().any(|e| e.unsupported.is_some()));
    }

    /// A title is held once for each attachment after it: past the buffer limit
    /// in all, the list ends as a limit.
    #[test]
    fn attachments_that_share_a_long_title_are_held_to_the_buffer_limit() {
        let mut blob = TNEF_SIGNATURE_LE.to_vec();
        blob.extend_from_slice(&0u16.to_le_bytes());
        push_record(&mut blob, ATT_ATTACHTITLE, &[b'A'; 1000]);
        for _ in 0..50 {
            push_record(&mut blob, ATT_ATTACHDATA, b"xy");
        }
        let list = |max| records(&mut std::io::Cursor::new(&blob), max);
        assert_eq!(list(50_000).unwrap().attachments.len(), 50);
        assert!(!list(49_999).err().unwrap().is_corrupt());
    }

    #[test]
    fn truncated_length_no_panic() {
        let mut blob = Vec::new();
        blob.extend_from_slice(&TNEF_SIGNATURE_LE);
        blob.extend_from_slice(&0u16.to_le_bytes());
        blob.push(LVL_ATTACHMENT);
        blob.extend_from_slice(&(ATT_ATTACHDATA as u32).to_le_bytes());
        blob.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        blob.extend_from_slice(b"short");
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Tnef, &blob, &mut budget).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].data, b"short");
    }

    #[test]
    fn non_tnef_yields_nothing() {
        let mut budget = Budget::new(Limits::default());
        assert!(
            extract(Format::Tnef, b"not a tnef file", &mut budget)
                .unwrap()
                .is_empty()
        );
    }
}
