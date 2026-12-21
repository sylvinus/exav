//! NSIS (Nullsoft Scriptable Install System) installer extractor.
//!
//! Implemented from NSIS's own **zlib-licensed** format headers
//! (`Source/exehead/fileform.h`) and public reverse-engineering. An NSIS
//! installer is a PE stub (`MZ…`) followed by a *firstheader* and a compressed
//! data block:
//!
//! ```text
//! firstheader (0x1c bytes):
//!   0x00 u32     flags
//!   0x04 u8[16]  signature = LE 0xDEADBEEF + "NullsoftInst"
//!   0x14 u32     header_size
//!   0x18 u32     archive_size   // bytes from the firstheader through the CRC
//!   0x1c ...     data block
//! ```
//!
//! The data block is either **solid** (one compressed stream over the whole
//! region) or **non-solid** (a sequence of `[u32 size][data]` blocks; the top bit
//! of `size` marks a block compressed). Compression is raw DEFLATE, LZMA, or
//! NSIS's modified bzip2, chosen from a block's leading bytes.
//!
//! Safe/partial: try a solid decode first, else walk the block sequence; a block
//! whose codec can't be decoded is surfaced as `unsupported`. All sizes are
//! attacker-controlled, so arithmetic saturates, slices are clamped, block count
//! is capped, and each decode is bounded by the [`Budget`].

use crate::source::Reader;
use crate::*;
use std::io::{BufReader, Cursor, Read};
use std::ops::Range;

/// 16-byte firstheader signature: LE `0xDEADBEEF` then ASCII `"NullsoftInst"`.
pub(crate) const NSIS_SIG: [u8; 16] = [
    0xEF, 0xBE, 0xAD, 0xDE, b'N', b'u', b'l', b'l', b's', b'o', b'f', b't', b'I', b'n', b's', b't',
];

const FIRSTHEADER_LEN: usize = 0x1c;
/// `firstheader.flags`: the installer carries no CRC-32 after its data.
const FH_FLAGS_NO_CRC: u32 = 4;
const SOLID_MIN_OUTPUT: usize = 64;

#[inline]
fn u32le(d: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([d[off], d[off + 1], d[off + 2], d[off + 3]])
}

/// The firstheader offset (its `flags` field, 4 bytes before the signature).
fn find_firstheader(src: &dyn ByteSource) -> Option<usize> {
    src.find(&NSIS_SIG, 0, src.len())?.checked_sub(4)
}

/// The bytes of `src` that [`walk`] reads: the firstheader and the data after
/// it, as far as the header says they run.
pub(crate) fn extent(src: &dyn ByteSource) -> Option<(u64, u64)> {
    let fh = find_firstheader(src)?;
    let first = src.window(fh, FIRSTHEADER_LEN);
    if first.len() < FIRSTHEADER_LEN {
        return None;
    }
    let end = fh
        .saturating_add(u32le(&first, 0x18) as usize)
        .min(src.len())
        .max(fh + FIRSTHEADER_LEN);
    Some((fh as u64, (end - fh) as u64))
}

/// True if `p` is a PE stub carrying the NSIS firstheader signature: in its
/// start, or in the bytes after its image, where the installer's data is.
pub(crate) fn is_nsis(p: &crate::Probe) -> bool {
    if !p.head.starts_with(b"MZ") {
        return false;
    }
    // As `find_firstheader` finds it, past the 4 bytes of flags before it.
    let in_start = memchr::memmem::find(p.searched_start(), &NSIS_SIG).is_some_and(|at| at >= 4);
    in_start
        || p.after_image()
            .is_some_and(|(_, after)| memchr::memmem::find(&after, &NSIS_SIG).is_some())
}

/// The installer of the executable `src`, its data block read from the
/// firstheader on, from where it lies. The stub before it is only searched for
/// the signature. A solid stream is decoded as it is read, and handed over as it
/// is decoded when it is longer than a member may be held; so is a block of a
/// non-solid installer.
pub(crate) fn walk(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    extract_nsis(src, budget, visit)
}

fn extract_nsis(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let Some(fh) = find_firstheader(src) else {
        return Ok(None);
    };
    let first = src.window(fh, FIRSTHEADER_LEN);
    if first.len() < FIRSTHEADER_LEN {
        return Ok(None);
    }
    let data_start = fh + FIRSTHEADER_LEN;
    let len = src.len();
    // The size counts from the firstheader itself, and takes in the CRC-32
    // that follows the data unless the installer was built without one.
    let flags = u32le(&first, 0);
    let archive_size = u32le(&first, 0x18) as usize;
    let crc_len = if flags & FH_FLAGS_NO_CRC == 0 { 4 } else { 0 };
    let arch_end = fh
        .saturating_add(archive_size)
        .saturating_sub(crc_len)
        .min(len);
    if arch_end <= data_start {
        return Ok(None);
    }
    // The file ends before the data does: what is missing is absent.
    let cut_by_eof = fh.saturating_add(archive_size).saturating_sub(crc_len) > len;
    // Solid attempt: the whole data block as one compressed stream, read from
    // `src` as the decoder asks. Taken when it decodes whole, or, decoded part
    // way, when it opens as a solid stream does: with the header block,
    // `header_size` bytes long. A non-solid block read as one stream decodes,
    // if at all, to bytes that do not.
    let header_size = u32le(&first, 0x14);
    let cap = budget.reserve()?;
    let opens_solid = |data: &[u8]| {
        header_size != 0 && data.len() >= 4 && u32le(data, 0) & 0x7fff_ffff == header_size
    };
    match decode_stream(src, data_start..arch_end, cap, true, budget)? {
        // A stream longer than a member may be: what was decoded so far is
        // clean, and the rest is read as the visitor asks for it.
        Some(Decoded::Longer { head, rest })
            if head.len() >= SOLID_MIN_OUTPUT || opens_solid(&head) =>
        {
            budget.count_entry()?;
            return emit_longer(
                "nsis-solid",
                arch_end - data_start,
                head,
                rest,
                budget,
                visit,
            );
        }
        Some(d) => {
            let (s, by_window) = d.held(cap);
            let whole = !s.undecoded && !s.cut_short && s.data.len() >= SOLID_MIN_OUTPUT;
            if whole || opens_solid(&s.data) {
                budget.count_entry()?;
                budget.commit(s.data.len() as u64);
                let over = over_reason(by_window, cap < budget.limits().max_buffer_bytes);
                let entry = decoded_entry("nsis-solid".to_string(), s, over, cut_by_eof);
                return crate::stream::emit_entry(entry, budget, visit);
            }
            // Not a solid stream: what it decoded was decoded for nothing, and
            // is charged to the scan as such.
            budget.charge_scan(s.data.len() as u64)?;
        }
        None => {}
    }

    // Non-solid: a `[u32 size][data]` block sequence, each block read from
    // `src` where it lies. `pos` is an offset in `src`.
    let mut pos = data_start;
    let mut n = 0usize;
    // Each block is counted against the archive's member limit, an empty one
    // too, and that is the bound on the walk: it ends in a limit that is said,
    // where a count of its own ended it quietly with blocks left.
    while pos + 4 <= arch_end {
        let head = src.window(pos, 4);
        if head.len() < 4 {
            return Err(LimitHit::corrupt(format!(
                "NSIS: {}",
                src.read_error()
                    .unwrap_or_else(|| "the source ended early".to_string())
            )));
        }
        let word = u32le(&head, 0);
        pos += 4;
        let compressed = word & 0x8000_0000 != 0;
        let size = (word & 0x7fff_ffff) as usize;
        if size == 0 {
            budget.count_entry()?;
            n += 1;
            continue;
        }
        let clamped = size.min(arch_end - pos);
        let block = pos..pos + clamped;
        let rest_absent = pos.saturating_add(size) > len;
        pos += clamped;
        n += 1;

        budget.count_entry()?;
        let cap = budget.reserve()?;
        let name = format!("nsis-{n}");
        // A block past what a member may be held at is handed over as a
        // stream: a stored one as the bytes where they lie, a compressed one as
        // it decodes.
        let stop = if !compressed && clamped as u64 > cap {
            let meta = crate::stream::MemberMeta {
                name,
                comp_size: clamped as u64,
                size: Some(clamped as u64),
                range: Some((block.start as u64, clamped as u64)),
                ..Default::default()
            };
            let mut stream = Reader::range(src, block.start, block.end);
            crate::stream::emit_stream(&meta, &mut stream, budget, visit)?
        } else {
            let decoded = if compressed {
                decode_stream(src, block.clone(), cap, true, budget)?
            } else {
                let data = src.window(block.start, clamped).into_owned();
                let s = Salvaged {
                    // A short read is a source that failed, not a stream that ended.
                    undecoded: data.len() < clamped,
                    data,
                    over_cap: false,
                    cut_short: false,
                };
                Some(Decoded::Held(s, false))
            };
            match decoded {
                Some(Decoded::Longer { head, rest }) => {
                    emit_longer(&name, clamped, head, rest, budget, visit)?
                }
                Some(d) => {
                    let (s, by_window) = d.held(cap);
                    budget.commit(s.data.len() as u64);
                    let over = over_reason(by_window, cap < budget.limits().max_buffer_bytes);
                    let entry = decoded_entry(name, s, over, rest_absent);
                    crate::stream::emit_entry(entry, budget, visit)?
                }
                None => {
                    let entry = Entry::unsupported(name, clamped as u64, false, "NSIS block codec")
                        .of_kind(crate::tree::ReasonKind::Unsupported);
                    crate::stream::emit_entry(entry, budget, visit)?
                }
            }
        };
        if stop.is_some() {
            return Ok(stop);
        }
        if clamped < size {
            break;
        }
    }
    Ok(None)
}

/// Hand the visitor the stream [`decode_stream`] found to go on past what a
/// member may be held at: the head it held, then the rest as it decodes.
/// `comp_size` is the stream's length in the installer.
fn emit_longer(
    name: &str,
    comp_size: usize,
    head: Vec<u8>,
    rest: Box<dyn Read + '_>,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let meta = crate::stream::MemberMeta {
        name: name.to_string(),
        comp_size: comp_size as u64,
        ..Default::default()
    };
    let mut stream = Cursor::new(head).chain(rest);
    crate::stream::emit_stream(&meta, &mut stream, budget, visit)
}

/// A member of what `s` decoded, reported when it is not the whole stream.
/// `over` says why it is cut when `s` is cut at the room, a limit.
/// `rest_absent`: the stream was cut by the end of the file.
fn decoded_entry(name: String, s: Salvaged, over: &'static str, rest_absent: bool) -> Entry {
    let (unsupported, reason_kind) = if s.over_cap {
        (Some(over), Some(crate::tree::ReasonKind::OVER_SIZE))
    } else {
        let part_way = s.part_way(rest_absent).then_some(
            "NSIS stream failed to decode part way; the bytes before the failure were scanned",
        );
        (part_way, None)
    };
    Entry {
        unsupported,
        reason_kind,
        ..Entry::new(name, s.data)
    }
}

/// Why a stream is cut at `cap`, the room a member has: the stream is longer
/// than it, or (`by_window`) its LZMA dictionary is, and it could not be read
/// on. `total`: the room is what is left of the scan's total, not the limit of
/// a member.
fn over_reason(by_window: bool, total: bool) -> &'static str {
    match (by_window, total) {
        (false, false) => {
            "NSIS stream decodes to more than the buffer limit (--max-object-bytes); \
             the bytes up to it were scanned"
        }
        (false, true) => {
            "NSIS stream decodes to more than what is left of the total a scan may hold \
             (--max-extracted-bytes); the bytes up to it were scanned"
        }
        (true, _) => {
            "NSIS LZMA stream's dictionary is over 64 MiB and the buffer limit \
             (--max-object-bytes); the bytes up to the room a member has were scanned"
        }
    }
}

/// Decode one NSIS compressed stream, `at` in `src`, selecting the codec from the
/// leading byte: `'1'` ⇒ NSIS bzip2, `0x5d` ⇒ LZMA props, else raw DEFLATE, each
/// with a fallback. A codec that decodes the stream whole wins; failing that,
/// the first that decoded anything, with what it decoded before it stopped.
/// Each codec reads the stream from `src` as it decodes, from its start.
///
/// At most `cap` bytes are held of what it decodes. With `longer`, a stream that
/// goes on past them, and whose decoder holds all it needs to go on, is not cut
/// there: [`Decoded::Longer`] gives the decoder to read the rest from.
///
/// The codecs are tried one after the other, and what an attempt decoded that
/// is not the answer (a partial decode a later attempt ends better, a second
/// partial decode) is charged to the scan: it was decoded, and handed to no one.
fn decode_stream<'s>(
    src: &'s dyn ByteSource,
    at: Range<usize>,
    cap: u64,
    longer: bool,
    budget: &mut Budget,
) -> Result<Option<Decoded<'s>>, LimitHit> {
    type Codec = for<'a> fn(&'a dyn ByteSource, Range<usize>, u64) -> Option<Opened<'a>>;
    if at.is_empty() {
        return Ok(None);
    }
    let Some(first) = src.window(at.start, 1).first().copied() else {
        return Ok(None);
    };
    let order: [Codec; 2] = match first {
        b'1' => [open_bzip2, open_deflate],
        0x5d => [open_lzma, open_deflate],
        _ => [open_deflate, open_lzma],
    };
    let max_buffer = budget.limits().max_buffer_bytes;
    first_decoded(
        order
            .iter()
            .filter_map(|open| open(src, at.clone(), max_buffer)),
        cap,
        longer,
        budget,
    )
}

/// What the first of `attempts` that decodes, or failing that the first that
/// decodes in part, comes to: see [`decode_stream`].
fn first_decoded<'a>(
    attempts: impl Iterator<Item = Opened<'a>>,
    cap: u64,
    longer: bool,
    budget: &mut Budget,
) -> Result<Option<Decoded<'a>>, LimitHit> {
    let mut part: Option<(Salvaged, bool)> = None;
    for (mut dec, whole_window) in attempts {
        // One byte past `cap`, to tell a stream that ends there from one that
        // goes on.
        let room = cap.saturating_add(1);
        let mut s = salvage((&mut dec).take(room), room);
        if s.data.is_empty() {
            continue;
        }
        let more = s.data.len() as u64 > cap;
        let clean = !s.undecoded && !s.cut_short;
        if more && clean && longer && whole_window {
            if let Some((dropped, _)) = part {
                budget.charge_scan(dropped.data.len() as u64)?;
            }
            return Ok(Some(Decoded::Longer {
                head: s.data,
                rest: dec,
            }));
        }
        if more {
            s.data.truncate(cap as usize);
            s.over_cap = true;
        }
        let by_window = more && !whole_window;
        if clean {
            if let Some((dropped, _)) = part {
                budget.charge_scan(dropped.data.len() as u64)?;
            }
            return Ok(Some(Decoded::Held(s, by_window)));
        }
        match part {
            None => part = Some((s, by_window)),
            Some(_) => budget.charge_scan(s.data.len() as u64)?,
        }
    }
    Ok(part.map(|(s, by_window)| Decoded::Held(s, by_window)))
}

/// What [`decode_stream`] made of a stream.
enum Decoded<'a> {
    /// The stream's bytes, or the first of them, and whether it is cut at the
    /// room for its LZMA dictionary's size.
    Held(Salvaged, bool),
    /// The first bytes of a stream that goes on past what a member may be held
    /// at, and the decoder to read the rest from.
    Longer {
        head: Vec<u8>,
        rest: Box<dyn Read + 'a>,
    },
}

impl Decoded<'_> {
    /// The stream as one member held within `cap` bytes, and whether it is cut
    /// at them for its LZMA dictionary's size.
    fn held(self, cap: u64) -> (Salvaged, bool) {
        match self {
            Decoded::Held(s, by_window) => (s, by_window),
            Decoded::Longer { mut head, .. } => {
                head.truncate(cap as usize);
                let s = Salvaged {
                    data: head,
                    over_cap: true,
                    undecoded: false,
                    cut_short: false,
                };
                (s, false)
            }
        }
    }
}

/// A codec's decoder over a stream in `src`, and whether it is built to read
/// the stream to its end whatever its length (an LZMA dictionary clamped to
/// what a scan may allocate for one is not).
type Opened<'a> = (Box<dyn Read + 'a>, bool);

/// Raw DEFLATE (NSIS "zlib", no zlib wrapper).
fn open_deflate(src: &dyn ByteSource, at: Range<usize>, _max_buffer: u64) -> Option<Opened<'_>> {
    let raw = BufReader::new(Reader::range(src, at.start, at.end));
    Some((Box::new(crate::inflate::Inflate::new(raw)), true))
}

/// NSIS LZMA: 1 props byte + u32 dictionary size, then the stream (size unknown,
/// decoded to the end marker).
fn open_lzma(src: &dyn ByteSource, at: Range<usize>, max_buffer: u64) -> Option<Opened<'_>> {
    if at.len() < 5 {
        return None;
    }
    let head = src.window(at.start, 5);
    if head.len() < 5 {
        return None;
    }
    // The dictionary size comes straight out of the file and the decoder
    // allocates it UP FRONT, before a byte is decompressed, so an attacker sets
    // it to whatever they like and exav allocates that much. Measured: a 766 KB
    // installer declaring a 1.5 GB dictionary, which aborted the process under
    // the daemon's per-job RLIMIT_AS. Under the daemon that abort closes the
    // client connection with no reply at all, which reads as a clean scan.
    //
    // Clamp it to what a scan may allocate for one (`lzma_window`). The stream
    // has no size, so what it could reach back into is not known; a stream whose
    // dictionary does not fit is read with the window that does, and what it
    // decodes past that is reported.
    let declared = u32le(&head, 1);
    let (dict, whole_window) = crate::lzma_window(declared, u64::MAX, max_buffer);
    let raw = Reader::range(src, at.start + 5, at.end);
    Some((
        super::lzma::member_reader(raw, u64::MAX, head[0], dict)?,
        whole_window,
    ))
}

/// NSIS's modified bzip2: no stream header, one-byte block markers, no
/// checksums.
fn open_bzip2(src: &dyn ByteSource, at: Range<usize>, _max_buffer: u64) -> Option<Opened<'_>> {
    let raw = BufReader::new(Reader::range(src, at.start, at.end));
    Some((
        Box::new(super::bzip2_rs::DecoderReader::new_nsis(raw)),
        true,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_nsis(data: &[u8]) -> bool {
        super::is_nsis(&crate::Probe::whole(data))
    }
    use flate2::{Compression, write::DeflateEncoder};
    use std::io::Write;

    /// A declared dictionary size is attacker input and is allocated UP FRONT.
    /// Clamping it is what stops a small file committing gigabytes (measured at
    /// 1.5 GB from a 766 KB installer, which aborted the process).
    #[test]
    fn a_huge_declared_dictionary_is_clamped_to_the_budget() {
        // 4 GiB-1 declared, 1 MiB of budget.
        assert_eq!(crate::bounded_dict(u32::MAX, 1 << 20), 1 << 20);
        // A modest declaration inside the budget is untouched.
        assert_eq!(crate::bounded_dict(1 << 16, 1 << 20), 1 << 16);
        // A budget larger than any u32 cannot overflow the clamp.
        assert_eq!(crate::bounded_dict(1 << 16, u64::MAX), 1 << 16);
        // A nonsense-small declaration still gets a workable floor.
        assert_eq!(crate::bounded_dict(0, 1 << 20), 1 << 12);
    }

    /// A non-solid installer of one compressed block, as NSIS lays it out: the
    /// size counted from the firstheader, a CRC-32 after the data.
    fn synthetic_nsis(compressed_block: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"MZ");
        out.extend_from_slice(&[0u8; 62]);
        let fh = out.len();
        out.extend_from_slice(&0u32.to_le_bytes()); // flags
        out.extend_from_slice(&NSIS_SIG);
        out.extend_from_slice(&0u32.to_le_bytes()); // header_size
        let asz = FIRSTHEADER_LEN + 4 + compressed_block.len() + 4;
        out.extend_from_slice(&(asz as u32).to_le_bytes()); // archive_size
        debug_assert_eq!(out.len(), fh + FIRSTHEADER_LEN);
        out.extend_from_slice(&((compressed_block.len() as u32) | 0x8000_0000).to_le_bytes());
        out.extend_from_slice(compressed_block);
        out.extend_from_slice(&0xA1B2_C3D4u32.to_le_bytes()); // CRC-32
        out
    }

    /// `payload` in NSIS's bzip2, made from a standard bzip2 stream of one
    /// block: the stream header dropped, the block's 48-bit magic, CRC and
    /// randomised bit replaced by the byte 0x31, and the end marker and stream
    /// CRC by the byte 0x17.
    fn nsis_bzip2(payload: &[u8]) -> Vec<u8> {
        let mut enc = ::bzip2::write::BzEncoder::new(Vec::new(), ::bzip2::Compression::best());
        enc.write_all(payload).unwrap();
        let std = enc.finish().unwrap();
        let bit = |i: usize| (std[i / 8] >> (7 - i % 8)) & 1;
        let bits48 = |p: usize| (0..48).fold(0u64, |v, k| (v << 1) | u64::from(bit(p + k)));
        // "BZh9", block magic, block CRC, randomised bit.
        let body = 32 + 48 + 32 + 1;
        let end = (body..std.len() * 8 - 48)
            .find(|&p| bits48(p) == 0x1772_4538_5090)
            .unwrap();
        assert!(
            (body..end).all(|p| bits48(p) != 0x3141_5926_5359),
            "one block"
        );
        let mut bits: Vec<u8> = (0..8).map(|k| (0x31 >> (7 - k)) & 1).collect();
        bits.extend((body..end).map(bit));
        bits.extend((0..8).map(|k| (0x17 >> (7 - k)) & 1));
        <[u8]>::chunks(&bits, 8)
            .map(|c| {
                c.iter()
                    .enumerate()
                    .fold(0u8, |b, (k, &v)| b | (v << (7 - k)))
            })
            .collect()
    }

    /// A solid stream in NSIS's bzip2 that decodes to more than a member may
    /// be held at is handed over whole, as a stream.
    #[test]
    fn a_solid_bzip2_stream_longer_than_the_limit_is_read_to_its_end() {
        use crate::stream::Member;
        let mut content: Vec<u8> = (0..20_000u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        content.extend_from_slice(b"MALWARETEST at the end of a long solid stream");
        let stream = nsis_bzip2(&content);
        // The firstheader of `synthetic_nsis`, with the stream as the whole data block.
        let mut blob = synthetic_nsis(&stream);
        let fh = memchr::memmem::find(&blob, &NSIS_SIG).unwrap() - 4;
        let start = fh + FIRSTHEADER_LEN;
        blob.drain(start..start + 4);
        let limits = Limits {
            max_buffer_bytes: 4096,
            ..Limits::default()
        };
        let mut got = Vec::new();
        let mut visit = |_: &crate::MemberMeta, m: Option<Member<'_>>, _: &mut Budget| {
            if let Some(Member::Stream(r)) = m {
                r.read_to_end(&mut got).unwrap();
            }
            None::<()>
        };
        crate::walk(Format::Nsis, &blob, &mut Budget::new(limits), &mut visit).unwrap();
        assert_eq!(got, content);
    }

    /// The same for a block of a non-solid installer.
    #[test]
    fn a_bzip2_block_longer_than_the_limit_is_read_to_its_end() {
        use crate::stream::Member;
        let mut content: Vec<u8> = (0..20_000u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        content.extend_from_slice(b"MALWARETEST at the end of a long block");
        let blob = synthetic_nsis(&nsis_bzip2(&content));
        let limits = Limits {
            max_buffer_bytes: 4096,
            ..Limits::default()
        };
        let (mut got, mut names) = (Vec::new(), Vec::new());
        let mut visit = |meta: &crate::MemberMeta, m: Option<Member<'_>>, _: &mut Budget| {
            names.push(meta.name.clone());
            if let Some(Member::Stream(r)) = m {
                r.read_to_end(&mut got).unwrap();
            }
            None::<()>
        };
        crate::walk(Format::Nsis, &blob, &mut Budget::new(limits), &mut visit).unwrap();
        assert_eq!(names, ["nsis-1"]);
        assert_eq!(got, content);
    }

    /// A decoder that gives `n` zeros and then runs out of input.
    struct Cut(usize);

    impl Read for Cut {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0 == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            let n = buf.len().min(self.0);
            buf[..n].fill(0);
            self.0 -= n;
            Ok(n)
        }
    }

    /// What a codec attempt decoded and is not the answer is charged to the
    /// scan: a partial decode that a later attempt does better than, a second
    /// partial decode; the answer is not, it is charged when it is handed over.
    #[test]
    fn what_an_attempt_decoded_that_is_not_the_answer_is_charged() {
        fn attempts(of: Vec<Option<usize>>) -> impl Iterator<Item = Opened<'static>> {
            of.into_iter().map(|n| match n {
                Some(n) => (Box::new(Cut(n)) as Box<dyn Read>, true),
                None => (Box::new(Cursor::new(vec![0u8; 100])) as Box<dyn Read>, true),
            })
        }
        let run = |of: Vec<Option<usize>>| {
            let mut budget = Budget::new(Limits::default());
            let got = first_decoded(attempts(of), 1 << 20, false, &mut budget).unwrap();
            let kept = match got {
                Some(Decoded::Held(s, _)) => s.data.len(),
                _ => panic!("held"),
            };
            (kept, budget.scanned.get())
        };
        // The first partial decode is the answer when nothing ends better, and
        // the second is dropped.
        assert_eq!(run(vec![Some(5000), Some(3000)]), (5000, 3000));
        // A clean decode after a partial one is the answer, and the partial
        // one is dropped.
        assert_eq!(run(vec![Some(5000), None]), (100, 5000));
        // The first that is clean is the answer and costs nothing here.
        assert_eq!(run(vec![None]), (100, 0));
    }

    /// A solid stream that is not one, decoded as one before the blocks are
    /// read, is charged what it decoded: an installer of a few KB cannot make
    /// the scan decode megabytes for nothing. An ordinary installer is charged
    /// what it holds, no more.
    #[test]
    fn a_solid_attempt_that_is_not_taken_is_charged_what_it_decoded() {
        // A deflate stream of 4 MiB of zeros, cut before its end, as the whole
        // data block of an installer whose header says it is not solid.
        let mut stream = raw_deflate(&vec![0u8; 4 << 20]);
        stream.truncate(stream.len() - 8);
        let mut blob = synthetic_nsis(&stream);
        let fh = memchr::memmem::find(&blob, &NSIS_SIG).unwrap() - 4;
        let start = fh + FIRSTHEADER_LEN;
        blob.drain(start..start + 4);
        let run = |max: u64| {
            let mut budget = Budget::new(Limits {
                max_buffer_bytes: 16 << 20,
                max_scanned_bytes: max,
                scanned_bytes_flag: "--flag",
                ..Limits::default()
            });
            let end = crate::walk(Format::Nsis, &blob, &mut budget, &mut |_, _, _| None::<()>);
            (end, budget.scanned.get())
        };
        let (end, charged) = run(u64::MAX);
        assert!(end.is_ok(), "{end:?}");
        // What the cut stream decoded of the 4 MiB.
        assert!(charged >= 4_000_000, "{charged}");
        let (end, _) = run(1 << 20);
        let hit = end.expect_err("the attempt decoded past the scan limit");
        assert_eq!(hit.kind, crate::LimitKind::MaxScanSize);
        assert!(hit.reason.contains("--flag"), "{}", hit.reason);
        // A non-solid installer is charged what its block holds, and the few
        // bytes the attempt to read it as a solid stream decoded from the
        // size that heads the block: 115 here, of 10000, with the miniz_oxide
        // backend of flate2 and none with zlib-rs (what `text-pdf` turns on),
        // so the deflate backend decides how many.
        let payload = vec![b'x'; 10_000];
        let blob = synthetic_nsis(&raw_deflate(&payload));
        let mut budget = Budget::new(Limits::default());
        let mut seen = 0;
        crate::walk(Format::Nsis, &blob, &mut budget, &mut |_, content, _| {
            if let Some(crate::Member::Bytes(data)) = content {
                seen += data.len();
            }
            None::<()>
        })
        .unwrap();
        assert_eq!(seen, 10_000);
        assert!(
            (10_000..=10_115).contains(&budget.scanned.get()),
            "{}",
            budget.scanned.get()
        );
    }

    #[test]
    fn a_block_in_nsis_bzip2_decodes() {
        let blob = synthetic_nsis(&nsis_bzip2(b"MALWARETEST inside an NSIS bzip2 block"));
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Nsis, &blob, &mut budget).unwrap();
        assert!(
            entries.iter().all(|e| e.unsupported.is_none()),
            "{entries:?}"
        );
        assert!(
            entries
                .iter()
                .any(|e| e.data.windows(11).any(|w| w == b"MALWARETEST"))
        );
    }

    /// The CRC-32 after the data is not one more block.
    #[test]
    fn the_trailing_crc_is_not_a_block() {
        let blob = synthetic_nsis(&raw_deflate(b"MALWARETEST inside an NSIS deflate block"));
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Nsis, &blob, &mut budget).unwrap();
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert!(entries[0].unsupported.is_none());
    }

    fn raw_deflate(payload: &[u8]) -> Vec<u8> {
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
        enc.write_all(payload).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn detects_and_extracts() {
        let blob = synthetic_nsis(&raw_deflate(b"MALWARETEST inside an NSIS deflate block"));
        assert!(is_nsis(&blob));
        assert_eq!(detect(&blob), Some(Format::Nsis));
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Nsis, &blob, &mut budget).unwrap();
        assert!(
            entries
                .iter()
                .any(|e| e.data.windows(11).any(|w| w == b"MALWARETEST"))
        );
    }

    /// What the reader takes members from ends where the installer does, not
    /// at the end of the file.
    #[test]
    fn the_extent_is_the_installer_and_not_what_follows_it() {
        let blob = synthetic_nsis(&raw_deflate(b"MALWARETEST inside an NSIS deflate block"));
        let at = blob.windows(12).position(|w| w == &NSIS_SIG[4..]).unwrap() - 8;
        let whole = (at as u64, (blob.len() - at) as u64);
        assert_eq!(extent(&blob), Some(whole));
        let with_more = [blob.clone(), vec![0x55; 3000]].concat();
        assert_eq!(extent(&with_more), Some(whole));
        // A size that runs past the end of the file is the rest of it.
        let mut cut = blob.clone();
        cut.truncate(blob.len() - 10);
        assert_eq!(extent(&cut), Some((at as u64, (cut.len() - at) as u64)));
        assert_eq!(extent(&&blob[..at]), None);
    }

    #[test]
    fn non_nsis_pe_yields_nothing() {
        let mut blob = b"MZ".to_vec();
        blob.extend_from_slice(&[0u8; 512]);
        assert!(!is_nsis(&blob));
        let mut budget = Budget::new(Limits::default());
        assert!(
            extract(Format::Nsis, &blob, &mut budget)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn truncated_firstheader_no_panic() {
        let mut blob = b"MZ".to_vec();
        blob.extend_from_slice(&[0u8; 8]);
        blob.extend_from_slice(&NSIS_SIG);
        let mut budget = Budget::new(Limits::default());
        assert!(
            extract(Format::Nsis, &blob, &mut budget)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn garbage_block_unsupported_no_panic() {
        let mut junk = vec![0x02u8];
        junk.extend_from_slice(&[0xffu8; 40]);
        let blob = synthetic_nsis(&junk);
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Nsis, &blob, &mut budget).unwrap();
        assert!(
            entries
                .iter()
                .all(|e| e.unsupported.is_some() || !e.data.is_empty())
        );
    }

    /// A block neither codec reads anything out of is reported as a codec not
    /// decoded, not as damage. Too short for LZMA, and a reserved DEFLATE
    /// block type, so no byte comes out of either.
    #[test]
    fn a_block_no_codec_reads_is_reported_as_unsupported() {
        let blob = synthetic_nsis(&[0x07, 0, 0, 0]);
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Nsis, &blob, &mut budget).unwrap();
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert!(entries[0].data.is_empty(), "{entries:?}");
        assert_eq!(entries[0].unsupported, Some("NSIS block codec"));
        assert_eq!(
            entries[0].reason_kind,
            Some(crate::tree::ReasonKind::Unsupported)
        );
    }

    #[test]
    fn absurd_archive_size_clamped() {
        let mut blob = synthetic_nsis(&raw_deflate(b"payload"));
        let sig = memchr::memmem::find(&blob, &NSIS_SIG).unwrap();
        let asz_off = sig + 16;
        blob[asz_off..asz_off + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut budget = Budget::new(Limits::default());
        let _ = extract(Format::Nsis, &blob, &mut budget).unwrap();
    }
}
