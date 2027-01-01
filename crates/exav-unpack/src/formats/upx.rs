//! UPX unpacker, implemented from the public on-disk format. UPX wraps a
//! normal PE/ELF/Mach-O around a compressed copy of the
//! original; we locate the `PackHeader`, walk the block chain, and decompress so
//! the engine can scan the *original* bytes (not just the packed stub).
//!
//! On-disk layout (verified against `upx` 4.x):
//! - `l_info` (12B): `l_checksum u32`, magic `"UPX!"`, `l_lsize u16`, `l_version u8`, `l_format u8`
//! - `p_info` (12B): `p_progid u32`, `p_filesize u32` (original size), `p_blocksize u32`
//! - one or more blocks, each `b_info` (12B): `sz_unc u32`, `sz_cpr u32`,
//!   `b_method u8`, `b_ftid u8`, `b_cto8 u8`, `_`, followed by `sz_cpr` bytes.
//!   `sz_cpr == sz_unc` ⇒ stored. Chain ends at a `b_info` with `sz_unc == 0`.
//!
//! Methods: 2 = NRV2B, 5 = NRV2D, 8 = NRV2E (UPX default), 14 = LZMA, 15 = DEFLATE.
//! Stored, NRV2B, NRV2D, NRV2E, LZMA and DEFLATE are all decompressed. The NRV
//! decoders here are written independently from the **published NRV2B/D/E
//! bitstream description** (a bit-flag literal/match scheme) and verified purely
//! by **black-box round-trip against the `upx` CLI's own output**. They are NOT
//! ported, translated, or otherwise derived from the source of UCL (Oberhumer,
//! GPL) or ClamAV (GPL); the code expression (bit reader, variable naming,
//! control flow) is exav's own. The LZMA 2-byte property framing is likewise
//! from the public on-disk layout; DEFLATE is raw deflate via flate2. Only the
//! AArch64 branch filter (`b_ftid` 0x52) is undone, the x86 call/jmp ones are
//! not; an unhandled block stops the walk and the raw file is still scanned, so
//! packer signatures still match.
//!
//! A Linux AArch64 file has two chains of blocks with the loader between them:
//! the first holds the file content of the loadable segments, the second the
//! bytes around them. They are put back in the file's order from its program
//! headers. A PE has one run, behind a bare `PackHeader`, in any method.
#![allow(unused_imports)]
use crate::relaid::{STUB_LEN, clamav_dos_stub};
use crate::stream::{hold_prefix, prefix_len};
use crate::*;
use exav_pe_emu::pe::{PE32, PE32_PLUS, Pe, field, slice_window};
use std::io::{BufReader, Cursor, Read, Seek, Write};

const M_NRV2B: u8 = 2;
const M_NRV2D: u8 = 5;
const M_NRV2E: u8 = 8;
const M_LZMA: u8 = 14;
const M_DEFLATE: u8 = 15;

/// Locate the UPX `PackHeader` (`l_info`) by finding the `"UPX!"` magic and
/// validating that a sane `p_info`/`b_info` follow. UPX writes the magic more
/// than once (a copy sits in the overlay near EOF); we take the first candidate
/// whose first block is well-formed. Returns the `l_info` start offset.
pub(crate) fn find_packheader(src: &dyn ByteSource) -> Option<usize> {
    find_packheader_in(src, src.len())
}

/// [`find_packheader`] in `seen`, the start of an object of `len` bytes.
pub(crate) fn find_packheader_in(seen: &dyn ByteSource, len: usize) -> Option<usize> {
    let mut search = 0usize;
    while let Some(magic) = seen.find(b"UPX!", search, seen.len()) {
        search = magic + 1;
        if let Some(li) = l_info_at(seen, len, magic) {
            return Some(li);
        }
    }
    None
}

/// The start of the `l_info` whose `UPX!` magic is at `magic`, when a sane
/// `p_info` and first `b_info` follow it ([`find_packheader_in`]).
fn l_info_at(seen: &dyn ByteSource, len: usize, magic: usize) -> Option<usize> {
    // l_info starts 4 bytes before the magic (the checksum).
    let li = magic.checked_sub(4)?;
    // Need l_info(12) + p_info(12) + first b_info(12).
    let head = seen.window(li, 36);
    if head.len() < 36 {
        return None;
    }
    let filesize = u32_le(&head, 16);
    let bi = li + 24;
    let sz_unc = u32_le(&head, 24);
    let sz_cpr = u32_le(&head, 28);
    // Sanity: a real first block decompresses to >0 bytes, fits in the file,
    // and isn't absurdly large; original filesize is plausible.
    let sane = sz_unc != 0
        && sz_cpr != 0
        && filesize != 0
        && sz_unc <= (256 << 20)
        && (bi + 12).saturating_add(sz_cpr as usize) <= len;
    sane.then_some(li)
}

/// Whether `seen`, the start of an object of `len` bytes, holds either layout
/// the unpacker handles ([`find_packheader_in`], [`has_packheader_layout_in`]),
/// in one pass over the `UPX!` candidates.
pub(crate) fn has_upx_header_in(seen: &dyn ByteSource, len: usize) -> bool {
    let mut search = 0usize;
    while let Some(magic) = seen.find(b"UPX!", search, seen.len()) {
        search = magic + 1;
        if l_info_at(seen, len, magic).is_some() || packheader_at(seen, len, magic) {
            return true;
        }
    }
    false
}

/// Bytes of a DOS executable's start that hold the decompressor in front of
/// the PackHeader.
const DOS_START: usize = 16 << 10;

/// Whether `start`, the start of an `MZ` file, holds the PackHeader UPX writes
/// into a DOS executable (the formats it numbers 3 and 6 for one): the magic,
/// 22 bytes of fields with 24-bit lengths, and the sum of those bytes modulo
/// 251. The decompressor in front of it is a few kilobytes at most.
pub(crate) fn has_dos_packheader(start: &[u8]) -> bool {
    const LEN: usize = 27;
    start.starts_with(b"MZ")
        && memchr::memmem::find_iter(&start[..start.len().min(DOS_START)], b"UPX!").any(|at| {
            start.get(at..at + LEN).is_some_and(|h| {
                let sum: u32 = h[4..LEN - 1].iter().map(|&b| u32::from(b)).sum();
                matches!(h[5], 3 | 6) && sum % 251 == u32::from(h[LEN - 1])
            })
        })
}

/// Strong evidence the image really is UPX-packed: the `UPX!` PackHeader magic
/// or the conventional `UPX0`/`UPX1` section names. Used to decide whether a
/// failed unpack is worth REPORTING: speculative calls on unrelated bytes must
/// stay silent, but a file that advertises itself as UPX and whose payload we
/// could not recover is content present-and-unexamined.
fn looks_upx(src: &dyn ByteSource) -> bool {
    let head = src.window(0, 64 << 10);
    memchr::memmem::find(&head, b"UPX!").is_some()
        || memchr::memmem::find(&head, b"UPX0").is_some()
        || memchr::memmem::find(&head, b"UPX1").is_some()
}

/// What to do when a UPX-packed image could not be decompressed.
///
/// Stripping or patching the `PackHeader` is a routine anti-unpack move, and it
/// is aimed exactly here: the file says UPX on its face, the static reader
/// cannot unfold it, and a scan that shrugged would report clean. Real samples
/// ship this way.
///
/// Before reporting, the stub is *run*: a patched header defeats the static
/// reader, which needs the header to find the compressed blocks, but it does not
/// defeat the stub, which still has to decompress the image to run it. Only
/// when that comes back empty too is the file reported unopened.
fn report_packed(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    #[cfg(feature = "pe-emu")]
    let cut = match crate::stream::read_image(src, budget) {
        // Not a PE: there is no stub to run.
        Ok(None) => None,
        // The image does not fit in memory, which the emulator maps.
        Err(hit) => Some(hit),
        Ok(Some(image)) => {
            match super::pepack::emulated_unpack(&image, budget, visit, super::UPX_NAME)? {
                super::pepack::Recovered::Halt => return Ok(Some(())),
                super::pepack::Recovered::Emitted { complete } => {
                    return super::emit_payload(src, !complete, budget, visit);
                }
                super::pepack::Recovered::Nothing => None,
                super::pepack::Recovered::Cut(hit) => Some(hit),
            }
        }
    };
    #[cfg(not(feature = "pe-emu"))]
    let cut = None;
    budget.count_entry()?;
    let why = if has_dos_packheader(&src.window(0, DOS_START)) {
        "UPX-packed DOS executable, which is not unpacked; the packed bytes were \
         scanned but the original image was not"
    } else {
        "UPX-packed executable that could not be decompressed (PackHeader \
         missing or damaged); the packed bytes were scanned but the original \
         image was not"
    };
    let halt = crate::stream::emit_entry(
        Entry::unsupported(
            format!("{}-packed image", super::UPX_NAME),
            src.len() as u64,
            false,
            why,
        ),
        budget,
        visit,
    )?;
    // The image was not read: its archive is looked for as in any executable.
    let halt = match halt {
        None => super::emit_payload(src, true, budget, visit)?,
        halt => halt,
    };
    crate::end_after_report(halt, cut)
}

/// Adler-32 as UPX computes it over the uncompressed image.
fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &c in data {
        a = (a + c as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

/// Recover the original image from a UPX **PackHeader**, the layout
/// `find_packheader` does not model.
///
/// That function understands the `l_info`/`p_info`/`b_info` chain. A PE can
/// instead carry a 32-byte PackHeader (`UPX!`, version, format, method, level,
/// the two Adler-32 sums, then `u_len`/`c_len`/`u_file_size`) with the
/// compressed stream following immediately. Read as an `l_info`, that header's
/// `c_len`/`u_file_size` fields land where a `b_info` block's sizes are expected
/// and fail validation, so the file matched no unpacker at all and scanned
/// clean. A live GandCrab sample was packed exactly this way.
///
/// A decode is accepted only when it yields exactly `u_len` bytes, and one
/// that also reproduces the recorded Adler-32 (`u_adler`) wins over one that
/// does not ([`packheader_image`]).
///
/// `seen` is the start of an object of `len` bytes.
pub(crate) fn has_packheader_layout_in(seen: &dyn ByteSource, len: usize) -> bool {
    let mut search = 0usize;
    while let Some(m) = seen.find(b"UPX!", search, seen.len()) {
        search = m + 1;
        if packheader_at(seen, len, m) {
            return true;
        }
    }
    false
}

/// Whether the `UPX!` at `m` starts a PackHeader that describes a run in one
/// of the methods read ([`has_packheader_layout_in`]).
fn packheader_at(seen: &dyn ByteSource, len: usize, m: usize) -> bool {
    let head = seen.window(m, 32);
    if head.len() < 32 {
        return false;
    }
    let method = head[6];
    let u_len = u32_le(&head, 16) as usize;
    let c_len = u32_le(&head, 20) as usize;
    u_len != 0
        && c_len != 0
        && c_len <= len.saturating_sub(m + 32)
        && matches!(method, M_NRV2B | M_NRV2D | M_NRV2E | M_LZMA)
}

/// The run a `UPX!` PackHeader describes, decoded: the first whose Adler-32
/// matches, else (unless `verify`) the first that decodes in full to its
/// size, as a checksum mismatch after a full decode hides nothing.
///
/// When none fits `cap`, the first run that is larger is decoded as far as
/// `cap` goes, and it is handed over if that decodes without error; the flag
/// is then set.
///
/// A file can hold a header every few bytes, each with a run of its own that
/// decodes and is passed over: what such a run read and decoded to is charged.
fn packheader_image(
    src: &dyn ByteSource,
    cap: u64,
    verify: bool,
    budget: &mut Budget,
) -> Result<Option<(Vec<u8>, bool)>, LimitHit> {
    let len = src.len();
    let mut unverified = None;
    let mut larger = None;
    let mut search = 0usize;
    while let Some(m) = src.find(b"UPX!", search, len) {
        search = m + 1;
        let head = src.window(m, 32);
        if head.len() < 32 {
            break;
        }
        let method = head[6];
        let u_adler = u32_le(&head, 8);
        let u_len = u32_le(&head, 16) as usize;
        let c_len = u32_le(&head, 20) as usize;
        let start = m + 32;
        if u_len == 0 || c_len == 0 || c_len > len - start {
            continue;
        }
        if u_len as u64 > cap {
            if larger.is_none() && matches!(method, M_NRV2B | M_NRV2D | M_NRV2E | M_LZMA) {
                larger = Some((method, start, c_len, u_len));
            }
            continue;
        }
        // A run is no longer packed than unpacked, as a block is not.
        let cdata = hold_prefix(src, start, c_len.min(u_len), budget);
        // Decoded in part, a run falls short of `u_len` below.
        let read = match &cdata {
            std::borrow::Cow::Borrowed(_) => 0,
            std::borrow::Cow::Owned(d) => d.len() as u64,
        };
        let Some((out, ok)) = decode_run(method, &cdata, u_len, u_len) else {
            budget.charge_scan(read)?;
            continue;
        };
        let whole = ok && out.len() == u_len;
        if whole && adler32(&out) == u_adler {
            return Ok(Some((out, false)));
        }
        budget.charge_scan(read + out.len() as u64)?;
        if whole && !verify && unverified.is_none() {
            unverified = Some(out);
        }
    }
    if let Some(out) = unverified {
        return Ok(Some((out, false)));
    }
    let (Some((method, start, c_len, u_len)), Ok(want)) = (larger, usize::try_from(cap)) else {
        return Ok(None);
    };
    let cdata = hold_prefix(src, start, c_len.min(u_len), budget);
    let out = decode_run(method, &cdata, u_len, want);
    Ok(out
        .filter(|(out, ok)| *ok && out.len() == want)
        .map(|(out, _)| (out, true)))
}

/// What `cdata` of a PackHeader run of `len` bytes decodes to, up to `want`
/// of them, and whether it decoded without error. `None` for a method that is
/// not read here.
fn decode_run(method: u8, cdata: &[u8], len: usize, want: usize) -> Option<(Vec<u8>, bool)> {
    let mut out = Vec::with_capacity(want.min(1 << 20));
    let ok = match method {
        M_NRV2B => nrv2b_decompress(cdata, want, &mut out).is_ok(),
        M_NRV2D => nrv2d_decompress(cdata, want, &mut out).is_ok(),
        M_NRV2E => nrv2e_decompress(cdata, want, &mut out).is_ok(),
        M_LZMA => {
            out = lzma_block_decompress(cdata, len, want)?.data;
            true
        }
        _ => return None,
    };
    Some((out, ok))
}

fn u16_le(d: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([
        d.get(off).copied().unwrap_or(0),
        d.get(off + 1).copied().unwrap_or(0),
    ])
}

/// Rebuild a PE image from a decompressed UPX stream, in the layout ClamAV
/// produces, so hash signatures computed over that layout match.
///
/// `image` is the decompressed memory image beginning at `first_rva` (UPX
/// compresses the original sections as one contiguous run from the first
/// section's RVA). The original PE header block survives in the tail of that
/// run, which is what makes the rebuild possible at all.
///
/// The transformations are ClamAV's, recovered by diffing against its output
/// (black-box, not from its source):
///
/// * `TimeDateStamp` := `"CLAM"`,
/// * `FileAlignment` := `SectionAlignment`,
/// * every section: `VirtualSize` = `SizeOfRawData` = `VirtualSize` rounded up
///   to `SectionAlignment`, and `PointerToRawData` := `VirtualAddress`, so
///   the file is flattened so a file offset equals its RVA.
///
/// `max_image` bounds the rebuilt image, as it does the packed-PE path: half
/// of `--max-object-bytes`.
fn rebuild_clamav_pe(image: &[u8], first_rva: u32, max_image: u64) -> Option<Vec<u8>> {
    // The original header block sits near the end of the decompressed run; take
    // the last `PE\0\0` whose COFF/optional fields are self-consistent.
    let window = |off: usize, len: usize| slice_window(image, off, len);
    let mut i = image.len();
    let hdr = loop {
        i = memchr::memmem::rfind(&image[..i], b"PE\0\0")?;
        let plausible = u32::try_from(i)
            .ok()
            .and_then(|at| Pe::read_at(&window, at))
            .is_some_and(|pe| {
                (1..=96).contains(&usize::from(pe.section_count))
                    && matches!(pe.optional_size, 224 | 240)
                    && !pe.sections_cut
                    && pe
                        .optional
                        .is_some_and(|o| matches!(o.magic, PE32 | PE32_PLUS))
            });
        if plausible {
            break i;
        }
        if i == 0 {
            return None;
        }
    };
    let nsec = u16_le(image, hdr + field::COFF_SECTIONS) as usize;
    let optsz = u16_le(image, hdr + field::COFF_OPTIONAL_SIZE) as usize;
    let hdrlen = field::COFF_END + optsz + nsec * field::SECTION_SIZE;
    let mut blk = crate::bytes::at(image, hdr, hdrlen)?.to_vec();
    blk[field::COFF_TIMESTAMP..field::COFF_TIMESTAMP + 4].copy_from_slice(b"CLAM");

    let sa = u32_le(&blk, field::COFF_END + field::OPT_SECTION_ALIGNMENT);
    if sa == 0 || sa > (1 << 24) {
        return None;
    }
    let falign = field::COFF_END + field::OPT_FILE_ALIGNMENT;
    blk[falign..falign + 4].copy_from_slice(&sa.to_le_bytes());

    let st = field::COFF_END + optsz;
    let mut total: u64 = 0;
    for s in 0..nsec {
        let o = st + s * field::SECTION_SIZE;
        let (vsize_at, va_at) = (
            o + field::SECTION_VIRTUAL_SIZE,
            o + field::SECTION_VIRTUAL_ADDRESS,
        );
        let (raw_size_at, raw_at) = (o + field::SECTION_RAW_SIZE, o + field::SECTION_RAW_POINTER);
        let vsz = u32_le(&blk, vsize_at);
        let va = u32_le(&blk, va_at);
        let n = (vsz as u64).div_ceil(sa as u64) * sa as u64;
        if n > u32::MAX as u64 {
            return None;
        }
        let n = n as u32;
        blk[vsize_at..vsize_at + 4].copy_from_slice(&n.to_le_bytes());
        blk[raw_size_at..raw_size_at + 4].copy_from_slice(&n.to_le_bytes());
        blk[raw_at..raw_at + 4].copy_from_slice(&va.to_le_bytes());
        total = total.max(va as u64 + n as u64);
    }
    if total == 0 || total > max_image {
        return None;
    }

    let stub = clamav_dos_stub()?;
    let mut out = vec![0u8; total as usize];
    out[..stub.len()].copy_from_slice(&stub);
    let hs = stub.len();
    if hs + hdrlen > out.len() {
        return None;
    }
    out[hs..hs + hdrlen].copy_from_slice(&blk);
    let at = first_rva as usize;
    if at < out.len() {
        let n = image.len().min(out.len() - at);
        out[at..at + n].copy_from_slice(&image[..n]);
    }
    Some(out)
}

/// RVA of the first section of a PE, which is where the decompressed run starts.
fn first_section_rva(src: &dyn ByteSource) -> Option<u32> {
    let window = |off, len| src.window(off, len);
    let e_lfanew = u32_le(&window(field::DOS_E_LFANEW, 4), 0);
    let pe = Pe::read_at(&window, e_lfanew)?;
    pe.sections.first().map(|s| s.virtual_address)
}

/// `l_format` of a Linux AArch64 executable.
const FORMAT_LINUX_ARM64: u8 = 42;
/// `b_ftid` of the AArch64 branch filter.
const FILTER_ARM64_BRANCH: u8 = 0x52;

/// What a walk over a chain of `b_info` blocks found.
struct Walk {
    out: Vec<u8>,
    /// Bytes the first block decoded to.
    first: usize,
    /// A block did not decode in full, or the chain is not one.
    part_way: bool,
    cut_file: bool,
    /// Where the walk stopped: at the chain's end (a `sz_unc` of 0, or the end
    /// of the file), at bytes that are not a block, or in a block that did not
    /// decode.
    end: usize,
    /// It stopped at bytes that are not a block.
    stray: bool,
    /// The next block decodes to more than the room left: it was decoded as
    /// far as the room goes, and the walk ends there.
    over: bool,
}

/// Undo the AArch64 branch filter of a block: B and BL hold their target
/// relative to the start of the block, not to themselves.
fn unfilter_arm64(block: &mut [u8]) {
    for k in 0..block.len() / 4 {
        let word = &mut block[4 * k..4 * k + 4];
        let w = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        if matches!(w >> 26, 0x05 | 0x25) {
            let target = w.wrapping_sub(k as u32) & 0x03ff_ffff;
            word.copy_from_slice(&((w & 0xfc00_0000) | target).to_le_bytes());
        }
    }
}

/// Decode the blocks of the chain that starts at `start`, as far as they go.
/// `cap` bounds the bytes they decode to: the block that would pass it is
/// decoded as far as it fits.
fn walk_chain(src: &dyn ByteSource, start: usize, cap: u64, format: u8, budget: &Budget) -> Walk {
    let len = src.len();
    let mut walk = Walk {
        out: Vec::new(),
        first: 0,
        part_way: false,
        cut_file: false,
        end: start,
        stray: false,
        over: false,
    };
    let mut pos = start;
    let mut blocks = 0usize;
    loop {
        walk.end = pos;
        let head = src.window(pos, 12);
        if head.len() < 12 {
            break;
        }
        let sz_unc = u32_le(&head, 0) as usize;
        let sz_cpr = u32_le(&head, 4) as usize;
        let method = head[8];
        let filter = head[9];
        if sz_unc == 0 {
            break; // terminator
        }
        let dstart = pos + 12;
        // A block is smaller packed than unpacked, or stored at the same size.
        if sz_cpr == 0 || sz_cpr > sz_unc {
            walk.part_way = true;
            walk.stray = true;
            break; // malformed chain: stop, keep what we have
        }
        // A block cut by the end of the file is decoded as far as it goes:
        // the rest of it is absent.
        let end = dstart.saturating_add(sz_cpr);
        let rest_absent = end > len;
        if dstart > len {
            walk.part_way = true;
            walk.stray = true;
            break;
        }
        let room = cap.saturating_sub(walk.out.len() as u64);
        let want = if sz_unc as u64 > room {
            walk.over = true;
            if room == 0 {
                break;
            }
            room as usize
        } else {
            sz_unc
        };
        let held = hold_prefix(src, dstart, end.min(len) - dstart, budget);
        let cdata = &*held;
        let mut block = if sz_cpr == sz_unc {
            Salvaged {
                data: cdata[..cdata.len().min(want)].to_vec(), // stored
                over_cap: false,
                undecoded: false,
                cut_short: rest_absent,
            }
        } else if method == M_NRV2B {
            nrv_block(nrv2b_decompress, cdata, want)
        } else if method == M_NRV2D {
            nrv_block(nrv2d_decompress, cdata, want)
        } else if method == M_NRV2E {
            nrv_block(nrv2e_decompress, cdata, want)
        } else if method == M_LZMA {
            match lzma_block_decompress(cdata, sz_unc, want) {
                Some(b) => b,
                None => {
                    // unfilter/variant we can't handle: keep what we have
                    walk.part_way = true;
                    walk.stray = true;
                    break;
                }
            }
        } else if method == M_DEFLATE {
            deflate_block_decompress(cdata, want)
        } else {
            walk.part_way = true;
            walk.stray = true;
            break; // unknown method: stop the walk, keep what we have
        };
        // What decoded is kept whatever stopped it. A block that did not
        // decode to its size, with no cut to explain it, left bytes unread.
        let short = block.data.len() != want && !(block.cut_short && rest_absent);
        walk.part_way |= block.undecoded || short;
        if format == FORMAT_LINUX_ARM64 && filter == FILTER_ARM64_BRANCH && !short {
            unfilter_arm64(&mut block.data);
        }
        if blocks == 0 {
            walk.first = block.data.len();
        }
        blocks += 1;
        walk.out.extend_from_slice(&block.data);
        walk.cut_file = rest_absent;
        if walk.part_way || rest_absent || walk.over {
            break;
        }
        pos = end;
    }
    walk
}

/// The second chain of blocks of a file whose first chain ended at bytes that
/// are no block (the loader stub of a Linux AArch64 executable sits between the
/// two), looked for from `from` on: [`second_chain_in`] of the bytes from there,
/// as many as can be held. Also says whether that was not all of them.
fn find_second_chain(
    src: &dyn ByteSource,
    from: usize,
    want: usize,
    budget: &Budget,
) -> (Option<(usize, bool)>, bool) {
    let rest = src.len().saturating_sub(from);
    let most = prefix_len(src, rest, budget);
    // The loader is near the chain, so the bytes are taken `CHUNK` at a time
    // to begin with, twice as many each time; all of them at once when they
    // are in memory.
    let mut part = if src.as_slice().is_some() {
        most
    } else {
        crate::source::CHUNK.min(most)
    };
    loop {
        let tail = src.window(from, part);
        let found = second_chain_in(&tail, want, src.len().saturating_mul(4))
            .map(|(at, skip_first)| (from + at, skip_first));
        if found.is_some() || part >= most {
            return (found, most < rest);
        }
        part = part.saturating_mul(2).min(most);
    }
}

/// The first offset in `data` where a chain that ends in a terminator decodes
/// to `want` bytes in all, or to `want` once its first block, the loader's own
/// code, is left out. Also says whether that block is left out.
///
/// The state is one chain walked, and the work is `steps` at most: a block
/// start that lies on the chain walked last is told from it, one that does not
/// is walked from, and when the steps run out nothing is found.
fn second_chain_in(data: &[u8], want: usize, steps: usize) -> Option<(usize, bool)> {
    let want = want as u64;
    let mut steps = steps;
    let mut path: Option<Path> = None;
    for at in 0..data.len() {
        let Probe::Block(first, _) = probe(data, at) else {
            continue;
        };
        let first = u64::from(first);
        let on_path = match path.as_mut() {
            Some(p) => p.reach(data, at, &mut steps)?,
            None => false,
        };
        let total = match &path {
            Some(p) if on_path => p.total.map(|t| t - p.before),
            _ => {
                let mut sum = 0u64;
                let mut p = at;
                let mut last = at;
                let total = loop {
                    steps = steps.checked_sub(1)?;
                    match probe(data, p) {
                        Probe::Block(unc, len) => {
                            last = p;
                            sum += u64::from(unc);
                            p = advance(p, len);
                        }
                        Probe::End => break Some(sum),
                        Probe::Stray => break None,
                    }
                };
                // The longer chain is the one worth following.
                if path
                    .as_ref()
                    .is_none_or(|old| old.last < at || old.last <= last)
                {
                    path = Some(Path {
                        at,
                        last,
                        before: 0,
                        total,
                    });
                }
                total
            }
        };
        match total {
            Some(sum) if sum == want => return Some((at, false)),
            Some(sum) if sum == want + first => return Some((at, true)),
            _ => {}
        }
    }
    None
}

/// What stands at an offset of a chain of blocks.
enum Probe {
    /// The terminator.
    End,
    /// A block: the bytes it decodes to, and its length in the file (a `u64`:
    /// `b_info` and a `u32` of data can pass what a `usize` holds).
    Block(u32, u64),
    /// Neither.
    Stray,
}

/// `at` moved on by `len`. Past what a `usize` holds there is no byte to read:
/// `usize::MAX`, where [`probe`] finds a stray.
fn advance(at: usize, len: u64) -> usize {
    u64::try_from(at)
        .ok()
        .and_then(|at| at.checked_add(len))
        .and_then(|to| usize::try_from(to).ok())
        .unwrap_or(usize::MAX)
}

fn probe(data: &[u8], at: usize) -> Probe {
    crate::work::note(crate::work::Work::BlockProbes, 1);
    let Some(unc) = data.get(at..at.saturating_add(4)) else {
        return Probe::Stray;
    };
    let sz_unc = u32::from_le_bytes([unc[0], unc[1], unc[2], unc[3]]);
    if sz_unc == 0 {
        return Probe::End;
    }
    let Some(head) = data.get(at..at.saturating_add(12)) else {
        return Probe::Stray;
    };
    let sz_cpr = u32::from_le_bytes([head[4], head[5], head[6], head[7]]);
    let known = matches!(
        head[8],
        0 | M_NRV2B | M_NRV2D | M_NRV2E | M_LZMA | M_DEFLATE
    );
    if sz_cpr == 0 || sz_cpr > sz_unc || !known {
        return Probe::Stray;
    }
    Probe::Block(sz_unc, 12 + u64::from(sz_cpr))
}

/// A chain walked from its start in [`find_second_chain`]: how far the scan
/// has followed it, the bytes of the blocks before that, and the bytes of all
/// of it when it ends at a terminator.
struct Path {
    at: usize,
    /// Where its last block starts.
    last: usize,
    before: u64,
    total: Option<u64>,
}

impl Path {
    /// Follow the chain up to `to`; whether it has a block there. `None` when
    /// the steps run out.
    fn reach(&mut self, data: &[u8], to: usize, steps: &mut usize) -> Option<bool> {
        while self.at < to {
            let Probe::Block(unc, len) = probe(data, self.at) else {
                return Some(false);
            };
            *steps = steps.checked_sub(1)?;
            self.before += u64::from(unc);
            self.at = advance(self.at, len);
        }
        Some(self.at == to)
    }
}

/// The original file of an ELF whose blocks were packed in two chains: the
/// first holds the file content of the loadable segments, in order, the second
/// the bytes between them and after the last. `first` is the length of the
/// first block of `c1`, which holds the ELF header and the program headers.
/// `None` when they do not describe such a layout.
fn elf_layout(c1: &[u8], first: usize, c2: &[u8]) -> Option<Vec<u8>> {
    let head = c1.get(..first)?;
    if head.get(..4)? != b"\x7fELF" || *head.get(5)? != 1 {
        return None;
    }
    let is64 = match head.get(4)? {
        2 => true,
        1 => false,
        _ => return None,
    };
    let (phoff, entsize, count) = if is64 {
        (word_at(head, 32)?, u16_le(head, 54), u16_le(head, 56))
    } else {
        (
            u64::from(u32_le(head, 28)),
            u16_le(head, 42),
            u16_le(head, 44),
        )
    };
    let mut loads: Vec<(usize, usize)> = Vec::new();
    for i in 0..u64::from(count) {
        let at = crate::bytes::to_usize(phoff.checked_add(i.checked_mul(u64::from(entsize))?)?);
        let ph = crate::bytes::at(head, at, usize::from(entsize))?;
        let (offset, size) = if is64 {
            (word_at(ph, 8)?, word_at(ph, 32)?)
        } else {
            (u64::from(u32_le(ph, 4)), u64::from(u32_le(ph, 16)))
        };
        if u32_le(ph, 0) == 1 && size != 0 {
            loads.push((crate::bytes::to_usize(offset), crate::bytes::to_usize(size)));
        }
    }
    loads.sort_unstable();
    let total = loads
        .iter()
        .try_fold(0usize, |t, &(_, n)| t.checked_add(n))?;
    if total != c1.len() {
        return None;
    }
    let mut out = Vec::with_capacity(c1.len().checked_add(c2.len())?);
    let (mut from1, mut from2) = (0usize, 0usize);
    for (offset, size) in loads {
        let gap = offset.checked_sub(out.len())?;
        out.extend_from_slice(crate::bytes::at(c2, from2, gap)?);
        from2 += gap;
        out.extend_from_slice(crate::bytes::at(c1, from1, size)?);
        from1 += size;
    }
    out.extend_from_slice(&c2[from2..]);
    Some(out)
}

fn word_at(d: &[u8], off: usize) -> Option<u64> {
    crate::bytes::at(d, off, 8)
        .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}

/// The UPX-packed executable `src`, read where its blocks are: the blocks of
/// its `l_info` chain one at a time, or the run its `PackHeader` describes,
/// then the bytes after the image for an archive. Whatever the object's size,
/// what is held is a block or a run and what it decodes to
/// ([`Limits::max_buffer_bytes`] at most each), and the image of a PE whose
/// stub is run (see [`report_packed`]).
pub(crate) fn walk(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    extract_upx(src, budget, visit)
}

/// Emit the image a `UPX!` PackHeader describes ([`packheader_image`]), with
/// the archive after it. `None` when no run of the file decodes within `cap`.
fn emit_packheader_image(
    src: &dyn ByteSource,
    cap: u64,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<Option<()>>, LimitHit> {
    let verify = budget.should_verify_checksums();
    let Some((image, over)) = packheader_image(src, cap, verify, budget)? else {
        return Ok(None);
    };
    // Hand over the rebuilt PE rather than the raw run: it carries the
    // same bytes plus the headers, so ordinary pattern signatures still
    // match, and ClamAV's hash signatures over packed malware, computed
    // across its own rebuilt artifact, match too. Fall back to the raw
    // image if the headers could not be recovered, since scanning the
    // content still beats reporting nothing. A run cut at the room is
    // handed over as it is: the headers sit at its end.
    let (name, out) = match over {
        true => ("upx-decompressed", image),
        false => (
            "upx-rebuilt-pe",
            first_section_rva(src)
                .and_then(|rva| rebuild_clamav_pe(&image, rva, budget.packed_image_cap()))
                .unwrap_or(image),
        ),
    };
    if out.len() as u64 > cap {
        return Ok(None);
    }
    budget.commit(out.len() as u64);
    let entry = Entry::new(name.to_string(), out);
    if let Some(stop) = crate::stream::emit_entry(entry, budget, visit)? {
        return Ok(Some(Some(stop)));
    }
    let halt = super::emit_payload(src, over, budget, visit)?;
    Ok(Some(crate::end_after_report(
        halt,
        over.then(|| over_budget(cap, budget)),
    )?))
}

fn extract_upx(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    // A PE carries a bare PackHeader, never an `l_info` chain, and its stub
    // reads the PackHeader: when one is there, the same bytes read as a chain
    // (`u_file_size` taken for the size of a block, which the file can set to
    // fit) are not the image, whatever they decode to.
    let bare = src.window(0, 2).starts_with(b"MZ") && has_packheader_layout_in(src, src.len());
    let Some(li) = find_packheader(src).filter(|_| !bare) else {
        // No `l_info` chain. Try the PackHeader layout before giving up; if that
        // fails too and the image still advertises UPX, the payload is there and
        // unexamined: say so rather than returning clean.
        budget.count_entry()?;
        let cap = budget.reserve()?;
        if let Some(done) = emit_packheader_image(src, cap, budget, visit)? {
            return Ok(done);
        }
        return if looks_upx(src) {
            report_packed(src, budget, visit)
        } else {
            Ok(None)
        };
    };
    budget.count_entry()?;
    let cap = budget.reserve()?;

    let l_info = src.window(li, 24);
    let format = l_info.get(11).copied().unwrap_or(0);
    let filesize = u32_le(&l_info, 16) as usize;
    let first = walk_chain(src, li + 24, cap, format, budget);
    let (mut part_way, mut cut_file, mut over) = (first.part_way, first.cut_file, first.over);
    let mut out = first.out;
    // The second chain was looked for in part of the rest of the file.
    let mut search_cut = None;
    // A Linux AArch64 executable has a second chain after its loader stub; the
    // first ended there, and the two together decode to the file's size.
    let ended = !first.over && (first.stray || (!first.part_way && !first.cut_file));
    if ended && out.len() < filesize {
        match find_second_chain(src, first.end, filesize - out.len(), budget) {
            (Some((at, skip_first)), _) => {
                let second = walk_chain(src, at, cap - out.len() as u64, format, budget);
                part_way = second.part_way;
                cut_file = second.cut_file;
                over = second.over;
                let mut rest = second.out;
                if skip_first {
                    rest.drain(..second.first.min(rest.len()));
                }
                out = match elf_layout(&out, first.first, &rest) {
                    Some(file) if !part_way && !cut_file && !over => file,
                    _ => {
                        out.extend_from_slice(&rest);
                        out
                    }
                };
            }
            (None, true) => {
                search_cut = Some(LimitHit::new(format!(
                    "upx: the bytes after the first chain of blocks are more than \
                     --max-object-bytes {}, and the second chain was not in the part read",
                    budget.limits().max_buffer_bytes
                )));
            }
            (None, false) => {}
        }
    }
    // NOTE: `b_ftid` is reversed for the AArch64 branch filter only. The x86
    // call/jmp filters are not: they only rewrite the 4-byte operands of
    // CALL/JMP, strings and data are recovered exactly regardless, and the PE
    // ones need an address derived from the unpacked layout that no test vector
    // here validates.

    if out.is_empty() {
        // Decompression yielded nothing: the PackHeader layout is tried before
        // the duty to report.
        if let Some(done) = emit_packheader_image(src, cap, budget, visit)? {
            return Ok(done);
        }
        return if looks_upx(src) {
            report_packed(src, budget, visit)
        } else {
            Ok(None)
        };
    }
    budget.commit(out.len() as u64);
    let why = part_way.then_some(
        "UPX block failed to decompress part way; the bytes before the failure were scanned",
    );
    let unpacked = Entry {
        unsupported: why,
        ..Entry::new("upx-decompressed".to_string(), out)
    };
    if let Some(stop) = crate::stream::emit_entry(unpacked, budget, visit)? {
        return Ok(Some(stop));
    }
    // An image read in part is searched whole for an archive, as any
    // executable is; one read in full, after its image only.
    let halt = super::emit_payload(src, part_way || cut_file || over, budget, visit)?;
    crate::end_after_report(halt, over.then(|| over_budget(cap, budget)).or(search_cut))
}

/// The limit that cut an image at the room `cap` that [`Budget::reserve`] gave.
fn over_budget(cap: u64, budget: &Budget) -> LimitHit {
    let max = budget.limits().max_buffer_bytes;
    if cap < max {
        LimitHit::new(format!(
            "upx: extracted bytes > {}, the total a scan may hold (exav's \
             --max-extracted-bytes sets it)",
            budget.limits().max_extracted_bytes
        ))
    } else {
        LimitHit::new(format!(
            "upx: the unpacked image is larger than --max-object-bytes {max}"
        ))
    }
}

/// Decompress a UPX DEFLATE (method 15) block: a raw DEFLATE stream (no zlib
/// header/footer); the uncompressed size comes from `b_info.sz_unc`.
fn deflate_block_decompress(cdata: &[u8], sz_unc: usize) -> Salvaged {
    salvage(
        crate::inflate::Inflate::new(cdata).take(sz_unc as u64),
        sz_unc as u64,
    )
}

#[inline]
fn u32_le(d: &[u8], off: usize) -> u32 {
    crate::bytes::at(d, off, 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .unwrap_or(0)
}

/// Decompress a UPX LZMA (method 14) block. UPX stores the LZMA lc/lp/pb
/// properties in a 2-byte header at the start of the compressed payload (NOT the
/// standard 5-byte header), and the uncompressed size comes from `b_info.sz_unc`
/// (not embedded). Decoded as far as `want` bytes, of the `sz_unc` it holds: the
/// size stays the stream's, as a decoder told a shorter one fails at its end.
/// `None` when the properties are not LZMA's.
fn lzma_block_decompress(cdata: &[u8], sz_unc: usize, want: usize) -> Option<Salvaged> {
    if cdata.len() < 2 {
        return None;
    }
    let (b0, b1) = (cdata[0], cdata[1]);
    let pb = (b0 & 7) as u32;
    let lp = (b1 >> 4) as u32;
    let lc = (b1 & 0x0f) as u32;
    // The top 5 bits of byte 0 redundantly encode lc+lp; reject if inconsistent
    // or out of the LZMA-legal ranges.
    if pb >= 5 || lp >= 5 || lc >= 9 || (b0 >> 3) as u32 != lc + lp {
        return None;
    }
    // The standard single LZMA properties byte; the dictionary is never
    // larger than the output it looks back into.
    let props = ((pb * 5 + lp) * 9 + lc) as u8;
    let dict = (want as u32).max(1 << 12);
    Some(salvage(
        super::lzma::member_reader(&cdata[2..], sz_unc as u64, props, dict)?,
        want as u64,
    ))
}

/// The NRV decoders' error when their input runs out.
const NRV_UNDERRUN: &str = "upx nrv: input underrun";

/// An NRV decoder: input, output size, output.
type Nrv = fn(&[u8], usize, &mut Vec<u8>) -> Result<(), LimitHit>;

/// A block decoded by one of the NRV decoders, as far as it goes.
fn nrv_block(decode: Nrv, cdata: &[u8], sz_unc: usize) -> Salvaged {
    let mut data = Vec::with_capacity(sz_unc.min(1 << 20));
    let failed = decode(cdata, sz_unc, &mut data).err();
    let cut_short = failed.as_ref().is_some_and(|e| e.reason == NRV_UNDERRUN);
    Salvaged {
        data,
        over_cap: false,
        undecoded: failed.is_some() && !cut_short,
        cut_short,
    }
}

/// Shared UCL/NRV bit reader (LE32): refill a 32-bit little-endian word from the
/// input, consume bits MSB-first; the bit-refill cursor and the literal/low-byte
/// cursor share one input position `ip`. Bounds-checked (any underrun is an Err,
/// never a panic on attacker-controlled data).
struct Br<'a> {
    src: &'a [u8],
    ip: usize,
    bb: u32,
    bc: u32,
}
impl<'a> Br<'a> {
    #[inline]
    fn new(src: &'a [u8]) -> Self {
        Br {
            src,
            ip: 0,
            bb: 0,
            bc: 0,
        }
    }
    #[inline]
    fn bit(&mut self) -> Result<u32, LimitHit> {
        if self.bc == 0 {
            if self.ip + 4 > self.src.len() {
                return Err(LimitHit::corrupt(NRV_UNDERRUN.into()));
            }
            self.bb = u32::from_le_bytes([
                self.src[self.ip],
                self.src[self.ip + 1],
                self.src[self.ip + 2],
                self.src[self.ip + 3],
            ]);
            self.ip += 4;
            self.bc = 32;
        }
        self.bc -= 1;
        Ok((self.bb >> self.bc) & 1)
    }
    #[inline]
    fn byte(&mut self) -> Result<usize, LimitHit> {
        let b = *self
            .src
            .get(self.ip)
            .ok_or_else(|| LimitHit::corrupt(NRV_UNDERRUN.into()))?;
        self.ip += 1;
        Ok(b as usize)
    }
}

/// Copy an LZ back-reference: `count` bytes from `out[len-off..]`, byte-by-byte
/// (overlap-safe). `Ok(true)` once `dst_len` is reached.
#[inline]
fn copy_match(
    out: &mut Vec<u8>,
    off: usize,
    count: usize,
    dst_len: usize,
) -> Result<bool, LimitHit> {
    if off == 0 || off > out.len() {
        return Err(LimitHit::corrupt("upx nrv: bad back-reference".into()));
    }
    let start = out.len() - off;
    for k in 0..count {
        let b = out[start + k];
        out.push(b);
        if out.len() >= dst_len {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Upper bound for any NRV gamma (offset/length) value: the end-of-stream
/// marker's, the largest for which `(m-3)*256 + byte` fits in a `u32`. Real
/// offsets and lengths are far below it. The cap keeps the doubling loops and
/// that arithmetic from overflowing, on 32-bit targets too.
const NRV_GAMMA_MAX: usize = 0xff_ffff + 3;

/// NRV2B offset-gamma: `m=1; do { m=2m+bit } while(!bit)`.
#[inline]
fn nrv_gamma(r: &mut Br) -> Result<usize, LimitHit> {
    let mut m = 1usize;
    loop {
        m = m * 2 + r.bit()? as usize;
        if m > NRV_GAMMA_MAX {
            return Err(LimitHit::corrupt("upx: corrupt NRV gamma".into()));
        }
        if r.bit()? == 1 {
            break;
        }
    }
    Ok(m)
}

/// Finish an NRV match length from a seeded first bit `ml`:
/// `ml = 2*ml + bit; if ml==0 { ml=1; do{ml=2ml+bit}while(!bit); ml+=2 }`.
#[inline]
fn nrv_len_tail(r: &mut Br, mut ml: usize) -> Result<usize, LimitHit> {
    ml = ml * 2 + r.bit()? as usize;
    if ml == 0 {
        ml = 1;
        loop {
            ml = ml * 2 + r.bit()? as usize;
            if ml > NRV_GAMMA_MAX {
                return Err(LimitHit::corrupt("upx: corrupt NRV length".into()));
            }
            if r.bit()? == 1 {
                break;
            }
        }
        ml += 2;
    }
    Ok(ml)
}

/// NRV2B (UCL) decompressor, LE32 variant.
fn nrv2b_decompress(src: &[u8], dst_len: usize, out: &mut Vec<u8>) -> Result<(), LimitHit> {
    let mut r = Br::new(src);
    let mut last: usize = 1;
    while out.len() < dst_len {
        while r.bit()? == 1 {
            out.push(r.byte()? as u8);
            if out.len() >= dst_len {
                return Ok(());
            }
        }
        let m = nrv_gamma(&mut r)?;
        let off = if m == 2 {
            last
        } else {
            let v = (m - 3) * 256 + r.byte()?;
            if v == 0xffff_ffff {
                break; // end-of-stream marker
            }
            last = v + 1;
            last
        };
        let seed = r.bit()? as usize;
        let mut ml = nrv_len_tail(&mut r, seed)?;
        if off > 0xd00 {
            ml += 1;
        }
        if copy_match(out, off, ml + 1, dst_len)? {
            return Ok(());
        }
    }
    Ok(())
}

/// NRV2D/NRV2E offset-gamma loop: like NRV2B but folds an extra data bit on each
/// non-terminating step. `m=1; loop { m=2m+bit; if bit break; m=(m-1)*2+bit }`.
#[inline]
fn nrv_gamma_de(r: &mut Br) -> Result<usize, LimitHit> {
    let mut m = 1usize;
    loop {
        m = m * 2 + r.bit()? as usize;
        if m > NRV_GAMMA_MAX {
            return Err(LimitHit::corrupt("upx: corrupt NRV gamma".into()));
        }
        if r.bit()? == 1 {
            break;
        }
        // `m >= 2` here (it only grows from 1), so `m - 1` can't underflow.
        m = (m - 1) * 2 + r.bit()? as usize;
        if m > NRV_GAMMA_MAX {
            return Err(LimitHit::corrupt("upx: corrupt NRV gamma".into()));
        }
    }
    Ok(m)
}

/// Resolve the NRV2D/NRV2E match offset and the seeded first length bit.
/// Non-reuse: `raw=(m-3)*256+byte`; end marker when `raw==0xffffffff`; the
/// inverted LSB of `raw` is the first length bit, then `off=(raw>>1)+1`.
/// Returns `None` on the end-of-stream marker.
#[inline]
fn nrv_de_offset(r: &mut Br, last: &mut usize) -> Result<Option<(usize, usize)>, LimitHit> {
    let m = nrv_gamma_de(r)?;
    if m == 2 {
        // reuse: first length bit comes from the stream
        Ok(Some((*last, r.bit()? as usize)))
    } else {
        let raw = (m - 3) * 256 + r.byte()?;
        if raw == 0xffff_ffff {
            return Ok(None); // end-of-stream marker
        }
        let len_seed = (!raw) & 1; // inverted LSB → first length bit
        *last = (raw >> 1) + 1;
        Ok(Some((*last, len_seed)))
    }
}

/// NRV2D (UCL) decompressor. Offset uses [`nrv_gamma_de`] + the LSB/shift; length
/// is NRV2B-style (2 bits then gamma+2); long-match threshold `0x500`.
fn nrv2d_decompress(src: &[u8], dst_len: usize, out: &mut Vec<u8>) -> Result<(), LimitHit> {
    let mut r = Br::new(src);
    let mut last: usize = 1;
    while out.len() < dst_len {
        while r.bit()? == 1 {
            out.push(r.byte()? as u8);
            if out.len() >= dst_len {
                return Ok(());
            }
        }
        let Some((off, seed)) = nrv_de_offset(&mut r, &mut last)? else {
            break;
        };
        let mut ml = nrv_len_tail(&mut r, seed)?;
        if off > 0x500 {
            ml += 1;
        }
        if copy_match(out, off, ml + 1, dst_len)? {
            return Ok(());
        }
    }
    Ok(())
}

/// NRV2E (UCL) decompressor, UPX's *default* method. Same offset code as NRV2D,
/// but a distinct match-length prefix tree: seeded bit 1 ⇒ len 1+bit (1..2);
/// else next bit 1 ⇒ len 3+bit (3..4); else a gamma length with a `+3` bias.
/// Long-match threshold `0x500`.
fn nrv2e_decompress(src: &[u8], dst_len: usize, out: &mut Vec<u8>) -> Result<(), LimitHit> {
    let mut r = Br::new(src);
    let mut last: usize = 1;
    while out.len() < dst_len {
        while r.bit()? == 1 {
            out.push(r.byte()? as u8);
            if out.len() >= dst_len {
                return Ok(());
            }
        }
        let Some((off, seed)) = nrv_de_offset(&mut r, &mut last)? else {
            break;
        };
        // NRV2E length prefix tree.
        let mut ml = if seed != 0 {
            1 + r.bit()? as usize // 1..2
        } else if r.bit()? == 1 {
            3 + r.bit()? as usize // 3..4
        } else {
            // long gamma length with a +3 bias
            let mut m = 1usize;
            loop {
                m = m * 2 + r.bit()? as usize;
                if m > NRV_GAMMA_MAX {
                    return Err(LimitHit::corrupt("upx: corrupt NRV length".into()));
                }
                if r.bit()? == 1 {
                    break;
                }
            }
            m + 3
        };
        if off > 0x500 {
            ml += 1;
        }
        if copy_match(out, off, ml + 1, dst_len)? {
            return Ok(());
        }
    }
    Ok(())
}

#[cfg(test)]
mod rebuild_tests {
    use super::*;

    /// The stub is a compatibility constant: a large family of ClamAV hash
    /// signatures is computed over a rebuilt PE that begins with exactly these
    /// bytes. If it is ever "tidied up", those signatures stop matching and the
    /// failure is silent (detections just stop happening), so pin it by
    /// checksum rather than by quoting the text back.
    #[test]
    fn clamav_dos_stub_is_byte_stable() {
        let stub = clamav_dos_stub().expect("stub decodes");
        assert_eq!(stub.len(), STUB_LEN);
        assert_eq!(&stub[..2], b"MZ");
        // e_lfanew must point at where the rebuild writes the PE header block.
        assert_eq!(u32_le(&stub, 0x3c), STUB_LEN as u32);
        assert_eq!(adler32(&stub), 0xda33_34a5, "stub bytes changed");
    }

    /// The header rewrites, checked on a synthetic block: sizes rounded up to
    /// `SectionAlignment`, raw offsets equal to RVAs, timestamp `"CLAM"`.
    #[test]
    fn rebuild_applies_the_clamav_header_rules() {
        let mut image = vec![0u8; 0x2000];
        let hdr = 0x1000;
        image[hdr..hdr + 4].copy_from_slice(b"PE\0\0");
        image[hdr + 6..hdr + 8].copy_from_slice(&1u16.to_le_bytes());
        image[hdr + 20..hdr + 22].copy_from_slice(&224u16.to_le_bytes());
        let opt = hdr + 24;
        image[opt..opt + 2].copy_from_slice(&0x010bu16.to_le_bytes());
        image[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        image[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
        let sec = opt + 224;
        image[sec..sec + 5].copy_from_slice(b".text");
        image[sec + 8..sec + 12].copy_from_slice(&0x800u32.to_le_bytes());
        image[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());

        let out = rebuild_clamav_pe(&image, 0x1000, 128 << 20).expect("rebuild");
        let e = u32_le(&out, 0x3c) as usize;
        assert_eq!(&out[e..e + 4], b"PE\0\0");
        assert_eq!(&out[e + 8..e + 12], b"CLAM", "TimeDateStamp");
        let o = e + 24;
        assert_eq!(
            u32_le(&out, o + 36),
            0x1000,
            "FileAlignment := SectionAlignment"
        );
        let s = o + 224;
        assert_eq!(u32_le(&out, s + 8), 0x1000, "VirtualSize rounded up");
        assert_eq!(u32_le(&out, s + 16), 0x1000, "SizeOfRawData := VirtualSize");
        assert_eq!(
            u32_le(&out, s + 20),
            0x1000,
            "PointerToRawData := VirtualAddress"
        );
        assert_eq!(out.len(), 0x2000, "image ends at the last section");
    }
}

/// A DOS executable as UPX packs one, for tests: an `MZ` header, a stub, then
/// the PackHeader of `format` with the checksum UPX writes, then data.
#[cfg(test)]
pub(crate) fn dos_upx_exe(format: u8) -> Vec<u8> {
    let mut f = b"MZ".to_vec();
    f.resize(300, 0x90);
    // The magic, then version, format, method (NRV2B), level, two Adler-32
    // sums and the three 24-bit lengths.
    let mut header = vec![13, format, 3, 10];
    header.extend_from_slice(&[0x11; 18]);
    let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    f.extend_from_slice(b"UPX!");
    f.extend_from_slice(&header);
    f.push((sum % 251) as u8);
    f.resize(600, 0x55);
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    /// UPX writes a PackHeader into a DOS executable, after its decompressor:
    /// it is told by its checksum and its format, behind an `MZ` start, and
    /// not where the stub is longer than the stub of any version.
    #[test]
    fn a_dos_packheader_is_told_by_its_checksum_and_format() {
        for format in [3, 6] {
            assert!(has_dos_packheader(&dos_upx_exe(format)), "format {format}");
        }
        // Another format (PE, COM, a Linux executable) or another checksum.
        for format in [1, 9, 10] {
            assert!(!has_dos_packheader(&dos_upx_exe(format)), "format {format}");
        }
        let mut wrong = dos_upx_exe(3);
        wrong[300 + 26] ^= 1;
        assert!(!has_dos_packheader(&wrong));
        let mut field = dos_upx_exe(3);
        field[300 + 12] ^= 1;
        assert!(!has_dos_packheader(&field));
        let mut elf = dos_upx_exe(3);
        elf[..2].copy_from_slice(b"\x7fE");
        assert!(!has_dos_packheader(&elf));
        // Past the stub: the header is not one of a DOS executable.
        let mut far = vec![b'M', b'Z'];
        far.resize(DOS_START + 100, 0x90);
        far.extend_from_slice(&dos_upx_exe(3)[300..]);
        assert!(!has_dos_packheader(&far));
        // A header that ends the file is whole, and one cut is not.
        assert!(has_dos_packheader(&dos_upx_exe(3)[..327]));
        assert!(!has_dos_packheader(&dos_upx_exe(3)[..326]));
    }

    /// An NRV2B gamma stream for `m`: the bits after its leading 1, each
    /// followed by a stop bit (1 on the last), packed as `Br` reads them.
    fn nrv_gamma_bits(m: u64) -> Vec<u8> {
        let width = 64 - m.leading_zeros();
        let mut bits = Vec::new();
        for i in (0..width - 1).rev() {
            bits.push((m >> i) & 1 == 1);
            bits.push(i == 0);
        }
        bits.resize(bits.len().div_ceil(32) * 32, false);
        bits.chunks(32)
            .flat_map(|w| {
                let v = w.iter().fold(0u32, |acc, &b| acc << 1 | b as u32);
                v.to_le_bytes()
            })
            .collect()
    }

    /// The cap is the end-of-stream marker's gamma, so `(m - 3) * 256 + byte`
    /// fits in a `u32`, and a value past it is refused alike on 32- and 64-bit.
    #[test]
    fn nrv_gamma_is_capped_at_the_end_marker() {
        let end = 0xff_ffff + 3;
        for (m, ok) in [(2, true), (end, true), (end + 1, false), (1 << 31, false)] {
            let src = nrv_gamma_bits(m);
            let got = nrv_gamma(&mut Br::new(&src));
            assert_eq!(got.is_ok(), ok, "m = {m:#x}");
            if ok {
                assert_eq!(got.unwrap() as u64, m);
            }
        }
    }

    /// A packed stream that runs out of input, or points before its own start,
    /// is damage, not a limit.
    #[test]
    fn a_damaged_nrv_stream_is_damage_not_a_limit() {
        let mut out = Vec::new();
        for src in [&[][..], &[0xff; 3][..]] {
            let e = nrv2b_decompress(src, 100, &mut out).expect_err("no input");
            assert!(e.is_corrupt(), "{}", e.reason);
        }
        let e = copy_match(&mut vec![1, 2, 3], 4, 2, 100).expect_err("before the start");
        assert!(e.is_corrupt(), "{}", e.reason);
        // The byte read of a stream whose bit buffer is full but whose literal
        // is missing: one word of 1 bits (literal flags), no byte after.
        let e = nrv2b_decompress(&[0xff, 0xff, 0xff, 0xff], 100, &mut out)
            .expect_err("no literal byte");
        assert!(e.is_corrupt(), "{}", e.reason);
    }

    #[test]
    fn deflate_block_roundtrips() {
        // UPX method 15 is a raw DEFLATE stream; verify the decoder recovers the
        // original size-bounded payload.
        use flate2::{Compression, write::DeflateEncoder};
        use std::io::Write as _;
        let orig: Vec<u8> = (0..4096u32).map(|i| (i * 7) as u8).collect();
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&orig).unwrap();
        let packed = enc.finish().unwrap();
        let out = deflate_block_decompress(&packed, orig.len());
        assert!(!out.undecoded && !out.cut_short);
        assert_eq!(out.data, orig);
    }

    /// An `MZ` buffer with a UPX chain (the first block stored, then `second`
    /// as the next `b_info`) and a ZIP at 0x100.
    #[cfg(feature = "sfx")]
    fn chain_with_zip(second: Option<[u32; 2]>, method: u8) -> Vec<u8> {
        let mut b = vec![0u8; 0x100];
        b[..2].copy_from_slice(b"MZ");
        b[4..8].copy_from_slice(b"UPX!");
        b[16..20].copy_from_slice(&100u32.to_le_bytes());
        b[24..28].copy_from_slice(&8u32.to_le_bytes());
        b[28..32].copy_from_slice(&8u32.to_le_bytes());
        b[36..44].copy_from_slice(b"UNPACKED");
        // The next b_info, or the terminator.
        let [unc, cpr] = second.unwrap_or([0, 0]);
        b[44..48].copy_from_slice(&unc.to_le_bytes());
        b[48..52].copy_from_slice(&cpr.to_le_bytes());
        b[52] = method;
        b.extend_from_slice(&crate::formats::sfx::tests::zip_entry(
            b"inside::MALWARETEST::body",
        ));
        b
    }

    /// An image read in part is searched whole for an archive; one read in
    /// full is not (this one has no image to place an archive after).
    #[cfg(feature = "sfx")]
    #[test]
    fn a_chain_that_stops_early_is_searched_whole_for_an_archive() {
        let names = |data: &[u8]| -> Vec<(String, bool)> {
            let mut budget = Budget::new(Limits::default());
            extract(Format::Upx, &data, &mut budget)
                .unwrap()
                .into_iter()
                .map(|e| (e.name, e.unsupported.is_some()))
                .collect()
        };
        let whole = |name: &str, unread| (name.to_string(), unread);
        let full = chain_with_zip(None, 0);
        assert!(crate::is_upx(&full));
        assert_eq!(names(&full), [whole("upx-decompressed", false)]);
        // A method that is not known, and a block that is larger packed than
        // unpacked.
        for (second, method) in [(Some([8, 4]), 99), (Some([8, 9]), 2)] {
            let data = chain_with_zip(second, method);
            assert!(crate::is_upx(&data));
            let got = names(&data);
            assert_eq!(
                got,
                [whole("upx-decompressed", true), whole("sfx-payload", false)],
                "{second:?}"
            );
        }
    }

    /// A `b_info` of a block of `unc` bytes, `cpr` of them in the file, method 2.
    fn b_info(unc: u32, cpr: u32) -> Vec<u8> {
        let mut b = vec![0u8; 12];
        b[..4].copy_from_slice(&unc.to_le_bytes());
        b[4..8].copy_from_slice(&cpr.to_le_bytes());
        b[8] = M_NRV2B;
        b
    }

    /// The sizes of a block are `u32`s and a `usize` is one in a WebAssembly
    /// build: `12 + sz_cpr` and the position after it are not taken in a
    /// `usize`.
    #[test]
    fn a_block_longer_than_32_bits_ends_the_chain_in_a_stray() {
        let Probe::Block(unc, len) = probe(&b_info(u32::MAX, u32::MAX), 0) else {
            panic!("not a block");
        };
        assert_eq!((unc, len), (u32::MAX, u64::from(u32::MAX) + 12));
        assert_eq!(advance(4, 12), 16);
        assert_eq!(advance(usize::MAX - 1, 12), usize::MAX);
        assert_eq!(
            advance(4, len),
            usize::try_from(4 + len).unwrap_or(usize::MAX)
        );
        assert!(matches!(probe(&b_info(1, 1), usize::MAX), Probe::Stray));

        // A block of that size, then a chain of one block that decodes to
        // `want`: found past the first, which is not followed.
        let mut data = b_info(u32::MAX - 7, u32::MAX - 7);
        data.extend_from_slice(&b_info(8, 8));
        data.extend_from_slice(b"UNPACKED");
        data.extend_from_slice(&[0; 12]);
        assert_eq!(second_chain_in(&data, 8, 1000), Some((12, false)));
        assert_eq!(second_chain_in(&data, u32::MAX as usize - 7, 1000), None);
    }

    /// The same, whole: the first chain of a file ends at a block that is not
    /// one, and the second is looked for among bytes that start with one of
    /// 4 GiB.
    #[test]
    fn a_file_with_a_block_longer_than_32_bits_after_its_first_chain_is_read() {
        let mut b = vec![0u8; 0x100];
        b[..2].copy_from_slice(b"MZ");
        b[4..8].copy_from_slice(b"UPX!");
        b[16..20].copy_from_slice(&100u32.to_le_bytes());
        b[24..28].copy_from_slice(&8u32.to_le_bytes());
        b[28..32].copy_from_slice(&8u32.to_le_bytes());
        b[36..44].copy_from_slice(b"UNPACKED");
        // A block larger packed than unpacked ends the chain.
        b[44..56].copy_from_slice(&b_info(8, 9));
        b[56..68].copy_from_slice(&b_info(u32::MAX - 7, u32::MAX - 7));
        let mut budget = Budget::new(Limits::default());
        let got = extract(Format::Upx, &b, &mut budget).unwrap();
        assert_eq!(got[0].name, "upx-decompressed");
        assert_eq!(got[0].data, b"UNPACKED");
        assert!(got[0].unsupported.is_some());
    }

    #[test]
    fn nrv2b_block_roundtrips() {
        // Synthetic minimal UPX-ELF file with one NRV2B block (real upx output).
        let data = include_bytes!("../../tests/fixtures/upx_nrv2b_min.bin");
        let expected = include_bytes!("../../tests/fixtures/upx_nrv2b_expected.bin");
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Upx, data, &mut budget).expect("extract");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].data.len(), expected.len());
        assert_eq!(&entries[0].data, expected);
        // The recovered bytes are the original ELF header.
        assert_eq!(&entries[0].data[..4], b"\x7fELF");
    }

    /// NRV2D, NRV2E and LZMA each pack the SAME marker ELF, so all must
    /// decompress to byte-identical output containing the marker. This checks
    /// the decoders against real `upx` output.
    #[test]
    fn nrv2d_nrv2e_lzma_decode_byte_exact() {
        let nrv2b = include_bytes!("../../tests/fixtures/upx_nrv2b_min.bin");
        let expected = include_bytes!("../../tests/fixtures/upx_nrv2b_expected.bin");
        // The nrv2d/nrv2e/lzma fixtures pack a different marker binary; cross-check
        // them against each other (identical source) and the marker string.
        const MARKER: &[u8] = b"EXAV_UNIQUE_MARKER";
        let decode = |data: &[u8]| -> Vec<u8> {
            let mut b = Budget::new(Limits {
                max_extracted_bytes: 1 << 30,
                max_buffer_bytes: 1 << 30,
                max_compression_ratio: u64::MAX,
                ..Default::default()
            });
            extract(Format::Upx, &data, &mut b)
                .unwrap()
                .into_iter()
                .next()
                .map(|e| e.data)
                .unwrap_or_default()
        };
        // Sanity: NRV2B fixture still decodes to its expected ELF.
        assert_eq!(decode(nrv2b), expected);
        let d = decode(include_bytes!("../../tests/fixtures/upx_nrv2d.upx"));
        let e = decode(include_bytes!("../../tests/fixtures/upx_nrv2e.upx"));
        let l = decode(include_bytes!("../../tests/fixtures/upx_lzma.upx"));
        assert!(
            !d.is_empty() && d == e && e == l,
            "nrv2d/nrv2e/lzma must agree"
        );
        assert!(
            d.windows(MARKER.len()).any(|w| w == MARKER),
            "marker recovered"
        );
        // What `upx -d` writes: the three hold the same program.
        let want = include_bytes!("../../tests/fixtures/upx_arm64_expected.bin");
        assert!(
            d == want,
            "{} bytes, not the original's {}",
            d.len(),
            want.len()
        );
    }

    /// The three AArch64 fixtures hold their blocks in two chains with the
    /// loader between them: all of it is read, with nothing reported unread.
    #[test]
    fn an_arm64_executable_is_read_whole() {
        for packed in [
            &include_bytes!("../../tests/fixtures/upx_nrv2d.upx")[..],
            include_bytes!("../../tests/fixtures/upx_nrv2e.upx"),
            include_bytes!("../../tests/fixtures/upx_lzma.upx"),
        ] {
            let entries =
                extract(Format::Upx, &packed, &mut Budget::new(Limits::default())).unwrap();
            let image = entries
                .iter()
                .find(|e| e.name == "upx-decompressed")
                .unwrap();
            assert!(image.unsupported.is_none(), "{:?}", image.unsupported);
            assert_eq!(image.data.len(), 70496);
        }
    }

    /// A PackHeader (no `l_info` chain) over the first NRV2B block of
    /// `upx_nrv2b_min.bin`, recording `adler` for the decoded bytes; and
    /// those bytes.
    fn packheader_blob(adler: impl Fn(u32) -> u32) -> (Vec<u8>, Vec<u8>) {
        let data = include_bytes!("../../tests/fixtures/upx_nrv2b_min.bin");
        let b = find_packheader(data).unwrap() + 24;
        let (sz_unc, sz_cpr) = (u32_le(data, b) as usize, u32_le(data, b + 4) as usize);
        assert_eq!(data[b + 8], M_NRV2B);
        let cdata = &data[b + 12..b + 12 + sz_cpr];
        let mut want = Vec::new();
        nrv2b_decompress(cdata, sz_unc, &mut want).unwrap();
        let mut h = b"UPX!".to_vec();
        h.extend_from_slice(&[13, 9, M_NRV2B, 8]); // version, format, method, level
        h.extend_from_slice(&adler(adler32(&want)).to_le_bytes());
        h.extend_from_slice(&0u32.to_le_bytes()); // c_adler
        h.extend_from_slice(&(sz_unc as u32).to_le_bytes());
        h.extend_from_slice(&(sz_cpr as u32).to_le_bytes());
        h.extend_from_slice(&[0u8; 8]);
        h.extend_from_slice(cdata);
        (h, want)
    }

    /// The run decodes in full to its size, and only the Adler-32 recorded
    /// for it disagrees: it is handed over, as with a right one.
    #[test]
    fn a_packheader_run_failing_only_its_adler32_is_handed_over() {
        let adlers: [fn(u32) -> u32; 2] = [|a| a, |a| a ^ 1];
        for adler in adlers {
            let (blob, want) = packheader_blob(adler);
            let entries = extract(Format::Upx, &blob, &mut Budget::new(Limits::default())).unwrap();
            assert_eq!(entries.len(), 1);
            assert!(entries[0].unsupported.is_none());
            assert_eq!(entries[0].data, want);
        }
    }

    /// Headers that each describe a run of the bytes after them, which decodes
    /// to less than the header says: each decoding is charged.
    #[test]
    fn packheader_runs_passed_over_are_charged() {
        const HEADERS: usize = 200;
        // One word of flags, all literals, and the 32 literals: a header.
        let mut blob = Vec::new();
        for _ in 0..HEADERS {
            blob.extend_from_slice(b"UPX!");
            blob.extend_from_slice(&[13, 9, M_NRV2B, 8]);
            for field in [1u32, 1, 32 * 20, 36 * 20, 0] {
                blob.extend_from_slice(&field.to_le_bytes());
            }
            blob.extend_from_slice(&[0; 4]);
            blob.extend_from_slice(&[0xFF; 4]);
        }
        let run = |max_scanned_bytes| {
            let limits = Limits {
                max_scanned_bytes,
                ..Limits::default()
            };
            extract(Format::Upx, &blob, &mut Budget::new(limits))
        };
        // About 568 bytes for each header that has a run.
        assert!(run(200_000).is_ok());
        assert!(!run(50_000).unwrap_err().is_corrupt());
    }

    #[cfg(feature = "checksums")]
    #[test]
    fn a_packheader_run_failing_its_adler32_is_reported_when_checksums_are_verified() {
        let (blob, _) = packheader_blob(|a| a ^ 1);
        let mut budget = Budget::new(Limits::default());
        budget.set_verify_checksums(true);
        let entries = extract(Format::Upx, &blob, &mut budget).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].unsupported.is_some());
    }

    #[test]
    fn not_upx_returns_empty() {
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Upx, b"\x7fELF not packed at all", &mut budget).unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn truncated_block_does_not_panic() {
        let data = include_bytes!("../../tests/fixtures/upx_nrv2b_min.bin");
        let mut budget = Budget::new(Limits::default());
        // Chop the compressed data mid-block; must not panic.
        let _ = extract(Format::Upx, &&data[..data.len() - 80], &mut budget);
    }
}
