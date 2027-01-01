//! RAR extractor, RAR4 and RAR5, implemented from the public RAR file-format
//! field layout. Stored members are copied; RAR3 (unpack 29, LZ + PPMd) members
//! go to `rar3_unpack` and RAR5 members to `rar5_unpack`, solid groups
//! included. RAR 1.5/2.x compression and encrypted members no password opens
//! are reported as members we could not extract (the caller still scans the
//! raw archive in place), and so are members split across volumes, unless the
//! volumes are joined first ([`RarSpan`]).
//!
//! Layouts used (magic-byte / header-field level only):
//! - RAR4 marker `52 61 72 21 1A 07 00`; blocks = `HEAD_CRC u16, HEAD_TYPE u8,
//!   HEAD_FLAGS u16, HEAD_SIZE u16, [ADD_SIZE u32 if flags&0x8000]`. File block
//!   (type 0x74): `PACK_SIZE u32, UNP_SIZE u32, HOST_OS u8, FILE_CRC u32,
//!   FTIME u32, UNP_VER u8, METHOD u8, NAME_SIZE u16, ATTR u32,
//!   [HIGH_PACK u32, HIGH_UNP u32 if flags&0x100], NAME[NAME_SIZE], …` then
//!   `PACK_SIZE` data bytes. METHOD 0x30 = stored.
//! - RAR5 signature `52 61 72 21 1A 07 01 00`; blocks = `CRC32 u32,
//!   header_size vint, header_type vint, header_flags vint,
//!   [extra_size vint if flags&1], [data_size vint if flags&2], …`. File block
//!   (type 2): `file_flags vint, unp_size vint, attrs vint, [mtime u32],
//!   [crc u32], comp_info vint, host_os vint, name_len vint, name[…]` then
//!   `data_size` data bytes. comp_info method bits (7..9) == 0 = stored.
#![allow(unused_imports)]
use crate::formats::RAR5_MAX_HEADER;
#[cfg(feature = "decrypt")]
use crate::formats::rar3_crypt;
use crate::formats::rar3_unpack;
#[cfg(feature = "decrypt")]
use crate::formats::rar5_crypt;
use crate::formats::rar5_unpack;
use crate::*;
use std::io::{BufReader, Cursor, Read, Seek, Write};

#[cfg(feature = "decrypt")]
mod crypt;
mod span;
pub use span::RarSpan;

const RAR4_MAGIC: &[u8] = &[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00];
const RAR5_MAGIC: &[u8] = &[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];

/// A member compressed with a method or filter this reader does not decode.
const RAR_UNSUPPORTED: &str = "unsupported RAR compression";

/// A RAR5 member whose compression version is neither 0 nor 1.
const RAR5_VERSION: &str = "RAR5 member of an unknown compression version";

/// An encrypted member whose passwords were not all tried: the scan reached
/// its bound on key derivations.
const RAR_KDF_STOPPED: &str = "encrypted RAR member: the passwords were not all tried, the scan's \
                               bound on key derivations (--max-kdf-rounds) was reached";

/// An archive whose headers are encrypted, and whose passwords were not all
/// tried: the scan reached its bound on key derivations.
const RAR_SEALED_KDF_STOPPED: &str = "RAR archive with encrypted headers: the passwords were not \
                                      all tried, the scan's bound on key derivations \
                                      (--max-kdf-rounds) was reached";

/// What the scan has refused of key derivations so far, to tell by
/// [`locked_why`] whether a member's own were.
#[cfg(feature = "decrypt")]
fn kdf_mark(budget: &Budget) -> u64 {
    budget.kdf.refusals()
}

#[cfg(not(feature = "decrypt"))]
fn kdf_mark(_: &Budget) -> u64 {
    0
}

/// Why a member that no password opened is reported encrypted: `mark` is
/// [`kdf_mark`] from before its passwords were tried.
fn locked_why(budget: &Budget, mark: u64) -> &'static str {
    if kdf_mark(budget) > mark {
        RAR_KDF_STOPPED
    } else {
        "encrypted RAR member"
    }
}

/// The kind of reason `why` is, for the member it is the reason of:
/// [`RAR_UNSUPPORTED`] and [`RAR5_VERSION`] are a method that is not decoded,
/// a dictionary, model or member over the object limit is that limit, and
/// passwords not all tried are the bound on key derivations.
fn kind_of(why: &str) -> Option<crate::tree::ReasonKind> {
    use crate::tree::ReasonKind;
    match why {
        RAR_UNSUPPORTED | RAR5_VERSION => Some(ReasonKind::Unsupported),
        WINDOW_OVER_LIMIT | PPMD_OVER_LIMIT | RAR_OVER_LIMIT => Some(ReasonKind::OVER_SIZE),
        RAR_KDF_STOPPED | RAR_SEALED_KDF_STOPPED => Some(ReasonKind::KDF_BOUND),
        _ => None,
    }
}

/// A solid member decoded on a window missing a member before it, and failing
/// its CRC: its bytes are not its own.
const RAR_STALE: &str =
    "RAR solid member follows one that was not decoded, so it cannot be decoded either";

/// A file header whose fields do not parse: the block is skipped, its data
/// with it.
const RAR_DAMAGED_FILE: &str = "RAR file header does not parse: its data was not scanned";

/// A member the archive ends inside, decoded as far as it goes, when
/// checksums are verified: as [`crate::checksum_cut`] says it.
const RAR_CUT: &str = "RAR CRC-32 not checked: the archive ends inside the member";

/// A member that decoded to its end and did not match its recorded CRC, when
/// checksums are verified.
const RAR_CRC_MISMATCH: &str = "RAR member did not match its recorded CRC after decoding";

/// A compressed member whose stream does not decode.
const RAR_UNDECODED: &str = "RAR member could not be decoded";

/// A compressed member larger, as declared or as decoded, than the object
/// limit.
const RAR_OVER_LIMIT: &str = "RAR member is larger than the object limit (--max-object-bytes)";

/// The end of a walk that reaches a block header that does not parse, at `at`.
fn damaged(at: usize) -> LimitHit {
    LimitHit::corrupt(format!("rar: block header at offset {at} does not parse"))
}

/// The end of a walk that read a block header whose CRC (of `bits` bits) does
/// not match, the first at `at`. The header was read as it stands and the walk
/// went on, but a field it changed may have dropped a member.
fn bad_header_crc(at: usize, bits: u8) -> LimitHit {
    LimitHit::corrupt(format!(
        "rar: block header at offset {at} fails its CRC-{bits}"
    ))
}

#[inline]
fn u16le(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*d.get(o)?, *d.get(o + 1)?]))
}
#[inline]
fn u32le(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *d.get(o)?,
        *d.get(o + 1)?,
        *d.get(o + 2)?,
        *d.get(o + 3)?,
    ]))
}

pub(crate) use crate::bytes::vint;

// ---- RAR4 ------------------------------------------------------------------

/// The keys derived so far in a RAR4 archive, and the password that opened it.
#[cfg(feature = "decrypt")]
#[derive(Default)]
struct Rar4Crypt {
    keys: rar3_crypt::KeyCache,
    password: Option<String>,
}
#[cfg(not(feature = "decrypt"))]
#[derive(Default)]
struct Rar4Crypt {}

/// What decoding a RAR4 member needs from its header.
#[cfg_attr(not(feature = "decrypt"), allow(dead_code))]
struct Rar4Member {
    method: u8,
    unp_ver: u8,
    unp: u64,
    crc: u32,
    solid: bool,
    win_bits: u32,
}

/// RAR4 names are raw bytes (optionally UTF-16-ish when the UNICODE flag is set;
/// we keep the lossy UTF-8 of the leading raw bytes, which is enough for `.cdb`
/// name matching and display).
fn read_name(data: &[u8], off: usize, len: usize) -> String {
    let end = off.saturating_add(len).min(data.len());
    if off >= end {
        return "rar-entry".to_string();
    }
    let raw = &data[off..end];
    let cut = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..cut]).into_owned()
}

// ---- RAR5 ------------------------------------------------------------------

/// What each password derived over each salt, kept for the whole archive.
#[cfg(feature = "decrypt")]
type KeyCache = Vec<([u8; 16], u8, Vec<u8>, rar5_crypt::Keys)>;
#[cfg(not(feature = "decrypt"))]
#[derive(Default)]
struct KeyCache {}

/// A CRC-32 as a member stores it: keyed to the password when `key` is given.
fn tweak_crc(key: Option<[u8; 32]>, crc: u32) -> u32 {
    #[cfg(feature = "decrypt")]
    if let Some(k) = key {
        return rar5_crypt::tweak_crc(&k, crc);
    }
    let _ = key;
    crc
}

/// Parsed RAR5 file-header fields needed for extraction.
struct Rar5File {
    name: String,
    method: u64,
    file_flags: u64,
    unp_size: u64,
    comp_info: u64,
    /// `comp_info` bit 6: the member continues the previous member's compressed
    /// stream and cannot be decoded without its window.
    solid: bool,
    /// Stored unpacked-data CRC-32, only meaningful when `has_crc`.
    crc: u32,
    has_crc: bool,
    encrypted: bool,
    /// Where the file encryption record's body is in the archive.
    #[cfg_attr(not(feature = "decrypt"), allow(dead_code))]
    crypt: Option<std::ops::Range<usize>>,
    /// A hard link or file copy: its type and the member it repeats.
    redirect: Option<(u64, String)>,
}

/// Parse the RAR5 file-header fields starting at `q`, bounded to the header end
/// (`hdr + hsize`). `extra_size` is the size of the trailing extra area, used to
/// detect per-file encryption (an `EX_CRYPT` record).
fn rar5_file_fields(
    data: &[u8],
    mut q: usize,
    hdr: usize,
    hsize: u64,
    extra_size: u64,
) -> Option<Rar5File> {
    let end = hdr.checked_add(crate::bytes::to_usize(hsize))?;
    let (file_flags, n) = vint(data, q)?;
    q += n;
    let (unp_size, n) = vint(data, q)?; // unpacked size
    q += n;
    let (_attr, n) = vint(data, q)?;
    q += n;
    if file_flags & 0x02 != 0 {
        q += 4; // mtime
    }
    let mut crc = 0u32;
    let has_crc = file_flags & 0x04 != 0;
    if has_crc {
        crc = u32le(data, q).unwrap_or(0); // data crc
        q += 4;
    }
    let (comp_info, n) = vint(data, q)?;
    q += n;
    let (_host, n) = vint(data, q)?;
    q += n;
    let (name_len, n) = vint(data, q)?;
    q += n;
    let nend = q
        .saturating_add(crate::bytes::to_usize(name_len))
        .min(end)
        .min(data.len());
    let name = if q < nend {
        String::from_utf8_lossy(&data[q..nend]).into_owned()
    } else {
        "rar-entry".to_string()
    };
    // compression method = bits 7..9 of comp_info; bit 6 marks a solid member.
    let method = (comp_info >> 7) & 0x7;
    let solid = comp_info & (1 << 6) != 0;
    let extra = rar5_extra(data, end, extra_size);
    Some(Rar5File {
        name,
        method,
        file_flags,
        unp_size,
        comp_info,
        solid,
        crc,
        has_crc,
        encrypted: extra.crypt.is_some(),
        crypt: extra.crypt,
        redirect: extra.redirect,
    })
}

/// The records of a file header's extra area that change how its data is read.
#[derive(Default)]
struct Rar5Extra {
    /// The body of the file encryption record (type 0x01), after its type.
    crypt: Option<std::ops::Range<usize>>,
    /// A file system redirection record (type 0x05): its type and target.
    redirect: Option<(u64, String)>,
}

/// Scan the trailing extra area `[end-extra_size, end)`.
fn rar5_extra(data: &[u8], end: usize, extra_size: u64) -> Rar5Extra {
    let mut found = Rar5Extra::default();
    if extra_size == 0 || crate::bytes::to_usize(extra_size) > end {
        return found;
    }
    let mut p = end - crate::bytes::to_usize(extra_size);
    let mut guard = 0;
    while p < end && guard < 64 {
        guard += 1;
        let Some((rec_size, n1)) = vint(data, p) else {
            break;
        };
        let Some(rec_start) = p.checked_add(n1) else {
            break;
        };
        // `rec_size` counts the bytes after its own vint: the type and body.
        let Some(rec_end) = rec_start.checked_add(crate::bytes::to_usize(rec_size)) else {
            break;
        };
        let Some((rec_type, n2)) = vint(data, rec_start) else {
            break;
        };
        let body = rec_start + n2..rec_end.min(end);
        match rec_type {
            0x01 => found.crypt = Some(body),
            0x05 => {
                let b = data.get(body).unwrap_or(&[]);
                let target = (|| {
                    let (kind, a) = vint(b, 0)?;
                    let (_flags, c) = vint(b, a)?;
                    let (len, d) = vint(b, a + c)?;
                    let at = a + c + d;
                    let name = crate::bytes::at(b, at, crate::bytes::to_usize(len))?;
                    Some((kind, String::from_utf8_lossy(name).into_owned()))
                })();
                found.redirect = target;
            }
            _ => {}
        }
        if rec_end <= p {
            break;
        }
        p = rec_end;
    }
    found
}

// ---- Streaming walk -----------------------------------------------------------
//
// The archive is read where it lies: each header through a window of the
// source, each member's packed bytes through a reader over its range, and a
// compressed member decoded as the visitor reads it, so what is held is the
// LZ window and a bounded stretch of input. Encrypted headers and members
// are decrypted as they are read, and a RAR5 link is read again from the
// member it names, so none of them needs the archive held. This is the only
// reader: every RAR scan and extraction goes through [`walk`].

/// CRC-32 (IEEE) computed as the bytes go by.
struct Crc32(u32);

const CRC_TABLE: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

impl Crc32 {
    fn update(&mut self, data: &[u8]) {
        let mut c = !self.0;
        for &b in data {
            c = CRC_TABLE[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8);
        }
        self.0 = !c;
    }
}

/// A decoder that gives a started member's bytes as they are read.
trait LzStream {
    fn read_member(&mut self, buf: &mut [u8], src: &mut dyn Read) -> Result<usize, LimitHit>;
    /// Why a limit stopped it part way: its model or window over the buffer
    /// limit, or else its memory.
    fn limit_reason(&self) -> &'static str;
}

impl LzStream for rar3_unpack::Unpacker29 {
    fn read_member(&mut self, buf: &mut [u8], src: &mut dyn Read) -> Result<usize, LimitHit> {
        rar3_unpack::Unpacker29::read_member(self, buf, src)
    }
    fn limit_reason(&self) -> &'static str {
        if self.over_limit() {
            PPMD_OVER_LIMIT
        } else {
            RAR_OVER_LIMIT
        }
    }
}

impl LzStream for rar5_unpack::Unpacker50 {
    fn read_member(&mut self, buf: &mut [u8], src: &mut dyn Read) -> Result<usize, LimitHit> {
        rar5_unpack::Unpacker50::read_member(self, buf, src)
    }
    fn limit_reason(&self) -> &'static str {
        if self.window_over_limit() {
            WINDOW_OVER_LIMIT
        } else {
            RAR_OVER_LIMIT
        }
    }
}

/// A stored member under a password as the decoder of one: the first `left`
/// bytes its source gives, which is its data without the cipher's padding.
struct Stored {
    left: u64,
}

impl LzStream for Stored {
    fn read_member(&mut self, buf: &mut [u8], src: &mut dyn Read) -> Result<usize, LimitHit> {
        let want = buf.len().min(crate::bytes::to_usize(self.left));
        if want == 0 {
            return Ok(0);
        }
        let n = src
            .read(&mut buf[..want])
            .map_err(|e| LimitHit::corrupt(format!("rar: {e}")))?;
        self.left -= n as u64;
        Ok(n)
    }
    fn limit_reason(&self) -> &'static str {
        RAR_OVER_LIMIT
    }
}

/// A compressed member as the visitor reads it. At its end the CRC the
/// archive records is checked: a mismatch is a checksum error, or, for a
/// solid member decoded without one before it, an error that says its bytes
/// are not its own.
struct LzMember<'d, 's> {
    dec: &'d mut dyn LzStream,
    src: &'s mut dyn Read,
    crc: Crc32,
    want: Option<u32>,
    /// The archive ends inside the member, so its CRC cannot match.
    cut: bool,
    stale: bool,
    ended: bool,
    /// The decode ran to the member's end without an error.
    decoded: bool,
    crc_ok: bool,
    /// Why the member decoded to its end and failed its CRC.
    mismatch: Option<&'static str>,
    /// Bytes given so far.
    given: u64,
    /// A limit stopped the decode part way ([`LzStream::limit_reason`]).
    limited: bool,
    /// The member is under a password, which its checksum is what confirms.
    locked: Option<Locked>,
}

/// A member under a password.
#[derive(Clone, Copy, Default)]
struct Locked {
    /// The key its CRC is keyed to, when it is (RAR5).
    tweak: Option<[u8; 32]>,
}

/// Why a member under a password does not match its CRC: a wrong password
/// decodes to bytes that are not the member's.
const RAR_WRONG_KEY: &str = "RAR member did not match its recorded CRC after decrypting";

impl<'d, 's> LzMember<'d, 's> {
    fn new(
        dec: &'d mut dyn LzStream,
        src: &'s mut dyn Read,
        (want, cut): (Option<u32>, bool),
        stale: bool,
        locked: Option<Locked>,
    ) -> Self {
        LzMember {
            dec,
            src,
            crc: Crc32(0),
            want,
            cut,
            stale,
            ended: false,
            decoded: false,
            crc_ok: false,
            mismatch: None,
            given: 0,
            limited: false,
            locked,
        }
    }

    /// Decode what the visitor left, so a solid group's next member starts
    /// where this one ends; charged to the scan, as decoding it is the work a
    /// scan limit is for.
    fn finish(&mut self, budget: &mut Budget) -> Result<(), LimitHit> {
        let mut scratch = vec![0u8; 64 * 1024];
        while !self.ended {
            match self.read(&mut scratch) {
                Ok(n) => budget.charge_scan(n as u64)?,
                Err(_) => break,
            }
        }
        Ok(())
    }
}

impl Read for LzMember<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.ended || buf.is_empty() {
            return Ok(0);
        }
        match self.dec.read_member(buf, self.src) {
            Ok(0) => {
                self.ended = true;
                self.decoded = true;
                let got = tweak_crc(self.locked.and_then(|l| l.tweak), self.crc.0);
                self.crc_ok = self.want.is_none_or(|c| c == got);
                if self.crc_ok {
                    Ok(0)
                } else if self.stale {
                    self.mismatch = Some(RAR_STALE);
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        RAR_STALE,
                    ))
                } else if self.cut {
                    self.mismatch = Some(RAR_CUT);
                    Err(crate::checksum_cut("RAR CRC-32"))
                } else if self.locked.is_some() {
                    self.mismatch = Some(RAR_WRONG_KEY);
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        RAR_WRONG_KEY,
                    ))
                } else {
                    self.mismatch = Some(RAR_CRC_MISMATCH);
                    Err(crate::checksum_mismatch("RAR CRC-32"))
                }
            }
            Ok(n) => {
                self.crc.update(&buf[..n]);
                self.given += n as u64;
                Ok(n)
            }
            Err(e) if !e.is_corrupt() => {
                self.ended = true;
                self.limited = true;
                Err(crate::stream::limit_stop())
            }
            Err(e) => {
                self.ended = true;
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    e.reason,
                ))
            }
        }
    }
}

/// Walk a RAR archive from its source, its compressed members decoded as
/// they are read (see the section's head).
pub(crate) fn walk(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let head = src.window(0, RAR5_MAGIC.len());
    let rar5 = head.starts_with(RAR5_MAGIC);
    if !rar5 && !head.starts_with(RAR4_MAGIC) {
        return Ok(None);
    }
    if rar5 {
        stream_rar5(src, budget, visit)
    } else {
        stream_rar4(src, budget, visit)
    }
}

/// Where the RAR archive that `src` starts with ends, counted from its start:
/// after its end-of-archive block. `None` when it has none, or its headers are
/// encrypted or do not parse: the end is not known.
pub(crate) fn archive_len(src: &dyn ByteSource) -> Option<u64> {
    let head = src.window(0, RAR5_MAGIC.len());
    let len = src.len();
    if head.starts_with(RAR5_MAGIC) {
        let mut pos = RAR5_MAGIC.len();
        while pos.saturating_add(4) < len {
            let b = rar5_head_in(src, pos, None).ok()?;
            match b.htype {
                5 => return Some(b.next as u64),
                // Encrypted headers: nothing after this one reads.
                4 => return None,
                _ => pos = b.next,
            }
        }
    } else if head.starts_with(RAR4_MAGIC) {
        let mut pos = RAR4_MAGIC.len();
        while pos.saturating_add(7) <= len {
            let b = rar4_head(src, pos).ok()?;
            let next = b.data_at.saturating_add(crate::bytes::to_usize(b.add_size));
            match b.htype {
                0x7B => return Some(next as u64),
                // The main header: the blocks after it are encrypted.
                0x73 if b.flags & 0x0080 != 0 => return None,
                _ => pos = next,
            }
        }
    }
    None
}

/// A member reported with no content.
fn report(
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
    name: String,
    comp_size: u64,
    encrypted: bool,
    reason: &'static str,
) -> Result<Option<()>, LimitHit> {
    budget.count_entry()?;
    let meta = crate::stream::MemberMeta {
        name,
        comp_size,
        encrypted,
        unsupported: Some(reason),
        reason_kind: kind_of(reason),
        ..Default::default()
    };
    Ok(visit(&meta, None, budget))
}

/// A stored member streamed from `[off, off + pack)`. The archive can end
/// inside it: the bytes present are the member and the rest is absent.
fn stream_stored_member(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
    name: String,
    off: usize,
    pack: u64,
) -> Result<Option<()>, LimitHit> {
    budget.count_entry()?;
    let end = off
        .saturating_add(crate::bytes::to_usize(pack))
        .min(src.len());
    let off = off.min(end);
    let mut r = crate::source::Reader::range(src, off, end);
    let meta = crate::stream::MemberMeta {
        name,
        comp_size: pack,
        size: Some((end - off) as u64),
        ..Default::default()
    };
    crate::stream::emit_stream(&meta, &mut r, budget, visit)
}

/// Why a member whose dictionary is over the buffer limit is not decoded.
const WINDOW_OVER_LIMIT: &str =
    "RAR member's dictionary is over the buffer limit (--max-object-bytes)";

/// Why a member whose PPMd model is over the buffer limit is not decoded.
const PPMD_OVER_LIMIT: &str =
    "RAR member's PPMd model is over the buffer limit (--max-object-bytes)";

/// Decode one compressed member as the visitor reads it, then the rest of it.
/// `(decoded, crc_ok)`: whether it decoded to its end, and matched its CRC.
///
/// A stale member (solid, after one that was not decoded) is decoded first
/// and handed over only if its CRC says the bytes are its own; it is held
/// for that under the buffer limit, and reported when larger. So is every
/// member when checksums are verified. `undecoded` is the reason for one
/// that fails. `want` is the CRC, and whether the archive ends inside the
/// member; `locked` says it is read under a password.
#[allow(clippy::too_many_arguments)]
fn stream_lz_member(
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
    dec: &mut dyn LzStream,
    name: String,
    pack: u64,
    unp: u64,
    want: (Option<u32>, bool),
    (stale, locked): (bool, Option<Locked>),
    packed: &mut dyn Read,
    undecoded: &'static str,
) -> Result<(Option<()>, bool, bool), LimitHit> {
    let mut meta = crate::stream::MemberMeta {
        name,
        comp_size: pack,
        size: Some(unp),
        encrypted: locked.is_some(),
        ..Default::default()
    };
    let mut m = LzMember::new(dec, packed, want, stale, locked);
    if stale || budget.should_verify_checksums() {
        // What is decoded and not handed over is charged to the scan, as the
        // rest of a member the visitor left is.
        let cap = budget.reserve()?.min(budget.remaining_scan());
        let mut data = Vec::new();
        let held = crate::source::read_capped(&mut m, &mut data, cap.saturating_add(1));
        let fits = data.len() as u64 <= cap;
        if !fits {
            budget.charge_scan(data.len() as u64)?;
            m.finish(budget)?;
        }
        let (decoded, crc_ok) = (m.decoded, m.crc_ok);
        let out = if held.is_ok() && fits && decoded {
            budget.commit(data.len() as u64);
            crate::stream::emit_bytes(&meta, Some(data), budget, visit)?
        } else {
            if fits {
                budget.charge_scan(data.len() as u64)?;
            }
            meta.size = None;
            let why = if m.limited {
                m.dec.limit_reason()
            } else if !fits {
                if stale { RAR_STALE } else { RAR_OVER_LIMIT }
            } else {
                m.mismatch.unwrap_or(undecoded)
            };
            meta.unsupported = Some(why);
            meta.reason_kind = kind_of(why);
            visit(&meta, None, budget)
        };
        return Ok((out, decoded, crc_ok));
    }
    let out = crate::stream::emit_stream(&meta, &mut m, budget, visit)?;
    if out.is_some() {
        return Ok((out, false, false));
    }
    // Left out at its compression ratio: its rest is not decoded, and a solid
    // group ends with it.
    if !m.ended && crate::stream::ratio_cap(pack, budget).is_some_and(|r| m.given > r) {
        return Ok((None, false, false));
    }
    m.finish(budget)?;
    // Left out at a limit its decoder met part way, which the walk reports
    // once its members are visited, as one over its ratio.
    if m.limited {
        let shown = crate::tree::quoted(&meta.name);
        budget.skip(format_args!("member '{shown}': {}", m.dec.limit_reason()));
    }
    Ok((None, m.decoded, m.crc_ok))
}

fn stream_rar4(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let len = src.len();
    let mark = kdf_mark(budget);
    let mut pos = RAR4_MAGIC.len();
    let mut dec: Option<rar3_unpack::Unpacker29> = None;
    let mut in_step = true;
    let mut crypt = Rar4Crypt::default();
    // The blocks after the main header are encrypted, and whether one has
    // been read.
    let (mut sealed, mut sealed_read) = (false, false);
    // Where the first header that fails its CRC-16 is.
    let mut crc_failed: Option<usize> = None;
    while pos.saturating_add(7) <= len {
        let head = if sealed {
            rar4_head_crypt(src, pos, budget, &mut crypt)
        } else {
            rar4_head(src, pos)
        };
        let head = match head {
            Ok(h) => h,
            // Where the next block starts is not known: the rest of the
            // archive is reported, not left as an archive of fewer members.
            Err(Head4Err::Damaged) => return Err(damaged(pos)),
            // Headers no password opens: one encrypted member, never an empty
            // archive.
            Err(Head4Err::Locked) => return report_sealed(src, budget, visit, mark),
            Err(Head4Err::Cut) => break,
        };
        if crc_failed.is_none() && !head.crc_ok() {
            crc_failed = Some(pos);
        }
        let Rar4Head {
            h,
            flags,
            htype,
            add_size,
            data_at: data_off,
            ..
        } = head;
        sealed_read |= sealed;
        if htype == 0x73 && flags & 0x0080 != 0 && !sealed {
            // Every block after this one is encrypted: read as they come
            // under a password that opens them.
            if cfg!(feature = "decrypt") {
                sealed = true;
                pos = data_off;
                continue;
            }
            return report_sealed(src, budget, visit, mark);
        }
        if htype == 0x7B {
            break;
        }
        if htype != 0x74 {
            pos = data_off.saturating_add(crate::bytes::to_usize(add_size));
            continue;
        }
        let name_size = usize::from(u16le(&h, 26).unwrap_or(0));
        let b = 7;
        let pack = u32le(&h, b).unwrap_or(0) as u64;
        let unp = u32le(&h, b + 4).unwrap_or(0) as u64;
        let crc = u32le(&h, b + 9).unwrap_or(0);
        let unp_ver = *h.get(b + 17).unwrap_or(&0);
        let method = *h.get(b + 18).unwrap_or(&0xff);
        let mut p = b + 25;
        let (pack, unp) = if flags & 0x100 != 0 {
            let hp = u32le(&h, p).unwrap_or(0) as u64;
            let hu = u32le(&h, p + 4).unwrap_or(0) as u64;
            p += 8;
            ((hp << 32) | pack, (hu << 32) | unp)
        } else {
            (pack, unp)
        };
        let name = read_name(&h, p, name_size);
        let encrypted = flags & 0x04 != 0;
        // LHD_SALT: the salt of an encrypted member, after its name.
        let salt: Option<[u8; 8]> = (flags & 0x400 != 0)
            .then(|| h.get(p + name_size..)?.get(..8)?.try_into().ok())
            .flatten();
        let is_dir = (flags & 0xE0) == 0xE0;
        let win_bits = (((flags & 0xE0) >> 5) as u32) + 16;
        let split = flags & 0x03 != 0;
        // It starts here: what this volume holds of it can be decoded.
        let goes_on = flags & 0x03 == 0x02;
        let solid = flags & 0x10 != 0;
        let end = data_off.saturating_add(crate::bytes::to_usize(pack));
        // The keys of an encrypted member, when a password opens it: the
        // format has no password check, so one is right when the member
        // decodes to its checksum.
        let tried = kdf_mark(budget);
        let keys = if encrypted && !split && !is_dir {
            let member = Rar4Member {
                method,
                unp_ver,
                unp,
                crc,
                solid,
                win_bits,
            };
            rar4_unlock(
                src,
                budget,
                &mut crypt,
                (&member, salt),
                (data_off, end),
                dec.is_some(),
            )?
        } else {
            None
        };
        let locked = keys.is_some().then(Locked::default);
        let lz =
            unp_ver == 29 && (0x31..=0x35).contains(&method) && (!encrypted || locked.is_some());
        if !is_dir && ((split && !goes_on) || !lz) {
            in_step = false;
        }
        let r = if is_dir {
            None
        } else if encrypted && !split && keys.is_none() {
            // No password opens it.
            dec = None;
            let why = locked_why(budget, tried);
            report(budget, visit, name, pack, true, why)?
        } else if method == 0x30 && locked.is_some() {
            // Stored under a password: the data is padded to the cipher's
            // block, and the file is its first `unp` bytes.
            budget.count_entry()?;
            let mut raw = crate::source::Reader::range(src, data_off, end);
            let mut packed = rar4_packed(&mut raw, keys.as_ref());
            let mut stored = Stored { left: unp };
            let (out, ..) = stream_lz_member(
                budget,
                visit,
                &mut stored,
                name,
                pack,
                unp,
                (Some(crc), end > len),
                (false, locked),
                &mut *packed,
                RAR_UNDECODED,
            )?;
            out
        } else if method == 0x30 && (pack == unp || split) {
            if split
                && let Some(t) = report(
                    budget,
                    visit,
                    name.clone(),
                    pack,
                    encrypted,
                    "RAR member continues in another volume; only the part in this volume \
                     was scanned",
                )?
            {
                return Ok(Some(t));
            }
            if encrypted {
                let why = locked_why(budget, tried);
                report(budget, visit, name, pack, true, why)?
            } else {
                stream_stored_member(src, budget, visit, name, data_off, pack)?
            }
        } else if split && !(lz && goes_on) {
            report(
                budget,
                visit,
                name,
                pack,
                encrypted,
                "RAR member continues in another volume",
            )?
        } else if lz {
            if split
                && let Some(t) = report(
                    budget,
                    visit,
                    name.clone(),
                    pack,
                    encrypted,
                    "RAR member continues in another volume; only the part in this volume \
                     was scanned",
                )?
            {
                return Ok(Some(t));
            }
            // Its header's CRC is then that of the packed bytes held here.
            let (want, cut) = ((!split).then_some(crc), split || end > len);
            budget.count_entry()?;
            let mut why = RAR_UNDECODED;
            if !solid || dec.is_none() {
                let window = (1u64 << win_bits.min(30)).max(0x40000);
                dec = if window > budget.limits.max_buffer_bytes {
                    why = WINDOW_OVER_LIMIT;
                    None
                } else {
                    rar3_unpack::Unpacker29::new(win_bits, budget).ok()
                };
            }
            let stale = solid && !in_step;
            let mut raw = crate::source::Reader::range(src, data_off, end);
            let mut packed = rar4_packed(&mut raw, keys.as_ref());
            let started = dec.as_mut().is_some_and(|d| {
                d.cut_by_archive_end(cut);
                d.start_member(unp, solid, &mut *packed).is_ok()
            });
            if !started && dec.as_ref().is_some_and(|d| d.over_limit()) {
                why = PPMD_OVER_LIMIT;
            }
            match dec.as_mut() {
                Some(d) if started => {
                    let (out, decoded, crc_ok) = stream_lz_member(
                        budget,
                        visit,
                        d,
                        name,
                        pack,
                        unp,
                        (want, cut),
                        (stale, locked),
                        &mut *packed,
                        RAR_UNDECODED,
                    )?;
                    if !decoded {
                        dec = None;
                    }
                    in_step = decoded && (!stale || crc_ok);
                    out
                }
                _ => {
                    dec = None;
                    in_step = false;
                    let meta = crate::stream::MemberMeta {
                        name,
                        comp_size: pack,
                        encrypted,
                        unsupported: Some(why),
                        reason_kind: kind_of(why),
                        ..Default::default()
                    };
                    visit(&meta, None, budget)
                }
            }
        } else {
            report(budget, visit, name, pack, encrypted, RAR_UNSUPPORTED)?
        };
        if let Some(t) = r {
            return Ok(Some(t));
        }
        // The next block follows the member's data. With a 64-bit size
        // (LHD_LARGE) that is more than ADD_SIZE, its low half.
        let data_len = if flags & 0x100 != 0 { pack } else { add_size };
        pos = data_off.saturating_add(crate::bytes::to_usize(data_len));
    }
    // Nothing after the main header that a password opened.
    if sealed && !sealed_read {
        return report_sealed(src, budget, visit, mark);
    }
    crc_failed.map_or(Ok(None), |at| Err(bad_header_crc(at, 16)))
}

/// A RAR4 block header as the walk reads it.
struct Rar4Head<'a> {
    /// The block's bytes from its start: the header, and for a file header
    /// what its field offsets reach past it.
    h: std::borrow::Cow<'a, [u8]>,
    flags: u16,
    htype: u8,
    /// The header's size, `HEAD_SIZE`.
    size: usize,
    /// The data that follows the header, `ADD_SIZE`.
    add_size: u64,
    /// Where it starts, in the archive.
    data_at: usize,
}

impl Rar4Head<'_> {
    /// Whether the header matches the CRC-16 that opens it, the low half of
    /// the CRC-32 of the rest of it. A header the archive ends inside has
    /// nothing to check.
    fn crc_ok(&self) -> bool {
        let Some(head) = self.h.get(..self.size) else {
            return true;
        };
        (crc32_ieee(&head[2..]) & 0xffff) as u16 == u16::from_le_bytes([head[0], head[1]])
    }
}

/// Why a RAR4 block header could not be read.
enum Head4Err {
    /// The archive ends inside it.
    Cut,
    /// It does not parse, with bytes after it.
    Damaged,
    /// Encrypted, and no password opens it.
    Locked,
}

fn rar4_head(src: &dyn ByteSource, pos: usize) -> Result<Rar4Head<'_>, Head4Err> {
    let w = src.window(pos, 7);
    let (Some(flags), Some(head_size)) = (u16le(&w, 3), u16le(&w, 5)) else {
        return Err(Head4Err::Cut);
    };
    let (htype, head_size) = (w[2], usize::from(head_size));
    if head_size < 7 {
        return Err(Head4Err::Damaged);
    }
    let data_at = pos.checked_add(head_size).ok_or(Head4Err::Damaged)?;
    let want = if htype == 0x74 {
        let name_size = usize::from(u16le(&src.window(pos + 26, 2), 0).unwrap_or(0));
        head_size.max(41 + name_size + 8)
    } else {
        head_size.max(11)
    };
    let h = src.window(pos, want);
    let add_size = if flags & 0x8000 != 0 {
        u64::from(u32le(&h, 7).unwrap_or(0))
    } else {
        0
    };
    Ok(Rar4Head {
        h,
        flags,
        htype,
        size: head_size,
        add_size,
        data_at,
    })
}

/// [`rar4_head`] for the blocks after the main header of an archive that
/// encrypts them (`rar -hp`): each is an 8-byte salt, then the block's header
/// encrypted to a multiple of 16 bytes, then its data as is. A header's own
/// CRC tells a right password from a wrong one.
#[cfg(feature = "decrypt")]
fn rar4_head_crypt<'a>(
    src: &'a dyn ByteSource,
    pos: usize,
    budget: &Budget,
    crypt: &mut Rar4Crypt,
) -> Result<Rar4Head<'a>, Head4Err> {
    let w = src.window(pos, 24);
    let Some(salt) = w.get(..8).and_then(|s| <[u8; 8]>::try_from(s).ok()) else {
        return Err(Head4Err::Cut);
    };
    let Some(first) = w.get(8..24) else {
        return Err(Head4Err::Cut);
    };
    // After the first block a password is known, and it alone is tried.
    let known = crypt.password.is_some();
    let tries = match &crypt.password {
        Some(p) => vec![p.clone()],
        None => rar3_crypt::candidates(&budget.passwords),
    };
    for pw in tries {
        let Some(keys) = crypt.keys.get(&pw, &salt, &budget.kdf) else {
            break;
        };
        let mut head = [0u8; 16];
        head.copy_from_slice(first);
        crypt::Cipher::rar3(&keys.key, &keys.iv).decrypt(&mut head);
        let head_size = usize::from(u16::from_le_bytes([head[5], head[6]]));
        if head_size < 7 {
            continue;
        }
        // A size that runs past the archive does not say it is cut: with no
        // checksum to read yet, it is as likely the garbage of a key that
        // does not fit, so it is not a header.
        let padded = head_size.div_ceil(16) * 16;
        let enc = src.window(pos + 8, padded);
        if enc.len() < padded {
            continue;
        }
        let mut h = enc.into_owned();
        crypt::Cipher::rar3(&keys.key, &keys.iv).decrypt(&mut h);
        h.truncate(head_size);
        if (crc32_ieee(&h[2..]) & 0xffff) as u16 != u16::from_le_bytes([h[0], h[1]]) {
            continue;
        }
        crypt.password = Some(pw);
        let flags = u16::from_le_bytes([h[3], h[4]]);
        let add_size = if flags & 0x8000 != 0 {
            u64::from(u32le(&h, 7).unwrap_or(0))
        } else {
            0
        };
        return Ok(Rar4Head {
            htype: h[2],
            h: std::borrow::Cow::Owned(h),
            flags,
            size: head_size,
            add_size,
            data_at: pos.checked_add(8 + padded).ok_or(Head4Err::Damaged)?,
        });
    }
    Err(if known {
        Head4Err::Damaged
    } else {
        Head4Err::Locked
    })
}

#[cfg(not(feature = "decrypt"))]
fn rar4_head_crypt<'a>(
    _: &'a dyn ByteSource,
    _: usize,
    _: &Budget,
    _: &mut Rar4Crypt,
) -> Result<Rar4Head<'a>, Head4Err> {
    Err(Head4Err::Locked)
}

/// The keys of an encrypted RAR4 member, when a candidate password opens it:
/// the one that opened the archive's headers or an earlier member, or else
/// the first of the candidates under which the member, decoded and dropped,
/// matches its checksum. The member, `(method, solid..)`, is the one whose
/// packed data is `[data_off, end)`. A solid member that continues a decoder
/// in step is not tried: decoding it to see would break the group.
#[cfg(feature = "decrypt")]
fn rar4_unlock(
    src: &dyn ByteSource,
    budget: &mut Budget,
    crypt: &mut Rar4Crypt,
    (m, salt): (&Rar4Member, Option<[u8; 8]>),
    (data_off, end): (usize, usize),
    in_group: bool,
) -> Result<Option<rar3_crypt::Keys>, LimitHit> {
    let lz = m.unp_ver == 29 && (0x31..=0x35).contains(&m.method);
    let Some(salt) = salt.filter(|_| lz || m.method == 0x30) else {
        return Ok(None);
    };
    if let Some(pw) = crypt.password.clone() {
        return Ok(crypt.keys.get(&pw, &salt, &budget.kdf));
    }
    if m.solid && in_group {
        return Ok(None);
    }
    for pw in rar3_crypt::candidates(&budget.passwords) {
        let Some(keys) = crypt.keys.get(&pw, &salt, &budget.kdf) else {
            break;
        };
        if rar4_trial(src, budget, &keys, m, (data_off, end), lz)? {
            crypt.password = Some(pw);
            return Ok(Some(keys));
        }
    }
    Ok(None)
}

#[cfg(not(feature = "decrypt"))]
fn rar4_unlock(
    _: &dyn ByteSource,
    _: &mut Budget,
    _: &mut Rar4Crypt,
    _: (&Rar4Member, Option<[u8; 8]>),
    _: (usize, usize),
    _: bool,
) -> Result<Option<Keys4>, LimitHit> {
    Ok(None)
}

/// Whether a member decrypted under `keys` decodes to its checksum, its bytes
/// dropped. What it decodes is charged to the scan, as decoding it is.
#[cfg(feature = "decrypt")]
fn rar4_trial(
    src: &dyn ByteSource,
    budget: &mut Budget,
    keys: &rar3_crypt::Keys,
    m: &Rar4Member,
    (data_off, end): (usize, usize),
    lz: bool,
) -> Result<bool, LimitHit> {
    let len = src.len();
    let mut raw = crate::source::Reader::range(src, data_off, end);
    let mut packed = crypt::Decrypting::new(&mut raw, crypt::Cipher::rar3(&keys.key, &keys.iv));
    let mut lz_dec;
    let mut stored;
    let dec: &mut dyn LzStream = if lz {
        let Ok(mut d) = rar3_unpack::Unpacker29::new(m.win_bits, budget) else {
            return Ok(false);
        };
        d.cut_by_archive_end(end > len);
        if d.start_member(m.unp, m.solid, &mut packed).is_err() {
            return Ok(false);
        }
        lz_dec = d;
        &mut lz_dec
    } else {
        stored = Stored { left: m.unp };
        &mut stored
    };
    let mut member = LzMember::new(
        dec,
        &mut packed,
        (Some(m.crc), end > len),
        false,
        Some(Locked::default()),
    );
    member.finish(budget)?;
    Ok(member.decoded && member.crc_ok)
}

/// What opens an encrypted RAR4 member.
#[cfg(feature = "decrypt")]
type Keys4 = rar3_crypt::Keys;
#[cfg(not(feature = "decrypt"))]
type Keys4 = std::convert::Infallible;

/// A member's packed bytes from `raw`, decrypted when it has keys.
fn rar4_packed<'a>(raw: &'a mut dyn Read, keys: Option<&Keys4>) -> Box<dyn Read + 'a> {
    #[cfg(feature = "decrypt")]
    if let Some(k) = keys {
        return Box::new(crypt::Decrypting::new(
            raw,
            crypt::Cipher::rar3(&k.key, &k.iv),
        ));
    }
    let _ = keys;
    Box::new(raw)
}

/// A RAR5 block's header read from the source: its bytes from the block's
/// start, and its fields at offsets in them.
struct Rar5Head<'a> {
    bytes: std::borrow::Cow<'a, [u8]>,
    /// The block's offset in the archive.
    at: usize,
    hdr: usize,
    hsize: u64,
    htype: u64,
    hflags: u64,
    q: usize,
    extra_size: u64,
    data_size: u64,
    /// Where the block's data starts, in the archive.
    data_at: usize,
    /// Where the next block starts, in the archive.
    next: usize,
}

impl Rar5Head<'_> {
    /// Whether the header matches the CRC-32 that opens its block, which
    /// covers it from its size field to its end.
    fn crc_ok(&self) -> bool {
        let end = self.hdr.saturating_add(crate::bytes::to_usize(self.hsize));
        let (Some(want), Some(body)) = (u32le(&self.bytes, 0), self.bytes.get(4..end)) else {
            return false;
        };
        let mut crc = Crc32(0);
        crc.update(body);
        crc.0 == want
    }

    /// Whether the block's data runs past an archive `len` bytes long.
    fn ends_past(&self, len: usize) -> bool {
        self.data_at
            .saturating_add(crate::bytes::to_usize(self.data_size))
            > len
    }
}

/// Why a RAR5 block header could not be read.
enum HeadErr {
    /// The archive ends inside it: what is missing is absent, not hidden.
    Cut,
    /// It does not parse, with bytes after it: it is over [`RAR5_MAX_HEADER`],
    /// or one of its fields is not an integer.
    Bad,
}

/// The sizes and flags of a block header, from the header's bytes, whose
/// content starts at `hdr`: its type, flags, where its fields go on, the size
/// of its extra area and of its data.
fn rar5_head_fields(bytes: &[u8], hdr: usize) -> Option<(u64, u64, usize, u64, u64)> {
    let (htype, t1) = vint(bytes, hdr)?;
    let (hflags, t2) = vint(bytes, hdr + t1)?;
    let mut q = hdr + t1 + t2;
    let mut extra_size = 0;
    if hflags & 0x01 != 0 {
        let (v, n) = vint(bytes, q)?;
        extra_size = v;
        q += n;
    }
    let mut data_size = 0;
    if hflags & 0x02 != 0 {
        let (v, n) = vint(bytes, q)?;
        data_size = v;
        q += n;
    }
    Some((htype, hflags, q, extra_size, data_size))
}

/// The header at `pos`, read as it lies, or, with the key of an archive
/// encryption header, decrypted: each is a 16-byte IV, then the header
/// encrypted to a multiple of 16 bytes, then its data as is.
fn rar5_head_in<'a>(
    src: &'a dyn ByteSource,
    pos: usize,
    key: Option<&[u8; 32]>,
) -> Result<Rar5Head<'a>, HeadErr> {
    #[cfg(feature = "decrypt")]
    if let Some(key) = key {
        return rar5_head_crypt(src, pos, key);
    }
    let _ = key;
    let w = src.window(pos, 14);
    // A size the end of the archive cuts is cut; ten bytes that all go on
    // are no integer.
    let Some((hsize, hs_len)) = vint(&w, 4) else {
        return Err(if w.len() < 14 {
            HeadErr::Cut
        } else {
            HeadErr::Bad
        });
    };
    let hdr = 4 + hs_len;
    let data_off = pos
        .checked_add(hdr)
        .and_then(|d| d.checked_add(crate::bytes::to_usize(hsize)))
        .ok_or(HeadErr::Bad)?;
    if hsize == 0 || hsize > RAR5_MAX_HEADER {
        return Err(HeadErr::Bad);
    }
    if data_off > src.len() {
        return Err(HeadErr::Cut);
    }
    // The fields of a file header are read past a header too short for them.
    let bytes = src.window(pos, hdr + crate::bytes::to_usize(hsize) + 80);
    let fields = rar5_head_fields(&bytes, hdr).and_then(|f| {
        let next = data_off.checked_add(crate::bytes::to_usize(f.4))?;
        Some((f, next))
    });
    let Some(((htype, hflags, q, extra_size, data_size), next)) = fields else {
        return Err(HeadErr::Bad);
    };
    Ok(Rar5Head {
        bytes,
        at: pos,
        hdr,
        hsize,
        htype,
        hflags,
        q,
        extra_size,
        data_size,
        data_at: data_off,
        next,
    })
}

/// [`rar5_head_in`] under the key of an archive encryption header. A key that
/// is not the right one reads as a header of no known type.
#[cfg(feature = "decrypt")]
fn rar5_head_crypt<'a>(
    src: &'a dyn ByteSource,
    pos: usize,
    key: &[u8; 32],
) -> Result<Rar5Head<'a>, HeadErr> {
    let w = src.window(pos, 32);
    if w.len() < 32 {
        return Err(HeadErr::Cut);
    }
    let iv: [u8; 16] = w[..16].try_into().map_err(|_| HeadErr::Bad)?;
    let mut first = [0u8; 16];
    first.copy_from_slice(&w[16..]);
    crypt::Cipher::rar5(key, &iv).decrypt(&mut first);
    let (hsize, n) = vint(&first, 4).ok_or(HeadErr::Bad)?;
    if hsize == 0 || hsize > RAR5_MAX_HEADER {
        return Err(HeadErr::Bad);
    }
    let hdr = 4 + n;
    let total = hdr + crate::bytes::to_usize(hsize);
    let padded = total.div_ceil(16) * 16;
    let data_at = pos.checked_add(16 + padded).ok_or(HeadErr::Bad)?;
    // A size that runs past the archive does not say it is cut: it is as
    // likely the garbage of a key that does not fit.
    let enc = src.window(pos + 16, padded);
    if enc.len() < padded {
        return Err(HeadErr::Bad);
    }
    let mut bytes = enc.into_owned();
    crypt::Cipher::rar5(key, &iv).decrypt(&mut bytes);
    bytes.truncate(total);
    let Some(((htype, hflags, q, extra_size, data_size), next)) = rar5_head_fields(&bytes, hdr)
        .filter(|f| (1..=5).contains(&f.0))
        .and_then(|f| Some((f, data_at.checked_add(crate::bytes::to_usize(f.4))?)))
    else {
        return Err(HeadErr::Bad);
    };
    Ok(Rar5Head {
        bytes: std::borrow::Cow::Owned(bytes),
        at: pos,
        hdr,
        hsize,
        htype,
        hflags,
        q,
        extra_size,
        data_size,
        data_at,
        next,
    })
}

/// The solid run of RAR5 members a decoder started at one of them serves: up
/// to the next member that is compressed and not solid, which starts a
/// decoder of its own. Read from the headers once per run, so a decoder made
/// again inside it reads nothing.
#[derive(Default)]
struct Rar5Run {
    /// The header offsets it covers, `from..to`.
    from: usize,
    to: usize,
    /// The unpacked sizes of its members, from `from` on: what a decoder
    /// started there produces. `None` when one of them is not known.
    output: Option<u64>,
}

impl Rar5Run {
    /// [`Self::output`] for a decoder started at the member whose header is at
    /// `pos`. Inside the run last read, the whole run's, an upper bound.
    fn output_at(
        &mut self,
        src: &dyn ByteSource,
        pos: usize,
        key: Option<&[u8; 32]>,
    ) -> Option<u64> {
        if !(self.from..self.to).contains(&pos) {
            *self = Self::read(src, pos, key);
        }
        self.output
    }

    fn read(src: &dyn ByteSource, from: usize, key: Option<&[u8; 32]>) -> Self {
        let mut output = Some(0u64);
        let mut at = from;
        while at.saturating_add(4) < src.len() {
            let Ok(b) = rar5_head_in(src, at, key) else {
                break;
            };
            if matches!(b.htype, 4 | 5) {
                break;
            }
            if b.htype == 2
                && let Some(f) = rar5_file_fields(&b.bytes, b.q, b.hdr, b.hsize, b.extra_size)
            {
                if at != from && f.method != 0 && !f.solid {
                    break;
                }
                // File flag 0x08: the unpacked size is not known.
                let size = (f.file_flags & 0x08 == 0).then_some(f.unp_size);
                output = output.zip(size).and_then(|(a, s)| a.checked_add(s));
            }
            if b.next <= at {
                break;
            }
            at = b.next;
        }
        Rar5Run {
            from,
            to: at.max(from + 1),
            output,
        }
    }
}

/// Where a member can be read again from: its header, and the header of the
/// first member of the solid group it was decoded in.
#[derive(Clone, Copy)]
struct Rar5At {
    header: usize,
    group: usize,
}

/// The members of an archive seen so far, by the hash of their names, which
/// the links that repeat them are read through. The header read at the offset
/// says whether it is the one named.
type Rar5Names = std::collections::HashMap<u64, Rar5At>;

/// The hash of a member's path, whichever separator it uses.
fn member_key(name: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for part in name.split(['/', '\\']) {
        part.hash(&mut h);
    }
    h.finish()
}

/// What reads a RAR5 member's packed bytes decrypted: its key and IV, and the
/// key its CRC is keyed to when it is.
#[cfg_attr(not(feature = "decrypt"), allow(dead_code))]
struct Rar5Unlock {
    key: [u8; 32],
    iv: [u8; 16],
    tweak: Option<[u8; 32]>,
}

/// The keys of an encrypted member, when a candidate password opens it. `head`
/// is the member's header. A member the archive ends inside (`cut`) has no CRC
/// to say a password is right, so one with no password check of its own is not
/// opened.
#[cfg(feature = "decrypt")]
fn rar5_unlock(
    head: &[u8],
    f: &Rar5File,
    budget: &Budget,
    keys: &mut KeyCache,
    cut: bool,
) -> Option<Rar5Unlock> {
    let rec = rar5_crypt::CryptRecord::parse(head.get(f.crypt.clone()?)?, true)?;
    if cut && rec.check.is_none() {
        return None;
    }
    let k = rar5_crypt::find_keys(&rec, &budget.passwords, keys, &budget.kdf)?;
    Some(Rar5Unlock {
        key: k.key,
        iv: rec.iv,
        tweak: rec.tweaked.then_some(k.hash_key),
    })
}

#[cfg(not(feature = "decrypt"))]
fn rar5_unlock(
    _: &[u8],
    _: &Rar5File,
    _: &Budget,
    _: &mut KeyCache,
    _: bool,
) -> Option<Rar5Unlock> {
    None
}

/// A member's packed bytes from `raw`, decrypted when it is under a password.
fn rar5_packed<'a>(raw: &'a mut dyn Read, unlock: Option<&Rar5Unlock>) -> Box<dyn Read + 'a> {
    #[cfg(feature = "decrypt")]
    if let Some(u) = unlock {
        return Box::new(crypt::Decrypting::new(
            raw,
            crypt::Cipher::rar5(&u.key, &u.iv),
        ));
    }
    let _ = unlock;
    Box::new(raw)
}

/// How many packed bytes a decoder started at the data `[from, to)` of an
/// archive `len` long is given: those the archive holds, to a whole cipher
/// block when they are decrypted.
fn rar5_packed_len(from: usize, to: usize, len: usize, locked: bool) -> u64 {
    let n = to.min(len).saturating_sub(from.min(len)) as u64;
    if locked { n - n % 16 } else { n }
}

/// The end of an archive whose headers no password opens; `mark` is
/// [`kdf_mark`] from before the archive was read.
fn report_sealed(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
    mark: u64,
) -> Result<Option<()>, LimitHit> {
    let why = if kdf_mark(budget) > mark {
        RAR_SEALED_KDF_STOPPED
    } else {
        "RAR archive with encrypted headers"
    };
    report(
        budget,
        visit,
        "rar-encrypted-headers".to_string(),
        src.len() as u64,
        true,
        why,
    )
}

/// A stored member, `name` from the file header `h` with the fields `f`: read
/// where it lies, or decrypted and cut to its size when it is under a password.
fn stream_rar5_stored(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
    name: String,
    (h, f): (&Rar5Head<'_>, &Rar5File),
    unlock: Option<&Rar5Unlock>,
) -> Result<Option<()>, LimitHit> {
    let Some(u) = unlock else {
        return stream_stored_member(src, budget, visit, name, h.data_at, h.data_size);
    };
    let split = h.hflags & 0x18 != 0;
    let end = h
        .data_at
        .saturating_add(crate::bytes::to_usize(h.data_size));
    let mut raw = crate::source::Reader::range(src, h.data_at, end);
    let mut packed = rar5_packed(&mut raw, Some(u));
    let mut stored = Stored { left: f.unp_size };
    budget.count_entry()?;
    // A part of a split member has no CRC of its own to match.
    let crc = f.has_crc.then_some(f.crc).filter(|_| !split);
    let (out, ..) = stream_lz_member(
        budget,
        visit,
        &mut stored,
        name,
        h.data_size,
        f.unp_size,
        (crc, end > src.len()),
        (false, Some(Locked { tweak: u.tweak })),
        &mut *packed,
        RAR_UNDECODED,
    )?;
    Ok(out)
}

/// A link, a hard link or a file copy: it has no data, it is the member it
/// names, which is read again from where it lies. A member of a solid group is
/// decoded again from the start of its group, and what comes before it there
/// is decoded and dropped, charged to the scan as decoding it is.
fn stream_rar5_link(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
    f: &Rar5File,
    at: Option<Rar5At>,
    (hk, keys): (Option<&[u8; 32]>, &mut KeyCache),
) -> Result<Option<()>, LimitHit> {
    let Some(at) = at else {
        // No such member in the archive: nothing to repeat.
        budget.count_entry()?;
        let meta = crate::stream::MemberMeta {
            name: f.name.clone(),
            size: Some(0),
            encrypted: f.encrypted,
            ..Default::default()
        };
        return crate::stream::emit_bytes(&meta, Some(Vec::new()), budget, visit);
    };
    match rar5_repeat(src, budget, visit, f, at, (hk, keys))? {
        Ok(out) => Ok(out),
        Err(why) => report(budget, visit, f.name.clone(), 0, f.encrypted, why),
    }
}

/// [`stream_rar5_link`] for a member found: `Err` with the reason when it
/// cannot be read again, nothing having been handed over.
fn rar5_repeat(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
    link: &Rar5File,
    at: Rar5At,
    (hk, keys): (Option<&[u8; 32]>, &mut KeyCache),
) -> Result<Result<Option<()>, &'static str>, LimitHit> {
    let len = src.len();
    let fields = |h: &Rar5Head<'_>| {
        (h.htype == 2)
            .then(|| rar5_file_fields(&h.bytes, h.q, h.hdr, h.hsize, h.extra_size))
            .flatten()
    };
    let Ok(th) = rar5_head_in(src, at.header, hk) else {
        return Ok(Err(RAR_LINK_UNREAD));
    };
    let Some(tf) = fields(&th) else {
        return Ok(Err(RAR_LINK_UNREAD));
    };
    // The name and the locks of the member the link stands for.
    let mark = kdf_mark(budget);
    let unlock = tf
        .encrypted
        .then(|| rar5_unlock(&th.bytes, &tf, budget, keys, th.ends_past(len)))
        .flatten();
    if tf.encrypted && unlock.is_none() {
        return Ok(Err(locked_why(budget, mark)));
    }
    if tf.method == 0 {
        let name = link.name.clone();
        let out = stream_rar5_stored(src, budget, visit, name, (&th, &tf), unlock.as_ref())?;
        return Ok(Ok(out));
    }
    // Compressed: a decoder at the start of its group, and every member of
    // the group up to it.
    let Some(gf) = rar5_head_in(src, at.group, hk)
        .ok()
        .and_then(|h| fields(&h))
    else {
        return Ok(Err(RAR_LINK_UNREAD));
    };
    if !rar5_unpack::known_version(gf.comp_info) {
        return Ok(Err(RAR5_VERSION));
    }
    let window = rar5_unpack::window_for(gf.comp_info, Rar5Run::read(src, at.group, hk).output);
    let limit = budget.limits.max_buffer_bytes;
    if window > limit {
        return Ok(Err(WINDOW_OVER_LIMIT));
    }
    let Ok(mut dec) = rar5_unpack::Unpacker50::with_window(window, gf.comp_info, limit) else {
        return Ok(Err(RAR_UNDECODED));
    };
    let mut pos = at.group;
    while pos <= at.header {
        let Ok(h) = rar5_head_in(src, pos, hk) else {
            break;
        };
        if let Some(mf) = fields(&h)
            && mf.file_flags & 0x01 == 0
            && mf.method != 0
            && h.hflags & 0x18 == 0
            && rar5_unpack::known_version(mf.comp_info)
            && !mf
                .redirect
                .as_ref()
                .is_some_and(|(kind, _)| matches!(kind, 4 | 5))
        {
            let mark = kdf_mark(budget);
            let unlock = mf
                .encrypted
                .then(|| rar5_unlock(&h.bytes, &mf, budget, keys, h.ends_past(len)))
                .flatten();
            if mf.encrypted && unlock.is_none() {
                return Ok(Err(locked_why(budget, mark)));
            }
            let end = h
                .data_at
                .saturating_add(crate::bytes::to_usize(h.data_size));
            let mut raw = crate::source::Reader::range(src, h.data_at, end);
            let mut packed = rar5_packed(&mut raw, unlock.as_ref());
            dec.start_member(
                rar5_packed_len(h.data_at, end, len, unlock.is_some()),
                mf.solid,
            );
            if h.at == at.header {
                budget.count_entry()?;
                let locked = unlock.as_ref().map(|u| Locked { tweak: u.tweak });
                let (out, ..) = stream_lz_member(
                    budget,
                    visit,
                    &mut dec,
                    link.name.clone(),
                    h.data_size,
                    mf.unp_size,
                    (mf.has_crc.then_some(mf.crc), end > len),
                    (false, locked),
                    &mut *packed,
                    RAR_UNDECODED,
                )?;
                return Ok(Ok(out));
            }
            let mut m = LzMember::new(&mut dec, &mut *packed, (None, false), false, None);
            m.finish(budget)?;
            if !m.decoded {
                break;
            }
        }
        if h.next <= pos {
            break;
        }
        pos = h.next;
    }
    Ok(Err(RAR_UNDECODED))
}

/// Why a link is not read: the member it repeats cannot be read again.
const RAR_LINK_UNREAD: &str = "RAR link to a member that could not be read again";

fn stream_rar5(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let len = src.len();
    let mark = kdf_mark(budget);
    let mut dec: Option<rar5_unpack::Unpacker50> = None;
    let mut run = Rar5Run::default();
    let mut in_step = true;
    // The key of an archive encryption header, once a password opens it, and
    // whether a header has been read under it.
    #[cfg_attr(not(feature = "decrypt"), allow(unused_mut))]
    let mut hk: Option<[u8; 32]> = None;
    let mut sealed_read = false;
    // Where the first header that fails its CRC-32 is.
    let mut crc_failed: Option<usize> = None;
    let mut keys = KeyCache::default();
    // The header of the first member of the solid group being decoded, and
    // where each member seen is: what a link is read again from.
    let mut group = RAR5_MAGIC.len();
    let mut names = Rar5Names::new();
    let mut pos = RAR5_MAGIC.len();
    while pos.saturating_add(4) < len {
        let b = match rar5_head_in(src, pos, hk.as_ref()) {
            Ok(b) => b,
            // Headers a password does not open: one encrypted member, never
            // an empty archive.
            Err(HeadErr::Bad) if hk.is_some() && !sealed_read => {
                return report_sealed(src, budget, visit, mark);
            }
            // Where the next block starts is not known: the rest of the
            // archive is reported, not left as an archive of fewer members.
            Err(HeadErr::Bad) => return Err(damaged(pos)),
            Err(HeadErr::Cut) => break,
        };
        sealed_read |= hk.is_some();
        if crc_failed.is_none() && !b.crc_ok() {
            crc_failed = Some(b.at);
        }
        if b.htype == 5 {
            break;
        }
        if b.htype == 4 {
            // Every header after this one is encrypted. With a password that
            // opens them they are read as they come; without, the archive is
            // one encrypted member.
            #[cfg(feature = "decrypt")]
            if hk.is_none()
                && let Some(rec) = b
                    .bytes
                    .get(b.q..b.hdr + crate::bytes::to_usize(b.hsize))
                    .and_then(|c| rar5_crypt::CryptRecord::parse(c, false))
                && let Some(k) =
                    rar5_crypt::find_keys(&rec, &budget.passwords, &mut keys, &budget.kdf)
            {
                hk = Some(k.key);
                pos = b.next;
                continue;
            }
            return report_sealed(src, budget, visit, mark);
        }
        let data_off = b.data_at;
        let data_size = b.data_size;
        if b.htype == 2
            && let Some(f) = rar5_file_fields(&b.bytes, b.q, b.hdr, b.hsize, b.extra_size)
        {
            let is_dir = f.file_flags & 0x01 != 0;
            let split = b.hflags & 0x18 != 0;
            // Compressed, and it starts here: what this volume holds of it can
            // be decoded.
            let decodable =
                b.hflags & 0x18 == 0x10 && !f.encrypted && rar5_unpack::known_version(f.comp_info);
            let crc = f.has_crc.then_some(f.crc);
            let link = f
                .redirect
                .as_ref()
                .filter(|(kind, _)| matches!(kind, 4 | 5))
                .map(|(_, target)| target.as_str());
            let name_key = member_key(&f.name);
            let tried = kdf_mark(budget);
            let unlock = (f.encrypted && !is_dir && link.is_none() && !(split && f.method != 0))
                .then(|| rar5_unlock(&b.bytes, &f, budget, &mut keys, b.ends_past(len)))
                .flatten();
            let locked = unlock.as_ref().map(|u| Locked { tweak: u.tweak });
            let end = data_off.saturating_add(crate::bytes::to_usize(data_size));
            let r = if is_dir {
                None
            } else if split && f.method != 0 && !decodable {
                in_step = false;
                report(
                    budget,
                    visit,
                    f.name,
                    data_size,
                    f.encrypted,
                    "RAR member continues in another volume",
                )?
            } else if let Some(target) = link {
                // A link has no data: it is the member it names.
                let at = names.get(&member_key(target)).copied();
                if let Some(at) = at {
                    names.insert(name_key, at);
                }
                stream_rar5_link(src, budget, visit, &f, at, (hk.as_ref(), &mut keys))?
            } else if f.encrypted && unlock.is_none() {
                dec = None;
                in_step = false;
                let why = locked_why(budget, tried);
                report(budget, visit, f.name, data_size, true, why)?
            } else if f.method == 0 {
                in_step = false;
                if split
                    && let Some(t) = report(
                        budget,
                        visit,
                        f.name.clone(),
                        data_size,
                        f.encrypted,
                        "RAR member continues in another volume; only the part in this \
                         volume was scanned",
                    )?
                {
                    return Ok(Some(t));
                }
                names.insert(
                    name_key,
                    Rar5At {
                        header: b.at,
                        group,
                    },
                );
                let name = f.name.clone();
                stream_rar5_stored(src, budget, visit, name, (&b, &f), unlock.as_ref())?
            } else if !rar5_unpack::known_version(f.comp_info) {
                dec = None;
                in_step = false;
                report(budget, visit, f.name, data_size, f.encrypted, RAR5_VERSION)?
            } else {
                if split
                    && let Some(t) = report(
                        budget,
                        visit,
                        f.name.clone(),
                        data_size,
                        f.encrypted,
                        "RAR member continues in another volume; only the part in this \
                         volume was scanned",
                    )?
                {
                    return Ok(Some(t));
                }
                // Its header's CRC is then that of the packed bytes held here.
                let (want, cut) = (crc.filter(|_| !split), split || end > len);
                budget.count_entry()?;
                let mut why = RAR_UNDECODED;
                if !f.solid || dec.is_none() {
                    group = b.at;
                    let output = run.output_at(src, b.at, hk.as_ref());
                    let window = rar5_unpack::window_for(f.comp_info, output);
                    let limit = budget.limits.max_buffer_bytes;
                    dec = if window > limit {
                        why = WINDOW_OVER_LIMIT;
                        None
                    } else {
                        rar5_unpack::Unpacker50::with_window(window, f.comp_info, limit).ok()
                    };
                }
                names.insert(
                    name_key,
                    Rar5At {
                        header: b.at,
                        group,
                    },
                );
                let stale = f.solid && !in_step;
                let mut raw = crate::source::Reader::range(src, data_off, end);
                let mut packed = rar5_packed(&mut raw, unlock.as_ref());
                let packed_len = rar5_packed_len(data_off, end, len, unlock.is_some());
                match dec.as_mut() {
                    Some(d) => {
                        d.cut_by_archive_end(cut);
                        d.start_member(packed_len, f.solid);
                        let (out, decoded, crc_ok) = stream_lz_member(
                            budget,
                            visit,
                            d,
                            f.name,
                            data_size,
                            f.unp_size,
                            (want, cut),
                            (stale, locked),
                            &mut *packed,
                            RAR_UNDECODED,
                        )?;
                        if !decoded {
                            dec = None;
                        }
                        in_step = decoded && (!stale || crc_ok);
                        out
                    }
                    None => {
                        in_step = false;
                        let meta = crate::stream::MemberMeta {
                            name: f.name,
                            comp_size: data_size,
                            encrypted: f.encrypted,
                            unsupported: Some(why),
                            reason_kind: kind_of(why),
                            ..Default::default()
                        };
                        visit(&meta, None, budget)
                    }
                }
            };
            if let Some(t) = r {
                return Ok(Some(t));
            }
        } else if b.htype == 2 {
            // The fields do not parse: the member is not read, and its data
            // is skipped with it.
            let reported = report(
                budget,
                visit,
                "rar-entry".to_string(),
                data_size,
                false,
                RAR_DAMAGED_FILE,
            )?;
            if let Some(t) = reported {
                return Ok(Some(t));
            }
        }
        if b.next <= pos {
            break;
        }
        pos = b.next;
    }
    // Nothing after the encryption header that a password opened.
    if hk.is_some() && !sealed_read {
        return report_sealed(src, budget, visit, mark);
    }
    crc_failed.map_or(Ok(None), |at| Err(bad_header_crc(at, 32)))
}

// ---- Volumes ----------------------------------------------------------------

/// The volumes of a RAR set, in order, as one single-volume archive (see
/// [`RarSpan`], which does the join): each split member's packed data joined
/// behind its first header, which takes the total size and the last part's CRC.
/// `Err` names what does not fit together.
pub(crate) fn join_volumes(volumes: &[&[u8]]) -> Result<Vec<u8>, String> {
    let parts = volumes
        .iter()
        .map(|v| Box::new(*v) as Box<dyn ByteSource + '_>)
        .collect();
    let span = RarSpan::new(parts, usize::MAX)?;
    Ok(span.window(0, span.len()).into_owned())
}

/// CRC-32 (IEEE, poly 0xEDB88320) over `data`. A decoded RAR member failing
/// the CRC the archive records is reported when it is a solid member decoded
/// without a member before it (its bytes are not its own), when it is
/// encrypted (the CRC is what confirms the password), or when checksums are
/// verified; otherwise it is scanned, as a ZIP member failing its CRC is.
pub(crate) fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::span::{rar5_block, rar5_crc, rar5_fields_at, rar5_header, rar5_name, vint_bytes};
    use super::*;

    /// The streaming walk holds a decoder while the visitor runs, and the
    /// visitor may open a nested archive: a decoder with its tables inline
    /// puts them in the frame of every level.
    #[test]
    fn the_decoders_a_walk_holds_are_small_on_the_stack() {
        assert!(std::mem::size_of::<rar3_unpack::Unpacker29>() <= 1024);
        assert!(std::mem::size_of::<rar5_unpack::Unpacker50>() <= 1024);
    }

    /// `rar -hp` encrypts the BLOCK HEADERS, so the file table itself is
    /// unreadable: the walk finds no file headers at all.
    ///
    /// Returning an empty member list for that is a silent clean: a
    /// password-protected archive reported as containing no malware, when
    /// nothing inside it was ever examined. The archive-level MHD_PASSWORD flag
    /// (0x0080) is the only evidence available, so it has to be acted on.
    #[test]
    fn header_encrypted_archive_is_reported_not_empty() {
        // Marker, then an archive header with MHD_PASSWORD set and nothing after
        // it: exactly what a header-encrypted archive looks like to a reader
        // without the password.
        let mut rar = b"Rar!\x1a\x07\x00".to_vec();
        rar.extend_from_slice(&[0xef, 0xb4]); // HEAD_CRC
        rar.push(0x73); // HEAD_TYPE: archive header
        rar.extend_from_slice(&0x0080u16.to_le_bytes()); // HEAD_FLAGS: MHD_PASSWORD
        rar.extend_from_slice(&13u16.to_le_bytes()); // HEAD_SIZE
        rar.extend_from_slice(&[0u8; 6]); // reserved fields
        rar.extend_from_slice(&[0xab; 64]); // encrypted block headers

        let mut b = budget();
        let entries = crate::extract(crate::Format::Rar, &rar, &mut b).expect("extract");
        let e = entries
            .first()
            .expect("a header-encrypted archive must be reported, not returned empty");
        assert!(e.encrypted, "must be flagged encrypted");
        assert!(e.unsupported.is_some(), "must carry an unsupported reason");
    }

    fn budget() -> Budget {
        Budget::new(Limits::default())
    }

    /// The members of `data`, each held whole, as [`crate::extract`] reads them.
    fn extract_rar(data: &[u8], budget: &mut Budget) -> Result<Vec<Entry>, LimitHit> {
        crate::extract(crate::Format::Rar, &data, budget)
    }

    /// A RAR4 block with its header's CRC-16: `head` is the header from its
    /// type byte on, and the data follows it.
    fn block4(head: Vec<u8>) -> Vec<u8> {
        let crc = (crc32_ieee(&head) & 0xffff) as u16;
        [crc.to_le_bytes().to_vec(), head].concat()
    }

    /// Hand-built RAR4 archive (per the documented layout) with one stored file
    /// "hi.txt" containing `payload`. The data CRC is left zero (stored data
    /// is not checked against it); the headers have theirs.
    fn rar4_stored(name: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(RAR4_MAGIC);
        // archive header (type 0x73), no add-size, head_size = 13 (typical MAIN)
        let mut main = vec![0x73];
        main.extend_from_slice(&0u16.to_le_bytes()); // flags
        main.extend_from_slice(&13u16.to_le_bytes()); // head_size
        main.extend_from_slice(&[0; 6]); // reserved1(2)+reserved2(4) = 6 -> total 13
        v.extend(block4(main));
        // file header (type 0x74), flags 0x8000 (ADD_SIZE present)
        let mut fh = Vec::new();
        fh.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // PACK_SIZE
        fh.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // UNP_SIZE
        fh.push(0); // HOST_OS
        fh.extend_from_slice(&0u32.to_le_bytes()); // FILE_CRC
        fh.extend_from_slice(&0u32.to_le_bytes()); // FTIME
        fh.push(20); // UNP_VER
        fh.push(0x30); // METHOD = stored
        fh.extend_from_slice(&(name.len() as u16).to_le_bytes()); // NAME_SIZE
        fh.extend_from_slice(&0u32.to_le_bytes()); // ATTR
        fh.extend_from_slice(name); // NAME
        // PACK_SIZE (first field of `fh`) doubles as the block's ADD_SIZE; there
        // is no separate ADD_SIZE field. Header = generic(7) + fields.
        let head_size = 7 + fh.len();
        let mut head = vec![0x74];
        head.extend_from_slice(&0x8000u16.to_le_bytes()); // flags (ADD_SIZE present)
        head.extend_from_slice(&(head_size as u16).to_le_bytes());
        head.extend_from_slice(&fh);
        v.extend(block4(head));
        v.extend_from_slice(payload); // stored data
        v
    }

    #[test]
    fn rar4_stored_roundtrips() {
        let arc = rar4_stored(b"hi.txt", b"EXAV_RAR4_MARKER_payload");
        assert!(arc.starts_with(RAR4_MAGIC) || arc.starts_with(RAR5_MAGIC));
        let e = extract_rar(&arc, &mut budget()).unwrap();
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].name, "hi.txt");
        assert_eq!(e[0].data, b"EXAV_RAR4_MARKER_payload");
    }

    /// Hand-built RAR5 archive with one stored file.
    fn rar5_stored(name: &[u8], payload: &[u8]) -> Vec<u8> {
        rar5_stored_declaring(name, payload, payload.len() as u64, 0)
    }

    /// [`rar5_stored`], its header giving `declared` bytes as the size of the
    /// data that follows it, and `comp_info` as its compression information.
    fn rar5_stored_declaring(
        name: &[u8],
        payload: &[u8],
        declared: u64,
        comp_info: u64,
    ) -> Vec<u8> {
        fn vint_enc(mut x: u64) -> Vec<u8> {
            let mut o = Vec::new();
            loop {
                let b = (x & 0x7f) as u8;
                x >>= 7;
                if x != 0 {
                    o.push(b | 0x80);
                } else {
                    o.push(b);
                    break;
                }
            }
            o
        }
        let mut v = Vec::new();
        v.extend_from_slice(RAR5_MAGIC);
        // main archive header (type 1), no flags
        let mut mh = Vec::new();
        mh.extend_from_slice(&vint_enc(1)); // type
        mh.extend_from_slice(&vint_enc(0)); // flags
        mh.extend_from_slice(&vint_enc(0)); // archive flags
        v.extend_from_slice(&rar5_header(&mh));
        // file header (type 2), flags 0x02 (data area present)
        let mut fh = Vec::new();
        fh.extend_from_slice(&vint_enc(2)); // type
        fh.extend_from_slice(&vint_enc(0x02)); // header flags: data present
        fh.extend_from_slice(&vint_enc(declared)); // data_size
        fh.extend_from_slice(&vint_enc(0)); // file_flags
        fh.extend_from_slice(&vint_enc(payload.len() as u64)); // unpacked size
        fh.extend_from_slice(&vint_enc(0)); // attributes
        fh.extend_from_slice(&vint_enc(comp_info)); // compression info (method 0 = stored)
        fh.extend_from_slice(&vint_enc(0)); // host os
        fh.extend_from_slice(&vint_enc(name.len() as u64)); // name length
        fh.extend_from_slice(name);
        v.extend_from_slice(&rar5_header(&fh));
        v.extend_from_slice(payload); // stored data
        v
    }

    /// A size that needs more than 64 bits is not the size its low 64 bits
    /// give: the header is damaged, and the member after it is not read from
    /// a length it does not have.
    #[test]
    fn a_rar5_size_over_64_bits_is_not_read_as_a_small_one() {
        let payload = b"EXAV_RAR5_OVERFLOW";
        // The archive with the data size of its file header as ten bytes of a
        // number of 2^64 + 18 (`wrapped`), or as 18 as it should be.
        let archive = |wrapped: bool| {
            let n = payload.len() as u8;
            let size = if wrapped {
                [vec![n | 0x80], vec![0x80; 8], vec![0x02]].concat()
            } else {
                vec![n]
            };
            let mut v = RAR5_MAGIC.to_vec();
            v.extend_from_slice(&rar5_header(&[1, 0, 0]));
            // Type 2, flags 2 (data), the data size, then the file flags, the
            // unpacked size, the attributes, the compression information
            // (stored), the host and the name.
            let mut fh = vec![2, 2];
            fh.extend_from_slice(&size);
            fh.extend_from_slice(&[0, n, 0, 0, 0, 5]);
            fh.extend_from_slice(b"a.txt");
            v.extend_from_slice(&rar5_header(&fh));
            v.extend_from_slice(payload);
            v
        };
        assert_eq!(
            extract_rar(&archive(false), &mut budget()).unwrap()[0].data,
            payload
        );
        let wrapped = extract_rar(&archive(true), &mut budget());
        assert!(
            !wrapped.is_ok_and(|e| e.iter().any(|m| m.data == payload)),
            "read as 18 bytes"
        );
    }

    #[test]
    fn rar5_stored_roundtrips() {
        let arc = rar5_stored(b"a/b.bin", b"EXAV_RAR5_MARKER_payload");
        assert!(arc.starts_with(RAR4_MAGIC) || arc.starts_with(RAR5_MAGIC));
        let e = extract_rar(&arc, &mut budget()).unwrap();
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].name, "a/b.bin");
        assert_eq!(e[0].data, b"EXAV_RAR5_MARKER_payload");
    }

    /// A block whose data is declared to end one byte below the top of the
    /// address space puts the next header past the archive: the walk ends
    /// there, and the position past the last block does not overflow, on any
    /// width of `usize`.
    #[test]
    fn a_block_declared_to_end_at_the_top_of_the_address_space_ends_the_walk() {
        let payload = b"0123456789";
        // The declared size depends on where the data starts, which depends
        // on how long the size is written: settled in a few rounds.
        // Stored, then compressed by method 3, which a decoder reads the run
        // of members of.
        for comp_info in [0, 3 << 7] {
            let mut declared = 0u64;
            for _ in 0..4 {
                let arc = rar5_stored_declaring(b"a.bin", payload, declared, comp_info);
                declared = (usize::MAX - 1 - (arc.len() - payload.len())) as u64;
            }
            let arc = rar5_stored_declaring(b"a.bin", payload, declared, comp_info);
            let next = arc.len() - payload.len() + crate::bytes::to_usize(declared);
            assert_eq!(next, usize::MAX - 1);
            assert_eq!(archive_len(&arc), None);
            let got = streamed(&arc, 4096, budget());
            assert!(got.is_ok(), "{comp_info}: {got:?}");
            let mut b = budget();
            assert!(extract_rar(&arc, &mut b).is_ok(), "{comp_info}");
        }
    }

    /// `arc`'s members cut into `chunk`-byte parts, a new volume at each cut,
    /// as RARLAB's technote describes a set: the split flags, each part's
    /// share of the data and size, and the CRC of its share but in the last.
    fn split(arc: &[u8], chunk: usize) -> Vec<Vec<u8>> {
        let rar5 = arc.starts_with(RAR5_MAGIC);
        let magic = if rar5 { RAR5_MAGIC } else { RAR4_MAGIC };
        let mut vols: Vec<Vec<u8>> = vec![magic.to_vec()];
        let mut main = Vec::new();
        let mut pos = magic.len();
        while pos + 7 < arc.len() {
            // (block bytes, file header?, header end, data end)
            let (end, file, data_off) = if rar5 {
                let Ok(b) = rar5_block(&arc, pos) else { break };
                (b.end, b.htype == 2, b.data_off)
            } else {
                let (flags, size) = (
                    u16le(arc, pos + 3).unwrap(),
                    u16le(arc, pos + 5).unwrap() as usize,
                );
                let add = if flags & 0x8000 != 0 {
                    u32le(arc, pos + 7).unwrap() as usize
                } else {
                    0
                };
                (pos + size + add, arc[pos + 2] == 0x74, pos + size)
            };
            if !file {
                if main.is_empty() {
                    main = arc[pos..end].to_vec();
                    vols[0].extend_from_slice(&main);
                }
                pos = end;
                continue;
            }
            let data = &arc[data_off..end];
            let parts: Vec<&[u8]> = data.chunks(chunk.max(1)).collect();
            let parts = if parts.is_empty() {
                vec![&data[..0]]
            } else {
                parts
            };
            for (j, part) in parts.iter().enumerate() {
                let (before, after) = (j > 0, j + 1 < parts.len());
                if before {
                    let mut v = magic.to_vec();
                    if rar5 {
                        // A volume past the first records its number, as RAR
                        // writes it.
                        let c = [1, 0, 0x03, vols.len() as u64].map(vint_bytes).concat();
                        let body = [vint_bytes(c.len() as u64), c].concat();
                        v.extend(crc32_ieee(&body).to_le_bytes());
                        v.extend(body);
                    } else {
                        v.extend_from_slice(&main);
                    }
                    vols.push(v);
                }
                let v = vols.last_mut().unwrap();
                if rar5 {
                    let block = rar5_block(&arc, pos).unwrap();
                    let c = &block.content;
                    // Built as a whole member, then flagged as a part.
                    let crc = (!after).then(|| rar5_crc(c)).flatten();
                    let crc = crc.or_else(|| after.then(|| crc32_ieee(part)));
                    let flags_at = vint(c, 0).unwrap().1;
                    let (fl, n) = vint(c, flags_at).unwrap();
                    let fl = fl | if before { 0x08 } else { 0 } | if after { 0x10 } else { 0 };
                    let mut h = c[..flags_at].to_vec();
                    h.extend(vint_bytes(fl));
                    h.extend_from_slice(&c[flags_at + n..]);
                    v.extend(rar5_part(&h, part, crc));
                } else {
                    let mut h = arc[pos..data_off].to_vec();
                    let fl = u16::from_le_bytes([h[3], h[4]])
                        | if before { 1 } else { 0 }
                        | if after { 2 } else { 0 };
                    h[3..5].copy_from_slice(&fl.to_le_bytes());
                    h[7..11].copy_from_slice(&(part.len() as u32).to_le_bytes());
                    if after {
                        h[16..20].copy_from_slice(&crc32_ieee(part).to_le_bytes());
                    }
                    // The header's own CRC, over the bytes after it.
                    let head_crc = (crc32_ieee(&h[2..]) & 0xffff) as u16;
                    h[..2].copy_from_slice(&head_crc.to_le_bytes());
                    v.extend(h);
                    v.extend_from_slice(part);
                }
            }
            pos = end;
        }
        vols
    }

    /// A RAR5 block from header content `c` whose flags are already set, with
    /// `data` as its data and `crc` in its CRC field.
    fn rar5_part(c: &[u8], data: &[u8], crc: Option<u32>) -> Vec<u8> {
        let layout = rar5_fields_at(c).unwrap();
        let (htype, t1) = vint(c, 0).unwrap();
        let (hflags, t2) = vint(c, t1).unwrap();
        let mut content = vint_bytes(htype);
        content.extend(vint_bytes(hflags | 0x02));
        if hflags & 0x01 != 0 {
            content.extend(vint_bytes(vint(c, t1 + t2).unwrap().0));
        }
        content.extend(vint_bytes(data.len() as u64));
        let shift = content.len() as isize - layout.after_sizes as isize;
        content.extend_from_slice(&c[layout.after_sizes..]);
        if let (Some(at), Some(crc)) = (layout.crc_at, crc) {
            let at = (at as isize + shift) as usize;
            content[at..at + 4].copy_from_slice(&crc.to_le_bytes());
        }
        let mut out = rar5_header(&content);
        out.extend_from_slice(data);
        out
    }

    /// A set split from an archive, joined again, extracts as the archive
    /// does: stored members, and the compressed members of a solid archive,
    /// RAR4 and RAR5, cut at many sizes. A set missing a part is refused, or,
    /// with checksums verified, the member it held is reported.
    #[test]
    fn a_volume_set_joins_into_its_archive() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        let fixture = |p: &str| crate::read_fixture(&format!("{root}/{p}")).unwrap();
        let arcs = [
            rar4_stored(b"hi.txt", &[b'z'; 1000]),
            rar5_stored(b"a/b.bin", &[b'y'; 1000]),
            fixture("rar_solid/solid_rar4.rar"),
            fixture("rar_solid/solid_rar5.rar"),
            // PPMd and the filters, in solid groups, and a hard link.
            fixture("rar4/solid_ppmd.rar"),
            fixture("rar4/solid_x86.rar"),
            fixture("rar_solid/solid_x86.rar"),
            fixture("rar5/hardlink.rar"),
        ];
        let names = |e: &[Entry]| {
            e.iter()
                .map(|e| (e.name.clone(), e.data.clone(), e.unsupported))
                .collect::<Vec<_>>()
        };
        for (i, arc) in arcs.iter().enumerate() {
            let want = names(&extract_rar(arc, &mut budget()).unwrap());
            assert!(
                want.iter().all(|w| w.2.is_none() && !w.1.is_empty()),
                "archive {i}: {want:?}"
            );
            for chunk in [1, 7, 100, 333, 1 << 20] {
                let vols = split(arc, chunk);
                let refs: Vec<&[u8]> = vols.iter().map(Vec::as_slice).collect();
                let joined = join_volumes(&refs)
                    .unwrap_or_else(|e| panic!("archive {i} chunk {chunk}: {e}"));
                assert_eq!(
                    names(&extract_rar(&joined, &mut budget()).unwrap()),
                    want,
                    "archive {i} chunk {chunk}"
                );
                if refs.len() > 2 {
                    // A part gone from the middle: refused, or, with checksums
                    // verified, the member it held reported, never passed off
                    // as whole. Unverified, a stream that still decodes is
                    // scanned as far as it goes, as one shorter than declared.
                    #[cfg(feature = "checksums")]
                    {
                        let missing: Vec<&[u8]> = refs
                            .iter()
                            .enumerate()
                            .filter(|(k, _)| *k != 1)
                            .map(|(_, v)| *v)
                            .collect();
                        if let Ok(joined) = join_volumes(&missing) {
                            let mut verified = budget();
                            verified.set_verify_checksums(true);
                            let got = names(&extract_rar(&joined, &mut verified).unwrap());
                            assert!(
                                got.iter().any(|g| g.2.is_some()),
                                "archive {i} chunk {chunk}: a missing part"
                            );
                        }
                    }
                    assert!(
                        join_volumes(&refs[1..]).is_err(),
                        "archive {i} chunk {chunk}: no first part"
                    );
                }
            }
        }
    }

    /// Volumes whose split member has a seven-byte header (the smallest block
    /// head) are refused, not indexed past their end.
    #[test]
    fn joining_a_split_member_with_a_seven_byte_header_is_an_error() {
        let vol = |flags: u16| {
            let mut v = RAR4_MAGIC.to_vec();
            v.extend_from_slice(&[0, 0, 0x74]);
            v.extend_from_slice(&flags.to_le_bytes());
            v.extend_from_slice(&7u16.to_le_bytes());
            v
        };
        let (first, last) = (vol(0x02), vol(0x01));
        let why = join_volumes(&[&first, &last]).unwrap_err();
        assert!(why.contains("a short file header"), "{why}");
    }

    /// What does not fit together is refused for what is wrong with it, the
    /// first volume missing, the last, one between, a volume given twice, a
    /// volume that is no RAR volume, and no volume at all: a set is never
    /// joined into an archive that reads as whole when it is not.
    #[test]
    fn a_set_that_does_not_fit_together_is_refused_for_what_is_wrong() {
        // What was not refused for its reason, all together: a refusal that
        // is gone shows here, whichever it is.
        let mut bad: Vec<String> = Vec::new();
        let mut expect = |what: String, got: Result<Vec<u8>, String>, reason: &str| match got {
            Err(e) if e.contains(reason) => {}
            other => bad.push(format!(
                "{what}: wanted {reason:?}, got {:?}",
                other.map(|_| ())
            )),
        };
        for (name, arc) in [
            ("rar4", rar4_stored(b"hi.txt", &[b'z'; 1000])),
            ("rar5", rar5_stored(b"a/b.bin", &[b'y'; 1000])),
        ] {
            // Three volumes: 400, 400 and 200 bytes of the member.
            let vols = split(&arc, 400);
            assert_eq!(vols.len(), 3);
            let join = |idx: &[usize]| {
                let refs: Vec<&[u8]> = idx.iter().map(|&i| vols[i].as_slice()).collect();
                join_volumes(&refs)
            };
            expect(
                format!("{name} without its first volume"),
                join(&[1, 2]),
                "part 1 goes on with a member whose start is missing",
            );
            expect(
                format!("{name} with a volume given twice"),
                join(&[0, 0]),
                "part 2 drops a member mid-way",
            );
            // The volume numbers of a RAR5 set would say first which one is
            // missing: the last volume is given the main header of the first.
            let mut gap = vols.clone();
            if arc.starts_with(RAR5_MAGIC) {
                let end = |v: &[u8]| rar5_block(&v, RAR5_MAGIC.len()).ok().unwrap().end;
                gap[2] = [&vols[0][..end(&vols[0])], &vols[2][end(&vols[2])..]].concat();
            }
            let refs: Vec<&[u8]> = [&gap[0], &gap[2]].iter().map(|v| v.as_slice()).collect();
            expect(
                format!("{name} without the volume between"),
                join_volumes(&refs),
                "a stored member of 1000 bytes has 600 in the parts given",
            );
            // The same with the last volume cut: what it declares counts.
            let mut cut_gap = gap.clone();
            let end = cut_gap[2].len() - 50;
            cut_gap[2].truncate(end);
            let refs: Vec<&[u8]> = [&cut_gap[0], &cut_gap[2]]
                .iter()
                .map(|v| v.as_slice())
                .collect();
            expect(
                format!("{name} without the volume between, the last cut"),
                join_volumes(&refs),
                "a stored member of 1000 bytes has 600 in the parts given",
            );
            let mut not = vols.clone();
            not[1][0] ^= 0xff;
            let refs: Vec<&[u8]> = not.iter().map(Vec::as_slice).collect();
            expect(
                format!("{name} with a volume that is no RAR volume"),
                join_volumes(&refs),
                "part 2 is not a RAR",
            );
            // And the whole set joins.
            join(&[0, 1, 2]).unwrap();
        }
        expect(
            "no volume".to_string(),
            join_volumes(&[]),
            "the first part is not a RAR archive",
        );
        expect(
            "a volume that is no archive".to_string(),
            join_volumes(&[b"not an archive"]),
            "the first part is not a RAR archive",
        );
        assert!(bad.is_empty(), "{bad:#?}");
    }

    /// A stored member over three volumes: 400, 400 and 200 bytes of it.
    fn three_volumes(arc: &[u8]) -> Vec<Vec<u8>> {
        let vols = split(arc, 400);
        assert_eq!(vols.len(), 3);
        vols
    }

    fn payload() -> Vec<u8> {
        (0..1000).map(|i| (i * 7 % 251) as u8).collect()
    }

    /// A set whose last volume ends inside the member is joined as the archive
    /// cut there is read: the bytes the volumes hold, with no reason, in the
    /// walk of a source and of the joined archive alike. A volume but the
    /// last that ends inside a block is still refused.
    #[test]
    fn a_set_whose_last_volume_ends_inside_a_member_reads_as_an_archive_cut_there() {
        let payload = payload();
        for (label, arc, name) in [
            ("rar4", rar4_stored(b"hi.txt", &payload), "hi.txt"),
            ("rar5", rar5_stored(b"a/b.bin", &payload), "a/b.bin"),
        ] {
            let vols = three_volumes(&arc);
            let data_at = vols[2].len() - 200;
            for kept in [0, 1, 150] {
                let mut cut = vols.clone();
                cut[2].truncate(data_at + kept);
                let refs: Vec<&[u8]> = cut.iter().map(Vec::as_slice).collect();
                let joined = join_volumes(&refs).unwrap_or_else(|e| panic!("{label} {kept}: {e}"));
                let want = vec![(name.to_string(), payload[..800 + kept].to_vec(), false)];
                assert_eq!(
                    streamed(&joined, 4096, budget()),
                    Ok(want.clone()),
                    "{label} {kept}"
                );
                let span = RarSpan::new(sources(&cut, false), usize::MAX).unwrap();
                assert_eq!(
                    streamed_from(&span, 4096, budget()),
                    Ok(want),
                    "{label} {kept} streamed"
                );
            }
            // A volume of the middle cut is a hole, not an end.
            let mut hole = vols.clone();
            let end = hole[1].len() - 3;
            hole[1].truncate(end);
            let refs: Vec<&[u8]> = hole.iter().map(Vec::as_slice).collect();
            let why = join_volumes(&refs).unwrap_err();
            assert!(why.contains("part 2 ends inside a block"), "{label}: {why}");
        }
    }

    /// A set that ends where a member goes on, in a volume not given, joins
    /// with that member flagged as continuing, as a volume read alone has it:
    /// the members before are whole, and what the volumes hold of this one is
    /// there.
    #[test]
    fn a_set_without_its_last_volume_has_its_last_member_flagged_as_going_on() {
        let payload = payload();
        for (label, arc) in [
            ("rar4", rar4_stored(b"m", &payload)),
            ("rar5", rar5_stored(b"m", &payload)),
        ] {
            let vols = three_volumes(&arc);
            // The last volume given whole but one, and the last given cut
            // inside the header of its part of the member.
            let mut headless = vols.clone();
            headless[2].truncate(vols[2].len() - 200 - 3);
            for set in [
                vec![&vols[0], &vols[1]],
                vec![&vols[0], &vols[1], &headless[2]],
            ] {
                let refs: Vec<&[u8]> = set.iter().map(|v| v.as_slice()).collect();
                let joined = join_volumes(&refs).unwrap_or_else(|e| panic!("{label}: {e}"));
                let got = extract_rar(&joined, &mut budget()).unwrap();
                let going_on: Vec<_> = got
                    .iter()
                    .filter_map(|e| e.unsupported)
                    .filter(|w| w.contains("continues in another volume"))
                    .collect();
                assert_eq!(going_on.len(), 1, "{label}: {going_on:?}");
                assert!(
                    got.iter()
                        .any(|e| e.unsupported.is_none() && e.data == payload[..800]),
                    "{label}: the 800 bytes held"
                );
            }
        }
    }

    /// An end block that says another volume follows: a join ending there
    /// gives its members and is not whole.
    #[test]
    fn a_set_whose_last_end_block_names_a_next_volume_is_not_whole() {
        let payload = payload();
        for (label, mut arc, end, plain) in [
            (
                "rar4",
                rar4_stored(b"m", &payload),
                block4(vec![0x7b, 0x01, 0x40, 7, 0]),
                block4(vec![0x7b, 0x00, 0x40, 7, 0]),
            ),
            (
                "rar5",
                rar5_stored(b"m", &payload),
                rar5_header(&[5, 0, 1]),
                rar5_header(&[5, 0, 0]),
            ),
        ] {
            // The members given, and how the walk ends.
            let walked = |arc: &[u8]| {
                let span = RarSpan::new(sources(&[arc.to_vec()], false), 1 << 20).unwrap();
                let mut members = 0;
                let end = crate::walk(Format::Rar, &span, &mut budget(), &mut |_, _, _| {
                    members += 1;
                    None::<()>
                });
                (members, end.err().map(|e| e.reason))
            };
            let whole = [&arc[..], &plain].concat();
            assert_eq!(walked(&whole), (1, None), "{label}");
            arc.extend(end);
            let (members, why) = walked(&arc);
            let why = why.unwrap_or_default();
            assert!(
                members == 1 && why.contains("another follows"),
                "{label}: {why}"
            );
        }
    }

    /// A compressed member that goes on in a volume not given: what this one
    /// holds of it is decoded, and the member is said not to be whole.
    #[test]
    fn what_a_volume_holds_of_a_compressed_member_that_goes_on_is_decoded() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        for path in ["rar_solid/two_windows.rar", "rar4/two_windows.rar"] {
            let arc = crate::read_fixture(&format!("{root}/{path}")).unwrap();
            let whole = extract_rar(&arc, &mut budget()).unwrap();
            // The first member fits in the volume, the second is cut.
            let volume = &split(&arc, 4000)[0];
            let got = extract_rar(volume, &mut budget()).unwrap();
            assert!(
                got.iter().any(|e| e
                    .unsupported
                    .is_some_and(|w| w.contains("continues in another volume"))),
                "{path}"
            );
            let part = got
                .iter()
                .find(|e| e.name == whole[1].name && !e.data.is_empty())
                .unwrap_or_else(|| panic!("{path}: nothing decoded"));
            assert!(whole[1].data.starts_with(&part.data), "{path}");
        }
    }

    /// A service block whose name length is the largest vint cannot place its
    /// name: the sum overflowed.
    #[test]
    fn a_service_block_name_of_every_bit_set_has_no_name() {
        // type 3, flags 0, then flags, unpacked size, attributes, compression
        // information and host OS (one byte each), then the name length.
        let mut content = vec![3, 0, 0, 0, 0, 0, 0];
        content.extend_from_slice(&[0xFF; 9]);
        content.push(0x01);
        assert_eq!(rar5_name(&content), None);
    }

    /// The volumes, as sources: held in memory, or read through a block cache
    /// of small blocks, so that a window crosses many of them.
    fn sources(vols: &[Vec<u8>], cached: bool) -> Vec<Box<dyn ByteSource>> {
        vols.iter()
            .map(|v| -> Box<dyn ByteSource> {
                match cached {
                    true => Box::new(
                        crate::source::BlockCache::with_sizes(Cursor::new(v.clone()), 13, 4 * 13)
                            .unwrap(),
                    ),
                    false => Box::new(v.clone()),
                }
            })
            .collect()
    }

    /// Sets of volumes: the official RAR sets of the fixtures (RAR5 ends each
    /// volume with a quick-open record), and archives cut into parts of
    /// several sizes, stored and compressed, RAR4 and RAR5.
    fn volume_sets() -> Vec<(String, Vec<Vec<u8>>)> {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        let read = |p: &str| crate::read_fixture(&format!("{root}/{p}")).unwrap();
        let mut sets = Vec::new();
        for parts in [
            ["set5.part1.rar", "set5.part2.rar", "set5.part3.rar"],
            ["set4.rar", "set4.r00", "set4.r01"],
        ] {
            let vols = parts.map(|p| read(&format!("rar_volumes/{p}"))).to_vec();
            sets.push((parts[0].to_string(), vols));
        }
        let arcs = [
            ("rar4_stored", rar4_stored(b"hi.txt", &[b'z'; 1000])),
            ("rar5_stored", rar5_stored(b"a/b.bin", &[b'y'; 1000])),
            ("solid_rar4", read("rar_solid/solid_rar4.rar")),
            ("solid_rar5", read("rar_solid/solid_rar5.rar")),
        ];
        for (name, arc) in arcs {
            for chunk in [7, 333, 1 << 20] {
                sets.push((format!("{name} in {chunk}"), split(&arc, chunk)));
            }
        }
        sets
    }

    /// A span reads as the archive the volumes are joined into, at any offset
    /// and any size of window, whether the volumes are in memory or read
    /// through a cache.
    #[test]
    fn a_span_reads_as_the_archive_it_joins() {
        for (name, vols) in volume_sets() {
            let refs: Vec<&[u8]> = vols.iter().map(Vec::as_slice).collect();
            let joined = join_volumes(&refs).unwrap_or_else(|e| panic!("{name}: {e}"));
            for cached in [false, true] {
                let span = RarSpan::new(sources(&vols, cached), usize::MAX).unwrap();
                assert_eq!(span.len(), joined.len(), "{name}");
                for off in (0..joined.len() + 3).step_by(53) {
                    for len in [1, 9, 64, 5000, joined.len() + 7] {
                        let end = (off + len).min(joined.len());
                        let want = &joined[off.min(end)..end];
                        assert_eq!(
                            span.window(off, len).as_ref(),
                            want,
                            "{name} cached {cached}: {len} at {off}"
                        );
                    }
                }
            }
        }
    }

    /// Walking a set across its volumes finds what walking the archive it
    /// joins into finds: the same members, the same bytes, ending the same
    /// way, however the members are read.
    #[test]
    fn a_set_walked_across_its_volumes_is_the_archive_walked_joined() {
        let mut compressed = 0;
        for (name, vols) in volume_sets() {
            let refs: Vec<&[u8]> = vols.iter().map(Vec::as_slice).collect();
            let joined = join_volumes(&refs).unwrap();
            for cached in [false, true] {
                let span = RarSpan::new(sources(&vols, cached), usize::MAX).unwrap();
                for step in [1, 7, 4096] {
                    let want = streamed(&joined, step, budget());
                    let got = streamed_from(&span, step, budget());
                    assert_eq!(got, want, "{name} cached {cached} step {step}");
                    let members = got.unwrap();
                    assert!(
                        members.iter().all(|m| !m.2 && !m.1.is_empty()),
                        "{name}: {members:?}"
                    );
                    compressed += members.len();
                }
            }
        }
        assert!(compressed > 100, "{compressed}");
    }

    /// What does not fit together is refused by the span as it was by the
    /// join: a volume cut inside a block, one with a block header that does
    /// not parse, and a table past the memory the caller allows.
    #[test]
    fn a_span_refuses_volumes_that_do_not_fit_together() {
        let refused = |vols: &[Vec<u8>], max: usize| {
            RarSpan::new(sources(vols, false), max)
                .err()
                .unwrap_or_else(|| panic!("the span was made"))
        };
        for arc in [
            rar4_stored(b"hi.txt", &[b'z'; 100]),
            rar5_stored(b"a.bin", &[b'y'; 100]),
        ] {
            let vols = split(&arc, 40);
            assert!(vols.len() > 2);
            // The last block of the first volume loses its end.
            let mut cut = vols.clone();
            let end = cut[0].len() - 3;
            cut[0].truncate(end);
            let why = refused(&cut, usize::MAX);
            assert!(why.contains("part 1 ends inside a block"), "{why}");
            // Bytes that are no block follow the last.
            let mut junk = vols.clone();
            junk[1].extend_from_slice(&[0; 64]);
            let why = refused(&junk, usize::MAX);
            assert!(
                why.contains("part 2 has a block header that does not parse"),
                "{why}"
            );
            // A table over the memory the caller allows.
            let why = refused(&vols, 0);
            assert!(
                why.contains("block table is over the memory limit"),
                "{why}"
            );
            RarSpan::new(sources(&vols, false), 1 << 20).unwrap();
        }
    }

    /// Nothing after a volume's end block is a block: what follows it is not
    /// read as one.
    #[test]
    fn what_follows_a_volumes_end_block_is_not_joined() {
        let mut vol = RAR4_MAGIC.to_vec();
        vol.extend(block4(vec![0x73, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0]));
        vol.extend(block4(vec![0x7B, 0x08, 0x00, 9, 0, 0, 0]));
        let clean = join_volumes(&[&vol]).unwrap();
        vol.extend_from_slice(&[0xff; 40]);
        assert_eq!(join_volumes(&[&vol]).unwrap(), clean);
    }

    /// An archive with a byte of its first headers changed is read as a set of
    /// one volume: the span refuses it, or it is walked as the archive the
    /// join makes of it, member for member, byte for byte, ending the same
    /// way, however it is read. The changes are values that make a size or an
    /// offset wrap, one byte at a time and four bytes at a time.
    #[test]
    fn a_damaged_volume_walks_through_a_span_as_through_the_archive_it_joins() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        let fixture = |p: &str| crate::read_fixture(&format!("{root}/{p}")).unwrap();
        let arcs = [
            rar4_stored(b"hi.txt", b"0123456789"),
            rar5_stored(b"a/b.bin", b"0123456789"),
            fixture("rar4/solid_x86.rar"),
            fixture("rar5/hardlink.rar"),
        ];
        let (mut walked, mut refused) = (0, 0);
        for arc in &arcs {
            let head = arc.len().min(120);
            let mut changes: Vec<(usize, Vec<u8>)> = Vec::new();
            for at in 0..head {
                for v in [0x00u8, 0x7f, 0x80, 0xff] {
                    changes.push((at, vec![v]));
                }
                for v in [u32::MAX, 1 << 31, 0] {
                    changes.push((at, v.to_le_bytes().to_vec()));
                }
            }
            for (at, bytes) in changes {
                let mut m = arc.clone();
                if at + bytes.len() > m.len() {
                    continue;
                }
                m[at..at + bytes.len()].copy_from_slice(&bytes);
                let one: Vec<Box<dyn ByteSource>> = vec![Box::new(m)];
                let Ok(span) = RarSpan::new(one, usize::MAX) else {
                    refused += 1;
                    continue;
                };
                let joined = span.window(0, span.len()).into_owned();
                let via_span = streamed_from(&span, 7, budget());
                let via_joined = streamed(&joined, 4096, budget());
                assert_eq!(via_span, via_joined, "{bytes:?} at {at}");
                walked += 1;
            }
        }
        assert!(
            walked > 1000 && refused > 100,
            "{walked} walked, {refused} refused"
        );
    }

    /// What the walk of a source hands over, and how it ends: the members
    /// (name, and why it was reported), and the reason of the damage it ends
    /// on, `None` for an archive that ends as it should.
    fn walked(arc: &[u8]) -> (Vec<(String, Option<&'static str>)>, Option<String>) {
        walked_in(arc, &mut budget())
    }

    /// [`walked`] under `budget`.
    fn walked_in(
        arc: &[u8],
        budget: &mut Budget,
    ) -> (Vec<(String, Option<&'static str>)>, Option<String>) {
        let mut seen = Vec::new();
        let src: &dyn ByteSource = &arc;
        let end = walk(src, budget, &mut |m, _, _| {
            seen.push((m.name.clone(), m.unsupported));
            None::<()>
        });
        let end = end.err().map(|e| {
            assert!(e.is_corrupt(), "{}", e.reason);
            e.reason
        });
        (seen, end)
    }

    /// The members [`crate::extract`] collects, as `walked` lists them.
    fn collected(arc: &[u8]) -> Vec<(String, Option<&'static str>)> {
        let entries = extract_rar(arc, &mut budget()).unwrap();
        entries
            .into_iter()
            .map(|e| (e.name, e.unsupported))
            .collect()
    }

    /// A RAR5 block with its header's CRC-32.
    fn block5(content: Vec<u8>) -> Vec<u8> {
        rar5_header(&content)
    }

    /// A header that is no block, with bytes after it, ends the walk with a
    /// report, after the members before it. A marker followed by zeros is one.
    #[test]
    fn a_block_header_that_does_not_parse_is_reported_damaged() {
        let main5 = block5([1, 0, 0].map(vint_bytes).concat());
        let cases = [
            // The marker, then zeros: a size of 0 in RAR4, a header of size 0
            // in RAR5.
            (
                "rar4 zeros",
                [RAR4_MAGIC.to_vec(), vec![0; 64 << 10]].concat(),
                0,
            ),
            (
                "rar5 zeros",
                [RAR5_MAGIC.to_vec(), vec![0; 64 << 10]].concat(),
                0,
            ),
            // After a member that was read.
            (
                "rar4 after a member",
                [rar4_stored(b"a", b"0123456789"), vec![0; 64]].concat(),
                1,
            ),
            (
                "rar5 after a member",
                [rar5_stored(b"a", b"0123456789"), vec![0; 64]].concat(),
                1,
            ),
            // A header over the largest the format has, whatever the size of
            // the archive; and a size that is no integer.
            (
                "rar5 header over the largest",
                [
                    RAR5_MAGIC.to_vec(),
                    main5.clone(),
                    vec![0; 4],
                    vint_bytes(5 << 20),
                    vec![0; 64],
                ]
                .concat(),
                0,
            ),
            (
                "rar5 size of ten continuation bytes",
                [
                    RAR5_MAGIC.to_vec(),
                    main5,
                    vec![0; 4],
                    vec![0xff; 10],
                    vec![0; 16],
                ]
                .concat(),
                0,
            ),
        ];
        for (name, arc, members) in cases {
            let (seen, end) = walked(&arc);
            assert_eq!(seen.len(), members, "{name}: {seen:?}");
            let end = end.unwrap_or_else(|| panic!("{name}: the walk ended without a report"));
            assert!(end.contains("does not parse"), "{name}: {end}");
        }
    }

    /// What the end of the archive cuts is absent, not hidden: an archive that
    /// ends inside a header, or whose header says it is longer than the
    /// archive, is not reported, and nor is what follows an end block.
    #[test]
    fn an_archive_cut_by_its_end_is_not_reported() {
        let rar4 = rar4_stored(b"a", b"0123456789");
        let rar5 = rar5_stored(b"a", b"0123456789");
        let end4 = block4(vec![0x7b, 0, 0x40, 7, 0]);
        let end5 = block5([5, 0, 0].map(vint_bytes).concat());
        let cases = [
            // Fewer bytes than the smallest header.
            ([rar4.clone(), vec![0; 6]].concat(), 1),
            ([rar5.clone(), vec![0; 4]].concat(), 1),
            // A header that says it is longer than what is left (RAR4 reads
            // the file header it can, as it always did).
            (
                [rar4.clone(), vec![0, 0, 0x74, 0, 0, 0xff, 0x7f, 1, 2]].concat(),
                2,
            ),
            (
                [rar5.clone(), vec![0; 4], vint_bytes(1000), vec![2, 0]].concat(),
                1,
            ),
            // What follows an end block is not a block.
            ([rar4.clone(), end4, vec![0; 64]].concat(), 1),
            ([rar5.clone(), end5, vec![0; 64]].concat(), 1),
        ];
        for (i, (arc, members)) in cases.into_iter().enumerate() {
            let (seen, end) = walked(&arc);
            assert_eq!((seen.len(), end), (members, None), "case {i}: {seen:?}");
        }
    }

    /// A stored member the archive ends inside is the bytes present: the rest
    /// is absent, which is no limit. A limit on what is present is still one.
    #[test]
    fn a_stored_member_cut_by_the_end_of_the_archive_is_the_bytes_present() {
        let payload = b"0123456789abcdef";
        for (label, arc) in [
            ("rar4", rar4_stored(b"a", payload)),
            ("rar5", rar5_stored(b"a", payload)),
        ] {
            let data_at = arc.len() - payload.len();
            for kept in [0, 1, 9, 15] {
                let cut = &arc[..data_at + kept];
                let want = vec![("a".to_string(), payload[..kept].to_vec(), false)];
                for step in [1, 4096] {
                    assert_eq!(
                        streamed(cut, step, budget()),
                        Ok(want.clone()),
                        "{label} {kept}, read {step} at a time"
                    );
                }
            }
            let small = || {
                Budget::new(Limits {
                    max_buffer_bytes: 8,
                    ..Limits::default()
                })
            };
            // Over the object limit, a member is read as it streams.
            for kept in [8, 9] {
                let got = streamed(&arc[..data_at + kept], 4096, small()).unwrap();
                assert_eq!(got[0].1, payload[..kept], "{label}");
            }
        }
    }

    /// `arc`, a RAR5 archive, with the data CRC-32 dropped from every file
    /// header, as a header that keeps its hash another way has none.
    fn without_data_crc(arc: &[u8]) -> Vec<u8> {
        let mut out = RAR5_MAGIC.to_vec();
        let mut pos = RAR5_MAGIC.len();
        while let Ok(b) = rar5_head_in(&arc, pos, None) {
            let c = &b.bytes[b.hdr..b.hdr + crate::bytes::to_usize(b.hsize)];
            let layout = rar5_fields_at(c).filter(|_| b.htype == 2);
            if let Some((from, at)) = layout.and_then(|l| Some((l.after_sizes, l.crc_at?))) {
                let (flags, n) = vint(c, from).unwrap();
                assert_eq!(n, 1);
                let mut c2 = c[..from].to_vec();
                c2.extend(vint_bytes(flags & !0x04));
                c2.extend_from_slice(&c[from + n..at]);
                c2.extend_from_slice(&c[at + 4..]);
                out.extend(rar5_header(&c2));
                out.extend_from_slice(&arc[b.data_at..b.next]);
            } else {
                out.extend_from_slice(&arc[pos..b.next]);
            }
            if b.htype == 5 || b.next <= pos {
                break;
            }
            pos = b.next;
        }
        out
    }

    /// A compressed member the archive ends inside is scanned as far as it
    /// decodes and is not reported: what is missing is absent, not hidden. The
    /// bytes it gives are the start of the whole member's, and past a few
    /// blocks' headers there are some. RAR4 and RAR5, LZ, the x86 filter and
    /// PPMd, in the clear and under a password the headers confirm. A member
    /// whose password nothing confirms before its CRC (RAR4 `-p`) is reported
    /// as encrypted, as it is whole when no password opens it.
    #[test]
    fn a_compressed_member_cut_by_the_end_of_the_archive_is_its_prefix() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        // `some`: the cut member gives something past 30 % of the archive.
        // `unconfirmed`: its key is confirmed by nothing but its CRC.
        let check = |f: &str, arc: &[u8], some: bool, unconfirmed: bool| {
            let full = streamed(arc, 4096, budget()).unwrap();
            assert!(full.iter().all(|m| !m.2), "{f}: {full:?}");
            for pct in (2..100).step_by(2) {
                let cut = &arc[..arc.len() * pct / 100];
                for got in [streamed(cut, 1, budget()), streamed(cut, 4096, budget())] {
                    // An archive that ends inside an encrypted header is damage.
                    let got = match got {
                        Ok(got) => got,
                        Err(e) => {
                            assert!(e.contains("does not parse"), "{f} {pct}%: {e}");
                            continue;
                        }
                    };
                    for (name, data, bad) in &got {
                        // A member of no name of the archive's is the report
                        // of headers that were not read.
                        let Some((_, whole, _)) = full.iter().find(|m| &m.0 == name) else {
                            assert!(*bad, "{f} {pct}%: {name}");
                            continue;
                        };
                        assert!(whole.starts_with(data), "{f} {pct}%: {name}");
                        assert_eq!(*bad, unconfirmed && data != whole, "{f} {pct}%: {name}");
                    }
                    if some && pct >= 30 {
                        let last = got.last().unwrap_or_else(|| panic!("{f} {pct}%"));
                        assert!(!last.1.is_empty(), "{f} {pct}%: {}", last.0);
                    }
                }
            }
        };
        // LZ, the x86 filter and PPMd, then RAR5, then both under a password.
        let mut fixtures = vec![
            ("rar4/two_windows.rar", true, false),
            ("rar4/solid_x86.rar", true, false),
            ("rar4/solid_ppmd.rar", true, false),
            ("rar_solid/solid_rar5.rar", true, false),
            ("rar_solid/two_windows.rar", true, false),
            ("rar_solid/solid_x86.rar", false, false),
        ];
        if cfg!(feature = "decrypt") {
            fixtures.extend([
                ("rar4/enc_headers.rar", true, false),
                ("rar4/enc_data.rar", false, true),
                ("rar5/eicar_enc_hp.rar", false, false),
                ("rar5/eicar_enc.rar", false, false),
            ]);
        }
        for (f, some, unconfirmed) in fixtures {
            let arc = crate::read_fixture(&format!("{dir}/{f}")).unwrap();
            check(f, &arc, some, unconfirmed);
        }
        // With no CRC recorded a cut member is read the same.
        let arc = crate::read_fixture(&format!("{dir}/rar_solid/two_windows.rar")).unwrap();
        check(
            "two_windows.rar without CRCs",
            &without_data_crc(&arc),
            true,
            false,
        );
    }

    /// Where the data of the first member of `arc` starts, and its size.
    fn first_data(arc: &[u8]) -> (usize, usize) {
        let src: &dyn ByteSource = &arc;
        if arc.starts_with(RAR5_MAGIC) {
            let mut pos = RAR5_MAGIC.len();
            loop {
                let b = rar5_head_in(src, pos, None).ok().expect("a header");
                if b.htype == 2 {
                    return (b.data_at, crate::bytes::to_usize(b.data_size));
                }
                pos = b.next;
            }
        }
        let mut pos = RAR4_MAGIC.len();
        loop {
            let b = rar4_head(src, pos).ok().expect("a header");
            if b.htype == 0x74 {
                return (b.data_at, crate::bytes::to_usize(b.add_size));
            }
            pos = b.data_at + crate::bytes::to_usize(b.add_size);
        }
    }

    /// A member cut in its first bytes, its block header and tables, is absent
    /// from there, not damaged: nothing is reported, and what is given is the
    /// start of the whole member.
    #[test]
    fn a_member_cut_in_its_first_bytes_is_its_prefix() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        for f in [
            "rar4/two_windows.rar",
            "rar4/solid_ppmd.rar",
            "rar_solid/two_windows.rar",
        ] {
            let arc = crate::read_fixture(&format!("{dir}/{f}")).unwrap();
            let full = streamed(&arc, 4096, budget()).unwrap();
            let (from, size) = first_data(&arc);
            for n in from..from + size.min(400) {
                let got = streamed(&arc[..n], 4096, budget())
                    .unwrap_or_else(|e| panic!("{f} cut at {n}: {e}"));
                for (name, data, bad) in &got {
                    let whole = &full
                        .iter()
                        .find(|m| &m.0 == name)
                        .unwrap_or_else(|| panic!("{f} cut at {n}: {name}"))
                        .1;
                    assert!(!bad && whole.starts_with(data), "{f} cut at {n}: {name}");
                }
            }
        }
    }

    /// A member cut by the end of the archive gives every byte its present
    /// input decodes to: those of the symbols whose bits are all there, and
    /// none from the symbol the end cuts, whose missing bits no decoder can
    /// read (`unrar x -kb` writes the bytes below, and then bytes it makes of
    /// the symbol the end cuts). The numbers are the bytes all members give.
    #[test]
    fn a_cut_member_gives_every_byte_its_present_input_decodes_to() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        let cases = [
            ("rar4/two_windows.rar", 4999, 11700),
            ("rar4/two_windows.rar", 9998, 16696),
            ("rar4/two_windows.rar", 14997, 21692),
            ("rar_solid/two_windows.rar", 9999, 10779),
            ("rar_solid/two_windows.rar", 59994, 60686),
            ("rar_solid/two_windows.rar", 69993, 70653),
            // The range coder's bytes present tell one symbol more than unrar
            // writes.
            ("rar4/solid_ppmd.rar", 3998, 3762),
            ("rar4/solid_ppmd.rar", 7996, 10289),
        ];
        for (f, cut, len) in cases {
            let arc = crate::read_fixture(&format!("{dir}/{f}")).unwrap();
            let full = streamed(&arc, 4096, budget()).unwrap();
            let got = streamed(&arc[..cut], 4096, budget()).unwrap();
            let all = |m: &[Got]| m.iter().flat_map(|g| g.1.clone()).collect::<Vec<u8>>();
            let (whole, given) = (all(&full), all(&got));
            assert!(whole.starts_with(&given), "{f} cut at {cut}");
            assert_eq!(given.len(), len, "{f} cut at {cut}");
        }
    }

    /// A member the archive ends inside has no CRC to say its password is
    /// right: one whose record has no password check is not opened, though
    /// the first candidate opens it whole.
    #[cfg(feature = "decrypt")]
    #[test]
    fn a_cut_member_whose_password_has_no_check_is_not_opened() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        let arc = crate::read_fixture(&format!("{dir}/rar5/enc_data.rar")).unwrap();
        // The check flag of each record cleared, and the header's CRC made right.
        let src: &dyn ByteSource = &arc;
        let mut unchecked = arc.clone();
        let mut pos = RAR5_MAGIC.len();
        let mut cut_at = 0;
        while let Ok(b) = rar5_head_in(src, pos, None) {
            if b.htype == 2
                && let Some(f) = rar5_file_fields(&b.bytes, b.q, b.hdr, b.hsize, b.extra_size)
                && let Some(rec) = f.crypt
            {
                unchecked[b.at + rec.start + 1] &= !1;
                let end = b.at + b.hdr + crate::bytes::to_usize(b.hsize);
                let crc = crc32_ieee(&unchecked[b.at + 4..end]);
                unchecked[b.at..b.at + 4].copy_from_slice(&crc.to_le_bytes());
                if cut_at == 0 {
                    cut_at = b.data_at + crate::bytes::to_usize(b.data_size) / 2;
                }
            }
            if b.htype == 5 {
                break;
            }
            pos = b.next;
        }
        let names = |l: &[&str], why: Option<&'static str>| {
            l.iter().map(|n| (n.to_string(), why)).collect::<Vec<_>>()
        };
        assert_eq!(walked(&unchecked), (names(&["a.txt", "b.txt"], None), None));
        // Cut, the member is read under a password that has a check, and is
        // not under one that has none.
        assert_eq!(walked(&arc[..cut_at]), (names(&["a.txt"], None), None));
        assert_eq!(
            walked(&unchecked[..cut_at]),
            (names(&["a.txt"], Some("encrypted RAR member")), None)
        );
    }

    /// With checksums verified, a compressed member the archive ends inside is
    /// said to be cut, not to have failed its CRC; without, it is scanned as
    /// far as it decodes and not said to be anything.
    #[cfg(feature = "checksums")]
    #[test]
    fn a_member_the_archive_ends_inside_is_said_to_be_cut_when_checksums_are_verified() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        let verified = || {
            let mut b = budget();
            b.set_verify_checksums(true);
            b
        };
        for f in ["rar4/two_windows.rar", "rar_solid/solid_rar5.rar"] {
            let arc = crate::read_fixture(&format!("{dir}/{f}")).unwrap();
            let cut = &arc[..arc.len() / 2];
            let checked = extract_rar(cut, &mut verified()).unwrap();
            let last = checked.last().unwrap();
            assert_eq!(last.unsupported, Some(RAR_CUT), "{f}");
            let unchecked = extract_rar(cut, &mut budget()).unwrap();
            let last = unchecked.last().unwrap();
            assert_eq!(
                (last.unsupported, last.data.is_empty()),
                (None, false),
                "{f}"
            );
        }
    }

    /// A RAR5 file header whose fields are no integers is skipped with its
    /// data: the member is reported, and the walk goes on to the next.
    #[test]
    fn a_rar5_file_header_whose_fields_do_not_parse_is_reported() {
        let file = |fields: Vec<u8>| {
            let mut c = [2, 0x02, 4].map(vint_bytes).concat();
            c.extend(fields);
            [block5(c), b"data".to_vec()].concat()
        };
        let main = block5([1, 0, 0].map(vint_bytes).concat());
        let end = block5([5, 0, 0].map(vint_bytes).concat());
        let after = rar5_stored(b"after", b"0123456789");
        let after = after[RAR5_MAGIC.len() + main.len()..].to_vec();
        let bad = file(vec![0x80; 12]);
        let arc = [
            RAR5_MAGIC.to_vec(),
            main.clone(),
            bad,
            after.clone(),
            end.clone(),
        ]
        .concat();
        let want = vec![
            ("rar-entry".to_string(), Some(RAR_DAMAGED_FILE)),
            ("after".to_string(), None),
        ];
        assert_eq!(walked(&arc), (want.clone(), None));
        assert_eq!(collected(&arc), want);
        // The fields that parse give the member itself.
        let good = file([[0, 4, 0, 0, 0, 1].map(vint_bytes).concat(), b"x".to_vec()].concat());
        let arc = [RAR5_MAGIC.to_vec(), main, good, end].concat();
        assert_eq!(walked(&arc), (vec![("x".to_string(), None)], None));
    }

    /// A RAR5 header that fails its CRC-32 is read as it stands and the walk
    /// goes on, then ends on the damage: a changed field can drop a member (a
    /// file header made a service block) with nothing else to tell of it.
    #[test]
    fn a_rar5_header_that_fails_its_crc_is_reported_after_the_members() {
        let main = block5([1, 0, 0].map(vint_bytes).concat());
        let end = block5([5, 0, 0].map(vint_bytes).concat());
        let member = |name: &[u8]| {
            rar5_stored(name, b"0123456789")[RAR5_MAGIC.len() + main.len()..].to_vec()
        };
        let (a, b) = (member(b"a"), member(b"b"));
        let arc = [RAR5_MAGIC.to_vec(), main.clone(), a.clone(), b, end].concat();
        let names = |l: &[&str]| {
            l.iter()
                .map(|n| (n.to_string(), None))
                .collect::<Vec<(String, Option<&'static str>)>>()
        };
        assert_eq!(walked(&arc), (names(&["a", "b"]), None));
        // The block of `b`: its CRC, its size, then its type; the last byte of
        // its header is the one of its name.
        let at_b = RAR5_MAGIC.len() + main.len() + a.len();
        let name_at = at_b + 4 + usize::from(arc[at_b + 4]);
        assert_eq!(arc[name_at], b'b');
        let cases = [
            ("its CRC", at_b, 1, names(&["a", "b"]), at_b),
            ("its name", name_at, 1, names(&["a", "c"]), at_b),
            ("its type", at_b + 5, 1, names(&["a"]), at_b),
            (
                "the main header's CRC",
                RAR5_MAGIC.len(),
                1,
                names(&["a", "b"]),
                8,
            ),
        ];
        for (what, at, flip, members, first) in cases {
            let mut changed = arc.clone();
            changed[at] ^= flip;
            let (seen, end) = walked(&changed);
            assert_eq!(seen, members, "{what}");
            let end = end.unwrap_or_else(|| panic!("{what}: the walk ended without a report"));
            assert!(
                end.ends_with(&format!("offset {first} fails its CRC-32")),
                "{what}: {end}"
            );
        }
        // The first of two is the one said.
        let mut changed = arc.clone();
        changed[name_at] ^= 1;
        changed[RAR5_MAGIC.len()] ^= 1;
        assert!(walked(&changed).1.is_some_and(|e| e.contains("offset 8 ")));
    }

    /// The same for a RAR4 header, whose CRC is 16 bits.
    #[test]
    fn a_rar4_header_that_fails_its_crc_is_reported_after_the_members() {
        let main_end = RAR4_MAGIC.len() + 13;
        let end = block4(vec![0x7b, 0, 0x40, 7, 0]);
        let member = |name: &[u8]| rar4_stored(name, b"0123456789")[main_end..].to_vec();
        let (a, b) = (member(b"a"), member(b"b"));
        let main = rar4_stored(b"a", b"")[..main_end].to_vec();
        let arc = [main, a.clone(), b, end.clone()].concat();
        let names = |l: &[&str]| {
            l.iter()
                .map(|n| (n.to_string(), None))
                .collect::<Vec<(String, Option<&'static str>)>>()
        };
        assert_eq!(walked(&arc), (names(&["a", "b"]), None));
        // The block of `b`: its CRC, its type, flags and size, then its fields
        // up to the name.
        let at_b = main_end + a.len();
        let name_at = at_b + 32;
        assert_eq!(arc[name_at], b'b');
        let at_end = arc.len() - end.len();
        let cases = [
            ("its CRC", at_b, names(&["a", "b"]), at_b),
            ("its name", name_at, names(&["a", "c"]), at_b),
            ("its type", at_b + 2, names(&["a"]), at_b),
            ("the end block", at_end + 2, names(&["a", "b"]), at_end),
            (
                "the main header's CRC",
                RAR4_MAGIC.len(),
                names(&["a", "b"]),
                RAR4_MAGIC.len(),
            ),
        ];
        for (what, at, members, first) in cases {
            let mut changed = arc.clone();
            changed[at] ^= 1;
            let (seen, end) = walked(&changed);
            assert_eq!(seen, members, "{what}");
            let end = end.unwrap_or_else(|| panic!("{what}: the walk ended without a report"));
            assert!(
                end.ends_with(&format!("offset {first} fails its CRC-16")),
                "{what}: {end}"
            );
        }
        // The first of two is the one said.
        let mut changed = arc.clone();
        changed[name_at] ^= 1;
        changed[at_end] ^= 1;
        assert!(
            walked(&changed)
                .1
                .is_some_and(|e| e.ends_with(&format!("offset {at_b} fails its CRC-16")))
        );
    }

    /// The walk of `arc` under no password of its own: the members it gives
    /// and how it ends.
    #[cfg(feature = "decrypt")]
    fn opened(arc: &[u8]) -> (Vec<(String, Option<&'static str>)>, Option<String>) {
        walked_in(
            arc,
            &mut Budget::with_passwords(Limits::default(), Vec::new()),
        )
    }

    /// Where each header of `arc` starts, a RAR5 archive whose headers after
    /// the first are encrypted: an IV, the header padded to 16 bytes, and its
    /// data. With each, the size of the block's bytes before its type.
    #[cfg(feature = "decrypt")]
    fn encrypted_headers(arc: &[u8]) -> Vec<(usize, usize)> {
        let src: &dyn ByteSource = &arc;
        let first = rar5_head_in(src, RAR5_MAGIC.len(), None)
            .ok()
            .expect("the encryption header");
        let b = Budget::with_passwords(Limits::default(), Vec::new());
        let rec = arc
            .get(RAR5_MAGIC.len() + first.q..first.next)
            .and_then(|body| rar5_crypt::CryptRecord::parse(body, false))
            .unwrap();
        let k =
            rar5_crypt::find_keys(&rec, &b.passwords, &mut KeyCache::default(), &b.kdf).unwrap();
        let mut headers = Vec::new();
        let mut q = first.next;
        while let Ok(h) = rar5_head_in(src, q, Some(&k.key)) {
            // The IV, and the bytes of the header before its type.
            headers.push((q, h.hdr));
            if h.htype == 5 || h.next <= q {
                break;
            }
            q = h.next;
        }
        headers
    }

    /// With every header after the first encrypted (`rar -hp`), a header that
    /// stops reading as one while the key opens those before it is damage:
    /// the members before it are given, then the walk ends on the damage.
    /// Each header of `enc_headers.rar` is an IV and the header encrypted
    /// under one key, so changing a byte of an IV changes that byte of the
    /// header's first block: its type is made one no block has.
    #[cfg(feature = "decrypt")]
    #[test]
    fn rar5_headers_that_stop_opening_part_way_are_reported_damaged() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/rar5/enc_headers.rar"
        );
        let arc = crate::read_fixture(path).unwrap();
        let want = opened(&arc);
        let names = [("a.txt".to_string(), None), ("b.txt".to_string(), None)];
        assert_eq!(want, (names.to_vec(), None));
        let headers = encrypted_headers(&arc);
        // The main header, a.txt, b.txt, the end of the archive.
        assert_eq!(headers.len(), 4);
        // An archive that ends inside an encrypted header is damage, not an
        // end: the size the header gives cannot be told from the garbage of
        // a key that does not fit.
        let (members, end) = opened(&arc[..headers[1].0 + 16 + 33]);
        assert!(members.is_empty(), "{members:?}");
        assert!(end.is_some_and(|e| e.contains("does not parse")));
        // Nothing opens when the first header does not; then each header in
        // turn ends the walk after the members before it.
        for (i, (iv, before_type)) in headers.into_iter().enumerate() {
            let mut damaged = arc.clone();
            damaged[iv + before_type] ^= 0x40;
            let (members, end) = opened(&damaged);
            if i == 0 {
                let unopened = (
                    "rar-encrypted-headers".to_string(),
                    Some("RAR archive with encrypted headers"),
                );
                assert_eq!((members, end), (vec![unopened], None), "header at {iv}");
            } else {
                assert_eq!(members, names[..i - 1], "header at {iv}");
                let end = end.unwrap_or_else(|| panic!("header at {iv}: no report"));
                assert!(end.contains("does not parse"), "header at {iv}: {end}");
            }
        }
    }

    /// The CRC-32 of an encrypted header is read as a plain one's is: it is the
    /// first four bytes of the header, so changing a byte of the IV changes
    /// the same byte of the CRC and nothing else.
    #[cfg(feature = "decrypt")]
    #[test]
    fn a_rar5_encrypted_header_that_fails_its_crc_is_reported_after_the_members() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/rar5/enc_headers.rar"
        );
        let arc = crate::read_fixture(path).unwrap();
        let names = [("a.txt".to_string(), None), ("b.txt".to_string(), None)];
        for (iv, _) in encrypted_headers(&arc) {
            let mut changed = arc.clone();
            changed[iv] ^= 1;
            let (members, end) = opened(&changed);
            assert_eq!(members, names, "header at {iv}");
            let end = end.unwrap_or_else(|| panic!("header at {iv}: no report"));
            assert!(
                end.ends_with(&format!("offset {iv} fails its CRC-32")),
                "header at {iv}: {end}"
            );
        }
    }

    /// An encryption header a password opens is followed by headers that were
    /// never read, when the archive holds none after it, or ends inside the
    /// first: the archive is reported as one whose headers are not read, as it
    /// is when no password opens them.
    #[cfg(feature = "decrypt")]
    #[test]
    fn a_rar5_encryption_header_with_no_header_read_after_it_is_reported() {
        // Version 0, no check value, 2^0 iterations, a salt.
        let record = [vint_bytes(0), vint_bytes(0), vec![0], vec![7; 16]].concat();
        let block = |flags: u64, sizes: Vec<u8>| {
            block5([vint_bytes(4), vint_bytes(flags), sizes, record.clone()].concat())
        };
        let unopened = (
            "rar-encrypted-headers".to_string(),
            Some("RAR archive with encrypted headers"),
        );
        let cases = [
            // Nothing after it.
            ("alone", block(0, Vec::new()), Vec::new()),
            // Data it says follows, past the end of the archive.
            (
                "data past the end",
                block(0x02, vint_bytes(7039)),
                Vec::new(),
            ),
            // A header that the archive ends inside.
            ("a cut header", block(0, Vec::new()), vec![0x55; 20]),
        ];
        for (what, enc, after) in cases {
            let arc = [RAR5_MAGIC.to_vec(), enc, after].concat();
            assert_eq!(opened(&arc), (vec![unopened.clone()], None), "{what}");
        }
    }

    /// The same for RAR4: each header is a salt and the header encrypted in
    /// blocks of 16, so changing a byte of a header's second block garbles it
    /// alone: the header is of the right size and fails its checksum. A
    /// change anywhere in the encrypted headers gives the members, or reports
    /// something.
    #[cfg(feature = "decrypt")]
    #[test]
    fn rar4_headers_that_stop_opening_part_way_are_reported_damaged() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/rar4/enc_headers.rar"
        );
        let arc = crate::read_fixture(path).unwrap();
        let want = opened(&arc);
        let names = [
            ("a_text.txt".to_string(), None),
            ("e_text.txt".to_string(), None),
        ];
        assert_eq!(want, (names.to_vec(), None));
        // Where each block is: a salt, the header padded to 16 bytes, its data.
        let main_end = RAR4_MAGIC.len() + 13;
        let b = Budget::with_passwords(Limits::default(), Vec::new());
        let mut crypt = Rar4Crypt::default();
        let src: &dyn ByteSource = &arc.as_slice();
        let mut blocks = Vec::new();
        let mut q = main_end;
        while let Ok(h) = rar4_head_crypt(src, q, &b, &mut crypt) {
            blocks.push((q, h.data_at));
            q = h.data_at + h.add_size as usize;
            if h.htype == 0x7B {
                break;
            }
        }
        // Two file headers, and the end block.
        assert_eq!(blocks.len(), 3);
        let (start, end) = blocks[1];
        assert!(end - start >= 8 + 32);
        // The second block of the second header, past its salt.
        let second = start + 8 + 16..start + 8 + 32;
        let mut damage_reported = 0;
        for at in blocks.iter().flat_map(|&(from, to)| from..to) {
            let mut damaged = arc.clone();
            damaged[at] ^= 0x40;
            let got = opened(&damaged);
            assert!(
                got == want || got.0.iter().any(|g| g.1.is_some()) || got.1.is_some(),
                "a change at {at} dropped members with no report: {got:?}"
            );
            damage_reported += usize::from(got.1.is_some());
            if second.contains(&at) {
                assert_eq!(got.0, names[..1], "a change at {at}: {got:?}");
                assert!(got.1.is_some(), "a change at {at}: {got:?}");
            }
        }
        assert!(damage_reported >= second.len());

        // A first block of the second header that decrypts to a size under 7
        // (the least a block has): found by trying blocks until one does.
        let salt: [u8; 8] = arc[start..start + 8].try_into().unwrap();
        let password = crypt.password.clone().unwrap();
        let keys = crypt.keys.get(&password, &salt, &b.kdf).unwrap();
        let block = (0u32..)
            .find_map(|n| {
                let mut c = [0u8; 16];
                c[..4].copy_from_slice(&n.to_le_bytes());
                let mut p = c;
                crypt::Cipher::rar3(&keys.key, &keys.iv).decrypt(&mut p);
                (u16::from_le_bytes([p[5], p[6]]) < 7).then_some(c)
            })
            .unwrap();
        let mut damaged = arc.clone();
        damaged[start + 8..start + 24].copy_from_slice(&block);
        let got = opened(&damaged);
        assert_eq!(got.0, names[..1], "{got:?}");
        let end = got.1.as_deref().unwrap_or_default();
        assert!(end.contains("does not parse"), "{got:?}");
    }

    /// A RAR4 member with a 64-bit size (LHD_LARGE): the next block starts
    /// after all of its data, not after ADD_SIZE, its low half.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn a_rar4_member_past_4_gib_is_followed_by_the_next_block() {
        // The member's header: LHD_LARGE, 2^32 + 5 bytes of stored data.
        let name = b"big";
        let mut fields = Vec::new();
        fields.extend_from_slice(&5u32.to_le_bytes()); // PACK_SIZE
        fields.extend_from_slice(&5u32.to_le_bytes()); // UNP_SIZE
        fields.push(0);
        fields.extend_from_slice(&[0; 8]);
        fields.extend_from_slice(&[20, 0x30]);
        fields.extend_from_slice(&(name.len() as u16).to_le_bytes());
        fields.extend_from_slice(&[0; 4]);
        fields.extend_from_slice(&1u32.to_le_bytes()); // HIGH_PACK_SIZE
        fields.extend_from_slice(&1u32.to_le_bytes()); // HIGH_UNP_SIZE
        fields.extend_from_slice(name);
        let mut head = RAR4_MAGIC.to_vec();
        head.extend(block4(vec![0x73, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0]));
        let mut file = vec![0x74, 0x00, 0x81];
        file.extend_from_slice(&((7 + fields.len()) as u16).to_le_bytes());
        file.extend(fields);
        head.extend(block4(file));
        let after = rar4_stored(b"after", b"0123456789");
        let after = after[RAR4_MAGIC.len() + 13..].to_vec();
        let data = (1u64 << 32) + 5;
        let arc = Virtual {
            len: head.len() as u64 + data + after.len() as u64,
            head,
            data,
            after,
        };
        let mut b = Budget::new(Limits {
            max_extracted_bytes: u64::MAX,
            max_scanned_bytes: u64::MAX,
            max_compression_ratio: u64::MAX,
            ..Limits::default()
        });
        let mut names = Vec::new();
        walk(&arc, &mut b, &mut |m, _, _| {
            names.push(m.name.clone());
            None::<()>
        })
        .unwrap();
        assert_eq!(names, ["big", "after"]);
    }

    /// An archive of a head, then `data` bytes of zeros that are never held,
    /// then the rest: a member too large to make.
    #[cfg(target_pointer_width = "64")]
    struct Virtual {
        head: Vec<u8>,
        data: u64,
        after: Vec<u8>,
        len: u64,
    }

    #[cfg(target_pointer_width = "64")]
    impl ByteSource for Virtual {
        fn len(&self) -> usize {
            self.len as usize
        }

        fn window(&self, off: usize, n: usize) -> std::borrow::Cow<'_, [u8]> {
            let (off, end) = (off as u64, (off as u64 + n as u64).min(self.len));
            let mut w = vec![0u8; end.saturating_sub(off) as usize];
            // The head and the rest are where they are; between them, zeros.
            let after = self.head.len() as u64 + self.data;
            for (base, bytes) in [(0, &self.head), (after, &self.after)] {
                let from = off.max(base);
                let to = end.min(base + bytes.len() as u64);
                if from < to {
                    w[(from - off) as usize..(to - off) as usize]
                        .copy_from_slice(&bytes[(from - base) as usize..(to - base) as usize]);
                }
            }
            std::borrow::Cow::Owned(w)
        }

        fn identity(&self) -> (usize, usize) {
            (self as *const Self as usize, self.len())
        }
    }

    /// A member as the walk hands it: name, bytes, and whether it was
    /// reported or failed to decode (a checksum mismatch alone is neither:
    /// the bytes are scanned).
    type Got = (String, Vec<u8>, bool);

    /// The members of `arc` as [`walk`] reads them, each read `step` bytes
    /// at a time. `Err` when the walk stopped on a limit or damage.
    fn streamed(arc: &[u8], step: usize, b: Budget) -> Result<Vec<Got>, String> {
        streamed_from(&arc, step, b)
    }

    /// As [`streamed`], from any source.
    fn streamed_from(src: &dyn ByteSource, step: usize, mut b: Budget) -> Result<Vec<Got>, String> {
        let mut got = Vec::new();
        let mut visit = |m: &crate::stream::MemberMeta,
                         c: Option<crate::stream::Member<'_>>,
                         _: &mut Budget|
         -> Option<()> {
            let mut data = Vec::new();
            let mut bad = m.unsupported.is_some();
            match c {
                Some(crate::stream::Member::Bytes(d)) => data = d,
                Some(crate::stream::Member::Stream(r)) => {
                    let mut buf = vec![0u8; step];
                    loop {
                        match r.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => data.extend_from_slice(&buf[..n]),
                            Err(e) => {
                                bad |= !crate::is_checksum_mismatch(&e);
                                break;
                            }
                        }
                    }
                }
                None => {}
            }
            got.push((m.name.clone(), data, bad));
            None
        };
        let r = walk(src, &mut b, &mut visit);
        r.map(|_| got).map_err(|e| e.reason)
    }

    /// Whether `arc` is read differently at some read size: the same members,
    /// the same bytes for each, and the same ones reported, whatever the size
    /// the visitor reads at.
    fn differs(arc: &[u8], limits: &Limits) -> Option<String> {
        let want = streamed(arc, 1 << 20, Budget::new(limits.clone()));
        for step in [1, 7, 4096] {
            let got = streamed(arc, step, Budget::new(limits.clone()));
            if want != got {
                let show = |r: &Result<Vec<Got>, String>| match r {
                    Ok(v) => format!(
                        "{:?}",
                        v.iter()
                            .map(|(n, d, b)| (n.clone(), d.len(), *b))
                            .collect::<Vec<_>>()
                    ),
                    Err(e) => e.clone(),
                };
                return Some(format!(
                    "step {step}: {} against {}",
                    show(&got),
                    show(&want)
                ));
            }
        }
        None
    }

    /// Every RAR fixture of the crate's tests reads the same at every read
    /// size: LZ, PPMd and the switches between them, solid groups, the x86
    /// filters, two window sizes, empty members, volume parts.
    #[test]
    fn the_walk_reads_every_fixture_the_same_at_every_read_size() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        let mut seen = 0;
        for dir in ["rar", "rar4", "rar5", "rar_solid", "rar_volumes"] {
            let mut names: Vec<_> = std::fs::read_dir(format!("{root}/{dir}"))
                .unwrap()
                .flatten()
                .map(|e| e.path())
                .collect();
            names.sort();
            for p in names {
                let p = p.to_string_lossy().trim_end_matches(".xor").to_string();
                let Ok(arc) = crate::read_fixture(&p) else {
                    continue;
                };
                // The 241 MB member has a test of its own.
                if p.ends_with("ppmd_lzss_conversion.rar") {
                    continue;
                }
                if let Some(d) = differs(&arc, &Limits::default()) {
                    panic!("{p}: {d}");
                }
                seen += 1;
            }
        }
        assert!(seen >= 20, "{seen} fixtures");
    }

    /// The archives of a directory, each read at every read size: run with
    /// `EXAV_DEBUG_RAR_DIFF=<dir>` over a corpus (the fuzz seeds, samples).
    #[test]
    #[ignore = "reads EXAV_DEBUG_RAR_DIFF; run with --ignored"]
    fn the_walk_reads_a_corpus_the_same_at_every_read_size() {
        let Some(dir) = std::env::var_os("EXAV_DEBUG_RAR_DIFF") else {
            return;
        };
        let limits = Limits {
            max_buffer_bytes: 64 << 20,
            ..Limits::default()
        };
        let (mut seen, mut bad) = (0, Vec::new());
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let Ok(arc) = std::fs::read(e.path()) else {
                continue;
            };
            if arc.len() > 32 << 20 {
                continue;
            }
            if let Some(d) = differs(&arc, &limits) {
                bad.push(format!("{}: {d}", e.path().display()));
            }
            seen += 1;
        }
        assert!(
            bad.is_empty(),
            "{} of {seen}:\n{}",
            bad.len(),
            bad.join("\n")
        );
    }

    /// A member decoding to many times the buffer limit streams whole, its
    /// last bytes reached and its CRC checked, with the archive and the
    /// member each over the limit: the 241 MB PPMd member of
    /// `ppmd_lzss_conversion.rar` under a 64 MiB limit (its PPMd model asks
    /// for more than 16).
    #[test]
    fn a_member_many_times_the_buffer_limit_streams_to_its_end() {
        let arc = crate::read_fixture(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/rar/ppmd_lzss_conversion.rar"
        ))
        .unwrap();
        let limits = Limits {
            max_buffer_bytes: 64 << 20,
            max_scanned_bytes: 1 << 30,
            max_compression_ratio: u64::MAX,
            ..Limits::default()
        };
        let mut b = Budget::new(limits);
        let (mut total, mut tail, mut end) = (0u64, Vec::new(), None);
        let src: &dyn ByteSource = &arc;
        walk(src, &mut b, &mut |m, c, _| {
            let Some(crate::stream::Member::Stream(r)) = c else {
                panic!("{} not streamed: {:?}", m.name, m.unsupported);
            };
            let mut buf = vec![0u8; 1 << 16];
            loop {
                match r.read(&mut buf) {
                    Ok(0) => break end = Some(Ok(())),
                    Ok(n) => {
                        total += n as u64;
                        tail.extend_from_slice(&buf[..n]);
                        let cut = tail.len().saturating_sub(64);
                        tail.drain(..cut);
                    }
                    Err(e) => break end = Some(Err(e.to_string())),
                }
            }
            None::<()>
        })
        .unwrap();
        assert_eq!(end, Some(Ok(())), "CRC checked at the end");
        assert!(total > 200 << 20, "{total}");
        assert!(tail.ends_with(b"</BODY>\n</HTML>"));
    }

    /// A dictionary over the buffer limit is not allocated: the member is
    /// reported with that reason, and the walk goes on to the next.
    #[test]
    fn a_dictionary_over_the_buffer_limit_is_reported_with_its_reason() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/rar_solid");
        for f in ["solid_rar4.rar", "solid_rar5.rar"] {
            let arc = crate::read_fixture(&format!("{dir}/{f}")).unwrap();
            let limits = Limits {
                max_buffer_bytes: 64 << 10,
                ..Limits::default()
            };
            let mut reasons = Vec::new();
            let src: &dyn ByteSource = &arc;
            walk(src, &mut Budget::new(limits), &mut |m, _, _| {
                reasons.push(m.unsupported);
                None::<()>
            })
            .unwrap();
            assert!(reasons.len() > 1, "{f}: {reasons:?}");
            assert!(
                reasons.iter().all(|r| *r == Some(WINDOW_OVER_LIMIT)),
                "{f}: {reasons:?}"
            );
        }
    }

    /// `arc`, a RAR5 archive, with every member's dictionary 4 GiB (bits
    /// 10..14 of `comp_info`, kept two bytes long) and its header CRC made
    /// again.
    fn with_4g_dictionary(arc: &[u8]) -> Vec<u8> {
        with_comp_info(arc, |info| (info & !(0x1f << 10)) | (15 << 10))
    }

    /// `arc` with the compression information of each RAR5 file header
    /// changed by `change` (the field must stay two bytes long), the header
    /// CRCs made right again.
    fn with_comp_info(arc: &[u8], change: impl Fn(u64) -> u64) -> Vec<u8> {
        let mut out = arc.to_vec();
        let mut pos = RAR5_MAGIC.len();
        while let Ok(b) = rar5_head_in(&arc, pos, None) {
            if b.htype == 2 {
                let field = |q: &mut usize| {
                    let (v, n) = vint(&b.bytes, *q).unwrap();
                    *q += n;
                    v
                };
                let mut q = b.q;
                let flags = field(&mut q);
                field(&mut q);
                field(&mut q);
                q += 4 * usize::from(flags & 0x02 != 0) + 4 * usize::from(flags & 0x04 != 0);
                let (info, n) = vint(&b.bytes, q).unwrap();
                assert_eq!(n, 2);
                let info = change(info);
                assert!(info < 1 << 14);
                out[pos + q] = (info & 0x7f) as u8 | 0x80;
                out[pos + q + 1] = (info >> 7) as u8;
                let end = pos + b.hdr + crate::bytes::to_usize(b.hsize);
                let crc = crc32_ieee(&out[pos + 4..end]);
                out[pos..pos + 4].copy_from_slice(&crc.to_le_bytes());
            }
            if b.htype == 5 || b.next <= pos {
                break;
            }
            pos = b.next;
        }
        out
    }

    /// A member is decoded on a window that holds what its solid run
    /// produces when that is less than its dictionary: a 4 GiB dictionary
    /// over the buffer limit does not keep a small solid group from being
    /// read.
    #[test]
    fn a_dictionary_larger_than_what_the_run_produces_is_not_allocated() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/rar_solid");
        let arc = crate::read_fixture(&format!("{dir}/solid_rar5.rar")).unwrap();
        let huge = with_4g_dictionary(&arc);
        assert_ne!(huge, arc);
        let members = |e: Vec<Entry>| e.into_iter().map(|e| (e.name, e.data)).collect::<Vec<_>>();
        let want = members(extract_rar(&arc, &mut budget()).unwrap());
        assert!(
            want.len() > 1 && want.iter().all(|m| !m.1.is_empty()),
            "{want:?}"
        );
        assert_eq!(members(extract_rar(&huge, &mut budget()).unwrap()), want);
        let mut got = Vec::new();
        let src: &dyn ByteSource = &huge;
        walk(src, &mut budget(), &mut |m, content, b| {
            let data = content.and_then(|c| c.into_bytes(m, b).ok()).map(|d| d.0);
            got.push((m.name.clone(), data.unwrap_or_default(), m.unsupported));
            None::<()>
        })
        .unwrap();
        let got: Vec<_> = got
            .into_iter()
            .map(|(n, d, why)| {
                assert_eq!(why, None, "{n}");
                (n, d)
            })
            .collect();
        assert_eq!(got, want);
    }

    /// A RAR5 member of a compression version with no decoder here (2 to 63)
    /// is reported, whole and streamed, not decoded with version 0's
    /// algorithm into bytes that are not its own.
    #[test]
    fn a_rar5_member_of_an_unknown_compression_version_is_reported() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/rar_solid");
        let arc = crate::read_fixture(&format!("{dir}/solid_rar5.rar")).unwrap();
        let odd = with_comp_info(&arc, |info| (info & !0x3f) | 2);
        assert_ne!(odd, arc);
        let held = extract_rar(&odd, &mut budget()).unwrap();
        assert!(held.len() > 1, "{held:?}");
        for e in &held {
            assert_eq!(
                (e.unsupported, e.data.len()),
                (Some(RAR5_VERSION), 0),
                "{}",
                e.name
            );
        }
        let mut streamed = Vec::new();
        let src: &dyn ByteSource = &odd;
        walk(src, &mut budget(), &mut |m, content, _| {
            streamed.push((m.unsupported, m.reason_kind, content.is_some()));
            None::<()>
        })
        .unwrap();
        assert_eq!(streamed.len(), held.len());
        for m in streamed {
            assert_eq!(
                m,
                (
                    Some(RAR5_VERSION),
                    Some(crate::tree::ReasonKind::Unsupported),
                    false
                )
            );
        }
    }

    /// `arc` with the unpacked size its `nth` file header declares set to
    /// `size`, in the width the field has, the header's CRC fixed.
    fn with_unp_size(arc: &[u8], nth: usize, size: u64) -> Vec<u8> {
        let mut out = arc.to_vec();
        let mut seen = 0;
        if arc.starts_with(RAR5_MAGIC) {
            let mut pos = RAR5_MAGIC.len();
            while let Ok(b) = rar5_head_in(&arc, pos, None) {
                if b.htype == 2 && seen == nth {
                    let (_, n) = vint(&b.bytes, b.q).unwrap();
                    let at = b.q + n;
                    let (_, width) = vint(&b.bytes, at).unwrap();
                    assert_eq!(size >> (7 * width), 0, "{size} fits {width} bytes");
                    for k in 0..width {
                        let more = if k + 1 < width { 0x80 } else { 0 };
                        out[pos + at + k] = ((size >> (7 * k)) & 0x7f) as u8 | more;
                    }
                    let end = pos + b.hdr + crate::bytes::to_usize(b.hsize);
                    let crc = crc32_ieee(&out[pos + 4..end]);
                    out[pos..pos + 4].copy_from_slice(&crc.to_le_bytes());
                    return out;
                }
                seen += usize::from(b.htype == 2);
                pos = b.next;
            }
        } else {
            let mut pos = RAR4_MAGIC.len();
            while pos + 7 <= arc.len() {
                let flags = u16le(arc, pos + 3).unwrap();
                let head = usize::from(u16le(arc, pos + 5).unwrap());
                let add = if flags & 0x8000 != 0 {
                    u32le(arc, pos + 7).unwrap() as usize
                } else {
                    0
                };
                if arc[pos + 2] == 0x74 && seen == nth {
                    out[pos + 11..pos + 15].copy_from_slice(&(size as u32).to_le_bytes());
                    let crc = crc32_ieee(&out[pos + 2..pos + head]) as u16;
                    out[pos..pos + 2].copy_from_slice(&crc.to_le_bytes());
                    return out;
                }
                seen += usize::from(arc[pos + 2] == 0x74);
                pos += head + add;
            }
        }
        panic!("no file header {nth}");
    }

    /// The RAR fixtures the declared-size tests change: RAR5 and RAR4, each
    /// solid and not, with an x86 filter in each solid one and, in RAR5's
    /// `two_windows.rar`, a member whose distances reach past 128 KiB.
    const SIZED: [&str; 4] = [
        "rar_solid/two_windows.rar",
        "rar_solid/solid_x86.rar",
        "rar4/two_windows.rar",
        "rar4/solid_x86.rar",
    ];

    /// A member's whole stream is scanned, whatever the size its header
    /// declares: past a smaller declared size (a window sized to that size
    /// growing as the stream goes on), and as far as it goes before a larger
    /// one. No reason is given for either.
    #[test]
    fn a_member_is_its_whole_stream_whatever_size_it_declares() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        let short = |got: Result<Vec<Got>, String>| {
            got.unwrap()
                .into_iter()
                .map(|(name, data, bad)| (name, data.len(), crc32_ieee(&data), bad))
                .collect::<Vec<_>>()
        };
        for f in SIZED {
            let arc = crate::read_fixture(&format!("{dir}/{f}")).unwrap();
            let want = short(streamed(&arc, 4096, budget()));
            assert!(want.iter().all(|w| !w.3), "{f}: {want:?}");
            for (nth, w) in want.iter().enumerate() {
                let len = w.1 as u64;
                // 64 bytes: the smallest window, 128 KiB.
                for size in [64, len / 2, len * 2] {
                    let changed = with_unp_size(&arc, nth, size);
                    for step in [1, 4096] {
                        assert_eq!(
                            short(streamed(&changed, step, budget())),
                            want,
                            "{f}: member {nth} declared {size}, read {step} at a time"
                        );
                    }
                }
            }
        }
    }

    /// A member whose stream, past its declared size, needs a window over the
    /// buffer limit meets that limit part way: the member is left out and the
    /// walk says why.
    #[test]
    fn a_member_over_the_buffer_limit_is_that_limit() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        let over = |limit: u64| {
            Budget::new(Limits {
                max_buffer_bytes: limit,
                ..Limits::default()
            })
        };
        // RAR5: a member of 270,345 bytes declaring 1,000 starts on a 128 KiB
        // window, which its distances make grow past the limit.
        let arc = crate::read_fixture(&format!("{dir}/rar_solid/two_windows.rar")).unwrap();
        let arc = with_unp_size(&arc, 1, 1000);
        let mut b = over(200_000);
        let mut names = Vec::new();
        let src: &dyn ByteSource = &arc;
        walk(src, &mut b, &mut |m, content, _| {
            if let Some(crate::stream::Member::Stream(r)) = content {
                let _ = std::io::copy(r, &mut std::io::sink());
            }
            names.push(m.name.clone());
            None::<()>
        })
        .unwrap();
        assert_eq!(names, ["a.txt", "b.bin"]);
        let skipped = b.skipped.expect("the member left out is noted");
        assert!(
            skipped.reason.contains("'b.bin'") && skipped.reason.contains(WINDOW_OVER_LIMIT),
            "{}",
            skipped.reason
        );
    }

    /// A RAR4 member cut by the end of its archive (a fuzz mutant, 2,633 of its
    /// 14,661 bytes there, as unrar writes them) whose decoder then reads a
    /// filter index past the format's cap: damage, not a limit, held whole and
    /// streamed, and streamed the bytes unrar writes.
    #[test]
    fn a_filter_index_past_the_cap_is_damage_not_a_limit() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        let arc = crate::read_fixture(&format!("{dir}/rar4/cut_in_filters.rar")).unwrap();
        let size = Some(crate::tree::ReasonKind::OVER_SIZE);
        let held = extract_rar(&arc, &mut Budget::new(Limits::default())).unwrap();
        assert_eq!(held.len(), 1);
        assert_ne!(held[0].reason_kind, size, "{:?}", held[0].unsupported);
        let mut b = Budget::new(Limits::default());
        let mut sink = Vec::new();
        let src: &dyn ByteSource = &arc;
        walk(src, &mut b, &mut |_, content, _| {
            if let Some(crate::stream::Member::Stream(r)) = content {
                let _ = r.read_to_end(&mut sink);
            }
            None::<()>
        })
        .unwrap();
        // The bytes unrar writes: its matches from before the start are zeros.
        assert_eq!((sink.len(), crc32_ieee(&sink)), (2633, 0x99aa_92d9));
        assert!(b.skipped.is_none(), "{:?}", b.skipped.map(|s| s.reason));
    }

    /// A damaged RAR5 member (a fuzz mutant) whose matches reach before the
    /// start of the stream decodes, held whole and streamed, to the 14,201
    /// bytes unrar writes, those matches as zeros.
    #[test]
    fn a_rar5_match_from_before_the_start_is_zeros() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        let arc = crate::read_fixture(&format!("{dir}/rar5/match_from_before_start.rar")).unwrap();
        let unrar = (14201, 0x4cee_d435);
        let held = extract_rar(&arc, &mut Budget::new(Limits::default())).unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!((held[0].data.len(), crc32_ieee(&held[0].data)), unrar);
        let mut b = Budget::new(Limits::default());
        let mut sink = Vec::new();
        let src: &dyn ByteSource = &arc;
        walk(src, &mut b, &mut |_, content, _| {
            if let Some(crate::stream::Member::Stream(r)) = content {
                let _ = r.read_to_end(&mut sink);
            }
            None::<()>
        })
        .unwrap();
        assert_eq!((sink.len(), crc32_ieee(&sink)), unrar);
    }

    /// A PPMd model over the buffer limit is not allocated: the member is
    /// reported with that reason, not as one that could not be decoded.
    #[test]
    fn a_ppmd_model_over_the_buffer_limit_is_reported_with_its_reason() {
        let arc = crate::read_fixture(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/rar/ppmd_lzss_conversion.rar"
        ))
        .unwrap();
        let limits = Limits {
            max_buffer_bytes: 16 << 20,
            ..Limits::default()
        };
        let mut reasons = Vec::new();
        let src: &dyn ByteSource = &arc;
        walk(src, &mut Budget::new(limits), &mut |m, _, _| {
            reasons.push(m.unsupported);
            None::<()>
        })
        .unwrap();
        assert_eq!(reasons, [Some(PPMD_OVER_LIMIT)]);
    }

    /// A decoder that gives `left` zero bytes, counting them.
    struct Zeros {
        left: u64,
        given: u64,
    }

    impl LzStream for Zeros {
        fn read_member(&mut self, buf: &mut [u8], _: &mut dyn Read) -> Result<usize, LimitHit> {
            let n = (buf.len() as u64).min(self.left) as usize;
            buf[..n].fill(0);
            self.left -= n as u64;
            self.given += n as u64;
            Ok(n)
        }
        fn limit_reason(&self) -> &'static str {
            WINDOW_OVER_LIMIT
        }
    }

    /// A solid member after one that was not decoded is decoded to see
    /// whether it is its own, and what is decoded and not handed over is
    /// work: it stops one byte past what the scan budget has left, however
    /// large the member declares itself and however large the buffer limit.
    #[test]
    fn a_stale_member_is_decoded_no_further_than_the_scan_budget_allows() {
        let mut budget = Budget::new(Limits {
            max_scanned_bytes: 1000,
            ..Limits::default()
        });
        let mut dec = Zeros {
            left: 100 << 20,
            given: 0,
        };
        let empty: Vec<u8> = Vec::new();
        let src: &dyn ByteSource = &empty;
        let mut packed = crate::source::Reader::range(src, 0, 0);
        let r = stream_lz_member(
            &mut budget,
            &mut |_, _, _| None::<()>,
            &mut dec,
            "m".to_string(),
            0,
            100 << 20,
            (Some(0), false),
            (true, None),
            &mut packed,
            "undecoded",
        );
        let hit = r.expect_err("the scan budget is spent");
        assert!(hit.reason.contains("scanned bytes"), "{}", hit.reason);
        assert!(dec.given <= 1001, "decoded {} bytes", dec.given);
    }

    /// A member left out at its compression ratio is decoded no further: the
    /// solid group ends with it, and its rest is not drained into the scan
    /// budget.
    #[test]
    fn a_member_over_the_ratio_is_not_decoded_to_its_end() {
        let mut budget = Budget::new(Limits {
            max_buffer_bytes: 1000,
            max_compression_ratio: 10,
            ..Limits::default()
        });
        let mut dec = Zeros {
            left: 100 << 20,
            given: 0,
        };
        let empty: Vec<u8> = Vec::new();
        let src: &dyn ByteSource = &empty;
        let mut packed = crate::source::Reader::range(src, 0, 0);
        let mut read = 0;
        let r = stream_lz_member(
            &mut budget,
            &mut |_, content, _| {
                let mut sink = Vec::new();
                if let Some(crate::stream::Member::Stream(s)) = content {
                    let _ = s.read_to_end(&mut sink);
                }
                read = sink.len();
                None::<()>
            },
            &mut dec,
            "m".to_string(),
            1,
            100 << 20,
            (Some(0), false),
            (false, None),
            &mut packed,
            "undecoded",
        );
        let (out, decoded, _) = r.unwrap();
        assert_eq!((out, decoded), (None, false));
        assert_eq!(read, 1000);
        assert!(dec.given <= 1001, "decoded {} bytes", dec.given);
        assert!(budget.skipped.is_some_and(|s| s.reason.contains("ratio")));
    }

    // ---- Encrypted archives and links, read in place ----------------------

    /// The buffer limit the archives below are also read under: they are made
    /// longer than it, so that they are past it.
    const PAST: u64 = 8 << 20;

    fn fixture_of(dir: &str, name: &str) -> Vec<u8> {
        let p = format!("{}/tests/fixtures/{dir}/{name}", env!("CARGO_MANIFEST_DIR"));
        crate::read_fixture(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
    }

    fn passwords(pw: &[&str]) -> Vec<String> {
        pw.iter().map(|p| p.to_string()).collect()
    }

    /// `arc` read by [`walk`] at every step, as it is and as an archive past
    /// the buffer limit: the members are the same.
    fn in_place(arc: &[u8], pw: &[&str]) -> Vec<Got> {
        let mut long = arc.to_vec();
        long.resize(PAST as usize + 1, 0);
        let limits = Limits {
            max_buffer_bytes: PAST,
            ..Limits::default()
        };
        let want = streamed(
            arc,
            1 << 20,
            Budget::with_passwords(Limits::default(), passwords(pw)),
        )
        .unwrap();
        for step in [1, 7, 4096, 1 << 20] {
            let b = Budget::with_passwords(limits.clone(), passwords(pw));
            let got = streamed(&long, step, b).unwrap();
            assert_eq!(got, want, "step {step}");
            let b = Budget::with_passwords(Limits::default(), passwords(pw));
            assert_eq!(streamed(arc, step, b).unwrap(), want, "step {step}");
        }
        want
    }

    fn member<'a>(got: &'a [Got], name: &str) -> &'a Got {
        got.iter().find(|g| g.0 == name).unwrap_or_else(|| {
            panic!(
                "no {name} in {:?}",
                got.iter().map(|g| &g.0).collect::<Vec<_>>()
            )
        })
    }

    /// The text members, and the EICAR test string in the ones that hold it.
    fn assert_eicar_members(got: &[Got], names: &[&str]) {
        for g in got {
            assert!(!g.2, "{} was reported", g.0);
            let has = g.1.windows(68).any(|w| w == crate::eicar());
            assert_eq!(
                has,
                g.0.starts_with("eicar") || g.0.starts_with("dropper"),
                "{}",
                g.0
            );
        }
        let mut seen: Vec<_> = got.iter().map(|g| g.0.as_str()).collect();
        seen.sort();
        let mut want = names.to_vec();
        want.sort();
        assert_eq!(seen, want);
    }

    /// Encrypted RAR5 members and headers, as `rar` writes them: each member
    /// decrypted as its bytes are read, and its checksum, keyed to the
    /// password, confirming it.
    #[cfg(feature = "decrypt")]
    #[test]
    fn encrypted_rar5_archives_are_read_in_place_past_the_limit() {
        for name in [
            "eicar_enc",
            "eicar_enc_hp",
            "eicar_enc_stored",
            "eicar_enc_solid",
            "eicar_enc_solid_hp",
        ] {
            let got = in_place(&fixture_of("rar5", &format!("{name}.rar")), &[]);
            let names: &[&str] = if name == "eicar_enc_stored" {
                &["note.txt", "eicar.txt"]
            } else {
                &["note.txt", "dropper.txt", "eicar.txt"]
            };
            assert_eicar_members(&got, names);
        }
    }

    /// A password exav does not try opens an archive once it is given, and
    /// without it the members, or the headers, are reported as before.
    #[cfg(feature = "decrypt")]
    #[test]
    fn a_password_not_tried_is_asked_for_in_place_too() {
        for name in ["enc_stored_unknown", "enc_headers_unknown"] {
            let arc = fixture_of("rar5", &format!("{name}.rar"));
            let shut = in_place(&arc, &[]);
            assert_eq!(shut.len(), 1, "{name}");
            assert!(shut[0].2 && shut[0].1.is_empty(), "{name}");
            let open = in_place(&arc, &["secret"]);
            assert!(open.iter().all(|g| !g.2 && !g.1.is_empty()), "{name}");
        }
    }

    /// RAR5 file copies and hard links, which have no data, are the members
    /// they name, decoded again from where they lie: a member of a solid group
    /// from the start of its group, one under a password with its key.
    #[test]
    fn rar5_links_are_read_in_place_past_the_limit() {
        let all = ["note.txt", "dropper.txt", "eicar.txt"];
        for (name, names) in [
            (
                "eicar_copy",
                [&all[..], &["dropper_copy.txt", "eicar_copy.txt"]].concat(),
            ),
            (
                "eicar_copy_solid",
                [&all[..], &["dropper_copy.txt", "eicar_copy.txt"]].concat(),
            ),
            ("eicar_hard", [&all[..], &["note_link.txt"]].concat()),
        ] {
            let got = in_place(&fixture_of("rar5", &format!("{name}.rar")), &[]);
            let names: Vec<&str> = names;
            assert_eicar_members(&got, &names);
            // The link is the member it names, and not an empty one.
            if name == "eicar_hard" {
                assert_eq!(member(&got, "note_link.txt").1, member(&got, "note.txt").1);
                assert!(!member(&got, "note.txt").1.is_empty());
            } else {
                assert_eq!(
                    member(&got, "dropper_copy.txt").1,
                    member(&got, "dropper.txt").1
                );
                assert_eq!(
                    member(&got, "eicar_copy.txt").1,
                    member(&got, "eicar.txt").1
                );
                assert!(!member(&got, "dropper.txt").1.is_empty());
            }
        }
    }

    #[cfg(feature = "decrypt")]
    #[test]
    fn rar5_links_to_encrypted_members_are_read_in_place_past_the_limit() {
        let got = in_place(&fixture_of("rar5", "eicar_copy_enc.rar"), &[]);
        assert_eicar_members(
            &got,
            &[
                "note.txt",
                "dropper.txt",
                "eicar.txt",
                "dropper_copy.txt",
                "eicar_copy.txt",
            ],
        );
        assert_eq!(
            member(&got, "dropper_copy.txt").1,
            member(&got, "dropper.txt").1
        );
        assert_eq!(
            member(&got, "eicar_copy.txt").1,
            member(&got, "eicar.txt").1
        );
    }

    /// Encrypted RAR4 members and headers, as `rar` 6 writes them: the
    /// password is found by decoding the first member to its checksum.
    #[cfg(feature = "decrypt")]
    #[test]
    fn encrypted_rar4_archives_are_read_in_place_past_the_limit() {
        for name in ["enc_data", "enc_headers"] {
            let got = in_place(&fixture_of("rar4", &format!("{name}.rar")), &[]);
            let mut names: Vec<_> = got.iter().map(|g| g.0.as_str()).collect();
            names.sort();
            assert_eq!(names, ["a_text.txt", "e_text.txt"], "{name}");
            assert!(got.iter().all(|g| !g.2 && g.1.len() > 1000), "{name}");
        }
        let shut = in_place(&fixture_of("rar4", "enc_headers_unknown.rar"), &[]);
        assert_eq!(shut.len(), 1);
        assert!(shut[0].2 && shut[0].1.is_empty());
        let open = in_place(&fixture_of("rar4", "enc_headers_unknown.rar"), &["secret"]);
        assert!(open.iter().all(|g| !g.2 && !g.1.is_empty()));
    }

    /// RAR4 files each under a key of their own, the headers under another
    /// (`-hp`), stored: the test string is found in the one that holds it.
    #[cfg(feature = "decrypt")]
    #[test]
    fn stored_encrypted_rar4_members_are_read_in_place_past_the_limit() {
        let files: [(&str, &[u8]); 2] = [
            ("note.txt", b"nothing to see in this one, only some words"),
            ("eicar.txt", crate::eicar()),
        ];
        for hp in [false, true] {
            let arc = rar4_locked(&files, "infected", hp);
            let got = in_place(&arc, &[]);
            assert_eq!(got.len(), 2, "hp {hp}");
            assert_eq!(member(&got, "eicar.txt").1, crate::eicar(), "hp {hp}");
            assert_eq!(member(&got, "note.txt").1, files[0].1, "hp {hp}");
            // A password that is not tried and not given: reported, not read.
            let arc = rar4_locked(&files, "secret", hp);
            let shut = in_place(&arc, &[]);
            assert!(
                shut.iter().all(|g| g.2 && g.1.is_empty()),
                "hp {hp}: {shut:?}"
            );
            let open = in_place(&arc, &["secret"]);
            assert_eq!(member(&open, "eicar.txt").1, crate::eicar(), "hp {hp}");
        }
    }

    /// A RAR4 archive of stored files under `password`: each file's data
    /// encrypted under a salt of its own, and with `hp` each header after the
    /// main one too.
    #[cfg(feature = "decrypt")]
    fn rar4_locked(files: &[(&str, &[u8])], password: &str, hp: bool) -> Vec<u8> {
        use aes::cipher::{BlockModeEncrypt, KeyIvInit};
        let seal = |keys: &rar3_crypt::Keys, data: &mut Vec<u8>| {
            data.resize(data.len().div_ceil(16) * 16, 0);
            let mut c =
                cbc::Encryptor::<aes::Aes128>::new_from_slices(&keys.key, &keys.iv).unwrap();
            let (blocks, _) = aes::Block::slice_as_chunks_mut(data);
            c.encrypt_blocks(blocks);
        };
        // A block's header: its CRC, type, flags and size, then its fields.
        let header = |htype: u8, flags: u16, fields: &[u8]| {
            let mut h = vec![0, 0, htype];
            h.extend_from_slice(&flags.to_le_bytes());
            h.extend_from_slice(&((7 + fields.len()) as u16).to_le_bytes());
            h.extend_from_slice(fields);
            let crc = (crc32_ieee(&h[2..]) & 0xffff) as u16;
            h[..2].copy_from_slice(&crc.to_le_bytes());
            h
        };
        let mut salt = 0u8;
        let mut block = |h: Vec<u8>, out: &mut Vec<u8>| {
            if !hp {
                return out.extend_from_slice(&h);
            }
            salt += 1;
            let s = [salt; 8];
            let mut enc = h;
            seal(&rar3_crypt::derive(password, &s), &mut enc);
            out.extend_from_slice(&s);
            out.extend_from_slice(&enc);
        };
        let mut v = RAR4_MAGIC.to_vec();
        v.extend_from_slice(&header(0x73, if hp { 0x80 } else { 0 }, &[0; 6]));
        for (i, (name, data)) in files.iter().enumerate() {
            let s = [0x40 + i as u8; 8];
            let mut enc = data.to_vec();
            seal(&rar3_crypt::derive(password, &s), &mut enc);
            let mut f = Vec::new();
            f.extend_from_slice(&(enc.len() as u32).to_le_bytes()); // PACK_SIZE
            f.extend_from_slice(&(data.len() as u32).to_le_bytes()); // UNP_SIZE
            f.push(0); // HOST_OS
            f.extend_from_slice(&crc32_ieee(data).to_le_bytes());
            f.extend_from_slice(&0u32.to_le_bytes()); // FTIME
            f.extend_from_slice(&[29, 0x30]); // UNP_VER, stored
            f.extend_from_slice(&(name.len() as u16).to_le_bytes());
            f.extend_from_slice(&0u32.to_le_bytes()); // ATTR
            f.extend_from_slice(name.as_bytes());
            f.extend_from_slice(&s); // LHD_SALT
            // ADD_SIZE (flag 0x8000) is the packed size; LHD_PASSWORD, LHD_SALT.
            block(header(0x74, 0x8000 | 0x04 | 0x400, &f), &mut v);
            v.extend_from_slice(&enc);
        }
        block(header(0x7B, 0x4000, &[]), &mut v);
        v
    }

    #[test]
    fn truncated_does_not_panic() {
        let arc = rar5_stored(b"x", b"0123456789");
        for n in 0..arc.len() {
            let _ = extract_rar(&arc[..n], &mut budget());
        }
        let arc4 = rar4_stored(b"x", b"0123456789");
        for n in 0..arc4.len() {
            let _ = extract_rar(&arc4[..n], &mut budget());
        }
    }

    /// End-to-end RAR5 LZ decompression against real samples, validating each
    /// decompressed member against the CRC-32 stored in its file header. Reads
    /// the `*.bin` files of the directory `EXAV_DEBUG_RAR_CORPUS` names; skipped when
    /// it is not set.
    #[test]
    #[ignore = "extracts 114 RAR5 samples (310 MB); run with --ignored"]
    fn rar5_real_samples_crc() {
        use std::path::Path;
        let corpus = match std::env::var_os("EXAV_DEBUG_RAR_CORPUS") {
            Some(c) => std::path::PathBuf::from(c),
            None => return,
        };

        let mut checked = 0u32;
        let mut matched = 0u32;
        let entries = std::fs::read_dir(&corpus).unwrap();
        for ent in entries.flatten() {
            let p = ent.path();
            if p.extension().map(|e| e != "bin").unwrap_or(true) {
                continue;
            }
            let data = match std::fs::read(&p) {
                Ok(d) => d,
                Err(_) => continue,
            };
            if !data.starts_with(RAR5_MAGIC) {
                continue;
            }
            // Cap memory: skip very large samples in the unit test.
            if data.len() > 8 * 1024 * 1024 {
                continue;
            }
            let mut b = Budget::new(Limits {
                max_extracted_bytes: 256 * 1024 * 1024,
                max_buffer_bytes: 256 * 1024 * 1024,
                max_compression_ratio: u64::MAX,
                ..Default::default()
            });
            // The extractor's debug_assert (cfg(test)) checks the CRC; here we
            // also count successful non-empty compressed decodes.
            let res = match extract_rar(&data, &mut b) {
                Ok(r) => r,
                Err(_) => continue,
            };
            for e in &res {
                if !e.data.is_empty() && Path::new(&p).exists() {
                    // CRC already verified by the in-crate debug_assert path.
                    matched += 1;
                }
            }
            checked += 1;
        }
        // If the corpus exists it must contain RAR5 samples we can read.
        assert!(checked > 0, "no RAR5 samples processed");
        assert!(matched > 0, "no RAR5 members decoded");
    }
}
