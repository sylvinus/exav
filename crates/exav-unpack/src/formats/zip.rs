#![allow(unused_imports)]
#![cfg_attr(
    not(feature = "decrypt"),
    allow(dead_code, unused_mut, unreachable_code)
)]
use super::office_package::{ODF_ENCRYPTED, ODF_MANIFEST, odf_encrypted};
#[cfg(feature = "decrypt")]
use super::zip_crypto;
use crate::zip_dir::{self, Shift, directory_shift_within};
use crate::zip_end::{EndRecord, Zip64End, Zip64Locator, end_records};
use crate::*;
use std::io::{BufReader, Cursor, Read, Seek, Write};

/// The encryption scheme + real (post-decrypt) compression method of an
/// encrypted ZIP member, plus the raw stored bytes.
pub struct EncryptedMember {
    pub raw: Vec<u8>,
    /// `None` = legacy PKWARE ZipCrypto; `Some(strength)` = WinZip AES
    /// (strength 1=AES-128, 2=AES-192, 3=AES-256).
    pub aes_strength: Option<u8>,
    /// Real compression method of the *decrypted* payload (0 = Store, 8 = Deflate).
    pub method: u16,
    /// High byte of the member's DOS mod-time, the ZipCrypto password-check byte
    /// for streaming (data-descriptor) archives (Info-ZIP `zip`'s default).
    /// Ignored for AES.
    pub dos_time_hi: u8,
}

/// Read the raw stored bytes of an encrypted member and classify its encryption
/// scheme and underlying compression method. For WinZip AES the directory's
/// method is 99 and the real one is in its 0x9901 extra field; without that
/// field the method is the directory's when it is Stored or Deflated.
pub fn read_encrypted_member(
    entry: &zip_dir::Entry,
    data: &mut dyn Read,
    max_buffer: u64,
) -> Result<EncryptedMember, std::io::Error> {
    let (aes_strength, method) = match entry.aes {
        Some((strength, method)) => (Some(strength), method),
        None if matches!(entry.method, 0 | 8) => (None, entry.method),
        None => (None, 0xffff),
    };
    // High byte of the 16-bit DOS mod-time: the ZipCrypto check byte for
    // data-descriptor archives.
    let dos_time_hi = entry.dos_time_hi();
    // Bound the whole-member ciphertext read by the global peak-buffer limit;
    // the declared member size is attacker-controlled.
    let mut raw = Vec::new();
    crate::source::read_capped(data, &mut raw, max_buffer.saturating_add(1))?;
    if raw.len() as u64 > max_buffer {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "encrypted ZIP member exceeds max-buffer",
        ));
    }
    Ok(EncryptedMember {
        raw,
        aes_strength,
        method,
        dos_time_hi,
    })
}

/// The general-purpose flags of the local header `head` starts with.
fn local_flags(head: &[u8]) -> Option<u16> {
    (head.len() >= 8 && head.starts_with(b"PK\x03\x04"))
        .then(|| u16::from_le_bytes([head[6], head[7]]))
}

/// Whether APPNOTE 4.4.5 defines compression `method`, reserved values aside.
fn defined_method(method: u16) -> bool {
    matches!(method, 0..=6 | 8 | 9 | 10 | 12 | 14 | 16 | 18 | 19 | 20 | 93..=99)
}

/// Deflate64 decoded as it is read. Input that runs out mid-stream is
/// `UnexpectedEof`, as [`crate::inflate::Inflate`] gives it.
struct Deflate64<R> {
    inner: BufReader<R>,
    inflater: Box<deflate64::InflaterManaged>,
}

impl<R: Read> Deflate64<R> {
    fn new(inner: R) -> Self {
        Deflate64 {
            inner: BufReader::new(inner),
            inflater: Box::new(deflate64::InflaterManaged::new()),
        }
    }
}

impl<R: Read> Read for Deflate64<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::io::BufRead;
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let input = self.inner.fill_buf()?;
            let eof = input.is_empty();
            let result = self.inflater.inflate(input, buf);
            self.inner.consume(result.bytes_consumed);
            if result.data_error {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid deflate64",
                ));
            }
            if result.bytes_written > 0 || self.inflater.finished() {
                return Ok(result.bytes_written);
            }
            if eof {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
}

/// Why [`raw_decoder`] gave no decoder for a member.
pub(crate) enum RawRefusal {
    /// No decoder for this method in this build, or its header is malformed.
    Unsupported(&'static str),
    /// The input ends inside the codec's own header, before its stream.
    Truncated,
    /// Decoding needs more memory than `--max-object-bytes` allows (an LZMA
    /// dictionary may reach 64 MiB whatever it is).
    TooBig,
}

/// A decoder, over a member's RAW compressed bytes, for a method other than
/// Stored and Deflated, using exav's own decoders. The member is decoded as it
/// is read. `usz` is the declared uncompressed size (LZMA's and PPMd's decode
/// target, where the PKZIP 1.x methods stop), `None` when unknown: those then
/// decode to their end marker or their input's end. `flags` are the general
/// purpose bits of the member's header (Implode's window and trees).
/// `max_buffer` bounds what a decoder allocates up front.
#[allow(unused_variables, unused_mut)]
pub(crate) fn raw_decoder<'a, R: Read + 'a>(
    method: u16,
    mut raw: R,
    flags: u16,
    usz: Option<u64>,
    max_buffer: u64,
) -> Result<Box<dyn Read + 'a>, RawRefusal> {
    const MALFORMED: RawRefusal = RawRefusal::Unsupported("malformed zip member header");
    // The codec header did not read whole: cut short, or unreadable.
    let short_header = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => RawRefusal::Truncated,
        _ => MALFORMED,
    };
    match method {
        // Shrink, Reduce and Implode.
        1..=6 => {
            super::zip_legacy::decoder(method, Box::new(raw), flags, usz).map_err(short_header)
        }
        // Method 9 = Deflate64 ("enhanced deflate"): deflate with a 64 KiB
        // window, length code 285 redefined to take 16 extra bits (lengths up to
        // 65538), and distance codes 30/31 made valid (14 extra bits, distances
        // up to 64 KiB). Produced by 7-Zip (`-mm=Deflate64`) and by Windows'
        // own compressed-folder writer, and decoded by ClamAV. The member bytes
        // are a raw stream (no wrapper), exactly like method 8.
        9 => Ok(Box::new(Deflate64::new(raw))),
        // APPNOTE 5.8.8: 2-byte version, 2-byte props-size (=5), then the 5-byte
        // LZMA properties (1 lc/lp/pb byte + 4-byte dict size), then the stream.
        #[cfg(feature = "lzip")]
        14 => {
            let mut hdr = [0u8; 9];
            raw.read_exact(&mut hdr).map_err(short_header)?;
            let declared = u32::from_le_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]);
            // `u64::MAX` is the decoder's unknown size, which ends at the end
            // marker (flag bit 1 says the stream has one).
            let size = usz.unwrap_or(u64::MAX);
            // The dictionary is allocated up front: see `lzma_window` for what
            // a scan may claim.
            let (dict, fits) = crate::lzma_window(declared, size, max_buffer);
            if !fits {
                return Err(RawRefusal::TooBig);
            }
            super::lzma::member_reader(raw, size, hdr[4], dict).ok_or(MALFORMED)
        }
        #[cfg(feature = "bzip2")]
        12 => Ok(Box::new(super::bzip2_rs::DecoderReader::new(raw))),
        #[cfg(feature = "zstd")]
        93 => Ok(Box::new(super::zstd::ZstdReader::new(raw))),
        // Method 95 = XZ: the raw member bytes are a complete .xz stream.
        #[cfg(feature = "xz")]
        95 => Ok(Box::new(super::xz::XzReader::new(raw, max_buffer))),
        // Method 98 = PPMd variant I revision 1 (PPMd8), not the var.H of 7z:
        // its own model and the Subbotin range coder. The model parameters are
        // a 2-byte little-endian header at the front of the member data
        // (APPNOTE 5.10). The stream may or may not end in an end marker, so
        // decoding stops at the declared size when there is one.
        98 => {
            let mut hdr = [0u8; 2];
            raw.read_exact(&mut hdr).map_err(short_header)?;
            let (order, mem_size, restore) = zip_ppmd_params(hdr).ok_or(MALFORMED)?;
            match super::ppmd8::Ppmd8ZipReader::new(raw, order, mem_size, restore, usz, max_buffer)
            {
                Ok(r) => Ok(Box::new(r)),
                Err(e) if e.is_corrupt() => Err(MALFORMED),
                Err(_) => Err(RawRefusal::TooBig),
            }
        }
        _ => Err(RawRefusal::Unsupported(UNSUPPORTED_METHOD)),
    }
}

/// The reason of a member compressed with a method no decoder here reads.
const UNSUPPORTED_METHOD: &str = "unsupported zip compression method";

/// A ZIP method-98 (PPMd8) member's model parameters, from its 2-byte header:
/// `(order, memory in bytes, restore method)`.
///
/// APPNOTE 5.10: a little-endian word precedes the data: order in bits 0-3
/// (biased by 1), model memory in MB in bits 4-11 (biased by 1), and the model
/// restoration method in bits 12-15 (0 restart, 1 cut off, 2 freeze). The
/// decoder must restore the model as the encoder did when memory runs out, so
/// the method matters. `None` for order 1 (the range is 2 to 16) or a method
/// other than 0 or 1: 7-Zip 25.01 reports freeze as an unsupported method.
fn zip_ppmd_params(hdr: [u8; 2]) -> Option<(u32, u32, super::ppmd8::RestoreMethod)> {
    use super::ppmd8::RestoreMethod;
    let w = u16::from_le_bytes(hdr);
    let order = (w & 0x0f) as u32 + 1;
    let mem_mb = ((w >> 4) & 0xff) as u32 + 1;
    let restore = match w >> 12 {
        0 => RestoreMethod::Restart,
        1 => RestoreMethod::CutOff,
        _ => return None,
    };
    (order >= super::ppmd8::PPMD8_MIN_ORDER).then_some((order, mem_mb << 20, restore))
}

/// The body of the first extra field `id` in `extra`, a run of `id(2),
/// len(2), body(len)` records (APPNOTE 4.5.1).
fn extra_field(mut extra: &[u8], id: u16) -> Option<&[u8]> {
    while extra.len() >= 4 {
        let len = usize::from(u16::from_le_bytes([extra[2], extra[3]]));
        let body = crate::bytes::at(extra, 4, len)?;
        if u16::from_le_bytes([extra[0], extra[1]]) == id {
            return Some(body);
        }
        extra = &extra[4 + len..];
    }
    None
}

/// What the password pool gave for an encrypted member.
#[cfg(feature = "decrypt")]
pub enum Decrypted {
    /// The plaintext, decompressed.
    Plain(Vec<u8>),
    /// No password opens it, but these bytes are to be scanned, and the member
    /// still reported as encrypted: what a password that passed the check byte
    /// gave, where its CRC-32 does not match or its method is not decoded here.
    /// Their length is already charged to the budget.
    Unconfirmed(Vec<Vec<u8>>),
    /// No password opens it.
    Locked,
    /// The scan spent its bound on key derivations before every password was
    /// tried.
    Stopped,
    /// A password opens it, and its plaintext is over the per-member limit:
    /// it is left out ([`Budget::skip`]).
    Over,
}

/// Try each pool password against the encrypted member; on the first that
/// decrypts (verifier/MAC for AES; check byte, then the CRC-32 of the plaintext,
/// for ZipCrypto), decompress per the real method and return the plaintext.
/// Where the CRC does not match, what the caller's or the database's passwords
/// gave is returned as [`Decrypted::Unconfirmed`].
#[cfg(feature = "decrypt")]
pub fn decrypt_zip_member(
    enc: &EncryptedMember,
    crc: u32,
    budget: &mut Budget,
) -> Result<Decrypted, LimitHit> {
    // ZipCrypto's one-byte password check compares against the CRC-32 high byte,
    // or, for streaming (data-descriptor) archives, where the CRC wasn't known
    // at encryption time, the DOS mod-time high byte. We don't know which the
    // writer used, so accept either candidate; the full-payload CRC check below
    // is the real gate for the common Store/Deflate members.
    //
    // Both candidates are offered because writers do differ and the header
    // does not say which was used: a data-descriptor archive can still carry a
    // real CRC here, so neither candidate can be ruled out from the header alone.
    // Narrowing to one on that guess breaks archives that decrypt correctly today.
    //
    // The cost is a 2-in-256 false-accept rate per candidate password, and that
    // is not theoretical: the built-in `123456` matched the check byte of a
    // member whose password it was not, on a live sample. What makes it harmless
    // is the recovery below: a candidate whose plaintext fails to decompress is
    // treated as the wrong password and the next one is tried, rather than the
    // garbage being raised as an error that discards the whole archive.
    let check_bytes: &[u8] = &[(crc >> 24) as u8, enc.dos_time_hi];
    // Candidate passwords: the caller/DB pool first, then exav's built-in list of
    // passwords commonly used by malware-distribution ZIPs (the AV-sharing
    // convention "infected", etc.) so a password-protected dropper is cracked with
    // no configuration, mirroring the Office `VelvetSweatshop` default. Taken by
    // index so that `budget` is not borrowed across the mutable `reserve()`.
    let pooled = budget.passwords.len();
    let mut unconfirmed = Vec::new();
    for i in 0..pooled + super::DEFAULT_ARCHIVE_PASSWORDS.len() {
        let pw = match budget.passwords.get(i) {
            Some(p) => p.as_bytes(),
            None => super::DEFAULT_ARCHIVE_PASSWORDS[i - pooled].as_bytes(),
        };
        let decrypted = match enc.aes_strength {
            Some(s) => {
                // Each derivation is paid for from the scan's bound; once it is
                // spent the remaining passwords are not tried.
                let Some(cost) = zip_crypto::aes_kdf_iterations(s) else {
                    break;
                };
                if !budget.kdf.charge_pbkdf2(cost) {
                    return Ok(Decrypted::Stopped);
                }
                zip_crypto::decrypt_aes(&enc.raw, s, pw)
            }
            None => zip_crypto::decrypt_zipcrypto(&enc.raw, pw, check_bytes),
        };
        let Some(decrypted) = decrypted else { continue };
        // Decompress the decrypted payload per its real method, bounded.
        let cap = budget.reserve()?;
        let over = |budget: &mut Budget, spent: usize| {
            budget
                .over_cap(cap, spent as u64, format_args!("decrypted zip member"))
                .map(|()| Decrypted::Over)
        };
        let out = match enc.method {
            0 => {
                if decrypted.len() as u64 > cap {
                    return over(budget, decrypted.len());
                }
                decrypted
            }
            8 => {
                // A failed inflate here means WRONG PASSWORD, not a broken
                // archive. The check byte is a single byte, so a candidate has a
                // 1-in-256 chance of being accepted by a password that is not the
                // real one, and that is not theoretical: on a live sample the
                // built-in `123456` matched the check byte of a member whose real
                // password was something else. Raising the resulting garbage as an
                // error aborted the ENTIRE archive, so one unlucky guess cost
                // every member and the real payload was never scanned.
                //
                // Try the next candidate instead, exactly as the CRC mismatch
                // below already does; the pool is only exhausted when every
                // candidate has failed.
                let inflate = crate::inflate::Inflate::new(&decrypted[..]);
                let Ok(s) = bounded_read_salvage(inflate, cap, true) else {
                    continue;
                };
                if s.over_cap {
                    return over(budget, s.data.len());
                }
                if s.undecoded || s.cut_short {
                    budget.charge_scan(s.data.len() as u64)?;
                    continue;
                }
                s.data
            }
            // A method not decoded here: the decrypted bytes are still
            // compressed, so name and size signatures and any embedded
            // plaintext can match, but the member is not opened.
            _ => {
                if decrypted.len() as u64 > cap {
                    return over(budget, decrypted.len());
                }
                budget.commit(decrypted.len() as u64);
                unconfirmed.push(decrypted);
                // AES authenticates the password: no other one to look for.
                if enc.aes_strength.is_some() {
                    break;
                }
                continue;
            }
        };
        // Legacy ZipCrypto accepts on a single check byte (1/256 false-accept).
        // Validate the decompressed plaintext against the central-directory
        // CRC-32; on mismatch the password is wrong, or the member's CRC field
        // is, so keep trying the other passwords. AES is already authenticated
        // by its verifier + HMAC, so this guards ZipCrypto only.
        if enc.aes_strength.is_none() && crc32_ieee(&out) != crc {
            // Not for the built-in list: nobody said those are this member's.
            if i < pooled {
                budget.commit(out.len() as u64);
                unconfirmed.push(out);
            } else {
                budget.charge_scan(out.len() as u64)?;
            }
            continue;
        }
        return Ok(Decrypted::Plain(out));
    }
    Ok(match unconfirmed.is_empty() {
        true => Decrypted::Locked,
        false => Decrypted::Unconfirmed(unconfirmed),
    })
}

/// Where a ZIP begins when it is appended to something else: the bytes before
/// it count in no offset of its, and `unzip` finds it by its end record, which
/// is at the end of the file. `None` for a file that is not one, or that starts
/// where its offsets say.
pub fn appended_start(src: &dyn crate::source::ByteSource) -> Option<u64> {
    let mut r = crate::source::Reader::new(src);
    // The longest comment an end record may carry, and the record.
    match directory_shift_within(&mut r, 2 * 65_536)? {
        Shift::Prepended(n) if n > 0 && src.window(n as usize, 4).starts_with(b"PK\x03\x04") => {
            Some(n)
        }
        _ => None,
    }
}

/// Where the ZIP that `src` starts with ends, counted from its start: after
/// the first end record, going forward, whose central directory runs up to it
/// from the offset it gives. `None` when no record does: ZIP64, an archive cut
/// short, or a start that is not the archive's.
///
/// Forward, where the reader looks from the end of the file: what follows the
/// archive may hold end records of its own.
pub(crate) fn archive_len(src: &dyn crate::source::ByteSource) -> Option<u64> {
    if !src.window(0, 4).starts_with(b"PK\x03\x04") {
        return None;
    }
    let mut zips = EndFinder::default();
    zips.add(0);
    zips.end_of(src, 0)
}

/// Where each of several ZIPs in one object ends, and which of them hold
/// nothing, from one pass over it forward that a read made for other searches
/// can drive. A record belongs to the archive its directory runs back to (the
/// start its offset and size give it), so each archive takes the first record
/// that does, and a record is looked at once however many archives there are.
#[derive(Default)]
pub(crate) struct EndFinder {
    /// The starts registered, ascending.
    starts: Vec<u64>,
    /// The length of the archive at the start of the same index, once its
    /// record is found.
    lens: Vec<Option<u64>>,
    /// Starts not yet closed by a record.
    open: usize,
    /// The last local header that the salvage of an archive whose directory
    /// does not open takes ([`plausible_local_header`]).
    last_local: Option<u64>,
    /// The last end record that parses, a directory in it or not.
    last_record: Option<u64>,
    /// How far the records were looked for.
    at: usize,
    /// Whether they were looked for up to the end of the object.
    ended: bool,
    /// The lowest start the caller did not keep, and whether a record closes
    /// one of those.
    dropped: Option<u64>,
    dropped_closed: bool,
    /// What follows the end of the window a header was last read from, with
    /// that window's end.
    seam: Option<(usize, Vec<u8>)>,
}

impl EndFinder {
    const SIG: &'static [u8] = b"PK\x05\x06";

    /// Register `start`, which begins with a local header's signature, above
    /// those registered before. Its end record must not have been passed.
    pub(crate) fn add(&mut self, start: u64) {
        if self.starts.last().is_none_or(|&last| last < start) {
            self.starts.push(start);
            self.lens.push(None);
            self.open += 1;
        }
    }

    /// Whether the signature at `p` in the window `w` at `at` is a local header
    /// that the salvage of an archive starting before it takes, by its fields
    /// or behind a data descriptor. Ask for every one in the object: it is
    /// what [`Self::holds_nothing`] knows of the headers after a start.
    pub(crate) fn header(
        &mut self,
        src: &dyn crate::source::ByteSource,
        at: usize,
        w: &[u8],
        p: usize,
    ) -> bool {
        let reach = LFH_LEN + MAX_NAME;
        let left = src.len() - (at + p);
        let taken = if w.len() - p >= reach.min(left) {
            plausible_header_at(&w[p..], left)
        } else {
            // A header near the end of the window has its name in the next:
            // what follows the window is read once for all of those.
            let end = at + w.len();
            let from = w.len().saturating_sub(reach);
            if self.seam.as_ref().is_none_or(|(of, _)| *of != end) {
                self.seam = Some((end, [&w[from..], &src.window(end, reach)].concat()));
            }
            self.seam
                .as_ref()
                .is_some_and(|(_, seam)| plausible_header_at(&seam[p - from..], left))
        };
        // One that only its place makes a header: no position is `u64::MAX`, so
        // what is left of [`is_local_header`] is the data descriptor.
        let off = at + p;
        let mut no_place = u64::MAX;
        let taken = taken
            || ([16, 24].into_iter().any(|back| {
                off.checked_sub(back)
                    .is_some_and(|d| *src.window(d, 4) == *b"PK\x07\x08")
            }) && names_a_file(src, off)
                && is_local_header(src, off, &mut no_place));
        if taken {
            self.last_local = self.last_local.max(Some((at + p) as u64));
        }
        taken
    }

    /// The end records that start in the first `owned` bytes of the window `w`
    /// at `at`. Each window starts where the one before stopped owning.
    pub(crate) fn records(
        &mut self,
        src: &dyn crate::source::ByteSource,
        at: usize,
        w: &[u8],
        owned: usize,
    ) {
        self.at = at + owned;
        self.ended = self.at >= src.len();
        if self.starts.is_empty() && self.dropped.is_none() {
            return;
        }
        for p in memchr::memmem::find_iter(w, Self::SIG).take_while(|&p| p < owned) {
            let here = (at + p) as u64;
            let Some(end) = EndRecord::parse(
                here,
                &src.window(at + p, EndRecord::LEN),
                src.len() as u64 - here,
            ) else {
                continue;
            };
            self.last_record = Some(here);
            if !end.has_directory() || end.offset == 0 {
                continue;
            }
            // The directory is just before the record, and the archive starts
            // at the offset 0 that its members' offsets count from.
            let Some(origin) = end.origin() else {
                continue;
            };
            let header = |at: u64, sig: &[u8]| src.window(at as usize, 4).starts_with(sig);
            let directory = || header(origin + u64::from(end.offset), b"PK\x01\x02");
            match self.starts.binary_search(&origin) {
                Ok(i) => {
                    if self.lens[i].is_none() && directory() {
                        self.lens[i] =
                            Some(here + EndRecord::LEN as u64 + u64::from(end.comment) - origin);
                        self.open -= 1;
                    }
                }
                Err(_) => {
                    if self.dropped.is_some_and(|d| origin >= d)
                        && header(origin, b"PK\x03\x04")
                        && directory()
                    {
                        self.dropped_closed = true;
                    }
                }
            }
        }
    }

    /// The length of the archive at `start`, as [`archive_len`] gives it,
    /// reading on from where the pass stopped as far as the answer needs.
    pub(crate) fn end_of(
        &mut self,
        src: &dyn crate::source::ByteSource,
        start: u64,
    ) -> Option<u64> {
        let i = self.starts.binary_search(&start).ok()?;
        while self.lens[i].is_none() && !self.ended {
            let at = self.at;
            let w = src.window(at, crate::source::CHUNK);
            // Each window runs into the next, so a record across the seam is
            // seen.
            let owned = if at + w.len() >= src.len() {
                w.len()
            } else {
                w.len().saturating_sub(Self::SIG.len() - 1)
            };
            if owned == 0 {
                break;
            }
            self.records(src, at, &w, owned);
        }
        self.lens[i]
    }

    /// Whether the salvage of the archive that starts at `start` takes the
    /// header there, which its place as the first makes one whatever its
    /// version and flags, and it names a file.
    pub(crate) fn starts_member(src: &dyn crate::source::ByteSource, start: u64) -> bool {
        let mut next = start;
        names_a_file(src, start as usize) && is_local_header(src, start as usize, &mut next)
    }

    /// Whether the ZIP at `start` holds nothing its walk would read: no end
    /// record closes it, its directory does not open, and neither its own
    /// header nor one after it to the end of the object is one the salvage
    /// takes, the object having been read without fault. A header that only its
    /// place makes one counts if it [`names_a_file`]. `false` until the pass
    /// reached the end of the object.
    pub(crate) fn holds_nothing(
        &mut self,
        src: &dyn crate::source::ByteSource,
        start: u64,
    ) -> bool {
        if !self.ended
            || self.starts.binary_search(&start).is_err()
            || self.end_of(src, start).is_some()
            || self.last_local.is_some_and(|l| l >= start)
            || Self::starts_member(src, start)
        {
            return false;
        }
        !self.opens(src, start) && src.read_error().is_none()
    }

    /// Whether a directory opens for the ZIP at `start`. With no end record
    /// from there on none does: looking for one would read the rest of the
    /// object again, back from its end.
    fn opens(&self, src: &dyn crate::source::ByteSource, start: u64) -> bool {
        self.last_record.is_some_and(|r| r >= start) && {
            let rest = crate::source::Sub::new(src, start as usize, usize::MAX);
            zip_dir::open(&mut crate::source::Reader::new(&rest)).is_ok()
        }
    }

    /// Note a start the caller keeps no place for: see [`Self::dropped_holds`].
    pub(crate) fn drop_start(&mut self, start: u64) {
        self.dropped.get_or_insert(start);
    }

    /// Forget the starts given to [`Self::drop_start`]: the caller counted
    /// them.
    pub(crate) fn forget_dropped(&mut self) {
        self.dropped = None;
        self.dropped_closed = false;
    }

    /// Whether one of the starts given to [`Self::drop_start`] may hold
    /// something, given that no local header the salvage takes came after the
    /// first of them: a record closes one, a directory opens, or the object was
    /// not read to its end.
    pub(crate) fn dropped_holds(&self, src: &dyn crate::source::ByteSource) -> bool {
        self.dropped.is_some_and(|d| {
            !self.ended || self.dropped_closed || self.opens(src, d) || src.read_error().is_some()
        })
    }
}

/// A member of a ZIP's central directory, as the reader opens it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryMember {
    pub name: String,
    /// Uncompressed size.
    pub size: u64,
    pub compressed: u64,
    /// Where its local header is, from the start of the file.
    pub header: u64,
}

/// A ZIP's central directory, as the reader opens it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directory {
    pub members: Vec<DirectoryMember>,
    /// Where the end record the reader used, and its comment, end; `None`
    /// when no record that says what the reader found has the directory
    /// running up to it.
    pub end: Option<u64>,
}

/// The limit of [`Limits`] a directory goes past.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryLimit {
    /// More members than `max_members`.
    Members,
    /// A member past `max_compression_ratio` whose size is past
    /// `max_buffer_bytes`, as the extraction would count it.
    Ratio,
    /// More bytes in all than `max_extracted_bytes`.
    Extracted,
}

impl Directory {
    /// The first of the limits of `limits` that the directory goes past, with
    /// the reason an extraction of the same members gives for it, and nothing
    /// if it is within all three. Nothing is inflated: sizes are the ones the
    /// directory declares.
    pub fn exceeds(&self, limits: &Limits) -> Option<(DirectoryLimit, LimitHit)> {
        let mut budget = Budget::new(limits.clone());
        for _ in &self.members {
            if let Err(hit) = budget.count_entry() {
                return Some((DirectoryLimit::Members, hit));
            }
        }
        let mut total = 0u64;
        for m in &self.members {
            if let Err(hit) = ratio_guard(m.compressed, m.size, &budget) {
                return Some((DirectoryLimit::Ratio, hit));
            }
            total = total.saturating_add(m.size);
        }
        budget.commit(total);
        if total > limits.max_extracted_bytes {
            return budget
                .reserve()
                .err()
                .map(|hit| (DirectoryLimit::Extracted, hit));
        }
        None
    }
}

/// What [`directory_in_tail`] makes of the last bytes of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TailDirectory {
    Found(Directory),
    /// The reader read before the tail: the bytes from this offset are needed.
    Needs(u64),
    /// Not a ZIP the reader opens.
    NotZip,
}

/// The central directory of a `size`-byte file of which only the last
/// `tail.len()` bytes are known, read by the same reader as every ZIP. A read
/// before the tail fails, and when the reader then fails, the first offset
/// it could not read is returned for the caller to fetch.
pub fn directory_in_tail(tail: &[u8], size: u64) -> TailDirectory {
    let Some(start) = size.checked_sub(tail.len() as u64) else {
        return TailDirectory::NotZip;
    };
    let missed = std::rc::Rc::new(std::cell::Cell::new(None));
    let mut reader = TailReader {
        tail,
        start,
        size,
        pos: 0,
        missed: missed.clone(),
    };
    let Ok(dir) = zip_dir::open(&mut reader) else {
        return missed
            .get()
            .map_or(TailDirectory::NotZip, TailDirectory::Needs);
    };
    let members = dir
        .entries
        .iter()
        .map(|e| DirectoryMember {
            name: entry_name(&e.name),
            size: e.size,
            compressed: e.compressed,
            header: e.header,
        })
        .collect();
    let end = tail_end(
        tail,
        start,
        Opened {
            dir_start: dir.start,
            archive_start: dir.archive_start,
            entries: dir.entries.len() as u64,
            comment: &dir.comment,
        },
    );
    TailDirectory::Found(Directory { members, end })
}

/// The name of a member of an opened directory, as its bytes give it.
fn entry_name(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw).into_owned()
}

/// The member names of the central directory of `src`, read as `walk` opens
/// it; `None` when the reader opens none.
pub fn member_names(src: &dyn crate::source::ByteSource) -> Option<Vec<String>> {
    let dir = zip_dir::open(&mut crate::source::Reader::new(src)).ok()?;
    Some(dir.entries.iter().map(|e| entry_name(&e.name)).collect())
}

/// The names of the local headers of `src` that `keep` wants, each header
/// found and judged as the walk finds the members of a ZIP whose central
/// directory will not open.
pub fn local_names(
    src: &dyn crate::source::ByteSource,
    keep: &dyn Fn(&str) -> bool,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(off) = src.find(b"PK\x03\x04", at, src.len()) {
        at = off + 4;
        let rest = src.window(off, LFH_LEN + MAX_NAME);
        if !plausible_header_at(&rest, src.len() - off) {
            continue;
        }
        let len = usize::from(u16::from_le_bytes([rest[26], rest[27]]));
        let name = String::from_utf8_lossy(&rest[LFH_LEN..LFH_LEN + len]);
        if keep(&name) {
            out.push(name.into_owned());
        }
    }
    out
}

/// What the reader made of a directory.
#[derive(Clone, Copy)]
struct Opened<'a> {
    /// Where the central directory begins.
    dir_start: u64,
    /// Where the archive begins: the offsets in its records count from it.
    archive_start: u64,
    entries: u64,
    comment: &'a [u8],
}

/// Where the end record of the directory the reader took ends.
///
/// The reader keeps the last end record whose directory it can read, so the
/// record it used is the last one that says what it found: its comment, its
/// number of entries and where the directory begins, in the record itself or
/// in the ZIP64 end record its locator names. That record gives an end when
/// the directory runs up to it (up to the ZIP64 end record, which runs up to
/// its locator). A later record that says something else, however well formed,
/// is not the one the reader used. A directory with repeated names holds fewer
/// members than its record counts, and gives no end.
fn tail_end(tail: &[u8], start: u64, opened: Opened<'_>) -> Option<u64> {
    const EOCD_LEN: usize = 22;
    const LOCATOR_LEN: usize = Zip64Locator::LEN;
    let Opened {
        dir_start,
        archive_start,
        entries,
        comment,
    } = opened;
    // A record puts the directory where the reader found it, ending at `end`.
    let directory = |offset: u64, length: u64, end: u64| {
        archive_start.checked_add(offset) == Some(dir_start)
            && dir_start.checked_add(length) == Some(end)
    };
    // The ZIP64 end record the locator before the end record at `p` names.
    let zip64_agrees = |p: usize| -> bool {
        let Some(locator) = p
            .checked_sub(LOCATOR_LEN)
            .and_then(|from| tail.get(from..p))
            .and_then(Zip64Locator::parse)
        else {
            return false;
        };
        let Some(rec_at) = archive_start.checked_add(locator.offset) else {
            return false;
        };
        let Some(i) = rec_at
            .checked_sub(start)
            .and_then(|i| usize::try_from(i).ok())
        else {
            return false;
        };
        let Some(rec) = tail.get(i..).and_then(Zip64End::parse) else {
            return false;
        };
        rec.entries == entries
            && directory(rec.offset, rec.size, rec_at)
            && rec_at
                .checked_add(12)
                .and_then(|e| e.checked_add(rec.record_size))
                == Some(start + (p - LOCATOR_LEN) as u64)
    };
    for rec in end_records(tail, start) {
        let p = (rec.at - start) as usize;
        let n = usize::from(rec.comment);
        if tail.get(p + EOCD_LEN..p + EOCD_LEN + n) != Some(comment) {
            continue;
        }
        let classic = u64::from(rec.entries) == entries
            && directory(u64::from(rec.offset), u64::from(rec.size), rec.at);
        if classic || zip64_agrees(p) {
            return Some(rec.at + (EOCD_LEN + n) as u64);
        }
    }
    None
}

/// The last bytes of a file, read as the whole of it: a read before them
/// fails and records where.
#[derive(Clone)]
struct TailReader<'a> {
    tail: &'a [u8],
    start: u64,
    size: u64,
    pos: u64,
    missed: std::rc::Rc<std::cell::Cell<Option<u64>>>,
}

impl Read for TailReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() || self.pos >= self.size {
            return Ok(0);
        }
        if self.pos < self.start {
            if self.missed.get().is_none() {
                self.missed.set(Some(self.pos));
            }
            return Err(std::io::Error::other("bytes before the tail are not held"));
        }
        let from = (self.pos - self.start) as usize;
        let n = buf.len().min(self.tail.len() - from);
        buf[..n].copy_from_slice(&self.tail[from..from + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for TailReader<'_> {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
        let pos = match to {
            std::io::SeekFrom::Start(n) => Some(n),
            std::io::SeekFrom::End(d) => self.size.checked_add_signed(d),
            std::io::SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        };
        self.pos = pos.ok_or(std::io::ErrorKind::InvalidInput)?;
        Ok(self.pos)
    }
}

/// A ZIP whose central directory will not open: the members its local headers
/// give. `walk` reads the others, and the members a readable directory leaves
/// out (`hidden_members`).
pub(crate) fn extract_zip(data: &[u8], budget: &mut Budget, visit: Sink) -> crate::Extracted {
    scan_orphan_locals(data, budget, visit)
}

/// The members the local file headers of `data` give (APPNOTE 4.3.7), its
/// central directory not opening.
fn scan_orphan_locals(data: &[u8], budget: &mut Budget, visit: Sink) -> crate::Extracted {
    // No separate cap on the number of orphans: `parse_local_member` charges
    // each one to `budget.count_entry()`, so the archive-wide `max_members` limit
    // bounds this the same way it bounds the central-directory path, and
    // exceeding it raises `LimitHit` (→ `LIMITS-EXCEEDED`) rather than quietly
    // leaving the rest of the members unscanned. An arbitrary cap here would
    // silently truncate: a damaged JAR with a few hundred members is ordinary.
    let (mut pos, mut searched, mut next) = (0usize, 0u64, 0u64);
    while pos + LFH_LEN <= data.len() {
        let Some(rel) = memfind(&data[pos..], b"PK\x03\x04") else {
            break;
        };
        let off = pos + rel;
        pos = off + 4;
        // Only structurally credible headers count as members: `PK\x03\x04` is
        // four bytes and occurs by chance, and treating a chance hit as a member
        // would report ordinary files unscannable.
        if !is_local_header(&data, off, &mut next) {
            continue;
        }
        for entry in parse_local_member(data, off, true, &mut searched, budget)? {
            // The members are gone past by the time the manifest is found, so
            // its encrypted ones are said once, on their own.
            let encrypted = entry.name == ODF_MANIFEST && !odf_encrypted(&entry.data).is_empty();
            if let Some(r) = visit(entry, budget) {
                return Ok(Some(r));
            }
            if encrypted {
                let marker = Entry::unsupported(ODF_MANIFEST.into(), 0, true, ODF_ENCRYPTED);
                if let Some(r) = visit(marker, budget) {
                    return Ok(Some(r));
                }
            }
        }
    }
    Ok(None)
}

/// Byte length of a ZIP local file header before the name/extra fields
/// (APPNOTE 4.3.7).
pub(crate) const LFH_LEN: usize = 30;

/// Whether the file holds a local header's signature and its fixed part at `at`.
fn has_local_signature(src: &dyn crate::source::ByteSource, at: u64) -> bool {
    let h = src.window(crate::bytes::to_usize(at), LFH_LEN);
    h.len() == LFH_LEN && h.starts_with(b"PK\x03\x04")
}

/// ZIP compression methods defined by APPNOTE 4.4.5. Used as a plausibility
/// signal, so it lists methods exav cannot decode as well as those it can.
const KNOWN_METHODS: &[u16] = &[
    0, 1, 2, 3, 4, 5, 6, 8, 9, 10, 12, 14, 16, 18, 19, 93, 95, 96, 97, 98, 99,
];

/// Flag bits APPNOTE 4.4.4 leaves unused or reserved (7-10, 12, 14, 15). A real
/// writer leaves them clear, so a hit that sets one is almost certainly noise.
const RESERVED_FLAG_BITS: u16 = 0b1101_0111_1000_0000;

/// How many local file records in this ZIP **overlap** another one.
///
/// A well-formed ZIP lays its local records out end to end. Overlapping records
/// are a parser-confusion technique: two readers disagree about where a member
/// starts, so the archive shows one file to the scanner and a different one to
/// the tool that opens it. ClamAV alerts on this
/// (`Heuristics.Zip.OverlappingFiles`) and it is on by default there.
///
/// Only records whose extent is *known* are counted. A member using a trailing
/// data descriptor declares its compressed size as zero in the header, so its
/// end is not knowable until the stream is walked: counting those would
/// invent overlaps on ordinary streamed archives.
pub fn overlapping_local_records(data: &dyn crate::source::ByteSource) -> usize {
    /// Bit 3: sizes are deferred to a trailing data descriptor.
    const FLAG_DATA_DESCRIPTOR: u16 = 0x0008;
    /// Bound the scan so a hostile file cannot make this quadratic-expensive.
    const MAX_RECORDS: usize = 4096;

    // Only records THIS archive declares are candidates. The technique being
    // detected needs two readers to disagree about the same archive, which needs
    // both records to be reachable from its central directory, so a byte
    // sequence that is not declared here cannot be half of the confusion.
    //
    // Scanning the whole file instead reports ordinary build output as an attack.
    // A nested archive stored uncompressed (method 0) puts its own local headers
    // physically inside the outer member's extent, and every one then looks like
    // a top-level record overlapping its neighbour. That is how Android app
    // bundles and shaded JARs are built: `assets/base.apk`, `META-INF/jars/*.jar`
    // and an embedded `python-3.10.11-embed-win32.zip` all measured 6 to 794
    // "overlaps" against a threshold of 5, on files that are entirely benign.
    //
    // With NO central directory there is nothing to filter against, so every
    // plausible header is a candidate as before. That is the safe way round: the
    // false positives all come from ordinary archives, which by construction have
    // a readable central directory (a jar, apk or xlsx without one would not open
    // in the tool that produced it), while a bare pile of local records carrying
    // no directory is not something a normal writer emits.
    let declared: Option<std::collections::HashSet<usize>> =
        zip_dir::open(&mut crate::source::Reader::new(data))
            .ok()
            .map(|dir| {
                dir.entries
                    .iter()
                    .filter(|e| has_local_signature(data, e.header))
                    .map(|e| crate::bytes::to_usize(e.header))
                    .collect()
            });

    let mut extents: Vec<(usize, usize)> = Vec::new();
    let mut pos = 0usize;
    while pos + LFH_LEN <= data.len() && extents.len() < MAX_RECORDS {
        let Some(off) = data.find(b"PK\x03\x04", pos, data.len()) else {
            break;
        };
        pos = off + 4;
        if declared.as_ref().is_some_and(|d| !d.contains(&off)) {
            continue;
        }
        // The header and its name: all `plausible_header_at` reads.
        let h = data.window(off, LFH_LEN + MAX_NAME);
        if !plausible_header_at(&h, data.len() - off) {
            continue;
        }
        let h = &h[..LFH_LEN];
        let flags = u16::from_le_bytes([h[6], h[7]]);
        if flags & FLAG_DATA_DESCRIPTOR != 0 {
            continue; // extent unknown by construction
        }
        let comp = u32::from_le_bytes([h[18], h[19], h[20], h[21]]) as usize;
        let name_len = u16::from_le_bytes([h[26], h[27]]) as usize;
        let extra_len = u16::from_le_bytes([h[28], h[29]]) as usize;
        let Some(end) = LFH_LEN
            .checked_add(name_len)
            .and_then(|n| n.checked_add(extra_len))
            .and_then(|n| n.checked_add(comp))
            .and_then(|n| off.checked_add(n))
        else {
            continue;
        };
        if end > data.len() || end <= off {
            continue;
        }
        extents.push((off, end));
    }

    // Sort by start, then count records that begin before the previous one ends.
    extents.sort_unstable();
    let mut overlapping = 0usize;
    let mut furthest_end = 0usize;
    for (start, end) in extents {
        if start < furthest_end {
            overlapping += 1;
        }
        furthest_end = furthest_end.max(end);
    }
    overlapping
}

/// Whether `data` holds a ZIP with a consistent central directory: an
/// end-of-central-directory record, and every directory entry pointing at a
/// local header with the same name. Offsets may count from the archive or from
/// an earlier start, as they do in an archive appended to another file. ZIP64
/// is not followed, so answers `false`.
pub fn directory_is_consistent(data: &[u8]) -> bool {
    let u16_at = |p: usize| {
        crate::bytes::at(data, p, 2).map(|b| usize::from(u16::from_le_bytes([b[0], b[1]])))
    };
    let tail = data
        .len()
        .saturating_sub(EndRecord::LEN + usize::from(u16::MAX));
    let Some(end) = end_records(&data[tail..], tail as u64).next() else {
        return false;
    };
    if !end.has_directory() {
        return false;
    }
    let eocd = end.at as usize;
    let entries = usize::from(end.entries);
    let Some(cd_start) = end
        .directory_start()
        .and_then(|start| usize::try_from(start).ok())
    else {
        return false;
    };
    // Where offset 0 of the archive's own numbering sits in `data`: before it,
    // when the file lost the start of its archive.
    let base = cd_start as i64 - i64::from(end.offset);
    let mut p = cd_start;
    for _ in 0..entries {
        let Some(head) = data.get(p..).and_then(zip_dir::Header::parse) else {
            return false;
        };
        let n = head.name_len;
        let Some(name) = crate::bytes::at(data, p + zip_dir::Header::LEN, n) else {
            return false;
        };
        let Ok(lo) = usize::try_from(base + i64::from(head.local)) else {
            return false;
        };
        if crate::bytes::at(data, lo, 4) != Some(b"PK\x03\x04")
            || u16_at(lo + 26) != Some(n)
            || crate::bytes::at(data, lo + LFH_LEN, n) != Some(name)
        {
            return false;
        }
        p += zip_dir::Header::LEN + head.variable_len();
    }
    p == eocd
}

/// Does the `PK\x03\x04` at `off` look like a genuine local file header rather
/// than a chance byte sequence? Checks the fields a real writer must fill in
/// consistently; deliberately strict, because every false positive here becomes
/// a spurious `UNSCANNABLE` on an otherwise ordinary file.
fn plausible_local_header(data: &[u8], off: usize) -> bool {
    data.get(off..)
        .is_some_and(|rest| plausible_header_at(rest, rest.len()))
}

/// Whether the `PK\x03\x04` at `off` of an archive read by its local headers is
/// one: by its place, or else by its fields ([`plausible_header_at`]). It is by
/// its place at the start of the archive, where the member before it ended
/// (`next`, moved to the end of this one) and behind a data descriptor: readers
/// of a stream take the member there whatever its version, flags and name. Its
/// method and name still have to agree ([`method_or_name`]).
fn is_local_header(src: &dyn crate::source::ByteSource, off: usize, next: &mut u64) -> bool {
    let head = src.window(off, LFH_LEN);
    let Some(head) = head.first_chunk::<LFH_LEN>() else {
        return false;
    };
    let len_at = |i: usize| usize::from(u16::from_le_bytes([head[i], head[i + 1]]));
    let extra_at = off + LFH_LEN + len_at(26);
    let start = extra_at + len_at(28);
    // With sizes of 4 bytes, or of 8.
    let behind_descriptor = || {
        [16, 24].into_iter().any(|back| {
            off.checked_sub(back)
                .is_some_and(|at| *src.window(at, 4) == *b"PK\x07\x08")
        })
    };
    let method = u16::from_le_bytes([head[8], head[9]]);
    let in_place = start <= src.len()
        && (off as u64 == *next || behind_descriptor())
        && method_or_name(method, &src.window(off + LFH_LEN, len_at(26)));
    if !in_place && !plausible_header_at(&src.window(off, LFH_LEN + MAX_NAME), src.len() - off) {
        return false;
    }
    let (comp, ..) = local_sizes(head, &src.window(extra_at, len_at(28)));
    *next = (start as u64).saturating_add(comp);
    true
}

/// Whether the local header at `off` has a name without control characters.
/// Asked of a signature met in other bytes: a program that reads ZIPs holds it
/// in its code, and what follows it there passes for a header by its place.
fn names_a_file(src: &dyn crate::source::ByteSource, off: usize) -> bool {
    let len = src.window(off + 26, 2);
    let len = len
        .first_chunk::<2>()
        .map_or(0, |b| usize::from(u16::from_le_bytes(*b)));
    let name = src.window(off + LFH_LEN, len.min(MAX_NAME));
    (1..=MAX_NAME).contains(&len) && name.len() == len && !name.iter().any(|b| b.is_ascii_control())
}

/// Longest local-header name taken for a real one.
const MAX_NAME: usize = 4096;

/// [`plausible_local_header`] given `rest`, the bytes from the header on (at
/// least `LFH_LEN + MAX_NAME` of them, or up to the end of the archive), and
/// `left`, how many bytes the archive holds from the header on.
fn plausible_header_at(rest: &[u8], left: usize) -> bool {
    let Some(h) = rest.get(..LFH_LEN) else {
        return false;
    };
    let version = u16::from_le_bytes([h[4], h[5]]);
    let flags = u16::from_le_bytes([h[6], h[7]]);
    let method = u16::from_le_bytes([h[8], h[9]]);
    let name_len = u16::from_le_bytes([h[26], h[27]]) as usize;
    let extra_len = u16::from_le_bytes([h[28], h[29]]) as usize;
    // "Version needed to extract" is a spec version ×10; 6.3 is the current top.
    if version > 63 {
        return false;
    }
    if flags & RESERVED_FLAG_BITS != 0 {
        return false;
    }
    // A path, not arbitrary bytes: non-empty, within the APPNOTE limit, present
    // in the file, and free of NULs (which no ZIP path may contain).
    if name_len == 0 || name_len > MAX_NAME {
        return false;
    }
    let Some(name) = crate::bytes::at(rest, LFH_LEN, name_len) else {
        return false;
    };
    if name.contains(&0) {
        return false;
    }
    method_or_name(method, name) && left >= LFH_LEN + name_len + extra_len
}

/// Whether a local header's method is one APPNOTE has, or its name a readable
/// path. An unknown method is not disqualifying: the member would be dropped
/// without a word. A chance `PK\x03\x04` is not followed by a readable path,
/// and [`parse_local_member`] reports a member of an unknown method.
fn method_or_name(method: u16, name: &[u8]) -> bool {
    KNOWN_METHODS.contains(&method)
        || std::str::from_utf8(name).is_ok_and(|s| !s.chars().any(char::is_control))
}

/// Find the first occurrence of `needle` in `hay`.
fn memfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(hay, needle)
}

/// CRC-32 (IEEE), as ZIP records it.
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(data);
    crc.sum()
}

/// Charge the scan budget for the part of `start..end` that was read before,
/// `read` being how far earlier reads went. Local headers and directory entries
/// can name the same bytes any number of times.
fn charge_again(read: &mut u64, start: u64, end: u64, budget: &mut Budget) -> Result<(), LimitHit> {
    let again = end.min(*read).saturating_sub(start);
    *read = end.max(*read);
    budget.charge_scan(again)
}

/// Whether the stored bytes of a member whose "encrypted" bit is set decode as
/// cleartext, by the CRC-32 its header declares. Android ignores the bit, and
/// APK packers set it on members that are not encrypted.
///
/// A guess: the header's writer chose the CRC. It decides that the bytes are
/// scanned as they are, never that the member goes unreported.
fn encryption_flag_is_a_lie(
    data: &[u8],
    data_start: usize,
    comp: usize,
    method: u16,
    flags: u16,
    crc: u32,
    budget: &mut Budget,
) -> Result<bool, LimitHit> {
    // Bit 3 puts the real CRC in a trailing data descriptor, leaving this field
    // zero: nothing to check against, so the flag stands.
    if flags & 0x08 != 0 || crc == 0 {
        return Ok(false);
    }
    // The probe decodes before any budget is reserved, so bound it by the
    // buffer limit (`--max-object-bytes`). A member larger than this is
    // reported as encrypted and not scanned.
    let max = budget.limits().max_buffer_bytes;
    if comp as u64 > max {
        return Ok(false);
    }
    let Some(raw) = crate::bytes::at(data, data_start, comp) else {
        return Ok(false);
    };
    let (read, lie) = match method {
        0 => (raw.len(), crc32_ieee(raw) == crc),
        8 => match bounded_read_salvage(crate::inflate::Inflate::new(raw), max, true) {
            Ok(s) => (s.data.len(), !s.over_cap && crc32_ieee(&s.data) == crc),
            Err(_) => return Ok(false),
        },
        // Anything else we would not decode even in the clear.
        _ => return Ok(false),
    };
    // Bytes taken for the member's are charged when they are scanned.
    if !lie {
        budget.charge_scan(read as u64)?;
    }
    Ok(lie)
}

/// The stored bytes of a member flagged encrypted, decoded as cleartext, when
/// that reading matches the CRC-32 the member's header declares.
///
/// The writer chose that CRC, so this is content to scan as well as what the
/// passwords give, and the member is still encrypted.
///
/// Not gated on `decrypt`: no cipher is involved.
pub(crate) fn cleartext_despite_flag(
    enc: &EncryptedMember,
    crc: u32,
    budget: &mut Budget,
) -> Result<Option<Vec<u8>>, LimitHit> {
    // A real AES member carries the 0x9901 extra field, which no cleartext
    // member has any reason to; and with no CRC there is nothing to check.
    if crc == 0 || enc.aes_strength.is_some() {
        return Ok(None);
    }
    let plain = match enc.method {
        0 => enc.raw.clone(),
        8 => {
            let cap = budget.reserve()?;
            let inflate = crate::inflate::Inflate::new(&enc.raw[..]);
            let Ok(s) = bounded_read_salvage(inflate, cap, true) else {
                return Ok(None);
            };
            if s.over_cap {
                let spent = s.data.len() as u64;
                budget.over_cap(cap, spent, format_args!("encrypted zip member"))?;
                return Ok(None);
            }
            if s.undecoded || s.cut_short {
                budget.charge_scan(s.data.len() as u64)?;
                return Ok(None);
            }
            s.data
        }
        _ => return Ok(None),
    };
    if crc32_ieee(&plain) != crc {
        budget.charge_scan(plain.len() as u64)?;
        return Ok(None);
    }
    Ok(Some(plain))
}

/// Parse one Local File Header at `off` (already vetted by
/// [`plausible_local_header`] or [`is_local_header`]) and extract its member.
///
/// A member this function cannot decode is reported as an
/// [`Entry::unsupported`], never dropped: the header is credible, so the bytes
/// *are* a member the target will extract, and omitting it would let the file be
/// reported clean on a scan that never looked inside it. None is returned only
/// for a directory entry, which carries no content by definition, and more than
/// one where a password gives several readings of an encrypted one.
///
/// `at_input_end` says the end of `data` is the end of the input, not of a
/// span with more of the file after it. `searched` is how far the members of
/// `data` before this one had it read ([`charge_again`]), 0 for the first.
fn parse_local_member(
    data: &[u8],
    off: usize,
    at_input_end: bool,
    searched: &mut u64,
    budget: &mut Budget,
) -> Result<Vec<Entry>, LimitHit> {
    #[cfg(feature = "decrypt")]
    if let Some(found) = open_local_member(data, off, searched, budget)? {
        return Ok(found);
    }
    Ok(
        read_local_member(data, off, at_input_end, searched, budget)?
            .into_iter()
            .collect(),
    )
}

/// [`data_descriptor`] for the member of `data` whose bytes start at `start`,
/// what earlier searches went over charged again.
fn find_descriptor(
    data: &[u8],
    start: usize,
    zip64: bool,
    searched: &mut u64,
    budget: &mut Budget,
) -> Result<Option<(u64, u64)>, LimitHit> {
    let found = data_descriptor(data.get(start..).unwrap_or(&[]), zip64);
    let end = found.map_or(data.len() as u64, |(comp, _)| {
        (start as u64).saturating_add(comp)
    });
    charge_again(searched, start as u64, end, budget)?;
    Ok(found)
}

/// The readings of the encrypted member whose local header is at `off` that a
/// password gives, as [`walk_encrypted`] takes the listed ones. `None` for a
/// member that is not encrypted, whose bytes are cleartext whatever it says,
/// or that no password opens.
#[cfg(feature = "decrypt")]
fn open_local_member(
    data: &[u8],
    off: usize,
    searched: &mut u64,
    budget: &mut Budget,
) -> Result<Option<Vec<Entry>>, LimitHit> {
    let Some(h) = crate::bytes::at(data, off, LFH_LEN) else {
        return Ok(None);
    };
    let le16 = |at: usize| u16::from_le_bytes([h[at], h[at + 1]]);
    let flags = le16(6);
    if flags & 0x01 == 0 {
        return Ok(None);
    }
    let method = le16(8);
    let (name_len, extra_len) = (usize::from(le16(26)), usize::from(le16(28)));
    let data_start = off + LFH_LEN + name_len + extra_len;
    let extra = data
        .get(off + LFH_LEN + name_len..data_start)
        .unwrap_or(&[]);
    let (mut comp, _, zip64) = local_sizes(h, extra);
    let mut crc = u32::from_le_bytes([h[14], h[15], h[16], h[17]]);
    let tail = data.get(data_start..).unwrap_or(&[]);
    if flags & 0x08 != 0
        && comp == 0
        && let Some((c, _)) = find_descriptor(data, data_start, zip64, searched, budget)?
    {
        comp = c;
    }
    let Some(raw) = usize::try_from(comp).ok().and_then(|c| tail.get(..c)) else {
        return Ok(None);
    };
    let max = budget.limits().max_buffer_bytes;
    let probe = usize::try_from(comp).unwrap_or(usize::MAX);
    if comp == 0
        || comp > max
        || encryption_flag_is_a_lie(data, data_start, probe, method, flags, crc, budget)?
    {
        return Ok(None);
    }
    let data_end = (data_start as u64).saturating_add(comp);
    charge_again(searched, data_start as u64, data_end, budget)?;
    // The CRC-32 a data descriptor holds, behind its optional signature.
    if flags & 0x08 != 0 && crc == 0 {
        let after = &tail[raw.len()..];
        let after = after.strip_prefix(b"PK\x07\x08").unwrap_or(after);
        if let Some(c) = after.first_chunk::<4>() {
            crc = u32::from_le_bytes(*c);
        }
    }
    let aes = (method == 99)
        .then(|| extra_field(extra, 0x9901))
        .flatten()
        .filter(|b| b.len() >= 7)
        .map(|b| (b[4], u16::from_le_bytes([b[5], b[6]])));
    let enc = EncryptedMember {
        raw: raw.to_vec(),
        aes_strength: aes.map(|a| a.0),
        method: match aes {
            Some((_, m)) => m,
            None if matches!(method, 0 | 8) => method,
            None => 0xffff,
        },
        dos_time_hi: h[11],
    };
    let name =
        String::from_utf8_lossy(crate::bytes::at(data, off + LFH_LEN, name_len).unwrap_or(&[]))
            .into_owned();
    let entry = |plain: Vec<u8>, unsupported: Option<&'static str>| Entry {
        name: name.clone(),
        comp_size: comp,
        data: plain,
        encrypted: true,
        unsupported,
        ..Entry::default()
    };
    Ok(match decrypt_zip_member(&enc, crc, budget)? {
        Decrypted::Plain(plain) => {
            budget.count_entry()?;
            budget.commit(plain.len() as u64);
            Some(vec![entry(plain, None)])
        }
        Decrypted::Unconfirmed(plains) => {
            let mut out: Vec<Entry> = Vec::new();
            for plain in plains {
                budget.count_entry()?;
                let mut reading = match enc.aes_strength {
                    Some(_) => entry(plain, Some(AES_UNREAD_METHOD))
                        .of_kind(crate::tree::ReasonKind::NotExtracted),
                    None => entry(plain, Some(ENCRYPTED_ORPHAN)),
                };
                reading.same_member = !out.is_empty();
                out.push(reading);
            }
            Some(out)
        }
        Decrypted::Stopped => {
            budget.count_entry()?;
            Some(vec![
                entry(Vec::new(), Some(ZIP_KDF_STOPPED))
                    .of_kind(crate::tree::ReasonKind::KDF_BOUND),
            ])
        }
        Decrypted::Locked | Decrypted::Over => None,
    })
}

/// [`parse_local_member`] without its passwords.
fn read_local_member(
    data: &[u8],
    off: usize,
    at_input_end: bool,
    searched: &mut u64,
    budget: &mut Budget,
) -> Result<Option<Entry>, LimitHit> {
    let h = match crate::bytes::at(data, off, LFH_LEN) {
        Some(h) => h,
        None => return Ok(None),
    };
    let flags = u16::from_le_bytes([h[6], h[7]]);
    let method = u16::from_le_bytes([h[8], h[9]]);
    let name_len = u16::from_le_bytes([h[26], h[27]]) as usize;
    let extra_len = u16::from_le_bytes([h[28], h[29]]) as usize;
    let name =
        String::from_utf8_lossy(crate::bytes::at(data, off + LFH_LEN, name_len).unwrap_or(&[]))
            .into_owned();
    let data_start = off + LFH_LEN + name_len + extra_len;
    let extra = data
        .get(off + LFH_LEN + name_len..data_start)
        .unwrap_or(&[]);
    let (comp, usz, zip64) = local_sizes(h, extra);

    if is_local_directory(
        name.as_bytes(),
        comp,
        flags,
        method,
        data.get(data_start..).unwrap_or(&[]),
    ) {
        return Ok(None);
    }

    let report = |reason: &'static str, encrypted: bool, budget: &mut Budget| {
        budget.count_entry()?;
        Ok(Some(Entry::unsupported(
            name.clone(),
            comp,
            encrypted,
            reason,
        )))
    };

    // Bit 0: the member is encrypted, and reported so. Android's ZIP reader
    // ignores the bit, so where the stored bytes read as cleartext they are
    // scanned too.
    let encrypted = flags & 0x01 != 0;
    if encrypted {
        let crc = u32::from_le_bytes([h[14], h[15], h[16], h[17]]);
        let probe = usize::try_from(comp).unwrap_or(usize::MAX);
        if !encryption_flag_is_a_lie(data, data_start, probe, method, flags, crc, budget)? {
            return report(ENCRYPTED_ORPHAN, true, budget);
        }
    }
    // Bit 3: the sizes follow the member data, in a data descriptor, and the
    // local header's are zero (APPNOTE 4.4.4). Recover them rather than
    // declining to scan: on a live corpus this was the single largest source
    // of `UNSCANNABLE`, the most content exav was choosing not to look at. An
    // uncompressed size still unknown is `None`, and the codec is decoded to
    // its own end: taking the header's zero would decode nothing, an empty
    // member that looks complete.
    let (comp, usz) = if flags & 0x08 != 0 && (comp == 0 || usz == 0) {
        let tail = data.get(data_start..).unwrap_or(&[]);
        match find_descriptor(data, data_start, zip64, searched, budget)? {
            // Nor is a zero in the descriptor trusted: an 8-byte descriptor
            // behind a header without the ZIP64 field, which APPNOTE requires
            // but a writer can omit, has the compressed size's high half where
            // the 4-byte layout reads the uncompressed size.
            Some((c, u)) => (c, (u != 0).then_some(u)),
            None if comp != 0 => (comp, None),
            None => match self_delimited_extent(tail, method) {
                Some(c) => (c, None),
                None => {
                    return report(
                        "streaming zip member with unrecoverable size (orphan local header)",
                        false,
                        budget,
                    );
                }
            },
        }
    } else {
        (comp, Some(usz))
    };
    // The declared extent can run past the end of `data`: the file is cut
    // short, or the member overlaps what follows it. The bytes present are
    // decoded and scanned. Leaving the member out would leave a compressed
    // prefix nobody decoded.
    let data_start = data_start.min(data.len());
    let end = usize::try_from(comp)
        .ok()
        .and_then(|c| data_start.checked_add(c))
        .filter(|&end| end <= data.len());
    let past_end = end.is_none();
    let raw = &data[data_start..end.unwrap_or(data.len())];
    let read_to = (data_start + raw.len()) as u64;
    charge_again(searched, data_start as u64, read_to, budget)?;
    // The member's data runs to the end of the input: whatever of it a
    // decoder still wanted is absent, and no byte after it went unread.
    let rest_absent = at_input_end && end.is_none_or(|e| e == data.len());
    budget.count_entry()?;
    let cap = budget.reserve()?;
    // What was decoded of the member is charged.
    let over_budget = |budget: &mut Budget, name, spent: usize| {
        budget.commit(spent as u64);
        Ok(Some(Entry::over_limit(
            name,
            comp,
            "orphan zip member exceeds size budget",
        )))
    };
    // Whether a decoder left the member part way: damage, which leaves bytes
    // present undecoded; running out of input with more of the file after
    // the extent, which may be the member's rest; or a decoded size that is
    // not the declared one, past it (no cut does that: a deflate stream
    // damaged part way can decode on to its end without an error) or short
    // of it at the stream's own end.
    let part_way = |s: &crate::Salvaged| {
        let n = s.data.len() as u64;
        s.undecoded
            || (s.cut_short && !rest_absent)
            || usz.is_some_and(|u| n > u || (n < u && !s.cut_short))
    };
    // Said to be larger than its room, all of it in the file: not decoded,
    // nothing charged. A stored member is the bytes it stores, one of a
    // method no specification defines is read as stored, and one the file
    // ends inside is what of it is here, all held to the room below.
    if defined_method(method) && method != 0 && !past_end && usz.is_some_and(|u| u > cap) {
        return over_budget(budget, name, 0);
    }
    let (out, why) = match method {
        // Stored. The deflate arm below already refuses to hand back a prefix;
        // this one clamped to the cap and returned it as a complete member, so
        // an oversized stored orphan was silently truncated. Same treatment.
        0 if raw.len() as u64 > cap => return over_budget(budget, name, 0),
        0 => (raw.to_vec(), None),
        // Declared empty both ways: empty, as in `member_reader`.
        8 if comp == 0 && usz == Some(0) => (Vec::new(), None),
        8 => {
            // Salvage the bytes decoded before any corruption rather than
            // dropping the whole member: this is a best-effort recovery of a
            // malformed archive, and the payload a signature matches may sit in
            // the valid prefix (matching clamd, which scans partial inflate).
            let s = bounded_read_salvage(crate::inflate::Inflate::new(raw), cap, true)
                .map_err(|e| LimitHit::corrupt(format!("orphan zip inflate: {e}")))?;
            // Over the per-member cap. Yield metadata-only rather than the
            // prefix (which would read as a complete member) and rather than
            // aborting, so the remaining orphans are still scanned: the same
            // shape the central-directory path uses for an oversized member.
            if s.over_cap {
                return over_budget(budget, name, s.data.len());
            }
            let why = part_way(&s).then_some(PART_WAY);
            (s.data, why)
        }
        // A method no specification defines: read as Android reads it, stored
        // and its uncompressed size long (see `walk_raw_decode`), as far as
        // the file goes.
        m if !defined_method(m) => {
            let len = usize::try_from(usz.unwrap_or(comp)).unwrap_or(usize::MAX);
            let end = data_start.saturating_add(len);
            let present = &data[data_start..end.min(data.len())];
            if present.len() as u64 > cap {
                return over_budget(budget, name, 0);
            }
            let crc = u32::from_le_bytes([h[14], h[15], h[16], h[17]]);
            let other = usz.is_some_and(|u| u != comp) && crc32_ieee(present) != crc;
            let why = (end > data.len() && !at_input_end)
                .then_some(PAST_END)
                .or(other.then_some(UNDEFINED_METHOD));
            (present.to_vec(), why)
        }
        // Exav's own decoders, salvaging as the deflate arm does.
        _ => match raw_decoder(method, raw, flags, usz, cap) {
            Ok(r) => {
                // Every stream of a bzip2 member, as the walk reads it.
                #[cfg(feature = "bzip2")]
                let r = match method {
                    12 => super::bzip2::content_reader(&raw),
                    _ => r,
                };
                let s = bounded_read_salvage(r, cap, true)
                    .map_err(|e| LimitHit::corrupt(format!("orphan zip decode: {e}")))?;
                if s.over_cap {
                    return over_budget(budget, name, s.data.len());
                }
                let why = part_way(&s).then_some(PART_WAY);
                (s.data, why)
            }
            Err(RawRefusal::TooBig) => return over_budget(budget, name, 0),
            // Cut inside the codec's header: no byte of the stream is here.
            Err(RawRefusal::Truncated) if rest_absent => (Vec::new(), None),
            Err(RawRefusal::Unsupported(_) | RawRefusal::Truncated) => {
                return Ok(Some(
                    Entry::unsupported(
                        name,
                        comp,
                        false,
                        "unsupported zip compression method (orphan local header)",
                    )
                    .of_kind(crate::tree::ReasonKind::Unsupported),
                ));
            }
        },
    };
    budget.commit(out.len() as u64);
    // Past the end of a span, the bytes after it are the file's, unread as
    // this member's. Past the end of the input they are absent.
    let unsupported = if past_end && !at_input_end {
        Some(PAST_END)
    } else {
        why
    };
    Ok(Some(Entry {
        comp_size: comp,
        unsupported: match encrypted {
            true => Some(ENCRYPTED_ORPHAN),
            false => unsupported,
        },
        encrypted,
        name,
        data: out,
        ..Entry::default()
    }))
}

/// The reason of a member marked encrypted that was found by its local header.
const ENCRYPTED_ORPHAN: &str = "encrypted zip member (orphan local header)";

/// Why a ZIP member's entry holds only part of its content.
const PART_WAY: &str =
    "zip member failed to decode part way; the bytes before the failure were scanned";

/// Why an orphan member's entry holds only the bytes of the span it was found
/// in, with more of the file after it.
const PAST_END: &str =
    "zip member runs past the end of the data it was found in; the bytes present were scanned";

/// The bytes of a member in the archive: `compressed` of them from `start`, or
/// as many as the file holds.
fn member_bytes(src: &dyn crate::source::ByteSource, start: u64, compressed: u64) -> impl Read {
    let from = crate::bytes::to_usize(start);
    crate::source::Reader::range(src, from, src.len()).take(compressed)
}

/// The content of a Stored or Deflated member whose bytes in the archive are
/// `raw`, its CRC-32 checked at the end. `empty` is a deflated member that
/// declares no bytes either way, which is empty and not a stream cut before its
/// first block (Civil 3D writes them; Python's zipfile reads them so).
pub(crate) fn plain_reader<'a>(
    raw: Box<dyn Read + 'a>,
    stored: bool,
    crc: u32,
    empty: bool,
) -> Box<dyn Read + 'a> {
    use crate::inflate::{CrcCheck, Inflate};
    if stored || empty {
        Box::new(CrcCheck::new(raw, crc))
    } else {
        Box::new(CrcCheck::new(Inflate::new(BufReader::new(raw)), crc))
    }
}

/// A local header's `(compressed, uncompressed)` sizes, and whether it has a
/// ZIP64 extended information extra field. A size the header gives as
/// `0xFFFFFFFF` is in that field, uncompressed first (APPNOTE 4.5.3), and the
/// field makes the data descriptor's sizes 8 bytes each (4.3.9.2).
fn local_sizes(h: &[u8], extra: &[u8]) -> (u64, u64, bool) {
    let field = |o: usize| u64::from(u32::from_le_bytes([h[o], h[o + 1], h[o + 2], h[o + 3]]));
    let mut sizes = [field(22), field(18)];
    let Some(body) = extra_field(extra, 0x0001) else {
        return (sizes[1], sizes[0], false);
    };
    let mut values = body.as_chunks::<8>().0.iter();
    for size in sizes.iter_mut().filter(|s| **s == 0xFFFF_FFFF) {
        if let Some(v) = values.next() {
            *size = u64::from_le_bytes(*v);
        }
    }
    (sizes[1], sizes[0], true)
}

/// The `(compressed, uncompressed)` sizes from the data descriptor that ends
/// the member whose data starts `tail` (APPNOTE 4.3.9): `crc(4)`, then the two
/// sizes, 8 bytes each when `zip64`, else 4, after an optional `PK\x07\x08`.
///
/// A descriptor is taken only when its compressed size is the distance from
/// the data's start to it, which a chance match or a later member's
/// descriptor does not satisfy. Signed, it can sit anywhere; unsigned, it must
/// end where the next record starts, or at the end of `tail`.
fn data_descriptor(tail: &[u8], zip64: bool) -> Option<(u64, u64)> {
    let width = if zip64 { 8 } else { 4 };
    let size_at = |at: usize| {
        let b = tail.get(at..at.checked_add(width)?)?;
        let mut v = [0u8; 8];
        v[..width].copy_from_slice(b);
        Some(u64::from_le_bytes(v))
    };
    // The sizes of a descriptor whose CRC-32 is at `crc`, if the member's data
    // ends at `end`.
    let sizes_if_data_ends_at = |crc: usize, end: usize| {
        let comp = size_at(crc + 4)?;
        if comp != end as u64 {
            return None;
        }
        Some((comp, size_at(crc + 4 + width)?))
    };
    let unsigned = |next: usize| {
        let crc = next.checked_sub(4 + 2 * width)?;
        sizes_if_data_ends_at(crc, crc)
    };
    // One pass, so that no more of `tail` is read than up to the descriptor.
    memchr::memmem::find_iter(tail, b"PK")
        .find_map(|p| match tail.get(p + 2..p + 4)? {
            [7, 8] => sizes_if_data_ends_at(p + 4, p),
            // Records that can follow a member: a local header, the central
            // directory, its digital signature, the end record, the ZIP64 end
            // record.
            [3, 4] | [1, 2] | [5, 5] | [5, 6] | [6, 6] => unsigned(p),
            _ => None,
        })
        .or_else(|| unsigned(tail.len()))
}

/// Where the data of a member with no size and no descriptor ends, for a codec
/// that marks its own end: at the next header, or the end of `tail`. `None` for
/// a stored member, or a method no specification defines, which is read as
/// stored: either would take the next header as content.
fn self_delimited_extent(tail: &[u8], method: u16) -> Option<u64> {
    if method == 0 || !defined_method(method) {
        return None;
    }
    let next = [&b"PK\x03\x04"[..], &b"PK\x01\x02"[..], &b"PK\x05\x06"[..]]
        .iter()
        .filter_map(|sig| memfind(tail, sig))
        .min()
        .unwrap_or(tail.len());
    (next > 0).then_some(next as u64)
}

/// The byte ranges between the members the central directory claims, up to the
/// directory itself, and the ranges after its entries: before the end record,
/// and after the record and its comment. Then the starts of the members it
/// claims. The bytes inside the directory are another walk
/// ([`zip_dir::next_inside`]).
///
/// A member the directory omits lies in the space between the ones it names,
/// after the directory, or in the bytes of an entry that a reader which does not
/// know them skips, so those are the only places worth reading. On a
/// well-formed archive, where the members are laid out end to end and the end
/// record ends the file, this is empty and costs nothing.
fn unclaimed_spans(
    dir: &zip_dir::Directory,
    src: &dyn crate::source::ByteSource,
) -> (Vec<(u64, u64)>, std::collections::HashSet<u64>) {
    let cd = dir.start;
    let read = |at: u64, len: usize| {
        usize::try_from(at).map_or_else(|_| Vec::new(), |at| src.window(at, len).into_owned())
    };
    let mut reader = crate::source::Reader::new(src);
    let mut claimed: Vec<(u64, u64)> = Vec::with_capacity(dir.entries.len());
    let mut known = std::collections::HashSet::with_capacity(dir.entries.len());
    for entry in &dir.entries {
        // A local header that does not read claims nothing.
        let Some(data_start) = zip_dir::local_data_start(&mut reader, entry.header) else {
            continue;
        };
        let start = entry.header;
        // A member the local header describes otherwise is read as the
        // local header says too, by the orphan scan: it is not known, and
        // it claims no space, least of all the bytes of another member.
        if !local_header_agrees(&read, start, &entry.name, entry.method, entry.compressed) {
            continue;
        }
        known.insert(start);
        let end = data_start.saturating_add(entry.compressed);
        claimed.push((start, end.min(cd)));
    }
    claimed.sort_unstable();

    let mut gaps = Vec::new();
    // From zero, not from the first claimed member: a member spliced in AHEAD
    // of everything the directory names lies before all of them.
    let mut at = 0u64;
    for (start, end) in claimed {
        if start > at {
            gaps.push((at, start));
        }
        at = at.max(end);
    }
    if cd > at {
        gaps.push((at, cd));
    }
    // The space after the directory: from where its entries end (not from
    // where the end record says it does, which can be anywhere) to the end
    // record, and from the end of that record and its comment to the end of the
    // file.
    if dir.record > dir.entries_end {
        gaps.push((dir.entries_end, dir.record));
    }
    let after = dir.record_end();
    if (src.len() as u64) > after {
        gaps.push((after, src.len() as u64));
    }
    // A local header is 30 bytes; nothing shorter can hold one.
    gaps.retain(|(a, b)| b - a >= LFH_LEN as u64);
    (gaps, known)
}

/// Whether the local header at `start` says of a member what the central
/// directory says: its name, its method, and its compressed size when the
/// header carries one.
///
/// Readers differ in which they believe. The walk decodes with the
/// directory's method and size, and Info-ZIP `unzip` with the local header's, so
/// an archive whose two disagree holds one thing for one and another for the
/// other. `read(offset, len)` returns what is there, short at the end of the
/// input. A header that cannot be read as one is left to the errors the member's
/// own open gives.
fn local_header_agrees(
    read: &dyn Fn(u64, usize) -> Vec<u8>,
    start: u64,
    name_raw: &[u8],
    method: u16,
    comp: u64,
) -> bool {
    let h = read(start, LFH_LEN);
    if h.len() < LFH_LEN || h[..4] != *b"PK\x03\x04" {
        return true;
    }
    let flags = u16::from_le_bytes([h[6], h[7]]);
    if u16::from_le_bytes([h[8], h[9]]) != method {
        return false;
    }
    // The sizes follow the data (bit 3), or are in a ZIP64 field (all ones).
    let local_comp = u32::from_le_bytes([h[18], h[19], h[20], h[21]]);
    if flags & 0x08 == 0 && local_comp != u32::MAX && u64::from(local_comp) != comp {
        return false;
    }
    let name_len = usize::from(u16::from_le_bytes([h[26], h[27]]));
    let extra_len = u64::from(u16::from_le_bytes([h[28], h[29]]));
    let name = read(start + LFH_LEN as u64, name_len);
    if name.len() < name_len {
        return true;
    }
    if comp == 0 {
        let data = start + LFH_LEN as u64 + name_len as u64 + extra_len;
        if unsized_data_follows(flags, method, &read(data, 2)) {
            return false;
        }
    }
    name == name_raw
}

/// Whether the local header at `off` names a member with something to scan:
/// not a directory entry (no data, a name ending in '/'), and readable.
/// Parses the header only; [`parse_local_member`] reads the member.
fn local_header_has_content(data: &[u8], off: usize) -> bool {
    let Some(h) = crate::bytes::at(data, off, LFH_LEN) else {
        return false;
    };
    let name_len = usize::from(u16::from_le_bytes([h[26], h[27]]));
    let extra_len = usize::from(u16::from_le_bytes([h[28], h[29]]));
    let name_end = off + LFH_LEN + name_len;
    let Some(name) = data.get(off + LFH_LEN..name_end) else {
        return false;
    };
    let extra = crate::bytes::at(data, name_end, extra_len).unwrap_or(&[]);
    let (comp, _, _) = local_sizes(h, extra);
    let flags = u16::from_le_bytes([h[6], h[7]]);
    let method = u16::from_le_bytes([h[8], h[9]]);
    let content = data.get(name_end + extra_len..).unwrap_or(&[]);
    !is_local_directory(name, comp, flags, method, content)
}

/// Whether a local header is a directory's: a name ending in '/' and no data,
/// so that leaving it out hides nothing.
fn is_local_directory(name: &[u8], comp: u64, flags: u16, method: u16, content: &[u8]) -> bool {
    name.ends_with(b"/") && comp == 0 && !unsized_data_follows(flags, method, content)
}

/// Whether a local header whose sizes follow its data (bit 3) is followed by
/// data, whatever size it or the directory gives: `content`, what follows the
/// header, is not the empty deflate stream nor the next record. A stored
/// member has no end of its own, so nothing is said of one.
fn unsized_data_follows(flags: u16, method: u16, content: &[u8]) -> bool {
    flags & 0x08 != 0
        && method != 0
        && defined_method(method)
        && !content.is_empty()
        && !content.starts_with(&[3, 0])
        && !content.starts_with(b"PK")
}

/// Where in the unclaimed runs each hidden member's header sits.
///
/// Computed once at `open` from bytes already read, so a listing and an
/// extraction agree about which members exist and in what order.
fn find_orphans(
    unclaimed: &[(u64, Vec<u8>)],
    known: &std::collections::HashSet<u64>,
) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for (span, (start, buf)) in unclaimed.iter().enumerate() {
        let mut at = 0usize;
        while at + LFH_LEN <= buf.len() {
            let Some(rel) = memfind(&buf[at..], b"PK\x03\x04") else {
                break;
            };
            let off = at + rel;
            at = off + 4;
            if known.contains(&(start + off as u64)) {
                continue;
            }
            // `PK\x03\x04` is four bytes and turns up by chance inside
            // compressed data, so only a structurally credible header counts.
            if !plausible_local_header(buf, off) {
                continue;
            }
            if local_header_has_content(buf, off) {
                out.push((span, off));
            }
        }
    }
    out
}

/// Read the given ranges, capped in total by `cap`.
///
/// Runs of bytes the central directory does not claim, each with the absolute
/// offset it starts at.
type UnclaimedRuns = Vec<(u64, Vec<u8>)>;

/// The `bool` is true when the cap stopped the search with ranges still
/// unexamined. It has to be carried out rather than swallowed: a search that
/// stops early and says nothing reports fewer members than the archive holds,
/// which is the same wrong answer as not searching at all.
fn read_spans<R: Read + Seek>(
    reader: &mut R,
    spans: &[(u64, u64)],
    cap: u64,
) -> Result<(UnclaimedRuns, bool), LimitHit> {
    let mut out = Vec::new();
    let mut spent = 0u64;
    for (i, &(start, end)) in spans.iter().enumerate() {
        let want = (end - start).min(cap.saturating_sub(spent));
        if want < LFH_LEN as u64 {
            // Out of budget with ranges left, as against having reached the end
            // of a list whose last entries were too small to hold a header.
            let left = spans[i..].iter().any(|(a, b)| b - a >= LFH_LEN as u64);
            return Ok((out, left));
        }
        spent += want;
        reader
            .seek(std::io::SeekFrom::Start(start))
            .map_err(|e| LimitHit::corrupt(format!("zip: seek: {e}")))?;
        let mut buf = vec![0u8; want as usize];
        let mut got = 0usize;
        while got < buf.len() {
            match reader.read(&mut buf[got..]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) => return Err(LimitHit::corrupt(format!("zip: read: {e}"))),
            }
        }
        buf.truncate(got);
        out.push((start, buf));
    }
    Ok((out, false))
}

/// Walk a ZIP off its source. Only the central directory and the members
/// actually read are fetched. A cleartext member is handed over as a
/// decompressing reader, so a member decompressing to any size is never held.
/// An encrypted member is decrypted whole (decryption needs the full
/// ciphertext), bounded by the buffer limit.
pub(crate) fn walk(
    src: &dyn crate::source::ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    use crate::stream::{Member, MemberMeta, emit_entry, emit_range, emit_stream, whole};
    // A forged or corrupt central directory (a bad CDFH offset in the EOCD,
    // say) makes the seekable walk impossible, but the members' local file
    // headers are still in the file. Fall back to reading the archive whole
    // and the local-header salvage, so a malformed archive still has its
    // members scanned rather than being written off (matching clamd).
    let mut reader = crate::source::Reader::new(src);
    let dir = match zip_dir::open(&mut reader) {
        Ok(d) => d,
        Err(_) => {
            let mut given = false;
            let mut counted =
                |meta: &MemberMeta, content: Option<Member<'_>>, budget: &mut Budget| {
                    given = true;
                    visit(meta, content, budget)
                };
            // An archive too large to hold is gone through once instead.
            let large =
                src.as_slice().is_none() && src.len() as u64 > budget.limits.max_buffer_bytes;
            let out = match large {
                true => walk_locals(src, budget, &mut counted)?,
                false => whole(Format::Zip, src, budget, &mut counted)?,
            };
            if out.is_none() && !given {
                holds_nothing_readable(src)?;
            }
            return Ok(out);
        }
    };
    let odf_encrypted = odf_encrypted_members(src, &mut reader, &dir, budget)?;
    let mut taken = crate::stream::Taken::of(src.len() as u64);
    // A member left unread for a limit is reported after the rest are scanned
    // (`Budget::skip`).
    for (i, entry) in dir.entries.iter().enumerate() {
        budget.count_entry()?;
        // A member whose local header is not there costs only itself.
        // Abandoning the walk here would strand every later member:
        // `hidden_members` skips them as listed, so a payload behind one bad
        // directory pointer would never be scanned.
        //
        // Only a failing source is a budget stop, which aborts the archive and
        // the container holding it. A header that is absent is damage to this
        // archive (`UNSCANNABLE`): an embedded ZIP whose directory points
        // outside the carved slice must not make the whole document
        // `LIMITS-EXCEEDED`, which would skip the scan of its macros.
        let data_start = match zip_dir::local_header(&mut reader, entry.header) {
            Ok(Some(start)) => start,
            Ok(None) => {
                if let Some(t) = visit_unparsed(i, budget, visit) {
                    return Ok(Some(t));
                }
                continue;
            }
            Err(e) => return Err(LimitHit::new(format!("zip entry {i}: i/o error: {e}"))),
        };
        let (name, comp, size, method) = (
            entry.name_text().into_owned(),
            entry.compressed,
            entry.size,
            entry.method,
        );
        let (mtime, mode) = (entry.mtime(), entry.unix_mode());
        let local = local_flags(&src.window(crate::bytes::to_usize(entry.header), 8));
        // `is_dir()` is true purely because the name ends in '/'. A JAR packer
        // buys exactly that: `kingDavid/9.class/` holds a real deflate-compressed
        // class that the JVM loads by name, while every ZIP tool discards it as a
        // folder. Skip only what carries nothing at all: a "directory" with
        // content is content.
        if entry.is_dir() && comp == 0 {
            // Counted toward the file budget above, and handed over only to
            // a caller that makes directories.
            if budget.visit_directories
                && let Some(t) = visit_directory(name, mtime, mode, budget, visit)
            {
                return Ok(Some(t));
            }
            continue;
        }
        let mut meta = MemberMeta {
            name,
            comp_size: comp,
            size: Some(size),
            encrypted: entry.encrypted(),
            zip_local_flags: local,
            mtime,
            mode,
            zip_method: Some(method),
            ..MemberMeta::default()
        };
        taken.take(data_start, comp, budget)?;
        if entry.encrypted() {
            if let Some(t) = walk_encrypted(src, entry, data_start, meta, budget, visit)? {
                return Ok(Some(t));
            }
            continue;
        }
        // The stored bytes are the ciphertext; they are scanned all the same.
        if odf_encrypted.contains(&meta.name) {
            meta.encrypted = true;
            meta.unsupported = Some(ODF_ENCRYPTED);
        }
        // Stored and Deflated are read here. Every other method goes to
        // `walk_raw_decode`, which decodes the raw bytes with exav's own codecs.
        if !matches!(method, 0 | 8) {
            if let Some(t) = walk_raw_decode(src, entry, data_start, meta, budget, visit)? {
                return Ok(Some(t));
            }
            continue;
        }
        let raw = Box::new(member_bytes(src, data_start, comp));
        let mut file = plain_reader(raw, method == 0, entry.crc, comp == 0 && size == 0);
        // A stored member is its bytes in the archive.
        let out = match method {
            0 => emit_range(&mut meta, (data_start, comp), &mut file, budget, visit)?,
            _ => emit_stream(&meta, &mut file, budget, visit)?,
        };
        if let Some(t) = out {
            return Ok(Some(t));
        }
    }
    // Members left out of the central directory while their local headers and
    // data stay in the file, which is what the target extracts.
    let hidden = hidden_members(&dir, src, budget)?;
    if dir.entries.is_empty() && hidden.is_empty() {
        holds_nothing_readable(src)?;
    }
    for entry in hidden {
        if let Some(t) = emit_entry(entry, budget, visit)? {
            return Ok(Some(t));
        }
    }
    Ok(None)
}

/// For an archive that gave no member: one that starts with a local header's
/// signature and no header there was not examined. A header that reads and
/// gives no member is a directory's.
fn holds_nothing_readable(src: &dyn crate::source::ByteSource) -> Result<(), LimitHit> {
    if *src.window(0, 4) == *b"PK\x03\x04" && !is_local_header(src, 0, &mut 0) {
        return Err(LimitHit::corrupt(
            "zip: starts as a ZIP and holds nothing readable".to_string(),
        ));
    }
    Ok(())
}

/// [`scan_orphan_locals`] for an archive too large to hold: each member the
/// local headers give is decoded from the source as the visitor reads it. A
/// deflated member whose size is not known is decoded to its own end; the end
/// of any other is looked for, and one not found is said.
#[inline(never)]
fn walk_locals(
    src: &dyn crate::source::ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let (mut at, mut next) = (0, 0);
    // How far the searches for the ends of members went.
    let mut searched = 0;
    while let Some(off) = src.find(b"PK\x03\x04", at, src.len()) {
        at = off + 4;
        if !is_local_header(src, off, &mut next) {
            continue;
        }
        if let Some(t) = walk_local(src, off, &mut searched, budget, visit)? {
            return Ok(Some(t));
        }
    }
    match src.read_error() {
        Some(e) => Err(LimitHit::corrupt(format!("zip: {e}"))),
        None => Ok(None),
    }
}

/// One member of [`walk_locals`], whose header is at `off`
/// ([`is_local_header`]).
fn walk_local(
    src: &dyn crate::source::ByteSource,
    off: usize,
    searched: &mut u64,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    use crate::stream::{MemberMeta, emit_range, emit_stream};
    let head = src.window(off, LFH_LEN);
    let Some(head) = head.first_chunk::<LFH_LEN>() else {
        return Ok(None);
    };
    let len_at = |i: usize| usize::from(u16::from_le_bytes([head[i], head[i + 1]]));
    let name = src.window(off + LFH_LEN, len_at(26));
    let extra = src.window(off + LFH_LEN + name.len(), len_at(28));
    let start = off + LFH_LEN + name.len() + extra.len();
    let left = src.len().saturating_sub(start) as u64;
    let (comp, size, zip64) = local_sizes(head, &extra);
    let aes = extra_field(&extra, 0x9901)
        .filter(|b| b.len() >= 7)
        .map(|b| (b[4], u16::from_le_bytes([b[5], b[6]])));
    let mut entry = zip_dir::Entry::of_local(head, &name, aes, (comp, size), off as u64);
    if is_local_directory(
        &name,
        comp,
        entry.flags,
        entry.method,
        &src.window(start, 2),
    ) {
        return Ok(None);
    }
    budget.count_entry()?;
    let mut meta = MemberMeta {
        name: entry.name_text().into_owned(),
        comp_size: comp,
        encrypted: entry.encrypted(),
        zip_local_flags: Some(entry.flags),
        mtime: entry.mtime(),
        zip_method: Some(entry.method),
        ..MemberMeta::default()
    };

    // Bit 3: the sizes and the checksum follow the data.
    let mut known = true;
    let mut crc = Some(entry.crc).filter(|&crc| crc != 0 || entry.flags & 0x08 == 0);
    if entry.flags & 0x08 != 0 && (comp == 0 || size == 0) {
        let own_end = entry.method == 8 && !entry.encrypted();
        let found = match own_end {
            true => None,
            false => signed_descriptor(src, start, zip64, searched, budget)?,
        };
        crc = found.map(|(crc, ..)| crc);
        if let Some((crc, comp, size)) = found {
            (entry.crc, entry.compressed, entry.size) = (crc, comp, size);
        } else if own_end {
            known = comp != 0;
            entry.compressed = if known { comp } else { left };
        } else {
            meta.unsupported = Some("streaming zip member with unrecoverable size");
            return Ok(visit(&meta, None, budget));
        }
        meta.comp_size = entry.compressed;
    }
    if crc.is_some() {
        meta.size = Some(entry.size);
    }
    let data_start = start as u64;
    if entry.encrypted() {
        let end = data_start.saturating_add(entry.compressed);
        charge_again(searched, data_start, end, budget)?;
        return walk_encrypted(src, &entry, data_start, meta, budget, visit);
    }
    if !matches!(entry.method, 0 | 8) {
        let end = data_start.saturating_add(entry.compressed.min(left));
        charge_again(searched, data_start, end, budget)?;
        return walk_raw_decode(src, &entry, data_start, meta, budget, visit);
    }

    let stored = entry.method == 0;
    let present = entry.compressed.min(left);
    // How much of the stored bytes was read: a stream ends where it says.
    let read = std::cell::Cell::new(0u64);
    let reader = || -> Box<dyn Read + '_> {
        let raw = crate::stream::Counted(member_bytes(src, data_start, present), &read);
        let empty = entry.compressed == 0 && entry.size == 0;
        let plain: Box<dyn Read + '_> = if stored || empty {
            Box::new(raw)
        } else {
            let inflated = crate::inflate::Inflate::new(BufReader::new(raw));
            match entry.compressed < left {
                true => Box::new(MoreFollows(inflated)),
                false => Box::new(inflated),
            }
        };
        match crc {
            Some(crc) if known && entry.compressed <= left => {
                Box::new(crate::inflate::CrcCheck::new(plain, crc))
            }
            _ => plain,
        }
    };
    let out = match stored {
        true => emit_range(
            &mut meta,
            (data_start, present),
            &mut reader(),
            budget,
            visit,
        )?,
        false => emit_stream(&meta, &mut reader(), budget, visit)?,
    };
    if out.is_some() {
        return Ok(out);
    }
    let read_to = data_start.saturating_add(read.get());
    charge_again(searched, data_start, read_to, budget)?;
    if meta.name != ODF_MANIFEST {
        return Ok(out);
    }
    // The members are gone past by the time the manifest is found, so its
    // encrypted ones are said once, on their own.
    let mut manifest = Vec::new();
    let cap = budget.limits.max_buffer_bytes.min(budget.remaining_scan());
    let _ = reader().take(cap).read_to_end(&mut manifest);
    budget.charge_scan(manifest.len() as u64)?;
    if odf_encrypted(&manifest).is_empty() {
        return Ok(None);
    }
    let marker = MemberMeta {
        name: ODF_MANIFEST.into(),
        encrypted: true,
        unsupported: Some(ODF_ENCRYPTED),
        ..MemberMeta::default()
    };
    Ok(visit(&marker, None, budget))
}

/// A deflated stream with more of the file after its declared end: one that
/// runs out of input there is damaged or longer, and not cut with the file.
struct MoreFollows<R>(R);

impl<R: Read> Read for MoreFollows<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::io::ErrorKind;
        self.0.read(buf).map_err(|e| match e.kind() {
            ErrorKind::UnexpectedEof => std::io::Error::new(ErrorKind::InvalidInput, e.to_string()),
            _ => e,
        })
    }
}

/// The checksum and sizes `(crc, compressed, uncompressed)` in the signed data
/// descriptor of the member whose data starts at `start`, as
/// [`data_descriptor`] takes one. `searched` is how far earlier searches went:
/// what is gone over again is charged to the scan budget.
fn signed_descriptor(
    src: &dyn crate::source::ByteSource,
    start: usize,
    zip64: bool,
    searched: &mut u64,
    budget: &mut Budget,
) -> Result<Option<(u32, u64, u64)>, LimitHit> {
    let width = if zip64 { 8 } else { 4 };
    let number = |b: &[u8]| b.iter().rev().fold(0u64, |n, &b| n << 8 | u64::from(b));
    let (mut at, mut found) = (start, None);
    while found.is_none()
        && let Some(sig) = src.find(b"PK\x07\x08", at, src.len())
    {
        at = sig + 4;
        let d = src.window(at, 4 + 2 * width);
        if d.len() == 4 + 2 * width && number(&d[4..4 + width]) == (sig - start) as u64 {
            let crc = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
            found = Some((crc, (sig - start) as u64, number(&d[4 + width..])));
        }
    }
    let end = if found.is_some() { at } else { src.len() };
    charge_again(searched, start as u64, end as u64, budget)?;
    Ok(found)
}

/// The members an OpenDocument manifest of the archive says are encrypted.
/// The manifest is often the last member, so it is read before the walk, and
/// its bytes are charged here as well as when the walk reaches it.
#[inline(never)]
fn odf_encrypted_members(
    src: &dyn crate::source::ByteSource,
    reader: &mut crate::source::Reader<'_>,
    dir: &zip_dir::Directory,
    budget: &mut Budget,
) -> Result<std::collections::HashSet<String>, LimitHit> {
    let mut found = std::collections::HashSet::new();
    let manifest = dir
        .entries
        .iter()
        .rev()
        .find(|e| !e.encrypted() && matches!(e.method, 0 | 8) && e.name_text() == ODF_MANIFEST);
    let Some(entry) = manifest else {
        return Ok(found);
    };
    let Ok(Some(start)) = zip_dir::local_header(reader, entry.header) else {
        return Ok(found);
    };
    let cap = budget.limits.max_buffer_bytes.min(budget.remaining_scan());
    let raw = Box::new(member_bytes(src, start, entry.compressed));
    let mut data = Vec::new();
    // What was decoded before an error is read all the same.
    let _ = plain_reader(raw, entry.method == 0, entry.crc, entry.size == 0)
        .take(cap)
        .read_to_end(&mut data);
    budget.charge_scan(data.len() as u64)?;
    found = odf_encrypted(&data);
    Ok(found)
}

/// The entry `i` whose local header will not parse, visited as a marker. This
/// and [`visit_directory`] are out of line: the frame of `walk` is on the stack
/// once for each level of nesting, and a member's metadata is a large value.
#[inline(never)]
fn visit_unparsed(i: usize, budget: &mut Budget, visit: crate::stream::Visit<()>) -> Option<()> {
    let meta = crate::stream::MemberMeta {
        name: format!("zip entry {i}"),
        unsupported: Some("ZIP member header will not parse"),
        ..crate::stream::MemberMeta::default()
    };
    visit(&meta, None, budget)
}

/// A directory entry, visited for a caller that makes directories.
#[inline(never)]
fn visit_directory(
    name: String,
    mtime: Option<crate::stream::Mtime>,
    mode: Option<u32>,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Option<()> {
    let meta = crate::stream::MemberMeta {
        name,
        mtime,
        mode: Some(mode.map_or(0o040755, |m| 0o040000 | (m & 0o7777))),
        ..crate::stream::MemberMeta::default()
    };
    visit(&meta, None, budget)
}

/// Decode a member that is neither Stored nor Deflated, from its RAW bytes,
/// using exav's own codec set, as it is read. The member is visited once:
/// decoded, or as a marker saying why it could not be. A decoder needing more
/// memory than the buffer limit leaves the member unread, and the limit is
/// left for the walk to report once the other members are scanned
/// (`Budget::skip`).
#[inline(never)]
fn walk_raw_decode(
    src: &dyn crate::source::ByteSource,
    entry: &zip_dir::Entry,
    data_start: u64,
    mut meta: crate::stream::MemberMeta,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let cap = budget.limits.max_buffer_bytes;
    let (method, usz) = (entry.method, entry.size);
    let raw = member_bytes(src, data_start, entry.compressed);
    let decoder = raw_decoder(method, raw, entry.flags, Some(usz), cap);
    // These methods end at the declared size, with nothing in the stream to
    // say the data is whole: the checksum does.
    let decoder = match decoder {
        Ok(d) if (1..=6).contains(&method) => {
            Ok(Box::new(crate::inflate::CrcCheck::new(d, entry.crc)) as Box<dyn Read + '_>)
        }
        d => d,
    };
    match decoder {
        // Every stream of a bzip2 member, as the `.bz2` reader reads them: a
        // reader of the first alone leaves the others undecoded and unsaid.
        #[cfg(feature = "bzip2")]
        Ok(_) if method == 12 => {
            let start = crate::bytes::to_usize(data_start);
            let member =
                crate::source::Sub::new(src, start, crate::bytes::to_usize(meta.comp_size));
            let mut r = super::bzip2::content_reader(&member);
            crate::stream::emit_stream(&meta, &mut r, budget, visit)
        }
        Ok(mut r) => crate::stream::emit_stream(&meta, &mut r, budget, visit),
        Err(RawRefusal::Unsupported(_)) if !defined_method(method) => {
            // A method no ZIP specification defines is no codec at all.
            // Android's reader takes such a member as stored, its declared
            // uncompressed size long, and APK packers give the manifest a
            // made-up method so that other readers skip it. Read it as
            // Android does.
            let start = crate::bytes::to_usize(data_start);
            let len = (usz as usize).min(src.len().saturating_sub(start));
            let name = crate::tree::quoted(&meta.name);
            let member = format_args!("zip member '{name}'");
            if budget.reserve_for(len as u64, member)?.is_none() {
                return Ok(None);
            }
            budget.commit(len as u64);
            let bytes = src.window(start, len).into_owned();
            // Sizes that differ can be those of compressed data, and what
            // Android reads of it then is not the member: the checksum says.
            if meta.comp_size != usz && crc32_ieee(&bytes) != entry.crc {
                meta.unsupported = Some(UNDEFINED_METHOD);
                meta.reason_kind = Some(crate::tree::ReasonKind::Unsupported);
            }
            crate::stream::emit_bytes(&meta, Some(bytes), budget, visit)
        }
        Err(RawRefusal::Unsupported(reason)) => {
            meta.unsupported = Some(reason);
            // The other reasons this carries are damage.
            if reason == UNSUPPORTED_METHOD {
                meta.reason_kind = Some(crate::tree::ReasonKind::Unsupported);
            }
            Ok(visit(&meta, None, budget))
        }
        // The directory gives the member fewer bytes than its codec header.
        Err(RawRefusal::Truncated) => {
            meta.unsupported = Some("malformed zip member header");
            Ok(visit(&meta, None, budget))
        }
        Err(RawRefusal::TooBig) => {
            budget.skip(format_args!(
                "zip member '{}' needs more memory to decode than \
                 --max-object-bytes {cap}",
                crate::tree::quoted(&meta.name)
            ));
            Ok(None)
        }
    }
}

/// A member of a method no specification defines, whose sizes differ and
/// whose bytes read as stored do not have its checksum.
const UNDEFINED_METHOD: &str = "ZIP member of an undefined compression method, read as stored, \
                                that does not match its sizes and checksum";

/// An AES member its password opens, in a method that is not read.
#[cfg(feature = "decrypt")]
const AES_UNREAD_METHOD: &str = "encrypted ZIP member opened with a password, in a \
                                 compression method that is not read";

/// An encrypted member whose passwords were not all tried: the scan reached
/// its bound on key derivations.
#[cfg(feature = "decrypt")]
const ZIP_KDF_STOPPED: &str = "encrypted ZIP member: the passwords were not all tried, the scan's \
                               bound on key derivations (--max-kdf-rounds) was reached";

/// One encrypted ZIP member: try the password pool and hand over the
/// plaintext on success, else an unsupported member, so the caller reports it
/// without masking later members. That one carries whatever bytes there are to
/// scan all the same, and is visited once for each.
#[inline(never)]
fn walk_encrypted(
    src: &dyn crate::source::ByteSource,
    entry: &zip_dir::Entry,
    data_start: u64,
    meta: crate::stream::MemberMeta,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    use crate::stream::{MemberMeta, emit_bytes};
    let unsupported_meta = MemberMeta {
        encrypted: true,
        unsupported: Some("encrypted ZIP member"),
        ..meta.clone()
    };
    let max_buffer = budget.limits.max_buffer_bytes;
    let crc = entry.crc;
    let enc = {
        let mut data = member_bytes(src, data_start, entry.compressed);
        match read_encrypted_member(entry, &mut data, max_buffer) {
            Ok(e) => e,
            Err(_) => return Ok(visit(&unsupported_meta, None, budget)),
        }
    };
    // The bit may be set on bytes that were never encrypted (Android ignores
    // it): those that read as cleartext are scanned whatever the passwords
    // give, and are no reason to leave a member unreported.
    // The member stays `encrypted`, as its header says: that is what `.cdb`
    // signatures and `--alert-encrypted` key on.
    let cleartext = cleartext_despite_flag(&enc, crc, budget)?;
    if let Some(plain) = &cleartext {
        budget.commit(plain.len() as u64);
    }
    // Without the `decrypt` feature there is no cipher stack compiled in, so
    // report it: never decrypted, never silently clean.
    #[cfg(not(feature = "decrypt"))]
    {
        emit_bytes(&unsupported_meta, cleartext, budget, visit)
    }
    #[cfg(feature = "decrypt")]
    {
        match decrypt_zip_member(&enc, crc, budget)? {
            Decrypted::Plain(plain) => {
                budget.commit(plain.len() as u64);
                // Decrypted: the plaintext is scanned AND the member is still
                // reported as having been encrypted.
                if let Some(t) = emit_bytes(&meta, Some(plain), budget, visit)? {
                    return Ok(Some(t));
                }
                let again = MemberMeta {
                    same_member: true,
                    ..meta
                };
                match cleartext {
                    Some(stored) => emit_bytes(&again, Some(stored), budget, visit),
                    None => Ok(None),
                }
            }
            Decrypted::Unconfirmed(plains) => {
                // AES authenticates the password, so what is left unconfirmed
                // of an AES member is its method, not its password.
                let unsupported_meta = match enc.aes_strength {
                    Some(_) => MemberMeta {
                        unsupported: Some(AES_UNREAD_METHOD),
                        reason_kind: Some(crate::tree::ReasonKind::NotExtracted),
                        ..unsupported_meta
                    },
                    None => unsupported_meta,
                };
                let mut each = unsupported_meta;
                for plain in plains.into_iter().chain(cleartext) {
                    if let Some(t) = emit_bytes(&each, Some(plain), budget, visit)? {
                        return Ok(Some(t));
                    }
                    each.same_member = true;
                }
                Ok(None)
            }
            Decrypted::Locked => emit_bytes(&unsupported_meta, cleartext, budget, visit),
            Decrypted::Stopped => {
                let stopped_meta = MemberMeta {
                    unsupported: Some(ZIP_KDF_STOPPED),
                    reason_kind: Some(crate::tree::ReasonKind::KDF_BOUND),
                    ..unsupported_meta
                };
                emit_bytes(&stopped_meta, cleartext, budget, visit)
            }
            Decrypted::Over => match cleartext {
                Some(stored) => emit_bytes(&unsupported_meta, Some(stored), budget, visit),
                None => Ok(None),
            },
        }
    }
}

/// The members the central directory `dir` omits, decoded, for a walk that has
/// already been through the ones it lists.
///
/// Only the space the directory leaves unaccounted for is read. Outside the
/// directory that is up to the buffer limit (`--max-object-bytes`), so that a
/// large archive is never read whole, and a search that stops there yields a
/// member saying so. Inside it, the names and comments of the entries
/// and the bytes of them that no known field accounts for are read whole, a
/// batch of entries at a time, and are not charged to that limit: a legitimate
/// directory can hold more of them than any limit that would not fail it (a
/// million entries with a 40-byte name each), and they are read once, in order,
/// with the directory they are part of. The walk keeps nothing per entry: it
/// finds the headers again from where the entries start.
#[inline(never)]
pub(crate) fn hidden_members(
    dir: &zip_dir::Directory,
    src: &dyn crate::source::ByteSource,
    budget: &mut Budget,
) -> Result<Vec<Entry>, LimitHit> {
    let (gaps, known) = unclaimed_spans(dir, src);
    let mut reader = crate::source::Reader::new(src);
    let (unclaimed, truncated) = read_spans(&mut reader, &gaps, budget.limits().max_buffer_bytes)?;
    let mut out = Vec::new();
    // The members of each span, in order, and how far they had it read.
    let mut searched = vec![0u64; unclaimed.len()];
    for (span, off) in find_orphans(&unclaimed, &known) {
        // A span ends where a listed member, the directory or the end record
        // starts, or at the end of the file.
        let (data, read) = (&unclaimed[span].1, &mut searched[span]);
        out.extend(parse_local_member(data, off, false, read, budget)?);
    }
    let mut walk = dir.inside();
    while let Some(batch) = zip_dir::next_inside(&mut reader, &mut walk)
        .map_err(|e| LimitHit::corrupt(format!("zip: read: {e}")))?
    {
        // Each run is its own span: a member lies inside one, not across the
        // headers between.
        let runs: Vec<(u64, Vec<u8>)> = batch
            .runs
            .iter()
            .filter_map(|&(a, b)| {
                let from = usize::try_from(a - batch.first).ok()?;
                let to = usize::try_from(b - batch.first)
                    .ok()?
                    .min(batch.bytes.len());
                Some((a, batch.bytes.get(from..to)?.to_vec()))
            })
            .collect();
        let mut searched = vec![0u64; runs.len()];
        for (span, off) in find_orphans(&runs, &known) {
            let (data, read) = (&runs[span].1, &mut searched[span]);
            out.extend(parse_local_member(data, off, false, read, budget)?);
        }
    }
    if truncated {
        budget.count_entry()?;
        out.push(Entry::unsupported(
            HIDDEN_SEARCH_TRUNCATED.to_string(),
            0,
            false,
            "the search for members hidden from the central directory \
             reached the buffer limit (--max-object-bytes) with space left unexamined",
        ));
    }
    Ok(out)
}

/// The member that says the search for hidden members stopped at its limit.
const HIDDEN_SEARCH_TRUNCATED: &str = "<hidden-member search stopped at its limit>";

/// Where the end record of the directory the reader took ends.
#[cfg(test)]
mod tail_end_tests {
    use super::*;

    /// A stored ZIP of `members` whose end record carries `comment`, after
    /// `prefix` bytes that no offset counts; with ZIP64 end records when
    /// `zip64`.
    fn zip(members: &[(&str, &[u8])], comment: &[u8], prefix: usize, zip64: bool) -> Vec<u8> {
        let mut out = vec![b'x'; prefix];
        let mut central = Vec::new();
        for (name, data) in members {
            let at = (out.len() - prefix) as u32;
            let size = (data.len() as u32).to_le_bytes();
            // Version, flags, method, time and date, then the CRC, the sizes,
            // the name's length and the extra field's.
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            out.extend_from_slice(&size);
            out.extend_from_slice(&size);
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);
            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            central.extend_from_slice(&size);
            central.extend_from_slice(&size);
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0; 12]);
            central.extend_from_slice(&at.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd = (out.len() - prefix) as u64;
        out.extend_from_slice(&central);
        let n = members.len() as u64;
        if zip64 {
            let rec = (out.len() - prefix) as u64;
            out.extend_from_slice(&zip64_record(n, central.len() as u64, cd));
            out.extend_from_slice(&locator(rec));
            out.extend_from_slice(&end_record(u16::MAX, u32::MAX, u32::MAX, comment));
        } else {
            out.extend_from_slice(&end_record(
                n as u16,
                central.len() as u32,
                cd as u32,
                comment,
            ));
        }
        out
    }

    fn zip64_record(entries: u64, size: u64, offset: u64) -> Vec<u8> {
        let mut v = b"PK\x06\x06".to_vec();
        v.extend_from_slice(&44u64.to_le_bytes());
        v.extend_from_slice(&[45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        v.extend_from_slice(&entries.to_le_bytes());
        v.extend_from_slice(&entries.to_le_bytes());
        v.extend_from_slice(&size.to_le_bytes());
        v.extend_from_slice(&offset.to_le_bytes());
        v
    }

    /// A ZIP64 end record locator naming a record at `at`.
    fn locator(at: u64) -> Vec<u8> {
        let mut v = b"PK\x06\x07\0\0\0\0".to_vec();
        v.extend_from_slice(&at.to_le_bytes());
        v.extend_from_slice(&1u32.to_le_bytes());
        v
    }

    fn end_record(entries: u16, size: u32, offset: u32, comment: &[u8]) -> Vec<u8> {
        let mut v = b"PK\x05\x06\0\0\0\0".to_vec();
        v.extend_from_slice(&entries.to_le_bytes());
        v.extend_from_slice(&entries.to_le_bytes());
        v.extend_from_slice(&size.to_le_bytes());
        v.extend_from_slice(&offset.to_le_bytes());
        v.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        v.extend_from_slice(comment);
        v
    }

    const DECK: &[(&str, &[u8])] = &[
        ("ppt/slides/slide1.xml", b"<a/>"),
        ("word/document.xml", b"hello world"),
    ];

    /// The members and the end the reader gives for `bytes`.
    fn read(bytes: &[u8]) -> (Vec<String>, Option<u64>) {
        match directory_in_tail(bytes, bytes.len() as u64) {
            TailDirectory::Found(d) => (d.members.into_iter().map(|m| m.name).collect(), d.end),
            other => panic!("not opened: {other:?}"),
        }
    }

    fn names() -> Vec<String> {
        DECK.iter().map(|(n, _)| (*n).to_string()).collect()
    }

    /// Where the central directory of `zip` begins, with no prefix.
    fn directory_at(zip: &[u8]) -> u32 {
        zip.windows(4).position(|w| w == b"PK\x01\x02").unwrap() as u32
    }

    #[test]
    fn the_end_is_after_the_comment_and_before_what_follows() {
        for comment in [&b""[..], b"a comment"] {
            let z = zip(DECK, comment, 0, false);
            assert_eq!(read(&z), (names(), Some(z.len() as u64)));
            let mut long = z.clone();
            long.extend_from_slice(b"\n\0junk");
            assert_eq!(read(&long), (names(), Some(z.len() as u64)));
        }
    }

    #[test]
    fn a_zip64_end_is_found() {
        let z = zip(DECK, b"", 0, true);
        let mut long = z.clone();
        long.push(b'\n');
        assert_eq!(read(&long), (names(), Some(z.len() as u64)));
    }

    #[test]
    fn offsets_count_from_the_start_of_the_archive() {
        for zip64 in [false, true] {
            let z = zip(DECK, b"c", 100, zip64);
            assert_eq!(read(&z), (names(), Some(z.len() as u64)), "zip64: {zip64}");
        }
    }

    #[test]
    fn a_fake_zip64_locator_and_end_record_after_the_end_are_not_the_end() {
        let z = zip(DECK, b"", 0, false);
        let mut long = z.clone();
        // A locator naming nothing, then an end record that defers to it.
        long.extend_from_slice(&locator(7));
        long.extend_from_slice(&end_record(u16::MAX, u32::MAX, u32::MAX, b""));
        assert_eq!(read(&long), (names(), Some(z.len() as u64)));
        // A locator naming the real directory's start does not make one.
        let mut long = z.clone();
        long.extend_from_slice(&locator(u64::from(directory_at(&z))));
        long.extend_from_slice(&end_record(u16::MAX, u32::MAX, u32::MAX, b""));
        assert_eq!(read(&long), (names(), Some(z.len() as u64)));
        // Nor does one after a genuine ZIP64 end.
        let z = zip(DECK, b"", 0, true);
        let mut long = z.clone();
        long.extend_from_slice(&locator(7));
        long.extend_from_slice(&end_record(u16::MAX, u32::MAX, u32::MAX, b""));
        assert_eq!(read(&long), (names(), Some(z.len() as u64)));
        // Or one with a locator naming the genuine ZIP64 end record, which
        // ends at its own locator.
        let genuine = z.windows(4).position(|w| w == b"PK\x06\x06").unwrap();
        let mut long = z.clone();
        long.extend_from_slice(&locator(genuine as u64));
        long.extend_from_slice(&end_record(u16::MAX, u32::MAX, u32::MAX, b""));
        assert_eq!(read(&long), (names(), Some(z.len() as u64)));
    }

    #[test]
    fn a_fake_zip64_end_record_that_counts_other_entries_is_not_the_end() {
        let z = zip(DECK, b"", 0, false);
        let cd = u64::from(directory_at(&z));
        let mut long = z.clone();
        // A whole fake ZIP64 end, its directory running up to it and its
        // length running up to its locator.
        let rec = long.len() as u64;
        long.extend_from_slice(&zip64_record(DECK.len() as u64 + 5, rec - cd, cd));
        long.extend_from_slice(&locator(rec));
        long.extend_from_slice(&end_record(u16::MAX, u32::MAX, u32::MAX, b""));
        assert_eq!(read(&long), (names(), Some(z.len() as u64)));
    }

    #[test]
    fn a_fake_record_that_counts_other_entries_is_not_the_end() {
        let z = zip(DECK, b"", 0, false);
        let cd = directory_at(&z);
        let mut long = z.clone();
        // Its directory runs up to it, as the real one's does; it counts more
        // entries than the directory holds, so the reader cannot have used it.
        let size = long.len() as u32 - cd;
        long.extend_from_slice(&end_record(DECK.len() as u16 + 5, size, cd, b""));
        assert_eq!(read(&long), (names(), Some(z.len() as u64)));
    }

    #[test]
    fn a_fake_record_that_puts_the_directory_elsewhere_is_not_the_end() {
        let z = zip(DECK, b"", 0, false);
        let cd = directory_at(&z);
        let mut long = z.clone();
        let size = long.len() as u32 - cd;
        long.extend_from_slice(&end_record(DECK.len() as u16, size, cd + 1, b""));
        assert_eq!(read(&long), (names(), Some(z.len() as u64)));
    }

    #[test]
    fn a_later_record_that_says_what_the_reader_found_is_the_end() {
        let z = zip(DECK, b"", 0, false);
        let cd = directory_at(&z);
        let mut long = z.clone();
        let size = long.len() as u32 - cd;
        long.extend_from_slice(&end_record(DECK.len() as u16, size, cd, b""));
        assert_eq!(read(&long), (names(), Some(long.len() as u64)));
    }

    #[test]
    fn a_directory_that_does_not_run_up_to_its_record_gives_no_end() {
        let z = zip(DECK, b"", 0, false);
        let at = z.len() - 22;
        let mut gap = z[..at].to_vec();
        gap.extend_from_slice(b"padding");
        gap.extend_from_slice(&z[at..]);
        assert_eq!(read(&gap), (names(), None));
    }

    #[test]
    fn repeated_names_give_no_end() {
        let z = zip(&[("a.xml", b"1"), ("a.xml", b"22")], b"", 0, false);
        assert_eq!(read(&z), (vec!["a.xml".to_string()], None));
    }
}

/// A ZIP whose directory does not open and that is too large to hold.
#[cfg(test)]
mod walk_locals_tests {
    use super::*;

    /// The members of `zip` as `(name, data, unsupported, encrypted)`, held in
    /// memory, or past the limit and read through a block cache.
    type Seen = Vec<(String, Vec<u8>, bool, bool)>;
    fn members(zip: &[u8], held: bool) -> Seen {
        // Each member is within the limit, the archive is not.
        let zip = &[vec![b'x'; 8192], zip.to_vec()].concat()[..];
        let limits = Limits {
            max_buffer_bytes: if held { 1 << 20 } else { zip.len() as u64 - 1 },
            ..Limits::default()
        };
        let cache = crate::source::BlockCache::with_sizes(Cursor::new(zip.to_vec()), 512, 4096);
        let cache = cache.unwrap();
        let src: &dyn crate::source::ByteSource = if held { &zip } else { &cache };
        let mut budget = Budget::new(limits);
        crate::extract(Format::Zip, src, &mut budget)
            .unwrap()
            .into_iter()
            .map(|e| (e.name, e.data, e.unsupported.is_some(), e.encrypted))
            .collect()
    }

    fn text(n: u32) -> Vec<u8> {
        (0..n).flat_map(|i| i.to_string().into_bytes()).collect()
    }

    fn raw_deflate(data: &[u8]) -> Vec<u8> {
        let level = flate2::Compression::default();
        let mut w = flate2::write::DeflateEncoder::new(Vec::new(), level);
        w.write_all(data).unwrap();
        w.finish().unwrap()
    }

    /// A member whose sizes and checksum follow it when `streamed`.
    fn member(name: &str, method: u16, data: &[u8], streamed: bool) -> Vec<u8> {
        let raw = match method {
            8 => raw_deflate(data),
            _ => data.to_vec(),
        };
        let mut tail = crc32_ieee(data).to_le_bytes().to_vec();
        tail.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        tail.extend_from_slice(&(data.len() as u32).to_le_bytes());
        let mut z = b"PK\x03\x04\x14\0".to_vec();
        z.extend_from_slice(&(if streamed { 8u16 } else { 0 }).to_le_bytes());
        z.extend_from_slice(&method.to_le_bytes());
        z.extend_from_slice(&[0; 4]);
        z.extend_from_slice(if streamed { &[0; 12] } else { &tail });
        z.extend_from_slice(&(name.len() as u16).to_le_bytes());
        z.extend_from_slice(&[0; 2]);
        z.extend_from_slice(name.as_bytes());
        z.extend_from_slice(&raw);
        if streamed {
            z.extend_from_slice(b"PK\x07\x08");
            z.extend_from_slice(&tail);
        }
        z
    }

    #[test]
    fn a_cut_archive_past_the_limit_has_its_members_read() {
        for last in [0, 8] {
            for streamed in [false, true] {
                let mut zip = member("dir/", 0, b"", false);
                zip.extend(member("a", 8, &text(500), streamed));
                zip.extend(member("b", 0, &text(300), streamed));
                zip.extend(member("c", last, &text(2000), false));
                zip.truncate(zip.len() - 700);
                let seen = members(&zip, false);
                let names: Vec<_> = seen.iter().map(|m| m.0.as_str()).collect();
                assert_eq!(names, ["a", "b", "c"], "{last} {streamed}");
                assert_eq!(seen[0].1, text(500));
                assert_eq!(seen[1].1, text(300));
                assert_eq!(seen, members(&zip, true), "{last} {streamed}");
                let got = seen[2].1.len();
                assert!(got > 1000, "{got} bytes of the cut member");
                assert!(text(2000).starts_with(&seen[2].1));
            }
        }
    }

    #[test]
    fn a_member_of_unknown_size_cut_by_the_end_is_read_to_there() {
        let mut zip = member("a", 8, &text(500), true);
        zip.extend(member("b", 8, &text(2000), true));
        zip.truncate(zip.len() - 700);
        let seen = members(&zip, false);
        assert_eq!(seen.len(), 2);
        assert!(seen[1].1.len() > 1000 && text(2000).starts_with(&seen[1].1));
        assert_eq!(seen, members(&zip, true));
    }

    /// The end of a stored member is only in its descriptor.
    #[test]
    fn a_stored_member_whose_end_is_not_found_is_said() {
        let mut zip = member("a", 8, &text(500), false);
        zip.extend(member("b", 0, &text(2000), true));
        zip.truncate(zip.len() - 700);
        let seen = members(&zip, false);
        assert_eq!(seen[0].1, text(500));
        assert_eq!((seen[1].0.as_str(), seen[1].2), ("b", true));
        assert_eq!(seen, members(&zip, true));
    }

    /// A name ending in '/' makes a directory of a member that has no data, and
    /// a header whose sizes follow the data does not say whether it has any.
    #[test]
    fn a_streamed_member_named_as_a_directory_is_read() {
        let mut zip = member("dir/", 8, b"", true);
        zip.extend(member("a.class/", 8, &text(500), true));
        let want = [("a.class/".to_string(), text(500), false, false)];
        for held in [false, true] {
            assert_eq!(members(&zip, held), want, "{held}");
        }
    }

    #[test]
    fn a_damaged_member_is_said_and_the_next_one_read() {
        let mut zip = member("a", 8, &text(2000), false);
        let at = zip.len() - 100;
        zip[at..].fill(0xff);
        zip.extend(member("b", 8, &text(500), false));
        let seen = members(&zip, false);
        assert!(seen[0].2, "damaged");
        assert_eq!((seen[1].1.clone(), seen[1].2), (text(500), false));
        assert_eq!(seen, members(&zip, true));
    }

    /// What headers that name the same bytes have read again, and what a
    /// member's bytes decode to for nothing, is charged to the scan budget.
    #[test]
    fn bytes_read_again_for_other_members_are_charged() {
        const N: usize = 40;
        let filler = vec![b'A'; 64 * 1024];
        // `(flags, method, crc, compressed)`
        let local = |flags: u16, method: u16, crc: u32, comp: usize| {
            let mut z = member("a", method, b"", false);
            z.truncate(31);
            z[6..8].copy_from_slice(&flags.to_le_bytes());
            z[14..18].copy_from_slice(&crc.to_le_bytes());
            z[18..22].copy_from_slice(&(comp as u32).to_le_bytes());
            z
        };
        let stacked = |flags: u16, method: u16, crc: u32, sized: bool| {
            let mut z = Vec::new();
            for i in 1..=N {
                let comp = (N - i) * 31 + filler.len();
                z.extend(local(flags, method, crc, if sized { comp } else { 0 }));
            }
            z.extend_from_slice(&filler);
            z
        };
        // One local header that every entry of the directory names.
        let listed = |flags: u16, method: u16, data: &[u8]| {
            let mut z = local(flags, method, 1, data.len());
            z.extend_from_slice(data);
            let start = z.len() as u32;
            for i in 0..N {
                z.extend_from_slice(b"PK\x01\x02\x14\0");
                let from = z.len();
                z.extend_from_slice(&local(flags, method, 1, data.len())[4..30]);
                z[from + 22..from + 24].copy_from_slice(&2u16.to_le_bytes());
                z.extend_from_slice(&[0; 14]);
                z.extend_from_slice(format!("{i:02}").as_bytes());
            }
            let size = z.len() as u32 - start;
            z.extend_from_slice(b"PK\x05\x06\0\0\0\0");
            z.extend_from_slice(&[N as u8, 0, N as u8, 0]);
            z.extend_from_slice(&size.to_le_bytes());
            z.extend_from_slice(&start.to_le_bytes());
            z.extend_from_slice(&[0; 2]);
            z
        };
        // Deflate blocks that hold nothing.
        let nothing = [0, 0, 0, 0xff, 0xff].repeat(13_000);
        for (what, zip) in [
            ("encrypted", stacked(1, 0, 1, true)),
            // Only trying passwords reads its bytes.
            #[cfg(feature = "decrypt")]
            ("encrypted, another method", stacked(1, 99, 1, true)),
            ("streamed", stacked(8, 0, 0, false)),
            ("listed", listed(1, 99, &filler)),
            ("listed, inflated", listed(1, 8, &raw_deflate(&filler))),
            ("listed, of nothing", listed(0, 8, &nothing)),
        ] {
            let run = |max_scanned_bytes: u64| {
                let limits = Limits {
                    max_scanned_bytes,
                    ..Limits::default()
                };
                crate::extract(Format::Zip, &zip, &mut Budget::new(limits))
            };
            assert!(run(1 << 30).unwrap().len() >= N, "{what}");
            let hit = run(1 << 20).expect_err(what);
            assert!(!hit.is_corrupt(), "{what}: {hit:?}");
        }
    }

    /// Where the first member starts, where one ended and behind a descriptor,
    /// a header is one whatever its version, flags and name; elsewhere it is
    /// not taken for one.
    #[test]
    fn a_header_in_its_place_is_read_whatever_its_fields() {
        let version = |z: &mut Vec<u8>| z[4] = 99;
        let flags = |z: &mut Vec<u8>| z[7] = 0x80;
        let name = |z: &mut Vec<u8>| z[31] = 0;
        let edits: [fn(&mut Vec<u8>); 3] = [version, flags, name];
        for held in [true, false] {
            let read = |zip: &[u8]| -> Vec<Vec<u8>> {
                // Each member is within the limit, the archive is not.
                let zip = &[zip, &[b'x'; 8192]].concat()[..];
                let limits = Limits {
                    max_buffer_bytes: if held { 1 << 20 } else { zip.len() as u64 - 1 },
                    ..Limits::default()
                };
                let cache =
                    crate::source::BlockCache::with_sizes(Cursor::new(zip.to_vec()), 512, 4096)
                        .unwrap();
                let src: &dyn crate::source::ByteSource = if held { &zip } else { &cache };
                let got = crate::extract(Format::Zip, src, &mut Budget::new(limits)).unwrap();
                assert!(got.iter().all(|e| e.unsupported.is_none()));
                got.into_iter().map(|e| e.data).collect()
            };
            for (i, edit) in edits.into_iter().enumerate() {
                for streamed in [false, true] {
                    let mut odd = member("odd", 8, &text(500), false);
                    edit(&mut odd);
                    let first = member("first", 8, &text(400), streamed);
                    let what = format!("{i} {streamed} {held}");
                    let zip = [&odd[..], &first].concat();
                    assert_eq!(read(&zip), [text(500), text(400)], "{what}");
                    let zip = [&first[..], &odd].concat();
                    assert_eq!(read(&zip), [text(400), text(500)], "{what}");
                    let zip = [&first[..], b"in between them", &odd].concat();
                    assert_eq!(read(&zip), [text(400)], "{what}");
                }
            }
            let long = member(&"n".repeat(5000), 8, &text(500), false);
            assert_eq!(read(&long), [text(500)]);
        }
    }

    #[test]
    fn a_manifest_says_the_members_are_encrypted() {
        let manifest = br#"<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"><manifest:file-entry manifest:full-path="content.xml"><manifest:encryption-data/></manifest:file-entry></manifest:manifest>"#;
        let mut zip = member("content.xml", 0, &text(300), false);
        zip.extend(member(ODF_MANIFEST, 8, manifest, true));
        let seen = members(&zip, false);
        assert_eq!(seen.len(), 3);
        assert!(seen[2].2 && seen[2].3);
        assert_eq!(seen, members(&zip, true));
    }
}

/// The search for a ZIP stapled to the end of a file reads the end of it.
#[cfg(test)]
mod appended_start_tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Tally(std::io::Cursor<Vec<u8>>, Arc<AtomicU64>);
    impl Read for Tally {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.0.read(buf)?;
            self.1.fetch_add(n as u64, Ordering::Relaxed);
            Ok(n)
        }
    }
    impl Seek for Tally {
        fn seek(&mut self, p: std::io::SeekFrom) -> std::io::Result<u64> {
            self.0.seek(p)
        }
    }

    #[test]
    fn a_file_with_no_end_record_is_not_read_through_for_one() {
        let read = Arc::new(AtomicU64::new(0));
        let cache = crate::source::BlockCache::with_sizes(
            Tally(std::io::Cursor::new(vec![b'x'; 8 << 20]), read.clone()),
            64 * 1024,
            1 << 20,
        )
        .unwrap();
        let before = read.load(Ordering::Relaxed);
        assert_eq!(appended_start(&cache), None);
        let used = read.load(Ordering::Relaxed) - before;
        assert!(used <= 1 << 20, "{used} bytes read for an 8 MiB file");
    }
}

#[cfg(test)]
mod orphan_scan_tests {
    use super::*;

    /// A search that runs out of budget has to SAY so.
    ///
    /// Stopping quietly means the member list is short and nothing marks it as
    /// short: a hidden member goes unreported and the caller reads the result
    /// as the whole archive, which is exactly what an archive built this way is
    /// after. The distinction that matters is "out of budget with space left"
    /// against "reached the end of the list", and only the first is truncation.
    #[test]
    fn a_capped_search_reports_that_it_stopped() {
        let blob = vec![0u8; 4096];

        // Two ranges worth looking at, and only enough budget for the first.
        let spans = [(0u64, 1024u64), (2048, 3072)];
        let (read, truncated) =
            read_spans(&mut Cursor::new(blob.clone()), &spans, 1024).expect("reads");
        assert_eq!(read.len(), 1, "the second range was not read");
        assert!(truncated, "stopped with a range left and did not say so");

        // Enough for both: no truncation, even though the budget is now spent.
        let (read, truncated) =
            read_spans(&mut Cursor::new(blob.clone()), &spans, 2048).expect("reads");
        assert_eq!(read.len(), 2);
        assert!(!truncated, "claimed truncation having read every range");

        // A trailing range too small to hold a header is not truncation: there
        // was never anything there to find.
        let spans = [(0u64, 1024u64), (2048, 2048 + 8)];
        let (_, truncated) = read_spans(&mut Cursor::new(blob), &spans, 1024).expect("reads");
        assert!(
            !truncated,
            "a sub-header-sized tail is not a stopped search"
        );
    }
}

#[cfg(test)]
mod directory_tests {
    use super::*;
    use std::io::Write;

    fn two_member_zip() -> Vec<u8> {
        let mut z = crate::zip_write::ZipWriter::new(Cursor::new(Vec::new()));
        for name in ["a.txt", "b.txt"] {
            z.start_file(name, crate::zip_write::FileOptions::default())
                .unwrap();
            z.write_all(b"hello").unwrap();
        }
        z.finish().unwrap().into_inner()
    }

    /// Add `by` to the directory offset and to every entry's local offset,
    /// as `zip -A` does after prepending `by` bytes.
    fn shift_offsets(zip: &mut [u8], by: u32) {
        let eocd = zip.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();
        let entries: Vec<usize> = zip
            .windows(4)
            .enumerate()
            .filter(|(_, w)| *w == b"PK\x01\x02")
            .map(|(p, _)| p + 42)
            .collect();
        for p in std::iter::once(eocd + 16).chain(entries) {
            let v = u32::from_le_bytes(zip[p..p + 4].try_into().unwrap()) + by;
            zip[p..p + 4].copy_from_slice(&v.to_le_bytes());
        }
    }

    /// A member whose local header is not where the directory says costs only
    /// itself: it is listed as one that will not parse, the others are read, and
    /// the member behind the bad pointer comes from the search of the space the
    /// directory leaves unclaimed.
    #[test]
    fn a_member_with_no_local_header_costs_only_itself() {
        let mut z = crate::zip_write::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in [("a.txt", "first"), ("b.txt", "second"), ("c.txt", "third")] {
            z.start_file(name, crate::zip_write::FileOptions::default())
                .unwrap();
            z.write_all(data.as_bytes()).unwrap();
        }
        let mut zip = z.finish().unwrap().into_inner();
        let second = zip
            .windows(4)
            .enumerate()
            .filter(|(_, w)| *w == b"PK\x01\x02")
            .map(|(p, _)| p)
            .nth(1)
            .unwrap();
        // Into the data of the first member, 35 bytes in.
        zip[second + 42..second + 46].copy_from_slice(&36u32.to_le_bytes());
        let mut budget = Budget::new(Limits::default());
        let entries = crate::extract(Format::Zip, &zip, &mut budget).unwrap();
        let seen: Vec<_> = entries
            .iter()
            .map(|e| (e.name.as_str(), e.unsupported, &e.data[..]))
            .collect();
        assert_eq!(
            seen,
            [
                ("a.txt", None, &b"first"[..]),
                (
                    "zip entry 1",
                    Some("ZIP member header will not parse"),
                    &b""[..]
                ),
                ("c.txt", None, &b"third"[..]),
                ("b.txt", None, &b"second"[..]),
            ]
        );
    }

    /// An extra field that cannot be read costs the entry its value only: the
    /// directory still opens, and the entry whose local header is not there is
    /// reported as unreadable.
    #[test]
    fn an_entry_with_a_malformed_extra_field_stays_in_the_walk() {
        let mut z = crate::zip_write::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in [("a.txt", "first"), ("b.txt", "second"), ("c.txt", "third")] {
            z.start_file(name, crate::zip_write::FileOptions::default())
                .unwrap();
            z.write_all(data.as_bytes()).unwrap();
        }
        let mut zip = z.finish().unwrap().into_inner();
        let second = zip
            .windows(4)
            .enumerate()
            .filter(|(_, w)| *w == b"PK\x01\x02")
            .map(|(p, _)| p)
            .nth(1)
            .unwrap();
        // Into the data of the first member, 35 bytes in.
        zip[second + 42..second + 46].copy_from_slice(&36u32.to_le_bytes());
        // An NTFS field of 3 bytes after the name of that entry.
        let extra = b"\x0a\0\x03\0abc";
        let at = second + 46 + "b.txt".len();
        zip.splice(at..at, extra.iter().copied());
        zip[second + 30..second + 32].copy_from_slice(&(extra.len() as u16).to_le_bytes());
        let mut budget = Budget::new(Limits::default());
        let entries = crate::extract(Format::Zip, &zip, &mut budget).unwrap();
        let seen: Vec<_> = entries
            .iter()
            .map(|e| (e.name.as_str(), e.unsupported))
            .collect();
        assert_eq!(
            seen,
            [
                ("a.txt", None),
                ("zip entry 1", Some("ZIP member header will not parse")),
                ("c.txt", None),
                ("b.txt", None),
            ]
        );
    }

    /// A deflated ZIP of `members` in three parts: the members, the directory
    /// and the end record.
    fn parts(members: &[(&str, &[u8])]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let mut z = crate::zip_write::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in members {
            z.start_file(name, crate::zip_write::FileOptions::default())
                .unwrap();
            z.write_all(data).unwrap();
        }
        let zip = z.finish().unwrap().into_inner();
        let directory = zip.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        let end = zip.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();
        (
            zip[..directory].to_vec(),
            zip[directory..end].to_vec(),
            zip[end..].to_vec(),
        )
    }

    /// The names and contents of what the walk lists of `zip`.
    fn listed(zip: &dyn crate::source::ByteSource) -> Vec<(String, Vec<u8>)> {
        listed_under(zip, Limits::default())
    }

    fn listed_under(zip: &dyn crate::source::ByteSource, limits: Limits) -> Vec<(String, Vec<u8>)> {
        let mut budget = Budget::new(limits);
        let entries = crate::extract(Format::Zip, zip, &mut budget).unwrap();
        entries.into_iter().map(|e| (e.name, e.data)).collect()
    }

    fn named(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    /// A central header with no name and nothing after its fixed part, a
    /// method no one defines, for the local header at `local`.
    fn junk_header(local: u32) -> Vec<u8> {
        let mut junk = b"PK\x01\x02\x14\0\x14\0\0\0".to_vec();
        junk.extend_from_slice(&56701u16.to_le_bytes());
        junk.extend_from_slice(&[0; 8]);
        junk.extend_from_slice(&0x9a71_c66bu32.to_le_bytes());
        junk.extend_from_slice(&117_452u32.to_le_bytes());
        junk.extend_from_slice(&[0; 6]);
        junk.extend_from_slice(&[0; 8]);
        junk.extend_from_slice(&local.to_le_bytes());
        junk
    }

    /// The one entry of `directory` with `extra` and `comment` after its name.
    fn grow(directory: &[u8], extra: &[u8], comment: &[u8]) -> Vec<u8> {
        let at = 46 + usize::from(u16::from_le_bytes([directory[28], directory[29]]));
        let mut out = directory[..at].to_vec();
        out.extend_from_slice(extra);
        out.extend_from_slice(comment);
        out.extend_from_slice(&directory[at..]);
        out[30..32].copy_from_slice(&(extra.len() as u16).to_le_bytes());
        out[32..34].copy_from_slice(&(comment.len() as u16).to_le_bytes());
        out
    }

    /// An end record of a directory of `entries` entries (`total` of them in
    /// all) at `offset`.
    fn end_of(here: u16, total: u16, size: u32, offset: u32) -> Vec<u8> {
        let mut end = b"PK\x05\x06\0\0\0\0".to_vec();
        end.extend_from_slice(&here.to_le_bytes());
        end.extend_from_slice(&total.to_le_bytes());
        end.extend_from_slice(&size.to_le_bytes());
        end.extend_from_slice(&offset.to_le_bytes());
        end.extend_from_slice(&[0, 0]);
        end
    }

    /// What the walk lists of `zip` under a `.txt` name.
    fn texts(zip: &[u8]) -> Vec<(String, Vec<u8>)> {
        let zip = zip.to_vec();
        listed(&zip)
            .into_iter()
            .filter(|(name, _)| name.ends_with(".txt"))
            .collect()
    }

    fn first_and_second() -> Vec<(String, Vec<u8>)> {
        vec![
            ("a.txt".to_string(), b"first".to_vec()),
            ("b.txt".to_string(), b"second".to_vec()),
        ]
    }

    /// Members that no directory lists lie after one that opens early: its
    /// one entry is a junk header at offset 9, with an end record to match. The
    /// space after the directory is searched like the space before it.
    #[test]
    fn members_after_a_directory_that_opens_early_are_found() {
        let (members, _, _) = parts(&[("a.txt", b"first"), ("b.txt", b"second")]);
        // The end record's size is what the entry takes; a size past the file
        // changes nothing about where the entries end.
        for (local, size) in [(0u32, 54u32), (0x7fff_0000, 54), (0, 1 << 20)] {
            // An extra field whose second length runs past the entry.
            let cut = [0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff];
            let mut zip = b"PK\x03\x04\0\0\0\0\0".to_vec();
            zip.extend_from_slice(&grow(&junk_header(local), &cut, b""));
            zip.extend_from_slice(&members);
            zip.extend_from_slice(&end_of(1, 512, size, 9));
            assert_eq!(texts(&zip), first_and_second(), "{local} {size}");
        }
    }

    /// Members that no directory lists lie in the bytes of an entry that no
    /// field it knows accounts for: after a frame that does not hold, in its
    /// comment, and in the body of a field of an id nobody reads.
    #[test]
    fn members_inside_a_directory_entry_are_found() {
        let (a, _, _) = parts(&[("a.txt", b"first")]);
        let (b, _, _) = parts(&[("b.txt", b"second")]);
        let cut = [0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff];
        let junk = |extra: &[u8], comment: &[u8]| {
            let entry = grow(&junk_header(0), extra, comment);
            let end = end_of(1, 512, entry.len() as u32, 9);
            [&b"PK\x03\x04\0\0\0\0\0"[..], &entry, &end].concat()
        };
        // In the rest of the extra field and in the comment.
        let zip = junk(&[&cut[..], &a].concat(), &b);
        assert_eq!(texts(&zip), first_and_second());
        // Wholly in the comment.
        let zip = junk(&cut, &[&a[..], &b].concat());
        assert_eq!(texts(&zip), first_and_second());
        // In a field of an id nobody reads, of an archive with a directory
        // that is well formed.
        let (members, directory, end) = parts(&[("a.txt", b"first")]);
        let mut field = vec![0xfe, 0xca];
        field.extend_from_slice(&(b.len() as u16).to_le_bytes());
        field.extend_from_slice(&b);
        let zip = [&members[..], &grow(&directory, &field, b""), &end].concat();
        assert_eq!(texts(&zip), first_and_second());
    }

    /// A member inside the name of an entry of an archive that is well formed
    /// otherwise: the same name in the local header and in the directory.
    #[test]
    fn a_member_inside_the_name_of_an_entry_is_found() {
        let (members, directory, end) = parts(&[("a.txt", b"first")]);
        let (hidden, _, _) = parts(&[("h.txt", b"hidden")]);
        let name = [&b"prefix-"[..], &hidden, b"-suffix"].concat();
        let length = (name.len() as u16).to_le_bytes();
        // The local header and the entry with the name in place of "a.txt".
        let local = [
            &members[..26],
            &length,
            &members[28..30],
            &name,
            &members[35..],
        ]
        .concat();
        let entry = [&directory[..28], &length, &directory[30..46], &name].concat();
        let mut end = end;
        end[16..20].copy_from_slice(&(local.len() as u32).to_le_bytes());
        let zip = [&local[..], &entry, &end].concat();
        assert_eq!(texts(&zip), [("h.txt".to_string(), b"hidden".to_vec())]);
    }

    #[test]
    fn long_ordinary_paths_hold_no_hidden_member() {
        let paths = [
            "a/very/long/directory/path/with/many/parts/one.txt",
            "a/very/long/directory/path/with/many/parts/two.txt",
            "another/long/path/that/is/longer/than/a/local/header.txt",
        ];
        let members: Vec<(&str, &[u8])> = paths.iter().map(|p| (*p, p.as_bytes())).collect();
        let (members, directory, end) = parts(&members);
        let zip = [&members[..], &directory, &end].concat();
        let names: Vec<_> = listed(&zip).into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, named(&paths));
    }

    /// What an entry holds that is not a member is no member: a field of zeros
    /// of an alignment, a comment of text, one that names a signature.
    #[test]
    fn what_a_directory_entry_holds_that_is_not_a_member_is_not_listed() {
        let (members, directory, end) = parts(&[("a.txt", b"first")]);
        let mut alignment = vec![0x35, 0xd9];
        alignment.extend_from_slice(&4096u16.to_le_bytes());
        alignment.extend_from_slice(&[0; 4096]);
        let text: &[u8] = b"a comment of plain text, longer than a local header";
        // A member whose version no writer gives: not a credible header.
        let (mut implausible, _, _) = parts(&[("h.txt", b"hidden")]);
        implausible[4..6].copy_from_slice(&[0xff, 0xff]);
        let cases: [(&[u8], &[u8]); 3] = [(&alignment, b""), (b"", text), (b"", &implausible)];
        for (extra, comment) in cases {
            let zip = [&members[..], &grow(&directory, extra, comment), &end].concat();
            let names: Vec<_> = listed(&zip).into_iter().map(|(n, _)| n).collect();
            assert_eq!(names, named(&["a.txt"]));
        }
    }

    /// The bytes inside a directory are not charged to the limit of the search
    /// outside it: a directory whose entries hold more of them than that limit
    /// is not a search that stopped.
    #[test]
    fn a_large_directory_of_unread_fields_is_not_a_search_that_stopped() {
        let (members, directory, end) = parts(&[("a.txt", b"first")]);
        let mut field = vec![0x35, 0xd9];
        field.extend_from_slice(&60_000u16.to_le_bytes());
        field.extend_from_slice(&vec![0; 60_000]);
        // 300 entries of 60 KB each, all for the one member: 18 MB, past the
        // 1 MiB of the search outside the directory set below.
        let mut all = Vec::new();
        for i in 0..300 {
            let mut entry = grow(&directory, &field, b"");
            if i > 0 {
                // Another name, the same member.
                entry[46..51].copy_from_slice(format!("{i:05}").as_bytes());
            }
            all.extend_from_slice(&entry);
        }
        let mut end = end;
        end[8..12].copy_from_slice(&[44, 1, 44, 1]);
        let zip = [&members[..], &all, &end].concat();
        let limits = Limits {
            max_buffer_bytes: 1 << 20,
            ..Limits::default()
        };
        assert!(zip.len() as u64 > limits.max_buffer_bytes);
        let names: Vec<_> = listed_under(&zip, limits)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert_eq!(names.len(), 300);
        assert!(
            !names.iter().any(|n| n == HIDDEN_SEARCH_TRUNCATED),
            "{names:?}"
        );
    }

    #[test]
    fn a_member_between_the_directory_and_the_end_record_is_found() {
        let (members, directory, end) = parts(&[("a.txt", b"first")]);
        let (hidden, _, _) = parts(&[("h.txt", b"hidden")]);
        let zip = [&members[..], &directory, &hidden, &end].concat();
        assert_eq!(
            listed(&zip),
            [
                ("a.txt".to_string(), b"first".to_vec()),
                ("h.txt".to_string(), b"hidden".to_vec())
            ]
        );
    }

    #[test]
    fn a_member_after_the_end_record_is_found() {
        let (members, directory, end) = parts(&[("a.txt", b"first")]);
        let (hidden, _, _) = parts(&[("h.txt", b"hidden")]);
        let zip = [&members[..], &directory, &end, &hidden].concat();
        assert_eq!(
            listed(&zip),
            [
                ("a.txt".to_string(), b"first".to_vec()),
                ("h.txt".to_string(), b"hidden".to_vec())
            ]
        );
    }

    /// What lies in a listed member's data, or in the end record's comment, is
    /// not a member the directory left out.
    #[test]
    fn a_nested_archive_and_a_comment_hold_no_hidden_member() {
        let (members, directory, end) = parts(&[("a.txt", b"first")]);
        let inner = [&members[..], &directory, &end].concat();
        let mut z = crate::zip_write::ZipWriter::new(Cursor::new(Vec::new()));
        let stored =
            crate::zip_write::FileOptions::default().method(crate::zip_write::Method::Stored);
        z.start_file("inner.zip", stored).unwrap();
        z.write_all(&inner).unwrap();
        let outer = z.finish().unwrap().into_inner();
        let names: Vec<_> = listed(&outer).into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, named(&["inner.zip"]));
        // A whole member in the comment.
        let (hidden, _, _) = parts(&[("h.txt", b"hidden")]);
        let (members, directory, mut end) = parts(&[("a.txt", b"first")]);
        end[20..22].copy_from_slice(&(hidden.len() as u16).to_le_bytes());
        let zip = [&members[..], &directory, &end, &hidden].concat();
        let names: Vec<_> = listed(&zip).into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, named(&["a.txt"]));
    }

    /// A member whose size runs to the end of the file reads the end record as
    /// the file has it, though the directory was found by the way a record
    /// that points elsewhere is read.
    #[test]
    fn a_member_running_into_the_end_record_reads_the_files_own_bytes() {
        let mut z = crate::zip_write::ZipWriter::new(Cursor::new(Vec::new()));
        let stored =
            crate::zip_write::FileOptions::default().method(crate::zip_write::Method::Stored);
        z.start_file("a.txt", stored).unwrap();
        z.write_all(b"hello").unwrap();
        let mut zip = z.finish().unwrap().into_inner();
        let end = zip.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();
        let entry = zip.windows(4).rposition(|w| w == b"PK\x01\x02").unwrap();
        // The record's directory offset is wrong, the member's right.
        let directory = u32::from_le_bytes(zip[end + 16..end + 20].try_into().unwrap());
        zip[end + 16..end + 20].copy_from_slice(&(directory - 7).to_le_bytes());
        // The member's sizes take it to the end of the file.
        let to_end = (zip.len() - 35) as u32;
        zip[entry + 20..entry + 24].copy_from_slice(&to_end.to_le_bytes());
        zip[entry + 24..entry + 28].copy_from_slice(&to_end.to_le_bytes());
        let mut budget = Budget::new(Limits::default());
        let entries = crate::extract(Format::Zip, &zip, &mut budget).unwrap();
        let first = &entries[0];
        assert_eq!(first.name, "a.txt");
        assert_eq!(&first.data[..], &zip[35..]);
    }

    #[test]
    fn an_appended_archive_is_consistent_under_either_numbering() {
        let zip = two_member_zip();
        assert!(directory_is_consistent(&zip));
        let prefix = [0x42u8; 100];
        assert!(directory_is_consistent(&[&prefix[..], &zip[..]].concat()));
        let mut shifted = zip.clone();
        shift_offsets(&mut shifted, 100);
        assert!(directory_is_consistent(
            &[&prefix[..], &shifted[..]].concat()
        ));
    }

    #[test]
    fn a_directory_that_does_not_match_its_members_is_not_consistent() {
        let zip = two_member_zip();
        let cd = zip.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        assert!(!directory_is_consistent(&zip[..cd]));
        let mut renamed = zip.clone();
        renamed[cd + 46] = b'z';
        assert!(!directory_is_consistent(&renamed));
        assert!(!directory_is_consistent(b"xxPK\x03\x04garbage"));
        assert!(!directory_is_consistent(b""));
    }

    /// Bytes after the archive that hold an end record marker whose comment
    /// would run past the file do not hide the archive: `directory_shift`
    /// skips such a record, and so must every other reader of the end.
    #[test]
    fn a_marker_after_the_archive_that_cannot_be_an_end_record_is_skipped() {
        let mut data = [0x42u8; 100].to_vec();
        data.extend_from_slice(&two_member_zip());
        let mut junk = b"PK\x05\x06".to_vec();
        junk.extend_from_slice(&[0; 16]);
        junk.extend_from_slice(&u16::MAX.to_le_bytes());
        data.extend_from_slice(&junk);
        assert!(directory_is_consistent(&data));
    }

    #[test]
    fn a_directory_is_checked_against_the_limits_an_extraction_has() {
        let mut z = crate::zip_write::ZipWriter::new(Cursor::new(Vec::new()));
        let options = crate::zip_write::FileOptions::default();
        z.start_file("zeros.bin", options).unwrap();
        z.write_all(&vec![0u8; 5 << 20]).unwrap();
        for name in ["a", "b"] {
            z.start_file(name, options).unwrap();
            z.write_all(b"x").unwrap();
        }
        let bytes = z.finish().unwrap().into_inner();
        let TailDirectory::Found(d) = directory_in_tail(&bytes, bytes.len() as u64) else {
            panic!("not opened");
        };
        assert_eq!(d.members[0].size, 5 << 20);
        assert!(
            d.members[0].compressed < 20_000,
            "{}",
            d.members[0].compressed
        );
        let total = (5 << 20) + 2;
        let with = |change: &dyn Fn(&mut Limits)| {
            let mut l = Limits {
                max_compression_ratio: u64::MAX,
                ..Limits::default()
            };
            change(&mut l);
            d.exceeds(&l).map(|(which, _)| which)
        };
        assert_eq!(with(&|_| {}), None);
        assert_eq!(with(&|l| l.max_members = 3), None);
        assert_eq!(with(&|l| l.max_members = 2), Some(DirectoryLimit::Members));
        // A member within the object limit is held, and the ratio is not asked.
        assert_eq!(with(&|l| l.max_compression_ratio = 200), None);
        assert_eq!(
            with(&|l| {
                l.max_compression_ratio = 200;
                l.max_buffer_bytes = 1 << 20;
            }),
            Some(DirectoryLimit::Ratio)
        );
        assert_eq!(with(&|l| l.max_extracted_bytes = total), None);
        assert_eq!(
            with(&|l| l.max_extracted_bytes = total - 1),
            Some(DirectoryLimit::Extracted)
        );
    }
}

/// The walk over a member that is neither Stored nor Deflated.
#[cfg(all(test, feature = "bzip2"))]
mod raw_codec_tests {
    use super::*;
    use std::io::Write;

    /// A one-member ZIP, central directory included.
    fn zip_of(method: u16, raw: &[u8], crc: u32, usz: u32) -> Vec<u8> {
        let fields = |v: &mut Vec<u8>| {
            v.extend_from_slice(&20u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&method.to_le_bytes());
            v.extend_from_slice(&[0; 4]);
            v.extend_from_slice(&crc.to_le_bytes());
            v.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            v.extend_from_slice(&usz.to_le_bytes());
            v.extend_from_slice(&5u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
        };
        let mut z = b"PK\x03\x04".to_vec();
        fields(&mut z);
        z.extend_from_slice(b"m.bin");
        z.extend_from_slice(raw);
        let mut cd = b"PK\x01\x02".to_vec();
        cd.extend_from_slice(&20u16.to_le_bytes());
        fields(&mut cd);
        cd.extend_from_slice(&[0; 6]);
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(b"m.bin");
        let cd_at = z.len() as u32;
        z.extend_from_slice(&cd);
        z.extend_from_slice(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
        z.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        z.extend_from_slice(&cd_at.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z
    }

    fn noise(n: usize) -> Vec<u8> {
        let mut x: u32 = 0x1234_5678;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 24) as u8
            })
            .collect()
    }

    fn bzip2(data: &[u8]) -> Vec<u8> {
        let mut w = ::bzip2::write::BzEncoder::new(Vec::new(), ::bzip2::Compression::new(1));
        w.write_all(data).unwrap();
        w.finish().unwrap()
    }

    fn entries(zip: &[u8]) -> Vec<Entry> {
        let mut budget = Budget::new(crate::Limits::default());
        crate::extract(crate::Format::Zip, &zip, &mut budget).unwrap()
    }

    /// Three 100 kB blocks, the last damaged: the first two are scanned and the
    /// member is reported.
    #[test]
    fn a_member_damaged_part_way_keeps_its_prefix_and_is_reported() {
        let data = noise(270_000);
        let mut raw = bzip2(&data);
        let at = raw.len() * 4 / 5;
        raw[at..].fill(0xff);
        let e = entries(&zip_of(12, &raw, 0, data.len() as u32));
        assert_eq!(e.len(), 1);
        assert!(
            e[0].data.len() >= 100_000 && data.starts_with(&e[0].data),
            "the blocks before the damage are lost: {} bytes",
            e[0].data.len()
        );
        assert!(
            e[0].unsupported.is_some(),
            "a member damaged part way came out whole"
        );
    }

    #[test]
    fn a_whole_member_is_not_reported() {
        let data = noise(270_000);
        let e = entries(&zip_of(12, &bzip2(&data), 0, data.len() as u32));
        assert!(e[0].unsupported.is_none() && e[0].data == data);
    }

    /// A bzip2 member of concatenated streams is all of them, listed in the
    /// directory or found by its local header alone.
    #[test]
    fn every_stream_of_a_bzip2_member_is_read() {
        let (a, b) = (noise(1000), b"the second stream".to_vec());
        let raw = [bzip2(&a), bzip2(&b)].concat();
        let both = [a, b].concat();
        let listed = zip_of(12, &raw, 0, both.len() as u32);
        let e = entries(&listed);
        assert_eq!(e[0].data, both, "listed");
        let cd = listed.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        let e = entries(&listed[..cd]);
        assert_eq!(e[0].data, both, "orphan");
    }
}

#[cfg(test)]
mod zip_ppmd_tests {
    use super::*;

    use super::super::ppmd8::RestoreMethod;

    /// [`raw_decoder`] over bytes in hand, read whole up to `cap`. `None` when
    /// there is no decoder or the codec's header is unreadable. A stream that
    /// fails part way gives the bytes decoded before the failure, with the
    /// damage in the result ([`crate::Salvaged`]); one larger than `cap` has
    /// `over_cap` set.
    fn decode_zip_raw(
        method: u16,
        raw: &[u8],
        usz: Option<u64>,
        cap: u64,
    ) -> Option<crate::Salvaged> {
        match raw_decoder(method, raw, 0, usz, cap) {
            Ok(r) => bounded_read_salvage(r, cap, true).ok(),
            Err(RawRefusal::TooBig) => Some(crate::Salvaged {
                data: Vec::new(),
                over_cap: true,
                undecoded: false,
                cut_short: false,
            }),
            Err(RawRefusal::Unsupported(_) | RawRefusal::Truncated) => None,
        }
    }

    /// APPNOTE 5.10.4: `wPPMd = (order - 1) + ((MB - 1) << 4) + (restore << 12)`,
    /// little-endian. The 7-Zip fixture's member starts with `05 00`.
    #[test]
    fn ppmd_params_follow_appnote() {
        assert_eq!(
            zip_ppmd_params([0x05, 0x00]),
            Some((6, 1 << 20, RestoreMethod::Restart))
        );
        assert_eq!(
            zip_ppmd_params([0x07, 0x11]),
            Some((8, 17 << 20, RestoreMethod::CutOff))
        );
        assert_eq!(
            zip_ppmd_params([0xff, 0x0f]),
            Some((16, 256 << 20, RestoreMethod::Restart))
        );
    }

    #[test]
    fn ppmd_params_reject_what_ppmd8_does_not_define() {
        // Order 1.
        assert!(zip_ppmd_params([0x00, 0x00]).is_none());
        // Restore method 2 (freeze) and the undefined 3-15.
        assert!(zip_ppmd_params([0x07, 0x20]).is_none());
        assert!(zip_ppmd_params([0x07, 0xf0]).is_none());
        // Too short to carry the header at all.
        for raw in [&[0x07u8][..], &[]] {
            assert!(decode_zip_raw(98, raw, Some(64), 1 << 20).is_none());
        }
    }

    /// A model larger than the buffer limit is refused before it is
    /// allocated, as a limit rather than as damage.
    #[test]
    fn ppmd_model_over_the_buffer_limit_is_too_big() {
        // order 6, 256 MB.
        let raw = [0xf5u8, 0x0f, 0xde, 0xad, 0xbe, 0xef];
        let s = decode_zip_raw(98, &raw, Some(64), 1 << 20).unwrap();
        assert!(s.over_cap && s.data.is_empty() && !s.undecoded);
        assert!(matches!(
            raw_decoder(98, &raw[..], 0, Some(64), 1 << 20),
            Err(RawRefusal::TooBig)
        ));
    }

    /// A payload that does not decode fails visibly rather than being dropped.
    #[test]
    fn ppmd_member_with_undecodable_payload_does_not_silently_vanish() {
        let mut budget = Budget::new(Limits::default());
        let cap = budget.reserve().unwrap();
        // Valid parameter header, garbage stream.
        let raw = [0x07u8, 0x01, 0xde, 0xad, 0xbe, 0xef];
        let s = decode_zip_raw(98, &raw, Some(64), cap).expect("a decoder is there");
        assert!(
            s.undecoded || s.cut_short,
            "a corrupt PPMd stream must say so, for the caller to report it"
        );
    }

    /// The first member of a 7-Zip archive (order 12, 1 MB, cut-off), with bits
    /// flipped and cut short: no panic, and never past the declared size.
    #[test]
    fn damaged_7zip_ppmd_member_never_panics_or_overruns() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/zip/7z_ppmd_large_then_small.zip"
        );
        let zip = crate::read_fixture(path).unwrap();
        let u32_at = |o: usize| u32::from_le_bytes(zip[o..o + 4].try_into().unwrap());
        let u16_at = |o: usize| u16::from_le_bytes([zip[o], zip[o + 1]]) as usize;
        let (comp, usz) = (u32_at(18) as usize, Some(u32_at(22) as u64));
        let start = LFH_LEN + u16_at(26) + u16_at(28);
        let member = &zip[start..start + comp];
        assert_eq!(member[..2], [0x0b, 0x10]);
        let cap = 1 << 20;
        let whole = decode_zip_raw(98, member, usz, cap).expect("intact member decodes");
        assert_eq!(
            (
                Some(whole.data.len() as u64),
                whole.over_cap,
                whole.undecoded
            ),
            (usz, false, false)
        );

        let flips = (2..18)
            .flat_map(|p| (0..8).map(move |b| (p, b)))
            .chain((18..member.len()).step_by(23).map(|p| (p, p % 8)));
        for (pos, bit) in flips {
            let mut bad = member.to_vec();
            bad[pos] ^= 1 << bit;
            if let Some(s) = decode_zip_raw(98, &bad, usz, cap) {
                assert!(Some(s.data.len() as u64) <= usz);
            }
        }
        for cut in (0..member.len()).step_by(97) {
            // The header's two bytes cut, nothing decodes; later, a prefix does
            // and the cut is the stream's running out, never a whole member.
            match decode_zip_raw(98, &member[..cut], usz, cap) {
                None => assert!(cut < 2, "cut at {cut}: no decoder"),
                Some(s) => assert!(
                    Some(s.data.len() as u64) < usz && (s.cut_short || s.undecoded),
                    "cut at {cut}: a truncated member is not a decoded one"
                ),
            }
        }
    }
}
