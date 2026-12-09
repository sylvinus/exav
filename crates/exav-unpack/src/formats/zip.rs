#![allow(unused_imports)]
#![cfg_attr(
    not(feature = "decrypt"),
    allow(dead_code, unused_mut, unreachable_code)
)]
#[cfg(feature = "decrypt")]
use super::zip_crypto;
use crate::zip_end::{EndRecord, end_records};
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
    /// for streaming (data-descriptor) archives (Info-ZIP `zip`'s default). `None`
    /// if the header carried no timestamp. Ignored for AES.
    pub dos_time_hi: Option<u8>,
}

/// Classify an error from the `zip` crate for one member.
///
/// Only a genuine I/O failure is a budget stop. A codec we have no decoder for,
/// or a header that doesn't parse, is not: the member is present and simply
/// unread, which is `UNSCANNABLE`. The distinction decides what happens next:
/// a `corrupt` stop is damage to this archive, while a budget stop aborts the
/// archive and, with it, the container holding it.
///
/// That containing scan is the reason this matters beyond the wording. A Word
/// document with an embedded ZIP whose central directory points outside the
/// carved slice raises `InvalidArchive` on entry 0; classifying it as a budget
/// stop propagated out of the ZIP, out of the OLE walk, and made the whole
/// document `LIMITS-EXCEEDED`, so its macro artifacts were never scanned and
/// every `Target:2` `Doc.*` signature was skipped on a document that carried a
/// live VBA project.
pub(crate) fn zip_entry_error(i: usize, e: &::zip::result::ZipError) -> LimitHit {
    let msg = format!("zip entry {i}: {e}");
    match e {
        ::zip::result::ZipError::Io(_) => LimitHit::new(msg),
        _ => LimitHit::corrupt(msg),
    }
}

/// Read the raw stored bytes of an encrypted member and classify its encryption
/// scheme + underlying compression method. For WinZip AES the member's
/// `compression()` is the `AesCrypto` wrapper, so the *real* method comes from
/// the 0x9901 AES extra field (parsed from the member's local extra data).
pub fn read_encrypted_member(
    file: &mut ::zip::read::ZipFile<'_, impl Read>,
    max_buffer: u64,
) -> Result<EncryptedMember, std::io::Error> {
    // The `zip` crate models a WinZip-AES member's `compression()` as a special
    // `Aes` method and stores the real method in the 0x9901 extra field.
    let (aes_strength, method) = parse_aes_extra(file.extra_data().as_deref())
        .map(|(s, m)| (Some(s), m))
        .unwrap_or((None, compression_to_u16(file.compression())));
    // High byte of the 16-bit DOS mod-time: the ZipCrypto check byte for
    // data-descriptor archives (captured before the body is consumed).
    let dos_time_hi = file.last_modified().map(|dt| (dt.timepart() >> 8) as u8);
    // Bound the whole-member ciphertext read by the global peak-buffer limit;
    // the declared member size is attacker-controlled.
    let mut raw = Vec::new();
    crate::source::read_capped(&mut *file, &mut raw, max_buffer.saturating_add(1))?;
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

/// A member's name for reporting: the decoded name, or the raw bytes read as
/// lossy UTF-8 when the archive's name does not decode.
fn member_name<R: Read>(file: &::zip::read::ZipFile<'_, R>) -> String {
    match file.name() {
        Ok(n) => n.into_owned(),
        Err(_) => String::from_utf8_lossy(file.name_raw()).into_owned(),
    }
}

/// Map the crate's `CompressionMethod` to the ZIP numeric method code we need
/// for post-decrypt decompression. Only Store/Deflate are decoded; anything else
/// is reported as Store (the bytes are passed through and scanned raw).
pub fn compression_to_u16(m: ::zip::CompressionMethod) -> u16 {
    match m {
        ::zip::CompressionMethod::Stored => 0,
        ::zip::CompressionMethod::Deflated => 8,
        _ => 0xffff,
    }
}

/// The ZIP numeric method code for a `CompressionMethod`, preserving the codec
/// identity (LZMA/BZIP2/ZSTD/XZ/PPMd) so [`raw_decoder`] can pick the right
/// decoder (APPNOTE 4.4.5).
// `CompressionMethod::Unsupported` is deprecated in the `zip` crate, but it is
// the only way to recover the raw method number for a codec the crate can't
// decode, which is exactly what we need to route to our own decoders.
#[allow(deprecated)]
pub(crate) fn zip_method_code(m: &::zip::CompressionMethod) -> u16 {
    use ::zip::CompressionMethod as C;
    // With only the `deflate-flate2` feature the crate collapses every codec it
    // can't handle (LZMA 14, BZIP2 12, ZSTD 93, XZ 95, PPMd 98, …) into
    // `Unsupported(code)`, so the real method number comes through there.
    match m {
        C::Stored => 0,
        C::Shrink => 1,
        C::Reduce(n) => 1 + u16::from(*n),
        C::Implode => 6,
        C::Deflated => 8,
        C::Unsupported(n) => *n,
        _ => 0xffff,
    }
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

/// Shrink, Reduce and Implode (methods 1-6) are decoded whole by the `zip`
/// crate: it reads the compressed bytes whole, then reserves the declared
/// size for the output. Both sizes come from the archive, so both have to fit
/// the buffer limit before the member is opened.
fn decoded_whole_too_big(method: u16, comp: u64, size: u64, max_buffer: u64) -> bool {
    (1..=6).contains(&method) && comp.max(size) > max_buffer
}

/// Deflate64 decoded as it is read. The crate's own reader ends with `Ok(0)`
/// when its input runs out mid-stream, the same as at the end of the stream;
/// this one returns `UnexpectedEof`, as [`crate::inflate::Inflate`] does.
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
    /// Decoding needs more memory than `--max-object-bytes` allows.
    TooBig,
}

/// A decoder, over a member's RAW compressed bytes, for a method the `zip`
/// crate itself can't decode, using exav's own decoders, so a payload behind
/// a codec the crate lacks is still scanned. The member is decoded as it is
/// read. `usz` is the declared uncompressed size (LZMA's and PPMd's decode
/// target), `None` when unknown: those two then decode to their end marker.
/// `max_buffer` bounds what a decoder allocates up front.
#[allow(unused_variables, unused_mut)]
pub(crate) fn raw_decoder<'a, R: Read + 'a>(
    method: u16,
    mut raw: R,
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
            // The dictionary is allocated up front. One larger than the output
            // is never consulted, so the output size bounds it for free; past
            // that, it is memory this scan may not claim.
            if u64::from(declared).min(size) > max_buffer {
                return Err(RawRefusal::TooBig);
            }
            let dict = crate::bounded_dict(declared, size);
            super::lzma::member_reader(raw, size, hdr[4], dict).ok_or(MALFORMED)
        }
        #[cfg(feature = "bzip2")]
        12 => Ok(Box::new(super::bzip2_rs::DecoderReader::new(raw))),
        #[cfg(feature = "zstd")]
        93 => Ok(Box::new(super::zstd::ZstdReader::new(raw))),
        // Method 95 = XZ: the raw member bytes are a complete .xz stream.
        #[cfg(feature = "xz")]
        95 => Ok(Box::new(super::xz::XzReader::new(raw))),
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

/// Parse the WinZip-AES 0x9901 extra field: `len(2)=7, ver(2), "AE"(2),
/// strength(1), method(2)`. Returns `(strength, real_method)`.
pub(crate) fn parse_aes_extra(extra: Option<&[u8]>) -> Option<(u8, u16)> {
    let mut data = extra?;
    while data.len() >= 4 {
        let id = u16::from_le_bytes([data[0], data[1]]);
        let len = u16::from_le_bytes([data[2], data[3]]) as usize;
        let body = crate::bytes::at(data, 4, len)?;
        if id == 0x9901 && body.len() >= 7 {
            let strength = body[4];
            let method = u16::from_le_bytes([body[5], body[6]]);
            return Some((strength, method));
        }
        data = &data[4 + len..];
    }
    None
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
    /// No password opens it.
    Locked,
    /// A password opens it, and its plaintext is over the per-member limit:
    /// it is left out ([`Budget::skip`]).
    Over,
}

/// Try each pool password against the encrypted member; on the first that
/// decrypts (verifier/MAC for AES, CRC check byte for ZipCrypto), decompress per
/// the real method and return the plaintext.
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
    let mut check_bytes = [(crc >> 24) as u8; 2];
    let check_bytes: &[u8] = match enc.dos_time_hi {
        Some(t) => {
            check_bytes[1] = t;
            &check_bytes
        }
        None => &check_bytes[..1],
    };
    // Candidate passwords: the caller/DB pool first, then exav's built-in list of
    // passwords commonly used by malware-distribution ZIPs (the AV-sharing
    // convention "infected", etc.) so a password-protected dropper is cracked with
    // no configuration, mirroring the Office `VelvetSweatshop` default. Built into
    // an owned list so it doesn't borrow `budget` across the mutable `reserve()`.
    let mut candidates: Vec<Vec<u8>> = budget
        .passwords
        .iter()
        .map(|p| p.as_bytes().to_vec())
        .collect();
    candidates.extend(
        super::DEFAULT_ARCHIVE_PASSWORDS
            .iter()
            .map(|p| p.as_bytes().to_vec()),
    );
    for pw in &candidates {
        let decrypted = match enc.aes_strength {
            Some(s) => zip_crypto::decrypt_aes(&enc.raw, s, pw),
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
                let Ok((buf, truncated)) = bounded_read(
                    flate2::read::DeflateDecoder::new(Cursor::new(&decrypted[..])),
                    cap,
                ) else {
                    continue;
                };
                if truncated {
                    return over(budget, buf.len());
                }
                buf
            }
            // A method we don't decode: hand back the decrypted (still-compressed)
            // bytes so name/size sigs and any embedded plaintext still match.
            _ => {
                if decrypted.len() as u64 > cap {
                    return over(budget, decrypted.len());
                }
                decrypted
            }
        };
        // Legacy ZipCrypto accepts on a single CRC byte (1/256 false-accept).
        // Validate the decompressed plaintext against the central-directory
        // CRC-32; on mismatch the password was wrong (or the member is corrupt),
        // so keep trying other passwords rather than handing back garbage that
        // would then be scanned as if it were the real cleartext. AES is already
        // authenticated by its verifier + HMAC, so this guards ZipCrypto only;
        // methods we don't decompress here can't be CRC-checked and fall through.
        if enc.aes_strength.is_none()
            && matches!(enc.method, 0 | 8)
            && zip_crypto::crc32_ieee(&out) != crc
        {
            continue;
        }
        return Ok(Decrypted::Plain(out));
    }
    Ok(Decrypted::Locked)
}

/// Open a ZIP whose offsets may count from an earlier start than the
/// archive's, as in a self-extractor or an archive appended to another file.
///
/// The crate takes the archive's start from the first central header at or
/// after the declared directory offset. With two archives back to back, that
/// is the first one's directory, and every member of the second reads at the
/// wrong place. The directory ends where the end record starts, so its real
/// position is the end record's less its size, as Info-ZIP reckons it; that is
/// tried first when a central header is there, and the crate's search after.
///
/// Or only the end record's directory offset is wrong, the members' offsets
/// counting from the start of the file. The crate applies one offset to both,
/// so it is given the file with the end record pointing where the directory
/// is. `unzip` reads such an archive, warning of "extra bytes".
fn open_archive<R: Read + Seek + Clone>(
    mut reader: R,
) -> ::zip::result::ZipResult<::zip::ZipArchive<Patched<R>>> {
    match directory_shift(&mut reader) {
        Some(Shift::Prepended(n)) => {
            let config = ::zip::read::Config {
                archive_offset: ::zip::read::ArchiveOffset::Known(n),
            };
            if let Ok(zip) = ::zip::ZipArchive::with_config(config, Patched::new(reader.clone())) {
                return Ok(zip);
            }
        }
        Some(Shift::Misplaced { field, directory }) => {
            let patched = Patched::with(reader.clone(), field, directory.to_le_bytes());
            if let Ok(zip) = ::zip::ZipArchive::new(patched) {
                return Ok(zip);
            }
        }
        None => {}
    }
    ::zip::ZipArchive::new(Patched::new(reader))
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
    let reader = TailReader {
        tail,
        start,
        size,
        pos: 0,
        missed: missed.clone(),
    };
    let Ok(zip) = open_archive(reader) else {
        return missed
            .get()
            .map_or(TailDirectory::NotZip, TailDirectory::Needs);
    };
    let mut members = Vec::with_capacity(zip.len());
    for i in 0..zip.len() {
        let Ok(m) = zip.by_index_data(i) else {
            return TailDirectory::NotZip;
        };
        members.push(DirectoryMember {
            name: entry_name(&m),
            size: m.size(),
            compressed: m.compressed_size(),
            header: m.header_start(),
        });
    }
    let end = tail_end(
        tail,
        start,
        Opened {
            dir_start: zip.central_directory_start(),
            archive_start: zip.offset(),
            entries: zip.len() as u64,
            comment: zip.comment(),
        },
    );
    TailDirectory::Found(Directory { members, end })
}

/// The name of a member of an opened directory, as its bytes give it.
fn entry_name(m: &::zip::read::ZipFileEntry<'_>) -> String {
    String::from_utf8_lossy(m.name_raw()).into_owned()
}

/// The member names of the central directory of `src`, read as `walk` opens
/// it; `None` when the reader opens none.
pub fn member_names(src: &dyn crate::source::ByteSource) -> Option<Vec<String>> {
    let zip = open_archive(crate::source::Reader::new(src)).ok()?;
    (0..zip.len())
        .map(|i| zip.by_index_data(i).ok().map(|m| entry_name(&m)))
        .collect()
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
    const LOCATOR_LEN: usize = 20;
    const ZIP64_LEN: usize = 56;
    let Opened {
        dir_start,
        archive_start,
        entries,
        comment,
    } = opened;
    let u64_at = |b: &[u8], i: usize| {
        let mut v = [0u8; 8];
        v.copy_from_slice(&b[i..i + 8]);
        u64::from_le_bytes(v)
    };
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
        else {
            return false;
        };
        if !locator.starts_with(b"PK\x06\x07") {
            return false;
        }
        let Some(rec_at) = archive_start.checked_add(u64_at(locator, 8)) else {
            return false;
        };
        let Some(i) = rec_at
            .checked_sub(start)
            .and_then(|i| usize::try_from(i).ok())
        else {
            return false;
        };
        let Some(rec) = i.checked_add(ZIP64_LEN).and_then(|to| tail.get(i..to)) else {
            return false;
        };
        rec.starts_with(b"PK\x06\x06")
            && u64_at(rec, 32) == entries
            && directory(u64_at(rec, 48), u64_at(rec, 40), rec_at)
            && rec_at
                .checked_add(12)
                .and_then(|e| e.checked_add(u64_at(rec, 4)))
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
            return Err(std::io::ErrorKind::UnexpectedEof.into());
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

/// Where a ZIP's central directory is, against where its end record says.
enum Shift {
    /// `n` bytes precede the archive, and every offset counts from its start.
    Prepended(u64),
    /// The directory is at `directory`, the end record's offset field at
    /// `field` says otherwise, and the members' offsets are right.
    Misplaced { field: u64, directory: u32 },
}

/// A reader over `inner` that reads the four bytes at `at` as `bytes`.
#[derive(Clone)]
pub(crate) struct Patched<R> {
    inner: R,
    at: u64,
    bytes: [u8; 4],
}

impl<R> Patched<R> {
    fn new(inner: R) -> Self {
        Self::with(inner, u64::MAX, [0; 4])
    }

    fn with(inner: R, at: u64, bytes: [u8; 4]) -> Self {
        Patched { inner, at, bytes }
    }
}

impl<R: Read + Seek> Read for Patched<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let pos = self.inner.stream_position()?;
        let n = self.inner.read(buf)?;
        for (i, b) in self.bytes.iter().enumerate() {
            let Some(p) = self.at.checked_add(i as u64) else {
                break;
            };
            if let Some(slot) = p
                .checked_sub(pos)
                .and_then(|d| usize::try_from(d).ok())
                .and_then(|d| buf[..n].get_mut(d))
            {
                *slot = *b;
            }
        }
        Ok(n)
    }
}

impl<R: Seek> Seek for Patched<R> {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(to)
    }
}

/// How the archive sits against its offsets, by the last end-of-central-
/// directory record in the file whose comment ends within it: the one the
/// crate tries first. `None` for ZIP64, an empty archive, or no central header
/// where that record puts the directory.
fn directory_shift<R: Read + Seek>(r: &mut R) -> Option<Shift> {
    directory_shift_within(r, u64::MAX)
}

/// [`directory_shift`] looking at the last `reach` bytes of the file and no
/// further back. An end record that closes an archive stapled to the end of a
/// file is within the longest comment of it, so a search for one that reads
/// the whole of a large file is a pass over it for nothing.
fn directory_shift_within<R: Read + Seek>(r: &mut R, reach: u64) -> Option<Shift> {
    use std::io::SeekFrom;
    const CHUNK: u64 = 1 << 16;
    let len = r.seek(SeekFrom::End(0)).ok()?;
    let mut rec = [0u8; EndRecord::LEN];
    let mut buf = Vec::new();
    // Chunks back from the end, each running 3 bytes into the next so a
    // signature across the seam is seen.
    let mut end = len;
    let found = 'found: loop {
        let start = end.saturating_sub(CHUNK);
        r.seek(SeekFrom::Start(start)).ok()?;
        buf.clear();
        r.by_ref().take(end - start).read_to_end(&mut buf).ok()?;
        for p in memchr::memmem::rfind_iter(&buf, b"PK\x05\x06") {
            let at = start + p as u64;
            r.seek(SeekFrom::Start(at)).ok()?;
            if r.read_exact(&mut rec).is_err() {
                continue;
            }
            if let Some(found) = EndRecord::parse(at, &rec, len - at) {
                break 'found found;
            }
        }
        if start == 0 || len - start >= reach {
            return None;
        }
        end = start + 3;
    };
    if !found.has_directory() {
        return None;
    }
    let at = found.at;
    let cd = at.checked_sub(u64::from(found.size))?;
    let n = cd.checked_sub(u64::from(found.offset))?;
    let mut head = [0u8; 46];
    r.seek(SeekFrom::Start(cd)).ok()?;
    r.read_exact(&mut head).ok()?;
    if !head.starts_with(b"PK\x01\x02") {
        return None;
    }
    // The first member's local header says which: shifted with the directory,
    // or where its offset puts it.
    let local = u64::from(u32::from_le_bytes([head[42], head[43], head[44], head[45]]));
    let mut is_local_header = |at: u64| {
        let mut sig = [0u8; 4];
        r.seek(SeekFrom::Start(at)).is_ok()
            && r.read_exact(&mut sig).is_ok()
            && sig == *b"PK\x03\x04"
    };
    if n > 0 && !is_local_header(local.saturating_add(n)) && is_local_header(local) {
        return Some(Shift::Misplaced {
            field: at + 16,
            directory: u32::try_from(cd).ok()?,
        });
    }
    Some(Shift::Prepended(n))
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
    let mut pos = 0usize;
    while pos + LFH_LEN <= data.len() {
        let Some(rel) = memfind(&data[pos..], b"PK\x03\x04") else {
            break;
        };
        let off = pos + rel;
        pos = off + 4;
        // Only structurally credible headers count as members: `PK\x03\x04` is
        // four bytes and occurs by chance, and treating a chance hit as a member
        // would report ordinary files unscannable.
        if !plausible_local_header(data, off) {
            continue;
        }
        if let Some(entry) = parse_local_member(data, off, true, budget)?
            && let Some(r) = visit(entry, budget)
        {
            return Ok(Some(r));
        }
    }
    Ok(None)
}

/// Byte length of a ZIP local file header before the name/extra fields
/// (APPNOTE 4.3.7).
const LFH_LEN: usize = 30;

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
        open_archive(crate::source::Reader::new(data))
            .ok()
            .map(|mut z| {
                (0..z.len())
                    .filter_map(|i| z.by_index_raw(i).ok().map(|f| f.header_start() as usize))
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
    const CDH_LEN: usize = 46;
    let u16_at = |p: usize| {
        crate::bytes::at(data, p, 2).map(|b| usize::from(u16::from_le_bytes([b[0], b[1]])))
    };
    let u32_at = |p: usize| {
        crate::bytes::at(data, p, 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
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
    let (entries, cd_size, cd_off) = (
        usize::from(end.entries),
        end.size as usize,
        end.offset as usize,
    );
    let Some(cd_start) = eocd.checked_sub(cd_size) else {
        return false;
    };
    // Where offset 0 of the archive's own numbering sits in `data`.
    let base = cd_start as i64 - cd_off as i64;
    let mut p = cd_start;
    for _ in 0..entries {
        if crate::bytes::at(data, p, 4) != Some(b"PK\x01\x02") {
            return false;
        }
        let (Some(n), Some(e), Some(c), Some(local)) = (
            u16_at(p + 28),
            u16_at(p + 30),
            u16_at(p + 32),
            u32_at(p + 42),
        ) else {
            return false;
        };
        let Some(name) = crate::bytes::at(data, p + CDH_LEN, n) else {
            return false;
        };
        let Ok(lo) = usize::try_from(base + local as i64) else {
            return false;
        };
        if crate::bytes::at(data, lo, 4) != Some(b"PK\x03\x04")
            || u16_at(lo + 26) != Some(n)
            || crate::bytes::at(data, lo + LFH_LEN, n) != Some(name)
        {
            return false;
        }
        p += CDH_LEN + n + e + c;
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
    // An unrecognised compression method makes the header *less* credible, but it
    // is not on its own disqualifying, and treating it as disqualifying is worse
    // than the false positives it prevents. A packer that stamps a nonsense method
    // (47506) on a member gets that member dropped by every reader gating on the
    // method, and a dropped member is a silent clean: the archive scans without
    // anyone looking inside it. So an unknown method is accepted when the name
    // corroborates the header instead. A chance `PK\x03\x04` is not followed by a
    // readable path, which is what makes the name a usable substitute signal.
    // `parse_local_member` then reports such a member unsupported rather than
    // pretending to decode it.
    if !KNOWN_METHODS.contains(&method)
        && !std::str::from_utf8(name).is_ok_and(|s| !s.chars().any(char::is_control))
    {
        return false;
    }
    left >= LFH_LEN + name_len + extra_len
}

/// Find the first occurrence of `needle` in `hay`.
fn memfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// CRC-32 (IEEE), as ZIP records it. Duplicated here rather than reached for in
/// `zip_crypto` because that module is gated on the `decrypt` feature, while the
/// false-encryption-flag check runs in every build, including the ZIP-only one.
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Whether a member whose "encrypted" bit is set in fact decodes as cleartext.
///
/// Verified by CRC-32 over the decoded bytes, so a `true` here is proof rather
/// than a guess: no key stream produces output matching the CRC the header
/// itself declares. Used to defeat the APK packer trick of flagging every
/// member encrypted (Android ignores the bit) purely to make scanners decline.
///
/// Conservative in both directions: it only ever *reduces* the number of
/// members treated as encrypted, and when it declines the member is still
/// reported, never silently dropped.
fn encryption_flag_is_a_lie(
    data: &[u8],
    data_start: usize,
    comp: usize,
    method: u16,
    flags: u16,
    crc: u32,
) -> bool {
    // Bit 3 puts the real CRC in a trailing data descriptor, leaving this field
    // zero: nothing to check against, so the flag stands.
    if flags & 0x08 != 0 || crc == 0 {
        return false;
    }
    // The probe decodes before any budget is reserved, so bound it. A member
    // larger than this stays reported-as-encrypted rather than scanned, which is
    // the safe direction: visible, not silent.
    const PROBE_MAX: usize = 64 << 20;
    if comp > PROBE_MAX {
        return false;
    }
    let Some(raw) = crate::bytes::at(data, data_start, comp) else {
        return false;
    };
    let plain = match method {
        0 => raw.to_vec(),
        8 => {
            match bounded_read_salvage(crate::inflate::Inflate::new(raw), PROBE_MAX as u64, true) {
                Ok(s) if !s.over_cap => s.data,
                _ => return false,
            }
        }
        // Anything else we would not decode even in the clear.
        _ => return false,
    };
    crc32_ieee(&plain) == crc
}

/// The plaintext of a member flagged encrypted whose bytes are in fact
/// cleartext, or `None` when the flag is telling the truth.
///
/// Proof, not inference: the returned bytes reproduce the CRC-32 the member's
/// own header declares. Only ever *reduces* the set of members treated as
/// encrypted; when it declines, the member is still reported as before.
///
/// Not gated on `decrypt`: no cipher is involved; the point is that these bytes
/// were never encrypted.
pub(crate) fn cleartext_despite_flag(enc: &EncryptedMember, crc: u32) -> Option<Vec<u8>> {
    // A real AES member carries the 0x9901 extra field, which no cleartext
    // member has any reason to; and with no CRC there is nothing to check.
    if crc == 0 || enc.aes_strength.is_some() {
        return None;
    }
    let plain = match enc.method {
        0 => enc.raw.clone(),
        8 => {
            let mut out = Vec::new();
            flate2::read::DeflateDecoder::new(Cursor::new(&enc.raw[..]))
                .read_to_end(&mut out)
                .ok()?;
            out
        }
        _ => return None,
    };
    (crc32_ieee(&plain) == crc).then_some(plain)
}

/// Parse one Local File Header at `off` (already vetted by
/// [`plausible_local_header`]) and extract its member.
///
/// A member this function cannot decode is reported as an
/// [`Entry::unsupported`], never dropped: the header is credible, so the bytes
/// *are* a member the target will extract, and omitting it would let the file be
/// reported clean on a scan that never looked inside it. `Ok(None)` is returned
/// only for a directory entry, which carries no content by definition.
///
/// `at_input_end` says the end of `data` is the end of the input, not of a
/// span with more of the file after it.
fn parse_local_member(
    data: &[u8],
    off: usize,
    at_input_end: bool,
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

    // A trailing '/' with no content is a directory entry: nothing at all to
    // scan, so skipping it hides nothing.
    if comp == 0 && name.ends_with('/') {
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

    // Bit 0: the member is encrypted. The orphan path has no central-directory
    // CRC to drive the ZipCrypto password check, so report it rather than guess.
    //
    // But the flag is checkable, not merely trustworthy, and on a live corpus it
    // lies: Android's ZIP reader ignores bit 0, so APK packers set it on *every*
    // member to make analysis tools refuse an archive the platform installs
    // happily. A member reported PASSWORD-PROTECTED is a member never scanned,
    // which is precisely the outcome the packer is buying. So before believing
    // the bit, try decoding the member as cleartext: a CRC-32 match over the
    // result proves the bytes were never encrypted, whatever the header claims.
    if flags & 0x01 != 0 {
        let crc = u32::from_le_bytes([h[14], h[15], h[16], h[17]]);
        let probe = usize::try_from(comp).unwrap_or(usize::MAX);
        if !encryption_flag_is_a_lie(data, data_start, probe, method, flags, crc) {
            return report("encrypted zip member (orphan local header)", true, budget);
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
        match data_descriptor(tail, zip64) {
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
            let why = (end > data.len() && !at_input_end).then_some(PAST_END);
            (present.to_vec(), why)
        }
        // Exav's own decoders, salvaging as the deflate arm does.
        _ => match raw_decoder(method, raw, usz, cap) {
            Ok(r) => {
                // Every stream of a bzip2 member, as the walk reads it.
                #[cfg(feature = "bzip2")]
                let r = match method {
                    12 => super::bzip2::content_reader(&raw, cap),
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
        unsupported,
        name,
        data: out,
        ..Entry::default()
    }))
}

/// Why a ZIP member's entry holds only part of its content.
const PART_WAY: &str =
    "zip member failed to decode part way; the bytes before the failure were scanned";

/// Why an orphan member's entry holds only the bytes of the span it was found
/// in, with more of the file after it.
const PAST_END: &str =
    "zip member runs past the end of the data it was found in; the bytes present were scanned";

/// A cleartext member's content. Stored and deflated members are decoded here
/// rather than by the crate: its deflate reader drops what it decoded in the
/// call that meets damage, and its CRC-32 failure is not told apart from
/// damage. Other codecs go through the crate as before. A deflated member
/// declaring 0 bytes compressed and uncompressed is empty (Civil 3D writes
/// them; Python's zipfile reads them so), not a stream cut before its first
/// block.
#[inline(never)]
pub(crate) fn member_reader<'a, R: Read + Seek>(
    zip: &'a mut ::zip::ZipArchive<R>,
    i: usize,
) -> ::zip::result::ZipResult<Box<dyn Read + 'a>> {
    use crate::inflate::{CrcCheck, Inflate};
    use ::zip::CompressionMethod as C;
    let method = zip.by_index_raw(i)?.compression();
    if !matches!(method, C::Stored | C::Deflated) {
        return Ok(Box::new(zip.by_index(i)?));
    }
    let raw = zip.by_index_raw(i)?;
    let crc = raw.crc32();
    let empty = raw.compressed_size() == 0 && raw.size() == 0;
    Ok(if method == C::Stored || empty {
        Box::new(CrcCheck::new(raw, crc))
    } else {
        Box::new(CrcCheck::new(Inflate::new(BufReader::new(raw)), crc))
    })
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
    let mut signed = memchr::memmem::find_iter(tail, b"PK\x07\x08");
    if let Some(sizes) = signed.find_map(|sig| sizes_if_data_ends_at(sig + 4, sig)) {
        return Some(sizes);
    }
    // Records that can follow a member: a local header, the central directory,
    // its digital signature, the end record, the ZIP64 end record.
    let next_record = |p: &usize| {
        matches!(
            tail.get(p + 2..p + 4),
            Some([3, 4] | [1, 2] | [5, 5] | [5, 6] | [6, 6])
        )
    };
    memchr::memmem::find_iter(tail, b"PK")
        .filter(next_record)
        .chain([tail.len()])
        .filter_map(|next| next.checked_sub(4 + 2 * width))
        .find_map(|crc| sizes_if_data_ends_at(crc, crc))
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
/// directory itself.
///
/// A member the directory omits lies in the space between the ones it names, so
/// those are the only places worth reading. On a well-formed archive, where the
/// members are laid out end to end, this is empty and costs nothing.
fn unclaimed_spans<R: Read + Seek>(
    zip: &mut ::zip::ZipArchive<R>,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
) -> (Vec<(u64, u64)>, std::collections::HashSet<u64>) {
    let cd = zip.central_directory_start();
    let mut claimed: Vec<(u64, u64)> = Vec::with_capacity(zip.len());
    let mut known = std::collections::HashSet::with_capacity(zip.len());
    for i in 0..zip.len() {
        if let Ok(f) = zip.by_index_raw(i) {
            let start = f.header_start();
            // A member the local header describes otherwise is read as the
            // local header says too, by the orphan scan: it is not known, and
            // it claims no space, least of all the bytes of another member.
            if !local_header_agrees(
                read,
                start,
                f.name_raw(),
                zip_method_code(&f.compression()),
                f.compressed_size(),
            ) {
                continue;
            }
            known.insert(start);
            // A member using a trailing data descriptor declares no data start,
            // so its extent is not knowable here. Claiming only the header
            // under-counts, which opens a gap that gets read and found to hold
            // this same member, which `known` is what rejects.
            let end = f
                .data_start()
                .map_or(start, |d| d.saturating_add(f.compressed_size()));
            claimed.push((start, end.min(cd)));
        }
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
    // A local header is 30 bytes; nothing shorter can hold one.
    gaps.retain(|(a, b)| b - a >= LFH_LEN as u64);
    (gaps, known)
}

/// Whether the local header at `start` says of a member what the central
/// directory says: its name, its method, and its compressed size when the
/// header carries one.
///
/// Readers differ in which they believe. The `zip` crate decodes with the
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
    let name = read(start + LFH_LEN as u64, name_len);
    name.len() < name_len || name == name_raw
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
    !(comp == 0 && name.ends_with(b"/"))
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

/// Read the given ranges, capped in total by [`MAX_ORPHAN_SCAN`].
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

/// How many bytes of unaccounted-for space a seekable ZIP will read looking for
/// members the central directory omits.
///
/// The search is bounded so that a large archive is never read whole: one whose
/// directory declares one small member and leaves gigabytes unclaimed would
/// otherwise turn opening it into a full read.
const MAX_ORPHAN_SCAN: u64 = 16 * 1024 * 1024;

/// When a member was last modified: the Unix time of its extended-timestamp
/// or NTFS extra field, as `unzip` prefers, else its DOS wall-clock time.
fn zip_mtime<'a>(
    extra: impl Iterator<Item = &'a ::zip::ExtraField>,
    dos: Option<::zip::DateTime>,
) -> Option<crate::Mtime> {
    // FILETIME counts 100 ns ticks from 1601; the Unix epoch is this many
    // seconds later.
    const FILETIME_EPOCH: i64 = 11_644_473_600;
    let unix = extra
        .filter_map(|x| match x {
            ::zip::ExtraField::ExtendedTimestamp(t) => t.mod_time().map(i64::from),
            ::zip::ExtraField::Ntfs(n) => i64::try_from(n.mtime() / 10_000_000)
                .ok()
                .map(|s| s - FILETIME_EPOCH),
            _ => None,
        })
        .next();
    unix.map(crate::Mtime::Unix).or_else(|| {
        dos.map(|d| crate::Mtime::Local {
            year: d.year(),
            month: d.month(),
            day: d.day(),
            hour: d.hour(),
            minute: d.minute(),
            second: d.second(),
        })
    })
}

/// Walk a ZIP off its source. Only the central directory and the members
/// actually read are fetched. A cleartext member is handed over as the
/// crate's decompressing reader, so a member decompressing to any size is
/// never held. An encrypted member is decrypted whole (decryption needs the
/// full ciphertext), bounded by the buffer limit.
/// What `walk` takes from the directory entry of a member.
struct RawEntry {
    name: String,
    is_dir: bool,
    encrypted: bool,
    comp: u64,
    size: u64,
    method: u16,
    mtime: Option<crate::Mtime>,
    mode: Option<u32>,
    local: Option<u16>,
    /// Where the member's data starts in the source.
    data_start: Option<u64>,
}

// The three below open a `ZipFile`, which holds the decoders of every codec
// inline: tens of kilobytes. Opened in `walk` itself, one would be in its frame
// for as long as a member is scanned, and a ZIP inside a ZIP inside a ZIP
// takes that once for each level.

#[inline(never)]
fn raw_entry<R: Read + Seek>(
    zip: &mut ::zip::ZipArchive<R>,
    src: &dyn crate::source::ByteSource,
    i: usize,
) -> ::zip::result::ZipResult<RawEntry> {
    let f = zip.by_index_raw(i)?;
    Ok(RawEntry {
        name: member_name(&f),
        is_dir: f.is_dir(),
        encrypted: f.encrypted(),
        comp: f.compressed_size(),
        size: f.size(),
        method: zip_method_code(&f.compression()),
        mtime: zip_mtime(f.extra_data_fields(), f.last_modified()),
        mode: f.unix_mode(),
        local: local_flags(&src.window(f.header_start() as usize, 8)),
        data_start: f.data_start(),
    })
}

#[inline(never)]
fn header_parses<R: Read + Seek>(
    zip: &mut ::zip::ZipArchive<R>,
    i: usize,
) -> ::zip::result::ZipResult<()> {
    zip.by_index_raw(i).map(|_| ())
}

#[inline(never)]
fn member_decodes<R: Read + Seek>(zip: &mut ::zip::ZipArchive<R>, i: usize) -> bool {
    zip.by_index(i).is_ok()
}

/// Can the local-header salvage produce a member here? Only used after the
/// directory failed and the source is too large to buffer. Check the same
/// headers as `scan_orphan_locals`, including ones after a spurious first hit.
/// A short read or a buffer too small for the check leaves the limit in force.
fn may_have_orphan_local(
    src: &dyn crate::source::ByteSource,
    budget: &mut Budget,
) -> Result<bool, LimitHit> {
    let lookahead = LFH_LEN + MAX_NAME - 1;
    let window = budget.limits().max_buffer_bytes.min(1024 * 1024) as usize;
    if window <= 2 * lookahead {
        return Ok(true);
    }
    let mut at = 0;
    while src.len() - at >= LFH_LEN {
        let size = window.min(src.len() - at);
        budget.charge_scan(size as u64)?;
        let bytes = src.window(at, size);
        if bytes.len() != size {
            return Ok(true);
        }
        let last = size == src.len() - at;
        let owned = if last { size } else { size - lookahead };
        for off in memchr::memmem::find_iter(&bytes, b"PK\x03\x04").take_while(|&i| i < owned) {
            if plausible_header_at(&bytes[off..], src.len() - at - off) {
                return Ok(true);
            }
        }
        at += owned;
    }
    Ok(src.read_error().is_some())
}

pub(crate) fn walk(
    src: &dyn crate::source::ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    use crate::stream::{MemberMeta, emit_entry, emit_range, emit_stream, whole};
    // A forged or corrupt central directory (a bad CDFH offset in the EOCD,
    // say) makes the seekable walk impossible, but the members' local file
    // headers are still in the file. Fall back to reading the archive whole
    // and the local-header salvage, so a malformed archive still has its
    // members scanned rather than being written off (matching clamd).
    let mut zip = match open_archive(crate::source::Reader::new(src)) {
        Ok(z) => z,
        Err(_)
            if src.len() as u64 > budget.limits().max_buffer_bytes
                && src.as_slice().is_none()
                && !may_have_orphan_local(src, budget)? =>
        {
            return Ok(None);
        }
        Err(_) => return whole(Format::Zip, src, budget, visit),
    };
    // A member left unread for a limit is reported after the rest are scanned
    // (`Budget::skip`).
    for i in 0..zip.len() {
        budget.count_entry()?;
        // Peek metadata with the RAW reader: it never invokes the crate
        // decryptor, so it succeeds for encrypted members too.
        // A member whose header will not parse costs only itself. Abandoning
        // the walk here would strand every later member: `hidden_members`
        // skips them as listed, so a payload behind one bad directory pointer
        // would never be scanned.
        if let Err(e) = header_parses(&mut zip, i) {
            let hit = zip_entry_error(i, &e);
            if !hit.is_corrupt() {
                return Err(hit);
            }
            let meta = MemberMeta {
                name: format!("zip entry {i}"),
                unsupported: Some("ZIP member header will not parse"),
                ..MemberMeta::default()
            };
            if let Some(t) = visit(&meta, None, budget) {
                return Ok(Some(t));
            }
            continue;
        }
        let RawEntry {
            name,
            is_dir,
            encrypted,
            comp,
            size,
            method,
            mtime,
            mode,
            local,
            data_start,
        } = raw_entry(&mut zip, src, i).map_err(|e| zip_entry_error(i, &e))?;
        // `is_dir()` is true purely because the name ends in '/'. A JAR packer
        // buys exactly that: `kingDavid/9.class/` holds a real deflate-compressed
        // class that the JVM loads by name, while every ZIP tool discards it as a
        // folder. Skip only what carries nothing at all: a "directory" with
        // content is content.
        if is_dir && comp == 0 {
            // Counted toward the file budget above, and handed over only to
            // a caller that makes directories.
            if budget.visit_directories {
                let meta = MemberMeta {
                    name,
                    mtime,
                    mode: Some(mode.map_or(0o040755, |m| 0o040000 | (m & 0o7777))),
                    ..MemberMeta::default()
                };
                if let Some(t) = visit(&meta, None, budget) {
                    return Ok(Some(t));
                }
            }
            continue;
        }
        let mut meta = MemberMeta {
            name,
            comp_size: comp,
            size: Some(size),
            encrypted,
            zip_local_flags: local,
            mtime,
            mode,
            zip_method: Some(method),
            ..MemberMeta::default()
        };
        if encrypted {
            if let Some(t) = walk_encrypted(&mut zip, i, meta, budget, visit)? {
                return Ok(Some(t));
            }
            continue;
        }
        let max_buffer = budget.limits.max_buffer_bytes;
        if decoded_whole_too_big(method, comp, size, max_buffer) {
            budget.skip(format_args!(
                "zip member '{}' is decoded whole and is larger than \
                 --max-object-bytes {max_buffer}",
                crate::tree::quoted(&meta.name)
            ));
            continue;
        }
        // A codec the `zip` crate lacks fails here rather than in our own
        // decoder, so fall back to the raw bytes and decode them ourselves.
        // Probe first so the borrow of `zip` ends before the fallback needs it.
        let mut file = match member_decodes(&mut zip, i) {
            true => member_reader(&mut zip, i).map_err(|e| zip_entry_error(i, &e))?,
            false => {
                let out = walk_raw_decode(&mut zip, src, i, meta, budget, visit)?;
                if let Some(t) = out {
                    return Ok(Some(t));
                }
                continue;
            }
        };
        // A stored member is its bytes in the archive, as `member_reader` reads
        // them.
        let out = match data_start {
            Some(start) if method == 0 => {
                emit_range(&mut meta, (start, comp), &mut file, budget, visit)?
            }
            _ => emit_stream(&meta, &mut file, budget, visit)?,
        };
        if let Some(t) = out {
            return Ok(Some(t));
        }
    }
    // Members left out of the central directory while their local headers and
    // data stay in the file, which is what the target extracts.
    for entry in hidden_members(zip, src, budget)? {
        if let Some(t) = emit_entry(entry, budget, visit)? {
            return Ok(Some(t));
        }
    }
    Ok(None)
}

/// A member's raw bytes behind the decoder for its method.
struct RawMember<'a> {
    method: u16,
    usz: u64,
    data_start: Option<u64>,
    decoder: Result<Box<dyn Read + 'a>, RawRefusal>,
}

/// Opens member `i` raw and puts its decoder on it. Kept out of
/// `walk_raw_decode`: a `ZipFile` is tens of kilobytes, and a frame that held
/// one would stay on the stack while the member is scanned.
#[inline(never)]
fn raw_member<'a, R: Read + Seek>(
    zip: &'a mut ::zip::ZipArchive<R>,
    i: usize,
    cap: u64,
) -> Option<RawMember<'a>> {
    let f = zip.by_index_raw(i).ok()?;
    let method = zip_method_code(&f.compression());
    let usz = f.size();
    let data_start = f.data_start();
    Some(RawMember {
        method,
        usz,
        data_start,
        decoder: raw_decoder(method, f, Some(usz), cap),
    })
}

/// Decode a member the `zip` crate refused, from its RAW bytes, using exav's own
/// codec set, as it is read. The member is visited once: decoded, or as a
/// marker saying why it could not be. A decoder needing more memory than the
/// buffer limit leaves the member unread, and the limit is left for the walk to
/// report once the other members are scanned (`Budget::skip`).
#[inline(never)]
fn walk_raw_decode<R: Read + Seek>(
    zip: &mut ::zip::ZipArchive<R>,
    src: &dyn crate::source::ByteSource,
    i: usize,
    mut meta: crate::stream::MemberMeta,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let cap = budget.limits.max_buffer_bytes;
    let Some(RawMember {
        method,
        usz,
        data_start,
        decoder,
    }) = raw_member(zip, i, cap)
    else {
        meta.unsupported = Some("ZIP member header will not parse");
        return Ok(visit(&meta, None, budget));
    };
    match decoder {
        // Every stream of a bzip2 member, as the `.bz2` reader reads them: a
        // reader of the first alone leaves the others undecoded and unsaid.
        #[cfg(feature = "bzip2")]
        Ok(_) if method == 12 && data_start.is_some() => {
            let start = crate::bytes::to_usize(data_start.unwrap_or(0));
            let member =
                crate::source::Sub::new(src, start, crate::bytes::to_usize(meta.comp_size));
            let mut r = super::bzip2::content_reader(&member, cap);
            crate::stream::emit_stream(&meta, &mut r, budget, visit)
        }
        Ok(mut r) => crate::stream::emit_stream(&meta, &mut r, budget, visit),
        Err(RawRefusal::Unsupported(_)) if !defined_method(method) && data_start.is_some() => {
            // A method no ZIP specification defines is no codec at all.
            // Android's reader takes such a member as stored, its declared
            // uncompressed size long, and APK packers give the manifest a
            // made-up method so that other readers skip it. Read it as
            // Android does.
            let start = data_start.unwrap_or(0) as usize;
            let len = (usz as usize).min(src.len().saturating_sub(start));
            let name = crate::tree::quoted(&meta.name);
            let member = format_args!("zip member '{name}'");
            if budget.reserve_for(len as u64, member)?.is_none() {
                return Ok(None);
            }
            budget.commit(len as u64);
            let bytes = src.window(start, len).into_owned();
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

/// One encrypted ZIP member: try the password pool and hand over the
/// plaintext on success, else a metadata-only unsupported member, so the
/// caller reports it without masking later members.
#[inline(never)]
fn walk_encrypted<R: Read + Seek>(
    zip: &mut ::zip::ZipArchive<R>,
    i: usize,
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
    // Disprove the flag BEFORE any `decrypt` gating: the check decrypts nothing,
    // it proves by CRC-32 that these bytes were never ciphertext.
    let max_buffer = budget.limits.max_buffer_bytes;
    let (crc, enc) = {
        let mut f = zip.by_index_raw(i).map_err(|e| zip_entry_error(i, &e))?;
        let crc = f.crc32();
        match read_encrypted_member(&mut f, max_buffer) {
            Ok(e) => (crc, e),
            Err(_) => return Ok(visit(&unsupported_meta, None, budget)),
        }
    };
    // The bit can lie: an APK packer sets it on every member because
    // Android's ZIP reader ignores it, buying a PASSWORD-PROTECTED report on
    // an archive the platform installs happily. A CRC-32 match over a plain
    // decode proves the bytes were never encrypted.
    // The member stays `encrypted`, as its header says: that is what `.cdb`
    // signatures and `--alert-encrypted` key on. Its content is handed over.
    if let Some(plain) = cleartext_despite_flag(&enc, crc) {
        budget.commit(plain.len() as u64);
        return emit_bytes(&meta, Some(plain), budget, visit);
    }
    // Actually encrypted. Without the `decrypt` feature there is no cipher
    // stack compiled in, so report it: never decrypted, never silently clean.
    #[cfg(not(feature = "decrypt"))]
    {
        Ok(visit(&unsupported_meta, None, budget))
    }
    #[cfg(feature = "decrypt")]
    {
        match decrypt_zip_member(&enc, crc, budget)? {
            Decrypted::Plain(plain) => {
                budget.commit(plain.len() as u64);
                // Decrypted: the plaintext is scanned AND the member is still
                // reported as having been encrypted.
                emit_bytes(&meta, Some(plain), budget, visit)
            }
            Decrypted::Locked => Ok(visit(&unsupported_meta, None, budget)),
            Decrypted::Over => Ok(None),
        }
    }
}

/// The members `zip`'s central directory omits, decoded, for a walk that has
/// already been through the ones it lists.
///
/// Over the same bounded search [`ZipMembers`] uses: only the space the
/// directory leaves unaccounted for is read, up to [`MAX_ORPHAN_SCAN`], and a
/// search that stops there yields a member saying so.
#[inline(never)]
pub(crate) fn hidden_members<Rd: Read + Seek>(
    mut zip: ::zip::ZipArchive<Rd>,
    src: &dyn crate::source::ByteSource,
    budget: &mut Budget,
) -> Result<Vec<Entry>, LimitHit> {
    let (gaps, known) = unclaimed_spans(&mut zip, &|at, len| {
        usize::try_from(at).map_or_else(|_| Vec::new(), |at| src.window(at, len).into_owned())
    });
    if gaps.is_empty() {
        return Ok(Vec::new());
    }
    let mut reader = zip.into_inner();
    let (unclaimed, truncated) = read_spans(&mut reader, &gaps, MAX_ORPHAN_SCAN)?;
    let mut out = Vec::new();
    for (span, off) in find_orphans(&unclaimed, &known) {
        // A span ends where a listed member or the directory starts.
        if let Some(entry) = parse_local_member(&unclaimed[span].1, off, false, budget)? {
            out.push(entry);
        }
    }
    if truncated {
        budget.count_entry()?;
        out.push(Entry::unsupported(
            HIDDEN_SEARCH_TRUNCATED.to_string(),
            0,
            false,
            "the search for members hidden from the central directory \
             reached its size limit with space left unexamined",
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

    #[test]
    fn oversized_zip_salvage_checks_for_members_before_reporting_a_buffer_limit() {
        use crate::source::BlockCache;
        use std::io::Cursor;

        let cap = 64 * 1024;
        let mut carrier = vec![0xff; cap * 3];
        carrier[..4].copy_from_slice(b"PK\x03\x04");

        let inspect = |data: &[u8], scan_budget| {
            let src = BlockCache::new(Cursor::new(data)).unwrap();
            let mut budget = Budget::new(crate::Limits {
                max_buffer_bytes: cap as u64,
                max_scanned_bytes: scan_budget,
                ..crate::Limits::default()
            });
            walk(&src, &mut budget, &mut |_, _, _| {
                panic!("unexpected member")
            })
        };

        assert!(inspect(&carrier, u64::MAX).unwrap().is_none());
        assert!(inspect(&carrier, cap as u64).is_err());

        // Directory-less, but with a recoverable local entry beyond the noise.
        // Include headers and names straddling a read boundary.
        let archive = zip(&[("notes.txt", b"hello")], b"", 0, false);
        let local = &archive[..directory_at(&archive) as usize];
        for off in [cap - LFH_LEN - MAX_NAME, cap - 2, cap, 2 * cap] {
            let mut data = carrier.clone();
            data[off..off + local.len()].copy_from_slice(local);
            let error = inspect(&data, u64::MAX).unwrap_err();
            assert!(error.to_string().contains("buffer limit"), "{error}");
        }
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
        let mut z = ::zip::ZipWriter::new(Cursor::new(Vec::new()));
        for name in ["a.txt", "b.txt"] {
            z.start_file(name, ::zip::write::SimpleFileOptions::default())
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
        let mut z = ::zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = ::zip::write::SimpleFileOptions::default();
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

/// The walk over a member of a codec the `zip` crate does not decode.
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
        match raw_decoder(method, raw, usz, cap) {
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
            raw_decoder(98, &raw[..], Some(64), 1 << 20),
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
