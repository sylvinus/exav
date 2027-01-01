#![allow(dead_code)]
use super::crypto::decrypt_arj_data;
use super::decode_fastest::decode_fastest;
use super::encryption::ArjEncryption;
use super::local_file_header::{CompressionMethod, LocalFileHeader};
use super::main_header::MainHeader;
use crate::formats::lzh::{Decoder, Method};
use crate::kdf::Kdf;
use std::io::Read;
use std::sync::Arc;

const MAX_HEADER_SIZE: usize = 2600;
const ARJ_MAGIC_1: u8 = 0x60;
const ARJ_MAGIC_2: u8 = 0xEA;

/// The next header from `pos`, which is searched for from there. A header whose
/// CRC-32 does not hold is read as it stands unless `strict`: a stale checksum
/// hides nothing, and ClamAV does not look at it.
fn read_header(data: &[u8], pos: &mut usize, strict: bool) -> Option<Vec<u8>> {
    let mut u8_buf = [0u8; 1];
    loop {
        if *pos >= data.len() {
            return None;
        }
        u8_buf[0] = data[*pos];
        *pos += 1;
        if u8_buf[0] != ARJ_MAGIC_1 {
            continue;
        }
        if *pos >= data.len() {
            return None;
        }
        u8_buf[0] = data[*pos];
        *pos += 1;
        if u8_buf[0] == ARJ_MAGIC_2 {
            break;
        }
    }

    if *pos + 2 > data.len() {
        return None;
    }
    let header_size = data[*pos] as u16 | (data[*pos + 1] as u16) << 8;
    *pos += 2;

    if header_size == 0 {
        return Some(Vec::new());
    }
    if header_size as usize > MAX_HEADER_SIZE {
        return None;
    }

    let hs = header_size as usize;
    if *pos + hs + 4 > data.len() {
        return None;
    }
    let header_bytes = data[*pos..*pos + hs].to_vec();
    *pos += hs;

    let mut crc = [0u8; 4];
    crc.copy_from_slice(&data[*pos..*pos + 4]);
    *pos += 4;

    let checksum = crc32fast::hash(&header_bytes);
    let expected = u32::from_le_bytes(crc);
    if strict && checksum != expected {
        return None;
    }

    Some(header_bytes)
}

/// Go past the extended headers at `pos`, to the member's data. As in
/// [`read_header`], a CRC-32 that does not hold counts only when `strict`.
/// `false`: where the data starts is not known.
fn read_extended_headers(data: &[u8], pos: &mut usize, strict: bool) -> bool {
    loop {
        if *pos + 2 > data.len() {
            return false;
        }
        let ext_header_size = data[*pos] as u16 | (data[*pos + 1] as u16) << 8;
        *pos += 2;
        if ext_header_size == 0 {
            return true;
        }
        let ehs = ext_header_size as usize;
        if *pos + ehs + 4 > data.len() {
            return false;
        }
        let header = &data[*pos..*pos + ehs];
        *pos += ehs;

        let mut crc = [0u8; 4];
        crc.copy_from_slice(&data[*pos..*pos + 4]);
        *pos += 4;

        let checksum = crc32fast::hash(header);
        let expected = u32::from_le_bytes(crc);
        if strict && checksum != expected {
            return false;
        }
    }
}

pub struct ArjArchive {
    data: Vec<u8>,
    pos: usize,
    passwords: Vec<String>,
    /// What GOST key setups are charged to.
    kdf: Option<Arc<Kdf>>,
    /// Set when header parsing failed part-way rather than reaching the archive's
    /// end marker. The iterator can only say "no more entries", so without this
    /// the caller cannot tell a clean end from a walk that stopped early — and
    /// members after the break would vanish silently.
    stopped_early: bool,
    /// A header whose CRC-32 does not hold is refused.
    strict: bool,
    /// How many bytes [`Self::read`] decrypted and decoded.
    pub work: u64,
}

impl ArjArchive {
    /// The archive in `data`. With `strict`, a header whose CRC-32 does not hold
    /// ends the reading of the archive, as damage.
    pub fn new(data: Vec<u8>, strict: bool) -> Option<Self> {
        let mut pos = 0;
        let header_bytes = read_header(&data, &mut pos, strict)?;
        if header_bytes.is_empty() {
            return None;
        }
        let _header = MainHeader::load_from(&header_bytes)?;
        // The first member's header is searched for from where this stops.
        read_extended_headers(&data, &mut pos, strict);

        Some(Self {
            data,
            pos,
            passwords: Vec::new(),
            kdf: None,
            stopped_early: false,
            strict,
            work: 0,
        })
    }

    /// Candidate passwords tried against garbled (encrypted) members, and the
    /// bound their GOST key setups count in.
    pub fn set_passwords(&mut self, passwords: Vec<String>, kdf: Arc<Kdf>) {
        self.passwords = passwords;
        self.kdf = Some(kdf);
    }

    pub fn get_encryption_type(&self) -> Option<ArjEncryption> {
        let mut pos = 0;
        let header_bytes = read_header(&self.data, &mut pos, self.strict)?;
        let header = MainHeader::load_from(&header_bytes)?;
        ArjEncryption::from_version(header.encryption_version, header.is_gabled())
    }

    pub fn get_next_entry(&mut self) -> Option<LocalFileHeader> {
        let Some(header_bytes) = read_header(&self.data, &mut self.pos, self.strict) else {
            // A bad header CRC when headers are checked, an implausible header
            // size or a truncated read. Any of these ends the walk with members
            // still ahead of us.
            self.stopped_early = true;
            return None;
        };
        if header_bytes.is_empty() {
            return None; // the archive's own end marker: a clean finish
        }
        let Some(hdr) = LocalFileHeader::load_from(&header_bytes) else {
            self.stopped_early = true;
            return None;
        };
        if !read_extended_headers(&self.data, &mut self.pos, self.strict) {
            self.stopped_early = true;
            return None;
        }
        Some(hdr)
    }

    /// Did enumeration stop on a malformed header rather than the end marker?
    /// When true, members after the break were never seen.
    pub fn stopped_early(&self) -> bool {
        self.stopped_early
    }

    pub fn skip(&mut self, header: &LocalFileHeader) -> bool {
        match self.member_end(header) {
            Some(skip_to) => {
                self.pos = skip_to;
                true
            }
            None => false,
        }
    }

    /// Where the member's data ends, if it lies inside the file (the sum wraps
    /// on a 32-bit build).
    fn member_end(&self, header: &LocalFileHeader) -> Option<usize> {
        let end = self.pos.checked_add(header.compressed_size as usize)?;
        (end <= self.data.len()).then_some(end)
    }

    pub fn read(&mut self, header: &LocalFileHeader, verify_checksum: bool) -> Option<Vec<u8>> {
        let Some(end) = self.member_end(header) else {
            self.skip(header);
            return None;
        };
        let raw = self.data[self.pos..end].to_vec();
        self.pos = end;

        if header.is_garbled() {
            // Garbled (encrypted) member: try each candidate password. The content
            // CRC-32 is the only reliable password check for garbled data, so it
            // is enforced here even when checksum verification is otherwise off —
            // otherwise a wrong password could yield right-sized garbage. Returns
            // `None` (→ surfaced as an encrypted member) when no password works.
            let enc = self.get_encryption_type();
            let ftime: u32 = header.date_time_modified.into();
            for pw in &self.passwords {
                if enc == Some(ArjEncryption::Gost40)
                    && self.kdf.as_ref().is_some_and(|k| !k.charge_gost40())
                {
                    break;
                }
                let mut buf = raw.clone();
                decrypt_arj_data(&mut buf, enc, pw, header.password_modifier, ftime);
                self.work += buf.len() as u64;
                if let Some(out) = decompress_chunk(
                    &buf,
                    header.original_size as usize,
                    &header.compression_method,
                    &mut self.work,
                ) && out.len() == header.original_size as usize
                    && crc32fast::hash(&out) == header.original_crc32
                {
                    return Some(out);
                }
            }
            return None;
        }

        let uncompressed = decompress_chunk(
            &raw,
            header.original_size as usize,
            &header.compression_method,
            &mut self.work,
        )?;

        if uncompressed.len() != header.original_size as usize {
            return None;
        }

        // Content CRC-32: only enforced when checksum verification is on. By
        // default a scanner scans the decompressed bytes regardless of the CRC
        // (a corrupted checksum must not hide the payload). The size check above
        // still guards against a truncated or garbage decode.
        if verify_checksum && crc32fast::hash(&uncompressed) != header.original_crc32 {
            return None;
        }

        Some(uncompressed)
    }
}

/// The content of a member. What decodes, before a failure too, is added to
/// `work`.
fn decompress_chunk(
    compressed: &[u8],
    original_size: usize,
    method: &CompressionMethod,
    work: &mut u64,
) -> Option<Vec<u8>> {
    let mut content = Vec::new();
    let whole = match method {
        CompressionMethod::Stored => {
            content = compressed.to_vec();
            Some(())
        }
        CompressionMethod::CompressedMost
        | CompressionMethod::Compressed
        | CompressionMethod::CompressedFaster => {
            let mut packed = compressed;
            content.reserve(crate::cap_prealloc(original_size));
            Decoder::new(Method::Lh7, &mut packed, original_size as u64)
                .read_to_end(&mut content)
                .ok()
                .map(|_| ())
        }
        CompressionMethod::CompressedFastest => {
            content.reserve(crate::cap_prealloc(original_size));
            decode_fastest(compressed, original_size, &mut content)
        }
        CompressionMethod::NoDataNoCrc
        | CompressionMethod::NoData
        | CompressionMethod::Unknown(_) => None,
    };
    *work += content.len() as u64;
    whole.map(|()| content)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A member whose data starts at the top of the address space has no end
    /// inside the file: the sum is refused, not wrapped.
    #[test]
    fn a_member_past_the_top_of_the_address_space_is_not_in_the_file() {
        let path = format!("{}/tests/fixtures/sample.arj", env!("CARGO_MANIFEST_DIR"));
        let mut arc = ArjArchive::new(std::fs::read(path).unwrap(), true).unwrap();
        let header = arc.get_next_entry().unwrap();
        assert!(header.compressed_size > 0);
        arc.pos = usize::MAX - 3;
        assert!(!arc.skip(&header));
        assert!(arc.read(&header, false).is_none());
    }
}
