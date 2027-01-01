//! Password-protected Office documents for the scanner: legacy workbooks, whose
//! schemes [`offcrypto`](super::offcrypto) has, and the two schemes of OOXML
//! packages, here. Implemented clean-room from [MS-OFFCRYPTO].
//!
//! The headline case is the well-known default password **`VelvetSweatshop`**:
//! Excel encrypts with it by default so the file opens with no prompt, which
//! malware abuses to hide macros/objects from scanners that stop at "encrypted"
//! while still opening zero-click for the victim. exav tries it (and the empty
//! password) automatically so the real content is scanned.
//!
//! Only the `Workbook`/`Book` stream is encrypted; other storages (e.g. the VBA
//! project) are not.
//!
//! The OOXML schemes are **standard** (AES-ECB, SHA-1 spun 50000×) and **agile** (AES-CBC with a
//! per-blob KDF), §2.3.4. `ole.rs` routes an `EncryptionInfo` +
//! `EncryptedPackage` compound file here and scans the recovered `.zip`; a
//! document that still won't open is reported password-protected, never clean.

use sha1::{Digest, Sha1};

use super::offcrypto::DEFAULT_PASSWORDS as DEFAULT_OFFICE_PASSWORDS;

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h = Sha1::new();
    h.update(data);
    h.finalize().into()
}

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// An encrypted BIFF `Workbook`/`Book` stream decrypted with the caller's
/// password pool plus the default passwords ([`DEFAULT_OFFICE_PASSWORDS`]), by
/// [`offcrypto`](super::offcrypto): `None` if the scheme is not handled or no
/// password matched (the caller then reports password-protected, never a silent
/// clean).
pub(crate) fn try_decrypt_workbook(stream: &[u8], passwords: &[String]) -> Option<Vec<u8>> {
    let candidates: Vec<&str> = passwords
        .iter()
        .map(String::as_str)
        .chain(DEFAULT_OFFICE_PASSWORDS.iter().copied())
        .collect();
    super::offcrypto::decrypt_workbook(stream, &candidates).ok()
}

// ─────────────────────────── OOXML (.docx/.xlsx) AES ───────────────────────────

use aes::cipher::{BlockCipherDecrypt, KeyInit};

/// AES-ECB decrypt `data` in place (used by OOXML STANDARD encryption, which
/// is ECB with no IV). Trailing partial block is left as-is.
fn aes_ecb_decrypt_in_place(key: &[u8], data: &mut [u8]) {
    macro_rules! run {
        ($ty:ty) => {{
            if let Ok(c) = <$ty>::new_from_slice(key) {
                for chunk in data.chunks_mut(16) {
                    if chunk.len() == 16 {
                        let mut b = aes::Block::try_from(&*chunk).expect("a whole block");
                        c.decrypt_block(&mut b);
                        chunk.copy_from_slice(&b);
                    }
                }
            }
        }};
    }
    match key.len() {
        16 => run!(aes::Aes128),
        24 => run!(aes::Aes192),
        32 => run!(aes::Aes256),
        _ => {}
    }
}

fn aes_ecb_decrypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    aes_ecb_decrypt_in_place(key, &mut out);
    out
}

/// OOXML STANDARD-encryption key derivation ([MS-OFFCRYPTO] §2.3.4.7): SHA-1 over
/// `salt ‖ UTF16LE(pw)`, 50000 spin iterations, a final block-key hash, then the
/// 0x36/0x5c derivation to `key_bytes`.
fn ooxml_standard_key(salt: &[u8], pw: &str, key_bytes: usize) -> Vec<u8> {
    let mut h = sha1(&[salt, &utf16le(pw)].concat());
    for i in 0u32..50000 {
        let mut m = i.to_le_bytes().to_vec();
        m.extend_from_slice(&h);
        h = sha1(&m);
    }
    let mut m = h.to_vec();
    m.extend_from_slice(&0u32.to_le_bytes()); // block key 0
    let hfinal = sha1(&m);
    let mut buf1 = [0x36u8; 64];
    let mut buf2 = [0x5cu8; 64];
    for i in 0..20 {
        buf1[i] ^= hfinal[i];
        buf2[i] ^= hfinal[i];
    }
    let mut key = sha1(&buf1).to_vec();
    key.extend_from_slice(&sha1(&buf2));
    key.truncate(key_bytes);
    key
}

/// Parsed OOXML STANDARD `EncryptionInfo`.
struct OoxmlStandard {
    key_bytes: usize,
    salt: Vec<u8>,
    enc_verifier: Vec<u8>,
    enc_verifier_hash: Vec<u8>,
}

/// Parse a STANDARD-encryption `EncryptionInfo` stream (version minor 2). Agile
/// (4.4) and extensible are not handled here.
fn parse_ooxml_standard(info: &[u8]) -> Option<OoxmlStandard> {
    if info.len() < 8 {
        return None;
    }
    let minor = u16::from_le_bytes([info[2], info[3]]);
    if minor != 2 {
        return None; // not standard encryption
    }
    let header_size = u32::from_le_bytes(info.get(8..12)?.try_into().ok()?) as usize;
    // EncryptionHeader starts at offset 12; KeySize is its 5th u32 (offset +16).
    let hdr = crate::bytes::at(info, 12, header_size)?;
    let key_bits = u32::from_le_bytes(hdr.get(16..20)?.try_into().ok()?);
    let key_bytes = if key_bits == 0 {
        16
    } else {
        (key_bits / 8) as usize
    };
    // EncryptionVerifier follows the header.
    let v = info.get(12usize.checked_add(header_size)?..)?;
    let salt_size = u32::from_le_bytes(v.get(0..4)?.try_into().ok()?) as usize;
    let salt = crate::bytes::at(v, 4, salt_size)?.to_vec();
    let ev_off = 4usize.checked_add(salt_size)?;
    let enc_verifier = crate::bytes::at(v, ev_off, 16)?.to_vec();
    let vh_off = ev_off.checked_add(16)?;
    let vhash_size = u32::from_le_bytes(crate::bytes::at(v, vh_off, 4)?.try_into().ok()?) as usize;
    // The stored hash is padded up to the cipher block; read the padded field.
    let padded = vhash_size.checked_next_multiple_of(16)?;
    let enc_verifier_hash = crate::bytes::at(v, vh_off.checked_add(4)?, padded)?.to_vec();
    Some(OoxmlStandard {
        key_bytes,
        salt,
        enc_verifier,
        enc_verifier_hash,
    })
}

/// The bytes of an `EncryptedPackage` that lead its ciphertext: the plaintext
/// length, little-endian.
pub(crate) const PACKAGE_PREFIX: usize = 8;

/// Both schemes cut the ciphertext into segments of this many bytes: the agile
/// one gives each its own IV, the standard one is blockwise and ignores them.
const SEGMENT: usize = 4096;

/// How the ciphertext of an `EncryptedPackage` is decrypted, once a password
/// has verified.
#[cfg_attr(test, derive(Clone))]
pub(crate) struct PackageCipher(Scheme);

#[cfg_attr(test, derive(Clone))]
enum Scheme {
    /// STANDARD: AES-ECB.
    Standard { key: Vec<u8> },
    /// AGILE: AES-CBC, the IV of segment `i` being `Hash(salt ‖ LE32(i))`.
    Agile {
        secret: Vec<u8>,
        salt: Vec<u8>,
        hash: HashAlg,
        block_size: usize,
    },
}

impl PackageCipher {
    /// Segment number `index` decrypted in place. A trailing partial block is
    /// left as it is.
    fn decrypt_segment(&self, index: u64, seg: &mut [u8]) {
        match &self.0 {
            Scheme::Standard { key } => aes_ecb_decrypt_in_place(key, seg),
            Scheme::Agile {
                secret,
                salt,
                hash,
                block_size,
            } => {
                let mut m = salt.clone();
                m.extend_from_slice(&(index as u32).to_le_bytes());
                let mut iv = hash.digest(&m);
                iv.truncate((*block_size).max(16));
                aes_cbc_decrypt_in_place(secret, &iv, seg);
            }
        }
    }

    /// The package whole: `ciphertext` is what follows the length prefix, and
    /// `plain_len` the length the prefix says.
    pub(crate) fn decrypt_all(&self, ciphertext: &[u8], plain_len: u64) -> Vec<u8> {
        let want = usize::try_from(plain_len).map_or(ciphertext.len(), |n| n.min(ciphertext.len()));
        let mut out = ciphertext[..want.next_multiple_of(SEGMENT).min(ciphertext.len())].to_vec();
        for (i, seg) in out.chunks_mut(SEGMENT).enumerate() {
            self.decrypt_segment(i as u64, seg);
        }
        out.truncate(want);
        out
    }

    /// The package as it is read: `ciphertext` is what follows the length
    /// prefix, and `plain_len` the length the prefix says.
    pub(crate) fn reader<R: std::io::Read>(
        self,
        ciphertext: R,
        plain_len: u64,
    ) -> PackageReader<R> {
        PackageReader {
            inner: ciphertext,
            cipher: self,
            left: plain_len,
            segment: 0,
            buf: Vec::new(),
            at: 0,
        }
    }
}

/// An `EncryptedPackage` decrypted a chunk at a time as it is read, to the
/// plaintext length it declares or the end of the ciphertext.
pub(crate) struct PackageReader<R> {
    inner: R,
    cipher: PackageCipher,
    left: u64,
    segment: u64,
    buf: Vec<u8>,
    at: usize,
}

/// What a [`PackageReader`] takes from its source at once: whole segments.
const READ_CHUNK: usize = 16 * SEGMENT;

impl<R: std::io::Read> std::io::Read for PackageReader<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.at >= self.buf.len() {
            if self.left == 0 {
                return Ok(0);
            }
            self.buf.resize(READ_CHUNK, 0);
            let mut n = 0;
            while n < READ_CHUNK {
                match self.inner.read(&mut self.buf[n..]) {
                    Ok(0) => break,
                    Ok(k) => n += k,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) => {
                        self.buf.clear();
                        return Err(e);
                    }
                }
            }
            if n == 0 {
                self.left = 0;
                self.buf.clear();
                return Ok(0);
            }
            self.buf.truncate(n);
            for seg in self.buf.chunks_mut(SEGMENT) {
                self.cipher.decrypt_segment(self.segment, seg);
                self.segment += 1;
            }
            // Cut after the decryption: the length need not end on a block.
            let n = usize::try_from(self.left).map_or(n, |l| n.min(l));
            self.buf.truncate(n);
            self.left -= n as u64;
            self.at = 0;
        }
        let n = (self.buf.len() - self.at).min(out.len());
        out[..n].copy_from_slice(&self.buf[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

/// The cipher of an OOXML-encrypted package (`EncryptionInfo` stream), for the
/// first password that verifies (the caller pool, then `VelvetSweatshop` and
/// the empty one). The STANDARD (ECB) scheme is tried first, then the AGILE
/// (AES-CBC, `EncryptionInfo` 4.4) one. `None` if neither scheme applies or no
/// password matched.
pub(crate) fn open_ooxml(info: &[u8], passwords: &[String]) -> Option<PackageCipher> {
    open_ooxml_standard(info, passwords).or_else(|| open_ooxml_agile(info, passwords))
}

/// Try to decrypt an OOXML-encrypted package held whole (`EncryptionInfo` and
/// `EncryptedPackage` streams): an 8-byte LE plaintext-length prefix followed by
/// the ciphertext. Returns the inner OOXML `.zip`, or `None` as [`open_ooxml`]
/// does, or when the package has no prefix.
pub(crate) fn try_decrypt_ooxml(
    info: &[u8],
    package: &[u8],
    passwords: &[String],
) -> Option<Vec<u8>> {
    let (prefix, ciphertext) = package.split_first_chunk::<PACKAGE_PREFIX>()?;
    let cipher = open_ooxml(info, passwords)?;
    Some(cipher.decrypt_all(ciphertext, u64::from_le_bytes(*prefix)))
}

/// Why [`decrypt_package`] gives no package.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageRefused {
    /// Not a compound file that holds an encrypted package.
    NotEncrypted,
    /// No password opens it, or its encryption is not one that is read.
    Password,
    /// The package is over the limit.
    TooLarge,
}

/// The DOCX, XLSX or PPTX that `data`, a compound file, holds encrypted, opened
/// with one of `passwords`, the default password or the empty one. At most
/// `max_bytes` of it are read.
pub fn decrypt_package(
    data: &[u8],
    passwords: &[String],
    max_bytes: u64,
) -> Result<Vec<u8>, PackageRefused> {
    let file = super::cfb::Compound::open(data).ok_or(PackageRefused::NotEncrypted)?;
    let find = |want: &str| {
        file.streams()
            .find(|s| s.name.eq_ignore_ascii_case(want))
            .map(|s| s.index)
    };
    let (Some(info), Some(package)) = (find("EncryptionInfo"), find("EncryptedPackage")) else {
        return Err(PackageRefused::NotEncrypted);
    };
    let info = file.read(info, max_bytes);
    let package = file.read(package, max_bytes);
    if info.truncated || package.truncated {
        return Err(PackageRefused::TooLarge);
    }
    try_decrypt_ooxml(&info.data, &package.data, passwords).ok_or(PackageRefused::Password)
}

/// The STANDARD (ECB) cipher for `info`, the `EncryptionInfo` stream.
fn open_ooxml_standard(info: &[u8], passwords: &[String]) -> Option<PackageCipher> {
    let s = parse_ooxml_standard(info)?;
    let candidates = passwords
        .iter()
        .map(String::as_str)
        .chain(DEFAULT_OFFICE_PASSWORDS.iter().copied());
    for pw in candidates {
        let key = ooxml_standard_key(&s.salt, pw, s.key_bytes);
        // Verify: AES-ECB decrypt verifier + its hash; SHA1(verifier) must match.
        let verifier = aes_ecb_decrypt(&key, &s.enc_verifier);
        let vhash = aes_ecb_decrypt(&key, &s.enc_verifier_hash);
        if verifier.len() < 16 || vhash.len() < 20 {
            continue;
        }
        if sha1(&verifier[..16])[..] != vhash[..20] {
            continue;
        }
        return Some(PackageCipher(Scheme::Standard { key }));
    }
    None
}

// ───────────────────── OOXML AGILE (AES-CBC) encryption ─────────────────────
//
// Agile encryption ([MS-OFFCRYPTO] §2.3.4.10–15): the `EncryptionInfo` stream is
// a small header (version 4.4) followed by an XML descriptor. A password-derived
// key unwraps a random secret key, which decrypts the `EncryptedPackage` in
// 4096-byte segments each with its own IV. Clean-room from the public spec,
// cross-checked against the MIT-licensed msoffcrypto reference.

use sha2::{Sha256, Sha384, Sha512};

/// Block keys ([MS-OFFCRYPTO] §2.3.4.10) that select which derived key each step
/// uses: verifier-hash input, verifier-hash value, and the wrapped key value.
const AGILE_BLK_VERIFIER_INPUT: &[u8] = &[0xFE, 0xA7, 0xD2, 0x76, 0x3B, 0x4B, 0x9E, 0x79];
const AGILE_BLK_VERIFIER_VALUE: &[u8] = &[0xD7, 0xAA, 0x0F, 0x6D, 0x30, 0x61, 0x34, 0x4E];
const AGILE_BLK_KEY_VALUE: &[u8] = &[0x14, 0x6E, 0x0B, 0xE7, 0xAB, 0xAC, 0xD0, 0xD6];

/// The hash algorithm named in an agile `EncryptionInfo` descriptor.
#[derive(Clone, Copy, PartialEq)]
enum HashAlg {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_uppercase().replace('-', "").as_str() {
            "SHA1" => Some(HashAlg::Sha1),
            "SHA256" => Some(HashAlg::Sha256),
            "SHA384" => Some(HashAlg::Sha384),
            "SHA512" => Some(HashAlg::Sha512),
            _ => None,
        }
    }
    fn digest(&self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha1 => sha1(data).to_vec(),
            HashAlg::Sha256 => {
                let mut h = Sha256::new();
                h.update(data);
                h.finalize().to_vec()
            }
            HashAlg::Sha384 => {
                let mut h = Sha384::new();
                h.update(data);
                h.finalize().to_vec()
            }
            HashAlg::Sha512 => {
                let mut h = Sha512::new();
                h.update(data);
                h.finalize().to_vec()
            }
        }
    }
}

/// AES-CBC decrypt (NoPadding): decrypt the block-aligned prefix and leave any
/// trailing partial block untouched. All AES key lengths (128/192/256) supported.
fn aes_cbc_decrypt_in_place(key: &[u8], iv: &[u8], data: &mut [u8]) {
    use aes::cipher::block_padding::NoPadding;
    use aes::cipher::{BlockModeDecrypt, KeyIvInit};
    let n = data.len() - data.len() % 16;
    if iv.len() < 16 || n == 0 {
        return;
    }
    macro_rules! run {
        ($ty:ty) => {{
            if let Ok(c) = <cbc::Decryptor<$ty>>::new_from_slices(key, &iv[..16]) {
                let _ = c.decrypt_padded::<NoPadding>(&mut data[..n]);
            }
        }};
    }
    match key.len() {
        16 => run!(aes::Aes128),
        24 => run!(aes::Aes192),
        32 => run!(aes::Aes256),
        _ => {}
    }
}

fn aes_cbc_decrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    aes_cbc_decrypt_in_place(key, iv, &mut out);
    out
}

/// Minimal standard base64 decoder (whitespace-tolerant, stops at padding). The
/// agile descriptor stores all binary fields base64-encoded.
fn b64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u32;
    for &c in s.as_bytes() {
        if c == b'=' {
            break;
        }
        if c.is_ascii_whitespace() {
            continue;
        }
        buf = (buf << 6) | val(c)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

/// Return the opening tag `<…>` of an XML element identified by a `marker`
/// substring unique to it (e.g. `"<keyData"`, or `"spinCount="` for the
/// namespaced `<p:encryptedKey>`).
fn xml_element<'a>(xml: &'a str, marker: &str) -> Option<&'a str> {
    let pos = xml.find(marker)?;
    let lt = xml[..pos].rfind('<')?;
    let gt = xml[pos..].find('>')? + pos;
    Some(&xml[lt..=gt])
}

/// Extract the value of attribute `name` from a single element's opening tag.
fn xml_attr<'a>(elem: &'a str, name: &str) -> Option<&'a str> {
    let key = format!("{name}=\"");
    let start = elem.find(&key)? + key.len();
    let rest = &elem[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

/// Parsed agile `EncryptionInfo`: the key-data (package) cipher params plus the
/// password key-encryptor params and the three encrypted blobs.
struct OoxmlAgile {
    kd_hash: HashAlg,
    kd_salt: Vec<u8>,
    kd_block_size: usize,
    ek_hash: HashAlg,
    ek_salt: Vec<u8>,
    ek_key_bytes: usize,
    spin_count: u32,
    enc_verifier_input: Vec<u8>,
    enc_verifier_value: Vec<u8>,
    enc_key_value: Vec<u8>,
}

/// Parse an agile `EncryptionInfo` stream (version 4.4): a 4-byte version, 4-byte
/// reserved flags, then a UTF-8 XML descriptor.
fn parse_ooxml_agile(info: &[u8]) -> Option<OoxmlAgile> {
    if info.len() < 8 {
        return None;
    }
    let major = u16::from_le_bytes([info[0], info[1]]);
    let minor = u16::from_le_bytes([info[2], info[3]]);
    if major < 4 || minor != 4 {
        return None; // not agile
    }
    let xml = std::str::from_utf8(&info[8..]).ok()?;
    let kd = xml_element(xml, "<keyData")?;
    let ek = xml_element(xml, "spinCount=")?;

    let dec = |b: &str| -> Option<usize> { b.parse::<usize>().ok() };
    Some(OoxmlAgile {
        kd_hash: HashAlg::parse(xml_attr(kd, "hashAlgorithm")?)?,
        kd_salt: b64_decode(xml_attr(kd, "saltValue")?)?,
        kd_block_size: dec(xml_attr(kd, "blockSize")?).unwrap_or(16).clamp(16, 64),
        ek_hash: HashAlg::parse(xml_attr(ek, "hashAlgorithm")?)?,
        ek_salt: b64_decode(xml_attr(ek, "saltValue")?)?,
        ek_key_bytes: dec(xml_attr(ek, "keyBits")?)?.checked_div(8)?,
        spin_count: xml_attr(ek, "spinCount")?.parse::<u32>().ok()?,
        enc_verifier_input: b64_decode(xml_attr(ek, "encryptedVerifierHashInput")?)?,
        enc_verifier_value: b64_decode(xml_attr(ek, "encryptedVerifierHashValue")?)?,
        enc_key_value: b64_decode(xml_attr(ek, "encryptedKeyValue")?)?,
    })
}

/// The most hash rounds taken from an `EncryptionInfo`'s `spinCount`.
const MAX_AGILE_SPIN: u32 = 1_000_000;

/// Agile password hash ([MS-OFFCRYPTO] §2.3.4.11): `H0 = Hash(salt ‖ UTF16LE(pw))`,
/// then `spin` iterations of `Hi = Hash(LE32(i) ‖ H(i-1))`. Excludes the block key.
fn agile_iterated_hash(salt: &[u8], pw: &str, alg: HashAlg, spin: u32) -> Vec<u8> {
    let mut h = alg.digest(&[salt, &utf16le(pw)].concat());
    // Office writes 100,000. The count is the file's, and each password tried
    // costs this many hashes: 4 billion would be an hour of one.
    for i in 0..spin.min(MAX_AGILE_SPIN) {
        crate::work::note(crate::work::Work::HashRounds, 1);
        let mut m = i.to_le_bytes().to_vec();
        m.extend_from_slice(&h);
        h = alg.digest(&m);
    }
    h
}

/// Finish an agile key derivation: `Hash(h ‖ blockKey)` truncated/padded to
/// `key_bytes` (padding with 0x36 per the spec normalization).
fn agile_derive_key(h: &[u8], block_key: &[u8], alg: HashAlg, key_bytes: usize) -> Vec<u8> {
    let mut m = h.to_vec();
    m.extend_from_slice(block_key);
    let mut k = alg.digest(&m);
    if k.len() < key_bytes {
        k.resize(key_bytes, 0x36);
    }
    k.truncate(key_bytes);
    k
}

/// The AGILE cipher for `info`, the `EncryptionInfo` stream: `None` if the
/// scheme isn't agile or no password matched.
fn open_ooxml_agile(info: &[u8], passwords: &[String]) -> Option<PackageCipher> {
    let a = parse_ooxml_agile(info)?;
    if a.ek_key_bytes == 0 || a.ek_key_bytes > 32 || a.ek_salt.len() < 16 {
        return None;
    }
    let candidates = passwords
        .iter()
        .map(String::as_str)
        .chain(DEFAULT_OFFICE_PASSWORDS.iter().copied());
    for pw in candidates {
        let h = agile_iterated_hash(&a.ek_salt, pw, a.ek_hash, a.spin_count);
        let key1 = agile_derive_key(&h, AGILE_BLK_VERIFIER_INPUT, a.ek_hash, a.ek_key_bytes);
        let key2 = agile_derive_key(&h, AGILE_BLK_VERIFIER_VALUE, a.ek_hash, a.ek_key_bytes);
        // Verify: Hash(decrypt(verifierInput)) must equal decrypt(verifierValue).
        let dec_input = aes_cbc_decrypt(&key1, &a.ek_salt, &a.enc_verifier_input);
        let dec_value = aes_cbc_decrypt(&key2, &a.ek_salt, &a.enc_verifier_value);
        let calc = a.ek_hash.digest(&dec_input);
        if calc.len() > dec_value.len() || calc[..] != dec_value[..calc.len()] {
            continue;
        }
        // Unwrap the random secret key the package segments are encrypted with.
        let key3 = agile_derive_key(&h, AGILE_BLK_KEY_VALUE, a.ek_hash, a.ek_key_bytes);
        let secret = aes_cbc_decrypt(&key3, &a.ek_salt, &a.enc_key_value);
        if secret.len() < a.ek_key_bytes {
            continue;
        }
        return Some(PackageCipher(Scheme::Agile {
            secret: secret[..a.ek_key_bytes].to_vec(),
            salt: a.kd_salt,
            hash: a.kd_hash,
            block_size: a.kd_block_size,
        }));
    }
    None
}

#[cfg(any(test, feature = "_test-util"))]
fn b64_encode(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(T[(b[0] >> 2) as usize] as char);
        out.push(T[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            T[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// The `EncryptionInfo` and `EncryptedPackage` streams of `package`, opened by
/// `password`: the AGILE scheme (AES-256, SHA-512, a spin count of 1000) or
/// the STANDARD one (AES-128). For the tests of what reads them.
#[cfg(any(test, feature = "_test-util"))]
pub fn encrypt_ooxml(package: &[u8], password: &str, agile: bool) -> (Vec<u8>, Vec<u8>) {
    use aes::cipher::block_padding::NoPadding;
    use aes::cipher::{BlockCipherEncrypt, BlockModeEncrypt, KeyInit, KeyIvInit};
    let ecb = |key: &[u8], data: &[u8]| -> Vec<u8> {
        let cipher = aes::Aes128::new_from_slice(key).expect("a key of 16 bytes");
        let mut out = data.to_vec();
        for chunk in out.chunks_mut(16) {
            let mut b = aes::Block::try_from(&*chunk).expect("a whole block");
            cipher.encrypt_block(&mut b);
            chunk.copy_from_slice(&b);
        }
        out
    };
    let cbc = |key: &[u8], iv: &[u8], data: &[u8]| -> Vec<u8> {
        let mut out = data.to_vec();
        let n = out.len();
        let enc = <cbc::Encryptor<aes::Aes256>>::new_from_slices(key, &iv[..16])
            .expect("a key of 32 bytes");
        enc.encrypt_padded::<NoPadding>(&mut out, n)
            .expect("a whole number of blocks")
            .to_vec()
    };
    let padded = |data: &[u8]| {
        let mut v = data.to_vec();
        v.resize(v.len().next_multiple_of(16), 0);
        v
    };
    let mut prefixed = (package.len() as u64).to_le_bytes().to_vec();
    if !agile {
        let salt = [0x37u8; 16];
        let key = ooxml_standard_key(&salt, password, 16);
        let verifier = [0x19u8; 16];
        let mut hash = sha1(&verifier).to_vec();
        hash.resize(32, 0);
        let mut info = Vec::new();
        info.extend_from_slice(&3u16.to_le_bytes());
        info.extend_from_slice(&2u16.to_le_bytes());
        info.extend_from_slice(&0u32.to_le_bytes());
        let mut header = vec![0u8; 32];
        header[16..20].copy_from_slice(&128u32.to_le_bytes());
        info.extend_from_slice(&(header.len() as u32).to_le_bytes());
        info.extend_from_slice(&header);
        info.extend_from_slice(&16u32.to_le_bytes());
        info.extend_from_slice(&salt);
        info.extend_from_slice(&ecb(&key, &verifier));
        info.extend_from_slice(&20u32.to_le_bytes());
        info.extend_from_slice(&ecb(&key, &hash));
        prefixed.extend_from_slice(&ecb(&key, &padded(package)));
        return (info, prefixed);
    }
    let (ek_salt, kd_salt, secret) = ([0x11u8; 16], [0x33u8; 16], [0x5au8; 32]);
    let (spin, alg) = (1000, HashAlg::Sha512);
    let h = agile_iterated_hash(&ek_salt, password, alg, spin);
    let key = |block: &[u8]| agile_derive_key(&h, block, alg, 32);
    let verifier = [0x22u8; 16];
    let enc_input = cbc(&key(AGILE_BLK_VERIFIER_INPUT), &ek_salt, &verifier);
    let enc_value = cbc(
        &key(AGILE_BLK_VERIFIER_VALUE),
        &ek_salt,
        &alg.digest(&verifier),
    );
    let enc_key = cbc(&key(AGILE_BLK_KEY_VALUE), &ek_salt, &secret);
    for (i, seg) in package.chunks(SEGMENT).enumerate() {
        let mut iv = alg.digest(&[&kd_salt[..], &(i as u32).to_le_bytes()].concat());
        iv.truncate(16);
        prefixed.extend_from_slice(&cbc(&secret, &iv, &padded(seg)));
    }
    let xml = format!(
        "<?xml version=\"1.0\"?><encryption>\
<keyData saltSize=\"16\" blockSize=\"16\" keyBits=\"256\" hashSize=\"64\" \
cipherAlgorithm=\"AES\" cipherChaining=\"ChainingModeCBC\" hashAlgorithm=\"SHA512\" saltValue=\"{}\"/>\
<keyEncryptors><keyEncryptor uri=\"http://schemas.microsoft.com/office/2006/keyEncryptor/password\">\
<p:encryptedKey spinCount=\"{spin}\" saltSize=\"16\" blockSize=\"16\" keyBits=\"256\" hashSize=\"64\" \
cipherAlgorithm=\"AES\" cipherChaining=\"ChainingModeCBC\" hashAlgorithm=\"SHA512\" saltValue=\"{}\" \
encryptedVerifierHashInput=\"{}\" encryptedVerifierHashValue=\"{}\" encryptedKeyValue=\"{}\"/>\
</keyEncryptor></keyEncryptors></encryption>",
        b64_encode(&kd_salt),
        b64_encode(&ek_salt),
        b64_encode(&enc_input),
        b64_encode(&enc_value),
        b64_encode(&enc_key),
    );
    let mut info = Vec::new();
    info.extend_from_slice(&4u16.to_le_bytes());
    info.extend_from_slice(&4u16.to_le_bytes());
    info.extend_from_slice(&0x40u32.to_le_bytes());
    info.extend_from_slice(xml.as_bytes());
    (info, prefixed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The password and the EncryptionInfo come from the user and the file: no
    /// length of either may panic the derivation.
    #[test]
    fn a_spin_count_of_billions_is_cut_to_a_million_rounds() {
        // A count a little past the cut makes the cut's rounds.
        crate::work::reset();
        agile_iterated_hash(&[0u8; 16], "pw", HashAlg::Sha1, MAX_AGILE_SPIN + 1000);
        assert_eq!(
            crate::work::count(crate::work::Work::HashRounds),
            u64::from(MAX_AGILE_SPIN)
        );
        let h = agile_iterated_hash(&[0u8; 16], "pw", HashAlg::Sha1, u32::MAX);
        assert_eq!(h.len(), 20);
        // The same as asking for the cut itself.
        assert_eq!(
            h,
            agile_iterated_hash(&[0u8; 16], "pw", HashAlg::Sha1, MAX_AGILE_SPIN)
        );
    }

    #[test]
    fn a_short_standard_encryption_info_is_not_parsed_not_a_panic() {
        for len in 0..=11 {
            let mut info = vec![0u8; len];
            if len > 3 {
                info[2] = 2; // minor
            }
            assert!(parse_ooxml_standard(&info).is_none(), "length {len}");
        }
        let mut huge = vec![0u8; 16];
        huge[2] = 2;
        huge[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_ooxml_standard(&huge).is_none());
    }

    fn eicar() -> &'static [u8] {
        crate::eicar()
    }

    fn push_rec(v: &mut Vec<u8>, id: u16, data: &[u8]) {
        v.extend_from_slice(&id.to_le_bytes());
        v.extend_from_slice(&(data.len() as u16).to_le_bytes());
        v.extend_from_slice(data);
    }

    /// A `Workbook` stream (BOF, `FilePass`, an EICAR record, EOF) encrypted
    /// with the default password by `method`.
    fn encrypted_workbook(method: &str) -> Vec<u8> {
        use super::super::offcrypto::encrypt::{encrypt_stream, filepass};
        let mut wb = Vec::new();
        // BOF of BIFF8.
        push_rec(
            &mut wb,
            0x0809,
            &[0x00, 0x06, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        );
        let at = wb.len();
        push_rec(&mut wb, 0x002f, &filepass(method, true)); // FilePass
        push_rec(&mut wb, 0x00ff, eicar()); // non-exempt → encrypted
        push_rec(&mut wb, 0x000a, &[]); // EOF
        encrypt_stream(method, &mut wb, at);
        assert!(
            !wb.windows(eicar().len()).any(|w| w == eicar()),
            "EICAR encrypted"
        );
        wb
    }

    /// End-to-end: the default password recovers the cleartext EICAR of a
    /// workbook with no caller password, whichever the scheme.
    #[test]
    fn velvetsweatshop_recovers_eicar() {
        for method in ["rc4", "cryptoapi40", "cryptoapi128", "xor"] {
            let ct = encrypted_workbook(method);
            let recovered = try_decrypt_workbook(&ct, &[])
                .unwrap_or_else(|| panic!("{method}: VelvetSweatshop must decrypt"));
            assert!(
                recovered.windows(eicar().len()).any(|w| w == eicar()),
                "{method}"
            );
        }
    }

    /// A workbook embedded in another, as Excel stores an inserted workbook
    /// object, is decrypted too: only the first workbook stream was checked,
    /// and a plain one at the top hid an encrypted one below it. Excel names
    /// the storage `MBD` and eight hex digits, which the walk visits after
    /// `/Workbook`; a shorter name is visited before it.
    #[test]
    fn an_embedded_encrypted_workbook_is_decrypted() {
        use std::io::Write;
        let ct = encrypted_workbook("rc4");

        for storage in ["/MBD0001", "/MBD0012AB34"] {
            let mut cf = cfb::CompoundFile::create(std::io::Cursor::new(Vec::new())).unwrap();
            let plain = [0x09, 0x08, 0, 0, 0x0a, 0x00, 0, 0];
            cf.create_stream("/Workbook")
                .unwrap()
                .write_all(&plain)
                .unwrap();
            cf.create_storage(storage).unwrap();
            let inner_path = format!("{storage}/Workbook");
            cf.create_stream(&inner_path)
                .unwrap()
                .write_all(&ct)
                .unwrap();
            let blob = cf.into_inner().into_inner();
            let entries = crate::formats::ole::extract_ole(
                &blob,
                &mut crate::Budget::new(crate::Limits::default()),
            )
            .unwrap();
            let inner = entries.iter().find(|e| e.name == inner_path).unwrap();
            assert!(inner.encrypted && inner.unsupported.is_none(), "{storage}");
            assert!(
                inner.data.windows(eicar().len()).any(|w| w == eicar()),
                "{storage}"
            );
        }
    }

    fn aes_ecb_encrypt(key: &[u8], data: &[u8]) -> Vec<u8> {
        use aes::cipher::{BlockCipherEncrypt, KeyInit};
        let cipher = aes::Aes128::new_from_slice(key).unwrap();
        let mut out = data.to_vec();
        for chunk in out.chunks_mut(16) {
            let mut b = aes::Block::try_from(&*chunk).unwrap();
            cipher.encrypt_block(&mut b);
            chunk.copy_from_slice(&b);
        }
        out
    }

    /// End-to-end OOXML STANDARD encryption: build an `EncryptionInfo` +
    /// `EncryptedPackage` with the empty password and confirm the default-password
    /// path recovers the plaintext EICAR.
    #[test]
    fn ooxml_standard_empty_password_recovers_eicar() {
        let salt = [0x11u8; 16];
        let key = ooxml_standard_key(&salt, "", 16); // empty password, AES-128
        let verifier = [0x22u8; 16];
        let enc_verifier = aes_ecb_encrypt(&key, &verifier);
        let mut vhash_padded = sha1(&verifier).to_vec();
        vhash_padded.resize(32, 0);
        let enc_vhash = aes_ecb_encrypt(&key, &vhash_padded);

        // EncryptionInfo (standard, version 3.2).
        let mut info = Vec::new();
        info.extend_from_slice(&3u16.to_le_bytes());
        info.extend_from_slice(&2u16.to_le_bytes());
        info.extend_from_slice(&0u32.to_le_bytes());
        let mut hdr = vec![0u8; 32];
        hdr[16..20].copy_from_slice(&128u32.to_le_bytes()); // KeySize
        info.extend_from_slice(&(hdr.len() as u32).to_le_bytes());
        info.extend_from_slice(&hdr);
        info.extend_from_slice(&16u32.to_le_bytes());
        info.extend_from_slice(&salt);
        info.extend_from_slice(&enc_verifier);
        info.extend_from_slice(&20u32.to_le_bytes());
        info.extend_from_slice(&enc_vhash);

        // EncryptedPackage: 8-byte LE length prefix + AES-ECB(padded plaintext).
        let eicar = eicar();
        let mut plain = eicar.to_vec();
        while !plain.len().is_multiple_of(16) {
            plain.push(0);
        }
        let mut package = (eicar.len() as u64).to_le_bytes().to_vec();
        package.extend_from_slice(&aes_ecb_encrypt(&key, &plain));

        let out = try_decrypt_ooxml(&info, &package, &[]).expect("standard OOXML must decrypt");
        assert!(
            out.windows(eicar.len()).any(|w| w == eicar),
            "EICAR must be recovered from the decrypted OOXML package"
        );
    }

    /// End-to-end wiring: a real OLE2/CFB container holding `EncryptionInfo` +
    /// `EncryptedPackage` must be routed through the decryptor by the OLE
    /// extractor, not merely reported password-protected. The crypto is covered
    /// above; this pins the plumbing between `ole.rs` and this module.
    #[test]
    fn encrypted_ooxml_in_a_cfb_container_is_decrypted_by_the_extractor() {
        use crate::{Budget, Limits};
        use std::io::{Cursor, Write};

        // Same standard-scheme (AES-128-ECB, empty password) construction as the
        // test above, kept local so the two can't drift into sharing a bug.
        let salt = [0x42u8; 16];
        let key = ooxml_standard_key(&salt, "", 16);
        let verifier = [0x24u8; 16];
        let enc_verifier = aes_ecb_encrypt(&key, &verifier);
        let vhash = sha1(&verifier);
        let mut vhash_padded = vhash.to_vec();
        while !vhash_padded.len().is_multiple_of(16) {
            vhash_padded.push(0);
        }
        let enc_vhash = aes_ecb_encrypt(&key, &vhash_padded);

        let mut info = Vec::new();
        info.extend_from_slice(&3u16.to_le_bytes());
        info.extend_from_slice(&2u16.to_le_bytes());
        info.extend_from_slice(&0u32.to_le_bytes());
        let mut hdr = vec![0u8; 32];
        hdr[16..20].copy_from_slice(&128u32.to_le_bytes());
        info.extend_from_slice(&(hdr.len() as u32).to_le_bytes());
        info.extend_from_slice(&hdr);
        info.extend_from_slice(&16u32.to_le_bytes());
        info.extend_from_slice(&salt);
        info.extend_from_slice(&enc_verifier);
        info.extend_from_slice(&20u32.to_le_bytes());
        info.extend_from_slice(&enc_vhash);

        let mut plain = eicar().to_vec();
        while !plain.len().is_multiple_of(16) {
            plain.push(0);
        }
        let mut package = (eicar().len() as u64).to_le_bytes().to_vec();
        package.extend_from_slice(&aes_ecb_encrypt(&key, &plain));

        // Wrap both streams in a genuine compound file.
        let mut cf = cfb::CompoundFile::create(Cursor::new(Vec::new())).expect("create cfb");
        cf.create_stream("/EncryptionInfo")
            .expect("EncryptionInfo")
            .write_all(&info)
            .expect("write info");
        cf.create_stream("/EncryptedPackage")
            .expect("EncryptedPackage")
            .write_all(&package)
            .expect("write package");
        cf.flush().expect("flush cfb");
        let blob = cf.into_inner().into_inner();

        let mut budget = Budget::new(Limits::default());
        let entries = crate::formats::ole::extract_ole(&blob, &mut budget).expect("extract ole");
        assert!(
            entries.iter().all(|e| e.unsupported.is_none()),
            "the container must be decrypted, not reported password-protected: {:?}",
            entries.iter().map(|e| e.unsupported).collect::<Vec<_>>()
        );
        assert!(
            entries
                .iter()
                .any(|e| e.data.windows(eicar().len()).any(|w| w == eicar())),
            "EICAR must be recovered through the full container path"
        );
    }

    /// A package past the buffer limit, read from a source that is not in
    /// memory, is decrypted as it is read and handed over as a streamed
    /// member: the same bytes as a package within the limit gives held, and
    /// the same report when no password opens it.
    #[test]
    fn an_encrypted_package_past_the_buffer_limit_is_decrypted_as_it_is_read() {
        use crate::source::BlockCache;
        use crate::{Budget, Format, Limits, Member};
        use std::io::{Cursor, Write};

        // The package is encrypted with this password: the default ones do
        // not open it.
        let password = "not-a-default";
        let salt = [0x37u8; 16];
        let key = ooxml_standard_key(&salt, password, 16);
        let verifier = [0x19u8; 16];
        let mut vhash_padded = sha1(&verifier).to_vec();
        vhash_padded.resize(32, 0);
        let mut info = Vec::new();
        info.extend_from_slice(&3u16.to_le_bytes());
        info.extend_from_slice(&2u16.to_le_bytes());
        info.extend_from_slice(&0u32.to_le_bytes());
        let mut hdr = vec![0u8; 32];
        hdr[16..20].copy_from_slice(&128u32.to_le_bytes());
        info.extend_from_slice(&(hdr.len() as u32).to_le_bytes());
        info.extend_from_slice(&hdr);
        info.extend_from_slice(&16u32.to_le_bytes());
        info.extend_from_slice(&salt);
        info.extend_from_slice(&aes_ecb_encrypt(&key, &verifier));
        info.extend_from_slice(&20u32.to_le_bytes());
        info.extend_from_slice(&aes_ecb_encrypt(&key, &vhash_padded));

        let walk = |plain_len: usize, passwords: &[&str]| {
            let mut plain: Vec<u8> = (0..plain_len as u32).map(|i| (i >> 3) as u8).collect();
            plain.extend_from_slice(eicar());
            let mut padded = plain.clone();
            padded.resize(plain.len().next_multiple_of(16), 0);
            let mut package = (plain.len() as u64).to_le_bytes().to_vec();
            package.extend_from_slice(&aes_ecb_encrypt(&key, &padded));
            let mut cf = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
            cf.create_stream("/EncryptionInfo")
                .unwrap()
                .write_all(&info)
                .unwrap();
            cf.create_stream("/EncryptedPackage")
                .unwrap()
                .write_all(&package)
                .unwrap();
            // Keeps the file past the limit when the package is not.
            cf.create_stream("/Pad")
                .unwrap()
                .write_all(&[7u8; 100_000])
                .unwrap();
            cf.flush().unwrap();
            let blob = cf.into_inner().into_inner();
            let cache = BlockCache::with_sizes(Cursor::new(blob), 4096, 64 * 1024).unwrap();
            let mut budget = Budget::with_passwords(
                Limits {
                    max_buffer_bytes: 128 * 1024,
                    ..Limits::default()
                },
                passwords.iter().map(|p| p.to_string()).collect(),
            );
            let mut got = Vec::new();
            crate::walk(Format::Ole, &cache, &mut budget, &mut |meta, content, _| {
                let mut data = Vec::new();
                let mut streamed = false;
                match content {
                    Some(Member::Bytes(b)) => data = b,
                    Some(Member::Stream(r)) => {
                        streamed = true;
                        r.read_to_end(&mut data).unwrap();
                    }
                    None => {}
                }
                got.push((
                    meta.name.clone(),
                    meta.unsupported,
                    data,
                    streamed,
                    meta.encrypted,
                ));
                None::<()>
            })
            .unwrap();
            (plain, got)
        };
        // Past the 131,072-byte limit: sizes on and off a segment and a read
        // chunk (65,536). Within it, in a file past it, the package is held.
        for (len, streamed) in [
            (50_000, false),
            (130_900, false),
            (131_000, true),
            (200_000, true),
            (262_144, true),
            (262_160, true),
            (300_001, true),
        ] {
            let (plain, got) = walk(len, &[password]);
            let zip = got
                .iter()
                .find(|g| g.0 == "EncryptedPackage.zip")
                .unwrap_or_else(|| panic!("{len}: {got:?}"));
            assert!(zip.1.is_none(), "{len}");
            assert_eq!(zip.3, streamed, "{len}");
            assert!(zip.2 == plain, "{len}: {} bytes", zip.2.len());
            // Decrypted, and still said to have been encrypted.
            assert!(zip.4, "{len}");
        }
        // No password opens it: reported, held or not.
        for len in [50_000, 200_000] {
            let (_, got) = walk(len, &[]);
            assert!(!got.iter().any(|g| g.0 == "EncryptedPackage.zip"), "{len}");
            let reported = got.iter().find(|g| g.0 == "EncryptedPackage").unwrap();
            assert_eq!(reported.1, Some("encrypted Office document"), "{len}");
        }
    }

    /// The package read as it goes is the package decrypted whole, whatever
    /// the sizes the reader is asked for, for both schemes and a ciphertext
    /// that ends inside a block or inside a segment.
    #[test]
    fn a_package_read_in_pieces_is_the_package_decrypted_whole() {
        use std::io::Read;
        let schemes = [
            PackageCipher(Scheme::Standard { key: vec![9; 16] }),
            PackageCipher(Scheme::Agile {
                secret: vec![5; 32],
                salt: vec![3; 16],
                hash: HashAlg::Sha512,
                block_size: 16,
            }),
        ];
        for cipher in schemes {
            for ct_len in [0usize, 7, 16, 4095, 4096, 4097, 65_536, 70_001, 150_000] {
                let ct: Vec<u8> = (0..ct_len).map(|i| (i * 7) as u8).collect();
                // The length the prefix says: more, equal and less than there is.
                for plain_len in [ct_len as u64 + 100, ct_len as u64, ct_len as u64 / 2] {
                    let whole = cipher.decrypt_all(&ct, plain_len);
                    assert_eq!(whole.len() as u64, plain_len.min(ct_len as u64));
                    for piece in [1usize, 15, 4096, 5000, 100_000] {
                        let mut r = cipher
                            .clone()
                            .reader(std::io::Cursor::new(ct.clone()), plain_len);
                        let mut got = Vec::new();
                        let mut buf = vec![0u8; piece];
                        loop {
                            let n = r.read(&mut buf).unwrap();
                            if n == 0 {
                                break;
                            }
                            got.extend_from_slice(&buf[..n]);
                        }
                        assert!(got == whole, "{ct_len} {plain_len} {piece}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_package_opens_with_a_password_of_the_list_and_within_the_limit() {
        let plain = vec![7u8; 5000];
        for agile in [false, true] {
            let (info, package) = encrypt_ooxml(&plain, "secret", agile);
            let file = crate::cfb::build(&[
                ("EncryptionInfo", &info[..]),
                ("EncryptedPackage", &package[..]),
            ]);
            let open = |passwords: &[&str], max| {
                let passwords: Vec<String> = passwords.iter().map(|p| p.to_string()).collect();
                decrypt_package(&file, &passwords, max)
            };
            assert_eq!(open(&["wrong", "secret"], u64::MAX), Ok(plain.clone()));
            assert_eq!(open(&["wrong"], u64::MAX), Err(PackageRefused::Password));
            assert_eq!(open(&["secret"], 4999), Err(PackageRefused::TooLarge));
        }
        let other = crate::cfb::build(&[("WordDocument", &[0u8; 8][..])]);
        for data in [&other[..], b"PK\x03\x04"] {
            assert_eq!(
                decrypt_package(data, &[], u64::MAX),
                Err(PackageRefused::NotEncrypted)
            );
        }
    }

    fn aes256_cbc_encrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Vec<u8> {
        use aes::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::NoPadding};
        let mut out = data.to_vec();
        let n = out.len();
        let enc = <cbc::Encryptor<aes::Aes256>>::new_from_slices(key, &iv[..16]).unwrap();
        enc.encrypt_padded::<NoPadding>(&mut out, n)
            .unwrap()
            .to_vec()
    }

    #[test]
    fn b64_roundtrip() {
        for v in [
            &b""[..],
            b"a",
            b"ab",
            b"abc",
            b"abcd",
            &[0u8, 255, 16, 200, 3],
        ] {
            assert_eq!(b64_decode(&b64_encode(v)).unwrap(), v.to_vec());
        }
    }

    /// End-to-end OOXML AGILE encryption (AES-256/SHA-512): build a valid
    /// `EncryptionInfo` 4.4 descriptor + `EncryptedPackage` for the empty password
    /// and confirm the default-password path recovers the plaintext EICAR.
    #[test]
    fn ooxml_agile_empty_password_recovers_eicar() {
        let ek_salt = [0x11u8; 16];
        let kd_salt = [0x33u8; 16];
        let spin: u32 = 1000;
        let alg = HashAlg::Sha512;
        let key_bytes = 32;

        // Password key derivation (empty password).
        let h = agile_iterated_hash(&ek_salt, "", alg, spin);
        let key1 = agile_derive_key(&h, AGILE_BLK_VERIFIER_INPUT, alg, key_bytes);
        let key2 = agile_derive_key(&h, AGILE_BLK_VERIFIER_VALUE, alg, key_bytes);
        let key3 = agile_derive_key(&h, AGILE_BLK_KEY_VALUE, alg, key_bytes);

        let verifier_input = [0x22u8; 16];
        let enc_verifier_input = aes256_cbc_encrypt(&key1, &ek_salt, &verifier_input);
        let hashed = alg.digest(&verifier_input); // 64 bytes = 4 blocks
        let enc_verifier_value = aes256_cbc_encrypt(&key2, &ek_salt, &hashed);

        let secret = [0x5au8; 32];
        let enc_key_value = aes256_cbc_encrypt(&key3, &ek_salt, &secret);

        // EncryptedPackage: LE64 length + one 4096-segment AES-CBC(EICAR).
        let mut plain = eicar().to_vec();
        while !plain.len().is_multiple_of(16) {
            plain.push(0);
        }
        let mut seg_iv = alg.digest(&[&kd_salt[..], &0u32.to_le_bytes()].concat());
        seg_iv.truncate(16);
        let seg = aes256_cbc_encrypt(&secret, &seg_iv, &plain);
        let mut package = (eicar().len() as u64).to_le_bytes().to_vec();
        package.extend_from_slice(&seg);

        // Agile EncryptionInfo: version 4.4, reserved flags, then the XML.
        let xml = format!(
            "<?xml version=\"1.0\"?>\
<encryption>\
<keyData saltSize=\"16\" blockSize=\"16\" keyBits=\"256\" hashSize=\"64\" \
cipherAlgorithm=\"AES\" cipherChaining=\"ChainingModeCBC\" hashAlgorithm=\"SHA512\" saltValue=\"{}\"/>\
<keyEncryptors><keyEncryptor uri=\"http://schemas.microsoft.com/office/2006/keyEncryptor/password\">\
<p:encryptedKey spinCount=\"{}\" saltSize=\"16\" blockSize=\"16\" keyBits=\"256\" hashSize=\"64\" \
cipherAlgorithm=\"AES\" cipherChaining=\"ChainingModeCBC\" hashAlgorithm=\"SHA512\" saltValue=\"{}\" \
encryptedVerifierHashInput=\"{}\" encryptedVerifierHashValue=\"{}\" encryptedKeyValue=\"{}\"/>\
</keyEncryptor></keyEncryptors></encryption>",
            b64_encode(&kd_salt),
            spin,
            b64_encode(&ek_salt),
            b64_encode(&enc_verifier_input),
            b64_encode(&enc_verifier_value),
            b64_encode(&enc_key_value),
        );
        let mut info = Vec::new();
        info.extend_from_slice(&4u16.to_le_bytes());
        info.extend_from_slice(&4u16.to_le_bytes());
        info.extend_from_slice(&0x40u32.to_le_bytes());
        info.extend_from_slice(xml.as_bytes());

        let out = try_decrypt_ooxml(&info, &package, &[]).expect("agile OOXML must decrypt");
        assert!(
            out.windows(eicar().len()).any(|w| w == eicar()),
            "EICAR must be recovered from the decrypted agile package"
        );
    }

    fn hexv(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    /// Authoritative vector from the msoffcrypto `makekey_from_password` doctest
    /// (extracted from a real agile-encrypted Office file): our derivation must
    /// unwrap the exact secret key. Proves byte-exact agreement with real Office
    /// AES-256/SHA-512 agile encryption.
    #[test]
    fn agile_makekey_matches_real_office_vector() {
        let salt = hexv("4c725d45dc610f939412a04da7910466");
        let ekv = hexv("a16cd5165a7ab9d271113ed386a78cf49692e8e527b0c5fc0055ed080b7cb94b");
        let expected = hexv("40206609d9faadf24b076aebf2c435b74292c8b8a7aa81bc679be89711b02ac2");
        let h = agile_iterated_hash(&salt, "Password1234_", HashAlg::Sha512, 100000);
        let key3 = agile_derive_key(&h, AGILE_BLK_KEY_VALUE, HashAlg::Sha512, 32);
        let secret = aes_cbc_decrypt(&key3, &salt, &ekv);
        assert_eq!(
            secret, expected,
            "agile secret-key derivation must match Office"
        );
    }

    /// Authoritative vector from the msoffcrypto `verify_password` doctest (real
    /// agile file): the correct password verifies and a wrong one does not.
    #[test]
    fn agile_verify_password_matches_real_office_vector() {
        let salt = hexv("cbca1c999343fbad92075634150034b0");
        let enc_in = hexv("39eea54e26e514798c284bc7714d38ac");
        let enc_val = hexv(
            "14376d6d817334e6b0ff4fd8221a7c678e5d8a784e8f999f4c188930c36a4b29\
             c5b333605b5cd403b05003adcf18cca8cbab8debe373c65604a0becfae5c0ad0",
        );
        let check = |pw: &str| -> bool {
            let h = agile_iterated_hash(&salt, pw, HashAlg::Sha512, 100000);
            let key1 = agile_derive_key(&h, AGILE_BLK_VERIFIER_INPUT, HashAlg::Sha512, 32);
            let key2 = agile_derive_key(&h, AGILE_BLK_VERIFIER_VALUE, HashAlg::Sha512, 32);
            let dec_in = aes_cbc_decrypt(&key1, &salt, &enc_in);
            let calc = HashAlg::Sha512.digest(&dec_in);
            let dec_val = aes_cbc_decrypt(&key2, &salt, &enc_val);
            calc.len() <= dec_val.len() && calc[..] == dec_val[..calc.len()]
        };
        assert!(check("Password1234_"), "correct password must verify");
        assert!(!check("wrong-password"), "wrong password must not verify");
    }
}
