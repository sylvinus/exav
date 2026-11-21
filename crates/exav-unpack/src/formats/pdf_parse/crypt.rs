use crate::formats::pdf_parse::types::Primitive;
use std::collections::HashMap;

use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use digest::Digest;
use md5::Md5;

const PADDING: [u8; 32] = [
    0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
    0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
];

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum CryptMethod {
    None,
    V2,
    AESV2,
    AESV3,
}

pub(crate) struct CryptDict {
    pub o: Vec<u8>,
    pub u: Vec<u8>,
    pub r: u32,
    pub v: i32,
    pub bits: u32,
    pub p: i32,
    pub encrypt_metadata: bool,
    pub crypt_filters: HashMap<String, CryptFilter>,
    pub default_stream_filter: Option<String>,
    /// The crypt filter the strings are encrypted with (`/StrF`).
    pub default_string_filter: Option<String>,
    pub oe: Option<Vec<u8>>,
    pub ue: Option<Vec<u8>>,
}

impl CryptDict {
    pub(crate) fn from_primitive(dict: &HashMap<String, Primitive>) -> Option<Self> {
        let o = dict.get("O")?.as_str()?.to_vec();
        let u = dict.get("U")?.as_str()?.to_vec();
        let r = dict.get("R")?.as_u32()?;
        let v = dict.get("V")?.as_i64()? as i32;
        let p = dict.get("P")?.as_i64()? as i32;

        let bits = match v {
            1 => 40,
            2 | 4 => dict.get("Length").and_then(|l| l.as_u32()).unwrap_or(128),
            5 | 6 => 256,
            _ => 128,
        };

        let encrypt_metadata = match dict.get("EncryptMetadata") {
            Some(Primitive::Boolean(b)) => *b,
            _ => true,
        };

        let mut crypt_filters = HashMap::new();
        let mut default_stream_filter = None;
        let default_string_filter = match dict.get("StrF") {
            Some(Primitive::Name(n)) => Some(n.clone()),
            _ => None,
        };

        if let Some(Primitive::Dictionary(cf_dict)) = dict.get("CF") {
            for (name, val) in cf_dict {
                if let Primitive::Dictionary(cf_entries) = val {
                    let method = match cf_entries.get("CFM") {
                        Some(Primitive::Name(n)) => match n.as_str() {
                            "V2" => CryptMethod::V2,
                            "AESV2" => CryptMethod::AESV2,
                            "AESV3" => CryptMethod::AESV3,
                            _ => CryptMethod::None,
                        },
                        _ => CryptMethod::None,
                    };
                    let length = cf_entries.get("Length").and_then(|l| l.as_u32());
                    crypt_filters.insert(name.clone(), CryptFilter { method, length });
                }
            }
        }

        if let Some(Primitive::Name(n)) = dict.get("StmF") {
            default_stream_filter = Some(n.clone());
        } else if let Some(Primitive::Name(n)) = dict.get("Filter") {
            default_stream_filter = Some(n.clone());
        }

        let oe = dict.get("OE").and_then(|s| s.as_str()).map(|s| s.to_vec());
        let ue = dict.get("UE").and_then(|s| s.as_str()).map(|s| s.to_vec());

        Some(CryptDict {
            o,
            u,
            r,
            v,
            bits,
            p,
            encrypt_metadata,
            crypt_filters,
            default_stream_filter,
            default_string_filter,
            oe,
            ue,
        })
    }
}

#[derive(Debug, Clone)]
pub(crate) struct CryptFilter {
    pub method: CryptMethod,
    pub length: Option<u32>,
}

pub(crate) struct Decoder {
    pub key: Vec<u8>,
    pub key_size: usize,
    /// How streams are encrypted (`/StmF`).
    pub method: CryptMethod,
    /// How strings are (`/StrF`).
    pub string_method: CryptMethod,
}

impl Decoder {
    pub(crate) fn from_password(
        dict: &CryptDict,
        id: &[u8],
        pass: &[u8],
    ) -> Result<Self, PdfCryptError> {
        let (key_bits, method) = resolve_crypt_method(dict)?;
        let string_method = resolve_string_method(dict, method)?;
        let level = dict.r;

        if (2..=4).contains(&level) {
            let key_size = key_bits as usize / 8;
            let key = key_derivation_user_password_rc4(level, key_size, dict, id, pass);

            if check_password_rc4(level, &dict.u, id, &key[..key_size.min(16)]) {
                return Ok(Decoder {
                    key,
                    key_size,
                    method,
                    string_method,
                });
            }

            let data = user_password_padded(level, key_size, dict, pass)?;
            let key = key_derivation_user_password_rc4(level, key_size, dict, id, &data);
            if check_password_rc4(level, &dict.u, id, &key[..key_size]) {
                return Ok(Decoder {
                    key,
                    key_size,
                    method,
                    string_method,
                });
            }
            return Err(PdfCryptError::InvalidPassword);
        }

        if level == 5 || level == 6 {
            return derive_key_v5_v6(dict, id, pass, method, string_method);
        }

        Err(PdfCryptError::UnsupportedRevision(level))
    }

    pub(crate) fn decrypt_stream(&self, obj_id: u32, r#gen: u32, data: &mut Vec<u8>) {
        self.decrypt_as(self.method, obj_id, r#gen, data);
    }

    /// A string of the object, as the document's `/StrF` says it is
    /// encrypted.
    pub(crate) fn decrypt_string(&self, obj_id: u32, r#gen: u32, data: &mut Vec<u8>) {
        self.decrypt_as(self.string_method, obj_id, r#gen, data);
    }

    /// [`Self::decrypt_stream`] with the method of another crypt filter than
    /// the document's `/StmF`, under the same file key.
    pub(crate) fn decrypt_as(
        &self,
        method: CryptMethod,
        obj_id: u32,
        r#gen: u32,
        data: &mut Vec<u8>,
    ) {
        if data.is_empty() || method == CryptMethod::None {
            return;
        }
        match method {
            CryptMethod::V2 => {
                let key = self.per_object_key(obj_id, r#gen, None);
                rc4_apply(&key, data);
            }
            CryptMethod::AESV2 => {
                let key = self.per_object_key(obj_id, r#gen, Some(b"sAlT"));
                aes_cbc_decrypt(&key, data);
            }
            CryptMethod::AESV3 => {
                let key = self.key[..32.min(self.key.len())].to_vec();
                aes_cbc_decrypt(&key, data);
            }
            CryptMethod::None => {}
        }
    }

    /// ISO 32000-1 7.6.2, algorithm 1: MD5 of the file key, the object
    /// number's low 3 bytes and the generation's low 2, and for AES the salt;
    /// the first n + 5 bytes of it, at most 16, are the object's key.
    fn per_object_key(&self, obj_id: u32, r#gen: u32, salt: Option<&[u8]>) -> Vec<u8> {
        let n = self.key_size.min(16).min(self.key.len());
        let mut data = Vec::with_capacity(n + 5 + 4);
        data.extend_from_slice(&self.key[..n]);
        data.extend_from_slice(&obj_id.to_le_bytes()[..3]);
        data.extend_from_slice(&r#gen.to_le_bytes()[..2]);
        if let Some(s) = salt {
            data.extend_from_slice(s);
        }
        let hash = md5_compute(&data);
        hash[..(n + 5).min(16)].to_vec()
    }
}

#[derive(Debug)]
pub(crate) enum PdfCryptError {
    InvalidPassword,
    UnsupportedRevision(u32),
    MissingEntry(String),
    InvalidData(String),
}

impl std::fmt::Display for PdfCryptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPassword => write!(f, "invalid password"),
            Self::UnsupportedRevision(r) => write!(f, "unsupported revision {r}"),
            Self::MissingEntry(s) => write!(f, "missing entry: {s}"),
            Self::InvalidData(s) => write!(f, "invalid data: {s}"),
        }
    }
}

fn resolve_crypt_method(dict: &CryptDict) -> Result<(u32, CryptMethod), PdfCryptError> {
    match dict.v {
        1 => Ok((40, CryptMethod::V2)),
        // V==3 is the (undocumented) variable-length RC4 variant; in practice its
        // key derivation matches the published V==2 algorithm, so treat it the
        // same, best effort. If the derived key doesn't verify against /U|/O we
        // report the PDF encrypted anyway, so a mismatch is never a silent clean.
        2 | 3 => {
            if !dict.bits.is_multiple_of(8) {
                Err(PdfCryptError::InvalidData(format!(
                    "invalid key length {}",
                    dict.bits
                )))
            } else {
                Ok((dict.bits, CryptMethod::V2))
            }
        }
        4..=6 => {
            let filter_name = dict
                .default_stream_filter
                .as_ref()
                .ok_or_else(|| PdfCryptError::MissingEntry("StmF".into()))?;
            // `Identity` is the built-in no-op filter: streams are NOT encrypted
            // (only strings/embedded files might be). Treat as a decryptable
            // no-op so such a document isn't falsely reported unsupported.
            if filter_name == "Identity" {
                return Ok((dict.bits, CryptMethod::None));
            }
            let cf = dict
                .crypt_filters
                .get(filter_name)
                .ok_or_else(|| PdfCryptError::MissingEntry(format!("CF/{filter_name}")))?;
            // The specification gives a crypt filter's /Length in bits, and
            // Acrobat and qpdf write it in bytes (16, 32); a key is at most
            // 32 bytes, so a value up to 32 is bytes.
            let bits = cf
                .length
                .map(|n| if n <= 32 { 8 * n } else { n })
                .unwrap_or(dict.bits);
            match cf.method {
                CryptMethod::V2 | CryptMethod::AESV2 => Ok((bits, cf.method)),
                CryptMethod::AESV3 if dict.v == 5 => Ok((bits, cf.method)),
                CryptMethod::AESV3 if dict.v == 6 => Ok((256, CryptMethod::AESV3)),
                m => Err(PdfCryptError::InvalidData(format!(
                    "unsupported crypt method {m:?}"
                ))),
            }
        }
        v => Err(PdfCryptError::InvalidData(format!(
            "unsupported V value {v}"
        ))),
    }
}

/// The method strings are encrypted with. Before V4 they are as the streams
/// are (`stream`); after, the crypt filter `/StrF` names, which is `Identity`
/// (no encryption) when the entry is absent.
fn resolve_string_method(
    dict: &CryptDict,
    stream: CryptMethod,
) -> Result<CryptMethod, PdfCryptError> {
    if !(4..=6).contains(&dict.v) {
        return Ok(stream);
    }
    let name = match dict.default_string_filter.as_deref() {
        None | Some("Identity") => return Ok(CryptMethod::None),
        Some(name) => name,
    };
    let cf = dict
        .crypt_filters
        .get(name)
        .ok_or_else(|| PdfCryptError::MissingEntry(format!("CF/{name}")))?;
    match cf.method {
        CryptMethod::V2 | CryptMethod::AESV2 => Ok(cf.method),
        CryptMethod::AESV3 if dict.v >= 5 => Ok(cf.method),
        m => Err(PdfCryptError::InvalidData(format!(
            "unsupported crypt method {m:?}"
        ))),
    }
}

// ---- RC4 (RFC 6229), kept hand-rolled because the `rc4` crate requires
// compile-time typenum key sizes, while PDF uses variable-length keys (40-2048
// bits). This is a well-understood 17-line cipher with no unsafe code.

fn rc4_apply(key: &[u8], data: &mut [u8]) {
    if key.is_empty() {
        return;
    }
    let mut s = [0u8; 256];
    for (i, x) in s.iter_mut().enumerate() {
        *x = i as u8;
    }
    let mut j: u8 = 0;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let (mut i, mut j) = (0u8, 0u8);
    for b in data.iter_mut() {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[i as usize]);
        s.swap(i as usize, j as usize);
        *b ^= s[(s[i as usize].wrapping_add(s[j as usize])) as usize];
    }
}

// ---- MD5 (md-5 crate: Md5 + Digest trait) ----

fn md5_compute(data: &[u8]) -> [u8; 16] {
    let digest = Md5::digest(data);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

fn md5_streaming(data_parts: &[&[u8]]) -> [u8; 16] {
    let mut ctx = Md5::new();
    for part in data_parts {
        ctx.update(part);
    }
    let digest = ctx.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

// ---- SHA-256/384/512 (sha2 crate, digest 0.10) ----

fn sha256_compute(data: &[u8]) -> [u8; 32] {
    let mut hasher = sha2::Sha256::new();
    hasher.update(data);
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

fn sha384_compute(data: &[u8]) -> [u8; 48] {
    let mut hasher = sha2::Sha384::new();
    hasher.update(data);
    let result = hasher.finalize();
    let mut out = [0u8; 48];
    out.copy_from_slice(&result);
    out
}

fn sha512_compute(data: &[u8]) -> [u8; 64] {
    let mut hasher = sha2::Sha512::new();
    hasher.update(data);
    let result = hasher.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&result);
    out
}

struct Sha256Stream(sha2::Sha256);

impl Sha256Stream {
    fn new() -> Self {
        Sha256Stream(sha2::Sha256::new())
    }
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    fn finalize(self) -> [u8; 32] {
        let result = self.0.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&result);
        out
    }
}

// ---- Password derivation (V1-V4, RC4) ----

fn key_derivation_user_password_rc4(
    revision: u32,
    key_size: usize,
    dict: &CryptDict,
    id: &[u8],
    pass: &[u8],
) -> Vec<u8> {
    let o = &dict.o;
    let p = dict.p;
    let padded_pass = if pass.len() < 32 {
        let mut buf = Vec::with_capacity(32);
        buf.extend_from_slice(pass);
        buf.extend_from_slice(&PADDING[..32 - pass.len()]);
        buf
    } else {
        pass[..32].to_vec()
    };

    let p_bytes = p.to_le_bytes();
    let mut data_parts: Vec<&[u8]> = vec![&padded_pass, o, &p_bytes, id];
    if revision >= 4 && !dict.encrypt_metadata {
        data_parts.push(&[0xff, 0xff, 0xff, 0xff]);
    }
    let mut data = md5_streaming(&data_parts);

    if revision >= 3 {
        for _ in 0..50 {
            data = md5_compute(&data[..key_size.min(16)]);
        }
    }
    let mut key = vec![0u8; key_size.max(16)];
    key[..16].copy_from_slice(&data);
    key
}

fn key_derivation_owner_password_rc4(
    revision: u32,
    key_size: usize,
    pass: &[u8],
) -> Result<Vec<u8>, PdfCryptError> {
    let mut ctx = Md5::new();
    if pass.len() < 32 {
        ctx.update(pass);
        ctx.update(&PADDING[..32 - pass.len()]);
    } else {
        ctx.update(&pass[..32]);
    }
    if revision >= 3 {
        for _ in 0..50 {
            let digest = ctx.finalize();
            ctx = Md5::new();
            ctx.update(digest);
        }
    }
    let digest = ctx.finalize();
    Ok(digest[..key_size.min(digest.len())].to_vec())
}

/// The user password that `/O` holds under the owner password `owner`, as
/// the 32 bytes the file pads it to (revisions 2 to 4, ISO 32000-1, algorithm
/// 7).
fn user_password_padded(
    revision: u32,
    key_size: usize,
    dict: &CryptDict,
    owner: &[u8],
) -> Result<Vec<u8>, PdfCryptError> {
    let wrap_key = key_derivation_owner_password_rc4(revision, key_size, owner)?;
    let mut data = dict.o.clone();
    let rounds = if revision == 2 { 1u8 } else { 20u8 };
    for round in 0..rounds {
        let mut round_key = wrap_key.clone();
        for byte in round_key.iter_mut() {
            *byte ^= round;
        }
        rc4_apply(&round_key, &mut data);
    }
    Ok(data)
}

/// The password a reader that tries one password opens the file with, when
/// this crate opened it with `pass`. Revisions 2 to 4 take it as the user
/// password: when `pass` is the owner password, that is the user password `/O`
/// holds. Revisions 5 and 6 accept either password.
pub(crate) fn password_for_reader(dict: &CryptDict, id: &[u8], pass: &[u8]) -> Vec<u8> {
    let revision = dict.r;
    if !(2..=4).contains(&revision) {
        return pass.to_vec();
    }
    let Ok((key_bits, _)) = resolve_crypt_method(dict) else {
        return pass.to_vec();
    };
    let key_size = key_bits as usize / 8;
    let Ok(padded) = user_password_padded(revision, key_size, dict, pass) else {
        return pass.to_vec();
    };
    let key = key_derivation_user_password_rc4(revision, key_size, dict, id, &padded);
    if padded.len() < 32 || !check_password_rc4(revision, &dict.u, id, &key[..key_size]) {
        return pass.to_vec();
    }
    // The password ends where the padding string starts.
    let end = (0..=32)
        .find(|&n| padded[n..] == PADDING[..32 - n])
        .unwrap_or(32);
    padded[..end].to_vec()
}

fn check_password_rc4(revision: u32, document_u: &[u8], id: &[u8], key: &[u8]) -> bool {
    match revision {
        2 => {
            let mut data = PADDING.to_vec();
            rc4_apply(key, &mut data);
            data == document_u
        }
        3..=4 => {
            let u_hash = compute_u_rev_3_4(id, key);
            document_u.starts_with(&u_hash)
        }
        _ => false,
    }
}

fn compute_u_rev_3_4(id: &[u8], key: &[u8]) -> [u8; 16] {
    let mut data = md5_streaming(&[&PADDING, id]);
    rc4_apply(key, &mut data);
    for i in 1u8..=19 {
        let mut round_key = key.to_vec();
        for b in round_key.iter_mut() {
            *b ^= i;
        }
        rc4_apply(&round_key, &mut data);
    }
    data
}

// ---- V5/V6 key derivation ----

fn derive_key_v5_v6(
    dict: &CryptDict,
    _id: &[u8],
    pass: &[u8],
    method: CryptMethod,
    string_method: CryptMethod,
) -> Result<Decoder, PdfCryptError> {
    let u = &dict.u;
    let o = &dict.o;
    if u.len() != 48 || o.len() != 48 {
        return Err(PdfCryptError::InvalidData(
            "U/O must be 48 bytes for V5/V6".into(),
        ));
    }

    let user_hash = &u[..32];
    let user_validation_salt = &u[32..40];
    let user_key_salt = &u[40..48];
    let owner_hash = &o[..32];
    let owner_validation_salt = &o[32..40];
    let owner_key_salt = &o[40..48];

    let password_prepped = stringprep::saslprep(
        std::str::from_utf8(pass).map_err(|_| PdfCryptError::InvalidPassword)?,
    )
    .map_err(|_| PdfCryptError::InvalidPassword)?
    .as_bytes()
    .to_vec();

    let (intermediate_key, wrapped_key) = if dict.r == 6 {
        let user_hash_computed = revision_6_kdf(&password_prepped, user_validation_salt, b"");
        if user_hash_computed == *user_hash {
            (
                revision_6_kdf(&password_prepped, user_key_salt, b"").to_vec(),
                dict.ue.clone().unwrap_or_default(),
            )
        } else {
            let owner_hash_computed = revision_6_kdf(&password_prepped, owner_validation_salt, u);
            if owner_hash_computed == *owner_hash {
                (
                    revision_6_kdf(&password_prepped, owner_key_salt, u).to_vec(),
                    dict.oe.clone().unwrap_or_default(),
                )
            } else {
                return Err(PdfCryptError::InvalidPassword);
            }
        }
    } else {
        let computed = Sha256Stream::new().finalize_with(&password_prepped, user_validation_salt);
        if computed[..] == *user_hash {
            let kdf = Sha256Stream::new().finalize_with(&password_prepped, user_key_salt);
            (kdf.to_vec(), dict.ue.clone().unwrap_or_default())
        } else {
            let computed2 =
                Sha256Stream::new().finalize_with_3(&password_prepped, owner_validation_salt, u);
            if computed2[..] == *owner_hash {
                let kdf = Sha256Stream::new().finalize_with_3(&password_prepped, owner_key_salt, u);
                (kdf.to_vec(), dict.oe.clone().unwrap_or_default())
            } else {
                return Err(PdfCryptError::InvalidPassword);
            }
        }
    };

    let mut key_data = wrapped_key.clone();
    unwrap_file_key(
        &intermediate_key[..32.min(intermediate_key.len())],
        &mut key_data,
    );
    key_data.truncate(32);

    Ok(Decoder {
        key: key_data,
        key_size: 32,
        method,
        string_method,
    })
}

impl Sha256Stream {
    fn finalize_with(mut self, a: &[u8], b: &[u8]) -> [u8; 32] {
        self.update(a);
        self.update(b);
        self.finalize()
    }
    fn finalize_with_3(mut self, a: &[u8], b: &[u8], c: &[u8]) -> [u8; 32] {
        self.update(a);
        self.update(b);
        self.update(c);
        self.finalize()
    }
}

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;

fn revision_6_kdf(password: &[u8], salt: &[u8], u: &[u8]) -> [u8; 32] {
    let mut block_size: usize = 32;
    let mut block = [0u8; 64];

    let h = {
        let mut hasher = sha2::Sha256::new();
        hasher.update(password);
        hasher.update(salt);
        hasher.update(u);
        let r = hasher.finalize();
        let mut buf = [0u8; 32];
        buf.copy_from_slice(&r);
        buf
    };

    let mut key = [0u8; 16];
    let mut iv = [0u8; 16];
    key.copy_from_slice(&h[..16]);
    iv.copy_from_slice(&h[16..32]);
    block[..32].copy_from_slice(&h[..32]);

    let mut i = 0u32;
    let mut data_buf = vec![0u8; (password.len() + 64 + u.len()) * 64];
    loop {
        let data_repeat_len = password.len() + block_size + u.len();
        data_buf[..password.len()].copy_from_slice(password);
        data_buf[password.len()..password.len() + block_size].copy_from_slice(&block[..block_size]);
        data_buf[password.len() + block_size..data_repeat_len].copy_from_slice(u);
        let total = data_repeat_len * 64;
        for j in 1..64 {
            data_buf.copy_within(..data_repeat_len, j * data_repeat_len);
        }

        let encryptor = Aes128CbcEnc::new(&key.into(), &iv.into());
        let mut block_data = data_buf[..total].to_vec();
        while !block_data.len().is_multiple_of(16) {
            block_data.push(0);
        }
        let padded_len = block_data.len();
        let _ = encryptor
            .encrypt_padded::<aes::cipher::block_padding::NoPadding>(&mut block_data, padded_len);
        let encrypted = &block_data[..total];

        let sum: usize = encrypted[..16].iter().map(|&b| b as usize).sum();
        block_size = sum % 3 * 16 + 32;

        match block_size {
            32 => {
                let hash = sha256_compute(encrypted);
                block[..32].copy_from_slice(&hash);
            }
            48 => {
                let hash = sha384_compute(encrypted);
                block[..48].copy_from_slice(&hash);
            }
            64 => {
                let hash = sha512_compute(encrypted);
                block[..64].copy_from_slice(&hash);
            }
            _ => {}
        }

        key.copy_from_slice(&block[..16]);
        iv.copy_from_slice(&block[16..32]);

        i += 1;
        // ISO 32000-2 Algorithm 2.B: run at least 64 rounds, then stop once the
        // LAST byte of the AES output E is <= (round number − 32). (A hard cap
        // guards against a pathological input never satisfying the condition.)
        let e_last = encrypted[encrypted.len() - 1] as u32;
        if (i >= 64 && e_last <= i - 32) || i >= 100_000 {
            break;
        }
    }

    let mut result = [0u8; 32];
    result.copy_from_slice(&block[..32]);
    result
}

// ---- AES wrappers (aes + cbc crates) ----

type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

/// Decrypt the `UE`/`OE` wrapped file key in place: AES-256, CBC with a zero
/// IV and no padding (ISO 32000-2).
fn unwrap_file_key(key: &[u8], data: &mut [u8]) {
    use aes::cipher::block_padding::NoPadding;
    let n = data.len() - data.len() % 16;
    if let Ok(c) = Aes256CbcDec::new_from_slices(key, &[0u8; 16]) {
        let _ = c.decrypt_padded::<NoPadding>(&mut data[..n]);
    }
}

/// Decrypt an AES stream or string in place: the 16-byte IV, then the CBC
/// ciphertext. `data` is left holding the plaintext alone, the IV removed.
///
/// Stream extraction can include an end-of-line after the ciphertext, so only
/// the block-aligned part is decrypted. PKCS#7 padding is removed only when it
/// is valid: a crafted stream with bad padding still yields all its content.
/// Too short to hold an IV, or with a key of the wrong size, `data` is left as
/// it was.
fn aes_cbc_decrypt(key: &[u8], data: &mut Vec<u8>) {
    use aes::cipher::block_padding::NoPadding;
    if data.len() < 16 {
        return;
    }
    let (iv, body) = data.split_at_mut(16);
    let n = body.len() - body.len() % 16;
    let ok = match key.len() {
        16 => Aes128CbcDec::new_from_slices(key, iv)
            .map(|c| c.decrypt_padded::<NoPadding>(&mut body[..n]).is_ok()),
        32 => Aes256CbcDec::new_from_slices(key, iv)
            .map(|c| c.decrypt_padded::<NoPadding>(&mut body[..n]).is_ok()),
        _ => return,
    };
    if !matches!(ok, Ok(true)) {
        return;
    }
    data.drain(..16);
    data.truncate(n);
    let pad = data.last().copied().unwrap_or(0) as usize;
    if (1..=16).contains(&pad)
        && pad <= data.len()
        && data[data.len() - pad..].iter().all(|&b| b as usize == pad)
    {
        data.truncate(data.len() - pad);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `/Length` is the file's: a key size past the 16 bytes of an MD5 digest
    /// (or past the key the file gave) is cut, not indexed.
    #[test]
    fn a_key_size_past_the_digest_is_cut() {
        for revision in [2, 3] {
            let k = key_derivation_owner_password_rc4(revision, 32, b"pw").unwrap();
            assert_eq!(k.len(), 16, "revision {revision}");
        }
        let d = Decoder {
            key: vec![7; 5],
            key_size: 32,
            method: CryptMethod::None,
            string_method: CryptMethod::None,
        };
        // The file's 5-byte key, plus 5 bytes of the object's number and generation.
        assert_eq!(d.per_object_key(1, 0, None).len(), 10);
    }

    const PLAIN: &[u8] = b"stream plaintext, 33 bytes long!!";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// A crypt filter's /Length in bytes, as Acrobat writes it, or in bits, as
    /// the specification gives it, is the same 128-bit key.
    #[test]
    fn a_crypt_filter_length_reads_in_bytes_or_bits() {
        for length in [16, 128] {
            let dict = CryptDict {
                o: Vec::new(),
                u: Vec::new(),
                r: 4,
                v: 4,
                bits: 40,
                p: -4,
                encrypt_metadata: true,
                crypt_filters: HashMap::from([(
                    "StdCF".to_string(),
                    CryptFilter {
                        method: CryptMethod::AESV2,
                        length: Some(length),
                    },
                )]),
                default_stream_filter: Some("StdCF".to_string()),
                default_string_filter: None,
                oe: None,
                ue: None,
            };
            assert_eq!(
                resolve_crypt_method(&dict).unwrap(),
                (128, CryptMethod::AESV2)
            );
        }
    }

    /// Strings are encrypted with the filter `/StrF` names, streams with the one
    /// `/StmF` names: a document can encrypt the one and not the other.
    #[test]
    fn strings_are_decrypted_by_strf_and_streams_by_stmf() {
        let dict = |string: Option<&str>| CryptDict {
            o: Vec::new(),
            u: Vec::new(),
            r: 4,
            v: 4,
            bits: 128,
            p: -4,
            encrypt_metadata: true,
            crypt_filters: HashMap::from([(
                "StdCF".to_string(),
                CryptFilter {
                    method: CryptMethod::AESV2,
                    length: Some(16),
                },
            )]),
            default_stream_filter: Some("StdCF".to_string()),
            default_string_filter: string.map(str::to_string),
            oe: None,
            ue: None,
        };
        let string_method = |d: &CryptDict| resolve_string_method(d, CryptMethod::AESV2).unwrap();
        assert_eq!(string_method(&dict(Some("StdCF"))), CryptMethod::AESV2);
        assert_eq!(string_method(&dict(Some("Identity"))), CryptMethod::None);
        // Absent is `Identity`, as it is for `/StmF`.
        assert_eq!(string_method(&dict(None)), CryptMethod::None);
        assert!(resolve_string_method(&dict(Some("Nope")), CryptMethod::AESV2).is_err());
        // Before V4 there is one method.
        let mut v2 = dict(None);
        v2.v = 2;
        assert_eq!(string_method(&v2), CryptMethod::AESV2);

        let dec = Decoder {
            key: vec![0x33; 16],
            key_size: 16,
            method: CryptMethod::AESV2,
            string_method: CryptMethod::None,
        };
        let coded = unhex(
            "22222222222222222222222222222222c0f2686b1de9823bb0b732f174856be9b2bde49ef0768d91635c34a59383f9e6064367ffe1064032238b380d4224a448",
        );
        let mut string = coded.clone();
        dec.decrypt_string(7, 0, &mut string);
        assert_eq!(
            string, coded,
            "a string that is not encrypted is left as it is"
        );
        let mut stream = coded;
        dec.decrypt_stream(7, 0, &mut stream);
        assert_eq!(stream, PLAIN);
    }

    /// An AES stream or string is the IV, then the ciphertext of the padded
    /// plaintext; what comes out is the plaintext alone. With the IV left in
    /// front, a FlateDecode stream no longer starts with its zlib header and
    /// is reported undecodable. Vectors from Python's `cryptography`.
    #[test]
    fn aes_decryption_yields_the_plaintext_alone() {
        let v3 = Decoder {
            key: vec![0x11; 32],
            key_size: 32,
            method: CryptMethod::AESV3,
            string_method: CryptMethod::AESV3,
        };
        let v2 = Decoder {
            key: vec![0x33; 16],
            key_size: 16,
            method: CryptMethod::AESV2,
            string_method: CryptMethod::AESV2,
        };
        let cases = [
            (
                &v3,
                "222222222222222222222222222222221667316af8df34c59a9cfbb282f3f15390b837b680e02362584c9426a765787eba74d5ee5529da8aad289df5c742541b",
            ),
            (
                &v2,
                "22222222222222222222222222222222c0f2686b1de9823bb0b732f174856be9b2bde49ef0768d91635c34a59383f9e6064367ffe1064032238b380d4224a448",
            ),
        ];
        for (dec, hex) in cases {
            // As extracted, and with the end-of-line a stream body can carry.
            for tail in [&b""[..], b"\r\n"] {
                let mut data = unhex(hex);
                data.extend_from_slice(tail);
                dec.decrypt_stream(7, 0, &mut data);
                assert_eq!(data, PLAIN, "{:?} with tail {tail:?}", dec.method);
            }
        }
    }

    /// An AES-128 (R4) file whose `/O` holds a backspace, written `\b`, opens
    /// with the empty password. The dictionary is the one of a real file that
    /// was reported password-protected while qpdf opened it.
    #[test]
    fn an_owner_key_with_a_backspace_escape_still_opens_with_the_empty_password() {
        use crate::formats::pdf_parse::{lex::Lexer, parse::parse_object};
        let mut src = b"<</Filter/Standard/O (".to_vec();
        src.extend_from_slice(
            b"\xe4\xa5`\xed\xd7\\b\x9c\xd0\x85\x0fB\x8c\xba\\)\x18\\(\xdc\\\\\xd8[\x1d\\)\xefFm\xb4\x96\xe2O\xf3<\xb0",
        );
        src.extend_from_slice(b")/U (");
        src.extend_from_slice(b"\xb7c\x87\xea/\xb6\\n\xa9\x0b\xe5O\x81\xc7\xcf\x80I");
        src.extend_from_slice(&[0; 16]);
        src.extend_from_slice(
            b")/P -300/R 4/EncryptMetadata false/V 4/Length 128/StrF/StdCF/StmF/StdCF\
              /CF<</StdCF<</Length 16/AuthEvent/DocOpen/CFM/AESV2>>>>>>",
        );
        let Some(Primitive::Dictionary(dict)) = parse_object(&mut Lexer::new(&src)) else {
            panic!("not a dictionary");
        };
        let dict = CryptDict::from_primitive(&dict).unwrap();
        assert_eq!(dict.o.len(), 32);
        assert_eq!(dict.o[5], 0x08);
        let id = unhex("4db41f9bda1583e5463f724dd715f4ee");
        assert!(Decoder::from_password(&dict, &id, b"").is_ok());
    }

    /// RC4 with a 40-bit file key: the object key is 10 bytes (n + 5), and it
    /// covers the generation number. Vector from Python's hashlib and a plain
    /// RC4, object 9, generation 1.
    #[test]
    fn rc4_object_key_is_n_plus_5_bytes_and_covers_the_generation() {
        let dec = Decoder {
            key: vec![0x11; 5],
            key_size: 5,
            method: CryptMethod::V2,
            string_method: CryptMethod::V2,
        };
        let mut data = unhex("629b5068e6d08d72fc48ae484fcd3a7a9df5cc2a6b934775c7da599b709a1b2939");
        dec.decrypt_stream(9, 1, &mut data);
        assert_eq!(data, PLAIN);
    }
}
