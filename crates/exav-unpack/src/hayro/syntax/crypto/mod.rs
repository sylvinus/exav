//! Ported from pdf.js.

// Without `decrypt` the handler is not built, and its types are only named.
#![cfg_attr(not(feature = "decrypt"), allow(dead_code, unused_imports))]

use crate::hayro::syntax::crypto::DecryptionError::{
    InvalidEncryption, PasswordProtected, UnsupportedAlgorithm,
};
use crate::hayro::syntax::object;
use crate::hayro::syntax::object::dict::keys::{
    CF, CFM, EFF, ENCRYPT_META_DATA, FILTER, IDENTITY, LENGTH, O, OE, P, R, STM_F, STR_F, U, UE, V,
};
use crate::hayro::syntax::object::{Dict, Name, ObjectIdentifier};
use crate::hayro::syntax::sync::{Arc, FxHashSet, HashMap};
use alloc::vec::Vec;
use core::ops::{Deref, RangeInclusive};

#[cfg(feature = "decrypt")]
mod primitives;
pub(crate) mod readings;

/// An error that occurred during decryption.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum DecryptionError {
    /// No password or a wrong one was provided.
    PasswordProtected,
    /// The PDF has invalid encryption.
    InvalidEncryption,
    /// The PDF uses an unsupported encryption algorithm.
    UnsupportedAlgorithm,
}

impl core::fmt::Display for DecryptionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::PasswordProtected => write!(f, "missing or incorrect password"),
            Self::InvalidEncryption => write!(f, "invalid encryption"),
            Self::UnsupportedAlgorithm => write!(f, "unsupported encryption algorithm"),
        }
    }
}

impl core::error::Error for DecryptionError {}

/// The key of an encrypted file, and what it opens.
#[derive(Debug, Clone)]
pub struct Decryptor {
    key: Vec<u8>,
    strings: Cipher,
    streams: Cipher,
    /// The attached files (`/EFF`). `None` is a method that is not known.
    files: Option<Cipher>,
    /// The numbers of the streams that are attached files, for those that do
    /// not say it.
    file_ids: Arc<FxHashSet<u32>>,
    crypt_filters: HashMap<Vec<u8>, Option<Cipher>>,
    plain_metadata: bool,
    metadata_id: Option<ObjectIdentifier>,
    /// No password fits, and only what is not encrypted is read.
    keyless: bool,
}

#[derive(Debug, Copy, Clone)]
pub(crate) enum DecryptionTarget<'a> {
    String,
    Stream,
    /// An attached file.
    File,
    Named(&'a [u8]),
}

impl Decryptor {
    /// Without the `decrypt` feature no file is opened.
    #[cfg(not(feature = "decrypt"))]
    pub(crate) fn new(_: &Dict<'_>, _: &[u8], _: &[u8]) -> Result<Self, DecryptionError> {
        Err(UnsupportedAlgorithm)
    }

    #[cfg(feature = "decrypt")]
    pub(crate) fn new(
        dict: &Dict<'_>,
        id: &[u8],
        password: &[u8],
    ) -> Result<Self, DecryptionError> {
        let mut result = Self::with_password(dict, id, password);
        // ISO 32000-2 prepares the password of a revision 5 or 6 file with
        // SASLprep, as readers that go by the specification do; pdf.js and
        // writers that do not use the bytes as they are, which was tried first.
        if matches!(result, Err(PasswordProtected))
            && let Ok(text) = core::str::from_utf8(password)
            && let Ok(prepared) = stringprep::saslprep(text)
            && prepared.as_bytes() != password
        {
            result = Self::with_password(dict, id, prepared.as_bytes());
        }
        match result {
            Err(PasswordProtected) if !password.is_empty() => Self::with_password(dict, id, b""),
            result => result,
        }
    }

    /// The reader of a document that no password opens but whose strings and
    /// streams are not encrypted: only attached files, or streams that name a
    /// crypt filter, are.
    #[cfg(feature = "decrypt")]
    pub(crate) fn keyless(dict: &Dict<'_>) -> Option<Self> {
        if !matches!(dict.get::<u8>(V), Some(4 | 5)) {
            return None;
        }
        let filters = CryptFilters::from_dict(dict).ok()?;
        (filters.strings == Cipher::Identity && filters.streams == Cipher::Identity).then(|| Self {
            key: Vec::new(),
            strings: filters.strings,
            streams: filters.streams,
            files: filters.files,
            file_ids: Arc::default(),
            crypt_filters: filters.named,
            plain_metadata: true,
            metadata_id: None,
            keyless: true,
        })
    }

    #[cfg(not(feature = "decrypt"))]
    pub(crate) fn keyless(_: &Dict<'_>) -> Option<Self> {
        None
    }

    /// Whether attached files may be left encrypted.
    pub(crate) fn leaves_files_closed(&self) -> bool {
        self.keyless || self.files.is_none()
    }

    /// Whether `name` is a crypt filter whose method is not known: what it
    /// encrypts stays as it is.
    pub(crate) fn leaves_closed(&self, name: &[u8]) -> bool {
        matches!(self.crypt_filters.get(name), Some(None))
    }

    /// Whether attached files are read otherwise than the other streams.
    pub(crate) fn reads_files_apart(&self) -> bool {
        !self.keyless && self.files.is_some_and(|files| files != self.streams)
    }

    /// This one, told which streams are attached files.
    pub(crate) fn with_files(mut self, ids: FxHashSet<u32>) -> Self {
        self.file_ids = Arc::new(ids);
        self
    }

    /// Whether the document says its metadata is not encrypted.
    pub(crate) fn leaves_metadata_clear(&self) -> bool {
        self.plain_metadata
    }

    pub(crate) fn set_metadata_id(&mut self, id: ObjectIdentifier) {
        if self.plain_metadata {
            self.metadata_id = Some(id);
        }
    }

    /// Without the `decrypt` feature there is no [`Decryptor`] to ask.
    #[cfg(not(feature = "decrypt"))]
    pub(crate) fn decrypt(
        &self,
        _: ObjectIdentifier,
        _: &[u8],
        _: DecryptionTarget<'_>,
    ) -> Option<Vec<u8>> {
        None
    }

    /// `data` as it is when there is no way to decrypt it.
    #[cfg(feature = "decrypt")]
    pub(crate) fn decrypt(
        &self,
        id: ObjectIdentifier,
        data: &[u8],
        target: DecryptionTarget<'_>,
    ) -> Option<Vec<u8>> {
        let cipher = match target {
            DecryptionTarget::String => self.strings,
            DecryptionTarget::File => self.files.unwrap_or(Cipher::Identity),
            DecryptionTarget::Stream if self.file_ids.contains(&id.obj_number) => {
                self.files.unwrap_or(Cipher::Identity)
            }
            DecryptionTarget::Stream if self.metadata_id == Some(id) => Cipher::Identity,
            DecryptionTarget::Stream => self.streams,
            DecryptionTarget::Named(IDENTITY) => Cipher::Identity,
            // A name the document has no filter for is read as the document's
            // streams are; a filter with a method not known is left as it is.
            DecryptionTarget::Named(name) => match self.crypt_filters.get(name) {
                Some(cipher) => cipher.unwrap_or(Cipher::Identity),
                None => self.streams,
            },
        };

        match cipher {
            Cipher::Identity => Some(data.to_vec()),
            _ if self.keyless => Some(data.to_vec()),
            Cipher::Rc4 => Some(primitives::rc4(&self.object_key(id, false), data)),
            // Data too short to hold an IV, or a key of the wrong size, is
            // left as it is: what was there is still scanned.
            Cipher::Aes128 => {
                let Some((iv, body)) = data.split_first_chunk::<16>() else {
                    return Some(data.to_vec());
                };
                let key = self.object_key(id, true);
                Some(
                    primitives::aes128_cbc_decrypt(&key, iv, body, true)
                        .unwrap_or_else(|| data.to_vec()),
                )
            }
            Cipher::Aes256 => {
                let Some((iv, body)) = data.split_first_chunk::<16>() else {
                    return Some(data.to_vec());
                };
                Some(
                    primitives::aes256_cbc_decrypt(&self.key, iv, body, true)
                        .unwrap_or_else(|| data.to_vec()),
                )
            }
        }
    }

    #[cfg(feature = "decrypt")]
    fn with_password(dict: &Dict<'_>, id: &[u8], password: &[u8]) -> Result<Self, DecryptionError> {
        let result = Self::standard_handler(dict, id, password);
        if dict.get::<Name<'_>>(FILTER).as_deref() == Some(b"Standard") {
            return result;
        }
        // The name may be damaged: the standard handler is tried all the same,
        // and gives a key only when the password authenticates.
        result.map_err(|error| match error {
            PasswordProtected => PasswordProtected,
            _ => UnsupportedAlgorithm,
        })
    }

    #[cfg(feature = "decrypt")]
    fn standard_handler(
        dict: &Dict<'_>,
        id: &[u8],
        password: &[u8],
    ) -> Result<Self, DecryptionError> {
        let version = dict.get::<u8>(V).ok_or(InvalidEncryption)?;
        let revision = dict.get::<u8>(R).ok_or(InvalidEncryption)?;
        let encrypt_metadata = dict.get::<bool>(ENCRYPT_META_DATA).unwrap_or(true);
        let length_in_bytes = |default: u16| dict.get::<u16>(LENGTH).unwrap_or(default) / 8;
        // As pdf.js does, a version 4 dictionary with no `/Length` has the one
        // of the crypt filter `/StmF` names, which generators write in bits or,
        // when under 40, in bytes.
        let handler_length = || -> Option<u16> {
            let name = dict.get::<Name<'_>>(STM_F)?;
            let length = dict
                .get::<Dict<'_>>(CF)?
                .get::<Dict<'_>>(name.as_ref())?
                .get::<u16>(LENGTH)?;
            Some(if length < 40 { length << 3 } else { length })
        };

        let (key_length, filters) = match version {
            1 => (5, CryptFilters::rc4()),
            // Version 3 is an undocumented variable-length RC4 variant that
            // derives its key as version 2 does.
            2 | 3 => (length_in_bytes(40), CryptFilters::rc4()),
            4 => (
                // Its keys have 128 bits at most, whatever some files say.
                (dict
                    .get::<u16>(LENGTH)
                    .or_else(handler_length)
                    .unwrap_or(128)
                    / 8)
                .min(16),
                CryptFilters::from_dict(dict)?,
            ),
            5 => (32, CryptFilters::from_dict(dict)?),
            _ => return Err(UnsupportedAlgorithm),
        };

        let owner_string = dict.get::<object::String<'_>>(O).ok_or(InvalidEncryption)?;
        let user_string = dict.get::<object::String<'_>>(U).ok_or(InvalidEncryption)?;
        let permissions = dict.get::<i64>(P).ok_or(InvalidEncryption)? as u32;

        let mut key = if revision <= 4 {
            // They have 32 bytes; some writers pad them to more.
            let first_32 = |string: &'_ [u8]| string[..string.len().min(32)].to_vec();
            let handler = StandardRev234 {
                revision,
                key_length: usize::from(key_length),
                owner_string: &first_32(&owner_string),
                user_string: &first_32(&user_string),
                permissions,
                id,
                encrypt_metadata,
            };

            handler.file_key(password)?
        } else {
            file_key_rev56(dict, revision, password, &owner_string, &user_string)?
        };

        // See pdf.js issue 19484.
        if version == 4 && key.len() < 16 {
            key.resize(16, 0);
        }

        Ok(Self {
            key,
            strings: filters.strings,
            streams: filters.streams,
            files: filters.files,
            file_ids: Arc::default(),
            crypt_filters: filters.named,
            plain_metadata: version >= 4 && !encrypt_metadata,
            metadata_id: None,
            keyless: false,
        })
    }

    #[cfg(feature = "decrypt")]
    fn object_key(&self, id: ObjectIdentifier, aes: bool) -> Vec<u8> {
        let mut input = self.key.clone();
        input.extend(&id.obj_number.to_le_bytes()[..3]);
        input.extend(&id.gen_number.to_le_bytes()[..2]);

        if aes {
            input.extend(b"sAlT");
        }

        primitives::md5(&input)[..(self.key.len() + 5).min(16)].to_vec()
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum Cipher {
    Identity,
    Rc4,
    Aes128,
    Aes256,
}

#[cfg(feature = "decrypt")]
impl Cipher {
    fn from_crypt_filter(dict: &Dict<'_>) -> Option<Self> {
        match dict.get::<Name<'_>>(CFM).as_deref() {
            None | Some(b"None") => Some(Self::Identity),
            Some(b"V2") => Some(Self::Rc4),
            Some(b"AESV2") => Some(Self::Aes128),
            Some(b"AESV3") => Some(Self::Aes256),
            Some(_) => None,
        }
    }
}

#[cfg(feature = "decrypt")]
struct CryptFilters {
    strings: Cipher,
    streams: Cipher,
    /// As [`Decryptor::files`].
    files: Option<Cipher>,
    named: HashMap<Vec<u8>, Option<Cipher>>,
}

#[cfg(feature = "decrypt")]
impl CryptFilters {
    fn rc4() -> Self {
        Self {
            strings: Cipher::Rc4,
            streams: Cipher::Rc4,
            files: Some(Cipher::Rc4),
            named: HashMap::new(),
        }
    }

    fn from_dict(dict: &Dict<'_>) -> Result<Self, DecryptionError> {
        let mut named = HashMap::new();

        if let Some(filters) = dict.get::<Dict<'_>>(CF) {
            for name in filters.keys() {
                if name.as_ref() != IDENTITY
                    && let Some(filter) = filters.get::<Dict<'_>>(name.as_ref())
                {
                    named.insert(name.to_vec(), Cipher::from_crypt_filter(&filter));
                }
            }
        }

        let default = |key| match dict.get::<Name<'_>>(key) {
            Some(name) => match named.get(name.deref()) {
                Some(Some(cipher)) => Ok(*cipher),
                Some(None) => Err(UnsupportedAlgorithm),
                None => Ok(Cipher::Identity),
            },
            None => Ok(Cipher::Identity),
        };

        let streams = default(STM_F)?;
        Ok(Self {
            strings: default(STR_F)?,
            streams,
            files: if dict.contains_key(EFF) {
                default(EFF).ok()
            } else {
                Some(streams)
            },
            named,
        })
    }
}

#[cfg(feature = "decrypt")]
struct StandardRev234<'a> {
    revision: u8,
    key_length: usize,
    owner_string: &'a [u8],
    user_string: &'a [u8],
    permissions: u32,
    id: &'a [u8],
    encrypt_metadata: bool,
}

#[cfg(feature = "decrypt")]
impl StandardRev234<'_> {
    fn file_key(&self, password: &[u8]) -> Result<Vec<u8>, DecryptionError> {
        if !(2..=4).contains(&self.revision) || !(1..=16).contains(&self.key_length) {
            return Err(InvalidEncryption);
        }

        let password = pdf_doc_encode(password).ok_or(PasswordProtected)?;
        let user_key = |password: &[u8]| {
            let key = self.user_password_key(password);
            self.authenticates_user(&key).then_some(key)
        };

        user_key(&password)
            .or_else(|| user_key(&self.user_password_from_owner_password(&password)))
            .ok_or(PasswordProtected)
    }

    fn user_password_key(&self, password: &[u8]) -> Vec<u8> {
        let mut input = pad_password(password).to_vec();
        input.extend(self.owner_string);
        input.extend(self.permissions.to_le_bytes());
        input.extend(self.id);

        if self.revision >= 4 && !self.encrypt_metadata {
            input.extend([0xff; 4]);
        }

        let mut hash = primitives::md5(&input);

        if self.revision >= 3 {
            for _ in 0..50 {
                hash = primitives::md5(&hash[..self.key_length]);
            }
        }

        hash[..self.key_length].to_vec()
    }

    fn authenticates_user(&self, key: &[u8]) -> bool {
        if self.revision == 2 {
            return rc4_rounds(key, &PASSWORD_PADDING, self.rounds()) == self.user_string;
        }

        let hash = primitives::md5(&[&PASSWORD_PADDING[..], self.id].concat());

        self.user_string.get(..16) == Some(rc4_rounds(key, &hash, self.rounds()).as_slice())
    }

    fn user_password_from_owner_password(&self, owner_password: &[u8]) -> Vec<u8> {
        let mut hash = primitives::md5(&pad_password(owner_password));

        if self.revision >= 3 {
            for _ in 0..50 {
                hash = primitives::md5(&hash);
            }
        }

        let key_length = if self.revision == 2 {
            5
        } else {
            self.key_length
        };

        rc4_rounds(&hash[..key_length], self.owner_string, self.rounds().rev())
    }

    fn rounds(&self) -> RangeInclusive<u8> {
        if self.revision == 2 { 0..=0 } else { 0..=19 }
    }
}

#[cfg(feature = "decrypt")]
fn file_key_rev56(
    dict: &Dict<'_>,
    revision: u8,
    password: &[u8],
    owner_string: &[u8],
    user_string: &[u8],
) -> Result<Vec<u8>, DecryptionError> {
    let password = &password[..password.len().min(127)];
    let owner_string = owner_string.get(..48).ok_or(InvalidEncryption)?;
    let user_string = user_string.get(..48).ok_or(InvalidEncryption)?;

    let (key_salt, user_key, encrypted_key) = if hash_rev56(
        password,
        &owner_string[32..40],
        user_string,
        revision,
    )? == owner_string[..32]
    {
        (&owner_string[40..], user_string, OE)
    } else if hash_rev56(password, &user_string[32..40], &[], revision)? == user_string[..32] {
        (&user_string[40..], &[][..], UE)
    } else {
        return Err(PasswordProtected);
    };

    let intermediate_key = hash_rev56(password, key_salt, user_key, revision)?;
    let encrypted_key = dict
        .get::<object::String<'_>>(encrypted_key)
        .ok_or(InvalidEncryption)?;

    if encrypted_key.len() != 32 {
        return Err(InvalidEncryption);
    }

    primitives::aes256_cbc_decrypt(&intermediate_key, &[0; 16], &encrypted_key, false)
        .ok_or(InvalidEncryption)
}

#[cfg(feature = "decrypt")]
fn hash_rev56(
    password: &[u8],
    salt: &[u8],
    user_key: &[u8],
    revision: u8,
) -> Result<[u8; 32], DecryptionError> {
    let hash = primitives::sha256(&[password, salt, user_key].concat());

    if revision == 5 {
        return Ok(hash);
    }

    let mut k = hash.to_vec();

    let mut round = 0_u16;

    loop {
        let k1 = [password, &k, user_key].concat().repeat(64);
        // Whole blocks: 64 copies.
        let e = primitives::aes128_cbc_encrypt(&k[..16], k[16..32].try_into().unwrap(), k1)
            .ok_or(InvalidEncryption)?;

        k = match u128::from_be_bytes(e[..16].try_into().unwrap()) % 3 {
            0 => primitives::sha256(&e).to_vec(),
            1 => primitives::sha384(&e).to_vec(),
            _ => primitives::sha512(&e).to_vec(),
        };

        round += 1;

        if round >= 64 && u16::from(*e.last().unwrap()) <= round - 32 {
            break;
        }
    }

    Ok(k[..32].try_into().unwrap())
}

#[cfg(feature = "decrypt")]
fn rc4_rounds(key: &[u8], data: &[u8], rounds: impl Iterator<Item = u8>) -> Vec<u8> {
    let mut data = data.to_vec();

    for round in rounds {
        let key = key.iter().map(|byte| byte ^ round).collect::<Vec<_>>();
        data = primitives::rc4(&key, &data);
    }

    data
}

#[cfg(feature = "decrypt")]
const PASSWORD_PADDING: [u8; 32] = [
    0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
    0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
];

#[cfg(feature = "decrypt")]
fn pad_password(password: &[u8]) -> [u8; 32] {
    let mut padded_password = [0_u8; 32];
    let copy_len = password.len().min(32);
    padded_password[..copy_len].copy_from_slice(&password[..copy_len]);
    padded_password[copy_len..].copy_from_slice(&PASSWORD_PADDING[..(32 - copy_len)]);

    padded_password
}

#[cfg(feature = "decrypt")]
fn pdf_doc_encode(password: &[u8]) -> Option<Vec<u8>> {
    core::str::from_utf8(password)
        .ok()?
        .chars()
        .map(crate::hayro::syntax::pdf_doc::byte_of)
        .collect()
}
