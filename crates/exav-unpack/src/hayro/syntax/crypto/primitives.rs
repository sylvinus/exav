//! The hashes and ciphers of the standard security handler: the RustCrypto
//! crates, and exav's RC4.

use aes::{Aes128, Aes256};
use alloc::vec::Vec;
use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use md5::{Digest, Md5};
use sha2::{Sha256, Sha384, Sha512};

pub(super) fn md5(data: &[u8]) -> [u8; 16] {
    Md5::digest(data).into()
}

pub(super) fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub(super) fn sha384(data: &[u8]) -> [u8; 48] {
    Sha384::digest(data).into()
}

pub(super) fn sha512(data: &[u8]) -> [u8; 64] {
    Sha512::digest(data).into()
}

/// `data` XORed with the RC4 keystream of `key`.
pub(super) fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    crate::formats::offcrypto::rc4(key, &mut out);
    out
}

/// AES-128-CBC decryption (see [`whole_blocks`]); `None` for a key that is not
/// of 16 bytes.
pub(super) fn aes128_cbc_decrypt(
    key: &[u8],
    iv: &[u8; 16],
    data: &[u8],
    unpad: bool,
) -> Option<Vec<u8>> {
    let cipher = cbc::Decryptor::<Aes128>::new_from_slices(key, iv).ok()?;
    whole_blocks(data, unpad, |blocks| {
        cipher.decrypt_padded::<NoPadding>(blocks).is_ok()
    })
}

/// [`aes128_cbc_decrypt`] for AES-256 and a key of 32 bytes.
pub(super) fn aes256_cbc_decrypt(
    key: &[u8],
    iv: &[u8; 16],
    data: &[u8],
    unpad: bool,
) -> Option<Vec<u8>> {
    let cipher = cbc::Decryptor::<Aes256>::new_from_slices(key, iv).ok()?;
    whole_blocks(data, unpad, |blocks| {
        cipher.decrypt_padded::<NoPadding>(blocks).is_ok()
    })
}

/// AES-128-CBC encryption of whole blocks, with no padding; `None` for a key
/// that is not of 16 bytes or data that ends in part of a block.
pub(super) fn aes128_cbc_encrypt(key: &[u8], iv: &[u8; 16], mut data: Vec<u8>) -> Option<Vec<u8>> {
    let cipher = cbc::Encryptor::<Aes128>::new_from_slices(key, iv).ok()?;
    let len = data.len();
    cipher.encrypt_padded::<NoPadding>(&mut data, len).ok()?;
    Some(data)
}

/// The whole blocks of `data` as `decrypt` leaves them, the bytes after the
/// last one dropped. With `unpad`, the PKCS#7 padding is removed when it is
/// sound, and left when it is not, so that a damaged stream is still read.
fn whole_blocks(
    data: &[u8],
    unpad: bool,
    decrypt: impl FnOnce(&mut [u8]) -> bool,
) -> Option<Vec<u8>> {
    let mut out = data[..data.len() - data.len() % 16].to_vec();
    if !decrypt(&mut out) {
        return None;
    }
    if unpad
        && let Some(&pad) = out.last()
        && (1..=16).contains(&pad)
        && let Some(start) = out.len().checked_sub(usize::from(pad))
        && out[start..].iter().all(|&b| b == pad)
    {
        out.truncate(start);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is left of damaged data: part of a block is dropped, and padding
    /// that is not sound stays.
    #[test]
    fn cbc_keeps_what_a_damaged_stream_holds() {
        let (key, iv) = ([7u8; 16], [9u8; 16]);
        let mut plain = b"sixteen bytes!!!".to_vec();
        plain.extend([4; 4]);
        plain.extend([b'x'; 12]);
        let mut sealed = aes128_cbc_encrypt(&key, &iv, plain.clone()).unwrap();
        assert_eq!(aes128_cbc_decrypt(&key, &iv, &sealed, true).unwrap(), plain);
        sealed.extend([1, 2, 3]);
        assert_eq!(
            aes128_cbc_decrypt(&key, &iv, &sealed, false).unwrap(),
            plain
        );
        let padded = [&b"abc"[..], &[13; 13]].concat();
        let sealed = aes128_cbc_encrypt(&key, &iv, padded.clone()).unwrap();
        assert_eq!(
            aes128_cbc_decrypt(&key, &iv, &sealed, true).unwrap(),
            b"abc"
        );
        assert_eq!(
            aes128_cbc_decrypt(&key, &iv, &sealed, false).unwrap(),
            padded
        );
        assert!(aes128_cbc_decrypt(&key[..10], &iv, &sealed, true).is_none());
        assert!(aes256_cbc_decrypt(&key, &iv, &sealed, true).is_none());
    }
}
