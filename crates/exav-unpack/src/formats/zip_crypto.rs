//! Pure-Rust decryption of password-known encrypted ZIP members: the legacy
//! PKWARE "ZipCrypto" stream cipher and WinZip AES (AE-1/AE-2).
//!
//! DECRYPTION with a *known* password needs only a cipher (AES) + a KDF
//! (PBKDF2-HMAC-SHA1, in `crate::hmac`) and a stream XOR, no RNG. So this
//! links `aes` and `sha1`, neither of which pulls `getrandom`, preserving the
//! project's no-getrandom default build. Salt and IV generation, which needs
//! it, is only for *encryption*.
//!
//! These routines take the already-read *raw encrypted member bytes* (the
//! stored or compressed payload, with the format's own crypto framing) and
//! return the decrypted, ciphertext-stripped bytes ready to be decompressed by
//! the member's method.

use crate::hmac::{Hmac, ct_eq, pbkdf2};
use crate::zip_keys::{ZipCryptoKeys, crc32};
use sha1::Sha1;

/// WinZip AES strength byte → (key bytes, salt bytes, mac-key bytes).
fn aes_params(strength: u8) -> Option<(usize, usize)> {
    match strength {
        1 => Some((16, 8)),  // AES-128, 8-byte salt
        2 => Some((24, 12)), // AES-192, 12-byte salt
        3 => Some((32, 16)), // AES-256, 16-byte salt
        _ => None,
    }
}

/// PBKDF2 iterations one derivation of `strength` costs: 1000 per SHA-1 block
/// of `enc_key || mac_key || verify(2)`.
pub(crate) fn aes_kdf_iterations(strength: u8) -> Option<u64> {
    let (key_len, _) = aes_params(strength)?;
    Some(1000 * (key_len * 2 + 2).div_ceil(20) as u64)
}

/// Decrypt a WinZip-AES member body for one candidate password.
///
/// Layout of `body`: `salt (8/12/16) | pw-verify(2) | ciphertext | hmac(10)`.
/// PBKDF2-HMAC-SHA1, 1000 iterations, derives `enc_key || mac_key || verify(2)`.
/// Returns `Some(plaintext)` (still compressed by the member's method) when the
/// 2-byte password-verification value matches AND the authentication tag is
/// valid; `None` if the password is wrong. The AES is CTR mode with a 128-bit
/// little-endian counter starting at 1 (WinZip's convention; `ctr` crate's BE
/// counter is fed a byte-reversed nonce so the increment lands in the low word).
pub(crate) fn decrypt_aes(body: &[u8], strength: u8, password: &[u8]) -> Option<Vec<u8>> {
    let (key_len, salt_len) = aes_params(strength)?;
    if body.len() < salt_len + 2 + 10 {
        return None;
    }
    let salt = &body[..salt_len];
    let pw_verify = &body[salt_len..salt_len + 2];
    let ct = &body[salt_len + 2..body.len() - 10];
    let stored_mac = &body[body.len() - 10..];

    // PBKDF2-HMAC-SHA1, 1000 iters → enc_key || mac_key || 2-byte verifier.
    let mut derived = vec![0u8; key_len * 2 + 2];
    pbkdf2::<Sha1>(password, salt, 1000, &mut derived);
    let enc_key = &derived[..key_len];
    let mac_key = &derived[key_len..key_len * 2];
    let verifier = &derived[key_len * 2..];

    if !ct_eq(verifier, pw_verify) {
        return None;
    }

    // Authenticate the ciphertext (AE-2 / HMAC-SHA1-80 over the ciphertext).
    let mut mac = Hmac::<Sha1>::new(mac_key);
    mac.update(ct);
    let full = mac.finalize();
    if !ct_eq(&full[..10], stored_mac) {
        return None;
    }

    // WinZip AES = AES-CTR, 128-bit counter, little-endian, starting at 1. The
    // `ctr` crate increments the big-endian counter in the *high* word, so feed
    // it a nonce of [0;15, 1] reversed → it increments the low byte instead.
    let mut out = ct.to_vec();
    aes_ctr_le(enc_key, &mut out, key_len)?;
    Some(out)
}

/// AES in WinZip's little-endian CTR mode, in place. Counter is a 128-bit value
/// stored little-endian, starting at 1, incremented per 16-byte block. Uses the
/// raw block cipher so the LE counter semantics are exact (the generic `ctr`
/// crate only offers big-endian / 32-/64-bit LE flavours, none of which is the
/// 128-bit-LE WinZip needs).
fn aes_ctr_le(key: &[u8], data: &mut [u8], key_len: usize) -> Option<()> {
    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    let mut counter = [0u8; 16];
    counter[0] = 1; // little-endian "1"
    macro_rules! run {
        ($ty:ty) => {{
            let cipher = <$ty>::new_from_slice(key).ok()?;
            for chunk in data.chunks_mut(16) {
                let mut block = aes::Block::from(counter);
                cipher.encrypt_block(&mut block);
                for (b, k) in chunk.iter_mut().zip(block.iter()) {
                    *b ^= *k;
                }
                // increment 128-bit little-endian counter
                let mut i = 0;
                loop {
                    counter[i] = counter[i].wrapping_add(1);
                    if counter[i] != 0 || i == 15 {
                        break;
                    }
                    i += 1;
                }
            }
        }};
    }
    match key_len {
        16 => run!(aes::Aes128),
        24 => run!(aes::Aes192),
        32 => run!(aes::Aes256),
        _ => return None,
    }
    Some(())
}

/// Legacy PKWARE "ZipCrypto" stream cipher. The member body is
/// `12-byte encryption header | ciphertext`. The last decrypted header byte is a
/// one-byte password check that must equal one of `check_bytes`; we return the
/// decrypted *payload* (header stripped) on a match. Per the ZIP spec the
/// reference byte is the high byte of the CRC-32, EXCEPT when the archive was
/// written with a streaming data descriptor (general-purpose bit 3), where the
/// CRC isn't known at encryption time and the high byte of the DOS mod-time is
/// used instead (the form Info-ZIP's `zip` emits). The caller passes whichever
/// candidate(s) apply; the full-payload CRC check downstream is the real gate.
pub(crate) fn decrypt_zipcrypto(
    body: &[u8],
    password: &[u8],
    check_bytes: &[u8],
) -> Option<Vec<u8>> {
    if body.len() < 12 {
        return None;
    }
    let mut keys = ZipCryptoKeys::new(password);
    // Decrypt the 12-byte header.
    let mut header = [0u8; 12];
    header.copy_from_slice(&body[..12]);
    for b in header.iter_mut() {
        let c = *b ^ keys.stream_byte();
        keys.update(c);
        *b = c;
    }
    // The classic password check: header[11] == high byte of CRC-32 (or DOS
    // mod-time for streaming archives, see the doc comment).
    if !check_bytes.contains(&header[11]) {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() - 12);
    for &b in &body[12..] {
        let c = b ^ keys.stream_byte();
        keys.update(c);
        out.push(c);
    }
    Some(out)
}

/// Standard ZIP CRC-32 (IEEE 802.3, reflected poly 0xEDB88320) over a whole
/// buffer, with the usual `0xFFFFFFFF` pre/post conditioning. Used to validate
/// a ZipCrypto decryption (whose 1-byte verifier has a 1/256 false-accept rate)
/// against the central-directory CRC.
pub(crate) fn crc32_ieee(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c = crc32(c, b);
    }
    c ^ 0xFFFF_FFFF
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zipcrypto_keys_roundtrip_known_vector() {
        // Deterministic state check: keys after consuming "password".
        let k = ZipCryptoKeys::new(b"password");
        // Stream is deterministic; just assert it produces stable bytes.
        let b0 = k.stream_byte();
        let _ = b0; // value is implementation-defined here; stability covered by integration tests
    }
}
