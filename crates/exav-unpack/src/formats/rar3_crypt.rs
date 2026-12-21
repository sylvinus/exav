//! RAR 2.9 / 3.x / 4.x encryption: AES-128-CBC under a key and IV derived
//! from the password with SHA-1.
//!
//! The password in UTF-16LE and an 8-byte salt are hashed 2^18 times, each
//! round followed by the round number as 3 little-endian bytes. Every 2^14
//! rounds the last byte of the digest so far is one byte of the IV; the key is
//! the final digest's first 16 bytes, each 32-bit word in little-endian order.
//! The format has no password check: a wrong password is found out by the
//! member's checksum.

use crate::kdf::Kdf;

use sha1::{Digest, Sha1};

const ROUNDS: u32 = 1 << 18;

/// What a password and salt derive.
#[derive(Clone)]
pub(crate) struct Keys {
    pub key: [u8; 16],
    pub iv: [u8; 16],
}

/// Derive the key and IV of `password` over `salt`.
pub(crate) fn derive(password: &str, salt: &[u8; 8]) -> Keys {
    let mut seed: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
    seed.extend_from_slice(salt);
    let mut sha = Sha1::new();
    let mut iv = [0u8; 16];
    for i in 0..ROUNDS {
        sha.update(&seed);
        sha.update(&i.to_le_bytes()[..3]);
        if i % (ROUNDS / 16) == 0 {
            iv[(i / (ROUNDS / 16)) as usize] = sha.clone().finalize()[19];
        }
    }
    let d = sha.finalize();
    let mut key = [0u8; 16];
    for (w, k) in d[..16].chunks(4).zip(key.chunks_mut(4)) {
        k.copy_from_slice(&[w[3], w[2], w[1], w[0]]);
    }
    Keys { key, iv }
}

/// What each password derived over each salt, kept for the whole archive:
/// every derivation is 2^18 SHA-1 rounds.
///
/// Every encrypted member and every encrypted header block may carry a salt of
/// its own, so the derivations are limited: past the limit a key is not made.
#[derive(Default)]
pub(crate) struct KeyCache {
    keys: Vec<([u8; 8], String, Keys)>,
}

impl KeyCache {
    /// The keys of `password` over `salt`; `None` when they are not cached and
    /// the scan has spent what `--max-kdf-rounds` allows. `kdf` counts the
    /// derivations of the whole scan, whatever the number of archives in it.
    pub(crate) fn get(&mut self, password: &str, salt: &[u8; 8], kdf: &Kdf) -> Option<Keys> {
        if let Some((.., k)) = self
            .keys
            .iter()
            .find(|(s, p, _)| s == salt && p == password)
        {
            return Some(k.clone());
        }
        if !kdf.charge_rar3() {
            return None;
        }
        let k = derive(password, salt);
        self.keys.push((*salt, password.to_string(), k.clone()));
        Some(k)
    }
}

/// The passwords to try: the caller's, then the defaults.
pub(crate) fn candidates(passwords: &[String]) -> Vec<String> {
    passwords
        .iter()
        .cloned()
        .chain(
            super::DEFAULT_ARCHIVE_PASSWORDS
                .iter()
                .map(|p| p.to_string()),
        )
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf::RAR3_COST;

    /// A salt per member and a password list: the derivations stop at the
    /// limit, the ones made are still served, and no further one is made.
    #[test]
    fn derivations_over_many_salts_stop_at_the_limit() {
        let mut cache = KeyCache::default();
        let kdf = Kdf::new(3 * RAR3_COST);
        for salt in 0..10u8 {
            let got = cache.get("pw", &[salt; 8], &kdf);
            assert_eq!(got.is_some(), salt < 3, "salt {salt}");
        }
        assert!(
            cache.get("pw", &[1; 8], &kdf).is_some(),
            "a cached one is served"
        );
        assert_eq!(cache.keys.len(), 3);
    }

    /// Archives inside archives each start a cache of their own: the limit is
    /// the scan's, counted in `kdf`, not each archive's.
    #[test]
    fn archives_of_one_scan_share_the_derivation_limit() {
        let kdf = Kdf::new(3 * RAR3_COST);
        let mut got = 0;
        for archive in 0..10u8 {
            let mut cache = KeyCache::default();
            for salt in 0..5u8 {
                got += usize::from(cache.get("pw", &[archive * 5 + salt; 8], &kdf).is_some());
            }
        }
        assert_eq!(got, 3);
    }
}
