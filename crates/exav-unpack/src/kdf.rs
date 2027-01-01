//! What a scan spends on password key derivations, and the keys it made.
//!
//! Every derivation costs time the file chooses: 7z's runs 2^`numCyclesPower`
//! SHA-256 rounds (up to 2^24) for every password tried over every folder,
//! RAR 3's runs 2^18 SHA-1 rounds, and the PBKDF2 of RAR 5 and of a disk image
//! asks for any count a `u32` holds. None of that is members, bytes or
//! entries, which the [`Budget`](crate::Budget) counts, so it is counted here,
//! over the whole scan however many archives it opens, in one cost unit: a
//! PBKDF2 iteration ([`Limits::max_kdf_rounds`](crate::Limits::max_kdf_rounds)).
//! A derivation past the bound is not made, and the member is reported
//! encrypted, with a reason that names `--max-kdf-rounds` and is a limit
//! ([`ReasonKind::KDF_BOUND`](crate::tree::ReasonKind::KDF_BOUND)).

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// Default of [`Limits::max_kdf_rounds`](crate::Limits::max_kdf_rounds):
/// about 0.7 s of HMACs, or 128 derivations at the count RAR 5 writes (2^15).
pub(crate) const DEFAULT_MAX_ROUNDS: u64 = 1 << 22;

/// SHA-256 or SHA-1 rounds worth one PBKDF2 iteration: a round is about 20 ns
/// and an iteration two compressions of an HMAC, so 7-Zip's default of 2^19
/// rounds costs 2^15 units, as RAR 5's default count does.
const ROUNDS_PER_UNIT: u64 = 16;

/// Cost of one RAR 3 derivation: 2^18 SHA-1 rounds.
pub(crate) const RAR3_COST: u64 = (1 << 18) / ROUNDS_PER_UNIT;

/// Cost of one ARJ GOST40 key setup: 8192 blocks of 32 rounds, a block taken
/// as one unit.
#[cfg(feature = "arj")]
pub(crate) const GOST40_COST: u64 = 8192;

/// The least a derivation is charged, so that many with a tiny count still
/// add up.
const MIN_CHARGE: u64 = 256;

/// The most keys kept, of one scan.
const MAX_KEYS: usize = 4096;

/// Adds `rounds` to `spent` unless that passes `max`; a refused derivation is
/// not charged, so one member asking for too much leaves the rest of the scan
/// its share.
pub(crate) fn charge(spent: &AtomicU64, rounds: u64, max: u64) -> bool {
    let rounds = rounds.max(MIN_CHARGE);
    let mut now = spent.load(Ordering::Relaxed);
    loop {
        let Some(next) = now.checked_add(rounds).filter(|&t| t <= max) else {
            return false;
        };
        match spent.compare_exchange_weak(now, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(seen) => now = seen,
        }
    }
}

/// A 7z key: the password as UTF-16LE, the salt, `numCyclesPower`.
type SevenZKey = (Vec<u8>, Vec<u8>, u32);

/// The derivations of one scan.
pub(crate) struct Kdf {
    max_rounds: u64,
    spent: AtomicU64,
    /// Derivations refused for the bound, so that a reader can tell a member
    /// whose passwords were not all tried from one none of them opens.
    refused: AtomicU64,
    sevenz_keys: Mutex<HashMap<SevenZKey, [u8; 32]>>,
}

impl Default for Kdf {
    fn default() -> Self {
        Kdf::new(DEFAULT_MAX_ROUNDS)
    }
}

impl Kdf {
    /// A scan that may spend `max_rounds` PBKDF2 iterations.
    pub(crate) fn new(max_rounds: u64) -> Self {
        Kdf {
            max_rounds,
            spent: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            sevenz_keys: Mutex::new(HashMap::new()),
        }
    }

    fn spend(&self, rounds: u64) -> bool {
        let ok = charge(&self.spent, rounds, self.max_rounds);
        if !ok {
            self.refused.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }

    /// How many derivations the bound has refused so far: a reader takes it
    /// before it tries a member's passwords and compares it after.
    pub(crate) fn refusals(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    /// Charges `iterations` of PBKDF2 (RAR 5, disk images); false when the
    /// scan has spent its share.
    pub(crate) fn charge_pbkdf2(&self, iterations: u64) -> bool {
        self.spend(iterations)
    }

    /// Charges one RAR 3 derivation; false when the scan has spent its share.
    pub(crate) fn charge_rar3(&self) -> bool {
        self.spend(RAR3_COST)
    }

    /// Charges one ARJ GOST40 key setup; false when the scan has spent its
    /// share.
    #[cfg(feature = "arj")]
    pub(crate) fn charge_gost40(&self) -> bool {
        self.spend(GOST40_COST)
    }

    /// The 7z key for a password, a salt and a count, made by `derive` (which is
    /// charged `rounds` SHA-256 rounds) unless this scan made it before. `None`
    /// when the scan has spent its share, or `derive` refuses.
    pub(crate) fn sevenz_key(
        &self,
        password: &[u8],
        salt: &[u8],
        cycles: u32,
        rounds: u64,
        derive: impl FnOnce() -> Option<[u8; 32]>,
    ) -> Option<[u8; 32]> {
        let id = (password.to_vec(), salt.to_vec(), cycles);
        if let Some(k) = self.sevenz_keys.lock().ok()?.get(&id) {
            return Some(*k);
        }
        if !self.spend(rounds.div_ceil(ROUNDS_PER_UNIT)) {
            return None;
        }
        let key = derive()?;
        if let Ok(mut keys) = self.sevenz_keys.lock()
            && keys.len() < MAX_KEYS
        {
            keys.insert(id, key);
        }
        Some(key)
    }

    #[cfg(test)]
    pub(crate) fn spent(&self) -> u64 {
        self.spent.load(Ordering::Relaxed)
    }
}

/// A password to try, with what its derivations are counted against.
#[derive(Clone, Copy)]
pub(crate) struct Pass<'a> {
    pub word: &'a str,
    pub kdf: &'a Kdf,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_made_once_and_the_scan_has_a_share() {
        let kdf = Kdf::default();
        let mut made = 0;
        for _ in 0..5 {
            let k = kdf.sevenz_key(b"pw", b"", 19, 1 << 19, || {
                made += 1;
                Some([1; 32])
            });
            assert_eq!(k, Some([1; 32]));
        }
        assert_eq!(made, 1);
        assert_eq!(kdf.spent(), (1 << 19) / ROUNDS_PER_UNIT);
        // Other salts are other keys, until the scan has spent its share:
        // 2^22 units is 128 keys of 2^19 rounds.
        let mut keys = 1;
        for salt in 0u32..1000 {
            if kdf
                .sevenz_key(b"pw", &salt.to_le_bytes(), 19, 1 << 19, || Some([2; 32]))
                .is_some()
            {
                keys += 1;
            }
        }
        assert_eq!(keys, 128);
    }

    /// RAR 5 and disk image iterations, 7z rounds and RAR 3 derivations are
    /// all charged to the one bound the scan was given
    /// ([`Limits::max_kdf_rounds`](crate::Limits::max_kdf_rounds)).
    #[test]
    fn every_kind_of_derivation_spends_the_one_bound() {
        let limits = crate::Limits {
            max_kdf_rounds: 4 * RAR3_COST,
            ..crate::Limits::default()
        };
        let kdf = crate::Budget::new(limits).kdf;
        assert!(kdf.charge_rar3() && kdf.charge_rar3());
        // 2^19 SHA-256 rounds are as many units as two RAR 3 derivations.
        let key = kdf.sevenz_key(b"pw", b"", 19, 1 << 19, || Some([3; 32]));
        assert_eq!(key, Some([3; 32]));
        assert_eq!(kdf.spent(), 4 * RAR3_COST);
        assert!(!kdf.charge_pbkdf2(1));
        assert!(!kdf.charge_rar3());
        assert_eq!(
            kdf.sevenz_key(b"other", b"", 19, 1 << 19, || Some([4; 32])),
            None
        );
        // The same key is still served.
        assert_eq!(
            kdf.sevenz_key(b"pw", b"", 19, 1 << 19, || None),
            Some([3; 32])
        );
    }

    #[test]
    fn a_tiny_count_is_charged_something() {
        let spent = AtomicU64::new(0);
        let mut n = 0;
        while charge(&spent, 1, 10_000) {
            n += 1;
        }
        assert_eq!(n, 10_000 / MIN_CHARGE);
    }
}
