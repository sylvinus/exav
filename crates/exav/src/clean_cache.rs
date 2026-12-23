use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use exav_core::CleanCache;

pub(crate) const DEFAULT_BYTES: u64 = 4 << 20;

const WAYS: usize = 8;
const KEY_WORDS: usize = 4;

type Words = [u64; KEY_WORDS];

pub(crate) struct Bucket {
    clock: AtomicU64,
    slots: [[AtomicU64; KEY_WORDS]; WAYS],
}

pub(crate) struct Table {
    buckets: &'static [Bucket],
}

impl Table {
    pub(crate) fn new(bytes: u64) -> std::io::Result<Self> {
        let count = usize::try_from(bytes).unwrap_or(usize::MAX) / size_of::<Bucket>();
        Ok(Self {
            buckets: crate::metrics::shared_slice(count.max(1), Bucket::new)?,
        })
    }

    fn bucket(&self, key: &Words) -> &Bucket {
        &self.buckets[(key[0] % self.buckets.len() as u64) as usize]
    }
}

impl Bucket {
    const fn new() -> Self {
        Self {
            clock: AtomicU64::new(0),
            slots: [const { [const { AtomicU64::new(0) }; KEY_WORDS] }; WAYS],
        }
    }

    fn way_of(&self, key: &Words) -> Option<usize> {
        self.slots.iter().position(|slot| {
            slot.iter()
                .zip(key)
                .all(|(kept, word)| kept.load(Relaxed) == *word)
        })
    }
}

fn words(key: &[u8; 32]) -> Words {
    let (chunks, _) = key.as_chunks::<8>();
    std::array::from_fn(|i| u64::from_le_bytes(chunks[i]))
}

fn next_victim(clock: u64) -> (usize, u64) {
    let mut used = clock & ((1 << WAYS) - 1);
    let mut hand = (clock >> WAYS) as usize % WAYS;
    while used & (1 << hand) != 0 {
        used &= !(1 << hand);
        hand = (hand + 1) % WAYS;
    }
    let after = ((hand + 1) % WAYS) as u64;
    (hand, used | (after << WAYS))
}

impl CleanCache for Table {
    fn contains(&self, key: &[u8; 32]) -> bool {
        let key = words(key);
        let bucket = self.bucket(&key);
        let Some(way) = bucket.way_of(&key) else {
            return false;
        };
        let used = 1 << way;
        if bucket.clock.load(Relaxed) & used == 0 {
            bucket.clock.fetch_or(used, Relaxed);
        }
        crate::metrics::count_cached();
        true
    }

    fn insert(&self, key: &[u8; 32]) {
        let key = words(key);
        let bucket = self.bucket(&key);
        if bucket.way_of(&key).is_some() {
            return;
        }
        let (way, clock) = next_victim(bucket.clock.load(Relaxed));
        bucket.clock.store(clock, Relaxed);
        for (kept, word) in bucket.slots[way].iter().zip(key) {
            kept.store(word, Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u64) -> [u8; 32] {
        let mut key = [0xa5; 32];
        key[24..].copy_from_slice(&n.to_le_bytes());
        key
    }

    #[test]
    fn a_full_bucket_drops_what_was_not_asked_for_again() {
        crate::metrics::own_counters();
        let table = Table::new(1).unwrap();
        assert!(!table.contains(&key(0)));
        for n in 0..WAYS as u64 {
            table.insert(&key(n));
        }
        assert!(table.contains(&key(0)));
        for n in 100..100 + WAYS as u64 - 1 {
            table.insert(&key(n));
        }
        assert!(table.contains(&key(0)));
        for n in 1..WAYS as u64 {
            assert!(!table.contains(&key(n)), "{n}");
        }
    }

    #[test]
    fn a_full_bucket_of_keys_in_use_still_takes_a_new_one() {
        crate::metrics::own_counters();
        let table = Table::new(1).unwrap();
        for n in 0..WAYS as u64 {
            table.insert(&key(n));
            assert!(table.contains(&key(n)));
        }
        table.insert(&key(100));
        assert!(table.contains(&key(100)));
    }

    #[test]
    fn a_key_differing_in_one_word_is_another_key() {
        crate::metrics::own_counters();
        let table = Table::new(1).unwrap();
        table.insert(&key(1));
        for at in [0, 8, 16, 24] {
            let mut other = key(1);
            other[at] ^= 1;
            assert!(!table.contains(&other), "{at}");
        }
    }
}
