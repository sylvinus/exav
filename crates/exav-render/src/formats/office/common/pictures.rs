//! Where a picture added earlier is, found by a hash of its extension and
//! bytes. The models keep identical pictures once, and a document may refer
//! to many thousands: comparing each with all those before it is quadratic.

use super::key::Key;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hash, Hasher, RandomState};

/// A hash of each picture added so far, and where it is. The hash is seeded
/// per index, so that a document cannot be made to collide.
#[derive(Debug, Default)]
pub struct Pictures {
    state: RandomState,
    at: HashMap<Key<u64>, Vec<usize>>,
}

impl Pictures {
    /// The place of the first picture that `same` accepts among those with the
    /// hash of (`ext`, `data`); else the hash, to give to [`Pictures::added`].
    pub fn find(&self, ext: &str, data: &[u8], same: &dyn Fn(usize) -> bool) -> Result<usize, u64> {
        let mut h = self.state.build_hasher();
        ext.hash(&mut h);
        data.hash(&mut h);
        let hash = h.finish();
        match self.at.get(&Key::new(hash)) {
            Some(places) => places.iter().copied().find(|&i| same(i)).ok_or(hash),
            None => Err(hash),
        }
    }

    /// Records the picture added at `place`, as [`Pictures::find`] hashed it.
    pub fn added(&mut self, hash: u64, place: usize) {
        self.at.entry(Key::new(hash)).or_default().push(place);
    }
}
