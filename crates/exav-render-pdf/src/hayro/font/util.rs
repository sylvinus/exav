use crate::hayro::syntax::object::{Dict, Stream};
use rustc_hash::FxHashMap;
use siphasher::sip128::{Hasher128, SipHasher13};
use std::cell::RefCell;
use std::hash::Hash;

pub(crate) fn hash128<T: Hash + ?Sized>(value: &T) -> u128 {
    let mut state = SipHasher13::new();
    value.hash(&mut state);
    state.finish128().as_u128()
}

/// The keys of long values by where they are in the document, so that one is
/// hashed once and not each time the content names it. For values of one
/// document, whose bytes outlive this.
#[derive(Default)]
pub(crate) struct Places(RefCell<FxHashMap<(usize, usize), u128>>);

impl Places {
    /// The bytes from which a value is long.
    const LONG: usize = 1024;

    pub(crate) fn key(&self, data: &[u8], key: impl FnOnce() -> u128) -> u128 {
        if data.len() < Self::LONG {
            return key();
        }
        let place = (data.as_ptr().addr(), data.len());
        *self.0.borrow_mut().entry(place).or_insert_with(key)
    }
}

pub(crate) trait CacheKey {
    fn cache_key(&self) -> u128;
}

impl CacheKey for Dict<'_> {
    fn cache_key(&self) -> u128 {
        hash128(self.data())
    }
}

impl CacheKey for Stream<'_> {
    fn cache_key(&self) -> u128 {
        match self.dict().obj_id() {
            Some(obj_id) => hash128(&obj_id),
            None => hash128(&(self.dict().data(), self.raw_data().as_ref())),
        }
    }
}
