//! A value that lookups compare, whose equality is counted in tests.
//!
//! A step that looks a thing up among all those made so far is invisible in a
//! small document and quadratic in a large one. Where the lookup is a hash
//! map or a position there is no step to count, so the thing looked for has
//! this type: in tests its equality counts each comparison ([`COMPARED`], as
//! `sylk.rs` counts the comparisons of its formats), and a scan that compares
//! keys, over whatever it scans, shows as a count that grows with the square.
//!
//! Outside tests the equality and the hash are the derived ones of the value,
//! and the key is laid out as the value is. The value is private so that a
//! lookup cannot compare around the key: [`Key::get`] reads it, and a
//! comparison made on what it returns is not counted.

#[cfg(test)]
thread_local! {
    /// The keys compared on this thread, for the tests that count them.
    pub(crate) static COMPARED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// A value to look up. See the module.
#[derive(Clone, Copy, Debug, Eq)]
#[cfg_attr(not(test), derive(Hash, PartialEq))]
#[repr(transparent)]
pub struct Key<K>(K);

impl<K> Key<K> {
    pub fn new(value: K) -> Self {
        Key(value)
    }

    /// The value, to read.
    pub fn get(&self) -> &K {
        &self.0
    }
}

/// [`Key`]'s hash, written out with its equality below: in tests the two are
/// by hand, and the hash is the value's, as the derived one is.
#[cfg(test)]
impl<K: std::hash::Hash> std::hash::Hash for Key<K> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

/// [`Key`]'s equality, counting each comparison.
#[cfg(test)]
impl<K: PartialEq> PartialEq for Key<K> {
    fn eq(&self, other: &Key<K>) -> bool {
        COMPARED.with(|c| c.set(c.get() + 1));
        self.0 == other.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::borrow::Cow;
    use std::hash::{DefaultHasher, Hash, Hasher};

    /// What the derive writes for a struct of one field.
    #[derive(Hash)]
    struct Derived<K>(K);

    fn hash_of(v: &impl Hash) -> u64 {
        let mut h = DefaultHasher::new();
        v.hash(&mut h);
        h.finish()
    }

    /// The hash is the value's, so a map keyed by [`Key`] hashes as it did
    /// keyed by the value, and a borrowed probe finds an owned key.
    #[test]
    fn a_key_hashes_as_its_value_and_as_the_derive_does() {
        assert_eq!(hash_of(&Key::new(7u16)), hash_of(&7u16));
        assert_eq!(hash_of(&Key::new(7u16)), hash_of(&Derived(7u16)));
        assert_eq!(hash_of(&Key::new(70_000u32)), hash_of(&70_000u32));
        assert_eq!(hash_of(&Key::new("a doc")), hash_of(&"a doc"));
        assert_eq!(hash_of(&Key::new("a doc")), hash_of(&Derived("a doc")));
        assert_eq!(
            hash_of(&Key::new(Cow::Borrowed("a doc"))),
            hash_of(&String::from("a doc"))
        );
        assert_eq!(
            hash_of(&Key::new(Cow::<str>::Owned("a doc".into()))),
            hash_of(&Key::new(Cow::Borrowed("a doc")))
        );
    }

    #[test]
    fn a_key_is_laid_out_as_its_value() {
        assert_eq!(size_of::<Key<u16>>(), size_of::<u16>());
        assert_eq!(size_of::<Key<&str>>(), size_of::<&str>());
        assert_eq!(size_of::<Key<Cow<str>>>(), size_of::<String>());
    }

    #[test]
    fn each_comparison_is_counted_and_equal_values_are_equal() {
        COMPARED.with(|c| c.set(0));
        assert!(Key::new(3u32) == Key::new(3));
        assert!(Key::new(3u32) != Key::new(4));
        assert_eq!(COMPARED.with(|c| c.get()), 2);
    }
}
