//! Counts of the work some readers do, kept for the thread, for the tests that
//! bound it: a test resets the counts, reads a crafted input and compares a
//! count with the input's size, so that a step that grows with the square of
//! it shows as a count, whatever the machine. Feature `test-util` keeps them;
//! without it a count is not made.

/// What is counted.
#[derive(Clone, Copy, Debug)]
pub enum Work {
    /// MFT records read by the NTFS reader.
    MftRecords,
    /// Bits of the 7z header's sets looked at or set.
    HeaderBits,
    /// Leaf nodes of the HFS+ catalog read.
    CatalogLeaves,
    /// Passes the RAR filters make over their data, one for each channel.
    FilterChannels,
    /// Bytes of an XAR table of contents looked through for its elements.
    TocBytes,
    /// Rounds of the Office agile key derivation's hash.
    HashRounds,
    /// Offsets of a UPX file looked at as the start of a block.
    BlockProbes,
    /// Lines of a message looked at for the closing delimiters of its multiparts.
    EmailLines,
    /// Comparisons of `Key`s: what a lookup compares.
    KeyComparisons,
    /// Bytes the decoders of 7z folders gave, to choose a password or to scan.
    SevenzDecoded,
}

/// The number of kinds of work.
const KINDS: usize = 10;

#[cfg(feature = "test-util")]
thread_local! {
    static COUNTS: [std::cell::Cell<u64>; KINDS] = const { [const { std::cell::Cell::new(0) }; KINDS] };
}

/// Notes `n` of `what` done on this thread.
#[inline]
pub fn note(what: Work, n: usize) {
    #[cfg(feature = "test-util")]
    COUNTS.with(|c| {
        let at = &c[what as usize];
        at.set(at.get().saturating_add(n as u64));
    });
    #[cfg(not(feature = "test-util"))]
    let _ = (what, n);
}

/// What this thread has done of `what` since [`reset`].
#[cfg(feature = "test-util")]
pub fn count(what: Work) -> u64 {
    COUNTS.with(|c| c[what as usize].get())
}

/// Starts every count of this thread over.
#[cfg(feature = "test-util")]
pub fn reset() {
    COUNTS.with(|c| c.iter().for_each(|x| x.set(0)));
}

/// A value that lookups compare, whose equality counts each comparison as
/// [`Work::KeyComparisons`] (with `test-util`). A lookup that is a hash map has
/// no step of ours to count, so the thing looked for is a key, and a scan that
/// compares keys, over whatever it scans, shows as a count that grows with the
/// square. Without `test-util` the equality and the hash are the derived ones
/// of the value, and the key is laid out as the value is. The value is private
/// so that a lookup cannot compare around the key: a reader that needs it back
/// adds an accessor, and a comparison made on what that returns is not counted.
#[derive(Clone, Copy, Debug, Eq)]
#[cfg_attr(not(feature = "test-util"), derive(Hash, PartialEq))]
#[repr(transparent)]
// Its readers are `html` and `biff` (`ole`, `offcrypto`).
#[cfg_attr(
    not(any(feature = "html", feature = "ole", feature = "offcrypto")),
    allow(dead_code)
)]
pub(crate) struct Key<K>(K);

#[cfg_attr(
    not(any(feature = "html", feature = "ole", feature = "offcrypto")),
    allow(dead_code)
)]
impl<K> Key<K> {
    pub(crate) fn new(value: K) -> Self {
        Key(value)
    }
}

/// [`Key`]'s hash, written out with its equality below: with `test-util` the
/// two are by hand, and the hash is the value's, as the derived one is.
#[cfg(feature = "test-util")]
impl<K: std::hash::Hash> std::hash::Hash for Key<K> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

/// [`Key`]'s equality, counting each comparison.
#[cfg(feature = "test-util")]
impl<K: PartialEq> PartialEq for Key<K> {
    fn eq(&self, other: &Key<K>) -> bool {
        note(Work::KeyComparisons, 1);
        self.0 == other.0
    }
}

#[cfg(all(test, feature = "test-util"))]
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
        assert_eq!(size_of::<Key<Cow<str>>>(), size_of::<String>());
    }

    #[test]
    fn each_comparison_is_counted_and_equal_values_are_equal() {
        reset();
        assert!(Key::new(3u32) == Key::new(3));
        assert!(Key::new(3u32) != Key::new(4));
        assert_eq!(count(Work::KeyComparisons), 2);
    }
}
