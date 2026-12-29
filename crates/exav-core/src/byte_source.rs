//! Random access to the object being scanned: [`exav_unpack::source`], where
//! the extractors can take it too.

pub(crate) use exav_unpack::source::*;

/// For the tests of what reads an object not held in memory.
#[cfg(test)]
pub(crate) mod spied {
    use super::{ByteSource, CHUNK};
    use std::borrow::Cow;
    use std::cell::Cell;

    /// An object that says it is not held, and counts how it is read: the
    /// reads of a window (`.1`), the passes over a range (`.2`) and the
    /// searches (`.3`).
    pub(crate) struct Spy<'a>(
        pub &'a [u8],
        pub Cell<usize>,
        pub Cell<usize>,
        pub Cell<usize>,
    );

    impl<'a> Spy<'a> {
        pub(crate) fn new(data: &'a [u8]) -> Self {
            Spy(data, Cell::default(), Cell::default(), Cell::default())
        }

        /// (reads of a window, passes over a range)
        pub(crate) fn reads(&self) -> (usize, usize) {
            (self.1.get(), self.2.get())
        }

        /// How often a search was asked of it.
        pub(crate) fn searches(&self) -> usize {
            self.3.get()
        }
    }

    impl ByteSource for Spy<'_> {
        fn len(&self) -> usize {
            self.0.len()
        }

        fn window(&self, off: usize, len: usize) -> Cow<'_, [u8]> {
            self.1.set(self.1.get() + 1);
            self.0.window(off, len)
        }

        fn chunks(&self, from: usize, to: usize, f: &mut dyn FnMut(usize, &[u8]) -> bool) {
            self.2.set(self.2.get() + 1);
            let (mut at, to) = (from, to.min(self.0.len()));
            while at < to {
                let w = &self.0[at..(at + CHUNK).min(to)];
                if !f(at, w) {
                    return;
                }
                at += w.len();
            }
        }

        fn find(&self, needle: &[u8], from: usize, to: usize) -> Option<usize> {
            self.3.set(self.3.get() + 1);
            self.0.find(needle, from, to)
        }

        fn identity(&self) -> (usize, usize) {
            self.0.identity()
        }
    }
}

/// For the tests of every source that reads through another.
#[cfg(test)]
pub(crate) mod stopped {
    use super::ByteSource;
    use crate::unpack::{LimitHit, LimitKind};
    use std::borrow::Cow;

    /// A source a limit stopped: it gives nothing, and says why.
    pub(crate) struct Stopped(pub usize);

    impl ByteSource for Stopped {
        fn len(&self) -> usize {
            self.0
        }

        fn window(&self, _: usize, _: usize) -> Cow<'_, [u8]> {
            Cow::Borrowed(&[])
        }

        fn read_error(&self) -> Option<String> {
            Some("read at 0 failed".to_string())
        }

        fn limit_hit(&self) -> Option<LimitHit> {
            Some(LimitHit {
                reason: "scanned bytes > 7 (--the-flag sets it)".to_string(),
                kind: LimitKind::MaxScanSize,
                also: None,
            })
        }

        fn identity(&self) -> (usize, usize) {
            (0, self.0)
        }
    }

    /// What every source that reads through another says of it: that it
    /// failed, and that a limit stopped it.
    pub(crate) fn says_what_the_source_under_it_says(src: &dyn ByteSource) {
        assert!(src.read_error().is_some(), "the failure is hidden");
        let hit = src.limit_hit().expect("the limit is hidden");
        assert!(hit.reason.contains("--the-flag"), "{}", hit.reason);
    }
}
