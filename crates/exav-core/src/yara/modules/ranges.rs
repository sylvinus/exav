//! What the `hash` and `math` functions that read a range of the object gave,
//! kept for the scan of one object, and what a read of all of it worked out.
//!
//! A rule set evaluates the same call over and over (a hundred rules hashing
//! the same section), and each evaluation reads the range again, through the
//! cache when the object is not held in memory. A result is kept per function
//! and range; the byte counts of a range, which `entropy`, `mean`, `deviation`
//! and `mode` share, per range. Only a range of at least a chunk is kept: a
//! shorter one is cheap to read again, and an entry (a few hundred bytes at
//! most) is then a small part of the bytes it saved reading, however many
//! ranges a rule asks for.
//!
//! The read of an object that went through the cache may have counted its
//! bytes and hashed it already ([`Whole`]), which answers a call over all of
//! it, and over most of it: the counts of a range are those of the object less
//! those of the bytes outside it.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use super::FuncId;
use super::math::{self, ByteDistribution};
use crate::byte_source::{ByteSource, CHUNK};
use crate::hashes::{Digests, Want};
use crate::yara::ir::{Cond, Value};

/// What the read of all of an object worked out.
#[derive(Clone, Default)]
pub(crate) struct Whole {
    /// The digests it made.
    pub(crate) digests: Digests,
    /// How many times each byte occurs, if it counted them.
    pub(crate) counts: Option<Box<ByteDistribution>>,
}

/// What a rule set asks of all of an object, so that the read of it can
/// work that out and no call has to read the object again.
#[derive(Clone, Copy, Default)]
pub(crate) struct WholeUse {
    /// The digests of `hash.md5(0, filesize)` and the like.
    pub(crate) want: Want,
    /// The byte counts: a `math` function over all of the object, or over a
    /// range from an offset to the end (`math.entropy(500, filesize - 500)`),
    /// whose counts are the object's less those of the bytes before it.
    pub(crate) counts: bool,
}

impl WholeUse {
    pub(crate) fn is_empty(&self) -> bool {
        !self.counts && self.want == Want::default()
    }

    /// What the conditions `conds` ask for.
    pub(crate) fn of<'a>(conds: impl IntoIterator<Item = &'a Cond>) -> Self {
        let mut used = WholeUse::default();
        for cond in conds {
            for node in cond.nodes() {
                if let Cond::ModCall(func, args) = node {
                    used.note(*func, args);
                }
            }
        }
        used
    }

    fn note(&mut self, func: FuncId, args: &[Cond]) {
        use FuncId::*;
        // `filesize` in the length, and a number for the offset.
        let most = |off: &Cond, len: &Cond| {
            matches!(off, Cond::Int(_)) && len.nodes().iter().any(|c| matches!(c, Cond::Filesize))
        };
        match (func, args) {
            (HashMd5Data | HashSha1Data | HashSha256Data, [Cond::Int(0), Cond::Filesize]) => {
                match func {
                    HashMd5Data => self.want.md5 = true,
                    HashSha1Data => self.want.sha1 = true,
                    _ => self.want.sha256 = true,
                }
            }
            (
                MathEntropyData | MathMeanData | MathDeviationData | MathModeRange,
                [off, len, ..],
            ) => self.counts |= most(off, len),
            (MathCountRange | MathPercentageRange, [_, off, len]) => {
                self.counts |= most(off, len);
            }
            (MathCountGlobal | MathPercentageGlobal | MathModeGlobal, _) => self.counts = true,
            _ => {}
        }
    }
}

/// An object that counts the bytes read from it, for the step budget. Only
/// reads through `window` and `chunks` are counted, and it gives no slice.
pub(crate) struct Counted<'a> {
    inner: &'a dyn ByteSource,
    read: std::cell::Cell<u64>,
}

impl<'a> Counted<'a> {
    pub(crate) fn new(inner: &'a dyn ByteSource) -> Self {
        Counted {
            inner,
            read: std::cell::Cell::new(0),
        }
    }

    /// The bytes read so far.
    pub(crate) fn read(&self) -> u64 {
        self.read.get()
    }

    fn count(&self, n: usize) {
        self.read.set(self.read.get().saturating_add(n as u64));
    }
}

impl ByteSource for Counted<'_> {
    fn len(&self) -> usize {
        self.inner.len()
    }

    fn window(&self, off: usize, len: usize) -> std::borrow::Cow<'_, [u8]> {
        let w = self.inner.window(off, len);
        self.count(w.len());
        w
    }

    fn chunks(&self, from: usize, to: usize, f: &mut dyn FnMut(usize, &[u8]) -> bool) {
        self.inner.chunks(from, to, &mut |at, c| {
            self.count(c.len());
            f(at, c)
        });
    }

    fn read_error(&self) -> Option<String> {
        self.inner.read_error()
    }

    fn limit_hit(&self) -> Option<crate::unpack::LimitHit> {
        self.inner.limit_hit()
    }

    fn identity(&self) -> (usize, usize) {
        self.inner.identity()
    }
}

/// A function, the range it read, and the bits of any other argument that
/// decides its result.
pub(crate) type Key = (FuncId, usize, usize, u64);

/// The results of one object's scan, per range.
#[derive(Default)]
pub(crate) struct Ranges {
    whole: Option<Whole>,
    counts: RefCell<HashMap<(usize, usize), Rc<ByteDistribution>>>,
    values: RefCell<HashMap<Key, Option<Value>>>,
}

impl Ranges {
    pub(crate) fn new(whole: Option<Whole>) -> Self {
        Ranges {
            whole,
            ..Ranges::default()
        }
    }

    /// The digests of all of the object, if the read made them.
    pub(crate) fn digests(&self) -> Option<&Digests> {
        self.whole.as_ref().map(|w| &w.digests)
    }

    /// The byte counts of all of the object, when the bytes outside
    /// `start..end` of it are fewer than those inside: `counts(range)` is
    /// them less the counts of what lies outside.
    fn most_of(&self, start: usize, end: usize, len: usize) -> Option<&ByteDistribution> {
        let counts = self.whole.as_ref()?.counts.as_deref()?;
        (start + (len - end) < end - start).then_some(counts)
    }

    /// How many times each byte occurs in `start..end` of `data`.
    pub(crate) fn distribution(
        &self,
        data: &dyn ByteSource,
        start: usize,
        end: usize,
    ) -> Rc<ByteDistribution> {
        if let Some(kept) = self.counts.borrow().get(&(start, end)) {
            return kept.clone();
        }
        let len = data.len();
        let counts = Rc::new(match self.most_of(start, end, len) {
            Some(all) => {
                let mut counts = *all;
                for (from, to) in [(0, start), (end, len)] {
                    let outside = math::range_distribution(data, from, to);
                    counts
                        .iter_mut()
                        .zip(outside)
                        .for_each(|(c, o)| *c = c.saturating_sub(o));
                }
                counts
            }
            None => math::range_distribution(data, start, end),
        });
        if end - start >= CHUNK {
            self.counts
                .borrow_mut()
                .insert((start, end), counts.clone());
        }
        counts
    }

    /// How many times `byte` occurs in `start..end` of `data`.
    pub(crate) fn count(&self, data: &dyn ByteSource, byte: u8, start: usize, end: usize) -> usize {
        let len = data.len();
        match self.most_of(start, end, len) {
            Some(all) => {
                let outside =
                    math::count_in(data, byte, 0, start) + math::count_in(data, byte, end, len);
                (all[usize::from(byte)] as usize).saturating_sub(outside)
            }
            None => math::count_in(data, byte, start, end),
        }
    }

    /// The result of a function over a range, as `key` names them. Kept when
    /// the range is long enough to keep, else worked out by `work` each time.
    pub(crate) fn kept(&self, key: Key, work: &mut dyn FnMut() -> Option<Value>) -> Option<Value> {
        if key.2 - key.1 < CHUNK {
            return work();
        }
        if let Some(kept) = self.values.borrow().get(&key) {
            return kept.clone();
        }
        let value = work();
        self.values.borrow_mut().insert(key, value.clone());
        value
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::cell::Cell;

    use super::*;
    use crate::yara::modules::{hash, math};
    use FuncId::*;

    /// The object a rule's `hash` and `math` calls read, counted, says what
    /// the object under it says that a limit stopped.
    #[test]
    fn a_counted_object_says_what_the_object_under_it_says() {
        use crate::byte_source::stopped::{Stopped, says_what_the_source_under_it_says};
        says_what_the_source_under_it_says(&Counted::new(&Stopped(100)));
    }

    /// An object that counts the bytes read from it.
    struct Spy(Vec<u8>, Cell<usize>);

    impl ByteSource for Spy {
        fn len(&self) -> usize {
            self.0.len()
        }
        fn window(&self, off: usize, len: usize) -> Cow<'_, [u8]> {
            let w = self.0.window(off, len);
            self.1.set(self.1.get() + w.len());
            w
        }
        fn identity(&self) -> (usize, usize) {
            (0, 0)
        }
    }

    fn object() -> Spy {
        let h = (0..3 * CHUNK + 17)
            .map(|i: usize| (i * i % 251) as u8)
            .collect();
        Spy(h, Cell::new(0))
    }

    fn args(off: usize, len: usize) -> [Value; 2] {
        [Value::Int(off as i64), Value::Int(len as i64)]
    }

    /// The counts of a range that is most of the object are the object's less
    /// those of what lies outside it, and only that is read; of any other,
    /// the range is read. Either way they are what a read of the range gives.
    #[test]
    fn the_counts_of_most_of_the_object_are_its_counts_less_the_rest() {
        let spy = object();
        let len = spy.len();
        let all = math::range_distribution(&spy, 0, len);
        let whole = Whole {
            digests: Digests::default(),
            counts: Some(Box::new(all)),
        };
        for (start, end) in [
            (0, len),
            (500, len),
            (0, len - 100),
            (500, len - 500),
            (len / 2 - 1, len),
            (len / 2, len),
            (len / 2 + 1, len),
            (7, 9),
            (len, len),
        ] {
            let ranges = Ranges::new(Some(whole.clone()));
            spy.1.set(0);
            let got = ranges.distribution(&spy, start, end);
            let read = spy.1.get();
            let want = math::range_distribution(&spy, start, end);
            assert_eq!(*got, want, "{start}..{end}");
            let outside = start + len - end;
            match outside < end - start {
                true => assert_eq!(read, outside, "{start}..{end}"),
                false => assert_eq!(read, end - start, "{start}..{end}"),
            }
            for byte in [0u8, 1, 0x7f, 250] {
                spy.1.set(0);
                let n = ranges.count(&spy, byte, start, end);
                assert_eq!(n as u64, want[usize::from(byte)], "{start}..{end} {byte}");
                let read = spy.1.get();
                assert_eq!(
                    read,
                    if outside < end - start {
                        outside
                    } else {
                        end - start
                    }
                );
            }
        }
    }

    /// A call over a range of a chunk or more is worked out once, whatever
    /// the function, and gives what it gives each time; a shorter one is
    /// worked out each time.
    #[test]
    fn a_call_over_a_long_range_reads_it_once() {
        let spy = object();
        let ranges = Ranges::default();
        let long = args(10, 2 * CHUNK);
        let short = args(10, CHUNK - 1);
        for (func, extra) in [
            (HashMd5Data, None),
            (HashSha1Data, None),
            (HashSha256Data, None),
            (HashCrc32Data, None),
            (HashChecksum32Data, None),
            (MathEntropyData, None),
            (MathSerialCorrelationData, None),
            (MathMonteCarloPiData, None),
            (MathCountRange, Some(0x41)),
            (MathPercentageRange, Some(0x41)),
        ] {
            let with = |a: &[Value; 2]| -> Vec<Value> {
                match extra {
                    Some(byte) => [Value::Int(byte)].into_iter().chain(a.clone()).collect(),
                    None => a.to_vec(),
                }
            };
            let call = |a: &[Value; 2]| match func {
                HashMd5Data | HashSha1Data | HashSha256Data | HashCrc32Data
                | HashChecksum32Data => hash::call(func, &spy, &with(a), &ranges),
                _ => math::call(func, &spy, &with(a), &ranges),
            };
            for (a, times) in [(&long, 1), (&short, 3)] {
                spy.1.set(0);
                let first = format!("{:?}", call(a));
                let once = spy.1.get();
                assert!(once > 0, "{func:?}");
                let again = (0..2).all(|_| format!("{:?}", call(a)) == first);
                assert!(again, "{func:?} gave another value");
                assert_eq!(
                    spy.1.get(),
                    times * once,
                    "{func:?}, {} bytes",
                    a[1].to_i64().unwrap()
                );
            }
        }
    }

    /// The digest of all of the object the read made answers the call over all
    /// of it, and only that call.
    #[test]
    fn the_digest_the_read_made_answers_the_call_over_all_of_the_object() {
        let spy = object();
        let len = spy.len();
        let digests = crate::hashes::digests_of(&spy.0);
        let whole = Whole {
            digests: digests.clone(),
            counts: None,
        };
        let ranges = Ranges::new(Some(whole));
        spy.1.set(0);
        for (func, want) in [
            (HashMd5Data, digests.md5_hex()),
            (HashSha1Data, digests.sha1_hex()),
            (HashSha256Data, digests.sha256_hex()),
        ] {
            let got = hash::call(func, &spy, &args(0, len), &ranges);
            assert_eq!(
                format!("{got:?}"),
                format!("{:?}", Some(Value::Str(want.into_bytes())))
            );
        }
        assert_eq!(spy.1.get(), 0, "nothing was read");
        // Not all of it: read.
        let got = hash::call(HashMd5Data, &spy, &args(1, len - 1), &ranges);
        assert!(got.is_some() && spy.1.get() > 0);
        let plain = hash::call(HashMd5Data, &spy, &args(1, len - 1), &Ranges::default());
        assert_eq!(format!("{got:?}"), format!("{plain:?}"));
    }
}
