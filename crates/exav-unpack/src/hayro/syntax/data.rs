use crate::hayro::syntax::object::ObjectIdentifier;
use crate::hayro::syntax::object::Stream;
use crate::hayro::syntax::object::stream::EndMarks;
use crate::hayro::syntax::reader::ReaderContext;
use crate::hayro::syntax::sync::FxHashMap;
use crate::hayro::syntax::sync::{Arc, Mutex, MutexExt};
use crate::hayro::syntax::util::SegmentList;
use crate::hayro::syntax::xref::ObjectStream;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt::{Debug, Formatter};
use core::ops::Range;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// The bytes of a file that arrives in pieces. A read of a part that is not
/// there records what is missing and answers nothing; the caller asks again
/// once it has fed it.
pub struct Sparse {
    size: usize,
    /// Pieces are only added, so what was handed out stays where it is.
    pieces: SegmentList<Vec<u8>, 32>,
    index: Mutex<Index>,
    missing: Mutex<Vec<Range<u64>>>,
    misses: AtomicU64,
    broken: AtomicBool,
}

#[derive(Default)]
struct Index {
    /// Start of a piece to its end and slot; of those with one start, the longest.
    by_start: BTreeMap<usize, (usize, usize)>,
    slots: usize,
    longest: usize,
}

impl Index {
    /// The pieces that hold some of `from..to`, by start: start, end, slot.
    fn over(&self, from: usize, to: usize) -> impl Iterator<Item = (usize, usize, usize)> {
        self.by_start
            .range(from.saturating_sub(self.longest)..to)
            .map(|(&start, &(end, slot))| (start, end, slot))
            .filter(move |&(_, end, _)| end > from)
    }
}

impl Debug for Sparse {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        write!(f, "Sparse {{ {} bytes }}", self.size)
    }
}

impl Sparse {
    /// A file of `size` bytes, none of them there yet.
    pub fn new(size: usize) -> Self {
        Self {
            size,
            pieces: SegmentList::new(),
            index: Mutex::default(),
            missing: Mutex::default(),
            misses: AtomicU64::new(0),
            broken: AtomicBool::new(false),
        }
    }

    /// The size of the file.
    pub fn size(&self) -> usize {
        self.size
    }

    /// Gives the bytes of the file at `at`. What is past its end is left out.
    pub fn feed(&self, at: usize, mut bytes: Vec<u8>) {
        bytes.truncate(self.size.saturating_sub(at));
        if !bytes.is_empty() {
            self.insert(&mut self.index.get(), at, bytes);
        }
    }

    fn insert(&self, index: &mut Index, at: usize, bytes: Vec<u8>) -> usize {
        let (end, slot) = (at + bytes.len(), index.slots);
        index.longest = index.longest.max(bytes.len());
        self.pieces.get_or_init(slot, || bytes);
        index.slots += 1;
        if index.by_start.get(&at).is_none_or(|&(old, _)| old < end) {
            index.by_start.insert(at, (end, slot));
        }
        slot
    }

    /// The bytes `from..to`, in one slice. `None` when some are not there, which
    /// are then recorded, or when the range is not one of the file.
    pub(crate) fn range(&self, from: usize, to: usize) -> Option<&[u8]> {
        let to = to.min(self.size);
        if from >= to {
            return (from == to).then_some(&[]);
        }
        let mut index = self.index.get();
        let whole = index
            .over(from, to)
            .find(|&(start, end, _)| start <= from && end >= to);
        if let Some((start, _, slot)) = whole {
            return self.pieces.get(slot)?.get(from - start..to - start);
        }
        let mut at = from;
        let mut holes = Vec::new();
        for (start, end, _) in index.over(from, to) {
            if start > at {
                holes.push(at as u64..start as u64);
            }
            at = at.max(end);
        }
        if at < to {
            holes.push(at as u64..to as u64);
        }
        if !holes.is_empty() {
            self.misses.fetch_add(1, Ordering::Relaxed);
            self.missing.get().append(&mut holes);
            return None;
        }
        // Held by several pieces: joined into one.
        let mut joined = Vec::with_capacity(to - from);
        for (start, end, slot) in index.over(from, to) {
            let next = from + joined.len();
            if end > next {
                let piece = self.pieces.get(slot)?;
                joined.extend_from_slice(piece.get(next - start..end.min(to) - start)?);
            }
        }
        let slot = self.insert(&mut index, from, joined);
        self.pieces.get(slot).map(Vec::as_slice)
    }

    /// What was asked for and not there since the last call, in order and with
    /// overlapping ranges joined.
    pub fn take_missing(&self) -> Vec<Range<u64>> {
        Self::in_order(core::mem::take(&mut *self.missing.get()))
    }

    /// `ranges` in order, with overlapping ones joined.
    pub fn in_order(mut ranges: Vec<Range<u64>>) -> Vec<Range<u64>> {
        ranges.sort_by_key(|r| r.start);
        let mut out: Vec<Range<u64>> = Vec::with_capacity(ranges.len());
        for range in ranges {
            match out.last_mut() {
                Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
                _ => out.push(range),
            }
        }
        out
    }

    /// How often a read has found bytes missing: a reading during which this
    /// grew is not one of the file.
    pub(crate) fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    /// Whether the file cannot be read by pieces: its tables do not check out,
    /// so all of it is needed.
    pub fn needs_whole(&self) -> bool {
        self.broken.load(Ordering::Relaxed)
    }

    pub(crate) fn set_needs_whole(&self) {
        self.broken.store(true, Ordering::Relaxed);
    }
}

/// A container for the bytes of a PDF file, borrowed, shared or arriving in
/// pieces.
#[derive(Clone)]
pub struct PdfData<'d> {
    inner: Bytes<'d>,
}

#[derive(Clone)]
enum Bytes<'d> {
    Whole(Arc<dyn AsRef<[u8]> + Send + Sync + 'd>),
    Sparse(Arc<Sparse>),
}

impl PdfData<'_> {
    /// The pieces, when the bytes arrive that way. [`AsRef`] is then empty.
    pub(crate) fn sparse(&self) -> Option<&Sparse> {
        match &self.inner {
            Bytes::Whole(_) => None,
            Bytes::Sparse(sparse) => Some(sparse),
        }
    }
}

impl From<Arc<Sparse>> for PdfData<'_> {
    fn from(sparse: Arc<Sparse>) -> Self {
        Self {
            inner: Bytes::Sparse(sparse),
        }
    }
}

impl Debug for PdfData<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        write!(f, "PdfData {{ ... }}")
    }
}

impl AsRef<[u8]> for PdfData<'_> {
    fn as_ref(&self) -> &[u8] {
        match &self.inner {
            Bytes::Whole(data) => (**data).as_ref(),
            Bytes::Sparse(_) => &[],
        }
    }
}

impl<'d, T: AsRef<[u8]> + Send + Sync + 'd> From<Arc<T>> for PdfData<'d> {
    fn from(data: Arc<T>) -> Self {
        Self {
            inner: Bytes::Whole(data),
        }
    }
}

impl From<Vec<u8>> for PdfData<'_> {
    fn from(data: Vec<u8>) -> Self {
        Self {
            inner: Bytes::Whole(Arc::new(data)),
        }
    }
}

impl<'d> From<&'d [u8]> for PdfData<'d> {
    fn from(data: &'d [u8]) -> Self {
        Self {
            inner: Bytes::Whole(Arc::new(data)),
        }
    }
}

// Gives decoded object streams the same lifetime as the original data.
pub(crate) struct Data<'d> {
    data: PdfData<'d>,
    // 32 segments are more than enough as we can't have more objects than this.
    object_streams: SegmentList<ObjectStream, 32>,
    map: Mutex<FxHashMap<ObjectIdentifier, usize>>,
    ends: Arc<EndMarks>,
}

impl Debug for Data<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        write!(f, "Data {{ ... }}")
    }
}

impl<'d> Data<'d> {
    pub(crate) fn new(data: PdfData<'d>) -> Self {
        Self {
            data,
            object_streams: SegmentList::new(),
            map: Mutex::new(FxHashMap::default()),
            ends: Arc::default(),
        }
    }

    pub(crate) fn get(&self) -> &PdfData<'d> {
        &self.data
    }

    /// Where the streams of the data end.
    pub(crate) fn end_marks(&self) -> &Arc<EndMarks> {
        &self.ends
    }

    /// Keeps the object stream `id` as read, unless one is kept for it.
    pub(crate) fn insert_object_stream(&self, id: ObjectIdentifier, stream: ObjectStream) {
        let mut locked = self.map.get();
        if locked.contains_key(&id) {
            return;
        }
        let idx = locked.len();
        self.object_streams.get_or_init(idx, || stream);
        locked.insert(id, idx);
    }

    pub(crate) fn object_stream(
        &self,
        id: ObjectIdentifier,
        ctx: &ReaderContext<'_>,
    ) -> Option<&ObjectStream> {
        if let Some(&idx) = self.map.get().get(&id) {
            return self.object_streams.get(idx);
        }

        // Decoding may resolve other objects, so do it without holding the cache lock.
        let misses = self.data.sparse().map(Sparse::misses);
        let stream = ctx.xref().get_with::<Stream<'_>>(id, ctx)?;
        let counters = ctx.xref().counters();
        let before = counters.room();
        let mut left = before;
        let object_stream = (left > 0)
            .then(|| ObjectStream::new(&stream, counters.max_decoded(), &mut left))
            .flatten();
        // Read with a part missing: not the stream as it is.
        if misses != self.data.sparse().map(Sparse::misses) {
            return None;
        }
        // Kept from here on, or found not to fit.
        counters.take_room(before - left);
        counters.add_work(before - left);
        if left == 0 {
            counters.set_unread();
        }
        let object_stream = object_stream?;

        let mut locked = self.map.get();
        if let Some(&idx) = locked.get(&id) {
            return self.object_streams.get(idx);
        }

        let idx = locked.len();
        let object_stream = self.object_streams.get_or_init(idx, || object_stream);
        locked.insert(id, idx);

        Some(object_stream)
    }
}
