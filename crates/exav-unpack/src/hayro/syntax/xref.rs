//! Reading and querying the xref table of a PDF file.

use crate::hayro::syntax::byte_reader::StreamEnding;
use crate::hayro::syntax::crypto::{DecryptionError, DecryptionTarget, Decryptor};
use crate::hayro::syntax::data::Data;
use crate::hayro::syntax::metadata::Metadata;
use crate::hayro::syntax::object::Name;
use crate::hayro::syntax::object::ObjectIdentifier;
use crate::hayro::syntax::object::Stream;
use crate::hayro::syntax::object::dict::keys::{
    AUTHOR, CREATION_DATE, CREATOR, ENCRYPT, FIRST, ID, INDEX, INFO, KEYWORDS, METADATA, MOD_DATE,
    N, OCPROPERTIES, PAGES, PREV, PRODUCER, ROOT, SIZE, SUBJECT, TITLE, TYPE, VERSION, W, XREF_STM,
};
use crate::hayro::syntax::object::dict::probe_dict;
use crate::hayro::syntax::object::indirect::IndirectObject;
use crate::hayro::syntax::object::stream::{EndMarks, forward_keyword};
use crate::hayro::syntax::object::{Array, MaybeRef, Number, ObjRef};
use crate::hayro::syntax::object::{DateTime, Dict};
use crate::hayro::syntax::object::{Object, ObjectLike};
use crate::hayro::syntax::pdf::PdfVersion;
use crate::hayro::syntax::reader::Reader;
use crate::hayro::syntax::reader::{Readable, ReaderContext, ReaderExt};
use crate::hayro::syntax::sync::{Arc, FxHashMap, FxHashSet, OnceLock, RwLock, RwLockExt};
use crate::hayro::syntax::trivia::is_white_space_character;
use crate::hayro::syntax::util::findr_needle;
use crate::hayro::syntax::walk::{Header, header_ahead, next_line_header, resume_after};
use crate::hayro::syntax::{PdfData, Sparse, object};
use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::max;
use core::iter;
use core::ops::{Deref, Range};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

pub(crate) const XREF_ENTRY_LEN: usize = 20;

/// What the readers of a document count, shared by every clone of its [`XRef`].
/// The caller of a scan sets the limits and reads the counts.
#[derive(Debug)]
pub struct Counters {
    /// Bytes read to follow references since the last [`Counters::take_parsed`],
    /// and bytes of object streams decoded.
    parsed: AtomicU64,
    /// Bytes read to follow references, object streams left out, and the most
    /// they may come to: no reference is followed past it.
    followed: AtomicU64,
    max_followed: AtomicU64,
    /// The most the object streams may decode to in all, until set again: what
    /// the caller has left of its total. A decode takes its bytes out of it.
    room: AtomicU64,
    /// The most entries the object streams may hold in all.
    entries: AtomicU64,
    /// The most one stream may decode to. `u64::MAX`: no bound.
    max_decoded: AtomicU64,
    /// Bytes decoded or interpreted so far, each time it was done, and the most
    /// they may come to: a form may be drawn millions of times.
    work: AtomicU64,
    max_work: AtomicU64,
    /// Objects being read, one to read the other (see [`MAX_READS`]).
    reads: AtomicU32,
    /// An object stream was not read for lack of room, or an object past
    /// [`MAX_READS`]: references to what it holds found nothing.
    unread: AtomicBool,
    /// A stream decoded to more than `max_decoded` and was cut there.
    cut: AtomicBool,
    /// Literal strings keep their line ends as written, as pdf.js reads them,
    /// where the specification has each read as one LF.
    eol_as_written: AtomicBool,
    /// A literal string had a line end read as an LF that is not one.
    eol_changed: AtomicBool,
    /// A trailer held a value nested too deep to read.
    trailer_cut: AtomicBool,
    /// A rebuild of the table did not read all it would have (see
    /// [`Allowance`]).
    rebuild_cut: AtomicBool,
    /// What the meshes, sample tables and programs in use take, kept in a cache
    /// or not: `max_decoded` bytes in all.
    held: OnceLock<Arc<AtomicU64>>,
    /// A function did not fit in `held`.
    crowded: AtomicBool,
}

/// How many objects are read one to read the other: a stream whose length is
/// in an object stream whose own length is in another, and so on. Each takes
/// some of the stack.
const MAX_READS: u32 = 64;

struct Reading<'a>(&'a AtomicU32);

impl Drop for Reading<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Counters {
    const fn new() -> Self {
        Self {
            held: OnceLock::new(),
            crowded: AtomicBool::new(false),
            parsed: AtomicU64::new(0),
            followed: AtomicU64::new(0),
            max_followed: AtomicU64::new(u64::MAX),
            room: AtomicU64::new(u64::MAX),
            entries: AtomicU64::new(u64::MAX),
            max_decoded: AtomicU64::new(u64::MAX),
            work: AtomicU64::new(0),
            max_work: AtomicU64::new(u64::MAX),
            reads: AtomicU32::new(0),
            unread: AtomicBool::new(false),
            cut: AtomicBool::new(false),
            eol_as_written: AtomicBool::new(false),
            eol_changed: AtomicBool::new(false),
            trailer_cut: AtomicBool::new(false),
            rebuild_cut: AtomicBool::new(false),
        }
    }

    /// The bytes of the file's `held` count.
    pub fn held(&self) -> &Arc<AtomicU64> {
        self.held.get_or_init(Arc::default)
    }

    /// Says that a function did not fit.
    pub fn set_crowded(&self) {
        self.crowded.store(true, Ordering::Relaxed);
    }

    /// Whether a function did not fit since the last call: the caches that hold
    /// the others are to be emptied.
    pub fn take_crowded(&self) -> bool {
        self.crowded.swap(false, Ordering::Relaxed)
    }

    fn note_rebuild_cut(&self) {
        self.rebuild_cut.store(true, Ordering::Relaxed);
    }

    /// Whether a rebuild of the table left something unread since the last
    /// call.
    #[cfg(feature = "pdf-pages")]
    pub fn take_rebuild_cut(&self) -> bool {
        self.rebuild_cut.swap(false, Ordering::Relaxed)
    }

    pub(crate) fn rebuild_was_cut(&self) -> bool {
        self.rebuild_cut.load(Ordering::Relaxed)
    }

    pub(crate) fn set_eol_as_written(&self, on: bool) {
        self.eol_as_written.store(on, Ordering::Relaxed);
    }

    pub(crate) fn eol_as_written(&self) -> bool {
        self.eol_as_written.load(Ordering::Relaxed)
    }

    fn note_eol_changed(&self) {
        self.eol_changed.store(true, Ordering::Relaxed);
    }

    /// Whether a line end of a literal string was read as an LF since the last
    /// call, so that reading the strings as written gives other bytes.
    pub(crate) fn take_eol_changed(&self) -> bool {
        self.eol_changed.swap(false, Ordering::Relaxed)
    }

    pub(crate) fn add_parsed(&self, n: u64) {
        // Only the reader that walks the document adds, one at a time.
        let parsed = self.parsed.load(Ordering::Relaxed);
        self.parsed
            .store(parsed.saturating_add(n), Ordering::Relaxed);
    }

    /// [`Self::add_parsed`] for an object read to follow a reference.
    fn add_followed(&self, n: u64) {
        self.add_parsed(n);
        let followed = self.followed.load(Ordering::Relaxed);
        self.followed
            .store(followed.saturating_add(n), Ordering::Relaxed);
    }

    /// Sets the most bytes that may be read to follow references.
    pub(crate) fn set_max_followed(&self, max: u64) {
        self.max_followed.store(max, Ordering::Relaxed);
    }

    /// Whether references are no longer followed.
    pub(crate) fn is_followed_out(&self) -> bool {
        self.followed.load(Ordering::Relaxed) > self.max_followed.load(Ordering::Relaxed)
    }

    /// The bytes counted since the last call.
    pub fn take_parsed(&self) -> u64 {
        self.parsed.swap(0, Ordering::Relaxed)
    }

    pub(crate) fn parsed(&self) -> u64 {
        self.parsed.load(Ordering::Relaxed)
    }

    /// Sets the most the object streams may decode to in all from here on.
    pub fn set_room(&self, room: u64) {
        self.room.store(room, Ordering::Relaxed);
    }

    pub(crate) fn room(&self) -> u64 {
        self.room.load(Ordering::Relaxed)
    }

    pub(crate) fn take_room(&self, n: u64) {
        let room = self.room.load(Ordering::Relaxed);
        self.room.store(room.saturating_sub(n), Ordering::Relaxed);
    }

    /// Sets the most entries the object streams may hold in all.
    pub fn set_entries(&self, entries: u64) {
        self.entries.store(entries, Ordering::Relaxed);
    }

    pub(crate) fn entries(&self) -> u64 {
        self.entries.load(Ordering::Relaxed)
    }

    /// Sets the most one stream may decode to.
    pub fn set_max_decoded(&self, max: u64) {
        self.max_decoded.store(max, Ordering::Relaxed);
    }

    /// The most one stream may decode to.
    pub fn max_decoded(&self) -> u64 {
        self.max_decoded.load(Ordering::Relaxed)
    }

    /// Sets the most the decoding and the interpreting may come to.
    #[cfg(feature = "pdf-pages")]
    pub fn set_max_work(&self, max: u64) {
        self.max_work.store(max, Ordering::Relaxed);
    }

    /// Counts one more object being read until the guard is dropped. `None`,
    /// said by [`Counters::unread`], past [`MAX_READS`] or when references are
    /// no longer followed.
    fn enter(&self) -> Option<Reading<'_>> {
        if self.is_followed_out() {
            self.set_unread();
            return None;
        }
        let reads = self.reads.fetch_add(1, Ordering::Relaxed);
        let reading = Reading(&self.reads);
        if reads >= MAX_READS {
            self.set_unread();
            return None;
        }
        Some(reading)
    }

    /// The bytes decoded or interpreted so far.
    #[cfg(feature = "pdf-pages")]
    pub fn work(&self) -> u64 {
        self.work.load(Ordering::Relaxed)
    }

    /// Counts `n` more bytes decoded or interpreted.
    pub fn add_work(&self, n: u64) {
        let work = self.work.load(Ordering::Relaxed);
        self.work.store(work.saturating_add(n), Ordering::Relaxed);
    }

    /// Whether the work is past the most it may come to: no more content is
    /// interpreted.
    pub fn is_spent(&self) -> bool {
        /// Bytes of objects parsed that count as one byte of work: an object
        /// may be read again for each reference to it.
        const PARSED_SHARE: u64 = 16;
        let work = self.work.load(Ordering::Relaxed);
        work.saturating_add(self.parsed() / PARSED_SHARE) > self.max_work.load(Ordering::Relaxed)
    }

    /// Whether an object stream was not read for lack of room, or an object
    /// for how deep the reading was.
    pub fn unread(&self) -> bool {
        self.unread.load(Ordering::Relaxed)
    }

    /// A trailer held a value nested past `MAX_OBJECT_NESTING_DEPTH`.
    pub(crate) fn note_trailer_cut(&self) {
        self.trailer_cut.store(true, Ordering::Relaxed);
    }

    /// Whether a trailer was so since the last call.
    pub(crate) fn take_trailer_cut(&self) -> bool {
        self.trailer_cut.swap(false, Ordering::Relaxed)
    }

    pub(crate) fn set_unread(&self) {
        self.unread.store(true, Ordering::Relaxed);
    }

    /// Whether a stream was cut at the bound since the last call.
    #[cfg(feature = "pdf-pages")]
    pub fn take_cut(&self) -> bool {
        self.cut.swap(false, Ordering::Relaxed)
    }

    /// Says that a stream was cut at the bound.
    pub fn set_cut(&self) {
        self.cut.store(true, Ordering::Relaxed);
    }
}

#[derive(Debug, Copy, Clone)]
pub(crate) enum XRefError {
    Unknown,
    Encryption(DecryptionError),
}

/// How the key of an encrypted file is found: by trying a password on the
/// dictionary the file names, or as the caller gives it. A caller that gives
/// `None` says the file is read as a plain one.
#[derive(Debug, Clone)]
pub(crate) struct Keying {
    password: Vec<u8>,
    given: Option<Option<Decryptor>>,
    /// The most one stream may decode to, those read to open the file
    /// included. `u64::MAX`: no bound.
    max_decoded: u64,
}

impl Default for Keying {
    fn default() -> Self {
        Self::password(b"", u64::MAX)
    }
}

impl Keying {
    pub(crate) fn password(password: &[u8], max_decoded: u64) -> Self {
        Self {
            password: password.to_vec(),
            given: None,
            max_decoded,
        }
    }

    #[cfg(feature = "pdf-pages")]
    pub(crate) fn given(decryptor: Option<Decryptor>, max_decoded: u64) -> Self {
        Self {
            password: Vec::new(),
            given: Some(decryptor),
            max_decoded,
        }
    }

    /// What the object streams of the file may take in memory, in all: they
    /// are kept once decoded.
    fn object_streams_room(&self) -> u64 {
        self.max_decoded.saturating_mul(OBJECT_STREAMS_SHARE)
    }
}

/// How many times what one stream may decode to the object streams of a file
/// may take in all: 1 GiB at 256 MiB.
const OBJECT_STREAMS_SHARE: u64 = 4;

pub(crate) fn root_xref<'d>(data: PdfData<'d>, keying: &Keying) -> Result<XRef<'d>, XRefError> {
    let mut xref_map = FxHashMap::default();
    let xref_pos = find_last_xref_pos(data.as_ref()).ok_or(XRefError::Unknown)?;
    let trailer = populate_xref_impl_inner(
        Source::Whole(data.as_ref()),
        xref_pos,
        &mut xref_map,
        &mut Visited::new(keying.max_decoded),
    )
    .ok_or(XRefError::Unknown)?;

    XRef::new(
        data.clone(),
        xref_map,
        XRefInput::TrailerDictData(trailer),
        false,
        keying,
    )
}

/// The bytes of the end of a file in pieces where `startxref` is looked for.
pub(crate) const SPARSE_TAIL: usize = 64 * 1024;
/// The bytes first asked for at a cross-reference section of a file in pieces.
const SECTION_WINDOW: usize = 64 * 1024;

/// [`root_xref`] for a file that arrives in pieces. An error stands for "read
/// the whole file" unless bytes were recorded as missing. Nothing is rebuilt.
pub(crate) fn sparse_xref<'d>(
    sparse: &Arc<Sparse>,
    keying: &Keying,
) -> Result<XRef<'d>, XRefError> {
    let size = sparse.size();
    let tail = sparse
        .range(size.saturating_sub(SPARSE_TAIL), size)
        .ok_or(XRefError::Unknown)?;
    let xref_pos = find_last_xref_pos(tail).ok_or(XRefError::Unknown)?;
    let mut xref_map = FxHashMap::default();
    let trailer = populate_xref_impl_inner(
        Source::Sparse(sparse),
        xref_pos,
        &mut xref_map,
        &mut Visited::new(keying.max_decoded),
    )
    .ok_or(XRefError::Unknown)?;

    XRef::new(
        PdfData::from(sparse.clone()),
        xref_map,
        XRefInput::TrailerDictData(trailer),
        false,
        keying,
    )
}

/// Where the cross-reference sections are read from.
#[derive(Clone, Copy)]
enum Source<'a> {
    Whole(&'a [u8]),
    Sparse(&'a Sparse),
}

impl<'a> Source<'a> {
    /// The bytes that hold the section at `pos`, and where it is in them.
    fn section(self, pos: usize) -> Option<(&'a [u8], usize)> {
        let sparse = match self {
            Self::Whole(data) => return Some((data, pos)),
            Self::Sparse(sparse) => sparse,
        };
        let mut len = SECTION_WINDOW;
        loop {
            let to = pos.saturating_add(len).min(sparse.size());
            let window = sparse.range(pos, to)?;
            // A section ends before the `%%EOF` after it.
            if to == sparse.size() || memchr::memmem::find(window, b"%%EOF").is_some() {
                return Some((window, 0));
            }
            len = len.saturating_mul(4);
        }
    }
}

/// Why the table could not be rebuilt.
#[derive(Debug)]
pub(crate) struct Unbuilt {
    /// The rebuild left something unread.
    pub(crate) cut: bool,
    /// The rebuilt file is encrypted and is not opened.
    pub(crate) encryption: Option<DecryptionError>,
}

/// The table rebuilt from the objects of the file.
pub(crate) fn fallback<'d>(data: PdfData<'d>, keying: &Keying) -> Result<XRef<'d>, Unbuilt> {
    let (xref_map, xref_input, cut) = fallback_xref_map(&data, keying);
    let unbuilt = |encryption| Unbuilt { cut, encryption };

    let input = xref_input.ok_or_else(|| unbuilt(None))?;
    let xref =
        XRef::new(data.clone(), xref_map, input, true, keying).map_err(|error| match error {
            XRefError::Encryption(e) => unbuilt(Some(e)),
            XRefError::Unknown => unbuilt(None),
        })?;
    if cut {
        xref.counters().note_rebuild_cut();
    }
    Ok(xref)
}

fn fallback_xref_map<'a>(
    data: &'a PdfData<'_>,
    keying: &Keying,
) -> (XrefMap, Option<XRefInput<'a>>, bool) {
    fallback_xref_map_inner(data, ReaderContext::dummy(), true, keying)
}

/// Bytes the rebuilding scan may read for each byte of the file it has passed,
/// on top of [`REBUILD_FLOOR`]. A sound file is read a few times over.
const REBUILD_PER_BYTE: usize = 16;
/// What the rebuilding scan may read in a file of any size.
const REBUILD_FLOOR: usize = 1 << 20;
/// What a read may take when nothing is left: a small object or dictionary is
/// still read whole.
const REBUILD_PER_READ: usize = 256;

/// What the rebuilding scan has read. In a damaged file every header and `<<`
/// can start a read that runs to the end of the file: keeping the reads to a
/// share of the file makes the scan linear.
struct Allowance {
    read: usize,
    /// A read was stopped short of where it would have gone, or not made.
    cut: bool,
    /// What the object streams may still decode to, each time one is.
    room: u64,
    max_decoded: u64,
}

impl Allowance {
    fn new(keying: &Keying) -> Self {
        Self {
            read: 0,
            cut: false,
            room: keying.object_streams_room(),
            max_decoded: keying.max_decoded,
        }
    }

    fn object_stream(&mut self, stream: &Stream<'_>) -> Option<ObjectStream> {
        let read = (self.room > 0)
            .then(|| ObjectStream::new(stream, self.max_decoded, &mut self.room))
            .flatten();
        self.cut |= self.room == 0;
        read
    }

    /// What is left for a scan at `pos`.
    fn left(&self, pos: usize) -> usize {
        pos.saturating_mul(REBUILD_PER_BYTE)
            .saturating_add(REBUILD_FLOOR)
            .saturating_sub(self.read)
    }

    /// Where a read from `from`, which may go to `end`, stops for a scan at
    /// `pos`.
    fn window(&self, pos: usize, from: usize, end: usize) -> usize {
        end.min(from.saturating_add(self.left(pos).max(REBUILD_PER_READ)))
    }

    /// Counts what `r` read from `from`. `r` reads a window of the data that
    /// goes to `end`: true when the window may have stopped it.
    fn count(&mut self, r: &Reader<'_>, from: usize, end: usize) -> bool {
        let reached = r.offset().max(r.reach_in(r.data));
        self.read = self.read.saturating_add(reached.saturating_sub(from));
        // A word cut by the window stops a read a few bytes before it.
        let stopped = r.data.len() < end && reached + 8 >= r.data.len();
        self.cut |= stopped;
        stopped
    }

    /// Whether a read of what the scan cannot limit, `len` bytes of it, is to
    /// be made.
    fn take(&mut self, pos: usize, len: usize) -> bool {
        let take = self.left(pos) > 0;
        if take {
            self.read = self.read.saturating_add(len);
        }
        self.cut |= !take;
        take
    }
}

/// A reader of `data` up to `window`, at `from`.
fn windowed(data: &[u8], from: usize, window: usize) -> Reader<'_> {
    let mut r = Reader::new(&data[..window]);
    r.jump(from);
    r
}

fn fallback_xref_map_inner<'a>(
    data: &'a PdfData<'_>,
    mut dummy_ctx: ReaderContext<'a>,
    recurse: bool,
    keying: &Keying,
) -> (XrefMap, Option<XRefInput<'a>>, bool) {
    let mut xref_map = FxHashMap::default();
    let mut trailer_dicts = vec![];
    let mut root_ref = None;
    dummy_ctx.set_end_marks(Arc::default());
    let mut allowance = Allowance::new(keying);
    let max_objects = max_objects(keying.max_decoded);
    let len = data.as_ref().len();

    let mut r = Reader::new(data.as_ref());

    let mut last_obj_num = None;
    // Where the body of the object of the last header begins.
    let mut body = None;
    // The next header that starts a line, looked for when a `<<` is past it.
    let mut line_header = 0;

    loop {
        let cur_pos = r.offset();

        let old_r = r.clone();

        if r.peek_byte().is_some_and(|b: u8| b.is_ascii_digit()) {
            let window = allowance.window(cur_pos, cur_pos, len);
            let mut header = windowed(data.as_ref(), cur_pos, window);
            let obj_id = header.read::<ObjectIdentifier>(&dummy_ctx);
            allowance.count(&header, cur_pos, len);
            if let Some(obj_id) = obj_id {
                r.jump(header.offset());
                let from = r.offset();
                let window = allowance.window(cur_pos, from, len);
                let mut cloned = windowed(data.as_ref(), from, window);
                cloned.skip_white_spaces_and_comments();
                body = Some(cloned.offset());
                let is_object = cloned.skip::<Object<'_>>(false).is_some();
                let stopped = allowance.count(&cloned, from, len);
                if is_object {
                    xref_map.insert(obj_id, EntryType::Normal(cur_pos));
                } else if stopped {
                    // Not read to its end: kept, unless another has the number.
                    xref_map.entry(obj_id).or_insert(EntryType::Normal(cur_pos));
                }
                if is_object || stopped {
                    last_obj_num = Some(obj_id);
                    dummy_ctx.set_obj_number(obj_id);
                }
            } else {
                r.forward_while(|b| !is_white_space_character(b));
            }
        } else if r.peek_bytes(7) == Some(b"trailer") {
            // Its dictionary may follow with nothing in between.
            r.read_bytes(7);
        } else {
            let opens = r.peek_bytes(2).is_some_and(|b| b == b"<<");
            if opens && line_header < cur_pos + 2 {
                line_header = next_line_header(data.as_ref(), cur_pos + 2);
            }
            let probe = opens.then(|| {
                // A dictionary does not take the header of an object: a `<<`
                // met in a comment or in damaged data would pass over the
                // objects after it.
                let end = line_header.max(cur_pos);
                let window = allowance.window(cur_pos, cur_pos, end);
                let mut reader = windowed(data.as_ref(), cur_pos, window);
                let probe = probe_dict(&mut reader, &dummy_ctx, Some(b"<<"), b">>");
                allowance.count(&reader, cur_pos, end);
                probe.map(|probe| (probe, reader.offset()))
            });
            if let Some((probe, dict_end)) = probe.flatten() {
                r.jump(dict_end);
                // The stream of the object whose header came last, when this
                // is its dictionary: what it reads to, and where the dictionary
                // ends. Reading only those keeps the scan linear.
                let stream = (body == Some(cur_pos))
                    .then(|| {
                        let from = r.offset();
                        let window = allowance.window(cur_pos, from, len);
                        let mut after_dict = windowed(data.as_ref(), from, window);
                        after_dict.skip_white_spaces_and_comments();
                        let keyword = after_dict.offset();
                        let found = forward_keyword(&mut after_dict);
                        allowance.count(&after_dict, from, len);
                        found?;
                        // Finding where a stream ends is not limited: it is
                        // not tried once nothing is left.
                        if !allowance.take(cur_pos, 0) {
                            return None;
                        }
                        let mut whole = old_r.clone();
                        let stream = whole.read_indirect::<Stream<'_>>(&dummy_ctx)?;
                        // A stream that ends elsewhere than it says was
                        // searched, past what the scan may then pass.
                        if whole.stream_ending != StreamEnding::Declared {
                            allowance.take(cur_pos, whole.offset() - cur_pos);
                        }
                        Some((stream, keyword, whole.offset(), whole.stream_ending))
                    })
                    .flatten();
                if probe.has_root || probe.has_type {
                    let mut dict_reader = Reader::new(probe.data);
                    if let Some(dict) = dict_reader.read_with_context::<Dict<'_>>(&dummy_ctx) {
                        if probe.has_root && dict.contains_key(ROOT) {
                            trailer_dicts.push(dict.clone());
                        }

                        if dict
                            .get::<Name<'_>>(TYPE)
                            .is_some_and(|n| n.as_str() == "Catalog")
                        {
                            root_ref = last_obj_num;
                        }

                        if dict.get::<Name<'_>>(TYPE).as_deref() == Some(b"ObjStm")
                            && let Some((stream, ..)) = &stream
                            && let Some(last_obj_num) = last_obj_num
                            && allowance.take(cur_pos, stream.data_len())
                            && let Some(obj_stream) = allowance.object_stream(stream)
                        {
                            for (idx, (obj_num, range)) in obj_stream.members.iter().enumerate() {
                                if range.is_none() {
                                    continue;
                                }
                                if xref_map.len() >= max_objects {
                                    allowance.cut = true;
                                    break;
                                }

                                let id = ObjectIdentifier::new(*obj_num, 0);
                                if xref_map
                                    .get(&id)
                                    .is_none_or(|e| !matches!(e, &EntryType::Normal(_)))
                                {
                                    xref_map.insert(
                                        id,
                                        EntryType::ObjStream(last_obj_num.obj_number, idx as u32),
                                    );
                                }
                            }
                        }
                    }
                }
                // The data of a stream is not looked through: the scan goes on
                // where the walk by headers does.
                if let Some((_, keyword, end, ending)) = stream {
                    let at = Header {
                        id: ObjectIdentifier::new(0, 0),
                        start: keyword,
                        body: keyword,
                    };
                    r.jump(resume_after(data.as_ref(), &at, end, ending).max(r.offset()));
                }
            } else if r.peek_bytes(6) == Some(b"endobj") {
                // What is glued after it is not of the word: the next header
                // may follow with only junk between.
                r.read_bytes(6);
                r.forward_while(|b| !is_white_space_character(b) && !b.is_ascii_digit());
            } else {
                let old_pos = r.offset;
                r.forward_while(|b| !is_white_space_character(b));
                if r.offset == old_pos {
                    r.read_byte();
                }
            }
        }

        if r.at_end() {
            break;
        }
    }

    let mut trailer_dict = None;
    let mut refused = FxHashSet::default();
    let mut object_streams = FxHashMap::default();
    let check = |dict: &Dict<'_>| -> bool { dict.contains_key(PAGES) };

    for dict in trailer_dicts.into_iter().rev() {
        let found = match dict.get_raw::<Dict<'_>>(ROOT) {
            Some(MaybeRef::Ref(r)) => {
                let id: ObjectIdentifier = r.into();
                if refused.contains(&id) {
                    continue;
                }
                let found = match xref_map.get(&id) {
                    Some(EntryType::Normal(offset)) => {
                        let window = allowance.window(len, *offset, len);
                        let mut reader = windowed(data.as_ref(), *offset, window);
                        let found = reader
                            .read_with_context::<IndirectObject<Dict<'_>>>(&dummy_ctx)
                            .is_some_and(|obj| check(&obj.get()));
                        allowance.count(&reader, *offset, len);
                        found
                    }
                    Some(EntryType::ObjStream(obj_num, idx)) => object_streams
                        .entry(*obj_num)
                        .or_insert_with(|| {
                            let Some(EntryType::Normal(offset)) =
                                xref_map.get(&ObjectIdentifier::new(*obj_num, 0))
                            else {
                                return None;
                            };
                            if !allowance.take(len, 0) {
                                return None;
                            }
                            let mut reader = Reader::new(&data.as_ref()[*offset..]);
                            let stream = reader
                                .read_with_context::<IndirectObject<Stream<'_>>>(&dummy_ctx)?
                                .get();
                            allowance.take(len, stream.data_len());
                            allowance.object_stream(&stream)
                        })
                        .as_ref()
                        .and_then(|objects| objects.get::<Dict<'_>>(*idx, &dummy_ctx))
                        .is_some_and(|obj| check(&obj)),
                    _ => false,
                };
                if !found {
                    refused.insert(id);
                }
                found
            }
            Some(MaybeRef::NotRef(d)) => check(&d),
            None => false,
        };
        if found {
            trailer_dict = Some(dict);
            break;
        }
    }

    let has_encryption = trailer_dict
        .as_ref()
        .is_some_and(|t| t.contains_key(ENCRYPT));

    let mut cut = allowance.cut;

    if has_encryption && recurse {
        // Redo with a decrypting context to find objects in encrypted object streams.
        if let Ok(xref) = XRef::new(
            data.clone(),
            xref_map.clone(),
            XRefInput::TrailerDictData(trailer_dict.as_ref().map(|d| d.data()).unwrap()),
            true,
            keying,
        ) {
            let ctx = ReaderContext::new(&xref, false);
            let (patched_map, _, patched_cut) = fallback_xref_map_inner(data, ctx, false, keying);
            xref_map = patched_map;
            cut |= patched_cut;
        }
    }

    let input = match trailer_dict.map(|d| d.data()) {
        Some(data) => Some(XRefInput::TrailerDictData(data)),
        None => root_ref.map(XRefInput::RootRef),
    };
    (xref_map, input, cut)
}

const DUMMY_XREF: XRef<'static> = XRef(Inner::Dummy);

/// An xref table.
#[derive(Debug, Clone)]
pub struct XRef<'d>(Inner<'d>);

impl<'d> XRef<'d> {
    fn new(
        data: PdfData<'d>,
        xref_map: XrefMap,
        input: XRefInput<'_>,
        repaired: bool,
        keying: &Keying,
    ) -> Result<Self, XRefError> {
        // The trailer can only be resolved once the xref exists.
        let trailer_data = TrailerData::dummy();

        let mut xref = Self(Inner::Some(Arc::new(SomeRepr {
            data: Arc::new(Data::new(data)),
            map: Arc::new(RwLock::new(MapRepr {
                xref_map,
                repaired,
                completed: false,
                pending: Vec::new(),
            })),
            decryptor: None,
            has_ocgs: false,
            metadata: Arc::new(Metadata::default()),
            trailer_data,
            keying: keying.clone(),
            counters: Arc::new(Counters::new()),
            walked: false,
            starts: Arc::default(),
            print_file: Arc::default(),
        })));
        xref.counters().set_max_decoded(keying.max_decoded);
        xref.counters().set_room(keying.object_streams_room());

        // Read the trailer twice so the catalog can be in an encrypted object stream.

        let mut decryptor = {
            match input {
                XRefInput::TrailerDictData(trailer_dict_data) => {
                    let mut r = Reader::new(trailer_dict_data);

                    let trailer_dict = r
                        .read_with_context::<Dict<'_>>(&ReaderContext::new(&xref, false))
                        .ok_or(XRefError::Unknown)?;

                    match &keying.given {
                        Some(given) => given.clone(),
                        None => get_decryptor(&trailer_dict, &keying.password)?,
                    }
                }
                XRefInput::RootRef(_) => keying.given.clone().flatten(),
            }
        };

        match &mut xref.0 {
            Inner::Dummy => unreachable!(),
            Inner::Some(r) => {
                let mutable = Arc::make_mut(r);
                mutable.decryptor = decryptor.clone().map(Arc::new);
            }
        }

        let mut info_claims_print = false;
        let (trailer_data, has_ocgs, metadata) = match input {
            XRefInput::TrailerDictData(trailer_dict_data) => {
                let mut r = Reader::new(trailer_dict_data);

                let trailer_dict = r
                    .read_with_context::<Dict<'_>>(&ReaderContext::new(&xref, false))
                    .ok_or(XRefError::Unknown)?;

                // A catalog written directly in the trailer has no number: it
                // is given object 0, which is none, so what is read from the
                // catalog later is not there.
                let root_ref = trailer_dict.get_ref(ROOT);
                let root = trailer_dict
                    .get::<Dict<'_>>(ROOT)
                    .ok_or(XRefError::Unknown)?;
                let info = trailer_dict.get::<Dict<'_>>(INFO);
                info_claims_print = info
                    .as_ref()
                    .is_some_and(|d| d.contains_key(b"GTS_PDFXVersion"));
                let metadata = info.map(|d| parse_metadata(&d)).unwrap_or_default();
                let pages_ref = root.get_ref(PAGES).ok_or(XRefError::Unknown)?;
                let has_ocgs = root.get::<Dict<'_>>(OCPROPERTIES).is_some();

                if let Some(decryptor) = &mut decryptor
                    && let Some(metadata_ref) = root.get_ref(METADATA)
                {
                    decryptor.set_metadata_id(metadata_ref.into());
                }

                let version = root
                    .get::<Name<'_>>(VERSION)
                    .and_then(|v| PdfVersion::from_bytes(v.deref()));

                let td = TrailerData {
                    pages_ref: pages_ref.into(),
                    root_ref: root_ref.map(Into::into).unwrap_or_default(),
                    version,
                };

                (td, has_ocgs, metadata)
            }
            XRefInput::RootRef(root_ref) => {
                let root = xref.get::<Dict<'_>>(root_ref).ok_or(XRefError::Unknown)?;
                let pages_ref = root.get_ref(PAGES).ok_or(XRefError::Unknown)?;

                let td = TrailerData {
                    pages_ref: pages_ref.into(),
                    root_ref,
                    version: None,
                };

                (td, false, Metadata::default())
            }
        };

        match &mut xref.0 {
            Inner::Dummy => unreachable!(),
            Inner::Some(r) => {
                let mutable = Arc::make_mut(r);
                mutable.trailer_data = trailer_data;
                mutable.decryptor = decryptor.map(Arc::new);
                mutable.has_ocgs = has_ocgs;
                mutable.metadata = Arc::new(metadata);
                if info_claims_print {
                    mutable.print_file = Arc::new(OnceLock::from(true));
                }
            }
        }

        Ok(xref)
    }

    pub(crate) fn dummy() -> &'static XRef<'static> {
        &DUMMY_XREF
    }

    /// An xref over the objects of a file found by their `N G obj` headers,
    /// as a reader that cannot rely on the cross-reference data finds them:
    /// every header is an object, and of several with the same number the last
    /// in the file is the one a reference names. Generations are not
    /// compared. Object streams are found by their dictionary and their
    /// members registered when the first object is asked for
    /// ([`Self::counters`] holds the limits of that). There is no trailer, no
    /// catalog and no encryption: see [`Self::with_decryptor`].
    pub(crate) fn for_walk(data: PdfData<'d>, headers: &[Header]) -> Self {
        let mut xref_map = XrefMap::default();
        for h in headers {
            xref_map.insert(
                ObjectIdentifier::new(h.id.obj_number, 0),
                EntryType::Walked(h.body, h.id.gen_number),
            );
        }
        let pending = object_stream_candidates(data.as_ref(), headers);
        Self(Inner::Some(Arc::new(SomeRepr {
            data: Arc::new(Data::new(data)),
            map: Arc::new(RwLock::new(MapRepr {
                xref_map,
                repaired: true,
                completed: false,
                pending,
            })),
            decryptor: None,
            has_ocgs: false,
            metadata: Arc::new(Metadata::default()),
            trailer_data: TrailerData::dummy(),
            keying: Keying::default(),
            counters: Arc::new(Counters::new()),
            walked: true,
            starts: Arc::default(),
            print_file: Arc::default(),
        })))
    }

    /// This xref reading the file with `decryptor`, before any object is
    /// read: its own counters and cache of object streams.
    pub(crate) fn with_decryptor(&self, decryptor: Option<Decryptor>) -> Self {
        let Inner::Some(r) = &self.0 else {
            return self.clone();
        };
        let mut repr = (**r).clone();
        let locked = r.map.get();
        repr.data = Arc::new(Data::new(r.data.get().clone()));
        repr.map = Arc::new(RwLock::new(MapRepr {
            xref_map: locked.xref_map.clone(),
            repaired: locked.repaired,
            completed: locked.completed,
            pending: locked.pending.clone(),
        }));
        repr.decryptor = decryptor.map(Arc::new);
        repr.counters = Arc::new(Counters::new());
        Self(Inner::Some(Arc::new(repr)))
    }

    /// Notes that a literal string had a line end read as an LF that is not
    /// one (see [`Counters::take_eol_changed`]).
    pub(crate) fn note_eol_changed(&self) {
        if let Inner::Some(r) = &self.0 {
            r.counters.note_eol_changed();
        }
    }

    /// What the readers of this document count and are limited by.
    pub fn counters(&self) -> &Counters {
        match &self.0 {
            Inner::Dummy => &DUMMY_COUNTERS,
            Inner::Some(r) => &r.counters,
        }
    }

    /// Where the streams of the file end.
    pub(crate) fn end_marks(&self) -> Option<&Arc<EndMarks>> {
        match &self.0 {
            Inner::Dummy => None,
            Inner::Some(r) => Some(r.data.end_marks()),
        }
    }

    /// The pieces the file arrives in, when it does.
    pub fn sparse(&self) -> Option<&Sparse> {
        match &self.0 {
            Inner::Dummy => None,
            Inner::Some(r) => r.data.get().sparse(),
        }
    }

    /// The bytes of the file.
    pub fn bytes(&self) -> &[u8] {
        match &self.0 {
            Inner::Dummy => &[],
            Inner::Some(r) => r.data.get().as_ref(),
        }
    }

    /// Reads the object whose body begins at `header.body`, with the key of
    /// the header's own number and generation, and where the reading ended.
    /// For an object that does not read, that is how far the readers got
    /// before they gave up (a string left open runs to the end of the file).
    /// Bytes read are not counted: the caller walks the file once. The last
    /// two values are whether a value nested past
    /// `MAX_OBJECT_NESTING_DEPTH` was passed over in this object, and how the
    /// end of its stream was found.
    pub fn read_at(&self, header: &Header) -> (Option<Object<'_>>, usize, bool, StreamEnding) {
        let bytes = self.bytes();
        let mut r = Reader::new(bytes);
        r.jump(header.body);
        r.skip_white_spaces_and_comments();
        // The numbers of the next header are not the body of an object that
        // has none.
        if header_ahead(bytes, r.offset()) {
            return (None, r.offset(), false, StreamEnding::Declared);
        }
        let mut ctx = ReaderContext::new(self, false);
        ctx.set_obj_number(header.id);
        ctx.parent_chain_push(header.id);
        let object = r.read_indirect::<Object<'_>>(&ctx);
        let end = match object {
            Some(_) => r.offset(),
            None => r.reach_in(bytes).max(header.body),
        };
        (object, end, r.depth_cut, r.stream_ending)
    }

    /// Whether the file is read with a key.
    pub(crate) fn is_encrypted(&self) -> bool {
        matches!(&self.0, Inner::Some(r) if r.decryptor.is_some())
    }

    /// The stream whose dictionary ends with the `>>` at `close` of `data` and
    /// starts at `floor` at the earliest: the stream, where it starts, where to
    /// look for the next and where its data ends. `data` is the file, or an
    /// object stream decoded. It is read as [`Stream`] reads one that is no
    /// object of its own. The dictionary is searched for backwards, and
    /// `charge` is told the bytes each try reads.
    pub(crate) fn written_at<'a, E>(
        &'a self,
        data: &'a [u8],
        floor: usize,
        close: usize,
        charge: &mut dyn FnMut(usize) -> Result<(), E>,
    ) -> Result<Option<(Stream<'a>, usize, usize, usize)>, E> {
        let mut r = Reader::new(data);
        r.jump(close + 2);
        r.skip_white_spaces_and_comments();
        if forward_keyword(&mut r).is_none() {
            return Ok(None);
        }
        let keyword_end = r.offset();
        let ctx = ReaderContext::new(self, false);
        let mut to = close;
        while let Some(at) = data
            .get(floor..to)
            .and_then(|part| memchr::memmem::rfind(part, b"<<"))
        {
            let start = floor + at;
            // One byte less, so that `<<<` is tried at both places.
            to = start + 1;
            let mut r = Reader::new(data);
            r.jump(start);
            let dict = r.read_with_context::<Dict<'_>>(&ctx);
            charge(r.offset().max(r.reach_in(data)).max(close) - start)?;
            if dict.is_none() || r.offset() != close + 2 {
                continue;
            }
            r.jump(start);
            let Some(stream) = r.read_with_context::<Stream<'_>>(&ctx) else {
                return Ok(None);
            };
            // One that does not end where it says may hold others.
            let next = match r.stream_ending {
                StreamEnding::Declared => r.offset(),
                _ => keyword_end,
            };
            return Ok(Some((stream, start, next, r.offset())));
        }
        Ok(None)
    }

    /// The entries of the dictionary of an object that does not read, up to
    /// where it stops reading (see [`Self::read_at`]): an object left open
    /// still shows the keys before the damage.
    pub(crate) fn salvage_at(&self, header: &Header) -> Option<Dict<'_>> {
        let mut r = Reader::new(self.bytes());
        r.jump(header.body);
        r.skip_white_spaces_and_comments();
        if r.peek_bytes(2) != Some(b"<<") {
            return None;
        }
        let mut ctx = ReaderContext::new(self, false);
        ctx.set_obj_number(header.id);
        ctx.parent_chain_push(header.id);
        Dict::read_partial(&mut r, &ctx)
    }

    /// Registers the members of the object streams of a walked file, once:
    /// each stream is read and decoded within the room the counters hold, and
    /// a member is the object of its number unless a definition later in the
    /// file has it. A stream that does not read, does not decode, or does not
    /// have the header of an object stream holds no member.
    fn register_members(&self, repr: &SomeRepr<'d>) {
        if repr.map.get().pending.is_empty() {
            return;
        }
        let pending = {
            let mut locked = repr.map.put();
            core::mem::take(&mut locked.pending)
        };
        if pending.is_empty() {
            return;
        }
        let counters = &repr.counters;
        let (before, allowed) = (counters.parsed(), counters.room());
        for stream in pending {
            // Every object stream of a crafted file can run to the end of it,
            // so the reading stops once it has parsed as much as it may decode.
            if counters.parsed().saturating_sub(before) >= allowed {
                counters.set_unread();
                break;
            }
            self.register_stream(repr, stream);
        }
    }

    fn register_stream(&self, repr: &SomeRepr<'d>, pending: PendingStream) {
        let counters = &repr.counters;
        let mut ctx = ReaderContext::new(self, false);
        ctx.set_obj_number(pending.id);
        ctx.parent_chain_push(pending.id);
        let mut r = Reader::new(repr.data.get().as_ref());
        r.jump(pending.body);
        r.skip_white_spaces_and_comments();
        let Some(stream) = r.read_indirect::<Stream<'_>>(&ctx) else {
            counters.add_parsed(r.offset().saturating_sub(pending.body) as u64);
            return;
        };
        counters.add_parsed(r.offset().saturating_sub(pending.body) as u64);
        let cap = counters.room().min(counters.max_decoded());
        let decoded = stream.decode_bounded(cap, false);
        if decoded.truncated {
            // What was decoded before the cut was work done: charged.
            counters.add_parsed(cap);
            counters.set_unread();
            return;
        }
        if decoded.failed || decoded.unknown_filter {
            return;
        }
        let bytes = decoded.data;
        counters.take_room(bytes.len() as u64);
        counters.add_parsed(bytes.len() as u64);
        let (Some(count), Some(first)) =
            (stream.dict().get::<i64>(N), stream.dict().get::<i64>(FIRST))
        else {
            return;
        };
        if !is_object_stream(stream.dict(), count, first, &bytes) {
            return;
        }
        let limit = usize::try_from(counters.entries()).unwrap_or(usize::MAX);
        let members = ObjectStream::from_decoded(&stream, bytes, limit);
        let mut locked = repr.map.put();
        let mut added = 0u64;
        for (index, (number, range)) in members.members.iter().enumerate() {
            if range.is_none() {
                continue;
            }
            let id = ObjectIdentifier::new(*number, 0);
            let later = matches!(
                locked.xref_map.get(&id),
                Some(EntryType::Walked(body, _)) if *body > pending.body
            );
            if later {
                continue;
            }
            if added >= counters.entries() && !locked.xref_map.contains_key(&id) {
                break;
            }
            added += 1;
            locked.xref_map.insert(
                id,
                EntryType::ObjStream(pending.id.obj_number, index as u32),
            );
        }
        drop(locked);
        repr.data
            .insert_object_stream(ObjectIdentifier::new(pending.id.obj_number, 0), members);
    }

    pub(crate) fn len(&self) -> usize {
        match &self.0 {
            Inner::Dummy => 0,
            Inner::Some(r) => r.map.get().xref_map.len(),
        }
    }

    pub(crate) fn trailer_data(&self) -> &TrailerData {
        match &self.0 {
            Inner::Dummy => unreachable!(),
            Inner::Some(r) => &r.trailer_data,
        }
    }

    pub(crate) fn metadata(&self) -> &Metadata {
        match &self.0 {
            Inner::Dummy => unreachable!(),
            Inner::Some(r) => &r.metadata,
        }
    }

    /// Return the object ID of the root dictionary.
    pub fn root_id(&self) -> ObjectIdentifier {
        self.trailer_data().root_ref
    }

    /// Whether the file says it is made for print: PDF/X (ISO 15930), by the
    /// version key in its information dictionary or its XMP metadata. An output
    /// intent alone is no such claim.
    #[cfg(feature = "pdf-pages")]
    pub fn is_print_file(&self) -> bool {
        let Inner::Some(r) = &self.0 else {
            return false;
        };
        *r.print_file.get_or_init(|| {
            const KEY: &[u8] = b":GTS_PDFXVersion";
            self.get::<Dict<'_>>(self.root_id())
                .and_then(|root| root.get::<Stream<'_>>(METADATA))
                .and_then(|xmp| {
                    let xmp = xmp.decoded_data().ok()?;
                    Some(xmp.windows(KEY.len()).any(|at| at == KEY))
                })
                .unwrap_or(false)
        })
    }

    /// Whether the PDF has optional content groups.
    pub fn has_optional_content_groups(&self) -> bool {
        match &self.0 {
            Inner::Dummy => false,
            Inner::Some(r) => r.has_ocgs,
        }
    }

    pub(crate) fn objects(&self) -> impl IntoIterator<Item = Object<'_>> + '_ {
        match &self.0 {
            Inner::Dummy => unimplemented!(),
            Inner::Some(r) => {
                let locked = r.map.get();
                let mut elements = locked
                    .xref_map
                    .iter()
                    .map(|(id, e)| {
                        let offset = match e {
                            EntryType::Normal(o) | EntryType::Walked(o, _) => (*o, 0),
                            EntryType::ObjStream(id, index) => {
                                if let Some(
                                    EntryType::Normal(offset) | EntryType::Walked(offset, _),
                                ) = locked.xref_map.get(&ObjectIdentifier::new(*id, 0))
                                {
                                    (*offset, *index)
                                } else {
                                    (usize::MAX, 0)
                                }
                            }
                        };

                        (*id, offset)
                    })
                    .collect::<Vec<_>>();

                elements.sort_by_key(|e1| e1.1);

                let mut iter = elements.into_iter();

                iter::from_fn(move || {
                    for next in iter.by_ref() {
                        if let Some(obj) = self.get_with(next.0, &ReaderContext::new(self, false)) {
                            return Some(obj);
                        } else {
                            continue;
                        }
                    }

                    None
                })
            }
        }
    }

    pub(crate) fn repair(&self) {
        let Inner::Some(r) = &self.0 else {
            unreachable!();
        };

        let mut locked = r.map.put();
        if locked.repaired {
            return;
        }

        let (xref_map, _, cut) = fallback_xref_map(r.data.get(), &r.keying);
        if cut {
            r.counters.note_rebuild_cut();
        }
        locked.xref_map = xref_map;
        locked.repaired = true;
    }

    /// Adds the objects the file has and the table lacks, as when a chain of
    /// sections is cut. Nothing the table has changes. Done once; true if it
    /// added any.
    pub(crate) fn complete(&self) -> bool {
        let Inner::Some(r) = &self.0 else {
            return false;
        };
        if self.sparse().is_some() {
            return false;
        }

        let mut locked = r.map.put();
        // A rebuilt table has them already.
        if locked.repaired || std::mem::replace(&mut locked.completed, true) {
            return false;
        }

        let (xref_map, _, cut) = fallback_xref_map(r.data.get(), &r.keying);
        if cut {
            r.counters.note_rebuild_cut();
        }
        let before = locked.xref_map.len();
        for (id, entry) in xref_map {
            locked.xref_map.entry(id).or_insert(entry);
        }
        locked.xref_map.len() > before
    }

    #[inline]
    pub(crate) fn needs_decryption(&self, ctx: &ReaderContext<'_>) -> bool {
        match &self.0 {
            Inner::Dummy => false,
            Inner::Some(r) => {
                r.decryptor.is_some() && !ctx.in_content_stream() && !ctx.in_object_stream()
            }
        }
    }

    /// Whether the document says its metadata streams are not encrypted.
    pub(crate) fn leaves_metadata_clear(&self) -> bool {
        match &self.0 {
            Inner::Dummy => false,
            Inner::Some(r) => r
                .decryptor
                .as_ref()
                .is_some_and(|decryptor| decryptor.leaves_metadata_clear()),
        }
    }

    /// Whether the document has a crypt filter `name` with a method not known.
    pub(crate) fn leaves_closed(&self, name: &[u8]) -> bool {
        match &self.0 {
            Inner::Dummy => false,
            Inner::Some(r) => r
                .decryptor
                .as_ref()
                .is_some_and(|decryptor| decryptor.leaves_closed(name)),
        }
    }

    #[inline]
    pub(crate) fn decrypt(
        &self,
        id: ObjectIdentifier,
        data: &[u8],
        target: DecryptionTarget<'_>,
    ) -> Option<Vec<u8>> {
        match &self.0 {
            Inner::Dummy => Some(data.to_vec()),
            Inner::Some(r) => match &r.decryptor {
                Some(decryptor) => decryptor.decrypt(id, data, target),
                None => Some(data.to_vec()),
            },
        }
    }

    /// The object that the object `id` is a reference to, when its body is
    /// `N G R` and no more: a file may chain references that way.
    pub(crate) fn indirect_target(&self, id: ObjectIdentifier) -> Option<ObjRef> {
        let Inner::Some(repr) = &self.0 else {
            return None;
        };
        let id = if repr.walked {
            self.register_members(repr);
            ObjectIdentifier::new(id.obj_number, 0)
        } else {
            id
        };
        let at = match *repr.map.get().xref_map.get(&id)? {
            EntryType::Normal(offset) | EntryType::Walked(offset, _) => offset,
            EntryType::ObjStream(..) => return None,
        };
        let mut r = Reader::new(repr.data.get().as_ref());
        r.jump(at);
        r.skip_white_spaces_and_comments();
        // The header of a regular entry is `N G obj`, passed over.
        if r.clone()
            .read_without_context::<ObjectIdentifier>()
            .is_some()
        {
            r.read_without_context::<ObjectIdentifier>()?;
            r.skip_white_spaces_and_comments();
        }
        r.read_without_context::<ObjRef>()
    }

    /// Return the object with the given identifier.
    #[allow(private_bounds)]
    pub fn get<'a, T>(&'a self, id: ObjectIdentifier) -> Option<T>
    where
        T: ObjectLike<'a>,
    {
        let ctx = ReaderContext::new(self, false);
        self.get_with(id, &ctx)
    }

    #[allow(private_bounds)]
    pub(crate) fn get_with<'a, T>(
        &'a self,
        id: ObjectIdentifier,
        ctx: &ReaderContext<'a>,
    ) -> Option<T>
    where
        T: ObjectLike<'a>,
    {
        let mut found = None::<T>;
        self.find(id, ctx, &mut found);
        found
    }

    /// Read the object `id` into `out`. `false`, with `out` empty, when there
    /// is none of its type.
    fn find<'a>(
        &'a self,
        id: ObjectIdentifier,
        ctx: &ReaderContext<'a>,
        out: &mut dyn Slot<'a>,
    ) -> bool {
        let Inner::Some(repr) = &self.0 else {
            return false;
        };
        let Some(_reading) = repr.counters.enter() else {
            return false;
        };

        // A walked file's objects are known by number alone.
        let id = if repr.walked {
            self.register_members(repr);
            ObjectIdentifier::new(id.obj_number, 0)
        } else {
            id
        };

        // The flag must describe the map this entry came from.
        let (entry, was_repaired) = {
            let locked = repr.map.get();
            let Some(&entry) = locked.xref_map.get(&id) else {
                return false;
            };
            (entry, locked.repaired)
        };

        let caller_ctx = ctx;
        let mut ctx = ctx.clone();
        ctx.set_obj_number(id);
        ctx.set_in_content_stream(false);

        match entry {
            EntryType::Walked(body, generation) => {
                let mut r = Reader::new(repr.data.get().as_ref());
                if ctx.parent_chain_contains(&id) {
                    return false;
                }
                // Decrypted with the key of the generation the header has.
                let own = ObjectIdentifier::new(id.obj_number, generation);
                ctx.set_obj_number(own);
                ctx.parent_chain_push(id);
                ctx.set_in_object_stream(false);
                r.jump(body);
                r.skip_white_spaces_and_comments();
                if header_ahead(repr.data.get().as_ref(), r.offset()) {
                    return false;
                }
                let found = out.fill(&mut r, &ctx, true);
                repr.counters
                    .add_followed(r.offset().saturating_sub(body) as u64);
                found
            }
            EntryType::Normal(offset) => {
                ctx.set_in_object_stream(false);
                let sparse = repr.data.get().sparse();
                let (data, at) = match sparse {
                    None => (repr.data.get().as_ref(), offset),
                    Some(sparse) => {
                        let end = repr.next_start(offset, sparse.size());
                        let Some(data) = sparse.range(offset, end) else {
                            return false;
                        };
                        (data, 0)
                    }
                };
                let misses = sparse.map(Sparse::misses);
                let mut r = Reader::new(data);
                r.jump(at);
                // The offset may point before the header, on a line end: pdf.js
                // reads on to it.
                r.skip_white_spaces_and_comments();

                let mut body = r.clone();
                if body.read_without_context::<ObjectIdentifier>() == Some(id) {
                    if !ctx.parent_chain_contains(&id) {
                        ctx.parent_chain_push(id);
                        body.skip_white_spaces_and_comments();
                        let start = body.offset();
                        let found = out.fill(&mut body, &ctx, true);
                        repr.counters
                            .add_parsed(body.offset().saturating_sub(start) as u64);
                        // Something the reading asked for is not there: what
                        // it made of the object is not the file's.
                        if misses != sparse.map(Sparse::misses) {
                            out.clear();
                            return false;
                        }
                        if found {
                            // A stream whose end is not where it says may go
                            // on past what was read.
                            if let Some(sparse) = sparse
                                && body.stream_ending != StreamEnding::Declared
                            {
                                sparse.set_needs_whole();
                                out.clear();
                                return false;
                            }
                            return true;
                        }
                    }
                    // A valid object of another type needs no repair.
                    let start = r.offset();
                    let valid = r.skip::<IndirectObject<Object<'_>>>(false).is_some();
                    repr.counters
                        .add_parsed(r.offset().saturating_sub(start) as u64);
                    if valid {
                        return false;
                    }
                }

                self.repair_and_find(id, caller_ctx, was_repaired, out)
            }
            EntryType::ObjStream(obj_stram_gen_num, index) => {
                let obj_stream_id = ObjectIdentifier::new(obj_stram_gen_num, 0);

                if obj_stream_id == id || ctx.parent_chain_contains(&id) {
                    return false;
                }

                if !matches!(
                    repr.map.get().xref_map.get(&obj_stream_id),
                    Some(EntryType::Normal(_) | EntryType::Walked(..))
                ) {
                    return false;
                }

                ctx.parent_chain_push(id);

                let Some(object_stream) = repr.data.object_stream(obj_stream_id, &ctx) else {
                    return false;
                };

                if object_stream.obj_number(index) == Some(id.obj_number) {
                    return object_stream.read(index, &ctx, out);
                }

                self.repair_and_find(id, caller_ctx, was_repaired, out)
            }
        }
    }

    fn repair_and_find<'a>(
        &'a self,
        id: ObjectIdentifier,
        ctx: &ReaderContext<'a>,
        was_repaired: bool,
        out: &mut dyn Slot<'a>,
    ) -> bool {
        if let Some(sparse) = self.sparse() {
            // The rebuild reads the whole file.
            sparse.set_needs_whole();
            false
        } else if was_repaired {
            false
        } else {
            self.repair();

            self.find(id, ctx, out)
        }
    }
}

impl SomeRepr<'_> {
    /// Where the next object after `offset` starts, or `size`.
    fn next_start(&self, offset: usize, size: usize) -> usize {
        let starts = self.starts.get_or_init(|| {
            let mut starts: Vec<usize> = self
                .map
                .get()
                .xref_map
                .values()
                .filter_map(|entry| match *entry {
                    EntryType::Normal(offset) => Some(offset),
                    _ => None,
                })
                .collect();
            starts.sort_unstable();
            starts
        });
        let next = starts.partition_point(|&start| start <= offset);
        starts.get(next).copied().unwrap_or(size)
    }
}

/// Where a lookup puts the object it found, read as the type asked for. The
/// lookup is compiled once, and this for each type.
trait Slot<'a> {
    /// Read the object at `r`, the body of an indirect object if `indirect`.
    fn fill(&mut self, r: &mut Reader<'a>, ctx: &ReaderContext<'a>, indirect: bool) -> bool;

    /// Drops what [`Self::fill`] read.
    fn clear(&mut self);
}

impl<'a, T: ObjectLike<'a>> Slot<'a> for Option<T> {
    fn fill(&mut self, r: &mut Reader<'a>, ctx: &ReaderContext<'a>, indirect: bool) -> bool {
        *self = if indirect {
            r.read_indirect::<T>(ctx)
        } else {
            r.read_with_context::<T>(ctx)
        };
        self.is_some()
    }

    fn clear(&mut self) {
        *self = None;
    }
}

#[derive(Debug, Copy, Clone)]
pub(crate) enum XRefInput<'a> {
    TrailerDictData(&'a [u8]),
    RootRef(ObjectIdentifier),
}

pub(crate) fn find_last_xref_pos(data: &[u8]) -> Option<usize> {
    let needle = b"startxref";
    let pos = findr_needle(data, needle)?;
    let mut finder = Reader::new(data);
    finder.jump(pos);
    finder.forward_tag(needle)?;
    finder.skip_white_spaces_and_comments();
    finder.read_without_context::<i32>()?.try_into().ok()
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum EntryType {
    Normal(usize),
    /// An object found by its header ([`XRef::for_walk`]): where its body
    /// begins and its generation. The map is keyed by object number alone.
    Walked(usize, i32),
    ObjStream(u32, u32),
}

type XrefMap = FxHashMap<ObjectIdentifier, EntryType>;

/// An object stream of a walked file that is read when the first object is
/// asked for.
#[derive(Debug, Clone, Copy)]
struct PendingStream {
    id: ObjectIdentifier,
    body: usize,
}

#[derive(Debug)]
struct MapRepr {
    xref_map: XrefMap,
    repaired: bool,
    /// [`XRef::complete`] has run.
    completed: bool,
    /// Object streams of a walked file whose members are not registered yet.
    pending: Vec<PendingStream>,
}

#[derive(Debug, Copy, Clone)]
pub(crate) struct TrailerData {
    pub(crate) pages_ref: ObjectIdentifier,
    pub(crate) root_ref: ObjectIdentifier,
    pub(crate) version: Option<PdfVersion>,
}

impl TrailerData {
    pub(crate) fn dummy() -> Self {
        Self {
            pages_ref: ObjectIdentifier::new(0, 0),
            root_ref: ObjectIdentifier::new(0, 0),
            version: None,
        }
    }
}

#[derive(Debug, Clone)]
struct SomeRepr<'d> {
    data: Arc<Data<'d>>,
    map: Arc<RwLock<MapRepr>>,
    metadata: Arc<Metadata>,
    decryptor: Option<Arc<Decryptor>>,
    has_ocgs: bool,
    keying: Keying,
    trailer_data: TrailerData,
    counters: Arc<Counters>,
    /// The map is a walked file's: see [`XRef::for_walk`].
    walked: bool,
    /// The offsets of the objects in order, made for a file in pieces.
    starts: Arc<OnceLock<Vec<usize>>>,
    /// See `XRef::is_print_file`, which drawing alone asks.
    #[cfg_attr(not(feature = "pdf-pages"), allow(dead_code))]
    print_file: Arc<OnceLock<bool>>,
}

#[derive(Debug, Clone)]
enum Inner<'d> {
    Dummy,
    Some(Arc<SomeRepr<'d>>),
}

#[derive(Debug)]
struct XRefEntry {
    offset: usize,
    gen_number: i32,
    used: bool,
}

impl XRefEntry {
    pub(crate) fn read(data: &[u8]) -> Option<Self> {
        #[inline(always)]
        fn parse_u32(data: &[u8]) -> Option<u32> {
            let mut accum = 0_u32;

            for byte in data {
                accum = accum.checked_mul(10)?;

                match *byte {
                    b'0'..=b'9' => accum = accum.checked_add((*byte - b'0') as u32)?,
                    _ => return None,
                }
            }

            Some(accum)
        }

        let offset = parse_u32(&data[0..10])? as usize;
        let gen_number = i32::try_from(parse_u32(&data[11..16])?).ok()?;

        let used = data[17] == b'n';

        Some(Self {
            offset,
            gen_number,
            used,
        })
    }
}

#[cfg(test)]
fn populate_xref_impl<'a>(data: &'a [u8], pos: usize, xref_map: &mut XrefMap) -> Option<&'a [u8]> {
    let visited = &mut Visited::new(u64::MAX);
    populate_xref_impl_inner(Source::Whole(data), pos, xref_map, visited)
}

const MAX_XREF_CHAIN_DEPTH: usize = 256;

struct Visited {
    /// Where the sections read start.
    sections: BTreeSet<usize>,
    /// Where the header of each `/XRefStm` stream ends.
    hybrid: BTreeSet<usize>,
    /// What the cross-reference streams may still decode to, in all.
    room: u64,
    /// The most objects the table may hold.
    max_objects: usize,
}

/// About what an object takes in the table. At 256 MiB that gives the most
/// objects of ISO 32000-1, annex C.
const TABLE_BYTES_PER_OBJECT: u64 = 32;

impl Visited {
    /// The streams of the table are held to what one stream may decode to, in
    /// all. A table past that, or past `max_objects`, is as a damaged one: it
    /// is rebuilt.
    fn new(max_decoded: u64) -> Self {
        Self {
            sections: BTreeSet::new(),
            hybrid: BTreeSet::new(),
            room: max_decoded,
            max_objects: max_objects(max_decoded),
        }
    }
}

/// The most objects a table may name when one stream may decode to
/// `max_decoded` bytes: what the table takes in memory is held to as much.
fn max_objects(max_decoded: u64) -> usize {
    usize::try_from(max_decoded / TABLE_BYTES_PER_OBJECT).unwrap_or(usize::MAX)
}

fn populate_xref_impl_inner<'a>(
    source: Source<'a>,
    pos: usize,
    xref_map: &mut XrefMap,
    visited: &mut Visited,
) -> Option<&'a [u8]> {
    if !visited.sections.insert(pos) {
        return None;
    }

    if visited.sections.len() > MAX_XREF_CHAIN_DEPTH {
        return None;
    }

    let (data, at) = source.section(pos)?;
    let mut reader = Reader::new(data);
    reader.jump(at);
    // In case the position points to before the object number of a xref stream.
    reader.skip_white_spaces_and_comments();

    let mut r2 = reader.clone();
    if reader
        .clone()
        .read_without_context::<ObjectIdentifier>()
        .is_some()
    {
        populate_from_xref_stream(source, &mut r2, xref_map, visited, true)
    } else {
        populate_from_xref_table(source, &mut r2, xref_map, visited)
    }
}

pub(super) struct SubsectionHeader {
    pub(super) start: u32,
    pub(super) num_entries: u32,
}

impl Readable<'_> for SubsectionHeader {
    fn read(r: &mut Reader<'_>, _: &ReaderContext<'_>) -> Option<Self> {
        r.skip_white_spaces();
        let start = r.read_without_context::<u32>()?;
        r.skip_white_spaces();
        let num_entries = r.read_without_context::<u32>()?;
        r.skip_white_spaces();

        Some(Self { start, num_entries })
    }
}

fn populate_from_xref_table<'a>(
    source: Source<'a>,
    reader: &mut Reader<'a>,
    insert_map: &mut XrefMap,
    visited: &mut Visited,
) -> Option<&'a [u8]> {
    let trailer = {
        let mut reader = reader.clone();
        read_xref_table_trailer(&mut reader, &ReaderContext::dummy())?
    };

    reader.skip_white_spaces();
    reader.forward_tag(b"xref")?;
    reader.skip_white_spaces();

    let mut max_obj = 0;

    let hybrid = match trailer.get::<i32>(XREF_STM) {
        None => None,
        Some(pos) => {
            let pos = pos as usize;
            let (data, at) = source.section(pos)?;
            let mut stm = Reader::new(data);
            stm.jump(at);
            stm.skip_white_spaces_and_comments();
            let mut header = stm.clone();
            let is_stream = header.read_without_context::<ObjectIdentifier>().is_some();
            // Taken before `/Prev` is followed: of several sections that name
            // one stream, the newest has the last word, so only it reads the
            // stream.
            let end = header.offset().wrapping_sub(at).wrapping_add(pos);
            let read = !is_stream || visited.hybrid.insert(end);
            Some((pos, is_stream.then_some(stm), read))
        }
    };

    if let Some(prev) = trailer.get::<i32>(PREV) {
        populate_xref_impl_inner(source, prev as usize, insert_map, visited)?;
    }

    // In hybrid files, `XRefStm` entries override `Prev` ones.
    match hybrid {
        // It supplements the table: its own `/Prev` is not followed.
        Some((_, Some(mut stm), true)) => {
            populate_from_xref_stream(source, &mut stm, insert_map, visited, false)?;
        }
        Some((pos, None, _)) => {
            populate_xref_impl_inner(source, pos, insert_map, visited)?;
        }
        _ => {}
    }

    while let Some(header) = reader.read_without_context::<SubsectionHeader>() {
        reader.skip_white_spaces();

        let start = header.start;
        let end = start.checked_add(header.num_entries)?;

        for obj_number in start..end {
            max_obj = max(max_obj, obj_number);
            let bytes = reader.read_bytes(XREF_ENTRY_LEN)?;
            let entry = XRefEntry::read(bytes)?;

            // Entries beyond `Size` are not ignored.
            if entry.used {
                insert_map.insert(
                    ObjectIdentifier::new(obj_number, entry.gen_number),
                    EntryType::Normal(entry.offset),
                );
            }
        }
    }

    Some(trailer.data())
}

fn populate_from_xref_stream<'a>(
    source: Source<'a>,
    reader: &mut Reader<'a>,
    insert_map: &mut XrefMap,
    visited: &mut Visited,
    follow_prev: bool,
) -> Option<&'a [u8]> {
    let stream = reader
        .read_with_context::<IndirectObject<Stream<'_>>>(&ReaderContext::dummy())?
        .get();

    if follow_prev && let Some(prev) = stream.dict().get::<i32>(PREV) {
        populate_xref_impl_inner(source, prev as usize, insert_map, visited)?;
    }

    let size = stream.dict().get::<u32>(SIZE)?;

    let widths = stream.dict().get::<[u8; 3]>(W)?;

    if widths[1] == 0 || widths[1] > size_of::<u64>() as u8 {
        return None;
    }

    let decoded = stream.decode_bounded(visited.room, false);
    if decoded.truncated {
        return None;
    }
    visited.room = visited.room.saturating_sub(decoded.data.len() as u64);
    let mut xref_reader = Reader::new(&decoded.data);

    if let Some(arr) = stream.dict().get::<Array<'_>>(INDEX) {
        let iter = arr.iter::<(u32, u32)>();

        for (start, num_elements) in iter {
            xref_stream_subsection(
                &mut xref_reader,
                start,
                num_elements,
                widths,
                insert_map,
                visited.max_objects,
            )?;
        }
    } else {
        xref_stream_subsection(
            &mut xref_reader,
            0,
            size,
            widths,
            insert_map,
            visited.max_objects,
        )?;
    }

    Some(stream.dict().data())
}

fn xref_stream_num(data: &[u8]) -> Option<u32> {
    data.iter().try_fold(0_u32, |num, &byte| {
        num.checked_mul(256)?.checked_add(u32::from(byte))
    })
}

fn xref_stream_subsection<'a>(
    xref_reader: &mut Reader<'a>,
    start: u32,
    num_elements: u32,
    [f1_len, f2_len, f3_len]: [u8; 3],
    insert_map: &mut XrefMap,
    max_objects: usize,
) -> Option<()> {
    for i in 0..num_elements {
        if insert_map.len() > max_objects {
            return None;
        }
        let f_type = if f1_len == 0 {
            1
        } else {
            xref_stream_num(xref_reader.read_bytes(f1_len as usize)?)?
        };

        let obj_number = start.checked_add(i)?;

        match f_type {
            0 => {
                xref_reader.skip_bytes(f2_len as usize + f3_len as usize)?;
            }
            1 => {
                let offset = if f2_len > 0 {
                    let data = xref_reader.read_bytes(f2_len as usize)?;
                    xref_stream_num(data)?
                } else {
                    0
                };

                let gen_number = if f3_len > 0 {
                    let data = xref_reader.read_bytes(f3_len as usize)?;
                    xref_stream_num(data)?
                } else {
                    0
                };

                insert_map.insert(
                    ObjectIdentifier::new(obj_number, gen_number as i32),
                    EntryType::Normal(offset as usize),
                );
            }
            2 => {
                let obj_stream_number = {
                    let data = xref_reader.read_bytes(f2_len as usize)?;
                    xref_stream_num(data)?
                };
                let gen_number = 0;
                let index = if f3_len > 0 {
                    let data = xref_reader.read_bytes(f3_len as usize)?;
                    xref_stream_num(data)?
                } else {
                    0
                };

                insert_map.insert(
                    ObjectIdentifier::new(obj_number, gen_number),
                    EntryType::ObjStream(obj_stream_number, index),
                );
            }
            _ => {
                return None;
            }
        }
    }

    Some(())
}

fn read_xref_table_trailer<'a>(
    reader: &mut Reader<'a>,
    ctx: &ReaderContext<'a>,
) -> Option<Dict<'a>> {
    reader.skip_white_spaces();
    reader.forward_tag(b"xref")?;
    reader.skip_white_spaces();

    while let Some(header) = reader.read_without_context::<SubsectionHeader>() {
        let len = XREF_ENTRY_LEN.checked_mul(header.num_entries as usize)?;
        reader.jump(reader.offset().checked_add(len)?);
    }

    reader.skip_white_spaces_and_comments();
    reader.forward_tag(b"trailer")?;
    reader.skip_white_spaces_and_comments();

    reader.read_with_context::<Dict<'_>>(ctx)
}

fn get_decryptor(trailer_dict: &Dict<'_>, password: &[u8]) -> Result<Option<Decryptor>, XRefError> {
    let Some(encryption_dict) = trailer_dict.get::<Dict<'_>>(ENCRYPT) else {
        return Ok(None);
    };

    let id = trailer_dict
        .get::<Array<'_>>(ID)
        .and_then(|a| a.flex_iter().next::<object::String<'_>>())
        .map(|id| id.to_vec())
        .unwrap_or_default();

    match Decryptor::new(&encryption_dict, &id, password) {
        Ok(decryptor) => Ok(Some(decryptor)),
        Err(error) => Decryptor::keyless(&encryption_dict)
            .map(Some)
            .ok_or(XRefError::Encryption(error)),
    }
}

pub(crate) struct ObjectStream {
    data: Vec<u8>,
    members: Vec<(u32, Option<Range<usize>>)>,
}

/// What a member takes in [`ObjectStream::members`], with where it starts
/// while they are read.
const MEMBER_BYTES: u64 =
    (size_of::<(u32, Option<Range<usize>>)>() + size_of::<(usize, usize)>()) as u64;

impl ObjectStream {
    /// Decodes `stream` to at most `max_decoded` bytes and takes what it holds
    /// in memory out of `room`. `None` when it does not decode, or does not fit:
    /// `room` is then 0 if that is what it lacks.
    pub(crate) fn new(stream: &Stream<'_>, max_decoded: u64, room: &mut u64) -> Option<Self> {
        let cap = max_decoded.min(*room);
        let decoded = stream.decode_bounded(cap, false);
        *room -= decoded.data.len() as u64;
        if decoded.truncated || decoded.failed {
            return None;
        }
        let data = decoded.data;

        let limit = usize::try_from(*room / MEMBER_BYTES).unwrap_or(usize::MAX);
        let members =
            Self::read_members(stream.dict(), &data, limit.saturating_add(1)).unwrap_or_default();
        if members.len() > limit {
            *room = 0;
            return None;
        }
        *room -= members.len() as u64 * MEMBER_BYTES;

        Some(Self { data, members })
    }

    /// The object stream `stream` decoded to `data`, with the members that
    /// fit `limit`.
    fn from_decoded(stream: &Stream<'_>, data: Vec<u8>, limit: usize) -> Self {
        let members = Self::read_members(stream.dict(), &data, limit).unwrap_or_default();
        Self { data, members }
    }

    /// The first `limit` objects an object stream with dictionary `dict` that
    /// decodes to `data` holds, as number and where each is in `data`. A
    /// member whose offset does not read, or is the one of another before it,
    /// is left out.
    pub(crate) fn members_of(
        dict: &Dict<'_>,
        data: &[u8],
        limit: usize,
    ) -> Vec<(u32, Range<usize>)> {
        Self::read_members(dict, data, limit)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(number, range)| Some((number, range?)))
            .collect()
    }

    /// The object `number` at `range` of the decoded data of an object stream,
    /// and whether a value nested past `MAX_OBJECT_NESTING_DEPTH` was passed
    /// over in it.
    pub(crate) fn object_in<'a>(
        xref: &'a XRef<'a>,
        data: &'a [u8],
        number: u32,
        range: Range<usize>,
    ) -> (Option<Object<'a>>, bool) {
        let mut ctx = ReaderContext::new(xref, false);
        ctx.set_obj_number(ObjectIdentifier::new(number, 0));
        ctx.set_in_object_stream(true);
        let Some(bytes) = data.get(range) else {
            return (None, false);
        };
        let mut r = Reader::new(bytes);
        let object = r.read_with_context::<Object<'_>>(&ctx);
        (object, r.depth_cut)
    }

    /// The members of the object stream, `limit` of them at most. A header
    /// that ends early (fewer pairs than `/N` says) gives the members before
    /// the end, which are still objects of the file.
    fn read_members(
        dict: &Dict<'_>,
        data: &[u8],
        limit: usize,
    ) -> Option<Vec<(u32, Option<Range<usize>>)>> {
        let num_objects = dict.get::<usize>(N)?;
        let first_offset = dict.get::<usize>(FIRST)?;

        let mut r = Reader::new(data.get(..first_offset)?);
        let mut members = vec![];
        // Where each member starts, and its place in `members`.
        let mut starts = vec![];

        for _ in 0..num_objects.min(limit) {
            r.skip_white_spaces_and_comments();
            let Some(obj_num) = r.read_without_context::<u32>() else {
                break;
            };
            r.skip_white_spaces_and_comments();
            let Some(relative_offset) = r.read_without_context::<usize>() else {
                break;
            };

            if let Some(start) = first_offset
                .checked_add(relative_offset)
                .filter(|&start| start < data.len())
            {
                starts.push((start, members.len()));
            }
            members.push((obj_num, None));
        }

        // A member ends where the next one in the data starts, whatever the
        // order of the header, so no two overlap.
        starts.sort_unstable();
        let mut end = data.len();
        for (i, &(start, index)) in starts.iter().enumerate().rev() {
            if i > 0 && starts[i - 1].0 == start {
                continue;
            }
            let mut r = Reader::new(&data[start..end]);
            r.skip_white_spaces_and_comments();
            if !r.at_end() {
                members[index].1 = Some(start + r.offset()..end);
            }
            end = start;
        }

        Some(members)
    }

    fn obj_number(&self, index: u32) -> Option<u32> {
        Some(self.members.get(index as usize)?.0)
    }

    fn get<'a, T>(&'a self, index: u32, ctx: &ReaderContext<'a>) -> Option<T>
    where
        T: ObjectLike<'a>,
    {
        let mut found = None::<T>;
        self.read(index, ctx, &mut found);
        found
    }

    /// Read the member `index` into `out`, and say whether it was.
    fn read<'a>(&'a self, index: u32, ctx: &ReaderContext<'a>, out: &mut dyn Slot<'a>) -> bool {
        let Some((_, Some(range))) = self.members.get(index as usize).cloned() else {
            return false;
        };
        let mut r = Reader::new(&self.data[range]);

        let mut ctx = ctx.clone();
        ctx.set_in_object_stream(true);

        let found = out.fill(&mut r, &ctx, false);
        // Reading a member is parsing: charged as the file's own objects are.
        ctx.xref().counters().add_followed(r.offset() as u64);
        found
    }
}

static DUMMY_COUNTERS: Counters = Counters::new();

/// The object streams among the objects at `headers`: see
/// [`may_be_object_stream`].
fn object_stream_candidates(data: &[u8], headers: &[Header]) -> Vec<PendingStream> {
    let ctx = ReaderContext::dummy();
    let mut found = Vec::new();
    for (i, header) in headers.iter().enumerate() {
        let end = headers.get(i + 1).map_or(data.len(), |next| next.start);
        let mut r = Reader::new(&data[..end.max(header.body).min(data.len())]);
        r.jump(header.body);
        r.skip_white_spaces_and_comments();
        let Some(dict) = r.read_with_context::<Dict<'_>>(&ctx) else {
            continue;
        };
        r.skip_white_spaces_and_comments();
        if forward_keyword(&mut r).is_none() {
            continue;
        }
        if may_be_object_stream(&dict) {
            found.push(PendingStream {
                id: header.id,
                body: header.body,
            });
        }
    }
    found
}

/// Whether the dictionary of a stream may be an object stream's: typed
/// `/ObjStm`, or with a `/N` and a `/First`, whatever its type: a reader that
/// goes by the cross-reference data reaches an object stream through its
/// entries and need not check the type (pdf.js does not). Settled by
/// [`is_object_stream`] once the stream is decoded.
pub(crate) fn may_be_object_stream(dict: &Dict<'_>) -> bool {
    match dict.get::<Object<'_>>(TYPE) {
        Some(Object::Name(name)) if name.as_str() == "ObjStm" => true,
        _ => [N, FIRST]
            .iter()
            .all(|key| dict.get_raw::<Number>(*key).is_some()),
    }
}

/// Whether the stream with this dictionary, decoded to `decoded`, is an object
/// stream; `count` and `first` are its `/N` and `/First`. One typed `/ObjStm`
/// is. Another is when its header is `count` pairs of integers before `first`:
/// an ICC profile also has an `/N`, and no such header.
pub(crate) fn is_object_stream(dict: &Dict<'_>, count: i64, first: i64, decoded: &[u8]) -> bool {
    match dict.get::<Object<'_>>(TYPE) {
        Some(Object::Name(name)) if name.as_str() == "ObjStm" => true,
        _ => has_header(decoded, count, first),
    }
}

/// Whether `decoded` begins with `count` pairs of integers, all before `first`.
fn has_header(decoded: &[u8], count: i64, first: i64) -> bool {
    let Some(first) = usize::try_from(first)
        .ok()
        .filter(|&first| first <= decoded.len())
    else {
        return false;
    };
    let mut r = Reader::new(&decoded[..first]);
    count > 0
        && (0..count).all(|_| {
            r.skip_white_spaces_and_comments();
            let number = r.read_without_context::<u32>();
            r.skip_white_spaces_and_comments();
            let offset = r.read_without_context::<usize>();
            number.is_some() && offset.is_some()
        })
}

fn parse_metadata(info_dict: &Dict<'_>) -> Metadata {
    Metadata {
        creation_date: info_dict
            .get::<object::String<'_>>(CREATION_DATE)
            .and_then(|c| DateTime::from_bytes(&c)),
        modification_date: info_dict
            .get::<object::String<'_>>(MOD_DATE)
            .and_then(|c| DateTime::from_bytes(&c)),
        title: info_dict
            .get::<object::String<'_>>(TITLE)
            .map(|t| Box::from(t.as_bytes())),
        author: info_dict
            .get::<object::String<'_>>(AUTHOR)
            .map(|t| Box::from(t.as_bytes())),
        subject: info_dict
            .get::<object::String<'_>>(SUBJECT)
            .map(|t| Box::from(t.as_bytes())),
        keywords: info_dict
            .get::<object::String<'_>>(KEYWORDS)
            .map(|t| Box::from(t.as_bytes())),
        creator: info_dict
            .get::<object::String<'_>>(CREATOR)
            .map(|t| Box::from(t.as_bytes())),
        producer: info_dict
            .get::<object::String<'_>>(PRODUCER)
            .map(|t| Box::from(t.as_bytes())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    fn object_stream(count: usize, header: &str, body: &str) -> ObjectStream {
        let first = header.len();
        let len = first + body.len();
        let data = format!(
            "<< /N {count} /First {first} /Length {len} >> stream\n{header}{body}\nendstream"
        );
        let stream = Reader::new(data.as_bytes())
            .read_indirect::<Stream<'_>>(&ReaderContext::dummy())
            .unwrap();
        ObjectStream::new(&stream, u64::MAX, &mut u64::MAX.clone()).unwrap()
    }

    #[test]
    fn object_stream_header_ends_at_first() {
        let objects = object_stream(2, "1 0 ", "2 4 42");
        assert!(objects.obj_number(1).is_none());
    }

    #[test]
    fn object_stream_member_ends_at_next_start() {
        let objects = object_stream(2, "1 0 2 3 ", "(a 42)");
        let ctx = ReaderContext::dummy();
        // The string left open ends with its member (upstream reads none).
        let first = objects.get::<object::String<'_>>(0, &ctx).unwrap();
        assert_eq!(first.as_bytes(), b"a ");
        assert_eq!(objects.get::<u32>(1, &ctx), Some(42));
    }

    #[test]
    fn object_stream_duplicate_and_empty_slots() {
        let objects = object_stream(4, "1 0 2 0 3 2 4 4 ", "11  42");
        let ctx = ReaderContext::dummy();
        assert_eq!(objects.get::<u32>(0, &ctx), Some(11));
        assert!(objects.get::<Object<'_>>(1, &ctx).is_none());
        assert!(objects.get::<Object<'_>>(2, &ctx).is_none());
        assert_eq!(objects.get::<u32>(3, &ctx), Some(42));
    }

    /// The header may list the members in another order than they lie in.
    #[test]
    fn the_members_of_an_object_stream_are_read_in_any_order() {
        let objects = object_stream(3, "1 6 2 0 3 3 ", "42 (a 7");
        let ctx = ReaderContext::dummy();
        assert_eq!(objects.get::<u32>(0, &ctx), Some(7));
        assert_eq!(objects.get::<u32>(1, &ctx), Some(42));
        let third = objects.get::<object::String<'_>>(2, &ctx).unwrap();
        assert_eq!(third.as_bytes(), b"a ");
    }

    /// Cross-reference streams of 40 entries each, for objects from 1 and from
    /// 41 on, the second naming the first; and where the second is.
    fn two_xref_streams() -> (Vec<u8>, usize) {
        let mut data = Vec::new();
        let mut at = 0;
        for (first, prev) in [(1, ""), (41, "/Prev 0")] {
            at = data.len();
            data.extend_from_slice(
                format!(
                    "9 0 obj\n<< /Type /XRef /Size 81 /W [0 1 0] /Index [{first} 40] {prev} \
                     /Length 40 >>\nstream\n{}\nendstream\nendobj\n",
                    "\u{7}".repeat(40)
                )
                .as_bytes(),
            );
        }
        (data, at)
    }

    #[test]
    fn the_streams_of_a_table_are_bounded_in_all() {
        let (data, at) = two_xref_streams();
        let read = |room, max_objects| {
            let mut visited = Visited::new(u64::MAX);
            (visited.room, visited.max_objects) = (room, max_objects);
            let mut map = FxHashMap::default();
            populate_xref_impl_inner(Source::Whole(&data), at, &mut map, &mut visited)
                .map(|_| map.len())
        };
        assert_eq!(read(80, 80), Some(80));
        assert_eq!(read(79, 80), None);
        assert_eq!(read(80, 78), None);
    }

    /// The type of an entry may take more than one byte.
    #[test]
    fn the_first_field_of_an_xref_stream_has_the_width_it_says() {
        let mut map = FxHashMap::default();
        let data = [0, 1, 9, 0, 2, 5];
        xref_stream_subsection(&mut Reader::new(&data), 3, 2, [2, 1, 0], &mut map, 9).unwrap();
        assert_eq!(
            map.get(&ObjectIdentifier::new(3, 0)),
            Some(&EntryType::Normal(9))
        );
        assert_eq!(
            map.get(&ObjectIdentifier::new(4, 0)),
            Some(&EntryType::ObjStream(5, 0))
        );
    }

    /// Object streams are kept once decoded: what they come to in all is
    /// bounded, and what is left out is said. So is what the rebuild of the
    /// table decodes.
    #[test]
    fn the_object_streams_of_a_file_are_bounded_in_all() {
        let mut pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
            2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
            3 0 obj\n<< /Type /Page >>\nendobj\n"
            .to_vec();
        for n in 0..6 {
            let member = format!("{} 0 7", 20 + n);
            pdf.extend_from_slice(
                format!(
                    "{} 0 obj\n<< /Type /ObjStm /N 1 /First 5 /Length 900 >>\nstream\n\
                     {member:900}\nendstream\nendobj\n",
                    10 + n
                )
                .as_bytes(),
            );
        }
        pdf.extend_from_slice(b"trailer\n<< /Root 1 0 R >>\n");
        let open = |max| crate::hayro::syntax::Pdf::new_with_password(pdf.clone(), "", max);
        let read = |max, seen: &mut bool| {
            let pdf = open(max).unwrap();
            let xref = pdf.xref();
            let cut = xref.counters().rebuild_was_cut();
            // The rebuild did not get to the last ones: put them back.
            if let Inner::Some(repr) = &xref.0 {
                let mut map = repr.map.put();
                for n in 0..6 {
                    map.xref_map
                        .entry(ObjectIdentifier::new(20 + n, 0))
                        .or_insert(EntryType::ObjStream(10 + n, 0));
                }
            }
            let found = (0..6)
                .filter(|n| xref.get::<u32>(ObjectIdentifier::new(20 + n, 0)) == Some(7))
                .count();
            *seen = xref.counters().unread();
            (cut, found)
        };
        let mut unread = false;
        assert_eq!(read(None, &mut unread), (false, 6));
        assert!(!unread);
        assert_eq!(read(Some(1000), &mut unread), (true, 4));
        assert!(unread);
    }

    /// Offsets on the line end before each header: the objects are read from
    /// the table. A rebuilt one would name the later definition of object 3.
    #[test]
    fn an_offset_on_the_line_end_before_a_header_is_read() {
        let mut pdf = b"%PDF-1.7".to_vec();
        let mut offsets = Vec::new();
        for (n, body) in [
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [] /Count 0 >>",
            "(tabled)",
            "7",
        ]
        .iter()
        .enumerate()
        {
            offsets.push(pdf.len());
            pdf.extend_from_slice(format!("\n{} 0 obj\n{body}\nendobj", n + 1).as_bytes());
        }
        pdf.extend_from_slice(b"\n3 0 obj\n(rebuilt)\nendobj\n");
        let table = pdf.len();
        pdf.extend_from_slice(b"xref\n0 5\n0000000000 65535 f \n");
        for offset in offsets {
            pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(
            format!("trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n{table}\n%%EOF").as_bytes(),
        );

        let pdf = crate::hayro::syntax::Pdf::new(pdf).unwrap();
        let xref = pdf.xref();
        // An object of another type is no reason to rebuild either.
        assert!(xref.get::<Dict<'_>>(ObjectIdentifier::new(4, 0)).is_none());
        let third = xref
            .get::<object::String<'_>>(ObjectIdentifier::new(3, 0))
            .unwrap();
        assert_eq!(third.as_bytes(), b"tabled");
    }

    /// A `<<` in the data of a stream is no dictionary to the scan that
    /// rebuilds the table: the object after the stream is found.
    #[test]
    fn the_rebuilding_scan_does_not_look_into_a_stream() {
        // Data that reads as a dictionary ending in the next stream.
        for length in ["7", "9 0 R"] {
            let pdf = format!(
                "%PDF-1.7\n\
                 1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
                 2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n\
                 3 0 obj\n<< /Length {length} >>\nstream\n<< /A (\nendstream\nendobj\n\
                 4 0 obj\n<< /Type /Font >>\nendobj\n\
                 5 0 obj\n<< /Length 4 >>\nstream\n) >>\nendstream\nendobj\n\
                 9 0 obj\n7\nendobj\n\
                 trailer\n<< /Root 1 0 R >>\n%%EOF"
            );
            let xref = fallback(pdf.into_bytes().into(), &Keying::default()).unwrap();
            let fourth = xref.get::<Dict<'_>>(ObjectIdentifier::new(4, 0));
            assert!(fourth.is_some(), "/Length {length}");
        }
    }

    /// A `<<` in a comment, or in the data after a dictionary that does not
    /// read, with a `>>` further on: the object between them is found.
    #[test]
    fn the_rebuilding_scan_ends_a_dictionary_at_a_header() {
        for trap in [
            "% << /A (",
            "3 0 obj\n<< /X ( >>\nstream\n<< /A (\nendstream\nendobj",
        ] {
            let pdf = format!(
                "%PDF-1.7\n\
                 1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
                 2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n\
                 {trap}\n\
                 4 0 obj\n<< /Type /Font >>\nendobj\n\
                 % ) >>\n\
                 trailer\n<< /Root 1 0 R >>\n%%EOF"
            );
            let xref = fallback(pdf.into_bytes().into(), &Keying::default()).unwrap();
            let fourth = xref.get::<Dict<'_>>(ObjectIdentifier::new(4, 0));
            assert!(fourth.is_some(), "{trap}");
        }
    }

    /// A file of one page with no table, so that it is rebuilt, `junk` after
    /// its objects.
    fn untabled(junk: &[u8]) -> Vec<u8> {
        let mut pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
            2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
            3 0 obj\n<< /Type /Page /Parent 2 0 R >>\nendobj\n"
            .to_vec();
        pdf.extend_from_slice(junk);
        pdf
    }

    /// The pages and whether the rebuild was cut, within 60 s.
    fn rebuilt_in_time(pdf: Vec<u8>) -> (usize, bool) {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let pdf = crate::hayro::syntax::Pdf::new(pdf).unwrap();
            let _ = tx.send((pdf.pages().len(), pdf.xref().counters().rebuild_was_cut()));
        });
        rx.recv_timeout(std::time::Duration::from_secs(60))
            .expect("did not return within 60 s")
    }

    /// No header starts a line after these, so nothing but the allowance
    /// ends a read before the end of the file.
    #[test]
    #[cfg_attr(target_family = "wasm", ignore = "needs a thread")]
    fn the_rebuilding_scan_reads_a_share_of_the_file() {
        let dictionaries = untabled(&b"<< ".repeat(200_000));
        assert_eq!(rebuilt_in_time(dictionaries), (1, true));

        let mut strings = Vec::new();
        for n in 10..40_000 {
            strings.extend_from_slice(format!("<< /A ( {n} 0 obj null endobj\n").as_bytes());
        }
        assert_eq!(rebuilt_in_time(untabled(&strings)), (1, true));
    }

    /// The search for where a stream with no `endstream` stops does not see a
    /// header whose generation is negative. It sees one with a comment in it,
    /// and stops there.
    #[test]
    #[cfg_attr(target_family = "wasm", ignore = "needs a thread")]
    fn the_rebuilding_scan_searches_for_stream_ends_a_share_of_the_file() {
        for (header, cut) in [("-1 obj", true), ("0%x\nobj", false)] {
            let mut junk = Vec::new();
            for n in 10..40_000 {
                junk.extend_from_slice(format!("{n} {header}<<>>stream\nendobj\n").as_bytes());
            }
            assert_eq!(rebuilt_in_time(untabled(&junk)), (1, cut), "{header}");
        }
    }

    #[test]
    fn a_header_glued_to_an_endobj_is_found_by_the_rebuild() {
        let pdf = b"%PDF-1.7\n2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
            3 0 obj\n<< /Type /Page /Parent 2 0 R >>\nendobj,1 0 obj\n\
            << /Type /Catalog /Pages 2 0 R >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n";
        let pdf = crate::hayro::syntax::Pdf::new(pdf.to_vec()).unwrap();
        assert_eq!(pdf.pages().len(), 1);
    }

    /// A table without part of the page tree, as when a chain of sections is
    /// cut: the objects of the file are added.
    #[test]
    fn pages_the_table_lacks_are_taken_from_the_objects() {
        let objects = [
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>",
            "<< /Type /Page /Parent 2 0 R >>",
            "<< /Type /Page /Parent 2 0 R >>",
        ];
        for listed in [&[1, 2, 3][..], &[1, 3]] {
            let mut out = "%PDF-1.7\n".to_string();
            let mut table = "xref\n0 1\n0000000000 65535 f \n".to_string();
            for (i, object) in objects.iter().enumerate() {
                if listed.contains(&(i + 1)) {
                    table.push_str(&format!("{} 1\n{:010} 00000 n \n", i + 1, out.len()));
                }
                out.push_str(&format!("{} 0 obj\n{object}\nendobj\n", i + 1));
            }
            let start = out.len();
            out.push_str(&table);
            out.push_str(&format!(
                "trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n"
            ));
            let pdf = crate::hayro::syntax::Pdf::new(out.into_bytes()).unwrap();
            assert_eq!(pdf.pages().len(), 2, "{listed:?}");
        }
    }

    /// Any number of trailers may name one root.
    #[test]
    #[cfg_attr(target_family = "wasm", ignore = "needs a thread")]
    fn the_rebuilding_scan_reads_the_root_of_many_trailers_once() {
        let mut pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R /A [".to_vec();
        pdf.extend_from_slice(&b"0 ".repeat(200_000));
        pdf.extend_from_slice(
            b"] >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n",
        );
        pdf.extend_from_slice(&b"<< /Root 1 0 R >>\n".repeat(20_000));
        assert_eq!(rebuilt_in_time(pdf), (0, false));
    }

    /// The catalog is past what is left to read, and there is no trailer.
    #[test]
    fn a_document_the_allowance_does_not_open_is_said_unread() {
        let mut pdf = b"%PDF-1.7\n".to_vec();
        pdf.extend_from_slice(&b"<< ".repeat(100_000));
        pdf.extend_from_slice(b"\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R /A (");
        pdf.extend_from_slice(&[b'a'; 600]);
        pdf.extend_from_slice(
            b") >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n",
        );
        assert_eq!(
            crate::hayro::syntax::Pdf::new(pdf).err(),
            Some(crate::hayro::syntax::LoadPdfError::Unread)
        );
    }

    /// An offset that lands on another object, of a type that was not asked
    /// for: the table is rebuilt, as pdf.js does for a number that differs.
    #[test]
    fn an_offset_on_another_object_is_no_object_of_another_type() {
        let mut pdf = b"%PDF-1.7\n".to_vec();
        let mut offsets = Vec::new();
        for (n, body) in [
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [] /Count 0 >>",
            "(third)",
        ]
        .iter()
        .enumerate()
        {
            offsets.push(pdf.len());
            pdf.extend_from_slice(format!("{} 0 obj\n{body}\nendobj\n", n + 1).as_bytes());
        }
        offsets[2] = offsets[1];
        let table = pdf.len();
        pdf.extend_from_slice(b"xref\n0 4\n0000000000 65535 f \n");
        for offset in offsets {
            pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(
            format!("trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n{table}\n%%EOF").as_bytes(),
        );

        let pdf = crate::hayro::syntax::Pdf::new(pdf).unwrap();
        let third = pdf
            .xref()
            .get::<object::String<'_>>(ObjectIdentifier::new(3, 0))
            .unwrap();
        assert_eq!(third.as_bytes(), b"third");
    }

    #[test]
    fn circular_prev_chain() {
        let mut pdf = b"%PDF-1.0\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_vec();
        let expected_xref_pos = pdf.len();
        pdf.extend_from_slice(
            format!(
                "xref\n\
                 0 1\n\
                 0000000000 65535 f \r\n\
                 trailer\n<< /Size 1 /Root 1 0 R /Prev {expected_xref_pos} >>\n\
                 startxref\n{expected_xref_pos}\n%%EOF"
            )
            .as_bytes(),
        );

        let mut xref_map = FxHashMap::default();
        let xref_pos = find_last_xref_pos(pdf.as_ref()).unwrap();
        let _result = populate_xref_impl(pdf.as_ref(), xref_pos, &mut xref_map);
    }

    #[test]
    fn hybrid_xref_ignores_prev_of_its_stream() {
        let mut data = b"xref\n1 3\n0000000011 00000 n \n0000000012 00000 n \n\
            0000000013 00000 n \ntrailer\n<< /Size 4 >>\n"
            .to_vec();
        let stm = data.len();
        data.extend_from_slice(
            b"4 0 obj\n<< /Type /XRef /Size 5 /W [1 1 0] /Index [2 2] /Prev 0 /Length 4 >>\n\
              stream\n\x01\x16\x01\x17\nendstream\nendobj\n",
        );
        let table = data.len();
        data.extend_from_slice(
            format!(
                "xref\n3 1\n0000000033 00000 n \ntrailer\n\
                 << /Size 5 /Prev 0 /XRefStm {stm} >>\n"
            )
            .as_bytes(),
        );

        let mut map = XrefMap::default();
        assert!(populate_xref_impl(&data, table, &mut map).is_some());
        assert_eq!(map[&ObjectIdentifier::new(2, 0)], EntryType::Normal(22));
        assert_eq!(map[&ObjectIdentifier::new(3, 0)], EntryType::Normal(33));
    }

    #[test]
    fn hybrid_sections_that_name_one_stream() {
        let mut data = Vec::new();
        let stm = data.len();
        data.extend_from_slice(
            b"4 0 obj\n<< /Type /XRef /Size 5 /W [1 1 0] /Index [2 2] /Length 4 >>\n\
              stream\n\x01\x16\x01\x17\nendstream\nendobj\n",
        );
        let older = data.len();
        data.extend_from_slice(
            format!(
                "xref\n1 2\n0000000011 00000 n \n0000000012 00000 n \ntrailer\n\
                 << /Size 5 /XRefStm {stm} >>\n"
            )
            .as_bytes(),
        );
        let newer = data.len();
        data.extend_from_slice(
            format!(
                "xref\n3 1\n0000000033 00000 n \ntrailer\n\
                 << /Size 5 /Prev {older} /XRefStm {stm} >>\n"
            )
            .as_bytes(),
        );

        let mut map = XrefMap::default();
        assert!(populate_xref_impl(&data, newer, &mut map).is_some());
        assert_eq!(map[&ObjectIdentifier::new(1, 0)], EntryType::Normal(11));
        assert_eq!(map[&ObjectIdentifier::new(2, 0)], EntryType::Normal(22));
        assert_eq!(map[&ObjectIdentifier::new(3, 0)], EntryType::Normal(33));
    }

    #[test]
    fn a_comment_before_the_trailer_is_passed_over() {
        let data = b"xref\n0 1\n0000000000 65535 f \n\n% note\n\ntrailer << /Size 1 >>";
        let mut reader = Reader::new(data);
        assert!(read_xref_table_trailer(&mut reader, &ReaderContext::dummy()).is_some());
    }

    #[test]
    fn find_last_xref_uses_last_startxref() {
        let pdf = b"%PDF-1.0\nstartxref\n5\n%%EOF\nstartxref\n42\n%%EOF";
        assert_eq!(find_last_xref_pos(pdf), Some(42));
    }

    #[test]
    fn xref_table_trailer_rejects_overflowing_entry_skip() {
        let data = b"xref\n0 999999999999999999999\ntrailer\n<<>>";
        let mut reader = Reader::new(data);
        assert!(read_xref_table_trailer(&mut reader, &ReaderContext::dummy()).is_none());
    }

    #[test]
    fn xref_stream_subsection_rejects_overflowing_object_number() {
        let data = [1, 0, 1, 0];
        let mut xref_map = FxHashMap::default();
        let mut reader = Reader::new(&data);
        let widths = [1, 1, 0];
        let result =
            xref_stream_subsection(&mut reader, u32::MAX, 2, widths, &mut xref_map, usize::MAX);
        assert!(result.is_none());
        assert!(xref_map.contains_key(&ObjectIdentifier::new(u32::MAX, 0)));
    }
}
