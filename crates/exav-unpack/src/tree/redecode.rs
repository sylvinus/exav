//! A member decoded again from its start for each read that goes back.
//!
//! A member too large to hold is written to a spill file when there is one.
//! With none, or past what it may hold, the walk counts the member (its first
//! decoding, charged as any member is) and stops the reading that did, so that
//! the decoder of that reading is let go. It reads the container again, and
//! visits the member with the decoder of that second reading, as a
//! [`Redecoded`]: a source whose reads go on in that decoder while they go
//! forward. A read behind the decoder reads the container again and decodes
//! the member from its start up to where it is wanted; a pass over a range
//! (`ByteSource::chunks`) does so once for all of it. So at most two decoders
//! of the member are alive: the second reading's, and the one that went back.
//!
//! What goes back is charged to
//! [`Limits::max_scanned_bytes`](crate::Limits::max_scanned_bytes) as it is
//! decoded, and what the second reading's own decoder skips; what it gives in
//! order is the pass the scan makes over the member, which a spill file would
//! have read back for nothing, and is not. Every reading of the container
//! shares the meter ([`Budget::fresh`](crate::Budget)), so what its reader
//! decodes to reach the member (the members before it in a solid block, which
//! a reader charges as it skips them) is charged too.

use std::cell::Cell;
use std::io::{self, Read, Seek, SeekFrom};
use std::rc::Rc;

use super::{Reason, ReasonKind, Reasons};
use crate::source::{BlockCache, ByteSource};
use crate::stream::Visit;
use crate::{Budget, LimitHit, LimitKind, Member, Scanned};

/// A reader of a container that can be run again.
pub(super) type Rereader<'r> =
    dyn Fn(&mut Budget, Visit<'_, ()>) -> Result<Option<()>, LimitHit> + 'r;

/// The bytes a decoder gives up at a time while it skips to a place.
const SKIP: usize = 64 * 1024;

/// A member over the hold limit that was not written anywhere: how long it
/// is, and its last bytes, which were seen when its length was counted.
pub struct Plan {
    /// Its first bytes up to the hold limit, for the report when it cannot be
    /// decoded again.
    prefix: Vec<u8>,
    len: u64,
    /// The bytes from `tail_at`, a block boundary, to the end.
    tail: Vec<u8>,
    tail_at: u64,
    /// Block size and capacity of the cache over it.
    cache: (usize, usize),
}

impl Plan {
    /// How many of its last bytes the count of a member keeps: three blocks,
    /// of which the tail starts at the first block boundary (two blocks at
    /// least, the last of them short when the member ends inside it).
    pub(super) fn keep(cache: (usize, usize)) -> usize {
        cache.0.saturating_mul(3)
    }

    /// A member of `len` bytes whose last bytes were `tail`.
    pub(super) fn new(prefix: Vec<u8>, len: u64, mut tail: Vec<u8>, cache: (usize, usize)) -> Plan {
        let at = len.saturating_sub(tail.len() as u64);
        let from = at.next_multiple_of(cache.0.max(1) as u64).min(len);
        tail.drain(..(from - at) as usize);
        Plan {
            prefix,
            len,
            tail,
            tail_at: from,
            cache,
        }
    }

    /// The bytes of the member it has.
    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The first bytes of the member.
    pub(super) fn into_prefix(self) -> Vec<u8> {
        self.prefix
    }

    /// The first bytes are not needed once the member is read again.
    pub(super) fn let_go_of_the_prefix(&mut self) {
        self.prefix = Vec::new();
    }
}

/// What the reads of a member that is decoded again are charged to.
pub(super) struct Redo {
    /// For the budgets of the readings of the container.
    template: Budget,
    meter: Scanned,
    max: u64,
    flag: &'static str,
}

impl Redo {
    pub(super) fn of(budget: &Budget) -> Redo {
        Redo {
            template: budget.fresh(),
            meter: budget.scanned_handle(),
            max: budget.limits().max_scanned_bytes,
            flag: budget.limits().scanned_bytes_flag,
        }
    }
}

/// A source whose bytes are a member decoded again where a read needs it.
pub trait ReadAgain: ByteSource {
    /// What the reads of the source showed was not there: a bound reached, or
    /// a failed read. Asked once its bytes were read.
    fn unread(&self) -> Reasons;
}

/// A member's bytes, read through a cache over its decoder.
pub struct Redecoded<'r> {
    cache: BlockCache<Restart<'r>>,
    charge: Rc<Charge>,
    name: String,
    block: usize,
}

impl<'r> Redecoded<'r> {
    pub(super) fn new(
        plan: &Plan,
        live: &'r mut dyn Read,
        again: &'r Rereader<'r>,
        handed: u64,
        name: &str,
        redo: Redo,
    ) -> io::Result<Self> {
        let charge = Rc::new(Charge {
            template: redo.template,
            meter: redo.meter,
            max: redo.max,
            flag: redo.flag,
            over: Cell::new(false),
        });
        let ahead_cap = (plan.cache.1 / 4).max(plan.cache.0).max(1);
        let restart = Restart {
            live: Some(live),
            live_pos: 0,
            pos: 0,
            len: plan.len,
            tail: plan.tail.clone(),
            tail_at: plan.tail_at,
            ahead: Vec::new(),
            ahead_at: 0,
            ahead_cap,
            sink: Vec::new(),
            again,
            handed,
            name: name.to_string(),
            charge: charge.clone(),
        };
        Ok(Redecoded {
            cache: BlockCache::with_sizes(restart, plan.cache.0, plan.cache.1)?,
            charge,
            name: name.to_string(),
            block: plan.cache.0.max(1),
        })
    }

    /// The bytes the member's own decoder has given so far, read or skipped.
    /// The walk that handed it over charges them as it ends the member.
    pub(super) fn live_bytes(&self) -> u64 {
        self.cache.with_source(|r| r.live_pos)
    }

    /// Whether a read at `at` is served without reading the container again.
    fn reaches(&self, at: usize) -> bool {
        self.cache.holds(at) || self.cache.with_source(|r| r.serves(at as u64))
    }

    /// Decode the member again from its start, in one reading of the container,
    /// and hand `f` its bytes from `from` to `to`, a chunk at a time, through
    /// the cache. One decoder serves all of them: a pass over what is not held
    /// costs the member's length once, where a read at a time would restart for
    /// each read-ahead.
    fn pass(&self, from: usize, to: usize, f: &mut dyn FnMut(usize, &[u8]) -> bool) {
        let (again, handed) = self.cache.with_source(|r| (r.again, r.handed));
        let charge = self.charge.clone();
        let mut fresh = charge.template.fresh();
        let (mut seen, mut result) = (0u64, None);
        let (name, read) = (&self.name, Cell::new(0));
        let ended = again(&mut fresh, &mut |meta, content, _| {
            seen += 1;
            if seen != handed {
                return None;
            }
            let charged = Some((&*charge, &read));
            result = Some(match content {
                Some(Member::Stream(r)) if meta.name == *name => {
                    self.stream(r, from, to, f, charged)
                }
                // Decoded whole by the reader, which charged it as it did.
                Some(Member::Bytes(data)) if meta.name == *name => {
                    self.stream(&mut &data[..], from, to, f, None)
                }
                _ => Err(io::Error::other(
                    "the container read again does not give the member",
                )),
            });
            Some(())
        });
        // The stream the member came in charges what was read of it once its
        // visit is over, as `add` did: it cost that once.
        charge.meter.give_back(read.get());
        let failed = match (result, ended) {
            (Some(Ok(())), _) => return,
            (Some(Err(e)), _) => e.to_string(),
            (None, Err(hit)) => charge.reading_ended(&hit).to_string(),
            (None, Ok(_)) => "the container read again does not have the member".to_string(),
        };
        self.cache.fail(format!("read failed: {failed}"));
    }

    /// The blocks of `r` from the one `from` lies in, each held by the cache
    /// and the part of it between `from` and `to` given to `f`.
    fn stream(
        &self,
        r: &mut dyn Read,
        from: usize,
        to: usize,
        f: &mut dyn FnMut(usize, &[u8]) -> bool,
        charged: Charged<'_>,
    ) -> io::Result<()> {
        let block = self.block;
        let mut at = from / block * block;
        let mut sink = vec![0u8; SKIP];
        let mut skip = at as u64;
        while skip > 0 {
            let want = skip.min(SKIP as u64) as usize;
            skip -= pull(r, &mut sink[..want], charged)? as u64;
        }
        let mut buf = vec![0u8; block];
        while at < to {
            let want = block.min(self.len() - at);
            let mut got = 0;
            while got < want {
                got += pull(r, &mut buf[got..want], charged)?;
            }
            self.cache.put(at / block, buf[..want].to_vec());
            let mut piece = from.max(at);
            let end = to.min(at + want);
            while piece < end {
                let next = end.min(piece + crate::source::CHUNK);
                if !f(piece, &buf[piece - at..next - at]) {
                    return Ok(());
                }
                piece = next;
            }
            at += want;
        }
        Ok(())
    }
}

impl ByteSource for Redecoded<'_> {
    fn len(&self) -> usize {
        self.cache.len()
    }

    /// A window longer than a read-ahead is read as a pass over it: read a
    /// block at a time, it would read the container again for each read-ahead
    /// of what is not held.
    fn window(&self, off: usize, len: usize) -> std::borrow::Cow<'_, [u8]> {
        let to = off.saturating_add(len).min(self.len());
        let ahead = self.cache.with_source(|r| r.ahead_cap);
        if off < to && to - off > ahead && self.cache.read_error().is_none() {
            let mut out = Vec::with_capacity(to - off);
            self.chunks(off, to, &mut |_, c| {
                out.extend_from_slice(c);
                true
            });
            return std::borrow::Cow::Owned(out);
        }
        self.cache.window(off, len)
    }

    /// A read a block at a time while the blocks are held or the decoder is
    /// before them; where one would read the container again, the rest of the
    /// range in one reading of it.
    fn chunks(&self, from: usize, to: usize, f: &mut dyn FnMut(usize, &[u8]) -> bool) {
        let to = to.min(self.len());
        let mut at = from;
        while at < to {
            // As far as the blocks it covers are held or served.
            let limit = (at + crate::source::CHUNK).min(to);
            let mut end = at;
            while end < limit && self.reaches(end) {
                end = (end / self.block + 1) * self.block;
            }
            let end = end.min(limit);
            if end == at && self.cache.read_error().is_none() {
                self.pass(at, to, f);
                return;
            }
            let w = self.cache.window(at, end.max(at + 1) - at);
            if w.is_empty() || !f(at, &w) {
                return;
            }
            at += w.len();
        }
    }

    /// The first occurrence, searched as one pass over the range: a search of
    /// windows would read the container again for each read-ahead.
    fn find(&self, needle: &[u8], from: usize, to: usize) -> Option<usize> {
        let to = to.min(self.len());
        if needle.is_empty() {
            return (from <= to).then_some(from);
        }
        if from >= to || to - from < needle.len() {
            return None;
        }
        let finder = memchr::memmem::Finder::new(needle);
        // What was read last, which an occurrence may begin in.
        let (mut hay, mut hay_at, mut found) = (Vec::new(), from, None);
        self.chunks(from, to, &mut |at, chunk| {
            if hay.is_empty() {
                hay_at = at;
            }
            hay.extend_from_slice(chunk);
            if let Some(p) = finder.find(&hay) {
                found = Some(hay_at + p);
                return false;
            }
            let cut = hay.len().saturating_sub(needle.len() - 1);
            hay.drain(..cut);
            hay_at += cut;
            true
        });
        found
    }

    fn read_error(&self) -> Option<String> {
        self.cache.read_error()
    }

    fn limit_hit(&self) -> Option<LimitHit> {
        self.charge.over.get().then(|| self.charge.hit())
    }

    fn identity(&self) -> (usize, usize) {
        self.cache.identity()
    }
}

impl ReadAgain for Redecoded<'_> {
    fn unread(&self) -> Reasons {
        let mut reasons = Reasons::default();
        let name = super::quoted(&self.name);
        if self.charge.over.get() {
            reasons.add(Reason {
                kind: ReasonKind::Limit(LimitKind::MaxScanSize),
                text: format!(
                    "member '{name}' was decoded again past the {} bytes a scan may feed to the \
                     matcher ({} sets it): the rest of it was not examined",
                    self.charge.max, self.charge.flag
                ),
                at: String::new(),
            });
        } else if let Some(e) = self.cache.read_error() {
            reasons.add(Reason {
                kind: ReasonKind::ReadFailed,
                text: format!("member '{name}' unreadable when decoded again: {e}"),
                at: String::new(),
            });
        }
        reasons
    }
}

/// What a decoding again is charged to: the scan's bytes.
///
/// What goes back is charged, and so is what is skipped: every byte a decoder
/// that was started again gives, and the bytes the member's own decoder
/// passes over to reach a read ahead of it. What that decoder gives in order
/// is not: it is the one pass the scan makes over the member, which a spill
/// file would have had read back for nothing.
struct Charge {
    /// For the budgets of the readings of the container.
    template: Budget,
    meter: Scanned,
    max: u64,
    flag: &'static str,
    /// Set once a charge went past `max`: nothing is decoded after.
    over: Cell<bool>,
}

impl Charge {
    /// `n` bytes of a decoder that went back, or of those the member's own
    /// decoder skipped.
    fn add(&self, n: usize) -> io::Result<()> {
        if self.over.get() || self.meter.add(n as u64) > self.max {
            self.over.set(true);
            return Err(self.stopped());
        }
        Ok(())
    }

    fn stopped(&self) -> io::Error {
        io::Error::other(format!("decoded again past what {} allows", self.flag))
    }

    /// `e`, an error of the member's own decoder; one of the budget it was
    /// read under is the limit, and stops the reads as one of the charge.
    fn stopped_by(&self, e: io::Error) -> io::Error {
        match crate::is_budget_overflow(&e) {
            true => {
                self.over.set(true);
                self.stopped()
            }
            false => e,
        }
    }

    fn hit(&self) -> LimitHit {
        crate::scan_spent(self.max, self.flag)
    }

    /// Why a reading of the container ended before it gave the member: the
    /// meter ran out in what the reader decoded to reach it, which stops the
    /// reads as a charge of the member's own does, or the reading failed.
    fn reading_ended(&self, hit: &LimitHit) -> io::Error {
        match hit.kind == LimitKind::MaxScanSize {
            true => {
                self.over.set(true);
                self.stopped()
            }
            false => io::Error::other(format!("the container could not be read again: {hit}")),
        }
    }
}

/// The error of a decoding that ends where an earlier one did not.
fn shorter() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "the member decoded to fewer bytes the second time",
    )
}

/// One read of `r`, a signal that interrupts it tried again.
fn read_some(r: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match r.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            got => return got,
        }
    }
}

/// What `buf` holds from `from`, copied to `out`; how many bytes.
fn part(buf: &[u8], from: u64, out: &mut [u8]) -> usize {
    let from = usize::try_from(from).unwrap_or(usize::MAX).min(buf.len());
    let n = out.len().min(buf.len() - from);
    out[..n].copy_from_slice(&buf[from..from + n]);
    n
}

/// A member's decoding, as a place to read from and seek in.
///
/// The decoder the member's visit runs in (`live`) serves the reads that go
/// forward from where it is, skipping what lies between. The last bytes
/// counted when the length was known serve what is read at the end of the
/// member. Any other read decodes the member again from its start, in a second
/// reading of its container, and keeps the bytes that follow the read (up to the
/// read-ahead) for the reads after it.
struct Restart<'r> {
    live: Option<&'r mut dyn Read>,
    live_pos: u64,
    pos: u64,
    len: u64,
    tail: Vec<u8>,
    tail_at: u64,
    ahead: Vec<u8>,
    ahead_at: u64,
    ahead_cap: usize,
    /// Where the decoder skips to a place, once it needs to.
    sink: Vec<u8>,
    again: &'r Rereader<'r>,
    handed: u64,
    name: String,
    charge: Rc<Charge>,
}

impl Restart<'_> {
    /// Whether a read at `at` is served by what is kept or by the decoder,
    /// and does not start a decoding again.
    fn serves(&self, at: u64) -> bool {
        let ahead_end = self.ahead_at + self.ahead.len() as u64;
        at >= self.tail_at
            || (at >= self.ahead_at && at < ahead_end)
            || (self.live.is_some() && at >= self.live_pos)
    }

    /// The member's decoder goes on to `self.pos`, and gives `out`. What it
    /// passes over is charged, what it gives is not.
    fn forward(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let Some(live) = self.live.as_mut() else {
            return Err(shorter());
        };
        self.sink.resize(SKIP, 0);
        while self.live_pos < self.pos {
            let want = (self.pos - self.live_pos).min(SKIP as u64) as usize;
            let n = match read_some(live, &mut self.sink[..want]) {
                Ok(0) => return Err(shorter()),
                Ok(n) => n,
                Err(e) => return Err(self.charge.stopped_by(e)),
            };
            self.live_pos += n as u64;
            self.charge.add(n)?;
        }
        let n = match read_some(live, out) {
            Ok(0) => return Err(shorter()),
            Ok(n) => n,
            Err(e) => return Err(self.charge.stopped_by(e)),
        };
        self.live_pos += n as u64;
        Ok(n)
    }

    /// Decode the member again from its start, to `from`, and keep what the
    /// read-ahead holds from there.
    fn restart(&mut self, from: u64) -> io::Result<()> {
        let take = (self.len - from).min(self.ahead_cap as u64) as usize;
        let (again, handed, name, charge) = (self.again, self.handed, &self.name, &self.charge);
        let mut fresh = charge.template.fresh();
        let mut ahead = std::mem::take(&mut self.ahead);
        ahead.clear();
        let mut sink = std::mem::take(&mut self.sink);
        let (mut seen, mut result) = (0u64, None);
        let read = Cell::new(0);
        let ended = again(&mut fresh, &mut |meta, content, _| {
            seen += 1;
            if seen != handed {
                return None;
            }
            result = Some(match content {
                Some(Member::Stream(r)) if meta.name == *name => {
                    skip_and_take(r, from, take, &mut sink, &mut ahead, Some((charge, &read)))
                }
                // Decoded whole by the reader, which charged it as it did.
                Some(Member::Bytes(data)) if meta.name == *name => {
                    skip_and_take(&mut &data[..], from, take, &mut sink, &mut ahead, None)
                }
                _ => Err(io::Error::other(
                    "the container read again does not give the member",
                )),
            });
            Some(())
        });
        // The stream the member came in charges what was read of it once its
        // visit is over, as `add` did: it cost that once.
        charge.meter.give_back(read.get());
        self.sink = sink;
        if !matches!(result, Some(Ok(()))) {
            ahead.clear();
        }
        self.ahead = ahead;
        match (result, ended) {
            (Some(Ok(())), _) => {
                self.ahead_at = from;
                Ok(())
            }
            (Some(Err(e)), _) => Err(e),
            (None, Err(hit)) => Err(charge.reading_ended(&hit)),
            (None, Ok(_)) => Err(io::Error::other(
                "the container read again does not have the member",
            )),
        }
    }
}

/// What a reading of the container charges for the member it gives: the
/// meter, and how many bytes of the member's stream were read and charged.
type Charged<'a> = Option<(&'a Charge, &'a Cell<u64>)>;

/// One read of `r` that must give bytes. When `charged`, they are charged to
/// the meter and counted.
fn pull(r: &mut dyn Read, buf: &mut [u8], charged: Charged<'_>) -> io::Result<usize> {
    let n = match (read_some(r, buf), charged) {
        (Ok(0), _) => return Err(shorter()),
        (Ok(n), _) => n,
        (Err(e), Some((charge, _))) => return Err(charge.stopped_by(e)),
        (Err(e), None) => return Err(e),
    };
    if let Some((charge, read)) = charged {
        read.set(read.get() + n as u64);
        charge.add(n)?;
    }
    Ok(n)
}

/// Read and drop `skip` bytes of `r`, then read `take` into `out`.
fn skip_and_take(
    r: &mut dyn Read,
    mut skip: u64,
    take: usize,
    sink: &mut Vec<u8>,
    out: &mut Vec<u8>,
    charged: Charged<'_>,
) -> io::Result<()> {
    sink.resize(SKIP, 0);
    while skip > 0 {
        let want = skip.min(SKIP as u64) as usize;
        skip -= pull(r, &mut sink[..want], charged)? as u64;
    }
    out.clear();
    out.resize(take, 0);
    let mut got = 0;
    while got < take {
        got += pull(r, &mut out[got..], charged)?;
    }
    Ok(())
}

impl Read for Restart<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len || out.is_empty() {
            return Ok(0);
        }
        if self.charge.over.get() {
            return Err(self.charge.stopped());
        }
        let left = (self.len - self.pos).min(out.len() as u64) as usize;
        let out = &mut out[..left];
        let at = self.pos;
        let ahead_end = self.ahead_at + self.ahead.len() as u64;
        let n = if at >= self.tail_at {
            part(&self.tail, at - self.tail_at, out)
        } else if at >= self.ahead_at && at < ahead_end {
            part(&self.ahead, at - self.ahead_at, out)
        } else if self.live.is_some() && at >= self.live_pos {
            self.forward(out)?
        } else {
            self.restart(at)?;
            part(&self.ahead, 0, out)
        };
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for Restart<'_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let pos = match to {
            SeekFrom::Start(p) => Some(p),
            SeekFrom::End(d) => self.len.checked_add_signed(d),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        };
        self.pos = pos.ok_or_else(|| io::Error::other("a seek to before the start"))?;
        Ok(self.pos)
    }
}

/// Run `with` on the member the reader of the container hands over `handed`th,
/// read again from its start, inside a second reading of the container that
/// runs within the caller's: the decoder it hands over serves the reads that go
/// forward. Only the tests read this way: the walk stops its first reading
/// before the member is visited decoded again, so that the decoder that counted
/// it is let go (`Taking::resumed`).
///
/// `Err` says why the member could not be had; `with` was not run then.
#[cfg(test)]
pub(super) fn redecode(
    plan: &mut Plan,
    again: &Rereader<'_>,
    handed: u64,
    name: &str,
    redo: Redo,
    with: &mut dyn FnMut(&Redecoded<'_>),
) -> Result<(), Reason> {
    let not_opened = |why: &str| Reason {
        kind: ReasonKind::NotExtracted,
        text: why.to_string(),
        at: String::new(),
    };
    if usize::try_from(plan.len).is_err() {
        return Err(not_opened(
            "the member is longer than this build can address",
        ));
    }
    let mut fresh = redo.template.fresh();
    let mut redo = Some(redo);
    let (mut seen, mut ran, mut panicked) = (0u64, false, None);
    let ended = again(&mut fresh, &mut |meta, content, budget| {
        seen += 1;
        if seen != handed {
            return None;
        }
        let (Some(redo), true) = (redo.take(), meta.name == name) else {
            return Some(());
        };
        let held;
        let mut bytes: &[u8];
        let live: &mut dyn Read = match content {
            Some(Member::Stream(r)) => r,
            Some(Member::Bytes(data)) => {
                held = data;
                bytes = &held;
                &mut bytes
            }
            None => return Some(()),
        };
        plan.let_go_of_the_prefix();
        if let Ok(src) = Redecoded::new(plan, live, again, handed, name, redo) {
            // The reading of the container reports a panic as a decoder's:
            // the visit's is kept, and goes on once the reading is left.
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| with(&src))) {
                Ok(()) => ran = true,
                Err(payload) => panicked = Some(payload),
            }
            // As the walk does: its stream charges what the decoder gave when
            // the visit ends, which `add` charged for what it skipped.
            budget.scanned.give_back(src.live_bytes());
        }
        Some(())
    });
    if let Some(payload) = panicked {
        std::panic::resume_unwind(payload);
    }
    match (ran, ended) {
        (true, _) => Ok(()),
        (false, Err(hit)) => Err(Reason {
            kind: ReasonKind::from_limit(hit.kind),
            text: hit.reason,
            at: String::new(),
        }),
        (false, Ok(_)) => Err(not_opened(
            "the container read again does not give the member",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Limits, MemberMeta};
    use std::io::Cursor;

    /// Bytes that tell where they are.
    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 7 % 251) as u8).collect()
    }

    /// Blocks of 1 KiB, eight held: a read-ahead of 2 KiB, and a tail of 3.
    const CACHE: (usize, usize) = (1024, 8192);

    /// A container of one member, `member`, that can be read again.
    struct Container {
        member: Vec<u8>,
        name: &'static str,
        /// How many bytes of the members before it a reading decodes to reach
        /// it, as the reader of a solid block does, charging them as it skips.
        solid: u64,
        /// How many times the container was read.
        reads: Cell<u32>,
        /// How many bytes of the member its decoders have given in all, and
        /// those decoded to reach it.
        decoded: Cell<u64>,
    }

    /// The member's decoder, counting what it gives.
    struct Decoder<'a> {
        data: Cursor<Vec<u8>>,
        decoded: &'a Cell<u64>,
    }

    impl Read for Decoder<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let n = self.data.read(out)?;
            self.decoded.set(self.decoded.get() + n as u64);
            Ok(n)
        }
    }

    impl Container {
        fn new(member: &[u8]) -> Container {
            Container {
                member: member.to_vec(),
                name: "m",
                solid: 0,
                reads: Cell::new(0),
                decoded: Cell::new(0),
            }
        }

        /// The same, in a block whose reading decodes `n` bytes of other
        /// members first.
        fn solid(member: &[u8], n: u64) -> Container {
            Container {
                solid: n,
                ..Container::new(member)
            }
        }

        /// A reading of the container, as a reader makes it: the members it
        /// skips are decoded and charged, and the one it gives is handed over
        /// as a stream under the budget.
        fn reread(
            &self,
            budget: &mut Budget,
            visit: Visit<'_, ()>,
        ) -> Result<Option<()>, LimitHit> {
            self.reads.set(self.reads.get() + 1);
            budget.charge_scan(self.solid)?;
            self.decoded.set(self.decoded.get() + self.solid);
            let mut rdr = Decoder {
                data: Cursor::new(self.member.clone()),
                decoded: &self.decoded,
            };
            let meta = MemberMeta {
                name: self.name.to_string(),
                ..MemberMeta::default()
            };
            crate::stream::emit_stream(&meta, &mut rdr, budget, visit)
        }
    }

    /// The plan of a member `len` bytes long, as counting it makes it.
    fn plan_of(member: &[u8], len: u64) -> Plan {
        let keep = Plan::keep(CACHE).min(member.len());
        Plan::new(
            Vec::new(),
            len,
            member[member.len() - keep..].to_vec(),
            CACHE,
        )
    }

    /// What `with` does with `member` decoded again where a scan may feed
    /// `max` bytes to the matcher, the flag `--flag` sets; the budget after,
    /// and the container, which says how many times it was read (the first is
    /// the one the member's visit runs in) and how much its decoders gave.
    fn decoded_again<R>(
        member: &[u8],
        max: u64,
        with: impl FnOnce(&Redecoded<'_>) -> R,
    ) -> (R, Budget, Container) {
        decoded_in(Container::new(member), max, with)
    }

    /// [`decoded_again`] for a container made as the caller likes.
    fn decoded_in<R>(
        container: Container,
        max: u64,
        with: impl FnOnce(&Redecoded<'_>) -> R,
    ) -> (R, Budget, Container) {
        let member = container.member.clone();
        let member = &member[..];
        let budget = Budget::new(Limits {
            max_scanned_bytes: max,
            scanned_bytes_flag: "--flag",
            ..Limits::default()
        });
        let mut plan = plan_of(member, member.len() as u64);
        let again = |b: &mut Budget, v: Visit<'_, ()>| container.reread(b, v);
        let (mut with, mut out) = (Some(with), None);
        redecode(&mut plan, &again, 1, "m", Redo::of(&budget), &mut |src| {
            out = Some(with.take().expect("run once")(src));
        })
        .expect("the member is read again");
        (out.expect("ran"), budget, container)
    }

    #[test]
    fn reads_that_go_forward_come_from_the_decoder_and_the_end_from_what_was_kept() {
        let member = pattern(40 * 1024 + 100);
        let (_, budget, container) = decoded_again(&member, u64::MAX, |src| {
            assert_eq!(&src.window(0, 4096)[..], &member[..4096]);
            // The last bytes were kept when the length was counted.
            let end = member.len() - 100;
            assert_eq!(&src.window(end, 100)[..], &member[end..]);
        });
        // Four blocks decoded in order, one reading of the container, none
        // to go to the end: and what the decoder gives in order is not charged.
        assert_eq!((container.reads.get(), container.decoded.get()), (1, 4096));
        assert_eq!(budget.scanned.get(), 0);
    }

    #[test]
    fn a_read_that_goes_back_decodes_the_member_again_from_its_start() {
        let member = pattern(40 * 1024 + 100);
        let (_, budget, container) = decoded_again(&member, u64::MAX, |src| {
            // Two blocks, then block 30: the decoder skips the 28 between.
            assert_eq!(&src.window(0, 2048)[..], &member[..2048]);
            assert_eq!(
                &src.window(30 * 1024, 1024)[..],
                &member[30 * 1024..31 * 1024]
            );
            // Block 10 is behind the decoder, and was never read.
            assert_eq!(
                &src.window(10 * 1024, 1024)[..],
                &member[10 * 1024..11 * 1024]
            );
            // Block 11 is what the read behind it kept ahead.
            assert_eq!(
                &src.window(11 * 1024, 1024)[..],
                &member[11 * 1024..12 * 1024]
            );
        });
        // 2 KiB in order, then 28 KiB skipped and 1 KiB in order; then 10 KiB
        // skipped and 2 KiB kept, in a second reading: what is charged is what
        // was skipped and what a second reading gave.
        assert_eq!(container.reads.get(), 2);
        assert_eq!(budget.scanned.get(), 28 * 1024 + 12 * 1024);
    }

    #[test]
    fn a_member_decoded_again_past_what_may_be_scanned_stops_and_says_so() {
        let member = pattern(40 * 1024);
        let (_, budget, container) = decoded_again(&member, 5000, |src| {
            assert_eq!(src.window(0, 4096).len(), 4096);
            // The decoder would skip 15 KiB: past 5000 bytes, so it does not
            // give the block, nor any other.
            assert!(src.window(20 * 1024, 1024).is_empty());
            assert!(src.window(4096, 1024).is_empty());
            assert!(src.window(0, 4096).len() == 4096, "what was read is kept");
            let reasons = src.unread();
            let limit = reasons.limits.expect("a limit");
            assert_eq!(limit.kind, ReasonKind::Limit(LimitKind::MaxScanSize));
            assert!(limit.text.contains("--flag"), "{}", limit.text);
            let hit = src.limit_hit().expect("said by the source");
            assert!(hit.reason.contains("--flag"), "{}", hit.reason);
        });
        assert_eq!(
            container.reads.get(),
            1,
            "nothing is decoded once it is over"
        );
        // The stream the reader hands over stops at the 5000 bytes the meter
        // had room for, of which 4096 were read in order: the skip took what
        // was left of them, and that is what is charged.
        assert_eq!(budget.scanned.get(), 5000 - 4096);
    }

    /// A container whose reading decodes `N` bytes of other members to reach
    /// the one asked for, as a solid block does, and charges them as it skips
    /// them: each reading again costs that, whether it serves a read that goes
    /// back or a pass, and the reading the member's visit runs in too.
    #[test]
    fn what_a_reading_decodes_to_reach_the_member_is_charged_for_each_reading() {
        const N: u64 = 7000;
        let member = pattern(40 * 1024 + 100);
        let len = member.len() as u64;
        let each = |solid: u64| {
            decoded_in(Container::solid(&member, solid), u64::MAX, |src| {
                // Block 0, then block 30: the decoder skips 28 between.
                assert_eq!(&src.window(0, 2048)[..], &member[..2048]);
                assert_eq!(
                    &src.window(30 * 1024, 1024)[..],
                    &member[30 * 1024..31 * 1024]
                );
                // A read that goes back, and a pass over the member.
                assert_eq!(
                    &src.window(10 * 1024, 2048)[..],
                    &member[10 * 1024..12 * 1024]
                );
                let mut got = 0;
                src.chunks(0, src.len(), &mut |_, c| {
                    got += c.len();
                    true
                });
                assert_eq!(got as u64, len);
            })
        };
        let (_, plain, plain_container) = each(0);
        let (_, solid, solid_container) = each(N);
        // The reading of the visit, the one that went back, and the pass.
        let readings = u64::from(solid_container.reads.get());
        assert_eq!(readings, 3);
        assert_eq!(plain_container.reads.get(), 3);
        assert_eq!(solid.scanned.get() - plain.scanned.get(), readings * N);
        assert_eq!(
            solid_container.decoded.get() - plain_container.decoded.get(),
            readings * N
        );
    }

    /// A pass over a member through `chunks` decodes it once, in one reading of
    /// the container, whatever the cache holds: not once for each read-ahead.
    #[test]
    fn a_second_pass_decodes_the_member_about_once() {
        // Sixty blocks and a bit; four held, a read-ahead of one.
        let member = pattern(60 * 1024 + 100);
        let (_, budget, container) = decoded_again(&member, u64::MAX, |src| {
            let pass = |at: usize| {
                let mut got = Vec::new();
                src.chunks(at, src.len(), &mut |_, c| {
                    got.extend_from_slice(c);
                    true
                });
                got
            };
            // The first pass is the decoder's own, in order.
            assert_eq!(pass(0), member);
            // The second and a third go back: a reading of the container each.
            assert_eq!(pass(0), member);
            assert_eq!(pass(0), member);
            // And one that begins in the middle decodes up to there and on.
            assert_eq!(pass(20 * 1024 + 7)[..], member[20 * 1024 + 7..]);
        });
        assert_eq!(container.reads.get(), 1 + 3);
        // The decoder in order, as far as the kept end (58 blocks), then three
        // passes, each decoding the member once (the last skips up to the
        // block it begins in and goes on), and charged.
        let len = member.len() as u64;
        assert_eq!(container.decoded.get(), 58 * 1024 + 3 * len);
        assert_eq!(budget.scanned.get(), 3 * len);
    }

    /// A window of many blocks is one pass over them, as a pass of chunks is:
    /// read a block at a time, it would read the container again for each
    /// read-ahead.
    #[test]
    fn a_window_of_many_blocks_decodes_the_member_once() {
        let member = pattern(60 * 1024 + 100);
        let (_, budget, container) = decoded_again(&member, u64::MAX, |src| {
            // The decoder's own pass, in order, to the end.
            src.chunks(0, src.len(), &mut |_, _| true);
            // The whole, and then a part of it from the middle: neither is held.
            assert!(src.window(0, src.len())[..] == member[..]);
            assert!(
                src.window(20 * 1024 + 7, 30 * 1024)[..] == member[20 * 1024 + 7..50 * 1024 + 7]
            );
        });
        assert_eq!(container.reads.get(), 1 + 2);
        let len = member.len() as u64;
        assert!(container.decoded.get() <= 3 * len);
        assert!(budget.scanned.get() <= 2 * len);
    }

    /// A search over the member, and a pass of windows with bytes around them,
    /// each read the container once, as a pass of chunks does: not once for
    /// each read-ahead.
    #[test]
    fn a_search_and_a_pass_of_windows_decode_the_member_about_once() {
        let mut member = pattern(60 * 1024 + 100);
        member[55_000..55_008].copy_from_slice(b"NEEDLE!!");
        let len = member.len();
        let (_, budget, container) = decoded_again(&member, u64::MAX, |src| {
            // The decoder's own pass, in order, as far as the needle.
            assert_eq!(src.find(b"NEEDLE!!", 0, len), Some(55_000));
            // Going back: a search from the start, and one across a seam of
            // its chunks, a window pass with 100 bytes around each.
            assert_eq!(src.find(b"NEEDLE!!", 100, len), Some(55_000));
            assert_eq!(src.find(b"E!!", 54_990, len), Some(55_005));
            assert_eq!(src.find(b"NEEDLE!?", 0, len), None);
            let mut got = Vec::new();
            let done = crate::source::windows(src, 0..len, 4096, (100, 100), &mut |w| {
                got.push((w.from, w.bytes.to_vec()));
                true
            });
            assert!(done);
            assert_eq!(got.len(), 16);
            for (from, w) in got {
                assert_eq!(w[..], member[from..from + w.len()]);
            }
        });
        // The reading of the decoder, then one for each of the three passes
        // that was not held: the search from the start, the one that found
        // nothing and the windows. The search across a seam was held.
        assert_eq!(container.reads.get(), 1 + 3);
        let len = len as u64;
        assert!(
            container.decoded.get() <= 4 * len,
            "{}",
            container.decoded.get()
        );
        assert!(budget.scanned.get() <= 3 * len, "{}", budget.scanned.get());
    }

    #[test]
    fn a_member_decoded_again_names_the_flag_of_the_tool_that_runs() {
        let member = pattern(8 * 1024);
        let container = Container::new(&member);
        let mut plan = plan_of(&member, member.len() as u64);
        for flag in ["--max-matcher-bytes", "--max-extracted-bytes"] {
            let budget = Budget::new(Limits {
                max_scanned_bytes: 1000,
                scanned_bytes_flag: flag,
                ..Limits::default()
            });
            let again = |b: &mut Budget, v: Visit<'_, ()>| container.reread(b, v);
            redecode(&mut plan, &again, 1, "m", Redo::of(&budget), &mut |src| {
                assert!(src.window(4096, 1024).is_empty());
                let said = [
                    src.limit_hit().expect("a limit").reason,
                    src.unread().limits.expect("a reason").text,
                ];
                for said in said {
                    assert!(said.contains(flag), "{said}");
                    let other = ["--max-matcher-bytes", "--max-extracted-bytes"]
                        .into_iter()
                        .find(|f| *f != flag)
                        .unwrap();
                    assert!(!said.contains(other), "{said}");
                }
            })
            .expect("read again");
        }
    }

    #[test]
    fn a_member_that_decodes_shorter_the_second_time_is_a_failed_read_not_an_end() {
        let container = Container::new(&pattern(3000));
        let budget = Budget::new(Limits::default());
        // Counted as 5000 bytes, with none of its end kept.
        let mut plan = Plan::new(Vec::new(), 5000, Vec::new(), CACHE);
        let again = |b: &mut Budget, v: Visit<'_, ()>| container.reread(b, v);
        let mut ran = false;
        redecode(&mut plan, &again, 1, "m", Redo::of(&budget), &mut |src| {
            ran = true;
            assert_eq!(src.window(0, 2048).len(), 2048);
            assert!(src.window(2048, 1024).is_empty());
            assert!(src.read_error().is_some());
            assert!(src.unread().unscannable.is_some());
        })
        .expect("read again");
        assert!(ran);
    }

    #[test]
    fn a_container_that_does_not_give_the_member_is_not_read() {
        let container = Container::new(&pattern(100));
        let budget = Budget::new(Limits::default());
        let mut plan = plan_of(&pattern(100), 100);
        let again = |b: &mut Budget, v: Visit<'_, ()>| container.reread(b, v);
        let got = redecode(
            &mut plan,
            &again,
            1,
            "other",
            Redo::of(&budget),
            &mut |_| panic!("the member is not that one"),
        );
        assert!(got.is_err());
        let got = redecode(&mut plan, &again, 2, "m", Redo::of(&budget), &mut |_| {
            panic!("there is no second member")
        });
        assert!(got.is_err());
    }
}
