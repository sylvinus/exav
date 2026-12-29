//! Regular expressions over a [`ByteSource`], answering what a `regex`
//! `meta::Regex` answers over the same bytes held in memory.
//!
//! `meta::Regex` finds a leftmost-first match with a forward lazy DFA, which
//! reports where the match ends, then an anchored reverse lazy DFA run back from
//! that end, which reports where it starts. Both are driven here one byte at a
//! time through the source, so nothing is held but the DFAs' caches. The
//! start states, the one-byte delay of match states and the end-of-input
//! transitions are handled as `regex-automata`'s own searches handle them.
//!
//! A lazy DFA cannot follow everything a `meta::Regex` can: a Unicode word
//! boundary against a non-ASCII byte makes it quit. That is reported as
//! [`GaveUp`], never as an answer.
//!
//! A pattern every match of which begins with one of a few literals is
//! searched as `meta::Regex` searches it: while the forward DFA is in its start
//! state, a prefilter finds the next place such a literal occurs and the bytes
//! before it are not stepped. They are counted as read all the same, so what a
//! search reads, which is what it is charged, does not depend on the prefilter.

use std::borrow::Cow;
use std::collections::VecDeque;

use regex_automata::hybrid::LazyStateID;
use regex_automata::hybrid::dfa::{Cache, DFA};
use regex_automata::nfa::thompson::{self, WhichCaptures};
use regex_automata::util::prefilter::Prefilter;
use regex_automata::util::start;
use regex_automata::util::syntax;
use regex_automata::{Anchored, MatchKind, Span};
use regex_syntax::hir::Hir;

use crate::byte_source::ByteSource;

/// Bytes read from the source at a time.
const STEP: usize = 64 * 1024;

/// What the state tables of one DFA take when the caller gives no other
/// bound, and the room a pattern whose NFA needs more than the caller's is
/// built with.
const DEFAULT_CACHE_BYTES: usize = 16 << 20;

/// The DFAs met a construct they cannot follow over these bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GaveUp;

/// The lazy DFAs' state tables, grown as a search needs them.
pub(crate) struct Caches {
    fwd: Cache,
    rev: Cache,
    /// The cache of [`StreamRegex::counting`], made when it is first used.
    counting: Option<Cache>,
    /// What the searches made with these caches since [`Self::take_read`] are
    /// charged: the bytes the forward DFA reads and, for each match, its
    /// length, for the run back over it. That run reads no more than the
    /// forward one did, and where it stops depends on what the caller knows of
    /// where a match can start, which the charge must not.
    #[cfg_attr(not(feature = "yara"), allow(dead_code))]
    read: usize,
}

impl Caches {
    /// The bytes the searches since the last call read.
    #[cfg_attr(not(feature = "yara"), allow(dead_code))]
    pub(crate) fn take_read(&mut self) -> usize {
        std::mem::take(&mut self.read)
    }

    /// The memory the DFAs' state tables take.
    #[cfg_attr(not(feature = "yara"), allow(dead_code))]
    pub(crate) fn memory(&self) -> usize {
        self.fwd.memory_usage() + self.rev.memory_usage()
    }
}

#[cfg(test)]
thread_local! {
    /// How many times [`StreamRegex::read_forward`] ran on this thread.
    pub(crate) static READ_FORWARD_RUNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// The bytes searches on this thread skipped by what [`Starts`] told.
    pub(crate) static HINT_SKIPPED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A forward search that is handed the bytes after the ones it has taken.
struct Forward {
    sid: LazyStateID,
    /// Where the last match it saw ends.
    end: Option<usize>,
    /// Where it began.
    start: usize,
    /// The next byte it takes; where it stopped, once it is over.
    at: usize,
    /// It may skip to the next candidate while in a start state: a search
    /// that is not anchored, of a regex that has a [`Skip`].
    skip: bool,
}

/// How a search skips to where a match can begin.
struct Skip {
    /// Finds an occurrence of a literal every match begins with, if there is
    /// one. Without it a search skips only by the [`Starts`] it is given.
    pre: Option<Prefilter>,
    /// One less than the longest literal: one that begins in this many of the
    /// last bytes of a window may end in the next.
    reach: usize,
    /// The start state does not depend on the byte before it.
    universal: bool,
}

/// Most stretches kept apart for one pattern. With thousands of patterns
/// followed, this bounds what the hints take.
pub(crate) const STARTS_KEPT: usize = 128;

/// Join neighbouring stretches two by two, and say how many are left: at the
/// front of `spans`. Each covers what the two did.
pub(crate) fn join_pairs(spans: &mut [(usize, usize)]) -> usize {
    let left = spans.len().div_ceil(2);
    for i in 0..left {
        let (mut lo, mut hi) = spans[2 * i];
        if let Some(&(a, b)) = spans.get(2 * i + 1) {
            (lo, hi) = (lo.min(a), hi.max(b));
        }
        spans[i] = (lo, hi);
    }
    left
}

/// Where matches can begin, as told by a search made for the caller: the
/// stretches below `known`, and everywhere from `known` on. Past
/// [`STARTS_KEPT`] they are joined, which only makes a search step more.
#[derive(Default)]
pub(crate) struct Starts {
    /// `lo..=hi`, apart and in order.
    spans: VecDeque<(usize, usize)>,
    known: usize,
}

impl Starts {
    /// A match can begin anywhere in `lo..=hi`.
    fn add(&mut self, mut lo: usize, mut hi: usize) {
        while let Some(&(a, b)) = self.spans.back()
            && b.saturating_add(1) >= lo
        {
            (lo, hi) = (lo.min(a), hi.max(b));
            self.spans.pop_back();
        }
        if self.spans.len() == STARTS_KEPT {
            let left = join_pairs(self.spans.make_contiguous());
            self.spans.truncate(left);
        }
        self.spans.push_back((lo, hi));
    }

    /// No search begins before `at` any more.
    fn forget(&mut self, at: usize) {
        while self.spans.front().is_some_and(|&(_, hi)| hi < at) {
            self.spans.pop_front();
        }
    }

    /// The first place at or after `at` where a match can begin, and the last
    /// of the stretch it is in; `None` when `at` is past what is known.
    fn next(&self, at: usize) -> Option<(usize, usize)> {
        if at >= self.known {
            return None;
        }
        let i = self.spans.partition_point(|&(_, hi)| hi < at);
        Some(match self.spans.get(i) {
            Some(&(lo, hi)) if lo < self.known => (lo.max(at), hi),
            _ => (self.known, self.known),
        })
    }
}

pub(crate) struct StreamRegex {
    fwd: DFA,
    rev: DFA,
    /// The pattern can only match at the start of a search.
    anchored: bool,
    /// The most bytes a match can span, if the pattern has a longest.
    max_len: Option<usize>,
    /// The most bytes from the start of a match to a literal that it holds,
    /// if the caller knows one ([`Self::hinted`]).
    lead: Option<usize>,
    /// Where the forward search may skip, if the pattern begins with literals.
    skip: Option<Skip>,
    /// A forward DFA that does not tell start states apart, for
    /// [`Self::read_forward`]: tagged start states slow a search that does
    /// not skip. Only a regex that skips has one.
    counting: Option<DFA>,
}

impl StreamRegex {
    /// The regex `regex::bytes::RegexBuilder::new(pattern)` builds, with
    /// `unicode(false)` and `size_limit(nfa_limit)`: bytes matched as PCRE does
    /// without UTF. `None` where that would fail, or where the lazy DFAs cannot
    /// be built.
    pub(crate) fn bytes_regex(pattern: &str, nfa_limit: usize) -> Option<Self> {
        let config = syntax::Config::new().utf8(false).unicode(false);
        let hir = syntax::parse_with(pattern, &config).ok()?;
        Self::from_hir(&hir, Some(nfa_limit), DEFAULT_CACHE_BYTES)
    }

    /// A regex over a parsed pattern, matching as a `meta::Regex` built from
    /// the same HIR does. The state tables of each DFA take `cache_bytes` at
    /// most (more when the pattern cannot be built with less).
    pub(crate) fn from_hir(
        hir: &Hir,
        nfa_limit: Option<usize>,
        cache_bytes: usize,
    ) -> Option<Self> {
        Self::build(hir, nfa_limit, cache_bytes, None, false)
    }

    /// [`Self::from_hir`], for a regex whose caller searches for literals that
    /// every match holds: `lead`, if known, is the most bytes from the start
    /// of a match to one of them. Where that bounds how far a match starts
    /// from its literal ([`Self::reach`]), the caller may tell an
    /// [`Enumerator`] where matches can begin ([`Enumerator::hint`]).
    #[cfg_attr(not(feature = "yara"), allow(dead_code))]
    pub(crate) fn hinted(
        hir: &Hir,
        nfa_limit: Option<usize>,
        cache_bytes: usize,
        lead: Option<usize>,
    ) -> Option<Self> {
        let known = lead.is_some() || hir.properties().maximum_len().is_some();
        Self::build(hir, nfa_limit, cache_bytes, lead, known)
    }

    fn build(
        hir: &Hir,
        nfa_limit: Option<usize>,
        cache_bytes: usize,
        lead: Option<usize>,
        hinted: bool,
    ) -> Option<Self> {
        let nfa_config = thompson::Config::new()
            .utf8(false)
            .nfa_size_limit(nfa_limit)
            .which_captures(WhichCaptures::None);
        let nfa = thompson::Compiler::new()
            .configure(nfa_config.clone())
            .build_from_hir(hir)
            .ok()?;
        let nfarev = thompson::Compiler::new()
            .configure(nfa_config.reverse(true))
            .build_from_hir(hir)
            .ok()?;
        let anchored = nfa.is_always_start_anchored();
        let max_len = hir.properties().maximum_len();
        // A DFA that quits on non-ASCII bytes must see them, so it skips none.
        let skip = (!anchored && !nfa.look_set_any().contains_word_unicode())
            .then(|| Prefilter::from_hir_prefix(MatchKind::LeftmostFirst, hir))
            .filter(|pre| pre.is_some() || hinted)
            .map(|pre| Skip {
                reach: pre
                    .as_ref()
                    .map_or(0, |p| p.max_needle_len().saturating_sub(1)),
                universal: nfa.look_set_prefix_any().is_empty(),
                pre,
            });
        let dfas = |capacity: usize| {
            let config = DFA::config()
                .unicode_word_boundary(true)
                // Clearing the cache is slower, never wrong; giving up would be.
                .minimum_cache_clear_count(None)
                .cache_capacity(capacity);
            let leftmost = config.clone().match_kind(MatchKind::LeftmostFirst);
            let counting = match skip {
                Some(_) => Some(
                    DFA::builder()
                        .configure(leftmost.clone())
                        .build_from_nfa(nfa.clone())
                        .ok()?,
                ),
                None => None,
            };
            let fwd = DFA::builder()
                // Start states are told apart where a search may skip.
                .configure(leftmost.specialize_start_states(skip.is_some()))
                .build_from_nfa(nfa.clone())
                .ok()?;
            let rev = DFA::builder()
                .configure(config.match_kind(MatchKind::All))
                .build_from_nfa(nfarev.clone())
                .ok()?;
            Some((fwd, rev, counting))
        };
        // A capacity under what the NFA needs fails to build.
        let (fwd, rev, counting) = dfas(cache_bytes).or_else(|| dfas(DEFAULT_CACHE_BYTES))?;
        Some(StreamRegex {
            fwd,
            rev,
            anchored,
            max_len,
            lead,
            skip,
            counting,
        })
    }

    /// The most bytes from the start of a match to a literal the caller
    /// looks for in it, if it is known: no match starts further back from
    /// where that literal occurs than this. The longest match is such a bound,
    /// and so is the lead.
    #[cfg_attr(not(feature = "yara"), allow(dead_code))]
    pub(crate) fn reach(&self) -> Option<usize> {
        match (self.max_len, self.lead) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Whether a search skips to the next occurrence of the literals every
    /// match begins with, rather than stepping the bytes before it.
    #[cfg_attr(not(feature = "yara"), allow(dead_code))]
    pub(crate) fn skips(&self) -> bool {
        self.skip.as_ref().is_some_and(|sk| sk.pre.is_some())
    }

    /// Whether a search can use what the caller knows of where matches begin.
    #[cfg_attr(not(feature = "yara"), allow(dead_code))]
    pub(crate) fn takes_hints(&self) -> bool {
        self.skip.is_some() && self.reach().is_some()
    }

    /// Scratch space for searches with this regex, kept across searches.
    pub(crate) fn caches(&self) -> Caches {
        Caches {
            fwd: self.fwd.create_cache(),
            rev: self.rev.create_cache(),
            counting: None,
            read: 0,
        }
    }

    /// Whether the pattern matches anywhere in `src`.
    pub(crate) fn is_match(&self, src: &dyn ByteSource) -> Result<bool, GaveUp> {
        let mut caches = self.caches();
        Ok(self
            .forward(&mut caches, src, 0, true, Anchored::No)?
            .is_some())
    }

    /// What [`Self::find`] charges from `start` over `data`, which a
    /// `meta::Regex` search does not say: the forward DFA's bytes, and
    /// `match_len` for the run back over the match. At most `room` + 1 are
    /// looked at; a search that goes on after `room` is cut there, and the
    /// count is more than `room`. `None` where the DFA gives up.
    #[cfg_attr(not(feature = "yara"), allow(dead_code))]
    pub(crate) fn read_forward(
        &self,
        caches: &mut Caches,
        data: &[u8],
        start: usize,
        room: usize,
        match_len: usize,
    ) -> Option<usize> {
        #[cfg(test)]
        READ_FORWARD_RUNS.with(|n| n.set(n.get() + 1));
        let end = data.len().min(start.saturating_add(room).saturating_add(1));
        let input = regex_automata::Input::new(data).span(start..end);
        let (dfa, cache) = match &self.counting {
            Some(dfa) => (
                dfa,
                caches.counting.get_or_insert_with(|| dfa.create_cache()),
            ),
            None => (&self.fwd, &mut caches.fwd),
        };
        let (before, clears) = (cache.search_total_len(), cache.clear_count());
        dfa.try_search_fwd(cache, &input).ok()?;
        (cache.clear_count() == clears).then(|| {
            cache
                .search_total_len()
                .saturating_sub(before)
                .saturating_add(match_len)
        })
    }

    /// The leftmost-first match starting at or after `start`, as `(start,
    /// end)`: what `meta::Regex::find` returns for `Input::new(bytes).span(start..)`.
    pub(crate) fn find(
        &self,
        caches: &mut Caches,
        src: &dyn ByteSource,
        start: usize,
    ) -> Result<Option<(usize, usize)>, GaveUp> {
        let Some(end) = self.forward(caches, src, start, false, Anchored::No)? else {
            return Ok(None);
        };
        let from = match end == start || self.anchored {
            true => start,
            false => self
                .reverse(src, &mut caches.rev, start, end)?
                .ok_or(GaveUp)?,
        };
        caches.read = caches.read.saturating_add(end - from);
        Ok(Some((from, end)))
    }

    /// The end of the leftmost-first match that starts at `start`, if one
    /// does: what `meta::Regex::find` returns for that span, anchored.
    #[cfg_attr(not(feature = "yara"), allow(dead_code))]
    pub(crate) fn find_at(
        &self,
        caches: &mut Caches,
        src: &dyn ByteSource,
        start: usize,
    ) -> Result<Option<usize>, GaveUp> {
        self.forward(caches, src, start, false, Anchored::Yes)
    }

    /// The matches `meta::Regex::find_iter` yields over `src`, until `f`
    /// returns `false`.
    #[cfg(test)]
    pub(crate) fn for_each(
        &self,
        src: &dyn ByteSource,
        f: &mut dyn FnMut(usize, usize) -> bool,
    ) -> Result<(), GaveUp> {
        let mut caches = self.caches();
        let len = src.len();
        let mut start = 0;
        let mut last_end: Option<usize> = None;
        while start <= len {
            let Some((mut s, mut e)) = self.find(&mut caches, src, start)? else {
                return Ok(());
            };
            // An empty match where the last one ended is skipped by searching
            // again one byte on.
            if s == e && Some(e) == last_end {
                start += 1;
                if start > len {
                    return Ok(());
                }
                match self.find(&mut caches, src, start)? {
                    Some(m) => (s, e) = m,
                    None => return Ok(()),
                }
            }
            if !f(s, e) {
                return Ok(());
            }
            start = e;
            last_end = Some(e);
        }
        Ok(())
    }

    /// End of the leftmost-first match starting at or after `start` (the first
    /// match end at all when `earliest`), or at `start` when `anchored`.
    fn forward(
        &self,
        caches: &mut Caches,
        src: &dyn ByteSource,
        start: usize,
        earliest: bool,
        anchored: Anchored,
    ) -> Result<Option<usize>, GaveUp> {
        let mut at = start;
        let out = self.forward_to(&mut caches.fwd, src, start, earliest, anchored, &mut at);
        caches.read = caches.read.saturating_add(at.saturating_sub(start));
        out
    }

    /// [`Self::forward`], leaving in `at` where it stopped reading.
    fn forward_to(
        &self,
        cache: &mut Cache,
        src: &dyn ByteSource,
        start: usize,
        earliest: bool,
        anchored: Anchored,
        at: &mut usize,
    ) -> Result<Option<usize>, GaveUp> {
        let len = src.len();
        if start > len {
            return Ok(None);
        }
        let behind = (start > 0).then(|| byte(src, start - 1));
        let mut f = self.forward_begin(cache, start, behind, anchored)?;
        while f.at < len {
            let w = src.window(f.at, (len - f.at).min(STEP));
            if w.is_empty() {
                return Err(GaveUp);
            }
            let taken = self.forward_take(cache, &mut f, &w, earliest, None);
            *at = f.at;
            if let Some(end) = taken? {
                return Ok(end);
            }
        }
        self.forward_eoi(cache, f)
    }

    /// A forward search from `start`, given the byte before it if there is one.
    fn forward_begin(
        &self,
        cache: &mut Cache,
        start: usize,
        behind: Option<u8>,
        anchored: Anchored,
    ) -> Result<Forward, GaveUp> {
        let config = start::Config::new().anchored(anchored).look_behind(behind);
        let sid = self.fwd.start_state(cache, &config).map_err(|_| GaveUp)?;
        Ok(Forward {
            sid,
            end: None,
            start,
            at: start,
            skip: self.skip.is_some() && !anchored.is_anchored(),
        })
    }

    /// Hand the search `w`, the bytes that follow those it has taken.
    /// `Some(end)` when the search is over, `end` being where its match ends
    /// if it found one; `None` when it wants more. `earliest` ends it at the
    /// first match end.
    fn forward_take(
        &self,
        cache: &mut Cache,
        f: &mut Forward,
        w: &[u8],
        earliest: bool,
        starts: Option<&Starts>,
    ) -> Result<Option<Option<usize>>, GaveUp> {
        let skip = self
            .skip
            .as_ref()
            .filter(|sk| f.skip && (starts.is_some() || sk.pre.is_some()));
        // Whether there may still be bytes of `w` to skip.
        let mut candidates = skip.is_some();
        // Below this a match may begin anywhere: nothing to skip.
        let mut quiet = 0;
        let mut i = 0;
        if let Some(sk) = skip
            && f.sid.is_start()
            && f.end.is_none()
        {
            i = self.skip_ahead(cache, f, w, 0, sk, starts, (&mut candidates, &mut quiet))?;
        }
        while let Some(&b) = w.get(i) {
            f.sid = next(&self.fwd, cache, f.sid, b)?;
            i += 1;
            if f.sid.is_tagged() {
                // Matches are delayed by one byte: this state says a match
                // ended just before `f.at`.
                if f.sid.is_match() {
                    f.end = Some(f.at);
                    if earliest {
                        return Ok(Some(f.end));
                    }
                } else if f.sid.is_dead() {
                    return Ok(Some(f.end));
                } else if f.sid.is_quit() {
                    return Err(GaveUp);
                } else if candidates
                    && f.at >= quiet
                    && f.end.is_none()
                    && let Some(sk) = skip
                {
                    // Not while a match is pending, as `regex-automata`'s own
                    // searches do: the DFA may still be resolving which it reports.
                    f.at += 1;
                    let found = (&mut candidates, &mut quiet);
                    i = self.skip_ahead(cache, f, w, i, sk, starts, found)?;
                    continue;
                }
            }
            f.at += 1;
        }
        Ok(None)
    }

    /// The search `f` is in a start state, about to take `w[from..]`: skip the
    /// bytes before the next place a match can begin, as `starts` tells it, or
    /// else before the next place a literal that every match begins with
    /// occurs. Returns the index in `w` of the next byte to take. Clears
    /// `candidates` when there is no more to skip: `at` is past what `starts`
    /// knows, or none of the literals occurs in `w[from..]` in full, and then
    /// the bytes before the last `reach` are skipped and those it leaves are
    /// taken, since a literal may go on in the next bytes. Sets `quiet` to
    /// where the stretch of possible beginnings ends.
    #[allow(clippy::too_many_arguments)]
    fn skip_ahead(
        &self,
        cache: &mut Cache,
        f: &mut Forward,
        w: &[u8],
        from: usize,
        sk: &Skip,
        starts: Option<&Starts>,
        (candidates, quiet): (&mut bool, &mut usize),
    ) -> Result<usize, GaveUp> {
        let to = match (starts, &sk.pre) {
            (Some(starts), _) => match starts.next(f.at) {
                Some((next, last)) => {
                    *quiet = last.saturating_add(1);
                    from + (next - f.at).min(w.len() - from)
                }
                None => {
                    *candidates = false;
                    from
                }
            },
            (None, Some(pre)) => match pre.find(w, Span::from(from..w.len())) {
                Some(found) => found.start,
                None => {
                    *candidates = false;
                    w.len().saturating_sub(sk.reach).max(from)
                }
            },
            (None, None) => from,
        };
        #[cfg(test)]
        if starts.is_some() {
            HINT_SKIPPED.with(|n| n.set(n.get() + (to - from)));
        }
        if to > from {
            f.at += to - from;
            if !sk.universal {
                let config = start::Config::new()
                    .anchored(Anchored::No)
                    .look_behind(Some(w[to - 1]));
                f.sid = self.fwd.start_state(cache, &config).map_err(|_| GaveUp)?;
            }
        }
        Ok(to)
    }

    /// The object ended after the bytes the search took: where its match
    /// ends, if it found one.
    fn forward_eoi(&self, cache: &mut Cache, f: Forward) -> Result<Option<usize>, GaveUp> {
        let sid = self.fwd.next_eoi_state(cache, f.sid).map_err(|_| GaveUp)?;
        Ok(if sid.is_match() { Some(f.at) } else { f.end })
    }

    /// Start of the match ending at `end`, found by the anchored reverse DFA
    /// run back towards `start`.
    fn reverse(
        &self,
        src: &dyn ByteSource,
        cache: &mut Cache,
        start: usize,
        end: usize,
    ) -> Result<Option<usize>, GaveUp> {
        let behind = (end < src.len()).then(|| byte(src, end));
        let config = start::Config::new()
            .anchored(Anchored::Yes)
            .look_behind(behind);
        let mut sid = self.rev.start_state(cache, &config).map_err(|_| GaveUp)?;
        let mut from = None;
        let mut hi = end;
        while hi > start {
            let lo = hi.saturating_sub(STEP).max(start);
            let w = src.window(lo, hi - lo);
            if w.len() != hi - lo {
                return Err(GaveUp);
            }
            for (k, &b) in w.iter().enumerate().rev() {
                let at = lo + k;
                sid = next(&self.rev, cache, sid, b)?;
                if sid.is_tagged() {
                    if sid.is_match() {
                        from = Some(at + 1);
                    } else if sid.is_dead() {
                        return Ok(from);
                    } else if sid.is_quit() {
                        return Err(GaveUp);
                    }
                }
            }
            hi = lo;
        }
        if start > 0 {
            sid = next(&self.rev, cache, sid, byte(src, start - 1))?;
            if sid.is_match() {
                from = Some(start);
            } else if sid.is_quit() {
                return Err(GaveUp);
            }
        } else {
            sid = self.rev.next_eoi_state(cache, sid).map_err(|_| GaveUp)?;
            if sid.is_match() {
                from = Some(0);
            }
        }
        Ok(from)
    }
}

/// The matches a loop of [`StreamRegex::find`] enumerates over an object,
/// each search beginning one byte after the start of the last match, found as
/// the object's bytes arrive in order. Each match comes with what the searches
/// which found it are charged, as [`Caches::take_read`] counts it.
#[cfg_attr(not(feature = "yara"), allow(dead_code))]
pub(crate) struct Enumerator<'a> {
    sr: &'a StreamRegex,
    caches: Caches,
    /// The search under way; none once the enumeration is over.
    search: Option<Forward>,
    /// What the first match is charged beyond what its search reads: the
    /// bytes before where the enumeration began, which a search from the start
    /// of the object reads too.
    skipped: usize,
    /// Where matches can begin, if the caller tells.
    starts: Option<Starts>,
}

/// Where an enumeration begins: the offset, and the byte before it, which
/// the first search needs and which is read once, when the begin is made,
/// whatever the number of times the enumeration is made after it.
#[derive(Clone, Copy)]
pub(crate) struct Begin {
    first: usize,
    behind: Option<u8>,
}

#[cfg_attr(not(feature = "yara"), allow(dead_code))]
impl Begin {
    /// The begin at `first` of an enumeration over `src`.
    pub(crate) fn at(src: &dyn ByteSource, first: usize) -> Self {
        let behind = (first > 0 && first <= src.len()).then(|| byte(src, first - 1));
        Begin { first, behind }
    }
}

#[cfg_attr(not(feature = "yara"), allow(dead_code))]
impl<'a> Enumerator<'a> {
    /// The enumeration of the matches that start at or after `begin`: none
    /// if that is past `len`, the length of the object.
    pub(crate) fn new(sr: &'a StreamRegex, len: usize, begin: Begin) -> Result<Self, GaveUp> {
        let Begin { first, behind } = begin;
        let mut caches = sr.caches();
        let search = if first > len {
            None
        } else {
            Some(sr.forward_begin(&mut caches.fwd, first, behind, Anchored::No)?)
        };
        Ok(Enumerator {
            sr,
            caches,
            search,
            skipped: first,
            starts: None,
        })
    }

    /// From here on the caller tells where matches can begin ([`Self::hint`],
    /// [`Self::known_to`]), and the searches skip the rest. Nothing where the
    /// regex cannot use it.
    pub(crate) fn expect_hints(&mut self) {
        self.starts = self.sr.takes_hints().then(Starts::default);
    }

    /// Every match holds one of some literals, and one was found at `at..=last`
    /// (each place it starts at, or `slack` bytes past).
    pub(crate) fn hint(&mut self, at: usize, last: usize, slack: usize) {
        if let (Some(starts), Some(reach)) = (&mut self.starts, self.sr.reach()) {
            starts.add(at.saturating_sub(reach.saturating_add(slack)), last);
        }
    }

    /// Every such literal found before `end` has been told: one found later is
    /// at `end` or past it, with `slack` as in [`Self::hint`].
    pub(crate) fn known_to(&mut self, end: usize, last: bool, slack: usize) {
        if let (Some(starts), Some(reach)) = (&mut self.starts, self.sr.reach()) {
            starts.known = match last {
                true => usize::MAX,
                false => end.saturating_sub(reach.saturating_add(slack)),
            };
        }
    }

    /// The memory the searches' state tables take.
    pub(crate) fn memory(&self) -> usize {
        self.caches.memory()
    }

    /// Whether no more matches can come.
    pub(crate) fn is_over(&self) -> bool {
        self.search.is_none()
    }

    /// The next byte the search under way takes, unless the enumeration is over.
    pub(crate) fn next_at(&self) -> Option<usize> {
        self.search.as_ref().map(|f| f.at)
    }

    /// No more matches can come: the state tables are not needed.
    fn stop(&mut self) {
        self.search = None;
        self.caches = self.sr.caches();
    }

    /// The bytes `at..at + w.len()` of `src`, which follow those given
    /// before. Each match found goes to `on_match(start, end, read)`, which
    /// says whether to go on. `Ok(false)` once the enumeration is over.
    pub(crate) fn feed(
        &mut self,
        src: &dyn ByteSource,
        at: usize,
        w: &[u8],
        on_match: &mut dyn FnMut(usize, usize, usize) -> bool,
    ) -> Result<bool, GaveUp> {
        self.drive(src, at, w, false, on_match)
    }

    /// `src` ends after the bytes given: the matches that remain.
    pub(crate) fn finish(
        &mut self,
        src: &dyn ByteSource,
        on_match: &mut dyn FnMut(usize, usize, usize) -> bool,
    ) -> Result<(), GaveUp> {
        self.drive(src, src.len(), &[], true, on_match).map(|_| ())
    }

    /// Take the bytes up to `at + w.len()`, those before `at` being read
    /// from `src` again when a search starts over inside them.
    fn drive(
        &mut self,
        src: &dyn ByteSource,
        at: usize,
        w: &[u8],
        last: bool,
        on_match: &mut dyn FnMut(usize, usize, usize) -> bool,
    ) -> Result<bool, GaveUp> {
        let upto = at + w.len();
        loop {
            let Some(f) = self.search.as_mut() else {
                return Ok(false);
            };
            let mut over = None;
            while f.at < upto {
                let chunk = if f.at >= at {
                    Cow::Borrowed(&w[f.at - at..])
                } else {
                    src.window(f.at, (at - f.at).min(STEP))
                };
                if chunk.is_empty() {
                    return Err(GaveUp);
                }
                if let Some(end) = self.sr.forward_take(
                    &mut self.caches.fwd,
                    f,
                    &chunk,
                    false,
                    self.starts.as_ref(),
                )? {
                    over = Some(end);
                    break;
                }
            }
            if let Some(starts) = &mut self.starts {
                starts.forget(f.start);
            }
            let (start, read, end) = match over {
                Some(end) => (f.start, f.at - f.start, end),
                None if last => {
                    let (start, read) = (f.start, f.at - f.start);
                    let f = self.search.take().ok_or(GaveUp)?;
                    let end = self.sr.forward_eoi(&mut self.caches.fwd, f)?;
                    (start, read, end)
                }
                None => return Ok(true),
            };
            let Some(end) = end else {
                self.stop();
                return Ok(false);
            };
            let s = match end == start || self.sr.anchored {
                true => start,
                false => self
                    .sr
                    .reverse(src, &mut self.caches.rev, start, end)?
                    .ok_or(GaveUp)?,
            };
            let read = read
                .saturating_add(std::mem::take(&mut self.skipped))
                .saturating_add(end - s);
            let go_on = on_match(s, end, read);
            let next = s + 1;
            if !go_on || next > src.len() {
                self.stop();
                return Ok(false);
            }
            let behind = Some(byte(src, s));
            self.search =
                Some(
                    self.sr
                        .forward_begin(&mut self.caches.fwd, next, behind, Anchored::No)?,
                );
        }
    }
}

fn next(dfa: &DFA, cache: &mut Cache, sid: LazyStateID, b: u8) -> Result<LazyStateID, GaveUp> {
    dfa.next_state(cache, sid, b).map_err(|_| GaveUp)
}

fn byte(src: &dyn ByteSource, at: usize) -> u8 {
    src.window(at, 1).first().copied().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::byte_source::BlockCache;
    use std::io::Cursor;

    #[test]
    fn stretches_past_the_number_kept_are_joined_not_dropped() {
        let mut s = Starts {
            known: usize::MAX,
            ..Default::default()
        };
        for i in 0..1000 {
            s.add(i * 10, i * 10 + 1);
            assert!(s.spans.len() <= STARTS_KEPT);
        }
        for at in (0..1000).flat_map(|i| [i * 10, i * 10 + 1]) {
            assert_eq!(s.next(at).map(|(next, _)| next), Some(at));
        }
    }

    const PATTERNS: &[&str] = &[
        "abc",
        "a+b",
        "a*",
        "(a|ab)(c|bcd)",
        "^ab",
        "ab$",
        "(?m)^ab$",
        r"\bword\b",
        r"\Bor",
        "[0-9]{3,5}",
        "x?",
        "(?s).+z",
        ".+z",
        "(?i)HeLLo",
        r"\x00\xff+",
        "a{2,}?b",
        "(ab|a)+c",
        r"(?-u)\bfoo",
        "",
        "q|",
        "b+$",
        r"\Aa",
        r"z\z",
        "[^a]{2}",
        r"(?-u)\b\w",
        r"(?-u)\B\w",
        r"(?m)^\w",
    ];

    fn haystacks() -> Vec<Vec<u8>> {
        let mut out = vec![
            b"".to_vec(),
            b"abc".to_vec(),
            b"xxabcdxxaab ab\nab abab".to_vec(),
            b"a word, words wordy word".to_vec(),
            b"12 1234 123456 99999z".to_vec(),
            b"hello HELLO hElLo\x00\xff\xff\xffaab aaab".to_vec(),
            b"caf\xc3\xa9 word \xe9word foo\xe9foo".to_vec(),
        ];
        let mut state = 7u64;
        for _ in 0..20 {
            let mut h = Vec::new();
            for _ in 0..(state % 300) as usize {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let alphabet = b"abcdqxz \n09\xe9\x00word";
                h.push(alphabet[(state % alphabet.len() as u64) as usize]);
            }
            out.push(h);
        }
        out
    }

    /// The matches of a loop of searches, each from one byte past the start of the last
    /// match, from `first`, with the bytes each search read.
    fn searched(
        sr: &StreamRegex,
        src: &dyn ByteSource,
        first: usize,
    ) -> Option<Vec<(usize, usize, usize)>> {
        let mut caches = sr.caches();
        let mut out = Vec::new();
        let mut start = first;
        while start <= src.len() {
            match sr.find(&mut caches, src, start).ok()? {
                Some((s, e)) => {
                    out.push((s, e, caches.take_read()));
                    start = s + 1;
                }
                None => break,
            }
        }
        // What a search from the start of the object reads before `first`.
        if let Some(m) = out.first_mut() {
            m.2 += first;
        }
        Some(out)
    }

    /// An enumerator is handed the bytes in pieces of any size, from any
    /// start. It finds the matches the loop of searches finds, each with the
    /// bytes that loop reads for it, and gives up where that loop does.
    #[test]
    fn an_enumerator_finds_what_a_loop_of_searches_finds() {
        for p in PATTERNS {
            let sr = StreamRegex::bytes_regex(p, 16 << 20).unwrap();
            for h in haystacks() {
                let src = BlockCache::with_sizes(Cursor::new(h.clone()), 3, 12).unwrap();
                for first in [0, 1, h.len() / 2, h.len()] {
                    let want = searched(&sr, &src, first);
                    for piece in [1, 2, 5, 64, 1000] {
                        let begin = Begin::at(&src, first);
                        let mut en = Enumerator::new(&sr, src.len(), begin).unwrap();
                        let mut got = Vec::new();
                        let mut step = |s, e, read| {
                            got.push((s, e, read));
                            true
                        };
                        let mut failed = false;
                        for (i, w) in h[..].chunks(piece).enumerate() {
                            failed |= en.feed(&src, i * piece, w, &mut step).is_err();
                        }
                        failed |= en.finish(&src, &mut step).is_err();
                        let ctx = format!("/{p}/ from {first}, pieces of {piece} on {h:?}");
                        match want {
                            Some(ref want) => {
                                assert!(!failed, "{ctx}");
                                assert_eq!(&got, want, "{ctx}");
                                assert!(en.is_over(), "{ctx}");
                            }
                            None => assert!(failed, "{ctx}"),
                        }
                    }
                }
            }
        }
    }

    /// Patterns that begin with literals, each with a text that matches.
    const LITERAL_PATTERNS: &[(&str, &[u8])] = &[
        ("abc", b"abc"),
        ("needle[0-9]+", b"needle42"),
        ("(?i)hello", b"HeLLo"),
        ("ab|cde|fghij", b"fghij"),
        (r"\bword", b" word"),
        ("(?m)^ab+c", b"\nabbc"),
        (r"\x00\xff+z", b"\x00\xff\xffz"),
        ("q[a-z]*", b"qrs"),
        (
            "0123456789abcdefghij0123456789abcdefghij[xyz]",
            b"0123456789abcdefghij0123456789abcdefghijz",
        ),
        ("(?s)ab.{0,5}cd", b"ab123cd"),
    ];

    /// The regex as it was searched before it skipped, byte by byte.
    fn unskipped(pattern: &str) -> StreamRegex {
        let mut sr = StreamRegex::bytes_regex(pattern, 16 << 20).unwrap();
        sr.skip = None;
        sr
    }

    /// The matches an enumerator finds when handed `h` in pieces, each with
    /// the bytes read for it; `None` if it gave up.
    fn enumerated(
        sr: &StreamRegex,
        h: &[u8],
        first: usize,
        piece: usize,
    ) -> Option<Vec<(usize, usize, usize)>> {
        let src = BlockCache::with_sizes(Cursor::new(h.to_vec()), 3, 12).unwrap();
        let mut en = Enumerator::new(sr, src.len(), Begin::at(&src, first)).ok()?;
        let mut got = Vec::new();
        let mut step = |s, e, read| {
            got.push((s, e, read));
            true
        };
        for (i, w) in h.chunks(piece).enumerate() {
            en.feed(&src, i * piece, w, &mut step).ok()?;
        }
        en.finish(&src, &mut step).ok()?;
        Some(got)
    }

    /// A literal that a window of the object ends in the middle of is found in
    /// the next one, wherever the windows end.
    #[test]
    fn a_literal_across_two_windows_is_found() {
        for (p, text) in LITERAL_PATTERNS {
            let sr = StreamRegex::bytes_regex(p, 16 << 20).unwrap();
            assert!(sr.skip.is_some(), "/{p}/ has no literal to skip with");
            let plain = unskipped(p);
            let re = regex::bytes::RegexBuilder::new(p)
                .unicode(false)
                .build()
                .unwrap();
            for before in 0..text.len() + 3 {
                let mut h = vec![b'-'; before];
                h.extend(*text);
                h.extend(b"--");
                h.extend(*text);
                h.extend(b"---");
                let first = re.find(&h).map(|m| (m.start(), m.end()));
                assert!(first.is_some(), "/{p}/ on {h:?}");
                for piece in 1..=text.len() + 2 {
                    let got = enumerated(&sr, &h, 0, piece);
                    let ctx = format!("/{p}/, pieces of {piece}, {before} bytes before");
                    assert_eq!(got, enumerated(&plain, &h, 0, piece), "{ctx}");
                    assert_eq!(got.unwrap().first().map(|m| (m.0, m.1)), first, "{ctx}");
                }
            }
        }
    }

    /// A search over a source reads the same bytes, and so is charged the
    /// same, whether or not it skips, and a literal that straddles the end of
    /// one window of the source is found.
    #[test]
    fn a_search_that_skips_reads_what_one_that_does_not_reads() {
        for (p, text) in LITERAL_PATTERNS {
            let (sr, plain) = (StreamRegex::bytes_regex(p, 16 << 20).unwrap(), unskipped(p));
            let re = regex::bytes::RegexBuilder::new(p)
                .unicode(false)
                .build()
                .unwrap();
            // The first window of a search ends at STEP.
            for before in STEP - text.len() - 1..=STEP + 1 {
                let mut h = vec![b'-'; before];
                h.extend(*text);
                h.extend(vec![b'-'; STEP]);
                let src = BlockCache::with_sizes(Cursor::new(h.clone()), 4096, 4096 * 40).unwrap();
                let ctx = format!("/{p}/, {before} bytes before");
                for first in [0, 1, before / 2, before] {
                    let want = searched(&plain, &src, first);
                    assert!(want.as_ref().is_some_and(|w| !w.is_empty()), "{ctx}");
                    assert_eq!(searched(&sr, &src, first), want, "{ctx} from {first}");
                }
                let m = re.find(&h).unwrap();
                let mut caches = sr.caches();
                assert_eq!(
                    sr.find(&mut caches, &src, 0),
                    Ok(Some((m.start(), m.end()))),
                    "{ctx}"
                );
            }
            // No match: every byte is read, as it is when each is stepped.
            let h = vec![b'-'; 3 * STEP + 5];
            let src = BlockCache::with_sizes(Cursor::new(h.clone()), 4096, 4096 * 40).unwrap();
            for first in [0, 7, STEP] {
                let mut caches = sr.caches();
                assert_eq!(sr.find(&mut caches, &src, first), Ok(None), "/{p}/");
                assert_eq!(caches.take_read(), h.len() - first, "/{p}/ from {first}");
            }
        }
    }

    /// The state tables of the DFAs take what the caller gave: a pattern with
    /// many states searched over varied bytes grows past a small cache only
    /// as far as the cache clears.
    #[test]
    fn the_state_tables_stay_within_the_cache_given() {
        let pattern = "[ab]*a[ab]{18}x";
        let mut h = Vec::new();
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        while h.len() < 1 << 20 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            h.push(b'a' + (state & 1) as u8);
        }
        let used = |cache: usize| {
            let config = syntax::Config::new().utf8(false).unicode(false);
            let hir = syntax::parse_with(pattern, &config).unwrap();
            let sr = StreamRegex::from_hir(&hir, Some(64 << 20), cache).unwrap();
            let src = BlockCache::with_sizes(Cursor::new(h.clone()), 1 << 16, 1 << 20).unwrap();
            let mut caches = sr.caches();
            let _ = sr.find(&mut caches, &src, 0);
            caches.memory()
        };
        let small = used(1 << 20);
        let large = used(64 << 20);
        assert!(small <= 3 << 20, "{small}");
        assert!(large > 2 * small, "{small} against {large}");
    }

    /// The bytes a search is charged do not wrap: on a build with a 32-bit
    /// `usize`, the forward run, the run back and the bytes before the
    /// enumeration add up past 4 GiB for an object of 2 GiB and more.
    #[test]
    fn what_a_search_is_charged_stops_at_the_largest_count() {
        let sr = StreamRegex::bytes_regex("needle[0-9]+", 16 << 20).unwrap();
        let h = b"-- needle42 --".to_vec();
        let src = BlockCache::with_sizes(Cursor::new(h.clone()), 4096, 4096 * 4).unwrap();
        let mut caches = sr.caches();
        caches.read = usize::MAX - 1;
        assert_eq!(sr.find(&mut caches, &src, 0), Ok(Some((3, 11))));
        assert_eq!(caches.take_read(), usize::MAX);
        // The enumeration charges the bytes before where it began.
        let mut en = Enumerator::new(&sr, src.len(), Begin::at(&src, 0)).unwrap();
        en.skipped = usize::MAX - 1;
        let mut charged = Vec::new();
        let mut step = |_, _, read| {
            charged.push(read);
            true
        };
        en.feed(&src, 0, &h, &mut step).unwrap();
        en.finish(&src, &mut step).unwrap();
        assert_eq!(charged, [usize::MAX]);
    }

    /// Patterns with a start state that depends on the byte before it, with
    /// a match that can be empty, anchored, or that quits on some bytes, are
    /// searched as they were before they skipped.
    #[test]
    fn a_search_that_skips_finds_what_one_that_does_not_finds() {
        let patterns = [
            r"\bfoo",
            r"\Bfoo",
            r"(?m)^foo",
            r"(?m)foo$",
            r"foo\b",
            r"(?-u)\bfoo\w+",
            "foo|bar",
            "foo?",
            "(foo)*",
            "[fF]oo",
            "foo.*bar",
            ".*foo",
            "^foo",
            "foo+",
            "o",
            "(?i)foo",
            r"(?u)\bfoo",
            "foo(?:bar)*",
            "(?:foo)+?",
            "(?:foo)+",
            "foo(?:foo|bar)*?foo",
            "foo.*?o",
            "fo+?o?",
            "(?:foo|f)+?o",
            "fo(?:o|oo)?",
            "foo|foofoo|f",
        ];
        let mut state = 5u64;
        let mut skipping = 0;
        for p in patterns {
            let sr = StreamRegex::bytes_regex(p, 16 << 20).unwrap();
            skipping += sr.skip.is_some() as usize;
            let plain = unskipped(p);
            for _ in 0..40 {
                let mut h = Vec::new();
                for _ in 0..300 {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    let words: [&[u8]; 9] = [
                        b"foo", b"bar", b" ", b"\n", b"Foo", b"o", b"_", b"f", b"\xe9",
                    ];
                    h.extend(words[(state % 9) as usize]);
                }
                for piece in [1, 7, 64, 5000] {
                    for first in [0, 3, h.len() / 2] {
                        assert_eq!(
                            enumerated(&sr, &h, first, piece),
                            enumerated(&plain, &h, first, piece),
                            "/{p}/ from {first}, pieces of {piece}"
                        );
                    }
                }
                // Searches anchored at a start take every byte they begin on.
                let src = BlockCache::with_sizes(Cursor::new(h.clone()), 3, 12).unwrap();
                let (mut c, mut cp) = (sr.caches(), plain.caches());
                for start in (0..=h.len()).step_by(11) {
                    assert_eq!(
                        sr.find_at(&mut c, &src, start),
                        plain.find_at(&mut cp, &src, start),
                        "/{p}/ anchored at {start}"
                    );
                    assert_eq!(c.take_read(), cp.take_read(), "/{p}/ anchored at {start}");
                    assert_eq!(sr.is_match(&src), plain.is_match(&src), "/{p}/");
                }
            }
        }
        // Some patterns skip and some do not, or this proves little.
        assert!(skipping > 8 && skipping < patterns.len(), "{skipping}");
    }

    /// An enumerator that is told to stop, or is out of matches, takes no
    /// more bytes and holds no more state than a new one.
    #[test]
    fn an_enumerator_stops_where_it_is_told_to() {
        let sr = StreamRegex::bytes_regex("a+", 16 << 20).unwrap();
        let h = b"aaa bbb aaa".to_vec();
        let src = BlockCache::with_sizes(Cursor::new(h.clone()), 3, 12).unwrap();
        let mut en = Enumerator::new(&sr, src.len(), Begin::at(&src, 0)).unwrap();
        let mut got = Vec::new();
        let more = en.feed(&src, 0, &h, &mut |s, e, _| {
            got.push((s, e));
            false
        });
        assert_eq!(more, Ok(false));
        assert_eq!(got, [(0, 3)]);
        assert!(en.is_over());
        assert_eq!(en.memory(), sr.caches().memory());
        assert_eq!(
            en.finish(&src, &mut |_, _, _| panic!("no more matches")),
            Ok(())
        );
    }

    /// A search over bytes held in memory is charged what the same search
    /// over a source is, whatever the pattern and where the search begins:
    /// the bytes the forward DFA reads, and the match's length for the run
    /// back over it.
    #[test]
    fn a_search_in_memory_is_charged_what_one_over_a_source_is() {
        let mut charged = 0;
        for p in PATTERNS
            .iter()
            .chain(LITERAL_PATTERNS.iter().map(|(p, _)| p))
        {
            let sr = StreamRegex::bytes_regex(p, 16 << 20).unwrap();
            let re = regex::bytes::RegexBuilder::new(p)
                .unicode(false)
                .build()
                .unwrap();
            for h in haystacks() {
                let src = BlockCache::with_sizes(Cursor::new(h.clone()), 3, 12).unwrap();
                let (mut over, mut held) = (sr.caches(), sr.caches());
                let mut start = 0;
                while start <= h.len() {
                    let Ok(found) = sr.find(&mut over, &src, start) else {
                        break;
                    };
                    let read = over.take_read();
                    let Some((s, e)) = found else { break };
                    let m = re.find_at(&h, start).expect("the match is there");
                    assert_eq!((m.start(), m.end()), (s, e), "/{p}/ at {start}");
                    if let Some(read_in_memory) =
                        sr.read_forward(&mut held, &h, start, usize::MAX, e - s)
                    {
                        assert_eq!(read_in_memory, read, "/{p}/ at {start} on {h:?}");
                        charged += 1;
                    }
                    start = s + 1;
                }
            }
        }
        assert!(charged > 5000, "{charged}");
    }

    #[test]
    fn matches_what_the_in_memory_regex_matches() {
        for p in PATTERNS {
            let re = regex::bytes::RegexBuilder::new(p)
                .unicode(false)
                .build()
                .unwrap();
            let sr = StreamRegex::bytes_regex(p, 16 << 20).unwrap();
            for h in haystacks() {
                // Blocks of 3 bytes: every read crosses a seam somewhere.
                let src = BlockCache::with_sizes(Cursor::new(h.clone()), 3, 12).unwrap();
                let want: Vec<(usize, usize)> =
                    re.find_iter(&h).map(|m| (m.start(), m.end())).collect();
                let mut got = Vec::new();
                match sr.for_each(&src, &mut |s, e| {
                    got.push((s, e));
                    true
                }) {
                    Ok(()) => assert_eq!(got, want, "/{p}/ on {:?}", String::from_utf8_lossy(&h)),
                    // A Unicode word boundary meeting non-ASCII input.
                    Err(GaveUp) => assert!(p.contains(r"\b") || p.contains(r"\B")),
                }
                if let Ok(m) = sr.is_match(&src) {
                    assert_eq!(m, re.is_match(&h), "/{p}/");
                }
                let mut caches = sr.caches();
                for start in 0..=h.len() {
                    let want = re.find_at(&h, start).map(|m| (m.start(), m.end()));
                    if let Ok(m) = sr.find(&mut caches, &src, start) {
                        assert_eq!(m, want, "/{p}/ at {start}");
                    }
                }
            }
        }
    }
}
