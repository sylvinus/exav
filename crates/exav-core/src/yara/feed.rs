//! YARA's pattern search, made while the one read of an object goes by.
//!
//! The read of an object not held in memory hands this the bytes in order,
//! once. From them it slates the patterns whose atoms occur, as
//! [`PatternGate::select`] does, and finds the matches of the patterns that
//! are slated, which [`Scanner`](crate::yara::Scanner) would otherwise read
//! the object again for:
//!
//! * A literal or base64 pattern is searched around the atoms found. A match
//!   holds one, so it starts within the pattern's longest needle before it;
//!   those segments of the object are searched once fed. A pattern with no
//!   atom is searched all over.
//! * A regexp or hex pattern follows the bytes with its lazy DFAs, from the
//!   first atom found less how far back from an atom a match can start (the
//!   longest match, or how far into what every match begins with the atom
//!   lies), or from the start of the object when neither is known or it has
//!   no atom. The patterns that have neither and whose atom came after the
//!   start wait, and are brought up together in one read of what passed: when
//!   the bytes fed have grown enough since the last such read
//!   (`CATCH_UP_GROWTH`), and at the end. A search that starts over inside
//!   bytes that passed reads them again from the cache, as does the run back
//!   over a match, which goes no further than where the search began. The
//!   steps are charged as a read of the pattern's own charges them.
//!   Where a search begins, and the byte before it, are worked out when the
//!   pattern is first followed and kept, so that following it again (in a
//!   batch after the read) reads nothing for them. An object held in memory
//!   has these patterns found the same way, from where its atoms were found
//!   (`find_all_held`), when their searches skip to a literal.
//! * The state tables of those searches may take the memory given them
//!   together. A pattern given up for want of it is followed again once the
//!   read is over, in further reads of the object that each take as many of
//!   those patterns as fit together.
//!
//! A result the read cannot vouch for is not handed over: a pattern whose
//! searches reached their limit, kept all the matches it may, could not
//! follow the object, or whose state tables do not fit in the memory given
//! them even alone is left to the search [`Scanner`](crate::yara::Scanner)
//! makes after the read, which gives what it always gave.

use std::collections::BTreeMap;

use crate::byte_source::{ByteSource, CHUNK};
use crate::engine::WholeLimits;
use crate::grams::Sweeper;
use crate::hashes::Digests;
use crate::stream_regex::{Begin, STARTS_KEPT, join_pairs};
use crate::yara::atoms::PatternGate;
use crate::yara::matcher::{Found, RegexTap, StreamRegexes, WindowedTap};
use crate::yara::modules::ranges::{Whole, WholeUse};
use crate::yara::scanner::Rules;

/// Bytes of the object searched together for the patterns that an atom found
/// in or near them names. Small in tests, so that hits fall near the edges.
const SEG: usize = if cfg!(test) { 64 } else { 4096 };

/// Most bytes swept before the followers are told where the atoms are and take
/// them: what bounds the stretches held for one pattern.
const PIECE: usize = 64 << 10;

/// The patterns that wait for a read of what passed get it once the bytes fed
/// are this many times what they were at the last such read, so that the
/// reads of what passed add up to a few times the object.
const CATCH_UP_GROWTH: usize = 2;

/// How the patterns of a rule set are fed, worked out once.
pub(crate) struct FeedPlan {
    /// Per partition and atom, the literal and base64 patterns behind it.
    windowed: [Vec<Vec<usize>>; 2],
    /// Per partition and atom, the most bytes from the start of a match of
    /// one of those patterns to the atom in it.
    span: [Vec<usize>; 2],
    /// Per partition and atom, the regexp and hex patterns behind it, whose
    /// followers are told where it occurs.
    hinted: [Vec<Vec<usize>>; 2],
    /// The patterns with no atom, which are searched all over.
    ungated_windowed: Vec<usize>,
    ungated_regex: Vec<usize>,
    /// Whether any atom has a literal or base64 pattern behind it.
    any_windowed: bool,
    /// Whether any atom has a regexp or hex pattern behind it.
    any_hinted: bool,
}

impl FeedPlan {
    pub(crate) fn new(rules: &Rules) -> Self {
        let gate = &rules.gate;
        let by_atom = |part: usize| vec![Vec::new(); gate.atoms(part)];
        let mut windowed = [by_atom(0), by_atom(1)];
        let mut hinted = [by_atom(0), by_atom(1)];
        let mut span = [vec![0; gate.atoms(0)], vec![0; gate.atoms(1)]];
        for part in 0..2 {
            for value in 0..gate.atoms(part) {
                for &pid in gate.members(part, value as u32) {
                    let p = &rules.patterns[pid];
                    if p.windowed() {
                        windowed[part][value].push(pid);
                        span[part][value] = span[part][value].max(p.hit_span());
                    } else {
                        hinted[part][value].push(pid);
                    }
                }
            }
        }
        let (mut ungated_windowed, mut ungated_regex) = (Vec::new(), Vec::new());
        for (pid, p) in rules.patterns.iter().enumerate() {
            if gate.is_ungated(pid) {
                match p.windowed() {
                    true => ungated_windowed.push(pid),
                    false => ungated_regex.push(pid),
                }
            }
        }
        FeedPlan {
            any_windowed: windowed.iter().flatten().any(|v| !v.is_empty()),
            any_hinted: hinted.iter().flatten().any(|v| !v.is_empty()),
            hinted,
            windowed,
            span,
            ungated_windowed,
            ungated_regex,
        }
    }
}

/// What the answer of the search is made of.
pub(crate) struct YaraPass {
    /// Per pattern, whether it runs: the patterns with an atom found, and
    /// those with none.
    pub(crate) run: Vec<bool>,
    /// Per pattern, its matches, where the read found them.
    pub(crate) found: Vec<Option<Found>>,
    /// What the read worked out of all of the object, for the functions of
    /// the `hash` and `math` modules.
    pub(crate) whole: Option<Whole>,
}

impl YaraPass {
    /// The pass with the digests and byte counts the read made.
    pub(crate) fn with_whole(
        mut self,
        digests: Option<&Digests>,
        counts: Option<&[u64; 256]>,
    ) -> Self {
        self.whole = (digests.is_some() || counts.is_some()).then(|| Whole {
            digests: digests.cloned().unwrap_or_default(),
            counts: counts.map(|c| Box::new(*c)),
        });
        self
    }
}

/// The atoms found, and what they name.
struct Hits<'a> {
    gate: &'a PatternGate,
    plan: &'a FeedPlan,
    run: Vec<bool>,
    /// Patterns not slated yet that have an atom.
    unslated: usize,
    /// Per partition and atom, whether it was found, and so its patterns slated.
    seen: [Vec<bool>; 2],
    /// Per partition and atom, the segments the last hit of it marked.
    marked: [Vec<(usize, usize)>; 2],
    /// Segments to search, and the atoms that name them.
    dirty: BTreeMap<usize, Vec<(u8, u32)>>,
    /// Stretches of segments an atom names that are too long to list.
    long: Vec<Stretch>,
    /// The patterns slated since last asked, with where their first atom was.
    slated: Vec<(usize, usize)>,
    /// Per regexp or hex pattern, whether its follower still wants to be told
    /// where its atoms are.
    wants: Vec<bool>,
    /// Per such pattern, the stretches its atoms were found in since last
    /// asked, and the patterns that have any.
    spans: Vec<Vec<(usize, usize)>>,
    spanned: Vec<usize>,
}

/// Atoms this close are told to a follower as one stretch.
const JOINED: usize = 64;

/// Segments `lo..=hi` that the atom `value` of partition `part` names, left
/// to search from `lo`.
struct Stretch {
    lo: usize,
    hi: usize,
    part: u8,
    value: u32,
}

/// Most segments a hit names that are listed one by one: a longer stretch, a
/// run of one byte, is kept as one.
const LISTED: usize = 8;

impl Hits<'_> {
    /// The atom `value` of partition `part` was found at `start`, `count`
    /// times over, at `start`, `start + 1`...
    fn hit(&mut self, part: usize, value: u32, start: usize, count: usize) {
        let v = value as usize;
        if !self.seen[part][v] {
            self.seen[part][v] = true;
            for &pid in self.gate.members(part, value) {
                if !self.run[pid] {
                    self.run[pid] = true;
                    self.unslated -= 1;
                    self.slated.push((pid, start));
                }
            }
        }
        let last = start + count.max(1) - 1;
        for &pid in &self.plan.hinted[part][v] {
            if !self.wants[pid] {
                continue;
            }
            let spans = &mut self.spans[pid];
            match spans.last_mut() {
                // Atoms come a few bytes out of order.
                Some((a, b))
                    if start <= b.saturating_add(JOINED) && last.saturating_add(JOINED) >= *a =>
                {
                    (*a, *b) = ((*a).min(start), (*b).max(last));
                }
                Some(_) => {
                    if spans.len() == STARTS_KEPT {
                        let left = join_pairs(spans);
                        spans.truncate(left);
                    }
                    spans.push((start, last));
                }
                None => {
                    self.spanned.push(pid);
                    spans.push((start, last));
                }
            }
        }
        if self.plan.windowed[part][v].is_empty() {
            return;
        }
        // The starts of the matches this atom can be in.
        let lo = start.saturating_sub(self.plan.span[part][v]) / SEG;
        let hi = (start + count.max(1) - 1) / SEG;
        let prev = self.marked[part][v];
        if prev == (lo, hi) {
            return;
        }
        if hi - lo > LISTED {
            self.long.push(Stretch {
                lo,
                hi,
                part: part as u8,
                value,
            });
        } else {
            for seg in lo..=hi {
                if seg < prev.0 || seg > prev.1 {
                    self.dirty.entry(seg).or_default().push((part as u8, value));
                }
            }
        }
        self.marked[part][v] = (lo, hi);
    }
}

/// A regexp pattern to follow, and where each of its regexps begins, which
/// its first atom decides.
struct Spec<'a> {
    pid: usize,
    fullword: bool,
    regexes: &'a StreamRegexes,
    begins: Vec<Begin>,
}

/// The search of a rule set's patterns in an object read once.
pub(crate) struct YaraFeed<'a> {
    rules: &'a Rules,
    plan: &'a FeedPlan,
    src: &'a dyn ByteSource,
    len: usize,
    /// Steps a regexp pattern may make, and the memory the state tables of
    /// the regexp searches may take together.
    steps: usize,
    memory: usize,
    sweeper: Option<Sweeper<'a, dyn ByteSource + 'a>>,
    hits: Hits<'a>,
    /// Bytes fed so far.
    end: usize,
    /// The ungated literal and base64 patterns are searched up to here.
    searched: usize,
    begun: bool,
    lits: Vec<Option<WindowedTap>>,
    rxs: Vec<Option<RegexTap<'a>>>,
    /// The regexp patterns that still take bytes.
    active: Vec<usize>,
    /// The regexp patterns that are followed.
    made: Vec<Spec<'a>>,
    /// The regexp patterns given up for want of memory, with the memory their
    /// tables took, which [`Self::passes`] follows again.
    left: Vec<(Spec<'a>, usize)>,
    /// What the followed patterns found, once they are done.
    done: Vec<Option<Found>>,
    /// The regexp patterns to follow from the start of the object, not yet
    /// given what passed.
    waiting: Vec<Spec<'a>>,
    /// Where the bytes fed stood at the last read of what passed for them.
    caught_up: usize,
}

impl<'a> YaraFeed<'a> {
    /// The search of `rules` over `src`, which `whole` limits. `None` when
    /// the rules have no pattern and ask nothing of all of the object.
    pub(crate) fn new(
        rules: &'a Rules,
        src: &'a dyn ByteSource,
        whole: &WholeLimits,
    ) -> Option<Self> {
        let n = rules.patterns.len();
        if n == 0 && rules.whole_use().is_empty() {
            return None;
        }
        let plan = rules.feed_plan.get_or_init(|| FeedPlan::new(rules));
        let gate = &rules.gate;
        let run: Vec<bool> = (0..n).map(|pid| gate.is_ungated(pid)).collect();
        let unslated = run.iter().filter(|&&r| !r).count();
        let mut lits: Vec<Option<WindowedTap>> = (0..n).map(|_| None).collect();
        for &pid in &plan.ungated_windowed {
            lits[pid] = Some(WindowedTap::new(rules.anchored[pid]));
        }
        let wants = vec![true; n];
        Some(YaraFeed {
            rules,
            plan,
            src,
            len: src.len(),
            steps: whole.regex_budget(src.len()),
            memory: whole.search_bytes,
            sweeper: (unslated > 0).then(|| gate.sweeper(src)),
            hits: Hits {
                gate,
                plan,
                run,
                unslated,
                seen: [vec![false; gate.atoms(0)], vec![false; gate.atoms(1)]],
                marked: [vec![(1, 0); gate.atoms(0)], vec![(1, 0); gate.atoms(1)]],
                dirty: BTreeMap::new(),
                long: Vec::new(),
                slated: Vec::new(),
                wants,
                spans: vec![Vec::new(); n],
                spanned: Vec::new(),
            },
            end: 0,
            searched: 0,
            begun: false,
            lits,
            rxs: (0..n).map(|_| None).collect(),
            active: Vec::new(),
            made: Vec::new(),
            left: Vec::new(),
            done: (0..n).map(|_| None).collect(),
            waiting: Vec::new(),
            caught_up: 0,
        })
    }

    /// The bytes `at..at + w.len()` of the object, following those fed before.
    pub(crate) fn feed(&mut self, at: usize, w: &[u8]) {
        for (i, piece) in w.chunks(PIECE).enumerate() {
            self.feed_piece(at + i * PIECE, piece);
        }
    }

    fn feed_piece(&mut self, at: usize, w: &[u8]) {
        debug_assert_eq!(at, self.end, "the bytes come in order");
        self.begin();
        self.end = at + w.len();
        let rules = self.rules;
        // Atoms first: they slate patterns, and name the stretches to search.
        if (self.hits.unslated > 0 || self.plan.any_windowed || self.plan.any_hinted)
            && let Some(sweeper) = &mut self.sweeper
        {
            let hits = &mut self.hits;
            sweeper.feed(at, w, None, &mut |part, value, start, _, count| {
                hits.hit(part, value, start, count);
                true
            });
        }
        for (pid, first) in std::mem::take(&mut self.hits.slated) {
            if rules.patterns[pid].windowed() {
                self.lits[pid] = Some(WindowedTap::new(rules.anchored[pid]));
            } else {
                self.start_regex(pid, Some(first));
            }
        }
        if !self.waiting.is_empty() && at / CATCH_UP_GROWTH >= self.caught_up {
            self.catch_up(at);
            self.caught_up = at;
        }
        self.tell_followers();
        self.feed_regexes(at, w);
        self.search_ungated(self.end);
        self.close(false);
    }

    /// What the rules ask of all of the object, which the read that feeds
    /// this can work out as well.
    pub(crate) fn whole_use(&self) -> WholeUse {
        self.rules.whole_use()
    }

    /// Whether more of the object is to come.
    pub(crate) fn wants_more(&self) -> bool {
        self.end < self.len
    }

    /// The answer, when all of the object was fed.
    pub(crate) fn finish(mut self) -> Option<YaraPass> {
        if self.end < self.len {
            return None;
        }
        self.begin();
        self.close(true);
        self.catch_up(self.end);
        self.settle();
        self.passes();
        let YaraFeed {
            hits, lits, done, ..
        } = self;
        let found = hits
            .run
            .iter()
            .zip(lits.into_iter().zip(done))
            .map(|(&run, (lit, rx))| match run {
                true => lit.and_then(WindowedTap::found).or(rx),
                false => None,
            })
            .collect();
        Some(YaraPass {
            run: hits.run,
            found,
            whole: None,
        })
    }

    /// The patterns that run whatever the object holds start with it.
    fn begin(&mut self) {
        if std::mem::replace(&mut self.begun, true) {
            return;
        }
        let plan = self.plan;
        for &pid in &plan.ungated_regex {
            self.start_regex(pid, None);
        }
    }

    /// Follow the object with regexp pattern `pid`, whose first atom was at
    /// `hit` if it has one. A pattern that cannot be followed, or is anchored
    /// at an offset, is left to the search made after the read.
    fn start_regex(&mut self, pid: usize, hit: Option<usize>) {
        let rules = self.rules;
        if rules.anchored[pid].is_some() {
            return;
        }
        let Some(fullword) = rules.patterns[pid].regex_fullword() else {
            return;
        };
        let Some(regexes) = rules.stream_regexes[pid]
            .get_or_init(|| rules.defs[pid].stream_regexes(self.memory))
            .as_ref()
        else {
            return;
        };
        let spec = Spec {
            pid,
            fullword,
            regexes,
            begins: RegexTap::begins(regexes, self.src, hit),
        };
        match hit {
            Some(_) if RegexTap::from_start(regexes) => self.waiting.push(spec),
            _ => self.follow(spec),
        }
        // Only a follower made at its first atom hears of them all.
        match &mut self.rxs[pid] {
            Some(tap) if hit.is_some() => tap.expect_hints(),
            _ => self.hits.wants[pid] = false,
        }
    }

    /// Tell the followers where their atoms were found, and how far they were
    /// looked for.
    fn tell_followers(&mut self) {
        for pid in self.hits.spanned.drain(..) {
            let spans = &mut self.hits.spans[pid];
            match &mut self.rxs[pid] {
                Some(tap) => spans.drain(..).for_each(|(a, b)| tap.hint(a, b)),
                None => {
                    spans.clear();
                    self.hits.wants[pid] = false;
                }
            }
        }
        let whole = self.end == self.len;
        for &pid in &self.active {
            if let Some(tap) = self.rxs[pid].as_mut() {
                tap.known_to(self.end, whole);
            }
        }
    }

    /// Follow the object with a regexp pattern from where its searches begin.
    fn follow(&mut self, spec: Spec<'a>) {
        let pid = spec.pid;
        let tap = RegexTap::new(
            spec.regexes,
            spec.fullword,
            self.steps,
            self.len,
            &spec.begins,
        );
        if let Some(tap) = tap {
            self.rxs[pid] = Some(tap);
            self.active.push(pid);
            self.made.push(spec);
        }
    }

    /// Follow the patterns that wait, and give them the bytes before `upto`
    /// in one read of the object, each taking those from where its searches
    /// begin. A read that comes back short is left to the patterns, which
    /// each make their own.
    fn catch_up(&mut self, upto: usize) {
        let before = self.made.len();
        for spec in std::mem::take(&mut self.waiting) {
            self.follow(spec);
        }
        let mut live: Vec<usize> = self.made[before..].iter().map(|s| s.pid).collect();
        let src = self.src;
        let next = |rxs: &[Option<RegexTap<'a>>], pid: usize| rxs[pid].as_ref()?.next_at();
        let Some(from) = live.iter().filter_map(|&pid| next(&self.rxs, pid)).min() else {
            return;
        };
        if from >= upto || live.is_empty() {
            return;
        }
        // One pass, so that a source that decodes again to go back does it
        // once and not for each chunk.
        src.chunks(from, upto, &mut |at, w| {
            for &pid in &live {
                if let Some(tap) = self.rxs[pid].as_mut() {
                    tap.feed(src, at, w);
                }
            }
            self.trim();
            live.retain(|&pid| self.rxs[pid].as_ref().is_some_and(|t| !t.is_over()));
            !live.is_empty()
        });
    }

    /// Hand the regexp patterns the window, and drop those it spoils.
    fn feed_regexes(&mut self, at: usize, w: &[u8]) {
        let src = self.src;
        let mut i = 0;
        while i < self.active.len() {
            let pid = self.active[i];
            let Some(tap) = self.rxs[pid].as_mut() else {
                self.active.swap_remove(i);
                continue;
            };
            tap.feed(src, at, w);
            if tap.spoiled() {
                self.rxs[pid] = None;
                self.active.swap_remove(i);
                self.made.retain(|s| s.pid != pid);
            } else if tap.is_over() {
                self.active.swap_remove(i);
                self.done[pid] = self.rxs[pid].take().and_then(RegexTap::found);
                self.made.retain(|s| s.pid != pid);
            } else {
                i += 1;
            }
        }
        self.trim();
    }

    /// Give up the regexp patterns with the most state until what they hold
    /// fits in the memory given them. Those that could fit alone are
    /// followed again by [`Self::passes`].
    fn trim(&mut self) {
        let size =
            |rxs: &[Option<RegexTap<'a>>], pid: usize| rxs[pid].as_ref().map_or(0, |t| t.memory());
        let mut total: usize = self.made.iter().map(|s| size(&self.rxs, s.pid)).sum();
        while total > self.memory {
            let Some(i) = (0..self.made.len()).max_by_key(|&i| size(&self.rxs, self.made[i].pid))
            else {
                return;
            };
            let spec = self.made.remove(i);
            let held = size(&self.rxs, spec.pid);
            total -= held;
            self.rxs[spec.pid] = None;
            self.active.retain(|&p| p != spec.pid);
            self.left.push((spec, held));
        }
    }

    /// The object is all fed: finish the patterns that are followed and keep
    /// what they found.
    fn settle(&mut self) {
        let src = self.src;
        for &pid in &self.active {
            if let Some(tap) = self.rxs[pid].as_mut() {
                tap.finish(src);
            }
        }
        self.active.clear();
        for spec in std::mem::take(&mut self.made) {
            self.done[spec.pid] = self.rxs[spec.pid].take().and_then(RegexTap::found);
        }
    }

    /// Follow the patterns the read gave up for want of memory, in reads of
    /// the object that each take as many as fit together. One whose tables
    /// would not fit alone is left to the search made after the read.
    fn passes(&mut self) {
        let mut left = std::mem::take(&mut self.left);
        loop {
            let (mut batch, mut rest, mut total) = (Vec::new(), Vec::new(), 0);
            for (spec, size) in left {
                if size > self.memory {
                    continue;
                }
                if size <= self.memory - total {
                    total += size;
                    batch.push(spec);
                } else {
                    rest.push((spec, size));
                }
            }
            if batch.is_empty() {
                return;
            }
            for spec in batch {
                self.follow(spec);
            }
            self.read_through();
            self.settle();
            left = rest;
            left.append(&mut self.left);
        }
    }

    /// Give the patterns that are followed the object in one read, each
    /// taking what lies after where its searches begin. A read that comes
    /// back short leaves them to the search made after the read.
    fn read_through(&mut self) {
        let src = self.src;
        let from = self
            .made
            .iter()
            .filter_map(|s| self.rxs[s.pid].as_ref()?.next_at());
        let Some(from) = from.min() else {
            return;
        };
        if from >= self.len || self.active.is_empty() {
            return;
        }
        // One pass, as in `catch_up`.
        let mut next = from;
        src.chunks(from, self.len, &mut |at, w| {
            self.feed_regexes(at, w);
            next = at + w.len();
            !self.active.is_empty()
        });
        if next < self.len && !self.active.is_empty() {
            for spec in std::mem::take(&mut self.made) {
                self.rxs[spec.pid] = None;
            }
            self.active.clear();
        }
    }

    /// Search the patterns with no atom over what was fed.
    fn search_ungated(&mut self, upto: usize) {
        let plan = self.plan;
        while self.searched < upto {
            let hi = (self.searched + CHUNK).min(upto);
            self.search_span(&plan.ungated_windowed, self.searched, hi);
            self.searched = hi;
        }
    }

    /// Search the segments that were fed, or all of them. A hit that comes
    /// later and names one again has it searched again, which finds the same
    /// matches: they are sorted and deduplicated at the end.
    fn close(&mut self, all: bool) {
        let plan = self.plan;
        while let Some(entry) = self.hits.dirty.first_entry() {
            let seg = *entry.key();
            if !all && (seg + 1) * SEG > self.end {
                break;
            }
            let atoms = entry.remove();
            let mut pids: Vec<usize> = atoms
                .iter()
                .flat_map(|&(part, value)| &plan.windowed[part as usize][value as usize])
                .copied()
                .collect();
            pids.sort_unstable();
            pids.dedup();
            let (lo, hi) = (seg * SEG, ((seg + 1) * SEG).min(self.len));
            if lo < hi {
                self.search_span(&pids, lo, hi);
            }
        }
        // The long stretches, as far as they were fed, a chunk at a time.
        let fed = if all { usize::MAX } else { self.end / SEG };
        for mut s in std::mem::take(&mut self.hits.long) {
            let pids = &plan.windowed[s.part as usize][s.value as usize];
            let upto = fed.min(s.hi.saturating_add(1));
            while s.lo < upto {
                let next = (s.lo + CHUNK / SEG).min(upto);
                let (lo, hi) = (s.lo * SEG, (next * SEG).min(self.len));
                if lo < hi {
                    self.search_span(pids, lo, hi);
                }
                s.lo = next;
            }
            if s.lo <= s.hi {
                self.hits.long.push(s);
            }
        }
    }

    /// Search the match starts `lo..hi` of the literal and base64 patterns
    /// `pids`, in one read of what they need around them. A read that comes
    /// back short leaves them to the search made after.
    fn search_span(&mut self, pids: &[usize], lo: usize, hi: usize) {
        if pids.is_empty() {
            return;
        }
        let (rules, src) = (self.rules, self.src);
        let (mut before, mut after) = (0, 0);
        for &pid in pids {
            let (b, a) = rules.patterns[pid].reach();
            (before, after) = (before.max(b), after.max(a));
        }
        let from = lo.saturating_sub(before);
        let to = hi.saturating_add(after).min(self.len);
        let w = src.window(from, to - from);
        for &pid in pids {
            let Some(tap) = self.lits[pid].as_mut() else {
                continue;
            };
            if w.len() == to - from {
                tap.search(&rules.patterns[pid], &w, lo - from..hi - from, from);
            } else {
                self.lits[pid] = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::byte_source::BlockCache;
    use crate::yara::compiler::Compiler;

    fn rules(src: &str) -> Rules {
        let mut c = Compiler::new();
        c.add_source(src).expect("compile");
        c.build()
    }

    /// The patterns the read slates to run are those the prefilter selects,
    /// in memory and through a cache, whatever the pieces the object comes in;
    /// without all of the object there is no answer.
    #[test]
    fn the_read_slates_the_patterns_whose_atoms_occur() {
        let rules = rules(
            r#"
            rule a { strings: $a = "abcd" $b = "xyz" condition: any of them }
            rule b { strings: $c = "hello" nocase $d = { 78 79 7a ?? 00 00 00 00 00 00 00 00 00 } condition: any of them }
            rule c { strings: $e = /[a-z]{3}zzzz/ $g = /q\x00{6}q/ nocase condition: any of them }
            rule d { strings: $f = "free" xor $h = /[a-z]{30,}/ condition: any of them }
            "#,
        );
        let mut state = 0x5eed_u64;
        let mut next = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % n as u64) as usize
        };
        let whole = WholeLimits::NONE;
        let mut slated = [0; 2];
        for _ in 0..200 {
            let mut hay = Vec::new();
            for _ in 0..1 + next(8) {
                match next(4) {
                    0 => hay.extend(std::iter::repeat_n(
                        b"\0zZ"[next(3)],
                        [3, 11, 12, 70, 3000][next(5)],
                    )),
                    1 => hay.extend_from_slice(
                        [
                            &b"abcd"[..],
                            b"HeLLo",
                            b"xyz",
                            b"Q\0\0\0\0\0\0Q",
                            b"abczzzz",
                        ][next(5)],
                    ),
                    _ => hay.extend((0..next(40)).map(|_| b"abcdxyzhelo\0HELOQ"[next(17)])),
                }
            }
            let cache = BlockCache::with_sizes(Cursor::new(hay.clone()), 64, 1024).unwrap();
            let want = rules.gate.select(&cache);
            for (i, &w) in want.iter().enumerate() {
                slated[w as usize] += (!rules.gate.is_ungated(i)) as usize;
            }
            for piece in [1, 7, 64, 1000, 5000] {
                let feed = |upto: usize| {
                    let mut feed = rules.feed(&cache, &whole).expect("patterns");
                    for (i, w) in hay[..upto].chunks(piece).enumerate() {
                        feed.feed(i * piece, w);
                    }
                    feed
                };
                let all = feed(hay.len());
                assert!(!all.wants_more());
                let pass = all.finish().expect("all of the object was fed");
                assert_eq!(pass.run, want, "{piece}, {hay:?}");
                let half = feed(hay.len() / 2);
                assert!(hay.len() < 2 || half.wants_more());
                assert!(hay.len() < 2 || half.finish().is_none(), "{piece}, {hay:?}");
            }
        }
        // Some gated patterns were slated and some were not.
        assert!(slated[0] > 50 && slated[1] > 50, "{slated:?}");
    }

    /// A pattern that begins with no literal is followed only around where its
    /// atoms are, and finds what a search of the whole object finds.
    #[test]
    fn a_follower_told_where_its_atoms_are_finds_every_match() {
        let rules = rules(
            r#"
            rule a { strings: $a = { ?? ?? 61 62 63 64 } $b = { ?? [1-4] 77 78 79 7a 30 31 }
                     $c = /[0-9]{2,6}qrstuv/ $d = /[A-Z].{0,40}mnopq[0-9]/ condition: any of them }
            "#,
        );
        let mut state = 0x7a7a_u64;
        let mut next = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % n as u64) as usize
        };
        let planted: [&[u8]; 6] = [
            b"abcd",
            b"wxyz01",
            b"123qrstuv",
            b"Kxxxmnopq7",
            b"xxabcd",
            b"mnopq",
        ];
        crate::stream_regex::HINT_SKIPPED.with(|n| n.set(0));
        let mut matched = 0;
        for _ in 0..60 {
            let mut hay = Vec::new();
            for _ in 0..1 + next(20) {
                hay.extend((0..next(900)).map(|_| b"0123ABq wxm"[next(11)]));
                hay.extend_from_slice(planted[next(planted.len())]);
            }
            let cache = BlockCache::with_sizes(Cursor::new(hay.clone()), 64, 1024).unwrap();
            for piece in [7, 100, 1000, 100_000] {
                let mut feed = rules.feed(&cache, &WholeLimits::NONE).expect("patterns");
                for (i, w) in <[u8]>::chunks(&hay, piece).enumerate() {
                    feed.feed(i * piece, w);
                }
                let pass = feed.finish().expect("all of the object was fed");
                for (pid, p) in rules.patterns.iter().enumerate() {
                    let data = &hay.as_slice();
                    let want = p.find_all(data, &|| None, 0, usize::MAX, None).matches;
                    let got = pass.found[pid].as_ref().map(|f| f.matches.clone());
                    assert_eq!(got.unwrap_or_default(), want, "{pid}, {piece}, {hay:?}");
                    matched += want.len();
                }
            }
        }
        assert!(matched > 100, "{matched}");
        let skipped = crate::stream_regex::HINT_SKIPPED.with(std::cell::Cell::get);
        assert!(skipped > 100_000, "{skipped}");
    }

    /// A source that counts the reads of one byte.
    struct OneByteReads<'a>(
        &'a dyn crate::byte_source::ByteSource,
        std::cell::Cell<usize>,
    );

    impl crate::byte_source::ByteSource for OneByteReads<'_> {
        fn len(&self) -> usize {
            self.0.len()
        }
        fn window(&self, off: usize, len: usize) -> std::borrow::Cow<'_, [u8]> {
            if len == 1 {
                self.1.set(self.1.get() + 1);
            }
            self.0.window(off, len)
        }
        fn identity(&self) -> (usize, usize) {
            self.0.identity()
        }
    }

    /// A pattern followed again (the read gave it up for want of memory) begins
    /// where it did, with the byte before: that byte was read when the pattern
    /// was first followed, and is not read from the cache once more for each
    /// batch, which is a block read for each pattern.
    #[test]
    fn a_pattern_followed_again_does_not_read_the_byte_before_its_start() {
        let rules = rules(r#"rule r { strings: $a = /tok[a-f]+/ condition: $a }"#);
        let mut h: Vec<u8> = (0..60_000u32).map(|i| 0x80 | (i * 7 % 100) as u8).collect();
        h[50_000..50_007].copy_from_slice(b"tokabcd");
        let cache = BlockCache::with_sizes(Cursor::new(h.clone()), 4096, 1 << 16).unwrap();
        let spy = OneByteReads(&cache, Default::default());
        let mut feed = rules.feed(&spy, &WholeLimits::NONE).expect("patterns");
        for (i, w) in <[u8]>::chunks(&h, 7000).enumerate() {
            feed.feed(i * 7000, w);
        }
        assert_eq!(feed.made.len(), 1, "the pattern is followed");
        let (first, begun) = (spy.1.get(), feed.made[0].begins.len());
        assert!(first > 0, "its begin was read once");
        for _ in 0..5 {
            let spec = feed.made.remove(0);
            feed.rxs[spec.pid] = None;
            feed.active.clear();
            feed.follow(spec);
            assert_eq!(feed.made[0].begins.len(), begun);
        }
        assert_eq!(spy.1.get(), first, "followed again, nothing was read");
        let pass = feed.finish().expect("all of the object was fed");
        let found = pass.found[0].as_ref().expect("found in the read");
        assert_eq!(found.matches.len(), 1);
        assert_eq!(found.matches[0].offset, 50_000);
    }

    /// A source that counts the reads of a window and the passes over a range.
    struct ReadsAndPasses<'a>(
        &'a dyn crate::byte_source::ByteSource,
        std::cell::Cell<usize>,
        std::cell::Cell<usize>,
    );

    impl crate::byte_source::ByteSource for ReadsAndPasses<'_> {
        fn len(&self) -> usize {
            self.0.len()
        }
        fn window(&self, off: usize, len: usize) -> std::borrow::Cow<'_, [u8]> {
            self.1.set(self.1.get() + 1);
            self.0.window(off, len)
        }
        fn chunks(&self, from: usize, to: usize, f: &mut dyn FnMut(usize, &[u8]) -> bool) {
            self.2.set(self.2.get() + 1);
            self.0.chunks(from, to, f)
        }
        fn identity(&self) -> (usize, usize) {
            self.0.identity()
        }
    }

    /// A pattern the read gave up for want of memory is followed again in one
    /// pass over the object, not in a read of a window at a time, which for a
    /// source that decodes again to go back is a decoding for each window.
    #[test]
    fn a_pattern_given_up_for_memory_is_followed_in_one_pass_over_the_object() {
        let rules = rules(
            r#"rule r { strings: $a = /tok[a-f]+x/ $b = /tak[0-9a-f]{4,10}y/ $c = /tuk[a-z]+z/ $d = /tik[0-9]+q/ condition: any of them }"#,
        );
        let mut h: Vec<u8> = (0..60_000u32).map(|i| 0x80 | (i * 7 % 100) as u8).collect();
        h[50_000..50_008].copy_from_slice(b"tokabcdx");
        // The start of another, which the read follows to no end.
        h[40_000..40_008].copy_from_slice(b"tak12abc");
        let mut whole = WholeLimits::NONE;
        // Room for one of the two the read follows.
        whole.search_bytes = 1 << 12;
        let cache = BlockCache::with_sizes(Cursor::new(h.clone()), 4096, 1 << 16).unwrap();
        let spy = ReadsAndPasses(&cache, Default::default(), Default::default());
        let mut feed = rules.feed(&spy, &whole).expect("patterns");
        for (i, w) in <[u8]>::chunks(&h, 7000).enumerate() {
            feed.feed(i * 7000, w);
        }
        assert_eq!((feed.made.len(), feed.left.len()), (1, 1));
        let (windows, passes) = (spy.1.get(), spy.2.get());
        let pass = feed.finish().expect("all of the object was fed");
        let found = pass.found[0].as_ref().expect("found in the read");
        assert_eq!(found.matches.len(), 1);
        assert_eq!(found.matches[0].offset, 50_000);
        assert_eq!(spy.2.get() - passes, 1, "one pass over the object");
        let read = spy.1.get() - windows;
        assert!(read < 5, "{read} windows");
    }

    /// A long run of one byte names millions of segments for an atom made of
    /// it, and the read keeps one entry for the run and not one for each.
    #[test]
    fn a_run_of_one_byte_is_kept_as_one_entry() {
        let rules = rules(
            r#"rule z { strings: $z = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" condition: $z }"#,
        );
        let h = vec![0u8; 900_000];
        let cache = BlockCache::with_sizes(Cursor::new(h.clone()), 4096, 1 << 16).unwrap();
        let mut feed = rules.feed(&cache, &WholeLimits::NONE).expect("patterns");
        let mut most = 0;
        for (i, w) in h[..].chunks(1000).enumerate() {
            feed.feed(i * 1000, w);
            most = most.max(feed.hits.dirty.len() + feed.hits.long.len());
        }
        assert!(most <= 16, "{most} entries");
        let pass = feed.finish().expect("all of the object was fed");
        let found = pass.found[0].as_ref().expect("found in the read");
        assert_eq!(found.matches.len(), 900_000 - 11);
    }
}
