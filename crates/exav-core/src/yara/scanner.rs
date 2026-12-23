//! Scanning: running compiled [`Rules`] over a data buffer.

use std::collections::HashMap;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::byte_source::ByteSource;
use crate::engine::WholeLimits;
use crate::yara::PeBytes;
use crate::yara::atoms::PatternGate;
use crate::yara::compiler::ExternalValue;
use crate::yara::error::{Error, Result};
use crate::yara::feed::{FeedPlan, YaraFeed, YaraPass};
use crate::yara::ir::{Cond, EvalCtx, Value, anchors};
use crate::yara::matcher::{
    Found, Match, MatchesByPattern, PatternDef, PatternMatcher, RegexCut, StreamRegexes,
    find_all_held, find_all_windowed,
};
use crate::yara::modules::ranges::WholeUse;
use crate::yara::modules::{ModuleCtx, ModuleKind};

/// A compiled rule (internal representation).
#[derive(Serialize, Deserialize)]
pub(crate) struct CompiledRule {
    pub name: String,
    pub private: bool,
    pub global: bool,
    pub pattern_ids: Vec<usize>,
    pub meta: Vec<(String, String)>,
    pub cond: Cond,
}

/// A compiled set of YARA rules, ready to scan. `'static`: owns everything.
pub struct Rules {
    pub(crate) patterns: Vec<PatternMatcher>,
    /// Per pattern, its regexes as a search over a source not held in memory
    /// runs them, built from `defs` the first time one is needed.
    pub(crate) stream_regexes: Vec<OnceLock<Option<StreamRegexes>>>,
    /// The serializable definition of each pattern (index == pattern id), kept
    /// in lockstep with `patterns`. Not used at scan time; carried so the rule
    /// set can be re-serialized (the compiled `patterns` are recompiled from
    /// these on load; see [`Rules::serialize`]/[`Rules::deserialize`]).
    pub(crate) defs: Vec<PatternDef>,
    pub(crate) pattern_names: Vec<String>,
    pub(crate) rules: Vec<CompiledRule>,
    /// Modules imported by this rule set (their values are built per scan).
    pub(crate) imported: Vec<ModuleKind>,
    /// Whether any rule uses the `entrypoint` keyword.
    pub(crate) uses_entrypoint: bool,
    /// Required-literal prefilter: which patterns even need to be
    /// scanned for a given buffer (see [`crate::yara::atoms`]).
    pub(crate) gate: PatternGate,
    /// How the patterns are searched as an object is read, worked out on first
    /// use (see [`crate::yara::feed`]).
    pub(crate) feed_plan: OnceLock<FeedPlan>,
    /// What the conditions ask of all of an object, worked out on first use
    /// from `rules`, not stored.
    pub(crate) whole_use: OnceLock<WholeUse>,
    /// Per pattern, the offset it is anchored at, if it is
    /// ([`crate::yara::ir::anchors`]): worked out from `rules`, not stored.
    pub(crate) anchored: Vec<Option<usize>>,
    pub(crate) schedule: RuleSchedule,
}

pub(crate) struct RuleSchedule {
    without_match: Vec<usize>,
    global: Vec<usize>,
    rule_of_pattern: Vec<Option<usize>>,
}

impl RuleSchedule {
    pub(crate) fn new(rules: &[CompiledRule], patterns: usize) -> Self {
        let select = |keep: fn(&CompiledRule) -> bool| {
            (0..rules.len()).filter(|&i| keep(&rules[i])).collect()
        };
        let mut rule_of_pattern = vec![None; patterns];
        for (i, rule) in rules.iter().enumerate() {
            for &pid in &rule.pattern_ids {
                if let Some(owner) = rule_of_pattern.get_mut(pid) {
                    *owner = Some(i);
                }
            }
        }
        RuleSchedule {
            without_match: select(|r| !r.cond.needs_match()),
            global: select(|r| r.global),
            rule_of_pattern,
        }
    }

    fn due(&self, matches: &MatchesByPattern) -> Vec<usize> {
        let mut due = self.without_match.clone();
        due.extend(
            matches
                .matched_patterns()
                .filter_map(|pid| self.rule_of_pattern[pid]),
        );
        due.sort_unstable();
        due.dedup();
        due
    }
}

/// The serialized form of a compiled [`Rules`] set. Everything here is cheap to
/// (de)serialize; the atom index is inside `gate` (in its own binary form), and
/// the per-pattern regexes are
/// recompiled from `defs` on load. Serialized with borrowed fields, deserialized
/// into the owned twin [`RulesBlobOwned`].
#[derive(Serialize)]
struct RulesBlobRef<'a> {
    defs: &'a [PatternDef],
    pattern_names: &'a [String],
    rules: &'a [CompiledRule],
    imported: &'a [ModuleKind],
    uses_entrypoint: bool,
    gate: &'a PatternGate,
}

#[derive(Deserialize)]
struct RulesBlobOwned {
    defs: Vec<PatternDef>,
    pattern_names: Vec<String>,
    rules: Vec<CompiledRule>,
    imported: Vec<ModuleKind>,
    uses_entrypoint: bool,
    gate: PatternGate,
}

impl Rules {
    /// Serializes the compiled rule set to MessagePack bytes for embedding in the
    /// on-disk database. The atom index travels in its built form; only the
    /// per-pattern regex SOURCES travel, not the compiled regex
    /// automata. See [`Rules::deserialize`] for the reverse.
    pub(crate) fn serialize(&self) -> Vec<u8> {
        let blob = RulesBlobRef {
            defs: &self.defs,
            pattern_names: &self.pattern_names,
            rules: &self.rules,
            imported: &self.imported,
            uses_entrypoint: self.uses_entrypoint,
            gate: &self.gate,
        };
        // Infallible for this data: every length is known and fits, and
        // writing to a Vec never fails.
        crate::database::to_vec_indexed(&blob).expect("serialize compiled YARA rules")
    }

    /// Reconstructs a compiled rule set from [`Rules::serialize`] bytes. The
    /// atom index is read back (NOT rebuilt from the atoms); the IR and rule
    /// structs are deserialized; and each pattern's `PatternMatcher` is
    /// recompiled from its stored [`PatternDef`]. This skips the aggregate build
    /// cost (source parse, AST->IR lowering, atom extraction, and the atom
    /// index build), paying only per-pattern regex compilation.
    pub(crate) fn deserialize(bytes: &[u8]) -> Result<Rules> {
        let blob: RulesBlobOwned = rmp_serde::from_slice(bytes)
            .map_err(|e| Error::new(format!("invalid serialized YARA rules: {e}")))?;
        if !blob.gate.fits(blob.defs.len()) {
            return Err(Error::new(
                "invalid serialized YARA rules: the prefilter does not fit the patterns",
            ));
        }
        let mut patterns = Vec::with_capacity(blob.defs.len());
        for def in &blob.defs {
            patterns.push(def.compile()?);
        }
        let anchored = anchors(blob.rules.iter().map(|r| &r.cond), patterns.len());
        Ok(Rules {
            schedule: RuleSchedule::new(&blob.rules, patterns.len()),
            patterns,
            stream_regexes: blob.defs.iter().map(|_| OnceLock::new()).collect(),
            defs: blob.defs,
            pattern_names: blob.pattern_names,
            rules: blob.rules,
            imported: blob.imported,
            uses_entrypoint: blob.uses_entrypoint,
            gate: blob.gate,
            feed_plan: OnceLock::new(),
            whole_use: OnceLock::new(),
            anchored,
        })
    }

    /// What the conditions ask of all of an object, which a read of it can
    /// work out.
    pub(crate) fn whole_use(&self) -> WholeUse {
        *self
            .whole_use
            .get_or_init(|| WholeUse::of(self.rules.iter().map(|r| &r.cond)))
    }

    /// The search of the patterns in `src`, to be fed it as it is read, and
    /// the answer handed back to [`Scanner::scan_source`]. `None` when there
    /// is no pattern to search for and nothing else to work out in the read.
    pub(crate) fn feed<'a>(
        &'a self,
        src: &'a dyn ByteSource,
        whole: &WholeLimits,
    ) -> Option<YaraFeed<'a>> {
        YaraFeed::new(self, src, whole)
    }

    /// Number of rules (including private/global ones).
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Scans `data`, returning the results. Convenience wrapper around
    /// [`Scanner`].
    pub fn scan<'r, 'd>(&'r self, data: &'d [u8]) -> ScanResults<'r, 'd> {
        Scanner::new(self).scan_inner(data)
    }
}

/// Scans data against a set of [`Rules`]. Mirrors yara-x's `Scanner` shape so a
/// differential harness can use either interchangeably.
pub struct Scanner<'r> {
    rules: &'r Rules,
    /// Host-supplied external variable values applied to every scan until
    /// changed (see [`Scanner::set_global`]).
    externals: HashMap<String, Value>,
    /// Whether the object scanned was cut out of a host at an offset.
    carved: bool,
}

impl<'r> Scanner<'r> {
    pub fn new(rules: &'r Rules) -> Self {
        Self {
            rules,
            externals: HashMap::new(),
            carved: false,
        }
    }

    /// Says the objects scanned from now on were cut out of a host at an
    /// offset: an import table of a PE that lies past its bytes is then
    /// absent, not unread.
    pub(crate) fn set_carved(&mut self, carved: bool) {
        self.carved = carved;
    }

    /// Sets the value of an external variable for subsequent scans (mirrors
    /// yara-x's `Scanner::set_global`). The external does not need to have been
    /// declared for this to succeed; an undeclared external simply is never
    /// referenced by any compiled rule. The value is retained across scans until
    /// set again.
    pub fn set_global(&mut self, name: &str, value: impl Into<ExternalValue>) -> &mut Self {
        self.externals
            .insert(name.to_string(), value.into().into_value());
        self
    }

    /// Scans `data`. Never fails in Phase A (kept `Result` for API parity with
    /// yara-x).
    pub fn scan<'d>(&mut self, data: &'d [u8]) -> Result<ScanResults<'r, 'd>> {
        Ok(self.scan_inner(data))
    }

    fn scan_inner<'d>(&self, data: &'d [u8]) -> ScanResults<'r, 'd> {
        let e = self.evaluate(&data, &WholeLimits::NONE, None, None);
        ScanResults {
            rules: self.rules,
            data,
            matches: e.matches,
            matching: e.matching,
            steps_exhausted: e.steps_exhausted,
            complete: e.complete,
            capped: e.capped.map(|id| self.owner(id)),
        }
    }

    /// Scans an object that need not be held in memory. `whole.materialize`
    /// is the largest such object read whole where a search or a module needs
    /// it so, and `whole.regex_steps` the steps per MiB of the object that
    /// the searches of a regexp pattern may make. `pass` is what a read of the object has found of the
    /// patterns already (see [`Rules::feed`]). `pe_bytes` is where the PE
    /// modules take the object's bytes from, when the caller holds them.
    pub(crate) fn scan_source(
        &self,
        src: &dyn ByteSource,
        whole: &WholeLimits,
        pass: Option<YaraPass>,
        pe_bytes: Option<PeBytes>,
    ) -> SourceResults<'r> {
        let e = self.evaluate(src, whole, pass, pe_bytes);
        SourceResults {
            matching: e
                .matching
                .iter()
                .map(|&i| self.rules.rules[i].name.as_str())
                .collect(),
            steps_exhausted: e.steps_exhausted,
            spent_by: e.spent_by.map(|i| self.rules.rules[i].name.as_str()),
            complete: e.complete,
            unread: e.unread,
            module_cut: e.module_cut,
            capped: e.capped.map(|id| self.owner(id)),
            regex_cut: e.regex_cut.map(|(id, why)| (self.owner(id), why)),
        }
    }

    fn evaluate(
        &self,
        data: &dyn ByteSource,
        whole: &WholeLimits,
        pass: Option<YaraPass>,
        pe_bytes: Option<PeBytes>,
    ) -> Evaluated {
        let rules = self.rules;
        let materialize = whole.materialize;

        // 1. Find matches for every pattern. The atom prefilter first tells us
        //    which patterns can possibly match this buffer; the rest are known to
        //    have zero matches (a required literal is absent), so we skip their
        //    O(n) scan and hand them an empty match list, an identical result.
        //    A read of the object may have made the prefilter's search and
        //    found some of the matches already.
        let (mut slated, whole_facts): (Vec<Slated>, _) = match pass {
            Some(p) => (
                (0..)
                    .zip(p.run.iter().zip(p.found))
                    .filter(|(_, (run, _))| **run)
                    .map(|(pid, (_, found))| Slated {
                        pid,
                        hit: None,
                        found,
                    })
                    .collect(),
                p.whole,
            ),
            None => (
                rules
                    .gate
                    .select(data)
                    .into_iter()
                    .map(|(pid, hit)| Slated {
                        pid,
                        hit,
                        found: None,
                    })
                    .collect(),
                None,
            ),
        };
        let regex_steps = whole.regex_budget(data.len());
        let mut complete = true;
        // A search did not finish and none of the reasons below says why: part
        // of the object came back unread.
        let mut unread = false;
        // The first pattern with more matches than a search keeps.
        let mut capped: Option<usize> = None;
        // The first regexp or hex pattern whose search stopped short, and why.
        let mut regex_cut: Option<(usize, RegexCut)> = None;
        // Over an object not held in memory, the literal and base64 patterns
        // the read did not search are searched in one read of it together,
        // but for those anchored at an offset, looked for there alone.
        if data.as_slice().is_none() {
            let together: Vec<&mut Slated> = slated
                .iter_mut()
                .filter(|s| {
                    s.found.is_none()
                        && rules.patterns[s.pid].windowed()
                        && rules.anchored[s.pid].is_none()
                })
                .collect();
            let pats: Vec<&PatternMatcher> =
                together.iter().map(|s| &rules.patterns[s.pid]).collect();
            let found = find_all_windowed(&pats, data);
            for (s, found) in together.into_iter().zip(found) {
                s.found = Some(found);
            }
        }
        let mut matches = MatchesByPattern::default();
        for Slated { pid, hit, found } in slated {
            let pattern = &rules.patterns[pid];
            let only = rules.anchored[pid];
            let stream = || {
                rules.stream_regexes[pid]
                    .get_or_init(|| rules.defs[pid].stream_regexes(whole.search_bytes))
                    .as_ref()
            };
            // An object held in memory has the patterns whose searches skip to
            // their literals found as the read of one not held finds them.
            let held = || {
                let held = data.as_slice().filter(|_| only.is_none())?;
                let fullword = pattern.regex_fullword()?;
                find_all_held(stream()?, fullword, regex_steps, held, hit)
            };
            let found = found
                .or_else(held)
                .unwrap_or_else(|| pattern.find_all(data, &stream, materialize, regex_steps, only));
            complete &= found.complete;
            unread |= !found.complete && !found.capped && found.regex_cut.is_none();
            if found.capped {
                capped.get_or_insert(pid);
            }
            if let Some(why) = found.regex_cut {
                regex_cut.get_or_insert((pid, why));
            }
            matches.push(pid, found.matches);
        }

        // 2. Build the per-scan module state (parse PE, etc.) once.
        let mut module_cut = None;
        let modules = if rules.imported.is_empty() && !rules.uses_entrypoint {
            ModuleCtx::empty()
        } else {
            let (modules, cut) = ModuleCtx::build(
                data,
                &rules.imported,
                rules.uses_entrypoint,
                materialize,
                self.carved,
                pe_bytes,
            );
            complete &= cut.is_none();
            module_cut = cut.and_then(|c| c.reason());
            modules
        }
        .with_whole(whole_facts);

        // 3. Evaluate rule conditions in order. Rule references only ever point
        //    at earlier rules, so passing the results filled so far is enough.
        //    The step budget is shared by every rule in the scan, so the total
        //    condition work one buffer can cost is bounded no matter how the
        //    ruleset is shaped.
        let steps = std::cell::Cell::new(whole.yara_steps.unwrap_or(u64::MAX));
        let mut results = vec![false; rules.rules.len()];
        let mut matching = Vec::new();
        // The rule whose evaluation took the budget to zero.
        let mut spent_by: Option<usize> = None;
        for i in rules.schedule.due(&matches) {
            let ctx = EvalCtx {
                data,
                matches: &matches,
                rule_results: &results,
                modules: &modules,
                externals: &self.externals,
                env: std::cell::RefCell::new(Vec::new()),
                steps: &steps,
            };
            let r = rules.rules[i].cond.eval_bool(&ctx);
            results[i] = r;
            if r && !rules.rules[i].private {
                matching.push(i);
            }
            if steps.get() == 0 {
                spent_by = Some(i);
                break;
            }
        }
        let steps_exhausted = spent_by.is_some();

        // 4. Global rules gate the whole set: if any global rule is false, no
        //    rule matches.
        if rules.schedule.global.iter().any(|&i| !results[i]) {
            matching.clear();
        }

        Evaluated {
            matches,
            matching,
            steps_exhausted,
            spent_by,
            complete,
            unread,
            module_cut,
            capped,
            regex_cut,
        }
    }

    /// The rule and the pattern of the pattern with the given id.
    fn owner(&self, id: usize) -> (&'r str, &'r str) {
        let rules = self.rules;
        let rule = rules.schedule.rule_of_pattern[id].map(|i| &rules.rules[i]);
        (
            rule.map_or("", |r| r.name.as_str()),
            rules.pattern_names[id].as_str(),
        )
    }
}

struct Slated {
    pid: usize,
    hit: Option<usize>,
    found: Option<Found>,
}

/// What evaluating the rules over one object found.
struct Evaluated {
    matches: MatchesByPattern,
    matching: Vec<usize>,
    steps_exhausted: bool,
    /// The first rule (by index) after which no steps were left.
    spent_by: Option<usize>,
    complete: bool,
    /// A search did not finish for want of bytes the object did not give, and
    /// no other field says why.
    unread: bool,
    /// Why the modules' values are not all of the object's, when they are
    /// not and the scan has no other reason for it.
    module_cut: Option<String>,
    /// The first pattern (by id) with more matches than a search keeps.
    capped: Option<usize>,
    /// The first regexp or hex pattern (by id) whose search stopped short.
    regex_cut: Option<(usize, RegexCut)>,
}

/// The outcome of [`Scanner::scan_source`].
pub(crate) struct SourceResults<'r> {
    /// The rules that matched, in declaration order.
    pub matching: Vec<&'r str>,
    /// As [`ScanResults::budget_exhausted`].
    pub steps_exhausted: bool,
    /// The first rule after whose evaluation no steps were left.
    pub spent_by: Option<&'r str>,
    /// As [`ScanResults::complete`], and the modules could parse the object.
    pub complete: bool,
    /// A search did not finish for want of bytes the object did not give, and
    /// no other field says why.
    pub unread: bool,
    /// Why the modules' values are not all of the object's, when they are
    /// not and the scan has no other reason for it.
    pub module_cut: Option<String>,
    /// As [`ScanResults::capped_pattern`].
    pub capped: Option<(&'r str, &'r str)>,
    /// The rule and pattern of the first regexp or hex pattern whose search
    /// stopped short, and why.
    pub regex_cut: Option<((&'r str, &'r str), RegexCut)>,
}

/// The outcome of a scan.
pub struct ScanResults<'r, 'd> {
    rules: &'r Rules,
    data: &'d [u8],
    matches: MatchesByPattern,
    matching: Vec<usize>,
    steps_exhausted: bool,
    complete: bool,
    capped: Option<(&'r str, &'r str)>,
}

impl<'r, 'd> ScanResults<'r, 'd> {
    /// Iterator over the rules that matched, in declaration order.
    pub fn matching_rules(&self) -> MatchingRules<'_, 'r, 'd> {
        MatchingRules {
            res: self,
            iter: self.matching.iter(),
        }
    }

    /// Whether the scan spent its whole condition-evaluation budget.
    ///
    /// When this is true the results are a LOWER BOUND: the conditions cut short
    /// evaluated to *undefined* and so did not match, and a rule that would have
    /// matched given unlimited time may be missing. A loop with literal bounds
    /// needs hundreds of millions of iterations to reach the budget; one bounded
    /// by the file (`#a`, `filesize`) reaches it with a file of a few million
    /// matches or bytes.
    pub fn budget_exhausted(&self) -> bool {
        self.steps_exhausted
    }

    /// Whether every match of every pattern was recorded (of a pattern that
    /// every use names at one offset, the match there). A pattern keeps at
    /// most a million matches, as yara-x does; past that the conditions see a
    /// partial list and the results are not to be trusted either way.
    pub fn complete(&self) -> bool {
        self.complete
    }

    /// The rule and the pattern (with its `$`) of the first pattern, in rule
    /// order, that has more matches than a search keeps. `None` when no
    /// pattern does.
    pub fn capped_pattern(&self) -> Option<(&'r str, &'r str)> {
        self.capped
    }
}

/// Iterator over matching rules. Implements [`ExactSizeIterator`] so callers can
/// use `.len()`.
pub struct MatchingRules<'a, 'r, 'd> {
    res: &'a ScanResults<'r, 'd>,
    iter: std::slice::Iter<'a, usize>,
}

impl<'a, 'r, 'd> Iterator for MatchingRules<'a, 'r, 'd> {
    type Item = Rule<'a, 'r, 'd>;
    fn next(&mut self) -> Option<Self::Item> {
        self.iter.next().map(|&idx| Rule { res: self.res, idx })
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.iter.size_hint()
    }
}

impl ExactSizeIterator for MatchingRules<'_, '_, '_> {
    fn len(&self) -> usize {
        self.iter.len()
    }
}

/// A handle to a matching rule.
pub struct Rule<'a, 'r, 'd> {
    res: &'a ScanResults<'r, 'd>,
    idx: usize,
}

impl<'a, 'r, 'd> Rule<'a, 'r, 'd> {
    /// The rule's identifier.
    pub fn identifier(&self) -> &'a str {
        &self.res.rules.rules[self.idx].name
    }

    /// The rule's metadata entries as `(identifier, value-as-string)` pairs.
    pub fn metadata(&self) -> impl Iterator<Item = (&'a str, &'a str)> + use<'a> {
        self.res.rules.rules[self.idx]
            .meta
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
    }

    /// Iterator over the rule's declared patterns.
    pub fn patterns(&self) -> Patterns<'a, 'r, 'd> {
        Patterns {
            res: self.res,
            iter: self.res.rules.rules[self.idx].pattern_ids.iter(),
        }
    }
}

/// Iterator over a rule's patterns.
pub struct Patterns<'a, 'r, 'd> {
    res: &'a ScanResults<'r, 'd>,
    iter: std::slice::Iter<'a, usize>,
}

impl<'a, 'r, 'd> Iterator for Patterns<'a, 'r, 'd> {
    type Item = Pattern<'a, 'r, 'd>;
    fn next(&mut self) -> Option<Self::Item> {
        self.iter.next().map(|&id| Pattern { res: self.res, id })
    }
}

/// A handle to a pattern of a matching rule.
pub struct Pattern<'a, 'r, 'd> {
    res: &'a ScanResults<'r, 'd>,
    id: usize,
}

impl<'a, 'r, 'd> Pattern<'a, 'r, 'd> {
    /// The pattern's identifier (including the `$`).
    pub fn identifier(&self) -> &'a str {
        &self.res.rules.pattern_names[self.id]
    }

    /// Iterator over this pattern's matches within the scanned data: of a
    /// pattern that every use in the rules names at one offset, the match at
    /// that offset alone, as yara-x reports it.
    pub fn matches(&self) -> Matches<'a, 'd> {
        Matches {
            data: self.res.data,
            iter: self.res.matches[self.id].iter(),
        }
    }
}

/// Iterator over a pattern's matches.
pub struct Matches<'a, 'd> {
    data: &'d [u8],
    iter: std::slice::Iter<'a, Match>,
}

impl<'a, 'd> Iterator for Matches<'a, 'd> {
    type Item = PatternMatch<'d>;
    fn next(&mut self) -> Option<Self::Item> {
        self.iter.next().map(|m| PatternMatch {
            data: self.data,
            m: *m,
        })
    }
}

/// A single match.
pub struct PatternMatch<'d> {
    data: &'d [u8],
    m: Match,
}

impl<'d> PatternMatch<'d> {
    /// The matched bytes.
    pub fn data(&self) -> &'d [u8] {
        &self.data[self.m.offset..self.m.offset + self.m.len]
    }

    /// The match's start offset.
    pub fn offset(&self) -> usize {
        self.m.offset
    }

    /// The match's length in bytes.
    pub fn length(&self) -> usize {
        self.m.len
    }
}

#[cfg(test)]
mod budget_tests {
    use crate::yara::compiler::Compiler;
    use crate::yara::scanner::Scanner;

    fn scan(src: &str, data: &[u8]) -> (Vec<String>, bool) {
        let mut c = Compiler::new();
        c.add_source(src).expect("compile");
        let rules = c.build();
        let mut scanner = Scanner::new(&rules);
        let res = scanner.scan(data).expect("scan");
        let ids: Vec<String> = res
            .matching_rules()
            .map(|r| r.identifier().to_string())
            .collect();
        let exhausted = res.budget_exhausted();
        (ids, exhausted)
    }

    /// A range loop takes its bounds from the rule, not from the file, so its
    /// iteration count is unbounded by anything the scanner can see. Without a
    /// step budget this rule runs two hundred million iterations on every buffer
    /// it is offered and the scan simply stops responding.
    #[test]
    fn a_runaway_range_loop_stops_at_the_budget() {
        crate::yara::ir::LOOP_ITERATIONS.with(|c| c.set(0));
        let (ids, exhausted) = scan(
            r#"rule runaway { condition: for any i in (0..200000000) : ( i == 199999999 ) }"#,
            b"anything",
        );
        assert!(
            exhausted,
            "the loop asks for 200M iterations against a 20M budget, so the scan \
             must report that it ran out of steps"
        );
        assert!(
            ids.is_empty(),
            "a cut-short condition is undefined, not true"
        );
        // Each iteration spends a step at least, and the loop stops with them.
        let iterations = crate::yara::ir::LOOP_ITERATIONS.with(|c| c.get());
        assert!(iterations > 0, "the count reaches the loop");
        assert!(
            iterations <= crate::engine::DEFAULT_YARA_STEPS,
            "{iterations} iterations of the loop"
        );
    }

    /// `at`, `in` and a count over a range look for the offsets of a pattern's
    /// matches, which are sorted.
    #[test]
    fn anchors_and_ranges_find_the_matches_that_start_in_them() {
        // `a` starts at 1, 4 and 8.
        let data = b"xaxxaxxxa";
        let holds = |cond: &str| {
            let rule = format!(r#"rule r {{ strings: $a = "a" condition: {cond} }}"#);
            !scan(&rule, data).0.is_empty()
        };
        for (cond, want) in [
            ("$a at 4", true),
            ("$a at 8", true),
            ("$a at 1", true),
            ("$a at 0", false),
            ("$a at 5", false),
            ("$a at 9", false),
            ("$a at -1", false),
            ("$a in (2..4)", true),
            ("$a in (2..3)", false),
            ("$a in (5..7)", false),
            ("$a in (8..100)", true),
            ("$a in (0..1)", true),
            ("$a in (9..20)", false),
            ("$a in (4..4)", true),
            ("$a in (5..4)", false),
            ("#a in (0..8) == 3", true),
            ("#a in (2..8) == 2", true),
            ("#a in (2..7) == 1", true),
            ("#a in (5..7) == 0", true),
            ("#a in (4..4) == 1", true),
            ("#a in (5..4) == 0", true),
            ("#a in (-5..0) == 0", true),
            ("#a in (-5..100) == 3", true),
        ] {
            assert_eq!(holds(cond), want, "{cond}");
        }
    }

    /// A loop over a pattern's matches asks about those of another pattern
    /// once per iteration. A pass over them for each question is quadratic in
    /// their number, and the step budget, which counts a question as one step,
    /// does not stop it. Searched, a question looks at about the base 2
    /// logarithm of the matches; passed over, at all of them.
    #[test]
    fn a_loop_over_many_matches_does_not_scan_them_per_iteration() {
        let n = 10_000u64;
        let mut data = vec![b'a'; n as usize];
        data.extend(vec![b'b'; n as usize]);
        crate::yara::ir::MATCHES_LOOKED_AT.with(|c| c.set(0));
        let (ids, exhausted) = scan(
            r#"rule r {
                 strings: $a = "a" $b = "b"
                 condition: for any i in (1..#a) : (
                     $b at @a[i] or $b in (@a[i]..@a[i]) or #b in (@a[i]..@a[i]) > 0
                 )
               }"#,
            &data,
        );
        assert!(!exhausted);
        assert!(ids.is_empty());
        // Each iteration asks four searches (`at`, `in`, and the two ends of
        // the count), each looking at about log2(n) matches: twice that is
        // the room allowed.
        let looked_at = crate::yara::ir::MATCHES_LOOKED_AT.with(|c| c.get());
        let bound = n * 4 * 2 * (2 + u64::from(n.ilog2()));
        assert!(looked_at > n, "the count reaches the searches: {looked_at}");
        assert!(
            looked_at <= bound,
            "{looked_at} matches looked at, over {bound}"
        );
    }

    /// The counterweight: the budget must be invisible to rules that do a normal
    /// amount of work, including loops sized from the file rather than the rule.
    #[test]
    fn ordinary_rules_never_reach_the_budget() {
        let (ids, exhausted) = scan(
            r#"rule ordinary {
                 strings: $a = "evil"
                 condition: $a and for any i in (0..10) : ( i == 3 )
               }"#,
            b"....evil....",
        );
        assert!(!exhausted, "an ordinary rule must not consume the budget");
        assert_eq!(ids, vec!["ordinary".to_string()]);
    }
}

#[cfg(test)]
mod source_tests {
    use std::io::Cursor;

    use crate::byte_source::{BlockCache, CHUNK};
    use crate::engine::WholeLimits;
    use crate::yara::compiler::Compiler;
    use crate::yara::feed::YaraPass;
    use crate::yara::matcher::RegexTap;
    use crate::yara::scanner::{Evaluated, Rules, Scanner};

    const RULES: &str = r#"
        import "math"
        import "hash"

        rule literals {
            strings:
                $a = "needle"
                $b = "NeEdLe" nocase
                $c = "wide" wide ascii
                $d = "word" fullword
                $e = "wword" wide fullword
                $f = "xored" xor(1-3)
                $g = "xorword" xor(1-2) fullword
            condition: any of them
        }
        rule b64 {
            strings:
                $p = "password123" base64
                $q = "secret!" base64wide
            condition: $p or $q
        }
        rule hexes {
            strings:
                $h = { 4D 5A ?? ?? [2-40] 50 45 }
                $j = { 6E 65 ( 65 | 64 ) [-] 6C 65 }
            condition: #h > 0 or #j > 1
        }
        rule regexes {
            strings:
                $r = /ne+dle[0-9]*/
                $s = /h.llo/is
                $t = /c[a-z]+e/ wide ascii
                $u = /word[0-9]?/ fullword
                $v = /x[^x]{1,300}y/s
            condition: any of them
        }
        rule counts {
            strings:
                $a = "needle"
            condition: #a >= 3 and @a[2] > 10 and !a[1] == 6 and $a in (0..filesize)
        }
        rule reads {
            condition:
                uint32(0) != 0 and uint16be(filesize - 2) != 1 and int8(filesize - 1) < 128
                and not defined uint8(filesize)
        }
        rule maths {
            condition:
                math.entropy(0, filesize) > 1.0
                and math.mean(3, filesize) >= 0.0
                and math.deviation(0, filesize, 127.5) >= 0.0
                and math.serial_correlation(1, filesize) != 7.0
                and math.monte_carlo_pi(5, filesize) >= 0.0
                and math.count(0x61, 0, filesize) >= 0
                and math.percentage(0x61) >= 0.0
                and math.mode(0, filesize) >= 0
        }
        rule hashes {
            condition:
                hash.md5(0, filesize) != ""
                and hash.sha1(1, filesize - 1) != ""
                and hash.sha256(0, filesize) != ""
                and hash.crc32(2, filesize - 2) != 0
                and hash.checksum32(0, filesize) != 1
        }
    "#;

    fn rules(src: &str) -> Rules {
        let mut c = Compiler::new();
        c.add_source(src).expect("compile");
        c.build()
    }

    fn evaluate(
        rules: &Rules,
        src: &dyn crate::byte_source::ByteSource,
        materialize: usize,
    ) -> Evaluated {
        let whole = WholeLimits {
            materialize,
            ..WholeLimits::NONE
        };
        Scanner::new(rules).evaluate(src, &whole, None, None)
    }

    /// Pattern text, one of each kind the rules look for, and near misses
    /// that only the bytes around them rule out.
    fn plants() -> Vec<Vec<u8>> {
        let wide = |s: &[u8]| -> Vec<u8> { s.iter().flat_map(|&b| [b, 0]).collect() };
        let mut plants: Vec<Vec<u8>> = [
            &b"needle"[..],
            b"NEEDLE7",
            b" word ",
            b"xword",
            b"wordx",
            b"cGFzc3dvcmQxMjM=",
            // "Apassword123" and "ABpassword123": decoded from before the match.
            b"QXBhc3N3b3JkMTIz",
            b"QUJwYXNzd29yZDEyMw==",
            // A character past the encoded text that fails the decode.
            b"cGFzc3dvcmQxMjM!",
            b"MZ\x90\x00 some bytes PE",
            b"x long gap y",
            b"hElLo",
            b"neddle",
        ]
        .iter()
        .map(|p| p.to_vec())
        .collect();
        for s in [&b"wide"[..], b"cake", b" wword ", b"awword", b"wwordz"] {
            plants.push(wide(s));
        }
        // "secret!", "Asecret!" and "ABsecret!", base64 then widened.
        for s in [
            &b"c2VjcmV0IQ=="[..],
            b"QXNlY3JldCE=",
            b"QUJzZWNyZXQh",
            b"c2VjcmV0IQ!!",
        ] {
            plants.push(wide(s));
        }
        plants.push(b"xored".iter().map(|b| b ^ 2).collect());
        plants.push(b" xorword ".iter().map(|b| b ^ 1).collect());
        plants.push(b"axorword".iter().map(|b| b ^ 1).collect());
        plants
    }

    /// A haystack of noise with `plants()[kind]` planted at each `(at, kind)`.
    fn haystack(len: usize, spots: &[(usize, usize)], seed: u64) -> Vec<u8> {
        haystack_of(&plants(), len, spots, seed)
    }

    /// [`haystack`] of any `plants`.
    fn haystack_of(plants: &[Vec<u8>], len: usize, spots: &[(usize, usize)], seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        let mut h: Vec<u8> = (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                b"abcdehlnorwxyz \x00\n.MZPE"[(state % 20) as usize]
            })
            .collect();
        for &(at, kind) in spots {
            let plant = &plants[kind % plants.len()];
            let at = at.min(len.saturating_sub(plant.len()));
            h[at..at + plant.len()].copy_from_slice(plant);
        }
        h
    }

    fn assert_same(rules: &Rules, h: &[u8], block: usize, what: &str) {
        let want = evaluate(rules, &h, usize::MAX);
        let cache = BlockCache::with_sizes(Cursor::new(h.to_vec()), block, 8 * block).unwrap();
        // Nothing may be read whole: every search runs through the cache.
        let got = evaluate(rules, &cache, 0);
        assert!(
            want.complete && got.complete,
            "{what}: a search was cut short"
        );
        for (i, name) in rules.pattern_names.iter().enumerate() {
            let (w, g) = (&want.matches[i], &got.matches[i]);
            assert_eq!(w, g, "{what}: pattern {i} ({name})");
        }
        assert_eq!(want.matching, got.matching, "{what}");
    }

    #[test]
    fn a_streamed_object_matches_as_in_memory() {
        let rules = rules(RULES);
        let kinds = plants().len();
        for seed in 1..6 {
            let spots: Vec<(usize, usize)> =
                (0..kinds).map(|k| (k * 23, k + seed as usize)).collect();
            let h = haystack(kinds * 23 + seed as usize * 7, &spots, seed);
            assert_same(&rules, &h, 7, &format!("small seed {seed}"));
        }
        // Each kind of plant straddling a seam between two search windows, at
        // every split, and a few more plants away from the seams.
        let mut spots = Vec::new();
        for kind in 0..kinds {
            let len = plants()[kind].len();
            for cut in 1..len {
                let seam = (1 + spots.len()) * CHUNK;
                spots.push((seam - cut, kind));
            }
        }
        let seams = spots.len();
        spots.extend((0..kinds).map(|k| (5 + k * 31, k)));
        let h = haystack((seams + 2) * CHUNK, &spots, 99);
        // Blocks that never line up with the windows.
        assert_same(&rules, &h, 509, "seams");
        // Every rule must have had something to find, or the comparison proves
        // little.
        let e = evaluate(&rules, &h, usize::MAX);
        let names: Vec<&str> = e
            .matching
            .iter()
            .map(|&i| rules.rules[i].name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "literals", "b64", "hexes", "regexes", "counts", "reads", "maths", "hashes"
            ]
        );
    }

    /// More patterns than [`RULES`] has: atoms in the middle of long needles,
    /// regexps whose atom is not at their start, bounded and unbounded ones,
    /// anchors, boundaries, and hex patterns with jumps or wildcards first.
    const MORE_RULES: &str = r#"
        rule long_literals {
            strings:
                $a = "the quick brown fox jumps over the lazy dog"
                $b = "THE QUICK BROWN FOX JUMPS" nocase
                $c = "long wide needle text" wide
                $d = "another quite long literal" fullword
            condition: any of them
        }
        rule mid_atom {
            strings:
                $a = "                    \xde\xad\xbe\xef\xca\xfe\xba\xbe\x01\x02\x03\x04\x05\x06\x07\x08\x09"
                $b = "                    \xde\xad\xbe\xef\xca\xfe\xba\xbe\x01\x02\x03\x04\x05\x06\x07\x08\x0a" nocase
                $c = "                    \xde\xad\xbe\xef\xca\xfe\xba\xbe\x01\x02\x03\x04\x05\x06\x07\x08\x0b" wide
            condition: any of them
        }
        rule bounded {
            strings:
                $a = /[a-z]{3}needle[0-9]{2}/
                $b = /ab[0-9]{2,5}cd/
                $c = /\bfoo(bar|baz)\b/
                $d = /^MZ.{0,8}PE/
                $e = /end$/
                $f = /[a-z0-9]{12,}/
                $g = /Z[a-z]{2}Q|[0-9]{3}needle/
            condition: any of them
        }
        rule more_hexes {
            strings:
                $a = { 61 62 63 [2-6] 64 65 66 }
                $b = { ?? ?? 61 62 ( 63 | 64 ) }
                $c = { 61 [-] 7A 7A }
            condition: any of them
        }
    "#;

    /// [`plants`], and one of each of the patterns of [`MORE_RULES`].
    fn fed_plants() -> Vec<Vec<u8>> {
        let mut plants = plants();
        for s in [
            &b"the quick brown fox jumps over the lazy dog"[..],
            b"THE QUICK BROWN FOX JUMPS",
            b" another quite long literal ",
            b"abcneedle42",
            b"ab123cd",
            b" foobar ",
            b"MZ12345678PE",
            b"xxabc12def",
            b"a1b2c3d4e5f6g7h8i9",
            b"Zabc!",
            b"123needle",
            b"a very long gap zz",
        ] {
            plants.push(s.to_vec());
        }
        plants.push(
            b"long wide needle text"
                .iter()
                .flat_map(|&b| [b, 0])
                .collect(),
        );
        // The literals of `mid_atom`: the atom of each is its tail.
        let tail = b"\xde\xad\xbe\xef\xca\xfe\xba\xbe\x01\x02\x03\x04\x05\x06\x07\x08";
        for last in [0x09, 0x0a, 0x0b] {
            let text: Vec<u8> = [&[b' '; 20][..], tail, &[last]].concat();
            plants.push(match last {
                0x0b => text.iter().flat_map(|&b| [b, 0]).collect(),
                _ => text,
            });
        }
        plants
    }

    /// The object read once: `h`, in pieces of `piece` bytes, and the answer.
    fn fed(
        rules: &Rules,
        cache: &dyn crate::byte_source::ByteSource,
        h: &[u8],
        piece: usize,
        whole: &WholeLimits,
    ) -> YaraPass {
        let mut feed = rules.feed(cache, whole).expect("patterns");
        for (i, w) in h.chunks(piece).enumerate() {
            feed.feed(i * piece, w);
        }
        feed.finish().expect("all of the object was fed")
    }

    /// What the read found of the patterns, and what is left to search after
    /// it, give the matches of the object held in memory.
    fn assert_same_fed(rules: &Rules, h: &[u8], block: usize, piece: usize, what: &str) {
        let want = evaluate(rules, &h, usize::MAX);
        let cache = BlockCache::with_sizes(Cursor::new(h.to_vec()), block, 8 * block).unwrap();
        // Nothing may be read whole: every search runs through the cache.
        let whole = WholeLimits {
            materialize: 0,
            ..WholeLimits::NONE
        };
        let pass = fed(rules, &cache, h, piece, &whole);
        for (i, (&run, found)) in pass.run.iter().zip(&pass.found).enumerate() {
            let ctx = format!(
                "{what}, piece {piece}: pattern {i} ({})",
                rules.pattern_names[i]
            );
            assert!(run || want.matches[i].is_empty(), "{ctx} was not slated");
            assert!(
                !run || found.is_some(),
                "{ctx} was left to the search after the read"
            );
            if let Some(found) = found {
                assert_eq!(found.matches, want.matches[i], "{ctx}");
                assert!(found.complete, "{ctx}");
            }
        }
        let got = Scanner::new(rules).evaluate(&cache, &whole, Some(pass), None);
        assert!(
            want.complete && got.complete,
            "{what}: a search was cut short"
        );
        assert_eq!(want.matches, got.matches, "{what}, piece {piece}");
        assert_eq!(want.matching, got.matching, "{what}, piece {piece}");
    }

    /// Every pattern found in a read of the object, handed over in pieces of
    /// any size, equals the object searched whole in memory: with the plants
    /// of each kind straddling the seams between segments, pieces and blocks,
    /// at the start of the object and at its end.
    #[test]
    fn the_matches_found_while_the_object_is_read_are_those_of_a_search_of_it() {
        let rules = rules(&format!("{RULES}{MORE_RULES}"));
        let plants = fed_plants();
        let kinds = plants.len();
        for seed in 1..4u64 {
            let spots: Vec<(usize, usize)> =
                (0..kinds).map(|k| (k * 23, k + seed as usize)).collect();
            let h = haystack_of(&plants, kinds * 23 + seed as usize * 7, &spots, seed);
            for piece in [1, 7, 64, 1000] {
                assert_same_fed(&rules, &h, 7, piece, &format!("small seed {seed}"));
            }
        }
        // Each kind of plant straddling a multiple of 1024 at every split, so
        // that it crosses a segment, and pieces and blocks of other sizes.
        let mut spots = Vec::new();
        for (kind, plant) in plants.iter().enumerate() {
            for cut in 1..plant.len() {
                spots.push(((1 + spots.len()) * 1024 - cut, kind));
            }
        }
        let seams = spots.len();
        // And at the very start and end.
        spots.extend((0..kinds).map(|k| (0, k)));
        spots.extend((0..kinds).map(|k| (usize::MAX, k)));
        let mut h = haystack_of(&plants, (seams + 2) * 1024, &spots, 99);
        h.extend_from_slice(b"end");
        for (block, piece) in [(509, 64), (509, 100), (64, 1024), (4096, 509), (61, 1)] {
            assert_same_fed(&rules, &h, block, piece, "seams");
        }
        // Every kind of rule had something to find, or the comparison proves little.
        let e = evaluate(&rules, &h, usize::MAX);
        let found = e.matches.matched_patterns().count();
        let patterns = rules.patterns.len();
        assert!(
            found + 4 >= patterns,
            "{found} of {patterns} patterns matched"
        );
    }

    /// Runs of one byte, long and short, at the ends of the object and in the
    /// middle of it, are searched for the literals made of that byte as the
    /// object goes by, without one entry for each of its segments.
    #[test]
    fn runs_of_one_byte_are_searched_as_the_object_goes_by() {
        let rules = rules(
            r#"rule runs {
                strings:
                    $z = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                    $a = "aaaaaaaaaaaa" nocase
                    $w = "\x00\x00\x00\x00\x00\x00\x00\x00" wide
                    $b = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                condition: any of them
            }"#,
        );
        let mut state = 17u64;
        let mut noise = |n: usize| -> Vec<u8> {
            (0..n)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    b"bcdxyz\n"[(state % 7) as usize]
                })
                .collect()
        };
        let mut h = Vec::new();
        // At the start, between noise, mixed in case, and at the end.
        for (byte, len) in [
            (0u8, 9),
            (0, 3000),
            (b'a', 11),
            (b'a', 200),
            (0, 64),
            (0, 10_000),
            (b'A', 130),
            (0, 70),
        ] {
            h.extend(noise(17));
            h.extend(std::iter::repeat_n(byte, len));
            if len == 130 {
                h.extend(b"aAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaA");
            }
        }
        h.extend(std::iter::repeat_n(b'a', 1000));
        h.extend(noise(5));
        h.extend(std::iter::repeat_n(0u8, 5000));
        for (block, piece) in [(61, 1), (509, 7), (64, 100), (4096, 5000), (509, 64)] {
            assert_same_fed(&rules, &h, block, piece, "runs");
        }
        let e = evaluate(&rules, &h, usize::MAX);
        let found: Vec<usize> = (0..rules.patterns.len())
            .map(|i| e.matches[i].len())
            .collect();
        assert!(found.iter().all(|&n| n > 100), "{found:?}");
    }

    /// The read hands the bytes in windows that leave gaps, overlap and
    /// repeat, as the sweep that drives it does: what lies in a gap is read
    /// from the object, and the matches after a gap are found.
    #[test]
    fn the_matches_after_a_window_that_skips_ahead_are_found() {
        use crate::pass::{Fed, Tap};
        struct Fead<'a>(crate::yara::YaraFeed<'a>);
        impl Tap for Fead<'_> {
            fn feed(&mut self, at: usize, w: &[u8]) {
                self.0.feed(at, w)
            }
            fn wants_more(&self) -> bool {
                self.0.wants_more()
            }
        }
        let rules = rules(&format!("{RULES}{MORE_RULES}"));
        let plants = fed_plants();
        let spots: Vec<(usize, usize)> = (0..plants.len() * 4).map(|k| (200 + k * 41, k)).collect();
        let h = haystack_of(&plants, 6000, &spots, 5);
        let want = evaluate(&rules, &h, usize::MAX);
        let cache = BlockCache::with_sizes(Cursor::new(h.clone()), 61, 61 * 8).unwrap();
        let whole = WholeLimits {
            materialize: 0,
            ..WholeLimits::NONE
        };
        let mut tap = Fead(rules.feed(&cache, &whole).expect("patterns"));
        let mut fed = Fed::new(&mut tap, &cache);
        // The first window, one inside it, a repeat, then windows that
        // skip over stretches holding plants, the last cut short of the end.
        for (a, b) in [
            (0, 150),
            (20, 60),
            (0, 150),
            (700, 900),
            (880, 1200),
            (2500, 2600),
            (4000, 5900),
        ] {
            fed.feed(a, &h[a..b]);
        }
        fed.drain();
        let pass = tap.0.finish().expect("all of the object was fed");
        for (i, found) in pass.found.iter().enumerate() {
            assert!(!pass.run[i] || found.is_some(), "pattern {i}");
            if let Some(found) = found {
                assert_eq!(
                    found.matches, want.matches[i],
                    "pattern {i} ({})",
                    rules.pattern_names[i]
                );
            }
        }
        let got = Scanner::new(&rules).evaluate(&cache, &whole, Some(pass), None);
        assert_eq!(want.matches, got.matches);
    }

    /// The matches of `rules` over `cache`, as the search after a read gives them,
    /// with `steps` for the regexp patterns and the read's answer if there is one.
    /// The floor of the budget is 1 MiB and the objects here are under it, so
    /// `steps` is the budget of a search.
    fn evaluate_steps(
        rules: &Rules,
        cache: &BlockCache<Cursor<Vec<u8>>>,
        steps: usize,
        pass: Option<YaraPass>,
    ) -> Evaluated {
        let whole = WholeLimits {
            materialize: 0,
            regex_steps: Some(steps as u64),
            regex_floor: 1 << 20,
            ..WholeLimits::NONE
        };
        Scanner::new(rules).evaluate(cache, &whole, pass, None)
    }

    /// The object read once and handed to the feed, as the pass hands it.
    fn read_once(
        rules: &Rules,
        cache: &dyn crate::byte_source::ByteSource,
        whole: &WholeLimits,
    ) -> Option<YaraPass> {
        use crate::pass::{Fed, Tap};
        struct Fead<'a>(crate::yara::YaraFeed<'a>);
        impl Tap for Fead<'_> {
            fn feed(&mut self, at: usize, w: &[u8]) {
                self.0.feed(at, w)
            }
            fn wants_more(&self) -> bool {
                self.0.wants_more()
            }
        }
        let mut tap = Fead(rules.feed(cache, whole)?);
        Fed::new(&mut tap, cache).drain();
        tap.0.finish()
    }

    /// Rules of regexp patterns with no longest match, and hex patterns with
    /// an open jump if `hex`, one token each, and an object that holds them at
    /// places spread over it: the atom of each comes late, some twice, and in
    /// wide and other cases. Those that begin with their token are followed
    /// from where it is found; the fullword ones, and the other regexps that
    /// are not hex patterns, end with it, and have no start to follow from
    /// but the start of the object: they are brought up to what passed
    /// together.
    fn late_atoms(count: usize, len: usize, hex: bool) -> (String, Vec<u8>) {
        let (mut text, mut state) = (String::new(), 0x9e37_79b9_u64);
        let mut h: Vec<u8> = (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                0x80 | (state % 128) as u8
            })
            .collect();
        let step = (len - 10_000) / (count + 1);
        for i in 0..count {
            let token = format!("tok{i:04}");
            text += &match i % 4 {
                0 => format!("rule r{i} {{ strings: $a = /{token}[a-f]+/ condition: $a }}\n"),
                1 => format!(
                    "rule r{i} {{ strings: $a = /{token}[a-f]+/ nocase wide ascii condition: $a }}\n"
                ),
                2 if hex => {
                    let bytes: Vec<String> = token.bytes().map(|b| format!("{b:02x}")).collect();
                    format!(
                        "rule r{i} {{ strings: $a = {{ {} [0-] 61 62 }} condition: $a }}\n",
                        bytes.join(" ")
                    )
                }
                2 => format!("rule r{i} {{ strings: $a = /[a-f]+{token}(q|z)/ condition: $a }}\n"),
                _ => format!(
                    "rule r{i} {{ strings: $a = /[a-f]+{token}q/ fullword condition: $a }}\n"
                ),
            };
            let plant = match i % 4 {
                1 => {
                    let mut plant = format!("{}ABCD", token.to_uppercase()).into_bytes();
                    plant.extend(format!("{token}abcd").bytes().flat_map(|b| [b, 0]));
                    plant
                }
                3 if i % 2 == 0 => format!(" abcd{token}q ").into_bytes(),
                3 => format!("zabcd{token}qz").into_bytes(),
                2 if !hex => format!("abcd{token}q").into_bytes(),
                _ => format!("{token}abcdq").into_bytes(),
            };
            // Spread over the object, in an order that is not that of the rules.
            let mut spots = vec![5_000 + ((i * 17) % count) * step];
            if i % 3 == 0 {
                spots.push(5_000 + ((i * 17 + 7) % count) * step + 100);
            }
            for at in spots {
                h[at..at + plant.len()].copy_from_slice(&plant);
            }
        }
        (text, h)
    }

    /// The bytes the source of a cache gives out.
    struct Counted(Cursor<Vec<u8>>, std::rc::Rc<std::cell::Cell<usize>>);

    impl std::io::Read for Counted {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            let n = self.0.read(b)?;
            self.1.set(self.1.get() + n);
            Ok(n)
        }
    }

    impl std::io::Seek for Counted {
        fn seek(&mut self, p: std::io::SeekFrom) -> std::io::Result<u64> {
            self.0.seek(p)
        }
    }

    /// A regexp or hex pattern whose atom lies well inside its matches (past
    /// the few bytes by which the sweep reports atoms out of order) is
    /// followed from before the atom by as far as it lies: a match that
    /// starts before the first atom found is not lost, in the read of the
    /// object or after it.
    #[test]
    fn a_pattern_whose_atom_lies_inside_its_matches_is_followed_from_before_the_atom() {
        // The atom is a window of 16 bytes of this, which begins where the
        // bytes first vary: 26 bytes in.
        let long = "a".repeat(40) + "bcdefghijklmnopq";
        let other = "0".repeat(30) + "123456789abcdef";
        let bytes: String = long.bytes().map(|b| format!("{b:02x} ")).collect();
        let rules = rules(&format!(
            "rule re {{ strings: $a = /{long}[0-9]+/ condition: $a }}
             rule hx {{ strings: $a = {{ {bytes}[0-] 31 32 }} condition: $a }}
             rule alt {{ strings: $a = /({long}|{other})[0-9]*z/ condition: $a }}
             rule wd {{ strings: $a = /{long}[0-9]+/ wide ascii condition: $a }}
             rule ci {{ strings: $a = /{long}[0-9]+/ nocase condition: $a }}"
        ));
        let wide = |s: &str| -> Vec<u8> { s.bytes().flat_map(|b| [b, 0]).collect() };
        let mut h: Vec<u8> = vec![0; 300_000];
        let mut state = 0x1234_5678_u64;
        for b in &mut h {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = 0x80 | (state % 128) as u8;
        }
        // Each pattern's first plant is the one a lead too short loses, and
        // there is a later one after it.
        let plants: [Vec<u8>; 6] = [
            format!("{long}123").into_bytes(),
            format!("{long}..12").into_bytes(),
            format!("{other}9z").into_bytes(),
            format!("{long}45z").into_bytes(),
            wide(&format!("{long}67")),
            format!("{}123", long.to_uppercase()).into_bytes(),
        ];
        for (k, plant) in plants.iter().enumerate() {
            for at in [4_000 + k * 9_000, 150_000 + k * 7_001, 299_000 - k * 200] {
                h[at..at + plant.len()].copy_from_slice(plant);
            }
        }
        let want = evaluate(&rules, &h, usize::MAX);
        assert_eq!(
            want.matches.matched_patterns().count(),
            rules.patterns.len(),
            "{:?}",
            want.matches
        );
        for piece in [100_000, 8192, 1000, 77] {
            assert_same_fed(&rules, &h, 4096, piece, "atoms inside the matches");
        }
        // The first three are followed from where their atom lies in them, or
        // the check above shows nothing.
        let leads: Vec<Option<usize>> = (0..3)
            .map(|i| {
                let regexes = rules.defs[i].stream_regexes(16 << 20).expect("a regexp");
                regexes.iter().map(|(sr, _)| sr.reach()).max().flatten()
            })
            .collect();
        assert!(
            leads.iter().all(|l| l.is_some_and(|l| l >= 26)),
            "{leads:?}"
        );
    }

    /// Patterns with no longest match whose atoms come late are brought up to
    /// the bytes that passed in a few reads of them, not one each, and find
    /// what a search of the object in memory finds, with hex patterns among
    /// them or not.
    #[test]
    fn regexp_patterns_with_no_longest_match_share_the_read_of_what_passed() {
        for hex in [false, true] {
            late_atoms_share_the_read(hex);
        }
    }

    fn late_atoms_share_the_read(hex: bool) {
        let (text, h) = late_atoms(40, 4_000_000, hex);
        let rules = rules(&text);
        let want = evaluate(&rules, &h, usize::MAX);
        // Most have matches, and the fullword ones set off by letters have none.
        let found = want.matches.matched_patterns().count();
        assert!(found >= 30 && found < rules.patterns.len());
        let whole = WholeLimits {
            materialize: 0,
            ..WholeLimits::NONE
        };
        // A cache of 192 KiB holds a seventh of the object, and a run back
        // over a match reads up to 64 KiB.
        for (block, piece) in [(4096, 100_000), (509, 8192), (4096, 1000)] {
            let read = std::rc::Rc::new(std::cell::Cell::new(0));
            let cache = BlockCache::with_sizes(
                Counted(Cursor::new(h.clone()), read.clone()),
                block,
                192 * 1024,
            )
            .unwrap();
            let pass = fed(&rules, &cache, &h, piece, &whole);
            for (i, found) in pass.found.iter().enumerate() {
                let ctx = format!("block {block}, piece {piece}: pattern {i}");
                let found = found
                    .as_ref()
                    .unwrap_or_else(|| panic!("{ctx} was not found"));
                assert_eq!(found.matches, want.matches[i], "{ctx}");
            }
            // The read of the object, and some of it again: one read each of
            // what passed takes 18 times the object, and a run back over a
            // match that reached the start of the object takes as many.
            let times = read.get() as f64 / h.len() as f64;
            assert!(
                times < 6.0,
                "hex {hex}, block {block}, piece {piece}: {times:.1} reads"
            );
            let got = Scanner::new(&rules).evaluate(&cache, &whole, Some(pass), None);
            assert_eq!(want.matches, got.matches, "block {block}, piece {piece}");
        }
    }

    /// Patterns whose first atom comes late in the object are brought up to
    /// what passed in passes over it, as one read of a range for each, not a
    /// window at a time.
    #[test]
    fn patterns_with_late_atoms_are_brought_up_in_passes_over_the_object() {
        struct Passes<'a>(
            &'a dyn crate::byte_source::ByteSource,
            std::cell::Cell<usize>,
        );
        impl crate::byte_source::ByteSource for Passes<'_> {
            fn len(&self) -> usize {
                self.0.len()
            }
            fn window(&self, off: usize, len: usize) -> std::borrow::Cow<'_, [u8]> {
                self.0.window(off, len)
            }
            fn chunks(&self, from: usize, to: usize, f: &mut dyn FnMut(usize, &[u8]) -> bool) {
                self.1.set(self.1.get() + 1);
                self.0.chunks(from, to, f)
            }
            fn identity(&self) -> (usize, usize) {
                self.0.identity()
            }
        }
        let (text, h) = late_atoms(8, 200_000, false);
        let rules = rules(&text);
        let want = evaluate(&rules, &h, usize::MAX);
        let whole = WholeLimits {
            materialize: 0,
            ..WholeLimits::NONE
        };
        let cache = BlockCache::with_sizes(Cursor::new(h.clone()), 4096, 192 * 1024).unwrap();
        let spy = Passes(&cache, Default::default());
        let pass = fed(&rules, &spy, &h, 50_000, &whole);
        for (i, found) in pass.found.iter().enumerate() {
            let found = found
                .as_ref()
                .unwrap_or_else(|| panic!("pattern {i} was left"));
            assert_eq!(found.matches, want.matches[i], "pattern {i}");
        }
        assert!(spy.1.get() >= 1, "no pass over a range was made");
    }

    /// Regexp patterns whose state tables do not fit together in the memory
    /// given are followed in further reads of the object, as many as fit in
    /// each: none is left to the search after the read, and they find what a
    /// search of the object in memory finds.
    #[test]
    fn regexp_patterns_that_do_not_fit_together_are_followed_in_batches() {
        for hex in [false, true] {
            let (text, h) = late_atoms(40, 1_000_000, hex);
            let rules = rules(&text);
            let want = evaluate(&rules, &h, usize::MAX);
            let new_cache = || {
                let read = std::rc::Rc::new(std::cell::Cell::new(0));
                let src = Counted(Cursor::new(h.clone()), read.clone());
                (BlockCache::with_sizes(src, 4096, 192 * 1024).unwrap(), read)
            };
            // Room for a few of them at once.
            let one = {
                let regexes = rules.defs[0].stream_regexes(16 << 20).expect("a regexp");
                let (cache, _) = new_cache();
                let begins = RegexTap::begins(&regexes, &cache, None);
                RegexTap::new(&regexes, false, usize::MAX, h.len(), &begins)
                    .expect("a tap")
                    .memory()
            };
            let mut reads = Vec::new();
            for search_bytes in [usize::MAX, 30 * one] {
                let whole = WholeLimits {
                    materialize: 0,
                    search_bytes,
                    ..WholeLimits::NONE
                };
                let (cache, read) = new_cache();
                let pass = fed(&rules, &cache, &h, 100_000, &whole);
                for (i, found) in pass.found.iter().enumerate() {
                    let ctx = format!("hex {hex}, {search_bytes} bytes: pattern {i}");
                    let found = found
                        .as_ref()
                        .unwrap_or_else(|| panic!("{ctx} was left to the search"));
                    assert_eq!(found.matches, want.matches[i], "{ctx}");
                }
                reads.push(read.get() / h.len());
                let got = Scanner::new(&rules).evaluate(&cache, &whole, Some(pass), None);
                assert_eq!(want.matches, got.matches, "hex {hex}, {search_bytes} bytes");
            }
            // The patterns that did not fit were followed in reads of their own.
            assert!(reads[1] >= reads[0] + 3, "hex {hex}: {reads:?}");
        }
    }

    /// Over an object held in memory, a pattern that begins with a literal is
    /// found as the read of one not held finds it: from where its atom was
    /// found, skipping to its literal, with what it is charged counted by the
    /// search itself. The search of the whole object it replaces runs the
    /// forward DFA again over each match to count it. The matches, and the
    /// answer under a limit, are those of the object read through a cache.
    #[test]
    fn a_pattern_that_begins_with_a_literal_is_found_in_memory_as_the_read_finds_it() {
        use crate::stream_regex::READ_FORWARD_RUNS;
        for hex in [false, true] {
            let (text, h) = late_atoms(40, 1_000_000, hex);
            let rules = rules(&text);
            let cache = BlockCache::with_sizes(Cursor::new(h.clone()), 4096, 192 * 1024).unwrap();
            for steps in [100_000_000, 5_000_000, 2_000_000, 1_000_000, 300_000] {
                READ_FORWARD_RUNS.with(|n| n.set(0));
                let whole = WholeLimits {
                    materialize: usize::MAX,
                    regex_steps: Some(steps as u64),
                    regex_floor: 1 << 20,
                    ..WholeLimits::NONE
                };
                let held = Scanner::new(&rules).evaluate(&h, &whole, None, None);
                let held_runs = READ_FORWARD_RUNS.with(|n| n.get());
                let streamed = evaluate_steps(&rules, &cache, steps, None);
                assert_eq!(held.matches, streamed.matches, "hex {hex}, {steps} steps");
                assert_eq!(held.complete, streamed.complete, "hex {hex}, {steps} steps");
                // The patterns that begin with a literal count nothing a
                // second time, unless they reach the limit and are searched
                // as always: the others (those that end with their token)
                // still do, and are all that does.
                if steps == 100_000_000 {
                    let (mut by_literal, mut others) = (0, 0);
                    for (pid, pattern) in rules.patterns.iter().enumerate() {
                        let stream = || {
                            rules.stream_regexes[pid]
                                .get_or_init(|| rules.defs[pid].stream_regexes(16 << 20))
                                .as_ref()
                        };
                        READ_FORWARD_RUNS.with(|n| n.set(0));
                        pattern.find_all(&h, &stream, usize::MAX, steps, None);
                        let runs = READ_FORWARD_RUNS.with(|n| n.get());
                        match stream().is_some_and(RegexTap::skips) {
                            true => by_literal += runs,
                            false => others += runs,
                        }
                    }
                    assert!(by_literal > 0 && others > 0, "hex {hex}");
                    assert_eq!(
                        held_runs, others,
                        "hex {hex}, {by_literal} counted by the search of the whole"
                    );
                }
            }
        }
    }

    /// A pattern whose searches reach their limit is searched again after the
    /// read, so the limit falls where it always fell: at the same number of
    /// steps, with the same matches kept, whether the read found the pattern
    /// or not.
    #[test]
    fn a_regexp_pattern_reaches_its_limit_at_the_same_step_with_or_without_the_read() {
        // A run of capitals, a wide and ascii pattern, one whose atom comes
        // late, and a hex pattern with an open jump.
        let mut h = vec![0u8];
        h.extend(vec![b'A'; 300]);
        h.extend(b"\0\0QAAAA\0");
        h.extend((0..2500u32).map(|i| b"bcdefg"[(i * i % 6) as usize]));
        h.extend(b"abcneedle42 and the rest\0");
        let cache = BlockCache::with_sizes(Cursor::new(h.clone()), 61, 61 * 8).unwrap();
        let (mut used, mut left_to_search) = (0, 0);
        for pattern in [
            "/[A-Z]{40,}/",
            "/Q[A-Z]{2,}/ wide ascii",
            "/[a-z]{3}needle[0-9]{2}/",
            "{ 41 41 [-] 51 41 }",
        ] {
            let rules = rules(&format!(
                "rule r {{ strings: $a = {pattern} condition: $a }}"
            ));
            let complete = |steps| evaluate_steps(&rules, &cache, steps, None).complete;
            // The fewest steps that finish the search of the pattern.
            let (mut lo, mut hi) = (0, 1_000_000);
            assert!(!complete(lo) && complete(hi), "{pattern}");
            while hi - lo > 1 {
                let mid = (lo + hi) / 2;
                match complete(mid) {
                    true => hi = mid,
                    false => lo = mid,
                }
            }
            for steps in [0, 1, lo / 2, lo - 1, lo, hi, hi + 1, 2 * hi, usize::MAX] {
                let want = evaluate_steps(&rules, &cache, steps, None);
                let whole = WholeLimits {
                    materialize: 0,
                    regex_steps: Some(steps as u64),
                    regex_floor: 1 << 20,
                    ..WholeLimits::NONE
                };
                let pass = read_once(&rules, &cache, &whole).expect("the object was read");
                if pass.found.iter().all(Option::is_some) {
                    used += 1;
                } else {
                    left_to_search += 1;
                }
                let got = evaluate_steps(&rules, &cache, steps, Some(pass));
                let ctx = format!("{pattern}, {steps} steps (the limit is at {hi})");
                assert_eq!(want.matches, got.matches, "{ctx}");
                assert_eq!(want.complete, got.complete, "{ctx}");
                assert_eq!(want.matching, got.matching, "{ctx}");
            }
        }
        // Both happened: the read had the result where the limit was not
        // reached, and left the pattern to the search where it was.
        assert!(
            used >= 8 && left_to_search >= 8,
            "{used} and {left_to_search}"
        );
    }

    /// A regexp or hex pattern reaches its limit at the same step, with the
    /// same matches kept, in memory and through the cache, whether the read
    /// found the pattern or the search after it did, and the patterns that
    /// begin with a literal, which are searched without stepping the bytes
    /// before the next one, are charged for them. Goldens: the fewest steps
    /// that finish each search, and the matches kept at a third, a half and
    /// all but one of them.
    #[test]
    fn a_pattern_reaches_its_limit_at_the_same_step_in_memory_and_through_the_cache() {
        let (mut h, mut state) = (vec![0u8; 60_000], 0x2545_f491_u64);
        for b in &mut h {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = 0x80 | (state % 128) as u8;
        }
        let wide = |s: &[u8]| -> Vec<u8> { s.iter().flat_map(|&b| [b, 0]).collect() };
        // Plants that end just before and begin just after the ends of the
        // windows of the read, and others.
        let mut at = 0;
        for (k, plant) in [
            &b"tok123abcdef"[..],
            b"NeEdLe42",
            b"foobarx",
            b"tok7ab",
            b"tok12x",
            b"needle7",
        ]
        .iter()
        .cycle()
        .take(14)
        .enumerate()
        {
            let end = (k / 2 + 1) * CHUNK;
            at = if k % 2 == 0 {
                end - plant.len() / 2
            } else {
                at + 700
            };
            h[at..at + plant.len()].copy_from_slice(plant);
        }
        h[9_000..9_014].copy_from_slice(&wide(b"needle7"));
        let cache = BlockCache::with_sizes(Cursor::new(h.clone()), 61, 61 * 8).unwrap();
        let in_memory = |rules: &Rules, steps| {
            let whole = WholeLimits {
                materialize: usize::MAX,
                regex_steps: Some(steps as u64),
                regex_floor: 1 << 20,
                ..WholeLimits::NONE
            };
            Scanner::new(rules).evaluate(&h, &whole, None, None)
        };
        let mut limited = 0;
        // Each with the fewest steps that finish its search, and the matches
        // kept at a third, a half and all but one of them.
        for (pattern, fewest_steps, kept_at) in [
            ("/tok[0-9]{1,3}[a-f]+/", 899, [3, 3, 5]),
            ("/needle[0-9]+/ nocase wide ascii", 1203, [2, 4, 6]),
            ("/(foo|bar)[a-z]{2,}x/", 641, [1, 2, 2]),
            ("{ 74 6F 6B [0-] 61 62 }", 1411, [3, 4, 7]),
        ] {
            let rules = rules(&format!(
                "rule r {{ strings: $a = {pattern} condition: $a }}"
            ));
            assert!(rules.patterns.len() == 1);
            // The fewest steps that finish the search, in memory and not.
            let fewest = |complete: &dyn Fn(usize) -> bool| {
                let (mut lo, mut hi) = (0, 10_000_000);
                assert!(!complete(lo) && complete(hi), "{pattern}");
                while hi - lo > 1 {
                    let mid = (lo + hi) / 2;
                    match complete(mid) {
                        true => hi = mid,
                        false => lo = mid,
                    }
                }
                hi
            };
            let hi = fewest(&|steps| evaluate_steps(&rules, &cache, steps, None).complete);
            let held = fewest(&|steps| in_memory(&rules, steps).complete);
            let kept = |steps| evaluate_steps(&rules, &cache, steps, None).matches[0].len();
            assert_eq!(hi, fewest_steps, "{pattern}");
            assert_eq!(held, hi, "{pattern} in memory");
            assert_eq!([hi / 3, hi / 2, hi - 1].map(kept), kept_at, "{pattern}");
            for steps in [0, 1, hi / 3, hi / 2, hi - 1, hi, hi + 1, 2 * hi, usize::MAX] {
                limited += (steps < hi) as usize;
                let whole = WholeLimits {
                    materialize: 0,
                    regex_steps: Some(steps as u64),
                    regex_floor: 1 << 20,
                    ..WholeLimits::NONE
                };
                let pass = read_once(&rules, &cache, &whole).expect("the object was read");
                let ctx = format!("{pattern}, {steps} steps (the limit is at {hi})");
                let after = evaluate_steps(&rules, &cache, steps, None);
                let got = evaluate_steps(&rules, &cache, steps, Some(pass));
                assert_eq!(after.matches, got.matches, "{ctx}");
                assert_eq!(after.matching, got.matching, "{ctx}");
                assert_eq!(after.complete, steps >= hi, "{ctx}");
                assert_eq!(got.complete, steps >= hi, "{ctx}");
                let want = in_memory(&rules, steps);
                assert_eq!(want.matches, got.matches, "{ctx}");
                assert_eq!(want.complete, got.complete, "{ctx}");
                assert_eq!(want.matching, got.matching, "{ctx}");
            }
        }
        assert!(limited >= 16, "{limited}");
    }

    /// The state tables of the regexp searches that follow the read take no
    /// more memory than they are given: a pattern whose search does not fit
    /// even alone is searched after the read, with the same matches, and what
    /// is held with some memory is held with more.
    #[test]
    fn regexp_patterns_that_do_not_fit_in_the_memory_given_are_searched_after_the_read() {
        let rules = rules(&format!("{RULES}{MORE_RULES}"));
        let plants = fed_plants();
        let spots: Vec<(usize, usize)> = (0..plants.len() * 3).map(|k| (100 + k * 47, k)).collect();
        let h = haystack_of(&plants, 5000, &spots, 7);
        let cache = BlockCache::with_sizes(Cursor::new(h.clone()), 61, 61 * 8).unwrap();
        let want = evaluate(&rules, &h, usize::MAX);
        let regex = |i: usize| rules.patterns[i].regex_fullword().is_some();
        let mut seen = [0; 2];
        let mut before: Vec<usize> = Vec::new();
        for search_bytes in [0, 2000, 20_000, usize::MAX] {
            let whole = WholeLimits {
                materialize: 0,
                search_bytes,
                ..WholeLimits::NONE
            };
            let pass = read_once(&rules, &cache, &whole).expect("the object was read");
            let held = |i: usize| pass.found[i].is_some();
            seen[0] += (0..rules.patterns.len())
                .filter(|&i| pass.run[i] && regex(i) && held(i))
                .count();
            seen[1] += (0..rules.patterns.len())
                .filter(|&i| pass.run[i] && regex(i) && !held(i))
                .count();
            let now: Vec<usize> = (0..rules.patterns.len())
                .filter(|&i| regex(i) && held(i))
                .collect();
            assert!(
                before.iter().all(|i| now.contains(i)),
                "{search_bytes} bytes"
            );
            before = now;
            if search_bytes == usize::MAX {
                assert!((0..rules.patterns.len()).all(|i| !pass.run[i] || held(i)));
            }
            let got = evaluate_steps(&rules, &cache, usize::MAX, Some(pass));
            assert_eq!(want.matches, got.matches, "{search_bytes} bytes");
        }
        assert!(seen[0] > 0 && seen[1] > 0, "{seen:?}");
    }

    /// A pattern with more matches than the search keeps is left to the
    /// search after the read, which says it is incomplete.
    #[test]
    fn a_pattern_past_the_match_cap_is_left_to_the_search_after_the_read() {
        let rules = rules(
            r#"rule z { strings: $a = { 00 00 } $b = "\x00\x00\x00" $c = /\x00\x00\x00\x00/
               condition: #a > 5 and #b > 5 and #c > 5 }"#,
        );
        let h = vec![0u8; super::super::matcher::MAX_MATCHES + 10];
        let cache = BlockCache::with_sizes(Cursor::new(h.clone()), 1 << 16, 1 << 20).unwrap();
        let whole = WholeLimits {
            materialize: 0,
            ..WholeLimits::NONE
        };
        let pass = read_once(&rules, &cache, &whole).expect("the object was read");
        assert!(pass.run.iter().all(|&r| r));
        assert!(
            pass.found.iter().all(Option::is_none),
            "{}",
            pass.found.iter().flatten().count()
        );
        let e = evaluate_steps(&rules, &cache, usize::MAX, Some(pass));
        assert!(!e.complete);
        assert!(
            (0..rules.patterns.len())
                .all(|i| e.matches[i].len() == super::super::matcher::MAX_MATCHES)
        );
    }

    /// A regexp the lazy DFAs cannot follow over these bytes is left to the
    /// search after the read, which reads the object whole or reports it.
    #[test]
    fn a_regexp_the_read_cannot_follow_is_left_to_the_search_after_it() {
        let rules =
            rules(r#"rule u { strings: $a = /(?u)\bcaf/ $b = "caf" condition: all of them }"#);
        let h = b"\xe9caf caf".to_vec();
        let cache = BlockCache::with_sizes(Cursor::new(h.clone()), 3, 12).unwrap();
        let want = evaluate(&rules, &h, usize::MAX);
        for materialize in [usize::MAX, 0] {
            let whole = WholeLimits {
                materialize,
                ..WholeLimits::NONE
            };
            let pass = read_once(&rules, &cache, &whole).expect("the object was read");
            assert!(pass.found[0].is_none() && pass.found[1].is_some());
            let got = Scanner::new(&rules).evaluate(&cache, &whole, Some(pass), None);
            let without = Scanner::new(&rules).evaluate(&cache, &whole, None, None);
            assert_eq!(got.matches, without.matches);
            assert_eq!(got.complete, without.complete);
            assert_eq!(got.complete, materialize == usize::MAX);
            // Not read whole, the regexp's search says it needed to be.
            assert_eq!(
                got.regex_cut,
                (materialize == 0).then_some((0, super::RegexCut::Whole))
            );
            if materialize == usize::MAX {
                assert_eq!(got.matches, want.matches);
            }
        }
    }

    #[test]
    fn a_regex_the_stepped_search_cannot_follow_is_read_whole_or_reported() {
        // A Unicode word boundary against non-ASCII bytes stops the lazy DFA.
        let rules = rules(r#"rule u { strings: $a = /(?u)\bcaf/ condition: $a }"#);
        let h = b"\xe9caf caf".to_vec();
        let want = evaluate(&rules, &h, usize::MAX);
        let cache = BlockCache::with_sizes(Cursor::new(h.clone()), 3, 12).unwrap();
        let whole = evaluate(&rules, &cache, usize::MAX);
        assert!(whole.complete);
        assert_eq!(want.matches, whole.matches);
        let cut = evaluate(&rules, &cache, 0);
        assert!(!cut.complete, "a search that could not run must say so");
    }

    #[test]
    fn modules_read_a_large_object_only_when_it_may_be_of_their_format() {
        let rules = rules(
            r#"import "pe"
               rule p { condition: pe.is_pe and pe.number_of_sections > 0 }
               rule n { condition: not pe.is_pe }"#,
        );
        let pe = include_bytes!("../../tests/testdata/tiny_pe32.exe").to_vec();
        let cache = BlockCache::with_sizes(Cursor::new(pe.clone()), 64, 1024).unwrap();
        let whole = evaluate(&rules, &cache, usize::MAX);
        assert!(whole.complete);
        assert_eq!(whole.matching, evaluate(&rules, &pe, usize::MAX).matching);
        assert_eq!(whole.matching, [0]);
        // Too large to read whole, and it starts as a PE does.
        assert!(!evaluate(&rules, &cache, 0).complete);
        // Not a PE: the parser's answer is known without reading it.
        let other = b"PK\x03\x04 not a PE".to_vec();
        let cache = BlockCache::with_sizes(Cursor::new(other), 4, 16).unwrap();
        let e = evaluate(&rules, &cache, 0);
        assert!(e.complete);
        assert_eq!(e.matching, [1]);
    }

    #[test]
    fn a_pattern_past_the_match_cap_is_incomplete_in_memory_too() {
        let rules = rules(r#"rule z { strings: $a = { 00 00 } condition: #a > 5 }"#);
        let h = vec![0u8; super::super::matcher::MAX_MATCHES + 10];
        let e = evaluate(&rules, &h, usize::MAX);
        assert_eq!(e.matches[0].len(), super::super::matcher::MAX_MATCHES);
        assert!(!e.complete);
    }

    /// The scan names the first rule, in rule order, with a pattern past the
    /// cap, and that pattern: held in memory and read from a source. A pattern
    /// with exactly the cap's matches is not named.
    #[test]
    fn the_rule_and_pattern_past_the_match_cap_are_named() {
        use crate::yara::matcher::MAX_MATCHES;
        let rules = rules(
            r#"rule a { strings: $x = "ab" condition: $x }
               rule b { strings: $s = "q" $v1 = "\x00\x00" $v2 = { 00 00 00 } condition: #v1 > 5 }
               rule c { strings: $w = { 00 00 } condition: #w > 5 }"#,
        );
        let h = vec![0u8; MAX_MATCHES + 10];
        let held = rules.scan(&h);
        assert_eq!(held.capped_pattern(), Some(("b", "$v1")));
        let cache = BlockCache::with_sizes(Cursor::new(h), 1 << 16, 1 << 20).unwrap();
        let whole = WholeLimits {
            materialize: 0,
            ..WholeLimits::NONE
        };
        let read = Scanner::new(&rules).scan_source(&cache, &whole, None, None);
        assert_eq!(read.capped, Some(("b", "$v1")));
        // Exactly the cap: all of them kept, nothing to name.
        let h = vec![0u8; MAX_MATCHES + 1];
        let held = rules.scan(&h);
        assert!(held.complete());
        assert_eq!(held.capped_pattern(), None);
    }

    /// The scan names the rule whose evaluation took the shared step budget to
    /// zero, not an earlier rule nor one that came after.
    #[test]
    fn the_rule_that_spends_the_step_budget_is_named() {
        let data: &[u8] = b"anything";
        let spent = rules(
            r#"rule a { condition: true }
               rule runaway { condition: for any i in (0..200000000) : ( i == 199999999 ) }
               rule c { condition: true }"#,
        );
        let r = Scanner::new(&spent).scan_source(&data, &WholeLimits::NONE, None, None);
        assert!(r.steps_exhausted);
        assert_eq!(r.spent_by, Some("runaway"));
        assert_eq!(r.matching, ["a"]);
        let cheap = rules(r#"rule a { condition: for any i in (0..10) : ( i == 9 ) }"#);
        let r = Scanner::new(&cheap).scan_source(&data, &WholeLimits::NONE, None, None);
        assert!(!r.steps_exhausted);
        assert_eq!(r.spent_by, None);
    }

    #[test]
    fn the_rules_not_evaluated_are_those_that_need_a_match() {
        let conditions = [
            ("any of them", true),
            ("all of them", true),
            ("2 of them", true),
            ("50% of them", true),
            ("$a and $b", true),
            ("$a or $b", true),
            ("filesize < 100 and ($a or 1 of ($b))", true),
            ("$a at 0 or $b in (0..filesize)", true),
            ("#a", true),
            ("@a", true),
            ("!a", true),
            ("for any of them : ($)", true),
            ("for all of them : (# and @ and !)", true),
            ("for any i in (1..#a) : (@a[i])", true),
            ("with n = 1 : ($a and n == 1)", true),
            ("2 of (filesize < 100, $a)", true),
            ("all of (filesize < 100, $a)", true),
            ("false or $a", true),
            ("none of them", false),
            ("0 of them", false),
            ("0% of them", false),
            ("filesize of them", false),
            ("not $a", false),
            ("not defined @a", false),
            ("$a or filesize < 100", false),
            ("#a == 0", false),
            ("#a + #b < 3", false),
            ("for none of them : ($)", false),
            ("for all of them : (# == 0)", false),
            ("any of (filesize < 100, $a)", false),
            ("true", false),
        ];
        let mut text = String::new();
        for (i, (condition, _)) in conditions.iter().enumerate() {
            text += &format!(
                "rule r{i} {{ strings: $a = \"abcd\" $b = \"wxyz\" condition: {condition} }}\n"
            );
        }
        text += "rule holds { condition: r0 }\nrule fails { condition: not r0 }";
        let scheduled = rules(&text);
        for (i, (condition, needs_match)) in conditions.iter().enumerate() {
            let found = scheduled.rules[i].cond.needs_match();
            assert_eq!(found, *needs_match, "{condition}");
        }
        let mut all = rules(&text);
        all.schedule.without_match = (0..all.rules.len()).collect();
        for h in [&b""[..], b"-", b"abcd", b"-wxyz", b"abcdwxyz", b"abcdabcd"] {
            let want = evaluate(&all, &h, usize::MAX).matching;
            let got = evaluate(&scheduled, &h, usize::MAX).matching;
            assert_eq!(want, got, "{h:?}");
        }
    }

    #[test]
    fn a_global_rule_that_needs_a_match_gates_the_others() {
        let rules = rules(
            r#"global rule g { strings: $a = "abcd" condition: $a }
               rule r { condition: true }"#,
        );
        assert!(evaluate(&rules, &&b"wxyz"[..], 0).matching.is_empty());
        assert_eq!(evaluate(&rules, &&b"abcd"[..], 0).matching, [0, 1]);
    }

    #[test]
    fn a_pattern_left_by_a_rule_that_did_not_compile_schedules_none() {
        let mut c = Compiler::new();
        let bad = r#"rule bad { strings: $a = "abcd" condition: $a and nosuch }"#;
        assert!(c.add_source(bad).is_err());
        let rules = c.build();
        assert_eq!((rules.patterns.len(), rules.rules.len()), (1, 0));
        assert!(evaluate(&rules, &&b"abcd"[..], 0).matching.is_empty());
    }

    /// A `hash` or `math` call is charged to the step budget for the bytes it
    /// reads, and the same call over the same range, in any number of rules, is
    /// read and charged once.
    #[test]
    fn the_bytes_a_call_reads_are_charged_to_the_step_budget_once() {
        let buf = vec![7u8; 1 << 20];
        let data: &[u8] = &buf;
        let spent = |rules: &Rules, steps: u64| {
            let whole = WholeLimits {
                yara_steps: Some(steps),
                ..WholeLimits::NONE
            };
            Scanner::new(rules)
                .scan_source(&data, &whole, None, None)
                .steps_exhausted
        };
        let one = rules(r#"import "hash" rule a { condition: hash.md5(1, filesize - 1) == "x" }"#);
        assert!(spent(&one, 500));
        assert!(!spent(&one, 1500));
        let many: String = (0..50)
            .map(|i| format!(r#"rule r{i} {{ condition: hash.md5(1, filesize - 1) == "x" }} "#))
            .collect();
        let many = rules(&format!("import \"hash\" {many}"));
        assert!(!spent(&many, 2500));
    }

    /// A pattern anchored at an offset, every use of it naming that one, is
    /// looked for there alone, as yara-x does: its matches elsewhere, past
    /// the match cap or not, leave the scan complete. Held, streamed, and
    /// through the read.
    #[test]
    fn a_pattern_anchored_at_an_offset_is_looked_for_there_alone() {
        use crate::yara::matcher::{MAX_MATCHES, Match};
        let mut zeros = vec![0u8; MAX_MATCHES + 10];
        zeros.extend_from_slice(b"hello");
        let mut mz = zeros.clone();
        mz[..2].copy_from_slice(b"MZ");
        for v in [r"{ 00 00 }", r#""\x00\x00""#, r"/\x00\x00/"] {
            let src = format!(
                r#"rule r {{ strings: $v = {v} $m = "hello" condition: $m and not $v at 0 }}"#
            );
            let rules = rules(&src);
            assert_eq!(rules.anchored, [Some(0), None], "{src}");
            for (data, matching) in [(&zeros, false), (&mz, true)] {
                let cache =
                    BlockCache::with_sizes(Cursor::new(data.clone()), 1 << 16, 1 << 20).unwrap();
                let whole = WholeLimits {
                    materialize: 0,
                    ..WholeLimits::NONE
                };
                let pass = read_once(&rules, &cache, &whole).expect("the object was read");
                let at_zero = [Match { offset: 0, len: 2 }];
                for e in [
                    evaluate(&rules, data, usize::MAX),
                    evaluate(&rules, &cache, 0),
                    Scanner::new(&rules).evaluate(&cache, &whole, Some(pass), None),
                ] {
                    assert!(e.complete, "{src}");
                    assert_eq!(e.matching == [0], matching, "{src}");
                    let want = if matching { &[][..] } else { &at_zero[..] };
                    assert_eq!(&e.matches[0], want, "{src}");
                }
            }
            // One search, which no limit on the steps of a search for every
            // match cuts.
            let few = WholeLimits {
                regex_steps: Some(1000),
                regex_floor: 1 << 20,
                ..WholeLimits::NONE
            };
            let e = Scanner::new(&rules).evaluate(&&zeros[..], &few, None, None);
            assert!(e.complete && e.matching.is_empty(), "{src}");
        }
        // Streamed, an anchored pattern the read left is looked for in the
        // start alone.
        struct Counted(Cursor<Vec<u8>>, std::rc::Rc<std::cell::Cell<usize>>);
        impl std::io::Read for Counted {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                let n = self.0.read(b)?;
                self.1.set(self.1.get() + n);
                Ok(n)
            }
        }
        impl std::io::Seek for Counted {
            fn seek(&mut self, p: std::io::SeekFrom) -> std::io::Result<u64> {
                self.0.seek(p)
            }
        }
        for v in [r"{ 00 00 }", r#""\x00\x00""#] {
            let rules = rules(&format!(
                "rule r {{ strings: $v = {v} condition: not $v at 0 }}"
            ));
            let read = std::rc::Rc::new(std::cell::Cell::new(0));
            let src = Counted(Cursor::new(zeros.clone()), read.clone());
            let cache = BlockCache::with_sizes(src, 1 << 12, 1 << 16).unwrap();
            let whole = WholeLimits {
                materialize: 0,
                ..WholeLimits::NONE
            };
            let mut pass = read_once(&rules, &cache, &whole).expect("the object was read");
            pass.found[0] = None;
            read.set(0);
            let e = Scanner::new(&rules).evaluate(&cache, &whole, Some(pass), None);
            assert!(e.complete && e.matching.is_empty(), "{v}");
            assert!(read.get() <= 1 << 17, "{v}: {} bytes read", read.get());
        }
        // Used otherwise too, or at two offsets, it is searched for whole.
        for cond in ["$v at 0 and #v > 5", "$v at 0 or $v at 2"] {
            let rules = rules(&format!(
                "rule r {{ strings: $v = {{ 00 00 }} condition: {cond} }}"
            ));
            assert_eq!(rules.anchored, [None], "{cond}");
            assert!(!evaluate(&rules, &zeros, usize::MAX).complete, "{cond}");
        }
    }

    /// A pattern of each kind, anchored at an offset, has there the matches
    /// it has there unanchored, and no other: held, streamed, and through the
    /// read.
    #[test]
    fn an_anchored_pattern_matches_there_as_it_does_unanchored() {
        let decls = [
            r#""needle""#,
            r#""NeEdLe" nocase"#,
            r#""wide" wide ascii"#,
            r#""word" fullword"#,
            r#""wword" wide fullword"#,
            r#""xored" xor(1-3)"#,
            r#""xorword" xor(1-2) fullword"#,
            r#""password123" base64"#,
            r#""secret!" base64wide"#,
            r"{ 4D 5A ?? ?? [2-40] 50 45 }",
            r"{ 6E 65 ( 65 | 64 ) [-] 6C 65 }",
            r"/ne+dle[0-9]*/",
            r"/h.llo/is",
            r"/c[a-z]+e/ wide ascii",
            r"/word[0-9]?/ fullword",
            r"/\bword/",
            r"/x[^x]{1,300}y/s",
        ];
        let kinds = plants().len();
        let spots: Vec<(usize, usize)> = (0..kinds).map(|k| (k * 41, k)).collect();
        let h = haystack(kinds * 41 + 7, &spots, 3);
        let cache = BlockCache::with_sizes(Cursor::new(h.clone()), 7, 56).unwrap();
        let whole = WholeLimits {
            materialize: 0,
            ..WholeLimits::NONE
        };
        let rule = |decl: &str, cond: &str| {
            rules(&format!(
                "rule r {{ strings: $x = {decl} condition: {cond} }}"
            ))
        };
        for decl in decls {
            let all = evaluate(&rule(decl, "$x"), &h, usize::MAX).matches[0].to_vec();
            assert!(!all.is_empty(), "{decl}");
            let mut offsets: Vec<usize> =
                all.iter().flat_map(|m| [m.offset, m.offset + 1]).collect();
            offsets.extend([0, 1, h.len() - 1, h.len(), h.len() + 5]);
            for at in offsets {
                let rules = rule(decl, &format!("$x at {at}"));
                assert_eq!(rules.anchored, [Some(at)], "{decl} at {at}");
                let want: Vec<_> = all.iter().filter(|m| m.offset == at).cloned().collect();
                let pass = read_once(&rules, &cache, &whole).expect("the object was read");
                for (how, e) in [
                    ("held", evaluate(&rules, &h, usize::MAX)),
                    ("streamed", evaluate(&rules, &cache, 0)),
                    (
                        "read",
                        Scanner::new(&rules).evaluate(&cache, &whole, Some(pass), None),
                    ),
                ] {
                    assert!(e.complete, "{decl} at {at}, {how}");
                    assert_eq!(e.matches[0], want, "{decl} at {at}, {how}");
                    assert_eq!(
                        e.matching.is_empty(),
                        want.is_empty(),
                        "{decl} at {at}, {how}"
                    );
                }
            }
        }
    }

    /// Which uses of a pattern anchor it.
    #[test]
    fn a_pattern_is_anchored_when_every_use_names_one_offset() {
        for (cond, want) in [
            ("$a at 0", [Some(0), None]),
            ("$a at 0x10 and not $a at 16", [Some(16), None]),
            ("any of ($a, $b) at 4", [Some(4), Some(4)]),
            ("$a at 0 and $b", [Some(0), None]),
            ("$a at 0 or $a at 1", [None, None]),
            ("$a at 0 and #a > 1", [None, None]),
            ("$a at 0 and @a[1] == 0", [None, None]),
            ("$a at 0 and !a[1] == 2", [None, None]),
            ("$a in (0..10)", [None, None]),
            ("$a at filesize - 2", [None, None]),
            ("$a at -1", [None, None]),
            ("any of them", [None, None]),
            ("for any of ($a) : ($ at 0)", [None, None]),
            ("for any i in (0..1) : ($a at i)", [None, None]),
            ("$a at 0 and any of them", [None, None]),
            ("true", [None, None]),
        ] {
            let src = format!(r#"rule r {{ strings: $a = "AB" $b = "CD" condition: {cond} }}"#);
            assert_eq!(rules(&src).anchored, want, "{cond}");
        }
        // Each rule's patterns are its own.
        let two = rules(
            r#"rule p { strings: $a = "AB" condition: $a at 0 }
               rule q { strings: $a = "AB" condition: $a at 4 }"#,
        );
        assert_eq!(two.anchored, [Some(0), Some(4)]);
    }
}

#[cfg(test)]
mod serialize_tests {
    use crate::yara::compiler::Compiler;
    use crate::yara::scanner::{Rules, Scanner};

    /// Compiles `src` into a rule set.
    fn compile(src: &str) -> Rules {
        let mut c = Compiler::new();
        c.add_source(src).expect("compile");
        c.build()
    }

    /// The sorted identifiers of the rules matching `data` (with `filepath`/
    /// `filename`/`extension` externals set from `path`, mirroring `YaraDb::scan`).
    fn hits(rules: &Rules, data: &[u8], path: Option<&str>) -> Vec<String> {
        let mut scanner = Scanner::new(rules);
        if let Some(p) = path {
            scanner.set_global("filepath", p);
            let base = p.rsplit(['/', '\\']).next().unwrap_or(p);
            scanner.set_global("filename", base);
            if let Some(dot) = base.rfind('.').filter(|&d| d > 0) {
                scanner.set_global("extension", base[dot..].to_ascii_lowercase());
            }
        }
        let res = scanner.scan(data).expect("scan");
        let mut ids: Vec<String> = res
            .matching_rules()
            .map(|r| r.identifier().to_string())
            .collect();
        ids.sort();
        ids
    }

    /// A serialize -> deserialize round trip must yield IDENTICAL detections to a
    /// directly-compiled rule set, across every pattern kind and condition
    /// feature (literal/nocase/wide/xor/base64/hex/regex/regex-multi, counting,
    /// `of`, anchors, the `matches` operator, and the `pe`/`math` modules).
    #[test]
    fn round_trip_matches_fresh_compile() {
        const SRC: &str = r#"
            import "pe"
            import "math"

            rule literals {
                strings:
                    $a = "malware"
                    $b = "EVIL" nocase
                    $w = "widestr" wide
                condition:
                    $a and $b and $w
            }

            rule xored {
                strings:
                    $k = "secretkey" xor
                condition:
                    $k
            }

            rule b64 {
                strings:
                    $p = "password123" base64
                condition:
                    $p
            }

            rule hexrule {
                strings:
                    $h = { 4D 5A ?? ?? [0-4] 50 45 }
                condition:
                    $h
            }

            rule regexes {
                strings:
                    $r = /https?:\/\/[a-z0-9]+\.(com|net)/
                    $m = /Cafe[0-9]+/ nocase wide ascii
                condition:
                    $r and #m >= 1
            }

            rule counting_and_of {
                strings:
                    $x = "ab"
                    $y = "cd"
                    $z = "ef"
                condition:
                    #x >= 2 and @x[1] == 0 and 2 of ($x, $y, $z)
            }

            rule matches_op {
                condition:
                    filepath matches /\/tmp\/.*\.js$/i
            }

            rule modules {
                strings:
                    $s = "payload"
                condition:
                    $s and (pe.is_pe or filesize > 0) and math.entropy(0, filesize) >= 0.0
            }
        "#;

        let fresh = compile(SRC);
        let bytes = fresh.serialize();
        let loaded = Rules::deserialize(&bytes).expect("deserialize round trip");

        assert_eq!(fresh.len(), loaded.len());

        // A spread of inputs exercising each rule's match / non-match paths.
        let mz =
            b"MZ\x90\x00\x00\x00PE this has malware EVIL and w\x00i\x00d\x00e\x00s\x00t\x00r\x00";
        let inputs: &[(&[u8], Option<&str>)] = &[
            (b"nothing interesting here", None),
            (mz, Some("/tmp/dropper.js")),
            (
                b"visit http://example.com now, Cafe42 Cafe7",
                Some("/home/x/a.txt"),
            ),
            (b"ababab cdcd ef payload", None),
            (b"\x9asecretkey-ish", None),
            (
                b"cGFzc3dvcmQxMjM= is the base64 of password123",
                Some("C:\\Users\\v\\report.JS"),
            ),
            (b"payload with entropy", Some("/tmp/x.js")),
        ];

        for (data, path) in inputs {
            assert_eq!(
                hits(&fresh, data, *path),
                hits(&loaded, data, *path),
                "detections differ for input {data:?} path {path:?}",
            );
        }
    }

    /// A rule set with no patterns / trivial condition must round-trip too.
    #[test]
    fn round_trip_empty_and_constant() {
        let fresh = compile("rule always { condition: true }");
        let loaded = Rules::deserialize(&fresh.serialize()).expect("deserialize");
        assert_eq!(hits(&fresh, b"anything", None), vec!["always".to_string()]);
        assert_eq!(hits(&loaded, b"anything", None), vec!["always".to_string()]);
    }

    /// Load-time measurement (not a correctness gate): compiles a large real
    /// ruleset from source (which includes the atom index build) vs.
    /// deserializing the serialized compiled form (which skips it), and
    /// prints the timings + blob size. Ignored by default; run with:
    ///
    /// ```text
    /// cargo test -p exav-core --features yara --lib -- --ignored --nocapture load_time
    /// ```
    ///
    /// The source ruleset path can be overridden with `EXAV_DEBUG_YARA_BENCH_RULES`
    /// (e.g. a concatenated signature-base tree); it defaults to the in-repo
    /// `corpus/securiteinfo/securiteinfo.yara`.
    #[test]
    #[ignore = "perf measurement, not a correctness gate"]
    fn load_time_from_source_vs_deserialize() {
        use crate::yara::compiler::Compiler;
        use std::time::Instant;

        let path = std::env::var("EXAV_DEBUG_YARA_BENCH_RULES").unwrap_or_else(|_| {
            format!(
                "{}/../../corpus/securiteinfo/securiteinfo.yara",
                env!("CARGO_MANIFEST_DIR")
            )
        });
        let Ok(src) = std::fs::read_to_string(&path) else {
            eprintln!("skip: ruleset not found at {path}");
            return;
        };

        // Compile from source (lenient, per-rule): the cost a load must avoid.
        let t0 = Instant::now();
        let mut c = Compiler::new();
        let _rejected = c.add_source_lenient(&src);
        let fresh = c.build();
        let compile_from_source = t0.elapsed();

        let n_rules = fresh.len();
        let n_patterns = fresh.patterns.len();

        // Serialize the compiled form.
        let t1 = Instant::now();
        let bytes = fresh.serialize();
        let serialize = t1.elapsed();

        // Deserialize (the load path): read back the atom index + IR, and
        // recompile only the per-pattern regexes, skipping the index BUILD.
        let t2 = Instant::now();
        let loaded = Rules::deserialize(&bytes).expect("deserialize");
        let deserialize = t2.elapsed();

        assert_eq!(loaded.len(), n_rules);
        assert_eq!(loaded.patterns.len(), n_patterns);

        eprintln!("---- YARA load-time measurement ({path}) ----");
        eprintln!(
            "rules: {n_rules}, patterns: {n_patterns}, blob: {} bytes",
            bytes.len()
        );
        eprintln!("compile from source (incl. atom index build): {compile_from_source:?}");
        eprintln!("serialize compiled form:                      {serialize:?}");
        eprintln!("deserialize (load, skips index build):        {deserialize:?}");
        if deserialize.as_nanos() > 0 {
            eprintln!(
                "speedup (compile / deserialize):                  {:.1}x",
                compile_from_source.as_secs_f64() / deserialize.as_secs_f64()
            );
        }
    }
}
