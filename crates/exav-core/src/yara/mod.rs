//! YARA rule support via a native, dependency-light engine.
//!
//! Traditional engines support only a restricted YARA subset (no modules, ≤64
//! strings/rule, etc.). This one targets broad real-world YARA compatibility
//! (strings, full conditions, for-loops/`with`, and the `pe`/`math`/`hash`/
//! `string`/`time` modules) while compiling **natively**: no wasmtime/Cranelift
//! JIT, no runtime codegen at scan time (W^X preserved).
//!
//! Like the rest of exav's database, [`YaraDb`] serializes its COMPILED form: at
//! database-build time ([`YaraDb::finalize`]) the rules are compiled and the
//! compiled rule set is serialized into `YaraDb::compiled_blob`, so a prebuilt
//! `.exavdb` loads the YARA engine WITHOUT recompiling, in particular without
//! extracting the atoms and building their index again. The atom index +
//! owned IR + per-pattern definitions travel in the blob; only the per-pattern
//! regexes (whose compiled automata are not serializable) are recompiled from
//! their stored source on load. The rule *sources* are also retained, so a build
//! WITHOUT the `yara` feature still round-trips the database, and a load whose
//! blob is absent / version-incompatible falls back to compiling from source
//! (never silently losing coverage). See `YaraDb::compiled_blob`.
//!
//! The engine REJECTS rules that use constructs it does not implement
//! (`macho`/`dex` modules, `pe.rich_signature`/`version_info`,
//! `floatN()` reads, the `wide` modifier on regexps, …) as compile *errors*
//! rather than mis-evaluating them. To avoid one unsupported rule silently
//! dropping a whole third-party feed, we compile **per rule** (see
//! [`Compiler::add_source_lenient`]) and record every rejection in
//! [`YaraDb::rejected`], so the coverage gap is always visible, never silent.
//! The same holds for a rule with a syntax error, where the file can be cut
//! into rules around it (`cut.rs`).
//!
//! # Where the native engine lives
//!
//! The native YARA engine (`compiler`, `ir`, `matcher`, `scanner`, `base64`,
//! `error`, and the `modules/` tree) lives here so its byte/hash/PE primitives
//! share the rest of `exav-core`. The submodules are gated on `feature = "yara"`
//! and their public API is re-exported below, so a consumer who wants YARA on
//! its own uses `exav_core::yara` without going through a scan.
//!
//! Why the AV signature `engine`/`logic.rs`/`.cbc` bytecode VM are deliberately
//! NOT reused for YARA matching is documented at the bottom of this module.

// The native engine, gated on the `yara` feature (its lexer, regex and base64
// dependencies are optional). `YaraDb` below is compiled unconditionally.
#[cfg(feature = "yara")]
#[allow(dead_code)]
mod atoms;
#[cfg(feature = "yara")]
#[allow(dead_code)]
mod base64;
#[cfg(feature = "yara")]
#[allow(dead_code)]
mod compiler;
#[cfg(feature = "yara")]
mod cut;
#[cfg(feature = "yara")]
#[allow(dead_code)]
mod error;
#[cfg(feature = "yara")]
#[allow(dead_code)]
mod feed;
#[cfg(feature = "yara")]
#[allow(dead_code)]
mod ir;
#[cfg(feature = "yara")]
#[allow(dead_code)]
mod matcher;
#[cfg(feature = "yara")]
#[allow(dead_code)]
mod modules;
#[cfg(all(test, feature = "yara"))]
pub(crate) use modules::scan_cut;
#[cfg(feature = "yara")]
#[rustfmt::skip]
// Upstream's names are kept, so that its releases still apply.
#[allow(dead_code, clippy::upper_case_acronyms, clippy::enum_variant_names)]
mod parser;
#[cfg(all(test, feature = "yara"))]
mod parser_difftest;
#[cfg(feature = "yara")]
#[allow(dead_code)]
mod scanner;

// Public API of the native engine, re-exported so `exav_core::yara::*` is the
// whole surface a standalone consumer needs.
#[cfg(feature = "yara")]
pub use compiler::{Compiler, ExternalValue};
#[cfg(feature = "yara")]
pub(crate) use feed::{YaraFeed, YaraPass};
/// What a read of an object found of the patterns: nothing, without the
/// engine.
#[cfg(not(feature = "yara"))]
pub(crate) type YaraPass = ();

/// A PE's bytes for the modules that parse one, from a caller that holds them
/// already: all of the object, or its image when it is too large to hold
/// (what [`crate::pe::image_in`] gives), and `None` when that does not fit.
/// Only called for an object that starts with `MZ`.
pub(crate) type PeBytes<'a> = &'a dyn Fn() -> Option<std::borrow::Cow<'a, [u8]>>;
#[cfg(feature = "yara")]
pub use error::{Error, Result};
#[cfg(feature = "yara")]
pub use ir::ExternalType;
#[cfg(feature = "yara")]
pub use scanner::{
    Matches, MatchingRules, Pattern, PatternMatch, Patterns, Rule, Rules, ScanResults, Scanner,
};

/// Compiles a single YARA source into a ready-to-scan [`Rules`] set.
#[cfg(feature = "yara")]
pub fn compile(src: &str) -> Result<Rules> {
    let mut c = Compiler::new();
    c.add_source(src)?;
    Ok(c.build())
}

use serde::{Deserialize, Serialize};

/// Format version of [`YaraDb::compiled_blob`]. Bumped whenever the serialized
/// compiled-rules layout (the `Rules` blob: IR, pattern defs, atom index)
/// changes in an incompatible way. A loaded blob whose version does not match
/// this build is ignored and the rules are recompiled from source, so a stale
/// blob is never misread: the coverage is preserved, just without the load-time
/// shortcut. (This is independent of the outer `.exavdb` format serial in
/// `crate::database`, which guards the whole file.) Version 1 is exav 0.0.1's;
/// version 2 replaced the atom automaton with the anchor index the signature
/// engine uses; version 3 records the source of each rule. Bumped once per
/// release at most.
#[cfg(feature = "yara")]
const YARA_BLOB_VERSION: u32 = 3;

/// The data fields are always present (so the on-disk database format is identical
/// whether or not the `yara` feature is built), but the actual compilation and
/// matching are gated on the feature. Without it, rule sources are
/// still stored (a database built with yara can be loaded without it and vice
/// versa); they're simply never matched.
#[derive(Default, Serialize, Deserialize)]
pub struct YaraDb {
    /// Accumulated rule sources (one per loaded `.yar`/`.yara` file).
    sources: Vec<String>,
    /// The file each of `sources` came from, empty where it has no name. Kept
    /// while the database is built.
    #[serde(skip)]
    #[cfg_attr(not(feature = "yara"), allow(dead_code))]
    names: Vec<String>,
    /// Whether any loaded rule file came from an unofficial database. ClamAV
    /// suffixes such detections with `.UNOFFICIAL`. YARA rules are essentially
    /// always unofficial (official `.cvd`s ship none).
    #[serde(default)]
    unofficial: bool,
    /// Rules the engine could not compile, recorded at [`Self::finalize`]
    /// time (i.e. when the database is built) as `"<rule name>: <reason>"`. This
    /// is serialized into the database so an operator loading a prebuilt `.exavdb`
    /// can still SEE which rules were dropped and why. A rule that will not
    /// compile is always accounted for, never invisibly missing.
    #[serde(default)]
    rejected: Vec<String>,
    /// The serialized COMPILED rule set, produced by [`Self::finalize`] at
    /// database-build time (only when built with the `yara` feature). When
    /// present and version-compatible, [`Self::rules`] deserializes it (skipping
    /// the atom extraction and index build) instead of recompiling from
    /// `sources`. This is what makes a prebuilt `.exavdb` load its YARA engine
    /// without recompiling, consistent with the rest of the database (which also
    /// serializes its compiled form). Absent when the database was built without
    /// the `yara` feature, or predates this field; then `rules()` falls back to
    /// compiling `sources`. To a build WITHOUT the `yara` feature these are opaque
    /// bytes that round-trip through the database untouched.
    #[serde(default, with = "crate::database::opt_blob")]
    compiled_blob: Option<Vec<u8>>,
    /// Format version of `compiled_blob` (see [`YARA_BLOB_VERSION`]). A mismatch
    /// makes `rules()` ignore the blob and recompile from source.
    #[serde(default)]
    blob_version: u32,
    /// In-memory compiled rules, materialized once (lazily): by deserializing
    /// `compiled_blob` when it is present and version-compatible, otherwise by
    /// compiling `sources`. `None` if there are no rules.
    #[cfg(feature = "yara")]
    #[serde(skip)]
    compiled: std::sync::OnceLock<Option<Rules>>,
}

impl YaraDb {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> usize {
        self.sources.len()
    }
    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }
    /// Add one rule file's source text. `unofficial` marks rules loaded from a
    /// non-`.cvd` database (the usual case), so compat scans name matches
    /// `.UNOFFICIAL`.
    pub fn extend_from_text(&mut self, text: &str, unofficial: bool) {
        self.extend_from_file("", text, unofficial);
    }

    /// As [`Self::extend_from_text`], with the name of the file, which is told
    /// with what is left out of it.
    pub(crate) fn extend_from_file(&mut self, name: &str, text: &str, unofficial: bool) {
        self.names.push(name.to_string());
        self.sources.push(text.to_string());
        self.unofficial |= unofficial;
    }

    /// Rules the engine refused to compile, as `"<name>: <reason>"`
    /// strings. Populated by [`Self::finalize`] (database-build time) and
    /// preserved across serialization, so operators can audit the coverage gap.
    pub fn rejected(&self) -> &[String] {
        &self.rejected
    }

    /// Number of rules dropped because the engine could not compile them.
    pub fn rejected_count(&self) -> usize {
        self.rejected.len()
    }

    /// Compile the accumulated rule sources once at database-build time to (a)
    /// validate them and record which rules were rejected (so the coverage gap is
    /// captured in the built database) and (b) SERIALIZE the compiled rule set
    /// into `Self::compiled_blob`, so a prebuilt `.exavdb` loads the YARA engine
    /// without recompiling (skipping the atom extraction and index build), exactly
    /// as the rest of the database serializes its compiled form. Idempotent.
    pub fn finalize(&mut self) {
        #[cfg(not(feature = "yara"))]
        if !self.sources.is_empty() {
            eprintln!(
                "[exav yara] WARN: {} YARA rule file(s) loaded, but this build has no `yara` \
                 feature: they will never match.",
                self.sources.len(),
            );
        }
        #[cfg(feature = "yara")]
        {
            if self.sources.is_empty() {
                return;
            }
            let (rules, rejected) = compile_lenient(&self.sources, &self.names);
            self.rejected = rejected;
            // Persist the compiled form so loading skips recompilation.
            self.compiled_blob = Some(rules.serialize());
            self.blob_version = YARA_BLOB_VERSION;
            self.announce_left_out();
        }
    }

    /// Names on standard error what of the rule files is not loaded, one line
    /// each.
    pub(crate) fn announce_left_out(&self) {
        if self.rejected.is_empty() {
            return;
        }
        eprintln!(
            "[exav yara] WARN: {} YARA rule(s) or whole rule file(s) could not be \
             compiled and were dropped; detections from them are unavailable:",
            self.rejected.len(),
        );
        for why in &self.rejected {
            eprintln!("[exav yara] WARN:   {why}");
        }
    }

    #[cfg(feature = "yara")]
    fn rules(&self) -> Option<&Rules> {
        self.compiled
            .get_or_init(|| {
                if self.sources.is_empty() {
                    return None;
                }
                // Fast path: a version-compatible prebuilt compiled blob loads
                // the rule set (incl. the atom index) without recompiling.
                if let Some(blob) = &self.compiled_blob {
                    if self.blob_version == YARA_BLOB_VERSION {
                        match Rules::deserialize(blob) {
                            Ok(rules) => return Some(rules),
                            Err(e) => eprintln!(
                                "[exav yara] WARN: prebuilt YARA rules failed to deserialize \
                                 ({e}); recompiling from source.",
                            ),
                        }
                    } else {
                        eprintln!(
                            "[exav yara] WARN: prebuilt YARA rules have blob version {} but this \
                             build expects {YARA_BLOB_VERSION}; recompiling from source.",
                            self.blob_version,
                        );
                    }
                }
                // Fallback: no blob (database built without the `yara` feature, or
                // predating it), or an unusable blob: recompile from source. The
                // coverage is identical; only the load-time shortcut is skipped.
                let (rules, _rejected) = compile_lenient(&self.sources, &self.names);
                Some(rules)
            })
            .as_ref()
    }

    /// Whether any rule came from an unofficial database, for the report
    /// layer's `.UNOFFICIAL` suffix.
    pub fn unofficial(&self) -> bool {
        self.unofficial
    }

    /// Scan `data`; return every matching rule, in rule order, named as ClamAV
    /// reports YARA detections (`YARA.<rule>`). The `.UNOFFICIAL` suffix is the
    /// report layer's, see [`Self::unofficial`].
    ///
    /// `filename` is the identity of the object being scanned (a file path).
    /// When present, the standard THOR/signature-base external variables are set
    /// for this scan so rules that reference them can match:
    ///
    /// * `filepath`: the path as given (original case),
    /// * `filename`: the basename (original case),
    /// * `extension`: the lowercased extension *including* the leading dot
    ///   (e.g. `".js"`), per the signature-base convention.
    ///
    /// `filetype`/`owner` are left undefined (exav does not model them). When
    /// `filename` is `None`, all externals stay undefined and rules referencing
    /// them simply do not match.
    #[cfg(feature = "yara")]
    pub fn scan(&self, data: &[u8], filename: Option<&str>) -> Vec<String> {
        self.scan_source(
            &data,
            filename,
            false,
            &crate::engine::WholeLimits::NONE,
            None,
            None,
        )
    }

    /// The search of the patterns in `src`, for a read of `src` that serves
    /// other searches too to feed, and [`Self::scan_source`] to be handed the
    /// answer. `None` when there is nothing to search for.
    #[cfg(feature = "yara")]
    pub(crate) fn feed<'a>(
        &'a self,
        src: &'a dyn crate::byte_source::ByteSource,
        whole: &crate::engine::WholeLimits,
    ) -> Option<YaraFeed<'a>> {
        self.rules()?.feed(src, whole)
    }

    /// As [`Self::scan`], over an object that need not be held in memory.
    /// `whole.materialize` is the largest such object read whole where a
    /// regex or a module needs it so, and `whole.regex_steps` the steps per MiB
    /// of the object that a regexp pattern's searches may make. `pass` is what a read of the object found
    /// of the patterns, when it was made already. `pe_bytes` is where the PE
    /// modules take the object's bytes from, when the caller holds them.
    #[cfg(feature = "yara")]
    pub(crate) fn scan_source(
        &self,
        src: &dyn crate::byte_source::ByteSource,
        filename: Option<&str>,
        carved: bool,
        whole: &crate::engine::WholeLimits,
        pass: Option<YaraPass>,
        pe_bytes: Option<PeBytes>,
    ) -> Vec<String> {
        let Some(rules) = self.rules() else {
            return Vec::new();
        };
        let mut scanner = Scanner::new(rules);
        scanner.set_carved(carved);
        if let Some(path) = filename {
            scanner.set_global("filepath", path);
            let base = file_basename(path);
            scanner.set_global("filename", base);
            if let Some(ext) = file_extension(base) {
                scanner.set_global("extension", ext);
            }
        }
        let results = scanner.scan_source(src, whole, pass, pe_bytes);
        // A condition that ran out of steps evaluated to undefined, and one
        // that saw part of a pattern's matches or no module values may be
        // wrong, so a rule may have failed to match for that reason alone.
        if let Some((rule, pattern)) = results.capped {
            crate::engine::mark_search_cut(|| {
                format!(
                    "YARA rule {rule}: pattern {pattern} has more than {} matches",
                    crate::engine::grouped(matcher::MAX_MATCHES)
                )
            });
        }
        if let Some(rule) = results.spent_by {
            crate::engine::mark_search_cut(|| {
                format!("YARA rule {rule}: condition ran out of --max-yara-steps")
            });
        }
        if let Some(reason) = results.module_cut {
            crate::engine::mark_search_cut(|| reason);
        }
        if let Some(((rule, pattern), why)) = results.regex_cut {
            crate::engine::mark_search_cut(|| match why {
                matcher::RegexCut::Steps => {
                    format!("YARA rule {rule}: pattern {pattern} ran out of --max-regex-steps")
                }
                matcher::RegexCut::Whole => format!(
                    "YARA rule {rule}: pattern {pattern} needs the object read whole, which is \
                     past --max-object-bytes"
                ),
            });
        }
        if results.unread {
            crate::engine::mark_search_cut(|| {
                "a YARA search could not read all of the object".into()
            });
        }
        if results.steps_exhausted || !results.complete {
            crate::engine::mark_scan_truncated();
        }
        results
            .matching
            .iter()
            .map(|name| format!("YARA.{name}"))
            .collect()
    }

    /// Built without the `yara` feature: rules are stored but never matched.
    #[cfg(not(feature = "yara"))]
    pub fn scan(&self, _data: &[u8], _filename: Option<&str>) -> Vec<String> {
        Vec::new()
    }

    #[cfg(not(feature = "yara"))]
    pub(crate) fn scan_source(
        &self,
        _src: &dyn crate::byte_source::ByteSource,
        _filename: Option<&str>,
        _carved: bool,
        _whole: &crate::engine::WholeLimits,
        _pass: Option<YaraPass>,
        _pe_bytes: Option<PeBytes>,
    ) -> Vec<String> {
        Vec::new()
    }
}

/// The basename of a path, splitting on both `/` and `\` so Windows-style paths
/// embedded in rules (`filepath contains "\\Temp\\"`) resolve correctly too.
#[cfg(feature = "yara")]
fn file_basename(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// The lowercased extension of a basename, *including* the leading dot
/// (`"Invoice.JS"` -> `".js"`), matching the THOR/signature-base `extension ==
/// ".js"` convention. Returns `None` (undefined) when the basename has no
/// extension, or a leading-dot dotfile with no further extension (`".bashrc"`).
#[cfg(feature = "yara")]
fn file_extension(basename: &str) -> Option<String> {
    let dot = basename.rfind('.')?;
    // A leading dot (dotfile like `.bashrc`) is not an extension.
    if dot == 0 {
        return None;
    }
    Some(basename[dot..].to_ascii_lowercase())
}

/// Compiles every source per-rule, so one unsupported rule cannot drop a whole
/// feed. Returns the compiled rule set plus the human-readable rejection list
/// (`"<name>: <reason>"`), which the caller records/logs.
#[cfg(feature = "yara")]
fn compile_lenient(sources: &[String], names: &[String]) -> (Rules, Vec<String>) {
    let mut c = Compiler::new();
    let mut rejected = Vec::new();
    for (i, src) in sources.iter().enumerate() {
        let file = names.get(i).filter(|n| !n.is_empty());
        for (name, err) in c.add_source_lenient(src) {
            let label = if name.is_empty() {
                "every rule of one file".to_string()
            } else {
                name
            };
            rejected.push(match file {
                Some(file) => format!("{file}: {label}: {err}"),
                None => format!("{label}: {err}"),
            });
        }
    }
    (c.build(), rejected)
}

// ---------------------------------------------------------------------------
// Design note: why the AV signature engine is NOT reused for YARA matching
// ---------------------------------------------------------------------------
//
// This module lives inside exav-core alongside the ClamAV-style signature
// `engine` (`crate::engine`, `crate::engine::logic`) and the `.cbc` bytecode VM
// (`crate::bytecode`), and it reuses leaf primitives from them (PE parsing via
// `crate::pe`, hashing via `md-5`/`sha1`/`sha2` + `crate::hexsig`, entropy via
// `crate::pe::shannon_entropy`, `memchr`). It deliberately does NOT reuse the AV
// matcher or the bytecode VM for evaluating YARA rule *conditions*. A future
// contributor should not "unify" these: doing so breaks the yara-x A/B
// differential (~17k rules, 0 disagreements). The reasons are structural:
//
//   * The AV pattern matcher is non-exhaustive by design (it reports the first
//     hit and stops, and prunes on anchor prefilter economics). YARA
//     conditions need *exhaustive* per-pattern match sets: counts (`#a`), the
//     i-th offset/length (`@a[i]`/`!a[i]`), `$a at N`, `$a in (a..b)`, and
//     `N of`/`P% of` quantifiers all require every match, not just existence.
//
//   * The AV signature IR `Node` cannot express YARA's condition language:
//     arbitrary boolean/arithmetic/bitwise algebra, quantified `for` loops over
//     ranges/sets/module arrays, `with` bindings, and module field/function
//     calls. YARA conditions are lowered to this module's own `ir::Cond` tree.
//
//   * The `.cbc` bytecode VM has no value model for YARA semantics: it has no
//     first-class `undefined` (YARA's tri-state that propagates through every
//     operator), and no structured struct/array/map/function values (the
//     `pe`/`math`/`hash`/`string`/`time` modules). Bolting these onto the VM
//     would be a larger, riskier change than the native tree-walking evaluator
//     here, and would still have to match yara-x bit-for-bit.
//
// So the split is intentional: share stateless leaf primitives, keep the
// matching/evaluation engines separate.

#[cfg(all(test, feature = "yara"))]
mod tests {
    use super::*;

    fn first(db: &YaraDb, data: &[u8], filename: Option<&str>) -> Option<String> {
        db.scan(data, filename).into_iter().next()
    }

    #[test]
    fn matches_a_simple_rule() {
        let mut db = YaraDb::new();
        db.extend_from_text(
            r#"
            rule evil_marker {
                strings:
                    $a = "UNIQUE_EXAV_YARA_MARKER"
                condition:
                    $a
            }
            "#,
            true,
        );
        assert_eq!(db.len(), 1);
        assert!(db.unofficial());
        assert_eq!(
            first(&db, b"....UNIQUE_EXAV_YARA_MARKER....", None).as_deref(),
            Some("YARA.evil_marker")
        );
        assert!(first(&db, b"nothing to see here", None).is_none());
    }

    #[test]
    fn hex_and_condition_rule() {
        let mut db = YaraDb::new();
        db.extend_from_text(
            r#"
            rule pe_with_two {
                strings:
                    $mz = { 4D 5A }
                    $s = "evilfn"
                condition:
                    $mz at 0 and $s
            }
            "#,
            false,
        );
        assert!(!db.unofficial());
        assert_eq!(
            first(&db, b"MZ\x90\x00 ... evilfn ...", None).as_deref(),
            Some("YARA.pe_with_two")
        );
        assert!(first(&db, b"xxMZ evilfn", None).is_none());
    }

    #[test]
    fn pe_module_rule_compiles_and_matches() {
        // A rule importing the `pe` module and using a `pe.` field must still
        // compile and match under the native `pe` module.
        let mut db = YaraDb::new();
        db.extend_from_text(
            r#"
            import "pe"
            rule uses_pe {
                strings:
                    $s = "evilfn"
                condition:
                    $s and (pe.is_pe or filesize > 0)
            }
            "#,
            false,
        );
        db.finalize();
        assert_eq!(db.rejected_count(), 0, "rejected: {:?}", db.rejected());
        assert_eq!(
            first(&db, b"MZ .... evilfn ....", None).as_deref(),
            Some("YARA.uses_pe")
        );
    }

    /// The COMPILED rule set must survive a full `YaraDb` MessagePack round trip
    /// (the `.exavdb` boundary) and load WITHOUT recompiling from source: after
    /// `finalize`, the serialized blob is present, travels through serialize +
    /// deserialize, and the reloaded database scans identically, driven by the
    /// deserialized compiled blob, not a source recompile.
    #[test]
    fn compiled_blob_survives_database_serialization() {
        let mut db = YaraDb::new();
        db.extend_from_text(
            r#"
            rule blob_demo {
                strings:
                    $a = "needle"
                    $r = /vers?ion[0-9]+/
                condition:
                    $a and #r >= 1
            }
            "#,
            true,
        );
        db.finalize();
        // finalize must have produced a compiled blob (built with the yara feature).
        assert!(db.compiled_blob.is_some(), "finalize should set the blob");
        assert_eq!(db.blob_version, YARA_BLOB_VERSION);

        // Serialize the whole YaraDb (as `crate::database` does) and reload it.
        let bytes = rmp_serde::to_vec(&db).expect("encode YaraDb");
        let reloaded: YaraDb = rmp_serde::from_slice(&bytes).expect("decode YaraDb");
        assert!(reloaded.compiled_blob.is_some());
        assert_eq!(reloaded.blob_version, YARA_BLOB_VERSION);

        let hit = b"a needle and version42 here";
        let miss = b"a needle but no ver marker";
        for d in [db, reloaded] {
            assert_eq!(first(&d, hit, None).as_deref(), Some("YARA.blob_demo"));
            assert!(d.unofficial());
            assert!(first(&d, miss, None).is_none());
        }
    }

    /// A `global` rule gates the rules of its own file, and those of another
    /// that name one of them, in a database stored and loaded again too.
    #[test]
    fn a_global_rule_gates_only_its_own_file() {
        let mut db = YaraDb::new();
        db.extend_from_text(
            "private global rule g { strings: $a = \"gate\" condition: $a } \
             rule mine { condition: true }",
            true,
        );
        db.extend_from_text(
            "rule other { condition: true } rule leans { condition: mine }",
            true,
        );
        db.finalize();
        let bytes = rmp_serde::to_vec(&db).expect("encode YaraDb");
        let reloaded: YaraDb = rmp_serde::from_slice(&bytes).expect("decode YaraDb");
        for d in [db, reloaded] {
            assert_eq!(d.scan(b"x", None), ["YARA.other"]);
            assert_eq!(
                d.scan(b"gate", None),
                ["YARA.mine", "YARA.other", "YARA.leans"]
            );
        }
    }

    /// `.len()` and the functions of the `elf` module are in the blob too.
    #[test]
    fn compiled_blob_keeps_len_and_the_elf_hashes() {
        const ELF: &[u8] = include_bytes!("../../tests/testdata/tiny_elf64");
        let mut db = YaraDb::new();
        db.extend_from_text(
            r#"
            import "elf"
            rule len_and_hashes {
                condition:
                    elf.sections.len() == 3 and not defined elf.telfhash()
                    and elf.import_md5() == "d41d8cd98f00b204e9800998ecf8427e"
            }
            "#,
            true,
        );
        db.finalize();
        let bytes = rmp_serde::to_vec(&db).expect("encode YaraDb");
        let reloaded: YaraDb = rmp_serde::from_slice(&bytes).expect("decode YaraDb");
        assert!(reloaded.compiled_blob.is_some());
        for d in [db, reloaded] {
            assert_eq!(first(&d, ELF, None).as_deref(), Some("YARA.len_and_hashes"));
        }
    }

    /// If the blob version does not match this build, the loader must ignore the
    /// stale blob and recompile from source, never misreading it or going silent.
    #[test]
    fn stale_blob_version_falls_back_to_source() {
        let mut db = YaraDb::new();
        db.extend_from_text(r#"rule v { strings: $a = "marker" condition: $a }"#, false);
        db.finalize();
        assert!(db.compiled_blob.is_some());
        // Simulate a blob written by an incompatible engine version.
        db.blob_version = YARA_BLOB_VERSION.wrapping_add(1);
        // Still detects (recompiled from the retained sources).
        assert_eq!(first(&db, b"..marker..", None).as_deref(), Some("YARA.v"));
    }

    #[test]
    fn external_variables_compile_and_match_with_filename() {
        // A signature-base-style rule referencing the standard externals must
        // (a) compile without the host declaring them, and (b) match only when
        // the scanned file's identity is supplied and its externals satisfy the
        // condition.
        let mut db = YaraDb::new();
        db.extend_from_text(
            r#"
            rule js_dropper {
                strings:
                    $s = "payload"
                condition:
                    $s and extension == ".js" and filename matches /invoice/i
            }
            "#,
            true,
        );
        db.finalize();
        assert_eq!(db.rejected_count(), 0, "rejected: {:?}", db.rejected());

        let data = b"....payload....";
        // Right name + extension -> match.
        assert_eq!(
            first(&db, data, Some("/tmp/Invoice_2026.JS")).as_deref(),
            Some("YARA.js_dropper")
        );
        // Windows path, basename still resolves the extension.
        assert_eq!(
            first(&db, data, Some("C:\\Users\\x\\invoice.js")).as_deref(),
            Some("YARA.js_dropper")
        );
        // Wrong extension -> no match.
        assert!(first(&db, data, Some("/tmp/invoice.txt")).is_none());
        // Wrong filename -> no match.
        assert!(first(&db, data, Some("/tmp/report.js")).is_none());
        // No filename at all -> externals undefined -> no match.
        assert!(first(&db, data, None).is_none());
    }

    #[test]
    fn unsupported_rule_is_recorded_not_silently_dropped() {
        // One rule uses an unsupported construct (`pe.rich_signature`), the
        // other is fine. The good rule must still load; the bad one must be
        // accounted for in `rejected`, not invisibly missing.
        let mut db = YaraDb::new();
        db.extend_from_text(
            r#"
            import "pe"
            rule good_rule {
                strings:
                    $a = "keepme"
                condition:
                    $a
            }
            rule bad_rule {
                condition:
                    pe.rich_signature.length > 0
            }
            "#,
            true,
        );
        db.finalize();
        assert_eq!(db.rejected_count(), 1, "rejected: {:?}", db.rejected());
        assert!(db.rejected()[0].contains("bad_rule"));
        // The good rule still matches despite its neighbour being rejected.
        assert_eq!(
            first(&db, b"....keepme....", None).as_deref(),
            Some("YARA.good_rule")
        );
    }

    /// A rule with a syntax error is left out with the rules that lean on it,
    /// each named with its line, and the others of the file match.
    #[test]
    fn a_rule_with_a_syntax_error_is_left_out_with_what_leans_on_it() {
        let mut db = YaraDb::new();
        db.extend_from_file(
            "mine.yar",
            "rule before { condition: true }\n\
             rule broken { condition: true and and }\n\
             rule leans { condition: broken }\n\
             private rule leans_too { condition: true and leans }\n\
             rule number { condition: 99999999999999999999 > 0 }\n\
             rule after { condition: before }\n",
            true,
        );
        db.finalize();
        let why = db.rejected();
        let starts = [
            "mine.yar: broken: line 2: ",
            "mine.yar: leans: line 3: uses rule broken, which was left out",
            "mine.yar: leans_too: line 4: uses rule leans, which was left out",
            "mine.yar: number: line 5: ",
        ];
        assert_eq!(why.len(), starts.len(), "{why:?}");
        for (why, start) in why.iter().zip(starts) {
            assert!(why.starts_with(start), "{why}");
        }
        assert_eq!(db.scan(b"x", None), ["YARA.before", "YARA.after"]);
    }

    /// A `global` rule gates the others, and an error that the file cannot be
    /// cut around may hide or change any rule: either leaves out the file.
    #[test]
    fn some_errors_leave_out_the_whole_file() {
        for bad in [
            // A `global` rule that does not parse, and one that does not
            // compile.
            "rule a { condition: true } global rule g { condition: and }",
            "rule a { condition: true } global rule g { condition: nothing }",
            // Text outside a rule, such as a misspelt modifier.
            "rule a { condition: true } globl rule b { condition: false }",
            "rule a { condition: and }\nglobl\nrule b { condition: false }",
            "stray rule a { condition: true }",
            "rule a { condition: true } }\nrule b { condition: true }",
            // A comment that is not closed.
            "rule a { condition: true }\n/* rule off { condition: true }\n",
            "rule a { condition: and /*\n}\nrule off { condition: true }",
            // A rule that was read past.
            "rule a { condition: true }\nrul b { condition: true }",
        ] {
            let mut db = YaraDb::new();
            db.extend_from_text(bad, true);
            db.extend_from_text("rule c { condition: true }", true);
            db.finalize();
            let why = db.rejected();
            assert!(
                why.len() == 1 && why[0].starts_with("every rule of one file: "),
                "{bad:?}: {why:?}"
            );
            assert_eq!(db.scan(b"x", None), ["YARA.c"], "{bad:?}");
        }
    }

    #[test]
    fn a_file_left_out_is_told_as_a_file() {
        let mut db = YaraDb::new();
        let bad = "rule a { condition: true } junk";
        db.extend_from_text(bad, true);
        db.extend_from_text("rule c { condition: true }", true);
        db.finalize();
        let [why] = db.rejected() else {
            panic!("{:?}", db.rejected());
        };
        assert!(
            why.starts_with("every rule of one file: parse error"),
            "{why}"
        );
        assert_eq!(first(&db, b"x", None).as_deref(), Some("YARA.c"));
    }

    /// An object past the limit that starts as a PE does, read by the `pe`
    /// module, leaves its values missing and the scan says which module and
    /// why. Held whole, it leaves nothing to say.
    /// An object that says it is `len` bytes long and gives only the bytes it
    /// holds, as a source whose read failed does.
    struct Short {
        held: Vec<u8>,
        len: usize,
    }

    impl crate::byte_source::ByteSource for Short {
        fn len(&self) -> usize {
            self.len
        }

        fn window(&self, off: usize, len: usize) -> std::borrow::Cow<'_, [u8]> {
            let end = off.saturating_add(len).min(self.held.len());
            std::borrow::Cow::Borrowed(self.held.get(off..end).unwrap_or(&[]))
        }

        fn identity(&self) -> (usize, usize) {
            (self.held.as_ptr() as usize, self.len)
        }
    }

    /// A search over an object whose last bytes are not given does not finish,
    /// and the reason says that the object could not be read in full.
    #[test]
    fn a_search_over_bytes_the_object_does_not_give_says_so() {
        // A literal is searched in windows of the object, a regexp as a
        // whole.
        for pattern in ["\"abc\"", "/ab+c/"] {
            let mut db = YaraDb::new();
            db.extend_from_text(
                &format!("rule R {{ strings: $a = {pattern} condition: $a }}"),
                false,
            );
            let mut held = vec![b'x'; 500];
            held[10..13].copy_from_slice(b"abc");
            let src = Short { held, len: 1000 };
            crate::engine::reset_scan_truncated();
            let found = db.scan_source(
                &src,
                None,
                false,
                &crate::engine::WholeLimits::NONE,
                None,
                None,
            );
            assert!(crate::engine::scan_was_truncated(), "{pattern}");
            assert_eq!(
                crate::engine::scan_search_cut().as_deref(),
                Some("a YARA search could not read all of the object"),
                "{pattern}: {found:?}"
            );
        }
        crate::engine::reset_scan_truncated();
    }

    #[test]
    fn a_module_missing_values_are_named_in_the_search_cut() {
        use crate::byte_source::BlockCache;
        let mut db = YaraDb::new();
        db.extend_from_text(
            "import \"pe\"\nrule R { condition: pe.number_of_sections == 9999 }",
            false,
        );
        let mut blob = vec![0u8; 100_000];
        blob[..2].copy_from_slice(b"MZ");
        let cache = BlockCache::with_sizes(std::io::Cursor::new(blob), 4096, 16 * 4096).unwrap();
        let scan = |materialize| {
            crate::engine::reset_scan_truncated();
            let whole = crate::engine::WholeLimits {
                materialize,
                ..crate::engine::WholeLimits::NONE
            };
            let found = db.scan_source(&cache, None, false, &whole, None, None);
            assert!(found.is_empty());
            (
                crate::engine::scan_was_truncated(),
                crate::engine::scan_search_cut(),
            )
        };
        assert_eq!(scan(usize::MAX), (false, None));
        assert_eq!(
            scan(64 * 1024),
            (
                true,
                Some("YARA module pe: the object is past --max-object-bytes".to_string())
            )
        );
    }
}
