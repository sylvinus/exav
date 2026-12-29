//! Signature database loading from files/directories, including CVD/CLD
//! containers. Routes each db file to the right matcher by extension.
//!
//! Recognised:
//!   `.ndb`           byte signatures (literal bodies)
//!   `.db`            exav simple `Name=HEX`
//!   `.hdb/.hsb/...`  whole-file hash signatures
//!   `.fdb`           exav fuzzy signatures (imphash/tlsh)
//!   `.cvd/.cld`      signature container (extracted, then routed)
//!   `.ldb`           logical signatures (subexpressions, PCRE, offsets)

use std::fs::File;
use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::cvd;
use crate::engine::EngineBuilder;

/// Signed container extensions: a `.cvd`/`.cld` whose members are official.
pub const CONTAINER_EXTENSIONS: &[&str] = &["cvd", "cld"];

/// Loose signature-file extensions, loaded as unofficial.
pub const SIGNATURE_EXTENSIONS: &[&str] = &[
    "ndb", "ndu", "db", "hdb", "hdu", "hsb", "hsu", "fdb", "imp", "ldb", "ldu", "mdb", "mdu",
    "msb", "msu", "cdb", "ftm", "pdb", "gdb", "wdb", "crb", "yar", "yara", "fp", "sfp", "ign",
    "ign2", "cbc", "idb", "pwdb",
];

/// Whether a filename's extension is one the loader routes.
///
/// A file in a signature directory with any other extension is skipped without
/// being read: the directory legitimately holds `.cdiff`, `.sign`, `.info` and
/// updater state alongside the databases, and reading those as signatures would
/// be worse than ignoring them. The cost is that a file which *should* have been
/// a database is skipped just as quietly, so anything that puts a file there is
/// expected to ask this first and say so.
pub fn loads_by_extension(name: &str) -> bool {
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    CONTAINER_EXTENSIONS.contains(&ext.as_str()) || SIGNATURE_EXTENSIONS.contains(&ext.as_str())
}

/// The most one database file may take unless set otherwise, both as read and
/// as a `.cvd`/`.cld` unpacks.
pub const DEFAULT_MAX_DATABASE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// An error loading a signature database.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("{path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("read dir {path}: {source}")]
    ReadDir {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{path}: database file too large")]
    TooLarge { path: String },
    #[error("{path}: database file past {limit} bytes (--max-database-bytes)")]
    PastMaxBytes { path: String, limit: u64 },
    #[error("parsing signature container: {0}")]
    Container(String),
    #[error("loading database {path}: {source}")]
    Database {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

/// Read a database file into memory, bounded so a huge or special file (a
/// FIFO/device reports length 0) can't exhaust memory.
fn read_capped(path: &Path, max: u64) -> Result<Vec<u8>, LoadError> {
    let io_err = |e: std::io::Error| LoadError::Io {
        path: path.display().to_string(),
        source: e,
    };
    let f = File::open(path).map_err(io_err)?;
    let mut buf = Vec::new();
    f.take(max.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(io_err)?;
    if buf.len() as u64 > max {
        return Err(LoadError::PastMaxBytes {
            path: path.display().to_string(),
            limit: max,
        });
    }
    Ok(buf)
}
use crate::Scanner;
use crate::fuzzy::FuzzyDb;
use crate::hashes::{HashDb, SectionHashDb};
use crate::ml::HeuristicModel;
use crate::patterns::eicar;

/// Accumulates parsed signatures from multiple files before building.
#[derive(Default)]
pub struct Builder {
    /// The full in-memory engine, fed signature text file-by-file so the raw
    /// text is dropped as it's compiled (rather than concatenated and held
    /// alive through the index build).
    engine: EngineBuilder,
    hashes: HashDb,
    sections: SectionHashDb,
    fuzzy: FuzzyDb,
    cdb: crate::container::CdbDb,
    yara: crate::yara::YaraDb,
    allow: HashDb,
    ignored: std::collections::HashSet<String>,
    /// Raw `.cbc` texts; parsed and gated into a runtime at [`Self::build`].
    bytecode_sources: Vec<String>,
    /// ClamAV `--detect-pua`: when false (default), the PUA-variant databases
    /// (`.ndu`/`.ldu`/`.hdu`/`.hsu`/`.mdu`/`.msu`) are skipped entirely and `PUA.*`
    /// signatures elsewhere are dropped.
    detect_pua: bool,
    /// Retained for API/CLI compatibility (`--clamav-compat` calls
    /// [`Self::set_unofficial_suffix`]); it does not affect what is stored.
    ///
    /// Provenance (whether a signature came from an unofficial, non-`.cvd`
    /// database) is now recorded *per signature*, always, regardless of this
    /// flag. The `.UNOFFICIAL` name suffix is applied at REPORT
    /// time (gated on `ScanOptions::unofficial_suffix`), so ONE database serves both compat and
    /// non-compat scans. Official `.cvd`/`.cld` sigs carry `unofficial=false` and
    /// are never suffixed. See `crate::report_name`.
    unofficial_suffix: bool,
    /// `.ftm` file-type magic rules (fallback type detection).
    ftm: crate::filetype::FtmMagics,
    /// `.idb` PE-icon perceptual-hash signatures.
    icons: crate::icon::IconDb,
    /// `.crb` certificate block-list (Authenticode signer certs to flag).
    crb: crate::authenticode::CrbDb,
    /// Passwords parsed from `.pwdb` files, used to decrypt encrypted archive
    /// members. User-supplied (the official CVDs ship no `.pwdb`).
    passwords: Vec<String>,
    /// Version + build-time of the newest loaded `.cvd`/`.cld` container, for the
    /// clamd-compatible daemon `VERSION` reply. See [`Scanner::db_version`].
    db_version: Option<(u32, String)>,
    /// `.pdb`/`.gdb` domain-list + `.wdb` allow-list, consulted by the opt-in
    /// phishing heuristic for brand scoping and false-positive suppression.
    #[cfg(feature = "phishing")]
    phishing: crate::phishing::PhishingDb,
    /// A prebuilt database met in a directory, which loads only by its own
    /// path. Kept so a directory holding nothing else is an error rather than
    /// the built-in baseline.
    prebuilt_skipped: Option<std::path::PathBuf>,
    /// [`Scanner::unread_files`].
    unread: Vec<String>,
    /// Bytes of signature text taken by [`Self::add_path`] so far.
    loaded: u64,
    /// The most one file, and what a container unpacks to, may take.
    limits: cvd::CvdLimits,
    /// The hash of each file taken, with its name: [`Scanner::fingerprint`].
    parts: Vec<[u8; 32]>,
}

/// The signature text one builder takes from files. The engine's name, anchor
/// and hash tables address their text with `u32` offsets, which they cannot
/// outgrow while the text they are made from fits in one.
const MAX_TOTAL_TEXT: u64 = u32::MAX as u64;

impl Builder {
    /// Count `n` more bytes of signature text from `path`.
    fn take_text(&mut self, path: &Path, n: u64) -> Result<(), LoadError> {
        self.loaded = self.loaded.saturating_add(n);
        if self.loaded > MAX_TOTAL_TEXT {
            return Err(LoadError::TooLarge {
                path: path.display().to_string(),
            });
        }
        Ok(())
    }

    pub fn new() -> Self {
        Self::default()
    }

    /// Enable ClamAV PUA detection (`--detect-pua`): load the `.??u` PUA
    /// databases and keep `PUA.*` signatures. Off by default. Must be set before
    /// loading any path.
    pub fn set_detect_pua(&mut self, on: bool) {
        self.detect_pua = on;
        self.engine.set_detect_pua(on);
    }

    /// Retained for API/CLI compatibility (`--clamav-compat`). The unofficial
    /// suffix is applied at scan/report time (gated on `ScanOptions::unofficial_suffix`),
    /// using per-signature provenance recorded at load regardless of this flag, so
    /// one database serves both modes. Exposed as a setter for API/CLI
    /// compatibility; it does not change what gets stored in the database.
    pub fn set_unofficial_suffix(&mut self, on: bool) {
        self.unofficial_suffix = on;
    }

    /// The most one database file may take, both as read and as a `.cvd`/`.cld`
    /// unpacks. [`DEFAULT_MAX_DATABASE_BYTES`] unless set; `u64::MAX` is no
    /// limit. Must be set before loading any path.
    pub fn set_max_database_bytes(&mut self, max: u64) {
        self.limits.max_tar_bytes = max;
        self.limits.max_total_bytes = max;
    }

    /// Load a path that is either a single db file/container or a directory.
    /// Directories are scanned **recursively**: db files at any depth are loaded
    /// (entries sorted for deterministic order). Hidden (`.`-prefixed)
    /// sub-directories are skipped (`.git`, caches, editor/backup dirs), so a
    /// nested feed layout loads fully without slurping unrelated files. Recursion
    /// follows symlinks but is depth-capped so a symlink cycle can't loop forever.
    /// Below `path`, a dangling link, a file or folder that cannot be opened and
    /// a folder past the cap do not fail the load: each is counted in
    /// [`Scanner::unsupported_count`] and named in [`Scanner::unread_files`].
    pub fn add_path(&mut self, path: &Path) -> Result<(), LoadError> {
        self.add_path_at(path, 0)
    }

    fn add_path_at(&mut self, path: &Path, depth: u32) -> Result<(), LoadError> {
        // A real db tree never nests this deep; the cap only exists to stop a
        // symlinked directory cycle from recursing without bound.
        const MAX_DEPTH: u32 = 64;
        if !path.is_dir() {
            return self.add_file(path);
        }
        if depth > MAX_DEPTH {
            self.engine
                .skip_unloadable("signature folder nested too deep", 1);
            self.unread
                .push(format!("{}: nested too deep", path.display()));
            return Ok(());
        }
        let listing = std::fs::read_dir(path).map_err(|e| LoadError::ReadDir {
            path: path.display().to_string(),
            source: e,
        })?;
        let mut entries = Vec::new();
        for entry in listing {
            match entry {
                Ok(e) => entries.push(e.path()),
                Err(e) => self.leave_out(path, &e),
            }
        }
        entries.sort();
        for p in entries {
            // Follows links, so a dangling one is an error here.
            let meta = match std::fs::metadata(&p) {
                Ok(m) => m,
                Err(e) => {
                    self.leave_out(&p, &e);
                    continue;
                }
            };
            let added = if meta.is_dir() {
                let hidden = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with('.'));
                if hidden {
                    Ok(())
                } else {
                    self.add_path_at(&p, depth + 1)
                }
            } else if meta.is_file() {
                self.add_file(&p)
            } else {
                Ok(())
            };
            // What cannot be opened is left out; what opens and is wrong
            // fails the load.
            match added {
                Err(LoadError::Io { source, .. } | LoadError::ReadDir { source, .. }) => {
                    self.leave_out(&p, &source)
                }
                other => other?,
            }
        }
        Ok(())
    }

    fn leave_out(&mut self, path: &Path, why: &std::io::Error) {
        self.engine
            .skip_unloadable("signature folder entry cannot be read", 1);
        self.unread.push(format!("{}: {why}", path.display()));
    }

    fn add_file(&mut self, path: &Path) -> Result<(), LoadError> {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        match ext.as_str() {
            e if CONTAINER_EXTENSIONS.contains(&e) => {
                // A `.cvd`/`.cld` is an official (signed) container: its members
                // keep their names verbatim (no `.UNOFFICIAL`).
                let data = read_capped(path, self.limits.max_total_bytes)?;
                self.take_part(name, &data);
                let (hdr, files) =
                    cvd::read_with_limits(&data, &self.limits).map_err(LoadError::Container)?;
                self.take_text(path, files.iter().map(|f| f.data.len() as u64).sum())?;
                // Track the newest container (highest version) so the daemon's
                // clamd-compatible VERSION reply can report the daily set's
                // version/build-time (what `clamdtop` displays as DBVER/DBTIME).
                if self
                    .db_version
                    .as_ref()
                    .is_none_or(|(v, _)| hdr.version > *v)
                {
                    self.db_version = Some((hdr.version, hdr.build_time.clone()));
                }
                for f in files {
                    self.add_named_text(&f.name, &String::from_utf8_lossy(&f.data), true);
                }
                Ok(())
            }
            e if SIGNATURE_EXTENSIONS.contains(&e) => {
                // A loose signature file is unofficial (not a signed container).
                let data = read_capped(path, self.limits.max_total_bytes)?;
                self.take_text(path, data.len() as u64)?;
                self.take_part(name, &data);
                self.add_named_text(name, &String::from_utf8_lossy(&data), false);
                Ok(())
            }
            // Skip anything else in a database directory (.cdiff/.sign/.info,
            // state files, etc.) without reading it past its magic.
            _ => {
                if self.prebuilt_skipped.is_none() && crate::database::is_database_file(path) {
                    self.prebuilt_skipped = Some(path.to_path_buf());
                }
                Ok(())
            }
        }
    }

    /// Route raw bytes from a CVD member by its name/extension. `official` is
    /// true for members of a signed `.cvd`/`.cld`.
    pub fn add_named_bytes(&mut self, name: &str, data: &[u8], official: bool) {
        self.take_part(name, data);
        // db members are text; lossy decode is fine for signature lines.
        let text = String::from_utf8_lossy(data);
        self.add_named_text(name, &text, official);
    }

    /// Count a file or member towards the database's fingerprint.
    fn take_part(&mut self, name: &str, data: &[u8]) {
        // Not a password file: `build` counts the passwords instead.
        if name
            .rsplit('.')
            .next()
            .is_some_and(|e| e.eq_ignore_ascii_case("pwdb"))
        {
            return;
        }
        let mut h = Sha256::new();
        h.update((name.len() as u64).to_le_bytes());
        h.update(name);
        h.update(data);
        self.parts.push(h.finalize().into());
    }

    fn add_named_text(&mut self, name: &str, text: &str, official: bool) {
        let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        // Provenance: a signature from any database that is NOT a signed
        // `.cvd`/`.cld` container is "unofficial"; ClamAV suffixes such
        // detections with `.UNOFFICIAL`.
        // We record this bit per signature, ALWAYS (independent of any compat
        // flag), and store the CLEAN name. The suffix is applied at report time
        // (see `crate::report_name`), gated on `ScanOptions::unofficial_suffix`, so a single
        // database serves both compat and non-compat scans.
        let unofficial = !official;
        // The `.??u` databases (`.ndu`/`.ldu`/`.hdu`/`.hsu`/`.mdu`/`.msu`) are
        // ClamAV's PUA signature sets, loaded only with `DetectPUA`. Skip them by
        // default so exav doesn't flag PUA (including hash-based PUA, which has no
        // `PUA.` name gate) on a default config.
        if !self.detect_pua && matches!(ext.as_str(), "ndu" | "ldu" | "hdu" | "hsu" | "mdu" | "msu")
        {
            return;
        }
        match ext.as_str() {
            // `.ndb`/`.ndu` (unpacked-content variant share the format).
            "ndb" | "ndu" => self.engine.add_ndb(text, unofficial),
            // Literal `Name=HEX` signatures.
            "db" => {
                let (pats, skipped) = crate::patterns::parse_simple(text);
                self.engine
                    .skip_unloadable("db line not Name=plain hex", skipped);
                for (name, bytes) in pats {
                    if name.starts_with("PUA.") && !self.detect_pua {
                        continue;
                    }
                    self.engine.add_literal_prov(&name, &bytes, unofficial);
                }
            }
            // A line of these that does not parse is counted as an unsupported
            // signature, as a `.db` line is.
            "hdb" | "hsb" | "hdu" | "hsu" => {
                let n = self.hashes.extend_from_text_prov(text, unofficial);
                self.engine.skip_unloadable("hash line does not parse", n);
            }
            "mdb" | "mdu" | "msb" | "msu" => {
                let n = self.sections.extend_from_text_prov(text, unofficial);
                self.engine
                    .skip_unloadable("section hash line does not parse", n);
            }
            "fdb" => {
                let n = self.fuzzy.extend_from_text(text);
                self.engine.skip_unloadable("fdb line does not parse", n);
            }
            "imp" => {
                let n = self.fuzzy.extend_imp(text);
                self.engine.skip_unloadable("imp line does not parse", n);
            }
            "cdb" => {
                let n = self.cdb.extend_from_text_prov(text, unofficial);
                self.engine.skip_unloadable("cdb line does not parse", n);
            }
            // File-type magic: applied as a fallback when content detection is
            // inconclusive (never overrides native typing).
            "ftm" => {
                let n = self.ftm.extend_from_text(text);
                self.engine.skip_unloadable("ftm line does not parse", n);
            }
            // Phishing databases: `.pdb`/`.gdb` domain-list (`H:host` monitored
            // brands) and `.wdb` allow-list (`M:`/`X:` legitimate real/display
            // pairs). Fed to the phishing heuristic (`--alert-phishing`) for
            // brand scoping and false-positive suppression.
            #[cfg(feature = "phishing")]
            "pdb" | "gdb" | "wdb" => {
                for (kind, n) in self.phishing.add_text(ext.as_str(), text) {
                    let reason = match kind.as_str() {
                        "" => format!("{name}: phishing line with no kind not supported"),
                        k => format!("{name}: phishing `{k}:` line not supported"),
                    };
                    self.engine.skip_unloadable(reason, n);
                }
            }
            #[cfg(not(feature = "phishing"))]
            "pdb" | "gdb" | "wdb" => {}
            // Authenticode-cert database (`.crb`): block-list of signer certs.
            // We match on the certificate identity (subject-hash + serial). RSA
            // signature *verification* remains out of scope (would reintroduce the
            // excluded `rsa` crate, see docs/DEPENDENCIES.md).
            "crb" => {
                let n = self.crb.parse_into(text);
                self.engine.skip_unloadable("crb line does not parse", n);
            }
            "yar" | "yara" => self.yara.extend_from_file(name, text, unofficial),
            // Whole-file hash allowlist (clears a detection).
            "fp" | "sfp" => {
                let n = self.allow.extend_from_text(text);
                self.engine.skip_unloadable("fp line does not parse", n);
            }
            // Signature-name ignore lists. `.ign` is `db:line:name`, `.ign2`
            // is just the name; the trailing `:`-field is the name in both.
            "ign" | "ign2" => {
                for line in text.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    if let Some(name) = line.rsplit(':').next() {
                        self.ignored.insert(name.to_string());
                    }
                }
            }
            "ldb" | "ldu" => {
                self.engine.add_ldb(text, unofficial);
            }
            // PE-icon perceptual-hash signatures (`daily.idb`, `main.idb`):
            // referenced by `IconGroup1/2`-constrained logical sigs.
            "idb" => {
                let n = self.icons.extend_from_text(text);
                self.engine.skip_unloadable("idb line does not parse", n);
            }
            // ClamAV password database: each line is
            // `SignatureName;TargetDescriptionBlock;PWStorageType;Password`
            // (PWStorageType 0 = cleartext, 1 = hex-encoded). We use only the
            // password value as a candidate for archive decryption; the
            // signature-name / target-description scoping is not yet applied
            // (every loaded password is tried against every encrypted member).
            "pwdb" => parse_pwdb_into(text, &mut self.passwords),
            // Bytecode programs: keep the raw text of those that parse, for
            // build(); one that does not is counted unsupported.
            "cbc" if crate::bytecode::parse(text).is_ok() => {
                self.bytecode_sources.push(text.to_string());
            }
            "cbc" => self
                .engine
                .skip_unloadable("bytecode program does not parse", 1),
            _ => {}
        }
    }

    /// Build the final database. The EICAR test signature is always added, so
    /// the engine has at least that one.
    pub fn build(mut self) -> Result<Scanner, LoadError> {
        self.engine.add_literal("Eicar-Test-Signature", eicar());

        // Sort + intern the hash tables BEFORE building the signature index:
        // finalize collapses millions of per-entry strings into one buffer, so
        // that transient doesn't coexist with the build's peak.
        let mut hashes = self.hashes;
        let mut sections = self.sections;
        let mut allow = self.allow;
        // The three share nothing: two threads sort them.
        crate::database::alongside(
            || {
                hashes.finalize();
                allow.finalize();
            },
            || sections.finalize(),
        );
        // Compile YARA rules now (slow for large rulesets) so the result is
        // stored in the database and scans don't recompile on first use.
        self.yara.finalize();

        // Bytecode triggers join the engine, to be matched in the same sweep.
        let bytecode = crate::bytecode::runtime::BytecodeRuntime::from_sources(
            self.bytecode_sources,
            &mut self.engine,
        );
        let engine = self.engine.build();

        // Sorted, so that the order the files were read in does not matter.
        let mut parts = self.parts;
        parts.sort_unstable();
        let mut fingerprint = Sha256::new();
        fingerprint.update([u8::from(self.detect_pua)]);
        fingerprint.update((self.passwords.len() as u64).to_le_bytes());
        for part in &parts {
            fingerprint.update(part);
        }

        Ok(Scanner {
            fingerprint: fingerprint.finalize().into(),
            engine,
            hashes,
            sections,
            fuzzy: self.fuzzy,
            cdb: self.cdb,
            yara: self.yara,
            allow,
            ignored: self.ignored,
            bytecode,
            model: Box::new(HeuristicModel),
            ml_threshold: 0.85,
            ftm: self.ftm,
            icons: self.icons,
            crb: self.crb,
            passwords: self.passwords,
            db_version: self.db_version,
            unread: self.unread,
            #[cfg(feature = "phishing")]
            phishing: self.phishing,
        })
    }
}

/// Parse a ClamAV `.pwdb` password database into `out`. Each non-comment line is
/// `SignatureName;TargetDescriptionBlock;PWStorageType;Password`, where
/// `PWStorageType` is `0` (cleartext) or `1` (hex-encoded). Malformed lines and
/// undecodable hex are skipped (best-effort; a bad line never aborts the load).
/// Duplicates are de-duplicated, preserving first-seen order.
fn parse_pwdb_into(text: &str, out: &mut Vec<String>) {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Split into at most 4 fields; the password may itself contain ';' only
        // in the cleartext case, but ClamAV's format treats the 4th field as the
        // remainder, so `splitn(4, ';')` keeps a `;` inside a cleartext password.
        let mut it = line.splitn(4, ';');
        let (_name, _target, storage, pw) = match (it.next(), it.next(), it.next(), it.next()) {
            (Some(a), Some(b), Some(c), Some(d)) => (a, b, c, d),
            _ => continue,
        };
        let password = match storage.trim() {
            "0" => pw.to_string(),
            "1" => match hex_decode(pw.trim()) {
                Some(bytes) => match String::from_utf8(bytes) {
                    Ok(s) => s,
                    Err(_) => continue, // non-UTF8 password: skip (we try &str)
                },
                None => continue,
            },
            _ => continue,
        };
        if !password.is_empty() && !out.contains(&password) {
            out.push(password);
        }
    }
}

/// Decode an even-length ASCII hex string to bytes; `None` on any non-hex digit
/// or odd length.
fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    let nib = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut i = 0;
    while i < b.len() {
        out.push((nib(b[i])? << 4) | nib(b[i + 1])?);
        i += 2;
    }
    Some(out)
}

/// Load a database from a file/dir path (convenience). A prebuilt exav database
/// file (see [`crate::database`]) is detected by its magic tag and loaded
/// directly, skipping signature parsing and the index build.
pub fn load(path: &Path) -> Result<Scanner, LoadError> {
    load_with_pua(path, false)
}

/// As [`load`], with control over ClamAV PUA detection. A prebuilt database already
/// reflects the PUA choice made when it was built, so `detect_pua` only affects
/// loading a raw db file/dir/CVD.
pub fn load_with_pua(path: &Path, detect_pua: bool) -> Result<Scanner, LoadError> {
    load_with_options(path, detect_pua, false)
}

/// As [`load`], with control over PUA detection. `unofficial_suffix` is kept for
/// API compatibility and changes nothing loaded: the `.UNOFFICIAL` suffix is
/// applied at report time from `ScanOptions::unofficial_suffix`. A prebuilt
/// database already reflects the PUA choice made when it was built, so
/// `detect_pua` only affects loading a raw db file/dir/CVD.
pub fn load_with_options(
    path: &Path,
    detect_pua: bool,
    unofficial_suffix: bool,
) -> Result<Scanner, LoadError> {
    let max = DEFAULT_MAX_DATABASE_BYTES;
    load_with_limits(path, detect_pua, unofficial_suffix, max)
}

/// As [`load_with_options`], with `max_database_bytes` as
/// [`Builder::set_max_database_bytes`] takes it. A prebuilt database is not
/// bounded by it.
pub fn load_with_limits(
    path: &Path,
    detect_pua: bool,
    unofficial_suffix: bool,
    max_database_bytes: u64,
) -> Result<Scanner, LoadError> {
    if path.is_file() && crate::database::is_database_file(path) {
        return crate::database::load(path).map_err(|e| LoadError::Database {
            path: path.display().to_string(),
            source: e,
        });
    }
    // A mistyped path would otherwise load nothing and return the built-in
    // baseline, a scanner that finds nothing but the test string.
    if !path.exists() {
        return Err(LoadError::Io {
            path: path.display().to_string(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "no such file or directory"),
        });
    }
    let mut builder = Builder::new();
    builder.set_detect_pua(detect_pua);
    builder.set_unofficial_suffix(unofficial_suffix);
    builder.set_max_database_bytes(max_database_bytes);
    builder.add_path(path)?;
    let prebuilt = builder.prebuilt_skipped.take();
    let scanner = builder.build()?;
    match prebuilt {
        Some(db) if scanner.signature_count() <= Scanner::builtin().signature_count() => {
            Err(LoadError::Io {
                path: db.display().to_string(),
                source: std::io::Error::other(
                    "a prebuilt database loads by its own path, not from the directory \
                     holding it",
                ),
            })
        }
        _ => Ok(scanner),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// The predicate anything writing into a signature directory asks, and the
    /// arms of `add_file`, are the same two lists.
    ///
    /// They have to be, because a file this says yes to and the loader skips is
    /// invisible: it is fetched, reported as updated, and never becomes a
    /// signature. The directory is also a working area (`.cdiff`, `.sign`,
    /// `.info` and updater state live beside the databases), so "skip what I do
    /// not know" is right, and the answer to which is which can only be in one
    /// place.
    #[test]
    fn the_loadable_extensions_are_the_ones_the_loader_routes() {
        for name in [
            "main.cvd",
            "daily.cld",
            "custom.ndb",
            "hashes.hsb",
            "rules.yar",
            "list.ign2",
            "pw.pwdb",
            "MAIN.CVD",
        ] {
            assert!(loads_by_extension(name), "{name} is a database");
        }
        // A working directory's own files, and the shapes a URL lands on when it
        // is named after an endpoint rather than a file.
        for name in [
            "daily.cdiff",
            "daily.cvd.sign",
            "freshclam.dat",
            "get.php",
            "download",
            "feed.txt",
            "",
        ] {
            assert!(!loads_by_extension(name), "{name} is not a database");
        }
    }

    /// A path that loads nothing is an error, not the built-in baseline: a
    /// typo, or a directory whose only database is a prebuilt one (which loads
    /// by its own path).
    #[test]
    #[cfg_attr(
        target_family = "wasm",
        ignore = "host filesystem/tempdir unavailable under WASI"
    )]
    fn a_path_that_loads_nothing_is_an_error() {
        let dir = std::env::temp_dir().join(format!("exav-loader-empty-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(load(&dir.join("no-such-dir")).is_err());

        let mut b = Builder::new();
        b.add_named_bytes("x.ndb", b"Test.X:0:*:4142434445464748\n", false);
        let db = dir.join("x.exavdb");
        crate::database::save(&b.build().unwrap(), &db).unwrap();
        let err = load(&dir).map(|_| ()).unwrap_err();
        assert!(err.to_string().contains("x.exavdb"), "{err}");
        // The file itself loads, and beside real signatures it is only skipped.
        assert!(load(&db).is_ok());
        std::fs::write(dir.join("y.ndb"), "Test.Y:0:*:4142434445464749\n").unwrap();
        assert!(load(&dir).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `.msu` is ClamAV's PUA section-hash set, loaded like `.msb` and, like
    /// every `.??u` set, only when PUA detection is on.
    /// The tables address their text with `u32`: files past that much text in
    /// all are refused, not loaded into tables whose offsets would wrap.
    #[test]
    #[cfg_attr(
        target_family = "wasm",
        ignore = "host filesystem/tempdir unavailable under WASI"
    )]
    fn signature_text_past_u32_in_all_is_refused() {
        let dir = std::env::temp_dir().join(format!("exav-loader-total-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("a.ndb");
        std::fs::write(&file, b"Test.X:0:*:4142434445464748\n").unwrap();
        let mut b = Builder::new();
        b.loaded = MAX_TOTAL_TEXT - 100;
        assert!(b.add_path(&file).is_ok());
        b.loaded = MAX_TOTAL_TEXT - 10;
        assert!(matches!(b.add_path(&file), Err(LoadError::TooLarge { .. })));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn msu_loads_as_pua_section_hashes() {
        let line = b"4096:d41d8cd98f00b204e9800998ecf8427e:PUA.Test.Section\n";
        let count = |pua: bool| {
            let mut b = Builder::new();
            b.set_detect_pua(pua);
            b.add_named_bytes("x.msu", line, false);
            b.build().unwrap().signature_count()
        };
        assert!(loads_by_extension("x.msu"));
        assert_eq!(count(true), count(false) + 1);
    }

    #[test]
    fn parses_pwdb_cleartext_and_hex() {
        // "secret" = 736563726574 in hex.
        let text = "\
# comment\n\
Sig.A;Engine:81-255,Target:0;0;cleartext-pw\n\
Sig.B;Engine:81-255,Target:0;1;736563726574\n\
malformed-line-no-fields\n\
Sig.C;td;0;cleartext-pw\n"; // duplicate password de-duped
        let mut out = Vec::new();
        parse_pwdb_into(text, &mut out);
        assert_eq!(out, vec!["cleartext-pw".to_string(), "secret".to_string()]);
    }

    #[test]
    #[cfg_attr(
        target_family = "wasm",
        ignore = "host filesystem/tempdir unavailable under WASI"
    )]
    fn pwdb_loaded_into_database_pool() {
        let dir = crate::tmpfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("p.pwdb"),
            "Sig;Engine:81-255,Target:0;0;hunter2\n",
        )
        .unwrap();
        // Need at least one real signature db so the loader builds.
        std::fs::write(dir.path().join("a.ndb"), "Sig.A:0:*:6d616c77617265\n").unwrap();
        let db = load(dir.path()).unwrap();
        assert_eq!(db.passwords, vec!["hunter2".to_string()]);
    }

    /// The lines of a `.pdb`/`.gdb` database that are not `H:` ones are counted
    /// by kind; comments, blank lines and `H:` lines are not.
    #[cfg(feature = "phishing")]
    #[test]
    fn skipped_phishing_lines_are_counted_by_kind() {
        let mut b = Builder::new();
        b.add_named_bytes(
            "x.pdb",
            b"# note\n\nH:example.com\nR:a\nR:b\nQ:c\nstray\n",
            false,
        );
        b.add_named_bytes("y.gdb", b"H:example.org\n", false);
        assert_eq!(
            b.engine.unsupported_reasons(),
            vec![
                ("x.pdb: phishing `R:` line not supported", 2),
                ("x.pdb: phishing `Q:` line not supported", 1),
                ("x.pdb: phishing line with no kind not supported", 1),
            ]
        );
        assert_eq!(b.engine.unsupported(), 4);
    }

    /// A `.db` line that does not parse is skipped and counted on its own, and
    /// the file's other signatures still load. A `.cbc` program that does not
    /// parse is counted too.
    #[test]
    fn an_unloadable_db_line_or_cbc_program_is_counted() {
        let mut b = Builder::new();
        b.add_named_bytes(
            "x.db",
            b"Test.Good=6d616c776172652d676f6f64\nTest.Wild=6d61??6c\nno separator\n",
            false,
        );
        b.add_named_bytes("y.cbc", b"not a bytecode program\n", false);
        let db = b.build().unwrap();
        assert_eq!(db.unsupported_count(), 3);
        let report = crate::analyze(&db, b"xx malware-good xx", &crate::ScanOptions::default());
        assert!(
            matches!(&report.verdict, crate::Verdict::Infected { signature, .. } if signature == "Test.Good"),
            "{:?}",
            report.verdict
        );
    }

    /// A line of a hash, section hash, fuzzy, import hash, container, icon
    /// or file type database that does not parse is counted, one each, and the
    /// good lines beside it still load.
    #[test]
    fn an_unloadable_hash_database_line_is_counted() {
        let body = b"the object a hash signature names";
        let md5 = crate::hashes::digests_of(body).md5_hex();
        let mut b = Builder::new();
        b.add_named_bytes(
            "a.hdb",
            format!("{md5}:*:Test.Hash\n{md5}\nzz:1:Bad.Hex\n").as_bytes(),
            false,
        );
        b.add_named_bytes(
            "b.mdb",
            format!("1:{md5}:Test.Sect\nnot-a-size:{md5}:X\n").as_bytes(),
            false,
        );
        b.add_named_bytes(
            "c.fdb",
            b"imphash:abcd:Fam.A\ntlsh:not-a-digest:Fam.B\nnothing:x\n",
            false,
        );
        b.add_named_bytes("d.imp", b"abcd:*:Imp.A\nabcd:big:Imp.B\nabcd\n", false);
        b.add_named_bytes("e.cdb", b"too:few:fields\n", false);
        b.add_named_bytes("f.idb", b"one:field:short\n", false);
        b.add_named_bytes(
            "g.ftm",
            b"0:x:4d5a:Name:CL_TYPE_ANY:CL_TYPE_MSEXE\n1:0:4d5a:Kept:CL_TYPE_ANY:CL_TYPE_MSEXE\n",
            false,
        );
        b.add_named_bytes("h.ndb", b"Sig.A:0:*:6d616c77617265\n", false);
        let db = b.build().unwrap();
        // hdb 2, mdb 1, fdb 2, imp 2, cdb 1, idb 1, ftm 1 (the type 1 line is
        // skipped on purpose and not counted).
        assert_eq!(db.unsupported_count(), 10);
        let report = crate::analyze(&db, body, &crate::ScanOptions::default());
        assert!(
            matches!(&report.verdict, crate::Verdict::Infected { signature, .. } if signature == "Test.Hash"),
            "{:?}",
            report.verdict
        );
    }

    #[test]
    #[cfg_attr(
        target_family = "wasm",
        ignore = "host filesystem/tempdir unavailable under WASI"
    )]
    fn the_fingerprint_follows_the_files_not_their_order_or_folder() {
        let of = |files: &[(&str, &str)]| {
            let mut b = Builder::new();
            for (name, text) in files {
                b.add_named_bytes(name, text.as_bytes(), false);
            }
            *b.build().unwrap().fingerprint()
        };
        let a = ("a.ndb", "Sig.A:0:*:deadbeef\n");
        let b = ("b.ndb", "Sig.B:0:*:cafebabe\n");
        assert_eq!(of(&[a, b]), of(&[b, a]));
        // An edited line, the same number of signatures.
        assert_ne!(of(&[a, b]), of(&[a, ("b.ndb", "Sig.B:0:*:cafebabf\n")]));

        // Of the passwords, the number only, from a database file too.
        let pw = |text| of(&[a, ("p.pwdb", text)]);
        assert_eq!(
            pw("P;Engine:81-255;0;hunter2\n"),
            pw("P;Engine:81-255;0;x\n")
        );
        assert_ne!(pw("P;Engine:81-255;0;hunter2\n"), of(&[a]));
        let saved = |password: &str| {
            let mut builder = Builder::new();
            builder.add_named_bytes(a.0, a.1.as_bytes(), false);
            let text = format!("P;Engine:81-255;0;{password}\n");
            builder.add_named_bytes("p.pwdb", text.as_bytes(), false);
            let dir = crate::tmpfile::TempDir::new().unwrap();
            let path = dir.path().join("db");
            crate::database::save(&builder.build().unwrap(), &path).unwrap();
            let loaded = crate::database::load(&path).unwrap();
            assert_eq!(loaded.passwords, [password]);
            let read = crate::database::read(&std::fs::read(&path).unwrap()[..]).unwrap();
            assert_eq!(read.fingerprint(), loaded.fingerprint());
            *loaded.fingerprint()
        };
        assert_eq!(saved("hunter2"), saved("x"));

        let dir = |name: &str| {
            let dir = crate::tmpfile::TempDir::new().unwrap();
            std::fs::write(dir.path().join(name), a.1).unwrap();
            *load(dir.path()).unwrap().fingerprint()
        };
        assert_eq!(dir("a.ndb"), of(&[a]));
    }

    #[test]
    #[cfg_attr(
        target_family = "wasm",
        ignore = "host filesystem/tempdir unavailable under WASI"
    )]
    fn loads_mixed_dir() {
        let dir = crate::tmpfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("a.ndb"),
            "Sig.A:0:*:deadbeef\nSig.W:0:*:de*ad\n",
        )
        .unwrap();
        let d = crate::hashes::digests_of(b"x");
        std::fs::write(
            dir.path().join("b.hdb"),
            format!("{}:*:Sig.H\n", d.md5_hex()),
        )
        .unwrap();
        let mut f = std::fs::File::create(dir.path().join("c.fdb")).unwrap();
        writeln!(f, "imphash:abcd:Sig.F").unwrap();

        let db = load(dir.path()).unwrap();
        assert!(!db.engine.is_empty());
        // "de*ad" has no >=2-byte literal anchor -> counted unsupported.
        assert_eq!(db.unsupported_count(), 1);
        assert!(!db.hashes.is_empty());
        assert!(!db.fuzzy.is_empty());
    }

    #[test]
    #[cfg_attr(
        target_family = "wasm",
        ignore = "host filesystem/tempdir unavailable under WASI"
    )]
    fn loads_dir_recursively_but_skips_hidden() {
        // Differential (robust to how many internal entries one .ndb sig yields):
        // build the same tree with/without a nested and a hidden sub-dir and
        // compare the loaded signature counts.
        let build = |nested: bool, hidden: bool| -> usize {
            let dir = crate::tmpfile::TempDir::new().unwrap();
            std::fs::write(dir.path().join("top.ndb"), "Sig.Top:0:*:6d616c6f6e65\n").unwrap();
            if nested {
                let sub = dir.path().join("feeds").join("securiteinfo");
                std::fs::create_dir_all(&sub).unwrap();
                std::fs::write(sub.join("nested.ndb"), "Sig.Nested:0:*:6d616c74776f\n").unwrap();
            }
            if hidden {
                let h = dir.path().join(".git");
                std::fs::create_dir(&h).unwrap();
                std::fs::write(h.join("stray.ndb"), "Sig.Hidden:0:*:6d616c7468726565\n").unwrap();
            }
            load(dir.path()).unwrap().signature_count()
        };
        let top_only = build(false, false);
        let with_nested = build(true, false);
        let with_hidden = build(true, true);

        assert!(
            with_nested > top_only,
            "a nested sub-directory's signatures must be loaded (recursion): {top_only} -> {with_nested}"
        );
        assert_eq!(
            with_hidden, with_nested,
            "a hidden (`.`-prefixed) sub-directory must be skipped, not loaded"
        );
    }

    /// A false-positive or certificate line that does not parse is counted; one
    /// for engines of other levels, a comment and a blank line are not.
    #[test]
    fn an_unloadable_fp_or_crb_line_is_counted() {
        let mut b = Builder::new();
        let hash = "0123456789abcdef0123456789abcdef";
        b.add_named_bytes(
            "x.fp",
            format!("# note\n\n{hash}:5:Good\n{hash}:5:Later:9999\nnothing\n").as_bytes(),
            false,
        );
        b.add_named_bytes("x.crb", b"# note\n\nnothing\n", false);
        assert_eq!(
            b.engine.unsupported_reasons(),
            vec![
                ("crb line does not parse", 1),
                ("fp line does not parse", 1)
            ]
        );
    }

    /// The file system refuses a dangling link's metadata, and the folder past
    /// the depth cap is not listed: both are counted, neither fails the load.
    #[cfg(unix)]
    #[test]
    fn what_a_signature_folder_does_not_give_is_counted() {
        let dir = crate::tmpfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("a.ndb"), "Sig.A:0:*:6d616c6f6e65\n").unwrap();
        std::os::unix::fs::symlink("gone.ndb", dir.path().join("b.ndb")).unwrap();
        let mut deep = dir.path().to_path_buf();
        for _ in 0..65 {
            deep.push("d");
        }
        std::fs::create_dir_all(&deep).unwrap();
        let mut b = Builder::new();
        b.add_path(dir.path()).unwrap();
        assert_eq!(
            b.engine.unsupported_reasons(),
            vec![
                ("signature folder entry cannot be read", 1),
                ("signature folder nested too deep", 1),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_cannot_be_opened_is_left_out_and_named() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::tmpfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("a.ndb"), "Sig.A:0:*:6d616c6f6e65\n").unwrap();
        let locked = dir.path().join("b.ndb");
        std::fs::write(&locked, "Sig.B:0:*:6d616c74776f\n").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        if File::open(&locked).is_ok() {
            return; // run as root: nothing is closed to it
        }
        let db = load(dir.path()).unwrap();
        assert_eq!(db.unsupported_count(), 1);
        let [line] = db.unread_files() else {
            panic!("{:?}", db.unread_files());
        };
        assert!(
            line.starts_with(&format!("{}: ", locked.display())),
            "{line}"
        );
        // Named by itself, it is what was asked for: an error.
        assert!(load(&locked).is_err());
    }

    #[test]
    #[cfg_attr(
        target_family = "wasm",
        ignore = "host filesystem/tempdir unavailable under WASI"
    )]
    fn loose_ndb_stores_clean_name_with_provenance() {
        use crate::filetype::FileType;
        let dir = crate::tmpfile::TempDir::new().unwrap();
        // 6d616c77617265 = "malware". A loose `.ndb` is unofficial.
        std::fs::write(dir.path().join("a.ndb"), "Demo.Loose:0:*:6d616c77617265\n").unwrap();
        let db = load(dir.path()).unwrap();
        // The engine stores the CLEAN name plus an `unofficial=true` provenance
        // bit; the `.UNOFFICIAL` suffix is NEVER baked into the name.
        assert_eq!(
            db.engine.scan(b"xx malware xx", FileType::Unknown),
            Some(("Demo.Loose".to_string(), 3, true))
        );
    }

    /// (a) non-compat reports the clean name; (b) a compat scan of the SAME
    /// loaded DB reports `name.UNOFFICIAL`. One database serves both.
    #[test]
    #[cfg_attr(
        target_family = "wasm",
        ignore = "host filesystem/tempdir unavailable under WASI"
    )]
    fn report_time_suffix_from_one_db() {
        use crate::{ScanOptions, Verdict, analyze};
        let dir = crate::tmpfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("a.ndb"), "Demo.Loose:0:*:6d616c77617265\n").unwrap();
        let db = load(dir.path()).unwrap();
        let data = b"xx malware xx";

        let clean = match analyze(&db, data, &ScanOptions::default()).verdict {
            Verdict::Infected { signature, .. } => signature,
            other => panic!("expected detection, got {other:?}"),
        };
        assert_eq!(clean, "Demo.Loose");

        let compat = ScanOptions {
            restrict_extractors: true,
            unofficial_suffix: true,
            ..ScanOptions::default()
        };
        let suffixed = match analyze(&db, data, &compat).verdict {
            Verdict::Infected { signature, .. } => signature,
            other => panic!("expected detection, got {other:?}"),
        };
        assert_eq!(suffixed, "Demo.Loose.UNOFFICIAL");
    }

    /// (c) an official `.cvd` signature is NEVER suffixed, even in compat, while a
    /// loose sig loaded alongside it IS. This proves per-signature provenance for a
    /// mixed source.
    #[test]
    fn official_cvd_never_suffixed_mixed_source() {
        use crate::{ScanOptions, Verdict, analyze};
        let mut builder = Builder::new();
        // Official member (as if from a `.cvd`): 6f6666696369616c = "official".
        builder.add_named_text("main.ndb", "Demo.Official:0:*:6f6666696369616c\n", true);
        // Loose unofficial member in the same matcher.
        builder.add_named_text("extra.ndb", "Demo.Loose:0:*:6d616c77617265\n", false);
        let db = builder.build().unwrap();

        let compat = ScanOptions {
            restrict_extractors: true,
            unofficial_suffix: true,
            ..ScanOptions::default()
        };

        let official = match analyze(&db, b"-- official --", &compat).verdict {
            Verdict::Infected { signature, .. } => signature,
            other => panic!("expected detection, got {other:?}"),
        };
        assert_eq!(
            official, "Demo.Official",
            "official sig must not be suffixed"
        );

        let loose = match analyze(&db, b"-- malware --", &compat).verdict {
            Verdict::Infected { signature, .. } => signature,
            other => panic!("expected detection, got {other:?}"),
        };
        assert_eq!(loose, "Demo.Loose.UNOFFICIAL");
    }

    /// (d) a compat `.ign2` naming the SUFFIXED detection still suppresses it
    /// (the suffix is applied before suppression).
    #[test]
    #[cfg_attr(
        target_family = "wasm",
        ignore = "host filesystem/tempdir unavailable under WASI"
    )]
    fn ign_suppresses_suffixed_name_in_compat() {
        use crate::{ScanOptions, Verdict, analyze};
        let dir = crate::tmpfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("a.ndb"), "Demo.Loose:0:*:6d616c77617265\n").unwrap();
        // A real-world compat `.ign2` names the suffixed detection.
        std::fs::write(dir.path().join("b.ign2"), "Demo.Loose.UNOFFICIAL\n").unwrap();
        let db = load(dir.path()).unwrap();
        let data = b"xx malware xx";

        let compat = ScanOptions {
            restrict_extractors: true,
            unofficial_suffix: true,
            ..ScanOptions::default()
        };
        // In compat the detection name is suffixed and matches the ign entry.
        assert_eq!(analyze(&db, data, &compat).verdict, Verdict::Clean);
        // In non-compat the detection is the clean `Demo.Loose`, which the
        // suffixed ign entry does NOT name, so it still fires.
        assert!(matches!(
            analyze(&db, data, &ScanOptions::default()).verdict,
            Verdict::Infected { .. }
        ));
    }

    /// A `.db` signature is matched by an ordinary scan.
    #[test]
    #[cfg_attr(
        target_family = "wasm",
        ignore = "host filesystem/tempdir unavailable under WASI"
    )]
    fn a_db_signature_matches_in_memory() {
        use crate::{ScanOptions, Verdict, analyze};
        let dir = crate::tmpfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("x.db"), "Test.Db=6576696c31706179\n").unwrap();
        let db = load(dir.path()).unwrap();
        match analyze(&db, b"aaa evil1pay bbb", &ScanOptions::default()).verdict {
            Verdict::Infected { signature, .. } => assert_eq!(signature, "Test.Db"),
            other => panic!("expected the .db signature, got {other:?}"),
        }
    }

    /// `PUA.*` stays off unless asked for.
    #[test]
    #[cfg_attr(
        target_family = "wasm",
        ignore = "host filesystem/tempdir unavailable under WASI"
    )]
    fn pua_literals_stay_off_by_default() {
        use crate::{ScanOptions, Verdict, analyze};
        let scan = |db: &Scanner, data: &[u8]| analyze(db, data, &ScanOptions::default());
        let dir = crate::tmpfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("p.ndb"),
            "PUA.Test.X:0:*:70756170756170756170\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("a.ndb"), "Demo.X:0:*:6e6f7065\n").unwrap();
        let data = b"xx puapuapuap xx";
        let db = load(dir.path()).unwrap();
        assert_eq!(scan(&db, data).verdict, Verdict::Clean);

        let mut b = Builder::new();
        b.set_detect_pua(true);
        b.add_path(dir.path()).unwrap();
        let pua = b.build().unwrap();
        assert!(matches!(scan(&pua, data).verdict, Verdict::Infected { .. }));
    }

    /// PUA signatures, `.ndb` and `.db` alike, stay off by default however
    /// the file is scanned, its bytes in memory, through a reader or from a
    /// path, and as a stored zip member; on with `--detect pua`.
    #[test]
    #[cfg(any(feature = "zip", feature = "all-formats"))]
    #[cfg_attr(
        target_family = "wasm",
        ignore = "host filesystem/tempdir unavailable under WASI"
    )]
    fn pua_signatures_stay_off_on_every_scan_path() {
        use crate::{ScanOptions, Verdict, analyze, scan_path, scan_seekable};
        use std::io::Write;
        let dir = crate::tmpfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("p.ndb"),
            "PUA.Test.Ndb:0:*:70756170756170756170\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("p.db"),
            "PUA.Test.Db=6d79706f74656e7469616c\n",
        )
        .unwrap();
        let mut zip = exav_unpack::zip_write::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        zip.start_file(
            "m.txt",
            exav_unpack::zip_write::FileOptions::default()
                .method(exav_unpack::zip_write::Method::Stored),
        )
        .unwrap();
        zip.write_all(b"xx puapuapuap and mypotential xx").unwrap();
        let zip = zip.finish().unwrap().into_inner();
        let files = dir.path().join("files");
        std::fs::create_dir(&files).unwrap();
        let mut inputs = Vec::new();
        for (name, data) in [
            ("ndb.txt", b"xx puapuapuap xx".to_vec()),
            ("db.txt", b"xx mypotential xx".to_vec()),
            ("m.zip", zip),
        ] {
            std::fs::write(files.join(name), &data).unwrap();
            inputs.push((files.join(name), data));
        }
        let verdicts = |db: &Scanner| -> Vec<(String, Verdict)> {
            let opts = ScanOptions::default();
            let mut v = Vec::new();
            for (path, data) in &inputs {
                let n = path.display().to_string();
                v.push((format!("{n} in memory"), analyze(db, data, &opts).verdict));
                let r = scan_seekable(db, std::io::Cursor::new(data), data.len() as u64, &opts);
                v.push((format!("{n} read"), r.unwrap().verdict));
                v.push((
                    format!("{n} path"),
                    scan_path(db, path, &opts).unwrap().verdict,
                ));
            }
            v
        };
        let sigs = |pua: bool| {
            let mut b = Builder::new();
            b.set_detect_pua(pua);
            b.add_path(&dir.path().join("p.ndb")).unwrap();
            b.add_path(&dir.path().join("p.db")).unwrap();
            b.build().unwrap()
        };
        for (what, v) in verdicts(&sigs(false)) {
            assert_eq!(v, Verdict::Clean, "{what}");
        }
        for (what, v) in verdicts(&sigs(true)) {
            assert!(matches!(v, Verdict::Infected { .. }), "{what}: {v:?}");
        }
    }

    /// A literal `.ndb` signature is counted once.
    #[test]
    #[cfg_attr(
        target_family = "wasm",
        ignore = "host filesystem/tempdir unavailable under WASI"
    )]
    fn a_literal_signature_is_counted_once() {
        let dir = crate::tmpfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("a.ndb"), "Demo.X:0:*:6e6f7065\n").unwrap();
        let db = load(dir.path()).unwrap();
        // It and the always-present EICAR test signature.
        assert_eq!(db.signature_count(), 2);
    }
}
