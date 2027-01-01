//! exav CLI: the scanner, the client, and the listeners.
//!
//! Exit codes and output match clamscan (0 = clean, 1 = found, 2 = error;
//! `PATH: Signature FOUND` / `PATH: OK`), so a script reading either keeps
//! working. The *flags* are exav's own: one clamscan has and exav does not
//! stops the run rather than being swallowed, so a migrated command line never
//! scans under settings nobody asked for.
//!
//! `-` reads stdin, so input can be streamed, e.g. `aws s3 cp s3://… - | exav -`.
//! Unlike clamscan, the size bounds accept values above 2 GB, and a file that
//! can't be fully scanned is reported `LIMITS-EXCEEDED`, not `OK`.
//!
//! # `unsafe`
//!
//! This is the one crate in the workspace without `#![forbid(unsafe_code)]`.
//! [`daemon`] accounts for nearly all of it: the prefork pool is `fork`,
//! `waitpid`, `setrlimit`, `sigaction`, and `SCM_RIGHTS` descriptor passing in
//! both directions (the daemon's `FILDES`, the client's `--send-as fd`), none
//! of which has a safe binding that does not itself pull in a raw-syscall crate
//! larger than the code it replaces. The rest is two `SIGPIPE` dispositions set
//! here and the shared mapping of the pool's counters in [`metrics`]. The tests
//! that need an environment of their own run in a child process with it, so
//! none changes this one's. Nothing on the scanning path is unsafe: no
//! scanned byte reaches any of it, and the engine, extractor, emulator and
//! decoder all forbid it outright.
//! The `icap` module, whose parsers read straight off the network, carries
//! `#![forbid(unsafe_code)]` of its own.

// Used by both listeners that take a body, so it stays a file of the
// `icap` directory without being a part of that listener.
#[cfg(any(feature = "icap", feature = "http-listen"))]
#[path = "icap/chunked.rs"]
mod chunked;
mod coded;
mod daemon;
mod endpoint;
// Compiled only by `fuzz/exav-cli`, which builds this file as a library for
// the fuzz targets (the `_fuzzing` feature is that crate's).
#[cfg(feature = "_fuzzing")]
pub mod fuzzing;
mod health;
mod http_request;
#[cfg(feature = "icap")]
mod icap;
mod metrics;
mod perf;
mod policy;
// The architectures seccompiler builds a filter for.
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
mod sandbox;
#[cfg(unix)]
mod signatures;
mod spill;
mod tmpfile;

use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{CommandFactory, FromArgMatches, Parser};
use daemon::SetResult;
use exav_core::unpack::limit_args::{
    FormatSetting, PerFormat, parse_count, parse_count_per_format, parse_size,
    parse_size_per_format,
};
use exav_core::{ScanOptions, ScanReport, Scanner, Verdict, VerdictCategory, loader, scan_path};

/// Categories the daemon names before the closing ` ERROR` when a verdict is
/// `PARTIAL`, as opposed to a hard scan error, which has no category. The
/// client reads them back so its summary and exit code match a local one-shot
/// scan of the same file.
const PARTIAL_TAGS: [&str; 3] = ["LIMITS-EXCEEDED", "UNSCANNABLE", "PASSWORD-PROTECTED"];

/// The category of a `PARTIAL` daemon reply, or `None` for a hard error.
///
/// The wire grammar is `<path>: <reason> <CATEGORY> ERROR`, the same
/// `reason CATEGORY STATUS` order the one-shot CLI prints. So the category is
/// the second-to-last word: not a prefix of anything, and not a substring
/// search: a reason is free text and a path like `/data/UNSCANNABLE/x` would
/// otherwise turn a real error into a partial, moving it out of the error
/// counter and off stderr.
fn partial_category(line: &str) -> Option<&'static str> {
    let head = line.strip_suffix(" ERROR")?;
    PARTIAL_TAGS
        .iter()
        .copied()
        .find(|t| head.strip_suffix(t).is_some_and(|h| h.ends_with(' ')))
}

use walkdir::WalkDir;

/// Print one result line to stdout and mirror it into `--log`.
///
/// Every verdict goes through here so the log can never disagree with the
/// terminal. A log that is missing a detection is worse than no log.
macro_rules! outln {
    ($($arg:tt)*) => {{
        let line = format!($($arg)*);
        let line = exav_core::unpack::tree::shown_text(&line);
        println!("{line}");
        log_line(line.as_bytes());
    }};
}

/// One output line with the characters that would add a line, drive a terminal
/// or reorder the text written as codes, as `exav-unpack` and `exav-grep` show a
/// name (`shown_text`). Bytes that are not UTF-8 pass as they are.
pub(crate) fn shown_line(line: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    use exav_core::unpack::tree::{shown_text, unsafe_to_show};
    if line
        .utf8_chunks()
        .all(|c| !c.valid().contains(unsafe_to_show))
    {
        return line.into();
    }
    let mut out = Vec::with_capacity(line.len());
    for chunk in line.utf8_chunks() {
        out.extend_from_slice(shown_text(chunk.valid()).as_bytes());
        out.extend_from_slice(chunk.invalid());
    }
    out.into()
}

/// [`outln!`] for a line that is bytes: a file name that is not UTF-8 reaches
/// stdout and `--log` with those bytes as they are.
fn out_bytes(line: &[u8]) {
    use std::io::Write;
    let line = &*shown_line(line);
    let mut out = io::stdout().lock();
    out.write_all(line)
        .and_then(|()| out.write_all(b"\n"))
        .unwrap_or_else(|e| panic!("failed printing to stdout: {e}"));
    log_line(line);
}

/// Read a newline-separated list of paths, skipping blanks and `#` comments.
/// `-` reads the list itself from stdin.
fn read_path_list(list: &std::path::Path) -> std::io::Result<Vec<PathBuf>> {
    use std::io::Read;
    let mut s = String::new();
    if list == std::path::Path::new("-") {
        std::io::stdin().read_to_string(&mut s)?;
    } else {
        s = std::fs::read_to_string(list)?;
    }
    Ok(s.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(PathBuf::from)
        .collect())
}

/// Read a `--passwords-from` file, as [`exav_core::unpack::read_password_list`]
/// does, which keeps every line as it is. `-` is refused: it would read scan
/// stdin, which is already the scan input.
fn read_password_list(list: &std::path::Path, max_bytes: u64) -> std::io::Result<Vec<String>> {
    if list == std::path::Path::new("-") {
        return Err(std::io::Error::other(
            "--passwords-from reads a file, not stdin (stdin is already the scan input)",
        ));
    }
    exav_core::unpack::read_password_list(list, max_bytes)
}

/// The `--log` sink, and the path it was opened from; `None` means no `--log`
/// was given.
static LOG_FILE: std::sync::Mutex<Option<(std::fs::File, PathBuf)>> = std::sync::Mutex::new(None);

/// Set by `SIGHUP` in a listener: reopen the `--log` file before the next line,
/// so a rotated log is followed, as clamd does.
pub(crate) static LOG_REOPEN: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn log_file(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
}

fn log_open(path: &std::path::Path) -> std::io::Result<()> {
    let f = log_file(path)?;
    *LOG_FILE.lock().unwrap_or_else(|e| e.into_inner()) = Some((f, path.to_path_buf()));
    Ok(())
}

/// Mirror one result line into the `--log` file. Writing to stdout stays the
/// caller's job. The log is an addition, never a redirection, so piping still
/// behaves and a broken log cannot swallow a detection.
///
/// Line and newline go out in one `write_all`. The prefork daemon's workers are
/// separate processes sharing this one appending descriptor, and a line written
/// in two calls can have another worker's line land between them, so the log
/// would carry results no reader can attribute.
pub(crate) fn log_line(line: &[u8]) {
    use std::io::Write;
    let mut g = LOG_FILE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((f, path)) = g.as_mut() {
        if LOG_REOPEN.swap(false, std::sync::atomic::Ordering::Relaxed) {
            // A failed reopen keeps the old handle: a line in the rotated file
            // is better than a line lost.
            match log_file(path) {
                Ok(new) => *f = new,
                Err(e) => eprintln!("exav: --log {}: reopening: {e}", path.display()),
            }
        }
        let mut buf = Vec::with_capacity(line.len() + 1);
        buf.extend_from_slice(line);
        buf.push(b'\n');
        let _ = f.write_all(&buf);
        let _ = f.flush();
    }
}

/// Printed at the foot of `--help`.
///
/// exav reads ClamAV's databases and speaks its protocol; it does not take its
/// command line. Accepting `clamscan`'s spellings as aliases meant two names for
/// every bound (twice the documentation, and a second way for a command line to
/// be subtly wrong) in exchange for letting an invocation be pasted across,
/// which nobody does twice. What replaces them is a pointer to the table that
/// says what maps to what.
const AFTER_HELP: &str = "\
Coming from ClamAV:
  exav loads the same signature databases and answers the same clamd protocol,
  but the flags are its own. The per-flag mapping is at
  https://exav.org/scanner/reference/clamav-flag-matrix/

  A clamscan flag exav does not have is REFUSED, never ignored: the run stops
  rather than scanning under settings you did not ask for.";

/// How a switch set in the environment is read: `1`/`yes`/`on`/`true` (and
/// `y`/`t`) turn it on, `0`/`no`/`off`/`false` (and `n`/`f`) leave it off, and
/// anything else stops the run.
///
/// Guessing at the rest is what makes a typo dangerous. `EXAV_AUTO_UPDATE=ture`
/// read as false fetches nothing and says nothing about why, and an operator
/// reading their own configuration has no way to tell it is not the one running.
fn env_switch() -> clap::builder::BoolishValueParser {
    clap::builder::BoolishValueParser::new()
}

/// What a `--connect` client hands the daemon for each file.
///
/// One dial rather than a switch per transport: the three are alternatives, so
/// as switches every pair was a combination that had to be refused, and none of
/// them could say "the default" out loud.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum SendAs {
    /// `SCAN <abspath>`: the daemon opens the file itself.
    #[default]
    Path,
    /// `INSTREAM`: the bytes go over the connection.
    Contents,
    /// `FILDES`: an open descriptor over a Unix socket (SCM_RIGHTS).
    Fd,
}

impl SendAs {
    fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "path" => Ok(Self::Path),
            "contents" => Ok(Self::Contents),
            "fd" => Ok(Self::Fd),
            other => Err(format!(
                "unknown --send-as {other:?} (known: path, contents, fd)"
            )),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Contents => "contents",
            Self::Fd => "fd",
        }
    }

    /// Whether this sends the file itself rather than its name. The client walks
    /// directories itself in that case: the daemon gets bytes, not a tree it
    /// could descend.
    fn sends_contents(self) -> bool {
        !matches!(self, Self::Path)
    }
}

/// exav: scan files of effectively unlimited size for malware.
#[derive(Parser, Debug)]
#[command(name = "exav", version, about, long_about = None, after_help = AFTER_HELP)]
struct Cli {
    /// Files or directories to scan. Use `-` for stdin.
    #[arg(value_name = "PATH")]
    paths: Vec<PathBuf>,

    /// Scan only the files directly inside a directory, not its subdirectories.
    ///
    /// A named directory is scanned recursively by default. Naming a directory
    /// and getting some of it is the kind of surprise that reads as a clean
    /// result: the files that were never opened are indistinguishable, in the
    /// output, from files that were and were fine.
    #[arg(long = "no-recursive", env = "EXAV_NO_RECURSIVE", value_parser = env_switch())]
    no_recursive: bool,

    /// Sound a bell on virus detection.
    #[arg(long = "bell", env = "EXAV_BELL", value_parser = env_switch())]
    bell: bool,

    /// Read the list of files to scan from FILE, one path per line (`-` reads
    /// the list from stdin). Blank lines and lines starting with `#` are
    /// skipped. Merged with any PATHs given on the command line.
    ///
    /// A path list is expanded here, before the scan mode is chosen, so it
    /// behaves identically for a local scan and for a `--connect` client scan.
    /// Note the daemon protocol distinction: paths are sent as paths, so the
    /// *daemon's* filesystem must be able to see them. `--send-as contents`, and
    /// `-` / stdin, send the bytes instead, which works from anywhere.
    #[arg(long = "files-from", value_name = "FILE", env = "EXAV_FILES_FROM")]
    file_list: Option<PathBuf>,

    /// Append scan results to FILE as well as writing them to stdout. A
    /// listener reopens it on `SIGHUP`, as clamd does with its `LogFile`, so
    /// logrotate can move it.
    #[arg(long = "log", value_name = "FILE", env = "EXAV_LOG")]
    log: Option<PathBuf>,

    /// Load this exact FILE or DIR instead of --sig-dir: a prebuilt `.exavdb`
    /// file, or a directory of signature files (`.cvd`/`.cld` containers,
    /// `.ndb`, `.hdb`/`.hsb`, `.ldb`, `.yar`, ...), read recursively with hidden
    /// `.`-prefixed sub-dirs skipped.
    ///
    /// When given, it is also what --auto-update writes to. With neither this
    /// nor signatures in --sig-dir, exav refuses to run unless --allow-no-db
    /// (built-in EICAR-only baseline, testing only).
    #[arg(
        short = 'd',
        long = "database",
        value_name = "PATH",
        env = "EXAV_DATABASE"
    )]
    database: Option<PathBuf>,

    /// Directory signatures live in (.cvd/.ndb/.hdb/.hsb/...), loaded
    /// recursively when -d is not given. Populate it with `cvd`/`freshclam` (+
    /// `clamav-unofficial-sigs` for third-party feeds), or let --auto-update
    /// keep it current (it writes here unless -d names somewhere else).
    #[arg(
        long = "sig-dir",
        value_name = "DIR",
        env = "EXAV_SIG_DIR",
        default_value = "/var/lib/exav"
    )]
    sigs: PathBuf,

    /// Where --auto-update fetches signatures from. Repeatable (comma-separated
    /// in the environment); the sources merge.
    ///
    ///   https://host/main.cvd   an exact source, fetched verbatim
    ///   https://host/db/        a mirror base (the trailing slash makes it one),
    ///                           expanding to <base>/{main,daily,bytecode}.cvd
    ///   /etc/exav/sources       a file of the above, one per line (`#` comments
    ///                           OK), or a `freshclam.conf`
    ///
    /// One flag rather than one per shape: which of the three a value is, is
    /// legible from the value. A `freshclam.conf` works as-is: exav reads its
    /// *source* directives (`DatabaseMirror`/`PrivateMirror`,
    /// `DatabaseCustomURL`) and warns about the lines it ignores, including
    /// `DatabaseDirectory` (that is --sig-dir; it is not a source).
    ///
    /// No source is privileged: every URL here is fetched the same way, over
    /// plain HTTPS with no signature verification. Point it at a mirror you
    /// trust, or use `freshclam`/`cvd` and let exav hot-reload the directory.
    #[arg(
        long = "sig-sources",
        value_name = "URL|FILE",
        env = "EXAV_SIG_SOURCES",
        value_delimiter = ',',
        verbatim_doc_comment
    )]
    sig_sources: Vec<String>,

    /// URL of a prebuilt `.exavdb` to pull and serve, instead of fetching
    /// signature files. Re-checked and hot-reloaded on change by --auto-update,
    /// with a cheap conditional `HEAD`, which is why its default re-check is
    /// far more frequent than a full source fetch's. Basic auth via `user:pass@`.
    /// Needs a build with `--features http-update`.
    ///
    /// Where it lands, and is therefore loaded from, is `-d` when given, else
    /// `<--sig-dir>/remote.exavdb`.
    #[arg(long = "db-url", value_name = "URL", env = "EXAV_DB_URL")]
    db_url: Option<String>,

    /// Keep the signature source current for as long as this process runs:
    /// create the signature dir, fetch every --sig-sources (or the prebuilt
    /// `.exavdb` at --db-url) before the first load, then re-check every
    /// --update-interval-secs and hot-reload the served database whenever
    /// anything changed. With no source configured it instead waits
    /// --startup-wait-secs for a sidecar to populate the dir. Serving with no
    /// signatures is refused either way. Fetching needs a build with
    /// `--features http-update`. Unix only.
    #[arg(long = "auto-update", env = "EXAV_AUTO_UPDATE", value_parser = env_switch())]
    auto_update: bool,

    /// Seconds to wait at startup for signatures to appear in the signature dir
    /// before giving up, for a deployment where a sidecar populates it. `0` does
    /// not wait. [default: 1800 with --auto-update, 0 otherwise]
    #[arg(
        long = "startup-wait-secs",
        value_name = "SECS|off",
        env = "EXAV_STARTUP_WAIT_SECS",
        value_parser = parse_limit_secs
    )]
    startup_timeout: Option<u64>,

    /// Seconds between signature update checks (--auto-update), or `off` to
    /// fetch at startup only. Floored at 60: a shorter sleep is a loop aimed at
    /// someone else's servers. [default: 7200, or 300 with --db-url]
    #[arg(
        long = "update-interval-secs",
        value_name = "SECS|off",
        env = "EXAV_UPDATE_INTERVAL_SECS",
        value_parser = parse_secs_or_off
    )]
    update_interval_secs: Option<u64>,

    /// The largest file the updater downloads (--auto-update), counted after
    /// gzip is decoded. A larger one is refused and the copy on disk is kept.
    /// The download is held in memory. K/M/G/T suffixes; `off` or `0` means
    /// no limit. [default: 4G]
    #[arg(
        long = "max-update-bytes",
        value_name = "SIZE|off",
        env = "EXAV_MAX_UPDATE_BYTES",
        value_parser = parse_size
    )]
    max_update_bytes: Option<u64>,

    /// Seconds one request of the updater (--auto-update) may take, from
    /// connecting to the last byte; a name lookup is bounded by the system's
    /// resolver instead. `off` or `0` means no limit. [default: 300]
    #[arg(
        long = "update-timeout-secs",
        value_name = "SECS|off",
        env = "EXAV_UPDATE_TIMEOUT_SECS",
        value_parser = parse_limit_secs
    )]
    update_timeout_secs: Option<u64>,

    /// The longest the updater (--auto-update) leaves a server alone after it
    /// refused a check, whatever its `Retry-After` asks. `off` or `0` means no
    /// limit. [default: 86400]
    #[arg(
        long = "max-update-backoff-secs",
        value_name = "SECS|off",
        env = "EXAV_MAX_UPDATE_BACKOFF_SECS",
        value_parser = parse_limit_secs
    )]
    max_update_backoff_secs: Option<u64>,

    /// The most one signature file may take: the file read, and what a
    /// `.cvd`/`.cld` unpacks to. A database past it is not loaded. A prebuilt
    /// `.exavdb` is not bounded by it. K/M/G/T suffixes; `off` or `0` means no
    /// limit. [default: 2G]
    #[arg(
        long = "max-database-bytes",
        value_name = "SIZE|off",
        env = "EXAV_MAX_DATABASE_BYTES",
        value_parser = parse_size
    )]
    max_database_bytes: Option<u64>,

    /// Run with only the built-in EICAR-only baseline when no real signature
    /// database is present. **Testing and CI only**: a scanner with near-zero
    /// coverage reports real malware as clean, so exav otherwise refuses to
    /// scan or serve without signatures.
    #[arg(long = "allow-no-db", env = "EXAV_ALLOW_NO_DB", value_parser = env_switch())]
    allow_no_db: bool,

    /// Linux on x86-64, AArch64 and RISC-V 64: do not give up the right to
    /// start a program and to load new machine code. exav does neither, and by
    /// default has the kernel refuse both for good, to it and to its workers.
    /// Elsewhere the flag does nothing.
    #[arg(long = "no-sandbox", env = "EXAV_NO_SANDBOX", value_parser = env_switch())]
    no_sandbox: bool,

    /// Compile the loaded signatures into a prebuilt `.exavdb` database, write it
    /// to FILE (making its directory if needed), and exit. The file loads
    /// directly with `-d` for a near-instant cold start and can be distributed
    /// as-is. Run this on a host with enough
    /// RAM (compiling takes more memory than loading the result); the resulting
    /// database loads cheaply everywhere.
    #[arg(long = "build-db", value_name = "FILE", env = "EXAV_BUILD_DB")]
    build_db: Option<PathBuf>,

    /// Serve on this address. Repeatable (comma-separated in the environment);
    /// nothing listens without it.
    ///
    ///   clamd://0.0.0.0:3310        the clamd protocol over TCP
    ///   clamd:///var/run/exav.sock  the clamd protocol over a Unix socket
    ///   icap://0.0.0.0:1344         ICAP (RFC 3507), for a proxy's hook
    ///   icap://0.0.0.0:1344/avscan  ICAP answering on that service only
    ///   http://127.0.0.1:8080       HTTP: `POST /api/v1.0/scan` with the file
    ///                               as the body, answered with its verdict in JSON
    ///   http:///run/exav/http.sock  HTTP over a Unix socket
    ///   0.0.0.0:3310                no scheme: clamd
    ///   /var/run/exav.sock          no scheme, a path: clamd over a socket
    ///
    /// An ICAP service name is the path of the URL a proxy is configured with,
    /// so it goes where it already lives: paste `icap://scanner:1344/avscan`
    /// out of a squid.conf unchanged. With no path exav answers on all three
    /// names a c-icap `virus_scan` deployment does (avscan, srv_clamav,
    /// virus_scan), so it stands in for one without knowing which the proxy
    /// asks for. Naming one replaces that set rather than adding to it.
    ///
    /// A `?key=value` tail sets what belongs to this listener alone:
    ///
    ///   mode=660             permission bits for a Unix socket. Default 0600,
    ///                        owner only. Every user the mode admits can submit
    ///                        scans and read the verdicts.
    ///   max-connections=200  concurrent connections held here, each address on
    ///                        its own count. Default 128 for clamd, 100 for
    ///                        ICAP (which also advertises it as
    ///                        `Max-Connections`, and answers a connection past
    ///                        it 503) and 100 for HTTP (503 too). Past it a
    ///                        clamd connection waits
    ///                        `?queue-secs=` for one to close, with at most as
    ///                        many waiting as are held; further ones stay in
    ///                        the listen queue. Each connection that is
    ///                        receiving an object holds up to
    ///                        `--spill-threshold-bytes` of it in memory.
    ///   idle-secs=120        the most seconds a connection waits for its client
    ///                        before it is closed, on each read and each write:
    ///                        default 120 for clamd (clamd's ReadTimeout), 600
    ///                        for ICAP, between requests or inside one
    ///                        (c-icap's KeepAliveTimeout). At least 1.
    ///   request-secs=600     the most seconds one clamd command or ICAP request
    ///                        takes to arrive in full, from its first byte to
    ///                        the end of its data. Past it the client is
    ///                        answered (`COMMAND READ TIMED OUT`, ICAP 408) and
    ///                        disconnected. Default 600; `off` for none.
    ///   session-secs=3600    the most seconds a connection stays open, from
    ///                        accept. Past it no new command or request is
    ///                        read; one already begun is answered. At least 1.
    ///                        Default: no limit.
    ///   reply-secs=60        the most seconds the writes of one reply (a clamd
    ///                        command, an ICAP request) wait for the client, in
    ///                        all. At least 1. Default: no limit.
    ///   max-requests=100     ICAP: requests served on one connection before it
    ///                        is closed (c-icap's MaxKeepAliveRequests). Default
    ///                        100; `off` for none.
    ///   queue-secs=30        The most seconds a scan waits its turn. ICAP: a
    ///                        request waits for a scan worker, then is answered
    ///                        503 (worker pool only). clamd: a command waits for
    ///                        a worker, then is answered ERROR (worker pool
    ///                        only), and a connection past max-connections waits
    ///                        for one to close, then is told the daemon is full
    ///                        and closed. Default 30; `off` waits as long as it
    ///                        takes.
    ///   max-header-bytes=64K ICAP: the largest ICAP head plus encapsulated HTTP
    ///                        headers of one request. At least 1K, no `off`.
    ///                        Default 64K.
    ///   preview-bytes=4096   ICAP: bytes of a body a client sends before pausing
    ///                        for a verdict (the `Preview` header). `0` previews
    ///                        the headers only; `off` leaves the header out, so
    ///                        clients send whole bodies. Default 4096.
    ///   transfer-preview=off ICAP: `*` sends `Transfer-Preview: *`, asking for a
    ///                        preview of every object; `off` leaves the header
    ///                        out, so RFC 3507 clients send objects whole.
    ///                        Default `*`.
    ///   options-ttl-secs=60  ICAP: seconds a client may keep the OPTIONS answer
    ///                        (`Options-TTL`). `0` asks it to re-ask every time;
    ///                        `off` leaves the header out, which RFC 3507 reads
    ///                        as never expiring. Default 3600.
    ///   infection-header=detections
    ///                        ICAP: which blocks carry c-icap's
    ///                        `X-Infection-Found`: `blocks` (every one, a partial
    ///                        verdict under `Heuristics.Exav.*`) or `detections`
    ///                        (a signature match only). Default `blocks`, so a
    ///                        client that reads only that header sees every
    ///                        block.
    ///   service=a&service=b  several ICAP service names, for two proxies whose
    ///                        configurations disagree about the path. One name
    ///                        belongs in the path instead.
    ///
    /// Naming both protocols serves both from one process over one loaded
    /// database, which is what replaces a `c-icap` + `clamav` container pair.
    /// The database is loaded once, so callers pay no per-scan startup cost.
    ///
    /// HTTP has no password: anyone who reaches the address can have files
    /// scanned, and a web page of any origin may call it. It takes
    /// `max-connections`, `idle-secs` (default 120), `request-secs`,
    /// `reply-secs`, `queue-secs` and, on a Unix socket, `mode`. Every
    /// connection carries one request.
    ///
    /// A protocol can be named more than once, a Unix socket and a TCP port for
    /// clamd (clamd's `LocalSocket` with `TCPSocket`) or two ICAP ports with
    /// their own services. Each address is served with the options on it. The
    /// same socket named twice is refused.
    #[arg(
        long = "listen",
        value_name = "ADDR",
        env = "EXAV_LISTEN",
        value_delimiter = ',',
        verbatim_doc_comment
    )]
    listen: Vec<String>,

    /// Also answer "are you there?" on this address, and nothing else.
    /// Repeatable (comma-separated in the environment); no address is opened
    /// without it. Needs --listen.
    ///
    ///   clamd://0.0.0.0:3311   `PING` is `PONG`, `VERSION` the version and
    ///                          `STATS` the daemon's counters, in the clamd
    ///                          protocol; any other command is refused
    ///   icap://0.0.0.0:1345    `OPTIONS` is answered, `REQMOD` and `RESPMOD`
    ///                          get 405
    ///   http://0.0.0.0:9090    `GET /healthz` is answered `ok`, and `GET
    ///                          /metrics` gives the counters of `STATS` in the
    ///                          Prometheus text format; any other path gets
    ///                          404
    ///
    /// A scan listener holds no more than its `?max-connections=`, so under
    /// load a `PING` to it can wait, and a health check that times out restarts
    /// a daemon that is only busy. This address does no scanning and has
    /// connections of its own: point the health check at it. `exav --ping` does
    /// so on its own when the same configuration names one. It takes
    /// `?max-connections=` like --listen (default 64), and `?idle-secs=`, the
    /// seconds a client has to send its request and take the reply (default 5).
    #[arg(
        long = "listen-health",
        value_name = "ADDR",
        env = "EXAV_LISTEN_HEALTH",
        value_delimiter = ',',
        verbatim_doc_comment
    )]
    listen_health: Vec<String>,

    /// Scan by handing each file to a daemon already running at this address,
    /// instead of loading a database here. Files go over the clamd protocol;
    /// with --ping, an `icap://` or `http://` address is taken too. Same
    /// address grammar as --listen, but a bare address: query options
    /// (`?mode=`, `?idle-secs=` and the others) tune the listener and are
    /// refused here.
    ///
    /// The direction is the flag, not a mode: --listen accepts connections,
    /// --connect makes one.
    #[arg(long = "connect", value_name = "ADDR", env = "EXAV_CONNECT")]
    connect: Option<String>,

    /// Ask a running daemon whether it is answering, and exit: `0` if it
    /// replied, `2` if it did not. Scans nothing. [clamdscan: --ping]
    ///
    /// The address is `--connect` when given, and otherwise the listener this
    /// same configuration would serve, so a container health check is
    /// `exav --ping` and needs no address of its own. That matters because the
    /// address is often not knowable where the check is written: `EXAV_LISTEN`
    /// can move the port or serve ICAP instead, and a check pinned to
    /// `clamd://…:3310` then calls a working daemon dead and has its container
    /// restarted for it. The probe follows the protocol it finds: `PING` on a
    /// clamd listener, `OPTIONS` on an ICAP one.
    #[arg(long = "ping", env = "EXAV_PING", value_parser = env_switch())]
    ping: bool,

    /// What `--connect` hands the daemon for each file: `path` (default),
    /// `contents`, or `fd`.
    ///
    ///   path      the name only (`SCAN`). The daemon opens it, so it must see
    ///             the same filesystem and have permission on the path.
    ///   contents  the bytes (`INSTREAM`). The daemon needs no view of this
    ///             filesystem at all, which is what lets it run on another host.
    ///   fd        an open descriptor over the Unix socket (`FILDES`). A daemon
    ///             running as another user reads the file without permission to
    ///             open the path. Cheaper than `contents` (no copy), and Unix
    ///             sockets only, since it rides on SCM_RIGHTS.
    ///
    /// `-` (stdin) has no path to name, so it always goes as contents.
    #[arg(
        long = "send-as",
        value_name = "WHAT",
        env = "EXAV_SEND_AS",
        value_parser = SendAs::parse,
        verbatim_doc_comment
    )]
    send_as: Option<SendAs>,

    /// Honour the clamd `SHUTDOWN` command, letting any client that can reach
    /// the daemon stop it. Off by default.
    ///
    /// A scanner that is not running does not report infected: it reports
    /// nothing, and a pipeline that reads "no answer" as "fine" passes
    /// everything. clamd honours `SHUTDOWN`; exav does not unless asked.
    #[arg(long = "allow-shutdown", env = "EXAV_ALLOW_SHUTDOWN", value_parser = env_switch())]
    allow_shutdown: bool,

    /// Offer thumbnails: `EXINSTREAM THUMBNAIL=N|WxH` and `EXTHUMBNAIL N|WxH`
    /// on clamd, `?thumbnail_size=` on HTTP. A picture is drawn
    /// in the worker that scanned, after its verdict, and never for a
    /// detection. Needs the worker pool and a build with `--features
    /// thumbnail`. Off by default.
    #[arg(long = "thumbnail", env = "EXAV_THUMBNAIL", value_parser = env_switch())]
    thumbnail: bool,

    /// The time one drawing may take (`off` or `0` = none): past it the
    /// answer says `timeout` and the worker is replaced. [default: 10]
    #[arg(
        long = "max-thumbnail-secs",
        value_name = "SECS|off",
        env = "EXAV_MAX_THUMBNAIL_SECS",
        value_parser = parse_limit_secs
    )]
    max_thumbnail_secs: Option<u64>,

    /// The longest side of a thumbnail; a larger box asked for is reduced, with
    /// its proportions. `off` or `0` = none. [default: 512]
    #[arg(
        long = "max-thumbnail-edge",
        value_name = "PIXELS|off",
        env = "EXAV_MAX_THUMBNAIL_EDGE",
        value_parser = parse_count
    )]
    max_thumbnail_edge: Option<u64>,

    /// The address space a drawing may add to its worker, and the largest
    /// object drawn. Only lowers --max-process-bytes. K/M/G/T suffixes; `off`
    /// or `0` = none. [default: 512M]
    #[arg(
        long = "max-thumbnail-bytes",
        value_name = "SIZE|off",
        env = "EXAV_MAX_THUMBNAIL_BYTES",
        value_parser = parse_size
    )]
    max_thumbnail_bytes: Option<u64>,

    /// The pixels of a picture decoded for drawing, and of the thumbnail.
    /// `off` or `0` = none. [default: 50000000]
    #[arg(
        long = "max-thumbnail-pixels",
        value_name = "N|off",
        env = "EXAV_MAX_THUMBNAIL_PIXELS",
        value_parser = parse_count
    )]
    max_thumbnail_pixels: Option<u64>,

    /// Folders of fonts for thumbnails, beside the built-in ones.
    #[arg(
        long = "thumbnail-fonts",
        value_name = "DIR",
        env = "EXAV_THUMBNAIL_FONTS",
        value_delimiter = ','
    )]
    thumbnail_fonts: Vec<PathBuf>,

    /// Honour the clamd `RELOAD` command. [default: on]
    ///
    /// `off` answers it `COMMAND UNAVAILABLE`, as clamd does. A `SIGUSR2`, a
    /// change to the database and the updater still reload.
    #[arg(
        long = "allow-reload",
        value_name = "on|off",
        env = "EXAV_ALLOW_RELOAD",
        value_parser = env_switch()
    )]
    allow_reload: Option<bool>,

    /// The longest a stopping daemon waits for what it is serving. `0` or
    /// `off` does not wait. [default: 8]
    ///
    /// The first `SIGTERM`, `SIGINT` or `SHUTDOWN` takes no new work, finishes
    /// the scans in progress and exits 0. What is not finished after this long
    /// is answered with `ERROR` (ICAP: `503`). A second signal stops at once
    /// and exits 128 plus the signal. Keep it under the time the orchestrator
    /// gives before `SIGKILL` (Docker: 10 seconds). Unix only.
    #[arg(
        long = "shutdown-wait-secs",
        value_name = "SECS|off",
        env = "EXAV_SHUTDOWN_WAIT_SECS",
        value_parser = parse_limit_secs
    )]
    shutdown_wait: Option<u64>,

    /// Fetch `http(s)://` scan targets and honour the daemon `SCANURL`
    /// command. Off by default.
    ///
    /// A URL hands the fetcher to whoever names it: a one-shot `exav URL`
    /// fetches it directly, and a daemon with this flag lets any client that
    /// can reach the socket make it fetch. Needs a build with
    /// `--features http-scan` to fetch anything at all.
    #[arg(long = "allow-http-scan", env = "EXAV_ALLOW_HTTP_SCAN", value_parser = env_switch())]
    allow_http_scan: bool,

    /// How many scans at once: a worker count, or `threads` for a listener.
    /// [default: CPU cores for a listener, 1 for a scan]
    ///
    /// Scanning a folder, the number of files scanned at once, each on a core of
    /// its own (1 when not given). The output, its order and the exit code are
    /// those of one at a time; the limits stay per file, and
    /// --max-process-bytes is multiplied by the count.
    ///
    /// A listener takes a count or `threads`.
    /// A count runs a prefork pool: worker processes, each scanning one job at
    /// a time under kernel-enforced per-job limits (see --max-scan-secs and
    /// --max-process-bytes) and recycled per --max-jobs-per-worker, so a
    /// runaway scan is isolated and hard-killed. Every listener scans in the
    /// pool, an `icap://` one included. `threads` runs the listeners in one
    /// process instead: no per-scan time or memory limit, and a scan that
    /// crashes ends the process.
    #[arg(
        long = "workers",
        value_name = "N|threads",
        env = "EXAV_WORKERS",
        value_parser = parse_workers
    )]
    workers: Option<usize>,

    /// Hard wall-clock budget, in seconds (`off` or `0` = none). Unix only. In
    /// the prefork pool it is per scan job: on expiry the job is answered
    /// LIMITS-EXCEEDED and its worker replaced; it also caps CPU time
    /// (RLIMIT_CPU). The clock starts when a worker takes the job: a clamd
    /// command and its data, or an ICAP object, are received first. In a
    /// one-shot run it bounds the whole run, which then says so and exits as for
    /// what it found: 1 for a detection, else 2 for
    /// an error, else as `--partial-as` sets for a scan that stopped short
    /// (3 by default). A folder scan of several files at once (--workers)
    /// first prints the results that are done and names each file of the folder
    /// not scanned. The deterministic in-core caps still apply first in every
    /// mode.
    /// [default in the pool: 120; unset otherwise]
    #[arg(
        long = "max-scan-secs",
        value_name = "SECS|off",
        env = "EXAV_MAX_SCAN_SECS",
        value_parser = parse_limit_secs
    )]
    max_scan_time: Option<u64>,

    /// The memory one scan may use: an address-space cap (RLIMIT_AS) on each
    /// worker in the prefork pool, on the whole process otherwise. Unix only.
    /// One object held whole is kept to a quarter of it (an image hash may
    /// take twice as much again beside it, for the pixels, their grey copy and
    /// the resize), and what a
    /// scan holds in all to what leaves room for those and a tenth to spare,
    /// lowering --max-object-bytes and the default 1G extraction budget when
    /// they are larger, so a scan reports LIMITS-EXCEEDED instead of being
    /// killed. K/M/G/T suffixes; `off` or `0`
    /// means no cap. [default in the pool: 2G, lowered to what the host's RAM
    /// can back; unset otherwise]
    #[arg(
        long = "max-process-bytes",
        value_name = "SIZE|off",
        env = "EXAV_MAX_PROCESS_BYTES",
        value_parser = parse_size
    )]
    max_scan_memory: Option<u64>,

    /// Prefork only (not with `--workers threads`): recycle a worker process
    /// after this many jobs to bound slow leaks/fragmentation; `off` or `0`
    /// never recycles. A job is a clamd command that scans or one ICAP scan. Mirrors
    /// Apache MaxRequestsPerChild. [default: 1000]
    #[arg(
        long = "max-jobs-per-worker",
        value_name = "N|off",
        env = "EXAV_MAX_JOBS_PER_WORKER",
        value_parser = parse_count
    )]
    max_jobs_per_worker: Option<u64>,

    /// Largest top-level input exav will scan. A larger one has its first bytes
    /// scanned and is reported LIMITS-EXCEEDED unless they hold a detection
    /// (never a silent OK, unlike ClamAV). K/M/G/T suffixes; `off` or `0`
    /// means no limit. [default: no limit; 100M with --clamav-compat]
    #[arg(
        long = "max-input-bytes",
        env = "EXAV_MAX_INPUT_BYTES",
        value_name = "SIZE|off",
        value_parser = parse_size
    )]
    max_input_bytes: Option<u64>,

    /// Where a streamed object goes once it is too large to hold in RAM
    /// (`INSTREAM`, stdin, an ICAP body): a directory, or `off` to never write
    /// one at all. [default: the platform temp directory, i.e. $TMPDIR]
    ///
    /// Point it at a filesystem with room, and one you are willing to see fill
    /// up: the alternative is that a large upload competes for space with
    /// everything else on the host.
    ///
    /// `off` makes --spill-threshold-bytes a hard per-object memory ceiling:
    /// anything larger has that much scanned and is reported LIMITS-EXCEEDED.
    /// An archive member that decodes past --max-object-bytes is not written
    /// anywhere: it is decoded again from its start each time a read goes back,
    /// and the bytes decoded again count toward --max-matcher-bytes (the scan
    /// is LIMITS-EXCEEDED past it). For a
    /// read-only root filesystem, a container with no writable
    /// temp directory, or a deployment that would rather refuse a large object
    /// than let a scanned payload touch a disk. Worst-case memory is then
    /// --spill-threshold-bytes times the number of concurrent scans.
    #[arg(long = "spill-dir", value_name = "DIR|off", env = "EXAV_SPILL_DIR")]
    spill_dir: Option<PathBuf>,

    /// How much of a streamed object is held in RAM before it spills to a temp
    /// file. K/M/G/T suffixes; `0` spills every object at once. [default: 16M]
    ///
    /// This is what bounds a listener's memory: a connection costs this much
    /// whatever the object on it weighs. Raising it trades RAM for fewer temp
    /// files; lowering it does the reverse. It is a size rather than a limit,
    /// so it has no `off`: to keep every object in RAM, `--spill-dir off`.
    #[arg(
        long = "spill-threshold-bytes",
        value_name = "SIZE",
        env = "EXAV_SPILL_THRESHOLD_BYTES",
        value_parser = parse_size_not_off
    )]
    spill_threshold: Option<u64>,

    /// The most temp space one object may occupy. K/M/G/T suffixes; `off` or
    /// `0` means no limit. [default: 2G] [clamd.conf: StreamMaxLength]
    ///
    /// An object past it is scanned as far as it was held and reported
    /// LIMITS-EXCEEDED: never clean, and never a dropped connection. An
    /// archive member past it is not cut: it is decoded again from its start
    /// each time a read goes back, as under `--spill-dir off`. To stop
    /// spilling altogether use `--spill-dir off`; `off` here is the opposite,
    /// no ceiling, which leaves --max-total-spill-bytes as the only bound on
    /// one object.
    #[arg(
        long = "max-spill-bytes",
        value_name = "SIZE|off",
        env = "EXAV_MAX_SPILL_BYTES",
        value_parser = parse_size
    )]
    max_spill_bytes: Option<u64>,

    /// The most temp space every in-flight object may occupy **together**,
    /// within one process. K/M/G/T suffixes; `off` or `0` means no limit.
    /// [default: 8G]
    ///
    /// The one a per-object cap cannot stand in for: a hundred connections at
    /// 2G each is a 200G worst case, and filling the temp filesystem is a denial
    /// of service against the host that outlives the connection causing it.
    /// Size it against the free space on --spill-dir, not against the object
    /// size you expect. Under the worker pool each worker, the clamd front and
    /// the ICAP child count separately, so the pool as a whole may use this much
    /// per process.
    /// An archive member the budget has no room for is decoded again where a
    /// read needs it, as under `--spill-dir off`.
    #[arg(
        long = "max-total-spill-bytes",
        value_name = "SIZE|off",
        env = "EXAV_MAX_TOTAL_SPILL_BYTES",
        value_parser = parse_size
    )]
    max_total_spill_bytes: Option<u64>,

    /// The most files one `EXINSTREAM MULTI` request may carry; a request with
    /// more is answered with an error and none of its files is scanned. `off`
    /// or `0` means no limit. The files of a request keep
    /// --spill-threshold-bytes of memory between them and the rest spills.
    /// [default: 1024]
    #[arg(
        long = "max-request-files",
        value_name = "N|off",
        env = "EXAV_MAX_REQUEST_FILES",
        value_parser = parse_count
    )]
    max_request_files: Option<u64>,

    /// The most memory one object may take when it is held whole: a file, a
    /// decompressed member, a decoder's window, a decrypted blob. Several can be
    /// live at once across nesting levels; --max-process-bytes is what bounds
    /// the whole scan. The hash of an image (fuzzy_img# signatures) may also
    /// hold up to twice this beside the object, for its pixels, their grey
    /// copy and the resize: 512M at the default, as ClamAV. K/M/G/T suffixes;
    /// `off` or `0` means no limit.
    /// [default: 256M]
    ///
    /// A larger object gets the same scan read through a block cache, or a
    /// spill file for a member (decoded again where a read needs it when the
    /// spill takes none), except for the checks that parse an object
    /// whole (a PE's structure and YARA's pe/elf/dotnet modules when its
    /// image is past the limit, containers read whole); an object one of those
    /// applied to is reported LIMITS-EXCEEDED unless something is found.
    ///
    /// Several bounds inside the scan are shares of it and grow and shrink in
    /// proportion to it, `off` lifting them: the backtracking stack of a PCRE
    /// subsignature, the sets of positions the body-signature verifier can
    /// still reach, a bytecode function's frame and what a bytecode program
    /// fills in one go, the text of a document beyond four times its size, a
    /// picture of a PDF read for its text, and in a drawing the entities, the
    /// items of one entity, one string and the warnings kept. One that is
    /// reached ends the scan LIMITS-EXCEEDED, naming this flag.
    ///
    /// A format can have a value of its own, in force while a container of it
    /// is read: `256M,ntfs=1G`. The names are those of --max-members.
    #[arg(
        long = "max-object-bytes",
        env = "EXAV_MAX_OBJECT_BYTES",
        value_name = "SIZE|off[,FORMAT=SIZE]",
        value_parser = parse_size_per_format
    )]
    max_buffer_bytes: Option<PerFormat>,

    /// The most bytes of members that a format decodes into memory itself
    /// before handing them over (OLE streams, PDF streams, RTF objects,
    /// installers, decrypted members and the like), summed over one scan and
    /// never released. A member handed over as a stream (ZIP, 7z, TAR, CAB and
    /// the stream codecs) is not counted: the scan holds it up to
    /// --max-object-bytes and reads a larger one in place or from a spill
    /// file. K/M/G/T suffixes; `off` or `0` means no limit. [default: 1G, 400M
    /// under --clamav-compat]
    ///
    /// Under --max-process-bytes (and in the worker pool, which sets one) it is
    /// lowered to what fits that memory, and raising it past that changes
    /// nothing.
    #[arg(
        long = "max-extracted-bytes",
        env = "EXAV_MAX_EXTRACTED_BYTES",
        value_name = "SIZE|off",
        value_parser = parse_size
    )]
    max_extracted_bytes: Option<u64>,

    /// The memory one run of a bytecode signature may hold in all: its
    /// `malloc`s, the frames of its calls and the globals it reads. K/M/G/T
    /// suffixes; `off` or `0` means no limit. [default: 256M]
    ///
    /// A run that reaches it stops as incomplete (the signature is not
    /// evaluated, and the scan says so); no signature of ClamAV's own needs
    /// more than a few megabytes. Under --max-process-bytes the runs of a scan
    /// together still fit that memory.
    #[arg(
        long = "max-bytecode-memory-bytes",
        env = "EXAV_MAX_BYTECODE_MEMORY_BYTES",
        value_name = "SIZE|off",
        value_parser = parse_size
    )]
    max_bytecode_memory_bytes: Option<u64>,

    /// Entries of one list of an office document read for its text (the cells
    /// of a table row, the comments of a sheet, the drawings of a slide), in a
    /// build with `text-office`. `off` or `0` means no limit.
    /// [default: 1048576, growing with --max-object-bytes]
    ///
    /// Further entries are left out and the file is LIMITS-EXCEEDED unless
    /// something is found.
    #[arg(
        long = "max-list-items",
        env = "EXAV_MAX_LIST_ITEMS",
        value_name = "N|off",
        value_parser = parse_count
    )]
    max_list_items: Option<u64>,

    /// Memory of the block cache held for an object read in place instead of
    /// held whole: a file past --max-object-bytes, a member or view spilled to
    /// disk, a http(s):// input. One cache per such object being scanned, the
    /// nested ones included. K/M/G/T suffixes. [default: 32M]
    ///
    /// A larger cache refetches less when a scan goes back to what it read
    /// (signature verification, an archive's directory) and keeps more of the
    /// object from one pass to the next; it costs that much memory per object.
    /// Never below two blocks.
    #[arg(
        long = "object-cache-bytes",
        env = "EXAV_OBJECT_CACHE_BYTES",
        value_name = "SIZE",
        value_parser = parse_size
    )]
    object_cache_bytes: Option<u64>,

    /// One block of that cache: the unit read from the object at a time, and
    /// over http(s):// what a request at an offset away from the last one
    /// fetches. K/M/G/T suffixes. [default: 1M]
    ///
    /// Larger blocks make fewer requests for reads that land at scattered
    /// offsets, and fetch more bytes than those reads use. Against a 300 MB
    /// object, 1M took 2.5 times less time than 64K at 100 ms a request, and
    /// 4M no less than 1M.
    #[arg(
        long = "object-cache-block-bytes",
        env = "EXAV_OBJECT_CACHE_BLOCK_BYTES",
        value_name = "SIZE",
        value_parser = parse_size
    )]
    object_cache_block_bytes: Option<u64>,

    /// Over http(s)://, the most one range request fetches. A read that goes
    /// on from where the last stopped asks for twice as much each time, from
    /// one block up to this. K/M/G/T suffixes. [default: 8M]
    ///
    /// A pass through a large object costs one request per this many bytes,
    /// and holds this much in memory while it is read.
    #[arg(
        long = "http-request-bytes",
        env = "EXAV_HTTP_REQUEST_BYTES",
        value_name = "SIZE",
        value_parser = parse_size
    )]
    http_request_bytes: Option<u64>,

    /// Over http(s)://, the most one request may take, from connecting to the
    /// last byte of its body. `off` or `0`: no limit. [default: 120]
    ///
    /// A server that does not answer range requests sends the object in one
    /// request, which this bounds too.
    #[arg(
        long = "http-timeout-secs",
        env = "EXAV_HTTP_TIMEOUT_SECS",
        value_name = "SECS|off",
        value_parser = parse_limit_secs
    )]
    http_timeout_secs: Option<u64>,

    /// Over http(s)://, the redirects followed to reach the object; `0`
    /// follows none, `off` any number. A redirect to another scheme is never
    /// followed. [default: 10]
    #[arg(
        long = "http-max-redirects",
        env = "EXAV_HTTP_MAX_REDIRECTS",
        value_name = "N|off",
        value_parser = parse_redirects
    )]
    http_max_redirects: Option<u32>,

    /// Over http(s)://, follow a redirect to a host with a loopback, private,
    /// link-local, shared-address or unspecified address, an IPv6 address
    /// that carries one included. Off by default: the address given is the
    /// caller's choice, where a redirect leads is the server's, and a daemon
    /// with --allow-http-scan can reach addresses its clients cannot. The
    /// addresses are filtered where each connection is made.
    #[arg(
        long = "http-redirect-private",
        env = "EXAV_HTTP_REDIRECT_PRIVATE",
        value_parser = env_switch()
    )]
    http_redirect_private: bool,

    /// Over http(s)://, download an object past --max-object-bytes once into a
    /// spill file and scan it from there: one transfer in place of one for
    /// each pass of the scan, paid in disk up to --max-spill-bytes. An object
    /// that does not fit the spill, or is past --max-input-bytes, is read by
    /// range requests, as without the flag. Off by default.
    #[arg(long = "http-spill", env = "EXAV_HTTP_SPILL", value_parser = env_switch())]
    http_spill: bool,

    /// The most bytes fed to the matcher for one top-level file: its members,
    /// decoded payloads and carved regions, summed. A **CPU/time** bound, not a
    /// memory one: a member past --max-object-bytes is read in place or from a
    /// spill file through the block cache rather than held, so this can be set
    /// far higher to scan multi-gigabyte members in full, paying in scan time
    /// and spill space. A member decoded again because it has no spill file
    /// counts here what goes back, what is skipped to reach a read ahead, and
    /// what its container's reader decodes to reach it each time the container
    /// is read again, as it decodes them. Guards decompression bombs.
    /// K/M/G/T suffixes; `off` or `0`
    /// means no limit. [default: 10G] [clamscan: --max-scansize]
    #[arg(
        long = "max-matcher-bytes",
        env = "EXAV_MAX_MATCHER_BYTES",
        value_name = "SIZE|off",
        value_parser = parse_size
    )]
    max_scanned_bytes: Option<u64>,

    /// The most bytes of holes (the unwritten stretches of a sparse file in a
    /// filesystem image) handed to the matcher as zeros for one top-level
    /// file. They count here instead of toward --max-matcher-bytes, so a large
    /// sparse file does not end the walk of the rest of the volume. A
    /// CPU/time bound. K/M/G/T suffixes; `off` or `0` means no limit.
    /// [default: 10G]
    #[arg(
        long = "max-hole-bytes",
        env = "EXAV_MAX_HOLE_BYTES",
        value_name = "SIZE|off",
        value_parser = parse_size
    )]
    max_hole_bytes: Option<u64>,

    /// The largest object PCRE subsignatures run on: on a larger one they do
    /// not match, as with ClamAV's PCREMaxFileSize, and the scan is said to
    /// be incomplete (not under --clamav-compat). A CPU bound: an object
    /// is matched without being copied. K/M/G/T suffixes; `off` or `0` means
    /// no limit. [default: off, 100M under --clamav-compat] [clamscan:
    /// --pcre-max-filesize]
    #[arg(
        long = "max-pcre-bytes",
        env = "EXAV_MAX_PCRE_BYTES",
        value_name = "SIZE|off",
        value_parser = parse_size
    )]
    max_pcre_bytes: Option<u64>,

    /// Most steps per MiB of the object that one search may make in a regex
    /// engine that a crafted pattern or object can make take long: a PCRE
    /// subsignature that uses lookaround or a back reference, and a YARA
    /// regexp. A search is the work of one subsignature or pattern on one
    /// object; the object's whole size counts, and an object under 50 MiB
    /// counts as 50 MiB, so by default one gets 100 million. A backtrack of a
    /// PCRE is a step, and so is each 32 bytes that a part of it handed to the
    /// linear engine, or a back reference, reads; a YARA regexp makes a step
    /// for each 32 bytes its searches read. A search that reaches the limit
    /// stops, and the scan is LIMITS-EXCEEDED (PARTIAL, exit 3) unless
    /// something is found. A CPU bound. `off` or `0` means no limit, and a
    /// crafted pattern then runs until it ends. [default: 2000000]
    #[arg(
        long = "max-regex-steps",
        env = "EXAV_MAX_REGEX_STEPS",
        value_name = "N|off",
        value_parser = parse_count
    )]
    max_regex_steps: Option<u64>,

    /// Steps the conditions of the YARA rules may take in one scan, all the
    /// rules together. A rule's range loop takes its bounds from the rule, not
    /// from the object. A condition that runs out does not match, nor do those
    /// after it, and the scan is LIMITS-EXCEEDED (PARTIAL, exit 3) unless
    /// something is found. A CPU bound. `off` or `0` means no limit, and a
    /// crafted rule then runs until it ends. [default: 20000000]
    #[arg(
        long = "max-yara-steps",
        env = "EXAV_MAX_YARA_STEPS",
        value_name = "N|off",
        value_parser = parse_count
    )]
    max_yara_steps: Option<u64>,

    /// Steps the verifier of body signatures with wildcards and gaps may take,
    /// per MiB of the object it searches; an object under 256 MiB counts as
    /// 256 MiB, so by default one gets 512 million. One group of signatures
    /// sharing an anchor may take a 32nd of that. Past either, the search stops
    /// and the scan is LIMITS-EXCEEDED (PARTIAL, exit 3) unless something is
    /// found. A CPU bound. `off` or `0` means no limit. [default: 2000000]
    #[arg(
        long = "max-matcher-steps",
        env = "EXAV_MAX_MATCHER_STEPS",
        value_name = "N|off",
        value_parser = parse_count
    )]
    max_matcher_steps: Option<u64>,

    /// The smallest object scanned: a smaller file or member is neither
    /// matched nor unpacked and counts as clean, as ClamAV scans no object
    /// under 6 bytes. `0` scans every object. [default: 6]
    #[arg(
        long = "min-scan-bytes",
        env = "EXAV_MIN_SCAN_BYTES",
        value_name = "SIZE",
        value_parser = parse_size_not_off
    )]
    min_scan_bytes: Option<u64>,

    /// Most x86 instructions the PE unpacking emulator may run across one
    /// top-level file, summed over every packed executable it contains. A scan
    /// that runs out is LIMITS-EXCEEDED. `off` or `0` means no limit.
    /// [default: 1000000000, seconds to tens of seconds of CPU]
    #[arg(
        long = "max-pe-emulation-steps",
        env = "EXAV_MAX_PE_EMULATION_STEPS",
        value_name = "N|off",
        value_parser = parse_count
    )]
    max_pe_emulation_steps: Option<u64>,

    /// Most x86 instructions the PE unpacking emulator may run for one packed
    /// executable. A run that reaches it is cut short: what the stub rebuilt
    /// is still scanned, as a `-emulated-partial` member, and the scan is
    /// LIMITS-EXCEEDED unless something is found. `off` or `0` means no limit
    /// (`--max-pe-emulation-steps` still applies).
    /// [default: 1000000000, seconds to tens of seconds of CPU]
    #[arg(
        long = "max-pe-stub-steps",
        env = "EXAV_MAX_PE_STUB_STEPS",
        value_name = "N|off",
        value_parser = parse_count
    )]
    max_pe_stub_steps: Option<u64>,

    /// Instructions a packed executable's stub may run in the PE unpacking
    /// emulator without writing a page it has not written before. A stub that
    /// goes that long is looping on nothing: the run stops and what it rebuilt
    /// is scanned; that is a limit reached unless the stub had written every
    /// page of the sections it was filling. `off` or `0` means no limit
    /// (`--max-pe-stub-steps` still applies). [default: 64000000]
    #[arg(
        long = "max-pe-idle-steps",
        env = "EXAV_MAX_PE_IDLE_STEPS",
        value_name = "N|off",
        value_parser = parse_count
    )]
    max_pe_idle_steps: Option<u64>,

    /// Maximum nesting depth for recursive unpacking: a zip inside a tar
    /// inside a disk image. `0` opens no container: each file is scanned as
    /// it stands, and an archive is reported with its members not scanned.
    /// There is no `off`: every level costs stack, and an archive nested a
    /// million deep would otherwise crash the scan instead of being reported.
    /// [default: 16; 17 with --clamav-compat]
    ///
    /// Not directory depth: `find`, `du` and `tree` all spell that
    /// `--max-depth`, so the bare word would be read as a bound on the
    /// directory walk, which this is not and which only `--no-recursive`
    /// touches.
    #[arg(
        long = "max-unpack-depth",
        env = "EXAV_MAX_UNPACK_DEPTH",
        value_name = "N",
        value_parser = parse_unpack_depth
    )]
    max_recursion: Option<u32>,

    /// Maximum number of members visited across the whole recursive walk;
    /// `off` or `0` means no limit. Higher than ClamAV's 10000 by default,
    /// because exav descends into nested archives ClamAV does not, so the same
    /// file yields more members. [default: 100000; 10000 with --clamav-compat]
    ///
    /// A format can have a value of its own: `10000,ntfs=1000000`. Its members
    /// are then counted apart. FORMAT is the name of a format exav reads as a
    /// container: zip, 7z, ntfs, ole, email and so on (a .docx is a zip).
    #[arg(
        long = "max-members",
        env = "EXAV_MAX_MEMBERS",
        value_name = "N|off[,FORMAT=N]",
        value_parser = parse_count_per_format
    )]
    max_members: Option<PerFormat>,

    /// Leave out a member that decodes to more than N times its size, once it
    /// is past --max-object-bytes: the other members are still scanned, and the
    /// file is LIMITS-EXCEEDED unless something is found. Below that a member is
    /// held in memory and the memory limits bound it, and with --max-object-bytes
    /// off the ratio never acts. `off` or `0` means no limit. [default: 1000]
    ///
    /// A format can have a value of its own: `1000,zip=200`. The names are
    /// those of --max-members.
    #[arg(
        long = "max-compression-ratio",
        env = "EXAV_MAX_COMPRESSION_RATIO",
        value_name = "N|off[,FORMAT=N]",
        value_parser = parse_count_per_format
    )]
    max_compression_ratio: Option<PerFormat>,

    /// Most PE, ELF or Mach-O images carving takes from one object, of each
    /// kind. A further one that validates is left out, and the file is
    /// LIMITS-EXCEEDED unless something is found. `off` or `0` means no limit.
    /// [default: 16]
    #[arg(
        long = "max-carved-executables",
        env = "EXAV_MAX_CARVED_EXECUTABLES",
        value_name = "N|off",
        value_parser = parse_count
    )]
    max_carved_executables: Option<u64>,

    /// Most archives carving takes from one object. A ZIP signature with
    /// nothing to read behind it does not count. A further archive is left out,
    /// and the file is LIMITS-EXCEEDED unless something is found. `off` or `0`
    /// means no limit. [default: 32]
    #[arg(
        long = "max-carved-archives",
        env = "EXAV_MAX_CARVED_ARCHIVES",
        value_name = "N|off",
        value_parser = parse_count
    )]
    max_carved_archives: Option<u64>,

    /// Most executables or archives decoded from the base64 runs of one text.
    /// A further one is left out, and the file is LIMITS-EXCEEDED unless
    /// something is found. `off` or `0` means no limit. [default: 8]
    #[arg(
        long = "max-base64-payloads",
        env = "EXAV_MAX_BASE64_PAYLOADS",
        value_name = "N|off",
        value_parser = parse_count
    )]
    max_base64_payloads: Option<u64>,

    /// Most base64 runs of one text that start like an executable or an
    /// archive and are decoded to see. A further one is left out, and the file
    /// is LIMITS-EXCEEDED unless something is found. `off` or `0` means no
    /// limit. [default: 64]
    #[arg(
        long = "max-base64-runs",
        env = "EXAV_MAX_BASE64_RUNS",
        value_name = "N|off",
        value_parser = parse_count
    )]
    max_base64_runs: Option<u64>,

    /// Most base64 assets (`data:` URIs, inline images) decoded from one page
    /// of HTML or flat-XML Office, and most Script Encoder scripts decoded
    /// from one text. A further one is left out, and the object is
    /// LIMITS-EXCEEDED unless something is found. `off` or `0` means no limit.
    /// [default: 256]
    #[arg(
        long = "max-page-assets",
        env = "EXAV_MAX_PAGE_ASSETS",
        value_name = "N|off",
        value_parser = parse_count
    )]
    max_page_assets: Option<u64>,

    /// Most links whose label differs from their target kept from one document
    /// (a page, a PDF, an Office file) for the phishing check. A further one is
    /// left out, and with that check on the object is LIMITS-EXCEEDED unless
    /// something is found.
    /// It is also the most links of a document that are looked up in the
    /// phishing allow-list (`.wdb`), one lookup for each link that would
    /// otherwise be reported. `off` or `0` means no limit. [default: 4096]
    #[arg(
        long = "max-page-links",
        env = "EXAV_MAX_PAGE_LINKS",
        value_name = "N|off",
        value_parser = parse_count
    )]
    max_page_links: Option<u64>,

    /// Most instructions one run of a bytecode signature may execute. A run
    /// that reaches it stops as incomplete (the signature is not evaluated,
    /// and the scan says so). `off` or `0` means no limit. [default: 1000000000]
    ///
    /// ClamAV's unpackers for MPRESS run hundreds of millions of instructions
    /// for one sample.
    #[arg(
        long = "max-bytecode-steps",
        env = "EXAV_MAX_BYTECODE_STEPS",
        value_name = "N|off",
        value_parser = parse_count
    )]
    max_bytecode_steps: Option<u64>,

    /// Password derivation work one scan may spend, in PBKDF2 iterations (the
    /// work of RAR 5 and disk image passwords; a 7z or RAR 3 derivation counts
    /// one sixteenth of its SHA-256 or SHA-1 rounds). A derivation that would
    /// pass it is not made: the member is still reported encrypted, and the
    /// scan is LIMITS-EXCEEDED unless something is found. `off` or `0` means
    /// no limit. [default: 4194304]
    ///
    /// RAR 5 archives written with the default count of 2^15 use 32768 of it
    /// for each password tried, so the default allows 128 passwords over a
    /// scan.
    #[arg(
        long = "max-kdf-rounds",
        env = "EXAV_MAX_KDF_ROUNDS",
        value_name = "N|off",
        value_parser = parse_count
    )]
    max_kdf_rounds: Option<u64>,

    /// Encodings to recover a payload from before scanning it: `all` (the
    /// default), `none`, or a comma-separated list.
    ///
    ///   base64  A run long enough to hold an executable, decoded and rescanned
    ///           when it starts with an executable magic: how a PE reaches a
    ///           machine inside a PowerShell, JS or RTF dropper. Also the
    ///           base64 assets a markup document embeds, such as a `data:` URI
    ///           image on a phishing page.
    ///
    /// On by default, unlike --detect: a carrier that hides its payload is the
    /// ordinary case, and skipping it reports clean on a file never really read.
    /// Off under --clamav-compat, which has no such reach; naming it here asks
    /// for it back.
    ///
    /// A decoder is not an unpacker: an unpacker opens a container the file
    /// declares itself to be, and a decoder finds a payload the carrier does not
    /// announce at all.
    #[arg(
        long = "decode",
        env = "EXAV_DECODE",
        value_name = "LIST",
        value_parser = policy::Decoders::parse
    )]
    decode: Option<policy::Decoders>,

    /// Encodings NOT to recover a payload from, subtracted from --decode.
    ///
    /// The two compose rather than contradict, so `--decode all --no-decode
    /// base64` is well defined and needs no rule about which flag wins.
    #[arg(
        long = "no-decode",
        env = "EXAV_NO_DECODE",
        value_name = "LIST",
        value_parser = policy::Decoders::parse
    )]
    no_decode: Option<policy::Decoders>,

    /// Alert `Heuristics.Structured.CreditCardNumber` on a textual file holding
    /// N or more valid credit-card numbers. Off unless set.
    ///
    /// A leak detector rather than a malware one: what it finds is the
    /// organisation's own data on its way somewhere, so it says `--dlp-` and
    /// not `--detect`. N is at least 1. Needs the `dlp` feature.
    /// [clamscan: --structured-cc-count]
    #[arg(
        long = "dlp-credit-cards",
        value_name = "N",
        env = "EXAV_DLP_CREDIT_CARDS",
        value_parser = parse_dlp_count
    )]
    structured_cc_count: Option<u32>,

    /// Alert `Heuristics.Structured.SSN` on a textual file holding N or more
    /// valid US Social Security numbers. Off unless set. See
    /// --dlp-credit-cards. Needs the `dlp` feature.
    /// [clamscan: --structured-ssn-count]
    #[arg(
        long = "dlp-ssns",
        value_name = "N",
        env = "EXAV_DLP_SSNS",
        value_parser = parse_dlp_count
    )]
    structured_ssn_count: Option<u32>,

    /// Read the QR codes in images (every format exav decodes, inside archives
    /// and documents too, the images of PDFs, every frame of an animation and
    /// every picture a file stores: a thumbnail, a preview, a page): each
    /// payload is matched as text, and a link in one is judged by `--detect
    /// phishing`. It slows a scan down, most of all for documents. A build
    /// with the `text-pdf` feature also draws each page of a PDF and each
    /// layout of a DWG or DXF drawing and searches it whole; one with the
    /// `office-draw` feature does the same for the pages, sheets and slides
    /// of Office files. A default build has neither. What it
    /// cannot examine (an encrypted PDF that does not open with the empty
    /// password, a page past a limit, a soft mask or a shading over what may
    /// be a code, an inline picture whose filter is not decoded) makes the
    /// scan PARTIAL. So do the frames of a JPEG XL animation and the pages of
    /// a JBIG2 file past the first, and an inline image of a PDF in a build
    /// without `text-pdf`. Off by default and under --clamav-compat. A build
    /// made without the `qr` feature refuses it.
    #[arg(long = "qr", env = "EXAV_QR", value_parser = env_switch())]
    qr_codes: bool,

    /// Pixels an image may have for --qr to read it; `off` or `0` means
    /// no limit. A larger image makes the scan PARTIAL. [default: 50000000]
    #[arg(
        long = "max-qr-pixels",
        env = "EXAV_MAX_QR_PIXELS",
        value_name = "N|off",
        value_parser = parse_count
    )]
    max_qr_pixels: Option<u64>,

    /// Milliseconds --qr may spend on one frame of an image (a picture has
    /// one; each frame of an animation or an icon file has its own time); `off`
    /// or `0` means no limit. A reading cut short makes the scan PARTIAL.
    /// [default: 5000]
    #[arg(
        long = "max-qr-millis",
        env = "EXAV_MAX_QR_MILLIS",
        value_name = "MS|off",
        value_parser = parse_count
    )]
    max_qr_millis: Option<u64>,

    /// QR codes --qr may read in one image; `off` or `0` means all. An
    /// image with more makes the scan PARTIAL. [default: 64]
    #[arg(
        long = "max-qr-codes",
        env = "EXAV_MAX_QR_CODES",
        value_name = "N|off",
        value_parser = parse_count
    )]
    max_qr_codes: Option<u64>,

    /// Finder patterns (the square a QR code has in three corners) --qr may
    /// find in one image; `off` or `0` means all. An image with more makes
    /// the scan PARTIAL. [default: 1000]
    #[arg(
        long = "max-qr-finders",
        env = "EXAV_MAX_QR_FINDERS",
        value_name = "N|off",
        value_parser = parse_count
    )]
    max_qr_finders: Option<u64>,

    /// Groups of three finder patterns --qr may try as a QR code in one
    /// image; `off` or `0` means all. An image with more makes the scan
    /// PARTIAL. [default: 256]
    #[arg(
        long = "max-qr-grids",
        env = "EXAV_MAX_QR_GRIDS",
        value_name = "N|off",
        value_parser = parse_count
    )]
    max_qr_grids: Option<u64>,

    /// Frames or entries --qr may read from one image file that holds several
    /// (a GIF, an animated PNG or WebP, an ICO), each under the limits above;
    /// `off` or `0` means all. A file with more makes the scan PARTIAL.
    /// [default: 64]
    #[arg(
        long = "max-qr-frames",
        env = "EXAV_MAX_QR_FRAMES",
        value_name = "N|off",
        value_parser = parse_count
    )]
    max_qr_frames: Option<u64>,

    /// Shapes --qr may keep of one page of a PDF or drawing it reads for the codes the
    /// page draws (each polygon a shape is made of counts); `off` or `0` means
    /// all. A page with more makes the scan PARTIAL. [default: 2000000]
    #[arg(
        long = "max-qr-draw-ops",
        env = "EXAV_MAX_QR_DRAW_OPS",
        value_name = "N|off",
        value_parser = parse_count
    )]
    max_qr_draw_ops: Option<u64>,

    /// Pages of one PDF or Office file, or layouts of one DWG or DXF, that
    /// --qr draws and reads for codes; `off` or `0` means all. A file with more makes the scan PARTIAL. [default: 32]
    #[arg(
        long = "max-qr-pages",
        env = "EXAV_MAX_QR_PAGES",
        value_name = "N|off",
        value_parser = parse_count
    )]
    max_qr_pages: Option<u64>,

    /// Cells (squares of one module's size) of the grid a drawn code is read
    /// in; `off` or `0` means any. A larger grid makes the scan PARTIAL.
    /// [default: 4000000]
    #[arg(
        long = "max-qr-grid-cells",
        env = "EXAV_MAX_QR_GRID_CELLS",
        value_name = "N|off",
        value_parser = parse_count
    )]
    max_qr_grid_cells: Option<u64>,

    /// Heuristic detectors to switch on, over and above the signature database:
    /// `none` (default), `all`, or a comma-separated list.
    ///
    ///   macros                  `Heuristics.OLE2.ContainsMacros`: an OLE2/OOXML
    ///                           document carrying VBA macros.
    ///   broken                  `Heuristics.Broken.Executable`: a PE/ELF/Mach-O
    ///                           magic whose headers do not parse.
    ///   broken-media            `Heuristics.Broken.Media.*`: a structurally
    ///                           invalid GIF, PNG, TIFF or JPEG.
    ///   partition-intersection  overlapping partition entries in a disk image.
    ///   phishing                `Heuristics.Phishing.Email.*`: a link whose
    ///                           visible text spoofs its href, hides the host
    ///                           behind userinfo, or is an IP under a brand name.
    ///   packed                  `Heuristics.Packed.*`: names the packer or
    ///                           protector wrapping an executable exav cannot
    ///                           unpack. Reported alongside the unscannable
    ///                           signal, not instead of it.
    ///   pua                     Potentially Unwanted Applications: load the
    ///                           `.??u` databases and keep `PUA.*` signatures.
    ///                           Applied at database load, not per scan.
    ///   exav-heuristics         exav-exclusive statistical suspicion with no
    ///                           ClamAV equivalent: TLSH fuzzy matching, the
    ///                           hand-weighted static scorer
    ///                           (`Heuristics.Static.Suspect.*`) and
    ///                           packed-with-injection-imports. Higher
    ///                           false-positive risk, so opt-in.
    ///
    /// What an *unscannable* object becomes is not here: that is a verdict
    /// question, and --partial-as answers it.
    #[arg(
        long = "detect",
        value_name = "LIST",
        env = "EXAV_DETECT",
        value_parser = policy::Detectors::parse,
        verbatim_doc_comment
    )]
    detect: Option<policy::Detectors>,

    /// Detectors NOT to switch on, subtracted from --detect.
    ///
    /// What `--detect all` is for: everything exav can look for, minus the one
    /// that is noisy on this corpus. The two compose rather than contradict, so
    /// no rule is needed about which of them wins.
    #[arg(
        long = "no-detect",
        env = "EXAV_NO_DETECT",
        value_name = "LIST",
        value_parser = policy::Detectors::parse
    )]
    no_detect: Option<policy::Detectors>,

    /// Which status an object exav could not fully examine is reported as.
    /// One value for all of them, or per category, e.g.
    /// `password-protected=ok,limits-exceeded=found`.
    ///
    ///   partial  What it is. Exit 3, under one of the three categories below.
    ///            [default]
    ///   ok       Deliver it as clean. Exit 0, OK, an ICAP 204. This is what
    ///            ClamAV does for an encrypted archive and what c-icap does past
    ///            MaxObjectSize; a real trade, not a mistake, and exav will not
    ///            make it quietly: every such object is logged.
    ///   found    Report it as a detection named `Heuristics.*`. Exit 1, FOUND,
    ///            X-Infection-Found: an ordinary hit to any client, and what
    ///            ClamAV's --alert-exceeds-max / --alert-encrypted produce.
    ///   error    Report it as an operational failure. Exit 2, for a caller that
    ///            would rather not learn a fourth exit code.
    ///
    /// The value names the status, and status and exit code are the same thing
    /// said twice: OK 0, FOUND 1, ERROR 2, PARTIAL 3.
    ///
    /// Categories: limits-exceeded, unscannable, password-protected.
    ///
    /// password-protected is content exav could not decrypt. Its `found`
    /// reports any encryption as Heuristics.Encrypted.*, decrypted or not, as
    /// ClamAV's --alert-encrypted does; a detection in decrypted content wins.
    ///
    /// On the clamd wire `partial` and `error` are both an `ERROR` reply: that
    /// protocol's vocabulary is closed, and a real client reads a word it does
    /// not know as OK: a fail-open exav will not risk. They differ only where
    /// there is an exit code to differ in.
    #[arg(
        long = "partial-as",
        value_name = "STATUS",
        env = "EXAV_PARTIAL_AS",
        value_parser = policy::PartialAs::parse,
        verbatim_doc_comment
    )]
    partial_as: Option<policy::PartialAs>,

    /// Password to try on encrypted content (ZIP, 7z, RAR, DMG, PDF, Office,
    /// ARJ). Repeatable (comma-separated in the environment):
    /// `--passwords a --passwords b` builds a pool, tried in order. Unioned with
    /// any passwords loaded from `.pwdb` databases. When a scan reports
    /// `password-protected`, re-run with the right password.
    #[arg(
        long = "passwords",
        value_name = "PW",
        env = "EXAV_PASSWORDS",
        value_delimiter = ','
    )]
    password: Vec<String>,

    /// Read passwords from FILE, one per line, appended after `--passwords`.
    /// Lines are kept verbatim (only the line ending is stripped), so a
    /// password containing a comma or leading/trailing spaces (inexpressible
    /// on the command line) goes here. Passwords on a command line stay
    /// visible in process listings; a file does not.
    #[arg(
        long = "passwords-from",
        value_name = "FILE",
        env = "EXAV_PASSWORDS_FROM"
    )]
    passwords_from: Option<PathBuf>,

    /// Shortcut that sets exav to a stock ClamAV build's documented defaults for
    /// apples-to-apples differential testing. Equivalent to `--max-input-bytes
    /// 100M --max-unpack-depth 17 --max-members 10000 --decode none --partial-as
    /// ok`, with 400M extracted per file (ClamAV's scan size), plus narrowing
    /// the unpacking reach to the formats stock ClamAV handles and reporting
    /// under ClamAV's vocabulary where the two engines name the same fact
    /// differently. It leaves `--max-matcher-bytes`, spill settings, `--detect`,
    /// and update/network/worker settings on exav defaults. This DELIBERATELY
    /// REDUCES exav's detection capability so results reproduce clamscan's. It
    /// is a diff-testing mode, NOT recommended for production. Off by default
    /// (full capability). Each preset flag can still be set or overridden on its
    /// own; an explicit flag wins over the preset.
    #[arg(long = "clamav-compat", env = "EXAV_CLAMAV_COMPAT", value_parser = env_switch())]
    clamav_compat: bool,

    /// Measure where scan time goes, per matcher.
    ///
    /// Scanning files, this replaces the normal output with a CSV row per file
    /// (`_us`, `_calls`, `_bytes` per matcher): a performance matrix over a
    /// dataset. On a listener there is no per-file output to put it in, so the
    /// same numbers accumulate and are reported through the clamd `STATS`
    /// command as a `MATCHERSTATS` line.
    ///
    /// One flag rather than two, because which of those happens is a property of
    /// what exav was asked to do, not a second decision. Off by default: it
    /// times every matcher invocation, and there are many per scan. Scan counts,
    /// bytes and wall time are always collected.
    #[arg(long = "profile", env = "EXAV_PROFILE", value_parser = env_switch())]
    profile: bool,

    /// Log any scan taking longer than this many seconds, naming the object and
    /// (with --profile) which matchers the time went to. `off` disables it.
    /// [default: 10]
    ///
    /// A listener holds nothing to go back to, so an object that pins a core is
    /// gone by the time anyone notices the load. This is what leaves a trace.
    /// Unlike --max-scan-secs it stops nothing; see that flag for why bounding a
    /// scan needs the worker pool.
    #[arg(
        long = "slow-scan-secs",
        value_name = "SECS|off",
        env = "EXAV_SLOW_SCAN_SECS",
        value_parser = parse_secs_or_off
    )]
    slow_scan_secs: Option<u64>,

    /// Seconds between the scan-totals lines a listener writes to its log:
    /// scans, bytes, mean and slowest scan, throughput. `off` disables them.
    /// [default: 300]
    ///
    /// The clamd `STATS` command reports the same figures on demand, but only
    /// where a clamd listener exists, and an ICAP-only deployment binds no
    /// clamd port. The log is the channel every arrangement has. Written once per
    /// interval for the whole daemon (under the worker pool, the pool's totals),
    /// labelled `daemon`. Silent while nothing is being scanned.
    #[arg(
        long = "metrics-secs",
        value_name = "SECS|off",
        env = "EXAV_METRICS_SECS",
        value_parser = parse_secs_or_off
    )]
    metrics_secs: Option<u64>,

    /// Emit one JSON object per scanned input (newline-delimited JSON) instead
    /// of the human `PATH: … FOUND/OK` lines, plus a final JSON summary object
    /// (unless `--quiet`). Machine-readable output for tooling/pipelines.
    #[arg(long = "json", env = "EXAV_JSON", value_parser = env_switch())]
    json: bool,

    /// Print informational findings: the detected type, and under
    /// `--detect exav-heuristics` the imphash (the value of `.imp` signatures), the
    /// pe-imphash (the usual import hash, the value of `imphash:` lines), section
    /// entropy and static score. Those
    /// come from the local scanner, and a daemon reply carries a verdict and
    /// nothing else, so in client mode this prints what the client itself knows:
    /// which daemon answered, and the command sent for each target.
    #[arg(short = 'v', long = "verbose", env = "EXAV_VERBOSE", value_parser = env_switch())]
    verbose: bool,

    /// Print only detections, PARTIAL results and errors: no per-file `OK`
    /// lines, no summary.
    ///
    /// The single output dial, with -v at the other end. One flag rather than
    /// one per suppressed line, because how much output a run makes is one
    /// setting: separate switches for the `OK` lines and for the summary end up
    /// meaning the same thing without anyone noticing.
    #[arg(long = "quiet", env = "EXAV_QUIET", value_parser = env_switch())]
    quiet: bool,

    /// Report every matching signature, not just the first.
    #[arg(long = "all-matches", env = "EXAV_ALL_MATCHES", value_parser = env_switch())]
    allmatch: bool,

    /// Skip files whose path matches this regex. Repeatable on the command
    /// line; the environment variable sets one pattern, since a comma is a legal
    /// character in a regex and splitting on it would silently cut one in half.
    #[arg(long = "exclude", value_name = "REGEX", env = "EXAV_EXCLUDE")]
    exclude: Vec<String>,

    /// Skip directories whose path matches this regex. Repeatable; see --exclude
    /// for the environment form.
    #[arg(long = "exclude-dir", value_name = "REGEX", env = "EXAV_EXCLUDE_DIR")]
    exclude_dir: Vec<String>,

    /// Only scan files whose path matches this regex. Repeatable; see --exclude
    /// for the environment form.
    #[arg(long = "include", value_name = "REGEX", env = "EXAV_INCLUDE")]
    include: Vec<String>,
}

/// Compiled path filters from --exclude/--exclude-dir/--include.
struct Filters {
    exclude: Vec<regex::Regex>,
    exclude_dir: Vec<regex::Regex>,
    include: Vec<regex::Regex>,
}

impl Filters {
    fn compile(cli: &Cli) -> Result<Self, regex::Error> {
        let c = |pats: &[String]| -> Result<Vec<regex::Regex>, regex::Error> {
            pats.iter().map(|p| regex::Regex::new(p)).collect()
        };
        Ok(Self {
            exclude: c(&cli.exclude)?,
            exclude_dir: c(&cli.exclude_dir)?,
            include: c(&cli.include)?,
        })
    }

    fn dir_excluded(&self, path: &Path) -> bool {
        let s = path.to_string_lossy();
        self.exclude_dir.iter().any(|r| r.is_match(&s))
    }

    /// True if this file path should be skipped per the filters.
    fn file_skipped(&self, path: &Path) -> bool {
        let s = path.to_string_lossy();
        if self.exclude.iter().any(|r| r.is_match(&s)) {
            return true;
        }
        if !self.include.is_empty() && !self.include.iter().any(|r| r.is_match(&s)) {
            return true;
        }
        false
    }
}

/// What walking a tree found: the regular files to scan, the entries that are
/// not scanned, and the paths nobody could reach.
pub(crate) struct Walk {
    pub files: Vec<PathBuf>,
    /// Links and special files met below `root`.
    pub skipped: Vec<Skipped>,
    /// One entry per unreachable path.
    pub errors: Vec<WalkError>,
    /// Directories descended into, including `root` when it is one.
    pub dirs: u64,
}

/// An entry a walk passes over, and why, in `clamscan`'s words.
pub(crate) struct Skipped {
    pub path: PathBuf,
    pub why: &'static str,
}

/// Name what a walk passed over: not an error, and in no count, as in
/// `clamscan`. `--quiet` drops the lines as it drops `OK`. Under `--json`
/// they go to stderr, stdout holding one record per scanned object.
fn report_skipped(skipped: &[Skipped], cli: &Cli) {
    if cli.quiet {
        return;
    }
    for s in skipped {
        let line = format!("{}: {}", s.path.display(), s.why);
        if cli.json {
            errln(&line);
        } else {
            outln!("{line}");
        }
    }
}

/// A path a walk could not reach. The path is kept as it is on disk, so a
/// surface that answers in bytes can name it as it is.
pub(crate) struct WalkError {
    pub path: PathBuf,
    pub reason: String,
}

impl WalkError {
    /// `<path>: <reason> ERROR`, the path as text.
    fn line(&self) -> String {
        format!("{}: {} ERROR", self.path.display(), self.reason)
    }
}

/// How far into a directory target a walk goes.
///
/// `clamscan DIR` scans the directory's immediate files and `clamscan -r DIR`
/// descends into the tree; both are working command lines, so both are here.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Descent {
    /// The named directory's own files. A subdirectory is listed and left alone.
    Immediate,
    /// The whole tree below the named directory.
    Recursive,
}

/// How far a named directory is walked. Naming a directory means the directory:
/// scanning only its top level by default, as `clamscan` does, answers a
/// question nobody asked, and answers it in the shape of a clean result, because
/// the files that were never opened look exactly like the ones that were fine.
/// `--no-recursive` is the opt-out, and it reads the same on every surface that
/// walks a tree.
pub(crate) fn descent(cli: &Cli) -> Descent {
    if cli.no_recursive {
        Descent::Immediate
    } else {
        Descent::Recursive
    }
}

/// Walk `root` for regular files, keeping the paths the walk could not reach.
///
/// Every scan surface (one-shot `-r`, the client, CONTSCAN, the daemon's
/// all-match tree) needs the same two facts, and the second is the one easy to
/// drop. An unreadable directory or a file removed mid-walk is a part of the
/// tree nothing looked at; a surface that silently omits it reports on what it
/// managed to reach and calls that the answer. That is a clean verdict over
/// unscanned bytes, so the errors come back alongside the files and every
/// caller has to do something with them.
///
/// One walker rather than one per surface: four copies is four chances for the
/// next one to forget the error arm, which is how this went wrong to begin with.
/// `filters` prunes excluded directories before descending and skips excluded
/// files; `None` walks everything.
pub(crate) fn walk_tree(root: &Path, filters: Option<&Filters>, descent: Descent) -> Walk {
    let mut out = Walk {
        files: Vec::new(),
        skipped: Vec::new(),
        errors: Vec::new(),
        dirs: 0,
    };
    let mut wd = WalkDir::new(root).follow_links(false);
    if descent == Descent::Immediate {
        // Depth 1 is the named directory's own entries: its files are yielded
        // and its subdirectories are listed without being opened.
        wd = wd.max_depth(1);
    }
    let it = wd.into_iter();
    // `filter_entry` prunes a directory before its contents are read, so an
    // excluded tree costs one match rather than a full descent.
    let it: Box<dyn Iterator<Item = walkdir::Result<walkdir::DirEntry>>> = match filters {
        Some(f) => {
            Box::new(it.filter_entry(|e| !(e.file_type().is_dir() && f.dir_excluded(e.path()))))
        }
        None => Box::new(it),
    };
    for entry in it {
        match entry {
            Ok(e) if e.file_type().is_file() => {
                if filters.is_none_or(|f| !f.file_skipped(e.path())) {
                    out.files.push(e.into_path());
                }
            }
            // Only the named directory counts without recursion: a subdirectory
            // that was listed and never opened is not a directory the scan
            // looked at, and clamscan's summary counts the same one.
            // `root` is followed when it is a link, and is then listed as one.
            Ok(e) if e.file_type().is_dir() || e.depth() == 0 => {
                if descent == Descent::Recursive || e.depth() == 0 {
                    out.dirs += 1;
                }
            }
            Ok(e) => {
                if filters.is_none_or(|f| !f.file_skipped(e.path())) {
                    let why = if e.file_type().is_symlink() {
                        "Symbolic link"
                    } else {
                        "Not supported file type"
                    };
                    out.skipped.push(Skipped {
                        path: e.into_path(),
                        why,
                    });
                }
            }
            Err(e) => {
                out.errors.push(WalkError {
                    path: e.path().unwrap_or(root).to_path_buf(),
                    reason: e.to_string(),
                });
            }
        }
    }
    out
}

#[derive(Default)]
struct Totals {
    scanned: u64,
    infected: u64,
    errors: u64,
    limits: u64,
    /// Directories descended into, for the clamscan-style summary line.
    dirs: u64,
    /// Total bytes of the scanned files (for the clamscan-style "Data scanned").
    data_scanned: u64,
}

/// Every endpoint this run listens on, or the reason it cannot.
///
/// One function so every caller reads the same answer, and so a malformed
/// address stops the run at startup rather than at the moment a listener would
/// have been bound.
fn listeners(cli: &Cli) -> Result<Vec<endpoint::Endpoint>, String> {
    endpoint::listeners(&cli.listen)
}

/// The `VERSION` line of the database a thread-model daemon serves now.
fn shared_version(shared: &std::sync::Arc<daemon::SharedDb>) -> health::Version {
    let shared = std::sync::Arc::clone(shared);
    std::sync::Arc::new(move || daemon::clamav_version(&shared.current()))
}

/// The health listeners this run asks for, a malformed one having stopped the
/// run at startup already.
fn health_endpoints(cli: &Cli) -> Vec<endpoint::Endpoint> {
    endpoint::health_listeners_of(&cli.listen_health).unwrap_or_default()
}

/// The clamd endpoints asked for, in the order given.
fn clamd_endpoints(cli: &Cli) -> Vec<endpoint::Endpoint> {
    listeners(cli)
        .unwrap_or_default()
        .into_iter()
        .filter(|e| e.proto == endpoint::Proto::Clamd)
        .collect()
}

/// The ICAP endpoints asked for, in the order given.
///
/// Without the `icap` feature there is no such listener and the whole ICAP path
/// compiles out: an `icap://` address is then refused at startup rather than
/// silently ignored, because a listener that was asked for and never bound is a
/// deployment that thinks it is scanning.
#[cfg(feature = "icap")]
fn icap_endpoints(cli: &Cli) -> Vec<endpoint::Endpoint> {
    listeners(cli)
        .unwrap_or_default()
        .into_iter()
        .filter(|e| e.proto == endpoint::Proto::Icap)
        .collect()
}

/// Whether this run serves anything at all.
///
/// Asked of the parsed addresses rather than the raw values, because an empty
/// one names no listener: `EXAV_LISTEN=` is how a container switches off the
/// address its image's `ENV` set, and reading that as "serves" would give it a
/// server that binds nothing.
fn serves(cli: &Cli) -> bool {
    !listeners(cli).unwrap_or_default().is_empty()
}

/// Whether this run has a listener that scans, of either protocol: what the
/// worker pool is for.
fn scan_listener(cli: &Cli) -> bool {
    listeners(cli).unwrap_or_default().iter().any(|e| {
        matches!(
            e.proto,
            endpoint::Proto::Clamd | endpoint::Proto::Icap | endpoint::Proto::Http
        )
    })
}

/// The HTTP scan addresses asked for, in the order given.
#[cfg(feature = "http-listen")]
fn http_endpoints(cli: &Cli) -> Vec<endpoint::Endpoint> {
    listeners(cli)
        .unwrap_or_default()
        .into_iter()
        .filter(|e| e.proto == endpoint::Proto::Http)
        .collect()
}

/// Whether this run is the updater half of a two-container deployment: keep the
/// signature volume current and serve nothing.
///
/// Inferred rather than declared, so the command line cannot contradict itself.
/// A flag saying "update only" alongside a listener is a run whose two halves
/// disagree, and it takes a conflict check to catch; asking to update and not
/// asking to listen says the same thing and has no second half to disagree with.
fn updater_only(cli: &Cli) -> bool {
    cli.auto_update && !serves(cli) && cli.paths.is_empty() && cli.build_db.is_none()
}

/// The files of a folder scanned at once: `--workers`, else one.
fn folder_scans(cli: &Cli) -> usize {
    cli.workers.unwrap_or(1).max(1)
}

/// The stack of a folder scan's thread: what the main thread has, which is what
/// a one-at-a-time scan runs on.
const SCAN_STACK: usize = 8 << 20;

/// `work` on each of `files`, `threads` at once, and `report` on each result in
/// the order of `files`.
///
/// With several threads, once `up` answers true no further result is taken:
/// `report` gets those that were done, `None` for the others, in the same
/// order, and `end` is called while the other threads may still be scanning.
/// It is meant not to return.
fn in_order<T: Send>(
    files: &[PathBuf],
    threads: usize,
    up: impl Fn() -> bool + Sync,
    work: impl Fn(&Path) -> T + Sync,
    mut report: impl FnMut(&Path, Option<T>),
    end: impl FnOnce(),
) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::RecvTimeoutError;
    if threads <= 1 || files.len() <= 1 {
        for file in files {
            report(file, Some(work(file)));
        }
        return;
    }
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let (tx, rx) = std::sync::mpsc::sync_channel(threads);
        let mut started = 0;
        for _ in 0..threads.min(files.len()) {
            let (tx, next, work, up) = (tx.clone(), &next, &work, &up);
            let spawned = std::thread::Builder::new()
                .stack_size(SCAN_STACK)
                .spawn_scoped(scope, move || {
                    while !up() {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        let Some(file) = files.get(index) else {
                            break;
                        };
                        let done = work(file);
                        // A scan the alarm interrupted may have failed for it.
                        if up() || tx.send((index, done)).is_err() {
                            break;
                        }
                    }
                });
            started += usize::from(spawned.is_ok());
        }
        drop(tx);
        if started == 0 {
            for file in files {
                report(file, Some(work(file)));
            }
            return;
        }
        let _deferred = daemon::defer_alarm();
        let mut early = std::collections::BTreeMap::new();
        let mut due = 0;
        while !up() {
            match rx.recv_timeout(std::time::Duration::from_millis(50)) {
                Ok((index, done)) => {
                    early.insert(index, done);
                    while let Some(done) = early.remove(&due) {
                        report(&files[due], Some(done));
                        daemon::note_reported();
                        due += 1;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        if up() {
            early.extend(rx.try_iter());
            for (index, file) in files.iter().enumerate().skip(due) {
                report(file, early.remove(&index));
                daemon::note_reported();
            }
            end();
        }
    });
}

/// Default daemon worker count: one per CPU core on Unix (the prefork pool),
/// 0 elsewhere (the thread model, since Unix-only `fork` isn't available).
fn default_workers() -> usize {
    #[cfg(unix)]
    {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    }
    #[cfg(not(unix))]
    {
        0
    }
}

/// Seconds a scan may take before it is logged, unless `--slow-scan-secs` says
/// otherwise.
///
/// On by default, and high enough that a healthy deployment never sees a line:
/// the point is that the *first* time an object pins a core, the log already
/// names it. A default of "off" would mean the answer is only ever available to
/// someone who anticipated needing it.
const DEFAULT_SLOW_SCAN_SECS: u64 = 10;

/// Seconds between a listener's scan-totals lines, unless `--metrics-secs` says
/// otherwise. Rare enough to be free, frequent enough that a load spike leaves
/// a trace someone can find afterwards.
const DEFAULT_METRICS_SECS: u64 = 300;

/// The reporting interval a serving process should use.
fn metrics_interval(cli: &Cli) -> std::time::Duration {
    std::time::Duration::from_secs(cli.metrics_secs.unwrap_or(DEFAULT_METRICS_SECS))
}

/// Die quietly when the reader of our output goes away, the way every other
/// Unix filter does.
///
/// Rust's runtime sets `SIGPIPE` to `SIG_IGN` before `main`, so a write to a
/// closed pipe returns `EPIPE` instead of killing the process, and `println!`
/// turns that error into a panic. `exav /data | head -3` would then print a Rust
/// backtrace at a user who did something completely ordinary.
///
/// Restoring the default disposition makes the process die on the signal
/// instead, silently, which is what `head` closing its end is supposed to mean.
/// The listeners want the opposite: a client hanging up must not stop a daemon,
/// so each of them sets `SIG_IGN` back when it starts serving.
#[cfg(unix)]
fn restore_default_sigpipe() {
    // SAFETY: `signal` here only sets this process's own disposition for one
    // signal, before any thread is spawned or any output is written.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

#[cfg(not(unix))]
fn restore_default_sigpipe() {}

/// The listener's disposition: a peer that hangs up costs one connection, not
/// the process. The inverse of [`restore_default_sigpipe`], which `main` runs
/// first for the sake of the one-shot scan.
#[cfg(unix)]
fn ignore_sigpipe() {
    // SAFETY: as above, this process's own disposition for one signal, before
    // any connection is accepted.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

/// Nothing to do off Unix: there is no `SIGPIPE`, and a peer that hangs up
/// mid-response surfaces as an ordinary write error on the socket. Provided so
/// the listeners' call sites stay unconditional.
#[cfg(not(unix))]
fn ignore_sigpipe() {}

/// Name the exav spelling for the `clamscan` flags a migrating user types from
/// muscle memory, before clap rejects them as unknown.
///
/// exav's flags are its own and clamscan's names are deliberately not hidden
/// aliases (see the flag matrix), but `error: unexpected argument '-r' found`
/// followed by a tip about `-- -r` tells someone nothing about what to use
/// instead, and `-r` in particular asks for behaviour that is already the
/// default. The whole audience for this tool arrives with those flags in their
/// fingers, so the first thing many of them will see is this message.
///
/// Returns the guidance for the first recognised flag, if any.
fn clamscan_flag_hint(args: &[String]) -> Option<String> {
    // Every flag the matrix marks *renamed* answers here, short spellings
    // included, and `docs_name_the_exav_flag_for_every_renamed_clamscan_flag`
    // holds the two together. A renamed flag is the case where exav does the
    // job under another name, so the alternative to naming that name is a
    // reader with a working command line, a table, and no way to know which row
    // of it they are on. Flags exav simply does not have are not listed: the
    // matrix link under every one of these messages is their answer.
    let hint = |s: &str| -> Option<&'static str> {
        Some(match s {
            "-r" | "--recursive" => {
                "a named directory is already scanned recursively; drop the flag \
                 (--no-recursive stops at its immediate files)"
            }
            // clamscan spells one output dial three ways.
            "-i" | "--infected" => "use --quiet, which is the same dial",
            "--no-summary" => "use --quiet, which suppresses the OK lines and the summary together",
            "-o" | "--suppress-ok-results" => {
                "use --quiet, which drops the OK lines and the summary together"
            }
            "--remove" | "--move" | "--copy" => {
                "exav reports and does not move or delete; act on the exit code"
            }
            "-z" | "--allmatch" => "use --all-matches, which keeps scanning past the first match",
            "-f" | "--file-list" => "use --files-from, the spelling tar and rsync use",
            "--datadir" => "use --sig-dir (or -d) to name the directory signatures live in",
            "--tempdir" => "use --spill-dir, where a streamed object waits while it is scanned",
            "--statistics" => "use --profile, a per-matcher timing breakdown",
            "--max-scantime" => "use --max-scan-secs, which is seconds rather than milliseconds",
            // The client's two transport switches are one dial in exav.
            "--fdpass" => "use --send-as fd",
            "--stream" => "use --send-as contents",
            // The heuristic switches are one flag taking a list.
            "--detect-pua" => "use --detect pua",
            "--alert-broken" => "use --detect broken, which covers Mach-O as well as PE and ELF",
            "--alert-broken-media" => "use --detect broken-media",
            "--alert-macros" => "use --detect macros, which covers XLM and OOXML as well as OLE2",
            "--alert-phishing-ssl" | "--alert-phishing-cloak" => {
                "use --detect phishing, one detector covering both checks"
            }
            "--alert-partition-intersection" => {
                "use --detect partition-intersection, which covers GPT, APM and MBR"
            }
            "--structured-ssn-count" => "use --dlp-ssns",
            "--structured-cc-count" => "use --dlp-credit-cards",
            // The renamed limits. Aliases were rejected on purpose (one
            // spelling per bound), and the migration guide's promise for that
            // trade is "a clear error naming the exav flag", which is this.
            "--max-filesize" => "use --max-input-bytes, the largest top-level input scanned",
            "--max-scansize" => {
                "use --max-matcher-bytes, the most bytes scanned for one top-level file"
            }
            "--pcre-max-filesize" => {
                "use --max-pcre-bytes, the largest object PCRE subsignatures run on"
            }
            // Conditions ClamAV reports as detections, which exav reports as
            // PARTIAL unless asked otherwise.
            "--alert-encrypted" | "--alert-encrypted-archive" | "--alert-encrypted-doc" => {
                "use --partial-as password-protected=found, which reports them as \
                 Heuristics.Encrypted.*"
            }
            "--alert-exceeds-max" => {
                "use --partial-as limits-exceeded=found, which reports them as \
                 Heuristics.Limits.Exceeded.*"
            }
            // `--max-depth` never shipped under that name, but it is what
            // `find`/`du`/`tree` call directory depth, so someone will reach for
            // it meaning the walk. Answer it too, and say which one it is not.
            "--max-recursion" | "--max-depth" => {
                "use --max-unpack-depth, the nesting of containers inside containers; \
                 the directory walk is all-or-nothing via --no-recursive"
            }
            "--max-files" => "use --max-members, members visited across the whole recursive walk",
            _ => return None,
        })
    };
    args.iter().find_map(|a| {
        // `--move=DIR` and friends carry their value in the same argument.
        let bare = a.split('=').next().unwrap_or(a);
        hint(bare).map(|h| format!("{bare} is a clamscan flag; {h}"))
    })
}

/// A flag, or its environment variable, that an earlier exav took and this one
/// does not, with what replaced it. The variable is checked too: clap ignores
/// one it does not know, which would drop the setting without a word.
fn removed_flag(args: &[String]) -> Option<String> {
    const REMOVED: [(&str, &str, &str, &str); 8] = [
        (
            "--build-shard-bytes",
            "EXAV_BUILD_SHARD_BYTES",
            "0.0.2",
            "building a database no longer has a matcher to split",
        ),
        (
            "--icap-idle-secs",
            "EXAV_ICAP_IDLE_SECS",
            "0.0.3",
            "the ICAP address takes it, icap://host:1344?idle-secs=600",
        ),
        (
            "--icap-max-requests",
            "EXAV_ICAP_MAX_REQUESTS",
            "0.0.3",
            "the ICAP address takes it, icap://host:1344?max-requests=100",
        ),
        (
            "--icap-max-header-bytes",
            "EXAV_ICAP_MAX_HEADER_BYTES",
            "0.0.3",
            "the ICAP address takes it, icap://host:1344?max-header-bytes=64K",
        ),
        (
            "--icap-preview-bytes",
            "EXAV_ICAP_PREVIEW_BYTES",
            "0.0.3",
            "the ICAP address takes it, icap://host:1344?preview-bytes=4096",
        ),
        (
            "--icap-transfer-preview",
            "EXAV_ICAP_TRANSFER_PREVIEW",
            "0.0.3",
            "the ICAP address takes it, `*` or `off`, icap://host:1344?transfer-preview=off",
        ),
        (
            "--icap-options-ttl-secs",
            "EXAV_ICAP_OPTIONS_TTL_SECS",
            "0.0.3",
            "the ICAP address takes it, icap://host:1344?options-ttl-secs=3600",
        ),
        (
            "--icap-infection-header",
            "EXAV_ICAP_INFECTION_HEADER",
            "0.0.3",
            "the ICAP address takes it, icap://host:1344?infection-header=detections",
        ),
    ];
    REMOVED.iter().find_map(|&(flag, var, version, instead)| {
        let said = format!("{flag} was removed in {version}: {instead}");
        if args.iter().any(|a| a.split('=').next() == Some(flag)) {
            Some(said)
        } else {
            std::env::var_os(var).map(|_| format!("{var} is set, and {said}"))
        }
    })
}

fn main() -> ExitCode {
    restore_default_sigpipe();
    // Before `Cli::parse`, which exits the process on an unknown argument and
    // would never reach this.
    // Only flags are looked up in it, so a path that is not UTF-8 may be lossy,
    // and what follows a bare `--` is left out: paths, whatever they start with.
    let argv: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .take_while(|a| a != "--")
        .collect();
    if let Some(msg) = removed_flag(&argv) {
        eprintln!("exav: {msg}");
        return ExitCode::from(2);
    }
    if let Some(hint) = clamscan_flag_hint(&argv) {
        eprintln!("exav: {hint}");
        eprintln!(
            "exav: the full mapping is at https://exav.org/scanner/reference/clamav-flag-matrix/"
        );
        return ExitCode::from(2);
    }
    let (mut cli, matches) = parse_cli(std::env::args_os());

    // Before anything is read: what it holds for this process holds for every
    // thread and worker after.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    if !cli.no_sandbox
        && let Err(e) = sandbox::install()
    {
        eprintln!("exav: the sandbox could not be set up, going on without it: {e}");
    }

    // `--listen` from the ENVIRONMENT is a default, not an instruction, and the
    // documented precedence is that a flag on the command line wins over the
    // matching variable. Without this it does not: the container image sets
    // `EXAV_LISTEN`, so `docker run … image /scan` and `docker exec … --connect`
    // both die on "a run does one or the other": the image's own one-shot
    // example, and any exec-form HEALTHCHECK, which has no shell to unset it.
    //
    // Only an environment-supplied listener yields, and only to an explicit
    // client or paths. A `--listen` typed alongside either is still the
    // contradiction it always was, and still refused.
    let listen_from_argv = argv
        .iter()
        .any(|a| a == "--listen" || a.starts_with("--listen="));
    //
    // Every non-serving role has to be listed, not just the obvious two: with
    // `EXAV_LISTEN` set, `docker run … --build-db out.exavdb` served the daemon
    // and never built anything, silently, because the serving branch returns
    // before `--build-db` is looked at. `--files-from` is here rather than
    // `paths` because the list is expanded further down, after this runs.
    let asks_for_a_non_serving_role = cli.connect.is_some()
        || !cli.paths.is_empty()
        || cli.build_db.is_some()
        || cli.file_list.is_some();
    if !listen_from_argv && !cli.listen.is_empty() && asks_for_a_non_serving_role {
        cli.listen.clear();
    }

    // Before the conflict checks and before any role is chosen: `--ping` reads
    // the serving configuration rather than acting on it, so a listener in the
    // environment is what it wants to see, not a contradiction to refuse.
    if cli.ping {
        return run_ping(&cli);
    }

    // A health address from the ENVIRONMENT only accompanies a listener, as an
    // image sets it beside `EXAV_LISTEN`, so it yields silently to a run that
    // serves nothing (a scan, `--build-db`, `--connect`, an updater). One typed
    // as `--listen-health` is kept and refused by `check_flag_conflicts`.
    if matches.value_source("listen_health") == Some(clap::parser::ValueSource::EnvVariable)
        && !serves(&cli)
    {
        cli.listen_health.clear();
    }

    // Every listener address is parsed once, here, so a malformed one stops the
    // run before anything is loaded rather than when a bind is attempted. Before
    // the checks below, which read the listeners with a parse error dropped and
    // would name a missing listener instead of the address that is wrong.
    let listen = match listeners(&cli) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("exav: --listen: {e}");
            return ExitCode::from(2);
        }
    };

    // After `EXAV_LISTEN` has yielded to a non-serving role, since the
    // listeners a run has decide what a setting is for, and before
    // `check_flag_conflicts` refuses the settings that have no listener.
    for warning in drop_unused_env_settings(&mut cli, &matches) {
        eprintln!("exav: {warning}");
    }

    // After the clear above: an `EXAV_LISTEN_HEALTH` from the environment is
    // gone when nothing serves, and is then not an address to parse.
    let health = match endpoint::health_listeners_of(&cli.listen_health) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("exav: --listen-health: {e}");
            return ExitCode::from(2);
        }
    };

    // Before any role is chosen, so it covers every one of them.
    if let Err(msg) = check_flag_conflicts(&cli) {
        eprintln!("exav: {msg}");
        return ExitCode::from(2);
    }

    // The daemon holds the database and does the scanning, so a scanning flag on
    // the client is one nobody applies. Needs argv rather than the parsed `Cli`:
    // a variable is a default for whatever the image runs, and only a flag the
    // caller typed is a contradiction.
    if cli.connect.is_some() {
        let ignored = flags_the_client_cannot_honour(&argv);
        if !ignored.is_empty() {
            eprintln!(
                "exav: --connect hands each file to the daemon, which scans it under the \
                 configuration it was started with, so a client cannot apply {}",
                ignored.join(", ")
            );
            eprintln!(
                "exav: set it where the daemon starts, or drop --connect to scan here instead"
            );
            return ExitCode::from(2);
        }
    }

    // Installed before anything can buffer an object, and once: every surface
    // that materializes a stream reads these, so a one-shot scan of stdin and an
    // ICAP listener spill under the same rules.
    if let Err(msg) = configure_spill(&cli) {
        eprintln!("exav: {msg}");
        return ExitCode::from(2);
    }
    // Before any listener starts.
    if let Some(n) = cli.max_request_files {
        daemon::set_max_request_files(match n {
            0 => usize::MAX,
            n => usize::try_from(n).unwrap_or(usize::MAX),
        });
    }

    // Same reason, same place: every scan on every surface asks these before it
    // reports anything, so they have to be installed before the first one runs.
    //
    // `--clamav-compat` reports a partial as `ok`, because that is what a stock
    // ClamAV build answers for this whole class (over `--max-filesize`, an
    // encrypted archive, a container it cannot decode): `OK`, exit 0. A
    // differential run that answered `PARTIAL` where clamscan answers `OK` would
    // report a difference on every such file that is nothing to do with
    // detection. An explicit `--partial-as` still wins, as every value in the
    // preset does, and the objects are logged either way.
    policy::configure(cli.partial_as.unwrap_or(if cli.clamav_compat {
        policy::PartialAs::uniform(policy::PartialStatus::Ok)
    } else {
        policy::PartialAs::default()
    }));
    metrics::configure(
        cli.profile,
        match cli.slow_scan_secs.unwrap_or(DEFAULT_SLOW_SCAN_SECS) {
            0 => None,
            n => Some(std::time::Duration::from_secs(n)),
        },
    );

    // Open the log file before anything scans so a failure is reported up front
    // rather than after a long scan whose results then have nowhere to go, and
    // before the role is chosen so a long-running listener gets the same file a
    // one-shot scan does.
    if let Some(path) = cli.log.clone()
        && let Err(e) = log_open(&path)
    {
        eprintln!("exav: --log {}: {e}", path.display());
        return ExitCode::from(2);
    }

    // Expand --files-from into `paths` FIRST, so every downstream mode (local,
    // client, stdin) sees one uniform target list and none of them needs to know
    // the flag exists.
    if let Some(list) = cli.file_list.clone() {
        match read_path_list(&list) {
            Ok(mut extra) => cli.paths.append(&mut extra),
            Err(e) => {
                eprintln!("exav: --files-from {}: {e}", list.display());
                return ExitCode::from(2);
            }
        }
        if cli.paths.is_empty() {
            eprintln!("exav: --files-from {} contained no paths", list.display());
            return ExitCode::from(2);
        }
    }

    // Expand --passwords-from into the password pool AFTER --passwords, so a
    // password tried comes from the command line first and the file second.
    // Fail fast like --files-from: a run that cannot read its passwords must
    // not scan under fewer than asked for. Skipped for a --connect client,
    // which hands files to the daemon and never scans itself.
    if cli.connect.is_none()
        && let Some(list) = cli.passwords_from.clone()
    {
        // The file is bounded by --max-object-bytes, as an object is.
        let max_bytes = cli
            .max_buffer_bytes
            .as_ref()
            .and_then(|p| p.general)
            .map_or(exav_core::unpack::Limits::default().max_buffer_bytes, |n| {
                if n == 0 { u64::MAX } else { n }
            });
        match read_password_list(&list, max_bytes) {
            Ok(mut extra) => cli.password.append(&mut extra),
            Err(e) => {
                eprintln!("exav: --passwords-from {}: {e}", list.display());
                return ExitCode::from(2);
            }
        }
    }

    // The addresses were parsed above, so a malformed one has stopped the run
    // before anything is loaded rather than when a bind is attempted.
    if let Err(e) = endpoint::apart(&listen, &health) {
        eprintln!("exav: {e}");
        return ExitCode::from(2);
    }

    // Client mode: `--connect` with paths delegates the scan to a running
    // daemon (no DB load here). The direction is the flag, so there is nothing
    // to infer from what else is on the line.
    if cli.connect.is_some() && !cli.paths.is_empty() {
        return run_client(&cli);
    }

    let serves = serves(&cli);
    let updater_only = updater_only(&cli);

    if !serves && !updater_only && cli.build_db.is_none() && cli.paths.is_empty() {
        eprintln!("exav: no input; provide PATH(s), `-` (stdin), or --listen");
        return ExitCode::from(2);
    }

    // The prefork pool (and its per-job limits, which the kernel enforces inside
    // worker processes) only exists for the daemon. Default to the CPU-core
    // count on Unix; `--workers threads` (0 here) is the in-process thread
    // model. A scan listener of either protocol has one, ICAP alone included:
    // its scans are the workers'. One-shot scans never use the pool.
    let pool_workers = if scan_listener(&cli) {
        cli.workers.unwrap_or_else(default_workers)
    } else {
        0
    };

    if cli.thumbnail {
        if !cfg!(feature = "thumbnail") {
            eprintln!(
                "exav: --thumbnail: this build draws no thumbnails; build with \
                 `--features thumbnail`"
            );
            return ExitCode::from(2);
        }
        if pool_workers == 0 || cfg!(not(unix)) {
            eprintln!(
                "exav: --thumbnail needs the worker pool (--workers N, Unix): a drawing runs \
                 in a worker that can be stopped when its time is up or its client leaves"
            );
            return ExitCode::from(2);
        }
    }

    // Signatures first: `--auto-update` creates the directory, fetches every
    // configured source (or waits for a sidecar to write one) and settles where
    // the database is loaded from, all before the load below reads it. The
    // periodic half starts once that load has succeeded.
    #[cfg(unix)]
    let auto_update = {
        let reload = if serves {
            signatures::Reload::Signal
        } else {
            signatures::Reload::Watch
        };
        if cli.auto_update {
            if updater_only && let Some(msg) = signatures::updater_only_error(&cli) {
                eprintln!("exav: {msg}");
                return ExitCode::from(2);
            }
            match signatures::start(&mut cli, reload) {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("exav: {e}");
                    return ExitCode::from(2);
                }
            }
        } else {
            if let Some(msg) = signatures::unused_sources_notice(&cli) {
                eprintln!("exav: {msg}");
            }
            None
        }
    };
    #[cfg(not(unix))]
    if cli.auto_update {
        eprintln!("exav: --auto-update is only supported on Unix");
        return ExitCode::from(2);
    }

    // Updater-only: the sources are fetched and kept current for whoever serves
    // the directory, and this process never loads a database of its own.
    #[cfg(unix)]
    if updater_only {
        match auto_update {
            Some(a) => a.refresh_forever(),
            // `updater_only_error` already refused a run with no source, so the
            // only way here is a build with no updater to run.
            None => {
                eprintln!(
                    "exav: fetching signatures needs the updater: build with \
                     `--features http-update`"
                );
                return ExitCode::from(2);
            }
        }
    }

    if pool_workers == 0 {
        // `--max-jobs-per-worker` counts jobs before a worker is recycled, so it
        // means nothing without workers. The other two bound a scan, and a scan
        // outside the pool needs bounding just as much, arguably more, since
        // there is no parent to reap a run that never ends.
        if cli.max_jobs_per_worker.is_some() {
            eprintln!(
                "exav: --max-jobs-per-worker only applies to the daemon worker pool \
                 (needs --listen and --workers > 0)"
            );
            return ExitCode::from(2);
        }
        // A listener under `--workers threads` also lands here, and it is
        // a long-running server rather than one scan. `apply_oneshot_limits` arms a
        // process-wide `ITIMER_REAL`, which for a server means the whole daemon
        // exits that many seconds after startup, mid-scan or while idle. The
        // thread model has no per-job timer to enforce the flag with, so it is
        // refused rather than turned into a countdown to shutdown.
        if serves && cli.max_scan_time.is_some() {
            // Refused rather than quietly downgraded: the flag means "kill the
            // job", and a mode where it meant something weaker would be worse
            // than not having it. But an operator reaching for it has a real
            // problem, so the refusal names what does bound a scan here.
            eprintln!(
                "exav: --max-scan-secs needs the worker pool (--workers N, the \
                 default on Unix); the in-process thread model has no way to \
                 stop one job without stopping the daemon"
            );
            eprintln!(
                "exav: on this listener a scan is bounded by work, not time: \
                 --max-matcher-bytes (default 10G) is the per-object CPU bound, \
                 with --max-unpack-depth and --max-members. --slow-scan-secs logs \
                 the objects that run long so you can see which they are."
            );
            return ExitCode::from(2);
        }
        // `RLIMIT_AS` bounds the whole address space, this process included, and
        // it is set before the database is even loaded. Below a workable floor
        // the next allocation therefore fails, and an allocation failure aborts:
        // `memory allocation of N bytes failed`, no exit code of ours, none of
        // the limit reporting this flag exists to give. A mistyped `1M` for `1G`
        // should say so rather than look like a crash in the scanner.
        const MIN_PROCESS_BYTES: u64 = 64 << 20;
        if let Some(cap) = cli.max_scan_memory
            && cap != 0
            && cap < MIN_PROCESS_BYTES
        {
            eprintln!(
                "exav: --max-process-bytes {} MiB is below the {} MiB this process needs to \
                     start at all: the cap covers exav itself and the signature database, not \
                     just a scan's buffers. Raise it (a real database wants ~2G), or pass `off` \
                     for no cap and bound the scan with --max-input-bytes/--max-object-bytes.",
                cap >> 20,
                MIN_PROCESS_BYTES >> 20,
            );
            return ExitCode::from(2);
        }
        // A memory cap is still meaningful for the thread-model daemon: it
        // bounds the process, which is all there is to bound.
        #[cfg(unix)]
        daemon::apply_oneshot_limits(
            if serves { None } else { cli.max_scan_time },
            // The cap is for one scan: a folder scan runs several at once.
            cli.max_scan_memory.map(|bytes| {
                let scans = if serves { 1 } else { folder_scans(&cli) };
                bytes.saturating_mul(scans as u64)
            }),
            cli.clamav_compat && cli.partial_as.is_none(),
        );
        #[cfg(not(unix))]
        if cli.max_scan_time.is_some() || cli.max_scan_memory.is_some() {
            eprintln!(
                "exav: --max-scan-secs and --max-process-bytes need the kernel limits \
                 exav only sets on Unix; the in-core budgets still apply"
            );
        }
    }

    // Before any fork, so that every process of the daemon has it.
    #[cfg(unix)]
    if serves {
        daemon::raise_open_files();
    }

    // A pool's periodic re-check is a child of its own, forked here, while this
    // process has one thread and before the database is loaded, so that the
    // child holds none of it (see `daemon::Updater`).
    #[cfg(unix)]
    let (auto_update, updater) = match auto_update {
        Some(a) if serves && pool_workers > 0 && a.polls() => match daemon::Updater::start(a) {
            Ok(u) => (None, Some(u)),
            Err(e) => {
                eprintln!("exav: --auto-update: cannot fork the signature updater: {e}");
                return ExitCode::from(2);
            }
        },
        other => (other, None),
    };
    #[cfg(not(unix))]
    let updater: Option<daemon::Updater> = None;

    // Before the load, so a source rewritten during it still reads as changed.
    let watch = if serves {
        reload_watch_dir(&cli).map(daemon::Watch::new)
    } else {
        None
    };
    let db = match load_db(&cli) {
        Ok(db) => db,
        Err(e) => {
            eprintln!("exav: {e}");
            return ExitCode::from(2);
        }
    };

    // Refuse to operate with no real signature database (absent, empty, or a
    // valid-but-signature-less DB): a scan or daemon would report real malware as
    // clean against the near-zero-coverage EICAR-only baseline, a silent miss.
    // Applies to one-shot scans, the listeners, and --build-db alike. Opt into the
    // baseline explicitly with --allow-no-db (testing/CI only).
    if is_effectively_empty(&db) && !cli.allow_no_db {
        eprintln!(
            "exav: no signature database loaded, refusing to run (it would report real \
             malware as clean). Load signatures with -d/--database or --sig-dir, or pass \
             --allow-no-db to use the built-in EICAR-only baseline (testing only)."
        );
        return ExitCode::from(2);
    }

    // The database is loaded, so the periodic re-check can start behind it: the
    // first tick is then a cheap conditional check rather than a re-download of
    // what was just fetched.
    #[cfg(unix)]
    if let Some(a) = auto_update {
        a.poll_in_background();
    }

    if serves {
        return run_listeners(&cli, db, pool_workers, watch, updater);
    }

    if let Some(out) = &cli.build_db {
        let made = match out.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => std::fs::create_dir_all(dir),
            _ => Ok(()),
        };
        return match made.and_then(|()| exav_core::database::save(&db, out)) {
            Ok(()) => {
                if !cli.quiet {
                    println!(
                        "exav: compiled {} signatures into {}",
                        db.signature_count(),
                        out.display()
                    );
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("exav: writing database to {}: {e}", out.display());
                ExitCode::from(2)
            }
        };
    }

    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut opts = build_scan_options(&cli);
    // Keep the three layers in their intended order outside the pool too: the
    // in-core budget decides first and produces a verdict, and the kernel cap
    // is only the backstop. Without this the 1 GiB default budget can exceed
    // an address space the operator just asked for, and the kernel wins, so a
    // scan that should report a limit gets killed for hitting one.
    #[cfg(unix)]
    if pool_workers == 0
        && let Some(bytes) = cli.max_scan_memory
    {
        daemon::fit_limits_to_job_memory(&mut opts, bytes);
    }
    let opts = opts;

    let filters = match Filters::compile(&cli) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("exav: invalid filter regex: {e}");
            return ExitCode::from(2);
        }
    };

    let mut totals = Totals::default();
    let scan_start = std::time::Instant::now();
    if cli.profile {
        println!("{}", perf::header());
    }
    for path in &cli.paths {
        match path.to_str() {
            Some("-") => scan_stdin(&db, &opts, &cli, &mut totals),
            #[cfg(feature = "http-scan")]
            Some(s) if s.starts_with("http://") || s.starts_with("https://") => {
                if cli.allow_http_scan {
                    scan_url(s, &db, &opts, &cli, &mut totals)
                } else {
                    report_error(
                        s,
                        "URL scanning disabled; pass --allow-http-scan",
                        &cli,
                        &mut totals,
                    );
                }
            }
            #[cfg(not(feature = "http-scan"))]
            Some(s) if s.starts_with("http://") || s.starts_with("https://") => {
                report_error(
                    s,
                    "URL scanning needs a build with `--features http-scan`",
                    &cli,
                    &mut totals,
                );
            }
            _ => scan_target(path, &db, &opts, &cli, &filters, &mut totals),
        }
    }

    if !cli.quiet && !cli.profile {
        if cli.json {
            emit_json_summary(&totals, scan_start.elapsed());
        } else {
            print_summary(&db, &totals, scan_start.elapsed(), cli.verbose);
        }
    }

    exit_code(&totals)
}

/// What a finished run exits with.
///
///   0  clean: everything was scanned, nothing matched
///   1  a detection
///   2  an error: exav could not do its job (an unreadable path, a database that
///      would not load). This is `clamscan`'s meaning of 2, and only that.
///   3  not scanned: exav worked, but something could not be fully examined
///      (`LIMITS-EXCEEDED`, `UNSCANNABLE`, `PASSWORD-PROTECTED`).
///
/// The last two are separated because they ask different things of a caller. A
/// `2` says the scanner is broken or misconfigured and the run's result cannot
/// be trusted; a `3` says the scanner worked and this particular object needs a
/// policy decision. Collapsing them into one code (which is what `clamscan`
/// does, by calling the whole third class `OK` and exiting 0) is what leaves an
/// operator unable to tell "my scanner is down" from "someone uploaded an
/// encrypted zip".
///
/// A detection outranks both. Finding malware is conclusive: that a limit was
/// also hit, or another file failed to open, does not make the match less true.
/// An error outranks a partial file for the opposite reason: it casts doubt
/// on the whole run, where a partial file is a fact *about that file*.
fn exit_code(totals: &Totals) -> ExitCode {
    ExitCode::from(exit_number(totals))
}

/// The number of [`exit_code`].
fn exit_number(totals: &Totals) -> u8 {
    if totals.infected > 0 {
        1
    } else if totals.errors > 0 {
        2
    } else if totals.limits > 0 {
        3
    } else {
        0
    }
}

/// The path the daemon should watch for on-disk signature changes, mirroring how
/// `load_db` picks its source. For `--database` this is the given path whether it
/// is a **directory** (a sidecar/freshclam rewriting the volume) or a single
/// **file** (a prebuilt `.exavdb` database atomically swapped in place); the mtime poll
/// handles both, so a database-file deployment hot-reloads on swap without needing
/// an explicit `RELOAD`. `None` only for the built-in baseline (no source path).
fn reload_watch_dir(cli: &Cli) -> Option<PathBuf> {
    if let Some(p) = &cli.database {
        return p.exists().then(|| p.clone());
    }
    cli.sigs.is_dir().then(|| cli.sigs.clone())
}

/// Serve until the process is stopped.
///
/// Each `--listen` address is a listener rather than a mode, so either protocol
/// or both can be asked for and one loaded database answers on all of them. The
/// scans of both run in a prefork worker pool where there is one (`--workers` > 0
/// on Unix), and in-process threads otherwise. ICAP's connections are
/// long-lived and keep-alive, and one job per process would let a handful of
/// idle proxy connections occupy the whole pool, so they are held by a child of
/// their own that hands each scan to a worker.
///
/// Under the pool the supervisor therefore binds every listener, forks the
/// scan workers (which wait on a private socket for their jobs), one child that
/// holds the connections of all the clamd addresses, and one more for each ICAP
/// address. Every child shares the warmed database copy-on-write, and a reload
/// re-forks all of them from the new one.
fn run_listeners(
    cli: &Cli,
    db: Scanner,
    pool_workers: usize,
    watch: Option<daemon::Watch>,
    updater: Option<daemon::Updater>,
) -> ExitCode {
    // Before anything is bound or served, on every path: a `SIGHUP` (log
    // rotation) or `SIGUSR2` that lands during a start must not end the daemon.
    // The pool installs its own handlers for the two later, as it always has.
    let signals = daemon::arm_supervisor_signals();
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut opts = build_scan_options(cli);
    // The pool does this per worker (`run_prefork`). Everywhere else it happens
    // here: the in-core extraction budget has to fit inside the address space
    // the operator asked for, or the kernel wins and a scan that should report
    // a limit is killed instead.
    #[cfg(unix)]
    if pool_workers == 0
        && let Some(bytes) = cli.max_scan_memory
    {
        daemon::fit_limits_to_job_memory(&mut opts, bytes);
    }
    let opts = opts;

    // `watch` is the path the database came from, so a sidecar rewriting it
    // triggers a reload without an explicit `RELOAD`. Guard the reload itself: if
    // the source was emptied or clobbered out from under us, refuse the swap and
    // keep serving the current database rather than silently downgrading to the
    // near-zero-coverage baseline.
    let reload_source = watch
        .as_ref()
        .map(|w| format!("reloaded signature source {}", w.path.display()))
        .unwrap_or_else(|| "reloaded signature source".to_string());
    let allow_no_db = cli.allow_no_db;
    let reload = || load_db(cli).and_then(|db| guard_not_empty(db, &reload_source, allow_no_db));

    #[cfg(feature = "icap")]
    let icap_servers = {
        let mut servers = Vec::new();
        for endpoint in icap_endpoints(cli) {
            let cfg = match icap::config_for(cli, Some(&endpoint)) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("exav: {e}");
                    return ExitCode::from(2);
                }
            };
            // Bound before anything is spawned or forked, so a busy port or a
            // bad address is reported by the process that was asked to listen
            // rather than by a child nobody is watching.
            match icap::bind(cfg) {
                Ok(s) => servers.push(s),
                Err(e) => {
                    eprintln!("exav: icap {endpoint}: {e}");
                    return ExitCode::from(2);
                }
            }
        }
        servers
    };

    // Bound with the others, before anything is forked or spawned, so a busy
    // port is reported by the process that was asked to listen.
    let health: Vec<health::Listener> = match health_endpoints(cli)
        .iter()
        .map(health::Listener::bind)
        .collect()
    {
        Ok(h) => h,
        Err(e) => {
            eprintln!("exav: --listen-health: {e}");
            return ExitCode::from(2);
        }
    };

    #[cfg(feature = "http-listen")]
    let http_servers = {
        let mut servers = Vec::new();
        for endpoint in http_endpoints(cli) {
            match daemon::http::Server::bind(daemon::http::Config::new(&endpoint)) {
                Ok(s) => servers.push(s),
                Err(e) => {
                    eprintln!("exav: {endpoint}: {e}");
                    return ExitCode::from(2);
                }
            }
        }
        servers
    };

    // Before anything is forked, so that every process has the settings.
    #[cfg(feature = "thumbnail")]
    if cli.thumbnail {
        let settings = thumbnail_settings(cli);
        // Read here to fail at start; each worker builds its own.
        let fonts = exav_render::thumbnail::Fonts::load(&settings.fonts, &settings.limits());
        if let Err(e) = fonts {
            eprintln!("exav: --thumbnail-fonts: {e}");
            return ExitCode::from(2);
        }
        daemon::thumbnail::enable(settings);
    }

    let db = std::sync::Arc::new(db);
    let opts = std::sync::Arc::new(opts);

    let clamd = clamd_endpoints(cli);

    // ICAP and HTTP with no clamd address and no pool (`--workers threads`, or
    // no fork): a listener thread for each address, and this thread becomes the
    // supervisor that reloads the database. With a pool they are served as
    // below.
    #[cfg(any(feature = "icap", feature = "http-listen"))]
    if clamd.is_empty() && (pool_workers == 0 || cfg!(not(unix))) {
        #[cfg(not(unix))]
        if pool_workers > 0 {
            eprintln!("exav: --workers is only supported on Unix; using in-process threads");
        }
        // A proxy that hangs up mid-response must cost one connection, not the
        // listener, the same reason the clamd daemon does this. Set here rather
        // than inside the ICAP module, which is `forbid(unsafe_code)` and stays
        // that way.
        ignore_sigpipe();
        // Serving ICAP alone binds no clamd port, so `STATS` cannot be asked
        // here: the log and a health address's `/metrics` are the channels the
        // totals have.
        metrics::spawn_reporter(metrics_interval(cli));
        let shared = std::sync::Arc::new(daemon::SharedDb::new(db));
        if let Err(e) = start_stop_handling(cli) {
            eprintln!("exav: cannot handle a stop: {e}");
            return ExitCode::from(2);
        }
        health::spawn(health, shared_version(&shared));
        #[cfg(feature = "icap")]
        for server in icap_servers {
            icap::spawn(
                server,
                std::sync::Arc::clone(&shared),
                std::sync::Arc::clone(&opts),
            );
        }
        #[cfg(feature = "http-listen")]
        for server in http_servers {
            daemon::http::spawn(
                server,
                std::sync::Arc::clone(&shared),
                std::sync::Arc::clone(&opts),
            );
        }
        daemon::supervise(signals, &shared, watch, &reload);
    }

    daemon::set_allow_reload(cli.allow_reload.unwrap_or(true));

    // Each clamd address with the settings on it. `?max-connections=` bounds
    // the connections held, `?idle-secs=` each read and write, `?request-secs=`
    // a command, `?session-secs=` the connection and `?reply-secs=` the writes
    // of one reply, in either model.
    let mut clamd_listeners = Vec::new();
    for e in clamd {
        let addr = match e.addr {
            endpoint::Addr::Tcp(a) => daemon::ListenAddr::Tcp(a),
            #[cfg(unix)]
            endpoint::Addr::Unix { path, mode } => daemon::ListenAddr::Unix {
                path,
                mode: mode.unwrap_or(daemon::DEFAULT_SOCKET_MODE),
            },
            #[cfg(not(unix))]
            endpoint::Addr::Unix { .. } => {
                eprintln!("exav: a Unix-socket address needs a Unix platform; use host:port");
                return ExitCode::from(2);
            }
        };
        clamd_listeners.push(daemon::ClamdListener {
            addr,
            max_connections: e.max_connections.unwrap_or(daemon::DEFAULT_MAX_CONNECTIONS),
            queue: endpoint::queue_limit(e.queue_secs),
            reads: daemon::Reads {
                idle: e
                    .idle_secs
                    .map_or(daemon::DEFAULT_IDLE, std::time::Duration::from_secs),
                command: daemon::command_read_limit(e.request_secs),
                session: e.session_secs.map(std::time::Duration::from_secs),
                reply: e.reply_secs.map(std::time::Duration::from_secs),
            },
        });
    }

    // A prefork worker pool (--workers N > 0) is the isolated/killable model;
    // it's Unix-only (relies on fork for COW DB-sharing + kernel limits).
    #[cfg(unix)]
    if pool_workers > 0 {
        // Defaults live here (not in clap) so an unset flag is distinguishable
        // from an explicit one for the workers=0 validation in `main`.
        let scan_time = cli.max_scan_time.unwrap_or(120);
        let cfg = daemon::PoolConfig {
            workers: pool_workers,
            max_scan_time: std::time::Duration::from_secs(scan_time),
            max_memory_bytes: cli.max_scan_memory.unwrap_or(2 * 1024 * 1024 * 1024),
            // Bound CPU time too (catches a busy loop that an I/O-wait-free
            // wall clock would also catch, but as a kernel-level backstop).
            max_cpu_secs: scan_time,
            max_jobs: cli.max_jobs_per_worker.unwrap_or(1000),
            allow_shutdown: shutdown_allowed(cli.allow_shutdown),
            allow_http_scan: cli.allow_http_scan,
            metrics_interval: metrics_interval(cli),
            shutdown_wait: shutdown_wait(cli),
        };
        // One child each, forked and re-forked with the workers: every ICAP
        // address for its long-lived connections, and the health listeners,
        // which no worker may be needed to answer.
        let mut side: Vec<daemon::SideListener> = Vec::new();
        #[cfg(feature = "icap")]
        side.extend(icap_servers.into_iter().map(icap::forked_child));
        #[cfg(feature = "http-listen")]
        side.extend(http_servers.into_iter().map(daemon::http::forked_child));
        if !health.is_empty() {
            side.push(health::side_listener(health));
        }
        return match daemon::run_prefork(
            db,
            clamd_listeners,
            opts,
            cfg,
            watch,
            &reload,
            &side,
            updater,
        ) {
            Ok(code) => ExitCode::from(code),
            Err(e) => {
                eprintln!("exav: daemon error: {e}");
                ExitCode::from(2)
            }
        };
    }
    #[cfg(not(unix))]
    if pool_workers > 0 {
        eprintln!("exav: --workers is only supported on Unix; using in-process threads");
    }
    #[cfg(not(unix))]
    let _ = updater;

    daemon::bound_upload_memory(cli.max_scan_memory.unwrap_or(0));
    // Thread model: one process, so one reporter covers every listener it runs.
    metrics::spawn_reporter(metrics_interval(cli));

    // Each listener on a thread of its own, and this one the supervisor that
    // reloads the database they share.
    let shared = std::sync::Arc::new(daemon::SharedDb::new(db));
    // Before any listener starts. The disposition is process-wide, so leaving
    // it to `daemon::run` on its thread would leave ICAP serving under
    // `SIG_DFL` until that thread got there: a window in which a proxy hanging
    // up mid-response kills the whole process.
    ignore_sigpipe();
    if let Err(e) = start_stop_handling(cli) {
        eprintln!("exav: cannot handle a stop: {e}");
        return ExitCode::from(2);
    }
    health::spawn(health, shared_version(&shared));
    #[cfg(feature = "icap")]
    for server in icap_servers {
        icap::spawn(
            server,
            std::sync::Arc::clone(&shared),
            std::sync::Arc::clone(&opts),
        );
    }
    #[cfg(feature = "http-listen")]
    for server in http_servers {
        daemon::http::spawn(
            server,
            std::sync::Arc::clone(&shared),
            std::sync::Arc::clone(&opts),
        );
    }
    let clamd_db = std::sync::Arc::clone(&shared);
    let allow_shutdown = shutdown_allowed(cli.allow_shutdown);
    let allow_http_scan = cli.allow_http_scan;
    std::thread::spawn(move || {
        if let Err(e) = daemon::run(
            clamd_db,
            clamd_listeners,
            opts,
            allow_shutdown,
            allow_http_scan,
        ) {
            eprintln!("exav: daemon error: {e}");
        }
        // The listener is the whole job, and an orchestrator can only restart
        // what it can see has stopped.
        std::process::exit(2);
    });
    daemon::supervise(signals, &shared, watch, &reload)
}

/// The `--thumbnail-*` settings, `0` being no limit.
#[cfg(feature = "thumbnail")]
fn thumbnail_settings(cli: &Cli) -> daemon::thumbnail::Settings {
    let limit =
        |given: Option<u64>, default: u64| Some(given.unwrap_or(default)).filter(|&n| n > 0);
    daemon::thumbnail::Settings {
        time: limit(cli.max_thumbnail_secs, 10).map(std::time::Duration::from_secs),
        max_edge: limit(cli.max_thumbnail_edge, 512).map(|n| u32::try_from(n).unwrap_or(u32::MAX)),
        max_bytes: limit(cli.max_thumbnail_bytes, 512 << 20),
        max_pixels: limit(cli.max_thumbnail_pixels, 50_000_000),
        fonts: cli.thumbnail_fonts.clone(),
    }
}

/// The stop of the in-process model. Without signals (not Unix) the process
/// ends as it always did.
fn start_stop_handling(cli: &Cli) -> std::io::Result<()> {
    #[cfg(unix)]
    return daemon::stop::start_in_process(shutdown_wait(cli));
    #[cfg(not(unix))]
    {
        let _ = cli;
        Ok(())
    }
}

/// `--shutdown-wait-secs` when not given: under the 10 seconds Docker leaves
/// between `SIGTERM` and `SIGKILL`.
#[cfg(unix)]
const DEFAULT_SHUTDOWN_WAIT_SECS: u64 = 8;

#[cfg(unix)]
fn shutdown_wait(cli: &Cli) -> std::time::Duration {
    std::time::Duration::from_secs(cli.shutdown_wait.unwrap_or(DEFAULT_SHUTDOWN_WAIT_SECS))
}

/// Build the scan options from the CLI. `--clamav-compat` is a *preset*: it
/// supplies ClamAV's documented defaults for the individual limit/capability
/// flags, but any explicit flag overrides the preset (an unset flag falls back
/// to the preset value under `--clamav-compat`, else to exav's own default).
///
/// Each exav flag is spelled like the field it feeds, so the mapping reads off
/// the name. The flag↔field table lives in
/// `www/src/content/docs/scanner/reference/limits.md`, and the
/// `limit_flags_land_on_their_fields` test pins every pair; keep both in step
/// with any change here.
#[allow(clippy::field_reassign_with_default)] // conditional per-field overrides read cleaner than a struct literal
fn build_scan_options(cli: &Cli) -> ScanOptions {
    const MIB: u64 = 1024 * 1024;
    let compat = cli.clamav_compat;
    if compat {
        // The name reads like the mode you want when migrating. It is the
        // opposite: it narrows exav to a stock build's reach so a differential
        // run has a fair baseline, which means switching off detection exav
        // would otherwise deliver. Nobody should discover that from the exit
        // code of a production scan.
        eprintln!(
            "exav: --clamav-compat reduces detection capability on purpose \
             (narrower unpacking reach, ClamAV's smaller limits). It exists for \
             differential testing against clamscan. Do not use it in production."
        );
    }
    let mut opts = ScanOptions::default();
    // Report under ClamAV's vocabulary where the two engines name the same fact
    // differently. Affects names only: nothing is detected in one mode and not
    // the other.
    opts.clamav_compat = compat;
    // What a scan makes of an object too large to hold goes to the spill files
    // `--spill-dir` configures.
    opts.spill = Some(std::sync::Arc::new(spill::ScanSpill));

    // --max-input-bytes: per top-level file cap. exav default unlimited;
    // compat 100M.
    //
    // `0` is ClamAV's spelling of "no limit" for both size flags, and exav's own
    // `--max-scan-secs`/`--max-process-bytes` already read it that way. Taking it
    // literally instead turns a request for no limit into a limit of zero, which
    // refuses every file with a byte in it: the opposite of what was asked, and
    // an operator reading ClamAV's documentation has no reason to expect it. An
    // explicit `0` wins over the compat default: the flag was given.
    opts.max_scan_size = match cli.max_input_bytes {
        Some(0) => None,
        Some(v) => Some(v),
        None => compat.then_some(100 * MIB),
    };

    // What a scan may hold, unless --max-process-bytes lowers it
    // (`fit_limits_to_job_memory`): 1G extracted in total (`Limits::default`),
    // and ClamAV's 400M scan size under compat.
    if compat {
        opts.limits.max_extracted_bytes = 400 * MIB;
    }
    // --max-object-bytes: the global peak-buffer limit, so one knob governs
    // the largest single allocation on every materialization path.
    let no_limit_at_zero = |n: u64| if n == 0 { u64::MAX } else { n };
    if let Some(b) = cli.max_extracted_bytes.map(no_limit_at_zero) {
        opts.limits.max_extracted_bytes = b;
    }
    if let Some(b) = cli.max_bytecode_memory_bytes.map(no_limit_at_zero) {
        opts.limits.max_bytecode_memory_bytes = b;
    }
    if let Some(n) = cli.max_list_items.map(no_limit_at_zero) {
        opts.limits.max_list_items = Some(n);
    }
    if let Some(b) = cli.object_cache_bytes {
        opts.object_cache_bytes = b;
    }
    if let Some(b) = cli.object_cache_block_bytes {
        opts.object_cache_block_bytes = b;
    }
    if let Some(b) = cli.http_request_bytes {
        opts.http_request_bytes = b;
    }
    if let Some(s) = cli.http_timeout_secs {
        opts.http_timeout_secs = (s != 0).then_some(s);
    }
    if let Some(n) = cli.http_max_redirects {
        opts.http_max_redirects = (n != u32::MAX).then_some(n);
    }
    opts.http_redirect_private = cli.http_redirect_private;
    opts.http_spill = cli.http_spill;
    // Under compat, ClamAV's 10000 members; the flag, below, wins.
    if compat {
        opts.limits.max_members = 10_000;
    }
    for (p, setting) in [
        (&cli.max_buffer_bytes, FormatSetting::ObjectBytes),
        (&cli.max_members, FormatSetting::Members),
        (&cli.max_compression_ratio, FormatSetting::CompressionRatio),
    ] {
        if let Some(p) = p {
            p.apply(setting, &mut opts.limits);
        }
    }
    // --max-matcher-bytes: the cumulative scan-reach (CPU/time) limit. Decoupled
    // from memory: a streamed member is bounded by this, not by the buffer cap,
    // so raising it scans larger members (in RAM bounded by
    // --max-object-bytes) at the cost of scan time only.
    if let Some(s) = cli.max_scanned_bytes.map(no_limit_at_zero) {
        opts.limits.max_scanned_bytes = s;
    }
    if let Some(s) = cli.max_hole_bytes.map(no_limit_at_zero) {
        opts.limits.max_hole_bytes = s;
    }
    // --max-pcre-bytes: no limit by default; under compat, the 100M of
    // ClamAV's PCREMaxFileSize.
    opts.max_pcre_bytes = match cli.max_pcre_bytes {
        Some(0) => None,
        Some(v) => Some(v),
        None => compat.then_some(100 * MIB),
    };
    if let Some(n) = cli.max_regex_steps {
        opts.max_regex_steps = (n != 0).then_some(n);
    }
    if let Some(n) = cli.max_yara_steps {
        opts.max_yara_steps = (n != 0).then_some(n);
    }
    if let Some(n) = cli.max_matcher_steps {
        opts.max_matcher_steps = (n != 0).then_some(n);
    }
    if let Some(n) = cli.min_scan_bytes {
        opts.min_scan_bytes = n;
    }
    if let Some(n) = cli.max_pe_emulation_steps.map(no_limit_at_zero) {
        opts.limits.max_pe_emulation_steps = n;
    }
    if let Some(n) = cli.max_pe_stub_steps.map(no_limit_at_zero) {
        opts.limits.max_pe_stub_steps = n;
    }
    if let Some(n) = cli.max_pe_idle_steps.map(no_limit_at_zero) {
        opts.limits.max_pe_idle_steps = n;
    }
    // --max-unpack-depth: nesting depth. exav default 16; compat 17.
    if let Some(r) = cli.max_recursion.or_else(|| compat.then_some(17)) {
        opts.limits.max_recursion = r;
    }
    if let Some(n) = cli.max_carved_executables.map(no_limit_at_zero) {
        opts.limits.max_carved_executables = n;
    }
    if let Some(n) = cli.max_carved_archives.map(no_limit_at_zero) {
        opts.limits.max_carved_archives = n;
    }
    if let Some(n) = cli.max_base64_payloads.map(no_limit_at_zero) {
        opts.limits.max_base64_payloads = n;
    }
    if let Some(n) = cli.max_base64_runs.map(no_limit_at_zero) {
        opts.limits.max_base64_runs = n;
    }
    if let Some(n) = cli.max_page_assets.map(no_limit_at_zero) {
        opts.limits.max_page_assets = n;
    }
    if let Some(n) = cli.max_page_links.map(no_limit_at_zero) {
        opts.limits.max_page_links = n;
    }
    if let Some(n) = cli.max_bytecode_steps.map(no_limit_at_zero) {
        opts.limits.max_bytecode_steps = n;
    }
    if let Some(n) = cli.max_kdf_rounds.map(no_limit_at_zero) {
        opts.limits.max_kdf_rounds = n;
    }

    // Narrowing the unpacking reach to stock ClamAV's, and naming signatures the
    // way clamscan does, are both only ever wanted for a differential run, so
    // the preset is the whole interface; flags of their own would be two more
    // ways to ask for one mode.
    opts.restrict_extractors = compat;
    opts.unofficial_suffix = compat;
    // Decoders: exav-exclusive reach, on by default and off under
    // --clamav-compat for parity. An explicit --decode wins over the preset, as
    // every other flag here does, and --no-decode subtracts from whatever that
    // left, so the two never need a precedence rule between them.
    let decode = cli
        .decode
        .unwrap_or(if compat {
            policy::Decoders::none()
        } else {
            policy::Decoders::default()
        })
        .without(cli.no_decode.unwrap_or_else(policy::Decoders::none));
    opts.decode_base64 = decode.base64();

    // `clamav_heuristics` (PDF ObfuscatedNameObject, imphash `.imp` matching) is on
    // by default from `ScanOptions::default()` (a faithful out-of-the-box scan),
    // and `--clamav-compat` / `--detect exav-heuristics` keep it on. Nothing turns it
    // off from the CLI, so no assignment here.
    opts.passwords = cli.password.clone();
    opts.structured_cc_count = cli.structured_cc_count;
    opts.structured_ssn_count = cli.structured_ssn_count;
    // The detectors say what to look for; the partial policy says what a
    // verdict becomes. Two of the engine's `alert_*` fields belong to the
    // second question, not the first: they turn a condition into a detection
    // under ClamAV's own `Heuristics.Encrypted.*` / `Heuristics.Limits.*`
    // names, which is exactly what `--partial-as … =alert` asks for.
    let detect = detectors(cli);
    let partial_as = cli.partial_as.unwrap_or_default();
    opts.heuristics = detect.heuristics();
    opts.alert_macros = detect.macros();
    opts.alert_broken_media = detect.broken_media();
    opts.alert_packed = detect.packed();
    opts.alert_partition_intersection = detect.partition_intersection();
    opts.alert_broken = detect.broken();
    opts.alert_phishing = detect.phishing();
    opts.qr_codes = cli.qr_codes;
    if let Some(n) = cli.max_qr_pixels {
        opts.max_qr_pixels = (n > 0).then_some(n);
    }
    if let Some(n) = cli.max_qr_millis {
        opts.max_qr_millis = (n > 0).then_some(n);
    }
    if let Some(n) = cli.max_qr_codes {
        opts.max_qr_codes = (n > 0).then_some(n);
    }
    if let Some(n) = cli.max_qr_finders {
        opts.max_qr_finders = (n > 0).then_some(n);
    }
    if let Some(n) = cli.max_qr_grids {
        opts.max_qr_grids = (n > 0).then_some(n);
    }
    if let Some(n) = cli.max_qr_frames {
        opts.max_qr_frames = (n > 0).then_some(n);
    }
    if let Some(n) = cli.max_qr_draw_ops {
        opts.max_qr_draw_ops = (n > 0).then_some(n);
    }
    if let Some(n) = cli.max_qr_pages {
        opts.max_qr_pages = (n > 0).then_some(n);
    }
    if let Some(n) = cli.max_qr_grid_cells {
        opts.max_qr_grid_cells = (n > 0).then_some(n);
    }
    opts.alert_encrypted = partial_as.reports_encrypted_as_found();
    opts.alert_exceeds_max = partial_as.reports_limits_as_found();
    opts
}

/// Reject flag combinations where one would silently override the other.
///
/// The cost of accepting them is not cosmetic: `--profile --all-matches` would
/// emit a CSV header followed by non-CSV lines, and a client transport with
/// nothing to send to would scan nothing while looking like it had.
/// Build the spill settings from the flags and install them.
///
/// The budgets nest (RAM, then one object, then the process), so a
/// configuration that inverts the nesting is refused here rather than at the
/// first object large enough to expose it. An operator who sets a 4 GiB
/// per-object cap under a 1 GiB total has said two things that cannot both hold,
/// and finding out from a `UNSCANNABLE` verdict in production is finding out
/// late.
fn configure_spill(cli: &Cli) -> Result<(), String> {
    let d = spill::SpillConfig::default();
    // `0` reads as "no ceiling" here as it does on every other `--max-` size
    // flag. Turning spilling *off* is `--spill-dir off`, said out loud, because a
    // number that silently meant "none allowed" on one flag and "unlimited" on
    // its neighbours is how an operator ends up with the opposite of what they
    // configured.
    let no_ceiling = |v: Option<u64>, default: u64| match v {
        Some(0) => u64::MAX,
        Some(n) => n,
        None => default,
    };
    // `off` is a place a spilled object could go, spelled as the answer "it
    // doesn't", which is why it lives on this flag rather than a switch of its
    // own. `0` would not do: the neighbouring `--max-` flags read `0` as "no
    // ceiling", the opposite of turning something off.
    let off = cli
        .spill_dir
        .as_deref()
        .is_some_and(|d| d.as_os_str().eq_ignore_ascii_case("off"));
    let cfg = spill::SpillConfig {
        enabled: !off,
        dir: if off { None } else { cli.spill_dir.clone() },
        threshold: cli.spill_threshold.unwrap_or(d.threshold),
        max_object: no_ceiling(cli.max_spill_bytes, d.max_object),
        max_total: no_ceiling(cli.max_total_spill_bytes, d.max_total),
    };
    if !cfg.enabled {
        // The disk budgets describe a disk nothing will be written to, so they
        // are not checked against each other, but saying both is a
        // contradiction worth naming rather than silently resolving.
        if cli.max_spill_bytes.is_some() || cli.max_total_spill_bytes.is_some() {
            return Err("--spill-dir off leaves nothing for --max-spill-bytes / \
                 --max-total-spill-bytes to describe; drop one of them"
                .to_string());
        }
        spill::configure(cfg);
        return Ok(());
    }
    if let Some(dir) = &cfg.dir
        && !dir.is_dir()
    {
        return Err(format!(
            "--spill-dir {}: not a directory (use `off` to disable spilling)",
            dir.display()
        ));
    }
    // An *unlimited* per-object cap under a finite total is not the same
    // mistake: it says "the total is the only bound", which is coherent and is
    // what the total already enforces. The contradiction is a finite per-object
    // allowance no object could ever reach.
    if cfg.max_object != u64::MAX && cfg.max_object > cfg.max_total {
        return Err(format!(
            "--max-spill-bytes ({}) exceeds --max-total-spill-bytes ({}): no single object could \
             ever use its allowance",
            spill::human_bytes(cfg.max_object),
            spill::human_bytes(cfg.max_total)
        ));
    }
    if cfg.threshold > cfg.max_object {
        return Err(format!(
            "--spill-threshold-bytes ({}) exceeds --max-spill-bytes ({}): an object would be \
             refused the disk it only needs because it outgrew RAM",
            spill::human_bytes(cfg.threshold),
            spill::human_bytes(cfg.max_object)
        ));
    }
    spill::configure(cfg);
    Ok(())
}

/// What a `--connect` client can act on itself. Everything else exav accepts
/// configures scanning or serving, and a client does neither: it walks the paths,
/// hands each one to the daemon, and prints the reply the daemon decided.
///
/// The list is the honoured set rather than the ignored one, deliberately. A
/// flag added later is refused alongside `--connect` until somebody decides it is
/// client-side and adds it here, so the failure lands on whoever adds the flag
/// instead of on an operator whose size cap was never applied.
const CLIENT_HONOURS: &[&str] = &[
    // This process's own.
    "--no-sandbox",
    // Which daemon, and how the file gets there.
    "--connect",
    "--send-as",
    // Which paths, chosen here because the client walks the tree itself.
    "--files-from",
    "--no-recursive",
    "--exclude",
    "--exclude-dir",
    "--include",
    // What is printed, and where.
    "--quiet",
    "--verbose",
    "--json",
    "--log",
    "--bell",
    // Answered before a scan, or asked of the daemon on the wire.
    "--all-matches",
    "--ping",
    "--help",
    "--version",
];

/// Flags typed alongside `--connect` that the client cannot honour.
///
/// `--max-input-bytes 1M` on a client is a size cap nobody applies: it parses,
/// it looks like it is in force, and the daemon scans under its own limits.
/// exav's answer to a flag it cannot honour is to stop, and this is that answer
/// for the client: the same reasoning `--partial-as` already gets below,
/// applied to the rest of the engine rather than to the one flag someone
/// happened to try.
///
/// Only what is **typed** counts. A variable is a default for whatever the
/// container runs, so `docker exec … --connect` inside an image that sets
/// `EXAV_MAX_INPUT_BYTES` for its daemon is not a contradiction to refuse.
fn flags_the_client_cannot_honour(argv: &[String]) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for a in argv {
        // `-` is stdin.
        if a == "-" || !a.starts_with('-') {
            continue;
        }
        let bare = a.split('=').next().unwrap_or(a);
        // Short spellings map to the long name the message should name.
        let name = match bare {
            "-v" => "--verbose",
            "-h" => "--help",
            "-V" => "--version",
            other => other,
        };
        if !CLIENT_HONOURS.contains(&name) && !found.iter().any(|f| f == bare) {
            found.push(bare.to_string());
        }
    }
    found
}

/// The detectors this run switches on: `--detect` minus `--no-detect`.
///
/// One function because two callers need the same answer. `pua` is applied when
/// the database loads and the rest when a file is scanned, so the two read it
/// from different places, and a subtraction done in only one of them would load
/// the PUA databases for a run that asked not to detect PUA.
fn detectors(cli: &Cli) -> policy::Detectors {
    cli.detect
        .unwrap_or_default()
        .without(cli.no_detect.unwrap_or_default())
}

/// The command line and the environment, parsed as `Cli::parse` does, with the
/// matches kept so that where a setting came from can be asked.
fn parse_cli<I, T>(args: I) -> (Cli, clap::ArgMatches)
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let mut command = Cli::command();
    let matches = command
        .try_get_matches_from_mut(args)
        .unwrap_or_else(|e| e.exit());
    match Cli::from_arg_matches(&matches) {
        Ok(cli) => (cli, matches),
        Err(e) => e.format(&mut command).exit(),
    }
}

/// Drops the settings of a listener this run does not have, when only the
/// environment gave them, and returns one warning for each.
///
/// A variable is a default for whatever the container runs: an image that sets
/// `EXAV_MAX_JOBS_PER_WORKER` for its daemon also runs one-shot scans, and
/// `check_flag_conflicts` would refuse each of them. The same setting typed on
/// the command line is a contradiction and stays refused there.
fn drop_unused_env_settings(cli: &mut Cli, matches: &clap::ArgMatches) -> Vec<String> {
    use clap::parser::ValueSource;
    const CLAMD: &str = "--listen clamd://…";
    const WORKERS: &str = "--listen clamd://… or icap://…, or a count and paths to scan";
    const POOL: &str = "the worker pool (--listen clamd://… or icap://…, with --workers N)";
    let clamd = !clamd_endpoints(cli).is_empty();
    let scans = scan_listener(cli);
    let pool = scans && cli.workers.unwrap_or_else(default_workers) > 0;

    // One row per setting: its field, whether it has a value, whether the run
    // has what it needs, what that is, and how to drop it.
    struct Row(&'static str, bool, bool, &'static str, fn(&mut Cli));
    // A function, so that the closures passed to it become function pointers.
    fn row(
        id: &'static str,
        given: bool,
        available: bool,
        needs: &'static str,
        drop: fn(&mut Cli),
    ) -> Row {
        Row(id, given, available, needs, drop)
    }
    let rows = vec![
        row(
            "workers",
            cli.workers.is_some(),
            workers_apply(cli),
            WORKERS,
            |c| c.workers = None,
        ),
        row("allow_shutdown", cli.allow_shutdown, clamd, CLAMD, |c| {
            c.allow_shutdown = false
        }),
        // With a listener and no pool it is refused, not dropped.
        row(
            "thumbnail",
            cli.thumbnail,
            scans,
            "--listen clamd://… or http://…",
            |c| c.thumbnail = false,
        ),
        row(
            "max_thumbnail_secs",
            cli.max_thumbnail_secs.is_some(),
            cli.thumbnail && scans,
            "--thumbnail",
            |c| c.max_thumbnail_secs = None,
        ),
        row(
            "max_thumbnail_edge",
            cli.max_thumbnail_edge.is_some(),
            cli.thumbnail && scans,
            "--thumbnail",
            |c| c.max_thumbnail_edge = None,
        ),
        row(
            "max_thumbnail_bytes",
            cli.max_thumbnail_bytes.is_some(),
            cli.thumbnail && scans,
            "--thumbnail",
            |c| c.max_thumbnail_bytes = None,
        ),
        row(
            "max_thumbnail_pixels",
            cli.max_thumbnail_pixels.is_some(),
            cli.thumbnail && scans,
            "--thumbnail",
            |c| c.max_thumbnail_pixels = None,
        ),
        row(
            "thumbnail_fonts",
            !cli.thumbnail_fonts.is_empty(),
            cli.thumbnail && scans,
            "--thumbnail",
            |c| c.thumbnail_fonts = Vec::new(),
        ),
        row(
            "allow_reload",
            cli.allow_reload.is_some(),
            clamd,
            CLAMD,
            |c| c.allow_reload = None,
        ),
        row(
            "shutdown_wait",
            cli.shutdown_wait.is_some(),
            scans,
            "--listen clamd://… or icap://…",
            |c| c.shutdown_wait = None,
        ),
        row(
            "max_jobs_per_worker",
            cli.max_jobs_per_worker.is_some(),
            pool,
            POOL,
            |c| c.max_jobs_per_worker = None,
        ),
        // The daemon's own setting is the one in force for a client.
        row(
            "partial_as",
            cli.partial_as.is_some(),
            cli.connect.is_none(),
            "a scan made here, not by the daemon at --connect",
            |c| c.partial_as = None,
        ),
        row(
            "send_as",
            cli.send_as.is_some(),
            cli.connect.is_some(),
            "--connect ADDR",
            |c| c.send_as = None,
        ),
    ];

    let command = Cli::command();
    let mut said = Vec::new();
    for Row(id, given, available, needs, drop) in rows {
        if !given || available || matches.value_source(id) != Some(ValueSource::EnvVariable) {
            continue;
        }
        drop(cli);
        let arg = command
            .get_arguments()
            .find(|a| a.get_id() == id)
            .expect("a setting of Cli");
        said.push(format!(
            "ignoring {}: --{} needs {needs}, and this run has none",
            arg.get_env().unwrap_or_default().to_string_lossy(),
            arg.get_long().unwrap_or_default(),
        ));
    }
    said
}

/// Whether this run has a use for `--workers`: a scan listener takes either
/// worker model, a scan of paths a count.
fn workers_apply(cli: &Cli) -> bool {
    let scans_paths = !serves(cli)
        && cli.connect.is_none()
        && cli.build_db.is_none()
        && (!cli.paths.is_empty() || cli.file_list.is_some());
    scan_listener(cli) || (scans_paths && cli.workers != Some(0))
}

fn check_flag_conflicts(cli: &Cli) -> Result<(), String> {
    // The policy belongs to whoever scans. A client only ever sees the reply the
    // daemon already decided, so this flag would parse, look like it was in
    // force, and change nothing. And it cannot be made to work: once the daemon
    // has reported `OK` for something it passed, the fact is gone from the wire.
    if cli.partial_as.is_some() && cli.connect.is_some() {
        return Err(
            "--partial-as decides how a scan reports what it could not examine, so it \
             belongs to whatever does the scanning; set it on the daemon at --connect"
                .to_string(),
        );
    }
    if cli.connect.is_some() && serves(cli) {
        return Err(
            "--listen accepts connections and --connect makes one; a run does one or the \
             other"
                .to_string(),
        );
    }
    if !health_endpoints(cli).is_empty() && !serves(cli) {
        return Err(
            "--listen-health answers beside the listeners of --listen and has nothing to \
             report without one"
                .to_string(),
        );
    }
    if cli.json && cli.profile {
        return Err(
            "--json and --profile are two different output formats for a file scan".to_string(),
        );
    }
    if cli.allmatch && cli.profile {
        return Err(
            "--profile cannot report an all-match scan: one file yields many \
             detections and the row format has one verdict per file"
                .to_string(),
        );
    }
    let clamd = clamd_endpoints(cli);
    if cli.workers.is_some() && !workers_apply(cli) {
        return Err(
            "--workers needs --listen clamd://… or icap://…, or paths to scan, where it \
             takes a count"
                .to_string(),
        );
    }
    if cli.allow_shutdown && clamd.is_empty() {
        return Err(
            "--allow-shutdown answers the clamd SHUTDOWN command; it needs --listen clamd://… \
             (ICAP has no such request)"
                .to_string(),
        );
    }
    if cli.thumbnail && !scan_listener(cli) {
        return Err(
            "--thumbnail is offered by a listener; it needs --listen clamd://… or http://…"
                .to_string(),
        );
    }
    let of_thumbnails = [
        ("--max-thumbnail-secs", cli.max_thumbnail_secs.is_some()),
        ("--max-thumbnail-edge", cli.max_thumbnail_edge.is_some()),
        ("--max-thumbnail-bytes", cli.max_thumbnail_bytes.is_some()),
        ("--max-thumbnail-pixels", cli.max_thumbnail_pixels.is_some()),
        ("--thumbnail-fonts", !cli.thumbnail_fonts.is_empty()),
    ];
    if !cli.thumbnail
        && let Some((flag, _)) = of_thumbnails.iter().find(|(_, given)| *given)
    {
        return Err(format!("{flag} needs --thumbnail"));
    }
    if cli.allow_reload.is_some() && clamd.is_empty() {
        return Err(
            "--allow-reload is about the clamd RELOAD command; it needs --listen clamd://… \
             (ICAP has no such request)"
                .to_string(),
        );
    }
    if cli.shutdown_wait.is_some() && !scan_listener(cli) {
        return Err(
            "--shutdown-wait-secs is how long a stopping daemon waits; it needs \
             --listen clamd://… or icap://…"
                .to_string(),
        );
    }
    if let Some(send_as) = cli.send_as {
        let what = send_as.as_str();
        if cli.connect.is_none() {
            return Err(format!(
                "--send-as {what} says how to hand a file to a running daemon; it needs \
                 --connect ADDR"
            ));
        }
        // SCM_RIGHTS is a Unix-socket mechanism: there is no way to hand a
        // descriptor to the other end of a TCP connection, and a client that
        // quietly fell back to sending the path would scan a file on the
        // daemon's host that need not be the one named here.
        if send_as == SendAs::Fd
            && matches!(
                cli.connect.as_deref().map(endpoint::Endpoint::parse),
                Some(Ok(endpoint::Endpoint {
                    addr: endpoint::Addr::Tcp(_),
                    ..
                }))
            )
        {
            return Err(
                "--send-as fd passes a file descriptor over a Unix socket (SCM_RIGHTS), \
                 which a TCP connection cannot carry; --connect a socket path, or \
                 --send-as contents"
                    .to_string(),
            );
        }
        // One INSTREAM/FILDES request answers with one verdict, so an all-match
        // scan cannot be expressed by either. Reporting the first match under a
        // flag that asks for every match would hide the rest.
        if cli.allmatch && send_as.sends_contents() {
            return Err(format!(
                "--all-matches reports every matching signature, and --send-as {what} gets \
                 one verdict per file back; --send-as path for an all-match client scan"
            ));
        }
    }
    if serves(cli) && !cli.paths.is_empty() {
        return Err("--listen starts a server; it takes no paths to scan".to_string());
    }
    // A --connect client dials the address and honours none of its server-side
    // tunables, so an address carrying any is refused rather than quietly
    // dropped: a pasted listen address the operator believes is tuned. Only
    // the marked options count; a future client-side key passes through.
    if let Some(addr) = cli.connect.as_deref() {
        let e = endpoint::Endpoint::parse(addr).map_err(|e| format!("--connect: {e}"))?;
        if e.proto != endpoint::Proto::Clamd {
            return Err(
                "--connect hands files to a daemon over the clamd protocol: give its \
                 clamd:// address. Only --ping takes an icap:// or http:// one"
                    .to_string(),
            );
        }
        let dropped = e.server_side_options();
        if !dropped.is_empty() {
            return Err(format!(
                "--connect takes a bare address, but this one carries \
                     listener settings ({}); drop the query or move it to --listen",
                dropped.join(", "),
            ));
        }
    }
    // QR codes asked for in a build that cannot read them would scan as if
    // they had been read.
    #[cfg(not(feature = "qr"))]
    if cli.qr_codes {
        return Err("--qr needs a build with `--features qr`".to_string());
    }
    // The same for a detector this build does not have.
    #[cfg(not(feature = "phishing"))]
    if detectors(cli).phishing() {
        return Err(
            "--detect phishing (or all) needs a build with `--features phishing`; \
             --no-detect phishing leaves it out"
                .to_string(),
        );
    }
    #[cfg(not(feature = "dlp"))]
    if let Some(flag) = [
        ("--dlp-credit-cards", cli.structured_cc_count),
        ("--dlp-ssns", cli.structured_ssn_count),
    ]
    .iter()
    .find_map(|(flag, count)| count.map(|_| flag))
    {
        return Err(format!("{flag} needs a build with `--features dlp`"));
    }
    // Serving is chosen before `--build-db` is ever looked at, so without this
    // the pair does not fail: it silently serves, builds nothing, and leaves
    // the operator waiting on a database that is never written.
    if serves(cli) && cli.build_db.is_some() {
        return Err(
            "--listen starts a server and --build-db compiles a database; a run does one or \
             the other"
                .to_string(),
        );
    }
    // The build ends the run, so the files named beside it would go unscanned
    // and the run would still exit 0. A `--connect` client with paths never
    // gets to the build.
    if cli.build_db.is_some()
        && cli.connect.is_none()
        && (!cli.paths.is_empty() || cli.file_list.is_some())
    {
        return Err(
            "--build-db compiles the signatures of -d or --sig-dir and exits; it takes no paths \
             to scan"
                .to_string(),
        );
    }
    // An `icap://` address in a build with no ICAP listener is a listener that
    // was asked for and will never be bound: the shape of deployment that
    // believes it is scanning. Refused rather than ignored.
    #[cfg(not(feature = "icap"))]
    if listeners(cli)
        .unwrap_or_default()
        .iter()
        .chain(health_endpoints(cli).iter())
        .any(|e| e.proto == endpoint::Proto::Icap)
    {
        return Err("this build has no ICAP listener (build with `--features icap`)".to_string());
    }
    #[cfg(not(feature = "http-listen"))]
    if listeners(cli)
        .unwrap_or_default()
        .iter()
        .any(|e| e.proto == endpoint::Proto::Http)
    {
        return Err(
            "this build has no HTTP scan listener (build with `--features http-listen`)"
                .to_string(),
        );
    }
    Ok(())
}

/// Whether this run honours the clamd `SHUTDOWN` command.
///
/// **Refused by default.** A client that can reach the daemon must not be able
/// to stop it: a scanner that is not running does not report infected, it
/// reports nothing, and a pipeline that treats "no answer" as "fine" passes
/// everything. `--allow-shutdown` opts back into clamd's behaviour.
///
/// Every listening mode calls this one function. Three modes each deciding the
/// policy for themselves is how one of them ends up defaulting the other way.
fn shutdown_allowed(allow_shutdown: bool) -> bool {
    allow_shutdown
}

/// Signature count of the built-in EICAR-only baseline, computed once.
fn baseline_sig_count() -> usize {
    use std::sync::OnceLock;
    static N: OnceLock<usize> = OnceLock::new();
    *N.get_or_init(|| Scanner::builtin().signature_count())
}

/// Whether `db` carries no real detection capability beyond the built-in
/// baseline: an absent DB, an empty/junk `--sig-dir`, OR a *valid-but-empty*
/// loaded database (e.g. a build server that shipped a signature-less `.exavdb`).
/// Checking the loaded count, not just whether a source path exists, is what
/// makes this hard to fool: a reachable daemon in this state would report real
/// malware as clean, so a listening exav refuses it unless `--allow-no-db`.
fn is_effectively_empty(db: &Scanner) -> bool {
    db.signature_count() <= baseline_sig_count()
}

/// Gate a freshly-loaded database for a listener: refuse an effectively-empty
/// one (see [`is_effectively_empty`]) unless `--allow-no-db` opts into the
/// baseline (with a loud warning). Used as (and by) the reload closure, so an
/// emptied/corrupt volume never silently downgrades a running daemon to zero
/// coverage. `source` names the DB origin for the message.
fn guard_not_empty(db: Scanner, source: &str, allow_no_db: bool) -> Result<Scanner, String> {
    if is_effectively_empty(&db) {
        if !allow_no_db {
            return Err(format!(
                "{source} has no signature database, refusing to serve (near-zero coverage; \
                 real malware would be reported clean). Provide signatures, or pass \
                 --allow-no-db to serve the EICAR-only baseline (testing only)."
            ));
        }
        eprintln!(
            "exav: WARNING: {source} has no signatures, serving the built-in EICAR-only \
             baseline (--allow-no-db); near-zero coverage."
        );
    }
    Ok(db)
}

/// The load, then one warning naming what it had to leave out. Both the start
/// and a reload come through here.
fn load_db(cli: &Cli) -> Result<Scanner, String> {
    let db = read_db(cli)?;
    if let Some(line) = unread_warning(db.unread_files()) {
        eprintln!("{line}");
    }
    Ok(db)
}

fn unread_warning(unread: &[String]) -> Option<String> {
    const NAMED: usize = 3;
    if unread.is_empty() {
        return None;
    }
    let mut named = unread[..unread.len().min(NAMED)].join("; ");
    if unread.len() > NAMED {
        named.push_str(&format!("; and {} more", unread.len() - NAMED));
    }
    // One line, whatever a file name holds.
    let named = named.replace(char::is_control, "?");
    Some(format!(
        "exav: WARNING: {} signature files or folders were not loaded: {named}",
        unread.len()
    ))
}

fn read_db(cli: &Cli) -> Result<Scanner, String> {
    // `--clamav-compat` selects exact ClamAV naming: the `.UNOFFICIAL` suffix on
    // signatures from an unofficial database. Provenance is
    // recorded per signature at load, always; the suffix itself is applied at
    // report time from `ScanOptions::unofficial_suffix`, so one loaded database
    // serves both compat and non-compat scans.
    let suffix = cli.clamav_compat;
    let pua = detectors(cli).pua();
    let max_bytes = match cli.max_database_bytes {
        Some(0) => u64::MAX,
        Some(n) => n,
        None => loader::DEFAULT_MAX_DATABASE_BYTES,
    };
    if let Some(path) = &cli.database {
        return loader::load_with_limits(path, pua, suffix, max_bytes).map_err(|e| e.to_string());
    }
    if cli.sigs.is_dir() {
        // Use the data dir if it actually contains something loadable.
        if std::fs::read_dir(&cli.sigs)
            .map(|mut d| d.next().is_some())
            .unwrap_or(false)
        {
            return loader::load_with_limits(&cli.sigs, pua, suffix, max_bytes)
                .map_err(|e| e.to_string());
        }
    }
    Ok(Scanner::builtin())
}

fn scan_target(
    path: &Path,
    db: &Scanner,
    opts: &ScanOptions,
    cli: &Cli,
    filters: &Filters,
    totals: &mut Totals,
) {
    if path.is_dir() {
        let descent = descent(cli);
        // Parts of a byte-split archive, remembered as they go past. Only a
        // name that parses as one is kept, so a tree of ordinary files costs
        // one parse each and nothing is accumulated.
        let mut parts: Vec<PathBuf> = Vec::new();
        // The same for the volumes whose headers say how they join.
        let mut split: Vec<PathBuf> = Vec::new();
        let walk = walk_tree(path, Some(filters), descent);
        totals.dirs += walk.dirs;
        for e in &walk.errors {
            totals.errors += 1;
            errln(&e.line());
        }
        daemon::note_run(exit_number(totals));
        report_skipped(&walk.skipped, cli);
        for file in &walk.files {
            if is_volume_part(file) {
                parts.push(file.clone());
            }
            if is_split_candidate(file) {
                split.push(file.clone());
            }
        }
        in_order(
            &walk.files,
            folder_scans(cli),
            daemon::time_up,
            |file| examine_file(file, db, opts, cli),
            |file, done| match done {
                Some(done) => report_file(file, done, opts, cli, totals),
                None => report_missing(file, cli, totals),
            },
            end_timed_out,
        );
        // A set like `big.7z.001`, `.002`, `.003` is one archive cut into
        // pieces: no piece decodes on its own, so the `OK` lines above say
        // only that each fragment is not itself malware. Rejoin and scan the
        // archives they make.
        scan_volume_sets(&parts, db, opts, cli, totals);
        scan_split_sets(&split, None, db, opts, cli, totals);
    } else if !filters.file_skipped(path) {
        scan_one(path, db, opts, cli, totals);
        // One volume of a set named on its own: its siblings are looked for
        // next to it, and the archive they make is scanned too.
        if is_split_candidate(path) {
            let siblings = split_siblings(path);
            scan_split_sets(&siblings, Some(path), db, opts, cli, totals);
        }
    }
}

/// Whether a path's *filename* says it is a part of a set that is joined: a
/// byte-split part (`big.7z.001`), a RAR volume (`x.part1.rar`, `x.r00`), a ZIP
/// part (`x.z01`). Names only.
fn is_set_part(path: &Path) -> bool {
    use exav_core::unpack::volume::{Scheme, parse};
    is_volume_part(path)
        || path
            .file_name()
            .and_then(|n| parse(&n.to_string_lossy()))
            .is_some_and(|v| {
                matches!(
                    v.scheme,
                    Scheme::RarPart { .. } | Scheme::RarOld | Scheme::ZipSplit
                )
            })
}

/// Whether a path's *filename* could be a volume of a RAR, ZIP or CAB set:
/// a RAR volume's or a ZIP part's name, or a `.zip` (the last part of a ZIP
/// set) or a `.cab` (whose header says whether it has neighbours). Names only.
fn is_split_candidate(path: &Path) -> bool {
    use exav_core::unpack::volume::{Scheme, parse};
    let Some(name) = path.file_name().map(|n| n.to_string_lossy()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".zip")
        || lower.ends_with(".cab")
        || matches!(
            parse(&name).map(|v| v.scheme),
            Some(Scheme::RarPart { .. } | Scheme::RarOld | Scheme::ZipSplit)
        )
}

/// The regular files next to `path` that could be volumes of the same set
/// (itself included), by name. A symbolic link is not a sibling.
fn split_siblings(path: &Path) -> Vec<PathBuf> {
    let Some(dir) = path.parent().map(|p| {
        if p.as_os_str().is_empty() {
            Path::new(".")
        } else {
            p
        }
    }) else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| dir.join(e.file_name()))
        .filter(|p| is_split_candidate(p))
        .collect()
}

/// Rejoin the RAR, ZIP and CAB sets among `files` and scan each as one
/// archive. As [`scan_volume_sets`], per directory, reporting the archive under
/// its own name (`dir/big.zip`) and only when it is not clean: each volume's
/// own line already said that the fragment is not itself malware. `only`
/// limits the report to the set `only` is a part of.
fn scan_split_sets(
    files: &[PathBuf],
    only: Option<&Path>,
    db: &Scanner,
    opts: &ScanOptions,
    cli: &Cli,
    totals: &mut Totals,
) {
    for group in daemon::SameDir::groups(files) {
        let names = &group.names;
        let open_part = |name: &str| group.open(name);
        // The sets `only` is a part of, or every set.
        let wanted = only
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy());
        let relevant = |parts: Vec<(&str, &str)>| -> std::collections::HashSet<String> {
            parts
                .into_iter()
                .filter(|(name, _)| wanted.as_ref().is_none_or(|w| name == w))
                .map(|(_, set)| set.to_string())
                .collect()
        };
        let sets: Vec<SetResult> = if cli.allmatch {
            exav_core::analyze_split_sets_seekable_all(db, names, opts, open_part)
                .into_iter()
                .map(SetResult::from)
                .collect()
        } else {
            exav_core::analyze_split_sets_seekable(db, names, opts, open_part)
                .into_iter()
                .map(SetResult::from)
                .collect()
        };
        let relevant = relevant(
            sets.iter()
                .map(|s| (s.name.as_str(), s.set.as_str()))
                .collect(),
        );
        let mut seen = std::collections::HashSet::new();
        for s in sets.into_iter().filter(|s| relevant.contains(&s.set)) {
            report_set(group.dir, s, &mut seen, cli, totals);
        }
    }
}

/// Report a multi-volume set under the archive's own name, once per set and
/// only when it is not clean.
fn report_set(
    dir: &Path,
    s: SetResult,
    seen: &mut std::collections::HashSet<String>,
    cli: &Cli,
    totals: &mut Totals,
) {
    if !seen.insert(s.set.clone()) || s.is_clean() {
        return;
    }
    totals.scanned += 1;
    let shown = dir.join(&s.set).display().to_string();
    match s.scan {
        daemon::SetScan::First(report) => report_result(&shown, report, cli, totals),
        daemon::SetScan::All(found, outcome) => report_all(&shown, (found, outcome), cli, totals),
    }
}

/// Whether a path's *filename* marks it as one part of a byte-split archive.
/// Names only: nothing is opened to decide this.
fn is_volume_part(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| exav_core::unpack::volume::parse(&n.to_string_lossy()))
        .is_some_and(|v| v.scheme.is_byte_split())
}

/// Rejoin the multi-volume archives among `parts` and scan each as one file.
///
/// Reported under the archive's own name (`dir/big.7z`), not a fragment's: that
/// is the object that was scanned, and it is what an operator needs to see. The
/// per-part lines already printed stand: each said only that the fragment is
/// not itself malware, which remains true.
///
/// Grouped per directory: `a/big.7z.001` and `b/big.7z.002` are unrelated files
/// that happen to share a name, and splicing them would concatenate bytes
/// nothing ever wrote.
fn scan_volume_sets(
    parts: &[PathBuf],
    db: &Scanner,
    opts: &ScanOptions,
    cli: &Cli,
    totals: &mut Totals,
) {
    for group in daemon::SameDir::groups(parts) {
        let open_part = |name: &str| group.open(name);
        let sets: Vec<SetResult> = if cli.allmatch {
            exav_core::analyze_volume_sets_seekable_all(db, &group.names, opts, open_part)
                .into_iter()
                .map(SetResult::from)
                .collect()
        } else {
            exav_core::analyze_volume_sets_seekable(db, &group.names, opts, open_part)
                .into_iter()
                .map(SetResult::from)
                .collect()
        };
        // One line per *archive*, not per part: every part of a set carries the
        // same verdict, and repeating it once per fragment would be noise.
        let mut seen = std::collections::HashSet::new();
        for s in sets {
            report_set(group.dir, s, &mut seen, cli, totals);
        }
    }
}

/// Where one object's bytes are. A regular file is scanned in place; stdin
/// and a FIFO given as a path cannot seek, so they are held first (in RAM,
/// then a spill file), as the daemon holds a stream. Either way the object
/// gets the one scan.
enum Input<'a> {
    File(&'a Path),
    /// What was held, the stream's size as far as it was counted, and whether
    /// the count stopped before the stream's end (the size is then a floor).
    Held(daemon::Held, u64, daemon::Rest),
}

impl<'a> Input<'a> {
    fn open(path: &'a Path, opts: &ScanOptions) -> io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if std::fs::metadata(path)?.file_type().is_fifo() {
                return Self::hold(std::fs::File::open(path)?, opts);
            }
        }
        #[cfg(not(unix))]
        let _ = opts;
        Ok(Self::File(path))
    }

    /// Hold a stream up to one byte past `--max-input-bytes`, which is all the
    /// scan looks at. What is left is read only to learn the stream's size,
    /// up to the daemon's drain cap, so a stream that never ends cannot hold
    /// the scan.
    fn hold(mut r: impl io::Read, opts: &ScanOptions) -> io::Result<Self> {
        let limit = opts.max_scan_size.map_or(u64::MAX, |m| m.saturating_add(1));
        let held = daemon::buffer_to_seekable(&mut io::Read::take(&mut r, limit))?;
        let mut size = held.payload.len();
        let mut rest = daemon::Rest::Read;
        if held.short.is_some() || size >= limit {
            let drained = io::copy(
                &mut io::Read::take(&mut r, daemon::MAX_DRAIN_BYTES),
                &mut io::sink(),
            )?;
            size += drained;
            if drained == daemon::MAX_DRAIN_BYTES && io::Read::read(&mut r, &mut [0u8; 1])? > 0 {
                rest = daemon::Rest::Unread;
            }
        }
        Ok(Self::Held(held, size, rest))
    }

    fn size(&self) -> u64 {
        match self {
            Self::File(p) => std::fs::metadata(p).map(|m| m.len()).unwrap_or(0),
            Self::Held(_, n, _) => *n,
        }
    }

    fn scan(&self, db: &Scanner, opts: &ScanOptions) -> io::Result<exav_core::ScanReport> {
        match self {
            Self::File(p) => scan_path(db, p, opts),
            Self::Held(held, n, rest) => daemon::scan_held(db, opts, held, *n)
                .map(|(report, _)| daemon::size_counted(report, *n, *rest)),
        }
    }

    /// Every detection in the object, or `None` when it was not held whole.
    #[allow(clippy::type_complexity)]
    fn all_matches(
        &self,
        db: &Scanner,
        opts: &ScanOptions,
    ) -> io::Result<Option<(Vec<(String, exav_core::Method)>, exav_core::AllMatchOutcome)>> {
        match self {
            Self::File(p) => exav_core::analyze_all_path(db, p, opts).map(Some),
            Self::Held(held, n, rest) if held.short.is_none() => {
                let (found, mut outcome) = held.payload.all_matches(db, opts, *n)?;
                match &mut outcome {
                    exav_core::AllMatchOutcome::LimitsExceeded(reason) => {
                        daemon::size_floor(reason, *n, *rest);
                    }
                    exav_core::AllMatchOutcome::Several(verdicts) => {
                        for verdict in verdicts {
                            if let Verdict::LimitsExceeded { reason } = verdict {
                                daemon::size_floor(reason, *n, *rest);
                            }
                        }
                    }
                    _ => {}
                }
                Ok(Some((found, outcome)))
            }
            Self::Held(..) => Ok(None),
        }
    }
}

fn scan_one(path: &Path, db: &Scanner, opts: &ScanOptions, cli: &Cli, totals: &mut Totals) {
    let done = examine_file(path, db, opts, cli);
    report_file(path, done, opts, cli, totals);
}

/// The scan of one object, before it is reported.
enum Examined {
    /// The file could not be opened.
    Unopened(io::Error),
    Scanned {
        size: u64,
        scanned: io::Result<ScanReport>,
        /// The `--profile` row's figures, and the time the scan took.
        profile: (Option<exav_core::profile::Profile>, std::time::Duration),
    },
    /// Every detection, under `--all-matches`.
    All {
        size: u64,
        found: (Vec<(String, exav_core::Method)>, exav_core::AllMatchOutcome),
    },
}

fn examine_file(path: &Path, db: &Scanner, opts: &ScanOptions, cli: &Cli) -> Examined {
    match Input::open(path, opts) {
        Ok(input) => examine(&input, db, opts, cli),
        Err(e) => Examined::Unopened(e),
    }
}

/// The bytes of an input of `size` bytes a scan reads: its first
/// `--max-input-bytes` when it is larger.
fn scanned_of(size: u64, opts: &ScanOptions) -> u64 {
    opts.max_scan_size.map_or(size, |max| size.min(max))
}

/// Scan one object, named `path` in the output.
fn scan_input(
    path: &Path,
    input: &Input,
    db: &Scanner,
    opts: &ScanOptions,
    cli: &Cli,
    totals: &mut Totals,
) {
    let done = examine(input, db, opts, cli);
    report_file(path, done, opts, cli, totals);
}

/// Scan one object. Nothing is written, so this runs on any thread.
fn examine(input: &Input, db: &Scanner, opts: &ScanOptions, cli: &Cli) -> Examined {
    let size = input.size();
    if cli.allmatch {
        // An input not held whole has no all-match walk, and gets the
        // single-match scan, which scans the budgeted prefix before reporting
        // the limit.
        match daemon::contained(|| input.all_matches(db, opts)) {
            Ok(Some(found)) => return Examined::All { size, found },
            Ok(None) => {}
            Err(e) => {
                return Examined::Scanned {
                    size,
                    scanned: Err(e),
                    profile: Default::default(),
                };
            }
        }
    }
    // Isolate each file: a parser panic on a crafted input must not abort
    // the whole run, and must count as an error, never a clean result.
    let t0 = std::time::Instant::now();
    let profiled = cli.profile && !cli.allmatch;
    if profiled {
        exav_core::profile::enable();
    }
    let scanned = daemon::contained(|| input.scan(db, opts));
    let prof = if profiled {
        exav_core::profile::take()
    } else {
        None
    };
    Examined::Scanned {
        size,
        scanned,
        profile: (prof, t0.elapsed()),
    }
}

/// Write what the scan of the object named `path` gave, and count it.
fn report_file(path: &Path, done: Examined, opts: &ScanOptions, cli: &Cli, totals: &mut Totals) {
    totals.scanned += 1;
    let name = path.display().to_string();
    let (size, mut scanned, (prof, wall)) = match done {
        Examined::Unopened(e) => return report_error(&name, &e.to_string(), cli, totals),
        Examined::All { size, found } => {
            // Counted here as well as on the single-match path: a summary
            // reporting "Data scanned: 0.00 MB" for a multi-megabyte archive
            // reads exactly like a scan that skipped its contents.
            totals.data_scanned += scanned_of(size, opts);
            return report_all(&name, found, cli, totals);
        }
        Examined::Scanned {
            size,
            scanned,
            profile,
        } => (size, scanned, profile),
    };
    totals.data_scanned += scanned_of(size, opts);
    if cli.profile && !cli.allmatch {
        // `--profile` returns before `report_result`, so the partial policy has
        // to be applied here too. Without it `--partial-as` reaches every mode
        // except this one: the same files would exit 3 under `--profile` and 0
        // without it, and the CSV would name a verdict the operator asked to be
        // reported as something else.
        if let Ok(r) = &mut scanned {
            policy::apply(r, policy::current());
        }
        let (verdict, sig) = match &scanned {
            Ok(r) => {
                let v = &r.verdict;
                // Counted, not just labelled, and counted the way `report_result`
                // counts: through the exhaustive `VerdictCategory`. The CSV row
                // records what happened, but the exit code is the machine-readable
                // answer, and a run whose files all hit limits exiting 0 tells a
                // script every one of them was scanned and clean.
                match v.category() {
                    VerdictCategory::Infected => totals.infected += 1,
                    // As in `report_result`: `--partial-as error` changes no
                    // verdict, only which counter (and so which exit code)
                    // this object contributes to.
                    VerdictCategory::Partial => {
                        if policy::current().for_tag(v.status_tag()) == policy::PartialStatus::Error
                        {
                            totals.errors += 1;
                        } else {
                            totals.limits += 1;
                        }
                    }
                    VerdictCategory::Clean => {}
                }
                match v {
                    Verdict::Clean => ("clean", String::new()),
                    Verdict::Infected { signature, .. } => ("infected", signature.clone()),
                    Verdict::LimitsExceeded { reason } => ("limits", reason.clone()),
                    Verdict::Unscannable { reason } => ("unscannable", reason.clone()),
                    Verdict::PasswordProtected { reason } => ("password-protected", reason.clone()),
                    // `Verdict` is `#[non_exhaustive]`. This is a profiling
                    // column, not a verdict decision (the counters above already
                    // classified it), so an unrecognised outcome is labelled
                    // rather than guessed at, and never labelled clean.
                    _ => ("other", String::new()),
                }
            }
            Err(e) if daemon::scan_panicked(e) => {
                totals.errors += 1;
                ("panic", String::new())
            }
            Err(e) => {
                totals.errors += 1;
                ("error", e.to_string())
            }
        };
        daemon::note_run(exit_number(totals));
        println!(
            "{}",
            perf::row(path, verdict, &sig, prof.as_ref(), wall, size)
        );
        return;
    }
    match scanned {
        Ok(report) => report_result(&name, report, cli, totals),
        Err(e) => report_error(&name, &e.to_string(), cli, totals),
    }
}

/// Name a file of a folder scan that the time limit left unscanned. Never an
/// `OK`, whatever `--partial-as` says; it says only which code the run ends
/// with ([`daemon::oneshot_exit_code`]).
fn report_missing(path: &Path, cli: &Cli, totals: &mut Totals) {
    let name = path.display().to_string();
    let reason = "not scanned, --max-scan-secs was reached";
    if daemon::timeout_is_error() {
        return report_error(&name, reason, cli, totals);
    }
    let line = format!("{name}: {reason} LIMITS-EXCEEDED PARTIAL");
    if cli.profile {
        errln(&line);
    } else if cli.json {
        println!(
            "{}",
            serde_json::json!({
                "file": name, "status": "PARTIAL", "category": "LIMITS-EXCEEDED",
                "reason": reason
            })
        );
    } else {
        outln!("{line}");
    }
}

/// End a run whose time was up while a folder scan was collecting results.
fn end_timed_out() {
    errln(
        "exav: scan exceeded --max-scan-secs; the files listed as not scanned, and whatever \
         came after the folder, were not scanned",
    );
    #[cfg(unix)]
    std::process::exit(daemon::oneshot_exit_code());
}

/// Report a file that could not be scanned, and count it.
///
/// In `--json` mode this emits an object like every other result. Printing only
/// to stderr leaves a JSONL consumer with fewer objects than it sent paths, and
/// nothing in the stream saying which path is missing or why; under
/// `--quiet` there is no trace at all. A record that says "error" is the
/// difference between a consumer that can react and one that cannot tell.
fn report_error(name: &str, message: &str, cli: &Cli, totals: &mut Totals) {
    totals.errors += 1;
    daemon::note_run(exit_number(totals));
    if cli.json {
        println!(
            "{}",
            // `category` sub-classifies a PARTIAL and appears nowhere else, so a
            // pipeline filtering on it returns nothing rather than failing. It
            // carried a lowercase `"error"` here, which was both a second
            // vocabulary for one field and the only lowercase status word
            // anywhere: the human line, the clamd wire and the ICAP headers all
            // say ERROR. `reason` is the name the other three surfaces give the
            // explanation, `detail` was this one site's own.
            serde_json::json!({
                "file": name, "status": "ERROR", "reason": message
            })
        );
    } else {
        errln(&format!("{name}: {message} ERROR"));
    }
}

/// Print an error line to stderr and mirror it into `--log`. Not silenced by
/// `--quiet`, which drops the `OK` lines and the summary, never an error.
fn errln(line: &str) {
    err_bytes(line.as_bytes());
}

/// [`errln`] for a line that is bytes.
fn err_bytes(line: &[u8]) {
    use std::io::Write;
    let line = &*shown_line(line);
    let mut err = io::stderr().lock();
    err.write_all(line)
        .and_then(|()| err.write_all(b"\n"))
        .unwrap_or_else(|e| panic!("failed printing to stderr: {e}"));
    log_line(line);
}

/// Scan stdin: held like any stream, then the same per-object path as a file,
/// so `--all-matches`, `--profile` and the totals apply to it too.
fn scan_stdin(db: &Scanner, opts: &ScanOptions, cli: &Cli, totals: &mut Totals) {
    let name = Path::new("stdin");
    match Input::hold(io::stdin().lock(), opts) {
        Ok(input) => scan_input(name, &input, db, opts, cli, totals),
        Err(e) => {
            totals.scanned += 1;
            report_error("stdin", &e.to_string(), cli, totals);
        }
    }
}

/// Scan an http(s):// URL via range requests. One within `--max-object-bytes`
/// is fetched whole; a larger one is read through the block cache, or from a
/// spill file with `--http-spill`.
#[cfg(feature = "http-scan")]
fn scan_url(url: &str, db: &Scanner, opts: &ScanOptions, cli: &Cli, totals: &mut Totals) {
    totals.scanned += 1;
    let object = match exav_core::source::open_http_object(url, opts) {
        Ok(r) => r,
        Err(e) => {
            report_error(url, &e.to_string(), cli, totals);
            return;
        }
    };
    match daemon::contained(|| object.scan(db, opts)) {
        Ok(report) => report_result(url, report, cli, totals),
        Err(e) => report_error(url, &e.to_string(), cli, totals),
    }
}

/// Where `--connect` points, parsed. `None` when it was not given.
fn connect_endpoint(cli: &Cli) -> Option<endpoint::Endpoint> {
    endpoint::Endpoint::parse(cli.connect.as_deref()?).ok()
}

/// The daemon endpoint this client talks to, as it appears in messages.
fn client_endpoint(cli: &Cli) -> String {
    connect_endpoint(cli)
        .map(|e| e.to_string())
        .unwrap_or_else(|| "no endpoint".to_string())
}

/// Open one connection to the daemon, over a unix socket or TCP.
fn client_dial(cli: &Cli) -> io::Result<Box<dyn ReadWrite>> {
    match connect_endpoint(cli).map(|e| e.addr) {
        Some(endpoint::Addr::Tcp(addr)) => Ok(Box::new(std::net::TcpStream::connect(addr)?)),
        #[cfg(unix)]
        Some(endpoint::Addr::Unix { path, .. }) => {
            Ok(Box::new(std::os::unix::net::UnixStream::connect(path)?))
        }
        #[cfg(not(unix))]
        Some(endpoint::Addr::Unix { .. }) => Err(io::Error::other(
            "a Unix-socket address needs a Unix platform",
        )),
        None => Err(io::Error::other("--connect ADDR required for client mode")),
    }
}

/// Which endpoint `--ping` should probe, and over which protocol.
///
/// `--connect` when the caller named one; otherwise the listener this same
/// configuration serves, clamd first because that is the protocol with a
/// one-word health command. Reading the serving configuration is the point: a
/// health check written against a fixed address is wrong the moment
/// `EXAV_LISTEN` moves the port or asks for ICAP instead.
fn ping_target(cli: &Cli) -> Result<endpoint::Endpoint, String> {
    if cli.connect.is_some() {
        return connect_endpoint(cli).ok_or_else(|| "--connect address is not valid".to_string());
    }
    // A health listener first: it answers while the others are busy, which is
    // when a health check matters.
    let health = endpoint::health_listeners_of(&cli.listen_health)?;
    let found = if health.is_empty() {
        listeners(cli)?
    } else {
        health
    };
    found
        .iter()
        .find(|e| e.proto == endpoint::Proto::Clamd)
        .or_else(|| found.first())
        .cloned()
        .ok_or_else(|| {
            "nothing to ping: pass --connect ADDR, or run where --listen/EXAV_LISTEN is set"
                .to_string()
        })
}

/// Ask the daemon at `target` whether it is answering.
///
/// One exchange in the protocol the endpoint actually speaks (`PING`/`PONG` on
/// clamd, `OPTIONS` on ICAP), because a TCP connect alone goes green on a daemon
/// that accepts and then answers nothing, which is the failure a health check
/// exists to catch.
///
/// `scans`: an http `target` is a scan listener, not a health one.
fn ping_once(target: &endpoint::Endpoint, scans: bool) -> io::Result<String> {
    use std::io::{Read as _, Write as _};
    let mut conn: Box<dyn ReadWrite> = match &target.addr {
        endpoint::Addr::Tcp(addr) => Box::new(std::net::TcpStream::connect(addr)?),
        #[cfg(unix)]
        endpoint::Addr::Unix { path, .. } => {
            Box::new(std::os::unix::net::UnixStream::connect(path)?)
        }
        #[cfg(not(unix))]
        endpoint::Addr::Unix { .. } => {
            return Err(io::Error::other(
                "a Unix-socket address needs a Unix platform",
            ));
        }
    };
    let (probe, want): (&[u8], &str) = match target.proto {
        endpoint::Proto::Clamd => (b"PING\n", "PONG"),
        endpoint::Proto::Icap => (
            b"OPTIONS icap://localhost/avscan ICAP/1.0\r\nHost: localhost\r\n\r\n",
            "ICAP/1.0 200",
        ),
        endpoint::Proto::Http if scans => (
            b"GET /api/v1.0/version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            "HTTP/1.1 200",
        ),
        endpoint::Proto::Http => (
            b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            "HTTP/1.1 200",
        ),
    };
    conn.write_all(probe)?;
    conn.flush()?;
    let mut buf = [0u8; 256];
    let n = conn.read(&mut buf)?;
    let reply = String::from_utf8_lossy(&buf[..n]).trim().to_string();
    if reply.starts_with(want) || reply.contains(want) {
        Ok(reply.lines().next().unwrap_or_default().to_string())
    } else {
        Err(io::Error::other(format!(
            "expected {want}, got {:?}",
            reply.lines().next().unwrap_or_default()
        )))
    }
}

/// `--ping`: report whether the daemon answers, and exit.
fn run_ping(cli: &Cli) -> ExitCode {
    // `clamdscan --ping 1` means one attempt; `clamdscan --ping 5:2` means five,
    // two seconds apart. exav probes once and leaves retrying to whatever is
    // asking, but a number here came from someone expecting attempts, and
    // silently treating it as a file to scan (or ignoring it) would let them
    // believe they had configured a retry they have not.
    if !cli.paths.is_empty() {
        eprintln!(
            "exav: --ping takes no arguments and probes once; it does not take clamdscan's \
             attempts[:interval]. Retry around it: a HEALTHCHECK's --retries, or a loop."
        );
        return ExitCode::from(2);
    }
    let target = match ping_target(cli) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("exav: {e}");
            return ExitCode::from(2);
        }
    };
    // An http address given to `--connect` may be either kind of listener.
    let either = cli.connect.is_some() && target.proto == endpoint::Proto::Http;
    let scans = either || listeners(cli).is_ok_and(|l| l.contains(&target));
    let asked = ping_once(&target, scans).or_else(|e| {
        if either {
            ping_once(&target, false)
        } else {
            Err(e)
        }
    });
    match asked {
        Ok(reply) => {
            println!("{target}: {reply}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("exav: {target} is not answering: {e}");
            ExitCode::from(2)
        }
    }
}

/// [`client_dial`] for the callers whose failure ends the run: reports the
/// endpoint that could not be reached and hands back the exit code.
fn client_connect(cli: &Cli) -> Result<Box<dyn ReadWrite>, ExitCode> {
    client_dial(cli).map_err(|e| {
        eprintln!("exav: connect {}: {e}", client_endpoint(cli));
        ExitCode::from(2)
    })
}

/// Read one NUL-terminated reply, without the terminator or trailing blanks.
/// `None` means the daemon closed the connection instead of answering.
fn read_reply(r: &mut impl std::io::BufRead) -> io::Result<Option<String>> {
    Ok(read_reply_bytes(r)?.map(|b| String::from_utf8_lossy(&b).into_owned()))
}

/// [`read_reply`] as bytes: a file name that is not UTF-8 stays as the daemon
/// wrote it. A reply the connection closed on before its terminator is an
/// error: what is missing may be what made it a detection or a failure.
fn read_reply_bytes(r: &mut impl std::io::BufRead) -> io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    if r.read_until(0, &mut buf)? == 0 {
        return Ok(None);
    }
    if buf.pop_if(|last| *last == 0).is_none() {
        return Err(io::Error::other(format!(
            "the daemon's reply was cut short: {}",
            String::from_utf8_lossy(buf.trim_ascii_end())
        )));
    }
    buf.truncate(buf.trim_ascii_end().len());
    Ok(Some(buf))
}

/// Read every reply a command produced, up to the daemon closing the
/// connection. That close is the end marker for anything sent outside a
/// session, and the only one a command whose reply count is not announced
/// (`CONTSCAN`, `ALLMATCHSCAN`) has.
///
/// The second half of the pair is the reason the stream ended, when it ended
/// badly. The lines that did arrive are still returned, because they name files
/// with verdicts; what must not happen is treating them as the complete answer,
/// which would call a tree clean on the strength of the part of it that was
/// scanned before the connection broke.
fn read_replies_until_close(r: &mut impl std::io::BufRead) -> (Vec<Vec<u8>>, Option<String>) {
    let mut out = Vec::new();
    loop {
        match read_reply_bytes(r) {
            Ok(Some(line)) => {
                if !line.is_empty() {
                    out.push(line);
                }
            }
            Ok(None) => return (out, None),
            Err(e) => return (out, Some(e.to_string())),
        }
    }
}

/// With `--verbose`, name the command the client is about to send and what it
/// names. A daemon reply carries a verdict and nothing else, so which daemon
/// answered and what it was asked is the informational detail client mode has;
/// `--json` is a machine stream and gets none of it.
fn client_verbose_cmd(cli: &Cli, verb: &str, target: &str) {
    if cli.verbose && !cli.json {
        println!("  [{verb}] {}", exav_core::unpack::tree::shown_text(target));
    }
}

/// With `--verbose`, name the daemon that is about to answer: the endpoint the
/// client reached and the engine/signature version it reports. Best-effort: a
/// daemon that cannot be reached is reported by the scan itself.
fn client_banner(cli: &Cli) {
    use std::io::{BufReader, Write};
    if !cli.verbose || cli.json {
        return;
    }
    let endpoint = client_endpoint(cli);
    let Ok(mut c) = client_dial(cli) else {
        return;
    };
    if c.write_all(b"zVERSION\0").and_then(|()| c.flush()).is_err() {
        return;
    }
    let mut r = BufReader::new(c.try_clone_box());
    if let Ok(Some(v)) = read_reply(&mut r) {
        println!("  [daemon] {endpoint} {v}");
    }
}

/// Send one `INSTREAM` request: the command, then the payload in
/// length-prefixed chunks, then the zero-length terminator that tells the
/// daemon the file is complete.
///
/// A read failure part-way through returns *without* that terminator, so the
/// daemon answers a prefix with an error rather than a clean verdict on a file
/// nobody finished sending.
fn send_instream<W: std::io::Write, R: io::Read>(w: &mut W, mut src: R) -> io::Result<()> {
    // Big enough that a large file is not a syscall per kilobyte, small enough
    // that the client holds one of these and not the file.
    const CHUNK: usize = 64 * 1024;
    w.write_all(b"zINSTREAM\0")?;
    write_chunks(w, &mut src, &mut vec![0u8; CHUNK])?;
    w.write_all(&0u32.to_be_bytes())?;
    w.flush()
}

/// The chunk sequence itself (no command, no terminator), shared by `INSTREAM`
/// and the per-file payloads of an `EXINSTREAM MULTI` request.
fn write_chunks<W: std::io::Write, R: io::Read>(
    w: &mut W,
    src: &mut R,
    buf: &mut [u8],
) -> io::Result<()> {
    loop {
        let n = match src.read(buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        w.write_all(&(n as u32).to_be_bytes())?;
        w.write_all(&buf[..n])?;
    }
}

/// Replace the daemon's own name for a streamed target with the local one.
///
/// `INSTREAM` answers about `stream` and `FILDES` about `fd` (clamd says which,
/// `fd[10]`); neither means anything to whoever named a file on the command
/// line, and clamdscan rewrites the same way. A protocol-level error (`No file
/// descriptor received.`) is left alone: it is about the request, not about a
/// file.
fn retarget(line: &str, target: &str) -> String {
    let numbered = || {
        let (number, rest) = line.strip_prefix("fd[")?.split_once("]: ")?;
        number.bytes().all(|b| b.is_ascii_digit()).then_some(rest)
    };
    let rest = line
        .strip_prefix("stream: ")
        .or_else(|| line.strip_prefix("fd: "))
        .or_else(numbered);
    match rest {
        Some(rest) => format!("{target}: {rest}"),
        None => line.to_string(),
    }
}

/// Stream one source's bytes to the daemon over a connection of its own, and
/// return the reply line under the local name.
///
/// A connection per target rather than one `IDSESSION` batch: a local read that
/// fails mid-stream leaves the connection carrying half a request, and dropping
/// it is the only way back to a known state. It is also what clamdscan does.
fn client_stream(cli: &Cli, target: &str, src: impl io::Read) -> io::Result<String> {
    use std::io::BufReader;
    let mut conn = client_dial(cli)?;
    send_instream(&mut conn, src)?;
    let mut r = BufReader::new(conn.try_clone_box());
    match read_reply(&mut r)? {
        Some(line) => Ok(retarget(&line, target)),
        None => Err(io::Error::other("daemon closed without replying")),
    }
}

/// Pass one open file to the daemon by descriptor (`FILDES`), over a connection
/// of its own, and return the reply line under the local name. The daemon reads
/// the file through the descriptor, so it needs no permission on the path and
/// no view of this filesystem at all.
#[cfg(unix)]
fn client_fdpass(cli: &Cli, path: &Path) -> io::Result<String> {
    use std::io::BufReader;
    use std::os::fd::AsFd;
    let Some(endpoint::Addr::Unix { path: sock, .. }) = connect_endpoint(cli).map(|e| e.addr)
    else {
        return Err(io::Error::other(
            "--send-as fd needs --connect on a Unix socket path",
        ));
    };
    let file = std::fs::File::open(path)?;
    let stream = std::os::unix::net::UnixStream::connect(sock)?;
    daemon::send_fildes(&stream, file.as_fd())?;
    let mut r = BufReader::new(stream.try_clone()?);
    match read_reply(&mut r)? {
        Some(line) => Ok(retarget(&line, &path.display().to_string())),
        None => Err(io::Error::other("daemon closed without replying")),
    }
}

/// Hand one local file to the daemon by contents or by descriptor, as
/// `--send-as` asked.
fn client_send_file(cli: &Cli, path: &Path) -> io::Result<String> {
    let name = path.display().to_string();
    #[cfg(unix)]
    if cli.send_as == Some(SendAs::Fd) {
        client_verbose_cmd(cli, "FILDES", &name);
        return client_fdpass(cli, path);
    }
    client_verbose_cmd(cli, "INSTREAM", &name);
    client_stream(cli, &name, std::fs::File::open(path)?)
}

/// Send the parts of one directory's byte-split archives together
/// (`EXINSTREAM MULTI`) so the daemon rejoins them and scans the archive they
/// form, reporting the verdict on each part.
///
/// Streaming each part on its own would collect a clean answer per fragment:
/// true of every fragment, and no answer at all about the archive, which is the
/// object the malware is in. In path mode the daemon does this job from
/// `CONTSCAN`; here the bytes have to be sent together for it to be possible.
///
/// `--send-as fd` sends its parts this way too: `FILDES` carries one descriptor
/// per request, so there is no fd-passing form of "these files are one archive".
fn client_stream_set(cli: &Cli, dir: &Path, parts: &[PathBuf], totals: &mut Totals) {
    let dirname = dir.display().to_string();
    client_verbose_cmd(cli, "EXINSTREAM MULTI", &dirname);
    let reply = match client_send_set(cli, parts) {
        Ok(r) => r,
        Err(e) => {
            report_error(&dirname, &e.to_string(), cli, totals);
            return;
        }
    };
    let doc: serde_json::Value = match serde_json::from_str(&reply) {
        Ok(v) => v,
        Err(e) => {
            report_error(
                &dirname,
                &format!("unreadable EXINSTREAM reply: {e}"),
                cli,
                totals,
            );
            return;
        }
    };
    let Some(entries) = doc.get("files").and_then(|f| f.as_array()) else {
        let msg = doc
            .get("reason")
            .and_then(|m| m.as_str())
            .unwrap_or("the daemon refused the request");
        report_error(&dirname, msg, cli, totals);
        return;
    };
    for (part, entry) in parts.iter().zip(entries) {
        totals.scanned += 1;
        print_daemon_reply(
            set_entry_line(&part.display().to_string(), entry).as_bytes(),
            cli,
            totals,
        );
    }
    // Short of a verdict per part, the batch answered about files it never
    // received; "all clean" over a list that stopped early is not an answer
    // about this directory.
    if entries.len() < parts.len() || doc.get("truncated") == Some(&serde_json::Value::Bool(true)) {
        report_error(
            &dirname,
            "the daemon answered for fewer files than were sent",
            cli,
            totals,
        );
    }
}

/// The `EXINSTREAM MULTI` request itself: `<u32 name_len><name>` plus the
/// ordinary chunk sequence per file, ended by a zero-length name. Returns the
/// single JSON reply line.
fn client_send_set(cli: &Cli, parts: &[PathBuf]) -> io::Result<String> {
    use std::io::{BufReader, Write};
    let mut conn = client_dial(cli)?;
    conn.write_all(b"zEXINSTREAM MULTI\0")?;
    let mut buf = vec![0u8; 64 * 1024];
    for p in parts {
        // A name is a label the daemon uses to recognise volume numbering, never
        // a path it opens, so the file name alone is what it needs.
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        conn.write_all(&(name.len() as u32).to_be_bytes())?;
        conn.write_all(name.as_bytes())?;
        let mut f = std::fs::File::open(p)?;
        write_chunks(&mut conn, &mut f, &mut buf)?;
        conn.write_all(&0u32.to_be_bytes())?;
    }
    conn.write_all(&0u32.to_be_bytes())?;
    conn.flush()?;
    let mut r = BufReader::new(conn.try_clone_box());
    match read_reply(&mut r)? {
        Some(line) => Ok(line),
        None => Err(io::Error::other("daemon closed without replying")),
    }
}

/// Render one `EXINSTREAM MULTI` verdict entry as the clamd-style line the rest
/// of the client already knows how to count, print and log.
fn set_entry_line(target: &str, entry: &serde_json::Value) -> String {
    let field = |k: &str| entry.get(k).and_then(|v| v.as_str()).unwrap_or_default();
    // The daemon marks an entry whose verdict came from the rejoined archive
    // rather than from the part itself; the reader needs to know which archive.
    let from_set = match entry.get("set").and_then(|v| v.as_str()) {
        Some(s) => format!(" (in {s})"),
        None => String::new(),
    };
    // The same grammar every other line uses (`reason CATEGORY STATUS`), built
    // from the reply's own `status` / `category` / `reason`. The wire word for a
    // partial is `ERROR`, as it is everywhere on the clamd protocol.
    match field("status") {
        "OK" => format!("{target}: OK"),
        "FOUND" => format!("{target}: {} FOUND{from_set}", field("signature")),
        "PARTIAL" => format!(
            "{target}: {} {} ERROR{from_set}",
            field("reason"),
            field("category")
        ),
        _ => format!("{target}: {} ERROR", field("reason")),
    }
}

/// Client mode: connect to a running daemon and scan the given paths via the
/// clamd-compatible protocol (one `SCAN <abspath>` per file, each on a
/// connection of its own). The daemon already holds the DB, so this pays no
/// load cost.
///
/// A directory names a tree here whatever `--no-recursive` says: the daemon
/// descends into any path it is handed, and the client walks the tree itself so
/// the filter flags apply to it.
///
/// `--send-as contents`/`fd`, and `-`, send the file itself instead of its path,
/// so a daemon that shares no filesystem with this host can still answer.
fn run_client(cli: &Cli) -> ExitCode {
    use std::collections::BTreeMap;

    let started = std::time::Instant::now();
    // Expand the requested paths into individual files (the client walks dirs so
    // replies stay one-per-command and order is predictable).
    // The same walker the local scan uses, so `--exclude`/`--include` apply here
    // too and an unreachable path is reported rather than dropped.
    let filters = match Filters::compile(cli) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("exav: bad filter pattern: {e}");
            return ExitCode::from(2);
        }
    };
    client_banner(cli);

    // Sending contents means the client does its own walking: the daemon gets
    // bytes, not a tree it could descend.
    let sending_contents = cli.send_as.unwrap_or_default().sends_contents();
    // `-` is stdin. There is no path to name, so it goes as content whatever the
    // mode, which is exactly why it works against a daemon on another host.
    let mut scan_stdin = false;
    let mut files = Vec::new();
    let mut walk_errors = Vec::new();
    // Parts of a byte-split set, so the rejoined archive is scanned rather than
    // only its fragments. The daemon holds the database, so the rejoin has to
    // happen there: by path the client asks for it with CONTSCAN over the
    // directory, and by content with one `EXINSTREAM MULTI` per directory.
    let mut rejoin_dirs: Vec<PathBuf> = Vec::new();
    let mut stream_sets: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
    for p in &cli.paths {
        if p.as_os_str() == "-" {
            scan_stdin = true;
        // A directory recurses by default in client mode, with or without `-r`:
        // clamdscan has no such flag, so a command line migrated from it names a
        // tree and expects the tree scanned, and the daemon descends into any
        // path it is handed anyway. `--no-recursive` still opts out: the client
        // does the walking itself, so it is the one thing here that can honour
        // it, and a flag that is quietly dropped is how a partial scan comes back
        // looking complete. `--exclude`/`--include` apply for the same reason,
        // and each command gets one reply.
        } else if p.is_dir() {
            let walk = walk_tree(p, Some(&filters), descent(cli));
            walk_errors.extend(walk.errors);
            report_skipped(&walk.skipped, cli);
            // The directories holding a part of a set by its name; the `.zip`
            // that ends a ZIP set and the cabinets of one go with them.
            let set_dirs: std::collections::HashSet<&Path> = walk
                .files
                .iter()
                .filter(|f| is_set_part(f))
                .filter_map(|f| f.parent())
                .collect();
            if sending_contents {
                // Grouped by the directory the parts sit in: `a/big.7z.001` and
                // `b/big.7z.002` are unrelated files that share a name, and
                // splicing them would join bytes nothing ever wrote.
                let mut in_sets = Vec::new();
                for f in &walk.files {
                    let together = is_set_part(f)
                        || (is_split_candidate(f)
                            && f.parent().is_some_and(|d| set_dirs.contains(d)));
                    match (together, f.parent()) {
                        (true, Some(dir)) => in_sets.push((dir.to_path_buf(), f.clone())),
                        _ => files.push(f.clone()),
                    }
                }
                for (dir, f) in in_sets {
                    stream_sets.entry(dir).or_default().push(f);
                }
                continue;
            }
            if !set_dirs.is_empty() {
                // Handed to `CONTSCAN` whole rather than scanned file by file.
                // The daemon reports a set's verdict on each PART's line (the
                // part is the file an operator has to act on), so asking for the
                // files individually and the set separately would report each
                // part twice and disagree with itself.
                rejoin_dirs.push(p.clone());
                continue;
            }
            files.extend(walk.files);
        } else if !filters.file_skipped(p) {
            files.push(p.clone());
        }
    }

    let mut totals = Totals::default();
    for e in &walk_errors {
        totals.errors += 1;
        errln(&e.line());
    }

    if scan_stdin {
        totals.scanned += 1;
        client_verbose_cmd(cli, "INSTREAM", "stdin");
        // Reported under `stdin`, the name a local `exav -` uses for the same
        // input: one input carries one name across every surface, so a `--json`
        // consumer or a log reader does not have to know whether the scan went
        // over a socket.
        match client_stream(cli, "stdin", io::stdin().lock()) {
            Ok(line) => print_daemon_reply(line.as_bytes(), cli, &mut totals),
            // Counted as scanned even so, as every other surface counts a file
            // it could not read: the target was named, and the summary says
            // what became of each one.
            Err(e) => report_error("stdin", &e.to_string(), cli, &mut totals),
        }
    }

    // Content-sending modes answer everything themselves: there is no path for
    // the daemon to open, so nothing below this point applies.
    if sending_contents {
        for f in &files {
            totals.scanned += 1;
            match client_send_file(cli, f) {
                Ok(line) => print_daemon_reply(line.as_bytes(), cli, &mut totals),
                Err(e) => report_error(&f.display().to_string(), &e.to_string(), cli, &mut totals),
            }
        }
        for (dir, parts) in &stream_sets {
            client_stream_set(cli, dir, parts, &mut totals);
        }
        return client_summary(cli, &totals, started.elapsed());
    }

    // Each file goes by path on a connection of its own, which the daemon
    // closes once it has answered: the replies on it are that file's and no
    // other's, however many there are. A session has no end marker: clamd
    // answers a `PING` sent behind a scan before the scan is done.
    for f in &files {
        let abs = std::fs::canonicalize(f).unwrap_or_else(|_| f.clone());
        let name = abs.display().to_string();
        // A URL is not a path the daemon can open: ask for SCANURL and let
        // the daemon decide (it honours it only with --allow-http-scan). The
        // client needs no flag of its own: it fetches nothing itself.
        let verb = if cli.allmatch {
            "ALLMATCHSCAN"
        } else if name.starts_with("http://") || name.starts_with("https://") {
            "SCANURL"
        } else {
            "SCAN"
        };
        let lines = match client_oneshot(cli, verb, &abs, &mut totals) {
            Ok(lines) => lines,
            Err(code) => return code,
        };
        // With `--all-matches` the extra lines are further signatures for the
        // same file, which is counted once, answered or not: it was named, and
        // the summary says what became of each name.
        if cli.allmatch {
            totals.scanned += 1;
        }
        for line in lines {
            if !cli.allmatch {
                totals.scanned += 1;
            }
            print_daemon_reply(&line, cli, &mut totals);
        }
    }

    if let Err(code) = client_rejoin_sets(cli, &rejoin_dirs, &mut totals) {
        return code;
    }

    client_summary(cli, &totals, started.elapsed())
}

/// Send one command the daemon answers with an unannounced number of replies,
/// on a connection of its own, and hand back everything it wrote.
///
/// The connection is the framing: the daemon closes it after a single command
/// outside a session, and that close is the end marker `CONTSCAN` and
/// `ALLMATCHSCAN` have: neither says how many files it is about to answer for.
///
/// A target the daemon owed an answer about and did not give one is reported
/// here, so no caller can mistake an empty reply list for nothing to find.
/// `Err` is a daemon that could not be reached, which ends the run.
fn client_oneshot(
    cli: &Cli,
    verb: &str,
    target: &Path,
    totals: &mut Totals,
) -> Result<Vec<Vec<u8>>, ExitCode> {
    use std::io::{BufReader, Write};
    let name = target.display().to_string();
    client_verbose_cmd(cli, verb, &name);
    let mut c = client_connect(cli)?;
    let mut cmd = format!("z{verb} ").into_bytes();
    cmd.extend_from_slice(&exav_core::unpack::tree::path_bytes(target));
    cmd.push(0);
    if c.write_all(&cmd).and_then(|_| c.flush()).is_err() {
        eprintln!("exav: daemon connection lost");
        return Err(ExitCode::from(2));
    }
    let mut r = BufReader::new(c.try_clone_box());
    let (lines, broke) = read_replies_until_close(&mut r);
    if let Some(e) = broke {
        report_error(&name, &e, cli, totals);
    } else if lines.is_empty() {
        report_error(&name, "the daemon closed without replying", cli, totals);
    }
    Ok(lines)
}

/// Ask the daemon to rejoin the byte-split sets in each directory and scan the
/// archives they form (`CONTSCAN`).
///
/// A set is one archive cut into pieces and no piece decodes on its own, so
/// scanning the directory file by file collects a clean answer per fragment and
/// never opens the archive the malware is in. The daemon holds the database, so
/// the rejoin happens there; the verdict comes back on each PART's line,
/// because the part is the file an operator has to act on.
fn client_rejoin_sets(cli: &Cli, dirs: &[PathBuf], totals: &mut Totals) -> Result<(), ExitCode> {
    for dir in dirs {
        let abs = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.clone());
        // `CONTSCAN` answers with one message per file in the tree, so the count
        // follows the replies.
        for line in client_oneshot(cli, "CONTSCAN", &abs, totals)? {
            totals.scanned += 1;
            print_daemon_reply(&line, cli, totals);
        }
    }
    Ok(())
}

/// The run summary and exit code, shared by every client path so they cannot
/// drift apart.
///
/// `--json` gets the same summary object a local scan emits: the flag promises
/// a stream of JSON, and a human banner at the end of it is a parse error for
/// whoever is reading.
fn client_summary(cli: &Cli, totals: &Totals, elapsed: std::time::Duration) -> ExitCode {
    if !cli.quiet {
        if cli.json {
            emit_json_summary(totals, elapsed);
        } else {
            print_client_summary(totals);
        }
    }
    // The same rule as a local scan, from the same place: a client and a local
    // run answering differently about the same verdicts would be a difference
    // nobody could see until it mattered.
    exit_code(totals)
}

/// The human client summary: the counters the daemon's replies produced. A
/// client scans no directories and reads no bytes itself, so the fields a local
/// scan reports for those are absent rather than zero.
fn print_client_summary(totals: &Totals) {
    println!("\n----------- SCAN SUMMARY -----------");
    println!("Scanned files: {}", totals.scanned);
    println!("Infected files: {}", totals.infected);
    print_partial_and_errors(totals);
}

/// The summary lines past clamscan's: files not fully examined, which clamscan
/// has no word for, and errors, which it has.
fn print_partial_and_errors(totals: &Totals) {
    if totals.limits > 0 {
        println!("Partial files: {}", totals.limits);
    }
    if totals.errors > 0 {
        println!("Total errors: {}", totals.errors);
    }
}

/// Print a `<path>: <status>` daemon reply line in clamscan style.
///
/// Goes through `outln!` so `--log` receives it: a log that is missing a
/// detection is worse than no log, and client mode writing nothing to a log the
/// operator asked for would be exactly that. In `--json` mode the line is turned
/// into an object, so the flag means the same thing whichever surface answered.
///
/// The line is bytes and prints as it came, so a file name that is not UTF-8
/// reaches the output and the log unchanged. The classification reads a lossy
/// copy: the status words are ASCII and sit at the end, where lossy text and
/// bytes agree. JSON text cannot carry the bytes, so `--json` gets the lossy copy.
fn print_daemon_reply(line: &[u8], cli: &Cli, totals: &mut Totals) {
    let line = line.trim_ascii_end();
    let text = String::from_utf8_lossy(line);
    if cli.json {
        return json_daemon_reply(&text, cli, totals);
    }
    // A verdict earned by a rejoined multi-volume set is reported on each part
    // as `<part>: <sig> FOUND (in <set>)`. The status word is therefore not last,
    // and a check anchored to the end of the line reads a detection as an
    // unrecognised line, which prints and counts as clean. Strip the annotation
    // before classifying; the printed line keeps it, because it is what tells an
    // operator which archive the part belongs to.
    let verdict = strip_set_annotation(&text);
    if verdict.ends_with("FOUND") {
        totals.infected += 1;
        out_bytes(line);
        if cli.bell {
            print!("\x07");
        }
    } else if verdict.ends_with("ERROR") {
        // A `PARTIAL` verdict travels as `ERROR` because clamd's vocabulary has
        // no fourth word, so the category is what separates it from a scan that
        // actually failed. Count a categorised reply as a partial and print it
        // like a one-shot scan does, so the two paths agree; only an
        // uncategorised `ERROR` is a genuine failure, and it goes to the error
        // counter and stderr.
        if partial_category(verdict).is_some() {
            totals.limits += 1;
            // `ERROR` is the wire's word, not exav's: the protocol has three
            // status words and a partial verdict has to travel inside one of
            // them. Having read the category back, say what a local scan of the
            // same object says, or the status word depends on which end held
            // the database.
            let set = &text.as_bytes()[verdict.len()..];
            match line
                .strip_suffix(set)
                .and_then(|l| l.strip_suffix(b"ERROR"))
            {
                Some(head) => out_bytes(&[head, b"PARTIAL", set].concat()),
                None => out_bytes(line),
            }
        } else {
            totals.errors += 1;
            err_bytes(line);
        }
    } else if clean_reply(verdict) {
        if !cli.quiet {
            out_bytes(line);
        }
    } else {
        totals.errors += 1;
        err_bytes(&[b"exav: unrecognised reply from the daemon: ", line].concat());
    }
}

/// Whether a reply says nothing was found: `OK`, or clamd's `Excluded` for a
/// path its settings leave out. Anything a client does not recognise is an
/// error, never a clean file.
fn clean_reply(line: &str) -> bool {
    line.ends_with(": OK") || line.ends_with(": Excluded")
}

/// A daemon reply with any trailing `" (in <set>)"` removed.
///
/// The daemon appends that to a part's line when the verdict came from the
/// rejoined archive rather than the part itself. It carries real information for
/// a reader and nothing but noise for a classifier, which needs the status word
/// to be last. The set's name can hold ` (in ` itself, so the annotation is
/// looked for together with the status word before it.
fn strip_set_annotation(line: &str) -> &str {
    if !line.ends_with(')') {
        return line;
    }
    ["FOUND", "ERROR"]
        .iter()
        .filter_map(|word| Some(line.rfind(&format!(" {word} (in "))? + 1 + word.len()))
        .max()
        .map_or(line, |end| &line[..end])
}

/// The `--json` rendering of a daemon reply.
///
/// Split from the human path so the two cannot drift on what a line MEANS while
/// agreeing on how it prints. The shape matches [`emit_json_result`], so a
/// consumer reads the same objects whether the scan ran locally or over the
/// socket.
fn json_daemon_reply(line: &str, cli: &Cli, totals: &mut Totals) {
    // As in the human path: the set annotation moves the status word off the end
    // of the line, so classify on the line without it.
    let line = strip_set_annotation(line);
    let (file, status) = match line.rsplit_once(": ") {
        Some((f, s)) => (f, s),
        None => (line, line),
    };
    let obj = if line.ends_with("FOUND") {
        totals.infected += 1;
        let sig = status.strip_suffix(" FOUND").unwrap_or(status);
        serde_json::json!({"file": file, "status": "FOUND", "signature": sig})
    } else if line.ends_with("ERROR") {
        if let Some(tag) = partial_category(line) {
            totals.limits += 1;
            // The reason is what is left once the category and the status word
            // are taken off: the same string `emit_json_result` puts under
            // `reason` for a local scan. Split from the FRONT here, unlike the
            // other two branches: a reason is a sentence and can carry `": "`,
            // where a signature name cannot.
            let head = line
                .strip_suffix(" ERROR")
                .and_then(|h| h.strip_suffix(tag))
                .map_or(line, str::trim_end);
            let (file, reason) = head.split_once(": ").unwrap_or((head, ""));
            serde_json::json!({
                "file": file, "status": "PARTIAL", "category": tag, "reason": reason
            })
        } else {
            totals.errors += 1;
            let reason = status.strip_suffix(" ERROR").unwrap_or(status);
            serde_json::json!({"file": file, "status": "ERROR", "reason": reason})
        }
    } else if !clean_reply(line) {
        totals.errors += 1;
        let reason = format!("unrecognised reply from the daemon: {line}");
        serde_json::json!({"file": file, "status": "ERROR", "reason": reason})
    } else {
        if cli.quiet {
            return;
        }
        // No `category`: a clean result has no condition to sub-classify, and a
        // local scan of the same file does not emit one either. `--json` has to
        // mean one schema, or a pipeline written against a local scan breaks the
        // day it is pointed at a daemon.
        serde_json::json!({"file": file, "status": "OK"})
    };
    println!("{obj}");
}

/// A stream that can be both read and written and cloned (for split buffering).
trait ReadWrite: io::Read + io::Write {
    fn try_clone_box(&self) -> Box<dyn io::Read + Send>;
}

#[cfg(unix)]
impl ReadWrite for std::os::unix::net::UnixStream {
    fn try_clone_box(&self) -> Box<dyn io::Read + Send> {
        Box::new(self.try_clone().expect("clone unix stream"))
    }
}

impl ReadWrite for std::net::TcpStream {
    fn try_clone_box(&self) -> Box<dyn io::Read + Send> {
        Box::new(self.try_clone().expect("clone tcp stream"))
    }
}

/// Report the result of an all-match scan of `name`: every detection, and the
/// search not having finished when it did not.
fn report_all(
    name: &str,
    found: (Vec<(String, exav_core::Method)>, exav_core::AllMatchOutcome),
    cli: &Cli,
    totals: &mut Totals,
) {
    match found {
        (dets, outcome) if !dets.is_empty() => {
            totals.infected += 1;
            daemon::note_run(exit_number(totals));
            // A detection does not mean the search finished. All-match exists to
            // report everything that matched, so "here is what matched" and "we
            // stopped early, there may be more" are different claims and the
            // first must not silently imply the second. The no-detection arm
            // below already turns this outcome into a verdict; with detections
            // present the status word is FOUND, which cannot also say PARTIAL,
            // so the incompleteness is reported alongside rather than instead.
            //
            // Reusing `Verdict` rather than mapping the outcome to a tag here:
            // `status_tag`/`detail` then produce the same words as every other
            // line, and adding a fourth partial condition cannot leave this path
            // behind.
            let mut report = outcome.report();
            policy::current().decide(&mut report);
            // `--partial-as ok` asked for partials to pass and `--partial-as
            // found` for them to read as detections, which this object already
            // is. Either way the extra line would be noise the operator asked
            // not to get, so it is only emitted for the two statuses that mean
            // "tell me".
            let partial = Some(report.verdict)
                .filter(|v| v.category() == VerdictCategory::Partial)
                .filter(|v| {
                    matches!(
                        policy::current().for_tag(v.status_tag()),
                        policy::PartialStatus::Partial | policy::PartialStatus::Error
                    )
                });
            if cli.json {
                let sigs: Vec<serde_json::Value> = dets
                    .iter()
                    .map(|(sig, method)| {
                        serde_json::json!({"signature": sig, "method": method.as_str()})
                    })
                    .collect();
                // `status` and no `category`, the shape `emit_json_result` uses:
                // `signatures` is the plural of its `signature`, which is the
                // one thing all-match genuinely adds.
                let mut obj = serde_json::Map::new();
                obj.insert("file".into(), name.into());
                obj.insert("status".into(), "FOUND".into());
                obj.insert("signatures".into(), sigs.into());
                // Absent rather than `false` when the search did finish, like
                // `category`: a consumer reads "is this key here", never a
                // tri-state. Plural because one object can stop short for more
                // than one reason once the outcome carries more than one.
                if let Some(v) = &partial {
                    obj.insert("partial".into(), true.into());
                    obj.insert(
                        "partial_reasons".into(),
                        serde_json::Value::Array(vec![v.detail().unwrap_or_default().into()]),
                    );
                }
                println!("{}", serde_json::Value::Object(obj));
            } else {
                for (sig, method) in dets {
                    outln!("{name}: {sig} FOUND");
                    if cli.verbose {
                        println!("  [method] {}", method.as_str());
                    }
                }
                // Same grammar as every other line: `path: [reason ][CATEGORY ]
                // STATUS`, status word last.
                if let Some(v) = &partial {
                    outln!(
                        "{name}: {} {} {}",
                        v.detail().unwrap_or_default(),
                        v.status_tag(),
                        status_str(VerdictCategory::Partial, v.status_tag())
                    );
                }
                if cli.bell {
                    print!("\x07");
                }
            }
        }
        // No detections, but "found nothing" and "did not look at all of it" are
        // different answers, and printing OK for both is a silent clean.
        //
        // Turned back into a `ScanReport` and handed to `report_result` rather
        // than rendered here. That is the single-match path, so `--partial-as`,
        // the counters, the exit code, the line grammar and the JSON schema all
        // come from one place: the same file must not answer differently for
        // having been passed `--all-matches`.
        (_, outcome) => report_result(name, outcome.report(), cli, totals),
    }
}

/// Emit the final `--json` summary object (counts + timing), mirroring the
/// human `SCAN SUMMARY` fields.
fn emit_json_summary(totals: &Totals, elapsed: std::time::Duration) {
    println!(
        "{}",
        serde_json::json!({
            "summary": {
                "scanned": totals.scanned,
                "infected": totals.infected,
                "partial": totals.limits,
                "errors": totals.errors,
                "data_scanned_bytes": totals.data_scanned,
                "elapsed_secs": elapsed.as_secs_f64(),
            }
        })
    );
}

fn report_result(name: &str, mut report: ScanReport, cli: &Cli, totals: &mut Totals) {
    // Every scan the CLI reports comes through here (human output, JSON,
    // counters and therefore the exit code), so the partial policy is
    // applied once, in front of all of them. Applied per output mode instead, a
    // `pass` would have had to be remembered four times, and forgetting the
    // counters would mean an object the operator asked to pass still exiting 2.
    // (`--profile` is the one path that does not reach here: it prints a CSV row
    // and returns, so it applies the policy itself and counts the same way.)
    policy::apply(&mut report, policy::current());
    // Classification, status tag and detail all come from exav-core so this
    // human output and the daemon's wire output can't disagree (see
    // `Verdict::category`/`status_tag`/`detail`).
    let v = &report.verdict;
    // Update counters first (identical in every output mode), then render.
    match v.category() {
        VerdictCategory::Infected => totals.infected += 1,
        // `--partial-as error` is the one status `apply` cannot express in the
        // report: it changes no verdict, only which counter (and therefore
        // which exit code) this object contributes to. The line still names
        // the category, so the report has to keep it.
        VerdictCategory::Partial => {
            if policy::current().for_tag(v.status_tag()) == policy::PartialStatus::Error {
                totals.errors += 1;
            } else {
                totals.limits += 1;
            }
        }
        VerdictCategory::Clean => {}
    }
    daemon::note_run(exit_number(totals));
    if cli.json {
        emit_json_result(name, &report, cli);
        return;
    }
    match v.category() {
        VerdictCategory::Infected => {
            // A detection with no name renders `<path>: FOUND`, not a stray
            // double space that a clamscan-output parser splitting on
            // whitespace would read as an empty field.
            match v.detail() {
                Some(d) if !d.is_empty() => outln!("{name}: {d} FOUND"),
                _ => outln!("{name}: FOUND"),
            }
            if cli.verbose
                && let Verdict::Infected { method, .. } = v
            {
                println!("  [method] {}", method.as_str());
                if let Some(path) = &report.location {
                    println!("  [location] {}", exav_core::unpack::tree::shown_text(path));
                }
            }
            if cli.bell {
                print!("\x07");
            }
        }
        // Limit hit / undecodable / encrypted: all "work happened and stopped
        // short". One grammar with every other line: `path: [reason ][CATEGORY ]
        // STATUS`, the status word last, which is where `clamscan` puts `OK` and
        // `FOUND` and therefore where anything reading these lines looks.
        //
        // `--partial-as error` prints the same line: the object is still partial
        // and the category still has to be named. Only the exit code differs,
        // which is the one thing a line cannot carry.
        VerdictCategory::Partial => {
            let status =
                if policy::current().for_tag(v.status_tag()) == policy::PartialStatus::Error {
                    "ERROR"
                } else {
                    "PARTIAL"
                };
            outln!(
                "{name}: {} {} {status}",
                v.detail().unwrap_or_default(),
                v.status_tag()
            );
        }
        VerdictCategory::Clean => {
            if !cli.quiet {
                outln!("{name}: OK");
            }
        }
    }
    if cli.verbose {
        for f in &report.findings {
            let detail = exav_core::unpack::tree::shown_text(&f.detail);
            println!("  [{}] {detail}", f.label);
        }
    }
}

/// The status word for a report, in JSON as on a line.
///
/// The same four values everywhere (`OK`, `FOUND`, `ERROR`, `PARTIAL`), each
/// naming the exit code it contributes, so a machine consumer and a human read
/// the same vocabulary and neither needs a translation table.
fn status_str(c: VerdictCategory, tag: &str) -> &'static str {
    match c {
        VerdictCategory::Clean => "OK",
        VerdictCategory::Infected => "FOUND",
        VerdictCategory::Partial => {
            if policy::current().for_tag(tag) == policy::PartialStatus::Error {
                "ERROR"
            } else {
                "PARTIAL"
            }
        }
    }
}

/// Emit one newline-delimited JSON object for a scan result. `--quiet`
/// suppresses clean results (matching the human output). Findings are always
/// included so the machine consumer never needs `-v`.
fn emit_json_result(name: &str, report: &ScanReport, cli: &Cli) {
    let v = &report.verdict;
    let cat = v.category();
    if cat == VerdictCategory::Clean && cli.quiet {
        return;
    }
    let mut obj = serde_json::Map::new();
    obj.insert("file".into(), name.into());
    // `status` is the same word the line ends with; `category` says which of the
    // three conditions produced a PARTIAL, and is absent for the other statuses
    // because they have no sub-classification to give.
    obj.insert("status".into(), status_str(cat, v.status_tag()).into());
    if cat == VerdictCategory::Partial {
        obj.insert("category".into(), v.status_tag().into());
    }
    if let Some(d) = v.detail() {
        // For Infected this is the signature name; otherwise the reason string.
        let key = if cat == VerdictCategory::Infected {
            "signature"
        } else {
            "reason"
        };
        obj.insert(key.into(), d.into());
    }
    if let Verdict::Infected { method, offset, .. } = v {
        obj.insert("method".into(), method.as_str().into());
        obj.insert("offset".into(), (*offset).into());
        if let Some(path) = &report.location {
            obj.insert("location".into(), path.as_str().into());
        }
    }
    if !report.findings.is_empty() {
        obj.insert(
            "findings".into(),
            serde_json::Value::Array(
                report
                    .findings
                    .iter()
                    .map(|f| serde_json::json!({"label": f.label, "detail": f.detail}))
                    .collect(),
            ),
        );
    }
    println!("{}", serde_json::Value::Object(obj));
}

/// ClamAV functionality level exav emulates (see `engine::EXAV_FLEVEL`), and the
/// ClamAV release that flevel corresponds to, reported as the engine version so
/// clamscan-parsing tooling sees a recognised, recent engine.
pub(crate) const CLAMAV_COMPAT_VERSION: &str = "1.4.3";

/// Print a clamscan-compatible `SCAN SUMMARY` (same field names and order, so
/// existing clamscan-output parsers work). exav-specific counters are shown only
/// with `-v`/`--verbose`.
fn print_summary(db: &Scanner, totals: &Totals, elapsed: std::time::Duration, verbose: bool) {
    let mb = totals.data_scanned as f64 / (1024.0 * 1024.0);
    let secs = elapsed.as_secs_f64();
    let (m, s) = (elapsed.as_secs() / 60, elapsed.as_secs() % 60);
    println!("\n----------- SCAN SUMMARY -----------");
    println!("Known viruses: {}", db.signature_count());
    println!("Engine version: {CLAMAV_COMPAT_VERSION}");
    println!("Scanned directories: {}", totals.dirs);
    println!("Scanned files: {}", totals.scanned);
    println!("Infected files: {}", totals.infected);
    print_partial_and_errors(totals);
    println!("Data scanned: {mb:.2} MB");
    println!("Data read: {mb:.2} MB (ratio 0.00:1)");
    println!("Time: {secs:.3} sec ({m} m {s} s)");
    if verbose {
        // exav-specific detail (not part of clamscan's summary).
        println!("Engine signatures: {}", db.signature_count());
        println!("Unsupported sigs skipped: {}", db.unsupported_count());
        println!("Bytecode programs loaded: {}", db.bytecode_count());
    }
}

/// Parse `--workers`: a worker count, or `threads` for the in-process model.
///
/// `0` is refused rather than accepted as the thread model, which is what it
/// used to mean. A count of zero reads as "no workers", not "a different process
/// architecture", and the two models differ in isolation, in whether a single
/// job can be killed, and in whether the listeners share one set of counters.
/// None of that is something a reader infers from a digit.
fn parse_workers(s: &str) -> Result<usize, String> {
    if s.eq_ignore_ascii_case("threads") {
        return Ok(0);
    }
    match s.parse::<usize>() {
        Ok(0) => Err(
            "a worker count of 0 is not a worker model; say `--workers threads` for the \
             in-process model"
                .to_string(),
        ),
        Ok(n) => Ok(n),
        Err(_) => Err(format!("expected a worker count or `threads`, got `{s}`")),
    }
}

/// Parse a number of seconds, or `off`.
///
/// `off` rather than `0`, because for a duration `0` has an honest second
/// reading ("immediately", "every time"), and a flag whose disable value is
/// also a plausible setting is one an operator can get backwards without ever
/// seeing an error. `0` is refused and says which word to use.
fn parse_secs_or_off(s: &str) -> Result<u64, String> {
    if s.eq_ignore_ascii_case("off") {
        return Ok(0);
    }
    match s.parse::<u64>() {
        Ok(0) => Err("say `off` to disable this; `0` seconds would read as \"always\"".to_string()),
        Ok(n) => Ok(n),
        Err(_) => Err(format!("expected a number of seconds or `off`, got `{s}`")),
    }
}

/// Seconds for a bound rather than a period: `0` is the documented way to say
/// "no limit", and `off` says the same thing.
///
/// Both spellings, because the surface otherwise asks a question nobody can
/// answer from the flag: five of these took `0` and refused `off`, two took
/// `off` and refused `0`, and nothing about a name says which kind it is. A
/// period cannot honour `0` (a zero-second interval is not "never", it is a
/// loop), so [`parse_secs_or_off`] still refuses it and says why. Everywhere a
/// disabled state exists, both words reach it.
fn parse_limit_secs(s: &str) -> Result<u64, String> {
    if s.eq_ignore_ascii_case("off") {
        return Ok(0);
    }
    s.parse::<u64>()
        .map_err(|_| format!("expected a number of seconds or `off`, got `{s}`"))
}

/// `--http-max-redirects`: a count, `0` included, or `off`, which reads as
/// `u32::MAX`.
fn parse_redirects(s: &str) -> Result<u32, String> {
    if s.eq_ignore_ascii_case("off") {
        return Ok(u32::MAX);
    }
    match s.parse::<u32>() {
        Ok(u32::MAX) | Err(_) => Err(format!("expected a number or `off`, got `{s}`")),
        Ok(n) => Ok(n),
    }
}

/// [`parse_limit_secs`] for a flag whose field is a `u32`.
fn parse_limit_secs_u32(s: &str) -> Result<u32, String> {
    let n = parse_limit_secs(s)?;
    u32::try_from(n).map_err(|_| format!("too many seconds: {s}"))
}

/// `--max-unpack-depth`: a number, no `off` (see its help).
fn parse_unpack_depth(s: &str) -> Result<u32, String> {
    match s.parse::<u32>() {
        Ok(n) => Ok(n),
        Err(_) if s.eq_ignore_ascii_case("off") => Err("there is no unlimited depth: each \
             level costs stack, so a deep enough nesting would crash the scan; give a number"
            .to_string()),
        Err(_) => Err(format!("expected a nesting depth, got `{s}`")),
    }
}

/// `--dlp-*`: a count of findings, at least 1. `0` would alert on every file.
fn parse_dlp_count(s: &str) -> Result<u32, String> {
    match s.parse::<u32>() {
        Ok(0) => {
            Err("0 would alert on every file; leave the flag out to turn this off".to_string())
        }
        Ok(n) => Ok(n),
        Err(_) => Err(format!("expected a number of findings, got `{s}`")),
    }
}

/// A setting whose `off` leaves it out, which is not the same as `0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OrOff<T> {
    Off,
    On(T),
}

impl<T> OrOff<T> {
    /// The value, `None` for `off`.
    pub(crate) fn value(self) -> Option<T> {
        match self {
            OrOff::Off => None,
            OrOff::On(v) => Some(v),
        }
    }
}

fn parse_size_or_omit(s: &str) -> Result<OrOff<usize>, String> {
    if s.trim().eq_ignore_ascii_case("off") {
        return Ok(OrOff::Off);
    }
    parse_size_usize(s).map(OrOff::On)
}

fn parse_secs_or_omit(s: &str) -> Result<OrOff<u32>, String> {
    if s.trim().eq_ignore_ascii_case("off") {
        return Ok(OrOff::Off);
    }
    parse_limit_secs_u32(s).map(OrOff::On)
}

/// A size that is not a limit, so `0` is taken as it is and `off` means
/// nothing.
fn parse_size_not_off(s: &str) -> Result<u64, String> {
    if s.trim().eq_ignore_ascii_case("off") {
        return Err("this is a size, not a limit, so it has no `off`".to_string());
    }
    parse_size(s)
}

/// [`parse_size`] for a flag whose field is a `usize`.
///
/// Every flag measured in bytes reads the same vocabulary, whatever the width of
/// the field behind it. A `4K` accepted by one byte-valued flag and refused by
/// the next is a difference in the code that has no meaning to whoever is typing.
fn parse_size_usize(s: &str) -> Result<usize, String> {
    let n = parse_size(s)?;
    usize::try_from(n).map_err(|_| format!("size too large for this platform: {s}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use exav_core::unpack::Format;

    /// The variable that tells a child [`with_env`] started which case it runs.
    const ENV_CASE: &str = "EXAV_TEST_ENV_CASE";

    /// Whether this is a child [`with_env`] started, where only its case runs.
    fn env_child() -> bool {
        std::env::var_os(ENV_CASE).is_some()
    }

    /// `off` and a value of the updater's two bounds reach its limits.
    #[cfg(all(unix, feature = "http-update"))]
    #[test]
    fn the_updater_bounds_come_from_their_settings() {
        let limits =
            |args: &[&str]| signatures::fetch_limits(&Cli::parse_from([&["exav"], args].concat()));
        assert_eq!(limits(&[]), exav_update::FetchLimits::default());
        let set = limits(&["--max-update-bytes", "1K", "--update-timeout-secs", "7"]);
        assert_eq!(set.max_bytes, 1024);
        assert_eq!(set.timeout, Some(std::time::Duration::from_secs(7)));
        let off = limits(&["--max-update-bytes", "off", "--update-timeout-secs", "off"]);
        assert_eq!((off.max_bytes, off.timeout), (u64::MAX, None));
    }

    /// Every flag falls back to an environment variable, and a test that needs
    /// one set cannot set it in the process the other tests run in: they read
    /// the environment as they parse. So `body` runs in a child process of this
    /// test binary that runs `test` alone, with `vars` set (`None`: removed). In
    /// that child only the call whose `case` it was started for runs its body;
    /// in the test binary, the call fails the test if the child does.
    fn with_env(test: &str, case: &str, vars: &[(&str, Option<&str>)], body: impl FnOnce()) {
        if let Some(running) = std::env::var_os(ENV_CASE) {
            if running == case {
                body();
            }
            return;
        }
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child.args([test, "--exact"]).env(ENV_CASE, case);
        for (k, v) in vars {
            match v {
                Some(v) => child.env(k, v),
                None => child.env_remove(k),
            };
        }
        let out = child.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("1 passed"),
            "{test}, case {case:?}, {vars:?}:\n{stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// A scan that panics is an error for its file, worded as the clamd
    /// listener and ICAP word it, with and without `--all-matches`.
    #[test]
    fn a_panic_in_a_scan_is_reported_in_the_words_of_the_other_surfaces() {
        let dir = tmpfile::TempDir::new().unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, b"abc").unwrap();
        let log = dir.path().join("log");
        log_open(&log).unwrap();
        daemon::before_scan::set(|| panic!("a scan that panics"));
        let (db, opts) = (Scanner::builtin(), ScanOptions::default());
        for argv in [&["exav"][..], &["exav", "--all-matches"]] {
            let mut totals = Totals::default();
            scan_one(&file, &db, &opts, &Cli::parse_from(argv), &mut totals);
            assert_eq!(totals.errors, 1, "{argv:?}");
        }
        *LOG_FILE.lock().unwrap_or_else(|e| e.into_inner()) = None;
        let said = std::fs::read_to_string(&log).unwrap();
        let line = format!("{}: {} ERROR\n", file.display(), daemon::SCAN_PANICKED);
        // Tests running beside this one may log to the same file.
        assert_eq!(said.matches(&line).count(), 2, "{said}");
    }

    /// `--ping` probes what this configuration serves, so a health check need
    /// not repeat an address that only the environment knows.
    ///
    /// The failure this guards is a health check that outlives the config it was
    /// written against: move the port or ask for ICAP, and a probe pinned to
    /// `clamd://…:3310` reports a working daemon as dead until something
    /// restarts it.
    #[test]
    fn ping_follows_the_serving_configuration() {
        let target = |listen: &[&str], connect: Option<&str>| {
            let mut cli = Cli::parse_from(["exav"]);
            cli.listen = listen.iter().map(|s| s.to_string()).collect();
            cli.connect = connect.map(|s| s.to_string());
            ping_target(&cli)
        };

        // The listener it would serve, whatever address that is.
        let t = target(&["clamd://127.0.0.1:3311"], None).expect("a clamd listener");
        assert_eq!(t.proto, endpoint::Proto::Clamd);
        assert!(t.to_string().contains("3311"), "{t}");

        // ICAP only: probed as ICAP, not as a clamd port that is not there.
        let t = target(&["icap://127.0.0.1:1344"], None).expect("an icap listener");
        assert_eq!(t.proto, endpoint::Proto::Icap);

        // Both: clamd, which has the cheaper health command.
        let t = target(&["icap://127.0.0.1:1344", "clamd://127.0.0.1:3310"], None).unwrap();
        assert_eq!(t.proto, endpoint::Proto::Clamd);

        // An explicit --connect wins over the configured listener.
        let t = target(&["clamd://127.0.0.1:3310"], Some("clamd://10.0.0.1:9999")).unwrap();
        assert!(t.to_string().contains("10.0.0.1"), "{t}");

        // Nothing to probe is an error, not a silent success.
        assert!(target(&[], None).is_err());
    }

    /// `--ping` exists, but not clamdscan's `attempts[:interval]` argument.
    ///
    /// It parses (`1` is simply a path as far as clap is concerned), so the
    /// refusal has to come from `run_ping`. Left to itself the number would be
    /// quietly dropped and the operator would believe they had asked for five
    /// attempts when they had asked for one.
    #[test]
    fn ping_refuses_clamdscans_attempts_argument() {
        let bare = Cli::parse_from(["exav", "--ping"]);
        assert!(bare.ping && bare.paths.is_empty());

        let with_attempts = Cli::parse_from(["exav", "--ping", "1"]);
        assert!(with_attempts.ping, "--ping still parses");
        assert_eq!(
            with_attempts.paths.len(),
            1,
            "the attempts count arrives as a path, which is what run_ping refuses"
        );
    }

    /// `--passwords-from` keeps every line byte-identical except the ending:
    /// spaces, `#` and interior blanks are legal inside a password, and only
    /// the file's final newline is not a password. `-` is refused rather than
    /// reading scan stdin.
    #[test]
    fn passwords_from_keeps_lines_verbatim() {
        let dir = crate::tmpfile::TempDir::new().unwrap();
        let file = dir.path().join("pw");
        std::fs::write(&file, "plain\nwith space\nwith,comma\n#hash\n\ntrailing\n").unwrap();
        assert_eq!(
            read_password_list(&file, 1 << 20).unwrap(),
            ["plain", "with space", "with,comma", "#hash", "", "trailing"],
            "lines verbatim; interior blank kept; final newline is not a password"
        );

        let crlf = dir.path().join("crlf");
        std::fs::write(&crlf, "a\r\nb\r\n").unwrap();
        assert_eq!(read_password_list(&crlf, 1 << 20).unwrap(), ["a", "b"]);

        assert!(
            read_password_list(std::path::Path::new("-"), 1 << 20).is_err(),
            "`-` would read scan stdin, which is already the scan input"
        );
        assert!(
            read_password_list(&file, 5).is_err(),
            "a list past --max-object-bytes is refused, not read whole"
        );
        assert!(
            read_password_list(dir.path(), 1 << 20).is_err(),
            "a directory (or a FIFO, a device) is not a password file"
        );
        assert!(
            read_password_list(&dir.path().join("absent"), 1 << 20).is_err(),
            "an unreadable password file must error rather than scan under fewer passwords"
        );
    }

    /// The clamscan flags a migrating user types are answered by name, and
    /// nothing else is.
    ///
    /// The failure this guards is the quiet one: widen the match by accident
    /// and an exav flag starts being refused with advice about a different
    /// tool, which is worse than the bare "unexpected argument" it replaced.
    #[test]
    fn clamscan_flags_are_answered_and_only_those() {
        let hint = |a: &str| clamscan_flag_hint(&[a.to_string()]);

        assert!(hint("-r").unwrap().contains("already scanned recursively"));
        assert!(hint("--recursive").unwrap().contains("drop the flag"));
        assert!(hint("-i").unwrap().contains("--quiet"));
        assert!(hint("--infected").unwrap().contains("--quiet"));
        assert!(hint("--no-summary").unwrap().contains("--quiet"));
        assert!(hint("--remove").unwrap().contains("act on the exit code"));
        // Value-carrying spellings are the same flag.
        assert!(
            hint("--move=/tmp/quarantine")
                .unwrap()
                .contains("does not move")
        );

        // exav's own flags, and anything else, are left to clap.
        for a in [
            "--quiet",
            "--no-recursive",
            "--json",
            "--max-input-bytes",
            "--nonsense",
            "-",
            "/some/path",
        ] {
            assert!(
                hint(a).is_none(),
                "{a} must not be answered as a clamscan flag"
            );
        }

        // The first recognised flag wins, wherever it sits in the line.
        let argv: Vec<String> = ["--json", "-r", "/tmp"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(clamscan_flag_hint(&argv).unwrap().contains("-r"));
    }

    /// A client refuses the flags it cannot apply, and keeps the ones it can.
    ///
    /// The bug this guards is silent by construction: the daemon scans under its
    /// own configuration, so a limit on the client parses, prints nothing, and
    /// leaves the operator with a cap they believe is in force. Nothing in the
    /// output distinguishes that from a file genuinely under the limit.
    #[test]
    fn a_client_refuses_the_flags_only_the_scanner_can_apply() {
        let ignored = |args: &[&str]| {
            let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            flags_the_client_cannot_honour(&argv)
        };

        // Scanning and serving belong to the daemon.
        for a in [
            "--max-input-bytes",
            "--max-object-bytes",
            "--max-unpack-depth",
            "--max-members",
            "--detect",
            "--passwords",
            "--passwords-from",
            "--clamav-compat",
            "--sig-dir",
            "-d",
            "--allow-no-db",
        ] {
            assert_eq!(ignored(&[a]), vec![a.to_string()], "{a} must be refused");
        }
        // A value in the same argument is the same flag.
        assert_eq!(
            ignored(&["--max-input-bytes=1M"]),
            vec!["--max-input-bytes".to_string()]
        );

        // What the client itself does: walk, send, print. Short spellings
        // included: `-v` is `--verbose`, not an unknown flag.
        assert!(
            ignored(&[
                "--connect",
                "/run/exav.sock",
                "--send-as",
                "contents",
                "--quiet",
                "--json",
                "--log",
                "/tmp/x.log",
                "--all-matches",
                "--no-recursive",
                "--exclude",
                "\\.log$",
                "--files-from",
                "/tmp/list",
                "-v",
                "-",
                "/data",
            ])
            .is_empty()
        );

        // Every flag is named, not just the first: fixing one and rerunning into
        // the next is the slow way to learn there were three.
        assert_eq!(
            ignored(&["--max-members", "10", "--workers", "4"]),
            vec!["--max-members".to_string(), "--workers".to_string()]
        );
    }

    /// The daemon's name for a descriptor, exav's `fd` or clamd's `fd[N]`,
    /// gives way to the file's.
    #[test]
    fn the_daemons_name_for_a_target_gives_way_to_the_files() {
        for (reply, want) in [
            ("stream: OK", "a: OK"),
            ("fd: Sig FOUND", "a: Sig FOUND"),
            ("fd[10]: OK", "a: OK"),
            ("fd[x]: OK", "fd[x]: OK"),
            (
                "No file descriptor received. ERROR",
                "No file descriptor received. ERROR",
            ),
        ] {
            assert_eq!(retarget(reply, "a"), want);
        }
    }

    /// A reachable daemon must not be stoppable by whoever reaches it.
    ///
    /// The failure this guards is quiet: a scanner that has been shut down does
    /// not report infected, it reports nothing, and a pipeline that reads "no
    /// answer" as "nothing wrong" then passes everything. The flag's own help
    /// text promises refusal is the default, so the default is the contract.
    ///
    /// This asserts the policy function rather than any one listening mode
    /// because the defect it replaces was not in the policy: it was three
    /// modes each deciding it separately, one of them the other way round.
    /// `shutdown_allowed` exists so there is only one answer to assert.
    ///
    /// The setting used to have two spellings in opposite polarities: an
    /// `EXAV_ALLOW_SHUTDOWN` env var that turned it on and a
    /// `--no-shutdown-command` flag that could only turn it off. `--allow-shutdown`
    /// is one setting with the env var as its own, which is what makes the
    /// question below answerable by parsing rather than by two sources.
    #[test]
    fn shutdown_is_refused_unless_the_operator_opts_in() {
        const TEST: &str = "tests::shutdown_is_refused_unless_the_operator_opts_in";
        let unset = [("EXAV_ALLOW_SHUTDOWN", None)];
        with_env(TEST, "unset", &unset, || {
            let off = Cli::parse_from(["exav", "--listen", "clamd://h:1"]);
            assert!(
                !shutdown_allowed(off.allow_shutdown),
                "with no opt-in, SHUTDOWN must be refused"
            );

            let on = Cli::parse_from(["exav", "--listen", "clamd://h:1", "--allow-shutdown"]);
            assert!(
                shutdown_allowed(on.allow_shutdown),
                "--allow-shutdown restores clamd's behaviour"
            );
        });

        with_env(TEST, "set", &[("EXAV_ALLOW_SHUTDOWN", Some("1"))], || {
            let from_env = Cli::parse_from(["exav", "--listen", "clamd://h:1"]);
            assert!(
                shutdown_allowed(from_env.allow_shutdown),
                "EXAV_ALLOW_SHUTDOWN=1 is the same setting under its own name"
            );
        });
    }

    /// Assert every limit flag in `argv` lands on its own field, using the
    /// distinct sentinels 101..106 so any swapped pair fails loudly. `argv`
    /// carries the six spellings under test; `label` names the spelling family
    /// in the assertion messages.
    ///
    /// `--max-object-bytes` is parsed on its own, with its own sentinel.
    fn assert_limit_flags(label: &str, argv: [&str; 9], buffer_argv: [&str; 3]) {
        let opts = build_scan_options(&Cli::parse_from(argv));
        assert_eq!(opts.max_scan_size, Some(101), "{label}: input bytes");
        assert_eq!(opts.limits.max_scanned_bytes, 103, "{label}: scanned bytes");
        assert_eq!(opts.limits.max_recursion, 104, "{label}: recursion");
        assert_eq!(opts.limits.max_members, 105, "{label}: members");

        let opts = build_scan_options(&Cli::parse_from(buffer_argv));
        assert_eq!(opts.limits.max_buffer_bytes, 106, "{label}: buffer bytes");
    }

    #[test]
    fn a_format_takes_limits_of_its_own() {
        let opts = build_scan_options(&Cli::parse_from([
            "exav",
            "--max-members",
            "7,ntfs=1000000,zip=off",
            "--max-object-bytes",
            "ntfs=1G",
            "--max-compression-ratio",
            "20,compress=0",
        ]));
        let l = &opts.limits;
        assert_eq!(l.max_members, 7);
        assert_eq!(l.max_compression_ratio, 20);
        assert_eq!(
            l.max_buffer_bytes,
            exav_core::unpack::Limits::default().max_buffer_bytes
        );
        let own = |f| l.per_format.get(&f).copied().unwrap();
        assert_eq!(own(Format::Ntfs).max_members, Some(1_000_000));
        assert_eq!(own(Format::Ntfs).max_buffer_bytes, Some(1 << 30));
        assert_eq!(own(Format::Ntfs).max_compression_ratio, None);
        assert_eq!(own(Format::Zip).max_members, Some(u64::MAX));
        assert_eq!(own(Format::Lzw).max_compression_ratio, Some(u64::MAX));

        // The general value of compat stands beside a format's own.
        let opts = build_scan_options(&Cli::parse_from([
            "exav",
            "--clamav-compat",
            "--max-members",
            "ntfs=5",
        ]));
        assert_eq!(opts.limits.max_members, 10_000);

        for (bad, says) in [
            ("docx=5", "read as zip"),
            ("ntfz=5", "unknown format"),
            ("encrypted=5", "unknown format"),
            ("ntfs=5,ntfs=6", "given twice"),
            ("5,6", "two general values"),
            ("ntfs=many", "expected a number"),
            ("", "expected a number"),
        ] {
            let e = Cli::try_parse_from(["exav", "--max-members", bad])
                .err()
                .unwrap_or_else(|| panic!("{bad} was accepted"));
            assert!(e.to_string().contains(says), "{bad}: {e}");
        }
    }

    /// Pins the flag→field mapping in [`build_scan_options`], for exav's own
    /// flag names and for every clamscan alias that has to keep working. Both
    /// tables are asserted against the same sentinels, so an alias silently
    /// detaching from its field, or landing on a neighbouring one, fails
    /// here rather than in someone's migrated command line.
    #[test]
    fn limit_flags_land_on_their_fields() {
        assert_limit_flags(
            "exav",
            [
                "exav",
                "--max-input-bytes",
                "101",
                "--max-matcher-bytes",
                "103",
                "--max-unpack-depth",
                "104",
                "--max-members",
                "105",
            ],
            ["exav", "--max-object-bytes", "106"],
        );
        // Each bound has exactly one spelling. clamscan's names are not hidden
        // aliases for it: two names for one bound is two things to document and
        // one more way for a command line to be subtly wrong.
        for gone in [
            "--max-filesize",
            "--max-scansize",
            "--max-files",
            "--max-buffer",
            "--max-scan-total",
        ] {
            assert!(
                Cli::try_parse_from(["exav", gone, "1M"]).is_err(),
                "{gone} is a clamscan spelling and must not be accepted"
            );
        }

        // With no flags, the defaults the --help text quotes.
        let opts = build_scan_options(&Cli::parse_from(["exav"]));
        assert_eq!(opts.max_scan_size, None);
        assert_eq!(opts.limits.max_extracted_bytes, 1024 * 1024 * 1024);
        assert_eq!(opts.limits.max_buffer_bytes, 256 * 1024 * 1024);
        assert_eq!(opts.limits.max_scanned_bytes, 10 * 1024 * 1024 * 1024);
        assert_eq!(opts.limits.max_hole_bytes, 10 * 1024 * 1024 * 1024);
        assert!(opts.limits.max_hole_bytes <= opts.limits.max_scanned_bytes);
        assert_eq!(opts.limits.max_recursion, 16);
        assert_eq!(opts.limits.max_members, 100_000);
        assert_eq!(opts.limits.max_compression_ratio, 1000);
        assert_eq!(opts.limits.max_carved_executables, 16);
        assert_eq!(opts.limits.max_carved_archives, 32);

        assert_eq!(opts.limits.max_pe_emulation_steps, 1_000_000_000);
        assert_eq!(opts.limits.max_pe_stub_steps, 1_000_000_000);
        assert_eq!(opts.limits.max_pe_idle_steps, 64_000_000);

        // The --clamav-compat preset supplies ClamAV's documented defaults.
        let opts = build_scan_options(&Cli::parse_from(["exav", "--clamav-compat"]));
        assert_eq!(opts.max_scan_size, Some(100 * 1024 * 1024));
        assert_eq!(opts.limits.max_extracted_bytes, 400 * 1024 * 1024);
        assert_eq!(opts.limits.max_recursion, 17);
        assert_eq!(opts.limits.max_members, 10_000);
    }

    /// The total a scan may decode whole and what a bytecode run may hold are
    /// settings: given, they win over the defaults and over --clamav-compat's;
    /// `off` is no limit.
    #[test]
    fn the_extraction_total_and_the_bytecode_memory_are_settings() {
        let opts = build_scan_options(&Cli::parse_from(["exav"]));
        assert_eq!(opts.limits.max_bytecode_memory_bytes, 256 * 1024 * 1024);
        let opts = build_scan_options(&Cli::parse_from([
            "exav",
            "--clamav-compat",
            "--max-extracted-bytes",
            "3G",
            "--max-bytecode-memory-bytes",
            "64M",
        ]));
        assert_eq!(opts.limits.max_extracted_bytes, 3 << 30);
        assert_eq!(opts.limits.max_bytecode_memory_bytes, 64 << 20);
        let opts = build_scan_options(&Cli::parse_from([
            "exav",
            "--max-extracted-bytes",
            "off",
            "--max-bytecode-memory-bytes",
            "0",
        ]));
        assert_eq!(opts.limits.max_extracted_bytes, u64::MAX);
        assert_eq!(opts.limits.max_bytecode_memory_bytes, u64::MAX);
    }

    /// The cache of an object read in place and the size of an HTTP request
    /// are settings, with defaults under either mode.
    #[test]
    fn the_object_cache_and_http_request_are_settings() {
        for compat in [false, true] {
            let mut args = vec!["exav"];
            args.extend(compat.then_some("--clamav-compat"));
            let opts = build_scan_options(&Cli::parse_from(&args));
            assert_eq!(opts.object_cache_bytes, 32 << 20);
            assert_eq!(opts.object_cache_block_bytes, 1 << 20);
            assert_eq!(opts.http_request_bytes, 8 << 20);
            args.extend([
                "--object-cache-bytes",
                "64M",
                "--object-cache-block-bytes",
                "1M",
                "--http-request-bytes",
                "16M",
            ]);
            let opts = build_scan_options(&Cli::parse_from(&args));
            assert_eq!(opts.object_cache_bytes, 64 << 20);
            assert_eq!(opts.object_cache_block_bytes, 1 << 20);
            assert_eq!(opts.http_request_bytes, 16 << 20);
        }
    }

    /// How an http(s) source is fetched: settings, each with its default and
    /// a way to turn it off.
    #[test]
    fn the_http_fetch_is_settings() {
        let opts = build_scan_options(&Cli::parse_from(["exav"]));
        assert_eq!(opts.http_timeout_secs, Some(120));
        assert_eq!(opts.http_max_redirects, Some(10));
        assert!(!opts.http_redirect_private && !opts.http_spill);
        let opts = build_scan_options(&Cli::parse_from([
            "exav",
            "--http-timeout-secs",
            "off",
            "--http-max-redirects",
            "off",
            "--http-redirect-private",
            "--http-spill",
        ]));
        assert_eq!(opts.http_timeout_secs, None);
        assert_eq!(opts.http_max_redirects, None);
        assert!(opts.http_redirect_private && opts.http_spill);
        let opts = build_scan_options(&Cli::parse_from([
            "exav",
            "--http-timeout-secs",
            "5",
            "--http-max-redirects",
            "0",
        ]));
        assert_eq!(opts.http_timeout_secs, Some(5));
        assert_eq!(opts.http_max_redirects, Some(0));
    }

    /// The ICAP listener reads what bounds its clients off its address, each
    /// with its default when the address leaves it out.
    #[cfg(feature = "icap")]
    #[test]
    fn the_icap_client_bounds_come_off_the_address() {
        let cfg = |addr: &str| {
            icap::config_from_cli(&Cli::parse_from(["exav", "--listen", addr])).unwrap()
        };
        let d =
            icap::config_from_cli(&Cli::parse_from(["exav", "--listen", "icap://h:1"])).unwrap();
        assert_eq!(d.request_read, Some(daemon::DEFAULT_COMMAND_READ));
        assert_eq!((d.keepalive_requests, d.max_header_bytes), (100, 64 * 1024));
        let c = cfg("icap://h:1?request-secs=7&max-requests=3&max-header-bytes=8K");
        assert_eq!(c.request_read, Some(std::time::Duration::from_secs(7)));
        assert_eq!((c.keepalive_requests, c.max_header_bytes), (3, 8 * 1024));
        let c = cfg("icap://h:1?request-secs=off&max-requests=off");
        assert_eq!((c.request_read, c.keepalive_requests), (None, u64::MAX));
    }

    /// `EXAV_PARTIAL_AS` set for a container's daemon does not stop a client run
    /// in the same container; `--partial-as` typed beside `--connect` does.
    #[test]
    fn a_partial_policy_from_the_environment_does_not_stop_a_client() {
        with_env(
            "tests::a_partial_policy_from_the_environment_does_not_stop_a_client",
            "all",
            &[("EXAV_PARTIAL_AS", Some("ok"))],
            || {
                let (mut cli, matches) = parse_cli(["exav", "--connect", "/s", "f"]);
                let said = drop_unused_env_settings(&mut cli, &matches);
                assert_eq!(said.len(), 1, "{said:?}");
                assert!(said[0].contains("EXAV_PARTIAL_AS"), "{said:?}");
                assert_eq!(check_flag_conflicts(&cli), Ok(()));
                // A scan made here keeps it.
                let (mut cli, matches) = parse_cli(["exav", "f"]);
                assert!(drop_unused_env_settings(&mut cli, &matches).is_empty());
                assert!(cli.partial_as.is_some());
                let typed = ["exav", "--connect", "/s", "--partial-as", "ok", "f"];
                let (mut cli, matches) = parse_cli(typed);
                assert!(drop_unused_env_settings(&mut cli, &matches).is_empty());
                assert!(check_flag_conflicts(&cli).is_err());
            },
        );
    }

    /// Files named beside `--build-db` would not be scanned.
    #[test]
    fn a_database_build_takes_no_paths() {
        for args in [&["f"][..], &["--files-from", "l"]] {
            let all = ["exav", "--build-db", "out"].iter().chain(args);
            let refused = check_flag_conflicts(&Cli::parse_from(all)).expect_err("refused");
            assert!(refused.contains("no paths"), "{refused}");
        }
        let alone = Cli::parse_from(["exav", "--build-db", "out"]);
        assert_eq!(check_flag_conflicts(&alone), Ok(()));
    }

    /// The settings that tune a listener or the worker pool, as (flag, variable,
    /// a value, whether the flag takes it).
    fn listener_settings() -> Vec<(&'static str, &'static str, &'static str, bool)> {
        vec![
            ("--workers", "EXAV_WORKERS", "2", true),
            ("--thumbnail", "EXAV_THUMBNAIL", "1", false),
            ("--max-thumbnail-secs", "EXAV_MAX_THUMBNAIL_SECS", "3", true),
            ("--allow-shutdown", "EXAV_ALLOW_SHUTDOWN", "1", false),
            ("--allow-reload", "EXAV_ALLOW_RELOAD", "off", true),
            ("--send-as", "EXAV_SEND_AS", "contents", true),
            ("--shutdown-wait-secs", "EXAV_SHUTDOWN_WAIT_SECS", "3", true),
            (
                "--max-jobs-per-worker",
                "EXAV_MAX_JOBS_PER_WORKER",
                "10",
                true,
            ),
        ]
    }

    /// A listener's setting that only the environment gave, in a run with no
    /// such listener, is dropped with a warning: a shared environment (an image
    /// that sets them for its daemon) must not break a one-shot scan. Every
    /// setting `check_flag_conflicts` would refuse is dropped, each warning names
    /// its variable, and the run is then accepted.
    #[test]
    fn a_listener_setting_from_the_environment_is_dropped_without_its_listener() {
        with_env(
            "tests::a_listener_setting_from_the_environment_is_dropped_without_its_listener",
            "all",
            &listener_vars(),
            dropped_without_its_listener,
        );
    }

    /// Every listener setting's variable with its value.
    fn listener_vars() -> Vec<(&'static str, Option<&'static str>)> {
        listener_settings()
            .into_iter()
            .map(|(_, var, value, _)| (var, Some(value)))
            .collect()
    }

    fn dropped_without_its_listener() {
        let settings = listener_settings();
        // A run that neither listens nor scans, so that `--workers` has no
        // use either.
        let (mut cli, matches) = parse_cli(["exav", "--allow-no-db", "--build-db", "out"]);
        assert!(
            check_flag_conflicts(&cli).is_err(),
            "the variables alone would be refused"
        );
        let said = drop_unused_env_settings(&mut cli, &matches);
        assert_eq!(said.len(), settings.len(), "{said:#?}");
        for (flag, var, _, _) in &settings {
            let warning = said.iter().find(|w| w.contains(var)).unwrap_or_else(|| {
                panic!("no warning for {var}: {said:#?}");
            });
            assert!(warning.contains(flag), "{warning}");
        }
        assert_eq!(check_flag_conflicts(&cli), Ok(()));
        assert!(cli.workers.is_none() && !cli.allow_shutdown);
        assert!(cli.max_jobs_per_worker.is_none());
    }

    /// The same settings typed on the command line stay refused, and the
    /// command line wins when the variable is set as well: only what the
    /// environment gave is dropped.
    #[test]
    fn a_listener_setting_on_the_command_line_is_not_dropped() {
        // With every variable set, the others are dropped and this one is not.
        let check = |with_vars: bool| {
            for (flag, var, value, takes_value) in listener_settings() {
                let mut args = vec!["exav", "--allow-no-db", flag];
                if takes_value {
                    args.push(value);
                }
                args.extend(["--build-db", "out"]);
                let (mut cli, matches) = parse_cli(args);
                let said = drop_unused_env_settings(&mut cli, &matches);
                assert!(
                    !said.iter().any(|w| w.contains(&format!("{var}:"))),
                    "{flag}, variables {with_vars}: {said:?}"
                );
                assert_eq!(
                    said.len(),
                    if with_vars {
                        listener_settings().len() - 1
                    } else {
                        0
                    },
                    "{flag}, variables {with_vars}: {said:?}"
                );
                // The worker count is checked later, in `main`, where the pool
                // is known.
                if flag != "--max-jobs-per-worker" {
                    let refused = check_flag_conflicts(&cli).expect_err(flag);
                    assert!(refused.contains(flag), "{flag}: {refused}");
                }
            }
        };
        with_env(
            "tests::a_listener_setting_on_the_command_line_is_not_dropped",
            "all",
            &listener_vars(),
            || check(true),
        );
        if !env_child() {
            check(false);
        }
    }

    /// With the listener a setting tunes, the environment's value is kept; with
    /// another listener, or another worker model, it is dropped.
    #[test]
    fn a_listener_setting_from_the_environment_is_kept_with_its_listener() {
        with_env(
            "tests::a_listener_setting_from_the_environment_is_kept_with_its_listener",
            "all",
            &listener_vars(),
            kept_with_its_listener,
        );
    }

    fn kept_with_its_listener() {
        let dropped = |args: &[&str]| {
            let (mut cli, matches) = parse_cli(std::iter::once("exav").chain(args.iter().copied()));
            let said = drop_unused_env_settings(&mut cli, &matches);
            assert_eq!(check_flag_conflicts(&cli), Ok(()), "{args:?}");
            said.iter()
                .filter_map(|w| w.strip_prefix("ignoring ")?.split(':').next())
                .map(str::to_string)
                .collect::<std::collections::BTreeSet<String>>()
        };
        let has = |set: &std::collections::BTreeSet<String>, var: &str| set.contains(var);

        let pool = dropped(&["--listen", "clamd://127.0.0.1:1", "--workers", "2"]);
        assert!(!has(&pool, "EXAV_MAX_JOBS_PER_WORKER"), "{pool:?}");
        assert!(!has(&pool, "EXAV_ALLOW_SHUTDOWN"), "{pool:?}");

        // The thread model has no worker recycling.
        let threads = dropped(&["--listen", "clamd://127.0.0.1:1", "--workers", "threads"]);
        assert!(has(&threads, "EXAV_MAX_JOBS_PER_WORKER"), "{threads:?}");
        assert!(!has(&threads, "EXAV_ALLOW_SHUTDOWN"), "{threads:?}");

        // ICAP's scans are the pool's, so the pool's settings are kept with
        // it, and `SHUTDOWN` is clamd's.
        #[cfg(feature = "icap")]
        {
            let icap = dropped(&["--listen", "icap://127.0.0.1:1"]);
            assert!(!has(&icap, "EXAV_WORKERS"), "{icap:?}");
            assert!(!has(&icap, "EXAV_MAX_JOBS_PER_WORKER"), "{icap:?}");
            assert!(has(&icap, "EXAV_ALLOW_SHUTDOWN"), "{icap:?}");
            let threads = dropped(&["--listen", "icap://127.0.0.1:1", "--workers", "threads"]);
            assert!(has(&threads, "EXAV_MAX_JOBS_PER_WORKER"), "{threads:?}");
        }
    }

    /// A removed flag, said as a flag or in the environment, is an error
    /// naming why rather than a setting dropped without a word.
    #[test]
    fn a_removed_flag_is_named() {
        let var = "EXAV_BUILD_SHARD_BYTES";
        with_env(
            "tests::a_removed_flag_is_named",
            "set",
            &[(var, Some("1G"))],
            || {
                let msg = removed_flag(&[]);
                assert!(msg.is_some_and(|m| m.contains(var)), "{var}");
            },
        );
        if env_child() {
            return;
        }
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        for (argv, why) in [
            (&["--build-shard-bytes", "1G"][..], "no longer"),
            (&["--build-shard-bytes=off"], "no longer"),
            (&["--icap-idle-secs", "30"], "?idle-secs="),
            (&["--icap-max-requests", "30"], "?max-requests="),
            (&["--icap-max-header-bytes=8K"], "?max-header-bytes="),
            (&["--icap-preview-bytes", "0"], "?preview-bytes="),
            (&["--icap-transfer-preview=*"], "?transfer-preview="),
            (&["--icap-options-ttl-secs", "off"], "?options-ttl-secs="),
            (&["--icap-infection-header", "blocks"], "?infection-header="),
        ] {
            let msg = removed_flag(&args(argv)).expect("refused");
            assert!(msg.contains(why), "{msg}");
        }
        assert_eq!(removed_flag(&args(&["--max-object-bytes", "1G"])), None);
    }

    /// `--max-compression-ratio` sets the ratio and no other limit.
    #[test]
    fn max_compression_ratio_is_read() {
        let opts = build_scan_options(&Cli::parse_from(["exav", "--max-compression-ratio", "50"]));
        assert_eq!(opts.limits.max_compression_ratio, 50);
        assert_eq!(opts.limits.max_buffer_bytes, 256 * 1024 * 1024);
    }

    /// `--max-carved-executables` sets the cap on the PE, ELF and Mach-O images
    /// carving takes from one object, and no other.
    #[test]
    fn max_carved_executables_is_read() {
        let argv = ["exav", "--max-carved-executables", "3"];
        let opts = build_scan_options(&Cli::parse_from(argv));
        assert_eq!(opts.limits.max_carved_executables, 3);
        assert_eq!(opts.limits.max_carved_archives, 32);
    }

    /// `--max-carved-archives` sets the cap on the archives carving takes from
    /// one object, and no other.
    #[test]
    fn max_carved_archives_is_read() {
        let argv = ["exav", "--max-carved-archives", "5"];
        let opts = build_scan_options(&Cli::parse_from(argv));
        assert_eq!(opts.limits.max_carved_archives, 5);
        assert_eq!(opts.limits.max_carved_executables, 16);
    }

    /// `--max-base64-payloads`, `--max-base64-runs` and `--max-page-assets`
    /// each set their own limit, and take `off`.
    #[test]
    fn base64_limits_are_read() {
        let argv = [
            "exav",
            "--max-base64-payloads",
            "2",
            "--max-base64-runs",
            "3",
            "--max-page-assets",
            "4",
        ];
        let l = build_scan_options(&Cli::parse_from(argv)).limits;
        assert_eq!(
            (l.max_base64_payloads, l.max_base64_runs, l.max_page_assets),
            (2, 3, 4)
        );
        let l = build_scan_options(&Cli::parse_from(["exav"])).limits;
        assert_eq!(
            (l.max_base64_payloads, l.max_base64_runs, l.max_page_assets),
            (8, 64, 256)
        );
        for flag in [
            "--max-base64-payloads",
            "--max-base64-runs",
            "--max-page-assets",
        ] {
            let l = build_scan_options(&Cli::parse_from(["exav", flag, "off"])).limits;
            let set = [l.max_base64_payloads, l.max_base64_runs, l.max_page_assets];
            assert_eq!(set.iter().filter(|&&n| n == u64::MAX).count(), 1, "{flag}");
        }
    }

    /// `--max-bytecode-steps`, `--max-kdf-rounds` and `--max-page-links` each
    /// set their own limit, keep their defaults, and take `off`.
    #[test]
    fn bytecode_steps_kdf_rounds_and_page_links_are_read() {
        let l = build_scan_options(&Cli::parse_from(["exav"])).limits;
        assert_eq!(
            (l.max_bytecode_steps, l.max_kdf_rounds, l.max_page_links),
            (1_000_000_000, 4_194_304, 4096)
        );
        let argv = [
            "exav",
            "--max-bytecode-steps",
            "7",
            "--max-kdf-rounds",
            "8",
            "--max-page-links",
            "9",
        ];
        let l = build_scan_options(&Cli::parse_from(argv)).limits;
        assert_eq!(
            (l.max_bytecode_steps, l.max_kdf_rounds, l.max_page_links),
            (7, 8, 9)
        );
        for flag in [
            "--max-bytecode-steps",
            "--max-kdf-rounds",
            "--max-page-links",
        ] {
            let l = build_scan_options(&Cli::parse_from(["exav", flag, "off"])).limits;
            let set = [l.max_bytecode_steps, l.max_kdf_rounds, l.max_page_links];
            assert_eq!(set.iter().filter(|&&n| n == u64::MAX).count(), 1, "{flag}");
        }
    }

    /// Counts that are limits take `off`; the depth and the DLP thresholds,
    /// where no limit or a zero means nothing useful, refuse them.
    #[test]
    fn counts_read_off_as_no_limit_or_refuse_it() {
        for v in ["0", "off"] {
            let opts = build_scan_options(&Cli::parse_from(["exav", "--max-members", v]));
            assert_eq!(opts.limits.max_members, u64::MAX, "--max-members {v}");
            let opts = build_scan_options(&Cli::parse_from(["exav", "--max-compression-ratio", v]));
            assert_eq!(
                opts.limits.max_compression_ratio,
                u64::MAX,
                "--max-compression-ratio {v}"
            );
            let opts =
                build_scan_options(&Cli::parse_from(["exav", "--max-carved-executables", v]));
            assert_eq!(
                opts.limits.max_carved_executables,
                u64::MAX,
                "executables {v}"
            );
            let opts = build_scan_options(&Cli::parse_from(["exav", "--max-carved-archives", v]));
            assert_eq!(opts.limits.max_carved_archives, u64::MAX, "archives {v}");
        }
        for bad in [
            &["--max-unpack-depth", "off"][..],
            &["--dlp-ssns", "0"],
            &["--dlp-credit-cards", "0"],
            &["--spill-threshold-bytes", "off"],
            &["--update-interval-secs", "0"],
        ] {
            assert!(
                Cli::try_parse_from(["exav"].iter().chain(bad.iter()).copied()).is_err(),
                "{bad:?}"
            );
        }
        assert_eq!(
            Cli::parse_from(["exav", "--spill-threshold-bytes", "0"]).spill_threshold,
            Some(0)
        );
        // 0 opens no container.
        let opts = build_scan_options(&Cli::parse_from(["exav", "--max-unpack-depth", "0"]));
        assert_eq!(opts.limits.max_recursion, 0);
    }

    /// `off` (and `0`) on a limit is "no limit", never a limit of zero.
    #[test]
    fn off_lifts_a_limit() {
        let opts = build_scan_options(&Cli::parse_from(["exav", "--max-pe-emulation-steps", "7"]));
        assert_eq!(opts.limits.max_pe_emulation_steps, 7);
        let opts = build_scan_options(&Cli::parse_from([
            "exav",
            "--max-pe-stub-steps",
            "8",
            "--max-pe-idle-steps",
            "9",
        ]));
        assert_eq!(opts.limits.max_pe_stub_steps, 8);
        assert_eq!(opts.limits.max_pe_idle_steps, 9);
        for off in ["off", "0"] {
            let opts = build_scan_options(&Cli::parse_from([
                "exav",
                "--max-object-bytes",
                off,
                "--max-matcher-bytes",
                off,
                "--max-hole-bytes",
                off,
                "--max-pe-emulation-steps",
                off,
                "--max-pe-stub-steps",
                off,
                "--max-pe-idle-steps",
                off,
            ]));
            assert_eq!(opts.limits.max_buffer_bytes, u64::MAX, "{off}: object");
            assert_eq!(opts.limits.max_scanned_bytes, u64::MAX, "{off}: matcher");
            assert_eq!(opts.limits.max_hole_bytes, u64::MAX, "{off}: holes");
            assert_eq!(
                opts.limits.max_pe_emulation_steps,
                u64::MAX,
                "{off}: emulation"
            );
            assert_eq!(opts.limits.max_pe_stub_steps, u64::MAX, "{off}: stub");
            assert_eq!(opts.limits.max_pe_idle_steps, u64::MAX, "{off}: idle");
        }
    }

    /// The step budget of the regex engines: 2,000,000 per MiB by default,
    /// under `--clamav-compat` too, set by the flag or its variable, and `off` or `0`
    /// is no limit.
    #[test]
    fn the_regex_step_budget_is_a_setting() {
        let var = [("EXAV_MAX_REGEX_STEPS", Some("9"))];
        with_env(
            "tests::the_regex_step_budget_is_a_setting",
            "9",
            &var,
            || {
                let opts = build_scan_options(&Cli::parse_from(["exav"]));
                assert_eq!(opts.max_regex_steps, Some(9), "the variable");
            },
        );
        if env_child() {
            return;
        }
        for argv in [&["exav"][..], &["exav", "--clamav-compat"]] {
            let opts = build_scan_options(&Cli::parse_from(argv));
            assert_eq!(opts.max_regex_steps, Some(2_000_000), "{argv:?}");
        }
        let opts = build_scan_options(&Cli::parse_from(["exav", "--max-regex-steps", "7"]));
        assert_eq!(opts.max_regex_steps, Some(7));
        for off in ["off", "0"] {
            let opts = build_scan_options(&Cli::parse_from(["exav", "--max-regex-steps", off]));
            assert_eq!(opts.max_regex_steps, None, "{off}");
        }
        assert!(Cli::try_parse_from(["exav", "--max-regex-steps", "many"]).is_err());
    }

    /// The step budget of the YARA conditions: 20,000,000 by default, under
    /// `--clamav-compat` too, set by the flag or its variable, and `off` or
    /// `0` is no limit.
    #[test]
    fn the_yara_step_budget_is_a_setting() {
        let var = [("EXAV_MAX_YARA_STEPS", Some("9"))];
        with_env(
            "tests::the_yara_step_budget_is_a_setting",
            "9",
            &var,
            || {
                let opts = build_scan_options(&Cli::parse_from(["exav"]));
                assert_eq!(opts.max_yara_steps, Some(9), "the variable");
            },
        );
        if env_child() {
            return;
        }
        for argv in [&["exav"][..], &["exav", "--clamav-compat"]] {
            let opts = build_scan_options(&Cli::parse_from(argv));
            assert_eq!(opts.max_yara_steps, Some(20_000_000), "{argv:?}");
        }
        let opts = build_scan_options(&Cli::parse_from(["exav", "--max-yara-steps", "7"]));
        assert_eq!(opts.max_yara_steps, Some(7));
        for off in ["off", "0"] {
            let opts = build_scan_options(&Cli::parse_from(["exav", "--max-yara-steps", off]));
            assert_eq!(opts.max_yara_steps, None, "{off}");
        }
        assert!(Cli::try_parse_from(["exav", "--max-yara-steps", "many"]).is_err());
    }

    /// The step bounds of the body-signature verifier: 2,000,000 per MiB by
    /// default, under `--clamav-compat` too, set by the flag or its variable,
    /// and `off` or `0` is no limit.
    #[test]
    fn the_matcher_step_rate_is_a_setting() {
        let var = [("EXAV_MAX_MATCHER_STEPS", Some("9"))];
        with_env(
            "tests::the_matcher_step_rate_is_a_setting",
            "9",
            &var,
            || {
                let opts = build_scan_options(&Cli::parse_from(["exav"]));
                assert_eq!(opts.max_matcher_steps, Some(9), "the variable");
            },
        );
        if env_child() {
            return;
        }
        for argv in [&["exav"][..], &["exav", "--clamav-compat"]] {
            let opts = build_scan_options(&Cli::parse_from(argv));
            assert_eq!(opts.max_matcher_steps, Some(2_000_000), "{argv:?}");
        }
        let opts = build_scan_options(&Cli::parse_from(["exav", "--max-matcher-steps", "7"]));
        assert_eq!(opts.max_matcher_steps, Some(7));
        for off in ["off", "0"] {
            let opts = build_scan_options(&Cli::parse_from(["exav", "--max-matcher-steps", off]));
            assert_eq!(opts.max_matcher_steps, None, "{off}");
        }
        assert!(Cli::try_parse_from(["exav", "--max-matcher-steps", "many"]).is_err());
    }

    /// Pins the ClamAV-compatibility surface documented by the flag matrix
    /// (`www/src/content/docs/scanner/reference/clamav-flag-matrix.md`).
    ///
    /// Both halves matter, and the second one more. A spelling that stops
    /// parsing breaks a migrated command line, which the operator finds out
    /// about at once. A spelling that *starts* parsing is a flag the matrix
    /// calls absent while exav quietly takes it: a reader then believes the
    /// setting is in effect, and nothing on the command line says otherwise.
    /// Adding a flag here is part of adding it to the page.
    #[test]
    fn clamav_spellings_are_accepted_or_refused_as_documented() {
        // exav does not take clamscan's command line. What it does share is the
        // handful of short flags any scanner has, spelled the obvious way, and
        // the promise that anything else stops the run instead of being
        // swallowed, which is what the flag matrix documents.
        for argv in [
            &["-v"][..],
            &["-d", "db.ndb"],
            &["--no-recursive"],
            &["--verbose"],
            &["--bell"],
            &["--quiet"],
            &["--all-matches"],
            &["--database", "db.ndb"],
            &["--files-from", "list.txt"],
            &["--log", "scan.log"],
            &["--exclude", "re"],
            &["--exclude-dir", "re"],
            &["--include", "re"],
            &["--max-unpack-depth", "5"],
            &["--dlp-ssns", "3"],
            &["--dlp-credit-cards", "3"],
            // The ways of handing the daemon a file it cannot open itself.
            // Refused outside client mode, which is a conflict check rather
            // than a parse error.
            &["--send-as", "contents"],
            &["--send-as", "fd"],
        ] {
            let full: Vec<&str> = std::iter::once("exav")
                .chain(argv.iter().copied())
                .collect();
            assert!(
                Cli::try_parse_from(&full).is_ok(),
                "{argv:?} is documented as accepted, but does not parse"
            );
        }

        // Refused: the matrix calls each of these absent, and a reader relies
        // on the run stopping rather than the flag being swallowed. The
        // `=yes` value form clamscan spells its switches with is refused too.
        for argv in [
            &["-a"][..],
            &["-o"],
            &["-z"],
            &["-l", "scan.log"],
            &["-m"],
            &["--archive-verbose"],
            &["--debug"],
            &["--stdout"],
            &["--suppress-ok-results"],
            &["--tempdir", "/tmp"],
            &["--leave-temps"],
            &["--force-to-disk"],
            &["--gen-json"],
            &["--official-db-only"],
            &["--fail-if-cvd-older-than", "7"],
            &["--cross-fs"],
            &["--follow-dir-symlinks", "1"],
            &["--follow-file-symlinks", "1"],
            &["--remove"],
            &["--move", "/q"],
            &["--copy", "/q"],
            &["--include-dir", "re"],
            &["--bytecode"],
            &["--bytecode-unsigned"],
            &["--bytecode-timeout", "5"],
            &["--statistics", "none"],
            &["--exclude-pua", "cat"],
            &["--include-pua", "cat"],
            &["--detect-structured"],
            &["--structured-ssn-format", "1"],
            &["--structured-cc-mode", "1"],
            &["--scan-mail"],
            &["--scan-pe"],
            &["--scan-elf"],
            &["--scan-ole2"],
            &["--scan-pdf"],
            &["--scan-swf"],
            &["--scan-html"],
            &["--scan-xmldocs"],
            &["--scan-hwp3"],
            &["--scan-onenote"],
            &["--scan-archive"],
            &["--scan-image"],
            &["--scan-image-fuzzy-hash"],
            &["--phishing-sigs"],
            &["--phishing-scan-urls"],
            &["--heuristic-alerts"],
            &["--heuristic-scan-precedence"],
            &["--normalize"],
            &["--alert-encrypted-archive"],
            &["--alert-encrypted-doc"],
            &["--alert-phishing-ssl"],
            &["--alert-phishing-cloak"],
            &["--nocerts"],
            &["--dumpcerts"],
            &["--max-scantime", "1000"],
            &["--max-dir-recursion", "5"],
            &["--max-embeddedpe", "1M"],
            &["--max-htmlnormalize", "1M"],
            &["--max-htmlnotags", "1M"],
            &["--max-scriptnormalize", "1M"],
            &["--max-ziptypercg", "1M"],
            &["--max-partitions", "5"],
            &["--max-iconspe", "5"],
            &["--max-rechwp3", "5"],
            &["--pcre-match-limit", "5"],
            &["--pcre-recmatch-limit", "5"],
            &["--disable-cache"],
            // clamdscan's client-side flags.
            &["--config-file", "clamd.conf"],
            &["--multiscan"],
            &["--reload"],
            &["--wait"],
            // clamscan's `--flag=yes/no` value form.
            &["--allmatch=yes"],
            &["--recursive=no"],
        ] {
            let full: Vec<&str> = std::iter::once("exav")
                .chain(argv.iter().copied())
                .collect();
            assert!(
                Cli::try_parse_from(&full).is_err(),
                "{argv:?} is documented as absent, but parses: either implement \
                 it properly or correct the flag matrix; silently accepting it \
                 tells an operator the setting is in effect when it is not"
            );
        }
    }

    /// An address with no `?mode=` gets the documented default, and it is the
    /// one the daemon actually binds with: owner-only, so a socket left
    /// unqualified is never reachable by another local user.
    #[cfg(unix)]
    #[test]
    fn an_unqualified_socket_is_owner_only() {
        assert_eq!(daemon::DEFAULT_SOCKET_MODE, 0o600);
        let Some(endpoint::Endpoint {
            addr: endpoint::Addr::Unix { mode, .. },
            ..
        }) = clamd_endpoints(&Cli::parse_from(["exav", "--listen", "/run/x.sock"]))
            .into_iter()
            .next()
        else {
            panic!("a path is a Unix clamd listener");
        };
        assert_eq!(mode, None, "no mode asked for, so the default applies");
    }

    /// `--send-as` is refused where it would do nothing, so a command line that
    /// asks for a transport either gets it or stops.
    ///
    /// One dial rather than a switch per transport: `path`, `contents` and `fd`
    /// are alternatives, so there is no combination of two to refuse.
    #[test]
    fn send_as_needs_a_daemon_to_send_to() {
        let refused = |argv: &[&str]| {
            let cli = Cli::parse_from(std::iter::once("exav").chain(argv.iter().copied()));
            check_flag_conflicts(&cli).is_err()
        };
        assert!(refused(&["--send-as", "contents", "f"]), "no endpoint");
        assert!(refused(&["--send-as", "fd", "f"]), "no endpoint");
        assert!(
            refused(&["--listen", "/s", "--connect", "/s", "f"]),
            "a run accepts connections or makes one, not both"
        );
        assert!(
            refused(&["--connect", "h:1", "--send-as", "fd", "f"]),
            "a descriptor cannot cross a TCP connection"
        );
        assert!(
            refused(&[
                "--connect",
                "/s",
                "--send-as",
                "contents",
                "--all-matches",
                "f"
            ]),
            "one verdict comes back, and --all-matches asks for every match"
        );
        assert!(
            refused(&["--listen", "/s", "f"]),
            "a listener takes no paths to scan"
        );
        assert!(
            Cli::try_parse_from(["exav", "--send-as", "socket", "f"]).is_err(),
            "an unknown transport is refused rather than read as the default"
        );

        for ok in [
            &["--connect", "/s", "--send-as", "contents", "f"][..],
            &["--connect", "/s", "--send-as", "fd", "f"],
            &["--connect", "h:1", "--send-as", "contents", "f"],
            &[
                "--connect",
                "h:1",
                "--send-as",
                "path",
                "--all-matches",
                "f",
            ],
            &["--listen", "clamd:///s?mode=660"],
        ] {
            let cli = Cli::parse_from(std::iter::once("exav").chain(ok.iter().copied()));
            assert!(
                check_flag_conflicts(&cli).is_ok(),
                "{ok:?} is a working combination"
            );
        }
    }

    /// `--connect` takes a bare address: query options tune the listener, and
    /// a client silently dropping them would scan under settings nobody
    /// applied. Only the marked server-side options refuse; a future
    /// client-side key passes through by construction.
    #[test]
    fn connect_refuses_listener_tuning() {
        let cli =
            |argv: &[&str]| Cli::parse_from(std::iter::once("exav").chain(argv.iter().copied()));
        for argv in [
            &["--connect", "h:1?max-connections=5", "f"][..],
            &["--connect", "h:1?session-secs=5", "f"][..],
            &["--connect", "h:1?reply-secs=5", "f"][..],
            &["--connect", "/s?mode=660", "f"][..],
            &["--connect", "icap://h:1/avscan", "f"][..],
        ] {
            assert!(
                check_flag_conflicts(&cli(argv)).is_err(),
                "{argv:?} carries listener tuning a client would drop"
            );
        }
        let wrong = check_flag_conflicts(&cli(&["--connect", "ftp://h:1", "f"]));
        assert!(
            wrong.as_ref().is_err_and(|e| e.contains("ftp")),
            "an address that does not parse is named: {wrong:?}"
        );
        for argv in [
            &["--connect", "h:1", "f"][..],
            &["--connect", "/s", "f"][..],
        ] {
            assert!(
                check_flag_conflicts(&cli(argv)).is_ok(),
                "{argv:?} is a bare address and must work"
            );
        }
    }

    /// The ICAP listener is opt-in and composes: no flag, no port, and asking
    /// for it alongside the clamd daemon is a working command line rather than a
    /// refused one.
    #[cfg(feature = "icap")]
    #[test]
    fn icap_is_opt_in_and_composes() {
        let cli =
            |argv: &[&str]| Cli::parse_from(std::iter::once("exav").chain(argv.iter().copied()));

        // Nothing about a plain scan or the clamd listener turns ICAP on.
        let clamd = ["--listen", "clamd://h:1"];
        for quiet in [
            &["file"][..],
            &clamd,
            &["--listen", "clamd://h:1", "--auto-update"],
        ] {
            assert!(
                icap_endpoints(&cli(quiet)).is_empty(),
                "{quiet:?} must not start an ICAP listener"
            );
        }
        assert!(!icap_endpoints(&cli(&["--listen", "icap://h:1"])).is_empty());

        assert!(
            check_flag_conflicts(&cli(&["--listen", "icap://h:1", "file"])).is_err(),
            "a listener is a server, not a scan"
        );
        for ok in [
            &["--listen", "icap://h:1"][..],
            &["--listen", "icap://h:1", "--listen", "clamd://h:2"],
            &[
                "--listen",
                "icap://h:1",
                "--listen",
                "clamd://h:2",
                "--auto-update",
            ],
        ] {
            assert!(
                check_flag_conflicts(&cli(ok)).is_ok(),
                "{ok:?} is a working combination: two listeners, one process"
            );
        }

        // A listener's own settings need that listener: a setting with nothing
        // to apply to is how someone concludes the setting does not work.
        for (argv, why) in [
            (
                &["--listen", "icap://h:1", "--allow-shutdown"][..],
                "SHUTDOWN is a clamd command; ICAP has no such request",
            ),
            (
                &["--allow-shutdown", "file"][..],
                "SHUTDOWN with nothing listening",
            ),
        ] {
            assert!(
                check_flag_conflicts(&cli(argv)).is_err(),
                "{why}: {argv:?} must be refused"
            );
        }
        // And each is fine once the listener it belongs to is there.
        for ok in [
            &["--listen", "clamd://h:1", "--allow-shutdown"][..],
            &[
                "--listen",
                "icap://h:1?options-ttl-secs=30",
                "--listen",
                "clamd://h:2",
                "--allow-shutdown",
            ],
        ] {
            assert!(
                check_flag_conflicts(&cli(ok)).is_ok(),
                "{ok:?} tunes a listener it actually starts"
            );
        }
    }

    /// The ICAP defaults are the service names and bounds a c-icap deployment
    /// already answers on, and an address key replaces the one it names and no
    /// other.
    #[cfg(feature = "icap")]
    #[test]
    fn icap_settings_come_from_the_address_then_defaults() {
        // No `--listen icap://…` at all: the defaults still resolve, which is
        // what the settings below are measured against.
        let cfg = icap::config_from_cli(&Cli::parse_from(["exav"])).unwrap();
        assert_eq!(cfg.listen, "0.0.0.0:1344");
        assert_eq!(cfg.services, ["avscan", "srv_clamav", "virus_scan"]);
        // Out of the box every block is legible to a client that reads only
        // `X-Infection-Found`, which is what makes exav a safe swap for a
        // c-icap container behind such a client.
        assert_eq!(cfg.infection_header, endpoint::InfectionHeader::Blocks);
        // exav does not take the c-icap trade on a deployment's behalf.
        assert_eq!(cfg.partial_as, policy::PartialAs::default());

        assert_eq!(
            (cfg.preview_size, cfg.transfer_preview, cfg.options_ttl),
            (Some(4096), true, Some(3600))
        );

        let cfg = icap::config_from_cli(&Cli::parse_from([
            "exav",
            "--listen",
            "icap://127.0.0.1:2000?service=one&service=two&preview-bytes=512\
             &infection-header=detections",
            "--partial-as",
            "password-protected=ok",
        ]))
        .unwrap();
        assert_eq!(cfg.listen, "127.0.0.1:2000");
        // Naming services replaces the defaults rather than adding to them, so
        // exav never answers on a name nobody configured.
        assert_eq!(cfg.services, ["one", "two"]);
        assert_eq!(cfg.preview_size, Some(512));
        assert_eq!((cfg.transfer_preview, cfg.options_ttl), (true, Some(3600)));

        // `0` and `off` are different settings where both mean something, and
        // where no limit would leave a client able to hold a connection, there
        // is no `off`.
        let icap = |args: &[&str]| {
            icap::config_from_cli(&Cli::parse_from(
                std::iter::once("exav").chain(args.iter().copied()),
            ))
            .unwrap()
        };
        let at = |q: &str| icap(&["--listen", &format!("icap://127.0.0.1:2000?{q}")]);
        assert_eq!(at("preview-bytes=0").preview_size, Some(0));
        assert_eq!(at("preview-bytes=off").preview_size, None);
        assert_eq!(at("options-ttl-secs=0").options_ttl, Some(0));
        assert_eq!(at("options-ttl-secs=off").options_ttl, None);
        assert!(at("transfer-preview=*").transfer_preview);
        assert!(!at("transfer-preview=off").transfer_preview);
        for v in ["0", "off"] {
            let addr = format!("icap://127.0.0.1:2000?max-requests={v}");
            assert_eq!(icap(&["--listen", &addr]).keepalive_requests, u64::MAX);
        }
        // The idle wait is the address's.
        let secs = std::time::Duration::from_secs;
        assert_eq!(icap(&[]).idle_timeout, secs(600));
        let addr = ["--listen", "icap://127.0.0.1:2000?idle-secs=30"];
        assert_eq!(icap(&addr).idle_timeout, secs(30));
        // The lifetime and the reply budget are off unless the address says.
        assert_eq!((icap(&[]).session, icap(&[]).reply), (None, None));
        let addr = [
            "--listen",
            "icap://127.0.0.1:2000?session-secs=90&reply-secs=7",
        ];
        assert_eq!(icap(&addr).session, Some(secs(90)));
        assert_eq!(icap(&addr).reply, Some(secs(7)));
        for bad in ["off", "100"] {
            let addr = format!("icap://127.0.0.1:2000?max-header-bytes={bad}");
            assert!(endpoint::Endpoint::parse(&addr).is_err(), "{addr}");
        }
        // The ICAP listener has no size ceiling of its own to configure: an
        // object's size is `--max-input-bytes`, the same on every surface.
        assert!(
            Cli::try_parse_from(["exav", "--icap-max-object-size", "5M"]).is_err(),
            "a per-listener size ceiling would answer differently from the daemon"
        );
        assert_eq!(cfg.infection_header, endpoint::InfectionHeader::Detections);
        // The ICAP listener does not have its own pass policy: `--partial-as`
        // answers the same question for the CLI's exit code and the daemon's
        // reply, and one question with two answers is how two surfaces come to
        // disagree about the same object.
        assert_eq!(
            cfg.partial_as,
            policy::PartialAs::parse("password-protected=ok").unwrap()
        );

        // A value neither setting recognises is refused at parse time rather
        // than falling back to a policy nobody asked for. Both of these decide
        // what reaches a client for an object exav could not examine, so a typo
        // that parsed would be a hole nobody knows they are running.
        assert!(endpoint::Endpoint::parse("icap://h:1?infection-header=sometimes").is_err());
        assert!(Cli::try_parse_from(["exav", "--partial-as", "unscannble"]).is_err());
    }

    #[test]
    fn spill_budgets_have_to_nest() {
        let cli =
            |argv: &[&str]| Cli::parse_from(std::iter::once("exav").chain(argv.iter().copied()));

        // RAM inside one object inside the process. A configuration that
        // inverts the nesting is two statements that cannot both hold, and
        // finding out from an UNSCANNABLE verdict in production is finding out
        // late.
        let err = |argv: &[&str]| configure_spill(&cli(argv)).unwrap_err();
        assert!(
            err(&["--max-spill-bytes", "4G", "--max-total-spill-bytes", "1G"])
                .contains("exceeds --max-total-spill-bytes")
        );
        assert!(
            err(&["--spill-threshold-bytes", "1G", "--max-spill-bytes", "16M"])
                .contains("exceeds --max-spill-bytes")
        );
        assert!(err(&["--spill-dir", "/definitely/not/here"]).contains("not a directory"));

        // A nesting that holds is accepted, and the defaults are one.
        assert!(configure_spill(&cli(&[])).is_ok());
        assert!(
            configure_spill(&cli(&[
                "--spill-threshold-bytes",
                "1M",
                "--max-spill-bytes",
                "64M",
                "--max-total-spill-bytes",
                "256M"
            ]))
            .is_ok()
        );

        // `0` is "no ceiling" here as on every other --max- size flag, so it
        // cannot make the nesting fail, and cannot be mistaken for the way to
        // turn spilling off.
        assert!(configure_spill(&cli(&["--max-spill-bytes", "0"])).is_ok());
        assert!(configure_spill(&cli(&["--max-total-spill-bytes", "0"])).is_ok());

        // `--spill-dir off` needs no disk budgets, and saying both is a
        // contradiction rather than a preference.
        assert!(configure_spill(&cli(&["--spill-dir", "off"])).is_ok());
        assert!(
            configure_spill(&cli(&[
                "--spill-dir",
                "off",
                "--spill-threshold-bytes",
                "512M"
            ]))
            .is_ok()
        );
        assert!(
            err(&["--spill-dir", "off", "--max-spill-bytes", "1G"]).contains("--spill-dir off")
        );
    }

    /// The updater-only deployment (keep the signature volume current, serve
    /// nothing) is inferred rather than declared.
    ///
    /// A flag saying it could contradict itself: the flag plus a listener is a
    /// run whose two halves disagree, and it takes a conflict check to catch.
    /// Asking to update while asking for nothing else says the same thing and has
    /// no second half, so the state the check protected against is
    /// unrepresentable.
    #[test]
    fn an_updater_serves_nothing() {
        let cli =
            |argv: &[&str]| Cli::parse_from(std::iter::once("exav").chain(argv.iter().copied()));

        assert!(updater_only(&cli(&["--auto-update"])));
        // An empty address names no listener, which is how a container removes
        // the one its image's ENV set, so it is an updater too, not a server
        // that binds nothing.
        assert!(updater_only(&cli(&["--auto-update", "--listen", ""])));
        for serving in [
            &["--auto-update", "--listen", "clamd://h:1"][..],
            &["--auto-update", "file"],
            &["--auto-update", "--build-db", "out.exavdb"],
        ] {
            assert!(
                !updater_only(&cli(serving)),
                "{serving:?} asks this process to do something besides update"
            );
        }
    }

    /// Every setting reads the flag first, the environment next, and its own
    /// default last. One rule, applied to every kind of setting there is: a
    /// switch, a path, a number, a size, a listen address and a repeatable list.
    ///
    /// The rule is what makes a container configurable by environment without
    /// any command line becoming a special case. Getting it backwards for one
    /// setting is not a small bug: an operator who passes a flag to override the
    /// image's environment gets the environment's value and no indication of it.
    #[test]
    fn a_flag_beats_the_environment_and_the_environment_beats_the_default() {
        const TEST: &str =
            "tests::a_flag_beats_the_environment_and_the_environment_beats_the_default";
        let cli =
            |argv: &[&str]| Cli::parse_from(std::iter::once("exav").chain(argv.iter().copied()));
        let mut vars = vec![
            ("EXAV_SIG_DIR", Some("/env/sigs")),
            (
                "EXAV_LISTEN",
                Some("clamd://10.0.0.1:3310,icap://10.0.0.1:1344"),
            ),
            ("EXAV_WORKERS", Some("3")),
            ("EXAV_MAX_PROCESS_BYTES", Some("512M")),
            ("EXAV_STARTUP_WAIT_SECS", Some("90")),
            ("EXAV_AUTO_UPDATE", Some("yes")),
            ("EXAV_ALLOW_NO_DB", Some("true")),
            ("EXAV_LOG", Some("/env/scan.log")),
        ];
        with_env(TEST, "env", &vars, || set_by_the_environment(&cli));

        // The ICAP services ride on the address, so they inherit the one
        // precedence rule rather than having their own: a `--listen` replaces
        // the environment's address entire, services included. Nothing can
        // half-override, because there is only ever one address in play.
        #[cfg(feature = "icap")]
        {
            vars[1].1 = Some("icap://0.0.0.0:1344?service=a&service=b");
            with_env(TEST, "icap", &vars, || {
                let e = icap::config_from_cli(&cli(&[])).unwrap();
                assert_eq!(e.services, ["a", "b"]);
                let f = icap::config_from_cli(&cli(&["--listen", "icap://0.0.0.0:1344/from_flag"]))
                    .unwrap();
                assert_eq!(f.services, ["from_flag"]);
            });
        }
        #[cfg(not(feature = "icap"))]
        let _ = &mut vars;
        if env_child() {
            return;
        }

        // Defaults, with nothing set anywhere.
        let d = cli(&[]);
        assert_eq!(d.sigs, PathBuf::from("/var/lib/exav"));
        assert!(d.listen.is_empty());
        assert_eq!(d.workers, None);
        assert!(!d.auto_update);
        assert!(!d.allow_no_db);
    }

    fn set_by_the_environment(cli: &dyn Fn(&[&str]) -> Cli) {
        // The environment beats the defaults.
        let e = cli(&[]);
        assert_eq!(e.sigs, PathBuf::from("/env/sigs"));
        // One variable now carries both listeners, which is the point of putting
        // the protocol in the value rather than in the flag name.
        assert_eq!(
            e.listen,
            vec![
                "clamd://10.0.0.1:3310".to_string(),
                "icap://10.0.0.1:1344".to_string()
            ]
        );
        assert_eq!(e.workers, Some(3));
        assert_eq!(e.max_scan_memory, Some(512 * 1024 * 1024));
        assert_eq!(e.startup_timeout, Some(90));
        assert_eq!(e.log, Some(PathBuf::from("/env/scan.log")));
        assert!(e.auto_update, "EXAV_AUTO_UPDATE=yes is a set flag");
        assert!(e.allow_no_db, "EXAV_ALLOW_NO_DB=true is a set flag");

        // And a flag beats the environment, for every one of them.
        let f = cli(&[
            "--sig-dir",
            "/flag/sigs",
            "--listen",
            "127.0.0.1:9999",
            "--workers",
            "7",
            "--max-process-bytes",
            "64M",
            "--startup-wait-secs",
            "5",
            "--log",
            "/flag/scan.log",
        ]);
        assert_eq!(f.sigs, PathBuf::from("/flag/sigs"));
        // The flag replaces the environment's whole list rather than adding to
        // it, so a run listens on exactly what it was given.
        assert_eq!(f.listen, vec!["127.0.0.1:9999".to_string()]);
        assert_eq!(f.workers, Some(7));
        assert_eq!(f.max_scan_memory, Some(64 * 1024 * 1024));
        assert_eq!(f.startup_timeout, Some(5));
        assert_eq!(f.log, Some(PathBuf::from("/flag/scan.log")));
    }

    /// A switch set in the environment is read the way a container writes one,
    /// and a value that is neither true nor false stops the run instead of being
    /// guessed at: a typo would otherwise be indistinguishable from not setting
    /// it, and `EXAV_AUTO_UPDATE=ture` would silently update nothing.
    #[test]
    fn an_environment_switch_is_true_false_or_an_error() {
        const TEST: &str = "tests::an_environment_switch_is_true_false_or_an_error";
        let read = |value: &str, check: &dyn Fn(Result<Cli, clap::Error>)| {
            let case = format!("value {value:?}");
            with_env(TEST, &case, &[("EXAV_AUTO_UPDATE", Some(value))], || {
                check(Cli::try_parse_from(["exav"]))
            });
        };
        for on in ["1", "true", "yes", "on"] {
            read(on, &|cli| {
                assert!(
                    cli.expect("a known spelling").auto_update,
                    "EXAV_AUTO_UPDATE={on} must set the flag"
                )
            });
        }
        for off in ["0", "false", "no", "off"] {
            read(off, &|cli| {
                assert!(
                    !cli.expect("a known spelling").auto_update,
                    "EXAV_AUTO_UPDATE={off} must leave the flag unset"
                )
            });
        }
        for bad in ["ture", "maybe", ""] {
            read(bad, &|cli| {
                assert!(
                    cli.is_err(),
                    "EXAV_AUTO_UPDATE={bad:?} says neither yes nor no and must be refused"
                )
            });
        }
    }

    /// A detection is a detection wherever the status word sits in the line.
    ///
    /// When a verdict comes from a rejoined multi-volume set the daemon reports
    /// it on each part as `<part>: <sig> FOUND (in <set>)`. A classifier anchored
    /// to the end of the line does not see `FOUND` there, falls through to the
    /// "unrecognised" arm, and prints it as an ordinary line, so the client
    /// shows a detection, counts nothing, and exits 0. A caller reading the exit
    /// code is told the tree is clean while the detection is on its screen.
    #[test]
    fn a_set_annotated_detection_still_counts() {
        let cli = Cli::parse_from(["exav"]);
        let mut totals = Totals::default();
        print_daemon_reply(
            b"/x/set.zip.001: Exav.Test.EICAR FOUND (in set.zip)",
            &cli,
            &mut totals,
        );
        assert_eq!(
            totals.infected, 1,
            "a FOUND carrying a set annotation must count as infected; \
             otherwise the run exits 0 with the detection printed"
        );

        // The name of the set can look like the annotation itself.
        let line = "/x/r (in fr).zip.001: Exav.Test.EICAR FOUND (in r (in fr).zip)";
        assert_eq!(
            strip_set_annotation(line),
            "/x/r (in fr).zip.001: Exav.Test.EICAR FOUND"
        );
        let mut totals = Totals::default();
        print_daemon_reply(line.as_bytes(), &cli, &mut totals);
        assert_eq!((totals.infected, totals.errors), (1, 0));

        // The plain form still works, and a clean line is still clean.
        let mut totals = Totals::default();
        print_daemon_reply(b"/x/a.exe: Sig.Name FOUND", &cli, &mut totals);
        assert_eq!(totals.infected, 1);
        let mut totals = Totals::default();
        print_daemon_reply(b"/x/a.txt: OK", &cli, &mut totals);
        assert_eq!(
            (totals.infected, totals.errors, totals.limits),
            (0, 0, 0),
            "a clean line stays clean"
        );

        // A partial verdict from a set is a limit, not a hard error. The
        // annotation moves the status off the end of the line, so the category
        // is only where `partial_category` looks for it once it is stripped.
        let mut totals = Totals::default();
        print_daemon_reply(
            b"/x/set.7z.001: part 2 is missing LIMITS-EXCEEDED ERROR (in set.7z)",
            &cli,
            &mut totals,
        );
        assert_eq!(
            (totals.limits, totals.errors),
            (1, 0),
            "a set-annotated limit must land in the limits bucket"
        );

        // And an uncategorised ERROR from a set is a real failure, so the two
        // cannot be told apart by the annotation alone.
        let mut totals = Totals::default();
        print_daemon_reply(
            b"/x/set.7z.001: cannot open file ERROR (in set.7z)",
            &cli,
            &mut totals,
        );
        assert_eq!((totals.limits, totals.errors), (0, 1));
    }

    /// Regression guard for the no-DB footgun: the built-in baseline must count as
    /// "effectively empty", so daemon/serve modes refuse to serve it by default
    /// (they'd otherwise report real malware as clean). A real DB, having many
    /// more signatures than the baseline, must NOT be flagged.
    #[test]
    fn baseline_is_flagged_effectively_empty() {
        assert!(
            baseline_sig_count() >= 1,
            "baseline should have >=1 sig (EICAR)"
        );
        assert!(
            is_effectively_empty(&Scanner::builtin()),
            "the built-in baseline must be treated as no-real-DB"
        );
    }
}
