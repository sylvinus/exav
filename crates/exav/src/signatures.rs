//! The `--auto-update` signature lifecycle: where signatures come from, getting
//! them in place before the first load, and keeping them current afterwards.
//!
//! A scanner is only as good as the database it answers from, so this is a
//! capability a run asks for rather than something a mode switches on. It covers
//! four jobs, each of which is a way a deployment can otherwise end up serving
//! nothing:
//!
//!   * create the signature directory and fetch every configured source before
//!     the database is loaded, so the first request is answered from real
//!     signatures rather than the near-empty baseline;
//!   * where a sidecar owns the directory instead, block for
//!     `--startup-wait-secs` while it fills it;
//!   * re-check the sources every `--update-interval-secs`, floored at a minute,
//!     and reload the served database whenever anything changed;
//!   * pull a prebuilt `.exavdb` over HTTP (`--db-url`) as an alternative to
//!     fetching signature files, with the same change detection and reload.
//!
//! Unix only; the fetching half needs a build with `--features http-update`.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::time::Duration;
#[cfg(feature = "http-update")]
use std::time::Instant;

use crate::Cli;

/// The shortest interval honoured, however short a one is asked for. A
/// zero-second sleep is not a fast poll: it is a loop with no delay at all,
/// aimed at someone else's servers. A minute between checks is already far more
/// often than any signature feed changes.
const MIN_UPDATE_INTERVAL_SECS: u64 = 60;

/// Seconds between update checks unless `--update-interval-secs` says otherwise
/// (every two hours, twelve checks a day like freshclam's default). A check is
/// a conditional request, so against a server that sends an `ETag` or
/// `Last-Modified` one that finds nothing new transfers no body.
const DEFAULT_UPDATE_INTERVAL_SECS: u64 = 2 * 3600;

/// Seconds `--auto-update` waits for a sidecar to populate an empty signature
/// directory when no source of its own is configured.
const DEFAULT_STARTUP_TIMEOUT_SECS: u64 = 1800;

/// Where a prebuilt database pulled from `--db-url` is written when `-d` names
/// no destination.
#[cfg(feature = "http-update")]
const PULLED_DB_NAME: &str = "remote.exavdb";

/// Seconds between `--db-url` re-checks unless `--update-interval-secs` says
/// otherwise. Five minutes, not the two hours a signature-file fetch gets: the
/// check is a conditional `HEAD` that transfers nothing when the database has
/// not moved, so the cost of asking often is close to zero.
#[cfg(feature = "http-update")]
const DEFAULT_DB_URL_POLL_SECS: u64 = 300;

/// Expand one `--sig-sources` value into the source URLs it names.
///
/// Three shapes, told apart by the value itself rather than by which flag it
/// arrived on. No privileged "official" source: every URL is fetched the same
/// way:
///
///   `https://host/main.cvd`  an exact source, fetched verbatim
///   `https://host/db/`       a mirror base -> `<base>/{main,daily,bytecode}.cvd`
///   `/etc/exav/sources`      a file of the above, or a `freshclam.conf`
///
/// The trailing slash is what separates a mirror from a file, and it is the
/// convention every other tool uses for "a directory, not a document". A value
/// that is not an `http(s)` URL is a path, the same rule `--listen` uses to
/// tell a socket path from a `host:port`.
fn expand_source(value: &str, out: &mut Vec<String>) {
    let v = value.trim();
    if v.is_empty() {
        return;
    }
    if !is_url(v) {
        match parse_sources_file(Path::new(v)) {
            Ok(mut file_urls) => out.append(&mut file_urls),
            Err(e) => eprintln!("exav: reading {v}: {e}"),
        }
    } else if v.ends_with('/') {
        push_mirror_cvds(v, out);
    } else {
        out.push(v.to_string());
    }
}

fn is_url(s: &str) -> bool {
    s.starts_with("http://") || s.starts_with("https://")
}

/// Expand a mirror base (a bare host or a full URL) into the three ClamAV CVD
/// source URLs. A bare host gets an `https://` scheme, matching freshclam: a
/// `freshclam.conf` `DatabaseMirror` line is written that way.
fn push_mirror_cvds(base: &str, out: &mut Vec<String>) {
    let base = base.trim().trim_end_matches('/');
    if base.is_empty() {
        return;
    }
    let base = if base.contains("://") {
        base.to_string()
    } else {
        format!("https://{base}")
    };
    for name in ["main.cvd", "daily.cvd", "bytecode.cvd"] {
        out.push(format!("{base}/{name}"));
    }
}

/// Parse the sources file into a list of source URLs. In the simplest form it is a
/// flat list of URLs, one per line (`#` comments and blank lines OK). For drop-in
/// migration it also understands the `freshclam.conf` *source* directives
/// (case-insensitive):
///   `DatabaseMirror <host|url>` / `PrivateMirror <host|url>`  -> `<base>/{main,daily,bytecode}.cvd`
///   `DatabaseCustomURL <url>`                                 -> one source, verbatim (http/https)
/// A bare `http(s)` line (no directive) is a source. Every OTHER line is **warned
/// about and ignored**, including `DatabaseDirectory` (set the dir with
/// `--sig-dir`/`EXAV_SIG_DIR`, it is not a source) and non-source directives like
/// `Foreground`, so pointing at a real `freshclam.conf` reports exactly what was
/// and wasn't used.
fn parse_sources_file(path: &Path) -> std::io::Result<Vec<String>> {
    let text = std::fs::read_to_string(path)?;
    let mut urls = Vec::new();
    let warn = |line: &str, why: &str| {
        eprintln!(
            "exav: {}: ignoring unsupported line ({why}): {line}",
            path.display()
        );
    };
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // A bare URL line is a source.
        if line.starts_with("http://") || line.starts_with("https://") {
            urls.push(line.to_string());
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let key = parts.next().unwrap_or("").to_ascii_lowercase();
        let val = parts.next().unwrap_or("").trim();
        match key.as_str() {
            "databasemirror" | "privatemirror" => {
                if val.is_empty() {
                    warn(line, "missing mirror URL");
                } else {
                    push_mirror_cvds(val, &mut urls);
                }
            }
            "databasecustomurl" => {
                if val.starts_with("http://") || val.starts_with("https://") {
                    urls.push(val.to_string());
                } else {
                    warn(line, "DatabaseCustomURL must be an http(s) URL");
                }
            }
            "databasedirectory" => {
                warn(line, "set the signature dir with --sig-dir / EXAV_SIG_DIR")
            }
            _ => warn(line, "not a source URL or a supported freshclam directive"),
        }
    }
    Ok(urls)
}

/// Every configured signature source, merged and de-duplicated: each
/// `--sig-sources` value expanded by its shape: an exact URL, a mirror base, or
/// a file of either. A read failure on a file is reported and the rest still run.
fn sources(cli: &Cli) -> Vec<String> {
    let mut urls = Vec::new();
    for value in &cli.sig_sources {
        expand_source(value, &mut urls);
    }
    urls.sort();
    urls.dedup();
    urls
}

/// True if the signature directory exists and holds at least one file (matching
/// how `load_db` decides whether to use the dir or the built-in baseline).
fn datadir_has_db(dir: &Path) -> bool {
    std::fs::read_dir(dir)
        .map(|mut d| d.next().is_some())
        .unwrap_or(false)
}

/// Block (up to `timeout`) for a sidecar to populate an empty signature dir
/// before the database loads. If signatures never appear the caller then refuses
/// to serve rather than come up blind, unless `--allow-no-db`. A zero timeout
/// skips the wait (fail fast / opted-in baseline).
fn wait_for_db(dir: &Path, timeout: Duration) {
    if timeout.is_zero() || datadir_has_db(dir) {
        return;
    }
    eprintln!(
        "exav: waiting up to {}s for signatures in {} ...",
        timeout.as_secs(),
        dir.display()
    );
    let start = std::time::Instant::now();
    while start.elapsed() < timeout {
        if datadir_has_db(dir) {
            eprintln!("exav: signatures found");
            return;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    eprintln!("exav: no signatures after {}s", timeout.as_secs());
}

/// The servers and sources that refused a check, and until when they are left
/// alone. A server that rate limits is not asked for its other sources either;
/// a `403` with no `Retry-After` may be about one file, and holds that source
/// only.
#[cfg(feature = "http-update")]
#[derive(Clone)]
struct Holds {
    /// The longest a source is left alone, whatever its server asks
    /// (`--max-update-backoff-secs`); `Duration::MAX` for no bound.
    longest: Duration,
    held: std::collections::HashMap<String, Hold>,
}

#[cfg(feature = "http-update")]
#[derive(Clone, Copy)]
struct Hold {
    /// `None`: a wait past what the clock can count.
    until: Option<Instant>,
    /// Refusals in a row.
    refusals: u32,
}

#[cfg(feature = "http-update")]
const DEFAULT_UPDATE_MAX_BACKOFF_SECS: u64 = 24 * 3600;

#[cfg(feature = "http-update")]
impl Default for Holds {
    fn default() -> Self {
        Self::new(Duration::from_secs(DEFAULT_UPDATE_MAX_BACKOFF_SECS))
    }
}

#[cfg(feature = "http-update")]
impl Holds {
    fn new(longest: Duration) -> Self {
        Self {
            longest,
            held: Default::default(),
        }
    }

    /// Whether `url` is not to be asked at `now`.
    fn holds(&self, url: &str, now: Instant) -> bool {
        [origin(url), url.to_string()].iter().any(|key| {
            self.held
                .get(key)
                .is_some_and(|hold| hold.until.is_none_or(|until| now < until))
        })
    }

    /// Notes that `url` was refused, and returns how long it is left alone: as
    /// long as the server asks, else twice the `interval` between checks, and
    /// twice as long at each further refusal.
    fn refused(
        &mut self,
        url: &str,
        refused: &exav_update::Refused,
        interval: Duration,
        now: Instant,
    ) -> Duration {
        let key = if refused.status == 403 && refused.retry_after.is_none() {
            url.to_string()
        } else {
            origin(url)
        };
        let refusals = self
            .held
            .get(&key)
            .map_or(0, |h| h.refusals)
            .saturating_add(1);
        let wait = refused
            .retry_after
            .unwrap_or_else(|| interval.saturating_mul(1 << refusals.min(16)))
            .min(self.longest);
        let until = now.checked_add(wait);
        self.held.insert(key, Hold { until, refusals });
        wait
    }

    /// Notes that `url` was answered.
    fn answered(&mut self, url: &str) {
        self.held.remove(url);
        self.held.remove(&origin(url));
    }
}

/// The scheme, host and port of `url`, in lower case, without credentials.
#[cfg(feature = "http-update")]
fn origin(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host = authority.rsplit('@').next().unwrap_or(authority);
    format!("{scheme}://{host}").to_ascii_lowercase()
}

/// Fetch each signature source into `sigdir` (change-checked, validated, atomic),
/// tracking per-URL validators across calls. Returns true if anything was
/// installed (so the caller can trigger a reload). Best-effort: a per-source
/// failure is logged and the rest still run. `interval` is the time between two
/// checks.
#[cfg(feature = "http-update")]
fn update_signatures(
    urls: &[String],
    sigdir: &Path,
    validators: &mut std::collections::HashMap<String, Option<String>>,
    holds: &mut Holds,
    limits: &exav_update::FetchLimits,
    interval: Duration,
) -> bool {
    let name_of = |url: &str| exav_update::url_basename(url).unwrap_or_else(|| "<source>".into());
    let mut updated = false;
    for url in urls {
        if holds.holds(url, Instant::now()) {
            eprintln!(
                "exav: {} not checked: its server refused an earlier request",
                name_of(url)
            );
            continue;
        }
        let prev = validators.get(url).cloned().flatten();
        match exav_update::fetch_signature_with_limits(url, sigdir, prev.as_deref(), limits) {
            Ok(f) => {
                holds.answered(url);
                if f.is_updated() {
                    eprintln!("exav: updated signature {}", name_of(url));
                    updated = true;
                }
                validators.insert(url.clone(), f.validator().map(String::from));
            }
            Err(e) => match exav_update::Refused::of(&e) {
                Some(refused) => {
                    let wait = holds.refused(url, refused, interval, Instant::now());
                    eprintln!(
                        "exav: fetch {} failed: {e}; not asked again for {}s",
                        name_of(url),
                        wait.as_secs()
                    );
                }
                None => eprintln!("exav: fetch {} failed: {e}", name_of(url)),
            },
        }
    }
    // Garbage-collect exav's `env/` subtree: a source removed from the config
    // leaves stale files that would otherwise keep loading. exav owns only `env/`;
    // freshclam-/hand-managed files elsewhere in the dir are never touched. A
    // deletion counts as a change so the caller reloads.
    let url_refs: Vec<&str> = urls.iter().map(String::as_str).collect();
    validators.retain(|url, _| url_refs.contains(&url.as_str()));
    match exav_update::prune_env_sources(sigdir, &url_refs) {
        Ok(removed) => {
            for p in &removed {
                eprintln!("exav: removed stale signature {}", p.display());
                updated = true;
            }
        }
        Err(e) => eprintln!("exav: pruning stale signatures failed: {e}"),
    }
    updated
}

/// Hide the secret-bearing parts of a URL when echoing it to logs, so a
/// credential in `--db-url` never lands in the daemon's output.
///
/// Two places carry one. `user:pass@` is the obvious one. The query string is
/// the one that gets missed, and it is where the common forms live: a
/// presigned S3 or Azure SAS URL is a bearer token in `?…`, and anyone holding
/// the logged line holds the database. So the query and fragment are dropped
/// rather than masked in place: what is left still names the source, which is
/// all a log line is for.
#[cfg(feature = "http-update")]
fn redact_url(url: &str) -> String {
    let url = match url.find(['?', '#']) {
        Some(i) => format!("{}…", &url[..i]),
        None => url.to_string(),
    };
    if let Some(scheme) = url.find("://") {
        let after = scheme + 3;
        let auth_end = url[after..].find('/').map_or(url.len(), |i| after + i);
        if let Some(at) = url[after..auth_end].rfind('@') {
            return format!("{}***@{}", &url[..after], &url[after + at + 1..]);
        }
    }
    url
}

/// Whether a reload has anything to act on in this process.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reload {
    /// A listener's supervisor runs here: ask it to reload as soon as an
    /// update lands.
    Signal,
    /// Nothing is served here (`--auto-update` alone); whoever serves the
    /// directory picks the change up from its mtime watch.
    Watch,
}

impl Reload {
    /// Only the updater reaches this, so a build without it has nothing to
    /// request a reload from.
    #[cfg_attr(not(feature = "http-update"), allow(dead_code))]
    fn request(self) {
        if self == Reload::Signal {
            crate::daemon::request_reload();
        }
    }
}

/// The `--auto-update` lifecycle for this run: what it fetches, where, and the
/// schedule it keeps.
///
/// Built by [`start`], which does the up-front half (create the directory, fetch
/// or wait) before the database is loaded. The periodic half is
/// [`AutoUpdate::poll`], on a thread of its own ([`AutoUpdate::poll_in_background`])
/// or in a child of the pool's supervisor, and starts with a cheap conditional
/// re-check rather than a re-download.
///
/// A build with no updater in it never constructs one: it has nothing to fetch
/// with, so `start` does the directory and waiting half and stops there.
#[cfg_attr(not(feature = "http-update"), allow(dead_code))]
#[derive(Clone)]
pub(crate) struct AutoUpdate {
    /// What is fetched, and what the fetches so far learned of it.
    #[cfg(feature = "http-update")]
    fetch: Fetch,
    /// Who refused a check, and until when.
    #[cfg(feature = "http-update")]
    holds: Holds,
    /// The bounds of each fetch.
    #[cfg(feature = "http-update")]
    limits: exav_update::FetchLimits,
    /// Time between re-checks; `None` when they are off.
    interval: Option<Duration>,
    /// How an installed update reaches the running server.
    reload: Reload,
}

/// What an [`AutoUpdate`] re-checks.
#[cfg(feature = "http-update")]
#[derive(Clone)]
enum Fetch {
    /// Signature sources, already merged and de-duplicated, fetched into
    /// `dir`, with the HTTP validator each last gave.
    Sources {
        sources: Vec<String>,
        dir: PathBuf,
        validators: std::collections::HashMap<String, Option<String>>,
    },
    /// A prebuilt database (`--db-url`), fetched to `dest`, with the validator
    /// it last gave. `shown` is the address as a log line may show it.
    Database {
        url: String,
        shown: String,
        dest: PathBuf,
        validator: Option<String>,
    },
}

/// The bounds of each fetch, from `--max-update-bytes` and
/// `--update-timeout-secs`; `0` is what `off` parses to.
#[cfg(feature = "http-update")]
pub(crate) fn fetch_limits(cli: &Cli) -> exav_update::FetchLimits {
    let mut limits = exav_update::FetchLimits::default();
    if let Some(max) = cli.max_update_bytes {
        limits.max_bytes = if max == 0 { u64::MAX } else { max };
    }
    if let Some(secs) = cli.update_timeout_secs {
        limits.timeout = (secs != 0).then(|| Duration::from_secs(secs));
    }
    limits
}

/// The holds of refused sources, bounded by `--max-update-backoff-secs`; `0` is
/// what `off` parses to.
#[cfg(feature = "http-update")]
fn new_holds(cli: &Cli) -> Holds {
    match cli.max_update_backoff_secs {
        None => Holds::default(),
        Some(0) => Holds::new(Duration::MAX),
        Some(secs) => Holds::new(Duration::from_secs(secs)),
    }
}

/// How often the sources are re-checked, from `--update-interval-secs`;
/// `None` for `off`, which fetches at startup only.
fn interval(cli: &Cli) -> Option<Duration> {
    every(
        cli.update_interval_secs
            .unwrap_or(DEFAULT_UPDATE_INTERVAL_SECS),
    )
}

/// How often a `--db-url` prebuilt database is re-checked, from the same flag.
/// A conditional `HEAD`, so the default cadence is minutes rather than the two
/// hours a full source fetch gets. The same 60-second floor applies: a short poll
/// aimed at someone else's server is the same loop whatever it checks.
#[cfg(feature = "http-update")]
fn db_poll_interval(cli: &Cli) -> Option<Duration> {
    every(cli.update_interval_secs.unwrap_or(DEFAULT_DB_URL_POLL_SECS))
}

/// `secs` as a polling period, floored; `None` for `0`, which `off` parses to.
fn every(secs: u64) -> Option<Duration> {
    (secs != 0).then(|| Duration::from_secs(secs.max(MIN_UPDATE_INTERVAL_SECS)))
}

/// How a polling period reads in a log line.
fn describe(every: Option<Duration>) -> String {
    match every {
        Some(d) => format!("every {}s", d.as_secs()),
        None => "at startup only (--update-interval-secs off)".to_string(),
    }
}

/// Seconds to wait for a sidecar to fill an empty signature dir. `--auto-update`
/// brings a default with it, because a container whose volume is being populated
/// by another container has to be allowed to come up second; without the flag
/// only an explicit value waits at all.
fn startup_timeout(cli: &Cli) -> Duration {
    let secs = cli.startup_timeout.unwrap_or(if cli.auto_update {
        DEFAULT_STARTUP_TIMEOUT_SECS
    } else {
        0
    });
    Duration::from_secs(secs)
}

/// The signature path this run loads from and `--auto-update` maintains: the
/// database named by `-d` when there is one, else the `--sig-dir` directory.
fn signature_path(cli: &Cli) -> PathBuf {
    cli.database.clone().unwrap_or_else(|| cli.sigs.clone())
}

/// Get signatures in place before the database is loaded.
///
/// Returns the lifecycle whose [`AutoUpdate::poll`] keeps them current, or
/// `None` when nothing is fetched.
///
/// `cli.database` is set when a prebuilt database is pulled, so that the load,
/// the reload and the mtime watch all read one source of truth.
pub(crate) fn start(cli: &mut Cli, reload: Reload) -> Result<Option<AutoUpdate>, String> {
    let sources = sources(cli);

    // Prebuilt-database-over-HTTP (build once, serve many): one `.exavdb`
    // replaces the signature files entirely, so it is resolved first.
    if let Some(url) = cli.db_url.clone() {
        return start_prebuilt_db(cli, &url, &sources, reload).map(Some);
    }

    let dir = signature_path(cli);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!(
            "exav: warning: cannot create signature dir {}: {e}",
            dir.display()
        );
    }

    if sources.is_empty() {
        // Nobody to fetch from: a sidecar owns this directory, so give it time
        // to write one before the caller decides whether it can serve.
        wait_for_db(&dir, startup_timeout(cli));
        return Ok(None);
    }

    let interval = interval(cli);
    eprintln!(
        "exav: {} signature source(s), fetched {}",
        sources.len(),
        describe(interval)
    );

    // A source is saved under the filename its URL ends in, and the loader routes
    // a database file by extension alone. A URL ending in anything else (a CGI
    // endpoint like `feed.php?db=daily`, a redirect landing on `download`, a
    // `.txt` mirror) is fetched successfully and then skipped in silence, which
    // costs an operator a working command line and a database that is never
    // there. Nothing later in the run says so: "updated signature X" is printed
    // by the fetch, and the loader does not report what it passed over.
    #[cfg(feature = "http-update")]
    for url in &sources {
        let name = exav_update::url_basename(url).unwrap_or_default();
        if !exav_core::loader::loads_by_extension(&name) {
            eprintln!(
                "exav: {} saves as `{name}`, which the loader does not recognise as a \
                 database: it will be fetched and not loaded. Signatures are routed by \
                 extension: name the URL after the file it serves (.cvd, .cld, .ndb, .hdb, \
                 .ldb, .yar, …).",
                redact_url(url)
            );
        }
    }

    #[cfg(not(feature = "http-update"))]
    {
        eprintln!(
            "exav: signature source URLs are set but this build has no updater: rebuild \
             with `--features http-update`, or populate {} from a sidecar. Continuing.",
            dir.display()
        );
        Ok(None)
    }

    #[cfg(feature = "http-update")]
    {
        let mut validators = std::collections::HashMap::new();
        eprintln!("exav: fetching {} signature source(s) ...", sources.len());
        let limits = fetch_limits(cli);
        let mut holds = new_holds(cli);
        let between = interval.unwrap_or_default();
        update_signatures(
            &sources,
            &dir,
            &mut validators,
            &mut holds,
            &limits,
            between,
        );
        Ok(Some(AutoUpdate {
            fetch: Fetch::Sources {
                sources,
                dir,
                validators,
            },
            holds,
            limits,
            interval,
            reload,
        }))
    }
}

/// Pull a prebuilt `.exavdb` from `--db-url`, and the lifecycle that keeps it
/// current.
///
/// The destination is `-d` when given, else `<--sig-dir>/remote.exavdb`;
/// whichever it is becomes the database this run loads. The initial fetch is
/// synchronous so the first load sees a file, and the poll re-checks it every
/// `--update-interval-secs`, cheap when nothing changed, since a `HEAD`
/// compares the `ETag` / `Last-Modified` and skips the download. That cheapness
/// is why its default cadence is minutes where a full source fetch's is hours.
#[cfg(feature = "http-update")]
fn start_prebuilt_db(
    cli: &mut Cli,
    url: &str,
    sources: &[String],
    reload: Reload,
) -> Result<AutoUpdate, String> {
    if !sources.is_empty() {
        eprintln!(
            "exav: --db-url is set, ignoring --sig-sources \
             (serving a prebuilt database, not signature files)"
        );
    }
    let dest = cli
        .database
        .clone()
        .unwrap_or_else(|| cli.sigs.join(PULLED_DB_NAME));
    if let Some(parent) = dest.parent()
        && let Err(e) = std::fs::create_dir_all(parent)
    {
        eprintln!(
            "exav: warning: cannot create database dir {}: {e}",
            parent.display()
        );
    }

    let shown = redact_url(url);
    // A prebuilt database is re-checked with a conditional `HEAD`, which costs
    // almost nothing, so the default cadence is minutes rather than the two
    // hours a full source fetch gets. One flag either way: how often exav re-checks is
    // one question, and the default answer follows from how expensive the check
    // is rather than from a second setting.
    let poll = db_poll_interval(cli);

    // Synchronous initial fetch so the first load sees a file.
    eprintln!("exav: fetching database from {shown} -> {}", dest.display());
    let limits = fetch_limits(cli);
    let mut holds = new_holds(cli);
    let validator = match exav_update::fetch_db_with_limits(url, &dest, None, &limits) {
        Ok(f) => {
            if f.is_updated() {
                eprintln!("exav: database installed from {shown}");
            }
            f.validator().map(String::from)
        }
        Err(e) => {
            eprintln!("exav: initial database fetch failed: {e}");
            if let Some(refused) = exav_update::Refused::of(&e) {
                holds.refused(url, refused, poll.unwrap_or_default(), Instant::now());
            }
            None
        }
    };

    eprintln!("exav: database from {shown} fetched {}", describe(poll));
    cli.database = Some(dest.clone());
    Ok(AutoUpdate {
        fetch: Fetch::Database {
            url: url.to_string(),
            shown,
            dest,
            validator,
        },
        holds,
        limits,
        interval: poll,
        reload,
    })
}

#[cfg(not(feature = "http-update"))]
fn start_prebuilt_db(
    _cli: &mut Cli,
    _url: &str,
    _sources: &[String],
    _reload: Reload,
) -> Result<AutoUpdate, String> {
    Err("--db-url needs the updater: build with `--features http-update`".to_string())
}

impl AutoUpdate {
    /// Whether there is a periodic re-check at all (`--update-interval-secs`
    /// is not `off`).
    pub(crate) fn polls(&self) -> bool {
        self.interval.is_some()
    }

    /// Re-check on the schedule, forever, and call `updated` after each check
    /// that installed something. The validators the fetches learned go with
    /// it, so a check is a conditional request rather than a download. Returns
    /// at once when the checks are off.
    pub(crate) fn poll(self, updated: &dyn Fn()) {
        #[cfg(feature = "http-update")]
        {
            let AutoUpdate {
                mut fetch,
                mut holds,
                limits,
                interval,
                reload: _,
            } = self;
            let Some(interval) = interval else {
                return;
            };
            loop {
                std::thread::sleep(interval);
                if fetch.check(&mut holds, &limits, interval) {
                    updated();
                }
            }
        }
        #[cfg(not(feature = "http-update"))]
        {
            let _ = (self, updated);
        }
    }

    /// [`AutoUpdate::poll`] on a thread of its own, asking for a reload as
    /// `reload` says.
    pub(crate) fn poll_in_background(self) {
        if !self.polls() {
            return;
        }
        let reload = self.reload;
        std::thread::spawn(move || self.poll(&|| reload.request()));
    }

    /// Refresh forever and never serve: the updater half of a two-container
    /// deployment, where another process serves the directory this one writes.
    pub(crate) fn refresh_forever(self) -> ! {
        let interval = self
            .interval
            .expect("`updater_only_error` refuses an updater that never polls");
        #[cfg(feature = "http-update")]
        if let Fetch::Sources { dir, .. } = &self.fetch {
            eprintln!(
                "exav: updater-only: refreshing {} every {}s",
                dir.display(),
                interval.as_secs()
            );
        }
        #[cfg(not(feature = "http-update"))]
        let _ = interval;
        self.poll(&|| ());
        unreachable!("a poll with an interval does not return")
    }
}

#[cfg(feature = "http-update")]
impl Fetch {
    /// One re-check: whether it installed anything.
    fn check(
        &mut self,
        holds: &mut Holds,
        limits: &exav_update::FetchLimits,
        interval: Duration,
    ) -> bool {
        match self {
            Fetch::Sources {
                sources,
                dir,
                validators,
            } => update_signatures(sources, dir, validators, holds, limits, interval),
            Fetch::Database { url, .. } if holds.holds(url, Instant::now()) => false,
            Fetch::Database {
                url,
                shown,
                dest,
                validator,
            } => match exav_update::fetch_db_with_limits(url, dest, validator.as_deref(), limits) {
                Ok(f) => {
                    holds.answered(url);
                    *validator = f.validator().map(String::from);
                    if f.is_updated() {
                        eprintln!("exav: database updated from {shown}, reloading");
                    }
                    f.is_updated()
                }
                Err(e) => {
                    match exav_update::Refused::of(&e) {
                        Some(refused) => {
                            let wait = holds.refused(url, refused, interval, Instant::now());
                            eprintln!(
                                "exav: database poll failed: {e}; not asked again for {}s",
                                wait.as_secs()
                            );
                        }
                        None => eprintln!("exav: database poll failed: {e}"),
                    }
                    false
                }
            },
        }
    }
}

/// The message for a run that configured signature sources but did not ask for
/// them to be fetched, so the setting is never silently inert.
pub(crate) fn unused_sources_notice(cli: &Cli) -> Option<String> {
    if cli.auto_update {
        return None;
    }
    let named = !sources(cli).is_empty() || cli.db_url.is_some();
    if !named && cli.update_interval_secs.is_none() {
        return None;
    }
    Some(
        "signature sources are configured but this run does not fetch them; \
         add --auto-update to bootstrap and refresh them"
            .to_string(),
    )
}

/// An updater-only run needs somewhere to fetch from, and the message has to
/// name what is missing: a container told to update with no source configured
/// would otherwise sit in a loop doing nothing, looking healthy.
pub(crate) fn updater_only_error(cli: &Cli) -> Option<String> {
    if sources(cli).is_empty() && cli.db_url.is_none() {
        return Some(
            "--auto-update with no listener is an updater, and it has no signature \
             source to fetch from; give it --sig-sources"
                .to_string(),
        );
    }
    if cli.db_url.is_some() {
        return Some(
            "an updater fetches signature files; --db-url pulls a prebuilt \
             database, which is served rather than written for another process: \
             add --listen"
                .to_string(),
        );
    }
    if interval(cli).is_none() {
        return Some(
            "--auto-update with no listener is an updater, and with \
             --update-interval-secs off it would fetch once and then do nothing"
                .to_string(),
        );
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    /// The sources file collects bare URLs + freshclam *source* directives, and
    /// **ignores** (with a warning) `DatabaseDirectory` and non-source lines like
    /// `Foreground`, so it doubles as a plain URL list AND a freshclam.conf.
    #[test]
    fn parses_sources_file_urls_and_directives_warning_on_rest() {
        let dir = std::env::temp_dir().join(format!("exav-srcfile-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("sources");
        std::fs::write(
            &file,
            "# my sources\n\
             https://bare.example/plain.ndb\n\
             \n\
             DatabaseMirror db.example.net\n\
             PrivateMirror https://mirror.internal/clamav\n\
             DatabaseCustomURL https://feeds.example/extra.ndb\n\
             DatabaseCustomURL file:///skip/me.ndb\n\
             DatabaseDirectory /var/lib/clamav\n\
             Foreground yes\n",
        )
        .unwrap();

        let urls = parse_sources_file(&file).unwrap();
        // Bare URL + DatabaseCustomURL (http) + mirror expansion are sources.
        assert!(urls.contains(&"https://bare.example/plain.ndb".to_string()));
        assert!(urls.contains(&"https://feeds.example/extra.ndb".to_string()));
        assert!(urls.contains(&"https://db.example.net/daily.cvd".to_string()));
        assert!(urls.contains(&"https://mirror.internal/clamav/bytecode.cvd".to_string()));
        // Non-source lines are ignored (warned): no file://, no dir, no toggle.
        assert!(!urls.iter().any(|u| u.contains("file://")));
        assert!(!urls.iter().any(|u| u.contains("/var/lib/clamav")));
        assert!(!urls.iter().any(|u| u.contains("Foreground")));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// One flag takes all three shapes of source, told apart by the value.
    ///
    /// The alternative was a flag (or a variable) per shape, which asks an
    /// operator to classify their own URL before they can pass it, and gets
    /// them a silently-inert setting when they pick the wrong one.
    #[test]
    fn a_source_is_read_by_its_shape() {
        let mut out = Vec::new();
        // An exact source goes verbatim.
        expand_source("https://host/main.cvd", &mut out);
        assert_eq!(out, ["https://host/main.cvd"]);

        // A trailing slash makes it a mirror base: the convention every other
        // tool uses for "a directory, not a document".
        out.clear();
        expand_source("https://host/db/", &mut out);
        assert_eq!(
            out,
            [
                "https://host/db/main.cvd",
                "https://host/db/daily.cvd",
                "https://host/db/bytecode.cvd",
            ]
        );

        // Anything that is not an http(s) URL is a path, the same rule
        // `--listen` uses to tell a socket path from a host:port.
        let dir = std::env::temp_dir().join(format!("exav-shape-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("sources");
        std::fs::write(&file, "https://from.file/x.ndb\n").unwrap();
        out.clear();
        expand_source(file.to_str().unwrap(), &mut out);
        assert_eq!(out, ["https://from.file/x.ndb"]);
        std::fs::remove_dir_all(&dir).ok();

        // And they merge, because a deployment can have a mirror and a feed.
        let cli = Cli::parse_from([
            "exav",
            "--sig-sources",
            "https://host/db/",
            "--sig-sources",
            "https://feeds.example/extra.ndb",
        ]);
        let all = sources(&cli);
        assert!(
            all.contains(&"https://host/db/daily.cvd".to_string()),
            "{all:?}"
        );
        assert!(
            all.contains(&"https://feeds.example/extra.ndb".to_string()),
            "{all:?}"
        );
    }

    /// The interval comes from the outside, and a short enough one is a loop
    /// with no delay pointed at whoever hosts the mirror, so it is floored.
    #[test]
    fn the_update_interval_is_floored_however_short_a_one_is_asked_for() {
        let cli =
            |args: &[&str]| Cli::parse_from(std::iter::once("exav").chain(args.iter().copied()));

        let secs = |args: &[&str]| interval(&cli(args)).map(|d| d.as_secs());
        assert_eq!(secs(&[]), Some(7200), "every two hours is the default");
        assert_eq!(
            secs(&["--update-interval-secs", "3600"]),
            Some(3600),
            "an interval in seconds is used as given"
        );
        for too_short in ["1", "59"] {
            assert_eq!(
                secs(&["--update-interval-secs", too_short]),
                Some(MIN_UPDATE_INTERVAL_SECS),
                "--update-interval-secs {too_short} must not become a delay-free loop"
            );
        }
        // `off` stops the re-checks; it used to poll every minute.
        assert_eq!(secs(&["--update-interval-secs", "off"]), None);
        assert!(Cli::try_parse_from(["exav", "--update-interval-secs", "0"]).is_err());
    }

    #[cfg(feature = "http-update")]
    #[test]
    fn the_database_poll_interval_is_floored_too() {
        let cli =
            |args: &[&str]| Cli::parse_from(std::iter::once("exav").chain(args.iter().copied()));

        let secs = |args: &[&str]| db_poll_interval(&cli(args)).map(|d| d.as_secs());
        assert_eq!(
            secs(&[]),
            Some(300),
            "a pulled database re-checks every five minutes by default"
        );
        for too_short in ["1", "59"] {
            assert_eq!(
                secs(&["--update-interval-secs", too_short]),
                Some(MIN_UPDATE_INTERVAL_SECS),
                "--update-interval-secs {too_short} must not hammer the database host"
            );
        }
        assert_eq!(secs(&["--update-interval-secs", "off"]), None);
    }

    /// Waiting for a sidecar is what `--auto-update` brings with it. Without the
    /// flag nothing blocks unless an explicit timeout asks it to, so a plain
    /// scan or daemon never stalls on an empty directory.
    #[test]
    fn only_an_asked_for_wait_happens() {
        let cli =
            |args: &[&str]| Cli::parse_from(std::iter::once("exav").chain(args.iter().copied()));

        assert_eq!(startup_timeout(&cli(&[])), Duration::ZERO);
        assert_eq!(
            startup_timeout(&cli(&["--listen", "clamd://127.0.0.1:3310"])),
            Duration::ZERO
        );
        assert_eq!(
            startup_timeout(&cli(&["--auto-update"])).as_secs(),
            DEFAULT_STARTUP_TIMEOUT_SECS
        );
        assert_eq!(
            startup_timeout(&cli(&["--auto-update", "--startup-wait-secs", "0"])),
            Duration::ZERO,
            "an explicit zero means do not wait, even under --auto-update"
        );
        assert_eq!(
            startup_timeout(&cli(&["--startup-wait-secs", "30"])).as_secs(),
            30,
            "and the flag works on its own, rather than needing the capability"
        );
    }

    /// A wait that has nothing to wait for returns at once: the directory
    /// already holds signatures, or the timeout is zero.
    #[test]
    fn a_populated_dir_is_not_waited_on() {
        let dir = std::env::temp_dir().join(format!("exav-waitdb-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("some.ndb"), b"x").unwrap();
        assert!(datadir_has_db(&dir));

        let start = std::time::Instant::now();
        wait_for_db(&dir, Duration::from_secs(30));
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "signatures are already there; nothing to wait for"
        );

        std::fs::remove_file(dir.join("some.ndb")).unwrap();
        assert!(!datadir_has_db(&dir));
        let start = std::time::Instant::now();
        wait_for_db(&dir, Duration::ZERO);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "a zero timeout does not wait"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Answers every request with `reply` and gives the paths asked for, until
    /// a connection sends nothing.
    #[cfg(feature = "http-update")]
    fn server(reply: &'static str) -> (std::net::SocketAddr, std::thread::JoinHandle<Vec<String>>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let thread = std::thread::spawn(move || {
            let mut asked = Vec::new();
            while let Ok((mut conn, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let n = conn.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                asked.push(request.split(' ').nth(1).unwrap().to_string());
                conn.write_all(reply.as_bytes()).unwrap();
            }
            asked
        });
        (addr, thread)
    }

    /// A server that rate limits is asked once, not once a source, and not at
    /// the next check either; a `403` holds only the source it is about.
    #[cfg(feature = "http-update")]
    #[test]
    fn a_server_that_refuses_is_left_alone() {
        let dir = std::env::temp_dir().join(format!("exav-holds-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (reply, first) in [
            (
                "HTTP/1.1 429 Slow\r\nRetry-After: 600\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                &["/a.ndb"][..],
            ),
            (
                "HTTP/1.1 403 No\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                &["/a.ndb", "/b.ndb"],
            ),
        ] {
            let (addr, thread) = server(reply);
            let urls = ["a", "b"].map(|n| format!("http://{addr}/{n}.ndb"));
            let mut validators = Default::default();
            let mut holds = Holds::default();
            let limits = exav_update::FetchLimits::default();
            let hour = Duration::from_secs(3600);
            for _ in 0..2 {
                update_signatures(&urls, &dir, &mut validators, &mut holds, &limits, hour);
            }
            drop(std::net::TcpStream::connect(addr).unwrap());
            assert_eq!(thread.join().unwrap(), first);
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    /// How long a source is left alone.
    #[cfg(feature = "http-update")]
    #[test]
    fn a_refused_source_waits_longer_each_time_and_a_day_at_most() {
        let dir = std::env::temp_dir().join(format!("exav-waits-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let refusal = |reply: &'static str| {
            let (addr, thread) = server(reply);
            let limits = exav_update::FetchLimits::default();
            let url = format!("http://{addr}/a.ndb");
            let err = exav_update::fetch_signature_with_limits(&url, &dir, None, &limits);
            drop(std::net::TcpStream::connect(addr).unwrap());
            thread.join().unwrap();
            exav_update::Refused::of(&err.unwrap_err()).unwrap().clone()
        };
        let silent = refusal("HTTP/1.1 429 S\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let greedy = refusal(
            "HTTP/1.1 429 S\r\nRetry-After: 999999999\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        std::fs::remove_dir_all(&dir).ok();

        let (now, hour) = (Instant::now(), Duration::from_secs(3600));
        let mut holds = Holds::default();
        let url = "https://u:p@DB.example/a.ndb?x";
        let waits = [(); 6].map(|()| holds.refused(url, &silent, hour, now).as_secs() / 3600);
        assert_eq!(waits, [2, 4, 8, 16, 24, 24]);
        assert!(holds.holds("https://db.example/other.ndb", now));
        assert!(!holds.holds("https://other.example/a.ndb", now));
        assert!(!holds.holds(url, now + 24 * hour));
        assert_eq!(holds.refused(url, &greedy, hour, now), 24 * hour);
        let bounded = |longest: &str| {
            let cli = Cli::parse_from(["exav", "--max-update-backoff-secs", longest]);
            new_holds(&cli).refused(url, &greedy, hour, now).as_secs()
        };
        assert_eq!((bounded("10"), bounded("off")), (10, 999_999_999));
        // An answer clears it.
        holds.answered(url);
        assert!(!holds.holds(url, now));
        assert_eq!(holds.refused(url, &silent, hour, now), 2 * hour);
    }

    /// Credentials in `--db-url` must not reach the log the daemon writes to
    /// its container's stdout.
    #[cfg(feature = "http-update")]
    #[test]
    fn a_pulled_database_url_is_logged_without_its_credentials() {
        assert_eq!(
            redact_url("https://user:secret@db.example/x.exavdb"),
            "https://***@db.example/x.exavdb"
        );
        assert_eq!(
            redact_url("https://db.example/x.exavdb"),
            "https://db.example/x.exavdb"
        );
        // A `@` in the path is not userinfo and must not be mistaken for it.
        assert_eq!(
            redact_url("https://db.example/a@b/x.exavdb"),
            "https://db.example/a@b/x.exavdb"
        );
    }
}
