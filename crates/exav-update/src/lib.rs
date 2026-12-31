//! Standalone HTTP fetcher for exav's signature sources and prebuilt database.
//!
//! exav bundles **no URLs**. The caller supplies them (`--sig-sources` and
//! `--db-url`, or the variables behind them), so nothing here points at any
//! vendor by default: exav treats Cisco's "official" CVDs as **just three more
//! URLs**, no different from any other feed.
//!
//! This crate is isolated on purpose: it is the single place a TLS stack
//! (`ureq → rustls → ring`) enters the tree, kept out of `exav-core` so the
//! scanning engine stays 100% pure-Rust. It contains **no `unsafe`** of its own
//! (`#![forbid(unsafe_code)]`); the only native code is the transitive `ring`.
//!
//! A fetch is a plain **conditional HTTPS GET**: an `ETag`/`Last-Modified`
//! validator (or, failing that, a byte-compare against the on-disk copy) decides
//! whether anything changed; the body is validated before it can overwrite a good
//! file; and it is installed atomically (temp + rename). There is **no**
//! digital-signature verification and **no** rsync. For GPG-signed or rsync-only
//! feeds (e.g. Sanesecurity), run `clamav-unofficial-sigs` into the signature
//! directory and let exav read it.
#![forbid(unsafe_code)]
// This crate's public surface is fully documented. The lint keeps it that way:
// an undocumented public item is a build warning rather than something noticed
// on docs.rs after publishing.
#![warn(missing_docs)]

use std::io::{self, Read, Write};
use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

/// Bounds on one fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct FetchLimits {
    /// The largest file taken, after gzip is decoded. It is held in memory.
    /// `u64::MAX` is no limit. Default 4 GiB.
    pub max_bytes: u64,
    /// The most one request may take, from connecting to the last byte; a name
    /// lookup is not bounded by it. `None` is no limit. Default 300 seconds.
    pub timeout: Option<Duration>,
}

impl Default for FetchLimits {
    fn default() -> Self {
        Self {
            max_bytes: 4 * 1024 * 1024 * 1024,
            timeout: Some(Duration::from_secs(300)),
        }
    }
}

/// Past this a time limit is held to it: the clock cannot be moved by any
/// number of seconds.
const MAX_TIMEOUT: Duration = Duration::from_secs(100_000_000);

/// `what` failed for taking too long, saying which setting that is.
fn took_too_long(what: &str, limits: &FetchLimits) -> io::Error {
    let secs = limits.timeout.map_or(0, |t| t.as_secs());
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!("{what}: not done within {secs}s (--update-timeout-secs)"),
    )
}

/// The error of a request.
fn request_failed(e: ureq::Error, limits: &FetchLimits) -> io::Error {
    match e {
        ureq::Error::Timeout(_) => took_too_long("request", limits),
        e => io::Error::other(e.to_string()),
    }
}

/// A server that answered but does not want to be asked again now: `403`,
/// `429`, or an error with a `Retry-After`. [`Refused::of`] finds it in the
/// error of a fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Refused {
    /// The HTTP status.
    pub status: u16,
    /// How long the server asks to be left alone (`Retry-After`), if it says.
    pub retry_after: Option<Duration>,
}

impl Refused {
    /// The refusal that `error` is, if it is one.
    pub fn of(error: &io::Error) -> Option<&Self> {
        error.get_ref()?.downcast_ref()
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "http status: {}", self.status)?;
        match self.retry_after {
            Some(wait) => write!(f, " (the server asks to wait {}s)", wait.as_secs()),
            None => Ok(()),
        }
    }
}

impl std::error::Error for Refused {}

/// The refusal in `resp`, if it is one.
fn refusal_of(resp: &ureq::http::Response<ureq::Body>) -> Option<Refused> {
    let status = resp.status().as_u16();
    if status < 400 {
        return None;
    }
    let retry_after = resp
        .headers()
        .get("Retry-After")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| retry_after(v, SystemTime::now()));
    (matches!(status, 403 | 429) || retry_after.is_some()).then_some(Refused {
        status,
        retry_after,
    })
}

/// A `Retry-After` value: seconds, or the date to wait for.
fn retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        return Some(Duration::from_secs(value.parse().unwrap_or(u64::MAX)));
    }
    Some(http_date(value)?.duration_since(now).unwrap_or_default())
}

/// The date `Sun, 06 Nov 1994 08:49:37 GMT`, the one form servers send
/// (RFC 9110, section 5.6.7).
fn http_date(value: &str) -> Option<SystemTime> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    fn number(word: Option<&str>, max: u64) -> Option<u64> {
        word?.parse().ok().filter(|n| *n <= max)
    }
    let mut words = value.split_once(", ")?.1.split(' ');
    let day = number(words.next(), 31)?;
    let name = words.next()?;
    let month = MONTHS.iter().position(|m| *m == name)? as u64;
    let year = number(words.next(), 9999)?.max(1970);
    let mut time = words.next()?.splitn(3, ':');
    let hours = number(time.next(), 23)?;
    let minutes = number(time.next(), 59)?;
    let seconds = number(time.next(), 60)?;
    if words.next() != Some("GMT") {
        return None;
    }
    // Days since 1970, the year taken as starting in March.
    let (y, m) = if month < 2 {
        (year - 1, month + 10)
    } else {
        (year, month - 2)
    };
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + day;
    let days = days.checked_sub(719_469)?;
    let secs = ((days * 24 + hours) * 60 + minutes) * 60 + seconds;
    SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(secs))
}

/// The error of reading a response's body.
fn body_failed(e: io::Error, limits: &FetchLimits) -> io::Error {
    match e.get_ref().and_then(|x| x.downcast_ref::<ureq::Error>()) {
        Some(ureq::Error::Timeout(_)) => took_too_long("download", limits),
        _ => e,
    }
}

/// Framing of an exav prebuilt database: `MAGIC(8) | VERSION(4) | payload | CRC-32(4)`.
/// Mirrored from `exav-core::database` so this crate needs no `exav-core` dependency.
const EXAV_DB_MAGIC: &[u8; 8] = b"EXAVDB\x00\x01";
/// The format version `exav-core` reads and writes (its `database::VERSION`).
const EXAV_DB_VERSION: u32 = 6;
const EXAV_DB_HEADER_LEN: usize = 12; // 8-byte magic + 4-byte LE version
const EXAV_DB_DIGEST_LEN: usize = 4; // trailing CRC-32 of the payload, LE

/// Outcome of a conditional fetch. Both variants carry the current validator so
/// the caller can persist it and short-circuit the next poll.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Fetch {
    /// Nothing was written: the remote matched what we already have.
    Unchanged {
        /// The remote's current validator (`ETag`/`Last-Modified`), if it sent
        /// one. Persist it and pass it back to short-circuit the next poll.
        validator: Option<String>,
    },
    /// A new file was installed at the destination.
    Updated {
        /// The validator the new content was served with, if any. Persisting it
        /// is what makes the following poll cheap.
        validator: Option<String>,
    },
}

impl Fetch {
    /// The validator to remember for the next call (either variant).
    pub fn validator(&self) -> Option<&str> {
        match self {
            Fetch::Unchanged { validator } | Fetch::Updated { validator } => validator.as_deref(),
        }
    }
    /// Whether a new file was installed (i.e. the caller should reload).
    pub fn is_updated(&self) -> bool {
        matches!(self, Fetch::Updated { .. })
    }
}

/// Standard base64 (with padding), just enough to encode Basic-auth credentials
/// without pulling a base64 crate into this thin updater.
fn base64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for c in input.chunks(3) {
        let n = ((c[0] as u32) << 16)
            | ((*c.get(1).unwrap_or(&0) as u32) << 8)
            | (*c.get(2).unwrap_or(&0) as u32);
        out.push(T[(n >> 18 & 63) as usize] as char);
        out.push(T[(n >> 12 & 63) as usize] as char);
        out.push(if c.len() > 1 {
            T[(n >> 6 & 63) as usize] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            T[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// The URL's scheme, lowercased, or `""` if it has none.
///
/// Schemes are case-insensitive (RFC 3986 §3.1) and `ureq` normalises them
/// before dialling, so anything deciding whether a fetch is cleartext has to
/// match the normalised form. Comparing the raw prefix instead reads `HTTP://`
/// as neither http nor https: the credential refusal below would not fire and
/// `https_only` would be off, which is the combination that puts a password on
/// the wire in cleartext.
fn scheme_of(url: &str) -> String {
    url.split_once("://")
        .map_or_else(String::new, |(s, _)| s.to_ascii_lowercase())
}

/// Undo a URL's percent-encoding. A `%` not followed by two hex digits is kept.
fn percent_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = b
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (b[i], hex) {
            (b'%', Some(v)) => {
                out.push(v);
                i += 3;
            }
            (c, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// Split `user:pass@` credentials out of a URL's authority. Returns the URL with
/// the userinfo removed and, when present, a ready-to-send `Basic` Authorization
/// header value (kept out of the request line; RFC 7617), built from the
/// decoded credentials.
fn split_basic_auth(url: &str) -> (String, Option<String>) {
    let Some(scheme) = url.find("://") else {
        return (url.to_string(), None);
    };
    let after = scheme + 3;
    let auth_end = url[after..].find('/').map_or(url.len(), |i| after + i);
    let authority = &url[after..auth_end];
    let Some(at) = authority.rfind('@') else {
        return (url.to_string(), None);
    };
    let creds = &authority[..at];
    let host = &authority[at + 1..];
    let clean = format!("{}{host}{}", &url[..after], &url[auth_end..]);
    (
        clean,
        Some(format!("Basic {}", base64(&percent_decode(creds)))),
    )
}

/// The change-detection validator advertised by a response: `ETag` if present,
/// else `Last-Modified`. Opaque strings, only ever compared for equality.
/// A cache validator and the request header that may send it back.
///
/// The two are not interchangeable. A `Last-Modified` date returned in
/// `If-None-Match` is not a well-formed entity-tag (unquoted, with spaces and
/// commas), so it can never match, and some CDNs answer a malformed
/// `If-None-Match` with `400`. The effect is a full re-download on every poll
/// against any origin that sends no `ETag`, or a hard failure.
fn validator_of(resp: &ureq::http::Response<ureq::Body>) -> Option<String> {
    let header = |name| resp.headers().get(name).and_then(|v| v.to_str().ok());
    header("ETag")
        .or_else(|| header("Last-Modified"))
        .map(|s| s.to_string())
}

/// The conditional-request header a stored validator belongs in.
///
/// An entity-tag is quoted (`"abc"` or `W/"abc"`) and an HTTP-date is not, so
/// the value says which it is and the stored form stays what the caller already
/// persists. Sending a date in `If-None-Match` is the failure this avoids: it is
/// not a well-formed entity-tag, so it can never match, and the poll re-downloads
/// the whole database every time against any origin that offers no `ETag`.
fn validator_header(v: &str) -> &'static str {
    let t = v.trim_start();
    if t.starts_with('"') || t.starts_with("W/") {
        "If-None-Match"
    } else {
        "If-Modified-Since"
    }
}

/// The trailing filename of a URL (path last segment, query/fragment stripped),
/// or `None` if there isn't a usable one. Never contains a path separator, and
/// `.`/`..` are rejected, so it is safe to join onto a directory.
pub fn url_basename(url: &str) -> Option<String> {
    let no_frag = url.split('#').next().unwrap_or(url);
    let no_query = no_frag.split('?').next().unwrap_or(no_frag);
    let seg = no_query.rsplit('/').next().unwrap_or("");
    if seg.is_empty() || seg == "." || seg == ".." {
        return None;
    }
    Some(seg.to_string())
}

/// ureq's default TLS settings (webpki roots, certificate checks, rustls's
/// protocol versions) with the ring provider, which ureq, built without its
/// `rustls` feature, leaves unset.
///
/// rustls 0.23.48 deprecates the ring provider (no post-quantum key exchange).
/// It stays: the other one, aws-lc-rs, is a much larger C library.
#[allow(deprecated)]
fn tls_config() -> ureq::tls::TlsConfig {
    ureq::tls::TlsConfig::builder()
        .unversioned_rustls_crypto_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .build()
}

/// Names are looked up on the calling thread. ureq's own resolver starts a
/// thread for a lookup that has a time limit, and leaves it running past the
/// limit: the daemon forks after fetching. No time limit of exav's bounds the
/// lookup then, the system's resolver does.
#[derive(Debug)]
struct CallerResolver;

/// The addresses of a name that ureq's list holds.
const MAX_ADDRS: usize = 16;

impl Resolver for CallerResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        _timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let name = uri
            .scheme()
            .zip(uri.authority())
            .and_then(|(scheme, host)| DefaultResolver::host_and_port(scheme, host))
            .ok_or_else(|| ureq::Error::BadUri(uri.to_string()))?;
        let mut kept = self.empty();
        for addr in config
            .ip_family()
            .keep_wanted(name.to_socket_addrs()?)
            .take(MAX_ADDRS)
        {
            kept.push(addr);
        }
        if kept.is_empty() {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(kept)
    }
}

/// Core conditional fetch: install `url` at `dest` only if it changed, running
/// `validate` on the body before it can replace a good file.
///
/// Cheap when unchanged: a `HEAD` reads the current `ETag`/`Last-Modified`, and if
/// it equals `prev` no body is transferred. Otherwise a conditional `GET`
/// (`If-None-Match`, honouring `304`) fetches the body, which is size-checked,
/// `validate`d, byte-compared against the on-disk copy (so an identical re-serve
/// with a fresh ETag doesn't needlessly reinstall), and finally swapped in
/// atomically. Basic-auth credentials in the URL are sent as a header.
fn fetch_into(
    url: &str,
    dest: &Path,
    prev: Option<&str>,
    limits: &FetchLimits,
    validate: impl Fn(&[u8]) -> Result<(), String>,
) -> io::Result<Fetch> {
    // `https_only` also refuses an HTTPS→HTTP redirect, which is the point of
    // setting it here. A signature database fetched in cleartext can be
    // substituted by anyone on the path, and neither of the body checks would
    // notice: a `.cvd` is validated by its `ClamAV-VDB:` prefix, and an
    // `.exavdb` by a digest the same response supplied. The operator would see
    // "updated" and nothing else.
    //
    // A source configured as plain `http://` still works: `https_only` refuses
    // the DOWNGRADE, not the scheme, so an air-gapped mirror is unaffected.
    // `redirects` is pinned rather than inherited so a dependency's default
    // cannot quietly change how far this follows.
    let scheme = scheme_of(url);
    let config = ureq::Agent::config_builder()
        .tls_config(tls_config())
        .user_agent(concat!("exav-update/", env!("CARGO_PKG_VERSION")))
        .timeout_global(limits.timeout.map(|t| t.min(MAX_TIMEOUT)))
        .https_only(scheme == "https")
        // A server set to compress sends a database in a fraction of its size.
        // What it sends is decoded below.
        .accept_encoding("gzip")
        .max_redirects(5)
        // An error status keeps its headers: `Retry-After` is read.
        .http_status_as_error(false)
        .build();
    let agent = ureq::Agent::with_parts(config, DefaultConnector::new(), CallerResolver);

    let (url, auth) = split_basic_auth(url);
    // Credentials over cleartext are refused rather than sent. `https_only`
    // above covers the downgrade an attacker causes; this covers the one the
    // operator wrote, which is the easier mistake to make and the one nothing
    // else here would catch: a `Basic` header is the password in base64, and a
    // fetch that succeeded looks identical either way. A plain `http://` source
    // with no userinfo still works, so an air-gapped mirror is unaffected.
    if auth.is_some() && scheme == "http" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to send credentials over http://: use https://, or drop \
             the `user:pass@` and authenticate another way",
        ));
    }
    let url = url.as_str();
    type Request = ureq::RequestBuilder<ureq::typestate::WithoutBody>;
    let with_auth = |mut r: Request| -> Request {
        if let Some(a) = &auth {
            r = r.header("Authorization", a);
        }
        r
    };

    // Only trust the "unchanged" fast-paths (the HEAD/ETag shortcut and the
    // conditional-GET `304`) while we still have the file they'd let us skip
    // re-downloading. If `dest` was deleted or truncated out from under us, a
    // matching validator must NOT report Unchanged, or the on-disk copy
    // stays missing until the process restarts (which is what resets `prev`). So
    // gate both shortcuts on the destination actually existing.
    let have_dest = dest.exists();

    // HEAD shortcut: unchanged validator -> no body transfer.
    if have_dest
        && let Some(p) = prev
        && let Ok(head) = with_auth(agent.head(url)).call()
    {
        // A server that refuses or rate limits the HEAD is not asked again at
        // once with a GET.
        if let Some(refused) = refusal_of(&head) {
            return Err(io::Error::other(refused));
        }
        if head.status().is_success() && validator_of(&head).as_deref() == Some(p) {
            return Ok(Fetch::Unchanged {
                validator: Some(p.to_string()),
            });
        }
    }

    let mut req = with_auth(agent.get(url));
    if have_dest && let Some(p) = prev {
        req = req.header(validator_header(p), p);
    }
    let resp = req.call().map_err(|e| request_failed(e, limits))?;
    // ureq surfaces a 304 as `Ok`; treat it as unchanged.
    if resp.status() == 304 {
        return Ok(Fetch::Unchanged {
            validator: prev.map(String::from),
        });
    }
    if let Some(refused) = refusal_of(&resp) {
        return Err(io::Error::other(refused));
    }
    let status = resp.status().as_u16();
    if status >= 400 {
        return Err(io::Error::other(format!("http status: {status}")));
    }
    let validator = validator_of(&resp);
    let expected: Option<u64> = resp
        .headers()
        .get("Content-Length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse().ok());

    // Refused on the declared length, before anything is read.
    let max = limits.max_bytes;
    if let Some(len) = expected
        && len > max
    {
        return Err(io::Error::other(format!(
            "response declares {len} bytes, over the {max}-byte limit (--update-max-bytes)"
        )));
    }
    let gzipped = resp
        .headers()
        .get("Content-Encoding")
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"gzip"));
    let wire = resp.into_body().into_reader();
    let mut reader: Box<dyn Read> = if gzipped {
        Box::new(flate2::read::MultiGzDecoder::new(wire))
    } else {
        Box::new(wire)
    };
    let mut body = Vec::new();
    reader
        .by_ref()
        .take(max.saturating_add(1))
        .read_to_end(&mut body)
        .map_err(|e| body_failed(e, limits))?;
    if body.len() as u64 > max {
        return Err(io::Error::other(format!(
            "response is over the {max}-byte limit (--update-max-bytes)"
        )));
    }
    // `Content-Length` counts the bytes sent; a gzip that is cut short is an
    // error of its decoder.
    if let Some(len) = expected.filter(|_| !gzipped)
        && body.len() as u64 != len
    {
        return Err(io::Error::other(format!(
            "truncated download: got {} of {len} bytes",
            body.len()
        )));
    }
    validate(&body).map_err(io::Error::other)?;

    // Identical on-disk copy (a server that re-serves the same bytes under a new
    // validator) -> remember the validator but don't reinstall / trigger a reload.
    if std::fs::read(dest).is_ok_and(|existing| existing == body) {
        return Ok(Fetch::Unchanged { validator });
    }

    // Commit atomically in `dest`'s directory (same-filesystem rename). The
    // directory may be new (the updater namespaces sources under `env/<host>/…`),
    // so create it first.
    let fname = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download");
    let dir = match dest.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(d) => {
            std::fs::create_dir_all(d)?;
            d
        }
        None => Path::new(""),
    };
    let (tmp, mut f) = create_temp(dir, fname)?;
    // Written, flushed to the device, and only then renamed. `rename` is atomic
    // for the directory entry, but without the sync a crash can leave the entry
    // pointing at blocks that were never written: a zero-length or partly-zero
    // database where the README promises the previous one intact. Any failure
    // takes the temp file with it rather than leaving it for the next run to
    // trip over.
    let write_then_sync = move || -> io::Result<()> {
        f.write_all(&body)?;
        f.sync_all()?;
        // Closed before the rename, which Windows can refuse on an open file.
        drop(f);
        Ok(())
    };
    if let Err(e) = write_then_sync().and_then(|()| std::fs::rename(&tmp, dest)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(Fetch::Updated { validator })
}

/// A new temp file in `dir` for the download of `fname`, held by no other
/// updater. Two that share a data directory would otherwise write one file and
/// install a mix of their two bodies. The pid does not tell them apart: in two
/// containers on one volume both can be 1.
fn create_temp(dir: &Path, fname: &str) -> io::Result<(PathBuf, std::fs::File)> {
    let pid = std::process::id();
    let mut n = 0u32;
    loop {
        let path = dir.join(format!(".{fname}.{pid}.{n}.tmp"));
        match std::fs::File::create_new(&path) {
            Ok(f) => return Ok((path, f)),
            // Another updater's, or left by one that was killed.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && n < u32::MAX => n += 1,
            Err(e) => return Err(e),
        }
    }
}

/// Verify a body is a complete, uncorrupted exav database this build can load:
/// correct magic and version, and a trailing CRC-32 matching its payload (the
/// stamp `exav-core` writes and checks at load). Catches an interrupted/corrupt
/// download, or one built by another version, before it replaces a good one.
fn verify_exav_db(body: &[u8]) -> Result<(), String> {
    if body.len() < EXAV_DB_HEADER_LEN + EXAV_DB_DIGEST_LEN {
        return Err("truncated download (shorter than an empty database header)".into());
    }
    if &body[..EXAV_DB_MAGIC.len()] != EXAV_DB_MAGIC {
        return Err("not an exav database (.exavdb): wrong magic".into());
    }
    let version = u32::from_le_bytes(
        body[EXAV_DB_MAGIC.len()..EXAV_DB_HEADER_LEN]
            .try_into()
            .unwrap(),
    );
    if version != EXAV_DB_VERSION {
        return Err(format!(
            "unsupported database version {version} (this build expects {EXAV_DB_VERSION}): \
             build it again with an exav that writes version {EXAV_DB_VERSION} \
             (`exav -d <signatures> --build-db <file.exavdb>`)"
        ));
    }
    let (head_payload, trailer) = body.split_at(body.len() - EXAV_DB_DIGEST_LEN);
    let payload = &head_payload[EXAV_DB_HEADER_LEN..];
    if crc32fast::hash(payload).to_le_bytes() != trailer {
        return Err(
            "integrity check failed (checksum mismatch): download corrupt or interrupted".into(),
        );
    }
    Ok(())
}

/// Pull a prebuilt exav database (`.exavdb`) from `url` and install it at `dest`
/// only when it has changed. The body must carry the exav database magic and a
/// matching CRC-32 trailer, so a corrupt/interrupted download is rejected and
/// the good on-disk database is kept. No signature verification: trust the
/// builder, over HTTPS.
pub fn fetch_db_if_changed(url: &str, dest: &Path, prev: Option<&str>) -> io::Result<Fetch> {
    fetch_db_with_limits(url, dest, prev, &FetchLimits::default())
}

/// As [`fetch_db_if_changed`], with explicit bounds.
pub fn fetch_db_with_limits(
    url: &str,
    dest: &Path,
    prev: Option<&str>,
    limits: &FetchLimits,
) -> io::Result<Fetch> {
    fetch_into(url, dest, prev, limits, verify_exav_db)
}

/// Sub-directory of the signature directory that exav's HTTP updater **fully
/// owns**. Every source fetched from `--sig-sources` lands under
/// here (namespaced by origin), and [`prune_env_sources`] deletes anything here
/// that no longer maps to a configured source. Deliberately kept OUT of the
/// signature-directory root, so files placed there by hand or by `freshclam` are
/// never touched. Not `.`-prefixed, so the recursive loader still reads it.
pub const ENV_SUBDIR: &str = "env";

/// Sanitize one path component: keep `[A-Za-z0-9._-]`, map anything else to `_`,
/// and reject empty / all-dot components (`.`/`..`). Guarantees the result is a
/// single, separator-free, non-traversing directory or file name.
fn sanitize_component(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    // An all-dots component (`.`, `..`, `...`) is either meaningless or traversal.
    if cleaned.chars().all(|c| c == '.') {
        return None;
    }
    Some(cleaned)
}

/// Map a source `url` to the on-disk path exav installs it at:
/// `<sigdir>/env/<host>/<url-path…>/<name>-<digest>.<ext>`, the digest being of
/// the whole URL (see below). Namespacing by origin means two
/// feeds that happen to share a filename (e.g. two CVD mirrors both ending in
/// `daily.cvd`) never clobber each other. Every component is sanitized, and `.`
/// /`..` are dropped, so a crafted URL can never escape `sigdir`. Errors only if
/// the URL has no usable trailing filename.
pub fn sig_dest(sigdir: &Path, url: &str) -> io::Result<PathBuf> {
    // A usable trailing filename is required (it becomes the last path component).
    if url_basename(url).is_none() {
        return Err(io::Error::other("URL has no filename to save"));
    }
    let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    let (authority, path) = after_scheme.split_once('/').unwrap_or((after_scheme, ""));
    // Strip userinfo (`user:pass@`) and port (`:1234`) down to the bare host.
    let host = authority.rsplit('@').next().unwrap_or(authority);
    let host = host.split_once(':').map_or(host, |(h, _)| h);
    // Drop query/fragment from the path.
    let path = path.split(['?', '#']).next().unwrap_or(path);

    let mut dest = sigdir.join(ENV_SUBDIR);
    let mut parts: Vec<String> = Vec::new();
    for raw in std::iter::once(host).chain(path.split('/')) {
        if let Some(part) = sanitize_component(raw) {
            parts.push(part);
        }
    }
    // Sanitising is lossy and the query is dropped entirely, so two different
    // sources on one host can land on one file: `get.php?db=daily` and
    // `get.php?db=main` both reduce to `get.php`, and `a+b/` and `a%20b/` both
    // to `a_b`. Sharing a destination is worse than a name collision: each poll
    // finds content that does not match its own stored validator, re-downloads,
    // and overwrites the other, so the two feeds flip-flop forever and the
    // loaded signature set depends on which finished last.
    //
    // A short digest of the WHOLE url, query included, separates them. It goes
    // into the final component so the directory layout still reads as the origin
    // it came from, and it goes in front of the extension, never after it. The
    // loader dispatches on extension alone: `daily.cvd-473e5c` parses as an
    // extension of `cvd-473e5c`, matches no arm, and is skipped in silence, so a
    // digest appended at the end would fetch every source successfully and load
    // none of them.
    if let Some(last) = parts.last_mut() {
        let mut h = Sha256::new();
        h.update(url.as_bytes());
        let d = h.finalize();
        let tag = format!("-{:02x}{:02x}{:02x}", d[0], d[1], d[2]);
        // Split on the final dot, but only when there is a name in front of it:
        // a leading-dot name is all extension, and has nothing to tag.
        *last = match last.rsplit_once('.') {
            Some((stem, ext)) if !stem.is_empty() => format!("{stem}{tag}.{ext}"),
            _ => format!("{last}{tag}"),
        };
    }
    for p in parts {
        dest.push(p);
    }
    Ok(dest)
}

/// Pull one **signature source** from `url` into the signature directory `sigdir`
/// (at [`sig_dest`], i.e. `<sigdir>/env/<host>/…`) only when it has changed. This
/// is how exav treats every source: a ClamAV `.cvd` and a third-party `.ndb` go
/// through the exact same path. Validation before install: a `.cvd`/`.cld` must
/// carry the `ClamAV-VDB:` header; any other file must be non-empty and not look
/// like an HTML error page. (No signature/GPG verification: trust the source,
/// over HTTPS.)
pub fn fetch_signature_if_changed(
    url: &str,
    sigdir: &Path,
    prev: Option<&str>,
) -> io::Result<Fetch> {
    fetch_signature_with_limits(url, sigdir, prev, &FetchLimits::default())
}

/// As [`fetch_signature_if_changed`], with explicit bounds.
pub fn fetch_signature_with_limits(
    url: &str,
    sigdir: &Path,
    prev: Option<&str>,
    limits: &FetchLimits,
) -> io::Result<Fetch> {
    let name = url_basename(url).ok_or_else(|| io::Error::other("URL has no filename to save"))?;
    let dest = sig_dest(sigdir, url)?;
    let is_cvd = name.ends_with(".cvd") || name.ends_with(".cld");
    fetch_into(url, &dest, prev, limits, move |b: &[u8]| {
        if b.is_empty() {
            return Err("empty response".into());
        }
        if is_cvd {
            if !b.starts_with(b"ClamAV-VDB:") {
                return Err("not a CVD container (missing ClamAV-VDB header)".into());
            }
        } else {
            // Leading whitespace is ordinary in a templated error page, so the
            // check has to look past it, or "\n<!DOCTYPE html>" installs
            // itself as a signature file and the loader gets to cope with the
            // markup. A JSON error body is the same class of answer.
            let head = b
                .iter()
                .position(|c| !c.is_ascii_whitespace())
                .map_or(&b[..0], |i| &b[i..]);
            if head.starts_with(b"<") || head.starts_with(b"{") {
                return Err("response looks like an error page, not a signature file".into());
            }
        }
        Ok(())
    })
}

/// Garbage-collect exav's `env/` subtree: delete every file under `<sigdir>/env/`
/// that no longer maps to one of `active_urls` (a source dropped from
/// `--sig-sources`), then remove the directories left empty.
/// exav owns only this subtree: files elsewhere in `sigdir` (freshclam- or
/// hand-managed) are never touched. Returns the paths removed. Best-effort: an
/// unreadable entry is skipped rather than fatal.
pub fn prune_env_sources(sigdir: &Path, active_urls: &[&str]) -> io::Result<Vec<PathBuf>> {
    let env_root = sigdir.join(ENV_SUBDIR);
    if !env_root.is_dir() {
        return Ok(Vec::new());
    }
    let keep: std::collections::HashSet<PathBuf> = active_urls
        .iter()
        .filter_map(|u| sig_dest(sigdir, u).ok())
        .collect();
    let mut removed = Vec::new();
    // A file that will not delete is still being LOADED, and the operator who
    // deconfigured its feed has no way to know unless it is said. Being
    // best-effort is right; being invisible is not. The recursive loader picks
    // up whatever is left here, so a stale or withdrawn feed keeps matching.
    let mut failed = Vec::new();
    for file in walk_files(&env_root, 0) {
        if keep.contains(&file) {
            continue;
        }
        // Another process's in-flight temp file is not ours to judge: it is
        // about to be renamed into place by an updater running right now.
        if file
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with('.') && n.ends_with(".tmp"))
        {
            continue;
        }
        match std::fs::remove_file(&file) {
            Ok(()) => removed.push(file),
            Err(e) => failed.push(format!("{}: {e}", file.display())),
        }
    }
    prune_empty_dirs(&env_root, true);
    if !failed.is_empty() {
        return Err(io::Error::other(format!(
            "removed {} deconfigured file(s); could not remove: {}",
            removed.len(),
            failed.join(", ")
        )));
    }
    Ok(removed)
}

/// Recursively collect regular files under `dir` (symlinks are not followed, so a
/// cycle can't loop and we never delete through a link). Depth-capped for safety.
fn walk_files(dir: &Path, depth: u32) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if depth > 64 {
        return out;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in entries.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            out.extend(walk_files(&e.path(), depth + 1));
        } else if ft.is_file() {
            out.push(e.path());
        }
    }
    out
}

/// Remove now-empty directories bottom-up under `root`; `root` itself is kept.
fn prune_empty_dirs(dir: &Path, is_root: bool) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    let mut empty = true;
    for e in entries.flatten() {
        let p = e.path();
        let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
        if is_dir && prune_empty_dirs(&p, false) {
            let _ = std::fs::remove_dir(&p);
        } else {
            empty = false;
        }
    }
    empty && !is_root
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The version is written here and in exav-core, which this crate cannot
    /// depend on: a bump in one only would make every download be refused, or
    /// accepted and misread. Not checked from a package without the workspace.
    #[test]
    fn the_database_version_is_that_of_exav_core() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../exav-core/src/database.rs");
        let Ok(core) = std::fs::read_to_string(path) else {
            return;
        };
        let line = core
            .lines()
            .find(|l| l.starts_with("const VERSION: u32 = "))
            .expect("exav-core's database::VERSION");
        assert_eq!(line, format!("const VERSION: u32 = {EXAV_DB_VERSION};"));
    }

    /// Two updaters with one pid, as in two containers on one volume.
    #[test]
    fn a_temp_file_is_held_by_one_updater() {
        let dir = std::env::temp_dir().join(format!("exav-update-temp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (a, mut one) = create_temp(&dir, "daily.cvd").unwrap();
        one.write_all(b"the first body").unwrap();
        let (b, _two) = create_temp(&dir, "daily.cvd").unwrap();
        assert_ne!(a, b);
        assert_eq!(std::fs::read(&a).unwrap(), b"the first body");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn base64_matches_known_vectors() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foob"), "Zm9vYg==");
        assert_eq!(
            base64(b"Aladdin:open sesame"),
            "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );
    }

    #[test]
    fn split_basic_auth_extracts_and_strips_credentials() {
        let (url, auth) = split_basic_auth("https://user:pass@host.tld/path/db.exavdb");
        assert_eq!(url, "https://host.tld/path/db.exavdb");
        assert_eq!(auth.as_deref(), Some("Basic dXNlcjpwYXNz"));

        let (url, auth) = split_basic_auth("https://host.tld/db.exavdb");
        assert_eq!(url, "https://host.tld/db.exavdb");
        assert_eq!(auth, None);

        let (url, auth) = split_basic_auth("http://bob:s3cr3t@host.tld:8080");
        assert_eq!(url, "http://host.tld:8080");
        assert_eq!(auth.as_deref(), Some("Basic Ym9iOnMzY3IzdA=="));

        // A URL carries reserved characters percent-encoded; the server is
        // owed the characters themselves.
        let (url, auth) = split_basic_auth("https://a%40b.c:p%2Fw%3Ad%25@host.tld/db");
        assert_eq!(url, "https://host.tld/db");
        assert_eq!(
            auth.as_deref(),
            Some(format!("Basic {}", base64(b"a@b.c:p/w:d%")).as_str())
        );
        // A `%` not followed by two hex digits is taken as written.
        let (_, auth) = split_basic_auth("https://u:50%zz@host.tld/db");
        assert_eq!(
            auth.as_deref(),
            Some(format!("Basic {}", base64(b"u:50%zz")).as_str())
        );
    }

    #[test]
    fn scheme_of_is_case_insensitive() {
        assert_eq!(scheme_of("https://host.tld/db"), "https");
        assert_eq!(scheme_of("HTTPS://host.tld/db"), "https");
        assert_eq!(scheme_of("HtTp://host.tld/db"), "http");
        assert_eq!(scheme_of("http://host.tld/db"), "http");
        assert_eq!(scheme_of("host.tld/db"), "");
    }

    /// An uppercase scheme is the same cleartext as a lowercase one, and `ureq`
    /// normalises it before dialling, so the refusal has to fire for `HTTP://`
    /// too, or the password goes out in base64 over the wire.
    ///
    /// The port is closed on purpose: reaching the network at all would fail as
    /// a connection error, so `InvalidInput` is what proves nothing was sent.
    #[test]
    fn uppercase_http_with_credentials_is_refused_before_any_request() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener); // nothing is listening there now

        for url in [
            format!("HTTP://user:pass@127.0.0.1:{port}/db.cvd"),
            format!("http://user:pass@127.0.0.1:{port}/db.cvd"),
        ] {
            let err = fetch_into(
                &url,
                Path::new("/nonexistent/exav-test/db.cvd"),
                None,
                &FetchLimits::default(),
                |_| Ok(()),
            )
            .expect_err("credentials over cleartext must be refused");
            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidInput,
                "{url}: refused before dialling, not after a failed connection"
            );
        }
    }

    /// A `429` or `403` on the validator check ends the check. Falling through
    /// to a GET would send a second request to a server that just said to slow
    /// down, for each source, at every poll.
    #[test]
    fn a_refused_head_is_not_followed_by_a_get() {
        for status in ["429 Too Many Requests", "403 Forbidden"] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let url = format!("http://{addr}/db.cvd");
            let server = std::thread::spawn(move || {
                let mut seen = Vec::new();
                // A request that is not answered ends the loop: the last
                // connection is the test's own, made to unblock `accept`.
                while let Ok((mut conn, _)) = listener.accept() {
                    let mut buf = [0u8; 1024];
                    let n = conn.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    let head = String::from_utf8_lossy(&buf[..n]).to_string();
                    seen.push(head.split(' ').next().unwrap().to_string());
                    let reply = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    conn.write_all(reply.as_bytes()).unwrap();
                }
                seen
            });
            let dir = std::env::temp_dir().join(format!("exav-update-head-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let dest = dir.join("db.cvd");
            std::fs::write(&dest, b"old").unwrap();
            let limits = FetchLimits::default();
            let err = fetch_into(&url, &dest, Some("\"v1\""), &limits, |_| Ok(()))
                .expect_err("a refused check is an error");
            assert!(err.to_string().contains(&status[..3]), "{err}");
            // Unblock the accept loop with an empty connection.
            drop(std::net::TcpStream::connect(addr).unwrap());
            assert_eq!(server.join().unwrap(), ["HEAD"], "{status}");
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    #[test]
    fn retry_after_is_seconds_or_a_date() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(784_111_777 - 90);
        let secs = |v: &str| retry_after(v, now).map(|d| d.as_secs());
        assert_eq!(secs(" 120 "), Some(120));
        assert_eq!(secs("99999999999999999999999"), Some(u64::MAX));
        assert_eq!(secs("Sun, 06 Nov 1994 08:49:37 GMT"), Some(90));
        // A date already past is no wait.
        assert_eq!(secs("Sun, 06 Nov 1994 08:40:00 GMT"), Some(0));
        for bad in [
            "",
            "-5",
            "soon",
            "Sun, 06 Nov 1994",
            "Sun, 06 Nox 1994 08:49:37 GMT",
        ] {
            assert_eq!(secs(bad), None, "{bad}");
        }
        let day = |v: &str| {
            let t = http_date(v).unwrap();
            t.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs()
        };
        assert_eq!(day("Thu, 01 Jan 1970 00:00:00 GMT"), 0);
        assert_eq!(day("Thu, 29 Feb 2024 12:00:00 GMT"), 1_709_208_000);
        assert_eq!(day("Fri, 01 Mar 2024 00:00:00 GMT"), 1_709_251_200);
    }

    /// What the server asks for is in the error of the fetch, and an error of
    /// another kind is no refusal.
    #[test]
    fn a_refusal_says_how_long_to_wait() {
        let fetch = |reply: &'static str| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}/db.cvd", listener.local_addr().unwrap());
            let server = std::thread::spawn(move || {
                let (mut conn, _) = listener.accept().unwrap();
                let mut buf = [0u8; 1024];
                let _ = conn.read(&mut buf).unwrap();
                conn.write_all(reply.as_bytes()).unwrap();
            });
            let dest = Path::new("/nonexistent/exav-test/db.cvd");
            let limits = FetchLimits::default();
            let err = fetch_into(&url, dest, None, &limits, |_| Ok(())).unwrap_err();
            server.join().unwrap();
            err
        };
        let err = fetch(
            "HTTP/1.1 429 Slow\r\nRetry-After: 3600\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let refused = Refused::of(&err).expect("a refusal");
        assert_eq!(refused.status, 429);
        assert_eq!(refused.retry_after, Some(Duration::from_secs(3600)));
        assert!(err.to_string().contains("3600s"), "{err}");

        let err = fetch(
            "HTTP/1.1 503 Busy\r\nRetry-After: 5\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(Refused::of(&err).map(|r| r.status), Some(503));

        let err = fetch("HTTP/1.1 404 No\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        assert_eq!(Refused::of(&err), None);
        assert!(err.to_string().contains("404"), "{err}");
    }

    /// An `https://` URL starts a TLS handshake: the agent has a crypto
    /// provider (ureq is built without one of its own), so what reaches the
    /// server is a ClientHello, and the failed handshake is an error.
    #[test]
    fn https_starts_a_tls_handshake() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("https://{}/db.cvd", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut head = [0u8; 3];
            conn.read_exact(&mut head).unwrap();
            head
        });
        let dest = Path::new("/nonexistent/exav-test/db.cvd");
        fetch_into(&url, dest, None, &FetchLimits::default(), |_| Ok(()))
            .expect_err("nothing answers the handshake");
        // A handshake record, TLS 1.x.
        assert_eq!(server.join().unwrap()[..2], [0x16, 0x03]);
    }

    #[test]
    fn url_basename_strips_query_and_rejects_traversal() {
        assert_eq!(
            url_basename("https://m/db/main.cvd").as_deref(),
            Some("main.cvd")
        );
        assert_eq!(
            url_basename("https://si.example/get/sig/TOKEN/x.ndb?v=3").as_deref(),
            Some("x.ndb")
        );
        assert_eq!(
            url_basename("https://user:p@m/daily.cvd#frag").as_deref(),
            Some("daily.cvd")
        );
        assert_eq!(url_basename("https://m/dir/"), None); // no filename
        assert_eq!(url_basename("https://m/.."), None); // traversal rejected
    }

    #[test]
    fn verify_exav_db_accepts_valid_and_rejects_corrupt() {
        let framed = |payload: &[u8]| -> Vec<u8> {
            let mut v = EXAV_DB_MAGIC.to_vec();
            v.extend_from_slice(&EXAV_DB_VERSION.to_le_bytes());
            v.extend_from_slice(payload);
            v.extend_from_slice(&crc32fast::hash(payload).to_le_bytes());
            v
        };
        assert!(verify_exav_db(&framed(b"the database payload")).is_ok());
        let mut older = framed(b"the database payload");
        older[EXAV_DB_MAGIC.len()] = 3;
        let err = verify_exav_db(&older).unwrap_err();
        assert!(err.contains("version 3"), "{err}");
        assert!(verify_exav_db(&framed(b"")).is_ok());
        assert!(verify_exav_db(b"<html>404</html>").is_err());
        assert!(verify_exav_db(b"EXAVDB\x00\x01short").is_err());
        let mut cut = framed(b"the database payload");
        cut.pop();
        assert!(verify_exav_db(&cut).is_err());
        let mut bitflip = framed(b"the database payload");
        bitflip[EXAV_DB_HEADER_LEN] ^= 0x01;
        assert!(verify_exav_db(&bitflip).is_err());
    }
}
