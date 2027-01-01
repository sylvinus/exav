//! Health listeners (`--listen-health`): an address that answers "are you
//! there?" and nothing else, in the protocol of its scheme.
//!
//! Why a listener of its own. A scan listener holds no more than its
//! `?max-connections=`, so a `PING` sent to a full one waits for a place, and a
//! container health check that times out restarts a daemon that is only busy.
//! Nothing here scans, loads a database or waits for a worker, so it answers
//! however the rest is doing:
//!
//! * `clamd://…` answers `PING` with `PONG`, `VERSION` with the version line
//!   and `STATS` with the pool's totals (the counters are shared by the
//!   processes of the pool), and any other command with an error that names the
//!   listener.
//! * `icap://…` answers `OPTIONS`, and `405` to a method that would adapt
//!   anything.
//! * `http://…` answers `GET /healthz` with `ok`, `GET /readyz` with `ok`, or
//!   `503` once the daemon is stopping, and `GET /metrics` with the counters
//!   `STATS` reports, in the Prometheus text format; anything else gets `404`
//!   or `405`.
//!
//! Under the pool the listeners are served by one child of their own, forked,
//! reaped and re-forked with the workers; in the thread model by threads. Each
//! connection gets a thread, up to `?max-connections=` (64 by default), and a
//! client has `?idle-secs=` ([`DEFAULT_CLIENT_TIMEOUT`] by default) to say its
//! piece and take the reply, so a listener nobody authenticates cannot be used
//! to hold threads.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::daemon;
use crate::endpoint::{Addr, Endpoint, Proto};
use crate::http_request::{HeadError, read_head};

/// Connections served at once unless the address says (`?max-connections=`).
pub(crate) const DEFAULT_MAX_CONNECTIONS: usize = 64;

/// How long a client has to send its request and take the reply, unless the
/// address says (`?idle-secs=`).
const DEFAULT_CLIENT_TIMEOUT: Duration = Duration::from_secs(5);

/// The longest an ICAP request head is read.
const HEAD_MAX: u64 = 8192;

/// What `OPTIONS` is answered with: the one method, and no body.
const ICAP_OPTIONS: &str = "ICAP/1.0 200 OK\r\nMethods: OPTIONS\r\nService: exav health\r\n\
                            ISTag: \"exav-health\"\r\nEncapsulated: null-body=0\r\n\
                            Connection: close\r\n\r\n";

/// What any other method is answered with.
const ICAP_NOT_ALLOWED: &str = "ICAP/1.0 405 Method Not Allowed\r\nService: exav health\r\n\
                                ISTag: \"exav-health\"\r\nEncapsulated: null-body=0\r\n\
                                Connection: close\r\n\r\n";

enum Sock {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixListener),
}

/// A bound health listener.
pub(crate) struct Listener {
    sock: Sock,
    proto: Proto,
    max: usize,
    /// How long a connection is served.
    within: Duration,
    /// For the log.
    name: String,
}

type Halves = (Box<dyn Read + Send>, Box<dyn Write + Send>);

impl Listener {
    /// Binds `e`, before anything is forked, so a busy port is reported by the
    /// process that was asked to listen.
    pub(crate) fn bind(e: &Endpoint) -> io::Result<Self> {
        let sock = match &e.addr {
            Addr::Tcp(a) => Sock::Tcp(TcpListener::bind(a)?),
            #[cfg(unix)]
            Addr::Unix { path, mode } => Sock::Unix(daemon::bind_unix_socket(
                path,
                mode.unwrap_or(daemon::DEFAULT_SOCKET_MODE),
            )?),
            #[cfg(not(unix))]
            Addr::Unix { .. } => {
                return Err(io::Error::other(
                    "a Unix-socket address needs a Unix platform",
                ));
            }
        };
        // The log names the address the socket got, so that port 0 reads as
        // the port that was bound.
        let mut named = e.clone();
        if let (Addr::Tcp(asked), Sock::Tcp(l)) = (&mut named.addr, &sock)
            && let Ok(bound) = l.local_addr()
        {
            *asked = bound.to_string();
        }
        Ok(Listener {
            sock,
            proto: e.proto,
            max: e.max_connections.unwrap_or(DEFAULT_MAX_CONNECTIONS),
            within: e
                .idle_secs
                .map_or(DEFAULT_CLIENT_TIMEOUT, Duration::from_secs),
            name: named.to_string(),
        })
    }

    #[cfg(unix)]
    fn raw_fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd;
        match &self.sock {
            Sock::Tcp(l) => l.as_raw_fd(),
            Sock::Unix(l) => l.as_raw_fd(),
        }
    }

    #[cfg(unix)]
    fn set_nonblocking(&self) -> io::Result<()> {
        match &self.sock {
            Sock::Tcp(l) => l.set_nonblocking(true),
            Sock::Unix(l) => l.set_nonblocking(true),
        }
    }

    fn accept(&self) -> io::Result<Halves> {
        match &self.sock {
            Sock::Tcp(l) => {
                let (s, _) = l.accept()?;
                // An accepted socket can inherit the listener's non-blocking mode.
                s.set_nonblocking(false)?;
                s.set_read_timeout(Some(self.within))?;
                s.set_write_timeout(Some(self.within))?;
                let w = s.try_clone()?;
                Ok((Box::new(s), Box::new(w)))
            }
            #[cfg(unix)]
            Sock::Unix(l) => {
                let (s, _) = l.accept()?;
                s.set_nonblocking(false)?;
                s.set_read_timeout(Some(self.within))?;
                s.set_write_timeout(Some(self.within))?;
                let w = s.try_clone()?;
                Ok((Box::new(s), Box::new(w)))
            }
        }
    }
}

/// The version line `VERSION` answers.
pub(crate) type Version = Arc<dyn Fn() -> String + Send + Sync>;

/// A connection's place in the listener's count, given back when its thread
/// ends, a panic in the handler included.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Serves `l` until the generation `retire` belongs to is retired (never, when
/// there is none). A connection is a thread, counted against the listener's
/// limit; one past it is closed unanswered.
fn serve(l: &Listener, version: &Version, retire: Option<i32>) {
    let live = Arc::new(AtomicUsize::new(0));
    let mut backoff = daemon::AcceptBackoff::default();
    loop {
        #[cfg(unix)]
        if let Some(fd) = retire
            && !daemon::await_connection(l.raw_fd(), fd)
        {
            return;
        }
        #[cfg(not(unix))]
        let _ = retire;
        match l.accept() {
            Ok((r, w)) => {
                backoff.reset();
                if live.fetch_add(1, Ordering::Relaxed) >= l.max {
                    live.fetch_sub(1, Ordering::Relaxed);
                    continue;
                }
                let (live, version, proto) = (Arc::clone(&live), Arc::clone(version), l.proto);
                let within = l.within;
                // Given back by the drop of the closure if the thread cannot be
                // made, which closes the connection.
                let slot = Slot(live);
                let spawned = std::thread::Builder::new().spawn(move || {
                    let _slot = slot;
                    handle(proto, r, w, version.as_ref(), within);
                });
                if let Err(e) = spawned {
                    eprintln!(
                        "exav: health: no thread for a new connection on {}, dropping it: {e}",
                        l.name
                    );
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => {
                let pause = backoff.pause();
                eprintln!(
                    "exav: health: accept on {} failed, trying again in {} ms: {e}",
                    l.name,
                    pause.as_millis()
                );
                std::thread::sleep(pause);
            }
        }
    }
}

/// A connection's reads, which fail once its time is up: the socket's timeout
/// bounds each read, this all of them, so a client that sends a byte at a
/// time cannot hold the connection.
struct Deadline<R> {
    inner: R,
    /// `None` for a time past the range of a clock, which is no limit.
    end: Option<Instant>,
}

impl<R: Read> Read for Deadline<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.end.is_some_and(|end| Instant::now() >= end) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the client took too long",
            ));
        }
        self.inner.read(buf)
    }
}

/// One connection, in the protocol of its listener, read for `within`.
fn handle(
    proto: Proto,
    r: Box<dyn Read + Send>,
    mut w: Box<dyn Write + Send>,
    version: &dyn Fn() -> String,
    within: Duration,
) {
    let r = Box::new(Deadline {
        inner: r,
        end: Instant::now().checked_add(within),
    });
    match proto {
        Proto::Clamd => clamd(r, &mut w, version),
        Proto::Icap => icap(r, &mut w),
        Proto::Http => http(r, &mut w),
    }
}

/// `GET /healthz`, `/readyz` and `/metrics` (`HEAD` too), and a refusal of
/// everything else. The request head is read, so a client that sent it whole is not reset
/// on the reply, and the connection is closed after one answer.
fn http(r: Box<dyn Read + Send>, w: &mut dyn Write) {
    let reply = match read_head(&mut BufReader::new(r)) {
        Ok(head) => http_reply(&head.method, &head.target, &|| {
            crate::metrics::prometheus(daemon::daemon_max_workers() as u64)
        }),
        Err(HeadError::Empty | HeadError::Io(_)) => return,
        Err(HeadError::Bad(_)) => {
            http_response("400 Bad Request", "", "text/plain", "bad request\n", false)
        }
        Err(HeadError::Version) => http_response(
            "505 HTTP Version Not Supported",
            "",
            "text/plain",
            "HTTP/1.x only\n",
            false,
        ),
    };
    let _ = w.write_all(&reply);
    let _ = w.flush();
}

/// The answer to `method` of `target`; `metrics` renders the body of
/// `/metrics`.
fn http_reply(method: &str, target: &str, metrics: &dyn Fn() -> String) -> Vec<u8> {
    let head_only = method == "HEAD";
    let path = target.split('?').next().unwrap_or(target);
    let mut status = "200 OK";
    let (kind, body) = match path {
        "/healthz" => ("text/plain; charset=utf-8", "ok\n".to_string()),
        "/readyz" if daemon::stopping() => {
            status = "503 Service Unavailable";
            ("text/plain; charset=utf-8", "stopping\n".to_string())
        }
        "/readyz" => ("text/plain; charset=utf-8", "ok\n".to_string()),
        "/metrics" => ("text/plain; version=0.0.4; charset=utf-8", metrics()),
        _ => return http_response("404 Not Found", "", "text/plain", "not found\n", head_only),
    };
    if method != "GET" && !head_only {
        return http_response(
            "405 Method Not Allowed",
            "Allow: GET, HEAD\r\n",
            "text/plain",
            "only GET and HEAD are answered\n",
            false,
        );
    }
    http_response(status, "", kind, &body, head_only)
}

/// A response: the head with its length, and the body unless `head_only`.
fn http_response(status: &str, extra: &str, kind: &str, body: &str, head_only: bool) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\n{extra}Content-Type: {kind}\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    if !head_only {
        out.extend_from_slice(body.as_bytes());
    }
    out
}

/// `PING`, `VERSION` and `STATS`, a few to a connection as clamd's sessions
/// allow.
fn clamd(r: Box<dyn Read + Send>, mut w: &mut dyn Write, version: &dyn Fn() -> String) {
    let mut r = BufReader::new(r);
    for _ in 0..8 {
        let (cmd, delim) = match daemon::read_command(&mut r) {
            Ok(Some(c)) => c,
            Ok(None) => return,
            Err(e) => {
                daemon::write_refusal(&mut w, None, &e);
                return;
            }
        };
        let word = daemon::Command::parse(&cmd).word;
        let reply = if word.eq_ignore_ascii_case("PING") {
            "PONG".to_string()
        } else if word.eq_ignore_ascii_case("VERSION") {
            version()
        } else if word.eq_ignore_ascii_case("STATS") {
            daemon::stats_reply()
        } else {
            "health listener: only PING, VERSION and STATS are answered ERROR".to_string()
        };
        if daemon::write_reply(&mut w, None, reply.as_bytes(), delim).is_err() {
            return;
        }
    }
}

/// `OPTIONS`, and a refusal of everything else. The request head is read, so a
/// client that sent it whole is not reset on the reply.
fn icap(r: Box<dyn Read + Send>, w: &mut dyn Write) {
    let mut r = BufReader::new(r.take(HEAD_MAX));
    let mut line = String::new();
    if r.read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    loop {
        let mut header = String::new();
        match r.read_line(&mut header) {
            Ok(0) | Err(_) => break,
            Ok(_) if header.trim().is_empty() => break,
            Ok(_) => {}
        }
    }
    let reply = if line
        .split_whitespace()
        .next()
        .is_some_and(|m| m.eq_ignore_ascii_case("OPTIONS"))
    {
        ICAP_OPTIONS
    } else {
        ICAP_NOT_ALLOWED
    };
    let _ = w.write_all(reply.as_bytes());
    let _ = w.flush();
}

/// The thread model: each listener on a thread of its own.
pub(crate) fn spawn(listeners: Vec<Listener>, version: Version) {
    for l in listeners {
        daemon::announce(&format!("exav: health listener on {}", l.name));
        let version = Arc::clone(&version);
        std::thread::spawn(move || serve(&l, &version, None));
    }
}

/// The pool: one child serves every health listener. It never touches a worker
/// or the scan path, and a reload re-forks it with the rest, which is all it
/// needs (the version line is read from the new database).
#[cfg(unix)]
pub(crate) fn side_listener(listeners: Vec<Listener>) -> daemon::SideListener {
    let listeners: Vec<Arc<Listener>> = listeners.into_iter().map(Arc::new).collect();
    daemon::SideListener {
        name: "health".to_string(),
        scans: false,
        serve: Box::new(move |env| {
            let (db, retire) = (env.db, env.retire);
            let line = daemon::clamav_version(&db);
            let version: Version = Arc::new(move || line.clone());
            let mut threads = Vec::new();
            for l in &listeners {
                if let Err(e) = l.set_nonblocking() {
                    eprintln!("exav: health: listener stopped: {e}");
                    std::process::exit(2);
                }
                daemon::announce(&format!("exav: health listener on {}", l.name));
                let (l, version) = (Arc::clone(l), Arc::clone(&version));
                threads.push(std::thread::spawn(move || {
                    serve(&l, &version, Some(retire))
                }));
            }
            let ok = threads.into_iter().all(|t| t.join().is_ok());
            std::process::exit(if ok { 0 } else { 2 });
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn answer(proto: Proto, request: &[u8]) -> String {
        let r: Box<dyn Read + Send> = Box::new(Cursor::new(request.to_vec()));
        let out = Arc::new(std::sync::Mutex::new(Vec::new()));
        struct Sink(Arc<std::sync::Mutex<Vec<u8>>>);
        impl Write for Sink {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        handle(
            proto,
            r,
            Box::new(Sink(Arc::clone(&out))),
            &|| "ClamAV test".to_string(),
            DEFAULT_CLIENT_TIMEOUT,
        );
        String::from_utf8_lossy(&out.lock().unwrap()).into_owned()
    }

    /// `?idle-secs=` takes any number of seconds.
    #[test]
    fn a_client_time_past_the_clock_is_no_limit() {
        for proto in [Proto::Clamd, Proto::Icap, Proto::Http] {
            handle(
                proto,
                Box::new(Cursor::new(b"nPING\n".to_vec())),
                Box::new(io::sink()),
                &String::new,
                Duration::from_secs(u64::MAX),
            );
        }
    }

    #[test]
    fn a_panicking_connection_gives_its_slot_back() {
        let live = Arc::new(AtomicUsize::new(1));
        let l = Arc::clone(&live);
        let r = std::thread::spawn(move || {
            let _slot = Slot(l);
            panic!("handler");
        })
        .join();
        assert!(r.is_err());
        assert_eq!(live.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_client_that_sends_a_byte_at_a_time_is_cut_off() {
        /// A byte every 2 ms, never a line's end, for `LEFT` reads.
        struct Slow(Arc<AtomicUsize>);
        const LEFT: usize = 500;
        impl Read for Slow {
            fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
                std::thread::sleep(Duration::from_millis(2));
                if self.0.fetch_add(1, Ordering::Relaxed) >= LEFT {
                    return Ok(0);
                }
                match b.first_mut() {
                    Some(x) => {
                        *x = b'x';
                        Ok(1)
                    }
                    None => Ok(0),
                }
            }
        }
        for proto in [Proto::Clamd, Proto::Icap] {
            let reads = Arc::new(AtomicUsize::new(0));
            handle(
                proto,
                Box::new(Slow(Arc::clone(&reads))),
                Box::new(io::sink()),
                &String::new,
                Duration::from_millis(40),
            );
            // A read takes at least 2 ms, so 40 ms allow 20 of them, whatever
            // the load; the client's 500 would take a second.
            let reads = reads.load(Ordering::Relaxed);
            assert!(reads <= 20, "{proto:?}: {reads} reads");
        }
    }

    #[test]
    fn clamd_answers_ping_and_version_in_either_framing() {
        assert_eq!(answer(Proto::Clamd, b"zPING\0"), "PONG\0");
        assert_eq!(answer(Proto::Clamd, b"nPING\n"), "PONG\n");
        assert_eq!(answer(Proto::Clamd, b"PING\n"), "PONG\n");
        assert_eq!(answer(Proto::Clamd, b"nVERSION\n"), "ClamAV test\n");
        assert_eq!(
            answer(Proto::Clamd, b"nping\nnVERSION\n"),
            "PONG\nClamAV test\n"
        );
    }

    #[test]
    fn clamd_answers_nothing_that_scans() {
        for cmd in [&b"nSCAN /etc/passwd\n"[..], b"nINSTREAM\n", b"nRELOAD\n"] {
            let reply = answer(Proto::Clamd, cmd);
            assert!(
                reply.contains("only PING, VERSION and STATS") && reply.ends_with("ERROR\n"),
                "{reply}"
            );
        }
    }

    #[test]
    fn clamd_answers_stats_with_the_counters() {
        let reply = answer(Proto::Clamd, b"nSTATS\n");
        assert!(reply.starts_with("POOLS: 1"), "{reply}");
        assert!(reply.contains("SCANSTATS: scans "), "{reply}");
        assert!(reply.trim_end().ends_with("END"), "{reply}");
    }

    /// A command the listener cannot read is answered, in its framing, before
    /// the connection closes: the scan listener's reply for the same command.
    #[test]
    fn clamd_answers_a_command_it_refuses_to_read() {
        let mut long = b"nPING ".to_vec();
        long.resize(200_000, b'x');
        let reply = answer(Proto::Clamd, &long);
        assert_eq!(reply, "command line exceeds limit ERROR\n");
    }

    #[test]
    fn http_answers_healthz_and_metrics() {
        let health = answer(Proto::Http, b"GET /healthz HTTP/1.1\r\nHost: h\r\n\r\n");
        assert!(health.starts_with("HTTP/1.1 200 OK\r\n"), "{health}");
        assert!(health.contains("Content-Length: 3\r\n"), "{health}");
        assert!(health.ends_with("\r\n\r\nok\n"), "{health}");
        // The query is not part of the path, as a scraper may add one.
        let metrics = answer(Proto::Http, b"GET /metrics?x=1 HTTP/1.1\r\n\r\n");
        assert!(metrics.starts_with("HTTP/1.1 200 OK\r\n"), "{metrics}");
        assert!(
            metrics.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"),
            "{metrics}"
        );
        assert!(
            metrics.contains("\n# TYPE exav_scans_total counter\nexav_scans_total "),
            "{metrics}"
        );
        // HEAD gives the head the GET has, and no body.
        let (head, body) = metrics.split_once("\r\n\r\n").unwrap();
        let length = head
            .lines()
            .find_map(|l| l.strip_prefix("Content-Length: "))
            .unwrap();
        assert_eq!(length.parse::<usize>().unwrap(), body.len());
        let head_only = answer(Proto::Http, b"HEAD /metrics HTTP/1.1\r\n\r\n");
        assert!(head_only.starts_with("HTTP/1.1 200 OK\r\n"), "{head_only}");
        assert!(head_only.ends_with("\r\n\r\n"), "{head_only}");
    }

    #[test]
    fn http_answers_nothing_that_scans() {
        let not_found = answer(Proto::Http, b"GET /scan HTTP/1.1\r\n\r\n");
        assert!(not_found.starts_with("HTTP/1.1 404 "), "{not_found}");
        let refused = answer(Proto::Http, b"POST /metrics HTTP/1.1\r\n\r\n");
        assert!(refused.starts_with("HTTP/1.1 405 "), "{refused}");
        assert!(refused.contains("Allow: GET, HEAD\r\n"), "{refused}");
        let garbage = answer(Proto::Http, b"nPING\n");
        assert!(garbage.starts_with("HTTP/1.1 400 "), "{garbage}");
        assert!(answer(Proto::Http, b"GET /metrics HTTP/2\r\n\r\n").starts_with("HTTP/1.1 505 "));
        assert_eq!(answer(Proto::Http, b""), "");
    }

    #[test]
    fn icap_answers_options_and_refuses_the_methods_that_adapt() {
        let options = answer(
            Proto::Icap,
            b"OPTIONS icap://h/avscan ICAP/1.0\r\nHost: h\r\n\r\n",
        );
        assert!(options.starts_with("ICAP/1.0 200 OK\r\n"), "{options}");
        assert!(options.contains("Methods: OPTIONS"));
        for method in ["REQMOD", "RESPMOD"] {
            let reply = answer(
                Proto::Icap,
                format!("{method} icap://h/avscan ICAP/1.0\r\nHost: h\r\n\r\n").as_bytes(),
            );
            assert!(reply.starts_with("ICAP/1.0 405 "), "{reply}");
        }
        assert_eq!(answer(Proto::Icap, b""), "");
    }
}
