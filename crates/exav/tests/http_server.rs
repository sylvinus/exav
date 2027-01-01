//! End to end over HTTP: a real `exav --listen http://…` on a real socket, in
//! both worker models.
//!
//! The tests that need a worker to stay busy are built with `_testing-faults`: a
//! scan whose `name` holds `__exav_hold_<secs>__` takes that long in a pool
//! worker.

#![cfg(all(target_os = "linux", feature = "http-listen"))]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

#[path = "../src/tmpfile.rs"]
mod tmpfile;
use tmpfile::TempDir;

#[allow(dead_code)]
mod server_support;

const MODELS: &[&str] = &["2", "threads"];

struct Server {
    child: Child,
    dir: TempDir,
    _db: TempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    /// `http`: what follows `http://` in `--listen`.
    fn start(model: &str, http: &str, extra: &[&str]) -> Server {
        let db = TempDir::new().unwrap();
        let dir = TempDir::new().unwrap();
        let log = std::fs::File::create(dir.path().join("stderr.log")).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_exav"))
            .args(["--listen", &format!("http://{http}"), "--workers", model])
            .arg("-d")
            .arg(db.path())
            .args(extra)
            .env("EXAV_ALLOW_NO_DB", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::from(log))
            .spawn()
            .expect("start exav");
        Server {
            child,
            dir,
            _db: db,
        }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("stderr.log")).unwrap_or_default()
    }

    /// The rest of the first complete log line that has `marker` in it.
    fn announced(&self, marker: &str) -> String {
        let end = Instant::now() + Duration::from_secs(60);
        loop {
            let log = self.log();
            if let Some(rest) = server_support::announced(&log, marker).first() {
                return rest.clone();
            }
            assert!(Instant::now() < end, "no `{marker}` in:\n{log}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn connect(&self) -> TcpStream {
        let port = server_support::port_of(&self.announced("serving HTTP on tcp:"));
        let s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        s
    }

    fn exchange(&self, request: &[u8]) -> String {
        let mut s = self.connect();
        s.write_all(request).unwrap();
        answer(s)
    }

    /// `SIGTERM`, then time for the daemon to act on it.
    fn stop(&self) {
        // SAFETY: signals the child this test started and has not reaped.
        assert_eq!(
            unsafe { libc::kill(self.child.id() as libc::pid_t, libc::SIGTERM) },
            0
        );
        self.announced("exav: stopping");
        std::thread::sleep(Duration::from_millis(300));
    }

    fn exited(&mut self) -> ExitStatus {
        let end = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < end, "still running:\n{}", self.log());
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// What a server started with [`METRICS`] counts as refused over HTTP.
fn assert_refused(server: &Server, count: u32) {
    let port = server_support::port_of(&server.announced("health listener on "));
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    s.write_all(b"GET /metrics HTTP/1.0\r\n\r\n").unwrap();
    let got = answer(s);
    let line = format!("\nexav_http_refused_total {count}\n");
    assert!(got.contains(&line), "{got}");
}

const METRICS: &[&str] = &["--listen-health", "http://127.0.0.1:0"];

/// Everything the server sends until it closes.
fn answer(mut s: impl Read) -> String {
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read the answer");
    out
}

/// A scan request for a body of `length` bytes, its head alone.
fn head(query: &str, fields: &str, length: usize) -> Vec<u8> {
    format!(
        "POST /api/v1.0/scan{query} HTTP/1.1\r\nHost: h\r\n{fields}Content-Length: {length}\r\n\r\n"
    )
    .into_bytes()
}

fn scan(query: &str, fields: &str, body: &[u8]) -> Vec<u8> {
    let mut out = head(query, fields, body.len());
    out.extend_from_slice(body);
    out
}

#[test]
fn both_models_scan_over_tcp() {
    for model in MODELS {
        let server = Server::start(model, "127.0.0.1:0", &["--spill-threshold-bytes", "1K"]);
        let clean = server.exchange(&scan("", "", b"harmless"));
        assert!(clean.starts_with("HTTP/1.1 200 OK\r\n"), "{model}: {clean}");
        assert!(clean.contains("\"status\":\"OK\""), "{model}: {clean}");

        // Spilled, and named with characters that would add a line to the log.
        let mut big = exav_core::unpack::eicar().to_vec();
        big.resize(1 << 20, b' ');
        let found = server.exchange(&scan("?name=a%0Ab", "", &big));
        assert!(found.starts_with("HTTP/1.1 406 "), "{model}: {found}");
        assert!(found.contains("\"status\":\"FOUND\""), "{model}: {found}");
        assert!(found.contains("\"size\":1048576"), "{model}: {found}");
        assert!(found.contains("\"sha256\":\""), "{model}: {found}");
        server.announced("exav: http: 'a\\nb' FOUND");

        let version = server.exchange(b"GET /api/v1.0/version HTTP/1.1\r\nHost: h\r\n\r\n");
        assert!(version.contains(env!("CARGO_PKG_VERSION")), "{version}");
        assert!(
            !server.log().contains("has no password"),
            "{}",
            server.log()
        );
    }
}

#[test]
fn a_unix_socket_is_served() {
    for model in MODELS {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("http.sock");
        let server = Server::start(model, path.to_str().unwrap(), &[]);
        server.announced("serving HTTP on unix:");
        let mut s = UnixStream::connect(&path).unwrap();
        s.write_all(&scan("", "", b"abc")).unwrap();
        let got = answer(s);
        assert!(got.starts_with("HTTP/1.1 200 OK\r\n"), "{model}: {got}");
    }
}

#[test]
fn an_address_that_is_not_loopback_starts_with_a_warning() {
    let server = Server::start("threads", "0.0.0.0:0", &[]);
    server.announced("serving HTTP on tcp:");
    server.announced("has no password");
}

#[test]
fn ping_finds_the_scan_listener_and_the_health_listener() {
    let health = ["--listen-health", "http://127.0.0.1:0"];
    let server = Server::start("threads", "127.0.0.1:0", &health);
    let scan = server.announced("serving HTTP on tcp:");
    let health = server.announced("health listener on http://");
    let address = |line: &str| format!("http://127.0.0.1:{}", server_support::port_of(line));
    for (var, address) in [
        ("EXAV_LISTEN", address(&scan)),
        ("EXAV_CONNECT", address(&scan)),
        ("EXAV_CONNECT", address(&health)),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_exav"))
            .arg("--ping")
            .env(var, &address)
            .output()
            .unwrap();
        assert!(out.status.success(), "{var}={address}: {out:?}");
    }
}

/// A refusal that comes before the body is read still reaches a client that
/// sends all of it first.
#[test]
fn an_early_refusal_reaches_a_client_still_sending() {
    let server = Server::start("threads", "127.0.0.1:0", &[]);
    let mut s = server.connect();
    let body = vec![b'a'; 8 << 20];
    let mut request = head("?nope=1", "", body.len());
    request.extend_from_slice(&body);
    s.write_all(&request).expect("the body is read and dropped");
    let got = answer(s);
    assert!(got.starts_with("HTTP/1.1 400 "), "{got}");
}

#[test]
fn a_connection_past_max_connections_is_answered_503() {
    for model in MODELS {
        let server = Server::start(model, "127.0.0.1:0?max-connections=1", METRICS);
        assert_refused(&server, 0);
        let mut first = server.connect();
        first.write_all(&head("", "", 3)).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        let got = server.exchange(&scan("", "", b"abc"));
        assert!(got.starts_with("HTTP/1.1 503 "), "{model}: {got}");
        assert!(got.contains("Retry-After: 30\r\n"), "{model}: {got}");
        assert!(got.contains("\"code\":\"busy\""), "{model}: {got}");
        assert_refused(&server, 1);
        first.write_all(b"abc").unwrap();
        assert!(answer(first).starts_with("HTTP/1.1 200 "), "{model}");
    }
}

#[test]
fn a_slow_client_is_answered_408() {
    for model in MODELS {
        for setting in ["idle-secs=1", "request-secs=1"] {
            let server = Server::start(model, &format!("127.0.0.1:0?{setting}"), &[]);
            let mut s = server.connect();
            s.write_all(&head("", "", 3)).unwrap();
            let got = answer(s);
            assert!(got.starts_with("HTTP/1.1 408 "), "{model} {setting}: {got}");
            assert!(got.contains("\"code\":\"too-slow\""), "{got}");
        }
    }
}

#[test]
fn partial_as_ok_passes_a_partial_but_not_a_cut_body() {
    for model in MODELS {
        let server = Server::start(model, "127.0.0.1:0", &["--partial-as", "ok"]);
        let coded = server.exchange(&scan("", "Content-Encoding: x-odd\r\n", b"abc"));
        assert!(coded.starts_with("HTTP/1.1 200 "), "{model}: {coded}");
        let cut = server.exchange(&scan("", "x-envoy-auth-partial-body: true\r\n", b"abc"));
        assert!(cut.starts_with("HTTP/1.1 422 "), "{model}: {cut}");
        assert!(cut.contains("\"status\":\"PARTIAL\""), "{model}: {cut}");
    }
}

/// A request in progress at a stop: finished within `--shutdown-wait-secs`,
/// else answered `503`.
#[test]
fn a_stop_finishes_the_request_or_answers_503() {
    for model in MODELS {
        let mut server = Server::start(model, "127.0.0.1:0", &["--shutdown-wait-secs", "20"]);
        let mut s = server.connect();
        s.write_all(&head("", "", 3)).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        server.stop();
        s.write_all(b"abc").unwrap();
        let got = answer(s);
        assert!(got.starts_with("HTTP/1.1 200 "), "{model}: {got}");
        assert!(server.exited().success(), "{}", server.log());

        let mut server = Server::start(model, "127.0.0.1:0", &["--shutdown-wait-secs", "1"]);
        let mut s = server.connect();
        s.write_all(&head("", "", 3)).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        server.stop();
        let got = answer(s);
        assert!(got.starts_with("HTTP/1.1 503 "), "{model}: {got}");
        assert!(got.contains("\"code\":\"stopping\""), "{model}: {got}");
        server.exited();
    }
}

/// What needs a worker that stays busy.
#[cfg(feature = "_testing-faults")]
mod busy {
    use super::*;
    use std::net::Shutdown;
    use std::os::fd::AsRawFd;

    const CANCELLED: &str = "exited: scan cancelled: its client left";

    /// A scan a pool worker takes `secs` over.
    fn held(secs: u32, more: &str) -> Vec<u8> {
        scan(&format!("?name=__exav_hold_{secs}__{more}"), "", b"abc")
    }

    struct Unix {
        server: Server,
        dir: TempDir,
    }

    impl Unix {
        fn start(workers: &str, settings: &str) -> Unix {
            let dir = TempDir::new().unwrap();
            let http = format!("{}{settings}", dir.path().join("h").display());
            let server = Server::start(workers, &http, &[]);
            server.announced("serving HTTP on unix:");
            Unix { server, dir }
        }

        fn send(&self, request: &[u8]) -> UnixStream {
            let mut s = UnixStream::connect(self.dir.path().join("h")).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
            s.write_all(request).unwrap();
            s
        }
    }

    fn a_moment() {
        std::thread::sleep(Duration::from_millis(500));
    }

    /// Whether a scan is answered soon: the one worker is free.
    fn assert_free(got: impl FnOnce() -> String, server: &Server) {
        let from = Instant::now();
        let got = got();
        assert!(got.starts_with("HTTP/1.1 200 "), "{got}\n{}", server.log());
        assert!(from.elapsed() < Duration::from_secs(5), "{}", server.log());
    }

    #[test]
    fn a_scan_no_worker_takes_in_time_is_answered_503() {
        let server = Server::start("1", "127.0.0.1:0?queue-secs=1", METRICS);
        let mut first = server.connect();
        first.write_all(&held(4, "")).unwrap();
        a_moment();
        let got = server.exchange(&scan("", "", b"abc"));
        assert!(got.starts_with("HTTP/1.1 503 "), "{got}");
        assert!(got.contains("Retry-After: 1\r\n"), "{got}");
        assert!(got.contains("?queue-secs=1"), "{got}");
        assert_refused(&server, 1);
        assert!(answer(first).starts_with("HTTP/1.1 200 "));
    }

    #[test]
    fn a_client_that_closes_drops_the_scan_that_waits() {
        let u = Unix::start("1", "?queue-secs=off");
        let first = u.send(&held(4, ""));
        a_moment();
        let second = u.send(&scan("", "", b"abc"));
        a_moment();
        let left = Instant::now();
        drop(second);
        u.server
            .announced("the client left while its scan waited for a worker");
        // Said while the worker is still on the first scan.
        assert!(
            left.elapsed() < Duration::from_secs(2),
            "{}",
            u.server.log()
        );
        assert!(answer(first).starts_with("HTTP/1.1 200 "));
    }

    #[test]
    fn a_client_that_closes_during_its_scan_frees_the_worker() {
        let u = Unix::start("1", "?queue-secs=20");
        let first = u.send(&held(30, ""));
        a_moment();
        drop(first);
        u.server.announced(CANCELLED);
        assert_free(|| answer(u.send(&scan("", "", b"abc"))), &u.server);
    }

    /// `/api/v1.0/thumbnail` scans nothing, so the hold is taken by the drawing.
    #[cfg(feature = "thumbnail")]
    #[test]
    fn a_client_that_closes_while_its_picture_is_drawn_frees_the_worker() {
        const PICTURE: &[u8] = include_bytes!("fixtures/qr/login.png");
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("h");
        let server = Server::start(
            "1",
            &format!("{}?queue-secs=20", path.display()),
            &["--thumbnail"],
        );
        server.announced("serving HTTP on unix:");
        let send = |request: &[u8]| {
            let mut s = UnixStream::connect(&path).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
            s.write_all(request).unwrap();
            s
        };

        let mut request = format!(
            "POST /api/v1.0/thumbnail?thumbnail_size=32&name=__exav_hold_30__ HTTP/1.1\r\nHost: h\r\n\
             Content-Length: {}\r\n\r\n",
            PICTURE.len()
        )
        .into_bytes();
        request.extend_from_slice(PICTURE);
        let first = send(&request);
        a_moment();
        drop(first);
        server.announced(CANCELLED);
        assert_free(|| answer(send(&scan("", "", b"abc"))), &server);
    }

    #[test]
    fn a_connection_reset_during_a_scan_frees_the_worker() {
        let server = Server::start("1", "127.0.0.1:0?queue-secs=20", &[]);
        let mut first = server.connect();
        first.write_all(&held(30, "")).unwrap();
        a_moment();
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        // SAFETY: `setsockopt` reads the `linger` it is given the size of.
        let set = unsafe {
            libc::setsockopt(
                first.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&raw const linger).cast(),
                size_of::<libc::linger>() as libc::socklen_t,
            )
        };
        assert_eq!(set, 0);
        drop(first);
        server.announced(CANCELLED);
        assert_free(|| server.exchange(&scan("", "", b"abc")), &server);
    }

    /// Over TCP a close looks like the end of a request until something is
    /// written to it, as `?keepalive=` does.
    #[test]
    fn a_kept_alive_client_that_closes_frees_the_worker() {
        let server = Server::start("1", "127.0.0.1:0?queue-secs=20", &[]);
        let mut first = server.connect();
        first.write_all(&held(30, "&keepalive=1")).unwrap();
        a_moment();
        drop(first);
        server.announced(CANCELLED);
        assert_free(|| server.exchange(&scan("", "", b"abc")), &server);
    }

    #[test]
    fn a_client_that_only_ends_its_request_still_gets_its_answer() {
        for keepalive in ["", "&keepalive=1"] {
            let server = Server::start("1", "127.0.0.1:0", &[]);
            let mut first = server.connect();
            first.write_all(&held(3, keepalive)).unwrap();
            first.shutdown(Shutdown::Write).unwrap();
            // And one that waits for the worker meanwhile.
            let mut second = server.connect();
            second.write_all(&scan("", "", b"abc")).unwrap();
            second.shutdown(Shutdown::Write).unwrap();
            for got in [answer(first), answer(second)] {
                assert!(got.contains("\"status\":\"OK\""), "{got}\n{}", server.log());
            }
            assert!(!server.log().contains(CANCELLED), "{}", server.log());

            let u = Unix::start("1", "");
            let first = u.send(&held(2, keepalive));
            first.shutdown(Shutdown::Write).unwrap();
            let got = answer(first);
            assert!(
                got.contains("\"status\":\"OK\""),
                "{got}\n{}",
                u.server.log()
            );
        }
    }

    #[test]
    fn cancelling_a_scan_leaves_its_neighbour_alone() {
        let u = Unix::start("2", "?queue-secs=20");
        let stays = u.send(&held(4, ""));
        let leaves = u.send(&held(30, ""));
        a_moment();
        drop(leaves);
        u.server.announced(CANCELLED);
        let got = answer(stays);
        assert!(got.contains("\"status\":\"OK\""), "{got}");
        // The workers go on to serve, and none but the one was ended.
        for _ in 0..4 {
            assert!(answer(u.send(&scan("", "", b"abc"))).starts_with("HTTP/1.1 200 "));
        }
        let log = u.server.log();
        assert_eq!(log.matches(CANCELLED).count(), 1, "{log}");
        assert_eq!(log.matches(" exited: ").count(), 1, "{log}");
    }

    #[test]
    fn a_kept_alive_scan_gets_spaces_while_it_runs() {
        let server = Server::start("1", "127.0.0.1:0", &[]);
        let got = server.exchange(&held(4, "&keepalive=1"));
        assert!(got.starts_with("HTTP/1.1 202 "), "{got}");
        assert!(got.matches("1\r\n \r\n").count() >= 2, "{got}");
        assert!(got.contains("\"status\":\"OK\""), "{got}");
        assert!(got.ends_with("\r\n0\r\n\r\n"), "{got}");
    }

    #[test]
    fn a_stop_ends_a_kept_alive_answer_with_an_error() {
        let mut server = Server::start("1", "127.0.0.1:0", &["--shutdown-wait-secs", "1"]);
        let mut s = server.connect();
        s.write_all(&held(30, "&keepalive=1")).unwrap();
        a_moment();
        server.stop();
        let got = answer(s);
        assert!(got.starts_with("HTTP/1.1 202 "), "{got}");
        assert!(got.contains("\"code\":\"stopping\""), "{got}");
        assert!(got.ends_with("\r\n0\r\n\r\n"), "{got}");
        server.exited();
    }

    #[test]
    fn a_scan_out_of_time_is_partial_and_never_ok() {
        let server = Server::start("1", "127.0.0.1:0", &["--max-scan-secs", "1"]);
        let got = server.exchange(&held(30, ""));
        assert!(got.starts_with("HTTP/1.1 422 "), "{got}");
        assert!(got.contains("\"category\":\"LIMITS-EXCEEDED\""), "{got}");
    }
}

/// A real picture drawn by a pool worker, asked for over HTTP and clamd.
#[cfg(feature = "thumbnail")]
mod thumbnails {
    use super::*;

    const PICTURE: &[u8] = include_bytes!("fixtures/qr/login.png");
    const PNG_MAGIC: &[u8] = b"\x89PNG\r\n\x1a\n";

    fn server() -> Server {
        Server::start(
            "1",
            "127.0.0.1:0",
            &["--listen", "clamd://127.0.0.1:0", "--thumbnail"],
        )
    }

    /// The width and height in the header of the PNG `png`.
    fn size(png: &[u8]) -> (u32, u32) {
        let at = |i: usize| u32::from_be_bytes(png[i..i + 4].try_into().unwrap());
        (at(16), at(20))
    }

    /// The office examples of the viewer's demo (CC0).
    const OFFICE: [(&str, &[u8]); 3] = [
        (
            "docx",
            include_bytes!("../../exav-viewer/demo/examples/files/office/handbook.docx"),
        ),
        (
            "xlsx",
            include_bytes!("../../exav-viewer/demo/examples/files/office/workbook.xlsx"),
        ),
        (
            "pptx",
            include_bytes!("../../exav-viewer/demo/examples/files/office/deck.pptx"),
        ),
    ];

    /// `data` posted to `/api/v1.0/thumbnail`: the answer is a PNG of 32 pixels.
    fn assert_http_picture(server: &Server, name: &str, data: &[u8]) {
        let mut s = server.connect();
        let mut request = format!(
            "POST /api/v1.0/thumbnail?thumbnail_size=32 HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\
             Content-Length: {}\r\n\r\n",
            data.len()
        )
        .into_bytes();
        request.extend_from_slice(data);
        s.write_all(&request).unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).expect("read the answer");

        let text = String::from_utf8_lossy(&got);
        assert!(got.starts_with(b"HTTP/1.1 200 "), "{name}: {text}");
        let body = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let png = &got[body..];
        assert!(png.starts_with(PNG_MAGIC), "{name}: {text}");
        let (width, height) = size(png);
        assert_eq!(width.max(height), 32, "{name}: {width}x{height}");
    }

    #[test]
    fn http_answers_with_the_picture() {
        assert_http_picture(&server(), "png", PICTURE);
    }

    #[test]
    fn a_format_not_drawn_is_415_and_a_damaged_file_422() {
        let server = server();
        for (data, line, reason) in [
            (&b"hello"[..], "415 Unsupported Media Type", "unsupported"),
            (&PICTURE[..40], "422 Unprocessable Content", "failed"),
        ] {
            let mut request = format!(
                "POST /api/v1.0/thumbnail?thumbnail_size=32 HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\
                 Content-Length: {}\r\n\r\n",
                data.len()
            )
            .into_bytes();
            request.extend_from_slice(data);
            let mut s = server.connect();
            s.write_all(&request).unwrap();
            let got = answer(s);
            assert!(got.starts_with(&format!("HTTP/1.1 {line}\r\n")), "{got}");
            assert!(got.contains(&format!("\"reason\":\"{reason}\"")), "{got}");
        }
    }

    #[test]
    fn http_answers_with_the_picture_of_an_office_file() {
        let server = server();
        for (name, data) in OFFICE {
            assert_http_picture(&server, name, data);
        }
    }

    fn assert_scan_with_picture(server: &Server) {
        let got = server.exchange(&scan(
            "?thumbnail_size=32",
            "Connection: close\r\n",
            PICTURE,
        ));
        assert!(got.starts_with("HTTP/1.1 200 "), "{got}");
        assert!(got.contains("\"status\":\"OK\""), "{got}");
        assert!(got.contains("\"type\":\"image/png\""), "{got}");
    }

    #[test]
    fn a_scan_answer_holds_the_picture_beside_the_verdict() {
        assert_scan_with_picture(&server());
    }

    /// The grace added to `--max-thumbnail-secs` does not overflow.
    #[test]
    fn the_longest_time_a_drawing_may_be_given_is_taken() {
        let secs = u64::MAX.to_string();
        let server = Server::start(
            "1",
            "127.0.0.1:0",
            &["--thumbnail", "--max-thumbnail-secs", &secs],
        );
        assert_scan_with_picture(&server);
    }

    #[test]
    fn an_infected_file_is_not_drawn() {
        let server = server();
        let eicar = exav_core::unpack::eicar();
        let got = server.exchange(&scan("?thumbnail_size=32", "Connection: close\r\n", eicar));
        assert!(got.starts_with("HTTP/1.1 406 "), "{got}");
        assert!(got.contains("\"status\":\"FOUND\""), "{got}");
        assert!(
            got.contains("\"thumbnail\":{\"reason\":\"infected\"}"),
            "{got}"
        );
    }

    /// The scan and the drawing are each held for the seconds in the name.
    #[cfg(feature = "_testing-faults")]
    fn held(secs: u32) -> Vec<u8> {
        let query = format!("?thumbnail_size=32&name=__exav_hold_{secs}__");
        scan(&query, "Connection: close\r\n", PICTURE)
    }

    /// The verdict without a picture, and a worker for the next request.
    #[cfg(feature = "_testing-faults")]
    fn assert_verdict_alone(server: &Server, got: &str, reason: &str) {
        assert!(got.starts_with("HTTP/1.1 200 "), "{got}\n{}", server.log());
        assert!(got.contains("\"status\":\"OK\""), "{got}");
        let why = format!("\"thumbnail\":{{\"reason\":\"{reason}\"}}");
        assert!(got.contains(&why), "{got}");
        let next = server.exchange(&scan(
            "?thumbnail_size=32",
            "Connection: close\r\n",
            PICTURE,
        ));
        assert!(next.contains("\"type\":\"image/png\""), "{next}");
    }

    #[cfg(feature = "_testing-faults")]
    #[test]
    fn a_drawing_out_of_time_leaves_the_verdict() {
        let server = Server::start(
            "1",
            "127.0.0.1:0",
            &["--thumbnail", "--max-thumbnail-secs", "1"],
        );
        let got = server.exchange(&held(6));
        assert_verdict_alone(&server, &got, "timeout");
    }

    #[cfg(feature = "_testing-faults")]
    #[test]
    fn a_worker_that_dies_drawing_leaves_the_verdict() {
        let server = server();
        let mut s = server.connect();
        s.write_all(&held(3)).unwrap();
        // The scan is over and the drawing is held.
        std::thread::sleep(Duration::from_millis(4500));
        let workers = server_support::workers_of(server.child.id());
        assert_eq!(workers.len(), 1, "{workers:?}");
        // SAFETY: signals the one worker of the daemon this test started.
        assert_eq!(unsafe { libc::kill(workers[0], libc::SIGKILL) }, 0);
        assert_verdict_alone(&server, &answer(s), "failed");
    }

    #[test]
    fn pictures_need_the_worker_pool() {
        let mut server = Server::start("threads", "127.0.0.1:0", &["--thumbnail"]);
        assert_eq!(server.exited().code(), Some(2), "{}", server.log());
        let log = server.log();
        assert!(log.contains("--thumbnail needs the worker pool"), "{log}");
    }

    /// `data` sent to the clamd port: the reply holds a PNG.
    fn assert_exinstream_picture(port: u16, name: &str, data: &[u8]) {
        let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        s.write_all(b"zEXINSTREAM THUMBNAIL=32\0").unwrap();
        s.write_all(&(data.len() as u32).to_be_bytes()).unwrap();
        s.write_all(data).unwrap();
        s.write_all(&0u32.to_be_bytes()).unwrap();

        let mut got = Vec::new();
        let mut byte = [0u8];
        while s.read_exact(&mut byte).is_ok() && byte[0] != 0 {
            got.push(byte[0]);
        }
        let reply: serde_json::Value = serde_json::from_slice(&got).expect("a JSON reply");
        assert_eq!(reply["status"], "OK", "{name}: {reply}");
        assert_eq!(reply["thumbnail"]["type"], "image/png", "{name}: {reply}");
        // Base64 of the PNG magic.
        let data = reply["thumbnail"]["data"].as_str().unwrap_or_default();
        assert!(data.starts_with("iVBORw0KGgo"), "{name}: {reply}");
    }

    #[test]
    fn exinstream_answers_with_the_picture() {
        let server = server();
        let port = server_support::port_of(&server.announced("daemon listening on tcp:"));
        assert_exinstream_picture(port, "png", PICTURE);
    }

    #[test]
    fn exinstream_answers_with_the_picture_of_an_office_file() {
        let server = server();
        let port = server_support::port_of(&server.announced("daemon listening on tcp:"));
        for (name, data) in OFFICE {
            assert_exinstream_picture(port, name, data);
        }
    }
}
