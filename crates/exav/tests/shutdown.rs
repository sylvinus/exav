//! Stopping: the first `SIGTERM` or `SIGINT` takes no new work and finishes
//! what is being served, for `--shutdown-wait-secs` at most; a second stops at
//! once. A real `exav --listen` on real sockets, in both worker models.

#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

#[path = "../src/tmpfile.rs"]
mod tmpfile;
use tmpfile::TempDir;

#[allow(dead_code)]
mod server_support;

/// Each test runs in the pool and in the in-process model.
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
    fn start(model: &str, listen: &[&str], extra: &[&str]) -> Server {
        let db = TempDir::new().unwrap();
        let dir = TempDir::new().unwrap();
        let log = dir.path().join("stderr.log");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_exav"));
        for l in listen {
            cmd.arg("--listen").arg(l);
        }
        // A group of its own, to be signalled as Ctrl-C signals one.
        std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
        if !extra.contains(&"-d") {
            cmd.arg("-d").arg(db.path());
        }
        let child = cmd
            .args(["--workers", model])
            .args(extra)
            .env("EXAV_ALLOW_NO_DB", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create(&log).unwrap()))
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
            let found = log
                .split_inclusive('\n')
                .filter(|l| l.ends_with('\n'))
                .find_map(|l| l.split_once(marker))
                .map(|(_, rest)| rest.trim().to_string());
            if let Some(rest) = found {
                return rest;
            }
            assert!(Instant::now() < end, "no `{marker}` in:\n{log}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn clamd(&self) -> u16 {
        server_support::port_of(&self.announced("daemon listening on tcp:"))
    }

    fn signal(&self, sig: libc::c_int) {
        // SAFETY: signals the child this test started and has not reaped.
        assert_eq!(
            unsafe { libc::kill(self.child.id() as libc::pid_t, sig) },
            0
        );
    }

    /// `SIGTERM`, then time for the daemon to act on it.
    fn stop(&self) {
        self.signal(libc::SIGTERM);
        self.announced("exav: stopping");
        std::thread::sleep(Duration::from_millis(300));
    }

    fn exited(&mut self, within: Duration) -> ExitStatus {
        let end = Instant::now() + within;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < end, "still running:\n{}", self.log());
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn dial(port: u16) -> TcpStream {
    let s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    s
}

/// An `INSTREAM` of `malware!` with its last bytes still to come.
fn half_instream(port: u16) -> TcpStream {
    let mut s = dial(port);
    s.write_all(b"zINSTREAM\0").unwrap();
    s.write_all(&8u32.to_be_bytes()).unwrap();
    s.write_all(b"malw").unwrap();
    s
}

fn finish_instream(s: &mut TcpStream) {
    s.write_all(b"are!").unwrap();
    s.write_all(&0u32.to_be_bytes()).unwrap();
}

fn rest(s: &mut impl Read) -> String {
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn refused(port: u16) -> bool {
    TcpStream::connect(("127.0.0.1", port)).is_err()
}

#[test]
fn a_first_signal_finishes_the_scan_and_exits_0() {
    for model in MODELS {
        for sig in [libc::SIGTERM, libc::SIGINT] {
            let mut server = Server::start(model, &["clamd://127.0.0.1:0"], &[]);
            let port = server.clamd();
            // A session with nothing running.
            let mut idle = dial(port);
            idle.write_all(b"zIDSESSION\0zPING\0").unwrap();
            let mut pong = [0u8; 8];
            idle.read_exact(&mut pong).unwrap();
            let mut busy = half_instream(port);
            std::thread::sleep(Duration::from_millis(300));

            if sig == libc::SIGINT {
                // To the children too, as a terminal sends it.
                // SAFETY: signals the process group this test started.
                assert_eq!(
                    unsafe { libc::kill(-(server.child.id() as libc::pid_t), sig) },
                    0
                );
            } else {
                server.signal(sig);
            }
            server.announced("exav: stopping");
            // Closed at once, while the scan is still being uploaded.
            assert_eq!(rest(&mut idle), "", "{model}");
            let end = Instant::now() + Duration::from_secs(5);
            while !refused(port) {
                assert!(Instant::now() < end, "{model}: new connections taken");
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(server.child.try_wait().unwrap().is_none(), "{model}");
            finish_instream(&mut busy);
            assert_eq!(rest(&mut busy), "stream: OK\0", "{model}");
            let status = server.exited(Duration::from_secs(5));
            assert_eq!(status.code(), Some(0), "{model}:\n{}", server.log());
        }
    }
}

#[test]
fn what_is_not_finished_in_time_gets_an_error() {
    for model in MODELS {
        let mut server = Server::start(
            model,
            &["clamd://127.0.0.1:0"],
            &["--shutdown-wait-secs", "1"],
        );
        let port = server.clamd();
        let mut busy = half_instream(port);
        std::thread::sleep(Duration::from_millis(300));
        let at = Instant::now();
        server.stop();
        let reply = rest(&mut busy);
        assert!(at.elapsed() >= Duration::from_secs(1), "{model}: {reply:?}");
        assert!(
            reply.contains("stopped before it finished ERROR"),
            "{model}: {reply:?}"
        );
        assert_eq!(server.exited(Duration::from_secs(5)).code(), Some(0));
    }
}

#[test]
fn a_second_signal_stops_at_once() {
    for model in MODELS {
        let mut server = Server::start(
            model,
            &["clamd://127.0.0.1:0"],
            &["--shutdown-wait-secs", "60"],
        );
        let port = server.clamd();
        let mut busy = half_instream(port);
        std::thread::sleep(Duration::from_millis(300));
        server.stop();
        assert!(server.child.try_wait().unwrap().is_none(), "{model}");
        server.signal(libc::SIGTERM);
        let reply = rest(&mut busy);
        assert!(
            reply.contains("stopped before it finished ERROR"),
            "{model}: {reply:?}"
        );
        let status = server.exited(Duration::from_secs(5));
        assert_eq!(status.code(), Some(128 + libc::SIGTERM), "{model}");
    }
}

#[test]
fn a_shutdown_command_finishes_the_scan_too() {
    for model in MODELS {
        let mut server = Server::start(model, &["clamd://127.0.0.1:0"], &["--allow-shutdown"]);
        let port = server.clamd();
        let mut busy = half_instream(port);
        std::thread::sleep(Duration::from_millis(300));
        dial(port).write_all(b"zSHUTDOWN\0").unwrap();
        server.announced("exav: stopping");
        std::thread::sleep(Duration::from_millis(300));
        finish_instream(&mut busy);
        assert_eq!(rest(&mut busy), "stream: OK\0", "{model}");
        assert_eq!(server.exited(Duration::from_secs(5)).code(), Some(0));
    }
}

/// A connection waiting for a place is new work: turned away, not served.
#[test]
fn a_waiting_connection_is_turned_away() {
    for model in MODELS {
        let mut server = Server::start(model, &["clamd://127.0.0.1:0?max-connections=1"], &[]);
        let port = server.clamd();
        let mut busy = half_instream(port);
        std::thread::sleep(Duration::from_millis(300));
        let mut waiting = dial(port);
        waiting.write_all(b"zPING\0").unwrap();
        std::thread::sleep(Duration::from_millis(300));
        server.stop();
        assert_eq!(rest(&mut waiting), "daemon stopping ERROR\n", "{model}");
        finish_instream(&mut busy);
        assert_eq!(rest(&mut busy), "stream: OK\0", "{model}");
        assert_eq!(server.exited(Duration::from_secs(5)).code(), Some(0));
    }
}

fn get(port: u16, path: &str) -> String {
    let mut s = dial(port);
    write!(s, "GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
    rest(&mut s)
}

#[test]
fn readiness_fails_from_the_first_signal_and_liveness_does_not() {
    for model in MODELS {
        let mut server = Server::start(
            model,
            &["clamd://127.0.0.1:0"],
            &["--listen-health", "http://127.0.0.1:0"],
        );
        let port = server.clamd();
        let health = server_support::port_of(&server.announced("health listener on http://"));
        assert!(
            get(health, "/readyz").starts_with("HTTP/1.1 200"),
            "{model}"
        );
        let mut busy = half_instream(port);
        std::thread::sleep(Duration::from_millis(300));
        server.stop();
        assert!(
            get(health, "/readyz").starts_with("HTTP/1.1 503"),
            "{model}"
        );
        assert!(
            get(health, "/healthz").starts_with("HTTP/1.1 200"),
            "{model}"
        );
        finish_instream(&mut busy);
        assert_eq!(server.exited(Duration::from_secs(5)).code(), Some(0));
    }
}

/// A worker recycled while stopping is replaced: an upload still to be scanned
/// needs one.
#[test]
fn a_stop_replaces_the_workers_it_needs() {
    let mut server = Server::start(
        "1",
        &["clamd://127.0.0.1:0"],
        &["--max-jobs-per-worker", "1"],
    );
    let port = server.clamd();
    let mut first = half_instream(port);
    let mut second = half_instream(port);
    std::thread::sleep(Duration::from_millis(300));
    server.stop();
    for s in [&mut first, &mut second] {
        finish_instream(s);
        assert_eq!(rest(s), "stream: OK\0", "{}", server.log());
    }
    assert_eq!(server.exited(Duration::from_secs(5)).code(), Some(0));
}

/// A database load that does not end holds neither the wait nor a second
/// signal.
#[test]
fn a_stop_during_a_reload_keeps_to_its_wait() {
    for model in MODELS {
        for (wait, signals, code) in [("1", 1, 0), ("60", 2, 128 + libc::SIGTERM)] {
            let sigs = TempDir::new().unwrap();
            let db = sigs.path().join("db.ndb");
            std::fs::write(&db, "Exav.Test.Alpha:0:*:6d616c7761726541\n").unwrap();
            let mut server = Server::start(
                model,
                &["clamd://127.0.0.1:0"],
                &["-d", db.to_str().unwrap(), "--shutdown-wait-secs", wait],
            );
            server.clamd();
            // Opening a FIFO with no writer blocks.
            std::fs::remove_file(&db).unwrap();
            let path = std::ffi::CString::new(db.to_str().unwrap()).unwrap();
            // SAFETY: `mkfifo` reads the terminated string.
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
            server.signal(libc::SIGUSR2);
            std::thread::sleep(Duration::from_secs(1));
            for _ in 0..signals {
                server.signal(libc::SIGTERM);
                std::thread::sleep(Duration::from_millis(200));
            }
            let status = server.exited(Duration::from_secs(5));
            // Threads load beside what serves: with nothing to finish, the first
            // signal ends the process.
            let code = if *model == "threads" { 0 } else { code };
            assert_eq!(status.code(), Some(code), "{model}:\n{}", server.log());
        }
    }
}

// ───────────────────────────── ICAP ─────────────────────────────

/// The head of one ICAP response, which has no body here.
fn icap_head(r: &mut BufReader<TcpStream>) -> String {
    let mut head = String::new();
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
            return head;
        }
        head.push_str(&line);
    }
}

/// A clean `REQMOD` that allows a 204.
fn reqmod() -> Vec<u8> {
    let http = "POST /a HTTP/1.1\r\nHost: h\r\n\r\n";
    format!(
        "REQMOD icap://127.0.0.1/avscan ICAP/1.0\r\nHost: 127.0.0.1\r\nAllow: 204\r\n\
         Encapsulated: req-hdr=0, req-body={}\r\n\r\n{http}5\r\nclean\r\n0\r\n\r\n",
        http.len()
    )
    .into_bytes()
}

#[test]
fn icap_finishes_the_request_and_closes() {
    for model in MODELS {
        let mut server = Server::start(model, &["icap://127.0.0.1:0"], &[]);
        let address = server.announced("serving ICAP on tcp:");
        let port = server_support::port_of(address.split_whitespace().next().unwrap());
        let request = reqmod();

        // Kept alive, with nothing running.
        let mut idle = BufReader::new(dial(port));
        idle.get_mut().write_all(&request).unwrap();
        assert!(icap_head(&mut idle).starts_with("ICAP/1.0 204"), "{model}");
        let mut busy = BufReader::new(dial(port));
        let cut = request.len() - 7;
        busy.get_mut().write_all(&request[..cut]).unwrap();
        std::thread::sleep(Duration::from_millis(300));

        server.stop();
        assert_eq!(rest(&mut idle), "", "{model}");
        busy.get_mut().write_all(&request[cut..]).unwrap();
        let head = icap_head(&mut busy);
        assert!(head.starts_with("ICAP/1.0 204"), "{model}: {head:?}");
        assert!(head.contains("Connection: close"), "{model}: {head:?}");
        // The client keeps its side open, which holds nothing.
        assert_eq!(server.exited(Duration::from_secs(5)).code(), Some(0));
    }
}

#[test]
fn icap_answers_503_to_what_is_not_finished_in_time() {
    for model in MODELS {
        let mut server = Server::start(
            model,
            &["icap://127.0.0.1:0"],
            &["--shutdown-wait-secs", "1"],
        );
        let address = server.announced("serving ICAP on tcp:");
        let port = server_support::port_of(address.split_whitespace().next().unwrap());
        let request = reqmod();
        let mut busy = BufReader::new(dial(port));
        busy.get_mut()
            .write_all(&request[..request.len() - 7])
            .unwrap();
        std::thread::sleep(Duration::from_millis(300));
        server.stop();
        let head = icap_head(&mut busy);
        assert!(head.starts_with("ICAP/1.0 503"), "{model}: {head:?}");
        assert_eq!(server.exited(Duration::from_secs(5)).code(), Some(0));
    }
}
