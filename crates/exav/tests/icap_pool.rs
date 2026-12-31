//! ICAP scans run in the worker pool, and what a proxy gets from it.
//!
//! A real `exav --listen icap://…` process on real sockets, driven by a client
//! written here. The scans are the workers' jobs, so what is checked is what
//! the pool exists for: a worker that is killed or stopped costs the request
//! it had and no other, a scan is bounded by `--max-scan-secs` however slowly
//! its object was uploaded, and a request that finds every worker busy waits,
//! then gets a `503`, which a proxy never takes for clean.
//!
//! The tests that need a scan to be held, or a decoder to abort, run with
//! `--features _testing-faults` (a scan whose request target names
//! `__exav_hold_<secs>__` is held that long) and skip themselves without it.

#![cfg(target_os = "linux")]

use std::cell::RefCell;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

// The binary's own temp-directory type, so the suite needs no temp-file
// dependency either.
#[path = "../src/tmpfile.rs"]
mod tmpfile;
use tmpfile::TempDir;

mod server_support;

const OPTIONS: &[u8] = b"OPTIONS icap://127.0.0.1/avscan ICAP/1.0\r\nHost: 127.0.0.1\r\n\r\n";

const SIGNATURES: &str = "Exav.Test.Alpha:0:*:6d616c7761726541\n";

fn eicar() -> &'static [u8] {
    exav_core::unpack::eicar()
}

/// A scan whose request target holds it for `secs` seconds, in a build with
/// `_testing-faults`.
fn hold(secs: u64) -> String {
    format!("/__exav_hold_{secs}__/x")
}

/// A test that holds a scan or aborts a decoder: skipped in a build that has
/// no way to ask for either.
macro_rules! needs_faults {
    () => {
        if !cfg!(feature = "_testing-faults") {
            eprintln!("skipped: needs --features _testing-faults");
            return;
        }
    };
}

// ───────────────────────────── the server ─────────────────────────────

/// A running exav, stopped when the test drops it.
struct Server {
    child: RefCell<Child>,
    /// The log, and the `TMPDIR` of the server: where its private socket is.
    dir: TempDir,
    _db: TempDir,
    icap: Option<String>,
    clamd: Option<u16>,
    health: Option<u16>,
}

impl Drop for Server {
    fn drop(&mut self) {
        let child = self.child.get_mut();
        let _ = child.kill();
        let _ = child.wait();
    }
}

impl Server {
    fn start(listen: &[&str], extra: &[&str]) -> Server {
        let db = TempDir::new().unwrap();
        Server::start_with(db, listen, extra)
    }

    /// A server of the signatures in `db` (empty: the built-in EICAR-only
    /// baseline), on the addresses of `listen`.
    fn start_with(db: TempDir, listen: &[&str], extra: &[&str]) -> Server {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir(dir.path().join("tmp")).unwrap();
        let log = dir.path().join("stderr.log");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_exav"));
        for l in listen {
            cmd.arg("--listen").arg(l);
        }
        let child = cmd
            .arg("-d")
            .arg(db.path())
            .args(extra)
            .env("EXAV_ALLOW_NO_DB", "1")
            .env("TMPDIR", dir.path().join("tmp"))
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create(&log).unwrap()))
            .spawn()
            .expect("start exav");
        let mut s = Server {
            child: RefCell::new(child),
            dir,
            _db: db,
            icap: None,
            clamd: None,
            health: None,
        };
        let wants = |proto: &str| listen.iter().any(|l| l.starts_with(proto));
        if wants("icap://") {
            let a = s.announced("serving ICAP on tcp:");
            s.icap = Some(a.split_whitespace().next().unwrap().to_string());
        }
        if wants("clamd://") {
            s.clamd = Some(server_support::port_of(
                &s.announced("daemon listening on tcp:"),
            ));
        }
        if extra.contains(&"--listen-health") {
            s.health = Some(server_support::port_of(&s.announced("health listener on ")));
        }
        s
    }

    fn stderr(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("stderr.log")).unwrap_or_default()
    }

    fn pid(&self) -> u32 {
        self.child.borrow().id()
    }

    /// Panic with `what` and how the server stands.
    fn fail(&self, what: &str) -> ! {
        let status = self.child.borrow_mut().try_wait();
        panic!(
            "{what}: {}",
            server_support::standing(status, &self.stderr())
        );
    }

    /// Wait for `cond`, polling, up to `secs` seconds.
    fn until(&self, what: &str, secs: u64, mut cond: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(secs);
        while !cond() {
            if Instant::now() >= deadline {
                self.fail(&format!("never saw {what}"));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The rest of the first line of the log that has `marker` in it.
    fn announced(&self, marker: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(rest) = server_support::announced(&self.stderr(), marker).first() {
                return rest.clone();
            }
            if Instant::now() >= deadline {
                self.fail(&format!("never announced {marker:?}"));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn conn(&self) -> Conn {
        Conn::open(self.icap.as_deref().expect("an ICAP listener"))
    }

    fn clamd(&self) -> u16 {
        self.clamd.expect("a clamd listener")
    }

    /// The counters, as `STATS` gives them.
    fn stats(&self) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", self.clamd())).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        s.write_all(b"zSTATS\0").unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    }

    /// One counter of the `SCANSTATS` line.
    fn stat(&self, key: &str) -> u64 {
        let stats = self.stats();
        let mut words = stats.split_whitespace();
        words
            .by_ref()
            .find(|w| *w == key)
            .unwrap_or_else(|| panic!("no {key} in {stats}"));
        words.next().unwrap().parse().unwrap()
    }

    /// The worker processes: children of the supervisor under an address-space
    /// limit, which the front and the health child are not.
    fn workers(&self) -> Vec<u32> {
        let mut pids: Vec<u32> = children_of(self.pid())
            .into_iter()
            .filter(|p| address_space_limited(*p))
            .collect();
        pids.sort_unstable();
        pids
    }

    /// The worker that holds a scan: the one with a descriptor more than
    /// `idle` (what a worker with no job holds).
    fn busy_worker(&self, idle: usize) -> u32 {
        let mut found = None;
        self.until("a busy worker", 30, || {
            found = self.workers().into_iter().find(|p| open_fds(*p) > idle);
            found.is_some()
        });
        found.unwrap()
    }

    /// The descriptors an idle worker holds.
    fn idle_fds(&self) -> usize {
        let workers = self.workers();
        assert!(!workers.is_empty(), "no workers");
        workers.iter().map(|p| open_fds(*p)).min().unwrap()
    }

    /// The private socket's directory, in the server's `TMPDIR`.
    fn private_dir(&self) -> PathBuf {
        let mut found = std::fs::read_dir(self.dir.path().join("tmp"))
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with(".exav-"))
            });
        let dir = found.next().expect("a private directory");
        assert!(found.next().is_none(), "one pool, one private directory");
        dir
    }
}

fn children_of(pid: u32) -> Vec<u32> {
    std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|e| {
            let e = e.ok()?;
            let stat = std::fs::read_to_string(e.path().join("stat")).ok()?;
            // `pid (comm) state ppid ...`; comm may hold spaces, so split after it.
            let ppid: u32 = stat
                .rsplit_once(')')?
                .1
                .split_whitespace()
                .nth(1)?
                .parse()
                .ok()?;
            (ppid == pid).then(|| e.file_name().to_str()?.parse().ok())?
        })
        .collect()
}

/// Whether `pid` has an address-space limit, which a pool's worker sets on
/// itself and its supervisor and front do not.
fn address_space_limited(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/limits"))
        .unwrap_or_default()
        .lines()
        .find(|l| l.starts_with("Max address space"))
        .is_some_and(|l| !l.contains("unlimited"))
}

fn open_fds(pid: u32) -> usize {
    std::fs::read_dir(format!("/proc/{pid}/fd"))
        .map(|d| d.count())
        .unwrap_or(0)
}

/// A field of `/proc/<pid>/status`, in kB.
fn status_kb(pid: u32, field: &str) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap_or_default()
        .lines()
        .find_map(|l| {
            l.strip_prefix(field)?
                .trim_start_matches(':')
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
        .unwrap_or(0)
}

fn signal(pid: u32, sig: libc::c_int) {
    // SAFETY: `kill` has no memory precondition.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, sig) }, 0);
}

// ───────────────────────────── the client ─────────────────────────────

struct Conn {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
}

/// A parsed ICAP response.
#[derive(Debug)]
struct Resp {
    code: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Resp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

impl Conn {
    fn open(addr: &str) -> Conn {
        let stream = TcpStream::connect(addr).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(180)))
            .unwrap();
        Conn {
            reader: BufReader::new(stream.try_clone().unwrap()),
            writer: stream,
        }
    }

    fn send(&mut self, bytes: &[u8]) {
        self.writer.write_all(bytes).expect("send");
    }

    fn line(&mut self) -> String {
        let mut raw = Vec::new();
        let n = self.reader.read_until(b'\n', &mut raw).expect("read");
        assert!(n > 0, "connection closed mid-line, so far: {raw:?}");
        String::from_utf8(raw).unwrap().trim_end().to_string()
    }

    fn recv(&mut self) -> Resp {
        let status = loop {
            let l = self.line();
            if !l.is_empty() {
                break l;
            }
        };
        let mut fields = status.splitn(3, ' ');
        assert_eq!(fields.next(), Some("ICAP/1.0"), "status line: {status:?}");
        let code = fields.next().unwrap().parse().unwrap();
        let mut headers = Vec::new();
        loop {
            let l = self.line();
            if l.is_empty() {
                break;
            }
            let (k, v) = l.split_once(':').expect("header line");
            headers.push((k.to_string(), v.trim().to_string()));
        }
        let mut resp = Resp {
            code,
            headers,
            body: Vec::new(),
        };
        if let Some(raw) = resp.header("Encapsulated") {
            let last = raw.split(',').next_back().unwrap();
            let (name, offset) = last.trim().split_once('=').unwrap();
            let skip: usize = offset.trim().parse().unwrap();
            let mut head = vec![0u8; skip];
            self.reader.read_exact(&mut head).unwrap();
            if matches!(name.trim(), "req-body" | "res-body") {
                loop {
                    let l = self.line();
                    let size = usize::from_str_radix(l.split(';').next().unwrap().trim(), 16)
                        .expect("a chunk size");
                    if size == 0 {
                        while !self.line().is_empty() {}
                        break;
                    }
                    let mut chunk = vec![0u8; size];
                    self.reader.read_exact(&mut chunk).unwrap();
                    resp.body.extend_from_slice(&chunk);
                    assert!(self.line().is_empty());
                }
            }
        }
        resp
    }

    /// Whether the server has closed this connection: an end of stream, or a
    /// reset, within `wait`.
    fn closed_within(&mut self, wait: Duration) -> bool {
        self.writer.set_read_timeout(Some(wait)).unwrap();
        let mut one = [0u8; 1];
        match self.reader.get_mut().read(&mut one) {
            Ok(0) => true,
            Ok(_) => panic!("the server said something unasked"),
            Err(e) => matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ),
        }
    }

    fn options(&mut self) -> u16 {
        self.send(OPTIONS);
        self.recv().code
    }
}

/// A REQMOD whose body is `body`, named `target`.
fn reqmod(target: &str, body: &[u8], allow_204: bool) -> Vec<u8> {
    let hdr = format!(
        "POST {target} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let head = format!(
        "REQMOD icap://127.0.0.1/avscan ICAP/1.0\r\nHost: 127.0.0.1\r\n{}\
         Encapsulated: req-hdr=0, req-body={}\r\n\r\n",
        if allow_204 { "Allow: 204\r\n" } else { "" },
        hdr.len()
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(b"\r\n0\r\n\r\n");
    out
}

/// A request not yet answered when the server stops gets a `503`.
#[test]
fn a_stop_answers_503_to_the_requests_that_wait() {
    let s = Server::start(
        &["icap://127.0.0.1:0"],
        &["--workers", "1", "--shutdown-wait-secs", "0"],
    );
    let mut c = s.conn();
    clean(&mut c);
    // A request whose body has not all arrived.
    let request = reqmod("/held", &[b'a'; 4096], true);
    c.send(&request[..request.len() - 100]);
    std::thread::sleep(Duration::from_millis(500));
    signal(s.child.borrow().id(), libc::SIGTERM);
    assert_eq!(c.recv().code, 503);
}

/// A clean request answered `204`.
fn clean(c: &mut Conn) {
    c.send(&reqmod("/ok", b"clean", true));
    assert_eq!(c.recv().code, 204);
}

/// A stored ZIP holding one member whose content is `marker`: the container a
/// decoder fault has to be carried in to reach a decoder.
fn zip_containing(marker: &[u8]) -> Vec<u8> {
    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = (crc >> 1) ^ (0xEDB8_8320 & (0u32.wrapping_sub(crc & 1)));
            }
        }
        !crc
    }
    let name = b"payload.bin";
    let crc = crc32(marker);
    let mut out = Vec::new();
    out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(marker.len() as u32).to_le_bytes());
    out.extend_from_slice(&(marker.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(marker);
    let cd_offset = out.len() as u32;
    let mut cd = Vec::new();
    cd.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02, 20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    cd.extend_from_slice(&crc.to_le_bytes());
    cd.extend_from_slice(&(marker.len() as u32).to_le_bytes());
    cd.extend_from_slice(&(marker.len() as u32).to_le_bytes());
    cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
    cd.extend_from_slice(&[0; 12]);
    cd.extend_from_slice(&0u32.to_le_bytes());
    cd.extend_from_slice(name);
    let cd_len = cd.len() as u32;
    out.extend_from_slice(&cd);
    out.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0, 1, 0, 1, 0]);
    out.extend_from_slice(&cd_len.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

const BOTH: [&str; 2] = ["icap://127.0.0.1:0", "clamd://127.0.0.1:0"];

// ─────────────────── a worker that dies costs one request ───────────────────

/// A worker killed (by the OOM killer, an operator) while it scans an object:
/// the request gets the block page, as for any scan that failed, and never the
/// object delivered, whatever the proxy does with a dropped connection. The
/// connection is good for the next request, and the scan is not left counted
/// as running.
#[test]
fn a_worker_killed_during_an_icap_scan_gets_the_block_page_and_the_connection_goes_on() {
    needs_faults!();
    let s = Server::start(&BOTH, &["--workers", "1"]);
    let idle = s.idle_fds();
    let mut c = s.conn();
    c.send(&reqmod(&hold(60), b"body", true));
    let worker = s.busy_worker(idle);
    signal(worker, libc::SIGKILL);

    let r = c.recv();
    assert_eq!(r.code, 200, "{r:?}");
    assert_eq!(r.header("X-Exav-Status"), Some("ERROR"), "{r:?}");
    assert!(r.body_text().contains("Scan failed"), "{}", r.body_text());
    assert!(
        r.header("X-Infection-Found").is_some(),
        "a client that reads that header alone must see a block: {r:?}"
    );

    // The same connection, served by the worker that replaced the dead one.
    clean(&mut c);
    s.until("no scan in flight", 30, || s.stat("in-flight") == 0);
    s.until("the death in the log", 30, || {
        s.stderr().contains("killed by SIGKILL")
    });
}

/// A worker that aborts (an allocation that failed, a decoder that gives up)
/// says so before it goes, and is answered the same way.
#[test]
fn a_worker_that_aborts_during_an_icap_scan_gets_the_block_page() {
    needs_faults!();
    let s = Server::start(&BOTH, &["--workers", "1"]);
    let mut c = s.conn();
    c.send(&reqmod("/x.zip", &zip_containing(b"__exav_abort__"), true));
    let r = c.recv();
    assert_eq!(r.code, 200, "{r:?}");
    assert_eq!(r.header("X-Exav-Status"), Some("ERROR"), "{r:?}");
    assert!(
        r.header("X-Exav-Reason")
            .is_some_and(|w| w.contains("aborted")),
        "{r:?}"
    );
    clean(&mut c);
    s.until("no scan in flight", 30, || s.stat("in-flight") == 0);
}

// ───────────────────── a scan is bounded, its upload is not ─────────────────────

/// A scan that runs past `--max-scan-secs` is stopped and answered a limit,
/// following `--partial-as` as every other surface does.
#[test]
fn a_scan_past_max_scan_secs_is_a_limit() {
    needs_faults!();
    let s = Server::start(
        &["icap://127.0.0.1:0"],
        &["--workers", "1", "--max-scan-secs", "1"],
    );
    let mut c = s.conn();
    let started = Instant::now();
    c.send(&reqmod(&hold(60), b"body", true));
    let r = c.recv();
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(r.code, 200, "{r:?}");
    assert_eq!(
        r.header("X-Exav-Category"),
        Some("LIMITS-EXCEEDED"),
        "{r:?}"
    );
    assert!(
        r.header("X-Exav-Reason")
            .is_some_and(|w| w.contains("--max-scan-secs")),
        "{r:?}"
    );
    assert_eq!(c.options(), 200, "the connection goes on");
    s.until("the stopped worker in the log", 30, || {
        s.stderr().contains("scan wall-clock timeout")
    });

    // Where the deployment passes what it could not examine, it is passed, and
    // said so.
    let s = Server::start(
        &["icap://127.0.0.1:0"],
        &[
            "--workers",
            "1",
            "--max-scan-secs",
            "1",
            "--partial-as",
            "ok",
        ],
    );
    let mut c = s.conn();
    c.send(&reqmod(&hold(60), b"body", true));
    let r = c.recv();
    assert_eq!(r.code, 204, "{r:?}");
    assert_eq!(
        r.header("X-Exav-Category"),
        Some("LIMITS-EXCEEDED"),
        "{r:?}"
    );
}

/// The time an object takes to arrive is the client's, and is bounded by
/// `?request-secs=`: it is not part of the scan's `--max-scan-secs`, on ICAP
/// or on clamd.
#[test]
fn a_slow_upload_is_scanned_and_not_counted_against_max_scan_secs() {
    let s = Server::start(
        &["icap://127.0.0.1:0"],
        &["--workers", "1", "--max-scan-secs", "1"],
    );
    let mut c = s.conn();
    let request = reqmod("/slow", &vec![b'a'; 4096], true);
    let (first, rest) = request.split_at(request.len() - 2000);
    let started = Instant::now();
    c.send(first);
    std::thread::sleep(Duration::from_millis(1600));
    c.send(&rest[..1000]);
    std::thread::sleep(Duration::from_millis(1600));
    c.send(&rest[1000..]);
    let r = c.recv();
    assert!(started.elapsed() > Duration::from_secs(3));
    assert_eq!(r.code, 204, "the upload counted: {r:?}");

    let s = Server::start(
        &["clamd://127.0.0.1:0"],
        &["--workers", "1", "--max-scan-secs", "1"],
    );
    let mut clamd = TcpStream::connect(("127.0.0.1", s.clamd())).unwrap();
    clamd
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    clamd.write_all(b"zINSTREAM\0").unwrap();
    clamd.write_all(&4u32.to_be_bytes()).unwrap();
    clamd.write_all(b"abcd").unwrap();
    std::thread::sleep(Duration::from_millis(1600));
    let _ = clamd.write_all(&0u32.to_be_bytes());
    let mut out = Vec::new();
    let _ = clamd.read_to_end(&mut out);
    assert_eq!(String::from_utf8_lossy(&out), "stream: OK\0");
}

// ──────────────────────── connections take no worker ────────────────────────

/// Two workers, and as many idle sessions and half-sent uploads as would have
/// held them twice over: a `PING`, a scan and an ICAP request are still
/// answered, and the uploads are scanned when they end.
#[test]
fn idle_sessions_and_half_sent_uploads_take_no_worker() {
    let s = Server::start(&BOTH, &["--workers", "2"]);
    let open = || {
        let c = TcpStream::connect(("127.0.0.1", s.clamd())).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        c
    };
    let read_to_nul = |c: &mut TcpStream| {
        let mut out = Vec::new();
        while out.last() != Some(&0) {
            let mut byte = [0u8; 1];
            c.read_exact(&mut byte).unwrap();
            out.push(byte[0]);
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    let _sessions: Vec<TcpStream> = (0..2)
        .map(|_| {
            let mut c = open();
            c.write_all(b"zIDSESSION\0zPING\0").unwrap();
            assert_eq!(read_to_nul(&mut c), "1: PONG\0");
            c
        })
        .collect();
    let mut uploads: Vec<TcpStream> = (0..2)
        .map(|_| {
            let mut c = open();
            c.write_all(b"zINSTREAM\0").unwrap();
            c.write_all(&4u32.to_be_bytes()).unwrap();
            c.write_all(b"ab").unwrap();
            c
        })
        .collect();
    std::thread::sleep(Duration::from_millis(500));

    let mut c = open();
    c.write_all(b"zPING\0").unwrap();
    assert_eq!(read_to_nul(&mut c), "PONG\0");
    let mut c = open();
    c.write_all(b"zINSTREAM\0\0\0\0\x05clean\0\0\0\0").unwrap();
    assert_eq!(read_to_nul(&mut c), "stream: OK\0");
    let mut icap = s.conn();
    icap.send(&reqmod("/ok", b"clean", true));
    assert_eq!(icap.recv().code, 204);

    for c in &mut uploads {
        c.write_all(b"cd\0\0\0\0").unwrap();
        assert_eq!(read_to_nul(c), "stream: OK\0");
    }
}

// ─────────────────────── every worker busy: wait, then 503 ───────────────────────

/// With one worker and its job held, a second request waits for it and is
/// served when the first ends. While it waits the pool says so.
#[test]
fn a_request_waits_for_a_worker_and_is_served_when_one_is_free() {
    needs_faults!();
    let s = Server::start(&BOTH, &["--workers", "1"]);
    let idle = s.idle_fds();
    let mut first = s.conn();
    first.send(&reqmod(&hold(3), b"body", true));
    s.busy_worker(idle);

    let mut second = s.conn();
    let started = Instant::now();
    second.send(&reqmod("/ok", b"clean", true));
    s.until("a scan waiting", 10, || s.stat("waiting") == 1);
    assert_eq!(second.recv().code, 204);
    assert!(
        started.elapsed() >= Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(first.recv().code, 204);
    s.until("nothing waiting", 10, || s.stat("waiting") == 0);
}

/// Past `?queue-secs=` a waiting request is answered `503`, logged and
/// counted, and the connection is good for the next request.
#[test]
fn a_request_that_waits_past_queue_secs_gets_a_503_and_keeps_its_connection() {
    needs_faults!();
    let s = Server::start(
        &["icap://127.0.0.1:0?queue-secs=1", "clamd://127.0.0.1:0"],
        &["--workers", "1"],
    );
    let idle = s.idle_fds();
    let mut first = s.conn();
    first.send(&reqmod(&hold(5), b"body", true));
    s.busy_worker(idle);

    let mut second = s.conn();
    let started = Instant::now();
    second.send(&reqmod("/ok", b"clean", true));
    let r = second.recv();
    let waited = started.elapsed();
    assert_eq!(r.code, 503, "{r:?}");
    assert!(waited >= Duration::from_millis(900), "{waited:?}");
    assert!(waited < Duration::from_secs(4), "{waited:?}");
    assert_ne!(r.header("Connection"), Some("close"), "{r:?}");
    assert_eq!(second.options(), 200, "the connection survives");
    assert_eq!(s.stat("refused"), 1);
    assert_eq!(s.stat("waiting"), 0);
    assert!(s.stderr().contains("refused with a 503"), "{}", s.stderr());
    // The request the worker had is not touched.
    assert_eq!(first.recv().code, 204);
}

/// A connection past `?max-connections=` is answered `503` with
/// `Connection: close` and closed, and counted.
#[test]
fn a_connection_past_max_connections_gets_a_503() {
    let s = Server::start(
        &[
            "icap://127.0.0.1:0?max-connections=2",
            "clamd://127.0.0.1:0",
        ],
        &["--workers", "1"],
    );
    let mut a = s.conn();
    let mut b = s.conn();
    assert_eq!(a.options(), 200);
    assert_eq!(b.options(), 200);

    // Before it has sent a byte: the answer is not a reply to a request.
    let mut third = s.conn();
    let r = third.recv();
    assert_eq!(r.code, 503, "{r:?}");
    assert_eq!(r.header("Connection"), Some("close"), "{r:?}");
    assert!(third.closed_within(Duration::from_secs(10)));
    // After it has sent a request: still answered, not dropped.
    let mut fourth = s.conn();
    fourth.send(&reqmod("/ok", b"clean", true));
    assert_eq!(fourth.recv().code, 503);
    assert_eq!(s.stat("refused"), 2);

    // A place frees up when a connection ends.
    drop(a);
    s.until("a connection accepted again", 10, || {
        let mut c = s.conn();
        c.send(OPTIONS);
        c.recv().code == 200
    });
}

// ─────────────────────────── the pool, for ICAP alone ───────────────────────────

/// `--max-jobs-per-worker` counts scans: a worker is recycled after two ICAP
/// scans, and a request that scans nothing is not one.
#[test]
fn a_worker_is_recycled_after_the_scans_it_is_allowed() {
    let s = Server::start(
        &["icap://127.0.0.1:0"],
        &["--workers", "1", "--max-jobs-per-worker", "2"],
    );
    let before = s.workers();
    assert_eq!(before.len(), 1);
    let mut c = s.conn();
    for _ in 0..3 {
        assert_eq!(c.options(), 200);
    }
    clean(&mut c);
    assert!(
        !s.stderr().contains("recycled"),
        "one scan of two, and three that scanned nothing: {}",
        s.stderr()
    );
    clean(&mut c);
    s.until("the worker recycled", 30, || {
        s.stderr().contains("recycled (job limit")
    });
    s.until("a new worker", 30, || {
        let now = s.workers();
        now.len() == 1 && now != before
    });
    // Served by the new one.
    clean(&mut c);
}

/// The kernel's OOM killer must take a worker before anything else: the workers
/// ask for the maximum score, the supervisor, the ICAP front and the health
/// child keep the one they were started with.
#[test]
fn the_workers_are_the_oom_killers_first_choice() {
    let adj = |pid: u32| -> i32 {
        std::fs::read_to_string(format!("/proc/{pid}/oom_score_adj"))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    };
    let s = Server::start(
        &["icap://127.0.0.1:0"],
        &["--workers", "2", "--listen-health", "http://127.0.0.1:0"],
    );
    let inherited = adj(std::process::id());
    assert_ne!(inherited, 1000, "the test needs a lower starting score");
    let workers = s.workers();
    assert_eq!(workers.len(), 2);
    for w in &workers {
        assert_eq!(adj(*w), 1000, "worker {w}: {}", s.stderr());
    }
    assert_eq!(adj(s.pid()), inherited, "the supervisor");
    let others: Vec<u32> = children_of(s.pid())
        .into_iter()
        .filter(|p| !workers.contains(p))
        .collect();
    assert_eq!(others.len(), 2, "the ICAP front and the health child");
    for p in others {
        assert_eq!(adj(p), inherited, "child {p}");
    }
}

/// `icap://` alone starts the worker pool, with the limits of the pool;
/// `--workers threads` keeps the thread model, which has no per-scan limit.
#[test]
fn icap_alone_starts_the_pool_and_threads_keep_the_thread_model() {
    let s = Server::start(
        &["icap://127.0.0.1:0"],
        &["--workers", "3", "--max-scan-secs", "5"],
    );
    s.until("three workers", 30, || s.workers().len() == 3);
    let log = s.stderr();
    assert!(
        log.contains("prefork daemon: 3 workers; per-job limits: wall 5s"),
        "{log}"
    );
    let mut c = s.conn();
    clean(&mut c);

    // The default is the pool too, one worker to a core.
    let cores = std::thread::available_parallelism().unwrap().get();
    let s = Server::start(&["icap://127.0.0.1:0"], &[]);
    s.until("a worker to a core", 30, || s.workers().len() == cores);

    // Threads: no workers, and the flag that needs them is refused.
    let s = Server::start(&["icap://127.0.0.1:0"], &["--workers", "threads"]);
    let mut c = s.conn();
    clean(&mut c);
    assert!(s.workers().is_empty());
    assert!(!s.stderr().contains("prefork daemon"), "{}", s.stderr());
    let out = Command::new(env!("CARGO_BIN_EXE_exav"))
        .args([
            "--listen",
            "icap://127.0.0.1:0",
            "--workers",
            "threads",
            "--max-scan-secs",
            "5",
        ])
        .env("EXAV_ALLOW_NO_DB", "1")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("--max-scan-secs needs the worker pool"),
        "{said}"
    );
}

// ─────────────────────────── the private socket ───────────────────────────

/// The job verb is served on the pool's private socket and on no other: not on
/// a clamd listener, and the private socket serves nothing else. The socket is
/// for its owner alone.
#[test]
fn the_job_verb_is_served_on_the_private_socket_only() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    let s = Server::start(&BOTH, &["--workers", "1"]);
    let job = b"zEXJOB {\"v\":1,\"size\":5}\0";

    // A clamd client cannot hand a worker a job.
    let mut c = TcpStream::connect(("127.0.0.1", s.clamd())).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    c.write_all(job).unwrap();
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out);
    assert_eq!(
        String::from_utf8_lossy(&out),
        "UNKNOWN COMMAND EXJOB ERROR\0"
    );

    // The private socket does, and only that.
    let dir = s.private_dir();
    assert_eq!(
        std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let socket = dir.join("s");
    assert_eq!(
        std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let ask = |bytes: &[u8]| {
        let mut u = UnixStream::connect(&socket).unwrap();
        u.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        u.write_all(bytes).unwrap();
        let mut out = Vec::new();
        let _ = u.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    };
    assert_eq!(ask(b"zPING\0"), "UNKNOWN COMMAND PING ERROR\0");
    assert_eq!(
        ask(b"zSCAN /etc/hostname\0"),
        "UNKNOWN COMMAND SCAN ERROR\0"
    );
    // The body goes once the worker has said it started: a tag byte for
    // "bytes", their length, the bytes.
    let mut u = UnixStream::connect(&socket).unwrap();
    u.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    u.write_all(job).unwrap();
    let mut started = [0u8; 8];
    u.read_exact(&mut started).unwrap();
    assert_eq!(&started, b"STARTED\0");
    let mut body = vec![0u8];
    body.extend_from_slice(&5u64.to_be_bytes());
    body.extend_from_slice(b"hello");
    u.write_all(&body).unwrap();
    let mut out = Vec::new();
    let _ = u.read_to_end(&mut out);
    assert_eq!(
        String::from_utf8_lossy(&out),
        "{\"status\":\"OK\",\"v\":1}\0"
    );
}

/// A pool killed outright leaves its private directory, and the next one
/// removes it.
#[test]
fn a_private_directory_left_by_a_killed_pool_is_removed_by_the_next() {
    let tmp = TempDir::new().unwrap();
    let start = |tmp: &TempDir| {
        let log = tmp.path().join("log");
        let child = Command::new(env!("CARGO_BIN_EXE_exav"))
            .args(["--listen", "icap://127.0.0.1:0", "--workers", "1"])
            .env("EXAV_ALLOW_NO_DB", "1")
            .env("TMPDIR", tmp.path())
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create(&log).unwrap()))
            .spawn()
            .unwrap();
        (child, log)
    };
    let listed = || {
        let mut names: Vec<_> = std::fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".exav-"))
            .collect();
        names.sort();
        names
    };
    let ready = |log: &std::path::Path| {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !std::fs::read_to_string(log)
            .unwrap_or_default()
            .contains("serving ICAP")
        {
            assert!(Instant::now() < deadline, "never served");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    let (mut first, log) = start(&tmp);
    ready(&log);
    let left = listed();
    assert_eq!(left.len(), 1, "{left:?}");
    // Killed: nothing in it runs, and its children die with it. The sweep
    // takes a socket nobody listens on, so wait for the last of them to go.
    let children = children_of(first.id());
    first.kill().unwrap();
    first.wait().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while children
        .iter()
        .any(|p| std::fs::metadata(format!("/proc/{p}")).is_ok())
    {
        assert!(Instant::now() < deadline, "the children outlived the pool");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(listed(), left, "a kill leaves the directory");

    // A socket nobody listens on is taken for a dead pool's only once it is a
    // couple of seconds old.
    std::thread::sleep(Duration::from_millis(2500));
    let (mut second, log) = start(&tmp);
    ready(&log);
    let now = listed();
    assert_eq!(now.len(), 1, "{now:?}");
    assert_ne!(now, left, "the first one's directory is swept");
    // A stop that is asked for leaves nothing.
    signal(second.id(), libc::SIGTERM);
    second.wait().unwrap();
    assert_eq!(listed(), Vec::<String>::new());
}

// ─────────────────────── what the pool does for the object ───────────────────────

/// An object that spilled is handed to the worker as a file, one that did not
/// as bytes: the first is a descriptor, the second a body that goes with the
/// header when small and after `STARTED` when large.
#[test]
fn objects_of_every_size_are_scanned_by_a_worker() {
    let s = Server::start(
        &["icap://127.0.0.1:0"],
        &["--workers", "2", "--spill-threshold-bytes", "256K"],
    );
    let mut c = s.conn();
    for size in [1usize, 100, 60 * 1024, 200 * 1024, 300 * 1024, 2 << 20] {
        let mut body = vec![b'a'; size];
        c.send(&reqmod("/clean", &body, true));
        let r = c.recv();
        assert_eq!(r.code, 204, "{size} bytes: {r:?}");

        body.extend_from_slice(eicar());
        c.send(&reqmod("/bad", &body, true));
        let r = c.recv();
        assert_eq!(r.code, 200, "{size} bytes: {r:?}");
        assert!(
            r.header("X-Infection-Found")
                .is_some_and(|h| h.contains("Eicar-Test-Signature")),
            "{size} bytes: {r:?}"
        );
    }
    // A client that wants the message back gets the object, whole.
    let mut body = vec![b'b'; 700 * 1024];
    body[12345] = b'c';
    c.send(&reqmod("/echo", &body, false));
    let r = c.recv();
    assert_eq!(r.code, 200);
    assert_eq!(r.body, body);
}

/// What the worker scans is named after the request target, as in-process: a
/// rule that reads the file name sees it.
#[cfg(feature = "yara")]
#[test]
fn a_rule_that_reads_the_file_name_sees_the_request_target() {
    let db = TempDir::new().unwrap();
    std::fs::write(
        db.path().join("r.yar"),
        "rule by_ext { condition: extension == \".exe\" }\n",
    )
    .unwrap();
    let s = Server::start_with(db, &["icap://127.0.0.1:0"], &["--workers", "1"]);
    let mut c = s.conn();
    c.send(&reqmod("/dl/setup.exe", b"anything", true));
    let r = c.recv();
    assert_eq!(r.code, 200, "{r:?}");
    assert!(
        r.header("X-Infection-Found")
            .is_some_and(|h| h.contains("YARA.by_ext")),
        "{r:?}"
    );
    clean(&mut c);
}

/// Twenty objects of 50 MB at once: the front holds each one's first
/// `--spill-threshold-bytes` and spills the rest, and the workers scan under
/// their memory, so the memory the pool uses is not twenty times the objects.
#[test]
fn twenty_large_objects_at_once_stay_within_the_memory_of_the_pool() {
    const OBJECT: usize = 50 << 20;
    const CLIENTS: usize = 20;
    const WORKERS: u64 = 4;
    const JOB_MIB: u64 = 512;
    let s = Server::start(
        &["icap://127.0.0.1:0"],
        &[
            "--workers",
            &WORKERS.to_string(),
            "--max-process-bytes",
            &format!("{JOB_MIB}M"),
        ],
    );
    s.until("the workers", 30, || s.workers().len() == WORKERS as usize);
    let addr = s.icap.clone().unwrap();
    let answers: Vec<u16> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..CLIENTS)
            .map(|n| {
                let addr = addr.clone();
                scope.spawn(move || {
                    let mut c = Conn::open(&addr);
                    // The object is made as it is sent.
                    let hdr = format!("POST /big{n} HTTP/1.1\r\nHost: x\r\n\r\n");
                    let head = format!(
                        "REQMOD icap://127.0.0.1/avscan ICAP/1.0\r\nHost: 127.0.0.1\r\nAllow: 204\r\n\
                         Encapsulated: req-hdr=0, req-body={}\r\n\r\n",
                        hdr.len()
                    );
                    c.send(head.as_bytes());
                    c.send(hdr.as_bytes());
                    let mut state = 0x9E37_79B9_7F4A_7C15u64 ^ n as u64;
                    let mut sent = 0;
                    while sent < OBJECT {
                        let block: Vec<u8> = (0..1 << 20)
                            .map(|_| {
                                state ^= state << 13;
                                state ^= state >> 7;
                                state ^= state << 17;
                                state as u8
                            })
                            .collect();
                        c.send(format!("{:x}\r\n", block.len()).as_bytes());
                        c.send(&block);
                        c.send(b"\r\n");
                        sent += block.len();
                    }
                    c.send(b"0\r\n\r\n");
                    c.recv().code
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert_eq!(answers, vec![204; CLIENTS], "{}", s.stderr());
    assert!(
        !s.stderr().contains("exited:"),
        "a worker died: {}",
        s.stderr()
    );

    let workers: u64 = s.workers().iter().map(|p| status_kb(*p, "VmHWM")).sum();
    let front = children_of(s.pid())
        .into_iter()
        .filter(|p| !s.workers().contains(p))
        .map(|p| status_kb(p, "VmHWM"))
        .max()
        .unwrap();
    eprintln!(
        "peak resident: workers {} MiB together, the front {} MiB",
        workers >> 10,
        front >> 10
    );
    assert!(
        workers <= WORKERS * JOB_MIB * 1024,
        "the workers together peaked at {} MiB, over {WORKERS} x {JOB_MIB} MiB",
        workers >> 10
    );
    // Not the objects: twenty of 50 MB is a gigabyte.
    assert!(
        front < 600 * 1024,
        "the front peaked at {} MiB: it held the objects",
        front >> 10
    );
}

// ─────────────────────────────── a reload ───────────────────────────────

/// A reload re-forks the pool and the ICAP child from the new database. A
/// connection waiting between requests is closed, which is how the old child
/// stops; a request in progress is answered, by the worker that has it, and
/// the connection closes after it; the next connection is served by the new
/// generation.
#[test]
fn a_reload_closes_the_idle_connections_and_answers_the_request_in_progress() {
    let db = TempDir::new().unwrap();
    std::fs::write(db.path().join("a.ndb"), SIGNATURES).unwrap();
    let s = Server::start_with(db, &["icap://127.0.0.1:0"], &["--workers", "2"]);
    let mut idle = s.conn();
    clean(&mut idle);
    let mut busy = s.conn();
    let held = cfg!(feature = "_testing-faults");
    if held {
        let idle_fds = s.idle_fds();
        busy.send(&reqmod(&hold(3), b"body", true));
        s.busy_worker(idle_fds);
    }

    signal(s.pid(), libc::SIGUSR2);
    s.until("the reload", 30, || {
        s.stderr().contains("reloading signatures")
    });
    assert!(
        idle.closed_within(Duration::from_secs(30)),
        "a connection waiting between requests is closed at a reload"
    );
    if held {
        assert_eq!(busy.recv().code, 204, "the request in progress is answered");
        assert!(
            busy.closed_within(Duration::from_secs(30)),
            "and the connection is closed after it"
        );
    }
    // The new generation serves.
    let mut fresh = s.conn();
    clean(&mut fresh);
    fresh.send(&reqmod("/a", b"xx malwareA xx", true));
    assert_eq!(fresh.recv().code, 200);
    s.until("one generation", 30, || s.workers().len() == 2);
}

/// The counters of the new states are in `/metrics`.
#[test]
fn the_waiting_and_refused_counts_are_in_metrics() {
    let s = Server::start(
        &["icap://127.0.0.1:0?max-connections=1"],
        &["--workers", "1", "--listen-health", "http://127.0.0.1:0"],
    );
    let _held = s.conn();
    let mut over = s.conn();
    assert_eq!(over.recv().code, 503);
    let mut h = TcpStream::connect(("127.0.0.1", s.health.unwrap())).unwrap();
    h.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    h.write_all(b"GET /metrics HTTP/1.0\r\n\r\n").unwrap();
    let mut out = String::new();
    let _ = h.read_to_string(&mut out);
    assert!(out.contains("\nexav_icap_refused_total 1\n"), "{out}");
    assert!(out.contains("\nexav_scans_waiting 0\n"), "{out}");
}
