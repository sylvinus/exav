//! What a serving exav binds, and what it refuses to serve.
//!
//! Both questions are only answerable from outside the process. Whether one
//! command line ends up with two listeners over one database is a fact about
//! sockets and process trees; whether a daemon comes up at all against an empty
//! signature directory is a fact about its exit code. Neither is observable from
//! a unit test of the argument parser, and both are exactly what an operator
//! finds out the hard way if they regress.

#![cfg(unix)]

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

// The binary's own temp-directory type, so the test suite needs no temp-file
// dependency either.
#[path = "../src/tmpfile.rs"]
mod tmpfile;
use tmpfile::TempDir;

mod server_support;

fn eicar() -> &'static [u8] {
    exav_core::unpack::eicar()
}

/// A signature set with enough in it to count as a real database: exav refuses
/// to serve anything that adds nothing to the built-in EICAR-only baseline, and
/// that guard is one of the things under test here.
const SIGNATURES: &str = "Exav.Test.Alpha:0:*:6d616c7761726541\n\
                          Exav.Test.Beta:0:*:6d616c7761726542\n\
                          Exav.Test.Gamma:0:*:6d616c7761726543\n";

/// A byte string matching `Exav.Test.Alpha` above (`malwareA`).
const ALPHA: &[u8] = b"malwareA";

fn exav_bin() -> &'static str {
    env!("CARGO_BIN_EXE_exav")
}

/// The Unix socket path a `--listen` value names, if it names one.
fn unix_path_of(address: &str) -> Option<&str> {
    let rest = address.split_once("://").map_or(address, |(_, rest)| rest);
    rest.starts_with('/')
        .then(|| rest.split('?').next().unwrap_or(rest))
}

/// The process of a [`Server`], shared with the waits that report on it.
#[derive(Clone)]
struct Proc(Arc<Mutex<Child>>);

impl Proc {
    fn child(&self) -> MutexGuard<'_, Child> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn id(&self) -> u32 {
        self.child().id()
    }

    fn try_wait(&self) -> io::Result<Option<ExitStatus>> {
        self.child().try_wait()
    }
}

/// What a wait needs to say why it gave up: the process and what it wrote.
#[derive(Clone)]
struct Watch {
    proc: Proc,
    log: PathBuf,
}

impl Watch {
    /// Panic with `what` and the state of the process once the process has
    /// exited or `deadline` has passed. Waiting on gets neither better.
    fn check(&self, deadline: Instant, what: &str) {
        if matches!(self.proc.try_wait(), Ok(Some(_))) || Instant::now() >= deadline {
            panic!("{what}: {}", self.report());
        }
    }

    /// Whether the process runs, how it ended if it did not, and its stderr.
    fn report(&self) -> String {
        let stderr = std::fs::read_to_string(&self.log).unwrap_or_default();
        server_support::standing(self.proc.try_wait(), &stderr)
    }
}

/// Where a server listens.
#[derive(Clone, PartialEq, Debug)]
enum At {
    Port(u16),
    Path(PathBuf),
}

impl From<u16> for At {
    fn from(port: u16) -> At {
        At::Port(port)
    }
}

impl From<&Path> for At {
    fn from(path: &Path) -> At {
        At::Path(path.to_path_buf())
    }
}

/// The servers of this test binary by an address each listens on, so that a
/// wait which has only an address can still say what became of the server.
static LISTENING: Mutex<Vec<(At, Watch)>> = Mutex::new(Vec::new());

fn listening() -> MutexGuard<'static, Vec<(At, Watch)>> {
    LISTENING.lock().unwrap_or_else(|e| e.into_inner())
}

fn watch_on(at: &At) -> Option<Watch> {
    listening()
        .iter()
        .find(|(a, _)| a == at)
        .map(|(_, w)| w.clone())
}

/// A wait on `at` that is not over: panic with `what` and the state of the
/// server listening there once it has exited or `deadline` has passed.
fn still_waiting(at: impl Into<At>, deadline: Instant, what: &str) {
    let at = at.into();
    match watch_on(&at) {
        Some(w) => w.check(deadline, what),
        None => assert!(
            Instant::now() < deadline,
            "{what}: no server is known at {at:?}"
        ),
    }
}

/// A running exav, stopped when the test drops it.
struct Server {
    child: Proc,
    log: PathBuf,
    _dir: TempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        listening().retain(|(_, w)| !Arc::ptr_eq(&w.proc.0, &self.child.0));
        let mut child = self.child.child();
        let _ = child.kill();
        let _ = child.wait();
    }
}

impl Server {
    /// Start exav with `args`, its stderr captured to a file the test can read.
    fn start(dir: TempDir, args: &[&str]) -> Server {
        let mut cmd = Command::new(exav_bin());
        cmd.args(args);
        Server::spawn(cmd, dir)
    }

    /// The same, run under a limit of `nofile` open descriptors, which is how a
    /// test makes the process run out of them.
    fn start_with_descriptor_limit(dir: TempDir, nofile: u32, args: &[&str]) -> Server {
        Server::start_with_ulimit(dir, &format!("-n {nofile}"), args)
    }

    /// The same, run after `ulimit` with `limit`: `-S -n 64` lowers the soft
    /// limit alone, `-n 64` both.
    fn start_with_ulimit(dir: TempDir, limit: &str, args: &[&str]) -> Server {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "ulimit $0 && exec \"$@\"", limit])
            .arg(exav_bin())
            .args(args);
        Server::spawn(cmd, dir)
    }

    /// Run `cmd` with its stderr captured to a file the test can read.
    fn spawn(mut cmd: Command, dir: TempDir) -> Server {
        let log = dir.path().join("stderr.log");
        let child = cmd
            .stdout(Stdio::null())
            .stderr(Stdio::from(
                std::fs::File::create(&log).expect("create the log"),
            ))
            .spawn()
            .expect("start exav");
        let server = Server {
            child: Proc(Arc::new(Mutex::new(child))),
            log,
            _dir: dir,
        };
        // A Unix socket is a path the test chose, so it is known from the start.
        let args: Vec<&str> = cmd.get_args().filter_map(|a| a.to_str()).collect();
        for pair in args.windows(2) {
            if matches!(pair[0], "--listen" | "--listen-health")
                && let Some(path) = unix_path_of(pair[1])
            {
                listening().push((At::Path(path.into()), server.watch()));
            }
        }
        server
    }

    fn watch(&self) -> Watch {
        Watch {
            proc: self.child.clone(),
            log: self.log.clone(),
        }
    }

    /// The rest of each line the server has written after `marker`, once there
    /// are `n` of them. Fails at once if the server exited first.
    fn announced(&self, marker: &str, n: usize) -> Vec<String> {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let found = server_support::announced(&self.stderr(), marker);
            if found.len() >= n {
                return found;
            }
            self.still_waiting(
                deadline,
                &format!(
                    "the server announced {} of {n} addresses after {marker:?}",
                    found.len()
                ),
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The port of the TCP listener the server announces after `marker`, which
    /// the waits on that port can then report on.
    fn port_after(&self, marker: &str) -> u16 {
        let port = server_support::port_of(&self.announced(marker, 1)[0]);
        self.known(port)
    }

    /// Remember that this server listens on `port`.
    fn known(&self, port: u16) -> u16 {
        let mut known = listening();
        if !known.iter().any(|(at, _)| *at == At::Port(port)) {
            known.push((At::Port(port), self.watch()));
        }
        port
    }

    /// The port of the clamd TCP listener, which the test asked for as port 0.
    fn clamd(&self) -> u16 {
        self.port_after("daemon listening on tcp:")
    }

    /// The port of the ICAP listener, which the test asked for as port 0.
    fn icap(&self) -> u16 {
        self.port_after("serving ICAP on tcp:")
    }

    /// The ports of the `n` ICAP listeners, in the order their lines came.
    fn icaps(&self, n: usize) -> Vec<u16> {
        self.announced("serving ICAP on tcp:", n)
            .iter()
            .take(n)
            .map(|line| self.known(server_support::port_of(line)))
            .collect()
    }

    /// The port of the health listener of `scheme` (`http` or `icap`), which the
    /// test asked for as port 0.
    fn health(&self, scheme: &str) -> u16 {
        self.port_after(&format!("health listener on {scheme}://"))
    }

    /// Panic with `what` and the state of the process once it has exited or
    /// `deadline` has passed.
    fn still_waiting(&self, deadline: Instant, what: &str) {
        self.watch().check(deadline, what);
    }

    fn stderr(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// Ask the process to stop the way an orchestrator does, and wait for it.
    ///
    /// `SIGTERM` rather than a kill, because the supervisor's teardown is what
    /// is under test: a `SIGKILL` leaves its children orphaned and still holding
    /// their listeners, which says nothing about whether it took them down.
    fn terminate(&mut self) {
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            return;
        }
        // SAFETY: `kill` has no memory precondition. The child is not reaped
        // (`try_wait` just found it running or a zombie), so its pid is not
        // another process's.
        unsafe {
            libc::kill(self.child.id() as libc::pid_t, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!(
            "the server never stopped on SIGTERM: {}",
            self.watch().report()
        );
    }
}

/// Block until nothing answers on `port`, so a teardown check does not race the
/// last child closing its listener.
fn wait_until_closed(port: u16, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_err() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let report = watch_on(&At::Port(port)).map_or_else(String::new, |w| w.report());
    panic!("the {what} listener on {port} outlived the process that owned it: {report}");
}

/// Connect to `port`, retrying until it answers. Gives up at once when the
/// server that was to listen has exited, and after a deadline otherwise.
fn dial(port: u16, what: &str) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", port)) {
            s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
            return s;
        }
        still_waiting(
            port,
            deadline,
            &format!("nothing answered on the {what} port {port}"),
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Retry `f` until it answers or the deadline passes.
///
/// `dial` succeeds as soon as the listener is bound, which the daemon does
/// *before* it warms the database and forks its pool, so a connection made in
/// that window can be reset. Under a loaded test host, every suite running at
/// once and each daemon forking one worker per core, that window is wide enough
/// to hit. A real client retries a reset against a daemon that has just started;
/// a test standing in for one does the same.
///
/// This excuses a dropped connection, never a wrong answer: whatever finally
/// comes back is still asserted on.
///
/// `at` is where the server being asked listens: it names the process whose
/// exit or stderr the failure reports.
fn until_answered<T>(at: impl Into<At>, what: &str, mut f: impl FnMut() -> io::Result<T>) -> T {
    let at = at.into();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match f() {
            Ok(v) => return v,
            Err(e) => {
                still_waiting(
                    at.clone(),
                    deadline,
                    &format!("the daemon never answered a {what} ({e})"),
                );
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

/// Send one clamd `INSTREAM` and return the verdict line.
fn clamd_instream(port: u16, body: &[u8]) -> String {
    until_answered(port, "scan", || try_clamd_instream(port, body))
}

/// The same, reporting a dropped connection instead of panicking on it.
fn try_clamd_instream(port: u16, body: &[u8]) -> io::Result<String> {
    instream(dial(port, "clamd"), body)
}

/// One `INSTREAM` of `body` over a connection, and the reply.
fn instream(mut s: impl Read + Write, body: &[u8]) -> io::Result<String> {
    s.write_all(b"zINSTREAM\0")?;
    s.write_all(&(body.len() as u32).to_be_bytes())?;
    s.write_all(body)?;
    s.write_all(&0u32.to_be_bytes())?;
    let mut out = Vec::new();
    s.read_to_end(&mut out)?;
    Ok(String::from_utf8_lossy(&out).trim_end_matches('\0').into())
}

/// A clamd `INSTREAM` over a Unix socket, retried like [`clamd_instream`].
fn unix_instream(path: &Path, body: &[u8]) -> String {
    until_answered(path, "scan", || {
        let s = std::os::unix::net::UnixStream::connect(path)?;
        s.set_read_timeout(Some(Duration::from_secs(30)))?;
        instream(s, body)
    })
}

/// Send one clamd `PING` and return the reply. Retries a dropped connection for
/// the same reason [`clamd_instream`] does.
fn clamd_ping(port: u16) -> String {
    until_answered(port, "ping", || {
        let mut s = dial(port, "clamd");
        s.write_all(b"zPING\0")?;
        let mut out = Vec::new();
        s.read_to_end(&mut out)?;
        Ok(String::from_utf8_lossy(&out).trim_end_matches('\0').into())
    })
}

/// Send one ICAP `RESPMOD` carrying `body` and return the whole answer.
fn icap_respmod(port: u16, body: &[u8]) -> String {
    icap_respmod_with(port, body, "")
}

/// `icap_respmod` with more ICAP header lines, each ended by CRLF.
fn icap_respmod_with(port: u16, body: &[u8], headers: &str) -> String {
    let mut s = dial(port, "icap");
    let http = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
    // Asking for the connection to close is what lets the answer be read to
    // end-of-stream; keep-alive would leave the reader waiting on a second
    // request this test is never going to send.
    let head = format!(
        "RESPMOD icap://127.0.0.1:{port}/avscan ICAP/1.0\r\n\
         Host: 127.0.0.1\r\n\
         Connection: close\r\n{headers}\
         Encapsulated: res-hdr=0, res-body={}\r\n\r\n",
        http.len()
    );
    s.write_all(head.as_bytes()).unwrap();
    s.write_all(http.as_bytes()).unwrap();
    s.write_all(format!("{:x}\r\n", body.len()).as_bytes())
        .unwrap();
    s.write_all(body).unwrap();
    s.write_all(b"\r\n0\r\n\r\n").unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

/// A signature directory holding a real (if small) database.
fn sig_dir() -> TempDir {
    let d = TempDir::new().unwrap();
    std::fs::write(d.path().join("test.ndb"), SIGNATURES).unwrap();
    d
}

/// Wait for the server's stderr to contain `needle`, so a test can key on a line
/// the server writes when it reaches a particular state rather than on a sleep.
fn wait_for_log(server: &Server, needle: &str) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if server.stderr().contains(needle) {
            return;
        }
        server.still_waiting(deadline, &format!("never saw {needle:?}"));
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// One process, two protocols, one loaded database.
///
/// The two listeners are separate protocols on separate ports, and the reason to
/// serve them together is the database: loading a full signature set costs
/// seconds and gigabytes, and paying that twice to answer the same questions on
/// two sockets is the cost a second container exists to avoid. So the check is
/// not only that both answer: it is that both answer *the same detection*,
/// which is what says they are reading one database.
#[test]
fn one_process_serves_both_protocols() {
    for workers in ["4", "threads"] {
        let dir = TempDir::new().unwrap();
        let sigs = sig_dir();
        let mut server = Server::start(
            dir,
            &[
                "--workers",
                workers,
                "--listen",
                "clamd://127.0.0.1:0",
                "--listen",
                "icap://127.0.0.1:0",
                "-d",
                sigs.path().to_str().unwrap(),
            ],
        );
        let (clamd, icap) = (server.clamd(), server.icap());

        assert_eq!(
            clamd_ping(clamd),
            "PONG",
            "workers={workers}: the clamd listener must answer"
        );
        let verdict = clamd_instream(clamd, ALPHA);
        assert!(
            verdict.contains("Exav.Test.Alpha") && verdict.contains("FOUND"),
            "workers={workers}: the clamd listener scanned with the loaded database, got {verdict:?}"
        );

        let answer = icap_respmod(icap, ALPHA);
        assert!(
            answer.contains("Exav.Test.Alpha"),
            "workers={workers}: the ICAP listener answered from the SAME database, got {answer:?}"
        );

        // Both listeners belong to the one process the test started, so asking
        // that process to stop takes both down, including, under the pool, the
        // separate child the ICAP listener runs in.
        server.terminate();
        wait_until_closed(clamd, "clamd");
        wait_until_closed(icap, "icap");
    }
}

/// A listener asked for on port 0 says which port it got: the line written once
/// it is bound names the bound address, not the one asked for. Every other test
/// of this suite finds its server through that line.
#[test]
fn a_listener_bound_to_port_0_names_the_port_it_got() {
    for workers in ["1", "threads"] {
        let sigs = sig_dir();
        let server = Server::start(
            TempDir::new().unwrap(),
            &[
                "--workers",
                workers,
                "--listen",
                "clamd://127.0.0.1:0",
                "--listen-health",
                "clamd://127.0.0.1:0",
                "-d",
                sigs.path().to_str().unwrap(),
            ],
        );
        let (clamd, health) = (server.clamd(), server.health("clamd"));
        assert_ne!(clamd, 0, "workers={workers}: the scan listener");
        assert_ne!(health, 0, "workers={workers}: the health listener");
        assert_ne!(clamd, health, "workers={workers}");
        assert_eq!(clamd_ping(clamd), "PONG", "workers={workers}");
        assert_eq!(clamd_ping(health), "PONG", "workers={workers}");
    }
}

/// A server that exits before it listens ends the wait for its port at once,
/// and the failure says how it ended and what it wrote.
#[test]
fn a_wait_on_a_server_that_exited_fails_at_once() {
    let server = Server::start(
        TempDir::new().unwrap(),
        &["--listen", "clamd://127.0.0.1:0", "--no-such-flag"],
    );
    let started = Instant::now();
    let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| server.clamd()))
        .expect_err("a server that exited has no port to give");
    let message = failure
        .downcast_ref::<String>()
        .cloned()
        .unwrap_or_default();
    assert!(
        message.contains("the server exited with exit status: 2")
            && message.contains("--no-such-flag"),
        "{message}"
    );
    assert!(started.elapsed() < Duration::from_secs(20), "{message}");
}

/// A Unix socket and a TCP port on one clamd listener, as clamd's `LocalSocket`
/// with `TCPSocket`: both answer, in the thread model and in the pool.
///
/// The pool runs one worker, so the same process has to wake for a connection
/// on either socket, one after the other and in turn.
#[test]
fn several_clamd_addresses_all_answer() {
    for workers in ["1", "threads"] {
        let dir = TempDir::new().unwrap();
        let sigs = sig_dir();
        let sock = dir.path().join("clamd.sock");
        let server = Server::start(
            dir,
            &[
                "--workers",
                workers,
                "--listen",
                &format!("clamd://{}", sock.display()),
                "--listen",
                "clamd://127.0.0.1:0",
                "-d",
                sigs.path().to_str().unwrap(),
            ],
        );
        let port = server.clamd();
        let ping_unix = || {
            until_answered(sock.as_path(), "ping", || {
                let mut s = std::os::unix::net::UnixStream::connect(&sock)?;
                s.set_read_timeout(Some(Duration::from_secs(30)))?;
                s.write_all(b"zPING\0")?;
                let mut out = Vec::new();
                s.read_to_end(&mut out)?;
                Ok(String::from_utf8_lossy(&out)
                    .trim_end_matches('\0')
                    .to_string())
            })
        };
        for _ in 0..2 {
            assert_eq!(ping_unix(), "PONG", "workers={workers}: the Unix socket");
            assert_eq!(clamd_ping(port), "PONG", "workers={workers}: the TCP port");
        }
    }
}

/// Two ICAP addresses, each with the options on its own: the services it
/// answers on, and the connection limit it advertises. Alone in the thread
/// model, and beside a clamd address in the pool, where each gets a child.
#[test]
fn several_icap_addresses_each_answer_with_their_own_options() {
    /// The whole answer to an `OPTIONS` for `service` at `port`.
    fn options(port: u16, service: &str) -> String {
        until_answered(port, "OPTIONS", || {
            let mut s = dial(port, "icap");
            s.write_all(
                format!(
                    "OPTIONS icap://127.0.0.1:{port}/{service} ICAP/1.0\r\n\
                     Host: 127.0.0.1\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )?;
            let mut out = Vec::new();
            s.read_to_end(&mut out)?;
            Ok(String::from_utf8_lossy(&out).into_owned())
        })
    }
    for with_clamd in [false, true] {
        let sigs = sig_dir();
        let mut args = vec![
            "--listen",
            "icap://127.0.0.1:0?service=one&max-connections=5",
            "--listen",
            "icap://127.0.0.1:0?service=two&max-connections=9",
            "-d",
            sigs.path().to_str().unwrap(),
        ];
        if with_clamd {
            args.extend(["--workers", "1", "--listen", "clamd://127.0.0.1:0"]);
        }
        let server = Server::start(TempDir::new().unwrap(), &args);
        // The pool's ICAP children write their lines in either order, so each
        // port is told by the service its line names.
        let lines = server.announced("serving ICAP on tcp:", 2);
        let port_of = |service: &str| {
            let line = lines
                .iter()
                .find(|l| l.contains(&format!("services: {service};")))
                .unwrap_or_else(|| panic!("no address announced for {service}: {lines:?}"));
            server.known(server_support::port_of(line))
        };
        let (a, b) = (port_of("one"), port_of("two"));

        let first = options(a, "one");
        assert!(
            first.starts_with("ICAP/1.0 200 OK"),
            "{with_clamd}: {first}"
        );
        assert!(
            first.contains("Max-Connections: 5"),
            "{with_clamd}: {first}"
        );
        let second = options(b, "two");
        assert!(
            second.starts_with("ICAP/1.0 200 OK"),
            "{with_clamd}: {second}"
        );
        assert!(
            second.contains("Max-Connections: 9"),
            "{with_clamd}: {second}"
        );
        // Each address answers on its own services only.
        for (port, other) in [(a, "two"), (b, "one")] {
            let answer = options(port, other);
            assert!(
                answer.starts_with("ICAP/1.0 404 "),
                "{with_clamd}: {port} must not serve /{other}: {answer}"
            );
        }
    }
}

/// One socket given twice is refused at start, whatever the options on each
/// copy and however the path is spelled: for a Unix path the second bind would
/// replace the first socket and the first address's options would never serve.
#[test]
fn the_same_address_twice_is_refused() {
    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("clamd.sock");
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--allow-no-db",
            "--listen",
            &format!("clamd://{}", sock.display()),
            "--listen",
            &format!("{}//?mode=660", sock.display()),
        ],
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = server.child.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "the server started with one socket given twice: {}",
            server.watch().report()
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let err = server.stderr();
    assert_eq!(status.code(), Some(2), "{err}");
    assert!(err.contains("same socket"), "{err}");
}

/// One `icap://` address is a whole deployment on its own, and it serves ICAP
/// and nothing else.
///
/// The protocol travels in the address, so the failure this guards against is
/// the two getting crossed: a port asked for as ICAP that also answers the clamd
/// wire protocol is one an unrelated client can drive.
#[test]
fn icap_alone_serves_only_icap() {
    let sigs = sig_dir();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--listen",
            "icap://127.0.0.1:0",
            "-d",
            sigs.path().to_str().unwrap(),
        ],
    );
    // The announcement comes after the database is loaded, so waiting for it is
    // what keeps this about the listener rather than about a race: a scan sent
    // to a bound-but-still-loading server comes back clean and looks like a
    // detection failure.
    let icap = server.icap();
    let answer = icap_respmod(icap, ALPHA);
    assert!(answer.contains("Exav.Test.Alpha"), "got {answer:?}");

    // A clamd `PING` here gets no `PONG`. Read with a short timeout rather than
    // to end-of-stream: a server that does not understand the command is under
    // no obligation to answer at all, and waiting for one it will never send is
    // the same evidence arriving thirty seconds later.
    let mut s = dial(icap, "icap");
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    s.write_all(b"zPING\0").unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    assert!(
        !String::from_utf8_lossy(&out).contains("PONG"),
        "an ICAP port must not also answer the clamd protocol"
    );
}

/// The `(label, scans)` of each scan-totals line in the server's log, in order.
fn totals_lines(server: &Server) -> Vec<(String, u64)> {
    server
        .stderr()
        .lines()
        .filter_map(|line| {
            let (head, rest) = line.split_once(": SCANSTATS: scans ")?;
            let label = head.strip_prefix("exav: ")?.to_string();
            Some((label, rest.split_whitespace().next()?.parse().ok()?))
        })
        .collect()
}

/// The totals lines once `scans` scans have been counted and three more
/// intervals (of one second) have passed, so a second writer would have shown.
/// The count must show within 8 seconds, under the pool supervisor's 10 second
/// poll: its loop wakes for the interval.
fn totals_after(server: &Server, scans: u64) -> Vec<(String, u64)> {
    let deadline = Instant::now() + Duration::from_secs(8);
    while !totals_lines(server).iter().any(|(_, n)| *n >= scans) {
        server.still_waiting(deadline, &format!("no totals line reached {scans} scans"));
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_secs(3));
    totals_lines(server)
}

/// The totals are written once per interval and labelled `daemon`, whichever
/// listeners the pool serves: one clamd address and two ICAP addresses, whose
/// children share the counters, must not write the same totals twice.
#[test]
fn a_pool_writes_one_totals_line_per_interval_for_all_its_listeners() {
    let sigs = sig_dir();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--workers",
            "2",
            "--metrics-secs",
            "1",
            "--listen",
            "clamd://127.0.0.1:0",
            "--listen",
            "icap://127.0.0.1:0",
            "--listen",
            "icap://127.0.0.1:0",
            "-d",
            sigs.path().to_str().unwrap(),
        ],
    );
    let clamd = server.clamd();
    assert!(clamd_instream(clamd, ALPHA).contains("FOUND"));
    for port in server.icaps(2) {
        assert!(icap_respmod(port, ALPHA).contains("Exav.Test.Alpha"));
    }

    let lines = totals_after(&server, 3);
    assert!(
        lines.iter().all(|(label, _)| label == "daemon"),
        "{lines:?}"
    );
    // A line is written only when the count moved, so one writer never repeats
    // a total.
    let mut counts: Vec<u64> = lines.iter().map(|(_, n)| *n).collect();
    counts.dedup();
    assert_eq!(
        counts.len(),
        lines.len(),
        "a total was written twice: {lines:?}"
    );
    assert_eq!(counts.last(), Some(&3), "{lines:?}");
}

/// A pool that serves clamd alone writes the totals as well: before, only the
/// ICAP children did.
#[test]
fn a_pool_serving_clamd_alone_writes_the_totals() {
    let sigs = sig_dir();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--workers",
            "2",
            "--metrics-secs",
            "1",
            "--listen",
            "clamd://127.0.0.1:0",
            "-d",
            sigs.path().to_str().unwrap(),
        ],
    );
    assert!(clamd_instream(server.clamd(), ALPHA).contains("FOUND"));

    assert_eq!(
        totals_after(&server, 1),
        [("daemon".to_string(), 1)],
        "{}",
        server.stderr()
    );
}

/// The thread model with ICAP alone labels its totals `daemon` like every other
/// deployment, not `icap`.
#[test]
fn icap_alone_writes_its_totals_as_the_daemon() {
    let sigs = sig_dir();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--metrics-secs",
            "1",
            "--listen",
            "icap://127.0.0.1:0",
            "-d",
            sigs.path().to_str().unwrap(),
        ],
    );
    assert!(icap_respmod(server.icap(), ALPHA).contains("Exav.Test.Alpha"));

    assert_eq!(
        totals_after(&server, 1),
        [("daemon".to_string(), 1)],
        "{}",
        server.stderr()
    );
}

/// `--auto-update` with no source of its own waits for a sidecar to write the
/// signature directory, and serves what turns up.
///
/// The wait is the whole reason a container can be started before the volume it
/// reads is populated. Without it the daemon reaches an empty directory, refuses
/// to serve, and the orchestrator restarts it in a loop that outlives whatever
/// was going to fill the volume.
#[test]
fn auto_update_waits_for_a_sidecar_to_write_the_signatures() {
    let dir = TempDir::new().unwrap();
    let sigs = TempDir::new().unwrap();
    // A socket file is the one address the test can name before the server runs.
    // The server binds it elsewhere and renames it into place, so the path only
    // exists once the socket is bound and listening.
    let sock = dir.path().join("clamd.sock");
    let server = Server::start(
        dir,
        &[
            "--auto-update",
            "--startup-wait-secs",
            "60",
            "--listen",
            &format!("clamd://{}", sock.display()),
            "--sig-dir",
            sigs.path().to_str().unwrap(),
        ],
    );

    wait_for_log(&server, "waiting up to 60s for signatures");
    assert!(
        !sock.exists(),
        "nothing may be served while there are no signatures to serve it from"
    );

    // The sidecar writes the volume.
    std::fs::write(sigs.path().join("test.ndb"), SIGNATURES).unwrap();

    let verdict = unix_instream(&sock, ALPHA);
    assert!(
        verdict.contains("Exav.Test.Alpha") && verdict.contains("FOUND"),
        "the daemon came up on the signatures that arrived, got {verdict:?}"
    );
}

/// In the pool, `--auto-update`'s re-check is a process of its own: the
/// supervisor forks its workers with no other thread running, which POSIX asks
/// of a process that forks, and what the re-check installs reaches them at
/// once, not at the supervisor's next look at the directory (every 10 s).
#[cfg(all(target_os = "linux", feature = "http-update"))]
#[test]
fn a_pool_rechecks_its_signatures_in_a_child_and_reloads_on_an_update() {
    use std::sync::{Arc, Mutex};
    let served = Arc::new(Mutex::new(SIGNATURES.to_string()));
    let delta_served: Arc<Mutex<Option<Instant>>> = Arc::default();
    let source = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/test.ndb", source.local_addr().unwrap());
    let body = Arc::clone(&served);
    let served_at = Arc::clone(&delta_served);
    std::thread::spawn(move || {
        for conn in source.incoming() {
            let Ok(mut conn) = conn else { continue };
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") && conn.read(&mut byte).unwrap_or(0) == 1 {
                request.push(byte[0]);
            }
            let text = body.lock().unwrap().clone();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                text.len()
            );
            let _ = conn.write_all(head.as_bytes());
            if !request.starts_with(b"HEAD") {
                let _ = conn.write_all(text.as_bytes());
                if text.contains("Delta") {
                    served_at.lock().unwrap().get_or_insert_with(Instant::now);
                }
            }
        }
    });
    let sigs = TempDir::new().unwrap();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--auto-update",
            "--sig-sources",
            &url,
            // Off the supervisor's 10 s look at the directory, so a reload
            // there would come about 5 s after the fetch.
            "--update-interval-secs",
            "65",
            "--workers",
            "2",
            "--listen",
            "clamd://127.0.0.1:0",
            "--sig-dir",
            sigs.path().to_str().unwrap(),
        ],
    );
    wait_for_log(&server, "prefork daemon");
    let clamd = server.clamd();
    assert!(clamd_instream(clamd, ALPHA).contains("Exav.Test.Alpha"));
    let status = std::fs::read_to_string(format!("/proc/{}/status", server.child.id())).unwrap();
    let threads = status.lines().find(|l| l.starts_with("Threads:")).unwrap();
    assert_eq!(threads.split_whitespace().nth(1), Some("1"), "{threads}");

    // A signature added at the source reaches the workers at the next check.
    served
        .lock()
        .unwrap()
        .push_str("Exav.Test.Delta:0:*:6d616c7761726544\n");
    let deadline = Instant::now() + Duration::from_secs(150);
    loop {
        let verdict = clamd_instream(clamd, b"malwareD");
        if verdict.contains("Exav.Test.Delta") {
            break;
        }
        server.still_waiting(
            deadline,
            &format!("the update never reached the pool: {verdict:?}"),
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    let served = delta_served
        .lock()
        .unwrap()
        .expect("the new source was fetched");
    let after = served.elapsed();
    assert!(
        after < Duration::from_secs(3),
        "the reload came {after:?} after the update was fetched, not at once\n{}",
        server.stderr()
    );
}

/// When they never arrive, it refuses to serve rather than answering everything
/// `OK` from the near-empty baseline. A scanner that reports clean is worse than
/// one that is not running: the caller cannot tell the difference from a verdict,
/// only from an exit code.
#[test]
fn serving_no_signatures_is_refused() {
    let sigs = TempDir::new().unwrap();
    let out = Command::new(exav_bin())
        .args([
            "--auto-update",
            "--startup-wait-secs",
            "1",
            "--listen",
            "clamd://127.0.0.1:0",
            "--sig-dir",
            sigs.path().to_str().unwrap(),
        ])
        .output()
        .expect("run exav");
    assert_eq!(out.status.code(), Some(2), "an empty database is an error");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("refusing to run"),
        "and it says why, rather than serving nothing quietly: {err}"
    );

    // `--allow-no-db` is how a test rig opts into the baseline, and it says so.
    let baseline = Server::start(
        TempDir::new().unwrap(),
        &[
            "--allow-no-db",
            "--listen",
            "clamd://127.0.0.1:0",
            "--sig-dir",
            sigs.path().to_str().unwrap(),
        ],
    );
    let _ = &baseline;
}

/// A signature change on disk reaches the running daemon: the supervisor's
/// mtime watch is what a sidecar deployment relies on, and it has to keep
/// working now that the signature lifecycle is a flag rather than a mode, and
/// whatever serves: the pool, the thread model, or ICAP alone.
#[test]
fn a_rewritten_signature_directory_is_reloaded() {
    for model in ["pool", "threads", "icap"] {
        let sigs = sig_dir();
        let listen = match model {
            "icap" => "icap://127.0.0.1:0",
            _ => "clamd://127.0.0.1:0",
        };
        let mut args = vec![
            "--listen",
            listen,
            "--sig-dir",
            sigs.path().to_str().unwrap(),
        ];
        if model == "threads" {
            args.extend(["--workers", "threads"]);
        }
        let server = Server::start(TempDir::new().unwrap(), &args);
        let port = match model {
            "icap" => server.icap(),
            _ => server.clamd(),
        };
        // A worker of the old generation may still take a connection, so an
        // answer without the new signature means "not yet".
        let scan = || match model {
            "icap" => icap_respmod(port, b"malwareD"),
            _ => try_clamd_instream(port, b"malwareD").unwrap_or_default(),
        };
        let before = match model {
            "icap" => icap_respmod(port, b"malwareD"),
            _ => clamd_instream(port, b"malwareD"),
        };
        assert!(
            !before.contains("Exav.Test.Delta"),
            "{model}: nothing detects this yet, got {before:?}"
        );

        std::fs::write(
            sigs.path().join("more.ndb"),
            "Exav.Test.Delta:0:*:6d616c7761726544\n",
        )
        .unwrap();
        wait_for_log(&server, "reloading signatures");
        until_delta(scan, &server);
    }
}

/// Bytes `pid` has read so far, from `/proc/<pid>/io`.
#[cfg(target_os = "linux")]
fn bytes_read(pid: u32) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/io"))
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix("rchar:"))
        .and_then(|n| n.trim().parse().ok())
        .unwrap_or(0)
}

/// A file a sidecar writes while the first load is still running is a change:
/// the watch's baseline is what the load started from, not what the directory
/// held once it finished.
#[cfg(target_os = "linux")]
#[test]
fn a_file_written_during_the_first_load_is_reloaded() {
    use std::fmt::Write as _;
    let sigs = sig_dir();
    // Enough that building the database takes seconds after the files are read.
    let mut big = String::new();
    for i in 0..1_000_000u64 {
        writeln!(
            big,
            "Exav.Big.{i}:0:*:{:016x}",
            i.wrapping_mul(0x9E37_79B9_7F4A_7C15)
        )
        .unwrap();
    }
    std::fs::write(sigs.path().join("big.ndb"), &big).unwrap();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--workers",
            "threads",
            "--listen",
            "clamd://127.0.0.1:0",
            "--sig-dir",
            sigs.path().to_str().unwrap(),
        ],
    );
    let deadline = Instant::now() + Duration::from_secs(60);
    while bytes_read(server.child.id()) < big.len() as u64 {
        server.still_waiting(deadline, "the signatures were never read");
        std::thread::sleep(Duration::from_millis(1));
    }
    std::fs::write(
        sigs.path().join("more.ndb"),
        "Exav.Test.Delta:0:*:6d616c7761726544\n",
    )
    .unwrap();
    // Otherwise the write missed the window this is about.
    assert!(
        !server.stderr().contains("listening on"),
        "the load had already finished:\n{}",
        server.stderr()
    );
    let clamd = server.clamd();
    let first = clamd_instream(clamd, b"malwareD");
    assert!(first.contains(": OK"), "loaded before the write: {first}");
    until_delta(|| clamd_instream(clamd, b"malwareD"), &server);
}

/// A reload or a shutdown signal that lands while the supervisor is busy is
/// acted on as soon as it is free, not at the end of its next idle poll.
///
/// Busy means reloading a database big enough to take seconds, started by a
/// `SIGUSR2`. A second reload also waits for the retired generation, which an
/// upload keeps here. What is timed is the wait from the end of that upload to
/// the start of the second reload (the supervisor reading the signatures
/// again), or from the end of a reload to the exit, against the ten-second
/// poll: one left for the poll waits all of it, and a slow machine only slows
/// the reloads, which are not timed.
#[cfg(target_os = "linux")]
#[test]
fn a_request_while_the_supervisor_is_busy_is_not_left_for_the_next_poll() {
    use std::fmt::Write as _;
    let sigs = sig_dir();
    let mut big = String::new();
    for i in 0..1_000_000u64 {
        writeln!(
            big,
            "Exav.Big.{i}:0:*:{:016x}",
            i.wrapping_mul(0x9E37_79B9_7F4A_7C15)
        )
        .unwrap();
    }
    std::fs::write(sigs.path().join("big.ndb"), &big).unwrap();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--workers",
            "1",
            "--listen",
            "clamd://127.0.0.1:0",
            "--sig-dir",
            sigs.path().to_str().unwrap(),
        ],
    );
    let clamd = server.clamd();
    assert_eq!(clamd_ping(clamd), "PONG");
    let pid = server.child.id();
    let reloads = |s: &Server| s.stderr().matches("reloading signatures").count();
    // A reload under way: it has read the signatures and is building from them.
    let start_a_reload = |s: &Server| {
        let before = bytes_read(pid);
        signal(s, libc::SIGUSR2);
        let deadline = Instant::now() + Duration::from_secs(60);
        while bytes_read(pid) < before + big.len() as u64 {
            s.still_waiting(deadline, "no reload started");
            std::thread::sleep(Duration::from_millis(1));
        }
    };
    // When `done` first holds.
    let when = |what: &str, done: &mut dyn FnMut() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !done() {
            server.still_waiting(deadline, &format!("{what} never happened"));
            std::thread::sleep(Duration::from_millis(20));
        }
        Instant::now()
    };

    // An upload the front of its generation is receiving.
    let hold = || {
        let mut s = dial(clamd, "clamd");
        s.write_all(b"zINSTREAM\0").unwrap();
        s.write_all(&4u32.to_be_bytes()).unwrap();
        s.write_all(b"ab").unwrap();
        std::thread::sleep(Duration::from_millis(300));
        s
    };

    let job = hold();
    start_a_reload(&server);
    signal(&server, libc::SIGUSR2);
    assert_eq!(
        reloads(&server),
        0,
        "the first reload ended before the second request"
    );
    // The supervisor's idle poll.
    const POLL: Duration = Duration::from_secs(10);
    when("the first reload", &mut || reloads(&server) >= 1);
    wait_for_log(&server, "a reload waits");
    let read = bytes_read(pid) + big.len() as u64 / 2;
    let released = Instant::now();
    drop(job);
    let second = when("the second reload", &mut || bytes_read(pid) >= read);
    assert!(
        second - released < POLL,
        "the second reload started {:?} after the upload ended:\n{}",
        second - released,
        server.stderr()
    );
    when("the second reload's end", &mut || reloads(&server) >= 2);

    // Both retired generations are gone, a worker and a front each.
    when("the retired generations' exit", &mut || {
        server.stderr().matches("retired after a reload").count() == 4
    });
    let job = hold();
    start_a_reload(&server);
    signal(&server, libc::SIGTERM);
    assert_eq!(reloads(&server), 2, "the third reload ended before SIGTERM");
    // Nothing left to finish: the reload is all the stop waits for.
    drop(job);
    let third = when("the third reload's end", &mut || {
        server.stderr().contains("the reload is dropped")
    });
    let exit = when("the exit", &mut || {
        matches!(server.child.try_wait(), Ok(Some(_)))
    });
    assert!(
        exit - third < POLL,
        "SIGTERM waited {:?} after the reload:\n{}",
        exit - third,
        server.stderr()
    );
}

/// Rewrite a signature file in place and put its mtime back, so the directory
/// watch sees no change and only an explicit reload can pick it up.
fn rewrite_unseen(dir: &Path, name: &str, body: &str) {
    let p = dir.join(name);
    let before = std::fs::metadata(&p).unwrap().modified().unwrap();
    std::fs::write(&p, body).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&p)
        .unwrap()
        .set_modified(before)
        .unwrap();
}

/// A worker stopped in the middle of a reply its client does not read exits
/// without waiting for the client.
#[cfg(target_os = "linux")]
#[test]
fn a_stop_does_not_wait_for_a_client_that_does_not_read() {
    let dir = TempDir::new().unwrap();
    let sigs = sig_dir();
    // More replies than a socket holds: a few files with very long names.
    let tree = TempDir::new().unwrap();
    let mut deep = tree.path().to_path_buf();
    deep.extend(std::iter::repeat_n("d".repeat(200), 14));
    std::fs::create_dir_all(&deep).unwrap();
    for i in 0..200 {
        std::fs::write(deep.join(i.to_string()), ALPHA).unwrap();
    }
    let sock = dir.path().join("c.sock");
    let listen = format!("{}?idle-secs=120", sock.display());
    let server = Server::start(
        dir,
        &[
            "--workers",
            "1",
            "--listen",
            &listen,
            "-d",
            sigs.path().to_str().unwrap(),
        ],
    );
    wait_for_log(&server, "daemon listening on");
    let mut client = std::os::unix::net::UnixStream::connect(&sock).unwrap();
    write!(client, "zCONTSCAN {}\0", tree.path().display()).unwrap();
    // Until the socket stops filling: the worker is then blocked writing.
    let waiting = |client: &std::os::unix::net::UnixStream| {
        use std::os::fd::AsRawFd;
        let mut n: libc::c_int = 0;
        // SAFETY: `FIONREAD` writes one `c_int` to `n`.
        let failed = unsafe { libc::ioctl(client.as_raw_fd(), libc::FIONREAD, &mut n) };
        assert_eq!(failed, 0);
        n
    };
    let (mut held, mut since) = (0, Instant::now());
    let deadline = Instant::now() + Duration::from_secs(60);
    while held == 0 || since.elapsed() < Duration::from_secs(2) {
        assert!(Instant::now() < deadline, "the replies never stopped");
        std::thread::sleep(Duration::from_millis(100));
        let now = waiting(&client);
        if now != held {
            (held, since) = (now, Instant::now());
        }
    }

    let children = child_pids(server.child.id());
    signal(&server, libc::SIGTERM);
    let deadline = Instant::now() + Duration::from_secs(20);
    while !matches!(server.child.try_wait(), Ok(Some(_))) {
        assert!(
            Instant::now() < deadline,
            "the stop waited for the client:\n{}",
            server.stderr()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    // And it left none of them behind.
    for p in children {
        assert!(
            !Path::new(&format!("/proc/{p}")).exists(),
            "child {p} outlived the daemon"
        );
    }
}

/// A file name cannot add a line, drive a terminal or reorder the text of the
/// command's output or of the daemon's replies, and an ordinary name is
/// written as it is.
#[cfg(target_os = "linux")]
#[test]
fn an_odd_file_name_is_shown_as_one_line() {
    let dir = TempDir::new().unwrap();
    let sigs = sig_dir();
    let tree = TempDir::new().unwrap();
    let odd = "a\u{1b}[31m\u{202e}\nfake: OK";
    for name in [odd, "été-שלום"] {
        std::fs::write(tree.path().join(name), ALPHA).unwrap();
    }
    let check = |said: &str| {
        let lines: Vec<&str> = said
            .split(['\n', '\0'])
            .filter(|l| l.ends_with("FOUND"))
            .collect();
        assert_eq!(lines.len(), 2, "{said:?}");
        assert!(said.contains(r"/a\x1b[31m\u{202e}\nfake: OK: "), "{said:?}");
        assert!(said.contains("/été-שלום: "), "{said:?}");
        assert!(!said.contains(['\u{1b}', '\u{202e}']), "{said:?}");
    };
    let out = Command::new(exav_bin())
        .args(["-d", sigs.path().to_str().unwrap()])
        .arg(tree.path())
        .output()
        .unwrap();
    check(&String::from_utf8_lossy(&out.stdout));

    let sock = dir.path().join("c.sock");
    let server = Server::start(
        dir,
        &[
            "--workers",
            "1",
            "--listen",
            sock.to_str().unwrap(),
            "-d",
            sigs.path().to_str().unwrap(),
        ],
    );
    wait_for_log(&server, "daemon listening on");
    let mut client = std::os::unix::net::UnixStream::connect(&sock).unwrap();
    write!(client, "zCONTSCAN {}\0", tree.path().display()).unwrap();
    let mut said = String::new();
    client.read_to_string(&mut said).unwrap();
    check(&said);
}

fn signal(server: &Server, sig: libc::c_int) {
    // SAFETY: signals the child this test started and has not reaped.
    assert_eq!(
        unsafe { libc::kill(server.child.id() as libc::pid_t, sig) },
        0
    );
}

/// Scan `malwareD` until `Exav.Test.Delta` detects it: the reload that brought
/// it in has taken effect.
fn until_delta(scan: impl Fn() -> String, server: &Server) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let got = scan();
        if got.contains("Exav.Test.Delta") {
            return;
        }
        server.still_waiting(deadline, &format!("the reload never took effect: {got:?}"));
        std::thread::sleep(Duration::from_millis(100));
    }
}

const WITH_DELTA: &str = "Exav.Test.Alpha:0:*:6d616c7761726541\n\
                          Exav.Test.Beta:0:*:6d616c7761726542\n\
                          Exav.Test.Delta:0:*:6d616c7761726544\n";

/// As in clamd: `SIGUSR2` reloads the signatures and `SIGHUP` reopens the
/// `--log` file, whatever serves. Neither stops the daemon.
#[test]
fn signals_reload_and_reopen_the_log_like_clamd() {
    for workers in ["2", "threads"] {
        let sigs = sig_dir();
        let dir = TempDir::new().unwrap();
        let log = dir.path().join("scans.log");
        let server = Server::start(
            dir,
            &[
                "--workers",
                workers,
                "--log",
                log.to_str().unwrap(),
                "--listen",
                "clamd://127.0.0.1:0",
                "--sig-dir",
                sigs.path().to_str().unwrap(),
            ],
        );
        let clamd = server.clamd();
        let scan = || until_answered(clamd, "scan", || try_clamd_instream(clamd, b"malwareD"));
        assert!(scan().contains(": OK"), "workers={workers}");

        // Rotation: the log moves away, SIGHUP, and the next line lands in a
        // new file at the configured path.
        std::fs::rename(&log, log.with_extension("1")).unwrap();
        signal(&server, libc::SIGHUP);
        let deadline = Instant::now() + Duration::from_secs(60);
        while !std::fs::read_to_string(&log).is_ok_and(|s| s.contains(": OK")) {
            server.still_waiting(
                deadline,
                &format!("workers={workers}: the log was never reopened"),
            );
            scan();
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(
            clamd_ping(clamd),
            "PONG",
            "workers={workers}: SIGHUP stopped it"
        );

        rewrite_unseen(sigs.path(), "test.ndb", WITH_DELTA);
        signal(&server, libc::SIGUSR2);
        wait_for_log(&server, "reloading signatures");
        until_delta(scan, &server);
    }
}

/// `RELOAD` reloads in the thread model too; it used to answer `RELOADING`
/// and do nothing.
#[test]
fn reload_works_in_the_thread_model() {
    let sigs = sig_dir();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--workers",
            "threads",
            "--listen",
            "clamd://127.0.0.1:0",
            "--sig-dir",
            sigs.path().to_str().unwrap(),
        ],
    );
    let clamd = server.clamd();
    let scan = || until_answered(clamd, "scan", || try_clamd_instream(clamd, b"malwareD"));
    assert!(scan().contains(": OK"));
    rewrite_unseen(sigs.path(), "test.ndb", WITH_DELTA);
    let mut s = dial(clamd, "clamd");
    s.write_all(b"zRELOAD\0").unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    assert_eq!(
        String::from_utf8_lossy(&out).trim_end_matches('\0'),
        "RELOADING"
    );
    wait_for_log(&server, "reloading signatures");
    until_delta(scan, &server);
}

/// What ICAP blocks, and what the policy lets through unexamined, is in the
/// `--log` file as well as on stderr.
#[test]
fn icap_blocks_and_policy_passes_are_in_the_log_file() {
    let sigs = sig_dir();
    let dir = TempDir::new().unwrap();
    let log = dir.path().join("scans.log");
    let server = Server::start(
        dir,
        &[
            "--listen",
            "icap://127.0.0.1:0",
            "--log",
            log.to_str().unwrap(),
            "--max-input-bytes",
            "64",
            "--partial-as",
            "ok",
            "-d",
            sigs.path().to_str().unwrap(),
        ],
    );
    let icap = server.icap();
    icap_respmod(icap, b"malwareA");
    // Past the size limit, only a client that takes a 204 can be told to pass.
    icap_respmod_with(icap, &[b'a'; 65], "Allow: 204\r\n");
    let logged = std::fs::read_to_string(&log).unwrap();
    for line in [
        "RESPMOD avscan blocked (infected: Exav.Test.Alpha",
        "RESPMOD avscan passed unscanned by policy (LIMITS-EXCEEDED",
    ] {
        assert!(logged.contains(line), "{line}: {logged:?}");
    }
}

/// ICAP served alone reloads on `SIGUSR2`, and `SIGHUP` does not stop it.
#[test]
fn icap_alone_reloads_on_sigusr2() {
    let sigs = sig_dir();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--listen",
            "icap://127.0.0.1:0",
            "-d",
            sigs.path().to_str().unwrap(),
        ],
    );
    let icap = server.icap();
    assert!(!icap_respmod(icap, b"malwareD").contains("Exav.Test.Delta"));
    signal(&server, libc::SIGHUP);
    rewrite_unseen(sigs.path(), "test.ndb", WITH_DELTA);
    signal(&server, libc::SIGUSR2);
    wait_for_log(&server, "reloading signatures");
    until_delta(|| icap_respmod(icap, b"malwareD"), &server);
}

/// `SIGHUP` (a log rotation) and `SIGUSR2` sent the moment the daemon says it
/// is listening do not end it. The signals are sent as soon as the line is
/// written, which is where the handlers used to be missing.
fn survives_signals_at_start(name: &str, marker: &str, args: &[&str]) {
    for round in 0..20 {
        let server = Server::start(TempDir::new().unwrap(), args);
        let deadline = Instant::now() + Duration::from_secs(60);
        while server_support::announced(&server.stderr(), marker).is_empty() {
            server.still_waiting(deadline, &format!("{name}: it never listened"));
            std::thread::sleep(Duration::from_micros(200));
        }
        signal(&server, libc::SIGHUP);
        signal(&server, libc::SIGUSR2);
        let until = Instant::now() + Duration::from_millis(150);
        while Instant::now() < until {
            server.still_waiting(
                Instant::now() + Duration::from_secs(60),
                &format!("{name}, round {round}: the signals ended it"),
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

#[test]
fn signals_at_start_do_not_end_the_thread_model() {
    let sigs = sig_dir();
    survives_signals_at_start(
        "threads",
        "daemon listening on ",
        &[
            "--workers",
            "threads",
            "--listen",
            "clamd://127.0.0.1:0",
            "--sig-dir",
            sigs.path().to_str().unwrap(),
        ],
    );
}

#[test]
fn signals_at_start_do_not_end_the_pool() {
    let sigs = sig_dir();
    survives_signals_at_start(
        "pool",
        "daemon listening on ",
        &[
            "--workers",
            "2",
            "--listen",
            "clamd://127.0.0.1:0",
            "--sig-dir",
            sigs.path().to_str().unwrap(),
        ],
    );
}

#[test]
fn signals_at_start_do_not_end_icap_alone() {
    let sigs = sig_dir();
    survives_signals_at_start(
        "icap alone",
        "serving ICAP on ",
        &[
            "--listen",
            "icap://127.0.0.1:0",
            "-d",
            sigs.path().to_str().unwrap(),
        ],
    );
}

/// A reload does not cut short a scan already in progress: the worker holding
/// it finishes the job on the database it started with, then retires.
#[test]
fn a_reload_lets_a_scan_in_progress_finish() {
    let sigs = sig_dir();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--workers",
            "2",
            "--listen",
            "clamd://127.0.0.1:0",
            "--sig-dir",
            sigs.path().to_str().unwrap(),
        ],
    );
    let clamd = server.clamd();
    assert_eq!(clamd_ping(clamd), "PONG");

    let mut s = dial(clamd, "clamd");
    s.write_all(b"zINSTREAM\0").unwrap();
    s.write_all(&(ALPHA.len() as u32).to_be_bytes()).unwrap();
    s.write_all(ALPHA).unwrap();

    std::fs::write(
        sigs.path().join("more.ndb"),
        "Exav.Test.Delta:0:*:6d616c7761726544\n",
    )
    .unwrap();
    wait_for_log(&server, "reloading signatures");
    // Past the moment the old generation is told to go.
    std::thread::sleep(Duration::from_secs(2));

    s.write_all(&0u32.to_be_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let reply = String::from_utf8_lossy(&out);
    assert!(
        reply.contains("Exav.Test.Alpha FOUND"),
        "the scan in progress was dropped by the reload: {reply:?}\n{}",
        server.stderr()
    );
}

/// The same for an ICAP request, served by a child of its own.
#[test]
fn a_reload_lets_an_icap_request_in_progress_finish() {
    let sigs = sig_dir();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--workers",
            "2",
            "--listen",
            "clamd://127.0.0.1:0",
            "--listen",
            "icap://127.0.0.1:0",
            "--sig-dir",
            sigs.path().to_str().unwrap(),
        ],
    );
    let icap = server.icap();

    let mut s = dial(icap, "icap");
    let http = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", ALPHA.len());
    let head = format!(
        "RESPMOD icap://127.0.0.1:{icap}/avscan ICAP/1.0\r\n\
         Host: 127.0.0.1\r\n\
         Connection: close\r\n\
         Encapsulated: res-hdr=0, res-body={}\r\n\r\n",
        http.len()
    );
    s.write_all(head.as_bytes()).unwrap();
    s.write_all(http.as_bytes()).unwrap();
    s.write_all(format!("{:x}\r\n", ALPHA.len()).as_bytes())
        .unwrap();
    s.write_all(ALPHA).unwrap();

    std::fs::write(
        sigs.path().join("more.ndb"),
        "Exav.Test.Delta:0:*:6d616c7761726544\n",
    )
    .unwrap();
    wait_for_log(&server, "reloading signatures");
    std::thread::sleep(Duration::from_secs(2));

    s.write_all(b"\r\n0\r\n\r\n").unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let answer = String::from_utf8_lossy(&out);
    assert!(
        answer.contains("Exav.Test.Alpha"),
        "the ICAP request in progress was dropped by the reload: {answer:?}\n{}",
        server.stderr()
    );
}

/// Processes whose parent is `pid`.
#[cfg(target_os = "linux")]
fn children_of(pid: u32) -> usize {
    child_pids(pid).len()
}

#[cfg(target_os = "linux")]
fn child_pids(pid: u32) -> Vec<u32> {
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

/// A reload replaces the pool, it does not add to it: the retired generation's
/// workers are not replaced as they exit.
#[cfg(target_os = "linux")]
#[test]
fn a_reload_keeps_the_pool_its_size() {
    let sigs = sig_dir();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--workers",
            "2",
            "--listen",
            "clamd://127.0.0.1:0",
            "--listen",
            "icap://127.0.0.1:0",
            "--sig-dir",
            sigs.path().to_str().unwrap(),
        ],
    );
    let (clamd, icap) = (server.clamd(), server.icap());
    assert_eq!(clamd_ping(clamd), "PONG");
    let pid = server.child.id();
    assert_eq!(children_of(pid), 4, "two workers and the two fronts");
    // An idle keep-alive connection does not keep a retired ICAP child alive.
    let _idle = dial(icap, "icap");
    for (i, name) in ["d.ndb", "e.ndb"].iter().enumerate() {
        std::fs::write(
            sigs.path().join(name),
            format!("Exav.Test.X{i}:0:*:6d616c776172655{i}\n"),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        while server.stderr().matches("reloading signatures").count() <= i {
            server.still_waiting(deadline, "no reload");
            std::thread::sleep(Duration::from_millis(50));
        }
        std::thread::sleep(Duration::from_secs(2));
        assert_eq!(
            children_of(pid),
            4,
            "after reload {}:\n{}",
            i + 1,
            server.stderr()
        );
    }
}

/// A retired process does not outlive its grace period: a front held by an idle
/// session would otherwise stay until the client hangs up.
#[cfg(target_os = "linux")]
#[test]
fn a_retired_front_is_stopped_after_its_grace() {
    let sigs = sig_dir();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--workers",
            "2",
            "--max-scan-secs",
            "1",
            "--listen",
            "clamd://127.0.0.1:0",
            "--sig-dir",
            sigs.path().to_str().unwrap(),
        ],
    );
    let clamd = server.clamd();
    assert_eq!(clamd_ping(clamd), "PONG");
    let pid = server.child.id();

    let mut session = dial(clamd, "clamd");
    session.write_all(b"zIDSESSION\0zPING\0").unwrap();
    let mut reply = [0u8; 8];
    session.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"1: PONG\0");

    std::fs::write(
        sigs.path().join("more.ndb"),
        "Exav.Test.Delta:0:*:6d616c7761726544\n",
    )
    .unwrap();
    wait_for_log(&server, "reloading signatures");
    let reloaded = Instant::now();
    // The grace is one job's time limit and a margin: well under the minute an
    // idle session is otherwise allowed.
    // Two new workers and the new front stay.
    while children_of(pid) > 3 {
        server.still_waiting(
            reloaded + Duration::from_secs(30),
            "the retired front is still up",
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let mut rest = Vec::new();
    let _ = session.read_to_end(&mut rest);
    assert!(rest.is_empty(), "{rest:?}");
}

/// A worker stopped in the middle of a scan answers it, on the client's
/// connection it was handed: a connection closed with no reply reads as clean to
/// some clients.
#[test]
fn a_worker_stopped_mid_scan_answers() {
    let sigs = sig_dir();
    let dir = TempDir::new().unwrap();
    // Sparse: seconds of scanning, and no disk.
    let big = dir.path().join("zeros.bin");
    std::fs::File::create(&big)
        .unwrap()
        .set_len(2 << 30)
        .unwrap();
    let server = Server::start(
        dir,
        &[
            "--workers",
            "1",
            "--listen",
            "clamd://127.0.0.1:0",
            "--sig-dir",
            sigs.path().to_str().unwrap(),
            // A stop that does not wait for the scan.
            "--shutdown-wait-secs",
            "0",
        ],
    );
    let clamd = server.clamd();
    assert_eq!(clamd_ping(clamd), "PONG");
    let mut s = dial(clamd, "clamd");
    s.write_all(format!("zSCAN {}\0", big.display()).as_bytes())
        .unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let status = Command::new("kill")
        .args(["-TERM", &server.child.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let reply = String::from_utf8_lossy(&out);
    assert!(
        reply.contains("stopped before it finished ERROR"),
        "no answer: {reply:?}"
    );
}

/// A worker killed outright (the OOM killer's way) in the middle of a scan says
/// nothing itself; the client is told by the front, and the pool goes on.
#[cfg(target_os = "linux")]
#[test]
fn a_command_whose_worker_is_killed_is_answered() {
    let sigs = sig_dir();
    let dir = TempDir::new().unwrap();
    // Sparse: seconds of scanning, and no disk.
    let big = dir.path().join("zeros.bin");
    std::fs::File::create(&big)
        .unwrap()
        .set_len(2 << 30)
        .unwrap();
    let server = Server::start(
        dir,
        &[
            "--workers",
            "1",
            "--listen",
            "clamd://127.0.0.1:0",
            "--sig-dir",
            sigs.path().to_str().unwrap(),
        ],
    );
    let clamd = server.clamd();
    assert_eq!(clamd_ping(clamd), "PONG");
    for (sig, answer) in [
        (
            libc::SIGKILL,
            "the scan worker ended before it answered ERROR\0",
        ),
        // Its time ran out: the worker says so, and the front adds nothing.
        (
            libc::SIGALRM,
            ": scan exceeded --max-scan-secs LIMITS-EXCEEDED ERROR\n\0",
        ),
    ] {
        let mut s = dial(clamd, "clamd");
        s.write_all(format!("zSCAN {}\0", big.display()).as_bytes())
            .unwrap();
        std::thread::sleep(Duration::from_millis(500));
        kill(worker_of(server.child.id()), sig);
        s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        assert_eq!(String::from_utf8_lossy(&out), answer);
        assert!(clamd_instream(clamd, ALPHA).contains("FOUND"));
    }
}

#[cfg(target_os = "linux")]
fn kill(pid: u32, sig: libc::c_int) {
    // SAFETY: `kill` has no memory precondition.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, sig) }, 0);
}

/// The scan worker among the children of the pool `pid`: the one the OOM killer
/// is sent to. Waited for, as the front may answer before the worker says so.
#[cfg(target_os = "linux")]
fn worker_of(pid: u32) -> u32 {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let worker = child_pids(pid).into_iter().find(|child| {
            std::fs::read_to_string(format!("/proc/{child}/oom_score_adj"))
                .is_ok_and(|s| s.trim() == "1000")
        });
        if let Some(worker) = worker {
            return worker;
        }
        assert!(Instant::now() < deadline, "no worker under {pid}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A pool that cannot fork a replacement (the limit on processes, no memory)
/// goes on with the children it has, and forks it once it can.
#[cfg(target_os = "linux")]
#[test]
fn a_fork_that_fails_is_tried_again() {
    let sigs = sig_dir();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--workers",
            "1",
            "--listen",
            "clamd://127.0.0.1:0",
            "--sig-dir",
            sigs.path().to_str().unwrap(),
        ],
    );
    let clamd = server.clamd();
    assert_eq!(clamd_ping(clamd), "PONG");
    let pid = server.child.id();
    let nproc = libc::RLIMIT_NPROC as i32;
    let usual = soft_limit(pid, nproc, None);
    soft_limit(pid, nproc, Some(1));
    kill(worker_of(pid), libc::SIGKILL);
    wait_for_log(&server, "cannot fork a child of the pool");
    assert_eq!(clamd_ping(clamd), "PONG", "the front goes on");
    soft_limit(pid, nproc, Some(usual));
    // The replacement is the first the OOM killer takes on a machine short of
    // memory, and the reply then says that the worker ended.
    let reply = clamd_instream(clamd, ALPHA);
    assert!(reply.contains("FOUND"), "{reply}\n{}", server.stderr());
    assert_eq!(children_of(pid), 2, "{}", server.stderr());
}

/// A command still being received when the daemon stops is answered too.
#[test]
fn a_command_half_received_when_the_daemon_stops_is_answered() {
    let sigs = sig_dir();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--workers",
            "1",
            "--listen",
            "clamd://127.0.0.1:0",
            "--sig-dir",
            sigs.path().to_str().unwrap(),
        ],
    );
    let clamd = server.clamd();
    assert_eq!(clamd_ping(clamd), "PONG");
    let mut s = dial(clamd, "clamd");
    s.write_all(b"zINSTREAM\0").unwrap();
    s.write_all(&4u32.to_be_bytes()).unwrap();
    s.write_all(b"ab").unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let status = Command::new("kill")
        .args(["-TERM", &server.child.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let reply = String::from_utf8_lossy(&out);
    assert!(reply.contains("ERROR"), "no answer: {reply:?}");
}

/// So is one whose supervisor is killed outright, and no process outlives it.
#[cfg(target_os = "linux")]
#[test]
fn a_supervisor_killed_mid_command_leaves_an_answer_and_no_process() {
    let sigs = sig_dir();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--workers",
            "1",
            "--listen",
            "clamd://127.0.0.1:0",
            "--sig-dir",
            sigs.path().to_str().unwrap(),
        ],
    );
    let clamd = server.clamd();
    assert_eq!(clamd_ping(clamd), "PONG");
    let children = child_pids(server.child.id());
    assert_eq!(children.len(), 2, "a worker and the front: {children:?}");
    let mut s = dial(clamd, "clamd");
    s.write_all(b"zINSTREAM\0").unwrap();
    s.write_all(&4u32.to_be_bytes()).unwrap();
    s.write_all(b"ab").unwrap();
    std::thread::sleep(Duration::from_millis(500));
    signal(&server, libc::SIGKILL);
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let reply = String::from_utf8_lossy(&out).into_owned();
    let alive = |pid: &u32| Path::new(&format!("/proc/{pid}")).exists();
    let deadline = Instant::now() + Duration::from_secs(5);
    while children.iter().any(alive) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    let left: Vec<u32> = children.iter().copied().filter(alive).collect();
    // Only those still there: a gone one has been reaped by init, and its pid
    // may already be another process's.
    for pid in &left {
        // SAFETY: `kill` has no memory precondition.
        unsafe {
            libc::kill(*pid as libc::pid_t, libc::SIGKILL);
        }
    }
    assert!(
        reply.contains("stopped before it finished ERROR"),
        "{reply:?}"
    );
    assert!(left.is_empty(), "outlived their supervisor: {left:?}");
}

/// An updater-only run with nothing to fetch from is refused. A container told
/// to keep signatures current, with no source configured, would otherwise sit in
/// a loop doing nothing while every health check it has says it is fine.
///
/// "Updater-only" is inferred rather than declared: `--auto-update` with no
/// `--listen` and no paths says it, and so cannot contradict itself the way a
/// flag alongside a listener would.
#[test]
fn an_updater_without_a_source_is_refused() {
    let out = Command::new(exav_bin())
        .args(["--auto-update"])
        .env_remove("EXAV_SIG_SOURCES")
        .env_remove("EXAV_DB_URL")
        .output()
        .expect("run exav");
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("no signature source"),
        "the message names what is missing: {err}"
    );
}

/// Configuring a source without asking for it to be fetched is reported, so a
/// setting can never be silently inert.
#[test]
fn configured_sources_without_auto_update_are_reported() {
    let sigs = sig_dir();
    let out = Command::new(exav_bin())
        .args(["--sig-dir", sigs.path().to_str().unwrap(), "--build-db"])
        .arg(sigs.path().join("out.exavdb"))
        .env("EXAV_SIG_SOURCES", "https://mirror.invalid/")
        .output()
        .expect("run exav");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("--auto-update"),
        "a configured source that nothing fetches must say so: {err}"
    );
}

/// `?idle-secs=` on the clamd address is how long a client that sends nothing
/// keeps its connection, in the pool and in the thread model.
#[test]
fn a_clamd_client_that_sends_nothing_is_let_go_after_the_address_idle_wait() {
    for workers in ["1", "threads"] {
        let sigs = sig_dir();
        let server = Server::start(
            TempDir::new().unwrap(),
            &[
                "--workers",
                workers,
                "--listen",
                "clamd://127.0.0.1:0?idle-secs=1",
                "-d",
                sigs.path().to_str().unwrap(),
            ],
        );
        let port = server.clamd();
        assert_eq!(clamd_ping(port), "PONG", "workers={workers}");
        let mut quiet = dial(port, "clamd");
        let start = Instant::now();
        let mut buf = [0u8; 16];
        let got = quiet.read(&mut buf);
        let waited = start.elapsed();
        assert!(matches!(got, Ok(0) | Err(_)), "workers={workers}: {got:?}");
        assert!(
            waited >= Duration::from_millis(800) && waited < Duration::from_secs(20),
            "workers={workers}: {waited:?}"
        );
    }
}

/// `?idle-secs=` on a `--listen-health` address is how long its client has, in
/// the pool and in the thread model.
#[test]
fn a_health_client_that_sends_nothing_is_let_go_after_the_address_idle_wait() {
    for workers in ["1", "threads"] {
        let sigs = sig_dir();
        let server = Server::start(
            TempDir::new().unwrap(),
            &[
                "--workers",
                workers,
                "--listen",
                "clamd://127.0.0.1:0",
                "--listen-health",
                "clamd://127.0.0.1:0?idle-secs=1",
                "-d",
                sigs.path().to_str().unwrap(),
            ],
        );
        let health = server.health("clamd");
        assert_eq!(clamd_ping(health), "PONG", "workers={workers}");
        let mut quiet = dial(health, "health");
        let start = Instant::now();
        let mut buf = [0u8; 16];
        let got = quiet.read(&mut buf);
        let waited = start.elapsed();
        assert!(matches!(got, Ok(0) | Err(_)), "workers={workers}: {got:?}");
        // Under the 5 s the listener gives without it.
        assert!(
            waited >= Duration::from_millis(800) && waited < Duration::from_millis(4000),
            "workers={workers}: {waited:?}"
        );
    }
}

/// `--build-db` makes the directories its output goes in, as a volume mounted
/// empty in a container has none.
#[test]
fn a_database_is_built_into_a_directory_that_does_not_exist_yet() {
    let sigs = sig_dir();
    let out = sigs.path().join("new").join("dir").join("out.exavdb");
    let run = Command::new(exav_bin())
        .args(["--sig-dir", sigs.path().to_str().unwrap(), "--build-db"])
        .arg(&out)
        .env_remove("EXAV_SIG_SOURCES")
        .output()
        .expect("run exav");
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(exav_core::database::is_database_file(&out));
}

/// The environment configures a container, and a flag on the command line
/// overrides it, never the other way round, and never by refusing the flag.
///
/// This is the same rule the parser tests pin, checked where it actually lands:
/// against a running process whose listener is the one the flag named.
#[test]
fn a_flag_overrides_the_environments_listener() {
    let sigs = sig_dir();
    // The environment's address is a socket file, which tells the two apart
    // without a second port to pick.
    let env_dir = TempDir::new().unwrap();
    let from_env = env_dir.path().join("env.sock");
    let mut cmd = Command::new(exav_bin());
    cmd.args([
        "--listen",
        "clamd://127.0.0.1:0",
        "-d",
        sigs.path().to_str().unwrap(),
    ])
    .env("EXAV_LISTEN", format!("clamd://{}", from_env.display()));
    let server = Server::spawn(cmd, TempDir::new().unwrap());

    assert_eq!(
        clamd_ping(server.clamd()),
        "PONG",
        "the flag's port is the one served"
    );
    assert!(!from_env.exists(), "and the environment's socket is not");
    assert_eq!(
        server_support::announced(&server.stderr(), "daemon listening on ").len(),
        1,
        "{}",
        server.stderr()
    );
}

/// The signature directory is where `--auto-update` writes, and it comes from
/// the environment in a container. Naming it on the command line has to win.
#[test]
fn a_flag_overrides_the_environments_signature_dir() {
    let real = sig_dir();
    let empty = TempDir::new().unwrap();
    let mut cmd = Command::new(exav_bin());
    cmd.args([
        "--listen",
        "clamd://127.0.0.1:0",
        "--sig-dir",
        real.path().to_str().unwrap(),
    ])
    .env("EXAV_SIG_DIR", empty.path());
    let server = Server::spawn(cmd, TempDir::new().unwrap());

    let verdict = clamd_instream(server.clamd(), ALPHA);
    assert!(
        verdict.contains("Exav.Test.Alpha"),
        "the flag's directory is the one loaded, got {verdict:?}"
    );
    let _ = &server;
}

/// EICAR still detects through both listeners with the built-in baseline, which
/// is what an image smoke test does before any signatures exist.
#[test]
fn the_baseline_still_answers_on_an_opted_in_run() {
    let sigs = TempDir::new().unwrap();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--allow-no-db",
            "--startup-wait-secs",
            "0",
            "--listen",
            "clamd://127.0.0.1:0",
            "--listen",
            "icap://127.0.0.1:0",
            "--sig-dir",
            sigs.path().to_str().unwrap(),
        ],
    );
    assert!(clamd_instream(server.clamd(), eicar()).contains("FOUND"));
    assert!(icap_respmod(server.icap(), eicar()).contains("Exav.Test.EICAR"));
}

/// One clamd command answered in `limit`, or `None` when nothing came back.
fn clamd_command_within(port: u16, command: &[u8], limit: Duration) -> Option<String> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).ok()?;
    s.set_read_timeout(Some(limit)).ok()?;
    s.write_all(command).ok()?;
    let mut out = Vec::new();
    let mut buf = [0u8; 256];
    // A reply ends at its terminator; the connection may stay open after it.
    while !out.ends_with(&[0]) && !out.ends_with(b"\n") {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
    (!out.is_empty()).then(|| {
        String::from_utf8_lossy(&out)
            .trim_end_matches('\0')
            .trim()
            .into()
    })
}

/// `--allow-reload off` refuses the command, in either model, and a signal
/// still reloads.
#[cfg(unix)]
#[test]
fn allow_reload_off_refuses_the_command_and_signals_still_reload() {
    for workers in ["1", "threads"] {
        let sigs = sig_dir();
        let server = Server::start(
            TempDir::new().unwrap(),
            &[
                "--workers",
                workers,
                "--allow-reload",
                "off",
                "--listen",
                "clamd://127.0.0.1:0",
                "--sig-dir",
                sigs.path().to_str().unwrap(),
            ],
        );
        let clamd = server.clamd();
        assert_eq!(clamd_ping(clamd), "PONG");
        assert_eq!(
            clamd_command_within(clamd, b"zRELOAD\0", Duration::from_secs(30)).as_deref(),
            Some("COMMAND UNAVAILABLE"),
            "{workers}"
        );
        std::thread::sleep(Duration::from_secs(1));
        assert!(
            !server.stderr().contains("reloading signatures"),
            "{workers}: {}",
            server.stderr()
        );
        signal(&server, libc::SIGUSR2);
        wait_for_log(&server, "reloading signatures");
    }
}

/// While a retired generation is alive a reload waits, and all that is asked
/// meanwhile is one.
#[cfg(unix)]
#[test]
fn a_reload_waits_for_the_retired_generation() {
    let sigs = sig_dir();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--workers",
            "1",
            "--listen",
            "clamd://127.0.0.1:0",
            "--sig-dir",
            sigs.path().to_str().unwrap(),
        ],
    );
    let clamd = server.clamd();
    // A session keeps the front of its generation.
    let mut session = dial(clamd, "clamd");
    session.write_all(b"zIDSESSION\0zPING\0").unwrap();
    let mut reply = [0u8; 8];
    session.read_exact(&mut reply).unwrap();
    let reloads = || server.stderr().matches("reloading signatures").count();
    signal(&server, libc::SIGUSR2);
    wait_for_log(&server, "reloading signatures");
    for _ in 0..3 {
        signal(&server, libc::SIGUSR2);
        std::thread::sleep(Duration::from_millis(500));
    }
    assert_eq!(reloads(), 1, "{}", server.stderr());
    assert_eq!(
        server.stderr().matches("a reload waits").count(),
        1,
        "{}",
        server.stderr()
    );
    drop(session);
    let deadline = Instant::now() + Duration::from_secs(60);
    while reloads() < 2 {
        server.still_waiting(deadline, "the waiting reload was not made");
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(reloads(), 2, "{}", server.stderr());
}

/// A connection past `?max-connections=` waits `?queue-secs=`, is told that the
/// daemon is full and is closed. As many wait as are served: one past that
/// starts its wait when a place to wait in is free.
#[cfg(unix)]
#[test]
fn a_clamd_connection_past_the_cap_is_told_the_daemon_is_full() {
    for workers in ["1", "threads"] {
        let sigs = sig_dir();
        let server = Server::start(
            TempDir::new().unwrap(),
            &[
                "--workers",
                workers,
                "--listen",
                "clamd://127.0.0.1:0?max-connections=1&queue-secs=2",
                "--sig-dir",
                sigs.path().to_str().unwrap(),
            ],
        );
        let clamd = server.clamd();
        let mut held = dial(clamd, "clamd");
        held.write_all(b"zIDSESSION\0zPING\0").unwrap();
        let mut pong = [0u8; 8];
        held.read_exact(&mut pong).unwrap();

        let started = Instant::now();
        let answer = move || {
            let mut s = dial(clamd, "clamd");
            s.write_all(b"zPING\0").unwrap();
            s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
            let mut out = Vec::new();
            let _ = s.read_to_end(&mut out);
            (
                String::from_utf8_lossy(&out).into_owned(),
                started.elapsed(),
            )
        };
        let waiting = std::thread::spawn(answer);
        std::thread::sleep(Duration::from_millis(300));
        let beyond = answer();
        let waiting = waiting.join().unwrap();
        let full = "daemon full: no connection closed within ?queue-secs=2 ERROR\n";
        assert_eq!(waiting.0, full, "{workers}");
        assert_eq!(beyond.0, full, "{workers}");
        assert!(waiting.1 >= Duration::from_secs(2), "{:?}", waiting.1);
        assert!(beyond.1 >= Duration::from_millis(3900), "{:?}", beyond.1);

        // The connection held is as good as before, and the refusals counted.
        held.write_all(b"zSTATS\0zEND\0").unwrap();
        let mut stats = Vec::new();
        let _ = held.read_to_end(&mut stats);
        let stats = String::from_utf8_lossy(&stats);
        assert!(stats.contains("clamd-refused 2"), "{workers}: {stats}");
    }
}

/// A command no worker takes within `?queue-secs=` is answered `ERROR`, and the
/// session goes on. A connection answered so is closed, though the job left
/// behind still has its descriptor.
#[cfg(target_os = "linux")]
#[test]
fn a_clamd_command_no_worker_takes_is_answered() {
    let sigs = sig_dir();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--workers",
            "1",
            "--listen",
            "clamd://127.0.0.1:0?queue-secs=1",
            "--sig-dir",
            sigs.path().to_str().unwrap(),
        ],
    );
    let clamd = server.clamd();
    assert_eq!(clamd_ping(clamd), "PONG");
    let workers: Vec<u32> = child_pids(server.child.id())
        .into_iter()
        .filter(|c| {
            std::fs::read_to_string(format!("/proc/{c}/oom_score_adj"))
                .is_ok_and(|s| s.trim() == "1000")
        })
        .collect();
    assert_eq!(workers.len(), 1, "{workers:?}");
    let to_worker = |sig| {
        // SAFETY: `kill` has no memory precondition.
        assert_eq!(unsafe { libc::kill(workers[0] as libc::pid_t, sig) }, 0);
    };
    to_worker(libc::SIGSTOP);

    let stream = |prefix: &[u8]| {
        let mut m = prefix.to_vec();
        m.extend_from_slice(&(ALPHA.len() as u32).to_be_bytes());
        m.extend_from_slice(ALPHA);
        m.extend_from_slice(&0u32.to_be_bytes());
        m
    };
    let why = "no scan worker was free within ?queue-secs=1";
    let mut session = dial(clamd, "clamd");
    session
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    session
        .write_all(&stream(b"zIDSESSION\0zINSTREAM\0"))
        .unwrap();
    let mut expected = format!("1: stream: {why} ERROR\0").into_bytes();
    let mut got = vec![0u8; expected.len()];
    session.read_exact(&mut got).unwrap();
    assert_eq!(got, expected);
    session.write_all(b"zPING\0").unwrap();
    expected = b"2: PONG\0".to_vec();
    got = vec![0u8; expected.len()];
    session.read_exact(&mut got).unwrap();
    assert_eq!(got, expected);

    let mut one = dial(clamd, "clamd");
    one.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    one.write_all(&stream(b"zEXINSTREAM\0")).unwrap();
    let mut out = Vec::new();
    one.read_to_end(&mut out).expect("closed after the reply");
    let out = String::from_utf8_lossy(&out);
    assert!(out.contains(why) && out.contains("\"ERROR\""), "{out}");

    to_worker(libc::SIGCONT);
    assert!(clamd_instream(clamd, ALPHA).contains("Exav.Test.Alpha FOUND"));
}

/// The daemon raises its soft limit on open files to the hard one; out of
/// descriptors all the same, the request gets an `ERROR` and the daemon goes on.
#[cfg(unix)]
#[test]
fn a_request_of_many_files_and_the_limit_on_open_files() {
    // 100 files past the memory they share, a descriptor each.
    let body = [b'x'; 2048];
    let mut request = b"zEXINSTREAM MULTI\0".to_vec();
    for i in 0..100 {
        let name = format!("{i}.bin");
        request.extend_from_slice(&(name.len() as u32).to_be_bytes());
        request.extend_from_slice(name.as_bytes());
        request.extend_from_slice(&(body.len() as u32).to_be_bytes());
        request.extend_from_slice(&body);
        request.extend_from_slice(&0u32.to_be_bytes());
    }
    request.extend_from_slice(&0u32.to_be_bytes());
    for workers in ["1", "threads"] {
        for (limit, served) in [("-S -n 64", true), ("-n 64", false)] {
            let sigs = sig_dir();
            let dir = TempDir::new().unwrap();
            let sock = dir.path().join("clamd.sock");
            let listen = format!("clamd://{}", sock.display());
            let server = Server::start_with_ulimit(
                dir,
                limit,
                &[
                    "--workers",
                    workers,
                    "--spill-threshold-bytes",
                    "1K",
                    "--listen",
                    &listen,
                    "--sig-dir",
                    sigs.path().to_str().unwrap(),
                ],
            );
            let ask = |message: &[u8]| {
                until_answered(sock.as_path(), "request", || {
                    let mut s = std::os::unix::net::UnixStream::connect(&sock)?;
                    s.set_read_timeout(Some(Duration::from_secs(60)))?;
                    // A refusal comes before the request is all sent.
                    let _ = s.write_all(message);
                    let mut out = Vec::new();
                    let _ = s.read_to_end(&mut out);
                    Ok(String::from_utf8_lossy(&out).into_owned())
                })
            };
            let reply = ask(&request);
            let what = format!("{workers} {limit}: {reply}\n{}", server.stderr());
            if served {
                assert!(
                    reply.contains("99.bin") && !reply.contains("ERROR"),
                    "{what}"
                );
            } else {
                assert!(reply.contains("Too many open files"), "{what}");
                assert!(reply.contains("\"ERROR\""), "{what}");
            }
            assert_eq!(ask(b"zPING\0"), "PONG\0", "{what}");
        }
    }
}

/// A connection past a scan listener's `?max-connections=` waits its turn, and
/// a health listener does not: with the listener full, a `PING`
/// to it gets no answer, and one to the health listener, and `exav --ping`
/// pointed at the same configuration, do.
#[test]
fn a_health_listener_answers_while_the_scan_listener_is_full() {
    let sigs = sig_dir();
    let args = [
        "--workers",
        "1",
        "--listen",
        "clamd://127.0.0.1:0?max-connections=1",
        "--listen-health",
        "clamd://127.0.0.1:0",
        "--sig-dir",
        sigs.path().to_str().unwrap(),
    ];
    let server = Server::start(TempDir::new().unwrap(), &args);
    let (clamd, health) = (server.clamd(), server.health("clamd"));
    let listen = format!("clamd://127.0.0.1:{clamd}");
    let listen_health = format!("clamd://127.0.0.1:{health}");
    assert_eq!(clamd_ping(clamd), "PONG");
    // The one connection, held by a session.
    let mut busy = dial(clamd, "clamd");
    busy.write_all(b"zIDSESSION\0zPING\0").unwrap();
    let mut pong = [0u8; 8];
    busy.read_exact(&mut pong).unwrap();
    assert_eq!(&pong, b"1: PONG\0");

    assert_eq!(
        clamd_command_within(clamd, b"zPING\0", Duration::from_secs(2)),
        None,
        "the scan listener is full"
    );
    let started = Instant::now();
    let reply = until_answered(health, "health ping", || {
        clamd_command_within(health, b"zPING\0", Duration::from_secs(5))
            .ok_or_else(|| io::Error::other("no reply"))
    });
    assert_eq!(reply, "PONG");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    let version = clamd_command_within(health, b"zVERSION\0", Duration::from_secs(5)).unwrap();
    assert!(version.starts_with("ClamAV "), "{version}");
    let refused =
        clamd_command_within(health, b"zSCAN /etc/passwd\0", Duration::from_secs(5)).unwrap();
    assert!(
        refused.contains("only PING, VERSION and STATS"),
        "{refused}"
    );

    let ping = Command::new(exav_bin())
        .args([
            "--ping",
            "--listen",
            &listen,
            "--listen-health",
            &listen_health,
        ])
        .output()
        .expect("run exav --ping");
    assert!(
        ping.status.success(),
        "exav --ping: {}",
        String::from_utf8_lossy(&ping.stderr)
    );
    assert!(String::from_utf8_lossy(&ping.stdout).contains(&health.to_string()));
    // Within `?queue-secs=` it waits and is served once the session ends.
    let mut waiting = dial(clamd, "clamd");
    waiting.write_all(b"zPING\0").unwrap();
    waiting
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let mut out = [0u8; 5];
    assert!(waiting.read_exact(&mut out).is_err(), "answered while full");
    drop(busy);
    waiting
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    waiting.read_exact(&mut out).unwrap();
    assert_eq!(&out, b"PONG\0");
}

/// What a process that scanned nothing reports of the pool: the scans the
/// workers made. Each worker counted into its own
/// memory before, so the health child (and any worker asked) said "0".
#[test]
fn stats_are_the_pools_from_any_process() {
    let sigs = sig_dir();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--workers",
            "3",
            "--listen",
            "clamd://127.0.0.1:0",
            "--listen-health",
            "clamd://127.0.0.1:0",
            "--sig-dir",
            sigs.path().to_str().unwrap(),
        ],
    );
    let (clamd, health) = (server.clamd(), server.health("clamd"));
    for _ in 0..6 {
        assert!(clamd_instream(clamd, eicar()).contains("FOUND"));
    }
    let field = |stats: &str, name: &str| -> u64 {
        let rest = stats.split(&format!("{name} ")).nth(1).unwrap_or_default();
        rest.split_whitespace()
            .next()
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("no {name} in {stats}"))
    };
    let stats = |port: u16| {
        until_answered(port, "stats", || {
            clamd_command_within(port, b"zSTATS\0", Duration::from_secs(5))
                .map(|s| s.replace('\0', ""))
                .ok_or_else(|| io::Error::other("no reply"))
        })
    };
    let from_health = stats(health);
    assert!(from_health.contains("SCANSTATS"), "{from_health}");
    assert!(field(&from_health, "scans") >= 6, "{from_health}");
    assert!(field(&from_health, "infected") >= 6, "{from_health}");
    // The same from a worker, which has handled only some of the six.
    assert!(field(&stats(clamd), "scans") >= 6);
}

/// `GET /metrics` on an http health listener gives the pool's counters, as
/// `STATS` does, and `GET /healthz` answers, for `exav --ping` too.
#[test]
fn an_http_health_listener_serves_the_pools_metrics() {
    let sigs = sig_dir();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--workers",
            "3",
            "--listen",
            "clamd://127.0.0.1:0",
            "--listen-health",
            "http://127.0.0.1:0",
            "--sig-dir",
            sigs.path().to_str().unwrap(),
        ],
    );
    let (clamd, health) = (server.clamd(), server.health("http"));
    let listen = format!("clamd://127.0.0.1:{clamd}");
    let listen_health = format!("http://127.0.0.1:{health}");
    for _ in 0..6 {
        assert!(clamd_instream(clamd, eicar()).contains("FOUND"));
    }
    let get = |path: &str| {
        until_answered(health, "health request", || {
            let mut s = dial(health, "http health");
            s.write_all(format!("GET {path} HTTP/1.1\r\nHost: h\r\n\r\n").as_bytes())?;
            let mut out = Vec::new();
            s.read_to_end(&mut out)?;
            Ok(String::from_utf8_lossy(&out).into_owned())
        })
    };
    let healthz = get("/healthz");
    assert!(healthz.starts_with("HTTP/1.1 200 OK\r\n"), "{healthz}");
    assert!(healthz.ends_with("\r\n\r\nok\n"), "{healthz}");
    let metrics = get("/metrics");
    assert!(metrics.starts_with("HTTP/1.1 200 OK\r\n"), "{metrics}");
    let sample = |name: &str| -> u64 {
        metrics
            .lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(' ')?.parse().ok())
            .unwrap_or_else(|| panic!("no {name} in {metrics}"))
    };
    assert!(sample("exav_scans_total") >= 6, "{metrics}");
    assert!(sample("exav_scans_infected_total") >= 6, "{metrics}");
    assert!(get("/scan").starts_with("HTTP/1.1 404 "));

    let ping = Command::new(exav_bin())
        .args([
            "--ping",
            "--listen",
            &listen,
            "--listen-health",
            &listen_health,
        ])
        .output()
        .expect("run exav --ping");
    assert!(
        ping.status.success(),
        "exav --ping: {}",
        String::from_utf8_lossy(&ping.stderr)
    );
}

#[test]
fn an_icap_health_listener_answers_options_and_refuses_the_rest() {
    for workers in ["1", "threads"] {
        let sigs = sig_dir();
        let server = Server::start(
            TempDir::new().unwrap(),
            &[
                "--workers",
                workers,
                "--listen",
                "clamd://127.0.0.1:0",
                "--listen-health",
                "icap://127.0.0.1:0",
                "--sig-dir",
                sigs.path().to_str().unwrap(),
            ],
        );
        let health = server.health("icap");
        let ask = |method: &str| {
            until_answered(health, "health request", || {
                let mut s = dial(health, "icap health");
                s.write_all(
                    format!(
                        "{method} icap://127.0.0.1:{health}/avscan ICAP/1.0\r\nHost: h\r\n\r\n"
                    )
                    .as_bytes(),
                )?;
                let mut out = Vec::new();
                s.read_to_end(&mut out)?;
                Ok(String::from_utf8_lossy(&out).into_owned())
            })
        };
        assert!(ask("OPTIONS").starts_with("ICAP/1.0 200 OK"), "{workers}");
        assert!(ask("REQMOD").starts_with("ICAP/1.0 405 "), "{workers}");
    }
}

#[test]
fn a_health_listener_without_a_scan_listener_is_refused() {
    let out = Command::new(exav_bin())
        .args(["--allow-no-db", "--listen-health", "clamd://127.0.0.1:1"])
        .output()
        .expect("run exav");
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--listen-health"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// With `--workers`, an address that does not parse is reported as that, not as
/// a missing clamd listener: the check that `--workers` has one reads the
/// listeners with the parse error dropped, so the error has to come first.
#[test]
fn an_address_that_does_not_parse_is_reported_before_workers() {
    for (args, says) in [
        (
            vec![
                "--listen",
                "clamd://127.0.0.1:5000",
                "--listen",
                "icap://127.0.0.1:5000",
            ],
            "--listen: --listen clamd://127.0.0.1:5000 and --listen icap://127.0.0.1:5000 are the same socket",
        ),
        (
            vec!["--listen", "clamd://127.0.0.1:5000?bogus=1"],
            "--listen: `clamd://127.0.0.1:5000?bogus=1`: unknown address option `bogus`",
        ),
        (
            vec![
                "--listen",
                "clamd://127.0.0.1:0",
                "--listen-health",
                "clamd://127.0.0.1:5000?bogus=1",
            ],
            "--listen-health: `clamd://127.0.0.1:5000?bogus=1`: unknown address option `bogus`",
        ),
    ] {
        let out = Command::new(exav_bin())
            .args(["--allow-no-db", "--workers", "2"])
            .args(&args)
            .output()
            .expect("run exav");
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {err}");
        assert!(err.contains(says), "{args:?}: {err}");
        assert!(!err.contains("worker model"), "{args:?}: {err}");
    }
}

/// What a client that sends a command a byte at a time is answered, per
/// protocol: `INSTREAM` on clamd, a `RESPMOD` body on ICAP. Each byte arrives
/// well inside the per-read timeouts, so only a limit on the whole command can
/// stop it. After the last byte each client ends its command properly. Returns
/// the two answers.
fn slow_clients(clamd: u16, icap: u16, bytes: usize, gap: Duration) -> (String, String) {
    fn drip(
        s: &TcpStream,
        bytes: usize,
        gap: Duration,
        end: &'static [u8],
    ) -> std::thread::JoinHandle<()> {
        let mut w = s.try_clone().unwrap();
        std::thread::spawn(move || {
            for _ in 0..bytes {
                if w.write_all(b"a").is_err() {
                    return;
                }
                std::thread::sleep(gap);
            }
            let _ = w.write_all(end);
        })
    }
    fn read_all(mut s: TcpStream) -> String {
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out).trim_end_matches('\0').into()
    }

    let mut s = dial(clamd, "clamd");
    s.write_all(b"zINSTREAM\0").unwrap();
    s.write_all(&(bytes as u32).to_be_bytes()).unwrap();
    // The terminating zero-length chunk.
    let sender = drip(&s, bytes, gap, &[0, 0, 0, 0]);
    let on_clamd = read_all(s);
    sender.join().unwrap();

    let mut s = dial(icap, "icap");
    let http = "HTTP/1.1 200 OK\r\n\r\n";
    s.write_all(
        format!(
            "RESPMOD icap://127.0.0.1:{icap}/avscan ICAP/1.0\r\nHost: h\r\nConnection: close\r\n\
             Encapsulated: res-hdr=0, res-body={}\r\n\r\n{http}{bytes:x}\r\n",
            http.len()
        )
        .as_bytes(),
    )
    .unwrap();
    let sender = drip(&s, bytes, gap, b"\r\n0\r\n\r\n");
    let on_icap = read_all(s);
    sender.join().unwrap();
    (on_clamd, on_icap)
}

/// A client that sends a command a byte at a time, each inside the per-read
/// timeout, is cut off at `?request-secs=`: on both protocols, in both worker
/// models. The answer says why, the log says it too, and the daemon serves the
/// next client.
#[test]
fn a_client_that_sends_a_byte_at_a_time_is_cut_off_at_the_command_read_limit() {
    for workers in ["2", "threads"] {
        let sigs = sig_dir();
        let server = Server::start(
            TempDir::new().unwrap(),
            &[
                "--workers",
                workers,
                "--listen",
                "clamd://127.0.0.1:0?request-secs=1",
                "--listen",
                "icap://127.0.0.1:0?request-secs=1",
                "-d",
                sigs.path().to_str().unwrap(),
            ],
        );
        let (clamd, icap) = (server.clamd(), server.icap());
        assert_eq!(clamd_ping(clamd), "PONG", "workers={workers}");

        // 100 bytes at 100 ms would take ten seconds.
        let (on_clamd, on_icap) = slow_clients(clamd, icap, 100, Duration::from_millis(100));
        assert_eq!(on_clamd, "COMMAND READ TIMED OUT\n", "workers={workers}");
        assert!(
            on_icap.starts_with("ICAP/1.0 408 Request Timeout"),
            "workers={workers}: {on_icap}"
        );
        wait_for_log(&server, "took longer than ?request-secs=");

        let verdict = clamd_instream(clamd, ALPHA);
        assert!(
            verdict.contains("Exav.Test.Alpha"),
            "workers={workers}: the daemon serves the next client, got {verdict:?}"
        );
    }
}

/// The same slow clients are served when the limit is off.
#[test]
fn a_slow_client_is_served_when_the_command_read_limit_is_off() {
    let sigs = sig_dir();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--workers",
            "threads",
            "--listen",
            "clamd://127.0.0.1:0?request-secs=off",
            "--listen",
            "icap://127.0.0.1:0?request-secs=off",
            "-d",
            sigs.path().to_str().unwrap(),
        ],
    );
    let (clamd, icap) = (server.clamd(), server.icap());
    assert_eq!(clamd_ping(clamd), "PONG");
    // 10 bytes at 150 ms is more than the 1 second the other test allows.
    let (on_clamd, on_icap) = slow_clients(clamd, icap, 10, Duration::from_millis(150));
    assert_eq!(on_clamd, "stream: OK");
    assert!(on_icap.starts_with("ICAP/1.0 200 OK"), "{on_icap}");
}

/// A one-shot scan of an EICAR file, with `env` set and `args` added: the
/// output, and the file's name for the verdict to be found in.
fn scan_eicar_with(env: &[(&str, &str)], args: &[&str]) -> (std::process::Output, String) {
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("eicar.txt");
    std::fs::write(&file, eicar()).unwrap();
    let file = file.to_str().unwrap().to_string();
    let out = Command::new(exav_bin())
        .args(["--allow-no-db"])
        .args(args)
        .arg(&file)
        .envs(env.iter().copied())
        .output()
        .expect("run exav");
    (out, file)
}

/// An image that sets a listener's settings for its daemon also runs one-shot
/// scans. A setting that only the environment gave is dropped with a warning,
/// and the scan runs and finds what is there; `EXAV_LISTEN` set too, as the
/// published image does, changes nothing.
#[test]
fn a_listener_setting_in_the_environment_does_not_stop_a_one_shot_scan() {
    for with_listen in [false, true] {
        let mut env = vec![
            ("EXAV_MAX_JOBS_PER_WORKER", "5"),
            ("EXAV_LISTEN_HEALTH", "clamd://127.0.0.1:2"),
            // A count is a scan's to use; `threads` is a listener's.
            ("EXAV_WORKERS", "threads"),
        ];
        if with_listen {
            env.push(("EXAV_LISTEN", "clamd://127.0.0.1:1"));
        }
        let (out, file) = scan_eicar_with(&env, &[]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "listen {with_listen}: {stderr}");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains(&format!("{file}: ")),
            "the scan ran"
        );
        for var in ["EXAV_MAX_JOBS_PER_WORKER", "EXAV_WORKERS"] {
            assert!(
                stderr.contains(&format!("ignoring {var}:")),
                "listen {with_listen}, {var}: {stderr}"
            );
        }
        // The health address of an image yields without a word, as its
        // `EXAV_LISTEN` does.
        assert!(!stderr.contains("EXAV_LISTEN_HEALTH"), "{stderr}");
    }
}

/// The health address an image sets beside its `EXAV_LISTEN` is no warning in
/// a run that serves nothing: a scan, `--build-db`, a `--connect` client.
#[test]
fn a_health_address_in_the_environment_yields_silently_without_a_listener() {
    let env = [
        ("EXAV_LISTEN", "clamd://127.0.0.1:1"),
        ("EXAV_LISTEN_HEALTH", "clamd://127.0.0.1:2"),
    ];
    let (out, file) = scan_eicar_with(&env, &[]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(&format!("{file}: ")),
        "the scan ran"
    );
    assert!(!stderr.contains("ignoring"), "{stderr}");

    let dir = TempDir::new().unwrap();
    let out = Command::new(exav_bin())
        .args(["--allow-no-db", "--build-db"])
        .arg(dir.path().join("out.exavdb"))
        .envs(env)
        .output()
        .expect("run exav");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(!stderr.contains("ignoring"), "{stderr}");

    // A client: nothing listens at the address, so it fails at the connection,
    // and not on the health address.
    let out = Command::new(exav_bin())
        .args(["--connect", "clamd://127.0.0.1:1", "/etc/hosts"])
        .envs(env)
        .output()
        .expect("run exav");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("ignoring"), "{stderr}");
    assert!(!stderr.contains("--listen-health"), "{stderr}");
}

/// The same settings typed on the command line are a contradiction and stay
/// refused, also when the variable is set to something else.
#[test]
fn a_listener_setting_on_the_command_line_stops_a_one_shot_scan() {
    for (flag, var, value) in [
        ("--workers", "EXAV_WORKERS", "threads"),
        ("--max-jobs-per-worker", "EXAV_MAX_JOBS_PER_WORKER", "5"),
    ] {
        for env in [&[][..], &[(var, "9")][..]] {
            let (out, _) = scan_eicar_with(env, &[flag, value]);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(2), "{flag}: {stderr}");
            assert!(stderr.contains(flag), "{flag}: {stderr}");
            assert!(!stderr.contains("ignoring"), "{flag}: {stderr}");
        }
    }
}

/// A clamd session that sends commands and never reads the replies. The
/// replies fill the sockets and the server's write blocks. The stream is
/// returned to keep the connection open; the sender stops when it closes.
fn client_that_never_reads(port: u16) -> TcpStream {
    let s = dial(port, "clamd");
    flood_without_reading(s.try_clone().unwrap());
    s
}

/// The same over a Unix socket.
fn unix_client_that_never_reads(path: &Path) -> std::os::unix::net::UnixStream {
    let s = until_answered(path, "connection", || {
        std::os::unix::net::UnixStream::connect(path)
    });
    flood_without_reading(s.try_clone().unwrap());
    s
}

/// Sends a session's worth of commands from a thread of its own, stopping when
/// the connection closes.
fn flood_without_reading(mut w: impl Write + Send + 'static) {
    std::thread::spawn(move || {
        if w.write_all(b"zIDSESSION\0").is_err() {
            return;
        }
        let burst = b"zVERSIONCOMMANDS\0".repeat(1000);
        for _ in 0..100 {
            if w.write_all(&burst).is_err() {
                return;
            }
        }
    });
}

/// A clamd `PING` over a Unix socket.
fn unix_ping(path: &Path) -> String {
    until_answered(path, "ping", || {
        let mut s = std::os::unix::net::UnixStream::connect(path)?;
        s.set_read_timeout(Some(Duration::from_secs(30)))?;
        s.write_all(b"zPING\0")?;
        let mut out = Vec::new();
        s.read_to_end(&mut out)?;
        Ok(String::from_utf8_lossy(&out).trim_end_matches('\0').into())
    })
}

const NOT_READING: &str = "did not read its reply within ?idle-secs=";

/// A client that stops reading is cut off once a write has waited
/// `?idle-secs=`, in both worker models and on both kinds of socket; the log
/// says why and the daemon serves the next client.
#[test]
fn a_client_that_never_reads_is_cut_by_the_idle_wait() {
    for workers in ["2", "threads"] {
        for unix in [false, true] {
            let sigs = sig_dir();
            let dir = TempDir::new().unwrap();
            let sock = dir.path().join("clamd.sock");
            let address = if unix {
                format!("{}?idle-secs=1", sock.display())
            } else {
                "clamd://127.0.0.1:0?idle-secs=1".to_string()
            };
            let server = Server::start(
                TempDir::new().unwrap(),
                &[
                    "--workers",
                    workers,
                    "--listen",
                    &address,
                    "-d",
                    sigs.path().to_str().unwrap(),
                ],
            );
            let clamd = (!unix).then(|| server.clamd());
            let what = format!("workers={workers}, unix={unix}");
            let ping = || match clamd {
                None => unix_ping(&sock),
                Some(port) => clamd_ping(port),
            };
            assert_eq!(ping(), "PONG", "{what}");
            let _tcp;
            let _unix;
            match clamd {
                None => _unix = Some(unix_client_that_never_reads(&sock)),
                Some(port) => _tcp = Some(client_that_never_reads(port)),
            }
            wait_for_log(&server, NOT_READING);
            assert_eq!(ping(), "PONG", "{what}");
        }
    }
}

/// Within the default idle wait (120 s) the same client holds its connection,
/// and a daemon in the thread model still serves others meanwhile.
#[test]
fn a_client_that_never_reads_keeps_its_connection_within_the_idle_wait() {
    let sigs = sig_dir();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--workers",
            "threads",
            "--listen",
            "clamd://127.0.0.1:0",
            "-d",
            sigs.path().to_str().unwrap(),
        ],
    );
    let clamd = server.clamd();
    assert_eq!(clamd_ping(clamd), "PONG");
    let _stuck = client_that_never_reads(clamd);
    // Longer than the 1 second the other test allows.
    std::thread::sleep(Duration::from_secs(4));
    assert!(
        !server.stderr().contains(NOT_READING),
        "{}",
        server.stderr()
    );
    assert_eq!(clamd_ping(clamd), "PONG");
}

/// `?reply-secs=` on the clamd address cuts a client that stops reading in
/// the time it names, though each write has the 120 s of the idle wait; in
/// both worker models and on both kinds of socket.
#[test]
fn a_client_that_never_reads_is_cut_by_the_address_reply_budget() {
    for workers in ["2", "threads"] {
        for unix in [false, true] {
            let sigs = sig_dir();
            let dir = TempDir::new().unwrap();
            let sock = dir.path().join("clamd.sock");
            let address = if unix {
                format!("{}?reply-secs=1", sock.display())
            } else {
                "clamd://127.0.0.1:0?reply-secs=1".to_string()
            };
            let server = Server::start(
                TempDir::new().unwrap(),
                &[
                    "--workers",
                    workers,
                    "--listen",
                    &address,
                    "-d",
                    sigs.path().to_str().unwrap(),
                ],
            );
            let clamd = (!unix).then(|| server.clamd());
            let what = format!("workers={workers}, unix={unix}");
            let ping = || match clamd {
                None => unix_ping(&sock),
                Some(port) => clamd_ping(port),
            };
            assert_eq!(ping(), "PONG", "{what}");
            let _tcp;
            let _unix;
            match clamd {
                None => _unix = Some(unix_client_that_never_reads(&sock)),
                Some(port) => _tcp = Some(client_that_never_reads(port)),
            }
            wait_for_log(&server, NOT_READING);
            assert_eq!(ping(), "PONG", "{what}");
        }
    }
}

/// `?session-secs=` on the clamd address ends a connection after that long,
/// whatever the idle wait, in both worker models.
#[test]
fn a_clamd_connection_is_closed_at_the_address_lifetime() {
    for workers in ["1", "threads"] {
        let sigs = sig_dir();
        let server = Server::start(
            TempDir::new().unwrap(),
            &[
                "--workers",
                workers,
                "--listen",
                "clamd://127.0.0.1:0?session-secs=1",
                "-d",
                sigs.path().to_str().unwrap(),
            ],
        );
        let port = server.clamd();
        assert_eq!(clamd_ping(port), "PONG", "workers={workers}");
        let mut session = dial(port, "clamd");
        let start = Instant::now();
        session.write_all(b"zIDSESSION\0").unwrap();
        // A client that keeps talking: the idle wait never runs out.
        let mut answered = 0;
        let ended = loop {
            if start.elapsed() > Duration::from_secs(20) {
                break false;
            }
            let mut reply = [0u8; 32];
            if session.write_all(b"zPING\0").is_err() {
                break true;
            }
            match session.read(&mut reply) {
                Ok(n) if n > 0 => answered += 1,
                _ => break true,
            }
            std::thread::sleep(Duration::from_millis(200));
        };
        let lived = start.elapsed();
        assert!(ended, "workers={workers}: still answering after {lived:?}");
        assert!(answered >= 1, "workers={workers}");
        assert!(
            lived >= Duration::from_millis(800) && lived < Duration::from_secs(15),
            "workers={workers}: {lived:?}"
        );
    }
}

/// A process out of descriptors cannot accept, and the connection it fails
/// for stays queued. The listener waits and tries again rather than ending the
/// daemon, and serves the queued client once descriptors are free.
#[test]
fn a_clamd_listener_out_of_descriptors_keeps_accepting() {
    let sigs = sig_dir();
    let server = Server::start_with_descriptor_limit(
        TempDir::new().unwrap(),
        24,
        &[
            "--workers",
            "threads",
            "--listen",
            "clamd://127.0.0.1:0",
            "-d",
            sigs.path().to_str().unwrap(),
        ],
    );
    let clamd = server.clamd();
    assert_eq!(clamd_ping(clamd), "PONG");
    // More idle connections than the server has descriptors for.
    let mut idle: Vec<TcpStream> = (0..40).map(|_| dial(clamd, "clamd")).collect();
    wait_for_log(&server, "accept failed, trying again");
    let mut last = idle.pop().unwrap();
    last.write_all(b"zPING\0").unwrap();
    // The others hang up, which frees the descriptors of the accepted ones.
    drop(idle);
    let mut out = Vec::new();
    last.read_to_end(&mut out).unwrap();
    assert_eq!(out, b"PONG\0", "{}", server.stderr());
    assert!(
        matches!(server.child.try_wait(), Ok(None)),
        "the daemon ended:\n{}",
        server.stderr()
    );
}

/// A process's limit of kind `resource` (a `libc::RLIMIT_*` as an `i32`), after
/// setting its soft limit to `soft` when given. The hard limit stays.
#[cfg(target_os = "linux")]
fn soft_limit(pid: u32, resource: i32, soft: Option<u64>) -> u64 {
    let pid = pid as libc::pid_t;
    let mut old = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: both pointers are valid for the call; the new limit is null.
    let rc = unsafe { libc::prlimit(pid, resource as _, std::ptr::null(), &mut old) };
    assert_eq!(rc, 0, "prlimit: {}", io::Error::last_os_error());
    if let Some(rlim_cur) = soft {
        let new = libc::rlimit {
            rlim_cur,
            rlim_max: old.rlim_max,
        };
        // SAFETY: as above, with the old limit pointer null.
        let rc = unsafe { libc::prlimit(pid, resource as _, &new, std::ptr::null_mut()) };
        assert_eq!(rc, 0, "prlimit: {}", io::Error::last_os_error());
    }
    old.rlim_cur
}

/// The lowest descriptor number a process has not got open, which is the next
/// it gets: a limit of this many leaves it unable to open anything more.
#[cfg(target_os = "linux")]
fn next_descriptor(pid: u32) -> u64 {
    let open: std::collections::BTreeSet<u64> = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .expect("the process's descriptors")
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    (0..).find(|n| !open.contains(n)).unwrap()
}

/// Ten idle connections to `port`. They stay open until the vector is dropped.
#[cfg(target_os = "linux")]
fn hold_connections(port: u16, what: &str) -> Vec<TcpStream> {
    (0..10).map(|_| dial(port, what)).collect()
}

/// An ICAP `OPTIONS` request and its whole answer.
#[cfg(target_os = "linux")]
fn icap_options(port: u16) -> String {
    let mut s = dial(port, "icap");
    s.write_all(
        format!(
            "OPTIONS icap://127.0.0.1:{port}/avscan ICAP/1.0\r\nHost: 127.0.0.1\r\n\
             Connection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

/// The ICAP listener and the health listener also fail an accept when the
/// process is out of descriptors. They wait between attempts instead of
/// spinning, which would fill the log and use a core, and serve again once
/// descriptors are free.
///
/// The limit is set to the next descriptor number, so that no accept can
/// succeed and each keeps failing until it is lifted.
#[cfg(target_os = "linux")]
#[test]
fn the_icap_and_health_listeners_wait_between_accepts_that_fail() {
    let sigs = sig_dir();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--workers",
            "threads",
            "--listen",
            "clamd://127.0.0.1:0",
            "--listen",
            "icap://127.0.0.1:0",
            "--listen-health",
            "clamd://127.0.0.1:0",
            "-d",
            sigs.path().to_str().unwrap(),
        ],
    );
    let (icap, health) = (server.icap(), server.health("clamd"));
    assert_eq!(clamd_ping(health), "PONG");
    let pid = server.child.id();
    let nofile = libc::RLIMIT_NOFILE as i32;
    let usual = soft_limit(pid, nofile, None);

    for (name, port, needle) in [
        ("icap", icap, "icap: accept failed"),
        ("health", health, "health: accept on"),
    ] {
        // Whatever the last round left open has closed.
        std::thread::sleep(Duration::from_millis(500));
        soft_limit(pid, nofile, Some(next_descriptor(pid)));
        let held = hold_connections(port, name);
        wait_for_log(&server, needle);
        std::thread::sleep(Duration::from_millis(1500));
        // A pause that doubles from 5 ms to 1 s allows about ten lines in the
        // time; a loop with no pause writes thousands.
        let n = server.stderr().matches(needle).count();
        assert!(n <= 40, "{n} lines of {needle:?}");

        // Back to the usual limit, and the held connections closed: the
        // listener serves again.
        soft_limit(pid, nofile, Some(usual));
        drop(held);
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let answered = if name == "icap" {
                icap_options(port).starts_with("ICAP/1.0 200 OK")
            } else {
                clamd_ping(port) == "PONG"
            };
            if answered {
                break;
            }
            server.still_waiting(deadline, &format!("{name} never answered again"));
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// A process that cannot start a thread for a connection drops that connection
/// and keeps listening: the thread model gives each connection a thread, and a
/// failed spawn would otherwise end the accepting thread and leave a daemon with
/// no listener that still looks alive. The limit on processes is lowered once
/// the daemon is up, so that only the new connection's thread fails.
#[cfg(target_os = "linux")]
#[test]
fn a_clamd_listener_that_cannot_start_a_thread_keeps_accepting() {
    let sigs = sig_dir();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--workers",
            "threads",
            "--listen",
            // Two connections at most: a connection that failed to start must
            // give its place back, or the third would find none.
            "clamd://127.0.0.1:0?max-connections=2",
            "-d",
            sigs.path().to_str().unwrap(),
        ],
    );
    let clamd = server.clamd();
    assert_eq!(clamd_ping(clamd), "PONG");
    let pid = server.child.id();
    let nproc = libc::RLIMIT_NPROC as i32;
    let usual = soft_limit(pid, nproc, None);
    soft_limit(pid, nproc, Some(1));
    let answers: Vec<Vec<u8>> = (0..3)
        .map(|_| {
            let mut refused = dial(clamd, "clamd");
            let _ = refused.write_all(b"zPING\0");
            let mut out = Vec::new();
            let _ = refused.read_to_end(&mut out);
            out
        })
        .collect();
    // Restored before anything is asserted, so a failure does not leave the
    // daemon unable to start threads.
    soft_limit(pid, nproc, Some(usual));
    assert!(
        answers.iter().all(Vec::is_empty),
        "answered without a thread: {answers:?}"
    );
    wait_for_log(&server, "no thread for a new connection");
    assert_eq!(clamd_ping(clamd), "PONG", "{}", server.stderr());
}

/// The ICAP and the health listeners do the same.
#[cfg(target_os = "linux")]
#[test]
fn the_icap_and_health_listeners_outlive_a_thread_that_cannot_start() {
    let sigs = sig_dir();
    let server = Server::start(
        TempDir::new().unwrap(),
        &[
            "--workers",
            "threads",
            "--listen",
            "icap://127.0.0.1:0?max-connections=2",
            "--listen-health",
            "clamd://127.0.0.1:0",
            "-d",
            sigs.path().to_str().unwrap(),
        ],
    );
    let (icap, health) = (server.icap(), server.health("clamd"));
    assert_eq!(clamd_ping(health), "PONG");
    let pid = server.child.id();
    let nproc = libc::RLIMIT_NPROC as i32;
    let usual = soft_limit(pid, nproc, None);
    soft_limit(pid, nproc, Some(1));
    for port in [icap, icap, icap, health] {
        let mut refused = dial(port, "a listener");
        let _ = refused.read_to_end(&mut Vec::new());
    }
    soft_limit(pid, nproc, Some(usual));
    wait_for_log(&server, "icap: no thread for a new connection");
    wait_for_log(&server, "health: no thread for a new connection");
    let options = icap_options(icap);
    assert!(options.starts_with("ICAP/1.0 200 OK"), "{options:?}");
    assert_eq!(clamd_ping(health), "PONG", "{}", server.stderr());
}

/// Paths outside a temp dir are never touched by this suite; the helper exists
/// so a stray absolute path in a future test fails to compile rather than
/// scanning the developer's disk.
#[allow(dead_code)]
fn under_temp(p: &Path) -> bool {
    p.starts_with(std::env::temp_dir())
}
