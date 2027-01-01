//! The daemon's socket permissions, and what a client can send it.
//!
//! Everything here runs a real daemon over a real Unix socket, because that is
//! where these answers live: the mode a socket ends up with, which verb the
//! daemon was asked, and what it wrote to its log are all observable only from
//! outside the process.
//!
//! The client expectations were checked against ClamAV 1.4.3's `clamdscan`
//! against this same daemon (`clamdscan -c <conf> --stream|--fdpass|-`, whose
//! two transports exav spells `--send-as contents|fd`), which
//! speaks the protocol the tests exercise. `clamd` itself is not installed, so
//! the daemon side of `LocalSocketMode` is read from `clamd.conf.sample`
//! (`Default: disabled (socket is world accessible)`) rather than run.

#![cfg(unix)]

use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

// The binary's own temp-directory type, so the test suite needs no temp-file
// dependency either.
#[path = "../src/tmpfile.rs"]
mod tmpfile;
use tmpfile::TempDir;

fn eicar() -> &'static [u8] {
    exav_core::unpack::eicar()
}

fn exav_bin() -> &'static str {
    env!("CARGO_BIN_EXE_exav")
}

fn exav() -> Command {
    let mut c = Command::new(exav_bin());
    // Deliberately the built-in EICAR-only baseline (empty `-d`); exav otherwise
    // refuses to run with no real database.
    c.env("EXAV_ALLOW_NO_DB", "1");
    c
}

/// A running daemon, stopped when the test drops it.
struct Daemon {
    child: Child,
    sock: PathBuf,
    _db: TempDir,
    dir: TempDir,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Daemon {
    /// Start a daemon on a socket of its own, under process umask `umask`.
    ///
    /// The umask is set by the shell that execs the binary: it is what an
    /// operator's environment supplies, and the socket's permissions must come
    /// from the address's `?mode=` rather than from it.
    fn start(umask: &str, extra: &[&str]) -> Daemon {
        Self::start_mode(umask, None, extra)
    }

    /// [`Daemon::start`] with an explicit `?mode=` on the listen address.
    fn start_mode(umask: &str, mode: Option<&str>, extra: &[&str]) -> Daemon {
        let extra: Vec<&std::ffi::OsStr> = extra.iter().map(std::ffi::OsStr::new).collect();
        Self::start_os(umask, mode, &extra, &[])
    }

    /// [`Daemon::start_mode`] with arguments that are not UTF-8 and variables
    /// set in the daemon's environment.
    fn start_os(
        umask: &str,
        mode: Option<&str>,
        extra: &[&std::ffi::OsStr],
        vars: &[(&str, &std::ffi::OsStr)],
    ) -> Daemon {
        let db = TempDir::new().unwrap();
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("d.sock");
        let listen = match mode {
            Some(m) => format!("clamd://{}?mode={m}", sock.display()),
            None => format!("clamd://{}", sock.display()),
        };
        // `"$@"` hands the arguments through unchanged, so no path here is
        // parsed by the shell.
        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg(format!("umask {umask}; exec \"$@\""))
            .arg("sh")
            .arg(exav_bin())
            .arg("-d")
            .arg(db.path())
            .arg("--listen")
            .arg(&listen)
            .args(extra)
            .env("EXAV_ALLOW_NO_DB", "1")
            .envs(vars.iter().copied())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = cmd.spawn().expect("start the daemon");
        let d = Daemon {
            child,
            sock,
            _db: db,
            dir,
        };
        d.wait_until_answering();
        d
    }

    /// Block until the daemon answers on its socket. A connection refused (or
    /// denied, in the moment between `bind` and the mode being set) means it is
    /// not up yet.
    fn wait_until_answering(&self) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline {
            if std::os::unix::net::UnixStream::connect(&self.sock).is_ok() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("the daemon never answered on {}", self.sock.display());
    }

    fn mode(&self) -> u32 {
        std::fs::metadata(&self.sock)
            .expect("the socket exists")
            .permissions()
            .mode()
            & 0o777
    }

    /// Run a client against this daemon; returns (exit code, stdout).
    fn client(&self, args: &[&str], paths: &[&Path]) -> (i32, String) {
        let out = exav()
            .arg("--connect")
            .arg(&self.sock)
            .args(args)
            .args(paths)
            .output()
            .expect("run the client");
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    }

    /// A file inside this daemon's own temp directory.
    fn file(&self, name: &str, body: &[u8]) -> PathBuf {
        let p = self.dir.path().join(name);
        std::fs::write(&p, body).unwrap();
        p
    }
}

/// A tree of three files, one of them EICAR, one of them a level down: enough
/// for "the answer covers every file" and "the walk descends" to be separate
/// observations.
fn infected_tree() -> TempDir {
    let t = TempDir::new().unwrap();
    std::fs::write(t.path().join("clean.txt"), b"nothing here\n").unwrap();
    std::fs::write(t.path().join("eicar.com"), eicar()).unwrap();
    std::fs::create_dir(t.path().join("sub")).unwrap();
    std::fs::write(t.path().join("sub/deep.txt"), b"nothing here\n").unwrap();
    t
}

/// The verdict lines of a client run, sorted. Two runs that scanned the same
/// files agree here whatever order the walk produced them in.
fn verdicts(stdout: &str) -> Vec<String> {
    let mut v: Vec<String> = stdout
        .lines()
        .filter(|l| l.ends_with(": OK") || l.contains(" FOUND") || l.ends_with("ERROR"))
        .map(str::to_string)
        .collect();
    v.sort();
    v
}

/// One counter out of the client's summary block, e.g. `Scanned files:`.
fn summary_count(stdout: &str, field: &str) -> u64 {
    stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix(field))
        .and_then(|n| n.trim().parse().ok())
        .unwrap_or_else(|| panic!("no `{field}` in the summary: {stdout}"))
}

/// The socket is the daemon's front door. Left readable and writable by every
/// local user, it lets any of them submit scan jobs and read the verdicts, so
/// owner-only is the default and widening it is an explicit act.
#[test]
fn the_socket_is_owner_only_by_default() {
    // Under a umask that grants everything, so the mode can only come from the
    // daemon's own decision.
    let d = Daemon::start("000", &[]);
    assert_eq!(
        d.mode(),
        0o600,
        "with no ?mode= on the address the socket must be owner-only whatever the umask"
    );
}

/// `?mode=` is what a clamd deployment expresses as `LocalSocketMode`: the
/// milter or web server under another UID has to be able to connect.
#[test]
fn socket_mode_sets_the_mode_whatever_the_umask() {
    // A permissive umask must not widen it, and a restrictive one must not
    // narrow it: the flag is the answer in both directions. Creating the socket
    // under a umask of 0777 is what keeps it from ever existing at 0666 in the
    // window before its mode is set.
    for umask in ["000", "077"] {
        let d = Daemon::start_mode(umask, Some("660"), &[]);
        assert_eq!(
            d.mode(),
            0o660,
            "umask {umask}: the socket mode is the one asked for"
        );
    }
}

/// The thread model (`--workers 0`) binds its socket in a different place from
/// the prefork supervisor. Both are front doors.
#[test]
fn the_thread_model_socket_is_permissioned_too() {
    let d = Daemon::start_mode("000", Some("660"), &["--workers", "threads"]);
    assert_eq!(d.mode(), 0o660);
    let d = Daemon::start("000", &["--workers", "threads"]);
    assert_eq!(d.mode(), 0o600);
}

/// A mode is octal, and a mode that is not one is refused rather than applied.
/// `666` read as decimal is 0o1232, a setgid socket nobody asked for.
#[test]
fn a_mode_that_is_not_a_mode_is_refused() {
    // Under the test's own directory rather than a fixed `/tmp` name: the
    // assertion below is that the socket was NOT created, and a shared path
    // makes that a claim about every process on the machine.
    let dir = TempDir::new().expect("tempdir");
    let sock = dir.path().join("refused.sock");
    for bad in ["999", "abc", "1660", "", "444"] {
        let out = exav()
            .arg("--listen")
            .arg(format!("clamd://{}?mode={bad}", sock.display()))
            .output()
            .expect("run exav");
        assert_eq!(
            out.status.code(),
            Some(2),
            "?mode={bad:?} must be refused, not applied"
        );
        assert!(
            !sock.exists(),
            "nothing may be bound for a mode that was refused"
        );
    }
}

/// A mode names a file's permissions, and only a Unix socket is one.
///
/// A flag of its own would need a cross-check against two others to establish
/// what it is being applied to. Carried by the address, the only wrong thing
/// left to attach it to is a `host:port`, which the address parser answers on
/// its own.
#[test]
fn a_mode_needs_a_socket() {
    let out = exav()
        .args(["--listen", "clamd://127.0.0.1:0?mode=660"])
        .output()
        .expect("run exav");
    assert_eq!(
        out.status.code(),
        Some(2),
        "a mode on a host:port listener should be refused rather than ignored"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("host:port"), "{err}");
}

/// `--log` in daemon mode: the daemon's results go to whoever asked for them,
/// so the log is the operator's only record of what it answered. An empty file
/// beside a served detection is the defect this pins.
#[test]
fn the_daemon_logs_what_it_answered() {
    let logdir = TempDir::new().unwrap();
    let log = logdir.path().join("scan.log");
    let d = Daemon::start("077", &["--log", log.to_str().unwrap()]);
    let bad = d.file("bad.txt", eicar());
    let clean = d.file("clean.txt", b"nothing here\n");
    let (code, _) = d.client(&[], &[&bad, &clean]);
    assert_eq!(code, 1);

    let mut text = String::new();
    std::fs::File::open(&log)
        .expect("the daemon created its log")
        .read_to_string(&mut text)
        .unwrap();
    assert!(
        text.contains("bad.txt: Eicar-Test-Signature FOUND"),
        "the detection the daemon served must be in its log: {text:?}"
    );
    assert!(
        text.contains("clean.txt: OK"),
        "and the clean result beside it: {text:?}"
    );
    assert!(
        !text.contains("PONG") && !text.contains("COMMANDS:"),
        "a scan log carries scan results, not protocol chatter: {text:?}"
    );
}

/// `--send-as contents` sends the file's bytes (`INSTREAM`), so the daemon needs
/// no access to the path: the case a milter or a container deployment is in.
///
/// The daemon's own log is the proof of which verb ran: it records a streamed
/// scan as `stream:` and a path scan under the path it was given.
#[test]
fn send_as_contents_sends_the_file_by_content() {
    let logdir = TempDir::new().unwrap();
    let log = logdir.path().join("scan.log");
    let d = Daemon::start("077", &["--log", log.to_str().unwrap()]);
    let bad = d.file("bad.txt", eicar());
    let clean = d.file("clean.txt", b"nothing here\n");

    let (code, stdout) = d.client(&["--send-as", "contents"], &[&bad, &clean]);
    assert!(
        stdout.contains(&format!("{}: Eicar-Test-Signature FOUND", bad.display())),
        "the reply is reported under the local name, not the daemon's \
         `stream`: {stdout}"
    );
    assert!(
        stdout.contains(&format!("{}: OK", clean.display())),
        "{stdout}"
    );
    assert_eq!(code, 1, "{stdout}");

    let mut text = String::new();
    std::fs::File::open(&log)
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    assert!(
        text.contains("stream: Eicar-Test-Signature FOUND"),
        "the daemon must have been given the contents, not the path: {text:?}"
    );
}

/// A path that is not UTF-8 goes to the daemon as its bytes and comes back under
/// the same bytes, on the session route (`SCAN`) and the one-command route
/// (`ALLMATCHSCAN`).
// Linux only: macOS refuses a file name that is not UTF-8.
#[cfg(target_os = "linux")]
#[test]
fn a_path_that_is_not_utf8_is_sent_and_printed_as_its_bytes() {
    use std::os::unix::ffi::OsStrExt;
    let d = Daemon::start("077", &[]);
    let name = std::ffi::OsStr::from_bytes(b"caf\xe9.txt");
    let path = std::fs::canonicalize(d.dir.path()).unwrap().join(name);
    std::fs::write(&path, eicar()).unwrap();
    let want = [path.as_os_str().as_bytes(), b": Eicar-Test-Signature FOUND"].concat();

    for flags in [&[][..], &["--all-matches"][..]] {
        let out = exav()
            .arg("--connect")
            .arg(&d.sock)
            .args(flags)
            .arg(&path)
            .output()
            .expect("run the client");
        assert!(
            out.stdout.windows(want.len()).any(|w| w == want),
            "{flags:?}: {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert_eq!(out.status.code(), Some(1), "{flags:?}");
    }
}

/// `--send-as fd` hands over an open descriptor (`FILDES`): the daemon reads the
/// file this client opened, without permission to open the path itself.
#[test]
fn send_as_fd_sends_the_file_by_descriptor() {
    let logdir = TempDir::new().unwrap();
    let log = logdir.path().join("scan.log");
    let d = Daemon::start("077", &["--log", log.to_str().unwrap()]);
    let bad = d.file("bad.txt", eicar());

    let (code, stdout) = d.client(&["--send-as", "fd"], &[&bad]);
    assert!(
        stdout.contains(&format!("{}: Eicar-Test-Signature FOUND", bad.display())),
        "{stdout}"
    );
    assert_eq!(code, 1, "{stdout}");

    let mut text = String::new();
    std::fs::File::open(&log)
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    assert!(
        text.contains("fd: Eicar-Test-Signature FOUND"),
        "the daemon must have scanned a passed descriptor: {text:?}"
    );
}

/// `-` in client mode. There is no path to name, so this only works by
/// streaming, which is what makes a pipeline work against a daemon that shares
/// no filesystem with it.
#[test]
fn stdin_streams_to_the_daemon() {
    let d = Daemon::start("077", &[]);
    let out = exav()
        .arg("--connect")
        .arg(&d.sock)
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            use std::io::Write;
            c.stdin.take().unwrap().write_all(eicar())?;
            c.wait_with_output()
        })
        .expect("run the client");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("stdin: Eicar-Test-Signature FOUND"),
        "reported under the name a local `exav -` uses: {stdout}"
    );
    assert_eq!(out.status.code(), Some(1), "{stdout}");
}

/// A byte-split set is one archive cut into pieces: no piece decodes alone, so
/// streaming them one at a time collects a clean answer per fragment and never
/// opens the archive. Sent together, the daemon rejoins them.
#[test]
fn a_split_set_is_rejoined_when_streamed() {
    let d = Daemon::start("077", &[]);
    let dir = TempDir::new().unwrap();
    // Cut through the middle of the signature, so no part can match by itself.
    std::fs::write(dir.path().join("e.zip.001"), &eicar()[..34]).unwrap();
    std::fs::write(dir.path().join("e.zip.002"), &eicar()[34..]).unwrap();

    let (code, stdout) = d.client(&["--send-as", "contents"], &[dir.path()]);
    assert_eq!(
        stdout.matches("FOUND (in e.zip)").count(),
        2,
        "each part carries the archive's verdict: {stdout}"
    );
    assert_eq!(code, 1, "{stdout}");
}

/// The client sees that the files are parts of a set by the names they have on
/// disk, whatever their bytes, and so has the daemon rejoin them.
// Linux only: macOS refuses a file name that is not UTF-8.
#[cfg(target_os = "linux")]
#[test]
fn a_split_set_whose_name_is_not_utf8_is_rejoined_for_a_client() {
    use std::os::unix::ffi::OsStrExt;
    let d = Daemon::start("077", &[]);
    let dir = TempDir::new().unwrap();
    for (name, part) in [
        (&b"caf\xe9.zip.001"[..], &eicar()[..34]),
        (b"caf\xe9.zip.002", &eicar()[34..]),
    ] {
        std::fs::write(dir.path().join(std::ffi::OsStr::from_bytes(name)), part).unwrap();
    }
    for how in ["path", "contents"] {
        let (code, stdout) = d.client(&["--send-as", how], &[dir.path()]);
        assert_eq!(
            stdout.matches("FOUND (in caf\u{fffd}.zip)").count(),
            2,
            "{how}: {stdout}"
        );
        assert_eq!(code, 1, "{how}: {stdout}");
    }
}

/// A ZIP cut into `e.z01` and `e.zip` carries its own headers: the part
/// numbers in its directory say where each member starts. Streamed together,
/// the daemon rejoins them as the archive they are. The EICAR line is across
/// the place the first part ends (`tests/fixtures/split`, made by
/// `zip -0 -s 64k`), so neither part holds it.
#[test]
fn a_split_zip_is_rejoined_when_streamed() {
    let d = Daemon::start("077", &[]);
    let dir = TempDir::new().unwrap();
    for n in ["e.z01", "e.zip"] {
        let from = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/split")
            .join(n);
        let bytes = exav_core::unpack::read_fixture(&from.to_string_lossy()).unwrap();
        std::fs::write(dir.path().join(n), bytes).unwrap();
    }
    let (code, stdout) = d.client(&["--send-as", "contents"], &[dir.path()]);
    assert_eq!(
        stdout.matches("FOUND (in e.zip)").count(),
        2,
        "each part carries the archive's verdict: {stdout}"
    );
    assert_eq!(code, 1, "{stdout}");
}

/// `--verbose` in client mode. The daemon's reply is a verdict and nothing
/// else, so what `-v` has to add here is which daemon answered and what it was
/// asked. Accepting the flag and printing nothing is the defect.
#[test]
fn verbose_names_the_daemon_and_the_command() {
    let d = Daemon::start("077", &[]);
    let clean = d.file("clean.txt", b"nothing here\n");

    let (_, stdout) = d.client(&["-v"], &[&clean]);
    // Named in the same grammar `--connect` takes, so what `-v` prints can be
    // pasted straight back onto a command line.
    assert!(
        stdout.contains(&format!("[daemon] clamd://{}", d.sock.display())),
        "-v names the daemon that answered: {stdout}"
    );
    assert!(
        stdout.contains("[SCAN] "),
        "-v names the command sent: {stdout}"
    );

    let (_, stdout) = d.client(&["-v", "--send-as", "contents"], &[&clean]);
    assert!(
        stdout.contains("[INSTREAM] "),
        "and names the streaming verb when the contents are sent: {stdout}"
    );
}

/// A stream the daemon could not examine comes back as `PARTIAL`, exit 3: the
/// same answer a local scan of the same object gives.
///
/// The wire grammar is `<path>: <reason> <CATEGORY> ERROR`, because clamd has no
/// word for `PARTIAL` and the category is what carries it across. Emit the two
/// the other way round and the reply still *reads* right to a person, while the
/// client sees a category it cannot find, files it under hard errors, and exits
/// `2`. That difference is the whole point of having a fourth code: `2` says the
/// scanner broke, `3` says this object needs a decision.
#[test]
fn an_unexaminable_stream_is_partial_over_the_wire_not_a_hard_error() {
    // Nowhere to spill and almost no room in RAM, so any real object is one the
    // daemon cannot examine: the condition, reached the quickest way.
    let d = Daemon::start(
        "077",
        &["--spill-dir", "off", "--spill-threshold-bytes", "1M"],
    );
    let big = d.file("big.bin", &vec![b'A'; 4 << 20]);

    let (code, out) = d.client(&["--send-as", "contents"], &[&big]);
    assert!(
        out.contains("LIMITS-EXCEEDED"),
        "the category has to survive the trip: {out}"
    );
    assert!(
        out.contains("PARTIAL"),
        "and the client must read it back as PARTIAL, not a hard error: {out}"
    );
    assert_eq!(code, 3, "which is exit 3, not 2: {out}");
}

/// What `exav --connect` makes of `reply` to one `INSTREAM`, from a daemon
/// that says that and closes: its exit code, stdout and stderr.
fn client_of_reply(reply: &'static [u8], extra: &[&str]) -> (i32, String, String) {
    use std::io::Write;
    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("fake.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let daemon = std::thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        // The command, the chunks, and the zero length that ends them.
        let (mut got, mut buf) = (Vec::new(), [0u8; 4096]);
        while !got.ends_with(&[0; 4]) {
            let n = conn.read(&mut buf).unwrap();
            assert!(n > 0, "the client hung up: {got:?}");
            got.extend_from_slice(&buf[..n]);
        }
        conn.write_all(reply).unwrap();
    });
    let file = dir.path().join("f.txt");
    std::fs::write(&file, b"content").unwrap();
    let out = exav()
        .arg("--connect")
        .arg(&sock)
        .args(["--send-as", "contents"])
        .args(extra)
        .arg(&file)
        .output()
        .unwrap();
    daemon.join().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// A reply the client does not recognise, or one cut before its terminator, is
/// an error: never a clean file.
#[test]
fn a_reply_that_is_not_a_verdict_is_an_error() {
    for reply in [
        &b"UNKNOWN COMMAND\0"[..],
        b"UNKNOWN COMMAND EXINSTREAM ERROR\0",
        b"COMMAND READ TIMED OUT\n",
        b"COMMAND READ TIMED OUT\0",
        b"stream: Win.Test.EICAR-1 FOU",
        b"stream: scan exceeded --max-scan-secs LIMITS",
        b"stream: OK",
        b"stream: Empty\0",
        b"\0",
        b"",
    ] {
        let (code, out, err) = client_of_reply(reply, &[]);
        let said = String::from_utf8_lossy(reply);
        assert_eq!(code, 2, "{said:?}: {out}{err}");
        assert!(!out.contains(": OK"), "{said:?}: {out}");
    }
    let (code, out, _) = client_of_reply(b"UNKNOWN COMMAND\0", &["--json"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains(r#""status":"ERROR""#), "{out}");
}

/// clamd answers a `PING` sent behind a scan in a session before the scan is
/// done. A daemon that does: each file still gets its own verdict.
#[test]
fn each_verdict_is_the_files_from_a_daemon_that_answers_ping_first() {
    use std::io::{BufRead, BufReader, Write};
    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("fake.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let mut conn = conn.unwrap();
            let mut r = BufReader::new(conn.try_clone().unwrap());
            let mut command = || {
                let mut c = Vec::new();
                (r.read_until(0, &mut c).unwrap() > 0).then_some(c)
            };
            let verdict = |c: &[u8]| {
                let path =
                    String::from_utf8_lossy(&c[c.iter().position(|&b| b == b' ').unwrap()..]);
                let path = path.trim_matches(['\0', ' ']).to_string();
                match path.ends_with("bad") {
                    true => format!("{path}: Test.Sig FOUND"),
                    false => format!("{path}: OK"),
                }
            };
            let Some(first) = command() else { continue };
            if first != b"zIDSESSION\0" {
                let _ = write!(conn, "{}\0", verdict(&first));
                continue;
            }
            // A session: a ping is answered at once, a scan after it.
            let (mut id, mut owed) = (0, None);
            while let Some(c) = command() {
                if c == b"zEND\0" {
                    break;
                }
                id += 1;
                if c == b"zPING\0" {
                    let _ = write!(conn, "{id}: PONG\0");
                    if let Some(late) = owed.take() {
                        let _ = write!(conn, "{late}\0");
                    }
                } else {
                    owed = Some(format!("{id}: {}", verdict(&c)));
                }
            }
        }
    });
    let (bad, good) = (dir.path().join("bad"), dir.path().join("good"));
    std::fs::write(&bad, b"x").unwrap();
    std::fs::write(&good, b"y").unwrap();
    let out = exav()
        .arg("--connect")
        .arg(&sock)
        .args([&bad, &good])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(stdout.contains("bad: Test.Sig FOUND"), "{stdout}");
    assert!(stdout.contains("good: OK"), "{stdout}");
    assert_eq!(summary_count(&stdout, "Scanned files:"), 2, "{stdout}");
}

/// clamd's answers for a file with nothing found: `OK`, and `Excluded` for a
/// path its settings leave out, which `clamdscan` exits 0 on too.
#[test]
fn the_clean_answers_of_clamd_stay_clean() {
    for reply in [&b"stream: OK\0"[..], b"stream: Excluded\0"] {
        for extra in [&[][..], &["--json"]] {
            let (code, out, err) = client_of_reply(reply, extra);
            assert_eq!(code, 0, "{out}{err}");
        }
    }
}

/// A temp file that cannot be made is the daemon's failure, not the client's:
/// the stream gets an `ERROR` line, not a connection closed with nothing.
#[test]
fn an_instream_whose_spill_fails_is_answered_with_an_error() {
    use std::io::Write;
    let spill = TempDir::new().unwrap();
    let d = Daemon::start(
        "077",
        &[
            "--spill-dir",
            spill.path().to_str().unwrap(),
            "--spill-threshold-bytes",
            "1024",
        ],
    );
    // The daemon checks the directory at startup; it is gone for the stream.
    std::fs::remove_dir(spill.path()).unwrap();
    let mut s = std::os::unix::net::UnixStream::connect(&d.sock).unwrap();
    s.write_all(b"zINSTREAM\0").unwrap();
    s.write_all(&4096u32.to_be_bytes()).unwrap();
    s.write_all(&[b'A'; 4096]).unwrap();
    s.write_all(&0u32.to_be_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let reply = String::from_utf8_lossy(&out);
    assert!(
        reply.starts_with("stream: temporary file: ") && reply.ends_with(" ERROR\0"),
        "the stream was not scanned and the client must be told: {reply:?}"
    );
}

/// A spill directory whose name is not UTF-8 is accepted, by flag and by
/// variable, and the stream spills there: with the directory gone the next
/// stream cannot be spilled.
// Linux only: macOS refuses a directory name that is not UTF-8.
#[cfg(target_os = "linux")]
#[test]
fn a_spill_dir_that_is_not_utf8_is_accepted_and_used() {
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;
    let instream = |sock: &Path| {
        let mut data = eicar().to_vec();
        data.resize(4096, b' ');
        let mut s = std::os::unix::net::UnixStream::connect(sock).unwrap();
        s.write_all(b"zINSTREAM\0").unwrap();
        s.write_all(&4096u32.to_be_bytes()).unwrap();
        s.write_all(&data).unwrap();
        s.write_all(&0u32.to_be_bytes()).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    };
    for by_variable in [false, true] {
        let parent = TempDir::new().unwrap();
        let dir = parent.path().join(std::ffi::OsStr::from_bytes(b"sp\xe9"));
        std::fs::create_dir(&dir).unwrap();
        let threshold = std::ffi::OsStr::new("1024");
        let d = if by_variable {
            Daemon::start_os(
                "077",
                None,
                &[std::ffi::OsStr::new("--spill-threshold-bytes"), threshold],
                &[("EXAV_SPILL_DIR", dir.as_os_str())],
            )
        } else {
            Daemon::start_os(
                "077",
                None,
                &[
                    std::ffi::OsStr::new("--spill-dir"),
                    dir.as_os_str(),
                    std::ffi::OsStr::new("--spill-threshold-bytes"),
                    threshold,
                ],
                &[],
            )
        };
        let reply = instream(&d.sock);
        assert!(
            reply.contains("Eicar-Test-Signature FOUND"),
            "variable {by_variable}: {reply:?}"
        );
        std::fs::remove_dir(&dir).unwrap();
        let reply = instream(&d.sock);
        assert!(
            reply.starts_with("stream: temporary file: ") && reply.ends_with(" ERROR\0"),
            "variable {by_variable}: the spill must go to the directory: {reply:?}"
        );
    }
}

/// What was held of a stream too large to hold is scanned: a detection in it is
/// found, as in the start of a file past `--max-input-bytes`.
#[test]
fn a_detection_in_what_was_held_of_a_stream_is_found() {
    use std::io::Write;
    let d = Daemon::start(
        "077",
        &["--spill-dir", "off", "--spill-threshold-bytes", "1M"],
    );
    let mut body = eicar().to_vec();
    body.resize(4 << 20, b'A');
    let ask = |verb: &str| {
        let mut s = std::os::unix::net::UnixStream::connect(&d.sock).unwrap();
        s.write_all(format!("z{verb}\0").as_bytes()).unwrap();
        for c in body.chunks(1 << 20) {
            s.write_all(&(c.len() as u32).to_be_bytes()).unwrap();
            s.write_all(c).unwrap();
        }
        s.write_all(&0u32.to_be_bytes()).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out)
            .trim_end_matches('\0')
            .to_string()
    };
    // The oracle: the same bytes as a file, scanned as far as the same size.
    let f = d.file("held.bin", &body);
    let out = exav()
        .arg("-d")
        .arg(d._db.path())
        .args(["--quiet", "--max-input-bytes", "1M"])
        .arg(&f)
        .output()
        .unwrap();
    let local = String::from_utf8_lossy(&out.stdout);
    let name = local
        .trim()
        .strip_prefix(&format!("{}: ", f.display()))
        .and_then(|l| l.strip_suffix(" FOUND"))
        .unwrap_or_else(|| panic!("{local}"))
        .to_string();
    assert_eq!(ask("INSTREAM"), format!("stream: {name} FOUND"));
    let json = ask("EXINSTREAM");
    assert!(json.contains("\"status\":\"FOUND\""), "{json}");
    assert!(json.contains(&format!("\"{name}\"")), "{json}");
}

/// A job cut off by `--max-scan-secs` is answered, not closed in silence: a
/// connection that ends with no reply reads as a clean scan to some clients.
#[test]
fn a_job_still_scanning_when_its_time_runs_out_gets_an_answer() {
    use std::io::{Read, Write};
    let d = Daemon::start("077", &["--max-scan-secs", "1"]);
    // Sparse: seconds of scanning, and no disk.
    let f = d.dir.path().join("zeros.bin");
    std::fs::File::create(&f).unwrap().set_len(2 << 30).unwrap();
    let mut s = std::os::unix::net::UnixStream::connect(&d.sock).unwrap();
    s.write_all(format!("zSCAN {}\0", f.display()).as_bytes())
        .unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let reply = String::from_utf8_lossy(&out);
    assert!(
        reply.contains("exceeded --max-scan-secs LIMITS-EXCEEDED ERROR"),
        "{reply:?}"
    );
}

/// The CPU limit is per job. `RLIMIT_CPU` counts a process's whole life, so set
/// once per worker it killed whichever job ran when the jobs before it had used
/// the budget between them, and that job got no reply.
#[test]
fn the_cpu_limit_is_per_job_not_per_worker() {
    use std::io::{Read, Write};
    let d = Daemon::start("077", &["--workers", "1", "--max-scan-secs", "1"]);
    // Random bytes, so the scan is CPU work rather than a cache hit; few
    // enough that one job stays well under the limit in a debug build on a
    // loaded machine.
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let body: Vec<u8> = (0..2 << 20)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect();
    let f = d.file("noise.bin", &body);
    let start = Instant::now();
    let mut jobs = 0;
    // Until the jobs have used three times the limit between them, so the
    // whole-life limit this replaced is certain to have been crossed.
    #[cfg(target_os = "linux")]
    let worker = {
        // Up and forked.
        assert_eq!(ping(&d), "PONG");
        let pids = workers_of(d.child.id());
        assert_eq!(pids.len(), 1, "{pids:?}");
        pids[0]
    };
    #[cfg(target_os = "linux")]
    let more = || cpu_secs(worker) < 3.0;
    #[cfg(not(target_os = "linux"))]
    let more = || start.elapsed() < Duration::from_secs(4);
    while more() || jobs < 5 {
        assert!(start.elapsed() < Duration::from_secs(300), "{jobs} jobs");
        let mut s = std::os::unix::net::UnixStream::connect(&d.sock).unwrap();
        s.write_all(format!("zSCAN {}\0", f.display()).as_bytes())
            .unwrap();
        s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        let reply = String::from_utf8_lossy(&out);
        assert!(
            reply.trim_end_matches('\0').ends_with("OK"),
            "job {jobs} after {:?}: {reply:?}",
            start.elapsed()
        );
        jobs += 1;
    }
    #[cfg(target_os = "linux")]
    assert_eq!(
        workers_of(d.child.id()),
        [worker],
        "the worker was replaced"
    );
}

/// User plus system CPU seconds `pid` has used, from `/proc/<pid>/stat`.
#[cfg(target_os = "linux")]
fn cpu_secs(pid: u32) -> f64 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    // Fields 14 and 15, counted after the `(comm)` that may hold spaces.
    let rest: Vec<&str> = stat
        .rsplit_once(')')
        .unwrap()
        .1
        .split_whitespace()
        .collect();
    let ticks: u64 = rest[11].parse::<u64>().unwrap() + rest[12].parse::<u64>().unwrap();
    // SAFETY: `sysconf` has no memory precondition.
    ticks as f64 / unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64
}

/// The processes whose parent is `pid`.
#[cfg(target_os = "linux")]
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

/// The workers among `pid`'s children: the processes holding connections do not
/// raise their `oom_score_adj`.
#[cfg(target_os = "linux")]
fn workers_of(pid: u32) -> Vec<u32> {
    children_of(pid)
        .into_iter()
        .filter(|c| {
            std::fs::read_to_string(format!("/proc/{c}/oom_score_adj"))
                .is_ok_and(|s| s.trim() == "1000")
        })
        .collect()
}

/// One `zPING` over a fresh connection.
#[cfg(target_os = "linux")]
fn ping(d: &Daemon) -> String {
    use std::io::Write;
    let mut s = std::os::unix::net::UnixStream::connect(&d.sock).unwrap();
    s.write_all(b"zPING\0").unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out)
        .trim_end_matches('\0')
        .to_string()
}

/// `--max-jobs-per-worker off` never recycles the worker, where a count does.
#[cfg(target_os = "linux")]
#[test]
fn max_jobs_per_worker_off_keeps_the_worker() {
    // Every worker seen across six jobs.
    let seen = |limit: &str| {
        let d = Daemon::start("077", &["--workers", "1", "--max-jobs-per-worker", limit]);
        let mut all = std::collections::BTreeSet::new();
        let f = d.file("job.txt", b"one job");
        for _ in 0..6 {
            // A scan, as a `PING` takes no worker.
            use std::io::Write;
            let mut s = std::os::unix::net::UnixStream::connect(&d.sock).unwrap();
            s.write_all(format!("zSCAN {}\0", f.display()).as_bytes())
                .unwrap();
            let mut out = Vec::new();
            let _ = s.read_to_end(&mut out);
            assert!(out.ends_with(b"OK\0"), "{limit}: {out:?}");
            std::thread::sleep(Duration::from_millis(200));
            all.extend(workers_of(d.child.id()));
        }
        all
    };
    // The control: a recycle is something this can see.
    assert!(seen("2").len() >= 2);
    assert_eq!(seen("off").len(), 1);
}

/// `EXINSTREAM` answers a stream it could not hold as `INSTREAM` does: partial,
/// over a limit, not an error. `MULTI` answers it for that file alone.
#[test]
fn an_unexaminable_exinstream_is_partial_too() {
    use std::io::{Read, Write};
    let d = Daemon::start(
        "077",
        &["--spill-dir", "off", "--spill-threshold-bytes", "1M"],
    );
    let big = vec![b'A'; 4 << 20];
    let chunks = |body: &[u8]| {
        let mut m = Vec::new();
        for c in body.chunks(1 << 20) {
            m.extend_from_slice(&(c.len() as u32).to_be_bytes());
            m.extend_from_slice(c);
        }
        m.extend_from_slice(&0u32.to_be_bytes());
        m
    };
    let ask = |msg: &[u8]| {
        let mut s = std::os::unix::net::UnixStream::connect(&d.sock).unwrap();
        s.write_all(msg).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        let text = String::from_utf8_lossy(&out)
            .trim_end_matches('\0')
            .to_string();
        serde_json::from_str::<serde_json::Value>(&text)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {text}"))
    };

    let one = ask(&[&b"zEXINSTREAM\0"[..], &chunks(&big)].concat());
    assert_eq!(one["status"], "PARTIAL", "{one}");
    assert_eq!(one["category"], "LIMITS-EXCEEDED", "{one}");

    let mut multi = b"zEXINSTREAM MULTI\0".to_vec();
    for (name, body) in [("big.bin", &big[..]), ("eicar.txt", eicar())] {
        multi.extend_from_slice(&(name.len() as u32).to_be_bytes());
        multi.extend_from_slice(name.as_bytes());
        multi.extend_from_slice(&chunks(body));
    }
    multi.extend_from_slice(&0u32.to_be_bytes());
    let many = ask(&multi);
    assert_eq!(many["files"][0]["category"], "LIMITS-EXCEEDED", "{many}");
    assert_eq!(many["files"][1]["status"], "FOUND", "{many}");
}

/// Send one `EXINSTREAM MULTI` request of `files`, and read its JSON reply.
fn ask_multi_files(d: &Daemon, files: &[(&str, &[u8])]) -> serde_json::Value {
    use std::io::{Read, Write};
    let mut m = b"zEXINSTREAM MULTI\0".to_vec();
    for (name, body) in files {
        m.extend_from_slice(&(name.len() as u32).to_be_bytes());
        m.extend_from_slice(name.as_bytes());
        m.extend_from_slice(&(body.len() as u32).to_be_bytes());
        m.extend_from_slice(body);
        m.extend_from_slice(&0u32.to_be_bytes());
    }
    m.extend_from_slice(&0u32.to_be_bytes());
    let mut s = std::os::unix::net::UnixStream::connect(&d.sock).unwrap();
    s.write_all(&m).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out)
        .trim_end_matches('\0')
        .to_string();
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("not JSON ({e}): {text}"))
}

/// A name with characters that reorder or end a line comes back in the JSON of
/// a set as it was sent, in both worker models, and is written escaped.
#[test]
fn a_set_with_an_odd_name_is_answered_in_json() {
    let name = "a\u{202e}\u{85}\u{7f}\nb";
    for workers in ["1", "threads"] {
        let d = Daemon::start("077", &["--workers", workers]);
        let reply = ask_multi_files(&d, &[(name, b"one"), ("c", eicar())]);
        assert_eq!(reply["files"][0]["name"], name, "{workers}: {reply}");
        assert_eq!(reply["files"][1]["status"], "FOUND", "{workers}: {reply}");
    }
}

/// `--max-request-files` is the most files of one request.
#[test]
fn a_request_of_more_files_than_the_setting_says_is_refused() {
    let files: [(&str, &[u8]); 3] = [("a", b"one"), ("b", b"two"), ("c", b"three")];
    let d = Daemon::start("077", &["--max-request-files", "2"]);
    let reply = ask_multi_files(&d, &files).to_string();
    assert!(
        reply.contains("more than 2 files in one request (--max-request-files)"),
        "{reply}"
    );
    let d = Daemon::start("077", &["--max-request-files", "off"]);
    let reply = ask_multi_files(&d, &files);
    assert_eq!(reply["files"].as_array().map(Vec::len), Some(3), "{reply}");
}

/// The files of one request share `--spill-threshold-bytes` of memory: the
/// next one spills, and with nowhere to spill to it is a limit, unless
/// `--max-process-bytes` is what bounds the memory.
#[test]
fn the_files_of_a_request_share_the_memory_one_upload_has() {
    let body = [b'a'; 800];
    let files: [(&str, &[u8]); 3] = [("first", &body), ("second", &body), ("third", &body)];
    let third = |args: &[&str]| {
        let d = Daemon::start("077", &[&["--spill-threshold-bytes", "1K"], args].concat());
        let reply = ask_multi_files(&d, &files);
        assert_eq!(reply["files"][0]["status"], "OK", "{args:?} {reply}");
        reply["files"][2].clone()
    };
    // The second file spills, and leaves no room for the third.
    let budget = ["--max-spill-bytes", "1K", "--max-total-spill-bytes", "1K"];
    for workers in ["1", "threads"] {
        let spilled = third(&[&["--workers", workers][..], &budget].concat());
        assert_eq!(spilled["category"], "LIMITS-EXCEEDED", "{spilled}");
        assert!(
            spilled.to_string().contains("--max-total-spill-bytes"),
            "{spilled}"
        );
    }
    let off = third(&["--workers", "threads", "--spill-dir", "off"]);
    assert_eq!(off["category"], "LIMITS-EXCEEDED", "{off}");
    assert!(off.to_string().contains("--spill-threshold-bytes"), "{off}");
    // The pool's front has a bound of its own, and so does a thread model
    // that is given one: each file keeps the threshold.
    for args in [
        &["--workers", "1"][..],
        &["--workers", "threads", "--max-process-bytes", "2G"],
    ] {
        let held = third(&[&["--spill-dir", "off"], args].concat());
        assert_eq!(held["status"], "OK", "{args:?} {held}");
    }
}

/// `--max-database-bytes` is the most a signature file may take, and `off`
/// lifts it.
#[test]
fn a_database_past_the_setting_is_not_loaded() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("a.ndb");
    std::fs::write(&db, b"Test.Sig:0:*:4142434445464748\n").unwrap();
    let scan = |max: &str| {
        let out = exav()
            .args(["--max-database-bytes", max, "-d"])
            .arg(&db)
            .arg(&db)
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let (code, err) = scan("10");
    assert_eq!(code, Some(2), "{err}");
    assert!(
        err.contains("past 10 bytes (--max-database-bytes)"),
        "{err}"
    );
    let (code, err) = scan("off");
    assert_eq!(code, Some(0), "{err}");
}

/// A stream the daemon turns down before scanning (over `--max-input-bytes`,
/// or with nowhere to hold it) is a partial like any other, so `--partial-as`
/// decides it on `INSTREAM` and `EXINSTREAM` alike.
#[test]
fn a_stream_turned_down_follows_partial_as() {
    use std::io::Write;
    fn chunks(body: &[u8], terminate: bool) -> Vec<u8> {
        let mut m = Vec::new();
        for c in body.chunks(1 << 20) {
            m.extend_from_slice(&(c.len() as u32).to_be_bytes());
            m.extend_from_slice(c);
        }
        if terminate {
            m.extend_from_slice(&0u32.to_be_bytes());
        }
        m
    }
    fn ask(d: &Daemon, verb: &str, body: &[u8], terminate: bool) -> String {
        let mut s = std::os::unix::net::UnixStream::connect(&d.sock).unwrap();
        s.write_all(format!("z{verb}\0").as_bytes()).unwrap();
        s.write_all(&chunks(body, terminate)).unwrap();
        s.shutdown(std::net::Shutdown::Write).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out)
            .trim_end_matches('\0')
            .to_string()
    }
    fn multi(name: &str, body: &[u8]) -> Vec<u8> {
        let mut m = (name.len() as u32).to_be_bytes().to_vec();
        m.extend_from_slice(name.as_bytes());
        m.extend_from_slice(&chunks(body, true));
        m.extend_from_slice(&0u32.to_be_bytes());
        m
    }
    fn ask_multi(d: &Daemon, body: &[u8]) -> String {
        let mut s = std::os::unix::net::UnixStream::connect(&d.sock).unwrap();
        s.write_all(b"zEXINSTREAM MULTI\0").unwrap();
        s.write_all(&multi("f.bin", body)).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out)
            .trim_end_matches('\0')
            .to_string()
    }
    let big = vec![b'A'; 3 << 20];
    let limits = [
        "--max-input-bytes",
        "2M",
        "--spill-dir",
        "off",
        "--spill-threshold-bytes",
        "4M",
    ];
    let spill = ["--spill-dir", "off", "--spill-threshold-bytes", "1M"];

    // Default policy: the flag the limit comes from is the one exav has.
    let d = Daemon::start("077", &limits);
    let line = ask(&d, "INSTREAM", &big, true);
    assert!(
        line.contains("max-input-bytes") && line.ends_with("LIMITS-EXCEEDED ERROR"),
        "{line}"
    );
    let json = ask(&d, "EXINSTREAM", &big, true);
    assert!(json.contains("max-input-bytes"), "{json}");
    assert!(!json.contains("max-filesize"), "{json}");
    drop(d);

    for (policy, instream, status) in [
        ("ok", "stream: OK", "\"status\":\"OK\""),
        // The name a file over the limit gets, since it is the same scan.
        (
            "found",
            "stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND",
            "\"status\":\"FOUND\"",
        ),
    ] {
        let d = Daemon::start("077", &[&limits[..], &["--partial-as", policy]].concat());
        assert_eq!(ask(&d, "INSTREAM", &big, true), instream, "{policy}");
        let json = ask(&d, "EXINSTREAM", &big, true);
        assert!(json.contains(status), "{policy}: {json}");
        let json = ask_multi(&d, &big);
        assert!(json.contains(status), "{policy}: {json}");
    }

    let d = Daemon::start("077", &[&spill[..], &["--partial-as", "ok"]].concat());
    assert_eq!(ask(&d, "INSTREAM", &big, true), "stream: OK");
    let json = ask(&d, "EXINSTREAM", &big, true);
    assert!(json.contains("\"status\":\"OK\""), "{json}");
    let json = ask_multi(&d, &big);
    assert!(json.contains("\"status\":\"OK\""), "{json}");

    // A stream the client never finished is not an object exav could not
    // examine but a request that never arrived, so no policy passes it: an
    // `OK` there is a verdict for whoever hangs up after a benign head.
    let line = ask(&d, "INSTREAM", b"head", false);
    assert!(
        line.ends_with(" ERROR") && !line.contains("UNSCANNABLE"),
        "{line}"
    );
    let json = ask(&d, "EXINSTREAM", b"head", false);
    assert!(json.contains("\"status\":\"ERROR\""), "{json}");
    assert!(!json.contains("category"), "{json}");
}

/// `--json` is a machine stream: the informational lines `-v` prints would be
/// parse errors in it.
#[test]
fn verbose_stays_out_of_the_json_stream() {
    let d = Daemon::start("077", &[]);
    let clean = d.file("clean.txt", b"nothing here\n");
    let (_, stdout) = d.client(&["-v", "--json"], &[&clean]);
    for line in stdout.lines().filter(|l| !l.trim().is_empty()) {
        serde_json::from_str::<serde_json::Value>(line)
            .unwrap_or_else(|e| panic!("every line must be JSON ({e}): {line:?}"));
    }
}

/// A directory names a tree in client mode, with or without `-r`, and
/// `--no-recursive` bounds it there exactly as it does locally.
///
/// `clamdscan` has no `-r`, so a command line migrated from it hands the client
/// a bare directory. Answering for one file in it and exiting 0 is a clean
/// verdict over a tree that holds a detection, which is the one thing a scanner
/// may never report, so the default has to be the whole tree.
///
/// Asking for the top level is a different matter: `--no-recursive` is exav's
/// own flag and the caller typed it. The client does its own walking, so it is
/// the one part of a client run that *can* honour it, and a flag accepted and
/// dropped is how a scan of two files comes back looking like a scan of the
/// tree. Same flag, same meaning, whichever end holds the database.
#[test]
fn a_directory_recurses_by_default_and_no_recursive_bounds_it() {
    let d = Daemon::start("077", &[]);
    let t = infected_tree();

    let (bare_code, bare) = d.client(&[], &[t.path()]);
    assert!(
        bare.contains("eicar.com: Eicar-Test-Signature FOUND"),
        "a detection anywhere in the tree must be reported: {bare}"
    );
    assert_eq!(bare_code, 1, "and the exit code must say so: {bare}");
    assert!(
        bare.contains("sub/deep.txt"),
        "a bare directory is the whole tree: {bare}"
    );

    let (r_code, shallow) = d.client(&["--no-recursive"], &[t.path()]);
    assert!(
        !shallow.contains("sub/deep.txt"),
        "`--no-recursive` stops at the directory's own files: {shallow}"
    );
    assert!(
        shallow.contains("eicar.com: Eicar-Test-Signature FOUND"),
        "and still answers for the files it did reach: {shallow}"
    );
    assert_eq!(r_code, bare_code, "a detection is still a detection");
    assert!(
        verdicts(&bare).len() > verdicts(&shallow).len(),
        "the bounded walk must be the smaller one"
    );
}

/// The summary counts what the daemon answered about, not how many commands the
/// client sent. A tree of three answered as `Scanned files: 1` is the same lost
/// reply the exit code would be computed from.
#[test]
fn the_summary_counts_every_file_the_daemon_answered_for() {
    let d = Daemon::start("077", &[]);
    let t = infected_tree();

    let (_, stdout) = d.client(&[], &[t.path()]);
    assert_eq!(
        summary_count(&stdout, "Scanned files:"),
        3,
        "three files in the tree, three verdicts: {stdout}"
    );
    assert_eq!(summary_count(&stdout, "Infected files:"), 1, "{stdout}");
    assert_eq!(
        verdicts(&stdout).len(),
        3,
        "every file gets its own line: {stdout}"
    );
}

/// A directory and a file in one run. Both are answered on the same session, so
/// a reply left unread by the first command is read as the second's answer,
/// which loses the file's verdict and misattributes the tree's.
#[test]
fn a_directory_beside_a_file_keeps_every_answer() {
    let d = Daemon::start("077", &[]);
    let t = infected_tree();
    let lone = d.file("lone.txt", b"nothing here\n");

    let (code, stdout) = d.client(&[], &[t.path(), &lone]);
    assert!(
        stdout.contains(&format!("{}: OK", lone.display())),
        "the file named after the tree must get its own verdict: {stdout}"
    );
    assert!(
        stdout.contains("eicar.com: Eicar-Test-Signature FOUND"),
        "{stdout}"
    );
    assert_eq!(summary_count(&stdout, "Scanned files:"), 4, "{stdout}");
    assert_eq!(code, 1, "{stdout}");
}

/// The client does its own walk, so it names what it does not send.
#[test]
fn a_client_walk_names_what_it_does_not_send() {
    let d = Daemon::start("077", &[]);
    let t = infected_tree();
    std::os::unix::fs::symlink("clean.txt", t.path().join("link")).unwrap();

    let (code, stdout) = d.client(&[], &[t.path()]);
    let line = format!("{}: Symbolic link\n", t.path().join("link").display());
    assert!(stdout.contains(&line), "{stdout}");
    assert_eq!(summary_count(&stdout, "Scanned files:"), 3, "{stdout}");
    assert_eq!(code, 1, "{stdout}");
}

/// `--all-matches` over a tree. The flag changes how many signatures a file can
/// report, not how many files are looked at: the tree is still answered file by
/// file and counted the same way.
#[test]
fn allmatch_answers_for_every_file_in_a_tree() {
    let d = Daemon::start("077", &[]);
    let t = infected_tree();

    let (code, stdout) = d.client(&["--all-matches"], &[t.path()]);
    assert!(
        stdout.contains("eicar.com: Eicar-Test-Signature FOUND"),
        "{stdout}"
    );
    assert_eq!(
        summary_count(&stdout, "Scanned files:"),
        3,
        "one count per file, whatever the number of matches: {stdout}"
    );
    assert_eq!(code, 1, "{stdout}");
}

/// `--all-matches` on a file the daemon could not fully examine is partial, as
/// without the flag; it used to exit 0.
#[test]
fn allmatch_reports_a_partial_file() {
    let d = Daemon::start("077", &[]);
    let dir = TempDir::new().unwrap();
    let mut gz = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    gz.extend_from_slice(&[0xff; 64]);
    std::fs::write(dir.path().join("damaged.gz"), gz).unwrap();

    let (code, stdout) = d.client(&["--all-matches"], &[dir.path()]);
    assert!(stdout.contains("UNSCANNABLE"), "{stdout}");
    assert_eq!(code, 3, "{stdout}");
}

/// `--all-matches` over a byte-split set. No part decodes on its own, so scanning
/// the parts as the files they are finds nothing; the set has to be rejoined
/// whichever flag was passed, or the answer is clean over an archive nobody
/// opened.
#[test]
fn allmatch_rejoins_a_split_set() {
    let d = Daemon::start("077", &[]);
    let dir = TempDir::new().unwrap();
    // Cut through the middle of the signature, so no part can match by itself.
    std::fs::write(dir.path().join("e.zip.001"), &eicar()[..34]).unwrap();
    std::fs::write(dir.path().join("e.zip.002"), &eicar()[34..]).unwrap();

    let (code, stdout) = d.client(&["--all-matches"], &[dir.path()]);
    assert_eq!(
        stdout.matches("FOUND (in e.zip)").count(),
        2,
        "each part carries the archive's verdict: {stdout}"
    );
    assert_eq!(summary_count(&stdout, "Scanned files:"), 2, "{stdout}");
    assert_eq!(code, 1, "{stdout}");
}

/// The client's contract with the protocol is per COMMAND, not per file: every
/// reply message a command produced has to reach the user.
///
/// A daemon of the test's own answers one `SCAN` with two messages, which is
/// what a real one does whenever the path it was handed names more than one
/// file. A client that reads a fixed single line reports the first and drops
/// the second, and the second is the detection here.
#[test]
fn every_reply_message_of_a_scan_is_reported() {
    use std::io::Write;
    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("fake.sock");
    let target = dir.path().join("a.txt");
    std::fs::write(&target, b"nothing here\n").unwrap();

    let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let server = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().expect("the client connected");
        // The command, then the answer, and the connection closed, as a
        // daemon does outside a session.
        let mut cmd = Vec::new();
        let mut chunk = [0u8; 1024];
        while !cmd.contains(&0) {
            let n = s.read(&mut chunk).expect("the command");
            assert!(n > 0, "the client hung up");
            cmd.extend_from_slice(&chunk[..n]);
        }
        s.write_all(b"/t/one: OK\0/t/two: Eicar-Test-Signature FOUND\0")
            .expect("the answer is read");
    });

    let out = exav()
        .arg("--connect")
        .arg(&sock)
        .arg(&target)
        .output()
        .expect("run the client");
    let stdout = String::from_utf8_lossy(&out.stdout);
    server.join().expect("the test daemon finished");

    assert!(
        stdout.contains("/t/one: OK"),
        "the first reply message: {stdout}"
    );
    assert!(
        stdout.contains("/t/two: Eicar-Test-Signature FOUND"),
        "and the second one, which is the whole verdict: {stdout}"
    );
    assert_eq!(summary_count(&stdout, "Scanned files:"), 2, "{stdout}");
    assert_eq!(out.status.code(), Some(1), "{stdout}");
}

/// The premise the client's session framing rests on: one command, any number
/// of replies. `SCAN` over a directory answers once per file, every message
/// tagged with the same command id and nothing marking the last, so a client
/// that reads a fixed line count drops verdicts, and the one it sends behind
/// the scan (`PING`) is what tells it the scan has finished talking.
#[test]
fn a_session_command_can_answer_more_than_once() {
    use std::io::Write;
    let d = Daemon::start("077", &[]);
    let t = infected_tree();

    let mut s = std::os::unix::net::UnixStream::connect(&d.sock).unwrap();
    let req = format!("zIDSESSION\0zSCAN {}\0zPING\0zEND\0", t.path().display());
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw);
    let msgs: Vec<&str> = text.split('\0').filter(|m| !m.is_empty()).collect();

    assert_eq!(
        msgs.len(),
        4,
        "three files answered, then the marker: {msgs:?}"
    );
    assert!(
        msgs[..3].iter().all(|m| m.starts_with("1: ")),
        "every verdict answers the first command: {msgs:?}"
    );
    assert!(
        msgs.iter()
            .any(|m| m.contains("Eicar-Test-Signature FOUND")),
        "{msgs:?}"
    );
    assert_eq!(
        msgs[3], "2: PONG",
        "the marker arrives after the scan it follows, under its own id: {msgs:?}"
    );
}

/// An `INSTREAM` body as one chunk, and the empty one that ends it.
fn chunked(body: &[u8]) -> Vec<u8> {
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(body);
    out.extend_from_slice(&[0; 4]);
    out
}

/// What the daemon sends for `request` before it closes the connection.
fn exchange(d: &Daemon, request: &[u8]) -> String {
    use std::io::Write;
    let mut s = std::os::unix::net::UnixStream::connect(&d.sock).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    s.write_all(request).unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

/// Every command of the pool's clamd listener, answered by whichever process
/// takes it: the front itself, or a worker it hands the command to.
#[test]
fn every_verb_is_answered_in_the_pool() {
    let d = Daemon::start("077", &["--workers", "1", "--allow-shutdown"]);
    let bad = d.file("bad.txt", eicar());
    let bad = bad.display();
    let dir = d.dir.path().display();
    const FOUND: &str = "Eicar-Test-Signature FOUND";

    assert_eq!(exchange(&d, b"zPING\0"), "PONG\0");
    assert_eq!(exchange(&d, b"nPING\n"), "PONG\n");
    let version = exchange(&d, b"zVERSION\0");
    assert!(version.starts_with("ClamAV "), "{version:?}");
    let commands = exchange(&d, b"zVERSIONCOMMANDS\0");
    assert!(commands.contains("INSTREAM"), "{commands:?}");
    let stats = exchange(&d, b"zSTATS\0");
    assert!(
        stats.trim_end_matches('\0').ends_with("END\n") || stats.contains("END"),
        "{stats:?}"
    );

    assert_eq!(
        exchange(&d, format!("zSCAN {bad}\0").as_bytes()),
        format!("{bad}: {FOUND}\0")
    );
    for verb in ["CONTSCAN", "MULTISCAN", "ALLMATCHSCAN"] {
        let said = exchange(&d, format!("z{verb} {dir}\0").as_bytes());
        assert!(
            said.contains(&format!("{bad}: {FOUND}\0")),
            "{verb}: {said:?}"
        );
    }

    let stream = |verb: &str, body: &[u8]| {
        let mut request = format!("z{verb}\0").into_bytes();
        request.extend(chunked(body));
        exchange(&d, &request)
    };
    assert_eq!(stream("INSTREAM", eicar()), format!("stream: {FOUND}\0"));
    assert_eq!(stream("INSTREAM", b"nothing here"), "stream: OK\0");
    let json = stream("EXINSTREAM", eicar());
    assert!(json.contains("\"status\":\"FOUND\""), "{json:?}");
    let mut multi = b"zEXINSTREAM MULTI\0".to_vec();
    multi.extend_from_slice(&5u32.to_be_bytes());
    multi.extend_from_slice(b"a.txt");
    multi.extend(chunked(eicar()));
    multi.extend_from_slice(&[0; 4]);
    let json = exchange(&d, &multi);
    assert!(
        json.contains("\"a.txt\"") && json.contains("\"status\":\"FOUND\""),
        "{json:?}"
    );

    // A session: commands pipelined, the front's and the workers' in order.
    let mut session = b"zIDSESSION\0zPING\0zINSTREAM\0".to_vec();
    session.extend(chunked(eicar()));
    session.extend_from_slice(format!("zSCAN {bad}\0zVERSION\0zEND\0").as_bytes());
    let said = exchange(&d, &session);
    let said: Vec<&str> = said.split_terminator('\0').collect();
    assert_eq!(said.len(), 4, "{said:?}");
    assert_eq!(
        said[..3],
        [
            "1: PONG".to_string(),
            format!("2: stream: {FOUND}"),
            format!("3: {bad}: {FOUND}"),
        ]
    );
    assert!(said[3].starts_with("4: ClamAV "), "{said:?}");

    let reload = exchange(&d, b"zRELOAD\0");
    assert_eq!(reload, "RELOADING\0");
    assert_eq!(exchange(&d, b"zPING\0"), "PONG\0");
    let mut d = d;
    let _ = exchange(&d, b"zSHUTDOWN\0");
    let deadline = Instant::now() + Duration::from_secs(60);
    while d.child.try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < deadline,
            "SHUTDOWN did not stop the daemon"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// `byte` with `file`'s descriptor, as `FILDES` wants it.
fn send_descriptor(socket: &std::os::unix::net::UnixStream, file: &std::fs::File) {
    use std::os::fd::AsRawFd;
    let fd = file.as_raw_fd();
    let byte = 0u8;
    let mut iov = libc::iovec {
        iov_base: std::ptr::from_ref(&byte).cast_mut().cast(),
        iov_len: 1,
    };
    // Room for one descriptor, aligned as a control message.
    let mut control = [0u64; 8];
    // SAFETY: `msghdr` is plain data; all zeros is an empty message.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    // SAFETY: `CMSG_SPACE` only computes a length.
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(4) } as _;
    // SAFETY: `control` is larger than one header with one descriptor, and every
    // pointer in `msg` outlives the call.
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&msg);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(4) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(header).cast(), fd);
        assert_eq!(libc::sendmsg(socket.as_raw_fd(), &msg, 0), 1);
    }
}

/// Descriptors passed one after the other in a session: each command scans its
/// own, through the front and to the worker.
#[test]
fn passed_descriptors_of_a_session_are_not_mixed_up() {
    use std::io::Write;
    let d = Daemon::start("077", &["--workers", "2"]);
    let bad = d.file("bad.txt", eicar());
    let good = d.file("good.txt", b"nothing here\n");
    let mut s = std::os::unix::net::UnixStream::connect(&d.sock).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    s.write_all(b"zIDSESSION\0").unwrap();
    for f in [&bad, &good, &bad] {
        s.write_all(b"zFILDES\0").unwrap();
        send_descriptor(&s, &std::fs::File::open(f).unwrap());
    }
    s.write_all(b"zEND\0").unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out),
        "1: fd: Eicar-Test-Signature FOUND\x002: fd: OK\x003: fd: Eicar-Test-Signature FOUND\0"
    );
}

/// The uploads being received are held in memory up to `--max-process-bytes` in
/// all, whatever each one's share of `--spill-threshold-bytes`.
#[test]
fn the_uploads_in_memory_are_bounded_in_all() {
    use std::io::Write;
    let d = Daemon::start(
        "077",
        &[
            "--workers",
            "1",
            "--max-process-bytes",
            "300M",
            "--spill-threshold-bytes",
            "1G",
            "--spill-dir",
            "off",
        ],
    );
    let block = vec![0u8; 1 << 20];
    let begin = |mebibytes: u32| {
        let mut s = std::os::unix::net::UnixStream::connect(&d.sock).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(120))).unwrap();
        s.write_all(b"zINSTREAM\0").unwrap();
        s.write_all(&(mebibytes << 20).to_be_bytes()).unwrap();
        for _ in 0..mebibytes {
            s.write_all(&block).unwrap();
        }
        s
    };
    let end = |mut s: std::os::unix::net::UnixStream| {
        s.write_all(&[0; 4]).unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).unwrap();
        String::from_utf8_lossy(&out).into_owned()
    };
    // Held, and not ended.
    let first = begin(250);
    let said = end(begin(100));
    assert!(
        said.contains("the uploads being received take all of --max-process-bytes")
            && said.contains("LIMITS-EXCEEDED ERROR"),
        "{said:?}"
    );
    // Its room comes back when it goes.
    drop(first);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(end(begin(100)), "stream: OK\0");
}
