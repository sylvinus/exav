//! Persistent daemon mode: load the database once, then serve scan requests
//! over a socket so callers pay no per-scan cold-start cost.
//!
//! The wire protocol is a subset of the `clamd` protocol, so existing
//! tooling (`clamdscan`, milters, `clamd` client libraries) can talk to exav
//! unchanged. Commands may be framed with a `z` prefix (NUL-terminated) or `n`
//! prefix (newline-terminated); replies use the same terminator.
//!
//! Supported commands:
//!   `PING`                 -> `PONG`
//!   `VERSION`              -> `exav <version>`
//!   `STATS`                -> a short status block ending with `END`
//!   `RELOAD`               -> `RELOADING`; the supervisor re-reads the
//!                             signatures (in the prefork pool, re-forking the
//!                             workers with them), as `SIGUSR2` does. The
//!                             mechanism a stock `freshclam`'s `NotifyClamd`
//!                             drives
//!   `SCAN <path>`          -> `<path>: OK` / `<path>: <sig> FOUND` / `… ERROR`
//!   `CONTSCAN <path>`      -> recurse a directory, one reply line per file
//!   `MULTISCAN <path>`     -> alias of CONTSCAN
//!   `INSTREAM`             -> scan a `<u32 len><data>…<u32 0>` chunked stream.
//!                             The payload is materialized to a seekable source
//!                             (kept in RAM when small, spilled to an auto-deleted
//!                             temp file when large) and given the FULL
//!                             container-aware scan, so malware inside an archive
//!                             is detected, matching clamd. Bounded by
//!                             `--max-input-bytes` (disk is the ceiling). Reply
//!                             `stream: …`
//!   `EXINSTREAM`           -> exav extension: same chunk framing as INSTREAM, but
//!                             the payload is buffered (≤ `--max-input-bytes`) and
//!                             run through full container-aware analysis, and the
//!                             reply is ONE line of compact JSON with the nested
//!                             match location. Schema (compact, no raw newlines):
//!                               {"status":"OK","v":1}
//!                               {"v":1,"status":"FOUND","signature":S
//!                                 [,"location":"outer.zip/…/inside.txt"]}
//!                                 (location present only for a NESTED hit; it is
//!                                 the `/`-joined container member-name path from
//!                                 the stream to the matched leaf; control bytes
//!                                 sanitised, capped ~512 chars)
//!                               {"v":1,"status":"PARTIAL","category":C[,"reason":R]}
//!                                 (C ∈ LIMITS-EXCEEDED / UNSCANNABLE /
//!                                 PASSWORD-PROTECTED; a stream that was not
//!                                 fully scanned is PARTIAL unless `--partial-as`
//!                                 says otherwise)
//!                               {"v":1,"status":"ERROR","reason":R}
//!                                 (transient/infra failure the client may retry,
//!                                 a stream that ended before its terminator,
//!                                 or a PARTIAL under `--partial-as error`)
//!                             `status` is the same four-word vocabulary the CLI
//!                             prints and `--json` emits, and each word names the
//!                             exit code a one-shot scan would give: OK 0,
//!                             FOUND 1, ERROR 2, PARTIAL 3.
//!                             Verdict classification matches INSTREAM (a
//!                             detection beats a limit; one detection per scan).
//!                             Unknown to old clients → `UNKNOWN COMMAND` (below).
//!   `EXINSTREAM MULTI`     -> exav extension: several files in ONE request, so a
//!                             multi-volume archive split across them (`x.7z.001`,
//!                             `.002`, …) is rejoined and scanned as the one
//!                             archive it is. Sent one at a time, no part decodes
//!                             and every one of them replies `clean`. Framing,
//!                             repeated per file:
//!                               `<u32 name_len><name>` then the INSTREAM chunk
//!                               sequence `<u32 len><data>…<u32 0>`
//!                             ended by a zero `name_len`. A name is a LABEL, not
//!                             a path: nothing here opens or resolves it. Reply:
//!                               {"v":1,"files":[{"name":N,…verdict fields…},…]}
//!                             each entry carrying the same fields as a single
//!                             EXINSTREAM reply, plus "set" when the verdict came
//!                             from a rejoined archive rather than the file itself.
//!   `SCANURL <url>`        -> exav extension: scan an http(s)// object via
//!                             range requests (no download); reply `<url>: …`.
//!                             Honoured only when the daemon was started with
//!                             `--allow-http-scan`, and listed in VERSIONCOMMANDS
//!                             only then.
//!   `IDSESSION` / `END`    -> session mode; each reply is prefixed `<n>: `
//!
//! A limit that prevents a full scan is reported as `ERROR` carrying
//! `LIMITS-EXCEEDED`, never a silent `OK` (exav's core invariant).

#[cfg(unix)]
mod front;
mod gate;
#[cfg(feature = "http-listen")]
pub(crate) mod http;
#[cfg(unix)]
pub(crate) mod stop;
pub(crate) mod thumbnail;

#[cfg(feature = "icap")]
pub(crate) use gate::Serving;

use std::cell::Cell;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::coded::Coded;
#[cfg(unix)]
use crate::coded::Range;
use exav_core::unpack::tree::path_bytes;
use exav_core::{
    AllMatchOutcome, ScanOptions, ScanReport, Scanner, Verdict, VerdictCategory, analyze_all_path,
    scan_path, scan_seekable_located,
};
use walkdir::WalkDir;

/// Whether this daemon honours `SHUTDOWN` and `QUIT`, set once at startup and
/// inherited by every forked worker, so that `VERSIONCOMMANDS` lists them only
/// when they work.
static SHUTDOWN_ALLOWED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Set from `--allow-reload`: whether the `RELOAD` command reloads. A signal,
/// the watch on the database and the updater reload whatever it says.
static RELOAD_ALLOWED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// Set [`RELOAD_ALLOWED`], before any listener starts or child is forked.
pub(crate) fn set_allow_reload(allow: bool) {
    RELOAD_ALLOWED.store(allow, std::sync::atomic::Ordering::Relaxed);
}

/// The `VERSIONCOMMANDS` reply: the version, then the verbs this daemon honours.
fn versioncommands(version: &str, reload: bool, shutdown: bool, scanurl: bool) -> String {
    format!(
        "{version}| COMMANDS: SCAN CONTSCAN MULTISCAN ALLMATCHSCAN INSTREAM EXINSTREAM FILDES \
         STATS VERSION VERSIONCOMMANDS{}{}{} PING IDSESSION SESSION END{}",
        // Listed when pictures are offered, so a client can tell before it
        // asks.
        if thumbnail::settings().is_some() {
            " EXTHUMBNAIL"
        } else {
            ""
        },
        if reload { " RELOAD" } else { "" },
        if shutdown { " SHUTDOWN QUIT" } else { "" },
        if cfg!(feature = "http-scan") && scanurl {
            " SCANURL"
        } else {
            ""
        }
    )
}

/// Worker/thread count advertised as `max` in the clamd-compatible `STATS`
/// reply. Set once at daemon startup (prefork: the configured worker count) and
/// inherited by every forked worker via copy-on-write. `0` = unset (unit tests
/// and direct `dispatch` calls), where [`daemon_max_workers`] falls back to the
/// host's CPU parallelism.
static DAEMON_MAX_WORKERS: AtomicUsize = AtomicUsize::new(0);

/// The `max` thread count to report in `STATS`, falling back to CPU parallelism
/// when the daemon startup hook hasn't run (tests / direct dispatch).
pub(crate) fn daemon_max_workers() -> usize {
    match DAEMON_MAX_WORKERS.load(Ordering::Relaxed) {
        0 => std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1),
        n => n,
    }
}

/// The `STATS` reply: clamd's block, then exav's counters. Under the pool the
/// counters are shared by every process (`metrics::share_across_fork`), so any
/// process, the health child included, reports the pool's totals.
pub(crate) fn stats_reply() -> String {
    let max = daemon_max_workers();
    let live = crate::metrics::in_flight();
    format!(
        "POOLS: 1\n\nSTATE: VALID PRIMARY\n\
         THREADS: live {live}  idle 0 max {max} idle-timeout 30\n\
         QUEUE: {live} items\n\tSTATS 0.000000 \n\n\
         MEMSTATS: heap N/A mmap N/A used N/A free N/A releasable N/A \
         pools 1 pools_used N/A pools_total N/A\n{}\nEND",
        crate::metrics::stats_block()
    )
}

/// The clamd-compatible `VERSION` string: `ClamAV <flevel-release>/<db-version>/
/// <db-build-time>` when a signed container is loaded (what `clamdtop` parses
/// into its ENGINE / DBVER / DBTIME columns), degrading to just `ClamAV
/// <release>` for the loose-signature / built-in-baseline case (no container to
/// report a version for).
pub(crate) fn clamav_version(db: &Scanner) -> String {
    match db.db_version() {
        Some((ver, btime)) => format!(
            "ClamAV {}/{}/{}",
            crate::CLAMAV_COMPAT_VERSION,
            ver,
            ctime_from_btime(btime)
        ),
        None => format!("ClamAV {}", crate::CLAMAV_COMPAT_VERSION),
    }
}

/// Reformat a CVD build-time (`"17 Jul 2026 06-24 +0000"`) into the ctime-style
/// stamp clamd puts in its `VERSION` reply (`"Fri Jul 17 06:24:00 2026"`), the
/// shape `clamdtop` parses for its DBTIME column. The input's own timezone is
/// preserved (UTC in practice); on any parse failure the original string is
/// returned unchanged so a client still sees *something*.
fn ctime_from_btime(btime: &str) -> String {
    fn parse(btime: &str) -> Option<String> {
        const MON: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        const WDAY: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
        let mut it = btime.split_whitespace();
        let day: u32 = it.next()?.parse().ok()?;
        let mon_name = it.next()?;
        let year: i64 = it.next()?.parse().ok()?;
        // The weekday sum below is for real calendar years; a build time is
        // text from a database file.
        if !(1..=9999).contains(&year) {
            return None;
        }
        let (hh, mm) = it.next()?.split_once(['-', ':'])?;
        let mon = MON.iter().position(|m| m.eq_ignore_ascii_case(mon_name))? + 1;
        // Sakamoto's algorithm: day-of-week (0 = Sunday) for a Gregorian date.
        let t = [0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4];
        let y = if mon < 3 { year - 1 } else { year };
        let w = ((y + y / 4 - y / 100 + y / 400 + t[mon - 1] + day as i64) % 7 + 7) % 7;
        Some(format!(
            "{} {} {:>2} {}:{}:00 {}",
            WDAY[w as usize],
            MON[mon - 1],
            day,
            hh,
            mm,
            year
        ))
    }
    parse(btime).unwrap_or_else(|| btime.to_string())
}

/// A reader that can also surface file descriptors passed over the socket as
/// `SCM_RIGHTS` ancillary data (the `FILDES` command). Non-fd transports
/// (TCP) just return `None`.
pub(crate) trait FdSource {
    fn take_fd(&mut self) -> Passed;
}

/// What a client passed for a `FILDES`.
pub(crate) enum Passed {
    /// No descriptor.
    Nothing,
    /// Exactly one.
    One(File),
    /// More than one, or more than the control buffer holds. All are closed.
    Several,
}

impl<R: Read + FdSource> FdSource for BufReader<R> {
    fn take_fd(&mut self) -> Passed {
        self.get_mut().take_fd()
    }
}

impl FdSource for &TcpListenerStream {
    fn take_fd(&mut self) -> Passed {
        Passed::Nothing
    }
}

/// Newtype so we can give `&TcpStream` an `FdSource` impl (TCP can't pass fds).
struct TcpListenerStream(std::net::TcpStream);

impl Read for &TcpListenerStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&self.0).read(buf)
    }
}
impl Write for &TcpListenerStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&self.0).write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        (&self.0).flush()
    }
}

/// The reason for a descriptor that came with anything but a `FILDES`: clamd's
/// words. The reply reads `<reason> ERROR`.
const WITHOUT_FILDES: &str = "PROTOCOL ERROR: ancillary data sent without FILDES.";

/// A `UnixStream` reader that captures the `SCM_RIGHTS` file descriptors
/// arriving alongside the data (used by the `FILDES` command). Every read is a
/// `recvmsg` so an fd is captured whether it accompanies the command bytes or a
/// follow-up packet.
///
/// It holds the descriptors of one message at most, until `take_fd`. More than
/// one in a message are closed on arrival, and a read made while a message's
/// descriptors are still held (the command it came with did not take them)
/// closes them and fails with a [`CommandRefused`], so a client cannot make the
/// daemon hold descriptors, or have one scanned in place of the one it sent
/// with the command.
#[cfg(unix)]
struct AncillaryReader<'a> {
    stream: &'a std::os::unix::net::UnixStream,
    passed: Passed,
}

#[cfg(unix)]
impl<'a> AncillaryReader<'a> {
    fn new(stream: &'a std::os::unix::net::UnixStream) -> Self {
        Self {
            stream,
            passed: Passed::Nothing,
        }
    }

    /// The descriptors that came with what has been read, without reading
    /// more: for a peer whose descriptor comes with its command, where
    /// [`take_fd`](FdSource::take_fd) would wait for one that is not coming.
    fn take_held(&mut self) -> Passed {
        std::mem::replace(&mut self.passed, Passed::Nothing)
    }

    /// One `recvmsg` into `buf`, keeping what the message passed in
    /// `self.passed`.
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
        // Room for the most fds one message passes (253 on Linux, 254 on
        // macOS). Linux closes the ones that do not fit; macOS leaves them open
        // in this process without giving their numbers. The array is `u64`
        // rather than `u8` for the alignment `cmsghdr` needs, as in
        // `send_fd_command`.
        let mut cmsg = [0u64; 130];
        let mut count = 0usize;
        let mut first: Option<OwnedFd> = None;
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        };
        // SAFETY:
        // - `mem::zeroed::<msghdr>`: its fields are integers and raw pointers,
        //   for which all-zero bytes are valid values.
        // - `recvmsg` (POSIX): `msg_iov` is one `iovec` naming `buf`, writable
        //   for `buf.len()` bytes; `msg_control` is `cmsg`, writable for
        //   `msg_controllen` bytes and aligned for `cmsghdr` (`u64`). Both
        //   outlive the call, which sets `msg_controllen` to what it wrote.
        // - `CMSG_FIRSTHDR` and `CMSG_NXTHDR` give null or a header within
        //   those bytes, so `*c` reads a `cmsghdr` the kernel wrote.
        // - `n_fds` counts the descriptors that lie before `end`, the end of
        //   what the kernel wrote: `cmsg_len` alone does not bound them, since
        //   macOS leaves it at the full length when it cuts the message short.
        //   So `data.add(i * 4)` for `i < n_fds` stays in the buffer, and
        //   `copy_nonoverlapping` copies 4 bytes into the local `fd`, with no
        //   alignment needed.
        // - Each descriptor is new to this process and owned by nothing else,
        //   and is wrapped in an `OwnedFd` once, so each is closed once, when
        //   that value is dropped.
        let (n, truncated) = unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = std::mem::size_of_val(&cmsg) as _;
            let n = libc::recvmsg(self.stream.as_raw_fd(), &mut msg, 0);
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            let end = msg.msg_control as usize + msg.msg_controllen as usize;
            // Walk the control messages for SCM_RIGHTS fd arrays.
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            while !c.is_null() {
                if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                    let data = libc::CMSG_DATA(c);
                    let payload = ((*c).cmsg_len as usize)
                        .saturating_sub(libc::CMSG_LEN(0) as usize)
                        .min(end.saturating_sub(data as usize));
                    let n_fds = payload / std::mem::size_of::<RawFd>();
                    for i in 0..n_fds {
                        let mut fd: RawFd = -1;
                        std::ptr::copy_nonoverlapping(
                            data.add(i * std::mem::size_of::<RawFd>()),
                            &mut fd as *mut RawFd as *mut u8,
                            std::mem::size_of::<RawFd>(),
                        );
                        if fd >= 0 {
                            count += 1;
                            let fd = OwnedFd::from_raw_fd(fd);
                            if first.is_none() {
                                first = Some(fd);
                            }
                        }
                    }
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
            (n, msg.msg_flags & libc::MSG_CTRUNC != 0)
        };
        self.passed = match (first, count, truncated) {
            (None, _, false) => return Ok(n as usize),
            (Some(fd), 1, false) => Passed::One(File::from(fd)),
            // Dropping `first` here closes it with the others.
            _ => Passed::Several,
        };
        Ok(n as usize)
    }
}

#[cfg(unix)]
impl Read for AncillaryReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !matches!(self.passed, Passed::Nothing) {
            // Still held: the command they came with did not take them, or
            // no complete command came with them.
            self.passed = Passed::Nothing;
            return Err(CommandRefused::error(WITHOUT_FILDES, Delim::Null));
        }
        self.recv(buf)
    }
}

#[cfg(unix)]
impl FdSource for AncillaryReader<'_> {
    fn take_fd(&mut self) -> Passed {
        if matches!(self.passed, Passed::Nothing) {
            // The descriptor comes in a message of one byte after the command.
            // Read no more than that byte: macOS returns what was sent after
            // it in the same read, and that is the next command.
            let _ = self.recv(&mut [0u8; 1]);
        }
        std::mem::replace(&mut self.passed, Passed::Nothing)
    }
}

#[cfg(unix)]
impl SetReadTimeout for AncillaryReader<'_> {
    fn set_read_timeout(&self, wait: Duration) -> io::Result<()> {
        self.stream.set_read_timeout(Some(wait))
    }

    fn input_fd(&self) -> Option<i32> {
        Some(std::os::fd::AsRawFd::as_raw_fd(self.stream))
    }
}

/// The client's `FILDES` request: the command, then the descriptor with one
/// byte of its own, as clamd's client sends them. clamd refuses a descriptor
/// that comes with a command.
#[cfg(unix)]
pub(crate) fn send_fildes(
    stream: &std::os::unix::net::UnixStream,
    fd: std::os::fd::BorrowedFd<'_>,
) -> io::Result<()> {
    (&*stream).write_all(b"zFILDES\0")?;
    send_fd_command(stream, b"\0", &[fd])
}

/// Send `cmd` on `stream` with `fds` (one for a `FILDES`) attached as
/// `SCM_RIGHTS` ancillary data: the one thing a plain `write` cannot do.
///
/// A descriptor the daemon receives is its own, pointing at the same open
/// file: it reads the bytes this client already has access to, without needing
/// permission on the path or a view of this filesystem.
#[cfg(unix)]
pub(crate) fn send_fd_command(
    stream: &std::os::unix::net::UnixStream,
    cmd: &[u8],
    fds: &[std::os::fd::BorrowedFd<'_>],
) -> io::Result<()> {
    use std::os::fd::{AsRawFd, RawFd};
    const FD_SIZE: usize = std::mem::size_of::<RawFd>();
    let raw: Vec<RawFd> = fds.iter().map(|fd| fd.as_raw_fd()).collect();
    let payload = (raw.len() * FD_SIZE) as u32;
    let mut iov = libc::iovec {
        iov_base: cmd.as_ptr() as *mut libc::c_void,
        iov_len: cmd.len(),
    };
    // `usize` rather than `u8`: a control buffer has to be aligned for
    // `cmsghdr`, and a byte array carries no such guarantee. Two words more
    // than a header and the descriptors cover the padding `CMSG_SPACE` adds.
    let words = (std::mem::size_of::<libc::cmsghdr>() + payload as usize)
        .div_ceil(std::mem::size_of::<usize>())
        + 2;
    let mut control = vec![0usize; words];
    // SAFETY:
    // - `mem::zeroed::<msghdr>`: its fields are integers and raw pointers,
    //   for which all-zero bytes are valid values.
    // - `CMSG_SPACE` of the descriptors is a header, the descriptors and
    //   padding of less than a word at each end, so `control` holds it:
    //   `CMSG_FIRSTHDR` returns `control`'s start, non-null, aligned for
    //   `cmsghdr` (`usize`), so the three field writes through `c` are in
    //   bounds and aligned, and `CMSG_DATA(c)` has room for `payload` bytes
    //   after them.
    // - `copy_nonoverlapping` copies `payload` bytes from `raw`, which holds
    //   that many.
    // - `sendmsg` (POSIX) only reads: `iov` names `cmd`, readable for
    //   `cmd.len()` bytes, and `msg_control` the header just written; all
    //   outlive the call. The descriptors are open for it: they come from
    //   `BorrowedFd`s.
    let sent = unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = libc::CMSG_SPACE(payload) as _;
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(payload) as _;
        std::ptr::copy_nonoverlapping(
            raw.as_ptr() as *const u8,
            libc::CMSG_DATA(c),
            payload as usize,
        );
        libc::sendmsg(stream.as_raw_fd(), &msg, 0)
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    // A short send would leave the daemon reading a truncated command with the
    // descriptor already attached, which it would answer as an unknown command.
    if (sent as usize) < cmd.len() {
        return Err(io::Error::other("short send passing the file descriptor"));
    }
    Ok(())
}

/// Where the daemon listens.
pub enum ListenAddr {
    /// Unix domain socket at this path, created with these permission bits.
    #[cfg(unix)]
    Unix { path: std::path::PathBuf, mode: u32 },
    /// TCP `host:port`.
    Tcp(String),
}

/// Permissions a Unix socket gets when its address carries no `?mode=`: owner
/// only. Widening it is an explicit act, because every user the mode admits can
/// submit scan jobs to the daemon and read the verdicts.
#[cfg(unix)]
pub const DEFAULT_SOCKET_MODE: u32 = 0o600;

/// Longest command line (selectors + path) the daemon will buffer. INSTREAM
/// payload is read separately by length-prefixed chunks, not via this path.
const MAX_COMMAND: usize = 64 * 1024;

/// Concurrent client connections accepted when the address does not say.
///
/// Each connection gets its own thread, so without a cap a flood of them would
/// exhaust threads and memory. `?max-connections=` on the address overrides it,
/// which is how a deployment that fans out more clients than this raises it
/// without a flag that would have to name a protocol to apply to.
pub const DEFAULT_MAX_CONNECTIONS: usize = 128;

/// Default of `?idle-secs=` on a clamd address, the most one read from a
/// client waits (for a command, the next INSTREAM chunk, or the next command
/// of an `IDSESSION`) and the most one write of a reply waits for a client
/// that is not reading it. clamd's `ReadTimeout` default. It is what keeps a
/// client that sends or takes nothing from holding a connection slot, or a
/// pool worker; a stall past it closes the connection. It bounds each read and
/// write, not a whole command: that is [`DEFAULT_COMMAND_READ`]'s job.
pub(crate) const DEFAULT_IDLE: Duration = Duration::from_secs(120);

/// The time a clamd client has, from its address: to send, to stay
/// connected, and to take the replies.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Reads {
    /// The most one read or one write waits (`?idle-secs=`).
    pub idle: Duration,
    /// The most one command takes in full (`?request-secs=`, `None` for no
    /// limit).
    pub command: Option<Duration>,
    /// How long a connection stays open, from accept (`?session-secs=`, `None`
    /// for no limit): after it no new command is read.
    pub session: Option<Duration>,
    /// The most the writes of one reply wait for the client, in all
    /// (`?reply-secs=`, `None` for no limit).
    pub reply: Option<Duration>,
}

impl Reads {
    /// Each read bounded by [`DEFAULT_IDLE`], a command by `command`, and
    /// nothing else.
    #[cfg(any(test, feature = "_fuzzing"))]
    pub(crate) fn with_command(command: Option<Duration>) -> Self {
        Reads {
            idle: DEFAULT_IDLE,
            command,
            session: None,
            reply: None,
        }
    }
}

/// Default of `?request-secs=`, the most time one clamd command or ICAP
/// request may take to arrive in full.
pub(crate) const DEFAULT_COMMAND_READ: Duration = Duration::from_secs(600);

/// `?request-secs=` as a limit: unset is the default, `0` (which `off` parses
/// to) is no limit.
pub(crate) fn command_read_limit(secs: Option<u64>) -> Option<Duration> {
    match secs {
        None => Some(DEFAULT_COMMAND_READ),
        Some(0) => None,
        Some(s) => Some(Duration::from_secs(s)),
    }
}

/// An accept error that leaves the listener usable: the connection it was for
/// is gone, or the process is short of a resource that closing connections give
/// back. Anything else (a closed or invalid listener) is not mended by waiting.
fn transient_accept_error(e: &io::Error) -> bool {
    if matches!(
        e.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::TimedOut
    ) {
        return true;
    }
    #[cfg(unix)]
    if let Some(code) = e.raw_os_error() {
        // Out of descriptors or memory, which closing connections give back,
        // and the errors accept(2) says a caller is to treat like EAGAIN,
        // which belong to the new connection and not to the listener.
        #[cfg(target_os = "linux")]
        if code == libc::ENONET {
            return true;
        }
        return matches!(
            code,
            libc::EMFILE
                | libc::ENFILE
                | libc::ENOBUFS
                | libc::ENOMEM
                | libc::EPERM
                | libc::EPROTO
                | libc::ENETDOWN
                | libc::ENOPROTOOPT
                | libc::EHOSTDOWN
                | libc::EHOSTUNREACH
                | libc::EOPNOTSUPP
                | libc::ENETUNREACH
        );
    }
    // Winsock's: out of sockets (WSAEMFILE) or of buffers (WSAENOBUFS), which
    // closing connections gives back, and the network down (WSAENETDOWN).
    #[cfg(windows)]
    if let Some(code) = e.raw_os_error() {
        return matches!(code, 10024 | 10055 | 10050);
    }
    false
}

/// The pauses between accepts that keep failing: 5 ms, doubling to 1 s, and
/// starting over once an accept works. Without a pause an accept that fails for
/// want of a descriptor fails again at once, because the connection it was
/// for stays queued, and the listener spins and floods the log.
#[derive(Default)]
pub(crate) struct AcceptBackoff(Option<Duration>);

impl AcceptBackoff {
    const FIRST: Duration = Duration::from_millis(5);
    const LAST: Duration = Duration::from_secs(1);

    /// How long to wait before the next accept, after one that failed.
    pub(crate) fn pause(&mut self) -> Duration {
        let now = self.0.unwrap_or(Self::FIRST);
        self.0 = Some((now * 2).min(Self::LAST));
        now
    }

    /// An accept worked.
    pub(crate) fn reset(&mut self) {
        self.0 = None;
    }

    /// After an accept that failed with `e`: whether to accept again, after a
    /// pause when the failure is transient ([`transient_accept_error`]), or
    /// not, when waiting does not mend it. `lost_race` errors (another worker
    /// took the connection) go on at once.
    pub(crate) fn again_after(&mut self, e: &io::Error, lost_race: bool) -> bool {
        if lost_race {
            return true;
        }
        if !transient_accept_error(e) {
            return false;
        }
        let pause = self.pause();
        eprintln!(
            "exav: accept failed, trying again in {} ms: {e}",
            pause.as_millis()
        );
        std::thread::sleep(pause);
        true
    }
}

/// Hands each connection `accept` returns to `serve`, until an accept fails in a
/// way waiting does not mend, which is returned. A transient failure is logged
/// and retried after a pause ([`AcceptBackoff`]).
fn accept_loop<S>(
    mut accept: impl FnMut() -> io::Result<S>,
    mut serve: impl FnMut(S),
) -> io::Result<()> {
    let mut backoff = AcceptBackoff::default();
    loop {
        match accept() {
            Ok(conn) => {
                backoff.reset();
                serve(conn);
            }
            Err(e) if backoff.again_after(&e, false) => {}
            Err(e) => return Err(e),
        }
    }
}

/// Runs `job`, which owns one accepted connection, on a thread of its own. When
/// no thread can be had the connection is dropped, and its slot with it:
/// `std::thread::spawn` would panic the listener's thread instead.
fn spawn_conn(job: impl FnOnce() + Send + 'static) {
    if let Err(e) = std::thread::Builder::new().spawn(job) {
        eprintln!("exav: no thread for a new connection, dropping it: {e}");
    }
}

/// What a read fails with once its command has run out of time.
#[derive(Debug)]
pub(crate) struct CommandTooSlow;

impl std::fmt::Display for CommandTooSlow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the client took longer than ?request-secs= to send its command")
    }
}

impl std::error::Error for CommandTooSlow {}

/// Whether `e` is [`CommandTooSlow`].
pub(crate) fn is_too_slow(e: &io::Error) -> bool {
    e.get_ref()
        .is_some_and(|inner| inner.is::<CommandTooSlow>())
}

/// What a write fails with once the client has not read for the whole of the
/// socket's write timeout (`?idle-secs=`), or for the whole of the reply's
/// time (`?reply-secs=`).
#[derive(Debug)]
pub(crate) struct ClientNotReading;

impl std::fmt::Display for ClientNotReading {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the client did not read its reply within ?idle-secs= or ?reply-secs=")
    }
}

impl std::error::Error for ClientNotReading {}

/// Whether `e` is [`ClientNotReading`].
pub(crate) fn is_not_reading(e: &io::Error) -> bool {
    e.get_ref()
        .is_some_and(|inner| inner.is::<ClientNotReading>())
}

/// What a read fails with when the connection reached its lifetime
/// (`?session-secs=`) while waiting for the first byte of a command or request.
/// An ordinary end of connection: not logged.
#[derive(Debug)]
pub(crate) struct SessionOver;

impl std::fmt::Display for SessionOver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the connection reached its ?session-secs= lifetime")
    }
}

impl std::error::Error for SessionOver {}

/// Whether `e` is [`SessionOver`].
pub(crate) fn is_session_over(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<SessionOver>())
}

/// A transport whose wait for a write can be read and changed between writes.
pub(crate) trait SetWriteTimeout {
    /// The wait of one write now, `None` for none.
    fn write_wait(&self) -> io::Result<Option<Duration>>;
    fn set_write_wait(&self, wait: Option<Duration>) -> io::Result<()>;
}

impl SetWriteTimeout for &std::net::TcpStream {
    fn write_wait(&self) -> io::Result<Option<Duration>> {
        std::net::TcpStream::write_timeout(self)
    }
    fn set_write_wait(&self, wait: Option<Duration>) -> io::Result<()> {
        std::net::TcpStream::set_write_timeout(self, wait)
    }
}

impl SetWriteTimeout for &TcpListenerStream {
    fn write_wait(&self) -> io::Result<Option<Duration>> {
        self.0.write_timeout()
    }
    fn set_write_wait(&self, wait: Option<Duration>) -> io::Result<()> {
        self.0.set_write_timeout(wait)
    }
}

#[cfg(unix)]
impl SetWriteTimeout for &std::os::unix::net::UnixStream {
    fn write_wait(&self) -> io::Result<Option<Duration>> {
        std::os::unix::net::UnixStream::write_timeout(self)
    }
    fn set_write_wait(&self, wait: Option<Duration>) -> io::Result<()> {
        std::os::unix::net::UnixStream::set_write_timeout(self, wait)
    }
}

/// Memory has no socket to wait on.
#[cfg(any(test, feature = "_fuzzing"))]
impl SetWriteTimeout for &mut Vec<u8> {
    fn write_wait(&self) -> io::Result<Option<Duration>> {
        Ok(None)
    }
    fn set_write_wait(&self, _wait: Option<Duration>) -> io::Result<()> {
        Ok(())
    }
}

/// A reply writer that tells a write timeout from the other failures. The
/// socket reports it as `WouldBlock`, which on the read side is the quiet end
/// of an idle client.
///
/// With a `budget` (`?reply-secs=`) it also bounds the time the writes of one
/// reply spend waiting for the client: each write is given the smaller of the
/// socket's own write timeout and what is left of the budget, and the time it
/// blocked is charged to it. The server's time between two writes is not.
pub(crate) struct Replies<W> {
    inner: W,
    /// The most the writes of one reply may wait, in all. `None`: the socket's
    /// own timeout alone, which this leaves untouched.
    budget: Option<Duration>,
    /// The socket's write timeout when this was made, with a `budget` only.
    per_write: Option<Duration>,
    /// What the writes of the running reply have waited so far.
    spent: Duration,
}

impl<W: SetWriteTimeout> Replies<W> {
    pub(crate) fn new(inner: W, budget: Option<Duration>) -> io::Result<Self> {
        let per_write = match budget {
            Some(_) => inner.write_wait()?,
            None => None,
        };
        Ok(Self {
            inner,
            budget,
            per_write,
            spent: Duration::ZERO,
        })
    }

    /// A reply begins: its writes have the whole budget. The socket gets its own
    /// write timeout back, which a pool worker that wrote the last reply through
    /// a descriptor of its own may have shortened: the worker that writes the
    /// next one takes what it finds for the socket's.
    pub(crate) fn start_reply(&mut self) {
        if self.budget.is_some() {
            let _ = self.inner.set_write_wait(self.per_write);
        }
        self.spent = Duration::ZERO;
    }
}

impl<W> Replies<W> {
    fn not_reading() -> io::Error {
        io::Error::new(io::ErrorKind::TimedOut, ClientNotReading)
    }

    fn named(e: io::Error) -> io::Error {
        if matches!(
            e.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ) {
            Self::not_reading()
        } else {
            e
        }
    }
}

impl<W: Write + SetWriteTimeout> Write for Replies<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Some(budget) = self.budget else {
            return self.inner.write(buf).map_err(Self::named);
        };
        let left = budget.saturating_sub(self.spent);
        if left.is_zero() {
            return Err(Self::not_reading());
        }
        let wait = self.per_write.map_or(left, |each| each.min(left));
        self.inner.set_write_wait(Some(wait))?;
        let from = Instant::now();
        let written = self.inner.write(buf);
        self.spent = self.spent.saturating_add(from.elapsed());
        written.map_err(Self::named)
    }

    /// Not charged to the budget: the writers here are sockets, which hold
    /// nothing back for a flush to send.
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush().map_err(Self::named)
    }
}

/// A transport whose wait for the next bytes can be changed between reads.
pub(crate) trait SetReadTimeout {
    fn set_read_timeout(&self, wait: Duration) -> io::Result<()>;

    /// The descriptor the reads wait on, for a stop to end the wait for a
    /// command's first byte.
    fn input_fd(&self) -> Option<i32> {
        None
    }
}

impl SetReadTimeout for std::net::TcpStream {
    fn set_read_timeout(&self, wait: Duration) -> io::Result<()> {
        std::net::TcpStream::set_read_timeout(self, Some(wait))
    }

    #[cfg(unix)]
    fn input_fd(&self) -> Option<i32> {
        Some(std::os::fd::AsRawFd::as_raw_fd(self))
    }
}

impl SetReadTimeout for &TcpListenerStream {
    fn set_read_timeout(&self, wait: Duration) -> io::Result<()> {
        self.0.set_read_timeout(Some(wait))
    }

    #[cfg(unix)]
    fn input_fd(&self) -> Option<i32> {
        Some(std::os::fd::AsRawFd::as_raw_fd(&self.0))
    }
}

/// The time one command may take to arrive, from its first byte to the end of
/// its data (`?request-secs=`). The socket's own timeout bounds each
/// read; this bounds all of them, so a client that sends a byte inside every
/// timeout cannot hold its connection.
///
/// One per connection, shared by the reads ([`Clocked`]) and whoever starts
/// each command. The idle wait for a command's first byte is not part of it.
///
/// It also holds the connection's lifetime (`?session-secs=`), which cuts only
/// the wait for a command's first byte: a command that has begun is read to its
/// end.
pub(crate) struct ReadClock {
    /// `None`: no limit.
    limit: Option<Duration>,
    /// The wait of one read when the command has time to spare.
    per_read: Duration,
    /// When the connection's lifetime is up. `None`: no lifetime.
    session_end: Option<Instant>,
    /// The running command's first byte has arrived.
    begun: Cell<bool>,
    /// When the running command's time is up. `None` before its first byte, or
    /// with no limit.
    end: Cell<Option<Instant>>,
    /// A read failed for want of time since the last [`restart`](Self::restart).
    fired: Cell<bool>,
}

impl ReadClock {
    pub(crate) fn new(limit: Option<Duration>, per_read: Duration) -> Self {
        Self {
            limit,
            per_read,
            session_end: None,
            begun: Cell::new(false),
            end: Cell::new(None),
            fired: Cell::new(false),
        }
    }

    /// The connection ends `session` from now. A lifetime past the range of a
    /// clock is no lifetime.
    pub(crate) fn lasting(mut self, session: Option<Duration>) -> Self {
        self.session_end = session.and_then(|s| Instant::now().checked_add(s));
        self
    }

    /// A new command begins. `started` says its first bytes are already in
    /// hand (buffered ahead of the last command), so its time runs from now;
    /// otherwise it runs from the first byte that arrives.
    pub(crate) fn restart(&self, started: bool) {
        self.begun.set(started);
        self.end.set(if started { self.deadline() } else { None });
        self.fired.set(false);
    }

    /// The end of a command that starts now. `None` past the range of a clock,
    /// which is a limit no command reaches.
    fn deadline(&self) -> Option<Instant> {
        Instant::now().checked_add(self.limit?)
    }

    /// Whether a read failed for want of time during this command.
    pub(crate) fn fired(&self) -> bool {
        self.fired.get()
    }

    fn expired(&self) -> io::Error {
        self.fired.set(true);
        io::Error::new(io::ErrorKind::TimedOut, CommandTooSlow)
    }

    /// Whether the connection has reached its lifetime. Asked between
    /// commands, before reading another, whatever is already buffered.
    pub(crate) fn lifetime_over(&self) -> bool {
        self.session_end.is_some_and(|end| Instant::now() >= end)
    }

    fn lifetime_error() -> io::Error {
        io::Error::new(io::ErrorKind::TimedOut, SessionOver)
    }
}

/// A read made again when a signal cuts it. The kernel does not restart the
/// read of a socket that has a timeout, and the log rotation's `SIGHUP` must
/// not cost a client its connection.
fn read_through_signals<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match r.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            read => return read,
        }
    }
}

/// A transport read under a [`ReadClock`].
pub(crate) struct Clocked<'a, R> {
    inner: R,
    clock: &'a ReadClock,
}

impl<'a, R> Clocked<'a, R> {
    pub(crate) fn new(inner: R, clock: &'a ReadClock) -> Self {
        Self { inner, clock }
    }

    #[cfg(any(test, feature = "icap"))]
    pub(crate) fn get_ref(&self) -> &R {
        &self.inner
    }
}

impl<R: Read + SetReadTimeout> Clocked<'_, R> {
    /// The read itself, which waits up to `wait`. Before a command's first
    /// byte a stop ends it as the end of the stream.
    fn transport(&mut self, buf: &mut [u8], wait: Duration) -> io::Result<usize> {
        #[cfg(unix)]
        if !self.clock.begun.get()
            && stop::drain_fd() >= 0
            && let Some(fd) = self.inner.input_fd()
        {
            match stop::await_input(fd, wait) {
                stop::Input::Ready => {}
                stop::Input::Stopping => return Ok(0),
                stop::Input::TimedOut => return Err(io::ErrorKind::WouldBlock.into()),
            }
        }
        #[cfg(not(unix))]
        let _ = wait;
        read_through_signals(&mut self.inner, buf)
    }
}

impl<R: Read + SetReadTimeout> Read for Clocked<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let clock = self.clock;
        if clock.limit.is_none() && clock.session_end.is_none() {
            let n = self.transport(buf, clock.per_read)?;
            if n > 0 {
                clock.begun.set(true);
            }
            return Ok(n);
        }
        // The wait of this read: what is left of the command's time, or before
        // its first byte what is left of the connection's lifetime, when that
        // is less than the socket's own. A timeout on the shorter wait is the
        // command's or the lifetime's, not the socket's.
        let mut wait = clock.per_read;
        let mut cut_by_clock = false;
        let mut cut_by_session = false;
        if let Some(end) = clock.end.get() {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(clock.expired());
            }
            if left <= wait {
                wait = left;
                cut_by_clock = true;
            }
        } else if !clock.begun.get()
            && let Some(end) = clock.session_end
        {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(ReadClock::lifetime_error());
            }
            if left <= wait {
                wait = left;
                cut_by_session = true;
            }
        }
        self.inner.set_read_timeout(wait)?;
        match self.transport(buf, wait) {
            Ok(n) => {
                if n > 0 && !clock.begun.get() {
                    clock.begun.set(true);
                    if clock.end.get().is_none() {
                        clock.end.set(clock.deadline());
                    }
                }
                Ok(n)
            }
            Err(e)
                if (cut_by_clock || cut_by_session)
                    && matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
            {
                Err(if cut_by_clock {
                    clock.expired()
                } else {
                    ReadClock::lifetime_error()
                })
            }
            Err(e) => Err(e),
        }
    }
}

impl<R: FdSource> FdSource for Clocked<'_, R> {
    fn take_fd(&mut self) -> Passed {
        self.inner.take_fd()
    }
}

/// True for I/O errors that are a normal client disconnect (or the read-timeout
/// above), which should close the connection quietly rather than log as an
/// error. A command that ran out of time, or a client that stopped reading its
/// replies, is not one: it is a limit, and the operator should see it.
fn is_benign_disconnect(e: &io::Error) -> bool {
    !is_too_slow(e)
        && !is_not_reading(e)
        && matches!(
            e.kind(),
            io::ErrorKind::UnexpectedEof
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::TimedOut
                | io::ErrorKind::WouldBlock
        )
}

/// The database the thread-model listeners share, swapped whole on a reload.
/// A connection or request already in progress keeps the one it started with.
pub struct SharedDb(std::sync::RwLock<Arc<Scanner>>);

impl SharedDb {
    pub fn new(db: Arc<Scanner>) -> Self {
        Self(std::sync::RwLock::new(db))
    }

    /// The database to serve the next connection or request with.
    pub fn current(&self) -> Arc<Scanner> {
        // A poisoned lock means a panic happened while swapping, not that the
        // database is unusable.
        Arc::clone(&self.0.read().unwrap_or_else(|e| e.into_inner()))
    }

    pub(crate) fn replace(&self, db: Scanner) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(db);
    }
}

/// Proof that [`arm_supervisor_signals`] ran, which [`supervise`] asks for.
pub struct SupervisorSignals(());

/// Install the `SIGHUP` and `SIGUSR2` handlers the supervisors rely on. Call it
/// before anything is bound or served: until then either signal takes its
/// default action and ends the process, which a log rotation during a start
/// would do.
pub fn arm_supervisor_signals() -> SupervisorSignals {
    #[cfg(unix)]
    {
        if let Err(e) = arm_wakeup() {
            eprintln!(
                "exav: reload signals will wait for the next {}s poll: {e}",
                SUPERVISOR_TICK.as_secs()
            );
        }
        // Restarting: the listeners' threads must not see their reads and
        // accepts interrupted by a signal meant for the supervisor.
        // SAFETY: both handlers are async-signal-safe, as their docs say.
        unsafe {
            install_restarting_handler(libc::SIGHUP, on_sighup);
            install_restarting_handler(libc::SIGUSR2, on_sigusr2);
        }
    }
    SupervisorSignals(())
}

/// Whether a stop has begun.
pub(crate) fn stopping() -> bool {
    #[cfg(unix)]
    return stop::draining();
    #[cfg(not(unix))]
    false
}

/// The thread model's supervisor: reload `db` on `RELOAD`, `SIGUSR2`, or a
/// change to the watched signature source, and reopen the `--log` file on
/// `SIGHUP`, as clamd does. A failed reload keeps the database in use. A stop
/// ([`stop::start_in_process`]) ends the process from another thread. Never
/// returns.
pub fn supervise(
    _signals: SupervisorSignals,
    db: &SharedDb,
    mut watch: Option<Watch>,
    reload_db: &dyn Fn() -> Result<Scanner, String>,
) -> ! {
    loop {
        #[cfg(unix)]
        nap(SUPERVISOR_TICK);
        #[cfg(not(unix))]
        std::thread::sleep(SUPERVISOR_TICK);
        let disk_changed = watch.as_mut().is_some_and(Watch::changed);
        if (RELOAD_REQUESTED.swap(false, Ordering::Relaxed) || disk_changed) && !stopping() {
            match reload_db() {
                Ok(new_db) => {
                    eprintln!(
                        "exav: reloading signatures ({} known)",
                        new_db.signature_count()
                    );
                    exav_core::warm_up(&new_db);
                    db.replace(new_db);
                }
                Err(e) => eprintln!("exav: signature reload failed, keeping current DB: {e}"),
            }
        }
    }
}

/// One clamd address to serve, with the settings of its own address.
pub struct ClamdListener {
    pub addr: ListenAddr,
    /// Connections served here at once (`?max-connections=`).
    pub max_connections: usize,
    /// How long a connection past that waits for one to close, and, under the
    /// pool, a command for a worker (`?queue-secs=`, `None` for as long as it
    /// takes).
    pub queue: Option<Duration>,
    pub reads: Reads,
}

/// Run the daemon until a listener errors (e.g. the process is killed).
/// `allow_shutdown` controls whether the `SHUTDOWN` command stops the daemon,
/// as a first `SIGTERM` does.
/// `allow_http_scan` controls whether the exav-only `SCANURL` command fetches,
/// off by default, since it lets any client that can reach the socket make the
/// daemon fetch a URL.
///
/// Each of `listeners` is served on a thread of its own, with its own
/// connection count and its own [`Reads`]; the first runs on the calling thread.
/// One that fails ends the process, as the only one does: the daemon is the
/// whole set of addresses.
///
/// Each connection is served with the database current when it opened; a
/// reload ([`supervise`]) swaps it for the connections after. An accept that
/// fails for a transient reason (out of descriptors, a connection lost before
/// it was accepted) is logged and retried after a pause; any other accept error
/// ends the listener and is returned.
pub fn run(
    db: Arc<SharedDb>,
    listeners: Vec<ClamdListener>,
    opts: Arc<ScanOptions>,
    allow_shutdown: bool,
    allow_http_scan: bool,
) -> io::Result<()> {
    SHUTDOWN_ALLOWED.store(allow_shutdown, std::sync::atomic::Ordering::Relaxed);
    // A client that disconnects right after reading a reply delivers SIGPIPE on
    // the next write. `main` set the default disposition, which kills the
    // process, so that a one-shot scan piped into `head` ends quietly; a
    // listener wants the opposite. Ignoring it makes the write fail with EPIPE
    // and cost one connection instead of the daemon.
    #[cfg(unix)]
    // SAFETY: sets this process's own disposition for one signal, before any
    // connection is accepted or any worker forked.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    let mut listeners = listeners.into_iter();
    let Some(first) = listeners.next() else {
        return Err(io::Error::other("no clamd address to serve"));
    };
    for l in listeners {
        let (db, opts) = (Arc::clone(&db), Arc::clone(&opts));
        std::thread::spawn(move || {
            if let Err(e) = serve_listener(db, l, opts, allow_shutdown, allow_http_scan) {
                eprintln!("exav: daemon error: {e}");
            }
            std::process::exit(2);
        });
    }
    serve_listener(db, first, opts, allow_shutdown, allow_http_scan)
}

/// [`run`] for one address.
fn serve_listener(
    db: Arc<SharedDb>,
    listener: ClamdListener,
    opts: Arc<ScanOptions>,
    allow_shutdown: bool,
    allow_http_scan: bool,
) -> io::Result<()> {
    let ClamdListener {
        addr,
        max_connections,
        queue,
        reads,
    } = listener;
    let gate = gate::Gate::start(max_connections, queue, move |conn, slot| {
        let (db, opts) = (db.current(), Arc::clone(&opts));
        spawn_conn(move || {
            let _slot = slot;
            // Thread model: no per-job kill, so there is no per-command timer;
            // `reads` is what bounds a stalled client. A command is armed for
            // the stop, which answers what it does not wait for.
            #[cfg(unix)]
            let (fd, stopped) = (conn.raw_fd(), Arc::<[u8]>::from(STOPPED_REPLY));
            let arm = || {
                #[cfg(unix)]
                stop::owe(fd, &stopped);
            };
            let disarm = || {
                #[cfg(unix)]
                stop::settle(fd);
            };
            let shutdown = || {
                if allow_shutdown {
                    #[cfg(unix)]
                    stop::request();
                    #[cfg(not(unix))]
                    std::process::exit(0);
                }
                allow_shutdown
            };
            let served = match conn {
                #[cfg(unix)]
                gate::Conn::Unix(stream) => {
                    let _ = stream.set_read_timeout(Some(reads.idle));
                    let _ = stream.set_write_timeout(Some(reads.idle));
                    // The fd-capturing reader handles FILDES; the writer is a
                    // second borrow of the same stream (full-duplex socket).
                    let served = handle_conn(
                        AncillaryReader::new(&stream),
                        &stream,
                        &db,
                        &opts,
                        &arm,
                        &disarm,
                        &request_reload,
                        &shutdown,
                        allow_http_scan,
                        reads,
                    );
                    disarm();
                    served
                }
                gate::Conn::Tcp(tcp) => {
                    let _ = tcp.set_read_timeout(Some(reads.idle));
                    let _ = tcp.set_write_timeout(Some(reads.idle));
                    let stream = TcpListenerStream(tcp);
                    let served = handle_conn(
                        &stream,
                        &stream,
                        &db,
                        &opts,
                        &arm,
                        &disarm,
                        &request_reload,
                        &shutdown,
                        allow_http_scan,
                        reads,
                    );
                    disarm();
                    served
                }
            };
            if let Err(e) = served
                && !is_benign_disconnect(&e)
            {
                eprintln!("exav: connection error: {e}");
            }
        });
    })?;
    // Nothing is accepted while as many connections wait as are served.
    let room = || while !gate.has_room(Duration::from_millis(100)) && !stopping() {};

    match addr {
        #[cfg(unix)]
        ListenAddr::Unix { path, mode } => {
            let listener = bind_unix_socket(&path, mode)?;
            announce(&format!(
                "exav: daemon listening on unix:{}",
                path.display()
            ));
            accept_loop(
                || {
                    room();
                    accept_or_stop(std::os::fd::AsRawFd::as_raw_fd(&listener), &gate);
                    listener.accept().map(|(stream, _)| stream)
                },
                |stream| gate.admit(gate::Conn::Unix(stream)),
            )
        }
        ListenAddr::Tcp(addr) => {
            let listener = TcpListener::bind(&addr)?;
            announce_tcp(&listener, &addr);
            accept_loop(
                || {
                    room();
                    #[cfg(unix)]
                    accept_or_stop(std::os::fd::AsRawFd::as_raw_fd(&listener), &gate);
                    listener.accept().map(|(tcp, _)| tcp)
                },
                |tcp| gate.admit(gate::Conn::Tcp(tcp)),
            )
        }
    }
}

/// Wait for a connection to accept on `listener`. A stop refuses those to come,
/// turns away those that wait, and never returns: the stopping thread ends the
/// process.
#[cfg(unix)]
fn accept_or_stop(listener: std::os::fd::RawFd, gate: &gate::Gate) {
    if !await_new_work(listener, -1) {
        stop::refuse_new(listener);
        gate.stop();
        loop {
            std::thread::park();
        }
    }
}

// ───────────────────────── prefork worker pool (Unix) ─────────────────────
//
// `--workers N` switches the daemon from the in-process thread model above to a
// pool of N persistent worker *processes*. Each worker handles one scan at a
// time (sequentially), so a single job can be bounded and, if it goes rogue,
// killed without touching any other in-flight work, the one thing the thread
// model cannot do safely at all (no safe thread-kill in Rust/C).
//
// Why processes / why Unix-only here:
//   * Workers `fork()` from the parent *after* the DB is loaded and warmed, so
//     the (large, read-only) signature DB is shared via copy-on-write: no
//     re-load, low memory.
//   * The protocols' connections are held by fronts, children of their own,
//     which hand each command that scans to a worker on a socket private to the
//     pool (see "scans handed to the pool by a front" below). The workers
//     accept on that socket alone; a clamd client's descriptor goes with its
//     command, so the worker writes the replies to it directly.
//   * Limits are enforced by the kernel, the only layer that can stop a stuck
//     call inside a dependency: `RLIMIT_AS` fails the allocation past the
//     memory cap, a per-job soft `RLIMIT_CPU` raises `SIGXCPU`, and a per-job
//     `setitimer(SIGALRM)` gives a wall-clock bound even on a non-yielding CPU
//     loop. Both signal handlers answer the client and `_exit()`.
//   * Workers recycle after `max_jobs` to bound slow leaks/fragmentation; the
//     supervisor respawns them by forking from the clean parent (pristine COW).
//
// This is the deterministic-caps backstop (Layer 3): the in-core
// `max_scanned_bytes`/ratio/recursion caps still fire first and identically in
// both models; the pool only adds the hard kill for the residual tail.

/// Exit code a worker uses when its per-job wall-clock alarm fires.
#[cfg(unix)]
const EXIT_TIMEOUT: i32 = 17;

/// Configuration for prefork worker-pool mode. A `0` limit means "unbounded".
#[cfg(unix)]
pub struct PoolConfig {
    /// Number of worker processes (== max concurrent scans).
    pub workers: usize,
    /// Hard wall-clock budget per scan job (`SIGALRM` → `_exit`).
    pub max_scan_time: std::time::Duration,
    /// Per-worker address-space cap in bytes (`RLIMIT_AS`).
    pub max_memory_bytes: u64,
    /// Per-job CPU-seconds cap (soft `RLIMIT_CPU`, re-armed per job; `SIGXCPU`).
    pub max_cpu_secs: u64,
    /// Recycle a worker after this many jobs (bounds slow leaks).
    pub max_jobs: u64,
    /// Whether the `SHUTDOWN` command is honoured (clamd default: yes). When
    /// false, `SHUTDOWN` replies with an error instead of stopping the daemon,
    /// useful when the socket/port is reachable by untrusted clients.
    pub allow_shutdown: bool,
    /// Whether the exav-only `SCANURL` command fetches (default: no). When
    /// false, `SCANURL` replies with an error instead of fetching, useful for
    /// the same reason: it lets any client that can reach the socket make the
    /// daemon fetch a URL.
    pub allow_http_scan: bool,
    /// Between the supervisor's scan-totals lines (zero: none).
    pub metrics_interval: std::time::Duration,
    /// The longest a stop waits for what is being served (zero: no wait).
    pub shutdown_wait: std::time::Duration,
}

#[cfg(unix)]
enum BoundListener {
    Unix(std::os::unix::net::UnixListener),
    Tcp(TcpListener),
}

#[cfg(unix)]
impl BoundListener {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd;
        match self {
            BoundListener::Unix(l) => l.as_raw_fd(),
            BoundListener::Tcp(l) => l.as_raw_fd(),
        }
    }

    fn set_nonblocking(&self) -> io::Result<()> {
        match self {
            BoundListener::Unix(l) => l.set_nonblocking(true),
            BoundListener::Tcp(l) => l.set_nonblocking(true),
        }
    }
}

/// Bind `addr` and say so on stderr.
#[cfg(unix)]
fn bind_listener(addr: &ListenAddr) -> io::Result<BoundListener> {
    match addr {
        ListenAddr::Unix { path, mode } => {
            let listener = bind_unix_socket(path, *mode)?;
            announce(&format!(
                "exav: daemon listening on unix:{}",
                path.display()
            ));
            Ok(BoundListener::Unix(listener))
        }
        ListenAddr::Tcp(a) => {
            let listener = TcpListener::bind(a)?;
            announce_tcp(&listener, a);
            Ok(BoundListener::Tcp(listener))
        }
    }
}

/// Say that a TCP address is bound. The line names the address the socket got,
/// which is how a caller that asked for port 0 learns its port, and falls back
/// to the one asked for when the socket cannot say.
fn announce_tcp(listener: &TcpListener, asked: &str) {
    let bound = listener
        .local_addr()
        .map_or_else(|_| asked.to_string(), |a| a.to_string());
    announce(&format!("exav: daemon listening on tcp:{bound}"));
}

/// Write a line announcing a bound listener to stderr in one call.
///
/// `eprintln!` writes a line in several calls. The pool's children share one
/// stderr and announce at the same time, and two lines written that way
/// interleave, so a reader looking for an address finds neither.
pub(crate) fn announce(line: &str) {
    announce_to(&mut io::stderr(), line);
}

fn announce_to(out: &mut impl Write, line: &str) {
    let mut line = line.to_string();
    line.push('\n');
    let _ = out.write_all(line.as_bytes());
}

/// Bind the daemon's Unix socket at `path` with permission bits `mode`.
///
/// `bind` takes the socket's mode from the process umask, so a socket bound at
/// `path` would be listening before its `chmod` runs. It is bound instead in a
/// new directory beside `path` that only this user can enter, given its mode
/// there, and renamed to `path`: the only mode a client can ever find on the
/// path is the one asked for, and the umask, which every thread of the process
/// shares, is left alone. The rename replaces a stale socket from a previous
/// run.
///
/// The path itself is still a name another process can replace if it can write
/// the directory, so a socket belongs somewhere only its owner can write
/// (`$XDG_RUNTIME_DIR` or `/var/run`), not world-writable `/tmp`, where another
/// local user can pre-create the path.
#[cfg(unix)]
pub(crate) fn bind_unix_socket(
    path: &std::path::Path,
    mode: u32,
) -> io::Result<std::os::unix::net::UnixListener> {
    use std::os::unix::fs::PermissionsExt;
    let private = private_dir_beside(path)?;
    // `.N/s`: no longer than a name of four bytes or more, so a path within
    // the length limit of a socket's is within it here too.
    let staged = private.join("s");
    let bound = std::os::unix::net::UnixListener::bind(&staged).and_then(|listener| {
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(mode))?;
        std::fs::rename(&staged, path)?;
        Ok(listener)
    });
    let _ = std::fs::remove_file(&staged);
    let _ = std::fs::remove_dir(&private);
    let listener = bound?;
    if mode & 0o007 != 0 {
        eprintln!(
            "exav: socket {} is mode {mode:03o}: any local user can submit scans \
             to this daemon and read the verdicts",
            path.display()
        );
    }
    Ok(listener)
}

/// A new directory in the directory of `path`, mode 0700: `mkdir` fails on a
/// name that exists, so one made here is this process's own.
#[cfg(unix)]
fn private_dir_beside(path: &std::path::Path) -> io::Result<std::path::PathBuf> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => std::path::Path::new("."),
    };
    private_dir_in(parent, |n| format!(".{n}"))
}

/// [`private_dir_beside`] in `parent`, under the first of the names `name(0)`
/// to `name(63)` that is free.
#[cfg(unix)]
fn private_dir_in(
    parent: &std::path::Path,
    name: impl Fn(u32) -> String,
) -> io::Result<std::path::PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let mut builder = std::fs::DirBuilder::new();
    // The umask can only take bits away from it; the `chmod` gives back the
    // owner's, which a umask such as 0177 takes.
    builder.mode(0o700);
    for n in 0..64 {
        let dir = parent.join(name(n));
        match builder.create(&dir) {
            Ok(()) => {
                if let Err(e) =
                    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                {
                    let _ = std::fs::remove_dir(&dir);
                    return Err(e);
                }
                return Ok(dir);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "no free name for a private directory in {}",
            parent.display()
        ),
    ))
}

/// The pool's private socket, and the directory only this user can enter that
/// it is in. Both are removed when the supervisor that made them drops this.
///
/// Not a name that can be left to the next start to replace, as a clamd socket
/// is: the directory is made fresh each time, and one a killed supervisor left
/// behind is swept at the next start ([`sweep_stale_sockets`]).
#[cfg(unix)]
struct PrivateSocket {
    dir: std::path::PathBuf,
    /// The supervisor. A child forked from it holds a copy of this, and one
    /// that unwinds (a panic in a worker) would otherwise remove the socket
    /// from under the pool.
    owner: u32,
}

/// What the name of a private socket's directory starts with.
#[cfg(unix)]
const PRIVATE_DIR: &str = ".exav-";

/// How long a private socket is left alone before one nobody listens on is
/// taken for a dead pool's.
#[cfg(unix)]
const SWEEP_AFTER: Duration = Duration::from_secs(2);

#[cfg(unix)]
impl PrivateSocket {
    /// Make the directory and bind the socket in it, non-blocking like the
    /// pool's other listeners.
    fn bind() -> io::Result<(std::os::unix::net::UnixListener, Self)> {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir();
        let pid = std::process::id();
        let dir = private_dir_in(&base, |n| format!("{PRIVATE_DIR}{pid}-{n}"))?;
        // From here a failure removes what was made.
        let this = Self { dir, owner: pid };
        sweep_stale_sockets(&base, &this.dir);
        let path = this.path();
        let listener = std::os::unix::net::UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        Ok((listener, this))
    }

    fn path(&self) -> std::path::PathBuf {
        self.dir.join("s")
    }
}

#[cfg(unix)]
impl Drop for PrivateSocket {
    fn drop(&mut self) {
        if std::process::id() != self.owner {
            return;
        }
        let _ = std::fs::remove_file(self.path());
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// Remove the private socket directories in `base` that a supervisor killed
/// before it could clean up left behind. `mine` is the one just made: only
/// directories of the same owner are looked at, and one with a socket in it
/// is removed only when connecting to it is refused, which a live pool's is
/// not. A directory is left alone for [`SWEEP_AFTER`] after its socket was
/// made, so that a pool that has bound its socket and not yet listened on it
/// is not taken for a dead one; an empty one is removed after a minute, which
/// is more than a pool takes between making it and binding.
#[cfg(unix)]
fn sweep_stale_sockets(base: &std::path::Path, mine: &std::path::Path) {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let Ok(own) = std::fs::symlink_metadata(mine) else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(base) else {
        return;
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        if dir == mine || !entry.file_name().to_string_lossy().starts_with(PRIVATE_DIR) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&dir) else {
            continue;
        };
        if !meta.is_dir() || meta.uid() != own.uid() {
            continue;
        }
        // The directory changes when its socket is made.
        let age = meta
            .modified()
            .ok()
            .and_then(|t| t.elapsed().ok())
            .unwrap_or_default();
        let socket = dir.join("s");
        match std::fs::symlink_metadata(&socket) {
            Ok(m) if m.file_type().is_socket() && age >= SWEEP_AFTER => {
                let refused = std::os::unix::net::UnixStream::connect(&socket)
                    .is_err_and(|e| e.kind() == io::ErrorKind::ConnectionRefused);
                if refused {
                    let _ = std::fs::remove_file(&socket);
                    let _ = std::fs::remove_dir(&dir);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound && age > Duration::from_secs(60) => {
                let _ = std::fs::remove_dir(&dir);
            }
            _ => {}
        }
    }
}

/// Set to true when a DB reload is requested: by SIGUSR2 (which a worker raises
/// on a `RELOAD` command, and which the CLI's background updater raises after a
/// successful download), as clamd does. The supervisor drains it each tick.
static RELOAD_REQUESTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Set by SIGHUP in the supervisor, for it to pass the signal on to its
/// children: each reopens its own `--log` handle.
#[cfg(unix)]
static HUP_RECEIVED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// SIGUSR2: reload the signatures. Async-signal-safe: an atomic and [`wake`].
#[cfg(unix)]
extern "C" fn on_sigusr2(_sig: libc::c_int) {
    RELOAD_REQUESTED.store(true, std::sync::atomic::Ordering::Relaxed);
    wake();
}

/// SIGHUP: reopen the `--log` file. Async-signal-safe: atomics and [`wake`].
#[cfg(unix)]
extern "C" fn on_sighup(_sig: libc::c_int) {
    crate::LOG_REOPEN.store(true, std::sync::atomic::Ordering::Relaxed);
    HUP_RECEIVED.store(true, std::sync::atomic::Ordering::Relaxed);
    wake();
}

/// SIGHUP in a worker or the side listener's child: reopen its own handle.
/// Async-signal-safe: an atomic.
#[cfg(unix)]
extern "C" fn on_sighup_child(_sig: libc::c_int) {
    crate::LOG_REOPEN.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Block or unblock `SIGTERM` in the calling thread.
#[cfg(unix)]
fn hold_sigterm(hold: bool) {
    let how = if hold {
        libc::SIG_BLOCK
    } else {
        libc::SIG_UNBLOCK
    };
    // SAFETY: `set` is initialised by `sigemptyset` before it is read, and no
    // old mask is asked for.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::pthread_sigmask(how, &set, std::ptr::null_mut());
    }
}

/// `fork`, with `SIGTERM` held until the child has dropped the supervisor's
/// handlers ([`child_signals`]): caught by those, it would be lost, and the
/// shutdown waiting for the child would never end.
///
/// # Safety
///
/// As `fork`.
#[cfg(unix)]
unsafe fn fork_child() -> libc::pid_t {
    hold_sigterm(true);
    // SAFETY: the caller's.
    let pid = unsafe { libc::fork() };
    if pid != 0 {
        // Leaves `errno`, which the caller reads when the fork failed.
        hold_sigterm(false);
    }
    pid
}

/// The dispositions every child of the pool starts from: the supervisor's
/// flag-setting handlers must not fire in it, its SIGTERM is the default until
/// the child installs its own, and a SIGINT or SIGUSR2 sent to the whole process
/// group (Ctrl-C) is the supervisor's to act on.
#[cfg(unix)]
fn child_signals() {
    // SAFETY: sets this process's own dispositions, right after `fork`.
    unsafe {
        libc::signal(libc::SIGTERM, libc::SIG_DFL);
        libc::signal(libc::SIGINT, libc::SIG_IGN);
        libc::signal(libc::SIGCHLD, libc::SIG_DFL);
        libc::signal(libc::SIGUSR2, libc::SIG_IGN);
    }
    // SAFETY: `on_sighup_child` is async-signal-safe, as its doc says.
    unsafe { install_restarting_handler(libc::SIGHUP, on_sighup_child) };
    // One sent since the fork arrives now, with its default action.
    hold_sigterm(false);
}

/// Wakes the supervisor so a worker exit is reaped at once. Async-signal-safe:
/// [`wake`].
#[cfg(unix)]
extern "C" fn on_sigchld(_sig: libc::c_int) {
    wake();
}

/// The supervisor's self-pipe: the signal handlers write to it and [`nap`]
/// polls it. Interrupting a sleep is not enough, because a signal that lands
/// while the supervisor is awake would then wait out the next full nap.
// Safety invariant (both): -1, or an end of the self-pipe, open and
// non-blocking for the rest of the process's life.
#[cfg(unix)]
static WAKE_READ: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);
#[cfg(unix)]
static WAKE_WRITE: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);
/// A byte is in the pipe. Keeps it to one, so the handler's `write` never
/// fails and never changes `errno` under the code it interrupted.
#[cfg(unix)]
static WAKE_PENDING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Create the self-pipe. Idempotent; call before installing the handlers.
#[cfg(unix)]
fn arm_wakeup() -> io::Result<()> {
    use std::sync::atomic::Ordering;
    if WAKE_WRITE.load(Ordering::Relaxed) >= 0 {
        return Ok(());
    }
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `pipe` writes two descriptors into `fds`.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    for fd in fds {
        // SAFETY: sets flags on descriptors this process just created.
        unsafe {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK);
        }
    }
    WAKE_READ.store(fds[0], Ordering::Relaxed);
    WAKE_WRITE.store(fds[1], Ordering::Relaxed);
    Ok(())
}

/// Make the next [`nap`] return at once. Async-signal-safe: atomics and one
/// `write`.
#[cfg(unix)]
fn wake() {
    use std::sync::atomic::Ordering;
    if WAKE_PENDING.swap(true, Ordering::SeqCst) {
        return;
    }
    let fd = WAKE_WRITE.load(Ordering::Relaxed);
    if fd >= 0 {
        // SAFETY: writes one byte from a static to a descriptor this process
        // owns. The pipe is empty here, so this neither blocks nor fails.
        unsafe {
            libc::write(fd, b"!".as_ptr() as *const libc::c_void, 1);
        }
    }
}

/// Ask the supervisor for a reload: what `RELOAD` does in the thread model, and
/// what the CLI's updater thread does after writing new signatures.
pub fn request_reload() {
    RELOAD_REQUESTED.store(true, std::sync::atomic::Ordering::Relaxed);
    #[cfg(unix)]
    wake();
}

/// The supervisor's **idle** poll cadence: the upper bound on how long a
/// *signal-less* database change (a sidecar that writes the volume without
/// `RELOAD`) can go unnoticed. Everything urgent is signal-driven and interrupts
/// the sleep immediately, so this timer's only job is the source poll: a worker
/// exit (SIGCHLD) triggers instant reap+respawn, `RELOAD`/the updater/`SIGUSR2`
/// trigger an instant reload, and SIGTERM/SIGINT an instant shutdown. It is
/// therefore a few seconds, not sub-second: polling the filesystem twice a
/// second for a database that changes a few times a day would wake the process
/// (and, on an NFS-mounted DB directory, generate GETATTR/READDIR traffic) for
/// nothing. Still ~60× more responsive than clamd's 600 s `SelfCheck`; use
/// `RELOAD`/`NotifyClamd`/`SIGUSR2` when you want a change picked up instantly.
pub(crate) const SUPERVISOR_TICK: std::time::Duration = std::time::Duration::from_secs(10);

/// A child of a retired generation, finishing the job it had when a reload
/// replaced it.
#[cfg(unix)]
struct Retiring {
    /// The name of the side listener this child served, `None` for a worker.
    name: Option<String>,
    /// It hands scans to the workers.
    scans: bool,
    since: std::time::Instant,
    /// Sent SIGTERM for outliving its grace.
    stopped: bool,
}

#[cfg(unix)]
impl Retiring {
    fn new(name: Option<String>, scans: bool, since: std::time::Instant) -> Self {
        Self {
            name,
            scans,
            since,
            stopped: false,
        }
    }
}

/// How long a retired child may take to finish: one job's time limit, plus a
/// margin to write its answer. With no time limit, a fixed ceiling.
#[cfg(unix)]
fn retire_grace(max_scan_time: std::time::Duration) -> std::time::Duration {
    const MARGIN: std::time::Duration = std::time::Duration::from_secs(5);
    const NO_LIMIT: std::time::Duration = std::time::Duration::from_secs(600);
    if max_scan_time.is_zero() {
        NO_LIMIT
    } else {
        max_scan_time.saturating_add(MARGIN)
    }
}

/// A signature source the supervisor polls for changes, with its
/// [`source_state`] from before the serving database was read from it.
///
/// Taken before the load rather than when the supervisor starts polling: a
/// sidecar writing the source between the two (the load can take minutes)
/// would otherwise be in the baseline, and its signatures never loaded.
pub struct Watch {
    pub path: std::path::PathBuf,
    seen: Option<u64>,
}

impl Watch {
    /// Call before loading the database from `path`.
    pub fn new(path: std::path::PathBuf) -> Self {
        let seen = source_state(&path);
        Watch { path, seen }
    }

    /// Whether the source changed since it was last seen, noting it as seen.
    /// Any difference counts: a database swapped for one with an older mtime
    /// (copied with `cp -p`, unpacked from an archive) is still a new one.
    fn changed(&mut self) -> bool {
        match source_state(&self.path) {
            Some(s) if self.seen != Some(s) => {
                self.seen = Some(s);
                true
            }
            _ => false,
        }
    }
}

/// A digest of the watched source, the reload trigger for a sidecar that writes
/// the volume without sending `RELOAD` (clamd's `SelfCheck`): the path, size,
/// mtime and inode of every entry. For a **directory** that is the whole tree,
/// since the loader reads it recursively (including the updater's
/// `env/<host>/…` subtree). For a single **file** (a prebuilt database) it is
/// that file; an atomic swap replaces its inode. `None` if the path can't be
/// stat'd. Symlinks are not followed (no cycles).
///
/// Not the newest mtime alone: some filesystems stamp from a coarse clock, and
/// a file written within one tick of the baseline (a sidecar finishing just
/// after a load started) carries the same mtime as everything before it.
pub(crate) fn source_state(dir: &std::path::Path) -> Option<u64> {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    std::fs::metadata(dir).ok()?.modified().ok().hash(&mut h);
    let entries = WalkDir::new(dir).follow_links(false).sort_by_file_name();
    for entry in entries.into_iter().flatten() {
        entry.path().hash(&mut h);
        if let Ok(m) = entry.metadata() {
            m.len().hash(&mut h);
            m.modified().ok().hash(&mut h);
            #[cfg(unix)]
            std::os::unix::fs::MetadataExt::ino(&m).hash(&mut h);
        }
    }
    Some(h.finish())
}

/// Sleep for `d`, or less if a supervisor signal arrived since the last nap.
#[cfg(unix)]
fn nap(d: std::time::Duration) {
    use std::sync::atomic::Ordering;
    let mut fds = [libc::pollfd {
        // A negative fd (not armed) is ignored by `poll`: a plain sleep.
        fd: WAKE_READ.load(Ordering::Relaxed),
        events: libc::POLLIN,
        revents: 0,
    }];
    let ms = d.as_millis().min(libc::c_int::MAX as u128) as libc::c_int;
    // SAFETY: `fds` is one valid `pollfd` for the duration of the call.
    unsafe {
        libc::poll(fds.as_mut_ptr(), 1, ms);
    }
    if fds[0].fd < 0 {
        return;
    }
    let mut buf = [0u8; 16];
    // SAFETY: `read` writes at most `buf.len()` bytes into the local `buf`.
    // The descriptor is `WAKE_READ`'s, open and non-blocking by its
    // invariant, so the loop ends at EAGAIN.
    while unsafe { libc::read(fds[0].fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) } > 0 {}
    // Cleared after draining: a signal before this point is handled by the
    // loop the caller is about to run, one after it writes a fresh byte.
    WAKE_PENDING.store(false, Ordering::SeqCst);
}

/// The worker's per-job wall-clock alarm. Terminating immediately is the whole
/// point: the scan blew its time budget (possibly stuck inside a dependency
/// that never returns to a cooperative checkpoint), and there is no safe way to
/// unwind in-process, so we `_exit` (async-signal-safe) and let the supervisor
/// respawn a replacement. The client gets a verdict first, as in
/// [`on_sigabrt`]: a connection closed with no reply reads as clean to some
/// clients. Async-signal-safe: an atomic, `write` and `_exit`.
#[cfg(unix)]
extern "C" fn on_sigalrm(_sig: libc::c_int) {
    last_words(TIMEOUT_REPLY, 0);
    // SAFETY: `_exit` (async-signal-safe) has no memory precondition; it ends
    // the process without running destructors, which a handler may not run.
    unsafe { libc::_exit(exit_code(EXIT_TIMEOUT)) }
}

/// The job used its CPU budget (see [`arm_cpu_limit`]): answered as
/// [`on_sigalrm`] answers, since the budget is `--max-scan-secs` too.
/// Async-signal-safe: an atomic, `write` and `_exit`.
#[cfg(unix)]
extern "C" fn on_sigxcpu(_sig: libc::c_int) {
    last_words(TIMEOUT_REPLY, 0);
    // SAFETY: as in `on_sigalrm`.
    unsafe { libc::_exit(exit_code(EXIT_CPU)) }
}

/// The code a handler ends the worker with: its own, or [`EXIT_DRAWING`] once
/// the verdict is out and only the picture is lost. Async-signal-safe.
#[cfg(unix)]
fn exit_code(scanning: libc::c_int) -> libc::c_int {
    if DRAWING.load(Ordering::Relaxed) {
        EXIT_DRAWING
    } else {
        scanning
    }
}

/// Exit code a worker uses when a job runs out of CPU time.
#[cfg(unix)]
const EXIT_CPU: i32 = 18;

/// Reply [`on_sigalrm`] emits, framed like [`ABORT_REPLY`].
#[cfg(unix)]
const TIMEOUT_REPLY: &[u8] = b": scan exceeded --max-scan-secs LIMITS-EXCEEDED ERROR\n\0";

/// The fd of the connection this worker is currently serving, for the abort
/// handler below. `-1` when idle. A raw atomic because a signal handler may read
/// nothing that could lock.
// Safety invariant: -1, or the descriptor of the connection being served,
// which stays open until this is set back to -1.
#[cfg(unix)]
static CURRENT_CONN_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// The connection to the front while a clamd job runs, when
/// [`CURRENT_CONN_FD`] is the client's. `-1` otherwise.
// Safety invariant: as `CURRENT_CONN_FD`'s.
#[cfg(unix)]
static CURRENT_FRONT_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// Answer the job in progress with `reply` from a signal handler, and tell the
/// front of a clamd job that it was answered: a front that hears nothing
/// answers the client itself. `flags` are `send`'s. Async-signal-safe: atomics
/// and `send`.
#[cfg(unix)]
fn last_words(reply: &'static [u8], flags: libc::c_int) {
    const TOLD: &[u8] = b"GONE\0";
    for (fd, words) in [(&CURRENT_CONN_FD, reply), (&CURRENT_FRONT_FD, TOLD)] {
        let fd = fd.load(std::sync::atomic::Ordering::Relaxed);
        if fd >= 0 {
            // SAFETY: `send` reads `words.len()` bytes of a static. By the
            // invariant of both, `fd` is an open connection.
            unsafe {
                libc::send(
                    fd,
                    words.as_ptr() as *const libc::c_void,
                    words.len(),
                    flags,
                );
            }
        }
    }
}

/// Reply terminator the abort handler emits. Both framings end a reply the
/// client will accept; NUL is what `z`-prefixed commands use and a trailing NUL
/// after a newline is harmless to a line-framed client.
#[cfg(unix)]
const ABORT_REPLY: &[u8] = b": scan aborted (out of memory) ERROR\n\0";

/// Say something before dying.
///
/// A worker killed mid-scan closes its connection with no reply at all, and a
/// clean close is indistinguishable from "scanned, found nothing", so a crash
/// reads as a clean verdict, which is the one answer a scanner must never give
/// by accident. Measured: 55 worker deaths in an 8,978-file run, every one
/// recorded as clean by the client.
///
/// `SIGABRT` (Rust's allocation-failure path) is catchable, so those can be
/// reported here. A `SIGKILL` from the OOM killer cannot be: the front sees the
/// worker go without a word and answers in its place ([`run_client`],
/// [`run_job`]).
///
/// Async-signal-safe: only `send` and `_exit`, no allocation, no locks.
#[cfg(unix)]
extern "C" fn on_sigabrt(_sig: libc::c_int) {
    last_words(ABORT_REPLY, 0);
    // SAFETY: as in `on_sigalrm`.
    unsafe { libc::_exit(exit_code(EXIT_ABORTED)) }
}

/// Whether the worker is inside a job: between `arm` and `disarm`.
#[cfg(unix)]
static IN_JOB: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Reply [`on_sigterm`] emits, framed like [`ABORT_REPLY`].
#[cfg(unix)]
const STOPPED_REPLY: &[u8] = b": scan stopped before it finished ERROR\n\0";

/// A worker told to stop (a shutdown, its supervisor gone, or a retired
/// generation past its grace) answers the job it is in, as [`on_sigalrm`]
/// does. Between jobs it just exits: a line written then would be read as the
/// answer to the client's next command. A client that does not read gets no
/// answer rather than holding the exit. Async-signal-safe: atomics, `send`
/// and `_exit`.
#[cfg(unix)]
extern "C" fn on_sigterm(_sig: libc::c_int) {
    if IN_JOB.load(std::sync::atomic::Ordering::Relaxed) {
        last_words(STOPPED_REPLY, libc::MSG_DONTWAIT);
    }
    // SAFETY: as in `on_sigalrm`.
    unsafe { libc::_exit(EXIT_STOPPED) }
}

/// The connection of the running job when it is dropped with that connection
/// ([`cancel_if_closed`]), else -1.
// Safety invariant: as `CURRENT_CONN_FD`'s.
#[cfg(unix)]
static CANCEL_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// Exit code for a worker whose job's front closed.
#[cfg(unix)]
const EXIT_CANCELLED: libc::c_int = 93;

/// From now until [`CANCEL_FD`] is cleared, end this worker once the front
/// closes `front`, the running job's connection: the supervisor replaces it.
/// The request is the closing of that one connection, so it cannot reach a
/// worker that has moved to another job.
#[cfg(unix)]
fn cancel_if_closed(front: std::os::fd::RawFd) {
    CANCEL_FD.store(front, Ordering::Relaxed);
    // SAFETY: `fcntl` with these commands takes integers, no pointer. A
    // failure leaves the scan to run to its end.
    unsafe {
        libc::fcntl(front, libc::F_SETOWN, libc::getpid());
        let flags = libc::fcntl(front, libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(front, libc::F_SETFL, flags | libc::O_ASYNC);
        }
    }
    // A front that closed before the signal was asked for sends none.
    on_sigio(libc::SIGIO);
}

/// Something happened on the job's connection. Async-signal-safe: atomics,
/// `poll` and `_exit`.
#[cfg(unix)]
extern "C" fn on_sigio(_sig: libc::c_int) {
    let fd = CANCEL_FD.load(Ordering::Relaxed);
    if fd < 0 {
        return;
    }
    let mut front = libc::pollfd {
        fd,
        events: 0,
        revents: 0,
    };
    // SAFETY: one valid `pollfd` for the duration of the call, and `_exit` has
    // no memory precondition.
    unsafe {
        if libc::poll(&mut front, 1, 0) > 0 && front.revents & (libc::POLLHUP | libc::POLLERR) != 0
        {
            libc::_exit(EXIT_CANCELLED)
        }
    }
}

/// Exit code for a worker stopped by [`on_sigterm`].
#[cfg(unix)]
const EXIT_STOPPED: libc::c_int = 92;

/// Exit code for a worker that aborted mid-scan and managed to say so.
#[cfg(unix)]
const EXIT_ABORTED: libc::c_int = 91;

/// Install `handler` for `sig`.
///
/// # Safety
///
/// The caller must ensure that `handler`, which may run on any thread and at
/// any point of it, makes only async-signal-safe calls (POSIX) and touches no
/// state but lock-free atomics.
#[cfg(unix)]
unsafe fn install_handler(sig: libc::c_int, handler: extern "C" fn(libc::c_int)) {
    // SAFETY:
    // - `mem::zeroed::<sigaction>`: integers, the handler's address as an
    //   integer and a `sigset_t`, for which all-zero bytes are valid values.
    // - `sigemptyset` writes the `sigset_t` of this local.
    // - `sigaction` reads the local and takes a null old action (POSIX).
    //   Without `SA_SIGINFO` the kernel calls the handler with one `c_int`,
    //   as its type says; what it may do then is this function's
    //   precondition.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handler as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        // No SA_RESTART: a signal interrupts blocking syscalls (accept/waitpid)
        // with EINTR so the loops can observe shutdown / fire the alarm.
        sa.sa_flags = 0;
        libc::sigaction(sig, &sa, std::ptr::null_mut());
    }
}

/// [`install_handler`] with `SA_RESTART`, for a signal that only sets a flag in
/// a process whose blocking calls (a client read, `accept`) must carry on.
///
/// # Safety
///
/// The caller must ensure what [`install_handler`] requires of `handler`.
#[cfg(unix)]
unsafe fn install_restarting_handler(sig: libc::c_int, handler: extern "C" fn(libc::c_int)) {
    // SAFETY: as in `install_handler`.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handler as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = libc::SA_RESTART;
        libc::sigaction(sig, &sa, std::ptr::null_mut());
    }
}

/// Raise the soft limit on open files to the hard one. A request of many files
/// holds a descriptor for each that spilled, and the children forked after this
/// inherit the limit. Where the hard one is refused (macOS takes no more than
/// `OPEN_MAX`), 10240, that value there.
#[cfg(unix)]
pub(crate) fn raise_open_files() {
    const MACOS_OPEN_MAX: libc::rlim_t = 10240;
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit` writes the local `limit`.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return;
    }
    let soft = limit.rlim_cur;
    for want in [limit.rlim_max, limit.rlim_max.min(MACOS_OPEN_MAX)] {
        if want <= soft {
            return;
        }
        limit.rlim_cur = want;
        // SAFETY: `setrlimit` reads the local `limit`.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } == 0 {
            return;
        }
    }
}

#[cfg(unix)]
fn set_rlimit(resource: libc::c_int, limit: u64) {
    if limit == 0 {
        return;
    }
    let rl = libc::rlimit {
        rlim_cur: limit as _,
        rlim_max: limit as _,
    };
    // SAFETY: `setrlimit` reads the local `rl`; a bad resource fails.
    unsafe {
        libc::setrlimit(resource as _, &rl);
    }
}

/// The `oom_score_adj` a worker takes: the kernel's maximum, so that whatever
/// the container runtime gave the supervisor, the OOM killer picks a worker
/// before it. A worker's loss costs one answer; the supervisor's costs the
/// service. A constant, not a setting: no other value is wanted.
#[cfg(target_os = "linux")]
const WORKER_OOM_SCORE_ADJ: &str = "1000";

/// Make this worker the OOM killer's first choice. Raising the value needs no
/// privilege. Where `/proc` cannot be written the worker goes on with the
/// inherited value.
#[cfg(unix)]
fn prefer_oom_victim() {
    #[cfg(target_os = "linux")]
    if let Err(e) = std::fs::write("/proc/self/oom_score_adj", WORKER_OOM_SCORE_ADJ) {
        eprintln!("exav: the worker's OOM score could not be raised: {e}");
    }
}

/// Give the next job `secs` of CPU on top of what this worker has already used.
///
/// `RLIMIT_CPU` counts the whole life of the process, so it is re-armed per job.
/// Only the soft limit moves: an unprivileged process cannot raise a hard limit
/// it has lowered. Its `SIGXCPU` is caught by [`on_sigxcpu`].
#[cfg(unix)]
fn arm_cpu_limit(secs: u64) {
    if secs == 0 {
        return;
    }
    // SAFETY: `mem::zeroed` of `rusage` and `rlimit`, whose fields are
    // integers and `timeval`s of integers, for which all-zero bytes are
    // valid; `getrusage` and `getrlimit` write those locals, `setrlimit`
    // reads one.
    unsafe {
        let mut ru: libc::rusage = std::mem::zeroed();
        let mut rl: libc::rlimit = std::mem::zeroed();
        if libc::getrusage(libc::RUSAGE_SELF, &mut ru) != 0
            || libc::getrlimit(libc::RLIMIT_CPU, &mut rl) != 0
        {
            return;
        }
        let us = |t: libc::timeval| t.tv_sec as u64 * 1_000_000 + t.tv_usec as u64;
        let used = (us(ru.ru_utime) + us(ru.ru_stime)).div_ceil(1_000_000);
        rl.rlim_cur = (used.saturating_add(secs) as libc::rlim_t).min(rl.rlim_max);
        libc::setrlimit(libc::RLIMIT_CPU, &rl);
    }
}

/// Bytes of address space this process already occupies, from `/proc/self/statm`
/// (page count in field 0). `None` when it cannot be read; the caller then
/// applies the configured cap alone.
///
/// Needed because `RLIMIT_AS` is a whole-process ceiling while the per-job
/// setting is meant to bound a SCAN. The resident signature database sits inside
/// that ceiling and is not part of any job.
#[cfg(unix)]
fn current_address_space() -> Option<u64> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = statm.split_whitespace().next()?.parse().ok()?;
    // SAFETY: `sysconf` has no memory precondition.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    (page > 0).then(|| pages.saturating_mul(page as u64))
}

/// Bring the in-core extraction budget inside the memory a job is actually
/// granted, so the deterministic cap fires before the kernel one.
///
/// The pool's design puts three layers in a fixed order: the in-core
/// size/ratio/recursion caps decide first and produce a *verdict*
/// (`LIMITS-EXCEEDED`), and `RLIMIT_AS` is only a backstop for the residual
/// tail. That order is not automatic: it holds only while the in-core budget
/// is smaller than the address space the worker gets, and nothing enforced it.
///
/// It did not hold, and the inversion is easy to reach: on a modest host the
/// per-job grant lands below `max_extracted_bytes`, which defaults to 1 GiB.
/// Extraction buffers are charged cumulatively and never released, so a scan
/// can hold most of that budget live at once and meet the kernel limit first.
/// A campaign run turned up dozens of aborts from exactly that. Every one was
/// reported as an error rather than a clean, so nothing was missed, but a scan
/// that should have said "I hit a limit" instead said "I died", which is a
/// worse answer and a noisier one.
///
/// Clamping here restores the intended order. It only ever *lowers* a budget,
/// so it cannot make a scan look at more than the operator asked for.
#[cfg(unix)]
pub(crate) fn fit_limits_to_job_memory(opts: &mut ScanOptions, job_memory: u64) {
    // Beside an object held whole, matching it may take the image hash's
    // pixels, their grey copy and the resize, together up to twice an
    // object's size, and a lowercase copy of at most `LOWERCASE_COPY_MAX`. So
    // one object may take a
    // quarter of the job's memory, and the total held, which includes that
    // object, leaves room for those plus a tenth for everything else.
    let mut lowered = false;
    let mut cap = |v: &mut u64, max: u64| {
        lowered |= *v > max;
        *v = (*v).min(max);
    };
    cap(&mut opts.limits.max_buffer_bytes, job_memory / 4);
    let mut largest = opts.limits.max_buffer_bytes;
    for own in opts.limits.per_format.values_mut() {
        if let Some(b) = &mut own.max_buffer_bytes {
            cap(b, job_memory / 4);
            largest = largest.max(*b);
        }
    }
    cap(&mut opts.limits.max_bytecode_memory_bytes, job_memory / 4);
    // The cache of an object read in place, and one HTTP request held while it
    // is read, each an eighth of the job's memory at most.
    cap(&mut opts.object_cache_bytes, job_memory / 8);
    cap(&mut opts.http_request_bytes, job_memory / 8);
    let object = largest;
    cap(
        &mut opts.limits.max_extracted_bytes,
        job_memory.saturating_sub(2 * object + exav_core::LOWERCASE_COPY_MAX + job_memory / 10),
    );
    let total = opts.limits.max_extracted_bytes;
    if lowered {
        eprintln!(
            "exav: of the {} MiB of memory a scan gets, it may hold {} MiB at once and \
             {} MiB in one object, so a size limit is reported rather than the scan being \
             killed for hitting one",
            job_memory >> 20,
            total >> 20,
            object >> 20,
        );
    }
}

/// This process's cgroup memory ceiling, if it has one.
#[cfg(unix)]
fn cgroup_memory_limit() -> Option<u64> {
    let own = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    cgroup_limit_from(&own, |p| std::fs::read_to_string(p).ok())
}

/// The smallest memory limit on the cgroup `proc_self_cgroup` names and its
/// ancestors, reading files through `read`.
///
/// v2 first (`memory.max`, the unified hierarchy every current runtime uses),
/// then v1 (`memory.limit_in_bytes`). Both spell "no limit" as a sentinel
/// (literal `max` on v2, a number near `u64::MAX` on v1), which reads as
/// *unlimited*, not as a cap of that size. A path the mount does not show (a
/// v1 container sees its own cgroup at the mount root) ends up at the root,
/// which is then the process's own.
#[cfg(unix)]
fn cgroup_limit_from(proc_self_cgroup: &str, read: impl Fn(&str) -> Option<String>) -> Option<u64> {
    let mut v2 = None;
    let mut v1 = None;
    for line in proc_self_cgroup.lines() {
        let mut f = line.splitn(3, ':');
        let (Some(_), Some(controllers), Some(path)) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        if controllers.is_empty() {
            v2 = Some(path);
        } else if controllers.split(',').any(|c| c == "memory") {
            v1 = Some(path);
        }
    }
    let lowest = |mount: &str, file: &str, own: &str| -> Option<Option<u64>> {
        let mut dir = own.trim_end_matches('/').to_string();
        let mut found = None;
        let mut limit: Option<u64> = None;
        loop {
            if let Some(raw) = read(&format!("{mount}{dir}/{file}")) {
                found = Some(());
                let raw = raw.trim();
                // v1 reports "unlimited" as a huge page-aligned number rather
                // than a word; anything past the host's own RAM is no ceiling.
                if let Ok(v) = raw.parse::<u64>()
                    && v > 0
                    && v < (u64::MAX >> 10)
                {
                    limit = Some(limit.map_or(v, |l| l.min(v)));
                }
            }
            match dir.rfind('/') {
                Some(i) => dir.truncate(i),
                None => break,
            }
        }
        found.map(|()| limit)
    };
    [
        v2.and_then(|p| lowest("/sys/fs/cgroup", "memory.max", p)),
        v1.and_then(|p| lowest("/sys/fs/cgroup/memory", "memory.limit_in_bytes", p)),
        // No `/proc/self/cgroup` to go by: the mount roots, as seen from here.
        lowest("/sys/fs/cgroup", "memory.max", "/"),
        lowest("/sys/fs/cgroup/memory", "memory.limit_in_bytes", "/"),
    ]
    .into_iter()
    .flatten()
    .next()
    .flatten()
}

/// How much address space one job may use so the whole pool fits in `total`
/// bytes of memory, before the floor ([`JOB_MEMORY_FLOOR`]) is applied.
///
/// The signature database is shared copy-on-write by every worker, so it is
/// subtracted ONCE rather than per worker. A slice of RAM is held back for the
/// kernel and everything else on the box: running the machine to exactly zero
/// free just moves the kill from one process to another.
#[cfg(unix)]
fn job_memory_share(total: u64, workers: usize, shared_db_bytes: u64) -> u64 {
    /// Leave this fraction of total RAM to the rest of the system.
    ///
    /// A third, not a token slice. A single scan's peak is NOT one buffer: the
    /// matcher allocates a full-size lowercase copy of every buffer it scans for
    /// case-insensitive partitions, and nesting stacks those: a container, its
    /// member and that member's own member each hold a buffer AND a copy while
    /// the walk is inside them. So the per-job figure below is a floor on what a
    /// scan can want, not a ceiling, and the pool has to be sized with room for
    /// several workers to be deep at once.
    ///
    /// A campaign at one eighth was still losing workers to the OOM killer:
    /// the per-worker grants plus the shared database left too little for the
    /// kernel and page cache, and dozens of workers were killed over a single
    /// run. An OOM kill cannot be caught, so it costs a scan its answer
    /// entirely, strictly worse than the scan reporting that it hit a limit,
    /// which is why the headroom is this generous.
    const HEADROOM_NUM: u64 = 1;
    const HEADROOM_DEN: u64 = 3;

    let usable = total
        .saturating_sub(total / HEADROOM_DEN * HEADROOM_NUM)
        .saturating_sub(shared_db_bytes);
    usable / workers.max(1) as u64
}

/// Never clamp a job's memory below this: a job that cannot allocate anything
/// is useless, and on a tiny host the right answer is to fail loudly elsewhere.
#[cfg(unix)]
const JOB_MEMORY_FLOOR: u64 = 256 << 20;

/// The memory the host has, or the container if it has a lower limit.
/// `None` when the host's memory cannot be read, in which case the configured
/// value stands unmodified.
#[cfg(unix)]
fn host_memory_bytes() -> Option<u64> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
    let total_kb: u64 = meminfo
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    // `/proc/meminfo` is the HOST's memory even inside a container, so on its
    // own it hands a memory-capped container per-job grants its cgroup will
    // never honour, and the cgroup's OOM killer then arrives before this
    // process's own `RLIMIT_AS` ever would, costing the scan its answer for
    // exactly the reason the headroom above exists to avoid. Containers are how
    // this daemon is mostly run, and every Kubernetes pod carries a limit.
    Some(
        cgroup_memory_limit()
            .unwrap_or(u64::MAX)
            .min(total_kb.saturating_mul(1024)),
    )
}

/// The start line for a job memory the pool cannot back: the share each of
/// `workers` gets of `total` bytes of memory, less the database, is `share`.
/// Under the floor, each worker gets the floor.
#[cfg(unix)]
fn job_memory_line(requested: u64, workers: usize, share: u64, db_bytes: u64) -> String {
    let formula = format!(
        "two thirds of RAM, less the {} MiB shared database, over the workers",
        db_bytes >> 20
    );
    if share < JOB_MEMORY_FLOOR {
        format!(
            "exav: per-job memory {} MiB x {workers} workers exceeds what this host can back; \
             the share would be {} MiB ({formula}), under the {} MiB floor, so each worker \
             gets {} MiB. Raise RAM, lower --workers, or set a smaller --max-process-bytes \
             to silence this.",
            requested >> 20,
            share >> 20,
            JOB_MEMORY_FLOOR >> 20,
            JOB_MEMORY_FLOOR >> 20,
        )
    } else {
        format!(
            "exav: per-job memory {} MiB x {workers} workers exceeds what this host can back; \
             using {} MiB per job ({formula}). Raise RAM, lower --workers, or set a smaller \
             --max-process-bytes to silence this.",
            requested >> 20,
            share >> 20,
        )
    }
}

/// The start line when `workers` jobs of `job_bytes` each and the database
/// (`db_bytes`) together pass the `total` bytes of memory the host or the
/// container has, `None` when they fit. The floor on a job's memory can do
/// this on a host with many CPUs and little memory.
#[cfg(unix)]
fn pool_memory_line(total: u64, db_bytes: u64, workers: usize, job_bytes: u64) -> Option<String> {
    let need = u128::from(job_bytes) * workers as u128 + u128::from(db_bytes);
    (need > u128::from(total)).then(|| {
        format!(
            "exav: {workers} workers x {} MiB per job, plus the {} MiB database, is more than \
             the {} MiB of memory this host or container has; the kernel may kill workers \
             when the jobs use it. Lower --workers (EXAV_WORKERS), or in a container set a \
             CPU limit, which lowers the default.",
            job_bytes >> 20,
            db_bytes >> 20,
            total >> 20,
        )
    })
}

/// The exit code of the one-shot run so far, kept where the alarm's handler can
/// read it: an atomic is the only state an async-signal-safe handler may read.
#[cfg(unix)]
static ONESHOT_EXIT: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
/// The exit code of a run that ran out of time and had found nothing else:
/// what `--partial-as` gives a `LIMITS-EXCEEDED`.
#[cfg(unix)]
static ONESHOT_TIMEOUT_EXIT: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(3);

/// The exit code the run has earned so far, for a run the alarm ends. Cheap
/// enough to call after every file.
pub(crate) fn note_run(exit_code: u8) {
    #[cfg(unix)]
    ONESHOT_EXIT.store(exit_code.into(), std::sync::atomic::Ordering::Relaxed);
    #[cfg(not(unix))]
    let _ = exit_code;
}

/// While set, the alarm of a one-shot run only notes that the time is up, for
/// a folder scan of several files at once to print what is done.
static ALARM_DEFERRED: AtomicBool = AtomicBool::new(false);
static TIME_UP: AtomicBool = AtomicBool::new(false);
/// Results printed by the folder scan, and how many there were when the alarm
/// last rang: an output that no longer moves ends the run.
static REPORTED: AtomicU64 = AtomicU64::new(0);
static REPORTED_AT_ALARM: AtomicU64 = AtomicU64::new(0);
/// How often the alarm rings again once the time is up.
#[cfg(unix)]
const STALL_SECS: libc::c_uint = 5;

/// Put off the end of a one-shot run until the guard is dropped or
/// [`time_up`] is acted on.
pub(crate) fn defer_alarm() -> AlarmDeferred {
    ALARM_DEFERRED.store(true, Ordering::SeqCst);
    AlarmDeferred
}

pub(crate) struct AlarmDeferred;

impl Drop for AlarmDeferred {
    fn drop(&mut self) {
        ALARM_DEFERRED.store(false, Ordering::SeqCst);
    }
}

/// Whether the time limit was reached while the alarm was deferred.
pub(crate) fn time_up() -> bool {
    TIME_UP.load(Ordering::SeqCst)
}

/// One more result of the folder scan is out.
pub(crate) fn note_reported() {
    REPORTED.fetch_add(1, Ordering::SeqCst);
}

/// Whether what a run cut short exits with is the error code, 2.
pub(crate) fn timeout_is_error() -> bool {
    #[cfg(unix)]
    return ONESHOT_TIMEOUT_EXIT.load(Ordering::Relaxed) == 2;
    #[cfg(not(unix))]
    false
}

/// The exit code a one-shot run ends with when the alarm cuts it short, by the
/// same precedence as a run that finished: a detection (1), an error (2), a
/// partial file (3), of what was reported and of the file that ran out of time
/// as `--partial-as` says.
#[cfg(unix)]
pub(crate) fn oneshot_exit_code() -> i32 {
    use std::sync::atomic::Ordering::Relaxed;
    match (
        ONESHOT_EXIT.load(Relaxed),
        ONESHOT_TIMEOUT_EXIT.load(Relaxed),
    ) {
        (0, code) | (code, 0) => code,
        (a, b) => a.min(b),
    }
}

/// Handler for the one-shot CLI's wall-clock alarm.
///
/// Separate from [`on_sigalrm`], which serves a pool worker that a parent will
/// reap and report on. Here nobody is watching, so the handler has to say what
/// happened itself, through `write(2)`, the only output an async-signal-safe
/// handler may use. While the alarm is deferred it rings again instead, for as
/// long as results keep coming out. Async-signal-safe: atomics, `alarm`,
/// `write` and `_exit`.
#[cfg(unix)]
extern "C" fn on_oneshot_alarm(_sig: libc::c_int) {
    const MSG: &[u8] =
        b"exav: scan exceeded --max-scan-secs; the files after it were not scanned\n";
    if ALARM_DEFERRED.load(Ordering::SeqCst) {
        let first = !TIME_UP.swap(true, Ordering::SeqCst);
        let reported = REPORTED.load(Ordering::SeqCst);
        if REPORTED_AT_ALARM.swap(reported, Ordering::SeqCst) != reported || first {
            // SAFETY: `alarm` (async-signal-safe) takes a number of seconds.
            unsafe { libc::alarm(STALL_SECS) };
            return;
        }
    }
    // SAFETY: `write` (async-signal-safe) reads `MSG.len()` bytes of a static
    // into descriptor 2, which needs no precondition: a closed one fails.
    // `_exit` (async-signal-safe) ends the process without running
    // destructors; `oneshot_exit_code` reads atomics.
    unsafe {
        libc::write(2, MSG.as_ptr().cast(), MSG.len());
        // The code the run would have had: a detection already reported stays
        // a 1, however the run ended. The file that ran out of time counts as a
        // `LIMITS-EXCEEDED` under `--partial-as`, read at startup because the
        // policy cannot be consulted here.
        libc::_exit(oneshot_exit_code())
    }
}

/// Apply the wall-clock and address-space caps to a one-shot run.
///
/// The pool gets these from a parent that arms them per job and reports what it
/// reaped. A one-shot run has no parent, so it arms them for itself and lives
/// with the coarser outcome: the process ends rather than the file being
/// reported. That is still better than the alternative, which is a scan that
/// never returns.
///
/// Both are kernel-enforced backstops, not the primary bound. The in-core
/// budgets decide first and produce a verdict; these catch what escapes them:
/// an allocation the budget cannot see, or a decoder that loops without
/// producing output.
#[cfg(unix)]
pub(crate) fn apply_oneshot_limits(
    max_scan_time: Option<u64>,
    max_scan_memory: Option<u64>,
    preset_policy: bool,
) {
    if let Some(bytes) = max_scan_memory {
        set_rlimit(libc::RLIMIT_AS as libc::c_int, bytes);
    }
    if let Some(secs) = max_scan_time {
        use crate::policy::PartialStatus;
        let code = match crate::policy::current().for_tag("LIMITS-EXCEEDED") {
            PartialStatus::Partial => 3,
            // Where the policy is the one `--clamav-compat` brings, and not one
            // given with `--partial-as`, a run cut short is clamscan's error:
            // clamscan goes on to the files after the one that ran out of
            // time, and this run does not.
            PartialStatus::Ok if preset_policy => 2,
            PartialStatus::Ok => 0,
            PartialStatus::Found => 1,
            PartialStatus::Error => 2,
        };
        ONESHOT_TIMEOUT_EXIT.store(code, std::sync::atomic::Ordering::Relaxed);
        // SAFETY: `on_oneshot_alarm` is async-signal-safe, as its doc says.
        unsafe { install_handler(libc::SIGALRM, on_oneshot_alarm) };
        set_timer(std::time::Duration::from_secs(secs));
    }
}

/// The longest the one-shot timer is armed for: what `setitimer` accepts on
/// macOS, where a larger value is `EINVAL` and would leave no limit at all.
#[cfg(unix)]
const MAX_TIMER_SECS: u64 = 100_000_000;

/// Arm (or, with a zero duration, disarm) the one-shot wall-clock timer.
#[cfg(unix)]
fn set_timer(d: std::time::Duration) {
    let it = libc::itimerval {
        it_interval: libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        },
        it_value: libc::timeval {
            // A limit past what the clock holds is the longest one: cast, it
            // would wrap negative, and the kernel refuses a negative time.
            // macOS refuses more than 100,000,000 seconds (EINVAL, three
            // years), so that is the longest, on every platform.
            tv_sec: libc::time_t::try_from(d.as_secs().min(MAX_TIMER_SECS))
                .unwrap_or(libc::time_t::MAX),
            tv_usec: d.subsec_micros() as _,
        },
    };
    // SAFETY: `setitimer` reads the local `it` and takes a null old value
    // (POSIX).
    let armed = unsafe { libc::setitimer(libc::ITIMER_REAL, &it, std::ptr::null_mut()) };
    if armed != 0 {
        eprintln!(
            "exav: the scan time limit could not be set: {}",
            std::io::Error::last_os_error()
        );
    }
}

/// A listener served from the pool by a child process of its own: ICAP, whose
/// connections are long-lived, and the health listeners.
///
/// The pool's own workers take one job at a time under kernel-enforced limits,
/// which suits the clamd protocol's short request/response connections. A
/// protocol whose connections are long-lived instead needs a process of its
/// own to hold them, or a few idle clients would occupy every worker. That
/// child shares the supervisor's warmed database copy-on-write, and being
/// re-forked from the new one on every reload is all the signature swap it
/// needs. One that scans does not scan itself: it hands each scan to a worker
/// (see [`SideListener::scans`]).
#[cfg(unix)]
pub struct SideListener {
    /// Named in the supervisor's log when the child exits.
    pub name: String,
    /// Whether the child hands scans to the workers. The supervisor then opens
    /// the pool's private socket, which the workers accept on and only such a
    /// child is told the path of ([`SideEnv::pool`]).
    pub scans: bool,
    /// Serves the listener it captured, in the forked child. Once its
    /// generation is retired ([`SideEnv::retire`]) the child finishes what it
    /// is serving and exits 0.
    #[allow(clippy::type_complexity)]
    pub serve: Box<dyn Fn(SideEnv) + Send + Sync>,
}

/// What the supervisor gives a [`SideListener`]'s child.
#[cfg(unix)]
pub struct SideEnv {
    /// The generation's database, shared copy-on-write.
    pub db: Arc<Scanner>,
    /// The scan options, fitted to the memory a job is granted.
    pub opts: Arc<ScanOptions>,
    /// The child's generation: see [`await_connection`].
    pub retire: std::os::fd::RawFd,
    /// The pool's private socket, for a listener with
    /// [`scans`](SideListener::scans).
    pub pool: Option<std::path::PathBuf>,
}

/// One generation of the pool: a pipe whose write end only the supervisor
/// holds. Its children wait on the read end alongside the listener, and
/// dropping the generation closes the write end, which they see as end of
/// file: an idle child leaves at once, a busy one after its current job. A
/// reload retires the old children this way rather than by signal, so no scan
/// in progress is cut short.
#[cfg(unix)]
struct Generation {
    retire: std::os::fd::OwnedFd,
    /// The write end; none in a child once it has entered the generation.
    notice: std::cell::RefCell<Option<std::os::fd::OwnedFd>>,
}

#[cfg(unix)]
impl Generation {
    fn new() -> io::Result<Self> {
        use std::os::fd::FromRawFd;
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `pipe` writes two descriptors into `fds`.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: both descriptors were just created and nothing else owns them.
        let (retire, notice) = unsafe {
            (
                std::os::fd::OwnedFd::from_raw_fd(fds[0]),
                std::os::fd::OwnedFd::from_raw_fd(fds[1]),
            )
        };
        for fd in fds {
            // SAFETY: sets a flag on a descriptor this process owns.
            unsafe {
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
        }
        Ok(Self {
            retire,
            notice: std::cell::RefCell::new(Some(notice)),
        })
    }

    /// In a child just forked: close its copy of the write end, so only the
    /// supervisor's keeps the generation alive. Returns the end to wait on.
    fn enter(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd;
        drop(self.notice.borrow_mut().take());
        self.retire.as_raw_fd()
    }
}

/// An accept error that only means there is nothing to accept right now.
#[cfg(unix)]
pub(crate) fn lost_accept_race(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

/// Block until `listener` has a connection to accept (`true`) or the
/// generation `retire` belongs to has been retired (`false`).
#[cfg(unix)]
pub(crate) fn await_connection(listener: std::os::fd::RawFd, retire: std::os::fd::RawFd) -> bool {
    await_any(&[listener], 0, retire).is_some()
}

/// [`await_connection`] for a listener that takes scans, which a stop ends as a
/// retirement does. `retire` is -1 where there are no generations.
#[cfg(unix)]
pub(crate) fn await_new_work(listener: std::os::fd::RawFd, retire: std::os::fd::RawFd) -> bool {
    await_until(&[listener], 0, &[retire, stop::drain_fd()]).is_some()
}

/// Block until one of `listeners` has a connection to accept, and return its
/// index, or until the generation `retire` belongs to has been retired
/// (`None`). Of the ones ready, the first from index `first` on, wrapping: a
/// caller that moves `first` on each turn does not leave a listener behind
/// another that always has a connection waiting. `listeners` is not empty.
#[cfg(unix)]
pub(crate) fn await_any(
    listeners: &[std::os::fd::RawFd],
    first: usize,
    retire: std::os::fd::RawFd,
) -> Option<usize> {
    await_until(listeners, first, &[retire])
}

/// [`await_any`], until one of `ends` is readable. A negative one never is.
#[cfg(unix)]
fn await_until(
    listeners: &[std::os::fd::RawFd],
    first: usize,
    ends: &[std::os::fd::RawFd],
) -> Option<usize> {
    let poll_in = |fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let mut fds: Vec<libc::pollfd> = ends.iter().chain(listeners).copied().map(poll_in).collect();
    loop {
        // SAFETY: `fds` is `fds.len()` valid `pollfd` for the duration of the
        // call.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
        if n < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            // Let the accept that follows report the failure.
            return Some(first % listeners.len());
        }
        if fds[..ends.len()].iter().any(|f| f.revents != 0) {
            return None;
        }
        let ready = (0..listeners.len())
            .map(|i| (first + i) % listeners.len())
            .find(|&i| fds[ends.len() + i].revents != 0);
        if ready.is_some() {
            return ready;
        }
    }
}

/// Run the daemon as a prefork pool of `cfg.workers` worker processes.
///
/// `datadir` (when `Some`) is polled for on-disk changes so a sidecar that writes
/// the volume triggers a reload without sending `RELOAD`. `reload_db` re-reads the
/// signatures; on a `RELOAD`/SIGUSR2/data-dir change the supervisor calls it,
/// warms the result, and re-forks the pool with the new DB. A failed reload is
/// logged and the running DB is kept. Each of `side` is an additional listener
/// served by a child of its own, forked, reaped and reloaded exactly as the
/// workers are. `updater`, the `--auto-update` child, is reaped and forked
/// again when it dies, and kept through the reloads.
///
/// A stop ([`stop`]) returns the exit code: 0, or 128 plus the signal when a
/// second one cut it short.
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
pub fn run_prefork(
    db: Arc<Scanner>,
    listeners: Vec<ClamdListener>,
    opts: Arc<ScanOptions>,
    mut cfg: PoolConfig,
    mut datadir: Option<Watch>,
    reload_db: &dyn Fn() -> Result<Scanner, String>,
    side: &[SideListener],
    mut updater: Option<Updater>,
) -> io::Result<u8> {
    use std::sync::atomic::Ordering;
    // Same SIGPIPE rationale as `run`.
    // SAFETY: `signal` with `SIG_IGN` installs no handler and has no memory
    // precondition.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    // The listeners that scan through the workers have no clamd address of
    // their own to list: ICAP alone is a pool.
    if listeners.is_empty() && !side.iter().any(|s| s.scans) {
        return Err(io::Error::other("no scan address to serve"));
    }
    // Every address is bound here, before any fork. The clamd ones are the
    // front's. It waits in `await_connection`, not in `accept`: the front of a
    // retired generation shares the socket for a while.
    let clamd = listeners
        .iter()
        .map(|l| {
            let socket = bind_listener(&l.addr)?;
            socket.set_nonblocking()?;
            Ok(front::Front {
                socket,
                reads: l.reads,
                max_connections: l.max_connections,
                queue: l.queue,
            })
        })
        .collect::<io::Result<Vec<_>>>()?;
    // The workers accept on a socket only the fronts can reach.
    let (jobs, private) = PrivateSocket::bind().map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "cannot open the pool's private socket in {} (TMPDIR): {e}",
                std::env::temp_dir().display()
            ),
        )
    })?;
    jobs.set_nonblocking(true)?;
    let pool_path = Some(private.path());

    // Warm every lazily-initialised structure BEFORE forking, so all workers
    // share them read-only via COW rather than each building its own copy on
    // first scan.
    exav_core::warm_up(&db);

    // Sized here, before the options are shared: the address space is measured
    // once the database is loaded and warmed, and both the per-job ceiling and
    // the in-core budget that must sit under it are decided from that figure.
    let db_bytes = current_address_space().unwrap_or(0);
    if let Some(total) = host_memory_bytes() {
        let share = job_memory_share(total, cfg.workers, db_bytes);
        let afford = share.max(JOB_MEMORY_FLOOR);
        if cfg.max_memory_bytes > afford {
            eprintln!(
                "{}",
                job_memory_line(cfg.max_memory_bytes, cfg.workers, share, db_bytes)
            );
            cfg.max_memory_bytes = afford;
        }
        if let Some(line) = pool_memory_line(total, db_bytes, cfg.workers, cfg.max_memory_bytes) {
            eprintln!("{line}");
        }
    }
    let opts = {
        let mut opts = opts;
        fit_limits_to_job_memory(Arc::make_mut(&mut opts), cfg.max_memory_bytes);
        opts
    };

    let mut db = db;

    // The clamd front is a child like the others that serve a listener, and
    // is re-forked with them on a reload.
    let front = (!clamd.is_empty()).then(|| {
        front::side_listener(
            clamd,
            front::Settings {
                allow_shutdown: cfg.allow_shutdown,
                allow_http_scan: cfg.allow_http_scan,
                // The uploads it holds in memory take what one scan may.
                upload_ram: cfg.max_memory_bytes,
            },
        )
    });
    let side: Vec<&SideListener> = front.iter().chain(side).collect();

    // Bound the POOL, not just each worker.
    //
    // `RLIMIT_AS` is per process, so N workers at a B-byte budget permit N*B in
    // total, and nothing checked that against the machine. On a 5.9 GB host, 4
    // workers at 2 GiB each permits 8 GiB, so the per-process backstop never
    // fires and the SYSTEM OOM killer picks workers off instead. That is strictly
    // worse: a `SIGKILL` cannot be caught, so the worker dies without answering
    // its client, whereas an `RLIMIT_AS` abort is catchable and reportable.
    //
    // Measured going the wrong way: widening the per-worker ceiling turned 32
    // clean aborts into OOM kills. A crash is worse than a missed detection, and
    // an uncatchable crash is worse than a catchable one.
    //
    // So take the smaller of what was asked for and what the pool can actually
    // afford: (usable RAM - the shared database) / workers. The database is
    // shared copy-on-write across workers, so it is subtracted once, not N times.
    eprintln!(
        "exav: prefork daemon: {} workers; per-job limits: wall {}s, mem {} MiB, cpu {}s; recycle every {} jobs",
        cfg.workers,
        cfg.max_scan_time.as_secs(),
        cfg.max_memory_bytes >> 20,
        cfg.max_cpu_secs,
        cfg.max_jobs,
    );

    // Record the pool size for the STATS `max` field before forking, so every
    // worker inherits it via copy-on-write.
    DAEMON_MAX_WORKERS.store(cfg.workers.max(1), Ordering::Relaxed);

    arm_wakeup()?;
    // Before the first fork, so that every child sees a stop begin.
    stop::arm(cfg.shutdown_wait)?;
    // SAFETY: these handlers are async-signal-safe, as their docs say.
    unsafe {
        install_handler(libc::SIGTERM, stop::on_stop_signal);
        install_handler(libc::SIGINT, stop::on_stop_signal);
        install_handler(libc::SIGHUP, on_sighup);
        install_handler(libc::SIGUSR2, on_sigusr2);
        install_handler(libc::SIGCHLD, on_sigchld);
    }

    // Before the first fork, so every child counts into the same block and a
    // `STATS` answered by any of them is the pool's. Without it each process
    // counts its own jobs, which `STATS` then reports as the pool's.
    if let Err(e) = crate::metrics::share_across_fork() {
        eprintln!("exav: the counters stay per process, so STATS shows one process's: {e}");
    }
    // The pool's one totals line, written by this loop: a thread here would be
    // running whenever a child is forked.
    let mut reporter = crate::metrics::Reporter::new(cfg.metrics_interval);
    let mut r#gen = Generation::new()?;
    let mut children = std::collections::HashSet::new();
    let mut side_pids: Vec<Option<libc::pid_t>> = vec![None; side.len()];
    // Fork what the pool lacks. While stopping, the workers only: a listener
    // that is gone has finished.
    let fill = |children: &mut std::collections::HashSet<libc::pid_t>,
                side_pids: &mut [Option<libc::pid_t>],
                db: &Arc<Scanner>,
                r#gen: &Generation,
                listeners: bool|
     -> io::Result<()> {
        while children.len() < cfg.workers {
            children.insert(spawn_worker(&jobs, db, &opts, &cfg, r#gen)?);
        }
        for (slot, s) in side_pids.iter_mut().zip(&side) {
            if slot.is_none() && listeners {
                *slot = Some(spawn_side(s, db, &opts, r#gen, pool_path.as_deref())?);
            }
        }
        Ok(())
    };
    fill(&mut children, &mut side_pids, &db, &r#gen, true)?;
    // When a stop stops waiting, once one has begun. `Some(None)`: a wait past
    // the range of the clock.
    let mut stop_end: Option<Option<std::time::Instant>> = None;
    // Whether the last attempt at it failed.
    let mut short = false;
    // Children of retired generations, still finishing their last job. They
    // are reaped but not replaced, and stopped once their grace has passed.
    let mut retiring: std::collections::HashMap<libc::pid_t, Retiring> =
        std::collections::HashMap::new();
    let grace = retire_grace(cfg.max_scan_time);

    // A reload asked for and not yet made, and whether its wait was logged.
    let (mut reload_wanted, mut wait_said) = (false, false);

    // Supervisor: reap exited workers and respawn to keep the count constant,
    // reload signatures on request, until a stop has nothing left to wait for.
    loop {
        // Reap any exited children without blocking, so we can also service
        // reloads and the data-dir poll in this loop.
        loop {
            let mut status: libc::c_int = 0;
            // SAFETY: `waitpid` writes the local `status`.
            let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
            if pid <= 0 {
                break; // 0 = none exited yet; <0 = no children / error
            }
            if updater.as_mut().is_some_and(|u| u.reaped(pid)) {
                log_child_exit(pid, status, "signature updater", false);
                continue;
            }
            // A child that died mid-scan (its time ran out) takes its scans in
            // flight with it.
            crate::metrics::release(pid);
            if let Some(r) = retiring.remove(&pid) {
                log_child_exit(pid, status, r.name.as_deref().unwrap_or("worker"), true);
                continue;
            }
            let which = side_pids.iter().position(|p| *p == Some(pid));
            match which {
                Some(i) => side_pids[i] = None,
                None => {
                    children.remove(&pid);
                }
            }
            // A listener that is done while stopping is not news.
            if which.is_none() || status != 0 || stop::requests() == 0 {
                log_child_exit(
                    pid,
                    status,
                    which.map_or("worker", |i| side[i].name.as_str()),
                    false,
                );
            }
        }

        if stop::requests() > 0 {
            let end = *stop_end.get_or_insert_with(|| {
                eprintln!(
                    "exav: stopping: waiting up to {}s for what is being served",
                    cfg.shutdown_wait.as_secs()
                );
                std::time::Instant::now().checked_add(cfg.shutdown_wait)
            });
            let listening = side_pids
                .iter()
                .zip(&side)
                .any(|(pid, s)| s.scans && pid.is_some())
                || retiring.values().any(|r| r.scans);
            if stop::requests() > 1
                || !listening
                || end.is_some_and(|end| std::time::Instant::now() >= end)
            {
                break;
            }
        }
        let stopping = stop_end.is_some();

        // A fork that fails (the limit on processes, no memory) is tried again:
        // the children there are go on serving.
        match fill(&mut children, &mut side_pids, &db, &r#gen, !stopping) {
            Ok(()) => short = false,
            Err(e) => {
                if !short {
                    eprintln!("exav: cannot fork a child of the pool, trying again: {e}");
                }
                short = true;
            }
        }

        // Log rotation: every child holds its own handle.
        if HUP_RECEIVED.swap(false, Ordering::Relaxed) {
            for &pid in children
                .iter()
                .chain(side_pids.iter().flatten())
                .chain(retiring.keys())
            {
                // SAFETY: signals a child of this process that has not been
                // reaped, so the pid cannot have been reused.
                unsafe {
                    libc::kill(pid, libc::SIGHUP);
                }
            }
        }

        // Reload trigger: an explicit RELOAD/SIGUSR2, or the data dir changed on
        // disk (a sidecar wrote it). Coalesce both into one reload per tick.
        let disk_changed = datadir.as_mut().is_some_and(Watch::changed);
        reload_wanted |= RELOAD_REQUESTED.swap(false, Ordering::Relaxed) || disk_changed;
        // Two generations at most: with a retired child still alive the reload
        // waits, and all that is asked meanwhile is that one. The child's exit
        // (SIGCHLD) wakes this loop. A stop drops it.
        reload_wanted &= !stopping;
        if reload_wanted && !retiring.is_empty() {
            if !wait_said {
                eprintln!("exav: a reload waits for the previous generation to finish");
                wait_said = true;
            }
        } else if reload_wanted {
            (reload_wanted, wait_said) = (false, false);
            stop::reload_begins();
            let loaded = reload_db().and_then(|new_db| {
                let next = Generation::new().map_err(|e| e.to_string())?;
                Ok((new_db, next))
            });
            // A stop that began during the load has been waiting since.
            if let Some(left) = stop::reload_ends() {
                stop_end = Some(std::time::Instant::now().checked_add(left));
            }
            if stop::requests() > 0 {
                eprintln!("exav: stopping: the reload is dropped");
                continue;
            }
            match loaded {
                Ok((new_db, next)) => {
                    eprintln!(
                        "exav: reloading signatures ({} known)",
                        new_db.signature_count()
                    );
                    // Warm before forking so new workers share it COW.
                    exav_core::warm_up(&new_db);
                    db = Arc::new(new_db);
                    // Replacing the generation drops the old one, which is the
                    // old children's notice to leave once idle. It happens
                    // before the fork so the new children never hold the old
                    // write end. The side listener goes with them, which is the
                    // whole of its signature swap: it comes back forked from
                    // the new database.
                    r#gen = next;
                    let since = std::time::Instant::now();
                    retiring.extend(
                        children
                            .drain()
                            .map(|pid| (pid, Retiring::new(None, false, since))),
                    );
                    for (slot, s) in side_pids.iter_mut().zip(&side) {
                        retiring.extend(
                            slot.take().map(|pid| {
                                (pid, Retiring::new(Some(s.name.clone()), s.scans, since))
                            }),
                        );
                    }
                    // The new children, at once.
                    continue;
                }
                Err(e) => {
                    eprintln!("exav: signature reload failed, keeping current DB: {e}");
                }
            }
        }

        // A retired child past its grace is stopped: an idle session or a
        // client that never finishes its request would otherwise keep it, and
        // the old signatures it serves, alive indefinitely.
        let now = std::time::Instant::now();
        let mut tick = SUPERVISOR_TICK;
        if short {
            tick = tick.min(Duration::from_secs(1));
        }
        if let Some(Some(end)) = stop_end {
            tick = tick.min(end.saturating_duration_since(now));
        } else if let Some(wait) = updater.as_mut().and_then(|u| u.due(&r#gen)) {
            tick = tick.min(wait);
        }
        if let Some(r) = reporter.as_mut() {
            tick = tick.min(r.poll());
        }
        for (&pid, r) in retiring.iter_mut().filter(|(_, r)| !r.stopped) {
            // A grace too long to add to the clock is one that never ends.
            let Some(due) = r.since.checked_add(grace) else {
                continue;
            };
            if now >= due {
                let what = r.name.as_deref().unwrap_or("worker");
                eprintln!(
                    "exav: {what} {pid} of a retired generation is still busy after {}s; stopping it",
                    grace.as_secs()
                );
                // SAFETY: signals a child of this process that has not been
                // reaped, so the pid cannot have been reused.
                unsafe {
                    libc::kill(pid, libc::SIGTERM);
                }
                r.stopped = true;
            } else {
                tick = tick.min(due - now);
            }
        }
        nap(tick);
    }

    // Teardown. The listeners that scan go first, those that are still there,
    // so that each answers the requests it holds before the workers scanning
    // them are stopped. The health listener goes last: it answers until then.
    let side_children = |scans: bool| -> Vec<libc::pid_t> {
        let current = side_pids
            .iter()
            .zip(&side)
            .filter(|(_, s)| s.scans == scans)
            .filter_map(|(pid, _)| *pid);
        let old = retiring
            .iter()
            .filter(|(_, r)| r.name.is_some() && r.scans == scans)
            .map(|(&pid, _)| pid);
        current.chain(old).collect()
    };
    stop_children(&side_children(true));
    let others: Vec<libc::pid_t> = children
        .iter()
        .copied()
        .chain(
            retiring
                .iter()
                .filter(|(_, r)| r.name.is_none())
                .map(|(&pid, _)| pid),
        )
        .chain(updater.as_mut().and_then(Updater::take))
        .collect();
    stop_children(&others);
    stop_children(&side_children(false));
    Ok(if stop::requests() > 1 {
        stop::forced_exit_code()
    } else {
        0
    })
}

/// Send each child `SIGTERM`, then reap them all.
#[cfg(unix)]
fn stop_children(pids: &[libc::pid_t]) {
    for &pid in pids {
        // SAFETY: `kill` has no memory precondition. `pid` is a child of this
        // process that has not been reaped, so the number cannot have been
        // reused.
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
    }
    for &pid in pids {
        let mut status: libc::c_int = 0;
        // Another child's `SIGCHLD` interrupts the wait.
        // SAFETY: `waitpid` writes the local `status`.
        while unsafe { libc::waitpid(pid, &mut status, 0) } == -1
            && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
        {}
    }
}

/// Ask the kernel to kill this process when its parent goes.
///
/// A worker spends its life blocked in `accept()`, so it cannot notice that the
/// supervisor has died, and when the supervisor is killed outright rather than
/// asked to stop (the OOM killer, `kill -9`, a container stop, a test harness
/// dropping the child) it never gets to take its pool down with it. The workers
/// are reparented to init and block forever on a socket nobody will connect to
/// again, holding their descriptors and process slots. Measured at 64 orphans
/// per run of this crate's daemon tests, accumulating across runs until the
/// process table or the descriptor ceiling gives out.
///
/// `PR_SET_PDEATHSIG` is Linux-only and there is no portable equivalent: the
/// alternatives all need the worker to be watching a descriptor it is not
/// watching. On other Unixes a supervisor killed outright still leaves its
/// workers behind; one asked to stop takes them with it as it always did.
///
/// `supervisor` is the pid the parent read of *itself* before forking. Nothing
/// else identifies it: in a container the daemon is pid 1, so every worker is
/// legitimately a child of pid 1 and "my parent is init" says nothing at all.
/// Reading that as orphanhood exits every worker the moment it starts, and the
/// supervisor refills the pool forever.
#[cfg(unix)]
fn die_with_parent(supervisor: libc::pid_t) {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `prctl(PR_SET_PDEATHSIG)` takes a signal number, no pointer,
        // and sets this process's own parent-death signal.
        unsafe {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
        }
        // The parent can die between `fork` and the `prctl`, in which case the
        // signal it would have raised was already missed and this worker would
        // block forever: the same leak through a narrower window. Comparing
        // against the pid the supervisor recorded of itself is what makes that
        // check sound: a parent that is no longer *that* process is gone,
        // whatever pid took its place.
        if std::os::unix::process::parent_id() as libc::pid_t != supervisor {
            // SAFETY: `_exit` has no memory precondition; it ends this child
            // without running the destructors of the frames it inherited.
            unsafe { libc::_exit(0) }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = supervisor;
}

/// Fork the side listener's child. It resets the signal dispositions the
/// supervisor installed, so the supervisor's `SIGTERM` terminates it and no
/// inherited handler fires there, and then never returns.
#[cfg(unix)]
fn spawn_side(
    side: &SideListener,
    db: &Arc<Scanner>,
    opts: &Arc<ScanOptions>,
    r#gen: &Generation,
    pool: Option<&Path>,
) -> io::Result<libc::pid_t> {
    use std::io::Write as _;
    let _ = io::stderr().flush();
    // Read before forking: afterwards the child can only ask who its parent is,
    // which does not say whether that is still the process that forked it.
    let supervisor = std::process::id() as libc::pid_t;
    // SAFETY: as in `spawn_worker`.
    let pid = unsafe { fork_child() };
    match pid {
        -1 => Err(io::Error::last_os_error()),
        0 => {
            let retire = r#gen.enter();
            child_signals();
            // After the resets above, so the SIGTERM it arranges is the default
            // disposition; a handler inherited from the supervisor would
            // otherwise decide what parent death means here.
            die_with_parent(supervisor);
            (side.serve)(SideEnv {
                db: Arc::clone(db),
                opts: Arc::clone(opts),
                retire,
                pool: side.scans.then(|| pool.map(Path::to_path_buf)).flatten(),
            });
            // The listener was the child's whole job, so there is nothing left
            // for it to do but let the supervisor respawn it.
            // SAFETY: `_exit` has no memory precondition; it ends this child
            // without running the destructors of the frames it inherited.
            unsafe { libc::_exit(2) }
        }
        n => Ok(n),
    }
}

/// The `--auto-update` re-check of a pool, in a child of the supervisor.
///
/// On a thread of the supervisor it would be running whenever a worker is
/// forked, and a child of a process with several threads can find a lock held
/// by a thread it does not have. Forked before the database is loaded, the
/// child holds none of it, and it stays through the reloads with the
/// validators it has learned. It asks the supervisor for a reload with
/// `SIGUSR2`, and one that dies is forked again. Dropping this stops it.
#[cfg(unix)]
pub struct Updater {
    check: crate::signatures::AutoUpdate,
    pid: Option<libc::pid_t>,
    /// When the child was last forked.
    since: Instant,
}

/// Off Unix there is no pool, and no updater child.
#[cfg(not(unix))]
pub enum Updater {}

/// The least time between two forks of the updater's child, so that one that
/// dies at once is not forked in a loop.
#[cfg(unix)]
const UPDATER_REFORK: Duration = Duration::from_secs(60);

#[cfg(unix)]
impl Updater {
    /// Fork the child that runs `check`'s poll. Called while this process has
    /// one thread, before the database is loaded.
    pub fn start(check: crate::signatures::AutoUpdate) -> io::Result<Self> {
        // The child's first request can come before the pool installs its
        // handlers, and the default action of SIGUSR2 ends this process.
        // SAFETY: `on_sigusr2` is async-signal-safe, as its doc says.
        unsafe { install_handler(libc::SIGUSR2, on_sigusr2) };
        let mut updater = Updater {
            check,
            pid: None,
            since: Instant::now(),
        };
        updater.fork(None)?;
        Ok(updater)
    }

    /// Fork the child. `r#gen`: the pool's current generation, whose write
    /// end the child is not to hold.
    fn fork(&mut self, r#gen: Option<&Generation>) -> io::Result<()> {
        use std::io::Write as _;
        let _ = io::stderr().flush();
        // Read before forking; see `die_with_parent`.
        let supervisor = std::process::id() as libc::pid_t;
        // A fork that fails is tried again no sooner than one that dies.
        self.since = Instant::now();
        // SAFETY: as in `spawn_worker`.
        let pid = unsafe { fork_child() };
        match pid {
            -1 => Err(io::Error::last_os_error()),
            0 => {
                if let Some(g) = r#gen {
                    g.enter();
                }
                child_signals();
                die_with_parent(supervisor);
                self.check.clone().poll(&|| {
                    // SAFETY: `kill` has no memory precondition.
                    unsafe { libc::kill(supervisor, libc::SIGUSR2) };
                });
                // SAFETY: `_exit` has no memory precondition; it ends this
                // child without running the destructors of the frames it
                // inherited.
                unsafe { libc::_exit(0) }
            }
            n => {
                self.pid = Some(n);
                Ok(())
            }
        }
    }

    /// Whether `pid` is the child; it is then reaped, and forked again by
    /// [`Updater::due`].
    fn reaped(&mut self, pid: libc::pid_t) -> bool {
        let ours = self.pid == Some(pid);
        if ours {
            self.pid = None;
        }
        ours
    }

    /// Fork the child again if it is gone and it was last forked long enough
    /// ago; how long until it may be otherwise. A fork that fails is logged
    /// and tried again then: the pool serves on without it.
    fn due(&mut self, r#gen: &Generation) -> Option<Duration> {
        if self.pid.is_some() {
            return None;
        }
        let wait = UPDATER_REFORK.saturating_sub(self.since.elapsed());
        if !wait.is_zero() {
            return Some(wait);
        }
        match self.fork(Some(r#gen)) {
            Ok(()) => None,
            Err(e) => {
                eprintln!("exav: the signature updater could not be forked again: {e}");
                Some(UPDATER_REFORK)
            }
        }
    }

    /// The child, for the supervisor's teardown, which reaps it.
    fn take(&mut self) -> Option<libc::pid_t> {
        self.pid.take()
    }
}

#[cfg(unix)]
impl Drop for Updater {
    fn drop(&mut self) {
        if let Some(pid) = self.pid.take() {
            let mut status: libc::c_int = 0;
            // SAFETY: signals and reaps a child of this process that has not
            // been reaped, so the pid cannot have been reused; `waitpid` writes
            // the local `status`.
            unsafe {
                libc::kill(pid, libc::SIGTERM);
                libc::waitpid(pid, &mut status, 0);
            }
        }
    }
}

#[cfg(unix)]
fn spawn_worker(
    jobs: &std::os::unix::net::UnixListener,
    db: &Arc<Scanner>,
    opts: &Arc<ScanOptions>,
    cfg: &PoolConfig,
    r#gen: &Generation,
) -> io::Result<libc::pid_t> {
    // Flush so buffered parent output isn't duplicated into the child.
    use std::io::Write as _;
    let _ = io::stderr().flush();
    // Read before forking; see `die_with_parent`.
    let supervisor = std::process::id() as libc::pid_t;
    // SAFETY: `fork` has no memory precondition. Its child runs this
    // program's code, which allocates and takes locks: POSIX allows that only
    // in the child of a process that has one thread. The supervisor starts
    // none: `--auto-update`'s periodic check is a child of its own
    // ([`Updater`]).
    let pid = unsafe { fork_child() };
    match pid {
        -1 => Err(io::Error::last_os_error()),
        0 => worker_main(jobs, db, opts, cfg, supervisor, r#gen.enter()), // never returns
        n => Ok(n),
    }
}

/// A worker process: bound by the kernel limits, it takes the fronts' jobs one
/// at a time until it hits its job limit or its generation `retire` is retired
/// (then exits cleanly, and the supervisor replaces it in the first case only).
/// Never returns.
#[cfg(unix)]
fn worker_main(
    jobs: &std::os::unix::net::UnixListener,
    db: &Scanner,
    opts: &ScanOptions,
    cfg: &PoolConfig,
    supervisor: libc::pid_t,
    retire: std::os::fd::RawFd,
) -> ! {
    // Apply the kernel-enforced resource caps to *this* process.
    //
    // `RLIMIT_AS` bounds the WHOLE address space, and this process already holds
    // the signature database, which is most of a gigabyte. Setting the raw
    // configured value would give a scan only what is left over rather than the
    // budget the setting names, and jobs would be killed for exceeding a ceiling
    // nobody asked for. Adding what the process already uses makes the number
    // mean what it says: memory available TO A SCAN.
    //
    // Zero means "no limit", so it must not be added to: `already` is non-zero,
    // and the sum would pin the address space at the worker's current footprint,
    // failing every allocation a scan makes.
    if cfg.max_memory_bytes != 0 {
        let already = current_address_space().unwrap_or(0);
        set_rlimit(
            libc::RLIMIT_AS as libc::c_int,
            cfg.max_memory_bytes.saturating_add(already),
        );
    }
    prefer_oom_victim();
    // SAFETY: these handlers are async-signal-safe, as their docs say.
    unsafe {
        install_handler(libc::SIGALRM, on_sigalrm);
        install_handler(libc::SIGXCPU, on_sigxcpu);
        // Report an allocation failure to the client instead of dying silently.
        install_handler(libc::SIGABRT, on_sigabrt);
        // Before anything asks for the signal, whose default ends the process.
        install_restarting_handler(libc::SIGIO, on_sigio);
    }
    // Replace the handlers inherited from the supervisor, so its flag-setting
    // handlers don't fire here.
    child_signals();
    // SAFETY: `on_sigterm` is async-signal-safe, as its doc says.
    unsafe { install_handler(libc::SIGTERM, on_sigterm) };
    // Only now, with SIGTERM handled here: arranged before, parent death would
    // run the handler this worker inherited from the supervisor, which only
    // sets a flag, and the worker would go on to block in `accept()` exactly
    // as if nothing had been arranged at all.
    die_with_parent(supervisor);
    let arm = || {
        IN_JOB.store(true, std::sync::atomic::Ordering::Relaxed);
        arm_cpu_limit(cfg.max_cpu_secs);
        set_timer(cfg.max_scan_time)
    };
    let disarm = || {
        set_timer(std::time::Duration::ZERO);
        IN_JOB.store(false, std::sync::atomic::Ordering::Relaxed);
    };
    let mut served = 0u64;
    let fd = std::os::fd::AsRawFd::as_raw_fd(jobs);
    // Out of descriptors or memory, which the connections closing give back:
    // the worker waits and accepts again, as the in-process listener does,
    // rather than exit and cost a fork.
    let mut backoff = AcceptBackoff::default();
    loop {
        if !await_connection(fd, retire) {
            // SAFETY: `_exit` has no memory precondition; it ends this child
            // without running the destructors of the frames it inherited.
            unsafe { libc::_exit(0) }
        }
        let stream = match jobs.accept() {
            Ok((stream, _)) => stream,
            // Another worker took the connection this one woke for, or a
            // transient failure.
            Err(e) if backoff.again_after(&e, lost_accept_race(&e)) => continue,
            Err(e) => {
                eprintln!("exav: worker accept error: {e}");
                // SAFETY: as at the top of the loop.
                unsafe { libc::_exit(1) }
            }
        };
        backoff.reset();
        // The listener is non-blocking, and on some systems an accepted socket
        // inherits that; a job's reads are written for a blocking one.
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(DEFAULT_IDLE));
        let _ = stream.set_write_timeout(Some(DEFAULT_IDLE));
        // Record the fd so `on_sigabrt` can answer on this connection if the
        // scan aborts, instead of closing without a word.
        CURRENT_CONN_FD.store(
            std::os::fd::AsRawFd::as_raw_fd(&stream),
            std::sync::atomic::Ordering::Relaxed,
        );
        let outcome = serve_job(&stream, db, opts, cfg.allow_http_scan, &arm, &disarm);
        CURRENT_CONN_FD.store(-1, std::sync::atomic::Ordering::Relaxed);
        disarm(); // ensure the timer is off between jobs
        if let Err(e) = outcome
            && !is_benign_disconnect(&e)
        {
            eprintln!("exav: connection error: {e}");
        }
        served += 1;
        if cfg.max_jobs != 0 && served >= cfg.max_jobs {
            // Recycle: the supervisor respawns from a clean parent.
            // SAFETY: as at the top of the loop.
            unsafe { libc::_exit(0) }
        }
    }
}

// ──────────────── scans handed to the pool by a front (Unix) ────────────────
//
// A protocol's connections are held by a child of its own (a front), for clamd
// and for ICAP, which receives each object or command and hands the scan to a
// worker as a job. The job travels on a socket only the pool's processes can
// reach, which is all the workers accept on, one connection per job, so the
// worker that takes it serves that scan and no other, under the limits of any
// other job, and `--max-jobs-per-worker` counts scans.
//
//   front -> worker   zEXJOB <header>\0    then, for a clamd command, one byte
//                                          carrying the client's descriptor
//   worker -> front   STARTED\0            the job is a worker's, scanning begins
//   front -> worker   the payloads         what the command or object is made of
//   worker -> front   one record           the answer
//
// The header is one JSON object: an ICAP object ([`JobHeader`]) or a clamd
// command ([`ClientJob`]). A payload is a byte `0`, a `<u64 len>` and the
// bytes, or a byte `1` carrying a descriptor. For an ICAP object the answer is
// the verdict in EXINSTREAM's words; for a clamd command the worker writes the
// replies to the client itself and answers `DONE`, `GONE` when it could not
// (or a limit stopped it, and it said so to the client), or [`UNREAD`] and why
// when it wrote nothing because the command did not reach it.
// `STARTED` is what lets the front tell a job that waits for a worker (the
// connection is accepted by the kernel whether or not one is free) from one
// that is being scanned.

/// The verb of a front's job. Served on the pool's private socket only: no
/// other listener has it, and the private socket serves nothing else.
#[cfg(unix)]
const JOB_VERB: &str = "EXJOB";

/// How a worker's answer starts when it could not read a clamd command from
/// its front.
#[cfg(unix)]
const UNREAD: &str = "the scan job could not be read:";

/// The object a worker is told to scan for a front.
#[cfg(unix)]
#[derive(Debug, PartialEq)]
struct JobHeader {
    /// The object's name, which filename-sensitive rules read as the file's.
    name: Option<String>,
    /// The object's size as the front counted it, more than the body when
    /// only the start of it was kept.
    size: u64,
    /// The front stopped reading the object before its end: `size` is a floor.
    unread: bool,
    /// Why the front holds only part of the object, when it does.
    short: Option<String>,
    /// The content coding the object's HTTP message says it is in.
    coded: Coded,
    /// The answer goes to the client as it is: the worker applies
    /// `--partial-as`, and the name is a label only.
    as_exinstream: bool,
    /// The scan is dropped if the front closes the job's connection, which it
    /// does when its client leaves.
    cancel_on_close: bool,
    /// After the verdict record, the worker draws the object and sends the
    /// picture ([`thumbnail::send`]).
    thumbnail: Option<thumbnail::Size>,
    /// The object is not scanned: only its picture is wanted.
    picture_only: bool,
}

#[cfg(unix)]
impl JobHeader {
    fn read(v: &serde_json::Value) -> Result<Self, String> {
        let text = |key: &str| v.get(key).and_then(|x| x.as_str()).map(str::to_string);
        let flag = |key: &str| v.get(key).and_then(|x| x.as_bool()).unwrap_or(false);
        let range = match v.get("range").and_then(|x| x.as_str()) {
            Some("start") => Some(Range::FromStart),
            Some("later") => Some(Range::Later),
            _ => None,
        };
        let mut coded = Coded::listing(&text("encoding").unwrap_or_default(), range);
        if let Some(listed) = v.get("listed").and_then(|x| x.as_u64()) {
            coded.listed = usize::try_from(listed).unwrap_or(usize::MAX);
        }
        coded.form = v
            .get("form")
            .filter(|f| !f.is_null())
            .map(|f| crate::coded::Form {
                boundary: f
                    .get("boundary")
                    .and_then(|x| x.as_str())
                    .map(str::to_string),
                repeated: f.get("repeated").and_then(|x| x.as_bool()).unwrap_or(false),
            });
        Ok(Self {
            coded,
            name: text("name"),
            size: v
                .get("size")
                .and_then(|x| x.as_u64())
                .ok_or_else(|| "the job header has no size".to_string())?,
            unread: flag("unread"),
            short: text("short"),
            as_exinstream: flag("as_exinstream"),
            cancel_on_close: flag("cancel_on_close"),
            thumbnail: match v.get("thumbnail").filter(|t| !t.is_null()) {
                None => None,
                Some(t) => Some(
                    t.as_str()
                        .and_then(thumbnail::Size::parse)
                        .ok_or_else(|| "the job header has a bad thumbnail size".to_string())?,
                ),
            },
            picture_only: flag("picture_only"),
        })
    }

    fn to_json(&self) -> String {
        serde_json::json!({
            "v": 1,
            "name": self.name,
            "size": self.size,
            "unread": self.unread,
            "short": self.short,
            "as_exinstream": self.as_exinstream,
            "cancel_on_close": self.cancel_on_close,
            "thumbnail": self.thumbnail.map(|s| format!("{}x{}", s.width, s.height)),
            "picture_only": self.picture_only,
            "encoding": self.coded.names(),
            "listed": self.coded.listed,
            "range": self.coded.range.map(|r| match r {
                Range::FromStart => "start",
                Range::Later => "later",
            }),
            "form": self.coded.form.as_ref().map(|f| serde_json::json!({
                "boundary": f.boundary,
                "repeated": f.repeated,
            })),
        })
        .to_string()
    }
}

/// What a scan that has no name is called in the slow-scan line.
#[cfg(unix)]
const UNNAMED_OBJECT: &str = "<icap object>";

/// The [`Work`] a clamd front hands to a worker, and how to answer the client.
#[cfg(unix)]
#[derive(Debug, PartialEq)]
struct ClientJob {
    kind: ClientKind,
    /// The command's id in an `IDSESSION`.
    id: Option<u64>,
    delim: Delim,
    /// `?reply-secs=`, what the writes of the reply may wait.
    reply: Option<Duration>,
}

#[cfg(unix)]
#[derive(Debug, PartialEq)]
enum ClientKind {
    Line,
    Stream,
    Located,
    Files { count: usize, truncated: bool },
    Fildes,
}

/// Ask the supervisor, this process's parent, to reload the signatures.
#[cfg(unix)]
fn request_reload_of_parent() {
    let parent = std::os::unix::process::parent_id() as libc::pid_t;
    // SAFETY: `kill` has no memory precondition.
    unsafe { libc::kill(parent, libc::SIGUSR2) };
}

#[cfg(unix)]
impl ClientJob {
    fn new(work: &Work, id: Option<u64>, delim: Delim, reply: Option<Duration>) -> Self {
        let kind = match work {
            Work::Line(_) => ClientKind::Line,
            Work::Stream(_) => ClientKind::Stream,
            Work::Located(_) => ClientKind::Located,
            Work::Files { files, truncated } => ClientKind::Files {
                count: files.len(),
                truncated: *truncated,
            },
            Work::Fildes(_) => ClientKind::Fildes,
            // Not sent as a clamd job: the front answers it
            // ([`picture_for_client`]).
            Work::Thumbnail { .. } => ClientKind::Located,
        };
        Self {
            kind,
            id,
            delim,
            reply,
        }
    }

    /// The reply that says the work was not done, in the form of its command's.
    fn error(&self, why: &str) -> String {
        match self.kind {
            ClientKind::Located | ClientKind::Files { .. } => json_error(why),
            ClientKind::Stream => format!("stream: {why} ERROR"),
            ClientKind::Line | ClientKind::Fildes => format!("{why} ERROR"),
        }
    }

    fn read(v: &serde_json::Value) -> Result<Self, String> {
        let number = |key: &str| v.get(key).and_then(|x| x.as_u64());
        let kind = match v.get("work").and_then(|x| x.as_str()) {
            Some("line") => ClientKind::Line,
            Some("stream") => ClientKind::Stream,
            Some("located") => ClientKind::Located,
            Some("files") => ClientKind::Files {
                count: number("count")
                    .and_then(|n| usize::try_from(n).ok())
                    .ok_or_else(|| "the job header has no file count".to_string())?,
                truncated: v.get("truncated").and_then(|x| x.as_bool()) == Some(true),
            },
            Some("fildes") => ClientKind::Fildes,
            _ => return Err("the job header names no work".to_string()),
        };
        Ok(Self {
            kind,
            id: number("id"),
            delim: match v.get("delim").and_then(|x| x.as_str()) {
                Some("n") => Delim::Newline,
                _ => Delim::Null,
            },
            reply: number("reply_ms").map(Duration::from_millis),
        })
    }

    fn to_json(&self) -> String {
        let (work, count, truncated) = match self.kind {
            ClientKind::Line => ("line", None, false),
            ClientKind::Stream => ("stream", None, false),
            ClientKind::Located => ("located", None, false),
            ClientKind::Files { count, truncated } => ("files", Some(count), truncated),
            ClientKind::Fildes => ("fildes", None, false),
        };
        serde_json::json!({ "clamd": {
            "work": work,
            "count": count,
            "truncated": truncated,
            "id": self.id,
            "delim": match self.delim {
                Delim::Newline => "n",
                Delim::Null => "z",
            },
            "reply_ms": self.reply.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
        }})
        .to_string()
    }
}

/// What a job header asks for.
#[cfg(unix)]
enum Assignment {
    Object(JobHeader),
    Client(ClientJob),
}

#[cfg(unix)]
impl Assignment {
    fn parse(arg: &[u8]) -> Result<Self, String> {
        let v: serde_json::Value =
            serde_json::from_slice(arg).map_err(|e| format!("the job header is not JSON: {e}"))?;
        match v.get("clamd") {
            Some(client) => ClientJob::read(client).map(Assignment::Client),
            None => JobHeader::read(&v).map(Assignment::Object),
        }
    }
}

/// What a front sends for one part of a job.
#[cfg(unix)]
enum Payload {
    Bytes(Vec<u8>),
    File(File),
}

#[cfg(unix)]
const PAYLOAD_BYTES: u8 = 0;
#[cfg(unix)]
const PAYLOAD_FILE: u8 = 1;

#[cfg(unix)]
fn send_bytes(mut stream: &std::os::unix::net::UnixStream, bytes: &[u8]) -> io::Result<()> {
    let mut head = vec![PAYLOAD_BYTES];
    head.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    stream.write_all(&head)?;
    stream.write_all(bytes)
}

#[cfg(unix)]
fn send_file(stream: &std::os::unix::net::UnixStream, file: &File) -> io::Result<()> {
    use std::os::fd::AsFd;
    send_fd_command(stream, &[PAYLOAD_FILE], &[file.as_fd()])
}

/// A payload held by a front: its file when it spilled, its bytes otherwise.
#[cfg(unix)]
fn send_payload(
    stream: &std::os::unix::net::UnixStream,
    payload: &StreamPayload,
) -> io::Result<()> {
    match payload {
        StreamPayload::Mem(v) => send_bytes(stream, v),
        StreamPayload::Disk(tmp, _) => send_file(stream, &tmp.reopen()?),
        StreamPayload::Passed(f, _) => send_file(stream, &rewound(f)?),
    }
}

/// The front's payloads, read unbuffered and by their exact lengths, so that a
/// descriptor is taken with the byte that carries it.
#[cfg(unix)]
type JobReader<'a> = BufReader<AncillaryReader<'a>>;

#[cfg(unix)]
fn read_payload(reader: &mut JobReader<'_>) -> io::Result<Payload> {
    let bad = |why: &str| io::Error::new(io::ErrorKind::InvalidData, why.to_string());
    let mut tag = [0u8; 1];
    reader.read_exact(&mut tag)?;
    match tag[0] {
        PAYLOAD_BYTES => {
            let mut len = [0u8; 8];
            reader.read_exact(&mut len)?;
            let len = u64::from_be_bytes(len);
            // The front holds this many: growing to them would take twice that.
            let mut bytes = Vec::new();
            bytes.try_reserve_exact(usize::try_from(len).unwrap_or(usize::MAX))?;
            (&mut *reader).take(len).read_to_end(&mut bytes)?;
            if bytes.len() as u64 != len {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            Ok(Payload::Bytes(bytes))
        }
        PAYLOAD_FILE => match reader.get_mut().take_held() {
            Passed::One(file) => Ok(Payload::File(file)),
            _ => Err(bad("the job's payload came without its file descriptor")),
        },
        _ => Err(bad("the job's payload is not framed")),
    }
}

/// `payload` as the worker scans it.
#[cfg(unix)]
fn held_of(payload: Payload, short: Option<String>) -> io::Result<Held> {
    let payload = match payload {
        Payload::Bytes(bytes) => StreamPayload::Mem(bytes),
        Payload::File(file) => {
            let len = file.metadata()?.len();
            StreamPayload::Passed(file, len)
        }
    };
    Ok(Held { payload, short })
}

#[cfg(unix)]
fn upload_json(name: Option<&str>, upload: &Upload) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "total": upload.total,
        "unread": upload.rest == Rest::Unread,
        "cut": upload.cut,
        "short": upload.held.short,
    })
}

#[cfg(unix)]
fn send_upload(
    stream: &std::os::unix::net::UnixStream,
    name: Option<&str>,
    upload: &Upload,
) -> io::Result<()> {
    send_bytes(stream, upload_json(name, upload).to_string().as_bytes())?;
    send_payload(stream, &upload.held.payload)
}

/// One upload as [`send_upload`] wrote it, and its name when it has one.
#[cfg(unix)]
fn read_upload(reader: &mut JobReader<'_>) -> io::Result<(String, Upload)> {
    let bad = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "the job's upload is not described",
        )
    };
    let Payload::Bytes(meta) = read_payload(reader)? else {
        return Err(bad());
    };
    let v: serde_json::Value = serde_json::from_slice(&meta).map_err(|_| bad())?;
    let flag = |key: &str| v.get(key).and_then(|x| x.as_bool()).unwrap_or(false);
    let text = |key: &str| v.get(key).and_then(|x| x.as_str()).map(str::to_string);
    let total = v.get("total").and_then(|x| x.as_u64()).ok_or_else(bad)?;
    let held = held_of(read_payload(reader)?, text("short"))?;
    let upload = Upload {
        held,
        total,
        rest: match flag("unread") {
            true => Rest::Unread,
            false => Rest::Read,
        },
        cut: flag("cut"),
        _ram: RamCharge::default(),
    };
    Ok((text("name").unwrap_or_default(), upload))
}

/// Send what a clamd command is made of.
#[cfg(unix)]
fn send_work(stream: &std::os::unix::net::UnixStream, work: &Work) -> io::Result<()> {
    match work {
        Work::Line(line) => send_bytes(stream, line),
        Work::Stream(u) | Work::Located(u) => send_upload(stream, None, u),
        Work::Files { files, .. } => files
            .iter()
            .try_for_each(|(name, u)| send_upload(stream, Some(name), u)),
        Work::Fildes(file) => send_file(stream, file),
        Work::Thumbnail { .. } => Err(io::Error::other("a picture is not a clamd job")),
    }
}

/// The [`Work`] of a job, as [`send_work`] wrote it.
#[cfg(unix)]
fn receive_work(kind: &ClientKind, reader: &mut JobReader<'_>) -> io::Result<Work> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "the job's payload is wrong");
    Ok(match *kind {
        ClientKind::Line => match read_payload(reader)? {
            Payload::Bytes(line) => Work::Line(line),
            Payload::File(_) => return Err(bad()),
        },
        ClientKind::Stream => Work::Stream(read_upload(reader)?.1),
        ClientKind::Located => Work::Located(read_upload(reader)?.1),
        ClientKind::Files { count, truncated } => {
            let mut files = Vec::new();
            for _ in 0..count {
                files.push(read_upload(reader)?);
            }
            Work::Files { files, truncated }
        }
        ClientKind::Fildes => match read_payload(reader)? {
            Payload::File(file) => Work::Fildes(file),
            Payload::Bytes(_) => return Err(bad()),
        },
    })
}

/// Serve one front's job on the private socket: read it, say `STARTED`, do it
/// under the job's limits, and answer.
///
/// An object's verdict is [`verdict_json`]'s, as `EXINSTREAM` gives it, except
/// that `--partial-as` is not applied: the front applies it, because what it
/// does with a partial (pass it with a note, block it) depends on what the
/// front still holds of the object. A clamd command's replies are written to
/// the client's descriptor.
#[cfg(unix)]
fn serve_job(
    stream: &std::os::unix::net::UnixStream,
    db: &Scanner,
    opts: &ScanOptions,
    allow_http_scan: bool,
    arm: &dyn Fn(),
    disarm: &dyn Fn(),
) -> io::Result<()> {
    let mut reader = BufReader::new(AncillaryReader::new(stream));
    let mut writer = stream;
    let (line, delim) = match read_command(&mut reader) {
        Ok(Some(c)) => c,
        Ok(None) => return Ok(()),
        Err(e) => {
            write_refusal(&mut writer, None, &e);
            return Err(e);
        }
    };
    let cmd = Command::parse(&line);
    let refuse = |writer: &mut &std::os::unix::net::UnixStream, reply: String| {
        write_reply(writer, None, reply.as_bytes(), delim)
    };
    if !cmd.word.eq_ignore_ascii_case(JOB_VERB) {
        return refuse(&mut writer, format!("UNKNOWN COMMAND {} ERROR", cmd.word));
    }
    let assignment = match Assignment::parse(cmd.arg) {
        Ok(a) => a,
        Err(why) => return refuse(&mut writer, json_error(&why)),
    };
    // A client's descriptor comes after the header, on a byte of its own.
    let client = match &assignment {
        Assignment::Client(_) => {
            let mut byte = [0u8; 1];
            reader.read_exact(&mut byte)?;
            match reader.get_mut().take_held() {
                Passed::One(file) => Some(file),
                _ => {
                    return refuse(
                        &mut writer,
                        json_error("the job came without its client's descriptor"),
                    );
                }
            }
        }
        Assignment::Object(_) => None,
    };
    // Nothing more comes before `STARTED`, so nothing is buffered to lose.
    let mut reader = BufReader::with_capacity(0, reader.into_inner());
    // The front may have given up on a job that waited for a worker, in which
    // case this fails and the scan is not made.
    write_reply(&mut writer, None, b"STARTED", delim)?;
    match (assignment, client) {
        (Assignment::Object(header), _) => {
            use std::os::fd::AsRawFd;
            arm();
            let (reply, held) = scan_for_front(&header, &mut reader, db, opts, stream.as_raw_fd());
            let Some(size) = header.thumbnail else {
                // Answered from here: the front closes once it has read.
                CANCEL_FD.store(-1, Ordering::Relaxed);
                let r = write_reply(&mut writer, None, reply.as_bytes(), delim);
                disarm();
                return r;
            };
            // The verdict goes first, and the drawing runs on a clock of its
            // own. From here a limit ends the worker without a line, which
            // would be read as part of the picture.
            disarm();
            let sent = write_reply(&mut writer, None, reply.as_bytes(), delim);
            CURRENT_CONN_FD.store(-1, Ordering::Relaxed);
            let picture =
                sent.map(|()| draw_in_worker(&header, size, &reply, held.as_ref(), db, opts));
            CANCEL_FD.store(-1, Ordering::Relaxed);
            thumbnail::send(stream, &picture?)
        }
        (Assignment::Client(job), Some(client)) => {
            use std::os::fd::{AsRawFd, OwnedFd};
            CURRENT_FRONT_FD.store(stream.as_raw_fd(), Ordering::Relaxed);
            let kept = client.try_clone();
            let outcome = serve_client(
                &job,
                client,
                &mut reader,
                db,
                opts,
                allow_http_scan,
                arm,
                disarm,
            );
            CURRENT_FRONT_FD.store(-1, Ordering::Relaxed);
            let unread = match outcome {
                Ok(written) => {
                    // The front's close ends the connection.
                    drop(kept);
                    let answer: &[u8] = if written.is_ok() { b"DONE" } else { b"GONE" };
                    write_reply(&mut writer, None, answer, delim)?;
                    return written;
                }
                Err(e) => e,
            };
            let answer = format!("{UNREAD} {unread}");
            if write_reply(&mut writer, None, answer.as_bytes(), delim).is_err() {
                // The front ended while it sent the work, as a stop makes it,
                // and it counted the client as this worker's to answer.
                let client = std::os::unix::net::UnixStream::from(OwnedFd::from(kept?));
                let reply = job.error("scan stopped before it finished");
                write_reply(
                    &mut Replies::new(&client, job.reply)?,
                    job.id,
                    reply.as_bytes(),
                    job.delim,
                )?;
            }
            Err(unread)
        }
        (Assignment::Client(_), None) => Ok(()),
    }
}

/// Do a clamd command for a front, writing its replies to `client`. The
/// descriptor is closed on return, so that the front's close ends the
/// connection.
///
/// `Err`: the work could not be read from the front, and nothing was written to
/// the client. `Ok(Err)`: a reply could not be written to it.
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn serve_client(
    job: &ClientJob,
    client: File,
    reader: &mut JobReader<'_>,
    db: &Scanner,
    opts: &ScanOptions,
    allow_http_scan: bool,
    arm: &dyn Fn(),
    disarm: &dyn Fn(),
) -> io::Result<io::Result<()>> {
    use std::os::fd::{AsRawFd, OwnedFd};
    // A clamd client is a Unix or a TCP socket, and this type does for both
    // what a reply needs: write, and set the write timeout.
    let client = std::os::unix::net::UnixStream::from(OwnedFd::from(client));
    // What the signal handlers answer on while the job runs.
    CURRENT_CONN_FD.store(client.as_raw_fd(), Ordering::Relaxed);
    arm();
    let done = receive_work(&job.kind, reader).map(|work| {
        let mut writer = Replies::new(&client, job.reply)?;
        let mut emit = |reply: Vec<u8>| -> io::Result<()> {
            let reply = crate::shown_line(&reply);
            crate::log_line(&reply);
            write_reply(&mut writer, job.id, &reply, job.delim)
        };
        perform(work, db, opts, allow_http_scan, &mut emit)
    });
    disarm();
    CURRENT_CONN_FD.store(-1, Ordering::Relaxed);
    done
}

/// The reply to an object's job (scanned, or why it was not), and the object,
/// when it arrived, for a picture.
#[cfg(unix)]
fn scan_for_front(
    job: &JobHeader,
    reader: &mut JobReader<'_>,
    db: &Scanner,
    opts: &ScanOptions,
    front: std::os::fd::RawFd,
) -> (String, Option<Held>) {
    let held = match read_payload(reader).and_then(|p| held_of(p, job.short.clone())) {
        Ok(h) => h,
        Err(e) => return (json_error(&format!("stream read error: {e}")), None),
    };
    if job.cancel_on_close {
        cancel_if_closed(front);
    }
    let reply = if job.picture_only {
        versioned(&serde_json::json!({}))
    } else {
        scan_reply(job, &held, db, opts)
    };
    (reply, Some(held))
}

/// The verdict line on `held` for `job`.
#[cfg(unix)]
fn scan_reply(job: &JobHeader, held: &Held, db: &Scanner, opts: &ScanOptions) -> String {
    let rest = if job.unread { Rest::Unread } else { Rest::Read };
    #[cfg(feature = "_testing-faults")]
    ask_hold_for_tests(job.name.as_deref());
    let target = job.name.as_deref().unwrap_or(UNNAMED_OBJECT);
    if job.as_exinstream {
        return exinstream_reply(db, opts, held, job.size, rest, &job.coded, target);
    }
    let named;
    let opts = match &job.name {
        Some(name) if opts.filename.is_none() => {
            let mut o = opts.clone();
            o.filename = Some(name.clone());
            named = o;
            &named
        }
        _ => opts,
    };
    match scan_coded_timed(db, opts, held, job.size, &job.coded, target) {
        Ok((report, location)) => {
            let mut report = size_counted(report, job.size, rest);
            // The front applies `--partial-as` to the one category it is told.
            crate::policy::current().decide(&mut report);
            versioned(&fields_of(&report, location, false))
        }
        Err(e) if scan_panicked(&e) => json_error(&e.to_string()),
        Err(e) => json_error(&format!("scan failed: {e}")),
    }
}

/// Why `reply`, the verdict on an object, keeps it from being drawn: a
/// detection, or a scan that did not say what it found. A partial one is drawn.
#[cfg(unix)]
fn not_drawn(reply: &str) -> Option<&'static str> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(reply) else {
        return Some("error");
    };
    match v.get("status").and_then(|s| s.as_str()) {
        Some("FOUND") => Some("infected"),
        Some("ERROR") if v.get("category").is_none() => Some("error"),
        _ => None,
    }
}

/// Exit code of a worker whose time or memory ran out while it drew: its
/// verdict had gone.
#[cfg(unix)]
const EXIT_DRAWING: libc::c_int = 94;

/// Whether the worker is drawing, for the handlers to tell its end apart.
#[cfg(unix)]
static DRAWING: AtomicBool = AtomicBool::new(false);

/// The picture of the object of `job`, whose verdict is `reply`, drawn under
/// `--max-thumbnail-secs` and `--max-thumbnail-bytes`. The timer ends this worker
/// when a reader does not stop by itself.
#[cfg(unix)]
fn draw_in_worker(
    job: &JobHeader,
    size: thumbnail::Size,
    reply: &str,
    held: Option<&Held>,
    db: &Scanner,
    opts: &ScanOptions,
) -> thumbnail::Picture {
    let Some(settings) = thumbnail::settings() else {
        return Err("disabled");
    };
    if !job.picture_only
        && let Some(why) = not_drawn(reply)
    {
        return Err(why);
    }
    // What a form or a content coding holds is not the file.
    if job.coded.form.is_some() || !job.coded.codings.is_empty() || job.coded.listed > 0 {
        return Err("unsupported");
    }
    let Some(held) = held else {
        return Err("error");
    };
    DRAWING.store(true, Ordering::Relaxed);
    let restore = lower_address_space(settings.max_bytes);
    if let Some(time) = settings.time {
        set_timer(time.saturating_add(thumbnail::GRACE));
    }
    // The scan has taken its own hold by now; `/api/v1.0/thumbnail` has none.
    #[cfg(feature = "_testing-faults")]
    {
        ask_hold_for_tests(job.name.as_deref());
        hold_for_tests();
    }
    let picture = draw_held(settings, size, held, db, opts);
    set_timer(Duration::ZERO);
    restore_address_space(restore);
    DRAWING.store(false, Ordering::Relaxed);
    picture
}

/// Let this process's address space grow by `more` at most, and say what the
/// soft limit was.
#[cfg(unix)]
fn lower_address_space(more: Option<u64>) -> Option<libc::rlimit> {
    let more = more?;
    let limit = current_address_space().unwrap_or(0).saturating_add(more);
    // SAFETY: `mem::zeroed` of an `rlimit`, two integers; `getrlimit` writes
    // that local and `setrlimit` reads one.
    unsafe {
        let mut before: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_AS as _, &mut before) != 0 {
            return None;
        }
        let mut lowered = before;
        lowered.rlim_cur = (limit as libc::rlim_t).min(before.rlim_cur);
        libc::setrlimit(libc::RLIMIT_AS as _, &lowered);
        Some(before)
    }
}

#[cfg(unix)]
fn restore_address_space(before: Option<libc::rlimit>) {
    if let Some(before) = before {
        // SAFETY: `setrlimit` reads the local `before`.
        unsafe { libc::setrlimit(libc::RLIMIT_AS as _, &before) };
    }
}

#[cfg(all(unix, feature = "thumbnail"))]
fn draw_held(
    settings: &thumbnail::Settings,
    size: thumbnail::Size,
    held: &Held,
    db: &Scanner,
    opts: &ScanOptions,
) -> thumbnail::Picture {
    use exav_render::thumbnail as render;
    thread_local! {
        // Built by the worker that draws, on its first picture: not `Send`.
        static FONTS: std::cell::RefCell<Option<render::Fonts>> =
            const { std::cell::RefCell::new(None) };
    }
    let limits = settings.limits();
    let len = held.payload.len();
    if limits.max_input_bytes.is_some_and(|max| len > max) {
        return Err("too-large");
    }
    let read;
    let data: &[u8] = match &held.payload {
        StreamPayload::Mem(bytes) => bytes,
        StreamPayload::Disk(..) => return Err("error"),
        StreamPayload::Passed(file, _) => {
            let mut bytes = Vec::new();
            if bytes
                .try_reserve_exact(usize::try_from(len).unwrap_or(usize::MAX))
                .is_err()
            {
                return Err("too-large");
            }
            if rewound(file)
                .and_then(|mut f| f.read_to_end(&mut bytes))
                .is_err()
            {
                return Err("error");
            }
            read = bytes;
            &read
        }
    };
    // The scan's passwords.
    let passwords: Vec<String> = opts
        .passwords
        .iter()
        .chain(db.passwords())
        .cloned()
        .collect();
    let size = render::Size {
        width: size.width,
        height: size.height,
    };
    FONTS.with_borrow_mut(|fonts| {
        if fonts.is_none() {
            match render::Fonts::load(&settings.fonts, &limits) {
                Ok(loaded) => *fonts = Some(loaded),
                Err(e) => {
                    eprintln!("exav: thumbnail: the fonts could not be read: {e}");
                    return Err("failed");
                }
            }
        }
        let fonts = fonts.as_mut().ok_or("failed")?;
        render::render(data, size, &limits, fonts, &passwords)
            .map(|t| thumbnail::Drawn {
                png: t.png,
                width: t.width,
                height: t.height,
                gaps: t.gaps,
            })
            .map_err(render::Reason::name)
    })
}

#[cfg(all(unix, not(feature = "thumbnail")))]
fn draw_held(
    _settings: &thumbnail::Settings,
    _size: thumbnail::Size,
    _held: &Held,
    _db: &Scanner,
    _opts: &ScanOptions,
) -> thumbnail::Picture {
    Err("disabled")
}

/// The picture a worker sends after the verdict record on `stream`, of which
/// `worker` is the reader. Waits past `--max-thumbnail-secs` by twice the grace,
/// and no longer than `client` stays.
#[cfg(unix)]
fn receive_picture(
    stream: &std::os::unix::net::UnixStream,
    worker: &mut BufReader<&std::os::unix::net::UnixStream>,
    client: Option<std::os::fd::RawFd>,
) -> thumbnail::Picture {
    use std::os::fd::AsRawFd;

    let settings = thumbnail::settings();
    let time = settings.and_then(|s| s.time);
    let wait = time.map(|t| t.saturating_add(thumbnail::GRACE * 2));
    let from = Instant::now();
    if worker.buffer().is_empty()
        && let Some(client) = client
    {
        match await_worker(stream.as_raw_fd(), client, wait) {
            None => {}
            Some(NotStarted::NoWorker) => return Err("timeout"),
            Some(_) => return Err("failed"),
        }
    }
    let _ = stream.set_read_timeout(wait);
    match thumbnail::receive(worker, settings.and_then(|s| s.max_edge)) {
        Ok(picture) => picture,
        // A worker its timer ended says nothing.
        Err(_) if time.is_some_and(|t| from.elapsed() >= t) => Err("timeout"),
        Err(_) => Err("failed"),
    }
}

/// The reply `EXINSTREAM` would give for a received object of `size` bytes,
/// decoded as well when `coded` says it is in a content coding.
#[cfg(any(unix, feature = "http-listen"))]
fn exinstream_reply(
    db: &Scanner,
    opts: &ScanOptions,
    held: &Held,
    size: u64,
    rest: Rest,
    coded: &Coded,
    target: &str,
) -> String {
    match scan_coded_timed(db, opts, held, size, coded, target) {
        Ok((report, location)) => verdict_json(&size_counted(report, size, rest), location),
        Err(e) => json_error(&format!("scan error: {e}")),
    }
}

/// Seconds the next scan of this process is held for, which
/// [`ask_hold_for_tests`] sets and [`contained`] spends.
#[cfg(all(unix, feature = "_testing-faults"))]
static HOLD_SECS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Hold a job's scan a while, so that a test can act on a worker that is busy:
/// an object whose name has `__exav_hold_<secs>__` in it waits that many
/// seconds, inside the scan, where it counts as running. The wait ends early
/// the way a scan's does, by the per-job alarm. Never in a shipped build.
#[cfg(all(unix, feature = "_testing-faults"))]
fn ask_hold_for_tests(name: Option<&str>) {
    const MARKER: &str = "__exav_hold_";
    let secs = name
        .and_then(|n| n.split_once(MARKER))
        .map(|(_, rest)| {
            rest.chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
                .parse()
                .unwrap_or(0)
        })
        .unwrap_or(0);
    HOLD_SECS.store(secs, Ordering::Relaxed);
}

/// The hold [`ask_hold_for_tests`] asked for, taken once.
#[cfg(all(unix, feature = "_testing-faults"))]
fn hold_for_tests() {
    let secs = HOLD_SECS.swap(0, Ordering::Relaxed);
    let until = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// How a front's job ended, for the front to turn into its own answer.
#[cfg(all(unix, feature = "icap"))]
#[derive(Debug, PartialEq)]
pub(crate) enum JobAnswer {
    Clean,
    /// The signature that matched, and the member it is in when it is in one.
    Found(String, Option<String>),
    /// The object was not fully examined: the category and the reason.
    Partial {
        tag: &'static str,
        reason: String,
    },
    /// The worker did not answer the scan: it died, was stopped, or aborted.
    Error(String),
}

/// No worker took the job within the time the front allows.
#[cfg(all(unix, any(feature = "icap", feature = "http-listen")))]
#[derive(Debug, PartialEq)]
pub(crate) struct NoWorker;

/// An object for a worker to scan.
#[cfg(all(unix, feature = "icap"))]
pub(crate) struct Job<'a> {
    pub name: Option<&'a str>,
    pub size: u64,
    pub rest: Rest,
    /// What the front holds of the object, in memory or in a spill file.
    pub held: &'a Held,
    /// The content coding the object's HTTP message says it is in.
    pub coded: &'a Coded,
}

/// Why a front's job did not start.
#[cfg(unix)]
enum NotStarted {
    /// No worker took it in the time allowed.
    NoWorker,
    /// The client being watched closed its connection while the job waited.
    Left,
    /// The workers cannot be reached.
    Unreachable(io::Error),
    /// A worker said this where `STARTED` was due.
    Said(Vec<u8>),
    /// The worker went before it said anything.
    Lost(io::Error),
    /// The worker went while the object was sent to it.
    Gone(io::Error),
}

/// Have a worker take the object job `header` describes, and send it `held`:
/// the connection it comes back with gives the job's answer, and nothing of
/// `held` is used up.
#[cfg(unix)]
fn start_object_job(
    socket: &Path,
    header: &JobHeader,
    held: &Held,
    queue: Option<Duration>,
    client: Option<std::os::fd::RawFd>,
) -> Result<std::os::unix::net::UnixStream, NotStarted> {
    let stream = hand_over(socket, &header.to_json(), None, queue, client)?;
    send_payload(&stream, &held.payload).map_err(NotStarted::Gone)?;
    Ok(stream)
}

/// Wait until the worker on `worker` says something, `queue` at most. `None`
/// when it has, else why the wait ended: `client` left, or the time is up.
///
/// A client has left when its connection is reset or, on a Unix socket,
/// closed. The end of its input alone is not that: it may have shut down its
/// sending side and still wait for the answer.
#[cfg(unix)]
fn await_worker(
    worker: std::os::fd::RawFd,
    client: std::os::fd::RawFd,
    queue: Option<Duration>,
) -> Option<NotStarted> {
    let end = queue.and_then(|q| Instant::now().checked_add(q));
    let watch = |fd, events| libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    // Nothing is asked of the client's descriptor: `poll` reports a hangup and
    // an error all the same.
    let mut fds = [watch(worker, libc::POLLIN), watch(client, 0)];
    loop {
        let left = match end {
            None => -1,
            Some(end) => {
                let left = end.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Some(NotStarted::NoWorker);
                }
                libc::c_int::try_from(left.as_millis().max(1)).unwrap_or(libc::c_int::MAX)
            }
        };
        // SAFETY: `fds` is two valid `pollfd` for the duration of the call.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, left) };
        // A failed poll leaves the wait to the read that follows.
        if n < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return None;
        }
        if n <= 0 {
            continue;
        }
        if fds[0].revents != 0 {
            return None;
        }
        if fds[1].revents != 0 {
            return Some(NotStarted::Left);
        }
    }
}

/// Connect to the pool's private socket. macOS refuses a connection to a full
/// backlog where Linux waits, so a refusal is retried for as long as the job
/// may wait.
#[cfg(unix)]
fn connect_workers(
    socket: &Path,
    queue: Option<Duration>,
) -> io::Result<std::os::unix::net::UnixStream> {
    let from = Instant::now();
    loop {
        match std::os::unix::net::UnixStream::connect(socket) {
            Err(e)
                if e.kind() == io::ErrorKind::ConnectionRefused
                    && queue.is_none_or(|q| from.elapsed() < q) =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            other => return other,
        }
    }
}

/// Give a worker the job `header` describes, with the client's descriptor when
/// there is one, and wait for its `STARTED`: the connection it comes back with
/// takes the payloads and gives the answer.
///
/// `queue` is how long to wait for a worker to take the job, `None` for as
/// long as it takes. What follows is the job's time, which the worker's limits
/// bound.
#[cfg(unix)]
fn hand_over(
    socket: &Path,
    header: &str,
    client: Option<std::os::fd::BorrowedFd<'_>>,
    queue: Option<Duration>,
    watch: Option<std::os::fd::RawFd>,
) -> Result<std::os::unix::net::UnixStream, NotStarted> {
    let _waiting = crate::metrics::Waiting::start();
    let stream = connect_workers(socket, queue).map_err(NotStarted::Unreachable)?;
    let timeouts = |wait: Option<Duration>| {
        let _ = stream.set_read_timeout(wait);
        let _ = stream.set_write_timeout(wait);
    };
    timeouts(queue);
    let sent = (&stream)
        .write_all(format!("z{JOB_VERB} {header}\0").as_bytes())
        .and_then(|()| match client {
            Some(fd) => send_fd_command(&stream, &[PAYLOAD_FILE], &[fd]),
            None => Ok(()),
        });
    if let Some(watched) = watch.filter(|_| sent.is_ok()) {
        use std::os::fd::AsRawFd;
        if let Some(why) = await_worker(stream.as_raw_fd(), watched, queue) {
            return Err(why);
        }
    }
    let started = sent.and_then(|()| read_record(&mut BufReader::new(&stream)));
    match started {
        Ok(record) if record == b"STARTED" => {
            timeouts(None);
            Ok(stream)
        }
        // A worker that aborts or is stopped says so where `STARTED` was due.
        Ok(record) => Err(NotStarted::Said(record)),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            Err(NotStarted::NoWorker)
        }
        Err(e) => Err(NotStarted::Lost(e)),
    }
}

/// Have a worker do `job`, a clamd command made of `work`, writing its replies
/// to `client`. `queue` is how long to wait for one to take it, `None` for as
/// long as it takes. `started` is called once the worker has it, which is when
/// the replies stop being this process's to write.
#[cfg(unix)]
fn run_client(
    socket: &Path,
    job: &ClientJob,
    client: std::os::fd::BorrowedFd<'_>,
    work: &Work,
    queue: Option<Duration>,
    started: &dyn Fn(),
) -> Handed {
    let nothing = |why: &str| Handed::NoWorker(job.error(why));
    let stream = match hand_over(socket, &job.to_json(), Some(client), queue, None) {
        Ok(s) => s,
        Err(NotStarted::Unreachable(e)) => {
            return nothing(&format!("cannot reach the scan workers: {e}"));
        }
        // The request was read whole, so the connection is good for the next
        // one. The job left behind is dropped by the worker that takes it,
        // whose `STARTED` finds nobody.
        Err(NotStarted::NoWorker) => {
            crate::metrics::refuse_clamd();
            let secs = queue.unwrap_or_default().as_secs();
            eprintln!(
                "exav: clamd: command refused: no scan worker was free within ?queue-secs={secs}"
            );
            return Handed::Busy(job.error(&format!(
                "no scan worker was free within ?queue-secs={secs}"
            )));
        }
        Err(_) => return nothing("the scan worker did not start"),
    };
    started();
    let sent = send_work(&stream, work);
    if sent.is_err() {
        // What the worker still waits for does not come.
        let _ = stream.shutdown(std::net::Shutdown::Write);
    }
    // Anything but `DONE` closes the connection. A worker that ended without a
    // word (killed by the OOM killer) told the client nothing either, and a
    // connection closed after some replies, or none, can read as clean.
    match read_record(&mut BufReader::new(&stream)) {
        Ok(record) if record == b"DONE" => Handed::Done,
        Ok(record) if record == b"GONE" => Handed::Gone,
        answer => {
            let why = match (sent, answer) {
                (Err(e), _) => format!("the scan job could not be sent: {e}"),
                (_, Ok(said)) => String::from_utf8_lossy(&said).into_owned(),
                (_, Err(_)) => "the scan worker ended before it answered".to_string(),
            };
            eprintln!("exav: clamd: a command got no answer from its worker: {why}");
            nothing(&why)
        }
    }
}

/// Have a worker scan `upload` (with `scan`) and draw it, for a clamd command
/// of the client at `client`. The reply is composed here, so that a worker lost
/// while it draws costs the picture and not the verdict.
#[cfg(unix)]
fn picture_for_client(
    socket: &Path,
    upload: &Upload,
    size: thumbnail::Size,
    scan: bool,
    client: std::os::fd::RawFd,
    queue: Option<Duration>,
) -> Handed {
    use std::os::fd::AsRawFd;

    let header = JobHeader {
        name: Some("stream".to_string()),
        size: upload.total,
        unread: upload.rest == Rest::Unread,
        short: upload.held.short.clone(),
        coded: Coded::default(),
        as_exinstream: true,
        cancel_on_close: true,
        thumbnail: Some(size),
        picture_only: !scan,
    };
    let answer = |line: Option<&str>, picture: &thumbnail::Picture| {
        Handed::Reply(thumbnail::answer(line.filter(|_| scan), picture))
    };
    let stream = match start_object_job(socket, &header, &upload.held, queue, Some(client)) {
        Ok(s) => s,
        Err(NotStarted::NoWorker) => {
            crate::metrics::refuse_clamd();
            let secs = queue.unwrap_or_default().as_secs();
            let why = format!("no scan worker was free within ?queue-secs={secs}");
            eprintln!("exav: clamd: command refused: {why}");
            return Handed::Busy(json_error(&why));
        }
        Err(NotStarted::Left) => return Handed::Gone,
        Err(NotStarted::Said(record)) => return answer(Some(&line_of(&record)), &Err("error")),
        Err(NotStarted::Unreachable(e)) => {
            return Handed::NoWorker(json_error(&format!("cannot reach the scan workers: {e}")));
        }
        Err(NotStarted::Lost(e) | NotStarted::Gone(e)) => {
            return Handed::NoWorker(json_error(&format!("the scan worker went away: {e}")));
        }
    };
    // Closing `stream` while the worker works stops it.
    if await_worker(stream.as_raw_fd(), client, None).is_some() {
        return Handed::Gone;
    }
    let mut worker = BufReader::new(&stream);
    match read_record(&mut worker) {
        Ok(record) => {
            let picture = receive_picture(&stream, &mut worker, Some(client));
            answer(Some(&line_of(&record)), &picture)
        }
        Err(e) => {
            eprintln!("exav: clamd: a command got no answer from its worker: {e}");
            Handed::NoWorker(json_error(&format!(
                "the scan worker ended before it answered: {e}"
            )))
        }
    }
}

/// A worker's record as the line of JSON it stands for: the three lines its
/// signal handlers write are not JSON.
#[cfg(unix)]
fn line_of(record: &[u8]) -> String {
    // The handlers write their line with its terminator, which the record
    // does not have.
    let framed = |reply: &[u8]| reply.strip_suffix(&[0]) == Some(record);
    if framed(TIMEOUT_REPLY) {
        let reason = "scan exceeded --max-scan-secs".to_string();
        let report = ScanReport::new(Verdict::LimitsExceeded { reason }, Vec::new());
        return verdict_json(&report, None);
    }
    if framed(ABORT_REPLY) {
        return json_error("scan aborted (out of memory)");
    }
    if framed(STOPPED_REPLY) {
        return json_error("scan stopped before it finished");
    }
    String::from_utf8_lossy(record).into_owned()
}

/// Hand `job` to a worker and wait for its verdict.
///
/// `queue` is how long to wait for a worker to take the job: past it the
/// job is given up and [`NoWorker`] returned. `None` waits for as long as it
/// takes. The scan itself is bounded by the worker's limits and not by this,
/// and a worker that is killed or stops answers as an [`JobAnswer::Error`]:
/// an object nobody examined is never one that passes.
#[cfg(all(unix, feature = "icap"))]
pub(crate) fn run_job(
    socket: &Path,
    job: &Job<'_>,
    queue: Option<Duration>,
) -> Result<JobAnswer, NoWorker> {
    let header = JobHeader {
        name: job.name.map(str::to_string),
        size: job.size,
        unread: job.rest == Rest::Unread,
        short: job.held.short.clone(),
        coded: job.coded.clone(),
        as_exinstream: false,
        cancel_on_close: false,
        thumbnail: None,
        picture_only: false,
    };
    let stream = match start_object_job(socket, &header, job.held, queue, None) {
        Ok(s) => s,
        // No client is watched, so none leaves.
        Err(NotStarted::NoWorker | NotStarted::Left) => return Err(NoWorker),
        Err(NotStarted::Unreachable(e)) => {
            return Ok(JobAnswer::Error(format!(
                "cannot reach the scan workers: {e}"
            )));
        }
        Err(NotStarted::Said(said)) => return Ok(answer_of(&said)),
        Err(NotStarted::Lost(e)) => return Ok(lost(&e)),
        Err(NotStarted::Gone(e)) => {
            return Ok(JobAnswer::Error(format!("the scan worker went away: {e}")));
        }
    };
    Ok(match read_record(&mut BufReader::new(&stream)) {
        Ok(record) => answer_of(&record),
        Err(e) => lost(&e),
    })
}

/// The answer for a worker that ended before it answered.
#[cfg(all(unix, feature = "icap"))]
fn lost(e: &io::Error) -> JobAnswer {
    JobAnswer::Error(if e.kind() == io::ErrorKind::UnexpectedEof {
        "the scan worker ended before it answered".to_string()
    } else {
        format!("the scan worker stopped answering: {e}")
    })
}

/// One NUL-terminated record from a worker.
#[cfg(unix)]
fn read_record<R: Read>(reader: &mut BufReader<R>) -> io::Result<Vec<u8>> {
    use std::io::BufRead;
    let mut record = Vec::new();
    // A worker's line is bounded; one that is not is not a worker's.
    let mut limited = reader.take(MAX_COMMAND as u64);
    limited.read_until(0, &mut record)?;
    match record.pop() {
        Some(0) => Ok(record),
        _ => Err(io::ErrorKind::UnexpectedEof.into()),
    }
}

/// The verdict a worker wrote, as the front's answer.
///
/// The three lines the worker's signal handlers write ([`TIMEOUT_REPLY`],
/// [`ABORT_REPLY`], [`STOPPED_REPLY`]) are not JSON: a scan out of time is a
/// limit, as for every other surface, and the other two are a scan that did
/// not finish.
#[cfg(all(unix, feature = "icap"))]
fn answer_of(record: &[u8]) -> JobAnswer {
    let text = String::from_utf8_lossy(record);
    // The handlers write their line with its terminator, which the record
    // does not have.
    let framed = |reply: &[u8]| reply.strip_suffix(&[0]) == Some(record);
    if framed(TIMEOUT_REPLY) {
        return JobAnswer::Partial {
            tag: "LIMITS-EXCEEDED",
            reason: "scan exceeded --max-scan-secs".to_string(),
        };
    }
    if framed(ABORT_REPLY) {
        return JobAnswer::Error("scan aborted (out of memory)".to_string());
    }
    if framed(STOPPED_REPLY) {
        return JobAnswer::Error("scan stopped before it finished".to_string());
    }
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return JobAnswer::Error(format!(
            "unreadable answer from the scan worker: {}",
            text.chars().take(200).collect::<String>()
        ));
    };
    let field = |key: &str| v.get(key).and_then(|x| x.as_str());
    let tag = field("category").and_then(|c| {
        ["LIMITS-EXCEEDED", "UNSCANNABLE", "PASSWORD-PROTECTED"]
            .into_iter()
            .find(|known| *known == c)
    });
    match (field("status"), tag) {
        (Some("OK"), _) => JobAnswer::Clean,
        (Some("FOUND"), _) => JobAnswer::Found(
            field("signature")
                .unwrap_or("unnamed signature")
                .to_string(),
            field("location").map(str::to_string),
        ),
        (Some("PARTIAL" | "ERROR"), Some(tag)) => JobAnswer::Partial {
            tag,
            reason: field("reason").unwrap_or_default().to_string(),
        },
        (Some("ERROR"), None) if field("category").is_none() => {
            JobAnswer::Error(field("reason").unwrap_or("scan failed").to_string())
        }
        _ => JobAnswer::Error(format!(
            "unreadable answer from the scan worker: {}",
            text.chars().take(200).collect::<String>()
        )),
    }
}

/// Decode a reaped child's wait-status into a human-readable cause, so the
/// operator can see *why* it died (timeout / OOM / CPU / recycle). `what` names
/// the child; `retired` says it belonged to a generation a reload replaced.
#[cfg(unix)]
fn log_child_exit(pid: libc::pid_t, status: libc::c_int, what: &str, retired: bool) {
    let cause = if libc::WIFEXITED(status) {
        match libc::WEXITSTATUS(status) {
            EXIT_TIMEOUT => "scan wall-clock timeout".to_string(),
            EXIT_CPU => "scan CPU-time limit".to_string(),
            EXIT_ABORTED => "aborted mid-scan (reported to the client)".to_string(),
            EXIT_STOPPED => "stopped".to_string(),
            EXIT_CANCELLED => "scan cancelled: its client left".to_string(),
            EXIT_DRAWING => "stopped while drawing a thumbnail".to_string(),
            0 if retired => "retired after a reload".to_string(),
            0 => "recycled (job limit / clean exit)".to_string(),
            code => format!("exit code {code}"),
        }
    } else if libc::WIFSIGNALED(status) {
        match libc::WTERMSIG(status) {
            // RLIMIT_AS fails an allocation (SIGABRT below); SIGKILL comes from
            // the system OOM killer, a hard RLIMIT_CPU or an operator.
            libc::SIGKILL => "killed by SIGKILL (system OOM killer or operator)".to_string(),
            libc::SIGXCPU => "CPU-time limit (RLIMIT_CPU)".to_string(),
            libc::SIGABRT => "aborted (allocation failure under RLIMIT_AS)".to_string(),
            sig => format!("signal {sig}"),
        }
    } else {
        "unknown".to_string()
    };
    eprintln!("exav: {what} {pid} exited: {cause}");
}

/// Command terminator, mirrored from the request onto the reply.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Delim {
    Newline,
    Null,
}

impl Delim {
    pub(crate) fn byte(self) -> u8 {
        match self {
            Delim::Newline => b'\n',
            Delim::Null => b'\0',
        }
    }
}

/// Read one command. Returns `None` at clean end-of-connection. The leading
/// `z`/`n` prefix (if any) selects the terminator; a bare command is treated as
/// legacy newline-terminated.
///
/// The line is bytes: on Unix a path is bytes and a client names one that is not
/// UTF-8 as it is on disk. Elsewhere a path is text, and a line that is not
/// UTF-8 is refused.
pub(crate) fn read_command<R: Read>(r: &mut BufReader<R>) -> io::Result<Option<(Vec<u8>, Delim)>> {
    let mut first = [0u8; 1];
    if read_full(r, &mut first)? == 0 {
        return Ok(None);
    }
    let (delim, mut buf) = match first[0] {
        b'z' => (Delim::Null, Vec::new()),
        b'n' => (Delim::Newline, Vec::new()),
        // Legacy: the byte is part of the command itself.
        other => (Delim::Newline, vec![other]),
    };
    read_until(r, delim, &mut buf)?;
    // Strip the terminator and any trailing CR.
    if buf.last() == Some(&delim.byte()) {
        buf.pop();
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    #[cfg(not(unix))]
    if std::str::from_utf8(&buf).is_err() {
        return Err(CommandRefused::error("command is not valid UTF-8", delim));
    }
    Ok(Some((buf, delim)))
}

/// A command line split into its verb and its argument.
pub(crate) struct Command<'a> {
    /// The verb. It is ASCII; a line whose verb is not reads as an unknown one.
    pub word: std::borrow::Cow<'a, str>,
    /// What follows the verb, without the blanks around it. The path of a scan
    /// verb, as bytes.
    pub arg: &'a [u8],
}

impl<'a> Command<'a> {
    pub(crate) fn parse(line: &'a [u8]) -> Self {
        let line = line.trim_ascii();
        let end = line
            .iter()
            .position(u8::is_ascii_whitespace)
            .unwrap_or(line.len());
        Self {
            word: String::from_utf8_lossy(&line[..end]),
            arg: line[end..].trim_ascii(),
        }
    }

    /// The argument as text: what a verb that takes no path reads, and shows.
    fn text(&self) -> std::borrow::Cow<'a, str> {
        String::from_utf8_lossy(self.arg)
    }
}

/// The path a scan verb names.
#[cfg(unix)]
fn path_of(arg: &[u8]) -> &Path {
    use std::os::unix::ffi::OsStrExt;
    Path::new(std::ffi::OsStr::from_bytes(arg))
}

/// The path a scan verb names. [`read_command`] has checked it is UTF-8.
#[cfg(not(unix))]
fn path_of(arg: &[u8]) -> &Path {
    Path::new(std::str::from_utf8(arg).unwrap_or_default())
}

/// A reply about `path`: the path as bytes, then `rest`, which starts at the
/// colon (`: OK`).
fn named(path: &Path, rest: &str) -> Vec<u8> {
    let mut line = path_bytes(path).into_owned();
    line.extend_from_slice(rest.as_bytes());
    line
}

/// What reading a command fails with when the command itself is what the
/// listener will not take: the client is told why, in the reply's own framing,
/// before the connection ends.
#[derive(Debug)]
pub(crate) struct CommandRefused {
    reason: &'static str,
    delim: Delim,
}

impl CommandRefused {
    fn error(reason: &'static str, delim: Delim) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, Self { reason, delim })
    }

    /// The refusal inside `e`, if that is what it is.
    fn of(e: &io::Error) -> Option<&Self> {
        e.get_ref().and_then(|inner| inner.downcast_ref::<Self>())
    }
}

impl std::fmt::Display for CommandRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason)
    }
}

impl std::error::Error for CommandRefused {}

/// Read exactly `buf.len()` bytes, or fewer only at EOF. Returns bytes read.
fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match read_through_signals(r, &mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

/// Append bytes up to and including `delim` (or EOF) to `buf`, bounded to
/// [`MAX_COMMAND`] bytes so a client that never sends a terminator can't make
/// the daemon buffer unbounded memory (the standard `read_until` is unbounded).
///
/// The bound is on the line without its terminator, wherever the terminator
/// falls in a read: `MAX_COMMAND` bytes and a terminator are accepted, one more
/// byte is refused.
fn read_until<R: Read>(r: &mut BufReader<R>, delim: Delim, buf: &mut Vec<u8>) -> io::Result<()> {
    use std::io::BufRead;
    loop {
        let available = match r.fill_buf() {
            // As in `read_through_signals`.
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            available => available?,
        };
        if available.is_empty() {
            return Ok(()); // EOF
        }
        if let Some(pos) = available.iter().position(|&b| b == delim.byte()) {
            if buf.len() + pos > MAX_COMMAND {
                return Err(CommandRefused::error("command line exceeds limit", delim));
            }
            buf.extend_from_slice(&available[..=pos]);
            r.consume(pos + 1);
            return Ok(());
        }
        buf.extend_from_slice(available);
        let n = available.len();
        r.consume(n);
        if buf.len() > MAX_COMMAND {
            return Err(CommandRefused::error("command line exceeds limit", delim));
        }
    }
}

/// Serve one connection. `arm`/`disarm` bracket the execution of each command
/// with the prefork per-job wall-clock timer (a no-op in the thread model): the
/// timer is re-armed *per command* rather than once per connection, so a long
/// `IDSESSION` batch of quick scans isn't killed by a single budget spanning the
/// whole session, and idle time between commands isn't charged to a scan.
///
/// `reads` bound each read and each command, from its first byte to the end of
/// its data ([`Reads`]). A client past the second is told so and disconnected.
///
/// A reply write that fails with the socket's write timeout (set by the
/// caller, `?idle-secs=`), or that finds the reply's time
/// (`reads.reply`) spent, ends the connection with a [`ClientNotReading`] error,
/// which the caller logs.
///
/// A connection past `reads.session` reads no new command and ends with `Ok`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_conn<R, W>(
    rd: R,
    writer: W,
    db: &Scanner,
    opts: &ScanOptions,
    arm: &dyn Fn(),
    disarm: &dyn Fn(),
    reload: &dyn Fn(),
    shutdown: &dyn Fn() -> bool,
    allow_http_scan: bool,
    reads: Reads,
) -> io::Result<()>
where
    R: Read + FdSource + SetReadTimeout,
    W: Write + SetWriteTimeout,
{
    serve_conn(
        rd,
        writer,
        db,
        opts,
        arm,
        disarm,
        reload,
        shutdown,
        allow_http_scan,
        reads,
        None,
    )
}

/// [`handle_conn`] with the scans done by `hand` when there is one.
#[allow(clippy::too_many_arguments)]
fn serve_conn<R, W>(
    rd: R,
    writer: W,
    db: &Scanner,
    opts: &ScanOptions,
    arm: &dyn Fn(),
    disarm: &dyn Fn(),
    reload: &dyn Fn(),
    shutdown: &dyn Fn() -> bool,
    allow_http_scan: bool,
    reads: Reads,
    hand: Option<&Hand<'_>>,
) -> io::Result<()>
where
    R: Read + FdSource + SetReadTimeout,
    W: Write + SetWriteTimeout,
{
    // The wait of a read with no command limit to cut it.
    rd.set_read_timeout(reads.idle)?;
    let clock = ReadClock::new(reads.command, reads.idle).lasting(reads.session);
    let mut reader = BufReader::new(Clocked::new(rd, &clock));
    let mut writer = Replies::new(writer, reads.reply)?;
    let r = converse(
        &mut reader,
        &clock,
        &mut writer,
        db,
        opts,
        arm,
        disarm,
        reload,
        shutdown,
        allow_http_scan,
        hand,
    );
    if let Err(e) = &r
        && is_too_slow(e)
    {
        // clamd's words and framing for the same event, so a client that reads
        // its replies reads this one the same way.
        writer.start_reply();
        let _ = writer.write_all(b"COMMAND READ TIMED OUT\n");
        let _ = writer.flush();
    }
    match r {
        // The lifetime ended the wait for a command: a connection that ends as
        // any other does.
        Err(e) if is_session_over(&e) => Ok(()),
        r => r,
    }
}

/// Tell the client why its command was refused ([`CommandRefused`]), as the
/// reply to the command it would have been, and hand `e` back for the caller to
/// end the connection with. Any other error is returned as it came.
fn answer_refusal<W: Write + SetWriteTimeout>(
    writer: &mut Replies<W>,
    id: Option<u64>,
    e: io::Error,
) -> io::Error {
    writer.start_reply();
    write_refusal(writer, id, &e);
    e
}

/// The line for a command that [`read_command`] refused ([`CommandRefused`]),
/// written to `w` as the reply to it. Nothing is written for any other error.
pub(crate) fn write_refusal<W: Write>(w: &mut W, id: Option<u64>, e: &io::Error) {
    if let Some(refusal) = CommandRefused::of(e) {
        let reply = format!("{} ERROR", refusal.reason);
        let _ = write_reply(w, id, reply.as_bytes(), refusal.delim);
    }
}

/// The commands of one connection, under `clock`.
#[allow(clippy::too_many_arguments)]
fn converse<R, W>(
    reader: &mut BufReader<Clocked<'_, R>>,
    clock: &ReadClock,
    writer: &mut Replies<W>,
    db: &Scanner,
    opts: &ScanOptions,
    arm: &dyn Fn(),
    disarm: &dyn Fn(),
    reload: &dyn Fn(),
    shutdown: &dyn Fn() -> bool,
    allow_http_scan: bool,
    hand: Option<&Hand<'_>>,
) -> io::Result<()>
where
    R: Read + FdSource + SetReadTimeout,
    W: Write + SetWriteTimeout,
{
    let (line, delim) = match read_command(reader) {
        Ok(Some(c)) => c,
        Ok(None) => return Ok(()),
        Err(e) => return Err(answer_refusal(writer, None, e)),
    };
    let cmd = Command::parse(&line);

    // IDSESSION/SESSION keep the connection open for many commands until END.
    // IDSESSION tags each reply with a sequence id (the modern, client-preferred
    // form); the legacy SESSION does not. Every other command is handled once and
    // the connection is then closed: clamd's single-command-per-connection
    // semantics, which clients rely on to know the reply is complete.
    let idsession = cmd.word.eq_ignore_ascii_case("IDSESSION");
    if idsession || cmd.word.eq_ignore_ascii_case("SESSION") {
        let mut id = 0u64;
        loop {
            // Past the connection's lifetime no command is read, buffered or not.
            if clock.lifetime_over() {
                return Ok(());
            }
            // Each command of a session has its own time, which runs from its
            // first byte: the wait for that byte is the socket's timeout, or
            // what is left of the connection's lifetime.
            clock.restart(!reader.buffer().is_empty());
            let (line, delim) = match read_command(reader) {
                Ok(Some(c)) => c,
                Ok(None) => return Ok(()),
                Err(e) => return Err(answer_refusal(writer, idsession.then_some(id + 1), e)),
            };
            let cmd = Command::parse(&line);
            if cmd.word.eq_ignore_ascii_case("END") {
                return Ok(());
            }
            if cmd.word.is_empty() {
                continue;
            }
            id += 1;
            writer.start_reply();
            arm();
            let r = run_command(
                &cmd,
                reader,
                writer,
                delim,
                idsession.then_some(id),
                db,
                opts,
                reload,
                shutdown,
                allow_http_scan,
                hand,
            );
            disarm();
            // A stream that ran out of time, or was left unread, was answered,
            // and what is left of it on the wire is not a command.
            if r? == Rest::Unread || clock.fired() {
                return Ok(());
            }
        }
    }

    if cmd.word.is_empty() || cmd.word.eq_ignore_ascii_case("END") {
        return Ok(());
    }
    writer.start_reply();
    arm();
    let r = run_command(
        &cmd,
        reader,
        writer,
        delim,
        None,
        db,
        opts,
        reload,
        shutdown,
        allow_http_scan,
        hand,
    );
    disarm();
    r.map(|_| ())
}

/// A payload received from a client, and what receiving it said of it.
pub(crate) struct Upload {
    held: Held,
    /// The stream's size, as far as it was counted.
    total: u64,
    rest: Rest,
    /// Its terminator never came.
    cut: bool,
    _ram: RamCharge,
}

/// What is left of a command once everything it needs from its client is here.
/// It takes a scan: [`perform`] does it, in this process or in a pool worker.
pub(crate) enum Work {
    /// A verb whose command line is all of it.
    Line(Vec<u8>),
    /// `INSTREAM`.
    Stream(Upload),
    /// `EXINSTREAM`.
    Located(Upload),
    /// `EXINSTREAM MULTI`.
    Files {
        files: Vec<(String, Upload)>,
        truncated: bool,
    },
    /// `FILDES`.
    Fildes(File),
    /// `EXINSTREAM THUMBNAIL=…`, and `EXTHUMBNAIL` without `scan`.
    Thumbnail {
        upload: Upload,
        size: thumbnail::Size,
        scan: bool,
    },
}

/// A command as far as its client is concerned.
enum Received {
    /// Answered by what was received, with no scan.
    Reply(String, Rest),
    Work(Work, Rest),
}

/// How [`Work`] handed to another process ended.
pub(crate) enum Handed {
    /// Its replies are written.
    Done,
    /// The connection is no use any more: nothing more is read from it.
    Gone,
    /// No worker did it to the end, and none said so to the client: the reply
    /// that does. The connection is then closed.
    NoWorker(String),
    /// No worker was free in time: the reply that says so. The connection is
    /// as good as before.
    Busy(String),
    /// The reply this process composed from a worker's answer, for it to
    /// write.
    Reply(String),
}

/// Who does a command's [`Work`] instead of this process: the pool's clamd
/// front has a worker do it.
pub(crate) type Hand<'a> = dyn Fn(Work, Option<u64>, Delim) -> Handed + 'a;

/// Do `work`, giving each reply line to `emit` as it is ready.
fn perform(
    work: Work,
    db: &Scanner,
    opts: &ScanOptions,
    allow_http_scan: bool,
    emit: Emit<'_>,
) -> io::Result<()> {
    let reply = match work {
        Work::Line(line) => {
            let cmd = Command::parse(&line);
            for reply in dispatch(&cmd, db, opts, allow_http_scan, emit)? {
                emit(reply.into_bytes())?;
            }
            return Ok(());
        }
        Work::Stream(upload) => answer_stream(db, opts, &upload),
        Work::Located(upload) => answer_exstream(db, opts, &upload),
        Work::Files { files, truncated } => answer_files(db, opts, files, truncated),
        Work::Fildes(file) => answer_fildes(db, opts, file),
        // Scanned here, so there is no worker to draw in.
        Work::Thumbnail { upload, scan, .. } => {
            let line = scan.then(|| answer_exstream(db, opts, &upload));
            thumbnail::answer(line.as_deref(), &Err("disabled"))
        }
    };
    emit(reply.into_bytes())
}

/// Execute one command and write its reply line(s), and say what it left of
/// its request. What its client sends is read here; the scan is [`perform`]'s,
/// which `hand` may have done elsewhere.
#[allow(clippy::too_many_arguments)]
fn run_command<R, W>(
    cmd: &Command<'_>,
    reader: &mut BufReader<R>,
    writer: &mut W,
    delim: Delim,
    id: Option<u64>,
    db: &Scanner,
    opts: &ScanOptions,
    reload: &dyn Fn(),
    shutdown: &dyn Fn() -> bool,
    allow_http_scan: bool,
    hand: Option<&Hand<'_>>,
) -> io::Result<Rest>
where
    R: Read + FdSource,
    W: Write,
{
    // Mirror scan results into `--log`. A daemon's results go to whoever asked
    // for them and nowhere else, so this file is the operator's only record of
    // what was scanned and what came back; logging before the write means a
    // client that hangs up mid-reply still leaves the verdict on disk.
    let word = &*cmd.word;
    let logged = is_scan_verb(word);
    let mut emit = |mut reply: Vec<u8>| -> io::Result<()> {
        if logged {
            // A verdict is one line: a name in it cannot add another.
            reply = crate::shown_line(&reply).into_owned();
            crate::log_line(&thumbnail::for_log(&reply));
        }
        write_reply(writer, id, &reply, delim)
    };
    let received = match word.to_ascii_uppercase().as_str() {
        "FILDES" => receive_fildes(reader),
        "INSTREAM" => receive_stream(opts, reader)?,
        // `EXINSTREAM MULTI` sends several files in one request so a
        // multi-volume archive split across them can be rejoined; bare
        // `EXINSTREAM` is the single-file form.
        "EXINSTREAM" if cmd.arg.eq_ignore_ascii_case(b"MULTI") => receive_files(opts, reader)?,
        "EXINSTREAM" if cmd.arg.is_empty() => receive_exstream(opts, reader)?,
        "EXINSTREAM" if thumbnail::option(cmd.arg).is_some() => {
            match thumbnail::option(cmd.arg).flatten() {
                Some(size) => to_draw(receive_exstream(opts, reader)?, size, true),
                None => Received::Reply(json_error("THUMBNAIL takes N or WxH"), Rest::Unread),
            }
        }
        // The picture alone: the bytes as `EXINSTREAM`'s, and no scan.
        "EXTHUMBNAIL" => match std::str::from_utf8(cmd.arg)
            .ok()
            .and_then(thumbnail::Size::parse)
        {
            Some(size) => to_draw(receive_exstream(opts, reader)?, size, false),
            None => Received::Reply(json_error("EXTHUMBNAIL takes N or WxH"), Rest::Unread),
        },
        // An option can change how the bytes that follow are framed, so they
        // cannot be read under one that is not known.
        "EXINSTREAM" => Received::Reply(json_error("unknown EXINSTREAM option"), Rest::Unread),
        verb @ ("SCAN" | "CONTSCAN" | "MULTISCAN" | "ALLMATCHSCAN" | "SCANURL") => {
            let mut line = format!("{verb} ").into_bytes();
            line.extend_from_slice(cmd.arg);
            Received::Work(Work::Line(line), Rest::Read)
        }
        other => {
            let replies = match other {
                // Ask the supervisor to re-read the data dir and re-fork the
                // pool. The reply is clamd's `RELOADING` either way; the reload
                // happens out of band (a no-op in the thread model, which has
                // no supervisor to re-fork).
                "RELOAD" => {
                    if RELOAD_ALLOWED.load(std::sync::atomic::Ordering::Relaxed) {
                        reload();
                        vec!["RELOADING".to_string()]
                    } else {
                        // clamd's words when `EnableReloadCommand` is off.
                        vec!["COMMAND UNAVAILABLE".to_string()]
                    }
                }
                // clamd accepts QUIT as an alias for SHUTDOWN. Answering
                // `UNKNOWN COMMAND` leaves a client that speaks clamd unable to
                // stop a daemon that claims to speak it back. `shutdown()`
                // starts a graceful teardown and returns true; if the command
                // is disabled it returns false and we say so. clamd sends no
                // reply on success, so neither do we.
                "SHUTDOWN" | "QUIT" => {
                    if shutdown() {
                        Vec::new()
                    } else {
                        vec!["SHUTDOWN: command disabled ERROR".to_string()]
                    }
                }
                _ => dispatch(cmd, db, opts, allow_http_scan, &mut emit)?,
            };
            for reply in replies {
                emit(reply.into_bytes())?;
            }
            return Ok(Rest::Read);
        }
    };
    let (work, rest) = match received {
        Received::Reply(reply, rest) => {
            emit(reply.into_bytes())?;
            return Ok(rest);
        }
        Received::Work(work, rest) => (work, rest),
    };
    let Some(hand) = hand else {
        perform(work, db, opts, allow_http_scan, &mut emit)?;
        return Ok(rest);
    };
    Ok(match hand(work, id, delim) {
        Handed::Done => rest,
        Handed::Gone => Rest::Unread,
        Handed::NoWorker(reply) => {
            emit(reply.into_bytes())?;
            Rest::Unread
        }
        Handed::Busy(reply) | Handed::Reply(reply) => {
            emit(reply.into_bytes())?;
            rest
        }
    })
}

/// A received upload as one whose picture is wanted too; anything else as it
/// is.
fn to_draw(received: Received, size: thumbnail::Size, scan: bool) -> Received {
    match received {
        Received::Work(Work::Located(upload), rest) => {
            Received::Work(Work::Thumbnail { upload, size, scan }, rest)
        }
        other => other,
    }
}

/// Whether a command's replies are scan results, and so belong in `--log`.
/// `PING`, `VERSION` and `STATS` answer questions about the daemon rather than
/// about a file, and a scan log they appear in is a scan log nobody can count.
fn is_scan_verb(word: &str) -> bool {
    const SCAN_VERBS: [&str; 8] = [
        "SCAN",
        "CONTSCAN",
        "MULTISCAN",
        "ALLMATCHSCAN",
        "INSTREAM",
        "EXINSTREAM",
        "FILDES",
        "SCANURL",
    ];
    SCAN_VERBS.iter().any(|v| word.eq_ignore_ascii_case(v))
}

/// FILDES: the one file descriptor passed over the socket via SCM_RIGHTS. With
/// none, or more than one, the reply is clamd's and the connection closes (what
/// was passed is already closed).
fn receive_fildes<R: Read + FdSource>(reader: &mut BufReader<R>) -> Received {
    match reader.take_fd() {
        Passed::One(file) => {
            // clamd's client sends the command and then the one-byte message
            // that carries the descriptor. The kernel can hand both over in one
            // read, and that byte is then still here: it is no command.
            if reader.buffer().len() == 1 {
                std::io::BufRead::consume(reader, 1);
            }
            Received::Work(Work::Fildes(file), Rest::Read)
        }
        Passed::Nothing | Passed::Several => Received::Reply(
            "No file descriptor received. ERROR".to_string(),
            Rest::Unread,
        ),
    }
}

/// The reply to a `FILDES` whose descriptor was received.
fn answer_fildes(db: &Scanner, opts: &ScanOptions, file: File) -> String {
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    match contained(|| exav_core::scan_seekable(db, file, size, opts)) {
        Ok(report) => verdict_line("fd", &report),
        Err(e) => format!("fd: {e} ERROR"),
    }
}

/// The reply line(s) to a command that has no data of its own to read.
///
/// The verbs that walk a directory write each file's line through `emit` as the
/// file is done, and return none: a walk that is stopped (the job's time ran
/// out) has already answered for the files it got through.
fn dispatch(
    cmd: &Command<'_>,
    db: &Scanner,
    opts: &ScanOptions,
    allow_http_scan: bool,
    emit: Emit<'_>,
) -> io::Result<Vec<String>> {
    let word = &*cmd.word;
    // The fuzz target feeds this arbitrary bytes, and a path in them would be
    // opened on the machine fuzzing.
    #[cfg(feature = "_fuzzing")]
    if matches!(
        word.to_ascii_uppercase().as_str(),
        "SCAN" | "CONTSCAN" | "MULTISCAN" | "ALLMATCHSCAN"
    ) {
        return Ok(vec![format!(
            "{word}: paths are not read when fuzzing ERROR"
        )]);
    }
    let reply = match word.to_ascii_uppercase().as_str() {
        "PING" => vec!["PONG".to_string()],
        // clamd-compatible `ClamAV <release>/<db-version>/<db-time>` so version-
        // parsing clients (clamdtop, health checks) recognise a clamd and can
        // read the signature freshness. The exav build version is available via
        // the CLI `--version`.
        "VERSION" => vec![clamav_version(db)],
        // Feature-detection: clients (incl. clamdscan) query this to learn which
        // commands the daemon speaks. Format matches clamd: `<version>| COMMANDS:
        // <space-separated list>`.
        // The list is what a client uses to decide what it may send, so a verb
        // that works and is missing here is a capability nobody discovers, and
        // a verb that is listed but refused is a capability nobody can use.
        // `SCANURL` is therefore listed only when this daemon would honour it:
        // built with `http-scan` and started with `--allow-http-scan`.
        "VERSIONCOMMANDS" => vec![versioncommands(
            &clamav_version(db),
            RELOAD_ALLOWED.load(Ordering::Relaxed),
            SHUTDOWN_ALLOWED.load(Ordering::Relaxed),
            allow_http_scan,
        )],
        // RELOAD and SHUTDOWN are answered in `run_command` (they need the
        // supervisor hooks), and the verbs that read data are received there.
        // clamd-compatible status block: POOLS/STATE/THREADS/QUEUE/MEMSTATS/END,
        // the shape `clamdtop` parses for its live columns. exav has no custom
        // allocator instrumentation, so the heap/mmap memory figures are `N/A`
        // (clamd reports the same when built without its pools allocator).
        //
        // The clamd fields keep their positions and their names, because
        // `clamdtop` finds its columns by both. What exav knows and clamd does
        // not (where this process spent its scan time) follows them as
        // `SCANSTATS`/`MATCHERSTATS` lines, which a clamd client ignores and a
        // human or a scraper can read. `QUEUE` reports the scans actually in
        // flight rather than the constant `0 items` a stub would give, since a
        // saturated listener is exactly what someone runs this command to see.
        "STATS" => vec![stats_reply()],
        // clamd's SCAN takes a file OR a directory, and recurses into one. A
        // client that sends a directory and gets `Is a directory ERROR` back is
        // a client that works against clamd and not against exav, which is the
        // whole claim of speaking this protocol. `scan_tree` also rejoins split
        // sets, so a directory answered here matches what CONTSCAN would say.
        "SCAN" if path_of(cmd.arg).is_dir() => {
            scan_tree(db, opts, path_of(cmd.arg), emit)?;
            Vec::new()
        }
        "SCAN" => {
            emit(scan_one_path(db, opts, path_of(cmd.arg)))?;
            Vec::new()
        }
        "CONTSCAN" | "MULTISCAN" => {
            scan_tree(db, opts, path_of(cmd.arg), emit)?;
            Vec::new()
        }
        // All-match: report every matching signature per file (not just the
        // first), one reply line each: clamd's ALLMATCHSCAN semantics.
        "ALLMATCHSCAN" => {
            scan_tree_allmatch(db, opts, path_of(cmd.arg), emit)?;
            Vec::new()
        }
        #[cfg(feature = "http-scan")]
        "SCANURL" => {
            let arg = cmd.text();
            vec![match std::str::from_utf8(cmd.arg) {
                Ok(url) if allow_http_scan => scan_url(db, opts, url),
                Ok(_) => format!(
                    "{arg}: SCANURL disabled (the daemon was not started with --allow-http-scan) ERROR"
                ),
                Err(_) => format!("{arg}: SCANURL requires an http(s) URL ERROR"),
            }]
        }
        #[cfg(not(feature = "http-scan"))]
        "SCANURL" => vec![format!(
            "{}: SCANURL needs a build with `--features http-scan` ERROR",
            cmd.text()
        )],
        _ => vec![format!("UNKNOWN COMMAND {word} ERROR")],
    };
    Ok(reply)
}

pub(crate) fn write_reply<W: Write>(
    w: &mut W,
    id: Option<u64>,
    reply: &[u8],
    delim: Delim,
) -> io::Result<()> {
    // In session (IDSESSION) mode each reply MESSAGE is tagged with its command
    // id on its FIRST line only; the remaining lines of a multi-line reply (the
    // STATS block) travel raw, exactly as clamd frames them. Prefixing every line
    // breaks clamd-session clients like clamdtop, which then see
    // `2: STATE:`/`2: THREADS:` instead of the bare field lines and can't parse
    // the body. Each CONTSCAN file result is a separate reply message (its own
    // call here), so it is tagged with the command's id; only intra-message
    // lines change.
    // One write: on a TCP socket, a reply in pieces waits for the client to
    // acknowledge the first, which it may delay.
    let mut message = Vec::with_capacity(reply.len() + 24);
    if let Some(n) = id {
        write!(message, "{n}: ")?;
    }
    message.extend_from_slice(reply);
    message.push(delim.byte());
    w.write_all(&message)?;
    w.flush()
}

/// What a scan that panicked is reported as, on every surface.
pub(crate) const SCAN_PANICKED: &str = "scan failed (internal error)";

/// The error [`contained`] turns a panic into.
#[derive(Debug)]
struct ScanPanicked;

impl std::fmt::Display for ScanPanicked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(SCAN_PANICKED)
    }
}

impl std::error::Error for ScanPanicked {}

/// Whether `e` is what [`contained`] makes of a panic, for a surface that
/// words an ordinary failure with a prefix of its own.
pub(crate) fn scan_panicked(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<ScanPanicked>())
}

/// Run `scan`, one scan of one object, and turn a panic in it into an error for
/// that object, so the connection, the walk it is part of and the worker go on.
/// Every scan of every surface (the clamd verbs, ICAP, the command line) goes
/// through here.
pub(crate) fn contained<T>(scan: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        #[cfg(test)]
        before_scan::run();
        #[cfg(all(unix, feature = "_testing-faults"))]
        hold_for_tests();
        scan()
    }))
    .unwrap_or_else(|_| Err(io::Error::other(ScanPanicked)))
}

/// A hook the tests of this thread run at the start of every [`contained`]
/// scan, inside its guard: to panic there (no input makes the engine panic) or
/// to hold a scan until the test has seen what came before it.
#[cfg(test)]
pub(crate) mod before_scan {
    use std::cell::RefCell;

    type Hook = Box<dyn FnMut()>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    pub(crate) fn set(hook: impl FnMut() + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    /// Runs the hook, which stays set, a panic in it included.
    pub(super) fn run() {
        struct Back(Option<Hook>);
        impl Drop for Back {
            fn drop(&mut self) {
                if let Some(hook) = self.0.take() {
                    HOOK.with(|h| *h.borrow_mut() = Some(hook));
                }
            }
        }
        let mut hook = Back(HOOK.with(|h| h.borrow_mut().take()));
        if let Some(f) = hook.0.as_mut() {
            f();
        }
    }
}

/// Format a scan verdict into a clamd-style reply line, from the shared
/// [`exav_core::Verdict`] classification. A partial verdict is surfaced as
/// `<TAG> (<reason>) ERROR` (never `OK`) so the never-silent-skip invariant
/// holds on the wire, and the tag/detail come from the same source the one-shot
/// CLI uses, so the two surfaces cannot drift apart.
fn verdict_line(target: &str, report: &ScanReport) -> String {
    let mut owned;
    let report = if report.verdict.category() == VerdictCategory::Partial {
        owned = report.clone();
        crate::policy::apply(&mut owned, crate::policy::current());
        &owned
    } else {
        report
    };
    let v = &report.verdict;
    match v.category() {
        VerdictCategory::Infected => format!("{target}: {} FOUND", v.detail().unwrap_or_default()),
        VerdictCategory::Clean => format!("{target}: OK"),
        // The same grammar the one-shot CLI prints (`reason CATEGORY STATUS`),
        // so the two surfaces do not describe one verdict two ways. Only the
        // status word differs, and it has to: clamd's vocabulary is `OK`,
        // `FOUND` and `ERROR`, and a real client reads a word outside it as
        // `OK`. Measured against clamdscan 1.4.3, which rewrites an unknown
        // status to `OK` and exits 0, so `PARTIAL` on this wire would turn
        // exav's fail-closed answer into a fail-open one at every existing
        // client. `ERROR` is the only word here that fails closed.
        //
        // The category is what tells the two apart, so `--partial-as error`
        // drops it: it asks for this object to be an operational failure, and a
        // categorised reply is exactly what an exav client reads back as a
        // partial and exits 3 for. The reason still says what happened.
        VerdictCategory::Partial => {
            let reason = v.detail().unwrap_or_default();
            if crate::policy::current().for_tag(v.status_tag())
                == crate::policy::PartialStatus::Error
            {
                format!("{target}: {reason} ERROR")
            } else {
                format!("{target}: {reason} {} ERROR", v.status_tag())
            }
        }
    }
}

/// The reply to a path that is neither a regular file nor a directory (a FIFO,
/// a socket, a device), which has no file to scan. clamd's words for the same
/// path. It is checked before the path is opened, since opening a FIFO waits
/// for a writer.
fn unsupported_type(path: &Path) -> Option<Vec<u8>> {
    let meta = std::fs::metadata(path).ok()?;
    (!meta.is_file() && !meta.is_dir()).then(|| named(path, ": Not supported file type ERROR"))
}

/// The path scanned by `SCAN` and, for each file of a walk, by `CONTSCAN`. It is
/// opened as it is named, and named in the reply by its bytes.
fn scan_one_path(db: &Scanner, opts: &ScanOptions, path: &Path) -> Vec<u8> {
    if path.as_os_str().is_empty() {
        return b"SCAN: missing path ERROR".to_vec();
    }
    if let Some(reply) = unsupported_type(path) {
        return reply;
    }
    let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let timer = crate::metrics::ScanTimer::start();
    let scanned = contained(|| scan_path(db, path, opts));
    let category = match &scanned {
        Ok(report) => report.verdict.category().into(),
        Err(_) => crate::metrics::Category::Partial,
    };
    timer.finish(&path.display().to_string(), size, category);
    match scanned {
        Ok(report) => named(path, &verdict_line("", &report)),
        Err(e) => named(path, &format!(": {e} ERROR")),
    }
}

/// CONTSCAN/MULTISCAN: a single file scans like SCAN; a directory yields one
/// reply line per regular file (recursively).
///
/// Scanning a directory one file at a time misses one whole class of archive: a
/// set split across `big.7z.001`, `.002`, `.003` has no piece that decodes on
/// its own, so every part reports `OK` and the archive is never opened. Sets are
/// therefore rejoined per directory and scanned as the archives they are. See
/// [`volume_set_lines`] for how the result is attributed back to files.
fn scan_tree(db: &Scanner, opts: &ScanOptions, path: &Path, emit: Emit<'_>) -> io::Result<()> {
    walk_and_scan(
        db,
        opts,
        path,
        "CONTSCAN",
        false,
        |file| vec![scan_one_path(db, opts, file)],
        emit,
    )
}

/// Where a walk puts the reply lines: each is written (and logged) as it is
/// handed over, as the bytes it is written with.
type Emit<'a> = &'a mut dyn FnMut(Vec<u8>) -> io::Result<()>;

/// The walk `CONTSCAN` and `ALLMATCHSCAN` share: `scan_file` gives the reply
/// lines of one path, and the sets split across the files of a directory are
/// rejoined over them. The path named is a file, a special file or a directory.
/// With `all`, a set's parts are answered with every signature the set matched.
///
/// A file's lines go to `emit` once the file is scanned, so a walk that is
/// stopped has answered for the files it got through. The sets are scanned
/// first, and their parts' lines come out with their files'.
///
/// Inside a directory a symbolic link is passed over, and so is a FIFO, a
/// socket or a device. They get no reply line, as from clamd.
fn walk_and_scan(
    db: &Scanner,
    opts: &ScanOptions,
    p: &Path,
    verb: &str,
    all: bool,
    scan_file: impl Fn(&Path) -> Vec<Vec<u8>>,
    emit: Emit<'_>,
) -> io::Result<()> {
    if p.as_os_str().is_empty() {
        return emit(format!("{verb}: missing path ERROR").into_bytes());
    }
    // A FIFO, a socket or a device named as the root is answered for, not
    // walked: a walk of it yields nothing, and nothing reads as `OK`.
    if p.is_file() || (p.exists() && !p.is_dir()) {
        return scan_file(p).into_iter().try_for_each(emit);
    }
    if !p.exists() {
        return emit(named(p, ": No such file or directory ERROR"));
    }
    let mut lines = 0usize;
    let mut put = |line: Vec<u8>| {
        lines += 1;
        emit(line)
    };
    // A path the walk could not reach gets its own ERROR reply rather than being
    // dropped: a reply list that omits it tells the client the tree was scanned
    // when part of it was never opened.
    let walk = crate::walk_tree(p, None, crate::Descent::Recursive);
    let files = walk.files;
    for e in walk.errors {
        put(named(&e.path, &format!(": {} ERROR", e.reason)))?;
    }
    let sets = match contained(|| Ok(volume_set_lines(db, opts, &files, all))) {
        Ok(sets) => sets,
        // The parts' own `OK` would stand for sets nobody rejoined.
        Err(e) => {
            put(named(p, &format!(": {e} ERROR")))?;
            Default::default()
        }
    };
    for f in &files {
        let own = scan_file(f);
        // The archive's verdict replaces a part's own `OK`: on its own the part
        // is a fragment, so that `OK` says only "this fragment is not itself
        // malware". A detection in the archive also replaces a part's own
        // `PARTIAL`, which says only that the fragment could not be read
        // whole. Any other verdict the part earned by itself stands.
        match sets.get(f) {
            Some((found, status))
                if own.iter().all(|l| l.ends_with(b": OK"))
                    || (*found && !own.iter().any(|l| l.ends_with(b" FOUND"))) =>
            {
                for s in status {
                    put(named(f, &format!(": {s}")))?;
                }
            }
            _ => own.into_iter().try_for_each(&mut put)?,
        }
    }
    if lines == 0 {
        emit(named(p, ": OK"))?;
    }
    Ok(())
}

/// Rejoin the multi-volume sets among `files` and scan each as one archive.
///
/// Returns whether the set was found infected and the status texts to report,
/// for each part of a set that resolved to something other than clean, keyed
/// by the part's own path. A piece of an infected archive is not a clean file,
/// and it is the piece the operator has to act on. One status text for a part,
/// or with `all` one for each signature the set matched, as a file of its own
/// is answered by `ALLMATCHSCAN`.
///
/// Grouped per directory: `a/big.7z.001` and `b/big.7z.002` are two unrelated
/// files that happen to share a name, and splicing them would concatenate bytes
/// nothing ever wrote.
fn volume_set_lines(
    db: &Scanner,
    opts: &ScanOptions,
    files: &[std::path::PathBuf],
    all: bool,
) -> std::collections::HashMap<std::path::PathBuf, (bool, Vec<String>)> {
    let mut out = std::collections::HashMap::new();
    for group in SameDir::groups(files) {
        // Both kinds of set are read where their parts lie. A `.cab` is read by
        // its head to see whether it names a neighbour, and no name is turned
        // into a path: only names in this directory's list.
        let names = &group.names;
        let open_part = |name: &str| group.open(name);
        let sets: Vec<SetResult> = if all {
            exav_core::analyze_volume_sets_seekable_all(db, names, opts, open_part)
                .into_iter()
                .map(SetResult::from)
                .chain(
                    exav_core::analyze_split_sets_seekable_all(db, names, opts, open_part)
                        .into_iter()
                        .map(SetResult::from),
                )
                .collect()
        } else {
            exav_core::analyze_volume_sets_seekable(db, names, opts, open_part)
                .into_iter()
                .map(SetResult::from)
                .chain(
                    exav_core::analyze_split_sets_seekable(db, names, opts, open_part)
                        .into_iter()
                        .map(SetResult::from),
                )
                .collect()
        };
        for set_result in sets {
            // Per part: the archive it belongs to, whether it was found
            // infected, and the reply texts that follow the part's path.
            let (name, set, found, status) = set_result.into_status();
            // Checked on the rendered line, not on the raw verdict: under
            // `--partial-as ok` a part exav could not fully examine has become
            // clean by this point, and a clean part earns no reply at all.
            if status.iter().all(|s| s == "OK") {
                continue;
            }
            // Named for the archive, not the fragment: `big.7z FOUND …` tells an
            // operator what was actually found, which `big.7z.002` does not.
            let status: Vec<String> = status
                .into_iter()
                .map(|s| format!("{s} (in {set})"))
                .collect();
            for path in group.paths(&name) {
                out.insert(path, (found, status.clone()));
            }
        }
    }
    out
}

/// The files of one directory under their names as text, among which the
/// multi-volume sets are found. Each text stands for the files it was made
/// from, and those are what is opened: two names that differ in bytes that are
/// not UTF-8 can read the same, and the set is then ambiguous for both.
pub(crate) struct SameDir<'a> {
    pub(crate) dir: &'a Path,
    pub(crate) names: Vec<String>,
    real: std::collections::HashMap<String, Vec<&'a std::ffi::OsStr>>,
}

impl<'a> SameDir<'a> {
    /// `files` by the directory they are in.
    pub(crate) fn groups(files: &'a [std::path::PathBuf]) -> Vec<Self> {
        let mut by_dir: std::collections::BTreeMap<&Path, Self> = Default::default();
        for f in files {
            let Some(name) = f.file_name() else {
                continue;
            };
            let dir = f.parent().unwrap_or(Path::new(""));
            let group = by_dir.entry(dir).or_insert_with(|| Self {
                dir,
                names: Vec::new(),
                real: Default::default(),
            });
            let text = name.to_string_lossy().into_owned();
            group.real.entry(text.clone()).or_default().push(name);
            group.names.push(text);
        }
        by_dir.into_values().collect()
    }

    /// The files whose name reads `name`.
    fn paths(&self, name: &str) -> impl Iterator<Item = std::path::PathBuf> {
        self.real
            .get(name)
            .into_iter()
            .flatten()
            .map(|n| self.dir.join(n))
    }

    pub(crate) fn open(&self, name: &str) -> io::Result<File> {
        let path = self
            .paths(name)
            .next()
            .ok_or_else(|| io::Error::other("no such file in the directory"))?;
        File::open(path)
    }
}

/// The scan of a multi-volume set, reported against one of its parts: the first
/// match or every match. One shape for the daemon and the CLI to report.
pub(crate) struct SetResult {
    /// The part the result is attributed to.
    pub(crate) name: String,
    /// The name of the archive the part belongs to.
    pub(crate) set: String,
    pub(crate) scan: SetScan,
}

pub(crate) enum SetScan {
    First(ScanReport),
    All(Vec<(String, exav_core::Method)>, AllMatchOutcome),
}

impl From<exav_core::VolumeSetVerdict> for SetResult {
    fn from(v: exav_core::VolumeSetVerdict) -> Self {
        Self {
            name: v.name,
            set: v.set,
            scan: SetScan::First(v.report),
        }
    }
}

impl From<exav_core::VolumeSetMatches> for SetResult {
    fn from(m: exav_core::VolumeSetMatches) -> Self {
        Self {
            name: m.name,
            set: m.set,
            scan: SetScan::All(m.found, m.outcome),
        }
    }
}

impl SetResult {
    /// Whether the set is clean and complete: nothing to report.
    pub(crate) fn is_clean(&self) -> bool {
        match &self.scan {
            SetScan::First(report) => report.verdict.category() == VerdictCategory::Clean,
            SetScan::All(found, outcome) => {
                found.is_empty() && *outcome == AllMatchOutcome::Complete
            }
        }
    }

    /// The part, its archive, whether the set was found infected, and the reply
    /// texts that follow the part's path. A part's reply and a whole file's
    /// reply share one grammar, `--partial-as` included: the texts are the
    /// lines of a file of its own, with the bare `": "` in front cut off.
    fn into_status(self) -> (String, String, bool, Vec<String>) {
        let (found, lines) = match self.scan {
            SetScan::First(report) => (
                report.verdict.category() == VerdictCategory::Infected,
                vec![verdict_line("", &report)],
            ),
            SetScan::All(found, outcome) => (!found.is_empty(), allmatch_lines((found, outcome))),
        };
        let status = lines
            .iter()
            .map(|l| l.trim_start_matches(": ").to_string())
            .collect();
        (self.name, self.set, found, status)
    }
}

/// ALLMATCHSCAN: like [`scan_tree`] but every matching signature is reported per
/// file (one reply line each), not just the first. The walk and the rejoining
/// of split sets are `scan_tree`'s: a part's reply is the set's one line.
fn scan_tree_allmatch(
    db: &Scanner,
    opts: &ScanOptions,
    path: &Path,
    emit: Emit<'_>,
) -> io::Result<()> {
    walk_and_scan(
        db,
        opts,
        path,
        "ALLMATCHSCAN",
        true,
        |file| scan_one_allmatch(db, opts, file),
        emit,
    )
}

/// All-match scan of a single file: report every matching signature, at any
/// size; past `--max-input-bytes`, what its first bytes hold. With no
/// detection, an incomplete scan is reported as such. Unlike the CLI's
/// `--all-matches`, a reply with detections carries no line for the limit.
/// Named as [`scan_one_path`] names a path.
fn scan_one_allmatch(db: &Scanner, opts: &ScanOptions, path: &Path) -> Vec<Vec<u8>> {
    if path.as_os_str().is_empty() {
        return vec![b"ALLMATCHSCAN: missing path ERROR".to_vec()];
    }
    if let Some(reply) = unsupported_type(path) {
        return vec![reply];
    }
    let found = match contained(|| analyze_all_path(db, path, opts)) {
        Ok(found) => found,
        Err(e) => return vec![named(path, &format!(": {e} ERROR"))],
    };
    allmatch_lines(found)
        .iter()
        .map(|line| named(path, line))
        .collect()
}

/// The reply lines of an all-match scan, each without its target (`: sig FOUND`):
/// one for each detection, or with none the line a single-match scan gives.
fn allmatch_lines(found: (Vec<(String, exav_core::Method)>, AllMatchOutcome)) -> Vec<String> {
    match found {
        (dets, _) if !dets.is_empty() => dets
            .into_iter()
            .map(|(sig, _method)| format!(": {sig} FOUND"))
            .collect(),
        // No detections, but the walk may not have covered the file. Reporting OK
        // here regardless is a silent clean, and it lands in the mode a
        // differential harness drives every file through, so the measurements
        // steering development inherited it too.
        // The same line a single-match scan gives, `--partial-as` included.
        (_, outcome) => vec![verdict_line("", &outcome.report())],
    }
}

#[cfg(feature = "http-scan")]
fn scan_url(db: &Scanner, opts: &ScanOptions, url: &str) -> String {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return format!("{url}: SCANURL requires an http(s) URL ERROR");
    }
    let object = match exav_core::source::open_http_object(url, opts) {
        Ok(r) => r,
        Err(e) => return format!("{url}: {e} ERROR"),
    };
    match contained(|| object.scan(db, opts)) {
        Ok(report) => verdict_line(url, &report),
        Err(e) => format!("{url}: {e} ERROR"),
    }
}

/// How much of an abandoned stream is read and discarded before the connection
/// is given up on.
///
/// Reading the tail of a stream whose verdict is already decided is what lets
/// the connection be reused for the next command. It is worth a bounded amount
/// of work and no more: an unbounded drain is an invitation to keep a worker
/// busy indefinitely, since every individual read arrives inside the socket
/// timeout and so never trips it.
pub(crate) const MAX_DRAIN_BYTES: u64 = 64 * 1024 * 1024;

/// What a command leaves of its request on the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rest {
    /// Nothing: the next byte is the next command's.
    Read,
    /// Bytes that were not read and are not a command: the connection is
    /// closed after the reply.
    Unread,
}

/// A stream payload materialized into a **seekable** source: in RAM when small,
/// else spilled to an auto-deleting temp file. A seekable view is what lets a
/// streamed input (INSTREAM/EXINSTREAM, and the CLI's stdin) get full
/// container-aware scanning (a ZIP's central directory is at the end) at ANY size
/// with bounded memory, matching clamd. `.len()` reports its size.
pub(crate) enum StreamPayload {
    Mem(Vec<u8>),
    Disk(crate::spill::SpillFile, u64),
    /// A file another process passed over the pool's private socket (see
    /// [`serve_job`]). Only a pool worker makes one; the process that passed
    /// it owns the temp file and its share of the spill budget.
    #[cfg_attr(not(unix), allow(dead_code))]
    Passed(File, u64),
}

/// `file` as a handle positioned at its start. It is a duplicate, so it shares
/// the offset of every other handle to the same open file: nothing reads the
/// original while this one does.
fn rewound(file: &File) -> io::Result<File> {
    use std::io::Seek;
    let mut dup = file.try_clone()?;
    dup.seek(io::SeekFrom::Start(0))?;
    Ok(dup)
}

impl StreamPayload {
    pub(crate) fn len(&self) -> u64 {
        match self {
            StreamPayload::Mem(v) => v.len() as u64,
            StreamPayload::Disk(_, n) | StreamPayload::Passed(_, n) => *n,
        }
    }

    /// The payload read from its start.
    pub(crate) fn reader(&self) -> io::Result<Box<dyn BufRead + '_>> {
        Ok(match self {
            StreamPayload::Mem(v) => Box::new(v.as_slice()),
            StreamPayload::Disk(tmp, _) => Box::new(BufReader::new(tmp.reopen()?)),
            StreamPayload::Passed(file, _) => Box::new(BufReader::new(rewound(file)?)),
        })
    }

    /// The payload's bytes, or `None` when it is larger than `cap`. For the
    /// second looks at the same bytes: multi-volume rejoining, and
    /// `--all-matches`.
    pub(crate) fn bytes_capped(&self, cap: u64) -> io::Result<Option<Vec<u8>>> {
        if self.len() > cap {
            return Ok(None);
        }
        match self {
            StreamPayload::Mem(v) => Ok(Some(v.clone())),
            StreamPayload::Disk(tmp, _) => {
                let mut buf = Vec::new();
                tmp.reopen()?.read_to_end(&mut buf)?;
                Ok(Some(buf))
            }
            StreamPayload::Passed(file, _) => {
                let mut buf = Vec::new();
                rewound(file)?.read_to_end(&mut buf)?;
                Ok(Some(buf))
            }
        }
    }

    /// Every detection in the payload, at any size (see
    /// [`exav_core::analyze_all_seekable`]), for a stream of `size` bytes:
    /// past `--max-input-bytes`, more than the payload holds.
    pub(crate) fn all_matches(
        &self,
        db: &Scanner,
        opts: &ScanOptions,
        size: u64,
    ) -> io::Result<(Vec<(String, exav_core::Method)>, AllMatchOutcome)> {
        match self {
            StreamPayload::Mem(v) => {
                exav_core::analyze_all_seekable(db, std::io::Cursor::new(&v[..]), size, opts)
            }
            StreamPayload::Disk(tmp, _) => {
                exav_core::analyze_all_seekable(db, tmp.reopen()?, size, opts)
            }
            StreamPayload::Passed(file, _) => {
                exav_core::analyze_all_seekable(db, rewound(file)?, size, opts)
            }
        }
    }
}

/// A stream read into a seekable payload, as far as it could be held.
pub(crate) struct Held {
    pub(crate) payload: StreamPayload,
    /// Why the payload stops before the stream's end, when it does: there was
    /// nowhere left to put the rest. The reader is left at that point.
    pub(crate) short: Option<String>,
}

/// The most bytes the uploads held in memory may take, in all, in this process.
/// Set from `--max-process-bytes` in the pool's clamd front and in the thread
/// model. Elsewhere, and without that setting, a connection's upload is bounded
/// by `--spill-threshold-bytes` alone.
static UPLOAD_RAM_LIMIT: AtomicU64 = AtomicU64::new(u64::MAX);
static UPLOAD_RAM: AtomicU64 = AtomicU64::new(0);

/// Set [`UPLOAD_RAM_LIMIT`]; `0` leaves it unbounded.
pub(crate) fn bound_upload_memory(max: u64) {
    if max != 0 {
        UPLOAD_RAM_LIMIT.store(max, Ordering::Relaxed);
    }
}

/// One upload's share of [`UPLOAD_RAM_LIMIT`], given back when it is dropped.
#[derive(Default)]
pub(crate) struct RamCharge(u64);

impl RamCharge {
    /// Take `n` more bytes. `false` when there is no room for them.
    fn add(&mut self, n: u64) -> bool {
        let limit = UPLOAD_RAM_LIMIT.load(Ordering::Relaxed);
        // As in `spill`: `try_update` is newer than the oldest toolchain
        // supported.
        #[allow(deprecated)]
        let taken = UPLOAD_RAM.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
            used.checked_add(n).filter(|total| *total <= limit)
        });
        if taken.is_ok() {
            self.0 += n;
        }
        taken.is_ok()
    }
}

impl Drop for RamCharge {
    fn drop(&mut self) {
        UPLOAD_RAM.fetch_sub(self.0, Ordering::Relaxed);
    }
}

/// Buffer an (already de-chunked / pre-capped) reader into a [`StreamPayload`]:
/// up to the configured threshold in RAM, then spill the rest to a temp file.
/// Shared by the daemon stream verbs and the CLI's stdin so all get the same
/// seekable, container-aware scan under the same budgets. A stream larger than
/// the budgets allow is held as far as they allow.
pub(crate) fn buffer_to_seekable<R: Read>(reader: &mut R) -> io::Result<Held> {
    buffer_charged(reader, &mut RamCharge::default(), u64::MAX)
}

/// [`buffer_to_seekable`], with what stays in memory charged to `charge` and
/// held to `room` as well as to the threshold. With no room left in either, or
/// in [`UPLOAD_RAM_LIMIT`], the payload spills before the threshold.
fn buffer_charged<R: Read>(reader: &mut R, charge: &mut RamCharge, room: u64) -> io::Result<Held> {
    use crate::spill::SpillError;
    let configured = crate::spill::config().threshold;
    let threshold = configured.min(room);
    let mut buf = Vec::new();
    let mut block = vec![0u8; 64 * 1024];
    let mut no_room = false;
    let got = loop {
        let room = threshold.saturating_sub(buf.len() as u64);
        if room == 0 {
            break read_full(reader, &mut block)?;
        }
        let want = room.min(block.len() as u64) as usize;
        let n = read_full(reader, &mut block[..want])?;
        if n == 0 {
            break 0;
        }
        if !charge.add(n as u64) {
            no_room = true;
            break n;
        }
        buf.extend_from_slice(&block[..n]);
    };
    if got == 0 {
        return Ok(Held {
            payload: StreamPayload::Mem(buf),
            short: None,
        });
    }
    // More data remains: spill the RAM head, then stream the rest to disk. The
    // budgets live in `SpillFile`: `RLIMIT_AS` caps address space and does not
    // cap a file, so without them a client that never stops sending fills the
    // temp filesystem, a denial of service against the host rather than the
    // scan, and one that outlives the connection.
    let mut tmp = match crate::spill::SpillFile::create() {
        Ok(t) => t,
        Err(SpillError::Budget(why)) => {
            let why = match no_room {
                true => "the uploads being received take all of --max-process-bytes and \
                         spilling to disk is off (--spill-dir off)"
                    .to_string(),
                false if threshold < configured => {
                    "the files of this request take all of --spill-threshold-bytes and \
                     spilling to disk is off (--spill-dir off)"
                        .to_string()
                }
                false => why,
            };
            return Ok(Held {
                payload: StreamPayload::Mem(buf),
                short: Some(why),
            });
        }
        Err(SpillError::Io(e)) => return Err(spill_failed(e)),
    };
    let mut short = None;
    for chunk in [&buf[..], &block[..got]] {
        match tmp.write_all(chunk) {
            Ok(()) => {}
            Err(SpillError::Budget(why)) => {
                short = Some(why);
                break;
            }
            Err(SpillError::Io(e)) => return Err(spill_failed(e)),
        }
    }
    while short.is_none() {
        let n = reader.read(&mut block)?;
        if n == 0 {
            break;
        }
        match tmp.write_all(&block[..n]) {
            Ok(()) => {}
            Err(SpillError::Budget(why)) => short = Some(why),
            Err(SpillError::Io(e)) => return Err(spill_failed(e)),
        }
    }
    let len = tmp.len().map_err(spill_failed)?;
    drop(buf);
    drop(std::mem::take(charge));
    Ok(Held {
        payload: StreamPayload::Disk(tmp, len),
        short,
    })
}

/// `e`, a failure of the temp file, marked as one: a failed read of the stream
/// is the client's, this one is the server's and is answered.
fn spill_failed(e: io::Error) -> io::Error {
    io::Error::new(e.kind(), crate::spill::SpillError::Io(e))
}

/// Whether `e` came from [`spill_failed`].
fn is_spill_failure(e: &io::Error) -> bool {
    e.get_ref()
        .is_some_and(|inner| inner.is::<crate::spill::SpillError>())
}

/// Scan what was held of a stream of `size` bytes. A payload that stops short
/// for want of room is treated as `--max-input-bytes` treats an input past it:
/// the held bytes get the whole scan, and with no detection in them the limit
/// is reported.
pub(crate) fn scan_held(
    db: &Scanner,
    opts: &ScanOptions,
    held: &Held,
    size: u64,
) -> io::Result<(ScanReport, Option<String>)> {
    let Some(why) = &held.short else {
        return scan_payload(db, opts, &held.payload, size);
    };
    let kept = held.payload.len();
    let (report, loc) = scan_payload(db, opts, &held.payload, kept)?;
    if report.verdict.category() == VerdictCategory::Infected {
        return Ok((report, loc));
    }
    let reason = format!("{why}; scanned the first {kept} bytes only");
    let mut limit = ScanReport::new(Verdict::LimitsExceeded { reason }, Vec::new());
    for verdict in std::iter::once(report.verdict).chain(report.also_partial) {
        limit.add_partial(verdict);
    }
    Ok((limit, None))
}

/// Scan a materialized payload via the seekable (container-aware) path, returning
/// the report and the nested match location (`None` for a top-level hit).
///
/// `size` is the input's full size. It is larger than the payload when the
/// input went past `--max-input-bytes` and only its start was kept.
pub(crate) fn scan_payload(
    db: &Scanner,
    opts: &ScanOptions,
    payload: &StreamPayload,
    size: u64,
) -> io::Result<(ScanReport, Option<String>)> {
    match payload {
        StreamPayload::Mem(v) => {
            scan_seekable_located(db, std::io::Cursor::new(&v[..]), size, opts)
        }
        StreamPayload::Disk(tmp, _) => {
            // A fresh handle positioned at 0; the `TempFile` stays alive (and
            // thus the file) for as long as the payload does.
            let file = tmp.reopen()?;
            scan_seekable_located(db, file, size, opts)
        }
        StreamPayload::Passed(file, _) => scan_seekable_located(db, rewound(file)?, size, opts),
    }
}

/// [`scan_held`], timed into the process counters.
///
/// The ICAP listener times its own scans (it names the object from the request
/// target, which this cannot see), so this is the daemon's stream verbs only:
/// double-counting a scan would make the throughput figure a fiction.
fn scan_payload_timed(
    db: &Scanner,
    opts: &ScanOptions,
    held: &Held,
    size: u64,
    target: &str,
) -> io::Result<(ScanReport, Option<String>)> {
    scan_coded_timed(db, opts, held, size, &Coded::default(), target)
}

/// [`scan_payload_timed`] of an object that may be in a content coding.
fn scan_coded_timed(
    db: &Scanner,
    opts: &ScanOptions,
    held: &Held,
    size: u64,
    coded: &Coded,
    target: &str,
) -> io::Result<(ScanReport, Option<String>)> {
    let timer = crate::metrics::ScanTimer::start();
    let result = contained(|| crate::coded::scan(db, opts, held, size, coded));
    let category = match &result {
        Ok((report, _)) => report.verdict.category().into(),
        // A scan that failed is a scan that did not finish, which is the
        // partial column wherever else exav counts it.
        Err(_) => crate::metrics::Category::Partial,
    };
    timer.finish(target, held.payload.len(), category);
    result
}

/// Scan an INSTREAM chunk stream. The payload is materialized to a seekable
/// source (RAM or a temp file) and given the full container-aware scan, so
/// malware inside an archive sent over INSTREAM is detected, matching clamd (the
/// old flat-only path missed it). Unread chunks are drained so the connection
/// stays in sync for the next command, up to [`MAX_DRAIN_BYTES`]; past that it
/// is closed after the reply ([`Rest::Unread`]).
fn receive_stream<R: Read>(opts: &ScanOptions, reader: &mut BufReader<R>) -> io::Result<Received> {
    let mut stream = Instream::new(reader, opts.max_scan_size);
    let mut ram = RamCharge::default();
    let held = match buffer_charged(&mut stream, &mut ram, u64::MAX) {
        Ok(h) => h,
        // The temp file failed, not the client: the stream was not scanned and
        // the client is told so. A read of the client's that failed ends the
        // connection as before.
        Err(e) if is_spill_failure(&e) => {
            let rest = stream.drain().unwrap_or(Rest::Unread);
            return Ok(Received::Reply(format!("stream: {e} ERROR"), rest));
        }
        Err(e) => return Err(e),
    };
    // Counts what was not held, so the size is the stream's.
    let rest = stream.drain()?;
    // Answering a prefix would answer a question the client never finished
    // asking, and `OK` on the benign head of a file is a bypass anyone can drive.
    // Not a partial either: `--partial-as ok` would turn it back into that `OK`.
    if stream.truncated() {
        let reply = format!("stream: {STREAM_CUT} ERROR");
        return Ok(Received::Reply(reply, rest));
    }
    let upload = Upload {
        total: stream.total(),
        rest,
        cut: false,
        held,
        _ram: ram,
    };
    Ok(Received::Work(Work::Stream(upload), rest))
}

/// The reply to an `INSTREAM` whose stream was received.
fn answer_stream(db: &Scanner, opts: &ScanOptions, upload: &Upload) -> String {
    let &Upload {
        ref held,
        total,
        rest,
        ..
    } = upload;
    match scan_payload_timed(db, opts, held, total, "stream") {
        Ok((report, _loc)) => verdict_line("stream", &size_counted(report, total, rest)),
        Err(e) => format!("stream: {e} ERROR"),
    }
}

/// `report` of a stream whose size was `size` bytes as far as the drain got.
///
/// Past [`MAX_DRAIN_BYTES`] the rest of the stream is left unread, so `size` is
/// what was read and the stream is longer: a reason that gives it as the
/// stream's size says "at least" instead.
pub(crate) fn size_counted(mut report: ScanReport, size: u64, rest: Rest) -> ScanReport {
    for verdict in std::iter::once(&mut report.verdict).chain(&mut report.also_partial) {
        if let Verdict::LimitsExceeded { reason } = verdict {
            size_floor(reason, size, rest);
        }
    }
    report
}

/// [`size_counted`] for the reason of a limit.
pub(crate) fn size_floor(reason: &mut String, size: u64, rest: Rest) {
    if rest == Rest::Read {
        return;
    }
    let said = format!("file size {size} ");
    let counted = reason
        .strip_prefix(&said)
        .map(|tail| format!("file size at least {size} {tail}"));
    if let Some(counted) = counted {
        *reason = counted;
    }
}

/// `EXINSTREAM`: scan a file sent over the exact INSTREAM chunk framing and reply
/// with one line of compact JSON, `{"v":1,"status":...}` (module docs). The
/// payload is buffered and scanned as INSTREAM's is, and a detection also
/// carries its nested `location` (the `/`-joined member path). A detection beats
/// a limit, a stream not fully examined is `PARTIAL` with its category, never
/// `OK`, and one cut before its terminator is `ERROR`. One detection per scan.
fn receive_exstream<R: Read>(
    opts: &ScanOptions,
    reader: &mut BufReader<R>,
) -> io::Result<Received> {
    // Materialize to a seekable source (RAM small / temp file large), the same
    // path as INSTREAM, bounded by `--max-input-bytes` (disk is the ceiling). That is
    // the flag this cap actually reads: `opts.max_scan_size` is exav-core's
    // per-top-level-file bound, which `--max-input-bytes` sets. Naming the other
    // flag here would send an operator to raise a setting that changes nothing.
    let mut stream = Instream::new(reader, opts.max_scan_size);
    let mut ram = RamCharge::default();
    let held = match buffer_charged(&mut stream, &mut ram, u64::MAX) {
        Ok(h) => h,
        Err(e) => {
            let rest = stream.drain().unwrap_or(Rest::Unread);
            let reply = json_error(&format!("stream read error: {e}"));
            return Ok(Received::Reply(reply, rest));
        }
    };
    // As in INSTREAM: counts what was not held.
    let rest = stream.drain()?;
    // As in INSTREAM: a prefix is not the file, so it gets no verdict.
    if stream.truncated() {
        return Ok(Received::Reply(json_error(STREAM_CUT), rest));
    }
    let upload = Upload {
        total: stream.total(),
        rest,
        cut: false,
        held,
        _ram: ram,
    };
    Ok(Received::Work(Work::Located(upload), rest))
}

/// The reply to an `EXINSTREAM` whose stream was received.
fn answer_exstream(db: &Scanner, opts: &ScanOptions, upload: &Upload) -> String {
    let &Upload {
        ref held,
        total,
        rest,
        ..
    } = upload;
    match scan_payload_timed(db, opts, held, total, "stream") {
        Ok((report, loc)) => verdict_json(&size_counted(report, total, rest), loc),
        Err(e) => json_error(&format!("scan error: {e}")),
    }
}

/// Longest filename accepted in an `EXINSTREAM MULTI` request.
const MAX_STREAM_NAME: u32 = 4096;
/// Most files one `EXINSTREAM MULTI` request may carry
/// (`--max-request-files`; `usize::MAX` is no limit).
static MAX_REQUEST_FILES: AtomicUsize = AtomicUsize::new(DEFAULT_MAX_REQUEST_FILES);
pub(crate) const DEFAULT_MAX_REQUEST_FILES: usize = 1024;

/// Set `--max-request-files`, before any listener starts.
pub(crate) fn set_max_request_files(n: usize) {
    MAX_REQUEST_FILES.store(n, Ordering::Relaxed);
}

/// `EXINSTREAM MULTI`: scan several files sent in one request.
///
/// The reason this exists is the multi-volume archive. A set split across
/// `big.7z.001`, `.002`, `.003` has no part that decodes on its own, so a client
/// sending them as three separate `EXINSTREAM` requests gets three `clean`
/// replies and the archive is never opened. Sent together, they are rejoined and
/// scanned as the one archive they are.
///
/// Framing, repeated once per file:
///
/// ```text
///   <u32 be name_len><name bytes>          (name_len 0 ends the request)
///   <u32 be len><data> … <u32 be 0>        the ordinary INSTREAM chunk sequence
/// ```
///
/// A name is a **label, never a path**: it is used only to recognise volume
/// naming, and nothing here opens, creates or resolves it against a filesystem.
///
/// Reply: one line of compact JSON,
/// `{"v":1,"files":[{"name":N,…verdict fields…},…]}`, each entry carrying the
/// same verdict fields as a single-file `EXINSTREAM` reply, plus `"set"` when
/// the verdict came from a rejoined multi-volume archive rather than from the
/// file itself.
fn receive_files<R: Read>(opts: &ScanOptions, reader: &mut BufReader<R>) -> io::Result<Received> {
    // An answer before the request's end leaves the rest of it unread.
    let refused = |reason: &str| Ok(Received::Reply(json_error(reason), Rest::Unread));
    let mut files: Vec<(String, Upload)> = Vec::new();
    // Set when the request stops before its terminator. Every file already read
    // still gets its verdict (those streams were complete), but the request as
    // a whole is answered as incomplete, because the files that never arrived
    // are indistinguishable from files the client chose not to send.
    let mut request_truncated = false;
    // Every payload is held until the request ends, so the files share one
    // `--spill-threshold-bytes` of memory and the rest spills, within
    // `--max-total-spill-bytes`. With spilling off there is nowhere else to go:
    // where `--max-process-bytes` bounds the uploads in memory, each file keeps
    // the threshold and that bound holds for them all.
    let shared =
        crate::spill::config().enabled || UPLOAD_RAM_LIMIT.load(Ordering::Relaxed) == u64::MAX;
    let mut room = if shared {
        crate::spill::config().threshold
    } else {
        u64::MAX
    };
    let max_files = MAX_REQUEST_FILES.load(Ordering::Relaxed);
    loop {
        let mut len = [0u8; 4];
        if read_full(reader, &mut len)? < 4 {
            request_truncated = true;
            break;
        }
        let n = u32::from_be_bytes(len);
        if n == 0 {
            break;
        }
        if n > MAX_STREAM_NAME {
            return refused("filename too long");
        }
        if files.len() >= max_files {
            return refused(&format!(
                "more than {max_files} files in one request (--max-request-files)"
            ));
        }
        let mut raw = vec![0u8; n as usize];
        if read_full(reader, &mut raw)? < raw.len() {
            request_truncated = true;
            break;
        }
        let name = String::from_utf8_lossy(&raw).into_owned();

        let mut stream = Instream::new(reader, opts.max_scan_size);
        let mut ram = RamCharge::default();
        let held = match buffer_charged(&mut stream, &mut ram, room) {
            Ok(h) => h,
            // The temp file failed, not the client.
            Err(e) if is_spill_failure(&e) => return refused(&e.to_string()),
            Err(e) => return refused(&format!("stream read error: {e}")),
        };
        // Past a drain that stopped at its cap, or at end of input, the next
        // file's framing is not where the loop would look for it.
        let drained = stream.drain()?;
        let cut = drained == Rest::Unread || stream.truncated();
        if shared && let StreamPayload::Mem(v) = &held.payload {
            room = room.saturating_sub(v.len() as u64);
        }
        let upload = Upload {
            total: stream.total(),
            rest: drained,
            cut: stream.truncated(),
            held,
            _ram: ram,
        };
        files.push((name, upload));
        if cut {
            request_truncated = true;
            break;
        }
    }

    let rest = if request_truncated {
        Rest::Unread
    } else {
        Rest::Read
    };
    let work = Work::Files {
        files,
        truncated: request_truncated,
    };
    Ok(Received::Work(work, rest))
}

/// The reply to an `EXINSTREAM MULTI` whose files were received.
fn answer_files(
    db: &Scanner,
    opts: &ScanOptions,
    files: Vec<(String, Upload)>,
    request_truncated: bool,
) -> String {
    use serde_json::json;
    let mut names: Vec<String> = Vec::new();
    // `None` for a file the daemon could not hold.
    let mut payloads: Vec<Option<StreamPayload>> = Vec::new();
    let mut entries: Vec<serde_json::Value> = Vec::new();
    for (name, upload) in files {
        let Upload {
            held,
            total,
            rest,
            cut,
            ..
        } = upload;
        let fields = if cut {
            json!({"status": "ERROR", "reason": STREAM_CUT})
        } else {
            match scan_payload_timed(db, opts, &held, total, &name) {
                Ok((report, loc)) => verdict_fields(&size_counted(report, total, rest), loc),
                Err(e) => json!({"status": "ERROR", "reason": format!("scan error: {e}")}),
            }
        };
        entries.push(named_entry(&name, fields, None));
        names.push(name);
        // Only a whole file can be a part of a rejoined set.
        let whole = held.short.is_none() && held.payload.len() == total;
        payloads.push(whole.then_some(held.payload));
    }

    // Now the multi-volume pass, which is why these are sent together at all.
    // It reads back only the payloads whose names parse as parts.
    let held_bytes = |name: &str| {
        // First occurrence wins on a repeated name. Two files claiming one
        // volume position make the set ambiguous, and the collector refuses to
        // splice such a set rather than pick between them.
        let i = names
            .iter()
            .position(|n| n == name)
            .ok_or_else(|| io::Error::other("no such stream"))?;
        payloads[i]
            .as_ref()
            .ok_or_else(|| io::Error::other("stream was not held"))?
            .bytes_capped(opts.limits.max_buffer_bytes)?
            .ok_or_else(|| io::Error::other("stream too large to rejoin"))
    };
    // A part's own `clean` stands only if this pass ran, so a panic in it fails
    // the request.
    let verdicts = contained(|| {
        let mut verdicts = exav_core::analyze_volume_sets(db, &names, opts, held_bytes);
        // And the sets whose volumes carry their own headers (RAR, ZIP, CAB),
        // the heads of `.cab` streams being read to see whether they name a
        // neighbour.
        verdicts.extend(exav_core::analyze_split_sets(
            db,
            &names,
            opts,
            |name, head| {
                let mut data = held_bytes(name)?;
                if let Some(n) = head {
                    data.truncate(n);
                }
                Ok(data)
            },
        ));
        Ok(verdicts)
    });
    let verdicts = match verdicts {
        Ok(verdicts) => verdicts,
        Err(e) => return json_error(&format!("scan error: {e}")),
    };
    for v in verdicts {
        let Some(i) = names.iter().position(|n| *n == v.name) else {
            continue;
        };
        // The archive's verdict replaces the part's own `clean`: on its own the
        // part is a fragment, so that `clean` says only "this fragment is not
        // itself malware". A detection in the archive also replaces the part's
        // own `PARTIAL`, which says only that the fragment could not be read
        // whole. Any other verdict the part earned by itself stands.
        let found = v.report.verdict.category() == VerdictCategory::Infected;
        let own = &entries[i]["status"];
        if own != "OK" && !(found && own != "FOUND") {
            continue;
        }
        entries[i] = named_entry(&v.name, verdict_fields(&v.report, None), Some(&v.set));
    }
    let mut out = json!({"v": 1, "files": entries});
    if request_truncated {
        // The per-file verdicts above stand: those streams arrived whole. This
        // says the LIST is short: files the client meant to send never got here,
        // and a caller treating "every file came back clean" as "the batch is
        // clean" would be wrong about a batch it never fully sent.
        out["truncated"] = json!(true);
    }
    json_line(&out)
}

/// One `files[]` entry: `"name"` first, then the verdict fields, then `"set"`
/// when the verdict came from a rejoined archive rather than the file itself.
fn named_entry(name: &str, fields: serde_json::Value, set: Option<&str>) -> serde_json::Value {
    let mut o = serde_json::json!({ "name": name });
    if let Some(map) = fields.as_object() {
        for (k, val) in map {
            o[k.as_str()] = val.clone();
        }
    }
    if let Some(s) = set {
        o["set"] = serde_json::json!(s);
    }
    o
}

/// The verdict fields shared by the single-file and multi-file EXINSTREAM
/// replies. No envelope: the caller adds `"v"`/`"name"` as its shape needs.
fn verdict_fields(report: &ScanReport, location: Option<String>) -> serde_json::Value {
    let mut owned;
    let report = if report.verdict.category() == VerdictCategory::Partial {
        owned = report.clone();
        crate::policy::apply(&mut owned, crate::policy::current());
        &owned
    } else {
        report
    };
    // A partial that is left after `--partial-as` is `PARTIAL`, or `ERROR`
    // where the policy says so.
    let error = report.verdict.category() == VerdictCategory::Partial
        && crate::policy::current().for_tag(report.verdict.status_tag())
            == crate::policy::PartialStatus::Error;
    fields_of(report, location, error)
}

/// The fields of `report` as it stands: [`verdict_fields`] after
/// `--partial-as` has been applied. A partial is `ERROR` when `error`, else
/// `PARTIAL`.
fn fields_of(report: &ScanReport, location: Option<String>, error: bool) -> serde_json::Value {
    use serde_json::json;
    let v = &report.verdict;
    // `status` / `category` / `reason`: the same three names the one-shot
    // `--json` uses, so one schema describes both. The old `verdict`/`tag`/
    // `message` trio named the same things differently here, and its
    // `"unscannable"` collided with the *category* of that name: a
    // `{"verdict":"unscannable","tag":"PASSWORD-PROTECTED"}` read as a
    // contradiction.
    match v.category() {
        VerdictCategory::Clean => json!({"status": "OK"}),
        VerdictCategory::Infected => {
            let mut o = json!({
                "status": "FOUND",
                "signature": v.detail().unwrap_or_default(),
            });
            // `location` only for a nested hit; omitted for a top-level match.
            if let Some(l) = location {
                o["location"] = json!(l);
            }
            o
        }
        VerdictCategory::Partial => {
            let status = if error { "ERROR" } else { "PARTIAL" };
            let mut o = json!({"status": status, "category": v.status_tag()});
            if let Some(m) = v.detail() {
                o["reason"] = json!(m);
            }
            o
        }
    }
}

/// Render a scan verdict as one line of compact JSON for `EXINSTREAM`.
fn verdict_json(report: &ScanReport, location: Option<String>) -> String {
    versioned(&verdict_fields(report, location))
}

/// `fields` as the one-line reply, carrying the schema version.
fn versioned(fields: &serde_json::Value) -> String {
    // `"v"` is the schema version every reply carries. Key *order* is not part
    // of the contract: the object is serialised with sorted keys, and a JSON
    // consumer reads by name, so nothing here depends on where it lands.
    let mut o = serde_json::json!({"v": 1});
    if let Some(fields) = fields.as_object() {
        for (k, val) in fields {
            o[k.as_str()] = val.clone();
        }
    }
    json_line(&o)
}

fn json_error(message: &str) -> String {
    json_line(&serde_json::json!({"v": 1, "status": "ERROR", "reason": message}))
}

/// `reply` as one line of JSON that [`crate::shown_line`] leaves as it is: the
/// characters it would write as codes are escaped the way JSON does.
fn json_line(reply: &serde_json::Value) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    // Outside its strings, compact JSON has none of them. All are below U+FFFF.
    for c in reply.to_string().chars() {
        if exav_core::unpack::tree::unsafe_to_show(c) {
            let _ = write!(out, "\\u{:04x}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

/// The reason for a stream that ended before its terminator.
const STREAM_CUT: &str = "stream ended before its terminator";

/// A `Read` over a clamd INSTREAM chunk sequence: `<u32 be len><data>` repeated,
/// ended by a zero length. Presents the de-chunked payload as one stream.
struct Instream<'a, R: Read> {
    inner: &'a mut BufReader<R>,
    /// Bytes left in the current chunk.
    remaining: u32,
    /// True once the stream has ended, whether properly or not.
    done: bool,
    /// The stream ended WITHOUT its zero-length terminator: the client closed or
    /// was cut off part-way through. The bytes received are a prefix of the file
    /// the client meant to send, so a verdict on them is a verdict on something
    /// nobody chose to scan, and `OK` on a prefix is the shape of a bypass:
    /// send the benign head of a file, hang up, collect a clean answer. The
    /// caller must reply with an error instead.
    truncated: bool,
    total: u64,
    max: Option<u64>,
    over_limit: bool,
}

impl<'a, R: Read> Instream<'a, R> {
    fn new(inner: &'a mut BufReader<R>, max: Option<u64>) -> Self {
        Self {
            inner,
            remaining: 0,
            done: false,
            truncated: false,
            total: 0,
            max,
            over_limit: false,
        }
    }

    /// Whether the client's stream ended without its terminator.
    fn truncated(&self) -> bool {
        self.truncated
    }

    /// Read the next chunk length, setting `done` on the zero terminator.
    fn next_chunk(&mut self) -> io::Result<()> {
        let mut len = [0u8; 4];
        if read_full(self.inner, &mut len)? < 4 {
            // The client stopped before the terminator, either at a chunk
            // boundary or part-way through a length. A well-formed INSTREAM ends
            // with a zero-length chunk, so either way this is not the file the
            // client set out to send.
            self.done = true;
            self.truncated = true;
            return Ok(());
        }
        self.remaining = u32::from_be_bytes(len);
        if self.remaining == 0 {
            self.done = true;
        }
        Ok(())
    }

    /// Consume any remaining chunks up to the terminator (after every stream:
    /// a scan that stopped early, a stream past `--max-input-bytes` or the
    /// spill budget), up to [`MAX_DRAIN_BYTES`].
    ///
    /// Draining is a courtesy (it lets the connection carry another command
    /// instead of being reset), and a courtesy with no bound is a way to hold a
    /// worker. Every read completes inside the socket timeout, so the timeout
    /// never fires while a client keeps sending. The command's read time
    /// (`?request-secs=`) bounds it unless that is off; without either,
    /// one connection can occupy a slot for as long as it likes.
    ///
    /// Past the cap the reply still goes out, and the rest of the client's
    /// bytes are left unread: [`Rest::Unread`], after which the connection is
    /// closed.
    fn drain(&mut self) -> io::Result<Rest> {
        let mut sink = [0u8; 8192];
        let mut drained = 0u64;
        while !self.done {
            if drained >= MAX_DRAIN_BYTES {
                return Ok(Rest::Unread);
            }
            if self.remaining == 0 {
                self.next_chunk()?;
                continue;
            }
            let want = self.remaining.min(sink.len() as u32) as usize;
            let n = read_full(self.inner, &mut sink[..want])?;
            if n == 0 {
                self.done = true;
                self.truncated = true;
                break;
            }
            self.remaining -= n as u32;
            drained += n as u64;
            self.total += n as u64;
        }
        Ok(Rest::Read)
    }

    /// The stream's size: every byte received, including those past the
    /// limit that were only counted. A lower bound when `drain` stopped at
    /// its cap.
    fn total(&self) -> u64 {
        self.total
    }
}

impl<R: Read> Read for Instream<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.done || self.over_limit {
                return Ok(0);
            }
            if self.remaining == 0 {
                self.next_chunk()?;
                continue;
            }
            let want = self.remaining.min(buf.len() as u32) as usize;
            let n = self.inner.read(&mut buf[..want])?;
            if n == 0 {
                // EOF with `remaining` bytes still owed: the chunk header
                // promised data that never arrived.
                self.done = true;
                self.truncated = true;
                return Ok(0);
            }
            self.remaining -= n as u32;
            let before = self.total;
            self.total += n as u64;
            if let Some(max) = self.max
                && self.total > max
            {
                // Hand over up to one byte past the limit, so the payload
                // holds everything the scan looks at and shows it is over;
                // the rest is only counted, by `drain`.
                self.over_limit = true;
                return Ok((max + 1 - before) as usize);
            }
            return Ok(n);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    /// A reply is one write to the socket, its session number with it.
    #[test]
    fn a_reply_is_written_at_once() {
        struct Writes(Vec<Vec<u8>>);
        impl std::io::Write for Writes {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.push(buf.to_vec());
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut w = Writes(Vec::new());
        super::write_reply(&mut w, Some(3), b"stream: OK", super::Delim::Null).unwrap();
        assert_eq!(w.0, [b"3: stream: OK\0".to_vec()]);
    }

    /// The start line about the pool's memory: silent while the jobs and the
    /// database fit in the memory the host has, at the edge too, and past it
    /// it names the ways to bring it back.
    #[cfg(unix)]
    #[test]
    fn the_pool_memory_line_says_when_the_workers_pass_the_memory() {
        const MIB: u64 = 1 << 20;
        let line = |workers| super::pool_memory_line(4096 * MIB, 512 * MIB, workers, 256 * MIB);
        assert_eq!(line(1), None);
        assert_eq!(line(14), None, "14 x 256 + 512 is the 4096 MiB there are");
        let said = line(15).expect("past the edge");
        for want in [
            "15 workers x 256 MiB",
            "512 MiB database",
            "4096 MiB of memory",
            "--workers (EXAV_WORKERS)",
            "CPU limit",
        ] {
            assert!(said.contains(want), "{want}: {said}");
        }
        // Sums too big for 64 bits do not wrap round to a small one.
        assert!(super::pool_memory_line(u64::MAX, 0, usize::MAX, u64::MAX).is_some());
    }

    /// The share of a job, and the line that says it was lowered: the formula
    /// when the share is kept, and the floor when it is not.
    #[cfg(unix)]
    #[test]
    fn the_job_memory_line_says_when_the_floor_applies() {
        const MIB: u64 = 1 << 20;
        // Two thirds of 3072 MiB, less 512, over 3 workers.
        assert_eq!(super::job_memory_share(3072 * MIB, 3, 512 * MIB), 512 * MIB);
        // The database takes more than the memory there is.
        assert_eq!(super::job_memory_share(100 * MIB, 4, 512 * MIB), 0);
        assert_eq!(super::job_memory_share(0, 0, 0), 0);
        let kept = super::job_memory_line(2048 * MIB, 3, 512 * MIB, 512 * MIB);
        assert!(
            kept.contains("using 512 MiB per job (two thirds of RAM"),
            "{kept}"
        );
        assert!(!kept.contains("floor"), "{kept}");
        let floored = super::job_memory_line(2048 * MIB, 64, 100 * MIB, 512 * MIB);
        for want in [
            "2048 MiB x 64 workers",
            "the share would be 100 MiB (two thirds of RAM, less the 512 MiB shared database, over the workers)",
            "under the 256 MiB floor, so each worker gets 256 MiB",
        ] {
            assert!(floored.contains(want), "{want}: {floored}");
        }
        assert!(!floored.contains("using"), "{floored}");
    }

    /// A listener's line reaches stderr in one write, newline included: another
    /// process writing to the same stderr cannot land inside it.
    #[test]
    fn an_announced_line_is_one_write() {
        struct Writes(Vec<Vec<u8>>);
        impl std::io::Write for Writes {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.push(buf.to_vec());
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut out = Writes(Vec::new());
        super::announce_to(&mut out, "exav: daemon listening on tcp:127.0.0.1:1");
        assert_eq!(
            out.0,
            [b"exav: daemon listening on tcp:127.0.0.1:1\n".to_vec()]
        );
    }

    /// A worker waits on every address: it gets the one that is ready, takes
    /// them in turn when several are, and stops when its generation is retired.
    #[test]
    fn a_wait_on_several_listeners_names_the_ready_one_in_turn() {
        use std::io::Write as _;
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;
        let (mut peer_a, a) = UnixStream::pair().unwrap();
        let (mut peer_b, b) = UnixStream::pair().unwrap();
        let (peer_retire, retire) = UnixStream::pair().unwrap();
        let fds = [a.as_raw_fd(), b.as_raw_fd()];
        let wait = |first| super::await_any(&fds, first, retire.as_raw_fd());

        peer_b.write_all(b"x").unwrap();
        assert_eq!(wait(0), Some(1), "only the second is ready");
        peer_a.write_all(b"x").unwrap();
        assert_eq!(wait(0), Some(0), "both ready: from the first");
        assert_eq!(wait(1), Some(1), "both ready: from the second");
        drop(peer_retire);
        assert_eq!(wait(0), None, "a retired generation outranks a connection");
    }

    /// `--max-scan-secs` is an operator's number, and a database's build time is
    /// text from a file: neither may panic the supervisor or a connection.
    #[test]
    fn a_scan_time_limit_as_wide_as_a_duration_gets_a_grace_not_a_panic() {
        let g = super::retire_grace(std::time::Duration::MAX);
        assert!(g >= std::time::Duration::from_secs(5));
    }

    /// A limit of `u64::MAX` seconds wrapped to -1 as a `time_t`, which the
    /// kernel refuses, and the run went on with no limit at all.
    #[test]
    fn a_scan_time_limit_past_time_t_still_arms_the_timer() {
        let armed = |it: &libc::itimerval| it.it_value.tv_sec > 0;
        let read = || {
            // SAFETY: `itimerval` is two `timeval`s of integers, for which
            // all-zero bytes are valid.
            let mut it: libc::itimerval = unsafe { std::mem::zeroed() };
            // SAFETY: `getitimer` writes the local `it`.
            unsafe { libc::getitimer(libc::ITIMER_REAL, &mut it) };
            it
        };
        super::set_timer(std::time::Duration::from_secs(u64::MAX));
        let set = armed(&read());
        super::set_timer(std::time::Duration::ZERO);
        assert!(set, "the timer was armed");
        assert!(!armed(&read()), "and disarmed again");
    }

    #[test]
    fn a_build_time_with_a_huge_year_is_returned_unchanged() {
        let t = "17 Jul 9223372036854775807 06-24 +0000";
        assert_eq!(super::ctime_from_btime(t), t);
    }

    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;

    fn eicar() -> &'static [u8] {
        exav_core::unpack::eicar()
    }

    /// The lines of a `CONTSCAN` of `path`, collected.
    fn scan_tree(db: &Scanner, opts: &ScanOptions, path: &str) -> Vec<String> {
        let mut out = Vec::new();
        super::scan_tree(db, opts, Path::new(path), &mut |l| {
            out.push(String::from_utf8_lossy(&l).into_owned());
            Ok(())
        })
        .unwrap();
        out
    }

    /// The lines of an `ALLMATCHSCAN` of `path`, collected.
    fn scan_tree_allmatch(db: &Scanner, opts: &ScanOptions, path: &str) -> Vec<String> {
        let mut out = Vec::new();
        super::scan_tree_allmatch(db, opts, Path::new(path), &mut |l| {
            out.push(String::from_utf8_lossy(&l).into_owned());
            Ok(())
        })
        .unwrap();
        out
    }

    /// The in-core extraction budget must fit inside the memory a job is
    /// granted, so a size limit is *reported* rather than the worker being
    /// killed for reaching it.
    ///
    /// This is the ordering the whole three-layer design rests on, and it held
    /// only by coincidence: with the default 1 GiB budget and the ~750 MiB a
    /// four-worker pool grants on a 6 GiB host, the kernel won. 48 aborts in an
    /// 8,978-file run came from exactly that inversion.
    #[test]
    fn the_extraction_budget_is_clamped_to_what_a_job_is_granted() {
        let mut opts = ScanOptions::default();
        opts.limits.max_extracted_bytes = 1024 << 20;
        opts.limits.max_buffer_bytes = 256 << 20;

        fit_limits_to_job_memory(&mut opts, 750 << 20);
        assert!(
            opts.limits.max_extracted_bytes < 750 << 20,
            "budget {} MiB is not inside the {} MiB grant",
            opts.limits.max_extracted_bytes >> 20,
            750,
        );
        assert!(
            opts.limits.max_buffer_bytes <= opts.limits.max_extracted_bytes,
            "one member may not exceed the whole extraction budget"
        );
    }

    /// Every cap on what a scan holds fits the grant, not only the total: the
    /// engine reads an object whole up to `max_buffer_bytes`, and a total
    /// already under the grant says nothing about one object's cap.
    #[test]
    fn every_holding_cap_fits_the_grant() {
        let mut opts = ScanOptions::default();
        opts.limits.max_extracted_bytes = 1024 << 20;
        opts.limits.max_buffer_bytes = 256 << 20;
        fit_limits_to_job_memory(&mut opts, 300 << 20);
        assert_eq!(opts.limits.max_buffer_bytes, 75 << 20);
        assert_eq!(opts.limits.max_extracted_bytes, 104 << 20);

        let mut opts = ScanOptions::default();
        opts.limits.max_extracted_bytes = 100 << 20;
        opts.limits.max_buffer_bytes = u64::MAX;
        fit_limits_to_job_memory(&mut opts, 1000 << 20);
        assert_eq!(opts.limits.max_extracted_bytes, 100 << 20);
        assert_eq!(opts.limits.max_buffer_bytes, 250 << 20);

        // A format's own cap fits too, and the total leaves room for it.
        let mut opts = ScanOptions::default();
        opts.limits.max_extracted_bytes = 1024 << 20;
        opts.limits.max_buffer_bytes = 16 << 20;
        let ntfs = exav_core::unpack::Format::Ntfs;
        let own = opts.limits.per_format.entry(ntfs).or_default();
        own.max_buffer_bytes = Some(1 << 30);
        fit_limits_to_job_memory(&mut opts, 300 << 20);
        assert_eq!(
            opts.limits.per_format[&ntfs].max_buffer_bytes,
            Some(75 << 20)
        );
        assert_eq!(opts.limits.max_extracted_bytes, 104 << 20);
    }

    /// The cache of an object read in place and an HTTP request are held
    /// memory too: an eighth of the grant each at most.
    #[test]
    fn the_cache_and_the_request_fit_the_grant() {
        let mut opts = ScanOptions::default();
        opts.object_cache_bytes = 1 << 30;
        opts.http_request_bytes = 1 << 30;
        fit_limits_to_job_memory(&mut opts, 400 << 20);
        assert_eq!(opts.object_cache_bytes, 50 << 20);
        assert_eq!(opts.http_request_bytes, 50 << 20);
        let mut opts = ScanOptions::default();
        fit_limits_to_job_memory(&mut opts, 818 << 20);
        assert_eq!(opts.object_cache_bytes, 32 << 20);
    }

    /// From live archives scanned with objects allowed up to 2000M in 2 GiB
    /// workers: a ~420 MB member read whole was matched through copies of it
    /// (since removed) and the worker died on the allocation. What matching
    /// still takes beside an object, the image hash's pixels, grey copy and
    /// resize (twice an object) plus a bounded lowercase copy, must fit what
    /// the job gets.
    #[test]
    fn an_object_and_what_matching_it_takes_fit_the_grant() {
        let job = 2048u64 << 20;
        let mut opts = ScanOptions::default();
        opts.limits.max_extracted_bytes = 2000 << 20;
        opts.limits.max_buffer_bytes = 2000 << 20;
        fit_limits_to_job_memory(&mut opts, job);
        let object = opts.limits.max_buffer_bytes;
        assert!(opts.limits.max_extracted_bytes + 2 * object + exav_core::LOWERCASE_COPY_MAX < job);
    }

    /// The default 2 GiB job leaves the default and `--clamav-compat` limits
    /// as they are.
    #[test]
    fn the_default_grant_keeps_the_default_limits() {
        for opts in [ScanOptions::default(), ScanOptions::clamav_compat()] {
            let mut fitted = opts.clone();
            fit_limits_to_job_memory(&mut fitted, 2048 << 20);
            assert_eq!(
                fitted.limits.max_extracted_bytes,
                opts.limits.max_extracted_bytes
            );
            assert_eq!(fitted.limits.max_buffer_bytes, opts.limits.max_buffer_bytes);
        }
    }

    /// A child that entered its generation and then drops it, as a panic
    /// unwinding out of a worker does, closes the write end once: a descriptor
    /// that took its number meanwhile stays open.
    #[test]
    fn a_generation_entered_then_dropped_closes_its_write_end_once() {
        use std::os::fd::AsRawFd;
        let g = Generation::new().unwrap();
        let n = g.notice.borrow().as_ref().unwrap().as_raw_fd();
        // SAFETY: `fork` has no memory precondition. The child is alone in its
        // process, so no other thread takes `n` once it is closed, and it makes
        // only async-signal-safe calls (`close`, `open`, `dup2`, `fcntl`,
        // `_exit`), as POSIX requires of the child of a threaded process.
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            g.enter();
            // SAFETY: `open` takes a NUL-terminated path; `dup2` and `fcntl`
            // take descriptor numbers and fail on a bad one; `_exit` ends the
            // child without running the parent's destructors again.
            unsafe {
                let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
                libc::dup2(null, n);
                drop(g);
                libc::_exit(i32::from(libc::fcntl(n, libc::F_GETFD) == -1));
            }
        }
        assert!(pid > 0, "fork: {}", io::Error::last_os_error());
        drop(g);
        let mut status = 0;
        // SAFETY: waits for the child forked above, into a local.
        let reaped = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(reaped, pid);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "dropping the generation closed descriptor {n} a second time"
        );
    }

    /// A signal that lands while the supervisor is awake (reaping, reloading)
    /// still cuts its next nap short, so a crashed worker is replaced and a
    /// `RELOAD` served at once rather than a tick later. SIGUSR2 stands in for
    /// SIGCHLD so the children other tests spawn do not reach the handler.
    #[test]
    fn a_signal_before_the_nap_ends_it() {
        arm_wakeup().unwrap();
        // SAFETY: `on_sigchld` is async-signal-safe, as its doc says.
        unsafe { install_handler(libc::SIGUSR2, on_sigchld) };
        // SAFETY: raises a signal on this thread; its handler only wakes.
        unsafe {
            libc::raise(libc::SIGUSR2);
        }
        let start = std::time::Instant::now();
        nap(SUPERVISOR_TICK);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "slept {:?} after the signal",
            start.elapsed()
        );
    }

    /// The ceiling is the one on this process's own cgroup and its ancestors,
    /// not whatever sits at the mount root.
    #[test]
    fn the_cgroup_limit_is_read_where_the_process_lives() {
        let files: std::collections::HashMap<&str, &str> = [
            ("/sys/fs/cgroup/memory.max", "max\n"),
            ("/sys/fs/cgroup/system.slice/memory.max", "8589934592\n"),
            (
                "/sys/fs/cgroup/system.slice/exav.service/memory.max",
                "max\n",
            ),
            (
                "/sys/fs/cgroup/memory/memory.limit_in_bytes",
                "9223372036854771712\n",
            ),
            (
                "/sys/fs/cgroup/memory/docker/abc/memory.limit_in_bytes",
                "1073741824\n",
            ),
        ]
        .into_iter()
        .collect();
        let read = |p: &str| files.get(p).map(|s| s.to_string());

        // A service under a slice with a limit: the slice's limit applies.
        let v2 = "0::/system.slice/exav.service\n";
        assert_eq!(cgroup_limit_from(v2, read), Some(8 << 30));
        // A container with its own namespace sees itself at the root.
        assert_eq!(cgroup_limit_from("0::/\n", read), None);
        // v1, memory controller listed with others.
        let v1 = "5:cpu,cpuacct:/docker/abc\n4:memory:/docker/abc\n";
        assert_eq!(cgroup_limit_from(v1, read), Some(1 << 30));
        // A v1 path this mount does not show falls back to the mount root.
        let v1 = "4:memory:/elsewhere\n";
        assert_eq!(cgroup_limit_from(v1, read), None);
    }

    /// A file added with the very timestamps already there, as a coarse clock
    /// stamps one written within a tick of the baseline, is a change; so is a
    /// file put back with an older mtime. Nothing changed is no change.
    #[test]
    fn a_source_is_watched_by_more_than_its_newest_mtime() {
        use std::time::{Duration, SystemTime};
        let dir = crate::tmpfile::TempDir::new().unwrap();
        let t = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let file = |name: &str, body: &str, mtime: SystemTime| {
            std::fs::write(dir.path().join(name), body).unwrap();
            let f = std::fs::File::options()
                .write(true)
                .open(dir.path().join(name))
                .unwrap();
            f.set_modified(mtime).unwrap();
        };
        let pin_dir = || {
            let d = std::fs::File::open(dir.path()).unwrap();
            d.set_modified(t).unwrap();
        };
        file("test.ndb", "a", t);
        pin_dir();
        let mut watch = Watch::new(dir.path().to_path_buf());
        assert!(!watch.changed());

        file("more.ndb", "b", t);
        pin_dir();
        assert!(watch.changed(), "a file added with the same timestamps");
        assert!(!watch.changed());

        file("more.ndb", "b", t - Duration::from_secs(60));
        assert!(watch.changed(), "an older mtime");
        assert!(!watch.changed());

        // Swapped in by a rename: the same name, size and timestamps, another
        // file. In a directory, and as a single database file.
        file("swap.tmp", "c", t - Duration::from_secs(60));
        std::fs::rename(dir.path().join("swap.tmp"), dir.path().join("more.ndb")).unwrap();
        pin_dir();
        assert!(watch.changed(), "a file swapped in by a rename");
        let db = dir.path().join("more.ndb");
        let mut watch = Watch::new(db.clone());
        file("swap.tmp", "d", t - Duration::from_secs(60));
        std::fs::rename(dir.path().join("swap.tmp"), &db).unwrap();
        assert!(watch.changed(), "a database file swapped in by a rename");
    }

    /// Clamping only ever lowers: a generous grant must leave the operator's
    /// configuration exactly as they set it.
    #[test]
    fn a_job_with_room_to_spare_keeps_the_configured_budget() {
        let mut opts = ScanOptions::default();
        opts.limits.max_extracted_bytes = 512 << 20;
        opts.limits.max_buffer_bytes = 256 << 20;
        let (before_total, before_buffer) = (
            opts.limits.max_extracted_bytes,
            opts.limits.max_buffer_bytes,
        );

        fit_limits_to_job_memory(&mut opts, 8192 << 20);
        assert_eq!(opts.limits.max_extracted_bytes, before_total);
        assert_eq!(opts.limits.max_buffer_bytes, before_buffer);
    }

    /// Spawn a handler on one end of a socket pair; return the client end.
    fn serve() -> UnixStream {
        serve_allow_http_scan(false)
    }

    /// Spawn a handler as [`serve`], with `SCANURL` fetching honoured or not.
    fn serve_allow_http_scan(allow_http_scan: bool) -> UnixStream {
        let (client, server) = UnixStream::pair().unwrap();
        let db = Scanner::builtin();
        let opts = ScanOptions::default();
        std::thread::spawn(move || {
            let reader = AncillaryReader::new(&server);
            let _ = handle_conn(
                reader,
                &server,
                &db,
                &opts,
                &|| {},
                &|| {},
                &|| {},
                &|| false,
                allow_http_scan,
                Reads::with_command(None),
            );
        });
        client
    }

    fn frame(data: &[u8]) -> Vec<u8> {
        let mut v = (data.len() as u32).to_be_bytes().to_vec();
        v.extend_from_slice(data);
        v.extend_from_slice(&0u32.to_be_bytes());
        v
    }

    /// One command on a fresh connection; read the reply terminated by `delim`
    /// (the daemon closes after a single non-session command).
    fn one(send: &[u8], delim: u8) -> String {
        one_allow_http_scan(send, delim, false)
    }

    /// One command on a fresh connection as [`one`], with `SCANURL` honoured
    /// or refused.
    fn one_allow_http_scan(send: &[u8], delim: u8, allow_http_scan: bool) -> String {
        String::from_utf8_lossy(&one_raw(send, delim, allow_http_scan)).into_owned()
    }

    /// The bytes of the reply [`one`] reads, without its terminator.
    fn one_raw(send: &[u8], delim: u8, allow_http_scan: bool) -> Vec<u8> {
        let mut w = serve_allow_http_scan(allow_http_scan);
        let mut r = BufReader::new(w.try_clone().unwrap());
        w.write_all(send).unwrap();
        w.flush().unwrap();
        let mut buf = Vec::new();
        r.read_until(delim, &mut buf).unwrap();
        if buf.last() == Some(&delim) {
            buf.pop();
        }
        buf
    }

    fn instream_msg(data: &[u8]) -> Vec<u8> {
        let mut m = b"zINSTREAM\0".to_vec();
        m.extend(frame(data));
        m
    }

    fn exinstream_msg(data: &[u8]) -> Vec<u8> {
        let mut m = b"zEXINSTREAM\0".to_vec();
        m.extend(frame(data));
        m
    }

    /// One command on a fresh connection using a custom `ScanOptions`.
    /// Send `send`, then half-close, the way a client that stops part-way
    /// through actually behaves: the server sees EOF rather than waiting for
    /// bytes that will never come. Without the shutdown the server blocks in
    /// `read_full` and the test hangs instead of failing.
    fn one_half_closed(send: &[u8], delim: u8) -> String {
        let (mut client, server) = UnixStream::pair().unwrap();
        let db = Scanner::builtin();
        let opts = ScanOptions::default();
        std::thread::spawn(move || {
            let reader = AncillaryReader::new(&server);
            let _ = handle_conn(
                reader,
                &server,
                &db,
                &opts,
                &|| {},
                &|| {},
                &|| {},
                &|| false,
                false,
                Reads::with_command(None),
            );
        });
        let mut r = BufReader::new(client.try_clone().unwrap());
        client.write_all(send).unwrap();
        client.flush().unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let mut buf = Vec::new();
        r.read_until(delim, &mut buf).unwrap();
        if buf.last() == Some(&delim) {
            buf.pop();
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn one_with(send: &[u8], delim: u8, opts: ScanOptions) -> String {
        let (mut client, server) = UnixStream::pair().unwrap();
        let db = Scanner::builtin();
        std::thread::spawn(move || {
            let reader = AncillaryReader::new(&server);
            let _ = handle_conn(
                reader,
                &server,
                &db,
                &opts,
                &|| {},
                &|| {},
                &|| {},
                &|| false,
                false,
                Reads::with_command(None),
            );
        });
        let mut r = BufReader::new(client.try_clone().unwrap());
        client.write_all(send).unwrap();
        client.flush().unwrap();
        let mut buf = Vec::new();
        r.read_until(delim, &mut buf).unwrap();
        if buf.last() == Some(&delim) {
            buf.pop();
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    // A WinZip-AES-encrypted `.zip` (member `secret.txt`) whose password is NOT in
    // exav's built-in crack list, so it stays password-protected (Python pyzipper).
    const ZIP_ENCRYPTED: &[u8] = &[
        80, 75, 3, 4, 20, 0, 1, 0, 99, 0, 110, 191, 244, 92, 0, 0, 0, 0, 98, 0, 0, 0, 68, 0, 0, 0,
        10, 0, 11, 0, 115, 101, 99, 114, 101, 116, 46, 116, 120, 116, 1, 153, 7, 0, 2, 0, 65, 69,
        3, 8, 0, 120, 66, 88, 172, 93, 251, 129, 161, 38, 115, 22, 250, 22, 191, 47, 17, 190, 137,
        204, 88, 222, 212, 135, 250, 93, 233, 195, 111, 201, 62, 52, 85, 104, 162, 35, 193, 74,
        126, 203, 204, 215, 217, 57, 104, 3, 45, 230, 104, 142, 131, 151, 224, 83, 15, 227, 187,
        255, 32, 117, 59, 209, 121, 227, 46, 15, 41, 174, 124, 135, 85, 69, 132, 135, 45, 50, 163,
        38, 6, 248, 241, 54, 111, 216, 138, 215, 134, 100, 248, 99, 248, 49, 84, 220, 171, 177,
        119, 57, 208, 80, 75, 1, 2, 20, 3, 20, 0, 1, 0, 99, 0, 110, 191, 244, 92, 0, 0, 0, 0, 98,
        0, 0, 0, 68, 0, 0, 0, 10, 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 128, 1, 0, 0, 0, 0, 115, 101,
        99, 114, 101, 116, 46, 116, 120, 116, 1, 153, 7, 0, 2, 0, 65, 69, 3, 8, 0, 80, 75, 5, 6, 0,
        0, 0, 0, 1, 0, 1, 0, 67, 0, 0, 0, 149, 0, 0, 0, 0, 0,
    ];

    // Real DEFLATE ZIPs (generated by Python's zipfile). Compressed so the EICAR
    // is NOT visible to a flat scan of the container, forcing real extraction of
    // each level, which is what exercises the nested-location chain.
    // `ZIP_EICAR_INSIDE`: a `.zip` with member `inside.txt` = EICAR.
    const ZIP_EICAR_INSIDE: &[u8] = &[
        80, 75, 3, 4, 20, 0, 0, 0, 8, 0, 230, 190, 244, 92, 60, 207, 81, 104, 70, 0, 0, 0, 68, 0,
        0, 0, 10, 0, 0, 0, 105, 110, 115, 105, 100, 101, 46, 116, 120, 116, 139, 48, 245, 87, 12,
        80, 117, 112, 12, 136, 54, 137, 9, 136, 138, 48, 53, 209, 8, 136, 211, 52, 119, 118, 214,
        52, 175, 85, 113, 245, 116, 118, 12, 210, 13, 14, 113, 244, 115, 113, 12, 114, 209, 117,
        244, 11, 241, 12, 243, 12, 10, 13, 214, 13, 113, 13, 14, 209, 117, 243, 244, 113, 85, 84,
        241, 208, 246, 208, 2, 0, 80, 75, 1, 2, 20, 3, 20, 0, 0, 0, 8, 0, 230, 190, 244, 92, 60,
        207, 81, 104, 70, 0, 0, 0, 68, 0, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 128, 1, 0, 0,
        0, 0, 105, 110, 115, 105, 100, 101, 46, 116, 120, 116, 80, 75, 5, 6, 0, 0, 0, 0, 1, 0, 1,
        0, 56, 0, 0, 0, 110, 0, 0, 0, 0, 0,
    ];
    // `ZIP_IN_ZIP_EICAR`: a `.zip` whose member `inner.zip` is itself a DEFLATE
    // zip with member `inside.txt` = EICAR (two compressed levels).
    const ZIP_IN_ZIP_EICAR: &[u8] = &[
        80, 75, 3, 4, 20, 0, 0, 0, 8, 0, 230, 190, 244, 92, 166, 221, 172, 86, 140, 0, 0, 0, 188,
        0, 0, 0, 9, 0, 0, 0, 105, 110, 110, 101, 114, 46, 122, 105, 112, 11, 240, 102, 102, 17, 97,
        96, 96, 224, 96, 120, 182, 239, 75, 140, 205, 249, 192, 12, 55, 32, 207, 5, 136, 185, 128,
        56, 51, 175, 56, 51, 37, 85, 175, 164, 162, 164, 219, 224, 107, 56, 79, 64, 105, 1, 79,
        135, 89, 39, 103, 71, 151, 129, 233, 69, 142, 142, 203, 38, 229, 101, 215, 76, 214, 135,
        22, 126, 45, 41, 227, 185, 196, 203, 87, 248, 165, 184, 144, 167, 232, 98, 233, 23, 238,
        143, 60, 159, 121, 184, 120, 175, 241, 22, 242, 242, 93, 44, 253, 252, 165, 48, 52, 228,
        227, 133, 111, 23, 152, 24, 2, 188, 25, 153, 68, 152, 113, 219, 7, 3, 13, 140, 12, 40, 182,
        7, 120, 179, 178, 129, 68, 24, 129, 208, 2, 72, 231, 129, 85, 1, 0, 80, 75, 1, 2, 20, 3,
        20, 0, 0, 0, 8, 0, 230, 190, 244, 92, 166, 221, 172, 86, 140, 0, 0, 0, 188, 0, 0, 0, 9, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 128, 1, 0, 0, 0, 0, 105, 110, 110, 101, 114, 46, 122, 105,
        112, 80, 75, 5, 6, 0, 0, 0, 0, 1, 0, 1, 0, 55, 0, 0, 0, 179, 0, 0, 0, 0, 0,
    ];

    #[test]
    fn instream_extracts_archives() {
        // INSTREAM must detect malware INSIDE an archive, as clamd does; a
        // flat-only scan of the stream is not enough. EICAR is DEFLATE-compressed inside
        // the zip, so a flat scan of the raw stream can't see it: extraction is
        // required.
        let r = one(&instream_msg(ZIP_EICAR_INSIDE), 0);
        assert!(
            r.contains("FOUND"),
            "INSTREAM must extract the zip; got {r}"
        );
    }

    #[test]
    fn exinstream_clean() {
        assert_eq!(
            one(&exinstream_msg(b"totally benign content"), 0),
            r#"{"status":"OK","v":1}"#
        );
    }

    #[test]
    fn exinstream_eicar_top_level_no_location() {
        let r = one(&exinstream_msg(eicar()), 0);
        assert!(r.contains(r#""status":"FOUND""#), "got {r}");
        assert!(r.contains(r#""signature":"#), "got {r}");
        assert!(
            !r.contains("location"),
            "top-level hit must have no location: {r}"
        );
    }

    #[test]
    fn exinstream_eicar_in_zip_has_location() {
        let r = one(&exinstream_msg(ZIP_EICAR_INSIDE), 0);
        assert!(r.contains(r#""status":"FOUND""#), "got {r}");
        assert!(r.contains(r#""location":"inside.txt""#), "got {r}");
    }

    #[test]
    fn exinstream_zip_in_zip_full_path() {
        let r = one(&exinstream_msg(ZIP_IN_ZIP_EICAR), 0);
        assert!(r.contains(r#""status":"FOUND""#), "got {r}");
        assert!(
            r.contains(r#""location":"inner.zip/inside.txt""#),
            "nested path chain expected, got {r}"
        );
    }

    /// Build an `EXINSTREAM MULTI` request from `(name, bytes)` pairs.
    fn exinstream_multi_msg(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut m = b"zEXINSTREAM MULTI\0".to_vec();
        for (name, data) in files {
            m.extend((name.len() as u32).to_be_bytes());
            m.extend_from_slice(name.as_bytes());
            m.extend(frame(data));
        }
        m.extend(0u32.to_be_bytes());
        m
    }

    /// Cut a blob into `n` roughly equal pieces named as a byte-split set.
    fn split_set(stem: &str, blob: &[u8], n: usize) -> Vec<(String, Vec<u8>)> {
        let each = blob.len().div_ceil(n);
        blob.chunks(each)
            .enumerate()
            .map(|(i, c)| (format!("{stem}.zip.{:03}", i + 1), c.to_vec()))
            .collect()
    }

    /// A ZIP of `(name, method, bytes)` members, each holding its bytes as
    /// given, central directory included.
    fn zip_members(members: &[(&str, u16, &[u8])]) -> Vec<u8> {
        let crc = |data: &[u8]| {
            let mut c = !0u32;
            for &b in data {
                c ^= u32::from(b);
                for _ in 0..8 {
                    c = if c & 1 != 0 {
                        (c >> 1) ^ 0xEDB8_8320
                    } else {
                        c >> 1
                    };
                }
            }
            !c
        };
        let (mut out, mut cd) = (Vec::new(), Vec::new());
        for (name, method, data) in members {
            let fields = |v: &mut Vec<u8>| {
                v.extend_from_slice(&[20, 0, 0, 0]); // version needed, flags
                v.extend_from_slice(&method.to_le_bytes());
                v.extend_from_slice(&[0; 4]); // time, date
                v.extend_from_slice(&crc(data).to_le_bytes());
                v.extend_from_slice(&(data.len() as u32).to_le_bytes());
                v.extend_from_slice(&(data.len() as u32).to_le_bytes());
                v.extend_from_slice(&(name.len() as u16).to_le_bytes());
                v.extend_from_slice(&[0, 0]); // extra length
            };
            cd.extend_from_slice(b"PK\x01\x02\x14\x00");
            fields(&mut cd);
            cd.extend_from_slice(&[0; 10]); // comment length, disk, attributes
            cd.extend_from_slice(&(out.len() as u32).to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b"PK\x03\x04");
            fields(&mut out);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);
        }
        let n = (members.len() as u16).to_le_bytes();
        let cd_at = (out.len() as u32).to_le_bytes();
        let cd_len = (cd.len() as u32).to_le_bytes();
        out.extend_from_slice(&cd);
        out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
        out.extend_from_slice(&[n[0], n[1], n[0], n[1]]);
        out.extend_from_slice(&cd_len);
        out.extend_from_slice(&cd_at);
        out.extend_from_slice(&[0, 0]);
        out
    }

    /// A split ZIP whose first part alone is `PARTIAL`: it holds a member in
    /// WavPack (method 97), which exav does not decode. The second member is
    /// EICAR, stored, cut through by the split, so no part alone is found.
    fn split_set_partial_alone() -> Vec<(String, Vec<u8>)> {
        let blob = zip_members(&[("a.bin", 97, &[0x5a; 64]), ("e.txt", 0, eicar())]);
        let parts = split_set("mixed", &blob, 2);
        let at = blob
            .windows(eicar().len())
            .position(|w| w == eicar())
            .unwrap();
        assert!(at < parts[0].1.len() && at + eicar().len() > parts[0].1.len());
        parts
    }

    #[test]
    fn exinstream_multi_reports_one_entry_per_file() {
        let r = one(
            &exinstream_multi_msg(&[("a.txt", b"hello"), ("b.txt", eicar())]),
            0,
        );
        let v: serde_json::Value = serde_json::from_str(&r).unwrap_or_else(|e| panic!("{e}: {r}"));
        let files = v["files"].as_array().expect("files array");
        assert_eq!(files.len(), 2, "got {r}");
        assert_eq!(files[0]["name"], "a.txt");
        assert_eq!(files[0]["status"], "OK");
        assert_eq!(files[1]["name"], "b.txt");
        assert_eq!(files[1]["status"], "FOUND", "got {r}");
    }

    #[test]
    fn exinstream_multi_rejoins_a_split_archive() {
        // The reason the verb exists. Each part on its own is clean (asserted
        // below), so three separate EXINSTREAM calls would all reply `OK` and
        // the archive's content would never be reported.
        let parts = split_set("payload", ZIP_EICAR_INSIDE, 3);
        for (name, part) in &parts {
            let solo = one(&exinstream_msg(part), 0);
            assert!(
                solo.contains(r#""status":"OK""#),
                "{name} is not clean alone, so the fixture proves nothing: {solo}"
            );
        }
        let msg = exinstream_multi_msg(
            &parts
                .iter()
                .map(|(n, d)| (n.as_str(), d.as_slice()))
                .collect::<Vec<_>>(),
        );
        let r = one(&msg, 0);
        let v: serde_json::Value = serde_json::from_str(&r).unwrap_or_else(|e| panic!("{e}: {r}"));
        let files = v["files"].as_array().expect("files array");
        assert_eq!(files.len(), 3, "got {r}");
        for f in files {
            assert_eq!(f["status"], "FOUND", "every part is a piece of it: {r}");
            assert_eq!(f["set"], "payload.zip", "named for the archive: {r}");
        }
    }

    #[test]
    fn exinstream_multi_reports_a_found_set_on_a_part_partial_alone() {
        // A part's own `PARTIAL` is about the part; the archive it belongs to
        // is infected, and that is what the part has to report.
        let parts = split_set_partial_alone();
        let solo: Vec<_> = parts
            .iter()
            .map(|(_, p)| one(&exinstream_msg(p), 0))
            .collect();
        assert!(
            solo[0].contains(r#""status":"PARTIAL""#),
            "the first part alone: {}",
            solo[0]
        );
        assert!(
            solo.iter().all(|s| !s.contains(r#""status":"FOUND""#)),
            "{solo:?}"
        );
        let msg = exinstream_multi_msg(
            &parts
                .iter()
                .map(|(n, d)| (n.as_str(), d.as_slice()))
                .collect::<Vec<_>>(),
        );
        let r = one(&msg, 0);
        let v: serde_json::Value = serde_json::from_str(&r).unwrap_or_else(|e| panic!("{e}: {r}"));
        let files = v["files"].as_array().expect("files array");
        assert_eq!(files.len(), 2, "got {r}");
        for f in files {
            assert_eq!(f["status"], "FOUND", "every part is a piece of it: {r}");
            assert_eq!(f["set"], "mixed.zip", "named for the archive: {r}");
        }
    }

    #[test]
    fn exinstream_multi_reports_a_set_with_a_hole() {
        // The parts were withheld from the scan to be rejoined and then could
        // not be. Replying `clean` would hide an archive nothing can read.
        let parts = split_set("gap", ZIP_EICAR_INSIDE, 3);
        let r = one(
            &exinstream_multi_msg(&[
                (parts[0].0.as_str(), parts[0].1.as_slice()),
                (parts[2].0.as_str(), parts[2].1.as_slice()),
            ]),
            0,
        );
        let v: serde_json::Value = serde_json::from_str(&r).unwrap_or_else(|e| panic!("{e}: {r}"));
        for f in v["files"].as_array().expect("files array") {
            assert_eq!(f["status"], "PARTIAL", "got {r}");
        }
    }

    #[test]
    fn exinstream_multi_leaves_a_lone_numbered_file_alone() {
        // Plenty of ordinary files end in `.001`. One part is not a set.
        let r = one(&exinstream_multi_msg(&[("notes.dat.001", b"hello")]), 0);
        let v: serde_json::Value = serde_json::from_str(&r).unwrap_or_else(|e| panic!("{e}: {r}"));
        let files = v["files"].as_array().expect("files array");
        assert_eq!(files.len(), 1);
        assert_eq!(files[0]["status"], "OK", "got {r}");
    }

    #[test]
    fn bare_exinstream_is_unchanged_by_the_multi_verb() {
        // The single-file form must keep its exact reply shape: a client that
        // never sends MULTI must not be able to tell this landed.
        assert_eq!(
            one(&exinstream_msg(b"hello"), 0),
            r#"{"status":"OK","v":1}"#
        );
    }

    #[test]
    fn exinstream_refuses_an_option_it_does_not_know() {
        for option in ["MULTI X", "THUMBS=256", "MULTI THUMBNAIL=256"] {
            let mut m = format!("zEXINSTREAM {option}\0").into_bytes();
            m.extend(frame(b"hello"));
            assert_eq!(
                one(&m, 0),
                r#"{"reason":"unknown EXINSTREAM option","status":"ERROR","v":1}"#,
                "{option}"
            );
        }
        let mut m = b"zEXINSTREAM THUMBNAIL=0\0".to_vec();
        m.extend(frame(b"hello"));
        assert!(one(&m, 0).contains("THUMBNAIL takes N or WxH"));
    }

    /// Without a worker there is no picture, and the verdict is as without the
    /// option. `EXTHUMBNAIL` never gives a `status`.
    #[test]
    fn a_picture_without_a_worker_is_refused_with_its_reason() {
        for (command, expected) in [
            (
                &b"zEXINSTREAM THUMBNAIL=256\0"[..],
                r#"{"status":"OK","thumbnail":{"reason":"disabled"},"v":1}"#,
            ),
            (
                b"zEXTHUMBNAIL 320x180\0",
                r#"{"thumbnail":{"reason":"disabled"},"v":1}"#,
            ),
        ] {
            let mut m = command.to_vec();
            m.extend(frame(b"hello"));
            assert_eq!(one(&m, 0), expected);
        }
    }

    #[test]
    fn exinstream_password_protected() {
        let r = one(&exinstream_msg(ZIP_ENCRYPTED), 0);
        assert!(r.contains(r#""status":"PARTIAL""#), "got {r}");
        assert!(r.contains(r#""category":"PASSWORD-PROTECTED""#), "got {r}");
    }

    #[test]
    fn exinstream_oversized_is_unscannable_never_clean() {
        // A stream past `--max-input-bytes` can't be fully scanned → it must be
        // `unscannable`, never `clean`.
        let mut opts = ScanOptions::default();
        opts.max_scan_size = Some(8);
        let r = one_with(
            &exinstream_msg(b"way more than eight bytes of benign content"),
            0,
            opts,
        );
        assert!(r.contains(r#""status":"PARTIAL""#), "got {r}");
        assert!(!r.contains(r#""status":"OK""#), "must never be clean: {r}");
    }

    #[test]
    fn exinstream_unknown_verb_degrades() {
        // A made-up verb must get the normal clamd UNKNOWN COMMAND reply.
        assert!(one(b"zBOGUSVERB\0", 0).starts_with("UNKNOWN COMMAND"));
    }

    #[test]
    fn ping_and_version() {
        assert_eq!(one(b"zPING\0", 0), "PONG");
        // clamd-compatible VERSION: `ClamAV <release>[/<dbver>/<dbtime>]`.
        assert!(one(b"zVERSION\0", 0).starts_with("ClamAV "));
    }

    #[test]
    fn newline_framing() {
        assert_eq!(one(b"nPING\n", b'\n'), "PONG");
    }

    #[test]
    fn instream_detects_eicar_and_passes_clean() {
        assert!(one(&instream_msg(eicar()), 0).contains("FOUND"));
        assert_eq!(
            one(&instream_msg(b"totally benign content"), 0),
            "stream: OK"
        );
    }

    /// A stream that stops before its terminator gets no verdict.
    ///
    /// The bytes that arrived are a prefix of the file the client meant to send.
    /// Scanning a prefix and answering `OK` is a bypass anyone can drive: put
    /// the payload past the cut, send the benign head, hang up, read "clean".
    /// clamd treats an interrupted INSTREAM as an error and so does exav.
    #[test]
    fn a_truncated_instream_gets_no_verdict() {
        // The payload sits entirely in the part that never arrives, so a scan of
        // what did arrive would come back clean.
        let mut payload = vec![b'.'; 64];
        payload.extend_from_slice(eicar());

        // Announce the full length, then send only the benign head and close.
        let mut msg = b"zINSTREAM\0".to_vec();
        msg.extend((payload.len() as u32).to_be_bytes());
        msg.extend_from_slice(&payload[..64]);
        let reply = one_half_closed(&msg, 0);
        assert!(
            !reply.ends_with(": OK"),
            "a stream cut off mid-chunk was answered {reply:?}. The scanner saw \
             a prefix and called it clean; the payload was in the part that \
             never arrived."
        );
        assert!(
            reply.contains("ERROR"),
            "an interrupted stream must be an error, got {reply:?}"
        );

        // The other shape: whole chunks arrive, but the zero-length terminator
        // never does. Nothing is mid-chunk, so only the missing terminator
        // distinguishes this from a complete stream.
        let mut msg = b"zINSTREAM\0".to_vec();
        msg.extend((64u32).to_be_bytes());
        msg.extend_from_slice(&payload[..64]);
        let reply = one_half_closed(&msg, 0);
        assert!(
            !reply.ends_with(": OK"),
            "a stream with no terminator was answered {reply:?}"
        );

        // The counterweight: the same bytes, properly terminated, still scan.
        // Without this the test passes for a daemon that errors on everything.
        assert_eq!(
            one(&instream_msg(&payload[..64]), 0),
            "stream: OK",
            "a complete stream of the same benign bytes must still be OK"
        );
    }

    #[test]
    fn instream_chunked_across_frames() {
        // EICAR split across several INSTREAM chunks must still match.
        let mut msg = b"zINSTREAM\0".to_vec();
        for chunk in eicar().chunks(7) {
            msg.extend((chunk.len() as u32).to_be_bytes());
            msg.extend_from_slice(chunk);
        }
        msg.extend(0u32.to_be_bytes());
        assert!(one(&msg, 0).contains("FOUND"));
    }

    #[test]
    fn an_oversized_stream_spills_to_disk_and_reads_back() {
        // Everything under the threshold stays in RAM, so only a stream that
        // crosses it reaches the temp file at all. Cross it by one byte, with
        // the signature at the very end so a truncated or mis-sized spill
        // cannot pass.
        //
        // Held for the lifetime of the payload: the spill budget is a process
        // -wide counter, and the 16 MiB charged here is what the budget test
        // would otherwise see appear inside its own measurement.
        let _budget = crate::spill::budget_guard();
        let threshold = crate::spill::config().threshold as usize;
        let mut payload = vec![b'.'; threshold + 1 - eicar().len()];
        payload.extend_from_slice(eicar());
        let expected = payload.len() as u64;

        let held = buffer_to_seekable(&mut &payload[..]).unwrap();
        assert!(held.short.is_none());
        let materialized = held.payload;
        assert!(
            matches!(materialized, StreamPayload::Disk(_, _)),
            "past the threshold the payload belongs on disk, not in RAM"
        );
        assert_eq!(materialized.len(), expected);
        assert_eq!(
            materialized.bytes_capped(expected).unwrap().as_deref(),
            Some(&payload[..]),
            "a second read gives back every byte that was written"
        );
        assert_eq!(
            materialized.bytes_capped(expected - 1).unwrap(),
            None,
            "the cap is honoured against the on-disk size"
        );

        let db = Scanner::builtin();
        let (report, _) =
            scan_payload(&db, &ScanOptions::default(), &materialized, expected).unwrap();
        assert!(
            matches!(report.verdict.category(), VerdictCategory::Infected),
            "the spilled bytes are what gets scanned"
        );
    }

    /// The socket is bound out of reach and moved to its path with its mode: it
    /// answers there with the mode asked for, in place of a stale one, and
    /// nothing is left beside it.
    #[cfg(unix)]
    #[test]
    fn a_unix_socket_is_bound_beside_its_path_and_moved_there() {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        let dir = crate::tmpfile::TempDir::new().unwrap();
        let path = dir.path().join("exav.sock");
        // The socket of an earlier run, which nothing listens on any more.
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        let listener = bind_unix_socket(&path, 0o640).unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        assert!(meta.file_type().is_socket());
        assert_eq!(meta.permissions().mode() & 0o777, 0o640);
        let _client = std::os::unix::net::UnixStream::connect(&path).unwrap();
        listener.accept().unwrap();
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["exav.sock"]);
    }

    #[test]
    fn scan_path_eicar_and_clean() {
        let dir = crate::tmpfile::TempDir::new().unwrap();
        let bad = dir.path().join("bad");
        std::fs::write(&bad, eicar()).unwrap();
        let good = dir.path().join("good");
        std::fs::write(&good, b"hello there").unwrap();
        let rb = one(format!("zSCAN {}\0", bad.display()).as_bytes(), 0);
        assert!(rb.contains("FOUND"), "got {rb}");
        let rg = one(format!("zSCAN {}\0", good.display()).as_bytes(), 0);
        assert!(rg.ends_with("OK"), "got {rg}");
    }

    #[test]
    fn contscan_rejoins_a_split_archive_in_a_directory() {
        // A directory holding `payload.zip.001..003` is one archive, not three
        // files. Scanned one at a time (which is all CONTSCAN did), every line
        // reads `OK`.
        let dir = crate::tmpfile::TempDir::new().unwrap();
        for (name, part) in split_set("payload", ZIP_EICAR_INSIDE, 3) {
            std::fs::write(dir.path().join(&name), &part).unwrap();
        }
        let lines = scan_tree(
            &Scanner::builtin(),
            &ScanOptions::default(),
            &dir.path().to_string_lossy(),
        );
        assert_eq!(lines.len(), 3, "one line per file: {lines:?}");
        for l in &lines {
            assert!(
                l.contains("FOUND"),
                "every part is a piece of it: {lines:?}"
            );
            assert!(
                l.contains("(in payload.zip)"),
                "the line must name the archive, not just the fragment: {l}"
            );
        }
    }

    #[test]
    fn contscan_reports_a_found_set_on_a_part_partial_alone() {
        let dir = crate::tmpfile::TempDir::new().unwrap();
        for (name, part) in split_set_partial_alone() {
            std::fs::write(dir.path().join(&name), &part).unwrap();
        }
        let first = dir.path().join("mixed.zip.001");
        let solo = scan_one_path(&Scanner::builtin(), &ScanOptions::default(), &first);
        assert!(solo.ends_with(b" ERROR"), "the first part alone: {solo:?}");
        let lines = scan_tree(
            &Scanner::builtin(),
            &ScanOptions::default(),
            &dir.path().to_string_lossy(),
        );
        assert_eq!(lines.len(), 2, "one line per file: {lines:?}");
        for l in &lines {
            assert!(
                l.contains("FOUND") && l.contains("(in mixed.zip)"),
                "every part carries the archive's verdict: {lines:?}"
            );
        }
    }

    #[test]
    fn contscan_does_not_splice_across_directories() {
        // `a/x.zip.001` and `b/x.zip.002` are two unrelated files that happen to
        // share a name. Concatenating them would splice bytes nothing wrote.
        let dir = crate::tmpfile::TempDir::new().unwrap();
        let parts = split_set("x", ZIP_EICAR_INSIDE, 2);
        for (i, (name, part)) in parts.iter().enumerate() {
            let sub = dir.path().join(if i == 0 { "a" } else { "b" });
            std::fs::create_dir_all(&sub).unwrap();
            std::fs::write(sub.join(name), part).unwrap();
        }
        let lines = scan_tree(
            &Scanner::builtin(),
            &ScanOptions::default(),
            &dir.path().to_string_lossy(),
        );
        assert!(
            lines.iter().all(|l| !l.contains("FOUND")),
            "parts in different directories are not one set: {lines:?}"
        );
    }

    #[test]
    fn contscan_reports_a_directory_holding_half_a_set() {
        let dir = crate::tmpfile::TempDir::new().unwrap();
        let parts = split_set("gap", ZIP_EICAR_INSIDE, 3);
        for i in [0, 2] {
            std::fs::write(dir.path().join(&parts[i].0), &parts[i].1).unwrap();
        }
        let lines = scan_tree(
            &Scanner::builtin(),
            &ScanOptions::default(),
            &dir.path().to_string_lossy(),
        );
        assert_eq!(lines.len(), 2, "{lines:?}");
        for l in &lines {
            assert!(
                l.contains("ERROR"),
                "an archive with a hole in it must not read OK: {lines:?}"
            );
        }
    }

    #[test]
    fn contscan_is_unchanged_for_ordinary_files() {
        let dir = crate::tmpfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("a.txt"), b"hello").unwrap();
        std::fs::write(dir.path().join("bad"), eicar()).unwrap();
        let lines = scan_tree(
            &Scanner::builtin(),
            &ScanOptions::default(),
            &dir.path().to_string_lossy(),
        );
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert_eq!(lines.iter().filter(|l| l.ends_with(": OK")).count(), 1);
        assert_eq!(lines.iter().filter(|l| l.contains("FOUND")).count(), 1);
    }

    /// `ALLMATCHSCAN` of a directory joins a split archive as `CONTSCAN` does:
    /// a part scanned alone reads `OK`.
    #[test]
    fn allmatchscan_rejoins_a_split_archive_in_a_directory() {
        let dir = crate::tmpfile::TempDir::new().unwrap();
        for (name, part) in split_set("payload", ZIP_EICAR_INSIDE, 3) {
            std::fs::write(dir.path().join(&name), &part).unwrap();
        }
        let (db, opts) = (Scanner::builtin(), ScanOptions::default());
        let path = dir.path().to_string_lossy();
        let mut lines = scan_tree_allmatch(&db, &opts, &path);
        assert_eq!(lines.len(), 3, "one line per file: {lines:?}");
        for l in &lines {
            assert!(
                l.contains("FOUND") && l.contains("(in payload.zip)"),
                "every part carries the archive's verdict: {lines:?}"
            );
        }
        let mut cont = scan_tree(&db, &opts, &path);
        lines.sort();
        cont.sort();
        assert_eq!(lines, cont, "the two verbs answer a directory alike");
    }

    /// The signatures [`two_signatures`] matches in the text of the split
    /// fixtures.
    const THREE: [&str; 3] = ["Eicar-Test-Signature", "Test.First", "Test.Second"];

    /// A database of two signatures, `EICAR-STANDARD` and
    /// `R-STANDARD-ANTIVIRUS`, beside the built-in EICAR one: the text of the
    /// split fixtures matches all three.
    fn two_signatures() -> Scanner {
        let mut b = exav_core::loader::Builder::new();
        b.add_named_bytes(
            "two.ndb",
            b"Test.First:0:*:4341522d5354414e44415244\n\
              Test.Second:0:*:522d5354414e444152442d414e54495649525553\n",
            false,
        );
        b.build().unwrap()
    }

    /// The lines of `CONTSCAN` and of `ALLMATCHSCAN` of a directory holding
    /// `parts`, for a database of [`two_signatures`].
    fn contscan_and_allmatchscan(parts: &[(String, Vec<u8>)]) -> (Vec<String>, Vec<String>) {
        let dir = crate::tmpfile::TempDir::new().unwrap();
        for (name, part) in parts {
            std::fs::write(dir.path().join(name), part).unwrap();
        }
        let (db, opts) = (two_signatures(), ScanOptions::default());
        let path = dir.path().to_string_lossy();
        let mut all = scan_tree_allmatch(&db, &opts, &path);
        let mut cont = scan_tree(&db, &opts, &path);
        all.sort();
        cont.sort();
        (cont, all)
    }

    /// `ALLMATCHSCAN` answers each part of a set with every signature the
    /// archive matches, as it answers a file, where `CONTSCAN` gives the first.
    #[test]
    fn allmatchscan_lists_every_match_of_a_split_archive() {
        let parts = split_set("payload", ZIP_EICAR_INSIDE, 3);
        let (cont, all) = contscan_and_allmatchscan(&parts);
        assert_eq!(cont.len(), 3, "{cont:?}");
        assert!(cont.iter().all(|l| l.contains("FOUND (in payload.zip)")));
        let path = cont[0].split_once("/payload.zip.").unwrap().0;
        let want: Vec<String> = parts
            .iter()
            .flat_map(|(name, _)| {
                THREE.map(|sig| format!("{path}/{name}: {sig} FOUND (in payload.zip)"))
            })
            .collect();
        assert_eq!(all, want);
    }

    /// The same for a set whose volumes carry their own headers.
    #[test]
    fn allmatchscan_lists_every_match_of_a_zip_split_in_volumes() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/split/");
        let parts: Vec<(String, Vec<u8>)> = ["e.z01", "e.zip"]
            .map(|n| {
                (
                    n.to_string(),
                    exav_core::unpack::read_fixture(&format!("{dir}{n}")).unwrap(),
                )
            })
            .into();
        let (cont, all) = contscan_and_allmatchscan(&parts);
        assert_eq!(cont.len(), 2, "{cont:?}");
        assert!(cont.iter().all(|l| l.contains("FOUND (in e.zip)")));
        assert_eq!(all.len(), 6, "{all:?}");
        for sig in THREE {
            assert_eq!(
                all.iter()
                    .filter(|l| l.ends_with(&format!(": {sig} FOUND (in e.zip)")))
                    .count(),
                2,
                "{all:?}"
            );
        }
    }

    /// A file of a walk is opened by its name as it is on disk, not by the text
    /// of it. This helper reads the lines as text, with U+FFFD for each byte
    /// that is not UTF-8.
    // Linux only: macOS refuses a file name that is not UTF-8.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_walked_file_with_a_name_that_is_not_utf8_is_scanned() {
        use std::os::unix::ffi::OsStrExt;
        let dir = crate::tmpfile::TempDir::new().unwrap();
        let bad = std::ffi::OsStr::from_bytes(b"bad\xff.bin");
        let good = std::ffi::OsStr::from_bytes(b"fine\xfe.txt");
        std::fs::write(dir.path().join(bad), eicar()).unwrap();
        std::fs::write(dir.path().join(good), b"hello").unwrap();
        let (db, opts) = (Scanner::builtin(), ScanOptions::default());
        let path = dir.path().to_string_lossy();
        let shown = |name: &str| format!("{path}/{name}");
        for (verb, mut lines) in [
            ("CONTSCAN", scan_tree(&db, &opts, &path)),
            ("ALLMATCHSCAN", scan_tree_allmatch(&db, &opts, &path)),
        ] {
            lines.sort();
            assert_eq!(lines.len(), 2, "{verb}: {lines:?}");
            assert!(
                lines[0].starts_with(&shown("bad\u{fffd}.bin: ")) && lines[0].ends_with("FOUND"),
                "{verb}: {lines:?}"
            );
            assert_eq!(
                lines[1],
                format!("{}: OK", shown("fine\u{fffd}.txt")),
                "{verb}"
            );
        }
    }

    /// The parts of a split set are found by the names they have on disk, and
    /// the set's verdict is put on each of them.
    // Linux only: macOS refuses a file name that is not UTF-8.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_split_set_whose_name_is_not_utf8_is_rejoined() {
        use std::os::unix::ffi::OsStrExt;
        let dir = crate::tmpfile::TempDir::new().unwrap();
        for (name, part) in split_set("payXload", ZIP_EICAR_INSIDE, 3) {
            let raw: Vec<u8> = name
                .bytes()
                .map(|b| if b == b'X' { 0xff } else { b })
                .collect();
            std::fs::write(dir.path().join(std::ffi::OsStr::from_bytes(&raw)), &part).unwrap();
        }
        let (db, opts) = (Scanner::builtin(), ScanOptions::default());
        let path = dir.path().to_string_lossy();
        for (verb, lines) in [
            ("CONTSCAN", scan_tree(&db, &opts, &path)),
            ("ALLMATCHSCAN", scan_tree_allmatch(&db, &opts, &path)),
        ] {
            assert_eq!(lines.len(), 3, "{verb}: {lines:?}");
            for l in &lines {
                assert!(
                    l.contains("FOUND") && l.contains("(in pay\u{fffd}load.zip)"),
                    "{verb}: {lines:?}"
                );
            }
        }
    }

    /// A path named to a scan that is neither a file nor a directory has
    /// nothing to scan, and is an error: its walk yields no file, and an empty
    /// walk reads as a clean tree.
    #[test]
    fn a_fifo_or_a_socket_named_to_a_scan_is_an_error_never_ok() {
        let dir = crate::tmpfile::TempDir::new().unwrap();
        let fifo = dir.path().join("fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        // With a writer held, a scan that opens the FIFO is not left waiting for
        // one, and answers instead of hanging the test.
        let _writer = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&fifo)
            .unwrap();
        let sock = dir.path().join("sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&fifo, &link).unwrap();
        // A scan that opens the FIFO and reads it never ends: it is waited for
        // on a thread, so that the failure is a failed test.
        let answered = |verb: &'static str, name: String| {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let (db, opts) = (Scanner::builtin(), ScanOptions::default());
                let lines = match verb {
                    "SCAN" => vec![one(format!("zSCAN {name}\0").as_bytes(), 0)],
                    "CONTSCAN" => scan_tree(&db, &opts, &name),
                    _ => scan_tree_allmatch(&db, &opts, &name),
                };
                let _ = tx.send(lines);
            });
            rx.recv_timeout(Duration::from_secs(20))
                .unwrap_or_else(|_| panic!("{verb}: no answer, it opened the path"))
        };
        for target in [&fifo, &sock, &link] {
            let name = target.to_str().unwrap();
            let want = vec![format!("{name}: Not supported file type ERROR")];
            for verb in ["SCAN", "CONTSCAN", "ALLMATCHSCAN"] {
                assert_eq!(answered(verb, name.to_string()), want, "{verb} {name}");
            }
        }
    }

    // The helpers of the tests below, which are Linux only.
    #[cfg(target_os = "linux")]
    fn os(bytes: &[u8]) -> &std::ffi::OsStr {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::OsStr::from_bytes(bytes)
    }

    /// `dir`, a slash and `name`, as the bytes a client sends for a path.
    #[cfg(target_os = "linux")]
    fn path_with(dir: &Path, name: &[u8]) -> Vec<u8> {
        let mut p = dir.as_os_str().as_encoded_bytes().to_vec();
        p.push(b'/');
        p.extend_from_slice(name);
        p
    }

    /// A command line: the framing byte (`z` or `n`), `verb`, a blank, `path`
    /// and the terminator the framing ends with.
    #[cfg(target_os = "linux")]
    fn command(framing: u8, verb: &str, path: &[u8]) -> Vec<u8> {
        let end = if framing == b'z' { b"\0" } else { b"\n" };
        [&[framing][..], verb.as_bytes(), b" ", path, end].concat()
    }

    /// A path is bytes: `SCAN` opens the file the client names, whatever its
    /// bytes, and answers with that name.
    // Linux only: macOS refuses a file name that is not UTF-8.
    #[cfg(target_os = "linux")]
    #[test]
    fn scan_takes_a_path_that_is_not_utf8_and_names_it_by_its_bytes() {
        let dir = crate::tmpfile::TempDir::new().unwrap();
        let path = path_with(dir.path(), b"caf\xe9.txt");
        std::fs::write(os(&path), eicar()).unwrap();
        let reply = one_raw(&command(b'z', "SCAN", &path), 0, false);
        assert!(
            reply.starts_with(&[&path[..], b": "].concat()) && reply.ends_with(b" FOUND"),
            "{reply:?}"
        );
    }

    /// The lines of a directory walk name each file by its bytes.
    // Linux only: macOS refuses a file name that is not UTF-8.
    #[cfg(target_os = "linux")]
    #[test]
    fn contscan_names_a_walked_file_by_its_bytes() {
        let dir = crate::tmpfile::TempDir::new().unwrap();
        let path = path_with(dir.path(), b"caf\xe9.txt");
        std::fs::write(os(&path), eicar()).unwrap();
        let root = dir.path().as_os_str().as_encoded_bytes();
        let reply = one_raw(&command(b'z', "CONTSCAN", root), 0, false);
        assert!(
            reply.starts_with(&[&path[..], b": "].concat()) && reply.ends_with(b" FOUND"),
            "{reply:?}"
        );
    }

    /// A path the walk could not open is named by its bytes too.
    // Linux only: macOS refuses a directory name that is not UTF-8.
    #[cfg(target_os = "linux")]
    #[test]
    fn contscan_names_an_unreachable_path_by_its_bytes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::tmpfile::TempDir::new().unwrap();
        let secret = path_with(dir.path(), b"secret\xff");
        let secret_dir = os(&secret);
        std::fs::create_dir(secret_dir).unwrap();
        std::fs::set_permissions(secret_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Running as root defeats mode 0: there is nothing to show then.
        if std::fs::read_dir(secret_dir).is_ok() {
            std::fs::set_permissions(secret_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }
        let root = dir.path().as_os_str().as_encoded_bytes();
        let reply = one_raw(&command(b'z', "CONTSCAN", root), 0, false);
        std::fs::set_permissions(secret_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            reply.starts_with(&[&secret[..], b": "].concat()) && reply.ends_with(b" ERROR"),
            "{reply:?}"
        );
    }

    /// A path that is not UTF-8 and is not there is answered with the bytes the
    /// client sent.
    // Linux only: it creates nothing, but asserts the Linux text of the error,
    // and macOS may answer an invalid name differently.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_missing_path_that_is_not_utf8_is_answered_by_its_bytes() {
        let dir = crate::tmpfile::TempDir::new().unwrap();
        let path = path_with(dir.path(), b"nope\xe9.txt");
        for verb in ["SCAN", "CONTSCAN"] {
            let reply = one_raw(&command(b'n', verb, &path), b'\n', false);
            assert!(
                reply.starts_with(&[&path[..], b": "].concat())
                    && reply.windows(15).any(|w| w == b"No such file or")
                    && reply.ends_with(b" ERROR"),
                "{verb}: {reply:?}"
            );
        }
    }

    #[test]
    fn a_command_line_past_the_limit_is_answered() {
        let mut send = b"zSCAN /".to_vec();
        send.resize(send.len() + MAX_COMMAND, b'a');
        assert_eq!(one(&send, 0), "command line exceeds limit ERROR");
    }

    /// A `SCAN` line of `len` bytes after the `z`, sent with its terminator in one
    /// write.
    fn scan_line_of(len: usize) -> Vec<u8> {
        let mut line = b"SCAN /".to_vec();
        line.resize(len, b'a');
        [b"z", &line[..], b"\0"].concat()
    }

    /// The bound is on the line, not on the read it ends in: one byte past it is
    /// refused even when its terminator arrives with it.
    #[test]
    fn a_terminated_line_one_byte_past_the_limit_is_refused() {
        let reply = one(&scan_line_of(MAX_COMMAND + 1), 0);
        assert_eq!(reply, "command line exceeds limit ERROR");
    }

    /// A line of exactly the limit is taken (the verb then fails on the path).
    #[test]
    fn a_terminated_line_of_the_limit_is_taken() {
        let reply = one(&scan_line_of(MAX_COMMAND), 0);
        assert!(
            reply.ends_with(" ERROR") && !reply.contains("command line exceeds limit"),
            "{}",
            &reply[reply.len().saturating_sub(120)..]
        );
    }

    /// Spawn a handler as [`serve`], after `setup` has run on its thread.
    fn serve_after(setup: impl FnOnce() + Send + 'static) -> UnixStream {
        let (client, server) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        std::thread::spawn(move || {
            setup();
            let db = Scanner::builtin();
            let opts = ScanOptions::default();
            let reader = AncillaryReader::new(&server);
            let _ = handle_conn(
                reader,
                &server,
                &db,
                &opts,
                &|| {},
                &|| {},
                &|| {},
                &|| false,
                false,
                Reads::with_command(None),
            );
        });
        client
    }

    /// The next reply, up to its NUL.
    fn next_reply(r: &mut BufReader<UnixStream>) -> String {
        let mut b = Vec::new();
        r.read_until(0, &mut b).unwrap();
        String::from_utf8_lossy(&b).into_owned()
    }

    /// A scan that panics is that file's error, whichever verb scanned it, and
    /// the session carries on with its next command. No input makes the
    /// engine panic, so the panic is raised in the scan by a hook.
    #[test]
    fn a_scan_that_panics_is_answered_for_its_file_and_the_session_goes_on() {
        let dir = crate::tmpfile::TempDir::new().unwrap();
        let file = dir.path().join("f.txt");
        std::fs::write(&file, b"abc").unwrap();
        let mut w = serve_after(|| before_scan::set(|| panic!("a scan that panics")));
        let mut r = BufReader::new(w.try_clone().unwrap());
        let mut sent = b"zIDSESSION\0".to_vec();
        sent.extend(instream_msg(b"abc"));
        sent.extend(exinstream_msg(b"abc"));
        sent.extend(exinstream_multi_msg(&[("a", b"abc")]));
        for verb in ["SCAN", "CONTSCAN", "ALLMATCHSCAN"] {
            let path = if verb == "CONTSCAN" {
                dir.path()
            } else {
                &file
            };
            sent.extend(format!("z{verb} {}\0", path.display()).into_bytes());
        }
        sent.extend(b"zPING\0");
        w.write_all(&sent).unwrap();
        w.flush().unwrap();

        let panicked = "scan failed (internal error)";
        let shown = file.display();
        assert_eq!(
            next_reply(&mut r),
            format!("1: stream: {panicked} ERROR\0"),
            "INSTREAM"
        );
        for (id, verb) in [(2, "EXINSTREAM"), (3, "EXINSTREAM MULTI")] {
            let reply = next_reply(&mut r);
            assert!(
                reply.starts_with(&format!("{id}: {{"))
                    && reply.contains("\"status\":\"ERROR\"")
                    && reply.contains(panicked),
                "{verb}: {reply:?}"
            );
            // The pass over split sets panicked too in the multi request: no
            // part's own verdict stands without it, so the request is the error.
            assert!(!reply.contains("\"files\""), "{verb}: {reply:?}");
        }
        assert_eq!(
            next_reply(&mut r),
            format!("4: {shown}: {panicked} ERROR\0"),
            "SCAN"
        );
        // The directory: the pass over split sets, then its file.
        assert_eq!(
            next_reply(&mut r),
            format!("5: {}: {panicked} ERROR\0", dir.path().display()),
            "CONTSCAN sets"
        );
        assert_eq!(
            next_reply(&mut r),
            format!("5: {shown}: {panicked} ERROR\0"),
            "CONTSCAN file"
        );
        assert_eq!(
            next_reply(&mut r),
            format!("6: {shown}: {panicked} ERROR\0"),
            "ALLMATCHSCAN"
        );
        assert_eq!(next_reply(&mut r), "7: PONG\0", "the session goes on");
    }

    /// A walk answers for each file as it is done: the first file's line is on
    /// the connection while the second is still being scanned, so a walk that
    /// is stopped there (the job's time ran out) has lost no line.
    #[test]
    fn a_walk_writes_a_files_line_before_the_next_file_is_scanned() {
        const CLEAN: &str = "clean.txt: OK\0";
        const INFECTED: &str = "eicar.com: Exav.Test.EICAR FOUND\0";
        let dir = crate::tmpfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("clean.txt"), b"nothing here").unwrap();
        std::fs::write(dir.path().join("eicar.com"), eicar()).unwrap();
        for verb in ["CONTSCAN", "MULTISCAN", "ALLMATCHSCAN", "SCAN"] {
            let (release, held) = std::sync::mpsc::channel::<()>();
            let mut w = serve_after(move || {
                let mut scans = 0;
                before_scan::set(move || {
                    scans += 1;
                    // The first is the pass over split sets, the second the
                    // walk's first file, the third its second.
                    if scans == 3 {
                        let _ = held.recv_timeout(Duration::from_secs(30));
                    }
                });
            });
            w.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut r = BufReader::new(w.try_clone().unwrap());
            w.write_all(format!("z{verb} {}\0", dir.path().display()).as_bytes())
                .unwrap();
            w.flush().unwrap();

            let mut line = Vec::new();
            let got = r.read_until(0, &mut line);
            assert!(
                got.is_ok(),
                "{verb}: the first file's line was not written before the second was scanned: {got:?}"
            );
            let first = String::from_utf8_lossy(&line).into_owned();
            assert!(
                first.ends_with(CLEAN) || first.ends_with(INFECTED),
                "{verb}: {first:?}"
            );
            release.send(()).unwrap();
            let mut both = [first, next_reply(&mut r)];
            both.sort();
            assert!(
                both[0].ends_with(CLEAN) && both[1].ends_with(INFECTED),
                "{verb}: {both:?}"
            );
        }
    }

    /// In a session the refusal is the reply to the command that would have come
    /// next, under its id.
    #[test]
    fn a_refused_command_in_a_session_is_answered_under_its_id() {
        let mut w = serve();
        let mut r = BufReader::new(w.try_clone().unwrap());
        let mut send = b"zIDSESSION\0zPING\0zSCAN /".to_vec();
        send.resize(send.len() + MAX_COMMAND + 1, b'a');
        w.write_all(&send).unwrap();
        w.flush().unwrap();
        let mut replies = Vec::new();
        for _ in 0..2 {
            let mut b = Vec::new();
            r.read_until(0, &mut b).unwrap();
            replies.push(String::from_utf8_lossy(&b).into_owned());
        }
        assert_eq!(replies[0], "1: PONG\0");
        assert!(
            replies[1].starts_with("2: command line exceeds limit"),
            "{replies:?}"
        );
    }

    #[test]
    fn idsession_prefixes_replies_and_closes_on_end() {
        let mut w = serve();
        let mut r = BufReader::new(w.try_clone().unwrap());
        w.write_all(b"zIDSESSION\0").unwrap();
        w.write_all(&instream_msg(eicar())).unwrap();
        w.flush().unwrap();
        let mut b1 = Vec::new();
        r.read_until(0, &mut b1).unwrap();
        let r1 = String::from_utf8_lossy(&b1);
        assert!(r1.starts_with("1: ") && r1.contains("FOUND"), "got {r1}");
        w.write_all(&instream_msg(b"clean")).unwrap();
        w.flush().unwrap();
        let mut b2 = Vec::new();
        r.read_until(0, &mut b2).unwrap();
        let r2 = String::from_utf8_lossy(&b2);
        assert!(
            r2.starts_with("2: ") && r2.trim_end_matches('\0').ends_with("OK"),
            "got {r2}"
        );
        // END closes the connection.
        w.write_all(b"zEND\0").unwrap();
        w.flush().unwrap();
        let mut b3 = Vec::new();
        assert_eq!(
            r.read_until(0, &mut b3).unwrap(),
            0,
            "connection should close on END"
        );
    }

    #[test]
    fn unknown_command_errors() {
        assert!(one(b"zBOGUS\0", 0).ends_with("ERROR"));
    }

    #[test]
    fn stats_reports_clamd_fields() {
        // clamdtop parses these lines out of the STATS block; all must be present.
        let r = one(b"zSTATS\0", 0);
        for field in [
            "POOLS:",
            "STATE: VALID",
            "THREADS: live",
            "QUEUE:",
            "MEMSTATS:",
            "END",
        ] {
            assert!(r.contains(field), "STATS missing {field:?}: {r:?}");
        }
        // exav's own lines come after clamd's and before END, so a clamd client
        // keeps its columns and a human gets the answer clamd cannot give.
        for field in ["SCANSTATS: scans", "MATCHERSTATS:"] {
            assert!(r.contains(field), "STATS missing {field:?}: {r:?}");
        }
        let (before_end, _) = r.split_once("END").expect("an END marker");
        assert!(
            before_end.contains("SCANSTATS:"),
            "the added lines must sit inside the block: {r:?}"
        );
    }

    #[test]
    fn stats_counts_the_scans_this_process_did() {
        // The gap this closes: a listener that cannot say how much it scanned or
        // how long that took leaves "the box is at 100% CPU" as the only
        // available observation.
        // The counters are process-global and this binary's tests run in
        // parallel, so this asserts movement rather than an absolute count.
        let before = crate::metrics::scans();
        let reply = one(&instream_msg(eicar()), 0);
        assert!(reply.contains("FOUND"), "{reply}");
        assert!(
            crate::metrics::scans() > before,
            "an INSTREAM scan was not counted"
        );

        let stats = one(b"zSTATS\0", 0);
        assert!(stats.contains("SCANSTATS: scans "), "{stats}");
        // Not `scans 0`: a count that never moves is the gap this closed.
        assert!(!stats.contains("SCANSTATS: scans 0 "), "{stats}");
        // Bytes and time are what turn a scan count into a throughput figure.
        assert!(stats.contains("scan-seconds"), "{stats}");
        assert!(stats.contains("throughput-MBps"), "{stats}");
    }

    #[test]
    fn idsession_stats_prefixes_first_line_only() {
        // Regression: in a session, clamd tags a multi-line reply's command id on
        // its FIRST line only and sends the body raw. Prefixing every line (as we
        // once did) makes clamdtop see `1: STATE:`/`1: THREADS:` and fail to parse
        // the block, leaving its table empty.
        let mut w = serve();
        let mut r = BufReader::new(w.try_clone().unwrap());
        w.write_all(b"zIDSESSION\0").unwrap();
        w.write_all(b"zSTATS\0").unwrap();
        w.flush().unwrap();
        let mut b = Vec::new();
        r.read_until(0, &mut b).unwrap();
        let reply = String::from_utf8_lossy(&b);
        let reply = reply.trim_end_matches('\0');
        let mut lines = reply.lines();
        assert_eq!(
            lines.next().unwrap(),
            "1: POOLS: 1",
            "first line carries the command id"
        );
        for l in lines {
            assert!(!l.starts_with("1: "), "body line must be raw, got {l:?}");
        }
        assert!(
            reply.contains("\nSTATE: VALID PRIMARY") && reply.contains("\nEND"),
            "raw body lines present: {reply:?}"
        );
    }

    /// Send `data` plus file descriptors as SCM_RIGHTS over the socket.
    fn send_with_fd(stream: &UnixStream, data: &[u8], fds: &[std::os::fd::BorrowedFd<'_>]) {
        super::send_fd_command(stream, data, fds).unwrap();
    }

    /// The descriptor comes after the command, in a message of its own: clamd
    /// refuses it with the command.
    #[test]
    fn the_client_sends_a_descriptor_after_its_command() {
        use super::{FdSource, Passed};
        use std::io::Read;
        use std::os::fd::AsFd;
        let (w, r) = UnixStream::pair().unwrap();
        let file = std::fs::File::open("/dev/null").unwrap();
        super::send_fildes(&w, file.as_fd()).unwrap();
        let mut r = super::AncillaryReader::new(&r);
        // A read of the command's length: a descriptor sent with the command
        // would come with it.
        let mut got = [0u8; 8];
        let n = r.read(&mut got).unwrap();
        assert_eq!(&got[..n], b"zFILDES\0");
        assert!(matches!(r.take_held(), Passed::Nothing));
        assert!(matches!(r.take_fd(), Passed::One(_)));
    }

    /// What follows the byte that carries the descriptor is the next command,
    /// also when the kernel would return both in one read, as macOS does.
    #[test]
    fn the_descriptor_is_taken_with_its_own_byte_alone() {
        use super::{FdSource, Passed};
        use std::io::Read;
        use std::os::fd::AsFd;
        let (w, r) = UnixStream::pair().unwrap();
        let file = std::fs::File::open("/dev/null").unwrap();
        send_with_fd(&w, b"\0zPING\0", &[file.as_fd()]);
        drop(w);
        let mut r = super::AncillaryReader::new(&r);
        assert!(matches!(r.take_fd(), Passed::One(_)));
        let mut rest = Vec::new();
        r.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, b"zPING\0");
    }

    #[test]
    fn fildes_scans_passed_descriptor() {
        use std::os::fd::AsFd;
        let dir = crate::tmpfile::TempDir::new().unwrap();
        let bad = dir.path().join("bad");
        std::fs::write(&bad, eicar()).unwrap();
        let f = std::fs::File::open(&bad).unwrap();

        let mut w = serve();
        let mut r = BufReader::new(w.try_clone().unwrap());
        send_with_fd(&w, b"zFILDES\0", &[f.as_fd()]);
        let mut buf = Vec::new();
        r.read_until(0, &mut buf).unwrap();
        let reply = String::from_utf8_lossy(&buf);
        assert!(reply.contains("FOUND"), "got {reply}");
        let _ = w.write(b""); // keep w alive until reply read
    }

    /// The write end of a pipe to hand to the daemon, and its read end: the read
    /// end reaches end of file once no process holds a write end.
    fn probe() -> (std::io::PipeReader, std::io::PipeWriter) {
        std::io::pipe().unwrap()
    }

    /// Whether the daemon let go of every write end of `probe` (the caller has
    /// dropped its own).
    fn released(mut probe: std::io::PipeReader) -> bool {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut b = [0u8; 1];
            let _ = tx.send(matches!(probe.read(&mut b), Ok(0)));
        });
        rx.recv_timeout(Duration::from_secs(10)).unwrap_or(false)
    }

    /// Everything the daemon sends until it closes the connection.
    fn until_closed(mut w: UnixStream) -> Vec<u8> {
        w.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut out = Vec::new();
        w.read_to_end(&mut out)
            .expect("the connection was not closed");
        out
    }

    /// More than one descriptor in the message that carries a `FILDES` is refused
    /// as clamd does, none is scanned, the connection closes, and every one the
    /// daemon was passed is closed (clamd keeps them open).
    #[test]
    fn fildes_with_several_descriptors_is_refused_and_all_are_closed() {
        use std::os::fd::AsFd;
        let dir = crate::tmpfile::TempDir::new().unwrap();
        let bad = dir.path().join("bad");
        std::fs::write(&bad, eicar()).unwrap();
        let f = std::fs::File::open(&bad).unwrap();
        let (first, hold_first) = probe();
        let (last, hold_last) = probe();

        let w = serve();
        (&w).write_all(b"zFILDES\0").unwrap();
        // The form of clamd's client: the descriptors on a message of one byte.
        send_with_fd(
            &w,
            b"\0",
            &[hold_first.as_fd(), f.as_fd(), hold_last.as_fd()],
        );
        drop((hold_first, hold_last, f));
        let said = until_closed(w);
        assert_eq!(
            String::from_utf8_lossy(&said),
            "No file descriptor received. ERROR\0"
        );
        assert!(released(first), "the first descriptor passed was kept");
        assert!(released(last), "the last descriptor passed was kept");
    }

    /// A descriptor sent ahead of the command, with no command or with another
    /// one, is refused as clamd does (the reply is the next command's), the
    /// connection closes, and the descriptor is closed.
    #[test]
    fn a_descriptor_sent_ahead_of_the_command_is_refused_and_closed() {
        use std::os::fd::AsFd;
        let refused = "PROTOCOL ERROR: ancillary data sent without FILDES. ERROR\0";
        for (ahead, replies) in [
            (&b"z"[..], format!("1: {refused}")),
            (&b"zPING\0"[..], format!("1: PONG\x002: {refused}")),
        ] {
            let (probe, hold) = probe();
            let w = serve();
            (&w).write_all(b"zIDSESSION\0").unwrap();
            send_with_fd(&w, ahead, &[hold.as_fd()]);
            drop(hold);
            let said = until_closed(w);
            assert_eq!(String::from_utf8_lossy(&said), replies, "after {ahead:?}");
            assert!(
                released(probe),
                "the descriptor sent after {ahead:?} was kept"
            );
        }
    }

    /// One descriptor for a `FILDES` is scanned and closed, on a message of its
    /// own after the command (clamd's form) or on the command's, and a session
    /// takes one after the other.
    #[test]
    fn fildes_scans_one_descriptor_each_time() {
        use std::os::fd::AsFd;
        let dir = crate::tmpfile::TempDir::new().unwrap();
        let bad = dir.path().join("bad");
        std::fs::write(&bad, eicar()).unwrap();
        let ok = dir.path().join("ok");
        std::fs::write(&ok, b"clean\n").unwrap();
        let bad = std::fs::File::open(&bad).unwrap();
        let ok = std::fs::File::open(&ok).unwrap();

        let w = serve();
        (&w).write_all(b"zFILDES\0").unwrap();
        send_with_fd(&w, b"\0", &[bad.as_fd()]);
        let said = until_closed(w);
        assert_eq!(
            String::from_utf8_lossy(&said),
            "fd: Exav.Test.EICAR FOUND\0"
        );

        let w = serve();
        let mut r = BufReader::new(w.try_clone().unwrap());
        let mut reply = || {
            let mut buf = Vec::new();
            r.read_until(0, &mut buf).unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        };
        (&w).write_all(b"zIDSESSION\0").unwrap();
        send_with_fd(&w, b"zFILDES\0", &[bad.as_fd()]);
        assert_eq!(reply(), "1: fd: Exav.Test.EICAR FOUND\0");
        send_with_fd(&w, b"zFILDES\0", &[ok.as_fd()]);
        assert_eq!(reply(), "2: fd: OK\0");
        (&w).write_all(b"zPING\0").unwrap();
        assert_eq!(reply(), "3: PONG\0");
    }

    /// clamd's client sends `FILDES` and the message that carries the descriptor
    /// back to back, and the daemon can read both at once: the byte of that
    /// message is not the start of the session's next command.
    #[test]
    fn fildes_and_its_descriptor_read_together_leave_the_next_command_intact() {
        use std::os::fd::AsFd;
        let dir = crate::tmpfile::TempDir::new().unwrap();
        let bad = dir.path().join("bad");
        std::fs::write(&bad, eicar()).unwrap();
        let bad = std::fs::File::open(&bad).unwrap();

        // Everything is queued before the daemon reads, so its first read gets
        // the command and the descriptor's byte together.
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let w = serve_after(move || {
            let _ = wait.recv();
        });
        let mut r = BufReader::new(w.try_clone().unwrap());
        (&w).write_all(b"zIDSESSION\0zFILDES\0").unwrap();
        send_with_fd(&w, b"\0", &[bad.as_fd()]);
        (&w).write_all(b"zPING\0").unwrap();
        go.send(()).unwrap();
        let mut said = Vec::new();
        for _ in 0..2 {
            r.read_until(0, &mut said).unwrap();
        }
        assert_eq!(
            String::from_utf8_lossy(&said),
            "1: fd: Exav.Test.EICAR FOUND\x002: PONG\0"
        );
    }

    /// A verb is listed when it works and not when it is refused, so a client
    /// that reads the list does not send a command that cannot do anything.
    #[test]
    fn versioncommands_lists_shutdown_only_when_it_is_honoured() {
        assert!(!versioncommands("v", true, false, false).contains("SHUTDOWN"));
        assert!(!versioncommands("v", true, false, false).contains("QUIT"));
        assert!(versioncommands("v", true, true, false).contains(" SHUTDOWN QUIT "));
        assert!(!versioncommands("v", true, false, false).contains("SCANURL"));
        assert!(versioncommands("v", true, false, false).contains(" RELOAD "));
        assert!(!versioncommands("v", false, false, false).contains("RELOAD"));
    }

    #[test]
    fn versioncommands_lists_supported_commands() {
        let r = one(b"zVERSIONCOMMANDS\0", 0);
        assert!(
            r.contains("COMMANDS:") && r.contains("INSTREAM") && r.contains("IDSESSION"),
            "got {r}"
        );
    }

    #[test]
    fn scanurl_refused_by_default() {
        // The default handler refuses SCANURL without fetching: without the
        // feature it needs a build with it, with the feature it needs
        // --allow-http-scan on the daemon. Either way nothing is fetched.
        let r = one(b"zSCANURL http://127.0.0.1:9/x\0", 0);
        assert!(r.contains("ERROR"), "got {r}");
        #[cfg(feature = "http-scan")]
        assert!(r.contains("disabled"), "got {r}");
        #[cfg(not(feature = "http-scan"))]
        assert!(r.contains("needs a build"), "got {r}");
    }

    #[test]
    fn versioncommands_advertises_scanurl_only_when_allowed() {
        let r = one(b"zVERSIONCOMMANDS\0", 0);
        assert!(!r.contains("SCANURL"), "got {r}");
        #[cfg(feature = "http-scan")]
        {
            let r = one_allow_http_scan(b"zVERSIONCOMMANDS\0", 0, true);
            assert!(r.contains("SCANURL"), "got {r}");
        }
    }

    #[cfg(feature = "http-scan")]
    #[test]
    fn scanurl_allowed_attempts_fetch() {
        // Allowed: the daemon tries to fetch rather than refusing. A closed
        // loopback port fails fast with a fetch ERROR; the point is the
        // request got past the gate, not that it downloaded anything.
        let r = one_allow_http_scan(b"zSCANURL http://127.0.0.1:9/x\0", 0, true);
        assert!(r.contains("ERROR") && !r.contains("disabled"), "got {r}");
    }

    #[test]
    fn session_replies_are_untagged_until_end() {
        // Legacy SESSION keeps the connection open like IDSESSION but does NOT
        // prefix replies with a sequence id.
        let mut w = serve();
        let mut r = BufReader::new(w.try_clone().unwrap());
        w.write_all(b"zSESSION\0").unwrap();
        w.write_all(b"zPING\0").unwrap();
        w.flush().unwrap();
        let mut b1 = Vec::new();
        r.read_until(0, &mut b1).unwrap();
        let r1 = String::from_utf8_lossy(&b1);
        assert_eq!(r1.trim_end_matches('\0'), "PONG", "got {r1}");
        w.write_all(b"zEND\0").unwrap();
        w.flush().unwrap();
        let mut b2 = Vec::new();
        assert_eq!(
            r.read_until(0, &mut b2).unwrap(),
            0,
            "END should close the SESSION"
        );
    }

    #[test]
    fn allmatchscan_reports_detection() {
        let dir = crate::tmpfile::TempDir::new().unwrap();
        let bad = dir.path().join("bad");
        std::fs::write(&bad, eicar()).unwrap();
        let r = one(format!("zALLMATCHSCAN {}\0", bad.display()).as_bytes(), 0);
        assert!(r.contains("FOUND"), "got {r}");
        let good = dir.path().join("good");
        std::fs::write(&good, b"benign").unwrap();
        let rg = one(format!("zALLMATCHSCAN {}\0", good.display()).as_bytes(), 0);
        assert!(rg.trim_end_matches('\0').ends_with("OK"), "got {rg}");
    }

    /// A file ALLMATCHSCAN could not fully examine is answered in the same
    /// words as SCAN, ending in `ERROR`: a bare category is a word clamd
    /// clients read as `OK`.
    #[test]
    fn allmatchscan_ends_a_partial_in_error() {
        let dir = crate::tmpfile::TempDir::new().unwrap();
        let damaged = dir.path().join("damaged.gz");
        let mut gz = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
        gz.extend_from_slice(&[0xff; 64]);
        std::fs::write(&damaged, gz).unwrap();
        let db = Scanner::builtin();
        let lines = scan_one_allmatch(&db, &ScanOptions::default(), &damaged);
        assert_eq!(
            lines,
            [scan_one_path(&db, &ScanOptions::default(), &damaged)],
            "ALLMATCHSCAN and SCAN disagree"
        );
        assert!(lines[0].ends_with(b" UNSCANNABLE ERROR"), "{lines:?}");
    }

    #[test]
    fn shutdown_disabled_reports_error_and_does_not_exit() {
        // With the hook returning false (disabled), SHUTDOWN must reply an ERROR
        // rather than silently succeeding, and obviously not kill the test.
        let (mut client, server) = UnixStream::pair().unwrap();
        let db = Scanner::builtin();
        let opts = ScanOptions::default();
        std::thread::spawn(move || {
            let reader = AncillaryReader::new(&server);
            let _ = handle_conn(
                reader,
                &server,
                &db,
                &opts,
                &|| {},
                &|| {},
                &|| {},
                &|| false,
                false,
                Reads::with_command(None),
            );
        });
        client.write_all(b"zSHUTDOWN\0").unwrap();
        client.flush().unwrap();
        let mut r = BufReader::new(client.try_clone().unwrap());
        let mut buf = Vec::new();
        r.read_until(0, &mut buf).unwrap();
        let reply = String::from_utf8_lossy(&buf);
        assert!(
            reply.contains("disabled") && reply.contains("ERROR"),
            "got {reply}"
        );
        let _ = client.write(b"");
    }

    #[test]
    fn shutdown_enabled_fires_hook() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (mut client, server) = UnixStream::pair().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let h = Arc::clone(&hits);
        let db = Scanner::builtin();
        let opts = ScanOptions::default();
        std::thread::spawn(move || {
            let reader = AncillaryReader::new(&server);
            let shutdown = || {
                h.fetch_add(1, Ordering::Relaxed);
                true
            };
            let _ = handle_conn(
                reader,
                &server,
                &db,
                &opts,
                &|| {},
                &|| {},
                &|| {},
                &shutdown,
                false,
                Reads::with_command(None),
            );
        });
        client.write_all(b"zSHUTDOWN\0").unwrap();
        client.flush().unwrap();
        // Give the handler a moment to run the hook (no reply is sent on success).
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert_eq!(
            hits.load(Ordering::Relaxed),
            1,
            "shutdown hook must fire once"
        );
        let _ = client.write(b"");
    }

    #[test]
    fn reload_command_fires_hook_and_replies_reloading() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (mut client, server) = UnixStream::pair().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let h = Arc::clone(&hits);
        let db = Scanner::builtin();
        let opts = ScanOptions::default();
        std::thread::spawn(move || {
            let reader = AncillaryReader::new(&server);
            let reload = || {
                h.fetch_add(1, Ordering::Relaxed);
            };
            let _ = handle_conn(
                reader,
                &server,
                &db,
                &opts,
                &|| {},
                &|| {},
                &reload,
                &|| false,
                false,
                Reads::with_command(None),
            );
        });
        client.write_all(b"zRELOAD\0").unwrap();
        client.flush().unwrap();
        let mut r = BufReader::new(client.try_clone().unwrap());
        let mut buf = Vec::new();
        r.read_until(0, &mut buf).unwrap();
        let reply = String::from_utf8_lossy(&buf);
        assert_eq!(reply.trim_end_matches('\0'), "RELOADING", "got {reply}");
        assert_eq!(
            hits.load(Ordering::Relaxed),
            1,
            "reload hook must fire once"
        );
        let _ = client.write(b"");
    }

    /// [`serve`], with `command_read` as the most time one command may take.
    fn serve_within(command_read: Option<Duration>) -> UnixStream {
        let (client, server) = UnixStream::pair().unwrap();
        let db = Scanner::builtin();
        let opts = ScanOptions::default();
        std::thread::spawn(move || {
            let reader = AncillaryReader::new(&server);
            let _ = handle_conn(
                reader,
                &server,
                &db,
                &opts,
                &|| {},
                &|| {},
                &|| {},
                &|| false,
                false,
                Reads::with_command(command_read),
            );
        });
        client
    }

    /// A client that sends nothing is let go once one read has waited the
    /// address's `idle-secs`.
    #[test]
    fn a_client_that_sends_nothing_is_let_go_after_the_idle_wait() {
        let (mut client, server) = UnixStream::pair().unwrap();
        let (db, opts) = (Scanner::builtin(), ScanOptions::default());
        let reads = Reads {
            idle: Duration::from_millis(300),
            ..Reads::with_command(None)
        };
        let start = std::time::Instant::now();
        std::thread::spawn(move || {
            let reader = AncillaryReader::new(&server);
            let _ = handle_conn(
                reader,
                &server,
                &db,
                &opts,
                &|| {},
                &|| {},
                &|| {},
                &|| false,
                false,
                reads,
            );
        });
        assert_eq!(read_to_close(&mut client), "");
        let waited = start.elapsed();
        assert!(
            waited >= Duration::from_millis(250) && waited < Duration::from_secs(10),
            "{waited:?}"
        );
    }

    /// What the daemon sends until it closes the connection or resets it. A
    /// daemon that never does leaves the test with what it got in 20 seconds,
    /// not hanging.
    fn read_to_close(client: &mut UnixStream) -> String {
        client
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let mut out = Vec::new();
        let mut buf = [0u8; 256];
        while let Ok(n) = client.read(&mut buf) {
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    /// Sends `bytes` one at a time, `gap` apart, from a thread of its own so
    /// that the caller can read the reply meanwhile. The thread ends when the
    /// daemon closes the connection.
    fn drip(client: &UnixStream, bytes: Vec<u8>, gap: Duration) -> std::thread::JoinHandle<()> {
        let mut w = client.try_clone().unwrap();
        std::thread::spawn(move || {
            for b in bytes {
                if w.write_all(&[b]).is_err() {
                    return;
                }
                std::thread::sleep(gap);
            }
        })
    }

    /// The chunk header of an `INSTREAM` that promises 1000 bytes.
    fn chunk_header() -> Vec<u8> {
        1000u32.to_be_bytes().to_vec()
    }

    const TIMED_OUT: &str = "COMMAND READ TIMED OUT\n";

    #[test]
    fn a_command_line_sent_a_byte_at_a_time_is_cut_off() {
        let mut client = serve_within(Some(Duration::from_millis(300)));
        let sender = drip(&client, b"zINSTREAM\0".to_vec(), Duration::from_millis(50));
        assert_eq!(read_to_close(&mut client), TIMED_OUT);
        sender.join().unwrap();
    }

    #[test]
    fn a_stream_sent_a_byte_at_a_time_is_cut_off() {
        let mut client = serve_within(Some(Duration::from_millis(300)));
        client.write_all(b"zINSTREAM\0").unwrap();
        let mut data = chunk_header();
        data.extend_from_slice(&[b'a'; 100]);
        let sender = drip(&client, data, Duration::from_millis(50));
        assert_eq!(read_to_close(&mut client), TIMED_OUT);
        sender.join().unwrap();
    }

    #[test]
    fn an_exinstream_sent_a_byte_at_a_time_is_answered_with_an_error() {
        let mut client = serve_within(Some(Duration::from_millis(300)));
        client.write_all(b"zEXINSTREAM\0").unwrap();
        let mut data = chunk_header();
        data.extend_from_slice(&[b'a'; 100]);
        let sender = drip(&client, data, Duration::from_millis(50));
        let reply = read_to_close(&mut client);
        assert!(
            reply.contains("\"status\":\"ERROR\"") && reply.contains("took longer"),
            "{reply}"
        );
        sender.join().unwrap();
    }

    /// The same slow client, with no limit and with a long one, is served: the
    /// cut-off above is the limit's doing, not the transport's.
    #[test]
    fn the_same_slow_stream_is_scanned_without_a_limit_or_within_one() {
        for limit in [None, Some(Duration::from_secs(60))] {
            let mut client = serve_within(limit);
            client.write_all(b"zINSTREAM\0").unwrap();
            let mut data = 10u32.to_be_bytes().to_vec();
            data.extend_from_slice(&[b'a'; 10]);
            data.extend_from_slice(&0u32.to_be_bytes());
            let sender = drip(&client, data, Duration::from_millis(20));
            assert_eq!(read_to_close(&mut client), "stream: OK\0", "{limit:?}");
            sender.join().unwrap();
        }
    }

    /// A session's commands each have their own time, from their first byte:
    /// the wait between them is the socket's timeout, not the command's.
    #[test]
    fn each_command_of_a_session_has_its_own_time() {
        let mut client = serve_within(Some(Duration::from_millis(300)));
        client
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let mut r = BufReader::new(client.try_clone().unwrap());
        let mut reply = || {
            let mut buf = Vec::new();
            r.read_until(0, &mut buf).unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        };
        // The first command is in hand with the one that opens the session.
        client.write_all(b"zIDSESSION\0zPING\0").unwrap();
        assert_eq!(reply(), "1: PONG\0");
        std::thread::sleep(Duration::from_millis(600));
        client.write_all(b"zPING\0").unwrap();
        assert_eq!(reply(), "2: PONG\0");
        client.write_all(b"zEND\0").unwrap();
    }

    #[test]
    fn the_wait_for_a_commands_first_byte_is_not_charged_to_it() {
        let mut client = serve_within(Some(Duration::from_millis(300)));
        std::thread::sleep(Duration::from_millis(600));
        // In two pieces, so that a second read is made after the wait.
        client.write_all(b"z").unwrap();
        std::thread::sleep(Duration::from_millis(20));
        client.write_all(b"PING\0").unwrap();
        assert_eq!(read_to_close(&mut client), "PONG\0");
    }

    /// A transport that gives its script's reads in turn and records the wait
    /// it was set to before each.
    struct Scripted {
        reads: std::collections::VecDeque<io::Result<Vec<u8>>>,
        waits: std::cell::RefCell<Vec<Duration>>,
    }

    impl Scripted {
        fn new(reads: Vec<io::Result<Vec<u8>>>) -> Self {
            Self {
                reads: reads.into(),
                waits: Default::default(),
            }
        }
    }

    impl Read for Scripted {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.reads.pop_front() {
                Some(Ok(v)) => {
                    buf[..v.len()].copy_from_slice(&v);
                    Ok(v.len())
                }
                Some(Err(e)) => Err(e),
                None => Ok(0),
            }
        }
    }

    impl SetReadTimeout for Scripted {
        fn set_read_timeout(&self, wait: Duration) -> io::Result<()> {
            self.waits.borrow_mut().push(wait);
            Ok(())
        }
    }

    impl FdSource for Scripted {
        fn take_fd(&mut self) -> Passed {
            Passed::Nothing
        }
    }

    /// A client's bytes, made as they are read, and how many were read.
    struct Sent<R> {
        inner: R,
        read: std::rc::Rc<std::cell::Cell<u64>>,
    }

    impl<R: Read> Read for Sent<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.inner.read(buf)?;
            self.read.set(self.read.get() + n as u64);
            Ok(n)
        }
    }

    impl<R> SetReadTimeout for Sent<R> {
        fn set_read_timeout(&self, _wait: Duration) -> io::Result<()> {
            Ok(())
        }
    }

    impl<R> FdSource for Sent<R> {
        fn take_fd(&mut self) -> Passed {
            Passed::Nothing
        }
    }

    /// A stream longer than the drain reads past the limit, or a request
    /// answered before its end, is answered, and the session ends there: the
    /// rest of it is not read as commands.
    #[test]
    fn a_session_ends_after_a_stream_left_unread() {
        let hold = 1024u64;
        let mut opts = ScanOptions::default();
        opts.max_scan_size = Some(hold);
        let stream = hold + MAX_DRAIN_BYTES;
        let name = u64::from(MAX_STREAM_NAME) + 1;
        for (verb, before, len, first) in [
            (&b"INSTREAM"[..], &b""[..], stream, "1: stream: "),
            (b"EXINSTREAM", b"", stream, "1: {"),
            // A name too long, or a file's stream.
            (b"EXINSTREAM MULTI", b"", name, "1: {"),
            (b"EXINSTREAM MULTI", b"\0\0\0\x01a", stream, "1: {"),
        ] {
            let len = len + 1024 * 1024;
            let mut head = [b"zIDSESSION\0z", verb, b"\0", before].concat();
            head.extend_from_slice(&u32::try_from(len).unwrap().to_be_bytes());
            let all = head.len() as u64 + len + 4;
            let read = std::rc::Rc::new(std::cell::Cell::new(0));
            let sent = Sent {
                inner: io::Cursor::new(head)
                    .chain(io::repeat(0).take(len))
                    .chain(io::Cursor::new(vec![0; 4])),
                read: read.clone(),
            };
            let mut out = Vec::new();
            let r = handle_conn(
                sent,
                &mut out,
                &Scanner::builtin(),
                &opts,
                &|| {},
                &|| {},
                &|| {},
                &|| false,
                false,
                Reads::with_command(None),
            );
            let out = String::from_utf8_lossy(&out);
            let shown: String = out.chars().take(200).collect();
            let verb = String::from_utf8_lossy(verb);
            assert!(r.is_ok(), "{verb}: {r:?}: {shown:?}");
            assert!(
                out.starts_with(first) && out.matches('\0').count() == 1,
                "{verb}: {shown:?}"
            );
            assert!(read.get() < all, "{verb}: the request was read to its end");
        }
    }

    /// The size a reply gives for a stream past `--max-input-bytes` is the
    /// stream's when the drain read it to its end, and a floor when the drain
    /// stopped at its cap and left the rest unread.
    #[test]
    fn a_stream_the_drain_gave_up_on_has_its_size_given_as_a_floor() {
        let hold = 1024u64;
        let mut opts = ScanOptions::default();
        opts.max_scan_size = Some(hold);
        let answer = |verb: &[u8], len: u64| {
            let mut head = [b"z", verb, b"\0"].concat();
            head.extend_from_slice(&u32::try_from(len).unwrap().to_be_bytes());
            let sent = Sent {
                inner: io::Cursor::new(head)
                    .chain(io::repeat(0).take(len))
                    .chain(io::Cursor::new(vec![0; 4])),
                read: std::rc::Rc::new(std::cell::Cell::new(0)),
            };
            let mut out = Vec::new();
            handle_conn(
                sent,
                &mut out,
                &Scanner::builtin(),
                &opts,
                &|| {},
                &|| {},
                &|| {},
                &|| false,
                false,
                Reads::with_command(None),
            )
            .unwrap();
            String::from_utf8_lossy(&out).into_owned()
        };
        for verb in [&b"INSTREAM"[..], b"EXINSTREAM"] {
            let verb_name = String::from_utf8_lossy(verb);
            let whole = hold + 4096;
            let r = answer(verb, whole);
            assert!(
                r.contains(&format!("file size {whole} exceeds")),
                "{verb_name}: a stream read to its end: {r}"
            );
            let r = answer(verb, hold + MAX_DRAIN_BYTES + 1024 * 1024);
            assert!(
                r.contains("file size at least ") && r.contains(" exceeds max-input-bytes"),
                "{verb_name}: a stream left unread: {r}"
            );
        }
    }

    const SOCKET_WAIT: Duration = Duration::from_secs(60);

    fn would_block() -> io::Error {
        io::ErrorKind::WouldBlock.into()
    }

    /// Once a command has begun, a read waits no longer than what is left of
    /// its time: a read already blocked is what would overshoot it.
    #[test]
    fn a_read_waits_no_longer_than_the_command_has_left() {
        let clock = ReadClock::new(Some(Duration::from_secs(10)), SOCKET_WAIT);
        let mut r = Clocked::new(
            Scripted::new(vec![Ok(b"x".to_vec()), Ok(b"y".to_vec())]),
            &clock,
        );
        let mut b = [0u8; 8];
        assert_eq!(r.read(&mut b).unwrap(), 1);
        assert_eq!(r.read(&mut b).unwrap(), 1);
        let waits = r.get_ref().waits.borrow().clone();
        assert_eq!(waits[0], SOCKET_WAIT, "before the first byte: the socket's");
        assert!(waits[1] <= Duration::from_secs(10), "{waits:?}");
    }

    /// A timeout on the shortened wait is the command's; one on the socket's
    /// own is not, and keeps its kind.
    #[test]
    fn only_a_timeout_on_the_commands_wait_is_the_commands() {
        let mut b = [0u8; 8];
        let clock = ReadClock::new(Some(Duration::from_secs(10)), SOCKET_WAIT);
        let mut r = Clocked::new(
            Scripted::new(vec![Ok(b"x".to_vec()), Err(would_block())]),
            &clock,
        );
        assert_eq!(r.read(&mut b).unwrap(), 1);
        let e = r.read(&mut b).unwrap_err();
        assert!(is_too_slow(&e) && clock.fired(), "{e}");

        let clock = ReadClock::new(Some(Duration::from_secs(1000)), SOCKET_WAIT);
        let mut r = Clocked::new(
            Scripted::new(vec![Ok(b"x".to_vec()), Err(would_block())]),
            &clock,
        );
        assert_eq!(r.read(&mut b).unwrap(), 1);
        let e = r.read(&mut b).unwrap_err();
        assert!(!is_too_slow(&e) && !clock.fired(), "{e}");
        assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn a_read_past_the_commands_time_does_not_reach_the_transport() {
        let clock = ReadClock::new(Some(Duration::from_millis(1)), SOCKET_WAIT);
        clock.restart(true);
        std::thread::sleep(Duration::from_millis(5));
        let mut r = Clocked::new(Scripted::new(vec![Ok(b"x".to_vec())]), &clock);
        let e = r.read(&mut [0u8; 8]).unwrap_err();
        assert!(is_too_slow(&e) && clock.fired(), "{e}");
        assert_eq!(r.get_ref().reads.len(), 1, "the transport was read");
        // The next command starts afresh.
        clock.restart(false);
        assert_eq!(r.read(&mut [0u8; 8]).unwrap(), 1);
    }

    #[test]
    fn without_a_limit_the_sockets_timeout_is_left_alone() {
        let clock = ReadClock::new(None, SOCKET_WAIT);
        let mut r = Clocked::new(Scripted::new(vec![Ok(b"x".to_vec())]), &clock);
        assert_eq!(r.read(&mut [0u8; 8]).unwrap(), 1);
        assert!(r.get_ref().waits.borrow().is_empty());
    }

    /// A limit no clock can add to an instant is no limit, not a panic.
    #[test]
    fn a_limit_past_the_range_of_a_clock_is_no_limit() {
        let clock = ReadClock::new(Some(Duration::MAX), SOCKET_WAIT);
        clock.restart(true);
        let mut r = Clocked::new(
            Scripted::new(vec![Ok(b"x".to_vec()), Ok(b"y".to_vec())]),
            &clock,
        );
        assert_eq!(r.read(&mut [0u8; 8]).unwrap(), 1);
        assert_eq!(r.read(&mut [0u8; 8]).unwrap(), 1);
        assert!(!clock.fired());
    }

    /// A command that ran out of time is a limit the operator should see in
    /// the log; the socket's own timeout is an idle client going away.
    #[test]
    fn a_command_out_of_time_is_not_a_quiet_disconnect() {
        let slow = io::Error::new(io::ErrorKind::TimedOut, CommandTooSlow);
        assert!(!is_benign_disconnect(&slow));
        assert!(is_benign_disconnect(&io::ErrorKind::TimedOut.into()));
    }

    #[test]
    fn the_limit_is_the_default_unless_given_and_off_is_none() {
        assert_eq!(command_read_limit(None), Some(DEFAULT_COMMAND_READ));
        assert_eq!(command_read_limit(Some(0)), None);
        assert_eq!(command_read_limit(Some(7)), Some(Duration::from_secs(7)));
    }

    /// The error a socket gives a write that waited out its timeout is the one
    /// an idle client's read gives. Only the writer knows which it is.
    #[test]
    fn a_write_that_times_out_names_the_client_that_is_not_reading() {
        struct Fails(io::ErrorKind);
        impl Write for Fails {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(self.0.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Err(self.0.into())
            }
        }
        impl SetWriteTimeout for Fails {
            fn write_wait(&self) -> io::Result<Option<Duration>> {
                Ok(None)
            }
            fn set_write_wait(&self, _: Option<Duration>) -> io::Result<()> {
                Ok(())
            }
        }
        for kind in [io::ErrorKind::WouldBlock, io::ErrorKind::TimedOut] {
            let mut w = Replies::new(Fails(kind), None).unwrap();
            let e = w.write_all(b"PONG").unwrap_err();
            assert!(is_not_reading(&e), "{kind:?}: {e}");
            let e = w.flush().unwrap_err();
            assert!(is_not_reading(&e), "flush, {kind:?}: {e}");
            assert!(!is_benign_disconnect(&e), "it is logged");
        }
        // A client that went away is the quiet case it always was.
        let e = Replies::new(Fails(io::ErrorKind::BrokenPipe), None)
            .unwrap()
            .write_all(b"PONG")
            .unwrap_err();
        assert!(!is_not_reading(&e) && is_benign_disconnect(&e), "{e}");
    }

    /// A client that sends commands and never reads the replies fills the
    /// socket, and the connection is ended by the write timeout instead of
    /// holding its thread for as long as the client keeps the socket open.
    #[test]
    fn a_client_that_never_reads_is_cut_by_the_write_timeout() {
        let (client, server) = UnixStream::pair().unwrap();
        server
            .set_write_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let (done, result) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let db = Scanner::builtin();
            let opts = ScanOptions::default();
            let r = handle_conn(
                AncillaryReader::new(&server),
                &server,
                &db,
                &opts,
                &|| {},
                &|| {},
                &|| {},
                &|| false,
                false,
                Reads::with_command(None),
            );
            let _ = done.send(r);
        });
        let mut w = client.try_clone().unwrap();
        let sender = std::thread::spawn(move || {
            if w.write_all(b"zIDSESSION\0").is_err() {
                return;
            }
            // Far more replies than a socket holds, none of them read.
            let burst = b"zVERSIONCOMMANDS\0".repeat(1000);
            for _ in 0..200 {
                if w.write_all(&burst).is_err() {
                    return;
                }
            }
        });
        let r = result
            .recv_timeout(Duration::from_secs(30))
            .expect("the connection was never ended");
        let e = r.expect_err("a client that does not read is an error");
        assert!(is_not_reading(&e) && !is_benign_disconnect(&e), "{e}");
        drop(client);
        sender.join().unwrap();
    }

    /// [`serve`], under `reads`.
    fn serve_with(reads: Reads) -> UnixStream {
        let (client, server) = UnixStream::pair().unwrap();
        let (db, opts) = (Scanner::builtin(), ScanOptions::default());
        std::thread::spawn(move || {
            let _ = handle_conn(
                AncillaryReader::new(&server),
                &server,
                &db,
                &opts,
                &|| {},
                &|| {},
                &|| {},
                &|| false,
                false,
                reads,
            );
        });
        client
    }

    fn lasting(session: Duration) -> Reads {
        Reads {
            session: Some(session),
            ..Reads::with_command(None)
        }
    }

    /// A client that talks all the time is answered while the connection has
    /// lifetime left, and not after: the wait for its next command is what the
    /// lifetime cuts.
    #[test]
    fn a_session_client_is_answered_until_the_connection_reaches_its_lifetime() {
        let mut client = serve_with(lasting(Duration::from_secs(1)));
        client
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let start = Instant::now();
        client.write_all(b"zIDSESSION\0").unwrap();
        let mut replies = BufReader::new(client.try_clone().unwrap());
        let mut answered = 0;
        let ended = loop {
            if start.elapsed() > Duration::from_secs(8) {
                break false;
            }
            if client.write_all(b"zPING\0").is_err() {
                break true;
            }
            let mut reply = Vec::new();
            match replies.read_until(0, &mut reply) {
                Ok(n) if n > 0 => {
                    assert!(reply.ends_with(b": PONG\0"), "{reply:?}");
                    answered += 1;
                }
                _ => break true,
            }
            std::thread::sleep(Duration::from_millis(300));
        };
        let lived = start.elapsed();
        assert!(ended, "still answering after {lived:?}");
        assert!(answered >= 1, "never answered");
        assert!(lived >= Duration::from_millis(900), "{lived:?}");
        assert!(lived < Duration::from_secs(6), "{lived:?}");
    }

    /// A client that sends nothing is let go at the lifetime, not at the idle
    /// wait.
    #[test]
    fn a_silent_client_is_let_go_at_the_lifetime() {
        let mut client = serve_with(lasting(Duration::from_secs(1)));
        let start = Instant::now();
        assert_eq!(read_to_close(&mut client), "");
        let waited = start.elapsed();
        assert!(
            waited >= Duration::from_millis(900) && waited < Duration::from_secs(10),
            "{waited:?}"
        );
    }

    /// A command whose first byte arrived before the lifetime ended is read
    /// to its end, however long that takes, and answered; the next one is not
    /// read.
    #[test]
    fn a_command_begun_before_the_lifetime_ended_is_answered() {
        let mut client = serve_with(lasting(Duration::from_secs(1)));
        let start = Instant::now();
        client.write_all(b"zIDSESSION\0").unwrap();
        std::thread::sleep(Duration::from_millis(300));
        client.write_all(b"z").unwrap();
        std::thread::sleep(Duration::from_millis(1200));
        client.write_all(b"PING\0zPING\0").unwrap();
        assert_eq!(read_to_close(&mut client), "1: PONG\0");
        assert!(start.elapsed() < Duration::from_secs(10), "never closed");
    }

    /// A reply is bounded in all, not per write: a client that does not read a
    /// large reply is cut by `reply`, though the socket has no write timeout.
    #[test]
    fn a_reply_the_client_does_not_read_is_cut_by_the_reply_budget() {
        let dir = crate::tmpfile::TempDir::new().unwrap();
        for i in 0..8000 {
            let name = format!("{i:04}-{}", "x".repeat(120));
            std::fs::write(dir.path().join(name), b"clean").unwrap();
        }
        let (client, server) = UnixStream::pair().unwrap();
        let reads = Reads {
            reply: Some(Duration::from_millis(500)),
            ..Reads::with_command(None)
        };
        let (done, result) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (db, opts) = (Scanner::builtin(), ScanOptions::default());
            let r = handle_conn(
                AncillaryReader::new(&server),
                &server,
                &db,
                &opts,
                &|| {},
                &|| {},
                &|| {},
                &|| false,
                false,
                reads,
            );
            let _ = done.send(r);
        });
        let mut w = client.try_clone().unwrap();
        w.write_all(format!("zCONTSCAN {}\0", dir.path().display()).as_bytes())
            .unwrap();
        let r = result
            .recv_timeout(Duration::from_secs(30))
            .expect("the connection was never ended");
        let e = r.expect_err("a client that does not read is an error");
        assert!(is_not_reading(&e) && !is_benign_disconnect(&e), "{e}");
        drop(client);
    }

    /// A writer whose writes block for scripted times. A write whose time
    /// reaches the timeout in force waits that long and fails the way a socket
    /// does.
    struct Blocking {
        /// How long each write blocks, in order; none left means no time.
        blocks: std::cell::RefCell<std::collections::VecDeque<Duration>>,
        /// The write timeout in force.
        wait: Cell<Option<Duration>>,
        /// The write timeout in force at each write.
        given: std::cell::RefCell<Vec<Option<Duration>>>,
        /// Times the timeout was changed.
        sets: Cell<usize>,
    }

    impl Blocking {
        fn new(wait: Option<Duration>, blocks: &[u64]) -> Self {
            Self {
                blocks: std::cell::RefCell::new(
                    blocks.iter().map(|ms| Duration::from_millis(*ms)).collect(),
                ),
                wait: Cell::new(wait),
                given: Default::default(),
                sets: Cell::new(0),
            }
        }
    }

    impl Write for &Blocking {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.given.borrow_mut().push(self.wait.get());
            let block = self.blocks.borrow_mut().pop_front().unwrap_or_default();
            match self.wait.get() {
                Some(wait) if block >= wait => {
                    std::thread::sleep(wait);
                    Err(io::ErrorKind::WouldBlock.into())
                }
                _ => {
                    std::thread::sleep(block);
                    Ok(buf.len())
                }
            }
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl SetWriteTimeout for &Blocking {
        fn write_wait(&self) -> io::Result<Option<Duration>> {
            Ok(self.wait.get())
        }
        fn set_write_wait(&self, wait: Option<Duration>) -> io::Result<()> {
            self.sets.set(self.sets.get() + 1);
            self.wait.set(wait);
            Ok(())
        }
    }

    /// Each write is given what is left of the budget, or the socket's own
    /// timeout when that is shorter, so the waits of one reply add up to at
    /// most the budget.
    #[test]
    fn each_write_of_a_reply_gets_what_is_left_of_its_budget() {
        let budget = Duration::from_millis(600);
        let sock = Blocking::new(Some(Duration::from_secs(5)), &[150, 150, 150]);
        let mut w = Replies::new(&sock, Some(budget)).unwrap();
        for _ in 0..3 {
            w.write_all(b"x").unwrap();
        }
        let given = sock.given.borrow().clone();
        assert_eq!(given[0], Some(budget), "the whole budget at first");
        // Each earlier write blocked for at least its 150 ms.
        assert!(
            given[1] <= Some(budget - Duration::from_millis(150)),
            "{given:?}"
        );
        assert!(
            given[2] <= Some(budget - Duration::from_millis(300)),
            "{given:?}"
        );

        // The socket's own timeout, when it is the shorter.
        let sock = Blocking::new(Some(Duration::from_millis(200)), &[]);
        let mut w = Replies::new(&sock, Some(Duration::from_secs(10))).unwrap();
        w.write_all(b"x").unwrap();
        assert_eq!(sock.given.borrow()[0], Some(Duration::from_millis(200)));

        // And with none, the budget alone.
        let sock = Blocking::new(None, &[]);
        let mut w = Replies::new(&sock, Some(budget)).unwrap();
        w.write_all(b"x").unwrap();
        assert_eq!(sock.given.borrow()[0], Some(budget));
    }

    /// Past the budget a write fails as a client that is not reading, whether
    /// it ran out of time inside the write or finds none left, and the
    /// transport is not written to again.
    #[test]
    fn a_write_past_the_reply_budget_fails_as_a_client_not_reading() {
        let sock = Blocking::new(Some(Duration::from_secs(5)), &[200, 200]);
        let mut w = Replies::new(&sock, Some(Duration::from_millis(300))).unwrap();
        w.write_all(b"x").unwrap();
        // 100 ms are left and the write would block for 200.
        let e = w.write_all(b"x").unwrap_err();
        assert!(is_not_reading(&e) && !is_benign_disconnect(&e), "{e}");
        let e = w.write_all(b"x").unwrap_err();
        assert!(is_not_reading(&e), "{e}");
        assert_eq!(sock.given.borrow().len(), 2, "written to with no time left");
    }

    /// Only the time a write is blocked counts: the server's time between two
    /// writes does not, and the next reply has the whole budget again.
    #[test]
    fn only_time_blocked_in_a_write_is_charged_to_the_reply() {
        let budget = Duration::from_secs(1);
        let sock = Blocking::new(Some(Duration::from_secs(5)), &[20, 20, 20, 20]);
        let mut w = Replies::new(&sock, Some(budget)).unwrap();
        for _ in 0..4 {
            w.write_all(b"x").unwrap();
            // Four times what the reply may wait, in all.
            std::thread::sleep(Duration::from_millis(300));
        }
        let given = sock.given.borrow().clone();
        assert!(given[3] > Some(Duration::from_millis(500)), "{given:?}");

        let sock = Blocking::new(Some(Duration::from_secs(5)), &[400, 400]);
        let mut w = Replies::new(&sock, Some(Duration::from_millis(600))).unwrap();
        w.write_all(b"x").unwrap();
        w.start_reply();
        w.write_all(b"x").unwrap();
        assert_eq!(sock.given.borrow()[1], Some(Duration::from_millis(600)));
    }

    /// Each command of a session has its reply's whole budget: two replies
    /// whose writes each wait about two thirds of it are both written.
    #[test]
    fn each_command_of_a_session_starts_a_reply() {
        let reader = Scripted::new(vec![Ok(b"zIDSESSION\0zPING\0zPING\0".to_vec())]);
        // Each reply is one write, of 100 ms.
        let sock = Blocking::new(Some(Duration::from_secs(5)), &[100; 16]);
        let reads = Reads {
            reply: Some(Duration::from_millis(150)),
            ..Reads::with_command(None)
        };
        let (db, opts) = (Scanner::builtin(), ScanOptions::default());
        let r = handle_conn(
            reader,
            &sock,
            &db,
            &opts,
            &|| {},
            &|| {},
            &|| {},
            &|| false,
            false,
            reads,
        );
        let writes = sock.given.borrow().len();
        assert!(r.is_ok(), "after {writes} writes: {r:?}");
        // Two replies, more than one budget's worth of writing in all.
        assert!(writes >= 2, "{writes} writes");
    }

    /// What a budget left of the socket's write timeout does not outlast its
    /// reply: the next is written by a worker that reads the timeout off the
    /// socket the two share.
    #[test]
    fn a_reply_does_not_leave_its_shortened_wait_on_the_socket() {
        let wait = Some(Duration::from_secs(5));
        let sock = Blocking::new(wait, &[100]);
        let budget = Some(Duration::from_millis(200));
        let mut front = Replies::new(&sock, budget).unwrap();
        Replies::new(&sock, budget)
            .unwrap()
            .write_all(b"x")
            .unwrap();
        assert_ne!(sock.wait.get(), wait);
        front.start_reply();
        assert_eq!(sock.wait.get(), wait);
    }

    /// A signal does not end a read: not a connection's, under a clock or
    /// without, and not a job's line or its data.
    #[test]
    fn a_read_cut_by_a_signal_is_made_again() {
        let cut = || Err(io::ErrorKind::Interrupted.into());
        for limit in [None, Some(Duration::from_secs(5))] {
            let clock = ReadClock::new(limit, SOCKET_WAIT);
            let mut r = Clocked::new(Scripted::new(vec![cut(), Ok(b"x".to_vec())]), &clock);
            assert_eq!(r.read(&mut [0; 4]).unwrap(), 1, "{limit:?}");
        }
        let mut line = Vec::new();
        let script = vec![Ok(b"PI".to_vec()), cut(), Ok(b"NG\0".to_vec())];
        let mut r = BufReader::new(Scripted::new(script));
        read_until(&mut r, Delim::Null, &mut line).unwrap();
        assert_eq!(line, b"PING\0");
        let mut r = Scripted::new(vec![Ok(b"a".to_vec()), cut(), Ok(b"b".to_vec())]);
        assert_eq!(read_full(&mut r, &mut [0; 2]).unwrap(), 2);
    }

    /// Without a budget the socket's write timeout is not touched.
    #[test]
    fn without_a_reply_budget_the_sockets_write_timeout_is_left_alone() {
        let wait = Some(Duration::from_secs(5));
        let sock = Blocking::new(wait, &[10, 10]);
        let mut w = Replies::new(&sock, None).unwrap();
        w.write_all(b"x").unwrap();
        w.start_reply();
        w.write_all(b"x").unwrap();
        assert_eq!(sock.sets.get(), 0);
        assert_eq!(sock.wait.get(), wait);
    }

    fn timed_out() -> io::Error {
        io::ErrorKind::TimedOut.into()
    }

    #[test]
    fn an_accept_error_is_transient_unless_the_listener_is_broken() {
        for transient in [
            io::Error::from_raw_os_error(libc::EMFILE),
            io::Error::from_raw_os_error(libc::ENFILE),
            io::Error::from_raw_os_error(libc::ENOBUFS),
            io::Error::from_raw_os_error(libc::ENOMEM),
            io::Error::from_raw_os_error(libc::ECONNABORTED),
            io::Error::from_raw_os_error(libc::EINTR),
            io::Error::from_raw_os_error(libc::EPROTO),
            io::Error::from_raw_os_error(libc::EPERM),
            io::Error::from_raw_os_error(libc::ENETDOWN),
            io::Error::from_raw_os_error(libc::EHOSTUNREACH),
            io::Error::from_raw_os_error(libc::EAGAIN),
            timed_out(),
        ] {
            assert!(transient_accept_error(&transient), "{transient}");
        }
        for broken in [
            io::Error::from_raw_os_error(libc::EBADF),
            io::Error::from_raw_os_error(libc::EINVAL),
            io::Error::from_raw_os_error(libc::ENOTSOCK),
            io::Error::from_raw_os_error(libc::EFAULT),
            io::Error::other("anything else"),
        ] {
            assert!(!transient_accept_error(&broken), "{broken}");
        }
    }

    #[test]
    fn a_failing_accept_waits_longer_each_time_and_starts_over_after_one_that_works() {
        let mut b = AcceptBackoff::default();
        let ms: Vec<u128> = (0..12).map(|_| b.pause().as_millis()).collect();
        assert_eq!(
            ms,
            [5, 10, 20, 40, 80, 160, 320, 640, 1000, 1000, 1000, 1000]
        );
        b.reset();
        assert_eq!(b.pause(), Duration::from_millis(5));
    }

    /// After an accept that failed (what a pool worker asks): a lost race goes
    /// on at once, a transient failure after a pause, anything else ends it.
    #[test]
    fn after_a_failed_accept_a_transient_failure_is_tried_again() {
        let mut b = AcceptBackoff::default();
        let gone = io::Error::from_raw_os_error(libc::EAGAIN);
        assert!(b.again_after(&gone, true));
        // The race took no pause: the first one is still the shortest.
        assert_eq!(b.0, None);
        assert!(b.again_after(&io::Error::from_raw_os_error(libc::EMFILE), false));
        assert_eq!(b.0, Some(Duration::from_millis(10)));
        assert!(!b.again_after(&io::Error::from_raw_os_error(libc::EBADF), false));
    }

    /// Transient failures are retried, connections after them are served, and
    /// the first error that waiting does not mend ends the loop and is returned.
    #[test]
    fn the_accept_loop_retries_what_is_transient_and_ends_on_the_rest() {
        let mut script: Vec<io::Result<u32>> = (0..6)
            .map(|_| Err(io::Error::from_raw_os_error(libc::EMFILE)))
            .collect();
        script.extend([
            Ok(1),
            Err(io::Error::from_raw_os_error(libc::ECONNABORTED)),
            Ok(2),
            Err(io::Error::from_raw_os_error(libc::EBADF)),
            Ok(3),
        ]);
        let mut script = script.into_iter();
        // When each accept was called.
        let mut calls = Vec::new();
        let mut served = Vec::new();
        let end = accept_loop(
            || {
                calls.push(Instant::now());
                script.next().unwrap()
            },
            |n| served.push(n),
        );
        assert_eq!(served, [1, 2], "the connection after the broken listener");
        assert_eq!(end.unwrap_err().raw_os_error(), Some(libc::EBADF));
        assert_eq!(script.len(), 1, "nothing is accepted after the end");
        let gap = |from: usize| calls[from + 1] - calls[from];
        // The sixth failure in a row waited 160 ms, so the pauses grew.
        assert!(gap(5) >= Duration::from_millis(150), "{:?}", gap(5));
        // The failure after a good accept waited 5 ms, not the 320 ms next in line.
        assert!(gap(7) < Duration::from_millis(200), "{:?}", gap(7));
    }
}

/// What a front hands the pool, from the worker's side of the private socket
/// and from the front's.
#[cfg(all(test, unix, feature = "icap"))]
mod front_jobs {
    use super::*;
    use std::io::BufRead;
    use std::os::unix::net::UnixStream;

    /// A worker serving one job on `server` from a thread, and how many times
    /// it armed its limits.
    fn worker(
        server: UnixStream,
        opts: ScanOptions,
    ) -> (std::thread::JoinHandle<io::Result<()>>, Arc<AtomicUsize>) {
        let armed = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&armed);
        let handle = std::thread::spawn(move || {
            let db = Scanner::builtin();
            serve_job(
                &server,
                &db,
                &opts,
                false,
                &|| {
                    count.fetch_add(1, Ordering::SeqCst);
                },
                &|| {},
            )
        });
        (handle, armed)
    }

    /// One NUL-terminated record the worker wrote.
    fn record(from: &mut BufReader<&UnixStream>) -> String {
        let mut out = Vec::new();
        from.read_until(0, &mut out).unwrap();
        assert_eq!(out.pop(), Some(0), "a record ends with NUL: {out:?}");
        String::from_utf8(out).unwrap()
    }

    /// A job whose body is bytes, sent once the worker has started: what it
    /// answered.
    fn stream_job(header: &str, body: &[u8], opts: ScanOptions) -> serde_json::Value {
        let (front, server) = UnixStream::pair().unwrap();
        let (served, armed) = worker(server, opts);
        (&front)
            .write_all(format!("zEXJOB {header}\0").as_bytes())
            .unwrap();
        let mut from = BufReader::new(&front);
        assert_eq!(record(&mut from), "STARTED");
        send_bytes(&front, body).unwrap();
        let answer = record(&mut from);
        served.join().unwrap().unwrap();
        assert_eq!(armed.load(Ordering::SeqCst), 1, "the limits cover the scan");
        serde_json::from_str(&answer).unwrap_or_else(|e| panic!("{answer}: {e}"))
    }

    #[test]
    fn a_worker_scans_a_body_that_comes_as_bytes() {
        let clean = stream_job(r#"{"v":1,"size":5}"#, b"hello", ScanOptions::default());
        assert_eq!(clean["status"], "OK", "{clean}");
        let size = exav_core::unpack::eicar().len();
        let found = stream_job(
            &format!(r#"{{"v":1,"size":{size}}}"#),
            exav_core::unpack::eicar(),
            ScanOptions::default(),
        );
        assert_eq!(found["status"], "FOUND", "{found}");
        assert_eq!(found["signature"], "Exav.Test.EICAR", "{found}");
    }

    /// The verdict record comes first and whole, then the picture: here the
    /// reason there is none, in a process that offers no pictures.
    #[test]
    fn a_worker_sends_the_verdict_and_then_the_picture() {
        let (front, server) = UnixStream::pair().unwrap();
        let (served, _) = worker(server, ScanOptions::default());
        (&front)
            .write_all(b"zEXJOB {\"v\":1,\"size\":5,\"thumbnail\":\"64\"}\0")
            .unwrap();
        let mut from = BufReader::new(&front);
        assert_eq!(record(&mut from), "STARTED");
        send_bytes(&front, b"hello").unwrap();
        assert!(record(&mut from).contains("\"status\":\"OK\""));
        assert_eq!(
            thumbnail::receive(&mut from, None).unwrap(),
            Err("disabled")
        );
        served.join().unwrap().unwrap();
    }

    /// A detection is never drawn, nor a scan that did not say what it found.
    #[test]
    fn only_a_verdict_that_is_not_a_detection_is_drawn() {
        for (reply, why) in [
            (r#"{"status":"OK"}"#, None),
            (r#"{"status":"PARTIAL","category":"UNSCANNABLE"}"#, None),
            (r#"{"status":"ERROR","category":"UNSCANNABLE"}"#, None),
            (r#"{"status":"FOUND","signature":"x"}"#, Some("infected")),
            (r#"{"status":"ERROR","reason":"died"}"#, Some("error")),
            ("garbage", Some("error")),
        ] {
            assert_eq!(not_drawn(reply), why, "{reply}");
        }
    }

    /// A body that spilled is a file, passed as a descriptor: the worker reads
    /// the front's own file.
    #[test]
    fn a_worker_scans_a_body_that_is_a_passed_descriptor() {
        let dir = crate::tmpfile::TempDir::new().unwrap();
        let path = dir.path().join("body");
        std::fs::write(&path, exav_core::unpack::eicar()).unwrap();
        let file = File::open(&path).unwrap();
        let (front, server) = UnixStream::pair().unwrap();
        let (served, _) = worker(server, ScanOptions::default());
        let header = format!(
            r#"zEXJOB {{"v":1,"size":{}}}{}"#,
            exav_core::unpack::eicar().len(),
            "\0"
        );
        (&front).write_all(header.as_bytes()).unwrap();
        let mut from = BufReader::new(&front);
        assert_eq!(record(&mut from), "STARTED");
        send_file(&front, &file).unwrap();
        let answer = record(&mut from);
        served.join().unwrap().unwrap();
        assert!(answer.contains("Exav.Test.EICAR"), "{answer}");
    }

    /// A payload that says it is a descriptor and brings none, and a clamd
    /// job without its client's, are refused: nothing is scanned.
    #[test]
    fn a_job_without_its_descriptor_is_refused() {
        let (front, server) = UnixStream::pair().unwrap();
        let (served, _) = worker(server, ScanOptions::default());
        (&front)
            .write_all(b"zEXJOB {\"v\":1,\"size\":5}\0")
            .unwrap();
        let mut from = BufReader::new(&front);
        assert_eq!(record(&mut from), "STARTED");
        (&front).write_all(&[PAYLOAD_FILE]).unwrap();
        let answer = record(&mut from);
        assert!(answer.contains("without its file descriptor"), "{answer}");
        served.join().unwrap().unwrap();

        let (front, server) = UnixStream::pair().unwrap();
        let (served, armed) = worker(server, ScanOptions::default());
        (&front)
            .write_all(b"zEXJOB {\"clamd\":{\"work\":\"line\"}}\0\x01")
            .unwrap();
        let mut from = BufReader::new(&front);
        let answer = record(&mut from);
        assert!(
            answer.contains("without its client's descriptor"),
            "{answer}"
        );
        served.join().unwrap().unwrap();
        assert_eq!(armed.load(Ordering::SeqCst), 0);
    }

    /// A clamd command that does not reach its worker: the worker writes
    /// nothing to the client and says why to the front, which does.
    #[test]
    fn a_clamd_command_that_does_not_arrive_is_the_fronts_to_answer() {
        use std::os::fd::AsFd;
        let (front, server) = UnixStream::pair().unwrap();
        let (mut client, handed) = UnixStream::pair().unwrap();
        let (served, _) = worker(server, ScanOptions::default());
        (&front)
            .write_all(b"zEXJOB {\"clamd\":{\"work\":\"line\"}}\0")
            .unwrap();
        send_fd_command(&front, &[0], &[handed.as_fd()]).unwrap();
        drop(handed);
        let mut from = BufReader::new(&front);
        assert_eq!(record(&mut from), "STARTED");
        front.shutdown(std::net::Shutdown::Write).unwrap();
        let answer = record(&mut from);
        assert!(answer.starts_with(UNREAD), "{answer}");
        assert!(served.join().unwrap().is_err());
        let mut told = String::new();
        client.read_to_string(&mut told).unwrap();
        assert_eq!(told, "", "two answers to one command");
    }

    /// A front that ends while it sends the work, as a stop makes it, leaves
    /// the client to the worker.
    #[test]
    fn a_front_gone_while_it_sends_leaves_the_client_to_the_worker() {
        use std::os::fd::AsFd;
        for (work, reply) in [
            (
                "stream",
                "stream: scan stopped before it finished ERROR\0".to_string(),
            ),
            (
                "located",
                json_error("scan stopped before it finished") + "\0",
            ),
        ] {
            let (front, server) = UnixStream::pair().unwrap();
            let (mut client, handed) = UnixStream::pair().unwrap();
            let (served, _) = worker(server, ScanOptions::default());
            let header = format!("zEXJOB {{\"clamd\":{{\"work\":\"{work}\",\"delim\":\"z\"}}}}\0");
            (&front).write_all(header.as_bytes()).unwrap();
            send_fd_command(&front, &[0], &[handed.as_fd()]).unwrap();
            drop(handed);
            assert_eq!(record(&mut BufReader::new(&front)), "STARTED");
            drop(front);
            assert!(served.join().unwrap().is_err());
            let mut told = String::new();
            client.read_to_string(&mut told).unwrap();
            assert_eq!(told, reply);
        }
    }

    /// A worker killed after it took a clamd command answered nobody: the front
    /// has the reply, in the words of the command.
    #[test]
    fn a_worker_that_ends_without_a_word_leaves_the_front_a_reply() {
        use std::os::fd::AsFd;
        let dir = crate::tmpfile::TempDir::new().unwrap();
        let path = dir.path().join("jobs");
        let jobs = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let worker = std::thread::spawn(move || {
            let (mut stream, _) = jobs.accept().unwrap();
            read_until(&mut BufReader::new(&stream), Delim::Null, &mut Vec::new()).unwrap();
            stream.write_all(b"STARTED\0").unwrap();
            stream.read_exact(&mut [0; 1]).unwrap();
        });
        let (_client, handed) = UnixStream::pair().unwrap();
        let job = ClientJob {
            kind: ClientKind::Stream,
            id: None,
            delim: Delim::Null,
            reply: None,
        };
        let upload = Work::Line(b"SCAN /x".to_vec());
        let handed = run_client(&path, &job, handed.as_fd(), &upload, None, &|| {});
        worker.join().unwrap();
        let Handed::NoWorker(reply) = handed else {
            panic!("the client is left without an answer");
        };
        assert!(
            reply.starts_with("stream: the scan ") && reply.ends_with(" ERROR"),
            "{reply}"
        );
    }

    /// The front stopped reading the object, and the size says so; what it
    /// held of the object is as short as the size says.
    #[test]
    fn a_worker_words_the_limit_of_an_object_the_front_did_not_finish() {
        let mut opts = ScanOptions::default();
        opts.max_scan_size = Some(4);
        let whole = stream_job(r#"{"v":1,"size":20}"#, b"hello", opts.clone());
        assert_eq!(whole["category"], "LIMITS-EXCEEDED", "{whole}");
        assert!(
            whole["reason"].as_str().unwrap().contains("file size 20 "),
            "{whole}"
        );
        let cut = stream_job(r#"{"v":1,"size":20,"unread":true}"#, b"hello", opts);
        assert!(
            cut["reason"]
                .as_str()
                .unwrap()
                .contains("file size at least 20 "),
            "{cut}"
        );
        // Kept as the scan reports it, for the front to apply `--partial-as`
        // to: a worker that applied it would turn a pass into a clean.
        assert_eq!(cut["status"], "PARTIAL", "{cut}");
    }

    /// A front that gave up while its job waited for a worker is not scanned
    /// for: the worker finds the connection closed when it says it has started.
    #[test]
    fn a_job_the_front_gave_up_on_is_not_scanned() {
        let (front, server) = UnixStream::pair().unwrap();
        (&front)
            .write_all(b"zEXJOB {\"v\":1,\"size\":5}\0")
            .unwrap();
        drop(front);
        let (served, armed) = worker(server, ScanOptions::default());
        let e = served.join().unwrap().expect_err("the front is gone");
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe, "{e}");
        assert_eq!(armed.load(Ordering::SeqCst), 0, "it did not start a scan");
    }

    /// The private socket serves the one verb, and every other listener lacks
    /// it: a clamd client cannot hand a worker a descriptor or a name this way.
    #[test]
    fn only_the_private_socket_knows_the_job_verb() {
        let (front, server) = UnixStream::pair().unwrap();
        let (served, armed) = worker(server, ScanOptions::default());
        (&front).write_all(b"zPING\0").unwrap();
        let mut from = BufReader::new(&front);
        assert_eq!(record(&mut from), "UNKNOWN COMMAND PING ERROR");
        served.join().unwrap().unwrap();
        assert_eq!(armed.load(Ordering::SeqCst), 0);

        // The public listeners' dispatch does not have it.
        let db = Scanner::builtin();
        let reply = dispatch(
            &Command::parse(b"EXJOB {\"v\":1,\"size\":0}"),
            &db,
            &ScanOptions::default(),
            false,
            &mut |_| Ok(()),
        )
        .unwrap();
        assert_eq!(reply, ["UNKNOWN COMMAND EXJOB ERROR"]);
        assert!(!versioncommands("v", true, true, true).contains("EXJOB"));
    }

    /// An object held only in part is over the limit, and the report still
    /// names what the held bytes showed.
    #[test]
    fn an_object_held_in_part_names_what_its_start_held() {
        // A local header of an encrypted stored member of one byte.
        let mut blob = b"PK\x03\x04\x14\0\x01\0".to_vec();
        blob.extend([0; 10]);
        blob.extend([1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0]);
        blob.extend(b"ax");
        let size = blob.len() as u64 + 1;
        let held = Held {
            payload: StreamPayload::Mem(blob),
            short: Some("no room".to_string()),
        };
        let db = Scanner::builtin();
        let (report, _) = scan_held(&db, &ScanOptions::default(), &held, size).unwrap();
        assert_eq!(report.verdict.status_tag(), "LIMITS-EXCEEDED");
        let others: Vec<_> = report
            .also_partial
            .iter()
            .map(Verdict::status_tag)
            .collect();
        assert_eq!(others, ["PASSWORD-PROTECTED"]);
    }

    #[test]
    fn a_job_header_is_read_as_it_is_written() {
        let header = JobHeader {
            name: Some("/a b\"c\n".to_string()),
            size: u64::MAX,
            unread: true,
            short: Some("no room".to_string()),
            coded: Coded::listing("gzip, br, x-odd", Some(Range::Later)),
            as_exinstream: true,
            cancel_on_close: true,
            thumbnail: thumbnail::Size::parse("320x180"),
            picture_only: true,
        };
        let parse = |text: &str| Assignment::parse(text.as_bytes());
        let object = |text: &str| match parse(text) {
            Ok(Assignment::Object(h)) => h,
            _ => panic!("not an object job: {text}"),
        };
        assert_eq!(object(&header.to_json()), header);
        let plain = JobHeader {
            name: None,
            size: 0,
            unread: false,
            short: None,
            coded: Coded::default(),
            as_exinstream: false,
            cancel_on_close: false,
            thumbnail: None,
            picture_only: false,
        };
        assert_eq!(object(&plain.to_json()), plain);
        for job in [
            ClientJob {
                kind: ClientKind::Files {
                    count: 3,
                    truncated: true,
                },
                id: Some(7),
                delim: Delim::Newline,
                reply: Some(Duration::from_secs(60)),
            },
            ClientJob {
                kind: ClientKind::Line,
                id: None,
                delim: Delim::Null,
                reply: None,
            },
        ] {
            match parse(&job.to_json()) {
                Ok(Assignment::Client(read)) => assert_eq!(read, job),
                _ => panic!("not a clamd job"),
            }
        }
        for bad in [
            "",
            "{}",
            "[1]",
            r#"{"clamd":{}}"#,
            r#"{"clamd":{"work":"x"}}"#,
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    /// What a worker's signal handlers write is a front's answer: a scan out
    /// of time is a limit, as everywhere else, and one stopped or aborted is a
    /// scan that did not finish.
    #[test]
    fn a_workers_last_words_are_an_answer() {
        let said = |reply: &[u8]| answer_of(reply.strip_suffix(&[0]).unwrap());
        assert_eq!(
            said(TIMEOUT_REPLY),
            JobAnswer::Partial {
                tag: "LIMITS-EXCEEDED",
                reason: "scan exceeded --max-scan-secs".to_string()
            }
        );
        assert!(matches!(said(ABORT_REPLY), JobAnswer::Error(r) if r.contains("aborted")));
        assert!(matches!(said(STOPPED_REPLY), JobAnswer::Error(r) if r.contains("stopped")));
        // Whatever else is said is not a verdict, and an object is never passed
        // on what nobody could read.
        for junk in ["", "garbage", "{", "{}", r#"{"status":"MAYBE"}"#] {
            assert!(
                matches!(answer_of(junk.as_bytes()), JobAnswer::Error(_)),
                "{junk:?}"
            );
        }
        assert_eq!(answer_of(br#"{"v":1,"status":"OK"}"#), JobAnswer::Clean);
        assert_eq!(
            answer_of(br#"{"v":1,"status":"FOUND","signature":"A.B"}"#),
            JobAnswer::Found("A.B".to_string(), None)
        );
        // Under `--partial-as error` a partial still names its category.
        assert_eq!(
            answer_of(br#"{"v":1,"status":"ERROR","category":"UNSCANNABLE","reason":"r"}"#),
            JobAnswer::Partial {
                tag: "UNSCANNABLE",
                reason: "r".to_string()
            }
        );
        assert_eq!(
            answer_of(br#"{"v":1,"status":"ERROR","reason":"scan failed: x"}"#),
            JobAnswer::Error("scan failed: x".to_string())
        );
    }

    /// Every category a scan can end in is one a front knows by name: a
    /// verdict added to the engine without one would reach the front as an
    /// error, which blocks but misnames what it is.
    #[test]
    fn every_partial_category_is_one_the_front_knows() {
        use exav_core::Verdict;
        let reason = || "r".to_string();
        for verdict in [
            Verdict::LimitsExceeded { reason: reason() },
            Verdict::Unscannable { reason: reason() },
            Verdict::PasswordProtected { reason: reason() },
        ] {
            let report = ScanReport::new(verdict, Vec::new());
            let reply = versioned(&fields_of(&report, None, false));
            assert!(
                matches!(answer_of(reply.as_bytes()), JobAnswer::Partial { .. }),
                "{reply}"
            );
        }
    }

    /// A front's job over a socket that stands in for the pool: the answer
    /// when a worker answers, when none is free in time, and when the worker
    /// dies, with the waiting gauge back at zero.
    #[test]
    fn a_front_hears_what_became_of_its_job() {
        // The gauge of this test alone: the others run beside it.
        crate::metrics::own_counters();
        let dir = crate::tmpfile::TempDir::new().unwrap();
        let path = dir.path().join("s");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let held = Held {
            payload: StreamPayload::Mem(b"hello".to_vec()),
            short: None,
        };
        let coded = Coded::default();
        let job = |size| Job {
            name: None,
            size,
            rest: Rest::Read,
            held: &held,
            coded: &coded,
        };

        // Nobody accepts: the job waits for as long as it is let.
        let waited = Instant::now();
        let r = run_job(&path, &job(5), Some(Duration::from_millis(300)));
        assert_eq!(r, Err(NoWorker));
        assert!(waited.elapsed() >= Duration::from_millis(250));
        assert_eq!(crate::metrics::waiting(), 0);

        // A stand-in for a worker: the first job it can say it started is
        // answered by `answer`. The job the front gave up on above is still
        // queued in the socket, and is the first it takes.
        let worker = |answer: &'static [u8]| {
            let listener = listener.try_clone().unwrap();
            std::thread::spawn(move || {
                loop {
                    let (s, _) = listener.accept().unwrap();
                    let mut from = BufReader::new(&s);
                    let _ = read_command(&mut from).unwrap();
                    if (&s).write_all(b"STARTED\0").is_err() {
                        continue;
                    }
                    // The body, bytes with their length, before the answer.
                    from.read_exact(&mut [0u8; 1 + 8 + 5]).unwrap();
                    (&s).write_all(answer).unwrap();
                    return;
                }
            })
        };

        // A worker that is killed after it started: the front is told, and
        // never hears a clean.
        let killed = worker(b"");
        let r = run_job(&path, &job(5), None).unwrap();
        killed.join().unwrap();
        assert!(matches!(r, JobAnswer::Error(why) if why.contains("ended before")));

        // A worker that answers.
        let answered = worker(b"{\"v\":1,\"status\":\"OK\"}\0");
        assert_eq!(run_job(&path, &job(5), None), Ok(JobAnswer::Clean));
        answered.join().unwrap();
        assert_eq!(crate::metrics::waiting(), 0);

        // Nothing listening any more.
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            run_job(&path, &job(5), None),
            Ok(JobAnswer::Error(why)) if why.contains("cannot reach")
        ));
    }

    /// A private socket's directory left by a pool that was killed is removed
    /// by the next one, and nothing else is: not a live pool's, not another
    /// owner's name, not a socket made a moment ago that nobody listens on yet,
    /// not a directory too young to be told from one that is being made.
    #[test]
    fn a_killed_pools_private_socket_is_swept() {
        let base = crate::tmpfile::TempDir::new().unwrap();
        let make = |name: &str| {
            let dir = base.path().join(name);
            std::fs::create_dir(&dir).unwrap();
            dir
        };
        // As old as a pool that has been up for an hour.
        let aged = |dir: &Path| {
            File::open(dir)
                .unwrap()
                .set_modified(std::time::SystemTime::now() - Duration::from_secs(3600))
                .unwrap();
        };
        let mine = make(".exav-1-0");
        let stale = make(".exav-2-0");
        drop(std::os::unix::net::UnixListener::bind(stale.join("s")).unwrap());
        aged(&stale);
        let live = make(".exav-3-0");
        let _listening = std::os::unix::net::UnixListener::bind(live.join("s")).unwrap();
        aged(&live);
        let other = make("not-a-pool");
        drop(std::os::unix::net::UnixListener::bind(other.join("s")).unwrap());
        aged(&other);
        let made_now = make(".exav-5-0");
        drop(std::os::unix::net::UnixListener::bind(made_now.join("s")).unwrap());
        let young = make(".exav-4-0");

        sweep_stale_sockets(base.path(), &mine);

        assert!(!stale.exists(), "a socket nobody listens on");
        assert!(live.exists(), "a pool that is running");
        assert!(other.join("s").exists(), "a directory of another name");
        assert!(made_now.join("s").exists(), "a socket made a moment ago");
        assert!(young.exists(), "a directory that is empty and new");
        assert!(mine.exists());
    }

    /// Only the supervisor that made the private socket removes it: a worker
    /// that unwinds holds a copy of it, and must not take the socket from the
    /// pool.
    #[test]
    fn a_copy_of_the_private_socket_in_a_child_leaves_it() {
        let (_listener, socket) = PrivateSocket::bind().unwrap();
        let (dir, path) = (socket.dir.clone(), socket.path());
        assert!(path.exists());
        let child = PrivateSocket {
            dir: dir.clone(),
            owner: socket.owner + 1,
        };
        drop(child);
        assert!(path.exists(), "a child's drop removed the socket");
        drop(socket);
        assert!(!dir.exists(), "the supervisor's drop leaves nothing");
    }

    /// The directory and the socket are for this user alone.
    #[test]
    fn the_private_socket_is_for_its_owner_alone() {
        use std::os::unix::fs::PermissionsExt;
        let (_listener, socket) = PrivateSocket::bind().unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&socket.dir), 0o700);
        assert_eq!(mode(&socket.path()), 0o600);
    }
}
