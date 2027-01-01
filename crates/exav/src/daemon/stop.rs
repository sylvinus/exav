//! Stopping. The first `SIGTERM`, `SIGINT` or `SHUTDOWN` takes no new work and
//! lets what runs finish, for `--shutdown-wait-secs` at most; a second signal
//! stops at once.
//!
//! A byte in the drain pipe says a stop has begun. The pipe is made before any
//! child is forked, so every process of a pool sees it at once.
//!
//! What is stopped before it finished is answered: by a worker for the job it
//! is in, by a listener's child told to stop by its supervisor, and by the
//! stopping thread of the in-process model.

use std::cell::Cell;
use std::collections::HashMap;
use std::io::{self, Read};
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::{EXIT_STOPPED, install_restarting_handler};

/// Stop requests received.
static REQUESTS: AtomicUsize = AtomicUsize::new(0);
/// The last signal among them, `0` for none.
static SIGNAL: AtomicI32 = AtomicI32::new(0);
/// The drain pipe, or -1. Never closed once made.
static DRAIN_READ: AtomicI32 = AtomicI32::new(-1);
static DRAIN_WRITE: AtomicI32 = AtomicI32::new(-1);
/// `--shutdown-wait-secs`.
static WAIT_SECS: AtomicU64 = AtomicU64::new(0);
/// The pool's supervisor is loading a database, so its loop sees no signal.
static RELOADING: AtomicBool = AtomicBool::new(false);

/// Make the drain pipe and set the longest wait. Call it before the signal
/// handlers are installed and before any child is forked.
pub(crate) fn arm(wait: Duration) -> io::Result<()> {
    use std::os::fd::IntoRawFd;
    WAIT_SECS.store(wait.as_secs(), Ordering::Relaxed);
    if DRAIN_WRITE.load(Ordering::Relaxed) >= 0 {
        return Ok(());
    }
    // Both ends are close-on-exec, and the one byte written never blocks.
    let (read, write) = io::pipe()?;
    DRAIN_READ.store(read.into_raw_fd(), Ordering::Relaxed);
    DRAIN_WRITE.store(write.into_raw_fd(), Ordering::Relaxed);
    Ok(())
}

/// Say that a stop has begun. Async-signal-safe: an atomic and `write`.
fn announce() {
    let fd = DRAIN_WRITE.load(Ordering::Relaxed);
    if fd >= 0 {
        // SAFETY: `write` reads the one byte of a static. `fd` is the write end
        // of a pipe that is never closed.
        unsafe {
            libc::write(fd, c"".as_ptr().cast(), 1);
        }
    }
}

/// `SIGTERM` and `SIGINT` in the process that serves or supervises.
/// Async-signal-safe: atomics, `write`, `alarm` and `_exit`.
pub(crate) extern "C" fn on_stop_signal(sig: libc::c_int) {
    SIGNAL.store(sig, Ordering::Relaxed);
    let first = REQUESTS.fetch_add(1, Ordering::Relaxed) == 0;
    if first {
        announce();
    }
    if RELOADING.load(Ordering::Relaxed) {
        if first {
            bound_reload();
        } else {
            // SAFETY: `_exit` has no memory precondition. The children answer
            // on the `SIGTERM` their parent's death sends them.
            unsafe { libc::_exit(128 + sig) }
        }
    }
    super::wake();
}

/// End the process after the longest wait. Async-signal-safe.
fn bound_reload() {
    let wait = WAIT_SECS.load(Ordering::Relaxed).clamp(1, u32::MAX.into());
    // SAFETY: `alarm` takes a number of seconds.
    unsafe { libc::alarm(wait as libc::c_uint) };
}

/// The wait of a stop that began while a database was loading is over.
extern "C" fn on_reload_alarm(_sig: libc::c_int) {
    // SAFETY: as in `on_stop_signal`.
    unsafe { libc::_exit(0) }
}

/// The pool's supervisor is about to load a database.
pub(crate) fn reload_begins() {
    // SAFETY: `on_reload_alarm` is async-signal-safe: it only calls `_exit`.
    unsafe { install_restarting_handler(libc::SIGALRM, on_reload_alarm) };
    RELOADING.store(true, Ordering::Relaxed);
    // A signal that came just before the line above set no alarm.
    if requests() > 0 {
        bound_reload();
    }
}

/// The load is over. What is left of a wait that began during it.
pub(crate) fn reload_ends() -> Option<Duration> {
    RELOADING.store(false, Ordering::Relaxed);
    // SAFETY: `alarm(0)` cancels the pending one and returns what was left.
    let left = unsafe { libc::alarm(0) };
    (left > 0).then(|| Duration::from_secs(left.into()))
}

/// Stop as for a first signal: the `SHUTDOWN` command.
pub(crate) fn request() {
    if REQUESTS
        .compare_exchange(0, 1, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
    {
        announce();
        super::wake();
    }
}

/// Stop requests received by this process.
pub(crate) fn requests() -> usize {
    REQUESTS.load(Ordering::Relaxed)
}

/// The exit code of a stop a second signal forced: 128 plus the signal.
pub(crate) fn forced_exit_code() -> u8 {
    128u8.wrapping_add(SIGNAL.load(Ordering::Relaxed) as u8)
}

/// Readable once a stop has begun; -1 before [`arm`].
pub(crate) fn drain_fd() -> RawFd {
    DRAIN_READ.load(Ordering::Relaxed)
}

/// Whether a stop has begun, here or in the supervisor.
pub(crate) fn draining() -> bool {
    let mut fd = [pollin(drain_fd())];
    // SAFETY: one valid `pollfd`. A negative descriptor is ignored.
    drain_fd() >= 0 && unsafe { libc::poll(fd.as_mut_ptr(), 1, 0) } > 0
}

fn pollin(fd: RawFd) -> libc::pollfd {
    libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    }
}

/// What the wait for a command's first byte ended with.
pub(crate) enum Input {
    /// There is something to read, or a read will say what is wrong.
    Ready,
    /// A stop has begun and nothing has arrived.
    Stopping,
    TimedOut,
}

/// Wait up to `wait` for the first byte of a command on `fd`. What has arrived
/// by the time a stop is seen is still read.
pub(crate) fn await_input(fd: RawFd, wait: Duration) -> Input {
    let end = Instant::now().checked_add(wait);
    let mut fds = [pollin(fd), pollin(drain_fd())];
    loop {
        let ms = end.map_or(-1, |e| {
            let left = e.saturating_duration_since(Instant::now());
            left.as_millis().min(libc::c_int::MAX as u128) as libc::c_int
        });
        // SAFETY: two valid `pollfd` for the duration of the call.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, ms) };
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return match n {
            0 => Input::TimedOut,
            _ if n < 0 || fds[0].revents != 0 => Input::Ready,
            _ => Input::Stopping,
        };
    }
}

/// Refuse the connections to come on the listening socket `fd`, for every
/// process that holds it. Linux does; elsewhere they wait in the listen queue
/// until the daemon has ended.
pub(crate) fn refuse_new(fd: RawFd) {
    // SAFETY: `shutdown` takes no pointer.
    unsafe {
        libc::shutdown(fd, libc::SHUT_RD);
    }
}

/// The in-process model: handle the signals, and have a thread end the process
/// once a stop has begun and what was being served is done.
pub(crate) fn start_in_process(wait: Duration) -> io::Result<()> {
    arm(wait)?;
    std::thread::Builder::new().spawn(move || {
        let mut fd = [pollin(drain_fd())];
        // SAFETY: one valid `pollfd` for the duration of the call.
        while unsafe { libc::poll(fd.as_mut_ptr(), 1, -1) } <= 0 {}
        eprintln!(
            "exav: stopping: waiting up to {}s for what is being served",
            wait.as_secs()
        );
        let end = Instant::now().checked_add(wait);
        loop {
            let forced = requests() > 1;
            if forced || super::gate::serving() == 0 || end.is_some_and(|e| Instant::now() >= e) {
                let code = if forced { forced_exit_code() } else { 0 };
                answer_and_exit(code.into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    })?;
    // SAFETY: `on_stop_signal` is async-signal-safe, as its doc says.
    unsafe {
        install_restarting_handler(libc::SIGTERM, on_stop_signal);
        install_restarting_handler(libc::SIGINT, on_stop_signal);
    }
    Ok(())
}

/// The connections this process is still the one to answer, and with what.
static OWED: Mutex<Option<HashMap<RawFd, Arc<[u8]>>>> = Mutex::new(None);

thread_local! {
    /// The connection [`owe`] last named on this thread.
    static CURRENT: Cell<RawFd> = const { Cell::new(-1) };
}

fn owed() -> MutexGuard<'static, Option<HashMap<RawFd, Arc<[u8]>>>> {
    OWED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `fd` waits for an answer from this thread, `reply` if it is stopped first.
/// It must stay open until [`settle`].
pub(crate) fn owe(fd: RawFd, reply: &Arc<[u8]>) {
    CURRENT.set(fd);
    owed().get_or_insert_default().insert(fd, Arc::clone(reply));
}

/// `fd` is answered, or no longer this process's to answer.
pub(crate) fn settle(fd: RawFd) {
    owed().get_or_insert_default().remove(&fd);
}

/// An answer is about to be written on this thread's connection. Blocks while
/// a stop is answering.
#[cfg(any(feature = "icap", feature = "http-listen"))]
pub(crate) fn answering() {
    let fd = CURRENT.replace(-1);
    if fd >= 0 {
        settle(fd);
    }
}

/// Send every connection [`owe`]d its reply, without waiting for a client that
/// does not read, and end the process with `code`.
fn answer_and_exit(code: libc::c_int) -> ! {
    // Held to the end, so that no connection closes and frees its descriptor
    // for another while its reply is written.
    let set = owed();
    for (&fd, reply) in set.iter().flatten() {
        take_received(fd);
        // SAFETY: `send` reads `reply.len()` bytes of `reply`; `fd` is a
        // connection still open, by the lock held.
        unsafe {
            libc::send(fd, reply.as_ptr().cast(), reply.len(), libc::MSG_DONTWAIT);
        }
    }
    // SAFETY: `_exit` has no memory precondition.
    unsafe { libc::_exit(code) }
}

/// The write end of the pipe [`on_sigterm`] writes to.
static STOP: AtomicI32 = AtomicI32::new(-1);

/// Wake the thread that stops the listener. Async-signal-safe: an atomic and
/// `write`.
extern "C" fn on_sigterm(_sig: libc::c_int) {
    let fd = STOP.load(Ordering::Relaxed);
    if fd >= 0 {
        // SAFETY: `write` reads the one byte of a static. `fd` is the write end
        // of a pipe that is never closed.
        unsafe {
            libc::write(fd, c"".as_ptr().cast(), 1);
        }
    }
}

/// In a listener's child: from now on `SIGTERM`, which its supervisor sends,
/// answers every connection [`owe`]d and ends the process.
pub(crate) fn answer_on_stop() -> io::Result<()> {
    use std::os::fd::IntoRawFd;
    let (mut read, write) = io::pipe()?;
    // Never closed: the handler writes to it for the rest of the process.
    STOP.store(write.into_raw_fd(), Ordering::Relaxed);
    std::thread::Builder::new().spawn(move || {
        if read.read_exact(&mut [0u8; 1]).is_ok() {
            answer_and_exit(EXIT_STOPPED);
        }
    })?;
    // SAFETY: `on_sigterm` is async-signal-safe, as its doc says.
    unsafe { install_restarting_handler(libc::SIGTERM, on_sigterm) };
    Ok(())
}

/// Read what has arrived on `fd`, up to a bound and without waiting: closing a
/// TCP socket with unread bytes resets it, and the reply can be lost.
fn take_received(fd: RawFd) {
    let mut sink = [0u8; 8192];
    for _ in 0..8 {
        // SAFETY: `recv` writes at most `sink.len()` bytes into the local
        // `sink`.
        let n = unsafe { libc::recv(fd, sink.as_mut_ptr().cast(), sink.len(), libc::MSG_DONTWAIT) };
        if n <= 0 {
            break;
        }
    }
}
