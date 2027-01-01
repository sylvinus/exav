//! `?max-connections=` of a clamd address, in either worker model: the
//! connections served, and those waiting `?queue-secs=` for one of these to
//! close.
//!
//! A waiting connection is a descriptor and no thread, and nothing is read from
//! it. At most `max-connections` wait; past them nothing is accepted and the
//! others stay in the listen queue.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// A connection just accepted.
pub(crate) enum Conn {
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
    Tcp(std::net::TcpStream),
}

impl Conn {
    #[cfg(unix)]
    pub(crate) fn raw_fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd;
        match self {
            Conn::Unix(s) => s.as_raw_fd(),
            Conn::Tcp(s) => s.as_raw_fd(),
        }
    }
}

/// Takes a connection whose turn has come. Dropping the slot frees its place.
type Serve = Box<dyn Fn(Conn, Slot) + Send + Sync>;

pub(crate) struct Gate {
    max: usize,
    /// `None`: a connection waits as long as it takes.
    queue: Option<Duration>,
    serve: Serve,
    state: Mutex<State>,
    changed: Condvar,
}

#[derive(Default)]
struct State {
    open: usize,
    /// Oldest first, each with when it is turned away.
    waiting: VecDeque<(Conn, Option<Instant>, Serving)>,
    /// The daemon is stopping: none that waits is served.
    stopping: bool,
}

/// Connections being served or waiting, in this process.
static SERVING: AtomicUsize = AtomicUsize::new(0);

/// One of those [`serving`] counts, until dropped.
pub(crate) struct Serving(());

impl Serving {
    pub(crate) fn new() -> Self {
        SERVING.fetch_add(1, Ordering::SeqCst);
        Serving(())
    }
}

impl Drop for Serving {
    fn drop(&mut self) {
        SERVING.fetch_sub(1, Ordering::SeqCst);
    }
}

/// What a stop waits for in the in-process model.
#[cfg(unix)]
pub(crate) fn serving() -> usize {
    SERVING.load(Ordering::SeqCst)
}

/// The place of one served connection.
pub(crate) struct Slot(Arc<Gate>, #[allow(dead_code)] Serving);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.lock().open -= 1;
        self.0.changed.notify_all();
    }
}

impl Gate {
    pub(crate) fn start(
        max: usize,
        queue: Option<Duration>,
        serve: impl Fn(Conn, Slot) + Send + Sync + 'static,
    ) -> io::Result<Arc<Self>> {
        let gate = Arc::new(Self {
            max,
            queue,
            serve: Box::new(serve),
            state: Mutex::default(),
            changed: Condvar::new(),
        });
        let waiting = Arc::clone(&gate);
        std::thread::Builder::new().spawn(move || waiting.dispatch())?;
        Ok(gate)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether a connection may be accepted, waiting up to `wait` for that.
    pub(crate) fn has_room(&self, wait: Duration) -> bool {
        let (state, _) = self
            .changed
            .wait_timeout_while(self.lock(), wait, |s| s.waiting.len() >= self.max)
            .unwrap_or_else(PoisonError::into_inner);
        state.waiting.len() < self.max
    }

    /// Whether no connection is served or waiting.
    #[cfg(unix)]
    pub(crate) fn is_idle(&self) -> bool {
        let state = self.lock();
        state.open == 0 && state.waiting.is_empty()
    }

    /// Serve `conn` now, or have it wait.
    pub(crate) fn admit(self: &Arc<Self>, conn: Conn) {
        let mut state = self.lock();
        if state.waiting.is_empty() && state.open < self.max {
            state.open += 1;
            drop(state);
            (self.serve)(conn, Slot(Arc::clone(self), Serving::new()));
        } else if state.stopping {
            turn_away(&conn, STOPPING);
        } else {
            let until = self.queue.and_then(|q| Instant::now().checked_add(q));
            state.waiting.push_back((conn, until, Serving::new()));
            self.changed.notify_all();
        }
    }

    /// Turn away every connection that waits, and have none wait from now on.
    #[cfg(unix)]
    pub(crate) fn stop(&self) {
        let mut state = self.lock();
        state.stopping = true;
        for (conn, _, serving) in state.waiting.drain(..) {
            turn_away(&conn, STOPPING);
            drop(serving);
        }
        self.changed.notify_all();
    }

    /// Serve the waiting connections as places free up, and turn away those
    /// whose time is up.
    fn dispatch(self: Arc<Self>) {
        let mut state = self.lock();
        loop {
            if state.open < self.max
                && let Some((conn, _, serving)) = state.waiting.pop_front()
            {
                state.open += 1;
                drop(state);
                self.changed.notify_all();
                (self.serve)(conn, Slot(Arc::clone(&self), serving));
                state = self.lock();
                continue;
            }
            let now = Instant::now();
            state = match state.waiting.front().and_then(|w| w.1) {
                Some(until) if now >= until => {
                    // Under the lock, so that the gate is not idle before the
                    // line is written. Nothing here waits for the client.
                    if let Some((conn, _, _serving)) = state.waiting.pop_front() {
                        let queue = self.queue.unwrap_or_default();
                        crate::metrics::refuse_clamd();
                        log_turned_away(queue);
                        turn_away(
                            &conn,
                            &format!(
                                "daemon full: no connection closed within ?queue-secs={} ERROR\n",
                                queue.as_secs()
                            ),
                        );
                    }
                    self.changed.notify_all();
                    state
                }
                Some(until) => {
                    self.changed
                        .wait_timeout(state, until - now)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
                None => self
                    .changed
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner),
            };
        }
    }
}

/// What a connection that waits is told when the daemon stops.
const STOPPING: &str = "daemon stopping ERROR\n";

/// Tell a connection that waits why it is not served, and close it.
///
/// Nothing was read from it, so the line ends as clamd's replies to a command
/// without a `z` or `n` prefix do, with a newline. What it has already sent is
/// taken first: closing over unread data resets a TCP connection, and the line
/// can be lost with it.
pub(super) fn turn_away(conn: &Conn, line: &str) {
    fn say(mut stream: impl Read + Write, line: &str) {
        let mut sink = [0u8; 8192];
        let mut taken = 0;
        while taken < 64 * 1024 {
            match stream.read(&mut sink) {
                Ok(0) | Err(_) => break,
                Ok(n) => taken += n,
            }
        }
        let _ = stream.write_all(line.as_bytes());
    }
    match conn {
        #[cfg(unix)]
        Conn::Unix(s) => {
            let _ = s.set_nonblocking(true);
            say(s, line);
            let _ = s.shutdown(Shutdown::Write);
        }
        Conn::Tcp(s) => {
            let _ = s.set_nonblocking(true);
            say(s, line);
            let _ = s.shutdown(Shutdown::Write);
        }
    }
}

/// At most one line a second: a flood of connections is what makes this happen.
fn log_turned_away(queue: Duration) {
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(PoisonError::into_inner);
    if last.is_none_or(|t| t.elapsed() >= Duration::from_secs(1)) {
        *last = Some(Instant::now());
        eprintln!(
            "exav: clamd: connection refused: none closed within ?queue-secs={}",
            queue.as_secs()
        );
    }
}
