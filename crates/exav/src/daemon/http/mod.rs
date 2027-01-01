//! The HTTP scan listener: `POST /api/v1.0/scan` with the file as the body,
//! answered on the same connection with the JSON of `EXINSTREAM`, and
//! `GET /api/v1.0/version`. One request to a connection.
//!
//! The listener receives the object and answers; the scan is done by a worker
//! of the pool, or in this process under `--workers threads`. A worker whose
//! client leaves is stopped; a scan in this process runs to its end.
#![forbid(unsafe_code)]

mod exchange;
#[cfg(test)]
mod tests;

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use exav_core::{ScanOptions, Scanner};

use self::exchange::{Context, Response, exchange};
use super::gate::{Conn, Serving, turn_away};
use super::{
    AcceptBackoff, Clocked, DEFAULT_IDLE, MAX_DRAIN_BYTES, ReadClock, Replies, SetReadTimeout,
    SetWriteTimeout,
};
use crate::endpoint::{Addr, Endpoint};

/// Connections served at once unless the address says (`?max-connections=`).
const DEFAULT_MAX_CONNECTIONS: usize = 100;

/// The settings of one address.
pub(crate) struct Config {
    addr: Addr,
    max_connections: usize,
    /// `?idle-secs=`: the wait of one read or write.
    idle: Duration,
    /// `?request-secs=`: the time a whole request may take to arrive.
    request_read: Option<Duration>,
    /// `?reply-secs=`: the time the writes of the answer may wait.
    reply: Option<Duration>,
    /// `?queue-secs=`: the wait for a scan worker.
    queue: Option<Duration>,
}

impl Config {
    pub(crate) fn new(e: &Endpoint) -> Self {
        Self {
            addr: e.addr.clone(),
            max_connections: e.max_connections.unwrap_or(DEFAULT_MAX_CONNECTIONS),
            idle: e.idle_secs.map_or(DEFAULT_IDLE, Duration::from_secs),
            request_read: super::command_read_limit(e.request_secs),
            reply: e.reply_secs.map(Duration::from_secs),
            queue: crate::endpoint::queue_limit(e.queue_secs),
        }
    }
}

enum Sock {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixListener),
}

impl Sock {
    fn accept(&self) -> io::Result<Conn> {
        match self {
            Sock::Tcp(l) => l.accept().map(|(s, _)| Conn::Tcp(s)),
            #[cfg(unix)]
            Sock::Unix(l) => l.accept().map(|(s, _)| Conn::Unix(s)),
        }
    }

    #[cfg(unix)]
    fn raw_fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd;
        match self {
            Sock::Tcp(l) => l.as_raw_fd(),
            Sock::Unix(l) => l.as_raw_fd(),
        }
    }
}

macro_rules! on_conn {
    ($conn:expr, $s:ident => $do:expr) => {
        match $conn {
            #[cfg(unix)]
            Conn::Unix($s) => $do,
            Conn::Tcp($s) => $do,
        }
    };
}

impl Read for &Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        on_conn!(*self, s => (&mut &*s).read(buf))
    }
}

impl Write for &Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        on_conn!(*self, s => (&mut &*s).write(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SetReadTimeout for &Conn {
    fn set_read_timeout(&self, wait: Duration) -> io::Result<()> {
        on_conn!(*self, s => s.set_read_timeout(Some(wait)))
    }

    #[cfg(unix)]
    fn input_fd(&self) -> Option<i32> {
        Some(self.raw_fd())
    }
}

impl SetWriteTimeout for &Conn {
    fn write_wait(&self) -> io::Result<Option<Duration>> {
        on_conn!(*self, s => s.write_timeout())
    }

    fn set_write_wait(&self, wait: Option<Duration>) -> io::Result<()> {
        on_conn!(*self, s => s.set_write_timeout(wait))
    }
}

/// Supplies the database of the next request: a reload of the thread model
/// swaps it.
type Database = Arc<dyn Fn() -> Arc<Scanner> + Send + Sync>;

/// What every connection of a listener reads.
struct Shared {
    database: Database,
    opts: Arc<ScanOptions>,
    /// The pool's private socket; `None` scans in this process.
    #[cfg(unix)]
    pool: Option<std::path::PathBuf>,
}

/// A bound listener.
pub(crate) struct Server {
    sock: Sock,
    cfg: Arc<Config>,
    /// The address bound, for the log.
    name: String,
}

impl Server {
    /// Bind the address of `cfg`, before anything is forked.
    pub(crate) fn bind(cfg: Config) -> io::Result<Self> {
        let (sock, name) = match &cfg.addr {
            Addr::Tcp(a) => {
                let l = TcpListener::bind(a)?;
                let bound = l.local_addr()?;
                let name = format!("tcp:{bound}");
                if !bound.ip().to_canonical().is_loopback() {
                    eprintln!(
                        "exav: warning: HTTP on {name} has no password and is not a loopback \
                         address: anyone who reaches it can have files scanned. Keep it on a \
                         private network or behind a proxy"
                    );
                }
                (Sock::Tcp(l), name)
            }
            #[cfg(unix)]
            Addr::Unix { path, mode } => {
                let l = super::bind_unix_socket(path, mode.unwrap_or(super::DEFAULT_SOCKET_MODE))?;
                (Sock::Unix(l), format!("unix:{}", path.display()))
            }
            #[cfg(not(unix))]
            Addr::Unix { .. } => {
                return Err(io::Error::other(
                    "a Unix-socket address needs a Unix platform",
                ));
            }
        };
        Ok(Self {
            sock,
            cfg: Arc::new(cfg),
            name,
        })
    }

    fn announce(&self) {
        super::announce(&format!("exav: serving HTTP on {}", self.name));
    }

    /// Serve until the generation `retire` belongs to is retired or the daemon
    /// stops, then finish the requests in progress. `retire` is -1 where there
    /// are no generations.
    fn run(&self, shared: &Arc<Shared>, retire: i32) {
        let live = Arc::new(AtomicUsize::new(0));
        let mut backoff = AcceptBackoff::default();
        loop {
            #[cfg(unix)]
            if !super::await_new_work(self.sock.raw_fd(), retire) {
                break;
            }
            #[cfg(not(unix))]
            let _ = retire;
            let conn = match self.sock.accept() {
                Ok(conn) => {
                    backoff.reset();
                    conn
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => {
                    let pause = backoff.pause();
                    eprintln!(
                        "exav: http: accept failed, trying again in {} ms: {e}",
                        pause.as_millis()
                    );
                    std::thread::sleep(pause);
                    continue;
                }
            };
            // An accepted socket can inherit the listener's non-blocking mode.
            let _ = on_conn!(&conn, s => s.set_nonblocking(false));
            if live.fetch_add(1, Ordering::Relaxed) >= self.cfg.max_connections {
                live.fetch_sub(1, Ordering::Relaxed);
                self.refuse(&conn);
                continue;
            }
            let _ = (&conn).set_read_timeout(self.cfg.idle);
            let _ = (&conn).set_write_wait(Some(self.cfg.idle));
            if let Conn::Tcp(s) = &conn {
                let _ = s.set_nodelay(true);
            }
            let guard = (LiveGuard(Arc::clone(&live)), Serving::new());
            let (cfg, shared) = (Arc::clone(&self.cfg), Arc::clone(shared));
            let spawned = std::thread::Builder::new().spawn(move || {
                let _guard = guard;
                serve_connection(&conn, &cfg, &shared);
            });
            if let Err(e) = spawned {
                eprintln!("exav: http: no thread for a new connection, dropping it: {e}");
            }
        }
        #[cfg(unix)]
        if super::stopping() {
            super::stop::refuse_new(self.sock.raw_fd());
        }
        while live.load(Ordering::SeqCst) > 0 {
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Answer a connection past `?max-connections=` without waiting for it.
    fn refuse(&self, conn: &Conn) {
        crate::metrics::refuse_http();
        static LAST: Mutex<Option<Instant>> = Mutex::new(None);
        let mut last = LAST.lock().unwrap_or_else(PoisonError::into_inner);
        if last.is_none_or(|t| t.elapsed() >= Duration::from_secs(1)) {
            *last = Some(Instant::now());
            eprintln!("exav: http: refusing connections with a 503: ?max-connections= are open");
        }
        let secs = self.cfg.queue.map_or(1, |q| q.as_secs().max(1));
        let response = Response::refusal(503, "busy", "too many open connections")
            .with("Retry-After", secs.to_string())
            .bytes(false);
        turn_away(conn, &String::from_utf8_lossy(&response));
    }
}

/// Decrements the live-connection count however the handler thread ends.
struct LiveGuard(Arc<AtomicUsize>);

impl Drop for LiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn serve_connection(conn: &Conn, cfg: &Config, shared: &Shared) {
    let clock = ReadClock::new(cfg.request_read, cfg.idle);
    let mut reader = BufReader::new(Clocked::new(conn, &clock));
    let mut writer = match Replies::new(conn, cfg.reply) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("exav: http: cannot set the write wait: {e}");
            return;
        }
    };
    clock.restart(false);
    writer.start_reply();
    // A connection that sends nothing, or is left by a stop before it does,
    // is closed unanswered.
    if !reader.fill_buf().is_ok_and(|b| !b.is_empty()) {
        return;
    }
    // Until its answer is written: a stop answers it `503`.
    #[cfg(unix)]
    {
        let stopped: Arc<[u8]> = Response::refusal(503, "stopping", "the daemon is stopping")
            .with("Retry-After", "1")
            .bytes(false)
            .into();
        super::stop::owe(conn.raw_fd(), &stopped);
    }
    let scanner = (shared.database)();
    let context = Context {
        scanner: &scanner,
        opts: &shared.opts,
        #[cfg(unix)]
        conn: Some(conn.raw_fd()),
        #[cfg(unix)]
        pool: shared.pool.as_deref().map(|socket| exchange::Pool {
            socket,
            queue: cfg.queue,
            client: Some(conn.raw_fd()),
        }),
    };
    let done = exchange(&mut reader, &mut writer, &context);
    #[cfg(unix)]
    super::stop::answering();
    if let Err(e) = done
        && (super::is_not_reading(&e) || !super::is_benign_disconnect(&e))
    {
        eprintln!("exav: http: connection error: {e}");
    }
    close(conn, &clock, &mut reader);
}

/// Close without destroying the answer: closing over unread bytes resets the
/// connection, so what the client still sends is read and dropped first, as far
/// as [`MAX_DRAIN_BYTES`].
fn close(conn: &Conn, clock: &ReadClock, reader: &mut BufReader<Clocked<'_, &Conn>>) {
    let _ = on_conn!(conn, s => s.shutdown(Shutdown::Write));
    // A stop does not wait for a client that keeps its side open.
    clock.restart(!super::stopping());
    let _ = io::copy(&mut reader.take(MAX_DRAIN_BYTES), &mut io::sink());
}

/// The thread model: the listener on a thread of its own, scanning in this
/// process.
pub(crate) fn spawn(server: Server, db: Arc<super::SharedDb>, opts: Arc<ScanOptions>) {
    server.announce();
    let shared = Arc::new(Shared {
        database: Arc::new(move || db.current()),
        opts,
        #[cfg(unix)]
        pool: None,
    });
    std::thread::spawn(move || {
        server.run(&shared, -1);
        // A stop: the process is ended by the thread that waits for it.
        if !super::stopping() {
            eprintln!("exav: http: listener stopped");
            std::process::exit(2);
        }
    });
}

/// The pool: a child of the supervisor holds the connections and hands each
/// scan to a worker.
#[cfg(unix)]
pub(crate) fn forked_child(server: Server) -> super::SideListener {
    super::SideListener {
        name: format!("http {}", server.name),
        scans: true,
        serve: Box::new(move |env| {
            let super::SideEnv {
                db,
                opts,
                retire,
                pool,
            } = env;
            let fail = |why: &dyn std::fmt::Display| -> ! {
                eprintln!("exav: http: listener stopped: {why}");
                std::process::exit(2)
            };
            let Some(pool) = pool else {
                fail(&"the pool gave this listener no socket to scan through");
            };
            server.announce();
            // Stopped by the supervisor, each request not yet answered gets a
            // 503.
            if let Err(e) = super::stop::answer_on_stop() {
                fail(&e);
            }
            // Shared with the other generation's child during a reload, so
            // both wait for readiness instead of blocking in accept.
            let nonblocking = match &server.sock {
                Sock::Tcp(l) => l.set_nonblocking(true),
                Sock::Unix(l) => l.set_nonblocking(true),
            };
            if let Err(e) = nonblocking {
                fail(&e);
            }
            let shared = Arc::new(Shared {
                database: Arc::new(move || Arc::clone(&db)),
                opts,
                pool: Some(pool),
            });
            server.run(&shared, retire);
            std::process::exit(0)
        }),
    }
}

/// One request answered from memory, for the fuzz target.
#[cfg(feature = "_fuzzing")]
pub(crate) fn fuzz_exchange(input: &[u8], scanner: &Scanner, opts: &ScanOptions) -> Vec<u8> {
    let context = Context {
        scanner,
        opts,
        #[cfg(unix)]
        pool: None,
        #[cfg(unix)]
        conn: None,
    };
    let mut out = Vec::new();
    let _ = exchange(&mut &input[..], &mut out, &context);
    out
}
