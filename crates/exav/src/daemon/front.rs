//! The pool's clamd front: the child that holds the clamd connections, as
//! ICAP's child holds ICAP's. It reads each command and its data whole and has
//! a worker do what scans ([`run_client`]), so that an idle session or a slow
//! upload takes a thread here and no worker.
//!
//! What it reads from a client is read outside the limits of a job: command
//! lines, `INSTREAM` framing and descriptors, and nothing is decoded.

use std::io::{self, Read};
use std::net::Shutdown;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::gate::{Conn, Gate};
use super::stop::{answer_on_stop, draining, owe, refuse_new, settle};
use super::{
    AcceptBackoff, AncillaryReader, BoundListener, ClientJob, FdSource, Hand, Reads,
    SHUTDOWN_ALLOWED, STOPPED_REPLY, SetReadTimeout, SetWriteTimeout, SideEnv, SideListener,
    TcpListenerStream, UPLOAD_RAM_LIMIT, Work, await_new_work, is_benign_disconnect,
    lost_accept_race, picture_for_client, request_reload_of_parent, run_client, serve_conn,
};

/// One clamd address the front serves.
pub(super) struct Front {
    pub(super) socket: BoundListener,
    pub(super) reads: Reads,
    pub(super) max_connections: usize,
    /// How long a connection waits for its turn, and a command for a worker.
    pub(super) queue: Option<Duration>,
}

/// What the front is told of the pool.
#[derive(Clone, Copy)]
pub(super) struct Settings {
    pub(super) allow_shutdown: bool,
    pub(super) allow_http_scan: bool,
    /// The most the uploads held in memory may take, in all. `0`: no limit.
    pub(super) upload_ram: u64,
}

pub(super) fn side_listener(listeners: Vec<Front>, settings: Settings) -> SideListener {
    let listeners: Vec<Arc<Front>> = listeners.into_iter().map(Arc::new).collect();
    SideListener {
        name: "clamd".to_string(),
        scans: true,
        serve: Box::new(move |env| serve(&listeners, settings, env)),
    }
}

/// The front's process: serve every address until the generation is retired or
/// the daemon stops, then finish the connections in progress.
fn serve(listeners: &[Arc<Front>], settings: Settings, env: SideEnv) -> ! {
    let SideEnv {
        db,
        opts,
        retire,
        pool,
    } = env;
    let fail = |why: &dyn std::fmt::Display| -> ! {
        eprintln!("exav: clamd: listener stopped: {why}");
        std::process::exit(2)
    };
    let Some(pool) = pool else {
        fail(&"the pool gave this listener no socket to scan through");
    };
    SHUTDOWN_ALLOWED.store(settings.allow_shutdown, Ordering::Relaxed);
    if settings.upload_ram != 0 {
        UPLOAD_RAM_LIMIT.store(settings.upload_ram, Ordering::Relaxed);
    }
    // The commands being received are what the front owes.
    if let Err(e) = answer_on_stop() {
        fail(&e);
    }
    let shared = Arc::new(Shared {
        db,
        opts,
        pool,
        settings,
    });
    let mut accepting = Vec::new();
    let mut gates = Vec::new();
    for listener in listeners {
        let (listener, shared) = (Arc::clone(listener), Arc::clone(&shared));
        let gate = {
            let (front, shared) = (Arc::clone(&listener), Arc::clone(&shared));
            Gate::start(front.max_connections, front.queue, move |conn, slot| {
                let (front, shared) = (Arc::clone(&front), Arc::clone(&shared));
                let spawned = std::thread::Builder::new().spawn(move || {
                    let _slot = slot;
                    serve_connection(conn, &front, &shared);
                });
                if let Err(e) = spawned {
                    // The closure is dropped with its slot and connection.
                    eprintln!("exav: no thread for a new connection, dropping it: {e}");
                }
            })
        };
        let gate = match gate {
            Ok(g) => g,
            Err(e) => fail(&e),
        };
        gates.push(Arc::clone(&gate));
        let spawned = std::thread::Builder::new().spawn(move || accept(&listener, &gate, retire));
        match spawned {
            Ok(t) => accepting.push(t),
            Err(e) => fail(&e),
        }
    }
    if !accepting.into_iter().all(|t| t.join().is_ok()) {
        fail(&"a listener thread failed");
    }
    while !gates.iter().all(|g| g.is_idle()) {
        std::thread::sleep(Duration::from_millis(50));
    }
    std::process::exit(0)
}

/// What every connection of the front reads.
struct Shared {
    db: Arc<exav_core::Scanner>,
    opts: Arc<exav_core::ScanOptions>,
    pool: PathBuf,
    settings: Settings,
}

fn retired(retire: RawFd) -> bool {
    let mut fd = libc::pollfd {
        fd: retire,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid `pollfd` for the duration of the call.
    unsafe { libc::poll(&mut fd, 1, 0) > 0 }
}

/// Accept for one address, into its gate.
fn accept(front: &Front, gate: &Arc<Gate>, retire: RawFd) {
    let mut backoff = AcceptBackoff::default();
    loop {
        while !gate.has_room(Duration::from_millis(100)) && !draining() {
            if retired(retire) {
                return;
            }
        }
        if !await_new_work(front.socket.as_raw_fd(), retire) {
            if draining() {
                refuse_new(front.socket.as_raw_fd());
                gate.stop();
            }
            return;
        }
        let conn = match &front.socket {
            BoundListener::Unix(l) => l.accept().map(|(s, _)| Conn::Unix(s)),
            BoundListener::Tcp(l) => l.accept().map(|(s, _)| Conn::Tcp(s)),
        };
        match conn {
            Ok(c) => {
                backoff.reset();
                gate.admit(c);
            }
            Err(e) if backoff.again_after(&e, lost_accept_race(&e)) => {}
            Err(e) => {
                eprintln!("exav: clamd: accept error: {e}");
                std::process::exit(1)
            }
        }
    }
}

fn serve_connection(conn: Conn, front: &Front, shared: &Shared) {
    let reads = front.reads;
    // The listener is non-blocking, and on some systems an accepted socket
    // inherits that. A reply already written must end the connection for its
    // client even while a job no worker took still holds the descriptor, hence
    // the shutdown.
    match conn {
        Conn::Unix(stream) => {
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(reads.idle));
            let _ = stream.set_write_timeout(Some(reads.idle));
            let reader = AncillaryReader::new(&stream);
            converse(reader, &stream, stream.as_fd(), front, shared);
            let _ = stream.shutdown(Shutdown::Write);
        }
        Conn::Tcp(stream) => {
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(reads.idle));
            let _ = stream.set_write_timeout(Some(reads.idle));
            let stream = TcpListenerStream(stream);
            converse(&stream, &stream, stream.0.as_fd(), front, shared);
            let _ = stream.0.shutdown(Shutdown::Write);
        }
    }
}

fn converse<R, W>(rd: R, writer: W, client: BorrowedFd<'_>, front: &Front, shared: &Shared)
where
    R: Read + FdSource + SetReadTimeout,
    W: io::Write + SetWriteTimeout,
{
    let fd = client.as_raw_fd();
    let reads = front.reads;
    let stopped: Arc<[u8]> = STOPPED_REPLY.into();
    let arm = || owe(fd, &stopped);
    let disarm = || settle(fd);
    let allow_shutdown = shared.settings.allow_shutdown;
    let shutdown = || {
        // Not while stopping: a second signal would force the stop.
        if allow_shutdown && !draining() {
            let parent = std::os::unix::process::parent_id() as libc::pid_t;
            // SAFETY: `kill` has no memory precondition.
            unsafe { libc::kill(parent, libc::SIGTERM) };
        }
        allow_shutdown
    };
    let hand: &Hand<'_> = &|work, id, delim| {
        // A picture comes back to this process, which composes the reply.
        if let Work::Thumbnail { upload, size, scan } = &work {
            let handed = picture_for_client(&shared.pool, upload, *size, *scan, fd, front.queue);
            disarm();
            return handed;
        }
        let job = ClientJob::new(&work, id, delim, reads.reply);
        run_client(&shared.pool, &job, client, &work, front.queue, &disarm)
    };
    if let Err(e) = serve_conn(
        rd,
        writer,
        &shared.db,
        &shared.opts,
        &arm,
        &disarm,
        &request_reload_of_parent,
        &shutdown,
        shared.settings.allow_http_scan,
        reads,
        Some(hand),
    ) && !is_benign_disconnect(&e)
    {
        eprintln!("exav: connection error: {e}");
    }
    disarm();
}
