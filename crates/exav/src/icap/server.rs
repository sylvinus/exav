//! The listener and the per-connection request loop.
//!
//! One thread per connection, with a hard cap on how many may be live at once:
//! a connection past it is answered `503`. The thread receives the request,
//! spills the body past `--spill-threshold-bytes`, and answers; the scan is
//! done through [`Scans`], by a worker of the pool, which is built on `fork`,
//! signals and `setrlimit`, none of which this module is allowed to reach for,
//! or in this process under `--workers threads`.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use exav_core::{ScanOptions, Scanner};

use super::chunked::{Body, BodyEnd, BodyError, BodyOutcome, read_chunked_body};
use super::config::IcapConfig;
use super::response::{self, Decision};
use super::scans::{Scanned, Scans};
use super::wire::{Entity, IcapMethod, RequestHead, read_head};
use crate::coded::Coded;
use crate::daemon::{Clocked, Held, ReadClock, Replies, Rest, is_session_over};
use crate::spill::SpillError;

/// A connection's reads: buffered, under the clock of the request in progress.
type ConnReader<'a> = BufReader<Clocked<'a, TcpStream>>;

/// Supplies the signature database to scan the next request with.
///
/// Indirected rather than handed over once, so that a signature reload is
/// visible to in-flight connections and, through the `ISTag` derived from it,
/// to every client cache downstream.
pub(super) trait Signatures: Send + Sync {
    /// The database for the request about to be scanned.
    fn scanner(&self) -> Arc<Scanner>;
}

/// A database that never changes: the forked ICAP child's (Unix only).
#[cfg(unix)]
pub(super) struct FixedDb(Arc<Scanner>);

#[cfg(unix)]
impl FixedDb {
    /// Wrap a database already shared with another server, so one load answers
    /// on every listener a process binds.
    pub(super) fn from_arc(db: Arc<Scanner>) -> Self {
        Self(db)
    }
}

#[cfg(unix)]
impl Signatures for FixedDb {
    fn scanner(&self) -> Arc<Scanner> {
        Arc::clone(&self.0)
    }
}

/// The thread model's database, which the supervisor swaps on a reload.
impl Signatures for crate::daemon::SharedDb {
    fn scanner(&self) -> Arc<Scanner> {
        self.current()
    }
}

/// A bound ICAP listener.
pub(crate) struct Server {
    listener: TcpListener,
    cfg: Arc<IcapConfig>,
}

impl Server {
    /// Bind the configured address.
    pub(super) fn bind(cfg: IcapConfig) -> std::io::Result<Self> {
        let listener = TcpListener::bind(&cfg.listen)?;
        Ok(Self {
            listener,
            cfg: Arc::new(cfg),
        })
    }

    /// The address actually bound, which is how a caller learns the port after
    /// asking for `:0`.
    pub(super) fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// The configuration this listener was bound with, for a caller that reports
    /// what it is serving.
    pub(super) fn config(&self) -> &IcapConfig {
        &self.cfg
    }

    /// Make accepting non-blocking, for a listener more than one process waits on.
    #[cfg(unix)]
    pub(super) fn set_nonblocking(&self) -> std::io::Result<()> {
        self.listener.set_nonblocking(true)
    }

    /// Serve until `wait` says to stop, then finish the requests in progress
    /// and return. `wait` blocks until there is a connection to accept (`true`)
    /// or the server should stop (`false`). An error means the listener failed.
    pub(super) fn run(
        &self,
        db: Arc<dyn Signatures>,
        scans: Arc<dyn Scans>,
        opts: Arc<ScanOptions>,
        wait: &dyn Fn(&TcpListener) -> bool,
    ) -> std::io::Result<()> {
        let live = Arc::new(AtomicUsize::new(0));
        let idle = Arc::new(Idle::default());
        let mut backoff = crate::daemon::AcceptBackoff::default();
        while wait(&self.listener) {
            let stream = match self.listener.accept() {
                Ok((s, _)) => {
                    backoff.reset();
                    s
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                // One failed accept (a client that vanished between the SYN and
                // the accept, say) is not a reason to stop serving. The pause
                // keeps a listener out of descriptors from spinning on it.
                Err(e) => {
                    let pause = backoff.pause();
                    eprintln!(
                        "exav: icap: accept failed, trying again in {} ms: {e}",
                        pause.as_millis()
                    );
                    std::thread::sleep(pause);
                    continue;
                }
            };
            // An accepted socket can inherit the listener's non-blocking mode.
            let _ = stream.set_nonblocking(false);
            if live.fetch_add(1, Ordering::Relaxed) >= self.cfg.max_connections {
                live.fetch_sub(1, Ordering::Relaxed);
                refuse_connection(&stream, &response::istag(&db.scanner(), &self.cfg, &opts));
                continue;
            }
            let _ = stream.set_read_timeout(Some(self.cfg.idle_timeout));
            let _ = stream.set_write_timeout(Some(self.cfg.idle_timeout));
            let _ = stream.set_nodelay(true);
            let (cfg, db, scans, opts, live, idle) = (
                Arc::clone(&self.cfg),
                Arc::clone(&db),
                Arc::clone(&scans),
                Arc::clone(&opts),
                Arc::clone(&live),
                Arc::clone(&idle),
            );
            // Given back by the drop of the closure if the thread cannot be
            // made, which closes the connection.
            let guard = LiveGuard(live);
            let serving = crate::daemon::Serving::new();
            let spawned = std::thread::Builder::new().spawn(move || {
                let _guard = (guard, serving);
                serve_connection(stream, &cfg, db.as_ref(), scans.as_ref(), &opts, &idle);
            });
            if let Err(e) = spawned {
                eprintln!("exav: icap: no thread for a new connection, dropping it: {e}");
            }
        }
        #[cfg(unix)]
        if crate::daemon::stopping() {
            crate::daemon::stop::refuse_new(std::os::fd::AsRawFd::as_raw_fd(&self.listener));
        }
        idle.close_all();
        while live.load(Ordering::SeqCst) > 0 {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        Ok(())
    }
}

/// Connections waiting for their next request, so a server that is stopping
/// can close them rather than wait out the idle timeout. A connection in the
/// middle of a request is not in here and is left to finish it.
#[derive(Default)]
struct Idle {
    closing: AtomicBool,
    next_id: AtomicUsize,
    waiting: Mutex<HashMap<usize, TcpStream>>,
}

impl Idle {
    /// Block until the next request starts arriving on `reader`. `Ok(false)`
    /// at end of stream, or when the server is stopping.
    fn next_request(&self, id: usize, reader: &mut ConnReader<'_>) -> std::io::Result<bool> {
        if let Ok(s) = reader.get_ref().get_ref().try_clone() {
            self.lock().insert(id, s);
        }
        // After registering: either `close_all` sees this connection, or this
        // sees the flag it set first.
        let arrived = if self.closing.load(Ordering::SeqCst) {
            Ok(false)
        } else {
            reader.fill_buf().map(|b| !b.is_empty())
        };
        self.lock().remove(&id);
        arrived
    }

    fn close_all(&self) {
        self.closing.store(true, Ordering::SeqCst);
        for s in self.lock().values() {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<usize, TcpStream>> {
        self.waiting.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Decrements the live-connection count however the handler thread ends.
struct LiveGuard(Arc<AtomicUsize>);

impl Drop for LiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The most the one reply to a refused connection may wait to be written.
const REFUSAL_WRITE: std::time::Duration = std::time::Duration::from_secs(1);

/// Answer a connection past `?max-connections=` with a `503` that says the
/// connection is closing (RFC 3507), and close it.
///
/// Done on the thread that accepts, which must not wait on a client, so nothing
/// here waits: the reply is one short write to a socket with an empty send
/// buffer, under a short write timeout, and no thread is spent on the
/// connection. What the client has already sent is read first, without
/// waiting and up to a bound, because closing a socket that still has unread
/// bytes resets the connection, and a reset can discard a reply the client has
/// not read yet.
fn refuse_connection(stream: &TcpStream, istag: &str) {
    use std::io::Read as _;
    crate::metrics::refuse();
    log_refused_connection();
    let _ = stream.set_nonblocking(true);
    let mut sink = [0u8; 8192];
    let mut taken = 0;
    let mut from = stream;
    while taken < 64 * 1024 {
        match from.read(&mut sink) {
            Ok(0) | Err(_) => break,
            Ok(n) => taken += n,
        }
    }
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_write_timeout(Some(REFUSAL_WRITE));
    let mut to = stream;
    let _ = response::error(503, "Service Unavailable")
        .closing()
        .write_to(&mut to, istag);
    let _ = stream.shutdown(std::net::Shutdown::Write);
}

/// Say that connections are being refused, at most once a second: a flood of
/// them is what makes this happen, and a line each would be the log.
fn log_refused_connection() {
    static LAST: Mutex<Option<std::time::Instant>> = Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if last.is_none_or(|t| t.elapsed() >= std::time::Duration::from_secs(1)) {
        *last = Some(std::time::Instant::now());
        eprintln!("exav: icap: refusing connections with a 503: ?max-connections= are open");
    }
}

/// Whether the connection continues after a request.
enum Next {
    KeepAlive,
    Close,
}

fn serve_connection(
    stream: TcpStream,
    cfg: &IcapConfig,
    db: &dyn Signatures,
    scans: &dyn Scans,
    opts: &ScanOptions,
    idle: &Idle,
) {
    let clock = ReadClock::new(cfg.request_read, cfg.idle_timeout).lasting(cfg.session);
    let mut reader = BufReader::new(Clocked::new(
        match stream.try_clone() {
            Ok(s) => s,
            Err(e) => {
                eprintln!("exav: icap: cannot split connection: {e}");
                return;
            }
        },
        &clock,
    ));
    let mut writer = match Replies::new(&stream, cfg.reply) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("exav: icap: cannot set the write wait: {e}");
            return;
        }
    };
    let id = idle.next_id.fetch_add(1, Ordering::Relaxed);
    // What a request not yet answered gets when the daemon stops waiting.
    #[cfg(unix)]
    let stopped: Arc<[u8]> = {
        let mut unavailable = Vec::new();
        let _ = response::error(503, "Service Unavailable")
            .closing()
            .write_to(&mut unavailable, &response::istag(&db.scanner(), cfg, opts));
        unavailable.into()
    };
    for _ in 0..cfg.keepalive_requests {
        // Past the connection's lifetime no request is read, buffered or not.
        if clock.lifetime_over() {
            break;
        }
        // A request's time runs from its first byte; the wait for that byte is
        // the idle timeout's, or what is left of the connection's lifetime.
        clock.restart(!reader.buffer().is_empty());
        writer.start_reply();
        let next = idle
            .next_request(id, &mut reader)
            .and_then(|more| match more {
                true => {
                    // Until its answer is written: a stop answers it `503`.
                    #[cfg(unix)]
                    crate::daemon::stop::owe(std::os::fd::AsRawFd::as_raw_fd(&stream), &stopped);
                    handle_request(&mut reader, &mut writer, cfg, db, scans, opts)
                }
                false => Ok(Next::Close),
            });
        #[cfg(unix)]
        crate::daemon::stop::answering();
        match next {
            Ok(Next::KeepAlive) => {}
            Ok(Next::Close) => break,
            // The lifetime ran out while waiting for a request: an ordinary end.
            Err(e) if is_session_over(&e) => break,
            Err(e) => {
                if crate::daemon::is_too_slow(&e) {
                    // A limit, not a client that went away: logged, and the
                    // client is told why its connection is closed.
                    eprintln!("exav: icap: {e}");
                    writer.start_reply();
                    let _ = response::error(408, "Request Timeout")
                        .closing()
                        .write_to(&mut writer, &response::istag(&db.scanner(), cfg, opts));
                } else if !is_benign_disconnect(&e) {
                    eprintln!("exav: icap: connection error: {e}");
                }
                break;
            }
        }
    }
    // So that a stop does not wait for a client that keeps its side open.
    if crate::daemon::stopping() {
        clock.restart(false);
    }
    lingering_close(&stream, &mut reader);
}

/// Close a connection without destroying the response just written to it.
///
/// Closing a socket that still has unread bytes in its receive queue makes the
/// kernel send an RST, and an RST discards whatever the peer has not read yet,
/// including the block response that is the entire point of the exchange. So
/// the write side is shut down first (the peer sees a clean end of response),
/// then whatever the peer is still sending is read and dropped, bounded, before
/// the socket goes away.
fn lingering_close(stream: &TcpStream, reader: &mut ConnReader<'_>) {
    /// Enough to cover a client finishing the request it was in the middle of;
    /// past this the RST is the lesser evil.
    const MAX_LINGER_BYTES: u64 = 4 * 1024 * 1024;
    use std::io::Read as _;
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut sink = std::io::sink();
    let mut bounded = reader.take(MAX_LINGER_BYTES);
    let _ = std::io::copy(&mut bounded, &mut sink);
}

/// I/O errors that mean the client went away (or stopped talking long enough to
/// hit the idle timeout), which is how connections normally end. A client that
/// stops reading its answer is not one: a limit cut it, and that is logged, as
/// on the clamd listener.
fn is_benign_disconnect(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    !crate::daemon::is_not_reading(e)
        && matches!(
            e.kind(),
            UnexpectedEof
                | BrokenPipe
                | ConnectionReset
                | ConnectionAborted
                | TimedOut
                | WouldBlock
        )
}

fn handle_request<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    cfg: &IcapConfig,
    db: &dyn Signatures,
    scans: &dyn Scans,
    opts: &ScanOptions,
) -> std::io::Result<Next> {
    let head = match read_head(reader, cfg.max_header_bytes)? {
        Some(h) => h,
        None => return Ok(Next::Close),
    };
    let scanner = db.scanner();
    let istag = response::istag(&scanner, cfg, opts);

    let req = match RequestHead::parse(&head) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("exav: icap: bad request: {e}");
            // The framing is not understood, so where the next request starts
            // is not known either. Answering and closing is the only honest
            // move; keeping the connection would be guessing.
            response::error(400, "Bad Request")
                .closing()
                .write_to(writer, &istag)?;
            return Ok(Next::Close);
        }
    };

    if !cfg.serves(&req.service) {
        // A REQMOD/RESPMOD to an unknown service still has a body queued behind
        // it that will never be read, so the connection cannot be reused.
        response::error(404, "ICAP Service not found")
            .closing()
            .write_to(writer, &istag)?;
        return Ok(Next::Close);
    }

    let close_after = req.wants_close();
    // `None` means the answer already went out on this writer, which is how a
    // rejected body reports back.
    let answer = match req.method {
        IcapMethod::Options => Some(response::options(cfg)),
        IcapMethod::ReqMod | IcapMethod::RespMod => {
            modify(reader, writer, cfg, &req, &scanner, scans, opts, &istag)?
        }
        IcapMethod::Other(ref m) => {
            eprintln!("exav: icap: unsupported method {m}");
            Some(response::error(405, "Method Not Allowed").closing())
        }
    };

    match answer {
        None => Ok(Next::Close),
        Some(mut r) => {
            if close_after || crate::daemon::stopping() {
                r = r.closing();
            }
            let closing = r.close;
            r.write_to(writer, &istag)?;
            Ok(if closing {
                Next::Close
            } else {
                Next::KeepAlive
            })
        }
    }
}

/// Handle a REQMOD or RESPMOD: read the encapsulated message, scan it, and
/// build the answer.
///
/// `Ok(None)` means the answer has already gone out and the connection must
/// close.
#[allow(clippy::too_many_arguments)]
fn modify<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    cfg: &IcapConfig,
    req: &RequestHead,
    scanner: &Scanner,
    scans: &dyn Scans,
    opts: &ScanOptions,
    istag: &str,
) -> std::io::Result<Option<response::Response>> {
    let enc = match req.encapsulated(cfg.max_header_bytes) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("exav: icap: bad Encapsulated header: {e}");
            response::error(400, "Bad Request")
                .closing()
                .write_to(writer, istag)?;
            return Ok(None);
        }
    };
    let preview = match req.preview() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("exav: icap: {e}");
            response::error(400, "Bad Request")
                .closing()
                .write_to(writer, istag)?;
            return Ok(None);
        }
    };

    // The encapsulated HTTP headers: a fixed-size block whose length the
    // (already validated and capped) offset list gives.
    let mut headers = vec![0u8; enc.header_bytes()];
    std::io::Read::read_exact(reader, &mut headers)?;

    let (body_entity, _) = enc.terminal();
    let name = object_name(opts, &headers, enc.span(Entity::ReqHdr));
    // How the body is coded is said by the headers of its own message.
    let coded = enc
        .span(match body_entity {
            Entity::ResBody => Entity::ResHdr,
            _ => Entity::ReqHdr,
        })
        .map(|(s, e)| Coded::from_headers(&headers[s..e]))
        .unwrap_or_default();
    let mut body: Option<Held> = None;
    let mut over_limit = false;
    let mut abandoned = false;
    // Set when a spill budget refused the rest of the object: what was held
    // is scanned, and the verdict is at best the limit.
    let mut rejected: Option<String> = None;
    // Set when the temp filesystem failed: nothing is scanned.
    let mut failed = false;
    let mut total = 0u64;

    if body_entity.has_body() {
        let mut buf = Body::new();
        let outcome = match read_body(reader, cfg, opts, &mut buf) {
            Ok(o) => o,
            Err(BodyError::Io(e)) => return Err(e),
            Err(e @ BodyError::Malformed(_)) => {
                eprintln!("exav: icap: {e}");
                response::error(400, "Bad Request")
                    .closing()
                    .write_to(writer, istag)?;
                return Ok(None);
            }
        };
        over_limit = outcome.over_limit;
        abandoned = outcome.abandoned;
        failed = outcome.failed;
        total = outcome.total;
        take_rejection(&mut rejected, &outcome);

        // Preview handling. A `0; ieof` terminator says the preview was the
        // whole object, so there is nothing to ask for. Otherwise the rest is
        // always asked for: no verdict on the head of an object, a detection
        // included, is one the rest cannot change. A signature can require
        // that something is absent or name the end of the file, a check can
        // find the object broken only because it is cut, and an allowlist
        // names the whole of it.
        if preview.is_some() && outcome.end == BodyEnd::Eof && !over_limit && rejected.is_none() {
            response::write_continue(writer)?;
            let o = match read_body(reader, cfg, opts, &mut buf) {
                Ok(o) => o,
                Err(BodyError::Io(e)) => return Err(e),
                Err(e @ BodyError::Malformed(_)) => {
                    eprintln!("exav: icap: {e}");
                    response::error(400, "Bad Request")
                        .closing()
                        .write_to(writer, istag)?;
                    return Ok(None);
                }
            };
            over_limit = o.over_limit;
            abandoned = o.abandoned;
            failed = o.failed;
            total = total.saturating_add(o.total);
            take_rejection(&mut rejected, &o);
        }
        match buf.finish() {
            Ok(payload) => {
                body = Some(Held {
                    payload,
                    short: rejected.clone(),
                });
            }
            Err(e) => {
                failed = true;
                rejected.get_or_insert_with(|| SpillError::Io(e).to_string());
            }
        }
    }

    // The scan every other entry point runs: the part of an object over
    // `--max-input-bytes`, or past what the spill budgets could hold, is
    // scanned, and the limit is reported only with no detection in it.
    let scanned = match body.as_ref() {
        _ if failed => Ok(Decision::Error(rejected.unwrap_or_default()).into()),
        Some(held) if total > 0 => scans.object(
            scanner,
            opts,
            held,
            total,
            if abandoned { Rest::Unread } else { Rest::Read },
            name.as_deref(),
            &coded,
        ),
        _ => Ok(Decision::Clean.into()),
    };
    let Ok(Scanned { decision, member }) = scanned else {
        return Ok(Some(no_worker(cfg, req, abandoned)));
    };

    // A deployment can choose to take delivery of an object exav could not
    // fully examine. Whether that choice can be honoured for *this* object is a
    // second question, and the answer is no when the body is over the limit and
    // the client wants the message handed back: the tail was discarded to reach
    // the next request boundary, so the bytes are gone, and echoing the head
    // alone would deliver a truncated object as if it were the real one.
    let pass_wanted = matches!(&decision, Decision::Partial(tag, _)
        if cfg.partial_as.for_tag(tag) == crate::policy::PartialStatus::Ok);
    let passing = pass_wanted && (!over_limit || req.allow_204());

    if decision.blocks() && !passing {
        if pass_wanted {
            // Not a policy that failed to apply but an object it cannot apply
            // to, and the difference matters to whoever set the policy and is
            // now looking at a block they did not expect.
            eprintln!(
                "exav: icap: cannot pass an object past --max-input-bytes to a client that sent no \
                 `Allow: 204`: the discarded tail is not available to hand back; blocking instead"
            );
        }
        log_block(req, &decision, member.as_deref());
        let mut r = response::block(&decision, cfg.infection_header);
        if abandoned {
            // The discard gave up before the body ended, so the client still
            // has bytes to send that nothing will read. Reusing this connection
            // would read them as the next request.
            r = r.closing();
        }
        return Ok(Some(r));
    }
    if passing {
        log_pass(req, &decision);
    }

    if req.allow_204() {
        let mut r = response::no_content().noting(&decision);
        if abandoned {
            r = r.closing();
        }
        return Ok(Some(r));
    }

    // No `Allow: 204`, so the client wants a whole message back: hand its own
    // message straight back to it.
    let hdr_entity = if enc.span(Entity::ResHdr).is_some() {
        Entity::ResHdr
    } else {
        Entity::ReqHdr
    };
    let hdr = enc
        .span(hdr_entity)
        .map(|(s, e)| &headers[s..e])
        .unwrap_or(&[]);
    Ok(Some(
        response::echo(hdr_entity, hdr, body.map(|h| h.payload)).noting(&decision),
    ))
}

/// Carry a spill budget's refusal out of a body read, once.
///
/// The preview and the continuation are two reads of one object; whichever hit
/// the budget first is the reason, and the later read must not overwrite it with
/// `None`.
fn take_rejection(slot: &mut Option<String>, outcome: &BodyOutcome) {
    if let Some(reason) = &outcome.rejected
        && slot.is_none()
    {
        eprintln!("exav: icap: cannot buffer this object: {reason}");
        *slot = Some(reason.clone());
    }
}

/// Read an encapsulated body, keeping at most `--max-input-bytes` of it.
fn read_body<R: BufRead>(
    reader: &mut R,
    cfg: &IcapConfig,
    opts: &ScanOptions,
    out: &mut Body,
) -> Result<BodyOutcome, BodyError> {
    read_chunked_body(reader, opts.max_scan_size, cfg.max_drain_bytes, out)
}

/// What an encapsulated object is called when it is scanned: the request
/// target, unless the operator named every object (`opts.filename`).
fn object_name(
    opts: &ScanOptions,
    headers: &[u8],
    req_hdr: Option<(usize, usize)>,
) -> Option<String> {
    match opts.filename {
        None => req_hdr.and_then(|(s, e)| request_target(&headers[s..e])),
        Some(_) => None,
    }
}

/// The answer to a request whose scan no worker took within `?queue-secs=`: a
/// `503`, counted and logged. Not an answer a proxy takes for clean, whatever
/// its bypass setting, and the connection is good for the next request unless
/// the body was left unread.
fn no_worker(cfg: &IcapConfig, req: &RequestHead, abandoned: bool) -> response::Response {
    crate::metrics::refuse();
    eprintln!(
        "exav: icap: {} {} refused with a 503: no scan worker was free within ?queue-secs={}",
        method_name(req),
        req.service,
        cfg.queue
            .map_or_else(|| "off".to_string(), |q| q.as_secs().to_string()),
    );
    let r = response::error(503, "Service Unavailable");
    if abandoned { r.closing() } else { r }
}

/// The request target from an encapsulated HTTP request line, for naming the
/// scanned object. Untrusted, so it is length-capped and stripped of anything
/// that is not printable ASCII before it goes anywhere.
fn request_target(req_hdr: &[u8]) -> Option<String> {
    let line = req_hdr.split(|&b| b == b'\n').next()?;
    let mut fields = line.split(|&b| b == b' ').filter(|f| !f.is_empty());
    let _method = fields.next()?;
    let target = fields.next()?;
    let target: String = target
        .iter()
        .take(512)
        .map(|&b| if b.is_ascii_graphic() { b as char } else { '_' })
        .collect();
    if target.is_empty() {
        None
    } else {
        Some(target)
    }
}

/// Record a block, on stderr and in the `--log` file. Clean objects are not
/// logged: at proxy volumes that is every request, and a log nobody can read is
/// a log nobody reads.
fn log_block(req: &RequestHead, decision: &Decision, member: Option<&str>) {
    // A member's name is the sender's.
    let within = member.map_or_else(String::new, |m| {
        format!(" in '{}'", response::header_safe(m))
    });
    let line = format!(
        "exav: icap: {} {} blocked ({}{within})",
        method_name(req),
        req.service,
        exav_core::unpack::tree::shown_text(&decision.summary())
    );
    eprintln!("{line}");
    crate::log_line(line.as_bytes());
}

/// Record an object policy let through without exav having fully examined it.
///
/// Logged for the same reason the clean case is not: this is the rare event, and
/// it is the one an operator needs to be able to count. A configured pass is a
/// risk the deployment accepted, and accepting it must not also mean losing
/// sight of how often it fires.
fn log_pass(req: &RequestHead, decision: &Decision) {
    let line = format!(
        "exav: icap: {} {} passed unscanned by policy ({})",
        method_name(req),
        req.service,
        exav_core::unpack::tree::shown_text(&decision.summary())
    );
    eprintln!("{line}");
    crate::log_line(line.as_bytes());
}

fn method_name(req: &RequestHead) -> &'static str {
    match req.method {
        IcapMethod::ReqMod => "REQMOD",
        IcapMethod::RespMod => "RESPMOD",
        _ => "?",
    }
}

/// What the fuzz target drives: the requests in `input`, one after another as
/// on a kept-alive connection, answered into the returned bytes. The loop is
/// `serve_connection`'s, over memory in place of a socket.
#[cfg(feature = "_fuzzing")]
pub(crate) fn fuzz_exchange(input: &[u8], db: Arc<Scanner>, opts: &ScanOptions) -> Vec<u8> {
    struct Fixed(Arc<Scanner>);
    impl Signatures for Fixed {
        fn scanner(&self) -> Arc<Scanner> {
            self.0.clone()
        }
    }
    let cfg = IcapConfig::default();
    let db = Fixed(db);
    let mut reader = std::io::Cursor::new(input);
    let mut out = Vec::new();
    for _ in 0..cfg.keepalive_requests {
        match reader.fill_buf().map(|b| b.is_empty()) {
            Ok(false) => {}
            _ => break,
        }
        match handle_request(
            &mut reader,
            &mut out,
            &cfg,
            &db,
            &super::scans::InProcess,
            opts,
        ) {
            Ok(Next::KeepAlive) => {}
            _ => break,
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_the_request_target() {
        assert_eq!(
            request_target(b"GET /downloads/setup.exe HTTP/1.1\r\nHost: a\r\n\r\n"),
            Some("/downloads/setup.exe".to_string())
        );
        assert_eq!(
            request_target(b"GET http://h/a.zip HTTP/1.1\r\n"),
            Some("http://h/a.zip".to_string())
        );
        assert_eq!(request_target(b""), None);
        assert_eq!(request_target(b"GET\r\n"), None);
    }

    #[test]
    fn a_hostile_request_target_is_flattened() {
        let got = request_target(b"GET /a\x00b\x1bc HTTP/1.1\r\n").unwrap();
        assert_eq!(got, "/a_b_c");
        let long = format!("GET /{} HTTP/1.1\r\n", "a".repeat(5000));
        assert!(request_target(long.as_bytes()).unwrap().len() <= 512);
    }

    #[test]
    fn a_reloadable_database_changes_its_istag() {
        let db = crate::daemon::SharedDb::new(Arc::new(Scanner::builtin()));
        let tag = |db: &crate::daemon::SharedDb| {
            response::istag(
                &db.scanner(),
                &IcapConfig::default(),
                &ScanOptions::default(),
            )
        };
        let load = |line: &[u8]| {
            let mut b = exav_core::loader::Builder::new();
            b.add_named_bytes("extra.ndb", line, false);
            b.build().unwrap()
        };
        db.replace(load(b"Test.Marker:0:*:4d5a4d5a\n"));
        let before = tag(&db);

        // An edited line, the same number of signatures.
        db.replace(load(b"Test.Marker:0:*:4d5a4d5b\n"));
        let after = tag(&db);
        assert_ne!(
            before, after,
            "a signature reload must invalidate downstream ICAP caches"
        );
    }

    use std::io::Read;
    use std::time::Duration;

    /// A connection served by [`serve_connection`] under a request time of
    /// `request_read`; the client's end of it.
    fn connect(request_read: Option<Duration>) -> TcpStream {
        connect_with(IcapConfig {
            request_read,
            ..IcapConfig::default()
        })
    }

    /// [`connect`], under `cfg`.
    fn connect_with(cfg: IcapConfig) -> TcpStream {
        connect_under(cfg, ScanOptions::default())
    }

    /// [`connect_with`], scanning under `opts`.
    fn connect_under(cfg: IcapConfig, opts: ScanOptions) -> TcpStream {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        // What `run` does on accept.
        server.set_write_timeout(Some(cfg.idle_timeout)).unwrap();
        std::thread::spawn(move || {
            let db = crate::daemon::SharedDb::new(Arc::new(Scanner::builtin()));
            serve_connection(
                server,
                &cfg,
                &db,
                &super::super::scans::InProcess,
                &opts,
                &Idle::default(),
            );
        });
        client
    }

    /// Sends `bytes` one at a time, `gap` apart, from a thread of its own. The
    /// thread ends when the server closes the connection.
    fn drip(client: &TcpStream, bytes: Vec<u8>, gap: Duration) -> std::thread::JoinHandle<()> {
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

    /// What the server says first: its status line and headers, when the
    /// answer has no body.
    fn answer(client: &mut TcpStream) -> String {
        let mut out = Vec::new();
        let mut buf = [0u8; 512];
        while !out.windows(4).any(|w| w == b"\r\n\r\n") {
            match client.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    const OPTIONS: &[u8] = b"OPTIONS icap://h/avscan ICAP/1.0\r\nHost: h\r\n\r\n";

    #[test]
    fn a_head_sent_a_byte_at_a_time_is_answered_408() {
        let mut client = connect(Some(Duration::from_millis(300)));
        let mut head = b"OPTIONS icap://h/avscan ICAP/1.0\r\nX-Slow: ".to_vec();
        head.extend_from_slice(&[b'a'; 100]);
        let sender = drip(&client, head, Duration::from_millis(50));
        let said = answer(&mut client);
        assert!(
            said.starts_with("ICAP/1.0 408 Request Timeout\r\n"),
            "{said}"
        );
        sender.join().unwrap();
    }

    #[test]
    fn a_body_sent_a_byte_at_a_time_is_answered_408() {
        let mut client = connect(Some(Duration::from_millis(300)));
        let http = "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n";
        let head = format!(
            "RESPMOD icap://h/avscan ICAP/1.0\r\nHost: h\r\n\
             Encapsulated: res-hdr=0, res-body={}\r\n\r\n{http}3e8\r\n",
            http.len()
        );
        client.write_all(head.as_bytes()).unwrap();
        let sender = drip(&client, vec![b'a'; 100], Duration::from_millis(50));
        let said = answer(&mut client);
        assert!(
            said.starts_with("ICAP/1.0 408 Request Timeout\r\n"),
            "{said}"
        );
        sender.join().unwrap();
    }

    /// The same server answers a request that arrives at once, and each of two
    /// on one connection has its own time, however long the wait between them.
    #[test]
    fn requests_that_arrive_in_time_are_answered_and_each_has_its_own_time() {
        let mut client = connect(Some(Duration::from_millis(300)));
        client.write_all(OPTIONS).unwrap();
        assert!(answer(&mut client).starts_with("ICAP/1.0 200 OK\r\n"));
        std::thread::sleep(Duration::from_millis(600));
        client.write_all(OPTIONS).unwrap();
        let said = answer(&mut client);
        assert!(said.starts_with("ICAP/1.0 200 OK\r\n"), "{said}");
    }

    /// On a kept-alive connection the lifetime ends the wait for the next
    /// request, not a request whose first byte arrived before it.
    #[test]
    fn a_connection_past_its_lifetime_reads_no_new_request() {
        // With and without a time limit on the request itself: the lifetime
        // must not cut a request that began, whichever clock bounds it.
        for request_read in [None, IcapConfig::default().request_read] {
            let mut client = connect_with(IcapConfig {
                session: Some(Duration::from_secs(2)),
                request_read,
                ..IcapConfig::default()
            });
            let start = std::time::Instant::now();
            client.write_all(OPTIONS).unwrap();
            assert!(answer(&mut client).starts_with("ICAP/1.0 200 OK\r\n"));
            // A request begun in time, finished after the lifetime.
            std::thread::sleep(Duration::from_millis(300));
            let (begun, rest) = OPTIONS.split_at(OPTIONS.len() - 2);
            client.write_all(begun).unwrap();
            std::thread::sleep(Duration::from_millis(2200));
            // With the next request right behind it, already buffered.
            client.write_all(&[rest, OPTIONS].concat()).unwrap();
            let said = answer(&mut client);
            assert!(said.starts_with("ICAP/1.0 200 OK\r\n"), "{said}");
            // The next one is not read, and the connection is closed without a
            // word.
            assert_eq!(said.matches("ICAP/1.0").count(), 1, "{said}");
            assert_eq!(answer(&mut client), "");
            assert!(start.elapsed() < Duration::from_secs(15), "never closed");
        }
    }

    /// A client that does not read a large answer is cut by `reply`, though
    /// every write is within the socket's own timeout.
    #[test]
    fn an_answer_the_client_does_not_read_is_cut_by_the_reply_budget() {
        // The body crosses the spill threshold: held until the server has
        // given its share of the process-wide budget back.
        let _budget = crate::spill::budget_guard();
        let before = crate::spill::in_use();
        let mut client = connect_with(IcapConfig {
            reply: Some(Duration::from_secs(1)),
            ..IcapConfig::default()
        });
        // Far more than the two socket buffers hold.
        let body = vec![b'a'; 64 * 1024 * 1024];
        let http = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n";
        let head = format!(
            "RESPMOD icap://h/avscan ICAP/1.0\r\nHost: h\r\n\
             Encapsulated: res-hdr=0, res-body={}\r\n\r\n{http}{:x}\r\n",
            http.len(),
            body.len()
        );
        client.write_all(head.as_bytes()).unwrap();
        client.write_all(&body).unwrap();
        client.write_all(b"\r\n0\r\n\r\n").unwrap();
        // The budget counts the time the writes of the answer are blocked, so
        // it starts running once the answer has begun and the sockets are full,
        // not at the request: the scan before it takes as long as the machine
        // makes it. Wait for the first byte without reading it.
        client
            .set_read_timeout(Some(Duration::from_secs(120)))
            .unwrap();
        let mut first = [0u8; 1];
        match client.peek(&mut first) {
            Ok(1) => {}
            other => panic!("the answer did not start: {other:?}"),
        }
        client
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        assert!(
            crate::spill::in_use() > before,
            "the answer does not carry the held body"
        );
        // Still not reading: the body is returned once the server has given up
        // on the answer.
        let cut = std::time::Instant::now();
        while crate::spill::in_use() > before {
            assert!(
                cut.elapsed() < Duration::from_secs(30),
                "the answer was not cut by the reply budget"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut got = 0;
        let mut buf = vec![0u8; 1 << 20];
        while let Ok(n) = client.read(&mut buf) {
            if n == 0 {
                break;
            }
            got += n;
        }
        assert!(got > 0, "no answer started");
        assert!(got < body.len(), "the whole answer was delivered: {got}");
    }

    /// A body the discard gave up on was counted as far as it went, so the
    /// reason gives its size as a floor.
    #[test]
    fn a_body_the_drain_gave_up_on_has_its_size_given_as_a_floor() {
        let cfg = IcapConfig {
            max_drain_bytes: 1024,
            ..IcapConfig::default()
        };
        let mut opts = ScanOptions::default();
        opts.max_scan_size = Some(1024);
        let mut client = connect_under(cfg, opts);
        let http = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n";
        // A chunk of 64 KiB, of which the 1 KiB that is kept is sent: the rest
        // is past the drain and is never read.
        let head = format!(
            "RESPMOD icap://h/avscan ICAP/1.0\r\nHost: h\r\nAllow: 204\r\n\
             Encapsulated: res-hdr=0, res-body={}\r\n\r\n{http}10000\r\n",
            http.len()
        );
        client.write_all(head.as_bytes()).unwrap();
        client.write_all(&[b'a'; 1024]).unwrap();
        let said = answer(&mut client);
        assert!(
            said.contains("X-Exav-Reason: file size at least 65536 exceeds max-input-bytes 1024"),
            "{said}"
        );
    }

    /// With no limit a slow head is read to its end.
    #[test]
    fn a_slow_head_is_answered_when_there_is_no_limit() {
        let mut client = connect(None);
        let sender = drip(&client, OPTIONS.to_vec(), Duration::from_millis(15));
        let said = answer(&mut client);
        assert!(said.starts_with("ICAP/1.0 200 OK\r\n"), "{said}");
        sender.join().unwrap();
    }
}
