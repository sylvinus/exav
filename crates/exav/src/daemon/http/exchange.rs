//! One request and its answer.

use std::io::{self, BufRead, Write};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::Duration;

use exav_core::unpack::tree::shown_text;
use exav_core::{ScanOptions, ScanReport, Scanner, Verdict};
use serde_json::{Value, json};

use crate::chunked::{Body, BodyEnd, BodyError, read_http_chunked_body, read_sized_body};
use crate::coded::Coded;
#[cfg(unix)]
use crate::daemon::json_error;
use crate::daemon::thumbnail::{self, Picture, Size};
use crate::daemon::{
    Held, MAX_DRAIN_BYTES, Rest, exinstream_reply, fields_of, is_too_slow, json_line,
    verdict_fields, versioned,
};
use crate::http_request::{Framing, Head, HeadError, header_safe, query, read_head};
use crate::policy::PartialStatus;

/// The largest `?keepalive=`, in seconds.
const MAX_KEEPALIVE_SECS: u64 = 3600;

/// On every answer: a page of any origin may read it. No credentials are used.
const CORS: &str = "Access-Control-Allow-Origin: *\r\n\
    Access-Control-Expose-Headers: X-Exav-Status, X-Exav-Signature, X-Exav-Category, \
    Retry-After\r\n";

/// What a request is answered with.
pub(super) struct Context<'a> {
    pub(super) scanner: &'a Scanner,
    pub(super) opts: &'a ScanOptions,
    /// The workers that scan; `None` scans in this process.
    #[cfg(unix)]
    pub(super) pool: Option<Pool<'a>>,
    /// The client's connection, when there is one for a stop to answer on.
    #[cfg(unix)]
    pub(super) conn: Option<std::os::fd::RawFd>,
}

/// How an object reaches a worker.
#[cfg(unix)]
pub(super) struct Pool<'a> {
    pub(super) socket: &'a std::path::Path,
    /// `?queue-secs=`. `None`: as long as it takes.
    pub(super) queue: Option<Duration>,
    /// The client's connection, whose closing drops a job that still waits.
    pub(super) client: Option<std::os::fd::RawFd>,
}

/// A response of the listener. Every one closes its connection.
pub(super) struct Response {
    code: u16,
    headers: Vec<(&'static str, String)>,
    content_type: &'static str,
    body: Vec<u8>,
}

impl Response {
    fn json(code: u16, body: String) -> Self {
        Self {
            code,
            headers: Vec::new(),
            content_type: "application/json",
            body: body.into_bytes(),
        }
    }

    /// A request that got no verdict. `kind` is the answer's `code`.
    pub(super) fn refusal(code: u16, kind: &str, reason: &str) -> Self {
        let body = versioned(&json!({"status": "ERROR", "code": kind, "reason": reason}));
        let mut response = Self::json(code, body);
        response
            .headers
            .push(("X-Exav-Status", "ERROR".to_string()));
        response
    }

    pub(super) fn with(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }

    /// The bytes of the response, without the body for `head_only`.
    pub(super) fn bytes(&self, head_only: bool) -> Vec<u8> {
        let reason = match self.code {
            200 => "OK",
            204 => "No Content",
            400 => "Bad Request",
            404 => "Not Found",
            405 => "Method Not Allowed",
            406 => "Not Acceptable",
            408 => "Request Timeout",
            415 => "Unsupported Media Type",
            417 => "Expectation Failed",
            422 => "Unprocessable Content",
            500 => "Internal Server Error",
            501 => "Not Implemented",
            503 => "Service Unavailable",
            505 => "HTTP Version Not Supported",
            _ => "",
        };
        let mut out = format!("HTTP/1.1 {} {reason}\r\n", self.code);
        for (name, value) in &self.headers {
            out.push_str(&format!("{name}: {value}\r\n"));
        }
        // A 204 has no body and says nothing of one.
        if self.code != 204 {
            out.push_str(&format!(
                "Content-Type: {}\r\nContent-Length: {}\r\n",
                self.content_type,
                self.body.len()
            ));
        }
        out.push_str(CORS);
        out.push_str(
            "Connection: close\r\nX-Content-Type-Options: nosniff\r\n\
             Cache-Control: no-store\r\n\r\n",
        );
        let mut out = out.into_bytes();
        if !head_only {
            out.extend_from_slice(&self.body);
        }
        out
    }
}

/// What a path does.
#[derive(Clone, Copy)]
enum Route {
    Scan,
    Thumbnail,
    Version,
    /// Of file-scanner's API, which this one is to grow into: `501`.
    Planned,
}

/// Every path that is answered, with its methods besides `OPTIONS`. Any other
/// is `404`. A last segment in braces is any one segment.
const ROUTES: &[(&str, &[&str], Route)] = &[
    ("/api/v1.0/scan", &["POST"], Route::Scan),
    ("/api/v1.0/thumbnail", &["POST"], Route::Thumbnail),
    ("/api/v1.0/version", &["GET", "HEAD"], Route::Version),
    ("/api/v1.0/scan-async", &["POST"], Route::Planned),
    ("/api/v1.0/jobs/{job_id}", &["GET"], Route::Planned),
    ("/api/v2.0/scan", &["POST"], Route::Planned),
    ("/api/v2.0/scan-async", &["POST"], Route::Planned),
    ("/api/v2.0/jobs/{job_id}", &["GET"], Route::Planned),
    ("/.well-known/jwks.json", &["GET"], Route::Planned),
];

fn is_route(route: &str, path: &str) -> bool {
    match route.split_once('{') {
        Some((before, _)) => path
            .strip_prefix(before)
            .is_some_and(|last| !last.is_empty() && !last.contains('/')),
        None => route == path,
    }
}

/// Read one request from `reader` and answer it on `writer`.
pub(super) fn exchange<R: BufRead, W: Write + Send>(
    reader: &mut R,
    writer: &mut W,
    ctx: &Context<'_>,
) -> io::Result<()> {
    let head = match read_head(reader) {
        Ok(head) => head,
        Err(HeadError::Empty) => return Ok(()),
        Err(HeadError::Bad(why)) => {
            return send(writer, &logged("-", refusal(400, why)), false);
        }
        Err(HeadError::Version) => {
            return send(writer, &logged("-", refusal(505, "HTTP/1.x only")), false);
        }
        Err(HeadError::Io(e)) if timed_out(&e) => {
            return send(writer, &logged("-", too_slow()), false);
        }
        Err(HeadError::Io(e)) => return Err(e),
    };
    let head_only = head.method == "HEAD";
    let (path, params) = head
        .target
        .split_once('?')
        .unwrap_or((head.target.as_str(), ""));
    let what = format!("{} {path}", head.method);
    let response = match answer(reader, writer, ctx, &head, path, params)? {
        Ok(Some(response)) => response,
        // Written already.
        Ok(None) => return Ok(()),
        Err(refused) => logged(&what, refused),
    };
    send(writer, &response, head_only)
}

fn send<W: Write>(writer: &mut W, response: &Response, head_only: bool) -> io::Result<()> {
    // From here the answer is this thread's to write, not a stop's.
    #[cfg(unix)]
    crate::daemon::stop::answering();
    writer.write_all(&response.bytes(head_only))?;
    writer.flush()
}

/// A response that is not a verdict, and why, for the log.
type Refused = (Response, String);

fn logged(what: &str, (response, why): Refused) -> Response {
    eprintln!(
        "exav: http: {what} refused with {}: {}",
        response.code,
        shown_text(&why)
    );
    response
}

fn refusal(code: u16, why: &str) -> Refused {
    (Response::refusal(code, "bad-request", why), why.to_string())
}

fn too_slow() -> Refused {
    let why = "the request took too long to arrive";
    (Response::refusal(408, "too-slow", why), why.to_string())
}

fn scan_failed(why: String) -> Refused {
    (Response::refusal(500, "scan-failed", &why), why)
}

fn timed_out(e: &io::Error) -> bool {
    is_too_slow(e)
        || matches!(
            e.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        )
}

/// The response to the request of `head`, its body read from `reader`; `None`
/// when it has been written to `writer` already.
fn answer<R: BufRead, W: Write + Send>(
    reader: &mut R,
    writer: &mut W,
    ctx: &Context<'_>,
    head: &Head,
    path: &str,
    params: &str,
) -> io::Result<Result<Option<Response>, Refused>> {
    let hosts = head.values("host").count();
    if hosts > 1 || (hosts == 0 && !head.http10) {
        return Ok(Err(refusal(400, "an HTTP/1.1 request has one Host")));
    }
    let Some(&(_, methods, route)) = ROUTES.iter().find(|(r, ..)| is_route(r, path)) else {
        return Ok(Err(refusal(404, "no such path")));
    };
    let allow = format!("{}, OPTIONS", methods.join(", "));
    if head.method == "OPTIONS" {
        // A browser's question before a cross-origin request.
        let mut response = Response::json(204, String::new())
            .with("Access-Control-Allow-Methods", allow.clone())
            .with("Access-Control-Allow-Headers", "*")
            .with("Access-Control-Max-Age", "600")
            .with("Allow", allow);
        response.body.clear();
        return Ok(Ok(Some(response)));
    }
    if !methods.contains(&head.method.as_str()) {
        let (response, why) = refusal(405, "method not allowed");
        return Ok(Err((response.with("Allow", allow), why)));
    }
    let params = match query(params) {
        Ok(p) => p,
        Err(why) => return Ok(Err(refusal(400, why))),
    };
    match route {
        Route::Version if params.is_empty() => Ok(Ok(Some(version(ctx.scanner)))),
        Route::Version => Ok(Err(refusal(400, "unknown parameter"))),
        Route::Planned => {
            let why = "not implemented in this version of exav";
            let response = Response::refusal(501, "not-implemented", why);
            Ok(Err((response, why.to_string())))
        }
        Route::Scan | Route::Thumbnail => {
            let picture_only = matches!(route, Route::Thumbnail);
            let mut asked = Asked {
                picture_only,
                ..Asked::default()
            };
            for (key, value) in params {
                match key.as_str() {
                    "name" if asked.name.is_none() => asked.name = Some(value),
                    "keepalive" if !picture_only && asked.keepalive.is_none() => {
                        match keepalive_secs(&value) {
                            Some(every) => asked.keepalive = Some(every),
                            None => {
                                return Ok(Err(refusal(
                                    400,
                                    "keepalive is a number of seconds from 1 to 3600",
                                )));
                            }
                        }
                    }
                    "thumbnail_size" if asked.thumbnail.is_none() => match Size::parse(&value) {
                        Some(size) => asked.thumbnail = Some(size),
                        None => {
                            return Ok(Err(refusal(
                                400,
                                "thumbnail_size is N or WxH, in pixels, 1 or more",
                            )));
                        }
                    },
                    _ => {
                        return Ok(Err(refusal(
                            400,
                            &format!("unknown or repeated parameter `{key}`"),
                        )));
                    }
                }
            }
            if picture_only && asked.thumbnail.is_none() {
                return Ok(Err(refusal(400, "`thumbnail_size` is required")));
            }
            // Its answer is chunked, which HTTP/1.0 does not have.
            if asked.keepalive.is_some() && head.http10 {
                return Ok(Err(refusal(400, "keepalive needs HTTP/1.1")));
            }
            scan(reader, writer, ctx, head, asked)
        }
    }
}

fn keepalive_secs(value: &str) -> Option<Duration> {
    let digits = !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
    let secs: u64 = value.parse().ok().filter(|_| digits)?;
    (1..=MAX_KEEPALIVE_SECS)
        .contains(&secs)
        .then(|| Duration::from_secs(secs))
}

fn version(scanner: &Scanner) -> Response {
    let mut reply = json!({"exav": env!("CARGO_PKG_VERSION")});
    if let Some((database, _)) = scanner.db_version() {
        reply["database"] = json!(database.to_string());
    }
    // There when pictures are offered.
    if let Some(settings) = thumbnail::settings() {
        reply["thumbnail"] = json!({"max_edge": settings.max_edge});
    }
    Response::json(200, versioned(&reply))
}

/// A received object and what the request says of it.
struct Object {
    held: Held,
    /// As [`crate::chunked::BodyOutcome::total`].
    size: u64,
    /// Of the body as received; none when it was not all read.
    sha256: Option<[u8; 32]>,
    rest: Rest,
    coded: Coded,
    target: String,
    /// A gateway sent only the start of the body.
    cut: bool,
    /// The size of the picture asked for.
    thumbnail: Option<Size>,
    /// `/api/v1.0/thumbnail`: no scan.
    picture_only: bool,
}

/// What the query of a request asks for.
#[derive(Default)]
struct Asked {
    /// The `?name=` label.
    name: Option<String>,
    keepalive: Option<Duration>,
    thumbnail: Option<Size>,
    picture_only: bool,
}

/// Receive the body of a scan request and scan it.
fn scan<R: BufRead, W: Write + Send>(
    reader: &mut R,
    writer: &mut W,
    ctx: &Context<'_>,
    head: &Head,
    asked: Asked,
) -> io::Result<Result<Option<Response>, Refused>> {
    let framing = match head.framing() {
        Ok(Framing::None) => {
            return Ok(Err(refusal(
                400,
                "Content-Length or Transfer-Encoding: chunked is required",
            )));
        }
        Ok(framing) => framing,
        Err((code, why)) => return Ok(Err(refusal(code, why))),
    };
    let coded = Coded::from_headers(&head.block);
    let expects: Vec<&str> = head.values("expect").collect();
    if !expects.is_empty() && !head.http10 {
        if !expects
            .iter()
            .all(|e| e.eq_ignore_ascii_case("100-continue"))
        {
            return Ok(Err(refusal(
                417,
                "the only expectation met is 100-continue",
            )));
        }
        writer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        writer.flush()?;
    }

    let mut body = Body::new();
    let limit = ctx.opts.max_scan_size;
    let read = match framing {
        Framing::Length(n) => read_sized_body(reader, n, limit, MAX_DRAIN_BYTES, &mut body),
        _ => read_http_chunked_body(reader, limit, MAX_DRAIN_BYTES, &mut body),
    };
    let outcome = match read {
        Ok(outcome) => outcome,
        Err(BodyError::Malformed(why)) => return Ok(Err(refusal(400, why))),
        Err(BodyError::Io(e)) if timed_out(&e) => return Ok(Err(too_slow())),
        Err(BodyError::Io(e)) => {
            return Ok(Err(refusal(
                400,
                &format!("the body was not received: {e}"),
            )));
        }
    };
    if outcome.end == BodyEnd::Ieof {
        return Ok(Err(refusal(400, "`ieof` is not a chunk extension of HTTP")));
    }
    let cannot_buffer =
        |why: String| Ok(Err(scan_failed(format!("cannot buffer the body: {why}"))));
    if outcome.failed {
        return cannot_buffer(outcome.rejected.unwrap_or_default());
    }
    if let Some(why) = &outcome.rejected {
        eprintln!("exav: http: cannot buffer this object: {why}");
    }
    let payload = match body.finish() {
        Ok(payload) => payload,
        Err(e) => return cannot_buffer(e.to_string()),
    };
    let object = Object {
        held: Held {
            payload,
            short: outcome.rejected.clone(),
        },
        size: outcome.total,
        sha256: outcome.sha256,
        rest: if outcome.abandoned {
            Rest::Unread
        } else {
            Rest::Read
        },
        coded,
        target: asked.name.unwrap_or_else(|| "<http object>".to_string()),
        cut: head
            .values("x-envoy-auth-partial-body")
            .any(|v| !v.eq_ignore_ascii_case("false")),
        thumbnail: asked.thumbnail,
        picture_only: asked.picture_only,
    };
    let scanned = || {
        let (line, picture) = verdict_line(ctx, &object)?;
        Ok(match picture {
            Some(picture) if object.picture_only => picture_response(picture),
            picture => verdict_response(&line, &object, picture.as_ref()),
        })
    };
    match asked.keepalive {
        None => Ok(scanned().map(Some)),
        Some(every) => {
            let verdict =
                || scanned().unwrap_or_else(|refused| logged("POST /api/v1.0/scan", refused));
            kept_alive(writer, ctx, every, verdict)?;
            Ok(Ok(None))
        }
    }
}

/// `data` as one chunk.
fn chunk(data: &[u8]) -> Vec<u8> {
    let mut out = format!("{:x}\r\n", data.len()).into_bytes();
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
    out
}

/// The last chunks of a `?keepalive=` answer: `body`, then the end.
fn last_chunks(body: &[u8]) -> Vec<u8> {
    let mut out = chunk(body);
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

/// Answer `202` now, a space every `every` while `work` runs, then the body of
/// what it returns. The code of that response is not sent: `status` in the
/// body says how the scan ended.
fn kept_alive<W: Write + Send>(
    writer: &mut W,
    ctx: &Context<'_>,
    every: Duration,
    work: impl FnOnce() -> Response,
) -> io::Result<()> {
    #[cfg(unix)]
    crate::daemon::stop::answering();
    writer.write_all(
        format!(
            "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\n\
             Transfer-Encoding: chunked\r\nX-Accel-Buffering: no\r\n{CORS}\
             Connection: close\r\nX-Content-Type-Options: nosniff\r\n\
             Cache-Control: no-store\r\n\r\n"
        )
        .as_bytes(),
    )?;
    writer.flush()?;
    // A stop from here ends the answer in its chunks.
    #[cfg(unix)]
    if let Some(conn) = ctx.conn {
        let stopped = Response::refusal(503, "stopping", "the daemon is stopping");
        crate::daemon::stop::owe(conn, &last_chunks(&stopped.body).into());
    }
    #[cfg(not(unix))]
    let _ = ctx;
    let response = std::thread::scope(|scope| {
        let (done, waiting) = channel::<()>();
        let ticks = &mut *writer;
        // Without a thread for it the answer comes all the same.
        let _ = std::thread::Builder::new().spawn_scoped(scope, move || {
            while waiting.recv_timeout(every) == Err(RecvTimeoutError::Timeout) {
                if ticks
                    .write_all(&chunk(b" "))
                    .and_then(|()| ticks.flush())
                    .is_err()
                {
                    break;
                }
            }
        });
        let response = work();
        drop(done);
        response
    });
    #[cfg(unix)]
    crate::daemon::stop::answering();
    writer.write_all(&last_chunks(&response.body))?;
    writer.flush()
}

/// The verdict on an object as one line of JSON, and its picture when one was
/// asked for.
type Scanned = (String, Option<Picture>);

/// [`Scanned`] from a worker or from this process. For a picture alone the line
/// says nothing of the object.
fn verdict_line(ctx: &Context<'_>, object: &Object) -> Result<Scanned, Refused> {
    #[cfg(unix)]
    if let Some(pool) = &ctx.pool {
        return pooled_line(pool, object);
    }
    // No worker, so no picture.
    let picture: Option<Picture> = object.thumbnail.map(|_| Err("disabled"));
    if object.picture_only {
        return Ok((String::new(), picture));
    }
    let line = exinstream_reply(
        ctx.scanner,
        ctx.opts,
        &object.held,
        object.size,
        object.rest,
        &object.coded,
        &object.target,
    );
    Ok((line, picture))
}

#[cfg(unix)]
fn pooled_line(pool: &Pool<'_>, object: &Object) -> Result<Scanned, Refused> {
    use std::os::fd::AsRawFd;

    use crate::daemon::{
        JobHeader, NotStarted, await_worker, line_of, read_record, receive_picture,
        start_object_job,
    };

    // Said of the picture when no worker answered for it.
    let unmade = || -> Option<Picture> { object.thumbnail.map(|_| Err("error")) };
    let header = JobHeader {
        name: Some(object.target.clone()),
        size: object.size,
        unread: object.rest == Rest::Unread,
        short: object.held.short.clone(),
        coded: object.coded.clone(),
        as_exinstream: true,
        cancel_on_close: true,
        thumbnail: object.thumbnail,
        picture_only: object.picture_only,
    };
    let busy = |why: String| {
        let secs = pool.queue.map_or(1, |q| q.as_secs().max(1));
        let response = Response::refusal(503, "busy", &why).with("Retry-After", secs.to_string());
        Err((response, why))
    };
    match start_object_job(pool.socket, &header, &object.held, pool.queue, pool.client) {
        Ok(stream) => {
            // Closing `stream` while the worker scans stops it. Watched only
            // while nothing of the worker's is buffered.
            if let Some(client) = pool.client
                && await_worker(stream.as_raw_fd(), client, None).is_some()
            {
                return busy("the client left: its scan is cancelled".to_string());
            }
            let mut worker = io::BufReader::new(&stream);
            Ok(match read_record(&mut worker) {
                Ok(record) => {
                    let picture = object
                        .thumbnail
                        .map(|_| receive_picture(&stream, &mut worker, pool.client));
                    (line_of(&record), picture)
                }
                Err(e) => {
                    let why = format!("the scan worker ended before it answered: {e}");
                    (json_error(&why), unmade())
                }
            })
        }
        Err(NotStarted::NoWorker) => {
            crate::metrics::refuse_http();
            busy(format!(
                "no scan worker was free within ?queue-secs={}",
                pool.queue.unwrap_or_default().as_secs()
            ))
        }
        Err(NotStarted::Left) => {
            busy("the client left while its scan waited for a worker".to_string())
        }
        Err(NotStarted::Said(record)) => Ok((line_of(&record), unmade())),
        Err(NotStarted::Unreachable(e)) => {
            let why = format!("cannot reach the scan workers: {e}");
            Ok((json_error(&why), unmade()))
        }
        Err(NotStarted::Lost(e) | NotStarted::Gone(e)) => Ok((
            json_error(&format!("the scan worker went away: {e}")),
            unmade(),
        )),
    }
}

/// The fields for an object of which a gateway sent only the start, with
/// nothing found in it. Never `OK`, whatever `--partial-as` says.
fn cut_fields() -> Value {
    let reason = "the gateway sent only the start of the body (x-envoy-auth-partial-body)";
    let report = ScanReport::new(
        Verdict::LimitsExceeded {
            reason: reason.to_string(),
        },
        Vec::new(),
    );
    let policy = crate::policy::current();
    match policy.for_tag(report.verdict.status_tag()) {
        PartialStatus::Ok => fields_of(&report, None, false),
        _ => verdict_fields(&report, None),
    }
}

/// A number no other request of this process has, under a random one of the
/// process.
fn request_id() -> String {
    static INSTANCE: OnceLock<u64> = OnceLock::new();
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let instance = INSTANCE.get_or_init(|| {
        use std::hash::{BuildHasher, Hasher};
        let mut hasher = std::hash::RandomState::new().build_hasher();
        hasher.write_u32(std::process::id());
        hasher.finish()
    });
    format!("{instance:016x}-{:x}", NEXT.fetch_add(1, Ordering::Relaxed))
}

/// The HTTP code of a verdict's `status`.
fn status_code(status: &str) -> u16 {
    match status {
        "OK" => 200,
        "FOUND" => 406,
        "PARTIAL" => 422,
        _ => 500,
    }
}

/// The answer of `/api/v1.0/thumbnail`: the PNG, or the reason there is none, with
/// `415` for what is not drawn and `422` for a file that could not be.
fn picture_response(picture: Picture) -> Response {
    match picture {
        Ok(drawn) => Response {
            code: 200,
            headers: Vec::new(),
            content_type: "image/png",
            body: drawn.png,
        },
        Err(reason) => {
            let code = if reason == "unsupported" { 415 } else { 422 };
            Response::json(code, versioned(&json!({"thumbnail": {"reason": reason}})))
        }
    }
}

/// The response that carries the verdict in `line`, with the request's `id`,
/// the object's `size` and `sha256` and its picture added to it.
fn verdict_response(line: &str, object: &Object, picture: Option<&Picture>) -> Response {
    let unreadable = || json!({"v": 1, "status": "ERROR", "reason": "unreadable scan answer"});
    let mut reply: Value = serde_json::from_str(line)
        .ok()
        .filter(|v: &Value| v["status"].is_string())
        .unwrap_or_else(unreadable);
    if object.cut && reply["status"] == "OK" {
        let mut fields = cut_fields();
        fields["v"] = reply["v"].clone();
        reply = fields;
    }
    reply["id"] = json!(request_id());
    reply["size"] = json!(object.size);
    if let Some(digest) = object.sha256 {
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        reply["sha256"] = json!(hex);
    }
    if let Some(picture) = picture {
        reply["thumbnail"] = thumbnail::member(picture);
    }
    let text = |key: &str| reply[key].as_str().map(str::to_string);
    let status = text("status").unwrap_or_default();
    let (signature, category) = (text("signature"), text("category"));
    if status != "OK" {
        let detail = signature
            .clone()
            .or_else(|| {
                let reason = text("reason").unwrap_or_default();
                Some(match &category {
                    Some(c) => format!("{c}: {reason}"),
                    None => reason,
                })
            })
            .unwrap_or_default();
        let within =
            text("location").map_or_else(String::new, |m| format!(" in '{}'", shown_text(&m)));
        let line = format!(
            "exav: http: '{}' {status} ({}{within})",
            shown_text(&object.target),
            shown_text(&detail)
        );
        eprintln!("{line}");
        crate::log_line(line.as_bytes());
    }
    if status == "ERROR" {
        reply["code"] = json!("scan-failed");
    }
    let mut response = Response::json(status_code(&status), json_line(&reply))
        .with("X-Exav-Status", header_safe(&status));
    if let Some(signature) = signature {
        response = response.with("X-Exav-Signature", header_safe(&signature));
    }
    if let Some(category) = category {
        response = response.with("X-Exav-Category", header_safe(&category));
    }
    response
}
