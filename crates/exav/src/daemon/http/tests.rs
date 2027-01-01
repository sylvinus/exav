//! One request and its answer, from memory, scanned in this process.

use std::io::{self, BufReader, Read};

use exav_core::{ScanOptions, Scanner};
use serde_json::Value;

use super::exchange::{Context, exchange};

fn run_with(reader: impl Read, opts: &ScanOptions) -> String {
    let scanner = Scanner::builtin();
    let context = Context {
        scanner: &scanner,
        opts,
        #[cfg(unix)]
        pool: None,
        #[cfg(unix)]
        conn: None,
    };
    let mut out = Vec::new();
    exchange(&mut BufReader::new(reader), &mut out, &context).unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

fn run(request: &[u8]) -> String {
    run_with(request, &ScanOptions::default())
}

/// A scan request with `fields` in its head, followed by `body` as it is.
fn post(fields: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!("POST /api/v1.0/scan HTTP/1.1\r\nHost: h\r\n{fields}\r\n").into_bytes();
    out.extend_from_slice(body);
    out
}

/// `body` with its length.
fn sized(fields: &str, body: &[u8]) -> Vec<u8> {
    post(&format!("{fields}Content-Length: {}\r\n", body.len()), body)
}

fn chunked(framing: &[u8]) -> Vec<u8> {
    post("Transfer-Encoding: chunked\r\n", framing)
}

/// The status code and the JSON of a response.
fn parsed(response: &str) -> (u16, Value) {
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    let code = head.split(' ').nth(1).unwrap().parse().unwrap();
    (code, serde_json::from_str(body).unwrap())
}

fn eicar() -> &'static [u8] {
    exav_core::unpack::eicar()
}

#[test]
fn a_verdict_is_the_exinstream_object_with_an_id_and_the_size() {
    let answer = run(&sized("", b"harmless"));
    let (code, json) = parsed(&answer);
    assert_eq!((code, json["status"].as_str()), (200, Some("OK")));
    assert_eq!(
        (json["v"].as_u64(), json["size"].as_u64()),
        (Some(1), Some(8))
    );
    assert!(!json["id"].as_str().unwrap().is_empty());
    for field in [
        "Content-Type: application/json\r\n",
        "Connection: close\r\n",
        "X-Content-Type-Options: nosniff\r\n",
        "Cache-Control: no-store\r\n",
        "X-Exav-Status: OK\r\n",
    ] {
        assert!(answer.contains(field), "{field:?} in {answer}");
    }

    let answer = run(&sized("", eicar()));
    let (code, json) = parsed(&answer);
    assert_eq!((code, json["status"].as_str()), (406, Some("FOUND")));
    assert!(json["signature"].as_str().unwrap().contains("EICAR"));
    assert!(answer.contains("X-Exav-Signature: "), "{answer}");
    let other = parsed(&run(&sized("", eicar()))).1;
    assert_ne!(json["id"], other["id"]);
}

#[test]
fn a_chunked_body_is_scanned_whole() {
    let (first, rest) = eicar().split_at(20);
    let mut body = format!("{:x};ext=1\r\n", first.len()).into_bytes();
    body.extend_from_slice(first);
    body.extend_from_slice(format!("\r\n{:X}\r\n", rest.len()).as_bytes());
    body.extend_from_slice(rest);
    body.extend_from_slice(b"\r\n0\r\nX-Trailer: t\r\n\r\n");
    let (_, json) = parsed(&run(&chunked(&body)));
    assert_eq!(json["status"], "FOUND");
    assert_eq!(json["size"], eicar().len());
}

/// Every way a body can end before its end, or be framed two ways: `400`, and
/// never a verdict.
#[test]
fn a_cut_or_malformed_body_has_no_verdict() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("short of its length", post("Content-Length: 9\r\n", b"abc")),
        ("nothing of its length", post("Content-Length: 9\r\n", b"")),
        ("inside a size line", chunked(b"3")),
        ("inside chunk data", chunked(b"5\r\nab")),
        ("after chunk data", chunked(b"3\r\nabc")),
        ("before the last chunk", chunked(b"3\r\nabc\r\n")),
        ("before the closing line", chunked(b"3\r\nabc\r\n0\r\n")),
        ("data past its size", chunked(b"2\r\nabc\r\n0\r\n\r\n")),
        ("a bare LF", chunked(b"3\nabc\r\n0\r\n\r\n")),
        ("a bare LF after data", chunked(b"3\r\nabc\n0\r\n\r\n")),
        ("a bare CR", chunked(b"3;a\rb\r\nabc\r\n0\r\n\r\n")),
        ("a blank in a size", chunked(b" 3\r\nabc\r\n0\r\n\r\n")),
        ("a size not in hex", chunked(b"0x3\r\nabc\r\n0\r\n\r\n")),
        ("an ieof", chunked(b"3\r\nabc\r\n0; ieof\r\n\r\n")),
        ("no framing", post("", b"abc")),
    ];
    for (what, request) in cases {
        let (code, json) = parsed(&run(&request));
        assert_eq!(
            (code, json["status"].as_str(), json["code"].as_str()),
            (400, Some("ERROR"), Some("bad-request")),
            "{what}: {json}"
        );
    }
}

#[test]
fn a_request_that_arrives_too_slowly_is_answered_408() {
    /// `head`, then a read that runs out of time.
    struct Stalls<'a>(&'a [u8]);
    impl Read for Stalls<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.0.read(buf)? {
                0 => Err(io::ErrorKind::WouldBlock.into()),
                n => Ok(n),
            }
        }
    }
    let in_body = post("Content-Length: 9\r\n", b"abc");
    for request in [&b"POST /api/v1.0/scan HTT"[..], &in_body] {
        let answer = run_with(Stalls(request), &ScanOptions::default());
        let (code, json) = parsed(&answer);
        assert_eq!((code, json["code"].as_str()), (408, Some("too-slow")));
    }
}

#[test]
fn a_request_that_is_not_served_says_why() {
    // With a body, so that nothing is refused for want of one.
    let line = |line: &str| format!("{line}\r\nHost: h\r\nContent-Length: 0\r\n\r\n").into_bytes();
    for (request, code) in [
        (line("GET /api/v1.0/scan HTTP/1.1"), 405),
        (line("POST /api/v1.0/version HTTP/1.1"), 405),
        (line("GET /api/v1.0/jobs/ HTTP/1.1"), 404),
        (line("GET /api/v1.0/jobs/1/2 HTTP/1.1"), 404),
        (line("POST /api/v1.0/jobs/1 HTTP/1.1"), 405),
        (line("GET /api/v1.0/scan-async HTTP/1.1"), 405),
        (
            line("POST /api/v2.0/thumbnail?thumbnail_size=8 HTTP/1.1"),
            404,
        ),
        (line("GET /api/v1.0/results/ab HTTP/1.1"), 404),
        (line("GET /api/v1.0/peers/x HTTP/1.1"), 404),
        (line("GET /api/v1.0/thumbnail HTTP/1.1"), 405),
        (line("POST /api/v1.0/thumbnail HTTP/1.1"), 400),
        (
            line("POST /api/v1.0/thumbnail?thumbnail_size=0 HTTP/1.1"),
            400,
        ),
        (line("POST /api/v1.0/thumbnail?thumbnail=8 HTTP/1.1"), 400),
        (
            line("POST /api/v1.0/thumbnail?thumbnail_size=8&keepalive=1 HTTP/1.1"),
            400,
        ),
        (line("POST http://h/api/v1.0/scan HTTP/1.1"), 404),
        (line("POST /api/v1.0/scan?thumbnail_size=0 HTTP/1.1"), 400),
        (line("POST /api/v1.0/scan?size=8 HTTP/1.1"), 400),
        (line("POST /api/v1.0/scan?name=a&name=b HTTP/1.1"), 400),
        (line("POST /api/v1.0/scan?name=%zz HTTP/1.1"), 400),
        (line("GET /api/v1.0/version?x=1 HTTP/1.1"), 400),
        (line("POST /api/v1.0/scan HTTP/2.0"), 505),
        (b"POST /api/v1.0/scan HTTP/1.1\r\n\r\n".to_vec(), 400),
        (line("POST /api/v1.0/scan HTTP/1.1\r\nHost: i"), 400),
        (post("Content-Length : 1\r\n", b"a"), 400),
        (
            post("Content-Length: 1\r\nTransfer-Encoding: chunked\r\n", b""),
            400,
        ),
        (
            post("Content-Length: 1\r\nContent-Length: 2\r\n", b"ab"),
            400,
        ),
        (post("Transfer-Encoding: gzip\r\n", b""), 501),
        (sized("Expect: 200-ok\r\n", b"a"), 417),
        (line("POST /api/v1.0/scan?keepalive=0 HTTP/1.1"), 400),
        (line("POST /api/v1.0/scan?keepalive=3601 HTTP/1.1"), 400),
        (line("POST /api/v1.0/scan?keepalive=%2B5 HTTP/1.1"), 400),
        (
            line("POST /api/v1.0/scan?keepalive=1&keepalive=1 HTTP/1.1"),
            400,
        ),
        (
            b"POST /api/v1.0/scan?keepalive=5 HTTP/1.0\r\nContent-Length: 0\r\n\r\n".to_vec(),
            400,
        ),
    ] {
        let answer = run(&request);
        let (got, json) = parsed(&answer);
        assert_eq!(
            (got, json["status"].as_str()),
            (code, Some("ERROR")),
            "{}: {json}",
            String::from_utf8_lossy(&request)
        );
        assert!(!answer.contains("100 Continue"), "{answer}");
    }
    let refused = run(&line("GET /api/v1.0/scan HTTP/1.1"));
    assert!(refused.contains("Allow: POST, OPTIONS\r\n"), "{refused}");
    assert_eq!(run(b""), "");
}

#[test]
fn a_planned_path_is_answered_501() {
    for target in [
        "POST /api/v1.0/scan-async",
        "GET /api/v1.0/jobs/1",
        "POST /api/v2.0/scan?categories=malware",
        "POST /api/v2.0/scan-async",
        "GET /api/v2.0/jobs/1",
        "GET /.well-known/jwks.json",
    ] {
        let request = format!("{target} HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n\r\n{{}}");
        let (code, json) = parsed(&run(request.as_bytes()));
        assert_eq!(
            (code, json["status"].as_str(), json["code"].as_str()),
            (501, Some("ERROR"), Some("not-implemented")),
            "{target}: {json}"
        );
    }
}

#[test]
fn an_expected_continue_comes_before_the_answer_and_respond_async_is_ignored() {
    let answer = run(&sized(
        "Expect: 100-continue\r\nPrefer: respond-async\r\n",
        b"abc",
    ));
    let rest = answer
        .strip_prefix("HTTP/1.1 100 Continue\r\n\r\n")
        .unwrap_or_else(|| panic!("{answer}"));
    assert_eq!(parsed(rest).0, 200);
}

#[test]
fn version_names_exav_and_head_has_no_body() {
    let (code, json) = parsed(&run(b"GET /api/v1.0/version HTTP/1.0\r\n\r\n"));
    assert_eq!(
        (code, json["exav"].as_str()),
        (200, Some(env!("CARGO_PKG_VERSION")))
    );
    let head = run(b"HEAD /api/v1.0/version HTTP/1.1\r\nHost: h\r\n\r\n");
    assert!(head.ends_with("\r\n\r\n"), "{head}");
}

#[test]
fn a_body_past_max_input_bytes_is_partial_and_its_start_is_scanned() {
    let mut opts = ScanOptions::default();
    opts.max_scan_size = Some(100);
    let mut body = vec![b'a'; 500];
    let (_, json) = parsed(&run_with(&sized("", &body)[..], &opts));
    assert_eq!(
        (json["status"].as_str(), json["category"].as_str()),
        (Some("PARTIAL"), Some("LIMITS-EXCEEDED")),
        "{json}"
    );
    assert_eq!(json["size"], 500);
    body[..eicar().len()].copy_from_slice(eicar());
    let (_, json) = parsed(&run_with(&sized("", &body)[..], &opts));
    assert_eq!(json["status"], "FOUND", "{json}");
}

/// A declared length past what is read after the limit: the start is kept and
/// scanned all the same.
#[test]
fn a_sized_body_past_the_drain_ceiling_keeps_its_start() {
    let mut body = crate::chunked::Body::new();
    let outcome =
        crate::chunked::read_sized_body(&mut &[b'a'; 64][..], 1000, Some(16), 8, &mut body)
            .unwrap();
    assert!(outcome.abandoned && outcome.over_limit);
    assert_eq!((body.len(), outcome.total), (16, 1000));
}

#[test]
fn a_content_coding_is_undone_or_the_object_is_partial() {
    // Raw DEFLATE, one stored block: no magic says it is compressed.
    let length = eicar().len() as u16;
    let mut body = vec![1];
    body.extend_from_slice(&length.to_le_bytes());
    body.extend_from_slice(&(!length).to_le_bytes());
    body.extend_from_slice(eicar());
    let (_, json) = parsed(&run(&sized("Content-Encoding: deflate\r\n", &body)));
    assert_eq!(json["status"], "FOUND", "{json}");
    let (_, json) = parsed(&run(&sized("Content-Encoding: x-odd\r\n", b"abc")));
    assert_eq!(
        (json["status"].as_str(), json["category"].as_str()),
        (Some("PARTIAL"), Some("UNSCANNABLE")),
        "{json}"
    );
}

#[test]
fn a_body_a_gateway_cut_is_never_ok() {
    let marked = |value: &str| {
        let fields = format!("x-envoy-auth-partial-body: {value}\r\n");
        parsed(&run(&sized(&fields, b"abc")))
    };
    let (code, json) = marked("true");
    assert_eq!(
        (code, json["status"].as_str(), json["category"].as_str()),
        (422, Some("PARTIAL"), Some("LIMITS-EXCEEDED")),
        "{json}"
    );
    assert_eq!(marked("false").1["status"], "OK");
    let (_, json) = parsed(&run(&sized("x-envoy-auth-partial-body: true\r\n", eicar())));
    assert_eq!(json["status"], "FOUND", "{json}");
}

/// The SHA-256 of `abc` (FIPS 180-2).
const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

#[test]
fn the_answer_has_the_sha256_of_the_body_as_received() {
    let chunks = chunked(b"1\r\na\r\n2\r\nbc\r\n0\r\n\r\n");
    for request in [sized("", b"abc"), chunks] {
        assert_eq!(parsed(&run(&request)).1["sha256"], ABC);
    }
    // Of what was dropped past the limit as well as of what was kept.
    let mut opts = ScanOptions::default();
    opts.max_scan_size = Some(1);
    for request in [sized("", b"abc"), chunked(b"3\r\nabc\r\n0\r\n\r\n")] {
        assert_eq!(parsed(&run_with(&request[..], &opts)).1["sha256"], ABC);
    }
    // Not of a part of it.
    let mut body = crate::chunked::Body::new();
    let outcome =
        crate::chunked::read_sized_body(&mut &[b'a'; 64][..], 1000, Some(16), 8, &mut body)
            .unwrap();
    assert_eq!(outcome.sha256, None);
}

#[test]
fn a_form_is_read_and_names_the_file_of_a_detection() {
    let mut body = b"--x\r\nContent-Disposition: form-data; name=\"f\"; \
                     filename=\"bad.com\"\r\n\r\n"
        .to_vec();
    body.extend_from_slice(eicar());
    body.extend_from_slice(b"\r\n--x--\r\n");
    let fields = "Content-Type: multipart/form-data; boundary=x\r\n";
    let (code, json) = parsed(&run(&sized(fields, &body)));
    assert_eq!(
        (code, json["status"].as_str()),
        (406, Some("FOUND")),
        "{json}"
    );
    let location = json["location"].as_str().unwrap_or_default();
    assert!(location.contains("bad.com"), "{json}");
}

/// Every answer may be read by a page of any origin, and a browser's question
/// before its request is answered.
#[test]
fn any_origin_may_call() {
    let preflight = run(
        b"OPTIONS /api/v1.0/scan?keepalive=5 HTTP/1.1\r\nHost: h\r\nOrigin: http://example.com\r\n\
          Access-Control-Request-Method: POST\r\n\r\n",
    );
    for field in [
        "HTTP/1.1 204 No Content\r\n",
        "Access-Control-Allow-Methods: POST, OPTIONS\r\n",
        "Access-Control-Allow-Headers: *\r\n",
    ] {
        assert!(preflight.contains(field), "{field:?} in {preflight}");
    }
    assert!(preflight.ends_with("\r\n\r\n"), "{preflight}");
    assert!(!preflight.contains("Content-Length"), "{preflight}");
    let scan = run(&sized("Origin: http://example.com\r\n", b"abc"));
    let kept = run(&[
        &b"POST /api/v1.0/scan?keepalive=5 HTTP/1.1\r\nHost: h\r\n"[..],
        b"Content-Length: 3\r\n\r\nabc",
    ]
    .concat());
    let refused = run(b"GET /nope HTTP/1.1\r\nHost: h\r\n\r\n");
    for answer in [&preflight, &scan, &kept, &refused] {
        assert!(
            answer.contains("Access-Control-Allow-Origin: *\r\n"),
            "{answer}"
        );
        assert!(
            answer.contains("Access-Control-Expose-Headers: X-Exav-Status"),
            "{answer}"
        );
        assert!(!answer.contains("Allow-Credentials"), "{answer}");
    }
}

/// Scanned in this process: there is no worker to draw in.
#[test]
fn a_picture_without_a_worker_is_refused_with_its_reason() {
    let post = |target: &str| {
        let request =
            format!("POST {target} HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello");
        parsed(&run(request.as_bytes()))
    };
    let (code, json) = post("/api/v1.0/scan?thumbnail_size=64");
    assert_eq!((code, json["status"].as_str()), (200, Some("OK")));
    assert_eq!(json["thumbnail"]["reason"], "disabled", "{json}");
    let (code, json) = post("/api/v1.0/thumbnail?thumbnail_size=320x180");
    assert_eq!(code, 422, "{json}");
    assert_eq!(json["thumbnail"]["reason"], "disabled", "{json}");
    assert!(json.get("status").is_none(), "{json}");
}

#[test]
fn a_kept_alive_scan_is_answered_202_then_its_verdict_in_chunks() {
    let mut request = b"POST /api/v1.0/scan?keepalive=5 HTTP/1.1\r\nHost: h\r\n".to_vec();
    request.extend_from_slice(format!("Content-Length: {}\r\n\r\n", eicar().len()).as_bytes());
    request.extend_from_slice(eicar());
    let answer = run(&request);
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    for field in [
        "HTTP/1.1 202 Accepted",
        "Transfer-Encoding: chunked",
        "X-Accel-Buffering: no",
    ] {
        assert!(head.contains(field), "{field:?} in {head}");
    }
    // No verdict header: the headers go before the scan.
    assert!(!head.contains("\r\nX-Exav-"), "{head}");
    let (size, rest) = body.split_once("\r\n").unwrap();
    let size = usize::from_str_radix(size, 16).unwrap();
    let json: Value = serde_json::from_str(&rest[..size]).unwrap();
    assert_eq!(json["status"], "FOUND", "{json}");
    assert_eq!(&rest[size..], "\r\n0\r\n\r\n");
}
