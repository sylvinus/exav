#![no_main]
//! The HTTP scan listener's reading of a request: the request line and headers,
//! the query, the body's framing and the chunked body, over memory in place of
//! a socket (`exav::fuzzing::http`). The parsers read straight off the network.
//!
//! The input is bytes as they come, or a correct request around some bytes. Two
//! checks beyond "does not panic": whatever is answered is an HTTP response,
//! and a correct request is answered `200` when `analyze` calls its body clean
//! and not otherwise.
use arbitrary::Arbitrary;
use exav_core::{ScanOptions, VerdictCategory, analyze};
use libfuzzer_sys::fuzz_target;

#[path = "../db.rs"]
mod db;

#[derive(Arbitrary, Debug)]
enum Input {
    Raw(Vec<u8>),
    Sized(Vec<u8>),
    Chunked(Vec<Vec<u8>>),
}

fn options() -> ScanOptions {
    let mut o = ScanOptions::default();
    let l = &mut o.limits;
    l.max_recursion = 8;
    l.max_members = 1_000;
    l.max_extracted_bytes = 8 << 20;
    l.max_compression_ratio = 200;
    l.max_buffer_bytes = 4 << 20;
    l.max_scanned_bytes = 16 << 20;
    l.max_pe_emulation_steps = 2_000_000;
    o
}

const HEAD: &str = "POST /api/v1.0/scan HTTP/1.1\r\nHost: h\r\n";

fuzz_target!(|input: Input| {
    let opts = options();
    let (request, body) = match input {
        Input::Raw(bytes) => (bytes, None),
        Input::Sized(body) => {
            let mut r = format!("{HEAD}Content-Length: {}\r\n\r\n", body.len()).into_bytes();
            r.extend_from_slice(&body);
            (r, Some(body))
        }
        Input::Chunked(chunks) => {
            let mut r = format!("{HEAD}Transfer-Encoding: chunked\r\n\r\n").into_bytes();
            for c in chunks.iter().filter(|c| !c.is_empty()) {
                r.extend_from_slice(format!("{:x}\r\n", c.len()).as_bytes());
                r.extend_from_slice(c);
                r.extend_from_slice(b"\r\n");
            }
            r.extend_from_slice(b"0\r\n\r\n");
            (r, Some(chunks.concat()))
        }
    };
    let out = exav_cli::fuzzing::http(&request, db::scanner(), &opts);
    assert!(out.is_empty() || out.starts_with(b"HTTP/1.1 "));
    if let Some(body) = body {
        let clean =
            analyze(db::scanner(), &body, &opts).verdict.category() == VerdictCategory::Clean;
        assert_eq!(out.starts_with(b"HTTP/1.1 200 "), clean);
    }
});
