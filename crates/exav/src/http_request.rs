//! The head of an HTTP/1.x request (RFC 9112), as the health listener and the
//! scan listener read it. What two parsers could read two ways is refused.
#![forbid(unsafe_code)]
// The health listener reads only the request line.
#![cfg_attr(not(feature = "http-listen"), allow(dead_code))]

use std::io::{self, BufRead, Read};

/// The longest request head read.
pub(crate) const HEAD_MAX: u64 = 8192;

/// A request line and its header fields.
#[derive(Debug)]
pub(crate) struct Head {
    pub(crate) method: String,
    /// As sent: path and query, visible ASCII.
    pub(crate) target: String,
    pub(crate) http10: bool,
    /// Names in lower case, values without the blanks around them.
    headers: Vec<(String, String)>,
    /// The head as it came.
    pub(crate) block: Vec<u8>,
}

/// Why there is no head.
#[derive(Debug)]
pub(crate) enum HeadError {
    /// The connection ended with nothing sent.
    Empty,
    /// The head is not one this reader takes, and why.
    Bad(&'static str),
    /// Not HTTP/1.x.
    Version,
    Io(io::Error),
}

/// How the body that follows a head is delimited.
#[cfg(any(test, feature = "http-listen"))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Framing {
    /// Neither header: there is no body.
    None,
    Length(u64),
    Chunked,
}

impl Head {
    pub(crate) fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// The body's framing, or the status code and reason that refuse it.
    #[cfg(any(test, feature = "http-listen"))]
    pub(crate) fn framing(&self) -> Result<Framing, (u16, &'static str)> {
        let lengths: Vec<&str> = self.values("content-length").collect();
        let codings: Vec<&str> = self.values("transfer-encoding").collect();
        if !codings.is_empty() {
            if !lengths.is_empty() {
                return Err((400, "both Content-Length and Transfer-Encoding"));
            }
            if self.http10 {
                return Err((400, "Transfer-Encoding in an HTTP/1.0 request"));
            }
            return match codings[..] {
                [one] if one.eq_ignore_ascii_case("chunked") => Ok(Framing::Chunked),
                _ => Err((501, "the only transfer coding taken is chunked")),
            };
        }
        match lengths[..] {
            [] => Ok(Framing::None),
            [one] => one
                .bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| one.parse().ok())
                .flatten()
                .map(Framing::Length)
                .ok_or((400, "Content-Length is not a length")),
            _ => Err((400, "Content-Length given twice")),
        }
    }
}

/// A character of a method or a header name.
fn is_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// The next line of the head, without its CRLF. `block` takes the whole line,
/// and bounds the head.
fn next_line<R: BufRead>(r: &mut R, block: &mut Vec<u8>) -> Result<Vec<u8>, HeadError> {
    let from = block.len();
    let left = HEAD_MAX.saturating_sub(from as u64);
    Read::take(&mut *r, left)
        .read_until(b'\n', block)
        .map_err(HeadError::Io)?;
    let line = &block[from..];
    if line.last() != Some(&b'\n') {
        return Err(if block.len() as u64 >= HEAD_MAX {
            HeadError::Bad("the request head is too long")
        } else if block.is_empty() {
            HeadError::Empty
        } else {
            HeadError::Bad("the request head ended before its blank line")
        });
    }
    let line = line
        .strip_suffix(b"\r\n")
        .ok_or(HeadError::Bad("a line ends without CR"))?;
    if line.iter().any(|&b| b == b'\r' || b == 0) {
        return Err(HeadError::Bad("a line has a bare CR or a NUL"));
    }
    Ok(line.to_vec())
}

/// Read one request head, leaving `r` at the body.
pub(crate) fn read_head<R: BufRead>(r: &mut R) -> Result<Head, HeadError> {
    let mut block = Vec::new();
    let line = next_line(r, &mut block)?;
    let mut parts = line.split(|&b| b == b' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(HeadError::Bad("malformed request line"));
    };
    if method.is_empty() || !method.iter().all(|&b| is_token(b)) {
        return Err(HeadError::Bad("malformed method"));
    }
    if target.is_empty() || !target.iter().all(u8::is_ascii_graphic) {
        return Err(HeadError::Bad("malformed request target"));
    }
    let http10 = match version {
        [b'H', b'T', b'T', b'P', b'/', b'1', b'.', minor] if minor.is_ascii_digit() => {
            *minor == b'0'
        }
        v if v.starts_with(b"HTTP/") => return Err(HeadError::Version),
        _ => return Err(HeadError::Bad("malformed request line")),
    };
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let (method, target) = (text(method), text(target));
    let mut headers = Vec::new();
    loop {
        let line = next_line(r, &mut block)?;
        if line.is_empty() {
            break;
        }
        if line[0] == b' ' || line[0] == b'\t' {
            return Err(HeadError::Bad("a folded header line"));
        }
        let colon = line
            .iter()
            .position(|&b| b == b':')
            .ok_or(HeadError::Bad("a header line without a colon"))?;
        let (name, value) = (&line[..colon], &line[colon + 1..]);
        if name.is_empty() || !name.iter().all(|&b| is_token(b)) {
            return Err(HeadError::Bad("malformed header name"));
        }
        if value.iter().any(|&b| (b < b' ' && b != b'\t') || b == 0x7f) {
            return Err(HeadError::Bad("a control character in a header value"));
        }
        let value = text(value);
        headers.push((
            text(name).to_ascii_lowercase(),
            value.trim_matches([' ', '\t']).to_string(),
        ));
    }
    Ok(Head {
        method,
        target,
        http10,
        headers,
        block,
    })
}

/// The parameters of a query, percent-decoded. `+` stands for itself.
#[cfg(any(test, feature = "http-listen"))]
pub(crate) fn query(query: &str) -> Result<Vec<(String, String)>, &'static str> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (name, value) = p.split_once('=').unwrap_or((p, ""));
            Ok((decoded(name)?, decoded(value)?))
        })
        .collect()
}

#[cfg(any(test, feature = "http-listen"))]
fn decoded(text: &str) -> Result<String, &'static str> {
    let bad = "malformed percent-encoding in the query";
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(b) = bytes.next() {
        if b != b'%' {
            out.push(b);
            continue;
        }
        let mut digit = || bytes.next().and_then(|d| char::from(d).to_digit(16));
        let (Some(high), Some(low)) = (digit(), digit()) else {
            return Err(bad);
        };
        out.push((high * 16 + low) as u8);
    }
    String::from_utf8(out).map_err(|_| "the query is not UTF-8")
}

/// Make a string safe to put in a header value.
///
/// Signature names come from the database, but the *reason* on a partial
/// verdict can quote a container member's name, and that name came out of the
/// file being scanned. A newline in it would end the header and let the rest be
/// read as headers of its own, the attacker choosing what a proxy sees. So
/// control characters and non-ASCII bytes are replaced rather than escaped, and
/// the result is truncated.
#[cfg(any(feature = "icap", feature = "http-listen"))]
pub(crate) fn header_safe(s: &str) -> String {
    const MAX: usize = 200;
    let mut out = String::with_capacity(s.len().min(MAX));
    for c in s.chars() {
        if out.len() >= MAX {
            out.push_str("...");
            break;
        }
        if c.is_ascii_graphic() || c == ' ' {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(bytes: &[u8]) -> Result<Head, HeadError> {
        read_head(&mut &bytes[..])
    }

    /// The reason a head is refused with.
    fn refused(bytes: &[u8]) -> &'static str {
        match head(bytes) {
            Err(HeadError::Bad(why)) => why,
            other => panic!("{:?} gave {other:?}", String::from_utf8_lossy(bytes)),
        }
    }

    #[test]
    fn a_head_is_read_to_its_blank_line() {
        let mut bytes: &[u8] =
            b"POST /api/v1.0/scan?name=a HTTP/1.1\r\nHost: h\r\nX-A:\t b \r\n\r\nbody";
        let head = read_head(&mut bytes).unwrap();
        assert_eq!(
            (head.method.as_str(), head.target.as_str()),
            ("POST", "/api/v1.0/scan?name=a")
        );
        assert!(!head.http10);
        assert_eq!(head.values("x-a").collect::<Vec<_>>(), ["b"]);
        assert_eq!(bytes, b"body");
    }

    #[test]
    fn what_could_be_read_two_ways_is_refused() {
        for (bytes, why) in [
            (&b"GET / HTTP/1.1\n\r\n"[..], "without CR"),
            (b"GET / HTTP/1.1\r\nA: b\n\r\n", "without CR"),
            (b"GET / HTTP/1.1\r\nA: b\rC: d\r\n\r\n", "bare CR"),
            (b"GET / HTTP/1.1\r\nA: b\0\r\n\r\n", "NUL"),
            (b"GET / HTTP/1.1\r\nA : b\r\n\r\n", "header name"),
            (b"GET / HTTP/1.1\r\nA: b\r\n c\r\n\r\n", "folded"),
            (b"GET / HTTP/1.1\r\nA: b\x01\r\n\r\n", "control character"),
            (b"GET / HTTP/1.1\r\nnocolon\r\n\r\n", "without a colon"),
            (b"GET  / HTTP/1.1\r\n\r\n", "request line"),
            (b"G(T / HTTP/1.1\r\n\r\n", "method"),
            (b"GET /\x7f HTTP/1.1\r\n\r\n", "target"),
            (b"GET / HTCPCP/1.0\r\n\r\n", "request line"),
            (b"GET / HTTP/1.1\r\nHost: h\r\n", "before its blank line"),
        ] {
            assert!(refused(bytes).contains(why), "{}", refused(bytes));
        }
        let mut long = b"GET / HTTP/1.1\r\nA: ".to_vec();
        long.resize(HEAD_MAX as usize + 100, b'x');
        long.extend_from_slice(b"\r\n\r\n");
        assert!(refused(&long).contains("too long"));
        assert!(matches!(
            head(b"GET / HTTP/2.0\r\n\r\n"),
            Err(HeadError::Version)
        ));
        assert!(matches!(head(b""), Err(HeadError::Empty)));
    }

    #[test]
    fn a_body_has_one_framing_or_is_refused() {
        let framing = |fields: &str, version: &str| {
            head(format!("POST / HTTP/{version}\r\n{fields}\r\n").as_bytes())
                .unwrap()
                .framing()
                .map_err(|(code, _)| code)
        };
        assert_eq!(framing("", "1.1"), Ok(Framing::None));
        assert_eq!(
            framing("Content-Length: 7\r\n", "1.1"),
            Ok(Framing::Length(7))
        );
        assert_eq!(
            framing("Transfer-Encoding: Chunked\r\n", "1.1"),
            Ok(Framing::Chunked)
        );
        for (fields, code) in [
            ("Content-Length: 1\r\nTransfer-Encoding: chunked\r\n", 400),
            ("Content-Length: 1\r\nContent-Length: 1\r\n", 400),
            ("Content-Length: +1\r\n", 400),
            ("Content-Length: 1, 1\r\n", 400),
            ("Content-Length: \r\n", 400),
            ("Content-Length: 99999999999999999999\r\n", 400),
            ("Transfer-Encoding: gzip, chunked\r\n", 501),
            ("Transfer-Encoding: identity\r\n", 501),
            (
                "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
                501,
            ),
        ] {
            assert_eq!(framing(fields, "1.1"), Err(code), "{fields:?}");
        }
        assert_eq!(framing("Transfer-Encoding: chunked\r\n", "1.0"), Err(400));
    }

    #[test]
    fn a_query_is_percent_decoded_or_refused() {
        assert_eq!(
            query("name=a%20b+c%C3%A9&&x").unwrap(),
            [
                ("name".to_string(), "a b+c\u{e9}".to_string()),
                ("x".to_string(), String::new())
            ]
        );
        for bad in ["name=%", "name=%4", "name=%zz", "name=%ff"] {
            assert!(query(bad).is_err(), "{bad}");
        }
    }
}
