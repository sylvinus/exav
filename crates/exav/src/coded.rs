//! An HTTP body in a content coding: what the message says of it, and the scan
//! of the decoded content beside the bytes as they came.

use std::io::{self, Read};

use exav_core::unpack::content_coding::{self, Coding};
use exav_core::{ScanOptions, ScanReport, Scanner, Verdict, VerdictCategory};

use crate::daemon::{Held, StreamPayload, buffer_to_seekable, scan_held};

/// The most codings kept of one message: a parser depth.
const MAX_LISTED: usize = 64;

/// What an HTTP message says of how its body is to be read.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Coded {
    /// The content codings in the order they were applied, at most
    /// [`MAX_LISTED`]. Empty: the body is the content.
    pub(crate) codings: Vec<Coding>,
    /// How many the message lists.
    pub(crate) listed: usize,
    /// Set for a 206 response that does not hold the whole representation.
    pub(crate) range: Option<Range>,
    /// Set for a request whose body is `multipart/form-data`.
    pub(crate) form: Option<Form>,
}

/// What the `Content-Type` of a form says of it (RFC 7578).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Form {
    /// What delimits its parts; `None` when the header gives none.
    pub(crate) boundary: Option<String>,
    /// The header can be read more than one way: the first is used.
    pub(crate) repeated: bool,
}

impl Form {
    /// From the `Content-Type` values of a request: `None` when none of them
    /// is a form's.
    fn from_content_types(values: &[&str]) -> Option<Self> {
        let params = values.iter().find_map(|value| {
            let (media, params) = value.split_once(';').unwrap_or((value, ""));
            media
                .trim()
                .eq_ignore_ascii_case("multipart/form-data")
                .then_some(params)
        })?;
        let mut boundaries = Vec::new();
        let mut odd = values.len() > 1;
        for (name, value) in parameters(params) {
            if name.eq_ignore_ascii_case("boundary") {
                boundaries.push(value);
            } else {
                // Some servers take any parameter whose name holds the word.
                odd |= name.to_ascii_lowercase().contains("boundary");
            }
        }
        Some(Form {
            repeated: odd || boundaries.len() > 1,
            boundary: boundaries.into_iter().next().filter(|b| !b.is_empty()),
        })
    }
}

/// The `name=value` parameters of a header value, a quoted value unquoted.
fn parameters(list: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = list;
    while !rest.is_empty() {
        let end = rest.find(['=', ';']).unwrap_or(rest.len());
        let name = rest[..end].trim().to_string();
        let has_value = rest[end..].starts_with('=');
        rest = rest.get(end + 1..).unwrap_or_default();
        if !has_value {
            continue;
        }
        let mut value = String::new();
        if let Some(quoted) = rest.trim_start().strip_prefix('"') {
            let mut chars = quoted.chars();
            while let Some(c) = chars.next() {
                match c {
                    '"' => break,
                    '\\' => value.extend(chars.next()),
                    c => value.push(c),
                }
            }
            rest = chars.as_str().split_once(';').map_or("", |(_, r)| r);
        } else {
            let (token, after) = rest.split_once(';').unwrap_or((rest, ""));
            value = token.trim().to_string();
            rest = after;
        }
        out.push((name, value));
    }
    out
}

/// Which part of its representation a 206 response holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Range {
    FromStart,
    Later,
}

impl Coded {
    /// From a `Content-Encoding` value.
    pub(crate) fn listing(value: &str, range: Option<Range>) -> Self {
        let mut codings = content_coding::codings(value);
        let listed = codings.len();
        codings.truncate(MAX_LISTED);
        Self {
            codings,
            listed,
            range,
            form: None,
        }
    }

    /// The names, as [`Self::listing`] reads them back.
    pub(crate) fn names(&self) -> String {
        let names: Vec<&str> = self.codings.iter().map(Coding::name).collect();
        names.join(",")
    }

    /// From the header block of the HTTP message that carries the body.
    #[cfg_attr(not(feature = "icap"), allow(dead_code))]
    pub(crate) fn from_headers(block: &[u8]) -> Self {
        let mut lines = block
            .split(|&b| b == b'\n')
            .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
        let start = lines.next().unwrap_or_default();
        let mut fields: Vec<(String, String)> = Vec::new();
        for line in lines {
            let text = String::from_utf8_lossy(line);
            if line.starts_with(b" ") || line.starts_with(b"\t") {
                // An obsolete folded line continues the field before it.
                if let Some((_, value)) = fields.last_mut() {
                    value.push(' ');
                    value.push_str(text.trim());
                }
            } else if let Some((name, value)) = text.split_once(':') {
                fields.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
            }
        }
        let values = |name: &'static str| {
            fields
                .iter()
                .filter(move |(n, _)| n == name)
                .map(|(_, v)| v.as_str())
        };
        // A transfer coding other than the chunking is one a proxy passed on
        // without undoing it. It is over the content codings.
        let transfer = values("transfer-encoding")
            .flat_map(|v| v.split(','))
            .map(|t| t.split(';').next().unwrap_or_default().trim())
            .filter(|t| !t.eq_ignore_ascii_case("chunked"));
        let encoding: Vec<&str> = values("content-encoding").chain(transfer).collect();
        let status = start
            .starts_with(b"HTTP/")
            .then(|| start.split(|&b| b == b' ').nth(1))
            .flatten();
        let range = (status == Some(b"206"))
            .then(|| partial_range(values("content-range").next()))
            .flatten();
        let mut coded = Self::listing(&encoding.join(","), range);
        if !start.starts_with(b"HTTP/") {
            let types: Vec<&str> = values("content-type").collect();
            coded.form = Form::from_content_types(&types);
        }
        coded
    }
}

/// What a 206 holds, from its `Content-Range`: `None` for the whole. One with
/// none, as a multipart answer has, holds later ranges.
fn partial_range(content_range: Option<&str>) -> Option<Range> {
    let spec = content_range.and_then(|v| v.strip_prefix("bytes "));
    let Some((span, length)) = spec.and_then(|s| s.split_once('/')) else {
        return Some(Range::Later);
    };
    let (first, last) = span.split_once('-').unwrap_or_default();
    if first.trim().parse() != Ok(0u64) {
        return Some(Range::Later);
    }
    let whole = match (last.trim().parse::<u64>(), length.trim().parse::<u64>()) {
        (Ok(last), Ok(length)) => last.checked_add(1) == Some(length),
        _ => false,
    };
    (!whole).then_some(Range::FromStart)
}

/// [`scan_held`] of a body, and of what it decodes to when the message says it
/// is coded. A detection in either wins. What could not be decoded is added to
/// what the report says was not examined. The content of a form is scanned
/// with its files as members of it.
pub(crate) fn scan(
    db: &Scanner,
    opts: &ScanOptions,
    held: &Held,
    size: u64,
    coded: &Coded,
) -> io::Result<(ScanReport, Option<String>)> {
    let mut missed = Vec::new();
    let boundary = coded.form.as_ref().and_then(|f| f.boundary.as_deref());
    if let Some(form) = &coded.form {
        if form.boundary.is_none() {
            missed.push(unscannable(
                "form: its Content-Type gives no boundary".to_string(),
            ));
        } else if form.repeated {
            missed.push(unscannable(
                "form: its Content-Type can be read more than one way".to_string(),
            ));
        }
    }
    let form_opts = boundary.map(|boundary| {
        let mut o = opts.clone();
        o.form_boundary = Some(boundary.as_bytes().to_vec());
        o
    });
    let content_opts = form_opts.as_ref().unwrap_or(opts);
    // With a coding, the bytes as they came are not the form.
    let came = match coded.codings.is_empty() {
        true => content_opts,
        false => opts,
    };
    let (mut report, location) = scan_held(db, came, held, size)?;
    if infected(&report) {
        return Ok((report, location));
    }
    if !coded.codings.is_empty()
        && let Some(decoded) = decode(opts, held, size, coded, &mut missed)?
    {
        let (found, location) = scan_held(db, content_opts, &decoded, decoded.payload.len())?;
        if infected(&found) {
            return Ok((found, location));
        }
        missed.push(found.verdict);
        missed.extend(found.also_partial);
    }
    for verdict in missed {
        if verdict.category() != VerdictCategory::Partial {
            continue;
        }
        if report.verdict.category() == VerdictCategory::Partial {
            report.add_partial(verdict);
        } else {
            report.verdict = verdict;
        }
    }
    Ok((report, location))
}

fn infected(report: &ScanReport) -> bool {
    report.verdict.category() == VerdictCategory::Infected
}

fn unscannable(reason: String) -> Verdict {
    Verdict::Unscannable { reason }
}

/// The content of a coded body, as far as it can be decoded: `None` when no
/// coding of it was undone. Why it is not the whole content goes to `missed`,
/// or is the `short` of what is returned.
fn decode(
    opts: &ScanOptions,
    held: &Held,
    size: u64,
    coded: &Coded,
    missed: &mut Vec<Verdict>,
) -> io::Result<Option<Held>> {
    let list = coded.names();
    match coded.range {
        Some(Range::Later) => {
            missed.push(unscannable(format!(
                "a later range of a {list} coded response (206) cannot be decoded"
            )));
            return Ok(None);
        }
        Some(Range::FromStart) => missed.push(unscannable(format!(
            "only part of a {list} coded response (206) was received"
        ))),
        None => {}
    }
    let depth = opts.limits.max_recursion;
    if coded.listed > coded.codings.len() || coded.listed as u64 > u64::from(depth) {
        // No setting raises [`MAX_LISTED`], so it is named first.
        let past = if coded.listed > MAX_LISTED {
            format!("the {MAX_LISTED} read of one message")
        } else {
            format!("--max-unpack-depth {depth}")
        };
        missed.push(Verdict::LimitsExceeded {
            reason: format!("{} content codings, past {past}", coded.listed),
        });
        return Ok(None);
    }
    // The input ends before the representation does, and that is already
    // said: the decoder running out of it is not another finding.
    let mut cut = held.payload.len() < size || coded.range.is_some();
    let encoded = held.payload.len();
    let mut extracted = opts.limits.max_extracted_bytes;
    let mut out: Option<Held> = None;
    for coding in coded.codings.iter().rev() {
        let input = &out.as_ref().unwrap_or(held).payload;
        let cap = Cap::new(opts, encoded, extracted);
        let Some(mut layer) = decode_layer(input, coding, &cap)? else {
            missed.push(unscannable(format!(
                "content coding {} is not decoded",
                coding.name()
            )));
            break;
        };
        if layer.failed.is_some()
            && let Some(other) = coding.fallback()
            && let Some(other) = decode_layer(input, &other, &cap)?
            && (other.failed.is_none() || other.held.payload.len() > layer.held.payload.len())
        {
            layer = other;
        }
        if let Some(e) = &layer.failed
            && content_coding::lost_content(e)
            && !(cut && e.kind() == io::ErrorKind::UnexpectedEof)
        {
            missed.push(unscannable(format!(
                "content coding {} failed to decode: {e}",
                coding.name()
            )));
        }
        cut |= layer.failed.is_some() || layer.held.short.is_some();
        extracted = extracted.saturating_sub(layer.held.payload.len());
        // A limit of an earlier layer stays with what comes out of it.
        let short = out.take().and_then(|o| o.short);
        layer.held.short = short.or(layer.held.short);
        out = Some(layer.held);
    }
    Ok(out)
}

/// The most one layer may decode to, and the limit that says so.
struct Cap {
    bytes: u64,
    why: String,
}

impl Cap {
    fn new(opts: &ScanOptions, encoded: u64, extracted: u64) -> Self {
        let past = |flag: &str, n: u64| format!("the decoded body passes {flag} {n}");
        let limits = &opts.limits;
        let mut cap = Cap {
            bytes: extracted,
            why: past("--max-extracted-bytes", limits.max_extracted_bytes),
        };
        let ratio = content_coding::ratio_bound(encoded, limits);
        if ratio < cap.bytes {
            cap = Cap {
                bytes: ratio,
                why: past("--max-compression-ratio", limits.max_compression_ratio),
            };
        }
        if let Some(max) = opts.max_scan_size
            && max < cap.bytes
        {
            cap = Cap {
                bytes: max,
                why: past("--max-input-bytes", max),
            };
        }
        cap
    }
}

/// One coding undone.
struct Layer {
    /// What was decoded; `short` says why when a limit ended it.
    held: Held,
    /// The decoder's error, when it did not reach the end.
    failed: Option<io::Error>,
}

/// `None` when this build does not decode `coding`.
fn decode_layer(input: &StreamPayload, coding: &Coding, cap: &Cap) -> io::Result<Option<Layer>> {
    let Some(decoder) = coding.decoder(input.reader()?) else {
        return Ok(None);
    };
    let mut bounded = match decoder {
        Ok(inner) => Bounded {
            inner,
            left: cap.bytes,
            over: false,
            failed: None,
        },
        Err(e) => Bounded {
            inner: Box::new(io::empty()),
            left: cap.bytes,
            over: false,
            failed: Some(e),
        },
    };
    let mut held = buffer_to_seekable(&mut bounded)?;
    if bounded.over {
        held.short.get_or_insert_with(|| cap.why.clone());
    }
    Ok(Some(Layer {
        held,
        failed: bounded.failed,
    }))
}

/// A decoder's output up to `left` bytes. Its error ends the output and is
/// kept, so that what came before it is held.
struct Bounded<'a> {
    inner: Box<dyn Read + 'a>,
    left: u64,
    /// There was more past `left`.
    over: bool,
    failed: Option<io::Error>,
}

impl Read for Bounded<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.over || self.failed.is_some() || buf.is_empty() {
            return Ok(0);
        }
        let mut probe = [0u8; 1];
        let want = usize::try_from(self.left)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let into = if want == 0 {
            &mut probe[..]
        } else {
            &mut buf[..want]
        };
        loop {
            match self.inner.read(into) {
                Ok(n) if want == 0 => {
                    self.over = n > 0;
                    return Ok(0);
                }
                Ok(n) => {
                    self.left -= n as u64;
                    return Ok(n);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    self.failed = Some(e);
                    return Ok(0);
                }
            }
        }
    }
}
