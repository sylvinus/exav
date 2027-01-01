//! uuencode / Base64-uuencode (`begin` … `end`) decoder.
//!
//! Classic uuencode wraps a single file between a `begin <mode> <name>` line and
//! an `end` line; each data line is a length byte followed by 3-for-4 encoded
//! groups, every character being `(value & 0x3F) + 0x20` (with the historical
//! `` ` `` alias for a zero). The `begin-base64 <mode> <name>` variant (from
//! `sharutils`) carries a Base64 body terminated by a `====` line instead.
//!
//! A stream may concatenate several `begin`/`end` blocks; each becomes one
//! [`Entry`]. Bounds are clamped and the decoders never index past the input, so
//! hostile/truncated data cannot panic.

use crate::tree::quoted;
use crate::*;
use base64::Engine;
use std::io::{BufRead, Read};

/// Decode one uuencode character: `(c - 0x20) & 0x3F`. The space alias `` ` ``
/// (0x60) and a literal space both map to 0.
#[inline]
fn dec(c: u8) -> u8 {
    c.wrapping_sub(0x20) & 0x3F
}

/// Decode one classic uuencode data line into `out` (bounded by the leading
/// length byte, and never reading past the line).
fn decode_uu_line(line: &[u8], out: &mut Vec<u8>) {
    if line.is_empty() {
        return;
    }
    let len = dec(line[0]) as usize; // declared output bytes on this line
    let body = &line[1..];
    let mut produced = 0usize;
    let mut i = 0usize;
    while produced < len {
        // Missing trailing characters (truncated line) decode as 0.
        let c0 = dec(*body.get(i).unwrap_or(&0x20));
        let c1 = dec(*body.get(i + 1).unwrap_or(&0x20));
        let c2 = dec(*body.get(i + 2).unwrap_or(&0x20));
        let c3 = dec(*body.get(i + 3).unwrap_or(&0x20));
        i += 4;
        if produced < len {
            out.push((c0 << 2) | (c1 >> 4));
            produced += 1;
        }
        if produced < len {
            out.push((c1 << 4) | (c2 >> 2));
            produced += 1;
        }
        if produced < len {
            out.push((c2 << 6) | c3);
            produced += 1;
        }
        if i > body.len() {
            break; // exhausted the line
        }
    }
}

/// Parse `<mode> <filename>` from the tail of a `begin`/`begin-base64` line,
/// returning a sanitized file name (basename only, non-empty).
fn parse_begin_name(rest: &[u8]) -> String {
    let s = String::from_utf8_lossy(rest);
    let s = s.trim();
    // Skip the octal mode field, keep the remainder as the name.
    let name = s
        .split_once(char::is_whitespace)
        .map(|(_, n)| n)
        .unwrap_or("");
    let name = name
        .trim()
        .trim_matches(|c| c == '/' || c == '\\' || c == '\0');
    // Basename only: an attacker-supplied path must not escape.
    let base = name.rsplit(['/', '\\']).next().unwrap_or("").trim();
    if base.is_empty() {
        "uudecoded.bin".to_string()
    } else {
        base.to_string()
    }
}

/// The longest piece of a line read at once; a data line is far shorter.
const LINE_PIECE: u64 = 64 * 1024;

/// Read the next line into `line`, without its `\n` or `\r\n`. `false` at the
/// end.
fn next_line(src: &mut dyn BufRead, line: &mut Vec<u8>) -> Result<bool, LimitHit> {
    line.clear();
    let read = src
        .take(LINE_PIECE)
        .read_until(b'\n', line)
        .map_err(|e| LimitHit::corrupt(format!("uuencode: {e}")))?;
    line.pop_if(|b| *b == b'\n');
    line.pop_if(|b| *b == b'\r');
    Ok(read > 0)
}

pub(crate) fn extract_uuencode(
    mut src: &mut dyn BufRead,
    budget: &mut Budget,
    visit: Sink,
) -> crate::Extracted {
    let mut line = Vec::new();
    // A member past the object limit is left out; the lines of its body
    // start no member, so the search goes on from where it stopped.
    'members: while next_line(&mut src, &mut line)? {
        let trimmed = trim_ascii_start(&line);
        let (base64, rest) = if let Some(r) = trimmed.strip_prefix(b"begin-base64 ") {
            (true, r)
        } else if let Some(r) = trimmed.strip_prefix(b"begin ") {
            (false, r)
        } else {
            continue;
        };
        let name = parse_begin_name(rest);

        budget.count_entry()?;
        let cap = budget.reserve()?;
        let mut out = Vec::new();

        if base64 {
            // Collect Base64 body until a `====` terminator (or EOF), stripping
            // whitespace, then decode in one shot.
            let mut b64 = Vec::new();
            while next_line(&mut src, &mut line)? {
                let t = trim_ascii(&line);
                if t.starts_with(b"====") {
                    break;
                }
                b64.extend(t.iter().filter(|b| !b.is_ascii_whitespace()));
                if b64.len() as u64 > cap.saturating_mul(2).saturating_add(64) {
                    let shown = quoted(&name);
                    budget.over_cap(cap, 0, format_args!("uuencode member '{shown}'"))?;
                    continue 'members;
                }
            }
            out = base64::engine::general_purpose::STANDARD
                .decode(&b64)
                .map_err(|e| LimitHit::corrupt(format!("uuencode base64: {e}")))?;
            if out.len() as u64 > cap {
                let (spent, shown) = (out.len() as u64, quoted(&name));
                budget.over_cap(cap, spent, format_args!("uuencode member '{shown}'"))?;
                continue;
            }
        } else {
            // Classic body: decode each line until `end`, a blank/zero-length
            // line, or EOF.
            while next_line(&mut src, &mut line)? {
                let t = trim_ascii(&line);
                if t == b"end" || t.is_empty() {
                    break;
                }
                // A single space / backtick line is the length-0 terminator.
                if dec(t[0]) == 0 {
                    // Could be a real 0-length data line before `end`; stop.
                    break;
                }
                decode_uu_line(t, &mut out);
                if out.len() as u64 > cap {
                    let (spent, shown) = (out.len() as u64, quoted(&name));
                    budget.over_cap(cap, spent, format_args!("uuencode member '{shown}'"))?;
                    continue 'members;
                }
            }
        }

        budget.commit(out.len() as u64);
        if let Some(r) = visit(Entry::new(name, out), budget) {
            return Ok(Some(r));
        }
    }
    Ok(None)
}

/// True if `data` (leading whitespace skipped) opens a uuencode stream: a
/// `begin `/`begin-base64 ` line with a matching `end`/`====` terminator later.
/// Conservative: used by [`crate::detect`], which is the single source of truth.
pub(crate) fn looks_like_uuencode(p: &crate::Probe) -> bool {
    let data = p.head;
    let head = trim_ascii_start(&data[..data.len().min(4096)]);
    let base64 = head.starts_with(b"begin-base64 ");
    if !base64 && !head.starts_with(b"begin ") {
        return false;
    }
    // Require a terminator so a stray "begin " prose line isn't claimed: in
    // the start, or in the end, from a line's start.
    let mut scan = Terminator::new(base64);
    if scan.feed(data) || p.len <= data.len() {
        return scan.finish();
    }
    let from = p.len.saturating_sub(TAIL).max(data.len());
    if from == data.len() {
        // The end follows the start: the line the start ends in goes on.
        scan.feed(&p.window(from, p.len - from));
        return scan.finish();
    }
    // From the byte before the end read, so that a line starting at its first
    // byte is whole.
    let tail = p.window(from - 1, p.len - from + 1);
    let Some(line) = memchr::memchr(b'\n', &tail) else {
        return false;
    };
    let mut scan = Terminator::new(base64);
    scan.feed(&tail[line + 1..]);
    scan.finish()
}

/// The bytes at the end of an object that [`looks_like_uuencode`] reads for
/// the terminator, past its start.
const TAIL: usize = 64 * 1024;

/// Looks for a line that, trimmed of ASCII whitespace, is `end` (or starts
/// with `====` for base64), over bytes fed a piece at a time.
struct Terminator {
    base64: bool,
    found: bool,
    /// Past the line's leading whitespace.
    in_text: bool,
    /// Bytes of the line from its first non-whitespace one.
    pos: usize,
    /// The first four of those.
    first: [u8; 4],
    /// Index of the last non-whitespace byte among them.
    last_text: usize,
}

impl Terminator {
    fn new(base64: bool) -> Self {
        Terminator {
            base64,
            found: false,
            in_text: false,
            pos: 0,
            first: [0; 4],
            last_text: 0,
        }
    }

    /// `true` once a terminator is found.
    fn feed(&mut self, data: &[u8]) -> bool {
        for &b in data {
            if b == b'\n' {
                self.end_line();
                if self.found {
                    return true;
                }
            } else if self.in_text {
                if self.pos < 4 {
                    self.first[self.pos] = b;
                }
                if !b.is_ascii_whitespace() {
                    self.last_text = self.pos;
                }
                self.pos += 1;
            } else if !b.is_ascii_whitespace() {
                self.in_text = true;
                self.first[0] = b;
                self.last_text = 0;
                self.pos = 1;
            }
        }
        false
    }

    fn end_line(&mut self) {
        if self.in_text {
            self.found |= if self.base64 {
                self.pos >= 4 && self.first == *b"===="
            } else {
                self.last_text == 2 && self.first[..3] == *b"end"
            };
        }
        self.in_text = false;
        self.pos = 0;
    }

    fn finish(mut self) -> bool {
        self.end_line();
        self.found
    }
}

/// `[u8]::trim_ascii_start` is stable but re-implemented here to also cover the
/// combined trim below without pulling extra bounds churn.
fn trim_ascii_start(mut b: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = b {
        if first.is_ascii_whitespace() {
            b = rest;
        } else {
            break;
        }
    }
    b
}

fn trim_ascii(mut b: &[u8]) -> &[u8] {
    b = trim_ascii_start(b);
    while let [rest @ .., last] = b {
        if last.is_ascii_whitespace() {
            b = rest;
        } else {
            break;
        }
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    fn looks_like_uuencode(data: &[u8]) -> bool {
        super::looks_like_uuencode(&crate::Probe::whole(data))
    }

    /// Whether a line of `data` is a terminator, as it was decided by
    /// splitting it into lines.
    fn has_terminator_by_lines(data: &[u8], base64: bool) -> bool {
        data.split(|&b| b == b'\n').any(|l| {
            let t = trim_ascii(l);
            if base64 {
                t.starts_with(b"====")
            } else {
                t == b"end"
            }
        })
    }

    #[test]
    fn the_terminator_scan_decides_as_the_line_split_did() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let alphabet = b"end=\n\r \t x";
        for len in 0..40 {
            for _ in 0..300 {
                let data: Vec<u8> = (0..len)
                    .map(|_| {
                        state ^= state << 13;
                        state ^= state >> 7;
                        state ^= state << 17;
                        alphabet[(state % alphabet.len() as u64) as usize]
                    })
                    .collect();
                for base64 in [false, true] {
                    let want = has_terminator_by_lines(&data, base64);
                    // Whole, then a byte at a time.
                    let mut whole = Terminator::new(base64);
                    whole.feed(&data);
                    assert_eq!(
                        whole.finish(),
                        want,
                        "{:?} base64={base64}",
                        String::from_utf8_lossy(&data)
                    );
                    let mut bytes = Terminator::new(base64);
                    let found = data.iter().any(|b| bytes.feed(std::slice::from_ref(b)));
                    assert_eq!(found || bytes.finish(), want);
                }
            }
        }
    }

    /// The `end` line counts wherever it lies in the start or the end read:
    /// across the start's last byte, right after it, ended by a newline past
    /// it, and at the first byte of the end read when a gap lies between.
    #[test]
    fn the_terminator_counts_across_the_start_and_at_the_end() {
        let head = crate::DETECT_HEAD;
        // `begin`, one long line, then `last` starting at `at`, then `after`.
        let text = |at: usize, last: &[u8], after: usize| {
            let mut d = b"begin 644 f\n".to_vec();
            d.resize(at - 1, b'x');
            d.push(b'\n');
            d.extend_from_slice(last);
            d.resize(d.len() + after, b'y');
            d
        };
        let cases: [(&str, Vec<u8>, bool); 6] = [
            ("across the start's end", text(head - 2, b"end\n", 0), true),
            ("right after the start", text(head, b"end\n", 0), true),
            (
                "its newline past the start",
                text(head - 3, b"end\n", 0),
                true,
            ),
            (
                "the first line of the end read",
                text(head + 4096, b"end\n", TAIL - 4),
                true,
            ),
            (
                "not a terminator",
                text(head + 4096, b"enx\n", TAIL - 4),
                false,
            ),
            ("in the start", text(1000, b"end\n", head), true),
        ];
        for (what, data, want) in cases {
            assert_eq!(looks_like_uuencode(&data), want, "{what}");
            assert_eq!(
                crate::detect(&&data[..]) == Some(crate::Format::Uuencode),
                want,
                "{what}"
            );
        }
    }

    /// Reference classic-uuencode encoder for the roundtrip test.
    fn uuencode(name: &str, data: &[u8]) -> Vec<u8> {
        let enc = |v: u8| -> u8 {
            let v = v & 0x3F;
            if v == 0 { b'`' } else { v + 0x20 }
        };
        let mut out = format!("begin 644 {name}\n").into_bytes();
        for chunk in data.chunks(45) {
            out.push(enc(chunk.len() as u8));
            for grp in chunk.chunks(3) {
                let b0 = grp[0];
                let b1 = *grp.get(1).unwrap_or(&0);
                let b2 = *grp.get(2).unwrap_or(&0);
                out.push(enc(b0 >> 2));
                out.push(enc((b0 << 4) | (b1 >> 4)));
                out.push(enc((b1 << 2) | (b2 >> 6)));
                out.push(enc(b2));
            }
            out.push(b'\n');
        }
        out.extend_from_slice(b"`\nend\n");
        out
    }

    #[test]
    fn classic_uuencode_roundtrip() {
        let payload = b"MALWARETEST payload inside uuencode body 12345";
        let blob = uuencode("evil.bin", payload);
        assert!(looks_like_uuencode(&blob));
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Uuencode, &blob, &mut budget).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "evil.bin");
        assert_eq!(entries[0].data, payload);
    }

    #[test]
    fn base64_uuencode_roundtrip() {
        let payload = b"MALWARETEST base64 body";
        let b64 = base64::engine::general_purpose::STANDARD.encode(payload);
        let blob = format!("begin-base64 644 evil64.bin\n{b64}\n====\n").into_bytes();
        assert!(looks_like_uuencode(&blob));
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Uuencode, &blob, &mut budget).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "evil64.bin");
        assert_eq!(entries[0].data, payload);
    }

    #[test]
    fn truncated_line_does_not_panic() {
        // A `begin` with a bogus over-length line byte and no `end`.
        let blob = b"begin 644 x\nMtrunc\n".to_vec();
        let mut budget = Budget::new(Limits::default());
        // No terminator, so detection declines; extraction must not panic.
        let _ = extract(Format::Uuencode, &blob, &mut budget);
        assert!(!looks_like_uuencode(&blob));
    }
}
