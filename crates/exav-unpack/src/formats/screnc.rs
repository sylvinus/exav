//! Microsoft Script Encoder (`#@~^`) decoder: VBScript.Encode / JScript.Encode.
//!
//! `screnc.exe` (and the `Scripting.Encoder` COM object) wraps a plaintext
//! script into an opaque blob so the payload is not visible at rest. The blob is
//!
//! ```text
//! #@~^<6-char length>==<encoded body><6-char checksum>==^#~@
//! ```
//!
//! A blob without its terminator is read to the length in its header.
//!
//! Malware ships this form as `.vbe` / `.jse`, or embedded inside `.hta` / HTML
//! `<script language="VBScript.Encode">` blocks; the real payload
//! (`CreateObject("WScript.Shell")`, downloaded URLs, `eval`, …) only appears
//! once decoded. This handler finds every such blob, decodes it, and surfaces
//! the recovered plaintext as a `screnc-decoded` member so signatures match the
//! *decoded* script.
//!
//! # Algorithm
//!
//! The encoding is a fixed, published substitution (no key). Each decodable
//! byte maps to one of three possible plaintext bytes, chosen by a rotating
//! "pick" index that advances once per consumed byte and cycles through a fixed
//! 64-entry sequence. A handful of characters are escape-encoded (`@&`→LF,
//! `@#`→CR, `@*`→`>`, `@!`→`<`, `@$`→`@`), and `<`/`>`/`@` plus control bytes
//! pass through literally while still advancing the pick index.
//!
//! The decode/combination tables are the authentic published ones (Didier
//! Stevens' public-domain `decode-vbe.py`, equivalently the classic `scrdec`
//! algorithm). Every index is bounds-checked; truncated or hostile input yields
//! whatever decoded cleanly (or nothing) and never panics. The crate is
//! `#![forbid(unsafe_code)]`.

use crate::*;

/// Blob start marker.
pub(crate) const MARKER: &[u8] = b"#@~^";
/// Blob end marker.
const TERMINATOR: &[u8] = b"^#~@";
/// Bytes between the marker and the encoded body: `<6-char length>` + `==`.
const HEADER_EXTRA: usize = 6 + 2;
/// Trailing footer stripped from the body's tail: `<6-char checksum>` + `==`.
const FOOTER_LEN: usize = 6 + 2;

/// Rotating pick sequence: 64 entries, each selecting column 0/1/2 of `DECODE`.
const COMBINATION: [usize; 64] = [
    0, 1, 2, 0, 1, 2, 1, 2, 2, 1, 2, 1, 0, 2, 1, 2, 0, 2, 1, 2, 0, 0, 1, 2, 2, 1, 0, 2, 1, 2, 2, 1,
    0, 0, 2, 1, 2, 1, 2, 0, 2, 0, 0, 1, 2, 0, 2, 1, 0, 2, 1, 2, 0, 0, 1, 2, 2, 0, 0, 1, 2, 0, 2, 1,
];

/// Decode table: `DECODE[b]` holds the three candidate plaintext bytes for an
/// encoded byte `b` (0..128). Rows `0..9` are unused (never selected by the
/// decode predicate) and left zero. Authentic published values.
#[rustfmt::skip]
const DECODE: [[u8; 3]; 128] = [
    [0x00, 0x00, 0x00], // 0
    [0x00, 0x00, 0x00], // 1
    [0x00, 0x00, 0x00], // 2
    [0x00, 0x00, 0x00], // 3
    [0x00, 0x00, 0x00], // 4
    [0x00, 0x00, 0x00], // 5
    [0x00, 0x00, 0x00], // 6
    [0x00, 0x00, 0x00], // 7
    [0x00, 0x00, 0x00], // 8
    [0x57, 0x6e, 0x7b], // 9
    [0x4a, 0x4c, 0x41], // 10
    [0x0b, 0x0b, 0x0b], // 11
    [0x0c, 0x0c, 0x0c], // 12
    [0x4a, 0x4c, 0x41], // 13
    [0x0e, 0x0e, 0x0e], // 14
    [0x0f, 0x0f, 0x0f], // 15
    [0x10, 0x10, 0x10], // 16
    [0x11, 0x11, 0x11], // 17
    [0x12, 0x12, 0x12], // 18
    [0x13, 0x13, 0x13], // 19
    [0x14, 0x14, 0x14], // 20
    [0x15, 0x15, 0x15], // 21
    [0x16, 0x16, 0x16], // 22
    [0x17, 0x17, 0x17], // 23
    [0x18, 0x18, 0x18], // 24
    [0x19, 0x19, 0x19], // 25
    [0x1a, 0x1a, 0x1a], // 26
    [0x1b, 0x1b, 0x1b], // 27
    [0x1c, 0x1c, 0x1c], // 28
    [0x1d, 0x1d, 0x1d], // 29
    [0x1e, 0x1e, 0x1e], // 30
    [0x1f, 0x1f, 0x1f], // 31
    [0x2e, 0x2d, 0x32], // 32
    [0x47, 0x75, 0x30], // 33
    [0x7a, 0x52, 0x21], // 34
    [0x56, 0x60, 0x29], // 35
    [0x42, 0x71, 0x5b], // 36
    [0x6a, 0x5e, 0x38], // 37
    [0x2f, 0x49, 0x33], // 38
    [0x26, 0x5c, 0x3d], // 39
    [0x49, 0x62, 0x58], // 40
    [0x41, 0x7d, 0x3a], // 41
    [0x34, 0x29, 0x35], // 42
    [0x32, 0x36, 0x65], // 43
    [0x5b, 0x20, 0x39], // 44
    [0x76, 0x7c, 0x5c], // 45
    [0x72, 0x7a, 0x56], // 46
    [0x43, 0x7f, 0x73], // 47
    [0x38, 0x6b, 0x66], // 48
    [0x39, 0x63, 0x4e], // 49
    [0x70, 0x33, 0x45], // 50
    [0x45, 0x2b, 0x6b], // 51
    [0x68, 0x68, 0x62], // 52
    [0x71, 0x51, 0x59], // 53
    [0x4f, 0x66, 0x78], // 54
    [0x09, 0x76, 0x5e], // 55
    [0x62, 0x31, 0x7d], // 56
    [0x44, 0x64, 0x4a], // 57
    [0x23, 0x54, 0x6d], // 58
    [0x75, 0x43, 0x71], // 59
    [0x4a, 0x4c, 0x41], // 60
    [0x7e, 0x3a, 0x60], // 61
    [0x4a, 0x4c, 0x41], // 62
    [0x5e, 0x7e, 0x53], // 63
    [0x40, 0x4c, 0x40], // 64
    [0x77, 0x45, 0x42], // 65
    [0x4a, 0x2c, 0x27], // 66
    [0x61, 0x2a, 0x48], // 67
    [0x5d, 0x74, 0x72], // 68
    [0x22, 0x27, 0x75], // 69
    [0x4b, 0x37, 0x31], // 70
    [0x6f, 0x44, 0x37], // 71
    [0x4e, 0x79, 0x4d], // 72
    [0x3b, 0x59, 0x52], // 73
    [0x4c, 0x2f, 0x22], // 74
    [0x50, 0x6f, 0x54], // 75
    [0x67, 0x26, 0x6a], // 76
    [0x2a, 0x72, 0x47], // 77
    [0x7d, 0x6a, 0x64], // 78
    [0x74, 0x39, 0x2d], // 79
    [0x54, 0x7b, 0x20], // 80
    [0x2b, 0x3f, 0x7f], // 81
    [0x2d, 0x38, 0x2e], // 82
    [0x2c, 0x77, 0x4c], // 83
    [0x30, 0x67, 0x5d], // 84
    [0x6e, 0x53, 0x7e], // 85
    [0x6b, 0x47, 0x6c], // 86
    [0x66, 0x34, 0x6f], // 87
    [0x35, 0x78, 0x79], // 88
    [0x25, 0x5d, 0x74], // 89
    [0x21, 0x30, 0x43], // 90
    [0x64, 0x23, 0x26], // 91
    [0x4d, 0x5a, 0x76], // 92
    [0x52, 0x5b, 0x25], // 93
    [0x63, 0x6c, 0x24], // 94
    [0x3f, 0x48, 0x2b], // 95
    [0x7b, 0x55, 0x28], // 96
    [0x78, 0x70, 0x23], // 97
    [0x29, 0x69, 0x41], // 98
    [0x28, 0x2e, 0x34], // 99
    [0x73, 0x4c, 0x09], // 100
    [0x59, 0x21, 0x2a], // 101
    [0x33, 0x24, 0x44], // 102
    [0x7f, 0x4e, 0x3f], // 103
    [0x6d, 0x50, 0x77], // 104
    [0x55, 0x09, 0x3b], // 105
    [0x53, 0x56, 0x55], // 106
    [0x7c, 0x73, 0x69], // 107
    [0x3a, 0x35, 0x61], // 108
    [0x5f, 0x61, 0x63], // 109
    [0x65, 0x4b, 0x50], // 110
    [0x46, 0x58, 0x67], // 111
    [0x58, 0x3b, 0x51], // 112
    [0x31, 0x57, 0x49], // 113
    [0x69, 0x22, 0x4f], // 114
    [0x6c, 0x6d, 0x46], // 115
    [0x5a, 0x4d, 0x68], // 116
    [0x48, 0x25, 0x7c], // 117
    [0x27, 0x28, 0x36], // 118
    [0x5c, 0x46, 0x70], // 119
    [0x3d, 0x4a, 0x6e], // 120
    [0x24, 0x32, 0x7a], // 121
    [0x79, 0x41, 0x2f], // 122
    [0x37, 0x3d, 0x5f], // 123
    [0x60, 0x5f, 0x4b], // 124
    [0x51, 0x4f, 0x5a], // 125
    [0x20, 0x42, 0x2c], // 126
    [0x36, 0x65, 0x57], // 127
];

/// Decode one encoded body (the bytes between `#@~^...==` and the trailing
/// checksum footer). Fully bounds-checked; never panics on truncated input.
fn decode_body(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len());
    // Reference "pick" counter: advances once per byte < 128 (post-escape).
    let mut idx: usize = 0;
    let mut i = 0usize;
    while i < body.len() {
        let b = body[i];
        // Resolve escape sequences first; a lone `@` (or `@?` with an unknown
        // follower) is a literal `@`.
        let ch: u8 = if b == b'@' && i + 1 < body.len() {
            match body[i + 1] {
                b'&' => {
                    i += 2;
                    0x0A
                }
                b'#' => {
                    i += 2;
                    0x0D
                }
                b'*' => {
                    i += 2;
                    0x3E
                }
                b'!' => {
                    i += 2;
                    0x3C
                }
                b'$' => {
                    i += 2;
                    0x40
                }
                _ => {
                    i += 1;
                    b
                }
            }
        } else {
            i += 1;
            b
        };

        if (ch as usize) < 128 {
            let combo = COMBINATION[idx % 64];
            idx += 1;
            // Decodable range: TAB, or 0x20..0x7F excluding `<`, `>`, `@`.
            if (ch == 9 || (ch > 31)) && ch != 60 && ch != 62 && ch != 64 {
                out.push(DECODE[ch as usize][combo]);
            } else {
                out.push(ch);
            }
        } else {
            // Bytes >= 128 pass through and do not advance the pick counter.
            out.push(ch);
        }
    }
    out
}

/// Whether `p` is an encoded script: the marker at its start, as clamscan
/// 1.4.3 types one, or a blob's start ([`blob_starts`]) in its start.
pub(crate) fn looks_like_screnc(p: &crate::Probe) -> bool {
    if p.head.starts_with(MARKER) {
        return true;
    }
    let head = p.searched_start();
    memchr::memmem::find_iter(head, MARKER).any(|at| blob_starts(&head[at..]))
}

/// Bytes [`blob_starts`] reads.
const BLOB_HEAD: usize = MARKER.len() + HEADER_EXTRA;

/// Whether `at` starts with a blob: the marker, then the length in six base64
/// characters and `==`, which every encoded script has. The marker alone is
/// four bytes a large file of any kind holds by chance.
fn blob_starts(at: &[u8]) -> bool {
    at.len() >= BLOB_HEAD
        && at.starts_with(MARKER)
        && at[MARKER.len()..MARKER.len() + 6]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        && at[MARKER.len() + 6..BLOB_HEAD] == *b"=="
}

/// The length of the body that the header of a blob gives: four bytes, little
/// endian, in base64. `head` starts as [`blob_starts`] checks it.
fn body_length(head: &[u8]) -> usize {
    let mut bits = 0u64;
    for &b in &head[MARKER.len()..MARKER.len() + 6] {
        let value = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            _ => 63,
        };
        bits = bits << 6 | u64::from(value);
    }
    ((bits >> 4) as u32).swap_bytes() as usize
}

/// The blobs of a text, found as it goes by in windows, whatever the text is
/// and wherever they lie. Each is checked as [`blob_starts`] checks it. One
/// ends with its terminator, or, when none comes before the next blob or the
/// end of the text, at the length its header gives, as clamscan reads it.
pub(crate) struct BlobScan {
    state: Blob,
    /// The most a blob may decode to, and so the most it may be long.
    cap: u64,
    /// A whole blob was left out because it decodes to more than `cap`.
    skipped: bool,
}

enum Blob {
    /// `matched` bytes of the marker seen.
    Seek { matched: usize },
    /// The marker and the bytes after it, up to the end of the header.
    Head(Vec<u8>),
    /// Past the header, `matched` bytes of the terminator seen.
    Body {
        blob: Body,
        matched: usize,
        /// The bytes gone by, the newest lowest.
        tail: u128,
    },
}

/// The blob being read.
struct Body {
    /// From the marker on. Once it is longer than the cap allows, what the
    /// length of its header covers, if that is within the cap.
    kept: Vec<u8>,
    /// The length its header gives.
    said: usize,
    /// It is longer than the cap allows. Its end is still looked for.
    over: bool,
}

impl Body {
    fn new(head: Vec<u8>) -> Self {
        Body {
            said: body_length(&head),
            kept: head,
            over: false,
        }
    }

    /// The next byte, when the blob may have `room` of them.
    fn push(&mut self, b: u8, room: usize) {
        if self.over {
            return;
        }
        self.kept.push(b);
        if self.kept.len() > room {
            self.over = true;
            let said = self.said.saturating_add(BLOB_HEAD);
            self.kept.truncate(if said <= room { said } else { 0 });
        }
    }

    /// The plaintext of a blob without its terminator, `next` bytes of what
    /// was read belonging to the blob after it. `None` when it is longer than
    /// the cap allows.
    fn unterminated(&self, next: usize) -> Option<Vec<u8>> {
        if self.over && self.kept.is_empty() {
            return None;
        }
        let read = self.kept.len() - if self.over { 0 } else { next };
        let end = read.min(self.said.saturating_add(BLOB_HEAD));
        Some(decode_body(
            self.kept.get(BLOB_HEAD..end).unwrap_or_default(),
        ))
    }
}

impl BlobScan {
    /// A scan for blobs that decode to `cap` bytes at most.
    pub(crate) fn new(cap: u64) -> Self {
        BlobScan {
            state: Blob::Seek { matched: 0 },
            cap,
            skipped: false,
        }
    }

    /// Whether a whole blob was left out because it is longer than `cap`
    /// allows.
    pub(crate) fn skipped(&self) -> bool {
        self.skipped
    }

    /// The next bytes of the text. `found` takes the plaintext of each blob
    /// that decodes to something within the cap, and says whether to go on.
    pub(crate) fn feed(&mut self, w: &[u8], found: &mut dyn FnMut(Vec<u8>) -> bool) {
        let mut i = 0;
        while i < w.len() {
            match &mut self.state {
                Blob::Seek { matched } => {
                    if *matched == 0 {
                        let Some(p) = memchr::memchr(MARKER[0], &w[i..]) else {
                            return;
                        };
                        i += p;
                    }
                    let b = w[i];
                    i += 1;
                    *matched = match b {
                        _ if b == MARKER[*matched] => *matched + 1,
                        _ if b == MARKER[0] => 1,
                        _ => 0,
                    };
                    if *matched == MARKER.len() {
                        self.state = Blob::Head(MARKER.to_vec());
                    }
                }
                Blob::Head(head) => {
                    let b = w[i];
                    let ok = if head.len() < MARKER.len() + 6 {
                        b.is_ascii_alphanumeric() || b == b'+' || b == b'/'
                    } else {
                        b == b'='
                    };
                    if !ok {
                        // Not a blob, and this byte may start a marker.
                        self.state = Blob::Seek { matched: 0 };
                        continue;
                    }
                    head.push(b);
                    i += 1;
                    if head.len() == BLOB_HEAD {
                        self.state = Blob::Body {
                            blob: Body::new(std::mem::take(head)),
                            matched: 0,
                            tail: 0,
                        };
                    }
                }
                Blob::Body {
                    blob,
                    matched,
                    tail,
                } => {
                    let b = w[i];
                    i += 1;
                    // A byte of the plaintext takes one byte of the blob, or
                    // two when it is an escape.
                    let room = self.cap.saturating_mul(2).saturating_add(BLOB_FRAME as u64);
                    blob.push(b, usize::try_from(room).unwrap_or(usize::MAX));
                    *tail = *tail << 8 | u128::from(b);
                    *matched = match b {
                        _ if b == TERMINATOR[*matched] => *matched + 1,
                        _ if b == TERMINATOR[0] => 1,
                        _ => 0,
                    };
                    let script = if *matched == TERMINATOR.len() {
                        let script = (!blob.over).then(|| decode_blob(&blob.kept));
                        self.state = Blob::Seek { matched: 0 };
                        script
                    } else if b == b'=' && blob_starts(&tail.to_be_bytes()[16 - BLOB_HEAD..]) {
                        let head = tail.to_be_bytes()[16 - BLOB_HEAD..].to_vec();
                        let script = blob.unterminated(BLOB_HEAD);
                        (*blob, *matched, *tail) = (Body::new(head), 0, 0);
                        script
                    } else {
                        continue;
                    };
                    if !self.give(script, found) {
                        return;
                    }
                }
            }
        }
    }

    /// The text has ended: a blob still open is read as far as it goes.
    pub(crate) fn finish(&mut self, found: &mut dyn FnMut(Vec<u8>) -> bool) {
        if let Blob::Body { blob, .. } = &self.state {
            let script = blob.unterminated(0);
            self.state = Blob::Seek { matched: 0 };
            self.give(script, found);
        }
    }

    /// Hand over the plaintext of a blob, `None` for one past the cap. False
    /// when the search is to stop.
    fn give(&mut self, script: Option<Vec<u8>>, found: &mut dyn FnMut(Vec<u8>) -> bool) -> bool {
        match script {
            Some(s) if s.len() as u64 <= self.cap => s.is_empty() || found(s),
            _ => {
                self.skipped = true;
                true
            }
        }
    }
}

/// What a blob has besides its body: the marker, the header, the footer and the
/// terminator.
const BLOB_FRAME: usize = MARKER.len() + HEADER_EXTRA + FOOTER_LEN + TERMINATOR.len();

/// The plaintext of the blob `blob`, from its marker to the end of its
/// terminator.
fn decode_blob(blob: &[u8]) -> Vec<u8> {
    let end = blob.len().saturating_sub(TERMINATOR.len() + FOOTER_LEN);
    match blob.get(MARKER.len() + HEADER_EXTRA..end) {
        Some(body) if !body.is_empty() => decode_body(body),
        _ => Vec::new(),
    }
}

/// Find every `#@~^ … ^#~@` blob, decode each, and emit the recovered plaintext
/// as a `screnc-decoded` member. Emits nothing if no blob decodes. A blob ends
/// as it does for [`BlobScan`].
pub(crate) fn extract_screnc(data: &[u8], budget: &mut Budget, visit: Sink) -> crate::Extracted {
    let find =
        |what: &[u8], from: usize| memchr::memmem::find(&data[from..], what).map(|p| from + p);
    let next_blob = |from: usize| {
        memchr::memmem::find_iter(&data[from..], MARKER)
            .map(|p| from + p)
            .find(|&p| blob_starts(&data[p..]))
    };
    let mut search_from = 0usize;
    // The next terminator and the next blob, looked for again only once they
    // are behind, so that all the markers together search the file once.
    let (mut terminator, mut next) = (Some(0), Some(0));
    while let Some(marker_pos) = find(MARKER, search_from) {
        // Default: resume just past this marker so a malformed blob can't loop.
        search_from = marker_pos + MARKER.len();

        let body_start = marker_pos + BLOB_HEAD;
        if body_start >= data.len() {
            break;
        }
        if terminator.is_some_and(|t| t < body_start) {
            terminator = find(TERMINATOR, body_start);
        }
        if next.is_some_and(|n| n < search_from) {
            next = next_blob(search_from);
        }
        let limit = next.unwrap_or(data.len());
        let (body_end, blob_end) = match terminator.filter(|&t| t < limit) {
            // The 8 bytes before the terminator are the checksum footer.
            Some(t) => (t.saturating_sub(FOOTER_LEN), t + TERMINATOR.len()),
            None if blob_starts(&data[marker_pos..]) => {
                let said = body_length(&data[marker_pos..]);
                let end = limit.min(body_start.saturating_add(said));
                (end, end)
            }
            None => continue,
        };
        let body = data.get(body_start..body_end).unwrap_or_default();
        if body.is_empty() {
            continue;
        }

        let decoded = decode_body(body);
        if decoded.is_empty() {
            continue;
        }

        budget.count_entry()?;
        let cap = budget.reserve()?;
        if decoded.len() as u64 > cap {
            return Err(LimitHit::new(
                "screnc decoded output exceeds budget".to_string(),
            ));
        }
        budget.commit(decoded.len() as u64);
        if let Some(r) = visit(Entry::new("screnc-decoded".into(), decoded), budget) {
            return Ok(Some(r));
        }

        // Continue past this blob to pick up any further concatenated blobs.
        search_from = blob_end;
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn looks_like_screnc(data: &[u8]) -> bool {
        super::looks_like_screnc(&crate::Probe::whole(data))
    }

    /// Encoded blob produced by inverting the published table for the plaintext
    /// below, and confirmed to decode to that plaintext by the authentic
    /// public-domain reference decoder (Didier Stevens' `decode-vbe.py`). It
    /// exercises the substitution tables, the pick rotation, and the `@#`/`@&`
    /// (CR/LF) escapes.
    const REAL_VECTOR: &[u8] = b"\x23\x40\x7e\x5e\x41\x41\x41\x41\x41\x41\x3d\x3d\x6a\x7f\x59\x7e\x6b\x50\x7b\x50\x5a\x4d\x2b\x6d\x4f\x2b\x7d\x34\x25\x2b\x31\x59\x63\x45\x71\x3f\x6d\x4d\x72\x77\x44\x52\x3f\x34\x6e\x73\x56\x72\x23\x40\x23\x40\x26\x64\x52\x5d\x3b\x09\x50\x45\x6d\x6d\x73\x6d\x63\x2b\x61\x6e\x72\x40\x23\x40\x26\x6e\x2d\x6d\x56\x63\x4a\x38\x51\x38\x4a\x62\x40\x23\x40\x26\x42\x42\x42\x42\x42\x42\x3d\x3d\x5e\x23\x7e\x40";

    const EXPECTED_PLAINTEXT: &[u8] =
        b"Set s = CreateObject(\"WScript.Shell\")\r\ns.Run \"calc.exe\"\r\neval(\"1+1\")\r\n";

    #[test]
    fn decodes_real_published_vector() {
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Screnc, &REAL_VECTOR, &mut budget).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "screnc-decoded");
        assert_eq!(
            entries[0].data,
            EXPECTED_PLAINTEXT,
            "decoded plaintext mismatch: {:?}",
            String::from_utf8_lossy(&entries[0].data)
        );
        // Spot-check the malware-relevant substrings survive intact.
        assert!(entries[0].data.windows(13).any(|w| w == b"CreateObject("));
    }

    /// The blobs of a text are found whatever the windows it is fed in, and
    /// only those that are whole, with a header, and that decode within the
    /// cap.
    #[test]
    fn blobs_are_found_as_a_text_goes_by_in_windows() {
        let mut page = b"<script>#@~^ junk #@~^QQ+/9z=x #@~^#@~^ ".to_vec();
        page.extend_from_slice(REAL_VECTOR);
        page.extend_from_slice(b" in the middle ");
        page.extend_from_slice(REAL_VECTOR);
        page.extend_from_slice(b" #@~^AAAAAA==truncated");
        let found = |cap: u64, size: usize| {
            let mut scan = BlobScan::new(cap);
            let mut got = Vec::new();
            for w in <[u8]>::chunks(&page, size) {
                scan.feed(w, &mut |script| {
                    got.push(script);
                    true
                });
            }
            got
        };
        for size in (1..40).chain([64, 4096]) {
            let got = found(1 << 20, size);
            assert_eq!(got.len(), 2, "windows of {size}");
            assert!(got.iter().all(|g| g == EXPECTED_PLAINTEXT), "{size}");
        }
        // A cap under the script's length: no blob can decode to it.
        assert!(found(EXPECTED_PLAINTEXT.len() as u64 - 1, 7).is_empty());
        assert_eq!(found(EXPECTED_PLAINTEXT.len() as u64, 7).len(), 2);
        // The caller can stop the search.
        let mut scan = BlobScan::new(1 << 20);
        let mut n = 0;
        scan.feed(&page, &mut |_| {
            n += 1;
            false
        });
        assert_eq!(n, 1);
    }

    /// The marker counts at the start, or anywhere with a blob's header.
    #[test]
    fn the_marker_counts_at_the_start_or_with_its_header() {
        assert!(looks_like_screnc(REAL_VECTOR));
        assert!(looks_like_screnc(b"#@~^stuff"));
        assert!(looks_like_screnc(b"<script>#@~^AAAAAA==x</script>"));
        // A stray marker before a blob does not hide it.
        assert!(looks_like_screnc(b"junk #@~^ then #@~^QQ+/9z==x"));
        assert!(!looks_like_screnc(b"junk#@~^stuff"));
        assert!(!looks_like_screnc(b"junk#@~^AAAAA-==x"));
        assert!(!looks_like_screnc(b"junk#@~^AAAAAA="));
        assert!(!looks_like_screnc(b"MsgBox \"hello, world\"\r\n"));
        assert!(!looks_like_screnc(b""));
    }

    #[test]
    fn truncated_blob_does_not_panic() {
        // Marker + partial header/body but no `^#~@` terminator.
        let blob = b"#@~^AAAAAA==\x6a\x7f\x59\x7e\x6b\x50";
        assert!(looks_like_screnc(blob));
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Screnc, blob, &mut budget).unwrap();
        assert!(entries.is_empty());
    }

    /// A blob whose terminator is not there ends at the length in its header,
    /// at the next blob or at the end of the file, for both readers.
    #[test]
    fn a_blob_without_its_terminator_is_read_to_its_length() {
        let body = &REAL_VECTOR[BLOB_HEAD..REAL_VECTOR.len() - FOOTER_LEN - TERMINATOR.len()];
        assert_eq!(body_length(b"#@~^TAAAAA=="), body.len());
        assert_eq!(body_length(b"#@~^TAABAA=="), body.len() + 65536);
        let blob = |length: &[u8], body: &[u8]| [MARKER, length, b"==", body].concat();
        let whole = blob(b"TAAAAA", body);
        let cases = [
            ([&whole[..], b"BBBBBB==^#~x more"].concat(), 1),
            // The length is more than there is.
            (blob(b"TAABAA", body), 1),
            // The terminator after the first is the second's.
            ([&whole[..], REAL_VECTOR].concat(), 2),
            ([&whole[..], b"\n", &whole].concat(), 2),
            // A length of nothing.
            (blob(b"AAAAAA", body), 0),
        ];
        for (file, count) in cases {
            let mut budget = Budget::new(Limits::default());
            let entries = extract(Format::Screnc, &file, &mut budget).unwrap();
            let read: Vec<_> = entries.into_iter().map(|e| e.data).collect();
            assert_eq!(read, vec![EXPECTED_PLAINTEXT; count], "{count}");
            // The last cap is that of the plaintext: the text after the blob
            // is more than it leaves room for.
            let file = [&file[..], &b" ".repeat(count.min(1) * 400)].concat();
            for (cap, size) in [(1 << 20, 5), (1 << 20, 4096), (body.len() as u64, 7)] {
                let mut scan = crate::payload_scan::ScriptScan::new(cap, 10);
                for w in <[u8]>::chunks(&file, size) {
                    scan.feed(w);
                }
                let (got, capped) = scan.finish();
                if file.starts_with(b"#@~^TAABAA==") {
                    // What its length covers is more than the text has or the
                    // cap allows.
                    assert_eq!(capped, cap < 1 << 20);
                } else {
                    assert_eq!(got, vec![EXPECTED_PLAINTEXT; count], "{count} {size}");
                    assert!(!capped);
                }
            }
        }
    }

    /// The time follows the size of the file, not its markers times its size.
    #[test]
    fn many_blobs_without_a_terminator_are_read_once() {
        let blob = b"#@~^AAAAAA==".repeat(500_000);
        let mut budget = Budget::new(Limits::default());
        let started = std::time::Instant::now();
        let entries = extract(Format::Screnc, &blob, &mut budget).unwrap();
        assert!(entries.is_empty());
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn marker_only_does_not_panic() {
        let blob = b"#@~^";
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Screnc, blob, &mut budget).unwrap();
        assert!(entries.is_empty());
    }
}
