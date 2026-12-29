//! The searches for the payloads a text carries encoded, as the text goes by
//! in windows: [`Base64Scan`] (an executable or an archive in a base64 run),
//! [`MarkupScan`] (the `data:` URIs and element bodies of a page) and
//! [`ScriptScan`] (an encoded script). One
//! implementation serves an object held in memory (fed whole), a source read
//! in windows ([`crate::base64_payloads_capped`]) and the one read of an
//! object read through a cache, whose other searches are fed the same
//! windows. What is returned does not depend on where the windows end.

use base64::Engine;
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};

fn is_b64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'/'
}

/// The first 8 characters of a run are enough for the magic of anything a
/// search wants.
const HEAD: usize = 8;

/// The value of each character of the base64 alphabet, `0xff` for the others.
const SEXTET: [u8; 256] = {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut table = [0xff; 256];
    let mut i = 0;
    while i < alphabet.len() {
        table[alphabet[i] as usize] = i as u8;
        i += 1;
    }
    table
};

/// Decodes the first [`HEAD`] characters of a run: two whole groups, so the
/// base64 crate's decoder would give the same bytes. It runs for the start of
/// every run of [`HEAD`] characters in a text, hence a table, not that decoder.
fn head_bytes(head: &[u8; HEAD]) -> Option<[u8; 6]> {
    let v = head.map(|c| SEXTET[c as usize]);
    // A character of the alphabet is below 64, any other is `0xff`.
    if v.iter().fold(0, |any, &s| any | s) >= 64 {
        return None;
    }
    Some([
        v[0] << 2 | v[1] >> 4,
        v[1] << 4 | v[2] >> 2,
        v[2] << 6 | v[3],
        v[4] << 2 | v[5] >> 4,
        v[5] << 4 | v[6] >> 2,
        v[6] << 6 | v[7],
    ])
}

/// What a run holds while it grows: its first characters, then its characters
/// when its start says it may be a payload, up to the size past which it is
/// not decoded.
struct Run {
    /// Base64 characters so far.
    n: usize,
    head: [u8; HEAD],
    /// The start passed the search's gate: the run is kept.
    gate: bool,
    /// Past the size a payload may have: the run is no longer kept.
    big: bool,
    /// The run is the start of a script's `atob("...")` string.
    atob: bool,
    /// The characters at [`DISC_AT`], held apart so that a run too large to
    /// keep can still be told from a disc image.
    disc: [u8; HEAD],
    /// The run's base64 characters, while it is kept.
    kept: Vec<u8>,
}

impl Run {
    fn new() -> Self {
        Run {
            n: 0,
            head: [0; HEAD],
            gate: false,
            big: false,
            atob: false,
            disc: [0; HEAD],
            kept: Vec::new(),
        }
    }

    /// Add a base64 character. `passes` says whether the first [`HEAD`] let
    /// the run on; `most` is the number of characters from which the run is
    /// too large to keep.
    fn push(&mut self, b: u8, passes: impl Fn(&[u8; HEAD]) -> bool, most: usize) {
        if self.n < HEAD {
            self.head[self.n] = b;
            self.n += 1;
            if self.n == HEAD && passes(&self.head) {
                self.gate = true;
                self.kept.extend_from_slice(&self.head);
            }
            return;
        }
        if let Some(c) = self
            .n
            .checked_sub(DISC_AT)
            .and_then(|i| self.disc.get_mut(i))
        {
            *c = b;
        }
        self.n += 1;
        if self.gate && !self.big {
            self.kept.push(b);
            if self.n >= most {
                self.big = true;
                self.kept = Vec::new();
            }
        }
    }
}

/// The base64 runs of a text that decode to an executable or an archive
/// ([`crate::base64_payloads_capped`] is its answer over a source). A run is
/// base64 characters with white space between them (a wrapped blob), and at
/// least 1400 of them, or any number at the start of an `atob("...")` string.
pub struct Base64Scan {
    cap: u64,
    most: usize,
    tries: usize,
    /// Characters from which a run is too large for `cap`.
    too_big: usize,
    out: Vec<Vec<u8>>,
    capped: bool,
    attempts: usize,
    run: Option<Run>,
    stopped: bool,
    /// The last 16 bytes before the current window, the newest lowest.
    tail: u128,
}

impl Base64Scan {
    /// A decoded payload may have `cap` bytes; at most `most` are returned,
    /// from at most `tries` decodes.
    pub fn new(cap: u64, most: u64, tries: u64) -> Self {
        let count = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
        // A run of `n` characters decodes to `n / 4 * 3` bytes or more.
        let too_big = (cap / 3).saturating_add(1).saturating_mul(4);
        Base64Scan {
            cap,
            most: count(most),
            tries: count(tries),
            too_big: count(too_big),
            out: Vec::new(),
            capped: false,
            attempts: 0,
            run: None,
            stopped: false,
            tail: 0,
        }
    }

    /// Shortest run worth a trial decode: a base64 PE decodes to at least a
    /// kilobyte.
    const MIN_RUN: usize = 1400;

    /// Whether the search has all it can use: more of the text changes
    /// nothing.
    pub fn done(&self) -> bool {
        self.stopped
    }

    /// The next bytes of the text.
    pub fn feed(&mut self, w: &[u8]) {
        let mut i = 0;
        while i < w.len() && !self.stopped {
            let run = match &mut self.run {
                Some(run) => run,
                None => {
                    let Some(p) = w[i..].iter().position(|&b| is_b64(b)) else {
                        break;
                    };
                    i += p;
                    let mut run = Run::new();
                    run.atob = after_atob(w, i, self.tail);
                    self.run.insert(run)
                }
            };
            let mut ended = false;
            while i < w.len() {
                let b = w[i];
                if is_b64(b) {
                    run.push(b, gate, self.too_big);
                } else if !matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                    ended = true;
                    break;
                }
                i += 1;
            }
            if ended {
                self.end_run();
                // The byte that ended the run starts nothing.
                i += 1;
            }
        }
        for &b in &w[w.len().saturating_sub(16)..] {
            self.tail = self.tail << 8 | u128::from(b);
        }
    }

    /// The runs found and whether the search left a run out for a limit: one
    /// behind the limits on payloads and trials, or one larger than `cap`.
    pub fn finish(mut self) -> (Vec<Vec<u8>>, bool) {
        if !self.stopped {
            self.end_run();
        }
        (self.out, self.capped)
    }

    fn end_run(&mut self) {
        let Some(run) = self.run.take() else {
            return;
        };
        if (run.n < Self::MIN_RUN && !run.atob) || !run.gate {
            return;
        }
        // A run of `A` starts like an image of a disc, and like much else that
        // is not: its descriptor is looked at before it counts as a payload.
        if run.head == [b'A'; HEAD] && !is_disc_descriptor(&run.disc) {
            return;
        }
        // Another run worth decoding, with the limits already reached: the
        // rest of the text is not read.
        if self.out.len() >= self.most || self.attempts >= self.tries {
            self.capped = true;
            self.stopped = true;
            return;
        }
        self.attempts += 1;
        if run.big {
            self.capped = true;
            return;
        }
        // The run stops before any `=`, so a padded payload ends in a partial
        // group of 2 or 3 characters holding its last 1 or 2 bytes; a single
        // leftover character encodes no whole byte and is dropped.
        let mut chars = run.kept;
        if chars.len() % 4 == 1 {
            chars.pop();
        }
        let engine = base64::engine::general_purpose::STANDARD_NO_PAD;
        if let Ok(dec) = engine.decode(&chars)
            && (crate::is_executable_payload(&dec) || crate::is_archive_payload(&dec))
        {
            if dec.len() as u64 <= self.cap {
                self.out.push(dec);
            } else {
                self.capped = true;
            }
        }
    }
}

/// Whether the byte at `w[at]` is the first of a string handed to `atob`: a
/// quote, `(` and the name before it, white space between them. `tail` is the
/// bytes before `w`.
fn after_atob(w: &[u8], at: usize, tail: u128) -> bool {
    let mut before = (1..=16).map(|back: usize| match at.checked_sub(back) {
        Some(i) => w[i],
        None => (tail >> (8 * (back - at - 1))) as u8,
    });
    if !matches!(before.next(), Some(b'"' | b'\'' | b'`')) {
        return false;
    }
    let mut before = before.skip_while(u8::is_ascii_whitespace);
    before.next() == Some(b'(')
        && before
            .skip_while(u8::is_ascii_whitespace)
            .take(4)
            .eq(*b"bota")
}

/// The character of a run where byte 32769 of what it encodes starts, a whole
/// group of 4: where a disc image has its descriptor's name.
const DISC_AT: usize = 43692;

/// Whether the characters of a run at [`DISC_AT`] are those of an ISO 9660 or
/// UDF descriptor.
fn is_disc_descriptor(chars: &[u8; HEAD]) -> bool {
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(chars)
        .is_ok_and(|d| d.starts_with(b"CD001") || d.starts_with(b"BEA01"))
}

/// Whether the start of a run is that of an executable or an archive.
fn gate(head: &[u8; HEAD]) -> bool {
    head_bytes(head)
        .is_some_and(|p| crate::starts_executable_magic(&p) || crate::starts_archive_magic(&p))
}

/// The payloads a page carries encoded
/// ([`crate::markup_embedded_payloads_capped`] is its answer over a source):
/// - a base64 `data:` URI, or any run after `;base64,`, whatever it decodes
///   to: it declares itself;
/// - a percent-encoded `data:` URI with at least one `%XX` (without one, its
///   bytes are in the page as they are);
/// - an element body of at least 64 base64 characters that decodes to an
///   image, an executable, an OLE file or an archive.
///
/// The same bytes found twice are given once.
pub struct MarkupScan {
    most: usize,
    out: Vec<Vec<u8>>,
    /// Where each of `out` is, by a hash of its bytes.
    seen: HashMap<u64, Vec<usize>>,
    hasher: RandomState,
    stopped: bool,
    finder: Finder,
}

/// The searches of a [`MarkupScan`], which hand over what they decode with
/// where in the page it ended.
struct Finder {
    cap: u64,
    /// From this many characters a run is longer than a payload may be.
    most_chars: usize,
    capped: bool,
    /// The last 8 bytes seen before the current window, the newest lowest.
    tail: u64,
    /// Bytes of the page before the current window.
    pos: u64,
    element: Element,
    base64_mark: Mark,
    base64: Option<Base64Uri>,
    percent: Percent,
    found: Vec<(u64, Vec<u8>)>,
}

/// An element body.
enum Element {
    Outside,
    /// In a run that may be a payload (`Some`) or is not looked at (`None`).
    Run(Option<Run>),
    /// After a run kept: the `=` of its padding, up to two, so that a
    /// well-formed body decodes whole.
    Padding(Run, usize),
}

/// How much of `;base64,` has been read: spaces may stand after the `;` and
/// before the `,`, and the letters are in either case.
#[derive(Clone, Copy, Default)]
struct Mark(u8);

impl Mark {
    const WORD: &[u8; 6] = b"base64";

    /// Whether `c` ends the mark.
    fn step(&mut self, c: u8) -> bool {
        let at = usize::from(self.0);
        self.0 = match c {
            b';' => 1,
            b' ' if at == 1 || at == 7 => self.0,
            b',' if at == 7 => {
                self.0 = 0;
                return true;
            }
            _ if (1..7).contains(&at) && c.to_ascii_lowercase() == Self::WORD[at - 1] => self.0 + 1,
            _ => 0,
        };
        false
    }
}

/// A `%XX` being read.
#[derive(Clone, Copy, Default)]
struct Escape(Option<(u8, Option<u8>)>);

/// What an escape makes of a byte.
enum Unescaped {
    /// Part of an escape.
    Held,
    Byte(u8),
    /// The escape was none: what it held, then the byte to be read again.
    Broken(Vec<u8>),
}

impl Escape {
    fn step(&mut self, c: u8) -> Unescaped {
        match self.0 {
            None if c == b'%' => {
                self.0 = Some((b'%', None));
                Unescaped::Held
            }
            None => Unescaped::Byte(c),
            Some((_, high)) => {
                let Some(v) = (c as char).to_digit(16) else {
                    return Unescaped::Broken(self.flush());
                };
                match high {
                    None => {
                        self.0 = Some((b'%', Some(c)));
                        Unescaped::Held
                    }
                    Some(h) => {
                        self.0 = None;
                        let h = (h as char).to_digit(16).unwrap_or(0);
                        Unescaped::Byte((h * 16 + v) as u8)
                    }
                }
            }
        }
    }

    /// The bytes of an escape that was never finished.
    fn flush(&mut self) -> Vec<u8> {
        match self.0.take() {
            None => Vec::new(),
            Some((percent, None)) => vec![percent],
            Some((percent, Some(high))) => vec![percent, high],
        }
    }
}

/// The base64 after a `;base64,`: the characters of the alphabet, its padding
/// and white space between them, any of them percent-encoded.
#[derive(Default)]
struct Base64Uri {
    chars: Vec<u8>,
    pad: usize,
    escape: Escape,
    big: bool,
}

impl Base64Uri {
    /// Whether `c` goes on with the run.
    fn push(&mut self, c: u8, most: usize) -> bool {
        let c = match self.escape.step(c) {
            Unescaped::Held => return true,
            Unescaped::Byte(c) => c,
            Unescaped::Broken(_) => return false,
        };
        match c {
            _ if is_b64(c) && self.pad == 0 => {
                if !self.big {
                    self.chars.push(c);
                    if self.chars.len() >= most {
                        self.big = true;
                        self.chars = Vec::new();
                    }
                }
                true
            }
            b'=' if self.pad < 2 => {
                self.pad += 1;
                true
            }
            b' ' | b'\t' | b'\r' | b'\n' | 0x0c => true,
            _ => false,
        }
    }
}

/// Where a percent-encoded `data:` URI has been read to.
enum Percent {
    Seek,
    /// Between `data:` and its `,`.
    Header {
        /// What ends the URI, by what stands before `data:`.
        end: UriEnd,
        base64: Mark,
        /// A `;` came, after a media type with a `/` or after nothing.
        params: bool,
        /// The media type has a `/`.
        typed: bool,
        empty: bool,
    },
    Body {
        end: UriEnd,
        bytes: Vec<u8>,
        escape: Escape,
        escaped: bool,
        big: bool,
    },
}

/// What ends a URI that is not base64.
#[derive(Clone, Copy)]
enum UriEnd {
    /// The quote that opened it.
    Quote(u8),
    /// Unquoted: white space, a quote, a bracket or a parenthesis.
    Bare,
}

impl UriEnd {
    fn after(c: u8) -> Self {
        match c {
            b'"' | b'\'' => UriEnd::Quote(c),
            _ => UriEnd::Bare,
        }
    }

    fn ends(self, c: u8) -> bool {
        match self {
            UriEnd::Quote(q) => c == q,
            UriEnd::Bare => matches!(
                c,
                b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b'<' | b'>' | b')'
            ),
        }
    }
}

impl MarkupScan {
    /// A decoded payload may have `cap` bytes; at most `most` are returned.
    pub fn new(cap: u64, most: u64) -> Self {
        let most_chars = cap.saturating_mul(2).saturating_add(1);
        MarkupScan {
            most: usize::try_from(most).unwrap_or(usize::MAX),
            out: Vec::new(),
            seen: HashMap::new(),
            hasher: RandomState::new(),
            stopped: false,
            finder: Finder {
                cap,
                most_chars: usize::try_from(most_chars).unwrap_or(usize::MAX),
                capped: false,
                tail: 0,
                pos: 0,
                element: Element::Outside,
                base64_mark: Mark::default(),
                base64: None,
                percent: Percent::Seek,
                found: Vec::new(),
            },
        }
    }

    /// Whether the search has all it can use: more of the page changes
    /// nothing.
    pub fn done(&self) -> bool {
        self.stopped
    }

    /// The next bytes of the page.
    pub fn feed(&mut self, w: &[u8]) {
        if self.stopped {
            return;
        }
        let f = &mut self.finder;
        f.element(w);
        f.base64(w);
        f.percent(w);
        for &b in &w[w.len().saturating_sub(8)..] {
            f.tail = f.tail << 8 | u64::from(b);
        }
        f.pos += w.len() as u64;
        self.take();
    }

    /// Keep what the searches handed over, in the order it ended in the page.
    fn take(&mut self) {
        let mut found = std::mem::take(&mut self.finder.found);
        found.sort_by_key(|f| f.0);
        for (_, payload) in found {
            let hash = self.hasher.hash_one(&payload);
            let same = self.seen.entry(hash).or_default();
            if same.iter().any(|&i| self.out[i] == payload) {
                continue;
            }
            // Another payload, with the number returned already at its limit:
            // the rest of the page is not read.
            if self.out.len() >= self.most {
                self.finder.capped = true;
                self.stopped = true;
                return;
            }
            same.push(self.out.len());
            self.out.push(payload);
        }
    }

    /// The payloads found and whether the search left one out for a limit:
    /// one behind the limit on assets, or one larger than `cap`.
    pub fn finish(mut self) -> (Vec<Vec<u8>>, bool) {
        if !self.stopped {
            self.finder.finish();
            self.take();
        }
        (self.out, self.finder.capped)
    }
}

impl Finder {
    /// Shortest element body worth decoding; below it cannot be an asset.
    const MIN_RUN: usize = 64;

    /// The byte `back` before `w[at]`, 1 to 8 of them: 0 before the start.
    fn before(&self, w: &[u8], at: usize, back: usize) -> u8 {
        match at.checked_sub(back) {
            Some(i) => w[i],
            None => (self.tail >> (8 * (back - at - 1))) as u8,
        }
    }

    fn element(&mut self, w: &[u8]) {
        let mut i = 0;
        while i < w.len() {
            match &mut self.element {
                Element::Outside => {
                    let Some(p) = w[i..].iter().position(|&b| is_b64(b)) else {
                        break;
                    };
                    i += p;
                    let kept = self.before(w, i, 1) == b'>';
                    self.element = Element::Run(kept.then(Run::new));
                }
                Element::Run(run) => {
                    while i < w.len() && is_b64(w[i]) {
                        if let Some(run) = run {
                            run.push(w[i], gate_asset, self.most_chars);
                        }
                        i += 1;
                    }
                    if i < w.len() {
                        self.end_element_run();
                    }
                }
                Element::Padding(_, pad) => {
                    let complete = if w[i] == b'=' && *pad < 2 {
                        *pad += 1;
                        i += 1;
                        *pad == 2
                    } else {
                        true
                    };
                    if complete {
                        self.end_element(self.pos + i as u64);
                    }
                }
            }
        }
    }

    /// An element body run ended at a byte that is not base64.
    fn end_element_run(&mut self) {
        let Element::Run(run) = std::mem::replace(&mut self.element, Element::Outside) else {
            return;
        };
        if let Some(run) = run.filter(|r| r.n >= Self::MIN_RUN && r.gate) {
            self.element = Element::Padding(run, 0);
        }
    }

    /// The run and its padding are complete, at `end` of the page.
    fn end_element(&mut self, end: u64) {
        let Element::Padding(run, pad) = std::mem::replace(&mut self.element, Element::Outside)
        else {
            return;
        };
        if (run.n + pad) as u64 > self.cap.saturating_mul(2) {
            self.capped = true;
            return;
        }
        if let Some(dec) = decode_base64(run.kept, pad)
            && (!crate::starts_archive_magic(&dec) || crate::is_archive_payload(&dec))
        {
            self.keep(end, dec);
        }
    }

    fn keep(&mut self, end: u64, payload: Vec<u8>) {
        if payload.len() as u64 > self.cap {
            self.capped = true;
        } else if !payload.is_empty() {
            self.found.push((end, payload));
        }
    }

    fn base64(&mut self, w: &[u8]) {
        let mut i = 0;
        while i < w.len() {
            if let Some(uri) = &mut self.base64 {
                while i < w.len() && uri.push(w[i], self.most_chars) {
                    i += 1;
                }
                if i == w.len() {
                    break;
                }
                self.end_base64(self.pos + i as u64);
            }
            if self.base64_mark.0 == 0 {
                let Some(p) = memchr::memchr(b';', &w[i..]) else {
                    break;
                };
                i += p;
            }
            if self.base64_mark.step(w[i]) {
                self.base64 = Some(Base64Uri::default());
            }
            i += 1;
        }
    }

    fn end_base64(&mut self, end: u64) {
        let Some(uri) = self.base64.take() else {
            return;
        };
        if uri.big {
            self.capped = true;
        } else if let Some(dec) = decode_base64(uri.chars, uri.pad) {
            self.keep(end, dec);
        }
    }

    fn percent(&mut self, w: &[u8]) {
        let mut i = 0;
        while i < w.len() {
            let c = w[i];
            match &mut self.percent {
                Percent::Seek => {
                    let Some(p) = memchr::memchr(b':', &w[i..]) else {
                        break;
                    };
                    i += p;
                    let data = (1..=4).rev().map(|back| self.before(w, i, back));
                    if data.map(|b| b.to_ascii_lowercase()).eq(*b"data") {
                        self.percent = Percent::Header {
                            end: UriEnd::after(self.before(w, i, 5)),
                            base64: Mark::default(),
                            params: false,
                            typed: false,
                            empty: true,
                        };
                    }
                    i += 1;
                }
                Percent::Header {
                    end,
                    base64,
                    params,
                    typed,
                    empty,
                } => {
                    let is_base64 = base64.step(c);
                    match c {
                        b',' if !is_base64 && (*empty || *typed || *params) => {
                            self.percent = Percent::Body {
                                end: *end,
                                bytes: Vec::new(),
                                escape: Escape::default(),
                                escaped: false,
                                big: false,
                            };
                        }
                        b',' | b'<' | b'>' | b'"' | b'\'' => self.percent = Percent::Seek,
                        // Nothing before the first `;`, or a media type.
                        b';' if *empty || *typed => *params = true,
                        b';' if !*params => self.percent = Percent::Seek,
                        b'/' if !*params => (*typed, *empty) = (true, false),
                        b' ' => {}
                        _ => *empty = false,
                    }
                    i += 1;
                }
                Percent::Body {
                    end,
                    bytes,
                    escape,
                    escaped,
                    big,
                } => {
                    if end.ends(c) {
                        self.end_percent(self.pos + i as u64);
                    } else {
                        let in_escape = escape.0.is_some();
                        match escape.step(c) {
                            Unescaped::Held => {}
                            Unescaped::Byte(b) => {
                                *escaped |= in_escape;
                                bytes.push(b);
                            }
                            Unescaped::Broken(held) => {
                                bytes.extend_from_slice(&held);
                                continue;
                            }
                        }
                        if bytes.len() as u64 > self.cap {
                            *big = true;
                            bytes.clear();
                        }
                    }
                    i += 1;
                }
            }
        }
    }

    fn end_percent(&mut self, end: u64) {
        let Percent::Body {
            mut bytes,
            mut escape,
            escaped,
            big,
            ..
        } = std::mem::replace(&mut self.percent, Percent::Seek)
        else {
            return;
        };
        if !escaped {
            return;
        }
        if big {
            self.capped = true;
            return;
        }
        bytes.extend(escape.flush());
        self.keep(end, bytes);
    }

    /// The page ended: what was still being read ends there.
    fn finish(&mut self) {
        let end = self.pos;
        self.end_element_run();
        self.end_element(end);
        self.end_base64(end);
        self.end_percent(end);
    }
}

/// `chars`, base64 characters, and `pad` of padding, decoded. Unpadded or
/// damaged, the characters before any `=`, less a single leftover one, which
/// encodes no whole byte.
fn decode_base64(mut chars: Vec<u8>, pad: usize) -> Option<Vec<u8>> {
    let bare = chars.len();
    chars.resize(bare + pad, b'=');
    let engine = base64::engine::general_purpose::STANDARD;
    let plain = base64::engine::general_purpose::STANDARD_NO_PAD;
    engine
        .decode(&chars)
        .or_else(|_| plain.decode(&chars[..bare - usize::from(bare % 4 == 1)]))
        .ok()
}

/// Whether the start of a run is that of an asset or an archive.
fn gate_asset(head: &[u8; HEAD]) -> bool {
    head_bytes(head)
        .is_some_and(|p| crate::starts_asset_magic(&p) || crate::starts_archive_magic(&p))
}

/// The encoded scripts (`#@~^ ... ^#~@`) of a text that decode to a script,
/// in any text and wherever they lie
/// ([`crate::script_blobs_capped`] is its answer over a source). Without the
/// `screnc` feature it finds nothing.
pub struct ScriptScan {
    most: usize,
    out: Vec<Vec<u8>>,
    capped: bool,
    stopped: bool,
    #[cfg(feature = "screnc")]
    blobs: crate::formats::BlobScan,
}

impl ScriptScan {
    /// A decoded script may have `cap` bytes; at most `most` are returned.
    #[cfg_attr(not(feature = "screnc"), allow(unused_variables))]
    pub fn new(cap: u64, most: u64) -> Self {
        ScriptScan {
            most: usize::try_from(most).unwrap_or(usize::MAX),
            out: Vec::new(),
            capped: false,
            stopped: false,
            #[cfg(feature = "screnc")]
            blobs: crate::formats::BlobScan::new(cap),
        }
    }

    /// Whether the search has all it can use: more of the text changes
    /// nothing.
    pub fn done(&self) -> bool {
        self.stopped || cfg!(not(feature = "screnc"))
    }

    /// The next bytes of the text.
    #[cfg_attr(not(feature = "screnc"), allow(unused_variables))]
    pub fn feed(&mut self, w: &[u8]) {
        #[cfg(feature = "screnc")]
        self.search(Some(w));
    }

    /// Read the next window of the text, or its end (`None`).
    #[cfg(feature = "screnc")]
    fn search(&mut self, w: Option<&[u8]>) {
        if self.stopped {
            return;
        }
        let Self {
            blobs,
            out,
            most,
            capped,
            stopped,
            ..
        } = self;
        let mut found = |script| {
            // Another script worth decoding, with the number returned already
            // at its limit: the rest of the text is not read.
            if out.len() >= *most {
                *capped = true;
                *stopped = true;
                return false;
            }
            out.push(script);
            true
        };
        match w {
            Some(w) => blobs.feed(w, &mut found),
            None => blobs.finish(&mut found),
        }
    }

    /// The scripts found and whether the search left a script out for a limit:
    /// one behind the limit on scripts, or one larger than `cap`.
    #[cfg_attr(not(feature = "screnc"), allow(unused_mut))]
    pub fn finish(mut self) -> (Vec<Vec<u8>>, bool) {
        #[cfg(feature = "screnc")]
        self.search(None);
        #[cfg(feature = "screnc")]
        let capped = self.capped || self.blobs.skipped();
        #[cfg(not(feature = "screnc"))]
        let capped = self.capped;
        (self.out, capped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::{Bytes, Indexed};

    /// The search for runs as it was written over an object by index, which
    /// the push machine above must answer as.
    mod before {
        use super::*;

        pub fn base64(
            data: &mut Indexed,
            cap: u64,
            most: usize,
            tries: usize,
        ) -> (Vec<Vec<u8>>, bool) {
            let is_ws = |b: u8| matches!(b, b' ' | b'\t' | b'\r' | b'\n');
            let engine = base64::engine::general_purpose::STANDARD_NO_PAD;
            let mut out = Vec::new();
            let mut capped = false;
            let mut attempts = 0;
            let n = data.len();
            let mut i = 0;
            while i < n {
                if !is_b64(data.at(i)) {
                    i += 1;
                    continue;
                }
                let start = i;
                let mut nb64 = 0usize;
                let mut head = [0u8; 8];
                let mut j = i;
                while j < n {
                    let b = data.at(j);
                    if is_b64(b) {
                        if nb64 < 8 {
                            head[nb64] = b;
                        }
                        nb64 += 1;
                        j += 1;
                    } else if is_ws(b) {
                        j += 1;
                    } else {
                        break;
                    }
                }
                i = j.max(start + 1);
                if nb64 < 1400 {
                    continue;
                }
                match engine.decode(head) {
                    Ok(prefix)
                        if crate::starts_executable_magic(&prefix)
                            || crate::starts_archive_magic(&prefix) => {}
                    _ => continue,
                }
                if out.len() >= most || attempts >= tries {
                    capped = true;
                    break;
                }
                attempts += 1;
                if (nb64 / 4 * 3) as u64 > cap {
                    capped = true;
                    continue;
                }
                let mut run: Vec<u8> = data
                    .range(start, j)
                    .iter()
                    .copied()
                    .filter(|&b| is_b64(b))
                    .collect();
                if run.len() % 4 == 1 {
                    run.pop();
                }
                if let Ok(dec) = engine.decode(&run)
                    && (crate::is_executable_payload(&dec) || crate::is_archive_payload(&dec))
                {
                    if dec.len() as u64 <= cap {
                        out.push(dec);
                    } else {
                        capped = true;
                    }
                }
            }
            (out, capped)
        }
    }

    fn b64(d: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(d)
    }

    /// The head of a run decodes as the base64 crate decodes it, with each
    /// character of the alphabet in each place, and a character outside the
    /// alphabet is not a head.
    #[test]
    fn a_head_decodes_as_the_base64_crate_does() {
        let alphabet: Vec<u8> = (b'A'..=b'Z')
            .chain(b'a'..=b'z')
            .chain(b'0'..=b'9')
            .chain(*b"+/")
            .collect();
        let engine = base64::engine::general_purpose::STANDARD_NO_PAD;
        for at in 0..HEAD {
            for (k, &c) in alphabet.iter().enumerate() {
                let mut head = [0u8; HEAD];
                for (i, h) in head.iter_mut().enumerate() {
                    *h = alphabet[(k * 7 + i * 13) % alphabet.len()];
                }
                head[at] = c;
                let want = engine.decode(head).unwrap();
                assert_eq!(head_bytes(&head).as_ref().map(|b| &b[..]), Some(&want[..]));
            }
        }
        let mut bad = *b"AAAAAAAA";
        bad[3] = b'-';
        assert_eq!(head_bytes(&bad), None);
    }

    fn png(marker: &[u8]) -> Vec<u8> {
        let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
        v.extend_from_slice(marker);
        v.extend_from_slice(&[0x5au8; 200]);
        v
    }

    fn pe(marker: u8, len: usize) -> Vec<u8> {
        let mut v = vec![0u8; len];
        v[..2].copy_from_slice(b"MZ");
        v[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        v[0x80..0x84].copy_from_slice(b"PE\0\0");
        v[0x100] = marker;
        v
    }

    fn wrapped(s: &str, width: usize) -> String {
        s.as_bytes()
            .chunks(width)
            .map(|l| std::str::from_utf8(l).unwrap())
            .collect::<Vec<_>>()
            .join("\r\n  ")
    }

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 >> 11
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    /// A document of pieces that carry a payload in one of the ways the
    /// searches know, or nearly do.
    fn document(rng: &mut Rng) -> Vec<u8> {
        let mut doc = Vec::new();
        for _ in 0..2 + rng.below(8) {
            let marker = vec![b'm'; rng.below(4)];
            let piece = match rng.below(14) {
                0 => "lorem ipsum dolor sit amet, consectetur adipiscing\n".to_string(),
                1 => format!("<img src=\"data:image/png;base64,{}\">", b64(&png(&marker))),
                2 => format!("<w:binData>{}</w:binData>", b64(&png(&marker))),
                3 => format!(
                    "$b = \"{}\";\n",
                    wrapped(&b64(&pe(1, 1200 + rng.below(40))), 76)
                ),
                4 => format!("x={}=\n", b64(&pe(2, 1500))),
                5 => format!("plain {} text", b64(&png(&marker))),
                6 => format!("<p>{}</p>", "A".repeat(70 + rng.below(1500))),
                7 => format!(
                    "<i src=\"data:image/png;base64,{}\">",
                    base64::engine::general_purpose::STANDARD_NO_PAD.encode(png(&marker))
                ),
                8 => {
                    let mut z = b"7z\xBC\xAF\x27\x1C".to_vec();
                    z.extend_from_slice(&[7u8; 1200]);
                    format!(">{}<", b64(&z))
                }
                9 => format!("v={};w={}", b64(&pe(3, 6000)), b64(&pe(4, 1300))),
                10 => ";base64,>,;base64,====>\n".to_string(),
                11 => format!(
                    "<a href=\"data:text/html,%3Cp%3E{}%41 %zz %4\">data:,%{}</a>",
                    "x".repeat(rng.below(40)),
                    rng.below(100)
                ),
                12 => format!(
                    "url(data:font/woff2 ; BASE64 ,{}%3D%0A) data: {{a:1}},",
                    wrapped(&b64(&png(&marker)), 9)
                ),
                _ => {
                    let mut bytes: Vec<u8> =
                        (0..rng.below(200)).map(|_| rng.next() as u8).collect();
                    bytes.push(b'\n');
                    doc.extend_from_slice(&bytes);
                    continue;
                }
            };
            doc.extend_from_slice(piece.as_bytes());
        }
        doc
    }

    fn base64_in_pieces(
        doc: &[u8],
        at: usize,
        cap: u64,
        most: u64,
        tries: u64,
    ) -> (Vec<Vec<u8>>, bool) {
        let mut scan = Base64Scan::new(cap, most, tries);
        for w in doc.chunks(at) {
            scan.feed(w);
        }
        scan.finish()
    }

    fn markup_in_pieces(doc: &[u8], at: usize, cap: u64, most: u64) -> (Vec<Vec<u8>>, bool) {
        let mut scan = MarkupScan::new(cap, most);
        for w in doc.chunks(at) {
            scan.feed(w);
        }
        scan.finish()
    }

    #[test]
    fn what_is_found_does_not_depend_on_where_the_windows_end() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let mut found = (0, 0);
        for k in 0..40 {
            let doc = document(&mut rng);
            for cap in [u64::MAX, 1 << 20, 6000, 1199, 1200, 300, 64, 3, 0] {
                for (most, tries) in [(100, 100), (0, 100), (1, 100), (2, 1), (100, 0), (100, 2)] {
                    let want_b = before::base64(&mut Indexed(&doc), cap, most, tries);
                    // The page in one window.
                    let want_m = markup_in_pieces(&doc, doc.len().max(1), cap, most as u64);
                    found.0 += want_b.0.len();
                    found.1 += want_m.0.len();
                    for at in [1, 2, 3, 7, 8, 9, 13, 64, 100, 4096, doc.len().max(1)] {
                        let what = format!("doc {k}, windows of {at}, cap {cap}, {most}/{tries}");
                        let got = base64_in_pieces(&doc, at, cap, most as u64, tries as u64);
                        assert_eq!(got, want_b, "base64, {what}");
                        let got = markup_in_pieces(&doc, at, cap, most as u64);
                        assert_eq!(got, want_m, "markup, {what}");
                    }
                }
            }
        }
        // The documents hold payloads of both kinds, whole and cut at a limit.
        assert!(found.0 > 100 && found.1 > 100, "{found:?}");
    }

    /// A run that begins right after the byte or bytes that introduce it,
    /// whichever way they are cut, and padding cut from its run.
    #[test]
    fn an_introducer_and_a_padding_cut_by_a_seam_are_still_seen() {
        let asset = png(b"m");
        for (text, payload) in [
            (
                format!("<img src=\"data:image/png;base64,{}\">", b64(&asset)),
                asset.clone(),
            ),
            (format!("<b>{}</b>", b64(&asset)), asset.clone()),
            (
                format!("<b>{}</b>", b64(&png(b"")[..99])),
                png(b"")[..99].to_vec(),
            ),
            (
                format!(
                    "<a href=\"data:image/png ; base64 ,{}\">",
                    wrapped(&b64(&asset), 30).replace('=', "%3d")
                ),
                asset.clone(),
            ),
            (
                "url('data:text/plain,a%20\"b\"')".to_string(),
                b"a \"b\"".to_vec(),
            ),
        ] {
            let doc = text.as_bytes();
            let want = (vec![payload], false);
            for at in 1..doc.len().min(160) {
                for cut in 0..at {
                    let mut scan = MarkupScan::new(1 << 20, 100);
                    let (a, rest) = doc.split_at(cut);
                    scan.feed(a);
                    for w in rest.chunks(at) {
                        scan.feed(w);
                    }
                    assert_eq!(scan.finish(), want, "windows of {at} after {cut}");
                }
            }
        }
    }

    #[test]
    fn a_search_that_reached_its_limit_wants_no_more() {
        let run = b64(&pe(1, 1300));
        let text = format!("a={run}\nb={run}\n");
        let mut scan = Base64Scan::new(1 << 20, 1, 100);
        assert!(!scan.done());
        scan.feed(text.as_bytes());
        assert!(scan.done());
        let (out, capped) = scan.finish();
        assert_eq!((out.len(), capped), (1, true));
        let page = format!(">{}<>{}<", b64(&png(b"")), b64(&png(b"m")));
        let mut scan = MarkupScan::new(1 << 20, 1);
        scan.feed(page.as_bytes());
        assert!(scan.done());
        assert!(scan.finish().1);
    }

    /// The encoded scripts of a text are the same wherever the windows it is
    /// fed in end, and a search that has all the scripts it may return stops.
    #[cfg(feature = "screnc")]
    #[test]
    fn encoded_scripts_are_found_in_windows_up_to_the_limit() {
        let blob = b"#@~^AAAAAA==xyz BBBBBB==^#~@";
        let text = [&b"plain text "[..], blob, b" more text ", blob, b"\n", blob].concat();
        for size in 1..=text.len() {
            let mut scan = ScriptScan::new(1 << 20, 3);
            for w in text.chunks(size) {
                scan.feed(w);
            }
            assert!(!scan.done(), "windows of {size}");
            let (out, capped) = scan.finish();
            assert_eq!((out.len(), capped), (3, false), "windows of {size}");
        }
        let mut scan = ScriptScan::new(1 << 20, 2);
        scan.feed(&text);
        assert!(scan.done());
        let (out, capped) = scan.finish();
        assert_eq!((out.len(), capped), (2, true));
    }

    /// A `data:` URI or element body that decodes to more than `cap` is left
    /// out and the search says so, whether the run is too long to be kept or
    /// is decoded and found too large.
    #[test]
    fn an_asset_over_the_size_limit_is_a_limit() {
        let asset = png(b"m");
        let page = format!("<img src=\"data:image/png;base64,{}\">", b64(&asset));
        let chars = b64(&asset).len() as u64;
        assert!(asset.len() as u64 > chars / 2 && chars > asset.len() as u64);
        // The run is too long to be kept, it decodes to a byte over, it fits.
        for (cap, found) in [
            (chars / 2 - 1, 0),
            (asset.len() as u64 - 1, 0),
            (asset.len() as u64, 1),
        ] {
            let got = markup_in_pieces(page.as_bytes(), 7, cap, 10);
            assert_eq!((got.0.len(), got.1), (found, found == 0), "cap {cap}");
        }
    }

    /// A whole encoded script that decodes to more than `cap` is left out and
    /// the search says so.
    #[cfg(feature = "screnc")]
    #[test]
    fn an_encoded_script_over_the_size_limit_is_a_limit() {
        let blob = b"plain #@~^AAAAAA==xyz BBBBBB==^#~@ text";
        // The script is 4 bytes: cap 0 and 1 stop its blob from being kept at
        // all, cap 3 is passed once it is decoded.
        for (cap, found) in [(0, 0), (1, 0), (3, 0), (4, 1)] {
            let mut scan = ScriptScan::new(cap, 10);
            scan.feed(blob);
            let (out, capped) = scan.finish();
            assert_eq!((out.len(), capped), (found, found == 0), "cap {cap}");
        }
    }
}
