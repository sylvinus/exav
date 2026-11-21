//! Textual content canonicalisation for normalised signature matching.
//!
//! `Target:3` (HTML) and `Target:7` (text) signatures are authored against
//! *canonicalised* content rather than raw bytes (`Target:4`, mail, matches the
//! raw bytes; see `target_ok` in `engine`), so that a
//! single pattern matches regardless of letter case, HTML entity encoding,
//! comment insertion or whitespace padding used to evade it. This module is a
//! clean-room implementation driven by that interoperability requirement:
//!
//! * [`is_textual`]: a cheap gate, whether a buffer is worth normalising at all.
//! * [`html`]: decode HTML entities, lowercase, collapse whitespace.
//! * [`text`]: lowercase, drop control bytes, collapse whitespace.
//! * [`javascript`]: strip comments (quote-aware), lowercase, collapse whitespace.
//!
//! None of these interpret attacker-controlled sizes; they walk the input once
//! and can't panic on any byte sequence.

use crate::byte_source::{Bytes, Indexed};

/// Fraction (percent) of sampled bytes that must be "text-like" for a buffer to
/// be treated as textual, and the NUL-byte ceiling above which it's binary.
const TEXT_PERCENT: usize = 90;
/// Bytes of an object's start [`is_textual`] looks at.
pub(crate) const SAMPLE: usize = 8192;

/// Heuristic: does this buffer look like text worth running normalised
/// signatures over? Empty input is not textual; a buffer with more than ~1% NUL
/// bytes, or fewer than `TEXT_PERCENT`% printable/whitespace/high bytes in its
/// leading sample, is treated as binary.
pub fn is_textual(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let sample = &data[..data.len().min(SAMPLE)];
    let mut text = 0usize;
    let mut nul = 0usize;
    for &b in sample {
        match b {
            0 => nul += 1,
            b'\t' | b'\n' | b'\r' | 0x0c => text += 1,
            0x20..=0x7e => text += 1,
            0x80..=0xff => text += 1, // UTF-8/extended: treat as text-ish
            _ => {}                   // other control bytes: neither
        }
    }
    if nul.saturating_mul(100) > sample.len() {
        return false;
    }
    text.saturating_mul(100) >= sample.len().saturating_mul(TEXT_PERCENT)
}

/// Lowercase an ASCII letter, leave everything else unchanged.
#[inline]
fn lower(b: u8) -> u8 {
    b.to_ascii_lowercase()
}

/// Where a normaliser writes its view: memory, or a spill for an object too
/// large to hold.
pub(crate) trait Out {
    fn push(&mut self, b: u8);
    fn last(&self) -> Option<u8>;
}

impl Out for Vec<u8> {
    #[inline]
    fn push(&mut self, b: u8) {
        Vec::push(self, b);
    }
    fn last(&self) -> Option<u8> {
        self.as_slice().last().copied()
    }
}

impl<O: Out + ?Sized> Out for &mut O {
    #[inline]
    fn push(&mut self, b: u8) {
        (**self).push(b);
    }
    fn last(&self) -> Option<u8> {
        (**self).last()
    }
}

/// A view made as the bytes of the object go by, in pieces of any size: the
/// same bytes give the same view whatever the pieces.
pub(crate) enum Normaliser<O> {
    Html(HtmlView<O>),
    Text(TextView<O>),
    Javascript(JavascriptView<O>),
    Scripts(Scripts<O>),
}

impl<O: Out> Normaliser<O> {
    /// The next bytes of the object.
    pub(crate) fn feed(&mut self, w: &[u8]) {
        match self {
            Normaliser::Html(v) => w.iter().for_each(|&b| v.push(b)),
            Normaliser::Text(v) => w.iter().for_each(|&b| v.push(b)),
            Normaliser::Javascript(v) => w.iter().for_each(|&b| v.push(b)),
            Normaliser::Scripts(v) => w.iter().for_each(|&b| v.push(b)),
        }
    }

    /// The object has ended: what was written.
    pub(crate) fn finish(self) -> O {
        match self {
            Normaliser::Html(v) => v.finish(),
            Normaliser::Text(v) => v.out,
            Normaliser::Javascript(v) => v.finish(),
            Normaliser::Scripts(v) => v.into_inner(),
        }
    }
}

/// The contents of the `<script>` elements of the page written into it,
/// whatever their language, each to its `</script>` or to the end, one after
/// the other with a NUL between them: what clamscan 1.4.3 normalises as a
/// page's script. Not event handlers, nor a script's `src`.
///
/// It takes the bytes of the page as they are: the tags are told whatever
/// their case, a character reference is not decoded (`&lt;script&gt;` is text),
/// and a script is written as it is, with its newlines and its case, but for its
/// NUL bytes, which clamscan drops. After a `<!` in a script, `</script` is not
/// an end tag until the next `>`.
pub(crate) struct Scripts<O> {
    inner: O,
    /// The last byte of the view, for the normaliser writing it.
    last: Option<u8>,
    state: ScriptState,
    /// The bytes just read that start `</script` in a script, and how many.
    held: [u8; CLOSE.len()],
    matched: usize,
    /// In a script, after a `<!` and before the next `>`.
    decl: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum ScriptState {
    /// Outside a script element.
    Out,
    /// `<script` read: its name ends here, or it is another tag.
    Name,
    /// Inside the start tag, to its `>`.
    Tag,
    /// Inside the script.
    In,
    /// Inside the end tag, to its `>`.
    End,
}

const OPEN: &[u8] = b"<script";
const CLOSE: &[u8] = b"</script";

impl<O: Out> Scripts<O> {
    pub(crate) fn new(inner: O) -> Self {
        Scripts {
            inner,
            last: None,
            state: ScriptState::Out,
            held: [0; CLOSE.len()],
            matched: 0,
            decl: false,
        }
    }

    /// What was written, with the start of an end tag that the page ended in
    /// given back to the script it is part of.
    pub(crate) fn into_inner(mut self) -> O {
        if self.state == ScriptState::In {
            for k in 0..self.matched {
                self.put(self.held[k]);
            }
        }
        self.inner
    }

    /// A byte of a script. NUL is the end of a script in what is written.
    fn put(&mut self, b: u8) {
        if b != 0 {
            self.inner.push(b);
        }
    }

    /// The start of a script: a NUL after the one before it.
    fn begin(&mut self) {
        self.state = ScriptState::In;
        self.decl = false;
        if self.inner.last().is_some() {
            self.inner.push(0);
        }
    }
}

impl<O: Out> Out for Scripts<O> {
    fn push(&mut self, b: u8) {
        self.last = Some(b);
        let lower = b.to_ascii_lowercase();
        match self.state {
            ScriptState::Out => {
                self.matched = match b {
                    _ if lower == OPEN[self.matched] => self.matched + 1,
                    b'<' => 1,
                    _ => 0,
                };
                if self.matched == OPEN.len() {
                    self.matched = 0;
                    self.state = ScriptState::Name;
                }
            }
            ScriptState::Name => match b {
                b'>' => self.begin(),
                b'/' => self.state = ScriptState::Tag,
                _ if b.is_ascii_whitespace() => self.state = ScriptState::Tag,
                b'<' => {
                    self.matched = 1;
                    self.state = ScriptState::Out;
                }
                _ => self.state = ScriptState::Out,
            },
            ScriptState::Tag if b == b'>' => self.begin(),
            ScriptState::Tag => {}
            ScriptState::In if self.decl => {
                self.decl = b != b'>';
                self.put(b);
            }
            ScriptState::In => {
                if lower == CLOSE[self.matched] {
                    self.held[self.matched] = b;
                    self.matched += 1;
                    if self.matched == CLOSE.len() {
                        self.matched = 0;
                        self.state = ScriptState::End;
                    }
                    return;
                }
                self.decl = self.matched == 1 && b == b'!';
                // What looked like the end tag is the script's.
                for k in 0..self.matched {
                    self.put(self.held[k]);
                }
                self.matched = 0;
                if b == b'<' {
                    self.held[0] = b;
                    self.matched = 1;
                } else {
                    self.put(b);
                }
            }
            ScriptState::End if b == b'>' => self.state = ScriptState::Out,
            ScriptState::End => {}
        }
    }

    fn last(&self) -> Option<u8> {
        self.last
    }
}

/// Append `b`, collapsing any run of ASCII whitespace to a single space.
#[inline]
fn push_collapsed<O: Out>(out: &mut O, b: u8, prev_ws: &mut bool) {
    if b.is_ascii_whitespace() {
        if !*prev_ws {
            out.push(b' ');
            *prev_ws = true;
        }
    } else {
        out.push(b);
        *prev_ws = false;
    }
}

/// The [`Scripts`] of the page `data`.
pub(crate) fn scripts(data: &[u8]) -> Vec<u8> {
    let mut s = Scripts::new(Vec::new());
    scripts_into(&mut Indexed(data), &mut s);
    s.into_inner()
}

/// [`scripts`] from any object into any [`Scripts`].
pub(crate) fn scripts_into<B: Bytes, O: Out>(data: &mut B, out: &mut Scripts<O>) {
    for i in 0..data.len() {
        out.push(data.at(i));
    }
}

/// Normalise HTML: decode entities, lowercase, collapse whitespace. Tags are
/// preserved (so `Target:3` signatures written against markup still match).
pub fn html(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    html_into(&mut Indexed(data), &mut out);
    out
}

/// [`html`] from any object into any [`Out`].
pub(crate) fn html_into<B: Bytes, O: Out>(data: &mut B, out: &mut O) {
    let mut view = HtmlView::new(out);
    for i in 0..data.len() {
        view.push(data.at(i));
    }
    view.finish();
}

/// The HTML view, written as the bytes arrive. A reference (`&…;`) is
/// decoded when it is whole, within eleven bytes after its `&`; the bytes
/// since an `&` are held until then.
pub(crate) struct HtmlView<O> {
    out: O,
    prev_ws: bool,
    /// The bytes from an `&` on, and how many.
    held: [u8; 12],
    len: usize,
}

impl<O: Out> HtmlView<O> {
    pub(crate) fn new(out: O) -> Self {
        HtmlView {
            out,
            prev_ws: false,
            held: [0; 12],
            len: 0,
        }
    }

    fn put(&mut self, b: u8) {
        push_collapsed(&mut self.out, lower(b), &mut self.prev_ws);
    }

    pub(crate) fn push(&mut self, b: u8) {
        if self.len == 0 {
            match b {
                b'&' => {
                    self.held[0] = b;
                    self.len = 1;
                }
                _ => self.put(b),
            }
            return;
        }
        self.held[self.len] = b;
        self.len += 1;
        if b == b';' || self.len == self.held.len() {
            let body = &self.held[1..self.len - 1];
            match decode_reference(body).filter(|_| b == b';') {
                Some(decoded) => {
                    self.len = 0;
                    self.put(decoded);
                }
                None => self.unwind(),
            }
        }
    }

    /// The held `&` is not a reference: it is itself, and the bytes after it
    /// are read again, as they may start one.
    fn unwind(&mut self) {
        let (held, len) = (self.held, self.len);
        self.len = 0;
        self.put(b'&');
        for &b in &held[1..len] {
            self.push(b);
        }
    }

    pub(crate) fn finish(mut self) -> O {
        while self.len > 0 {
            self.unwind();
        }
        self.out
    }
}

/// Normalise plain text: lowercase, drop control bytes, collapse whitespace.
pub fn text(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    text_into(&mut Indexed(data), &mut out);
    out
}

/// [`text`] from any object into any [`Out`].
pub(crate) fn text_into<B: Bytes, O: Out>(data: &mut B, out: &mut O) {
    let mut view = TextView::new(out);
    for i in 0..data.len() {
        view.push(data.at(i));
    }
}

/// The text view, written as the bytes arrive.
pub(crate) struct TextView<O> {
    out: O,
    prev_ws: bool,
}

impl<O: Out> TextView<O> {
    pub(crate) fn new(out: O) -> Self {
        TextView { out, prev_ws: false }
    }

    pub(crate) fn push(&mut self, b: u8) {
        if b.is_ascii_whitespace() {
            push_collapsed(&mut self.out, b, &mut self.prev_ws);
        } else if b >= 0x20 {
            self.out.push(lower(b));
            self.prev_ws = false;
        }
    }
}

/// A JavaScript identifier byte (letters, digits, `_`, `$`).
#[inline]
fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

/// Normalise script/JavaScript: strip comments (respecting string literals),
/// lowercase, and remove whitespace between tokens, keeping a single space only
/// between two identifier characters so tokens don't merge. Defeats the classic
/// comment-and-case obfuscation of `eval(unescape(...))`-style loaders (a comment
/// between `eval(` and `unescape(` must not leave a separating space).
pub fn javascript(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    javascript_into(&mut Indexed(data), &mut out);
    out
}

/// [`javascript`] from any object into any [`Out`].
pub(crate) fn javascript_into<B: Bytes, O: Out>(data: &mut B, out: &mut O) {
    let mut view = JavascriptView::new(out);
    for i in 0..data.len() {
        view.push(data.at(i));
    }
    view.finish();
}

/// Where [`JavascriptView`] is in the script.
#[derive(Clone, Copy)]
enum Code {
    /// Outside a string and a comment.
    Plain,
    /// After a `/`, which a comment may start with.
    Slash,
    /// In a `/* … */` comment, after a `*` if `star`.
    Block { star: bool },
    /// In a `// …` comment, to the end of the line.
    Line,
    /// In a string literal closed by `quote`, after a `\` if `escaped`.
    Quote { quote: u8, escaped: bool },
}

/// The JavaScript view, written as the bytes arrive: comments (`/* … */` and
/// `// …`) are removed, and their markers are inert inside a string literal
/// (`'…'`, `"…"` or `` `…` ``), where a `\` keeps the byte after it. A block
/// comment leaves a space, and the rest goes through whitespace removal.
pub(crate) struct JavascriptView<O> {
    out: O,
    pending_ws: bool,
    code: Code,
}

impl<O: Out> JavascriptView<O> {
    pub(crate) fn new(out: O) -> Self {
        JavascriptView {
            out,
            pending_ws: false,
            code: Code::Plain,
        }
    }

    /// A byte that stays, before whitespace removal.
    fn put(&mut self, b: u8) {
        if b.is_ascii_whitespace() {
            self.pending_ws = true;
            return;
        }
        let c = lower(b);
        if self.pending_ws {
            self.pending_ws = false;
            if let Some(last) = self.out.last()
                && is_word(last)
                && is_word(c)
            {
                self.out.push(b' ');
            }
        }
        self.out.push(c);
    }

    /// A byte outside a string and a comment.
    fn plain(&mut self, b: u8) {
        match b {
            b'\'' | b'"' | b'`' => {
                self.code = Code::Quote {
                    quote: b,
                    escaped: false,
                };
                self.put(b);
            }
            b'/' => self.code = Code::Slash,
            _ => self.put(b),
        }
    }

    pub(crate) fn push(&mut self, b: u8) {
        match self.code {
            Code::Plain => self.plain(b),
            Code::Slash => match b {
                b'*' => self.code = Code::Block { star: false },
                b'/' => self.code = Code::Line,
                _ => {
                    self.code = Code::Plain;
                    self.put(b'/');
                    self.plain(b);
                }
            },
            Code::Block { star } => {
                if star && b == b'/' {
                    self.code = Code::Plain;
                    self.put(b' ');
                } else {
                    self.code = Code::Block { star: b == b'*' };
                }
            }
            Code::Line => {
                if b == b'\n' {
                    self.code = Code::Plain;
                    self.plain(b);
                }
            }
            Code::Quote { quote, escaped } => {
                self.put(b);
                self.code = Code::Quote {
                    quote,
                    escaped: !escaped && b == b'\\',
                };
                if !escaped && b == quote {
                    self.code = Code::Plain;
                }
            }
        }
    }

    /// The script has ended: a `/` it ended with is kept, and a block comment
    /// it ended in leaves its space.
    pub(crate) fn finish(mut self) -> O {
        match self.code {
            Code::Slash => self.put(b'/'),
            Code::Block { .. } => self.put(b' '),
            _ => {}
        }
        self.out
    }
}

/// Decode the inside of one `&…;` reference to a single byte, if recognised.
/// Only well-formed, terminated references decode: numeric decimal
/// (`&#105;`), numeric hex (`&#x69;`/`&#X69;`) and the handful of named
/// entities.
fn decode_reference(body: &[u8]) -> Option<u8> {
    if body.is_empty() {
        return None;
    }
    if body[0] == b'#' {
        let (radix, digits) = match body.get(1) {
            Some(b'x') | Some(b'X') => (16u32, &body[2..]),
            _ => (10u32, &body[1..]),
        };
        if digits.is_empty() {
            return None;
        }
        let mut value: u32 = 0;
        for &d in digits {
            let v = (d as char).to_digit(radix)?;
            value = value.checked_mul(radix)?.checked_add(v)?;
            if value > 0x10_FFFF {
                return None;
            }
        }
        // We normalise to bytes; keep the low byte of the code point.
        return Some((value & 0xFF) as u8);
    }
    match body.to_ascii_lowercase().as_slice() {
        b"lt" => Some(b'<'),
        b"gt" => Some(b'>'),
        b"amp" => Some(b'&'),
        b"quot" => Some(b'"'),
        b"apos" => Some(b'\''),
        b"nbsp" => Some(b' '),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn textual_gate() {
        assert!(is_textual(b"plain ascii text file\n"));
        assert!(is_textual("café — unicode".as_bytes()));
        assert!(!is_textual(b""));
        assert!(!is_textual(&[0u8; 64]));
        let mut binary = vec![0u8; 200];
        binary[..20].fill(b'A');
        assert!(!is_textual(&binary));
    }

    #[test]
    fn html_lowercases_decodes_and_collapses() {
        let raw = b"<SCRIPT>EV&#x69;L</SCRIPT>   and\n\tmore <b>HTML</b>";
        let out = html(raw);
        let s = String::from_utf8_lossy(&out);
        assert!(s.contains("<script>evil"), "got: {s}");
        assert!(s.contains(" and more "), "whitespace not collapsed: {s}");
    }

    #[test]
    fn html_decimal_and_named_entities() {
        let out = html(b"A&#105;&amp;&lt;B&gt;");
        assert_eq!(out, b"ai&<b>");
    }

    #[test]
    fn malformed_entities_pass_through() {
        // Unterminated / empty / non-entity ampersands are copied verbatim.
        let out = html(b"a & b &# &#;");
        let s = String::from_utf8_lossy(&out);
        assert!(s.starts_with("a & b"));
    }

    #[test]
    fn javascript_strips_comments_and_lowercases() {
        let raw = b"EVAL(/* c */unescape('%61'))";
        let out = javascript(raw);
        let s = String::from_utf8_lossy(&out);
        assert!(s.contains("eval("), "got: {s}");
        assert!(s.contains("unescape("), "got: {s}");
    }

    #[test]
    fn javascript_line_comment_and_string_marker() {
        let raw = b"x = 1; // kill\nvar u = \"/*not_a_comment*/\";";
        let out = javascript(raw);
        let s = String::from_utf8_lossy(&out);
        assert!(!s.contains("kill"), "line comment survived: {s}");
        // The `/*`…`*/` inside the string literal must not be stripped as a comment.
        assert!(s.contains("/*not_a_comment*/"), "string content lost: {s}");
        assert!(s.contains("var u"), "identifier spacing lost: {s}");
    }

    #[test]
    fn text_drops_controls_and_lowercases() {
        let out = text(b"Hello\x00\x01World\t\tGoodbye");
        assert_eq!(out, b"helloworld goodbye");
    }

    /// The normalisers as they were, over a slice in two passes.
    mod before {
        use super::super::{decode_reference, is_word, lower};

        fn collapse(out: &mut Vec<u8>, b: u8, prev_ws: &mut bool) {
            if b.is_ascii_whitespace() {
                if !*prev_ws {
                    out.push(b' ');
                    *prev_ws = true;
                }
            } else {
                out.push(b);
                *prev_ws = false;
            }
        }

        pub fn html(data: &[u8]) -> Vec<u8> {
            let mut decoded = Vec::new();
            let mut i = 0usize;
            let n = data.len();
            while i < n {
                if data[i] != b'&' {
                    decoded.push(data[i]);
                    i += 1;
                    continue;
                }
                let limit = (i + 12).min(n);
                let semi = data[i + 1..limit].iter().position(|&b| b == b';').map(|p| i + 1 + p);
                match semi.and_then(|s| decode_reference(&data[i + 1..s]).map(|d| (d, s))) {
                    Some((d, s)) => {
                        decoded.push(d);
                        i = s + 1;
                    }
                    None => {
                        decoded.push(b'&');
                        i += 1;
                    }
                }
            }
            let mut out = Vec::new();
            let mut prev_ws = false;
            for &b in &decoded {
                collapse(&mut out, lower(b), &mut prev_ws);
            }
            out
        }

        pub fn text(data: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            let mut prev_ws = false;
            for &b in data {
                if b.is_ascii_whitespace() {
                    collapse(&mut out, b, &mut prev_ws);
                } else if b >= 0x20 {
                    out.push(lower(b));
                    prev_ws = false;
                }
            }
            out
        }

        pub fn javascript(data: &[u8]) -> Vec<u8> {
            let mut stripped = Vec::new();
            let n = data.len();
            let mut i = 0usize;
            let mut quote: Option<u8> = None;
            while i < n {
                let b = data[i];
                if let Some(q) = quote {
                    stripped.push(b);
                    if b == b'\\' && i + 1 < n {
                        stripped.push(data[i + 1]);
                        i += 2;
                        continue;
                    }
                    if b == q {
                        quote = None;
                    }
                    i += 1;
                    continue;
                }
                match b {
                    b'\'' | b'"' | b'`' => {
                        quote = Some(b);
                        stripped.push(b);
                        i += 1;
                    }
                    b'/' if i + 1 < n && data[i + 1] == b'*' => {
                        i += 2;
                        while i + 1 < n && !(data[i] == b'*' && data[i + 1] == b'/') {
                            i += 1;
                        }
                        i = (i + 2).min(n);
                        stripped.push(b' ');
                    }
                    b'/' if i + 1 < n && data[i + 1] == b'/' => {
                        i += 2;
                        while i < n && data[i] != b'\n' {
                            i += 1;
                        }
                    }
                    _ => {
                        stripped.push(b);
                        i += 1;
                    }
                }
            }
            let mut out: Vec<u8> = Vec::new();
            let mut pending_ws = false;
            for &b in &stripped {
                if b.is_ascii_whitespace() {
                    pending_ws = true;
                    continue;
                }
                let c = lower(b);
                if pending_ws {
                    pending_ws = false;
                    if let Some(&last) = out.last()
                        && is_word(last) && is_word(c) {
                            out.push(b' ');
                        }
                }
                out.push(c);
            }
            out
        }
    }

    #[test]
    fn references_at_the_edge_of_the_window_decode_as_they_did() {
        for s in [
            &b"a&#000000065;b"[..],
            b"a&#0000000065;b",
            b"&#x00000041;",
            b"&#x000000041;",
            b"&AMP;&amp&#;&#x;&",
        ] {
            assert_eq!(html(s), before::html(s), "{:?}", String::from_utf8_lossy(s));
        }
        assert_eq!(html(b"a&#000000065;b"), b"aab");
    }

    /// The scripts of a page are the contents of its `<script>` elements, as
    /// clamscan 1.4.3 normalises them: each to its end tag or to the end of
    /// the file, whatever its language, as they are, and nothing else of it.
    #[test]
    fn the_scripts_of_a_page_are_its_script_elements() {
        let s = |page: &str| String::from_utf8(scripts(page.as_bytes())).unwrap();
        assert_eq!(s("<p>x</p><SCRIPT>var A=1;</SCRIPT><p>y</p>"), "var A=1;");
        assert_eq!(
            s("<script>a()</script><p>mid</p><script type=\"text/template\">b</script>"),
            "a()\0b"
        );
        assert_eq!(
            s("<script language=vbscript>x = \"Z\"</script>"),
            "x = \"Z\""
        );
        assert_eq!(s("<body><script>var x=1;</scr ipt> and on"), "var x=1;</scr ipt> and on");
        assert_eq!(s("<script>if (a<b) c()</script>"), "if (a<b) c()");
        assert_eq!(s("<script>ends at the end </scri"), "ends at the end </scri");
        assert_eq!(s("<script src=\"http://x/a.js\"></script>"), "");
        assert_eq!(s("<a onclick=\"evil()\">x</a><scripts>no</scripts>"), "");
        assert_eq!(s("<<script>a</script>"), "a");
    }

    /// What is text in a page is not read as a tag, and what is in a script is
    /// not changed: as clamscan 1.4.3 normalises it.
    #[test]
    fn a_script_is_taken_from_the_page_as_it_is() {
        let s = |page: &str| String::from_utf8(scripts(page.as_bytes())).unwrap();
        assert_eq!(
            s("<p>&lt;script&gt;var a=1;&lt;/script&gt;</p><script>var b=2;</script>"),
            "var b=2;"
        );
        assert_eq!(s("<scr&#105;pt>var q=1;</script>"), "");
        assert_eq!(
            s("<SCRIPT>var A=1; alert(A);</SCRIPT><Script>VAR B=2</Script>"),
            "var A=1; alert(A);\0VAR B=2"
        );
        assert_eq!(
            s("<script>var a=\"&lt;b&gt; &amp; &#65;\";\r\n// c d\r\n</script>"),
            "var a=\"&lt;b&gt; &amp; &#65;\";\r\n// c d\r\n"
        );
        // NUL is dropped, as it ends a script in what is written.
        assert_eq!(s("<script>a\0b</script>"), "ab");
    }

    /// After a `<!` in a script, `</script` is text until the next `>`.
    #[test]
    fn a_declaration_in_a_script_hides_its_end_tag_until_it_closes() {
        let s = |page: &str| String::from_utf8(scripts(page.as_bytes())).unwrap();
        assert_eq!(s("<script>a;<!x;</script>d;"), "a;<!x;</script>d;");
        assert_eq!(s("<script>a;<!--b;--></script>d;"), "a;<!--b;-->");
        assert_eq!(s("<script>a;<!--b;>c;</script>d;"), "a;<!--b;>c;");
        assert_eq!(s("<script>a;<!</script>d;"), "a;<!</script>d;");
        assert_eq!(s("<script>a;<b;</script>d;"), "a;<b;");
    }

    #[test]
    fn the_views_are_what_they_were_from_memory_or_read_in_blocks() {
        use crate::byte_source::{BlockCache, Stepper, CHUNK};
        let alphabet = b"&#;x6aA9lgt amp;\t\n/*'\"`\\\x01Zq_$";
        let mut state = 0x853C_49E6_748F_EA9Bu64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for round in 0..400 {
            let len = if round < 390 { (next() % 64) as usize } else { 3 * CHUNK + (next() % 100) as usize };
            let data: Vec<u8> = (0..len).map(|_| alphabet[(next() % alphabet.len() as u64) as usize]).collect();
            let what = String::from_utf8_lossy(&data[..data.len().min(64)]).into_owned();
            assert_eq!(html(&data), before::html(&data), "html {what:?}");
            assert_eq!(text(&data), before::text(&data), "text {what:?}");
            assert_eq!(javascript(&data), before::javascript(&data), "javascript {what:?}");
            let cache = BlockCache::with_sizes(std::io::Cursor::new(data.clone()), 7, 56).unwrap();
            let mut got = Vec::new();
            html_into(&mut Stepper::new(&cache), &mut got);
            assert_eq!(got, html(&data), "html read in blocks, {what:?}");
            got.clear();
            text_into(&mut Stepper::new(&cache), &mut got);
            assert_eq!(got, text(&data), "text read in blocks, {what:?}");
            got.clear();
            javascript_into(&mut Stepper::new(&cache), &mut got);
            assert_eq!(got, javascript(&data), "javascript read in blocks, {what:?}");
        }
    }

    /// A view written as the bytes arrive is the view of the whole, whatever
    /// the pieces they come in: references, comment markers and escapes cut
    /// by the end of a piece included.
    #[test]
    fn a_view_is_the_same_whatever_the_pieces_its_bytes_come_in() {
        let alphabet = b"&#;x6aA9lgt amp;\t\n/*'\"`\\\x01Zq_$<script>";
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        // A reference that starts inside what looked like one that failed.
        let mut samples: Vec<Vec<u8>> = [
            &b"a&b&lt;c"[..],
            b"&&amp;",
            b"&#&#x41;",
            b"&a&#65;z",
            b"&amp&amp;",
            b"&abcdefghij&gt;",
            b"&abcdefghijk&gt;",
            b"x&",
            b"x&#12",
            b"&a&b&c&lt",
            b"s/ /*a*/ // b\n'x\\'/*'/ \"q\" /",
            b"/",
            b"/*",
            b"/**/ /*/ */ //",
        ]
        .iter()
        .map(|s| s.to_vec())
        .collect();
        for _ in 0..300 {
            let len = (next() % 90) as usize;
            samples.push(
                (0..len)
                    .map(|_| alphabet[(next() % alphabet.len() as u64) as usize])
                    .collect(),
            );
        }
        for data in samples {
            let what = String::from_utf8_lossy(&data).into_owned();
            type Make = fn(Vec<u8>) -> Normaliser<Vec<u8>>;
            let whole: [(Make, Vec<u8>); 4] = [
                (|o| Normaliser::Html(HtmlView::new(o)), before::html(&data)),
                (|o| Normaliser::Text(TextView::new(o)), before::text(&data)),
                (
                    |o| Normaliser::Javascript(JavascriptView::new(o)),
                    before::javascript(&data),
                ),
                (|o| Normaliser::Scripts(Scripts::new(o)), scripts(&data)),
            ];
            for (make, want) in whole {
                for piece in [1, 2, 3, 5, 8, 13, 64] {
                    let mut view = make(Vec::new());
                    data.chunks(piece).for_each(|w| view.feed(w));
                    assert_eq!(view.finish(), want, "pieces of {piece}, {what:?}");
                }
            }
        }
    }
}
