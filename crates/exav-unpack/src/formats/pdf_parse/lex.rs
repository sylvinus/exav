pub(crate) struct Lexer<'a> {
    data: &'a [u8],
    pos: usize,
    /// A value nested past the parser's depth bound was passed over since this
    /// was last taken ([`Lexer::take_passed_over`]).
    passed_over: bool,
}

/// The PDF white-space characters (ISO 32000-1, table 1).
pub(crate) fn is_white(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'\x0c' | b'\x00')
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Token {
    Null,
    True,
    False,
    Integer(i64),
    Real(f64),
    Name(String),
    String(Vec<u8>),
    DictStart,  // <<
    DictEnd,    // >>
    ArrayStart, // [
    ArrayEnd,   // ]
    Obj,
    EndObj,
    Stream,
    EndStream,
    R, // indirect reference "R" keyword
    Eof,
}

impl<'a> Lexer<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Lexer {
            data,
            pos: 0,
            passed_over: false,
        }
    }

    /// Notes that a value was passed over for its depth.
    pub(super) fn pass_over(&mut self) {
        self.passed_over = true;
    }

    /// Whether a value was passed over for its depth since the last call.
    pub(crate) fn take_passed_over(&mut self) -> bool {
        std::mem::take(&mut self.passed_over)
    }

    pub(crate) fn pos(&self) -> usize {
        self.pos
    }

    pub(crate) fn set_pos(&mut self, pos: usize) {
        self.pos = pos;
    }

    pub(crate) fn remaining(&self) -> &'a [u8] {
        &self.data[self.pos..]
    }

    pub(crate) fn data(&self) -> &'a [u8] {
        self.data
    }

    /// White space only. A `%` here is the byte it is: a comment is no reason to
    /// miss an `N G obj` after it on the same line, which a reader that goes by
    /// the cross-reference table finds, and the scan for objects must too.
    fn skip_blank(&mut self) {
        while self.pos < self.data.len() && is_white(self.data[self.pos]) {
            self.pos += 1;
        }
    }

    fn skip_whitespace(&mut self) {
        while self.pos < self.data.len() {
            match self.data[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' | b'\x0c' | b'\x00' => self.pos += 1,
                b'%' => {
                    // PDF comment: skip to end of line
                    self.pos += 1;
                    while self.pos < self.data.len()
                        && self.data[self.pos] != b'\n'
                        && self.data[self.pos] != b'\r'
                    {
                        self.pos += 1;
                    }
                }
                _ => break,
            }
        }
    }

    pub(crate) fn next_token(&mut self) -> Token {
        loop {
            self.skip_whitespace();
            if self.pos >= self.data.len() {
                return Token::Eof;
            }
            let ch = self.data[self.pos];
            match ch {
                b'<' => {
                    if self.pos + 1 < self.data.len() && self.data[self.pos + 1] == b'<' {
                        self.pos += 2;
                        return Token::DictStart;
                    }
                    self.pos += 1;
                    return Token::String(self.read_hex_string());
                }
                b'>' => {
                    if self.pos + 1 < self.data.len() && self.data[self.pos + 1] == b'>' {
                        self.pos += 2;
                        return Token::DictEnd;
                    }
                    // stray >: skip and retry
                    self.pos += 1;
                    continue;
                }
                b'[' => {
                    self.pos += 1;
                    return Token::ArrayStart;
                }
                b']' => {
                    self.pos += 1;
                    return Token::ArrayEnd;
                }
                b'(' => {
                    self.pos += 1;
                    return Token::String(self.read_literal_string());
                }
                b'/' => {
                    self.pos += 1;
                    return Token::Name(self.read_name());
                }
                b'-' | b'+' | b'.' | b'0'..=b'9' => {
                    if let Some(token) = self.read_number() {
                        return token;
                    }
                    // pdf.js fails on a sign or dot that no number follows;
                    // here a sign is 0 and a dot is skipped.
                    self.pos += 1;
                    if ch != b'.' {
                        return Token::Integer(0);
                    }
                    continue;
                }
                b'n' if self.starts_with(b"null") => {
                    self.pos += 4;
                    return Token::Null;
                }
                b't' if self.starts_with(b"true") => {
                    self.pos += 4;
                    return Token::True;
                }
                b'f' if self.starts_with(b"false") => {
                    self.pos += 5;
                    return Token::False;
                }
                b'o' if self.starts_with(b"obj") => {
                    self.pos += 3;
                    return Token::Obj;
                }
                b'e' if self.starts_with(b"endobj") => {
                    self.pos += 6;
                    return Token::EndObj;
                }
                b's' if self.starts_with(b"stream") => {
                    self.pos += 6;
                    // The data starts after the keyword's end of line, which
                    // some writers put after trailing spaces. Without a line
                    // end, nothing more is skipped.
                    let mut p = self.pos;
                    while p < self.data.len() && matches!(self.data[p], b' ' | b'\t') {
                        p += 1;
                    }
                    let eol = p;
                    if p < self.data.len() && self.data[p] == b'\r' {
                        p += 1;
                    }
                    if p < self.data.len() && self.data[p] == b'\n' {
                        p += 1;
                    }
                    if p > eol {
                        self.pos = p;
                    }
                    return Token::Stream;
                }
                b'e' if self.starts_with(b"endstream") => {
                    self.pos += 9;
                    return Token::EndStream;
                }
                b'R' => {
                    self.pos += 1;
                    return Token::R;
                }
                _ => {
                    // skip unknown byte and retry
                    self.pos += 1;
                    continue;
                }
            }
        }
    }

    fn starts_with(&self, s: &[u8]) -> bool {
        self.data[self.pos..].starts_with(s)
    }

    fn read_hex_string(&mut self) -> Vec<u8> {
        let mut hex = Vec::new();
        while self.pos < self.data.len() && self.data[self.pos] != b'>' {
            let ch = self.data[self.pos];
            if ch.is_ascii_hexdigit() {
                hex.push(ch);
            }
            self.pos += 1;
        }
        if self.pos < self.data.len() {
            self.pos += 1; // skip >
        }
        // Convert hex pairs to bytes
        let mut result = Vec::with_capacity(hex.len() / 2);
        for pair in hex.chunks(2) {
            if pair.len() == 2 {
                if let Ok(b) = u8::from_str_radix(std::str::from_utf8(pair).unwrap_or("0"), 16) {
                    result.push(b);
                }
            } else if pair.len() == 1
                && let Ok(b) = u8::from_str_radix(&format!("{}0", char::from(pair[0])), 16)
            {
                result.push(b);
            }
        }
        result
    }

    fn read_literal_string(&mut self) -> Vec<u8> {
        let mut result = Vec::new();
        let mut depth = 1u32;
        while self.pos < self.data.len() && depth > 0 {
            let ch = self.data[self.pos];
            match ch {
                b'(' => {
                    depth += 1;
                    result.push(ch);
                    self.pos += 1;
                }
                b')' => {
                    depth -= 1;
                    if depth > 0 {
                        result.push(ch);
                    }
                    self.pos += 1;
                }
                b'\\' => {
                    self.pos += 1;
                    if self.pos < self.data.len() {
                        match self.data[self.pos] {
                            b'n' => result.push(b'\n'),
                            b'r' => result.push(b'\r'),
                            b't' => result.push(b'\t'),
                            b'b' => result.push(0x08),
                            b'f' => result.push(0x0c),
                            b'\\' => result.push(b'\\'),
                            b'(' => result.push(b'('),
                            b')' => result.push(b')'),
                            b'\r' => {
                                // PDF spec §7.4.2: \CR, \CR+LF, \LF all produce nothing (line continuation)
                                if self.pos + 1 < self.data.len()
                                    && self.data[self.pos + 1] == b'\n'
                                {
                                    self.pos += 1; // skip LF after CR
                                }
                            }
                            b'\n' => {
                                // PDF spec §7.4.2: \LF produces nothing (line continuation)
                            }
                            d @ b'0'..=b'7' => {
                                let mut octal = (d - b'0') as u16;
                                // Up to two more digits; a byte that is not one
                                // belongs to the string, so it is only peeked at.
                                for _ in 0..2 {
                                    match self.data.get(self.pos + 1) {
                                        Some(&n @ b'0'..=b'7') => {
                                            octal = octal * 8 + (n - b'0') as u16;
                                            self.pos += 1;
                                        }
                                        _ => break,
                                    }
                                }
                                result.push(octal as u8);
                            }
                            other => result.push(other),
                        }
                        self.pos += 1;
                    }
                }
                _ => {
                    result.push(ch);
                    self.pos += 1;
                }
            }
        }
        result
    }

    fn read_name(&mut self) -> String {
        let start = self.pos;
        while self.pos < self.data.len() {
            match self.data[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' | b'\x0c' | b'(' | b')' | b'<' | b'>' | b'/'
                | b'[' | b']' | b'{' | b'}' | b'%' | 0 => break,
                _ => self.pos += 1,
            }
        }
        // Decode #XX escapes
        let raw = &self.data[start..self.pos];
        let mut name = String::with_capacity(raw.len());
        let mut i = 0;
        while i < raw.len() {
            if raw[i] == b'#'
                && i + 2 < raw.len()
                && let Ok(b) =
                    u8::from_str_radix(std::str::from_utf8(&raw[i + 1..i + 3]).unwrap_or("0"), 16)
            {
                name.push(b as char);
                i += 3;
                continue;
            }
            name.push(raw[i] as char);
            i += 1;
        }
        name
    }

    /// The number at the position, as [`scan_number`] reads it; `None`, with
    /// the position unchanged, where it finds none.
    fn read_number(&mut self) -> Option<Token> {
        let scanned = scan_number(self.data, self.pos)?;
        self.pos = scanned.end;
        Some(match scanned.num {
            Num::Int(n) => Token::Integer(n),
            Num::Real(r) => Token::Real(r),
        })
    }

    /// A number of an `N G obj` header: a whole number of 0 or more, as
    /// [`scan_number`] reads it, so that an object a viewer shows is found
    /// (`5 - obj` is `5 0 obj`). `None`, with the position unchanged, for
    /// anything else, and for a number that is cut or does not fit.
    fn header_number(&mut self) -> Option<i64> {
        let scanned = scan_number(self.data, self.pos)?;
        match scanned.num {
            Num::Int(n) if n >= 0 && !scanned.lossy => {
                self.pos = scanned.end;
                Some(n)
            }
            _ => None,
        }
    }

    /// The `N G obj` header that begins at the position: the object number,
    /// the generation and the offset after `obj`, which the position is moved
    /// to. Where there is none the position is unchanged.
    fn header_here(&mut self) -> Option<(u32, u32, usize)> {
        let saved = self.pos;
        let found = self.header_parts();
        if found.is_none() {
            self.pos = saved;
        }
        found
    }

    fn header_parts(&mut self) -> Option<(u32, u32, usize)> {
        let number = u32::try_from(self.header_number()?).ok()?;
        self.skip_blank();
        let r#gen = self.header_number()?;
        self.skip_blank();
        if !self.starts_with(b"obj") {
            return None;
        }
        self.pos += 3;
        Some((number, u32::try_from(r#gen).unwrap_or(0), self.pos))
    }

    /// Whether a header begins at the next token, comments passed over. A
    /// reader that parses an object takes no number of such a header as part
    /// of the object.
    pub(crate) fn header_ahead(&mut self) -> bool {
        let saved = self.pos;
        self.skip_whitespace();
        let ahead = self.header_here().is_some();
        self.pos = saved;
        ahead
    }

    /// Quick scan: find the next `N G obj` pattern starting from current position.
    /// Returns (obj_number, gen_number, offset_of_first_byte_after_obj_keyword) or None.
    pub(crate) fn find_next_obj(&mut self) -> Option<(u32, u32, usize)> {
        while self.pos < self.data.len() {
            self.skip_blank();
            if self.pos >= self.data.len() {
                return None;
            }
            // Try to read: number number obj
            let saved = self.pos;
            if let Some(found) = self.header_here() {
                return Some(found);
            }
            // Skip forward looking for a number. A header number ends the run
            // of digits, dots and minus signs it is in, so in a long run only
            // the starts within a number's length of its end are tried.
            let mut next = saved + 1;
            if matches!(self.data[saved], b'0'..=b'9' | b'.' | b'+' | b'-') {
                let run_end = self.data[saved + 1..]
                    .iter()
                    .position(|b| !matches!(b, b'0'..=b'9' | b'.' | b'-'))
                    .map_or(self.data.len(), |n| saved + 1 + n);
                next = next.max(run_end.saturating_sub(MAX_NUMBER_BYTES));
            }
            self.pos = next;
        }
        None
    }
}

/// The most bytes (digits, a dot and the minus signs between them) one number
/// is read from. A longer one is cut there, and a header does not take it.
const MAX_NUMBER_BYTES: usize = 32;

/// What [`scan_number`] reads. pdf.js has one kind of number, so a value that
/// is whole is an integer whatever its spelling (`5.0`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Num {
    Int(i64),
    Real(f64),
}

/// A number read by [`scan_number`].
pub(crate) struct Scanned {
    pub(crate) num: Num,
    /// Where the number ends.
    pub(crate) end: usize,
    /// The value is not the number's: it was cut at [`MAX_NUMBER_BYTES`], or
    /// its digits do not fit (they read as 0).
    pub(crate) lossy: bool,
}

/// The number at `start`, read as pdf.js reads one (`Lexer.getNumber`), for
/// every number of a header, a reference, a dictionary and an xref table.
/// pdf.js:
/// - skips a `-` (a second one too) or a `+`, then any CR and LF;
/// - reads a `.` before the digits;
/// - reads 0 for a sign or a `.` that no digit follows, before white space
///   (space, tab, CR, LF), `(`, `<` or the end of the data: `5 - R` is
///   `5 0 R`, `5 - obj` is `5 0 obj`;
/// - fails on any other byte there (`None`);
/// - then reads digits, one `.`, and `-` signs among them that it ignores:
///   `5-` is 5 and `1-2` is 12;
/// - reads a value that has no fraction, or only zeros in it, as an integer.
///
/// A negative number is read as it is (`-3`); `-0` is 0. `None` as well where
/// `start` is not at a sign, a dot or a digit: a number always has a byte.
pub(crate) fn scan_number(data: &[u8], start: usize) -> Option<Scanned> {
    let at = |p: usize| data.get(p).copied();
    let mut p = start;
    let mut negative = false;
    match at(p)? {
        b'-' => {
            negative = true;
            p += 1;
            if at(p) == Some(b'-') {
                p += 1;
            }
        }
        b'+' => p += 1,
        b'.' | b'0'..=b'9' => {}
        _ => return None,
    }
    while matches!(at(p), Some(b'\n' | b'\r')) {
        p += 1;
    }
    let mut dotted = at(p) == Some(b'.');
    if dotted {
        p += 1;
    }
    if !at(p).is_some_and(|b| b.is_ascii_digit()) {
        let zero = matches!(
            at(p),
            None | Some(b' ' | b'\t' | b'\r' | b'\n' | b'(' | b'<')
        );
        return zero.then_some(Scanned {
            num: Num::Int(0),
            end: p,
            lossy: false,
        });
    }
    // The digits before the dot as an integer (`None`: too many for one), all
    // the digits as a float, and how many follow the dot.
    let mut whole = Some(0i64);
    let mut value = 0f64;
    let (mut fraction_digits, mut fraction_is_zero) = (0i32, true);
    let (mut taken, mut cut) = (0, false);
    while let Some(b) = at(p) {
        if !matches!(b, b'0'..=b'9' | b'-') && !(b == b'.' && !dotted) {
            break;
        }
        if taken == MAX_NUMBER_BYTES {
            cut = true;
            break;
        }
        taken += 1;
        p += 1;
        match b {
            b'.' => dotted = true,
            b'-' => {}
            _ => {
                let digit = b - b'0';
                value = value * 10.0 + f64::from(digit);
                if dotted {
                    fraction_digits += 1;
                    fraction_is_zero &= digit == 0;
                } else {
                    whole = whole.and_then(|w| w.checked_mul(10)?.checked_add(i64::from(digit)));
                }
            }
        }
    }
    let (num, lossy) = if fraction_is_zero {
        let n = whole.unwrap_or(0);
        (
            Num::Int(if negative { -n } else { n }),
            whole.is_none() || cut,
        )
    } else {
        let r = value / 10f64.powi(fraction_digits);
        (Num::Real(if negative { -r } else { r }), cut)
    };
    Some(Scanned { num, end: p, lossy })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether the finder passes over `data`, which holds no header, within
    /// 10 s.
    fn finds_nothing_in_time(data: Vec<u8>) -> bool {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut lex = Lexer::new(&data);
            let _ = tx.send(lex.find_next_obj().is_none());
        });
        rx.recv_timeout(std::time::Duration::from_secs(10))
            .expect("did not return within 10 s")
    }

    /// Every start inside a run of digits used to read to the end of the run.
    #[test]
    #[cfg_attr(target_family = "wasm", ignore = "needs a thread")]
    fn a_megabyte_of_digits_is_scanned_in_one_pass() {
        assert!(finds_nothing_in_time(vec![b'1'; 1 << 20]));
    }

    /// A minus sign inside a number does not end it, so a run of digits and
    /// minus signs is one number to the starts inside it.
    #[test]
    #[cfg_attr(target_family = "wasm", ignore = "needs a thread")]
    fn a_megabyte_of_digits_and_minus_signs_is_scanned_in_one_pass() {
        assert!(finds_nothing_in_time(b"1-".repeat(1 << 19)));
    }

    fn string_of(src: &[u8]) -> Vec<u8> {
        match Lexer::new(src).next_token() {
            Token::String(s) => s,
            other => panic!("not a string: {other:?}"),
        }
    }

    /// `\b` and `\f` are backspace and form feed. Read as the letters, an
    /// `/O` entry that holds one is the wrong key, and an encrypted PDF that
    /// opens with an empty password is reported password-protected.
    #[test]
    fn backspace_and_form_feed_escapes_are_decoded() {
        assert_eq!(string_of(b"(a\\bb\\fc)"), b"a\x08b\x0cc");
    }

    /// A short octal escape ended where the next byte is not a digit, and
    /// that byte was dropped: the `)` after `\0` closed nothing, and the
    /// string ran on into the rest of the file.
    #[test]
    fn a_short_octal_escape_does_not_eat_the_next_byte() {
        let mut lex = Lexer::new(b"(a\\0) /Next");
        assert_eq!(lex.next_token(), Token::String(b"a\0".to_vec()));
        assert_eq!(lex.next_token(), Token::Name("Next".into()));
        assert_eq!(string_of(b"(\\12x)"), b"\nx");
        assert_eq!(string_of(b"(\\1234)"), b"S4");
        assert_eq!(string_of(b"(\\8)"), b"8");
    }

    /// The numbers of an `N G obj` header are read as pdf.js reads them: a sign
    /// or a dot with no digit after it is 0, so a viewer that goes by the
    /// cross-reference table shows `5 - obj` as `5 0 obj`.
    #[test]
    fn header_numbers_are_read_as_pdf_js_reads_them() {
        let found = |src: &[u8]| Lexer::new(src).find_next_obj().map(|(n, g, _)| (n, g));
        for src in [
            &b"5 - obj"[..],
            b"5 . obj",
            b"5 +0 obj",
            b"5 -- obj",
            b"5 -\r\n obj",
            b"5 -0 obj",
        ] {
            assert_eq!(
                found(src),
                Some((5, 0)),
                "{:?}",
                String::from_utf8_lossy(src)
            );
        }
        assert_eq!(found(b"5.0 2 obj"), Some((5, 2)));
        assert_eq!(found(b"+5 3 obj"), Some((5, 3)));
        // A minus sign among the digits is skipped.
        assert_eq!(found(b"5 0- obj"), Some((5, 0)));
        assert_eq!(found(b"5- 0 obj"), Some((5, 0)));
        assert_eq!(found(b"1-2 3-4 obj"), Some((12, 34)));
        // A number past 32 bits is no object number, not one cut to 32 bits.
        assert_ne!(found(b"4294967297 0 obj"), Some((1, 0)));
        // What pdf.js does not read as a whole number of 0 or more.
        for src in [
            &b"5 -1 obj"[..],
            b"5 -x obj",
            b"5 .5 obj",
            b"5 +obj",
            b"5 -/ obj",
        ] {
            assert_eq!(found(src), None, "{:?}", String::from_utf8_lossy(src));
        }
    }

    /// The token reader reads a number as the header does, so a reference
    /// `N G R` is read as pdf.js reads it: pdf.js has no real that is whole,
    /// no `-` that ends a number, and a sign or dot alone is 0.
    #[test]
    fn numbers_are_read_as_pdf_js_reads_them() {
        let mut lex = Lexer::new(b"5- 1-2 5.0 -.5 .25 - 7 . 8 -x");
        for want in [
            Token::Integer(5),
            Token::Integer(12),
            Token::Integer(5),
            Token::Real(-0.5),
            Token::Real(0.25),
            Token::Integer(0),
            Token::Integer(7),
            Token::Integer(0),
            Token::Integer(8),
            // A sign that no number follows is 0 and the byte after it is
            // read on its own.
            Token::Integer(0),
            Token::Eof,
        ] {
            assert_eq!(lex.next_token(), want);
        }
        let mut lex = Lexer::new(b"5 - R 6 0.0 R 7.0 +0 R");
        for want in [
            Token::Integer(5),
            Token::Integer(0),
            Token::R,
            Token::Integer(6),
            Token::Integer(0),
            Token::R,
            Token::Integer(7),
            Token::Integer(0),
            Token::R,
        ] {
            assert_eq!(lex.next_token(), want);
        }
    }

    #[test]
    fn an_object_after_a_long_digit_run_is_still_found() {
        let mut data = vec![b'9'; 5000];
        data.extend_from_slice(b"\n12 3 obj\n");
        let mut lex = Lexer::new(&data);
        assert_eq!(lex.find_next_obj().map(|(n, g, _)| (n, g)), Some((12, 3)));
    }
}
