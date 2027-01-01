//! The JSON tokens of RFC 8259, one at a time. Strict: no comments, no
//! leading zero or plus sign, no bare control character in a string. How the
//! tokens nest is for the reader of them to check.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum Kind {
    OpenObject,
    CloseObject,
    OpenArray,
    CloseArray,
    Colon,
    Comma,
    /// The quotes included.
    Str,
    Num,
    /// `true`, `false` or `null`.
    Literal,
}

/// The index of the first byte at or after `at` that is not JSON whitespace.
#[doc(hidden)]
pub fn skip_space(b: &[u8], mut at: usize) -> usize {
    while matches!(b.get(at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
        at += 1;
    }
    at
}

/// The token that starts at `at` (no whitespace is skipped) and the index past
/// it.
#[doc(hidden)]
pub fn token(b: &[u8], at: usize) -> Result<(Kind, usize), &'static str> {
    let one = |kind| Ok((kind, at + 1));
    match *b.get(at).ok_or("unexpected end")? {
        b'{' => one(Kind::OpenObject),
        b'}' => one(Kind::CloseObject),
        b'[' => one(Kind::OpenArray),
        b']' => one(Kind::CloseArray),
        b':' => one(Kind::Colon),
        b',' => one(Kind::Comma),
        b'"' => Ok((Kind::Str, string(b, at)?)),
        b't' => literal(b, at, b"true"),
        b'f' => literal(b, at, b"false"),
        b'n' => literal(b, at, b"null"),
        b'-' | b'0'..=b'9' => Ok((Kind::Num, number(b, at).ok_or("bad number")?)),
        _ => Err("unexpected character"),
    }
}

fn literal(b: &[u8], at: usize, word: &[u8]) -> Result<(Kind, usize), &'static str> {
    if b[at..].starts_with(word) {
        Ok((Kind::Literal, at + word.len()))
    } else {
        Err("bad literal")
    }
}

/// The index past the string whose opening quote is at `at`.
fn string(b: &[u8], at: usize) -> Result<usize, &'static str> {
    let mut j = at + 1;
    loop {
        match *b.get(j).ok_or("unterminated string")? {
            b'"' => return Ok(j + 1),
            0..=0x1f => return Err("control character in a string"),
            b'\\' => match b.get(j + 1).ok_or("unterminated string")? {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => j += 2,
                b'u' => {
                    let hex = b.get(j + 2..j + 6).ok_or("bad escape")?;
                    if !hex.iter().all(u8::is_ascii_hexdigit) {
                        return Err("bad escape");
                    }
                    j += 6;
                }
                _ => return Err("bad escape"),
            },
            _ => j += 1,
        }
    }
}

/// The index past the digits at `at`, of which there is at least one.
fn digits(b: &[u8], at: usize) -> Option<usize> {
    let mut j = at;
    while b.get(j).is_some_and(u8::is_ascii_digit) {
        j += 1;
    }
    (j > at).then_some(j)
}

/// The index past the number that starts at `at`.
fn number(b: &[u8], at: usize) -> Option<usize> {
    let mut j = at;
    if b.get(j) == Some(&b'-') {
        j += 1;
    }
    if b.get(j) == Some(&b'0') {
        j += 1;
    } else {
        j = digits(b, j)?;
    }
    if b.get(j) == Some(&b'.') {
        j = digits(b, j + 1)?;
    }
    if matches!(b.get(j), Some(b'e' | b'E')) {
        j += 1;
        if matches!(b.get(j), Some(b'+' | b'-')) {
            j += 1;
        }
        j = digits(b, j)?;
    }
    Some(j)
}
