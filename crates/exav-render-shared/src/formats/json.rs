//! A JSON reader for glTF's document: bounded in depth and in size, the
//! only thing it does. Numbers are `f64`; a duplicate key keeps its first
//! value on lookup.

use super::json_lex::{Kind, skip_space, token};

/// Nesting deeper than this is refused: glTF's own never passes ten.
const MAX_DEPTH: usize = 64;

/// Values (of every kind) a document may hold. Each takes tens of bytes,
/// while a bare `1,` takes two of the file.
const MAX_VALUES: usize = 2_000_000;

#[derive(Debug, Clone, PartialEq)]
#[doc(hidden)]
pub enum Value {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Value>),
    Obj(Vec<(String, Value)>),
}

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Obj(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn array(&self) -> &[Value] {
        match self {
            Value::Arr(items) => items,
            _ => &[],
        }
    }

    pub fn str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn f64(&self) -> Option<f64> {
        match self {
            Value::Num(n) => Some(*n),
            _ => None,
        }
    }

    pub fn bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// A whole number from 0 to 2^53.
    pub fn usize(&self) -> Option<usize> {
        let n = self.f64()?;
        (n >= 0.0 && n.fract() == 0.0 && n <= 9_007_199_254_740_992.0).then_some(n as usize)
    }

    /// Exactly `n` numbers.
    pub fn numbers(&self, n: usize) -> Option<Vec<f64>> {
        let items = match self {
            Value::Arr(items) if items.len() == n => items,
            _ => return None,
        };
        items.iter().map(Value::f64).collect()
    }
}

#[doc(hidden)]
pub fn parse(bytes: &[u8]) -> Result<Value, &'static str> {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let mut p = Parser {
        b: bytes,
        at: 0,
        values: 0,
    };
    let v = p.value(0)?;
    if skip_space(p.b, p.at) != p.b.len() {
        return Err("data after the document");
    }
    Ok(v)
}

struct Parser<'a> {
    b: &'a [u8],
    at: usize,
    values: usize,
}

impl<'a> Parser<'a> {
    /// The next token and its bytes.
    fn next(&mut self) -> Result<(Kind, &'a [u8]), &'static str> {
        let start = skip_space(self.b, self.at);
        let (kind, end) = token(self.b, start)?;
        self.at = end;
        Ok((kind, &self.b[start..end]))
    }

    /// Passes the punctuation `byte` if it is next.
    fn eat(&mut self, byte: u8) -> bool {
        self.at = skip_space(self.b, self.at);
        let is = self.b.get(self.at) == Some(&byte);
        self.at += usize::from(is);
        is
    }

    fn value(&mut self, depth: usize) -> Result<Value, &'static str> {
        if depth > MAX_DEPTH {
            return Err("nested too deep");
        }
        self.values += 1;
        if self.values > MAX_VALUES {
            return Err("too many values");
        }
        let (kind, text) = self.next()?;
        match kind {
            Kind::OpenObject => {
                let mut members = Vec::new();
                if self.eat(b'}') {
                    return Ok(Value::Obj(members));
                }
                loop {
                    let (Kind::Str, key) = self.next()? else {
                        return Err("expected a key");
                    };
                    let key = decode(key)?;
                    if !self.eat(b':') {
                        return Err("expected a colon");
                    }
                    members.push((key, self.value(depth + 1)?));
                    if self.eat(b'}') {
                        return Ok(Value::Obj(members));
                    }
                    if !self.eat(b',') {
                        return Err("expected a comma or a brace");
                    }
                }
            }
            Kind::OpenArray => {
                let mut items = Vec::new();
                if self.eat(b']') {
                    return Ok(Value::Arr(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    if self.eat(b']') {
                        return Ok(Value::Arr(items));
                    }
                    if !self.eat(b',') {
                        return Err("expected a comma or a bracket");
                    }
                }
            }
            Kind::Str => Ok(Value::Str(decode(text)?)),
            Kind::Literal => Ok(match text {
                b"true" => Value::Bool(true),
                b"false" => Value::Bool(false),
                _ => Value::Null,
            }),
            Kind::Num => {
                let n: f64 = std::str::from_utf8(text)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or("bad number")?;
                if n.is_finite() {
                    Ok(Value::Num(n))
                } else {
                    Err("number out of range")
                }
            }
            _ => Err("unexpected character"),
        }
    }
}

/// What a string token, quotes included, stands for.
fn decode(token: &[u8]) -> Result<String, &'static str> {
    let body = &token[1..token.len() - 1];
    let mut out: Vec<u8> = Vec::new();
    let mut at = 0;
    while let Some(&c) = body.get(at) {
        at += 1;
        if c != b'\\' {
            out.push(c);
            continue;
        }
        let e = *body.get(at).ok_or("bad escape")?;
        at += 1;
        match e {
            b'b' => out.push(8),
            b'f' => out.push(12),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'u' => {
                let mut unit = hex4(body, at)?;
                at += 4;
                if (0xd800..0xdc00).contains(&unit) && body[at..].starts_with(b"\\u") {
                    let low = hex4(body, at + 2)?;
                    if (0xdc00..0xe000).contains(&low) {
                        unit = 0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00);
                        at += 6;
                    }
                }
                let ch = char::from_u32(unit).unwrap_or('\u{fffd}');
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
            // `"`, `\` or `/`: the lexer lets no other through.
            _ => out.push(e),
        }
    }
    String::from_utf8(out).map_err(|_| "string is not UTF-8")
}

/// The number the four hex digits at `at` write.
fn hex4(b: &[u8], at: usize) -> Result<u32, &'static str> {
    let digits = b.get(at..at + 4).ok_or("bad escape")?;
    digits.iter().try_fold(0, |n, &d| {
        Ok(n * 16 + (d as char).to_digit(16).ok_or("bad escape")?)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_it_is_given() {
        let v =
            parse(br#" {"a":[1,-2.5e1,true,null],"b":{"c":"x\u00e9\ud83d\ude00\n"}} "#).unwrap();
        assert_eq!(v.get("a").unwrap().array()[1], Value::Num(-25.0));
        assert_eq!(
            v.get("b").unwrap().get("c").unwrap().str(),
            Some("x\u{e9}\u{1f600}\n")
        );
    }

    #[test]
    fn refuses_what_is_not_json_without_panicking() {
        for bad in [
            &b""[..],
            b"{",
            b"[1,]",
            b"{\"a\" 1}",
            b"\"abc",
            b"\"\\x\"",
            b"1e999",
            b"[1] 2",
            b"\"\\u12\"",
            b"nul",
            b"tru",
        ] {
            assert!(parse(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn numbers_are_those_of_rfc_8259() {
        for bad in [
            "01", "-01", "00", "1.", "-.5", ".5", "+1", "1e", "1.e3", "-", "1-2",
        ] {
            assert!(parse(format!("[{bad}]").as_bytes()).is_err(), "{bad}");
        }
        let v = parse(b"[0,-0,10,1.5,2E+2,1e-1]").unwrap();
        assert_eq!(v.numbers(6).unwrap(), [0.0, -0.0, 10.0, 1.5, 200.0, 0.1]);
    }

    #[test]
    fn nesting_is_bounded() {
        let deep = "[".repeat(10_000);
        assert!(parse(deep.as_bytes()).is_err());
    }
}
