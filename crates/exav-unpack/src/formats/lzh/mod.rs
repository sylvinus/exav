//! The decoders of LHA's methods: `-lh0-`, `-lh1-`, `-lh4-` to `-lh7-`,
//! `-lhx-`, `-lzs-`, `-lz4-`, `-lz5-`, `-pm0-`, `-pm1-` and `-pm2-`. ARJ's
//! methods 1 to 3 are the `-lh6-` stream and ZOO's LZH is `-lh5-`.
//!
//! The bit layouts follow the `delharc` crate (MIT OR Apache-2.0, copyright
//! Rafal Michalski), whose tables `pm` carries.

mod huffman;
mod lh;
mod lh1;
mod pm;

use std::io::{self, Read};

/// A decoder's stop: the input ran out, the stream is not one the method can
/// hold, or reading it failed.
pub(crate) enum Fail {
    Eof,
    Bad(&'static str),
    Io(io::Error),
}

impl Fail {
    fn into_io(self) -> io::Error {
        match self {
            Fail::Eof => {
                io::Error::new(io::ErrorKind::UnexpectedEof, "failed to fill whole buffer")
            }
            Fail::Bad(why) => io::Error::new(
                io::ErrorKind::InvalidData,
                format!("while decompressing: {why}"),
            ),
            Fail::Io(e) => e,
        }
    }
}

type Res<T> = Result<T, Fail>;

/// Which decoder reads a member.
// Only LHA's header names a method; ARJ and ZOO have one each.
#[cfg_attr(not(feature = "lha"), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Method {
    Stored,
    Lzs,
    Lz5,
    Lh1,
    /// `-lh4-` and `-lh5-`.
    Lh5,
    /// `-lh6-` and `-lh7-`.
    Lh7,
    Lhx,
    Pm1,
    Pm2,
}

impl Method {
    /// The decoder of an LHA method id, if there is one.
    #[cfg(feature = "lha")]
    pub(crate) fn from_id(id: &[u8; 5]) -> Option<Method> {
        Some(match id {
            b"-lh0-" | b"-lz4-" | b"-pm0-" => Method::Stored,
            b"-lzs-" => Method::Lzs,
            b"-lz5-" => Method::Lz5,
            b"-lh1-" => Method::Lh1,
            b"-lh4-" | b"-lh5-" => Method::Lh5,
            b"-lh6-" | b"-lh7-" => Method::Lh7,
            b"-lhx-" => Method::Lhx,
            b"-pm1-" => Method::Pm1,
            b"-pm2-" => Method::Pm2,
            _ => return None,
        })
    }
}

/// The compressed stream, as bytes or as bits, most significant first.
struct Input<'a> {
    src: &'a mut dyn Read,
    buf: Box<[u8; 4096]>,
    at: usize,
    len: usize,
    /// The next bits, from the top; those below `bits` are zero.
    acc: u64,
    bits: u32,
    /// PMarc's streams go on in zeros past their end.
    zero_fill: bool,
}

impl<'a> Input<'a> {
    fn new(src: &'a mut dyn Read, zero_fill: bool) -> Self {
        Input {
            src,
            buf: Box::new([0; 4096]),
            at: 0,
            len: 0,
            acc: 0,
            bits: 0,
            zero_fill,
        }
    }

    /// What is buffered, reading more if nothing is. Empty at the end.
    fn buffered(&mut self) -> Res<&[u8]> {
        if self.at == self.len {
            self.at = 0;
            self.len = 0;
            loop {
                match self.src.read(&mut self.buf[..]) {
                    Ok(n) => {
                        self.len = n;
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(Fail::Io(e)),
                }
            }
        }
        Ok(&self.buf[self.at..self.len])
    }

    fn byte(&mut self) -> Res<u8> {
        let &b = self.buffered()?.first().ok_or(Fail::Eof)?;
        self.at += 1;
        Ok(b)
    }

    fn refill(&mut self) -> Res<()> {
        while self.bits <= 56 {
            match self.byte() {
                Ok(b) => {
                    self.acc |= u64::from(b) << (56 - self.bits);
                    self.bits += 8;
                }
                Err(Fail::Eof) => {
                    if self.zero_fill {
                        self.bits = 64;
                    }
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// The next `n` bits (1 to 32) without taking them, zeros past the end.
    fn peek(&mut self, n: u32) -> Res<u32> {
        if self.bits < n {
            self.refill()?;
        }
        Ok((self.acc >> (64 - n)) as u32)
    }

    /// Take `n` bits (at most 32).
    fn consume(&mut self, n: u32) -> Res<()> {
        if self.bits < n {
            self.refill()?;
            if self.bits < n {
                return Err(Fail::Eof);
            }
        }
        self.acc <<= n;
        self.bits -= n;
        Ok(())
    }

    /// Read `n` bits (at most 32) as a number.
    fn read(&mut self, n: u32) -> Res<u32> {
        if n == 0 {
            return Ok(0);
        }
        let v = self.peek(n)?;
        self.consume(n)?;
        Ok(v)
    }

    #[inline]
    fn bit(&mut self) -> Res<bool> {
        if self.bits == 0 {
            self.refill()?;
            if self.bits == 0 {
                return Err(Fail::Eof);
            }
        }
        let bit = self.acc >> 63 != 0;
        self.acc <<= 1;
        self.bits -= 1;
        Ok(bit)
    }
}

/// The history the matches copy from, a ring of a power of two.
struct Window {
    buf: Box<[u8]>,
    cursor: usize,
}

impl Window {
    fn new(size: usize, fill: u8) -> Self {
        Window {
            buf: vec![fill; size].into_boxed_slice(),
            cursor: 0,
        }
    }

    fn push(&mut self, byte: u8) {
        let mask = self.buf.len() - 1;
        self.buf[self.cursor & mask] = byte;
        self.cursor = self.cursor.wrapping_add(1);
    }

    /// Repeat the byte `distance` back, and give it.
    fn repeat(&mut self, distance: usize) -> u8 {
        let byte = self.buf[self.cursor.wrapping_sub(distance) & (self.buf.len() - 1)];
        self.push(byte);
        byte
    }

    /// The distance back to the ring's position `at`.
    fn distance_to(&self, at: usize) -> usize {
        self.cursor.wrapping_sub(at) & (self.buf.len() - 1)
    }
}

/// What a method's stream says next.
enum Token {
    Literal(u8),
    Copy { distance: usize, len: usize },
}

/// The history `-lz5-` starts from.
fn lz5_window() -> Window {
    let mut w = Window::new(4096, 0);
    let runs = (0..=255u8)
        .flat_map(|b| [b; 13])
        .chain(0..=255u8)
        .chain((0..=255u8).rev())
        .chain([0; 128])
        .chain([b' '; 110]);
    for (slot, b) in w.buf.iter_mut().zip(runs) {
        *slot = b;
    }
    w.cursor = 4096 - 18;
    w
}

enum Codec {
    Stored,
    Lzs,
    /// The flag bits of the tokens left in a group, under a marker bit.
    Lz5(u16),
    Lh1(Box<lh1::Lh1>),
    Lh(Box<lh::Lh>),
    Pm1(Box<pm::Pm1>),
    Pm2(Box<pm::Pm2>),
}

impl Codec {
    fn token(&mut self, input: &mut Input, window: &mut Window) -> Res<Token> {
        Ok(match self {
            Codec::Stored => Token::Literal(input.byte()?),
            Codec::Lzs => {
                if input.bit()? {
                    Token::Literal(input.read(8)? as u8)
                } else {
                    let at = input.read(11)? as usize;
                    let len = input.read(4)? as usize + 2;
                    Token::Copy {
                        distance: window.distance_to(at),
                        len,
                    }
                }
            }
            Codec::Lz5(flags) => {
                if *flags == 1 {
                    *flags = u16::from(input.byte()?) | 0x100;
                }
                let literal = *flags & 1 != 0;
                let token = if literal {
                    Token::Literal(input.byte()?)
                } else {
                    let (low, high) = (input.byte()?, input.byte()?);
                    let at = (usize::from(high & 0xf0) << 4) | usize::from(low);
                    Token::Copy {
                        distance: window.distance_to(at),
                        len: usize::from(high & 0x0f) + 3,
                    }
                };
                *flags >>= 1;
                token
            }
            Codec::Lh1(c) => c.token(input)?,
            Codec::Lh(c) => c.token(input)?,
            Codec::Pm1(c) => c.token(input)?,
            Codec::Pm2(c) => c.token(input)?,
        })
    }
}

/// One member's content, decoded as it is read, `size` bytes of it at most.
/// A stream that is damaged or ends early gives what decodes, then the error.
pub(crate) struct Decoder<'a> {
    input: Input<'a>,
    window: Window,
    codec: Codec,
    /// The distance and the length left of the match being copied.
    copy: (usize, usize),
    left: u64,
    failed: Option<(io::ErrorKind, String)>,
}

impl<'a> Decoder<'a> {
    pub(crate) fn new(method: Method, src: &'a mut dyn Read, size: u64) -> Self {
        let (codec, window) = match method {
            Method::Stored => (Codec::Stored, Window::new(1, 0)),
            Method::Lzs => {
                let mut w = Window::new(2048, b' ');
                w.cursor = 2048 - 17;
                (Codec::Lzs, w)
            }
            Method::Lz5 => (Codec::Lz5(1), lz5_window()),
            Method::Lh1 => (
                Codec::Lh1(Box::new(lh1::Lh1::new())),
                Window::new(4096, b' '),
            ),
            // The history bits and the bits of the offset code count.
            Method::Lh5 => lh_codec(14, 4),
            Method::Lh7 => lh_codec(17, 5),
            Method::Lhx => lh_codec(20, 5),
            Method::Pm1 => (Codec::Pm1(Box::new(pm::Pm1::new())), Window::new(16384, 0)),
            Method::Pm2 => (
                Codec::Pm2(Box::new(pm::Pm2::new())),
                Window::new(8192, b' '),
            ),
        };
        let zero_fill = method == Method::Pm1;
        Decoder {
            input: Input::new(src, zero_fill),
            window,
            codec,
            copy: (0, 0),
            left: size,
            failed: None,
        }
    }

    /// Fill `out`, which the member has bytes left for, with how much was
    /// written and what stopped it.
    fn decode(&mut self, out: &mut [u8]) -> (usize, Res<()>) {
        if let Codec::Stored = self.codec {
            return match self.input.buffered() {
                Ok([]) => (0, Err(Fail::Eof)),
                Ok(b) => {
                    let n = b.len().min(out.len());
                    out[..n].copy_from_slice(&b[..n]);
                    self.input.at += n;
                    (n, Ok(()))
                }
                Err(e) => (0, Err(e)),
            };
        }
        let mut n = 0;
        while n < out.len() {
            let byte = if self.copy.1 > 0 {
                if let Codec::Pm2(c) = &mut self.codec
                    && let Err(e) = c.rebuild_if_due(&mut self.input)
                {
                    return (n, Err(e));
                }
                self.copy.1 -= 1;
                self.window.repeat(self.copy.0)
            } else {
                match self.codec.token(&mut self.input, &mut self.window) {
                    Ok(Token::Literal(b)) => {
                        self.window.push(b);
                        b
                    }
                    Ok(Token::Copy { distance, len }) => {
                        self.copy = (distance, len);
                        continue;
                    }
                    Err(e) => return (n, Err(e)),
                }
            };
            match &mut self.codec {
                Codec::Pm1(c) => c.output(byte),
                Codec::Pm2(c) => c.output(byte),
                _ => {}
            }
            out[n] = byte;
            n += 1;
        }
        (n, Ok(()))
    }
}

fn lh_codec(history_bits: u32, offset_bits: u32) -> (Codec, Window) {
    (
        Codec::Lh(Box::new(lh::Lh::new(history_bits, offset_bits))),
        Window::new(1 << (history_bits - 1), b' '),
    )
}

impl Read for Decoder<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some((kind, why)) = &self.failed {
            return Err(io::Error::new(*kind, why.clone()));
        }
        let want = self.left.min(buf.len() as u64) as usize;
        if want == 0 {
            return Ok(0);
        }
        let (n, end) = self.decode(&mut buf[..want]);
        self.left -= n as u64;
        if let Err(e) = end {
            let e = e.into_io();
            self.failed = Some((e.kind(), e.to_string()));
            if n == 0 {
                return Err(e);
            }
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stream that ends early gives its decoded part, then the error.
    #[test]
    fn a_cut_stream_gives_what_decodes_then_the_error() {
        // Two literals of 9 bits each, then nothing.
        let data = [0b1010_0000, 0b1101_0000, 0b1000_0000];
        let mut src = &data[..];
        let mut dec = Decoder::new(Method::Lzs, &mut src, 100);
        let mut out = [0u8; 16];
        assert_eq!(dec.read(&mut out).unwrap(), 2);
        assert_eq!(&out[..2], b"AB");
        let e = dec.read(&mut out).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
        assert!(dec.read(&mut out).is_err());
    }

    /// The size the member declares bounds the output, inside a match too.
    #[test]
    fn output_stops_at_the_declared_size() {
        // A literal, then a match of 17 bytes one back.
        let mut bits = String::from("1");
        bits += &format!("{:08b}", b'x');
        bits += "0";
        bits += &format!("{:011b}{:04b}", 2048 - 17, 15);
        let data: Vec<u8> = bits
            .as_bytes()
            .chunks(8)
            .map(|c| {
                let v = c.iter().fold(0u8, |v, &b| (v << 1) | (b - b'0'));
                v << (8 - c.len())
            })
            .collect();
        let mut src = &data[..];
        let mut out = Vec::new();
        Decoder::new(Method::Lzs, &mut src, 5)
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(out, b"xxxxx");
    }
}
