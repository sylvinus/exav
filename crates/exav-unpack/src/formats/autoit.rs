//! Compiled AutoIt3 script extractor.
//!
//! AutoIt3 compiles a `.au3` script into a Windows executable; the compiled
//! script is embedded (usually a PE resource, often appended past the image) and
//! tagged with an `AU3!EA05` or `AU3!EA06` marker. Malware ships as compiled
//! AutoIt, so carving the embedded script back out lets the engine scan it.
//!
//! Implemented from the MIT-licensed **AutoIt-Ripper** reference
//! (<https://github.com/nazywam/AutoIt-Ripper>, MIT) and the public format.
//! After the marker, 16 bytes, then a run of `FILE` records: a 4-byte tag that
//! decrypts to `"FILE"`, subtype and name strings, sizes, a checksum, two
//! timestamps and the content, each field under its own key. A compressed
//! member is an `EA05`/`EA06` magic, a big-endian output size and an LZSS
//! bitstream. The two versions differ in:
//!
//! * **EA05** (older): a Mersenne-Twister keystream, byte strings, and a content
//!   key that adds the sum of the 16 bytes after the marker;
//! * **EA06** (newer): a floating-point PRNG keystream and UTF-16 strings.
//!
//! A compiled script (`>>>AUTOIT SCRIPT<<<`) is a token stream, turned back into
//! text in the form ClamAV writes it, so that the signatures written against
//! that form match (see [`decompile`]).
//!
//! Every read is bounds-checked, output grows dynamically (never pre-allocated
//! from an attacker size), and members are charged against the [`Budget`], so
//! hostile input can neither panic nor over-allocate.

use crate::*;

pub(crate) const MARKER_EA05: &[u8; 8] = b"AU3!EA05";
pub(crate) const MARKER_EA06: &[u8; 8] = b"AU3!EA06";

// AutoIt EA05 keystream seeds / XOR keys (format constants).
const KEY_FILE_TAG: u32 = 0x16FA; // decrypts the 4-byte record tag to "FILE"
const KEY_SUBTYPE_LEN: u32 = 0x29BC;
const KEY_SUBTYPE_DATA: u32 = 0xA25E;
const KEY_NAME_LEN: u32 = 0x29AC;
const KEY_NAME_DATA: u32 = 0xF25E;
const KEY_SIZE: u32 = 0x45AA;
#[cfg(test)]
const KEY_CRC: u32 = 0xC3D2;
const KEY_CONTENT: u32 = 0x22AF;

#[derive(Clone, Copy)]
enum Cipher {
    Mt,
    Lame,
}

/// What differs between the two versions of the record stream.
struct Version {
    cipher: Cipher,
    /// Strings are UTF-16, their length counted in characters.
    unicode: bool,
    /// The content key adds the sum of the 16 bytes after the marker.
    checksum: bool,
    file_tag: u32,
    subtype: (u32, u32),
    name: (u32, u32),
    size: u32,
    content: u32,
}

const EA05: Version = Version {
    cipher: Cipher::Mt,
    unicode: false,
    checksum: true,
    file_tag: KEY_FILE_TAG,
    subtype: (KEY_SUBTYPE_LEN, KEY_SUBTYPE_DATA),
    name: (KEY_NAME_LEN, KEY_NAME_DATA),
    size: KEY_SIZE,
    content: KEY_CONTENT,
};

const EA06: Version = Version {
    cipher: Cipher::Lame,
    unicode: true,
    checksum: false,
    file_tag: 0x18EE,
    subtype: (0xADBC, 0xB33F),
    name: (0xF820, 0xF479),
    size: 0x87BC,
    content: 0x2477,
};

/// The 16 bytes that come before the marker in a compiled script: in the
/// `SCRIPT` resource of an executable (EA06) and in the data appended to one
/// (EA05), as AutoIt-Ripper's constants and a published dump show.
const SCRIPT_GUID: [u8; 16] = [
    0xA3, 0x48, 0x4B, 0xBE, 0x98, 0x6C, 0x4A, 0xA9, 0x99, 0x4C, 0x53, 0x0A, 0x86, 0xD6, 0x48, 0x7D,
];

const fn after_guid(marker: &[u8; 8]) -> [u8; 24] {
    let mut out = [0u8; 24];
    let mut i = 0;
    while i < 24 {
        out[i] = if i < 16 {
            SCRIPT_GUID[i]
        } else {
            marker[i - 16]
        };
        i += 1;
    }
    out
}

/// What [`is_autoit`] searches an object for, and the length of the part
/// before the marker.
pub(crate) const GUID_EA05: [u8; 24] = after_guid(MARKER_EA05);
pub(crate) const GUID_EA06: [u8; 24] = after_guid(MARKER_EA06);
const GUID_LEN: usize = 16;

/// Whether an object starts with the marker, as a script saved by itself does.
pub(crate) fn starts_with_marker(head: &[u8]) -> bool {
    head.starts_with(MARKER_EA05) || head.starts_with(MARKER_EA06)
}

/// A compiled script: the marker at the object's start, or after the script
/// GUID in its start (a resource of the executable), in the bytes after an
/// executable's image (where a script of old is appended) or in the
/// executable's `SCRIPT` resource wherever that is. A marker alone elsewhere
/// is a string.
pub(crate) fn is_autoit(p: &crate::Probe) -> bool {
    starts_with_marker(p.head)
        || holds_guid(p.searched_start())
        || p.after_image().is_some_and(|(_, after)| holds_guid(&after))
        || script_resource(&|off, n| p.window(off, n))
}

fn holds_guid(hay: &[u8]) -> bool {
    memchr::memmem::find(hay, &GUID_EA05).is_some()
        || memchr::memmem::find(hay, &GUID_EA06).is_some()
}

/// Whether the `SCRIPT` resource (RCDATA) of the executable `window` reads
/// has the GUID and a marker at its start.
fn script_resource(window: &exav_pe_emu::pe::Window) -> bool {
    /// Bytes of the resource looked at: the GUID and the marker, and a little
    /// before them.
    const START: usize = 64;
    crate::pe_resource::named_resource_offsets(window, crate::pe_resource::RT_RCDATA, "SCRIPT")
        .is_some_and(|at| at.into_iter().any(|at| holds_guid(&window(at, START))))
}

/// Where the first marker of a compiled script is in `src`, and its version.
fn locate(src: &dyn ByteSource) -> Option<(usize, &'static Version)> {
    let head = src.window(0, MARKER_EA05.len());
    if let Some(v) = [(&MARKER_EA05[..], &EA05), (&MARKER_EA06[..], &EA06)]
        .into_iter()
        .find_map(|(m, v)| head.starts_with(m).then_some(v))
    {
        return Some((0, v));
    }
    // The first GUID that a marker follows, in one pass over the object.
    let len = src.len();
    let mut from = 0;
    while let Some(at) = src.find(&SCRIPT_GUID, from, len) {
        let marker = src.window(at + GUID_LEN, MARKER_EA05.len());
        if let Some(v) = [(&MARKER_EA05[..], &EA05), (&MARKER_EA06[..], &EA06)]
            .into_iter()
            .find_map(|(m, v)| (*marker == *m).then_some(v))
        {
            return Some((at + GUID_LEN, v));
        }
        from = at + 1;
    }
    None
}

/// The record stream of a script: the bytes of the object from `base`, just
/// past the marker, read as the records ask for them.
struct Body<'a> {
    src: &'a dyn ByteSource,
    base: usize,
}

impl Body<'_> {
    /// How many bytes there are from `pos` on.
    fn left(&self, pos: usize) -> usize {
        self.src.len().saturating_sub(self.base.saturating_add(pos))
    }

    /// Exactly `n` bytes from `pos`, `None` where the object ends first. Only
    /// for the few bytes of a field.
    fn get(&self, pos: usize, n: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        let w = self.src.window(self.base.checked_add(pos)?, n);
        (w.len() == n).then_some(w)
    }

    fn le32(&self, pos: usize) -> Option<u32> {
        Some(u32::from_le_bytes(
            self.get(pos, 4)?.as_ref().try_into().ok()?,
        ))
    }
}

#[inline]
fn be32(d: &[u8], p: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        crate::bytes::at(d, p, 4)?.try_into().ok()?,
    ))
}

/// The script of `src`, read from its marker on: one record at a time, so
/// only the record being decoded is held.
pub(crate) fn walk(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    crate::stream::entries(src, budget, visit, extract_autoit)
}

fn extract_autoit(src: &dyn ByteSource, budget: &mut Budget, visit: Sink) -> crate::Extracted {
    match locate(src) {
        Some((off, version)) => {
            let body = Body { src, base: off + 8 };
            records(&body, version, budget, visit)
        }
        None => Ok(None),
    }
}

/// Decode the record stream.
fn records(body: &Body, v: &Version, budget: &mut Budget, visit: Sink) -> crate::Extracted {
    let Some(first) = body.get(0, 16) else {
        return Ok(None);
    };
    let checksum: u32 = if v.checksum {
        first.iter().fold(0u32, |a, &b| a.wrapping_add(b as u32))
    } else {
        0
    };

    let mut pos = 16usize;
    let mut emitted = 0u32;
    while let Some(rec) = record(body, &mut pos, v) {
        // The subtype says what the member is; the name is only skipped.
        let subtype = text(body, &rec.subtype, v, v.subtype.1, budget)?;
        let enc = crate::stream::hold(
            "an AutoIt record",
            body.src,
            body.base + pos,
            rec.len,
            budget,
        )?;
        pos += rec.len;
        let mut content = enc.into_owned();
        xor(&mut content, checksum.wrapping_add(v.content), v.cipher);

        let cap = budget.reserve()?;
        let (content, complete) = if rec.compressed == 1 {
            match decompress(&content, cap as usize) {
                Some(v) => v,
                None if content.is_empty() => continue,
                None => {
                    budget.count_entry()?;
                    let e = Entry::unsupported(
                        "autoit-record".to_string(),
                        content.len() as u64,
                        false,
                        "AutoIt record in a compression exav does not read: not examined",
                    )
                    .of_kind(crate::tree::ReasonKind::Unsupported);
                    if let Some(r) = visit(e, budget) {
                        return Ok(Some(r));
                    }
                    continue;
                }
            }
        } else {
            (content, true)
        };
        let (out, mut unsupported) = match subtype.as_str() {
            ">>>AUTOIT SCRIPT<<<" => match decompile(&content, cap as usize) {
                Ok(text) => (text, None),
                // Not a token stream at all: the plain script older compilers
                // stored under this subtype.
                Err(None) => (content, None),
                Err(Some(text)) => (
                    text,
                    Some(
                        "AutoIt script token stream is malformed; the lines before it were scanned",
                    ),
                ),
            },
            ">AUTOIT UNICODE SCRIPT<" => (utf16le(&content).into_bytes(), None),
            _ => (content, None),
        };
        if !complete {
            unsupported = Some("AutoIt member ends early; the part decoded was scanned");
        }
        if out.len() < 4 {
            continue;
        }
        if out.len() as u64 > cap {
            let spent = out.len() as u64;
            let subtype = crate::tree::quoted(&subtype);
            budget.over_cap(cap, spent, format_args!("autoit member '{subtype}'"))?;
            continue;
        }

        budget.count_entry()?;
        budget.commit(out.len() as u64);
        let name = if subtype.contains("SCRIPT") || emitted == 0 {
            "autoit-script.au3".to_string()
        } else {
            format!("autoit-{:03}.au3", emitted + 1)
        };
        emitted += 1;
        let mut e = Entry::new(name, out);
        e.unsupported = unsupported;
        if let Some(r) = visit(e, budget) {
            return Ok(Some(r));
        }
    }
    Ok(None)
}

/// A string of a record's header: its encrypted characters, where they lie in
/// the body, and how many of them there are.
struct Span {
    at: usize,
    len: usize,
    chars: u32,
}

/// The string whose XOR-keyed length (keyed by `key`) is at `*pos`, advancing
/// `pos` past it. `None` where the object ends before it does.
fn span(body: &Body, pos: &mut usize, v: &Version, key: u32) -> Option<Span> {
    let chars = body.le32(*pos)? ^ key;
    *pos += 4;
    if (chars as i32) < 0 {
        return None;
    }
    let len = if v.unicode {
        chars as usize * 2
    } else {
        chars as usize
    };
    if len > body.left(*pos) {
        return None;
    }
    let at = *pos;
    *pos += len;
    Some(Span { at, len, chars })
}

/// The text of `s`, its characters keyed by their count plus `key`. `Err`
/// where they are more than can be held.
fn text(body: &Body, s: &Span, v: &Version, key: u32, budget: &Budget) -> Result<String, LimitHit> {
    let held = crate::stream::hold(
        "an AutoIt string",
        body.src,
        body.base + s.at,
        s.len,
        budget,
    )?;
    let mut bytes = held.into_owned();
    xor(&mut bytes, s.chars.wrapping_add(key), v.cipher);
    Ok(if v.unicode {
        utf16le(&bytes)
    } else {
        String::from_utf8_lossy(&bytes).into_owned()
    })
}

/// The header of a `FILE` record: the content that follows it is `len` bytes.
struct Record {
    subtype: Span,
    /// Whether the content is compressed (1).
    compressed: u8,
    len: usize,
}

/// The header of the record at `*pos`, advancing `pos` to its content. `None`
/// where the records end: a tag that is not `FILE`, a field the object ends
/// before. A content longer than what is left is what is left.
fn record(body: &Body, pos: &mut usize, v: &Version) -> Option<Record> {
    let mut tag = body.get(*pos, 4)?.to_vec();
    xor(&mut tag, v.file_tag, v.cipher);
    if tag != b"FILE" {
        return None;
    }
    *pos += 4;
    // The subtype says what the member is; the name is only skipped.
    let subtype = span(body, pos, v, v.subtype.0)?;
    span(body, pos, v, v.name.0)?;
    // Compressed flag (u8), compressed size, uncompressed size and checksum
    // (each XOR-keyed), then two 8-byte timestamps. The checksum is not
    // verified: a wrong one must not stop the content being scanned.
    let compressed = body.get(*pos, 1)?[0];
    *pos += 1;
    let len = (body.le32(*pos)? ^ v.size) as usize;
    *pos += 12 + 16;
    Some(Record {
        subtype,
        compressed,
        len: len.min(body.left(*pos)),
    })
}

/// The bytes of `src` that [`walk`] reads records from: the script's marker
/// and what follows it up to the end of the last record.
pub(crate) fn extent(src: &dyn ByteSource) -> Option<(u64, u64)> {
    let (off, version) = locate(src)?;
    let body = Body { src, base: off + 8 };
    body.get(0, 16)?;
    let mut end = 16;
    loop {
        let mut pos = end;
        let Some(rec) = record(&body, &mut pos, version) else {
            break;
        };
        end = pos + rec.len;
    }
    Some((off as u64, (body.base + end - off) as u64))
}

fn utf16le(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16_lossy(&units)
}

/// XOR `buf` in place with the version's keystream seeded by `seed`.
fn xor(buf: &mut [u8], seed: u32, cipher: Cipher) {
    match cipher {
        Cipher::Mt => mt_xor(buf, seed),
        Cipher::Lame => {
            let mut prng = Lame::new(seed);
            for b in buf.iter_mut() {
                *b ^= prng.next_byte();
            }
        }
    }
}

// --- AutoIt EA06 keystream (from AutoIt-Ripper lame.py, MIT) -----------------

/// A lagged-Fibonacci generator whose output is read through a double in
/// [0, 1), then scaled to a byte.
struct Lame {
    c0: usize,
    c1: usize,
    grp: [u32; 17],
}

impl Lame {
    fn new(mut seed: u32) -> Self {
        let mut grp = [0u32; 17];
        for g in grp.iter_mut() {
            seed = 1u32.wrapping_sub(seed.wrapping_mul(0x53A9_B4FB));
            *g = seed;
        }
        let mut l = Lame { c0: 0, c1: 10, grp };
        for _ in 0..9 {
            l.step();
        }
        l
    }

    fn step(&mut self) -> f64 {
        let r = self.grp[self.c0]
            .rotate_left(9)
            .wrapping_add(self.grp[self.c1].rotate_left(13));
        self.grp[self.c0] = r;
        self.c0 = if self.c0 == 0 { 16 } else { self.c0 - 1 };
        self.c1 = if self.c1 == 0 { 16 } else { self.c1 - 1 };
        let bits = (((r >> 12) | 0x3FF0_0000) as u64) << 32 | (r << 20) as u64;
        f64::from_bits(bits) - 1.0
    }

    fn next_byte(&mut self) -> u8 {
        self.step();
        (self.step() * 256.0) as u8
    }
}

// --- AutoIt Mersenne-Twister keystream (from AutoIt-Ripper mt.py, MIT) --------

/// XOR `buf` in place with AutoIt's MT keystream seeded by `seed` (symmetric).
fn mt_xor(buf: &mut [u8], seed: u32) {
    let mut mt = Mt::new(seed);
    for b in buf.iter_mut() {
        *b ^= mt.next_byte();
    }
}

struct Mt {
    state: [u32; 624],
    i: usize,
}

impl Mt {
    fn new(seed: u32) -> Self {
        let mut state = [0u32; 624];
        state[0] = seed;
        for i in 1..624 {
            let last = state[i - 1];
            state[i] = (i as u32).wrapping_add(0x6C07_8965u32.wrapping_mul(last ^ (last >> 30)));
        }
        Mt { state, i: 0 }
    }

    fn twist(&mut self) {
        let s = &mut self.state;
        for i in 0..227 {
            let mut v = s[i + 397];
            v ^= (s[i] ^ ((s[i + 1] ^ s[i]) & 0x7FFF_FFFE)) >> 1;
            if s[i + 1] & 1 != 0 {
                v ^= 0x9908_B0DF;
            }
            s[i] = v;
        }
        for i in 0..396 {
            let mut v = s[i];
            v ^= (s[i + 227] ^ ((s[i + 228] ^ s[i + 227]) & 0x7FFF_FFFE)) >> 1;
            if s[i + 228] & 1 != 0 {
                v ^= 0x9908_B0DF;
            }
            s[227 + i] = v;
        }
        let mut v = s[396];
        v ^= (s[623] ^ ((s[0] ^ s[623]) & 0x7FFF_FFFE)) >> 1;
        if s[0] & 1 != 0 {
            v ^= 0x9908_B0DF;
        }
        s[623] = v;
    }

    fn next_byte(&mut self) -> u8 {
        if self.i.is_multiple_of(624) {
            self.twist();
        }
        let mut r = self.state[self.i % 624];
        self.i += 1;
        r = ((((r >> 11) ^ r) & 0xFF3A_58AD) << 7) ^ (r >> 11) ^ r;
        r = (((r & 0xFFFF_DF8C) << 15) ^ r ^ ((((r & 0xFFFF_DF8C) << 15) ^ r) >> 18)) >> 1;
        (r & 0xFF) as u8
    }
}

// --- LZSS decompressor (from AutoIt-Ripper decompress.py, MIT) ----------------

/// MSB-first bit reader over a byte slice.
struct Bits<'a> {
    data: &'a [u8],
    bit: usize,
    err: bool,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Bits {
            data,
            bit: 0,
            err: false,
        }
    }
    fn get(&mut self, n: u32) -> u32 {
        let mut v = 0u32;
        for _ in 0..n {
            let byte = self.bit / 8;
            if byte >= self.data.len() {
                self.err = true;
                return 0;
            }
            let b = (self.data[byte] >> (7 - (self.bit % 8))) & 1;
            v = (v << 1) | b as u32;
            self.bit += 1;
        }
        v
    }
}

/// Read a match length via the variable-length ladder (min 3).
fn read_match_len(bits: &mut Bits) -> usize {
    // (base, bits, sentinel)
    const LADDER: &[(usize, u32, u32)] = &[
        (3, 2, 0b11),
        (6, 3, 0b111),
        (13, 5, 0b11111),
        (44, 8, 255),
        (299, 8, 255),
    ];
    let mut base = 3usize;
    let mut nbits = 2u32;
    let mut sentinel = 0b11u32;
    for &(b, nb, s) in LADDER {
        base = b;
        nbits = nb;
        sentinel = s;
        let add = bits.get(nb);
        if add != s {
            return base + add as usize;
        }
    }
    // Past the ladder: keep adding the last sentinel.
    let mut total = base;
    loop {
        total += sentinel as usize;
        let add = bits.get(nbits);
        if add != sentinel {
            return total + add as usize;
        }
    }
}

/// Decompress an `EA05`/`EA06` magic + big-endian size + LZSS bitstream,
/// bounded by `cap`. The magic sets the flag bit that marks a literal. The
/// flag is false when the stream ended before the size it declares.
fn decompress(content: &[u8], cap: usize) -> Option<(Vec<u8>, bool)> {
    let literal = match content.get(0..4)? {
        b"EA05" => 0,
        b"EA06" => 1,
        _ => return None,
    };
    let mut want = be32(content, 4)? as usize;
    if want == 0 {
        want = content.len();
    }
    let want = want.min(cap.saturating_add(1));

    let mut bits = Bits::new(&content[8..]);
    let mut out: Vec<u8> = Vec::new();
    while !bits.err && out.len() < want {
        if bits.get(1) == literal {
            let b = bits.get(8) as u8;
            if bits.err {
                break;
            }
            out.push(b);
        } else {
            let offset = bits.get(15) as usize;
            let len = read_match_len(&mut bits);
            if bits.err || offset == 0 || offset > out.len() || out.len() + len > want {
                break;
            }
            for _ in 0..len {
                let b = out[out.len() - offset];
                out.push(b);
            }
        }
    }
    let complete = out.len() >= want;
    Some((out, complete))
}

// --- Token stream to script text (token layout from AutoIt-Ripper, MIT) ------

/// Rebuild the text of a compiled script from its token stream, one line per
/// `0x7F` token, in the form ClamAV writes it, which is the form signatures
/// are written against. Observed on ClamAV's own output, byte for byte over
/// 38,000 lines of corpus scripts plus a crafted one for the rarer tokens:
///
/// * each token is followed by a space, except a user function's name, which
///   runs into the `(` after it; lines end with LF, and nothing is indented;
/// * keywords and built-in functions named by index are upper-cased; names
///   stored as text are written as stored;
/// * a 32-bit integer is `0x%08x`; a 64-bit one is its high word shifted up
///   plus its low word sign-extended, as `0x%016x`; a float is C's `%g`;
/// * a string is quoted without escaping, and each UTF-16 unit is written as
///   its low byte.
///
/// `Err(None)` when not even one line decodes, which is content that is not a
/// token stream; `Err(Some(text))` holds the lines before a malformed token.
/// Stops once past `cap` bytes; the caller reports that as a limit.
fn decompile(tokens: &[u8], cap: usize) -> Result<Vec<u8>, Option<Vec<u8>>> {
    use super::autoit_data::{FUNCTIONS, KEYWORDS};
    let fail = |out: Vec<u8>| Err(Some(out).filter(|o| !o.is_empty()));
    let mut t = Tokens { d: tokens, pos: 0 };
    let mut out = Vec::new();
    let Some(lines) = t.u32() else {
        return fail(out);
    };
    let mut line = 0u32;
    while line < lines && out.len() <= cap {
        let Some(op) = t.u8() else {
            return fail(out);
        };
        let ok = match op {
            0x7F => {
                line += 1;
                out.push(b'\n');
                continue;
            }
            0x00 | 0x01 => {
                let table: &[&str] = if op == 0 { &KEYWORDS } else { &FUNCTIONS };
                t.i32()
                    .and_then(|i| table.get(usize::try_from(i).ok()?))
                    .map(|name| out.extend(name.bytes().map(|b| b.to_ascii_uppercase())))
            }
            0x05 => t
                .u32()
                .map(|n| out.extend_from_slice(format!("0x{n:08x}").as_bytes())),
            0x10 => t.u64().map(|n| {
                let v = (n & !0xFFFF_FFFF).wrapping_add(n as u32 as i32 as i64 as u64);
                out.extend_from_slice(format!("0x{v:016x}").as_bytes());
            }),
            0x20 => t
                .f64()
                .map(|f| out.extend_from_slice(c_float_g(f).as_bytes())),
            0x30..=0x37 => {
                let prefix: &[u8] = match op {
                    0x32 => b"@",
                    0x33 => b"$",
                    0x35 => b".",
                    0x36 => b"\"",
                    _ => b"",
                };
                out.extend_from_slice(prefix);
                let ok = t.string(&mut out);
                if op == 0x36 {
                    out.push(b'"');
                }
                // A user function's name runs into its `(`.
                if op == 0x34 {
                    if ok.is_none() {
                        return fail(out);
                    }
                    continue;
                }
                ok
            }
            0x40..=0x58 => {
                out.extend_from_slice(OPERATORS[(op - 0x40) as usize].as_bytes());
                Some(())
            }
            _ => None,
        };
        if ok.is_none() {
            return fail(out);
        }
        out.push(b' ');
    }
    Ok(out)
}

const OPERATORS: [&str; 25] = [
    ",", "=", ">", "<", "<>", ">=", "<=", "(", ")", "+", "-", "/", "*", "&", "[", "]", "==", "^",
    "+=", "-=", "/=", "*=", "&=", "?", ":",
];

/// `f` as C's `printf("%g")` writes it: six significant digits, trailing zeros
/// dropped, exponent form below 1e-4 and from 1e6 with a signed exponent of at
/// least two digits.
fn c_float_g(f: f64) -> String {
    if !f.is_finite() {
        return match (f.is_nan(), f.is_sign_negative()) {
            (true, _) => "nan",
            (false, true) => "-inf",
            (false, false) => "inf",
        }
        .to_string();
    }
    let trim = |s: String| {
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.').to_string()
        } else {
            s
        }
    };
    // The exponent after rounding to six digits decides the form.
    let sci = format!("{f:.5e}");
    let (mantissa, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    if (-4..6).contains(&exp) {
        trim(format!("{f:.*}", (5 - exp) as usize))
    } else {
        let sign = if exp < 0 { '-' } else { '+' };
        format!("{}e{sign}{:02}", trim(mantissa.to_string()), exp.abs())
    }
}

struct Tokens<'a> {
    d: &'a [u8],
    pos: usize,
}

impl Tokens<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let b = self.d.get(self.pos..self.pos.checked_add(N)?)?;
        self.pos += N;
        b.try_into().ok()
    }
    fn u8(&mut self) -> Option<u8> {
        self.take::<1>().map(|b| b[0])
    }
    fn u32(&mut self) -> Option<u32> {
        self.take().map(u32::from_le_bytes)
    }
    fn i32(&mut self) -> Option<i32> {
        self.take().map(i32::from_le_bytes)
    }
    fn u64(&mut self) -> Option<u64> {
        self.take().map(u64::from_le_bytes)
    }
    fn f64(&mut self) -> Option<f64> {
        self.take().map(f64::from_le_bytes)
    }

    /// A length in characters, then that many UTF-16 units XOR-keyed by it;
    /// the low byte of each is appended to `out`.
    fn string(&mut self, out: &mut Vec<u8>) -> Option<()> {
        let key = self.u32()?;
        let len = (key as usize).checked_mul(2)?;
        let raw = self.d.get(self.pos..self.pos.checked_add(len)?)?;
        self.pos += len;
        out.extend(raw.as_chunks::<2>().0.iter().map(|c| c[0] ^ key as u8));
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_autoit(data: &[u8]) -> bool {
        super::is_autoit(&crate::Probe::whole(data))
    }

    /// MT is symmetric, so encrypting == decrypting.
    fn mt_apply(plain: &[u8], seed: u32) -> Vec<u8> {
        let mut v = plain.to_vec();
        mt_xor(&mut v, seed);
        v
    }

    /// Build an EA05 blob with one stored (uncompressed) FILE record, per the
    /// AutoIt-Ripper layout (16-byte checksum region of zeros → checksum 0).
    fn build_ea05_stored(subtype: &[u8], script: &[u8]) -> Vec<u8> {
        let checksum = 0u32; // 16 zero bytes
        let mut d = Vec::new();
        d.extend_from_slice(MARKER_EA05);
        d.extend_from_slice(&[0u8; 16]); // checksum region
        d.extend_from_slice(&mt_apply(b"FILE", KEY_FILE_TAG)); // tag
        // subtype string
        d.extend_from_slice(&((subtype.len() as u32) ^ KEY_SUBTYPE_LEN).to_le_bytes());
        d.extend_from_slice(&mt_apply(
            subtype,
            (subtype.len() as u32).wrapping_add(KEY_SUBTYPE_DATA),
        ));
        // name string ("x")
        let name = b"x";
        d.extend_from_slice(&((name.len() as u32) ^ KEY_NAME_LEN).to_le_bytes());
        d.extend_from_slice(&mt_apply(
            name,
            (name.len() as u32).wrapping_add(KEY_NAME_DATA),
        ));
        // data header
        d.push(0); // comp = 0 (stored)
        d.extend_from_slice(&((script.len() as u32) ^ KEY_SIZE).to_le_bytes()); // csize
        d.extend_from_slice(&((script.len() as u32) ^ KEY_SIZE).to_le_bytes()); // usize
        d.extend_from_slice(&KEY_CRC.to_le_bytes()); // crc
        d.extend_from_slice(&[0u8; 16]); // two u64 timestamps
        d.extend_from_slice(&mt_apply(script, checksum.wrapping_add(KEY_CONTENT))); // content
        d
    }

    /// Encode `plain` as an all-literal EA05 LZSS stream ("EA05" + BE size + bits).
    fn ea05_all_literal(plain: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut cur = 0u8;
        let mut nbits = 0u8;
        let push_bit = |bit: u8, bytes: &mut Vec<u8>, cur: &mut u8, nbits: &mut u8| {
            *cur = (*cur << 1) | (bit & 1);
            *nbits += 1;
            if *nbits == 8 {
                bytes.push(*cur);
                *cur = 0;
                *nbits = 0;
            }
        };
        for &b in plain {
            push_bit(0, &mut bytes, &mut cur, &mut nbits); // literal flag
            for k in (0..8).rev() {
                push_bit((b >> k) & 1, &mut bytes, &mut cur, &mut nbits);
            }
        }
        if nbits != 0 {
            cur <<= 8 - nbits;
            bytes.push(cur);
        }
        bytes.push(0); // trailing slack
        let mut out = Vec::new();
        out.extend_from_slice(b"EA05");
        out.extend_from_slice(&(plain.len() as u32).to_be_bytes());
        out.extend_from_slice(&bytes);
        out
    }

    #[test]
    fn mt_keystream_is_symmetric() {
        let plain = b"MALWARETEST keystream roundtrip";
        assert_eq!(mt_apply(&mt_apply(plain, 0x1234), 0x1234), plain);
    }

    #[test]
    fn stored_script_extracted() {
        let script = b"; AutoIt\nMsgBox(0, \"x\", \"MALWARETEST\")\n";
        let blob = build_ea05_stored(b">>>AUTOIT SCRIPT<<<", script);
        assert!(is_autoit(&blob));
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Autoit, &blob, &mut budget).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "autoit-script.au3");
        assert_eq!(entries[0].data, script);
    }

    /// A script is read from its marker on, a record at a time, whatever the
    /// size of the object: one far over `--max-object-bytes` is read as it is
    /// held.
    #[test]
    fn a_script_past_the_object_limit_is_read_where_it_lies() {
        use crate::source::BlockCache;
        use std::io::Cursor;
        let script = b"; AutoIt\nMsgBox(0, \"x\", \"MALWARETEST\")\n";
        let mut blob = vec![b'.'; 3000];
        blob.extend_from_slice(&SCRIPT_GUID);
        blob.extend_from_slice(&build_ea05_stored(b">>>AUTOIT SCRIPT<<<", script));
        blob.resize(blob.len() + (1 << 20), 0x90);
        let limits = Limits {
            max_buffer_bytes: 64 * 1024,
            ..Limits::default()
        };
        let cache = BlockCache::with_sizes(Cursor::new(blob), 4096, 16 * 4096).unwrap();
        let entries =
            extract(Format::Autoit, &cache, &mut Budget::new(limits)).expect("read where it lies");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].data, script);
    }

    /// The script is read from the marker after the GUID, not from a string
    /// of the same bytes before it (the strings of the program that runs it).
    #[test]
    fn a_marker_with_no_guid_before_the_script_is_not_where_it_is_read() {
        let script = b"; AutoIt\nMsgBox(0, \"x\", \"MALWARETEST\")\n";
        let blob = build_ea05_stored(b">>>AUTOIT SCRIPT<<<", script);
        let mut data = b"MZ".to_vec();
        data.resize(100, 0);
        data.extend_from_slice(MARKER_EA06);
        data.extend_from_slice(b"strings of the interpreter");
        data.resize(400, 0);
        data.extend_from_slice(&SCRIPT_GUID);
        data.extend_from_slice(&blob);
        assert!(is_autoit(&data));
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Autoit, &data, &mut budget).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].data, script);
        // The same without the GUID is a string and a file with no script.
        data.drain(400..400 + SCRIPT_GUID.len());
        assert!(!is_autoit(&data));
        let mut budget = Budget::new(Limits::default());
        assert!(
            extract(Format::Autoit, &data, &mut budget)
                .unwrap()
                .is_empty()
        );
    }

    /// A record that the file ends inside is read as far as it goes, and one in
    /// a compression with another magic is said.
    #[test]
    fn a_cut_record_is_read_and_an_unknown_compression_is_said() {
        let script = b"; AutoIt\nMsgBox(0, \"x\", \"MALWARETEST\")\n";
        let read = |blob: &[u8]| {
            let mut budget = Budget::new(Limits::default());
            extract(Format::Autoit, &blob, &mut budget).unwrap()
        };
        let mut blob = build_ea05_stored(b">>>AUTOIT SCRIPT<<<", script);
        blob.truncate(blob.len() - 3);
        let got = read(&blob);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].data, script[..script.len() - 3]);

        let mut blob = build_ea05_stored(b">>>AUTOIT SCRIPT<<<", b"JB01 and the rest");
        // The compression flag, before two sizes, a checksum and two times.
        let flag = blob.len() - 17 - 29;
        assert_eq!(blob[flag], 0);
        blob[flag] = 1;
        let got = read(&blob);
        assert_eq!(got.len(), 1);
        assert!(got[0].unsupported.is_some());
    }

    #[test]
    fn lzss_literal_roundtrip() {
        let plain = b"MALWARETEST-lzss-literal-stream";
        let stream = ea05_all_literal(plain);
        let (out, complete) = decompress(&stream, 1 << 20).unwrap();
        assert_eq!(out, plain);
        assert!(complete);
        let (_, complete) = decompress(&stream[..stream.len() - 6], 1 << 20).unwrap();
        assert!(!complete, "a cut stream says so");
    }

    #[test]
    fn compressed_script_extracted() {
        let script = b"Run(\"calc.exe\") ; MALWARETEST inside compressed EA05";
        let comp = ea05_all_literal(script);
        // Build a compressed FILE record.
        let mut d = Vec::new();
        d.extend_from_slice(MARKER_EA05);
        d.extend_from_slice(&[0u8; 16]);
        d.extend_from_slice(&mt_apply(b"FILE", KEY_FILE_TAG));
        d.extend_from_slice(&KEY_SUBTYPE_LEN.to_le_bytes()); // empty subtype
        d.extend_from_slice(&KEY_NAME_LEN.to_le_bytes()); // empty name
        d.push(1); // compressed
        d.extend_from_slice(&((comp.len() as u32) ^ KEY_SIZE).to_le_bytes());
        d.extend_from_slice(&((script.len() as u32) ^ KEY_SIZE).to_le_bytes());
        d.extend_from_slice(&KEY_CRC.to_le_bytes());
        d.extend_from_slice(&[0u8; 16]);
        d.extend_from_slice(&mt_apply(&comp, KEY_CONTENT)); // checksum 0
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Autoit, &d, &mut budget).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].data, script);
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The EA06 keystream, against AutoIt-Ripper's `LAME` seeded with the tag key.
    #[test]
    fn ea06_keystream_matches_the_reference() {
        let mut ks = [0u8; 16];
        xor(&mut ks, EA06.file_tag, Cipher::Lame);
        assert_eq!(ks.to_vec(), unhex("2d0a8617b6b371a0071084f7e5bae729"));
    }

    /// A token stream and its text in ClamAV's form: keywords and a function
    /// by index, a function by name, quotes inside a string, integers and
    /// floats.
    const TOKENS: &str = "04000000001c0000003301000000590041013a00000047360c000000670069007e006200690060003f003e0022006800600060004036030000006a006d0077004036040000004600610061007400487f00040000003301000000590000050000007f31060000004b0055004100440049005e00470500000000403611000000620070006800310033005c0050005d004600500043005400450054004200450033004020000000000000f83f4020408cb5781daf1544487f00080000007f";
    const SOURCE: &str = "LOCAL $X = DLLCALL ( \"kernel32.dll\" , \"int\" , \"Beep\" ) \nIF $X THEN \nMSGBOX ( 0x00000000 , \"say \"MALWARETEST\"\" , 1.5 , 1e+20 ) \nENDIF \n";

    #[test]
    fn tokens_decompile_as_clamav_writes_them() {
        assert_eq!(
            decompile(&unhex(TOKENS), 1 << 20).unwrap(),
            SOURCE.as_bytes()
        );
        let cut = unhex(TOKENS);
        match decompile(&cut[..cut.len() - 3], 1 << 20) {
            Err(Some(text)) => assert!(text.starts_with(b"LOCAL $X")),
            other => panic!("the lines before the cut are kept: {other:?}"),
        }
        assert!(matches!(
            decompile(b"; plain script text", 1 << 20),
            Err(None)
        ));
    }

    /// The rarer tokens, against what ClamAV wrote for a crafted script: 64-bit
    /// integers (whose low word it sign-extends), floats as `%g`, a user
    /// function's name running into its `(`, and a non-ASCII character as the
    /// low byte of its UTF-16 unit.
    #[test]
    fn rare_tokens_render_as_clamav_writes_them() {
        let mut t = 1u32.to_le_bytes().to_vec();
        for v in [
            0xffff_ffffu64,
            0x1_0000_0002,
            0x1234_5678_9abc_def0,
            0x8000_0000,
            5,
        ] {
            t.push(0x10);
            t.extend_from_slice(&v.to_le_bytes());
        }
        for f in [6.0f64, 0.5, 1e20, 123456.789, -2.5, 1e-7, 1.2345678] {
            t.push(0x20);
            t.extend_from_slice(&f.to_le_bytes());
        }
        let key = 3u32;
        t.push(0x34);
        t.extend_from_slice(&key.to_le_bytes());
        for c in "F\u{2014}N".encode_utf16() {
            t.extend_from_slice(&(c ^ key as u16).to_le_bytes());
        }
        t.extend_from_slice(&[0x47, 0x48, 0x7F]);
        let want = b"0xffffffffffffffff 0x0000000100000002 0x123456779abcdef0 \
            0xffffffff80000000 0x0000000000000005 6 0.5 1e+20 123457 -2.5 1e-07 \
            1.23457 F\x14N( ) \n";
        assert_eq!(decompile(&t, 1 << 20).unwrap(), want);
    }

    /// A whole EA06 record: the tag, UTF-16 subtype and name, and a compressed
    /// token stream, all under the EA06 keystream, come out as source text.
    #[test]
    fn ea06_script_is_extracted_as_source() {
        let lame = |b: &[u8], seed: u32| {
            let mut v = b.to_vec();
            xor(&mut v, seed, Cipher::Lame);
            v
        };
        let utf16 = |s: &str| {
            s.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<u8>>()
        };
        let comp = ea06_all_literal(&unhex(TOKENS));
        let mut d = MARKER_EA06.to_vec();
        d.extend_from_slice(&[0x5a; 16]); // not summed into any key for EA06
        d.extend_from_slice(&lame(b"FILE", EA06.file_tag));
        for (s, keys) in [(">>>AUTOIT SCRIPT<<<", EA06.subtype), ("s.au3", EA06.name)] {
            let n = s.encode_utf16().count() as u32;
            d.extend_from_slice(&(n ^ keys.0).to_le_bytes());
            d.extend_from_slice(&lame(&utf16(s), n.wrapping_add(keys.1)));
        }
        d.push(1);
        d.extend_from_slice(&(comp.len() as u32 ^ EA06.size).to_le_bytes());
        d.extend_from_slice(&[0; 8 + 16]);
        d.extend_from_slice(&lame(&comp, EA06.content));
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Autoit, &d, &mut budget).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].unsupported, None);
        assert_eq!(entries[0].data, SOURCE.as_bytes());
    }

    /// An EA06 file of `(subtype, compressed content)` records, as
    /// [`ea06_script_is_extracted_as_source`] lays one out.
    fn ea06_blob(records: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let lame = |b: &[u8], seed: u32| {
            let mut v = b.to_vec();
            xor(&mut v, seed, Cipher::Lame);
            v
        };
        let mut d = MARKER_EA06.to_vec();
        d.extend_from_slice(&[0x5a; 16]);
        for (subtype, comp) in records {
            d.extend_from_slice(&lame(b"FILE", EA06.file_tag));
            for (s, keys) in [(*subtype, EA06.subtype), ("src.bin", EA06.name)] {
                let utf16: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
                let n = s.encode_utf16().count() as u32;
                d.extend_from_slice(&(n ^ keys.0).to_le_bytes());
                d.extend_from_slice(&lame(&utf16, n.wrapping_add(keys.1)));
            }
            d.push(1);
            d.extend_from_slice(&(comp.len() as u32 ^ EA06.size).to_le_bytes());
            d.extend_from_slice(&[0; 8 + 16]);
            d.extend_from_slice(&lame(comp, EA06.content));
        }
        d
    }

    /// A file the script installs (`FileInstall`) is a member of its own, the
    /// bytes exactly as stored.
    #[test]
    fn an_ea06_installed_file_is_extracted_whole() {
        let payload: Vec<u8> = b"MZ installed payload "
            .iter()
            .copied()
            .cycle()
            .take(3000)
            .collect();
        let blob = ea06_blob(&[
            (">>>AUTOIT SCRIPT<<<", ea06_all_literal(&unhex(TOKENS))),
            ("C:\\Users\\Public\\payload.exe", ea06_all_literal(&payload)),
        ]);
        let entries = extract(Format::Autoit, &blob, &mut Budget::new(Limits::default())).unwrap();
        assert_eq!(
            entries.len(),
            2,
            "{:?}",
            entries.iter().map(|e| &e.name).collect::<Vec<_>>()
        );
        assert_eq!(entries[0].data, SOURCE.as_bytes());
        assert_eq!(entries[1].unsupported, None);
        assert!(entries[1].data == payload, "the installed file differs");
    }

    /// An executable keeps its script in the `SCRIPT` resource, wherever the
    /// file puts it, past the start that detection searches too. The same bytes
    /// in a resource of another name, or a `SCRIPT` that does not start with
    /// them, are not a script there.
    #[test]
    fn a_script_resource_is_found_past_the_start() {
        use crate::pe_resource::tests::pe_with_text_resource;
        let blob = ea06_blob(&[(">>>AUTOIT SCRIPT<<<", ea06_all_literal(&unhex(TOKENS)))]);
        let resource = [&SCRIPT_GUID[..], &blob].concat();
        let raw = crate::DETECT_HEAD + 512;
        let detects = |name: &str, data: &[u8]| {
            let pe = pe_with_text_resource(raw, 10, name, data);
            crate::detect(&pe) == Some(Format::Autoit)
        };
        assert!(detects("SCRIPT", &resource));
        assert!(!detects("SCRIPTS", &resource));
        assert!(!detects("SCRIPT", &blob));
    }

    /// What the reader takes records from ends with the last of them, behind
    /// the script GUID of a resource as at the start of a file, and not at the
    /// end of the file.
    #[test]
    fn the_extent_ends_with_the_last_record() {
        let blob = ea06_blob(&[
            (">>>AUTOIT SCRIPT<<<", ea06_all_literal(&unhex(TOKENS))),
            ("C:\\payload.exe", ea06_all_literal(&[7u8; 300])),
        ]);
        let more = |d: &[u8]| [d, &[0x55u8; 3000][..]].concat();
        assert_eq!(
            extent(&more(&blob)),
            Some((0, blob.len() as u64)),
            "marker at the start"
        );
        let stub = vec![0x90u8; 700];
        let hosted = [stub.as_slice(), &SCRIPT_GUID, &blob].concat();
        let at = (stub.len() + GUID_LEN) as u64;
        assert_eq!(
            extent(&more(&hosted)),
            Some((at, blob.len() as u64)),
            "marker after the GUID"
        );
        // Cut inside the last record: what is left of it is read.
        let cut = &blob[..blob.len() - 5];
        assert_eq!(extent(&cut), Some((0, cut.len() as u64)));
        // No marker, no script.
        assert_eq!(extent(&stub), None);
    }

    /// A member whose compressed stream stops half way is scanned as far as it
    /// decoded, and reported: what comes out is a prefix of what went in.
    #[test]
    fn an_ea06_member_cut_short_is_kept_and_reported() {
        let payload: Vec<u8> = (0..4000u32).map(|i| (i * 7 % 251) as u8).collect();
        let mut comp = ea06_all_literal(&payload);
        comp.truncate(comp.len() / 2);
        let blob = ea06_blob(&[("C:\\x.bin", comp)]);
        let entries = extract(Format::Autoit, &blob, &mut Budget::new(Limits::default())).unwrap();
        assert_eq!(entries.len(), 1);
        let e = &entries[0];
        assert!(e.unsupported.is_some(), "the cut was not reported");
        assert!(e.data.len() > 1000, "{} bytes kept", e.data.len());
        assert!(
            payload.starts_with(&e.data),
            "what was kept is not the start of the member"
        );
    }

    /// [`ea05_all_literal`] with EA06's literal flag (1) and magic.
    fn ea06_all_literal(plain: &[u8]) -> Vec<u8> {
        let mut bits: Vec<u8> = Vec::new();
        for &b in plain {
            bits.push(1);
            bits.extend((0..8).rev().map(|k| (b >> k) & 1));
        }
        bits.resize(bits.len().div_ceil(8) * 8 + 8, 0);
        let mut out = b"EA06".to_vec();
        out.extend_from_slice(&(plain.len() as u32).to_be_bytes());
        let packed = bits.as_slice().chunks(8);
        out.extend(packed.map(|c| c.iter().fold(0u8, |a, &b| a << 1 | b)));
        out
    }

    #[test]
    fn truncated_and_garbage_no_panic() {
        for cut in 0..40usize {
            let full = build_ea05_stored(b"x", b"MALWARETEST short");
            let mut budget = Budget::new(Limits::default());
            let _ = extract(Format::Autoit, &&full[..cut.min(full.len())], &mut budget).unwrap();
        }
        let mut budget = Budget::new(Limits::default());
        assert!(
            extract(Format::Autoit, b"not autoit", &mut budget)
                .unwrap()
                .is_empty()
        );
    }
}
