//! The LHA header reader and decoders against `delharc`, on the fixtures and on
//! mutants of them, and on streams made up here.
//!
//! Known differences, each allowed below:
//! - a damaged member: exav keeps what decoded before the error, `delharc`
//!   fails the whole read it was in;
//! - `-pm2-`: `delharc` reads the codes of the next stretch as soon as one
//!   ends, and before the first byte even of an empty member, so it can fail
//!   for want of codes nothing uses.

use super::lha_header::{self, Header};
use super::lzh::{Decoder, Method};
use delharc::decode::{Decoder as _, DecoderAny};
use delharc::{CompressionMethod, LhaHeader};
use std::io::Read;

const CHUNK: usize = 512;
/// The most of a member that is decoded and compared.
const MOST: u64 = 1 << 20;

/// What a decoder gave and whether it ended without an error.
fn oracle_decode(method: CompressionMethod, packed: &[u8], size: u64) -> (Vec<u8>, bool) {
    let mut dec = DecoderAny::new_from_compression(method, packed);
    let mut out = Vec::new();
    while (out.len() as u64) < size {
        let at = out.len();
        out.resize(at + CHUNK.min((size - at as u64) as usize), 0);
        if dec.fill_buffer(&mut out[at..]).is_err() {
            out.truncate(at);
            return (out, false);
        }
    }
    (out, true)
}

fn exav_decode(method: Method, packed: &[u8], size: u64) -> (Vec<u8>, bool) {
    let mut src = packed;
    let mut dec = Decoder::new(method, &mut src, size);
    let mut out = Vec::new();
    let mut buf = [0u8; CHUNK];
    loop {
        match dec.read(&mut buf) {
            Ok(0) => return (out, true),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(_) => return (out, false),
        }
    }
}

fn check_member(name: &str, id: &[u8; 5], packed: &[u8], size: u64) {
    let theirs = CompressionMethod::try_from(id)
        .ok()
        .filter(|&m| m != CompressionMethod::Lhd);
    let ours = Method::from_id(id);
    assert_eq!(theirs.is_some(), ours.is_some(), "{name}: {id:?}");
    let (Some(theirs), Some(ours)) = (theirs, ours) else {
        return;
    };
    let size = size.min(MOST);
    let want = oracle_decode(theirs, packed, size);
    let got = exav_decode(ours, packed, size);
    if want.1 {
        assert!(got.1, "{name}: {ours:?} failed after {} bytes", got.0.len());
        assert!(got.0 == want.0, "{name}: {ours:?} bytes differ");
    } else {
        assert!(
            got.0.starts_with(&want.0),
            "{name}: {ours:?} bytes differ before the error"
        );
        assert!(
            !got.1 || ours == Method::Pm2,
            "{name}: {ours:?} decoded {} bytes that delharc fails on",
            got.0.len()
        );
    }
}

/// Walk `data` with both readers. Returns how many members both read.
fn check_archive(name: &str, data: &[u8]) -> usize {
    let mut at = 0usize;
    let mut members = 0;
    while at < data.len() {
        let rest = &data[at..];
        let mut theirs_src = rest;
        let theirs = LhaHeader::read(&mut theirs_src);
        let mut ours_src = rest;
        let ours = lha_header::read(&mut ours_src, rest.len() as u64, u64::MAX);
        let (theirs, ours): (LhaHeader, Header) = match (theirs, ours) {
            (Ok(Some(t)), Ok(Some(o))) => (t, o),
            (Ok(None), Ok(None)) | (Err(_), Err(_)) => break,
            (t, o) => panic!("{name} at {at}: delharc {t:?}, exav {o:?}"),
        };
        let len = rest.len() - theirs_src.len();
        assert_eq!(ours.len, len as u64, "{name} at {at}: header length");
        assert_eq!(ours.method, theirs.compression, "{name} at {at}");
        assert_eq!(ours.name, theirs.parse_pathname_to_str(), "{name} at {at}");
        assert_eq!(ours.is_directory, theirs.is_directory(), "{name} at {at}");
        assert_eq!(
            (ours.compressed_size, ours.original_size),
            (theirs.compressed_size, theirs.original_size),
            "{name} at {at}"
        );
        let body = &rest[len..];
        let packed = &body[..ours.compressed_size.min(body.len() as u64) as usize];
        if !ours.is_directory {
            check_member(name, &ours.method, packed, ours.original_size);
        }
        members += 1;
        at = (at + len).saturating_add(ours.compressed_size.min(data.len() as u64) as usize);
    }
    members
}

/// Deterministic pseudo-random numbers.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

/// Bytes written most significant bit first.
#[derive(Default)]
struct Bits {
    out: Vec<u8>,
    n: u32,
}

impl Bits {
    fn put(&mut self, value: usize, width: u32) {
        for i in (0..width).rev() {
            if self.n.is_multiple_of(8) {
                self.out.push(0);
            }
            let bit = ((value >> i) & 1) as u8;
            *self.out.last_mut().unwrap() |= bit << (7 - self.n % 8);
            self.n += 1;
        }
    }
}

/// The lengths of a complete code of `used` symbols out of `symbols`.
fn lengths(rng: &mut Rng, symbols: usize, used: usize, longest: u8) -> Vec<u8> {
    let mut leaves = vec![0u8];
    while leaves.len() < used {
        let i = rng.below(leaves.len());
        if leaves[i] < longest {
            leaves[i] += 1;
            let l = leaves[i];
            leaves.push(l);
        }
    }
    let mut out = vec![0u8; symbols];
    for l in leaves {
        loop {
            let s = rng.below(symbols);
            if out[s] == 0 {
                out[s] = l;
                break;
            }
        }
    }
    out
}

/// The canonical codes of `lengths`, `(code, length)` per symbol.
fn codes(lengths: &[u8]) -> Vec<(usize, u32)> {
    let mut out = vec![(0, 0); lengths.len()];
    let mut code = 0;
    for len in 1..=24u8 {
        code <<= 1;
        for (s, &l) in lengths.iter().enumerate() {
            if l == len {
                out[s] = (code, u32::from(len));
                code += 1;
            }
        }
    }
    out
}

fn put_length(bits: &mut Bits, len: u8) {
    if len < 7 {
        bits.put(usize::from(len), 3);
    } else {
        for _ in 0..len - 4 {
            bits.put(1, 1);
        }
        bits.put(0, 1);
    }
}

/// A stream of `-lh5-` (14 history bits, 4 offset bits), `-lh7-` (17, 5) or
/// `-lhx-` (20, 5) blocks with random codes and commands.
fn lh_stream(rng: &mut Rng, history_bits: usize, offset_bits: u32) -> Vec<u8> {
    let mut bits = Bits::default();
    for _ in 0..1 + rng.below(3) {
        let commands = 1 + rng.below(600);
        bits.put(commands, 16);
        let n = 257 + rng.below(254);
        let used = 2 + rng.below(100);
        let command = lengths(rng, n, used, 14);
        // The code of the command lengths: symbol 0 skips one command, and a
        // length is written 2 above.
        let written: Vec<usize> = command
            .iter()
            .map(|&l| if l == 0 { 0 } else { usize::from(l) + 2 })
            .collect();
        let mut needed = written.clone();
        needed.sort_unstable();
        needed.dedup();
        let mut temp = [0u8; 19];
        for (&s, l) in needed
            .iter()
            .zip(lengths(rng, needed.len(), needed.len(), 9))
        {
            temp[s] = l;
        }
        bits.put(temp.len(), 5);
        for &l in &temp[..3] {
            put_length(&mut bits, l);
        }
        let skip = temp[3..6].iter().take_while(|&&l| l == 0).count();
        bits.put(skip, 2);
        for &l in &temp[3 + skip..] {
            put_length(&mut bits, l);
        }
        let temp_codes = codes(&temp);
        bits.put(n, 9);
        for &symbol in &written {
            bits.put(temp_codes[symbol].0, temp_codes[symbol].1);
        }
        let used = 2 + rng.below(history_bits - 1);
        let offsets = lengths(rng, history_bits, used, 12);
        bits.put(history_bits, offset_bits);
        for &l in &offsets {
            put_length(&mut bits, l);
        }
        let (command_codes, offset_codes) = (codes(&command), codes(&offsets));
        let symbols: Vec<usize> = (0..command.len()).filter(|&s| command[s] != 0).collect();
        for _ in 0..commands {
            let s = symbols[rng.below(symbols.len())];
            bits.put(command_codes[s].0, command_codes[s].1);
            if s >= 256 {
                let symbols: Vec<usize> = (0..history_bits).filter(|&o| offsets[o] != 0).collect();
                let o = symbols[rng.below(symbols.len())];
                bits.put(offset_codes[o].0, offset_codes[o].1);
                if o > 1 {
                    bits.put(rng.below(1 << (o - 1)), o as u32 - 1);
                }
            }
        }
    }
    bits.out
}

fn fixtures() -> Vec<(String, Vec<u8>)> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut found = Vec::new();
    let mut dirs = vec![root.join("lha")];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else if !path.ends_with("README.md") && !path.ends_with("LICENSE-MIT") {
                let name = path.display().to_string();
                found.push((name, std::fs::read(path).unwrap()));
            }
        }
    }
    for name in [
        "detect/tiny.lzh",
        "lha_delharc_oom.lha",
        "lha_delharc_overflow.lha",
        "lha_delharc_overflow_min.lha",
    ] {
        found.push((name.to_string(), std::fs::read(root.join(name)).unwrap()));
    }
    found.sort();
    found
}

#[test]
fn the_fixtures_read_as_delharc_reads_them() {
    let members: usize = fixtures().iter().map(|(n, d)| check_archive(n, d)).sum();
    assert!(members > 20, "{members}");
}

#[test]
fn mutated_fixtures_read_as_delharc_reads_them() {
    let fixtures = fixtures();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for i in 0..4000 {
        let (name, data) = &fixtures[i % fixtures.len()];
        let mut data = data[..data.len().min(4096)].to_vec();
        for _ in 0..1 + rng.below(4) {
            // The headers are at the start and are the denser part.
            let reach = if rng.below(2) == 0 { 64 } else { data.len() };
            let at = rng.below(reach.min(data.len()).max(1));
            if let Some(b) = data.get_mut(at) {
                *b = rng.below(256) as u8;
            }
        }
        if rng.below(8) == 0 {
            data.truncate(rng.below(data.len() + 1));
        }
        // Make a level 0 or 1 byte sum right again, so the change is read.
        if data.len() > 22 && data[20] < 2 && rng.below(2) == 0 {
            let end = (2 + usize::from(data[0])).min(data.len());
            data[1] = data[2..end].iter().fold(0u8, |s, &b| s.wrapping_add(b));
        }
        check_archive(&format!("mutant {i} of {name}"), &data);
    }
}

#[test]
fn made_up_streams_decode_as_delharc_decodes_them() {
    let mut rng = Rng(0x2545_F491_4F6C_DD1D);
    let mut lh_bytes = 0;
    for i in 0..300 {
        // Any bytes are a stream of these.
        let random: Vec<u8> = (0..rng.below(3000)).map(|_| rng.below(256) as u8).collect();
        let size = rng.below(20_000) as u64;
        for id in [
            b"-lh0-", b"-lh1-", b"-lzs-", b"-lz4-", b"-lz5-", b"-pm0-", b"-pm1-", b"-pm2-",
            b"-lh5-", b"-lh7-",
        ] {
            check_member(&format!("random {i}"), id, &random, size);
        }
        // `-pm2-` starts with its codes: give it some that can hold.
        let mut pm2 = Bits::default();
        pm2.put(0, 1);
        pm2.put(29, 5);
        pm2.put(1, 3);
        pm2.put(3, 3);
        for l in [4; 3].into_iter().chain([5; 26]) {
            pm2.put(l, 3);
        }
        for _ in 0..5 {
            pm2.put(3, 3);
        }
        let mut stream = pm2.out;
        stream.extend_from_slice(&random);
        check_member(&format!("pm2 {i}"), b"-pm2-", &stream, size);

        for (id, history_bits, offset_bits) in
            [(b"-lh5-", 14, 4), (b"-lh6-", 17, 5), (b"-lhx-", 20, 5)]
        {
            let stream = lh_stream(&mut rng, history_bits, offset_bits);
            let name = format!("made {i}");
            check_member(&name, id, &stream, size);
            lh_bytes += exav_decode(Method::from_id(id).unwrap(), &stream, size)
                .0
                .len();
        }
    }
    // Long enough for `-lh1-` to rebuild its tree, which takes 32 Ki symbols.
    let long: Vec<u8> = (0..100_000).map(|_| rng.below(256) as u8).collect();
    check_member("long", b"-lh1-", &long, MOST);
    // The made-up blocks do decode, rather than all failing on their codes.
    assert!(lh_bytes > 500_000, "{lh_bytes}");
}
