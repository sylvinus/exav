//! bzip2: one member, every concatenated stream decoded in turn as it is read.
use crate::source::{ByteSource, Reader};
use crate::stream::{Visit, emit_stream, single_meta};
use crate::{Budget, LimitHit};
use std::io::Read;

pub(crate) fn walk(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    budget.count_entry()?;
    let mut dec = content_reader(src);
    emit_stream(
        &single_meta("bzip2-content", src, None),
        &mut dec,
        budget,
        visit,
    )
}

/// A reader over the decompressed content of `data`, every concatenated stream
/// of it (`pbzip2` writes multi-stream files, and the payload can live in a
/// later one; `DecoderReader` decodes only the first).
///
/// A stream ends with a marker and a checksum, and the decoder says where
/// that is: the stream after it starts at the next byte (the end is padded to
/// one). A `BZh` in the compressed data of a stream is never taken for the
/// start of one, and nothing is decoded to settle that.
///
/// A stream that is cut short or damaged has no end marker to say where it
/// ends: the streams after it are found by a search for the `BZh[1-9]`
/// header, as is one that follows bytes that are not a header.
pub(crate) fn content_reader(data: &dyn ByteSource) -> Box<dyn Read + '_> {
    Box::new(Streams {
        data,
        current: None,
        at: Some(Next::First),
        failed: false,
        damage: None,
        mismatch: None,
    })
}

/// The stream that starts at `start` in `data`, decoded from the bytes up to
/// `end`, which is the next `BZh` header or the end of the data: a decoder reads
/// as far ahead as its largest block can take, which would be the whole of the
/// data after every stream.
///
/// A stream that goes on past `end` has a header in its compressed data (about
/// 1 in 2^32 a position, but a crafted stream can have any number): with `widen`
/// the range is doubled and the stream decoded again, giving again the bytes
/// it has given, as often as it takes. A stream that stops at the end of the
/// data or, with no `widen`, at `end`, is cut short: its last block, which the
/// decoder holds back because it looks ahead past the end of the input (a cut
/// inside the ten bytes of the trailer loses the whole block, and `bzip2 -dc`
/// writes it), is decoded again behind zeros that stand for the missing bytes,
/// and the cut is reported once the block is out.
struct Recovering<'a> {
    data: &'a dyn ByteSource,
    start: usize,
    end: usize,
    widen: bool,
    dec: super::bzip2_rs::DecoderReader<'a>,
    /// `dec` reads behind zeros: the stream is cut short.
    padded: bool,
    /// Bytes given, which a decoder made again gives first and are skipped.
    produced: u64,
    skip: u64,
    cut: Option<(std::io::ErrorKind, String)>,
}

impl<'a> Recovering<'a> {
    fn new(data: &'a dyn ByteSource, start: usize, end: usize, widen: bool) -> Self {
        Recovering {
            data,
            start,
            end,
            widen,
            dec: super::bzip2_rs::DecoderReader::new(Reader::range(data, start, end)),
            padded: false,
            produced: 0,
            skip: 0,
            cut: None,
        }
    }

    /// Where the stream ended in `data`, once its end marker has been read.
    fn stream_end(&self) -> Option<usize> {
        self.dec.stream_end().map(|end| self.start + end)
    }

    /// Whether `e`, which ended the stream, is that it ran out of bytes at
    /// `end`, a header that is short of the end of the data, and what is after
    /// it was not read. A stream is cut so only by a header that is in its
    /// data, and it holds none of its own in its first bytes, which are its
    /// header and the magic of its first block: with fewer bytes before the
    /// next header, what was found is no stream.
    fn cut_by_range(&self, e: &std::io::Error) -> bool {
        e.kind() == std::io::ErrorKind::UnexpectedEof
            && self.end < self.data.len()
            && self.end - self.start >= HEADER_AND_MAGIC
    }
}

/// The bytes of a stream header and of the magic that follows it, a block's or
/// the end's: no `BZh` comes after the header's own in them.
const HEADER_AND_MAGIC: usize = 4 + 6;

impl Read for Recovering<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.skip > 0 {
                let mut scratch = [0u8; 4096];
                let want = scratch.len().min(self.skip as usize);
                match self.dec.read(&mut scratch[..want]) {
                    Ok(n) if n > 0 => {
                        self.skip -= n as u64;
                        continue;
                    }
                    _ => return Err(self.cut_error()),
                }
            }
            if self.padded {
                return match self.dec.read(buf) {
                    Ok(0) | Err(_) => Err(self.cut_error()),
                    Ok(n) => Ok(n),
                };
            }
            match self.dec.read(buf) {
                Ok(n) => {
                    self.produced += n as u64;
                    return Ok(n);
                }
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    self.skip = self.produced;
                    if self.widen && self.end < self.data.len() {
                        let len = self.end - self.start;
                        self.end = self
                            .start
                            .saturating_add(len.saturating_mul(2))
                            .min(self.data.len());
                        let range = Reader::range(self.data, self.start, self.end);
                        self.dec = super::bzip2_rs::DecoderReader::new(range);
                    } else {
                        self.cut = Some((e.kind(), e.to_string()));
                        self.padded = true;
                        let range = Reader::range(self.data, self.start, self.end);
                        self.dec = super::bzip2_rs::DecoderReader::new(
                            range.chain(std::io::repeat(0).take(16)),
                        );
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }
}

impl Recovering<'_> {
    fn cut_error(&mut self) -> std::io::Error {
        let (kind, msg) = self.cut.clone().unwrap_or((
            std::io::ErrorKind::UnexpectedEof,
            "bzip2: stream cut short".into(),
        ));
        std::io::Error::new(kind, msg)
    }
}

/// Where the stream after the one just read is looked for.
enum Next {
    /// The first stream: at the start of the data, whatever is there.
    First,
    /// A stream ended here: the next one starts here, or at the first header
    /// after here when bytes that are not one come first.
    After(usize),
    /// A stream with no end marker started before here: the first header
    /// from here.
    Search(usize),
}

/// The stream being read.
struct Current<'a> {
    stream: Recovering<'a>,
    start: usize,
    /// Found by a search, not where a stream ended.
    searched: bool,
    /// Searched, or read after a stream that failed: it may not be a stream, so
    /// what it fails on is not said ([`Recovering::cut_by_range`] excepted).
    quiet: bool,
}

/// Said of a stream a search found that ran out of bytes where the next header
/// is: what is after it was not read.
const CUT_BY_HEADER: &str = "bzip2: a stream goes on past the next stream header, and what is \
                             after it was not read";

/// Streams read one after another. A checksum mismatch or a damaged stream is
/// reported once all of them are read, so it does not cost the streams after
/// it.
///
/// Each stream is given the bytes up to the next `BZh` header, and not all
/// that follows, as a decoder reads ahead of its stream by as much as its
/// largest block can take: with many small streams, each would cost what is
/// left of the data. Until a stream fails, one that goes on past its header is
/// read on (the header was in its data). From the first that fails, and for the
/// ones a search finds, which may be no streams at all, a header ends what is
/// read: a crafted file of bytes that start streams and fail would otherwise
/// cost each of them what is left of it, and a stream is read as far as it
/// goes, with no word of what it fails on. The one thing said is that a stream
/// a search found, before any failure, ran out of bytes at a header short of
/// the end of the data: what is after the header was not read, which a stream
/// is not allowed to lose in silence.
struct Streams<'a> {
    data: &'a dyn ByteSource,
    current: Option<Current<'a>>,
    at: Option<Next>,
    /// A stream failed, other than by a checksum.
    failed: bool,
    damage: Option<std::io::Error>,
    mismatch: Option<std::io::Error>,
}

impl<'a> Streams<'a> {
    /// Start the stream that follows, if there is one.
    fn start_next(&mut self) -> bool {
        let data = self.data;
        let (start, searched) = match self.at.take() {
            None => return false,
            Some(Next::First) => (0, false),
            Some(Next::After(at)) if at >= data.len() => return false,
            Some(Next::After(at)) if header_at(data, at) => (at, false),
            Some(Next::After(from) | Next::Search(from)) => match find_header(data, from) {
                Some(at) => (at, true),
                None => return false,
            },
        };
        let end = find_header(data, start + 1).unwrap_or(data.len());
        let quiet = searched || self.failed;
        self.current = Some(Current {
            stream: Recovering::new(data, start, end, !quiet),
            start,
            searched,
            quiet,
        });
        true
    }
}

impl Read for Streams<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let Some(cur) = self.current.as_mut() else {
                if self.start_next() {
                    continue;
                }
                let (damage, mismatch) = (self.damage.take(), self.mismatch.take());
                return damage.or(mismatch).map_or(Ok(0), Err);
            };
            let end = match cur.stream.read(buf) {
                Ok(n) if n > 0 => return Ok(n),
                Ok(_) => cur.stream.stream_end(),
                Err(e) if crate::is_checksum_mismatch(&e) => {
                    if !cur.quiet {
                        self.mismatch.get_or_insert(e);
                    }
                    cur.stream.stream_end()
                }
                Err(e) => {
                    if !cur.quiet {
                        self.damage.get_or_insert(e);
                        self.failed = true;
                    } else if cur.searched && !self.failed && cur.stream.cut_by_range(&e) {
                        let cut =
                            std::io::Error::new(std::io::ErrorKind::InvalidData, CUT_BY_HEADER);
                        self.damage.get_or_insert(cut);
                        self.failed = true;
                    }
                    None
                }
            };
            let start = cur.start;
            self.current = None;
            self.at = Some(match end {
                Some(end) => Next::After(end),
                None => Next::Search(start + 1),
            });
        }
    }
}

/// Whether a stream header, `BZh` and a `1`-`9` block size, is at `at`.
fn header_at(data: &dyn ByteSource, at: usize) -> bool {
    matches!(&*data.window(at, 4), [b'B', b'Z', b'h', b'1'..=b'9'])
}

/// The first stream header at or after `from`.
fn find_header(data: &dyn ByteSource, mut from: usize) -> Option<usize> {
    while let Some(at) = data.find(b"BZh", from, data.len()) {
        if header_at(data, at) {
            return Some(at);
        }
        from = at + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::super::bzip2_rs::blocks_decoded;
    use super::*;
    use std::io::Write;

    fn bzip2(data: &[u8]) -> Vec<u8> {
        let mut enc = ::bzip2::write::BzEncoder::new(Vec::new(), ::bzip2::Compression::new(1));
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    /// The content of `file`, and the blocks decoded to read it.
    fn read(file: &[u8]) -> (Vec<u8>, u64) {
        let before = blocks_decoded();
        let mut out = Vec::new();
        content_reader(&file).read_to_end(&mut out).unwrap();
        (out, blocks_decoded() - before)
    }

    /// `len` bytes that do not compress.
    fn noise(seed: u64, len: usize) -> Vec<u8> {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    /// A stream that goes on past the end of its range, which was where a
    /// header is that was in its data, is read whole and gives each byte once.
    #[test]
    fn a_stream_that_goes_on_past_its_range_is_read_whole() {
        // Level 1: blocks of 100,000 bytes, so three of them.
        let data = noise(9, 250_000);
        let packed = bzip2(&data);
        // The range ends in the second block, as a `BZh` in it would.
        let range = packed.len() / 2;
        let read = |widen| {
            let src = packed.as_slice();
            let mut stream = Recovering::new(&src, 0, range, widen);
            let mut out = Vec::new();
            let end = stream.read_to_end(&mut out).err();
            (out, end, stream.stream_end())
        };
        let (out, end, at) = read(true);
        assert!(end.is_none(), "{end:?}");
        assert!(out == data);
        assert_eq!(at, Some(packed.len()));
        // Held to its range, it is a stream cut short: what is there, and the
        // cut.
        let (out, end, at) = read(false);
        let end = end.expect("cut short");
        assert_eq!(end.kind(), std::io::ErrorKind::UnexpectedEof);
        assert!(!out.is_empty() && out.len() < data.len() && data.starts_with(&out));
        assert_eq!(at, None);
    }

    /// Every block of a file of streams is decoded once, to be read: where
    /// each stream starts is not settled by decoding it first.
    #[test]
    fn a_file_of_streams_is_decoded_once() {
        // Level 1 makes blocks of 100,000 bytes: several to a stream. Bytes
        // that do not compress, so that each stream is long.
        let parts: Vec<Vec<u8>> = (1..=4u64).map(|seed| noise(seed, 250_000)).collect();
        let streams: Vec<Vec<u8>> = parts.iter().map(|p| bzip2(p)).collect();
        // The blocks of each stream, decoded once by the decoder alone.
        let blocks: u64 = streams
            .iter()
            .map(|s| {
                let before = blocks_decoded();
                let mut d = super::super::bzip2_rs::DecoderReader::new(s.as_slice());
                std::io::copy(&mut d, &mut std::io::sink()).unwrap();
                blocks_decoded() - before
            })
            .sum();
        assert!(blocks >= 8, "{blocks} blocks");
        let (out, decoded) = read(&streams.concat());
        assert!(out == parts.concat());
        assert_eq!(decoded, blocks);
    }
}
