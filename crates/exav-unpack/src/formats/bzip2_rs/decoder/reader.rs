use std::io::{self, Read, Result};

use super::{Decoder, ReadState, WriteState};

/// A high-level decoder that wraps a [`Read`] and implements [`Read`], yielding decompressed bytes
pub struct DecoderReader<'a> {
    decoder: Decoder,

    reader: Box<dyn Read + 'a>,
    /// The reader has returned 0.
    input_ended: bool,
}

impl<'a> DecoderReader<'a> {
    /// Construct a new decoder from something implementing [`Read`]
    // NSIS alone uses only `new_nsis`.
    #[cfg(any(
        feature = "bzip2",
        feature = "sevenz",
        feature = "alz",
        feature = "egg",
        feature = "dmg",
        feature = "inno",
        test
    ))]
    pub fn new(reader: impl Read + 'a) -> Self {
        Self {
            decoder: Decoder::new(),

            reader: Box::new(reader),
            input_ended: false,
        }
    }
}

impl DecoderReader<'_> {
    /// Where the stream ends, in bytes from the first the reader gave, once
    /// its end marker has been read: a read has returned 0, or an error for a
    /// checksum mismatch. The next stream of a file starts there. `None`
    /// before that, and for a stream that is cut short or damaged.
    #[cfg_attr(not(feature = "bzip2"), allow(dead_code))]
    pub fn stream_end(&self) -> Option<usize> {
        self.decoder.stream_end()
    }

    /// The most compressed bytes the decoder has held at once.
    #[cfg(test)]
    pub fn peak_buffered(&self) -> usize {
        self.decoder.peak
    }
}

#[cfg(feature = "nsis")]
impl<'a> DecoderReader<'a> {
    /// As [`DecoderReader::new`], for NSIS's bzip2 (see [`Decoder::new_nsis`]).
    /// The bit reader looks up to 8 bytes ahead, which a standard stream's
    /// 10-byte trailer always leaves room for and NSIS's one-byte end marker
    /// does not: zeros past the input keep the last block decodable, and the
    /// end marker is read before any of them.
    pub fn new_nsis(reader: impl Read + 'a) -> Self {
        Self {
            decoder: Decoder::new_nsis(),

            reader: Box::new(reader.chain(io::repeat(0).take(16))),
            input_ended: false,
        }
    }
}

impl Read for DecoderReader<'_> {
    /// Decompress bzip2 data from the underlying reader. A block whose bits
    /// run out once the reader has none left is an `UnexpectedEof` error: the
    /// stream was cut short. A block cut short is not decoded at all, as the
    /// inverse transform needs all of it.
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        // An empty buffer gets no bytes. Given to the decoder it ends in the
        // `NeedsRead` arm below, which cannot happen (upstream issue 12).
        if buf.is_empty() {
            return Ok(0);
        }
        let mut read_zero = false;
        let mut tmp_buf = [0; 1024];

        loop {
            let state = match self.decoder.read(buf) {
                Ok(state) => state,
                Err(e) if e.is_truncated() && self.input_ended => {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, e));
                }
                Err(e) => return Err(e.into()),
            };
            match state {
                ReadState::NeedsWrite(space) => {
                    let read = self.reader.read(&mut tmp_buf[..space.min(1024)])?;

                    if read_zero && self.decoder.header_block.is_none() {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "The reader is empty?",
                        ));
                    }
                    read_zero = read == 0;
                    self.input_ended |= read_zero;

                    match self.decoder.write(&tmp_buf[..read])? {
                        WriteState::NeedsRead => unreachable!(),
                        WriteState::Written(written) => assert_eq!(written, read),
                    };
                }
                ReadState::Read(n) => return Ok(n),
                ReadState::Eof => return Ok(0),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn encode_level(data: &[u8], level: u32) -> Vec<u8> {
        let mut enc = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::new(level));
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn encode(data: &[u8]) -> Vec<u8> {
        encode_level(data, 9)
    }

    /// A stream of many blocks is not kept in the buffer: it holds what the
    /// largest block can take and a block, whatever the length of the stream,
    /// and the end it says is where the stream ends once bytes have been taken
    /// off the front of the buffer.
    #[test]
    fn a_stream_of_many_blocks_is_not_held_and_says_where_it_ends() {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        // Noise does not shrink: level 1 makes 20 blocks of it.
        let data: Vec<u8> = (0..2_000_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect();
        let packed = encode_level(&data, 1);
        let input = [packed.as_slice(), b"BZh9"].concat();
        let mut reader = DecoderReader::new(input.as_slice());
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert!(out == data);
        assert_eq!(reader.stream_end(), Some(packed.len()));
        assert!(
            reader.peak_buffered() < packed.len() / 2,
            "{} bytes held of {}",
            reader.peak_buffered(),
            packed.len()
        );
    }

    /// A stream ends where the reference encoder's output does, whatever
    /// follows it: the next stream starts at the next byte. The lengths make
    /// the end fall at all the bits of a byte.
    #[test]
    fn a_stream_says_where_it_ends() {
        for len in (0..400).chain([5000, 100_000]) {
            let data: Vec<u8> = (0..len)
                .map(|i: u32| (i.wrapping_mul(7919) % 253) as u8)
                .collect();
            let packed = encode(&data);
            for after in [&b""[..], b"x", b"BZh9", &[0xAA; 5000]] {
                let input = [packed.as_slice(), after].concat();
                let mut reader = DecoderReader::new(input.as_slice());
                assert_eq!(reader.stream_end(), None);
                let mut out = Vec::new();
                reader.read_to_end(&mut out).unwrap();
                assert!(out == data, "{len} bytes");
                let end = reader.stream_end();
                assert_eq!(end, Some(packed.len()), "{len} + {}", after.len());
            }
        }
    }

    /// A block that fails its checksum is read to the end of the stream.
    #[test]
    fn a_stream_with_a_bad_checksum_says_where_it_ends() {
        let mut packed = encode(&b"checksummed text, ".repeat(100));
        packed[10] ^= 0xFF;
        let input = [packed.as_slice(), b"BZh9"].concat();
        let mut reader = DecoderReader::new(input.as_slice());
        let err = reader.read_to_end(&mut Vec::new()).unwrap_err();
        assert!(crate::is_checksum_mismatch(&err), "{err}");
        assert_eq!(reader.stream_end(), Some(packed.len()));
    }

    /// A read into an empty buffer gives nothing, whatever the stream is at,
    /// and the stream is read in full after it.
    #[test]
    fn a_read_into_an_empty_buffer_gives_nothing() {
        let text: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
        let mut enc = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::new(9));
        enc.write_all(&text).unwrap();
        let packed = enc.finish().unwrap();
        let mut reader = DecoderReader::new(packed.as_slice());
        assert_eq!(reader.read(&mut []).unwrap(), 0);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, text);
        assert_eq!(reader.read(&mut []).unwrap(), 0);
    }
}
