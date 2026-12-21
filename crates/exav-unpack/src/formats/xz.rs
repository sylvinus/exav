use crate::*;

/// The dictionary size past which ClamAV alerts on an XZ stream
/// (`Heuristics.XZ.DicSizeLimit`), and the most the decoder allocates for one,
/// whatever `--max-object-bytes` is: the decoder takes the size a stream
/// declares whole.
pub const XZ_MAX_DICT: u64 = 64 * 1024 * 1024;

/// Why a stream whose dictionary is over [`XZ_MAX_DICT`] is not decoded.
const DICT_OVER_LIMIT: &str = "xz stream's dictionary is over 64 MiB";

/// Walk an `.xz` file: one member, every stream decoded in turn as it is read.
pub(crate) fn walk(
    src: &dyn crate::source::ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    use crate::stream::{emit_stream, single_meta};
    budget.count_entry()?;
    let mut dec = content_reader(src, budget.limits().max_buffer_bytes);
    emit_stream(
        &single_meta("xz-content", src, None),
        &mut dec,
        budget,
        visit,
    )
}

/// The dictionary size an XZ stream *declares*, if it can be read from the first
/// block's LZMA2 filter properties.
///
/// This is a bomb signal, not a parse step: the declared size is what a decoder
/// must allocate before a single byte is produced, so an absurd value costs
/// memory whether or not the stream contains anything. ClamAV alerts on it
/// (`Heuristics.XZ.DicSizeLimit`) with no flag to turn it off.
///
/// Returns `None` when the stream is not XZ, is truncated, or uses a filter
/// chain this does not model, never a guess.
pub fn declared_dict_size(data: &[u8]) -> Option<u64> {
    /// `\xFD 7 z X Z \0` then 2 flag bytes and a CRC32.
    const STREAM_HEADER: usize = 12;
    const LZMA2_FILTER_ID: u64 = 0x21;

    if data.len() < STREAM_HEADER + 2 || !data.starts_with(b"\xfd7zXZ\x00") {
        return None;
    }
    let blk = &data[STREAM_HEADER..];
    // A block header size byte of 0 is the index indicator: no blocks at all.
    let hdr_len = (*blk.first()? as usize).checked_mul(4)?;
    if hdr_len == 0 || hdr_len > blk.len() {
        return None;
    }
    let flags = *blk.get(1)?;
    let filter_count = (flags & 0x03) as usize + 1;
    let mut p = 2usize;
    // Optional compressed / uncompressed size fields precede the filter chain.
    if flags & 0x40 != 0 {
        p = skip_varint(blk, p)?;
    }
    if flags & 0x80 != 0 {
        p = skip_varint(blk, p)?;
    }
    for _ in 0..filter_count {
        let (id, np) = read_varint(blk, p)?;
        let (prop_len, np) = read_varint(blk, np)?;
        let prop_len = usize::try_from(prop_len).ok()?;
        let props = blk.get(np..np.checked_add(prop_len)?)?;
        if id == LZMA2_FILTER_ID {
            // One property byte; bits 0..5 encode the dictionary size. 40 is the
            // largest legal value and means 4 GiB.
            let b = u32::from(*props.first()?);
            if b > 40 {
                return None;
            }
            // `(2 | (b & 1)) << (b / 2 + 11)`, exactly as the format defines it.
            // The largest legal property, 40, yields 4 GiB, which needs 64 bits,
            // so the arithmetic is done there rather than clamped to `u32::MAX`
            // (that was off by one byte and made the boundary untestable).
            return Some(u64::from(2 | (b & 1)) << (b / 2 + 11));
        }
        p = np.checked_add(prop_len)?;
    }
    None
}

fn read_varint(d: &[u8], mut p: usize) -> Option<(u64, usize)> {
    let mut v: u64 = 0;
    for i in 0..9 {
        let b = *d.get(p)?;
        p += 1;
        v |= u64::from(b & 0x7f) << (i * 7);
        if b & 0x80 == 0 {
            return Some((v, p));
        }
    }
    None
}

fn skip_varint(d: &[u8], p: usize) -> Option<usize> {
    read_varint(d, p).map(|(_, np)| np)
}

/// Output bytes per decoder call. `xz4rust` reports nothing of a call that
/// fails, so what that call decoded before the error is lost: at most this
/// much.
const OUT_STEP: usize = 1024;

/// A `Read` over the decompressed content of `data`, for the streaming path.
///
/// `xz4rust` exposes a block-based decoder rather than a `Read`, so this pulls
/// blocks on demand and hands out what they produced. That is what lets a `.xz`
/// decompressing to gigabytes be scanned without ever being held: the file on
/// disk is bounded, its output is not.
///
/// Concatenated streams need no special handling here: the decoder resets at
/// each end-of-stream and carries on, so multi-stream files stream like any
/// other.
pub(crate) fn content_reader(data: &dyn crate::source::ByteSource, max_index: u64) -> XzReader<'_> {
    XzReader::new(crate::source::Reader::new(data), max_index)
}

/// The decoder, built in a function of its own: its tables are about 30 KB,
/// which the frame of a caller would take for as long as a member is scanned,
/// once per level of xz inside xz. A stream whose dictionary is over
/// [`XZ_MAX_DICT`] is refused.
#[inline(never)]
fn new_decoder() -> Box<xz4rust::XzDecoder<'static>> {
    Box::new(xz4rust::XzDecoder::with_alloc_dict_size(
        8192,
        XZ_MAX_DICT as usize,
    ))
}

/// Every stream of an `.xz` input read from `input`, decoded as it is read.
pub(crate) struct XzReader<'a> {
    /// The input, with a check the decoder does not read taken out
    /// ([`super::xz_nocheck`]).
    input: super::xz_nocheck::NoCheck<'a>,
    inbuf: Vec<u8>,
    in_pos: usize,
    in_len: usize,
    /// The decoder owns its dictionary allocation, so its lifetime is
    /// independent of the input; `'static` keeps it out of the caller's way.
    /// Boxed: its tables are about 30 KB, which the frame of whatever holds
    /// the reader would take for as long as a member is scanned, once per
    /// level of xz inside xz.
    decoder: Box<xz4rust::XzDecoder<'static>>,
    /// Decoded bytes not yet handed to the caller. A single `decode` call can
    /// produce more than the caller asked for, and those bytes cannot be
    /// re-derived, so they wait here.
    staged: Vec<u8>,
    taken: usize,
    done: bool,
    /// Input was fed to the decoder since the last end of stream.
    mid_stream: bool,
    /// The input ended inside a stream, and that is yet to be reported.
    cut: bool,
}

impl<'a> XzReader<'a> {
    /// A reader of the streams of `input`; the index of one that has no check
    /// may take at most `max_index` bytes, and its dictionary [`XZ_MAX_DICT`].
    pub(crate) fn new(input: impl std::io::Read + 'a, max_index: u64) -> Self {
        XzReader {
            input: super::xz_nocheck::NoCheck::new(input, max_index),
            inbuf: vec![0; 8192],
            in_pos: 0,
            in_len: 0,
            decoder: new_decoder(),
            staged: Vec::new(),
            taken: 0,
            done: false,
            mid_stream: false,
            cut: false,
        }
    }

    /// Stage what the decoder holds when the input ends inside a stream. It
    /// reads ahead of what it writes, so the last bytes it could decode from
    /// what it was given stay in it until it is given more; `xz -dc` writes
    /// them. One zero byte stands for the input that is missing, and the
    /// decoder, having its lookahead, writes them all at once. Output that
    /// comes out byte for byte with the one zero given is not the stream's:
    /// an uncompressed chunk copies its input, so the zero is all it makes of
    /// it. Nothing is read from the decoder after that call, the rest of what
    /// it writes being made of the padding.
    fn drain(&mut self) {
        self.cut = true;
        let mut buf = [0u8; OUT_STEP];
        if let Ok(result) = self.decoder.decode(&[0u8], &mut buf) {
            let n = result.output_produced();
            if matches!(result, xz4rust::XzNextBlockResult::EndOfStream(_, _)) {
                // It ended after all: nothing was cut.
                self.staged.extend_from_slice(&buf[..n]);
                self.cut = false;
            } else if n > result.input_consumed() {
                self.staged.extend_from_slice(&buf[..n]);
            }
        }
    }

    /// Refill the input buffer once it is used up. `false` at the end of the
    /// input.
    fn fill(&mut self) -> std::io::Result<bool> {
        if self.in_pos == self.in_len {
            self.in_pos = 0;
            self.in_len = loop {
                match self.input.read(&mut self.inbuf) {
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    r => break r?,
                }
            };
        }
        Ok(self.in_pos < self.in_len)
    }
}

impl std::io::Read for XzReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.taken < self.staged.len() {
                let n = (self.staged.len() - self.taken).min(out.len());
                out[..n].copy_from_slice(&self.staged[self.taken..self.taken + n]);
                self.taken += n;
                return Ok(n);
            }
            if self.done {
                // The input ended inside a stream: the rest of it is not here.
                if std::mem::take(&mut self.cut) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "xz: stream cut short",
                    ));
                }
                return Ok(0);
            }
            self.staged.clear();
            self.taken = 0;
            if !self.fill()? {
                self.done = true;
                if self.mid_stream {
                    self.drain();
                }
                continue;
            }
            self.mid_stream = true;
            let mut buf = [0u8; OUT_STEP];
            match self
                .decoder
                .decode(&self.inbuf[self.in_pos..self.in_len], &mut buf)
            {
                Ok(result) => {
                    self.staged
                        .extend_from_slice(&buf[..result.output_produced()]);
                    self.in_pos += result.input_consumed();
                    if let xz4rust::XzNextBlockResult::EndOfStream(_, _) = result {
                        self.decoder.reset();
                        self.mid_stream = false;
                        // Concatenated streams may be separated by zero padding.
                        loop {
                            if !self.fill()? {
                                self.done = true;
                                break;
                            }
                            if self.inbuf[self.in_pos] != 0 {
                                break;
                            }
                            self.in_pos += 1;
                        }
                    }
                }
                Err(xz4rust::XzError::NeedsLargerInputBuffer) => {
                    self.in_pos = self.in_len;
                }
                Err(xz4rust::XzError::DictionaryTooLarge(_)) => {
                    return Err(crate::stream::limit_stop_because(DICT_OVER_LIMIT));
                }
                // A malformed stream is corruption, not a limit. Surfacing it as
                // an io error lets the caller report Unscannable without killing
                // the enclosing container's sibling members.
                Err(e) => return Err(std::io::Error::other(format!("xz: {e}"))),
            }
        }
    }
}

/// `stream`, which has a block header of 20 bytes at offset 12 (as `xz` writes
/// one with sizes and a LZMA2 filter), declaring the dictionary of LZMA2
/// property `prop`, with the CRC-32 of the header made again.
#[cfg(test)]
pub(crate) fn declaring_dict_prop(stream: &[u8], prop: u8) -> Vec<u8> {
    let mut out = stream.to_vec();
    out[19] = prop;
    let mut crc = !0u32;
    for &b in &out[12..28] {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    out[28..32].copy_from_slice(&(!crc).to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    /// A stream made by `xz -9`, which declares a dictionary of 64 MiB.
    const NINE: &[u8] = include_bytes!("../../tests/fixtures/real_xz_stream.xz");

    /// The dictionary a stream may declare is 64 MiB, whatever the bound given
    /// for its index (`--max-object-bytes`), and a stream over it is a limit,
    /// not damage.
    #[test]
    fn a_dictionary_is_bounded_at_64_mib_and_one_over_is_a_limit() {
        let read = |stream: &[u8], max_index: u64| {
            let mut out = Vec::new();
            XzReader::new(stream, max_index)
                .read_to_end(&mut out)
                .map(|_| out)
        };
        assert!(!read(NINE, 1 << 20).unwrap().is_empty());
        // Property 29 is 96 MiB.
        let err = read(&declaring_dict_prop(NINE, 29), 256 << 20).unwrap_err();
        assert!(crate::is_budget_overflow(&err), "{err}");
        assert!(err.to_string().contains("64 MiB"), "{err}");
    }
}
