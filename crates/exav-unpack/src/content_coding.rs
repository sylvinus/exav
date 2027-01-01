//! The content codings of HTTP (RFC 9110 section 8.4.1), decoded by the readers
//! the containers use. [`Coding::decoder`] is where a decoder plugs in.

use std::io::{self, BufRead, Read};

use crate::{Budget, Limits};

/// One coding of a `Content-Encoding` list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Coding {
    Gzip,
    /// The zlib format (RFC 1950), which is what HTTP calls `deflate`.
    Deflate,
    /// `deflate` sent as bare deflate data, as some servers do.
    RawDeflate,
    Zstd,
    /// Brotli (RFC 7932).
    Br,
    /// A coding not known here, by its name.
    Other(String),
}

/// The most that is kept of an unknown coding's name.
const NAME_MAX: usize = 32;

/// The codings a `Content-Encoding` value lists, in the order they were
/// applied. `identity` and empty elements are left out.
pub fn codings(value: &str) -> Vec<Coding> {
    value
        .split(',')
        .filter_map(|token| {
            let token = token.trim().to_ascii_lowercase();
            Some(match token.as_str() {
                "" | "identity" => return None,
                "gzip" | "x-gzip" => Coding::Gzip,
                "deflate" => Coding::Deflate,
                "zstd" => Coding::Zstd,
                "br" => Coding::Br,
                _ => Coding::Other(
                    token
                        .chars()
                        .take(NAME_MAX)
                        .map(|c| if c.is_ascii_graphic() { c } else { '_' })
                        .collect(),
                ),
            })
        })
        .collect()
}

impl Coding {
    pub fn name(&self) -> &str {
        match self {
            Self::Gzip => "gzip",
            Self::Deflate | Self::RawDeflate => "deflate",
            Self::Zstd => "zstd",
            Self::Br => "br",
            Self::Other(name) => name,
        }
    }

    /// The other reading of the same name, to try when this one fails.
    pub fn fallback(&self) -> Option<Coding> {
        matches!(self, Self::Deflate).then_some(Self::RawDeflate)
    }

    /// A reader of what `src` decodes to. `None`: this build does not decode
    /// the coding. An error: `src` does not start as the coding does.
    pub fn decoder<'a>(
        &self,
        src: Box<dyn BufRead + 'a>,
    ) -> Option<io::Result<Box<dyn Read + 'a>>> {
        match self {
            #[cfg(feature = "gzip")]
            Self::Gzip => Some(Ok(Box::new(crate::inflate::Gunzip::new(src)))),
            #[cfg(feature = "gzip")]
            Self::Deflate => Some(crate::inflate::zlib_reader(src).and_then(|zlib| {
                let zlib = zlib.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "not a zlib stream")
                })?;
                Ok(Box::new(zlib) as Box<dyn Read + 'a>)
            })),
            #[cfg(feature = "gzip")]
            Self::RawDeflate => Some(Ok(Box::new(crate::inflate::Inflate::new(src)))),
            #[cfg(feature = "zstd")]
            Self::Zstd => Some(Ok(Box::new(crate::formats::zstd::ZstdReader::new(src)))),
            #[cfg(feature = "brotli")]
            Self::Br => Some(Ok(Box::new(Brotli::new(src)))),
            _ => {
                drop(src);
                None
            }
        }
    }
}

/// A Brotli stream of RFC 7932. A large-window stream (window over 16 MiB) is
/// refused.
///
/// `brotli_decompressor::Decompressor` drops the output of the call that fails,
/// so the decoder is driven here: what came out before an error is given first.
#[cfg(feature = "brotli")]
pub(crate) struct Brotli<'a> {
    src: Box<dyn BufRead + 'a>,
    state: Box<BrotliState>,
    total_out: usize,
    done: bool,
    failed: Option<io::Error>,
}

#[cfg(feature = "brotli")]
type BrotliState = brotli_decompressor::BrotliState<
    brotli_decompressor::StandardAlloc,
    brotli_decompressor::StandardAlloc,
    brotli_decompressor::StandardAlloc,
>;

/// The decoder's error code for a window size RFC 7932 does not define.
#[cfg(feature = "brotli")]
const ERROR_FORMAT_WINDOW_BITS: i32 = -13;

#[cfg(feature = "brotli")]
impl<'a> Brotli<'a> {
    pub(crate) fn new(src: Box<dyn BufRead + 'a>) -> Self {
        let alloc = brotli_decompressor::StandardAlloc::default;
        Self {
            src,
            state: Box::new(BrotliState::new_strict(alloc(), alloc(), alloc())),
            total_out: 0,
            done: false,
            failed: None,
        }
    }
}

#[cfg(feature = "brotli")]
impl Read for Brotli<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use brotli_decompressor::{BrotliDecompressStream, BrotliResult};
        let invalid = |why: &str| io::Error::new(io::ErrorKind::InvalidData, why);
        loop {
            if let Some(e) = self.failed.take() {
                self.done = true;
                return Err(e);
            }
            if self.done || buf.is_empty() {
                return Ok(0);
            }
            let input = self.src.fill_buf()?;
            let ended = input.is_empty();
            let (mut left, mut used) = (input.len(), 0);
            let (mut room, mut made) = (buf.len(), 0);
            let result = BrotliDecompressStream(
                &mut left,
                &mut used,
                input,
                &mut room,
                &mut made,
                buf,
                &mut self.total_out,
                &mut self.state,
            );
            self.src.consume(used);
            match result {
                BrotliResult::ResultSuccess => {
                    self.done = true;
                    if !self.src.fill_buf()?.is_empty() {
                        self.failed = Some(invalid("bytes follow the end of the br stream"));
                    }
                }
                BrotliResult::NeedsMoreInput if ended => {
                    self.failed = Some(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "the br stream is cut short",
                    ));
                }
                BrotliResult::NeedsMoreInput if used == 0 && made == 0 => {
                    self.failed = Some(invalid("the br stream does not advance"));
                }
                BrotliResult::NeedsMoreInput | BrotliResult::NeedsMoreOutput => {}
                BrotliResult::ResultFailure => {
                    let window = self.state.error_code as i32 == ERROR_FORMAT_WINDOW_BITS;
                    self.failed = Some(invalid(if window {
                        "a window size RFC 7932 does not define (large-window br is not read)"
                    } else {
                        "damaged br stream"
                    }));
                }
            }
            if made > 0 {
                return Ok(made);
            }
        }
    }
}

/// Whether a decoder's error left content undecoded. A failed checksum does
/// not: it is reported once everything has been decoded.
pub fn lost_content(e: &io::Error) -> bool {
    !crate::is_checksum_mismatch(e)
}

/// The most `encoded` bytes may decode to under `limits.max_compression_ratio`,
/// which like a member's acts only past `limits.max_buffer_bytes`.
pub fn ratio_bound(encoded: u64, limits: &Limits) -> u64 {
    crate::stream::ratio_cap(encoded, &Budget::new(limits.clone())).unwrap_or(u64::MAX)
}
