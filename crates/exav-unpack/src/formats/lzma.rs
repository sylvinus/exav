//! The LZMA readers of the formats that carry LZMA: [`deferred`] for a raw
//! LZMA stream (and [`alone_reader`] for one with an `.lzma` header), and
//! [`SansIo`], the reader exav puts around `lzma_rust2`'s sans-I/O decoders, for
//! LZMA2 and the `.lzma` file.
use std::io::{self, Read};

use lzma_rust2::{Action, Lzma2Stream, LzmaReader, LzmaStream, Status, StreamResult};

/// What the raw LZMA streams of the formats that carry one are read with.
#[cfg_attr(not(feature = "lzip"), allow(dead_code))]
pub(crate) type Deferred<'a> = LzmaReader<Box<dyn Read + 'a>>;

/// The raw LZMA stream of a member (ZIP method 14, a 7z LZMA coder, the LZMA
/// blocks of other formats) decoded as it is read, `size` its declared output
/// (`u64::MAX`: to its end marker). Errors are deferred: a read hands over what
/// it decoded before one, and for a stream the input ends inside, the symbols
/// of its last bytes too, which the sans-I/O decoder keeps back (the rest is
/// absent: `UnexpectedEof`). The input is boxed so that one decoder is compiled
/// for all the formats.
#[cfg_attr(
    not(any(
        feature = "lzip",
        feature = "sevenz",
        feature = "egg",
        feature = "erofs",
        feature = "upx",
        feature = "inno",
        feature = "nsis",
        feature = "swf"
    )),
    allow(dead_code)
)]
pub(crate) fn deferred<'a>(
    raw: Box<dyn Read + 'a>,
    size: u64,
    props: u8,
    dict: u32,
) -> Option<Deferred<'a>> {
    let mut r = LzmaReader::new_with_props(raw, size, props, dict, None).ok()?;
    r.set_defer_errors(true);
    Some(r)
}

/// [`deferred`], as a reader.
#[cfg_attr(
    not(any(
        all(feature = "zip", feature = "lzip"),
        feature = "sevenz",
        feature = "egg",
        feature = "erofs",
        feature = "upx",
        feature = "inno",
        feature = "nsis",
        feature = "swf"
    )),
    allow(dead_code)
)]
pub(crate) fn member_reader<'a>(
    raw: impl Read + 'a,
    size: u64,
    props: u8,
    dict: u32,
) -> Option<Box<dyn Read + 'a>> {
    Some(Box::new(deferred(Box::new(raw), size, props, dict)?))
}

/// The bytes of the header of an `.lzma` file: the properties, the dictionary
/// size and the size of the output.
#[cfg_attr(not(any(feature = "lzma", feature = "squashfs")), allow(dead_code))]
pub(crate) const ALONE_HEADER: usize = 13;

/// Why a stream with the header of an `.lzma` file whose LZMA dictionary is over
/// 64 MiB and the buffer limit is read no further than the window it could be
/// given.
#[cfg_attr(not(any(feature = "lzma", feature = "squashfs")), allow(dead_code))]
pub(crate) const ALONE_DICT_OVER_LIMIT: &str =
    "LZMA stream's dictionary is over 64 MiB and the buffer limit (--max-object-bytes)";

/// [`member_reader`] of a stream that opens with the 13-byte header of an
/// `.lzma` file, which is read here: the dictionary is the window
/// [`crate::lzma_window`] gives for what it declares, for the output size it
/// says, and a stream that goes on past a window smaller than the declared
/// dictionary is a limit.
#[cfg_attr(not(feature = "squashfs"), allow(dead_code))]
pub(crate) fn alone_reader<'a>(
    mut raw: impl Read + 'a,
    max_buffer: u64,
) -> Option<Box<dyn Read + 'a>> {
    let mut head = [0u8; ALONE_HEADER];
    raw.read_exact(&mut head).ok()?;
    let declared = u32::from_le_bytes([head[1], head[2], head[3], head[4]]);
    let size = u64::from_le_bytes([
        head[5], head[6], head[7], head[8], head[9], head[10], head[11], head[12],
    ]);
    let (dict, fits) = crate::lzma_window(declared, size, max_buffer);
    let reader = member_reader(raw, size, head[0], dict)?;
    Some(match fits {
        true => reader,
        false => Box::new(Windowed::new(reader, dict, ALONE_DICT_OVER_LIMIT)),
    })
}

/// A reader of an LZMA stream that declares a dictionary larger than a scan
/// may allocate ([`crate::lzma_window`]), which was given the window that fits.
/// What the stream makes past the window may reach back to bytes the window does
/// not hold, so the read ends there with a limit, `why`, unless the stream ends
/// where the window does.
#[cfg_attr(not(feature = "lzma"), allow(dead_code))]
pub(crate) struct Windowed<'a> {
    inner: Box<dyn Read + 'a>,
    /// Bytes to give before the window is full.
    left: u64,
    why: &'static str,
    stopped: bool,
}

#[cfg_attr(not(feature = "lzma"), allow(dead_code))]
impl<'a> Windowed<'a> {
    pub(crate) fn new(inner: Box<dyn Read + 'a>, window: u32, why: &'static str) -> Self {
        Windowed {
            inner,
            left: u64::from(window),
            why,
            stopped: false,
        }
    }
}

impl Read for Windowed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.stopped {
            return Err(crate::stream::limit_stop_because(self.why));
        }
        if self.left == 0 {
            // One byte tells whether the stream ends where the window does.
            let mut next = [0u8; 1];
            if self.inner.read(&mut next)? == 0 {
                return Ok(0);
            }
            self.stopped = true;
            return Err(crate::stream::limit_stop_because(self.why));
        }
        let want = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..want])?;
        self.left = self.left.saturating_sub(n as u64);
        Ok(n)
    }
}

/// A sans-I/O decoder of `lzma_rust2`: they share one shape.
pub(crate) trait Process {
    fn process(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        action: Action,
    ) -> lzma_rust2::Result<StreamResult>;

    /// Bytes handed to the caller so far, those of a call that failed
    /// included.
    fn total_out(&self) -> u64;
}

impl Process for LzmaStream {
    fn process(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        action: Action,
    ) -> lzma_rust2::Result<StreamResult> {
        LzmaStream::process(self, input, output, action)
    }

    fn total_out(&self) -> u64 {
        LzmaStream::total_out(self)
    }
}

impl Process for Lzma2Stream {
    fn process(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        action: Action,
    ) -> lzma_rust2::Result<StreamResult> {
        Lzma2Stream::process(self, input, output, action)
    }

    fn total_out(&self) -> u64 {
        Lzma2Stream::total_out(self)
    }
}

/// Input bytes per decoder call. A call that meets damage loses what it
/// decoded and had not yet handed over, which is at most what this much
/// input decodes to.
const STEP: usize = 1024;

/// A sans-I/O decoder read as it decodes. `lzma_rust2`'s own readers drop
/// the output of a `read` that meets an error, which for a stream cut short
/// is everything decoded since the previous `read`. Here a stream that runs
/// out of input is an `UnexpectedEof` error once the bytes decoded before it
/// are handed over; only the symbols of its last few bytes, which need input
/// that is not there, are lost. [`SansIo::cut_is_damage`] makes that loss an
/// `InvalidData` error. Damage is an error once the bytes decoded before it are
/// handed over, but for those of the last [`STEP`] bytes of input.
pub(crate) struct SansIo<'a> {
    inner: Box<dyn Read + 'a>,
    stream: Box<dyn Process + 'a>,
    input: Box<[u8]>,
    start: usize,
    end: usize,
    input_ended: bool,
    /// The input is all in, and decoding it as if more might come made
    /// nothing more: decode as at the end of the stream.
    finishing: bool,
    done: bool,
    /// The error that ended a call whose output was handed over first.
    failed: Option<io::Error>,
    /// A stream that runs out of input is damage, not an absent rest.
    cut_is_damage: bool,
}

impl<'a> SansIo<'a> {
    #[cfg_attr(
        not(any(feature = "lzma", feature = "sevenz", feature = "inno")),
        allow(dead_code)
    )]
    pub(crate) fn new(inner: impl Read + 'a, stream: impl Process + 'a) -> Self {
        SansIo {
            inner: Box::new(inner),
            stream: Box::new(stream),
            input: vec![0; 4096].into_boxed_slice(),
            start: 0,
            end: 0,
            input_ended: false,
            finishing: false,
            done: false,
            failed: None,
            cut_is_damage: false,
        }
    }

    /// A stream that ends before its end marker is reported as damaged, not as
    /// one whose rest is absent ([`withheld`]): for a file that is the whole
    /// stream, where nothing says the last bytes were meant to be there.
    #[cfg_attr(not(feature = "lzma"), allow(dead_code))]
    pub(crate) fn cut_is_damage(mut self) -> Self {
        self.cut_is_damage = true;
        self
    }
}

/// An end of input inside the stream, as the decoder reports it, is not
/// `UnexpectedEof` here, which says the rest of the input is absent and nothing
/// it holds is left: the decoder keeps back the symbols of the last bytes it was
/// given (hundreds of bytes of output, for text that compresses well), and
/// `xz -dc` writes them. The error is damage, so the scan says the file was not
/// fully examined.
fn withheld(e: io::Error) -> io::Error {
    if e.kind() == io::ErrorKind::UnexpectedEof {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "lzma: stream cut short, the symbols of its last bytes were not decoded",
        )
    } else {
        e
    }
}

impl Read for SansIo<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(e) = self.failed.take() {
            return Err(e);
        }
        if buf.is_empty() || self.done {
            return Ok(0);
        }
        loop {
            if self.start == self.end && !self.input_ended {
                self.start = 0;
                self.end = loop {
                    match self.inner.read(&mut self.input) {
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        r => break r?,
                    }
                };
                self.input_ended = self.end == 0;
            }
            let action = if self.finishing {
                Action::Finish
            } else {
                Action::Run
            };
            let step = self.end.min(self.start + STEP);
            let before = self.stream.total_out();
            let r = match self
                .stream
                .process(&self.input[self.start..step], buf, action)
            {
                Ok(r) => r,
                Err(e) => {
                    self.done = true;
                    let e = if self.cut_is_damage { withheld(e) } else { e };
                    let given = (self.stream.total_out() - before) as usize;
                    if given == 0 {
                        return Err(e);
                    }
                    self.failed = Some(e);
                    return Ok(given);
                }
            };
            self.start += r.bytes_consumed;
            if r.status == Status::StreamEnd {
                self.done = true;
                return Ok(r.bytes_produced);
            }
            if r.bytes_produced > 0 {
                return Ok(r.bytes_produced);
            }
            if self.start < self.end || !self.input_ended {
                // A call takes all the input it is given unless the output
                // fills or the stream ends, so input left here is a stall.
                if r.bytes_consumed == 0 && self.start < self.end {
                    self.done = true;
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "lzma: decoder made no progress",
                    ));
                }
                continue;
            }
            if self.finishing {
                self.done = true;
                let e = io::Error::new(io::ErrorKind::UnexpectedEof, "lzma: stream cut short");
                return Err(if self.cut_is_damage { withheld(e) } else { e });
            }
            self.finishing = true;
        }
    }
}
