//! GIF as it is seen, where that is not what the hashing decoder reads: an
//! extension of an unknown kind is passed over, as GIF89a asks and browsers
//! do (the decoder refuses the file), and a picture built from several images
//! with no delay between them is shown finished (the decoder gives the first
//! image). The hash is of these pixels only where the decoder refuses the file.

use std::borrow::Cow;
use std::io::Cursor;

use image::{AnimationDecoder, ImageDecoder};

use super::{Channels, Error, Format, How, Pixels, Samples, decode_dynamic};

/// The extension labels GIF89a defines.
const KNOWN: [u8; 4] = [0x01, 0xF9, 0xFE, 0xFF];

/// What the blocks of a file say of how to show it.
#[derive(Default)]
struct Blocks {
    /// Where the extensions of unknown kinds are.
    unknown: Vec<std::ops::Range<usize>>,
    /// The first image has no delay and another follows it.
    delayless: bool,
    /// The file asks to be played again.
    loops: bool,
    /// Some image has a delay.
    waits: bool,
}

/// Where the data sub-blocks that start at `at` end, past their terminator.
fn after_sub_blocks(data: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let len = usize::from(*data.get(at)?);
        at += 1 + len;
        if len == 0 {
            return Some(at);
        }
    }
}

/// The blocks up to the trailer, or to where they stop making sense.
fn blocks(data: &[u8]) -> Blocks {
    let mut found = Blocks::default();
    // A colour table's size, from the flags that announce it.
    let table = |flags: u8| {
        if flags & 0x80 != 0 {
            6usize << (flags & 7)
        } else {
            0
        }
    };
    // The header and the logical screen descriptor.
    let Some(&flags) = data.get(10) else {
        return found;
    };
    let mut at = 13 + table(flags);
    let (mut images, mut delay) = (0, 0);
    while let Some(&introducer) = data.get(at) {
        match introducer {
            0x21 => {
                let Some(&label) = data.get(at + 1) else {
                    break;
                };
                let Some(end) = after_sub_blocks(data, at + 2) else {
                    break;
                };
                if !KNOWN.contains(&label) {
                    found.unknown.push(at..end);
                }
                // Graphic control: size, flags, delay.
                if label == 0xF9 {
                    let this = data
                        .get(at + 4..at + 6)
                        .map_or(0, |d| u16::from_le_bytes([d[0], d[1]]));
                    found.waits |= this != 0;
                    if images == 0 {
                        delay = this;
                    }
                }
                let application = data.get(at + 3..at + 14);
                if label == 0xFF
                    && (application == Some(b"NETSCAPE2.0") || application == Some(b"ANIMEXTS1.0"))
                {
                    found.loops = true;
                }
                at = end;
            }
            0x2C => {
                images += 1;
                if images == 2 {
                    found.delayless = delay == 0;
                }
                let Some(&flags) = data.get(at + 9) else {
                    break;
                };
                // The descriptor, the local table, the LZW code size.
                let Some(end) = after_sub_blocks(data, at + 10 + table(flags) + 1) else {
                    break;
                };
                at = end;
            }
            _ => break,
        }
    }
    found
}

/// `data` without the extensions at `unknown`.
fn without(data: &[u8], unknown: &[std::ops::Range<usize>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut from = 0;
    for r in unknown {
        out.extend_from_slice(&data[from..r.start]);
        from = r.end;
    }
    out.extend_from_slice(&data[from..]);
    out
}

/// `data` without its extensions of unknown kinds.
#[cfg(feature = "qr")]
pub(super) fn known_blocks(data: &[u8]) -> Cow<'_, [u8]> {
    let found = blocks(data);
    if found.unknown.is_empty() {
        Cow::Borrowed(data)
    } else {
        Cow::Owned(without(data, &found.unknown))
    }
}

/// The still picture of `data`, or [`Error::Undecodable`] when the hashing
/// decoder's reading is the one to show.
pub(super) fn decode(data: &[u8], max_alloc: u64) -> Result<Pixels, Error> {
    let found = blocks(data);
    let data = if found.unknown.is_empty() {
        Cow::Borrowed(data)
    } else {
        Cow::Owned(without(data, &found.unknown))
    };
    // A file that loops and never waits is an animation with no timing, which
    // browsers play: its first image stands for it.
    if found.delayless
        && (found.waits || !found.loops)
        && let Some(pixels) = finished(&data, max_alloc)
    {
        return Ok(pixels);
    }
    match data {
        Cow::Owned(data) => {
            decode_dynamic(&data, Format::Gif, max_alloc, How::SHOWN).map(Pixels::from_dynamic)
        }
        Cow::Borrowed(_) => Err(Error::Undecodable),
    }
}

/// The picture once every image with no delay is drawn: the one that is up
/// when the first wait starts. Each image costs a pass over the canvas, so no
/// more pixels are composed than `max_alloc` counts bytes; a picture of more
/// images than that is shown as far as it got.
fn finished(data: &[u8], max_alloc: u64) -> Option<Pixels> {
    let mut decoder = image::codecs::gif::GifDecoder::new(Cursor::new(data)).ok()?;
    let mut limits = image::Limits::default();
    limits.max_alloc = Some(max_alloc);
    decoder.set_limits(limits).ok()?;
    let (width, height) = decoder.dimensions();
    let canvas = (u64::from(width) * u64::from(height)).max(1);
    let most = usize::try_from(max_alloc / canvas).unwrap_or(usize::MAX);
    let mut shown = None;
    for frame in decoder.into_frames().take(most) {
        // A damaged image ends the picture at the one before it.
        let Ok(frame) = frame else {
            break;
        };
        let waits = frame.delay().numer_denom_ms().0 != 0;
        shown = Some(frame.into_buffer());
        if waits {
            break;
        }
    }
    Some(Pixels {
        width,
        height,
        channels: Channels::Rgba,
        samples: Samples::U8(shown?.into_raw()),
    })
}
