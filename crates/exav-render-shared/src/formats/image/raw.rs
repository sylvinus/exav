//! Camera RAW files, shown by the preview they carry, or developed.
//!
//! A RAW file holds the sensor data and, next to it, JPEG previews of
//! several sizes, sometimes an uncompressed RGB one. [`decode`] finds them
//! and gives the largest the budget allows, with the Exif orientation applied.
//! When that preview is small (under [`SMALL_PREVIEW`] pixels on its longer
//! side), or the file holds none, and the sensor data is one the developer
//! reads (`dng`, `families`), the picture is developed from it instead, at
//! half the sensor's size, and the preview stays where that fails.
//!
//! The reader that finds the previews, and what families it knows, is
//! `exav_unpack::raw`: the scanner lists the same previews as members of the
//! file. This module decodes the one that is shown, within the bounds a
//! viewer wants on a hostile file ([`MAX_IFDS`] and the others below), which
//! the scanner puts on its own limits. Developing is bounded by the same
//! `max_alloc` as any decode.
//!
//! This product includes DNG technology under license by Adobe.

use std::time::Instant;

use exav_unpack::raw as reader;
use exav_unpack::raw::{Candidate, Cost, Evidence, Head, Source};

#[cfg(test)]
use super::DECODE_MAX;
use super::colour as carried;
use super::{Channels, Error, Format, How, Pixels, Samples, decode_dynamic, passed};

pub use reader::Kind;

mod colour;
mod develop;
mod dng;
mod families;
mod opcodes;
mod raster;
mod tone;

use crate::formats::ljpeg::{self, Why};

/// A preview whose longer side is under this many pixels is a thumbnail, and
/// the developed picture (half the sensor, a few thousand pixels) is shown
/// instead where there is one. The 1024-pixel previews that converters write
/// are not.
pub const SMALL_PREVIEW: u32 = 1024;

/// 16-bit samples that all stay under this hold low values: see
/// [`wide_samples`].
const LOW_TOP: u16 = 1 << 12;

/// Previews tried before giving up on a file.
const MAX_TRIES: usize = 8;
/// Directories read from one file.
const MAX_IFDS: usize = 64;
/// Marker segments walked in one file, in all the streams tried together, so
/// that a file made of nothing but start markers costs a bounded time.
const MAX_SEGMENTS: usize = 1 << 17;
/// Previews kept from one file.
const MAX_FOUND: usize = 64;
/// Bytes of strip and SubIFD tables held for one file.
const TABLES: usize = 1 << 20;
/// Boxes read in one CR3 file, at every level together, to find its
/// orientation.
const MAX_BOXES: usize = 256;

/// The family of a RAW file, or `None` for anything else, a plain TIFF
/// included. A TIFF-structured file is a RAW file when it holds sensor
/// data (a colour filter array, a maker's compression) or the DNG tags, or
/// carries a camera maker's name and the SubIFD or JPEG thumbnail such a
/// maker writes; [`preview`] refuses that last kind when it has no preview,
/// as [`Error::Unsupported`], so that the TIFF it may be is read as one.
pub fn detect(data: &[u8]) -> Option<Kind> {
    opened(data).map(|o| o.kind)
}

/// Whether a file that starts with `head` (16 bytes are enough) may be one
/// [`decode`] reads: it starts with a family's signature, or with a TIFF header
/// of a magic number a family uses (42, which a plain TIFF has too).
pub fn may_be(head: &[u8]) -> bool {
    reader::may_be(head)
}

/// Whether a file that starts with `head` (16 bytes are enough) is a camera
/// RAW file by its signature: the scanner then lists its previews as members of
/// it, and reads no picture from the file itself.
pub fn by_signature(head: &[u8]) -> bool {
    matches!(reader::sniff(head), Head::Family(_))
}

/// Whether the scanner lists the previews of this file as members of it: it is
/// a RAW file, and one with signs of it other than a camera maker's name has
/// at least one preview. Such a file is read through them, not as the TIFF it
/// may also be.
pub fn lists_previews(data: &[u8]) -> bool {
    let head = &data[..data.len().min(16)];
    let tiff = match reader::sniff(head) {
        Head::Other => return false,
        Head::Family(kind) if !kind.is_tiff() => return true,
        _ => &data,
    };
    let Some(scan) = reader::scan(tiff, usize::MAX, &mut |_| true) else {
        return false;
    };
    match reader::classify(head, &scan.ifds) {
        None => false,
        Some((_, Evidence::Strong)) => true,
        Some((kind, Evidence::Weak)) => {
            let mut any = false;
            reader::pictures(tiff, kind, Some(&scan), &mut |_| true, &mut |_| {
                any = true;
                false
            });
            any
        }
    }
}

/// What the structure of a file says it is.
struct Opened {
    kind: Kind,
    evidence: Evidence,
    /// The directories, for a family that is a TIFF structure.
    scan: Option<reader::Scan>,
}

/// A meter that lets a viewer read [`MAX_IFDS`] directories and walk
/// [`MAX_SEGMENTS`] marker segments.
fn meter() -> impl FnMut(Cost) -> bool {
    let (mut directories, mut segments) = (0, 0);
    move |cost| match cost {
        Cost::Directory => {
            directories += 1;
            directories <= MAX_IFDS
        }
        Cost::Examined(_) => {
            segments += 1;
            segments <= MAX_SEGMENTS
        }
    }
}

fn opened(data: &[u8]) -> Option<Opened> {
    let head = &data[..data.len().min(16)];
    let tiff = match reader::sniff(head) {
        Head::Other => return None,
        Head::Family(kind) => kind.is_tiff(),
        Head::Tiff(_) => true,
    };
    let scan = if tiff {
        reader::scan(&data, TABLES, &mut meter())
    } else {
        None
    };
    let ifds = scan.as_ref().map_or(&[][..], |s| &s.ifds[..]);
    let (kind, evidence) = reader::classify(head, ifds)?;
    Some(Opened {
        kind,
        evidence,
        scan,
    })
}

/// What [`preview`] chose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    pub kind: Kind,
    /// The preview's size as stored, before the orientation turns it.
    pub width: u32,
    pub height: u32,
    /// The Exif orientation applied, 1 to 8.
    pub orientation: u8,
    /// A JPEG preview, not uncompressed samples.
    pub jpeg: bool,
    /// Previews found in the file, whether the budget allows them or not.
    pub found: usize,
    /// The picture was developed from the sensor data, at half its size
    /// (`width` and `height` are then the picture's): no preview was shown.
    pub developed: bool,
    /// What is shown is a preview under [`SMALL_PREVIEW`] of a photograph at
    /// least twice its size (or of a size the file does not state where it is
    /// read).
    pub thumbnail: bool,
    /// The developed picture lacks a correction the file says is required (a
    /// mandatory DNG opcode that was not applied).
    pub uncorrected: bool,
}

/// The picture of a RAW file as 8-bit pixels with the orientation applied: the
/// largest preview that fits `max_alloc` bytes, or, for
/// a small preview or none (see [`SMALL_PREVIEW`]), the picture developed from
/// the sensor data where the file is of a family that is read. A picture is
/// budgeted as the RGBA form a display takes (4 bytes a pixel, 6 when it must be
/// turned), and a developed one with the sensor samples and its working
/// memory too. [`Error::Unsupported`] when the bytes are not a RAW file,
/// [`Error::NoPreview`] when it holds none a decoder reads.
pub fn decode(data: &[u8], max_alloc: u64) -> Result<Pixels, Error> {
    decode_until(data, max_alloc, None)
}

/// [`decode`]; [`Error::OutOfTime`] when a JPEG in the file is still being
/// decoded at the deadline.
pub(super) fn decode_until(
    data: &[u8],
    max_alloc: u64,
    deadline: Option<Instant>,
) -> Result<Pixels, Error> {
    std::panic::catch_unwind(|| read(data, max_alloc, deadline))
        .unwrap_or(Err(Error::Undecodable))
        .map(|(p, _)| p)
}

/// [`decode`], with what was chosen. A decoder panic is caught and reported
/// [`Error::Undecodable`].
pub fn preview(data: &[u8], max_alloc: u64) -> Result<(Pixels, Info), Error> {
    std::panic::catch_unwind(|| read(data, max_alloc, None)).unwrap_or(Err(Error::Undecodable))
}

/// The picture developed from the sensor data, whatever previews the file
/// holds, with the orientation applied. [`Error::Unsupported`] when the file is
/// not RAW or its sensor data is not one the developer reads.
pub fn develop(data: &[u8], max_alloc: u64) -> Result<(Pixels, Info), Error> {
    develop_until(data, max_alloc, None)
}

/// [`develop`]; [`Error::OutOfTime`] when the deadline came while a DNG's
/// sensor data was read.
#[doc(hidden)]
pub fn develop_until(
    data: &[u8],
    max_alloc: u64,
    deadline: Option<Instant>,
) -> Result<(Pixels, Info), Error> {
    std::panic::catch_unwind(|| {
        let opened = opened(data).ok_or(Error::Unsupported)?;
        let developed = develop_file(data, &opened, max_alloc, deadline);
        let (p, missed) = developed.map_err(|why| match why {
            _ if passed(deadline) => Error::OutOfTime,
            Why::Unsupported(_) => Error::Unsupported,
            Why::Damaged(_) => Error::Undecodable,
            Why::TooLarge => Error::TooLarge,
        })?;
        let main = main_orientation(data, &opened);
        let info = Info {
            kind: opened.kind,
            width: p.width,
            height: p.height,
            orientation: main,
            jpeg: false,
            found: 0,
            developed: true,
            thumbnail: false,
            uncorrected: missed > 0,
        };
        Ok((orient(p, main), info))
    })
    .unwrap_or(Err(Error::Undecodable))
}

fn read(data: &[u8], max_alloc: u64, deadline: Option<Instant>) -> Result<(Pixels, Info), Error> {
    let opened = opened(data).ok_or(Error::Unsupported)?;
    let limit = max_alloc;
    let mut found = candidates(data, &opened);
    if found.is_empty() && opened.evidence == Evidence::Weak {
        return Err(Error::Unsupported);
    }
    let main = main_orientation(data, &opened);
    // Largest first; the first listed (the structured ones) among equals.
    found.sort_by_key(|c| std::cmp::Reverse(u64::from(c.width) * u64::from(c.height)));
    let shown = show_preview(data, &opened, &found, main, (limit, deadline));
    if matches!(shown, Err(Error::OutOfTime)) {
        return shown;
    }
    // An Olympus file of the first generation keeps its sensor as the grey
    // picture of its first directory, which is a mosaic, not a picture.
    let mosaic = opened.kind == Kind::Orf
        && shown
            .as_ref()
            .is_ok_and(|(p, i)| !i.jpeg && p.channels == Channels::Luma);
    if !mosaic
        && !shown
            .as_ref()
            .map_or(true, |(_, i)| is_small(i.width, i.height))
    {
        return shown;
    }
    match develop_file(data, &opened, limit, deadline) {
        Ok((p, missed)) => {
            let info = Info {
                kind: opened.kind,
                width: p.width,
                height: p.height,
                orientation: main,
                jpeg: false,
                found: found.len(),
                developed: true,
                thumbnail: false,
                uncorrected: missed > 0,
            };
            Ok((orient(p, main), info))
        }
        Err(_) if passed(deadline) => Err(Error::OutOfTime),
        // A file with no preview and sensor data that does not fit says so; any
        // other failure leaves what the previews gave.
        Err(why) => match (shown, why) {
            (Err(Error::NoPreview), Why::TooLarge) => Err(Error::TooLarge),
            (shown, _) => shown,
        },
    }
}

/// Whether a preview of this size is a thumbnail (see [`SMALL_PREVIEW`]).
fn is_small(width: u32, height: u32) -> bool {
    width.max(height) < SMALL_PREVIEW
}

/// The longer side of the photograph, from the sizes the directories and the
/// Exif state. `None` for a file that states none there (CRW).
fn photo_side(data: &[u8], opened: &Opened) -> Option<u32> {
    const EXIF_SIZE: [u16; 2] = [0xA002, 0xA003];
    let scan = opened.scan.as_ref()?;
    scan.ifds
        .iter()
        .flat_map(|i| {
            let dir = reader::Dir::open(&data, 0, scan.header.le, i.at, data.len());
            let exif = EXIF_SIZE.map(|tag| dir.as_ref().and_then(|d| d.get(tag)?.u(0)));
            [i.width, i.height, exif[0], exif[1]]
        })
        .flatten()
        .max()
}

/// The picture developed from the sensor data of a file.
fn develop_file(
    data: &[u8],
    opened: &Opened,
    limit: u64,
    deadline: Option<Instant>,
) -> Result<(Pixels, u32), Why> {
    let mosaic = match (opened.kind, &opened.scan) {
        (Kind::Dng, Some(scan)) => dng::mosaic(data, scan, limit, deadline)?,
        (kind, scan) => families::mosaic(data, kind, scan.as_ref(), limit)?,
    };
    develop::develop(&mosaic)
}

/// The largest of the previews `found` (largest first) that fits `limit`.
fn show_preview(
    data: &[u8],
    opened: &Opened,
    found: &[Candidate],
    main: u8,
    (limit, deadline): (u64, Option<Instant>),
) -> Result<(Pixels, Info), Error> {
    let (mut too_large, mut tries) = (false, 0);
    for c in found {
        let orientation = c.orientation.unwrap_or(main);
        let pixels = u64::from(c.width) * u64::from(c.height);
        let per_pixel = if orientation > 1 { 6 } else { 4 };
        if pixels.saturating_mul(per_pixel) > limit {
            too_large = true;
            continue;
        }
        tries += 1;
        if tries > MAX_TRIES {
            break;
        }
        let decoded = match decode_candidate(data, c, limit, deadline) {
            Ok(decoded) => decoded,
            Err(Error::OutOfTime) => return Err(Error::OutOfTime),
            Err(why) => {
                too_large |= why == Error::TooLarge;
                continue;
            }
        };
        let decoded = carried::convert(decoded, preview_profile(data, opened, c).as_ref());
        let info = Info {
            kind: opened.kind,
            width: c.width,
            height: c.height,
            orientation,
            jpeg: matches!(c.source, Source::Jpeg { .. }),
            found: found.len(),
            developed: false,
            thumbnail: is_small(c.width, c.height)
                && photo_side(data, opened).is_none_or(|s| s / 2 >= c.width.max(c.height)),
            uncorrected: false,
        };
        return Ok((orient(decoded, orientation), info));
    }
    Err(if too_large {
        Error::TooLarge
    } else if found.is_empty() {
        Error::NoPreview
    } else {
        Error::Undecodable
    })
}

/// The previews a file holds, [`MAX_FOUND`] at most.
fn candidates(data: &[u8], opened: &Opened) -> Vec<Candidate> {
    let mut out = Vec::new();
    reader::pictures(
        &data,
        opened.kind,
        opened.scan.as_ref(),
        &mut meter(),
        &mut |c| {
            out.push(c);
            out.len() < MAX_FOUND
        },
    );
    out
}

/// The orientation of the file itself, for the previews that carry none: the
/// JPEGs of a CR3 hold no Exif of their own.
fn main_orientation(data: &[u8], opened: &Opened) -> u8 {
    let o = match (opened.kind, &opened.scan) {
        (Kind::Cr3, _) => reader::cr3_orientation(&data, MAX_BOXES),
        (_, Some(scan)) => scan
            .ifds
            .first()
            .and_then(|i| i.orientation)
            .and_then(|o| u8::try_from(o).ok())
            .filter(|o| (1..=8).contains(o)),
        _ => None,
    };
    o.unwrap_or(1)
}

/// The colour profile a JPEG preview is shown by.
fn preview_profile(data: &[u8], opened: &Opened, c: &Candidate) -> Option<carried::Profile> {
    #[cfg(feature = "icc")]
    if let Source::Jpeg { at, len } = c.source {
        let jpeg = data.get(at..at.checked_add(len)?)?;
        return carried::of_preview(jpeg, || {
            let scan = opened.scan.as_ref()?;
            carried::names_adobe(data, scan.header.le, scan.ifds.first()?.at)
        });
    }
    #[cfg(not(feature = "icc"))]
    let _ = (data, opened, c);
    None
}

fn decode_candidate(
    data: &[u8],
    c: &Candidate,
    limit: u64,
    deadline: Option<Instant>,
) -> Result<Pixels, Error> {
    let bad = Error::Undecodable;
    match &c.source {
        Source::Jpeg { at, len } => {
            let how = How {
                deadline,
                ..How::DISPLAY
            };
            let end = at.checked_add(*len).ok_or(bad)?;
            let slice = data.get(*at..end).ok_or(bad)?;
            let p = Pixels::from_dynamic(decode_dynamic(slice, Format::Jpeg, limit, how)?);
            // The SOF the candidate was ranked by is what the decoder reads.
            if p.width == c.width && p.height == c.height {
                Ok(p)
            } else {
                Err(bad)
            }
        }
        Source::Samples(strips) => {
            let channels = if strips.channels == 3 {
                Channels::Rgb
            } else {
                Channels::Luma
            };
            let held = strips
                .ranges
                .iter()
                .map(|&(from, to)| data.get(from..to))
                .collect::<Option<Vec<_>>>()
                .ok_or(bad)?;
            // The strips hold all of it, so the allocation is no larger than
            // the data it is read from.
            let out = if strips.wide {
                wide_samples(&held, strips.le)
            } else {
                held.concat()
            };
            Ok(Pixels {
                width: c.width,
                height: c.height,
                channels,
                samples: Samples::U8(out),
            })
        }
    }
}

/// 16-bit samples as 8-bit ones: the high byte. A picture whose largest sample
/// is under [`LOW_TOP`] would be black that way: these are a sensor's linear
/// counts (Kodak DCS), scaled to the largest and given sRGB's curve.
fn wide_samples(strips: &[&[u8]], le: bool) -> Vec<u8> {
    let values = || {
        let mut bytes = strips.iter().flat_map(|s| s.iter().copied());
        std::iter::from_fn(move || {
            let pair = [bytes.next()?, bytes.next()?];
            Some(if le {
                u16::from_le_bytes(pair)
            } else {
                u16::from_be_bytes(pair)
            })
        })
    };
    let top = values().max().unwrap_or(0);
    if top == 0 || top >= LOW_TOP {
        return values().map(|v| (v >> 8) as u8).collect();
    }
    let table: Vec<u8> = (0..=top)
        .map(|v| (develop::gamma(f32::from(v) / f32::from(top)) * 255.0 + 0.5) as u8)
        .collect();
    values().map(|v| table[usize::from(v)]).collect()
}

/// `pixels` turned and mirrored as Exif orientation `orientation` says (1 is
/// as stored; 5 to 8 swap width and height).
#[doc(hidden)]
pub fn orient(pixels: Pixels, orientation: u8) -> Pixels {
    let Samples::U8(src) = &pixels.samples else {
        return pixels;
    };
    if !(2..=8).contains(&orientation) {
        return pixels;
    }
    let (w, h) = (pixels.width as usize, pixels.height as usize);
    let n = pixels.channels.count();
    let (nw, nh) = if orientation >= 5 { (h, w) } else { (w, h) };
    let mut dst = vec![0u8; src.len()];
    for y in 0..h {
        for x in 0..w {
            let (dx, dy) = match orientation {
                2 => (w - 1 - x, y),
                3 => (w - 1 - x, h - 1 - y),
                4 => (x, h - 1 - y),
                5 => (y, x),
                6 => (h - 1 - y, x),
                7 => (h - 1 - y, w - 1 - x),
                _ => (y, w - 1 - x),
            };
            let from = (y * w + x) * n;
            let to = (dy * nw + dx) * n;
            dst[to..to + n].copy_from_slice(&src[from..from + n]);
        }
    }
    Pixels {
        width: nw as u32,
        height: nh as u32,
        channels: pixels.channels,
        samples: Samples::U8(dst),
    }
}

#[cfg(test)]
mod build;
#[cfg(test)]
mod develop_tests;
#[cfg(test)]
mod tests;
