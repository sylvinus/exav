//! JPEG streams in a source, and what their headers say.
//!
//! The walk follows ITU-T T.81 (the JPEG standard): marker segments by their
//! length until the first scan, then the entropy-coded data until the end of
//! image marker. Nothing here decodes pixels. Nothing here is capped by a
//! count: what a search costs is told to the caller ([`Cost`]) as it goes.

use std::collections::BTreeSet;

use super::tiff;
use super::{Cost, Meter};
use crate::source::{ByteSource, Sub};

/// What the headers of one JPEG stream say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    pub width: u32,
    pub height: u32,
    pub components: u8,
    /// Bytes from the start marker to the end of the stream: after the end
    /// marker, or the end of the data when the stream is cut short.
    pub len: usize,
    /// The Exif orientation (1 to 8) of the stream's own APP1 segment.
    pub orientation: Option<u8>,
}

/// One marker segment.
#[derive(Clone, Copy, Debug)]
pub struct Segment {
    pub marker: u8,
    /// Where the `0xFF` of the marker is.
    pub at: usize,
    /// Where the segment's body is, and how long it is.
    pub body: usize,
    pub len: usize,
}

impl Segment {
    /// Where the next segment, or the entropy-coded data of a scan, starts.
    pub fn end(&self) -> usize {
        self.body + self.len
    }
}

/// The marker segments of a stream, from the byte after its start marker,
/// up to and including the first scan's header. It ends at a marker that is
/// no segment (a standalone one, a second start, the end of image), at a
/// segment that does not fit the source, and at the end of the source.
pub struct Segments<'a> {
    src: &'a dyn ByteSource,
    at: usize,
    done: bool,
}

impl<'a> Segments<'a> {
    pub fn new(src: &'a dyn ByteSource, at: usize) -> Self {
        Segments {
            src,
            at,
            done: false,
        }
    }
}

impl Iterator for Segments<'_> {
    type Item = Segment;

    fn next(&mut self) -> Option<Segment> {
        if self.done {
            return None;
        }
        // Fill bytes may come before a marker.
        let (head, at) = loop {
            let head = self.src.window(self.at, 4);
            if head.len() < 4 || head[0] != 0xFF {
                self.done = true;
                return None;
            }
            if head[1] != 0xFF {
                break (head, self.at);
            }
            self.at += 1;
        };
        let marker = head[1];
        // Standalone markers, a second start marker, or an end of image.
        if matches!(marker, 0x00 | 0x01 | 0xD0..=0xD9) {
            self.done = true;
            return None;
        }
        let total = usize::from(head[2]) << 8 | usize::from(head[3]);
        let end = at.checked_add(2 + total).filter(|&e| e <= self.src.len());
        let Some(end) = end.filter(|_| total >= 2) else {
            self.done = true;
            return None;
        };
        self.at = end;
        if marker == 0xDA {
            self.done = true;
        }
        Some(Segment {
            marker,
            at,
            body: at + 4,
            len: total - 2,
        })
    }
}

/// The stream that starts at `at`: a start marker, then segments up to a
/// first scan, with a baseline, extended sequential or progressive frame of 8
/// bits and one, three or four components, Huffman or arithmetic coded, which the
/// decoder reads. Lossless and hierarchical streams are `None`, as is anything else.
/// Each segment walked, and the image data gone through for its end, is told
/// to `meter` as bytes examined; when it says stop, so does the walk (`None`,
/// as for anything that is no stream).
pub fn parse(src: &dyn ByteSource, at: usize, meter: Meter<'_>) -> Option<Info> {
    if src.window(at, 3).as_ref() != [0xFF, 0xD8, 0xFF] {
        return None;
    }
    let (mut width, mut height, mut components) = (0usize, 0usize, 0u8);
    let mut orientation = None;
    for seg in Segments::new(src, at + 2) {
        if !meter(Cost::Examined(seg.len as u64 + 4)) {
            return None;
        }
        match seg.marker {
            // Lossless and differential frames.
            0xC3 | 0xC5..=0xC7 | 0xCB | 0xCD..=0xCF => return None,
            0xC0..=0xC2 | 0xC9 | 0xCA => {
                let body = src.window(seg.body, seg.len);
                if width != 0 || body.len() < 6 || body[0] != 8 {
                    return None;
                }
                height = usize::from(body[1]) << 8 | usize::from(body[2]);
                width = usize::from(body[3]) << 8 | usize::from(body[4]);
                components = body[5];
                if width == 0
                    || height == 0
                    || !matches!(components, 1 | 3 | 4)
                    || body.len() != 6 + 3 * usize::from(components)
                {
                    return None;
                }
            }
            0xE1 if orientation.is_none() => {
                orientation = exif_orientation(src, &seg);
            }
            0xDA => {
                if width == 0 {
                    return None;
                }
                // Any number of tables can name the same stream.
                let end = entropy_end(src, seg.end());
                if !meter(Cost::Examined(end.saturating_sub(seg.end()) as u64)) {
                    return None;
                }
                return Some(Info {
                    width: width as u32,
                    height: height as u32,
                    components,
                    len: end - at,
                    orientation,
                });
            }
            _ => {}
        }
    }
    None
}

/// The orientation in the Exif of an APP1 segment, if it is one.
fn exif_orientation(src: &dyn ByteSource, seg: &Segment) -> Option<u8> {
    let body = src.window(seg.body, seg.len);
    let tiff = body.strip_prefix(b"Exif\0\0")?;
    tiff::orientation(&tiff, 0)
}

/// The end of the stream whose entropy-coded data starts at `at`: past the
/// end of image marker, or the end of the source. Markers between scans (a
/// progressive stream's) are skipped by their length.
pub fn entropy_end(src: &dyn ByteSource, mut at: usize) -> usize {
    loop {
        let w = src.window(at, crate::source::CHUNK);
        if w.is_empty() {
            return src.len();
        }
        let Some(i) = memchr::memchr(0xFF, &w) else {
            at += w.len();
            continue;
        };
        let ff = at + i;
        let Some(&marker) = w.get(i + 1) else {
            // The marker byte is in the next window; at the end of the source
            // there is none.
            if ff + 1 >= src.len() || w.len() < 2 {
                return src.len();
            }
            at = ff;
            continue;
        };
        match marker {
            0xD9 => return ff + 2,
            // A stuffed byte, a restart marker, or a fill byte.
            0x00 | 0xD0..=0xD7 | 0xFF => at = ff + 1,
            _ => {
                let len = src.window(ff + 2, 2);
                let len = match len.as_ref() {
                    [a, b] => usize::from(*a) << 8 | usize::from(*b),
                    _ => return src.len(),
                };
                if len >= 2 && ff + 2 + len <= src.len() {
                    at = ff + 2 + len;
                } else {
                    return src.len();
                }
            }
        }
    }
}

/// The streams in a range of a source, by their start markers, in order. A
/// stream found is not searched again inside. The headers walked are told to
/// the meter; when it says stop, the search ends and [`Finder::stopped`] is
/// set.
pub struct Finder<'a> {
    src: &'a dyn ByteSource,
    at: usize,
    to: usize,
    pub stopped: bool,
}

impl<'a> Finder<'a> {
    pub fn new(src: &'a dyn ByteSource, from: usize, to: usize) -> Self {
        Finder {
            src,
            at: from,
            to: to.min(src.len()),
            stopped: false,
        }
    }

    pub fn next(&mut self, meter: Meter<'_>) -> Option<(usize, Info)> {
        while let Some(start) = self.src.find(&[0xFF, 0xD8, 0xFF], self.at, self.to) {
            self.at = start + 1;
            let mut said_stop = false;
            let found = parse(self.src, start, &mut |c| {
                let go = meter(c);
                said_stop |= !go;
                go
            });
            if said_stop {
                self.stopped = true;
                return None;
            }
            if let Some(info) = found {
                self.at = start.saturating_add(info.len).max(self.at);
                return Some((start, info));
            }
        }
        None
    }
}

/// A picture a JPEG file stores beside its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stored {
    /// The thumbnail of the Exif segment (IFD1).
    Thumbnail,
    /// A picture of a multi-picture file's index (CIPA DC-007), by its place
    /// in the index.
    Multi(usize),
    /// A stream found by its start marker, in a segment or after the end of
    /// the image.
    Embedded,
}

/// The pictures a JPEG file stores beside its own, as `(kind, start, length)`
/// to `sink`, which says whether to go on: the Exif thumbnail, the pictures
/// of a multi-picture index, and any stream found by its start marker in the
/// header's segments or past the end of the image. A picture is given once,
/// whatever finds it. `table_cap` bounds the bytes of a directory's tables
/// that are held. Returns whether the walk went to the end.
pub fn stored(
    src: &dyn ByteSource,
    table_cap: usize,
    meter: Meter<'_>,
    sink: &mut dyn FnMut(Stored, usize, usize) -> bool,
) -> bool {
    let mut seen: BTreeSet<usize> = BTreeSet::new();
    let mut give = |kind: Stored, at: usize, len: usize, seen: &mut BTreeSet<usize>| {
        if !seen.insert(at) {
            return true;
        }
        sink(kind, at, len)
    };
    // The segments up to the first scan.
    let mut segments = Segments::new(src, 2);
    let mut scan = None;
    for seg in segments.by_ref() {
        if !meter(Cost::Examined(seg.len as u64 + 4)) {
            return false;
        }
        match seg.marker {
            0xE1 => {
                if let Some((at, len)) = exif_thumbnail(src, &seg, table_cap, meter)
                    && !give(Stored::Thumbnail, at, len, &mut seen)
                {
                    return false;
                }
            }
            0xE2 => {
                let mut pictures = Vec::new();
                if !multi_pictures(src, &seg, table_cap, meter, &mut pictures) {
                    return false;
                }
                for (k, (at, len)) in pictures {
                    if !give(Stored::Multi(k), at, len, &mut seen) {
                        return false;
                    }
                }
            }
            0xDA => scan = Some(seg),
            _ => {}
        }
    }
    // The streams the segments hold, and those after the image.
    let (header_end, image_end) = match scan {
        Some(s) => (s.at, entropy_end(src, s.end())),
        None => (src.len(), src.len()),
    };
    for (from, to) in [(2, header_end), (image_end, src.len())] {
        let mut finder = Finder::new(src, from, to);
        while let Some((at, info)) = finder.next(meter) {
            if !give(Stored::Embedded, at, info.len, &mut seen) {
                return false;
            }
        }
        if finder.stopped {
            return false;
        }
    }
    true
}

/// The thumbnail of the Exif in an APP1 segment: the stream JPEGInterchangeFormat
/// names in the directory after the first.
fn exif_thumbnail(
    src: &dyn ByteSource,
    seg: &Segment,
    cap: usize,
    meter: Meter<'_>,
) -> Option<(usize, usize)> {
    if src.window(seg.body, 6).as_ref() != b"Exif\0\0" {
        return None;
    }
    // The segment is the TIFF structure's whole source: offsets in it do not
    // reach past it.
    let sub = Sub::new(src, seg.body + 6, seg.len.saturating_sub(6));
    let (_, mut walk) = tiff::Walk::new(&sub, 0, cap)?;
    let first = walk.next()?;
    let thumbnail = walk.find(|i| i.at == first.next as usize);
    if !meter(Cost::Examined(walk.examined)) {
        return None;
    }
    let (at, len) = thumbnail?.jpeg?;
    stream_at(&sub, at as usize, len as usize, meter).map(|(at, len)| (seg.body + 6 + at, len))
}

/// The stream a header declares at `at`, `len` bytes long (0: to the end of
/// the source): where it is and how long it is, by its own headers, not
/// past what is declared.
fn stream_at(
    src: &dyn ByteSource,
    at: usize,
    len: usize,
    meter: Meter<'_>,
) -> Option<(usize, usize)> {
    let end = if len == 0 {
        src.len()
    } else {
        at.saturating_add(len).min(src.len())
    };
    let sub = Sub::new(src, at, end.saturating_sub(at));
    parse(&sub, 0, meter).map(|info| (at, info.len))
}

/// The pictures after the first of the multi-picture index in an APP2
/// segment, as `(index, (start, length))`.
fn multi_pictures(
    src: &dyn ByteSource,
    seg: &Segment,
    cap: usize,
    meter: Meter<'_>,
    out: &mut Vec<(usize, (usize, usize))>,
) -> bool {
    if src.window(seg.body, 4).as_ref() != b"MPF\0" {
        return true;
    }
    // Offsets of the pictures count from the header after the identifier,
    // and name places of the file, not of the segment.
    let base = seg.body + 4;
    let Some((_, mut walk)) = tiff::Walk::new(src, base, cap) else {
        return true;
    };
    let rd = walk.reader();
    let first = walk.next();
    if !meter(Cost::Examined(walk.examined)) {
        return false;
    }
    let Some((at, size)) = first.and_then(|i| i.mp_entries) else {
        return true;
    };
    for k in 0..size / 16 {
        if !meter(Cost::Examined(16)) {
            return false;
        }
        let Some(e) = rd.bytes(at + 16 * k, 16) else {
            break;
        };
        let word = |o: usize| {
            let b = [e[o], e[o + 1], e[o + 2], e[o + 3]];
            if rd.le {
                u32::from_le_bytes(b)
            } else {
                u32::from_be_bytes(b)
            }
        };
        // The first picture is the file's own: its offset is 0.
        let (len, offset) = (word(4) as usize, word(8) as usize);
        if offset == 0 {
            continue;
        }
        let Some(start) = base.checked_add(offset) else {
            continue;
        };
        if let Some(found) = stream_at(src, start, len, meter) {
            out.push((k, found));
        }
    }
    true
}
