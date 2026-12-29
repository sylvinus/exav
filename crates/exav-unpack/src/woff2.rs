//! WOFF 2.0 (W3C Recommendation) into the sfnt it was made from: the brotli
//! stream, and the transformed `glyf`, `loca` and `hmtx` tables. Font
//! collections are not read. Metadata and private blocks are ignored.
//!
//! The glyphs are written with their coordinates packed one point at a time,
//! the shortest form of each, as fontTools writes them.

use std::io::Read;

use crate::content_coding::Brotli;

const SIGNATURE: u32 = u32::from_be_bytes(*b"wOF2");
const TTCF: u32 = u32::from_be_bytes(*b"ttcf");

/// The tags a table directory entry may name by index.
const KNOWN_TAGS: [&[u8; 4]; 63] = [
    b"cmap", b"head", b"hhea", b"hmtx", b"maxp", b"name", b"OS/2", b"post", b"cvt ", b"fpgm",
    b"glyf", b"loca", b"prep", b"CFF ", b"VORG", b"EBDT", b"EBLC", b"gasp", b"hdmx", b"kern",
    b"LTSH", b"PCLT", b"VDMX", b"vhea", b"vmtx", b"BASE", b"GDEF", b"GPOS", b"GSUB", b"EBSC",
    b"JSTF", b"MATH", b"CBDT", b"CBLC", b"COLR", b"CPAL", b"SVG ", b"sbix", b"acnt", b"avar",
    b"bdat", b"bloc", b"bsln", b"cvar", b"fdsc", b"feat", b"fmtx", b"fvar", b"gvar", b"hsty",
    b"just", b"lcar", b"mort", b"morx", b"opbd", b"prop", b"trak", b"Zapf", b"Silf", b"Glat",
    b"Gloc", b"Feat", b"Sill",
];

/// Why a file is not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Not a WOFF2 file.
    NotWoff2,
    /// A font collection.
    Collection,
    /// The result is over the size allowed.
    TooLarge,
    /// What the file says does not hold together.
    Damaged(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotWoff2 => f.write_str("not a WOFF2 file"),
            Self::Collection => f.write_str("a WOFF2 collection is not read"),
            Self::TooLarge => f.write_str("the font is over the size allowed"),
            Self::Damaged(why) => write!(f, "damaged WOFF2: {why}"),
        }
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

const CUT: Error = Error::Damaged("cut short");

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(CUT)?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("N bytes were taken"))
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        self.array().map(u16::from_be_bytes)
    }

    fn i16(&mut self) -> Result<i16> {
        self.array().map(i16::from_be_bytes)
    }

    fn u32(&mut self) -> Result<u32> {
        self.array().map(u32::from_be_bytes)
    }

    /// `UIntBase128`: at most five bytes, no leading zero, no overflow.
    fn base128(&mut self) -> Result<u32> {
        let bad = Error::Damaged("a number is not UIntBase128");
        let mut value = 0u32;
        for i in 0..5 {
            let byte = self.u8()?;
            if (i == 0 && byte == 0x80) || value & 0xFE00_0000 != 0 {
                return Err(bad);
            }
            value = (value << 7) | u32::from(byte & 0x7F);
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(bad)
    }

    /// `255UInt16`.
    fn u255(&mut self) -> Result<u16> {
        match self.u8()? {
            253 => self.u16(),
            254 => Ok(u16::from(self.u8()?) + 506),
            255 => Ok(u16::from(self.u8()?) + 253),
            byte => Ok(u16::from(byte)),
        }
    }
}

struct Entry {
    tag: [u8; 4],
    /// Bytes of the table in the decompressed stream.
    len: u32,
    transformed: bool,
}

/// The sfnt of a WOFF2 file. It is refused when the result would be longer
/// than `max_size`, or than twice the size the file declares for it.
pub fn decode(data: &[u8], max_size: u64) -> Result<Vec<u8>> {
    let mut header = Cursor(data);
    if header.u32() != Ok(SIGNATURE) {
        return Err(Error::NotWoff2);
    }
    let flavor = header.u32()?;
    if flavor == TTCF {
        return Err(Error::Collection);
    }
    let _length = header.u32()?;
    let tables = header.u16()?;
    let _reserved = header.u16()?;
    let declared = u64::from(header.u32()?);
    let compressed = header.u32()?;
    // Version, metadata and private block.
    header.take(24)?;
    if tables == 0 {
        return Err(Error::Damaged("no table"));
    }
    let bound = max_size.min(declared * 2 + 4096);

    let mut entries = Vec::new();
    let mut total = 0u64;
    for _ in 0..tables {
        let flags = header.u8()?;
        let tag = match flags & 0x3F {
            63 => header.array()?,
            index => *KNOWN_TAGS[usize::from(index)],
        };
        let version = flags >> 6;
        let original = header.base128()?;
        let transformed = match (&tag, version) {
            (b"glyf" | b"loca", 0) => true,
            (b"glyf" | b"loca", 3) => false,
            (b"hmtx", 1) => true,
            (b"glyf" | b"loca", _) => return Err(Error::Damaged("unknown transform")),
            (_, 0) => false,
            _ => return Err(Error::Damaged("unknown transform")),
        };
        let len = if transformed {
            header.base128()?
        } else {
            original
        };
        if &tag == b"loca" && transformed && len != 0 {
            return Err(Error::Damaged("a transformed loca has no data"));
        }
        total += u64::from(len);
        entries.push(Entry {
            tag,
            len,
            transformed,
        });
    }
    let mut tags: Vec<_> = entries.iter().map(|e| e.tag).collect();
    tags.sort_unstable();
    if tags.windows(2).any(|w| w[0] == w[1]) {
        return Err(Error::Damaged("a table is listed twice"));
    }
    if total > bound {
        return Err(Error::TooLarge);
    }

    let stream = header.take(compressed as usize)?;
    let mut plain = Vec::new();
    Brotli::new(Box::new(stream))
        .take(total + 1)
        .read_to_end(&mut plain)
        .map_err(|_| Error::Damaged("the brotli stream does not decode"))?;
    if plain.len() as u64 != total {
        return Err(Error::Damaged(
            "the tables are not of the lengths the directory gives",
        ));
    }

    let mut rest = Cursor(&plain);
    let mut out = Vec::new();
    for entry in &entries {
        out.push((entry, rest.take(entry.len as usize)?));
    }
    assemble(flavor, out, bound)
}

fn find<'a>(tables: &[(&Entry, &'a [u8])], tag: &[u8; 4]) -> Option<(bool, &'a [u8])> {
    tables
        .iter()
        .find(|(e, _)| &e.tag == tag)
        .map(|(e, data)| (e.transformed, *data))
}

/// The tables put together again, those that were transformed rebuilt.
fn assemble(flavor: u32, tables: Vec<(&Entry, &[u8])>, bound: u64) -> Result<Vec<u8>> {
    let glyf = find(&tables, b"glyf");
    let loca = find(&tables, b"loca");
    if glyf.map(|g| g.0) != loca.map(|l| l.0) {
        return Err(Error::Damaged("glyf and loca go together"));
    }
    let rebuilt = match glyf {
        Some((true, data)) => Some(glyphs(data, bound)?),
        _ => None,
    };
    let metrics = match find(&tables, b"hmtx") {
        Some((true, data)) => {
            let glyphs = rebuilt
                .as_ref()
                .ok_or(Error::Damaged("hmtx needs a transformed glyf"))?;
            let hhea = find(&tables, b"hhea")
                .ok_or(Error::Damaged("hmtx without hhea"))?
                .1;
            Some(h_metrics(data, hhea, &glyphs.x_mins)?)
        }
        _ => None,
    };

    let mut built: Vec<([u8; 4], Vec<u8>)> = Vec::with_capacity(tables.len());
    for (entry, data) in &tables {
        let mut data = match (&entry.tag, &rebuilt, &metrics) {
            (b"glyf", Some(g), _) => g.glyf.clone(),
            (b"loca", Some(g), _) => g.loca.clone(),
            (b"hmtx", _, Some(m)) => m.clone(),
            _ => data.to_vec(),
        };
        if &entry.tag == b"head" {
            if data.len() < 54 {
                return Err(Error::Damaged("head is too short"));
            }
            data[8..12].fill(0);
            if let Some(g) = &rebuilt {
                data[50..52].copy_from_slice(&g.index_format.to_be_bytes());
            }
        }
        built.push((entry.tag, data));
    }
    built.sort_unstable_by_key(|(tag, _)| *tag);

    let count = built.len() as u64;
    let size = 12
        + 16 * count
        + built
            .iter()
            .map(|(_, data)| (data.len() as u64).next_multiple_of(4))
            .sum::<u64>();
    if size > bound || size > u64::from(u32::MAX) {
        return Err(Error::TooLarge);
    }

    let mut out = Vec::with_capacity(size as usize);
    out.extend(flavor.to_be_bytes());
    let entries = built.len() as u16;
    let selector = entries.ilog2() as u16;
    let range = 16u16.wrapping_shl(u32::from(selector));
    for field in [
        entries,
        range,
        selector,
        (entries.wrapping_mul(16)).wrapping_sub(range),
    ] {
        out.extend(field.to_be_bytes());
    }
    let mut offset = 12 + 16 * count;
    let mut head = None;
    for (tag, data) in &built {
        out.extend(tag);
        out.extend(checksum(data).to_be_bytes());
        out.extend((offset as u32).to_be_bytes());
        out.extend((data.len() as u32).to_be_bytes());
        if tag == b"head" {
            head = Some(offset as usize);
        }
        offset += (data.len() as u64).next_multiple_of(4);
    }
    for (_, data) in &built {
        out.extend(data);
        out.resize(out.len().next_multiple_of(4), 0);
    }
    if let Some(at) = head {
        let adjustment = 0xB1B0_AFBAu32.wrapping_sub(checksum(&out));
        out[at + 8..at + 12].copy_from_slice(&adjustment.to_be_bytes());
    }
    Ok(out)
}

fn checksum(data: &[u8]) -> u32 {
    let (words, rest) = data.as_chunks::<4>();
    let mut last = [0; 4];
    last[..rest.len()].copy_from_slice(rest);
    words
        .iter()
        .chain([&last])
        .fold(0u32, |sum, w| sum.wrapping_add(u32::from_be_bytes(*w)))
}

/// `hmtx` with the side bearings left out: they are the glyphs' `xMin`.
fn h_metrics(data: &[u8], hhea: &[u8], x_mins: &[i16]) -> Result<Vec<u8>> {
    let mut data = Cursor(data);
    let flags = data.u8()?;
    if flags == 0 || flags & !3 != 0 {
        return Err(Error::Damaged("hmtx flags"));
    }
    let count = hhea
        .get(34..36)
        .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
        .ok_or(Error::Damaged("hhea is too short"))?;
    let glyphs = x_mins.len();
    if count == 0 || count > glyphs {
        return Err(Error::Damaged("numberOfHMetrics"));
    }
    let advances = data.take(2 * count)?;
    let proportional = if flags & 1 == 0 {
        Some(data.take(2 * count)?)
    } else {
        None
    };
    let monospaced = if flags & 2 == 0 {
        Some(data.take(2 * (glyphs - count))?)
    } else {
        None
    };
    let bearing = |stored: Option<&[u8]>, at: usize, glyph: usize| match stored {
        Some(s) => [s[2 * at], s[2 * at + 1]],
        None => x_mins[glyph].to_be_bytes(),
    };
    let mut out = Vec::with_capacity(2 * glyphs + 2 * count);
    for i in 0..count {
        out.extend(&advances[2 * i..2 * i + 2]);
        out.extend(bearing(proportional, i, i));
    }
    for i in count..glyphs {
        out.extend(bearing(monospaced, i - count, i));
    }
    Ok(out)
}

struct Glyphs {
    glyf: Vec<u8>,
    loca: Vec<u8>,
    index_format: u16,
    x_mins: Vec<i16>,
}

struct Streams<'a> {
    contours: Cursor<'a>,
    points: Cursor<'a>,
    flags: Cursor<'a>,
    glyphs: Cursor<'a>,
    composites: Cursor<'a>,
    boxes: Cursor<'a>,
    instructions: Cursor<'a>,
}

#[derive(Default)]
struct Point {
    dx: i32,
    dy: i32,
    on: bool,
}

/// The transformed `glyf` table.
fn glyphs(data: &[u8], bound: u64) -> Result<Glyphs> {
    let mut head = Cursor(data);
    let _reserved = head.u16()?;
    let options = head.u16()?;
    let count = usize::from(head.u16()?);
    let index_format = head.u16()?;
    if index_format > 1 {
        return Err(Error::Damaged("indexFormat"));
    }
    let mut sizes = [0u32; 7];
    for size in &mut sizes {
        *size = head.u32()?;
    }
    let mut next = |size: u32| head.take(size as usize).map(Cursor);
    let mut streams = Streams {
        contours: next(sizes[0])?,
        points: next(sizes[1])?,
        flags: next(sizes[2])?,
        glyphs: next(sizes[3])?,
        composites: next(sizes[4])?,
        boxes: next(sizes[5])?,
        instructions: next(sizes[6])?,
    };
    // One bit a glyph: the outline overlaps itself.
    let overlap = if options & 1 != 0 {
        head.take(count.div_ceil(8))?
    } else {
        &[]
    };
    let has_box = streams.boxes.take(4 * count.div_ceil(32))?;

    let mut glyf = Vec::new();
    let mut offsets = Vec::with_capacity(count + 1);
    let mut x_mins = Vec::with_capacity(count);
    let bit = |bits: &[u8], i: usize| bits.get(i / 8).is_some_and(|b| b & (0x80 >> (i % 8)) != 0);
    for i in 0..count {
        offsets.push(glyf.len() as u64);
        let contours = streams.contours.i16()?;
        let stored_box = if bit(has_box, i) {
            let mut b = [0i16; 4];
            for v in &mut b {
                *v = streams.boxes.i16()?;
            }
            Some(b)
        } else {
            None
        };
        let x_min = match contours {
            0 => {
                if stored_box.is_some() {
                    return Err(Error::Damaged("an empty glyph has a bounding box"));
                }
                0
            }
            -1 => {
                let b = stored_box.ok_or(Error::Damaged("a composite has no bounding box"))?;
                composite(&mut streams, b, &mut glyf)?;
                b[0]
            }
            n if n > 0 => simple(
                &mut streams,
                n as usize,
                stored_box,
                bit(overlap, i),
                &mut glyf,
            )?,
            _ => return Err(Error::Damaged("a contour count")),
        };
        x_mins.push(x_min);
        if glyf.len() as u64 > bound {
            return Err(Error::TooLarge);
        }
    }
    offsets.push(glyf.len() as u64);
    pad_odd(&mut glyf, &mut offsets);
    let mut loca = Vec::with_capacity(offsets.len() * 4);
    for offset in offsets {
        if index_format == 0 {
            let half = u16::try_from(offset / 2)
                .ok()
                .filter(|_| offset % 2 == 0)
                .ok_or(Error::Damaged("glyf does not fit a short loca"))?;
            loca.extend(half.to_be_bytes());
        } else {
            let long = u32::try_from(offset).map_err(|_| Error::TooLarge)?;
            loca.extend(long.to_be_bytes());
        }
    }
    Ok(Glyphs {
        glyf,
        loca,
        index_format,
        x_mins,
    })
}

/// Makes every glyph of even length, as a short `loca` needs, when the table
/// is then short enough for one.
fn pad_odd(glyf: &mut Vec<u8>, offsets: &mut [u64]) {
    let odd = offsets
        .windows(2)
        .filter(|w| (w[1] - w[0]) % 2 != 0)
        .count();
    if odd == 0 || glyf.len() + odd >= 0x20000 {
        return;
    }
    let mut padded = Vec::with_capacity(glyf.len() + odd);
    let mut start = 0;
    for offset in offsets.iter_mut().skip(1) {
        let end = *offset as usize;
        padded.extend_from_slice(&glyf[start..end]);
        if padded.len() % 2 != 0 {
            padded.push(0);
        }
        start = end;
        *offset = padded.len() as u64;
    }
    *glyf = padded;
}

fn composite(streams: &mut Streams<'_>, b: [i16; 4], out: &mut Vec<u8>) -> Result<()> {
    out.extend((-1i16).to_be_bytes());
    for v in b {
        out.extend(v.to_be_bytes());
    }
    let mut instructions = false;
    loop {
        let flags = streams.composites.u16()?;
        out.extend(flags.to_be_bytes());
        instructions |= flags & 0x100 != 0;
        let mut len = 2 + if flags & 0x01 != 0 { 4 } else { 2 };
        len += match flags {
            f if f & 0x08 != 0 => 2,
            f if f & 0x40 != 0 => 4,
            f if f & 0x80 != 0 => 8,
            _ => 0,
        };
        out.extend(streams.composites.take(len)?);
        if flags & 0x20 == 0 {
            break;
        }
    }
    if instructions {
        let len = streams.glyphs.u255()?;
        out.extend(len.to_be_bytes());
        out.extend(streams.instructions.take(usize::from(len))?);
    }
    Ok(())
}

/// Returns the glyph's `xMin`.
fn simple(
    streams: &mut Streams<'_>,
    contours: usize,
    stored_box: Option<[i16; 4]>,
    overlaps: bool,
    out: &mut Vec<u8>,
) -> Result<i16> {
    let mut ends = Vec::with_capacity(contours.min(streams.points.0.len()));
    let mut total = 0usize;
    for _ in 0..contours {
        let points = usize::from(streams.points.u255()?);
        total += points;
        if points == 0 || total > usize::from(u16::MAX) {
            return Err(Error::Damaged("a point count"));
        }
        ends.push((total - 1) as u16);
    }
    let flags = streams.flags.take(total)?;
    let mut points = Vec::with_capacity(total);
    for &flag in flags {
        points.push(point(&mut streams.glyphs, flag)?);
    }
    let instructions = streams.glyphs.u255()?;
    let instructions = streams.instructions.take(usize::from(instructions))?;

    let bounds = match stored_box {
        Some(b) => b,
        None => {
            let (mut x, mut y) = (0i32, 0i32);
            let mut b = [i32::MAX, i32::MAX, i32::MIN, i32::MIN];
            for p in &points {
                x = x.saturating_add(p.dx);
                y = y.saturating_add(p.dy);
                b = [b[0].min(x), b[1].min(y), b[2].max(x), b[3].max(y)];
            }
            let narrow = |v| i16::try_from(v).map_err(|_| Error::Damaged("a coordinate"));
            [narrow(b[0])?, narrow(b[1])?, narrow(b[2])?, narrow(b[3])?]
        }
    };

    out.extend((contours as i16).to_be_bytes());
    for v in bounds {
        out.extend(v.to_be_bytes());
    }
    for end in ends {
        out.extend(end.to_be_bytes());
    }
    out.extend((instructions.len() as u16).to_be_bytes());
    out.extend(instructions);
    pack(&points, overlaps, out)?;
    Ok(bounds[0])
}

/// One coordinate pair of the glyph stream, in the triplet its flag names.
fn point(glyphs: &mut Cursor<'_>, flag: u8) -> Result<Point> {
    let on = flag & 0x80 == 0;
    let flag = i32::from(flag & 0x7F);
    let len = match flag {
        0..84 => 1,
        84..120 => 2,
        120..124 => 3,
        _ => 4,
    };
    let bytes = glyphs.take(len)?;
    let b = |i: usize| i32::from(bytes[i]);
    let sign = |bit: i32, v: i32| if bit & 1 != 0 { v } else { -v };
    let (dx, dy) = match flag {
        0..10 => (0, sign(flag, ((flag & 14) << 7) + b(0))),
        10..20 => (sign(flag, (((flag - 10) & 14) << 7) + b(0)), 0),
        20..84 => {
            let f = flag - 20;
            (
                sign(flag, 1 + (f & 0x30) + (b(0) >> 4)),
                sign(flag >> 1, 1 + ((f & 0x0C) << 2) + (b(0) & 0x0F)),
            )
        }
        84..120 => {
            let f = flag - 84;
            (
                sign(flag, 1 + ((f / 12) << 8) + b(0)),
                sign(flag >> 1, 1 + (((f % 12) >> 2) << 8) + b(1)),
            )
        }
        120..124 => (
            sign(flag, (b(0) << 4) + (b(1) >> 4)),
            sign(flag >> 1, ((b(1) & 0x0F) << 8) + b(2)),
        ),
        _ => (
            sign(flag, (b(0) << 8) + b(1)),
            sign(flag >> 1, (b(2) << 8) + b(3)),
        ),
    };
    Ok(Point { dx, dy, on })
}

/// The flags and coordinates of a simple glyph, equal flags run together.
fn pack(points: &[Point], overlaps: bool, out: &mut Vec<u8>) -> Result<()> {
    let mut flags: Vec<u8> = Vec::with_capacity(points.len());
    let (mut xs, mut ys) = (Vec::new(), Vec::new());
    let (mut last, mut repeat) = (None, 0u8);
    for (i, p) in points.iter().enumerate() {
        let mut flag = u8::from(p.on);
        if i == 0 && overlaps {
            flag |= 0x40;
        }
        for (delta, short, same, to) in [(p.dx, 0x02, 0x10, &mut xs), (p.dy, 0x04, 0x20, &mut ys)] {
            if delta == 0 {
                flag |= same;
            } else if let Ok(byte) = u8::try_from(delta.unsigned_abs()) {
                flag |= short | if delta > 0 { same } else { 0 };
                to.push(byte);
            } else {
                let wide = i16::try_from(delta).map_err(|_| Error::Damaged("a coordinate"))?;
                to.extend(wide.to_be_bytes());
            }
        }
        if last == Some(flag) && repeat != 255 {
            repeat += 1;
            if repeat == 1 {
                flags.push(flag);
            } else {
                let at = flags.len() - 2;
                flags[at] = flag | 0x08;
                flags[at + 1] = repeat;
            }
        } else {
            repeat = 0;
            flags.push(flag);
        }
        last = Some(flag);
    }
    out.extend(flags);
    out.extend(xs);
    out.extend(ys);
    Ok(())
}

#[cfg(test)]
mod tests;
