//! The sensor data of the camera makers' own files, where the layout is
//! documented by the files themselves: Minolta MRW, Canon CR2, Olympus ORF
//! and the TIFF/EP files (Nikon NEF, Sony ARW...) of uncompressed samples,
//! Fujifilm RAF of uncompressed X-Trans samples.
//!
//! None carries the DNG colour tags. The picture is balanced by the white
//! balance the file states where its layout is known (MRW, ORF, NEF), by the
//! grey world otherwise, and turned to sRGB by one generic matrix.

use exav_unpack::raw::{Dir, Ifd, Kind, Scan, tiff_header};

use super::colour::GENERIC;
use super::develop::{Black, Mosaic, cell, fits, picture_size};
use super::dng::{self, Packing, Shape};
use super::raster::{Order, unpack};
use super::{Why, ljpeg};

const BAYER_RGGB: [u8; 4] = [0, 1, 1, 2];
const BAYER_GBRG: [u8; 4] = [1, 2, 0, 1];

const EXIF_WIDTH: u16 = 0xA002;
const EXIF_HEIGHT: u16 = 0xA003;
const EXIF_CFA_PATTERN: u16 = 0xA302;
const MAKER_NOTE: u16 = 0x927C;
/// Canon's slices of a lossless JPEG sensor image (three SHORTs).
const CR2_SLICES: u16 = 0xC640;

fn generic() -> [[f32; 3]; 3] {
    GENERIC.map(|r| r.map(|v| v as f32))
}

/// The sensor image of a RAW file of this family, within `limit` bytes.
pub(super) fn mosaic(
    data: &[u8],
    kind: Kind,
    scan: Option<&Scan>,
    limit: u64,
) -> Result<Mosaic, Why> {
    match (kind, scan) {
        (Kind::Mrw, _) => mrw(data, limit),
        (Kind::Raf, _) => raf(data, limit),
        (Kind::Cr2, Some(scan)) => cr2(data, scan, limit),
        (Kind::Orf | Kind::TiffEp, Some(scan)) => tiff_ep(data, scan, limit),
        _ => Err(Why::Unsupported("family")),
    }
}

/// The largest sample, if it is over half the range: where the sensor
/// saturated. A smaller one gives the range's half, so that a dark picture is
/// left to the exposure step.
fn white_of(samples: &[u16], full: f32) -> f32 {
    let top = f32::from(samples.iter().copied().max().unwrap_or(0));
    top.clamp(full / 2.0, full)
}

/// The mean of the samples of columns `cols` over rows `rows`: the black
/// level, where the file has optical black there.
fn margin_black(
    samples: &[u16],
    width: usize,
    cols: std::ops::Range<usize>,
    rows: std::ops::Range<usize>,
) -> f32 {
    let (mut sum, mut n) = (0u64, 0u64);
    for y in rows {
        let Some(row) = samples.get(y * width..(y + 1) * width) else {
            break;
        };
        for &v in row.get(cols.clone()).unwrap_or(&[]) {
            sum += u64::from(v);
            n += 1;
        }
    }
    sum.checked_div(n).map_or(0.0, |v| v as f32)
}

#[allow(clippy::too_many_arguments)]
fn finish(
    width: usize,
    height: usize,
    data: Vec<u16>,
    cfa: (usize, usize, Vec<u8>),
    area: [usize; 4],
    black: f32,
    white: f32,
    balance: Option<[f32; 3]>,
) -> Result<Mosaic, Why> {
    let [left, top, right, bottom] = area;
    let c = cell(1, &cfa).ok_or(Why::Unsupported("colour filter array"))?;
    // The area starts at a cell of the pattern.
    let area = [
        left.next_multiple_of(c),
        top.next_multiple_of(c),
        right.min(width),
        bottom.min(height),
    ];
    Ok(Mosaic {
        width,
        height,
        spp: 1,
        data,
        cfa,
        origin: (0, 0),
        area,
        black: Black::flat(black, 1),
        white: [white; 3],
        table: None,
        balance,
        matrix: generic(),
        render: Default::default(),
    })
}

// Minolta MRW.

/// A Minolta MRW file: a header, blocks (`PRD`: the sensor, `WBG`: the white
/// balance, others), then the sensor samples, 12 bits packed or 16 bits.
fn mrw(data: &[u8], limit: u64) -> Result<Mosaic, Why> {
    let be16 = |at: usize| {
        data.get(at..at + 2)
            .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
    };
    let be32 = |at: usize| {
        data.get(at..at + 4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize)
    };
    let damaged = Why::Damaged("MRW header");
    let pixels = be32(4).and_then(|o| o.checked_add(8)).ok_or(damaged)?;
    if data.len() < pixels {
        return Err(damaged);
    }
    let (mut prd, mut wbg) = (None, None);
    let mut at = 8usize;
    while at + 8 <= pixels {
        let len = be32(at + 4).ok_or(damaged)?;
        let body = at
            .checked_add(8)
            .and_then(|b| Some(b..b.checked_add(len)?))
            .filter(|r| r.end <= pixels)
            .ok_or(damaged)?;
        match &data[at..at + 4] {
            b"\0PRD" => prd = Some(body.clone()),
            b"\0WBG" => wbg = Some(body.clone()),
            _ => {}
        }
        at = body.end;
    }
    let prd = prd.ok_or(damaged)?;
    if prd.len() < 24 {
        return Err(damaged);
    }
    let p = prd.start;
    let (sh, sw) = (be16(p + 8).ok_or(damaged)?, be16(p + 10).ok_or(damaged)?);
    let (ih, iw) = (be16(p + 12).ok_or(damaged)?, be16(p + 14).ok_or(damaged)?);
    let depth = u32::from(data[p + 17]);
    let cfa = match data[p + 23] {
        1 => BAYER_RGGB,
        4 => BAYER_GBRG,
        _ => return Err(Why::Unsupported("MRW pattern")),
    };
    if sw == 0 || sh == 0 || iw > sw || ih > sh || iw == 0 || ih == 0 || !(8..=16).contains(&depth)
    {
        return Err(damaged);
    }
    let count = sw.checked_mul(sh).ok_or(Why::TooLarge)?;
    let held = (data.len() - pixels) as u64;
    let need = count as u64;
    let (order, bits) = if held >= need * 2 {
        (Order::Be16, 16)
    } else if depth == 12 && held >= need * 3 / 2 {
        (Order::MsbFirst, 12)
    } else {
        return Err(Why::Unsupported("MRW sample layout"));
    };
    let (out_w, out_h) =
        picture_size(1, &(2, 2, cfa.to_vec()), [0, 0, iw, ih]).ok_or(Why::Damaged("MRW size"))?;
    fits(limit, count, 0, out_w, out_h)?;
    let mut samples = vec![0u16; count];
    if !unpack(&data[pixels..], bits, order, &mut samples) {
        return Err(Why::Damaged("MRW samples cut short"));
    }
    // The picture is centred in the sensor, whose edge is optical black.
    let (left, top) = (((sw - iw) / 2) & !1, ((sh - ih) / 2) & !1);
    let black = if left >= 6 {
        margin_black(&samples, sw, 2..left - 2, 0..sh)
    } else {
        0.0
    };
    // Four levels, in the order of the pattern, scaled alike.
    let balance = wbg.filter(|w| w.len() >= 12).map(|w| {
        let level = |k: usize| f32::from(be16(w.start + 4 + 2 * k).unwrap_or(1).max(1) as u16);
        let (mut sum, mut n) = ([0f32; 3], [0f32; 3]);
        for (k, &c) in cfa.iter().enumerate() {
            sum[usize::from(c)] += level(k);
            n[usize::from(c)] += 1.0;
        }
        let mean = [0, 1, 2].map(|c| sum[c] / n[c].max(1.0));
        let least = mean[0].min(mean[1]).min(mean[2]);
        mean.map(|v| v / least)
    });
    let full = f32::from(((1u32 << bits) - 1) as u16);
    let white = white_of(&samples, full).min(f32::from(((1u32 << depth) - 1) as u16));
    finish(
        sw,
        sh,
        samples,
        (2, 2, cfa.to_vec()),
        [left, top, left + iw, top + ih],
        black,
        white,
        balance,
    )
}

// Fujifilm RAF.

/// A Fujifilm RAF file of uncompressed samples laid out as an X-Trans filter.
fn raf(data: &[u8], limit: u64) -> Result<Mosaic, Why> {
    let damaged = Why::Damaged("RAF header");
    let be32 = |at: usize| {
        data.get(at..at + 4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize)
    };
    let be16 = |at: usize| {
        data.get(at..at + 2)
            .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
    };
    let (head_at, head_len) = (be32(92).ok_or(damaged)?, be32(96).ok_or(damaged)?);
    let (raw_at, raw_len) = (be32(100).ok_or(damaged)?, be32(104).ok_or(damaged)?);
    let head_end = head_at
        .checked_add(head_len)
        .filter(|&e| e <= data.len())
        .ok_or(damaged)?;
    let raw_end = raw_at
        .checked_add(raw_len)
        .filter(|&e| e <= data.len())
        .ok_or(damaged)?;
    // Records of a tag, a length and the bytes.
    let count = be32(head_at).ok_or(damaged)?;
    let (mut full, mut crop_origin, mut crop_size, mut layout) = (None, None, None, None);
    let mut at = head_at + 4;
    for _ in 0..count.min(256) {
        let (tag, len) = (be16(at).ok_or(damaged)?, be16(at + 2).ok_or(damaged)?);
        let body = at + 4;
        if body + len > head_end {
            break;
        }
        let pair = |k: usize| Some((be16(body + 2 * k)?, be16(body + 2 * k + 2)?));
        match tag {
            0x100 if len >= 4 => full = pair(0),
            0x110 if len >= 4 => crop_origin = pair(0),
            0x111 if len >= 4 => crop_size = pair(0),
            0x131 if len == 36 => layout = Some(data[body..body + 36].to_vec()),
            _ => {}
        }
        at = body + len;
    }
    // Heights come first in these records.
    let ((h, w), (top, left), (ch, cw)) = (
        full.ok_or(damaged)?,
        crop_origin.unwrap_or((0, 0)),
        crop_size.ok_or(damaged)?,
    );
    let layout = layout.ok_or(Why::Unsupported("Fuji layout"))?;
    if h == 0 || w == 0 || left + cw > w || top + ch > h || layout.iter().any(|&c| c > 2) {
        return Err(damaged);
    }
    let count = w.checked_mul(h).ok_or(Why::TooLarge)?;
    let raw = &data[raw_at..raw_end];
    // Samples are 12, 14 or 16 bits; a file that holds fewer bits than 12 a
    // sample is compressed.
    let bits = match (raw.len() as u64 * 8) / count as u64 {
        12 => 12,
        16.. => 16,
        14 => return Err(Why::Unsupported("14-bit RAF samples")),
        _ => return Err(Why::Unsupported("compressed RAF")),
    };
    let cfa = (6, 6, layout);
    let (out_w, out_h) =
        picture_size(1, &cfa, [0, 0, cw, ch]).ok_or(Why::Unsupported("Fuji layout"))?;
    fits(limit, count, 0, out_w, out_h)?;
    let mut samples = vec![0u16; count];
    if bits == 16 {
        if !unpack(raw, 16, Order::Le16, &mut samples) {
            return Err(Why::Damaged("samples cut short"));
        }
    } else {
        // Two samples in three bytes: the first byte holds the low bits of the
        // second sample's high part, the second byte the first sample's.
        for (o, g) in samples
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .zip(raw.as_chunks::<3>().0)
        {
            o[0] = u16::from(g[1]) << 4 | u16::from(g[0] >> 4);
            o[1] = u16::from(g[0] & 15) << 8 | u16::from(g[2]);
        }
    }
    // The file states no black level: the floor of the samples stands for it.
    let black = dark_floor(&samples);
    let white = white_of(&samples, f32::from(((1u32 << bits) - 1) as u16));
    let mut m = finish(
        w,
        h,
        samples,
        cfa,
        [left, top, left + cw, top + ch],
        black,
        white,
        None,
    )?;
    // The pattern starts at the corner of the picture, not of the sensor.
    m.origin = (left, top);
    m.area = [left, top, left + cw, top + ch];
    Ok(m)
}

/// The value under which a thousandth of the samples are.
fn dark_floor(samples: &[u16]) -> f32 {
    let mut hist = vec![0u32; 1 << 16];
    for &v in samples {
        hist[usize::from(v)] += 1;
    }
    let keep = samples.len() as u64 / 1000;
    let mut seen = 0u64;
    for (v, &n) in hist.iter().enumerate() {
        seen += u64::from(n);
        if seen > keep {
            return v as f32;
        }
    }
    0.0
}

// Canon CR2.

/// A Canon CR2 file: a lossless JPEG of the sensor, in a directory of its own,
/// stored as slices of columns.
fn cr2(data: &[u8], scan: &Scan, limit: u64) -> Result<Mosaic, Why> {
    let le = scan.header.le;
    let ifd = scan
        .ifds
        .iter()
        .rev()
        .find(|i| i.compression == Some(6) && !i.tiled && i.chunks.len() == 1 && i.jpeg.is_none())
        .ok_or(Why::Unsupported("no sensor data"))?;
    let (at, len) = ifd.chunks[0];
    let at = at as usize;
    let end = if len == 0 {
        data.len()
    } else {
        at.saturating_add(len as usize).min(data.len())
    };
    let stream = data.get(at..end).ok_or(Why::Damaged("sensor data"))?;
    let (jw, jh, comps, precision) = ljpeg::size(stream)?;
    let (width, height) = (jw * comps, jh);
    let dir = Dir::open(&data, 0, le, ifd.at, data.len()).ok_or(Why::Damaged("directory"))?;
    // Slices: n of one width, then the last.
    let slices = match dir.get(CR2_SLICES).and_then(|v| v.floats(3)) {
        Some(s) if s[0] >= 1.0 => {
            let n = (s[0] as usize)
                .checked_add(1)
                .ok_or(Why::Damaged("slices"))?;
            let (a, b) = (s[1] as usize, s[2] as usize);
            if a == 0 || (n - 1).checked_mul(a).and_then(|x| x.checked_add(b)) != Some(width) {
                return Err(Why::Damaged("slices"));
            }
            let mut v = vec![a; n - 1];
            v.push(b);
            v
        }
        _ => vec![width],
    };
    let count = width.checked_mul(height).ok_or(Why::TooLarge)?;
    // The active size, which the Exif directory states.
    let exif = |tag| {
        scan.ifds.iter().find_map(|i| {
            Dir::open(&data, 0, le, i.at, data.len())
                .and_then(|d| d.get(tag))
                .and_then(|v| v.u(0))
        })
    };
    let active = match (exif(EXIF_WIDTH), exif(EXIF_HEIGHT)) {
        (Some(w), Some(h)) if (w as usize) <= width && (h as usize) <= height && w > 0 && h > 0 => {
            (w as usize, h as usize)
        }
        _ => (width, height),
    };
    let (mx, my) = (width - active.0, height - active.1);
    let cfa = (2, 2, BAYER_RGGB.to_vec());
    let area = [mx, my, width, height];
    let (out_w, out_h) = picture_size(
        1,
        &cfa,
        [
            mx.next_multiple_of(2),
            my.next_multiple_of(2),
            width,
            height,
        ],
    )
    .ok_or(Why::Damaged("size"))?;
    fits(limit, count, count, out_w, out_h)?;
    let frame = ljpeg::decode(stream, count)?;
    if frame.width != jw || frame.height != jh || frame.comps != comps {
        return Err(Why::Damaged("lossless JPEG"));
    }
    // The stream holds the slices one after the other, each a block of rows.
    let mut samples = vec![0u16; count];
    let (mut from, mut x0) = (0usize, 0usize);
    for sw in slices {
        for y in 0..height {
            let to = y * width + x0;
            samples[to..to + sw].copy_from_slice(&frame.samples[from..from + sw]);
            from += sw;
        }
        x0 += sw;
    }
    let full = f32::from(((1u32 << precision) - 1) as u16);
    let black = if mx >= 16 {
        margin_black(&samples, width, 4..mx / 2, my..height)
    } else {
        0.0
    };
    let white = white_of(&samples, full);
    finish(width, height, samples, cfa, area, black, white, None)
}

// TIFF/EP: Olympus ORF, Nikon NEF, Sony ARW and the others of uncompressed samples.

/// The sensor directory of a TIFF/EP file whose samples are uncompressed: the
/// largest of the directories of colour filter array data, or an Olympus
/// file's first directory (black and white samples, its filter stated in the
/// Exif directory).
fn tiff_ep(data: &[u8], scan: &Scan, limit: u64) -> Result<Mosaic, Why> {
    let le = scan.header.le;
    let area_of = |i: &Ifd| u64::from(i.width.unwrap_or(0)) * u64::from(i.height.unwrap_or(0));
    let sensor = scan
        .ifds
        .iter()
        .filter(|i| i.photometric == Some(32803))
        .max_by_key(|i| area_of(i))
        .or_else(|| {
            scan.ifds
                .first()
                .filter(|i| i.photometric == Some(1) && i.compression == Some(1))
        })
        .ok_or(Why::Unsupported("no sensor data"))?;
    let (width, height) = match (sensor.width, sensor.height) {
        (Some(w), Some(h)) if w > 0 && h > 0 => (w as usize, h as usize),
        _ => return Err(Why::Damaged("size")),
    };
    let bits = match sensor.bits.as_slice() {
        [b] if (8..=16).contains(b) => *b,
        _ => return Err(Why::Unsupported("bits per sample")),
    };
    if sensor.samples.unwrap_or(1) != 1 {
        return Err(Why::Unsupported("samples per pixel"));
    }
    if sensor.compression.unwrap_or(1) != 1 {
        return Err(Why::Unsupported("compressed sensor data"));
    }
    let dir = Dir::open(&data, 0, le, sensor.at, data.len()).ok_or(Why::Damaged("directory"))?;
    // The filter: TIFF/EP's tags, or Exif's.
    let cfa = if let (Some(dim), Some(pat)) = (dir.get(0x828D), dir.get(0x828E)) {
        let (rows, cols) = (
            dim.u(0).unwrap_or(0) as usize,
            dim.u(1).unwrap_or(0) as usize,
        );
        (cols, rows, pat.bytes.to_vec())
    } else {
        let exif = scan
            .ifds
            .iter()
            .find_map(|i| {
                Dir::open(&data, 0, le, i.at, data.len()).and_then(|d| d.get(EXIF_CFA_PATTERN))
            })
            .ok_or(Why::Unsupported("colour filter array"))?;
        let (Some(cols), Some(rows)) = (exif.u16_at(0), exif.u16_at(2)) else {
            return Err(Why::Damaged("colour filter array"));
        };
        (
            usize::from(cols),
            usize::from(rows),
            exif.bytes.get(4..).unwrap_or_default().to_vec(),
        )
    };
    if cfa.0.checked_mul(cfa.1) != Some(cfa.2.len()) || cfa.2.iter().any(|&c| c > 2) {
        return Err(Why::Unsupported("colour filter array"));
    }
    let (out_w, out_h) = picture_size(1, &cfa, [0, 0, width, height])
        .ok_or(Why::Unsupported("colour filter array"))?;
    let samples_n = width.checked_mul(height).ok_or(Why::TooLarge)?;
    let chunk = dng::chunk_samples(sensor, &dir, width, height, 1)?;
    fits(limit, samples_n, chunk, out_w, out_h)?;
    let order = match (bits, le) {
        (16, true) => Order::Le16,
        (16, false) => Order::Be16,
        _ => Order::MsbFirst,
    };
    let shape = Shape {
        width,
        height,
        spp: 1,
        bits,
    };
    let plain = Packing::Plain(order);
    let mut samples = dng::raster(data, sensor, &dir, &shape, plain, (0, None))?;
    let maker = maker_note(data, scan, le);
    // Where the maker gives no black level, the floor of the samples stands
    // for it.
    let mut black = dark_floor(&samples);
    let mut full = f32::from(((1u32 << bits) - 1) as u16);
    let mut area = [0, 0, width, height];
    let mut balance = None;
    if let Some(m) = &maker {
        if let Some(v) = m.black {
            black = v;
        }
        // The valid bits are the high ones of each sample.
        if let Some(v) = m.valid_bits.filter(|&b| (8..=bits).contains(&b)) {
            full = f32::from(((1u32 << v) - 1) as u16);
            for s in &mut samples {
                *s >>= bits - v;
            }
        }
        if let Some((w, h)) = m.size.filter(|&(w, h)| w <= width && h <= height) {
            area = [0, 0, w, h];
        }
        balance = m.balance;
    }
    let white = white_of(&samples, full).min(full);
    finish(width, height, samples, cfa, area, black, white, balance)
}

/// What a maker note says of the sensor.
pub(super) struct Maker {
    pub black: Option<f32>,
    pub valid_bits: Option<u32>,
    pub size: Option<(usize, usize)>,
    pub balance: Option<[f32; 3]>,
}

/// The maker note, of the two makers whose notes are read.
///
/// Olympus, first generation (`OLYMP`, entries counted from the file's start):
/// 0x1012 black levels, 0x1017 and 0x1018 the red and blue balance (in 256ths),
/// 0x102C valid bits, 0x102E and 0x102F the size. Nikon (`Nikon` and a version,
/// or no header at all, the entries counted from the file's start or from a
/// TIFF header inside the note): 0x000C, the red, blue and two green balance
/// as rationals.
pub(super) fn maker_note(data: &[u8], scan: &Scan, le: bool) -> Option<Maker> {
    let note = scan
        .ifds
        .iter()
        .find_map(|i| Dir::open(&data, 0, le, i.at, data.len()).and_then(|d| d.get(MAKER_NOTE)))?;
    let b = &note.bytes;
    if b.starts_with(b"OLYMP\0") {
        let dir = Dir::open(&data, 0, le, note.at.checked_add(8)?, data.len())?;
        let first = |t: u16| dir.get(t).and_then(|v| v.f(0));
        let gain = |t: u16| first(t).map(|v| v as f32 / 256.0).filter(|&v| v > 0.0);
        return Some(Maker {
            black: first(0x1012).map(|v| v as f32),
            valid_bits: first(0x102C).map(|v| v as u32),
            size: first(0x102E)
                .zip(first(0x102F))
                .map(|(w, h)| (w as usize, h as usize)),
            balance: gain(0x1017).zip(gain(0x1018)).map(|(r, b)| [r, 1.0, b]),
        });
    }
    let dir = if b.starts_with(b"Nikon\0") {
        match b.get(6) {
            // A TIFF header inside the note, which the entries count from.
            Some(2) => {
                let inner = note.at.checked_add(10)?;
                let head = tiff_header(&data, inner)?;
                Dir::open(&data, inner, head.le, head.first_ifd, data.len())?
            }
            Some(1) => Dir::open(&data, 0, le, note.at.checked_add(8)?, data.len())?,
            _ => return None,
        }
    } else if b.len() >= 2 && make_is_nikon(data, scan, le) {
        Dir::open(&data, 0, le, note.at, data.len())?
    } else {
        return None;
    };
    let w = dir.get(0x000C).and_then(|v| v.floats(4))?;
    let (r, blue, g) = (w[0] as f32, w[1] as f32, w[2] as f32);
    let ok = [r, blue, g].iter().all(|&v| v > 0.0 && v.is_finite());
    Some(Maker {
        black: None,
        valid_bits: None,
        size: None,
        balance: ok.then_some([r / g, 1.0, blue / g]),
    })
}

/// Whether the first directory names Nikon as the maker.
fn make_is_nikon(data: &[u8], scan: &Scan, le: bool) -> bool {
    scan.ifds
        .first()
        .and_then(|i| Dir::open(&data, 0, le, i.at, data.len()))
        .and_then(|d| d.get(0x010F))
        .is_some_and(|m| m.text().to_ascii_uppercase().starts_with("NIKON"))
}
