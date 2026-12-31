//! Adobe DNG: the sensor image of a DNG, and the tags of its colour (DNG
//! specification 1.6). Uncompressed and lossless JPEG (process 14) sensor data,
//! in strips or tiles, colour filter array or linear (already demosaiced), and
//! lossy DNG (compression 34892: 8-bit JPEG tiles of linear data).
//!
//! JPEG XL DNG (52546) is not read.
//! This product includes DNG technology under license by Adobe.

use std::time::Instant;

use exav_unpack::jpeg::Rounding;
use exav_unpack::raw::{Dir, Ifd, Scan, Val};

use super::colour::{self, Dng, IDENTITY, M3};
use super::develop::{Black, Mosaic, Render, cell, fits, picture_size};
use super::raster::{Order, row_bytes, unpack};
use super::{Why, ljpeg, opcodes, tone};
use crate::image_codecs;

const CFA: u32 = 32803;
const LINEAR_RAW: u32 = 34892;

mod tag {
    pub const ROWS_PER_STRIP: u16 = 0x116;
    pub const TILE_WIDTH: u16 = 0x142;
    pub const TILE_LENGTH: u16 = 0x143;
    pub const SAMPLE_FORMAT: u16 = 0x153;
    pub const CFA_REPEAT_DIM: u16 = 0x828D;
    pub const CFA_PATTERN: u16 = 0x828E;
    pub const CFA_PLANE_COLOR: u16 = 50710;
    pub const CFA_LAYOUT: u16 = 50711;
    pub const LINEARIZATION: u16 = 50712;
    pub const BLACK_REPEAT_DIM: u16 = 50713;
    pub const BLACK_LEVEL: u16 = 50714;
    pub const BLACK_DELTA_H: u16 = 50715;
    pub const BLACK_DELTA_V: u16 = 50716;
    pub const BASELINE_EXPOSURE: u16 = 50730;
    pub const PROFILE_TONE_CURVE: u16 = 50940;
    pub const OPCODE_LIST_1: u16 = 51008;
    pub const OPCODE_LIST_2: u16 = 51009;
    pub const OPCODE_LIST_3: u16 = 51022;
    pub const BASELINE_EXPOSURE_OFFSET: u16 = 51109;
    pub const WHITE_LEVEL: u16 = 50717;
    pub const CROP_ORIGIN: u16 = 50719;
    pub const CROP_SIZE: u16 = 50720;
    pub const COLOR_MATRIX_1: u16 = 50721;
    pub const COLOR_MATRIX_2: u16 = 50722;
    pub const CAMERA_CALIBRATION_1: u16 = 50723;
    pub const ANALOG_BALANCE: u16 = 50727;
    pub const AS_SHOT_NEUTRAL: u16 = 50728;
    pub const AS_SHOT_WHITE_XY: u16 = 50729;
    pub const ILLUMINANT_1: u16 = 50778;
    pub const ILLUMINANT_2: u16 = 50779;
    pub const ACTIVE_AREA: u16 = 50829;
    pub const FORWARD_MATRIX_1: u16 = 50964;
    pub const FORWARD_MATRIX_2: u16 = 50965;
}

/// Entries of the linearization table, and of a black level pattern.
const MAX_TABLE: usize = 1 << 16;
const MAX_BLACK: usize = 1 << 10;

/// The sensor directory of a DNG: the largest of the directories that hold
/// colour filter array or linear raw data.
pub(super) fn sensor_ifd(scan: &Scan) -> Option<usize> {
    scan.ifds
        .iter()
        .enumerate()
        .filter(|(_, i)| matches!(i.photometric, Some(CFA | LINEAR_RAW)))
        .max_by_key(|(_, i)| u64::from(i.width.unwrap_or(0)) * u64::from(i.height.unwrap_or(0)))
        .map(|(n, _)| n)
}

/// How the samples of a chunk are stored.
#[derive(Clone, Copy)]
pub(super) enum Packing {
    Plain(Order),
    Lossless,
    /// Baseline JPEG of 8-bit RGB (lossy DNG).
    Lossy,
}

/// The RGB samples of one JPEG strip or tile, `3 * width` bytes a row. The
/// picture must be `width` wide, at least `min_height` high and hold at most
/// `room` samples.
pub(super) fn lossy_tile(
    chunk: &[u8],
    width: usize,
    min_height: usize,
    room: usize,
    deadline: Option<Instant>,
) -> Result<image::RgbImage, Why> {
    use image::ImageDecoder;
    // The decoder takes a stream that ends early for a shorter picture; only
    // the end marker tells that this one did not (padding may follow it).
    let end = chunk.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    if !chunk[..end].ends_with(&[0xFF, 0xD9]) {
        return Err(Why::Damaged("lossy JPEG cut short"));
    }
    let decoder = image_codecs::jpeg::JpegDecoder::new(chunk, Rounding::Libjpeg)
        .map_err(|_| Why::Damaged("lossy JPEG"))?
        .until(deadline);
    let (w, h) = decoder.dimensions();
    if w as usize != width
        || (h as usize) < min_height
        || (w as usize).saturating_mul(h as usize).saturating_mul(3) > room
    {
        return Err(Why::Damaged("lossy JPEG does not match its tile"));
    }
    if decoder.color_type() != image::ColorType::Rgb8 {
        return Err(Why::Unsupported("lossy JPEG colour"));
    }
    let mut limits = image::Limits::default();
    limits.max_alloc = Some(room as u64);
    let img = image_codecs::decode(decoder, limits).map_err(|_| Why::Damaged("lossy JPEG"))?;
    Ok(img.into_rgb8())
}

pub(super) struct Shape {
    pub width: usize,
    pub height: usize,
    pub spp: usize,
    pub bits: u32,
}

/// The samples of a directory's strips or tiles, as a `width` by `height`
/// raster of `spp` samples a pixel. `room` is the most samples a chunk may
/// decode to, `deadline` when to give up on lossy ones.
pub(super) fn raster(
    data: &[u8],
    ifd: &Ifd,
    dir: &Dir,
    shape: &Shape,
    packing: Packing,
    (room, deadline): (usize, Option<Instant>),
) -> Result<Vec<u16>, Why> {
    let Shape {
        width: w,
        height: h,
        spp,
        bits,
    } = *shape;
    let total = w
        .checked_mul(h)
        .and_then(|n| n.checked_mul(spp))
        .ok_or(Why::TooLarge)?;
    if ifd.chunks_lost || ifd.chunks.is_empty() {
        return Err(Why::Damaged("strips or tiles not listed"));
    }
    if spp > 1 && ifd.planar.unwrap_or(1) != 1 {
        return Err(Why::Unsupported("planar sensor data"));
    }
    let (cw, ch) = if ifd.tiled {
        let get = |t| dir.get(t).and_then(|v| v.u(0)).filter(|&v| v > 0);
        (
            get(tag::TILE_WIDTH).ok_or(Why::Damaged("tile size"))? as usize,
            get(tag::TILE_LENGTH).ok_or(Why::Damaged("tile size"))? as usize,
        )
    } else {
        let rps = dir
            .get(tag::ROWS_PER_STRIP)
            .and_then(|v| v.u(0))
            .filter(|&v| v > 0)
            .map_or(h, |v| (v as usize).min(h));
        (w, rps)
    };
    let (across, down) = (w.div_ceil(cw), h.div_ceil(ch));
    if across.checked_mul(down) != Some(ifd.chunks.len()) {
        return Err(Why::Damaged("strip or tile count"));
    }
    // What the chunks hold at most, which a sample takes a bit of at least.
    let mut held = 0usize;
    for &(at, len) in &ifd.chunks {
        let at = at as usize;
        let end = if len == 0 {
            data.len()
        } else {
            at.saturating_add(len as usize).min(data.len())
        };
        held = held.saturating_add(end.saturating_sub(at));
    }
    let need = match packing {
        Packing::Plain(_) => row_bytes(w * spp, bits)
            .and_then(|b| b.checked_mul(h))
            .ok_or(Why::TooLarge)?,
        Packing::Lossless => total / 8,
        // A baseline JPEG block takes 2 bits at least (a DC code and an end of
        // block), and a block of chroma may cover 4 times the pixels.
        Packing::Lossy => total / 512,
    };
    if held < need {
        return Err(Why::Damaged("sensor data cut short"));
    }
    let mut out: Vec<u16> = Vec::new();
    let mut line: Vec<u16> = Vec::new();
    for (i, &(at, len)) in ifd.chunks.iter().enumerate() {
        let (x0, y0) = ((i % across) * cw, (i / across) * ch);
        let rows = if ifd.tiled { ch } else { ch.min(h - y0) };
        let at = at as usize;
        let end = if len == 0 {
            data.len()
        } else {
            at.saturating_add(len as usize).min(data.len())
        };
        let chunk = data
            .get(at..end)
            .ok_or(Why::Damaged("strip or tile outside the file"))?;
        let visible_w = cw.min(w - x0);
        let visible_h = rows.min(h - y0);
        let stride = cw * spp;
        match packing {
            Packing::Plain(order) => {
                if out.is_empty() {
                    out = vec![0u16; total];
                }
                let mut rb = row_bytes(stride, bits).ok_or(Why::TooLarge)?;
                // Rows of a single strip may be padded (some makers').
                if ifd.chunks.len() == 1 && len != 0 && (len as usize).is_multiple_of(h) {
                    rb = rb.max(len as usize / h);
                }
                if rb.checked_mul(visible_h).is_none_or(|n| n > chunk.len()) {
                    return Err(Why::Damaged("strip or tile cut short"));
                }
                for r in 0..visible_h {
                    let src = &chunk[r * rb..];
                    let at = ((y0 + r) * w + x0) * spp;
                    if visible_w == cw {
                        let dst = &mut out[at..at + stride];
                        if !unpack(src, bits, order, dst) {
                            return Err(Why::Damaged("strip or tile cut short"));
                        }
                    } else {
                        line.resize(stride, 0);
                        if !unpack(src, bits, order, &mut line) {
                            return Err(Why::Damaged("strip or tile cut short"));
                        }
                        out[at..at + visible_w * spp].copy_from_slice(&line[..visible_w * spp]);
                    }
                }
            }
            Packing::Lossy => {
                let tile = lossy_tile(chunk, cw, visible_h, room, deadline)?;
                if out.is_empty() {
                    out = vec![0u16; total];
                }
                for r in 0..visible_h {
                    let at = ((y0 + r) * w + x0) * spp;
                    let from = r * stride;
                    for (d, &s) in out[at..at + visible_w * spp]
                        .iter_mut()
                        .zip(&tile.as_raw()[from..from + visible_w * spp])
                    {
                        *d = u16::from(s);
                    }
                }
            }
            Packing::Lossless => {
                let frame = ljpeg::decode(chunk, room)?;
                // The JPEG's lines need not be the tile's rows (DJI packs two
                // to a line): the same number of samples is enough.
                let same_rows = frame.width * frame.comps == stride && frame.height >= visible_h;
                if !same_rows && frame.samples.len() != stride * rows {
                    return Err(Why::Damaged("lossless JPEG does not match its tile"));
                }
                if out.is_empty() && across * down == 1 && frame.samples.len() == total && cw == w {
                    out = frame.samples;
                    continue;
                }
                if out.is_empty() {
                    out = vec![0u16; total];
                }
                for r in 0..visible_h {
                    let at = ((y0 + r) * w + x0) * spp;
                    let from = r * stride;
                    out[at..at + visible_w * spp]
                        .copy_from_slice(&frame.samples[from..from + visible_w * spp]);
                }
            }
        }
    }
    Ok(out)
}

/// A matrix of 9 numbers, row after row.
fn matrix(v: Val<'_>) -> Option<M3> {
    let f = v.floats(9)?;
    (v.count == 9).then(|| [[f[0], f[1], f[2]], [f[3], f[4], f[5]], [f[6], f[7], f[8]]])
}

/// The colour tags of a DNG, from its sensor directory or else its first.
fn colour_tags(raw: &Dir, first: &Dir) -> Dng {
    let get = |t| raw.get(t).or_else(|| first.get(t));
    let kelvin = |t| colour::illuminant_kelvin(get(t).and_then(|v| v.u(0)).unwrap_or(0));
    let pair = |m: u16, f: u16, ill: u16| {
        (
            get(m).and_then(matrix).map(|m| (m, kelvin(ill))),
            get(f).and_then(matrix).map(|f| (f, kelvin(ill))),
        )
    };
    let (c1, f1) = pair(
        tag::COLOR_MATRIX_1,
        tag::FORWARD_MATRIX_1,
        tag::ILLUMINANT_1,
    );
    let (c2, f2) = pair(
        tag::COLOR_MATRIX_2,
        tag::FORWARD_MATRIX_2,
        tag::ILLUMINANT_2,
    );
    let balance = get(tag::ANALOG_BALANCE)
        .and_then(|v| v.floats(3))
        .map_or(IDENTITY, |v| colour::diag([v[0], v[1], v[2]]));
    let calibration = get(tag::CAMERA_CALIBRATION_1)
        .and_then(matrix)
        .map_or(balance, |c| colour::mul(&balance, &c));
    Dng {
        color: c1.into_iter().chain(c2).collect(),
        forward: f1.into_iter().chain(f2).collect(),
        calibration,
        neutral: get(tag::AS_SHOT_NEUTRAL)
            .and_then(|v| v.floats(3))
            .map(|v| [v[0], v[1], v[2]]),
        white_xy: get(tag::AS_SHOT_WHITE_XY)
            .and_then(|v| v.floats(2))
            .map(|v| [v[0], v[1]]),
    }
}

/// The sensor image of the DNG `scan` describes, with its colour, within `limit`
/// bytes of working memory.
pub(super) fn mosaic(
    data: &[u8],
    scan: &Scan,
    limit: u64,
    deadline: Option<Instant>,
) -> Result<Mosaic, Why> {
    let n = sensor_ifd(scan).ok_or(Why::Unsupported("no sensor data"))?;
    let ifd = &scan.ifds[n];
    let le = scan.header.le;
    let open = |i: &Ifd| Dir::open(&data, 0, le, i.at, data.len()).ok_or(Why::Damaged("directory"));
    let raw = open(ifd)?;
    let first = open(&scan.ifds[0])?;
    let get = |t| raw.get(t).or_else(|| first.get(t));

    let (width, height) = match (ifd.width, ifd.height) {
        (Some(w), Some(h)) if w > 0 && h > 0 => (w as usize, h as usize),
        _ => return Err(Why::Damaged("size")),
    };
    let spp = ifd.samples.unwrap_or(1) as usize;
    let linear = ifd.photometric == Some(LINEAR_RAW);
    let bits = match ifd.bits.as_slice() {
        [b, rest @ ..] if rest.iter().all(|x| x == b) && ifd.bits.len() == spp => *b,
        _ => return Err(Why::Unsupported("bits per sample")),
    };
    if (linear && spp != 3) || (!linear && spp != 1) {
        return Err(Why::Unsupported("samples per pixel"));
    }
    if raw
        .get(tag::SAMPLE_FORMAT)
        .is_some_and(|v| v.u(0).is_some_and(|f| f != 1))
    {
        return Err(Why::Unsupported("floating point sensor data"));
    }
    if !(1..=16).contains(&bits) {
        return Err(Why::Unsupported("bits per sample"));
    }
    let packing = match ifd.compression.unwrap_or(1) {
        // 16-bit samples follow the byte order of the file; other depths are
        // packed from the high bit (TIFF 6.0).
        1 => Packing::Plain(match (bits, le) {
            (16, true) => Order::Le16,
            (16, false) => Order::Be16,
            _ => Order::MsbFirst,
        }),
        7 => Packing::Lossless,
        // Adobe writes lossy DNG as 8-bit linear RGB.
        34892 if linear && spp == 3 && bits == 8 => Packing::Lossy,
        34892 => return Err(Why::Unsupported("lossy DNG")),
        52546 => return Err(Why::Unsupported("JPEG XL DNG")),
        _ => return Err(Why::Unsupported("DNG compression")),
    };

    // The pattern of the filter array.
    let cfa = if linear {
        (1, 1, vec![0])
    } else {
        if get(tag::CFA_LAYOUT)
            .and_then(|v| v.u(0))
            .is_some_and(|l| l != 1)
        {
            return Err(Why::Unsupported("colour filter array layout"));
        }
        let dim = get(tag::CFA_REPEAT_DIM)
            .and_then(|v| v.floats(2))
            .ok_or(Why::Damaged("no colour filter array"))?;
        // The tag stores rows, then columns.
        let (rows, cols) = (dim[0] as usize, dim[1] as usize);
        let pattern = get(tag::CFA_PATTERN).ok_or(Why::Damaged("no colour filter array"))?;
        if rows == 0 || cols == 0 || rows > 16 || cols > 16 || pattern.count != rows * cols {
            return Err(Why::Unsupported("colour filter array"));
        }
        // CFAPlaneColor names the colour of each index (0 red, 1 green, 2 blue).
        let planes = get(tag::CFA_PLANE_COLOR)
            .and_then(|v| v.all_ints(8))
            .unwrap_or_else(|| vec![0, 1, 2]);
        let colours: Option<Vec<u8>> = (0..pattern.count)
            .map(|i| {
                let index = pattern.u(i)? as usize;
                u8::try_from(*planes.get(index)?).ok().filter(|&c| c <= 2)
            })
            .collect();
        let colours = colours.ok_or(Why::Unsupported("colour filter array colours"))?;
        (cols, rows, colours)
    };

    // The parts of the sensor: active, then the default crop.
    let active = get(tag::ACTIVE_AREA)
        .and_then(|v| v.floats(4))
        .map_or([0, 0, height, width], |v| {
            [v[0] as usize, v[1] as usize, v[2] as usize, v[3] as usize]
        });
    let (top, left) = (active[0], active[1]);
    if active[2] > height || active[3] > width || top >= active[2] || left >= active[3] {
        return Err(Why::Damaged("active area"));
    }
    let (aw, ah) = (active[3] - left, active[2] - top);
    let origin = get(tag::CROP_ORIGIN)
        .and_then(|v| v.floats(2))
        .map_or((0, 0), |v| (v[0].max(0.0) as usize, v[1].max(0.0) as usize));
    let size = get(tag::CROP_SIZE)
        .and_then(|v| v.floats(2))
        .map_or((aw, ah), |v| {
            (v[0].max(0.0) as usize, v[1].max(0.0) as usize)
        });
    let crop_right = origin.0.saturating_add(size.0).min(aw);
    let crop_bottom = origin.1.saturating_add(size.1).min(ah);
    let mut area = [
        left + origin.0.min(aw),
        top + origin.1.min(ah),
        left + crop_right,
        top + crop_bottom,
    ];
    let list = |t| get(t).map_or_else(Default::default, |v| opcodes::parse(&v.bytes));
    let lists: [opcodes::List; 3] = [
        list(tag::OPCODE_LIST_1),
        list(tag::OPCODE_LIST_2),
        list(tag::OPCODE_LIST_3),
    ];
    // What a TrimBounds keeps is not shown past.
    for op in lists.iter().flat_map(|l| &l.ops) {
        if let &opcodes::Op::Trim([t, l, b, r]) = op {
            let at = |v: u32, from: usize| from.saturating_add(v as usize);
            area = [
                area[0].max(at(l, left)),
                area[1].max(at(t, top)),
                area[2].min(at(r, left)),
                area[3].min(at(b, top)),
            ];
        }
    }
    // A cell of the filter array starts where the pattern does.
    area = align(area, (left, top), &cfa, spp);
    let (out_w, out_h) = picture_size(spp, &cfa, area).ok_or(Why::Unsupported("picture size"))?;

    // The room it takes: the raster, a chunk of it, the half-size picture.
    let raster_samples = width
        .checked_mul(height)
        .and_then(|n| n.checked_mul(spp))
        .ok_or(Why::TooLarge)?;
    let chunk_samples = chunk_samples(ifd, &raw, width, height, spp)?;
    fits(limit, raster_samples, chunk_samples, out_w, out_h)?;
    let shape = Shape {
        width,
        height,
        spp,
        bits,
    };
    let room = (chunk_samples.max(1), deadline);
    let mut samples = raster(data, ifd, &raw, &shape, packing, room)?;
    let [first_list, second_list, third_list] = lists;
    let bayer = spp == 1 && cfa.0 == 2 && cfa.1 == 2;
    let mut missed = opcodes::apply(
        &first_list,
        &mut opcodes::Image {
            data: &mut samples,
            stride: width * spp,
            width,
            height,
            planes: spp,
            full: (width, height),
            off: (0, 0),
            step: 1,
            unit: 1.0,
            bayer,
        },
    );

    // Levels.
    let table = get(tag::LINEARIZATION)
        .and_then(|v| v.all_ints(MAX_TABLE))
        .map(|v| {
            v.into_iter()
                .map(|x| x.min(65535) as u16)
                .collect::<Vec<u16>>()
        });
    let max_value = if table.is_some() {
        65535.0
    } else {
        f32::from(((1u32 << bits) - 1) as u16)
    };
    let white = match get(tag::WHITE_LEVEL).and_then(|v| v.all_floats(3)) {
        Some(v) if v.len() == spp => {
            let mut w = [max_value; 3];
            for (k, x) in v.iter().enumerate() {
                w[k] = *x as f32;
            }
            w
        }
        Some(v) if !v.is_empty() => [v[0] as f32; 3],
        _ => [max_value; 3],
    };
    let mut levels = Levels {
        black: black_level(&get, spp),
        white,
        table,
    };

    // The second opcode list works on linear values, and the black level of a
    // column or a row has nowhere else to go: make the samples of the active
    // area linear now, 65535 being 1.
    let delta = |t: u16, n: usize| {
        get(t)
            .and_then(|v| v.all_floats(n))
            .filter(|v| v.len() == n)
    };
    let across = delta(tag::BLACK_DELTA_H, aw);
    let down = delta(tag::BLACK_DELTA_V, ah);
    if !second_list.ops.is_empty() || across.is_some() || down.is_some() {
        linearize(
            &mut samples,
            width,
            spp,
            (left, top, aw, ah),
            &levels,
            (across.as_deref(), down.as_deref()),
        );
        levels = Levels {
            black: Black::flat(0.0, spp),
            white: [65535.0; 3],
            table: None,
        };
        missed += opcodes::apply(
            &second_list,
            &mut opcodes::Image {
                data: &mut samples[(top * width + left) * spp..],
                stride: width * spp,
                width: aw,
                height: ah,
                planes: spp,
                full: (aw, ah),
                off: (0, 0),
                step: 1,
                unit: 65535.0,
                bayer,
            },
        );
    } else {
        missed += second_list.missed;
    }

    let number = |t: u16| get(t).and_then(|v| v.f(0)).filter(|v| v.is_finite());
    let exposure = match (
        number(tag::BASELINE_EXPOSURE),
        number(tag::BASELINE_EXPOSURE_OFFSET),
    ) {
        (None, None) => None,
        (a, b) => Some(a.unwrap_or(0.0) + b.unwrap_or(0.0)),
    };
    let curve = get(tag::PROFILE_TONE_CURVE)
        .and_then(|v| v.all_floats(2 * tone::MAX_POINTS))
        .and_then(|v| tone::curve(&v));

    let (balance, matrix) = colour::dng_chain(&colour_tags(&raw, &first))
        .map(|(w, m)| (w.map(|v| v as f32), m.map(|r| r.map(|v| v as f32))))
        .unwrap_or(([1.0; 3], IDENTITY.map(|r| r.map(|v| v as f32))));
    Ok(Mosaic {
        width,
        height,
        spp,
        data: samples,
        cfa,
        origin: (left, top),
        area,
        black: levels.black,
        white: levels.white,
        table: levels.table,
        balance: Some(balance),
        matrix,
        render: Render {
            after_demosaic: third_list,
            active: (aw, ah),
            exposure,
            curve,
            missed,
        },
    })
}

/// What maps a stored sample to a linear one.
struct Levels {
    black: Black,
    white: [f32; 3],
    table: Option<Vec<u16>>,
}

/// The samples of the area `(left, top, width, height)` of a raster `stride`
/// pixels wide made linear, 65535 being 1: the table, the black level with its
/// column and row differences, the white level.
fn linearize(
    samples: &mut [u16],
    stride: usize,
    spp: usize,
    (left, top, width, height): (usize, usize, usize, usize),
    levels: &Levels,
    (across, down): (Option<&[f64]>, Option<&[f64]>),
) {
    let black = &levels.black;
    for y in 0..height {
        let down = down.map_or(0.0, |d| d[y] as f32);
        for x in 0..width {
            let across = across.map_or(0.0, |d| d[x] as f32);
            let at = ((top + y) * stride + left + x) * spp;
            let repeat = ((y % black.rows) * black.cols + x % black.cols) * spp;
            for (s, v) in samples[at..at + spp].iter_mut().enumerate() {
                let linear = match &levels.table {
                    Some(t) => f32::from(*t.get(usize::from(*v)).or(t.last()).unwrap_or(v)),
                    None => f32::from(*v),
                };
                let zero = black.levels[repeat + s] + across + down;
                let range = (levels.white[s.min(2)] - zero).max(1.0);
                *v = (((linear - zero) / range).clamp(0.0, 1.0) * 65535.0 + 0.5) as u16;
            }
        }
    }
}

/// `area` moved in to start at a cell of the pattern.
fn align(
    area: [usize; 4],
    origin: (usize, usize),
    cfa: &(usize, usize, Vec<u8>),
    spp: usize,
) -> [usize; 4] {
    let cell = cell(spp, cfa).unwrap_or(1);
    let up = |v: usize, o: usize| v + (cell - (v - o) % cell) % cell;
    [
        up(area[0], origin.0),
        up(area[1], origin.1),
        area[2],
        area[3],
    ]
}

/// The samples of one strip or tile, which `raster` unpacks a row of at a time
/// into a buffer of its own.
pub(super) fn chunk_samples(
    ifd: &Ifd,
    dir: &Dir,
    width: usize,
    height: usize,
    spp: usize,
) -> Result<usize, Why> {
    let (chunk_w, chunk_h) = if ifd.tiled {
        let get = |t| dir.get(t).and_then(|v| v.u(0)).unwrap_or(0) as usize;
        (get(tag::TILE_WIDTH), get(tag::TILE_LENGTH))
    } else {
        (width, height)
    };
    chunk_w
        .checked_mul(chunk_h)
        .and_then(|n| n.checked_mul(spp))
        .ok_or(Why::TooLarge)
}

fn black_level<'a>(get: &impl Fn(u16) -> Option<Val<'a>>, spp: usize) -> Black {
    let dim = get(tag::BLACK_REPEAT_DIM).and_then(|v| v.floats(2));
    let (rows, cols) = dim.map_or((1, 1), |d| (d[0] as usize, d[1] as usize));
    let levels = get(tag::BLACK_LEVEL).and_then(|v| v.all_floats(MAX_BLACK));
    match levels {
        Some(l)
            if rows > 0
                && cols > 0
                && rows
                    .checked_mul(cols)
                    .and_then(|n| n.checked_mul(spp))
                    .is_some_and(|n| n == l.len()) =>
        {
            Black {
                rows,
                cols,
                levels: l.into_iter().map(|v| v as f32).collect(),
            }
        }
        // One level per sample, or one for all.
        Some(l) if l.len() == spp => Black {
            rows: 1,
            cols: 1,
            levels: l.into_iter().map(|v| v as f32).collect(),
        },
        Some(l) if !l.is_empty() => Black::flat(l[0] as f32, spp),
        _ => Black::flat(0.0, spp),
    }
}
