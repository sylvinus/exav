//! Sensor data to a picture: linearization, black and white levels, white
//! balance, the colour matrix, and the demosaic, at half size.
//!
//! The picture is made at half the sensor's size by taking each cell of the
//! colour filter array (2 by 2 for a Bayer filter) as one pixel, which needs no
//! interpolation. That is the DNG specification's chain (chapter 6) from the
//! linearization table to linear sRGB, then the tones (`tone`).

use super::{Why, opcodes, tone};
use crate::image::{Channels, Pixels, Samples};

/// Sensor samples, and what turns them into colour.
pub(super) struct Mosaic {
    pub width: usize,
    pub height: usize,
    /// 1 for a colour filter array, 3 for samples that are RGB already.
    pub spp: usize,
    /// `width * height * spp` samples, as stored.
    pub data: Vec<u16>,
    /// The repeat pattern of the colour filter array: its width, its height,
    /// and 0 (red), 1 (green) or 2 (blue) for each position, row after row.
    pub cfa: (usize, usize, Vec<u8>),
    /// Where the pattern (and the black levels) start: the top left of the
    /// active area.
    pub origin: (usize, usize),
    /// The part to show: left, top, right and bottom (exclusive).
    pub area: [usize; 4],
    /// The black level of each position of a repeat of `rows` by `cols`, and of
    /// each of the `spp` samples of a pixel.
    pub black: Black,
    /// Level at which each sample is saturated.
    pub white: [f32; 3],
    /// Maps a stored value to a linear one (the DNG LinearizationTable).
    pub table: Option<Vec<u16>>,
    /// Multiplies each colour, so that a neutral grey is equal in the three;
    /// `None` when the file does not say, and the picture is balanced so that
    /// its colours average the same (the grey world).
    pub balance: Option<[f32; 3]>,
    /// From the balanced colours to linear sRGB.
    pub matrix: [[f32; 3]; 3],
    /// What a DNG says of the rest of its development.
    pub render: Render,
}

#[derive(Default)]
pub(super) struct Render {
    /// The opcodes for the demosaiced picture (`OpcodeList3`), and the size of
    /// the active area their coordinates are in.
    pub after_demosaic: opcodes::List,
    pub active: (usize, usize),
    /// The exposure the file states, in EV. A file that states none is
    /// brightened by a guess.
    pub exposure: Option<f64>,
    pub curve: Option<Vec<f32>>,
    /// Mandatory opcodes of the earlier lists that were not applied.
    pub missed: u32,
}

pub(super) struct Black {
    pub rows: usize,
    pub cols: usize,
    pub levels: Vec<f32>,
}

impl Black {
    pub fn flat(level: f32, spp: usize) -> Black {
        Black {
            rows: 1,
            cols: 1,
            levels: vec![level; spp],
        }
    }
}

/// The smallest block of the pattern that holds all three colours, in which
/// the cell is one pixel.
fn block(cfa: &(usize, usize, Vec<u8>)) -> Option<usize> {
    let (dx, dy, pat) = cfa;
    if *dx == 0 || *dy == 0 || pat.len() != dx * dy || pat.iter().any(|&c| c > 2) {
        return None;
    }
    [2usize, 3, 4, 6, 8, 12].into_iter().find(|&b| {
        dx % b == 0
            && dy % b == 0
            && (0..*dy / b).all(|j| {
                (0..*dx / b).all(|i| {
                    let mut seen = [false; 3];
                    for y in 0..b {
                        for x in 0..b {
                            seen[usize::from(pat[(j * b + y) * dx + i * b + x])] = true;
                        }
                    }
                    seen == [true; 3]
                })
            })
    })
}

/// The side of the cell of sensor samples that is one pixel of the picture.
pub(super) fn cell(spp: usize, cfa: &(usize, usize, Vec<u8>)) -> Option<usize> {
    if spp == 3 { Some(2) } else { block(cfa) }
}

/// The size of the picture of `area` of a sensor with `spp` samples a pixel
/// and this colour filter array.
pub(super) fn picture_size(
    spp: usize,
    cfa: &(usize, usize, Vec<u8>),
    area: [usize; 4],
) -> Option<(usize, usize)> {
    let b = cell(spp, cfa)?;
    let (w, h) = (
        area[2].checked_sub(area[0])? / b,
        area[3].checked_sub(area[1])? / b,
    );
    (w > 0 && h > 0).then_some((w, h))
}

/// Refuses what takes more than `limit` bytes: the sensor samples (2 bytes
/// each), `chunk` more samples of the one being decoded, and the half-size
/// picture (6 bytes a pixel while it is developed, then the 3 of its 8-bit
/// form, and the orientation's copy, the display's RGBA after it).
pub(super) fn fits(
    limit: u64,
    raster: usize,
    chunk: usize,
    out_w: usize,
    out_h: usize,
) -> Result<(), Why> {
    let samples = (raster as u64).saturating_add(chunk as u64);
    let out = (out_w as u64).saturating_mul(out_h as u64);
    let needed = samples
        .saturating_mul(2)
        .saturating_add(out.saturating_mul(12));
    if needed > limit {
        return Err(Why::TooLarge);
    }
    Ok(())
}

/// sRGB's transfer curve of a linear value in 0 to 1.
pub(super) fn gamma(v: f32) -> f32 {
    if v <= 0.003_130_8 {
        12.92 * v
    } else {
        1.055 * v.powf(1.0 / 2.4) - 0.055
    }
}

/// The half-size picture of `m`, and the mandatory opcodes it was made without.
pub(super) fn develop(m: &Mosaic) -> Result<(Pixels, u32), Why> {
    let b = cell(m.spp, &m.cfa).ok_or(Why::Unsupported("colour filter array"))?;
    let [left, top, right, bottom] = m.area;
    if left >= right || top >= bottom || right > m.width || bottom > m.height {
        return Err(Why::Damaged("area outside the sensor"));
    }
    let (w, h) = ((right - left) / b, (bottom - top) / b);
    if w == 0 || h == 0 {
        return Err(Why::Damaged("empty picture"));
    }
    if m.data.len() != m.width * m.height * m.spp || left < m.origin.0 || top < m.origin.1 {
        return Err(Why::Damaged("sensor data and size disagree"));
    }
    let spp = m.spp;
    let (dx, dy, pattern) = (&m.cfa.0, &m.cfa.1, &m.cfa.2);
    let mut half = vec![0u16; w * h * 3];
    let mut grey = [0f64; 3];
    // The sample's value as a fraction of its range, 0 to 1.
    let norm = |v: u16, x: usize, y: usize, s: usize| -> f32 {
        let v = match &m.table {
            Some(t) => f32::from(*t.get(usize::from(v)).or(t.last()).unwrap_or(&v)),
            None => f32::from(v),
        };
        let bl = &m.black;
        let black = bl.levels
            [(((y - m.origin.1) % bl.rows) * bl.cols + (x - m.origin.0) % bl.cols) * spp + s];
        ((v - black) / (m.white[s.min(2)] - black).max(1.0)).clamp(0.0, 1.0)
    };
    for oy in 0..h {
        for ox in 0..w {
            let (mut sum, mut count) = ([0f32; 3], [0u32; 3]);
            for j in 0..b {
                for i in 0..b {
                    let (x, y) = (left + ox * b + i, top + oy * b + j);
                    let at = (y * m.width + x) * spp;
                    if spp == 1 {
                        let c = usize::from(
                            pattern[((y - m.origin.1) % dy) * dx + (x - m.origin.0) % dx],
                        );
                        sum[c] += norm(m.data[at], x, y, 0);
                        count[c] += 1;
                    } else {
                        for s in 0..3 {
                            sum[s] += norm(m.data[at + s], x, y, s);
                            count[s] += 1;
                        }
                    }
                }
            }
            let o = (oy * w + ox) * 3;
            let mut c = [0f32; 3];
            for k in 0..3 {
                c[k] = sum[k] / count[k].max(1) as f32;
                half[o + k] = (c[k] * 65535.0 + 0.5) as u16;
            }
            // Pixels near saturation say nothing of the light's colour.
            if c.iter().all(|&v| v < 0.95) {
                for k in 0..3 {
                    grey[k] += f64::from(c[k]);
                }
            }
        }
    }
    let balance = m.balance.unwrap_or_else(|| {
        // The grey world: the three colours average the same.
        let g = grey.map(|v| v.max(1e-9));
        let big = g[0].max(g[1]).max(g[2]);
        [0, 1, 2].map(|k| ((big / g[k]) as f32).clamp(0.25, 4.0))
    });
    let mut missed = m.render.missed;
    if !m.render.after_demosaic.ops.is_empty() || m.render.after_demosaic.missed > 0 {
        let mut img = opcodes::Image {
            data: &mut half,
            stride: w * 3,
            width: w,
            height: h,
            planes: 3,
            full: m.render.active,
            off: (left - m.origin.0, top - m.origin.1),
            step: b,
            unit: 65535.0,
            bayer: false,
        };
        missed += opcodes::apply(&m.render.after_demosaic, &mut img);
    }
    for px in half.as_chunks_mut::<3>().0 {
        let c = [0, 1, 2].map(|k| (f32::from(px[k]) / 65535.0 * balance[k]).min(1.0));
        for (out, r) in px.iter_mut().zip(&m.matrix) {
            let v = r[0] * c[0] + r[1] * c[1] + r[2] * c[2];
            *out = (v.clamp(0.0, 1.0) * 65535.0 + 0.5) as u16;
        }
    }
    let gain = match m.render.exposure {
        Some(ev) => (ev.clamp(-16.0, 16.0) as f32).exp2(),
        None => guessed_gain(&half),
    };
    let samples = tone::render(&half, gain, m.render.curve.as_deref());
    let pixels = Pixels {
        width: w as u32,
        height: h as u32,
        channels: Channels::Rgb,
        samples: Samples::U8(samples),
    };
    Ok((pixels, missed))
}

/// For a file that states no exposure: brightens a dark picture so that its
/// highlights reach the top, never the reverse (the sensor's range is not the
/// scene's).
fn guessed_gain(linear: &[u16]) -> f32 {
    let mut hist = [0u32; 4096];
    for px in linear.as_chunks::<3>().0 {
        let top = px[0].max(px[1]).max(px[2]);
        hist[usize::from(top >> 4)] += 1;
    }
    let keep = (linear.len() / 3) as u64 * 995 / 1000;
    let (mut seen, mut level) = (0u64, 4095usize);
    for (i, &n) in hist.iter().enumerate() {
        seen += u64::from(n);
        if seen >= keep {
            level = i;
            break;
        }
    }
    let bright = ((level as f32 + 1.0) / 4096.0).max(1.0 / 16.0);
    (0.95 / bright).clamp(1.0, 16.0)
}
