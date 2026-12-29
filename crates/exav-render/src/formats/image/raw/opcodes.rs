//! DNG opcode lists (DNG specification 1.7.1, chapter 7): parsing and applying.
//!
//! An opcode this does not apply is skipped. Where the file does not mark it
//! optional, or an opcode this knows cannot be read, it is counted in
//! [`List::missed`], and the picture is shown without it.
//!
//! A list costs time linear in the picture: the samples its opcodes touch are
//! counted against [`WORK`] times the picture's, and what is past that is
//! missed.

/// The last specification version whose opcodes are applied.
const VERSION: u32 = 0x0107_0100;

/// Samples a list may touch, as a multiple of the picture's.
const WORK: usize = 16;

/// How far a bad pixel looks for a good one of its colour.
const REACH: usize = 16;

/// The rectangle, planes and pitch an opcode applies to.
#[derive(Clone, Copy)]
pub(super) struct Area {
    top: usize,
    left: usize,
    bottom: usize,
    right: usize,
    plane: usize,
    planes: usize,
    row_pitch: usize,
    col_pitch: usize,
}

pub(super) struct Gains {
    points: (usize, usize),
    spacing: (f64, f64),
    origin: (f64, f64),
    planes: usize,
    values: Vec<f32>,
}

pub(super) enum Op {
    /// `WarpRectilinear`, or `WarpFisheye` with no tangential terms.
    Warp {
        sets: Vec<[f64; 6]>,
        fisheye: bool,
        centre: (f64, f64),
    },
    Vignette {
        k: [f64; 5],
        centre: (f64, f64),
    },
    BadConstant(u32),
    BadList {
        points: Vec<(u32, u32)>,
        rects: Vec<[u32; 4]>,
    },
    /// Top, left, bottom, right: the caller narrows what it shows.
    Trim([u32; 4]),
    Table(Area, Vec<u16>),
    Polynomial(Area, Vec<f64>),
    Gain(Area, Gains),
    /// An offset for each affected row, or column.
    Delta(Area, bool, Vec<f32>),
    /// A factor for each affected row, or column.
    Scale(Area, bool, Vec<f32>),
}

#[derive(Default)]
pub(super) struct List {
    pub ops: Vec<Op>,
    pub missed: u32,
}

/// Big-endian values from the front of an opcode's parameters.
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*head)
    }

    fn slice(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn u32(&mut self) -> Option<u32> {
        self.take().map(u32::from_be_bytes)
    }

    fn size(&mut self) -> Option<usize> {
        self.u32().map(|v| v as usize)
    }

    fn f64(&mut self) -> Option<f64> {
        self.take()
            .map(f64::from_be_bytes)
            .filter(|v| v.is_finite())
    }

    fn f32(&mut self) -> Option<f32> {
        self.take()
            .map(f32::from_be_bytes)
            .filter(|v| v.is_finite())
    }

    /// `n` items of `size` bytes, all of which must be there: the count is
    /// checked against the data before anything is allocated.
    fn items<T>(
        &mut self,
        n: usize,
        size: usize,
        mut read: impl FnMut(&mut Bytes<'a>) -> Option<T>,
    ) -> Option<Vec<T>> {
        let mut all = Bytes(self.slice(n.checked_mul(size)?)?);
        (0..n).map(|_| read(&mut all)).collect()
    }

    fn area(&mut self) -> Option<Area> {
        let mut v = [0usize; 8];
        for x in &mut v {
            *x = self.size()?;
        }
        let [
            top,
            left,
            bottom,
            right,
            plane,
            planes,
            row_pitch,
            col_pitch,
        ] = v;
        (row_pitch > 0 && col_pitch > 0).then_some(Area {
            top,
            left,
            bottom,
            right,
            plane,
            planes,
            row_pitch,
            col_pitch,
        })
    }
}

/// One opcode, or `None` for an ID this does not apply or parameters that do
/// not read.
fn opcode(id: u32, p: &mut Bytes<'_>) -> Option<Op> {
    Some(match id {
        1 | 2 => {
            let n = p.size()?;
            let fisheye = id == 2;
            let terms = if fisheye { 4 } else { 6 };
            let sets = p.items(n, terms * 8, |p| {
                let mut k = [0.0; 6];
                for x in k.iter_mut().take(terms) {
                    *x = p.f64()?;
                }
                Some(k)
            })?;
            let centre = (p.f64()?, p.f64()?);
            if sets.is_empty() {
                return None;
            }
            Op::Warp {
                sets,
                fisheye,
                centre,
            }
        }
        3 => {
            let mut k = [0.0; 5];
            for x in &mut k {
                *x = p.f64()?;
            }
            Op::Vignette {
                k,
                centre: (p.f64()?, p.f64()?),
            }
        }
        4 => Op::BadConstant(p.u32()?),
        5 => {
            let _phase = p.u32()?;
            let (np, nr) = (p.size()?, p.size()?);
            Op::BadList {
                points: p.items(np, 8, |p| Some((p.u32()?, p.u32()?)))?,
                rects: p.items(nr, 16, |p| Some([p.u32()?, p.u32()?, p.u32()?, p.u32()?]))?,
            }
        }
        6 => Op::Trim([p.u32()?, p.u32()?, p.u32()?, p.u32()?]),
        7 => {
            let area = p.area()?;
            let n = p.size()?;
            if n == 0 || n > 1 << 16 {
                return None;
            }
            Op::Table(area, p.items(n, 2, |p| p.take().map(u16::from_be_bytes))?)
        }
        8 => {
            let area = p.area()?;
            let degree = p.size()?;
            if degree > 8 {
                return None;
            }
            Op::Polynomial(area, p.items(degree + 1, 8, Bytes::f64)?)
        }
        9 => {
            let area = p.area()?;
            let points = (p.size()?, p.size()?);
            let spacing = (p.f64()?, p.f64()?);
            let origin = (p.f64()?, p.f64()?);
            let planes = p.size()?;
            let n = points.0.checked_mul(points.1)?.checked_mul(planes)?;
            let values = p.items(n, 4, Bytes::f32)?;
            let spaced = |points: usize, spacing: f64| points == 1 || spacing > 0.0;
            if n == 0 || !spaced(points.0, spacing.0) || !spaced(points.1, spacing.1) {
                return None;
            }
            Op::Gain(
                area,
                Gains {
                    points,
                    spacing,
                    origin,
                    planes,
                    values,
                },
            )
        }
        10..=13 => {
            let area = p.area()?;
            let n = p.size()?;
            let values = p.items(n, 4, Bytes::f32)?;
            let column = id % 2 == 1;
            if id < 12 {
                Op::Delta(area, column, values)
            } else {
                Op::Scale(area, column, values)
            }
        }
        _ => return None,
    })
}

/// The opcodes of the value of an `OpcodeList` tag.
pub(super) fn parse(bytes: &[u8]) -> List {
    let mut list = List::default();
    if bytes.is_empty() {
        return list;
    }
    let mut p = Bytes(bytes);
    let Some(count) = p.u32() else {
        list.missed = 1;
        return list;
    };
    // Each turn takes 16 bytes of the value or ends the loop.
    for _ in 0..count {
        let mut header = || {
            let (id, version, flags, size) = (p.u32()?, p.u32()?, p.u32()?, p.size()?);
            Some((id, version, flags, p.slice(size)?))
        };
        let Some((id, version, flags, params)) = header() else {
            list.missed += 1;
            break;
        };
        let op = (version <= VERSION)
            .then(|| opcode(id, &mut Bytes(params)))
            .flatten();
        match op {
            Some(op) => list.ops.push(op),
            None if flags & 1 == 0 => list.missed += 1,
            None => {}
        }
    }
    list
}

/// The samples a list works on: a picture, or a part of the one the opcodes'
/// coordinates are in.
pub(super) struct Image<'a> {
    pub data: &'a mut [u16],
    /// Samples from one row of `data` to the next.
    pub stride: usize,
    pub width: usize,
    pub height: usize,
    pub planes: usize,
    /// The size of the picture the coordinates are in.
    pub full: (usize, usize),
    /// Pixel (`x`, `y`) of `data` is the `step` by `step` square of that picture
    /// at `off + step * (x, y)`.
    pub off: (usize, usize),
    pub step: usize,
    /// The stored value of 1 in the opcodes' logical values.
    pub unit: f64,
    /// The samples are a Bayer mosaic, which bad pixel opcodes are for.
    pub bayer: bool,
}

fn clip(v: f64) -> u16 {
    // NaN comes out 0.
    (v + 0.5).clamp(0.0, 65535.0) as u16
}

impl Image<'_> {
    /// The centre of column or row `i`, in the opcodes' coordinates.
    fn centre(&self, off: usize, i: usize) -> f64 {
        (off + i * self.step) as f64 + (self.step - 1) as f64 / 2.0
    }

    /// The columns or rows that start in `from..to` at this pitch, each with
    /// its place among the affected ones.
    fn lines(&self, off: usize, len: usize, from: usize, to: usize, pitch: usize) -> Lines {
        (0..len)
            .filter_map(|i| {
                let at = off + i * self.step;
                (at >= from && at < to && (at - from) % pitch < self.step)
                    .then(|| (i, (at - from) / pitch))
            })
            .collect()
    }

    /// The rows, columns and planes of `a`.
    fn select(&self, a: &Area) -> (Lines, Lines, std::ops::Range<usize>) {
        let rows = self.lines(self.off.1, self.height, a.top, a.bottom, a.row_pitch);
        let cols = self.lines(self.off.0, self.width, a.left, a.right, a.col_pitch);
        let end = a.plane.saturating_add(a.planes).min(self.planes);
        (rows, cols, a.plane.min(end)..end)
    }

    /// Applies `f` to every sample of `a`, with its row's and column's places.
    /// `None` when that is more than `work` allows.
    fn map(
        &mut self,
        a: &Area,
        work: &mut usize,
        f: impl Fn(u16, (usize, usize), (usize, usize), usize) -> u16,
    ) -> Option<()> {
        let (rows, cols, planes) = self.select(a);
        spend(work, rows.len() * cols.len() * planes.len())?;
        for &(y, row) in &rows {
            for &(x, col) in &cols {
                let at = y * self.stride + x * self.planes;
                for p in planes.clone() {
                    let v = &mut self.data[at + p];
                    *v = f(*v, (y, row), (x, col), p - a.plane);
                }
            }
        }
        Some(())
    }

    /// The optical centre and the distance to the farthest corner.
    fn optics(&self, centre: (f64, f64)) -> (f64, f64, f64) {
        let (x1, y1) = ((self.full.0 - 1) as f64, (self.full.1 - 1) as f64);
        let (cx, cy) = (centre.0 * x1, centre.1 * y1);
        let (mx, my) = (cx.abs().max((x1 - cx).abs()), cy.abs().max((y1 - cy).abs()));
        (cx, cy, mx.hypot(my).max(1.0))
    }

    fn vignette(&mut self, k: &[f64; 5], centre: (f64, f64), work: &mut usize) -> Option<()> {
        spend(work, self.width * self.height * self.planes)?;
        let (cx, cy, m) = self.optics(centre);
        for y in 0..self.height {
            let dy = (self.centre(self.off.1, y) - cy) / m;
            for x in 0..self.width {
                let dx = (self.centre(self.off.0, x) - cx) / m;
                let r2 = dx * dx + dy * dy;
                let g = 1.0 + r2 * (k[0] + r2 * (k[1] + r2 * (k[2] + r2 * (k[3] + r2 * k[4]))));
                let at = y * self.stride + x * self.planes;
                for v in &mut self.data[at..at + self.planes] {
                    *v = clip(f64::from(*v) * g);
                }
            }
        }
        Some(())
    }

    /// The warp, resampled bilinearly from a copy; a source past the edge takes
    /// the edge.
    fn warp(
        &mut self,
        sets: &[[f64; 6]],
        fisheye: bool,
        centre: (f64, f64),
        work: &mut usize,
    ) -> Option<()> {
        if sets.len() != 1 && sets.len() != self.planes {
            return None;
        }
        let row = self.width * self.planes;
        spend(work, row * self.height)?;
        let mut src = Vec::with_capacity(row * self.height);
        for y in 0..self.height {
            src.extend_from_slice(&self.data[y * self.stride..][..row]);
        }
        let (cx, cy, m) = self.optics(centre);
        let shift = (self.step - 1) as f64 / 2.0;
        // A coordinate of the full picture to one of `data`, held inside it.
        let local = |v: f64, off: usize, len: usize| {
            ((v - off as f64 - shift) / self.step as f64)
                .max(0.0)
                .min((len - 1) as f64)
        };
        for y in 0..self.height {
            let dy = (self.centre(self.off.1, y) - cy) / m;
            for x in 0..self.width {
                let dx = (self.centre(self.off.0, x) - cx) / m;
                let r2 = dx * dx + dy * dy;
                for p in 0..self.planes {
                    let k = &sets[if sets.len() == 1 { 0 } else { p }];
                    let (sx, sy) = if fisheye {
                        let r = r2.sqrt();
                        let t = r.atan();
                        let t2 = t * t;
                        let f = if r > 1e-9 {
                            t * (k[0] + t2 * (k[1] + t2 * (k[2] + t2 * k[3]))) / r
                        } else {
                            k[0]
                        };
                        (cx + m * f * dx, cy + m * f * dy)
                    } else {
                        let f = k[0] + r2 * (k[1] + r2 * (k[2] + r2 * k[3]));
                        let tx = k[4] * (2.0 * dx * dy) + k[5] * (r2 + 2.0 * dx * dx);
                        let ty = k[5] * (2.0 * dx * dy) + k[4] * (r2 + 2.0 * dy * dy);
                        (cx + m * (f * dx + tx), cy + m * (f * dy + ty))
                    };
                    let u = local(sx, self.off.0, self.width);
                    let v = local(sy, self.off.1, self.height);
                    let (u0, v0) = (u as usize, v as usize);
                    let (u1, v1) = ((u0 + 1).min(self.width - 1), (v0 + 1).min(self.height - 1));
                    let (fu, fv) = (u - u0 as f64, v - v0 as f64);
                    let at = |u: usize, v: usize| f64::from(src[v * row + u * self.planes + p]);
                    let top = at(u0, v0) * (1.0 - fu) + at(u1, v0) * fu;
                    let bottom = at(u0, v1) * (1.0 - fu) + at(u1, v1) * fu;
                    self.data[y * self.stride + x * self.planes + p] =
                        clip(top * (1.0 - fv) + bottom * fv);
                }
            }
        }
        Some(())
    }

    fn gain(&mut self, a: &Area, g: &Gains, work: &mut usize) -> Option<()> {
        // Where a pixel falls in the map: the two points and the weight of the
        // second.
        let place = |centre: f64, full: usize, origin: f64, spacing: f64, points: usize| {
            let t = if points == 1 {
                0.0
            } else {
                (((centre + 0.5) / full as f64 - origin) / spacing)
                    .max(0.0)
                    .min((points - 1) as f64)
            };
            let i = t as usize;
            (i, (i + 1).min(points - 1), (t - i as f64) as f32)
        };
        let columns: Vec<_> = (0..self.width)
            .map(|x| {
                let c = self.centre(self.off.0, x);
                place(c, self.full.0, g.origin.1, g.spacing.1, g.points.1)
            })
            .collect();
        let rows: Vec<_> = (0..self.height)
            .map(|y| {
                let c = self.centre(self.off.1, y);
                place(c, self.full.1, g.origin.0, g.spacing.0, g.points.0)
            })
            .collect();
        self.map(a, work, |v, (y, _), (x, _), plane| {
            let p = plane.min(g.planes - 1);
            let (r0, r1, fr) = rows[y];
            let (c0, c1, fc) = columns[x];
            let at = |r: usize, c: usize| g.values[(r * g.points.1 + c) * g.planes + p];
            let top = at(r0, c0) * (1.0 - fc) + at(r0, c1) * fc;
            let bottom = at(r1, c0) * (1.0 - fc) + at(r1, c1) * fc;
            clip(f64::from(v) * f64::from(top * (1.0 - fr) + bottom * fr))
        })
    }

    /// Fills the pixels `bad` marks from the good ones of the same colour: two,
    /// four... pixels away across and down.
    fn repair(&mut self, bad: &[bool]) {
        for y in 0..self.height {
            for x in 0..self.width {
                if !bad[y * self.width + x] {
                    continue;
                }
                for d in (2..=REACH).step_by(2) {
                    let around = [
                        (x.checked_sub(d), Some(y)),
                        (Some(x + d), Some(y)),
                        (Some(x), y.checked_sub(d)),
                        (Some(x), Some(y + d)),
                    ];
                    let (mut sum, mut n) = (0u32, 0u32);
                    for (u, v) in around {
                        let (Some(u), Some(v)) = (u, v) else { continue };
                        if u < self.width && v < self.height && !bad[v * self.width + u] {
                            sum += u32::from(self.data[v * self.stride + u]);
                            n += 1;
                        }
                    }
                    if let Some(mean) = (sum + n / 2).checked_div(n) {
                        self.data[y * self.stride + x] = mean as u16;
                        break;
                    }
                }
            }
        }
    }

    fn bad_constant(&mut self, constant: u32, work: &mut usize) -> Option<()> {
        if !self.bayer {
            return None;
        }
        spend(work, self.width * self.height)?;
        let mut bad = Vec::with_capacity(self.width * self.height);
        for y in 0..self.height {
            let row = &self.data[y * self.stride..][..self.width];
            bad.extend(row.iter().map(|&v| u32::from(v) == constant));
        }
        self.repair(&bad);
        Some(())
    }

    fn bad_list(
        &mut self,
        points: &[(u32, u32)],
        rects: &[[u32; 4]],
        work: &mut usize,
    ) -> Option<()> {
        if !self.bayer {
            return None;
        }
        spend(work, self.width * self.height)?;
        let mut bad = vec![false; self.width * self.height];
        for &(row, col) in points {
            if (row as usize) < self.height && (col as usize) < self.width {
                bad[row as usize * self.width + col as usize] = true;
            }
        }
        for &[top, left, bottom, right] in rects {
            let (top, bottom) = (top as usize, (bottom as usize).min(self.height));
            let (left, right) = (left as usize, (right as usize).min(self.width));
            if top >= bottom || left >= right {
                continue;
            }
            spend(work, (bottom - top) * (right - left))?;
            for y in top..bottom {
                bad[y * self.width + left..y * self.width + right].fill(true);
            }
        }
        self.repair(&bad);
        Some(())
    }
}

/// Columns or rows of an [`Image`]: each index with its place among the
/// affected ones of the opcode.
type Lines = Vec<(usize, usize)>;

fn spend(work: &mut usize, samples: usize) -> Option<()> {
    *work = work.checked_sub(samples)?;
    Some(())
}

/// Applies the opcodes of `list` to `img` in order (but `TrimBounds`, which the
/// caller reads), and returns how many mandatory ones were missed.
pub(super) fn apply(list: &List, img: &mut Image<'_>) -> u32 {
    let mut missed = list.missed;
    if img.width == 0 || img.height == 0 {
        return missed;
    }
    let mut work = (img.width * img.height * img.planes).saturating_mul(WORK);
    let unit = img.unit;
    for op in &list.ops {
        let done = match op {
            Op::Warp {
                sets,
                fisheye,
                centre,
            } => img.warp(sets, *fisheye, *centre, &mut work),
            Op::Vignette { k, centre } => img.vignette(k, *centre, &mut work),
            Op::BadConstant(c) => img.bad_constant(*c, &mut work),
            Op::BadList { points, rects } => img.bad_list(points, rects, &mut work),
            Op::Trim(_) => Some(()),
            Op::Table(a, table) => img.map(a, &mut work, |v, _, _, _| {
                table[usize::from(v).min(table.len() - 1)]
            }),
            Op::Polynomial(a, k) => img.map(a, &mut work, |v, _, _, _| {
                let x = f64::from(v) / unit;
                clip(k.iter().rev().fold(0.0, |y, &c| y * x + c) * unit)
            }),
            Op::Gain(a, g) => img.gain(a, g, &mut work),
            Op::Delta(a, column, values) => img.map(a, &mut work, |v, row, col, _| {
                let i = if *column { col.1 } else { row.1 };
                values
                    .get(i)
                    .map_or(v, |&d| clip(f64::from(v) + f64::from(d) * unit))
            }),
            Op::Scale(a, column, values) => img.map(a, &mut work, |v, row, col, _| {
                let i = if *column { col.1 } else { row.1 };
                values
                    .get(i)
                    .map_or(v, |&s| clip(f64::from(v) * f64::from(s)))
            }),
        };
        if done.is_none() {
            missed += 1;
        }
    }
    missed
}
