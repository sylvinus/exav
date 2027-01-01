//! Sensor files written from the specifications, for the tests: a lossless
//! JPEG encoder (ITU-T T.81 Annex H, a fixed Huffman table), a TIFF writer, and
//! the layouts of DNG, MRW, RAF, CR2, ORF and NEF files holding a scene of four
//! flat colours.
//!
//! The encoder follows T.81, not the decoder it tests.

/// Linear RGB of the four quadrants (top left, top right, bottom left, bottom
/// right) of the scene. The white one keeps the exposure step from brightening.
pub(super) const QUADRANTS: [[f64; 3]; 4] = [
    [0.8, 0.2, 0.2],
    [0.2, 0.8, 0.2],
    [0.2, 0.2, 0.8],
    [1.0, 1.0, 1.0],
];

/// The 8-bit sRGB value of a linear one.
pub(super) fn srgb8(v: f64) -> f64 {
    let g = if v <= 0.0031308 {
        12.92 * v
    } else {
        1.055 * v.powf(1.0 / 2.4) - 0.055
    };
    (g * 255.0).round()
}

fn quadrant(x: usize, y: usize, w: usize, h: usize) -> usize {
    usize::from(x >= w / 2) + 2 * usize::from(y >= h / 2)
}

/// A mosaic of the scene: each sample is its filter's colour of the quadrant,
/// times `neutral`, scaled to `black..white`. `pattern` is the repeat of
/// `side` by `side`, 0 red, 1 green, 2 blue.
pub(super) fn mosaic(
    w: usize,
    h: usize,
    pattern: &[u8],
    side: usize,
    black: f64,
    white: f64,
    neutral: [f64; 3],
) -> Vec<u16> {
    let mut v = Vec::with_capacity(w * h);
    for y in 0..h {
        for x in 0..w {
            let c = usize::from(pattern[(y % side) * side + x % side]);
            let lin = (QUADRANTS[quadrant(x, y, w, h)][c] * neutral[c]).clamp(0.0, 1.0);
            v.push((black + (white - black) * lin).round() as u16);
        }
    }
    v
}

/// The scene as RGB samples, `3` a pixel.
pub(super) fn linear(w: usize, h: usize, black: f64, white: f64) -> Vec<u16> {
    let mut v = Vec::with_capacity(w * h * 3);
    for y in 0..h {
        for x in 0..w {
            for lin in QUADRANTS[quadrant(x, y, w, h)] {
                v.push((black + (white - black) * lin).round() as u16);
            }
        }
    }
    v
}

pub(super) const RGGB: [u8; 4] = [0, 1, 1, 2];

// Lossless JPEG.

struct BitWriter {
    out: Vec<u8>,
    acc: u32,
    n: u32,
}

impl BitWriter {
    fn put(&mut self, value: u32, bits: u32) {
        for i in (0..bits).rev() {
            self.acc = self.acc << 1 | ((value >> i) & 1);
            self.n += 1;
            if self.n == 8 {
                self.byte();
            }
        }
    }

    fn byte(&mut self) {
        let b = self.acc as u8;
        self.out.push(b);
        if b == 0xFF {
            self.out.push(0);
        }
        self.acc = 0;
        self.n = 0;
    }

    /// Pads the last byte with ones.
    fn flush(&mut self) {
        while self.n != 0 {
            self.put(1, 1);
        }
    }
}

/// A lossless JPEG of `width` by `height` pixels of `comps` samples,
/// `samples` in raster order, with `predictor` (1 to 7), point transform
/// `point` and a restart every `restart_rows` rows when given.
#[allow(clippy::too_many_arguments)]
pub(super) fn ljpeg(
    width: usize,
    height: usize,
    comps: usize,
    precision: u32,
    predictor: u8,
    point: u32,
    restart_rows: Option<usize>,
    samples: &[u16],
) -> Vec<u8> {
    let mut out = vec![0xFF, 0xD8];
    // SOF3.
    out.extend([0xFF, 0xC3]);
    out.extend(((8 + 3 * comps) as u16).to_be_bytes());
    out.push(precision as u8);
    out.extend((height as u16).to_be_bytes());
    out.extend((width as u16).to_be_bytes());
    out.push(comps as u8);
    for c in 0..comps {
        out.extend([c as u8 + 1, 0x11, 0]);
    }
    // DHT: 17 symbols (the sizes of differences, 0 to 16) of 5 bits each.
    out.extend([0xFF, 0xC4, 0, 19 + 17, 0]);
    let mut counts = [0u8; 16];
    counts[4] = 17;
    out.extend(counts);
    out.extend(0..=16u8);
    if let Some(rows) = restart_rows {
        out.extend([0xFF, 0xDD, 0, 4]);
        out.extend(((rows * width) as u16).to_be_bytes());
    }
    // SOS.
    out.extend([0xFF, 0xDA]);
    out.extend(((6 + 2 * comps) as u16).to_be_bytes());
    out.push(comps as u8);
    for c in 0..comps {
        out.extend([c as u8 + 1, 0]);
    }
    out.extend([predictor, 0, point as u8]);
    let mut w = BitWriter {
        out: Vec::new(),
        acc: 0,
        n: 0,
    };
    let at =
        |y: usize, x: usize, c: usize| i32::from(samples[(y * width + x) * comps + c] >> point);
    let init = 1i32 << (precision - point - 1);
    let mut first_row = 0;
    let mut marker = 0u8;
    for y in 0..height {
        if let Some(rows) = restart_rows
            && y > 0
            && y % rows == 0
        {
            w.flush();
            out.extend(&w.out);
            out.extend([0xFF, 0xD0 + marker % 8]);
            marker += 1;
            w.out.clear();
            first_row = y;
        }
        for x in 0..width {
            for c in 0..comps {
                let pred = if y == first_row {
                    if x == 0 { init } else { at(y, x - 1, c) }
                } else if x == 0 {
                    at(y - 1, x, c)
                } else {
                    let (a, b, cc) = (at(y, x - 1, c), at(y - 1, x, c), at(y - 1, x - 1, c));
                    match predictor {
                        1 => a,
                        2 => b,
                        3 => cc,
                        4 => a + b - cc,
                        5 => a + ((b - cc) >> 1),
                        6 => b + ((a - cc) >> 1),
                        _ => (a + b) >> 1,
                    }
                };
                // The difference modulo 2^16, in -32768..=32767.
                let diff = i32::from((at(y, x, c) - pred) as i16);
                if diff == -32768 {
                    w.put(16, 5);
                    continue;
                }
                let size = 32 - (diff.unsigned_abs()).leading_zeros();
                w.put(size, 5);
                if size > 0 {
                    let bits = if diff > 0 {
                        diff
                    } else {
                        diff + (1 << size) - 1
                    };
                    w.put(bits as u32, size);
                }
            }
        }
    }
    w.flush();
    out.extend(&w.out);
    out.extend([0xFF, 0xD9]);
    out
}

// Baseline JPEG.

/// The zigzag order of the coefficients of a block.
const ZIGZAG: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20,
    13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59,
    52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

/// The codes of a Huffman table (T.81 Annex C) for its symbols in order:
/// `(code, length)`.
fn huffman_codes(counts: &[u8; 16]) -> Vec<(u32, u32)> {
    let mut codes = Vec::new();
    let mut code = 0u32;
    for len in 1..=16u32 {
        for _ in 0..counts[len as usize - 1] {
            codes.push((code, len));
            code += 1;
        }
        code <<= 1;
    }
    codes
}

/// The size category of `v` and the bits that follow it (T.81 F.1.2).
fn category(v: i32) -> (usize, u32) {
    let size = 32 - v.unsigned_abs().leading_zeros();
    let bits = if v >= 0 { v } else { v + (1 << size) - 1 };
    (size as usize, bits as u32)
}

/// A baseline JPEG (T.81 sequential DCT, 8 bits) of `w` by `h` RGB pixels, one
/// block of each of Y, Cb and Cr per 8 by 8 pixels, quantizers of 1, Huffman
/// tables of fixed code lengths (DC: the 12 categories on 4 bits; AC: the 256
/// symbols on 8 and 9). An edge block repeats the last row and column.
pub(super) fn jpeg(w: usize, h: usize, rgb: &[u8]) -> Vec<u8> {
    let mut out = vec![0xFF, 0xD8];
    // JFIF.
    out.extend([0xFF, 0xE0, 0, 16]);
    out.extend(b"JFIF\0");
    out.extend([1, 1, 0, 0, 1, 0, 1, 0, 0]);
    // DQT: one table of ones.
    out.extend([0xFF, 0xDB, 0, 67, 0]);
    out.extend([1u8; 64]);
    // SOF0.
    out.extend([0xFF, 0xC0, 0, 17, 8]);
    out.extend((h as u16).to_be_bytes());
    out.extend((w as u16).to_be_bytes());
    out.push(3);
    for c in 1..=3 {
        out.extend([c, 0x11, 0]);
    }
    let mut dc_counts = [0u8; 16];
    dc_counts[3] = 12;
    let mut ac_counts = [0u8; 16];
    ac_counts[7] = 200;
    ac_counts[8] = 56;
    out.extend([0xFF, 0xC4, 0, 19 + 12, 0x00]);
    out.extend(dc_counts);
    out.extend(0..12u8);
    out.extend([0xFF, 0xC4]);
    out.extend((19u16 + 256).to_be_bytes());
    out.push(0x10);
    out.extend(ac_counts);
    out.extend(0..=255u8);
    // SOS.
    out.extend([0xFF, 0xDA, 0, 12, 3, 1, 0, 2, 0, 3, 0, 0, 63, 0]);
    let dc = huffman_codes(&dc_counts);
    let ac = huffman_codes(&ac_counts);
    let mut bits = BitWriter {
        out: Vec::new(),
        acc: 0,
        n: 0,
    };
    let mut pred = [0i32; 3];
    for by in (0..h).step_by(8) {
        for bx in (0..w).step_by(8) {
            for (c, pred) in pred.iter_mut().enumerate() {
                // The level-shifted samples of the component.
                let mut f = [0f64; 64];
                for y in 0..8 {
                    for x in 0..8 {
                        let at = ((by + y).min(h - 1) * w + (bx + x).min(w - 1)) * 3;
                        let [r, g, b] = [0, 1, 2].map(|k| f64::from(rgb[at + k]));
                        f[y * 8 + x] = match c {
                            0 => 0.299 * r + 0.587 * g + 0.114 * b,
                            1 => -0.168736 * r - 0.331264 * g + 0.5 * b + 128.0,
                            _ => 0.5 * r - 0.418688 * g - 0.081312 * b + 128.0,
                        } - 128.0;
                    }
                }
                let mut q = [0i32; 64];
                for v in 0..8 {
                    for u in 0..8 {
                        let mut s = 0.0;
                        for y in 0..8 {
                            for x in 0..8 {
                                s += f[y * 8 + x]
                                    * ((2 * x + 1) as f64 * u as f64 * std::f64::consts::PI / 16.0)
                                        .cos()
                                    * ((2 * y + 1) as f64 * v as f64 * std::f64::consts::PI / 16.0)
                                        .cos();
                            }
                        }
                        let k = |i: usize| if i == 0 { 0.5f64.sqrt() } else { 1.0 };
                        q[v * 8 + u] = (s * k(u) * k(v) / 4.0).round() as i32;
                    }
                }
                let (size, extra) = category(q[0] - *pred);
                *pred = q[0];
                bits.put(dc[size].0, dc[size].1);
                bits.put(extra, size as u32);
                let mut run = 0;
                let last = (1..64).rev().find(|&i| q[ZIGZAG[i]] != 0).unwrap_or(0);
                for &z in &ZIGZAG[1..=last] {
                    let v = q[z];
                    if v == 0 {
                        run += 1;
                        continue;
                    }
                    while run > 15 {
                        bits.put(ac[0xF0].0, ac[0xF0].1);
                        run -= 16;
                    }
                    let (size, extra) = category(v);
                    let sym = run << 4 | size;
                    bits.put(ac[sym].0, ac[sym].1);
                    bits.put(extra, size as u32);
                    run = 0;
                }
                if last < 63 {
                    bits.put(ac[0].0, ac[0].1);
                }
            }
        }
    }
    bits.flush();
    out.extend(&bits.out);
    out.extend([0xFF, 0xD9]);
    out
}

// TIFF.

#[derive(Clone)]
pub(super) struct Ent {
    tag: u16,
    typ: u16,
    count: u32,
    val: Vec<u8>,
}

pub(super) struct Tiff {
    pub le: bool,
    pub buf: Vec<u8>,
}

impl Tiff {
    /// A header of this byte order and magic number; the first directory's
    /// offset is written by `finish`.
    pub fn new(le: bool, magic: u16) -> Tiff {
        let mut t = Tiff {
            le,
            buf: Vec::new(),
        };
        t.buf.extend(if le { b"II" } else { b"MM" });
        t.buf.extend(t.u16(magic));
        t.buf.extend([0; 4]);
        t
    }

    pub fn u16(&self, v: u16) -> [u8; 2] {
        if self.le {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        }
    }

    pub fn u32(&self, v: u32) -> [u8; 4] {
        if self.le {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        }
    }

    /// Appends `bytes` at an even offset, which it returns.
    pub fn alloc(&mut self, bytes: &[u8]) -> u32 {
        if self.buf.len() % 2 == 1 {
            self.buf.push(0);
        }
        let at = self.buf.len() as u32;
        self.buf.extend(bytes);
        at
    }

    pub fn short(&self, tag: u16, v: &[u16]) -> Ent {
        Ent {
            tag,
            typ: 3,
            count: v.len() as u32,
            val: v.iter().flat_map(|&x| self.u16(x)).collect(),
        }
    }

    pub fn long(&self, tag: u16, v: &[u32]) -> Ent {
        Ent {
            tag,
            typ: 4,
            count: v.len() as u32,
            val: v.iter().flat_map(|&x| self.u32(x)).collect(),
        }
    }

    pub fn double(&self, tag: u16, v: &[f64]) -> Ent {
        Ent {
            tag,
            typ: 12,
            count: v.len() as u32,
            val: v
                .iter()
                .flat_map(|&x| {
                    if self.le {
                        x.to_le_bytes()
                    } else {
                        x.to_be_bytes()
                    }
                })
                .collect(),
        }
    }

    pub fn sub(&self, tag: u16, v: &[u32]) -> Ent {
        Ent {
            typ: 13,
            ..self.long(tag, v)
        }
    }

    pub fn byte(&self, tag: u16, v: &[u8]) -> Ent {
        Ent {
            tag,
            typ: 1,
            count: v.len() as u32,
            val: v.to_vec(),
        }
    }

    pub fn undefined(&self, tag: u16, v: &[u8]) -> Ent {
        Ent {
            typ: 7,
            ..self.byte(tag, v)
        }
    }

    /// FLOATs, from their bytes in the file's order.
    pub fn floats(&self, tag: u16, bytes: &[u8]) -> Ent {
        Ent {
            tag,
            typ: 11,
            count: (bytes.len() / 4) as u32,
            val: bytes.to_vec(),
        }
    }

    pub fn ascii(&self, tag: u16, s: &str) -> Ent {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        Ent {
            typ: 2,
            ..self.byte(tag, &v)
        }
    }

    /// Rationals, signed (type 10) when any is negative.
    pub fn rational(&self, tag: u16, v: &[f64]) -> Ent {
        let signed = v.iter().any(|&x| x < 0.0);
        let val = v
            .iter()
            .flat_map(|&x| {
                let n = (x * 10000.0).round() as i64;
                let mut b = self.u32(n as u32).to_vec();
                b.extend(self.u32(10000));
                b
            })
            .collect();
        Ent {
            tag,
            typ: if signed { 10 } else { 5 },
            count: v.len() as u32,
            val,
        }
    }

    /// A directory of `ents` (sorted by tag), its values after it, and the
    /// offset of the next directory; returns where it is.
    pub fn ifd(&mut self, mut ents: Vec<Ent>, next: u32) -> u32 {
        ents.sort_by_key(|e| e.tag);
        let mut table = self.u16(ents.len() as u16).to_vec();
        let table_len = 2 + 12 * ents.len() + 4;
        if self.buf.len() % 2 == 1 {
            self.buf.push(0);
        }
        let at = self.buf.len();
        let mut extra = Vec::new();
        for e in &ents {
            table.extend(self.u16(e.tag));
            table.extend(self.u16(e.typ));
            table.extend(self.u32(e.count));
            if e.val.len() <= 4 {
                let mut f = e.val.clone();
                f.resize(4, 0);
                table.extend(f);
            } else {
                let off = (at + table_len + extra.len()) as u32;
                table.extend(self.u32(off));
                extra.extend(&e.val);
                if extra.len() % 2 == 1 {
                    extra.push(0);
                }
            }
        }
        table.extend(self.u32(next));
        self.buf.extend(table);
        self.buf.extend(extra);
        at as u32
    }

    pub fn finish(mut self, first: u32) -> Vec<u8> {
        let b = self.u32(first);
        self.buf[4..8].copy_from_slice(&b);
        self.buf
    }
}

/// `values` packed `bits` to a sample from the high bit, a row after the other
/// each ending on a byte.
pub(super) fn pack(values: &[u16], width: usize, bits: u32) -> Vec<u8> {
    let mut out = Vec::new();
    for row in values.chunks(width) {
        let (mut acc, mut n) = (0u32, 0u32);
        for &v in row {
            acc = acc << bits | u32::from(v);
            n += bits;
            while n >= 8 {
                out.push((acc >> (n - 8)) as u8);
                n -= 8;
                acc &= (1 << n) - 1;
            }
        }
        if n > 0 {
            out.push((acc << (8 - n)) as u8);
        }
    }
    out
}

// DNG.

#[derive(Clone)]
pub(super) struct Dng {
    pub w: usize,
    pub h: usize,
    pub bits: u32,
    pub black: f64,
    pub white: f64,
    pub neutral: [f64; 3],
    /// `(tile width, tile height)`, else strips of `strip` rows.
    pub tile: Option<(usize, usize)>,
    pub strip: usize,
    /// Lossless JPEG of this predictor, else uncompressed.
    pub lossless: Option<u8>,
    /// Lossy DNG: linear samples stored as the 8-bit index of the nearest
    /// `table` entry, in baseline JPEG tiles or strips.
    pub lossy: bool,
    /// Three samples a pixel, not a filter array.
    pub linear: bool,
    pub forward_matrix: bool,
    pub color_matrix: bool,
    /// A LinearizationTable.
    pub table: Option<Vec<u16>>,
    /// An uncompressed 4 by 3 RGB preview in the first directory.
    pub preview: bool,
    /// Compression number of the sensor data (7, 34892 for lossy...).
    pub compression: Option<u16>,
    pub le: bool,
    pub orientation: Option<u16>,
    /// The size the directory states, where it is not the data's.
    pub claimed: Option<(usize, usize)>,
    /// BlackLevelRepeatDim as written.
    pub black_dim: Option<[u32; 2]>,
    /// Rows of a tile or strip in one line of its lossless JPEG.
    pub rows_a_line: usize,
    /// More entries of the sensor directory, and of the first.
    pub sensor_extra: Vec<Ent>,
    pub first_extra: Vec<Ent>,
    /// WhiteLevel, where it is not the samples' `white`.
    pub white_tag: Option<u32>,
    /// Sensor samples set to a value of their own: (x, y, value).
    pub hot: Vec<(usize, usize, u16)>,
    /// No `ProfileToneCurve` is written, so the developer's own applies.
    /// Otherwise a file without one in `first_extra` states the identity, and
    /// its tones stay linear.
    pub standard_curve: bool,
}

impl Dng {
    pub fn new(w: usize, h: usize) -> Dng {
        Dng {
            w,
            h,
            bits: 12,
            black: 64.0,
            white: 4095.0,
            neutral: [1.0; 3],
            tile: None,
            strip: h,
            lossless: None,
            lossy: false,
            linear: false,
            forward_matrix: true,
            color_matrix: false,
            table: None,
            preview: false,
            compression: None,
            le: true,
            orientation: None,
            claimed: None,
            black_dim: None,
            rows_a_line: 1,
            sensor_extra: Vec::new(),
            first_extra: Vec::new(),
            white_tag: None,
            hot: Vec::new(),
            standard_curve: false,
        }
    }
}

/// XYZ D50 of the sRGB primaries (the inverse of the matrix to sRGB).
const SRGB_TO_XYZ: [f64; 9] = [
    0.4360747, 0.3850649, 0.1430804, 0.2225045, 0.7168786, 0.0606169, 0.0139322, 0.0971045,
    0.7141733,
];
const XYZ_TO_SRGB: [f64; 9] = [
    3.1338561, -1.6168667, -0.4906146, -0.9787684, 1.9161415, 0.0334540, 0.0719453, -0.2289914,
    1.4052427,
];

pub(super) fn dng(o: &Dng) -> Vec<u8> {
    let mut t = Tiff::new(o.le, 42);
    let spp = if o.linear { 3 } else { 1 };
    // With a table that doubles, the file holds half the linear values.
    let k = if o.table.is_some() { 2.0 } else { 1.0 };
    let mut raster = if o.lossy {
        // The index of the table entry nearest to each linear value.
        let table = o.table.as_ref().expect("a table");
        let nearest = |l: u16| {
            (0..table.len())
                .min_by_key(|&i| i32::from(table[i]).abs_diff(i32::from(l)))
                .unwrap_or(0) as u16
        };
        linear(o.w, o.h, o.black, o.white)
            .into_iter()
            .map(nearest)
            .collect()
    } else if o.linear {
        linear(o.w, o.h, o.black / k, o.white / k)
    } else {
        mosaic(o.w, o.h, &RGGB, 2, o.black / k, o.white / k, o.neutral)
    };
    for &(x, y, v) in &o.hot {
        raster[y * o.w * spp + x] = v;
    }
    // The chunks: (x, y, width, height) of each strip or tile.
    let (cw, ch) = o.tile.unwrap_or((o.w, o.strip));
    let mut chunks = Vec::new();
    for y in (0..o.h).step_by(ch) {
        for x in (0..o.w).step_by(cw) {
            chunks.push((x, y));
        }
    }
    let mut offsets = Vec::new();
    let mut counts = Vec::new();
    for &(x0, y0) in &chunks {
        let rows = if o.tile.is_some() {
            ch
        } else {
            ch.min(o.h - y0)
        };
        // The samples of the chunk, a tile padded past the edge.
        let mut v = vec![0u16; cw * spp * rows];
        for r in 0..rows {
            for c in 0..cw * spp {
                let (y, x) = (y0 + r, x0 * spp + c);
                if y < o.h && x < o.w * spp {
                    v[r * cw * spp + c] = raster[y * o.w * spp + x];
                }
            }
        }
        let bytes = match o.lossless {
            _ if o.lossy => {
                let rgb: Vec<u8> = v.iter().map(|&s| s as u8).collect();
                jpeg(cw, rows, &rgb)
            }
            Some(p) => {
                let comps = if o.linear { 3 } else { 2 };
                let k = o.rows_a_line;
                ljpeg(
                    cw * spp / comps * k,
                    rows / k,
                    comps,
                    o.bits,
                    p,
                    0,
                    None,
                    &v,
                )
            }
            None if o.bits == 16 => v
                .iter()
                .flat_map(|&s| {
                    if o.le {
                        s.to_le_bytes()
                    } else {
                        s.to_be_bytes()
                    }
                })
                .collect(),
            None => pack(&v, cw * spp, o.bits),
        };
        offsets.push(t.alloc(&bytes));
        counts.push(bytes.len() as u32);
    }
    let compression = o.compression.unwrap_or(if o.lossy {
        34892
    } else if o.lossless.is_some() {
        7
    } else {
        1
    });
    let mut sensor = vec![
        t.long(0xFE, &[0]),
        t.long(0x100, &[o.claimed.map_or(o.w, |c| c.0) as u32]),
        t.long(0x101, &[o.claimed.map_or(o.h, |c| c.1) as u32]),
        t.short(0x102, &vec![o.bits as u16; spp]),
        t.short(0x103, &[compression]),
        t.short(0x106, &[if o.linear { 34892 } else { 32803 }]),
        t.short(0x115, &[spp as u16]),
        t.short(0x11C, &[1]),
    ];
    if o.tile.is_some() {
        sensor.push(t.long(0x142, &[cw as u32]));
        sensor.push(t.long(0x143, &[ch as u32]));
        sensor.push(t.long(0x144, &offsets));
        sensor.push(t.long(0x145, &counts));
    } else {
        sensor.push(t.long(0x116, &[ch as u32]));
        sensor.push(t.long(0x111, &offsets));
        sensor.push(t.long(0x117, &counts));
    }
    if !o.linear {
        sensor.push(t.short(0x828D, &[2, 2]));
        sensor.push(t.byte(0x828E, &RGGB));
    }
    sensor.extend(o.sensor_extra.iter().cloned());
    sensor.push(t.long(50717, &[o.white_tag.unwrap_or(o.white as u32)]));
    sensor.push(t.long(50714, &[o.black as u32]));
    if let Some(d) = o.black_dim {
        sensor.push(t.long(50713, &d));
    }
    if let Some(table) = &o.table {
        sensor.push(t.short(50712, table));
    }
    let sub = t.ifd(sensor, 0);
    let mut first = vec![
        t.byte(50706, &[1, 4, 0, 0]),
        t.ascii(0x10F, "Exav test"),
        t.sub(0x14A, &[sub]),
        t.rational(50728, &o.neutral),
    ];
    first.extend(o.first_extra.iter().cloned());
    if !o.standard_curve && !o.first_extra.iter().any(|e| e.tag == 50940) {
        let identity: Vec<u8> = [0.0f32, 0.0, 0.5, 0.5, 1.0, 1.0]
            .iter()
            .flat_map(|v| {
                if o.le {
                    v.to_le_bytes()
                } else {
                    v.to_be_bytes()
                }
            })
            .collect();
        first.push(t.floats(50940, &identity));
    }
    if let Some(v) = o.orientation {
        first.push(t.short(0x112, &[v]));
    }
    if o.forward_matrix {
        first.push(t.rational(50964, &SRGB_TO_XYZ));
    }
    if o.color_matrix {
        first.push(t.rational(50721, &XYZ_TO_SRGB));
    }
    if o.forward_matrix || o.color_matrix {
        first.push(t.short(50778, &[23]));
    }
    if o.preview {
        let rgb: Vec<u8> = (0..12).flat_map(|_| [200u8, 10, 10]).collect();
        let at = t.alloc(&rgb);
        first.extend([
            t.long(0xFE, &[1]),
            t.long(0x100, &[4]),
            t.long(0x101, &[3]),
            t.short(0x102, &[8, 8, 8]),
            t.short(0x103, &[1]),
            t.short(0x106, &[2]),
            t.short(0x115, &[3]),
            t.long(0x111, &[at]),
            t.long(0x117, &[rgb.len() as u32]),
            t.long(0x116, &[3]),
        ]);
    }
    let ifd0 = t.ifd(first, 0);
    t.finish(ifd0)
}

// Minolta MRW.

pub(super) fn mrw(w: usize, h: usize, wb: [u16; 4], neutral: [f64; 3]) -> Vec<u8> {
    // GBRG, as the A200 has it: the colours of a cell are G B / R G.
    let pattern = [1u8, 2, 0, 1];
    let raw = pack(&mosaic(w, h, &pattern, 2, 0.0, 4095.0, neutral), w, 12);
    let mut prd = b"27470002".to_vec();
    for v in [h, w, h, w] {
        prd.extend((v as u16).to_be_bytes());
    }
    prd.extend([12, 12, 0x59, 0, 0, 0, 0, 4]);
    let mut wbg = vec![2, 2, 2, 2];
    for v in wb {
        wbg.extend(v.to_be_bytes());
    }
    let mut blocks = Vec::new();
    for (tag, body) in [(b"\0PRD", &prd), (b"\0WBG", &wbg)] {
        blocks.extend(tag);
        blocks.extend((body.len() as u32).to_be_bytes());
        blocks.extend(body.iter());
    }
    let mut f = b"\0MRM".to_vec();
    f.extend((blocks.len() as u32).to_be_bytes());
    f.extend(blocks);
    f.extend(raw);
    f
}

// Fujifilm RAF.

/// An X-Trans-like 6 by 6 filter: green at the even sum of coordinates,
/// red and blue in the other cells.
pub(super) fn xtrans() -> Vec<u8> {
    let mut v = Vec::new();
    for y in 0..6 {
        for x in 0..6 {
            v.push(match (x + y) % 3 {
                0 => 1,
                1 => 0,
                _ => 2,
            });
        }
    }
    v
}

pub(super) fn raf(w: usize, h: usize) -> Vec<u8> {
    let pattern = xtrans();
    let samples = mosaic(w, h, &pattern, 6, 64.0, 4095.0, [1.0; 3]);
    // Two samples in three bytes: b1 and the high half of b0 make the first.
    let mut raw = Vec::new();
    for p in samples.chunks(2) {
        let (a, b) = (p[0], *p.get(1).unwrap_or(&0));
        raw.extend([((a & 15) << 4 | b >> 8) as u8, (a >> 4) as u8, b as u8]);
    }
    let mut header = Vec::new();
    let mut rec = |tag: u16, v: &[u8]| {
        header.extend(tag.to_be_bytes());
        header.extend((v.len() as u16).to_be_bytes());
        header.extend(v);
    };
    let pair = |a: usize, b: usize| {
        let mut v = (a as u16).to_be_bytes().to_vec();
        v.extend((b as u16).to_be_bytes());
        v
    };
    rec(0x100, &pair(h, w));
    rec(0x110, &pair(0, 0));
    rec(0x111, &pair(h, w));
    rec(0x131, &pattern);
    let mut head = 5u32.to_be_bytes().to_vec();
    head.extend(&header);
    // Header: 16 bytes of signature, then the offsets at 84.
    let mut f = b"FUJIFILMCCD-RAW ".to_vec();
    f.resize(84, 0);
    let head_at = 148u32;
    let raw_at = head_at + head.len() as u32;
    for v in [
        148u32 - 8,
        0,
        head_at,
        head.len() as u32,
        raw_at,
        raw.len() as u32,
    ] {
        f.extend(v.to_be_bytes());
    }
    f.resize(148, 0);
    f.extend(head);
    f.extend(raw);
    f
}

// Canon CR2.

/// A CR2 of a sensor `w` by `h` of which `active` is the image, in slices
/// of `slice` columns (the last the rest).
pub(super) fn cr2(w: usize, h: usize, slice: usize, active: (usize, usize)) -> Vec<u8> {
    cr2_slices(w, h, slice, active, None)
}

/// A CR2 whose slices tag is `tag` (as DOUBLEs) where given.
pub(super) fn cr2_slices(
    w: usize,
    h: usize,
    slice: usize,
    active: (usize, usize),
    tag: Option<[f64; 3]>,
) -> Vec<u8> {
    let mut t = Tiff::new(true, 42);
    t.buf.extend(b"CR\x02\x00\0\0\0\0");
    let scene = mosaic(w, h, &RGGB, 2, 0.0, 4095.0, [1.0; 3]);
    // The stream holds the slices one after the other, each a block of rows.
    let mut stream_samples = Vec::new();
    let mut slices = Vec::new();
    let mut x0 = 0;
    while x0 < w {
        let sw = slice.min(w - x0);
        for y in 0..h {
            stream_samples.extend(&scene[y * w + x0..y * w + x0 + sw]);
        }
        slices.push(sw);
        x0 += sw;
    }
    let jpeg = ljpeg(w / 2, h, 2, 12, 1, 0, None, &stream_samples);
    let at = t.alloc(&jpeg);
    let n = slices.len() as u16 - 1;
    let last = *slices.last().unwrap() as u16;
    let raw = vec![
        t.short(0x103, &[6]),
        t.long(0x111, &[at]),
        t.long(0x117, &[jpeg.len() as u32]),
        match tag {
            Some(v) => t.double(0xC640, &v),
            None => t.short(0xC640, &[n, slice as u16, last]),
        },
    ];
    let ifd3 = t.ifd(raw, 0);
    let exif = t.ifd(
        vec![
            t.long(0xA002, &[active.0 as u32]),
            t.long(0xA003, &[active.1 as u32]),
        ],
        0,
    );
    let ifd0 = t.ifd(vec![t.ascii(0x10F, "Canon"), t.long(0x8769, &[exif])], ifd3);
    t.finish(ifd0)
}

// Olympus ORF and Nikon NEF.

/// An Olympus first-generation file: the sensor in the first directory as
/// 16-bit samples, the 10 valid bits high, the filter in the Exif directory,
/// the balance and black level in the maker note.
pub(super) fn orf(w: usize, h: usize, red: u16, blue: u16, neutral: [f64; 3]) -> Vec<u8> {
    let mut t = Tiff::new(false, 0x4F52);
    let samples: Vec<u16> = mosaic(w, h, &RGGB, 2, 32.0, 1023.0, neutral)
        .iter()
        .map(|&v| v << 6)
        .collect();
    let bytes: Vec<u8> = samples.iter().flat_map(|v| v.to_be_bytes()).collect();
    let at = t.alloc(&bytes);
    // The maker note: "OLYMP", a version, then a directory whose offsets count
    // from the file's start. All its values are inline.
    let mut local = Tiff {
        le: false,
        buf: Vec::new(),
    };
    let entries = vec![
        local.short(0x1012, &[32]),
        local.short(0x1017, &[red, 256]),
        local.short(0x1018, &[blue, 256]),
        local.short(0x102C, &[10, 0]),
    ];
    local.ifd(entries, 0);
    let mut note = b"OLYMP\0\x01\0".to_vec();
    note.extend(&local.buf);
    let note_val = t.undefined(0x927C, &note);
    let cfa = t.undefined(0xA302, &[0, 2, 0, 2, 0, 1, 1, 2]);
    let exif = t.ifd(vec![note_val, cfa], 0);
    let ifd0 = t.ifd(
        vec![
            t.long(0x100, &[w as u32]),
            t.long(0x101, &[h as u32]),
            t.short(0x102, &[16]),
            t.short(0x103, &[1]),
            t.short(0x106, &[1]),
            t.long(0x111, &[at]),
            t.short(0x115, &[1]),
            t.long(0x116, &[h as u32]),
            t.long(0x117, &[bytes.len() as u32]),
            t.long(0x8769, &[exif]),
        ],
        0,
    );
    t.finish(ifd0)
}

/// A Nikon file of 12-bit uncompressed samples in a SubIFD, with the red and
/// blue balance in the maker note.
pub(super) fn nef(w: usize, h: usize, red: f64, blue: f64) -> Vec<u8> {
    let mut t = Tiff::new(false, 42);
    let samples = mosaic(w, h, &RGGB, 2, 0.0, 4095.0, [1.0; 3]);
    let bytes = pack(&samples, w, 12);
    let at = t.alloc(&bytes);
    let sub = t.ifd(
        vec![
            t.long(0xFE, &[0]),
            t.long(0x100, &[w as u32]),
            t.long(0x101, &[h as u32]),
            t.short(0x102, &[12]),
            t.short(0x103, &[1]),
            t.short(0x106, &[32803]),
            t.long(0x111, &[at]),
            t.short(0x115, &[1]),
            t.long(0x116, &[h as u32]),
            t.long(0x117, &[bytes.len() as u32]),
            t.short(0x828D, &[2, 2]),
            t.byte(0x828E, &RGGB),
        ],
        0,
    );
    // The maker note holds a TIFF structure of its own.
    let mut mn = Tiff::new(false, 42);
    let e = mn.rational(0x000C, &[red, blue, 1.0, 1.0]);
    let ifd = mn.ifd(vec![e], 0);
    let mut note = b"Nikon\0\x02\x10\0\0".to_vec();
    note.extend(mn.finish(ifd));
    let note_val = t.undefined(0x927C, &note);
    let exif = t.ifd(vec![note_val], 0);
    let ifd0 = t.ifd(
        vec![
            t.ascii(0x10F, "NIKON CORPORATION"),
            t.sub(0x14A, &[sub]),
            t.long(0x8769, &[exif]),
        ],
        0,
    );
    t.finish(ifd0)
}
