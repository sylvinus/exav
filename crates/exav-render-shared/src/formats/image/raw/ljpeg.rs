//! Lossless JPEG: ITU-T T.81 process 14 (Annex H), the sensor data of DNG
//! and Canon CR2, and a compression of DICOM pictures.
//!
//! Huffman coded differences from one of the seven predictors, one scan with
//! all the components interleaved, 2 to 16 bits a sample, a point transform,
//! restart intervals of whole rows. Samples are not subsampled (every
//! component is 1 by 1, as in DNG and CR2). The decoder reads nothing outside
//! `data`, and the frame is refused before anything is allocated when it
//! cannot fit in the data (a sample takes at least one bit) or in the room the
//! caller gives.

/// Why the sensor data of a file, or a stream, is not decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum Why {
    /// A layout, compression or variant the decoder does not read.
    Unsupported(&'static str),
    /// The data contradicts itself or ends too soon.
    Damaged(&'static str),
    /// The data does not fit the room allowed.
    TooLarge,
}

impl std::fmt::Display for Why {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Why::Unsupported(s) => write!(f, "unsupported: {s}"),
            Why::Damaged(s) => write!(f, "damaged: {s}"),
            Why::TooLarge => f.write_str("too large"),
        }
    }
}

/// A decoded frame: `width` pixels of `comps` samples a row, row after row.
#[doc(hidden)]
pub struct Frame {
    pub width: usize,
    pub height: usize,
    pub comps: usize,
    pub samples: Vec<u16>,
}

/// Bits of a code looked up in one step.
const LOOK: u32 = 9;

#[derive(Clone)]
struct Huff {
    /// By the next `LOOK` bits: `(length << 8) | symbol`, or 0 when the code is
    /// longer.
    look: Vec<u16>,
    /// The largest code of each length, -1 for none; the slow path.
    max_code: [i32; 18],
    /// First symbol index of each length, less its first code.
    val_ptr: [i32; 17],
    symbols: Vec<u8>,
}

impl Huff {
    fn new(counts: &[u8; 16], symbols: &[u8]) -> Result<Huff, Why> {
        let mut max_code = [-1i32; 18];
        let mut val_ptr = [0i32; 17];
        let mut look = vec![0u16; 1 << LOOK];
        let (mut code, mut k) = (0u32, 0usize);
        for len in 1..=16usize {
            let n = usize::from(counts[len - 1]);
            val_ptr[len] = k as i32 - code as i32;
            for _ in 0..n {
                if code >= 1 << len {
                    return Err(Why::Damaged("Huffman table over-subscribed"));
                }
                if len as u32 <= LOOK {
                    let first = (code << (LOOK - len as u32)) as usize;
                    let span = 1usize << (LOOK - len as u32);
                    let v = ((len as u16) << 8) | u16::from(symbols[k]);
                    look[first..first + span].fill(v);
                }
                code += 1;
                k += 1;
            }
            if n > 0 {
                max_code[len] = code as i32 - 1;
            }
            code <<= 1;
        }
        Ok(Huff {
            look,
            max_code,
            val_ptr,
            symbols: symbols.to_vec(),
        })
    }
}

/// Bits of the entropy-coded data, with the byte stuffing undone. At a marker
/// the data ends: zero bits follow, and `pad` counts them so that reading past
/// the end is seen.
struct Bits<'a> {
    d: &'a [u8],
    p: usize,
    acc: u64,
    n: u32,
    pad: u32,
}

impl<'a> Bits<'a> {
    fn new(d: &'a [u8], p: usize) -> Self {
        Bits {
            d,
            p,
            acc: 0,
            n: 0,
            pad: 0,
        }
    }

    fn fill(&mut self) {
        while self.n <= 48 {
            let byte = match self.d.get(self.p) {
                Some(0xFF) => match self.d.get(self.p + 1) {
                    Some(0) => {
                        self.p += 2;
                        Some(0xFF)
                    }
                    _ => None,
                },
                Some(&b) => {
                    self.p += 1;
                    Some(b)
                }
                None => None,
            };
            match byte {
                Some(b) => self.acc = self.acc << 8 | u64::from(b),
                None => {
                    self.acc <<= 8;
                    self.pad += 8;
                }
            }
            self.n += 8;
        }
    }

    fn peek(&self, k: u32) -> u32 {
        ((self.acc >> (self.n - k)) & ((1u64 << k) - 1)) as u32
    }

    fn take(&mut self, k: u32) {
        self.n -= k;
    }

    /// More bits were read than the data holds.
    fn overrun(&self) -> bool {
        self.n < self.pad
    }

    /// Moves past the next restart marker, after the bits left in the byte are
    /// dropped. Bytes between the data read and the marker are skipped.
    fn restart(&mut self) -> Result<(), Why> {
        self.acc = 0;
        self.n = 0;
        self.pad = 0;
        let missing = Why::Damaged("restart marker missing");
        let mut q = self.p;
        loop {
            match (self.d.get(q), self.d.get(q + 1)) {
                (Some(0xFF), Some(0)) => q += 2,
                (Some(0xFF), Some(0xD0..=0xD7)) => {
                    self.p = q + 2;
                    return Ok(());
                }
                (Some(0xFF), _) | (None, _) => return Err(missing),
                _ => q += 1,
            }
        }
    }

    fn category(&mut self, h: &Huff) -> Result<u32, Why> {
        let e = h.look[self.peek(LOOK) as usize];
        if e != 0 {
            self.take(u32::from(e >> 8));
            return Ok(u32::from(e & 0xFF));
        }
        let mut len = LOOK + 1;
        while len <= 16 {
            let code = self.peek(len) as i32;
            if h.max_code[len as usize] >= 0 && code <= h.max_code[len as usize] {
                let k = code + h.val_ptr[len as usize];
                let s = *h
                    .symbols
                    .get(usize::try_from(k).map_err(|_| Why::Damaged("bad Huffman code"))?)
                    .ok_or(Why::Damaged("bad Huffman code"))?;
                self.take(len);
                return Ok(u32::from(s));
            }
            len += 1;
        }
        Err(Why::Damaged("bad Huffman code"))
    }
}

/// The frame header's size and precision, for a caller that wants them
/// before decoding.
#[cfg(feature = "raw")]
#[doc(hidden)]
pub fn size(data: &[u8]) -> Result<(usize, usize, usize, u8), Why> {
    let h = parse(data)?;
    Ok((h.width, h.height, h.comps, h.precision))
}

struct Header {
    width: usize,
    height: usize,
    comps: usize,
    precision: u8,
    predictor: u8,
    point: u32,
    restart: usize,
    tables: [Option<Huff>; 4],
    /// The Huffman table of each component.
    table_of: Vec<usize>,
    /// Where the entropy-coded data starts.
    data_at: usize,
}

fn parse(d: &[u8]) -> Result<Header, Why> {
    if d.get(..2) != Some(&[0xFF, 0xD8]) {
        return Err(Why::Damaged("no JPEG start marker"));
    }
    let mut tables: [Option<Huff>; 4] = [None, None, None, None];
    let mut frame: Option<(usize, usize, usize, u8)> = None;
    let mut restart = 0usize;
    let mut p = 2usize;
    loop {
        // Fill bytes may come before a marker.
        while d.get(p) == Some(&0xFF) && d.get(p + 1) == Some(&0xFF) {
            p += 1;
        }
        let (Some(&0xFF), Some(&m)) = (d.get(p), d.get(p + 1)) else {
            return Err(Why::Damaged("JPEG ends before its scan"));
        };
        p += 2;
        if m == 0xD9 {
            return Err(Why::Damaged("JPEG has no scan"));
        }
        if m == 0x01 || (0xD0..=0xD8).contains(&m) {
            continue;
        }
        let len = d
            .get(p..p + 2)
            .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
            .filter(|&l| l >= 2)
            .ok_or(Why::Damaged("JPEG segment cut short"))?;
        let body = d
            .get(p + 2..p + len)
            .ok_or(Why::Damaged("JPEG segment cut short"))?;
        let end = p + len;
        match m {
            0xC3 => {
                if frame.is_some() {
                    return Err(Why::Damaged("two frames"));
                }
                if body.len() < 6 {
                    return Err(Why::Damaged("frame header cut short"));
                }
                let precision = body[0];
                let height = usize::from(u16::from_be_bytes([body[1], body[2]]));
                let width = usize::from(u16::from_be_bytes([body[3], body[4]]));
                let comps = usize::from(body[5]);
                if !(2..=16).contains(&precision) || width == 0 || !(1..=4).contains(&comps) {
                    return Err(Why::Unsupported("lossless JPEG frame"));
                }
                if body.len() < 6 + 3 * comps {
                    return Err(Why::Damaged("frame header cut short"));
                }
                if body[6..6 + 3 * comps].chunks(3).any(|c| c[1] != 0x11) {
                    return Err(Why::Unsupported("subsampled lossless JPEG"));
                }
                // A height of 0 would come from a DNL marker, which no sensor
                // file uses.
                if height == 0 {
                    return Err(Why::Unsupported("lossless JPEG of unstated height"));
                }
                frame = Some((width, height, comps, precision));
            }
            0xC0..=0xCF if !matches!(m, 0xC4 | 0xC8 | 0xCC) => {
                return Err(Why::Unsupported("JPEG is not lossless"));
            }
            0xC4 => {
                let mut b = body;
                while !b.is_empty() {
                    let tc_th = b[0];
                    let counts: &[u8; 16] = b
                        .get(1..17)
                        .and_then(|c| c.try_into().ok())
                        .ok_or(Why::Damaged("Huffman table cut short"))?;
                    let n: usize = counts.iter().map(|&c| usize::from(c)).sum();
                    let symbols = b
                        .get(17..17 + n)
                        .ok_or(Why::Damaged("Huffman table cut short"))?;
                    // Lossless symbols are the sizes of differences, 0 to 16.
                    if tc_th >> 4 != 0 || (tc_th & 15) > 3 || symbols.iter().any(|&s| s > 16) {
                        return Err(Why::Damaged("bad Huffman table"));
                    }
                    tables[usize::from(tc_th & 15)] = Some(Huff::new(counts, symbols)?);
                    b = &b[17 + n..];
                }
            }
            0xDD => {
                restart = body
                    .get(..2)
                    .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
                    .ok_or(Why::Damaged("restart interval cut short"))?;
            }
            0xDA => {
                let (width, height, comps, precision) =
                    frame.ok_or(Why::Damaged("scan before the frame"))?;
                let ns = usize::from(*body.first().ok_or(Why::Damaged("scan header cut short"))?);
                if ns != comps {
                    return Err(Why::Unsupported("lossless JPEG in several scans"));
                }
                let sel = body
                    .get(1..1 + 2 * ns)
                    .ok_or(Why::Damaged("scan header cut short"))?;
                // The predictor, the end of spectral selection (unused) and
                // the point transform.
                let tail = body
                    .get(1 + 2 * ns..4 + 2 * ns)
                    .ok_or(Why::Damaged("scan header cut short"))?;
                let table_of: Vec<usize> =
                    sel.chunks(2).map(|c| usize::from(c[1] >> 4) & 3).collect();
                if table_of.iter().any(|&t| tables[t].is_none()) {
                    return Err(Why::Damaged("scan uses a missing Huffman table"));
                }
                let predictor = tail[0];
                if !(1..=7).contains(&predictor) {
                    return Err(Why::Unsupported("lossless JPEG predictor"));
                }
                let point = u32::from(tail[2] & 15);
                if point >= u32::from(precision) {
                    return Err(Why::Damaged("point transform too large"));
                }
                if restart != 0 && !restart.is_multiple_of(width) {
                    return Err(Why::Unsupported("restart interval inside a row"));
                }
                return Ok(Header {
                    width,
                    height,
                    comps,
                    precision,
                    predictor,
                    point,
                    restart,
                    tables,
                    table_of,
                    data_at: end,
                });
            }
            _ => {}
        }
        p = end;
    }
}

/// Decodes the lossless JPEG stream `data`, into at most `max_samples` samples.
#[doc(hidden)]
pub fn decode(data: &[u8], max_samples: usize) -> Result<Frame, Why> {
    let h = parse(data)?;
    let samples = h
        .width
        .checked_mul(h.height)
        .and_then(|n| n.checked_mul(h.comps))
        .filter(|&n| n <= max_samples)
        .ok_or(Why::TooLarge)?;
    // A sample takes a bit at least.
    if samples / 8 > data.len() - h.data_at {
        return Err(Why::Damaged("lossless JPEG larger than its data"));
    }
    let mut out = vec![0u16; samples];
    let stride = h.width * h.comps;
    let init = 1i32 << (h.precision - h.point as u8 - 1);
    let mut bits = Bits::new(data, h.data_at);
    let mut first_row = 0usize;
    let mut huffs = Vec::with_capacity(h.comps);
    for &t in &h.table_of {
        huffs.push(h.tables[t].as_ref().ok_or(Why::Damaged("table"))?);
    }
    for y in 0..h.height {
        if h.restart != 0 && y > 0 && (y * h.width).is_multiple_of(h.restart) {
            bits.restart()?;
            first_row = y;
        }
        let row = y * stride;
        for x in 0..h.width {
            for (c, huff) in huffs.iter().enumerate() {
                let at = row + x * h.comps + c;
                let pred = if y == first_row {
                    if x == 0 {
                        init
                    } else {
                        i32::from(out[at - h.comps])
                    }
                } else if x == 0 {
                    i32::from(out[at - stride])
                } else {
                    let ra = i32::from(out[at - h.comps]);
                    let rb = i32::from(out[at - stride]);
                    let rc = i32::from(out[at - stride - h.comps]);
                    match h.predictor {
                        1 => ra,
                        2 => rb,
                        3 => rc,
                        4 => ra + rb - rc,
                        5 => ra + ((rb - rc) >> 1),
                        6 => rb + ((ra - rc) >> 1),
                        _ => (ra + rb) >> 1,
                    }
                };
                bits.fill();
                let s = bits.category(huff)?;
                let diff = match s {
                    0 => 0,
                    16 => 32768,
                    _ => {
                        let v = bits.peek(s) as i32;
                        bits.take(s);
                        if v < 1 << (s - 1) {
                            v - ((1 << s) - 1)
                        } else {
                            v
                        }
                    }
                };
                out[at] = (pred + diff) as u16;
            }
        }
        if bits.overrun() {
            return Err(Why::Damaged("lossless JPEG data cut short"));
        }
    }
    if h.point > 0 {
        for v in &mut out {
            *v <<= h.point;
        }
    }
    Ok(Frame {
        width: h.width,
        height: h.height,
        comps: h.comps,
        samples: out,
    })
}
