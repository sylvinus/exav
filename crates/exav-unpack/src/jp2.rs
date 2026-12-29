//! What the headers of a JPEG 2000 picture ask of a decoder.
//!
//! hayro-jpeg2000 builds the tiles, precincts and code blocks the headers
//! describe before it reads a packet, and counts none of them: a file of a
//! hundred bytes can ask for gigabytes. The markers are followed here as that
//! decoder follows them, lenient where it is.

use core::iter;
use std::borrow::Cow;

/// The most tiles a codestream can name: a tile-part does it with 16 bits
/// (ISO 15444-1, A.4.2).
const MAX_TILES: u64 = 65_535;

/// The bytes hayro-jpeg2000 0.6 holds for a code block with the nodes of its
/// two tag trees, for each layer of it, and for a precinct.
const BLOCK_BYTES: u64 = 184;
const LAYER_BYTES: u64 = 24;
const PRECINCT_BYTES: u64 = 100;
/// The bytes it holds for each component of each tile, its quantization steps
/// aside.
const TILE_COMPONENT_BYTES: u64 = 270;

const SOC_SIZ: &[u8] = &[0xFF, 0x4F, 0xFF, 0x51];
const COD: u8 = 0x52;
const COC: u8 = 0x53;
const QCD: u8 = 0x5C;
const QCC: u8 = 0x5D;
const RGN: u8 = 0x5E;
const SOT: u8 = 0x90;
const SOD: u8 = 0x93;
const EOC: u8 = 0xD9;

/// What the headers of a picture say. A header that cannot be read says
/// nothing, and is left to the decoder.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Headers {
    /// More tiles than a file can hold.
    pub too_many_tiles: bool,
    /// The components stored, whatever a palette makes of them.
    pub components: u16,
    /// About the bytes a decoder holds besides the samples.
    pub structure_bytes: u64,
    /// A tile has no data, or less than its header says.
    pub cut: bool,
    /// The points of the image and of its largest tile, on the reference grid.
    pub image_pixels: u64,
    pub tile_pixels: u64,
    /// The file has a palette mapping or channel definitions, for which the
    /// decoder copies its samples.
    pub copied: bool,
}

/// Bytes a sample hayro-jpeg2000 0.6 decodes takes: an `f32` and the byte it
/// gives, or two `f32` where it copies them.
const SAMPLE_BYTES: u64 = 5;
const COPIED_SAMPLE_BYTES: u64 = 8;
/// Bytes it works in for each pixel of the tile it decodes, one component at a
/// time: the coefficients and the wavelet's two buffers.
const TILE_PIXEL_BYTES: u64 = 9;

impl Headers {
    /// About the most bytes hayro-jpeg2000 holds to decode `pixels` pixels (the
    /// size it gives, reduced or not) of `channels` samples each, as measured.
    pub fn decoder_bytes(&self, pixels: u64, channels: u64) -> u64 {
        let tile = match self.image_pixels {
            0 => pixels,
            all => (u128::from(self.tile_pixels) * u128::from(pixels))
                .div_ceil(u128::from(all))
                .min(u128::from(pixels)) as u64,
        };
        let sample = if self.copied {
            COPIED_SAMPLE_BYTES
        } else {
            SAMPLE_BYTES
        };
        pixels
            .saturating_mul(channels.max(self.components.into()))
            .saturating_mul(sample)
            .saturating_add(tile.saturating_mul(TILE_PIXEL_BYTES))
            .saturating_add(self.structure_bytes)
    }
}

/// Reads the headers of `data`, a codestream or a JP2 file. Of the codestreams
/// of a file, the worst counts.
pub fn headers(data: &[u8]) -> Headers {
    let copied = !data.starts_with(SOC_SIZ)
        && boxes(data)
            .filter(|(kind, _)| *kind == b"jp2h")
            .flat_map(|(_, body)| boxes(body))
            .any(|(kind, _)| kind == b"cdef" || kind == b"cmap");
    codestreams(data)
        .map(|cs| read(cs).unwrap_or_default())
        .fold(
            Headers {
                copied,
                ..Headers::default()
            },
            |a, b| Headers {
                too_many_tiles: a.too_many_tiles || b.too_many_tiles,
                components: a.components.max(b.components),
                structure_bytes: a.structure_bytes.max(b.structure_bytes),
                cut: a.cut || b.cut,
                image_pixels: a.image_pixels.max(b.image_pixels),
                tile_pixels: a.tile_pixels.max(b.tile_pixels),
                copied: a.copied,
            },
        )
}

/// `data` with an e-sYCC colour box (enumerated 24) saying sYCC (18), which
/// hayro-jpeg2000 converts and 24 it refuses. The two have one transform to
/// within a rounding step; e-sYCC's values past sRGB are clipped by either.
pub fn esycc_as_sycc(data: &[u8]) -> Cow<'_, [u8]> {
    const ESYCC: &[u8] = &[0, 0, 0, 24];
    let at = boxes(data)
        .filter(|(kind, _)| *kind == b"jp2h")
        .flat_map(|(_, body)| boxes(body))
        // The decoder takes the first colour box.
        .find(|(kind, _)| *kind == b"colr")
        .filter(|(_, body)| body.first() == Some(&1) && body.get(3..7) == Some(ESYCC))
        .map(|(_, body)| body.as_ptr().addr() - data.as_ptr().addr() + 6);
    let Some(at) = at else {
        return Cow::Borrowed(data);
    };
    let mut owned = data.to_vec();
    if let Some(value) = owned.get_mut(at) {
        *value = 18;
    }
    Cow::Owned(owned)
}

/// The data itself, or the `jp2c` boxes of a JP2 file.
fn codestreams(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    let bare = data.starts_with(SOC_SIZ).then_some(data);
    let rest: &[u8] = if bare.is_some() { &[] } else { data };
    bare.into_iter().chain(
        boxes(rest)
            .filter(|(kind, _)| *kind == b"jp2c")
            .map(|(_, body)| body),
    )
}

/// The kind and body of each box of `data`.
fn boxes(data: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    let mut rest = data;
    iter::from_fn(move || {
        let mut c = Cursor(rest);
        let len = c.uint(4)?;
        let kind = c.take(4)?;
        let body = match len {
            0 => c.rest(),
            1 => {
                let len = c.uint(8)?.checked_sub(16)?;
                c.up_to(len)
            }
            n => c.up_to(n.checked_sub(8)?),
        };
        rest = c.0;
        Some((kind, body))
    })
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }

    /// The next `n` bytes, or what there is.
    fn up_to(&mut self, n: u64) -> &'a [u8] {
        let n = usize::try_from(n).unwrap_or(usize::MAX).min(self.0.len());
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        head
    }

    fn rest(&mut self) -> &'a [u8] {
        core::mem::take(&mut self.0)
    }

    /// A big-endian number of `n` bytes.
    fn uint(&mut self, n: usize) -> Option<u64> {
        let bytes = self.take(n)?;
        Some(bytes.iter().fold(0, |v, &b| v << 8 | u64::from(b)))
    }

    fn marker(&mut self) -> Option<u8> {
        match self.take(2)? {
            [0xFF, code] => Some(*code),
            _ => None,
        }
    }
}

/// How the samples of a component are cut into blocks.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Style<'a> {
    levels: u8,
    /// The exponents of the size of a code block.
    block: (u8, u8),
    /// A byte a resolution, or none for precincts of the largest size.
    precincts: &'a [u8],
}

impl<'a> Style<'a> {
    fn read(c: &mut Cursor<'a>, flags: u64) -> Option<Self> {
        let &[levels, w, h, _style, _transform] = c.take(5)? else {
            return None;
        };
        if levels > 32 || w > 8 || h > 8 {
            return None;
        }
        let precincts = if flags & 1 != 0 {
            c.take(usize::from(levels) + 1)?
        } else {
            &[]
        };
        Some(Self {
            levels,
            block: (w + 2, h + 2),
            precincts,
        })
    }

    /// The bytes held for a tile of `width` by `height` samples.
    fn bytes(&self, width: u64, height: u64, layers: u64) -> u64 {
        let block_bytes = BLOCK_BYTES + layers * LAYER_BYTES;
        let halved = |n: u64, times: u8| n.div_ceil(1 << times);
        let mut total = 0u64;
        for r in 0..=self.levels {
            let size = self.precincts.get(usize::from(r)).copied();
            let (px, py) = size.map_or((15, 15), |b| (b & 15, b >> 4));
            // Past the first resolution there are three bands of half the
            // size, and a precinct is halved with them.
            let (bands, half) = if r == 0 { (1, 0) } else { (3, 1) };
            let (w, h) = (
                halved(width, self.levels - r),
                halved(height, self.levels - r),
            );
            let precincts = halved(w, px).saturating_mul(halved(h, py));
            let across = halved(w, half + self.block.0.min(px.saturating_sub(half)));
            let down = halved(h, half + self.block.1.min(py.saturating_sub(half)));
            let blocks = across.saturating_mul(down);
            total = total
                .saturating_add(blocks.saturating_mul(bands * block_bytes))
                .saturating_add(precincts.saturating_mul(bands * PRECINCT_BYTES));
        }
        total
    }
}

/// A marker segment that counts here.
enum Segment<'a> {
    /// The layers and the style of the components.
    Cod(u64, Style<'a>),
    /// A component and its style.
    Coc(usize, Style<'a>),
    /// The length of the quantization steps, of one component or of all.
    Steps(Option<usize>, u64),
    Other,
}

impl<'a> Segment<'a> {
    /// Reads what follows the marker `code`. hayro-jpeg2000 goes by the length
    /// of a segment only where this does.
    fn read(c: &mut Cursor<'a>, code: u8, components: usize) -> Option<Self> {
        let index = if components < 257 { 1 } else { 2 };
        // These have no body.
        if matches!(code, 0x30..=0x3F) {
            return Some(Self::Other);
        }
        let len = c.uint(2)?;
        Some(match code {
            COD => {
                let flags = c.uint(1)?;
                c.take(1)?;
                let layers = c.uint(2)?;
                c.take(1)?;
                Self::Cod(layers, Style::read(c, flags)?)
            }
            COC => {
                let component = c.uint(index)? as usize;
                let flags = c.uint(1)?;
                Self::Coc(component, Style::read(c, flags)?)
            }
            QCD | QCC => {
                let mut rest = len.checked_sub(3)?;
                let mut component = None;
                if code == QCC {
                    component = Some(c.uint(index)? as usize);
                    rest = rest.checked_sub(index as u64)?;
                }
                let steps = match c.uint(1)? & 0x1F {
                    0 => rest,
                    1 => 2,
                    2 => rest & !1,
                    _ => return None,
                };
                c.take(steps as usize)?;
                Self::Steps(component, steps)
            }
            RGN => {
                c.take(index + 2)?;
                Self::Other
            }
            _ => {
                c.take(usize::try_from(len.checked_sub(2)?).ok()?)?;
                Self::Other
            }
        })
    }
}

fn read(codestream: &[u8]) -> Option<Headers> {
    let mut c = Cursor(codestream.strip_prefix(SOC_SIZ)?);
    // Lsiz and Rsiz.
    c.take(4)?;
    let mut sizes = [0; 8];
    for size in &mut sizes {
        *size = c.uint(4)?;
    }
    let [x, y, x0, y0, tile_w, tile_h, tile_x0, tile_y0] = sizes;
    if tile_w == 0 || tile_h == 0 {
        return None;
    }
    let across = x.saturating_sub(tile_x0).div_ceil(tile_w);
    let down = y.saturating_sub(tile_y0).div_ceil(tile_h);
    let tiles = across.saturating_mul(down);
    if tiles > MAX_TILES {
        return Some(Headers {
            too_many_tiles: true,
            ..Headers::default()
        });
    }
    let count = c.uint(2)? as usize;
    // The precision and the two subsamplings of each component.
    let components = c.take(count * 3)?.as_chunks::<3>().0;
    let tile = (
        tile_w.min(x.saturating_sub(x0)),
        tile_h.min(y.saturating_sub(y0)),
    );
    let sampled = |dx: u8, dy: u8| {
        (
            tile.0.div_ceil(u64::from(dx.max(1))),
            tile.1.div_ceil(u64::from(dy.max(1))),
        )
    };

    let mut main = None;
    let mut own = vec![None; count];
    let (mut steps, mut own_steps) = (0, 0u64);
    loop {
        let code = c.marker()?;
        if code == SOT {
            break;
        }
        match Segment::read(&mut c, code, count)? {
            Segment::Cod(layers, style) => main = Some((layers, style)),
            Segment::Coc(component, style) => *own.get_mut(component)? = Some(style),
            Segment::Steps(None, len) => steps = len,
            Segment::Steps(Some(_), len) => own_steps = own_steps.saturating_add(len),
            Segment::Other => {}
        }
    }
    let (mut layers, main) = main?;
    let structures = components
        .iter()
        .zip(&own)
        .fold(0u64, |sum, (&[_, dx, dy], own)| {
            let (w, h) = sampled(dx, dy);
            sum.saturating_add(own.unwrap_or(main).bytes(w, h, layers))
        });

    // A step takes four bytes, coded in one or two.
    let of_components = (TILE_COMPONENT_BYTES + 4 * steps)
        .saturating_mul(count as u64)
        .saturating_add(4 * own_steps);
    let mut held = tiles.saturating_mul(of_components);

    // The header of a tile-part can change the styles of its tile. Such a style
    // is counted as that of every component, at the finest sampling.
    let finest = |at: usize| components.iter().map(|c| c[at]).min().unwrap_or(1);
    let (w, h) = sampled(finest(1), finest(2));
    let mut last = None;
    let mut worst = structures;
    let mut seen = vec![false; tiles as usize];
    let mut cut = false;
    loop {
        // Lsot, then the tile, the length of the part and its number.
        let Some(&[_, _, t0, t1, l0, l1, l2, l3, _, _]) = c.take(10) else {
            cut = true;
            break;
        };
        let part = match u32::from_be_bytes([l0, l1, l2, l3]) as usize {
            // To the end, which is for the last part only: a part after it
            // is not read. Packets hold no byte pair that looks like its
            // marker.
            0 => {
                cut |= c.0.windows(4).any(|w| w == [0xFF, SOT, 0, 10]);
                c.0.len()
            }
            // From the marker on.
            n => match n.checked_sub(12) {
                Some(n) => n,
                None => break,
            },
        };
        cut |= part > c.0.len();
        let start = c.0.len();
        let mut has_data = false;
        while start - c.0.len() < part {
            let mut next = Cursor(c.0);
            let Some(code) = next.marker() else {
                break;
            };
            if code == EOC {
                has_data = true;
                break;
            }
            c = next;
            if code == SOD {
                has_data = true;
                break;
            }
            let Some(segment) = Segment::read(&mut c, code, count) else {
                break;
            };
            let style = match segment {
                Segment::Cod(n, style) => {
                    layers = layers.max(n);
                    style
                }
                Segment::Coc(_, style) => style,
                Segment::Steps(of, len) => {
                    let of = if of.is_some() { 1 } else { count as u64 };
                    held = held.saturating_add((4 * len).saturating_mul(of));
                    continue;
                }
                Segment::Other => continue,
            };
            if last != Some((layers, style)) {
                last = Some((layers, style));
                worst = worst.max(style.bytes(w, h, layers).saturating_mul(count as u64));
            }
        }
        if has_data {
            c.up_to((part as u64).saturating_sub((start - c.0.len()) as u64));
            if let Some(seen) = seen.get_mut(usize::from(u16::from_be_bytes([t0, t1]))) {
                *seen = true;
            }
        }
        let mut next = Cursor(c.0);
        if next.marker() != Some(SOT) {
            break;
        }
        c = next;
    }
    Some(Headers {
        too_many_tiles: false,
        components: count as u16,
        structure_bytes: held.saturating_add(worst),
        cut: cut || seen.contains(&false),
        image_pixels: x.saturating_sub(x0).saturating_mul(y.saturating_sub(y0)),
        tile_pixels: tile.0.saturating_mul(tile.1),
        copied: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SOC and a SIZ segment of `count` 8-bit components.
    fn siz(x: u32, y: u32, tile: (u32, u32), count: u16) -> Vec<u8> {
        let mut v = SOC_SIZ.to_vec();
        v.extend((38 + 3 * count).to_be_bytes());
        v.extend([0, 0]);
        for n in [x, y, 0, 0, tile.0, tile.1, 0, 0] {
            v.extend(n.to_be_bytes());
        }
        v.extend(count.to_be_bytes());
        v.extend([7, 1, 1].repeat(usize::from(count)));
        v
    }

    /// COD: `layers`, blocks of 4 << `block` samples a side, and precincts.
    fn cod(layers: u16, block: u8, precincts: &[u8]) -> Vec<u8> {
        let levels = precincts.len().saturating_sub(1) as u8;
        let mut v = vec![0xFF, COD, 0, 12 + precincts.len() as u8];
        v.extend([u8::from(!precincts.is_empty()), 0]);
        v.extend(layers.to_be_bytes());
        v.extend([0, levels, block, block, 0, 1]);
        v.extend(precincts);
        v
    }

    /// QCD, then a tile-part for each tile, with `header` in it.
    fn parts(tiles: u16, header: &[u8]) -> Vec<u8> {
        let mut v = vec![0xFF, QCD, 0, 4, 0x40, 0x40];
        for tile in 0..tiles {
            v.extend([0xFF, SOT, 0, 10]);
            v.extend(tile.to_be_bytes());
            v.extend((18 + header.len() as u32).to_be_bytes());
            v.extend([0, 1]);
            v.extend(header);
            v.extend([0xFF, SOD, 0, 0, 0, 0]);
        }
        v.extend([0xFF, EOC]);
        v
    }

    fn picture(side: u32, count: u16, cod: &[u8], header: &[u8]) -> Vec<u8> {
        [
            &siz(side, side, (side, side), count)[..],
            cod,
            &parts(1, header),
        ]
        .concat()
    }

    /// The figures are about those measured of hayro-jpeg2000 0.6 on pictures
    /// of 6 million pixels.
    #[test]
    fn what_decoding_takes_counts_the_tile_and_the_copies() {
        let of = |data: &[u8], pixels, channels| {
            let headers = headers(data);
            headers.decoder_bytes(pixels, channels) - headers.structure_bytes
        };
        let file = |side, tile, count| {
            [
                &siz(side, side, (tile, tile), count)[..],
                &cod(1, 4, &[]),
                &parts(1, &[]),
            ]
            .concat()
        };
        let pixels = 2048 * 2048;
        assert_eq!(of(&file(2048, 2048, 1), pixels, 1), pixels * 14);
        assert_eq!(
            of(&file(2048, 1024, 3), pixels, 3),
            pixels * 15 + pixels / 4 * 9
        );
        // Reduced to half: a quarter of the pixels, of the tile too.
        assert_eq!(
            of(&file(2048, 1024, 1), pixels / 4, 1),
            pixels / 4 * 5 + pixels / 16 * 9
        );
        let magic = b"\0\0\0\x0cjP  \r\n\x87\n".to_vec();
        let boxed = |kind: &[u8], body: &[u8]| {
            let mut b = (8 + body.len() as u32).to_be_bytes().to_vec();
            b.extend(kind);
            b.extend(body);
            b
        };
        let defined = boxed(b"jp2h", &boxed(b"cdef", &[0; 2]));
        let jp2 = [magic, defined, boxed(b"jp2c", &file(2048, 2048, 1))].concat();
        assert_eq!(of(&jp2, pixels, 1), pixels * 17);
    }

    #[test]
    fn the_tiles_of_the_grid_are_counted() {
        let over = |x, y, tile| headers(&siz(x, y, tile, 1)).too_many_tiles;
        assert!(!over(4080, 4080, (16, 16)));
        // 256 x 256 tiles is one more than 16 bits name.
        assert!(over(4096, 4096, (16, 16)));
        assert!(over(u32::MAX, u32::MAX, (1, 1)));
        assert!(!over(u32::MAX, 1, (u32::MAX, 1)));
    }

    #[test]
    fn a_header_that_cannot_be_read_says_nothing() {
        for data in [
            &b""[..],
            &[0xFF, 0x4F, 0xFF, 0x51, 0, 41],
            &siz(100, 100, (0, 0), 1),
            &siz(100, 100, (100, 100), 1),
        ] {
            assert_eq!(headers(data), Headers::default());
        }
    }

    #[test]
    fn every_codestream_of_a_file_is_judged() {
        let boxed = |cs: &[u8]| {
            let mut b = (8 + cs.len() as u32).to_be_bytes().to_vec();
            b.extend(b"jp2c");
            b.extend(cs);
            b
        };
        let small = picture(8, 1, &cod(1, 4, &[]), &[]);
        let bad = siz(u32::MAX, u32::MAX, (1, 1), 1);
        let magic = b"\0\0\0\x0cjP  \r\n\x87\n".to_vec();
        let file = [&magic[..], &boxed(&small), &boxed(&bad)].concat();
        assert!(headers(&file).too_many_tiles);
        assert!(!headers(&file[..magic.len() + 8 + small.len()]).too_many_tiles);
    }

    #[test]
    fn what_a_decoder_builds_is_counted() {
        let of = |data: &[u8]| headers(data).structure_bytes;
        let plain = of(&picture(3000, 1, &cod(1, 4, &[]), &[]));
        assert!(plain < 1 << 20, "{plain}");
        // Blocks of 4 by 4 in 32 layers: 562,500 of them, measured at 510 MB
        // in the decoder.
        let blocks = of(&picture(3000, 1, &cod(32, 0, &[]), &[]));
        assert!((400 << 20..700 << 20).contains(&blocks), "{blocks}");
        // The same said by the tile.
        let cod_1 = cod(1, 4, &[]);
        let tile = of(&picture(3000, 1, &cod_1, &cod(32, 0, &[])));
        assert!((400 << 20..700 << 20).contains(&tile), "{tile}");
        // Precincts of 2 by 2, measured at 1.45 GB.
        let precincts = of(&picture(3000, 1, &cod(1, 4, &[0x11, 0x11]), &[]));
        assert!((1 << 30..3 << 30).contains(&precincts), "{precincts}");
        // 65,025 tiles of 200 components, measured at 2.7 GB.
        let tiles = [
            &siz(1020, 1020, (4, 4), 200)[..],
            &cod(1, 4, &[]),
            &parts(1, &[]),
        ];
        assert!(of(&tiles.concat()) > 2 << 30);
        // A real page: 600 dpi, three components, blocks of 64 by 64.
        let page = of(&picture(7016, 3, &cod(1, 4, &[0xFF; 6]), &[]));
        assert!(page < 20 << 20, "{page}");
    }

    #[test]
    fn a_tile_without_all_its_data_is_a_cut() {
        let whole = picture(64, 1, &cod(1, 4, &[]), &[]);
        assert!(!headers(&whole).cut);
        // Without the end marker nothing is missing.
        assert!(!headers(&whole[..whole.len() - 2]).cut);
        assert!(headers(&whole[..whole.len() - 3]).cut);
        let tiles = |parts: &[u8]| {
            let head = siz(64, 64, (32, 32), 1);
            headers(&[&head[..], &cod(1, 4, &[]), parts].concat()).cut
        };
        assert!(!tiles(&parts(4, &[])));
        assert!(tiles(&parts(3, &[])));
        // A length of 0 runs to the end: the part after it is not read.
        let part = |len: u32, number: u8| {
            let mut v = vec![0xFF, SOT, 0, 10, 0, 0];
            v.extend(len.to_be_bytes());
            v.extend([number, 2, 0xFF, SOD, 0, 0]);
            v
        };
        let of = |parts: &[u8]| {
            headers(&[&siz(64, 64, (64, 64), 1)[..], &cod(1, 4, &[]), parts].concat()).cut
        };
        assert!(!of(&[&part(0, 0)[..], &[0xFF, EOC]].concat()));
        assert!(of(&[part(0, 0), part(16, 1), vec![0xFF, EOC]].concat()));
    }
}
