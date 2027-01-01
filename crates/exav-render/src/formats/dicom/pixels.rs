//! The pixels: how they are laid out, the frames of the native and the
//! encapsulated forms, and their mapping to the screen (PS3.3 C.11, PS3.5 8).

use std::borrow::Cow;

use exav_unpack::jpeg::{ColorSpace, Decoder, Rounding};
use hayro_jpeg2000::{DecodeSettings, DecoderContext, Image};

use super::parse::{Element, PIXEL_DATA, Set};
use super::{Dicom, Why, part10, syntax_name};
use crate::formats::ljpeg;

const RLE: &str = "1.2.840.10008.1.2.5";

/// A decoded frame. `cut`: its compressed data ends early, and a part of the
/// picture is not what was recorded.
pub enum Frame {
    /// One value a pixel, as stored (before the rescale).
    Gray {
        width: u32,
        height: u32,
        values: Vec<i32>,
        cut: bool,
    },
    /// [`Frame::Gray`] of values that `i32` does not hold: 32-bit and floating
    /// point pixels.
    Real {
        width: u32,
        height: u32,
        values: Vec<f64>,
        cut: bool,
    },
    /// Three bytes a pixel.
    Color {
        width: u32,
        height: u32,
        rgb: Vec<u8>,
        cut: bool,
    },
}

/// A frame as the screen shows it.
pub struct Rendered {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
    /// The `(center, width)` applied; `None` for colour.
    pub window: Option<(f64, f64)>,
    /// As in [`Frame`].
    pub cut: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Photometric {
    Monochrome1,
    Monochrome2,
    Palette,
    Rgb,
    Ybr,
}

pub(super) struct Layout {
    rows: usize,
    cols: usize,
    samples: usize,
    photometric: Photometric,
    /// The name the file gives, for the page.
    named: String,
    planar: bool,
    subsampled: bool,
    bits_allocated: u32,
    bits_stored: u32,
    signed: bool,
    /// `Float Pixel Data` or `Double Float Pixel Data`.
    float: bool,
    pub frames: usize,
    /// The file declares more frames than it holds.
    declared: usize,
    pub overlays: bool,
}

fn word(data: &Dicom, b: [u8; 2]) -> u16 {
    if data.enc.big {
        u16::from_be_bytes(b)
    } else {
        u16::from_le_bytes(b)
    }
}

/// The `US` or `SS` values of `tag`.
fn words(d: &Dicom, set: &Set, tag: u32) -> Vec<u16> {
    set.get(tag).map_or_else(Vec::new, |e| {
        d.bytes(e)
            .as_chunks::<2>()
            .0
            .iter()
            .take(4)
            .map(|&b| word(d, b))
            .collect()
    })
}

fn us(d: &Dicom, set: &Set, tag: u32) -> Option<u16> {
    words(d, set, tag).first().copied()
}

/// The numbers of a `DS` or `IS` value, those that are finite.
fn decimals(d: &Dicom, set: &Set, tag: u32) -> Vec<f64> {
    set.get(tag).map_or_else(Vec::new, |e| {
        String::from_utf8_lossy(d.bytes(e))
            .split('\\')
            .take(64)
            .filter_map(|v| v.trim_matches([' ', '\0']).parse::<f64>().ok())
            .filter(|v| v.is_finite())
            .collect()
    })
}

fn text(d: &Dicom, set: &Set, tag: u32) -> String {
    set.get(tag)
        .map(|e| d.decode_text(d.bytes(e)).trim().to_string())
        .unwrap_or_default()
}

/// The set that holds the values of the functional group `group` for frame
/// `index`: the frame's own, else the shared one, else the data set itself.
fn group(d: &Dicom, index: usize, group: u32) -> &Set {
    d.set
        .get(0x5200_9230)
        .and_then(|s| s.items.get(index))
        .and_then(|i| i.item(group))
        .or_else(|| d.set.item(0x5200_9229).and_then(|i| i.item(group)))
        .unwrap_or(&d.set)
}

pub(super) fn describe(d: &Dicom) -> Result<Layout, Why> {
    let set = &d.set;
    let (pixels, float_bits) = pixel_element(set).ok_or(Why::NoPicture)?;
    let float = float_bits != 0;
    let number = |tag, default| us(d, set, tag).map_or(default, u32::from);
    let rows = number(0x0028_0010, 0) as usize;
    let cols = number(0x0028_0011, 0) as usize;
    let samples = number(0x0028_0002, 1) as usize;
    let bits_allocated = if float {
        float_bits
    } else {
        number(0x0028_0100, 0)
    };
    // Floating point pixels have no stored bits or representation.
    let (bits_stored, signed) = if float {
        (bits_allocated, true)
    } else {
        (
            number(0x0028_0101, bits_allocated),
            number(0x0028_0103, 0) == 1,
        )
    };
    let high_bit = if float {
        bits_stored - 1
    } else {
        number(0x0028_0102, bits_stored.saturating_sub(1))
    };
    let planar = number(0x0028_0006, 0) == 1;
    let named = text(d, set, 0x0028_0004);
    if rows == 0 || cols == 0 {
        return Err(Why::Damaged("no size for the picture"));
    }
    let photometric = match named.as_str() {
        "MONOCHROME1" => Photometric::Monochrome1,
        "MONOCHROME2" => Photometric::Monochrome2,
        "PALETTE COLOR" => Photometric::Palette,
        "RGB" => Photometric::Rgb,
        "YBR_FULL" | "YBR_FULL_422" | "YBR_RCT" | "YBR_ICT" => Photometric::Ybr,
        _ => {
            return Err(Why::Layout(format!(
                "photometric interpretation \"{named}\""
            )));
        }
    };
    let colour = matches!(photometric, Photometric::Rgb | Photometric::Ybr);
    if samples != if colour { 3 } else { 1 } {
        return Err(Why::Layout(format!(
            "{samples} samples per pixel as {named}"
        )));
    }
    let held_bits = match photometric {
        _ if float => matches!(photometric, Photometric::Monochrome2),
        Photometric::Palette => matches!(bits_allocated, 8 | 16),
        Photometric::Rgb | Photometric::Ybr => matches!(bits_allocated, 8 | 16 | 32),
        _ => matches!(bits_allocated, 1 | 8 | 16 | 32),
    };
    if !held_bits {
        return Err(Why::Layout(format!("{bits_allocated} bits per sample")));
    }
    if bits_stored == 0
        || bits_stored > bits_allocated
        || high_bit != bits_stored - 1
        || (colour && (bits_stored < 8 || signed))
    {
        return Err(Why::Layout(format!(
            "{bits_stored} bits stored with high bit {high_bit}"
        )));
    }
    let declared = decimals(d, set, 0x0028_0008)
        .first()
        .map_or(1, |&n| n.max(1.0) as usize);
    let encapsulated = !pixels.fragments.is_empty();
    let subsampled = !encapsulated && named == "YBR_FULL_422";
    if encapsulated && float {
        return Err(Why::Layout(
            "floating point pixels in compressed form".into(),
        ));
    }
    if subsampled && (planar || !cols.is_multiple_of(2)) {
        return Err(Why::Layout("subsampled colour in this arrangement".into()));
    }
    let mut p = Layout {
        rows,
        cols,
        samples,
        photometric,
        named,
        planar,
        subsampled,
        bits_allocated,
        bits_stored,
        signed,
        float,
        frames: declared,
        declared,
        overlays: set
            .elements
            .iter()
            .any(|e| e.tag >> 24 == 0x60 && e.tag & 0xFFFF == 0x3000),
    };
    // No more frames than the file has the bytes or the fragments for.
    let held = if encapsulated {
        pixels.fragments.len().saturating_sub(1)
    } else {
        (pixels.len as u64 * 8 / p.native_bits().unwrap_or(u64::MAX).max(1)) as usize
    };
    p.frames = declared.min(held.max(1));
    Ok(p)
}

/// The element that holds the picture, and for the floating point ones the
/// bits of a value (0 for `Pixel Data`).
fn pixel_element(set: &Set) -> Option<(&Element, u32)> {
    [(PIXEL_DATA, 0), (0x7FE0_0008, 32), (0x7FE0_0009, 64)]
        .into_iter()
        .find_map(|(tag, bits)| Some((set.get(tag)?, bits)))
}

impl Layout {
    /// The bits of one frame in the native form. Frames of 1-bit pixels
    /// follow each other with no padding to a byte.
    fn native_bits(&self) -> Option<u64> {
        let pixels = (self.rows as u64).checked_mul(self.cols as u64)?;
        if self.subsampled {
            return pixels.checked_mul(16);
        }
        pixels
            .checked_mul(self.samples as u64)?
            .checked_mul(u64::from(self.bits_allocated))
    }

    /// Height of a pixel over its width, from the spacing or the aspect ratio.
    fn aspect(&self, d: &Dicom) -> f64 {
        let measures = group(d, 0, 0x0028_9110);
        let ratio = [0x0028_0030, 0x0018_1164, 0x0028_0034]
            .iter()
            .find_map(|&tag| {
                let set = if tag == 0x0028_0030 { measures } else { &d.set };
                match decimals(d, set, tag)[..] {
                    [row, col] if row > 0.0 && col > 0.0 => Some(row / col),
                    _ => None,
                }
            })
            .unwrap_or(1.0);
        ratio.clamp(0.1, 10.0)
    }

    pub(super) fn json(&self, d: &Dicom, out: &mut String) {
        use crate::formats::json_string::string;
        let colour = !matches!(
            self.photometric,
            Photometric::Monochrome1 | Photometric::Monochrome2
        );
        out.push_str(&format!(
            "{{\"frames\":{},\"declared\":{},\"rows\":{},\"cols\":{},\"aspect\":{},\"color\":{colour},\"bits\":{},\"signed\":{},\"photometric\":",
            self.frames,
            self.declared,
            self.rows,
            self.cols,
            self.aspect(d),
            self.bits_stored,
            self.signed,
        ));
        string(out, &self.named);
        out.push('}');
    }

    pub(super) fn decode(&self, d: &Dicom, index: usize) -> Result<Frame, Why> {
        if index >= self.frames {
            return Err(Why::Damaged("there is no such frame"));
        }
        // What the decoders hold for a sample, at most.
        let needed = (self.rows as u64)
            .saturating_mul(self.cols as u64)
            .saturating_mul(self.samples as u64)
            .saturating_mul(8);
        if d.limits.max_frame_bytes != 0 && needed > d.limits.max_frame_bytes {
            return Err(Why::TooLarge);
        }
        let (pixels, _) = pixel_element(&d.set).ok_or(Why::NoPicture)?;
        let samples = if pixels.fragments.is_empty() {
            self.native(d, pixels, index)?
        } else {
            self.encapsulated(d, pixels, index)?
        };
        let (width, height) = (self.cols as u32, self.rows as u32);
        let cut = samples.cut;
        Ok(match self.photometric {
            Photometric::Monochrome1 | Photometric::Monochrome2 => match samples.values {
                Values::Int(values) => Frame::Gray {
                    width,
                    height,
                    values,
                    cut,
                },
                Values::Real(values) => Frame::Real {
                    width,
                    height,
                    values,
                    cut,
                },
            },
            Photometric::Palette => Frame::Color {
                width,
                height,
                rgb: match &samples.values {
                    Values::Int(indices) => self.palette(d, indices)?,
                    Values::Real(_) => return Err(Why::Layout("this palette".into())),
                },
                cut,
            },
            Photometric::Rgb | Photometric::Ybr => {
                // The high 8 of the stored bits.
                let shift = self.bits_stored - 8;
                let mut rgb: Vec<u8> = match &samples.values {
                    Values::Int(v) => v
                        .iter()
                        .map(|&v| (v >> shift).clamp(0, 255) as u8)
                        .collect(),
                    Values::Real(v) => {
                        let unit = f64::from(1u32 << shift);
                        v.iter().map(|&v| (v / unit).floor() as u8).collect()
                    }
                };
                if samples.ybr {
                    ybr_to_rgb(&mut rgb);
                }
                Frame::Color {
                    width,
                    height,
                    rgb,
                    cut,
                }
            }
        })
    }

    /// The stored value in the low `bits_stored` bits of `v`.
    fn wide_stored(&self, v: u32) -> i64 {
        let v = i64::from(v) & ((1 << self.bits_stored) - 1);
        if self.signed && v & (1 << (self.bits_stored - 1)) != 0 {
            v - (1 << self.bits_stored)
        } else {
            v
        }
    }

    /// [`Layout::wide_stored`] for samples of 16 bits at most.
    fn stored(&self, v: u16) -> i32 {
        self.wide_stored(u32::from(v)) as i32
    }

    /// Samples in the order of the pixels: subsampled and planar ones are
    /// stored in another.
    fn arranged<T: Copy>(&self, values: Vec<T>) -> Vec<T> {
        if self.subsampled {
            // Y1 Y2 Cb Cr for every two pixels.
            values
                .as_chunks::<4>()
                .0
                .iter()
                .flat_map(|&[a, b, cb, cr]| [a, cb, cr, b, cb, cr])
                .collect()
        } else if self.planar && self.samples == 3 {
            let plane = self.rows * self.cols;
            (0..plane)
                .flat_map(|i| [values[i], values[plane + i], values[2 * plane + i]])
                .collect()
        } else {
            values
        }
    }

    fn native(&self, d: &Dicom, e: &Element, index: usize) -> Result<Samples, Why> {
        if !matches!(
            d.syntax.as_str(),
            "" | "1.2.840.10008.1.2"
                | "1.2.840.10008.1.2.1"
                | "1.2.840.10008.1.2.1.99"
                | "1.2.840.10008.1.2.2"
        ) {
            return Err(Why::Compression(syntax_name(&d.syntax)));
        }
        let bits = self.native_bits().ok_or(Why::TooLarge)?;
        let start = bits.checked_mul(index as u64).ok_or(Why::TooLarge)?;
        // Bytes written as big endian words come swapped in pairs.
        let swapped = d.enc.big && e.vr == *b"OW";
        self.values_at(d, d.bytes(e), start, swapped)
    }

    /// The frame that starts at bit `start` of `data`, in the native form.
    fn values_at(&self, d: &Dicom, data: &[u8], start: u64, swapped: bool) -> Result<Samples, Why> {
        let bits = self.native_bits().ok_or(Why::TooLarge)?;
        let end = start.checked_add(bits).ok_or(Why::TooLarge)?.div_ceil(8);
        if end > data.len() as u64 {
            return Err(Why::Damaged("the file ends before this frame"));
        }
        let byte = |i: usize| {
            let i = if swapped { i ^ 1 } else { i };
            data.get(i).copied().unwrap_or(0)
        };
        let at = (start / 8) as usize;
        let values = match self.bits_allocated {
            // Least significant bit first (PS3.5 8.2).
            1 => Values::Int(
                (start..start + bits)
                    .map(|i| i32::from(byte((i / 8) as usize) >> (i % 8) & 1))
                    .collect(),
            ),
            8 => Values::Int(
                self.arranged(
                    (at..end as usize)
                        .map(|i| self.stored(u16::from(byte(i))))
                        .collect(),
                ),
            ),
            16 => {
                let (words, _) = data[at..end as usize].as_chunks::<2>();
                Values::Int(self.arranged(words.iter().map(|&b| self.stored(word(d, b))).collect()))
            }
            32 => {
                let (words, _) = data[at..end as usize].as_chunks::<4>();
                let raw = words.iter().map(|&b| {
                    if d.enc.big {
                        u32::from_be_bytes(b)
                    } else {
                        u32::from_le_bytes(b)
                    }
                });
                Values::Real(if self.float {
                    raw.map(|v| f64::from(f32::from_bits(v))).collect()
                } else {
                    self.arranged(raw.map(|v| self.wide_stored(v) as f64).collect())
                })
            }
            _ => {
                let (words, _) = data[at..end as usize].as_chunks::<8>();
                Values::Real(
                    words
                        .iter()
                        .map(|&b| {
                            if d.enc.big {
                                f64::from_be_bytes(b)
                            } else {
                                f64::from_le_bytes(b)
                            }
                        })
                        .collect(),
                )
            }
        };
        Ok(Samples {
            values,
            ybr: self.photometric == Photometric::Ybr,
            cut: false,
        })
    }

    /// The bytes of frame `index` of encapsulated pixel data.
    fn fragments<'a>(&self, d: &'a Dicom, e: &Element, index: usize) -> Result<Cow<'a, [u8]>, Why> {
        let (table, parts) = e.fragments.split_first().ok_or(Why::NoPicture)?;
        let lost = || Why::Damaged("the file does not say where each frame starts");
        let part =
            |f: &super::parse::Fragment| d.data.get(f.start..f.start + f.len).unwrap_or_default();
        let join = |from: usize, to: usize| -> Result<Cow<'a, [u8]>, Why> {
            match parts.get(from..to) {
                Some([one]) => Ok(Cow::Borrowed(part(one))),
                Some(many) if !many.is_empty() => Ok(Cow::Owned(
                    many.iter().flat_map(|f| part(f).to_vec()).collect(),
                )),
                _ => Err(Why::Damaged("the file ends before this frame")),
            }
        };
        if parts.is_empty() {
            return Err(Why::Damaged("the file ends before this frame"));
        }
        if self.declared == 1 {
            return join(0, parts.len());
        }
        if parts.len() == self.declared {
            return join(index, index + 1);
        }
        // Where each frame's first item starts, counted from the first item
        // after the table: the extended offset table, else the basic one.
        let extended = d.set.get(0x7FE0_0001).map(|e| {
            d.bytes(e)
                .as_chunks::<8>()
                .0
                .iter()
                .map(|&b| u64::from_le_bytes(b))
                .collect::<Vec<_>>()
        });
        let offsets = extended.unwrap_or_else(|| {
            part(table)
                .as_chunks::<4>()
                .0
                .iter()
                .map(|&b| u64::from(u32::from_le_bytes(b)))
                .collect()
        });
        let first = parts[0].item;
        let at = |offset: u64| parts.partition_point(|f| ((f.item - first) as u64) < offset);
        if offsets.len() == self.declared {
            let from = at(*offsets.get(index).ok_or_else(lost)?);
            let to = offsets.get(index + 1).map_or(parts.len(), |&o| at(o));
            return join(from, to);
        }
        // Each frame starting with a JPEG or a JPEG 2000 marker.
        let starts: Vec<usize> = (0..parts.len())
            .filter(|&i| {
                let p = part(&parts[i]);
                p.starts_with(&[0xFF, 0xD8]) || p.starts_with(&[0xFF, 0x4F])
            })
            .collect();
        if starts.len() == self.declared {
            let from = *starts.get(index).ok_or_else(lost)?;
            return join(from, starts.get(index + 1).copied().unwrap_or(parts.len()));
        }
        Err(lost())
    }

    fn encapsulated(&self, d: &Dicom, e: &Element, index: usize) -> Result<Samples, Why> {
        let data = self.fragments(d, e, index)?;
        match d.syntax.as_str() {
            RLE => self.rle(&data),
            // A frame in the native form, as it is or deflated.
            "1.2.840.10008.1.2.1.98" => self.values_at(d, &data, 0, false),
            "1.2.840.10008.1.2.8.1" => {
                // One byte more than the frame: the padding to an even length.
                let max = self.native_bits().ok_or(Why::TooLarge)?.div_ceil(8) + 1;
                let data =
                    part10::inflate(&data, max).map_err(|_| Why::Damaged("a deflated frame"))?;
                self.values_at(d, &data, 0, false)
            }
            "1.2.840.10008.1.2.4.50"
            | "1.2.840.10008.1.2.4.51"
            // Retired, arithmetic coded.
            | "1.2.840.10008.1.2.4.52"
            | "1.2.840.10008.1.2.4.54"
            | "1.2.840.10008.1.2.4.56"
            | "1.2.840.10008.1.2.4.57"
            | "1.2.840.10008.1.2.4.70"
                if self.bits_allocated <= 16 =>
            {
                self.jpeg(&data)
            }
            "1.2.840.10008.1.2.4.90" | "1.2.840.10008.1.2.4.91" if self.bits_allocated <= 16 => {
                self.jpeg2000(d, &data)
            }
            other => Err(Why::Compression(syntax_name(other))),
        }
    }

    /// An RLE frame (PS3.5 annex G): one PackBits segment for every byte of
    /// every sample, most significant byte first.
    fn rle(&self, data: &[u8]) -> Result<Samples, Why> {
        let bad = || Why::Damaged("RLE data");
        // A pixel of 1 bit has a byte of its own here.
        let bytes = (self.bits_allocated as usize).div_ceil(8);
        let pixels = self.rows * self.cols;
        let word = |at: usize| {
            let b: [u8; 4] = data.get(at..at + 4)?.try_into().ok()?;
            Some(u32::from_le_bytes(b) as usize)
        };
        let count = word(0).ok_or_else(bad)?;
        if count != self.samples * bytes {
            return Err(bad());
        }
        let mut wide = vec![0u32; pixels * self.samples];
        for segment in 0..count {
            let from = word(4 + 4 * segment).ok_or_else(bad)?;
            let to = if segment + 1 < count {
                word(8 + 4 * segment).ok_or_else(bad)?
            } else {
                data.len()
            };
            let packed = data.get(from..to).ok_or_else(bad)?;
            let plane = unpack_bits(packed, pixels).ok_or_else(bad)?;
            let (sample, byte) = (segment / bytes, segment % bytes);
            for (i, &v) in plane.iter().enumerate() {
                wide[i * self.samples + sample] |= u32::from(v) << (8 * (bytes - 1 - byte));
            }
        }
        let values = wide.into_iter().map(|v| self.wide_stored(v));
        Ok(Samples {
            values: if bytes > 2 {
                Values::Real(values.map(|v| v as f64).collect())
            } else {
                Values::Int(values.map(|v| v as i32).collect())
            },
            ybr: self.photometric == Photometric::Ybr,
            cut: false,
        })
    }

    fn jpeg(&self, data: &[u8]) -> Result<Samples, Why> {
        let bad = || Why::Damaged("JPEG data");
        let frame = JpegFrame::read(data).ok_or_else(bad)?;
        if (frame.width, frame.height, frame.components) != (self.cols, self.rows, self.samples) {
            return Err(Why::Damaged("the size of the JPEG is not the picture's"));
        }
        let pixels = self.rows * self.cols;
        match (frame.marker, frame.precision) {
            (0xC3, _) => {
                let decoded = ljpeg::decode(data, pixels * self.samples)
                    .map_err(|_| Why::Damaged("lossless JPEG data"))?;
                if (decoded.width, decoded.height, decoded.comps)
                    != (self.cols, self.rows, self.samples)
                {
                    return Err(bad());
                }
                Ok(Samples {
                    values: Values::Int(
                        decoded
                            .samples
                            .into_iter()
                            .map(|v| self.stored(v))
                            .collect(),
                    ),
                    ybr: self.photometric == Photometric::Ybr,
                    cut: frame.cut,
                })
            }
            (0xC0..=0xC2 | 0xC9 | 0xCA, 8) => {
                // An Adobe marker that says "no transform" makes the decoder
                // read three components as four, so it is taken out; what it
                // says is kept.
                let data = match &frame.adobe {
                    Some(marker) if frame.transform == Some(false) => {
                        Cow::Owned([&data[..marker.start], &data[marker.end..]].concat())
                    }
                    _ => Cow::Borrowed(data),
                };
                let mut decoder = Decoder::open(&data, Rounding::Libjpeg, self.cols, self.rows)
                    .map_err(|_| bad())?;
                // No colour conversion in the decoder: the components come
                // out as the stream holds them.
                let space = decoder.color_space();
                if !matches!(
                    space,
                    ColorSpace::Luma | ColorSpace::YCbCr | ColorSpace::RGB
                ) {
                    return Err(Why::Layout("JPEG in this colour space".into()));
                }
                decoder.set_output(space);
                let out = decoder.decode().map_err(|_| bad())?;
                if out.len() != pixels * self.samples {
                    return Err(bad());
                }
                // What the stream says it is, else what the file says.
                let ybr = self.samples == 3
                    && space == ColorSpace::YCbCr
                    && match frame.transform {
                        Some(ycc) => ycc,
                        None => self.photometric == Photometric::Ybr,
                    };
                Ok(Samples {
                    values: Values::Int(
                        out.into_iter().map(|v| self.stored(u16::from(v))).collect(),
                    ),
                    ybr,
                    cut: frame.cut,
                })
            }
            (0xC0..=0xC2 | 0xC9 | 0xCA, _) => Err(Why::Compression(format!(
                "{}-bit lossy JPEG",
                frame.precision
            ))),
            _ => Err(Why::Compression("this kind of JPEG".into())),
        }
    }

    fn jpeg2000(&self, d: &Dicom, data: &[u8]) -> Result<Samples, Why> {
        let bad = || Why::Damaged("JPEG 2000 data");
        let headers = exav_unpack::jp2::headers(data);
        // The components of the stream, which can be more than the picture's:
        // the decoder's peak, and the samples taken from it, four bytes each.
        let pixels = (self.rows as u64).saturating_mul(self.cols as u64);
        let channels = u64::from(headers.components);
        let needed = headers
            .decoder_bytes(pixels, channels)
            .saturating_add(pixels.saturating_mul(channels).saturating_mul(4));
        if headers.too_many_tiles
            || (d.limits.max_frame_bytes != 0 && needed > d.limits.max_frame_bytes)
        {
            return Err(Why::TooLarge);
        }
        let settings = DecodeSettings {
            resolve_palette_indices: false,
            strict: false,
            ..DecodeSettings::default()
        };
        let image = Image::new(data, &settings).map_err(|_| bad())?;
        if (image.width() as usize, image.height() as usize) != (self.cols, self.rows) {
            return Err(Why::Damaged(
                "the size of the JPEG 2000 is not the picture's",
            ));
        }
        let signed = codestream_signed(data);
        let mut context = DecoderContext::default();
        let decoded = image.decode(&mut context).map_err(|_| bad())?;
        let components = decoded.components();
        if components.len() != self.samples {
            return Err(bad());
        }
        let pixels = self.rows * self.cols;
        let mut values = vec![0i32; pixels * self.samples];
        for (c, component) in components.iter().enumerate() {
            let depth = u32::from(component.bit_depth());
            if depth == 0 || depth > 16 || component.samples().len() != pixels {
                return Err(bad());
            }
            // The decoder gives signed samples as unsigned ones. The values
            // are then read as the data set says, which a stream can differ
            // from.
            let shift = if signed { 1 << (depth - 1) } else { 0 };
            for (i, &v) in component.samples().iter().enumerate() {
                let v = (v.round() as i32).clamp(0, (1 << depth) - 1) - shift;
                values[i * self.samples + c] = self.stored(v as u16);
            }
        }
        // The decoder has undone the colour transform of `YBR_RCT` and `_ICT`.
        Ok(Samples {
            values: Values::Int(values),
            ybr: self.named == "YBR_FULL",
            cut: headers.cut,
        })
    }

    fn palette(&self, d: &Dicom, indices: &[i32]) -> Result<Vec<u8>, Why> {
        let bad = || Why::Damaged("the palette");
        let mut tables = Vec::new();
        for channel in 0..3u32 {
            let descriptor = 0x0028_1101 + channel;
            let segmented = 0x0028_1221 + channel;
            let lut = if d.set.get(segmented).is_some() {
                Lut::segmented(d, &d.set, descriptor, segmented, self.signed)
            } else {
                Lut::read(d, &d.set, descriptor, 0x0028_1201 + channel, self.signed)
            }
            .ok_or_else(bad)?;
            tables.push(lut);
        }
        Ok(indices
            .iter()
            .flat_map(|&i| {
                tables.iter().map(move |t| {
                    let v = t.at(i);
                    (if t.bits > 8 { v >> 8 } else { v }) as u8
                })
            })
            .collect())
    }
}

/// As stored: [`Frame::Gray`]'s or [`Frame::Real`]'s.
enum Values {
    Int(Vec<i32>),
    Real(Vec<f64>),
}

/// The values of one frame, pixel by pixel.
struct Samples {
    values: Values,
    /// They are still in luminance and chrominance.
    ybr: bool,
    /// As in [`Frame`].
    cut: bool,
}

fn ybr_to_rgb(data: &mut [u8]) {
    for p in data.as_chunks_mut::<3>().0 {
        let y = f64::from(p[0]);
        let cb = f64::from(p[1]) - 128.0;
        let cr = f64::from(p[2]) - 128.0;
        let byte = |v: f64| v.round().clamp(0.0, 255.0) as u8;
        *p = [
            byte(y + 1.402 * cr),
            byte(y - 0.344136 * cb - 0.714136 * cr),
            byte(y + 1.772 * cb),
        ];
    }
}

/// PackBits, filling exactly `len` bytes.
fn unpack_bits(data: &[u8], len: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(len);
    let mut at = 0;
    while out.len() < len {
        let n = *data.get(at)? as i8;
        at += 1;
        if n >= 0 {
            let run = n as usize + 1;
            out.extend_from_slice(data.get(at..at + run)?);
            at += run;
        } else if n != -128 {
            let run = 1 - isize::from(n);
            let v = *data.get(at)?;
            at += 1;
            out.resize(out.len() + run as usize, v);
        }
    }
    out.truncate(len);
    Some(out)
}

/// The frame header of a JPEG stream, and what its markers say of the colour.
struct JpegFrame {
    marker: u8,
    precision: u8,
    width: usize,
    height: usize,
    components: usize,
    /// `Some(true)`: a JFIF or Adobe marker says luminance and chrominance;
    /// `Some(false)`: an Adobe marker says none.
    transform: Option<bool>,
    /// Where the Adobe marker segment is.
    adobe: Option<std::ops::Range<usize>>,
    /// No end marker follows the header.
    cut: bool,
}

impl JpegFrame {
    fn read(data: &[u8]) -> Option<JpegFrame> {
        if !data.starts_with(&[0xFF, 0xD8]) {
            return None;
        }
        let mut transform = None;
        let mut adobe = None;
        let mut at = 2;
        loop {
            while data.get(at) == Some(&0xFF) && data.get(at + 1) == Some(&0xFF) {
                at += 1;
            }
            let [0xFF, marker] = *data.get(at..at + 2)? else {
                return None;
            };
            let len = usize::from(u16::from_be_bytes(
                data.get(at + 2..at + 4)?.try_into().ok()?,
            ));
            let body = data.get(at + 4..at + 2 + len)?;
            match marker {
                0xE0 if body.starts_with(b"JFIF") => transform = Some(true),
                0xEE if body.starts_with(b"Adobe") => {
                    // The transform is the last byte.
                    transform = Some(body.last()? != &0);
                    adobe = Some(at..at + 2 + len);
                }
                // Start of frame, but for DHT, JPG and DAC; and JPEG-LS.
                0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF | 0xF7 => {
                    let n = |i: usize| {
                        Some(usize::from(u16::from_be_bytes(
                            body.get(i..i + 2)?.try_into().ok()?,
                        )))
                    };
                    return Some(JpegFrame {
                        marker,
                        precision: *body.first()?,
                        height: n(1)?,
                        width: n(3)?,
                        components: usize::from(*body.get(5)?),
                        transform,
                        adobe,
                        cut: !data
                            .get(at + 2 + len..)?
                            .windows(2)
                            .rev()
                            .any(|w| w == [0xFF, 0xD9]),
                    });
                }
                0xDA => return None,
                _ => {}
            }
            at += 2 + len;
        }
    }
}

/// Whether the first component of a JPEG 2000 codestream is signed (its `SIZ`
/// marker segment).
fn codestream_signed(data: &[u8]) -> bool {
    // `SOC SIZ`, then 36 bytes of sizes and the count, then `Ssiz`.
    let at = if data.starts_with(&[0xFF, 0x4F]) {
        Some(0)
    } else {
        data.windows(4).position(|w| w == [0xFF, 0x4F, 0xFF, 0x51])
    };
    at.and_then(|at| data.get(at + 42))
        .is_some_and(|&s| s & 0x80 != 0)
}

/// A lookup table: how many entries, the first value it maps, the bits of an
/// entry.
struct Lut {
    first: i32,
    bits: u32,
    entries: Vec<u16>,
}

impl Lut {
    fn read(d: &Dicom, set: &Set, descriptor: u32, data: u32, signed: bool) -> Option<Lut> {
        let [n, first, bits] = words(d, set, descriptor)[..] else {
            return None;
        };
        let n = if n == 0 { 65536 } else { usize::from(n) };
        let first = if signed {
            i32::from(first as i16)
        } else {
            i32::from(first)
        };
        let raw = d.bytes(set.get(data)?);
        let entries: Vec<u16> = if raw.len() >= 2 * n {
            raw.as_chunks::<2>()
                .0
                .iter()
                .take(n)
                .map(|&b| word(d, b))
                .collect()
        } else if raw.len() >= n {
            // Entries of 8 bits packed two to a word.
            let swap = usize::from(d.enc.big);
            (0..n)
                .map(|i| u16::from(raw.get(i ^ swap).copied().unwrap_or(0)))
                .collect()
        } else {
            return None;
        };
        (1..=16).contains(&bits).then_some(Lut {
            first,
            bits: u32::from(bits),
            entries,
        })
    }

    /// A table written as segments (PS3.3 C.7.9).
    fn segmented(d: &Dicom, set: &Set, descriptor: u32, data: u32, signed: bool) -> Option<Lut> {
        let [n, first, bits] = words(d, set, descriptor)[..] else {
            return None;
        };
        let n = if n == 0 { 65536 } else { usize::from(n) };
        let first = if signed {
            i32::from(first as i16)
        } else {
            i32::from(first)
        };
        let raw = d.bytes(set.get(data)?);
        let units: Vec<u16> = match bits {
            16 => raw.as_chunks::<2>().0.iter().map(|&b| word(d, b)).collect(),
            8 => {
                let swap = usize::from(d.enc.big);
                (0..raw.len())
                    .map(|i| u16::from(raw.get(i ^ swap).copied().unwrap_or(0)))
                    .collect()
            }
            _ => return None,
        };
        Some(Lut {
            first,
            bits: u32::from(bits),
            entries: expand(&units, n, usize::from(bits) / 8)?,
        })
    }

    /// The entry for `v`; a value outside takes the nearest one.
    fn at(&self, v: i32) -> u16 {
        let i = v.saturating_sub(self.first).max(0) as usize;
        self.entries[i.min(self.entries.len() - 1)]
    }
}

/// The `n` entries of segmented table data of `unit_bytes` a unit (1 or 2).
/// A segment is an opcode and a length: 0, that many values; 1, a line from
/// the last value to the one that follows; 2, that many earlier segments, from
/// the byte offset that follows (four bytes, least significant first).
fn expand(data: &[u16], n: usize, unit_bytes: usize) -> Option<Vec<u16>> {
    fn segment(data: &[u16], at: &mut usize, out: &mut Vec<u16>, n: usize) -> Option<()> {
        let (opcode, len) = (*data.get(*at)?, usize::from(*data.get(*at + 1)?));
        *at += 2;
        match opcode {
            0 => {
                out.extend_from_slice(data.get(*at..*at + len.min(n - out.len()))?);
                *at += len;
            }
            1 => {
                let from = f64::from(*out.last()?);
                let to = f64::from(*data.get(*at)?);
                *at += 1;
                for i in 1..=len.min(n - out.len()) {
                    out.push((from + (to - from) * i as f64 / len as f64).round() as u16);
                }
            }
            _ => return None,
        }
        (len > 0).then_some(())
    }
    let mut out = Vec::with_capacity(n);
    let mut at = 0;
    while out.len() < n {
        if *data.get(at)? != 2 {
            segment(data, &mut at, &mut out, n)?;
            continue;
        }
        let count = usize::from(*data.get(at + 1)?);
        let mut bytes = 0usize;
        for k in 0..4 / unit_bytes {
            bytes |= usize::from(*data.get(at + 2 + k)?) << (8 * unit_bytes * k);
        }
        at += 2 + 4 / unit_bytes;
        // Each repeated segment adds values or ends the reading, so `count`
        // cannot make this run past the table.
        let mut from = bytes / unit_bytes;
        for _ in 0..count {
            if out.len() >= n {
                break;
            }
            segment(data, &mut from, &mut out, n)?;
        }
        if count == 0 {
            return None;
        }
    }
    Some(out)
}

#[derive(Clone, Copy)]
enum Voi {
    Linear,
    Exact,
    Sigmoid,
}

/// The grey level of the value `x` in the window `(c, w)` (PS3.3 C.11.2.1.2
/// and .3).
fn window_level(x: f64, c: f64, w: f64, voi: Voi) -> u8 {
    let y = match voi {
        Voi::Linear => {
            let w = w.max(1.0);
            let c = c - 0.5;
            let half = (w - 1.0) / 2.0;
            if x <= c - half {
                0.0
            } else if x > c + half {
                255.0
            } else {
                ((x - c) / (w - 1.0) + 0.5) * 255.0
            }
        }
        Voi::Exact => {
            let w = w.max(f64::MIN_POSITIVE);
            if x <= c - w / 2.0 {
                0.0
            } else if x > c + w / 2.0 {
                255.0
            } else {
                ((x - c) / w + 0.5) * 255.0
            }
        }
        Voi::Sigmoid => 255.0 / (1.0 + (-4.0 * (x - c) / w.max(1.0)).exp()),
    };
    y.round().clamp(0.0, 255.0) as u8
}

pub(super) fn render(
    d: &Dicom,
    frame: &Frame,
    index: usize,
    window: Option<(f64, f64)>,
) -> Rendered {
    match frame {
        Frame::Color {
            width,
            height,
            rgb,
            cut,
        } => Rendered {
            width: *width,
            height: *height,
            rgba: rgb
                .as_chunks::<3>()
                .0
                .iter()
                .flat_map(|&[r, g, b]| [r, g, b, 255])
                .collect(),
            window: None,
            cut: *cut,
        },
        Frame::Gray {
            width,
            height,
            values,
            cut,
        } => shade(d, Seen::Int(values), (*width, *height), index, window, *cut),
        Frame::Real {
            width,
            height,
            values,
            cut,
        } => shade(
            d,
            Seen::Real(values),
            (*width, *height),
            index,
            window,
            *cut,
        ),
    }
}

/// The values of a grey frame.
enum Seen<'a> {
    Int(&'a [i32]),
    Real(&'a [f64]),
}

fn shade(
    d: &Dicom,
    values: Seen,
    (width, height): (u32, u32),
    index: usize,
    window: Option<(f64, f64)>,
    cut: bool,
) -> Rendered {
    let (rgba, window) = grey(d, values, index, window);
    Rendered {
        width,
        height,
        rgba,
        window: Some(window),
        cut,
    }
}

fn grey(d: &Dicom, values: Seen, index: usize, asked: Option<(f64, f64)>) -> (Vec<u8>, (f64, f64)) {
    let set = &d.set;
    let signed = us(d, set, 0x0028_0103) == Some(1);
    let inverted = text(d, set, 0x0028_0004) == "MONOCHROME1";
    let rescale = group(d, index, 0x0028_9145);
    let slope = decimals(d, rescale, 0x0028_1053).first().copied();
    let slope = slope.filter(|&s| s != 0.0).unwrap_or(1.0);
    let intercept = decimals(d, rescale, 0x0028_1052)
        .first()
        .copied()
        .unwrap_or(0.0);
    let modality_lut = set
        .item(0x0028_3000)
        .and_then(|i| Lut::read(d, i, 0x0028_3002, 0x0028_3006, signed));
    let modality = |v: f64| match &modality_lut {
        Some(t) => f64::from(t.at(v.round() as i32)),
        None => v * slope + intercept,
    };

    let voi_set = group(d, index, 0x0028_9132);
    let voi = match text(d, voi_set, 0x0028_1056).as_str() {
        "LINEAR_EXACT" => Voi::Exact,
        "SIGMOID" => Voi::Sigmoid,
        _ => Voi::Linear,
    };
    let from_file = decimals(d, voi_set, 0x0028_1050)
        .first()
        .zip(decimals(d, voi_set, 0x0028_1051).first())
        .map(|(&c, &w)| (c, w))
        .filter(|&(_, w)| w > 0.0);
    let voi_lut = (asked.is_none() && from_file.is_none())
        .then(|| {
            let i = set.item(0x0028_3010)?;
            Lut::read(d, i, 0x0028_3002, 0x0028_3006, signed)
        })
        .flatten();

    // The range of the frame's own values, padding left out.
    let range = || {
        let pad = padding(d, signed);
        let span_of = |kept: &mut dyn Iterator<Item = f64>| {
            let (a, b) = kept.fold((f64::INFINITY, f64::NEG_INFINITY), |(a, b), v| {
                (a.min(v), b.max(v))
            });
            (a <= b).then_some((a, b))
        };
        let outside = |v: &f64| pad.is_none_or(|(a, b)| *v < a || *v > b);
        // All of them when every value is padding.
        let (a, b) = match values {
            Seen::Int(v) => {
                let all = || v.iter().map(|&v| f64::from(v));
                span_of(&mut all().filter(outside)).or_else(|| span_of(&mut all()))
            }
            Seen::Real(v) => {
                let all = || v.iter().copied().filter(|v| v.is_finite());
                span_of(&mut all().filter(outside)).or_else(|| span_of(&mut all()))
            }
        }
        .unwrap_or((0.0, 0.0));
        let (x, y) = (modality(a), modality(b));
        // Values that are not whole numbers may span less than 1.
        let least = match values {
            Seen::Int(_) => 1.0,
            Seen::Real(_) => f64::MIN_POSITIVE,
        };
        let width = (y - x).abs();
        (
            (x + y) / 2.0,
            if width > 0.0 { width.max(least) } else { 1.0 },
        )
    };
    let (window, mut voi) = match (asked, from_file) {
        (Some(w), _) => (w, voi),
        (None, Some(w)) => (w, voi),
        (None, None) => (range(), Voi::Exact),
    };
    // The linear function is for whole numbers: at a width of 1 it is a
    // threshold, and it has nothing under that.
    if matches!(values, Seen::Real(_))
        && matches!(voi, Voi::Linear)
        && (asked.is_some() || window.1 <= 1.0)
    {
        voi = Voi::Exact;
    }

    let grey_of = |v: f64| {
        let x = modality(v);
        let level = match &voi_lut {
            Some(t) => {
                let top = f64::from((1u32 << t.bits) - 1);
                let out = f64::from(t.at(x.round() as i32));
                (out * 255.0 / top).round().clamp(0.0, 255.0) as u8
            }
            None => window_level(x, window.0, window.1, voi),
        };
        if inverted { 255 - level } else { level }
    };
    let rgba = match values {
        Seen::Int(values) => {
            // The stored values run over 16 bits at most.
            let lo = values.iter().copied().min().unwrap_or(0);
            let hi = values.iter().copied().max().unwrap_or(0).max(lo);
            let span = (hi.saturating_sub(lo) as usize).min(0xFFFF) + 1;
            let table: Vec<u8> = (0..span)
                .map(|i| grey_of(f64::from(lo.saturating_add(i as i32))))
                .collect();
            values
                .iter()
                .flat_map(|&v| {
                    let i = (v.saturating_sub(lo).max(0) as usize).min(span - 1);
                    let g = table[i];
                    [g, g, g, 255]
                })
                .collect()
        }
        Seen::Real(values) => values
            .iter()
            .flat_map(|&v| {
                let g = grey_of(v);
                [g, g, g, 255]
            })
            .collect(),
    };
    (rgba, window)
}

/// The values that are padding, not picture (PS3.3 C.7.5.1.1.2).
fn padding(d: &Dicom, signed: bool) -> Option<(f64, f64)> {
    let set = &d.set;
    let binary = |tag| {
        let raw = d.bytes(set.get(tag)?);
        match raw.len() {
            4 => {
                let b = raw.try_into().ok()?;
                Some(f64::from(if d.enc.big {
                    f32::from_be_bytes(b)
                } else {
                    f32::from_le_bytes(b)
                }))
            }
            8 => {
                let b = raw.try_into().ok()?;
                Some(if d.enc.big {
                    f64::from_be_bytes(b)
                } else {
                    f64::from_le_bytes(b)
                })
            }
            _ => None,
        }
    };
    let whole = |tag| {
        us(d, set, tag).map(|v| {
            if signed {
                f64::from(v as i16)
            } else {
                f64::from(v)
            }
        })
    };
    // Float, double float, then integer padding; each with its range limit.
    let (from, to) = [
        (binary(0x0028_0122), binary(0x0028_0124)),
        (binary(0x0028_0123), binary(0x0028_0125)),
        (whole(0x0028_0120), whole(0x0028_0121)),
    ]
    .into_iter()
    .find_map(|(value, limit)| value.map(|v| (v, limit.unwrap_or(v))))?;
    Some((from.min(to), from.max(to)))
}
