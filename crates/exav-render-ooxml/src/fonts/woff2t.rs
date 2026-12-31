// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use crate::fonts::DecodeError;

type Result<T> = core::result::Result<T, DecodeError>;

pub(super) struct Reader<'a>(pub(super) &'a [u8]);

impl<'a> Reader<'a> {
    pub(super) fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (bytes, remainder) = self
            .0
            .split_at_checked(len)
            .ok_or(DecodeError::Woff2Reconstruction)?;
        self.0 = remainder;
        Ok(bytes)
    }

    pub(super) fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub(super) fn u16(&mut self) -> Result<usize> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]) as usize)
    }

    pub(super) fn u32(&mut self) -> Result<usize> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize)
    }

    pub(super) fn base128(&mut self) -> Result<usize> {
        let mut value = 0u32;
        for index in 0..5 {
            let byte = self.u8()?;
            if (index == 0 && byte == 0x80) || value & 0xfe000000 != 0 {
                return Err(DecodeError::Woff2Reconstruction);
            }
            value = (value << 7) | u32::from(byte & 127);
            if byte & 128 == 0 {
                return Ok(value as usize);
            }
        }
        Err(DecodeError::Woff2Reconstruction)
    }

    fn ushort255(&mut self) -> Result<usize> {
        match self.u8()? {
            253 => self.u16(),
            254 => Ok(506 + usize::from(self.u8()?)),
            255 => Ok(253 + usize::from(self.u8()?)),
            value => Ok(usize::from(value)),
        }
    }
}

pub(super) fn add(total: &mut usize, size: usize, limit: usize) -> Result<()> {
    *total = total
        .checked_add(size)
        .filter(|&value| value <= limit)
        .ok_or(DecodeError::Woff2Reconstruction)?;
    Ok(())
}

pub(super) fn padded(size: usize) -> Result<usize> {
    size.checked_add(3)
        .map(|value| value & !3)
        .ok_or(DecodeError::Woff2Reconstruction)
}

pub(super) fn validate(payload: &[u8], max_output: usize) -> Result<()> {
    let mut input = Reader(payload);
    if input.take(8)? != b"wOF2\0\x01\0\0" || input.u32()? != payload.len() {
        return Err(DecodeError::Woff2Reconstruction);
    }
    let tables = input.u16()?;
    input.u16()?;
    let sfnt_size = input.u32()?;
    let stream_size = input.u32()?;
    if !(1..=256).contains(&tables)
        || sfnt_size < 12 + 16 * tables
        || sfnt_size > max_output
        || stream_size > payload.len()
    {
        return Err(DecodeError::Woff2Reconstruction);
    }
    input.take(4)?;
    let meta_offset = input.u32()?;
    let meta_length = input.u32()?;
    input.u32()?;
    let priv_offset = input.u32()?;
    let priv_length = input.u32()?;
    for (offset, length) in [(meta_offset, meta_length), (priv_offset, priv_length)] {
        let mut end = offset;
        add(&mut end, length, payload.len())?;
    }

    let mut original_size = 12 + 16 * tables;
    let mut other_size = original_size;
    let mut stored_size = 0;
    let mut glyf = None;
    let mut loca = None;
    for _ in 0..tables {
        let flags = input.u8()?;
        let tag = match flags & 63 {
            10 => b"glyf".as_slice(),
            11 => b"loca".as_slice(),
            63 => input.take(4)?,
            _ => b"".as_slice(),
        };
        let is_glyf = tag == b"glyf";
        let is_loca = tag == b"loca";
        if flags >> 6 != 0 {
            return Err(DecodeError::Woff2Reconstruction);
        }
        let original = input.base128()?;
        let stored = if is_glyf || is_loca {
            input.base128()?
        } else {
            original
        };
        if original > payload.len().saturating_mul(8) || stored > payload.len() {
            return Err(DecodeError::Woff2Reconstruction);
        }
        add(&mut original_size, padded(original)?, max_output)?;
        if is_glyf {
            if glyf.replace((original, stored_size, stored)).is_some() {
                return Err(DecodeError::Woff2Reconstruction);
            }
        } else if is_loca {
            if stored != 0 || loca.replace(original).is_some() {
                return Err(DecodeError::Woff2Reconstruction);
            }
        } else {
            add(&mut other_size, padded(original)?, max_output)?;
        }
        add(&mut stored_size, stored, stream_size)?;
    }
    if stored_size != stream_size {
        return Err(DecodeError::Woff2Reconstruction);
    }
    let stream = input.take(stream_size)?;
    let (original, offset, length) = glyf.ok_or(DecodeError::Woff2Reconstruction)?;
    let mut glyph_data = Reader(
        stream
            .get(offset..)
            .ok_or(DecodeError::Woff2Reconstruction)?,
    );
    let (glyf_size, loca_size) = scan_glyphs(glyph_data.take(length)?, original, max_output)?;
    if Some(loca_size) != loca {
        return Err(DecodeError::Woff2Reconstruction);
    }
    add(&mut other_size, glyf_size, max_output)?;
    add(&mut other_size, padded(loca_size)?, max_output)
}

pub(super) fn scan_glyphs(
    data: &[u8],
    original: usize,
    max_output: usize,
) -> Result<(usize, usize)> {
    let mut input = Reader(data);
    let version = input.u16()?;
    let options = input.u16()?;
    let glyphs = input.u16()?;
    let index_format = input.u16()?;
    if version != 0 || options & !1 != 0 || index_format > 1 || glyphs * 12 > max_output {
        return Err(DecodeError::Woff2Reconstruction);
    }
    let mut lengths = [0; 7];
    for length in &mut lengths {
        *length = input.u32()?;
    }
    let mut contours = Reader(input.take(lengths[0])?);
    let mut points = Reader(input.take(lengths[1])?);
    let mut flags = Reader(input.take(lengths[2])?);
    let mut triplets = Reader(input.take(lengths[3])?);
    let mut composites = Reader(input.take(lengths[4])?);
    let mut bboxes = Reader(input.take(lengths[5])?);
    let mut instructions = Reader(input.take(lengths[6])?);
    let bbox_bits = bboxes.take(glyphs.div_ceil(32) * 4)?;
    let overlaps = if options & 1 != 0 {
        input.take(glyphs.div_ceil(8))?
    } else {
        &[]
    };
    if !input.0.is_empty() || contours.0.len() != glyphs * 2 {
        return Err(DecodeError::Woff2Reconstruction);
    }
    let mut total_points = 0;
    let mut output = 0;
    for glyph in 0..glyphs {
        let count = contours.u16()?;
        let bbox = bbox_bits[glyph / 8] & (128 >> (glyph % 8)) != 0;
        let size = match count {
            0 if !bbox => 0,
            65535 if bbox => {
                let before = composites.0.len();
                let mut have_instructions = false;
                loop {
                    let flags = composites.u16()?;
                    have_instructions |= flags & 256 != 0;
                    let args = if flags & 1 != 0 { 4 } else { 2 };
                    let transform = if flags & 8 != 0 {
                        2
                    } else if flags & 64 != 0 {
                        4
                    } else if flags & 128 != 0 {
                        8
                    } else {
                        0
                    };
                    composites.take(2 + args + transform)?;
                    if flags & 32 == 0 {
                        break;
                    }
                }
                let instruction_size = if have_instructions {
                    triplets.ushort255()?
                } else {
                    0
                };
                instructions.take(instruction_size)?;
                bboxes.take(8)?;
                let component_size = before - composites.0.len();
                if 12 + component_size + instruction_size > max_output {
                    return Err(DecodeError::Woff2Reconstruction);
                }
                10 + component_size
                    + if have_instructions {
                        2 + instruction_size
                    } else {
                        0
                    }
            }
            1..=32767 => {
                let mut glyph_points = 0;
                for _ in 0..count {
                    add(&mut glyph_points, points.ushort255()?, 65536)?;
                }
                add(&mut total_points, glyph_points, original)?;
                if glyph_points * 12 > max_output {
                    return Err(DecodeError::Woff2Reconstruction);
                }
                let overlap =
                    !overlaps.is_empty() && overlaps[glyph / 8] & (128 >> (glyph % 8)) != 0;
                let encoded = point_bytes(flags.take(glyph_points)?, &mut triplets, overlap)?;
                let instruction_size = triplets.ushort255()?;
                instructions.take(instruction_size)?;
                if bbox {
                    bboxes.take(8)?;
                }
                if 12 + count * 2 + glyph_points * 5 + instruction_size > max_output {
                    return Err(DecodeError::Woff2Reconstruction);
                }
                12 + count * 2 + encoded + instruction_size
            }
            _ => return Err(DecodeError::Woff2Reconstruction),
        };
        add(&mut output, padded(size)?, max_output)?;
    }
    if [
        points.0,
        flags.0,
        triplets.0,
        composites.0,
        bboxes.0,
        instructions.0,
    ]
    .iter()
    .any(|stream| !stream.is_empty())
    {
        return Err(DecodeError::Woff2Reconstruction);
    }
    Ok((output, (glyphs + 1) * if index_format == 0 { 2 } else { 4 }))
}

fn point_bytes(flags: &[u8], triplets: &mut Reader<'_>, overlap: bool) -> Result<usize> {
    let mut coordinates = 0;
    let mut encoded_flags = 0;
    let mut previous = u8::MAX;
    let mut repeat = 0;
    for (index, &code) in flags.iter().enumerate() {
        let flag = code & 127;
        let size = match flag {
            0..=83 => 1,
            84..=119 => 2,
            120..=123 => 3,
            _ => 4,
        };
        let bytes = triplets.take(size)?;
        let (x, y) = match flag {
            0..=9 => (0, (usize::from(flag & 14) << 7) + usize::from(bytes[0])),
            10..=19 => (
                (usize::from((flag - 10) & 14) << 7) + usize::from(bytes[0]),
                0,
            ),
            20..=83 => {
                let value = flag - 20;
                (
                    1 + usize::from(value & 48) + usize::from(bytes[0] >> 4),
                    1 + usize::from((value & 12) << 2) + usize::from(bytes[0] & 15),
                )
            }
            84..=119 => {
                let value = flag - 84;
                (
                    1 + (usize::from(value / 12) << 8) + usize::from(bytes[0]),
                    1 + (usize::from((value % 12) >> 2) << 8) + usize::from(bytes[1]),
                )
            }
            120..=123 => (
                (usize::from(bytes[0]) << 4) + usize::from(bytes[1] >> 4),
                (usize::from(bytes[1] & 15) << 8) + usize::from(bytes[2]),
            ),
            _ => (
                (usize::from(bytes[0]) << 8) + usize::from(bytes[1]),
                (usize::from(bytes[2]) << 8) + usize::from(bytes[3]),
            ),
        };
        let mut encoded = u8::from(code & 128 == 0);
        if overlap && index == 0 {
            encoded |= 64;
        }
        let y_sign = if flag < 10 { flag & 1 } else { (flag >> 1) & 1 };
        for (value, sign, short, same) in [(x, flag & 1, 2, 16), (y, y_sign, 4, 32)] {
            if value == 0 {
                encoded |= same;
            } else if value < 256 {
                coordinates += 1;
                encoded |= short;
                if sign != 0 {
                    encoded |= same;
                }
            } else {
                coordinates += 2;
            }
        }
        if encoded == previous && repeat < 255 {
            repeat += 1;
        } else {
            if previous != u8::MAX {
                encoded_flags += 1 + usize::from(repeat != 0);
            }
            repeat = 0;
        }
        previous = encoded;
    }
    if previous != u8::MAX {
        encoded_flags += 1 + usize::from(repeat != 0);
    }
    Ok(encoded_flags + coordinates)
}

