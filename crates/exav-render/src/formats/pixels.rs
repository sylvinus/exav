//! The size in pixels of a PNG, JPEG, GIF, BMP or WebP, from its header
//! alone: no pixel is decoded, so a caller can refuse an image by the memory
//! it would take before anything decodes it.

/// The formats whose size is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Png,
    Jpeg,
    Gif,
    Bmp,
    Webp,
}

impl Kind {
    /// The format of `d`, by its first bytes.
    pub fn of(d: &[u8]) -> Option<Kind> {
        Some(match d {
            [0x89, b'P', b'N', b'G', ..] => Kind::Png,
            [0xFF, 0xD8, ..] => Kind::Jpeg,
            [b'G', b'I', b'F', ..] => Kind::Gif,
            [b'B', b'M', ..] => Kind::Bmp,
            _ if d.starts_with(b"RIFF") && d.get(8..12) == Some(b"WEBP") => Kind::Webp,
            _ => return None,
        })
    }

    /// The media type a browser's decoder is given.
    #[cfg(any(feature = "gltf", feature = "obj", feature = "threemf"))]
    pub fn mime(self) -> &'static str {
        match self {
            Kind::Png => "image/png",
            Kind::Jpeg => "image/jpeg",
            Kind::Gif => "image/gif",
            Kind::Bmp => "image/bmp",
            Kind::Webp => "image/webp",
        }
    }
}

/// Width and height in pixels, as the header declares them: a PNG, JPEG, GIF,
/// BMP or WebP (the canvas of a `VP8X` one). Zero is a size too: the caller
/// decides what to do with it.
pub fn size(d: &[u8]) -> Option<(u32, u32)> {
    match Kind::of(d)? {
        Kind::Png if d.len() >= 24 && d.get(12..16) == Some(b"IHDR") => {
            Some((be32(d, 16), be32(d, 20)))
        }
        Kind::Png => None,
        Kind::Gif if d.len() >= 10 => Some((u32::from(le16(d, 6)), u32::from(le16(d, 8)))),
        Kind::Gif => None,
        Kind::Bmp if d.len() >= 26 => {
            if le32(d, 14) == 12 {
                Some((u32::from(le16(d, 18)), u32::from(le16(d, 20))))
            } else {
                let w = le32(d, 18) as i32;
                let h = le32(d, 22) as i32;
                Some((w.unsigned_abs(), h.unsigned_abs()))
            }
        }
        Kind::Bmp => None,
        Kind::Jpeg => jpeg_size(d).map(|(w, h, _)| (w, h)),
        Kind::Webp => webp_size(d),
    }
}

/// The first chunk of a WebP file says its size: `VP8X` (the canvas), `VP8 `
/// (a lossy frame) or `VP8L` (a lossless one).
fn webp_size(d: &[u8]) -> Option<(u32, u32)> {
    let kind = d.get(12..16)?;
    let body = d.get(20..)?;
    let le24 = |at: usize| -> Option<u32> {
        let b = body.get(at..at + 3)?;
        Some(u32::from(b[0]) | u32::from(b[1]) << 8 | u32::from(b[2]) << 16)
    };
    match kind {
        b"VP8X" => Some((le24(4)? + 1, le24(7)? + 1)),
        b"VP8 " if body.get(3..6) == Some(&[0x9D, 0x01, 0x2A]) => Some((
            u32::from(le16(body, 6) & 0x3FFF),
            u32::from(le16(body, 8) & 0x3FFF),
        )),
        b"VP8L" if body.first() == Some(&0x2F) => {
            let bits = le32(body, 1);
            Some(((bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1))
        }
        _ => None,
    }
}

pub(crate) fn be32(d: &[u8], p: usize) -> u32 {
    match d.get(p..p + 4) {
        Some(&[a, b, c, e]) => u32::from_be_bytes([a, b, c, e]),
        _ => 0,
    }
}

fn be16(d: &[u8], p: usize) -> u16 {
    match d.get(p..p + 2) {
        Some(&[a, b]) => u16::from_be_bytes([a, b]),
        _ => 0,
    }
}

fn le16(d: &[u8], p: usize) -> u16 {
    match d.get(p..p + 2) {
        Some(&[a, b]) => u16::from_le_bytes([a, b]),
        _ => 0,
    }
}

fn le32(d: &[u8], p: usize) -> u32 {
    match d.get(p..p + 4) {
        Some(&[a, b, c, e]) => u32::from_le_bytes([a, b, c, e]),
        _ => 0,
    }
}

/// Dots per inch, horizontally and vertically.
pub(crate) type Dpi = (f64, f64);

/// Width, height and the JFIF density of a JPEG.
pub(crate) fn jpeg_size(d: &[u8]) -> Option<(u32, u32, Option<Dpi>)> {
    let mut p = 2usize;
    let mut dpi = None;
    let mut n = 0;
    while p + 4 <= d.len() && n < 4096 {
        n += 1;
        if d[p] != 0xFF {
            p += 1;
            continue;
        }
        let m = d[p + 1];
        if m == 0xFF {
            p += 1;
            continue;
        }
        if (0xD0..=0xD9).contains(&m) || m == 0x01 {
            p += 2;
            continue;
        }
        let len = usize::from(be16(d, p + 2));
        if m == 0xE0 && d.get(p + 4..p + 9) == Some(b"JFIF\0") {
            let unit = d.get(p + 11).copied().unwrap_or(0);
            let (x, y) = (f64::from(be16(d, p + 12)), f64::from(be16(d, p + 14)));
            if x > 0.0 && y > 0.0 {
                dpi = match unit {
                    1 => Some((x, y)),
                    2 => Some((x * 2.54, y * 2.54)),
                    _ => None,
                };
            }
        }
        if (0xC0..=0xCF).contains(&m) && !matches!(m, 0xC4 | 0xC8 | 0xCC) {
            let h = u32::from(be16(d, p + 5));
            let w = u32::from(be16(d, p + 7));
            return Some((w, h, dpi));
        }
        if len < 2 {
            return None;
        }
        p += 2 + len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn riff(chunk: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut v = b"RIFF\0\0\0\0WEBP".to_vec();
        v.extend_from_slice(chunk);
        v.extend_from_slice(&(body.len() as u32).to_le_bytes());
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn webp_sizes_of_its_three_first_chunks() {
        let mut x = vec![0u8; 10];
        x[4..7].copy_from_slice(&[0x2F, 0x01, 0]); // 303
        x[7..10].copy_from_slice(&[0x0F, 0, 0]); // 16
        assert_eq!(size(&riff(b"VP8X", &x)), Some((304, 16)));
        let mut lossy = vec![0u8; 10];
        lossy[3..6].copy_from_slice(&[0x9D, 0x01, 0x2A]);
        lossy[6..8].copy_from_slice(&(0xC000u16 | 640).to_le_bytes());
        lossy[8..10].copy_from_slice(&480u16.to_le_bytes());
        assert_eq!(size(&riff(b"VP8 ", &lossy)), Some((640, 480)));
        // Width - 1 in the low 14 bits, height - 1 in the next 14.
        let bits = 99u32 | 49 << 14;
        let mut lossless = vec![0x2F];
        lossless.extend_from_slice(&bits.to_le_bytes());
        assert_eq!(size(&riff(b"VP8L", &lossless)), Some((100, 50)));
        // A chunk the size cannot be read from.
        assert_eq!(size(&riff(b"VP8 ", &[0; 10])), None);
        assert_eq!(size(&riff(b"VP8X", &[0; 4])), None);
    }

    #[test]
    fn png_needs_its_header_chunk() {
        let mut p = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
        p.extend_from_slice(&60_000u32.to_be_bytes());
        p.extend_from_slice(&40_000u32.to_be_bytes());
        assert_eq!(size(&p), Some((60_000, 40_000)));
        p[12] = b'X';
        assert_eq!(size(&p), None);
    }
}
