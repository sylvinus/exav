//! The `wuff` calls the copied code makes: WOFF 2 through exav-unpack's reader,
//! WOFF 1 (zlib and a table directory) here.

#![allow(dead_code)]

use std::io::Read;

use flate2::read::ZlibDecoder;

use super::guard;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WuffErr {
    GenericError,
}

impl std::fmt::Display for WuffErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cannot read this web font")
    }
}

impl std::error::Error for WuffErr {}

/// The size the file declares for its sfnt, taken from the memory of the file
/// being drawn. `None` when there is not that much left.
fn charge_declared(data: &[u8]) -> Option<usize> {
    let declared = be32(data, 16)?;
    guard::memory(declared.into()).then_some(declared as usize)
}

/// exav's reader refuses a result over twice the size the file declares.
pub fn decompress_woff2(data: &[u8]) -> Result<Vec<u8>, WuffErr> {
    charge_declared(data).ok_or(WuffErr::GenericError)?;
    exav_unpack::woff2::decode(data, u64::MAX).map_err(|_| WuffErr::GenericError)
}

type Brotli<'a> = dyn FnMut(&[u8], usize) -> Result<Vec<u8>, Box<dyn std::error::Error>> + 'a;

/// Only upstream's font packs call this, and their variant of WOFF 2 is not read.
pub fn decompress_woff2_with_custom_brotli(
    _data: &[u8],
    _brotli: &mut Brotli<'_>,
) -> Result<Vec<u8>, WuffErr> {
    Err(WuffErr::GenericError)
}

/// The sfnt of a WOFF 1 file: records in tag order, tables in the order the file
/// stores them, as `wuff` writes it. It is refused when longer than the file
/// declares.
pub fn decompress_woff1(data: &[u8]) -> Result<Vec<u8>, WuffErr> {
    woff1(data).ok_or(WuffErr::GenericError)
}

fn be32(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*data.get(at..)?.first_chunk()?))
}

fn woff1(data: &[u8]) -> Option<Vec<u8>> {
    if data.get(..4)? != b"wOFF" {
        return None;
    }
    let count = u16::from_be_bytes(*data.get(12..)?.first_chunk()?);
    let declared = charge_declared(data)?;
    // Tag, offset, stored length, length, checksum.
    let mut tables = (0..usize::from(count))
        .map(|i| {
            let at = 44 + i * 20;
            Some([0, 4, 8, 12, 16].map(|field| be32(data, at + field)))
        })
        .map(|fields| match fields? {
            [Some(a), Some(b), Some(c), Some(d), Some(e)] => Some([a, b, c, d, e]),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    tables.sort_by_key(|t| t[0]);

    let header = 12 + 16 * tables.len();
    if header > declared {
        return None;
    }
    let mut out = vec![0; header];
    out[..4].copy_from_slice(data.get(4..8)?);
    let selector = count.checked_ilog2().unwrap_or(0) as u16;
    let range = if count == 0 { 0 } else { 16u16 << selector };
    let shift = count.wrapping_mul(16).wrapping_sub(range);
    for (at, value) in [(4, count), (6, range), (8, selector), (10, shift)] {
        out[at..at + 2].copy_from_slice(&value.to_be_bytes());
    }

    let mut order: Vec<usize> = (0..tables.len()).collect();
    order.sort_by_key(|&i| tables[i][1]);
    for i in order {
        let [tag, offset, stored, length, checksum] = tables[i];
        let start = out.len();
        let end = start.checked_add(length as usize)?;
        // Padded to four bytes, which the declared size counts too.
        if end.checked_next_multiple_of(4)? > declared {
            return None;
        }
        let source = data.get(offset as usize..)?.get(..stored as usize)?;
        if stored < length {
            let mut inflate = ZlibDecoder::new(source).take(u64::from(length) + 1);
            inflate.read_to_end(&mut out).ok()?;
        } else {
            out.extend_from_slice(source);
        }
        if out.len() != end {
            return None;
        }
        out.resize(end.next_multiple_of(4), 0);
        let record = [tag, checksum, u32::try_from(start).ok()?, length];
        for (field, value) in record.into_iter().enumerate() {
            let at = 12 + i * 16 + field * 4;
            out[at..at + 4].copy_from_slice(&value.to_be_bytes());
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    /// Two tables, stored in the other order than their tags: `bbbb` deflated,
    /// `aaaa` as it is.
    fn woff(declared: u32) -> Vec<u8> {
        let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), Default::default());
        zlib.write_all(&[5; 40]).unwrap();
        let packed = zlib.finish().unwrap();
        let first = 84;
        let second = first + packed.len() as u32;
        let mut out = b"wOFF\x00\x01\x00\x00".to_vec();
        out.extend((second + 6).to_be_bytes());
        out.extend([0, 2, 0, 0]);
        out.extend(declared.to_be_bytes());
        out.resize(44, 0);
        for (tag, offset, stored, length, sum) in [
            (b"bbbb", first, packed.len() as u32, 40, 22),
            (b"aaaa", second, 6, 6, 11u32),
        ] {
            out.extend(tag);
            for field in [offset, stored, length, sum] {
                out.extend(field.to_be_bytes());
            }
        }
        out.extend(packed);
        out.extend(b"abcdef");
        out
    }

    #[test]
    fn a_woff_becomes_its_sfnt() {
        let font = decompress_woff1(&woff(92)).unwrap();
        let mut want = vec![0, 1, 0, 0, 0, 2, 0, 32, 0, 1, 0, 0];
        for (tag, sum, offset, length) in [(b"aaaa", 11u32, 84u32, 6u32), (b"bbbb", 22, 44, 40)] {
            want.extend(tag);
            for field in [sum, offset, length] {
                want.extend(field.to_be_bytes());
            }
        }
        want.extend([5; 40]);
        want.extend(b"abcdef\0\0");
        assert_eq!(font, want);
    }

    #[test]
    fn a_woff_past_its_declared_size_is_refused() {
        assert_eq!(decompress_woff1(&woff(91)), Err(WuffErr::GenericError));
        assert_eq!(
            decompress_woff1(&woff(92)[..90]),
            Err(WuffErr::GenericError)
        );
        assert_eq!(decompress_woff1(b"wOF2"), Err(WuffErr::GenericError));
    }

    #[test]
    fn a_woff_past_the_memory_left_is_refused() {
        let limits = guard::Limits {
            file_memory: Some(91),
            ..guard::Limits::OFF
        };
        let (font, report) = guard::file(limits, || decompress_woff1(&woff(92)));
        assert_eq!(font, Err(WuffErr::GenericError));
        assert!(report.is_partial());
    }

    #[test]
    fn a_woff2_that_is_not_one_is_refused() {
        assert_eq!(decompress_woff2(b"wOF2"), Err(WuffErr::GenericError));
    }
}
