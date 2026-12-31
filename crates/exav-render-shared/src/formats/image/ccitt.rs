//! CCITT fax (T.4 and T.6) into rows of bits, by exav-unpack's reader: the
//! strips of a TIFF and the CCITTFaxDecode images of a PDF.

use std::time::Instant;

use exav_unpack::ccitt::{CancelHandle, DecodeError, DecodeSettings, EncodingMode, packed_rows};

use super::{Error, passed};

/// How the data is coded, and the size of the image.
#[derive(Clone, Copy, Debug)]
pub(super) struct Fax {
    pub width: u32,
    pub height: u32,
    /// Negative: Group 4; 0: Group 3 one-dimensional; positive: Group 3
    /// two-dimensional.
    pub k: i32,
    pub end_of_line: bool,
    pub encoded_byte_align: bool,
    pub black_is_1: bool,
    pub columns: u32,
    /// Can be fewer than the image has.
    pub rows: u32,
}

/// `height` rows of `width` bits, each a whole number of bytes; a pixel is 1
/// when it is white, or black with `black_is_1`, and white past the columns of
/// the data. Rows the data does not reach are 0, so a stream that decodes to
/// nothing is not an error. Only an image past `max_alloc` is, and one still
/// decoding at the deadline.
///
/// Also whether the last rows are missing: the data is damaged or stops with no
/// end of block. An image that ends before `height` is whole.
pub(super) fn rows(
    data: &[u8],
    fax: Fax,
    max_alloc: u64,
    deadline: Option<Instant>,
) -> Result<(Vec<u8>, bool), Error> {
    let stride = fax.width.div_ceil(8) as usize;
    let out_len = stride as u64 * u64::from(fax.height);
    // The output, and the decoder's two lines of colour changes.
    super::within(out_len + u64::from(fax.columns) * 16, max_alloc)?;
    let settings = DecodeSettings {
        columns: fax.columns,
        rows: fax.rows.max(fax.height),
        end_of_block: true,
        end_of_line: fax.end_of_line,
        rows_are_byte_aligned: fax.encoded_byte_align,
        encoding: match fax.k {
            ..0 => EncodingMode::Group4,
            0 => EncodingMode::Group3_1D,
            _ => EncodingMode::Group3_2D,
        },
        strict: false,
        // A row takes time by its columns, which can be many more than the
        // image is wide.
        cancel: deadline.map(|_| CancelHandle::new(move || passed(deadline))),
    };
    let white = if fax.black_is_1 { 0 } else { 0xFF };
    // The bits past the last column of a row, which the decoder leaves 0.
    let past = match fax.columns % 8 {
        0 => 0,
        used => white >> used,
    };
    let mut out = vec![0; out_len as usize];
    let mut left = out.chunks_exact_mut(stride.max(1));
    // An error leaves the rows decoded before it; the row it broke off in is
    // not given.
    let (decoded, end) = packed_rows(data, &settings, white, &mut |row| {
        let Some(to) = left.next() else { return };
        let n = row.len().min(to.len());
        to[..n].copy_from_slice(&row[..n]);
        to[n..].fill(white);
        if n == row.len()
            && let Some(last) = to[..n].last_mut()
        {
            *last |= past;
        }
    });
    if matches!(end, Err(DecodeError::Cancelled)) {
        return Err(Error::OutOfTime);
    }
    let ended = end.is_ok_and(|read| ends_block(&data[..read.min(data.len())]));
    Ok((out, !ended && decoded < fax.height))
}

/// Whether `data` ends with the two end of line codes, each with its tag bit
/// in two-dimensional Group 3, that close a block (T.4 and T.6), and the bits
/// that fill the last byte.
fn ends_block(data: &[u8]) -> bool {
    let tail = &data[data.len().saturating_sub(8)..];
    let bits = tail.iter().fold(0u64, |v, &b| v << 8 | u64::from(b));
    (0..8).any(|fill| {
        let v = bits >> fill;
        (data.len() >= 3 && v & 0xFF_FFFF == 0x1001)
            || (data.len() >= 4 && v & 0x3FF_FFFF == 0x6003)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_end_of_a_block_is_known() {
        // The two codes, whole and with 4 bits of a row before them, then those
        // with tag bits.
        for end in [&[0, 0x10, 1][..], &[0xF0, 1, 0, 0x10], &[0xFC, 0, 0x60, 3]] {
            assert!(ends_block(end), "{end:?}");
        }
        for other in [&[][..], &[0x10, 1], &[0, 0x10, 2], &[0xFF; 9]] {
            assert!(!ends_block(other), "{other:?}");
        }
    }

    /// A black row of 8 pixels in an image of another width: cut at a byte, or
    /// white past it.
    #[test]
    fn a_row_is_cut_or_goes_on_white() {
        let run = |width, columns, black_is_1| {
            let fax = Fax {
                width,
                height: 1,
                k: 0,
                end_of_line: false,
                encoded_byte_align: false,
                black_is_1,
                columns,
                rows: 0,
            };
            rows(&[0x35, 0x14], fax, 1 << 20, None).unwrap().0
        };
        assert_eq!(run(8, 8, false), [0]);
        assert_eq!(run(20, 8, false), [0, 0xFF, 0xFF]);
        assert_eq!(run(20, 8, true), [0xFF, 0, 0]);
        // Of 5 columns, the run is cut to them.
        assert_eq!(run(20, 5, false), [0b0000_0111, 0xFF, 0xFF]);
        assert_eq!(run(20, 5, true), [0b1111_1000, 0, 0]);
        assert!(run(0, 8, false).is_empty());
    }

    /// An image a pixel wide whose data has 8 million columns: each bit of
    /// Group 4 is a row like the one above.
    #[test]
    fn a_deadline_stops_the_rows() {
        let fax = Fax {
            width: 1,
            height: 8_000,
            k: -1,
            end_of_line: false,
            encoded_byte_align: false,
            black_is_1: false,
            columns: 8 << 20,
            rows: 0,
        };
        let soon = Instant::now() + std::time::Duration::from_millis(20);
        let out = rows(&[0xFF; 1_000], fax, 1 << 28, Some(soon));
        assert!(matches!(out, Err(Error::OutOfTime)));
        let few = Fax { height: 8, ..fax };
        assert_eq!(rows(&[0xFF], few, 1 << 28, None).unwrap().0, [0xFF; 8]);
    }
}
