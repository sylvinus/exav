//! CCITT fax (T.4 and T.6) into rows of bits, through hayro-ccitt: for the PDF
//! reader and the TIFF and PDF image readers of exav-render.

pub use hayro_ccitt::{CancelHandle, DecodeError, DecodeSettings, EncodingMode};

use hayro_ccitt::Decoder;

/// Decodes to rows of one bit a pixel, handing each to `emit`. The bits of a
/// white pixel are those of `white` (0 or 0xFF); those past the last column are
/// 0. Returns the rows decoded, and the bytes read or why the decoding ended.
pub fn packed_rows(
    data: &[u8],
    settings: &DecodeSettings,
    white: u8,
    emit: &mut dyn FnMut(&[u8]),
) -> (u32, Result<usize, DecodeError>) {
    let columns = settings.columns;
    let mut decoder = Packed {
        row: vec![white; (columns as usize).div_ceil(8)],
        columns,
        white,
        last_byte_mask: 0xFF_u8 << ((8 - columns % 8) % 8),
        decoded_rows: 0,
        emit,
    };
    let result = hayro_ccitt::decode(data, &mut decoder, settings);
    (decoder.decoded_rows, result)
}

struct Packed<'a> {
    row: Vec<u8>,
    columns: u32,
    white: u8,
    last_byte_mask: u8,
    decoded_rows: u32,
    emit: &'a mut dyn FnMut(&[u8]),
}

impl Decoder for Packed<'_> {
    fn push_row(&mut self, changes: &[u32]) {
        let row = &mut self.row[..];
        row.fill(self.white);

        // Rows are prefilled with white, so flipping a span makes it black.
        for (start, end) in black_spans(changes, self.columns) {
            let (first, last) = (start / 8, (end - 1) / 8);
            let first_mask = 0xFF_u8 >> (start % 8);
            let last_mask = 0xFF_u8 << (7 - (end - 1) % 8);

            if first == last {
                row[first] ^= first_mask & last_mask;
            } else {
                row[first] ^= first_mask;
                fill_short(&mut row[first + 1..last], !self.white);
                row[last] ^= last_mask;
            }
        }

        if let Some(last) = row.last_mut() {
            *last &= self.last_byte_mask;
        }

        self.decoded_rows += 1;
        (self.emit)(&self.row);
    }
}

/// The black spans of a row; the decoder gives its changes in strictly
/// ascending order, so none is empty.
fn black_spans(changes: &[u32], columns: u32) -> impl Iterator<Item = (usize, usize)> + '_ {
    changes.chunks(2).map(move |span| {
        let end = span.get(1).copied().unwrap_or(columns);
        (span[0] as usize, end as usize)
    })
}

#[inline(always)]
fn fill_short<T: Copy>(slice: &mut [T], value: T) {
    let len = slice.len();

    // Overlapping fixed-size stores beat `memset` for spans up to 32.
    match len {
        0 => {}
        1..4 => {
            slice[0] = value;
            slice[len / 2] = value;
            slice[len - 1] = value;
        }
        4..8 => {
            slice[..4].copy_from_slice(&[value; 4]);
            slice[len - 4..].copy_from_slice(&[value; 4]);
        }
        8..16 => {
            slice[..8].copy_from_slice(&[value; 8]);
            slice[len - 8..].copy_from_slice(&[value; 8]);
        }
        16..=32 => {
            slice[..16].copy_from_slice(&[value; 16]);
            slice[len - 16..].copy_from_slice(&[value; 16]);
        }
        _ => slice.fill(value),
    }
}
