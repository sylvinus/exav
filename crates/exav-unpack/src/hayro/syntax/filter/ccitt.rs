use crate::hayro::syntax::object::Dict;
use crate::hayro::syntax::object::dict::keys::{
    BLACK_IS_1, COLUMNS, ENCODED_BYTE_ALIGN, END_OF_BLOCK, END_OF_LINE, K,
};
use crate::hayro::syntax::object::stream::StopCheck;
use alloc::vec;
use alloc::vec::Vec;
use hayro_ccitt::{CancelHandle, DecodeSettings, Decoder, EncodingMode};

/// The width a stream's parameters give its rows.
pub(crate) fn columns(params: &Dict<'_>) -> u32 {
    params.get::<usize>(COLUMNS).unwrap_or(1728) as u32
}

/// The settings of a stream of `rows` rows, and the byte of a white pixel.
fn settings(params: &Dict<'_>, rows: u32, stop: Option<StopCheck>) -> (DecodeSettings, u8) {
    let k = params.get::<i32>(K).unwrap_or(0);
    let settings = DecodeSettings {
        columns: columns(params),
        rows,
        end_of_block: params.get::<bool>(END_OF_BLOCK).unwrap_or(true),
        end_of_line: params.get::<bool>(END_OF_LINE).unwrap_or(false),
        rows_are_byte_aligned: params.get::<bool>(ENCODED_BYTE_ALIGN).unwrap_or(false),
        encoding: if k < 0 {
            EncodingMode::Group4
        } else if k == 0 {
            EncodingMode::Group3_1D
        } else {
            EncodingMode::Group3_2D
        },
        strict: false,
        cancel: stop.map(|stop| CancelHandle::new(move || stop())),
    };
    let white: u8 = if params.get::<bool>(BLACK_IS_1).unwrap_or(false) {
        0x00
    } else {
        0xFF
    };
    (settings, white)
}

/// Decodes to rows of one bit a pixel, handing each to `emit`. Returns the
/// rows decoded and whether the data is damaged.
pub(crate) fn packed_rows(
    data: &[u8],
    params: &Dict<'_>,
    rows: u32,
    stop: Option<StopCheck>,
    emit: &mut dyn FnMut(&[u8]),
) -> (u32, bool) {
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

    let (settings, white) = settings(params, rows, stop);
    let columns = settings.columns;
    let mut decoder = Packed {
        row: vec![white; (columns as usize).div_ceil(8)],
        columns,
        white,
        last_byte_mask: 0xFF_u8 << ((8 - columns % 8) % 8),
        decoded_rows: 0,
        emit,
    };
    let result = hayro_ccitt::decode(data, &mut decoder, &settings);
    (decoder.decoded_rows, result.is_err())
}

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

#[cfg(test)]
mod tests {
    use super::packed_rows;
    use alloc::sync::Arc;
    use alloc::vec::Vec;

    use crate::hayro::syntax::object::FromBytes;
    use crate::hayro::syntax::object::dict::Dict;

    #[test]
    fn rows_of_each_colour() {
        // Group 4: three rows like the white one before the first. Group 3: a
        // black row.
        for (params, data, height, byte) in [
            ("<< /K -1 /Columns 8 >>", &[0xe0][..], 3, 0xff),
            ("<< /K -1 /Columns 8 /BlackIs1 true >>", &[0xe0], 3, 0x00),
            ("<< /K 0 /Columns 8 >>", &[0x35, 0x14], 1, 0x00),
        ] {
            let params = Dict::from_bytes(params.as_bytes()).unwrap();
            let mut rows = Vec::new();
            let (count, damaged) = packed_rows(data, &params, height, None, &mut |row| {
                rows.extend_from_slice(row);
            });
            assert_eq!((count, damaged), (height, false));
            assert!(rows.len() == height as usize && rows.iter().all(|&b| b == byte));
        }
    }

    #[test]
    fn the_decoding_stops_when_told() {
        let params = Dict::from_bytes(b"<< /K -1 /Columns 8 >>").unwrap();
        let (count, _) = packed_rows(
            &[0xff; 64],
            &params,
            500,
            Some(Arc::new(|| true)),
            &mut |_| {},
        );
        assert_eq!(count, 0);
    }
}
