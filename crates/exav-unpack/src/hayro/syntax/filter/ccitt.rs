//! CCITT fax pictures, as a stream's parameters describe them.

use crate::ccitt::{CancelHandle, DecodeSettings, EncodingMode};
use crate::hayro::syntax::object::Dict;
use crate::hayro::syntax::object::dict::keys::{
    BLACK_IS_1, COLUMNS, ENCODED_BYTE_ALIGN, END_OF_BLOCK, END_OF_LINE, K,
};
use crate::hayro::syntax::object::stream::StopCheck;

/// The width a stream's parameters give its rows.
pub fn columns(params: &Dict<'_>) -> u32 {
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
pub fn packed_rows(
    data: &[u8],
    params: &Dict<'_>,
    rows: u32,
    stop: Option<StopCheck>,
    emit: &mut dyn FnMut(&[u8]),
) -> (u32, bool) {
    let (settings, white) = settings(params, rows, stop);
    let (decoded, end) = crate::ccitt::packed_rows(data, &settings, white, emit);
    (decoded, end.is_err())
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
