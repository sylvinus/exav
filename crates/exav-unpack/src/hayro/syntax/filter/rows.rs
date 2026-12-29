//! A stream decoded a row at a time, through the same decoders as a whole one.

use crate::hayro::syntax::filter::predictor::Predictor;
use crate::hayro::syntax::filter::{
    Filter, Output, ascii_85, ascii_hex, brotli, lzw_flate, run_length,
};
use crate::hayro::syntax::object::Dict;
use alloc::vec::Vec;

struct Rows<'e> {
    predictor: Option<Predictor>,
    /// The encoded row of the predictor being filled.
    encoded: Vec<u8>,
    /// The row the predictor undid last.
    previous: Vec<u8>,
    row: Vec<u8>,
    row_len: usize,
    done: u32,
    height: u32,
    emit: &'e mut dyn FnMut(&[u8]),
}

/// Appends to `piece` from `bytes` until it is `len` long. Returns what is left
/// of `bytes`.
fn fill<'b>(piece: &mut Vec<u8>, len: usize, bytes: &'b [u8]) -> &'b [u8] {
    let take = (len - piece.len()).min(bytes.len());
    piece.extend_from_slice(&bytes[..take]);
    &bytes[take..]
}

impl Rows<'_> {
    /// Takes decoded bytes; `false` when every row is there.
    fn push(&mut self, mut bytes: &[u8]) -> bool {
        let Some(predictor) = self.predictor else {
            return self.image(bytes);
        };
        let len = predictor.encoded_len();
        while !bytes.is_empty() && self.done < self.height {
            bytes = fill(&mut self.encoded, len, bytes);
            if self.encoded.len() == len {
                self.undo(predictor);
            }
        }
        self.done < self.height
    }

    fn undo(&mut self, predictor: Predictor) {
        let mut encoded = core::mem::take(&mut self.encoded);
        let mut previous = core::mem::take(&mut self.previous);
        let row = predictor.row(&mut encoded, &previous);
        previous.clear();
        previous.extend_from_slice(row);
        self.image(&previous);
        self.previous = previous;
        encoded.clear();
        self.encoded = encoded;
    }

    /// Takes the bytes of the picture itself.
    fn image(&mut self, mut bytes: &[u8]) -> bool {
        while !bytes.is_empty() && self.done < self.height {
            bytes = fill(&mut self.row, self.row_len, bytes);
            if self.row.len() == self.row_len {
                (self.emit)(&self.row);
                self.row.clear();
                self.done += 1;
            }
        }
        self.done < self.height
    }

    /// Hands over what is left: a last row that is short is padded with zeros.
    fn finish(mut self) -> u32 {
        if let Some(predictor) = self.predictor
            && !self.encoded.is_empty()
            && self.done < self.height
        {
            self.undo(predictor);
        }
        if !self.row.is_empty() && self.done < self.height {
            self.row.resize(self.row_len, 0);
            (self.emit)(&self.row);
            self.done += 1;
        }
        self.done
    }
}

/// Hands `emit` the rows of `row_len` bytes, at most `height` of them, that
/// `data` decodes to through `last`. Returns whether the data is damaged before
/// the last row, or `None` when `last` is no filter that decodes by rows, or
/// its predictor cannot be read or has rows over `max_held` bytes.
pub(crate) fn rows(
    data: &[u8],
    last: Option<(Filter, &Dict<'_>)>,
    row_len: usize,
    height: u32,
    max_held: u64,
    emit: &mut dyn FnMut(&[u8]),
) -> Option<bool> {
    let predictor = match last {
        Some((Filter::FlateDecode | Filter::LzwDecode | Filter::BrotliDecode, params)) => {
            Predictor::new(params).ok()?
        }
        _ => None,
    };
    if row_len == 0 || predictor.is_some_and(|p| p.encoded_len() as u64 > max_held) {
        return None;
    }
    let mut rows = Rows {
        predictor,
        encoded: Vec::new(),
        previous: Vec::new(),
        row: Vec::new(),
        row_len,
        done: 0,
        height,
        emit,
    };
    let damaged = match last {
        None => {
            rows.push(data);
            false
        }
        Some((filter, params)) => {
            let mut consumer = |chunk: &[u8]| rows.push(chunk);
            let mut out = Output::streamed(&mut consumer);
            let damaged = match filter {
                Filter::AsciiHexDecode => ascii_hex::decode_into(data, &mut out),
                Filter::Ascii85Decode => ascii_85::decode_into(data, &mut out),
                Filter::RunLengthDecode => run_length::decode_into(data, &mut out),
                Filter::LzwDecode => lzw_flate::lzw::decode_into(data, params, &mut out),
                Filter::FlateDecode => lzw_flate::flate::decode_into(data, &mut out),
                Filter::BrotliDecode => brotli::decode_into(data, &mut out),
                _ => return None,
            };
            out.finish();
            damaged
        }
    };
    let done = rows.finish();
    Some(damaged && done < height)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use alloc::vec::Vec;

    use super::rows;
    use crate::hayro::syntax::filter::Filter;
    use crate::hayro::syntax::object::{Dict, FromBytes};

    /// 700 rows of 301 bytes: more than the decoders hand over at once.
    const ROW: usize = 301;
    const HEIGHT: u32 = 700;

    fn picture() -> Vec<u8> {
        (0..ROW * HEIGHT as usize)
            .map(|i| if i % 1000 < 400 { 7 } else { (i / 3) as u8 })
            .collect()
    }

    fn by_rows(filter: Filter, params: &str, data: &[u8]) -> (Vec<u8>, bool) {
        let params = Dict::from_bytes(params.as_bytes()).unwrap();
        let mut out = Vec::new();
        let damaged = rows(
            data,
            Some((filter, &params)),
            ROW,
            HEIGHT,
            1 << 20,
            &mut |row| {
                assert_eq!(row.len(), ROW);
                out.extend_from_slice(row);
            },
        );
        (out, damaged.unwrap())
    }

    fn whole(filter: Filter, params: &str, data: &[u8]) -> Vec<u8> {
        let params = Dict::from_bytes(params.as_bytes()).unwrap();
        filter.apply(data, &params, u64::MAX).unwrap()
    }

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(data).unwrap();
        z.finish().unwrap()
    }

    /// Literal codes of 9 bits, the table cleared before a tenth is needed.
    fn lzw(data: &[u8]) -> Vec<u8> {
        let mut codes = Vec::new();
        for part in data.chunks(200) {
            codes.push(256);
            codes.extend(part.iter().map(|&b| u32::from(b)));
        }
        codes.push(257);
        let (mut out, mut held, mut bits) = (Vec::new(), 0_u32, 0);
        for code in codes {
            held = (held << 9) | code;
            bits += 9;
            while bits >= 8 {
                bits -= 8;
                out.push((held >> bits) as u8);
            }
        }
        out.push((held << (8 - bits)) as u8);
        out
    }

    #[test]
    fn each_filter_by_rows_is_the_whole_decode() {
        let picture = picture();
        let hex: Vec<u8> = picture
            .iter()
            .flat_map(|b| alloc::format!("{b:02x}").into_bytes())
            .chain(*b">")
            .collect();
        let mut a85 = Vec::new();
        for four in picture.chunks(4) {
            let mut word = [0; 4];
            word[..four.len()].copy_from_slice(four);
            let mut value = u32::from_be_bytes(word);
            let mut digits = [0; 5];
            for digit in digits.iter_mut().rev() {
                *digit = (value % 85) as u8 + b'!';
                value /= 85;
            }
            a85.extend_from_slice(&digits[..four.len() + 1]);
        }
        a85.extend_from_slice(b"~>");
        let mut runs = Vec::new();
        for part in picture.chunks(128) {
            runs.push(part.len() as u8 - 1);
            runs.extend_from_slice(part);
        }
        runs.push(128);
        // PNG rows of the "up" predictor, each made against the one before.
        let mut up = Vec::new();
        let mut previous = [0; ROW];
        for row in picture.chunks(ROW) {
            up.push(2);
            up.extend(row.iter().zip(previous).map(|(&a, b)| a.wrapping_sub(b)));
            previous.copy_from_slice(row);
        }
        let predictor = "<< /Predictor 12 /Columns 301 >>";
        for (filter, params, data) in [
            (Filter::AsciiHexDecode, "<<>>", hex),
            (Filter::Ascii85Decode, "<<>>", a85),
            (Filter::RunLengthDecode, "<<>>", runs),
            (Filter::LzwDecode, "<<>>", lzw(&picture)),
            (Filter::FlateDecode, "<<>>", zlib(&picture)),
            (Filter::FlateDecode, predictor, zlib(&up)),
        ] {
            assert_eq!(whole(filter, params, &data), picture, "{filter:?}");
            let (by_rows, damaged) = by_rows(filter, params, &data);
            assert!(by_rows == picture, "{filter:?} {params}");
            assert!(!damaged, "{filter:?}");
        }
        let mut raw = Vec::new();
        let damaged = rows(&picture, None, ROW, HEIGHT, 0, &mut |row| {
            raw.extend_from_slice(row);
        });
        assert_eq!(damaged, Some(false));
        assert!(raw == picture);
    }

    #[test]
    fn a_damaged_stream_gives_the_rows_it_has() {
        let picture = picture();
        let mut data = zlib(&picture);
        data.truncate(data.len() / 2);
        let (out, _) = by_rows(Filter::FlateDecode, "<<>>", &data);
        assert!(out.len() >= ROW && out.len() < picture.len());
        // All but the last row, which zeros fill, is the picture's.
        assert!(out[..out.len() - ROW] == picture[..out.len() - ROW]);
    }
}
