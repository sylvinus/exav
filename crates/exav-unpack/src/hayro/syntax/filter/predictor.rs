use crate::hayro::syntax::filter::png::{self, RowFilter};
use crate::hayro::syntax::object::Dict;
use crate::hayro::syntax::object::dict::keys::{BITS_PER_COMPONENT, COLORS, COLUMNS, PREDICTOR};
use alloc::vec::Vec;

/// A predictor and the geometry of its rows.
#[derive(Clone, Copy)]
pub(crate) struct Predictor {
    png: bool,
    colors: usize,
    bits_per_component: usize,
    columns: usize,
    row_len: usize,
}

impl Predictor {
    /// `None` when there is none; `Err` when the parameters cannot be read.
    pub(crate) fn new(params: &Dict<'_>) -> Result<Option<Self>, ()> {
        let predictor = params.get::<u32>(PREDICTOR).unwrap_or(1);

        // 0 is no value of it, and is written; readers take it for none.
        if predictor <= 1 {
            return Ok(None);
        }

        let colors = params.get::<usize>(COLORS).unwrap_or(1);
        let bits_per_component = params.get::<usize>(BITS_PER_COMPONENT).unwrap_or(8);
        let columns = params.get::<usize>(COLUMNS).unwrap_or(1);

        if !matches!(bits_per_component, 1 | 2 | 4 | 8 | 16) {
            return Err(());
        }

        let bits_per_pixel = colors.checked_mul(bits_per_component).ok_or(())?;
        let row_len = columns
            .checked_mul(bits_per_pixel)
            .map(|bits| bits.div_ceil(8))
            .ok_or(())?;

        if row_len == 0 || !matches!(predictor, 2 | 10..=15) {
            return Err(());
        }

        Ok(Some(Self {
            png: predictor != 2,
            colors,
            bits_per_component,
            columns,
            row_len,
        }))
    }

    /// The bytes of one encoded row: a PNG row starts with its filter.
    #[cfg(feature = "pdf-pages")]
    pub(crate) fn encoded_len(&self) -> usize {
        self.row_len.saturating_add(usize::from(self.png))
    }

    fn bytes_per_pixel(&self) -> usize {
        (self.colors * self.bits_per_component).div_ceil(8)
    }

    /// Undoes one encoded row, giving its bytes after the row `previous`.
    #[cfg(feature = "pdf-pages")]
    pub(crate) fn row<'r>(&self, row: &'r mut [u8], previous: &[u8]) -> &'r [u8] {
        if !self.png {
            self.tiff_row(row);
            return row;
        }
        let Some((&mut filter, row)) = row.split_first_mut() else {
            return &[];
        };
        if let Some(filter) = RowFilter::from_u8(filter) {
            png::unfilter_row(filter, self.bytes_per_pixel(), previous, row);
        }
        row
    }

    fn tiff_row(&self, row: &mut [u8]) {
        let colors = self.colors;
        match self.bits_per_component {
            8 => png::unfilter_row(RowFilter::Sub, colors, &[], row),
            16 => {
                let distance = 2 * colors;

                for i in (distance..row.len().saturating_sub(1)).step_by(2) {
                    let left = u16::from_be_bytes([row[i - distance], row[i - distance + 1]]);
                    let value = u16::from_be_bytes([row[i], row[i + 1]]).wrapping_add(left);
                    row[i..i + 2].copy_from_slice(&value.to_be_bytes());
                }
            }
            bits_per_component => {
                let per_byte = 8 / bits_per_component;
                let mask = (1_u8 << bits_per_component) - 1;
                let shift = |k: usize| 8 - bits_per_component * (k % per_byte + 1);
                let num_components = (self.columns * colors).min(row.len() * per_byte);

                for k in colors..num_components {
                    let left = row[(k - colors) / per_byte] >> shift(k - colors);
                    let byte = &mut row[k / per_byte];
                    let value = (*byte >> shift(k)).wrapping_add(left) & mask;
                    *byte = (*byte & !(mask << shift(k))) | (value << shift(k));
                }
            }
        }
    }
}

/// Undoes the predictor of `params`. `Err` gives `data` back when the
/// parameters cannot be read.
pub(crate) fn apply(mut data: Vec<u8>, params: &Dict<'_>) -> Result<Vec<u8>, Vec<u8>> {
    match Predictor::new(params) {
        Ok(None) => Ok(data),
        Ok(Some(p)) if p.png => Ok(png(data, p.bytes_per_pixel(), p.row_len)),
        Ok(Some(p)) => {
            for row in data.chunks_mut(p.row_len) {
                p.tiff_row(row);
            }
            Ok(data)
        }
        Err(()) => Err(data),
    }
}

fn png(mut data: Vec<u8>, bytes_per_pixel: usize, row_len: usize) -> Vec<u8> {
    let mut src = 0;
    let mut dst = 0;

    while src < data.len() {
        let filter = data[src];
        let len = row_len.min(data.len() - src - 1);
        data.copy_within(src + 1..src + 1 + len, dst);

        let (done, rest) = data.split_at_mut(dst);
        let previous = &done[done.len().saturating_sub(row_len)..];

        if let Some(filter) = RowFilter::from_u8(filter) {
            png::unfilter_row(filter, bytes_per_pixel, previous, &mut rest[..len]);
        }

        src += row_len + 1;
        dst += len;
    }

    data.truncate(dst);

    data
}
