//! What a cell costs in the workbook model, counted against the memory limit.

use crate::formats::office::common::error::{Error, Result};
use crate::formats::office::common::limits::Budget;

/// What one cell costs in the model, beyond its strings: the cell, its key and
/// the room a tree of cells has beyond them. Measured: a workbook of cells
/// that hold one short string each takes about 190 bytes a cell in all, the
/// string among them (`tests/office_memory.rs` keeps it so).
pub(crate) const CELL_BYTES: u64 = 160;

impl Budget {
    /// One more cell, and `extra` bytes of its own text.
    pub fn cell(&mut self, extra: usize) -> Result<()> {
        self.cells += 1;
        if self.cells > self.limits.max_cells {
            return Err(Error::TooLarge("cells"));
        }
        self.alloc(CELL_BYTES + extra as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::office::common::limits::Limits;

    #[test]
    fn cells_are_bounded() {
        let mut b = Budget::new(Limits::default().with_max_cells(2));
        assert!(b.cell(0).is_ok());
        assert!(b.cell(0).is_ok());
        assert_eq!(b.cell(0), Err(Error::TooLarge("cells")));
    }
}
