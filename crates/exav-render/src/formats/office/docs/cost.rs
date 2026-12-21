//! What a paragraph, a table cell and a list cost in the document model,
//! counted against the memory limit.

use crate::formats::office::common::error::{Error, Result};
use crate::formats::office::common::limits::Budget;
use crate::formats::office::docs::model::{
    AbstractNum, Block, Cell, DrawingKind, Inline, Level, Num, RunItem, inline_bytes,
};

/// What one paragraph costs in the model, beyond its text: its slot among the
/// blocks and the first allocation of its runs (four).
pub(crate) const PARA_BYTES: u64 = (size_of::<Block>() + 4 * size_of::<Inline>()) as u64;
/// What one table cell costs in the model, beyond its content: the cell, and
/// the room its block list has for more than the first paragraph.
pub(crate) const CELL_BYTES: u64 = (size_of::<Cell>() + 3 * size_of::<Block>()) as u64;
/// What one list definition costs in the model: its nine levels, which a
/// definition of a few bytes is given.
pub(crate) const LIST_BYTES: u64 = (size_of::<AbstractNum>() + 9 * size_of::<Level>()) as u64;

/// What one list instance costs in the model, with its level overrides.
pub(crate) fn num_bytes(overrides: &[(u32, Option<i64>, Option<Level>)]) -> u64 {
    (size_of::<Num>() + std::mem::size_of_val(overrides)) as u64
}

impl Budget {
    /// One more paragraph, and `extra` bytes of its own text.
    pub fn paragraph(&mut self, extra: usize) -> Result<()> {
        self.paragraphs += 1;
        if self.paragraphs > self.limits.max_paragraphs {
            return Err(Error::TooLarge("paragraphs"));
        }
        self.alloc(PARA_BYTES + extra as u64)
    }

    /// One more table cell.
    pub fn table_cell(&mut self) -> Result<()> {
        self.cells += 1;
        if self.cells > self.limits.max_cells {
            return Err(Error::TooLarge("table cells"));
        }
        self.alloc(CELL_BYTES)
    }

    /// The inlines of a paragraph just built, by what they take.
    pub fn inlines(&mut self, inlines: &[Inline]) -> Result<()> {
        self.alloc(inline_bytes(inlines) as u64)
    }

    /// A copy of `blocks`, which the ODT reader read already: what it charged
    /// for their paragraphs, table cells, inlines and the text of their shapes
    /// counts again. Pictures and list instances are shared by index, not
    /// copied, so they do not. The empty paragraph the reader puts in a cell
    /// that has none counts as a paragraph, which the read did not charge.
    pub fn copied(&mut self, blocks: &[Block]) -> Result<()> {
        for block in blocks {
            match block {
                Block::Para(p) => {
                    self.paragraph(PARA_BYTES as usize / 4)?;
                    self.inlines(&p.content)?;
                    self.copied_shapes(&p.content)?;
                }
                Block::Table(t) => {
                    for cell in t.rows.iter().flat_map(|r| &r.cells) {
                        self.table_cell()?;
                        self.copied(&cell.content)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// The text of the shapes among `inlines`, copied.
    fn copied_shapes(&mut self, inlines: &[Inline]) -> Result<()> {
        for inline in inlines {
            match inline {
                Inline::Run(r) => {
                    for item in &r.items {
                        if let RunItem::Drawing(d) = item
                            && let DrawingKind::Shape(s) = &d.kind
                        {
                            self.copied(&s.text)?;
                        }
                    }
                }
                Inline::Hyperlink { content, .. } => self.copied_shapes(content)?,
                _ => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::office::common::limits::Limits;

    #[test]
    fn paragraphs_and_table_cells_are_bounded() {
        let mut b = Budget::new(Limits::default().with_max_paragraphs(2));
        assert!(b.paragraph(0).is_ok());
        assert!(b.paragraph(0).is_ok());
        assert_eq!(b.paragraph(0), Err(Error::TooLarge("paragraphs")));
        let mut b = Budget::new(Limits::default().with_max_cells(1));
        assert!(b.table_cell().is_ok());
        assert_eq!(b.table_cell(), Err(Error::TooLarge("table cells")));
    }

    /// A paragraph, and a table of two cells holding two paragraphs and one:
    /// copied, they count as four paragraphs and two cells, with the memory
    /// the ODT reader charges for them (`odt/text.rs`, `odt/table.rs`), and the
    /// copy is refused when the limits would not have taken them read.
    #[test]
    fn a_copy_of_blocks_counts_their_paragraphs_and_cells_again() {
        use crate::formats::office::docs::model::{Cell, Para, Row, Table};
        let cell = |n: usize| Cell {
            content: (0..n).map(|_| Block::Para(Para::default())).collect(),
            ..Cell::default()
        };
        let blocks = vec![
            Block::Para(Para::default()),
            Block::Table(Table {
                rows: vec![Row {
                    cells: vec![cell(2), cell(1)],
                    ..Row::default()
                }],
                ..Table::default()
            }),
        ];
        let mut b = Budget::new(Limits::default());
        b.copied(&blocks).unwrap();
        assert_eq!((b.paragraphs, b.cells), (4, 2));
        assert_eq!(b.used(), 4 * (PARA_BYTES + PARA_BYTES / 4) + 2 * CELL_BYTES);
        let mut b = Budget::new(Limits::default().with_max_paragraphs(3));
        assert_eq!(b.copied(&blocks), Err(Error::TooLarge("paragraphs")));
        let mut b = Budget::new(Limits::default().with_max_cells(1));
        assert_eq!(b.copied(&blocks), Err(Error::TooLarge("table cells")));
    }
}
