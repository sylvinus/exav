// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use super::*;

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum SelectionDirection {
    Up,
    Down,
    Left,
    Right,
    Merge,
    #[serde(rename = "usedRange")]
    UsedRange,
    #[serde(rename = "rowEnd")]
    RowEnd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SelectionRegion {
    pub top: u32,
    pub left: u32,
    pub bottom: u32,
    pub right: u32,
}

#[derive(Debug, Serialize)]
pub struct SelectionData {
    pub merge: Option<SelectionRegion>,
    pub edge: Option<CellRef>,
    pub region: Option<SelectionRegion>,
    #[serde(rename = "usedRange")]
    pub used_range: Option<SelectionRegion>,
}

fn filled(cell: &crate::xlsx_model::Cell) -> bool {
    cell.formula.is_some() || !matches!(cell.value, CellValue::Empty)
}

struct VisibleAxis {
    spans: Vec<(u32, u32)>,
    counts: Vec<u32>,
}

impl VisibleAxis {
    fn new(spans: impl Iterator<Item = (u32, u32)>) -> Self {
        let spans: Vec<_> = spans.collect();
        let mut counts = vec![0];
        for &(start, end) in &spans {
            counts.push(counts.last().unwrap() + end - start + 1);
        }
        Self { spans, counts }
    }

    fn project(&self, index: u32) -> u32 {
        let before = self.spans.partition_point(|&(_, end)| end < index);
        let partial = self
            .spans
            .get(before)
            .map_or(0, |&(start, _)| index.saturating_sub(start));
        index - self.counts[before] - partial
    }

    fn restore(&self, index: u32) -> u32 {
        let before = self
            .spans
            .partition_point(|&(start, _)| self.project(start) <= index);
        index + self.counts[before]
    }

    fn bounds(&self, start: u32, end: u32) -> Option<(u32, u32)> {
        let first = self.restore(self.project(start));
        let after = self.project(end + 1);
        (first <= end && after > self.project(first)).then(|| (self.project(first), after - 1))
    }
}

fn row_end(sheet: &Sheet, at: CellRef) -> Option<CellRef> {
    if sheet.row_hidden(at.row) || sheet.col_hidden(at.col) {
        return None;
    }
    let cols = VisibleAxis::new(sheet.hidden_col_spans(0..=MAX_COLS - 1));
    let line = CellRange::new(at, CellRef::new(at.row, MAX_COLS - 1));
    let merged = sheet
        .merges
        .iter()
        .filter(|merge| {
            merge.start.row <= at.row && merge.end.row >= at.row && merge.end.col >= at.col
        })
        .filter_map(|merge| cols.bounds(merge.start.col, merge.end.col))
        .map(|(_, end)| cols.restore(end));
    let last = sheet
        .cells_in_range(line)
        .filter(|(cell, value)| filled(value) && !sheet.col_hidden(cell.col))
        .map(|(cell, _)| cell.col)
        .chain(merged)
        .max()
        .or_else(|| {
            let visible = cols.project(sheet.used_range()?.end.col + 1);
            let col = cols.restore(visible.checked_sub(1)?);
            (col > at.col).then_some(col)
        })?;
    Some(CellRef::new(at.row, last))
}

impl Workbook {
}

