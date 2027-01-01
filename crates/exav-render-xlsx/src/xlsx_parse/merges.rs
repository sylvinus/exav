// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Drops merged ranges that overlap an earlier one, in file order.

use crate::xlsx_model::CellRange;
use crate::xlsx_model::addr::MAX_COLS;

/// Lists this short are settled by comparing pairs, which is faster there.
const PAIRWISE: usize = 32;

/// Keeps each range that overlaps none of the ranges kept before it.
pub(crate) fn normalize_merges(merges: &mut Vec<CellRange>) {
    if merges.len() <= PAIRWISE {
        keep_pairwise(merges);
    } else {
        *merges = keep_earliest(std::mem::take(merges), &mut ColumnEnds::new());
    }
}

/// Settles the earlier half, drops what it overlaps from the later half, then
/// settles what is left of that: a dropped range never blocks another one.
fn keep_earliest(mut merges: Vec<CellRange>, ends: &mut ColumnEnds) -> Vec<CellRange> {
    if merges.len() <= PAIRWISE {
        keep_pairwise(&mut merges);
        return merges;
    }
    let mut later = merges.split_off(merges.len() / 2);
    let mut kept = keep_earliest(merges, ends);
    drop_overlapping(&kept, &mut later, ends);
    kept.extend(keep_earliest(later, ends));
    kept
}

fn keep_pairwise(merges: &mut Vec<CellRange>) {
    let mut kept = 0;
    for index in 0..merges.len() {
        let range = merges[index];
        if !merges[..kept]
            .iter()
            .any(|earlier| earlier.overlaps(&range))
        {
            merges[kept] = range;
            kept += 1;
        }
    }
    merges.truncate(kept);
}

/// Removes every range of `later` that overlaps one of `kept`.
///
/// Visits `later` by last row with every kept range that starts by then
/// entered, so a range overlaps one exactly when a kept range in its columns
/// ends at or below its first row.
fn drop_overlapping(kept: &[CellRange], later: &mut Vec<CellRange>, ends: &mut ColumnEnds) {
    let mut by_start: Vec<&CellRange> = kept.iter().collect();
    by_start.sort_unstable_by_key(|range| range.start.row);
    let mut by_end: Vec<usize> = (0..later.len()).collect();
    by_end.sort_unstable_by_key(|&index| later[index].end.row);

    let mut free = vec![true; later.len()];
    let mut entered = 0;
    for index in by_end {
        let range = &later[index];
        while let Some(earlier) = by_start.get(entered)
            && earlier.start.row <= range.end.row
        {
            ends.enter(earlier, ColumnStrip::SHEET);
            entered += 1;
        }
        free[index] = ends.last_end(range, ColumnStrip::SHEET) <= range.start.row;
    }
    for earlier in &by_start[..entered] {
        ends.clear(earlier, ColumnStrip::SHEET);
    }
    let mut free = free.into_iter();
    later.retain(|_| free.next() == Some(true));
}

/// A node of the binary tree that halves the sheet's columns.
#[derive(Clone, Copy)]
struct ColumnStrip {
    node: u32,
    first: u32,
    last: u32,
}

impl ColumnStrip {
    const SHEET: Self = Self {
        node: 1,
        first: 0,
        last: MAX_COLS - 1,
    };

    fn halves(self) -> [Self; 2] {
        let middle = self.first + (self.last - self.first) / 2;
        [
            Self {
                node: self.node * 2,
                first: self.first,
                last: middle,
            },
            Self {
                node: self.node * 2 + 1,
                first: middle + 1,
                last: self.last,
            },
        ]
    }

    fn touches(self, range: &CellRange) -> bool {
        range.start.col <= self.last && range.end.col >= self.first
    }

    fn inside(self, range: &CellRange) -> bool {
        range.start.col <= self.first && range.end.col >= self.last
    }
}

/// The furthest row end, one past the last row, entered for each column strip;
/// zero where none was. Its size is fixed by the sheet's width.
struct ColumnEnds {
    /// Over the ranges that cover the whole strip.
    covered: Vec<u32>,
    /// Over the ranges that cover any column of the strip.
    touched: Vec<u32>,
}

impl ColumnEnds {
    fn new() -> Self {
        let nodes = 2 * MAX_COLS as usize;
        Self {
            covered: vec![0; nodes],
            touched: vec![0; nodes],
        }
    }

    fn enter(&mut self, range: &CellRange, strip: ColumnStrip) {
        let end = range.end.row + 1;
        self.visit(range, strip, &mut |ends| *ends = end.max(*ends));
    }

    fn clear(&mut self, range: &CellRange, strip: ColumnStrip) {
        self.visit(range, strip, &mut |ends| *ends = 0);
    }

    fn visit(&mut self, range: &CellRange, strip: ColumnStrip, write: &mut impl FnMut(&mut u32)) {
        if !strip.touches(range) {
            return;
        }
        write(&mut self.touched[strip.node as usize]);
        if strip.inside(range) {
            write(&mut self.covered[strip.node as usize]);
            return;
        }
        for half in strip.halves() {
            self.visit(range, half, write);
        }
    }

    /// The furthest end over the columns of `range`.
    fn last_end(&self, range: &CellRange, strip: ColumnStrip) -> u32 {
        if !strip.touches(range) {
            return 0;
        }
        if strip.inside(range) {
            return self.touched[strip.node as usize];
        }
        let [left, right] = strip.halves();
        self.covered[strip.node as usize]
            .max(self.last_end(range, left))
            .max(self.last_end(range, right))
    }
}

