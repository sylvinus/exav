// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::BTreeMap;

use crate::xlsx_model::CellRange;

/// Whether any two valid ranges share a cell.
///
/// Sweeps down the rows with the ranges still open keyed by first column.
/// Those are disjoint, so a new range only has to look left until it passes
/// one that ends before it.
pub(super) fn any_overlap(ranges: &[CellRange]) -> bool {
    let mut order: Vec<&CellRange> = ranges.iter().collect();
    order.sort_unstable_by_key(|range| range.start.row);
    let mut open: BTreeMap<u32, &CellRange> = BTreeMap::new();
    for range in order {
        while let Some((&first, left)) = open.range(..=range.end.col).next_back() {
            if left.end.row < range.start.row {
                open.remove(&first);
            } else if left.end.col >= range.start.col {
                return true;
            } else {
                break;
            }
        }
        open.insert(range.start.col, range);
    }
    false
}

