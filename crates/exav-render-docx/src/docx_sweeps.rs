//! The sweeps that replace searches in the copied layout find what the searches
//! would.

use crate::docx_layout::footnotes::first_pages_of_spans;
use crate::docx_layout::table_grid::ResolvedGridCell;
use crate::docx_layout::table_row_break::Covering;

/// Numbers below `below`, the same on each run.
fn numbers(mut seed: u64) -> impl FnMut(usize) -> usize {
    move |below| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (seed >> 33) as usize % below
    }
}

#[test]
fn a_position_is_on_the_first_page_that_holds_it() {
    let mut next = numbers(1);
    let (mut held, mut free) = (0, 0);
    for _ in 0..200 {
        let spans: Vec<(f64, f64, usize)> = (0..next(12))
            .map(|_| {
                let start = next(40);
                (start as f64, (start + next(9)) as f64, next(5))
            })
            .collect();
        let positions: Vec<f64> = (0..20).map(|_| next(50) as f64).collect();
        let searched: Vec<Option<usize>> = positions
            .iter()
            .map(|&at| {
                let around = spans.iter().filter(|span| span.0 <= at && at < span.1);
                around.map(|span| span.2).min()
            })
            .collect();
        held += searched.iter().flatten().count();
        free += searched.iter().filter(|page| page.is_none()).count();
        assert_eq!(first_pages_of_spans(spans, &positions), searched);
    }
    assert!(held > 500 && free > 500);
}

#[test]
fn the_cells_that_cover_a_row() {
    let mut next = numbers(2);
    for _ in 0..200 {
        let mut cells = Vec::new();
        for row_index in 0..12 {
            for cell_index in 0..next(4) {
                cells.push(ResolvedGridCell {
                    row_index,
                    cell_index,
                    column_index: cell_index,
                    col_span: 1,
                    row_span: 1 + next(3) * next(4),
                });
            }
        }
        let mut covering = Covering::new(&cells);
        for r in 0..12 {
            let searched: Vec<&ResolvedGridCell> = cells
                .iter()
                .filter(|cell| cell.row_index <= r && r < cell.row_index + cell.row_span)
                .collect();
            assert_eq!(covering.row(r), searched);
        }
    }
}
