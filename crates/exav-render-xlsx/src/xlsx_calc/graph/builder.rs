// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::num::NonZeroUsize;

use crate::xlsx_model::{Cell, CellRange, CellRef, ColId, RowId, Sheet, SheetId, Workbook};

use super::{DepGraph, NodeKey};

/// Builds a dependency graph in bounded visits without evaluating formulas.
#[doc(hidden)]
pub struct DepGraphBuilder {
    graph: DepGraph,
    phase: Phase,
    index: usize,
    last_cell: Option<(RowId, ColId)>,
}

enum Phase {
    SheetNames,
    DefinedNames,
    Tables,
    Cells,
    Done,
}

impl DepGraphBuilder {
    pub fn new() -> Self {
        Self {
            graph: DepGraph::empty(),
            phase: Phase::SheetNames,
            index: 0,
            last_cell: None,
        }
    }

    /// Visits at most `max_items` entries of the same unchanged workbook.
    /// Each visit handles metadata, a stored cell, or a sheet boundary.
    pub fn advance(&mut self, model: &Workbook, max_items: NonZeroUsize) -> bool {
        let mut remaining = max_items.get();
        loop {
            match self.phase {
                Phase::SheetNames => {
                    let Some(sheet) = model.sheets.get(self.index) else {
                        self.phase = Phase::DefinedNames;
                        self.index = 0;
                        continue;
                    };
                    if remaining == 0 {
                        return false;
                    }
                    self.graph
                        .names
                        .insert(sheet.name.to_lowercase(), SheetId(self.index as u32));
                    self.index += 1;
                    remaining -= 1;
                }
                Phase::DefinedNames => {
                    let Some(defined) = model.defined_names.get(self.index) else {
                        self.phase = Phase::Tables;
                        self.index = 0;
                        continue;
                    };
                    if remaining == 0 {
                        return false;
                    }
                    self.graph
                        .defined_name_indices
                        .entry((defined.local_sheet, defined.name.to_ascii_lowercase()))
                        .or_insert(self.index);
                    self.graph.defined_names.push(defined.clone());
                    self.index += 1;
                    remaining -= 1;
                }
                Phase::Tables => {
                    let Some(table) = model.tables.get(self.index) else {
                        self.phase = Phase::Cells;
                        self.index = 0;
                        continue;
                    };
                    if remaining == 0 {
                        return false;
                    }
                    self.graph
                        .tables
                        .insert(table.name.to_lowercase(), table.clone());
                    self.index += 1;
                    remaining -= 1;
                }
                Phase::Cells => {
                    let Some(sheet) = model.sheets.get(self.index) else {
                        self.graph.computed_with_currency_of(model);
                        self.phase = Phase::Done;
                        continue;
                    };
                    if remaining == 0 {
                        return false;
                    }
                    remaining -= 1;
                    let Some((at, cell)) = next_cell(sheet, self.last_cell) else {
                        self.index += 1;
                        self.last_cell = None;
                        continue;
                    };
                    self.last_cell = Some((at.row, at.col));
                    if let Some(src) = &cell.formula {
                        let key = NodeKey::new(SheetId(self.index as u32), at);
                        self.graph.install(key, src);
                        if let Some(range) = sheet.array_formula(at) {
                            self.graph.install_spill(key, range);
                        }
                    }
                }
                Phase::Done => return true,
            }
        }
    }

    /// Returns the completed graph, or `None` while work remains.
    pub fn finish(self) -> Option<DepGraph> {
        matches!(self.phase, Phase::Done).then_some(self.graph)
    }
}

impl Default for DepGraphBuilder {
    fn default() -> Self {
        Self::new()
    }
}

pub(super) fn next_cell(sheet: &Sheet, last: Option<(RowId, ColId)>) -> Option<(CellRef, &Cell)> {
    let row = match last {
        Some((row, col)) => {
            if let Some(col) = col.checked_add(1)
                && let Some(cell) = sheet
                    .cells_in_range(CellRange::new(
                        CellRef::new(row, col),
                        CellRef::new(row, ColId::MAX),
                    ))
                    .next()
            {
                return Some(cell);
            }
            row.checked_add(1)?
        }
        None => 0,
    };
    sheet
        .cells_in_range(CellRange::new(
            CellRef::new(row, 0),
            CellRef::new(RowId::MAX, ColId::MAX),
        ))
        .next()
}

