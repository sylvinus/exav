// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::cell::OnceCell;
use std::collections::HashSet;
use std::sync::Arc;

use crate::xlsx_model::styles::DifferentialFormat;
use crate::xlsx_model::{CellRef, CellValue, RichRun, SheetId};
use crate::xlsx_render::{CellFormats, CellTextRuns};

use super::Workbook;

#[cfg(any())]
thread_local! {
    static TEXT_RUN_LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Workbook {
    /// Whether [`Self::painted_text_runs`] can find runs in any cell: the
    /// session keeps source runs and the parsed source holds a string with
    /// runs. A display list built without it takes no runs lookup at all.
    pub(crate) fn paints_text_runs(&self) -> bool {
        !self.is_collaborative()
            && self.invalidated_text_sources.is_some()
            && self
                .source_package
                .as_ref()
                .and_then(|source| source.materialized())
                .is_some_and(|package| package.holds_text_runs())
    }

    /// `lookup` as a display list build's runs lookup, or none when
    /// [`Self::paints_text_runs`] says no cell has runs.
    pub(crate) fn text_runs_lookup<'l, 'r>(
        &self,
        lookup: &'l CellTextRuns<'r>,
    ) -> Option<&'l CellTextRuns<'r>> {
        self.paints_text_runs().then_some(lookup)
    }

    /// [`Self::cell_text_runs`] for painting: `None` while a deferred source
    /// package is unparsed, so building a display list never parses it.
    pub(crate) fn painted_text_runs(&self, sheet: SheetId, cell: CellRef) -> Option<&[RichRun]> {
        #[cfg(any())]
        TEXT_RUN_LOOKUPS.set(TEXT_RUN_LOOKUPS.get() + 1);
        self.source_package.as_ref()?.materialized()?;
        self.cell_text_runs(sheet, cell)
    }

    /// Leaves each cell of `formats` that has rich text runs only the fill of
    /// its conditional format, and returns how many lost a font color, bold or
    /// italic. How those combine with the runs' own is not settled, so such a
    /// cell keeps the font it is painted with.
    pub(crate) fn keep_rich_text_fonts(&self, sheet: SheetId, formats: &mut CellFormats) -> u32 {
        self.keep_fonts_under_runs(formats, &|at| self.painted_text_runs(sheet, at))
    }

    /// [`Self::keep_rich_text_fonts`] with the cells' runs found by `runs`.
    pub(crate) fn keep_fonts_under_runs(
        &self,
        formats: &mut CellFormats,
        runs: &CellTextRuns<'_>,
    ) -> u32 {
        if !self.paints_text_runs() {
            return 0;
        }
        let mut kept = 0;
        for (&(row, col), format) in formats.iter_mut() {
            let sets_font =
                format.font_color.is_some() || format.bold.is_some() || format.italic.is_some();
            if sets_font && runs(CellRef::new(row, col)).is_some_and(|runs| !runs.is_empty()) {
                *format = Arc::new(DifferentialFormat {
                    fill: format.fill.clone(),
                    ..DifferentialFormat::default()
                });
                kept += 1;
            }
        }
        kept
    }

    /// Source runs in UTF-8 bytes; unavailable after content writes, including undo.
    /// No-op inputs retain runs. Collaborative and recovered sessions return `None`.
    pub fn cell_text_runs(&self, sheet: SheetId, cell: CellRef) -> Option<&[RichRun]> {
        if self.is_collaborative() {
            return None;
        }
        let invalidated = self.invalidated_text_sources.as_ref()?;
        let (source_sheet, source_cell) = self.text_source_cell(sheet, cell)?;
        if invalidated.contains(&(source_sheet, source_cell.row, source_cell.col)) {
            return None;
        }
        let current = self.model.sheets.get(sheet.0 as usize)?.cell(cell)?;
        if current.formula.is_some() {
            return None;
        }
        let CellValue::Text { value } = &current.value else {
            return None;
        };
        let source = self.source_package.as_ref()?;
        if let Some(&index) = self
            .preserved
            .shared_string_cells
            .get(sheet.0 as usize)?
            .get(&(cell.row, cell.col))
        {
            if self.model.shared_strings.get(index)? != value {
                return None;
            }
            source.materialize().ok()?.shared_string_text_runs(index)
        } else {
            let package = source.materialize().ok()?;
            let original = package
                .source_cell_facts(source_sheet)?
                .rich_inline
                .get(&(source_cell.row, source_cell.col))?;
            if original != value {
                return None;
            }
            package.inline_string_text_runs(source_sheet, source_cell)
        }
    }

    /// Whether a rewrite of `cell` could flatten source runs: `false` only when its text is
    /// known to be plain, in every session kind.
    pub(super) fn cell_text_may_be_rich(
        &self,
        sheet: SheetId,
        cell: CellRef,
        rich_texts: &OnceCell<HashSet<String>>,
    ) -> bool {
        let Some(current) = self.model.sheet(sheet).and_then(|cells| cells.cell(cell)) else {
            return false;
        };
        let CellValue::Text { value } = &current.value else {
            return false;
        };
        if current.formula.is_some() {
            return false;
        }
        let Some(&Some(source_sheet)) = self.preserved.origins.get(sheet.0 as usize) else {
            return false;
        };
        let source_cell = self.text_source_cell(sheet, cell).map(|(_, at)| at);
        let rewritten = source_cell.is_some_and(|at| {
            self.invalidated_text_sources
                .as_ref()
                .is_some_and(|invalidated| invalidated.contains(&(source_sheet, at.row, at.col)))
        });
        if rewritten && !self.is_collaborative() {
            return false;
        }
        let Some(source) = self.source_package.as_ref() else {
            return false;
        };
        let Ok(package) = source.materialize() else {
            return true;
        };
        match self
            .preserved
            .shared_string_cells
            .get(sheet.0 as usize)
            .and_then(|cells| cells.get(&(cell.row, cell.col)))
        {
            Some(&index) => {
                self.model.shared_strings.get(index) == Some(value)
                    && package.shared_string_is_rich(index)
            }
            None => {
                let Some(facts) = package.source_cell_facts(source_sheet) else {
                    return true;
                };
                match source_cell {
                    Some(at) => facts.rich_inline.get(&(at.row, at.col)) == Some(value),
                    None => rich_texts
                        .get_or_init(|| {
                            let shared = &package.original_workbook().shared_strings;
                            (0..package.source_sheet_count())
                                .filter_map(|index| package.source_cell_facts(index))
                                .flat_map(|facts| facts.rich_inline.values().cloned())
                                .chain(
                                    shared
                                        .iter()
                                        .enumerate()
                                        .filter(|(index, _)| package.shared_string_is_rich(*index))
                                        .map(|(_, text)| text.clone()),
                                )
                                .collect()
                        })
                        .contains(value),
                }
            }
        }
    }

    pub(super) fn invalidate_text_source(&mut self, sheet: SheetId, cell: CellRef) {
        let Some((source_sheet, source_cell)) = self.text_source_cell(sheet, cell) else {
            return;
        };
        if let Some(invalidated) = &mut self.invalidated_text_sources {
            invalidated.insert((source_sheet, source_cell.row, source_cell.col));
        }
    }

    fn text_source_cell(&self, sheet: SheetId, cell: CellRef) -> Option<(usize, CellRef)> {
        let index = sheet.0 as usize;
        let source_sheet = (*self.preserved.origins.get(index)?)?;
        let axes = self.preserved.axes.get(index)?.as_ref()?;
        Some((
            source_sheet,
            CellRef::new(axes.rows.source(cell.row)?, axes.cols.source(cell.col)?),
        ))
    }
}

