//! exav's own: the shared formulas of a sheet, read when a cell that has one is
//! asked for. The model keeps such a cell's formula empty: writing out each
//! would take more memory than the sheet.

use std::collections::BTreeMap;

use exav_render_ooxml::shim::guard;
use exav_render_ooxml::shim::quick_xml::events::Event;

use crate::xlsx_model::CellRef;
use crate::xlsx_parse::translate_formula;
use crate::xlsx_parse::xml::{attr, collect_text, local_name, next_event, reader};

#[derive(Default)]
pub(super) struct SharedFormulas {
    /// The cell each group is written in, and its formula there.
    groups: BTreeMap<u32, (CellRef, String)>,
    /// Row, column and group of the cells that have one, in order.
    cells: Vec<(u32, u32, u32)>,
}

impl SharedFormulas {
    /// Reads the sheet stored as `part`, to where it is damaged or a limit is met.
    pub(super) fn read(part: &[u8]) -> Self {
        let mut found = Self::default();
        let _ = found.fill(part);
        found.cells.sort_unstable();
        found
    }

    fn fill(&mut self, part: &[u8]) -> Option<()> {
        let mut reader = reader(part);
        let (mut buf, mut depth) = (Vec::new(), 0);
        // A row or cell without its place follows the last one.
        let (mut row, mut col) = (None, 0);
        loop {
            match next_event(&mut reader, &mut buf, &mut depth).ok()? {
                Event::Start(e) => match local_name(&e).as_slice() {
                    b"row" => {
                        let next = row.map_or(0, |row: u32| row.saturating_add(1));
                        row = Some(match attr(&e, b"r").ok()? {
                            Some(at) => at.trim().parse::<u32>().ok()?.checked_sub(1)?,
                            None => next,
                        });
                        col = 0;
                    }
                    b"c" => {
                        if let Some(at) = attr(&e, b"r").ok()? {
                            let at = CellRef::parse_a1(&at).ok()?;
                            (row, col) = (Some(at.row), at.col);
                        }
                    }
                    b"f" if attr(&e, b"t").ok()?.as_deref() == Some("shared") => {
                        let group = attr(&e, b"si").ok()?.and_then(|si| si.trim().parse().ok());
                        let written = attr(&e, b"ref").ok()?.is_some();
                        let text = collect_text(&mut reader, &mut buf, &mut depth).ok()?;
                        let Some(group) = group else { continue };
                        if !guard::memory(12 + text.len() as u64) {
                            return None;
                        }
                        let at = CellRef::new(row.unwrap_or(0), col);
                        self.cells.push((at.row, at.col, group));
                        if written {
                            self.groups.entry(group).or_insert((at, text));
                        }
                    }
                    _ => {}
                },
                Event::End(e) => match e.name().local_name().as_ref() {
                    b"c" => col += 1,
                    b"sheetData" => return Some(()),
                    _ => {}
                },
                Event::Eof => return Some(()),
                _ => {}
            }
        }
    }

    /// The formula of the cell `at`, as its place makes it.
    pub(super) fn at(&self, at: CellRef) -> Option<String> {
        let place = (at.row, at.col);
        let first = self
            .cells
            .partition_point(|&(row, col, _)| (row, col) < place);
        let &(row, col, group) = self.cells.get(first)?;
        if (row, col) != place {
            return None;
        }
        let (origin, source) = self.groups.get(&group)?;
        translate_formula(source, *origin, at).ok()
    }
}
