//! exav's own: a workbook kept open for a viewer. Lengths of a sheet are in
//! CSS pixels at zoom 1. The viewer pins frozen panes itself, so a sheet is
//! drawn as if it had none.

use std::collections::{BTreeMap, HashMap, HashSet};

use exav_render_ooxml::ooxml_drawingml::GeometryPathCommand;
use exav_render_ooxml::shim::guard;
use exav_render_ooxml::shim::quick_xml::events::Event;
use exav_render_ooxml::view::{self, Drawn, Limits, Needs};
use exav_render_ooxml::{Error, failed};

use super::Workbook as Book;
use crate::xlsx_calc::eval::exact_number_text;
use crate::xlsx_model::addr::{MAX_COLS, MAX_ROWS};
use crate::xlsx_model::numfmt::format_renders_date;
use crate::xlsx_model::{CellRef, CellValue, Color, SheetId};
use crate::xlsx_parse::SheetVisibility;
use crate::xlsx_parse::comments::{SheetComment, sheet_comments};
use crate::xlsx_parse::styles::parse_color;
use crate::xlsx_parse::xml::{local_name, next_event, reader};
use crate::xlsx_render::region::grow_to_drawings;
use crate::xlsx_render::{
    DisplayList, DrawCmd, Rect, Viewport, display_list::scaled, display_text, format_code_for_cell,
};

#[path = "xlsx_formulas.rs"]
mod formulas;
#[path = "xlsx_print.rs"]
mod print;
use formulas::SharedFormulas;

/// The most rows and columns whose sizes are listed.
const LISTED: u32 = 1 << 20;

fn comments(book: &Book, sheet: SheetId) -> Vec<SheetComment> {
    let origin = book.preserved.origins.get(sheet.0 as usize).copied();
    let (Some(Some(origin)), Some(package)) = (origin, &book.source_package) else {
        return Vec::new();
    };
    match package.facts().source_sheet_part(origin) {
        Some(path) => sheet_comments(path, |part| package.part_bytes(part)),
        None => Vec::new(),
    }
}

/// The colour of a sheet's tab, written before its cells.
fn tab_color(part: &[u8]) -> Option<Color> {
    let mut reader = reader(part);
    let (mut buf, mut depth) = (Vec::new(), 0);
    loop {
        match next_event(&mut reader, &mut buf, &mut depth).ok()? {
            Event::Start(e) => match local_name(&e).as_slice() {
                b"tabColor" => return parse_color(&e).ok()?,
                b"sheetData" => return None,
                _ => {}
            },
            Event::Eof => return None,
            _ => {}
        }
    }
}

/// Moves what a display list paints `dx` to the left.
fn shift(list: &mut DisplayList, dx: f32) {
    if dx == 0.0 {
        return;
    }
    let rect = |rect: &mut Rect| rect.x -= dx;
    for command in &mut list.commands {
        match command {
            DrawCmd::PatternFill {
                x, origin_x, clip, ..
            } => {
                *x -= dx;
                *origin_x -= dx;
                clip.iter_mut().for_each(rect);
            }
            DrawCmd::FillRect { x, clip, .. } | DrawCmd::Image { x, clip, .. } => {
                *x -= dx;
                clip.iter_mut().for_each(rect);
            }
            DrawCmd::Line { x1, x2, clip, .. } => {
                *x1 -= dx;
                *x2 -= dx;
                clip.iter_mut().for_each(rect);
            }
            DrawCmd::Path { commands, clip, .. } => {
                let dx = f64::from(dx);
                for step in commands {
                    match step {
                        GeometryPathCommand::Move { x, .. }
                        | GeometryPathCommand::Line { x, .. } => *x -= dx,
                        GeometryPathCommand::Quad { cpx, x, .. } => {
                            *cpx -= dx;
                            *x -= dx;
                        }
                        GeometryPathCommand::Cubic { cp1x, cp2x, x, .. } => {
                            *cp1x -= dx;
                            *cp2x -= dx;
                            *x -= dx;
                        }
                        GeometryPathCommand::Close => {}
                    }
                }
                clip.iter_mut().for_each(rect);
            }
            DrawCmd::Text {
                x,
                clip,
                rotation_box,
                number_format,
                ..
            } => {
                *x -= dx;
                rect(clip);
                rotation_box.iter_mut().for_each(rect);
                number_format
                    .iter_mut()
                    .for_each(|layout| layout.left -= dx);
            }
        }
    }
}

/// A sheet of the workbook, as its tab shows it.
#[derive(Debug, PartialEq)]
pub struct Tab {
    pub name: String,
    pub hidden: bool,
    /// `#rrggbb`.
    pub color: Option<String>,
}

#[derive(Debug)]
pub struct Comment {
    pub row: u32,
    pub col: u32,
    pub author: String,
    pub text: String,
}

#[derive(Debug)]
pub struct SheetLink {
    pub top: u32,
    pub left: u32,
    pub bottom: u32,
    pub right: u32,
    pub url: Option<String>,
    pub location: Option<String>,
}

#[derive(Debug)]
pub struct Sheet {
    /// Up to the last cell, chart or picture.
    pub rows: u32,
    pub cols: u32,
    /// What a view shows: some empty rows and columns more.
    pub grid_rows: u32,
    pub grid_cols: u32,
    pub default_row_height: f64,
    pub default_col_width: f64,
    pub frozen_rows: u32,
    pub frozen_cols: u32,
    /// Those of the grid of another size than the default; 0 is hidden.
    pub row_sizes: Vec<(u32, f64)>,
    pub col_sizes: Vec<(u32, f64)>,
    pub comments: Vec<Comment>,
    pub links: Vec<SheetLink>,
    /// Top, left, bottom and right of the merged cells.
    pub merges: Vec<[u32; 4]>,
}

#[derive(Debug)]
pub struct Found {
    pub cells: Vec<(u32, u32)>,
    pub capped: bool,
}

pub struct Workbook {
    book: Book,
    limits: Limits,
    needs: Needs,
    gaps: Vec<String>,
    /// What [`Self::sheet`] left out of each sheet.
    of_sheets: HashMap<usize, Vec<String>>,
    frozen: Vec<(u32, u32)>,
    fonts: crate::xlsx_raster::RasterFonts,
    fallbacks: HashSet<(u64, usize, bool, bool)>,
    /// Of the sheet last asked for one.
    shared: Option<(usize, SharedFormulas)>,
    print: print::Printing,
}

impl Workbook {
    /// Reads `data`, an XLSX package.
    pub fn open(data: &[u8], limits: &Limits) -> Result<Self, Error> {
        let ((mut book, needs), gaps) = view::call(limits, || {
            let needs = view::needs(data, limits)?;
            let book = Book::open_for_drawing(data).map_err(failed)?;
            Ok((book, needs))
        })?;
        let frozen = book
            .model
            .sheets
            .iter_mut()
            .map(|sheet| {
                sheet
                    .freeze_pane
                    .take()
                    .map_or((0, 0), |pane| (pane.rows, pane.cols))
            })
            .collect();
        Ok(Self {
            book,
            limits: *limits,
            needs,
            gaps,
            of_sheets: HashMap::new(),
            frozen,
            fonts: Default::default(),
            fallbacks: HashSet::new(),
            shared: None,
            print: Default::default(),
        })
    }

    pub fn font_needs(&self) -> Needs {
        self.needs.clone()
    }

    pub fn register_font(
        &mut self,
        family: &str,
        bold: bool,
        italic: bool,
        data: &[u8],
    ) -> Result<(), Error> {
        let data = view::face(data, bold)?;
        self.fonts
            .register_font(family, bold, italic, data.to_vec(), bold, italic)
            .map_err(failed)?;
        if self
            .fallbacks
            .insert((view::digest(&data), data.len(), bold, italic))
        {
            self.fonts
                .add_glyph_fallback(bold, italic, data.into_owned())
                .map_err(failed)?;
        }
        Ok(())
    }

    pub fn gaps(&self) -> Vec<String> {
        self.gaps.clone()
    }

    pub fn sheets(&mut self) -> Result<Vec<Tab>, Error> {
        let book = &self.book;
        let (tabs, _) = view::call(&self.limits, || {
            Ok(book
                .model
                .sheets
                .iter()
                .enumerate()
                .map(|(index, sheet)| {
                    let origin = book.preserved.origins.get(index).copied().flatten();
                    let facts = book.source_package.as_ref().map(|package| package.facts());
                    let hidden = origin
                        .zip(facts.as_ref())
                        .and_then(|(origin, facts)| facts.source_sheet_visibility(origin))
                        .is_some_and(|state| state != SheetVisibility::Visible);
                    let color = origin
                        .zip(facts.as_ref())
                        .and_then(|(origin, facts)| facts.source_sheet_part(origin))
                        .and_then(|part| {
                            tab_color(&book.source_package.as_ref()?.part_bytes(part)?)
                        })
                        .and_then(|color| book.model.styles.resolve_color(&color));
                    Tab {
                        name: sheet.name.clone(),
                        hidden,
                        color,
                    }
                })
                .collect())
        })?;
        Ok(tabs)
    }

    /// The sheet the file was saved on, or the first one that is not hidden.
    pub fn active(&self, tabs: &[Tab]) -> usize {
        let saved = self.book.active_sheet().0 as usize;
        match tabs.get(saved) {
            Some(tab) if !tab.hidden => saved,
            _ => tabs.iter().position(|tab| !tab.hidden).unwrap_or(0),
        }
    }

    fn id(&self, sheet: usize) -> Result<SheetId, Error> {
        if sheet >= self.book.model.sheets.len() {
            return Err(failed("no such sheet"));
        }
        u32::try_from(sheet).map(SheetId).map_err(failed)
    }

    pub fn sheet(&mut self, sheet: usize) -> Result<Sheet, Error> {
        let id = self.id(sheet)?;
        let (book, frozen, limits) = (&self.book, self.frozen[sheet], self.limits);
        let (found, gaps) = view::call(&limits, || {
            let geometry = book.sheet_geometry(id).map_err(failed)?;
            let model = book.sheet(id).map_err(failed)?;
            let used = model.used_range();
            let mut cols = used.map_or(0, |range| range.end.col + 1);
            let mut rows = used.map_or(0, |range| range.end.row + 1);
            let pictures = book.sheet_pictures(id);
            let anchors = model.charts.iter().map(|chart| chart.anchor);
            let mut drawn = None;
            grow_to_drawings(
                &mut drawn,
                &geometry,
                anchors.chain(pictures.iter().map(|picture| picture.anchor)),
                (0, 0),
                |_| guard::work(1),
            );
            if let Some(drawn) = drawn {
                cols = cols.max(geometry.col_at_x(drawn.x + drawn.width) + 1);
                rows = rows.max(geometry.row_at_y(drawn.y + drawn.height) + 1);
            }
            if limits.max_sheet_cells != 0 {
                let most = limits.max_sheet_cells / u64::from(cols.max(1));
                if u64::from(rows) > most {
                    rows = most as u32;
                    guard::left_out(guard::Reason::LeftOut);
                }
            }
            let grid_rows = (rows + 20).clamp(100, MAX_ROWS);
            let grid_cols = (cols + 5).clamp(26, MAX_COLS);
            let row_size = |row: u32| f64::from(geometry.row_y(row + 1) - geometry.row_y(row));
            let col_size = |col: u32| f64::from(geometry.col_x(col + 1) - geometry.col_x(col));
            // A row and a column past everything the sheet sizes.
            let past_row = model
                .row_heights
                .keys()
                .chain(model.hidden_row_heights.keys())
                .max()
                .map_or(grid_rows, |&row| grid_rows.max(row + 1));
            let past_col = model
                .col_widths
                .keys()
                .chain(model.hidden_col_widths.keys())
                .max()
                .map_or(grid_cols, |&col| grid_cols.max(col + 1));
            let default_row_height = row_size(past_row.min(LISTED));
            let default_col_width = col_size(past_col.min(crate::xlsx_model::addr::MAX_COLS - 1));
            let listed = |count: u32, size: &dyn Fn(u32) -> f64, default: f64| {
                (0..count.min(LISTED))
                    .take_while(|_| guard::work(1))
                    .filter_map(|i| {
                        let px = size(i);
                        ((px - default).abs() > 0.01).then_some((i, px))
                    })
                    .collect::<Vec<_>>()
            };
            let links = model
                .hyperlinks
                .iter()
                .take_while(|_| guard::work(1))
                .map(|link| SheetLink {
                    top: link.range.start.row,
                    left: link.range.start.col,
                    bottom: link.range.end.row,
                    right: link.range.end.col,
                    url: link.external_target.clone(),
                    location: link.location.clone(),
                })
                .collect();
            Ok(Sheet {
                rows,
                cols,
                grid_rows,
                grid_cols,
                default_row_height,
                default_col_width,
                frozen_rows: frozen.0,
                frozen_cols: frozen.1,
                row_sizes: listed(grid_rows, &row_size, default_row_height),
                col_sizes: listed(grid_cols, &col_size, default_col_width),
                comments: comments(book, id)
                    .into_iter()
                    .map(|c| Comment {
                        row: c.at.row,
                        col: c.at.col,
                        author: c.author,
                        text: c.text,
                    })
                    .collect(),
                links,
                merges: model
                    .merges
                    .iter()
                    .take_while(|_| guard::work(1))
                    .map(|m| [m.start.row, m.start.col, m.end.row, m.end.col])
                    .collect(),
            })
        })?;
        self.of_sheets.insert(sheet, gaps);
        Ok(found)
    }

    /// Sets a column's width for this view; 0 hides it.
    pub fn set_column_width(&mut self, sheet: usize, col: u32, width: f64) -> Result<(), Error> {
        let id = self.id(sheet)?;
        if col >= crate::xlsx_model::addr::MAX_COLS || !width.is_finite() || width < 0.0 {
            return Err(failed("no such column"));
        }
        let model = &mut self.book.model;
        let styles = &model.styles;
        let target = &mut model.sheets[sheet];
        // Widths are stored in characters of the default font.
        let chars = crate::xlsx_render::geometry::default_col_width(target, styles);
        let pixels = crate::xlsx_render::geometry::GridGeometry::new(target, styles);
        let past = crate::xlsx_model::addr::MAX_COLS - 1;
        let default = f64::from(pixels.col_x(past + 1) - pixels.col_x(past));
        let stored = if default > 0.0 {
            width * chars / default
        } else {
            width / 7.0
        };
        target.col_widths.insert(col, stored);
        target.hidden_col_widths.remove(&col);
        self.book
            .geometry_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&id);
        self.print.forget(sheet);
        Ok(())
    }

    /// The `width` x `height` pixels whose first is the sheet's point
    /// `(x, y) / scale`, on white as a sheet is.
    #[allow(clippy::too_many_arguments)]
    pub fn draw(
        &mut self,
        sheet: usize,
        scale: f64,
        x: f64,
        y: f64,
        width: u32,
        height: u32,
        _background: u32,
    ) -> Result<Drawn, Error> {
        let id = self.id(sheet)?;
        if !(scale.is_finite() && scale > 0.0 && width > 0 && height > 0) {
            return Err(failed("no such region"));
        }
        let (book, fonts, limits) = (&self.book, &self.fonts, self.limits);
        super::validate_render_size(width, height).map_err(failed)?;
        let (rgba, mut gaps) = view::call(&limits, || {
            let geometry = book.sheet_geometry(id).map_err(failed)?;
            let model = book.sheet(id).map_err(failed)?;
            let (left, top) = ((x / scale) as f32, (y / scale) as f32);
            let (right, bottom) = (
                left + (f64::from(width) / scale) as f32,
                top + (f64::from(height) / scale) as f32,
            );
            // Text runs into the region from the nearest cell with text on
            // each side of it, and only a frame that holds that cell draws it.
            let rows = geometry.row_at_y(top)..geometry.row_at_y(bottom) + 1;
            let columns = geometry.col_at_x(left)..geometry.col_at_x(right) + 1;
            let mut before = BTreeMap::new();
            for (at, cell) in model.iter_cells_in_rect(rows.clone(), 0..columns.start) {
                if !guard::work(1) {
                    break;
                }
                if matches!(cell.value, CellValue::Text { .. }) {
                    before.insert(at.row, at.col);
                }
            }
            let mut after = BTreeMap::new();
            for (at, cell) in model.iter_cells_in_rect(rows, columns.end..MAX_COLS) {
                if !guard::work(1) {
                    break;
                }
                if matches!(cell.value, CellValue::Text { .. }) {
                    after.entry(at.row).or_insert(at.col);
                }
            }
            let start = before
                .values()
                .min()
                .map_or(left, |&col| geometry.col_x(col).min(left));
            let end = after
                .values()
                .max()
                .map_or(right, |&col| geometry.col_x(col + 1).max(right));
            let viewport = Viewport {
                x: start,
                y: top,
                width: end - start,
                height: bottom - top,
            };
            let mut list = book.display_list_for(id, &viewport).map_err(failed)?;
            super::marks::draw(book, id, &geometry, &viewport, &mut list);
            shift(&mut list, left - start);
            let mut list = scaled(list, scale as f32);
            (list.width, list.height) = (width as f32, height as f32);
            let media: Vec<(&str, Vec<u8>)> = list
                .commands
                .iter()
                .filter_map(|command| match command {
                    crate::xlsx_render::DrawCmd::Image { asset_id, .. } => Some(&**asset_id),
                    _ => None,
                })
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .filter_map(|asset| Some((asset, book.media_bytes(asset).ok()?)))
                .collect();
            let images: crate::xlsx_raster::ImageMap<'_> = media
                .iter()
                .map(|(asset, bytes)| (*asset, bytes.as_slice()))
                .collect();
            let pixmap =
                crate::xlsx_raster::render_pixmap(&list, fonts, &images).map_err(failed)?;
            Ok(view::straight(pixmap.data().to_vec()))
        })?;
        if let Some(of_sheet) = self.of_sheets.get(&sheet) {
            view::add(&mut gaps, of_sheet);
        }
        Ok(Drawn { rgba, gaps })
    }

    /// The cells of the range as shown, tabs between columns and newlines
    /// between rows.
    pub fn cells(
        &mut self,
        sheet: usize,
        top: u32,
        left: u32,
        bottom: u32,
        right: u32,
    ) -> Result<String, Error> {
        let id = self.id(sheet)?;
        let (book, limits) = (&self.book, self.limits);
        let (text, _) = view::call(&limits, || {
            let model = book.sheet(id).map_err(failed)?;
            let mut text = String::new();
            // Nothing is past the used area.
            let Some(used) = model.used_range() else {
                return Ok(text);
            };
            'rows: for row in top..=bottom.min(used.end.row) {
                if row != top {
                    text.push('\n');
                }
                for col in left..=right.min(used.end.col) {
                    if !guard::work(1) || !guard::memory(16) {
                        break 'rows;
                    }
                    if col != left {
                        text.push('\t');
                    }
                    if let Some(cell) = model.cell(CellRef::new(row, col)) {
                        let shown = display_text(&book.model.styles, book.model.date_system, cell);
                        // A break inside a cell would read as one between cells.
                        text.extend(shown.chars().map(|c| if c.is_control() { ' ' } else { c }));
                    }
                }
            }
            Ok(text)
        })?;
        Ok(text)
    }

    /// What a cell holds, as a formula bar says it: a number to 15 digits
    /// whatever the cell shows of it, a date as shown, and the formula
    /// without its `=`.
    pub fn content(
        &mut self,
        sheet: usize,
        row: u32,
        col: u32,
    ) -> Result<(String, Option<String>), Error> {
        let (id, at) = (self.id(sheet)?, CellRef::new(row, col));
        let model = self.book.sheet(id).map_err(failed)?;
        let Some(cell) = model.cell(at) else {
            return Ok(Default::default());
        };
        let mut formula = cell.formula.clone();
        if formula.as_ref().is_some_and(String::is_empty) {
            if self.shared.as_ref().is_none_or(|(of, _)| *of != sheet) {
                let book = &self.book;
                let (read, _) = view::call(&self.limits, || {
                    let part = book.preserved.origins.get(sheet).copied().flatten().and_then(
                        |origin| {
                            let package = book.source_package.as_ref()?;
                            package.part_bytes(package.facts().source_sheet_part(origin)?)
                        },
                    );
                    Ok(part.map_or_else(Default::default, |part| SharedFormulas::read(&part)))
                })?;
                self.shared = Some((sheet, read));
            }
            formula = self.shared.as_ref().and_then(|(_, shared)| shared.at(at));
        }
        let styles = &self.book.model.styles;
        let text = match cell.value {
            CellValue::Text { ref value } => value.clone(),
            CellValue::Number { value } if value.is_finite() => {
                let code = format_code_for_cell(styles, cell);
                let digits = |n: f64| {
                    exact_number_text(format!("{n:.14e}").parse().unwrap_or(n))
                };
                if format_renders_date(&code, value) {
                    display_text(styles, self.book.model.date_system, cell)
                } else if code.contains('%') {
                    digits(value * 100.0) + "%"
                } else {
                    digits(value)
                }
            }
            _ => display_text(styles, self.book.model.date_system, cell),
        };
        Ok((text, formula))
    }

    /// The cells that show `query`, without regard to case, by rows. 0 is no
    /// bound on them.
    pub fn find(&mut self, sheet: usize, query: &str, max: usize) -> Result<Found, Error> {
        let id = self.id(sheet)?;
        let (book, limits) = (&self.book, self.limits);
        let needle = query.to_lowercase();
        let (found, _) = view::call(&limits, || {
            let mut found = Found {
                cells: Vec::new(),
                capped: false,
            };
            if needle.is_empty() {
                return Ok(found);
            }
            for (at, cell) in book.sheet(id).map_err(failed)?.iter_cells() {
                if !guard::work(1) {
                    found.capped = true;
                    break;
                }
                let shown = display_text(&book.model.styles, book.model.date_system, cell);
                if shown.to_lowercase().contains(&needle) {
                    if max != 0 && found.cells.len() == max {
                        found.capped = true;
                        break;
                    }
                    found.cells.push((at.row, at.col));
                }
            }
            Ok(found)
        })?;
        Ok(found)
    }
}
