//! exav's own: a sheet of an open workbook split in the pages its print
//! settings give. A page is composed with a point as a pixel, then scaled.

use std::collections::BTreeMap;

use exav_render_ooxml::shim::guard;
use exav_render_ooxml::shim::rustybuzz::{Face, UnicodeBuffer, shape};
use exav_render_ooxml::view::{self, Drawn};
use exav_render_ooxml::{Error, failed};

use super::super::validate_render_size;
use super::Workbook;
use crate::xlsx_model::addr::{MAX_COLS, MAX_ROWS, col_to_letters};
use crate::xlsx_model::{CellRange, CellRef, SheetId};
use crate::xlsx_parse::{
    SheetHeaderFooter, SheetPrintRanges, parse_header_footer, parse_print_parts, parse_print_ranges,
};
use crate::xlsx_render::region::grow_to_drawings;
use crate::xlsx_render::{
    Align, DisplayList, DrawCmd, FieldContext, GridGeometry, Margins, PaginateError, PrintMetrics,
    PrintPage, PrintPageBands, PrintPageHeaderFooter, Rect, compose_print_page,
    display_list::scaled, geometry::print_metrics_for_sheet, paginate, paper_size_pixels,
    place_command, render_print_header_footer, track_sizes_pt, with_print_layout_input,
};

/// The dots an inch the grid is laid out at, as Excel prints.
const DPI: f32 = 72.0;

#[derive(Default)]
pub(super) struct Printing {
    plans: BTreeMap<usize, Plan>,
    file_name: String,
    date: String,
    time: String,
}

impl Printing {
    pub(super) fn forget(&mut self, sheet: usize) {
        self.plans.remove(&sheet);
    }
}

struct Plan {
    /// The fonts registered when the grid was measured.
    fonts: usize,
    metrics: PrintMetrics,
    pages: Vec<PrintPage>,
    /// The top of each row and the left of each column, in points.
    tops: Vec<f64>,
    lefts: Vec<f64>,
    margins: Margins,
    headings: Option<(f64, f64)>,
    gridlines: bool,
    black_and_white: bool,
    first_number: u32,
    header_footer: Option<SheetHeaderFooter>,
    /// The page composed last, and what its first drawing left out.
    last: Option<(usize, DisplayList, Vec<String>)>,
    /// What splitting the sheet left out.
    gaps: Vec<String>,
}

/// The extent of the tracks `first..=last`.
fn extent(edges: &[f64], (first, last): (u32, u32)) -> f64 {
    edges[last as usize + 1] - edges[first as usize]
}

fn edges(sizes: &[f64]) -> Vec<f64> {
    std::iter::once(0.0)
        .chain(sizes.iter().scan(0.0, |total, size| {
            *total += size.max(0.0);
            Some(*total)
        }))
        .collect()
}

impl Workbook {
    /// What `&F`, `&D` and `&T` print. They are empty until given.
    pub fn set_print_fields(&mut self, file_name: &str, date: &str, time: &str) {
        self.print.file_name = file_name.into();
        self.print.date = date.into();
        self.print.time = time.into();
        for plan in self.print.plans.values_mut() {
            plan.last = None;
        }
    }

    /// The paper's size in points of each page the sheet prints on, in order.
    pub fn print_pages(&mut self, sheet: usize) -> Result<Vec<(f64, f64)>, Error> {
        let plan = self.plan(sheet)?;
        let sizes = plan
            .pages
            .iter()
            .map(|page| (page.paper.width_pt, page.paper.height_pt))
            .collect();
        self.print.plans.insert(sheet, plan);
        Ok(sizes)
    }

    /// The `width` x `height` pixels whose first is the page's point
    /// `(x, y) / scale`, on white; `scale` is in pixels a point.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_page(
        &mut self,
        sheet: usize,
        page: usize,
        scale: f64,
        x: f64,
        y: f64,
        width: u32,
        height: u32,
    ) -> Result<Drawn, Error> {
        if !(scale.is_finite() && scale > 0.0 && width > 0 && height > 0) {
            return Err(failed("no such region"));
        }
        validate_render_size(width, height).map_err(failed)?;
        let id = self.id(sheet)?;
        let mut plan = self.plan(sheet)?;
        let drawn = if page < plan.pages.len() {
            let limits = self.limits;
            let kept = plan.last.take().filter(|(of, ..)| *of == page);
            view::call(&limits, || {
                let (list, before) = match kept {
                    Some((_, list, gaps)) => (list, Some(gaps)),
                    None => (self.compose(id, &plan, page)?, None),
                };
                let rgba = self.raster(&list, scale, (x, y), (width, height));
                let mut rgba = rgba?;
                if plan.black_and_white {
                    for pixel in rgba.chunks_exact_mut(4) {
                        let luma = (u32::from(pixel[0]) * 299
                            + u32::from(pixel[1]) * 587
                            + u32::from(pixel[2]) * 114)
                            / 1000;
                        pixel[..3].fill(luma as u8);
                    }
                }
                Ok((rgba, list, before))
            })
            .map(|((rgba, list, before), mut gaps)| {
                let of_page = before.unwrap_or_else(|| gaps.clone());
                view::add(&mut gaps, &of_page);
                view::add(&mut gaps, &plan.gaps);
                plan.last = Some((page, list, of_page));
                Drawn { rgba, gaps }
            })
        } else {
            Err(failed("no such page"))
        };
        self.print.plans.insert(sheet, plan);
        drawn
    }

    /// The kept pagination of `sheet`, or a new one. The caller puts it back.
    fn plan(&mut self, sheet: usize) -> Result<Plan, Error> {
        let id = self.id(sheet)?;
        let fonts = self.fonts.registration_count();
        if let Some(plan) = self.print.plans.remove(&sheet)
            && plan.fonts == fonts
        {
            return Ok(plan);
        }
        let limits = self.limits;
        let (mut plan, gaps) = view::call(&limits, || self.paginate_sheet(sheet, id))?;
        plan.gaps = gaps;
        Ok(plan)
    }

    /// The widest digit, the ascent and the descent of a face at `size` pixels.
    fn measure(
        &self,
        family: &str,
        size: f32,
        bold: bool,
        italic: bool,
    ) -> Result<(f32, f32, f32), Error> {
        let data = match self.fonts.font_data(family, bold, italic) {
            Some(data) => data,
            None => exav_render_ooxml::fallback::sheet(),
        };
        let face = Face::from_slice(data, 0).ok_or_else(|| failed("unreadable font"))?;
        let scale = size / face.units_per_em() as f32;
        let digit = ('0'..='9')
            .map(|digit| {
                let mut buffer = UnicodeBuffer::new();
                buffer.add(digit, 0);
                let glyphs = shape(&face, &[], buffer);
                glyphs
                    .glyph_positions()
                    .iter()
                    .map(|position| position.x_advance)
                    .sum::<i32>()
            })
            .max()
            .unwrap_or(0);
        Ok((
            digit as f32 * scale,
            f32::from(face.ascender()) * scale,
            -f32::from(face.descender()) * scale,
        ))
    }

    /// The print areas and titles of a sheet. With no area, everything up to
    /// the last cell, chart or picture; with none of those either, no area.
    fn ranges(&self, id: SheetId, geometry: &GridGeometry) -> Result<SheetPrintRanges, Error> {
        let book = &self.book;
        let model = book.sheet(id).map_err(failed)?;
        let pictures = book.sheet_pictures(id);
        let mut drawn = None;
        grow_to_drawings(
            &mut drawn,
            geometry,
            model
                .charts
                .iter()
                .map(|chart| chart.anchor)
                .chain(pictures.iter().map(|picture| picture.anchor)),
            (0, 0),
            |_| guard::work(1),
        );
        let used = model.used_range();
        // The last row and column that hold anything.
        let end =
            |of: fn(CellRef) -> u32, past: Option<u32>| used.map(|used| of(used.end)).max(past);
        let last_row = end(
            |at| at.row,
            drawn.map(|d| {
                geometry
                    .row_at_y((d.y + d.height).next_down())
                    .min(MAX_ROWS - 1)
            }),
        );
        let last_col = end(
            |at| at.col,
            drawn.map(|d| {
                geometry
                    .col_at_x((d.x + d.width).next_down())
                    .min(MAX_COLS - 1)
            }),
        );
        let mut ranges = parse_print_ranges(&book.model.defined_names, id, &model.name);
        if ranges.print_area.is_empty() {
            if let (Some(row), Some(col)) = (last_row, last_col) {
                let top = used.map(|used| used.start).into_iter();
                let past =
                    drawn.map(|d| CellRef::new(geometry.row_at_y(d.y), geometry.col_at_x(d.x)));
                let start = top.chain(past).fold(CellRef::new(row, col), |a, b| {
                    CellRef::new(a.row.min(b.row), a.col.min(b.col))
                });
                ranges
                    .print_area
                    .push(CellRange::new(start, CellRef::new(row, col)));
            }
        } else {
            // Whole rows or columns end where the content does.
            for area in &mut ranges.print_area {
                if area.start.row == 0 && area.end.row == MAX_ROWS - 1 {
                    area.end.row = last_row.unwrap_or(0);
                }
                if area.start.col == 0 && area.end.col == MAX_COLS - 1 {
                    area.end.col = last_col.unwrap_or(0);
                }
            }
        }
        Ok(ranges)
    }

    fn paginate_sheet(&self, sheet: usize, id: SheetId) -> Result<Plan, Error> {
        let book = &self.book;
        let model = book.sheet(id).map_err(failed)?;
        let styles = &book.model.styles;
        let origin = book.preserved.origins.get(sheet).copied().flatten();
        // The import keeps no sheet XML, so the print settings are read from the part.
        let (setup, header_footer) = book
            .source_package
            .as_ref()
            .zip(origin)
            .and_then(|(package, origin)| {
                let path = package.facts().source_sheet_part(origin)?;
                parse_print_parts(&package.part_bytes(path)?)
            })
            .unwrap_or_default();
        let header_footer = header_footer.as_deref().and_then(parse_header_footer);
        let metrics = print_metrics_for_sheet(model, styles, DPI, |family, size, bold, italic| {
            self.measure(family, size, bold, italic)
        })?;
        // The grid `print_display_list` lays out.
        let geometry = GridGeometry::for_print(model, styles, &metrics);
        let ranges = self.ranges(id, &geometry)?;

        let last = |of: fn(&CellRange) -> u32, titles: Option<(u32, u32)>| {
            let areas = ranges.print_area.iter().map(of);
            areas.chain(titles.map(|(_, last)| last)).max()
        };
        let rows = last(|area| area.end.row, ranges.title_rows).map_or(0, |row| row + 1);
        let cols = last(|area| area.end.col, ranges.title_cols).map_or(0, |col| col + 1);
        let too_large = || failed("the print area is too large");
        // Each area is walked on its own.
        let walked = ranges.print_area.iter().fold(0_u64, |total, area| {
            total
                + u64::from(area.end.row - area.start.row)
                + u64::from(area.end.col - area.start.col)
        });
        let tracks = u64::from(rows) + u64::from(cols);
        if !guard::work(tracks + walked) || !guard::memory(tracks * 16) {
            return Err(too_large());
        }
        let row_sizes = track_sizes_pt((0..=rows).map(|row| geometry.row_y(row)));
        let col_sizes = track_sizes_pt((0..=cols).map(|col| geometry.col_x(col)));
        let split = |most: usize| {
            with_print_layout_input(&setup, &ranges, &row_sizes, &col_sizes, most, |input| {
                (paginate(&input), input.margins, input.headings)
            })
        };
        // With no page allowed, the error says how many there are.
        let (count, margins, headings) = split(0);
        let count = match count {
            Ok(_) => 0,
            Err(PaginateError::TooManyPages { pages, .. }) => pages,
            Err(error) => return Err(failed(error)),
        };
        let most = self.limits.max_pages;
        if most != 0 && count > most {
            return Err(failed(PaginateError::TooManyPages {
                pages: count,
                limit: most,
            }));
        }
        let size = std::mem::size_of::<PrintPage>() as u64;
        if !guard::work(count) || !guard::memory(count.saturating_mul(size)) {
            return Err(too_large());
        }
        let mut pages = split(usize::try_from(count).map_err(failed)?)
            .0
            .map_err(failed)?;
        let (tops, lefts) = (edges(&row_sizes), edges(&col_sizes));
        // Nothing but hidden rows or columns is no page.
        pages.retain(|page| extent(&tops, page.rows) > 0.0 && extent(&lefts, page.cols) > 0.0);
        Ok(Plan {
            fonts: self.fonts.registration_count(),
            metrics,
            pages,
            tops,
            lefts,
            margins,
            headings,
            gridlines: setup.grid_lines && setup.grid_lines_set,
            black_and_white: setup.black_and_white,
            first_number: match setup.first_page_number {
                Some(first) if setup.use_first_page_number => first,
                _ => 1,
            },
            header_footer,
            last: None,
            gaps: Vec::new(),
        })
    }

    fn compose(&self, id: SheetId, plan: &Plan, index: usize) -> Result<DisplayList, Error> {
        let page = &plan.pages[index];
        let band = |rows: Option<(u32, u32)>, cols: Option<(u32, u32)>| {
            let (Some(rows), Some(cols)) = (rows, cols) else {
                return Ok(None);
            };
            if extent(&plan.tops, rows) <= 0.0 || extent(&plan.lefts, cols) <= 0.0 {
                return Ok(None);
            }
            let range = CellRange::new(CellRef::new(rows.0, cols.0), CellRef::new(rows.1, cols.1));
            self.book
                .print_display_list(id, range, &plan.metrics, plan.gridlines)
                .map(Some)
                .map_err(failed)
        };
        let (rows, cols) = (Some(page.rows), Some(page.cols));
        let mut bands = PrintPageBands {
            corner: band(page.repeated_rows, page.repeated_cols)?,
            title_rows: band(page.repeated_rows, cols)?,
            title_cols: band(rows, page.repeated_cols)?,
            body: band(rows, cols)?,
            repeated_size_pt: (
                page.repeated_cols.map_or(0.0, |c| extent(&plan.lefts, c)),
                page.repeated_rows.map_or(0.0, |r| extent(&plan.tops, r)),
            ),
            header_footer: Vec::new(),
        };
        let paper_px = paper_size_pixels(page.paper, DPI as u32);
        if let Some(source) = &plan.header_footer {
            let fields = FieldContext {
                page_number: plan.first_number.saturating_add(index as u32),
                page_count: plan.pages.len() as u32,
                date: self.print.date.clone(),
                time: self.print.time.clone(),
                file_name: self.print.file_name.clone(),
                file_path: String::new(),
                sheet_name: self.book.sheet(id).map_err(failed)?.name.clone(),
            };
            bands.header_footer = render_print_header_footer(
                page,
                paper_px,
                DPI as u32,
                plan.margins,
                PrintPageHeaderFooter {
                    source,
                    page_index: index,
                    fields: &fields,
                    theme: &self.book.model.styles.theme,
                    metrics: &plan.metrics,
                },
            )
            .0;
        }
        // The headings take their place before the bands.
        let mut inner = page.clone();
        if let Some((width, height)) = plan.headings {
            let (width, height) = (width * page.scale, height * page.scale);
            inner.content_origin_pt.0 += width;
            inner.content_origin_pt.1 += height;
            inner.content_size_pt.0 -= width;
            inner.content_size_pt.1 -= height;
        }
        let mut list = compose_print_page(&inner, paper_px, DPI as u32, plan.margins, bands);
        if plan.headings.is_some() {
            headings(&mut list, plan, page, inner.content_origin_pt);
        }
        Ok(list)
    }

    /// The pixels of a region of a composed page.
    fn raster(
        &self,
        page: &DisplayList,
        scale: f64,
        (x, y): (f64, f64),
        (width, height): (u32, u32),
    ) -> Result<Vec<u8>, Error> {
        let mut list = scaled(page.clone(), scale as f32);
        let (x, y) = (x as f32, y as f32);
        let region = Rect {
            x: -x,
            y: -y,
            w: x + width as f32,
            h: y + height as f32,
        };
        list.commands = list
            .commands
            .into_iter()
            .filter_map(|command| place_command(command, region))
            .collect();
        (list.width, list.height) = (width as f32, height as f32);
        let media: Vec<(&str, Vec<u8>)> = list
            .commands
            .iter()
            .filter_map(|command| match command {
                DrawCmd::Image { asset_id, .. } => Some(&**asset_id),
                _ => None,
            })
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .filter_map(|asset| Some((asset, self.book.media_bytes(asset).ok()?)))
            .collect();
        let images: crate::xlsx_raster::ImageMap<'_> = media
            .iter()
            .map(|(asset, bytes)| (*asset, bytes.as_slice()))
            .collect();
        let pixmap =
            crate::xlsx_raster::render_pixmap(&list, &self.fonts, &images).map_err(failed)?;
        Ok(view::straight(pixmap.data().to_vec()))
    }
}

/// Draws the row numbers and column letters of a page left of and above the
/// cells, which start at `(left, top)`.
fn headings(list: &mut DisplayList, plan: &Plan, page: &PrintPage, (left, top): (f64, f64)) {
    let Some((width, height)) = plan.headings else {
        return;
    };
    let scale = page.scale;
    let (width, height) = (width * scale, height * scale);
    let (paper, margins) = (page.paper, plan.margins);
    let printable = Rect {
        x: margins.left as f32,
        y: margins.top as f32,
        w: (paper.width_pt - margins.left - margins.right) as f32 + 1.0,
        h: (paper.height_pt - margins.top - margins.bottom) as f32 + 1.0,
    };
    // A font size is in points, and a pixel here is a point, not 96/72 of one.
    let size = f64::from(plan.metrics.font_size_pt) * scale;
    let mut cell = |x: f64, y: f64, w: f64, h: f64, label: String| {
        if !guard::work(5) || !guard::memory(5 * std::mem::size_of::<DrawCmd>() as u64) {
            return;
        }
        let (x, y, w, h) = (x as f32, y as f32, w as f32, h as f32);
        for (x1, y1, x2, y2) in [
            (x, y, x + w, y),
            (x, y + h, x + w, y + h),
            (x, y, x, y + h),
            (x + w, y, x + w, y + h),
        ] {
            list.commands.push(DrawCmd::Line {
                x1,
                y1,
                x2,
                y2,
                width: 0.75,
                color: "#000000".into(),
                style: None,
                rail: None,
                clip: Some(printable),
            });
        }
        if label.is_empty() {
            return;
        }
        list.commands.push(DrawCmd::Text {
            x: x + w / 2.0,
            y: y + h / 2.0 + size as f32 * 0.35,
            text: label.into(),
            font_size: size as f32 * 0.75,
            color: "#000000".into(),
            clip: Rect { x, y, w, h },
            align: Align::Center,
            bold: false,
            italic: false,
            underline: false,
            underline_style: None,
            strike: false,
            highlight: None,
            dashed_underline: false,
            font_family: Some(plan.metrics.font_family.as_str().into()),
            number_format: None,
            ghost: false,
            chart: false,
            rotation_deg: None,
            rotation_box: None,
            rotation_valign: None,
            stacked: false,
            wrap: None,
            runs: Vec::new(),
        });
    };
    cell(left - width, top - height, width, height, String::new());
    let tracks = |titles: Option<(u32, u32)>, body: (u32, u32)| {
        titles
            .into_iter()
            .flat_map(|(first, last)| first..=last)
            .chain(body.0..=body.1)
    };
    let mut x = left;
    for col in tracks(page.repeated_cols, page.cols) {
        let w = extent(&plan.lefts, (col, col)) * scale;
        if w > 0.0 {
            cell(x, top - height, w, height, col_to_letters(col));
            x += w;
        }
    }
    let mut y = top;
    for row in tracks(page.repeated_rows, page.rows) {
        let h = extent(&plan.tops, (row, row)) * scale;
        if h > 0.0 {
            cell(left - width, y, width, h, (row + 1).to_string());
            y += h;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xlsx_render::PaperSize;

    /// A page can hold a million rows, each with its number.
    #[test]
    fn the_headings_of_a_page_are_held_to_the_memory_limit() {
        let rows = 1000;
        let page = PrintPage {
            area_index: 0,
            paper: PaperSize::LETTER,
            scale: 1.0,
            content_origin_pt: (60.0, 60.0),
            content_size_pt: (50.0, 10.0),
            rows: (0, rows - 1),
            cols: (0, 0),
            repeated_rows: None,
            repeated_cols: None,
        };
        let plan = Plan {
            fonts: 0,
            metrics: PrintMetrics {
                dpi: DPI,
                max_digit_width: 6.0,
                default_row_height_pt: 0.01,
                default_column_width: None,
                font_size_pt: 11.0,
                font_family: "Calibri".into(),
                font_ascent: 10.0,
                font_descent: 3.0,
            },
            pages: vec![page.clone()],
            tops: (0..=rows).map(|row| f64::from(row) * 0.01).collect(),
            lefts: vec![0.0, 50.0],
            margins: Margins::EXCEL_NORMAL,
            headings: Some((20.0, 15.0)),
            gridlines: false,
            black_and_white: false,
            first_number: 1,
            header_footer: None,
            last: None,
            gaps: Vec::new(),
        };
        let drawn = |file_memory| {
            let limits = guard::Limits {
                file_memory,
                ..guard::Limits::OFF
            };
            guard::file(limits, || {
                let bands = PrintPageBands::default();
                let mut list = compose_print_page(&page, (612, 792), 72, plan.margins, bands);
                headings(&mut list, &plan, &page, page.content_origin_pt);
                list.commands.len()
            })
        };
        let (all, report) = drawn(None);
        assert!(all > 5 * rows as usize && !report.is_partial());
        let (some, report) = drawn(Some(100_000));
        assert!(some < 1000 && report.is_partial(), "{some}");
    }
}
