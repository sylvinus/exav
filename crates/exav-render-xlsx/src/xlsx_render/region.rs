// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! range -> viewport helpers: turn a cell range (or a sheet's used range) into
//! the content-pixel rectangle the display list is built for.

use exav_render_ooxml::ooxml_drawingml::chart::PlotRect;
use crate::xlsx_model::styles::Stylesheet;
use crate::xlsx_model::workbook::Sheet;
use crate::xlsx_model::{CellRange, CellRef, ChartAnchor};

use crate::xlsx_render::Viewport;
use crate::xlsx_render::chart::resolve_chart_anchor;
use crate::xlsx_render::geometry::GridGeometry;

/// content-pixel rectangle spanning an inclusive cell range, with the viewport
/// origin at the range's top-left.
pub fn viewport_for_range(sheet: &Sheet, styles: &Stylesheet, range: CellRange) -> Viewport {
    let geom = GridGeometry::new(sheet, styles);
    viewport_for_range_with_geometry(&geom, range)
}

#[doc(hidden)]
pub fn viewport_for_range_with_geometry(geom: &GridGeometry, range: CellRange) -> Viewport {
    let x = geom.col_x(range.start.col);
    let y = geom.row_y(range.start.row);
    let right = geom.col_x(range.end.col + 1);
    let bottom = geom.row_y(range.end.row + 1);
    Viewport {
        x,
        y,
        width: right - x,
        height: bottom - y,
    }
}

/// content-pixel rectangle spanning the sheet's whole used range; an empty
/// sheet falls back to a1:z50, matching `xlsx-wasm`'s `sheet_info` default extent.
pub fn viewport_for_used_range(sheet: &Sheet, styles: &Stylesheet) -> Viewport {
    viewport_for_used_range_within(sheet, styles, |_| true)
}

/// [`viewport_for_used_range`], but a chart only widens the frame while `fits`
/// accepts the widened rectangle. A chart parked far below the data would
/// otherwise inflate the frame past a renderer's limits and take the whole
/// render down with it; declining it leaves the chart out of frame instead,
/// exactly as a chart past the edge of an explicit viewport already is.
///
/// Charts are offered in sheet order, so of two that fit alone but not together
/// the earlier one wins. A used range `fits` already rejects grows no further.
pub fn viewport_for_used_range_within(
    sheet: &Sheet,
    styles: &Stylesheet,
    fits: impl FnMut(&Viewport) -> bool,
) -> Viewport {
    let geometry = GridGeometry::new(sheet, styles);
    viewport_for_used_range_with_geometry(sheet, &geometry, fits)
}

#[doc(hidden)]
pub fn viewport_for_used_range_with_geometry(
    sheet: &Sheet,
    geometry: &GridGeometry,
    fits: impl FnMut(&Viewport) -> bool,
) -> Viewport {
    let range = sheet.used_range().unwrap_or_else(empty_sheet_range);
    let mut viewport = Some(viewport_for_range_with_geometry(geometry, range));
    grow_to_drawings(
        &mut viewport,
        geometry,
        sheet.charts.iter().map(|chart| chart.anchor),
        sheet
            .freeze_pane
            .map_or((0, 0), |pane| (pane.rows, pane.cols)),
        fits,
    );
    viewport.expect("used range initializes the viewport")
}

pub(crate) fn empty_sheet_range() -> CellRange {
    CellRange::new(CellRef::new(0, 0), CellRef::new(49, 25))
}

pub(crate) fn grow_to_drawings(
    viewport: &mut Option<Viewport>,
    geometry: &GridGeometry,
    anchors: impl IntoIterator<Item = ChartAnchor>,
    (frozen_rows, frozen_cols): (u32, u32),
    mut fits: impl FnMut(&Viewport) -> bool,
) {
    for anchor in anchors {
        let Ok(anchor) = resolve_chart_anchor(anchor, geometry, frozen_rows, frozen_cols) else {
            continue;
        };
        let grown = viewport.map_or_else(
            || Viewport {
                x: anchor.rect.x as f32,
                y: anchor.rect.y as f32,
                width: anchor.rect.w as f32,
                height: anchor.rect.h as f32,
            },
            |viewport| grown_to(viewport, anchor.rect),
        );
        if fits(&grown) {
            *viewport = Some(grown);
        }
    }
}

/// `viewport` widened to take in a chart's content-pixel rectangle.
fn grown_to(viewport: Viewport, rect: PlotRect) -> Viewport {
    let viewport_right = viewport.x + viewport.width;
    let viewport_bottom = viewport.y + viewport.height;
    let left = viewport.x.min(rect.x as f32);
    let top = viewport.y.min(rect.y as f32);
    Viewport {
        x: left,
        y: top,
        width: viewport_right.max((rect.x + rect.w) as f32) - left,
        height: viewport_bottom.max((rect.y + rect.h) as f32) - top,
    }
}

