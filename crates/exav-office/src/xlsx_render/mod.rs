// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! grid geometry and the target-agnostic display list: turns a workbook
//! viewport into draw commands. never imports canvas, dom, or any raster backend.

pub mod chart;
pub mod display_list;
mod fmath;
pub mod geometry;
mod header_footer_layout;
pub mod hit;
pub mod number_format;
mod paginate;
mod picture;
mod print_header_footer;
mod print_layout;
mod print_page;
pub mod region;
mod table_style;
pub mod text_runs;
pub mod wrap;

pub use exav_office_base::ooxml_drawingml::GeometryPathCommand;
use std::sync::Arc;
pub use crate::xlsx_model::{PatternType, RunUnderline};

use hashbrown::HashMap;
use exav_office_base::ooxml_drawingml::chart::ChartSpace;
use std::collections::BTreeMap;
use std::ops::{Range, RangeInclusive};

use serde::{Deserialize, Serialize};

use crate::xlsx_model::numfmt::{builtin_format_code, format_value};
use crate::xlsx_model::styles::{BorderEdge, BorderStyle, FormatCode, Stylesheet};
use crate::xlsx_model::value::CellValue;
use crate::xlsx_model::workbook::{ColumnDefaults, Hyperlink, Sheet};
use crate::xlsx_model::{
    CellRange, CellRef, DifferentialFormat, Fill, HAlign, MAX_COLS, MAX_ROWS, RichRun, SheetChart,
    SheetId, SheetPicture, Table, VAlign, Workbook,
};

use table_style::SheetTables;

pub use chart::{
    AnchorError, ChartResize, MAX_CHART_OPS_PER_FRAME, MIN_CHART_EXTENT_PX, RenderError,
    ResolvedChartAnchor, chart_regions, moved_chart_anchor, resized_chart_anchor,
    resolve_chart_anchor,
};
pub use display_list::{
    Align, ChartA11yAttrs, ChartRegion, DisplayList, DrawCmd, GridMeta, HyperlinkRegion, ImageCrop,
    PathStroke, Rect, TextRun, TextRunBaseline, TextValign, TextWrap, border_dash, scaled,
};
pub use geometry::{
    GridGeometry, PrintMetrics, autofit_relevant, declared_row_height, default_col_width,
};
pub use header_footer_layout::{
    FieldContext, HeaderFooterAnchor, HeaderFooterFrame, HeaderFooterFrames, HeaderFooterLine,
    HeaderFooterMargins, HeaderFooterRaw, HeaderFooterRun, HeaderFooterSet, RunText, Underline,
    header_footer_for_page, parse_header_footer_runs, place_header_footer, resolve_fields,
    section_lines,
};
pub use hit::chart_at_point;
pub use number_format::{NumberFormatLayout, paint_number_format};
pub use paginate::{
    Margins, PageOrder, PaginateError, PaperSize, PrintLayoutInput, PrintPage, PrintScaling,
    paginate, paper_size_for_code, parse_paper_dimension,
};
pub use print_header_footer::{PrintPageHeaderFooter, render_print_header_footer};
pub use print_layout::{select_print_worksheet, with_print_layout_input, worksheet_print_ranges};
pub use print_page::{PrintPageBands, compose_print_page, paper_size_pixels, track_sizes_pt};
pub(crate) use print_page::place_command;
pub use region::{viewport_for_range, viewport_for_used_range, viewport_for_used_range_within};
pub use text_runs::{TextPiece, has_right_to_left, run_pieces, wrap_run_lines};

/// The source runs of the text stored in a cell, as UTF-8 byte ranges into
/// it, or `None` when it has none.
pub type CellTextRuns<'r> = dyn Fn(CellRef) -> Option<&'r [RichRun]> + 'r;

/// a scrolled window in pixels; `x`/`y` offset the non-frozen body.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Viewport {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

const BACKGROUND_COLOR: &str = "#ffffff";
const GRIDLINE_COLOR: &str = "#d4d4d4";
const TEXT_COLOR: &str = "#000000";
const BORDER_COLOR: &str = "#000000";
const PANE_DIVIDER_COLOR: &str = "#8a8a8a";
const HYPERLINK_COLOR: &str = "#0563c1";
const GRIDLINE_WIDTH: f32 = 1.0;
const PANE_DIVIDER_WIDTH: f32 = 2.0;
const FONT_SIZE_PT: f32 = 11.0;
const TEXT_PAD_PX: f32 = 2.0;
/// Excel's largest indent level.
const MAX_INDENT: u32 = 255;
// rough calibri-like ascent/descent as fractions of the font size.
const ASCENT_RATIO: f32 = 0.7;
const DESCENT_RATIO: f32 = 0.2;

// ghost pair colors, matching the docx revision palette (del struck / ins).
const GHOST_DEL_COLOR: &str = "#c62828";
const GHOST_INS_COLOR: &str = "#2e7d32";
const GHOST_DEL_HIGHLIGHT: &str = "#c628281a";
const GHOST_INS_HIGHLIGHT: &str = "#2e7d321a";
// conservative per-char advance estimate as a fraction of the font size.
const GHOST_CHAR_W_RATIO: f32 = 0.6;
const GHOST_GAP_PX: f32 = 6.0;
const GHOST_MIN_SCALE: f32 = 0.6;
const GHOST_FIT_EPSILON_PX: f32 = 1e-3;

/// Conditional-format effects by `(row, col)`, painted over the cells' own
/// fill, font color, bold and italic.
pub type CellFormats = BTreeMap<(u32, u32), Arc<DifferentialFormat>>;

/// a pending edit rendered as a ghost pair in place of the cell's committed
/// text: `old_text` struck in red, `new_text` in green.
#[derive(Debug, Clone, PartialEq)]
pub struct GhostEdit {
    pub row: u32,
    pub col: u32,
    pub old_text: String,
    pub new_text: String,
    pub alignment_value: CellValue,
}

struct GhostFont {
    size: f32,
    family: Option<Arc<str>>,
    bold: bool,
    italic: bool,
    underline: bool,
    underline_style: Option<RunUnderline>,
}

#[derive(Clone, Copy)]
struct AxisTrack {
    index: u32,
    raw_start: f32,
    /// full track size in sheet px, before the frozen pane or the viewport clips it
    raw_size: f32,
    start: f32,
    end: f32,
    pinned: bool,
}

struct AxisLayout {
    tracks: Vec<AxisTrack>,
    ranges: Vec<Range<u32>>,
    divider: Option<f32>,
    frozen: u32,
    scroll: f32,
    print_extent: Option<f32>,
    truncated: bool,
}

#[derive(Clone, Copy)]
struct AxisSpan {
    raw_start: f32,
    raw_end: f32,
    start: f32,
    end: f32,
}

impl AxisLayout {
    #[allow(clippy::too_many_arguments)]
    fn new<I: Iterator<Item = (u32, u32)>>(
        limit: u32,
        last_sized: Option<u32>,
        frozen: u32,
        scroll: f32,
        extent: f32,
        edge: impl Fn(u32) -> f32,
        at: impl Fn(f32) -> u32,
        hidden: impl Fn(RangeInclusive<u32>) -> I,
        max_tracks: usize,
    ) -> Self {
        let frozen = frozen.min(limit);
        let scroll = if frozen > 0 { scroll.max(0.0) } else { scroll };
        let frozen_extent = edge(frozen);
        let mut tracks = Vec::new();
        let mut truncated = false;
        if frozen > 0 {
            for index in visible_indices(0..frozen, &hidden) {
                let start = edge(index);
                if start >= extent {
                    break;
                }
                if tracks.len() == max_tracks {
                    truncated = true;
                    break;
                }
                tracks.push(AxisTrack {
                    index,
                    raw_start: start,
                    raw_size: edge(index + 1) - start,
                    start,
                    end: edge(index + 1),
                    pinned: true,
                });
            }
        }

        let sheet_extent = edge(limit);
        if let Some(last_sized) = last_sized
            && frozen < limit
            && frozen_extent < extent
            && sheet_extent - scroll > frozen_extent
        {
            let body_extent = extent - frozen_extent;
            let origin = frozen_extent + scroll;
            let end = last_sized.max(frozen);
            let first = at(origin).max(frozen).min(end);
            let last = at((origin + body_extent).min(sheet_extent))
                .max(first)
                .min(end);
            for index in visible_indices(first..last + 1, &hidden) {
                if tracks.len() == max_tracks {
                    truncated = true;
                    break;
                }
                let raw_start = edge(index) - scroll;
                let raw_end = edge(index + 1) - scroll;
                tracks.push(AxisTrack {
                    index,
                    raw_start,
                    raw_size: raw_end - raw_start,
                    start: if frozen > 0 {
                        raw_start.max(frozen_extent)
                    } else {
                        raw_start
                    },
                    end: raw_end,
                    pinned: false,
                });
            }
        }

        let mut ranges: Vec<Range<u32>> = Vec::new();
        for track in &tracks {
            match ranges.last_mut() {
                Some(range) if range.end == track.index => range.end += 1,
                _ => ranges.push(track.index..track.index + 1),
            }
        }
        Self {
            tracks,
            ranges,
            divider: (frozen > 0 && frozen_extent < extent).then_some(frozen_extent),
            frozen,
            scroll,
            print_extent: None,
            truncated,
        }
    }

    fn start(&self) -> u32 {
        self.tracks.first().map_or(0, |track| track.index)
    }

    fn indices(&self) -> Option<Vec<u32>> {
        let start = self.start();
        self.tracks
            .iter()
            .enumerate()
            .any(|(offset, track)| track.index != start + offset as u32)
            .then(|| self.tracks.iter().map(|track| track.index).collect())
    }

    fn offsets(&self) -> Vec<f32> {
        let Some(first) = self.tracks.first() else {
            return Vec::new();
        };
        std::iter::once(first.start)
            .chain(self.tracks.iter().map(|track| track.end))
            .collect()
    }

    /// full track sizes, parallel to `offsets`: independent of scroll and of a
    /// frozen pane clipping the track's leading edge.
    fn sizes(&self) -> Vec<f32> {
        self.tracks.iter().map(|track| track.raw_size).collect()
    }

    fn contains(&self, index: u32) -> bool {
        self.tracks
            .binary_search_by_key(&index, |track| track.index)
            .is_ok()
    }

    fn intersects(&self, start: u32, end: u32) -> bool {
        self.ranges
            .iter()
            .any(|range| range.start <= end && range.end > start)
    }

    fn span(&self, start: u32, end: u32, edge: impl Fn(u32) -> f32) -> Option<AxisSpan> {
        if let Some(extent) = self.print_extent {
            if !self.intersects(start, end) {
                return None;
            }
            let raw_start = edge(start) - self.scroll;
            let raw_end = edge(end.saturating_add(1)) - self.scroll;
            let start = raw_start.max(0.0);
            let end = raw_end.min(extent);
            return (end > start).then_some(AxisSpan {
                raw_start,
                raw_end,
                start,
                end,
            });
        }
        let first = self.tracks.partition_point(|track| track.index < start);
        let track = *self.tracks.get(first)?;
        if track.index > end || edge(start) != edge(track.index) {
            return None;
        }
        let raw_end = if track.pinned {
            edge(end.saturating_add(1).min(self.frozen))
        } else {
            edge(end.saturating_add(1)) - self.scroll
        };
        Some(AxisSpan {
            raw_start: track.raw_start,
            raw_end,
            start: track.start,
            end: if self.truncated {
                raw_end.min(self.tracks.last()?.end)
            } else {
                raw_end
            },
        })
    }
}

fn visible_indices<I: Iterator<Item = (u32, u32)>>(
    range: Range<u32>,
    hidden: impl FnOnce(RangeInclusive<u32>) -> I,
) -> impl Iterator<Item = u32> {
    let mut next = range.start;
    let end = range.end;
    let spans = (!range.is_empty()).then(|| hidden(range.start..=end - 1));
    spans
        .into_iter()
        .flatten()
        .chain(std::iter::once((end, end)))
        .flat_map(move |(first, last)| {
            let visible = next..first;
            next = last + 1;
            visible
        })
}

fn merge_grid_intervals(
    axis: &AxisLayout,
    start: u32,
    end: u32,
    edge: impl Fn(u32) -> f32,
) -> Vec<(f32, f32)> {
    let split = axis.tracks.partition_point(|track| track.pinned);
    [&axis.tracks[..split], &axis.tracks[split..]]
        .into_iter()
        .filter_map(|tracks| {
            let first = tracks.first()?;
            let last = tracks.last()?;
            if start > last.index || end < first.index {
                return None;
            }
            let scroll = if first.pinned { 0.0 } else { axis.scroll };
            let lower = (edge(start.max(first.index)) - scroll).max(first.start);
            let upper = (edge(end.saturating_add(1).min(last.index + 1)) - scroll).min(last.end);
            (upper > lower).then_some((lower, upper))
        })
        .collect()
}

fn emit_grid_segments(
    merges: &[CellRange],
    geometry: &GridGeometry,
    rows: &AxisLayout,
    cols: &AxisLayout,
    print: Option<&PrintMetrics>,
    color: Arc<str>,
) -> Vec<DrawCmd> {
    if (rows.tracks.is_empty()
        && geometry.row_y(MAX_ROWS) - rows.scroll <= geometry.row_y(rows.frozen))
        || (cols.tracks.is_empty()
            && geometry.col_x(MAX_COLS) - cols.scroll <= geometry.col_x(cols.frozen))
    {
        return Vec::new();
    }
    let merges: Vec<_> = merges
        .iter()
        .filter(|range| {
            rows.intersects(range.start.row, range.end.row)
                && cols.intersects(range.start.col, range.end.col)
        })
        .collect();
    let offset = print.map_or(0.0, |metrics| 48.0 / metrics.dpi);
    let width = print.map_or(GRIDLINE_WIDTH, |metrics| 96.0 / metrics.dpi);
    let mut commands = Vec::new();
    for vertical in [true, false] {
        let (axis, across) = if vertical { (cols, rows) } else { (rows, cols) };
        let axis_edge = |index| {
            if vertical {
                geometry.col_x(index)
            } else {
                geometry.row_y(index)
            }
        };
        let across_edge = |index| {
            if vertical {
                geometry.row_y(index)
            } else {
                geometry.col_x(index)
            }
        };
        let Some(first) = axis.tracks.first() else {
            continue;
        };
        let boundaries: Vec<_> = std::iter::once((first.index, first.start, first.pinned))
            .chain(
                axis.tracks
                    .iter()
                    .map(|track| (track.index + 1, track.end, track.pinned)),
            )
            .collect();
        let mut blocked: HashMap<u32, Vec<(f32, f32)>> = HashMap::new();
        for range in &merges {
            let (start, end, across_start, across_end) = if vertical {
                (
                    range.start.col,
                    range.end.col,
                    range.start.row,
                    range.end.row,
                )
            } else {
                (
                    range.start.row,
                    range.end.row,
                    range.start.col,
                    range.end.col,
                )
            };
            let intervals = merge_grid_intervals(across, across_start, across_end, across_edge);
            if intervals.is_empty() {
                continue;
            }
            let first = boundaries.partition_point(|&(index, _, _)| index <= start);
            let last = boundaries.partition_point(|&(index, _, _)| index <= end);
            if first >= last {
                continue;
            }
            let lower = axis_edge(start);
            let upper = axis_edge(end.saturating_add(1));
            for &(index, position, pinned) in &boundaries[first..last] {
                let scroll = if pinned { 0.0 } else { axis.scroll };
                let position = position + offset;
                let lower = lower - scroll + offset;
                let upper = upper - scroll + offset;
                if !(lower < position && position < upper) {
                    continue;
                }
                blocked
                    .entry(index)
                    .or_default()
                    .extend_from_slice(&intervals);
            }
        }
        for intervals in blocked.values_mut() {
            intervals.sort_unstable_by(|a, b| a.0.total_cmp(&b.0));
            let mut merged: Vec<(f32, f32)> = Vec::new();
            for &(lower, upper) in intervals.iter() {
                if let Some(last) = merged.last_mut()
                    && lower <= last.1
                {
                    last.1 = last.1.max(upper);
                } else {
                    merged.push((lower, upper));
                }
            }
            *intervals = merged;
        }
        let start = across.tracks.first().map_or(0.0, |track| track.start);
        let end = across.tracks.last().map_or(0.0, |track| track.end);
        for (index, position, _) in boundaries {
            let mut emit = |start: f32, end: f32| {
                let (x1, y1, x2, y2) = if vertical {
                    (position, start, position, end)
                } else {
                    (start, position, end, position)
                };
                commands.push(DrawCmd::Line {
                    x1: x1 + offset,
                    y1: y1 + offset,
                    x2: x2 + offset,
                    y2: y2 + offset,
                    width,
                    color: color.clone(),
                    style: None,
                    rail: None,
                    clip: None,
                });
            };
            let Some(intervals) = blocked.get(&index) else {
                emit(start, end);
                continue;
            };
            let mut cursor = start;
            for &(lower, upper) in intervals {
                if lower >= end {
                    break;
                }
                if upper > cursor {
                    if lower > cursor {
                        emit(cursor, lower);
                    }
                    cursor = cursor.max(upper);
                }
            }
            if cursor < end {
                emit(cursor, end);
            }
        }
    }
    commands
}

fn viewport_axes(
    sheet: &Sheet,
    viewport: &Viewport,
    geometry: &GridGeometry,
    print: bool,
    max_cells: Option<u64>,
) -> (AxisLayout, AxisLayout, u32, u32) {
    let (frozen_rows, frozen_cols) = if print {
        (0, 0)
    } else {
        sheet
            .freeze_pane
            .map_or((0, 0), |pane| (pane.rows, pane.cols))
    };
    let cols_axis = |extent: f32| {
        AxisLayout::new(
            MAX_COLS,
            geometry.last_col_with_width(),
            frozen_cols,
            viewport.x,
            extent,
            |col| geometry.col_x(col),
            |x| geometry.col_at_x(x),
            |cols| sheet.hidden_col_spans(cols),
            usize::MAX,
        )
    };
    let mut cols = cols_axis(viewport.width);
    let cols_off_grid = cols.tracks.is_empty()
        && geometry.col_x(MAX_COLS) - cols.scroll <= geometry.col_x(cols.frozen);
    let mut rows = AxisLayout::new(
        MAX_ROWS,
        geometry.last_row_with_height(),
        frozen_rows,
        viewport.y,
        if cols_off_grid { 0.0 } else { viewport.height },
        |row| geometry.row_y(row),
        |y| geometry.row_at_y(y),
        |rows| sheet.hidden_row_spans(rows),
        max_cells.map_or(usize::MAX, |limit| {
            (limit / cols.tracks.len().max(1) as u64) as usize
        }),
    );
    if rows.tracks.is_empty()
        && geometry.row_y(MAX_ROWS) - rows.scroll <= geometry.row_y(rows.frozen)
    {
        cols = cols_axis(0.0);
    }
    if print {
        rows.print_extent = Some(viewport.height);
        cols.print_extent = Some(viewport.width);
    }
    (rows, cols, frozen_rows, frozen_cols)
}

pub fn visible_merged_ranges_with_geometry(
    sheet: &Sheet,
    viewport: &Viewport,
    geometry: &GridGeometry,
    max_cells: Option<u64>,
) -> Vec<CellRange> {
    let (rows, cols, _, _) = viewport_axes(sheet, viewport, geometry, false, max_cells);
    sheet
        .merges
        .iter()
        .copied()
        .filter(|range| {
            rows.intersects(range.start.row, range.end.row)
                && cols.intersects(range.start.col, range.end.col)
        })
        .collect()
}

fn viewport_for_axes(viewport: &Viewport, rows: &AxisLayout) -> Viewport {
    Viewport {
        height: if rows.truncated {
            rows.tracks.last().map_or(0.0, |track| track.end)
        } else {
            viewport.height
        },
        ..*viewport
    }
}

#[doc(hidden)]
pub fn display_viewport_with_geometry(
    sheet: &Sheet,
    viewport: &Viewport,
    geometry: &GridGeometry,
    max_cells: u64,
) -> Viewport {
    let (rows, _, _, _) = viewport_axes(sheet, viewport, geometry, false, Some(max_cells));
    viewport_for_axes(viewport, &rows)
}

#[derive(Clone, Copy)]
struct CellBox {
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    /// the height of the whole row or merged area, also where a frozen pane
    /// cuts `h`.
    whole_h: f32,
    clip: Rect,
}

/// Builds a display list for one worksheet viewport, with every chart drawn as
/// a placeholder because no chart source is supplied.
pub fn build_display_list(
    wb: &Workbook,
    sheet: SheetId,
    viewport: &Viewport,
) -> Result<DisplayList, RenderError> {
    build_display_list_with_ghosts(wb, sheet, viewport, &[])
}

/// [`build_display_list`] with the source runs of each cell's text: a cell
/// that paints its stored text as it is paints its runs.
pub fn build_display_list_with_text_runs(
    wb: &Workbook,
    sheet: SheetId,
    viewport: &Viewport,
    text_runs: Option<&CellTextRuns<'_>>,
) -> Result<DisplayList, RenderError> {
    build_frame_with_text_runs(
        wb,
        sheet,
        viewport,
        &[],
        &[],
        |chart| {
            Err::<ChartSpace, _>(RenderError::ChartSourceUnavailable {
                part: chart.part.clone(),
            })
        },
        None,
        text_runs,
    )
}

/// Builds a chart-placeholder display list with pending edit ghosts.
pub fn build_display_list_with_ghosts(
    wb: &Workbook,
    sheet: SheetId,
    viewport: &Viewport,
    ghosts: &[GhostEdit],
) -> Result<DisplayList, RenderError> {
    build_display_list_with_charts_and_ghosts(wb, sheet, viewport, ghosts, |chart| {
        Err::<ChartSpace, _>(RenderError::ChartSourceUnavailable {
            part: chart.part.clone(),
        })
    })
}

/// Builds a display list using a lazy chart-part resolver.
pub fn build_display_list_with_charts<F, R>(
    wb: &Workbook,
    sheet: SheetId,
    viewport: &Viewport,
    resolver: F,
) -> Result<DisplayList, RenderError>
where
    F: FnMut(&SheetChart) -> Result<R, RenderError>,
    R: Into<Arc<ChartSpace>>,
{
    build_display_list_with_charts_and_ghosts(wb, sheet, viewport, &[], resolver)
}

/// Builds a display list with charts and pending edit ghosts.
pub fn build_display_list_with_charts_and_ghosts<F, R>(
    wb: &Workbook,
    sheet: SheetId,
    viewport: &Viewport,
    ghosts: &[GhostEdit],
    resolver: F,
) -> Result<DisplayList, RenderError>
where
    F: FnMut(&SheetChart) -> Result<R, RenderError>,
    R: Into<Arc<ChartSpace>>,
{
    build_frame(wb, sheet, viewport, ghosts, &[], resolver, None)
}

#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn build_display_list_with_geometry<F, R>(
    wb: &Workbook,
    sheet: SheetId,
    viewport: &Viewport,
    ghosts: &[GhostEdit],
    geometry: &GridGeometry,
    max_cells: Option<u64>,
    pictures: &[SheetPicture],
    resolver: F,
) -> Result<DisplayList, RenderError>
where
    F: FnMut(&SheetChart) -> Result<R, RenderError>,
    R: Into<Arc<ChartSpace>>,
{
    build_display_list_with_geometry_and_formats(
        wb,
        sheet,
        viewport,
        ghosts,
        geometry,
        max_cells,
        pictures,
        None,
        resolver,
        |_, _| CellFormats::new(),
    )
}

/// [`build_display_list_with_geometry`] with the source runs of each cell's
/// text.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn build_display_list_with_geometry_and_text_runs<F, R>(
    wb: &Workbook,
    sheet: SheetId,
    viewport: &Viewport,
    ghosts: &[GhostEdit],
    geometry: &GridGeometry,
    max_cells: Option<u64>,
    pictures: &[SheetPicture],
    text_runs: Option<&CellTextRuns<'_>>,
    resolver: F,
) -> Result<DisplayList, RenderError>
where
    F: FnMut(&SheetChart) -> Result<R, RenderError>,
    R: Into<Arc<ChartSpace>>,
{
    build_display_list_with_geometry_and_formats(
        wb,
        sheet,
        viewport,
        ghosts,
        geometry,
        max_cells,
        pictures,
        text_runs,
        resolver,
        |_, _| CellFormats::new(),
    )
}

/// [`build_display_list_with_geometry_and_text_runs`] whose `formats`
/// receives the visible row and column ranges and returns the
/// conditional-format effects of the cells inside them.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn build_display_list_with_geometry_and_formats<F, R>(
    wb: &Workbook,
    sheet: SheetId,
    viewport: &Viewport,
    ghosts: &[GhostEdit],
    geometry: &GridGeometry,
    max_cells: Option<u64>,
    pictures: &[SheetPicture],
    text_runs: Option<&CellTextRuns<'_>>,
    resolver: F,
    formats: impl FnOnce(&[Range<u32>], &[Range<u32>]) -> CellFormats,
) -> Result<DisplayList, RenderError>
where
    F: FnMut(&SheetChart) -> Result<R, RenderError>,
    R: Into<Arc<ChartSpace>>,
{
    build_frame_with_geometry(
        wb,
        sheet,
        viewport,
        ghosts,
        pictures,
        resolver,
        None,
        Some(geometry),
        max_cells,
        text_runs,
        formats,
    )
}

/// [`build_print_display_list_with_charts`] with the source runs of each
/// cell's text.
#[allow(clippy::too_many_arguments)]
pub fn build_print_display_list_with_text_runs<F, R>(
    wb: &Workbook,
    sheet: SheetId,
    viewport: &Viewport,
    metrics: &PrintMetrics,
    gridlines: bool,
    pictures: &[SheetPicture],
    text_runs: Option<&CellTextRuns<'_>>,
    resolver: F,
) -> Result<DisplayList, RenderError>
where
    F: FnMut(&SheetChart) -> Result<R, RenderError>,
    R: Into<Arc<ChartSpace>>,
{
    build_frame_with_text_runs(
        wb,
        sheet,
        viewport,
        &[],
        pictures,
        resolver,
        Some((metrics, gridlines)),
        text_runs,
    )
}

pub fn build_print_display_list_with_charts<F, R>(
    wb: &Workbook,
    sheet: SheetId,
    viewport: &Viewport,
    metrics: &PrintMetrics,
    gridlines: bool,
    pictures: &[SheetPicture],
    resolver: F,
) -> Result<DisplayList, RenderError>
where
    F: FnMut(&SheetChart) -> Result<R, RenderError>,
    R: Into<Arc<ChartSpace>>,
{
    build_print_display_list_with_text_runs(
        wb, sheet, viewport, metrics, gridlines, pictures, None, resolver,
    )
}

#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn build_print_display_list_with_geometry<F, R>(
    wb: &Workbook,
    sheet: SheetId,
    viewport: &Viewport,
    geometry: &GridGeometry,
    metrics: &PrintMetrics,
    gridlines: bool,
    pictures: &[SheetPicture],
    text_runs: Option<&CellTextRuns<'_>>,
    resolver: F,
    formats: impl FnOnce(&[Range<u32>], &[Range<u32>]) -> CellFormats,
) -> Result<DisplayList, RenderError>
where
    F: FnMut(&SheetChart) -> Result<R, RenderError>,
    R: Into<Arc<ChartSpace>>,
{
    build_frame_with_geometry(
        wb,
        sheet,
        viewport,
        &[],
        pictures,
        resolver,
        Some((metrics, gridlines)),
        Some(geometry),
        None,
        text_runs,
        formats,
    )
}

fn build_frame<F, R>(
    wb: &Workbook,
    sheet: SheetId,
    viewport: &Viewport,
    ghosts: &[GhostEdit],
    pictures: &[SheetPicture],
    resolver: F,
    print: Option<(&PrintMetrics, bool)>,
) -> Result<DisplayList, RenderError>
where
    F: FnMut(&SheetChart) -> Result<R, RenderError>,
    R: Into<Arc<ChartSpace>>,
{
    build_frame_with_text_runs(wb, sheet, viewport, ghosts, pictures, resolver, print, None)
}

#[allow(clippy::too_many_arguments)]
fn build_frame_with_text_runs<F, R>(
    wb: &Workbook,
    sheet: SheetId,
    viewport: &Viewport,
    ghosts: &[GhostEdit],
    pictures: &[SheetPicture],
    resolver: F,
    print: Option<(&PrintMetrics, bool)>,
    text_runs: Option<&CellTextRuns<'_>>,
) -> Result<DisplayList, RenderError>
where
    F: FnMut(&SheetChart) -> Result<R, RenderError>,
    R: Into<Arc<ChartSpace>>,
{
    let geometry = wb.sheet(sheet).map(|sheet| {
        print.map_or_else(
            || GridGeometry::new(sheet, &wb.styles),
            |(metrics, _)| GridGeometry::for_print(sheet, &wb.styles, metrics),
        )
    });
    build_frame_with_geometry(
        wb,
        sheet,
        viewport,
        ghosts,
        pictures,
        resolver,
        print,
        geometry.as_ref(),
        None,
        text_runs,
        |_, _| CellFormats::new(),
    )
}

#[allow(clippy::too_many_arguments)]
fn build_frame_with_geometry<F, R>(
    wb: &Workbook,
    sheet: SheetId,
    viewport: &Viewport,
    ghosts: &[GhostEdit],
    pictures: &[SheetPicture],
    mut resolver: F,
    print: Option<(&PrintMetrics, bool)>,
    geometry: Option<&GridGeometry>,
    max_cells: Option<u64>,
    text_runs: Option<&CellTextRuns<'_>>,
    formats: impl FnOnce(&[Range<u32>], &[Range<u32>]) -> CellFormats,
) -> Result<DisplayList, RenderError>
where
    F: FnMut(&SheetChart) -> Result<R, RenderError>,
    R: Into<Arc<ChartSpace>>,
{
    let background_color: Arc<str> = BACKGROUND_COLOR.into();
    let mut commands = Vec::new();

    commands.push(DrawCmd::FillRect {
        x: 0.0,
        y: 0.0,
        w: viewport.width,
        h: viewport.height,
        color: background_color.clone(),
        clip: None,
    });

    let Some(sheet_ref) = wb.sheet(sheet) else {
        return Ok(DisplayList {
            width: viewport.width,
            height: viewport.height,
            commands,
            grid: GridMeta::default(),
            hyperlinks: Vec::new(),
            charts: Vec::new(),
            truncated: false,
        });
    };

    let styles = &wb.styles;
    let theme = &styles.theme;
    let hyperlink_color: Arc<str> = theme.slot(10).unwrap_or(HYPERLINK_COLOR).into();
    let text_color: Arc<str> = TEXT_COLOR.into();
    let gridline_color: Arc<str> = if print.is_some() {
        TEXT_COLOR
    } else {
        GRIDLINE_COLOR
    }
    .into();
    let pane_divider_color: Arc<str> = PANE_DIVIDER_COLOR.into();
    let print_font_family: Option<Arc<str>> = print.map(|(m, _)| m.font_family.as_str().into());
    let fallback_font_family: Arc<str> = print_font_family
        .clone()
        .unwrap_or_else(|| geometry::normal_font_family(styles).into());
    let indent_step = geometry::indent_step_px(styles, print.map(|(m, _)| m));
    let mut fx = FrameStyles::new(styles, sheet_ref, &wb.tables, sheet);
    let geom = geometry.expect("sheet geometry initialized");
    let (rows, cols, frozen_rows, frozen_cols) =
        viewport_axes(sheet_ref, viewport, geom, print.is_some(), max_cells);
    let paint_viewport = viewport_for_axes(viewport, &rows);
    let formats = formats(&rows.ranges, &cols.ranges);

    let grid = GridMeta {
        start_row: rows.start(),
        start_col: cols.start(),
        frozen_rows: (rows.frozen > 0).then_some(rows.frozen),
        frozen_cols: (cols.frozen > 0).then_some(cols.frozen),
        divider_x: cols.divider,
        divider_y: rows.divider,
        hidden_row_spans: sheet_ref.hidden_row_spans(0..=MAX_ROWS - 1).collect(),
        hidden_col_spans: sheet_ref.hidden_col_spans(0..=MAX_COLS - 1).collect(),
        row_indices: rows.indices(),
        col_indices: cols.indices(),
        row_offsets: rows.offsets(),
        col_offsets: cols.offsets(),
        row_sizes: rows.sizes(),
        col_sizes: cols.sizes(),
    };
    let hyperlinks = sheet_ref
        .hyperlinks
        .iter()
        .filter(|link| {
            rows.intersects(link.range.start.row, link.range.end.row)
                && cols.intersects(link.range.start.col, link.range.end.col)
        })
        .map(|link| HyperlinkRegion {
            top: link.range.start.row,
            left: link.range.start.col,
            bottom: link.range.end.row,
            right: link.range.end.col,
            external_target: link.external_target.clone(),
            location: link.location.clone(),
            tooltip: link.tooltip.clone(),
        })
        .collect();
    let link_index = HyperlinkIndex::new(&sheet_ref.hyperlinks);
    let row_hint = match (rows.ranges.first(), rows.ranges.last()) {
        (Some(first), Some(last)) => first.start..=last.end.saturating_sub(1),
        _ => RangeInclusive::new(1, 0),
    };
    let drawn_merges: Vec<CellRange> = sheet_ref
        .merges
        .iter()
        .copied()
        .filter(|merge| {
            rows.intersects(merge.start.row, merge.end.row)
                && cols.intersects(merge.start.col, merge.end.col)
        })
        .collect();
    let merge_index = MergeIndex::new(&drawn_merges, row_hint);
    let mut anchors = visible_anchors(sheet_ref, &rows, &cols, &merge_index);
    for merge in &sheet_ref.merges {
        if (print.is_some()
            || sheet_ref.row_hidden(merge.start.row)
            || sheet_ref.col_hidden(merge.start.col))
            && rows.intersects(merge.start.row, merge.end.row)
            && cols.intersects(merge.start.col, merge.end.col)
            && let Some(cell) = sheet_ref.cell(merge.start)
        {
            anchors.push((merge.start, cell));
        }
    }
    anchors.sort_unstable_by_key(|(at, _)| (at.row, at.col));
    anchors.dedup_by_key(|(at, _)| (at.row, at.col));
    if print.is_some() {
        anchors.retain(|(at, _)| {
            geom.row_y(at.row) < viewport.y + viewport.height
                && geom.col_x(at.col) < viewport.x + viewport.width
        });
    }
    let changed_ghost_cells: std::collections::HashSet<(u32, u32)> = ghosts
        .iter()
        .filter(|g| g.old_text != g.new_text)
        .map(|g| (g.row, g.col))
        .collect();

    let gridlines = print.map_or(!sheet_ref.format.hide_gridlines, |(_, gridlines)| gridlines);
    let grid_commands = if !gridlines {
        Vec::new()
    } else {
        emit_grid_segments(
            &sheet_ref.merges,
            geom,
            &rows,
            &cols,
            print.map(|(metrics, _)| metrics),
            gridline_color,
        )
    };

    if let Some((metrics, gridlines)) = print {
        if gridlines {
            commands.extend(grid_commands.iter().cloned());
        }
        for merge in &sheet_ref.merges {
            if let Some(cell_box) = cell_box(geom, &rows, &cols, &merge_index, merge.start) {
                let inset = 96.0 / metrics.dpi / 2.0;
                commands.push(DrawCmd::FillRect {
                    x: cell_box.x + inset,
                    y: cell_box.y + inset,
                    w: (cell_box.w - 2.0 * inset).max(0.0),
                    h: (cell_box.h - 2.0 * inset).max(0.0),
                    color: background_color.clone(),
                    clip: Some(cell_box.clip),
                });
            }
        }
    }
    if print.is_none() {
        commands.extend(grid_commands);
    }

    emit_inherited_fills(
        &mut commands,
        sheet_ref,
        &mut fx,
        &rows,
        &cols,
        &merge_index,
        geom,
    );

    let anchor_xfs: Vec<Arc<ResolvedXf>> = anchors
        .iter()
        .map(|&(at, _)| fx.xf_at(at).clone())
        .collect();
    for (&(at, _), xf) in anchors.iter().zip(&anchor_xfs) {
        let Some(fill) = &xf.fill else {
            continue;
        };
        let Some(cell_box) = cell_box(geom, &rows, &cols, &merge_index, at) else {
            continue;
        };
        let clip = cell_box.clip;
        let origin = (
            if at.col < cols.frozen {
                0.0
            } else {
                -cols.scroll
            },
            if at.row < rows.frozen {
                0.0
            } else {
                -rows.scroll
            },
        );
        commands.push(fill.command(clip, origin));
    }

    for (&(row, col), format) in &formats {
        let at = CellRef::new(row, col);
        if let Some(fill) = &format.fill
            && merge_index
                .covering(at)
                .is_none_or(|merge| merge.start == at)
            && let Some(cell_box) = cell_box(geom, &rows, &cols, &merge_index, at)
        {
            commands.push(DrawCmd::FillRect {
                x: cell_box.clip.x,
                y: cell_box.clip.y,
                w: cell_box.clip.w,
                h: cell_box.clip.h,
                color: fill.as_str().into(),
                clip: None,
            });
        }
    }

    if let Some((metrics, true)) = print {
        let width = 96.0 / metrics.dpi;
        let offset = width / 2.0;
        for (x1, y1, x2, y2) in [
            (offset, offset, viewport.width + offset, offset),
            (offset, offset, offset, viewport.height + offset),
            (
                offset,
                viewport.height + offset,
                viewport.width + offset,
                viewport.height + offset,
            ),
            (
                viewport.width + offset,
                offset,
                viewport.width + offset,
                viewport.height + offset,
            ),
        ] {
            commands.push(DrawCmd::Line {
                x1,
                y1,
                x2,
                y2,
                width,
                color: text_color.clone(),
                style: None,
                rail: None,
                clip: None,
            });
        }
    }

    emit_inherited_borders(
        &mut commands,
        sheet_ref,
        &mut fx,
        &rows,
        &cols,
        &merge_index,
        geom,
    );
    for (&(at, _), xf) in anchors.iter().zip(&anchor_xfs) {
        let Some(border) = &xf.border else {
            continue;
        };
        emit_borders(
            &mut commands,
            geom,
            &rows,
            &cols,
            &merge_index,
            &mut fx,
            at,
            border,
        );
    }

    for (&(at, cell), xf) in anchors.iter().zip(&anchor_xfs) {
        if changed_ghost_cells.contains(&(at.row, at.col)) {
            continue;
        }
        let hyperlink = link_index.at(at);
        let xf = &**xf;
        let conditional = formats.get(&(at.row, at.col));
        let primary = cell_display_text(
            xf,
            wb.date_system,
            cell,
            conditional.and_then(|format| format.font_color.as_deref()),
            &text_color,
        );
        let hyperlink_only = primary.is_none();
        let Some((text, color, parts)) = primary.or_else(|| {
            hyperlink
                .filter(|link| link.range.start == at)
                .and_then(|link| link.display.clone())
                .filter(|display| !display.is_empty())
                .map(|display| (display.into(), hyperlink_color.clone(), Vec::new()))
        }) else {
            continue;
        };
        let use_link_style =
            hyperlink.is_some() && styles.font_for(cell.style.unwrap_or(0)).is_none();
        let color = if use_link_style {
            hyperlink_color.clone()
        } else {
            color
        };

        let Some(cell_box) = cell_box(geom, &rows, &cols, &merge_index, at) else {
            continue;
        };
        let font = xf.font.as_ref();
        let size = font
            .and_then(|f| f.size_pt)
            .map(|p| p as f32)
            .unwrap_or_else(|| print.map_or(FONT_SIZE_PT, |(m, _)| m.font_size_pt));
        let align = resolve_align(xf.h, &cell.value);
        let valign = xf.v;
        let wraps = xf.wrap;
        let bold = conditional
            .and_then(|format| format.bold)
            .unwrap_or_else(|| font.is_some_and(|f| f.bold));
        let italic = conditional
            .and_then(|format| format.italic)
            .unwrap_or_else(|| font.is_some_and(|f| f.italic));
        let underline = font.is_some_and(|f| f.underline);
        let underline_style = font.and_then(|f| f.underline_style);
        let strike = font.is_some_and(|f| f.strike);
        let font_family = font
            .and_then(|f| f.family.clone())
            .or_else(|| Some(fallback_font_family.clone()));
        let text = match font_family
            .as_deref()
            .and_then(exav_office_base::ooxml_drawingml::SymbolFont::named)
        {
            Some(face) if parts.is_empty() && matches!(cell.value, CellValue::Text { .. }) => face
                .display_text(&text)
                .map_or(text, |symbol| symbol.text.into()),
            _ => text,
        };
        let runs = match (text_runs, &cell.value) {
            (Some(lookup), CellValue::Text { value })
                if !hyperlink_only && parts.is_empty() && cell.formula.is_none() =>
            {
                match lookup(at) {
                    Some(runs)
                        if *text == **value
                            && !has_right_to_left(&text)
                            && resolve_text_rotation(xf.text_rotation) == (None, false) =>
                    {
                        text_runs::cell_runs(&text, runs, styles, use_link_style)
                    }
                    _ => Vec::new(),
                }
            }
            _ => Vec::new(),
        };

        let left_pad = print.map_or(TEXT_PAD_PX, |(m, _)| 3.0 * 96.0 / m.dpi);
        let right_pad = print.map_or(TEXT_PAD_PX, |(m, _)| 2.0 * 96.0 / m.dpi);
        let pad_width = print.map_or(2.0 * TEXT_PAD_PX, |(m, _)| 5.0 * 96.0 / m.dpi);
        let indent = xf.indent as f32 * indent_step;
        let (left_indent, right_indent) = match xf.h {
            Some(HAlign::Left) => (indent, 0.0),
            Some(HAlign::Right) => (0.0, indent),
            _ => (0.0, 0.0),
        };
        let tx = match align {
            Align::Left => cell_box.x + left_pad + left_indent,
            Align::Right => cell_box.x + cell_box.w - right_pad - right_indent,
            Align::Center => cell_box.x + cell_box.w / 2.0,
        };
        let text_width = (cell_box.w - pad_width - left_indent - right_indent).max(0.0);
        let print_dpi = print.map(|(m, _)| f64::from(m.dpi));
        let run_sizes = (!runs.is_empty()).then(|| text_runs::size_range(size, &text, &runs));
        let variable_wrap = wraps
            && run_sizes.is_some_and(|(smallest, largest)| smallest < largest)
            && size.is_finite()
            && size > 0.0;
        let run_size = run_sizes.and_then(|(_, largest)| {
            if variable_wrap {
                Some(size)
            } else {
                rich_runs_have_room(
                    &text,
                    text_width,
                    cell_box.whole_h,
                    size,
                    largest,
                    wraps,
                    print.map(|(m, _)| m),
                )
                .then_some(largest)
            }
        });
        let (runs, line_size) = match run_size {
            Some(run_size) => (runs, run_size),
            None => (Vec::new(), size),
        };
        let ty = text_baseline(cell_box, line_size, valign, print.map(|(m, _)| m));
        let number_format = (!parts.is_empty() || matches!(cell.value, CellValue::Number { .. }))
            .then(|| NumberFormatLayout {
                left: cell_box.x + left_pad + left_indent,
                width: text_width,
                parts,
                general: match cell.value {
                    CellValue::Number { value }
                        if value.is_finite()
                            && crate::xlsx_model::numfmt::is_general(&cell.value, &xf.format_code) =>
                    {
                        Some(value)
                    }
                    _ => None,
                },
                overflow: matches!(cell.value, CellValue::Number { .. }),
            });
        let (rotation_deg, stacked) = if hyperlink_only {
            (None, false)
        } else {
            resolve_text_rotation(xf.text_rotation)
        };
        let align = if rotation_deg == Some(90.0)
            && matches!(xf.h, None | Some(HAlign::General))
            && matches!(cell.value, CellValue::Text { .. })
        {
            Align::Right
        } else {
            align
        };
        let clip = spill_clip(
            geom,
            &cols,
            sheet_ref,
            &link_index,
            &merge_index,
            &mut fx,
            wb.date_system,
            at,
            cell,
            align,
            cell_box,
            &text_color,
        );
        let stacked = stacked && !matches!(cell.value, CellValue::Number { .. });
        let rotated = rotation_deg.is_some() || stacked;
        let rotation_valign = rotated.then_some(resolve_rotation_valign(valign));
        let mut text_box = Rect {
            x: cell_box.x,
            y: cell_box.y,
            w: cell_box.w,
            h: cell_box.h,
        };
        if rotation_deg == Some(90.0) && matches!(cell.value, CellValue::Text { .. }) {
            let horizontal_pad = print
                .map_or(TEXT_PAD_PX, |(m, _)| 2.0 * 96.0 / m.dpi)
                .min(text_box.w / 2.0);
            text_box.x += horizontal_pad;
            text_box.w -= 2.0 * horizontal_pad;
            if rotation_valign == Some(TextValign::Bottom) {
                let bottom_pad = print.map_or(TEXT_PAD_PX, |(m, _)| 3.0 * 96.0 / m.dpi);
                text_box.h = (text_box.h - bottom_pad).max(0.0);
            }
        }
        let rotation_box = rotated.then_some(text_box);
        let wrap = (wraps
            && !rotated
            && matches!(cell.value, CellValue::Text { .. })
            && number_format.as_ref().is_none_or(|layout| {
                layout
                    .parts
                    .iter()
                    .all(|part| part.kind == crate::xlsx_model::numfmt::FormatPartKind::Padding)
            }))
        .then(|| {
            let mut line_height = wrapped_line_height(line_size, print_dpi);
            if variable_wrap && line_height == 0.0 {
                line_height = size * geometry::PX_PER_PT as f32;
            }
            TextWrap {
                width: text_width,
                line_height,
                valign: resolve_rotation_valign(valign),
                max_lines: if variable_wrap {
                    None
                } else {
                    wrap::max_wrapped_lines(cell_box.whole_h + 1.0, line_height, line_size)
                },
            }
        });
        let number_format = number_format.filter(|_| wrap.is_none());
        let (tx, ty, clip, number_format) = if stacked {
            (
                cell_box.x + cell_box.w / 2.0,
                cell_box.y + cell_box.h / 2.0,
                cell_box.clip,
                None,
            )
        } else if let Some(deg) = rotation_deg {
            let number_format = number_format.map(|mut layout| {
                layout.left = 0.0;
                layout.width = rotated_available_length(text_box.w, text_box.h, deg, size);
                layout
            });
            (
                cell_box.x + cell_box.w / 2.0,
                cell_box.y + cell_box.h / 2.0,
                cell_box.clip,
                number_format,
            )
        } else {
            (tx, ty, clip, number_format)
        };
        commands.push(DrawCmd::Text {
            x: tx,
            y: ty,
            text,
            font_size: size,
            color,
            clip,
            align,
            bold,
            italic,
            underline: hyperlink_only || use_link_style || underline,
            underline_style,
            strike,
            highlight: None,
            dashed_underline: false,
            font_family,
            number_format,
            ghost: false,
            chart: false,
            rotation_deg,
            rotation_box,
            rotation_valign,
            stacked,
            wrap,
            runs,
        });
    }

    for link in &sheet_ref.hyperlinks {
        let at = link.range.start;
        if sheet_ref.cell(at).is_some()
            || (print.is_none() && (!rows.contains(at.row) || !cols.contains(at.col)))
        {
            continue;
        }
        let Some(text) = link.display.as_ref().filter(|display| !display.is_empty()) else {
            continue;
        };
        let Some(cell_box) = cell_box(geom, &rows, &cols, &merge_index, at) else {
            continue;
        };
        let size = print.map_or(FONT_SIZE_PT, |(m, _)| m.font_size_pt);
        commands.push(DrawCmd::Text {
            x: cell_box.x + print.map_or(TEXT_PAD_PX, |(m, _)| 3.0 * 96.0 / m.dpi),
            y: text_baseline(cell_box, size, None, print.map(|(m, _)| m)),
            text: text.as_str().into(),
            font_size: size,
            color: hyperlink_color.clone(),
            clip: cell_box.clip,
            align: Align::Left,
            bold: false,
            italic: false,
            underline: true,
            underline_style: None,
            strike: false,
            highlight: None,
            dashed_underline: false,
            font_family: Some(fallback_font_family.clone()),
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
    }

    for ghost in ghosts {
        if !rows.contains(ghost.row) || !cols.contains(ghost.col) {
            continue;
        }
        let at = CellRef::new(ghost.row, ghost.col);
        let xf = fx.xf_at(at).clone();
        let font = xf.font.as_ref();
        let font = GhostFont {
            size: font
                .and_then(|font| font.size_pt)
                .map(|size| size as f32)
                .unwrap_or(FONT_SIZE_PT),
            family: font.and_then(|font| font.family.clone()),
            bold: font.is_some_and(|font| font.bold),
            italic: font.is_some_and(|font| font.italic),
            underline: font.is_some_and(|font| font.underline),
            underline_style: font.and_then(|font| font.underline_style),
        };
        let Some(bx) = cell_box(geom, &rows, &cols, &merge_index, at) else {
            continue;
        };
        let align = resolve_align(xf.h, &ghost.alignment_value);
        emit_ghost(&mut commands, ghost, bx, font, align);
    }

    let mut charts = Vec::new();
    let mut pictures =
        picture::PictureLayer::new(pictures, geom, &paint_viewport, frozen_rows, frozen_cols);
    match chart::render_charts(
        sheet_ref,
        geom,
        &paint_viewport,
        frozen_rows,
        frozen_cols,
        &mut commands,
        &mut charts,
        &mut resolver,
        &mut |chart, commands| pictures.paint_below(chart, commands),
    ) {
        Err(RenderError::ChartOpBudgetExceeded { .. }) => {
            exav_office_base::shim::guard::left_out(exav_office_base::shim::guard::Reason::LeftOut);
        }
        other => other?,
    }
    pictures.paint_rest(&mut commands);

    if let Some(x) = cols.divider {
        commands.push(DrawCmd::Line {
            x1: x,
            y1: 0.0,
            x2: x,
            y2: paint_viewport.height,
            width: PANE_DIVIDER_WIDTH,
            color: pane_divider_color.clone(),
            style: None,
            rail: None,
            clip: None,
        });
    }
    if let Some(y) = rows.divider.filter(|y| *y < paint_viewport.height) {
        commands.push(DrawCmd::Line {
            x1: 0.0,
            y1: y,
            x2: viewport.width,
            y2: y,
            width: PANE_DIVIDER_WIDTH,
            color: pane_divider_color.clone(),
            style: None,
            rail: None,
            clip: None,
        });
    }

    Ok(DisplayList {
        width: viewport.width,
        height: viewport.height,
        commands,
        grid,
        hyperlinks,
        charts,
        truncated: rows.truncated,
    })
}

/// paint one pending edit inside a cell box.
fn emit_ghost(
    commands: &mut Vec<DrawCmd>,
    ghost: &GhostEdit,
    cell_box: CellBox,
    font: GhostFont,
    single_align: Align,
) {
    let old = ghost.old_text.as_str();
    let new = ghost.new_text.as_str();
    if old == new {
        return;
    }

    let (cx0, cy0, cw, ch) = (cell_box.x, cell_box.y, cell_box.w, cell_box.h);
    let clip = cell_box.clip;
    let x = cx0 + TEXT_PAD_PX;
    let avail = (cw - 2.0 * TEXT_PAD_PX).max(0.0);
    let full_size = font.size;

    let mut line = |x: f32,
                    y: f32,
                    text: String,
                    size: f32,
                    color: &str,
                    align: Align,
                    strike: bool,
                    preview: bool| {
        commands.push(DrawCmd::Text {
            x,
            y,
            text: text.into(),
            font_size: size,
            color: color.into(),
            clip,
            align,
            bold: font.bold,
            italic: font.italic,
            underline: font.underline,
            underline_style: font.underline_style,
            strike,
            highlight: Some(
                if preview {
                    GHOST_INS_HIGHLIGHT
                } else {
                    GHOST_DEL_HIGHLIGHT
                }
                .into(),
            ),
            dashed_underline: preview,
            font_family: font.family.clone(),
            number_format: None,
            ghost: preview,
            chart: false,
            rotation_deg: None,
            rotation_box: None,
            rotation_valign: None,
            stacked: false,
            wrap: None,
            runs: Vec::new(),
        });
    };

    if old.is_empty() || new.is_empty() {
        let (text, color, strike, preview) = if old.is_empty() {
            (new, GHOST_INS_COLOR, false, true)
        } else {
            (old, GHOST_DEL_COLOR, true, false)
        };
        let x = match single_align {
            Align::Left => cx0 + TEXT_PAD_PX,
            Align::Right => cx0 + cw - TEXT_PAD_PX,
            Align::Center => cx0 + cw / 2.0,
        };
        line(
            x,
            baseline_y(cy0, ch, full_size, None),
            ellipsize(text, avail, full_size),
            full_size,
            color,
            single_align,
            strike,
            preview,
        );
        return;
    }

    let old_width = ghost_text_width(old, full_size);
    let new_width = ghost_text_width(new, full_size);
    if old_width + GHOST_GAP_PX + new_width <= avail + GHOST_FIT_EPSILON_PX {
        let baseline = baseline_y(cy0, ch, full_size, None);
        line(
            x,
            baseline,
            old.to_string(),
            full_size,
            GHOST_DEL_COLOR,
            Align::Left,
            true,
            false,
        );
        line(
            x + old_width + GHOST_GAP_PX,
            baseline,
            new.to_string(),
            full_size,
            GHOST_INS_COLOR,
            Align::Left,
            false,
            true,
        );
        return;
    }

    let line_ratio = (ASCENT_RATIO + DESCENT_RATIO) * geometry::PX_PER_PT as f32;
    let scale = (ch / (2.0 * full_size * line_ratio)).clamp(GHOST_MIN_SCALE, 1.0);
    let size = full_size * scale;
    let line_h = size * line_ratio;
    let top = cy0 + ((ch - 2.0 * line_h) / 2.0).max(0.0);
    let first_baseline = top + size * geometry::PX_PER_PT as f32 * ASCENT_RATIO;
    line(
        x,
        first_baseline,
        ellipsize(new, avail, size),
        size,
        GHOST_INS_COLOR,
        Align::Left,
        false,
        true,
    );
    line(
        x,
        first_baseline + line_h,
        ellipsize(old, avail, size),
        size,
        GHOST_DEL_COLOR,
        Align::Left,
        true,
        false,
    );
}

/// estimated advance width of `text` at `size`, deliberately generous so fit
/// decisions err toward ellipsizing rather than overlap.
fn ghost_text_width(text: &str, size: f32) -> f32 {
    text.chars().count() as f32 * size * geometry::PX_PER_PT as f32 * GHOST_CHAR_W_RATIO
}

/// `text` unchanged when its estimate fits `budget`, else a truncated prefix
/// ending in `…`.
fn ellipsize(text: &str, budget: f32, size: f32) -> String {
    if ghost_text_width(text, size) <= budget + GHOST_FIT_EPSILON_PX {
        return text.to_string();
    }
    let char_w = size * geometry::PX_PER_PT as f32 * GHOST_CHAR_W_RATIO;
    let keep = (((budget + GHOST_FIT_EPSILON_PX) / char_w) as i32 - 1).max(0) as usize;
    let prefix: String = text.chars().take(keep).collect();
    format!("{prefix}…")
}

fn emit_inherited_fills(
    commands: &mut Vec<DrawCmd>,
    sheet: &Sheet,
    fx: &mut FrameStyles,
    rows: &AxisLayout,
    cols: &AxisLayout,
    merges: &MergeIndex,
    geom: &GridGeometry,
) {
    crate::xlsx_model::open_timing! {
        let _timing = crate::xlsx_model::open_timing::span("style_fills");
    }
    if sheet.col_styles.is_empty()
        && sheet.row_styles.is_empty()
        && fx.tables.is_empty()
        && fx.xf(None).fill.is_none()
    {
        return;
    }
    crate::xlsx_model::open_timing! {
        crate::xlsx_model::open_timing::count("style_fill_rows", rows.tracks.len() as u64);
        crate::xlsx_model::open_timing::count("style_fill_cols", cols.tracks.len() as u64);
        crate::xlsx_model::open_timing::count("style_fill_cells", (rows.tracks.len() * cols.tracks.len()) as u64);
    }
    for col in &cols.tracks {
        let origin_x = if col.pinned { 0.0 } else { -cols.scroll };
        let mut run: Option<(f32, f32, u32, ResolvedFill, f32)> = None;
        for row in &rows.tracks {
            let at = CellRef::new(row.index, col.index);
            let merge = merges.covering(at);
            let fill = if sheet.cell(at).is_some() || merge.is_some_and(|merge| merge.start != at) {
                None
            } else {
                fx.xf_at(at).fill.clone()
            };
            let origin_y = if row.pinned { 0.0 } else { -rows.scroll };
            if let Some((_, end, last, previous, origin)) = &mut run
                && fill.as_ref() == Some(previous)
                && row.index == *last + 1
                && merge.is_none()
                && (matches!(previous, ResolvedFill::Solid(_)) || *origin == origin_y)
            {
                *end = row.end;
                *last = row.index;
                continue;
            }
            if let Some((start, end, _, fill, origin)) = run.take() {
                commands.push(fill.command(
                    Rect {
                        x: col.start,
                        y: start,
                        w: col.end - col.start,
                        h: end - start,
                    },
                    (origin_x, origin),
                ));
            }
            if let Some(fill) = fill {
                if merge.is_some() {
                    if let Some(bx) = cell_box(geom, rows, cols, merges, at) {
                        commands.push(fill.command(bx.clip, (origin_x, origin_y)));
                    }
                } else {
                    run = Some((row.start, row.end, row.index, fill, origin_y));
                }
            }
        }
        if let Some((start, end, _, fill, origin_y)) = run
            && end > start
        {
            commands.push(fill.command(
                Rect {
                    x: col.start,
                    y: start,
                    w: (col.end - col.start).max(0.0),
                    h: end - start,
                },
                (origin_x, origin_y),
            ));
        }
    }
    for merge in &sheet.merges {
        let at = merge.start;
        if sheet.cell(at).is_none()
            && (!rows.contains(at.row) || !cols.contains(at.col))
            && let Some(bx) = cell_box(geom, rows, cols, merges, at)
            && let Some(fill) = &fx.xf_at(at).fill
        {
            let origin = (
                if at.col < cols.frozen {
                    0.0
                } else {
                    -cols.scroll
                },
                if at.row < rows.frozen {
                    0.0
                } else {
                    -rows.scroll
                },
            );
            commands.push(fill.command(bx.clip, origin));
        }
    }
}

fn emit_inherited_borders(
    commands: &mut Vec<DrawCmd>,
    sheet: &Sheet,
    fx: &mut FrameStyles,
    rows: &AxisLayout,
    cols: &AxisLayout,
    merges: &MergeIndex,
    geom: &GridGeometry,
) {
    crate::xlsx_model::open_timing! {
        let _timing = crate::xlsx_model::open_timing::span("style_borders");
    }
    if sheet.row_styles.is_empty() && sheet.col_styles.is_empty() && fx.xf(None).border.is_none() {
        return;
    }
    crate::xlsx_model::open_timing! {
        crate::xlsx_model::open_timing::count("style_border_rows", rows.tracks.len() as u64);
        crate::xlsx_model::open_timing::count("style_border_cols", cols.tracks.len() as u64);
        crate::xlsx_model::open_timing::count("style_border_cells", (rows.tracks.len() * cols.tracks.len()) as u64);
    }
    for row in &rows.tracks {
        for col in &cols.tracks {
            let at = CellRef::new(row.index, col.index);
            if merges.covering(at).is_some_and(|merge| merge.start != at) {
                continue;
            }
            let xf = fx.xf_at(at).clone();
            if sheet.cell(at).is_none()
                && let Some(border) = &xf.border
            {
                emit_borders(commands, geom, rows, cols, merges, fx, at, border);
            }
            let above = at.row.checked_sub(1).filter(|row| !rows.contains(*row));
            let left = at.col.checked_sub(1).filter(|col| !cols.contains(*col));
            if above.is_none() && left.is_none() {
                continue;
            }
            let Some(bx) = cell_box(geom, rows, cols, merges, at) else {
                continue;
            };
            if let Some(row) = above
                && xf.border.as_ref().is_none_or(|border| border.top.is_none())
                && bx.y >= bx.clip.y
                && bx.y <= bx.clip.y + bx.clip.h
            {
                let neighbor = fx.xf_at(CellRef::new(row, at.col));
                if let Some(edge) = neighbor
                    .border
                    .as_ref()
                    .and_then(|border| border.bottom.as_ref())
                {
                    commands.push(border_line(
                        bx.clip.x,
                        bx.y,
                        bx.clip.x + bx.clip.w,
                        bx.y,
                        edge,
                    ));
                }
            }
            if let Some(col) = left
                && xf
                    .border
                    .as_ref()
                    .is_none_or(|border| border.left.is_none())
                && bx.x >= bx.clip.x
                && bx.x <= bx.clip.x + bx.clip.w
            {
                let neighbor = fx.xf_at(CellRef::new(at.row, col));
                if let Some(edge) = neighbor
                    .border
                    .as_ref()
                    .and_then(|border| border.right.as_ref())
                {
                    commands.push(border_line(
                        bx.x,
                        bx.clip.y,
                        bx.x,
                        bx.clip.y + bx.clip.h,
                        edge,
                    ));
                }
            }
        }
    }
    for merge in &sheet.merges {
        let at = merge.start;
        if sheet.cell(at).is_none() && (!rows.contains(at.row) || !cols.contains(at.col)) {
            let xf = fx.xf_at(at).clone();
            if let Some(border) = &xf.border {
                emit_borders(commands, geom, rows, cols, merges, fx, at, border);
            }
        }
    }
}

/// visible cells that draw: inside the range and not a covered merge cell
/// (only a merge's anchor draws). yields `(anchor, cell)` in row-major order.
fn visible_anchors<'a>(
    sheet: &'a Sheet,
    rows: &AxisLayout,
    cols: &AxisLayout,
    merges: &MergeIndex,
) -> Vec<(CellRef, &'a crate::xlsx_model::Cell)> {
    let mut cells = Vec::new();
    for row_range in &rows.ranges {
        for col_range in &cols.ranges {
            cells.extend(sheet.iter_cells_in_rect(row_range.clone(), col_range.clone()));
        }
    }
    cells.sort_unstable_by_key(|(at, _)| (at.row, at.col));
    cells.dedup_by_key(|(at, _)| (at.row, at.col));
    cells.retain(|(at, _)| match merges.covering(*at) {
        Some(merge) => merge.start == *at,
        None => true,
    });
    cells
}

/// whether the painter draws a hyperlink's own label at `at`, which it does
/// only at the link range's start and only when the cell has no text of its own.
fn draws_hyperlink_label(links: &HyperlinkIndex, at: CellRef) -> bool {
    links.at(at).is_some_and(|link| {
        link.range.start == at && link.display.as_ref().is_some_and(|d| !d.is_empty())
    })
}

/// per-pass merge coverage: merges shorter than `MERGE_ROW_CAP` are indexed
/// per hinted row, taller or inverted merges are `contains`-scanned.
struct MergeIndex<'a> {
    merges: &'a [CellRange],
    rows: BTreeMap<u32, MergeRow>,
    entries: Vec<(u32, u32, u32, u32)>,
    scanned: Vec<u32>,
}

#[derive(Clone, Copy)]
struct MergeRow {
    /// span of this row's merges in `MergeIndex::entries`.
    start: u32,
    end: u32,
    /// column-disjoint entries sort by start column and binary-search.
    by_col: bool,
}

/// row-height cutoff between indexed and scanned merges.
const MERGE_ROW_CAP: u32 = 64;

impl<'a> MergeIndex<'a> {
    /// indexes short merges over `hint` rows (plus every anchor row); other
    /// merges — inverted, taller than `MERGE_ROW_CAP` — are scanned per query.
    fn new(merges: &'a [CellRange], hint: RangeInclusive<u32>) -> Self {
        let (hint_start, hint_end) = (*hint.start(), *hint.end());
        let mut entries: Vec<(u32, u32, u32, u32)> = Vec::new();
        let mut scanned = Vec::new();
        for (index, merge) in merges.iter().enumerate() {
            if merge.end.row < merge.start.row || merge.end.row - merge.start.row >= MERGE_ROW_CAP {
                scanned.push(index as u32);
                continue;
            }
            entries.push((
                merge.start.row,
                merge.start.col,
                merge.end.col,
                index as u32,
            ));
            for row in merge.start.row.max(hint_start)..=merge.end.row.min(hint_end) {
                if row != merge.start.row {
                    entries.push((row, merge.start.col, merge.end.col, index as u32));
                }
            }
        }
        entries.sort_by_key(|entry| (entry.0, entry.1));
        let mut rows = BTreeMap::new();
        let mut i = 0;
        while i < entries.len() {
            let mut j = i + 1;
            while j < entries.len() && entries[j].0 == entries[i].0 {
                j += 1;
            }
            let group = &mut entries[i..j];
            let by_col = group.windows(2).all(|w| w[0].2 < w[1].1);
            if !by_col {
                group.sort_by_key(|entry| entry.3);
            }
            rows.insert(
                entries[i].0,
                MergeRow {
                    start: i as u32,
                    end: j as u32,
                    by_col,
                },
            );
            i = j;
        }
        Self {
            merges,
            rows,
            entries,
            scanned,
        }
    }

    /// the merge (if any) that covers `at`.
    fn covering(&self, at: CellRef) -> Option<CellRange> {
        let in_row = self.rows.get(&at.row).and_then(|row| {
            let entries = &self.entries[row.start as usize..row.end as usize];
            if row.by_col {
                let p = entries.partition_point(|entry| entry.1 <= at.col);
                p.checked_sub(1)
                    .and_then(|i| entries.get(i))
                    .filter(|entry| entry.2 >= at.col)
                    .map(|entry| entry.3)
            } else {
                entries
                    .iter()
                    .find(|entry| entry.1 <= at.col && at.col <= entry.2)
                    .map(|entry| entry.3)
            }
        });
        let scanned = self
            .scanned
            .iter()
            .copied()
            .take_while(|_| exav_office_base::shim::guard::work(1))
            .find(|&i| self.merges[i as usize].contains(at));
        match (in_row, scanned) {
            (Some(m), Some(s)) => Some(self.merges[m.min(s) as usize]),
            (Some(m), None) => Some(self.merges[m as usize]),
            (None, s) => s.map(|i| self.merges[i as usize]),
        }
    }
}

/// Excel lets text that outgrows its cell run into the blank cells beside it,
/// towards whichever side its alignment points. The run stops at the first
/// neighbour that draws something, at a merge, at a frozen-pane split, and at
/// the edge of the columns this frame lays out.
#[allow(clippy::too_many_arguments)]
fn spill_clip(
    geom: &GridGeometry,
    cols: &AxisLayout,
    sheet: &Sheet,
    links: &HyperlinkIndex,
    merges: &MergeIndex,
    fx: &mut FrameStyles,
    date_system: crate::xlsx_model::DateSystem,
    at: CellRef,
    cell: &crate::xlsx_model::Cell,
    align: Align,
    cell_box: CellBox,
    default_color: &Arc<str>,
) -> Rect {
    if !matches!(cell.value, CellValue::Text { .. })
        || merges.covering(at).is_some()
        || fx.xf(cell.style).wrap_or_shrink
    {
        return cell_box.clip;
    }
    let Ok(anchor) = cols
        .tracks
        .binary_search_by_key(&at.col, |track| track.index)
    else {
        return cell_box.clip;
    };
    let mut blank = |col: u32| {
        let neighbour = CellRef::new(at.row, col);
        merges.covering(neighbour).is_none()
            && sheet.cell(neighbour).is_none_or(|cell| {
                cell_display_text(fx.xf(cell.style), date_system, cell, None, default_color)
                    .is_none()
            })
            && !draws_hyperlink_label(links, neighbour)
    };
    let pane = cols.tracks[anchor].pinned;
    let mut first = anchor;
    if matches!(align, Align::Right | Align::Center) {
        while first > 0
            && cols.tracks[first - 1].pinned == pane
            && blank(cols.tracks[first - 1].index)
        {
            first -= 1;
        }
    }
    let mut last = anchor;
    if matches!(align, Align::Left | Align::Center) {
        while last + 1 < cols.tracks.len()
            && cols.tracks[last + 1].pinned == pane
            && blank(cols.tracks[last + 1].index)
        {
            last += 1;
        }
    }
    if first == anchor && last == anchor {
        return cell_box.clip;
    }
    cols.span(
        cols.tracks[first].index,
        cols.tracks[last].index,
        |column| geom.col_x(column),
    )
    .map_or(cell_box.clip, |span| Rect {
        x: span.start,
        y: cell_box.clip.y,
        w: span.end - span.start,
        h: cell_box.clip.h,
    })
}

/// hyperlink lookup for one render pass: per-row entries when ranges are
/// column-disjoint, else scans `hyperlinks` order like a linear search.
struct HyperlinkIndex<'a> {
    links: &'a [Hyperlink],
    rows: BTreeMap<u32, LinkRow>,
    entries: Vec<(u32, u32, u32, u32)>,
    scanned: Vec<u32>,
}

#[derive(Clone, Copy)]
struct LinkRow {
    /// span of this row's links in `HyperlinkIndex::entries`.
    start: u32,
    end: u32,
    /// true when the row's ranges are column-disjoint and binary-searchable.
    by_col: bool,
}

/// a range spanning more rows than this is scanned instead of indexed per row.
const LINK_ROW_CAP: u32 = 64;

/// total expanded row entries an index build may hold before further ranges
/// fall back to scanning.
const LINK_ENTRY_CAP: usize = 1 << 20;

impl<'a> HyperlinkIndex<'a> {
    fn new(links: &'a [Hyperlink]) -> Self {
        let mut entries: Vec<(u32, u32, u32, u32)> = Vec::new();
        let mut scanned = Vec::new();
        for (index, link) in links.iter().enumerate() {
            let range = link.range;
            if range.end.row - range.start.row >= LINK_ROW_CAP
                || entries.len() + (range.end.row - range.start.row + 1) as usize > LINK_ENTRY_CAP
            {
                scanned.push(index as u32);
                continue;
            }
            for row in range.start.row..=range.end.row {
                entries.push((row, range.start.col, range.end.col, index as u32));
            }
        }
        entries.sort_by_key(|entry| (entry.0, entry.1));
        let mut rows = BTreeMap::new();
        let mut i = 0;
        while i < entries.len() {
            let mut j = i + 1;
            while j < entries.len() && entries[j].0 == entries[i].0 {
                j += 1;
            }
            let group = &mut entries[i..j];
            let by_col = group.windows(2).all(|w| w[0].2 < w[1].1);
            if !by_col {
                group.sort_by_key(|entry| entry.3);
            }
            rows.insert(
                entries[i].0,
                LinkRow {
                    start: i as u32,
                    end: j as u32,
                    by_col,
                },
            );
            i = j;
        }
        Self {
            links,
            rows,
            entries,
            scanned,
        }
    }

    /// the first link in `hyperlinks` order (if any) that covers `at`.
    fn at(&self, at: CellRef) -> Option<&'a Hyperlink> {
        let in_row = self.rows.get(&at.row).and_then(|row| {
            let entries = &self.entries[row.start as usize..row.end as usize];
            if row.by_col {
                let p = entries.partition_point(|entry| entry.1 <= at.col);
                p.checked_sub(1)
                    .and_then(|i| entries.get(i))
                    .filter(|entry| entry.2 >= at.col)
                    .map(|entry| entry.3)
            } else {
                entries
                    .iter()
                    .find(|entry| entry.1 <= at.col && at.col <= entry.2)
                    .map(|entry| entry.3)
            }
        });
        let scanned = self
            .scanned
            .iter()
            .copied()
            .take_while(|_| exav_office_base::shim::guard::work(1))
            .find(|&i| self.links[i as usize].range.contains(at));
        let index = match (in_row, scanned) {
            (Some(m), Some(s)) => m.min(s),
            (Some(m), None) => m,
            (None, s) => s?,
        };
        Some(&self.links[index as usize])
    }
}

/// viewport-local `(x, y, w, h)` of a cell's box, spanning its merged range
/// when `at` anchors one.
fn cell_box(
    geom: &GridGeometry,
    rows: &AxisLayout,
    cols: &AxisLayout,
    merges: &MergeIndex,
    at: CellRef,
) -> Option<CellBox> {
    let (end_col, end_row) = match merges.covering(at) {
        Some(merge) => (merge.end.col, merge.end.row),
        None => (at.col, at.row),
    };
    let col = cols.span(at.col, end_col, |column| geom.col_x(column))?;
    let row = rows.span(at.row, end_row, |row| geom.row_y(row))?;
    Some(CellBox {
        x: col.raw_start,
        y: row.raw_start,
        w: col.raw_end - col.raw_start,
        h: row.raw_end - row.raw_start,
        whole_h: geom.row_y(end_row.saturating_add(1)) - geom.row_y(at.row),
        clip: Rect {
            x: col.start,
            y: row.start,
            w: col.end - col.start,
            h: row.end - row.start,
        },
    })
}

/// everything the frame resolves once per xf id instead of once per cell.
#[derive(Clone)]
struct ResolvedXf {
    format_code: Arc<str>,
    font: Option<ResolvedFont>,
    fill: Option<ResolvedFill>,
    border: Option<ResolvedBorder>,
    h: Option<HAlign>,
    v: Option<VAlign>,
    indent: u32,
    /// wrap_text or shrink_to_fit — both suppress text spill.
    wrap_or_shrink: bool,
    wrap: bool,
    text_rotation: Option<u16>,
}

impl ResolvedXf {
    /// This xf over a table style: each fill and font facet the cell leaves as
    /// the normal style has takes the table's. A font without a color under a
    /// normal font that has one is the cell's own automatic color and stays.
    fn under_table(&self, table: &DifferentialFormat, normal: &ResolvedFont) -> Self {
        let mut xf = self.clone();
        if xf.fill.is_none() {
            xf.fill = table
                .fill
                .as_deref()
                .map(|color| ResolvedFill::Solid(color.into()));
        }
        let fontless = xf.font.is_none();
        let font = xf.font.get_or_insert_with(ResolvedFont::default);
        if (fontless || font.color == normal.color)
            && let Some(color) = &table.font_color
        {
            font.color = Some(color.as_str().into());
        }
        if font.bold == normal.bold {
            font.bold = table.bold.unwrap_or(font.bold);
        }
        if font.italic == normal.italic {
            font.italic = table.italic.unwrap_or(font.italic);
        }
        xf
    }
}

#[derive(Clone, PartialEq)]
enum ResolvedFill {
    Solid(Arc<str>),
    Pattern {
        pattern: PatternType,
        fg: Arc<str>,
        bg: Arc<str>,
    },
}

impl ResolvedFill {
    fn resolve(styles: &Stylesheet, fill: &Fill) -> Option<Self> {
        match fill {
            Fill::None => None,
            Fill::Solid(color) => styles
                .resolve_color(color)
                .map(|color| Self::Solid(color.into())),
            Fill::Pattern { pattern, fg, bg } => Some(Self::Pattern {
                pattern: *pattern,
                fg: fg
                    .as_ref()
                    .and_then(|color| styles.resolve_color(color))
                    .unwrap_or_else(|| "#000000".into())
                    .into(),
                bg: bg
                    .as_ref()
                    .and_then(|color| styles.resolve_color(color))
                    .unwrap_or_else(|| "#ffffff".into())
                    .into(),
            }),
        }
    }

    fn command(&self, rect: Rect, (origin_x, origin_y): (f32, f32)) -> DrawCmd {
        let Rect { x, y, w, h } = rect;
        match self {
            Self::Solid(color) => DrawCmd::FillRect {
                x,
                y,
                w,
                h,
                color: color.clone(),
                clip: None,
            },
            Self::Pattern { pattern, fg, bg } => DrawCmd::PatternFill {
                x,
                y,
                w,
                h,
                pattern: *pattern,
                fg: fg.clone(),
                bg: bg.clone(),
                origin_x,
                origin_y,
                clip: None,
            },
        }
    }
}

#[derive(Clone, Default)]
struct ResolvedFont {
    size_pt: Option<f64>,
    family: Option<Arc<str>>,
    bold: bool,
    italic: bool,
    underline: bool,
    underline_style: Option<RunUnderline>,
    strike: bool,
    color: Option<Arc<str>>,
}

#[derive(Clone)]
struct ResolvedBorder {
    top: Option<ResolvedBorderEdge>,
    left: Option<ResolvedBorderEdge>,
    bottom: Option<ResolvedBorderEdge>,
    right: Option<ResolvedBorderEdge>,
}

#[derive(Clone)]
struct ResolvedBorderEdge {
    width: f32,
    style: Option<Arc<str>>,
    color: Arc<str>,
}

/// per-frame xf cache: each style id resolves once. sparse map — cell style
/// ids are workbook-controlled `u32`s, so indexing a vec by them is unsafe.
struct FrameStyles<'a> {
    styles: &'a Stylesheet,
    xfs: HashMap<u32, Arc<ResolvedXf>>,
    defaults: ColumnDefaults<'a>,
    tables: SheetTables<'a>,
    table_xfs: HashMap<(u32, usize, u16), Arc<ResolvedXf>>,
}

impl<'a> FrameStyles<'a> {
    fn new(styles: &'a Stylesheet, sheet: &'a Sheet, tables: &'a [Table], id: SheetId) -> Self {
        FrameStyles {
            styles,
            xfs: HashMap::new(),
            defaults: ColumnDefaults::new(sheet),
            tables: SheetTables::new(tables, id),
            table_xfs: HashMap::new(),
        }
    }

    /// The xf a cell renders with: its own, or its row's or column's default,
    /// over the style of a table covering it.
    fn xf_at(&mut self, at: CellRef) -> &Arc<ResolvedXf> {
        let style = self.defaults.effective_style(at);
        if self.tables.is_empty() {
            return self.xf(style);
        }
        let Some((table, mask)) = self.tables.locate(at) else {
            return self.xf(style);
        };
        let (styles, xfs, tables) = (self.styles, &mut self.xfs, &self.tables);
        self.table_xfs
            .entry((style.unwrap_or(0), table, mask))
            .or_insert_with(|| {
                let format = tables.format(table, mask);
                let normal = Self::cached(xfs, styles, Some(0)).font.clone();
                let xf = Self::cached(xfs, styles, style);
                Arc::new(xf.under_table(&format, &normal.unwrap_or_default()))
            })
    }

    fn xf(&mut self, style: Option<u32>) -> &Arc<ResolvedXf> {
        Self::cached(&mut self.xfs, self.styles, style)
    }

    fn cached<'x>(
        xfs: &'x mut HashMap<u32, Arc<ResolvedXf>>,
        styles: &Stylesheet,
        style: Option<u32>,
    ) -> &'x Arc<ResolvedXf> {
        let style = style.unwrap_or(0);
        xfs.entry(style)
            .or_insert_with(|| Arc::new(Self::resolve(styles, Some(style))))
    }

    fn resolve(styles: &Stylesheet, style: Option<u32>) -> ResolvedXf {
        let format_code = match style.map(|s| styles.format_code_for(s)) {
            Some(FormatCode::Custom(code)) => Arc::from(code),
            Some(FormatCode::Builtin(id)) => {
                Arc::from(builtin_format_code(id).unwrap_or("General"))
            }
            None => Arc::from("General"),
        };
        let font = style
            .and_then(|s| styles.font_for(s))
            .map(|font| ResolvedFont {
                size_pt: font.size_pt,
                family: font.name.as_deref().map(Arc::from),
                bold: font.bold,
                italic: font.italic,
                underline: font.underline != RunUnderline::None,
                underline_style: font.underline_style(),
                strike: font.strike,
                color: font
                    .color
                    .as_ref()
                    .and_then(|c| styles.resolve_color(c))
                    .map(Arc::from),
            });
        let fill = style
            .and_then(|s| styles.fill_for(s))
            .and_then(|fill| ResolvedFill::resolve(styles, fill));
        let border = style
            .and_then(|s| styles.border_for(s))
            .map(|border| ResolvedBorder {
                top: border
                    .top
                    .as_ref()
                    .map(|edge| Self::resolve_edge(styles, edge)),
                left: border
                    .left
                    .as_ref()
                    .map(|edge| Self::resolve_edge(styles, edge)),
                bottom: border
                    .bottom
                    .as_ref()
                    .map(|edge| Self::resolve_edge(styles, edge)),
                right: border
                    .right
                    .as_ref()
                    .map(|edge| Self::resolve_edge(styles, edge)),
            });
        let (h, v, indent, wrap_or_shrink, wrap, text_rotation) = style
            .and_then(|s| styles.alignment_for(s))
            .map_or((None, None, 0, false, false, None), |a| {
                let indent = match a.h {
                    Some(HAlign::Left | HAlign::Right) => a.indent.unwrap_or(0).min(MAX_INDENT),
                    _ => 0,
                };
                (
                    a.h,
                    a.v,
                    indent,
                    a.wrap_text || a.shrink_to_fit,
                    wrap::wraps(a),
                    a.text_rotation,
                )
            });
        ResolvedXf {
            format_code,
            font,
            fill,
            border,
            h,
            v,
            indent,
            wrap_or_shrink,
            wrap,
            text_rotation,
        }
    }

    fn resolve_edge(styles: &Stylesheet, edge: &BorderEdge) -> ResolvedBorderEdge {
        let (width, style) = border_stroke(edge.style);
        ResolvedBorderEdge {
            width,
            style: style.map(Arc::from),
            color: edge
                .color
                .as_ref()
                .and_then(|c| styles.resolve_color(c))
                .map_or_else(|| Arc::from(BORDER_COLOR), Arc::from),
        }
    }
}

/// display string and resolved font color for a cell, or `None` when it renders
/// nothing. a `[Red]`-style number-format color overrides `font_color`, which
/// overrides the xf's font color.
fn cell_display_text(
    xf: &ResolvedXf,
    date_system: crate::xlsx_model::DateSystem,
    cell: &crate::xlsx_model::Cell,
    font_color: Option<&str>,
    default_color: &Arc<str>,
) -> Option<(Arc<str>, Arc<str>, Vec<crate::xlsx_model::numfmt::FormatPart>)> {
    if matches!(cell.value, CellValue::Empty) {
        return None;
    }
    let formatted = format_value(&cell.value, &xf.format_code, date_system);
    if formatted.text.is_empty() && formatted.layout.is_empty() {
        return None;
    }
    if !exav_office_base::shim::guard::memory(formatted.text.len() as u64) {
        return None;
    }
    let color = formatted.color.map_or_else(
        || {
            font_color.map(Arc::from).unwrap_or_else(|| {
                xf.font
                    .as_ref()
                    .and_then(|font| font.color.clone())
                    .unwrap_or_else(|| default_color.clone())
            })
        },
        Arc::from,
    );
    Some((formatted.text.into(), color, formatted.layout))
}

/// The cell's number-format code; absent `s` uses xf 0.
pub fn format_code_for_cell(styles: &Stylesheet, cell: &crate::xlsx_model::Cell) -> String {
    format_code_for_style(styles, cell.style.unwrap_or(0))
}

/// The number-format code of xf `style`.
pub(crate) fn format_code_for_style(styles: &Stylesheet, style: u32) -> String {
    match styles.format_code_for(style) {
        FormatCode::Custom(c) => c.to_string(),
        FormatCode::Builtin(id) => builtin_format_code(id).unwrap_or("General").to_string(),
    }
}

/// Width-free formatted text for exports and clipboard.
pub fn display_text(
    styles: &Stylesheet,
    date_system: crate::xlsx_model::DateSystem,
    cell: &crate::xlsx_model::Cell,
) -> String {
    if matches!(cell.value, CellValue::Empty) {
        return String::new();
    }
    let code = format_code_for_cell(styles, cell);
    format_value(&cell.value, &code, date_system).text
}

/// horizontal anchor for a cell: an explicit xf alignment wins, otherwise the
/// value type decides (numbers right, booleans center, text/errors left).
fn resolve_align(h: Option<HAlign>, value: &CellValue) -> Align {
    let type_default = match value {
        CellValue::Number { .. } => Align::Right,
        CellValue::Bool { .. } => Align::Center,
        _ => Align::Left,
    };
    match h {
        Some(HAlign::Left) | Some(HAlign::Fill) | Some(HAlign::Justify) => Align::Left,
        Some(HAlign::Right) => Align::Right,
        Some(HAlign::Center) | Some(HAlign::CenterContinuous) | Some(HAlign::Distributed) => {
            Align::Center
        }
        Some(HAlign::General) | None => type_default,
    }
}

fn resolve_text_rotation(raw: Option<u16>) -> (Option<f32>, bool) {
    match raw {
        Some(255) => (None, true),
        Some(v @ 1..=90) => (Some(v as f32), false),
        Some(v @ 91..=180) => (Some(-((v - 90) as f32)), false),
        _ => (None, false),
    }
}

pub fn rotated_available_length(cell_w: f32, cell_h: f32, deg: f32, font_size_pt: f32) -> f32 {
    let line = font_size_pt * geometry::PX_PER_PT as f32 * 1.2;
    let rad = deg.abs().to_radians();
    let cos = fmath::cos(rad).abs();
    let sin = fmath::sin(rad).abs();
    let mut available = f32::INFINITY;
    if cos > 1e-6 {
        available = available.min((cell_w - line * sin) / cos);
    }
    if sin > 1e-6 {
        available = available.min((cell_h - line * cos) / sin);
    }
    if !available.is_finite() {
        available = cell_w.max(cell_h);
    }
    available.max(0.0)
}

fn resolve_rotation_valign(v: Option<VAlign>) -> TextValign {
    match v {
        Some(VAlign::Top) => TextValign::Top,
        Some(VAlign::Center | VAlign::Justify | VAlign::Distributed) => TextValign::Center,
        Some(VAlign::Bottom) | None => TextValign::Bottom,
    }
}

/// Pixel step between the baselines of wrapped text `size_pt` tall.
fn wrapped_line_height(size_pt: f32, print_dpi: Option<f64>) -> f32 {
    geometry::row_pt_to_px(geometry::line_pitch_pt(f64::from(size_pt), print_dpi))
}

/// Whether a cell box `height` px tall, the whole row or merged area, has room
/// for the layout of a rich cell whose largest run is `run_size`; without it
/// the cell paints as plain text. Unwrapped, that run's ascent and descent as
/// its baseline takes them must fit the box. Wrapped, in the box and a pixel
/// as the line limit takes it, the lines row autofit counts for the text must
/// fit at that run's pitch, and no fewer of them may show than in the cell's
/// own `size`, up to that size's limit. Geometry that is not finite never fits.
fn rich_runs_have_room(
    text: &str,
    width: f32,
    height: f32,
    size: f32,
    run_size: f32,
    wraps: bool,
    print: Option<&PrintMetrics>,
) -> bool {
    if !wraps {
        let extent = match print {
            None => {
                let size_px = run_size * geometry::PX_PER_PT as f32;
                size_px * ASCENT_RATIO + size_px * DESCENT_RATIO
            }
            Some(metrics) => {
                let ratio = run_size / metrics.font_size_pt * 96.0 / metrics.dpi;
                metrics.font_ascent * ratio + metrics.font_descent * ratio
            }
        };
        return extent <= height;
    }
    let height = height + 1.0;
    let print_dpi = print.map(|metrics| f64::from(metrics.dpi));
    let shown = wrap::estimated_line_count(text, width, f64::from(size));
    let lines_fit = shown as f32 * wrapped_line_height(run_size, print_dpi) <= height;
    if !lines_fit {
        return false;
    }
    let limit = |pt: f32| wrap::max_wrapped_lines(height, wrapped_line_height(pt, print_dpi), pt);
    let Some(rich) = limit(run_size) else {
        return true;
    };
    let plain = limit(size);
    if plain.is_some_and(|plain| rich >= plain) {
        return true;
    }
    let shown = plain.map_or(shown, |plain| shown.min(plain as usize));
    (rich as usize) >= shown
}

/// Alphabetic baseline in pixels for a point-sized cell font.
fn baseline_y(cy0: f32, ch: f32, size: f32, valign: Option<VAlign>) -> f32 {
    let size_px = size * geometry::PX_PER_PT as f32;
    match valign {
        Some(VAlign::Top) => cy0 + TEXT_PAD_PX + size_px * ASCENT_RATIO,
        Some(VAlign::Center | VAlign::Justify | VAlign::Distributed) => {
            cy0 + (ch + size_px * (ASCENT_RATIO - DESCENT_RATIO)) / 2.0
        }
        Some(VAlign::Bottom) | None => cy0 + ch - TEXT_PAD_PX - size_px * DESCENT_RATIO,
    }
}

fn text_baseline(
    cell: CellBox,
    size: f32,
    valign: Option<VAlign>,
    print: Option<&PrintMetrics>,
) -> f32 {
    let Some(metrics) = print else {
        return baseline_y(cell.y, cell.h, size, valign);
    };
    let ratio = size / metrics.font_size_pt * 96.0 / metrics.dpi;
    let ascent = metrics.font_ascent * ratio;
    let descent = metrics.font_descent * ratio;
    match valign {
        Some(VAlign::Top) => cell.y + ascent,
        Some(VAlign::Center | VAlign::Justify | VAlign::Distributed) => {
            cell.y + (cell.h + ascent - descent) / 2.0
        }
        Some(VAlign::Bottom) | None => cell.y + cell.h - descent,
    }
}

/// emit the set edges of a cell's border. a shared interior edge draws once:
/// the bottom (right) edge is skipped when the neighbor declares its own top (left) edge.
#[allow(clippy::too_many_arguments)]
fn emit_borders(
    commands: &mut Vec<DrawCmd>,
    geom: &GridGeometry,
    rows: &AxisLayout,
    cols: &AxisLayout,
    merges: &MergeIndex,
    fx: &mut FrameStyles,
    at: CellRef,
    border: &ResolvedBorder,
) {
    let Some(bx) = cell_box(geom, rows, cols, merges, at) else {
        return;
    };
    let (x, y) = (bx.x, bx.y);
    let (x2, y2) = (x + bx.w, y + bx.h);
    let clip = bx.clip;
    let (clip_x2, clip_y2) = (clip.x + clip.w, clip.y + clip.h);
    let (end_col, end_row) = match merges.covering(at) {
        Some(m) => (m.end.col, m.end.row),
        None => (at.col, at.row),
    };

    if let Some(edge) = &border.top
        && y >= clip.y
        && y <= clip_y2
    {
        commands.push(border_line(clip.x, y, clip_x2, y, edge));
    }
    if let Some(edge) = &border.left
        && x >= clip.x
        && x <= clip_x2
    {
        commands.push(border_line(x, clip.y, x, clip_y2, edge));
    }
    if let Some(edge) = &border.bottom
        && y2 >= clip.y
        && y2 <= clip_y2
        && !(cell_box(geom, rows, cols, merges, CellRef::new(end_row + 1, at.col)).is_some()
            && neighbor_edge(merges, fx, end_row + 1, at.col, |b| b.top.is_some()))
    {
        commands.push(border_line(clip.x, y2, clip_x2, y2, edge));
    }
    if let Some(edge) = &border.right
        && x2 >= clip.x
        && x2 <= clip_x2
        && !(cell_box(geom, rows, cols, merges, CellRef::new(at.row, end_col + 1)).is_some()
            && neighbor_edge(merges, fx, at.row, end_col + 1, |b| b.left.is_some()))
    {
        commands.push(border_line(x2, clip.y, x2, clip_y2, edge));
    }
}

/// true when the cell at `(row, col)` has a border satisfying `pick`.
fn neighbor_edge(
    merges: &MergeIndex,
    fx: &mut FrameStyles,
    row: u32,
    col: u32,
    pick: impl Fn(&ResolvedBorder) -> bool,
) -> bool {
    if row >= crate::xlsx_model::MAX_ROWS || col >= crate::xlsx_model::MAX_COLS {
        return false;
    }
    let at = CellRef::new(row, col);
    let at = merges.covering(at).map_or(at, |merge| merge.start);
    fx.xf_at(at).border.as_ref().is_some_and(pick)
}

/// one border edge as a `Line`, carrying the resolved width, dash and color.
fn border_line(x1: f32, y1: f32, x2: f32, y2: f32, edge: &ResolvedBorderEdge) -> DrawCmd {
    DrawCmd::Line {
        x1,
        y1,
        x2,
        y2,
        width: edge.width,
        color: edge.color.clone(),
        style: edge.style.clone(),
        rail: (edge.style.as_deref() == Some("double")).then_some(edge.width / 3.0),
        clip: None,
    }
}

/// map a border weight to a `(stroke width, dash style)`.
fn border_stroke(style: BorderStyle) -> (f32, Option<&'static str>) {
    match style {
        BorderStyle::Hair => (1.0, Some("dotted")),
        BorderStyle::Thin => (1.0, None),
        BorderStyle::Medium => (2.0, None),
        BorderStyle::Thick => (3.0, None),
        BorderStyle::Dashed => (1.0, Some("dashed")),
        BorderStyle::Dotted => (1.0, Some("dotted")),
        BorderStyle::Double => (3.0, Some("double")),
        BorderStyle::MediumDashed => (2.0, Some("mediumDashed")),
        BorderStyle::DashDot => (1.0, Some("dashDot")),
        BorderStyle::MediumDashDot => (2.0, Some("mediumDashDot")),
        BorderStyle::DashDotDot => (1.0, Some("dashDotDot")),
        BorderStyle::MediumDashDotDot => (2.0, Some("mediumDashDotDot")),
        BorderStyle::SlantDashDot => (1.0, Some("slantDashDot")),
    }
}

