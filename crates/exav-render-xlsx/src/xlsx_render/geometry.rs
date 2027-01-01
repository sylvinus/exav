// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Sparse row and column extents.

use std::collections::{BTreeMap, HashSet};
use std::ops::Range;
use std::sync::Arc;

use crate::xlsx_model::styles::{Font, Stylesheet};
use crate::xlsx_model::value::CellValue;
use crate::xlsx_model::workbook::{Sheet, SheetFormat};
use crate::xlsx_model::{CellRef, ColId, HAlign, MAX_COLS, MAX_ROWS, RowId};

use crate::xlsx_render::{Viewport, wrap};

#[cfg(any())]
thread_local! {
    static GEOMETRY_CONSTRUCTIONS: Cell<u64> = const { Cell::new(0) };
    static AUTOFIT_CELL_VISITS: Cell<u64> = const { Cell::new(0) };
    static ROW_STORAGE_ALLOCATIONS: Cell<u64> = const { Cell::new(0) };
    static PREFIX_UPDATES: Cell<u64> = const { Cell::new(0) };
    static PREFIX_QUERIES: Cell<u64> = const { Cell::new(0) };
}

/// the stored `<col width>` of excel's default 64px calibri 11 column: 8.43
/// digits plus padding.
pub const DEFAULT_COL_WIDTH_CHARS: f64 = 9.140625;
/// default row height in points (excel default for 11pt calibri).
pub const DEFAULT_ROW_HEIGHT_PT: f64 = 15.0;
/// excel's tallest row.
const MAX_ROW_HEIGHT_PT: f64 = 409.5;
/// `sheetFormatPr/@baseColWidth` when a sheet declares none (ecma-376 §18.3.1.81).
const DEFAULT_BASE_COL_WIDTH: f64 = 8.0;
/// point size assumed for a cell whose style names none.
const DEFAULT_FONT_SIZE_PT: f64 = 11.0;
/// max-digit-width of the default font (calibri 11) in pixels at 96dpi.
pub const MAX_DIGIT_WIDTH_PX: f64 = 7.0;
/// css/screen pixels per point at 96dpi (96/72).
pub const PX_PER_PT: f64 = 96.0 / 72.0;
pub const EMU_PER_PT: f64 = 12_700.0;

/// a stored column width -> pixels in the default face (calibri 11), see [`ColumnScale`].
pub fn col_chars_to_px(chars: f64) -> f32 {
    ColumnScale::DEFAULT.pixels(chars)
}

/// how stored column widths become pixels: `digit` is the normal font's
/// widest digit in device pixels at `dpi`.
#[derive(Debug, Clone, Copy, PartialEq)]
struct ColumnScale {
    digit: f64,
    dpi: f64,
}

impl ColumnScale {
    const DEFAULT: Self = Self {
        digit: MAX_DIGIT_WIDTH_PX,
        dpi: 96.0,
    };

    /// the screen scale of `normal`: its widest digit rounded to whole pixels.
    fn screen(normal: NormalFace<'_>) -> Self {
        Self {
            digit: (digit_advance_em(normal.family) * normal.size_pt * PX_PER_PT)
                .round()
                .max(1.0),
            dpi: 96.0,
        }
    }

    /// ecma-376 §18.3.1.13: a stored width already folds in the padding, so
    /// excel truncates it to whole device pixels; returned in 96dpi pixels.
    fn pixels(self, width: f64) -> f32 {
        (((256.0 * width + (128.0 / self.digit).floor()) / 256.0 * self.digit).floor() * 96.0
            / self.dpi) as f32
    }

    /// a screen column no `<col>` sizes: `defaultColWidth`, else `baseColWidth`
    /// digits plus 5 pixels of padding and gridline, rounded up to a multiple
    /// of 8 (ecma-376 §18.3.1.81).
    fn default_pixels(self, format: &SheetFormat) -> f32 {
        format.default_col_width.map_or_else(
            || {
                let base = format
                    .base_col_width
                    .map_or(DEFAULT_BASE_COL_WIDTH, f64::from);
                (((base * self.digit + 5.0) / 8.0).ceil() * 8.0) as f32
            },
            |width| self.pixels(width),
        )
    }

    /// the stored width [`Self::pixels`] truncates to `pixels`, on excel's
    /// 1/256-character grid (ecma-376 §18.3.1.13).
    fn width(self, pixels: f32) -> f64 {
        (f64::from(pixels) * self.dpi / 96.0 / self.digit * 256.0).trunc() / 256.0
    }
}

/// the stored width of a column no `<col>` sizes: `defaultColWidth`, else the
/// width of the screen default [`GridGeometry::new`] lays out.
pub fn default_col_width(sheet: &Sheet, styles: &Stylesheet) -> f64 {
    sheet.format.default_col_width.unwrap_or_else(|| {
        let scale = ColumnScale::screen(NormalFace::from_styles(styles));
        scale.width(scale.default_pixels(&sheet.format))
    })
}

/// row height in points -> pixels at 96dpi.
pub fn row_pt_to_px(pt: f64) -> f32 {
    (pt * PX_PER_PT) as f32
}

/// height in points excel gives a row auto-fitted to `size_pt` text, on
/// excel's quarter-point grid. the constants are fitted to the row bands in
/// excel's own renders of the fidelity corpus.
pub fn autofit_row_height_pt(size_pt: f64) -> f64 {
    (((size_pt * AUTOFIT_LINE_RATIO - AUTOFIT_LEADING_PT) * 4.0).round() / 4.0).max(0.0)
}

const AUTOFIT_LINE_RATIO: f64 = 1.4615;
const AUTOFIT_LEADING_PT: f64 = 2.0769;

/// how row heights are resolved: on screen excel's quarter-point fit, in
/// print excel's device grid at the metrics dpi, where every row lands on
/// whole device pixels and a font-sized row takes `round(1.2 x size) + 1` of
/// them (excel for mac's print rows at 72dpi: arial 10 -> 13pt, calibri 11 ->
/// 14pt, calibri or arial 12 -> 15pt).
#[derive(Debug, Clone, Copy, PartialEq)]
enum RowFit {
    Screen,
    Print { dpi: f64 },
}

impl RowFit {
    fn natural(self, size_pt: f64) -> f64 {
        match self {
            Self::Screen => autofit_row_height_pt(size_pt),
            Self::Print { dpi } => {
                (((1.2 * size_pt * dpi / 72.0).round() + 1.0) * 72.0 / dpi).max(0.0)
            }
        }
    }

    fn stored(self, height: f64, scale: Option<f64>) -> f64 {
        match self {
            Self::Screen => height,
            Self::Print { dpi } => {
                (height * scale.unwrap_or(1.0) * dpi / 72.0 + 1e-9).floor() * 72.0 / dpi
            }
        }
    }

    /// in print, excel refits unpinned defaults near the natural height.
    /// source rules also refit high arial 10 defaults and shrink low calibri 11 defaults.
    fn default_row(
        self,
        sheet: &Sheet,
        default_pt: f64,
        normal: NormalFace<'_>,
        source_normal_family: Option<&str>,
    ) -> (f64, Option<f64>) {
        let Self::Print { dpi } = self else {
            return (default_pt, None);
        };
        let unpinned = sheet
            .format
            .default_row_height_pt
            .filter(|_| !sheet.format.custom_height);
        let natural = self.natural(normal.size_pt);
        let height = if unpinned.is_some() && (default_pt - natural).abs() <= 1.0 + 1e-9 {
            natural
        } else {
            self.stored(default_pt, None)
        };
        if source_normal_family == Some("Arial")
            && normal.size_pt == 10.0
            && let Some(declared) = unpinned
            && declared - natural > 1.0 + 1e-9
            && default_pt - natural > 1.0 + 1e-9
        {
            return (height, Some(natural));
        }
        let height = if source_normal_family == Some("Calibri")
            && let Some(declared) = unpinned
            && natural - declared > 1.0 + 1e-9
            && let shrunk = ((declared * natural / DEFAULT_ROW_HEIGHT_PT * dpi / 72.0) - 0.5 - 1e-9)
                .ceil()
                * 72.0
                / dpi
            && shrunk >= 1.0
        {
            height.min(shrunk)
        } else {
            height
        };
        (height, None)
    }
}

/// the baseline step of wrapped `size_pt` text: one fitted row of it, on
/// the print grid when `print_dpi` is set.
pub(crate) fn line_pitch_pt(size_pt: f64, print_dpi: Option<f64>) -> f64 {
    print_dpi
        .map_or(RowFit::Screen, |dpi| RowFit::Print { dpi })
        .natural(size_pt)
}

/// the font `cellXfs[0]` resolves to: what a cell inheriting the normal style renders in.
pub(crate) fn normal_font(styles: &Stylesheet) -> Option<&Font> {
    styles.font_for(0).or_else(|| styles.fonts.first())
}

pub(crate) fn normal_font_family(styles: &Stylesheet) -> &str {
    normal_font(styles)
        .and_then(|font| font.name.as_deref())
        .filter(|name| !name.trim().is_empty())
        .unwrap_or("Calibri")
}

/// the height in points of a row no `ht` sizes, before autofit.
pub fn declared_row_height(sheet: &Sheet) -> f64 {
    sheet
        .format
        .default_row_height_pt
        .unwrap_or(DEFAULT_ROW_HEIGHT_PT)
}

/// the normal font the row grid measures with; on the print path it is the
/// same value the text falls back to, so the two cannot disagree.
#[derive(Debug, Clone, Copy)]
struct NormalFace<'a> {
    size_pt: f64,
    family: Option<&'a str>,
}

impl<'a> NormalFace<'a> {
    fn from_styles(styles: &'a Stylesheet) -> Self {
        let font = normal_font(styles);
        Self {
            size_pt: font
                .and_then(|font| font.size_pt)
                .filter(|pt| pt.is_finite() && *pt > 0.0)
                .unwrap_or(DEFAULT_FONT_SIZE_PT),
            family: font.and_then(|font| font.name.as_deref()),
        }
    }

    fn from_metrics(metrics: &'a PrintMetrics) -> Self {
        Self {
            size_pt: Some(metrics.font_size_pt as f64)
                .filter(|pt| pt.is_finite() && *pt > 0.0)
                .unwrap_or(DEFAULT_FONT_SIZE_PT),
            family: Some(metrics.font_family.as_str()),
        }
    }
}

/// one `indent` level in the renderer's 96dpi space: three spaces of the
/// normal font (ecma-376 §18.8.1, whatever the cell's own font), each snapped
/// to whole device pixels as excel lays them out. excel for mac's print at
/// 72dpi indents calibri 11 by 6pt a level and arial 10 by 9pt.
pub(crate) fn indent_step_px(styles: &Stylesheet, print: Option<&PrintMetrics>) -> f32 {
    match print {
        Some(metrics) => indent_step(NormalFace::from_metrics(metrics), metrics.dpi as f64),
        None => indent_step(NormalFace::from_styles(styles), 96.0),
    }
}

/// [`indent_step_px`] of the `normal` face laid out at `dpi`.
fn indent_step(normal: NormalFace<'_>, dpi: f64) -> f32 {
    let space = (space_advance_em(normal.family) * normal.size_pt * dpi / 72.0).round();
    (3.0 * space * 96.0 / dpi) as f32
}

/// the space advance in em of common office faces and their metric twins.
fn space_advance_em(family: Option<&str>) -> f64 {
    let Some(family) = family else {
        return CALIBRI_SPACE_EM;
    };
    match family.trim().to_ascii_lowercase().as_str() {
        "calibri" | "carlito" => CALIBRI_SPACE_EM,
        "arial" | "helvetica" | "liberation sans" | "arimo" => 0.2778,
        "times new roman" | "liberation serif" | "tinos" => 0.25,
        "courier new" | "liberation mono" | "cousine" => 0.6001,
        "cambria" | "caladea" => 0.2202,
        "aptos" => 0.2031,
        "verdana" => 0.3516,
        "tahoma" => 0.3125,
        "georgia" => 0.2412,
        "trebuchet ms" => 0.3013,
        "century gothic" => 0.2769,
        "arial narrow" => 0.2280,
        "candara" => 0.2168,
        "consolas" => 0.5498,
        _ => 0.25,
    }
}

const CALIBRI_SPACE_EM: f64 = 0.2261;

/// the widest digit advance in em of common office faces and their metric
/// twins; others count in calibri's.
fn digit_advance_em(family: Option<&str>) -> f64 {
    let Some(family) = family else {
        return CALIBRI_DIGIT_EM;
    };
    match family.trim().to_ascii_lowercase().as_str() {
        "arial" | "helvetica" | "liberation sans" | "arimo" => 0.5562,
        "times new roman" | "liberation serif" | "tinos" => 0.5,
        "courier new" | "liberation mono" | "cousine" => 0.6001,
        "cambria" | "caladea" => 0.554,
        "aptos" => 0.534,
        "verdana" => 0.6362,
        "tahoma" => 0.5464,
        "trebuchet ms" => 0.524,
        "century gothic" => 0.554,
        "arial narrow" => 0.456,
        "consolas" => 0.5498,
        _ => CALIBRI_DIGIT_EM,
    }
}

const CALIBRI_DIGIT_EM: f64 = 1038.0 / 2048.0;

/// scale factor `fitted / declared` for stored `ht` when `defaultRowHeight`
/// (`declared`) is unpinned (`!customHeight`), the normal font is calibri or
/// unspecified (`fitted = fit.natural(normal.size_pt)`) and `fitted < declared`;
/// `None` skips rescaling (print still floors to the device grid). only print
/// applies it: `RowFit::stored` keeps stored heights on screen, as the screen
/// keeps the declared default for rows without one.
fn stored_height_scale(sheet: &Sheet, normal: NormalFace<'_>, fit: RowFit) -> Option<f64> {
    if sheet.format.custom_height {
        return None;
    }
    let declared = sheet
        .format
        .default_row_height_pt
        .filter(|pt| pt.is_finite() && *pt > 0.0)?;
    if !normal
        .family
        .is_none_or(|name| name.eq_ignore_ascii_case("calibri"))
    {
        return None;
    }
    let fitted = fit.natural(normal.size_pt);
    (fitted.is_finite() && fitted > 0.0 && fitted < declared).then_some(fitted / declared)
}

fn autofit_font_size(styles: &Stylesheet, style: Option<u32>, normal: NormalFace<'_>) -> f64 {
    style
        .and_then(|style| styles.font_for(style))
        .and_then(|font| font.size_pt)
        .filter(|pt| pt.is_finite() && *pt > 0.0)
        .unwrap_or(normal.size_pt)
}

fn autofit_floor(sheet: &Sheet, default_pt: f64, fit: RowFit) -> f64 {
    if fit == RowFit::Screen
        && sheet
            .format
            .default_row_height_pt
            .is_some_and(|pt| !(pt > 0.0 && pt <= MAX_ROW_HEIGHT_PT))
    {
        f64::NEG_INFINITY
    } else {
        default_pt
    }
}

/// the height a cell's font contributes to row autofit, if any: on screen only
/// a font taller than the sheet default grows a row, as excel keeps a declared
/// `defaultRowHeight` under smaller text; in print only a font larger than the
/// normal one does.
fn autofit_height(size: f64, default_pt: f64, normal: NormalFace<'_>, fit: RowFit) -> Option<f64> {
    let height = fit.natural(size);
    let grows = match fit {
        RowFit::Screen => height > default_pt,
        RowFit::Print { .. } => size > normal.size_pt && height > default_pt,
    };
    grows.then_some(height)
}

/// whether a cell at `at` carrying `style` participates in row autofit —
/// the single-cell form of the skip rules in `autofit_rows`; keep in sync.
pub fn autofit_relevant(
    sheet: &Sheet,
    styles: &Stylesheet,
    at: CellRef,
    style: Option<u32>,
) -> bool {
    if sheet.format.custom_height
        || sheet.row_heights.contains_key(&at.row)
        || sheet
            .merges
            .iter()
            .any(|range| range.end.row > range.start.row && range.start == at)
    {
        return false;
    }
    let default_pt = sheet
        .format
        .default_row_height_pt
        .unwrap_or(DEFAULT_ROW_HEIGHT_PT);
    let normal = NormalFace::from_styles(styles);
    autofit_height(
        autofit_font_size(styles, style, normal),
        autofit_floor(sheet, default_pt, RowFit::Screen),
        normal,
        RowFit::Screen,
    )
    .is_some()
        || styles
            .alignment_for(style.unwrap_or(0))
            .is_some_and(wrap::wraps)
            && !sheet.merges.iter().any(|range| range.start == at)
}

/// horizontal inset of a cell's text box in px: both paddings, and one indent level.
#[derive(Debug, Clone, Copy)]
struct TextInset {
    pad: f32,
    indent: f32,
}

impl TextInset {
    /// the inset of `fit`, its indent level the step the painted text indents by.
    fn of(fit: RowFit, normal: NormalFace<'_>) -> Self {
        match fit {
            RowFit::Screen => Self {
                pad: 2.0 * crate::xlsx_render::TEXT_PAD_PX,
                indent: indent_step(normal, 96.0),
            },
            RowFit::Print { dpi } => Self {
                pad: 5.0 * (96.0 / dpi) as f32,
                indent: indent_step(normal, dpi),
            },
        }
    }
}

/// the height a wrapped text cell asks of its row, one fitted line of its font
/// per estimated line, when it wraps onto a second line. Callers skip merge
/// anchors; a hidden column fits nothing.
fn wrapped_height(
    styles: &Stylesheet,
    style: Option<u32>,
    cell: &crate::xlsx_model::workbook::Cell,
    column_px: f32,
    inset: TextInset,
    normal: NormalFace<'_>,
    fit: RowFit,
) -> Option<f64> {
    if !matches!(cell.value, CellValue::Text { .. }) {
        return None;
    }
    let style = style.unwrap_or(0);
    let alignment = styles
        .alignment_for(style)
        .filter(|alignment| wrap::wraps(alignment))?;
    if column_px <= 0.0 {
        return None;
    }
    let indent = match alignment.h {
        Some(HAlign::Left | HAlign::Right) => {
            alignment.indent.unwrap_or(0).min(crate::xlsx_render::MAX_INDENT) as f32 * inset.indent
        }
        _ => 0.0,
    };
    let size = styles
        .font_for(style)
        .and_then(|font| font.size_pt)
        .filter(|pt| pt.is_finite() && *pt > 0.0)
        .unwrap_or(normal.size_pt);
    // the painter wraps the formatted text, and never beside a fill
    let formatted = crate::xlsx_model::numfmt::format_value(
        &cell.value,
        &crate::xlsx_render::format_code_for_style(styles, style),
        crate::xlsx_model::DateSystem::default(),
    );
    if formatted
        .layout
        .iter()
        .any(|part| part.kind != crate::xlsx_model::numfmt::FormatPartKind::Padding)
    {
        return None;
    }
    let lines = wrap::estimated_line_count(
        &formatted.text,
        (column_px - inset.pad - indent).max(0.0),
        size,
    );
    (lines > 1).then(|| (fit.natural(size) * lines as f64).min(MAX_ROW_HEIGHT_PT))
}

fn taller(a: Option<f64>, b: Option<f64>) -> Option<f64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    }
}

/// rows excel auto-fits, with the height each takes: every row that carries no
/// `ht` and is not pinned by `sheetFormatPr/@customHeight`. only content taller
/// than the sheet default grows a row.
fn autofit_rows(
    sheet: &Sheet,
    styles: &Stylesheet,
    (default_pt, arial_default_pt): (f64, Option<f64>),
    normal: NormalFace<'_>,
    column_px: impl Fn(ColId) -> f32,
    inset: TextInset,
    fit: RowFit,
) -> (f64, BTreeMap<RowId, f64>) {
    crate::xlsx_model::open_timing! {
        let _timing = crate::xlsx_model::open_timing::span("style_autofit");
    }
    let mut fitted = BTreeMap::new();
    if sheet.format.custom_height {
        return (default_pt, fitted);
    }
    let provisional_pt = arial_default_pt.unwrap_or(default_pt);
    let floor = autofit_floor(sheet, provisional_pt, fit);
    let mut has_taller_font = false;
    let mut font_height = |row, style| {
        let size = autofit_font_size(styles, style, normal);
        if arial_default_pt.is_some()
            && !has_taller_font
            && autofit_font_size(styles, Some(style.unwrap_or(0)), normal) > normal.size_pt
            && !sheet.row_hidden(row)
        {
            has_taller_font = true;
        }
        autofit_height(size, floor, normal, fit)
    };
    for &row in sheet.row_styles.keys() {
        crate::xlsx_model::open_timing! {
            crate::xlsx_model::open_timing::count("style_autofit_rows", 1);
        }
        if !sheet.row_heights.contains_key(&row)
            && let Some(style) = missing_row_style(sheet, row)
            && let Some(height) = font_height(row, Some(style))
        {
            fitted.insert(row, height);
        }
    }
    let spanned = merge_anchors(sheet, true);
    let anchors = merge_anchors(sheet, false);
    for (at, cell) in sheet.iter_cells() {
        crate::xlsx_model::open_timing! {
            crate::xlsx_model::open_timing::count("style_autofit_cells", 1);
        }
        #[cfg(any())]
        AUTOFIT_CELL_VISITS.set(AUTOFIT_CELL_VISITS.get().wrapping_add(1));
        if sheet.row_heights.contains_key(&at.row) {
            continue;
        }
        let spans_rows = spanned.contains(&(at.row, at.col));
        if spans_rows && arial_default_pt.is_none() {
            continue;
        }
        let style = sheet.effective_style(at);
        let height = font_height(at.row, style);
        if spans_rows {
            continue;
        }
        let wrapped = wrapped_height(styles, style, cell, column_px(at.col), inset, normal, fit)
            .filter(|height| *height > floor)
            .filter(|_| !anchors.contains(&(at.row, at.col)));
        if let Some(height) = taller(height, wrapped) {
            let entry = fitted.entry(at.row).or_insert(height);
            if height > *entry {
                *entry = height;
            }
        }
    }
    if has_taller_font {
        fitted.retain(|_, height| *height > default_pt);
        (default_pt, fitted)
    } else {
        (provisional_pt, fitted)
    }
}

/// the anchors of the sheet's merges, only those spanning rows when `spanning`.
fn merge_anchors(sheet: &Sheet, spanning: bool) -> HashSet<(RowId, ColId)> {
    sheet
        .merges
        .iter()
        .filter(|range| !spanning || range.end.row > range.start.row)
        .map(|range| (range.start.row, range.start.col))
        .collect()
}

fn missing_row_style(sheet: &Sheet, row: RowId) -> Option<u32> {
    if row >= MAX_ROWS || !sheet.row_styles.contains_key(&row) {
        return None;
    }
    let mut col = 0;
    for (at, _) in sheet.iter_cells_in_rect(row..row + 1, 0..crate::xlsx_model::MAX_COLS) {
        crate::xlsx_model::open_timing! {
            crate::xlsx_model::open_timing::count("style_missing_row_cells", 1);
        }
        if at.col != col {
            break;
        }
        col += 1;
    }
    (col < crate::xlsx_model::MAX_COLS)
        .then(|| sheet.effective_style(CellRef::new(row, col)))
        .flatten()
}

/// EMU -> pixels in the renderer's 96dpi coordinate space.
pub fn emu_to_px(emu: i64) -> f64 {
    emu as f64 / EMU_PER_PT * PX_PER_PT
}

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PrintMetrics {
    pub dpi: f32,
    pub max_digit_width: f32,
    pub default_row_height_pt: f32,
    pub default_column_width: Option<f64>,
    pub font_size_pt: f32,
    pub font_family: String,
    pub font_ascent: f32,
    pub font_descent: f32,
}

pub fn print_metrics_for_sheet<E>(
    sheet: &Sheet,
    styles: &Stylesheet,
    dpi: f32,
    measure: impl FnOnce(&str, f32, bool, bool) -> Result<(f32, f32, f32), E>,
) -> Result<PrintMetrics, E> {
    let family = normal_font_family(styles);
    let size = NormalFace::from_styles(styles).size_pt.clamp(1.0, 409.0) as f32;
    let font = normal_font(styles);
    let (digit_width, ascent, descent) = measure(
        family,
        size * dpi / 72.0,
        font.is_some_and(|font| font.bold),
        font.is_some_and(|font| font.italic),
    )?;
    Ok(PrintMetrics {
        dpi,
        max_digit_width: digit_width.round().clamp(1.0, 256.0),
        default_row_height_pt: declared_row_height(sheet).clamp(0.0, 409.0) as f32,
        default_column_width: sheet.format.default_col_width,
        font_size_pt: size,
        font_family: family.into(),
        font_ascent: ascent,
        font_descent: descent,
    })
}

impl PrintMetrics {
    /// a zero default row height is how a sheet declares `zeroHeight="1"`:
    /// every row without an explicit `ht` collapses, exactly as a zero default
    /// column width already collapses unsized columns.
    pub fn is_valid(&self) -> bool {
        !self.font_family.is_empty()
            && self.font_family.len() <= 1024
            && (36.0..=600.0).contains(&self.dpi)
            && (1.0..=256.0).contains(&self.max_digit_width)
            && (0.0..=409.0).contains(&self.default_row_height_pt)
            && self
                .default_column_width
                .is_none_or(|w| (0.0..=255.0).contains(&w))
            && (1.0..=409.0).contains(&self.font_size_pt)
            && (0.0..=4096.0).contains(&self.font_ascent)
            && (0.0..=4096.0).contains(&self.font_descent)
            && self.font_ascent + self.font_descent > 0.0
    }

    /// a column no `<col>` or `defaultColWidth` sizes: ecma-376 §18.3.1.81's
    /// `baseColWidth` digits plus 5 device pixels of padding and gridline, at
    /// the schema default `baseColWidth` of 8.
    pub fn base_column_pixels(&self) -> f32 {
        ((DEFAULT_BASE_COL_WIDTH * self.max_digit_width as f64 + 5.0) * 96.0 / self.dpi as f64)
            as f32
    }

    pub fn column_pixels(&self, width: f64) -> f32 {
        self.column_scale().pixels(width)
    }

    fn column_scale(&self) -> ColumnScale {
        ColumnScale {
            digit: self.max_digit_width as f64,
            dpi: self.dpi as f64,
        }
    }
}

const SIZE_CHUNK_LEN: usize = 256;
const _: () = assert!(
    (MAX_ROWS as usize).is_multiple_of(SIZE_CHUNK_LEN)
        && (MAX_COLS as usize).is_multiple_of(SIZE_CHUNK_LEN)
);

#[derive(Debug, Clone)]
struct SizeChunk {
    sum: f64,
    count: u32,
    /// stored values above zero.
    sized: u32,
    values: [f32; SIZE_CHUNK_LEN],
}

impl Default for SizeChunk {
    fn default() -> Self {
        Self {
            sum: 0.0,
            count: 0,
            sized: 0,
            values: [f32::NAN; SIZE_CHUNK_LEN],
        }
    }
}

#[derive(Debug)]
struct Sizes {
    chunks: Vec<SizeChunk>,
    limit: u32,
    default: f32,
    end: u32,
    count: u32,
}

impl Clone for Sizes {
    fn clone(&self) -> Self {
        #[cfg(any())]
        if self.limit == crate::xlsx_model::MAX_ROWS && !self.chunks.is_empty() {
            ROW_STORAGE_ALLOCATIONS.set(ROW_STORAGE_ALLOCATIONS.get().wrapping_add(1));
        }
        Self {
            chunks: self.chunks.clone(),
            limit: self.limit,
            default: self.default,
            end: self.end,
            count: self.count,
        }
    }
}

impl Sizes {
    fn from_values(limit: u32, default: f32, values: &[(u32, f32)]) -> Self {
        let end = values.last().map_or(0, |(index, _)| index + 1);
        #[cfg(any())]
        if limit == crate::xlsx_model::MAX_ROWS && end > 0 {
            ROW_STORAGE_ALLOCATIONS.set(ROW_STORAGE_ALLOCATIONS.get().wrapping_add(1));
        }
        let mut chunks = vec![SizeChunk::default(); (end as usize).div_ceil(SIZE_CHUNK_LEN)];
        for &(index, value) in values {
            let chunk = &mut chunks[index as usize / SIZE_CHUNK_LEN];
            chunk.values[index as usize % SIZE_CHUNK_LEN] = value;
            chunk.sum += f64::from(value);
            chunk.count += 1;
            chunk.sized += u32::from(value > 0.0);
        }
        for index in 1..=chunks.len() {
            let parent = index + (index & index.wrapping_neg());
            if parent <= chunks.len() {
                chunks[parent - 1].sum += chunks[index - 1].sum;
                chunks[parent - 1].count += chunks[index - 1].count;
                chunks[parent - 1].sized += chunks[index - 1].sized;
            }
        }
        Self {
            chunks,
            limit,
            default,
            end,
            count: values.len() as u32,
        }
    }

    fn prefix(&self, count: usize) -> (f64, u32, u32) {
        let mut index = count.min(self.chunks.len());
        let mut sum = 0.0;
        let mut count = 0;
        let mut sized = 0;
        while index > 0 {
            #[cfg(any())]
            PREFIX_QUERIES.set(PREFIX_QUERIES.get().wrapping_add(1));
            sum += self.chunks[index - 1].sum;
            count += self.chunks[index - 1].count;
            sized += self.chunks[index - 1].sized;
            index &= index - 1;
        }
        (sum, count, sized)
    }

    fn grow(&mut self, count: usize) {
        if count <= self.chunks.len() {
            return;
        }
        let old_len = self.chunks.len();
        let (sum, active, sized) = self.prefix(old_len);
        let count = count
            .next_power_of_two()
            .min((self.limit as usize).div_ceil(SIZE_CHUNK_LEN));
        #[cfg(any())]
        if self.limit == crate::xlsx_model::MAX_ROWS && count > self.chunks.capacity() {
            ROW_STORAGE_ALLOCATIONS.set(ROW_STORAGE_ALLOCATIONS.get().wrapping_add(1));
        }
        self.chunks.resize(count, SizeChunk::default());
        for index in old_len..count {
            let start = index & (index + 1);
            if start < old_len {
                let (before, preceding, sized_before) = self.prefix(start);
                self.chunks[index].sum = sum - before;
                self.chunks[index].count = active - preceding;
                self.chunks[index].sized = sized - sized_before;
            }
        }
    }

    fn set(&mut self, index: u32, value: Option<f32>) {
        assert!(index < self.limit);
        let old = self.value(index);
        let chunk = index as usize / SIZE_CHUNK_LEN;
        self.grow(chunk + 1);
        self.chunks[chunk].values[index as usize % SIZE_CHUNK_LEN] = value.unwrap_or(f32::NAN);
        let delta = f64::from(value.unwrap_or(0.0)) - f64::from(old.unwrap_or(0.0));
        let added = u32::from(value.is_some() && old.is_none());
        let removed = u32::from(value.is_none() && old.is_some());
        let was_sized = old.is_some_and(|size| size > 0.0);
        let is_sized = value.is_some_and(|size| size > 0.0);
        let mut current = chunk + 1;
        while current <= self.chunks.len() {
            #[cfg(any())]
            PREFIX_UPDATES.set(PREFIX_UPDATES.get().wrapping_add(1));
            self.chunks[current - 1].sum += delta;
            self.chunks[current - 1].count += added;
            self.chunks[current - 1].count -= removed;
            self.chunks[current - 1].sized += u32::from(is_sized && !was_sized);
            self.chunks[current - 1].sized -= u32::from(was_sized && !is_sized);
            current += current & current.wrapping_neg();
        }
        self.count += added;
        self.count -= removed;
        if value.is_some() {
            self.end = self.end.max(index + 1);
        } else if index + 1 == self.end {
            self.end = self.last();
        }
    }

    fn last(&self) -> u32 {
        if self.count == 0 {
            return 0;
        }
        let mut index = 0;
        let mut count = 0;
        let mut step = 1 << self.chunks.len().ilog2();
        while step > 0 {
            #[cfg(any())]
            PREFIX_QUERIES.set(PREFIX_QUERIES.get().wrapping_add(1));
            let next = index + step;
            if next <= self.chunks.len() && count + self.chunks[next - 1].count < self.count {
                count += self.chunks[next - 1].count;
                index = next;
            }
            step >>= 1;
        }
        let last = self.chunks[index]
            .values
            .iter()
            .rposition(|value| !value.is_nan())
            .unwrap();
        (index * SIZE_CHUNK_LEN + last + 1) as u32
    }

    /// index of the last track with a nonzero size. tracks past the last
    /// stored value take the default, so they decide unless it is zero.
    fn last_sized(&self) -> Option<u32> {
        let implicit = self.default > 0.0;
        if implicit && self.end < self.limit {
            return Some(self.limit - 1);
        }
        let sized = |node: usize| {
            let chunk = &self.chunks[node - 1];
            let unset = ((node & node.wrapping_neg()) * SIZE_CHUNK_LEN) as u32 - chunk.count;
            chunk.sized + if implicit { unset } else { 0 }
        };
        let mut total = 0;
        let mut index = self.chunks.len();
        while index > 0 {
            total += sized(index);
            index &= index - 1;
        }
        if total == 0 {
            return None;
        }
        let mut index = 0;
        let mut below = 0;
        let mut step = 1 << self.chunks.len().ilog2();
        while step > 0 {
            let next = index + step;
            if next <= self.chunks.len() && below + sized(next) < total {
                below += sized(next);
                index = next;
            }
            step >>= 1;
        }
        let within = self.chunks[index]
            .values
            .iter()
            .rposition(|&size| size > 0.0 || (implicit && size.is_nan()))?;
        Some((index * SIZE_CHUNK_LEN + within) as u32)
    }

    fn width(&self, index: u32) -> f32 {
        self.value(index).unwrap_or(self.default)
    }

    fn value(&self, index: u32) -> Option<f32> {
        let chunk = self.chunks.get(index as usize / SIZE_CHUNK_LEN)?;
        let value = chunk.values[index as usize % SIZE_CHUNK_LEN];
        (!value.is_nan()).then_some(value)
    }

    fn offset(&self, index: u32) -> f32 {
        let chunk = index as usize / SIZE_CHUNK_LEN;
        let (mut sum, mut count, _) = self.prefix(chunk);
        if let Some(chunk) = self.chunks.get(chunk) {
            #[cfg(any())]
            PREFIX_QUERIES.set(PREFIX_QUERIES.get().wrapping_add(1));
            for &value in &chunk.values[..index as usize % SIZE_CHUNK_LEN] {
                if !value.is_nan() {
                    sum += f64::from(value);
                    count += 1;
                }
            }
        }
        self.boundary(index, sum, count)
    }

    fn boundary(&self, index: u32, sum: f64, count: u32) -> f32 {
        if index == count {
            sum as f32
        } else {
            (sum + f64::from(self.default) * f64::from(index - count)) as f32
        }
    }

    fn at(&self, position: f32) -> u32 {
        if position.is_nan() || position < 0.0 {
            return 0;
        }
        let edge = self.offset(self.end);
        if position >= edge {
            if self.default == 0.0 {
                return self.end;
            }
            let (sum, count, _) = self.prefix(self.chunks.len());
            let mut index = self
                .end
                .saturating_add(((position - edge) / self.default) as u32);
            while index > self.end && position < self.boundary(index, sum, count) {
                index -= 1;
            }
            while index < u32::MAX && position >= self.boundary(index + 1, sum, count) {
                index += 1;
            }
            return index;
        }
        let mut index = 0;
        let mut sum = 0.0;
        let mut count = 0;
        let mut step = 1 << self.chunks.len().ilog2();
        while step > 0 {
            #[cfg(any())]
            PREFIX_QUERIES.set(PREFIX_QUERIES.get().wrapping_add(1));
            let next = index + step;
            if next <= self.chunks.len() {
                let next_sum = sum + self.chunks[next - 1].sum;
                let next_count = count + self.chunks[next - 1].count;
                let boundary = self.boundary((next * SIZE_CHUNK_LEN) as u32, next_sum, next_count);
                if position >= boundary {
                    sum = next_sum;
                    count = next_count;
                    index = next;
                }
            }
            step >>= 1;
        }
        let mut offset = sum;
        let implicit = (index * SIZE_CHUNK_LEN) as u32 - count;
        if implicit > 0 {
            offset += f64::from(self.default) * f64::from(implicit);
        }
        for (within, &value) in self.chunks[index].values.iter().enumerate() {
            offset += f64::from(if value.is_nan() { self.default } else { value });
            if position < offset as f32 {
                return (index * SIZE_CHUNK_LEN + within) as u32;
            }
        }
        ((index + 1) * SIZE_CHUNK_LEN) as u32
    }
}

#[derive(Debug, Clone)]
pub struct GridGeometry {
    columns: Sizes,
    rows: Sizes,
    spanned: Arc<HashSet<(RowId, ColId)>>,
    anchors: Arc<HashSet<(RowId, ColId)>>,
    inset: TextInset,
    column_scale: ColumnScale,
}

impl GridGeometry {
    /// build cumulative offset tables from a sheet's custom widths/heights.
    pub fn new(sheet: &Sheet, styles: &Stylesheet) -> Self {
        let normal = NormalFace::from_styles(styles);
        let scale = ColumnScale::screen(normal);
        Self::with_sizes(
            sheet,
            styles,
            scale.default_pixels(&sheet.format),
            declared_row_height(sheet),
            normal,
            scale,
            RowFit::Screen,
            None,
        )
    }

    pub fn for_print(sheet: &Sheet, styles: &Stylesheet, metrics: &PrintMetrics) -> Self {
        Self::for_print_with_custom_rows(sheet, styles, metrics, None::<(&str, fn(RowId) -> bool)>)
    }

    /// applies print rules for the resolved source normal family and custom rows.
    #[doc(hidden)]
    pub fn for_print_with_custom_rows(
        sheet: &Sheet,
        styles: &Stylesheet,
        metrics: &PrintMetrics,
        source_row_rules: Option<(&str, impl Fn(RowId) -> bool)>,
    ) -> Self {
        Self::with_sizes(
            sheet,
            styles,
            metrics
                .default_column_width
                .map_or(metrics.base_column_pixels(), |width| {
                    metrics.column_pixels(width)
                }),
            metrics.default_row_height_pt as f64,
            NormalFace::from_metrics(metrics),
            metrics.column_scale(),
            RowFit::Print {
                dpi: metrics.dpi as f64,
            },
            source_row_rules
                .as_ref()
                .map(|(family, custom)| (*family, custom as &dyn Fn(RowId) -> bool)),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with_sizes(
        sheet: &Sheet,
        styles: &Stylesheet,
        default_col_px: f32,
        declared_row_pt: f64,
        normal: NormalFace<'_>,
        column_scale: ColumnScale,
        fit: RowFit,
        source_row_rules: Option<(&str, &dyn Fn(RowId) -> bool)>,
    ) -> Self {
        let inset = TextInset::of(fit, normal);
        #[cfg(any())]
        GEOMETRY_CONSTRUCTIONS.set(GEOMETRY_CONSTRUCTIONS.get().wrapping_add(1));
        let row_defaults = fit.default_row(
            sheet,
            declared_row_pt,
            normal,
            source_row_rules.map(|(family, _)| family),
        );
        let shrink_custom_row = match source_row_rules {
            Some(("Calibri", custom)) => Some(custom),
            _ => None,
        };
        let scale = stored_height_scale(sheet, normal, fit);
        let columns: Vec<_> = sheet
            .col_widths
            .iter()
            .map(|(&col, &width)| {
                (
                    col,
                    if sheet.col_hidden(col) {
                        0.0
                    } else {
                        column_scale.pixels(width)
                    },
                )
            })
            .collect();
        let columns = Sizes::from_values(crate::xlsx_model::MAX_COLS, default_col_px, &columns);
        let (default_row_pt, fitted) = autofit_rows(
            sheet,
            styles,
            row_defaults,
            normal,
            |col| columns.width(col),
            inset,
            fit,
        );
        let default_row_px = if sheet.format.zero_height {
            0.0
        } else {
            row_pt_to_px(default_row_pt)
        };
        let sized: std::collections::BTreeSet<_> = sheet
            .row_heights
            .keys()
            .chain(fitted.keys())
            .copied()
            .chain(
                sheet
                    .iter_cells()
                    .map(|(at, _)| at.row)
                    .chain(sheet.row_styles.keys().copied())
                    .take(if sheet.format.zero_height {
                        usize::MAX
                    } else {
                        0
                    }),
            )
            .collect();
        let rows: Vec<_> = sized
            .into_iter()
            .filter_map(|row| {
                if shrink_custom_row.is_some_and(|shrink| shrink(row))
                    && let Some(&height) = sheet.row_heights.get(&row)
                    && !sheet.row_hidden(row)
                {
                    let shrunk = (height * 14.0 / 15.0 + 0.1).floor();
                    if shrunk >= 1.0 {
                        return Some((row, row_pt_to_px(shrunk)));
                    }
                }
                row_size(
                    sheet,
                    row,
                    fitted.get(&row).copied(),
                    scale,
                    default_row_pt,
                    fit,
                )
                .map(|size| (row, size))
            })
            .collect();
        let rows = Sizes::from_values(crate::xlsx_model::MAX_ROWS, default_row_px, &rows);
        Self {
            columns,
            rows,
            spanned: Arc::new(merge_anchors(sheet, true)),
            anchors: Arc::new(merge_anchors(sheet, false)),
            inset,
            column_scale,
        }
    }

    #[doc(hidden)]
    pub fn update_merges(&mut self, sheet: &Sheet) {
        self.spanned = Arc::new(merge_anchors(sheet, true));
        self.anchors = Arc::new(merge_anchors(sheet, false));
    }

    #[doc(hidden)]
    pub fn update_rows(
        &mut self,
        sheet: &Sheet,
        styles: &Stylesheet,
        rows: impl IntoIterator<Item = RowId>,
    ) {
        let normal = NormalFace::from_styles(styles);
        let default_pt = sheet
            .format
            .default_row_height_pt
            .unwrap_or(DEFAULT_ROW_HEIGHT_PT);
        let floor = autofit_floor(sheet, default_pt, RowFit::Screen);
        for row in rows {
            let mut fitted: Option<f64> = None;
            if !sheet.format.custom_height && !sheet.row_heights.contains_key(&row) {
                fitted = missing_row_style(sheet, row).and_then(|style| {
                    autofit_height(
                        autofit_font_size(styles, Some(style), normal),
                        floor,
                        normal,
                        RowFit::Screen,
                    )
                });
                for (at, cell) in sheet.iter_cells_in_rect(row..row + 1, 0..crate::xlsx_model::MAX_COLS) {
                    #[cfg(any())]
                    AUTOFIT_CELL_VISITS.set(AUTOFIT_CELL_VISITS.get().wrapping_add(1));
                    if self.spanned.contains(&(at.row, at.col)) {
                        continue;
                    }
                    let style = sheet.effective_style(at);
                    let wrapped = wrapped_height(
                        styles,
                        style,
                        cell,
                        self.columns.width(at.col),
                        self.inset,
                        normal,
                        RowFit::Screen,
                    )
                    .filter(|height| *height > floor)
                    .filter(|_| !self.anchors.contains(&(at.row, at.col)));
                    if let Some(height) = taller(
                        autofit_height(
                            autofit_font_size(styles, style, normal),
                            floor,
                            normal,
                            RowFit::Screen,
                        ),
                        wrapped,
                    ) {
                        fitted = Some(fitted.map_or(height, |old| old.max(height)));
                    }
                }
            }
            let size = row_size(sheet, row, fitted, None, default_pt, RowFit::Screen);
            if self.rows.value(row) != size {
                self.rows.set(row, size);
            }
        }
    }

    /// also refits the rows whose wrapped text the resized columns rewrap.
    #[doc(hidden)]
    pub fn update_columns(
        &mut self,
        sheet: &Sheet,
        styles: &Stylesheet,
        columns: impl IntoIterator<Item = ColId>,
    ) {
        let mut resized = std::collections::BTreeSet::new();
        for col in columns {
            let size = sheet.col_widths.get(&col).map(|&width| {
                if sheet.col_hidden(col) {
                    0.0
                } else {
                    self.column_scale.pixels(width)
                }
            });
            if self.columns.value(col) != size {
                self.columns.set(col, size);
                resized.insert(col);
            }
        }
        if resized.is_empty()
            || sheet.format.custom_height
            || !styles
                .cell_xfs
                .iter()
                .any(|xf| xf.alignment.as_ref().is_some_and(wrap::wraps))
        {
            return;
        }
        let rows: std::collections::BTreeSet<RowId> = sheet
            .iter_cells()
            .filter(|(at, cell)| {
                resized.contains(&at.col) && matches!(cell.value, CellValue::Text { .. })
            })
            .map(|(at, _)| at.row)
            .collect();
        self.update_rows(sheet, styles, rows);
    }

    pub fn col_x(&self, col: ColId) -> f32 {
        self.columns.offset(col)
    }

    pub fn row_y(&self, row: RowId) -> f32 {
        self.rows.offset(row)
    }

    pub fn col_at_x(&self, x: f32) -> ColId {
        self.columns.at(x)
    }

    pub fn row_at_y(&self, y: f32) -> RowId {
        self.rows.at(y)
    }

    /// last row with a nonzero height; hidden trailing rows end the grid early.
    pub fn last_row_with_height(&self) -> Option<RowId> {
        self.rows.last_sized()
    }

    /// last column with a nonzero width; hidden trailing columns end the grid early.
    pub fn last_col_with_width(&self) -> Option<ColId> {
        self.columns.last_sized()
    }

    /// half-open (row, col) ranges of cells intersecting the viewport, ending at
    /// the last track with extent.
    pub fn viewport_range(&self, vp: &Viewport) -> (Range<RowId>, Range<ColId>) {
        let bottom = self.row_y(MAX_ROWS);
        let right = self.col_x(MAX_COLS);
        let rows = match self.last_row_with_height() {
            Some(last) if bottom - vp.y > 0.0 => {
                let r0 = self.row_at_y(vp.y).min(last);
                let r1 = self.row_at_y((vp.y + vp.height).min(bottom)).min(last);
                r0..r1 + 1
            }
            _ => MAX_ROWS..MAX_ROWS,
        };
        let cols = match self.last_col_with_width() {
            Some(last) if right - vp.x > 0.0 => {
                let c0 = self.col_at_x(vp.x).min(last);
                let c1 = self.col_at_x((vp.x + vp.width).min(right)).min(last);
                c0..c1 + 1
            }
            _ => MAX_COLS..MAX_COLS,
        };
        (rows, cols)
    }
}

fn row_size(
    sheet: &Sheet,
    row: RowId,
    fitted: Option<f64>,
    scale: Option<f64>,
    default_pt: f64,
    fit: RowFit,
) -> Option<f32> {
    if sheet.format.zero_height {
        return Some(if sheet.row_hidden(row) {
            0.0
        } else {
            row_pt_to_px(
                sheet
                    .row_heights
                    .get(&row)
                    .map_or(default_pt, |&height| fit.stored(height, None)),
            )
        });
    }
    sheet
        .row_heights
        .get(&row)
        .copied()
        .map(|height| fit.stored(height, scale))
        .or(fitted)
        .map(|height| {
            if sheet.row_hidden(row) {
                0.0
            } else {
                row_pt_to_px(height)
            }
        })
}

