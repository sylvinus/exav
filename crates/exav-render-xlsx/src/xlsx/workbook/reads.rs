// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::ops::Range;

use serde::{Deserialize, Serialize};
use crate::xlsx_calc::{ColumnRange, RowRange};
use crate::xlsx_model::Stylesheet;
use crate::xlsx_parse::{DefinedFunctionNames, display_formula};

use super::batch::MAX_REQUEST_BYTES;
use super::target::MAX_READ_CELLS;
use crate::xlsx::{
    CellEdit, CellRange, CellRef, DifferentialFormat, Error, Result, Sheet, SheetId, SheetInfo,
    Viewport, Workbook,
};

/// Sheet metadata shared by binding payloads.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SheetInfoWire {
    sheet_ids: Vec<String>,
    sheet_names: Vec<String>,
    active_sheet: u32,
    content_width: f32,
    content_height: f32,
    frozen_rows: u32,
    frozen_cols: u32,
    initial_scroll_x: f32,
    initial_scroll_y: f32,
    auto_filter: Option<String>,
}

impl SheetInfoWire {
    /// Combines typed sheet metadata with its auto-filter.
    pub fn new(info: SheetInfo, auto_filter: Option<String>) -> Self {
        Self {
            sheet_ids: info.sheet_ids,
            sheet_names: info.sheet_names,
            active_sheet: info.active_sheet.0,
            content_width: info.content_width,
            content_height: info.content_height,
            frozen_rows: info.frozen_rows,
            frozen_cols: info.frozen_cols,
            initial_scroll_x: info.initial_scroll_x,
            initial_scroll_y: info.initial_scroll_y,
            auto_filter,
        }
    }
}

fn read_json(value: &impl Serialize) -> Result<String> {
    serde_json::to_string(value).map_err(|error| Error::InvalidOperation(error.to_string()))
}

/// Longest `columns` or `rows` span a layout read parses; a valid A1 span is far shorter.
const MAX_SPAN_BYTES: usize = 32;

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SheetLayoutRequest {
    columns: Option<String>,
    rows: Option<String>,
}

#[derive(Debug, PartialEq, Serialize)]
struct SheetLayout {
    ok: bool,
    columns: Vec<ColumnLayout>,
    rows: Vec<RowLayout>,
}

#[derive(Debug, PartialEq, Serialize)]
struct ColumnLayout {
    index: u32,
    width: f64,
    hidden: bool,
}

#[derive(Debug, PartialEq, Serialize)]
struct RowLayout {
    index: u32,
    height: f64,
    hidden: bool,
}

impl SheetLayout {
    const REFUSED: Self = Self {
        ok: false,
        columns: Vec::new(),
        rows: Vec::new(),
    };

    fn read(sheet: &Sheet, styles: &Stylesheet, request: &SheetLayoutRequest) -> Self {
        let column_span = |source: &str| ColumnRange::parse_a1(source).map(|r| (r.start, r.end));
        let row_span = |source: &str| RowRange::parse_a1(source).map(|r| (r.start, r.end));
        let (Some(columns), Some(rows)) = (
            layout_span(request.columns.as_deref(), column_span),
            layout_span(request.rows.as_deref(), row_span),
        ) else {
            return Self::REFUSED;
        };
        if u64::from(columns.end - columns.start) + u64::from(rows.end - rows.start)
            > MAX_READ_CELLS
        {
            return Self::REFUSED;
        }
        let default_width = crate::xlsx_render::default_col_width(sheet, styles);
        let default_height = crate::xlsx_render::declared_row_height(sheet);
        Self {
            ok: true,
            columns: columns
                .map(|index| {
                    let hidden = sheet.col_hidden(index);
                    let preserved = sheet.hidden_col_widths.get(&index).filter(|_| hidden);
                    let width = preserved
                        .into_iter()
                        .chain(sheet.col_widths.get(&index))
                        .copied()
                        .find(|width| width.is_finite() && *width > 0.0)
                        .unwrap_or(default_width);
                    ColumnLayout {
                        index,
                        width,
                        hidden,
                    }
                })
                .collect(),
            rows: rows
                .map(|index| {
                    let hidden = sheet.row_hidden(index);
                    let height = if hidden {
                        sheet
                            .hidden_row_heights
                            .get(&index)
                            .copied()
                            .filter(|height| height.is_finite() && *height > 0.0)
                            .unwrap_or(default_height)
                    } else {
                        sheet
                            .row_heights
                            .get(&index)
                            .copied()
                            .filter(|height| height.is_finite() && *height > 0.0)
                            .unwrap_or(default_height)
                    };
                    RowLayout {
                        index,
                        height,
                        hidden,
                    }
                })
                .collect(),
        }
    }
}

/// An omitted span reads no tracks; a single column or row reads as a span of one.
fn layout_span<E>(
    source: Option<&str>,
    parse: impl Fn(&str) -> std::result::Result<(u32, u32), E>,
) -> Option<Range<u32>> {
    let source = match source {
        None => return Some(0..0),
        Some(source) if source.len() > MAX_SPAN_BYTES => return None,
        Some(source) if source.contains(':') => source.to_owned(),
        Some(source) => format!("{source}:{source}"),
    };
    let (start, end) = parse(&source).ok()?;
    Some(start..end.checked_add(1)?)
}

/// Filters and pagination for [`Workbook::list_defined_names`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "Request", deny_unknown_fields)]
pub struct DefinedNamesRequest {
    /// Omitted selects all scopes; null selects workbook scope.
    #[serde(
        default,
        deserialize_with = "scope_filter",
        skip_serializing_if = "Option::is_none"
    )]
    pub scope: Option<Option<u32>>,
    /// Number of matching names to skip, defaulting to zero.
    pub offset: Option<usize>,
    /// Page size from 1 to 100, defaulting to 100.
    pub limit: Option<usize>,
}

fn scope_filter<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Option<u32>>, D::Error> {
    Option::<u32>::deserialize(deserializer).map(Some)
}

/// One defined name in source order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DefinedNameInfo {
    /// Whether the name is hidden.
    pub hidden: bool,
    /// Defined name spelling.
    pub name: String,
    /// Formula or reference without a leading equals sign.
    pub refers_to: String,
    /// Local sheet index, or null for workbook scope.
    pub scope: Option<u32>,
}

/// A page of defined names at the current document version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DefinedNamesResult {
    /// Matching names in source order.
    pub items: Vec<DefinedNameInfo>,
    /// Offset of the next page, or null at the end.
    pub next_offset: Option<usize>,
    /// Total matching names before pagination.
    pub total: usize,
    /// Document version observed by this read.
    pub version: String,
    /// Set while the whole table is over the engine's size bound, which
    /// collaborators can reach together. Adding to it is refused, deleting always
    /// works, and it still saves, but such a file reopens only in other
    /// applications until the table is back under the bound.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub over_limit: bool,
}

/// One conditional-format rule and its sheet range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConditionalFormatInfo {
    /// Source differential-format index, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dxf_id: Option<u32>,
    /// Whether the rule type supports editing.
    pub editable: bool,
    /// Supported differential formatting properties.
    pub format: DifferentialFormat,
    /// Rule formulas in source order.
    pub formulas: Vec<String>,
    /// Rule identifier.
    pub id: String,
    /// Comparison operator, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    /// Rule evaluation priority.
    pub priority: u32,
    /// Source range or space-separated ranges in A1 notation.
    pub range: String,
    /// Conditional-format rule type.
    #[serde(rename = "type")]
    pub rule_type: String,
}

/// Limits reached by the last recalculation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CalculationStatus {
    /// Limited cells formatted relative to the active sheet.
    pub limited_cells: Vec<String>,
    /// Whether recalculation exhausted its shared budget, omitted when false.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub budget_exhausted: bool,
    /// Formula cells the engine could not compute, at most 10,000.
    pub unevaluated_cells: Vec<UnevaluatedStatus>,
}

/// A formula cell the engine could not compute. Iterative cycle members
/// and uncomputable functions keep Excel's saved value or blank.
/// Other gaps may show an engine result when the file saved none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnevaluatedStatus {
    /// The cell formatted relative to the active sheet.
    pub address: String,
    /// The uncomputable and unknown functions involved, sorted; empty when
    /// only gaps of the engine were.
    pub functions: Vec<String>,
}

pub(super) fn sheet_auto_filter(sheet: &Sheet) -> Option<String> {
    sheet
        .auto_filter
        .as_ref()
        .map(|filter| filter.range.to_a1())
}

impl Workbook {
    /// Returns the sheet's auto-filter range in A1 notation, or None when absent.
    pub fn auto_filter(&self, sheet: SheetId) -> Result<Option<String>> {
        self.sheet(sheet).map(sheet_auto_filter)
    }

    /// Lists conditional-format rules in group and rule order.
    pub fn conditional_formats(&self, sheet: SheetId) -> Result<Vec<ConditionalFormatInfo>> {
        let sheet_ref = self
            .model()
            .sheet(sheet)
            .ok_or_else(|| Error::InvalidOperation(format!("sheet {} not found", sheet.0)))?;
        let defined = DefinedFunctionNames::new(&self.model().defined_names);
        let names = defined.visible_from(Some(sheet));
        Ok(sheet_ref
            .conditional_formats
            .iter()
            .flat_map(|group| {
                group.rules.iter().map(|rule| ConditionalFormatInfo {
                    dxf_id: rule.dxf_id,
                    editable: rule.editable(),
                    format: rule.format.clone(),
                    formulas: rule
                        .formulas
                        .iter()
                        .map(|formula| display_formula(formula, names).into_owned())
                        .collect(),
                    id: rule.id.clone(),
                    operator: rule.operator.clone(),
                    priority: rule.priority,
                    range: group.sqref.clone(),
                    rule_type: rule.rule_type.clone(),
                })
            })
            .collect())
    }

    /// Returns the last recalculation's limited cells and budget status.
    pub fn calculation_status(&self) -> CalculationStatus {
        let calculation = self.last_calculation();
        CalculationStatus {
            limited_cells: calculation
                .limited_cells
                .iter()
                .map(|address| self.format_address(*address))
                .collect(),
            budget_exhausted: calculation.budget_exhausted,
            unevaluated_cells: calculation
                .unevaluated_cells
                .iter()
                .take(super::batch::MAX_DIAGNOSTIC_CELLS)
                .map(|cell| UnevaluatedStatus {
                    address: self.format_address(cell.address),
                    functions: cell.functions.clone(),
                })
                .collect(),
        }
    }
}

