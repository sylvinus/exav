// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Table styles from `a:tblStyleLst` and the per-cell cascade they drive.

use serde::{Deserialize, Serialize};

use crate::ooxml_drawingml::{ColorValue, ShapeFill, ShapeOutline};

/// An `a:tblStyleLst` part.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TableStyleList {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_style_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub styles: Vec<TableStyle>,
}

impl TableStyleList {
    pub fn is_empty(&self) -> bool {
        self.default_style_id.is_none() && self.styles.is_empty()
    }

    /// The style `style_id` names. `def` names the style the authoring UI hands
    /// a *new* table, not a fallback for one that names none, so a table naming
    /// no style resolves to nothing, as does an id the package does not define.
    pub fn style(&self, style_id: Option<&str>) -> Option<&TableStyle> {
        self.by_id(style_id?)
    }

    /// Resolves one cell against the named style, or to defaults when none resolves.
    pub fn resolve_cell(
        &self,
        style_id: Option<&str>,
        flags: TableStyleFlags,
        position: TableCellPosition,
    ) -> ResolvedCellStyle {
        self.style(style_id)
            .map(|style| style.resolve_cell(flags, position))
            .unwrap_or_default()
    }

    fn by_id(&self, style_id: &str) -> Option<&TableStyle> {
        self.styles.iter().find(|style| style.style_id == style_id)
    }
}

/// One `a:tblStyle`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TableStyle {
    pub style_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub style_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub whole_table: Option<TableStylePart>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub band1_row: Option<TableStylePart>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub band2_row: Option<TableStylePart>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_row: Option<TableStylePart>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_row: Option<TableStylePart>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_column: Option<TableStylePart>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_column: Option<TableStylePart>,
}

impl TableStyle {
    /// Applies `wholeTbl`, the row band, `firstCol`/`lastCol` then `firstRow`/`lastRow`.
    pub fn resolve_cell(
        &self,
        flags: TableStyleFlags,
        position: TableCellPosition,
    ) -> ResolvedCellStyle {
        let mut resolved = ResolvedCellStyle::default();
        let last_row = position.row_count.saturating_sub(1);
        let last_column = position.column_count.saturating_sub(1);

        resolved.apply_part(
            self.whole_table.as_ref(),
            RegionEdges {
                left: position.column == 0,
                right: position.column >= last_column,
                top: position.row == 0,
                bottom: position.row >= last_row,
            },
        );
        resolved.apply_part(self.band_part(flags, position), RegionEdges::row(position));
        if flags.first_column && position.column == 0 {
            resolved.apply_part(self.first_column.as_ref(), RegionEdges::column(position));
        }
        if flags.last_column && position.column_count > 0 && position.column == last_column {
            resolved.apply_part(self.last_column.as_ref(), RegionEdges::column(position));
        }
        if flags.first_row && position.row == 0 {
            resolved.apply_part(self.first_row.as_ref(), RegionEdges::row(position));
        }
        if flags.last_row && position.row_count > 0 && position.row == last_row {
            resolved.apply_part(self.last_row.as_ref(), RegionEdges::row(position));
        }
        resolved
    }

    fn band_part(
        &self,
        flags: TableStyleFlags,
        position: TableCellPosition,
    ) -> Option<&TableStylePart> {
        if !flags.band_row {
            return None;
        }
        let first = usize::from(flags.first_row);
        let last = position
            .row_count
            .checked_sub(1 + usize::from(flags.last_row))?;
        if position.row < first || position.row > last {
            return None;
        }
        if (position.row - first).is_multiple_of(2) {
            self.band1_row.as_ref()
        } else {
            self.band2_row.as_ref()
        }
    }
}

/// An `a:wholeTbl`, band, row or column style part.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TableStylePart {
    #[serde(default)]
    pub text: TableTextStyle,
    #[serde(default)]
    pub cell: TableCellStyle,
}

/// An `a:tcTxStyle`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TableTextStyle {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bold: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub italic: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<ColorValue>,
}

/// An `a:tcStyle`, or the fill and borders of a cell's own `a:tcPr`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TableCellStyle {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fill: Option<ShapeFill>,
    #[serde(default)]
    pub borders: TableCellBorders,
}

/// The `a:tcBdr` edges.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TableCellBorders {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left: Option<TableCellBorder>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right: Option<TableCellBorder>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top: Option<TableCellBorder>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bottom: Option<TableCellBorder>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inside_horizontal: Option<TableCellBorder>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inside_vertical: Option<TableCellBorder>,
}

/// One edge of an `a:tcBdr`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum TableCellBorder {
    /// An `a:noFill` line, which clears the edge a lower style part set.
    None,
    Line(Box<ShapeOutline>),
}

/// The `a:tblPr` flags that select which style parts apply.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TableStyleFlags {
    pub first_row: bool,
    pub last_row: bool,
    pub first_column: bool,
    pub last_column: bool,
    pub band_row: bool,
}

/// Where a cell sits in its table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TableCellPosition {
    pub row: usize,
    pub column: usize,
    pub row_count: usize,
    pub column_count: usize,
}

/// A cell's formatting after the style cascade.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ResolvedCellStyle {
    pub fill: Option<ShapeFill>,
    pub left: Option<ShapeOutline>,
    pub right: Option<ShapeOutline>,
    pub top: Option<ShapeOutline>,
    pub bottom: Option<ShapeOutline>,
    pub bold: Option<bool>,
    pub italic: Option<bool>,
    pub color: Option<ColorValue>,
}

impl ResolvedCellStyle {
    /// Applies a cell's own `a:tcPr`, the top of the cascade.
    pub fn apply_cell_style(&mut self, style: &TableCellStyle) {
        self.apply_cell(style, RegionEdges::CELL);
    }

    fn apply_part(&mut self, part: Option<&TableStylePart>, edges: RegionEdges) {
        let Some(part) = part else {
            return;
        };
        self.bold = part.text.bold.or(self.bold);
        self.italic = part.text.italic.or(self.italic);
        self.color = part.text.color.clone().or(self.color.take());
        self.apply_cell(&part.cell, edges);
    }

    fn apply_cell(&mut self, cell: &TableCellStyle, edges: RegionEdges) {
        if let Some(fill) = &cell.fill {
            self.fill = Some(fill.clone());
        }
        let borders = &cell.borders;
        let horizontal = borders.inside_horizontal.as_ref();
        let vertical = borders.inside_vertical.as_ref();
        apply_edge(
            &mut self.left,
            edge(edges.left, borders.left.as_ref(), vertical),
        );
        apply_edge(
            &mut self.right,
            edge(edges.right, borders.right.as_ref(), vertical),
        );
        apply_edge(
            &mut self.top,
            edge(edges.top, borders.top.as_ref(), horizontal),
        );
        apply_edge(
            &mut self.bottom,
            edge(edges.bottom, borders.bottom.as_ref(), horizontal),
        );
    }
}

/// Which sides of a style part's region a cell lies on.
#[derive(Clone, Copy, Debug)]
struct RegionEdges {
    left: bool,
    right: bool,
    top: bool,
    bottom: bool,
}

impl RegionEdges {
    const CELL: Self = Self {
        left: true,
        right: true,
        top: true,
        bottom: true,
    };

    fn row(position: TableCellPosition) -> Self {
        Self {
            left: position.column == 0,
            right: position.column + 1 >= position.column_count,
            top: true,
            bottom: true,
        }
    }

    fn column(position: TableCellPosition) -> Self {
        Self {
            left: true,
            right: true,
            top: position.row == 0,
            bottom: position.row + 1 >= position.row_count,
        }
    }
}

fn edge<'a>(
    outer: bool,
    boundary: Option<&'a TableCellBorder>,
    inside: Option<&'a TableCellBorder>,
) -> Option<&'a TableCellBorder> {
    if outer { boundary } else { inside }
}

fn apply_edge(target: &mut Option<ShapeOutline>, border: Option<&TableCellBorder>) {
    match border {
        Some(TableCellBorder::None) => *target = None,
        Some(TableCellBorder::Line(outline)) => *target = Some(outline.as_ref().clone()),
        None => {}
    }
}

