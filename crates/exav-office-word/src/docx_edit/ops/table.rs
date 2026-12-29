// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! Native table-structure operations over the yrs structural-table embed.
//!
//! A table is one map-backed unit in its parent story. Its `tblPr`, `grid`, and
//! `rows` fields are JSON-shaped [`Any`] values; every authored cell points at
//! an independent flat story. Since the three structural fields are atomic in
//! the persisted schema, each operation snapshots them, validates the grid,
//! rewrites them together in one transaction, and creates/removes cell stories
//! in that same transaction.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use exav_office_base::shim::yrs::types::Attrs;
use exav_office_base::shim::yrs::types::text::YChange;
use exav_office_base::shim::yrs::{
    Any, Assoc, Map, MapPrelim, MapRef, Out, ReadTxn, Text, TextRef, Transact, TransactionMut,
};

use crate::docx_edit::identity::IdAllocator;
use crate::docx_edit::op::{OpError, OpResult};
use crate::docx_edit::ops::{paragraph_content_before, utf16_len};
use crate::docx_edit::seed::border_side_sources;
use crate::docx_edit::sticky_positions::{sticky_index, sticky_offset};
use crate::docx_edit::{
    DEL, EditCtx, EditingDoc, HYPERLINK, INS, KIND_KEY, PARA_ID, PILCROW_KIND, ParagraphIdOrigin,
    Position, STORIES, check_position, insertion_attrs, is_identity_key, is_pilcrow, map_string,
    out_len, revision_value, story_ref,
};

const TR_INS: &str = "trIns";
const TR_DEL: &str = "trDel";

/// Story-local locator for one structural table embed.
///
/// `table_index` is the zero-based table ordinal in the parent story (the same
/// `t{n}` ordinal used when the initial cell-story IDs are minted).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TableLocator {
    pub story: String,
    pub table_index: u32,
}

impl TableLocator {
    pub fn new(story: impl Into<String>, table_index: u32) -> Self {
        Self {
            story: story.into(),
            table_index,
        }
    }
}

/// One cell addressed in the table's resolved rectangular grid.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CellLoc {
    pub story: String,
    pub table_index: u32,
    pub row: u32,
    pub column: u32,
}

impl CellLoc {
    pub fn new(story: impl Into<String>, table_index: u32, row: u32, column: u32) -> Self {
        Self {
            story: story.into(),
            table_index,
            row,
            column,
        }
    }

    pub fn table(&self) -> TableLocator {
        TableLocator::new(self.story.clone(), self.table_index)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum TableRowChangeKind {
    Insertion,
    Deletion,
    TableInsertion,
    TableDeletion,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TableRowChange {
    pub revision_id: String,
    pub kind: TableRowChangeKind,
    pub author: String,
    pub date: String,
    pub start: u32,
}

#[derive(Clone, Debug)]
struct CellData {
    tc_pr: HashMap<String, Any>,
    story: String,
}

#[derive(Clone, Debug)]
struct RowData {
    tr_pr: HashMap<String, Any>,
    cells: Vec<CellData>,
}

#[derive(Clone, Debug)]
struct TableData {
    tbl_pr: HashMap<String, Any>,
    grid: Vec<Any>,
    rows: Vec<RowData>,
}

#[derive(Clone, Debug)]
struct CellAnchor {
    row: usize,
    column: usize,
    rowspan: usize,
    colspan: usize,
    cell_index: usize,
    cell: CellData,
}

fn invalid(message: impl Into<String>) -> OpError {
    OpError::InvalidTable(message.into())
}

fn any_map(value: &Any, detail: &str) -> OpResult<HashMap<String, Any>> {
    match value {
        Any::Map(map) => Ok(map.as_ref().clone()),
        _ => Err(invalid(format!("{detail} must be a map"))),
    }
}

fn any_array(value: &Any, detail: &str) -> OpResult<Vec<Any>> {
    match value {
        Any::Array(values) => Ok(values.to_vec()),
        _ => Err(invalid(format!("{detail} must be an array"))),
    }
}

fn any_string(value: Option<&Any>, detail: &str) -> OpResult<String> {
    match value {
        Some(Any::String(value)) => Ok(value.to_string()),
        _ => Err(invalid(format!("{detail} must be a string"))),
    }
}

fn any_usize(value: Option<&Any>, default: usize, detail: &str) -> OpResult<usize> {
    let number = match value {
        None | Some(Any::Null | Any::Undefined) => return Ok(default),
        Some(Any::Number(value)) => *value,
        Some(Any::BigInt(value)) => *value as f64,
        _ => return Err(invalid(format!("{detail} must be a positive integer"))),
    };
    if !number.is_finite() || number < 1.0 || number.fract() != 0.0 {
        return Err(invalid(format!("{detail} must be a positive integer")));
    }
    Ok(number as usize)
}

fn any_number(value: Option<&Any>) -> Option<f64> {
    match value {
        Some(Any::Number(value)) if value.is_finite() => Some(*value),
        Some(Any::BigInt(value)) => Some(*value as f64),
        _ => None,
    }
}

fn row_revision_parts(value: &Any) -> Option<(String, String, String)> {
    let Any::Map(map) = value else {
        return None;
    };
    let id = match map.get("id").or_else(|| map.get("revisionId")) {
        Some(Any::String(value)) => value.to_string(),
        Some(Any::Number(value)) if value.is_finite() => value.to_string(),
        Some(Any::BigInt(value)) => value.to_string(),
        _ => return None,
    };
    let string = |key: &str| match map.get(key) {
        Some(Any::String(value)) => value.to_string(),
        _ => String::new(),
    };
    Some((id, string("author"), string("date")))
}

fn read_table<T: ReadTxn>(map: &MapRef, txn: &T) -> OpResult<TableData> {
    let payload =
        crate::docx_edit::unavailable_tables::table_payload(map, txn).ok_or(OpError::TableUnavailable)?;
    let plain = |value: Out, key: &str| match value {
        Out::Any(value) => Ok(value),
        _ => Err(invalid(format!("table is missing {key}"))),
    };
    let tbl_pr = any_map(&plain(payload.tbl_pr, "tblPr")?, "tblPr")?;
    let grid = any_array(&plain(payload.grid, "grid")?, "grid")?;
    let row_values = any_array(&plain(payload.rows, "rows")?, "rows")?;
    if row_values.is_empty() {
        return Err(invalid("table must contain at least one row"));
    }
    let mut rows = Vec::with_capacity(row_values.len());
    for (row_index, row_value) in row_values.iter().enumerate() {
        let row = any_map(row_value, &format!("row {row_index}"))?;
        let tr_pr = any_map(
            row.get("trPr")
                .ok_or_else(|| invalid(format!("row {row_index} is missing trPr")))?,
            &format!("row {row_index} trPr"),
        )?;
        let cells = any_array(
            row.get("cells")
                .ok_or_else(|| invalid(format!("row {row_index} is missing cells")))?,
            &format!("row {row_index} cells"),
        )?
        .into_iter()
        .enumerate()
        .map(|(cell_index, cell_value)| {
            let cell = any_map(&cell_value, &format!("row {row_index} cell {cell_index}"))?;
            let tc_pr = any_map(
                cell.get("tcPr").ok_or_else(|| {
                    invalid(format!("row {row_index} cell {cell_index} is missing tcPr"))
                })?,
                &format!("row {row_index} cell {cell_index} tcPr"),
            )?;
            let story = any_string(
                cell.get("story"),
                &format!("row {row_index} cell {cell_index} story"),
            )?;
            Ok(CellData { tc_pr, story })
        })
        .collect::<OpResult<Vec<_>>>()?;
        rows.push(RowData { tr_pr, cells });
    }
    let data = TableData { tbl_pr, grid, rows };
    anchors(&data)?;
    Ok(data)
}

fn span(cell: &CellData) -> OpResult<(usize, usize)> {
    Ok((
        any_usize(cell.tc_pr.get("rowspan"), 1, "rowspan")?,
        any_usize(cell.tc_pr.get("colspan"), 1, "colspan")?,
    ))
}

const MAX_FRAGMENT_COLUMNS: usize = 1000;
fn omitted_columns(row: &RowData, key: &str) -> OpResult<usize> {
    let value = row.tr_pr.get(key).or_else(|| {
        let Any::Map(original) = row.tr_pr.get("_originalFormatting")? else {
            return None;
        };
        original.get(key)
    });
    if matches!(value, None | Some(Any::Null | Any::Undefined)) {
        return Ok(0);
    }
    let count = any_number(value).ok_or_else(|| invalid(format!("invalid {key}")))?;
    if count < 0.0 || count.fract() != 0.0 || count > MAX_FRAGMENT_COLUMNS as f64 {
        return Err(invalid(format!("invalid {key}")));
    }
    Ok(count as usize)
}

fn anchors(data: &TableData) -> OpResult<(Vec<CellAnchor>, usize)> {
    let mut occupied: Vec<Vec<bool>> = vec![Vec::new(); data.rows.len()];
    let mut result = Vec::new();
    let mut total_columns = data.grid.len();
    let mut seen_stories = HashSet::new();
    for (row_index, row) in data.rows.iter().enumerate() {
        let mut column = omitted_columns(row, "gridBefore")?;
        for (cell_index, cell) in row.cells.iter().enumerate() {
            while occupied[row_index].get(column).copied().unwrap_or(false) {
                column += 1;
            }
            let (rowspan, colspan) = span(cell)?;
            if colspan > MAX_FRAGMENT_COLUMNS {
                return Err(invalid(format!(
                    "cell {} exceeds the column limit",
                    cell.story
                )));
            }
            let row_end = row_index.checked_add(rowspan).ok_or_else(|| {
                invalid(format!("cell {} spans beyond the final row", cell.story))
            })?;
            if row_end > data.rows.len() {
                return Err(invalid(format!(
                    "cell {} spans beyond the final row",
                    cell.story
                )));
            }
            let column_end = column
                .checked_add(colspan)
                .ok_or_else(|| invalid(format!("cell {} exceeds the column limit", cell.story)))?;
            if column_end > MAX_FRAGMENT_COLUMNS {
                return Err(invalid(format!(
                    "cell {} exceeds the column limit",
                    cell.story
                )));
            }
            if !seen_stories.insert(cell.story.clone()) {
                return Err(invalid(format!(
                    "cell story {:?} is referenced more than once",
                    cell.story
                )));
            }
            for row_slot in occupied.iter_mut().skip(row_index).take(rowspan) {
                if row_slot.len() < column + colspan {
                    row_slot.resize(column + colspan, false);
                }
                if row_slot[column..column + colspan].iter().any(|used| *used) {
                    return Err(invalid(format!(
                        "cell {} overlaps another cell",
                        cell.story
                    )));
                }
                row_slot[column..column + colspan].fill(true);
            }
            result.push(CellAnchor {
                row: row_index,
                column,
                rowspan,
                colspan,
                cell_index,
                cell: cell.clone(),
            });
            column += colspan;
            total_columns = total_columns.max(column);
        }
        let row_end = column.max(occupied[row_index].len()) + omitted_columns(row, "gridAfter")?;
        if row_end > MAX_FRAGMENT_COLUMNS {
            return Err(invalid("row exceeds the column limit"));
        }
        total_columns = total_columns.max(row_end);
    }
    if total_columns == 0 {
        return Err(invalid("table must contain at least one column"));
    }
    Ok((result, total_columns))
}

fn covering<'a>(anchors: &'a [CellAnchor], row: usize, column: usize) -> Option<&'a CellAnchor> {
    anchors.iter().find(|anchor| {
        anchor.row <= row
            && row < anchor.row + anchor.rowspan
            && anchor.column <= column
            && column < anchor.column + anchor.colspan
    })
}

fn table_at<T: ReadTxn>(txn: &T, locator: &TableLocator) -> OpResult<(TextRef, MapRef, u32)> {
    let story = match story_ref(txn, &locator.story) {
        Ok(story) => story,
        Err(crate::docx_edit::EditError::CellHasNoStory(_)) => {
            return Err(OpError::UnknownTable {
                story: locator.story.clone(),
                table_index: locator.table_index,
            });
        }
        Err(error) => return Err(error.into()),
    };
    let mut offset = 0u32;
    let mut table_index = 0u32;
    for diff in story.diff(txn, YChange::identity) {
        let len = out_len(&diff.insert);
        if let Out::YMap(map) = diff.insert
            && map_string(&map, txn, KIND_KEY).as_deref() == Some("table")
        {
            if table_index == locator.table_index {
                return Ok((story, map, offset));
            }
            table_index += 1;
        }
        offset += len;
    }
    Err(OpError::UnknownTable {
        story: locator.story.clone(),
        table_index: locator.table_index,
    })
}

pub(crate) fn table_revisions<T: ReadTxn>(table: &MapRef, txn: &T) -> [Option<Any>; 2] {
    let Ok(data) = read_table(table, txn) else {
        return [None, None];
    };
    [TR_INS, TR_DEL].map(|key| {
        let stamp = data.rows.first()?.tr_pr.get(key)?;
        data.rows
            .iter()
            .all(|row| row.tr_pr.get(key).and_then(row_revision_parts).is_some())
            .then(|| stamp.clone())
    })
}

/// Collects structural row revisions at their containing table embed. Multiple
/// rows from one table insertion intentionally collapse to one entry when they
/// share a revision id, matching the sidebar's "Inserted table" grouping.
pub(crate) fn table_row_changes<T: ReadTxn>(story: &TextRef, txn: &T) -> Vec<TableRowChange> {
    let mut changes = Vec::new();
    let mut offset = 0u32;
    for diff in story.diff(txn, YChange::identity) {
        let len = out_len(&diff.insert);
        if let Out::YMap(map) = diff.insert {
            push_table_row_changes(&map, txn, offset, &mut changes);
        }
        offset += len;
    }
    changes
}

/// [`table_row_changes`] of the one embed `map` at story index `offset`, if it is a table.
pub(crate) fn push_table_row_changes<T: ReadTxn>(
    map: &MapRef,
    txn: &T,
    offset: u32,
    changes: &mut Vec<TableRowChange>,
) {
    if map_string(map, txn, KIND_KEY).as_deref() != Some("table") {
        return;
    }
    let Ok(data) = read_table(map, txn) else {
        return;
    };
    for (key, row_kind, table_kind) in [
        (
            TR_INS,
            TableRowChangeKind::Insertion,
            TableRowChangeKind::TableInsertion,
        ),
        (
            TR_DEL,
            TableRowChangeKind::Deletion,
            TableRowChangeKind::TableDeletion,
        ),
    ] {
        let revisions: Vec<(String, String, String)> = data
            .rows
            .iter()
            .filter_map(|row| row.tr_pr.get(key).and_then(row_revision_parts))
            .collect();
        let whole_table = revisions.len() == data.rows.len()
            && revisions
                .first()
                .is_some_and(|first| revisions.iter().all(|revision| revision == first));
        if whole_table {
            let (revision_id, author, date) = revisions[0].clone();
            changes.push(TableRowChange {
                revision_id,
                kind: table_kind,
                author,
                date,
                start: offset,
            });
            continue;
        }
        for (revision_id, author, date) in revisions {
            if changes.iter().any(|change: &TableRowChange| {
                change.start == offset
                    && change.kind == row_kind
                    && change.revision_id == revision_id
            }) {
                continue;
            }
            changes.push(TableRowChange {
                revision_id,
                kind: row_kind,
                author,
                date,
                start: offset,
            });
        }
    }
}

impl EditingDoc {
    /// Story-global position of the table embed. Used by wasm awareness state
    /// to make a cell selection sticky without putting it in the document.
    #[cfg_attr(not(any()), allow(dead_code))]
    pub(crate) fn table_embed_index(&self, locator: &TableLocator) -> OpResult<u32> {
        let txn = self.yrs_doc().transact();
        table_at(&txn, locator).map(|(_, _, index)| index)
    }

    /// Resolves the table ordinal currently sitting at a sticky story index.
    #[cfg_attr(not(any()), allow(dead_code))]
    pub(crate) fn table_locator_at_index(
        &self,
        story_id: &str,
        target_index: u32,
    ) -> OpResult<TableLocator> {
        let txn = self.yrs_doc().transact();
        let story = story_ref(&txn, story_id).map_err(OpError::from)?;
        let mut offset = 0u32;
        let mut ordinal = 0u32;
        for diff in story.diff(&txn, YChange::identity) {
            let len = out_len(&diff.insert);
            if let Out::YMap(map) = diff.insert
                && map_string(&map, &txn, KIND_KEY).as_deref() == Some("table")
            {
                if offset == target_index {
                    return Ok(TableLocator::new(story_id, ordinal));
                }
                ordinal += 1;
            }
            offset += len;
        }
        Err(OpError::UnknownTable {
            story: story_id.to_owned(),
            table_index: ordinal,
        })
    }

    /// Canonicalizes a grid location to the covering cell's anchor and story.
    #[cfg_attr(not(any()), allow(dead_code))]
    pub(crate) fn resolve_cell_identity(&self, loc: &CellLoc) -> OpResult<(CellLoc, String)> {
        let txn = self.yrs_doc().transact();
        let (_, table, _) = table_at(&txn, &loc.table())?;
        let data = read_table(&table, &txn)?;
        let (cell_anchors, columns) = anchors(&data)?;
        let row = loc.row as usize;
        let column = loc.column as usize;
        if row >= data.rows.len() || column >= columns {
            return Err(invalid(format!(
                "cell {},{} is outside the {}x{} table",
                loc.row,
                loc.column,
                data.rows.len(),
                columns
            )));
        }
        let anchor = covering(&cell_anchors, row, column)
            .ok_or_else(|| invalid("cell location points at an unoccupied grid slot"))?;
        Ok((
            CellLoc::new(
                loc.story.clone(),
                loc.table_index,
                anchor.row as u32,
                anchor.column as u32,
            ),
            anchor.cell.story.clone(),
        ))
    }

    /// Finds a cell by stable cell-story identity, falling back to a clamped
    /// grid coordinate if the selected cell was removed by a local edit.
    #[cfg_attr(not(any()), allow(dead_code))]
    pub(crate) fn cell_loc_for_story(
        &self,
        locator: &TableLocator,
        cell_story: &str,
        fallback_row: u32,
        fallback_column: u32,
    ) -> OpResult<CellLoc> {
        let txn = self.yrs_doc().transact();
        let (_, table, _) = table_at(&txn, locator)?;
        let data = read_table(&table, &txn)?;
        let (cell_anchors, columns) = anchors(&data)?;
        if let Some(anchor) = cell_anchors
            .iter()
            .find(|anchor| anchor.cell.story == cell_story)
        {
            return Ok(CellLoc::new(
                locator.story.clone(),
                locator.table_index,
                anchor.row as u32,
                anchor.column as u32,
            ));
        }
        let row = (fallback_row as usize).min(data.rows.len() - 1);
        let column = (fallback_column as usize).min(columns - 1);
        let anchor = covering(&cell_anchors, row, column)
            .or_else(|| cell_anchors.last())
            .ok_or_else(|| invalid("table has no resolvable cells"))?;
        Ok(CellLoc::new(
            locator.story.clone(),
            locator.table_index,
            anchor.row as u32,
            anchor.column as u32,
        ))
    }

}

