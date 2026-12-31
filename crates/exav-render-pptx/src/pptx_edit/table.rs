// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use crate::pptx_parse::{GraphicFrameData, Table, TableRowSource, TableStructure};
use serde::{Deserialize, Serialize};
use exav_render_ooxml::shim::yrs::types::{AsPrelim, text::YChange};
use exav_render_ooxml::shim::yrs::{Any, In, Map, Out, ReadTxn, Text, TextRef, Transact};

use crate::pptx_edit::deck::{map_number, map_string, map_string_array, required_map, shape_ref};
use crate::pptx_edit::story::{materialize_paragraph_joins, snapshot_story, story_ref};
use crate::pptx_edit::{DeckSession, EditCtx, EditError, EditResult, PARA_ID, STORIES, ShapeSnapshot};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum TableInsertPosition {
    Before,
    After,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum TableColumnWidth {
    #[default]
    Split,
    Copy,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TableReceipt {
    pub slide_id: String,
    pub shape_id: String,
    pub row_count: usize,
    pub column_count: usize,
    pub new_cell_refs: Vec<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum TableEdit {
    InsertRow,
    DeleteRow,
    InsertColumn,
    DeleteColumn,
}

enum Action<'a> {
    Insert(TableInsertPosition, &'a [String], TableColumnWidth),
    Delete,
}

impl DeckSession {
}

fn resize(size: i64, delta: i64, parts: impl Iterator<Item = i64>) -> EditResult<i64> {
    let floor = checked_sum(parts)?;
    Ok(size
        .checked_add(delta)
        .filter(|size| *size <= 1_000_000_000_000_000)
        .map_or(floor, |size| size.max(floor)))
}

fn checked_sum(mut values: impl Iterator<Item = i64>) -> EditResult<i64> {
    values
        .try_fold(0_i64, |sum, value| sum.checked_add(value))
        .filter(|sum| *sum > 0 && *sum <= 1_000_000_000_000_000)
        .ok_or_else(|| invalid("table geometry exceeds the supported range"))
}

pub(crate) fn validate_table(table: &Table) -> EditResult<()> {
    if table.rows.is_empty()
        || table.grid.is_empty()
        || table.grid.iter().any(|w| *w <= 0)
        || table
            .rows
            .iter()
            .any(|row| row.height <= 0 || row.cells.len() != table.grid.len())
    {
        return Err(invalid(
            "table must have a rectangular grid with positive column widths and row heights",
        ));
    }
    if table
        .rows
        .iter()
        .flat_map(|row| &row.cells)
        .any(|cell| cell.merged || cell.grid_span != 1 || cell.row_span != 1)
    {
        return Err(invalid(
            "merged table cells are unsupported for structural edits; unmerge the table first",
        ));
    }
    Ok(())
}

fn find_shape<'a>(shapes: &'a [ShapeSnapshot], id: &str) -> Option<&'a ShapeSnapshot> {
    shapes.iter().find_map(|shape| {
        if shape.id == id {
            Some(shape)
        } else {
            find_shape(&shape.children, id)
        }
    })
}

fn invalid(message: impl Into<String>) -> EditError {
    EditError::InvalidTable(message.into())
}

pub(crate) fn source_cell(shape: &ShapeSnapshot, story_id: &str) -> Option<[usize; 2]> {
    let crate::pptx_parse::TextTarget::TableCell { row, cell } =
        crate::pptx_edit::save::text_target(story_id, &shape.id).ok()?
    else {
        return None;
    };
    match &shape.table_structure {
        Some(structure) => structure.rows.get(row)?.cells.get(cell).copied(),
        None => Some([row, cell]),
    }
}

pub(crate) fn validate_structure(shape: &ShapeSnapshot) -> EditResult<()> {
    let Some(structure) = &shape.table_structure else {
        return Ok(());
    };
    let Some(GraphicFrameData::Table(table)) = &shape.graphic else {
        return Err(invalid("table structure requires a table"));
    };
    validate_table(table)?;
    if structure.grid != table.grid
        || structure.columns.len() != table.grid.len()
        || structure.copied_columns.len() != table.grid.len()
        || structure.rows.len() != table.rows.len()
        || structure.story_keys.len() != shape.text_stories.len()
        || structure
            .story_keys
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != structure.story_keys.len()
        || shape.text_stories.len() != table.rows.len() * table.grid.len()
        || structure.rows.iter().zip(&table.rows).any(|(source, row)| {
            source.height != row.height
                || source.cells.len() != row.cells.len()
                || source.copied_cells.len() != row.cells.len()
        })
    {
        return Err(invalid("table grid, rows and text stories must agree"));
    }
    for (i, story) in shape.text_stories.iter().enumerate() {
        let expected = format!(
            "story:{}:table:{}:{}:",
            shape.id,
            i / table.grid.len(),
            i % table.grid.len()
        );
        if !story.id.starts_with(&expected) {
            return Err(invalid(
                "table text stories must match current cell positions",
            ));
        }
    }
    Ok(())
}

pub(crate) fn storage_key<T: ReadTxn>(txn: &T, story_id: &str) -> EditResult<String> {
    let Some((shape_id, address)) = story_id
        .strip_prefix("story:")
        .and_then(|id| id.split_once(":table:"))
    else {
        return Ok(story_id.into());
    };
    let shape = shape_ref(txn, shape_id)?;
    let Some(generation) = map_string(&shape, txn, "tableGeneration") else {
        return Ok(story_id.into());
    };
    let missing = || EditError::StoryNotFound(story_id.into());
    let (row, rest) = address.split_once(':').ok_or_else(missing)?;
    let (column, suffix) = rest.split_once(':').ok_or_else(missing)?;
    let row: usize = row.parse().map_err(|_| missing())?;
    let column: usize = column.parse().map_err(|_| missing())?;
    let columns = map_number(&shape, txn, "tableColumnCount")
        .filter(|n| n.fract() == 0.0 && *n > 0.0)
        .ok_or_else(missing)? as usize;
    if suffix != generation
        || column >= columns
        || address != format!("{row}:{column}:{generation}")
    {
        return Err(missing());
    }
    let at = row
        .checked_mul(columns)
        .and_then(|at| at.checked_add(column))
        .ok_or_else(missing)?;
    let Some(Out::Any(Any::Array(keys))) = shape.get(txn, "tableStoryKeys") else {
        return Err(missing());
    };
    match keys.get(at) {
        Some(Any::String(key)) => Ok(key.to_string()),
        _ => Err(missing()),
    }
}

pub(crate) fn project_paragraph_id(id: &str, storage_key: &str, public_id: &str) -> String {
    if storage_key == public_id {
        return id.into();
    }
    match id.strip_prefix(&format!("para:{storage_key}:")) {
        Some(suffix) => format!("para:{public_id}:{suffix}"),
        None => format!("para:{public_id}:id:{id}"),
    }
}

pub(crate) fn validate_history<T: ReadTxn>(txn: &T, shape: &ShapeSnapshot) -> EditResult<()> {
    let Some(structure) = &shape.table_structure else {
        return Ok(());
    };
    let map = shape_ref(txn, &shape.id)?;
    if map_string(&map, txn, "tableGeneration").as_deref() != Some(structure.generation.as_str())
        || map_number(&map, txn, "tableColumnCount") != Some(structure.grid.len() as f64)
        || map_string_array(&map, txn, "tableStoryKeys")? != structure.story_keys
    {
        return Err(invalid("table story storage and geometry must agree"));
    }
    Ok(())
}

#[derive(Debug, Default, PartialEq)]
pub(crate) struct EditLog {
    generation: Option<String>,
    pub(crate) edits: std::collections::BTreeMap<String, String>,
}

impl EditLog {
}

