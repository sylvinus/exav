// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::{BTreeMap, HashMap, HashSet};

use serde::Serialize;
use exav_render_ooxml::shim::yrs::types::text::YChange;
use exav_render_ooxml::shim::yrs::{Any, Map, MapRef, Out, ReadTxn, Text, Transact};

use crate::docx_edit::bridge::inline_sdt_size;
use crate::docx_edit::empty_cells::{EmptyCell, named_cell_ids};
use crate::docx_edit::{
    EditError, EditingDoc, KIND_KEY, PARA_ID, STORIES, TableLocator, is_identity_key, is_pilcrow,
    map_string, story_ref, story_text,
};

#[derive(Debug, PartialEq, Serialize)]
#[serde(untagged)]
pub enum GeometryRead<T> {
    Value(T),
    Sentinel(GeometrySentinel),
}

#[derive(Debug, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum GeometrySentinel {
    Legacy,
    Fallback,
}

pub type GeometryPositionOutline = BTreeMap<String, GeometryStoryOutline>;

#[derive(Default, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeometryStoryOutline {
    pub content_start: u64,
    pub size: u64,
    pub paragraphs: Vec<GeometryParagraphOutline>,
}

#[derive(Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeometryParagraphOutline {
    pub para_id: String,
    pub display_start: u64,
    /// Display units of the content, inline controls counting their content and boundaries.
    pub length: u64,
    pub leading: u64,
    /// Inline controls as `[story offset within the content, display units]`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub controls: Vec<[u64; 2]>,
}

impl EditingDoc {
    pub fn geometry_position_outline(&self, root: &str) -> GeometryRead<GeometryPositionOutline> {
        let txn = self.doc.transact();
        let mut outline = BTreeMap::new();
        match build_story(&txn, &mut outline, root, 0, 0, &mut Scan::default()) {
            Ok(_) => GeometryRead::Value(outline),
            Err(()) => GeometryRead::Sentinel(GeometrySentinel::Legacy),
        }
    }

}

/// What a scanning outline walk collects: the unavailable tables it meets, and whether it stopped
/// at a depth or position limit, which leaves what lies beyond unread.
#[derive(Default)]
struct Scan {
    active: bool,
    found: Vec<TableLocator>,
    incomplete: bool,
    named_cells: Option<HashSet<String>>,
}

impl Scan {
    /// Records that the walk stopped at a limit: a scan that stopped there could not look, so it
    /// reports no result rather than an empty one.
    fn limit<V>(&mut self) -> Result<V, ()> {
        self.incomplete = true;
        Err(())
    }
}

/// `result`, except that a scanning walk takes `skipped` for a malformed entry so it still
/// reaches everything after it; a layout walk refuses the whole outline instead.
fn lenient<V>(scan: &Scan, result: Result<V, ()>, skipped: V) -> Result<V, ()> {
    match result {
        Err(()) if scan.active => Ok(skipped),
        other => other,
    }
}

fn plain_value<T: ReadTxn>(map: &MapRef, txn: &T, key: &str) -> Option<Any> {
    match map.get(txn, key) {
        Some(Out::Any(value)) => Some(value),
        _ => None,
    }
}

fn child_story(value: Option<&Any>, default: String) -> Result<String, ()> {
    match value {
        None | Some(Any::Null | Any::Undefined) => Ok(default),
        Some(Any::String(story)) => Ok(story.to_string()),
        _ => Err(()),
    }
}

const MAX_POSITION: u64 = (1 << 53) - 1;

fn build_story<T: ReadTxn>(
    txn: &T,
    outline: &mut GeometryPositionOutline,
    story_id: &str,
    content_start: u64,
    depth: usize,
    scan: &mut Scan,
) -> Result<u64, ()> {
    if let Some(existing) = outline.get(story_id) {
        return Ok(existing.size);
    }
    if depth > 256 || content_start > MAX_POSITION {
        return scan.limit();
    }
    let story = if scan.active {
        story_text(txn, story_id)
    } else {
        match story_ref(txn, story_id) {
            Ok(story) => Some(story),
            Err(EditError::CellHasNoStory(_)) => None,
            Err(_) => return Err(()),
        }
    };
    let Some(story) = story else {
        if scan.active
            && !scan
                .named_cells
                .get_or_insert_with(|| named_cell_ids(txn))
                .contains(story_id)
        {
            return Ok(0);
        }
        let cell = EmptyCell::new(story_id);
        let scratch = cell.doc().yrs_doc().transact();
        return build_story(&scratch, outline, story_id, content_start, depth, scan);
    };
    outline.insert(
        story_id.to_owned(),
        GeometryStoryOutline {
            content_start,
            ..Default::default()
        },
    );
    let mut cursor = 0;
    let mut inline_length = 0;
    let mut expanded = 0;
    let mut controls = Vec::new();
    let mut leading = 0;
    let mut paragraph_start = 0;
    let mut table_index = 0;
    let mut paragraphs = Vec::new();
    let mut seen = HashSet::new();
    for diff in story.diff(txn, YChange::identity) {
        match diff.insert {
            Out::Any(Any::String(text)) => inline_length += text.encode_utf16().count() as u64,
            Out::YMap(map) if is_pilcrow(&map, txn) => {
                let para_id = map_string(&map, txn, PARA_ID).unwrap_or_default();
                let controls = std::mem::take(&mut controls);
                if seen.insert(para_id.clone()) {
                    paragraphs.push(GeometryParagraphOutline {
                        para_id,
                        display_start: paragraph_start,
                        length: inline_length,
                        leading,
                        controls,
                    });
                }
                cursor = paragraph_start + inline_length + 2;
                paragraph_start = cursor;
                inline_length = 0;
                expanded = 0;
                leading = 0;
            }
            Out::YMap(map) => match map_string(&map, txn, KIND_KEY).as_deref().unwrap_or("") {
                "table" => {
                    let size = build_table(
                        txn,
                        outline,
                        &map,
                        story_id,
                        table_index,
                        content_start + cursor,
                        depth,
                        scan,
                    );
                    cursor += lenient(scan, size, 2)?;
                    table_index += 1;
                    paragraph_start = cursor;
                    leading += 1;
                }
                "blockSdt" => {
                    let child = child_story(
                        plain_value(&map, txn, "story").as_ref(),
                        format!("{story_id}:sdt0"),
                    );
                    let size = match lenient(scan, child.map(Some), None)? {
                        Some(child) => {
                            let size = build_story(
                                txn,
                                outline,
                                &child,
                                content_start + cursor + 1,
                                depth + 1,
                                scan,
                            );
                            lenient(scan, size, 0)?
                        }
                        None => 0,
                    };
                    cursor += size + 2;
                    paragraph_start = cursor;
                    leading += 1;
                }
                "pageBreak" | "columnBreak" if inline_length == 0 => {
                    cursor += 1;
                    paragraph_start = cursor;
                    leading += 1;
                }
                "sdt" => {
                    let size =
                        u64::from(inline_sdt_size(plain_value(&map, txn, "content").as_ref()));
                    controls.push([inline_length - expanded, size]);
                    inline_length += size;
                    expanded += size - 1;
                }
                _ => inline_length += 1,
            },
            _ => inline_length += 1,
        }
        if cursor > MAX_POSITION || inline_length > MAX_POSITION {
            return scan.limit();
        }
    }
    let size = cursor.max(
        paragraph_start
            + if inline_length > 0 {
                inline_length + 2
            } else {
                0
            },
    );
    if size > MAX_POSITION {
        return scan.limit();
    }
    let entry = outline.get_mut(story_id).unwrap();
    entry.size = size;
    entry.paragraphs = paragraphs;
    Ok(size)
}

#[allow(clippy::too_many_arguments)]
fn build_table<T: ReadTxn>(
    txn: &T,
    outline: &mut GeometryPositionOutline,
    map: &MapRef,
    story_id: &str,
    table_index: usize,
    start: u64,
    depth: usize,
    scan: &mut Scan,
) -> Result<u64, ()> {
    if start > MAX_POSITION {
        return scan.limit();
    }
    let Some(payload) = crate::docx_edit::unavailable_tables::table_payload(map, txn) else {
        if scan.active {
            scan.found
                .push(TableLocator::new(story_id, table_index as u32));
        }
        return Ok(2);
    };
    let rows = match payload.rows {
        Out::Any(rows) => Some(rows),
        _ => None,
    };
    let rows = match rows.as_ref() {
        Some(Any::Array(rows)) => rows.as_ref(),
        Some(Any::Buffer(_)) => return lenient(scan, Err(()), 2),
        _ => return Ok(2),
    };
    let mut table_size = 0;
    for (row_index, row) in rows.iter().enumerate() {
        let Any::Map(row) = row else {
            lenient(scan, Err(()), ())?;
            continue;
        };
        let cells = match row.get("cells") {
            Some(Any::Array(cells)) => cells.as_ref(),
            Some(Any::Buffer(_)) => {
                lenient(scan, Err(()), ())?;
                continue;
            }
            _ => {
                table_size += 2;
                if table_size > MAX_POSITION {
                    return scan.limit();
                }
                continue;
            }
        };
        let mut row_size = 0;
        for (cell_index, cell) in cells.iter().enumerate() {
            let Any::Map(cell) = cell else {
                lenient(scan, Err(()), ())?;
                continue;
            };
            let child = child_story(
                cell.get("story"),
                format!("{story_id}:t{table_index}:r{row_index}c{cell_index}"),
            );
            let Some(child) = lenient(scan, child.map(Some), None)? else {
                continue;
            };
            let child_start = start + 3 + table_size + row_size;
            let size = build_story(txn, outline, &child, child_start, depth + 1, scan);
            row_size += lenient(scan, size, 0)? + 2;
            if row_size > MAX_POSITION {
                return scan.limit();
            }
        }
        table_size += row_size + 2;
        if table_size > MAX_POSITION {
            return scan.limit();
        }
    }
    if table_size + 2 > MAX_POSITION {
        return scan.limit();
    }
    Ok(table_size + 2)
}

