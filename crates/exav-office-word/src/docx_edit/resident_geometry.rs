// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use exav_office_base::shim::yrs::Any;

use crate::docx_edit::geometry::{GeometryPositionOutline, GeometryRead};
use crate::docx_edit::{EditingDoc, SegmentContent};

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ResidentLoc {
    pub story: String,
    pub para_id: String,
    pub offset: u64,
}

#[derive(Default, Deserialize)]
pub(crate) struct ResidentRequest {
    pub ranges: Vec<[u64; 2]>,
    pub selection: Option<[ResidentLoc; 2]>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ResidentParagraph {
    pub story: String,
    pub para_id: String,
    pub index: u32,
    pub from: u64,
    pub to: u64,
    pub leading: u64,
    /// Story units, leading blocks included.
    pub length: u64,
    pub story_order: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub controls: Vec<ResidentInlineControl>,
}

/// An inline control node: its story offset in the paragraph and its display range.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ResidentInlineControl {
    pub offset: u64,
    pub from: u64,
    pub to: u64,
}

/// A block control node and the story holding its content.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ResidentControl {
    pub story: String,
    pub content_story: String,
    pub from: u64,
    pub to: u64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ResidentCell {
    pub story: String,
    pub para_id: String,
    pub row: usize,
    pub column: usize,
    pub rowspan: usize,
    pub colspan: usize,
    pub from: u64,
    pub to: u64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ResidentTable {
    pub story: String,
    pub table_index: usize,
    pub from: u64,
    pub to: u64,
    pub at: ResidentLoc,
    pub cells: Vec<ResidentCell>,
}

#[derive(Serialize)]
pub(crate) struct ResidentGeometry {
    pub paragraphs: Vec<ResidentParagraph>,
    pub tables: Vec<ResidentTable>,
    pub controls: Vec<ResidentControl>,
    pub selection: Option<[u64; 2]>,
}

#[derive(Clone)]
enum Item {
    Paragraph(ResidentParagraph),
    Table(usize),
    Cell(usize, ResidentCell),
    Control(usize),
}

struct Entry {
    from: usize,
    to: usize,
    item: Item,
    /// The paragraph's inline controls: the point of each node's start and its display units.
    controls: Vec<(usize, u64)>,
}

/// A record before indexing: its range, its item and its inline control nodes.
type Record = (u64, u64, Item, Vec<(u64, u64)>);

pub(crate) struct ResidentGeometryIndex {
    epoch: u64,
    revision: u64,
    points: Vec<(u64, bool)>,
    shifts: Vec<i64>,
    entries: Vec<Entry>,
    maxima: Vec<usize>,
    carets: HashMap<(String, String), usize>,
    stories: HashSet<String>,
    tables: Vec<ResidentTable>,
    table_entries: Vec<usize>,
    controls: Vec<ResidentControl>,
}

fn span(value: Option<&Any>) -> usize {
    match value {
        Some(Any::Number(value)) if value.is_finite() && *value >= 1.0 && value.fract() == 0.0 => {
            *value as usize
        }
        _ => 1,
    }
}

fn map(value: Option<&Any>) -> Option<&HashMap<String, Any>> {
    match value {
        Some(Any::Map(value)) => Some(value),
        _ => None,
    }
}

fn array(value: Option<&Any>) -> &[Any] {
    match value {
        Some(Any::Array(value)) => value,
        _ => &[],
    }
}

/// The first paragraph of `story`, through the block controls it holds when it
/// has none of its own. Empty when the story holds no paragraph at all.
fn first_paragraph_id(
    doc: &EditingDoc,
    outline: &GeometryPositionOutline,
    story: &str,
    depth: usize,
) -> Result<String, String> {
    if let Some(paragraph) = outline
        .get(story)
        .and_then(|projected| projected.paragraphs.first())
    {
        return Ok(paragraph.para_id.clone());
    }
    if depth > 256 {
        return Ok(String::new());
    }
    let units = doc
        .story_segment_units(story)
        .map_err(|error| error.to_string())?;
    for segment in units.iter().flatten() {
        let SegmentContent::OtherEmbed { kind, payload } = &segment.content else {
            continue;
        };
        if kind == "blockSdt" {
            let content = child(payload.get("story"), format!("{story}:sdt0"));
            let para_id = first_paragraph_id(doc, outline, &content, depth + 1)?;
            if !para_id.is_empty() {
                return Ok(para_id);
            }
        }
    }
    Ok(String::new())
}

fn child(value: Option<&Any>, fallback: String) -> String {
    match value {
        Some(Any::String(value)) => value.to_string(),
        _ => fallback,
    }
}

impl ResidentGeometryIndex {
    fn build(doc: &EditingDoc, root: &str, epoch: u64) -> Result<Self, String> {
        let GeometryRead::Value(outline) = doc.geometry_position_outline(root) else {
            return Err("unsupported geometry projection".to_owned());
        };
        Self::from_outline(doc, root, epoch, outline)
    }

    fn from_outline(
        doc: &EditingDoc,
        root: &str,
        epoch: u64,
        outline: GeometryPositionOutline,
    ) -> Result<Self, String> {
        let mut records: Vec<Record> = Vec::new();
        let mut tables = Vec::new();
        let mut controls = Vec::new();
        for (story, projected) in &outline {
            let paragraphs: HashMap<_, _> = projected
                .paragraphs
                .iter()
                .map(|paragraph| (paragraph.para_id.as_str(), paragraph))
                .collect();
            let units = doc
                .story_segment_units(story)
                .map_err(|error| error.to_string())?;
            let mut cursor = projected.content_start;
            let mut table_index = 0;
            for (index, unit) in units.iter().enumerate() {
                let properties = unit.iter().find_map(|segment| match &segment.content {
                    SegmentContent::Pilcrow(properties) => Some(properties),
                    _ => None,
                });
                // A story can end in a block control with no paragraph after it.
                let paragraph = match properties {
                    Some(properties) => match paragraphs.get(properties.para_id.as_str()) {
                        Some(paragraph) => Some(*paragraph),
                        None => continue,
                    },
                    None => None,
                };
                if let (Some(properties), Some(paragraph)) = (properties, paragraph) {
                    let from = projected.content_start + paragraph.display_start + 1;
                    let to = from + paragraph.length;
                    let mut expanded = 0;
                    let inline = paragraph
                        .controls
                        .iter()
                        .map(|&[offset, size]| {
                            let start = from + offset + expanded;
                            expanded += size - 1;
                            (start, size)
                        })
                        .collect();
                    records.push((
                        from,
                        to,
                        Item::Paragraph(ResidentParagraph {
                            story: story.clone(),
                            para_id: properties.para_id.clone(),
                            index: index as u32,
                            from,
                            to,
                            leading: paragraph.leading,
                            length: paragraph.length - expanded + paragraph.leading,
                            story_order: 0,
                            controls: Vec::new(),
                        }),
                        inline,
                    ));
                }
                let mut leading = 0;
                for segment in unit {
                    let SegmentContent::OtherEmbed { kind, payload } = &segment.content else {
                        continue;
                    };
                    if kind == "table" {
                        let Some(paragraph) = paragraph else {
                            break;
                        };
                        let id = tables.len();
                        let start = cursor;
                        let mut size = 0;
                        let mut occupied: HashMap<usize, HashSet<usize>> = HashMap::new();
                        let mut cells = Vec::new();
                        let complete = ["tblPr", "grid", "rows"]
                            .iter()
                            .all(|key| payload.contains_key(*key));
                        let rows: &[Any] = if complete {
                            array(payload.get("rows"))
                        } else {
                            &[]
                        };
                        for (row, data) in rows.iter().enumerate() {
                            let mut row_size = 0;
                            let mut column = 0;
                            for (cell_index, data) in
                                array(map(Some(data)).and_then(|row| row.get("cells")))
                                    .iter()
                                    .enumerate()
                            {
                                while occupied
                                    .get(&row)
                                    .is_some_and(|used| used.contains(&column))
                                {
                                    column += 1;
                                }
                                let data = map(Some(data));
                                let properties = map(data.and_then(|cell| cell.get("tcPr")));
                                let rowspan =
                                    span(properties.and_then(|value| value.get("rowspan")));
                                let colspan =
                                    span(properties.and_then(|value| value.get("colspan")));
                                let cell_story = child(
                                    data.and_then(|cell| cell.get("story")),
                                    format!("{story}:t{table_index}:r{row}c{cell_index}"),
                                );
                                let content_size = outline
                                    .get(&cell_story)
                                    .ok_or_else(|| "missing cell projection".to_owned())?
                                    .size;
                                let cell_from = start + 2 + size + row_size;
                                let cell_to = cell_from + content_size + 2;
                                let para_id = first_paragraph_id(doc, &outline, &cell_story, 0)?;
                                let cell = ResidentCell {
                                    story: cell_story,
                                    para_id,
                                    row,
                                    column,
                                    rowspan,
                                    colspan,
                                    from: cell_from,
                                    to: cell_to,
                                };
                                records.push((
                                    cell_from,
                                    cell_to,
                                    Item::Cell(id, cell.clone()),
                                    Vec::new(),
                                ));
                                cells.push(cell);
                                for row in row..row + rowspan {
                                    occupied
                                        .entry(row)
                                        .or_default()
                                        .extend(column..column + colspan);
                                }
                                column += colspan;
                                row_size += content_size + 2;
                            }
                            size += row_size + 2;
                        }
                        let end = start + size + 2;
                        tables.push(ResidentTable {
                            story: story.clone(),
                            table_index,
                            from: start,
                            to: end,
                            at: ResidentLoc {
                                story: story.clone(),
                                para_id: paragraph.para_id.clone(),
                                offset: leading,
                            },
                            cells,
                        });
                        records.push((start, end, Item::Table(id), Vec::new()));
                        cursor = end;
                        leading += 1;
                        table_index += 1;
                    } else if kind == "blockSdt" {
                        let content_story = child(payload.get("story"), format!("{story}:sdt0"));
                        let size = outline
                            .get(&content_story)
                            .ok_or_else(|| "missing control projection".to_owned())?
                            .size;
                        let end = cursor + size + 2;
                        records.push((cursor, end, Item::Control(controls.len()), Vec::new()));
                        controls.push(ResidentControl {
                            story: story.clone(),
                            content_story,
                            from: cursor,
                            to: end,
                        });
                        cursor = end;
                        leading += 1;
                    } else if kind == "pageBreak" || kind == "columnBreak" {
                        cursor += 1;
                        leading += 1;
                    }
                }
                if let Some(paragraph) = paragraph {
                    cursor =
                        projected.content_start + paragraph.display_start + paragraph.length + 2;
                }
            }
        }
        let mut containers: Vec<(u64, u64, Vec<&str>)> = tables
            .iter()
            .map(|table| {
                let stories = table.cells.iter().map(|cell| cell.story.as_str());
                (table.from, table.to, stories.collect())
            })
            .chain(controls.iter().map(|control| {
                (
                    control.from,
                    control.to,
                    vec![control.content_story.as_str()],
                )
            }))
            .collect();
        containers.sort_by(|a, b| nested_first((a.0, a.1), (b.0, b.1)));
        let mut story_order = HashMap::from([(root.to_owned(), 0)]);
        for (_, _, stories) in containers {
            for story in stories {
                let next = story_order.len();
                story_order.entry(story.to_owned()).or_insert(next);
            }
        }
        let mut keys = BTreeMap::new();
        for (from, to, _, inline) in &records {
            keys.insert((*from, false), 0);
            keys.insert((*to, true), 0);
            // Text typed at a control's start moves the control.
            for (start, _) in inline {
                keys.insert((*start, true), 0);
            }
        }
        let points: Vec<_> = keys.keys().copied().collect();
        for (index, key) in points.iter().enumerate() {
            keys.insert(*key, index);
        }
        let mut entries: Vec<_> = records
            .into_iter()
            .map(|(from, to, mut item, inline)| {
                if let Item::Paragraph(paragraph) = &mut item {
                    paragraph.story_order =
                        *story_order.get(&paragraph.story).unwrap_or(&usize::MAX);
                }
                Entry {
                    from: keys[&(from, false)],
                    to: keys[&(to, true)],
                    item,
                    controls: inline
                        .into_iter()
                        .map(|(start, size)| (keys[&(start, true)], size))
                        .collect(),
                }
            })
            .collect();
        entries.sort_by_key(|entry| entry.from);
        let mut table_entries = vec![0; tables.len()];
        for (index, entry) in entries.iter().enumerate() {
            if let Item::Table(id) = entry.item {
                table_entries[id] = index;
            }
        }
        let carets = entries
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| {
                if let Item::Paragraph(paragraph) = &entry.item {
                    Some(((paragraph.story.clone(), paragraph.para_id.clone()), index))
                } else {
                    None
                }
            })
            .collect();
        let mut result = Self {
            epoch,
            revision: doc.story_revisions.lock().unwrap().geometry,
            shifts: vec![0; points.len() + 1],
            points,
            maxima: vec![0; entries.len().max(1) * 4],
            entries,
            carets,
            stories: outline.keys().cloned().collect(),
            tables,
            table_entries,
            controls,
        };
        if !result.entries.is_empty() {
            result.build_maxima(1, 0, result.entries.len());
        }
        Ok(result)
    }

    fn build_maxima(&mut self, node: usize, from: usize, to: usize) -> usize {
        let maximum = if to - from == 1 {
            self.entries[from].to
        } else {
            let middle = (from + to) / 2;
            let left = self.build_maxima(node * 2, from, middle);
            let right = self.build_maxima(node * 2 + 1, middle, to);
            left.max(right)
        };
        self.maxima[node] = maximum;
        maximum
    }

    fn position(&self, point: usize) -> u64 {
        let mut index = point + 1;
        let mut shift = 0;
        while index > 0 {
            shift += self.shifts[index];
            index &= index - 1;
        }
        (self.points[point].0 as i64 + shift) as u64
    }

    /// Display units from `entry`'s content start `from` to its story offset `offset`.
    fn display_offset(&self, entry: &Entry, from: u64, offset: u64) -> u64 {
        let mut expanded = 0;
        for &(point, size) in &entry.controls {
            if self.position(point).saturating_sub(from + expanded) >= offset {
                break;
            }
            expanded += size - 1;
        }
        offset.saturating_add(expanded)
    }

    fn locate(&self, at: &ResidentLoc) -> Option<u64> {
        let entry = &self.entries[*self.carets.get(&(at.story.clone(), at.para_id.clone()))?];
        let Item::Paragraph(paragraph) = &entry.item else {
            return None;
        };
        let from = self.position(entry.from);
        let to = self.position(entry.to);
        let offset = at.offset.saturating_sub(paragraph.leading);
        Some(from + self.display_offset(entry, from, offset).min(to - from))
    }

    fn move_text(
        &mut self,
        story: &str,
        para_id: &str,
        offset: u32,
        delta: i64,
        insertion: bool,
    ) -> bool {
        let Some(&entry) = self.carets.get(&(story.to_owned(), para_id.to_owned())) else {
            return false;
        };
        let start = self.position(self.entries[entry].from);
        let end = self.position(self.entries[entry].to);
        let offset = self.display_offset(&self.entries[entry], start, u64::from(offset));
        if offset > end - start {
            return false;
        }
        let at = start + offset;
        let (mut left, mut right) = (0, self.points.len());
        while left < right {
            let middle = (left + right) / 2;
            let position = self.position(middle);
            let before = if insertion {
                (position, self.points[middle].1) <= (at, false)
            } else {
                position < at
            };
            if before {
                left = middle + 1;
            } else {
                right = middle;
            }
        }
        let mut index = left + 1;
        while index < self.shifts.len() {
            self.shifts[index] += delta;
            index += index.isolate_lowest_one();
        }
        true
    }

    fn intersect(
        &self,
        node: usize,
        from: usize,
        to: usize,
        range: [u64; 2],
        found: &mut HashSet<usize>,
    ) {
        if self.position(self.maxima[node]) < range[0]
            || self.position(self.entries[from].from) > range[1]
        {
            return;
        }
        if to - from == 1 {
            found.insert(from);
        } else {
            let middle = (from + to) / 2;
            self.intersect(node * 2, from, middle, range, found);
            self.intersect(node * 2 + 1, middle, to, range, found);
        }
    }

    fn query(&self, request: &ResidentRequest) -> ResidentGeometry {
        let mut found = HashSet::new();
        if !self.entries.is_empty() {
            for &range in &request.ranges {
                self.intersect(1, 0, self.entries.len(), range, &mut found);
            }
        }
        let mut paragraphs = Vec::new();
        let mut selected: HashMap<usize, Vec<ResidentCell>> = HashMap::new();
        let mut controls = Vec::new();
        for index in found {
            let entry = &self.entries[index];
            match &entry.item {
                Item::Paragraph(value) => {
                    let mut value = value.clone();
                    value.from = self.position(entry.from);
                    value.to = self.position(entry.to);
                    let mut expanded = 0;
                    for &(point, size) in &entry.controls {
                        let from = self.position(point);
                        value.controls.push(ResidentInlineControl {
                            offset: from - value.from - expanded + value.leading,
                            from,
                            to: from + size,
                        });
                        expanded += size - 1;
                    }
                    value.length = value.to - value.from - expanded + value.leading;
                    if value.story_order != usize::MAX {
                        paragraphs.push(value);
                    }
                }
                Item::Control(id) => {
                    let mut value = self.controls[*id].clone();
                    value.from = self.position(entry.from);
                    value.to = self.position(entry.to);
                    controls.push(value);
                }
                Item::Table(id) => {
                    selected.entry(*id).or_default();
                }
                Item::Cell(id, value) => {
                    let mut value = value.clone();
                    value.from = self.position(entry.from);
                    value.to = self.position(entry.to);
                    selected.entry(*id).or_default().push(value);
                }
            }
        }
        paragraphs.sort_by_key(|paragraph| (paragraph.story_order, paragraph.index));
        let mut tables: Vec<_> = selected
            .into_iter()
            .map(|(id, mut cells)| {
                let table = &self.tables[id];
                let source = &self.entries[self.table_entries[id]];
                cells.sort_by_key(|cell| (cell.row, cell.column));
                ResidentTable {
                    story: table.story.clone(),
                    table_index: table.table_index,
                    from: self.position(source.from),
                    to: self.position(source.to),
                    at: table.at.clone(),
                    cells,
                }
            })
            .collect();
        tables.sort_by(|a, b| nested_first((a.from, a.to), (b.from, b.to)));
        controls.sort_by(|a, b| nested_first((a.from, a.to), (b.from, b.to)));
        let selection = request
            .selection
            .as_ref()
            .and_then(|range| Some([self.locate(&range[0])?, self.locate(&range[1])?]));
        ResidentGeometry {
            paragraphs,
            tables,
            controls,
            selection,
        }
    }
}

/// Orders ranges nested ones first, then by start.
fn nested_first(a: (u64, u64), b: (u64, u64)) -> std::cmp::Ordering {
    if a == b {
        std::cmp::Ordering::Equal
    } else if a.0 <= b.0 && a.1 >= b.1 {
        std::cmp::Ordering::Greater
    } else if b.0 <= a.0 && b.1 >= a.1 {
        std::cmp::Ordering::Less
    } else {
        a.0.cmp(&b.0)
    }
}

impl EditingDoc {
    pub(crate) fn resident_geometry(
        &self,
        root: &str,
        request: &ResidentRequest,
    ) -> Result<ResidentGeometry, String> {
        let epoch = self.committed_epoch();
        let revision = self.story_revisions.lock().unwrap().geometry;
        {
            let mut cache = self.resident_geometry.lock().unwrap();
            if let Some(index) = cache
                .get_mut(root)
                .filter(|index| index.revision == revision)
            {
                index.epoch = epoch;
                return Ok(index.query(request));
            }
        }
        let index = ResidentGeometryIndex::build(self, root, epoch)?;
        let result = index.query(request);
        self.resident_geometry
            .lock()
            .unwrap()
            .insert(root.to_owned(), index);
        Ok(result)
    }

    /// Moves the resident geometry from epoch `before` to `after` past text
    /// edits of `story`, each `(para_id, offset, delta, insertion)` in turn:
    /// `delta` units inserted at `offset` or deleted up to it. `None` drops
    /// the indexes holding the story.
    pub(crate) fn advance_resident_geometry(
        &self,
        story: &str,
        before: u64,
        after: u64,
        moves: Option<&[(&str, u32, i64, bool)]>,
    ) {
        let revision = self.story_revisions.lock().unwrap().geometry;
        self.resident_geometry.lock().unwrap().retain(|_, index| {
            if index.epoch != before {
                return false;
            }
            if index.stories.contains(story) {
                let Some(moves) = moves else {
                    return false;
                };
                if !moves.iter().all(|&(para_id, offset, delta, insertion)| {
                    index.move_text(story, para_id, offset, delta, insertion)
                }) {
                    return false;
                }
            }
            index.epoch = after;
            index.revision = revision;
            true
        });
    }
}

