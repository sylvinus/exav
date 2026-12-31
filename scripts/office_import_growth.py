"""Work and memory that follow the size of a file and not its square, as
the tests/growth.rs of the format crates ask.

PAIRS has the form of SUBSTITUTE in scripts/office-import.py.
"""

GUARD = "exav_render_ooxml::shim::guard"

PAIRS = {
    # A paragraph over it was drawn as one line; the budget bounds the work.
    "ooxml_text/src/measure/mod.rs": [
        (
            "pub(crate) const MAX_RUNS: usize = 10_000;",
            "pub(crate) const MAX_RUNS: usize = 1_000_000;",
        ),
    ],
    "xlsx_raster/src/font.rs": [
        # A long text of a cell is mostly outside the picture.
        (
            """    let mut cache = face.cache.borrow_mut();
    for pos in glyphs {
""",
            f"""    let mut cache = face.cache.borrow_mut();
    if !{GUARD}::work(glyphs.len() as u64 / 16) {{
        return;
    }}
    // How far from its place a glyph may have ink, at the most.
    let reach = 8.0 * face.units_per_em() as f32 * scale + BOLD_OFFSET_PX;
    for pos in glyphs {{
        let at = pen + pos.x_offset * scale - ox;
        if at < -reach || at > pixmap.width() as f32 + reach {{
            pen += pos.x_advance * scale;
            continue;
        }}
""",
        ),
    ],
    "xlsx/src/conditional.rs": [
        (
            """        let range_tests = rules
            .iter()
            .map(|rule| rule.ranges.len() as u64)
            .sum::<u64>();
""",
            """        // The rules of a group share its ranges, looked at once for all of them.
        let mut groups: Vec<&[CellRange]> = Vec::new();
        let mut places = HashMap::new();
        let group_of: Vec<usize> = rules
            .iter()
            .map(|rule| {
                *places
                    .entry((rule.ranges.as_ptr(), rule.ranges.len()))
                    .or_insert_with(|| {
                        groups.push(&rule.ranges);
                        groups.len() - 1
                    })
            })
            .collect();
        let range_tests = groups
            .iter()
            .map(|ranges| ranges.len() as u64)
            .sum::<u64>();
""",
        ),
        (
            """            let candidates: Vec<usize> = (0..rules.len())
                .filter(|&index| {
                    rules[index]
                        .ranges
                        .iter()
                        .any(|range| (range.start.row..=range.end.row).contains(&row))
                })
                .collect();
            if candidates.is_empty() {
                continue;
            }
""",
            f"""            let in_row: Vec<Vec<CellRange>> = groups
                .iter()
                .map(|ranges| {{
                    let holds = |range: &&CellRange| (range.start.row..=range.end.row).contains(&row);
                    ranges.iter().filter(holds).copied().collect()
                }})
                .collect();
            let candidates: Vec<usize> = (0..rules.len())
                .filter(|&index| !in_row[group_of[index]].is_empty())
                .collect();
            if candidates.is_empty() {{
                continue;
            }}
            let columns: u64 = cols.iter().map(|range| u64::from(range.end - range.start)).sum();
            let ranges: usize = in_row.iter().map(Vec::len).sum();
            let looks = (ranges + candidates.len()) as u64;
            if !{GUARD}::work(columns.saturating_mul(looks) / 64) {{
                pending += 1;
                break;
            }}
""",
        ),
        (
            """                let Some(first) = candidates
                    .iter()
                    .map(|&index| &rules[index])
                    .find(|rule| rule.covers(at))
                else {
                    continue;
                };
""",
            """                let covered: Vec<bool> = in_row
                    .iter()
                    .map(|ranges| ranges.iter().any(|range| range.contains(at)))
                    .collect();
                let here: Vec<usize> = candidates
                    .iter()
                    .copied()
                    .filter(|&index| covered[group_of[index]])
                    .collect();
                let Some(first) = here.first().map(|&index| &rules[index]) else {
                    continue;
                };
""",
        ),
        (
            "                            &candidates,\n                            at,\n",
            "                            &here,\n                            at,\n",
        ),
        (
            "        candidates: &[usize],\n        at: CellRef,\n",
            "        covering: &[usize],\n        at: CellRef,\n",
        ),
        (
            """        for &index in candidates {
            let rule = &rules[index];
            if !rule.covers(at) {
                continue;
            }
""",
            """        for &index in covering {
            let rule = &rules[index];
""",
        ),
    ],
    # The part of a note on a page takes the blocks it shows, not the whole note.
    ("docx_layout", "types.rs"): [
        (
            """    pub blocks: Option<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measures: Option<Vec<Value>>,
""",
            """    pub blocks: Option<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measures: Option<Vec<Value>>,
    /// The place in the note of the first of `blocks`, which are those shown alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocks_from: Option<usize>,
""",
        ),
    ],
    ("docx_edit", "engine.rs"): [
        (
            """            measures,
            height,
            anchor_doc_start,
""",
            """            measures,
            blocks_from,
            height,
            anchor_doc_start,
""",
        ),
        (
            """            && *height == next.height
            && anchor_doc_start.is_some()""",
            """            && *height == next.height
            && *blocks_from == next.blocks_from
            && anchor_doc_start.is_some()""",
        ),
    ],
    ("docx_layout", "display_list.rs"): [
        (
            """    measures: Vec<MeasureIn>,
    #[serde(default)]
    height: Option<f64>,
    #[serde(default)]
    anchor_doc_start: Option<i64>,
""",
            """    measures: Vec<MeasureIn>,
    #[serde(default)]
    blocks_from: Option<usize>,
    #[serde(default)]
    height: Option<f64>,
    #[serde(default)]
    anchor_doc_start: Option<i64>,
""",
        ),
        (
            """    for (index, (block, measure)) in note.blocks.iter().zip(&note.measures).enumerate() {
""",
            """    for (index, (block, measure)) in note.blocks.iter().zip(&note.measures).enumerate() {
        let index = index + note.blocks_from.unwrap_or(0);
""",
        ),
        (
            """            && !frame.shows_anchor(cell, cell_measure, i, split_row)
        {
            continue;
        }
""",
            """            && !frame.shows_anchor(cell, cell_measure, i, split_row)
        {
            continue;
        }
        // What is far from the page would be made and then dropped, for each
        // page of the cell.
        let height = match m {
            MeasureIn::Paragraph(paragraph) => paragraph
                .lines
                .iter()
                .map(|line| line.line_height + line.float_skip_before.unwrap_or(0.0))
                .sum(),
            MeasureIn::Table(table) => table.total_height,
            _ => f64::INFINITY,
        };
        let block_y = content_top + block_tops[i];
        if block_y + height < cull_top_y - FAR_PX || block_y > cull_bottom_y + FAR_PX {
            continue;
        }
""",
        ),
        (
            "/// Paints a cell's content into its [`CellContentFrame`].\n",
            "/// More than a paragraph or a table draws past its own box.\n"
            "const FAR_PX: f64 = 1000.0;\n\n"
            "/// Paints a cell's content into its [`CellContentFrame`].\n",
        ),
        (
            """        let (content_bounds, column_bounds) = page_content_geometry(page);

        pages.push(DisplayPage {
""",
            f"""        let (content_bounds, column_bounds) = page_content_geometry(page);

        // Each page keeps a copy of its header and footer.
        let copied: usize = [&header, &footer]
            .into_iter()
            .flatten()
            .map(|region| region.primitives.len())
            .sum();
        if !{GUARD}::memory((copied * (size_of::<Primitive>() + 512)) as u64) {{
            break;
        }}

        pages.push(DisplayPage {{
""",
        ),
    ],
    ("docx_layout", "endnote_flow.rs"): [
        (
            "map_note_anchors_to_pages, note_item, page_for_map_id,",
            "map_note_anchors_to_pages, note_item, note_item_part, page_for_map_id,",
        ),
        (
            "            let mut item = note_item(content);\n",
            f"""            let part = from.index > 0 || to.index + 1 < to.count;
            let blocks = if part {{
                to.block.saturating_sub(from.block) + 1
            }} else {{
                content.blocks.len()
            }};
            if !{GUARD}::work(200 * blocks as u64) {{
                break;
            }}
            let mut item = if part {{
                note_item_part(content, from.block..=to.block)
            }} else {{
                note_item(content)
            }};
""",
        ),
        (
            "            if from.index > 0 || to.index + 1 < to.count {\n",
            "            if part {\n",
        ),
    ],
    ("docx_layout", "footnotes.rs"): [
        # Every note searched the pages for its reference.
        (
            """    let mut result = OrderedMap::new();
    for reference in refs {
        if let Some(page) = pages.iter().find(|page| {
            page.fragments
                .iter()
                .any(|fragment| fragment_matches_ref(fragment, reference))
        }) {
            append_unique(&mut result, page.number, reference.map_id());
        }
    }
    result
}
""",
            f"""    let mut result = OrderedMap::new();
    let places = first_pages_of_positions(pages, refs);
    let tables: Vec<(usize, &Fragment)> = pages
        .iter()
        .enumerate()
        .flat_map(|(index, page)| page.fragments.iter().map(move |fragment| (index, fragment)))
        .filter(|(_, fragment)| matches!(fragment, Fragment::Table(_)))
        .collect();
    for (reference, place) in refs.iter().zip(places) {{
        let in_table = reference.table_block_id.is_some() && reference.row_index.is_some();
        if !{GUARD}::work(1 + if in_table {{ tables.len() as u64 }} else {{ 0 }}) {{
            break;
        }}
        let page = if in_table {{
            tables
                .iter()
                .find(|(_, fragment)| fragment_matches_ref(fragment, reference))
                .map(|&(index, _)| index)
        }} else {{
            place
        }};
        if let Some(page) = page {{
            append_unique(&mut result, pages[page].number, reference.map_id());
        }}
    }}
    result
}}

/// For each reference, the first page with a fragment whose positions hold its own.
fn first_pages_of_positions(pages: &[Page], refs: &[NoteRefLocation]) -> Vec<Option<usize>> {{
    let spans = pages
        .iter()
        .enumerate()
        .flat_map(|(index, page)| page.fragments.iter().map(move |fragment| (index, fragment)))
        .filter_map(|(index, fragment)| match fragment_pm_range(fragment) {{
            (Some(start), Some(end)) if start >= 0.0 && end >= 0.0 => Some((start, end, index)),
            _ => None,
        }})
        .collect();
    let positions: Vec<f64> = refs.iter().map(|reference| reference.pm_pos).collect();
    first_pages_of_spans(spans, &positions)
}}

/// For each position, the first page with a span `(start, end, page)` around it.
pub(crate) fn first_pages_of_spans(
    mut spans: Vec<(f64, f64, usize)>,
    positions: &[f64],
) -> Vec<Option<usize>> {{
    let mut found = vec![None; positions.len()];
    if !{GUARD}::work((spans.len() + positions.len()) as u64) {{
        return found;
    }}
    spans.sort_by(|a, b| a.0.total_cmp(&b.0));
    let mut order: Vec<usize> = (0..positions.len()).collect();
    order.sort_by(|&a, &b| positions[a].total_cmp(&positions[b]));
    let mut coming = spans.into_iter().peekable();
    // The spans begun, by page. One that ended before a position holds none after it.
    let mut begun: BTreeMap<usize, f64> = BTreeMap::new();
    for index in order {{
        let at = positions[index];
        while let Some((_, end, page)) = coming.next_if(|span| span.0 <= at) {{
            let last = begun.entry(page).or_insert(end);
            *last = last.max(end);
        }}
        while let Some(first) = begun.first_entry() {{
            if at < *first.get() {{
                found[index] = Some(*first.key());
                break;
            }}
            first.remove();
        }}
    }}
    found
}}
""",
        ),
        (
            """        ..note_item_outline(content)
    }
}
""",
            """        ..note_item_outline(content)
    }
}

/// [`note_item`] with the blocks `shown` alone.
pub(crate) fn note_item_part(
    content: &NoteContent,
    shown: std::ops::RangeInclusive<usize>,
) -> NoteLayoutItemContract {
    fn json<T: Serialize>(
        items: &[T],
        shown: &std::ops::RangeInclusive<usize>,
    ) -> Vec<serde_json::Value> {
        let kept = items.iter().skip(*shown.start());
        kept.take(shown.end().saturating_sub(*shown.start()) + 1)
            .filter_map(|item| serde_json::to_value(item).ok())
            .collect()
    }
    NoteLayoutItemContract {
        blocks: Some(json(&content.blocks, &shown)),
        measures: Some(json(&content.measures, &shown)),
        blocks_from: Some(*shown.start()),
        ..note_item_outline(content)
    }
}
""",
        ),
    ],
    # Every row looked at every cell for those that cover it.
    ("docx_layout", "table_row_break.rs"): [
        (
            "use crate::docx_layout::table_grid::resolve_cell_grid;",
            "use crate::docx_layout::table_grid::{ResolvedGridCell, resolve_cell_grid};",
        ),
        (
            "/// A table's row break geometry under the paragraph rules, with every\n",
            f"""/// The cells that cover a row, for rows asked for in order: the grid lists its
/// cells by their first row.
pub(crate) struct Covering<'a> {{
    cells: Vec<&'a ResolvedGridCell>,
    coming: std::iter::Peekable<std::slice::Iter<'a, ResolvedGridCell>>,
}}

impl<'a> Covering<'a> {{
    pub(crate) fn new(resolved: &'a [ResolvedGridCell]) -> Self {{
        Self {{
            cells: Vec::new(),
            coming: resolved.iter().peekable(),
        }}
    }}

    pub(crate) fn row(&mut self, r: usize) -> &[&'a ResolvedGridCell] {{
        self.cells.retain(|cell| cell.row_index + cell.row_span > r);
        while let Some(cell) = self.coming.next_if(|cell| cell.row_index <= r) {{
            if cell.row_index + cell.row_span > r {{
                self.cells.push(cell);
            }}
        }}
        if !{GUARD}::work(self.cells.len() as u64) {{
            self.cells.clear();
        }}
        &self.cells
    }}
}}

/// A table's row break geometry under the paragraph rules, with every
""",
        ),
        (
            "    resolved: &[crate::docx_layout::table_grid::ResolvedGridCell],\n",
            "    covering: &[&ResolvedGridCell],\n",
        ),
        (
            """    if resolved
        .iter()
        .any(|grid| grid.row_span > 1 && grid.row_index <= r && r < grid.row_index + grid.row_span)
    {
""",
            "    if covering.iter().any(|grid| grid.row_span > 1) {\n",
        ),
        (
            "    for grid in resolved.iter().filter(|grid| grid.row_index == r) {\n",
            "    for grid in covering {\n",
        ),
        (
            """                let resolved = resolve_cell_grid(self.block);
""",
            """                let resolved = resolve_cell_grid(self.block);
                let mut covering = Covering::new(&resolved);
""",
        ),
        (
            "                        let measured = self.measure.rows.get(r)?;\n",
            "                        let covering = covering.row(r);\n"
            "                        let measured = self.measure.rows.get(r)?;\n",
        ),
        (
            """self.measure, &resolved, r)
                            || resolved.iter().any(|g| {
                                g.row_span > 1 && g.row_index <= r && r < g.row_index + g.row_span
                            })
""",
            """self.measure, covering, r)
                            || covering.iter().any(|g| g.row_span > 1)
""",
        ),
        (
            """    let mut break_offsets: Vec<Vec<f64>> = Vec::with_capacity(row_count);
    for r in 0..row_count {
""",
            """    let mut break_offsets: Vec<Vec<f64>> = Vec::with_capacity(row_count);
    let mut covering = Covering::new(&resolved);
    for r in 0..row_count {
        let covering = covering.row(r);
""",
        ),
        (
            "            || minimum_height_governs(block, measure, &resolved, r)\n",
            "            || minimum_height_governs(block, measure, covering, r)\n",
        ),
        (
            """        for g in &resolved {
            // Signed arithmetic avoids underflow for a theoretical zero row span.
            if g.row_index > r || (g.row_index + g.row_span) as i64 - 1 < r as i64 {
                continue;
            }
""",
            "        for g in covering {\n",
        ),
    ],
    # A diagram used many times is laid out for each use.
    ("docx_parse", "smart_art.rs"): [
        (
            "        if !parsed.shapes.is_empty() {\n            let mut shape = diagram_group(",
            """        if !hold_shapes(parsed.shapes.len()) {
            return Ok(None);
        }
        if !parsed.shapes.is_empty() {
            let mut shape = diagram_group(""",
        ),
        (
            "    Ok((!fallback.is_empty()).then(|| {\n",
            """    if !hold_shapes(fallback.len()) {
        return Ok(None);
    }
    Ok((!fallback.is_empty()).then(|| {
""",
        ),
        (
            "pub(crate) const FRAME_FIELDS: &[&str] = &[\n",
            f"""/// Charges what the shapes of one use of a diagram take, from here to the page.
fn hold_shapes(count: usize) -> bool {{
    {GUARD}::memory(count as u64 * (64 << 10))
}}

pub(crate) const FRAME_FIELDS: &[&str] = &[
""",
        ),
    ],
}
