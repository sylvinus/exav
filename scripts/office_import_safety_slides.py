"""Changes to the copied presentation, chart, drawing and package code that keep
a damaged or very large file within its budget of time and memory, and draw what
can be drawn of it. See `office_import_safety_excel.py` for the form.
"""

# The mark of a partial result, in exav-render-pptx and inside exav-render-ooxml.
LEFT_OUT = "exav_render_ooxml::shim::guard::left_out(exav_render_ooxml::shim::guard::Reason::LeftOut);"
LEFT_OUT_BASE = "crate::shim::guard::left_out(crate::shim::guard::Reason::LeftOut);"

PAIRS = {
    "ooxml_drawingml/src/chart/geometry.rs": [
        # A label is cut before it is copied for each of its points.
        (
            "const MAX_LABEL_CHARS: usize = 120;\n",
            "const MAX_LABEL_CHARS: usize = 120;\nconst MAX_LABEL_LINES: usize = 32;\n",
        ),
        (
            """        .find_map(|series| series.series.categories.get(index).cloned())
        .unwrap_or_else(|| (index + 1).to_string())
""",
            """        .find_map(|series| series.series.categories.get(index))
        .map_or_else(
            || (index + 1).to_string(),
            |label| {
                label
                    .split('\\n')
                    .take(MAX_LABEL_LINES)
                    .map(|line| line.chars().take(MAX_LABEL_CHARS).collect::<String>())
                    .collect::<Vec<_>>()
                    .join("\\n")
            },
        )
""",
        ),
        # A number format has at most 255 characters.
        (
            """    if !value.is_finite() || code.is_empty() {
        return None;
""",
            """    if !value.is_finite() || code.is_empty() || code.len() > 1_020 {
        return None;
""",
        ),
        # Nothing past the first point without an index is ever read.
        (
            """    let wildcard = points.iter().position(|point| point.index.is_none());
    for over in series_overrides.iter().take(MAX_PLOT_DATA_LABELS) {
""",
            """    let wildcard = points.iter().position(|point| point.index.is_none());
    if let Some(first) = wildcard {
        points.truncate(first + 1);
    }
    for over in series_overrides.iter().take(MAX_PLOT_DATA_LABELS) {
""",
        ),
        # The sums of a stacked chart are kept from one series to the next, not
        # made again for each point of each series.
        (
            "fn emit_line<S: PlotSink + ?Sized>(\n",
            """/// The span `value` takes on top of `stack`, which holds the sums above and
/// below the baseline: one step of [`stacked_spans`].
fn stack_on(stacking: Stacking, value: f64, total: f64, stack: &mut (f64, f64)) -> (f64, f64) {
    let mut value = if value.is_finite() { value } else { 0.0 };
    if stacking == Stacking::Percent {
        value = if total > 0.0 { value / total } else { 0.0 };
    }
    let sum = if value < 0.0 { &mut stack.1 } else { &mut stack.0 };
    let start = *sum;
    *sum += value;
    (start, *sum)
}

fn emit_line<S: PlotSink + ?Sized>(
""",
        ),
        (
            """    emit_category_labels(ops, family, plot, cat_count);
    let spans = &mut Vec::with_capacity(family.series.len());
    for (ser_idx, series) in family.series.iter().enumerate() {
""",
            """    emit_category_labels(ops, family, plot, cat_count);
    let totals: Vec<f64> = (0..cat_count).map(|i| category_total(family, i)).collect();
    let mut stacks = vec![(0.0_f64, 0.0_f64); cat_count];
    for (ser_idx, series) in family.series.iter().enumerate() {
""",
        ),
        (
            """                stacked_spans(family, i, spans);
                spans.get(ser_idx).map_or(0.0, |(_, end)| *end)
""",
            """                stack_on(stacking, series.value(i), totals[i], &mut stacks[i]).1
""",
        ),
        (
            """                category_total(family, i),
            );
            prev = Some((x, y));
        }
    }
}

fn emit_area<S""",
            """                totals[i],
            );
            prev = Some((x, y));
        }
    }
}

fn emit_area<S""",
        ),
        (
            """    let (lines, markers) = scatter_parts(family.group.and_then(|group| group.scatter_style));
""",
            """    let (lines, markers) = scatter_parts(family.group.and_then(|group| group.scatter_style));
    let totals: Vec<f64> = (0..count).map(|i| category_total(family, i)).collect();
""",
        ),
        (
            """                category_total(family, i),
            );
            prev = Some((x, y));
        }
    }
}

fn emit_bubble<S""",
            """                totals.get(i).copied().unwrap_or_default(),
            );
            prev = Some((x, y));
        }
    }
}

fn emit_bubble<S""",
        ),
        (
            """    let vertices = cat_count.min(MAX_PLOT_POLYGON_POINTS);
    let spans = &mut Vec::with_capacity(family.series.len());
""",
            """    let vertices = cat_count.min(MAX_PLOT_POLYGON_POINTS);
    let totals: Vec<f64> = (0..vertices).map(|i| category_total(family, i)).collect();
    let mut stacks = vec![(0.0_f64, 0.0_f64); vertices];
""",
        ),
        (
            """                stacked_spans(family, i, spans);
                spans.get(ser_idx).copied().unwrap_or((0.0, 0.0))
""",
            """                stack_on(stacking, series.value(i), totals[i], &mut stacks[i])
""",
        ),
        (
            """                *y - 3.0,
                48.0,
                category_total(family, i),
""",
            """                *y - 3.0,
                48.0,
                totals.get(i).copied().unwrap_or_default(),
""",
        ),
        (
            """    let filled = style == Some("filled");
    for (ser_idx, series) in family.series.iter().enumerate() {
""",
            """    let filled = style == Some("filled");
    let totals: Vec<f64> = (0..spokes).map(|index| category_total(family, index)).collect();
    for (ser_idx, series) in family.series.iter().enumerate() {
""",
        ),
        (
            """                *y - 4.0,
                48.0,
                category_total(family, index),
""",
            """                *y - 4.0,
                48.0,
                totals.get(index).copied().unwrap_or_default(),
""",
        ),
        # Each series times each category is paid for.
        (
            "    let totals: Vec<f64> = (0..cat_count).map(|i| category_total(family, i)).collect();\n",
            """    if !crate::shim::guard::work(family.series.len() as u64 * cat_count as u64) {
        return;
    }
    let totals: Vec<f64> = (0..cat_count).map(|i| category_total(family, i)).collect();
""",
        ),
        (
            "    let totals: Vec<f64> = (0..count).map(|i| category_total(family, i)).collect();\n",
            """    if !crate::shim::guard::work(family.series.len() as u64 * count as u64) {
        return;
    }
    let totals: Vec<f64> = (0..count).map(|i| category_total(family, i)).collect();
""",
        ),
        (
            "    let totals: Vec<f64> = (0..vertices).map(|i| category_total(family, i)).collect();\n",
            """    if !crate::shim::guard::work(family.series.len() as u64 * vertices as u64) {
        return;
    }
    let totals: Vec<f64> = (0..vertices).map(|i| category_total(family, i)).collect();
""",
        ),
        (
            "    let totals: Vec<f64> = (0..spokes).map(|index| category_total(family, index)).collect();\n",
            """    if !crate::shim::guard::work(family.series.len() as u64 * spokes as u64) {
        return;
    }
    let totals: Vec<f64> = (0..spokes).map(|index| category_total(family, index)).collect();
""",
        ),
        (
            """    let horizontal = family.transposed();
    let stacked = family.stacking() != Stacking::None;
""",
            """    if !crate::shim::guard::work(family.series.len() as u64 * cat_count as u64) {
        return;
    }
    let horizontal = family.transposed();
    let stacked = family.stacking() != Stacking::None;
""",
        ),
    ],
    "ooxml_metafile/src/emfplus.rs": [
        # The points of a path and the parts of a region are paid for.
        (
            """        3 => parse_path(data, player.limits.points_per_record)
            .map(|(path, _)| Object::Path(Arc::new(path))),
        4 => {
""",
            """        3 => {
            player.spend(u64::from(u32_at(data, 4)?), 0)?;
            parse_path(data, player.limits.points_per_record)
                .map(|(path, _)| Object::Path(Arc::new(path)))
        }
        4 => {
            player.spend(data.len() as u64 / 2, 0)?;
""",
        ),
    ],
    "ooxml_raster/src/svg/sanitize.rs": [
        # Text and pictures of an SVG are not drawn: say so.
        (
            """    if parent == Fate::Undrawn || UNDRAWN.contains(&name) || name == "style" || unpainted {
""",
            f"""    if parent != Fate::Undrawn && matches!(name, "text" | "tspan" | "image") {{
        {LEFT_OUT_BASE}
    }}
    if parent == Fate::Undrawn || UNDRAWN.contains(&name) || name == "style" || unpainted {{
""",
        ),
    ],
    "ooxml_drawingml/src/chart/parse.rs": [
        # No font has a longer name, and each label holds a copy.
        (
            """            .and_then(|latin| latin.attribute(None, "typeface"))
            .and_then(nonempty_trimmed),
""",
            """            .and_then(|latin| latin.attribute(None, "typeface"))
            .and_then(nonempty_trimmed)
            .filter(|name| name.len() <= 256),
""",
        ),
    ],
    "ooxml_text/src/line_break.rs": [
        # The list is sorted, so it is searched by halves.
        (
            "    extra.retain(|index| !opportunities.iter().any(|value| value.byte_index == *index));\n",
            """    extra.retain(|index| {
        opportunities
            .binary_search_by_key(index, |value| value.byte_index)
            .is_err()
    });
""",
        ),
    ],
    "ooxml_opc/src/lib.rs": [
        # The unpacked parts may not take more than the memory of the file.
        (
            "    unzip_parts_with_limits(data, MAX_TOTAL_UNCOMPRESSED_BYTES)\n",
            """    let memory = crate::shim::guard::limits().file_memory;
    unzip_parts_with_limits(data, memory.unwrap_or(MAX_TOTAL_UNCOMPRESSED_BYTES))
""",
        ),
        # A part that cannot be unpacked does not refuse the others.
        (
            """        let mut entry = archive
            .by_index(i)
            .map_err(|e| format!("bad zip entry: {e}"))?;
""",
            f"""        let Ok(mut entry) = archive.by_index(i) else {{
            {LEFT_OUT_BASE}
            continue;
        }};
""",
        ),
        (
            """        let remaining = budget - total;
        let mut buf = Vec::new();
        entry
            .by_ref()
            .take(remaining + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("read failed for {name}: {e}"))?;
""",
            f"""        let remaining = budget.saturating_sub(total);
        let mut buf = Vec::new();
        if entry.by_ref().take(remaining + 1).read_to_end(&mut buf).is_err() {{
            total += buf.len() as u64;
            {LEFT_OUT_BASE}
            continue;
        }}
""",
        ),
    ],
    "pptx_parse/src/package.rs": [
        # A chart part is read again for each theme it is shown under.
        (
            """            .and_then(|root| parse_chart_part(root, theme));
""",
            """            .filter(|_| {
                let size = parts
                    .get(part_path.as_str())
                    .map_or(0, |bytes| bytes.len() as u64);
                exav_render_ooxml::shim::guard::work(1 + size / 16)
                    && exav_render_ooxml::shim::guard::memory(size)
            })
            .and_then(|root| parse_chart_part(root, theme));
""",
        ),
        # Each shape looks for its placeholder in the whole layout and master.
        (
            """    for node in nodes {
        match node {
            ShapeNode::Shape(shape)
                if shape
""",
            """    for node in nodes {
        if !exav_render_ooxml::shim::guard::work(1) {
            return None;
        }
        match node {
            ShapeNode::Shape(shape)
                if shape
""",
        ),
        # Each diagram is paid for as soon as it is read.
        (
            """            parse_xml(bytes, path, &mut data_budget).ok()
        } else {
            None
        };
""",
            f"""            parse_xml(bytes, path, &mut data_budget).ok()
        }} else {{
            None
        }};
        if budget
            .charge_xml_from(&data_budget, data_path.as_deref().unwrap_or_default())
            .is_err()
        {{
            {LEFT_OUT}
            break;
        }}
""",
        ),
        (
            """        if budget.charge_xml_from(&data_budget, &data_path).is_err() {
            continue;
        }
""",
            "",
        ),
        # A slide part listed again is drawn once.
        (
            """    let mut slides = Vec::new();
    if let Some(list) = root.child("sldIdLst") {
""",
            """    let mut slides = Vec::new();
    let mut listed = HashSet::new();
    if let Some(list) = root.child("sldIdLst") {
""",
        ),
        (
            """            slides.push(SlideReference {
                id: slide
""",
            f"""            if !listed.insert(part_path.clone()) {{
                {LEFT_OUT}
                continue;
            }}
            slides.push(SlideReference {{
                id: slide
""",
        ),
        # The inventory of each slide is for editing.
        (
            """        sources.insert(
            reference.part_path.clone(),
            crate::pptx_parse::inventory::slide_source(&root, slide_relationships, shape_elements),
        );
""",
            "",
        ),
        # Pictures are moved, not copied, and no second copy of the file is
        # kept.
        (
            "    let source_parts = exav_render_ooxml::ooxml_opc::unzip_parts(data).map_err(PptxError::Container)?;\n",
            "    let mut source_parts = exav_render_ooxml::ooxml_opc::unzip_parts(data).map_err(PptxError::Container)?;\n",
        ),
        (
            """    let media = source_parts
        .iter()
        .filter(|(path, _)| path.starts_with("ppt/media/"))
""",
            """    let media = source_parts
        .iter_mut()
        .filter(|(path, _)| path.starts_with("ppt/media/"))
""",
        ),
        (
            """            bytes: bytes.clone(),
        })
        .collect();
    for slide in &mut slides {
""",
            """            bytes: std::mem::take(bytes),
        })
        .collect();
    for slide in &mut slides {
""",
        ),
        (
            "        source_container: exav_render_ooxml::ooxml_opc::SourceContainer::new(data.to_vec()),\n",
            "        source_container: exav_render_ooxml::ooxml_opc::SourceContainer::new(Vec::new()),\n",
        ),
    ],
    "pptx_parse/src/theme.rs": [
        # No font has a longer name, and each run holds a copy.
        (
            """        .and_then(|value| value.attribute("typeface"))
        .unwrap_or_default()
        .to_owned()
""",
            """        .and_then(|value| value.attribute("typeface"))
        .filter(|name| name.len() <= 256)
        .unwrap_or_default()
        .to_owned()
""",
        ),
        (
            "            font.fonts.insert(script.to_owned(), typeface.to_owned());\n",
            """            if typeface.len() <= 256 {
                font.fonts.insert(script.to_owned(), typeface.to_owned());
            }
""",
        ),
    ],
    "pptx_parse/src/relationships.rs": [
        # A bad target is a missing one, not a refused file.
        (
            "        TargetMode::Internal => Some(resolve_target(source, &target)?),\n",
            "        TargetMode::Internal => resolve_target(source, &target).ok(),\n",
        ),
    ],
    "pptx_parse/src/drawing.rs": [
        # Cells, columns and list levels cost far more memory than their XML.
        (
            """            cells.push(parse_table_cell(cell, relationships, part, budget)?);
""",
            """            if !exav_render_ooxml::shim::guard::memory(1_024) {
                break;
            }
            cells.push(parse_table_cell(cell, relationships, part, budget)?);
""",
        ),
        (
            """            .flat_map(|grid| grid.children_named("gridCol"))
            .map(|column| {
""",
            """            .flat_map(|grid| grid.children_named("gridCol"))
            .take_while(|_| exav_render_ooxml::shim::guard::memory(64))
            .map(|column| {
""",
        ),
        (
            """    let mut levels = vec![ParagraphProperties::default(); 9];
""",
            """    if element.child_elements().into_iter().next().is_none()
        || !exav_render_ooxml::shim::guard::memory(
            9 * std::mem::size_of::<ParagraphProperties>() as u64,
        )
    {
        return Vec::new();
    }
    let mut levels = vec![ParagraphProperties::default(); 9];
""",
        ),
        (
            """            *slot = fill.cloned();
""",
            """            let stops = fill
                .and_then(|fill| fill.gradient.as_ref())
                .map_or(0, |gradient| gradient.stops.len() as u64);
            if exav_render_ooxml::shim::guard::memory(100 * (1 + stops)) {
                *slot = fill.cloned();
            }
""",
        ),
        # The name of a shape is copied into each thing it draws.
        (
            """            .and_then(|value| value.attribute("name"))
            .unwrap_or_default()
            .to_owned(),
        title: common
""",
            """            .and_then(|value| value.attribute("name"))
            .unwrap_or_default()
            .chars()
            .take(256)
            .collect(),
        title: common
""",
        ),
        # Each effect goes over the whole picture.
        (
            """                use_alpha: child.attribute("useA").map(parse_bool).unwrap_or(true),
            }),
            _ => None,
        })
        .collect()
""",
            """                use_alpha: child.attribute("useA").map(parse_bool).unwrap_or(true),
            }),
            _ => None,
        })
        .take(16)
        .collect()
""",
        ),
        # Each shape of a group holds a copy of the fill of the group.
        (
            """                color: parse_color_container(stop)?,
            })
        })
        .collect();
""",
            """                color: parse_color_container(stop)?,
            })
        })
        .take(256)
        .collect();
""",
        ),
        (
            """            exav_render_ooxml::ooxml_drawingml::ColorTransform::from_xml(child.local_name(), child.attribute("val"))
        })
        .collect();
""",
            """            exav_render_ooxml::ooxml_drawingml::ColorTransform::from_xml(child.local_name(), child.attribute("val"))
        })
        .take(32)
        .collect();
""",
        ),
    ],
    "pptx_edit/src/paragraph.rs": [
        (
            """        if live_runs
            .iter()
            .enumerate()
            .any(|(index, _)| boundaries[index] < span.start && span.start < boundaries[index + 1])
        {
            continue;
        }
        if boundaries.contains(&span.start) {
""",
            """        if boundaries.binary_search(&span.start).is_ok() {
""",
        ),
        # The bounds of the runs are sorted, so they are searched by halves.
        (
            """            if let Some(index) = live_runs
                .iter()
                .enumerate()
                .find(|(index, _)| {
                    boundaries[*index] < span.start && span.start < boundaries[index + 1]
                })
                .map(|(index, _)| index)
            {
""",
            """            let next = boundaries.partition_point(|&at| at < span.start);
            if next > 0 && boundaries.get(next).is_some_and(|&at| at > span.start) {
                let index = next - 1;
""",
        ),
        (
            """        for (index, bounds) in boundaries.windows(2).enumerate() {
            let start = bounds[0].max(span.start);
""",
            """        let from = boundaries
            .partition_point(|&at| at <= span.start)
            .saturating_sub(1);
        for (index, bounds) in boundaries.windows(2).enumerate().skip(from) {
            if bounds[0] >= span.end {
                break;
            }
            let start = bounds[0].max(span.start);
""",
        ),
    ],
    "pptx_edit/src/story.rs": [
        # Each run costs about this much in the editing model.
        (
            """            if !run.text.is_empty() {
                let style = style_from_run_properties(&run.properties, theme);
                let index = story.len(txn);
""",
            """            if !run.text.is_empty() && exav_render_ooxml::shim::guard::memory(3_584) {
                let style = style_from_run_properties(&run.properties, theme);
                let index = story.len(txn);
""",
        ),
    ],
    "pptx_render/src/layout.rs": [
        (
            """        let home = (0..runs.len()).find(|&position| {
            let run = &runs[position];
            (run.start..run.end).contains(&stop.position)
                || Some(position) == last && stop.position == run.end
        });
""",
            """        let at = runs.partition_point(|run| run.end <= stop.position);
        let home = match runs.get(at) {
            Some(run) => (run.start <= stop.position).then_some(at),
            None => last.filter(|&last| runs[last].end == stop.position),
        };
""",
        ),
        # Each operation of a metafile holds its path and that of the mask.
        (
            """            self.primitives.push(Primitive::Shape {
                clip: Some(op_clip),
""",
            """            if !exav_render_ooxml::shim::guard::memory(
                (op.path.len() as u64 + op_clip.len() as u64) * 56,
            ) {
                break;
            }
            self.primitives.push(Primitive::Shape {
                clip: Some(op_clip),
""",
        ),
        # So does each character of a text.
        (
            """        output.push(ShapedCluster {
            text: text_slice.to_owned(),
""",
            """        if !exav_render_ooxml::shim::guard::memory(200) {
            return Err(RenderError::ResourceLimit("text of a slide".to_owned()));
        }
        output.push(ShapedCluster {
            text: text_slice.to_owned(),
""",
        ),
        # The heights under a cell over many rows are added up for each cell.
        (
            """                let style = table_style.cell(position, cell, span, row_span);
""",
            """                if !exav_render_ooxml::shim::guard::work(1 + row_span as u64 / 16) {
                    break;
                }
                let style = table_style.cell(position, cell, span, row_span);
""",
        ),
        # The characters of a run share its style.
        (
            """    run_index: usize,
    style: ResolvedStyle,
    glyphs: Vec<ClusterGlyph>,
""",
            """    run_index: usize,
    style: Arc<ResolvedStyle>,
    glyphs: Vec<ClusterGlyph>,
""",
        ),
        (
            """    for (run_index, run) in paragraph.runs.iter().enumerate() {
        let mut segment_start = 0_usize;
""",
            """    for (run_index, run) in paragraph.runs.iter().enumerate() {
        let style = Arc::new(run.style.clone());
        let mut segment_start = 0_usize;
""",
        ),
        (
            """                    run_index,
                    text: &run.text[segment_start..byte_index],
""",
            """                    run_index,
                    style: &style,
                    text: &run.text[segment_start..byte_index],
""",
        ),
        (
            """                style: run.style.clone(),
                glyphs: Vec::new(),
                break_after: true,
""",
            """                style: Arc::clone(&style),
                glyphs: Vec::new(),
                break_after: true,
""",
        ),
        (
            """                run_index,
                text: &run.text[segment_start..],
""",
            """                run_index,
                style: &style,
                text: &run.text[segment_start..],
""",
        ),
        (
            """    run_index: usize,
    text: &'a str,
    run_byte_start: usize,
""",
            """    run_index: usize,
    style: &'a Arc<ResolvedStyle>,
    text: &'a str,
    run_byte_start: usize,
""",
        ),
        (
            """        run_index,
        text,
        run_byte_start,
        mut source_start,
""",
            """        run_index,
        style,
        text,
        run_byte_start,
        mut source_start,
""",
        ),
        (
            """            style: run.style.clone(),
            glyphs,
            break_after: breaks.contains_key(&global_end),
""",
            """            style: Arc::clone(style),
            glyphs,
            break_after: breaks.contains_key(&global_end),
""",
        ),
        # Lines are counted before they are made.
        (
            """    let line_count = ranges.len();
    let mut output = Vec::with_capacity(line_count);
""",
            """    let line_count = ranges.len();
    if line_count > MAX_TEXT_LINES {
        return Err(RenderError::ResourceLimit(format!(
            "more than {MAX_TEXT_LINES} text lines"
        )));
    }
    let mut output = Vec::with_capacity(line_count);
""",
        ),
        (
            """        lines.append(&mut paragraph_lines);
    }
""",
            """        lines.append(&mut paragraph_lines);
        if lines.len() > MAX_TEXT_LINES {
            return Err(RenderError::ResourceLimit(format!(
                "more than {MAX_TEXT_LINES} text lines"
            )));
        }
    }
""",
        ),
        (
            "const MAX_TEXT_BYTES: usize = 4 * 1024 * 1024;",
            "const MAX_TEXT_BYTES: usize = 256 * 1024;",
        ),
        # A shape that cannot be drawn leaves the others.
        (
            """                builder.render_parsed_shape(shape, &stable_id, root_space, false, part)?;
""",
            f"""                match builder.render_parsed_shape(shape, &stable_id, root_space, false, part) {{
                    Err(RenderError::NoFont) => return Err(RenderError::NoFont),
                    Err(_) => {{
                        {LEFT_OUT}
                    }}
                    Ok(_) => {{}}
                }}
""",
        ),
        (
            """            builder.render_snapshot_shape(shape, root_space)?;
""",
            f"""            match builder.render_snapshot_shape(shape, root_space) {{
                Err(RenderError::NoFont) => return Err(RenderError::NoFont),
                Err(_) => {{
                    {LEFT_OUT}
                }}
                Ok(_) => {{}}
            }}
""",
        ),
        # The resolution of a picture comes before its pixels.
        (
            """                return (per_metre > 0).then_some(per_metre as f32 * 0.0254);
            }
""",
            """                return (per_metre > 0).then_some(per_metre as f32 * 0.0254);
            }
            if kind == b"IDAT" {
                return None;
            }
""",
        ),
        # The runs of a line are in order: one pass each way finds what is before
        # and after each.
        (
            """    let ltr: Vec<bool> = (0..runs.len())
        .map(|position| match strong[position] {
""",
            """    let mut seen: Option<bool> = None;
    let before: Vec<Option<bool>> = strong
        .iter()
        .map(|value| {
            let last = seen;
            seen = value.or(seen);
            last
        })
        .collect();
    let mut seen: Option<bool> = None;
    let mut after: Vec<Option<bool>> = strong
        .iter()
        .rev()
        .map(|value| {
            let last = seen;
            seen = value.or(seen);
            last
        })
        .collect();
    after.reverse();
    let ltr: Vec<bool> = (0..runs.len())
        .map(|position| match strong[position] {
""",
        ),
        (
            """            None => {
                let before = strong[..position].iter().rev().find_map(|value| *value);
                let after = strong[position + 1..].iter().find_map(|value| *value);
                before == Some(false) && after == Some(false)
            }
""",
            """            None => before[position] == Some(false) && after[position] == Some(false),
""",
        ),
    ],
    "pptx_raster/src/lib.rs": [
        # A picture that cannot be decoded is tried once for a slide.
        (
            "use std::collections::{HashMap, VecDeque};\n",
            "use std::collections::{HashMap, HashSet, VecDeque};\n",
        ),
        (
            """    asset_hashes: HashMap<String, u64>,
    shape_clip_cache: Option<ShapeClipCache>,
""",
            """    asset_hashes: HashMap<String, u64>,
    refused: HashSet<ImageKey>,
    shape_clip_cache: Option<ShapeClipCache>,
""",
        ),
        (
            """        asset_hashes: HashMap::new(),
        shape_clip_cache: None,
""",
            """        asset_hashes: HashMap::new(),
        refused: HashSet::new(),
        shape_clip_cache: None,
""",
        ),
        (
            """        self.images.decode_with_fonts(
            (source, effects_fingerprint(effects)),
            bytes,
            effects,
            &mut self.image_budget,
            Some(self.resources.fonts),
        )
    }
""",
            """        let key = (source, effects_fingerprint(effects));
        if self.refused.contains(&key) {
            return None;
        }
        let image = self.images.decode_with_fonts(
            key,
            bytes,
            effects,
            &mut self.image_budget,
            Some(self.resources.fonts),
        );
        if image.is_none() {
            self.refused.insert(key);
        }
        image
    }
""",
        ),
        # A very wide or very high tile is filled at a coarser resolution.
        (
            """    let width = (w * resolution).ceil().max(1.0);
    let height = (h * resolution).ceil().max(1.0);
    let mut surface = Pixmap::new(width as u32, height as u32)?;
""",
            """    let width = (w * resolution).ceil().max(1.0);
    let height = (h * resolution)
        .ceil()
        .clamp(1.0, (MAX_TILED_PIXELS / width).max(1.0).floor());
    let width = width.min(MAX_TILED_PIXELS);
    let mut surface = Pixmap::new(width as u32, height as u32)?;
""",
        ),
        # A thing that cannot be painted leaves the others.
        (
            """        painter.paint(primitive, base, None)?;
""",
            f"""        if painter.paint(primitive, base, None).is_err() {{
            painter.skipped_images += 1;
            {LEFT_OUT}
        }}
""",
        ),
    ],
}

# The keys of SUBSTITUTE are (module, file).
PAIRS = {tuple(file.split("/src/")): pairs for file, pairs in PAIRS.items()}
