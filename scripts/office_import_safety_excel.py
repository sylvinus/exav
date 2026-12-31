"""Changes to the copied workbook code that keep a damaged or very large file
within its budget of time and memory, and draw what can be drawn of it.

`office-import.py` applies them after its own SUBSTITUTE pairs and before the
drop list. Keys are "<module>/src/<file of the published crate>"; each old text
is in the file exactly once when its pair is applied. What a pair leaves out is
marked with `guard::left_out`, or by the refused charge itself.
"""

PAIRS = {
    "xlsx/src/workbook.rs": [
        # Drawing evaluates no formula and builds no dependency graph.
        (
            """    pub fn open_for_read(bytes: &[u8]) -> Result<Self> {
""",
            """    /// Opens to draw: formulas keep the results the file holds.
    pub fn open_for_drawing(bytes: &[u8]) -> Result<Self> {
        Self::open_source(bytes, false, None, AuthorityBuild::RecoverySource)
    }

    pub fn open_for_read(bytes: &[u8]) -> Result<Self> {
""",
        ),
        # Only saving reads this second copy of the file.
        (
            """        workbook.source_container = Some(exav_render_ooxml::ooxml_opc::SourceContainer::new(bytes.to_vec()));
""",
            "",
        ),
        # One bad link or chart does not refuse the workbook. What editing needs
        # (sheet names used once, known styles) is not asked for. The sort is
        # stable: the first of two formats with one id still wins.
        (
            """        model.styles.read_declared_number_formats();
        validate_model(&model)?;
        validate_chart_source(&model, source_package.is_some())?;
""",
            """        model.styles.read_declared_number_formats();
        model.styles.num_fmts.sort_by_key(|(id, _)| *id);
        if model.sheets.is_empty() {
            return Err(Error::NoSheets);
        }
        keep_drawable(&mut model);
""",
        ),
        (
            """fn validate_model(model: &WorkbookModel) -> Result<()> {
""",
            """/// Leaves out the links and charts that could not be placed.
fn keep_drawable(model: &mut WorkbookModel) {
    for sheet in &mut model.sheets {
        let before = sheet.hyperlinks.len() + sheet.charts.len();
        sheet
            .hyperlinks
            .retain(|link| validate_hyperlinks(std::slice::from_ref(link)).is_ok());
        sheet
            .charts
            .retain(|chart| validate_charts(std::slice::from_ref(chart)).is_ok());
        if sheet.hyperlinks.len() + sheet.charts.len() != before {
            exav_render_ooxml::shim::guard::left_out(exav_render_ooxml::shim::guard::Reason::LeftOut);
        }
    }
}

fn validate_model(model: &WorkbookModel) -> Result<()> {
""",
        ),
        # The conditional formats of a sheet have a budget of their own, so that
        # the cells are still drawn when it is spent.
        (
            """            |rows, cols| {
                self.conditional_effects(sheet, rows, cols, Budget::Complete)
                    .0
            },
        )?;
        let display_list = if options.scale == 1.0 {
""",
            """            |rows, cols| {
                use exav_render_ooxml::shim::guard;
                let budget = self
                    .conditional_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .budget();
                let limits = guard::Limits {
                    file_work: Some(budget),
                    ..guard::Limits::OFF
                };
                guard::file(limits, || {
                    let (formats, pending) =
                        self.conditional_effects(sheet, rows, cols, Budget::Frame(None));
                    if pending > 0 {
                        guard::left_out(guard::Reason::LeftOut);
                    }
                    formats
                })
                .0
            },
        )?;
        let display_list = if options.scale == 1.0 {
""",
        ),
        # Frozen rows and columns take the start of the picture for a scroll
        # position: a sheet that has some is drawn from its first one.
        (
            """            renderable(sheet, geometry, grown, options.scale)
        }),
    };
""",
            """            renderable(sheet, geometry, grown, options.scale)
        }),
    };
    if options.range.is_none()
        && let Some(pane) = sheet.freeze_pane
    {
        if pane.rows > 0 {
            viewport.height += std::mem::take(&mut viewport.y);
        }
        if pane.cols > 0 {
            viewport.width += std::mem::take(&mut viewport.x);
        }
    }
""",
        ),
        # A sheet too large for one picture is drawn from its first cells.
        (
            """    viewport.height = capped_extent(viewport.height, options.max_height, options.scale);
    validate_viewport(&viewport)?;
    let width = ((viewport.width * options.scale).ceil() as u32).max(1);
""",
            """    viewport.height = capped_extent(viewport.height, options.max_height, options.scale);
    validate_viewport(&viewport)?;
    if options.range.is_none() && !renderable(sheet, geometry, &viewport, options.scale) {
        exav_render_ooxml::shim::guard::left_out(exav_render_ooxml::shim::guard::Reason::LeftOut);
        viewport.width = capped_extent(viewport.width, Some(MAX_PIXMAP_DIM), options.scale);
        let width = ((viewport.width * options.scale).ceil() as u64).max(1);
        let rows = (MAX_PIXMAP_PIXELS / width).clamp(1, u64::from(MAX_PIXMAP_DIM)) as u32;
        viewport.height = capped_extent(viewport.height, Some(rows), options.scale);
        while viewport.height > 1.0 && !renderable(sheet, geometry, &viewport, options.scale) {
            viewport.height /= 2.0;
        }
    }
    let width = ((viewport.width * options.scale).ceil() as u32).max(1);
""",
        ),
        # A chart that cannot be read is tried once, not at each of its places.
        (
            """            .map(|space| Arc::new(self.with_user_shapes(chart, space)))
            .ok_or_else(failed)?;
        let sheets = &self.model.sheets;
""",
            """            .map(|space| Arc::new(self.with_user_shapes(chart, space)));
        let Some(space) = space else {
            cache.edited.insert(key, None);
            return Err(failed());
        };
        let sheets = &self.model.sheets;
""",
        ),
        # The names come from the display list: no search through every sheet.
        (
            """        let drawn = (0..package.facts().source_sheet_count()).any(|origin| {
            self.source_pictures(package, origin)
                .iter()
                .any(|picture| picture.media == asset_id)
        });
        drawn
            .then(|| package.part_bytes(asset_id))
            .flatten()
            .ok_or_else(missing)
""",
            """        package.part_bytes(asset_id).ok_or_else(missing)
""",
        ),
    ],
    "xlsx/src/conditional.rs": [
        # A whole sheet is drawn at once, not one screen of it.
        (
            "pub const CONDITIONAL_FRAME_BUDGET: u64 = 200_000;",
            "pub const CONDITIONAL_FRAME_BUDGET: u64 = 50_000_000;",
        ),
        (
            """    pub(crate) fn set_budget(&mut self, visits: u64) {
""",
            """    pub(crate) fn budget(&self) -> u64 {
        self.budget
    }

    pub(crate) fn set_budget(&mut self, visits: u64) {
""",
        ),
        # The rules of a group share its ranges.
        (
            """    ranges: Vec<CellRange>,
    anchor: CellRef,
""",
            """    ranges: Arc<[CellRange]>,
    anchor: CellRef,
""",
        ),
        (
            "            let ranges: Vec<CellRange> = group\n",
            "            let ranges: Arc<[CellRange]> = group\n",
        ),
        # The comparison of all pairs of ranges is paid for.
        (
            "                } else if whole_range && overlapping(&ranges) {\n",
            """                } else if whole_range
                    && (!exav_render_ooxml::shim::guard::work(
                        (ranges.len() as u64).pow(2) / 16,
                    ) || overlapping(&ranges))
                {
""",
        ),
        # So is the search for the rules of each row.
        (
            """            if !stopped {
                scanned += range_tests;
            }
""",
            """            if !exav_render_ooxml::shim::guard::work(1 + range_tests / 64) {
                pending += 1;
                break;
            }
            if !stopped {
                scanned += range_tests;
            }
""",
        ),
        # The first cell has the same limit as the others.
        (
            "                            (decided > 0).then_some(limit),\n",
            "                            Some(limit),\n",
        ),
        (
            """            let rule = &rules[index];
            if let Some(limit) = limit
""",
            """            let rule = &rules[index];
            // The evaluator charges the cells it visits, not the formula.
            let length: u64 = rule
                .formulas
                .iter()
                .map(|formula| formula.source.len() as u64)
                .sum();
            if !exav_render_ooxml::shim::guard::work(1 + length / 16) {
                return Decision::Later;
            }
            if let Some(limit) = limit
""",
        ),
        (
            """                aggregate.refused = rule.covers_any(sheet, &self.limited);
""",
            """                aggregate.refused = rule.covers_any(sheet, &self.limited)
                    || !exav_render_ooxml::shim::guard::work(read);
""",
        ),
        # Each defined name a rule reads is searched for and parsed.
        (
            """        if expanded.len() > NAME_DEPTH {
            return true;
        }
""",
            """        if expanded.len() > NAME_DEPTH
            || !exav_render_ooxml::shim::guard::work(1 + model.defined_names.len() as u64 / 16)
        {
            return true;
        }
""",
        ),
        (
            """        let scope = defined.local_sheet.unwrap_or(owner);
        let Ok(definition) = parse_definition_for_cell(formula, model, scope) else {
""",
            """        let scope = defined.local_sheet.unwrap_or(owner);
        if !exav_render_ooxml::shim::guard::work(formula.len() as u64 / 8) {
            return true;
        }
        let Ok(definition) = parse_definition_for_cell(formula, model, scope) else {
""",
        ),
    ],
    "xlsx_calc/src/eval.rs": [
        # Each name inside another adds the calls of its whole formula to the
        # stack.
        (
            "const MAX_DEFINED_NAME_DEPTH: usize = 256;",
            "const MAX_DEFINED_NAME_DEPTH: usize = 16;",
        ),
        # The cells and the text an evaluation reads come out of the budget.
        (
            """        self.remaining_cell_visits.set(remaining - count);
        crate::xlsx_model::progress::tick_n(count);
        true
""",
            """        self.remaining_cell_visits.set(remaining - count);
        if !exav_render_ooxml::shim::guard::work(count) {
            self.record_budget_error();
            return false;
        }
        true
""",
        ),
        (
            """        self.remaining_text_bytes.set(remaining - bytes);
        true
""",
            """        self.remaining_text_bytes.set(remaining - bytes);
        if !exav_render_ooxml::shim::guard::work(bytes / 64) {
            self.record_budget_error();
            return false;
        }
        true
""",
        ),
        # A name is searched for in the whole list, and its formula parsed.
        (
            """    if !ctx.consume_cells(1) {
        return Err(ErrorValue::Num);
    }
    let defined = match ctx.name_index {
""",
            """    let names = ctx
        .provider
        .workbook()
        .map_or(0, |book| book.defined_names.len() as u64);
    if !ctx.consume_cells(1 + names / 64) {
        return Err(ErrorValue::Num);
    }
    let defined = match ctx.name_index {
""",
        ),
    ],
    "xlsx_calc/src/functions/criteria.rs": [
        # A pattern with stars can compare each of its characters with each of
        # the text's.
        (
            "            matches!(v, CellValue::Text { .. }) && wildcard_match(&self.text, &cell_text)\n",
            """            matches!(v, CellValue::Text { .. })
                && ctx.consume_cells(self.text.len() as u64 * cell_text.len() as u64 / 1_024)
                && wildcard_match(&self.text, &cell_text)
""",
        ),
    ],
    "xlsx_calc/src/array.rs": [
        # As in criteria.rs.
        (
            """            let (Ok(pattern), Ok(text)) = (to_text(key), to_text(value)) else {
                continue;
            };
""",
            """            let (Ok(pattern), Ok(text)) = (to_text(key), to_text(value)) else {
                continue;
            };
            if !exav_render_ooxml::shim::guard::work(pattern.len() as u64 * text.len() as u64 / 1_024)
            {
                return (None, visited + 1);
            }
""",
        ),
    ],
    "xlsx_parse/src/read.rs": [
        # Formulas are not evaluated, so the shared ones are not written out for
        # each cell. A cell with one still says so.
        (
            "use crate::xlsx_parse::formula::SharedFormulas;\n",
            "use exav_render_ooxml::shim::guard;\n",
        ),
        (
            "    let mut shared_formulas = SharedFormulas::default();\n",
            "",
        ),
        (
            "                            shared_formulas.record(&e, origin, &text)?;\n",
            "",
        ),
        # The filter only matters to a save.
        (
            """    shared_formulas.resolve(&mut sheet)?;
    normalize_merges(&mut sheet.merges);
    sheet.conditional_formats = parse_conditional_formats(data, dxfs)?;
    sheet.auto_filter = parse_auto_filter(data)?;
    Ok(sheet)
""",
            """    normalize_merges(&mut sheet.merges);
    sheet.conditional_formats = parse_conditional_formats(data, dxfs)?;
    Ok(())
""",
        ),
        # A sheet that cannot be read to its end keeps what was read, and the
        # sheets after it are read. A part several sheets name is read once.
        (
            """    for (idx, entry) in meta.sheets.iter().enumerate() {
        crate::xlsx_model::progress::pulse();
        let relationship = entry.rid.as_deref().and_then(|rid| rels.get(rid));
        if included.is_some_and(|included| !included.contains(&idx)) {
""",
            """    let mut read = BTreeSet::new();
    for (idx, entry) in meta.sheets.iter().enumerate() {
        crate::xlsx_model::progress::pulse();
        let relationship = entry.rid.as_deref().and_then(|rid| rels.get(rid));
        let repeated = !guard::memory(1_024) || !read.insert(worksheet_path(relationship, idx));
        if repeated {
            guard::left_out(guard::Reason::LeftOut);
        }
        if repeated || included.is_some_and(|included| !included.contains(&idx)) {
""",
        ),
        (
            """                sheet.charts = crate::xlsx_parse::chart::parse_sheet_charts(parts, &path, &mut declined_parts)?;
            }
""",
            """                sheet.charts = or_left_out(crate::xlsx_parse::chart::parse_sheet_charts(
                    parts,
                    &path,
                    &mut declined_parts,
                ));
            }
""",
        ),
        (
            """        let bytes = find_part(parts, &path).ok_or_else(|| ParseError::MissingPart(path.clone()))?;
        let sheet_rels = find_part(parts, &relationship_part_path(&path))
            .map(parse_rels)
            .transpose()?
            .unwrap_or_default();
""",
            """        let bytes = find_part(parts, &path).unwrap_or_else(|| {
            guard::left_out(guard::Reason::LeftOut);
            &b"<worksheet></worksheet>"[..]
        });
        let sheet_rels = or_left_out(
            find_part(parts, &relationship_part_path(&path))
                .map(parse_rels)
                .transpose()
                .map(Option::unwrap_or_default),
        );
""",
        ),
        (
            """        let mut sheet = parse_worksheet(
            &entry.name,
            bytes,
""",
            """        let mut sheet = Sheet::new(&entry.name);
        let parsed = parse_worksheet(
            &mut sheet,
            bytes,
""",
        ),
        (
            """            &styles.dxfs,
        )?;
        sheet.charts = crate::xlsx_parse::chart::parse_sheet_charts(parts, &path, &mut declined_parts)?;
        if included.is_none() {
            collect_tables(parts, &path, &sheet_rels, SheetId(idx as u32), &mut tables)?;
        }
""",
            """            &styles.dxfs,
        );
        if parsed.is_err() {
            guard::left_out(guard::Reason::LeftOut);
            normalize_merges(&mut sheet.merges);
        }
        sheet.charts = or_left_out(crate::xlsx_parse::chart::parse_sheet_charts(
            parts,
            &path,
            &mut declined_parts,
        ));
        if included.is_none() {
            or_left_out(collect_tables(
                parts,
                &path,
                &sheet_rels,
                SheetId(idx as u32),
                &mut tables,
            ));
        }
""",
        ),
        (
            """fn parse_worksheet(
    name: &str,
    data: &[u8],
""",
            """fn parse_worksheet(
    out: &mut Sheet,
    data: &[u8],
""",
        ),
        (
            """    dxfs: &[DifferentialFormat],
) -> Result<Sheet, ParseError> {
""",
            """    dxfs: &[DifferentialFormat],
) -> Result<(), ParseError> {
""",
        ),
        (
            "    let mut sheet = Sheet::new(name);\n    let mut cur_row: Option<u32> = None;\n",
            "    let mut sheet = out;\n    let mut cur_row: Option<u32> = None;\n",
        ),
        # Too many cells, or names, are left out.
        (
            """                    if cell_count > MAX_CELLS {
                        return Err(ParseError::TooManyCells);
                    }
""",
            """                    if cell_count > MAX_CELLS || !guard::memory(200) {
                        guard::left_out(guard::Reason::LeftOut);
                        break;
                    }
""",
        ),
        (
            """                        return Err(ParseError::TooManyDefinedNames);
""",
            """                        guard::left_out(guard::Reason::LeftOut);
                        continue;
""",
        ),
        # A text is cut to what a cell can hold instead of refusing the workbook.
        (
            "/// [`collect_text`] over a string item (`<si>` or `<is>`), and whether it holds `<r>` runs.\n",
            """/// `read`, or its default and the result marked as partial.
fn or_left_out<T: Default>(read: Result<T, ParseError>) -> T {
    read.unwrap_or_else(|_| {
        guard::left_out(guard::Reason::LeftOut);
        T::default()
    })
}

/// `text` cut to what a cell can hold.
fn cell_text(mut text: String) -> String {
    if text.len() > 32_767
        && let Some((end, _)) = text.char_indices().nth(32_767)
    {
        guard::left_out(guard::Reason::LeftOut);
        text.truncate(end);
    }
    text
}

/// [`collect_text`] over a string item (`<si>` or `<is>`), and whether it holds `<r>` runs.
""",
        ),
        (
            "                strings.push(text);\n",
            "                strings.push(cell_text(text));\n",
        ),
        (
            """            Some(value) => CellValue::Text { value },
            None => CellValue::Empty,
""",
            """            Some(value) => CellValue::Text {
                value: cell_text(value),
            },
            None => CellValue::Empty,
""",
        ),
        (
            "            value: unescape_name(&c.value_text.unwrap_or_default()),\n",
            "            value: cell_text(unescape_name(&c.value_text.unwrap_or_default())),\n",
        ),
        (
            """            None => CellValue::Text {
                value: c.value_text.clone().unwrap_or_default(),
            },
""",
            """            None => CellValue::Text {
                value: cell_text(c.value_text.clone().unwrap_or_default()),
            },
""",
        ),
        # Each cell with a shared string holds a copy of it.
        (
            """                Some(s) => CellValue::Text { value: s.clone() },
                None => CellValue::Empty,
""",
            """                Some(s) if guard::memory(s.len() as u64) => CellValue::Text { value: s.clone() },
                _ => CellValue::Empty,
""",
        ),
        # A value that is not a finite number is shown as it is written.
        (
            """                let n = v
                    .trim()
                    .parse::<f64>()
                    .map_err(|_| ParseError::Malformed(format!("bad number {v:?}")))?;
                CellValue::Number { value: n }
""",
            """                match v.trim().parse::<f64>() {
                    Ok(value) if value.is_finite() => CellValue::Number { value },
                    _ => CellValue::Text {
                        value: cell_text(v.to_owned()),
                    },
                }
""",
        ),
        # Sizes are finite and not negative.
        (
            """                        .map(|h| h.min(MAX_ROW_HEIGHT_PT));
""",
            """                        .filter(|h| h.is_finite())
                        .map(|h| h.clamp(0.0, MAX_ROW_HEIGHT_PT));
""",
        ),
        (
            """    let authored = attr(e, b"width")?.and_then(|v| v.parse::<f64>().ok());
""",
            """    let authored = attr(e, b"width")?
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|w| w.is_finite());
""",
        ),
        # A default size too small to see hides the rows or columns, as zero
        # does.
        (
            """                            .filter(|h| h.is_finite() && (0.0..=MAX_ROW_HEIGHT_PT).contains(h)),
""",
            """                            .filter(|h| h.is_finite() && (0.0..=MAX_ROW_HEIGHT_PT).contains(h))
                            .map(|h| if h < 0.25 { 0.0 } else { h }),
""",
        ),
        (
            """                            .filter(|w| w.is_finite() && (0.0..=MAX_COL_WIDTH_CHARS).contains(w)),
""",
            """                            .filter(|w| w.is_finite() && (0.0..=MAX_COL_WIDTH_CHARS).contains(w))
                            .map(|w| if w < 0.05 { 0.0 } else { w }),
""",
        ),
        # One element can name every column.
        (
            """    for col in min..=max {
        sheet.col_widths.insert(col - 1, width);
""",
            """    if !guard::work(u64::from(max - min + 1)) {
        return Ok(());
    }
    for col in min..=max {
        sheet.col_widths.insert(col - 1, width);
""",
        ),
    ],
    "xlsx_parse/src/package.rs": [
        # The templates of the parts are for saving.
        (
            "        let workbook_template = XmlTemplate::capture(workbook_xml)?;\n",
            """        let workbook_template = XmlTemplate::capture(b"<workbook></workbook>")?;
""",
        ),
        (
            """            let bytes =
                find_part(&parts, &path).ok_or_else(|| ParseError::MissingPart(path.clone()))?;
""",
            "",
        ),
        (
            """            let template = XmlTemplate::capture(bytes)?;
            let mut facts = cell_facts.next().unwrap_or_default();
            template.capture_sheet_data_alternates(bytes, &mut facts.source)?;
""",
            """            let template = XmlTemplate::capture(b"<worksheet></worksheet>")?;
            let facts = cell_facts.next().unwrap_or_default();
""",
        ),
        (
            """        let shared_strings_template = shared_strings
            .as_ref()
            .and_then(|part| find_part(&parts, &part.path))
            .map(XmlTemplate::capture)
            .transpose()?;
""",
            "        let shared_strings_template = None;\n",
        ),
        (
            """        let stylesheet_template = styles
            .as_ref()
            .and_then(|part| find_part(&parts, &part.path))
            .map(XmlTemplate::capture)
            .transpose()?;
""",
            "        let stylesheet_template = None;\n",
        ),
        (
            "        let declined_parts = &parsed.declined_parts;\n",
            "",
        ),
        # So is the search for what a save could not rewrite. Of the copy of the
        # workbook, drawing reads the shared strings, the charts and the cells
        # with formatted text of their own.
        (
            """        let unpatchable_references = crate::xlsx_parse::reference::unpatchable_references(
            &parts,
            &part_content_types(&content_types, &parts),
            workbook,
            &sheets
                .iter()
                .map(|sheet| sheet.path.clone())
                .collect::<Vec<_>>(),
            declined_parts,
        )?;
""",
            """        let unpatchable_references = Vec::new();
        let original_workbook = Workbook {
            shared_strings: workbook.shared_strings.clone(),
            sheets: workbook
                .sheets
                .iter()
                .enumerate()
                .map(|(index, sheet)| {
                    let mut kept = crate::xlsx_model::Sheet::new(&sheet.name);
                    kept.charts = sheet.charts.clone();
                    let formatted = sheets
                        .get(index)
                        .into_iter()
                        .flat_map(|source: &PreservedSheet| source.cell_facts.source.rich_inline.keys());
                    for &(row, col) in formatted {
                        let at = CellRef::new(row, col);
                        if let Some(cell) = sheet.cell(at) {
                            kept.set_cell(at, cell.clone());
                        }
                    }
                    kept
                })
                .collect(),
            ..Workbook::default()
        };
""",
        ),
        (
            "            original_workbook: workbook.clone(),\n",
            "            original_workbook,\n",
        ),
    ],
    "xlsx_parse/src/chart.rs": [
        # A chart part is read once for a sheet, however many places show it.
        (
            """    let mut charts = Vec::new();
    for (drawing_path, drawing_xml) in sheet_drawings(parts, sheet_path)? {
""",
            """    let mut charts = Vec::new();
    let mut read: HashMap<String, Option<Vec<ChartRef>>> = HashMap::new();
    for (drawing_path, drawing_xml) in sheet_drawings(parts, sheet_path)? {
""",
        ),
        (
            """            let Ok(root) = parse_tree(chart_xml) else {
                declined.push(part);
                continue;
            };
            if !root.is(NS_CHART, "chartSpace") {
                declined.push(part);
                continue;
            }
            let Ok(refs) = chart_refs(&root) else {
                declined.push(part);
                continue;
            };
            if charts.len() >= MAX_CHART_ANCHORS {
                return Err(ParseError::TooManyCharts);
            }
""",
            """            let refs = read
                .entry(part.clone())
                .or_insert_with(|| {
                    let root = parse_tree(chart_xml).ok()?;
                    root.is(NS_CHART, "chartSpace")
                        .then(|| chart_refs(&root).ok())
                        .flatten()
                })
                .as_ref();
            let Some(refs) = refs else {
                declined.push(part);
                continue;
            };
            let size: u64 = refs.iter().map(|one| 64 + one.formula.len() as u64).sum();
            if charts.len() >= MAX_CHART_ANCHORS || !exav_render_ooxml::shim::guard::memory(size) {
                exav_render_ooxml::shim::guard::left_out(
                    exav_render_ooxml::shim::guard::Reason::LeftOut,
                );
                return Ok(charts);
            }
            let refs = refs.clone();
""",
        ),
        # The labels of a chart show less than this of a cell's text.
        (
            """            cache_point_text(text)
        ));
""",
            """            cache_point_text(
                text.char_indices()
                    .nth(1_024)
                    .map_or(text.as_str(), |(end, _)| &text[..end])
            )
        ));
""",
        ),
    ],
    "xlsx_parse/src/styles.rs": [
        # Font sizes and format codes past what a workbook can hold are ignored.
        (
            """                    if let Some(v) = attr(&e, b"val")?.and_then(|v| v.parse::<f64>().ok()) {
                        font.as_mut().unwrap().size_pt = Some(v);
""",
            """                    if let Some(v) = attr(&e, b"val")?
                        .and_then(|v| v.parse::<f64>().ok())
                        .filter(|v| (1.0..=409.0).contains(v))
                    {
                        font.as_mut().unwrap().size_pt = Some(v);
""",
        ),
        (
            """                        attr(&e, b"formatCode")?.map(|code| crate::xlsx_parse::read::unescape_name(&code)),
                    ) {
""",
            """                        attr(&e, b"formatCode")?
                            .map(|code| crate::xlsx_parse::read::unescape_name(&code))
                            .filter(|code| code.len() <= 1_020),
                    ) {
""",
        ),
    ],
    "xlsx_model/src/numfmt.rs": [
        # A format can repeat the text of its cell.
        (
            """                    Tok::At => out.push_str(text),
                    Tok::Literal(l) => out.push_str(l),
                    Tok::Width(c) => out.padding(*c),
""",
            """                    Tok::At if out.text.len() > 32_767 => {
                        exav_render_ooxml::shim::guard::left_out(
                            exav_render_ooxml::shim::guard::Reason::LeftOut,
                        );
                        break;
                    }
                    Tok::At => out.push_str(text),
                    Tok::Literal(l) => out.push_str(l),
                    Tok::Width(c) => out.padding(*c),
""",
        ),
        # Percent signs can take the value past the largest number.
        (
            """    for _ in 0..percent {
        v *= 100.0;
    }

    let (mantissa, exp_val) = if v == 0.0 {
""",
            """    for _ in 0..percent {
        v *= 100.0;
    }
    if !v.is_finite() {
        return render_general_section(sec, mag);
    }

    let (mantissa, exp_val) = if v == 0.0 {
""",
        ),
    ],
    "xlsx_model/src/styles.rs": [
        # `num_fmts` is sorted when the workbook opens.
        (
            "            && let Some((_, code)) = self.num_fmts.iter().find(|(k, _)| *k == id)\n",
            """            && let Some((_, code)) = self
                .num_fmts
                .get(self.num_fmts.partition_point(|(k, _)| *k < id))
                .filter(|(k, _)| *k == id)
""",
        ),
    ],
    "xlsx_render/src/geometry.rs": [
        # `isolate_lowest_one` is stable from Rust 1.97; exav promises 1.95.
        (
            "            let parent = index + index.isolate_lowest_one();\n",
            "            let parent = index + (index & index.wrapping_neg());\n",
        ),
        (
            "            current += current.isolate_lowest_one();\n",
            "            current += current & current.wrapping_neg();\n",
        ),
        (
            "(node.isolate_lowest_one() * SIZE_CHUNK_LEN)",
            "((node & node.wrapping_neg()) * SIZE_CHUNK_LEN)",
        ),
    ],
    "xlsx_render/src/number_format.rs": [
        # The character that fills a cell can be very narrow.
        (
            "                let count = (extra / advance).floor() as usize;\n",
            "                let count = ((extra / advance).floor() as usize).min(32_767);\n",
        ),
    ],
    "xlsx_render/src/table_style.rs": [
        # Each cell is looked for in every table.
        (
            """    pub(crate) fn locate(&self, at: CellRef) -> Option<(usize, u16)> {
""",
            """    pub(crate) fn locate(&self, at: CellRef) -> Option<(usize, u16)> {
        if !exav_render_ooxml::shim::guard::work(self.tables.len() as u64 / 16) {
            return None;
        }
""",
        ),
    ],
    "xlsx_render/src/wrap.rs": [
        # Measuring is what breaking a long text costs. Past the budget the rest
        # stays on one line.
        (
            """    let mut lines = Vec::new();
    let mut paragraphs = text.split('\\n').peekable();
""",
            """    let mut measure = |text: &str| {
        if exav_render_ooxml::shim::guard::work(1 + text.len() as u64 / 4) {
            measure(text)
        } else {
            0.0
        }
    };
    let mut lines = Vec::new();
    let mut paragraphs = text.split('\\n').peekable();
""",
        ),
        (
            """    let mut lines = Vec::new();
    let mut at = 0;
    let mut paragraphs = body.split('\\n').peekable();
""",
            """    let mut measure = |span: Range<usize>| {
        if exav_render_ooxml::shim::guard::work(1 + span.len() as u64 / 4) {
            measure(span)
        } else {
            0.0
        }
    };
    let mut lines = Vec::new();
    let mut at = 0;
    let mut paragraphs = body.split('\\n').peekable();
""",
        ),
    ],
    "xlsx_render/src/lib.rs": [
        # The colour of a cell covers the grid lines, as in Excel.
        (
            """            }
        }
    }

    emit_inherited_fills(
        &mut commands,
""",
            """            }
        }
    }
    if print.is_none() {
        commands.extend(grid_commands);
    }

    emit_inherited_fills(
        &mut commands,
""",
        ),
        (
            """    if print.is_none() {
        commands.extend(grid_commands);
    }
    if let Some((metrics, true)) = print {
""",
            """    if let Some((metrics, true)) = print {
""",
        ),
        # Only the merged cells in the picture are looked through for each cell.
        (
            "    let merge_index = MergeIndex::new(&sheet_ref.merges, row_hint);\n",
            """    let drawn_merges: Vec<CellRange> = sheet_ref
        .merges
        .iter()
        .copied()
        .filter(|merge| {
            rows.intersects(merge.start.row, merge.end.row)
                && cols.intersects(merge.start.col, merge.end.col)
        })
        .collect();
    let merge_index = MergeIndex::new(&drawn_merges, row_hint);
""",
        ),
        (
            """        let scanned = self
            .scanned
            .iter()
            .copied()
            .find(|&i| self.merges[i as usize].contains(at));
""",
            """        let scanned = self
            .scanned
            .iter()
            .copied()
            .take_while(|_| exav_render_ooxml::shim::guard::work(1))
            .find(|&i| self.merges[i as usize].contains(at));
""",
        ),
        (
            """        let scanned = self
            .scanned
            .iter()
            .copied()
            .find(|&i| self.links[i as usize].range.contains(at));
""",
            """        let scanned = self
            .scanned
            .iter()
            .copied()
            .take_while(|_| exav_render_ooxml::shim::guard::work(1))
            .find(|&i| self.links[i as usize].range.contains(at));
""",
        ),
        # The text of each cell in the picture is held until it is painted.
        (
            """    if formatted.text.is_empty() && formatted.layout.is_empty() {
        return None;
    }
""",
            """    if formatted.text.is_empty() && formatted.layout.is_empty() {
        return None;
    }
    if !exav_render_ooxml::shim::guard::memory(formatted.text.len() as u64) {
        return None;
    }
""",
        ),
        # The charts drawn before their limit stay, and so does the sheet.
        (
            """    chart::render_charts(
        sheet_ref,
        geom,
        &paint_viewport,
        frozen_rows,
        frozen_cols,
        &mut commands,
        &mut charts,
        &mut resolver,
        &mut |chart, commands| pictures.paint_below(chart, commands),
    )?;
    pictures.paint_rest(&mut commands);
""",
            """    match chart::render_charts(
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
            exav_render_ooxml::shim::guard::left_out(exav_render_ooxml::shim::guard::Reason::LeftOut);
        }
        other => other?,
    }
    pictures.paint_rest(&mut commands);
""",
        ),
    ],
    "xlsx_raster/src/font_native.rs": [
        # The surface a text is first drawn on covers the text, not the whole
        # area it may run into. The margin is for bold, lines and slanted
        # glyphs.
        (
            """    let ox = run.clip.x.floor();
    let oy = run.clip.y.floor();
    let sw = ((run.clip.x + run.clip.w).ceil() - ox).max(1.0) as u32;
    let sh = ((run.clip.y + run.clip.h).ceil() - oy).max(1.0) as u32;
    let Some(mut scratch) = Pixmap::new(sw, sh) else {
        return;
    };
    paint_run(
""",
            """    let margin = ascent - descent;
    let left = run.clip.x.max(pen - margin);
    let top = run.clip.y.max(run.y - ascent - margin);
    let right = (run.clip.x + run.clip.w).min(pen + run_width + margin);
    let bottom = (run.clip.y + run.clip.h).min(run.y - descent + margin);
    if right <= left || bottom <= top {
        return;
    }
    let ox = left.floor();
    let oy = top.floor();
    let sw = (right.ceil() - ox).max(1.0) as u32;
    let sh = (bottom.ceil() - oy).max(1.0) as u32;
    let Some(mut scratch) = Pixmap::new(sw, sh) else {
        return;
    };
    paint_run(
""",
        ),
        (
            """    let cy = bbox_top + bbox_h / 2.0;
    let ox = run.clip.x.floor();
    let oy = run.clip.y.floor();
    let sw = ((run.clip.x + run.clip.w).ceil() - ox).max(1.0) as u32;
    let sh = ((run.clip.y + run.clip.h).ceil() - oy).max(1.0) as u32;
""",
            """    let cy = bbox_top + bbox_h / 2.0;
    let left = run.clip.x.max(bbox_left - line_h);
    let top = run.clip.y.max(bbox_top - line_h);
    let right = (run.clip.x + run.clip.w).min(bbox_left + bbox_w + line_h);
    let bottom = (run.clip.y + run.clip.h).min(bbox_top + bbox_h + line_h);
    if right <= left || bottom <= top {
        return;
    }
    let ox = left.floor();
    let oy = top.floor();
    let sw = (right.ceil() - ox).max(1.0) as u32;
    let sh = (bottom.ceil() - oy).max(1.0) as u32;
""",
        ),
    ],
}

# The keys of SUBSTITUTE are (module, file).
PAIRS = {tuple(file.split("/src/")): pairs for file, pairs in PAIRS.items()}
