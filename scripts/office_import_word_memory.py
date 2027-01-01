"""What a Word file takes in memory: large values that are mostly absent are boxed,
equal ones are shared, what is only for writing the file back is not kept, and
what is read and drawn is charged. Characters in no font are noted.

PAIRS has the form of SUBSTITUTE in scripts/office-import.py.
"""

PAIRS = {
    "xlsx_raster/src/font_native.rs": [
        (
            "        with_embedded(|face| paint_text_face(pixmap, run, face));\n",
            r"""        with_embedded(|face| {
            run.text
                .chars()
                .filter(|ch| !ch.is_ascii() && !draws(face.store, face.id, ch.encode_utf8(&mut [0; 4])))
                .for_each(exav_render_ooxml::shim::guard::missing_glyph);
            paint_text_face(pixmap, run, face)
        });
""",
        ),
    ],
    "pptx_render/src/layout.rs": [
        (
            r"""                .all(|character| self.fonts.covers(face.id, character).unwrap_or(true))
        {
            return vec![(0, None)];
""",
            r"""                .all(|character| self.fonts.covers(face.id, character).unwrap_or(true))
        {
            text.chars()
                .filter(|character| {
                    !character.is_whitespace()
                        && !self.fonts.covers(face.id, *character).unwrap_or(true)
                })
                .for_each(exav_render_ooxml::shim::guard::missing_glyph);
            return vec![(0, None)];
""",
        ),
    ],
    "ooxml_text/src/measure/line_filler.rs": [
        (
            r"""/// and glyph runs. Cluster, slice and glyph-run x offsets accumulate in
/// visual order; run advances merge contributions that are adjacent
/// *visually* and share a run index, so a run cut by a direction change
/// appears once per visual piece. Glyph runs merge visually adjacent
/// clusters of one shaped segment and carry its measured glyphs.
""",
            r"""/// and glyph runs. Glyph-run x offsets accumulate in visual order. Glyph runs
/// merge visually adjacent clusters of one shaped segment and carry its
/// measured glyphs.
""",
        ),
        (
            "    let mut runs: Vec<TypesetRunAdvanceOut> = Vec::new();\n"
            "    let mut clusters = Vec::new();\n",
            "",
        ),
        (
            r"""        if c.shaped_cluster {
            clusters.push(TypesetClusterAdvanceOut {
                run_index: c.run_index,
                start_char: c.start_char,
                end_char: c.end_char,
                advance: c.advance,
                x_offset: x,
                bidi_level: c.level,
                logical_order: c.logical_order,
            });
        }
""",
            "",
        ),
        (
            r"""        if let Some(last) = runs.last_mut().filter(|last| last.run_index == c.run_index) {
            last.start_char = last.start_char.min(c.start_char);
            last.end_char = last.end_char.max(c.end_char);
            last.advance += c.advance;
            last.logical_order = last.logical_order.min(c.logical_order);
        } else {
            runs.push(TypesetRunAdvanceOut {
                run_index: c.run_index,
                start_char: c.start_char,
                end_char: c.end_char,
                advance: c.advance,
                logical_order: c.logical_order,
            });
        }
""",
            "",
        ),
        (
            "        run_advances: (!runs.is_empty()).then_some(runs),\n"
            "        cluster_advances: (!clusters.is_empty()).then_some(clusters),\n",
            r"""        // The slices are read before these.
        run_advances: None,
        cluster_advances: None,
""",
        ),
    ],
    "docx_parse/src/block.rs": [
        (
            r"""            extra_attributes: (!element.attributes.is_empty()).then(|| {
                element
                    .attributes
                    .iter()
                    .map(|(name, value)| crate::docx_parse::paragraph::RawAttribute {
                        name: name.clone(),
                        value: value.clone(),
                    })
                    .collect()
            }),
""",
            "            // For writing the file back.\n"
            "            extra_attributes: None,\n",
        ),
        (
            "            structural_change: parse_table_cell_structural_change(properties),\n"
            "            formatting,\n",
            "            structural_change: parse_table_cell_structural_change(properties),\n"
            "            formatting: formatting.map(Box::new),\n",
        ),
    ],
    "docx_parse/src/document.rs": [
        (
            "                properties: properties.clone(),\n",
            "                properties: (**properties).clone(),\n",
        ),
    ],
    "docx_parse/src/formatting.rs": [
        (
            r"""    pub hanging_indent_chars: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub borders: Option<Borders>,
    #[serde(skip_serializing_if = "Option::is_none")]
""",
            r"""    pub hanging_indent_chars: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub borders: Option<Box<Borders>>,
    #[serde(skip_serializing_if = "Option::is_none")]
""",
        ),
        (
            "    pub run_properties: Option<TextFormatting>,\n",
            "    pub run_properties: Option<Box<TextFormatting>>,\n",
        ),
        (
            '    value.borders = parse_paragraph_borders(p_pr.child("w", "pBdr"));\n',
            '    value.borders = parse_paragraph_borders(p_pr.child("w", "pBdr")).map(Box::new);\n',
        ),
        (
            "    value.run_properties = parse_run_properties(run_properties_element, theme);\n",
            "    value.run_properties = parse_run_properties(run_properties_element, theme).map(Box::new);\n",
        ),
        (
            "                result.borders = Some(merge_borders(target.borders.as_ref(), source));\n",
            "                result.borders =\n"
            "                    Some(Box::new(merge_borders(target.borders.as_deref(), source)));\n",
        ),
        (
            r"""                target.run_properties.as_ref(),
                source.run_properties.as_ref(),
            );
""",
            r"""                target.run_properties.as_deref(),
                source.run_properties.as_deref(),
            )
            .map(Box::new);
""",
        ),
        (
            r"""    pub indent: Option<TableMeasurement>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub borders: Option<Borders>,
    #[serde(skip_serializing_if = "Option::is_none")]
""",
            r"""    pub indent: Option<TableMeasurement>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub borders: Option<Box<Borders>>,
    #[serde(skip_serializing_if = "Option::is_none")]
""",
        ),
        (
            "    pub borders: Option<Borders>,\n",
            "    pub borders: Option<Box<Borders>>,\n",
        ),
        (
            '    let borders_element = element.child("w", "tblBorders");\n'
            "    value.borders = parse_style_table_borders(borders_element);\n",
            '    let borders_element = element.child("w", "tblBorders");\n'
            "    value.borders = parse_style_table_borders(borders_element).map(Box::new);\n",
        ),
        (
            "    value.borders = parse_style_table_borders(borders_element);\n",
            "    value.borders = parse_style_table_borders(borders_element).map(Box::new);\n",
        ),
        (
            r"""            overlay(&mut value.indent, &source.indent);
            if let Some(source) = &source.borders {
                value.borders = Some(merge_table_borders(target.borders.as_ref(), source));
            }
""",
            r"""            overlay(&mut value.indent, &source.indent);
            if let Some(source) = &source.borders {
                value.borders =
                    Some(Box::new(merge_table_borders(target.borders.as_deref(), source)));
            }
""",
        ),
        (
            "                value.borders = Some(merge_table_borders(target.borders.as_ref(), source));\n",
            "                value.borders =\n"
            "                    Some(Box::new(merge_table_borders(target.borders.as_deref(), source)));\n",
        ),
    ],
    "docx_parse/src/inline.rs": [
        (
            r"""    #[serde(skip_serializing_if = "Option::is_none")]
    pub formatting: Option<TextFormatting>,
    #[serde(rename = "propertyChanges", skip_serializing_if = "Option::is_none")]
""",
            r"""    #[serde(skip_serializing_if = "Option::is_none")]
    pub formatting: Option<Box<TextFormatting>>,
    #[serde(rename = "propertyChanges", skip_serializing_if = "Option::is_none")]
""",
        ),
        (
            "        form_data: Option<FieldFormData>,\n",
            "        form_data: Option<Box<FieldFormData>>,\n",
        ),
        (
            "        node_type: RunType::Run,\n"
            "        formatting,\n",
            "        node_type: RunType::Run,\n"
            "        formatting: formatting.map(Box::new),\n",
        ),
        (
            "    merge_text_formatting(resolved.as_ref(), run.formatting.as_ref())\n",
            "    merge_text_formatting(resolved.as_ref(), run.formatting.as_deref())\n",
        ),
        (
            "        form_data: parse_field_form_data(element),\n",
            "        form_data: parse_field_form_data(element).map(Box::new),\n",
        ),
        (
            "        .filter(|formatting| **formatting != TextFormatting::default());\n",
            "        .filter(|formatting| ***formatting != TextFormatting::default());\n",
        ),
        (
            "    pub formatting: Option<TextFormatting>,\n",
            "    pub formatting: Option<Box<TextFormatting>>,\n",
        ),
        (
            "    formatting: Option<TextFormatting>,\n",
            "    formatting: Option<Box<TextFormatting>>,\n",
        ),
    ],
    "docx_parse/src/paragraph.rs": [
        (
            "    pub formatting: Option<ParagraphFormatting>,\n",
            "    pub formatting: Option<Box<ParagraphFormatting>>,\n",
        ),
        (
            "    pub list_rendering: Option<ListRendering>,\n",
            "    pub list_rendering: Option<Box<ListRendering>>,\n",
        ),
        (
            "    pub section_properties: Option<SectionProperties>,\n",
            "    pub section_properties: Option<Box<SectionProperties>>,\n",
        ),
        (
            r"""/// Everything on `w:p` the model does not consume itself. A paragraph ID the
/// model does not take as identity stays here verbatim, so a save keeps it.
fn extra_paragraph_attributes(element: &XmlElement, para_id: Option<&str>) -> Vec<RawAttribute> {
    element
        .attributes
        .iter()
        .filter(|(name, _)| {
            !matches!(name.as_str(), "w14:textId" | "w:textId") && Some(name.as_str()) != para_id
        })
        .map(|(name, value)| RawAttribute {
            name: name.clone(),
            value: value.clone(),
        })
        .collect()
}

""",
            "",
        ),
        (
            "        extra_attributes: extra_paragraph_attributes(element, para_id.map(|(name, _)| name)),\n",
            "        // For writing the file back.\n"
            "        extra_attributes: Vec::new(),\n",
        ),
        (
            "        paragraph.formatting = parse_document_paragraph_properties(properties, theme, styles);\n",
            "        paragraph.formatting =\n"
            "            parse_document_paragraph_properties(properties, theme, styles).map(Box::new);\n",
        ),
        (
            "            paragraph.formatting.as_ref(),\n",
            "            paragraph.formatting.as_deref(),\n",
        ),
        (
            "            .map(|section| parse_section_properties(Some(section)));\n",
            "            .map(|section| Box::new(parse_section_properties(Some(section))));\n",
        ),
        (
            "    })?;\n"
            "    budget.end_direction_scopes(enclosing_scopes);\n",
            r"""    })?;
    paragraph.content.shrink_to_fit();
    budget.end_direction_scopes(enclosing_scopes);
""",
        ),
        (
            "    }\n"
            "    run.content = content;\n",
            r"""    }
    content.shrink_to_fit();
    run.content = content;
""",
        ),
        (
            "            .get_or_insert_with(ParagraphFormatting::default)\n",
            "            .get_or_insert_with(Default::default)\n",
        ),
        (
            "    paragraph.list_rendering = Some(rendering);\n",
            "    paragraph.list_rendering = Some(Box::new(rendering));\n",
        ),
    ],
    "docx_parse/src/paragraph_identity.rs": [
        (
            "pub(crate) fn tags(xml: &str) -> Option<Vec<Tag<'_>>> {\n",
            r"""pub(crate) fn tags(xml: &str) -> Option<Vec<Tag<'_>>> {
    let mut all = Vec::new();
    each_tag(xml, |tag| all.push(tag))?;
    Some(all)
}

fn each_tag<'a>(xml: &'a str, mut visit: impl FnMut(Tag<'a>)) -> Option<()> {
""",
        ),
        (
            "    let mut result = Vec::new();\n"
            "    let mut cursor = 0;\n",
            "    let mut cursor = 0;\n",
        ),
        (
            "        result.push(Tag {\n",
            "        visit(Tag {\n",
        ),
        (
            "    Some(result)\n",
            "    Some(())\n",
        ),
        (
            "    let mut scopes = Scopes::default();\n"
            "    for tag in tags(xml)? {\n",
            "    let mut scopes = Scopes::default();\n"
            "    each_tag(xml, |tag| {\n",
        ),
        (
            "            scopes.leave();\n"
            "            continue;\n",
            "            scopes.leave();\n"
            "            return;\n",
        ),
        (
            r"""        }
    }
    Some(())
""",
            "        }\n"
            "    })\n",
        ),
    ],
    "docx_parse/src/s9.rs": [
        (
            ") -> Result<(Option<PreviewWithConnectors>, usize), ParseError> {\n"
            "    budget.preview_connectors = capture_connectors.then(Default::default);\n",
            r""") -> Result<(Option<PreviewWithConnectors>, usize), ParseError> {
    budget.counts_memory = true;
    budget.preview_connectors = capture_connectors.then(Default::default);
""",
        ),
    ],
    "docx_parse/src/table.rs": [
        (
            "    pub formatting: Option<TableCellFormatting>,\n",
            "    pub formatting: Option<Box<TableCellFormatting>>,\n",
        ),
        (
            '    formatting.borders = parse_document_table_borders(element.child("w", "tblBorders"));\n',
            "    formatting.borders =\n"
            '        parse_document_table_borders(element.child("w", "tblBorders")).map(Box::new);\n',
        ),
        (
            '    formatting.borders = parse_document_table_borders(element.child("w", "tcBorders"));\n',
            "    formatting.borders =\n"
            '        parse_document_table_borders(element.child("w", "tcBorders")).map(Box::new);\n',
        ),
        (
            "            .get_or_insert_with(TableCellFormatting::default);\n",
            "            .get_or_insert_with(Default::default);\n",
        ),
    ],
    "docx_parse/src/xml.rs": [
        (
            "    pub(crate) connector_story: Option<(String, Option<String>)>,\n",
            r"""    pub(crate) connector_story: Option<(String, Option<String>)>,
    /// Whether the parts read are those of the document that is drawn, which
    /// are charged; others are read again for one detail.
    pub(crate) counts_memory: bool,
""",
        ),
        (
            "            connector_story: None,\n",
            "            connector_story: None,\n"
            "            counts_memory: false,\n",
        ),
        (
            ") -> Result<XmlDocument, ParseError> {\n"
            "    parse_xml_strict(repaired(xml).as_ref(), part, budget)\n",
            r""") -> Result<XmlDocument, ParseError> {
    if budget.counts_memory {
        return exav_render_ooxml::shim::guard::part(|| parse_xml_strict(repaired(xml).as_ref(), part, budget));
    }
    parse_xml_strict(repaired(xml).as_ref(), part, budget)
""",
        ),
        (
            "    reader.config_mut().check_end_names = true;\n",
            r"""    reader.config_mut().check_end_names = true;
    if budget.counts_memory {
        reader.set_prices(crate::docx_cost::PRICES);
    }
""",
        ),
    ],
    "docx_layout/src/display_list.rs": [
        (
            "    Image(ImageRunIn),\n",
            "    Image(Box<ImageRunIn>),\n",
        ),
        (
            "    font_slots: Option<crate::docx_layout::types::RunFontSlots>,\n",
            "    font_slots: Option<Box<crate::docx_layout::types::RunFontSlots>>,\n",
        ),
        (
            r"""    format_change: Option<Revision>,
    #[serde(default)]
    hyperlink: Option<HyperlinkIn>,
    #[serde(default)]
    inline_sdt_widget: Option<InlineSdtWidgetAttrs>,
""",
            r"""    format_change: Option<Box<Revision>>,
    #[serde(default)]
    hyperlink: Option<Box<HyperlinkIn>>,
    #[serde(default)]
    inline_sdt_widget: Option<Box<InlineSdtWidgetAttrs>>,
""",
        ),
        (
            r"""    #[serde(default)]
    pm_end: Option<i64>,
    #[serde(flatten)]
    fmt: RunFormattingIn,
}

#[derive(Deserialize, Clone)]
""",
            r"""    #[serde(default)]
    pm_end: Option<i64>,
    #[serde(flatten)]
    fmt: Box<RunFormattingIn>,
}

#[derive(Deserialize, Clone)]
""",
        ),
        (
            r"""    leader_glyphs: Option<LeaderGlyphIn>,
    #[serde(flatten)]
    fmt: RunFormattingIn,
}
""",
            r"""    leader_glyphs: Option<LeaderGlyphIn>,
    #[serde(flatten)]
    fmt: Box<RunFormattingIn>,
}
""",
        ),
        (
            "    fmt: RunFormattingIn,\n",
            "    fmt: Box<RunFormattingIn>,\n",
        ),
        (
            "    bidi_slices: Vec<TypesetBidiSliceIn>,\n",
            "    bidi_slices: String,\n",
        ),
        (
            r"""        if !exav_render_ooxml::shim::guard::memory((copied * (size_of::<Primitive>() + 512)) as u64) {
            break;
        }
""",
            "        let more = exav_render_ooxml::shim::guard::memory((copied * (size_of::<Primitive>() + 512)) as u64);\n",
        ),
        (
            r"""            hf_parts: None,
        });
    }
""",
            r"""            hf_parts: None,
        });
        // This page keeps what it has, the next ones are bare.
        if !more {
            break;
        }
    }
""",
        ),
        (
            r"""        for (index, slice) in line.bidi_slices.iter().enumerate() {
            slices.push((
                slice.run_index?,
                slice.start_char?,
                slice.end_char?,
                slice.advance?,
                slice.bidi_level.unwrap_or(default_level),
                slice.visual_order.unwrap_or(index as u64),
                slice.logical_order,
""",
            r"""        for slice in crate::docx_slices::unpack(&line.bidi_slices) {
            slices.push((
                slice.run as usize,
                slice.start as usize,
                slice.end as usize,
                slice.advance,
                slice.level,
                u64::from(slice.visual),
                Some(u64::from(slice.logical)),
""",
        ),
        (
            "                            .or_else(|| run.fmt.format_change.clone())\n"
            "                            .map(Box::new);\n",
            "                            .map(Box::new)\n"
            "                            .or_else(|| run.fmt.format_change.clone());\n",
        ),
        (
            ") {\n"
            "    let word_revisions = ctx.mark_styles.is_word();\n",
            r""") {
    if !exav_render_ooxml::shim::guard::memory((size_of::<Primitive>() + 512) as u64) {
        return;
    }
    let word_revisions = ctx.mark_styles.is_word();
""",
        ),
        (
            r"""    attrs.revision = revision.or_else(|| fmt.format_change.clone()).map(Box::new);
    attrs.href = hyperlink_href(fmt);
    attrs.inline_sdt_widget = fmt.inline_sdt_widget.clone().map(Box::new);
""",
            r"""    attrs.revision = revision.map(Box::new).or_else(|| fmt.format_change.clone());
    attrs.href = hyperlink_href(fmt);
    attrs.inline_sdt_widget = fmt.inline_sdt_widget.clone();
""",
        ),
        (
            "        cue_attrs.revision = Some(Box::new(change.clone()));\n",
            "        cue_attrs.revision = Some(change.clone());\n",
        ),
    ],
    "docx_layout/src/footnotes.rs": [
        (
            "                ..Default::default()\n"
            "            },\n",
            r"""                ..Default::default()
            }
            .into(),
""",
        ),
    ],
    "docx_layout/src/leading_inline_box.rs": [
        (
            r"""            slices.retain_mut(|slice| {
                slice.run_index = slice.run_index.and_then(|index| index.checked_sub(1));
                slice.run_index.is_some()
            });
""",
            r"""            *slices = crate::docx_slices::pack(crate::docx_slices::unpack(slices).filter_map(
                |mut slice| {
                    slice.run = slice.run.checked_sub(1)?;
                    Some(slice)
                },
            ));
""",
        ),
    ],
    "docx_layout/src/line_fit.rs": [
        (
            "        } = attrs\n",
            "        } = &**attrs\n",
        ),
        (
            "        } = fmt\n",
            "        } = &**fmt\n",
        ),
    ],
    "docx_layout/src/measure_blocks.rs": [
        (
            "                    fmt: crate::docx_layout::types::RunFormatting::default(),\n",
            "                    fmt: Default::default(),\n",
        ),
        (
            r"""                    + row
                        .bidi_slices
                        .as_ref()
                        .map_or(0, |v| v.capacity() * size_of::<TypesetBidiSlice>())
""",
            "                    + row.bidi_slices.as_ref().map_or(0, String::capacity)\n",
        ),
    ],
    "docx_layout/src/paragraph_spacing.rs": [
        (
            r"""    }
    let Some(spacing) = paragraph
        .attrs
        .as_mut()
        .and_then(|attrs| attrs.spacing.as_mut())
    else {
        return;
""",
            r"""    }
    let Some(spacing) = paragraph
        .attrs
        .as_mut()
        .filter(|attrs| {
            attrs
                .spacing
                .as_ref()
                .is_some_and(|spacing| spacing.before_lines.is_some() || spacing.after_lines.is_some())
        })
        .and_then(|attrs| attrs.spacing.as_mut())
    else {
        return;
""",
        ),
        (
            r"""        attrs.doc_grid_pitch_px = pitch_px;
    } else if pitch_px.is_some() {
        paragraph.attrs = Some(crate::docx_layout::types::ParagraphAttrs {
            doc_grid_pitch_px: pitch_px,
            ..crate::docx_layout::types::ParagraphAttrs::default()
        });
""",
            r"""        // Attributes that do not change stay shared.
        if attrs.doc_grid_pitch_px != pitch_px {
            attrs.doc_grid_pitch_px = pitch_px;
        }
    } else if pitch_px.is_some() {
        paragraph.attrs = Some(
            crate::docx_layout::types::ParagraphAttrs {
                doc_grid_pitch_px: pitch_px,
                ..crate::docx_layout::types::ParagraphAttrs::default()
            }
            .into(),
        );
""",
        ),
    ],
    "docx_layout/src/place.rs": [
        (
            "use crate::docx_layout::resolve_lines::{ResolvedLine, ResolvedSegment, resolve_line_segments_in, utf16_len};\n",
            "use crate::docx_layout::resolve_lines::{utf16_len};\n",
        ),
        (
            "use crate::docx_layout::utf16_index::RunTexts;\n",
            "",
        ),
        (
            "        refresh_reused_fragment(retained, block, true);\n",
            "        refresh_reused_fragment(retained, block);\n",
        ),
        (
            "                refresh_reused_fragment(fragment, block, true);\n",
            "                refresh_reused_fragment(fragment, block);\n",
        ),
        (
            "                refresh_reused_fragment(fragment, block, false);\n",
            "                refresh_reused_fragment(fragment, block);\n",
        ),
        (
            "fn refresh_reused_fragment(fragment: &mut Fragment, measured: &MeasuredBlock, movable: bool) {\n",
            "fn refresh_reused_fragment(fragment: &mut Fragment, measured: &MeasuredBlock) {\n",
        ),
        (
            r"""            let moved = movable && move_resolved_lines(fragment, block, extent, range);
            (fragment.pm_start, fragment.pm_end) = range;
            if !moved {
                fragment.resolved_lines = Some(build_resolved_lines(
                    block,
                    extent,
                    fragment.from_line,
                    fragment.to_line,
                ));
            }
""",
            "            (fragment.pm_start, fragment.pm_end) = range;\n",
        ),
        (
            ("/// A document position whose sum with another stays exact.\n", r"""    true
}

"""),
            "",
        ),
        (
            r"""
/// Materializes resolved run segments for a fragment line range.
fn build_resolved_lines(
    block: &ParagraphBlock,
    measure: &ParagraphExtent,
    from_line: usize,
    to_line: usize,
) -> Vec<ResolvedLine> {
    let texts = RunTexts::new(block.runs.len());
    let mut resolved = Vec::new();
    for line_index in from_line..to_line {
        let Some(line) = measure.lines.get(line_index) else {
            continue;
        };
        resolved.push(ResolvedLine {
            segments: resolve_line_segments_in(&block.runs, line, &texts),
        });
    }
    resolved
}
""",
            "",
        ),
        (
            "            resolved_lines: Some(Vec::new()),\n",
            "",
        ),
        (
            r"""            resolved_lines: Some(build_resolved_lines(
                block,
                measure,
                current_line_index,
                current_line_index + fitting_lines,
            )),
""",
            "",
        ),
    ],
    "docx_layout/src/resolve_lines.rs": [
        (
            r"""
use crate::docx_layout::types::{Run, TextRun, TypesetRow};
use crate::docx_layout::utf16_index::RunTexts;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ResolvedSegment {
    pub run: Run,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolvedLine {
    pub segments: Vec<ResolvedSegment>,
}
""",
            "",
        ),
        (
            ("/// Slices a string by UTF-16 code-unit offsets.\n", r"""    segments
}

"""),
            "",
        ),
    ],
    "docx_layout/src/typed_measure.rs": [
        (
            r"""            slices
                .into_iter()
                .map(|slice| TypesetBidiSlice {
                    run_index: Some(u64::from(slice.run_index)),
                    start_char: Some(u64::from(slice.start_char)),
                    end_char: Some(u64::from(slice.end_char)),
                    advance: Some(normalize_output(slice.advance)),
                    bidi_level: Some(slice.bidi_level),
                    visual_order: Some(u64::from(slice.visual_order)),
                    logical_order: Some(u64::from(slice.logical_order)),
                })
                .collect()
""",
            r"""            crate::docx_slices::pack(slices.into_iter().map(|slice| crate::docx_slices::Slice {
                run: slice.run_index,
                start: slice.start_char,
                end: slice.end_char,
                advance: normalize_output(slice.advance),
                level: slice.bidi_level,
                visual: slice.visual_order,
                logical: slice.logical_order,
            }))
""",
        ),
    ],
    "docx_layout/src/types.rs": [
        (
            "\n"
            "use serde::{Deserialize, Serialize};\n",
            r"""
use exav_render_ooxml::shim::shared::Shared;
use serde::{Deserialize, Serialize};
""",
        ),
        (
            "    pub font_slots: Option<RunFontSlots>,\n",
            "    pub font_slots: Option<Shared<RunFontSlots>>,\n",
        ),
        (
            '    #[serde(skip_serializing_if = "Option::is_none")]\n'
            "    pub hyperlink: Option<HyperlinkInfo>,\n",
            '    #[serde(skip_serializing_if = "Option::is_none")]\n'
            "    pub hyperlink: Option<Box<HyperlinkInfo>>,\n",
        ),
        (
            r"""    #[serde(flatten)]
    pub fmt: RunFormatting,
    pub text: String,
""",
            r"""    #[serde(flatten)]
    pub fmt: Shared<RunFormatting>,
    pub text: String,
""",
        ),
        (
            r"""    #[serde(flatten)]
    pub fmt: RunFormatting,
    #[serde(skip_serializing_if = "Option::is_none")]
""",
            r"""    #[serde(flatten)]
    pub fmt: Shared<RunFormatting>,
    #[serde(skip_serializing_if = "Option::is_none")]
""",
        ),
        (
            "    pub hyperlink: Option<HyperlinkInfo>,\n",
            "    pub hyperlink: Option<Box<HyperlinkInfo>>,\n",
        ),
        (
            "    pub fmt: RunFormatting,\n",
            "    pub fmt: Shared<RunFormatting>,\n",
        ),
        (
            "    Image(ImageRun),\n",
            "    Image(Box<ImageRun>),\n",
        ),
        (
            "    pub attrs: Option<ParagraphAttrs>,\n",
            "    pub attrs: Option<Shared<ParagraphAttrs>>,\n",
        ),
        (
            r"""    Table(TableBlock),
    #[serde(rename = "image")]
    Image(ImageBlock),
    #[serde(rename = "shape")]
    Shape(ShapeBlock),
    #[serde(rename = "chart")]
    Chart(ChartBlock),
    #[serde(rename = "textBox")]
    TextBox(TextBoxBlock),
""",
            r"""    Table(Box<TableBlock>),
    #[serde(rename = "image")]
    Image(Box<ImageBlock>),
    #[serde(rename = "shape")]
    Shape(Box<ShapeBlock>),
    #[serde(rename = "chart")]
    Chart(Box<ChartBlock>),
    #[serde(rename = "textBox")]
    TextBox(Box<TextBoxBlock>),
""",
        ),
        (
            "    pub bidi_slices: Option<Vec<TypesetBidiSlice>>,\n",
            "    /// As [`crate::docx_slices`] packs them.\n"
            "    pub bidi_slices: Option<String>,\n",
        ),
        (
            "use crate::docx_layout::resolve_lines::ResolvedLine;\n"
            "\n",
            "",
        ),
        (
            '    #[serde(skip_serializing_if = "Option::is_none")]\n'
            "    pub resolved_lines: Option<Vec<ResolvedLine>>,\n",
            "",
        ),
    ],
    "docx_layout/src/utf16_index.rs": [
        (
            r"""    /// The byte offset of `unit` when it falls on a scalar boundary.
    pub(crate) fn exact_byte(&self, unit: usize) -> Option<usize> {
        let (at, byte) = self.floor(unit);
        (at == unit).then_some(byte)
    }

""",
            "",
        ),
    ],
    "docx_edit/src/seed.rs": [
        (
            "use crate::docx_edit::control_source::safety_key;\n",
            "",
        ),
        (
            "    /// Each source story's steps from its part's root element.\n"
            "    locators: HashMap<String, Vec<Step>>,\n",
            "",
        ),
        (
            r"""                if let Some(assoc) = raw_mark_assoc(xml) {
                    raw_marks.push(RawMark {
                        unit: start,
                        assoc,
                        xml: xml.to_owned(),
                    });
                } else {
""",
            "                // An empty one is kept for saving only.\n"
            "                if raw_mark_assoc(xml).is_none() {\n",
        ),
        (
            "    source_blocks: &[Value],\n",
            "    // Those that are owned are dropped as they are read.\n"
            "    source_blocks: Cow<'_, [Value]>,\n",
        ),
        (
            r"""    let empty_story;
    let source = !source_blocks.is_empty();
    let blocks = if source_blocks.is_empty() {
        empty_story = [json!({ "type": "paragraph", "content": [] })];
        &empty_story[..]
""",
            r"""    let source = !source_blocks.is_empty();
    let mut blocks = if source_blocks.is_empty() {
        vec![json!({ "type": "paragraph", "content": [] })].into()
""",
        ),
        (
            "    for (block_index, block) in blocks.iter().enumerate() {\n",
            "    for block_index in 0..blocks.len() {\n"
            "        let block = &blocks[block_index];\n",
        ),
        (
            r"""            let index = raws.len() - 1;
            if let Some(steps) = context.locators.get(&story_id) {
                let mut steps = steps.clone();
                steps.push(Step::Block(block_index));
                context.provenance.raw_sources.push(RawSource {
                    story: story_id.clone(),
                    index,
                    steps,
                    xml: xml.to_owned(),
                });
            }
""",
            "",
        ),
        (
            "                    .push((!source_blocks.is_empty()).then_some(block_index));\n",
            "                    .push(source.then_some(block_index));\n",
        ),
        (
            "                    &units,\n"
            "                    blocks,\n",
            "                    &units,\n"
            "                    &blocks,\n",
        ),
        (
            r"""                bind_field_result_blocks(
                    &mut units,
                    &story_id,
                    blocks,
                    block_index,
                    cursor,
""",
            r"""                bind_field_result_blocks(
                    &mut units,
                    &story_id,
                    &blocks,
                    block_index,
                    cursor,
""",
        ),
        (
            "                    blocks,\n",
            "                    &blocks,\n",
        ),
        (
            "                let sources = source_cells(block);\n",
            "",
        ),
        (
            ("                        let source_cell = sources\n", "                        }\n"),
            "",
        ),
        (
            "                            &cell.content,\n",
            "                            cell.content.into(),\n",
        ),
        (
            r"""                if let Some(steps) = context.locators.get(&story_id) {
                    let mut steps = steps.clone();
                    steps.extend([Step::Block(block_index), Step::Content]);
                    context.locators.insert(child_story.clone(), steps);
                }
""",
            "",
        ),
        (
            '                    array(field(Some(block), "content")),\n',
            '                    array(field(Some(block), "content")).into(),\n',
        ),
        (
            r"""                last_kind = Some("blockSdt");
            }
        }
""",
            r"""                last_kind = Some("blockSdt");
            }
        }
        if let Cow::Owned(blocks) = &mut blocks {
            blocks[block_index] = Value::Null;
        }
""",
        ),
        (
            "    let (mut context, roots) = lower_package(package, source_json, depth);\n"
            "    let shape_styles = crate::docx_edit::shape_styles::for_package(package, &context.styles);\n",
            r"""    let text_boxes = crate::docx_edit::shape_styles::has_text_box_content(package, false);
    let body = parsed
        .pointer_mut("/package/document/content")
        .and_then(Value::as_array_mut)
        .map(std::mem::take)
        .unwrap_or_default();
    let package = &parsed["package"];
    let (mut context, roots) = lower_package(package, body, source_json, depth);
    let shape_styles = text_boxes.then(|| context.styles.for_shape_styles());
""",
        ),
        (
            r"""        let comment_raw = comment_raw_sources(&context.styles, &read, depth);
        let represented = represented_controls(&context.plans, &read);
        read.resolve_sources(parts, comment_raw, &represented);
""",
            "        // Where content controls are in the parts is for editing them.\n"
            "        read.resolve_relationships(parts);\n",
        ),
        (
            r"""    if let Some(source) = document.source_metadata()
        && !source.read().ambiguous_safety.is_empty()
    {
        let txn = document.yrs_doc().transact();
        if let Ok(inventory) = crate::docx_edit::content_controls::Inventory::build(document, &txn) {
            let _ = source
                .read()
                .embed_safety
                .set(inventory.occurrence_safety(source.read()));
        }
    }
""",
            "",
        ),
        (
            r"""}

/// Where the raw XML blocks of every source comment body sit in the comments part, as lowering
/// the body into a story of its own records them.
fn comment_raw_sources(styles: &StyleResolver, read: &ReadSource, depth: usize) -> Vec<RawSource> {
    let mut context = scratch_context(styles.clone(), depth);
    for comment in &read.comments {
        let story = format!("comment:{}", comment.id);
        context
            .locators
            .insert(story.clone(), vec![Step::Comment(comment.id.clone())]);
        visit_story(&mut context, story, &comment.body, scratch_options());
    }
    context.provenance.raw_sources
""",
            "",
        ),
        (
            "        locators: HashMap::new(),\n",
            "",
        ),
        (
            (r"""}

/// How many controls with each captured `w:sdtPr` seeding represents in each source part:
""", "    represented\n"),
            "",
        ),
        (
            "        visit_story(&mut context, story.clone(), blocks, scratch_options());\n",
            "        visit_story(&mut context, story.clone(), (*blocks).into(), scratch_options());\n",
        ),
        (
            "    package: &Value,\n",
            "    package: &Value,\n"
            "    body: Vec<Value>,\n",
        ),
        (
            '        locators: HashMap::from([("body".to_owned(), vec![Step::Body])]),\n',
            "",
        ),
        (
            '        array(field(field(Some(package), "document"), "content")),\n',
            "        body.into(),\n",
        ),
        (
            "            context.locators.insert(story_id.clone(), Vec::new());\n",
            "",
        ),
        (
            '                array(field(Some(part), "content")),\n',
            '                array(field(Some(part), "content")).into(),\n',
        ),
        (
            r"""    for (key, prefix, element, kind) in [
        ("footnotes", "fn", "footnote", SourceStoryKind::Footnote),
        ("endnotes", "en", "endnote", SourceStoryKind::Endnote),
""",
            r"""    for (key, prefix, kind) in [
        ("footnotes", "fn", SourceStoryKind::Footnote),
        ("endnotes", "en", SourceStoryKind::Endnote),
""",
        ),
        (
            r"""            context
                .locators
                .insert(story_id.clone(), vec![Step::Note(element, js_string(id))]);
""",
            "",
        ),
        (
            '                array(field(Some(note), "content")),\n',
            '                array(field(Some(note), "content")).into(),\n',
        ),
    ],
    "docx_edit/src/shape_styles.rs": [
        (
            "fn has_text_box_content(value: &Value, legacy: bool) -> bool {\n",
            "pub(crate) fn has_text_box_content(value: &Value, legacy: bool) -> bool {\n",
        ),
        (
            r"""pub(crate) fn for_package(package: &Value, styles: &StyleResolver) -> Option<StyleResolver> {
    has_text_box_content(package, false).then(|| styles.for_shape_styles())
}

""",
            "",
        ),
    ],
    "docx_edit/src/projection/paragraph.rs": [
        (
            "        formatting,\n",
            "        formatting: formatting.map(Box::new),\n",
        ),
    ],
    "docx_edit/src/projection/runs.rs": [
        (
            "        formatting,\n",
            "        formatting: formatting.map(Box::new),\n",
        ),
        (
            "                runs.push((text, run.formatting.as_ref()));\n",
            "                runs.push((text, run.formatting.as_deref()));\n",
        ),
        (
            "            formatting: (formatting != TextFormatting::default()).then_some(formatting),\n",
            "            formatting: (formatting != TextFormatting::default()).then(|| Box::new(formatting)),\n",
        ),
    ],
    "docx_edit/src/structured/source.rs": [
        (
            "    fn resolve_relationships(&mut self, parts: &SourceParts) {\n",
            "    pub(crate) fn resolve_relationships(&mut self, parts: &SourceParts) {\n",
        ),
    ],
    "docx_edit/src/bridge/local.rs": [
        (
            "    if let Some(attrs) = &mut paragraph.attrs {\n",
            r"""    if let Some(attrs) = &mut paragraph.attrs
        && !attrs.horizontal_rules.is_empty()
    {
""",
        ),
    ],
    "docx_edit/src/bridge/mod.rs": [
        (
            "                        blocks.push(LayoutBlock::Table(lowered));\n",
            "                        blocks.push(LayoutBlock::Table(Box::new(lowered)));\n",
        ),
        (
            "                        revealed.push(LayoutBlock::Table(lowered));\n",
            "                        revealed.push(LayoutBlock::Table(Box::new(lowered)));\n",
        ),
        (
            r"""                        pm_offset,
                        story_index,
                        anchored: shapes::anchored_shape(&block),
                        block: LayoutBlock::Shape(block),
                        hidden: mark_bool(attributes, "hidden") == Some(true),
                        revision_hidden: env.revision_hidden(attributes),
""",
            r"""                        pm_offset,
                        story_index,
                        anchored: shapes::anchored_shape(&block),
                        block: LayoutBlock::Shape(Box::new(block)),
                        hidden: mark_bool(attributes, "hidden") == Some(true),
                        revision_hidden: env.revision_hidden(attributes),
""",
        ),
        (
            "                        block: LayoutBlock::Shape(block),\n",
            "                        block: LayoutBlock::Shape(Box::new(block)),\n",
        ),
        (
            "                    block: LayoutBlock::Chart(block),\n",
            "                    block: LayoutBlock::Chart(Box::new(block)),\n",
        ),
        (
            r"""                        attrs.snap_to_grid = Some(false);
                    }
                }
""",
            r"""                        attrs.snap_to_grid = Some(false);
                    }
                    attrs.share_with(&mut map.last_attrs_in_cell);
                }
""",
        ),
        (
            "    formatting: &mut RunFormatting,\n",
            "    formatting: &mut exav_render_ooxml::shim::shared::Shared<RunFormatting>,\n",
        ),
        (
            ") {\n"
            "    let background = formatting\n",
            r""") {
    if formatting.color.is_some() {
        return;
    }
    let background = formatting
""",
        ),
        (
            r"""        formatting.color.get_or_insert_with(|| {
            if automatic_text_needs_white(background) {
                "#FFFFFF".to_owned()
            } else {
                "#000000".to_owned()
            }
        });
""",
            r"""        let color = if automatic_text_needs_white(background) {
            "#FFFFFF".to_owned()
        } else {
            "#000000".to_owned()
        };
        formatting.color = Some(color);
""",
        ),
        (
            "            (width, height, None, None, None, None, Some(Box::new(chart)))\n",
            "            (width, height, None, None, None, None, Some(chart))\n",
        ),
        (
            "                Some(Box::new(shape)),\n",
            "                Some(shape),\n",
        ),
        (
            r"""    let mut runs: Vec<Run> = raw_runs
        .into_iter()
        .map(|raw| raw_run_to_layout(raw, paragraph_pm_start))
        .collect();
""",
            r"""    // Not collected: that would keep the allocation of the raw runs.
    let mut runs: Vec<Run> = Vec::with_capacity(raw_runs.len());
    runs.extend(
        raw_runs
            .into_iter()
            .map(|raw| raw_run_to_layout(raw, paragraph_pm_start)),
    );
""",
        ),
        (
            "        attrs: Some(attrs),\n",
            "        attrs: Some(attrs.into()),\n",
        ),
        (
            "    resolve_paragraph_auto_text_color(&mut paragraph, None, None);\n",
            "    resolve_paragraph_auto_text_color(&mut paragraph, None, None);\n"
            "    map.share_with_last(&mut paragraph);\n",
        ),
        (
            "    let mut repointed = formatting.font_slots.clone().unwrap_or_default();\n",
            "    let mut repointed = formatting.font_slots.as_deref().cloned().unwrap_or_default();\n",
        ),
        (
            "    formatting.font_slots = Some(repointed);\n",
            "    formatting.font_slots = Some(repointed.into());\n",
        ),
        (
            "        RawRunKind::HorizontalRule(_) => Run::Text(TextRun {\n"
            "            fmt: raw.formatting,\n",
            "        RawRunKind::HorizontalRule(_) => Run::Text(TextRun {\n"
            "            fmt: raw.formatting.into(),\n",
        ),
        (
            "        RawRunKind::Math { fallback, .. } => Run::Text(TextRun {\n"
            "            fmt: raw.formatting,\n",
            "        RawRunKind::Math { fallback, .. } => Run::Text(TextRun {\n"
            "            fmt: raw.formatting.into(),\n",
        ),
        (
            "                fmt,\n",
            "                fmt: fmt.into(),\n",
        ),
        (
            "        RawRunKind::Tab => Run::Tab(TabRun {\n"
            "            fmt: raw.formatting,\n",
            "        RawRunKind::Tab => Run::Tab(TabRun {\n"
            "            fmt: raw.formatting.into(),\n",
        ),
        (
            "            Run::Image(image)\n",
            "            Run::Image(Box::new(image))\n",
        ),
        (
            "            fmt: raw.formatting,\n",
            "            fmt: raw.formatting.into(),\n",
        ),
        (
            '    result.hyperlink = attribute(attributes, "hyperlink").and_then(lower_hyperlink);\n',
            r"""    result.hyperlink = attribute(attributes, "hyperlink")
        .and_then(lower_hyperlink)
        .map(Box::new);
""",
        ),
        (
            r"""            result.font_slots = Some(RunFontSlots {
                ascii: Some(family.clone()),
                h_ansi: Some(family),
                ..RunFontSlots::default()
            });
""",
            r"""            result.font_slots = Some(
                RunFontSlots {
                    ascii: Some(family.clone()),
                    h_ansi: Some(family),
                    ..RunFontSlots::default()
                }
                .into(),
            );
""",
        ),
        (
            "            result.font_slots = Some(slots);\n",
            "            result.font_slots = Some(slots.into());\n",
        ),
        (
            "        result.font_slots = Some(slots);\n",
            "        result.font_slots = Some(slots.into());\n",
        ),
    ],
    "docx_edit/src/bridge/preview.rs": [
        (
            "use std::rc::Rc;\n",
            r"""use std::rc::Rc;

use exav_render_ooxml::shim::shared::Shared;
""",
        ),
        (
            "    paragraph_base: u32,\n",
            r"""    paragraph_base: u32,
    /// The attributes of the last paragraph, and the formats of its first runs.
    last_attrs: Option<Shared<ParagraphAttrs>>,
    pub(super) last_attrs_in_cell: Option<Shared<ParagraphAttrs>>,
    last_formats: [Option<Shared<RunFormatting>>; 8],
""",
        ),
        (
            "impl LoweringOutput {\n",
            r"""impl LoweringOutput {
    /// Most paragraphs and their runs are like those before them.
    pub(super) fn share_with_last(&mut self, paragraph: &mut ParagraphBlock) {
        if let Some(attrs) = &mut paragraph.attrs {
            attrs.share_with(&mut self.last_attrs);
        }
        for (run, last) in paragraph.runs.iter_mut().zip(&mut self.last_formats) {
            match run {
                Run::Text(run) => run.fmt.share_with(last),
                Run::Tab(run) => run.fmt.share_with(last),
                Run::Field(run) => run.fmt.share_with(last),
                _ => {}
            }
        }
    }

""",
        ),
    ],
    "docx_edit/src/bridge/shapes.rs": [
        (
            "        attrs: Some(attrs),\n",
            "        attrs: Some(attrs.into()),\n",
        ),
        (
            "    Run::Field(FieldRun {\n"
            "        fmt,\n",
            "    Run::Field(FieldRun {\n"
            "        fmt: fmt.into(),\n",
        ),
        (
            "                        fmt,\n",
            "                        fmt: fmt.into(),\n",
        ),
        (
            "                fmt: formatting.clone(),\n",
            "                fmt: formatting.clone().into(),\n",
        ),
        (
            "                Some(Run::Image(super::lower_image_values(\n",
            "                Some(Run::Image(Box::new(super::lower_image_values(\n",
        ),
        (
            "                )))\n",
            "                ))))\n",
        ),
        (
            "                Some(Run::Image(image))\n",
            "                Some(Run::Image(Box::new(image)))\n",
        ),
    ],
}
