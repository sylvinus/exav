"""Safety changes to BetterOffice's Word engine, applied by office-import.py.

PAIRS has the form of SUBSTITUTE there: (module, file) to (old, new) texts,
applied in order. Each old text occurs once.
"""

GUARD = "exav_render_ooxml::shim::guard"
LEFT_OUT = f"{GUARD}::left_out({GUARD}::Reason::LeftOut);"

PAIRS = {
    ("docx", "render_layout.rs"): [
        # A document over a limit is refused, not saved and parsed again without it.
        (
            """        let bytes = self.save()?;
        let (parsed, parts, depth) = crate::docx_parse::s9::parse_docx_s9_wire_parts_with_depth(
            &bytes,
            crate::docx_parse::S9ParseOptions {
                detect_variables: false,
                source_ordinals: true,
                ..Default::default()
            },
            &ParseLimits::default(),
        )?;
        crate::docx_parse::nesting::with_nesting_stack(depth, || {
            let package = serde_json::to_value(&parsed.document.package).map_err(json_error)?;
            let engine = crate::docx_edit::EngineSession::new(1);
            crate::docx_edit::seed_from_parsed_docx(engine.doc(), parsed, parts, &bytes, depth)
                .map_err(render_error)?;
            let (display_list, aliases, report) =
                self.seeded_display_list(&engine, &package, policy, |request, chains| {
                    let output = engine
                        .layout_document_with_regions_json(request)
                        .map_err(render_error)?;
                    let mut output: Value = crate::docx_parse::json::reparse_scanned_model(&output, depth)
                        .map_err(|error| match error {
                            crate::docx_parse::ParseError::Canonical(message) => Error::Render(message),
                            error => error.into(),
                        })?;
                    output["fontChains"] = json!(chains);
                    crate::docx_layout::build_display_list_from_layout(output).map_err(Error::Render)
                })?;
            consume(&display_list, aliases, report)
        })
""",
            """        let _ = (policy, consume);
        Err(Error::Render(
            "the document cannot be drawn from its model".to_owned(),
        ))
""",
        ),
        (
            "use crate::docx::requirements::{engine_requirements, json_error, layout_package, render_error};\n"
            "use crate::docx::{Document, Error, ParseLimits, Result};",
            "use crate::docx::requirements::{engine_requirements, layout_package, render_error};\n"
            "use crate::docx::{Document, Error, Result};",
        ),
        # Blocks that cannot be drawn leave the rest drawn and the result partial.
        (
            "            Ok(engine.retained_pages_display_list(chains, build).ok())\n",
            f"""            Ok(engine
                .retained_pages_display_list(chains, build)
                .ok()
                .map(|(display_list, unreadable)| {{
                    if !unreadable.is_empty() {{
                        {LEFT_OUT}
                    }}
                    (display_list, Vec::new())
                }}))
""",
        ),
    ],
    # Pictures stay in the package and are named by token: a copy as text for
    # each use would multiply them.
    ("docx", "document.rs"): [
        (
            """        let (parsed, original_parts, nesting_depth) =
            crate::docx_parse::s9::parse_docx_s9_wire_parts_with_depth(
                bytes,
                S9ParseOptions {
                    source_ordinals: true,
                    ..S9ParseOptions::default()
                },
                limits,
            )?;
        Self::from_parsed(parsed, original_parts, nesting_depth, bytes, limits)
""",
            """        let (parsed, original_parts, media, nesting_depth) =
            crate::docx_parse::s9::parse_docx_s9_wire_with_media_and_depth(
                exav_render_ooxml::ooxml_opc::PackageBytes::from(bytes),
                S9ParseOptions {
                    source_ordinals: true,
                    ..S9ParseOptions::default()
                },
                limits,
            )?;
        let mut document = Self::from_parsed(parsed, original_parts, nesting_depth, bytes, limits)?;
        document.media = Some(media);
        Ok(document)
""",
        ),
        (
            "    pub(crate) parse_limits: ParseLimits,\n    default_limits: bool,\n",
            "    pub(crate) parse_limits: ParseLimits,\n    default_limits: bool,\n"
            "    pub(crate) media: Option<crate::docx_parse::media::MediaTable>,\n",
        ),
        (
            "                default_limits: *limits == ParseLimits::default(),\n",
            "                default_limits: *limits == ParseLimits::default(),\n"
            "                media: None,\n",
        ),
    ],
    ("docx", "render.rs"): [
        (
            "        let resources = RenderResources::new(store, &chains, &self.images.entries);\n",
            "        let mut resources = RenderResources::new(store, &chains, &self.images.entries);\n"
            "        resources.media = self.media.as_ref();\n",
        ),
    ],
    ("docx_parse", "media.rs"): [
        (
            "    /// The package path of the `index`th part.",
            """    /// The size of what [`MediaTable::bytes`] gives, without reading it.
    pub fn byte_len(&self, index: usize) -> Option<u64> {
        let part = self.parts.get(index)?;
        Some(match &part.display {
            Some(display) => display.len() as u64,
            None => part.size,
        })
    }

    /// The package path of the `index`th part.""",
        ),
        # One damaged picture does not refuse the document.
        (
            "                Err(error) => return Err(error),\n            };\n            let metafile = ",
            """                Err(_) => {
                    exav_render_ooxml::shim::guard::left_out(exav_render_ooxml::shim::guard::Reason::LeftOut);
                    continue;
                }
            };
            let metafile = """,
        ),
    ],
    ("docx_parse", "s9.rs"): [
        # A watermark keeps its token too.
        (
            """    if let Some(table) = media_table {
        resolve_host_media(&mut document.package, table)?;
    }

""",
            "",
        ),
    ],
    ("docx_edit", "bridge/group_pictures.rs"): [
        (
            """            if !media_tokens && let Some(table) = &sources.media {
                resolve_data_urls(&mut projected["children"], table);
            }
""",
            "            let _ = media_tokens;\n",
        ),
    ],
    ("docx_raster", "lib.rs"): [
        (
            "    pub font_chains: &'a FontChains,\n    pub images: &'a ImageMap,\n}\n",
            "    pub font_chains: &'a FontChains,\n    pub images: &'a ImageMap,\n"
            "    /// The pictures `media:{n}` names stand for.\n"
            "    pub media: Option<&'a crate::docx_parse::media::MediaTable>,\n}\n",
        ),
        (
            "            font_chains,\n            images,\n        }\n",
            "            font_chains,\n            images,\n            media: None,\n        }\n",
        ),
        (
            "    Data(&'k str),\n    Registered(&'b [u8]),\n",
            "    Data(&'k str),\n    Registered(&'b [u8]),\n"
            "    Media(&'b crate::docx_parse::media::MediaTable, usize),\n",
        ),
        (
            "        return Some(ImageSource::Data(payload));\n    }\n",
            """        return Some(ImageSource::Data(payload));
    }
    if let Some(table) = resources.media
        && let Some(index) = crate::docx_parse::media::media_token_index(rel_id)
    {
        return Some(ImageSource::Media(table, index));
    }
""",
        ),
        # One picture is decoded once, whatever shows it.
        (
            "                hasher.write_u8(1);\n                hasher.write(bytes);\n            }\n",
            """                hasher.write_u8(1);
                hasher.write(bytes);
            }
            ImageSource::Media(_, index) => {
                hasher.write_u8(2);
                hasher.write_usize(*index);
            }
""",
        ),
        (
            "            ImageSource::Registered(bytes) => self.decode(bytes, &mut charge),\n",
            """            ImageSource::Registered(bytes) => self.decode(bytes, &mut charge),
            ImageSource::Media(table, index) => {
                let declared = table.byte_len(index).unwrap_or(0);
                if declared > MAX_DATA_URL_BYTES {
                    self.limit(
                        PictureReason::TooLarge,
                        MAX_DATA_URL_BYTES,
                        declared,
                        "bytes",
                    )
                } else if self.bytes + declared > MAX_PAGE_IMAGE_BYTES {
                    self.limit(
                        PictureReason::Budget,
                        MAX_PAGE_IMAGE_BYTES,
                        self.bytes + declared,
                        "bytes",
                    )
                } else {
                    self.bytes += declared;
                    charge.bytes_pre = declared;
                    match table.bytes(index) {
                        Ok(bytes) => self.decode(&bytes, &mut charge),
                        Err(_) => Decode::Refused(PictureReason::DecodeFailed),
                    }
                }
            }
""",
        ),
        # What cannot be painted never loses the rest of the page, and the area
        # painted is counted.
        (
            """    fn paint_primitive(
        &mut self,
        pixmap: &mut Pixmap,
        primitive: &'k Primitive,
        resources: &RenderResources<'_>,
        scope: ImageScope<'k>,
    ) -> Result<(), String> {
""",
            f"""    fn paint_primitive(
        &mut self,
        pixmap: &mut Pixmap,
        primitive: &'k Primitive,
        resources: &RenderResources<'_>,
        scope: ImageScope<'k>,
    ) -> Result<(), String> {{
        let page = f64::from(pixmap.width()) * f64::from(pixmap.height());
        let scale = f64::from(self.scale) * f64::from(self.scale);
        let area = |w: f64, h: f64| ((w * h).abs() * scale).min(page);
        // Quarters of a pixel's price: a picture is sampled, a rectangle filled.
        let painted = match primitive {{
            Primitive::Image(image) => 4.0 * area(image.w.as_f64().unwrap_or(0.0), image.h.as_f64().unwrap_or(0.0)),
            Primitive::Shape(shape) => 2.0 * area(shape.w.as_f64().unwrap_or(0.0), shape.h.as_f64().unwrap_or(0.0)),
            Primitive::Rect(rect) => area(rect.w.as_f64().unwrap_or(0.0), rect.h.as_f64().unwrap_or(0.0)),
            _ => 0.0,
        }};
        let clipped = clip_rect(primitive_attrs(primitive))
            .ok()
            .flatten()
            .map_or(0.0, |clip| area(f64::from(clip.w), f64::from(clip.h)));
        if !{GUARD}::work(16 + ((painted + clipped) / 4.0) as u64) {{
            return Ok(());
        }}
        if self.paint_one(pixmap, primitive, resources, scope).is_err() {{
            {LEFT_OUT}
        }}
        Ok(())
    }}

    fn paint_one(
        &mut self,
        pixmap: &mut Pixmap,
        primitive: &'k Primitive,
        resources: &RenderResources<'_>,
        scope: ImageScope<'k>,
    ) -> Result<(), String> {{
""",
        ),
    ],
    ("docx_parse", "nesting/scan.rs"): [
        # One more attribute than the parser accepts, which then refuses the part.
        (
            "start.attributes().with_checks(false) {",
            "start.attributes().with_checks(false).take(1_025) {",
        ),
        # Deeper than the parser accepts: nothing more to learn.
        (
            "                } else {\n                    frames.push(frame);\n                }\n",
            "                } else if frames.len() > MAX_XML_DEPTH {\n"
            "                    break 'scan;\n"
            "                } else {\n                    frames.push(frame);\n                }\n",
        ),
    ],
    ("docx_parse", "xml.rs"): [
        # An element of the tree takes many times its size in the file.
        (
            "            max_xml_bytes: 128 * 1024 * 1024,\n            max_xml_events: 4_000_000,\n",
            "            max_xml_bytes: 64 * 1024 * 1024,\n            max_xml_events: 2_000_000,\n",
        ),
        # An entity name is short: the search for its end stops.
        (
            "let Some(end) = input.iter().position(|byte| *byte == b';') else {",
            "let Some(end) = input.iter().take(64).position(|byte| *byte == b';') else {",
        ),
        # Names and settings of styles and lists are copied for each paragraph.
        (
            """            .map_err(|error| malformed(reader, part, error))?
            .into_owned();
        attribute_bytes = attribute_bytes
""",
            """            .map_err(|error| malformed(reader, part, error))?
            .into_owned();
        let value = if value.len() > 64 && is_short_value(&name, &key) {
            exav_render_ooxml::shim::guard::up_to(
                exav_render_ooxml::shim::guard::limits().word_name_chars,
                value.chars(),
            )
            .collect()
        } else {
            value
        };
        attribute_bytes = attribute_bytes
""",
        ),
        (
            "fn decode_element(\n",
            """/// Whether an attribute holds a name or a setting: one with its element's own
/// prefix that is not known to hold longer text, or a theme's font name.
fn is_short_value(element: &str, key: &str) -> bool {
    let (prefix, element) = element.split_once(':').unwrap_or(("", element));
    let (key_prefix, key) = key.split_once(':').unwrap_or(("", key));
    key == "typeface"
        || (!prefix.is_empty()
            && prefix == key_prefix
            && key != "instr"
            && !matches!(
                element,
                "docVar" | "default" | "dataBinding" | "hyperlink" | "listItem"
            ))
}

fn decode_element(
""",
        ),
        (
            "    group_text_box_bytes: usize,\n    group_text_box_depth: usize,\n    paragraph_runs",
            "    /// Sizes read from pictures, by media index.\n"
            "    pub(crate) picture_sizes: std::collections::HashMap<usize, Option<(f64, f64)>>,\n"
            "    group_text_box_bytes: usize,\n    group_text_box_depth: usize,\n    paragraph_runs",
        ),
        (
            "            media_error: None,\n",
            "            media_error: None,\n            picture_sizes: Default::default(),\n",
        ),
    ],
    # One record of a change of each kind is allowed, and each copies the formatting.
    ("docx_parse", "table.rs"): [
        (
            '.children_named("w", "tblPrChange")\n',
            '.children_named("w", "tblPrChange")\n        .take(1)\n',
        ),
        (
            '.children_named("w", "trPrChange")\n',
            '.children_named("w", "trPrChange")\n        .take(1)\n',
        ),
        (
            '.children_named("w", "tcPrChange")\n',
            '.children_named("w", "tcPrChange")\n        .take(1)\n',
        ),
        # The grid is indexed by this number.
        (
            '    formatting.grid_span = child_number(element, "gridSpan", "val").filter(|value| *value > 1.0);\n',
            '    formatting.grid_span = child_number(element, "gridSpan", "val")\n'
            "        .filter(|value| *value > 1.0)\n"
            "        .map(|value| value.min(16_384.0));\n",
        ),
    ],
    ("docx_parse", "paragraph.rs"): [
        (
            '.children_named("w", "pPrChange")\n',
            '.children_named("w", "pPrChange")\n        .take(1)\n',
        ),
        # A deletion is rewritten once, with all below it, not again at each level.
        (
            """    deletion: bool,
    in_control: bool,
    watermark_claimed_separately: bool,
""",
            """    deletion: bool,
    in_control: bool,
    normalized_above: bool,
    watermark_claimed_separately: bool,
""",
        ),
        (
            """        let normalized;
        let child = if tracked_context == TrackedContext::Deletion
            && (in_control || matches!(child.local_name(), "r" | "sdt"))
        {
            normalized = normalize_deletion_element(child);
            &normalized
        } else if tracked_context == TrackedContext::Deletion
            && child.local_name() == "hyperlink"
""",
            """        let normalized;
        let normalize = tracked_context == TrackedContext::Deletion
            && !normalized_above
            && (in_control || matches!(child.local_name(), "r" | "sdt"));
        let normalized_below = normalized_above || normalize;
        let child = if normalize {
            normalized = normalize_deletion_element(child);
            &normalized
        } else if tracked_context == TrackedContext::Deletion
            && !normalized_above
            && child.local_name() == "hyperlink"
""",
        ),
        (
            """            false,
            false,
            context.watermark_claimed_separately,
""",
            """            false,
            false,
            false,
            context.watermark_claimed_separately,
""",
        ),
        (
            """                let field = parse_simple_field_composed(
                    child,
                    relationships,
                    theme,
                    styles,
                    doc_defaults,
                    part,
                    budget,
                    drawing.as_deref_mut(),
                    depth + 1,
                    in_control,
""",
            """                let field = parse_simple_field_composed(
                    child,
                    relationships,
                    theme,
                    styles,
                    doc_defaults,
                    part,
                    budget,
                    drawing.as_deref_mut(),
                    depth + 1,
                    in_control,
                    normalized_below,
""",
        ),
        (
            """                    in_control,
                    watermark_claimed_separately,
                    &scopes,
                )?,
            ))),
""",
            """                    in_control,
                    false,
                    watermark_claimed_separately,
                    &scopes,
                )?,
            ))),
""",
        ),
        (
            """                        tracked_context == TrackedContext::Deletion,
                        true,
                        watermark_claimed_separately,
""",
            """                        tracked_context == TrackedContext::Deletion,
                        true,
                        normalized_below,
                        watermark_claimed_separately,
""",
        ),
        (
            """                    is_deletion,
                    in_control,
                    watermark_claimed_separately,
""",
            """                    is_deletion,
                    in_control,
                    normalized_below,
                    watermark_claimed_separately,
""",
        ),
        (
            """    depth: usize,
    in_control: bool,
    watermark_claimed_separately: bool,
    scopes: &[DirectionScope],
) -> Result<SimpleField, ParseError> {
""",
            """    depth: usize,
    in_control: bool,
    normalized_above: bool,
    watermark_claimed_separately: bool,
    scopes: &[DirectionScope],
) -> Result<SimpleField, ParseError> {
""",
        ),
        (
            """            depth,
            false,
            in_control,
            watermark_claimed_separately,
""",
            """            depth,
            false,
            in_control,
            normalized_above,
            watermark_claimed_separately,
""",
        ),
        (
            """            depth,
            false,
            true,
            watermark_claimed_separately,
""",
            """            depth,
            false,
            true,
            false,
            watermark_claimed_separately,
""",
        ),
    ],
    ("docx_parse", "inline.rs"): [
        (
            "const MAX_FIELD_NESTING: usize = 32;",
            "pub(crate) const MAX_FIELD_NESTING: usize = 32;",
        ),
        (
            '.children_named("w", "rPrChange")\n',
            '.children_named("w", "rPrChange")\n        .take(1)\n',
        ),
    ],
    ("docx_parse", "block.rs"): [
        # Each open field takes a copy of the blocks inside it. One nested deeper
        # than inside a paragraph shows its content as plain text.
        (
            "        let mut open_fields: Vec<OpenField> = Vec::new();\n",
            "        let mut open_fields: Vec<OpenField> = Vec::new();\n"
            "        let mut beyond_fields = 0usize;\n",
        ),
        (
            "            if events.external_separates > 0\n",
            "            if events.external_separates > 0\n                && beyond_fields == 0\n",
        ),
        (
            "                if open_fields.pop().is_none() {\n",
            """                if beyond_fields > 0 {
                    beyond_fields -= 1;
                    continue;
                }
                if open_fields.pop().is_none() {
""",
        ),
        (
            "                    let record = records.len();\n",
            """                    if open_fields.len() >= crate::docx_parse::inline::MAX_FIELD_NESTING {
                        beyond_fields += 1;
                        continue;
                    }
                    let record = records.len();
""",
        ),
    ],
    ("docx_parse", "numbering.rs"): [
        # Each paragraph of a list looks its level up.
        (
            '    let override_elements: Vec<_> = element.children_named("w", "lvlOverride").collect();\n',
            f"    let override_elements: Vec<_> = {GUARD}::up_to(\n        {GUARD}::limits().word_tab_stops,\n"
            '        element.children_named("w", "lvlOverride"),\n    )\n    .collect();\n',
        ),
        (
            '    for level in element.children_named("w", "lvl") {\n',
            f"    for level in {GUARD}::up_to(\n        {GUARD}::limits().word_tab_stops,\n"
            '        element.children_named("w", "lvl"),\n    ) {\n',
        ),
        (
            "pub struct NumberingMap {\n    pub definitions: NumberingDefinitions,\n}\n",
            """pub struct NumberingMap {
    pub definitions: NumberingDefinitions,
    pub(crate) index: NumberingIndex,
}

/// The last definition of each id, and of each style link the first in the
/// order the ids appear. Built at the first lookup.
#[derive(Debug, Default)]
pub(crate) struct NumberingIndex(std::sync::OnceLock<NumberingPositions>);

#[derive(Debug, Default)]
struct NumberingPositions {
    abstract_nums: std::collections::HashMap<u64, usize>,
    nums: std::collections::HashMap<u64, usize>,
    style_links: std::collections::HashMap<String, usize>,
}

impl Clone for NumberingIndex {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl PartialEq for NumberingIndex {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

/// Equal numbers have equal keys: 0 and -0 are one.
fn number_key(value: f64) -> u64 {
    (value + 0.0).to_bits()
}

impl NumberingMap {
    fn positions(&self) -> &NumberingPositions {
        self.index.0.get_or_init(|| {
            let mut positions = NumberingPositions::default();
            let mut order = Vec::new();
            for (at, value) in self.definitions.abstract_nums.iter().enumerate() {
                let key = number_key(value.abstract_num_id);
                if positions.abstract_nums.insert(key, at).is_none() {
                    order.push(key);
                }
            }
            for (at, value) in self.definitions.nums.iter().enumerate() {
                positions.nums.insert(number_key(value.num_id), at);
            }
            for key in order {
                let at = positions.abstract_nums[&key];
                let value = &self.definitions.abstract_nums[at];
                if let Some(link) = &value.style_link
                    && !value.levels.is_empty()
                {
                    positions.style_links.entry(link.clone()).or_insert(at);
                }
            }
            positions
        })
    }
}
""",
        ),
        (
            "        return Ok(NumberingMap { definitions });\n",
            "        return Ok(NumberingMap {\n            definitions,\n"
            "            index: Default::default(),\n        });\n",
        ),
        (
            "    Ok(NumberingMap { definitions })\n",
            "    Ok(NumberingMap {\n        definitions,\n        index: Default::default(),\n    })\n",
        ),
        (
            """            if let Some(candidate) = self.abstract_map_values().into_iter().find(|candidate| {
                candidate.style_link.as_deref() == Some(link) && !candidate.levels.is_empty()
            }) {
                abstract_numbering = candidate;
            }
""",
            """            if let Some(&at) = self.positions().style_links.get(link) {
                abstract_numbering = &self.definitions.abstract_nums[at];
            }
""",
        ),
        (
            """        self.definitions
            .abstract_nums
            .iter()
            .rev()
            .find(|value| value.abstract_num_id == abstract_num_id)
""",
            """        let at = *self
            .positions()
            .abstract_nums
            .get(&number_key(abstract_num_id))?;
        self.definitions.abstract_nums.get(at)
""",
        ),
        (
            """        self.definitions
            .nums
            .iter()
            .rev()
            .find(|value| value.num_id == num_id)
""",
            """        let at = *self.positions().nums.get(&number_key(num_id))?;
        self.definitions.nums.get(at)
""",
        ),
        (
            """    fn abstract_map_values(&self) -> Vec<&AbstractNumbering> {
        let mut values: Vec<&AbstractNumbering> = Vec::new();
        for value in &self.definitions.abstract_nums {
            if let Some(index) = values
                .iter()
                .position(|candidate| candidate.abstract_num_id == value.abstract_num_id)
            {
                values[index] = value;
            } else {
                values.push(value);
            }
        }
        values
    }
""",
            "",
        ),
    ],
    ("docx_edit", "peer_bootstrap.rs"): [
        (
            "            definitions: Deserialize::deserialize(deserializer)?,\n",
            "            definitions: Deserialize::deserialize(deserializer)?,\n"
            "            index: Default::default(),\n",
        ),
    ],
    ("docx_edit", "structured/source.rs"): [
        (
            "crate::docx_parse::NumberingMap { definitions })",
            "crate::docx_parse::NumberingMap {\n                definitions,\n"
            "                index: Default::default(),\n            })",
        ),
    ],
    ("docx_parse", "section.rs"): [
        # The last reference of a type is the one used; sections inherit copies.
        (
            "    let references: Vec<_> = parent\n"
            '        .children_named("w", local)\n'
            "        .map(|reference| StoryReference {\n",
            "    let mut references: Vec<StoryReference> = Vec::new();\n"
            "    for reference in parent\n"
            '        .children_named("w", local)\n'
            "        .map(|reference| StoryReference {\n",
        ),
        (
            """                .to_owned(),
        })
        .collect();
    (!references.is_empty()).then_some(references)
""",
            """                .to_owned(),
        })
    {
        references.retain(|known| known.reference_type != reference.reference_type);
        references.push(reference);
    }
    (!references.is_empty()).then_some(references)
""",
        ),
    ],
    ("docx_parse", "vml.rs"): [
        # The namespaces in scope are copied for each element and kept for each shape.
        (
            "    let mut bindings = inherited.clone();\n    for (name, value) in &element.attributes {\n"
            '        if name == "xmlns" {\n            bindings.insert("", value);\n',
            f"    if !{GUARD}::work(8 * inherited.len() as u64) {{\n        return;\n    }}\n"
            "    let mut bindings = inherited.clone();\n    for (name, value) in &element.attributes {\n"
            '        if name == "xmlns" {\n            bindings.insert("", value);\n',
        ),
        (
            "        output.push((element, bindings.clone()));\n",
            f"        if !{GUARD}::memory(64 * bindings.len() as u64) {{\n            return;\n        }}\n"
            "        output.push((element, bindings.clone()));\n",
        ),
        # The smallest number has no positive counterpart.
        (
            "let height = i32::from_le_bytes(bytes[22..26].try_into().ok()?).abs();",
            "let height = i32::from_le_bytes(bytes[22..26].try_into().ok()?).unsigned_abs();",
        ),
        # A picture is opened once for its size.
        (
            """intrinsic_size_px(
                image_src_bytes(resolved.src.as_deref(), budget.as_deref_mut()).as_deref(),
            ) && intrinsic_width""",
            """image_src_size(
                resolved.src.as_deref(),
                budget.as_deref_mut(),
            ) && intrinsic_width""",
        ),
        (
            "fn image_src_bytes(source",
            """fn image_src_size(
    source: Option<&str>,
    budget: Option<&mut ParseBudget<'_>>,
) -> Option<(f64, f64)> {
    match (budget, source.and_then(media_token_index)) {
        (Some(budget), Some(index)) if budget.media_table().is_some() => {
            if let Some(size) = budget.picture_sizes.get(&index) {
                return *size;
            }
            let size = intrinsic_size_px(image_src_bytes(source, Some(&mut *budget)).as_deref());
            budget.picture_sizes.insert(index, size);
            size
        }
        (budget, _) => intrinsic_size_px(image_src_bytes(source, budget).as_deref()),
    }
}

fn image_src_bytes(source""",
        ),
    ],
    ("docx_parse", "smart_art.rs"): [
        (
            "    let drawn_ids: Vec<&str> = drawn",
            "    let drawn_ids: std::collections::HashSet<&str> = drawn",
        ),
        ("!drawn_ids.contains(point)", "!drawn_ids.contains(*point)"),
        # Every connection searches the shapes.
        (
            '        if let (Some(node), Some(point)) = (\n            connection.attribute(None, "srcId"),\n',
            f"        if !{GUARD}::work(1 + drawn.len() as u64) {{\n            break;\n        }}\n"
            '        if let (Some(node), Some(point)) = (\n            connection.attribute(None, "srcId"),\n',
        ),
        # The product of the two must fit.
        (
            "            .unwrap_or(0.0) as usize;\n        let count",
            "            .unwrap_or(0.0)\n            .min(4_096.0) as usize;\n        let count",
        ),
        (
            "            .unwrap_or(1.0) as usize;\n        let last",
            "            .unwrap_or(1.0)\n            .min(4_096.0) as usize;\n        let last",
        ),
    ],
    # The format allows 64 tab stops, and each paragraph copies those of its style.
    ("docx_parse", "tabs.rs"): [
        (
            '= tabs\n        .children_named("w", "tab")\n',
            f"= {GUARD}::up_to(\n        {GUARD}::limits().word_tab_stops,\n"
            '        tabs.children_named("w", "tab"),\n    )\n',
        ),
    ],
    ("docx_parse", "formatting.rs"): [
        (
            '= tabs\n        .children_named("w", "tab")\n',
            f"= {GUARD}::up_to(\n        {GUARD}::limits().word_tab_stops,\n"
            '        tabs.children_named("w", "tab"),\n    )\n',
        ),
    ],
    ("docx_parse", "drawingml.rs"): [
        # The guides are worked out again for each path.
        (
            '    for path in path_list.children_by_local_name("path") {\n',
            f"    for path in {GUARD}::up_to(\n        {GUARD}::limits().word_shape_paths,\n"
            '        path_list.children_by_local_name("path"),\n    ) {\n',
        ),
        # A round that resolves nothing is the last.
        (
            "    for _ in 0..pending.len() {\n        if pending.is_empty() {\n            break;\n        }\n",
            "    let mut before = usize::MAX;\n"
            "    while !pending.is_empty() && pending.len() < before {\n"
            "        before = pending.len();\n",
        ),
    ],
    ("docx_parse", "styles.rs"): [
        # Looked up for each run: a search through many styles is counted.
        (
            """    styles
        .values()
        .find(|style| style.style_type == "character" && style.default == Some(true))
""",
            f"""    let mut found = styles
        .values()
        .enumerate()
        .take_while(|(at, _)| at % 64 != 63 || {GUARD}::work(8))
        .map(|(_, style)| style);
    found.find(|style| style.style_type == "character" && style.default == Some(true))
""",
        ),
    ],
    ("docx_parse", "chart.rs"): [
        # Each use of a chart copies it.
        (
            "    let mut chart = source.clone();\n    apply_drawing_metadata",
            f"    if !{GUARD}::work(20_000) {{\n        return Ok(DrawingChart::Unread);\n    }}\n"
            "    let mut chart = source.clone();\n    apply_drawing_metadata",
        ),
    ],
    ("docx_layout", "measure_blocks.rs"): [
        # Each pass over a table measures the tables in it again: below this
        # depth there is one pass.
        (
            "#[derive(Clone, Copy)]\nstruct TableCellMeasurement<'a> {\n"
            "    config: &'a MeasurementConfig,\n    suppress_contextual_spacing: bool,\n}\n",
            "/// Tables nested deeper than this are measured once.\n"
            "const MAX_REMEASURED_DEPTH: u8 = 3;\n\n"
            "#[derive(Clone, Copy)]\nstruct TableCellMeasurement<'a> {\n"
            "    config: &'a MeasurementConfig,\n    suppress_contextual_spacing: bool,\n"
            "    depth: u8,\n}\n",
        ),
        (
            "        config,\n        suppress_contextual_spacing: false,\n    };\n",
            "        config,\n        suppress_contextual_spacing: false,\n        depth: 0,\n    };\n",
        ),
        (
            "        config,\n        suppress_contextual_spacing: true,\n    };\n",
            "        config,\n        suppress_contextual_spacing: true,\n        depth: 0,\n    };\n",
        ),
        (
            """                    |block| matches!(block, LayoutBlock::Table(table) if table.floating.is_some()),
                ),
            ..self
""",
            """                    |block| matches!(block, LayoutBlock::Table(table) if table.floating.is_some()),
                ),
            depth: self.depth.saturating_add(1),
            ..self
""",
        ),
        (
            "    if !content_fitted && fits_columns_to_words(table) && table_breaks_inside_a_word(table, &rows) {\n",
            """    let remeasures = measurement.depth < MAX_REMEASURED_DEPTH;
    if remeasures
        && !content_fitted
        && fits_columns_to_words(table)
        && table_breaks_inside_a_word(table, &rows)
    {
""",
        ),
        (
            "        if table.rows[row_index].height.is_none() {\n            continue;\n        }\n"
            "        for cell_index in",
            "        if !remeasures || table.rows[row_index].height.is_none() {\n            continue;\n        }\n"
            "        for cell_index in",
        ),
        # A table that is over the budget ends the layout.
        (
            """    let config = measurement.config;
    for row in &mut table.rows {
        for cell in &mut row.cells {
""",
            f"""    let config = measurement.config;
    let cells: usize = table.rows.iter().map(|row| row.cells.len() + 1).sum();
    {GUARD}::check(200 * cells as u64).map_err(|spent| spent.to_string())?;
    for row in &mut table.rows {{
        for cell in &mut row.cells {{
""",
        ),
        # The grid is in order of rows and cells.
        (
            """            let resolved = grid
                .iter()
                .find(|entry| entry.row_index == row_index && entry.cell_index == cell_index);
""",
            """            let resolved = grid
                .binary_search_by_key(&(row_index, cell_index), |entry| {
                    (entry.row_index, entry.cell_index)
                })
                .ok()
                .map(|index| &grid[index]);
""",
        ),
    ],
    ("docx_layout", "table_grid.rs"): [
        # Merged cells are gone through again for each row.
        (
            "        merged.enter_row(row_index);\n",
            f"        if !{GUARD}::work(merged.merges.len() as u64) {{\n            merged.merges.clear();\n        }}\n"
            "        merged.enter_row(row_index);\n",
        ),
        (
            """    for cell in &resolved {
        count = count.max(cell.column_index + cell.col_span);
    }
    for (row_index, row) in table_block.rows.iter().enumerate() {
        let row_end = resolved
            .iter()
            .filter(|cell| cell.row_index == row_index)
            .map(|cell| cell.column_index + cell.col_span)
            .fold(row.grid_before.unwrap_or(0) as usize, usize::max);
        count = count.max(row_end + row.grid_after.unwrap_or(0) as usize);
    }
    count.min(16_384)
""",
            f"""    let mut row_ends: Vec<usize> = table_block
        .rows
        .iter()
        .map(|row| row.grid_before.unwrap_or(0) as usize)
        .collect();
    for cell in &resolved {{
        let end = cell.column_index + cell.col_span;
        count = count.max(end);
        row_ends[cell.row_index] = row_ends[cell.row_index].max(end);
    }}
    for (row, row_end) in table_block.rows.iter().zip(row_ends) {{
        count = count.max(row_end.saturating_add(row.grid_after.unwrap_or(0) as usize));
    }}
    // Callers hold several numbers for each column.
    let count = count.min(16_384);
    let _ = {GUARD}::work(count as u64);
    count
""",
        ),
    ],
    ("docx_layout", "table_row_break.rs"): [
        (
            "            let geometry = cell_row_geometry(\n",
            f"            if !{GUARD}::work(50 * (1 + source_cell.blocks.len() as u64)) {{\n"
            "                break;\n            }\n"
            "            let geometry = cell_row_geometry(\n",
        ),
    ],
    ("docx_layout", "footnotes.rs"): [
        (
            "NoteKind::Endnote => -note_id.abs() - 1,",
            "NoteKind::Endnote => -note_id.saturating_abs() - 1,",
        ),
    ],
    ("docx_layout", "regions.rs"): [
        (
            "restart.unwrap_or(previous_number + 1);",
            "restart.unwrap_or(previous_number.saturating_add(1));",
        ),
        (
            "            previous_number += 1;\n",
            "            previous_number = previous_number.saturating_add(1);\n",
        ),
        # Every page goes through the sections before its own.
        (
            "            page.header_footer_refs = effective_header_footer_refs(regions, section_index);\n",
            f"            let _ = {GUARD}::work(section_index as u64);\n"
            "            page.header_footer_refs = effective_header_footer_refs(regions, section_index);\n",
        ),
    ],
    ("docx_layout", "place.rs"): [
        # Every block counts the fragments of the pages: only from the current one.
        (
            "        let fragments_before = paginator.page_fragment_counts();\n",
            "        let first_page = paginator.pages.len().saturating_sub(1);\n"
            "        let fragments_before = paginator.page_fragment_counts(first_page);\n",
        ),
        (
            "        let fragments_after = paginator.page_fragment_counts();\n",
            "        let fragments_after = paginator.page_fragment_counts(first_page);\n",
        ),
        (
            "                (*count > before).then_some((page, before))\n",
            "                (*count > before).then_some((first_page + page, before))\n",
        ),
        (
            "                || fragments_after[page_index] == 1\n",
            "                || fragments_after[page_index - first_page] == 1\n",
        ),
        # The answer for a section follows from that for the one before.
        (
            "fn continuous_horizontal_frame(plan: &LayoutPlan, section_index: usize) -> bool {\n"
            "    let mut changed = false;\n    for index in 1..=section_index {\n",
            "/// `changed` is the answer for the section `from`.\n"
            "fn continuous_horizontal_frame(\n    plan: &LayoutPlan,\n    mut changed: bool,\n"
            "    from: usize,\n    section_index: usize,\n) -> bool {\n"
            "    for index in from + 1..=section_index {\n",
        ),
        (
            "    paginator.continuous_horizontal_frame = continuous_horizontal_frame(plan, section_idx);\n",
            "    paginator.continuous_horizontal_frame =\n"
            "        continuous_horizontal_frame(plan, false, 0, section_idx);\n",
        ),
        (
            "                paginator.continuous_horizontal_frame =\n"
            "                    continuous_horizontal_frame(plan, section_idx);\n",
            "                paginator.continuous_horizontal_frame = continuous_horizontal_frame(\n"
            "                    plan,\n                    paginator.continuous_horizontal_frame,\n"
            "                    section_idx - 1,\n                    section_idx,\n                );\n",
        ),
    ],
    ("docx_layout", "page_flow.rs"): [
        (
            "    pub fn page_fragment_counts(&self) -> Vec<usize> {\n"
            "        self.pages.iter().map(|page| page.fragments.len()).collect()\n",
            "    pub fn page_fragment_counts(&self, first_page: usize) -> Vec<usize> {\n"
            "        self.pages\n            .iter()\n            .skip(first_page)\n"
            "            .map(|page| page.fragments.len())\n            .collect()\n",
        ),
    ],
    ("docx_layout", "display_list.rs"): [
        # The widths of a page number on every page are shared by the pages.
        (
            "    fallback_width: f64,\n    #[serde(default)]\n    per_page: Vec<f64>,\n",
            "    fallback_width: f64,\n    #[serde(default)]\n    per_page: std::sync::Arc<[f64]>,\n",
        ),
        (
            "    pub(crate) per_page: Vec<f64>,\n",
            "    pub(crate) per_page: std::sync::Arc<[f64]>,\n",
        ),
        # Names of header cells for a screen reader: each cell searched the table.
        (
            """        let header_ids = if is_header || is_row_header {
            Vec::new()
        } else {
            let column_headers = (0..semantic_header_count).filter_map(|header_row| {
                grid.iter()
                    .find(|cell| {
                        cell.row_index == header_row
                            && p.g.column_index >= cell.column_index
                            && p.g.column_index < cell.column_index + cell.col_span
                    })
                    .map(|cell| {
                        format!(
                            "{table_id}-r{}-c{}",
                            block.source_row(cell.row_index),
                            cell.column_index
                        )
                    })
            });
            let row_header = (row_headers && !is_row_header)
                .then(|| {
                    grid.iter().find(|cell| {
                        cell.column_index == 0
                            && !plan.is_header_row(block, cell.row_index)
                            && block.rows[cell.row_index].cells[cell.cell_index].merge_continuation
                                != Some(true)
                            && p.g.row_index >= cell.row_index
                            && p.g.row_index < cell.row_index + cell.row_span
                    })
                })
                .flatten()
                .map(|cell| {
                    format!(
                        "{table_id}-r{}-c{}",
                        block.source_row(cell.row_index),
                        cell.column_index
                    )
                });
            column_headers.chain(row_header).collect()
        };
""",
            "",
        ),
        ("            header_ids,\n", "            header_ids: Vec::new(),\n"),
        # The grid is in order of rows. It is built again for each page of the table.
        (
            """            for (grid_index, g) in grid.iter().enumerate() {
                if g.row_index != vr.row_index {
                    continue;
                }
""",
            f"""            let first = grid.partition_point(|g| g.row_index < vr.row_index);
            if !{GUARD}::work(1 + grid.len() as u64 / 16) {{
                break;
            }}
            for (grid_index, g) in grid
                .iter()
                .enumerate()
                .skip(first)
                .take_while(|(_, g)| g.row_index == vr.row_index)
            {{
""",
        ),
        # The dots before a tab are shaped as text.
        (
            "            .min(10_000);\n        let mut fmt = tab.fmt.clone();\n",
            f"            .min(10_000);\n        if !{GUARD}::work(100 * count) {{\n            return;\n        }}\n"
            "        let mut fmt = tab.fmt.clone();\n",
        ),
    ],
    # A header is measured once for all the sections that show it alike.
    ("docx_layout", "header_footer.rs"): [
        (
            "    pub hf_type: HeaderFooterType,\n    pub section_index: usize,\n",
            "    pub hf_type: HeaderFooterType,\n    /// Ascending.\n    pub sections: Vec<usize>,\n",
        ),
        (
            "        hf_type,\n        section_index,\n        measured,\n",
            "        hf_type,\n        sections: vec![section_index],\n        measured,\n",
        ),
    ],
    ("docx_layout", "hf_bands.rs"): [
        (
            "    /// resolved-text width per layout page index\n    #[serde(default)]\n    per_page: Vec<f64>,\n",
            "    /// resolved-text width per layout page index\n    #[serde(default)]\n"
            "    per_page: std::sync::Arc<[f64]>,\n",
        ),
        (
            "    #[serde(default)]\n    section_index: Option<usize>,\n",
            "    #[serde(default)]\n    sections: Option<Vec<usize>>,\n",
        ),
        (
            "&V) -> (HeaderFooterKind, HeaderFooterType, &str, Option<usize>),",
            "&V) -> (HeaderFooterKind, HeaderFooterType, &str, Option<&[usize]>),",
        ),
        (
            "    let in_section = |section: Option<usize>| section.is_none() || section == section_index;\n",
            """    let in_section = |sections: Option<&[usize]>| {
        sections.is_none_or(|all| {
            section_index.is_some_and(|index| all.binary_search(&index).is_ok())
        })
    };
""",
        ),
        ("                variant.section_index,\n", "                variant.sections.as_deref(),\n"),
    ],
    ("docx_layout", "placement.rs"): [
        ("Some(variant.section_index),", "Some(variant.sections.as_slice()),"),
    ],
    ("docx_edit", "engine.rs"): [
        # The page of each note is looked up, not searched for.
        (
            """                anchors.entry(*id).or_insert(*page);
            }
        }
        for (index, content) in contents.iter_mut().enumerate() {
""",
            """                anchors.entry(*id).or_insert(*page);
            }
        }
        let mut numbered = HashMap::new();
        for page in &layout.pages {
            numbered.entry(page.number).or_insert(page);
        }
        for (index, content) in contents.iter_mut().enumerate() {
""",
        ),
        (
            """            let Some(anchor) = layout.pages.iter().find(|page| page.number == page_number) else {
                continue;
            };
            let flowed""",
            """            let Some(&anchor) = numbered.get(&page_number) else {
                continue;
            };
            let flowed""",
        ),
        # The numbering of notes is per section, and each story keeps it: shared.
        (
            """env.note_numbering =
                crate::docx_layout::footnotes::SectionNoteNumbering::for_regions(&regions);
            if let Some(payload)""",
            """env.note_numbering =
                Arc::new(crate::docx_layout::footnotes::SectionNoteNumbering::for_regions(&regions));
            if let Some(payload)""",
        ),
        (
            """env.note_numbering =
                crate::docx_layout::footnotes::SectionNoteNumbering::for_regions(&regions);
            let mut stories""",
            """env.note_numbering =
                Arc::new(crate::docx_layout::footnotes::SectionNoteNumbering::for_regions(&regions));
            let mut stories""",
        ),
        (
            """env.note_numbering =
                crate::docx_layout::footnotes::SectionNoteNumbering::for_regions(&regions);
        }
        let prefix""",
            """env.note_numbering =
                Arc::new(crate::docx_layout::footnotes::SectionNoteNumbering::for_regions(&regions));
        }
        let prefix""",
        ),
        # A note separator is measured for each width of the sections.
        (
            "                    let mut blocks = lowered.as_ref().clone();\n",
            f"                    {GUARD}::check(100 * lowered.len() as u64)\n"
            "                        .map_err(|spent| spent.to_string())?;\n"
            "                    let mut blocks = lowered.as_ref().clone();\n",
        ),
        (
            "        let mut variants = Vec::new();\n        let sections = regions",
            "        let mut variants: Vec<HeaderFooterVariant> = Vec::new();\n        let sections = regions",
        ),
        (
            "\n                    variant.section_index == section_index\n",
            "\n                    variant.sections.binary_search(&section_index).is_ok()\n",
        ),
        (
            "variant.section_index == section_index && variant.hf_type == hf_type",
            "variant.sections.binary_search(&section_index).is_ok()\n"
            "                                && variant.hf_type == hf_type",
        ),
        (
            "\n                            variant.section_index == section_index\n",
            "\n                            variant.sections.binary_search(&section_index).is_ok()\n",
        ),
        (
            "        for (section_index, kind, hf_type, r_id) in descriptors {\n",
            "        // The variant of each story and geometry, `None` when it shows nothing.\n"
            "        let mut shared: HashMap<_, Option<usize>> = HashMap::new();\n"
            "        for (section_index, kind, hf_type, r_id) in descriptors {\n",
        ),
        (
            "            let content_width = (page_size.w - margins.left - margins.right).max(1.0);\n"
            "            let mut blocks = self\n",
            """            let key = (
                r_id.clone(),
                kind == HeaderFooterKind::Header,
                hf_type as u8,
                [page_size.w, page_size.h].map(f64::to_bits),
                [margins.top, margins.right, margins.bottom, margins.left].map(f64::to_bits),
                [margins.header, margins.footer].map(|distance| distance.map(f64::to_bits)),
                regions.paragraph_spacing_line_px(section_index).to_bits(),
                regions.doc_grid_snap_pitch_px(section_index).map(f64::to_bits),
            );
            if let Some(known) = shared.get(&key) {
                if let Some(position) = *known {
                    let variant: &mut HeaderFooterVariant = &mut variants[position];
                    variant.sections.push(section_index);
                }
                continue;
            }
            let content_width = (page_size.w - margins.left - margins.right).max(1.0);
            let mut blocks = self
""",
        ),
        (
            "                hf_type,\n                section_index,\n                measured: Vec::new(),\n",
            "                hf_type,\n                sections: vec![section_index],\n                measured: Vec::new(),\n",
        ),
        (
            "                variant.watermark = watermark;\n                variants.push(variant);\n            }\n",
            "                variant.watermark = watermark;\n"
            "                shared.insert(key, Some(variants.len()));\n"
            "                variants.push(variant);\n"
            "            } else {\n                shared.insert(key, None);\n            }\n",
        ),
        # Text around drawings that never settles is kept as the last round left it.
        (
            "        32 + input.measured.len()\n    } else {\n        shapes.len() + 2\n    };\n",
            "        MAX_WRAP_PHASES\n    } else {\n        (shapes.len() + 2).min(MAX_WRAP_PHASES)\n    };\n",
        ),
        (
            """    Err(crate::docx_layout::LayoutError::Invalid(
        "anchored shape wrapping did not converge".to_owned(),
    ))
}
""",
            f"""    {LEFT_OUT}
    *pictures = settled(input, &table_wrap_frames);
    Ok(touched)
}}

/// Rounds of layout to settle the text around drawings.
const MAX_WRAP_PHASES: usize = 32;
""",
        ),
    ],
    ("docx_edit", "seed.rs"): [
        # Much drawing XML is counted, not refused.
        (
            "    if opaque_total > OPAQUE_SEED_BUDGET_BYTES {\n",
            "    if opaque_total > OPAQUE_SEED_BUDGET_BYTES\n"
            "        && !exav_render_ooxml::shim::guard::memory(4 * opaque_total)\n"
            "    {\n",
        ),
        # A colour that is not ASCII cannot be cut at bytes.
        (
            "fn rgb_channels(value: &str) -> [u8; 3] {\n",
            "fn rgb_channels(value: &str) -> [u8; 3] {\n"
            "    if !value.is_ascii() {\n        return [0; 3];\n    }\n",
        ),
        # Only editing reads which blocks a field spans.
        (
            """                record_field_span_blocks(
                    &mut units,
                    &story_id,
                    blocks,
                    block_index,
                    cursor,
                    context.package_depth,
                );
""",
            "",
        ),
        # Text is added in place, not copied with each piece.
        (
            """                let previous_text = previous
                    .as_object_mut()
                    .and_then(|value| value.get_mut("text"))
                    .and_then(|value| value.as_str())
                    .unwrap_or_default()
                    .to_owned();
                previous.as_object_mut().unwrap().insert(
                    "text".to_owned(),
                    Value::String(format!("{previous_text}{text}")),
                );
""",
            """                if let Some(Value::String(previous_text)) = previous
                    .as_object_mut()
                    .and_then(|value| value.get_mut("text"))
                {
                    previous_text.push_str(&text);
                }
""",
        ),
        # Comments are not drawn.
        (
            "    if options.seed_comments {\n        add_comment_coverage",
            "    if SEED_COMMENTS && options.seed_comments {\n        add_comment_coverage",
        ),
        (
            "struct TableStyleContext<'a> {\n    column_count: usize,\n",
            "/// Whether the ranges of comments are marked in the text.\n"
            "const SEED_COMMENTS: bool = false;\n\n"
            "struct TableStyleContext<'a> {\n    widths: &'a [Option<f64>],\n"
            "    total_width: f64,\n    total_columns: usize,\n    column_count: usize,\n",
        ),
        # The widths of a table are the same for all its rows.
        (
            """    let widths: Vec<Option<f64>> = array(field(Some(table), "columnWidths"))
        .iter()
        .map(Value::as_f64)
        .collect();
    let total_width: f64 = widths.iter().flatten().sum();
    let rows = array(field(Some(table), "rows"));
    let total_columns = row_total_columns(table);
    let grid_before""",
            """    let (widths, total_width, total_columns) = (
        style_context.widths,
        style_context.total_width,
        style_context.total_columns,
    );
    let rows = array(field(Some(table), "rows"));
    let grid_before""",
        ),
        (
            "    let column_count = table_column_count(table);\n    let rows = array(",
            """    let column_count = table_column_count(table);
    let widths: Vec<Option<f64>> = array(field(Some(table), "columnWidths"))
        .iter()
        .map(Value::as_f64)
        .collect();
    let total_width: f64 = widths.iter().flatten().sum();
    let total_columns = row_total_columns(table);
    let rows = array(""",
        ),
        (
            "                &TableStyleContext {\n                    column_count,\n",
            "                &TableStyleContext {\n                    widths: &widths,\n"
            "                    total_width,\n                    total_columns,\n                    column_count,\n",
        ),
        ("        column += colspan;\n", "        column = column.saturating_add(colspan);\n"),
        # A search through all stories for each header.
        (
            '    for (key, kind) in [\n        ("headerEntries", SourceStoryKind::Header),\n',
            "    let mut seeded = HashSet::new();\n"
            '    for (key, kind) in [\n        ("headerEntries", SourceStoryKind::Header),\n',
        ),
        (
            "            if context.plans.iter().any(|plan| plan.story_id == story_id) {\n",
            "            if !seeded.insert(story_id.clone()) {\n",
        ),
    ],
    ("docx_edit", "raw.rs"): [
        # Text that grows is kept apart, not copied with each piece.
        (
            "struct InsertRun {\n    deltas: Vec<Delta<In>>,\n",
            "struct InsertRun {\n    deltas: Vec<Delta<In>>,\n"
            "    /// The end of the last delta's text, not in it yet.\n    tail: String,\n",
        ),
        (
            "            deltas: Vec::new(),\n            deterministic,\n",
            "            deltas: Vec::new(),\n            tail: String::new(),\n            deterministic,\n",
        ),
        (
            "    fn flush(\n        &mut self,\n        story: &TextRef,\n",
            """    /// Puts the collected text into the last delta.
    fn settle_tail(&mut self) {
        if self.tail.is_empty() {
            return;
        }
        let tail = std::mem::take(&mut self.tail);
        if let Some(Delta::Inserted(In::Any(Any::String(last)), _)) = self.deltas.last_mut() {
            *last = if last.is_empty() {
                Arc::from(tail)
            } else {
                Arc::from(format!("{last}{tail}"))
            };
        }
    }

    fn flush(
        &mut self,
        story: &TextRef,
""",
        ),
        (
            "        if !self.deltas.is_empty() {\n            let range = if self.seed_candidate",
            "        self.settle_tail();\n"
            "        if !self.deltas.is_empty() {\n            let range = if self.seed_candidate",
        ),
        (
            "        self.cursor = Some(index + 1);\n        self.start_delta(index);\n",
            "        self.cursor = Some(index + 1);\n        self.settle_tail();\n        self.start_delta(index);\n",
        ),
        (
            """            if let Some(Delta::Inserted(In::Any(Any::String(trailing)), trailing_attrs)) =
                self.deltas.last_mut()
            {
                if trailing_attrs == &attrs {
                    let mut combined = String::with_capacity(trailing.len() + text.len());
                    combined.push_str(trailing);
                    combined.push_str(&text);
                    *trailing = Arc::from(combined);
                    return;
                }
            }
            self.deltas.push(Delta::Inserted(
                In::Any(Any::String(Arc::from(text))),
                attrs,
            ));
            return;
""",
            """            if let Some(Delta::Inserted(In::Any(Any::String(_)), trailing_attrs)) =
                self.deltas.last()
            {
                if trailing_attrs == &attrs {
                    self.tail.push_str(&text);
                    return;
                }
            }
            self.settle_tail();
            self.deltas.push(Delta::Inserted(
                In::Any(Any::String(Arc::from(""))),
                attrs,
            ));
            self.tail = text;
            return;
""",
        ),
        (
            """        if let Some(Delta::Inserted(In::Any(Any::String(trailing)), None)) = self.deltas.last_mut()
        {
            let mut combined = String::with_capacity(trailing.len() + text.len());
            combined.push_str(trailing);
            combined.push_str(&text);
            *trailing = Arc::from(combined);
            return;
        }
        self.deltas
            .push(Delta::Inserted(In::Any(Any::String(Arc::from(text))), None));
""",
            """        if let Some(Delta::Inserted(In::Any(Any::String(_)), None)) = self.deltas.last() {
            self.tail.push_str(&text);
            return;
        }
        self.settle_tail();
        self.deltas
            .push(Delta::Inserted(In::Any(Any::String(Arc::from(""))), None));
        self.tail = text;
""",
        ),
    ],
    ("docx_edit", "bridge/mod.rs"): [
        (
            """    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub note_numbering: Vec<crate::docx_layout::footnotes::SectionNoteNumbering>,
""",
            """    #[serde(skip_serializing_if = "no_note_numbering")]
    pub note_numbering: std::sync::Arc<Vec<crate::docx_layout::footnotes::SectionNoteNumbering>>,
""",
        ),
        (
            "fn hex_rgb(hex: &str)",
            """fn no_note_numbering(
    numbering: &std::sync::Arc<Vec<crate::docx_layout::footnotes::SectionNoteNumbering>>,
) -> bool {
    numbering.is_empty()
}

fn hex_rgb(hex: &str)""",
        ),
        # Page breaks in a row share one answer: each search went back over them all.
        (
            "    let mut section_mark_breaks = None;\n",
            "    let mut section_mark_breaks = None;\n"
            "    // The last page break of a row of them, and the answer they share.\n"
            "    let mut break_row: Option<(usize, bool)> = None;\n",
        ),
        (
            "                        LayoutBlock::ColumnBreak(ColumnBreakBlock {\n",
            """                        if let Some((last, _)) = &mut break_row
                            && *last + 1 == chunk_index
                        {
                            *last = chunk_index;
                        }
                        LayoutBlock::ColumnBreak(ColumnBreakBlock {
""",
        ),
        (
            """                            section_mark_ineligible: section_mark_ineligible(
                                txn,
                                chunks,
                                (chunk_index, story_index),
                                local.source.upgrade().as_deref(),
                                story_id,
                                &mut section_mark_breaks,
                            )
                            .then_some(true),
""",
            """                            section_mark_ineligible: {
                                let answer = match break_row {
                                    Some((last, answer)) if last + 1 == chunk_index => answer,
                                    _ => section_mark_ineligible(
                                        txn,
                                        chunks,
                                        (chunk_index, story_index),
                                        local.source.upgrade().as_deref(),
                                        story_id,
                                        &mut section_mark_breaks,
                                    ),
                                };
                                break_row = Some((chunk_index, answer));
                                answer.then_some(true)
                            },
""",
        ),
        (
            "fn hex_rgb(hex: &str) -> (u8, u8, u8) {\n",
            "fn hex_rgb(hex: &str) -> (u8, u8, u8) {\n"
            "    if !hex.is_ascii() {\n        return (0, 0, 0);\n    }\n",
        ),
        # Nothing drawn reads these, and each block copies them.
        (
            '        tag: map_string(values, "tag"),\n        alias: map_string(values, "alias"),\n'
            '        lock: map_string(values, "lock"),\n        checked',
            "        tag: None,\n        alias: None,\n        lock: None,\n        checked",
        ),
        # A text is cut in one walk, not from its start for each piece.
        (
            "    let inherited_hyperlink = inherited_hyperlink_style(attributes, env);\n"
            "    for pair in cuts.windows(2) {\n",
            "    let inherited_hyperlink = inherited_hyperlink_style(attributes, env);\n"
            "    let mut rest = text;\n    let mut walked = chunk_start;\n"
            "    for pair in cuts.windows(2) {\n",
        ),
        (
            "        let value = utf16_slice(text, start - chunk_start, end - chunk_start);\n",
            """        let split = rest
            .char_indices()
            .find(|(_, ch)| {
                if walked >= end {
                    return true;
                }
                walked += ch.len_utf16() as u32;
                false
            })
            .map_or(rest.len(), |(index, _)| index);
        let (value, after) = rest.split_at(split);
        let value = value.to_owned();
        rest = after;
""",
        ),
    ],
}
