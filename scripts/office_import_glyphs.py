"""A character the run's own face lacks is drawn from another registered face,
and one that no face has is listed (guard::missing_glyph).

PAIRS has the form of SUBSTITUTE in scripts/office-import.py. PowerPoint's
renderer has such a list upstream (register_fallback_font); Word's and Excel's
get one here.
"""

PAIRS = {
    "ooxml_text/src/font_store.rs": [
        (
            "    face_count: usize,\n    shape_cache: RefCell<ShapeCache>,\n",
            "    face_count: usize,\n"
            "    /// Faces drawn where a chain has no glyph: bold, italic, id.\n"
            "    glyph_fallbacks: Vec<(bool, bool, FontId)>,\n"
            "    shape_cache: RefCell<ShapeCache>,\n",
        ),
        (
            "            shape_cache: RefCell::default(),\n",
            "            glyph_fallbacks: Vec::new(),\n"
            "            shape_cache: RefCell::default(),\n",
        ),
        (
            "    pub fn take_base_latin_miss(&self) -> bool {\n",
            "    /// Draws what a chain lacks from `id` too, after those added before it.\n"
            "    pub fn add_glyph_fallback(&mut self, bold: bool, italic: bool, id: FontId) {\n"
            "        if !self.glyph_fallbacks.contains(&(bold, italic, id)) {\n"
            "            self.glyph_fallbacks.push((bold, italic, id));\n"
            "        }\n"
            "    }\n"
            "\n"
            "    /// The face added that has `ch`, of the nearest style.\n"
            "    fn glyph_fallback(&self, ch: char, bold: bool, italic: bool) -> Option<FontId> {\n"
            "        self.glyph_fallbacks\n"
            "            .iter()\n"
            "            .filter(|&&(.., id)| covered_character(self, id, ch).ok().flatten().is_some())\n"
            "            .min_by_key(|&&(b, i, _)| 2 * u8::from(b != bold) + u8::from(i != italic))\n"
            "            .map(|&(.., id)| id)\n"
            "    }\n"
            "\n"
            "    pub fn take_base_latin_miss(&self) -> bool {\n",
        ),
        (
            "        #[cfg(not(all()))]\n"
            "        let _ = (bold, italic);\n"
            "        if track && resolved.is_none() {\n",
            "        let resolved = resolved.or_else(|| self.glyph_fallback(ch, bold, italic));\n"
            "        if resolved.is_none() {\n"
            "            crate::shim::guard::missing_glyph(ch);\n"
            "        }\n"
            "        if track && resolved.is_none() {\n",
        ),
    ],
    "docx/src/font.rs": [
        (
            "impl Document {\n    pub fn register_font(\n",
            "impl Document {\n"
            "    /// Draws what a run's own faces lack from the face `id`, which\n"
            "    /// [`Self::register_font`] returned.\n"
            "    pub fn register_glyph_fallback(&mut self, bold: bool, italic: bool, id: u32) {\n"
            "        self.fonts\n"
            "            .get_mut()\n"
            "            .unwrap_or_else(PoisonError::into_inner)\n"
            "            .store\n"
            "            .add_glyph_fallback(bold, italic, exav_render_ooxml::ooxml_text::FontId::from_u32(id));\n"
            "    }\n"
            "\n"
            "    pub fn register_font(\n",
        ),
    ],
    "pptx_render/src/layout.rs": [
        (
            "                _ => self.coverage_face(face, character, bold, italic),\n",
            "                _ => {\n"
            "                    let found = self.coverage_face(face, character, bold, italic);\n"
            "                    if found.is_none() {\n"
            "                        exav_render_ooxml::shim::guard::missing_glyph(character);\n"
            "                    }\n"
            "                    found\n"
            "                }\n",
        ),
    ],
    "xlsx_raster/src/native.rs": [
        (
            "    pub fn face_count(&self) -> usize {\n",
            "    /// Draws what a run's own faces lack from this one too.\n"
            "    pub fn add_glyph_fallback(\n"
            "        &mut self,\n"
            "        bold: bool,\n"
            "        italic: bool,\n"
            "        data: Vec<u8>,\n"
            "    ) -> Result<(), String> {\n"
            "        // No family has this name: the key only holds the faces.\n"
            '        self.register_font("\\0", false, false, data, bold, italic)?;\n'
            '        if let Some(face) = self.chain("\\0", false, false).last()\n'
            "            && !self.stack.fallbacks.iter().any(|f| f.id == face.id)\n"
            "        {\n"
            "            let face = font::FontFace {\n"
            "                data: Arc::clone(&face.data),\n"
            "                ..*face\n"
            "            };\n"
            "            self.stack.fallbacks.push(face);\n"
            "        }\n"
            "        Ok(())\n"
            "    }\n"
            "\n"
            "    pub fn face_count(&self) -> usize {\n",
        ),
    ],
    "xlsx_raster/src/font_native.rs": [
        (
            "    pub(crate) cache: RefCell<GlyphCache>,\n}\n",
            "    pub(crate) cache: RefCell<GlyphCache>,\n"
            "    /// Faces drawn where a run's own have no glyph.\n"
            "    pub(crate) fallbacks: Vec<FontFace>,\n"
            "}\n"
            "\n"
            "/// The face at `index` of `faces` followed by the stack's fallbacks.\n"
            "fn face_at<'a>(faces: &'a [FontFace], stack: &'a FontStack, index: usize) -> Option<&'a FontFace> {\n"
            "    faces\n"
            "        .get(index)\n"
            "        .or_else(|| stack.fallbacks.get(index.checked_sub(faces.len())?))\n"
            "}\n"
            "\n"
            "/// Whether the face `id` draws every character of `cluster`.\n"
            "fn draws(store: &FontStore, id: FontId, cluster: &str) -> bool {\n"
            "    cluster.chars().all(|ch| {\n"
            "        ch.is_control()\n"
            "            || ch.is_whitespace()\n"
            "            || matches!(ch as u32, 0x200b..=0x200f | 0xfe00..=0xfe0f)\n"
            "            || store.glyph_id(id, ch).ok().flatten().is_some()\n"
            "    })\n"
            "}\n"
            "\n"
            "/// The index past `faces` of the fallback that draws `cluster`, of the\n"
            "/// nearest style; the embedded face goes first.\n"
            "fn fallback_index(faces: &[FontFace], stack: &FontStack, cluster: &str) -> usize {\n"
            "    if with_embedded(|face| draws(face.store, face.id, cluster)) {\n"
            "        return usize::MAX;\n"
            "    }\n"
            "    let (bold, italic) = faces.first().map_or((false, false), |f| (f.bold, f.italic));\n"
            "    let found = stack\n"
            "        .fallbacks\n"
            "        .iter()\n"
            "        .enumerate()\n"
            "        .filter(|(_, face)| draws(&stack.store, face.id, cluster))\n"
            "        .min_by_key(|(_, f)| 2 * u8::from(f.bold != bold) + u8::from(f.italic != italic));\n"
            "    match found {\n"
            "        Some((at, _)) => faces.len() + at,\n"
            "        None => {\n"
            "            cluster\n"
            "                .chars()\n"
            "                .for_each(exav_render_ooxml::shim::guard::missing_glyph);\n"
            "            usize::MAX\n"
            "        }\n"
            "    }\n"
            "}\n",
        ),
        (
            "        let index = faces\n"
            "            .iter()\n"
            "            .position(|face| {\n"
            "                cluster.chars().all(|ch| {\n"
            "                    ch.is_control()\n"
            "                        || ch.is_whitespace()\n"
            "                        || matches!(ch as u32, 0x200b..=0x200f | 0xfe00..=0xfe0f)\n"
            "                        || stack.store.glyph_id(face.id, ch).ok().flatten().is_some()\n"
            "                })\n"
            "            })\n"
            "            .unwrap_or(usize::MAX);\n",
            "        let index = faces\n"
            "            .iter()\n"
            "            .position(|face| draws(&stack.store, face.id, cluster))\n"
            "            .unwrap_or_else(|| fallback_index(faces, stack, cluster));\n",
        ),
        (
            "    match faces.get(index) {\n",
            "    match face_at(faces, stack, index) {\n",
        ),
        (
            "    if faces.is_empty() {\n        return measure_text(text, size);\n",
            "    if faces.is_empty() && (stack.fallbacks.is_empty() || text.is_ascii()) {\n"
            "        return measure_text(text, size);\n",
        ),
        (
            "    if run.faces.is_empty() {\n        with_embedded(|face| paint_text_face(pixmap, run, face));\n",
            "    if run.faces.is_empty() && (run.stack.fallbacks.is_empty() || run.text.is_ascii()) {\n"
            "        with_embedded(|face| paint_text_face(pixmap, run, face));\n",
        ),
        (
            "        let selected = run.faces.get(index);\n        let part = TextRun {\n",
            "        let selected = face_at(run.faces, run.stack, index);\n        let part = TextRun {\n",
        ),
        (
            "    with_face(run.faces, run.stack, 0, |face| {\n",
            "    let first = if run.faces.is_empty() { usize::MAX } else { 0 };\n"
            "    with_face(run.faces, run.stack, first, |face| {\n",
        ),
        (
            "            let selected = run.faces.get(index);\n            let advance",
            "            let selected = face_at(run.faces, run.stack, index);\n            let advance",
        ),
    ],
    "xlsx/src/workbook.rs": [
        (
            "                    .map_err(Error::Raster)?;\n"
            "            }\n"
            "            crate::xlsx_raster::render_png_with_fonts_and_images(display_list, &fonts, &images)\n",
            "                    .map_err(Error::Raster)?;\n"
            "                fonts\n"
            "                    .add_glyph_fallback(face.bold, face.italic, face.bytes.to_vec())\n"
            "                    .map_err(Error::Raster)?;\n"
            "            }\n"
            "            crate::xlsx_raster::render_png_with_fonts_and_images(display_list, &fonts, &images)\n",
        ),
    ],
}
