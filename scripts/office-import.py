#!/usr/bin/env python3
"""Write the module trees of the exav-render Office crates from BetterOffice sources.

    office-import.py SOURCE OUT

SOURCE holds the upstream crates, either as published (betteroffice-<name>-<version>
directories, e.g. a cargo registry) or as in the upstream repository (crates/<name>).
OUT must not exist. It receives a directory for each of our crates, holding one
directory per upstream crate, to be copied over crates/<crate>/src. The crate
roots and the other files of exav's own are never touched.

The changes made here are only mechanical: crate paths become module paths, outside
crates that are replaced become crate::shim paths, features become constants, and
test-only and disabled items are left out. Every other change is made by hand and
listed in crates/exav-render-ooxml/UPSTREAM.md; re-apply those after an import.
"""

import argparse
import importlib.util
import pathlib
import re
import sys
import tomllib

VERSION = "0.7.1"

# module name: (published name after "betteroffice-", repository directory)
CRATES = {
    "docx": ("docx", "betteroffice-docx"),
    "docx_edit": ("docx-edit", "docx-edit"),
    "docx_layout": ("docx-layout", "docx-layout"),
    "docx_parse": ("docx-parse", "docx-parse"),
    "docx_raster": ("docx-raster", "docx-raster"),
    "fonts": ("fonts", "betteroffice-fonts"),
    "ooxml_diff": ("ooxml-diff", "ooxml-diff"),
    "ooxml_drawingml": ("drawingml", "ooxml-drawingml"),
    "ooxml_metafile": ("metafile", "ooxml-metafile"),
    "ooxml_opc": ("opc", "ooxml-opc"),
    "ooxml_raster": ("ooxml-raster", "ooxml-raster"),
    "ooxml_text": ("ooxml-text", "ooxml-text"),
    "pptx": ("pptx", "betteroffice-pptx"),
    "pptx_edit": ("pptx-edit", "pptx-edit"),
    "pptx_parse": ("pptx-parse", "pptx-parse"),
    "pptx_raster": ("pptx-raster", "pptx-raster"),
    "pptx_render": ("pptx-render", "pptx-render"),
    "xlsx": ("xlsx", "betteroffice-xlsx"),
    "xlsx_calc": ("xlsx-calc", "xlsx-calc"),
    "xlsx_model": ("xlsx-model", "xlsx-model"),
    "xlsx_ops": ("xlsx-ops", "xlsx-ops"),
    "xlsx_parse": ("xlsx-parse", "xlsx-parse"),
    "xlsx_raster": ("xlsx-raster", "xlsx-raster"),
    "xlsx_render": ("xlsx-render", "xlsx-render"),
}

# The features the published crates resolve to for drawing (`raster` on the three
# top crates), which is what our copy is compared with.
FEATURES = {
    "docx": {"raster"},
    "docx_edit": {"base-latin"},
    "docx_layout": {"base-latin"},
    "docx_parse": {"default"},
    "docx_raster": {"base-latin", "default"},
    "ooxml_drawingml": {"chart", "default", "png", "tiff"},
    "ooxml_metafile": {"default", "svg"},
    "ooxml_opc": {"default"},
    "ooxml_raster": {"downscale", "svg"},
    "ooxml_text": {"base-latin"},
    "pptx": {"raster"},
    "pptx_edit": {"engine", "metafile-svg"},
    "xlsx": {"raster"},
    # `fonts` makes it draw with the caller's fonts, not an embedded one.
    "xlsx_raster": {"fonts"},
}

# As SUBSTITUTE, but on the upstream text, before disabled items are removed.
# Fonts embedded in a file are read without upstream's `fonts` feature, which
# brings its font manager.
PRESUBSTITUTE = {
    # The two types the reader takes from the font manager.
    ("fonts", "embedded.rs"): [
        (
            "use crate::{FontDefinition, FontError};\n",
            "pub struct FontDefinition {\n"
            "    pub family: String,\n"
            "    pub data: Vec<u8>,\n"
            "    pub bold: bool,\n"
            "    pub italic: bool,\n"
            "}\n"
            "\n"
            "#[derive(Debug)]\n"
            "pub enum FontError {\n"
            "    InvalidFontData(String),\n"
            "}\n",
        ),
    ],
    ("fonts", "lib.rs"): [
        ('#[cfg(feature = "manager")]\nmod embedded;\n', "mod embedded;\n"),
        (
            '#[cfg(feature = "manager")]\npub use embedded::embedded_font_definitions;\n',
            "pub use embedded::embedded_font_definitions;\n",
        ),
    ],
    ("docx", "document.rs"): [
        (
            '            #[cfg(feature = "fonts")]\n            document.load_embedded_fonts()?;\n',
            "            document.load_embedded_fonts()?;\n",
        ),
    ],
    ("docx", "font.rs"): [
        (
            '    #[cfg(feature = "fonts")]\n    pub(crate) fn load_embedded_fonts(',
            "    pub(crate) fn load_embedded_fonts(",
        ),
    ],
    ("pptx", "presentation.rs"): [
        (
            '#[cfg(feature = "fonts")]\nuse std::collections::HashSet;\n',
            "use std::collections::HashSet;\n",
        ),
        (
            '    #[cfg(feature = "fonts")]\n    embedded_fonts: HashSet<',
            "    embedded_fonts: HashSet<",
        ),
        (
            '            #[cfg(feature = "fonts")]\n            embedded_fonts: HashSet::new(),\n',
            "            embedded_fonts: HashSet::new(),\n",
        ),
        (
            '        #[cfg(feature = "fonts")]\n        let mut presentation = presentation;\n'
            '        #[cfg(feature = "fonts")]\n        presentation.load_embedded_fonts()?;\n',
            "        let mut presentation = presentation;\n"
            "        presentation.load_embedded_fonts()?;\n",
        ),
        (
            '    #[cfg(feature = "fonts")]\n    fn load_embedded_fonts(',
            "    fn load_embedded_fonts(",
        ),
        (
            "            self.primary_font_families\n"
            "                .insert(font.family.trim().to_lowercase());\n"
            "            self.registered_fonts.push(RegisteredFont {\n"
            "                family: font.family.trim().to_lowercase(),\n"
            "                bold: font.bold,\n"
            "                italic: font.italic,\n"
            "                id,\n"
            "                embedded: true,\n"
            "                fallback: false,\n"
            "            });\n",
            "",
        ),
        ("            let id = match self.renderer()", "            match self.renderer()"),
        ("                Ok(id) => id,\n", "                Ok(_) => {}\n"),
        (
            '        #[cfg(feature = "fonts")]\n        if self\n            .embedded_fonts\n',
            "        if self\n            .embedded_fonts\n",
        ),
    ],
}

# Text replaced in one file, in order, each of which must be there.
SUBSTITUTE = {
    # A comment naming another office suite.
    ("pptx_render", "image_effects.rs"): [
        (
            "fitted to what LibreOffice draws for the same\n/// brightness and contrast.",
            "fitted black box to another renderer for the\n/// same brightness and contrast.",
        ),
    ],
    # The embedded Carlito face is the caller's fallback instead.
    ("xlsx_raster", "font.rs"): [
        ('const FONT_BYTES: &[u8] = include_bytes!("../assets/Carlito-Regular.ttf");\n', ""),
        ("FONT_BYTES", "exav_render_ooxml::fallback::sheet()"),
    ],
    # All pages of a document from one layout (src/docx_pages.rs).
    ("docx", "lib.rs"): [
        ("\nmod error;\n", '\nmod error;\n#[path = "../docx_pages.rs"]\npub(crate) mod pages;\n'),
        # For src/docx_early.rs.
        ("\nmod font;\n", "\npub(crate) mod font;\n"),
        ("\nmod requirements;\n", "\npub(crate) mod requirements;\n"),
    ],
    # Word draws a link in its run's own colour.
    ("docx_layout", "display_list.rs"): [
        (
            "    if let Some(link) = &fmt.hyperlink\n"
            "        && link.no_default_style != Some(true)\n"
            "    {\n"
            '        return "#0563c1".to_string();\n'
            "    }\n",
            "",
        ),
        ('DEFAULT_FONT_FAMILY: &str = "Calibri";', 'DEFAULT_FONT_FAMILY: &str = "Times New Roman";'),
    ],
    # Text for which neither the document nor its styles name a font.
    ("docx_layout", "measure_blocks.rs"): [
        ("`defaults.fontFamily`, else Calibri.", "`defaults.fontFamily`, else Times New Roman."),
        ('.unwrap_or("Calibri")', '.unwrap_or("Times New Roman")'),
    ],
    ("docx_edit", "layout_request.rs"): [
        ('"fontFamily": "Calibri"}', '"fontFamily": "Times New Roman"}'),
    ],
    ("docx", "requirements.rs"): [
        ('.unwrap_or("Calibri")', '.unwrap_or("Times New Roman")'),
    ],
    # Line end sizes: upstream took its values from another program's source.
    ("pptx_render", "layout.rs"): [
        (
            "const LINE_END_MIN_BASE_PX: f32 = 0.7 / 25.4 * 96.0;\n",
            "// Measured in PDF files exported by PowerPoint. It has no sample of sm or of\n"
            "// diamond: these are exav's own, in proportion to the others.\n"
            "const LINE_END_MIN_BASE_PX: f32 = 2.0 / 72.0 * 96.0;\n",
        ),
        (
            "        width: base * line_end_scale(end.width.as_deref()),\n",
            "        width: base * line_end_width(&end.end_type, end.width.as_deref()),\n",
        ),
        (
            "fn line_end_scale(size: Option<&str>) -> f32 {\n"
            "    match size {\n"
            '        Some("sm") => 2.0,\n',
            "// An open arrow is wider than the filled ends.\n"
            "fn line_end_width(kind: &str, size: Option<&str>) -> f32 {\n"
            "    match (kind, size) {\n"
            '        ("arrow", Some("sm")) => 2.1,\n'
            '        ("arrow", Some("lg")) => 5.0,\n'
            '        ("arrow", _) => 3.5,\n'
            "        _ => line_end_scale(size),\n"
            "    }\n"
            "}\n"
            "\n"
            "fn line_end_scale(size: Option<&str>) -> f32 {\n"
            "    match size {\n"
            '        Some("sm") => 1.8,\n',
        ),
    ],
    ("pptx_raster", "lib.rs"): [
        (
            "builder.line_to(tx - ux * end.length * 0.6, ty - uy * end.length * 0.6);",
            "// The notch is two thirds of the length from the tip, as measured.\n"
            "            let notch = end.length * 2.0 / 3.0;\n"
            "            builder.line_to(tx - ux * notch, ty - uy * notch);",
        ),
    ],
    # Limits of our own must not send a document through a save and a reparse.
    # The second half of opening, for a document parsed from its first blocks.
    ("docx", "document.rs"): [
        ("self.dirty == Dirty::Clean && self.default_limits", "self.dirty == Dirty::Clean"),
        (
            "                limits,\n"
            "            )?;\n"
            "        crate::docx_parse::nesting::with_nesting_stack(nesting_depth, || {\n"
            "            let mut document = parsed.document;\n",
            "                limits,\n"
            "            )?;\n"
            "        Self::from_parsed(parsed, original_parts, nesting_depth, bytes, limits)\n"
            "    }\n"
            "\n"
            "    pub(crate) fn from_parsed(\n"
            "        parsed: crate::docx_parse::s9::S9WireEnvelope,\n"
            "        original_parts: Vec<(String, Vec<u8>)>,\n"
            "        nesting_depth: usize,\n"
            "        bytes: &[u8],\n"
            "        limits: &ParseLimits,\n"
            "    ) -> Result<Self> {\n"
            "        crate::docx_parse::nesting::with_nesting_stack(nesting_depth, || {\n"
            "            let mut document = parsed.document;\n",
        ),
    ],
    ("docx", "render_layout.rs"): [
        ("    fn seeded_display_list<T>(", "    pub(crate) fn seeded_display_list<T>("),
    ],
    # No editing: no undo, no state updates, a seed always takes client id 1.
    ("docx_edit", "lib.rs"): [
        ("\nmod seed;\n", "\nmod seed;\npub(crate) use seed::seed_preview_envelope;\n"),
        # No peers, so nothing is ever pending.
        (
            "        let txn = self.doc.transact();\n"
            "        txn.store().pending_update().is_some() || txn.store().pending_ds().is_some()\n",
            "        false\n",
        ),
        (
            "pub use undo::{DocUndoManager, UNDO_CAPTURE_TIMEOUT_MS, UNDO_DEPTH, "
            "UndoCaptureMode, UndoSession};",
            "pub use undo::UndoSession;",
        ),
        (
            "    pub fn encode_state_as_update_v1(&self) -> Vec<u8> {\n"
            "        deterministic::encode_state_as_update_v1(&self.doc.transact(), "
            "&StateVector::default())\n"
            "    }\n\n",
            "",
        ),
        (
            "The separator notes as a yrs v1 update for replicas without the source.",
            "The separator notes' paragraphs as JSON, seeded again where they are drawn.",
        ),
        (
            "        let scratch = EditingDoc::new(0);\n"
            "        seed::seed_blocks(\n"
            "            &scratch,\n"
            "            Some(source),\n"
            "            &stories\n"
            "                .iter()\n"
            "                .map(|(kind, paragraphs)| (kind.clone(), paragraphs.as_slice()))\n"
            "                .collect::<Vec<_>>(),\n"
            "        )?;\n"
            "        Ok(Some(scratch.encode_state_as_update_v1().into()))\n",
            "        let bytes = serde_json::to_vec(&stories).map_err(|error| error.to_string())?;\n"
            "        Ok(Some(bytes.into()))\n",
        ),
    ],
    # Peers' updates are read whole, and no state vector is read.
    ("pptx_edit", "lib.rs"): [
        # Seeded where it is drawn: no update is written and read back.
        (
            "        let baseline = {\n"
            "            let bootstrap = doc_with_client_id(BOOTSTRAP_CLIENT_ID);\n"
            "            deck::seed_doc(&bootstrap, &package, &fingerprint)?;\n"
            "            bootstrap\n"
            "                .transact()\n"
            "                .encode_state_as_update_v1(&StateVector::default())\n"
            "        };\n"
            "        let doc = session_doc(client_id);\n"
            "        hydrate_doc_owned(&doc, baseline)?;\n",
            "        let doc = doc_with_client_id(BOOTSTRAP_CLIENT_ID);\n"
            "        deck::seed_doc(&doc, &package, &fingerprint)?;\n"
            "        {\n"
            "            let mut txn = doc.transact_mut();\n"
            "            txn.get_or_insert_array(SLIDE_ORDER);\n"
            "            for root in [META, SLIDES, SHAPES, STORIES, COMMENTS] {\n"
            "                txn.get_or_insert_map(root);\n"
            "            }\n"
            "        }\n",
        ),
        (
            "use exav_render_ooxml::shim::yrs::updates::decoder::{Decode, Decoder, DecoderV1};",
            "use exav_render_ooxml::shim::yrs::updates::decoder::Decode;",
        ),
        (
            "    let mut decoder = DecoderV1::from(bytes);\n"
            "    let update = Update::decode(&mut decoder).map_err(|error| error.to_string())?;\n"
            "    if !decoder\n"
            "        .read_to_end()\n"
            "        .map_err(|error| error.to_string())?\n"
            "        .is_empty()\n"
            "    {\n"
            "        return Err(\"update contains trailing bytes\".to_owned());\n"
            "    }\n"
            "    Ok(update)\n",
            "    Update::decode_v1(bytes).map_err(|error| error.to_string())\n",
        ),
        (
            "    validate_state_vector_entry_count(bytes)?;\n"
            "    let mut decoder = DecoderV1::from(bytes);\n"
            "    let state_vector = StateVector::decode(&mut decoder)"
            ".map_err(|error| error.to_string())?;\n"
            "    if !decoder\n"
            "        .read_to_end()\n"
            "        .map_err(|error| error.to_string())?\n"
            "        .is_empty()\n"
            "    {\n"
            "        return Err(\"state vector contains trailing bytes\".to_owned());\n"
            "    }\n"
            "    Ok(state_vector)\n",
            "    validate_state_vector_entry_count(bytes)?;\n"
            "    Err(\"state vectors are not read\".to_owned())\n",
        ),
    ],
    # The shim's branch handle is not `Copy`.
    ("pptx_edit", "source_run_properties.rs"): [
        ("TextRef::from(offset.branch)\n", "TextRef::from(offset.branch.clone())\n"),
    ],
    # The shim's errors are its own.
    ("xlsx", "authority.rs"): [
        ("Any::from_json(self.read_string()?)\n", "Ok(Any::from_json(self.read_string()?)?)\n"),
    ],
    ("pptx_edit", "staging.rs"): [
        (
            "    txn.store().pending_update().is_some() || txn.store().pending_ds().is_some()\n",
            "    let _ = txn;\n    false\n",
        ),
    ],
    ("docx_edit", "ops/mod.rs"): [
        (
            "if !txn.insert_set().is_empty() || !txn.delete_set().is_empty() {",
            "if txn.state_vector() != *txn.before_state() || !txn.delete_set().is_empty() {",
        ),
    ],
    ("docx_edit", "engine.rs"): [
        (
            "            scratch\n"
            "                .load_state_v1(&state)\n"
            "                .map_err(|error| error.to_string())?;\n",
            "            let stories: Vec<(String, Vec<serde_json::Value>)> =\n"
            "                serde_json::from_slice(&state).map_err(|error| error.to_string())?;\n"
            "            let stories: Vec<_> = stories\n"
            "                .iter()\n"
            "                .map(|(kind, paragraphs)| (kind.clone(), paragraphs.as_slice()))\n"
            "                .collect();\n"
            "            crate::docx_edit::seed::seed_blocks(\n"
            "                &scratch,\n"
            "                self.doc.source_metadata().as_deref(),\n"
            "                &stories,\n"
            "            )?;\n",
        ),
    ],
    ("docx_edit", "seed.rs"): [
        (
            "    if fresh_seed && document.client_id() != 1 {\n"
            "        let base = EditingDoc::new(1);\n"
            "        seed_stories_with_limits(&base, bytes, limits)?;\n"
            "        begin_seeded_opening(&base, Some(generation), true);\n"
            "        let source = base.source.lock().unwrap().take().expect(\"DOCX source\");\n"
            "        let metadata = base.metadata.lock().unwrap().take().expect(\"DOCX metadata\");\n"
            "        let mut metadata = Arc::try_unwrap(metadata)\n"
            "            .map_err(|_| \"seeded DOCX metadata is still shared\".to_owned())?;\n"
            "        document\n"
            "            .apply_verbatim_v1(&base.encode_state_as_update_v1())\n"
            "            .map_err(|error| error.to_string())?;\n"
            "        document.ids.adopt(&base.ids);\n"
            "        metadata.watch_comments(document);\n"
            "        document.retain_source(source);\n"
            "        *document.media.lock().unwrap() = base.media.lock().unwrap().take();\n"
            "        document.set_media_sources(base.media_sources());\n"
            "        document.package_depth.set(base.package_depth.get());\n"
            "        document.install_source(metadata, 0);\n"
            "        document.mark_seeded();\n"
            "        return Ok(());\n"
            "    }\n",
            "    if fresh_seed && document.client_id() != 1 {\n"
            "        return Err(\"a document is seeded under client id 1\".to_owned());\n"
            "    }\n",
        ),
    ],
    # A cut of the body is made even where upstream refuses one.
    ("docx_parse", "s9.rs"): [
        (
            "    pub source_ordinals: bool,\n}",
            "    pub source_ordinals: bool,\n"
            "    pub cut_any_body: bool,\n}",
        ),
        (
            "            source_ordinals: false,\n",
            "            source_ordinals: false,\n            cut_any_body: false,\n",
        ),
        ("if cut.refused {", "if cut.refused && !options.cut_any_body {"),
        (
            "if body_blocks.is_some() && ",
            "if body_blocks.is_some() && !options.cut_any_body && ",
        ),
    ],
    # Prices of an SVG, measured with the stand-in for tiny-skia that draws it.
    ("ooxml_raster", "svg/cost.rs"): [
        (
            "about 20 ns.\nconst PATTERN_WORK: f64 = 6.0;",
            "about 40 ns.\nconst PATTERN_WORK: f64 = 10.0;",
        ),
        (
            "about 25 ns.\nconst IMAGE_WORK: f64 = 7.0;",
            "about 32 ns.\nconst IMAGE_WORK: f64 = 8.0;",
        ),
        ("const DASH_WORK: f64 = 128.0;", "const DASH_WORK: f64 = 384.0;"),
        (
            "/// Per piece the stroker emits, as [`super::VERB_NS`] prices it.\n"
            "const VERB_WORK: f64 = 8.0;",
            "/// Per piece the stroker emits: about 1200 ns where curves are tight.\n"
            "const VERB_WORK: f64 = 300.0;",
        ),
    ],
    ("ooxml_raster", "svg/geometry.rs"): [
        (
            "inner outlines it builds and the path it joins them into, at most 43\n"
            "/// measured over a million pieces.\n"
            "pub(super) const OUTLINE_VERB_BYTES: f64 = 48.0;",
            "inner outlines it builds and the path it joins them into, at most 300\n"
            "/// measured over stroked cubics.\n"
            "pub(super) const OUTLINE_VERB_BYTES: f64 = 300.0;",
        ),
    ],
    # What is left out of an SVG picture leaves the result partial.
    ("ooxml_raster", "svg/sanitize.rs"): [
        (
            "    if parent == Fate::Undrawn || UNDRAWN.contains(&name)",
            '    if matches!(name, "text" | "tspan" | "image") {\n'
            "        crate::shim::guard::left_out(crate::shim::guard::Reason::LeftOut);\n"
            "    }\n"
            "    if parent == Fate::Undrawn || UNDRAWN.contains(&name)",
        ),
    ],
    ("docx", "render.rs"): [
        ("    fn render_display_list_scaled(", "    pub(crate) fn render_display_list_scaled("),
    ],
    ("docx", "font.rs"): [
        ('DEFAULT_LAYOUT_FAMILY: &str = "Calibri";', 'DEFAULT_LAYOUT_FAMILY: &str = "Times New Roman";'),
        ("#[cfg_attr(any(), derive(Clone))]\npub(crate) struct Substituted",
         "#[derive(Clone)]\npub(crate) struct Substituted"),
    ],
    # `render_shaping` without unsafe: the shim's face owns what it reads.
    ("ooxml_text", "font_store.rs"): [
        (
            "unsafe { std::slice::from_raw_parts(data.as_ptr(), data.len()) };",
            "&data;",
        ),
        (
            "unsafe { std::slice::from_raw_parts(bytes.as_ptr(), bytes.len()) };",
            "&bytes;",
        ),
        ("let pinned: &'static [u8] =\n            &data;", "let pinned: &[u8] =\n            &data;"),
        ("let pinned: &'static [u8] =\n            &bytes;", "let pinned: &[u8] =\n            &bytes;"),
    ],
    # The bytes it zero-filled, without unsafe.
    ("ooxml_opc", "source_bytes.rs"): [
        ("bytes: unsafe { self.bytes.assume_init() },", "bytes: vec![0; self.bytes.len()].into(),"),
    ],
    # Upstream's example names upstream's crates: not one to compile.
    ("xlsx_calc", "lib.rs"): [("//! ```\n//! use ", "//! ```text\n//! use ")],
    # One more `AsRef` in the build leaves the type open.
    ("xlsx_ops", "remap.rs"): [
        ("element.as_ref().as_ptr()", "element.as_ptr()"),
    ],
    ("xlsx_parse", "write.rs"): [
        ("element.as_ref().as_ptr()", "element.as_ptr()"),
        # The shim's writer takes a borrowed name.
        ('w.create_element(format!("a:{slot}"))', 'w.create_element(&format!("a:{slot}"))'),
    ],
    ("xlsx_parse", "write/views.rs"): [("element.as_ref().as_ptr()", "element.as_ptr()")],
    ("xlsx_parse", "styles.rs"): [("text.as_ref().iter()", "text.iter()")],
    # Caller faces, without the bundled font manager the `fonts` feature needs.
    ("xlsx", "workbook.rs"): [
        (
            """        let substitutions =
            crate::xlsx::embedded_report::embedded_report(display_list, policy, |_, _, _, _| false)?;
""",
            """        let substitutions = crate::xlsx::embedded_report::embedded_report(
            display_list,
            policy,
            |family, bold, italic, _| {
                faces.unwrap_or_default().iter().any(|face| {
                    face.family.eq_ignore_ascii_case(family)
                        && (face.bold, face.italic) == (bold, italic)
                })
            },
        )?;
""",
        ),
        (
            """            if let Some(face) = faces.and_then(<[_]>::first) {
                return Err(Error::FontUnavailable {
                    family: face.family.to_owned(),
                });
            }
            crate::xlsx_raster::render_png_with_images(display_list, &images).map_err(Error::Raster)?
""",
            """            let mut fonts = crate::xlsx_raster::RasterFonts::default();
            for face in faces.unwrap_or_default() {
                fonts
                    .register_font(
                        face.family,
                        face.bold,
                        face.italic,
                        face.bytes.to_vec(),
                        face.bold,
                        face.italic,
                    )
                    .map_err(Error::Raster)?;
            }
            crate::xlsx_raster::render_png_with_fonts_and_images(display_list, &fonts, &images)
                .map_err(Error::Raster)?
""",
        ),
    ],
}

# What nothing drawing reaches, as scripts/office-prune.py found it.
DROP_LIST = pathlib.Path(__file__).with_name("office-import-drop.txt")

# Outside crates whose calls go to a module of ours under src/shim.
SHIMS = [
    "i_overlay",
    "image",
    "jpeg_decoder",
    "libm",
    "quick_xml",
    "resvg",
    "rustybuzz",
    "ryu_js",
    "sha2",
    "stacker",
    "tiff",
    "tiny_skia",
    "wuff",
    "yrs",
    "zip",
]

# Modules that upstream compiles and nothing here can use.
DROP_MODS = {
    # A zstd decoder for upstream's font packs, which are not taken.
    "fonts": {"rust_zstd"},
    # The browser editor's typing model.
    "ooxml_text": {"echo"},
}

# Files written anew. TIFF pictures are read by shim::tiff, so what is left of
# upstream's decoder is the limits.
REWRITTEN = {
    ("pptx_edit", "undo.rs"): """\
//! Undo is left out: nothing is edited.

use exav_render_ooxml::shim::yrs::Doc;

use crate::pptx_edit::EditResult;

#[derive(Default, serde::Serialize)]
pub struct HistoryReceipt;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UndoCaptureMode {
    Auto,
    Manual,
}

pub struct DeckUndoManager;

impl DeckUndoManager {
    pub(crate) fn new(_: &Doc, _: u64) -> EditResult<Self> {
        Ok(Self)
    }

    pub(crate) fn tracked_tables(&self) -> std::iter::Empty<&String> {
        std::iter::empty()
    }

    pub(crate) fn drop_table(&mut self, _: &Doc, _: &str) -> EditResult<()> {
        Ok(())
    }

    pub(crate) fn track_table<A, B>(&mut self, _: A, _: B) {}

    pub(crate) fn adopt_tables<A>(&mut self, _: A) {}

    pub(crate) fn assert_replay_capture(&self) -> EditResult<()> {
        Ok(())
    }

    pub(crate) fn diagnostics(&self) -> (usize, usize) {
        (0, 0)
    }

    pub(crate) fn ever_kept(&self) -> bool {
        false
    }

    pub(crate) fn undo(&mut self) -> bool {
        false
    }

    pub(crate) fn redo(&mut self) -> bool {
        false
    }

    pub(crate) fn clear(&mut self) {}

    pub(crate) fn can_undo(&self) -> bool {
        false
    }

    pub(crate) fn can_redo(&self) -> bool {
        false
    }

    pub(crate) fn capture_mode(&self) -> UndoCaptureMode {
        UndoCaptureMode::Auto
    }

    pub(crate) fn set_capture_mode(&mut self, _: UndoCaptureMode) {}

    pub(crate) fn add_undo_barrier(&mut self) {}
}

impl crate::pptx_edit::DeckSession {
    pub fn history_step(&self, _redo: bool) -> EditResult<HistoryReceipt> {
        Ok(HistoryReceipt)
    }

    pub(crate) fn with_undo_capture<T>(
        &self,
        operation: impl FnOnce() -> EditResult<T>,
    ) -> EditResult<T> {
        operation()
    }

    pub(crate) fn enable_history_receipts(&self) -> EditResult<()> {
        Ok(())
    }
}
""",
    ("pptx_edit", "remote_cleanup.rs"): """\
//! There are no peers.

#[derive(Clone, Default)]
pub(crate) struct RemoteDeletions;
""",
    ("docx_edit", "deterministic.rs"): "//! Encoding is left out: drawing writes no updates.\n",
    ("docx_edit", "update_chunks.rs"): "//! Syncing is left out.\n",
    ("docx_edit", "ops/embed.rs"): "//! Editing is left out.\n",
    ("docx_edit", "undo.rs"): """\
//! Undo is left out: nothing is edited.

#[derive(Default)]
pub struct UndoSession;
""",
    ("docx_edit", "remote_cleanup.rs"): """\
//! Updates are applied as they are: there are no peers.

use exav_render_ooxml::shim::yrs::error::UpdateError;
use exav_render_ooxml::shim::yrs::{IdSet, TransactionMut, Update};

#[derive(Default)]
pub(crate) struct RemoteDeletions;

impl RemoteDeletions {
    pub(crate) fn integrate<'doc>(&self, txn: TransactionMut<'doc>) -> RemoteIntegration<'doc> {
        RemoteIntegration { txn }
    }
}

pub(crate) struct RemoteIntegration<'doc> {
    txn: TransactionMut<'doc>,
}

impl RemoteIntegration<'_> {
    pub(crate) fn carry(&mut self, _: &IdSet) {}

    pub(crate) fn apply_update(&mut self, update: Update) -> Result<(), UpdateError> {
        self.txn.apply_update(update)
    }
}
""",
    ("ooxml_drawingml", "media.rs"): """\
//! TIFF pictures, read by `shim::tiff`, and the limits on pictures.

pub use crate::shim::tiff::{decode_tiff_png, tiff_bounded_pixels, tiff_transcode_cost};

pub const MAX_IMAGE_PIXELS: u64 = 33_554_432;
pub const MAX_IMAGE_BYTES: u64 = 268_435_456;
pub const MAX_TIFF_BYTES: u64 = 32 * 1024 * 1024;
""",
}

# Apache-2.0 section 4(b): a changed file says so.
HEADER = (
    "// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items):"
    " see exav-render-ooxml's UPSTREAM.md.\n"
)

MODULE_OF = {name: name for name in CRATES}
MODULE_OF["betteroffice_fonts"] = "fonts"
MODULE_OF["betteroffice_docx"] = "docx"
MODULE_OF["betteroffice_pptx"] = "pptx"
MODULE_OF["betteroffice_xlsx"] = "xlsx"
MODULE_OF["base_latin"] = "base_latin"


# The crate each module goes into. One crate of everything takes rustc more
# memory than a CI runner has.
def crate_dir(module):
    if module.startswith("docx"):
        return "exav-render-docx"
    if module.startswith("pptx"):
        return "exav-render-pptx"
    if module.startswith("xlsx"):
        return "exav-render-xlsx"
    return "exav-render-ooxml"


TOKEN = re.compile(
    r"""
      (?P<line>//[^\n]*)
    | (?P<block>/\*)
    | (?P<raw>(?<![A-Za-z0-9_])[bc]?r(?P<hashes>\#*)"(?:.|\n)*?"(?P=hashes))
    | (?P<str>(?:(?<![A-Za-z0-9_])[bc])?"(?:[^"\\]|\\(?:.|\n))*")
    | (?P<char>'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)|[^'\\\n])')
    """,
    re.VERBOSE,
)


def segments(text):
    """Split Rust source into (kind, text) pieces: code, comment, str."""
    out, pos = [], 0
    while True:
        m = TOKEN.search(text, pos)
        if not m:
            out.append(("code", text[pos:]))
            return out
        out.append(("code", text[pos : m.start()]))
        end = m.end()
        kind = m.lastgroup
        if m["block"]:
            depth = 1
            while depth:
                n = re.compile(r"/\*|\*/").search(text, end)
                depth += 1 if n[0] == "/*" else -1
                end = n.end()
            kind = "comment"
        elif m["line"]:
            kind = "comment"
        else:
            kind = "str"
        out.append((kind, text[m.start() : end]))
        pos = end


def masked(text):
    """`text` with comments and literals blanked, same length."""
    return "".join(
        t if k == "code" else re.sub(r"[^\n]", " ", t) for k, t in segments(text)
    )


def matching(mask, start):
    depth = 0
    for i in range(start, len(mask)):
        if mask[i] in "([{":
            depth += 1
        elif mask[i] in ")]}":
            depth -= 1
            if depth == 0:
                return i
    raise ValueError("unbalanced")


def split_args(expr):
    parts, depth, cur = [], 0, ""
    for ch in expr:
        depth += ch == "("
        depth -= ch == ")"
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    return [p.strip() for p in parts if p.strip()]


def evaluate(expr, features):
    """True, False, or None when it depends on the target."""
    expr = expr.strip()
    m = re.match(r"(all|any|not)\s*\((.*)\)$", expr, re.DOTALL)
    if m:
        values = [evaluate(a, features) for a in split_args(m[2])]
        if m[1] == "not":
            return None if values[0] is None else not values[0]
        stop = m[1] == "any"
        if stop in values:
            return stop
        return None if None in values else not stop
    if expr == "test":
        return False
    m = re.match(r'feature\s*=\s*"([^"]*)"$', expr)
    if m:
        return m[1] in features
    return None


ITEM = re.compile(
    r"(?:pub\s*(?:\([^)]*\))?\s*)?(?:(?:unsafe|async)\s+)?"
    r"(mod|fn|use|struct|enum|impl|const|static|type|trait|extern|macro_rules!)(?![A-Za-z0-9_])"
)


def item_end(mask, start, keyword):
    """The end of the item whose keyword is matched at `start`."""
    i = start
    semi_only = keyword in ("use", "static", "type") or (
        keyword == "const" and not re.match(r"[\w\s()]*\bfn\b", mask[start : start + 80])
    )
    while i < len(mask):
        c = mask[i]
        if c == ";":
            return i + 1
        if c in "([":
            i = matching(mask, i)
        elif c == "{":
            i = matching(mask, i)
            if not semi_only:
                return i + 1
        i += 1
    raise ValueError("item without end")


def with_leading(text, start, end, mask=None):
    """The span of an item, widened to its attributes, doc comments and blank line."""
    mask = masked(text) if mask is None else mask
    start = text.rfind("\n", 0, start) + 1
    while start > 0:
        previous = text.rfind("\n", 0, start - 1) + 1
        if text[previous:start].lstrip().startswith("//"):
            start = previous
            continue
        # An attribute may run over several lines: walk back to its bracket.
        last = len(mask[:start].rstrip()) - 1
        if last < 0 or mask[last] != "]" or text[previous:start].strip() == "":
            break
        depth, i = 0, last
        while i >= 0:
            depth += (mask[i] == "]") - (mask[i] == "[")
            if depth == 0:
                break
            i -= 1
        if i < 1 or mask[i - 1] != "#":
            break
        start = text.rfind("\n", 0, i) + 1
    while end < len(text) and text[end] == "\n":
        end += 1
    return start, end


def substitute(text, pairs, path):
    for old, new in pairs:
        if isinstance(old, tuple):
            # All from the one place that starts as `old[0]` to the next `old[1]`.
            first, last = old
            if text.count(first) != 1:
                raise SystemExit(f"{path}: not once {first!r}")
            start = text.index(first)
            end = text.find(last, start + len(first))
            if end < 0:
                raise SystemExit(f"{path}: no {last!r} after {first!r}")
            text = text[:start] + new + text[end + len(last) :]
            continue
        if old not in text:
            raise SystemExit(f"{path}: no {old!r}")
        text = text.replace(old, new)
    return text


HEAD = re.compile(
    r"(?m)^[ \t]*(?:pub(?:\s*\([^)]*\))?\s+)?"
    r"(?:(?:const(?=\s+(?:unsafe\s+)?fn)|unsafe|async|extern(?=\s+fn))\s+)*"
    r"(fn|struct|enum|union|type|trait|impl|mod|static|const|use|macro_rules!|extern(?=\s*\{))"
    r"(?![A-Za-z0-9_!])"
    r"\s*(?:mut\s+)?"
)


def items(text, mask=None, start=0, end=None, prefix=""):
    """(key, keyword, start, end, name offset) of the items of `text`, and of
    those inside its modules, impls and traits. The key names an item whatever
    line it is on."""
    mask = masked(text) if mask is None else mask
    end = len(mask) if end is None else end
    pos = start
    while True:
        m = HEAD.search(mask, pos, end)
        if not m:
            return
        keyword = m[1]
        stop = item_end(mask, m.start(1), keyword)
        brace = mask.find("{", m.end(), stop)
        if keyword == "impl":
            label = " ".join(text[m.start(1) : brace].split())
        elif keyword == "use":
            label = " ".join(text[m.start(1) : stop].split())
        else:
            name = re.compile(r"\w+").match(mask, m.end())
            label = f"{keyword} {name[0] if name else ''}"
        key = prefix + label.strip()
        yield key, keyword, m.start(), stop, m.end()
        if keyword in ("mod", "impl", "trait") and brace >= 0:
            yield from items(text, mask, brace + 1, stop - 1, key + " / ")
        pos = stop


def split_top(text):
    parts, depth, cur = [], 0, ""
    for c in text:
        depth += c == "{"
        depth -= c == "}"
        if c == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += c
    return [p.strip() for p in [*parts, cur] if p.strip()]


def prune_use(tree, names, parent=""):
    """A use tree without the entries that bind one of `names`, or None."""
    if tree.endswith("}"):
        head, _, body = tree.partition("{")
        path = head.rstrip(":").split("::")[-1] or parent
        kept = [prune_use(p, names, path) for p in split_top(body[:-1])]
        kept = [p for p in kept if p is not None]
        return f"{head}{{{', '.join(kept)}}}" if kept else None
    words = tree.split()
    leaf = words[0].split("::")[-1]
    if leaf == "self":
        leaf = words[0].split("::")[-2] if "::" in words[0] else parent
    # An alias is dropped under its own name or that of what it renames.
    bound = words[-1] if len(words) > 2 else leaf
    return None if bound in names or leaf in names else tree


def apply_drops(text, drops):
    """Remove the items `drops` names by key; `use:Name` removes an import."""
    names = {d[4:] for d in drops if d.startswith("use:")}
    cuts = []
    mask = masked(text)
    for key, keyword, start, end, _ in items(text, mask):
        if cuts and start < cuts[-1][1]:
            continue
        if key in drops:
            cuts.append((*with_leading(text, start, end, mask), ""))
        elif keyword == "use" and names:
            m = re.compile(r"([ \t]*(?:pub(?:\([^)]*\))?\s+)?use\s+)(.*);$", re.DOTALL).match(
                text, start, end
            )
            if m:
                tree = prune_use(m[2].strip(), names)
                if tree is None:
                    cuts.append((*with_leading(text, start, end, mask), ""))
                elif tree != m[2].strip():
                    cuts.append((start, end, f"{m[1]}{tree};"))
    for start, end, new in reversed(cuts):
        text = text[:start] + new + text[end:]
    return text


def read_drops(path):
    drops = {}
    if path.exists():
        for line in path.read_text().splitlines():
            if line and not line.startswith("#"):
                file, _, key = line.partition("\t")
                drops.setdefault(file, set()).add(key)
    return drops


def drop_items(text, features, drop_mods):
    """Remove the items that are never compiled: test-only and disabled ones."""
    while True:
        mask = masked(text)
        cut = None
        for m in re.finditer(r"#\[cfg\(", mask):
            close = matching(mask, m.start() + 1)
            expr = text[m.end() : close - 1]
            if evaluate(expr, features) is not False:
                continue
            i = close + 1
            while True:
                i += len(mask[i:]) - len(mask[i:].lstrip())
                if mask.startswith("#[", i):
                    i = matching(mask, i + 1) + 1
                else:
                    break
            item = ITEM.match(mask, i)
            if item:
                cut = (m.start(), item_end(mask, item.start(1), item[1]))
                break
        if cut is None and drop_mods:
            # The declaration, and what is re-exported from the module.
            names = "|".join(drop_mods)
            found = re.search(
                rf"(?m)^[ \t]*(?:pub(?:\([^)]*\))? )?(?:mod (?:{names});|use (?:{names})::(?:\{{[^}}]*\}}|[\w*]+);)",
                mask,
            )
            if found:
                cut = found.span()
        if cut is None:
            return text
        start, end = with_leading(text, *cut)
        text = text[:start] + text[end:]


def rewrite(text, module, deps, features):
    def constant(m):
        return "all()" if m[1] in features else "any()"

    # Features and `test` inside cfg expressions.
    mask = masked(text)
    spans = []
    for m in re.finditer(r"\b(?:cfg|cfg_attr|cfg!)\s*\(", mask):
        spans.append((m.end() - 1, matching(mask, m.end() - 1) + 1))
    for start, end in reversed(spans):
        body = re.sub(r'feature\s*=\s*"([^"]*)"', constant, text[start:end])
        body = re.sub(r'(?<![\w="])test(?![\w"])', "any()", body)
        # The browser branches need JavaScript: wasm32 runs the native ones.
        body = re.sub(r'target_arch\s*=\s*"wasm32"', "any()", body)
        text = text[:start] + body + text[end:]

    def root(other):
        if crate_dir(other) == crate_dir(module):
            return "crate"
        # Only the base is depended on.
        return "exav_render_ooxml"

    names = {}
    for dep in deps:
        if dep in MODULE_OF:
            names[dep] = f"{root(MODULE_OF[dep])}::{MODULE_OF[dep]}"
        elif dep in SHIMS:
            names[dep] = f"{root('shim')}::shim::{dep}"

    def code(piece):
        piece = re.sub(r"\$crate::", f"$crate::{module}::", piece)
        piece = re.sub(r"(?<![\w$])crate::", f"crate::{module}::", piece)
        for name, path in names.items():
            piece = re.sub(rf"(?<![\w:])(?:::)?{name}(?=::)", path, piece)
            piece = re.sub(rf"(?<![\w:])::{name}(?=::)", path, piece)
            piece = re.sub(
                rf"\b(use\s+)(?:::)?{name}(?=\s*(?:;|as\s))", rf"\g<1>{path}", piece
            )
        return piece

    def literal(piece):
        # Paths named in serde attributes.
        m = re.fullmatch(r'"(\w+)((?:::\w+)+)"', piece)
        if m and m[1] == "crate":
            return f'"crate::{module}{m[2]}"'
        if m and m[1] in names:
            return f'"{names[m[1]]}{m[2]}"'
        return piece

    out = []
    for kind, piece in segments(text):
        if kind == "code":
            out.append(code(piece))
        elif kind == "str":
            out.append(literal(piece))
        else:
            out.append(piece)
    text = "".join(out)

    # An exported macro would be named from the crate root, which a path cannot do
    # for one of the same crate: it stays in its module instead.
    for macro in re.findall(r"(?m)^#\[macro_export\]\nmacro_rules! (\w+)", text):
        text = text.replace(f"#[macro_export]\nmacro_rules! {macro}", f"macro_rules! {macro}")
        if f"\npub(crate) use {macro};\n" not in text:
            text += f"\npub(crate) use {macro};\n"
    # Modules of a crate are not exported, so neither can a name for one be.
    text = re.sub(r"(?m)^pub use (crate::\w+(?: as \w+)?;)", r"pub(crate) use \1", text)
    text = re.sub(r"(?<![\w:])alloc::", "std::", text)
    text = text.replace('env!("CARGO_PKG_VERSION")', f'"{VERSION}"')
    text = re.sub(r"(?m)^(pub )?extern crate alloc;\n", "", text)
    # Attributes only a crate root takes.
    text = re.sub(r"(?m)^#!\[(?:no_std|recursion_limit[^\]]*)\]\n", "", text)
    text = re.sub(r"(?m)^#!\[cfg_attr\([^\n]*no_std[^\n]*\)\]\n", "", text)
    return text


def dependencies(manifest):
    data = tomllib.loads(manifest.read_text())
    tables = [data.get("dependencies", {})]
    tables += [t.get("dependencies", {}) for t in data.get("target", {}).values()]
    return {key.replace("-", "_") for table in tables for key in table}


def module_files(src, rel, text):
    """The files the `mod x;` declarations of `text` (the file `rel`) name."""
    if rel.name in ("lib.rs", "mod.rs"):
        base = rel.parent
    else:
        base = rel.parent / rel.stem
    mask = masked(text)
    for m in re.finditer(r"(?<![\w.])mod\s+(\w+)\s*;", mask):
        named = re.search(
            r'#\[path\s*=\s*"([^"]+)"\]\s*(?:pub(?:\([^)]*\))?\s*)?$', text[: m.start()]
        )
        candidates = (base / f"{m[1]}.rs", base / m[1] / "mod.rs")
        if named:
            candidates = (rel.parent / named[1],)
        for candidate in candidates:
            if (src / candidate).is_file():
                yield candidate
                break
        else:
            line = mask.count("\n", 0, m.start()) + 1
            raise SystemExit(f"{src / rel}:{line}: no file for mod {m[1]}")


def copy_data(text, source, target, root):
    """Copy the files `text` includes by a path relative to itself."""
    for m in re.finditer(r'include_(?:str|bytes)!\(\s*"([^"]+)"', text):
        data = source.parent / m[1]
        out = target.parent / m[1]
        if not data.is_file():
            raise SystemExit(f"{source}: no {m[1]}")
        if not out.resolve().is_relative_to(root.resolve()):
            raise SystemExit(f"{source}: {m[1]} is outside the crate's sources")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data.read_bytes())


def find_crate(source, published, repository):
    for path in (
        source / f"betteroffice-{published}-{VERSION}",
        source / "crates" / repository,
        source / repository,
    ):
        if (path / "src").is_dir():
            return path
    raise SystemExit(f"{source}: no crate {repository}")


def extra_pairs():
    """The PAIRS of the office_import_*.py files beside this one, each in the
    form of SUBSTITUTE, to apply after it."""
    pairs = {}
    for path in sorted(pathlib.Path(__file__).parent.glob("office_import_*.py")):
        spec = importlib.util.spec_from_file_location(path.stem, path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for key, added in module.PAIRS.items():
            if isinstance(key, str):
                key = tuple(key.split("/src/", 1))
            pairs.setdefault(key, []).extend(added)
    return pairs


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("source", type=pathlib.Path)
    parser.add_argument("out", type=pathlib.Path)
    parser.add_argument(
        "--no-safety",
        action="store_true",
        help="leave out the PAIRS of office_import_*.py, to compare with upstream",
    )
    args = parser.parse_args()
    if args.out.exists():
        sys.exit(f"{args.out} exists")

    extra = {} if args.no_safety else extra_pairs()
    total = 0
    drops = read_drops(DROP_LIST)
    for module, (published, repository) in sorted(CRATES.items()):
        crate = find_crate(args.source, published, repository)
        src = crate / "src"
        deps = dependencies(crate / "Cargo.toml")
        features = FEATURES.get(module, set())
        todo, seen, lines = [pathlib.Path("lib.rs")], set(), 0
        while todo:
            rel = todo.pop()
            if rel in seen:
                continue
            seen.add(rel)
            text = (src / rel).read_text()
            text = substitute(text, PRESUBSTITUTE.get((module, rel.as_posix()), []), src / rel)
            text = drop_items(text, features, DROP_MODS.get(module, set()))
            todo.extend(module_files(src, rel, text))
            text = rewrite(text, module, deps, features)
            text = substitute(text, SUBSTITUTE.get((module, rel.as_posix()), []), src / rel)
            text = substitute(text, extra.pop((module, rel.as_posix()), []), src / rel)
            text = REWRITTEN.get((module, rel.as_posix()), text)
            root = args.out / crate_dir(module)
            target = root / module / rel
            if rel == pathlib.Path("lib.rs"):
                target = root / module / "mod.rs"
            name = target.relative_to(root).as_posix()
            text = apply_drops(text, drops.get(name, set()))
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(HEADER + text)
            lines += text.count("\n")
            copy_data(text, src / rel, target, root / module)
        print(f"{module:16} {len(seen):4} files {lines:8} lines")
        total += lines
    print(f"total {total} lines")
    if extra:
        sys.exit(f"pairs for files that were not imported: {sorted(extra)}")


if __name__ == "__main__":
    main()
