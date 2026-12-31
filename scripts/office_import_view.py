"""What the viewer's calls (src/*_view.rs) need of the copied modules: they are
children of the modules they read, and the rasters draw a region.

PAIRS has the form of SUBSTITUTE in scripts/office-import.py.
"""

PAIRS = {
    "docx_layout/src/typed_measure.rs": [
        (
            "            out.fallback = field.fallback.clone();\n",
            "            out.fallback = field.fallback.clone();\n"
            "            // The mark of a comment or of an index entry shows nothing, and takes no room.\n"
            '            if field.field_type == "OTHER" && field.fallback.as_deref().is_none_or(str::is_empty) {\n'
            '                out.fallback = Some("\\u{200b}".to_owned());\n'
            "            }\n",
        ),
    ],
    "docx/src/lib.rs": [
        (
            "\nmod error;\n",
            '\nmod error;\n#[path = "../docx_view.rs"]\npub(crate) mod view;\n',
        ),
    ],
    "docx/src/render.rs": [
        (
            "    pub fonts: FontPolicy,\n}\n",
            "    pub fonts: FontPolicy,\n"
            "    /// Draws the `width` x `height` pixels from `(x, y)` of the page at\n"
            "    /// `scale` over `background`, and returns them premultiplied, not as a\n"
            "    /// PNG.\n"
            "    pub window: Option<crate::docx_raster::Window>,\n"
            "}\n",
        ),
        (
            "            fonts: FontPolicy::default(),\n",
            "            fonts: FontPolicy::default(),\n            window: None,\n",
        ),
        (
            "        if let Some(page) = display_list.pages.get(page_ordinal)\n",
            "        if let Some(window) = options.window {\n"
            "            validate_render_size(window.width, window.height)?;\n"
            "        } else if let Some(page) = display_list.pages.get(page_ordinal)\n",
        ),
        (
            "render_page_cached_scaled(\n",
            "render_page_window(\n",
        ),
        (
            "            scale,\n        )\n        .map_err(Error::Render)?;\n",
            "            scale,\n            options.window,\n        )\n"
            "        .map_err(Error::Render)?;\n",
        ),
    ],
    "docx_raster/src/lib.rs": [
        (
            "    scale: f32,\n) -> Result<RenderedPage, String> {\n",
            "    scale: f32,\n"
            ") -> Result<RenderedPage, String> {\n"
            "    render_page_window(\n"
            "        display_list,\n"
            "        page_ordinal,\n"
            "        resources,\n"
            "        glyphs,\n"
            "        images,\n"
            "        scale,\n"
            "        None,\n"
            "    )\n"
            "}\n"
            "\n"
            "/// A region of a page to draw.\n"
            "#[derive(Clone, Copy, Debug, PartialEq)]\n"
            "pub struct Window {\n"
            "    /// Its first pixel on the page at the scale drawn.\n"
            "    pub x: f32,\n"
            "    pub y: f32,\n"
            "    pub width: u32,\n"
            "    pub height: u32,\n"
            "    /// RGBA, where the page is not.\n"
            "    pub background: [u8; 4],\n"
            "}\n"
            "\n"
            "/// [`render_page_cached_scaled`], of one region when `window` is given.\n"
            "pub fn render_page_window(\n"
            "    display_list: &DisplayList,\n"
            "    page_ordinal: usize,\n"
            "    resources: &RenderResources<'_>,\n"
            "    glyphs: &mut GlyphCache,\n"
            "    images: &mut ImageCache,\n"
            "    scale: f32,\n"
            "    window: Option<Window>,\n"
            ") -> Result<RenderedPage, String> {\n",
        ),
        (
            "    validate_page_surface(width, height)?;\n"
            "    let mut pixmap = Pixmap::new(width, height)"
            '.ok_or_else(|| "invalid pixmap size".to_string())?;\n'
            "    pixmap.fill(Color::WHITE);\n"
            "    let mut renderer = Renderer::new(width, height, glyphs, images);\n",
            "    let (surface_width, surface_height) =\n"
            "        window.map_or((width, height), |w| (w.width, w.height));\n"
            "    validate_page_surface(surface_width, surface_height)?;\n"
            "    let mut pixmap = Pixmap::new(surface_width, surface_height)\n"
            '        .ok_or_else(|| "invalid pixmap size".to_string())?;\n'
            "    let mut renderer = Renderer::new(surface_width, surface_height, glyphs, images);\n"
            "    match window {\n"
            "        Some(window) => {\n"
            "            let [r, g, b, a] = window.background;\n"
            "            pixmap.fill(Color::from_rgba8(r, g, b, a));\n"
            "            renderer.origin = (window.x, window.y);\n"
            "            // The paper.\n"
            "            let mut paint = Paint::default();\n"
            "            paint.set_color(Color::WHITE);\n"
            "            if page.background.is_none()\n"
            "                && let Some(paper) =\n"
            "                    Rect::from_xywh(-window.x, -window.y, width as f32, height as f32)\n"
            "            {\n"
            "                pixmap.fill_rect(paper, &paint, Transform::identity(), None);\n"
            "            }\n"
            "        }\n"
            "        None => pixmap.fill(Color::WHITE),\n"
            "    }\n",
        ),
        (
            "        bytes: encode_png(pixmap, width, height)?,\n",
            "        bytes: if window.is_some() {\n"
            "            pixmap.data().to_vec()\n"
            "        } else {\n"
            "            encode_png(pixmap, width, height)?\n"
            "        },\n",
        ),
        (
            "    scale: f32,\n    clips: ClipSurface,\n",
            "    scale: f32,\n"
            "    /// The first pixel drawn, on the page at `scale`.\n"
            "    origin: (f32, f32),\n"
            "    clips: ClipSurface,\n",
        ),
        (
            "            scale: 1.0,\n            clips: ClipSurface::default(),\n",
            "            scale: 1.0,\n            origin: (0.0, 0.0),\n"
            "            clips: ClipSurface::default(),\n",
        ),
        (
            "            let rect = Rect::from_xywh(0.0, 0.0, pixmap.width() as f32, pixmap.height() as f32)\n",
            "            let rect = Rect::from_xywh(\n"
            "                -self.origin.0,\n"
            "                -self.origin.1,\n"
            '                scaled_page_dimension(&page.width, "page width", self.scale)? as f32,\n'
            '                scaled_page_dimension(&page.height, "page height", self.scale)? as f32,\n'
            "            )\n",
        ),
        (
            "                Transform::from_scale(self.scale, self.scale),\n",
            "                page_transform(self.scale, self.origin),\n",
        ),
        (
            "            x: clip.x * self.scale,\n            y: clip.y * self.scale,\n",
            "            x: clip.x * self.scale - self.origin.0,\n"
            "            y: clip.y * self.scale - self.origin.1,\n",
        ),
        (
            "        let base = Transform::from_scale(self.scale, self.scale);\n",
            "        let base = page_transform(self.scale, self.origin);\n",
        ),
        (
            "#[allow(clippy::too_many_arguments)]\nfn paint_primitive_core",
            "/// From the page's coordinates to the pixels drawn.\n"
            "fn page_transform(scale: f32, (x, y): (f32, f32)) -> Transform {\n"
            "    Transform::from_row(scale, 0.0, 0.0, scale, -x, -y)\n"
            "}\n"
            "\n"
            "#[allow(clippy::too_many_arguments)]\nfn paint_primitive_core",
        ),
    ],
    "pptx/src/lib.rs": [
        (
            "\nmod error;\n",
            '\nmod error;\n#[path = "../pptx_view.rs"]\npub(crate) mod view;\n',
        ),
    ],
    "pptx/src/render.rs": [
        (
            "    glyphs: Mutex<GlyphCache>,\n    images: Mutex<ImageCache>,\n",
            "    pub(super) glyphs: Mutex<GlyphCache>,\n    pub(super) images: Mutex<ImageCache>,\n",
        ),
    ],
    "xlsx/src/workbook.rs": [
        (
            "mod preserved_fragments;\n",
            'mod preserved_fragments;\n#[path = "../xlsx_view.rs"]\npub(crate) mod view;\n'
            '#[path = "../xlsx_marks.rs"]\npub(crate) mod marks;\n',
        ),
        # The colour scales, data bars and icon sets (src/xlsx_marks.rs).
        (
            "    conditional_cache: Mutex<crate::xlsx::conditional::Cache>,\n",
            "    conditional_cache: Mutex<crate::xlsx::conditional::Cache>,\n"
            "    marks: marks::Cache,\n",
        ),
        (
            "            conditional_cache: Mutex::new(crate::xlsx::conditional::Cache::default()),\n",
            "            conditional_cache: Mutex::new(crate::xlsx::conditional::Cache::default()),\n"
            "            marks: Default::default(),\n",
        ),
        (
            "                let (formats, undecided) = self.conditional_effects(sheet, rows, cols, budget);\n",
            "                let (mut formats, undecided) = self.conditional_effects(sheet, rows, cols, budget);\n"
            "                marks::fill(self, sheet, rows, cols, &mut formats);\n",
        ),
        # Conditional formats on a printed page (src/xlsx_print.rs).
        (
            "            self.text_runs_lookup(&|at: CellRef| self.painted_text_runs(sheet, at)),\n"
            "            |chart| self.resolve_chart_space(&sheet_ref.name, chart),\n"
            "        )\n"
            "        .map_err(Error::from)?;\n",
            "            self.text_runs_lookup(&|at: CellRef| self.painted_text_runs(sheet, at)),\n"
            "            |chart| self.resolve_chart_space(&sheet_ref.name, chart),\n"
            "            |rows, cols| {\n"
            "                let mut formats = self\n"
            "                    .conditional_effects(sheet, rows, cols, Budget::Complete)\n"
            "                    .0;\n"
            "                marks::fill(self, sheet, rows, cols, &mut formats);\n"
            "                formats\n"
            "            },\n"
            "        )\n"
            "        .map_err(Error::from)?;\n"
            "        marks::draw(self, sheet, &geometry, &viewport, &mut frame);\n",
        ),
    ],
    "xlsx/src/snapshot/assembly.rs": [
        (
            "            conditional_cache: _,\n",
            "            conditional_cache: _,\n            marks: _,\n",
        ),
        (
            "            conditional_cache: Mutex::default(),\n",
            "            conditional_cache: Mutex::default(),\n            marks: Default::default(),\n",
        ),
    ],
    "xlsx/src/lib.rs": [
        ("\nmod error;\n", "\nmod error;\npub(crate) use workbook::view;\n"),
    ],
    # Printed pages (src/xlsx_print.rs): conditional formats on paper, and a
    # region of a page drawn on its own.
    # The import empties the sheet templates, so a print reads the sheet part.
    "xlsx_parse/src/page_setup.rs": [
        (
            "pub(crate) fn from_template(template: &XmlTemplate) -> Result<SheetPageSetup, ParseError> {\n",
            "/// The print setup of worksheet XML, and its `headerFooter` element.\n"
            "pub fn parse_print_parts(source: &[u8]) -> Option<(SheetPageSetup, Option<Vec<u8>>)> {\n"
            "    let template = XmlTemplate::capture(source).ok()?;\n"
            "    let header_footer = template.child(\"headerFooter\").map(|child| child.bytes.clone());\n"
            "    Some((from_template(&template).ok()?, header_footer))\n"
            "}\n"
            "\n"
            "pub(crate) fn from_template(template: &XmlTemplate) -> Result<SheetPageSetup, ParseError> {\n",
        ),
    ],
    "xlsx_render/src/print_page.rs": [
        ("fn place_command(", "pub(crate) fn place_command("),
    ],
    "xlsx_render/src/lib.rs": [
        (
            "compose_print_page, paper_size_pixels, track_sizes_pt};\n",
            "compose_print_page, paper_size_pixels, track_sizes_pt};\n"
            "pub(crate) use print_page::place_command;\n",
        ),
        (
            "    geometry: &GridGeometry,\n"
            "    metrics: &PrintMetrics,\n"
            "    gridlines: bool,\n"
            "    pictures: &[SheetPicture],\n"
            "    text_runs: Option<&CellTextRuns<'_>>,\n"
            "    resolver: F,\n",
            "    geometry: &GridGeometry,\n"
            "    metrics: &PrintMetrics,\n"
            "    gridlines: bool,\n"
            "    pictures: &[SheetPicture],\n"
            "    text_runs: Option<&CellTextRuns<'_>>,\n"
            "    resolver: F,\n"
            "    formats: impl FnOnce(&[Range<u32>], &[Range<u32>]) -> CellFormats,\n",
        ),
        (
            "        Some((metrics, gridlines)),\n"
            "        Some(geometry),\n"
            "        None,\n"
            "        text_runs,\n"
            "        |_, _| CellFormats::new(),\n",
            "        Some((metrics, gridlines)),\n"
            "        Some(geometry),\n"
            "        None,\n"
            "        text_runs,\n"
            "        formats,\n",
        ),
    ],
    # The year in four digits, as Excel shows these two.
    "xlsx_model/src/numfmt.rs": [
        ('14 => "m/d/yy",', '14 => "m/d/yyyy",'),
        ('22 => "m/d/yy h:mm",', '22 => "m/d/yyyy h:mm",'),
    ],
    "xlsx_parse/src/lib.rs": [
        (
            "\nmod pictures;\n",
            '\nmod pictures;\n#[path = "../xlsx_comments.rs"]\npub(crate) mod comments;\n',
        ),
        # For the colour of a sheet's tab, which the model does not read.
        ("\nmod styles;\n", "\npub(crate) mod styles;\n"),
        ("\nmod xml;\n", "\npub(crate) mod xml;\n"),
        ("parse_page_setup, parse_print_ranges,", "parse_page_setup, parse_print_parts, parse_print_ranges,"),
    ],
    "xlsx_raster/src/lib.rs": [
        ("RasterFonts, render_png, ", "RasterFonts, render_pixmap, render_png, "),
    ],
    "xlsx_raster/src/native.rs": [
        # First: the next pair writes the same ending.
        (
            "    exav_render_ooxml::ooxml_raster::encode_png(pixmap, w, h)\n}\n\n",
            "    Ok(pixmap)\n}\n\n",
        ),
        (
            "    images: &ImageMap<'_>,\n"
            ") -> Result<Vec<u8>, String> {\n"
            "    let w = (dl.width.ceil() as u32).max(1);\n",
            "    images: &ImageMap<'_>,\n"
            ") -> Result<Vec<u8>, String> {\n"
            "    let pixmap = render_pixmap(dl, fonts, images)?;\n"
            "    let (w, h) = (pixmap.width(), pixmap.height());\n"
            "    exav_render_ooxml::ooxml_raster::encode_png(pixmap, w, h)\n"
            "}\n"
            "\n"
            "/// [`render_png_with_fonts_and_images`] before it is encoded.\n"
            "pub fn render_pixmap(\n"
            "    dl: &DisplayList,\n"
            "    fonts: &RasterFonts,\n"
            "    images: &ImageMap<'_>,\n"
            ") -> Result<Pixmap, String> {\n"
            "    let w = (dl.width.ceil() as u32).max(1);\n",
        ),
    ],
    "pptx_raster/src/lib.rs": [
        (
            "    pub fonts: exav_render_ooxml::fonts::FontPolicy,\n}\n\nimpl Default for RenderOptions {\n",
            "    pub fonts: exav_render_ooxml::fonts::FontPolicy,\n"
            "    /// Draws the `width` x `height` pixels from `(x, y)` of the slide at\n"
            "    /// `scale`, and returns them premultiplied, not as a PNG.\n"
            "    pub window: Option<(f32, f32, u32, u32)>,\n"
            "}\n\nimpl Default for RenderOptions {\n",
        ),
        (
            "            fonts: exav_render_ooxml::fonts::FontPolicy::default(),\n",
            "            fonts: exav_render_ooxml::fonts::FontPolicy::default(),\n"
            "            window: None,\n",
        ),
        (
            '    let width = surface_dimension(dl.width, options.scale, "slide width")?;\n'
            '    let height = surface_dimension(dl.height, options.scale, "slide height")?;\n',
            "    let (width, height) = match options.window {\n"
            "        Some((.., width, height)) => (width, height),\n"
            "        None => (\n"
            '            surface_dimension(dl.width, options.scale, "slide width")?,\n'
            '            surface_dimension(dl.height, options.scale, "slide height")?,\n'
            "        ),\n"
            "    };\n",
        ),
        (
            "    let base = Transform::from_scale(options.scale, options.scale);\n",
            "    let base = match options.window {\n"
            "        Some((x, y, ..)) => {\n"
            "            Transform::from_row(options.scale, 0.0, 0.0, options.scale, -x, -y)\n"
            "        }\n"
            "        None => Transform::from_scale(options.scale, options.scale),\n"
            "    };\n",
        ),
        (
            "        bytes: encode_png(pixmap, width, height)?,\n",
            "        bytes: if options.window.is_some() {\n"
            "            pixmap.data().to_vec()\n"
            "        } else {\n"
            "            encode_png(pixmap, width, height)?\n"
            "        },\n",
        ),
    ],
}
