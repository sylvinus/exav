//! Pages of small PDFs, interpreted.

/// A PDF of one page in a non-embedded font that is no standard one, its
/// `/Widths` 900 for `A`, with `extra` in the page dictionary.
fn one_page_pdf(extra: &str, content: &str) -> crate::hayro::syntax::Pdf<'static> {
    let pdf = format!(
        "%PDF-1.7\n\
         1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
         2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
         3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] {extra} \
         /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>\nendobj\n\
         4 0 obj\n<< /Length {} >>\nstream\n{content}\nendstream\nendobj\n\
         5 0 obj\n<< /Type /Font /Subtype /TrueType /BaseFont /NoSuchFont \
         /FirstChar 65 /LastChar 65 /Widths [900] >>\nendobj\n\
         trailer\n<< /Root 1 0 R >>\n%%EOF",
        content.len()
    );
    crate::hayro::syntax::Pdf::new(pdf.into_bytes()).unwrap()
}

#[test]
fn the_unit_of_a_page_is_positive_and_finite() {
    let unit = |extra: &str| one_page_pdf(extra, "").pages()[0].user_unit();
    assert_eq!(unit("/UserUnit 1.5"), 1.5);
    assert_eq!(unit(""), 1.0);
    assert_eq!(unit("/UserUnit -2"), 1.0);
    assert_eq!(unit("/UserUnit 0"), 1.0);
    let huge = format!("/UserUnit {}", "9".repeat(50));
    assert_eq!(unit(&huge), 1.0);
}

/// Where each glyph ends from its origin, by its transform and advance.
#[test]
fn a_glyph_is_handed_over_with_its_advance() {
    use crate::hayro::interpret::font::GlyphRun;
    use crate::hayro::interpret::{
        BlendMode, ClipPath, Context, Device, DrawMode, DrawProps, Image, ImageDrawProps,
        InterpreterCache, InterpreterSettings, SoftMask, interpret_page,
    };
    use kurbo::{Affine, BezPath, Point, Rect};

    struct Widths(Vec<f64>);
    impl<'a> Device<'a> for Widths {
        fn draw_path(&mut self, _: &BezPath, _: DrawProps<'a>, _: &DrawMode) {}
        fn push_clip_path(&mut self, _: &ClipPath) {}
        fn push_transparency_group(
            &mut self,
            _: f32,
            _: Option<SoftMask<'a>>,
            _: BlendMode,
            _: bool,
            _: bool,
        ) {
        }
        fn draw_glyph_run(&mut self, run: &GlyphRun<'_, 'a>, _: DrawProps<'a>, _: &DrawMode) {
            for glyph in run.glyphs() {
                let at = glyph.transform() * Point::ZERO;
                let end = glyph.transform() * Point::new(f64::from(glyph.advance()), 0.0);
                self.0.push(end.x - at.x);
            }
        }
        fn draw_image(&mut self, _: Image<'a, '_>, _: ImageDrawProps<'a>) {}
        fn pop_clip(&mut self) {}
        fn pop_transparency_group(&mut self) {}
    }

    // Character spacing is not part of the glyph's width.
    let pdf = one_page_pdf("", "BT /F1 10 Tf 5 Tc 10 10 Td (AA) Tj ET");
    let cache = InterpreterCache::new();
    let mut context = Context::new(
        Affine::IDENTITY,
        Rect::new(0.0, 0.0, 100.0, 100.0),
        &cache,
        pdf.xref(),
        InterpreterSettings::default(),
    );
    let mut device = Widths(Vec::new());
    interpret_page(&pdf.pages()[0], &mut context, &mut device);
    assert_eq!(device.0.len(), 2);
    for width in device.0 {
        assert!((width - 9.0).abs() < 0.001, "{width}");
    }
}

/// What the interpreter hands to a device.
mod drawn {
    use crate::hayro::interpret::font::GlyphRun;
    use crate::hayro::interpret::pattern::Pattern;
    use crate::hayro::interpret::{
        BlendMode, ClipPath, Context, Device, DrawMode, DrawProps, Image, ImageDrawProps,
        InterpreterCache, InterpreterSettings, InterpreterWarning, Paint, SoftMask, interpret_page,
    };
    use crate::hayro::syntax::Pdf;
    use kurbo::{Affine, BezPath, PathEl, Rect};
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct Recorder {
        /// The paths, whether each was drawn hidden, and its dashes.
        paths: Vec<(Vec<PathEl>, bool, usize)>,
        /// The colour and alpha of each path painted with one.
        colours: Vec<[f32; 4]>,
        /// The matrix of each pattern painted, with the tiling ones drawn.
        patterns: Vec<Affine>,
        tiles: usize,
        glyphs: usize,
        clips: usize,
        hidden: bool,
    }

    impl<'a> Device<'a> for Recorder {
        fn draw_path(&mut self, path: &BezPath, props: DrawProps<'a>, mode: &DrawMode) {
            let dashes = match mode {
                DrawMode::Stroke(s) => s.dash_array.len(),
                _ => 0,
            };
            self.paths
                .push((path.elements().to_vec(), self.hidden, dashes));
            match &props.paint {
                Paint::Color(c) => self.colours.push(c.to_rgba().components()),
                Paint::Pattern(p) => match &**p {
                    Pattern::Shading(s) => self.patterns.push(s.matrix),
                    Pattern::Tiling(t) => {
                        self.patterns.push(t.matrix);
                        self.tiles += 1;
                        if self.tiles < 4 {
                            t.interpret(self, Affine::IDENTITY);
                        }
                    }
                },
            }
        }
        fn push_clip_path(&mut self, _: &ClipPath) {
            self.clips += 1;
        }
        fn push_transparency_group(
            &mut self,
            _: f32,
            _: Option<SoftMask<'a>>,
            _: BlendMode,
            _: bool,
            _: bool,
        ) {
        }
        fn draw_glyph_run(&mut self, run: &GlyphRun<'_, 'a>, _: DrawProps<'a>, _: &DrawMode) {
            self.glyphs += run.glyphs().len();
        }
        fn draw_image(&mut self, _: Image<'a, '_>, _: ImageDrawProps<'a>) {}
        fn pop_clip(&mut self) {}
        fn pop_transparency_group(&mut self) {}
        fn set_hidden(&mut self, hidden: bool) {
            self.hidden = hidden;
        }
    }

    /// Interprets a page of `content`, whose objects 6 and up are `objects`.
    /// Returns what was drawn and how many parts were said to be left out.
    fn draw(
        catalog: &str,
        page: &str,
        resources: &str,
        content: &str,
        objects: &[String],
    ) -> (Recorder, usize) {
        let mut pdf = format!(
            "%PDF-1.7\n\
             1 0 obj\n<< /Type /Catalog /Pages 2 0 R {catalog} >>\nendobj\n\
             2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
             3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] {page} \
             /Resources << {resources} >> /Contents 4 0 R >>\nendobj\n{}",
            stream(4, "", content)
        );
        objects.iter().for_each(|o| pdf.push_str(o));
        pdf.push_str("trailer\n<< /Root 1 0 R >>\n%%EOF");
        let pdf = Pdf::new(pdf.into_bytes()).unwrap();

        let skipped = Arc::new(Mutex::new(0));
        let count = skipped.clone();
        let settings = InterpreterSettings {
            warning_sink: Arc::new(move |warning| {
                if matches!(warning, InterpreterWarning::Skipped) {
                    *count.lock().unwrap() += 1;
                }
            }),
            ..InterpreterSettings::default()
        };
        let cache = InterpreterCache::new();
        let bounds = Rect::new(0.0, 0.0, 100.0, 100.0);
        let mut context = Context::new(Affine::IDENTITY, bounds, &cache, pdf.xref(), settings);
        let mut drawn = Recorder::default();
        interpret_page(&pdf.pages()[0], &mut context, &mut drawn);
        let skipped = *skipped.lock().unwrap();
        (drawn, skipped)
    }

    fn stream(number: u32, dict: &str, data: &str) -> String {
        format!(
            "{number} 0 obj\n<< {dict} /Length {} >>\nstream\n{data}\nendstream\nendobj\n",
            data.len()
        )
    }

    const FORM: &str = "/Type /XObject /Subtype /Form /BBox [0 0 100 100]";

    #[test]
    fn a_device_n_space_of_none_colorants_still_paints() {
        let space = "/ColorSpace << /N [/DeviceN [/None] /DeviceGray << /FunctionType 2 \
                     /Domain [0 1] /C0 [1] /C1 [0] /N 1 >>] >>";
        let (drawn, _) = draw("", "", space, "/N cs 1 scn 0 0 10 10 re f", &[]);
        assert_eq!(drawn.colours, [[0.0, 0.0, 0.0, 1.0]]);
    }

    #[test]
    fn clip_text_with_nothing_to_draw_still_clips() {
        let font = "/Font << /F << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >>";
        let clips = |mode: u8| {
            let content = format!("BT /F 10 Tf {mode} Tr ( ) Tj ET");
            draw("", "", font, &content, &[]).0.clips
        };
        assert_eq!(clips(7), clips(0) + 1);
    }

    #[test]
    fn a_nested_form_may_use_an_outer_forms_resources() {
        let shared = format!("{FORM} /Resources 7 0 R");
        let objects = [
            stream(6, &shared, "/Inner Do"),
            "7 0 obj\n<< /XObject << /Inner 8 0 R /Dot 9 0 R >> >>\nendobj\n".to_string(),
            stream(
                8,
                &format!("{FORM} /Resources << /XObject << /Last 10 0 R >> >>"),
                "/Last Do",
            ),
            stream(9, FORM, "10 10 20 20 re f"),
            stream(10, &shared, "/Dot Do"),
        ];
        let (drawn, _) = draw("", "", "/XObject << /Outer 6 0 R >>", "/Outer Do", &objects);
        assert_eq!(drawn.paths.len(), 1);
    }

    #[test]
    fn a_form_that_invokes_itself_is_drawn_once() {
        // With no resources of its own, the form's name is looked up in the page's.
        let form = stream(6, FORM, "10 10 20 20 re f /Fm Do");
        let (drawn, skipped) = draw("", "", "/XObject << /Fm 6 0 R >>", "/Fm Do", &[form]);
        assert_eq!((drawn.paths.len(), skipped), (1, 1));
    }

    #[test]
    fn a_pattern_that_paints_itself_is_drawn_once() {
        let cell = stream(
            6,
            "/PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 10 10] /XStep 10 /YStep 10 \
             /Resources << /Pattern << /P 6 0 R >> >>",
            "/Pattern cs /P scn 1 1 8 8 re f",
        );
        let resources = "/Pattern << /P 6 0 R >>";
        let content = "/Pattern cs /P scn 0 0 50 50 re f";
        let (drawn, skipped) = draw("", "", resources, content, &[cell]);
        // The page's path, then the cell's once.
        assert_eq!((drawn.paths.len(), skipped), (2, 1));
    }

    #[test]
    fn a_pattern_stays_where_the_stream_that_set_it_puts_it() {
        let form = stream(
            6,
            &format!("{FORM} /Matrix [2 0 0 2 0 0]"),
            "0 0 10 10 re f",
        );
        let shading = "7 0 obj\n<< /PatternType 2 /Shading << /ShadingType 2 /ColorSpace \
                       /DeviceGray /Coords [0 0 1 0] /Function << /FunctionType 2 /Domain [0 1] \
                       /N 1 >> >> >>\nendobj\n";
        let resources = "/XObject << /F 6 0 R >> /Pattern << /P 7 0 R >>";
        let content = "/Pattern cs /P scn /F Do";
        let (drawn, _) = draw("", "", resources, content, &[form, shading.to_string()]);
        assert_eq!(drawn.patterns, [Affine::IDENTITY]);
    }

    #[test]
    fn an_uncolored_pattern_keeps_its_colour_and_takes_its_own_opacity() {
        let cell = stream(
            6,
            "/PatternType 1 /PaintType 2 /TilingType 1 /BBox [0 0 10 10] /XStep 10 /YStep 10 \
             /Resources << /ExtGState << /G << /ca 0.5 >> >> >>",
            "1 0 0 rg /G gs 1 1 8 8 re f",
        );
        let resources = "/Pattern << /P 6 0 R >> /ColorSpace << /C [/Pattern /DeviceRGB] >>";
        let content = "/C cs 0 1 0 /P scn 0 0 50 50 re f";
        let (drawn, _) = draw("", "", resources, content, &[cell]);
        let [[r, g, b, a]] = drawn.colours[..] else {
            panic!("{:?}", drawn.colours);
        };
        assert_eq!((r, g, b), (0.0, 1.0, 0.0));
        assert!((a - 0.5).abs() < 0.01, "{a}");
    }

    #[test]
    fn an_annotation_of_a_hidden_layer_is_drawn_hidden() {
        let appearance = stream(6, FORM, "0 0 10 10 re f");
        let layer = "7 0 obj\n<< /Type /OCG /Name (l) >>\nendobj\n".to_string();
        let catalog = "/OCProperties << /OCGs [7 0 R] /D << /OFF [7 0 R] >> >>";
        let page = "/Annots [<< /Type /Annot /Subtype /Square /Rect [0 0 10 10] /OC 7 0 R \
                    /AP << /N 6 0 R >> >>]";
        let (drawn, _) = draw(catalog, page, "", "", &[appearance, layer]);
        assert_eq!(drawn.paths.len(), 1);
        assert!(drawn.paths[0].1);
    }

    #[test]
    fn a_line_of_no_length_has_one_only_with_round_caps() {
        let content = "1 J 5 5 m 5 5 l S 0 J 6 6 m 6 6 l S 1 J 7 7 m h S";
        let (drawn, _) = draw("", "", "", content, &[]);
        let length = |at: usize| match drawn.paths[at].0[..2] {
            [PathEl::MoveTo(a), PathEl::LineTo(b)] => (b - a).x,
            _ => panic!("{:?}", drawn.paths[at].0),
        };
        assert!(length(0) > 0.0);
        assert_eq!(length(1), 0.0);
        assert!(length(2) > 0.0);
    }

    #[test]
    fn a_negative_dash_gives_a_solid_line() {
        let content = "[2 -1] 0 d 0 0 m 9 9 l S /G gs 0 0 m 8 9 l S";
        let resources = "/ExtGState << /G << /D [[-3] 0] >> >>";
        let (drawn, _) = draw("", "", resources, content, &[]);
        let dashes: Vec<usize> = drawn.paths.iter().map(|p| p.2).collect();
        assert_eq!(dashes, [0, 0]);
    }

    #[test]
    fn a_quote_operator_with_no_font_still_shows_text() {
        let (drawn, _) = draw("", "", "", "BT (ab) ' ET", &[]);
        assert_eq!(drawn.glyphs, 2);
    }

    #[test]
    fn a_page_box_with_no_area_is_passed_over() {
        let size = |boxes: &str| {
            let pdf = format!(
                "%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
                 2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
                 3 0 obj\n<< /Type /Page /Parent 2 0 R {boxes} >>\nendobj\n\
                 trailer\n<< /Root 1 0 R >>\n%%EOF"
            );
            Pdf::new(pdf.into_bytes()).unwrap().pages()[0].render_dimensions()
        };
        assert_eq!(size(""), (612.0, 792.0));
        assert_eq!(size("/MediaBox [0 0 0 0]"), (612.0, 792.0));
        let apart = "/MediaBox [0 0 80 60] /CropBox [90 90 100 100]";
        assert_eq!(size(apart), (80.0, 60.0));
    }
}
