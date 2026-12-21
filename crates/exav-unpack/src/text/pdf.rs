//! The text of a PDF, read by hayro: it interprets each page and hands over
//! its glyphs with their Unicode (the font's `ToUnicode`, else the glyph's name),
//! and this puts them back in lines and words from where they sit. The text
//! under the rectangle of a URI link annotation is the link's label.
//!
//! hayro puts no bound on what a stream decompresses to, nor on the size of the
//! image a dictionary or a codec's header declares (a 123 KB PDF with JBIG2
//! data for 100000 by 100000 pixels took it 8.9 GB), so it is given a PDF only
//! after this crate's own reader has taken every stream of it within the budget
//! (what the scanner does anyway) and `pdf_screen` has read no image size past
//! its bound; one that does not pass is cut, not read. Both read the streams
//! of an encrypted PDF as this crate decrypts them, with the empty password: a
//! PDF this crate cannot decrypt is not given to hayro. One that opens by an
//! empty owner password is given to hayro with the user password it holds,
//! which hayro does not recover. A PDF that hayro cannot open (a user password,
//! too damaged) has no text here, nor has one that this crate decrypts and that
//! hayro opens with a password that cannot be right (it did not read the
//! encryption). A panic in hayro is contained.
//!
//! The same interpretation keeps what the pages paint, when the caller asks
//! for it ([`Drawing`]): see `pdf_draw`. The text is the same with or without.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

use hayro_interpret::font::{Glyph, GlyphRun};
use hayro_interpret::hayro_cmap::BfString;
use hayro_interpret::pattern::{Pattern, TilingPattern};
use hayro_interpret::{
    BlendMode, ClipPath, Context, Device, DrawMode, DrawProps, FillRule as PdfRule, Image,
    ImageDrawProps, InterpreterCache, InterpreterSettings, Paint, RenderContent, SoftMask,
    StrokeProps, interpret_page,
};
use hayro_syntax::object::{Array, Dict, Name, Rect as PdfRect, String as PdfString};
use hayro_syntax::page::Page;
use hayro_syntax::{LoadPdfError, Pdf};
use kurbo::{Affine, BezPath, Point, Rect, Shape};

use super::pdf_draw::{Layers, Recorder, Settings, grey_of};
use super::pdf_screen::images_are_small;
use super::{Drawing, Out, stopped};
use crate::formats::pdf::{Cipher, cipher_of};
use crate::{Budget, Format, Gap, Limits};

/// Glyph shapes remembered, for how far each reaches.
pub(super) const MAX_REMEMBERED: usize = 1 << 16;

/// A password that opens no encrypted file.
const NO_PASSWORD: &str = "\u{1}no password";

/// Type 3 glyphs and tiling patterns drawn one inside the other. Each hands
/// this device back to the interpreter, which calls it again from inside: some
/// KiB of stack a level, and hayro checks its nesting depth for forms only.
const MAX_NESTED: u32 = 16;

pub(super) fn read(
    data: &[u8],
    limits: &Limits,
    out: &mut Out,
    mut drawing: Option<&mut Drawing<'_>>,
) {
    // A PDF this crate cannot decrypt has no text here: the screens below could
    // not read its streams. The scanner reports it as encrypted on its own.
    let cipher = cipher_of(data, &[]);
    if matches!(cipher, Cipher::Locked) {
        if let Some(d) = drawing {
            d.gap(Gap::Encrypted);
        }
        return;
    }
    if let Err(why) = images_are_small(data, limits, &cipher) {
        out.cut(why);
        if let Some(d) = drawing {
            d.gap(Gap::Screened);
        }
        return;
    }
    // Every stream within the budget first: hayro does not look.
    let mut budget = Budget::new(limits.clone());
    match crate::walk(Format::Pdf, &data, &mut budget, &mut |_, _, _| None::<()>) {
        Ok(_) => {}
        Err(hit) => {
            out.cut(stopped("the PDF", &hit, limits));
            if let Some(d) = drawing {
                d.gap(Gap::Screened);
            }
            return;
        }
    }
    let read = catch_unwind(AssertUnwindSafe(|| {
        pages(data, out, drawing.as_deref_mut(), budget, &cipher)
    }));
    if read.is_err() {
        out.cut("the page reader failed on the PDF, and the failure was contained");
        if let Some(d) = drawing {
            d.gap(Gap::Failed);
        }
    }
}

/// `budget` is what the walk left of the file's total: the inline pictures
/// decode within it. `cipher` gives the password that opens the file for hayro.
fn pages(
    data: &[u8],
    out: &mut Out,
    mut drawing: Option<&mut Drawing<'_>>,
    budget: Budget,
    cipher: &Cipher,
) {
    let pdf = match Pdf::new_with_password(data.to_vec(), cipher.password()) {
        Ok(pdf) => pdf,
        Err(e) => {
            if let Some(d) = drawing {
                d.gap(match e {
                    LoadPdfError::Decryption(_) => Gap::Encrypted,
                    LoadPdfError::Invalid => Gap::Unopened,
                });
            }
            return;
        }
    };
    // hayro opens a file as a plain one when it cannot read its `/Encrypt`
    // dictionary, and then every string and stream is cipher text.
    if cipher.is_keyed() && Pdf::new_with_password(pdf.data().clone(), NO_PASSWORD).is_ok() {
        out.cut("the encryption of the PDF could not be read, so its text is cipher text");
        if let Some(d) = drawing {
            d.gap(Gap::Unopened);
        }
        return;
    }
    let cache = InterpreterCache::new();
    let rec = drawing.as_deref().map(|d| {
        Recorder::new(
            Settings {
                max_shapes: d.max_shapes,
                max_picture_pixels: d.max_picture_pixels,
                max_time: d.max_time,
            },
            Layers::of(pdf.xref()),
            budget,
        )
    });
    let mut device = Lines {
        out,
        last: None,
        reach: HashMap::new(),
        spots: Vec::new(),
        watch: false,
        text: true,
        rec,
        drawing: false,
        nested: 0,
    };
    let mut drawn = 0u64;
    let mut drawing_on = drawing.is_some();
    for (number, page) in pdf.pages().iter().enumerate() {
        if drawing_on
            && let Some(d) = drawing.as_deref_mut()
            && d.max_pages.is_some_and(|max| drawn >= max)
        {
            d.gap(Gap::Pages);
            drawing_on = false;
        }
        let text_on = !device.out.full();
        if !text_on && !drawing_on {
            return;
        }
        device.text = text_on;
        device.drawing = drawing_on;
        let (links, cut) = if text_on {
            uri_links(page, device.out.max_links())
        } else {
            (Vec::new(), false)
        };
        if cut {
            device.out.cut_links();
        }
        device.watch = !links.is_empty();
        device.spots.clear();
        let crop = page.intersected_crop_box();
        let bbox = Rect::new(crop.x0, crop.y0, crop.x1, crop.y1);
        let run = |content: RenderContent, device: &mut Lines<'_, '_>| {
            let settings = InterpreterSettings {
                render_content: content,
                ..InterpreterSettings::default()
            };
            let mut context = Context::new(Affine::IDENTITY, bbox, &cache, pdf.xref(), settings);
            interpret_page(page, &mut context, device);
        };
        if let Some(rec) = device.rec.as_mut().filter(|_| drawing_on) {
            rec.begin(page);
        }
        run(RenderContent::PAGE, &mut device);
        // The appearance of an annotation (a stamp, a form field) paints too:
        // its text is not part of the page's.
        if drawing_on && page.raw().get::<Array<'_>>(b"Annots").is_some() {
            device.text = false;
            run(RenderContent::ANNOTATIONS, &mut device);
        }
        device.label(&links);
        device.out.newline();
        device.last = None;
        if drawing_on
            && let Some(rec) = device.rec.as_mut()
            && let Some(d) = drawing.as_deref_mut()
        {
            drawn += 1;
            drawing_on = (d.page)(number + 1, rec.finish());
        }
    }
}

/// The URI links of a page, each as its rectangle (in the page's own units, as
/// the glyphs are given) and its target, and whether a link past
/// `max` was left out.
fn uri_links(page: &Page<'_>, max: usize) -> (Vec<(PdfRect, String)>, bool) {
    let mut found = Vec::new();
    let Some(annots) = page.raw().get::<Array<'_>>(b"Annots") else {
        return (found, false);
    };
    for annot in annots.iter::<Dict<'_>>() {
        if annot
            .get::<Name<'_>>(b"Subtype")
            .is_none_or(|n| &*n != b"Link")
        {
            continue;
        }
        let (Some(rect), Some(action)) =
            (annot.get::<PdfRect>(b"Rect"), annot.get::<Dict<'_>>(b"A"))
        else {
            continue;
        };
        if let Some(uri) = action.get::<PdfString<'_>>(b"URI") {
            if found.len() >= max {
                return (found, true);
            }
            found.push((rect, String::from_utf8_lossy(uri.as_bytes()).into_owned()));
        }
    }
    (found, false)
}

/// Where a glyph that made text sits, and the text it made.
struct Spot {
    x: f64,
    y: f64,
    from: usize,
    to: usize,
}

/// Where the last glyph ended.
struct Last {
    right: f64,
    y: f64,
}

/// The device the interpreter draws a page into: it makes the text, and, for
/// a caller that asked, keeps the shapes. One type for both, so that the
/// interpreter is compiled once.
struct Lines<'o, 'p> {
    out: &'o mut Out,
    last: Option<Last>,
    /// How far right of its origin each glyph shape reaches, in 1000 units to
    /// the em.
    reach: HashMap<u128, f64>,
    /// With `watch`, where the glyphs of the page went in the text.
    spots: Vec<Spot>,
    /// The page has links: note where its glyphs go.
    watch: bool,
    /// What is drawn makes text (the annotations of a page do not).
    text: bool,
    /// Where the shapes go, when the caller asked for them.
    rec: Option<Recorder<'p>>,
    /// The page being drawn is kept.
    drawing: bool,
    /// The glyphs and patterns being drawn, one inside the other.
    nested: u32,
}

impl Lines<'_, '_> {
    /// Puts each link's target after the text its rectangle holds, which is
    /// the link's label. A link over no text is left to the `pdf-uris` member.
    fn label(&mut self, links: &[(PdfRect, String)]) {
        self.spots.sort_by(|a, b| a.y.total_cmp(&b.y));
        let mut labels = Vec::new();
        for (rect, target) in links {
            let lo = self.spots.partition_point(|s| s.y < rect.y0);
            let hi = self.spots.partition_point(|s| s.y <= rect.y1);
            let mut inside = self.spots[lo..hi]
                .iter()
                .filter(|s| s.x >= rect.x0 && s.x <= rect.x1);
            let Some(first) = inside.next() else {
                continue;
            };
            let (from, to) = inside.fold((first.from, first.to), |(from, to), s| {
                (from.min(s.from), to.max(s.to))
            });
            labels.push((from, to, target));
        }
        // From the last label to the first: an insertion moves what follows.
        labels.sort_by_key(|&(_, to, _)| std::cmp::Reverse(to));
        for (from, to, target) in labels {
            self.out.target_after(from, to, target);
        }
    }
}

impl Lines<'_, '_> {
    /// The rule and grey of a plain colour, or the paint that is not one.
    fn ink(paint: &Paint<'_>) -> Ink {
        match paint {
            Paint::Color(c) => grey_of(c.to_rgba().to_rgba8()).map_or(Ink::None, Ink::Grey),
            Paint::Pattern(p) => match &**p {
                Pattern::Tiling(_) => Ink::Tiling,
                Pattern::Shading(_) => Ink::Shading,
            },
        }
    }

    fn fill<'a>(&mut self, path: &BezPath, props: &DrawProps<'a>, rule: PdfRule) {
        let Some(rec) = self.rec.as_mut() else { return };
        let to_display = rec.display() * props.transform;
        let masked = props.soft_mask.is_some();
        match Self::ink(&props.paint) {
            Ink::Grey(grey) => rec.fill(path, to_display, rule, grey, masked),
            Ink::Shading => rec.shading(path, to_display),
            Ink::Tiling => {
                if let Paint::Pattern(p) = &props.paint
                    && let Pattern::Tiling(t) = &**p
                {
                    self.tile(path, props, rule, t);
                }
            }
            Ink::None => {}
        }
    }

    fn stroke(&mut self, path: &BezPath, props: &DrawProps<'_>, sp: &StrokeProps) {
        let Some(rec) = self.rec.as_mut() else { return };
        let to_display = rec.display() * props.transform;
        match Self::ink(&props.paint) {
            Ink::Grey(grey) => rec.stroke(path, to_display, sp, grey, props.soft_mask.is_some()),
            // A stroke painted with a pattern is not drawn.
            Ink::Shading | Ink::Tiling => rec.shading(path, to_display),
            Ink::None => {}
        }
    }

    /// A shape painted with a tiling pattern: the cells that reach it,
    /// interpreted into the shape as a clip.
    fn tile<'a>(
        &mut self,
        path: &BezPath,
        props: &DrawProps<'a>,
        rule: PdfRule,
        t: &TilingPattern<'a>,
    ) {
        let Some(rec) = self.rec.as_mut() else { return };
        let to_display = rec.display() * props.transform;
        let area = (props.transform * path.clone()).bounding_box();
        let step = (f64::from(t.x_step), f64::from(t.y_step));
        let Some(tiles) = rec.tiles(t.matrix, t.bbox, step, area) else {
            rec.shading(path, to_display);
            return;
        };
        if tiles.cells == 0.0 {
            return;
        }
        if tiles.cells > rec.room() as f64 {
            rec.cut();
            return;
        }
        if self.nested >= MAX_NESTED {
            rec.nested();
            return;
        }
        rec.push_clip(path, to_display, rule);
        'cells: for j in tiles.rows {
            for i in tiles.columns.clone() {
                let Some(rec) = self.rec.as_mut() else {
                    break 'cells;
                };
                if rec.done() {
                    break 'cells;
                }
                let offset = Affine::translate((i as f64 * step.0.abs(), j as f64 * step.1.abs()));
                self.nested += 1;
                t.interpret(self, t.matrix * offset, false);
                self.nested -= 1;
            }
        }
        if let Some(rec) = self.rec.as_mut() {
            rec.pop_clip();
        }
    }

    /// The shapes of the glyphs of a run that is filled.
    fn glyph_shapes<'a>(&mut self, run: &GlyphRun<'_, 'a>, props: &DrawProps<'a>) {
        let grey = match Self::ink(&props.paint) {
            Ink::Grey(g) => g,
            Ink::None => return,
            // The ink of text painted with a pattern is not known.
            Ink::Shading | Ink::Tiling => 0,
        };
        for glyph in run.glyphs() {
            let Some(rec) = self.rec.as_mut() else { return };
            if rec.done() {
                return;
            }
            match &**glyph {
                Glyph::Outline(g) => {
                    let to_display = rec.display() * props.transform * glyph.transform();
                    let key = g.identifier().cache_key();
                    if let Some(shape) = rec.glyph_shape(key, g) {
                        rec.fill_glyph(&shape, to_display, grey, props.soft_mask.is_some());
                    }
                }
                Glyph::Type3(t3) => {
                    if self.nested >= MAX_NESTED {
                        rec.nested();
                        continue;
                    }
                    self.nested += 1;
                    t3.interpret(self, props.transform, glyph.transform(), &props.paint);
                    self.nested -= 1;
                }
            }
        }
    }

    /// The text of the glyphs of a run.
    fn glyph_text(&mut self, run: &GlyphRun<'_, '_>, props: &DrawProps<'_>) {
        for glyph in run.glyphs() {
            if self.out.full() {
                return;
            }
            let m = props.transform * glyph.transform();
            let origin = m * Point::ZERO;
            let em = ((m * Point::new(0.0, 1000.0)) - origin).hypot().max(1e-6);
            let reach = match &**glyph {
                Glyph::Outline(g) => {
                    let key = g.identifier().cache_key();
                    match self.reach.get(&key) {
                        Some(r) => *r,
                        None => {
                            let r = g.outline().bounding_box().x1.max(0.0);
                            if self.reach.len() < MAX_REMEMBERED {
                                self.reach.insert(key, r);
                            }
                            r
                        }
                    }
                }
                Glyph::Type3(_) => 500.0,
            };
            let right = (m * Point::new(reach, 0.0)).x;
            if let Some(last) = &self.last {
                if (origin.y - last.y).abs() > em * 0.5 {
                    self.out.newline();
                } else if origin.x - last.right > em * 0.12 {
                    self.out.space();
                }
            }
            self.last = Some(Last { right, y: origin.y });
            let from = self.out.len();
            match glyph.as_unicode() {
                Some(BfString::Char(c)) => self.out.text(c.encode_utf8(&mut [0; 4])),
                Some(BfString::String(s)) => self.out.text(&s),
                None => {}
            }
            if self.watch && self.out.len() > from {
                // The middle of the glyph, a third of an em above its baseline.
                let at = m * Point::new(reach / 2.0, 333.0);
                self.spots.push(Spot {
                    x: at.x,
                    y: at.y,
                    from,
                    to: self.out.len(),
                });
            }
        }
    }
}

/// What a shape is painted with.
enum Ink {
    Grey(u8),
    /// A colour with no opacity: nothing is painted.
    None,
    Shading,
    Tiling,
}

impl<'a> Device<'a> for Lines<'_, '_> {
    fn draw_path(&mut self, path: &BezPath, props: DrawProps<'a>, mode: &DrawMode) {
        if !self.drawing {
            return;
        }
        match mode {
            DrawMode::Fill(rule) => self.fill(path, &props, *rule),
            DrawMode::Stroke(sp) => self.stroke(path, &props, sp),
            DrawMode::FillAndStroke(rule, sp) => {
                self.fill(path, &props, *rule);
                self.stroke(path, &props, sp);
            }
            DrawMode::Invisible => {}
        }
    }

    fn push_clip_path(&mut self, clip: &ClipPath) {
        if let Some(rec) = self.rec.as_mut().filter(|_| self.drawing) {
            let to_display = rec.display();
            rec.push_clip(&clip.path, to_display, clip.fill);
        }
    }

    fn push_transparency_group(&mut self, _: f32, mask: Option<SoftMask<'a>>, _: BlendMode) {
        if let Some(rec) = self.rec.as_mut().filter(|_| self.drawing) {
            rec.group(mask.is_some());
        }
    }

    fn draw_glyph_run(&mut self, run: &GlyphRun<'_, 'a>, props: DrawProps<'a>, mode: &DrawMode) {
        if self.text {
            self.glyph_text(run, &props);
        }
        if self.drawing && matches!(mode, DrawMode::Fill(_) | DrawMode::FillAndStroke(..)) {
            self.glyph_shapes(run, &props);
        }
    }

    fn draw_image(&mut self, image: Image<'a, '_>, _: ImageDrawProps<'a>) {
        // A picture that is an object of the file is read as a member of it:
        // only an inline one is not.
        let inline = match &image {
            Image::Raster(r) => r.stream().dict().obj_id().is_none(),
            Image::Stencil(s) => s.stream().dict().obj_id().is_none(),
        };
        if inline && let Some(rec) = self.rec.as_mut().filter(|_| self.drawing) {
            rec.picture(&image);
        }
    }

    fn pop_clip(&mut self) {
        if let Some(rec) = self.rec.as_mut().filter(|_| self.drawing) {
            rec.pop_clip();
        }
    }

    fn pop_transparency_group(&mut self) {
        if let Some(rec) = self.rec.as_mut().filter(|_| self.drawing) {
            rec.end_group();
        }
    }

    fn begin_marked_content(&mut self, tag: &[u8], properties: Option<&Dict<'_>>) {
        if let Some(rec) = self.rec.as_mut().filter(|_| self.drawing) {
            rec.marked(tag, properties);
        }
    }
}
