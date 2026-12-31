//! The text of a PDF, read by hayro: it interprets each page and hands over
//! its glyphs with their Unicode (the font's `ToUnicode`, else the glyph's name),
//! and this puts them back in lines and words from where they sit. The text
//! under the rectangle of a URI link annotation is the link's label.
//!
//! hayro puts no bound on what a stream decompresses to, nor on the size of the
//! image a dictionary or a codec's header declares (a 123 KB PDF with JBIG2
//! data for 100000 by 100000 pixels took it 8.9 GB), so it is given a PDF only
//! after exav-unpack's walk has taken every stream of it within the budget
//! (what the scanner does anyway) and `pdf_screen` has read no image size past
//! its bound; one that does not pass is cut, not read. Both read the streams
//! of an encrypted PDF as exav-unpack decrypts them, with the empty password or
//! one the caller gives: a PDF it cannot decrypt is not given to hayro,
//! and the one that opens is given the key it opened with. A PDF that hayro
//! cannot open (too damaged) has no text here. A panic in hayro is contained.
//!
//! The same interpretation hands what each page paints to a device of the
//! caller's ([`PdfPages`], for [`extract_pdf`](super::extract_pdf)). The text
//! is the same with or without.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::hayro::interpret::font::{Glyph, GlyphRun};
use crate::hayro::interpret::hayro_cmap::{BfString, WritingMode};
use crate::hayro::interpret::{
    BlendMode, CacheKey, ClipPath, Context, Device, DrawMode, DrawProps, Image, ImageDrawProps,
    InkMode, InterpreterCache, InterpreterSettings, InterpreterWarning, PageMemory, RenderContent,
    SoftMask, interpret_page,
};
use crate::hayro::syntax::object::{Array, Dict, Name, Rect as PdfRect, String as PdfString};
use crate::hayro::syntax::page::Page;
use crate::hayro::syntax::{LoadPdfError, Pdf};
use crate::pdf_model::{LINE_GAP, Membership, SPACE_GAP, decode_text_string};
use exav_unpack::page_text::{Cipher, Doc, Out, stopped};
use exav_unpack::text::Access;
use exav_unpack::{Budget, Format, Limits, walk};
use kurbo::{Affine, BezPath, Point, Rect, Shape};

use super::pdf_screen::images_are_small;

/// Glyph shapes remembered, for how far each reaches.
const MAX_REMEMBERED: usize = 1 << 16;

/// Why a file, or part of it, is not handed to a [`PdfPages`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PdfUnread {
    /// Encrypted, and opens neither with the empty password nor with one that
    /// was given (or this build cannot decrypt): no page is read.
    Encrypted,
    /// It declares an image or a stream past what the reader holds: no page is
    /// read.
    Screened,
    /// The reader cannot open the file: no page is read.
    Unopened,
    /// The reader failed on the file: the pages after the failure are not read.
    Failed,
    /// The file is damaged, or has objects past the reading limits: pages or
    /// parts of them may be missing.
    Damaged,
}

/// What of one page was not read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PageLacks {
    /// A stream decodes to more than `max_buffer_bytes`, or the work of the
    /// file reached `max_extracted_bytes`.
    pub stream_cut: bool,
    /// Part of the content could not be read.
    pub content: bool,
    /// Something the content asks for was not handed to the device: a form,
    /// pattern or inline image that does not load, or a form or glyph that
    /// draws itself or nests too deep.
    pub skipped: bool,
}

/// What draws the pages of a PDF besides their text:
/// [`extract_pdf`](super::extract_pdf).
pub trait PdfPages {
    /// The file is open: what draws its pages.
    fn open<'a>(&'a mut self, pdf: &'a Pdf<'a>) -> Box<dyn PdfDraw<'a> + 'a>;
    /// Something of the file as a whole is not read.
    fn unread(&mut self, why: PdfUnread);
}

/// The pages of one open PDF, as [`PdfPages::open`] makes them.
pub trait PdfDraw<'a> {
    /// The device that page `number` (from 1) is drawn into besides the text,
    /// in the page's user space; `None`: no more pages are wanted.
    ///
    /// With it, what the device counts what it holds in, which the interpreter
    /// then shares.
    fn page(
        &mut self,
        number: usize,
        page: &Page<'a>,
    ) -> Option<(&mut dyn Device<'a>, Arc<PageMemory>)>;
    /// The page given to the last [`Self::page`] is read.
    fn end(&mut self, number: usize, lacks: PageLacks);
}

const REBUILD_CUT: &str = "the cross-reference table of the PDF is damaged, and only part of \
the file was read to rebuild it";

const WORK_SPENT: &str = "the pages of the PDF, with what they draw or name more than once, come \
to more than --max-extracted-bytes";

const UNREAD: &str = "objects of the PDF past the reading limits were not read, and its text may \
be in them";

#[doc(hidden)]
pub fn read(
    data: &[u8],
    access: Access<'_>,
    out: &mut Out,
    mut drawing: Option<&mut dyn PdfPages>,
) {
    let Access { limits, passwords } = access;
    // A PDF exav-unpack cannot decrypt has no text here: the screens below could
    // not read its streams. The scanner reports it as encrypted on its own.
    let doc = Doc::new(data, limits);
    let cipher = doc.open(passwords, limits).cipher;
    let mut unread = |why| {
        if let Some(d) = drawing.as_deref_mut() {
            d.unread(why);
        }
    };
    if matches!(cipher, Cipher::Locked) {
        unread(PdfUnread::Encrypted);
        return;
    }
    if let Err(why) = images_are_small(&doc.reading(&cipher), limits) {
        out.cut(why);
        unread(PdfUnread::Screened);
        return;
    }
    // Every stream within the budget first: hayro does not look.
    let mut budget = Budget::with_passwords(limits.clone(), passwords.to_vec());
    match walk(Format::Pdf, &data, &mut budget, &mut |_, _, _| None::<()>) {
        Ok(_) => {}
        Err(hit) => {
            out.cut(stopped("the PDF", &hit, limits));
            unread(PdfUnread::Screened);
            return;
        }
    }
    let read = catch_unwind(AssertUnwindSafe(|| match drawing.as_deref_mut() {
        Some(d) => pages(data, out, Some(d), limits, &cipher),
        None => pages(data, out, None, limits, &cipher),
    }));
    if read.is_err() {
        out.cut("the page reader failed on the PDF, and the failure was contained");
        if let Some(d) = drawing {
            d.unread(PdfUnread::Failed);
        }
    }
}

/// `cipher` is the key the file was opened with: the reader is given it, as it
/// does not read the encryption itself.
fn pages(
    data: &[u8],
    out: &mut Out,
    mut drawing: Option<&mut dyn PdfPages>,
    limits: &Limits,
    cipher: &Cipher,
) {
    // A stream decodes to at most what a buffer may hold (--max-object-bytes);
    // one cut there is said below.
    let pdf = match Pdf::with_decryptor(data, cipher.decryptor(), limits.max_buffer_bytes) {
        Ok(pdf) => pdf,
        Err(e) => {
            if e == LoadPdfError::Unread {
                out.cut(REBUILD_CUT);
            }
            if let Some(d) = drawing {
                d.unread(match e {
                    LoadPdfError::Decryption(_) => PdfUnread::Encrypted,
                    LoadPdfError::Invalid | LoadPdfError::Unread => PdfUnread::Unopened,
                });
            }
            return;
        }
    };
    let counters = pdf.xref().counters();
    counters.set_max_work(limits.max_extracted_bytes);
    let damaged = {
        let drawer = drawing.as_deref_mut().map(|d| d.open(&pdf));
        read_pages(&pdf, out, drawer, limits.max_buffer_bytes)
    };
    if damaged && let Some(d) = drawing {
        d.unread(PdfUnread::Damaged);
    }
}

/// Whether the file was found damaged, or with objects left unread.
fn read_pages<'a>(
    pdf: &'a Pdf<'a>,
    out: &mut Out,
    mut drawer: Option<Box<dyn PdfDraw<'a> + 'a>>,
    max_held: u64,
) -> bool {
    let counters = pdf.xref().counters();
    let cache = InterpreterCache::new();
    let mut lines = Lines {
        out,
        last: None,
        reach: HashMap::new(),
        spots: Vec::new(),
        watch: false,
        text: true,
    };
    let mut drawing_on = drawer.is_some();
    // The form asks for its fields to be drawn anew from their values.
    let need_appearances = pdf
        .xref()
        .get::<Dict<'_>>(pdf.xref().root_id())
        .and_then(|catalog| catalog.get::<Dict<'_>>(b"AcroForm"))
        .is_some_and(|form| form.get::<bool>(b"NeedAppearances").unwrap_or(false));
    // Why the text is not whole. Said once the pages are read: a cut ends the
    // reading of text, and what one page lacks does not concern the next.
    let mut cut: Option<String> = None;
    for (number, page) in pdf.pages().numbered() {
        let text_on = !lines.out.full();
        if !text_on && !drawing_on {
            break;
        }
        // Said below, of the page that spent it.
        if number > 0 && counters.is_spent() {
            break;
        }
        let (mut other, shared) = match drawer.as_mut() {
            Some(d) if drawing_on => match d.page(number + 1, page) {
                Some((device, memory)) => (Some(device), Some(memory)),
                None => (None, None),
            },
            _ => (None, None),
        };
        drawing_on = other.is_some();
        if !text_on && !drawing_on {
            break;
        }
        lines.text = text_on;
        let (links, links_cut) = if text_on {
            uri_links(page, lines.out.max_links())
        } else {
            (Vec::new(), false)
        };
        if links_cut {
            lines.out.cut_links();
        }
        lines.watch = !links.is_empty();
        lines.spots.clear();
        let crop = page.intersected_crop_box();
        let bbox = Rect::new(crop.x0, crop.y0, crop.x1, crop.y1);
        // Set when the interpreter reads text with a font that stands in.
        let stood_in = Arc::new(AtomicBool::new(false));
        // Set when some of the content was not read.
        let content_cut = Arc::new(AtomicBool::new(false));
        // Set when something the content asks for was left out.
        let skipped = Arc::new(AtomicBool::new(false));
        cache.make_room(pdf.xref());
        // What the page's content may make the interpreter hold.
        let memory = shared.unwrap_or_else(|| PageMemory::new(Some(max_held)));
        let run = |content: RenderContent, device: &mut Tee<'_, '_, '_, 'a>| {
            let (font, rest) = (Arc::clone(&stood_in), Arc::clone(&content_cut));
            let left_out = Arc::clone(&skipped);
            let settings = InterpreterSettings {
                render_content: content,
                missing_glyphs: false,
                damaged_paths: true,
                warning_sink: Arc::new(move |warning| match warning {
                    InterpreterWarning::UnsupportedFont => font.store(true, Ordering::Relaxed),
                    InterpreterWarning::ContentCut => rest.store(true, Ordering::Relaxed),
                    InterpreterWarning::Skipped => left_out.store(true, Ordering::Relaxed),
                    _ => {}
                }),
                memory: memory.clone(),
                inks: InkMode::Search,
                ..InterpreterSettings::default()
            };
            let mut context = Context::new(Affine::IDENTITY, bbox, &cache, pdf.xref(), settings);
            interpret_page(page, &mut context, device);
        };
        let mut tee = Tee {
            lines: &mut lines,
            other: match &mut other {
                Some(d) => Some(&mut **d),
                None => None,
            },
        };
        run(RenderContent::PAGE, &mut tee);
        // What a stamp or a form field shows, after the page's own text.
        if page.raw().get::<Array<'_>>(b"Annots").is_some() {
            tee.lines.out.newline();
            tee.lines.last = None;
            run(RenderContent::ANNOTATIONS, &mut tee);
            if text_on {
                undrawn_text(page, need_appearances, tee.lines.out, |bytes| {
                    counters.add_work(bytes as u64);
                    let goes_on = !counters.is_spent();
                    if !goes_on {
                        cut.get_or_insert_with(|| WORK_SPENT.to_string());
                    }
                    goes_on
                });
            }
        }
        if stood_in.load(Ordering::Relaxed) {
            cut.get_or_insert_with(|| {
                format!(
                    "a font of page {} of the PDF could not be read, so its text is not to be \
                     trusted",
                    number + 1
                )
            });
        }
        let mut lacks = PageLacks {
            skipped: skipped.load(Ordering::Relaxed),
            ..PageLacks::default()
        };
        if counters.take_cut() {
            cut.get_or_insert_with(|| {
                "a stream of the PDF decodes to more than --max-object-bytes".to_string()
            });
            lacks.stream_cut = true;
        }
        if memory.is_refused() {
            cut.get_or_insert_with(|| {
                format!(
                    "page {} of the PDF holds more at once than --max-object-bytes, and is read \
                     in part",
                    number + 1
                )
            });
            lacks.stream_cut = true;
        }
        if counters.is_spent() {
            cut.get_or_insert_with(|| WORK_SPENT.to_string());
            lacks.stream_cut = true;
        } else if content_cut.load(Ordering::Relaxed) {
            cut.get_or_insert_with(|| {
                format!(
                    "part of the content of page {} of the PDF could not be read",
                    number + 1
                )
            });
            lacks.content = true;
        }
        lines.label(&links, |glyphs| {
            counters.add_work(glyphs as u64);
            let goes_on = !counters.is_spent();
            if !goes_on {
                cut.get_or_insert_with(|| WORK_SPENT.to_string());
            }
            goes_on
        });
        lines.out.newline();
        lines.last = None;
        if drawing_on && let Some(d) = drawer.as_mut() {
            d.end(number + 1, lacks);
        }
    }
    // The table is rebuilt at the opening, or when an object is asked for.
    let rebuilt = counters.take_rebuild_cut();
    if rebuilt {
        lines.out.cut(REBUILD_CUT);
    }
    if let Some(why) = cut {
        lines.out.cut(why);
    }
    let unread = counters.unread();
    if unread {
        lines.out.cut(UNREAD);
    }
    rebuilt || unread
}

/// The text of what a viewer shows on a page without the file drawing it: a
/// note's contents and a text or choice field's value, of the annotations with
/// no appearance of their own (of every sticky note, and of every field's when
/// `redraw`). `count` takes the bytes of each string read, none for each
/// annotation, and says whether to go on.
fn undrawn_text(
    page: &Page<'_>,
    redraw: bool,
    out: &mut Out,
    mut count: impl FnMut(usize) -> bool,
) {
    let Some(annots) = page.raw().get::<Array<'_>>(b"Annots") else {
        return;
    };
    for annot in annots.filter_iter::<Dict<'_>>() {
        if !count(0) {
            return;
        }
        // `Hidden` and `NoView`.
        if out.full() || annot.get::<i64>(b"F").is_some_and(|f| f & (2 | 32) != 0) {
            continue;
        }
        let subtype = annot.get::<Name<'_>>(b"Subtype");
        let widget = subtype.as_ref().is_some_and(|n| &**n == b"Widget");
        // A popup repeats the contents of its note.
        if subtype
            .as_ref()
            .is_some_and(|n| matches!(&**n, b"Link" | b"Popup"))
        {
            continue;
        }
        let drawn = annot
            .get::<Dict<'_>>(b"AP")
            .is_some_and(|ap| ap.contains_key(b"N"));
        // The appearance of a sticky note is its icon: what it says is not in it.
        let note = subtype.as_ref().is_some_and(|n| &**n == b"Text");
        if drawn && !note && !(widget && redraw) {
            continue;
        }
        let strings: Vec<PdfString<'_>> = if widget {
            match field_value(&annot, &mut count) {
                Some(value) => value,
                None => return,
            }
        } else {
            annot
                .get::<PdfString<'_>>(b"Contents")
                .into_iter()
                .collect()
        };
        for string in strings {
            if !count(string.as_bytes().len()) {
                return;
            }
            let text = decode_text_string(string.as_bytes());
            if !text.trim().is_empty() {
                out.newline();
                out.text(&text);
                out.newline();
            }
        }
    }
}

/// The value of the field a widget belongs to, as far up its parents as it is
/// written: the text of a text field, the choices of a list. `count` takes what
/// reading a list costs, since the widgets of a field share it, and says whether
/// to go on: `None` when not.
fn field_value<'a>(
    widget: &Dict<'a>,
    count: &mut impl FnMut(usize) -> bool,
) -> Option<Vec<PdfString<'a>>> {
    /// Levels of a form looked up.
    const MAX_PARENTS: usize = 32;
    /// What a byte of a list costs, in bytes of a string: a choice may be two
    /// bytes long, and is an object to read.
    const LIST_COST: usize = 16;
    let mut at = widget.clone();
    for _ in 0..MAX_PARENTS {
        if at.contains_key(b"V") {
            if let Some(one) = at.get::<PdfString<'a>>(b"V") {
                return Some(vec![one]);
            }
            let Some(list) = at.get::<Array<'a>>(b"V") else {
                return Some(Vec::new());
            };
            return count(list.data().len().saturating_mul(LIST_COST))
                .then(|| list.iter::<PdfString<'a>>().collect());
        }
        match at.get::<Dict<'a>>(b"Parent") {
            Some(parent) => at = parent,
            None => break,
        }
    }
    Some(Vec::new())
}

/// The URI links of a page, each as its rectangle (in the page's own units, as
/// the glyphs are given) and its target, and whether a link past
/// `max` was left out.
fn uri_links(page: &Page<'_>, max: usize) -> (Vec<(PdfRect, String)>, bool) {
    let mut found = Vec::new();
    for annot in crate::pdf_model::link_annotations(page.raw()) {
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

/// The device the interpreter draws a page into: it makes the text, and hands
/// all it is given to the caller's device. One type whether there is one or
/// not, so that the interpreter is compiled once.
struct Tee<'t, 'o, 'd, 'a> {
    lines: &'t mut Lines<'o>,
    other: Option<&'d mut dyn Device<'a>>,
}

/// The text being made.
struct Lines<'o> {
    out: &'o mut Out,
    /// Where the last glyph ended.
    last: Option<Point>,
    /// How far right of its origin each glyph shape reaches, in 1000 units to
    /// the em.
    reach: HashMap<u128, f64>,
    /// With `watch`, where the glyphs of the page went in the text.
    spots: Vec<Spot>,
    /// The page has links: note where its glyphs go.
    watch: bool,
    /// What is drawn makes text.
    text: bool,
}

impl Lines<'_> {
    /// Puts each link's target after the text its rectangle holds, which is
    /// the link's label. A link over no text is left to the `pdf-uris` member.
    /// `count` takes the glyphs looked at for each, and says whether to go on.
    fn label(&mut self, links: &[(PdfRect, String)], mut count: impl FnMut(usize) -> bool) {
        self.spots.sort_by(|a, b| a.y.total_cmp(&b.y));
        let mut labels = Vec::new();
        for (rect, target) in links {
            let lo = self.spots.partition_point(|s| s.y < rect.y0);
            let hi = self.spots.partition_point(|s| s.y <= rect.y1).max(lo);
            if !count(hi - lo) {
                break;
            }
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

    /// The text of the glyphs of a run.
    fn glyph_text(&mut self, run: &GlyphRun<'_, '_>, props: &DrawProps<'_>) {
        let horizontal = run.writing_mode() == WritingMode::Horizontal;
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
            // The next glyph of a word is as far as the font says, which the
            // shape may be short of (a period of a fixed-width font) or not say
            // (a font that is not in the file). One with no text may be the
            // space between two words.
            let unicode = glyph.as_unicode();
            let advance = f64::from(glyph.advance());
            let said = unicode.is_some() && advance.is_finite() && advance != 0.0;
            let (end, ahead) = match (horizontal, &**glyph) {
                (true, Glyph::Type3(_)) if said => ((advance, 0.0), (1.0, 0.0)),
                (true, _) if said => ((reach.max(advance), 0.0), (1.0, 0.0)),
                (true, _) => ((reach, 0.0), (1.0, 0.0)),
                (false, _) => ((0.0, if said { advance } else { 0.0 }), (0.0, -1.0)),
            };
            // The way the text goes on the page.
            let ahead = m * Point::from(ahead) - origin;
            let ahead = ahead / ahead.hypot().max(1e-12);
            if let Some(last) = self.last {
                let gap = origin - last;
                if gap.cross(ahead).abs() > em * LINE_GAP {
                    self.out.newline();
                } else if gap.dot(ahead) > em * SPACE_GAP {
                    self.out.space();
                }
            }
            self.last = Some(m * Point::from(end));
            let from = self.out.len();
            match unicode {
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

impl<'a> Device<'a> for Tee<'_, '_, '_, 'a> {
    fn draw_path(&mut self, path: &BezPath, props: DrawProps<'a>, mode: &DrawMode) {
        if let Some(other) = &mut self.other {
            other.draw_path(path, props, mode);
        }
    }

    fn push_clip_path(&mut self, clip: &ClipPath) {
        if let Some(other) = &mut self.other {
            other.push_clip_path(clip);
        }
    }

    fn begin_form(&mut self, key: u128) {
        if let Some(other) = &mut self.other {
            other.begin_form(key);
        }
    }

    fn end_form(&mut self) {
        if let Some(other) = &mut self.other {
            other.end_form();
        }
    }

    fn push_transparency_group(
        &mut self,
        opacity: f32,
        mask: Option<SoftMask<'a>>,
        blend: BlendMode,
        isolated: bool,
        knockout: bool,
    ) {
        if let Some(other) = &mut self.other {
            other.push_transparency_group(opacity, mask, blend, isolated, knockout);
        }
    }

    fn draw_glyph_run(&mut self, run: &GlyphRun<'_, 'a>, props: DrawProps<'a>, mode: &DrawMode) {
        if self.lines.text {
            self.lines.glyph_text(run, &props);
        }
        if let Some(other) = &mut self.other {
            other.draw_glyph_run(run, props, mode);
        }
    }

    fn draw_image(&mut self, image: Image<'a, '_>, props: ImageDrawProps<'a>) {
        if let Some(other) = &mut self.other {
            other.draw_image(image, props);
        }
    }

    fn pop_clip(&mut self) {
        if let Some(other) = &mut self.other {
            other.pop_clip();
        }
    }

    fn pop_transparency_group(&mut self) {
        if let Some(other) = &mut self.other {
            other.pop_transparency_group();
        }
    }

    fn begin_marked_content(&mut self, tag: &[u8], properties: Option<&Dict<'_>>) {
        if let Some(other) = &mut self.other {
            other.begin_marked_content(tag, properties);
        }
    }

    fn end_marked_content(&mut self) {
        if let Some(other) = &mut self.other {
            other.end_marked_content();
        }
    }

    fn set_hidden(&mut self, hidden: bool) {
        if let Some(other) = &mut self.other {
            other.set_hidden(hidden);
        }
    }

    fn set_layers(&mut self, layers: &[Rc<Membership>]) {
        if let Some(other) = &mut self.other {
            other.set_layers(layers);
        }
    }
}
