//! The codes in what a page draws. Each page is recorded as a [`Scene`] from
//! the same interpretation as its text, drawn whole by [`crate::draw`] in grey
//! with hard edges, and read as any picture is. A code too small for that scale
//! is found in a second way: the places where the page holds many small,
//! similar shapes close together are drawn at a few pixels to a module, each on
//! its own. A picture drawn inline in the content is read on its own too; a
//! picture that is an object of the file is read as a member of it. The layouts
//! of a DWG or DXF drawing are described as scenes too ([`read_drawing`]), and
//! read and reported as pages are.
//!
//! A place is found from the scene alone. Each contour with few vertices, or
//! with only horizontal and vertical sides, votes for a module size: its
//! shortest side. The sizes that most contours vote for (at least
//! [`MIN_SHAPES`], the three finder patterns of a code being nine squares) are
//! module sizes, and the contours that voted for one, as near each other as
//! a few modules, make a place. A place is read when it is at least
//! [`MIN_MODULES`] modules across in both directions (a code is 21 or more)
//! and the shapes that voted have at least [`MIN_CORNERS`] corners to a cell
//! of the place (the data of a code is as light as it is dark: it has a
//! corner to about every other cell, drawn as squares, runs or one outline;
//! the ruled lines of a table have none to hundreds). The place is drawn
//! with a margin of [`QUIET`] modules, at [`PIXELS_PER_MODULE`] pixels to
//! a module of the size found, or 3 when that is too many for the pixel limit.
//!
//! A place is drawn as a reader shows the page. Where hidden layers, masks,
//! shadings, blending, transparency or pictures could make that differ
//! from the shapes alone, it is drawn a second time without them, every shape
//! opaque. A soft mask over a shape that voted, or a shading over a place, is
//! said.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use exav_unpack::text::Access;
use kurbo::{Affine, BezPath, PathEl, Point, Rect, Shape, Stroke};

use super::{Found, Limits, Settings, find_in_levels, merge, over_pixel_limit};
use crate::draw::scene::{Blend, NONE, Op, Paint, Scene};
use crate::draw::{Deadline, DrawLimits, Gap, stroke_outline};
use crate::formats::cad;
use crate::formats::cad::draw::{self, Fonts, Lineweight, Picture};
use crate::formats::dwg::{Document, Drawing as Tessellated};
use crate::formats::pdf::record::Recorder;
use crate::formats::text::{PageLacks, PdfDraw, PdfPages, PdfUnread, extract_pdf};
use crate::hayro::interpret::{Device, PageMemory};
use crate::hayro::syntax::Pdf;
use crate::hayro::syntax::page::Page;

/// Contours that vote for a module size, at least, for it to be one.
const MIN_SHAPES: u64 = 9;
/// Modules a place is across, at least, in both directions.
const MIN_MODULES: f64 = 19.0;
/// Corners of the voting shapes to a cell (a square of a module's size) of a
/// place, at least.
const MIN_CORNERS: f64 = 0.2;
/// Modules of margin drawn around a place.
const QUIET: f64 = 4.0;
/// Pixels to a module, the first that fits the pixel limit.
const PIXELS_PER_MODULE: [f64; 2] = [4.0, 3.0];
/// Contours with more vertices than this vote only when they have no side
/// that is not horizontal or vertical.
const FEW_VERTICES: usize = 16;
/// Modules whose sizes differ by less than this ratio are one size.
const SAME_SIZE: f64 = 1.2;
/// The side of a module is at most this part of the page's.
const PAGE_MODULES: f64 = 19.0;
/// A contour is cut into pieces that stray from the curve by at most this
/// part of its own size.
const FLATTEN_PARTS: f64 = 512.0;
/// The pixels of a band drawn at a time, at most.
const BAND_PIXELS: u64 = 4 << 20;
/// Glyph shapes kept flattened.
const MAX_REMEMBERED: usize = 1 << 16;

/// A contour that votes for a module size.
struct Voter {
    bounds: [f64; 4],
    /// Its shortest side.
    size: f64,
    /// Contours of a big outline count for the sides it has.
    weight: u64,
    /// Its vertices.
    corners: u64,
    soft_mask: bool,
}

/// A place the page holds a code may be in.
struct Place {
    /// Where the voters are: `[x0, y0, x1, y1]`.
    bounds: [f64; 4],
    module: f64,
    soft_mask: bool,
    shading: bool,
}

/// The window a place is drawn in: its top left corner, in the page's units as
/// shown, and the pixels.
struct Frame {
    x: f64,
    y: f64,
    /// Pixels to a unit of the page.
    scale: f64,
    width: u32,
    height: u32,
}

/// The text of the PDF `data` (cut at `cap` bytes) and the codes in what its
/// pages draw, from one interpretation of each page. `unpack` bounds what the
/// PDF's streams decompress to.
pub(super) fn read_pdf(
    data: &[u8],
    cap: usize,
    settings: &Settings,
    unpack: Access<'_>,
) -> (exav_unpack::text::Extracted, Found) {
    let limits = settings.limits();
    let max_alloc = settings.max_alloc();
    let mut search = Search {
        limits,
        max_alloc,
        draw_limits: draw_limits(max_alloc),
        object_bytes: unpack.limits.max_buffer_bytes.min(max_alloc),
        left: unpack.limits.max_extracted_bytes,
        found: Found::default(),
    };
    let text = extract_pdf(data, cap, unpack, &mut search);
    (text, search.found)
}

/// What a recording and a drawing of the search may hold.
fn draw_limits(max_alloc: u64) -> DrawLimits {
    DrawLimits {
        max_output_pixels: None,
        // Set for each picture and each frame.
        max_picture_pixels: None,
        max_buffer_bytes: Some(max_alloc),
        max_scene_bytes: Some(max_alloc),
        max_missing_glyphs: Some(0),
        max_page_time: None,
        max_extracted_bytes: None,
    }
}

/// Pixels of the longer side of the picture a layout of a drawing is described
/// at: fine enough that its lines, a pixel wide, stay thin beside a module.
const DRAWING_SIDE: f64 = 16_384.0;
/// The same, of a layout drawn whole.
const WHOLE_DRAWING_SIDE: f64 = 4_096.0;
/// Pixels to a unit (1/72 inch) of a PDF page drawn whole.
const PAGE_SCALE: f64 = super::PAGE_DPI / 72.0;

/// The fonts of a drawing drawn whole: those of its thumbnail, where the build
/// has them. Block characters are rectangles all the same.
fn drawing_fonts(max_alloc: u64) -> Fonts {
    #[cfg(feature = "thumbnail")]
    let mut fonts =
        crate::fonts::drawing(&[], None, max_alloc).unwrap_or_else(|_| Fonts::new(max_alloc));
    #[cfg(not(feature = "thumbnail"))]
    let mut fonts = Fonts::new(max_alloc);
    fonts.draw_blocks();
    fonts
}

/// The codes in the drawing `model`: each layout, model space first, described
/// as `exav-render` draws it, on white, and searched as a page is. Where layers
/// are off or frozen, it is searched again with all of them.
pub(super) fn read_drawing(model: Result<cad::Drawing, cad::Error>, settings: &Settings) -> Found {
    let limits = settings.limits();
    let max_alloc = settings.max_alloc();
    let mut found = Found::default();
    let model = match model {
        Ok(model) => model,
        Err(cad::Error::LimitExceeded(why)) => {
            found.cut = Some(format!(
                "QR codes: the drawing is past a limit of its reader: {why} (the size follows \
                 --max-object-bytes)"
            ));
            return found;
        }
        Err(_) => {
            found.unread = Some("QR codes: the drawing cannot be read".to_string());
            return found;
        }
    };
    if let Some(why) = &model.limit_reached {
        found.cut = Some(format!(
            "QR codes: the drawing reader reached a limit and left data out ({why}); its limits \
             follow --max-object-bytes"
        ));
    }
    let document = Document::from_model(model);
    let draw_limits = DrawLimits {
        max_page_time: limits.max_time,
        ..draw_limits(max_alloc)
    };
    let budget = limits
        .max_shapes
        .map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));
    let mut fonts = drawing_fonts(max_alloc);
    let paper = document.layouts().into_iter().filter(|l| !l.is_model);
    let layouts = std::iter::once(None).chain(paper.map(|l| Some(l.name)));
    for (at, name) in layouts.enumerate() {
        let number = at + 1;
        if let Some(max) = limits.max_pages
            && number as u64 > max
        {
            found.cut.get_or_insert_with(|| {
                format!(
                    "QR codes: a drawing of more than {max} layouts: the rest are not read \
                     (--max-qr-pages)"
                )
            });
            break;
        }
        let reading = Reading {
            number,
            limits: &limits,
            max_alloc,
            draw_limits: &draw_limits,
            deadline: Deadline::after(limits.max_time),
            until: super::deadline(&limits),
        };
        let ground = Some([255; 3]);
        let drawing = document.tessellate_until(name.as_deref(), ground, budget, reading.until);
        if reading.deadline.passed() {
            reading.took_too_long(&mut found);
        } else if drawing.warnings.scene_truncated > 0 {
            found.cut.get_or_insert_with(|| {
                format!(
                    "QR codes: layout {number} of the drawing has more strokes and fill corners \
                     than --max-qr-draw-ops"
                )
            });
        }
        reading.layout(&drawing, &mut fonts, &mut found);
    }
    found
}

/// The search of one PDF.
struct Search {
    limits: Limits,
    max_alloc: u64,
    draw_limits: DrawLimits,
    /// What the inline pictures of one page may decode to.
    object_bytes: u64,
    /// What those of the whole file may still decode to.
    left: u64,
    found: Found,
}

impl PdfPages for Search {
    fn open<'a>(&'a mut self, pdf: &'a Pdf<'a>) -> Box<dyn PdfDraw<'a> + 'a> {
        Box::new(Pages {
            pdf,
            limits: &self.limits,
            max_alloc: self.max_alloc,
            draw_limits: &self.draw_limits,
            object_bytes: self.object_bytes,
            left: &mut self.left,
            found: &mut self.found,
            page: None,
        })
    }

    fn unread(&mut self, why: PdfUnread) {
        let found = &mut self.found;
        match why {
            PdfUnread::Encrypted => {
                found.unread.get_or_insert_with(|| {
                    "QR codes: an encrypted PDF that opens neither with the empty password nor \
                     with one that was given is not read"
                        .to_string()
                });
            }
            PdfUnread::Screened => {
                found.cut.get_or_insert_with(|| {
                    "QR codes: a PDF with an image or a stream past the reading limits is not \
                     read"
                        .to_string()
                });
            }
            PdfUnread::Unopened => {
                found.unread.get_or_insert_with(|| {
                    "QR codes: the PDF cannot be opened to read its pages".to_string()
                });
            }
            PdfUnread::Damaged => {
                found.cut.get_or_insert_with(|| {
                    "QR codes: the PDF is damaged or has objects past the reading limits, and \
                     pages or parts of them may not be read"
                        .to_string()
                });
            }
            // `Failed`, and any reason added later.
            _ => {
                found.unread.get_or_insert_with(|| {
                    "QR codes: the PDF reader failed on this file".to_string()
                });
            }
        }
    }
}

/// The pages of the open file, one recorded at a time.
struct Pages<'a> {
    pdf: &'a Pdf<'a>,
    limits: &'a Limits,
    max_alloc: u64,
    draw_limits: &'a DrawLimits,
    object_bytes: u64,
    left: &'a mut u64,
    found: &'a mut Found,
    page: Option<Recording<'a>>,
}

/// The page being interpreted.
struct Recording<'a> {
    recorder: Recorder<'a, 'a>,
    /// From the page's user space to the page as shown.
    display: Affine,
    /// The crop box, in user space.
    crop: Rect,
    size: (f64, f64),
    /// The page's time, for recording, drawing and reading it.
    deadline: Deadline,
    until: Option<Instant>,
}

impl<'a> PdfDraw<'a> for Pages<'a> {
    fn page(
        &mut self,
        number: usize,
        page: &Page<'a>,
    ) -> Option<(&mut dyn Device<'a>, Arc<PageMemory>)> {
        if let Some(max) = self.limits.max_pages
            && number as u64 > max
        {
            self.found.cut.get_or_insert_with(|| {
                format!(
                    "QR codes: a PDF of more than {max} pages: the rest are not read \
                     (--max-qr-pages)"
                )
            });
            return None;
        }
        let (width, height) = page.render_dimensions();
        let crop = page.intersected_crop_box();
        let deadline = Deadline::after(self.limits.max_time);
        let mut recorder = Recorder::new(
            [width, height],
            self.draw_limits,
            self.pdf.xref(),
            Arc::new(AtomicBool::new(false)),
        );
        recorder.for_search(deadline);
        let recording = self.page.insert(Recording {
            recorder,
            display: Affine::new(page.initial_transform(true).as_coeffs()),
            crop: Rect::new(crop.x0, crop.y0, crop.x1, crop.y1),
            size: (f64::from(width), f64::from(height)),
            deadline,
            until: super::deadline(self.limits),
        });
        let memory = recording.recorder.memory();
        Some((&mut recording.recorder, memory))
    }

    fn end(&mut self, number: usize, lacks: PageLacks) {
        let Some(recording) = self.page.take() else {
            return;
        };
        let Recording {
            recorder,
            display,
            crop,
            size,
            deadline,
            until,
        } = recording;
        let reading = Reading {
            number,
            limits: self.limits,
            max_alloc: self.max_alloc,
            draw_limits: self.draw_limits,
            deadline,
            until,
        };
        let mut scene = recorder.finish();
        reading.lacks(&scene, lacks, self.found);
        reading.pictures(&scene, lacks, self.object_bytes, self.left, self.found);
        let whole = Some(PAGE_SCALE);
        reading.places(&mut scene, display, crop, size, whole, self.found);
    }
}

/// What reading one recorded page takes.
struct Reading<'a> {
    number: usize,
    limits: &'a Limits,
    max_alloc: u64,
    draw_limits: &'a DrawLimits,
    deadline: Deadline,
    until: Option<Instant>,
}

impl Reading<'_> {
    fn took_too_long(&self, into: &mut Found) {
        let ms = self.limits.max_time.map_or(0, |t| t.as_millis());
        let number = self.number;
        into.cut.get_or_insert_with(|| {
            format!("QR codes: page {number} took over {ms} ms to draw and read (--max-qr-millis)")
        });
    }

    fn not_drawn(&self, into: &mut Found) {
        let number = self.number;
        into.unread.get_or_insert_with(|| {
            format!(
                "QR codes: part of page {number} is not drawn: a form, glyph or pattern that does \
                 not load or nests too deep"
            )
        });
    }

    fn picture_unread(&self, into: &mut Found) {
        let number = self.number;
        into.unread.get_or_insert_with(|| {
            format!(
                "QR codes: an inline picture of page {number} is not read (a filter that is not \
                 decoded, or data that does not decode)"
            )
        });
    }

    fn pictures_too_large(&self, into: &mut Found) {
        let number = self.number;
        into.cut.get_or_insert_with(|| {
            format!(
                "QR codes: the inline pictures of page {number} decode to more than the object \
                 limit (--max-object-bytes)"
            )
        });
    }

    /// What the interpreter and the recorder say was left out of the page.
    fn lacks(&self, scene: &Scene<'_>, lacks: PageLacks, into: &mut Found) {
        let number = self.number;
        // A page cut at what it may hold is also one with a stream cut: what
        // the drawing says is the better reason.
        if lacks.stream_cut && !scene.gaps.contains(&Gap::SceneSize) {
            into.cut.get_or_insert_with(|| {
                format!(
                    "QR codes: a stream of page {number} decodes to more than the object limit \
                     (--max-object-bytes)"
                )
            });
        }
        if lacks.content {
            into.unread.get_or_insert_with(|| {
                format!("QR codes: part of the content of page {number} could not be read")
            });
        }
        if lacks.skipped {
            self.not_drawn(into);
        }
        for gap in &scene.gaps {
            match gap {
                Gap::Time => self.took_too_long(into),
                Gap::SceneSize => {
                    into.cut.get_or_insert_with(|| {
                        format!(
                            "QR codes: the drawing of page {number} is past the object limit \
                             (--max-object-bytes)"
                        )
                    });
                }
                Gap::Skipped => self.not_drawn(into),
                // A picture cut with its stream is said above.
                Gap::Picture if !lacks.stream_cut => self.picture_unread(into),
                _ => {}
            }
        }
    }

    /// The codes in the pictures drawn inline on the page. A decoded picture
    /// counts a byte a pixel, within `object_bytes` for the page and `left`
    /// for the file.
    fn pictures(
        &self,
        scene: &Scene<'_>,
        lacks: PageLacks,
        object_bytes: u64,
        left: &mut u64,
        into: &mut Found,
    ) {
        let mut pictures = Vec::new();
        inline_pictures(scene, &mut pictures);
        let mut total = 0u64;
        let mut room = object_bytes;
        for (scene, index, stencil) in pictures {
            if self.deadline.passed() {
                self.took_too_long(into);
                return;
            }
            let source = &scene.pictures[index];
            let (width, height) = source.size();
            let pixels = u64::from(width) * u64::from(height);
            total = total.saturating_add(pixels);
            if let Some(max) = self.limits.max_pixels
                && total > max
            {
                let number = self.number;
                into.cut.get_or_insert_with(|| {
                    format!(
                        "QR codes: the inline pictures of page {number} have more than {max} \
                         pixels (--max-qr-pixels)"
                    )
                });
                return;
            }
            if pixels > room || pixels.saturating_mul(4) > self.max_alloc {
                self.pictures_too_large(into);
                continue;
            }
            if pixels > *left {
                into.cut.get_or_insert_with(|| {
                    "QR codes: the inline pictures of the PDF decode to more than \
                     --max-extracted-bytes"
                        .to_string()
                });
                return;
            }
            room -= pixels;
            *left -= pixels;
            let limits = DrawLimits {
                max_picture_pixels: Some(self.max_alloc / 4),
                max_buffer_bytes: Some(object_bytes),
                ..self.draw_limits.clone()
            };
            let window = Default::default();
            let decoded = match source.decode((width, height), window, &limits, self.deadline) {
                Ok(decoded) => decoded,
                Err(Gap::Time) => {
                    self.took_too_long(into);
                    return;
                }
                Err(Gap::PictureSize) => {
                    self.pictures_too_large(into);
                    continue;
                }
                Err(_) => {
                    if !lacks.stream_cut {
                        self.picture_unread(into);
                    }
                    continue;
                }
            };
            // A code can be lost in a picture decoded smaller than it is.
            if decoded.coarse {
                self.pictures_too_large(into);
            }
            if decoded.gap.is_some() && !lacks.stream_cut {
                self.picture_unread(into);
            }
            // Premultiplied, so over white; a stencil is black where it paints.
            let grey = decoded
                .data
                .as_chunks::<4>()
                .0
                .iter()
                .map(|&[r, g, b, a]| {
                    let paper = 255 - u32::from(a);
                    if stencil {
                        return paper as u8;
                    }
                    let ink = (u32::from(r) * 299 + u32::from(g) * 587 + u32::from(b) * 114) / 1000;
                    (ink + paper).min(255) as u8
                })
                .collect();
            let mut part = find_in_levels(
                decoded.width as usize,
                decoded.height as usize,
                grey,
                self.max_alloc,
                self.limits,
                self.until,
            );
            let number = self.number;
            for why in [&mut part.cut, &mut part.unread].into_iter().flatten() {
                why.push_str(&format!(" (an inline picture of page {number})"));
            }
            merge(into, part);
        }
    }

    /// The codes in the shapes of one layout of a drawing.
    fn layout(&self, drawing: &Tessellated, fonts: &mut Fonts, into: &mut Found) {
        let [mut min_x, mut min_y, mut max_x, mut max_y] = drawing.extents.map(f64::from);
        if let Some([x0, y0, x1, y1]) = draw::block_bounds(drawing) {
            (min_x, min_y) = (min_x.min(x0), min_y.min(y0));
            (max_x, max_y) = (max_x.max(x1), max_y.max(y1));
        }
        let (width, height) = (max_x - min_x, max_y - min_y);
        let longest = width.max(height);
        // Nothing drawn, or points only.
        if !(longest > 0.0 && longest.is_finite()) {
            return;
        }
        let center = [
            drawing.origin[0] + (min_x + max_x) / 2.0,
            drawing.origin[1] + (min_y + max_y) / 2.0,
        ];
        let hidden = drawing.layers.iter().any(|l| l.off || l.frozen);
        let every = hidden.then(|| {
            let all = drawing.layers.iter();
            all.map(|l| (l.name.clone(), true)).collect()
        });
        let picture = |longer_side: f64, layers| {
            let units = longest / longer_side;
            // A line has a side all the same.
            let side = |length: f64| (length.max(longest / 100.0) / units).round() as u32;
            Picture {
                width: side(width),
                height: side(height),
                center,
                units,
                ground: [255; 3],
                opaque: true,
                lineweight: Lineweight::Screen,
                layers,
            }
        };
        let size = |picture: &Picture| (f64::from(picture.width), f64::from(picture.height));
        for layers in std::iter::once(Vec::new()).chain(every) {
            let fine = picture(DRAWING_SIDE, Vec::clone(&layers));
            // No fonts: a letter is no part of a code.
            let mut blocks = Fonts::new(0);
            blocks.draw_blocks();
            let (mut scene, _) = draw::scene(drawing, &fine, &mut blocks, self.draw_limits);
            self.lacks(&scene, PageLacks::default(), into);
            let (w, h) = size(&fine);
            let page = Rect::new(0.0, 0.0, w, h);
            self.places(&mut scene, Affine::IDENTITY, page, (w, h), None, into);
            drop(scene);

            let whole = picture(WHOLE_DRAWING_SIDE, layers);
            let (scene, _) = draw::scene(drawing, &whole, fonts, self.draw_limits);
            self.lacks(&scene, PageLacks::default(), into);
            self.whole(&scene, Affine::IDENTITY, size(&whole), 1.0, into);
        }
    }

    /// This reading with `time` from now.
    fn with_time(&self, time: Option<Duration>) -> Reading<'_> {
        Reading {
            deadline: Deadline::after(time),
            until: time.and_then(|time| Instant::now().checked_add(time)),
            ..*self
        }
    }

    /// The codes in the page drawn whole at `scale` pixels to a unit, or
    /// smaller where that is over a limit: what is then too small to read is
    /// for [`Reading::places`]. It has the time of a picture of its own.
    fn whole(
        &self,
        scene: &Scene<'_>,
        display: Affine,
        (width, height): (f64, f64),
        scale: f64,
        into: &mut Found,
    ) {
        if nothing_more(scene) {
            return;
        }
        let most = self.limits.max_pixels.unwrap_or(u64::MAX);
        let most = most.min(self.max_alloc / 4) as f64;
        let scale = scale
            .min((most / (width * height)).sqrt())
            .min(f64::from(u16::MAX) / width.max(height));
        let side = |length: f64| (length * scale).floor().max(1.0) as u32;
        let frame = Frame {
            x: 0.0,
            y: 0.0,
            scale,
            width: side(width),
            height: side(height),
        };
        self.with_time(self.limits.max_time)
            .draw(scene, display, &[frame], into);
    }

    /// The codes in the shapes of the page, each place drawn on its own, and
    /// with a scale for `whole` those in [`Reading::whole`].
    fn places(
        &self,
        scene: &mut Scene<'_>,
        display: Affine,
        crop: Rect,
        size: (f64, f64),
        whole: Option<f64>,
        into: &mut Found,
    ) {
        let (width, height) = size;
        if !(width > 0.0 && height > 0.0 && width.is_finite() && height.is_finite()) {
            return;
        }
        let mut walk = Walk {
            reading: self,
            most: width.min(height) / PAGE_MODULES,
            page: Rect::new(0.0, 0.0, width, height),
            crop,
            shapes: 0,
            over: false,
            late: false,
            steps: 0,
            voters: Vec::new(),
            shadings: Vec::new(),
            glyphs: HashMap::new(),
        };
        walk.scene(scene, display, false, 0);
        if walk.over {
            let (number, max) = (self.number, self.limits.max_shapes.unwrap_or(0));
            into.cut.get_or_insert_with(|| {
                format!("QR codes: page {number} draws more than {max} shapes (--max-qr-draw-ops)")
            });
        }
        if walk.late {
            self.took_too_long(into);
        }
        let Walk {
            voters, shadings, ..
        } = walk;
        let mut done: Vec<[f64; 4]> = Vec::new();
        let mut frames = Vec::new();
        for place in places(&voters, &shadings, [width, height], self, into) {
            // A place inside one read already is read once.
            if done.iter().any(|d| mostly_in(place.bounds, *d)) {
                continue;
            }
            done.push(place.bounds);
            if let Some(why) = unmodelled(&place, self.number) {
                into.unread.get_or_insert(why);
            }
            frames.extend(frame_of(&place, self.limits, self.number, into));
        }
        let again =
            !frames.is_empty() && self.draw(scene, display, &frames, into) && has_effects(scene);
        let left = self
            .until
            .map(|until| until.saturating_duration_since(Instant::now()));
        if let Some(scale) = whole {
            self.whole(scene, display, size, scale, into);
        }
        // Last: it changes the scene.
        if again {
            strip(scene);
            self.with_time(left).draw(scene, display, &frames, into);
        }
    }

    /// Draws each frame and reads it. `false`: the page's time ran out.
    fn draw(&self, scene: &Scene<'_>, display: Affine, frames: &[Frame], into: &mut Found) -> bool {
        let max_alloc = self.max_alloc;
        for frame in frames {
            let pixels = u64::from(frame.width) * u64::from(frame.height);
            if pixels > max_alloc {
                memory(max_alloc, into);
                continue;
            }
            let to_frame =
                Affine::scale(frame.scale) * Affine::translate((-frame.x, -frame.y)) * display;
            let limits = DrawLimits {
                max_output_pixels: Some(pixels.max(max_alloc / 4)),
                ..self.draw_limits.clone()
            };
            let deadline = self.deadline;
            let band = BAND_PIXELS.min(max_alloc / 8) as u32;
            let drawn = crate::draw::grey(
                scene,
                to_frame,
                frame.width,
                frame.height,
                &limits,
                &move || deadline.passed(),
                band,
            );
            let (grey, gaps) = match drawn {
                Ok(drawn) => drawn,
                Err(Gap::OutputSize) => {
                    memory(max_alloc, into);
                    continue;
                }
                Err(_) => {
                    let number = self.number;
                    into.unread.get_or_insert_with(|| {
                        format!("QR codes: page {number} could not be drawn")
                    });
                    continue;
                }
            };
            for gap in gaps {
                match gap {
                    Gap::Time => {
                        self.took_too_long(into);
                        return false;
                    }
                    Gap::OutputSize | Gap::SceneSize => memory(max_alloc, into),
                    Gap::Failed => self.not_drawn(into),
                    // What the recording lacks is said already.
                    _ => {}
                }
            }
            let part = find_in_levels(
                frame.width as usize,
                frame.height as usize,
                grey,
                max_alloc,
                self.limits,
                self.until,
            );
            merge(into, part);
        }
        true
    }
}

fn memory(max_alloc: u64, into: &mut Found) {
    into.cut.get_or_insert_with(|| {
        format!("QR codes: the search needs more than {max_alloc} bytes of memory")
    });
}

/// Whether the page is blank or one stored picture (a scan), which is read as
/// a member of the file.
fn nothing_more(scene: &Scene<'_>) -> bool {
    let mut painted = scene.ops.iter().filter(|op| {
        matches!(
            op,
            Op::Fill { .. } | Op::Stroke { .. } | Op::Glyphs { .. } | Op::Picture { .. }
        )
    });
    match (painted.next(), painted.next()) {
        (None, _) => true,
        (Some(Op::Picture { picture, .. }), None) => scene
            .pictures
            .get(*picture as usize)
            .is_some_and(|p| p.stored()),
        _ => false,
    }
}

/// The inline pictures the scene and the ones in it draw, each once: the scene
/// that holds it, its index there, and whether it is a stencil.
fn inline_pictures<'s, 'a>(scene: &'s Scene<'a>, into: &mut Vec<(&'s Scene<'a>, usize, bool)>) {
    let mut seen = HashSet::new();
    for op in &scene.ops {
        if let Op::Picture { picture, paint, .. } = *op
            && scene
                .pictures
                .get(picture as usize)
                .is_some_and(|p| !p.stored())
            && seen.insert(picture)
        {
            into.push((scene, picture as usize, paint != NONE));
        }
    }
    for inner in &scene.scenes {
        inline_pictures(inner, into);
    }
}

/// Whether the scene draws something that may show its shapes otherwise than
/// as they are.
fn has_effects(scene: &Scene<'_>) -> bool {
    let styled = scene.ops.iter().any(|op| match *op {
        Op::Fill { style, .. } | Op::Stroke { style, .. } | Op::Glyphs { style, .. } => {
            style.mask != NONE || style.blend != Blend::Normal
        }
        Op::Picture { .. } => true,
        Op::PushGroup {
            alpha, blend, mask, ..
        } => alpha < 1.0 || blend != Blend::Normal || mask != NONE,
        _ => false,
    });
    styled
        || scene.layers.iter().any(|layer| layer.hidden)
        || scene.paints.iter().any(|paint| match paint {
            Paint::Solid([.., a]) => (1..255).contains(a),
            Paint::Shading(_) => true,
            Paint::Tiling(tiling) => tiling.opacity < 1.0,
        })
        || scene.scenes.iter().any(has_effects)
}

/// Leaves the shapes alone: every layer shown, no picture, shading or mask, no
/// blending, and every colour opaque, over white.
fn strip(scene: &mut Scene<'_>) {
    let shading: Vec<bool> = scene
        .paints
        .iter()
        .map(|paint| matches!(paint, Paint::Shading(_)))
        .collect();
    let is_shading = |paint: u32| shading.get(paint as usize) == Some(&true);
    for op in &mut scene.ops {
        match op {
            Op::Fill { paint, .. } | Op::Stroke { paint, .. } if is_shading(*paint) => {
                *op = Op::Nop;
            }
            Op::Picture { .. } => *op = Op::Nop,
            Op::PushGroup {
                alpha,
                blend,
                isolated,
                knockout,
                mask,
            } => {
                (*alpha, *blend, *mask) = (1.0, Blend::Normal, NONE);
                (*isolated, *knockout) = (false, false);
            }
            _ => {}
        }
        if let Op::Fill { style, .. } | Op::Stroke { style, .. } | Op::Glyphs { style, .. } = op {
            (style.blend, style.mask, style.layer) = (Blend::Normal, NONE, NONE);
        }
    }
    for paint in &mut scene.paints {
        match paint {
            Paint::Solid([r, g, b, a]) if *a > 0 => {
                let over = |c: u8| {
                    let a = u32::from(*a);
                    ((u32::from(c) * a + 255 * (255 - a)) / 255) as u8
                };
                [*r, *g, *b] = [over(*r), over(*g), over(*b)];
                *a = 255;
            }
            // The ink of text painted with a shading is not known.
            Paint::Shading(_) => *paint = Paint::Solid([0, 0, 0, 255]),
            Paint::Tiling(tiling) => tiling.opacity = 1.0,
            Paint::Solid(_) => {}
        }
    }
    scene.scenes.iter_mut().for_each(strip);
}

/// The contours of a shape, each a closed polygon.
type Contours = Vec<Vec<[f32; 2]>>;

/// The shapes of a scene, as they vote for a module size.
struct Walk<'r> {
    reading: &'r Reading<'r>,
    /// The longest shortest side that votes.
    most: f64,
    /// The page as shown.
    page: Rect,
    /// The page in user space.
    crop: Rect,
    /// Contours counted against [`Limits::max_shapes`].
    shapes: u64,
    over: bool,
    late: bool,
    steps: u64,
    voters: Vec<Voter>,
    /// The bounds of what a shading or a pattern paints and no voter shows.
    shadings: Vec<[f64; 4]>,
    /// Glyph shapes flattened, by their scene and index.
    glyphs: HashMap<(usize, u32), Rc<Contours>>,
}

impl Walk<'_> {
    fn stopped(&mut self) -> bool {
        self.steps += 1;
        if self.steps.is_multiple_of(256) && self.reading.deadline.passed() {
            self.late = true;
        }
        self.over || self.late
    }

    /// Contours the page may still have.
    fn room(&self) -> u64 {
        self.reading
            .limits
            .max_shapes
            .map_or(u64::MAX, |max| max.saturating_sub(self.shapes))
    }

    /// The shapes of `scene`, whose space `to_page` takes to the page as shown.
    /// `masked`: under a group with a soft mask. `depth`: in pattern cells.
    fn scene(&mut self, scene: &Scene<'_>, to_page: Affine, masked: bool, depth: u32) {
        self.ops(scene, &scene.ops, to_page, masked, depth);
    }

    /// [`Walk::scene`] for some of the operations of `scene`.
    fn ops(&mut self, scene: &Scene<'_>, ops: &[Op], to_page: Affine, masked: bool, depth: u32) {
        let mut groups = Vec::new();
        let mut under = masked;
        for op in ops {
            if self.stopped() {
                return;
            }
            match *op {
                Op::PushClip { path, to, .. } => {
                    if let Some(path) = scene.paths.get(path as usize) {
                        self.add(&path.to_path(), to_page * to.get(), None);
                    }
                }
                Op::PushGroup { mask, .. } => {
                    groups.push(under);
                    under |= mask != NONE;
                }
                Op::PopGroup => under = groups.pop().unwrap_or(masked),
                // Fills and strokes only, so this goes one call deep.
                Op::Repeat { start, end, by } => {
                    if let Some(again) = scene.ops.get(start as usize..end as usize) {
                        self.ops(scene, again, to_page * by.get(), under, depth);
                    }
                }
                Op::Fill {
                    path,
                    paint,
                    to,
                    style,
                    ..
                } => {
                    let (Some(path), to) = (scene.paths.get(path as usize), to.get()) else {
                        continue;
                    };
                    let path = &path.to_path();
                    let soft = under || style.mask != NONE;
                    match scene.paints.get(paint as usize) {
                        Some(Paint::Solid([.., a])) if *a > 0 => {
                            self.add(path, to_page * to, Some(soft));
                        }
                        Some(Paint::Shading(_)) => self.shading(path, to_page * to),
                        Some(Paint::Tiling(tiling)) => {
                            self.tile(scene, path, to, to_page, tiling, soft, depth);
                        }
                        _ => {}
                    }
                }
                Op::Stroke {
                    path,
                    stroke,
                    paint,
                    to,
                    style,
                    ..
                } => {
                    let (Some(path), Some(stroke)) = (
                        scene.paths.get(path as usize),
                        scene.strokes.get(stroke as usize),
                    ) else {
                        continue;
                    };
                    let path = &path.to_path();
                    let soft = under || style.mask != NONE;
                    match scene.paints.get(paint as usize) {
                        Some(Paint::Solid([.., a])) if *a > 0 => {
                            self.stroke(path, to_page * to.get(), stroke, soft);
                        }
                        Some(Paint::Shading(_) | Paint::Tiling(_)) => {
                            self.shading(path, to_page * to.get());
                        }
                        _ => {}
                    }
                }
                Op::Glyphs {
                    start,
                    end,
                    to,
                    stroke: NONE,
                    paint,
                    style,
                    ..
                } => {
                    if let Some(Paint::Solid([.., 0])) = scene.paints.get(paint as usize) {
                        continue;
                    }
                    let soft = under || style.mask != NONE;
                    let glyphs = scene.glyphs.get(start as usize..end as usize);
                    for glyph in glyphs.unwrap_or_default() {
                        if self.stopped() {
                            return;
                        }
                        let at = to_page * to.get() * glyph.to.get();
                        self.glyph(scene, glyph.outline, at, soft);
                    }
                }
                _ => {}
            }
        }
    }

    /// The contours of `path` under `m`, counted, and voting when `vote` says
    /// whether they are under a soft mask. A shape outside the page, or with a
    /// coordinate that is not finite, is left out.
    fn add(&mut self, path: &BezPath, m: Affine, vote: Option<bool>) {
        let placed = m * path.clone();
        if !placed.is_finite() {
            return;
        }
        let contours = flatten(&placed, 0.0);
        self.contours(&contours, vote);
    }

    fn contours(&mut self, contours: &[Vec<[f32; 2]>], vote: Option<bool>) {
        let mut bounds = [f64::MAX, f64::MAX, f64::MIN, f64::MIN];
        for p in contours.iter().flatten() {
            let (x, y) = (f64::from(p[0]), f64::from(p[1]));
            bounds = [
                bounds[0].min(x),
                bounds[1].min(y),
                bounds[2].max(x),
                bounds[3].max(y),
            ];
        }
        let page = self.page;
        if contours.is_empty()
            || !(bounds[2] >= page.x0
                && bounds[0] <= page.x1
                && bounds[3] >= page.y0
                && bounds[1] <= page.y1)
        {
            return;
        }
        if contours.len() as u64 > self.room() {
            self.over = true;
            return;
        }
        self.shapes = self.shapes.saturating_add(contours.len() as u64);
        if let Some(soft) = vote {
            let most = self.most;
            self.voters
                .extend(contours.iter().filter_map(|c| voter(c, most, soft)));
        }
    }

    fn glyph(&mut self, scene: &Scene<'_>, outline: u32, at: Affine, soft: bool) {
        let key = (std::ptr::from_ref(scene) as usize, outline);
        let shape = match self.glyphs.get(&key) {
            Some(shape) => Rc::clone(shape),
            None => {
                let Some(source) = scene.outlines.get(outline as usize) else {
                    return;
                };
                // Half a unit of the glyph's, which are a thousand to the em.
                let shape = Rc::new(flatten(&source.path(), 0.5));
                if self.glyphs.len() < MAX_REMEMBERED {
                    self.glyphs.insert(key, Rc::clone(&shape));
                }
                shape
            }
        };
        let placed: Vec<Vec<[f32; 2]>> = shape
            .iter()
            .map(|contour| {
                contour
                    .iter()
                    .map(|p| {
                        let q = at * Point::new(f64::from(p[0]), f64::from(p[1]));
                        [q.x as f32, q.y as f32]
                    })
                    .collect()
            })
            .collect();
        if placed.iter().flatten().flatten().all(|c| c.is_finite()) {
            self.contours(&placed, Some(soft));
        }
    }

    /// The outline of a stroke.
    fn stroke(&mut self, path: &BezPath, m: Affine, stroke: &Stroke, soft: bool) {
        let width = stroke.width;
        if !path.is_finite() || !(width > 0.0 && width.is_finite()) {
            return;
        }
        let size = path.control_box();
        let diagonal = size.width().hypot(size.height());
        let mut style = stroke.clone();
        let period: f64 = style.dash_pattern.iter().sum();
        let dashed = period > 0.0
            && style
                .dash_pattern
                .iter()
                .all(|d| d.is_finite() && *d >= 0.0);
        if !dashed {
            style.dash_pattern.clear();
        } else {
            // One shape to a dash, counted before any is made.
            let accuracy = (diagonal / 1024.0).max(1e-6);
            let pairs = (style.dash_pattern.len() as f64 / 2.0).ceil();
            let dashes = path.perimeter(accuracy) / period * pairs;
            if dashes.is_nan() || dashes > self.room() as f64 {
                self.over = true;
                return;
            }
        }
        let tolerance = (width / 10.0).max(diagonal / 4096.0).max(1e-6);
        let outline = stroke_outline(path, &style, tolerance);
        self.add(&outline, m, Some(soft));
    }

    /// Notes what a shading or an unplaced pattern paints.
    fn shading(&mut self, path: &BezPath, m: Affine) {
        let bounds = (m * path.clone()).control_box();
        if bounds.is_finite() {
            self.shadings
                .push([bounds.x0, bounds.y0, bounds.x1, bounds.y1]);
        }
    }

    /// A shape painted with a tiling pattern: the shapes of each cell that
    /// reaches it.
    #[allow(clippy::too_many_arguments)]
    fn tile(
        &mut self,
        scene: &Scene<'_>,
        path: &BezPath,
        to: Affine,
        to_page: Affine,
        tiling: &crate::draw::scene::Tiling,
        soft: bool,
        depth: u32,
    ) {
        let mut area = (to * path.clone()).bounding_box();
        if depth == 0 {
            area = area.intersect(self.crop);
        }
        let step = (
            f64::from(tiling.step[0]).abs(),
            f64::from(tiling.step[1]).abs(),
        );
        let Some(tiles) = tiles(tiling.matrix, tiling.bbox, step, area) else {
            self.shading(path, to_page * to);
            return;
        };
        if tiles.cells == 0.0 {
            return;
        }
        if tiles.cells > self.room() as f64 {
            self.over = true;
            return;
        }
        let Some(cell) = scene.scenes.get(tiling.cell as usize) else {
            return;
        };
        self.add(path, to_page * to, None);
        for j in tiles.rows {
            for i in tiles.columns.clone() {
                if self.stopped() {
                    return;
                }
                let offset = Affine::translate((i as f64 * step.0, j as f64 * step.1));
                let at = to_page * tiling.matrix * offset;
                self.scene(cell, at, soft, depth + 1);
            }
        }
    }
}

/// The tiles of a pattern a shape needs.
struct Tiles {
    /// How many.
    cells: f64,
    columns: std::ops::Range<i64>,
    rows: std::ops::Range<i64>,
}

/// The tiles of a pattern cell that a shape of bounds `area` needs. `None`
/// when the pattern cannot be placed.
fn tiles(matrix: Affine, cell: Rect, (sx, sy): (f64, f64), area: Rect) -> Option<Tiles> {
    if !(sx > 0.0 && sy > 0.0 && sx.is_finite() && sy.is_finite()) {
        return None;
    }
    let to_cell = matrix.inverse();
    if !to_cell.as_coeffs().iter().all(|c| c.is_finite()) {
        return None;
    }
    let a = to_cell.transform_rect_bbox(area);
    // The first and the last tile of a direction, and how many that is (as a
    // float: it may be more than any count holds).
    let range = |lo: f64, hi: f64, c0: f64, c1: f64, s: f64| {
        let first = ((lo - c1) / s).ceil();
        let last = ((hi - c0) / s).floor();
        (first.is_finite() && last.is_finite()).then(|| {
            let count = (last - first + 1.0).max(0.0);
            // Clamped, so that nothing overflows; the count says if it is
            // iterated.
            let (first, last) = (first.clamp(-1e12, 1e12), last.clamp(-1e12, 1e12));
            (count, first as i64..last as i64 + 1)
        })
    };
    let (nx, columns) = range(a.x0, a.x1, cell.x0, cell.x1, sx)?;
    let (ny, rows) = range(a.y0, a.y1, cell.y0, cell.y1, sy)?;
    Some(Tiles {
        cells: nx * ny,
        columns,
        rows,
    })
}

/// The contours of `path` as polygons, each subpath closed. A contour of fewer
/// than three vertices is left out.
fn flatten(path: &BezPath, min_tolerance: f64) -> Vec<Vec<[f32; 2]>> {
    let mut contours = Vec::new();
    let elements = path.elements();
    let mut from = 0;
    while from < elements.len() {
        // A subpath runs to the next `MoveTo`.
        let to = elements[from + 1..]
            .iter()
            .position(|e| matches!(e, PathEl::MoveTo(_)))
            .map_or(elements.len(), |n| from + 1 + n);
        let sub = &elements[from..to];
        from = to;
        let size = BezPath::from_vec(sub.to_vec()).control_box();
        let tolerance = (size.width().hypot(size.height()) / FLATTEN_PARTS)
            .max(min_tolerance)
            .max(1e-9);
        let mut points: Vec<[f32; 2]> = Vec::new();
        kurbo::flatten(sub.iter().copied(), tolerance, |e| match e {
            PathEl::MoveTo(p) | PathEl::LineTo(p) => points.push([p.x as f32, p.y as f32]),
            _ => {}
        });
        // The last vertex repeating the first closes the contour already.
        if points.len() > 1 && points.first() == points.last() {
            points.pop();
        }
        if points.len() >= 3 {
            contours.push(points);
        }
    }
    contours
}

/// The vote of a contour: one with few vertices, or whose sides are all
/// horizontal or vertical, and whose shortest side is at most `most`.
fn voter(contour: &[[f32; 2]], most: f64, soft_mask: bool) -> Option<Voter> {
    let n = contour.len();
    let (mut lo, mut hi) = ([f64::MAX; 2], [f64::MIN; 2]);
    for p in contour {
        for k in 0..2 {
            lo[k] = lo[k].min(f64::from(p[k]));
            hi[k] = hi[k].max(f64::from(p[k]));
        }
    }
    let diagonal = (hi[0] - lo[0]).hypot(hi[1] - lo[1]);
    let (mut rectilinear, mut shortest) = (true, f64::MAX);
    for (i, &p) in contour.iter().enumerate() {
        let q = contour[(i + 1) % n];
        let (dx, dy) = (f64::from(q[0] - p[0]), f64::from(q[1] - p[1]));
        if dx.abs().min(dy.abs()) > 1e-3 * dx.abs().max(dy.abs()) {
            rectilinear = false;
        }
        // Sides this short are the flattening of a curve.
        let length = dx.hypot(dy);
        if length > 1e-4 * diagonal {
            shortest = shortest.min(length);
        }
    }
    if n > FEW_VERTICES && !rectilinear {
        return None;
    }
    if !(shortest > 0.0 && shortest <= most) {
        return None;
    }
    Some(Voter {
        bounds: [lo[0], lo[1], hi[0], hi[1]],
        size: shortest,
        weight: if n > FEW_VERTICES { (n / 4) as u64 } else { 1 },
        corners: n as u64,
        soft_mask,
    })
}

/// Why a place is read though what a reader shows there may differ.
fn unmodelled(place: &Place, number: usize) -> Option<String> {
    let cause = match (place.soft_mask, place.shading) {
        (true, true) => "a soft mask and a shading",
        (true, false) => "a soft mask",
        (false, true) => "a shading",
        (false, false) => return None,
    };
    Some(format!(
        "QR codes: page {number} has small shapes that may make a code under {cause}, which may \
         not be read as shown"
    ))
}

/// Whether `a` is at least four fifths inside `b`.
fn mostly_in(a: [f64; 4], b: [f64; 4]) -> bool {
    let area = |r: [f64; 4]| (r[2] - r[0]).max(0.0) * (r[3] - r[1]).max(0.0);
    let both = [
        a[0].max(b[0]),
        a[1].max(b[1]),
        a[2].min(b[2]),
        a[3].min(b[3]),
    ];
    area(both) >= 0.8 * area(a)
}

/// The window to draw `place` in, at the first scale that fits the pixel
/// limit; else says why it is not drawn.
fn frame_of(place: &Place, limits: &Limits, number: usize, into: &mut Found) -> Option<Frame> {
    let m = place.module;
    let margin = QUIET * m;
    let (x, y) = (place.bounds[0] - margin, place.bounds[1] - margin);
    let (w, h) = (
        place.bounds[2] - place.bounds[0] + 2.0 * margin,
        place.bounds[3] - place.bounds[1] + 2.0 * margin,
    );
    if let Some(max) = limits.max_cells {
        let cells = (w / m).ceil() * (h / m).ceil();
        if cells > max as f64 {
            into.cut.get_or_insert_with(|| {
                format!(
                    "QR codes: a grid of {cells} cells on page {number}, over the {max}-cell \
                     limit (--max-qr-grid-cells)"
                )
            });
            return None;
        }
    }
    let mut over = None;
    for k in PIXELS_PER_MODULE {
        let scale = k / m;
        let (width, height) = ((w * scale).ceil() + 1.0, (h * scale).ceil() + 1.0);
        let pixels = width * height;
        // Over what a frame can be: no limit fits it.
        if pixels.is_nan() || width.max(height) > f64::from(u32::MAX) {
            continue;
        }
        match over_pixel_limit(pixels as u64, limits) {
            None => {
                return Some(Frame {
                    x,
                    y,
                    scale,
                    width: width as u32,
                    height: height as u32,
                });
            }
            Some(why) => over = Some(why),
        }
    }
    into.cut.get_or_insert_with(|| {
        over.unwrap_or_else(|| format!("QR codes: a drawing on page {number} is too large"))
    });
    None
}

/// The places of the page's shapes that may be a code, the likeliest first.
fn places(
    voters: &[Voter],
    shadings: &[[f64; 4]],
    page: [f64; 2],
    reading: &Reading<'_>,
    into: &mut Found,
) -> Vec<Place> {
    // Votes by size, in classes a `SAME_SIZE` ratio wide.
    let class = |size: f64| (size.ln() / SAME_SIZE.ln()).floor() as i32;
    let mut weight: HashMap<i32, u64> = HashMap::new();
    for v in voters {
        *weight.entry(class(v.size)).or_default() += v.weight;
    }
    let of = |c: i32| weight.get(&c).copied().unwrap_or(0);
    // A class is a peak when it holds more than the one above it and no less
    // than the one below, and it and its neighbours hold enough.
    let mut peaks: Vec<(u64, i32)> = weight
        .keys()
        .map(|&c| (of(c - 1) + of(c) + of(c + 1), c))
        .filter(|&(w, c)| w >= MIN_SHAPES && of(c) >= of(c - 1) && of(c) > of(c + 1))
        .collect();
    peaks.sort_unstable_by_key(|&(w, c)| (std::cmp::Reverse(w), c));
    let mut out = Vec::new();
    for (_, c) in peaks {
        let members: Vec<&Voter> = voters
            .iter()
            .filter(|v| (class(v.size) - c).abs() <= 1)
            .collect();
        let mut sizes: Vec<f64> = members.iter().map(|v| v.size).collect();
        sizes.sort_unstable_by(f64::total_cmp);
        match cluster(page, &members, sizes[sizes.len() / 2], reading.deadline) {
            Ok(groups) => {
                for g in groups {
                    if let Some(place) = place_of(shadings, &members, &g) {
                        out.push(place);
                    }
                }
            }
            Err(()) => {
                reading.took_too_long(into);
                break;
            }
        }
    }
    out
}

/// Which voters are near each other: their indexes, in groups. A voter is
/// near the ones whose boxes come within a few modules of it. `Err` when the
/// deadline came.
fn cluster(
    [width, height]: [f64; 2],
    members: &[&Voter],
    module: f64,
    deadline: Deadline,
) -> Result<Vec<Vec<usize>>, ()> {
    let cell = (3.0 * module).max(width.hypot(height) / 1024.0);
    let columns = (width / cell).ceil().max(1.0) as usize + 3;
    let rows = (height / cell).ceil().max(1.0) as usize + 3;
    let mut owner = vec![u32::MAX; columns * rows];
    let mut parent: Vec<u32> = (0..members.len() as u32).collect();
    fn find(parent: &mut [u32], mut v: u32) -> u32 {
        while parent[v as usize] != v {
            parent[v as usize] = parent[parent[v as usize] as usize];
            v = parent[v as usize];
        }
        v
    }
    let at = |v: f64, count: usize| {
        ((v / cell).floor() as i64)
            .saturating_add(1)
            .clamp(0, count as i64 - 1) as usize
    };
    let mut marked = 0u64;
    for (k, v) in members.iter().enumerate() {
        let (c0, c1) = (
            at(v.bounds[0], columns).saturating_sub(1),
            at(v.bounds[2], columns) + 1,
        );
        let (r0, r1) = (
            at(v.bounds[1], rows).saturating_sub(1),
            at(v.bounds[3], rows) + 1,
        );
        for r in r0..=r1.min(rows - 1) {
            for c in c0..=c1.min(columns - 1) {
                let slot = &mut owner[r * columns + c];
                if *slot == u32::MAX {
                    *slot = k as u32;
                } else {
                    let (a, b) = (find(&mut parent, *slot), find(&mut parent, k as u32));
                    parent[a as usize] = b;
                }
            }
        }
        marked += ((r1 - r0 + 1) * (c1 - c0 + 1)) as u64;
        if marked >= 1 << 16 {
            marked = 0;
            if deadline.passed() {
                return Err(());
            }
        }
    }
    let mut groups: HashMap<u32, Vec<usize>> = HashMap::new();
    for k in 0..members.len() {
        let root = find(&mut parent, k as u32);
        groups.entry(root).or_default().push(k);
    }
    let mut out: Vec<Vec<usize>> = groups.into_values().collect();
    out.sort_unstable_by_key(|g| std::cmp::Reverse(g.len()));
    Ok(out)
}

/// The place a group of voters makes, when it is big enough and full enough:
/// its module is the middle size its voters give.
fn place_of(shadings: &[[f64; 4]], members: &[&Voter], group: &[usize]) -> Option<Place> {
    let mut sizes: Vec<f64> = group.iter().map(|&k| members[k].size).collect();
    sizes.sort_unstable_by(f64::total_cmp);
    let module = sizes[sizes.len() / 2];
    let (mut weight, mut corners) = (0u64, 0u64);
    let mut bounds = [f64::MAX, f64::MAX, f64::MIN, f64::MIN];
    let mut soft_mask = false;
    for &k in group {
        let v = members[k];
        weight += v.weight;
        corners += v.corners;
        soft_mask |= v.soft_mask;
        bounds = [
            bounds[0].min(v.bounds[0]),
            bounds[1].min(v.bounds[1]),
            bounds[2].max(v.bounds[2]),
            bounds[3].max(v.bounds[3]),
        ];
    }
    let (w, h) = (bounds[2] - bounds[0], bounds[3] - bounds[1]);
    let cells = (w / module) * (h / module);
    if weight < MIN_SHAPES
        || w < MIN_MODULES * module
        || h < MIN_MODULES * module
        || (corners as f64) < MIN_CORNERS * cells
    {
        return None;
    }
    let shading = shadings
        .iter()
        .any(|s| s[0] <= bounds[2] && s[2] >= bounds[0] && s[1] <= bounds[3] && s[3] >= bounds[1]);
    Some(Place {
        bounds,
        module,
        soft_mask,
        shading,
    })
}
