//! A PDF's pages drawn and read, for a worker that holds one document and ends
//! with it. Lengths are in points of the page as shown (rotation and
//! `/UserUnit` applied, `y` down), pages are counted from 0, and every number
//! from JavaScript is checked. An error's message is its kind: `password`,
//! `wrong-password`, `damaged`, `limit`, `unsupported`, `argument`, `page`,
//! `state` or `failed`, and for a file in pieces `need` (read `missing()`,
//! then ask again) or `whole`.
//!
//! Fonts the file does not hold are the caller's: [`set_fonts`] lists the files,
//! [`add_font`] gives one, [`apply_fonts`] draws with them, and after a page is
//! recorded [`wanted`] says which files it lacks. A character no file has is a
//! box until [`add_glyph`] gives a picture of it: [`missing_glyphs`] lists them.
//!
//! The predefined CMaps ([`CMAPS`]) and the substitutes of the 14 standard
//! fonts (`handed::FILES`) are files of the caller's too, given by
//! [`add_font`]: a page that looks one up lists it among the files it lacks,
//! and after a text or a find [`text_lacked`] lists them.

mod files;
mod lacked;
mod needs;
#[cfg(test)]
mod tests;

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use exav_render::draw::{DrawLimits, Drawn, Gap, Layer, LayerId, Scene, View, draw};
use exav_render::hayro::cmap;
use exav_render::hayro::font::handed;
use exav_render::pdf::{
    Character, Document, FindOptions, FontSet, Mask, OpenError, PageRun, PageText, Use, load,
};
use exav_render::pdf_model::{
    Action, Bounds, CellScope, DateTime, Destination, Element, Fit, Membership, Model,
    ObjectIdentifier, OrderItem, Read, Structure,
};
use exav_unpack::hayro::syntax::object::Dict;
use exav_unpack::hayro::syntax::{DecryptionError, LoadPdfError, Pdf, Sparse, SparseOpen};

use crate::json::{number, string};
use lacked::Lacked;

/// The file of the predefined CMaps (`exav-render`, `hayro/cmap/assets`).
const CMAPS: &str = "cmaps.brotli";

/// Why a call is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Password,
    WrongPassword,
    Damaged,
    Limit,
    Unsupported,
    /// A number or a string that is not one of the accepted.
    Argument,
    Page,
    /// Nothing is open, or something already is.
    State,
    Failed,
    /// Parts of a file in pieces are not there: `missing` says which.
    Need,
    /// A file in pieces has to be read whole.
    Whole,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::WrongPassword => "wrong-password",
            Self::Damaged => "damaged",
            Self::Limit => "limit",
            Self::Unsupported => "unsupported",
            Self::Argument => "argument",
            Self::Page => "page",
            Self::State => "state",
            Self::Failed => "failed",
            Self::Need => "need",
            Self::Whole => "whole",
        }
    }
}

impl From<Gap> for Kind {
    fn from(gap: Gap) -> Self {
        match gap {
            Gap::NoSuchPage => Self::Page,
            Gap::OutputSize => Self::Limit,
            _ => Self::Failed,
        }
    }
}

/// What one stream may decode to, and what the decoder of one picture may
/// hold, until `limits` says otherwise: more than the renderer's own default,
/// for a plan scanned at its full size.
const MAX_BUFFER_BYTES: u64 = 512 << 20;

struct Worker {
    limits: DrawLimits,
    /// A document was opened here: it is never freed, so there is one only.
    used: bool,
    open: Option<Open>,
    /// A file in pieces being opened or open.
    sparse: Option<Arc<Sparse>>,
    /// What the last call found missing, as `from, to` pairs.
    wanted: Vec<f64>,
    /// The fonts drawn with in place of those the file does not hold.
    fonts: Option<Arc<FontSet>>,
    /// Sticky notes are drawn without their icon.
    hide_notes: bool,
    /// The most bytes of pictures the document keeps, where the host said.
    keep_pictures: Option<Option<u64>>,
}

impl Default for Worker {
    fn default() -> Self {
        Self {
            limits: DrawLimits {
                max_buffer_bytes: Some(MAX_BUFFER_BYTES),
                ..DrawLimits::default()
            },
            used: false,
            open: None,
            sparse: None,
            wanted: Vec::new(),
            fonts: None,
            hide_notes: false,
            keep_pictures: None,
        }
    }
}

/// A page finished by `begin` or `resume`. A scene cut by the clock is not
/// kept by the document, so it is held here for the tiles.
struct Held {
    page: u32,
    use_: Use,
    scene: Rc<Scene<'static>>,
    /// What recording it looked up and was not there.
    lacks: Lacked,
}

/// The structure tree and the document's language.
type Tagged = (Read<Option<Structure>>, Option<String>);

struct Open {
    document: &'static Document<'static>,
    model: Model<'static>,
    run: Option<PageRun<'static, 'static>>,
    held: Option<Held>,
    /// Those of [`Worker::fonts`] the document draws with.
    fonts: Option<Arc<FontSet>>,
    /// A file of the caller's was looked up and was not there, since the fonts
    /// were last read anew; by the page being recorded; by the text last read.
    lacked: bool,
    run_lacks: Lacked,
    text_lacks: Lacked,
    /// The destinations handed out, by the number of their id.
    destinations: Vec<Destination>,
    ids: HashMap<String, usize>,
    /// The layers off by default when viewed, for what says it is in one.
    hidden: HashSet<ObjectIdentifier>,
    /// Each layer, and whether it shows by default when viewed and printed.
    groups: Vec<(ObjectIdentifier, bool, bool)>,
    /// The layers off since `set_layers`.
    chosen: Option<HashSet<ObjectIdentifier>>,
    /// Read at the first page that asks.
    structure: Option<Rc<Tagged>>,
    pdf: &'static Pdf<'static>,
    sparse: Option<Arc<Sparse>>,
    /// The pages everything of which is there.
    complete: HashSet<u32>,
    /// The names of the contents read while finding what pages need.
    names: needs::Names,
}

thread_local! {
    static WORKER: RefCell<Worker> = RefCell::new(Worker::default());
}

fn worker<T>(run: impl FnOnce(&mut Worker) -> Result<T, Kind>) -> Result<T, Kind> {
    WORKER.with(|w| run(&mut *w.try_borrow_mut().map_err(|_| Kind::State)?))
}

fn opened<T>(run: impl FnOnce(&mut Open) -> Result<T, Kind>) -> Result<T, Kind> {
    worker(|w| run(w.open.as_mut().ok_or(Kind::State)?))
}

/// A whole number of `min..=max`.
fn whole(value: f64, min: f64, max: f64) -> Result<f64, Kind> {
    if value.fract() == 0.0 && value >= min && value <= max {
        Ok(value)
    } else {
        Err(Kind::Argument)
    }
}

/// `Infinity` is no limit.
fn limit(value: f64) -> Result<Option<u64>, Kind> {
    if value == f64::INFINITY {
        Ok(None)
    } else if value >= 0.0 {
        // Saturates.
        Ok(Some(value as u64))
    } else {
        Err(Kind::Argument)
    }
}

/// Seconds, or milliseconds with a `scale` of a thousandth. `Infinity` is no
/// limit.
fn time(value: f64, scale: f64) -> Result<Option<Duration>, Kind> {
    if value == f64::INFINITY {
        Ok(None)
    } else if value >= 0.0 {
        Ok(Some(
            Duration::try_from_secs_f64(value * scale).unwrap_or(Duration::MAX),
        ))
    } else {
        Err(Kind::Argument)
    }
}

fn use_of(name: &str) -> Result<Use, Kind> {
    match name {
        "screen" => Ok(Use::Screen),
        "print" => Ok(Use::Print),
        _ => Err(Kind::Argument),
    }
}

/// The groups of `hidden`, each as the `number.generation` that `layers` gives,
/// separated by commas.
fn layer_set(hidden: &str) -> Result<HashSet<LayerId>, Kind> {
    hidden
        .split(',')
        .filter(|id| !id.is_empty())
        .map(|id| {
            let (number, generation) = id.split_once('.').ok_or(Kind::Argument)?;
            Ok(LayerId(
                number.parse().map_err(|_| Kind::Argument)?,
                generation.parse().map_err(|_| Kind::Argument)?,
            ))
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn set_limits(
    output_pixels: f64,
    picture_pixels: f64,
    buffer_bytes: f64,
    scene_bytes: f64,
    page_seconds: f64,
    file_bytes: f64,
) -> Result<(), Kind> {
    let limits = DrawLimits {
        max_output_pixels: limit(output_pixels)?,
        max_picture_pixels: limit(picture_pixels)?,
        max_buffer_bytes: limit(buffer_bytes)?,
        max_scene_bytes: limit(scene_bytes)?,
        max_page_time: time(page_seconds, 1.0)?,
        max_extracted_bytes: limit(file_bytes)?,
        ..DrawLimits::default()
    };
    worker(|w| {
        if w.used {
            return Err(Kind::State);
        }
        w.limits = limits;
        Ok(())
    })
}

/// Whether the sticky notes of the pages have their icon, as they do unless
/// this says otherwise before the file is opened.
fn show_notes(shown: bool) -> Result<(), Kind> {
    worker(|w| {
        if w.used {
            return Err(Kind::State);
        }
        w.hide_notes = !shown;
        Ok(())
    })
}

/// What [`Document::keep_pictures`] is told when the file is opened: bytes, 0
/// for none, `Infinity` for no bound.
fn keep_pictures(bytes: f64) -> Result<(), Kind> {
    let max = limit(bytes)?;
    worker(|w| {
        if w.used {
            return Err(Kind::State);
        }
        w.keep_pictures = Some(max);
        Ok(())
    })
}

fn open_document(data: Vec<u8>, password: Option<&str>) -> Result<String, Kind> {
    worker(|w| {
        if w.used {
            return Err(Kind::State);
        }
        let pdf = load(data, password, &w.limits).map_err(|error| refusal(error, password))?;
        Ok(hold(w, pdf, None))
    })
}

fn refusal(error: OpenError, password: Option<&str>) -> Kind {
    match error {
        OpenError::Password if password.is_some() => Kind::WrongPassword,
        OpenError::Password => Kind::Password,
        OpenError::Unsupported => Kind::Unsupported,
        OpenError::Damaged => Kind::Damaged,
        OpenError::Limit => Kind::Limit,
    }
}

/// A file of `size` bytes that arrives in pieces: [`feed`] gives them and
/// [`open_step`] opens it.
fn open_ranged(size: f64) -> Result<(), Kind> {
    let size = whole(size, 0.0, u32::MAX.into())?;
    worker(|w| {
        if w.used || w.sparse.is_some() {
            return Err(Kind::State);
        }
        if w.limits
            .max_extracted_bytes
            .is_some_and(|max| size as u64 > max)
        {
            return Err(Kind::Limit);
        }
        w.sparse = Some(Arc::new(Sparse::new(size as usize)));
        Ok(())
    })
}

fn feed(at: f64, bytes: Vec<u8>) -> Result<(), Kind> {
    let at = whole(at, 0.0, u32::MAX.into())? as usize;
    worker(|w| {
        w.sparse.as_ref().ok_or(Kind::State)?.feed(at, bytes);
        Ok(())
    })
}

/// Opens as far as the pieces go. `None`: [`missing`] says what is needed
/// before asking again.
fn open_step(password: Option<&str>) -> Result<Option<String>, Kind> {
    worker(|w| {
        if w.used {
            return Err(Kind::State);
        }
        let sparse = w.sparse.clone().ok_or(Kind::State)?;
        sparse.take_missing();
        let max_decoded = w.limits.max_buffer_bytes;
        let pdf = match Pdf::open_sparse(&sparse, password.unwrap_or(""), max_decoded) {
            SparseOpen::Ready(pdf) => pdf,
            SparseOpen::Missing => {
                w.wanted = pairs(sparse.take_missing());
                return Ok(None);
            }
            SparseOpen::Whole => return Err(Kind::Whole),
            SparseOpen::Failed(error) => {
                let error = match error {
                    LoadPdfError::Decryption(DecryptionError::PasswordProtected) => {
                        OpenError::Password
                    }
                    LoadPdfError::Decryption(_) => OpenError::Unsupported,
                    LoadPdfError::Invalid => OpenError::Damaged,
                    LoadPdfError::Unread => OpenError::Limit,
                };
                return Err(refusal(error, password));
            }
        };
        // Read what opening reads, before anything is kept of it.
        Model::new(&pdf).layers(&Bounds::default());
        has_xfa(&pdf);
        let missing = sparse.take_missing();
        if sparse.needs_whole() {
            return Err(Kind::Whole);
        }
        if !missing.is_empty() {
            w.wanted = pairs(missing);
            return Ok(None);
        }
        let out = hold(w, pdf, Some(sparse.clone()));
        if sparse.needs_whole() || !sparse.take_missing().is_empty() {
            w.open = None;
            return Err(Kind::Whole);
        }
        Ok(Some(out))
    })
}

fn pairs(ranges: Vec<std::ops::Range<u64>>) -> Vec<f64> {
    ranges
        .into_iter()
        .flat_map(|r| [r.start as f64, r.end as f64])
        .collect()
}

fn has_xfa(pdf: &Pdf<'_>) -> bool {
    let xref = pdf.xref();
    xref.get::<Dict<'_>>(xref.root_id())
        .and_then(|root| root.get::<Dict<'_>>(b"AcroForm"))
        .is_some_and(|form| form.contains_key(b"XFA"))
}

/// Keeps the document of this worker and says what it is.
fn hold(w: &mut Worker, pdf: Pdf<'static>, sparse: Option<Arc<Sparse>>) -> String {
    w.used = true;
    let pdf: &'static Pdf<'static> = Box::leak(Box::new(pdf));
    let mut document = Document::new(pdf, w.limits.clone());
    document.show_notes(!w.hide_notes);
    if let Some(max) = w.keep_pictures {
        document.keep_pictures(max);
    }
    let document: &'static Document<'static> = Box::leak(Box::new(document));
    if let Some(fonts) = &w.fonts {
        document.set_font_source(Some(fonts.clone()));
    }
    let model = Model::new(pdf);
    let layers = model.layers(&Bounds::default()).value;
    let hidden = layers.hidden(false);
    let groups = layers
        .groups
        .iter()
        .map(|g| (g.id, g.view, g.print))
        .collect();
    let mut out = format!("{{\"pages\":{},\"warnings\":[", document.page_count());
    if has_xfa(pdf) {
        string(&mut out, "the file holds an XFA form, which is not drawn");
    }
    out.push_str("]}");
    w.open = Some(Open {
        document,
        model,
        run: None,
        held: None,
        fonts: w.fonts.clone(),
        lacked: false,
        run_lacks: Lacked::default(),
        text_lacks: Lacked::default(),
        destinations: Vec::new(),
        ids: HashMap::new(),
        hidden,
        groups,
        chosen: None,
        structure: None,
        pdf,
        sparse,
        complete: HashSet::new(),
        names: needs::Names::new(),
    });
    out
}

/// Lists the font files: the viewer's Latin ones, and a package's `fonts.json`.
/// The files given before are dropped. `false`: the package's did not read
/// whole.
fn set_fonts(latin: &[u8], package: Option<&[u8]>) -> Result<bool, Kind> {
    worker(|w| {
        let mut set = FontSet::new(w.limits.max_buffer_bytes.unwrap_or(u64::MAX));
        set.add_index(latin).map_err(|_| Kind::Argument)?;
        let read = package.is_none_or(|p| set.add_index(p).is_ok());
        w.fonts = Some(Arc::new(set));
        Ok(read)
    })
}

/// The bytes of a listed file; none for one that cannot be had, so that the
/// next font is tried. `false`: no font came of it. [`CMAPS`] is the
/// predefined CMaps and [`handed::FILES`] the standard fonts, which this build
/// is handed.
fn add_font(name: &str, bytes: Vec<u8>) -> Result<bool, Kind> {
    worker(|w| {
        if name == CMAPS {
            let max = w.limits.max_buffer_bytes.unwrap_or(u64::MAX);
            return Ok(cmap::set_bundle(&bytes, max));
        }
        if handed::FILES.contains(&name) {
            let given = !bytes.is_empty();
            handed::set(name, bytes);
            return Ok(given);
        }
        Ok(w.fonts.as_ref().ok_or(Kind::State)?.add(name, bytes))
    })
}

/// Draws with the fonts listed and given from now on: the pages recorded so far
/// are dropped.
fn apply_fonts() -> Result<(), Kind> {
    worker(|w| {
        let Some(open) = w.open.as_mut() else {
            return Ok(());
        };
        open.run = None;
        open.held = None;
        open.fonts = w.fonts.clone();
        open.read_fonts_anew();
        Ok(())
    })
}

/// The font files the page last recorded lacks characters from.
fn wanted_fonts() -> Vec<String> {
    opened(|o| {
        Ok(o.held
            .iter()
            .flat_map(|h| &h.scene.wanted)
            .map(|f| f.0.to_string())
            .chain(
                o.held
                    .iter()
                    .flat_map(|h| h.lacks.files())
                    .map(String::from),
            )
            .collect())
    })
    .unwrap_or_default()
}

/// The files the text last read looked up and did not have.
fn text_lacked() -> Vec<&'static str> {
    opened(|o| Ok(o.text_lacks.files().collect())).unwrap_or_default()
}

/// Says in `gaps` what a missing file leaves out: a font.
fn lacking_a_font(gaps: &mut Vec<Gap>) {
    if !gaps.contains(&Gap::Font) {
        gaps.push(Gap::Font);
    }
}

/// The characters of the page last recorded that a picture of the glyph may be
/// given for, three numbers each: the code point, [`Character::flags`] and the
/// pixels an em to make it at.
fn missing_glyphs() -> Vec<u32> {
    opened(|o| {
        Ok(o.held
            .iter()
            .flat_map(|h| &h.scene.missing)
            .flat_map(|m| {
                let c = &m.character;
                [u32::from(c.ch), c.flags(), u32::from(m.em)]
            })
            .collect())
    })
    .unwrap_or_default()
}

/// The picture of a glyph listed by [`missing_glyphs`]: its coverage, a byte a
/// pixel, the pixels right of the origin of its left edge and above the baseline
/// of its top one, and its advance in pixels. `false`: it was not taken.
#[allow(clippy::too_many_arguments)]
fn add_glyph(
    ch: u32,
    flags: u32,
    em: u32,
    width: u32,
    height: u32,
    left: i32,
    top: i32,
    advance: f32,
    alpha: Vec<u8>,
) -> Result<bool, Kind> {
    let ch = char::from_u32(ch).ok_or(Kind::Argument)?;
    let side = |n: u32| u16::try_from(n).map_err(|_| Kind::Argument);
    let em = side(em)?;
    let mask = Mask {
        alpha: alpha.into(),
        width: side(width)?,
        height: side(height)?,
        left,
        top,
        em,
        advance: advance * 1000.0 / f32::from(em.max(1)),
    };
    worker(|w| {
        let fonts = w.fonts.as_ref().ok_or(Kind::State)?;
        Ok(fonts.add_mask(Character::from_flags(ch, flags), mask))
    })
}

/// Whether the page last recorded has characters no font drew.
fn lacks_fonts() -> bool {
    opened(|o| {
        Ok(o.held
            .as_ref()
            .is_some_and(|h| h.scene.gaps.contains(&Gap::Font)))
    })
    .unwrap_or(false)
}

/// A call on the open document. What it makes of a file in pieces with parts
/// missing is dropped: a reading of the model says what it needs, and one that
/// interprets a page, whose caches would keep what failed, asks for the whole
/// file.
fn checked<T>(interprets: bool, run: impl FnOnce(&mut Open) -> Result<T, Kind>) -> Result<T, Kind> {
    worker(|w| {
        let open = w.open.as_mut().ok_or(Kind::State)?;
        let Some(sparse) = open.sparse.clone() else {
            return run(open);
        };
        sparse.take_missing();
        let out = run(open);
        let missing = sparse.take_missing();
        if sparse.needs_whole() {
            return Err(Kind::Whole);
        }
        if missing.is_empty() {
            return out;
        }
        open.structure = None;
        if interprets {
            return Err(Kind::Whole);
        }
        w.wanted = pairs(missing);
        Err(Kind::Need)
    })
}

/// The ranges `page` needs that are not there, as `from, to` pairs; none when
/// it can be drawn.
fn page_needs(page: f64) -> Result<Vec<f64>, Kind> {
    opened(|o| o.needs(page))
}

fn missing() -> Vec<f64> {
    worker(|w| Ok(std::mem::take(&mut w.wanted))).unwrap_or_default()
}

impl Open {
    fn needs(&mut self, page: f64) -> Result<Vec<f64>, Kind> {
        let page = self.page(page)?;
        let Some(sparse) = &self.sparse else {
            return Ok(Vec::new());
        };
        if self.complete.contains(&page) {
            return Ok(Vec::new());
        }
        sparse.take_missing();
        let Some(missing) = needs::walk(self.pdf, sparse, &mut self.names, page) else {
            return Err(Kind::Whole);
        };
        if sparse.needs_whole() {
            return Err(Kind::Whole);
        }
        if missing.is_empty() {
            self.complete.insert(page);
        }
        Ok(pairs(missing))
    }

    fn page(&self, page: f64) -> Result<u32, Kind> {
        let page = whole(page, 0.0, f64::from(u32::MAX))? as u32;
        if page < self.document.page_count() {
            Ok(page)
        } else {
            Err(Kind::Page)
        }
    }

    fn begin(&mut self, page: f64, use_: &str, slice_ms: f64) -> Result<bool, Kind> {
        let page = self.page(page)?;
        let use_ = use_of(use_)?;
        let slice = time(slice_ms, 0.001)?;
        // The page before is let go before the next one takes memory.
        self.run = None;
        self.held = None;
        if self.lacked {
            self.read_fonts_anew();
        }
        self.run_lacks = Lacked::default();
        self.run = Some(self.document.begin(page, use_)?);
        self.resume_for(slice)
    }

    /// Drops the fonts read, one that failed for want of a CMap included, and
    /// the pages recorded.
    fn read_fonts_anew(&mut self) {
        self.lacked = false;
        self.document
            .set_font_source(self.fonts.clone().map(|fonts| fonts as _));
    }

    /// Runs `read`, and says what it looked up that is not there.
    fn looking_up<T>(&mut self, read: impl FnOnce(&mut Self) -> T) -> (T, Lacked) {
        Lacked::take();
        let out = read(self);
        let lacks = Lacked::take();
        self.lacked |= lacks.any();
        (out, lacks)
    }

    fn resume(&mut self, slice_ms: f64) -> Result<bool, Kind> {
        let slice = time(slice_ms, 0.001)?;
        self.resume_for(slice)
    }

    fn resume_for(&mut self, slice: Option<Duration>) -> Result<bool, Kind> {
        let mut run = self.run.take().ok_or(Kind::State)?;
        let (done, lacks) = self.looking_up(|_| run.resume(slice));
        self.run_lacks.add(lacks);
        // A text read between two slices read the fonts anew.
        self.lacked |= self.run_lacks.any();
        match done? {
            Some(scene) => {
                self.held = Some(Held {
                    page: run.page(),
                    use_: run.use_(),
                    scene,
                    lacks: self.run_lacks,
                });
                Ok(true)
            }
            None => {
                self.run = Some(run);
                Ok(false)
            }
        }
    }

    fn scene(&mut self, page: u32, use_: Use) -> Result<Rc<Scene<'static>>, Kind> {
        if self
            .run
            .as_ref()
            .is_some_and(|r| r.page() == page && r.use_() == use_)
        {
            while !self.resume_for(None)? {}
        }
        match &self.held {
            Some(held) if held.page == page && held.use_ == use_ => Ok(held.scene.clone()),
            _ => Ok(self.looking_up(|o| o.document.scene(page, use_)).0?),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn tile(
        &mut self,
        page: f64,
        scale: f64,
        x: f64,
        y: f64,
        width: f64,
        height: f64,
        background: f64,
        hidden_layers: Option<&str>,
        use_: Option<&str>,
    ) -> Result<Drawn, Kind> {
        /// The pixels a tile's place may be from the page's origin.
        const FAR: f64 = 1e9;
        /// Past this a page's coordinates are of no use to the rasterizer.
        const MAX_SCALE: f64 = 1e6;
        let page = self.page(page)?;
        if !(scale > 0.0 && scale <= MAX_SCALE && x.abs() <= FAR && y.abs() <= FAR) {
            return Err(Kind::Argument);
        }
        let width = whole(width, 1.0, f64::from(u16::MAX))? as u16;
        let height = whole(height, 1.0, f64::from(u16::MAX))? as u16;
        let background = whole(background, 0.0, f64::from(u32::MAX))? as u32;
        let use_ = use_of(use_.unwrap_or("screen"))?;
        let view = View {
            scale,
            origin: [x, y],
            width,
            height,
            background: background.to_be_bytes(),
            hidden_layers: match hidden_layers {
                Some(ids) => Some(layer_set(ids)?),
                None => self.chosen_layers(use_),
            },
        };
        let scene = self.scene(page, use_)?;
        let mut drawn = draw(&scene, &view, self.document.limits(), &|| false)?;
        if self
            .held
            .as_ref()
            .is_some_and(|h| h.page == page && h.use_ == use_ && h.lacks.any())
        {
            lacking_a_font(&mut drawn.gaps);
        }
        Ok(drawn)
    }

    fn page_size(&self, page: f64) -> Result<[f32; 2], Kind> {
        let page = self.page(page)?;
        self.document.page_size(page).ok_or(Kind::Page)
    }

    /// The layers off are those of `off`, `number.generation` each, from here on.
    fn set_layers(&mut self, off: &str) -> Result<(), Kind> {
        let off = layer_set(off)?;
        self.chosen = Some(
            off.into_iter()
                .map(|LayerId(number, generation)| ObjectIdentifier::new(number, generation))
                .collect(),
        );
        Ok(())
    }

    /// What a drawing leaves out once layers were chosen. For print, a layer
    /// whose print state differs from its view state keeps the file's, the
    /// others are as chosen.
    fn chosen_layers(&self, use_: Use) -> Option<HashSet<LayerId>> {
        let chosen = self.chosen.as_ref()?;
        let off = self.groups.iter().filter(|&&(id, view, print)| {
            if use_ == Use::Print && view != print {
                !print
            } else {
                chosen.contains(&id)
            }
        });
        Some(
            off.map(|&(id, ..)| LayerId(id.obj_number, id.gen_number))
                .collect(),
        )
    }

    fn text(&mut self, page: f64) -> Result<PageText, Kind> {
        let page = self.page(page)?;
        if self.lacked {
            self.read_fonts_anew();
        }
        let (text, lacks) = self.looking_up(|o| o.document.text(page));
        let mut text = text?;
        self.text_lacks = lacks;
        if lacks.any() && self.run.is_some() {
            // The page being recorded looks its fonts up itself: one found in
            // the cache would not be told as lacking.
            self.read_fonts_anew();
        }
        if lacks.any() {
            lacking_a_font(&mut text.gaps);
        }
        if let Some(off) = self.chosen_layers(Use::Screen) {
            // Runs of one layer mostly follow each other.
            let mut last: Option<(Layer, bool)> = None;
            for run in &mut text.runs {
                run.hidden = match &last {
                    Some((layer, hidden)) if *layer == run.layer => *hidden,
                    _ => {
                        let hidden = run.layer.is_hidden(Some(&off));
                        last = Some((run.layer.clone(), hidden));
                        hidden
                    }
                };
            }
        }
        Ok(text)
    }

    fn find(&mut self, page: f64, quote: &str, options: f64) -> Result<String, Kind> {
        let bits = whole(options, 0.0, 7.0)? as u8;
        let options = FindOptions {
            ignore_case: bits & 1 != 0,
            ignore_accents: bits & 2 != 0,
            whole_word: bits & 4 != 0,
        };
        let text = self.text(page)?;
        let mut out = String::from("{\"matches\":");
        list(&mut out, text.find(quote, options), |out, found| {
            list(out, found.quads, |out, quad| {
                numbers(out, quad.iter().flat_map(|p| [p.x, p.y]));
            });
        });
        out.push_str(",\"gaps\":");
        list(&mut out, text.gaps, |out, gap| {
            string(out, &gap.to_string())
        });
        out.push('}');
        Ok(out)
    }

    fn matrix(&self, page: u32) -> Option<[f64; 6]> {
        self.document.page_transform(page)
    }

    fn id(&mut self, destination: &Destination) -> String {
        let key = format!("{destination:?}");
        let next = self.destinations.len();
        let at = *self.ids.entry(key).or_insert(next);
        if at == next {
            self.destinations.push(destination.clone());
        }
        format!("d{at}")
    }

    /// `"dest"`, `"url"`, `"named"`, `"remote"` or `"other"`, after a comma.
    fn action(&mut self, out: &mut String, action: Option<&Action>) {
        let (key, value) = match action {
            None => return,
            Some(Action::GoTo(destination)) => ("dest", self.id(destination)),
            Some(Action::Uri { uri, .. }) => ("url", uri.clone()),
            Some(Action::Named(name)) => ("named", name.clone()),
            Some(Action::GoToRemote { file, .. }) => ("remote", file.clone()),
            Some(Action::Other(name)) => ("other", name.clone()),
        };
        out.push_str(&format!(",\"{key}\":"));
        string(out, &value);
    }

    fn links(&mut self, page: f64) -> Result<String, Kind> {
        let page = self.page(page)?;
        let matrix = self.matrix(page).ok_or(Kind::Page)?;
        let read = self.model.links(page as usize, &Bounds::default());
        let mut out = String::from("{\"links\":");
        list(&mut out, read.value, |out, link| {
            out.push_str("{\"areas\":");
            let turn = link
                .no_rotate
                .then(|| self.document.upright_turn(page, link.rect))
                .flatten();
            let shown = turn.map_or(matrix, |turn| concat(matrix, turn));
            let areas: Vec<[f64; 4]> = if link.quads.is_empty() {
                vec![area(shown, &link.rect)]
            } else {
                link.quads.iter().map(|q| area(shown, q)).collect()
            };
            list(out, areas, numbers);
            self.action(out, link.action.as_ref());
            flag(out, "hidden", self.is_hidden(link.layer.as_ref()));
            out.push('}');
        });
        cut(&mut out, read.cut.any());
        Ok(out)
    }

    fn is_hidden(&self, layer: Option<&Membership>) -> bool {
        layer.is_some_and(|m| !m.visible(self.chosen.as_ref().unwrap_or(&self.hidden)))
    }

    fn destination(&self, id: &str) -> Option<String> {
        let at: usize = id.strip_prefix('d')?.parse().ok()?;
        let destination = self.destinations.get(at)?;
        let page = u32::try_from(destination.page?).ok()?;
        let [a, b, c, d, e, f] = self.matrix(page)?;
        // Where one coordinate of user space shows alone: a turned page swaps
        // the two.
        let point = |left: Option<f64>, top: Option<f64>| {
            if a == 0.0 {
                (top.map(|t| c * t + e), left.map(|l| b * l + f))
            } else {
                (left.map(|l| a * l + e), top.map(|t| d * t + f))
            }
        };
        let (fit, (x, y), zoom, rect) = match destination.fit {
            None => ("Fit", (None, None), None, None),
            Some(Fit::Xyz { left, top, zoom }) => ("XYZ", point(left, top), zoom, None),
            Some(Fit::Fit) => ("Fit", (None, None), None, None),
            Some(Fit::FitH { top }) => ("FitH", point(None, top), None, None),
            Some(Fit::FitV { left }) => ("FitV", point(left, None), None, None),
            Some(Fit::FitR {
                left,
                bottom,
                right,
                top,
            }) => {
                let r = area([a, b, c, d, e, f], &[left, bottom, right, top]);
                ("FitR", (Some(r[0]), Some(r[1])), None, Some(r))
            }
            Some(Fit::FitB) => ("FitB", (None, None), None, None),
            Some(Fit::FitBH { top }) => ("FitBH", point(None, top), None, None),
            Some(Fit::FitBV { left }) => ("FitBV", point(left, None), None, None),
        };
        let mut out = format!("{{\"page\":{page},\"fit\":\"{fit}\"");
        for (key, value) in [("x", x), ("y", y), ("zoom", zoom)] {
            if let Some(value) = value {
                out.push_str(&format!(",\"{key}\":"));
                number(&mut out, value);
            }
        }
        if let Some(rect) = rect {
            out.push_str(",\"rect\":");
            numbers(&mut out, rect);
        }
        out.push('}');
        Some(out)
    }

    fn outline(&mut self, max_depth: f64, max_entries: f64) -> Result<String, Kind> {
        let depth = limit(max_depth)?.map(|d| usize::try_from(d).unwrap_or(usize::MAX));
        let entries = limit(max_entries)?.map(|n| usize::try_from(n).unwrap_or(usize::MAX));
        let bounds = Bounds {
            // `max_items` is left as it is: it also counts the nodes looked
            // through for destinations.
            // Levels below the top one.
            max_depth: depth.map(|d| d.saturating_sub(1)),
            ..Bounds::default()
        };
        let read = self.model.outline(&bounds);
        let most = match depth {
            Some(0) => 0,
            _ => entries.unwrap_or(usize::MAX),
        };
        let left_out = read.value.len() > most;
        let mut out = String::from("{\"entries\":");
        let kept = read.value.into_iter().take(most);
        list(&mut out, kept, |out, item| {
            out.push_str(&format!("{{\"level\":{},\"title\":", item.level));
            string(out, &item.title);
            self.action(out, item.action.as_ref());
            flag(out, "open", item.open);
            flag(out, "bold", item.bold);
            flag(out, "italic", item.italic);
            if let Some(color) = item.color {
                out.push_str(",\"color\":");
                numbers(out, color);
            }
            out.push('}');
        });
        cut(&mut out, read.cut.any() || left_out);
        Ok(out)
    }

    fn labels(&self) -> String {
        let read = self.model.page_labels(&Bounds::default());
        // A long prefix is written once a page: the answer is held to what a
        // scene may hold.
        let room = self.document.limits().max_scene_bytes;
        let mut short = false;
        let mut out = String::from("{\"labels\":");
        match read.value {
            None => out.push_str("null"),
            Some(labels) => {
                out.push('[');
                for page in 0..self.document.page_count() {
                    if room.is_some_and(|max| out.len() as u64 >= max) {
                        short = true;
                        break;
                    }
                    if page > 0 {
                        out.push(',');
                    }
                    string(&mut out, &labels.label(page as usize));
                }
                out.push(']');
            }
        }
        cut(&mut out, read.cut.any() || short);
        out
    }

    fn layers(&self) -> String {
        let read = self.model.layers(&Bounds::default());
        let mut out = String::from("{\"layers\":");
        list(&mut out, &read.value.groups, |out, layer| {
            out.push_str(&format!(
                "{{\"id\":\"{}.{}\",\"name\":",
                layer.id.obj_number, layer.id.gen_number
            ));
            string(out, &layer.name);
            flag(out, "locked", layer.locked);
            flag(out, "view", layer.view);
            flag(out, "print", layer.print);
            out.push('}');
        });
        out.push_str(",\"order\":");
        list(&mut out, &read.value.order, |out, entry| {
            out.push_str(&format!("{{\"level\":{},", entry.level));
            match &entry.item {
                OrderItem::Group(at) => out.push_str(&format!("\"layer\":{at}}}")),
                OrderItem::Label(label) => {
                    out.push_str("\"label\":");
                    string(out, label);
                    out.push('}');
                }
            }
        });
        out.push_str(",\"radioGroups\":");
        list(&mut out, &read.value.radio_groups, |out, group| {
            numbers(out, group.iter().map(|&at| at as f64));
        });
        optional(&mut out, "name", read.value.name.as_deref());
        cut(&mut out, read.cut.any());
        out
    }

    fn notes(&self, page: f64) -> Result<String, Kind> {
        let page = self.page(page)?;
        let matrix = self.matrix(page).ok_or(Kind::Page)?;
        let read = self.model.notes(page as usize, &Bounds::default());
        let mut out = String::from("{\"notes\":");
        list(&mut out, read.value, |out, note| {
            out.push_str("{\"type\":");
            string(out, &note.subtype);
            if let Some(rect) = note.rect {
                let shown = note
                    .no_rotate
                    .then(|| self.document.upright_turn(page, rect))
                    .flatten()
                    .map_or(matrix, |turn| concat(matrix, turn));
                let rect = if note.subtype == "Text" {
                    with_icon(rect)
                } else {
                    rect
                };
                out.push_str(",\"area\":");
                numbers(out, area(shown, &rect));
            }
            if let Some(popup) = note.popup {
                out.push_str(",\"popup\":");
                numbers(out, area(matrix, &popup));
            }
            if let Some(id) = note.annotation {
                optional(out, "id", Some(&object(id)));
            }
            if let Some(id) = note.in_reply_to {
                optional(out, "replyTo", Some(&object(id)));
            }
            optional(out, "author", note.author.as_deref());
            optional(out, "contents", note.contents.as_deref());
            optional(out, "subject", note.subject.as_deref());
            optional(out, "date", note.date.map(date).as_deref());
            optional(out, "state", note.state.as_deref());
            optional(out, "stateModel", note.state_model.as_deref());
            flag(out, "grouped", note.grouped);
            flag(out, "open", note.open);
            let reply = note.in_reply_to.is_some() && !note.grouped;
            let hidden = self.is_hidden(note.layer.as_ref()) || (note.not_viewed && !reply);
            flag(out, "hidden", hidden);
            out.push_str(",\"color\":");
            numbers(out, note.color);
            if let Some(file) = note.attachment {
                out.push_str(",\"attachment\":{\"name\":");
                string(out, &file.name);
                optional(out, "description", file.description.as_deref());
                if let Some(size) = file.size {
                    out.push_str(&format!(",\"size\":{size}"));
                }
                out.push('}');
            }
            out.push('}');
        });
        cut(&mut out, read.cut.any());
        Ok(out)
    }

    /// The elements that hold content of the page, those above them included,
    /// and that content in reading order.
    fn structure(&mut self, page: f64) -> Result<String, Kind> {
        let page = self.page(page)?;
        let read = self
            .structure
            .get_or_insert_with(|| {
                let tree = self.model.structure(&Bounds::default());
                let language = match tree.value {
                    Some(_) => self.model.info(&Bounds::default()).value.language,
                    None => None,
                };
                Rc::new((tree, language))
            })
            .clone();
        let (read, language) = &*read;
        let mut out = String::from("{\"elements\":");
        let Some(tree) = &read.value else {
            out.push_str("null,\"content\":[]");
            cut(&mut out, read.cut.any());
            return Ok(out);
        };
        let content = tree.page_content(page as usize);
        let mut wanted = vec![false; tree.elements.len()];
        for &(_, element) in &content {
            let mut at = Some(element);
            while let Some(i) = at
                && !wanted[i]
            {
                wanted[i] = true;
                at = tree.elements[i].parent;
            }
        }
        // A parent comes before its children.
        let mut place = vec![0; wanted.len()];
        let mut kept: Vec<&Element> = Vec::new();
        for (i, element) in tree.elements.iter().enumerate() {
            if wanted[i] {
                place[i] = kept.len();
                kept.push(element);
            }
        }
        list(&mut out, kept, |out, element| {
            out.push_str("{\"role\":");
            string(out, &element.role);
            if let Some(parent) = element.parent {
                out.push_str(&format!(",\"parent\":{}", place[parent]));
            }
            optional(out, "title", element.title.as_deref());
            optional(out, "alt", element.alt.as_deref());
            optional(out, "actualText", element.actual_text.as_deref());
            optional(out, "expansion", element.expansion.as_deref());
            optional(out, "lang", element.lang.as_deref());
            let table = &element.table;
            if let Some(scope) = table.scope {
                optional(
                    out,
                    "scope",
                    Some(match scope {
                        CellScope::Row => "row",
                        CellScope::Column => "column",
                        CellScope::Both => "both",
                    }),
                );
            }
            for (key, span) in [("colSpan", table.col_span), ("rowSpan", table.row_span)] {
                if let Some(span) = span {
                    out.push_str(&format!(",\"{key}\":{span}"));
                }
            }
            out.push('}');
        });
        out.push_str(",\"content\":");
        list(&mut out, content, |out, (mcid, element)| {
            out.push_str(&format!("[{mcid},{}]", place[element]));
        });
        optional(&mut out, "lang", language.as_deref());
        cut(&mut out, read.cut.any());
        Ok(out)
    }

    fn info(&mut self) -> String {
        let read = self.model.info(&Bounds::default());
        let info = read.value;
        let mut out = format!("{{\"pages\":{}", self.document.page_count());
        optional(&mut out, "title", info.title.as_deref());
        optional(&mut out, "author", info.author.as_deref());
        optional(&mut out, "subject", info.subject.as_deref());
        optional(&mut out, "keywords", info.keywords.as_deref());
        optional(&mut out, "creator", info.creator.as_deref());
        optional(&mut out, "producer", info.producer.as_deref());
        optional(&mut out, "created", info.created.map(date).as_deref());
        optional(&mut out, "modified", info.modified.map(date).as_deref());
        optional(&mut out, "language", info.language.as_deref());
        optional(&mut out, "pageMode", info.page_mode.as_deref());
        optional(&mut out, "pageLayout", info.page_layout.as_deref());
        optional(&mut out, "direction", info.preferences.direction.as_deref());
        flag(
            &mut out,
            "displayDocTitle",
            info.preferences.display_doc_title,
        );
        if let Some(action) = &info.open_action {
            out.push_str(",\"openAction\":{\"type\":\"action\"");
            self.action(&mut out, Some(action));
            out.push('}');
        }
        flag(&mut out, "signed", info.signed);
        flag(&mut out, "scripts", info.has_scripts);
        flag(&mut out, "xfa", info.has_xfa);
        flag(&mut out, "attachments", info.has_attachments);
        cut(&mut out, read.cut.any());
        out
    }
}

/// A sticky note's rectangle with its icon, which exav-render draws 20 units a
/// side from the upper left corner, whatever the size of the rectangle.
fn with_icon([x0, y0, x1, y1]: [f64; 4]) -> [f64; 4] {
    let (left, right) = (x0.min(x1), x0.max(x1));
    let (bottom, top) = (y0.min(y1), y0.max(y1));
    [left, bottom.min(top - 20.0), right.max(left + 20.0), top]
}

/// The matrix that applies `inner`, then `outer`.
fn concat([a, b, c, d, e, f]: [f64; 6], [g, h, i, j, k, l]: [f64; 6]) -> [f64; 6] {
    [
        a * g + c * h,
        b * g + d * h,
        a * i + c * j,
        b * i + d * j,
        a * k + c * l + e,
        b * k + d * l + f,
    ]
}

/// The box, as `[x, y, width, height]` on the page as shown, of the points of
/// user space that `corners` holds as pairs.
fn area(matrix: [f64; 6], corners: &[f64]) -> [f64; 4] {
    let [a, b, c, d, e, f] = matrix;
    let points: Vec<(f64, f64)> = match corners {
        // A rectangle: two of its corners are not written.
        &[x0, y0, x1, y1] => vec![(x0, y0), (x1, y0), (x1, y1), (x0, y1)],
        _ => corners.as_chunks().0.iter().map(|&[x, y]| (x, y)).collect(),
    };
    let mut bounds = [f64::MAX, f64::MAX, f64::MIN, f64::MIN];
    for (x, y) in points {
        let (x, y) = (a * x + c * y + e, b * x + d * y + f);
        bounds = [
            bounds[0].min(x),
            bounds[1].min(y),
            bounds[2].max(x),
            bounds[3].max(y),
        ];
    }
    [
        bounds[0],
        bounds[1],
        bounds[2] - bounds[0],
        bounds[3] - bounds[1],
    ]
}

fn object(id: ObjectIdentifier) -> String {
    format!("{}.{}", id.obj_number, id.gen_number)
}

fn date(date: DateTime) -> String {
    let sign = if date.utc_offset_hour < 0 || date.utc_offset_minute < 0 {
        '-'
    } else {
        '+'
    };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{sign}{:02}:{:02}",
        date.year,
        date.month,
        date.day,
        date.hour,
        date.minute,
        date.second,
        date.utc_offset_hour.unsigned_abs(),
        date.utc_offset_minute.unsigned_abs(),
    )
}

fn list<T>(
    out: &mut String,
    items: impl IntoIterator<Item = T>,
    mut write: impl FnMut(&mut String, T),
) {
    out.push('[');
    for (i, item) in items.into_iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write(out, item);
    }
    out.push(']');
}

fn numbers(out: &mut String, values: impl IntoIterator<Item = f64>) {
    list(out, values, number);
}

fn optional(out: &mut String, key: &str, value: Option<&str>) {
    if let Some(value) = value {
        out.push_str(&format!(",\"{key}\":"));
        string(out, value);
    }
}

/// `,"key":true`, and nothing for `false`.
fn flag(out: &mut String, key: &str, value: bool) {
    if value {
        out.push_str(&format!(",\"{key}\":true"));
    }
}

/// Closes an answer, saying whether the read left something out.
fn cut(out: &mut String, cut: bool) {
    flag(out, "cut", cut);
    out.push('}');
}

/// The numbers kept for each run of [`TextData`].
const RUN_STRIDE: usize = 10;

/// The text of a page as one string and arrays of numbers.
struct TextData {
    text: String,
    starts: Vec<u32>,
    runs: Vec<f64>,
    edges: Vec<f32>,
    order: Vec<u32>,
    gaps: String,
    unmapped: u64,
}

fn text_data(page: PageText) -> TextData {
    let mut text = String::new();
    let mut units = 0;
    let mut starts = vec![0];
    let mut runs = Vec::with_capacity(page.runs.len() * RUN_STRIDE);
    let mut edges = Vec::new();
    for run in &page.runs {
        text.push_str(&run.text);
        units += run.text.encode_utf16().count() as u32;
        starts.push(units);
        let flags = [run.vertical, run.rtl, run.eol, run.space, run.hidden]
            .iter()
            .enumerate()
            .fold(0, |bits, (i, &set)| bits | (u32::from(set) << i));
        runs.extend(run.at.as_coeffs());
        runs.extend([
            f64::from(run.size),
            f64::from(run.width),
            f64::from(flags),
            run.mcid.map_or(-1.0, |m| m as f64),
        ]);
        edges.extend(run.xs.iter().flatten());
    }
    TextData {
        text,
        starts,
        runs,
        edges,
        order: page.order,
        gaps: gap_text(&page.gaps),
        unmapped: page.unmapped,
    }
}

fn gap_text(gaps: &[Gap]) -> String {
    gaps.iter()
        .map(Gap::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

mod exports {
    use wasm_bindgen::Clamped;
    use wasm_bindgen::prelude::*;

    use super::{
        Kind, Open, Worker, checked, gap_text, open_document, set_limits, text_data, worker,
    };

    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    #[wasm_bindgen]
    extern "C" {
        #[wasm_bindgen(js_namespace = performance, js_name = now)]
        fn performance_now() -> f64;
    }

    fn js<T>(result: Result<T, Kind>) -> Result<T, JsError> {
        result.map_err(|kind| JsError::new(kind.name()))
    }

    /// A reading of the document's model.
    fn read<T>(run: impl FnOnce(&mut Open) -> Result<T, Kind>) -> Result<T, JsError> {
        js(checked(false, run))
    }

    /// A reading that interprets a page.
    fn drawing<T>(run: impl FnOnce(&mut Open) -> Result<T, Kind>) -> Result<T, JsError> {
        js(checked(true, run))
    }

    #[wasm_bindgen(js_name = openRanged)]
    pub fn open_ranged(size: f64) -> Result<(), JsError> {
        js(super::open_ranged(size))
    }

    #[wasm_bindgen]
    pub fn feed(offset: f64, bytes: Vec<u8>) -> Result<(), JsError> {
        js(super::feed(offset, bytes))
    }

    #[wasm_bindgen(js_name = openStep)]
    pub fn open_step(password: Option<String>) -> Result<Option<String>, JsError> {
        #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
        exav_render::draw::set_clock(performance_now);
        js(super::open_step(password.as_deref()))
    }

    #[wasm_bindgen]
    pub fn missing() -> Vec<f64> {
        super::missing()
    }

    #[wasm_bindgen]
    pub fn needs(page: f64) -> Result<Vec<f64>, JsError> {
        js(super::page_needs(page))
    }

    #[wasm_bindgen]
    pub fn limits(
        max_output_pixels: f64,
        max_picture_pixels: f64,
        max_buffer_bytes: f64,
        max_scene_bytes: f64,
        max_page_seconds: f64,
        max_file_bytes: f64,
    ) -> Result<(), JsError> {
        js(set_limits(
            max_output_pixels,
            max_picture_pixels,
            max_buffer_bytes,
            max_scene_bytes,
            max_page_seconds,
            max_file_bytes,
        ))
    }

    #[wasm_bindgen(js_name = showNotes)]
    pub fn show_notes(shown: bool) -> Result<(), JsError> {
        js(super::show_notes(shown))
    }

    #[wasm_bindgen(js_name = keepPictures)]
    pub fn keep_pictures(bytes: f64) -> Result<(), JsError> {
        js(super::keep_pictures(bytes))
    }

    #[wasm_bindgen]
    pub fn open(bytes: Vec<u8>, password: Option<String>) -> Result<String, JsError> {
        #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
        exav_render::draw::set_clock(performance_now);
        js(open_document(bytes, password.as_deref()))
    }

    #[wasm_bindgen]
    pub fn close() {
        let _ = worker(|w: &mut Worker| {
            w.open = None;
            Ok(())
        });
    }

    #[wasm_bindgen(js_name = pageSize)]
    pub fn page_size(page: f64) -> Result<Vec<f64>, JsError> {
        read(|o| o.page_size(page).map(|s| s.map(f64::from).to_vec()))
    }

    #[wasm_bindgen]
    pub fn begin(page: f64, r#use: &str, slice_ms: f64) -> Result<bool, JsError> {
        drawing(|o| o.begin(page, r#use, slice_ms))
    }

    #[wasm_bindgen]
    pub fn resume(slice_ms: f64) -> Result<bool, JsError> {
        drawing(|o| o.resume(slice_ms))
    }

    #[wasm_bindgen]
    pub fn cancel() {
        let _ = checked(false, |o| {
            o.run = None;
            Ok(())
        });
    }

    /// Gives back the decoded pictures no page but `page` has drawn.
    #[wasm_bindgen(js_name = forgetPictures)]
    pub fn forget_pictures(page: u32) {
        let _ = checked(false, |o| {
            o.document.forget_pictures(page);
            Ok(())
        });
    }

    #[wasm_bindgen(js_name = setFonts)]
    pub fn set_fonts(latin: Vec<u8>, package: Option<Vec<u8>>) -> Result<bool, JsError> {
        js(super::set_fonts(&latin, package.as_deref()))
    }

    #[wasm_bindgen(js_name = addFont)]
    pub fn add_font(name: &str, bytes: Vec<u8>) -> Result<bool, JsError> {
        js(super::add_font(name, bytes))
    }

    #[wasm_bindgen(js_name = applyFonts)]
    pub fn apply_fonts() -> Result<(), JsError> {
        js(super::apply_fonts())
    }

    #[wasm_bindgen]
    pub fn wanted() -> String {
        // One name a line: a list of strings would be one more import.
        super::wanted_fonts().join("\n")
    }

    #[wasm_bindgen]
    pub fn lacking() -> bool {
        super::lacks_fonts()
    }

    #[wasm_bindgen(js_name = textLacked)]
    pub fn text_lacked() -> String {
        // One name a line, as `wanted`.
        super::text_lacked().join("\n")
    }

    #[wasm_bindgen(js_name = missingGlyphs)]
    pub fn missing_glyphs() -> Vec<u32> {
        super::missing_glyphs()
    }

    #[wasm_bindgen(js_name = addGlyph)]
    #[allow(clippy::too_many_arguments)]
    pub fn add_glyph(
        ch: u32,
        flags: u32,
        em: u32,
        width: u32,
        height: u32,
        left: i32,
        top: i32,
        advance: f32,
        alpha: Vec<u8>,
    ) -> Result<bool, JsError> {
        js(super::add_glyph(
            ch, flags, em, width, height, left, top, advance, alpha,
        ))
    }

    /// The pixels of a tile and what they leave out.
    #[wasm_bindgen]
    pub struct Tile {
        width: u16,
        height: u16,
        rgba: Vec<u8>,
        gaps: String,
    }

    #[wasm_bindgen]
    impl Tile {
        #[wasm_bindgen(getter)]
        pub fn width(&self) -> u16 {
            self.width
        }

        #[wasm_bindgen(getter)]
        pub fn height(&self) -> u16 {
            self.height
        }

        #[wasm_bindgen(getter)]
        pub fn gaps(&self) -> String {
            self.gaps.clone()
        }

        /// Moves the pixels out: a second call returns nothing.
        #[wasm_bindgen(js_name = takeRgba)]
        pub fn take_rgba(&mut self) -> Clamped<Vec<u8>> {
            Clamped(std::mem::take(&mut self.rgba))
        }
    }

    #[wasm_bindgen]
    #[allow(clippy::too_many_arguments)]
    pub fn tile(
        page: f64,
        scale: f64,
        x: f64,
        y: f64,
        width: f64,
        height: f64,
        background: f64,
        hidden_layers: Option<String>,
        r#use: Option<String>,
    ) -> Result<Tile, JsError> {
        drawing(|o| {
            o.tile(
                page,
                scale,
                x,
                y,
                width,
                height,
                background,
                hidden_layers.as_deref(),
                r#use.as_deref(),
            )
        })
        .map(|drawn| Tile {
            width: drawn.width,
            height: drawn.height,
            gaps: gap_text(&drawn.gaps),
            rgba: drawn.pixels,
        })
    }

    #[wasm_bindgen]
    pub struct Text(super::TextData);

    #[wasm_bindgen]
    impl Text {
        #[wasm_bindgen(getter)]
        pub fn text(&self) -> String {
            self.0.text.clone()
        }

        #[wasm_bindgen(js_name = takeStarts)]
        pub fn take_starts(&mut self) -> Vec<u32> {
            std::mem::take(&mut self.0.starts)
        }

        #[wasm_bindgen(js_name = takeRuns)]
        pub fn take_runs(&mut self) -> Vec<f64> {
            std::mem::take(&mut self.0.runs)
        }

        #[wasm_bindgen(js_name = takeEdges)]
        pub fn take_edges(&mut self) -> Vec<f32> {
            std::mem::take(&mut self.0.edges)
        }

        #[wasm_bindgen(js_name = takeOrder)]
        pub fn take_order(&mut self) -> Vec<u32> {
            std::mem::take(&mut self.0.order)
        }

        #[wasm_bindgen(getter)]
        pub fn gaps(&self) -> String {
            self.0.gaps.clone()
        }

        #[wasm_bindgen(getter)]
        pub fn unmapped(&self) -> f64 {
            self.0.unmapped as f64
        }
    }

    #[wasm_bindgen]
    pub fn text(page: f64) -> Result<Text, JsError> {
        drawing(|o| o.text(page)).map(|t| Text(text_data(t)))
    }

    #[wasm_bindgen]
    pub fn find(page: f64, quote: &str, options: Option<f64>) -> Result<String, JsError> {
        drawing(|o| o.find(page, quote, options.unwrap_or(3.0)))
    }

    #[wasm_bindgen]
    pub fn links(page: f64) -> Result<String, JsError> {
        read(|o| o.links(page))
    }

    #[wasm_bindgen]
    pub fn destination(id: &str) -> Result<Option<String>, JsError> {
        read(|o| Ok(o.destination(id)))
    }

    #[wasm_bindgen]
    pub fn outline(max_depth: f64, max_entries: f64) -> Result<String, JsError> {
        read(|o| o.outline(max_depth, max_entries))
    }

    #[wasm_bindgen]
    pub fn labels() -> Result<String, JsError> {
        read(|o| Ok(o.labels()))
    }

    #[wasm_bindgen]
    pub fn layers() -> Result<String, JsError> {
        read(|o| Ok(o.layers()))
    }

    #[wasm_bindgen(js_name = setLayers)]
    pub fn set_layers(off: &str) -> Result<(), JsError> {
        read(|o| o.set_layers(off))
    }

    #[wasm_bindgen]
    pub fn notes(page: f64) -> Result<String, JsError> {
        read(|o| o.notes(page))
    }

    /// The files inside the document: of its list (`page` -1), of a page's
    /// annotations (`page`), or of both for every page (-2).
    #[wasm_bindgen]
    pub fn attachments(page: f64, max: f64) -> Result<String, JsError> {
        read(|o| o.attachments(page, max))
    }

    #[wasm_bindgen]
    pub fn attachment(id: &str, max_bytes: f64) -> Result<Vec<u8>, JsError> {
        read(|o| o.attachment(id, max_bytes))
    }

    #[wasm_bindgen]
    pub fn structure(page: f64) -> Result<String, JsError> {
        read(|o| o.structure(page))
    }

    #[wasm_bindgen]
    pub fn info() -> Result<String, JsError> {
        read(|o| Ok(o.info()))
    }
}
