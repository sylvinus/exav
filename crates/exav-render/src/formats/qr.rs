//! The payloads of the QR codes in an image, for a scanner or a search: a
//! link in a QR code is a link a reader follows with a phone. The codes are
//! found and read by exav-qr in the image's pixels, in grey, a transparent pixel
//! taken as white (a code drawn on a transparent background). An image in
//! which the first reading finds no code is read once more with its grey
//! levels inverted, for a code drawn light on a dark ground; the time limit is
//! one for both readings.
//!
//! The search in one image is bounded by its pixels, by its time, by the memory
//! it holds, by the finder patterns and candidate grids it works on and by the
//! codes read; a limit that stopped it says so in [`Found::cut`]. [`search`]
//! is the entry for a caller that holds these as options: it is the one place
//! that turns them into limits and an outcome into a reason. The time, the
//! memory and the two counts are checked by exav-qr inside its own loops, which
//! can take far longer than the size of the image suggests (the grouping of
//! finder patterns copies the image once per candidate group).
//!
//! A code may also be drawn, not stored as a picture. With the PDF text reader
//! (feature `text-pdf`) the pages of a PDF and the layouts of a DWG or DXF, and
//! with feature `docx`, `xlsx` or `pptx` the pages, sheets or slides of an
//! Office file, are drawn whole and searched as images are, under the same
//! limits. Of a PDF, DWG or DXF, the places that hold many small shapes of one
//! size are also drawn larger and searched, each on its own: see `draw`.
//!
//! A camera RAW file is searched in the photograph developed from its sensor
//! data; its previews are searched as members of it.

#[cfg(feature = "text-pdf")]
mod draw;
#[cfg(feature = "_office-draw")]
mod office;

use std::cell::Cell;
use std::time::{Duration, Instant};

use exav_qr::{PreparedImage, SearchLimits, Stop};
use exav_unpack::text::Access;
use exav_unpack::{ByteSource, Raster, RasterCodec};

use super::drawable::{self, Drawable};

/// What the search in one image (one frame of a file that holds several) may
/// spend, and how many frames of a file are read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Pixels an image may have to be searched; `None`: any the decoder
    /// gives within its own limit.
    pub max_pixels: Option<u64>,
    /// Time the search may take; `None`: any.
    pub max_time: Option<Duration>,
    /// Codes read in one image; `None`: all.
    pub max_codes: Option<usize>,
    /// Finder patterns (the square a code has in three corners) the search
    /// may find in one image; `None`: any.
    pub max_finders: Option<usize>,
    /// Groups of three finder patterns the search may try as a grid in one
    /// image; `None`: any.
    pub max_grids: Option<usize>,
    /// Pictures read from a file that holds several (the frames of a GIF, an
    /// animated PNG or WebP, the entries of an ICO); each is searched under
    /// the limits above. `None`: all.
    pub max_frames: Option<usize>,
    /// Shapes (the polygons they are made of) kept of one page of a PDF;
    /// `None`: all. The pixels, time and codes limits above apply to what is
    /// drawn from them.
    pub max_shapes: Option<u64>,
    /// Pages of a PDF or an Office file whose drawing is read; `None`: all.
    pub max_pages: Option<u64>,
    /// Cells (squares of a module's size) of the grid a drawing is read in;
    /// `None`: any.
    pub max_cells: Option<u64>,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_pixels: Some(DEFAULT_MAX_PIXELS),
            max_time: Some(DEFAULT_MAX_TIME),
            max_codes: Some(DEFAULT_MAX_CODES),
            max_finders: Some(DEFAULT_MAX_FINDERS),
            max_grids: Some(DEFAULT_MAX_GRIDS),
            max_frames: Some(DEFAULT_MAX_FRAMES),
            max_shapes: Some(DEFAULT_MAX_SHAPES),
            max_pages: Some(DEFAULT_MAX_PAGES),
            max_cells: Some(DEFAULT_MAX_CELLS),
        }
    }
}

/// Pixels searched in an image by default: a phone's photograph.
pub const DEFAULT_MAX_PIXELS: u64 = 50_000_000;
/// Time the search in one image or frame may take by default.
pub const DEFAULT_MAX_TIME: Duration = Duration::from_secs(5);
/// Codes read in one image by default.
pub const DEFAULT_MAX_CODES: usize = 64;
/// Finder patterns found in one image by default.
pub const DEFAULT_MAX_FINDERS: usize = 1_000;
/// Groups of finder patterns tried as a grid in one image by default.
pub const DEFAULT_MAX_GRIDS: usize = 256;
/// Frames or entries read from one file that holds several by default.
pub const DEFAULT_MAX_FRAMES: usize = 64;
/// Shapes kept of one page of a drawing by default.
pub const DEFAULT_MAX_SHAPES: u64 = 2_000_000;
/// Pages of one file whose drawing is read by default.
pub const DEFAULT_MAX_PAGES: u64 = 32;
/// Cells of one grid a drawing is read in by default.
pub const DEFAULT_MAX_CELLS: u64 = 4_000_000;

/// Pixels to an inch of a page drawn whole. A small code on paper has modules
/// of about 0.4 mm, three pixels.
#[cfg(any(feature = "text-pdf", feature = "_office-draw"))]
const PAGE_DPI: f64 = 192.0;

/// Whether this build reads the codes that the pages of a PDF and the layouts
/// of a DWG or DXF draw (it has the PDF text reader), besides the pictures of
/// the file.
pub const READS_DRAWN_PAGES: bool = cfg!(feature = "text-pdf");

/// What the search found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Found {
    /// The payload of each code read, as text (invalid UTF-8 replaced).
    pub payloads: Vec<String>,
    /// Why the search stopped before the end, when a limit stopped it: the
    /// image may hold more codes than were read.
    pub cut: Option<String>,
    /// Why the image was not read, or only in part, when no setting makes it
    /// readable: it is recognised but does not decode to its end, or is a PDF
    /// image that is not read (its dictionary, color space, predictor or JBIG2
    /// globals).
    pub unread: Option<String>,
}

/// Adds what was found in one part of a file: a payload once, and the first
/// reason of each kind.
#[cfg(any(feature = "text-pdf", feature = "_office-draw"))]
fn merge(into: &mut Found, part: Found) {
    for p in part.payloads {
        if !into.payloads.contains(&p) {
            into.payloads.push(p);
        }
    }
    if let Some(cut) = part.cut {
        into.cut.get_or_insert(cut);
    }
    if let Some(unread) = part.unread {
        into.unread.get_or_insert(unread);
    }
}

/// The codes in an image of `width` by `height` pixels whose grey level at
/// `(x, y)` is `grey(x, y)`. The search holds at most `max_alloc` bytes: the
/// grey image and its working buffers.
pub fn find_in_grey(
    width: usize,
    height: usize,
    grey: impl FnMut(usize, usize) -> u8,
    max_alloc: u64,
    limits: &Limits,
) -> Found {
    let deadline = deadline(limits);
    find_in_grey_by(width, height, grey, max_alloc, limits, deadline)
}

/// The reason an image of `pixels` pixels is not searched, when it has more
/// than `limits` allow.
fn over_pixel_limit(pixels: u64, limits: &Limits) -> Option<String> {
    let max = limits.max_pixels.filter(|&max| pixels > max)?;
    Some(format!(
        "QR codes: an image of {pixels} pixels, over the {max}-pixel limit"
    ))
}

/// When a search started now must be over; the clock is read only when there is
/// a time limit.
fn deadline(limits: &Limits) -> Option<Instant> {
    let time = limits.max_time?;
    Instant::now().checked_add(time)
}

/// Runs `f`, containing a panic of the reader on a crafted image where panics
/// unwind (`None`). Where they abort there is nothing to contain.
#[cfg(panic = "unwind")]
fn guarded<T>(f: impl FnOnce() -> T) -> Option<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).ok()
}

#[cfg(not(panic = "unwind"))]
fn guarded<T>(f: impl FnOnce() -> T) -> Option<T> {
    Some(f())
}

/// The grey levels `grey` gives for an image of `width` by `height` pixels,
/// row by row, one byte a pixel. `grey` is dropped when they are read. `Stop`
/// when they would not fit in `max_alloc` bytes or in memory, or the deadline
/// came while they were read.
fn read_levels(
    width: usize,
    height: usize,
    mut grey: impl FnMut(usize, usize) -> u8,
    max_alloc: u64,
    deadline: Option<Instant>,
) -> Result<Vec<u8>, Stop> {
    let n = width.checked_mul(height).ok_or(Stop::Memory)?;
    if n as u64 > max_alloc {
        return Err(Stop::Memory);
    }
    let mut levels = Vec::new();
    levels.try_reserve_exact(n).map_err(|_| Stop::Memory)?;
    for y in 0..height {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(Stop::Deadline);
        }
        levels.extend((0..width).map(|x| grey(x, y)));
    }
    Ok(levels)
}

fn find_in_grey_by(
    width: usize,
    height: usize,
    grey: impl FnMut(usize, usize) -> u8,
    max_alloc: u64,
    limits: &Limits,
    deadline: Option<Instant>,
) -> Found {
    let mut found = Found::default();
    let pixels = (width as u64).saturating_mul(height as u64);
    if let Some(cut) = over_pixel_limit(pixels, limits) {
        found.cut = Some(cut);
        return found;
    }
    if width == 0 || height == 0 {
        return found;
    }
    // The grey levels, one byte a pixel, are read once and `grey` is dropped:
    // the decoded pixels it may own (up to four bytes a pixel) are freed before
    // the first search, which does not need them, and the second pass reads
    // these levels again.
    let levels = match guarded(|| read_levels(width, height, grey, max_alloc, deadline)) {
        Some(Ok(levels)) => levels,
        Some(Err(stop)) => {
            found.cut = Some(stop_reason(stop, limits, max_alloc));
            return found;
        }
        None => {
            found.cut = Some(FAILED.to_string());
            return found;
        }
    };
    find_in_levels(width, height, levels, max_alloc, limits, deadline)
}

const FAILED: &str = "QR codes: the reader failed on this image";

/// Why a search stopped.
fn stop_reason(stop: Stop, limits: &Limits, max_alloc: u64) -> String {
    match stop {
        Stop::Deadline => {
            let ms = limits.max_time.map_or(0, |t| t.as_millis());
            format!("QR codes: the search took over {ms} ms")
        }
        Stop::Memory => {
            format!("QR codes: the search needs more than {max_alloc} bytes of memory")
        }
        Stop::FinderPatterns => format!(
            "QR codes: more than {} finder patterns in an image",
            limits.max_finders.unwrap_or(0)
        ),
        Stop::CandidateGrids => format!(
            "QR codes: more than {} candidate grids in an image",
            limits.max_grids.unwrap_or(0)
        ),
    }
}

/// The codes in an image of `width` by `height` pixels whose grey levels are
/// `levels`, one byte a pixel, row by row, within the pixel limit. A caller
/// that holds the levels needs no closure to read them from.
fn find_in_levels(
    width: usize,
    height: usize,
    levels: Vec<u8>,
    max_alloc: u64,
    limits: &Limits,
    deadline: Option<Instant>,
) -> Found {
    let mut found = Found::default();
    let pixels = (width as u64).saturating_mul(height as u64);
    if let Some(cut) = over_pixel_limit(pixels, limits) {
        found.cut = Some(cut);
        return found;
    }
    if width == 0 || height == 0 || levels.len() as u64 != pixels {
        return found;
    }
    // The grey levels are kept as a copy of their own for the second reading,
    // so the search has what is left of `max_alloc` besides them.
    let search = SearchLimits {
        deadline,
        max_finder_patterns: limits.max_finders,
        max_candidate_grids: limits.max_grids,
        max_bytes: Some(max_alloc.saturating_sub(pixels)),
    };
    let cut = |stop: Stop| stop_reason(stop, limits, max_alloc);
    // One source for both passes: the second reads the grey levels inverted,
    // which is how a code drawn light on a dark ground is read.
    let inverted = Cell::new(false);
    let mut source = |x: usize, y: usize| {
        let level = levels[y * width + x];
        if inverted.get() { 255 - level } else { level }
    };
    let mut pass = |found: &mut Found| {
        let mut prepared = match PreparedImage::prepare_from_greyscale_within(
            width,
            height,
            &mut source,
            search,
        ) {
            Ok(prepared) => prepared,
            Err(stop) => {
                found.cut = Some(cut(stop));
                return;
            }
        };
        let detection = prepared.detect();
        if let Some(stop) = detection.stop {
            found.cut = Some(cut(stop));
        }
        for (i, grid) in detection.grids.iter().enumerate() {
            // Reading a code takes no step of the search, so its time is
            // checked here.
            if deadline.is_some_and(|d| Instant::now() >= d) {
                found.cut.get_or_insert_with(|| cut(Stop::Deadline));
                break;
            }
            if let Some(max) = limits.max_codes
                && i >= max
            {
                found
                    .cut
                    .get_or_insert_with(|| format!("QR codes: more than {max} in an image"));
                break;
            }
            let mut bytes = Vec::new();
            if grid.decode_to(&mut bytes).is_ok() {
                found
                    .payloads
                    .push(String::from_utf8_lossy(&bytes).into_owned());
            }
        }
    };
    if guarded(|| pass(&mut found)).is_none() {
        found.cut = Some(FAILED.to_string());
        return found;
    }
    // No code: the image is read once more inverted, under the same deadline.
    if found.payloads.is_empty() {
        inverted.set(true);
        let mut second = Found::default();
        let read = guarded(|| pass(&mut second));
        found.payloads = second.payloads;
        if let Some(why) = second.cut {
            found.cut.get_or_insert(why);
        }
        if read.is_none() {
            found.cut.get_or_insert_with(|| FAILED.to_string());
        }
    }
    found
}

/// What a caller's options say about reading the codes of an image, as the
/// options hold them: counts, milliseconds and bytes, `None` for no limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    /// As [`Limits::max_pixels`].
    pub max_pixels: Option<u64>,
    /// Milliseconds, as [`Limits::max_time`].
    pub max_millis: Option<u64>,
    /// As [`Limits::max_codes`].
    pub max_codes: Option<u64>,
    /// As [`Limits::max_finders`].
    pub max_finders: Option<u64>,
    /// As [`Limits::max_grids`].
    pub max_grids: Option<u64>,
    /// As [`Limits::max_frames`].
    pub max_frames: Option<u64>,
    /// As [`Limits::max_shapes`].
    pub max_draw_ops: Option<u64>,
    /// As [`Limits::max_pages`].
    pub max_pages: Option<u64>,
    /// As [`Limits::max_cells`].
    pub max_grid_cells: Option<u64>,
    /// The caller's limit on one buffer: the decoder and the search each hold
    /// at most this.
    pub max_buffer_bytes: u64,
}

impl Settings {
    fn limits(&self) -> Limits {
        let count = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
        Limits {
            max_pixels: self.max_pixels,
            max_time: self.max_millis.map(Duration::from_millis),
            max_codes: self.max_codes.map(count),
            max_finders: self.max_finders.map(count),
            max_grids: self.max_grids.map(count),
            max_frames: self.max_frames.map(count),
            max_shapes: self.max_draw_ops,
            max_pages: self.max_pages,
            max_cells: self.max_grid_cells,
        }
    }

    fn max_alloc(&self) -> u64 {
        self.max_buffer_bytes
    }
}

/// Why an image that is recognised did not decode.
const NOT_DECODED: &str = "QR codes: the image does not decode";
/// Why the last rows of a fax were not read.
const BROKEN_OFF: &str = "QR codes: the image is damaged and was read in part";
/// Why a PDF image was not built: its dictionary, color space, predictor or
/// JBIG2 globals are not read.
const NOT_READ: &str = "QR codes: a PDF image whose dictionary, color space, predictor or JBIG2 \
                        globals are not read";

/// Whether [`search`] may read the object `src` called `name`: a file
/// [`crate::image::reads`] says [`crate::image::decode_any`] tries a reader on,
/// or `raster` says it is a PDF image (raw samples, or a CCITT or JBIG2
/// stream), or, with the PDF text reader, a PDF, whose pages are read for what
/// they draw (as [`crate::text::wants`] knows a document by its name and its
/// bytes). For a caller to ask before it holds the whole of the object.
pub fn wants(name: &str, src: &dyn ByteSource, raster: Option<&Raster>) -> bool {
    if raster.is_some() {
        return true;
    }
    let head = src.window(0, 64);
    drawable::picture(&head).is_some() || draws_pages(name, src)
}

/// Whether the object `src` called `name` is a PDF, a DWG or a DXF and this
/// build reads the codes its pages or layouts draw ([`READS_DRAWN_PAGES`]), or
/// an Office file and this build draws those of its format (features `docx`,
/// `xlsx`, `pptx`). Such a file is a container whose pictures are its members:
/// what it draws is read besides them.
pub fn draws_pages(name: &str, src: &dyn ByteSource) -> bool {
    drawn_pages(name, src).is_some()
}

/// How the pages of `src` are drawn, when this build searches them.
fn drawn_pages(name: &str, src: &dyn ByteSource) -> Option<Drawable> {
    let pages = drawable::pages(src)?;
    let searched = match pages {
        Drawable::Picture => false,
        // An encrypted package is not: the walk decrypts it and gives the
        // package as a member.
        #[cfg(feature = "_office-draw")]
        Drawable::Office(kind) => kind != crate::office_draw::Kind::Encrypted,
        #[cfg(feature = "text-pdf")]
        Drawable::Drawing | Drawable::Pdf => !crate::text::is_markdown(name, &src.window(0, 1024)),
        #[cfg(not(feature = "text-pdf"))]
        Drawable::Drawing | Drawable::Pdf => {
            let _ = name;
            false
        }
    };
    searched.then_some(pages)
}

/// The text of the PDF `data` (cut at `cap` bytes) and the codes in what its
/// pages draw, from one interpretation of each page; `unpack` bounds what its
/// streams decompress to. For [`crate::text::document`].
#[cfg(feature = "text-pdf")]
pub(crate) fn read_pdf(
    data: &[u8],
    cap: usize,
    settings: &Settings,
    unpack: Access<'_>,
) -> (exav_unpack::text::Extracted, Found) {
    draw::read_pdf(data, cap, settings, unpack)
}

/// The codes in what the layouts of a drawing draw. For
/// [`crate::text::document`].
#[cfg(feature = "text-pdf")]
pub(crate) fn read_drawing(
    model: Result<crate::cad::Drawing, crate::cad::Error>,
    settings: &Settings,
) -> Found {
    draw::read_drawing(model, settings)
}

/// Whether the file is a camera RAW file. Its previews are members of it
/// (exav-unpack's walk of a RAW file), and each is read as the picture it is.
#[cfg(feature = "raw")]
fn is_camera_file(data: &[u8]) -> bool {
    crate::image::raw::by_signature(data) || crate::image::raw::lists_previews(data)
}

/// The codes in the photograph of a camera RAW file, developed from its sensor
/// data: a preview may be too small, or show something else. `None` when this
/// is not sensor data the developer reads.
#[cfg(feature = "raw")]
fn find_developed(data: &[u8], max_alloc: u64, limits: &Limits) -> Option<Found> {
    let deadline = deadline(limits);
    match crate::image::raw::develop_until(data, max_alloc, deadline) {
        Ok((px, _)) => Some(find_pixels(px, max_alloc, limits, deadline)),
        Err(crate::image::Error::Unsupported) => None,
        Err(error) => Some(not_decoded(error, max_alloc, limits)),
    }
}

/// The reason a JBIG2 image is not decoded, when its regions, or the page
/// its stream declares (not the image dictionary's size), have more pixels
/// than `limits` allow. The decoder works per pixel of each region, wherever
/// it lies on the page, so the page's size does not bound it.
fn over_region_limit(raster: &Raster, data: &[u8], limits: &Limits) -> Option<String> {
    use exav_unpack::jbig2::{declared_page_pixels, declared_pixels};

    let Some(RasterCodec::Jbig2 { globals, .. }) = &raster.codec else {
        return None;
    };
    let globals = globals.as_deref();
    let pixels = declared_pixels(data, globals).max(declared_page_pixels(data, globals));
    let max = limits.max_pixels.filter(|&max| pixels > max)?;
    Some(format!(
        "QR codes: the page or regions of a JBIG2 image are over the {max}-pixel limit"
    ))
}

/// The codes in the image `data` called `name`, read under `settings`: a file
/// in a format [`crate::image`] decodes, or, when `raster` describes it (a PDF
/// image), its samples; or, with the PDF text reader, the codes the pages of a
/// PDF draw (`unpack` bounds what its streams decompress to). `None` when it
/// is not an image: [`wants`] says no, or the file
/// starts like one of a format whose signature is short (BMP, ICO, PNM, DDS,
/// QOI, a bare JPEG XL codestream), has no header of it and does not decode,
/// or no reader takes it (it starts like a Targa file, a cursor or a RAW file
/// and is not one). There is nothing to report. Else the payloads read and, when part of the
/// image was not read, why: a limit stopped the reading, or the image is too
/// large for the buffer limit ([`Found::cut`]), or it does not decode, or is a
/// PDF image that is not read ([`Found::unread`]).
pub fn search<'a>(
    name: &str,
    data: &[u8],
    raster: Option<&Raster>,
    settings: &Settings,
    unpack: impl Into<Access<'a>>,
) -> Option<Found> {
    search_object(name, data, raster, settings, unpack.into())
}

fn search_object(
    name: &str,
    data: &[u8],
    raster: Option<&Raster>,
    settings: &Settings,
    unpack: Access<'_>,
) -> Option<Found> {
    if !wants(name, &data, raster) {
        return None;
    }
    let pages = raster.is_none().then(|| drawn_pages(name, &data)).flatten();
    match pages {
        #[cfg(feature = "_office-draw")]
        Some(Drawable::Office(kind)) => return Some(office::read(data, kind, settings, unpack)),
        #[cfg(feature = "text-pdf")]
        Some(Drawable::Drawing) => {
            if let Some(model) = crate::text::drawing_model(name, data, unpack.limits) {
                return Some(draw::read_drawing(model, settings));
            }
        }
        // The text is not wanted: a text of no bytes stops its reading.
        #[cfg(feature = "text-pdf")]
        Some(Drawable::Pdf) => return Some(draw::read_pdf(data, 0, settings, unpack).1),
        _ => {
            let _ = unpack;
        }
    }
    #[cfg(feature = "raw")]
    if raster.is_none() && is_camera_file(data) {
        return find_developed(data, settings.max_alloc(), &settings.limits());
    }
    search_image(data, raster, settings.max_alloc(), &settings.limits())
}

/// [`search`] of an image: a file in a format [`crate::image`] decodes, or the
/// samples `raster` describes.
fn search_image(
    data: &[u8],
    raster: Option<&Raster>,
    max_alloc: u64,
    limits: &Limits,
) -> Option<Found> {
    let mut nothing = Found::default();
    let found = match raster {
        Some(raster) => {
            let deadline = deadline(limits);
            // Before the pixels are built or a codec runs over its stream.
            let pixels = u64::from(raster.width) * u64::from(raster.height);
            if let Some(cut) =
                over_pixel_limit(pixels, limits).or_else(|| over_region_limit(raster, data, limits))
            {
                nothing.cut = Some(cut);
                return Some(nothing);
            }
            crate::image::read_raster(raster, data, max_alloc, deadline).map(|(px, damaged)| {
                let mut found = find_pixels(px, max_alloc, limits, deadline);
                if damaged {
                    found.unread.get_or_insert_with(|| BROKEN_OFF.to_string());
                }
                found
            })
        }
        None => find(data, max_alloc, limits),
    };
    let error = match found {
        Ok(found) => return Some(found),
        Err(error) => error,
    };
    // Not an image that does not decode: a file that only starts like one.
    if raster.is_none()
        && crate::image::Format::detect(data).is_some_and(|format| !format.has_header(data))
    {
        return None;
    }
    // No reader took it: a file that starts like a Targa file, a cursor or a
    // RAW file and is not one.
    if raster.is_none() && error == crate::image::Error::Unsupported {
        return None;
    }
    if error == crate::image::Error::Unsupported {
        nothing.unread = Some(NOT_READ.to_string());
        return Some(nothing);
    }
    Some(not_decoded(error, max_alloc, limits))
}

/// What is said of an image that is recognised and gave no pixels.
fn not_decoded(error: crate::image::Error, max_alloc: u64, limits: &Limits) -> Found {
    let mut found = Found::default();
    match error {
        crate::image::Error::TooLarge => {
            found.cut = Some(format!(
                "QR codes: an image past the {max_alloc}-byte decode limit"
            ));
        }
        crate::image::Error::OutOfTime => {
            let ms = limits.max_time.map_or(0, |t| t.as_millis());
            found.cut = Some(format!("QR codes: an image took over {ms} ms to decode"));
        }
        _ => found.unread = Some(NOT_DECODED.to_string()),
    }
    found
}

/// One sample of `px` as 0 to 255.
fn sample(px: &crate::image::Pixels, i: usize) -> u32 {
    use crate::image::Samples;
    match &px.samples {
        Samples::U8(v) => v.get(i).copied().map_or(255, u32::from),
        Samples::U16(v) => v.get(i).map_or(255, |s| u32::from(*s >> 8)),
        Samples::F32(v) => v.get(i).map_or(255, |s| (s.clamp(0.0, 1.0) * 255.0) as u32),
    }
}

/// The grey level at `(x, y)` of the image `px` of `w` pixels per row, over
/// white.
fn grey_level(px: &crate::image::Pixels, w: usize, x: usize, y: usize) -> u8 {
    use crate::image::Channels;
    let n = px.channels.count();
    let at = (y * w + x) * n;
    let (level, alpha) = match px.channels {
        Channels::Luma => (sample(px, at), 255),
        Channels::LumaAlpha => (sample(px, at), sample(px, at + 1)),
        Channels::Rgb | Channels::Rgba => {
            let l =
                (sample(px, at) * 299 + sample(px, at + 1) * 587 + sample(px, at + 2) * 114) / 1000;
            let a = if px.channels == Channels::Rgba {
                sample(px, at + 3)
            } else {
                255
            };
            (l, a)
        }
    };
    ((level * alpha + 255 * (255 - alpha)) / 255).min(255) as u8
}

/// The codes in the image `data`, of any format [`crate::image`] decodes. The
/// decoder may hold `max_alloc` bytes of pixels, and the search at most
/// `max_alloc` bytes of its own (the grey levels, kept for the second reading,
/// the grey image, the copy for a candidate grid, the working buffers), else
/// [`Found::cut`] says so. The pixels are freed once their grey levels are
/// read: an image with no code is searched a second time, inverted, from
/// those. `Err` when it is not an image this build decodes or does not
/// decode, or is past `max_alloc`.
pub fn find(data: &[u8], max_alloc: u64, limits: &Limits) -> Result<Found, crate::image::Error> {
    if let Some(found) = find_in_frames(data, max_alloc, limits) {
        return found;
    }
    let deadline = deadline(limits);
    let px = crate::image::decode_any_strict(data, max_alloc, deadline)?;
    let mut found = find_pixels(px, max_alloc, limits, deadline);
    if let Some(why) = crate::image::frames::unread_past_first(data) {
        found.unread.get_or_insert_with(|| why.to_string());
    }
    Ok(found)
}

/// Why a frame past the first did not decode.
const FRAME_NOT_DECODED: &str = "QR codes: a frame of the image does not decode";

/// The codes of every frame of a file that holds several, each searched
/// under the limits of an image of its own, as far as `limits.max_frames`
/// goes. `None` for a file that holds one picture.
fn find_in_frames(
    data: &[u8],
    max_alloc: u64,
    limits: &Limits,
) -> Option<Result<Found, crate::image::Error>> {
    let mut found = Found::default();
    let mut lost = None;
    let mut seen = 0;
    let reached = crate::image::frames::each(data, max_alloc, limits.max_frames, &mut |frame| {
        seen += 1;
        match frame {
            Ok(px) => {
                // The payloads of a code that stays on the screen are said once.
                let f = find_pixels(px, max_alloc, limits, deadline(limits));
                for p in f.payloads {
                    if !found.payloads.contains(&p) {
                        found.payloads.push(p);
                    }
                }
                if found.cut.is_none() {
                    found.cut = f.cut;
                }
                true
            }
            Err(e) => {
                lost = Some(e);
                false
            }
        }
    })?;
    if let Some(e) = lost {
        // The first picture is the file's: it does not decode. A later one
        // is a part of it that was not read.
        if seen == 1 {
            return Some(Err(e));
        }
        found
            .unread
            .get_or_insert_with(|| FRAME_NOT_DECODED.to_string());
    }
    if seen == 0 {
        return Some(Err(crate::image::Error::Undecodable));
    }
    if reached.more {
        let max = limits.max_frames.unwrap_or(0);
        found
            .cut
            .get_or_insert_with(|| format!("QR codes: more than {max} frames in an image"));
    }
    Some(Ok(found))
}

/// The codes in the decoded pixels `px`, which are freed once their grey
/// levels are read.
fn find_pixels(
    px: crate::image::Pixels,
    max_alloc: u64,
    limits: &Limits,
    deadline: Option<Instant>,
) -> Found {
    let (w, h) = (px.width as usize, px.height as usize);
    find_in_grey_by(
        w,
        h,
        move |x, y| grey_level(&px, w, x, y),
        max_alloc,
        limits,
        deadline,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_image_over_the_pixel_limit_is_not_searched_and_says_so() {
        let limits = Limits {
            max_pixels: Some(99),
            ..Limits::default()
        };
        let f = find_in_grey(10, 10, |_, _| 255, 1 << 20, &limits);
        assert!(f.payloads.is_empty());
        assert!(f.cut.unwrap().contains("100 pixels"));
        let f = find_in_grey(10, 9, |_, _| 255, 1 << 20, &limits);
        assert_eq!(f, Found::default());
    }

    #[test]
    fn a_search_past_its_time_stops_and_says_so() {
        let limits = Limits {
            max_time: Some(Duration::ZERO),
            ..Limits::default()
        };
        let f = find_in_grey(256, 256, |_, _| 255, 1 << 20, &limits);
        assert!(f.cut.unwrap().contains("took over"));
    }

    #[test]
    fn a_search_over_its_memory_budget_is_refused_and_says_so() {
        // The grey image alone is 65536 bytes.
        let f = find_in_grey(256, 256, |_, _| 255, 65_535, &Limits::default());
        assert!(f.payloads.is_empty());
        assert!(f.cut.unwrap().contains("more than 65535 bytes of memory"));
        let f = find_in_grey(256, 256, |_, _| 255, 1 << 20, &Limits::default());
        assert_eq!(f, Found::default());
    }
}
