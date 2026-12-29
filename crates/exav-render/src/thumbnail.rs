//! A small PNG of a file: the picture, the first page of a PDF, or the model
//! space of a DWG or DXF drawing.
//!
//! The format is told by the content. The picture keeps its proportions and
//! fits inside the box asked for, never cropped and with nothing added around
//! it. Pages and drawings are drawn at the final size on white; a raster image
//! is never enlarged and keeps its alpha. Embedded previews are not used,
//! camera RAW files excepted ([`crate::image::raw`]).
//!
//! The samples are sRGB and the PNG holds the pixels only. Raster images are
//! scaled by the average of the area each pixel covers, taken in linear light
//! (an average of coded values darkens fine detail) with the colours weighted
//! by their alpha.

mod office;

use std::io::{self, Cursor};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use image::ImageDecoder;

use crate::cad::draw as cad_draw;
use crate::draw::{DrawLimits, Gap, PageView, Scene, draw_bands};
use crate::dwg::{Document as Drawings, Kind, SCENE_BUDGET};
use crate::formats::image::{self as images, Channels, Format, Pixels, Samples, raw};
use crate::pdf::{self, FontSource, OpenError, Use};

/// The box a thumbnail fits in, in pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Size {
    pub width: u32,
    pub height: u32,
}

/// A size that is not `N` or `WxH` with sides of 1 or more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SizeError;

impl std::fmt::Display for SizeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a size is N or WxH, in pixels, 1 or more")
    }
}

impl std::error::Error for SizeError {}

/// `N` (a square box) or `WxH`, decimal digits and a lower-case `x` only.
impl FromStr for Size {
    type Err = SizeError;

    fn from_str(text: &str) -> Result<Self, SizeError> {
        fn side(digits: &str) -> Result<u32, SizeError> {
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(SizeError);
            }
            digits.parse().ok().filter(|&n| n > 0).ok_or(SizeError)
        }
        let (width, height) = text.split_once('x').unwrap_or((text, text));
        Ok(Size {
            width: side(width)?,
            height: side(height)?,
        })
    }
}

/// What making one thumbnail may take. `None` is no limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Reading, drawing, scaling and encoding together. Looked at between
    /// steps, and inside the JPEG 2000 and JBIG2 decoders, the page and drawing
    /// renderers, the scaling and the PNG writer; the other readers run to
    /// their end first.
    pub time: Option<Duration>,
    /// The longest side of the box: a larger box is reduced, with its
    /// proportions.
    pub max_edge: Option<u32>,
    /// The pixels of a picture decoded for drawing, those inside a page
    /// included, and of the thumbnail.
    pub max_pixels: Option<u64>,
    /// The bytes one decoded picture, stream or font file may take, and the
    /// conversion of an office document.
    pub max_bytes: Option<u64>,
    /// The bytes a page's scene holds; what is past it is a gap.
    pub max_scene_bytes: Option<u64>,
    /// The size of the file.
    pub max_input_bytes: Option<u64>,
    /// The entities read from a drawing; the rest are a gap.
    pub max_entities: Option<u64>,
    /// The strokes and fill vertices of a drawing; what is left out is a gap.
    pub max_primitives: Option<u64>,
    /// The bytes the compressed sections of a DWG may expand to.
    pub max_decompressed_bytes: Option<u64>,
    /// The font files read from the caller's folders ([`Fonts::load`]).
    pub max_font_files: Option<u64>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            time: Some(Duration::from_secs(10)),
            max_edge: Some(512),
            max_pixels: Some(50_000_000),
            max_bytes: Some(256 << 20),
            max_scene_bytes: Some(256 << 20),
            max_input_bytes: Some(1 << 30),
            max_entities: Some(1_000_000),
            max_primitives: Some(SCENE_BUDGET as u64),
            max_decompressed_bytes: Some(256 << 20),
            max_font_files: Some(1000),
        }
    }
}

/// The fonts for what a file does not hold its own of.
pub struct Fonts {
    /// For PDF pages: without a source, what the standard fonts of the PDF
    /// reader lack is drawn as a box.
    pub pdf: Option<Arc<dyn FontSource>>,
    /// For a drawing's text: without any, the stroke font draws it.
    pub drawing: cad_draw::Fonts,
    /// For Office files: without any, they are not drawn.
    #[cfg(feature = "office-draw")]
    pub office: Vec<crate::fonts::OfficeFace>,
}

impl Fonts {
    /// The built-in fonts (feature `builtin-fonts`) and those of the folders
    /// `dirs` ([`crate::fonts`]), within [`Limits::max_font_files`] and
    /// [`Limits::max_bytes`] a file.
    pub fn load(dirs: &[PathBuf], limits: &Limits) -> io::Result<Self> {
        let max = limits.max_bytes.unwrap_or(u64::MAX);
        let pdf = if cfg!(feature = "builtin-fonts") || !dirs.is_empty() {
            let set = crate::fonts::pdf(dirs, limits.max_font_files, max)?;
            Some(Arc::new(set) as Arc<dyn FontSource>)
        } else {
            None
        };
        Ok(Self {
            pdf,
            drawing: crate::fonts::drawing(dirs, limits.max_font_files, max)?,
            #[cfg(feature = "office-draw")]
            office: crate::fonts::office(dirs, limits.max_font_files, max)?,
        })
    }
}

impl Default for Fonts {
    fn default() -> Self {
        Self {
            pdf: None,
            drawing: cad_draw::Fonts::new(256 << 20),
            #[cfg(feature = "office-draw")]
            office: Vec::new(),
        }
    }
}

/// A PNG, and what it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Thumbnail {
    pub png: Vec<u8>,
    pub width: u32,
    pub height: u32,
    /// Something of the page or drawing is missing or approximated.
    pub gaps: bool,
}

/// Why there is no thumbnail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// Nothing here draws this kind of file.
    Unsupported,
    /// The content needs a password, and none given opens it (or it is
    /// encrypted in a way that is not read).
    Password,
    /// [`Limits::time`] ran out.
    Timeout,
    /// Over another limit.
    TooLarge,
    /// The file is damaged, or the reader failed.
    Failed,
}

impl Reason {
    pub fn name(self) -> &'static str {
        match self {
            Reason::Unsupported => "unsupported",
            Reason::Password => "password",
            Reason::Timeout => "timeout",
            Reason::TooLarge => "too-large",
            Reason::Failed => "failed",
        }
    }
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl std::error::Error for Reason {}

#[derive(Clone, Copy)]
struct Deadline(Option<Instant>);

impl Deadline {
    fn passed(self) -> bool {
        self.0.is_some_and(|end| Instant::now() >= end)
    }

    fn check(self) -> Result<(), Reason> {
        if self.passed() {
            Err(Reason::Timeout)
        } else {
            Ok(())
        }
    }

    fn remaining(self) -> Option<Duration> {
        self.0
            .map(|end| end.saturating_duration_since(Instant::now()))
    }
}

/// Straight RGBA pixels.
struct Canvas {
    width: u32,
    height: u32,
    rgba: Vec<u8>,
    gaps: bool,
}

/// The thumbnail of `data` that fits in `size`. An encrypted PDF is opened with
/// the empty password, then with each of `passwords` until the time runs out.
pub fn render(
    data: &[u8],
    size: Size,
    limits: &Limits,
    fonts: &mut Fonts,
    passwords: &[String],
) -> Result<Thumbnail, Reason> {
    if limits
        .max_input_bytes
        .is_some_and(|max| data.len() as u64 > max)
    {
        return Err(Reason::TooLarge);
    }
    let deadline = Deadline(limits.time.and_then(|t| Instant::now().checked_add(t)));
    let size = reduced(size, limits.max_edge);
    catch_unwind(AssertUnwindSafe(|| {
        deadline.check()?;
        let canvas = canvas(data, size, limits, fonts, passwords, deadline)?;
        deadline.check()?;
        Ok(Thumbnail {
            png: encode(&canvas, deadline)?,
            width: canvas.width,
            height: canvas.height,
            gaps: canvas.gaps,
        })
    }))
    .unwrap_or(Err(Reason::Failed))
}

fn canvas(
    data: &[u8],
    size: Size,
    limits: &Limits,
    fonts: &mut Fonts,
    passwords: &[String],
    deadline: Deadline,
) -> Result<Canvas, Reason> {
    if Format::detect(data).is_some() || raw::by_signature(data) {
        return picture(data, size, limits, deadline);
    }
    if Kind::detect(data).is_some() {
        return drawing(data, size, limits, fonts, deadline);
    }
    if let Some(kind) = office::kind(data) {
        return office::draw_office(data, kind, size, limits, fonts, passwords, deadline);
    }
    // Another ZIP or compound file: what it holds is not looked for in it.
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"\xD0\xCF\x11\xE0") {
        return Err(Reason::Unsupported);
    }
    if data[..data.len().min(1024)]
        .windows(5)
        .any(|w| w == b"%PDF-")
    {
        return page(data, size, limits, fonts, passwords, deadline);
    }
    // What has no signature of its own, or one the lines above do not know.
    if images::reads(data) {
        return picture(data, size, limits, deadline);
    }
    Err(Reason::Unsupported)
}

/// `size` with no side over `max`.
fn reduced(size: Size, max: Option<u32>) -> Size {
    let longest = size.width.max(size.height);
    match max {
        Some(max) if longest > max => {
            let side = |s: u32| (u64::from(s) * u64::from(max) / u64::from(longest)).max(1) as u32;
            Size {
                width: side(size.width),
                height: side(size.height),
            }
        }
        _ => size,
    }
}

/// The sides of something of `width` by `height` scaled to fit in `size`.
fn fit(width: f64, height: f64, size: Size) -> Result<(u32, u32), Reason> {
    if !(width > 0.0 && height > 0.0 && width.is_finite() && height.is_finite()) {
        return Err(Reason::Failed);
    }
    let scale = (f64::from(size.width) / width).min(f64::from(size.height) / height);
    let side = |s: f64, max: u32| ((s * scale).round() as u32).clamp(1, max.max(1));
    Ok((side(width, size.width), side(height, size.height)))
}

fn within_pixels(width: u32, height: u32, limits: &Limits) -> Result<(), Reason> {
    let pixels = u64::from(width) * u64::from(height);
    if limits.max_pixels.is_some_and(|max| pixels > max) {
        Err(Reason::TooLarge)
    } else {
        Ok(())
    }
}

fn picture(data: &[u8], size: Size, limits: &Limits, deadline: Deadline) -> Result<Canvas, Reason> {
    // Eight bytes a pixel is the widest form a decoder of integers gives.
    let budget = limits
        .max_pixels
        .map_or(u64::MAX, |p| p.saturating_mul(8))
        .min(limits.max_bytes.unwrap_or(u64::MAX));
    let pixels = images::decode_shown(data, budget, deadline.0).map_err(|e| match e {
        images::Error::Unsupported | images::Error::NoPreview => Reason::Unsupported,
        images::Error::TooLarge => Reason::TooLarge,
        images::Error::OutOfTime => Reason::Timeout,
        images::Error::Undecodable | images::Error::Panicked => Reason::Failed,
    })?;
    deadline.check()?;
    within_pixels(pixels.width, pixels.height, limits)?;

    let orientation = exif_orientation(data);
    let swapped = orientation >= 5;
    let (w, h) = (pixels.width, pixels.height);
    let (shown_w, shown_h) = if swapped { (h, w) } else { (w, h) };
    let (out_w, out_h) = if shown_w <= size.width && shown_h <= size.height {
        (shown_w, shown_h)
    } else {
        fit(f64::from(shown_w), f64::from(shown_h), size)?
    };
    let (out_w, out_h) = if swapped {
        (out_h, out_w)
    } else {
        (out_w, out_h)
    };
    let scaled = scale(&pixels, out_w, out_h, deadline)?;
    drop(pixels);
    let turned = raw::orient(scaled, orientation);
    let Samples::U8(rgba) = turned.samples else {
        return Err(Reason::Failed);
    };
    Ok(Canvas {
        width: turned.width,
        height: turned.height,
        rgba,
        gaps: false,
    })
}

/// The Exif orientation of a JPEG, PNG or WebP, 1 to 8. TIFF and camera RAW
/// pictures come out of their decoders turned already.
fn exif_orientation(data: &[u8]) -> u8 {
    let tiff = match Format::detect(data) {
        _ if raw::by_signature(data) => None,
        Some(Format::Jpeg) => exav_unpack::JpegSegments::new(&data, 2)
            .filter(|s| s.marker == 0xE1)
            .find_map(|s| data.get(s.body..s.end())?.strip_prefix(b"Exif\0\0"))
            .map(<[u8]>::to_vec),
        Some(Format::Png) => container_exif(data, image::ImageFormat::Png),
        #[cfg(feature = "webp")]
        Some(Format::Webp) => container_exif(data, image::ImageFormat::WebP),
        _ => None,
    };
    tiff.and_then(|tiff| {
        let bytes = tiff.as_slice();
        let header = exav_unpack::raw::tiff_header(&bytes, 0)?;
        let dir = exav_unpack::raw::Dir::open(&bytes, 0, header.le, header.first_ifd, bytes.len())?;
        u8::try_from(dir.get(0x112)?.u(0)?).ok()
    })
    .filter(|o| (1..=8).contains(o))
    .unwrap_or(1)
}

fn container_exif(data: &[u8], format: image::ImageFormat) -> Option<Vec<u8>> {
    image::ImageReader::with_format(Cursor::new(data), format)
        .into_decoder()
        .ok()?
        .exif_metadata()
        .ok()?
}

fn to_linear(v: f64) -> f64 {
    if v <= 0.04045 {
        v / 12.92
    } else {
        ((v + 0.055) / 1.055).powf(2.4)
    }
}

fn to_srgb(v: f64) -> f64 {
    if v <= 0.003_130_8 {
        v * 12.92
    } else {
        1.055 * v.powf(1.0 / 2.4) - 0.055
    }
}

/// A source row as linear-light RGBA, colours multiplied by alpha.
fn linear_row(pixels: &Pixels, y: usize, table: &[f64], out: &mut Vec<[f64; 4]>) {
    let n = pixels.channels.count();
    let width = pixels.width as usize;
    let row = y * width * n..(y + 1) * width * n;
    let grey = matches!(pixels.channels, Channels::Luma | Channels::LumaAlpha);
    let alpha = matches!(pixels.channels, Channels::LumaAlpha | Channels::Rgba);
    out.clear();
    let mut push = |colour: &dyn Fn(usize) -> f64, opacity: f64| {
        let [r, g, b] = if grey {
            [colour(0); 3]
        } else {
            [colour(0), colour(1), colour(2)]
        };
        out.push([r * opacity, g * opacity, b * opacity, opacity]);
    };
    match &pixels.samples {
        Samples::U8(v) => {
            for p in v.get(row).unwrap_or_default().chunks_exact(n) {
                let a = if alpha {
                    f64::from(p[n - 1]) / 255.0
                } else {
                    1.0
                };
                push(&|c| table[usize::from(p[c])], a);
            }
        }
        Samples::U16(v) => {
            for p in v.get(row).unwrap_or_default().chunks_exact(n) {
                let a = if alpha {
                    f64::from(p[n - 1]) / 65535.0
                } else {
                    1.0
                };
                push(&|c| table[usize::from(p[c])], a);
            }
        }
        // Floating-point samples (Radiance HDR) are linear already.
        Samples::F32(v) => {
            for p in v.get(row).unwrap_or_default().chunks_exact(n) {
                // A NaN fails the test and becomes 0.
                let clamped = |s: f32| if s > 0.0 { f64::from(s.min(1.0)) } else { 0.0 };
                let a = if alpha { clamped(p[n - 1]) } else { 1.0 };
                push(&|c| clamped(p[c]), a);
            }
        }
    }
    out.resize(width, [0.0; 4]);
}

/// The pixels a destination pixel covers along one axis, each with the part of
/// it that is covered.
fn cover(at: u32, from: u32, to: u32) -> impl Iterator<Item = (usize, f64)> {
    let step = f64::from(from) / f64::from(to);
    let (a, b) = (f64::from(at) * step, f64::from(at + 1) * step);
    let last = (b.ceil() as usize).min(from as usize);
    (a as usize..last).map(move |i| (i, b.min(i as f64 + 1.0) - a.max(i as f64)))
}

/// `pixels` at `width` by `height`, neither larger than it is, as 8-bit sRGB
/// RGBA.
fn scale(pixels: &Pixels, width: u32, height: u32, deadline: Deadline) -> Result<Pixels, Reason> {
    let table: Vec<f64> = match pixels.samples {
        Samples::U8(_) => (0..=255u8)
            .map(|v| to_linear(f64::from(v) / 255.0))
            .collect(),
        Samples::U16(_) => (0..=u16::MAX)
            .map(|v| to_linear(f64::from(v) / 65535.0))
            .collect(),
        Samples::F32(_) => Vec::new(),
    };
    let (sw, sh) = (pixels.width, pixels.height);
    let area = f64::from(sw) / f64::from(width) * (f64::from(sh) / f64::from(height));
    let mut source = Vec::new();
    let mut narrowed = vec![[0.0f64; 4]; width as usize];
    let mut held = None;
    let mut total = vec![[0.0f64; 4]; width as usize];
    let mut out = Vec::with_capacity(width as usize * height as usize * 4);
    for y in 0..height {
        total.fill([0.0; 4]);
        for (row, weight) in cover(y, sh, height) {
            deadline.check()?;
            if held != Some(row) {
                linear_row(pixels, row, &table, &mut source);
                for (x, sum) in (0..width).zip(&mut narrowed) {
                    *sum = [0.0; 4];
                    for (i, part) in cover(x, sw, width) {
                        for c in 0..4 {
                            sum[c] += source[i][c] * part;
                        }
                    }
                }
                held = Some(row);
            }
            for (sum, p) in total.iter_mut().zip(&narrowed) {
                for c in 0..4 {
                    sum[c] += p[c] * weight;
                }
            }
        }
        for sum in &total {
            let alpha = sum[3] / area;
            for &c in &sum[..3] {
                let straight = if sum[3] > 0.0 { c / sum[3] } else { 0.0 };
                out.push((to_srgb(straight.min(1.0)) * 255.0).round() as u8);
            }
            out.push((alpha.min(1.0) * 255.0).round() as u8);
        }
    }
    Ok(Pixels {
        width,
        height,
        channels: Channels::Rgba,
        samples: Samples::U8(out),
    })
}

fn draw_limits(limits: &Limits, deadline: Deadline) -> DrawLimits {
    DrawLimits {
        max_output_pixels: limits.max_pixels,
        max_picture_pixels: limits.max_pixels,
        max_buffer_bytes: limits.max_bytes,
        max_scene_bytes: limits.max_scene_bytes,
        max_page_time: deadline.remaining(),
        max_extracted_bytes: limits.max_input_bytes,
        ..DrawLimits::default()
    }
}

fn gap_reason(gap: Gap) -> Reason {
    match gap {
        Gap::Time => Reason::Timeout,
        Gap::SceneSize | Gap::PictureSize | Gap::OutputSize => Reason::TooLarge,
        _ => Reason::Failed,
    }
}

/// A scene drawn whole, on white.
fn draw_scene(
    scene: &Scene<'_>,
    scale: f64,
    (width, height): (u32, u32),
    limits: &DrawLimits,
    deadline: Deadline,
) -> Result<Canvas, Reason> {
    let view = PageView {
        scale,
        origin: [0.0, 0.0],
        width,
        height,
        background: [255; 4],
        hidden_layers: None,
    };
    let mut rgba = Vec::new();
    let gaps = draw_bands(scene, &view, limits, &|| deadline.passed(), &mut |rows| {
        rgba.extend_from_slice(rows);
        true
    })
    .map_err(gap_reason)?;
    // A picture cut short by the time limit is not one to show.
    deadline.check()?;
    if gaps.contains(&Gap::Time) {
        return Err(Reason::Timeout);
    }
    if rgba.len() as u64 != u64::from(width) * u64::from(height) * 4 {
        return Err(Reason::Failed);
    }
    Ok(Canvas {
        width,
        height,
        rgba,
        gaps: !gaps.is_empty(),
    })
}

/// Page 1 of a PDF.
fn page(
    data: &[u8],
    size: Size,
    limits: &Limits,
    fonts: &Fonts,
    passwords: &[String],
    deadline: Deadline,
) -> Result<Canvas, Reason> {
    let drawing = draw_limits(limits, deadline);
    // A file encrypted with the empty password opens as any reader opens it.
    let mut candidates = std::iter::once("").chain(passwords.iter().map(String::as_str));
    let pdf = loop {
        let password = candidates.next().ok_or(Reason::Password)?;
        match pdf::load(data.to_vec(), Some(password), &drawing) {
            Ok(pdf) => break pdf,
            Err(OpenError::Password) => deadline.check()?,
            Err(OpenError::Unsupported) => return Err(Reason::Password),
            Err(OpenError::Damaged) => return Err(Reason::Failed),
            Err(OpenError::Limit) => return Err(Reason::TooLarge),
        }
    };
    deadline.check()?;
    let document = pdf::Document::new(&pdf, draw_limits(limits, deadline));
    if let Some(source) = &fonts.pdf {
        document.set_font_source(Some(source.clone()));
    }
    let [w, h] = document.page_size(0).ok_or(Reason::Failed)?;
    let (width, height) = fit(f64::from(w), f64::from(h), size)?;
    within_pixels(width, height, limits)?;
    let scene = document.scene(0, Use::Screen).map_err(gap_reason)?;
    deadline.check()?;
    let scale = (f64::from(size.width) / f64::from(w)).min(f64::from(size.height) / f64::from(h));
    let mut canvas = draw_scene(
        &scene,
        scale,
        (width, height),
        &draw_limits(limits, deadline),
        deadline,
    )?;
    canvas.gaps |= !scene.missing.is_empty();
    Ok(canvas)
}

/// The model space of a DWG or DXF.
fn drawing(
    data: &[u8],
    size: Size,
    limits: &Limits,
    fonts: &mut Fonts,
    deadline: Deadline,
) -> Result<Canvas, Reason> {
    let mut reader = crate::cad::limits_within(limits.max_bytes.unwrap_or(u64::MAX));
    reader.max_entities = limits
        .max_entities
        .map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));
    reader.max_decompressed_bytes = limits.max_decompressed_bytes.unwrap_or(u64::MAX);
    let document = Drawings::parse_with(data, &reader).map_err(|_| Reason::Failed)?;
    deadline.check()?;
    let budget = limits
        .max_primitives
        .map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));
    let ground = [255; 3];
    let model = document.tessellate_within(None, Some(ground), budget);
    deadline.check()?;
    let [x, y, w, h] = cad_draw::whole(&model);
    let (width, height) = fit(w, h, size)?;
    within_pixels(width, height, limits)?;
    let picture = cad_draw::Picture {
        width,
        height,
        center: [x + w / 2.0, y + h / 2.0],
        // Whole pixels are a hair off the drawing's shape, and the picture has
        // one scale: what is shown is widened by that hair.
        units: (w / f64::from(width)).max(h / f64::from(height)),
        ground,
        opaque: true,
        lineweight: cad_draw::Lineweight::Screen,
        layers: Vec::new(),
    };
    let drawing_limits = draw_limits(limits, deadline);
    let (scene, _) = cad_draw::scene(&model, &picture, &mut fonts.drawing, &drawing_limits);
    deadline.check()?;
    let mut canvas = draw_scene(&scene, 1.0, (width, height), &drawing_limits, deadline)?;
    canvas.gaps |= !cad_draw::left_out(&model).is_empty();
    Ok(canvas)
}

/// The canvas as a PNG, without the alpha channel when every pixel is opaque.
fn encode(canvas: &Canvas, deadline: Deadline) -> Result<Vec<u8>, Reason> {
    let opaque = canvas.rgba.as_chunks::<4>().0.iter().all(|p| p[3] == 255);
    let mut file = Vec::new();
    let mut encoder = png::Encoder::new(&mut file, canvas.width, canvas.height);
    encoder.set_color(if opaque {
        png::ColorType::Rgb
    } else {
        png::ColorType::Rgba
    });
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().map_err(|_| Reason::Failed)?;
    let mut stream = writer.stream_writer().map_err(|_| Reason::Failed)?;
    let mut rgb = Vec::new();
    for row in canvas.rgba.chunks(canvas.width as usize * 4) {
        deadline.check()?;
        let row = if opaque {
            rgb.clear();
            for p in row.as_chunks::<4>().0 {
                rgb.extend_from_slice(&p[..3]);
            }
            &rgb[..]
        } else {
            row
        };
        std::io::Write::write_all(&mut stream, row).map_err(|_| Reason::Failed)?;
    }
    stream.finish().map_err(|_| Reason::Failed)?;
    writer.finish().map_err(|_| Reason::Failed)?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passed() -> Deadline {
        Deadline(Some(Instant::now()))
    }

    #[test]
    fn scaling_stops_at_the_deadline() {
        let pixels = Pixels {
            width: 2,
            height: 2,
            channels: Channels::Luma,
            samples: Samples::U8(vec![0; 4]),
        };
        assert_eq!(scale(&pixels, 1, 1, passed()), Err(Reason::Timeout));
    }

    #[test]
    fn encoding_stops_at_the_deadline() {
        let canvas = Canvas {
            width: 1,
            height: 1,
            rgba: vec![0; 4],
            gaps: false,
        };
        assert_eq!(encode(&canvas, passed()), Err(Reason::Timeout));
    }
}
