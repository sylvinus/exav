//! Pages, sheets and slides of a DOCX, XLSX or PPTX drawn into pixels by
//! exav-render-docx, -xlsx and -pptx. A feature a format (`docx`, `xlsx`,
//! `pptx`); `office-draw` is all three.
//!
//! [`pages`] draws pages at one scale: the whole file is read for them, for
//! [`first_page`] no more than that page needs. A page's size is known only once
//! it is drawn. Paper and slides are opaque.
//!
//! [`open`] makes such a file of the other Office formats.

mod tiff;

pub use crate::formats::office::open::{Kind, OpenError, Opened, Package, kind, kind_in, open};

use std::ops::ControlFlow;
use std::panic::{AssertUnwindSafe, catch_unwind};

use exav_render_ooxml::shim::guard;

use crate::draw::{DrawLimits, Drawn};
use crate::formats::image::{self, Format};

/// A face for Office files, by the family name a file asks for it with.
#[derive(Clone)]
pub struct OfficeFace {
    pub family: String,
    pub bold: bool,
    pub italic: bool,
    pub data: std::sync::Arc<[u8]>,
}

/// The scale at which a page has one pixel for each of its points. At 1 it has
/// 96 pixels an inch.
pub const POINT_SCALE: f64 = 0.75;

/// The most pixels of one picture, and the longest side, that the format crates
/// draws.
pub const MAX_PIXELS: u64 = 16_777_216;
pub const MAX_SIDE: u32 = 16_384;

/// Whether this build draws a file of this kind: the feature of the format it
/// is, or converts to, is on. An encrypted file's format is not known.
pub fn draws(kind: Kind) -> bool {
    match kind {
        Kind::Package(Package::Docx) | Kind::Docs(_) => cfg!(feature = "docx"),
        Kind::Package(Package::Xlsx) | Kind::Sheets(_) => cfg!(feature = "xlsx"),
        Kind::Package(Package::Pptx) | Kind::Slides(_) => cfg!(feature = "pptx"),
        Kind::Encrypted => true,
    }
}

/// Why nothing, or nothing more, was drawn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// There is no font to draw with.
    NoFont,
    /// What the format crate says of the file or the page.
    Office(String),
    /// A picture it drew could not be read back.
    Picture,
    /// The renderer failed, and the failure was contained.
    Failed,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoFont => f.write_str("there is no font to draw with"),
            Self::Office(why) => f.write_str(why),
            Self::Picture => f.write_str("the picture could not be read back"),
            Self::Failed => f.write_str("the renderer failed, and the failure was contained"),
        }
    }
}

impl std::error::Error for Error {}

/// What [`pages`] did besides the pictures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pass {
    /// Pages, sheets or slides of the file; when the pages of a document could
    /// not all be drawn, those that were.
    pub count: usize,
    /// Something is left out that is over no limit: a page that was not handed
    /// over, or content that is not drawn.
    pub left_out: bool,
    /// What is left out, of any of the pages drawn: the format crate does not say
    /// of which.
    pub missing: Vec<&'static str>,
    /// The characters drawn that no face covers. A caller can register one
    /// that does and draw again.
    pub missing_glyphs: Vec<char>,
}

/// Draws the pages of the file `data` whose number, from 0, is `wanted`, in their
/// order and at `scale` (see [`POINT_SCALE`]), and hands each over with its
/// number until `each` breaks. `each` runs on another thread. A sheet or slide that cannot be drawn
/// is not handed over; such a page of a document ends the drawing. An error
/// when none could be drawn.
pub fn pages(
    data: &[u8],
    package: Package,
    faces: &[OfficeFace],
    scale: f64,
    limits: &DrawLimits,
    wanted: &(dyn Fn(usize) -> bool + Sync),
    each: &mut (dyn FnMut(usize, Drawn) -> ControlFlow<()> + Send),
) -> Result<Pass, Error> {
    draw(data, package, faces, scale, limits, Some(wanted), each)
}

/// The first page, sheet or slide alone. A long document is read no further
/// than it needs, where its layout allows it, so [`Pass::count`] says nothing.
pub fn first_page(
    data: &[u8],
    package: Package,
    faces: &[OfficeFace],
    scale: f64,
    limits: &DrawLimits,
) -> Result<(Drawn, Pass), Error> {
    let mut first = None;
    let pass = draw(
        data,
        package,
        faces,
        scale,
        limits,
        None,
        &mut |number, drawn| {
            if number == 0 {
                first = Some(drawn);
            }
            ControlFlow::Break(())
        },
    )?;
    Ok((first.ok_or(Error::Failed)?, pass))
}

/// Without `wanted`, the first page alone.
fn draw(
    data: &[u8],
    package: Package,
    faces: &[OfficeFace],
    scale: f64,
    limits: &DrawLimits,
    wanted: Option<&(dyn Fn(usize) -> bool + Sync)>,
    each: &mut (dyn FnMut(usize, Drawn) -> ControlFlow<()> + Send),
) -> Result<Pass, Error> {
    let fallback = |bold: bool, italic: bool| {
        let of = |named: bool| {
            faces
                .iter()
                .find(|f| (f.bold, f.italic) == (bold, italic) && (!named || f.family == "Carlito"))
        };
        of(true)
            .or_else(|| of(false))
            .or(faces.first())
            .map(|f| f.data.to_vec())
            .ok_or(Error::NoFont)
    };
    static READY: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    if READY.get().is_none() {
        exav_render_ooxml::set_fallback(exav_render_ooxml::Fallback {
            regular: fallback(false, false)?,
            italic: fallback(false, true)?,
            bold: fallback(true, false)?,
            bold_italic: fallback(true, true)?,
            sheet: fallback(false, false)?,
        })
        .map_err(|e| Error::Office(e.to_string()))?;
        exav_render_ooxml::shim::image::set_decoder(tiff::open);
        let _ = READY.set(());
    }
    let faces: Vec<exav_render_ooxml::Face<'_>> = faces
        .iter()
        .map(|f| exav_render_ooxml::Face {
            family: &f.family,
            bold: f.bold,
            italic: f.italic,
            data: &f.data,
        })
        .collect();
    let mut unread = false;
    let mut give = |number: usize, png: Vec<u8>| match read_back(&png) {
        Some(drawn) => each(number, drawn),
        None => {
            unread = true;
            ControlFlow::Break(())
        }
    };
    let scale = scale as f32;
    #[cfg(feature = "docx")]
    let first_only = wanted.is_none();
    let wanted = wanted.unwrap_or(&|page| page == 0);
    let run = || {
        guard::file(guard_limits(limits), || match package {
            #[cfg(feature = "docx")]
            Package::Docx if first_only => exav_render_docx::docx_first_page(data, &faces, scale)
                .map(|png| {
                    let _ = give(0, png);
                    1
                }),
            #[cfg(feature = "docx")]
            Package::Docx => exav_render_docx::docx_pages(data, &faces, scale, wanted, &mut give),
            #[cfg(feature = "xlsx")]
            Package::Xlsx => exav_render_xlsx::xlsx_sheets(data, &faces, scale, wanted, &mut give),
            #[cfg(feature = "pptx")]
            Package::Pptx => exav_render_pptx::pptx_slides(data, &faces, scale, wanted, &mut give),
            #[cfg(not(all(feature = "docx", feature = "xlsx", feature = "pptx")))]
            _ => Err(exav_render_ooxml::Error::Office(
                "this build does not draw files of this format".to_string(),
            )),
        })
    };
    // What an earlier call left on this thread is not of this file.
    guard::take_missing_glyphs();
    let (count, report) = catch_unwind(AssertUnwindSafe(run)).map_err(|_| Error::Failed)?;
    let missing_glyphs: Vec<char> = guard::take_missing_glyphs().into_iter().collect();
    if unread {
        return Err(Error::Picture);
    }
    let count = count.map_err(|e| match e {
        exav_render_ooxml::Error::NoFallback => Error::NoFont,
        exav_render_ooxml::Error::Office(why) => Error::Office(why),
    })?;
    let mut missing: Vec<&'static str> = report.reasons().map(said).collect();
    if !missing_glyphs.is_empty() {
        missing.push("some characters are in no font");
    }
    missing.sort_unstable();
    missing.dedup();
    Ok(Pass {
        count,
        left_out: report.reasons().any(|r| r == guard::Reason::LeftOut),
        missing,
        missing_glyphs,
    })
}

/// The caller's limits where the format crates have one for the same thing, its own
/// defaults for the rest. Without a time limit there is none on the work.
fn guard_limits(limits: &DrawLimits) -> guard::Limits {
    let mut to = guard::Limits::default();
    if limits.max_page_time.is_none() {
        to.file_work = None;
        to.page_work = None;
    }
    to.page_memory = limits.max_scene_bytes;
    to.file_memory = limits
        .max_scene_bytes
        .map(|bytes| bytes.max(to.file_memory.unwrap_or(0)));
    to.svg_image_pixels = limits
        .max_picture_pixels
        .map(|pixels| pixels.min(to.svg_image_pixels.unwrap_or(u64::MAX)));
    to
}

fn said(reason: guard::Reason) -> &'static str {
    use guard::Reason;
    match reason {
        Reason::Work => "the limit on the work was reached: the rest is left out",
        Reason::Memory => "the memory limit was reached: the rest is left out",
        Reason::PartElements | Reason::FileElements => {
            "the file has more elements than are read: the rest is left out"
        }
        Reason::LeftOut => "part of the content is not drawn",
        _ => "markup or a shape over a limit is left out",
    }
}

/// The pixels of a picture a format crate made, within [`MAX_PIXELS`].
fn read_back(png: &[u8]) -> Option<Drawn> {
    let pixels = image::decode(png, Format::Png, MAX_PIXELS * 8).ok()?;
    Some(Drawn {
        width: u16::try_from(pixels.width).ok()?,
        height: u16::try_from(pixels.height).ok()?,
        pixels: pixels.to_rgba8(),
        gaps: Vec::new(),
    })
}
