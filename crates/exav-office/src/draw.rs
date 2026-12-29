//! The entry points for presentations and workbooks: the file's bytes and fonts
//! in, PNG pictures out, one slide or sheet at a time.

use std::ops::ControlFlow;

use exav_office_base::shim::guard;
use exav_office_base::{Error, Face, drawing, failed};

/// Draws the slides of a PPTX file. `each` takes a slide's number and picture
/// and stops the export with `Break`. Returns the number of slides.
///
/// A slide that cannot be drawn is not given to `each`, as [`pictures`] says.
#[cfg(feature = "pptx")]
pub fn pptx_slides(
    bytes: &[u8],
    faces: &[Face<'_>],
    scale: f32,
    wanted: &(dyn Fn(usize) -> bool + Sync),
    each: impl FnMut(usize, Vec<u8>) -> ControlFlow<()> + Send,
) -> Result<usize, Error> {
    drawing(move || {
        exav_office_base::ooxml_opc::progress::set_hook(Some(guard::progress::<128>));
        let limits = pptx_limits();
        // Opening leaves half of the budget to the slides.
        let (deck, _) = guard::prepare(|| {
            let mut deck =
                crate::pptx::Presentation::open_with_limits(bytes, &limits).map_err(failed)?;
            // The first family registered is the one a missing family gets.
            for (bold, italic, bytes) in exav_office_base::base_latin::faces() {
                deck.register_font(exav_office_base::base_latin::FAMILY, bold, italic, bytes)
                    .map_err(failed)?;
            }
            for face in faces {
                deck.register_font(face.family, face.bold, face.italic, face.data)
                    .map_err(failed)?;
            }
            for face in distinct(faces) {
                deck.register_fallback_font(face.family, face.bold, face.italic, face.data)
                    .map_err(failed)?;
            }
            let slides = deck.snapshot().map_err(failed)?.slides.len();
            Ok::<_, Error>((deck, slides))
        });
        let (deck, slides) = deck?;
        let options = crate::pptx::RenderOptions {
            scale,
            ..Default::default()
        };
        pictures(slides, wanted, each, |slide| {
            deck.render_png(crate::pptx::PngTarget { slide }, &options)
                .map(|picture| picture.bytes)
                .map_err(failed)
        })
    })
}

/// The bounds a presentation is parsed under.
#[cfg(feature = "pptx")]
pub(crate) fn pptx_limits() -> crate::pptx_parse::ParseLimits {
    crate::pptx_parse::ParseLimits {
        max_xml_bytes: 64 << 20,
        max_xml_text_bytes: 64 << 20,
        max_xml_events: 1_000_000,
        max_xml_depth: 128,
        max_attributes_per_element: 256,
        max_attribute_bytes: 1 << 20,
        max_relationships: 50_000,
        max_shapes: 100_000,
        ..Default::default()
    }
}

/// Draws the used range of each sheet of an XLSX file, as [`pptx_slides`] does
/// slides.
#[cfg(feature = "xlsx")]
pub fn xlsx_sheets(
    bytes: &[u8],
    faces: &[Face<'_>],
    scale: f32,
    wanted: &(dyn Fn(usize) -> bool + Sync),
    each: impl FnMut(usize, Vec<u8>) -> ControlFlow<()> + Send,
) -> Result<usize, Error> {
    drawing(move || {
        exav_office_base::ooxml_opc::progress::set_hook(Some(guard::progress::<128>));
        crate::xlsx_model::progress::set_hook(Some(guard::progress::<4096>));
        let (book, _) = guard::prepare(|| crate::xlsx::Workbook::open_for_drawing(bytes));
        let book = book.map_err(failed)?;
        let faces: Vec<_> = faces
            .iter()
            .map(|face| crate::xlsx::PngFontFace {
                family: face.family,
                bold: face.bold,
                italic: face.italic,
                bytes: face.data,
            })
            .collect();
        let options = crate::xlsx::RenderOptions {
            scale,
            ..Default::default()
        };
        pictures(book.sheet_count(), wanted, each, |sheet| {
            let id = crate::xlsx_model::SheetId(u32::try_from(sheet).map_err(failed)?);
            book.render_sheet_with_faces(id, &options, Some(&faces))
                .map(|picture| picture.bytes)
                .map_err(failed)
        })
    })
}

/// `faces` without those that repeat another's bytes and style under a second
/// family name.
#[cfg(feature = "pptx")]
fn distinct<'a, 'b>(faces: &'b [Face<'a>]) -> impl Iterator<Item = &'b Face<'a>> {
    let mut seen = std::collections::HashSet::new();
    faces
        .iter()
        .filter(move |f| seen.insert((f.data.as_ptr(), f.bold, f.italic)))
}

/// Gives `each` the pictures of the `wanted` of `count` slides or sheets, each drawn with its own
/// share of the budget. One that fails is marked as [`guard::Reason::LeftOut`]
/// and the next is drawn; when all fail, the first failure is the result.
fn pictures(
    count: usize,
    wanted: &dyn Fn(usize) -> bool,
    mut each: impl FnMut(usize, Vec<u8>) -> ControlFlow<()>,
    mut draw: impl FnMut(usize) -> Result<Vec<u8>, Error>,
) -> Result<usize, Error> {
    let mut first_failure = None;
    let mut given = false;
    for number in (0..count).filter(|&number| wanted(number)) {
        if guard::stopped() {
            guard::left_out(guard::Reason::LeftOut);
            break;
        }
        match guard::page(|| draw(number)).0 {
            Ok(picture) => {
                given = true;
                if each(number, picture).is_break() {
                    break;
                }
            }
            Err(why) => {
                guard::left_out(guard::Reason::LeftOut);
                first_failure.get_or_insert(why);
            }
        }
    }
    match first_failure {
        Some(why) if !given => Err(why),
        _ => Ok(count),
    }
}
