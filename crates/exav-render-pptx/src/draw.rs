//! The entry point for presentations: the file's bytes and fonts in, PNG
//! pictures out, one slide at a time.

use std::ops::ControlFlow;

use exav_render_ooxml::shim::guard;
use exav_render_ooxml::{Error, Face, drawing, failed, pictures};

/// Draws the slides of a PPTX file. `each` takes a slide's number and picture
/// and stops the export with `Break`. Returns the number of slides.
///
/// A slide that cannot be drawn is not given to `each`, and is marked as
/// [`guard::Reason::LeftOut`]; when all fail, the first failure is the result.
pub fn pptx_slides(
    bytes: &[u8],
    faces: &[Face<'_>],
    scale: f32,
    wanted: &(dyn Fn(usize) -> bool + Sync),
    each: impl FnMut(usize, Vec<u8>) -> ControlFlow<()> + Send,
) -> Result<usize, Error> {
    drawing(move || {
        exav_render_ooxml::ooxml_opc::progress::set_hook(Some(guard::progress::<128>));
        let limits = pptx_limits();
        // Opening leaves half of the budget to the slides.
        let (deck, _) = guard::prepare(|| {
            let mut deck =
                crate::pptx::Presentation::open_with_limits(bytes, &limits).map_err(failed)?;
            // The first family registered is the one a missing family gets.
            for (bold, italic, bytes) in exav_render_ooxml::base_latin::faces() {
                deck.register_font(exav_render_ooxml::base_latin::FAMILY, bold, italic, bytes)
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

/// `faces` without those that repeat another's bytes and style under a second
/// family name.
fn distinct<'a, 'b>(faces: &'b [Face<'a>]) -> impl Iterator<Item = &'b Face<'a>> {
    let mut seen = std::collections::HashSet::new();
    faces
        .iter()
        .filter(move |f| seen.insert((f.data.as_ptr(), f.bold, f.italic)))
}
