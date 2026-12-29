//! The entry point for documents.

use std::ops::ControlFlow;

use exav_office_base::shim::guard;
use exav_office_base::{Error, Face, drawing, failed};

use crate::docx_early::first_page;
use crate::docx_parse::xml::ParseLimits;

/// Draws the first page of a DOCX file, reading no more of a long one than that
/// page needs where its layout allows it.
pub fn docx_first_page(bytes: &[u8], faces: &[Face<'_>], scale: f32) -> Result<Vec<u8>, Error> {
    drawing(|| {
        exav_office_base::ooxml_opc::progress::set_hook(Some(guard::progress::<128>));
        let limits = ParseLimits::default();
        // What fails here is tried again on the whole document.
        let (early, _) = guard::prepare(|| first_page(bytes, &limits, faces, scale));
        if let Ok(Some((page, _))) = early {
            return Ok(page.bytes);
        }
        let mut first = None;
        pages(bytes, faces, scale, &|page| page == 0, |_, png| {
            first = Some(png);
            ControlFlow::Break(())
        })?;
        first.ok_or_else(|| failed("no page"))
    })
}

/// Draws the pages of a DOCX file whose number, from 0, is `wanted`. `each` takes
/// a page's number and picture and stops the export with `Break`. Returns the
/// number of pages in the document.
///
/// A failure after pages were given ends the export: the number is then that of
/// the pages given, and the failure is marked as [`guard::Reason::LeftOut`].
pub fn docx_pages(
    bytes: &[u8],
    faces: &[Face<'_>],
    scale: f32,
    wanted: &(dyn Fn(usize) -> bool + Sync),
    each: impl FnMut(usize, Vec<u8>) -> ControlFlow<()> + Send,
) -> Result<usize, Error> {
    drawing(move || {
        exav_office_base::ooxml_opc::progress::set_hook(Some(guard::progress::<128>));
        pages(bytes, faces, scale, wanted, each)
    })
}

fn pages(
    bytes: &[u8],
    faces: &[Face<'_>],
    scale: f32,
    wanted: &dyn Fn(usize) -> bool,
    mut each: impl FnMut(usize, Vec<u8>) -> ControlFlow<()>,
) -> Result<usize, Error> {
    // Opening leaves half of the budget to the pages.
    let (document, _) = guard::prepare(|| {
        let mut document = crate::docx::Document::open(bytes).map_err(failed)?;
        for face in faces {
            let id = document
                .register_font(face.family, face.bold, face.italic, face.data)
                .map_err(failed)?;
            document.register_glyph_fallback(face.bold, face.italic, id);
        }
        Ok::<_, Error>(document)
    });
    let document = document?;
    let options = crate::docx::RenderOptions {
        scale,
        ..Default::default()
    };
    let mut given = 0;
    let drawn = document.render_pages_png(&options, wanted, &mut |number, page| {
        given += 1;
        each(number, page.bytes)
    });
    match drawn {
        Ok(pages) => Ok(pages),
        Err(_) if given > 0 => {
            guard::left_out(guard::Reason::LeftOut);
            Ok(given)
        }
        Err(why) => Err(failed(why)),
    }
}
