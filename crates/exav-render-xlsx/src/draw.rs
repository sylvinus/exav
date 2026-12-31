//! The entry point for workbooks: the file's bytes and fonts in, PNG pictures
//! out, one sheet at a time.

use std::ops::ControlFlow;

use exav_render_ooxml::shim::guard;
use exav_render_ooxml::{Error, Face, drawing, failed, pictures};

/// Draws the used range of each sheet of an XLSX file. `each` takes a sheet's
/// number and picture and stops the export with `Break`. Returns the number of
/// sheets.
///
/// A sheet that cannot be drawn is not given to `each`, and is marked as
/// [`guard::Reason::LeftOut`]; when all fail, the first failure is the result.
pub fn xlsx_sheets(
    bytes: &[u8],
    faces: &[Face<'_>],
    scale: f32,
    wanted: &(dyn Fn(usize) -> bool + Sync),
    each: impl FnMut(usize, Vec<u8>) -> ControlFlow<()> + Send,
) -> Result<usize, Error> {
    drawing(move || {
        exav_render_ooxml::ooxml_opc::progress::set_hook(Some(guard::progress::<128>));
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
