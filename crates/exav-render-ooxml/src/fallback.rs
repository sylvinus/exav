//! The faces drawn when a document's own are missing. Upstream embeds them; here
//! the caller gives them, once per process: the copied code reads them as
//! `'static`.

use std::sync::OnceLock;

use skrifa::raw::FontRef;

use crate::{Error, failed, view};

/// Font files for text no registered face covers: OpenType, WOFF or WOFF2.
pub struct Fallback {
    /// For documents and presentations. A variable font may stand for its own
    /// bold.
    pub regular: Vec<u8>,
    pub italic: Vec<u8>,
    pub bold: Vec<u8>,
    pub bold_italic: Vec<u8>,
    /// One face for spreadsheets.
    pub sheet: Vec<u8>,
}

struct Kept {
    /// Regular, italic, bold and bold italic.
    text: [&'static [u8]; 4],
    sheet: &'static [u8],
}

static KEPT: OnceLock<Kept> = OnceLock::new();

/// Keeps `fallback` for the rest of the process; does nothing once one is kept.
/// An error for a file that is no font, which the copied code would panic on.
pub fn set_fallback(fallback: Fallback) -> Result<(), Error> {
    if is_set() {
        return Ok(());
    }
    let face = |file: Vec<u8>, bold: bool| {
        let file = view::face(&file, bold)?.into_owned();
        FontRef::new(&file).map_err(failed)?;
        Ok(file)
    };
    let text = [
        face(fallback.regular, false)?,
        face(fallback.italic, false)?,
        face(fallback.bold, true)?,
        face(fallback.bold_italic, true)?,
    ];
    let sheet = face(fallback.sheet, false)?;
    KEPT.get_or_init(|| Kept {
        text: text.map(|face| &*face.leak()),
        sheet: sheet.leak(),
    });
    Ok(())
}

fn kept() -> Option<&'static Kept> {
    KEPT.get()
}

pub(crate) fn is_set() -> bool {
    kept().is_some()
}

/// Empty before [`set_fallback`]; the entry points refuse to draw then.
pub(crate) fn text(bold: bool, italic: bool) -> &'static [u8] {
    kept().map_or(&[], |kept| {
        kept.text[usize::from(bold) * 2 + usize::from(italic)]
    })
}

pub fn sheet() -> &'static [u8] {
    kept().map_or(&[], |kept| kept.sheet)
}

#[cfg(test)]
mod tests {
    use super::*;
    use skrifa::MetadataProvider;
    use skrifa::attribute::Weight;

    /// One test: what is kept is the process's.
    #[test]
    fn packed_fonts_are_unpacked_and_a_variable_one_made_bold() {
        let arimo = || include_bytes!("../../exav-render/fonts/pdf/Arimo-wght.woff2").to_vec();
        let italic =
            || include_bytes!("../../exav-render/fonts/pdf/Arimo-Italic-wght.woff2").to_vec();
        let junk = Fallback {
            regular: arimo(),
            italic: italic(),
            bold: b"no font".to_vec(),
            bold_italic: italic(),
            sheet: arimo(),
        };
        assert!(set_fallback(junk).is_err());
        assert!(!is_set());
        set_fallback(Fallback {
            regular: arimo(),
            italic: italic(),
            bold: arimo(),
            bold_italic: italic(),
            sheet: arimo(),
        })
        .unwrap();
        for bold in [false, true] {
            for slanted in [false, true] {
                let font = FontRef::new(text(bold, slanted)).unwrap();
                let look = font.attributes();
                assert_eq!(look.weight == Weight::BOLD, bold);
                assert_eq!(look.style != skrifa::attribute::Style::Normal, slanted);
            }
        }
        FontRef::new(sheet()).unwrap();
    }
}
