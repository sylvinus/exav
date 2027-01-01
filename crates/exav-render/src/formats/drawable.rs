//! What can be drawn: the one list of formats that `thumbnail`, the search for
//! QR codes and the `exav-render` command go by. A format added here is a
//! variant each of them has to treat.

use exav_unpack::ByteSource;

#[cfg(feature = "_office-draw")]
use crate::office_draw;

/// How a file is drawn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Drawable {
    /// By a reader of `image`.
    Picture,
    /// A DWG or DXF.
    Drawing,
    /// A document, workbook or presentation of a format this build draws, or
    /// an encrypted one, whose format is not known.
    #[cfg(feature = "_office-draw")]
    Office(office_draw::Kind),
    Pdf,
}

/// How `src` is drawn, told by its content. A picture's signature comes first;
/// a picture without one is what nothing else is.
pub fn drawable(src: &dyn ByteSource) -> Option<Drawable> {
    let head = src.window(0, 64);
    if signed_picture(&head) {
        return Some(Drawable::Picture);
    }
    pages(src).or_else(|| picture(&head))
}

/// [`drawable`] of a file that is pages or layouts, whatever picture it also
/// starts like.
pub fn pages(src: &dyn ByteSource) -> Option<Drawable> {
    let head = src.window(0, 1024);
    // First: a PDF may have any bytes before its header. In an archive the
    // header may be that of a member.
    let pdf = has_pdf_header(&head).then_some(Drawable::Pdf);
    if pdf.is_some() && !is_archive(&head) {
        return pdf;
    }
    if is_drawing(&head) {
        return Some(Drawable::Drawing);
    }
    #[cfg(feature = "_office-draw")]
    if let Some(kind) = office_draw::kind_in(src).filter(|&kind| office_draw::draws(kind)) {
        return Some(Drawable::Office(kind));
    }
    pdf
}

/// [`Drawable::Picture`] when a reader of `image` takes a file that starts
/// with `head` (64 bytes are enough).
pub fn picture(head: &[u8]) -> Option<Drawable> {
    crate::image::reads(head).then_some(Drawable::Picture)
}

fn signed_picture(head: &[u8]) -> bool {
    #[cfg(feature = "raw")]
    if crate::image::raw::by_signature(head) {
        return true;
    }
    crate::image::Format::detect(head).is_some()
}

/// Whether `head` is the start of a ZIP or a compound file.
pub fn is_archive(head: &[u8]) -> bool {
    head.starts_with(b"PK\x03\x04") || head.starts_with(b"\xD0\xCF\x11\xE0")
}

/// Whether `head`, the first kilobyte of a file, has a PDF's signature.
fn has_pdf_header(head: &[u8]) -> bool {
    head.windows(5).any(|w| w == b"%PDF-")
}

#[cfg(feature = "dwg")]
fn is_drawing(head: &[u8]) -> bool {
    crate::cad::may_be_drawing(head)
}

#[cfg(not(feature = "dwg"))]
fn is_drawing(_: &[u8]) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(data: &[u8]) -> (Option<Drawable>, Option<Drawable>) {
        (drawable(&data), pages(&data))
    }

    #[test]
    fn a_file_is_told_by_its_content() {
        let (picture, pdf) = (Some(Drawable::Picture), Some(Drawable::Pdf));
        assert_eq!(of(b"\x89PNG\r\n\x1a\n"), (picture, None));
        assert_eq!(of(b"%PDF-1.7\n"), (pdf, pdf));
        assert_eq!(of(b"text"), (None, None));
        assert_eq!(of(b""), (None, None));
        // Pages behind a picture's signature are still found.
        assert_eq!(of(b"GIF89a\n%PDF-1.7\n"), (picture, pdf));
    }

    #[cfg(feature = "dwg")]
    #[test]
    fn a_drawing_is_told_by_more_than_a_version_id() {
        let (drawing, pdf) = (Some(Drawable::Drawing), Some(Drawable::Pdf));
        assert_eq!(of(b"999\nnote\n0\nSECTION\n"), (drawing, drawing));
        assert_eq!(of(b"999\n%PDF-1.7\n0\nSECTION\n"), (pdf, pdf));
        assert_eq!(of(b"AC1021 not a drawing"), (None, None));
    }

    #[cfg(feature = "docx")]
    #[test]
    fn a_pdf_in_a_web_page_or_an_rtf_is_a_pdf() {
        let pdf = Some(Drawable::Pdf);
        assert_eq!(of(b"{\\rtf1 %PDF-1.7\n}"), (pdf, pdf));
        assert!(matches!(
            of(b"{\\rtf1 text}"),
            (Some(Drawable::Office(_)), Some(Drawable::Office(_)))
        ));
    }
}
