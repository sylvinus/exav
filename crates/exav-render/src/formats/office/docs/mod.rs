//! Word-processing documents to DOCX: Word 6 to 2003 (DOC), OpenDocument
//! text (ODT, OTT, FODT), RTF, Word 2003 XML and Apple Pages, converted for a
//! DOCX renderer to draw ([`convert`]), or read for their text ([`text`]).

mod cost;
mod doc;
mod docx;
mod fields;
mod grid;
mod html;
mod model;
mod odt;
mod pages;
mod rtf;
mod text;
mod wml;

// The error and the limits are shared with `sheets` and `slides`.
use super::common::{error, limits};
pub use super::detect::{Detected, HEAD};
pub use error::Error;
pub use limits::Limits;

/// The formats this module converts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Format {
    /// Word 6 to 2003 documents and templates (.doc, .dot).
    Doc,
    /// OpenDocument text and templates (.odt, .ott).
    Odt,
    /// Flat OpenDocument text (.fodt).
    Fodt,
    /// Rich Text Format (.rtf).
    Rtf,
    /// Word 2003 XML (WordprocessingML 2003, .xml).
    Wml2003,
    /// Apple Pages documents (.pages).
    Pages,
    /// HTML pages: Word's "Save as Web Page" (a `.doc` that is HTML).
    Html,
}

impl Format {
    /// The format of a file extension (without its dot, any case).
    pub fn from_extension(ext: &str) -> Option<Format> {
        Some(match ext.to_ascii_lowercase().as_str() {
            "doc" | "dot" => Format::Doc,
            "odt" | "ott" => Format::Odt,
            "fodt" => Format::Fodt,
            "rtf" => Format::Rtf,
            "xml" | "wml" | "wml2003" => Format::Wml2003,
            "pages" => Format::Pages,
            "html" | "htm" => Format::Html,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Format::Doc => "doc",
            Format::Odt => "odt",
            Format::Fodt => "fodt",
            Format::Rtf => "rtf",
            Format::Wml2003 => "wml2003",
            Format::Pages => "pages",
            Format::Html => "html",
        }
    }
}

/// What a file is to this converter, by its start (`head`, [`HEAD`] bytes of
/// it at most are looked at) and by what its container says it may be:
/// `kinds` are the formats of `officeKinds` of the viewer's sniff module, none
/// for a compound file that could not be looked into. A compound file or a
/// ZIP is told by them alone; anything else by its bytes: RTF, Word's "Web
/// Page" (an HTML page, or a MIME message with one, that declares Word's
/// namespace), flat OpenDocument and Word 2003 XML, told by its root element
/// (a schema, a stylesheet or a Word 2007 XML package only mentions the
/// namespace).
pub fn detect(head: &[u8], kinds: Option<&[&str]>) -> Option<Detected<Format>> {
    use super::detect::{Container, container, contains, flat_odf, xml_root};
    let order = ["doc", "docx", "pages", "odt"];
    match container(head, kinds, &order) {
        Container::Unread => return Some(Detected::Convert(Format::Doc)),
        Container::Kind(i) => {
            return i.map(|i| match i {
                0 => Detected::Convert(Format::Doc),
                1 => Detected::Package,
                2 => Detected::Convert(Format::Pages),
                _ => Detected::Convert(Format::Odt),
            });
        }
        Container::Neither => {}
    }
    // After a byte order mark and up to 16 bytes of white space.
    let rest = head.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(head);
    let blank = rest
        .iter()
        .take(16)
        .take_while(|b| b.is_ascii_whitespace())
        .count();
    let rest = &rest[blank..];
    if exav_unpack::is_rtf(rest) {
        return Some(Detected::Convert(Format::Rtf));
    }
    // Word's "Save as Web Page": an HTML page that declares Word's namespace,
    // alone or in the MIME message of "Single File Web Page". Before the XML
    // kinds, which look for the same namespace.
    let mime = [&b"MIME-Version:"[..], b"MIME-version:", b"Mime-Version:"]
        .iter()
        .any(|m| rest.starts_with(m));
    let html = ["<html", "<HTML", "<!DOCTYPE html", "<!doctype html"]
        .iter()
        .any(|tag| contains(head, 0, 4096, tag));
    if (html || mime)
        && contains(
            head,
            0,
            if mime { 16384 } else { 4096 },
            "schemas-microsoft-com:office:word",
        )
    {
        return Some(Detected::Convert(Format::Html));
    }
    if flat_odf(head, &["opendocument.text"]) {
        return Some(Detected::Convert(Format::Fodt));
    }
    let word_document = xml_root(head).is_some_and(|root| {
        // `wordDocument`, with a prefix of no colon or without one.
        let local = root
            .iter()
            .position(|&b| b == b':')
            .map(|i| (&root[..i], &root[i + 1..]));
        match local {
            Some((prefix, local)) => !prefix.is_empty() && local == b"wordDocument",
            None => root == b"wordDocument",
        }
    });
    word_document.then_some(Detected::Convert(Format::Wml2003))
}

/// A converted document.
#[derive(Debug)]
pub struct Converted {
    /// The DOCX package.
    pub docx: Vec<u8>,
    /// Paragraphs in the body.
    pub paragraphs: usize,
    /// What was left out or could not be read, for diagnostics.
    pub warnings: Vec<String>,
}

/// Converts `input`, a document of `format`, to DOCX.
pub fn convert(input: &[u8], format: Format, limits: &Limits) -> Result<Converted, Error> {
    let (doc, budget) = read(input, format, limits)?;
    finish(doc, &budget)
}

/// The text of `input`, a document of `format`, cut at `cap` bytes: what a
/// reader sees, taken from the model the converter reads, with the same
/// limits and refusals as [`convert`]. See [`crate::formats::office::text`].
pub fn text(
    input: &[u8],
    format: Format,
    limits: &Limits,
    cap: usize,
) -> Result<crate::formats::office::text::Text, Error> {
    let (doc, budget) = read(input, format, limits)?;
    let mut out = crate::formats::office::text::Out::new(cap)
        .with_max_links(limits.max_links)
        .with_left_out(budget.left_out());
    text::lines(&doc, &mut out);
    Ok(out.finish())
}

/// Reads `input` into the model, within `limits`.
fn read(
    input: &[u8],
    format: Format,
    limits: &Limits,
) -> Result<(model::Document, limits::Budget), Error> {
    if input.len() as u64 > limits.max_input {
        return Err(Error::TooLarge("input"));
    }
    let mut budget = limits::Budget::new(*limits);
    let doc = match format {
        Format::Doc => doc::read(input, &mut budget)?,
        Format::Odt => odt::read_odt(
            crate::formats::office::common::package::Zip::open(input)?,
            &mut budget,
        )?,
        Format::Fodt => odt::read_fodt(input, &mut budget)?,
        Format::Rtf => rtf::read(input, &mut budget)?,
        Format::Wml2003 => wml::read(input, &mut budget)?,
        Format::Pages => pages::read(
            crate::formats::office::common::package::Zip::open(input)?,
            &mut budget,
        )?,
        Format::Html => html::read(input, &mut budget)?,
    };
    Ok((doc, budget))
}

fn finish(mut doc: model::Document, budget: &limits::Budget) -> Result<Converted, Error> {
    if let Some(what) = budget.left_out() {
        doc.warnings.insert(0, limits::not_read(what));
    }
    let left = budget.limits.max_memory.saturating_sub(budget.used());
    let docx = docx::write(&doc, left)?;
    Ok(Converted {
        docx,
        paragraphs: doc.body.len(),
        warnings: doc.warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORD_NS: &str = r#"xmlns:o="urn:schemas-microsoft-com:office:office" xmlns:w="urn:schemas-microsoft-com:office:word""#;

    fn is(head: &str, format: Format) -> bool {
        detect(head.as_bytes(), Some(&[])) == Some(Detected::Convert(format))
    }

    #[test]
    fn a_container_tells_a_compound_file_and_a_zip() {
        let cfb = [0xd0, 0xcf, 0x11, 0xe0, 0, 0];
        let doc = Some(Detected::Convert(Format::Doc));
        assert_eq!(detect(&cfb, Some(&["xls", "doc"])), doc);
        assert_eq!(detect(&cfb, Some(&["xls"])), None);
        assert_eq!(detect(&cfb, None), doc);
        let zip = |kinds: &[&str]| detect(b"PK\x03\x04", Some(kinds));
        assert_eq!(zip(&["docx"]), Some(Detected::Package));
        assert_eq!(
            zip(&["pages", "numbers"]),
            Some(Detected::Convert(Format::Pages))
        );
        assert_eq!(zip(&["odt"]), Some(Detected::Convert(Format::Odt)));
        assert_eq!(zip(&["pptx"]), None);
        // A kind listed first wins.
        assert_eq!(zip(&["odt", "docx"]), Some(Detected::Package));
    }

    #[test]
    fn rtf_follows_a_byte_order_mark_and_white_space() {
        assert!(is("{\\rtf1\\ansi ", Format::Rtf));
        assert!(is("\r\n  {\\rtf1", Format::Rtf));
        assert!(is("\u{FEFF}{\\rtf1", Format::Rtf));
        assert!(is("{\\rt", Format::Rtf));
        assert!(!is("{\\r hello}", Format::Rtf));
        assert!(!is("{\\RT0\\ansi", Format::Rtf));
    }

    #[test]
    fn flat_xml_is_told_by_its_root_element() {
        assert!(is(
            "<?xml version=\"1.0\"?>\n<office:document office:mimetype=\"application/vnd.oasis.opendocument.text\">",
            Format::Fodt
        ));
        let spreadsheet =
            r#"<office:document office:mimetype="application/vnd.oasis.opendocument.spreadsheet">"#;
        assert_eq!(detect(spreadsheet.as_bytes(), Some(&[])), None);
        let word = format!("<w:wordDocument {WORD_NS}>");
        assert!(is(&word, Format::Wml2003));
        assert!(is(
            &format!("\u{FEFF}<?xml version=\"1.0\"?>{word}"),
            Format::Wml2003
        ));
        assert!(is(
            &format!("<!DOCTYPE w:wordDocument [<!ENTITY a \"<b>\">]>\n{word}"),
            Format::Wml2003
        ));
        // A schema, a stylesheet and a Word 2007 XML package only mention it.
        for no in [
            format!("<?xml version=\"1.0\"?><xsd:schema {WORD_NS}><xsd:element name=\"wordDocument\"/>"),
            format!("<xsl:stylesheet {WORD_NS}><xsl:template match=\"w:wordDocument\">"),
            "<?xml version=\"1.0\"?><?mso-application progid=\"Word.Document\"?><pkg:package xmlns:pkg=\"http://schemas.microsoft.com/office/2006/xmlPackage\">".to_string(),
            "Notes on w:wordDocument and urn:schemas-microsoft-com:office:word".to_string(),
            format!("<:wordDocument {WORD_NS}>"),
            format!("<a:b:wordDocument {WORD_NS}>"),
            "<?xml version=".to_string(),
            String::new(),
        ] {
            assert_eq!(detect(no.as_bytes(), Some(&[])), None, "{no}");
        }
    }

    #[test]
    fn words_web_page_is_html_with_its_namespace_alone_or_in_a_mime_message() {
        let word = format!("<html {WORD_NS}><body>");
        assert!(is(&word, Format::Html));
        assert!(is(&format!("<!DOCTYPE html>\n{word}"), Format::Html));
        let mime = format!(
            "MIME-Version: 1.0\r\nContent-Type: multipart/related; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/html\r\n\r\n{word}"
        );
        assert!(is(&mime, Format::Html));
        // An Excel page, a plain page and a mail with no Word in it.
        for no in [
            "<html xmlns:x=\"urn:schemas-microsoft-com:office:excel\"><body>",
            "<html><body>",
            "MIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nhello",
        ] {
            assert_eq!(detect(no.as_bytes(), Some(&[])), None, "{no}");
        }
    }

    /// Converts `doc` and checks that the footnotes, `NOTES` of them, were not
    /// looked for by a scan. A note is kept at its number in the list, and the
    /// notes' numbers are keys whose comparisons are counted: converting them
    /// compares at most one key for each note, where a scan for each note
    /// would compare it with every note before it (160,000 of them took 5 s,
    /// and 300,000 would take 18).
    fn converting_compares_no_note(doc: &str, format: Format) {
        use crate::formats::office::common::key::COMPARED;
        let limits = Limits::default().with_max_memory(2 << 30);
        COMPARED.with(|c| c.set(0));
        let converted = convert(doc.as_bytes(), format, &limits).unwrap();
        assert_eq!(converted.paragraphs, 1);
        let compared = COMPARED.with(|c| c.get());
        assert!(
            compared <= NOTES,
            "{compared} comparisons for {NOTES} notes"
        );
    }

    const NOTES: u64 = 150_000;

    #[test]
    fn a_document_of_150_000_footnotes() {
        let note = "<text:note text:note-class=\"footnote\"><text:note-citation>1</text:note-citation>\
                    <text:note-body><text:p>n</text:p></text:note-body></text:note>";
        let doc = format!(
            "<?xml version=\"1.0\"?><office:document \
             xmlns:office=\"urn:oasis:names:tc:opendocument:xmlns:office:1.0\" \
             xmlns:text=\"urn:oasis:names:tc:opendocument:xmlns:text:1.0\" office:version=\"1.2\" \
             office:mimetype=\"application/vnd.oasis.opendocument.text\"><office:body>\
             <office:text><text:p>{}</text:p></office:text></office:body></office:document>",
            note.repeat(NOTES as usize)
        );
        converting_compares_no_note(&doc, Format::Fodt);
    }

    #[test]
    fn a_word_2003_document_of_150_000_footnotes() {
        let note = "<w:r><w:footnote><w:p><w:r><w:footnoteRef/><w:t>n</w:t></w:r></w:p></w:footnote></w:r>";
        let doc = format!(
            "<?xml version=\"1.0\"?><w:wordDocument \
             xmlns:w=\"http://schemas.microsoft.com/office/word/2003/wordml\">\
             <w:body><w:p>{}</w:p></w:body></w:wordDocument>",
            note.repeat(NOTES as usize)
        );
        converting_compares_no_note(&doc, Format::Wml2003);
    }
}
