//! exav's own: the first pages of a document, from a cut of its body, before
//! the whole is laid out. The cut is the one upstream's editor shows while it
//! opens a file.
//!
//! A failure here is not the document's: the caller then opens it whole, and
//! that answer alone counts.

use exav_render_ooxml::Face;
use exav_render_ooxml::fonts::FontSubstitution;
use exav_render_ooxml::ooxml_opc::{MAX_TOTAL_UNCOMPRESSED_BYTES, PackageBytes};
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::{Value, json};

use crate::docx::font::BackstopFonts;
use crate::docx::requirements::{json_error, layout_package, render_error};
use crate::docx::{Document, Error, FontPolicy, RenderOptions, RenderedPage, Result};
use crate::docx_edit::EngineSession;
use crate::docx_layout::display_list::DisplayList;
use crate::docx_parse::json::reparse_scanned_model;
use crate::docx_parse::nesting::with_nesting_stack;
use crate::docx_parse::relationships::office_document_path;
use crate::docx_parse::s9::{
    S9ParseOptions, media_table_parts_within_bytes, parse_docx_preview_with_connectors_and_depth,
};
use crate::docx_parse::xml::{ParseBudget, ParseLimits};

/// Parsing from parts needs a seed for the identifiers it makes; any one does.
const SEED: &str = "0000000000000000000000000000000000000000000000000000000000000001";

/// How much of a document the first pages are asked from.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Ask {
    pub(crate) pages: usize,
    /// Body blocks the cut keeps, and paragraphs after which it stops.
    pub(crate) blocks: usize,
    pub(crate) paragraphs: usize,
}

impl Ask {
    /// What upstream's editor asks for.
    pub(crate) const VIEWER: Self = Self {
        pages: 3,
        blocks: 200,
        paragraphs: 256,
    };
    pub(crate) const THUMBNAIL: Self = Self {
        pages: 1,
        ..Self::VIEWER
    };
}

/// The first pages of a document.
pub(crate) struct FirstPages {
    pub(crate) document: Document,
    /// Only the pages that can be shown.
    pub(crate) display_list: DisplayList,
    pub(crate) aliases: BackstopFonts,
    report: Vec<FontSubstitution>,
    policy: FontPolicy,
    /// Whether the pages may differ from the whole document's by more than page
    /// totals and caption numbers: its body has columns, or objects placed from
    /// the page.
    pub(crate) may_move: bool,
}

impl FirstPages {
    /// Draws one of the pages of [`Self::display_list`].
    pub(crate) fn render(&self, page: usize, scale: f32) -> Result<RenderedPage> {
        if page >= self.display_list.pages.len() {
            return Err(Error::Render(format!(
                "page {page} is not among the first pages"
            )));
        }
        let options = RenderOptions {
            scale,
            fonts: self.policy,
            window: None,
        };
        with_nesting_stack(self.document.nesting_depth, || {
            self.document.render_display_list_scaled(
                &self.display_list,
                page,
                &options,
                self.aliases.clone(),
                Some(self.report.clone()),
            )
        })
    }
}

#[derive(Deserialize)]
struct Reply {
    layout: ReplyLayout,
    #[serde(default)]
    provisional: bool,
}

#[derive(Deserialize)]
struct ReplyLayout {
    pages: Vec<IgnoredAny>,
}

/// How many of the `laid` pages of a cut are those of the whole document. A
/// `provisional` layout stopped after enough pages; otherwise the whole cut was
/// placed, and its end is not the document's.
fn final_pages(provisional: bool, laid: usize, asked: usize) -> usize {
    let settled = if provisional {
        laid
    } else {
        laid.saturating_sub(2)
    };
    settled.min(asked)
}

enum Step {
    Done(Box<FirstPages>),
    /// The cut gives no page: ask for more of the body.
    More(Vec<(String, Vec<u8>)>),
    Whole,
}

/// The first pages of the DOCX file `bytes`, with `faces` registered in the
/// order given (the whole document's must be registered in the same order).
/// `None`: there is nothing to gain, open the document whole.
pub(crate) fn first_pages(
    bytes: &[u8],
    limits: &ParseLimits,
    faces: &[Face<'_>],
    policy: FontPolicy,
    mut ask: Ask,
) -> Result<Option<FirstPages>> {
    let (mut parts, media) =
        media_table_parts_within_bytes(&PackageBytes::from(bytes), MAX_TOTAL_UNCOMPRESSED_BYTES)?;
    let document_path = office_document_path(&parts, &mut ParseBudget::new(limits))?;
    let mut options = S9ParseOptions {
        source_ordinals: true,
        determinism_seed: Some(SEED.to_owned()),
        ..S9ParseOptions::default()
    };

    // The cut as asked, then twice more with four times as much.
    for _ in 0..3 {
        let parse = |options: &S9ParseOptions, parts: &[(String, Vec<u8>)]| {
            parse_docx_preview_with_connectors_and_depth(
                parts,
                &media,
                ask.blocks,
                options.clone(),
                limits,
                Some(ask.paragraphs),
            )
        };
        let (mut preview, mut depth) = parse(&options, &parts)?;
        if preview.is_none() && !options.cut_any_body {
            options.cut_any_body = true;
            (preview, depth) = parse(&options, &parts)?;
        }
        let Some((envelope, budget_stopped, connectors)) = preview else {
            return Ok(None);
        };
        // The cut holds the whole body.
        if !budget_stopped && envelope.document.package.document.content.len() < ask.blocks {
            return Ok(None);
        }

        let step = with_nesting_stack(depth, || -> Result<Step> {
            let mut document = Document::from_parsed(
                envelope.clone(),
                std::mem::take(&mut parts),
                depth,
                bytes,
                limits,
            )?;
            for face in faces {
                let id = document.register_font(face.family, face.bold, face.italic, face.data)?;
                document.register_glyph_fallback(face.bold, face.italic, id);
            }
            let package = layout_package(document.model())?;
            let engine = EngineSession::new(1);
            crate::docx_edit::seed_preview_envelope(
                engine.doc(),
                envelope,
                media.clone(),
                &document_path,
                connectors,
                depth,
            )
            .map_err(render_error)?;
            engine.set_partial_document(true);

            let ((count, display_list, unreadable), aliases, report) = document
                .seeded_display_list(&engine, &package, policy, |request, chains| {
                    let mut request: Value = reparse_scanned_model(request, depth)?;
                    // NUMPAGES shows the number stored in the file, not the cut's.
                    request["cachedPageTotals"] = json!(true);
                    let reply = engine
                        .layout_document_with_regions_prefix_retained_json(
                            &request.to_string(),
                            ask.pages,
                        )
                        .map_err(render_error)?;
                    let reply: Reply = serde_json::from_str(&reply).map_err(json_error)?;
                    let count = final_pages(reply.provisional, reply.layout.pages.len(), ask.pages);
                    let (display_list, unreadable) = engine
                        .retained_pages_display_list(chains, &|page| page < count)
                        .map_err(render_error)?;
                    Ok((count, display_list, unreadable))
                })?;

            if count == 0 {
                return Ok(Step::More(std::mem::take(&mut document.original_parts)));
            }
            // A block that cannot be read back: the whole document has another
            // way to draw it.
            if unreadable
                .iter()
                .any(|entry| entry.page.is_none_or(|page| page < count))
            {
                return Ok(Step::Whole);
            }
            let mut display_list = display_list;
            display_list.pages.truncate(count);
            Ok(Step::Done(Box::new(FirstPages {
                document,
                display_list,
                aliases,
                report,
                policy,
                may_move: options.cut_any_body,
            })))
        })?;

        match step {
            Step::Done(first) => return Ok(Some(*first)),
            Step::Whole => return Ok(None),
            Step::More(returned) => {
                parts = returned;
                ask.blocks = ask.blocks.saturating_mul(4);
                ask.paragraphs = ask.paragraphs.saturating_mul(4);
            }
        }
    }
    Ok(None)
}

/// The first page alone, for a thumbnail, and whether it may differ from the
/// whole document's first. `None`: draw it from the whole document.
pub(crate) fn first_page(
    bytes: &[u8],
    limits: &ParseLimits,
    faces: &[Face<'_>],
    scale: f32,
) -> Result<Option<(RenderedPage, bool)>> {
    let Some(first) = first_pages(bytes, limits, faces, FontPolicy::default(), Ask::THUMBNAIL)?
    else {
        return Ok(None);
    };
    Ok(Some((first.render(0, scale)?, first.may_move)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::docx_layout::display_list::DisplayPage;
    use crate::docx_parse::ParseError;
    use crate::docx_parse::document::streaming_body_cut;

    /// Exav Sans C, out of its WOFF2.
    static FONT: std::sync::LazyLock<Vec<u8>> = std::sync::LazyLock::new(|| {
        let woff2 = include_bytes!("../../exav-render/fonts/pdf/ExavSansC-Regular.woff2");
        exav_render_ooxml::shim::wuff::decompress_woff2(woff2).expect("a font of the repository")
    });
    const W: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
    const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR\0\0\0\x01\0\0\0\x01\x08\x06\0\0\0\
        \x1f\x15\xc4\x89\0\0\0\x0aIDAT\x78\x9c\x63\0\x01\0\0\x05\0\x01\x0d\x0a\x2d\xb4\
        \0\0\0\0IEND\xae\x42\x60\x82";

    fn faces() -> Vec<Face<'static>> {
        exav_render_ooxml::set_fallback(exav_render_ooxml::Fallback {
            regular: FONT.to_vec(),
            italic: FONT.to_vec(),
            bold: FONT.to_vec(),
            bold_italic: FONT.to_vec(),
            sheet: FONT.to_vec(),
        })
        .expect("a font of the repository");
        vec![Face {
            family: "Calibri",
            bold: false,
            italic: false,
            data: &FONT,
        }]
    }

    fn crc32(data: &[u8]) -> u32 {
        let mut crc = !0u32;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
            }
        }
        !crc
    }

    /// A ZIP of stored entries.
    fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let (mut out, mut central) = (Vec::new(), Vec::new());
        for &(name, data) in entries {
            let offset = out.len() as u32;
            let mut fields = Vec::new();
            // Version, flags, method, time, date.
            for value in [20u16, 0, 0, 0, 0x21] {
                fields.extend_from_slice(&value.to_le_bytes());
            }
            for value in [crc32(data), data.len() as u32, data.len() as u32] {
                fields.extend_from_slice(&value.to_le_bytes());
            }
            fields.extend_from_slice(&(name.len() as u16).to_le_bytes());
            fields.extend_from_slice(&0u16.to_le_bytes());

            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&fields);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);

            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&fields);
            // Comment length, disk, attributes.
            central.extend_from_slice(&[0; 10]);
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let start = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
        for value in [entries.len() as u16, entries.len() as u16] {
            out.extend_from_slice(&value.to_le_bytes());
        }
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&start.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    /// A DOCX of `body` (which ends in its `w:sectPr`), with a footer `rId1`
    /// that shows NUMPAGES stored as 98765, and a picture `rId2`.
    fn docx(body: &str) -> Vec<u8> {
        let types = "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
            <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
            <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
            <Default Extension=\"png\" ContentType=\"image/png\"/>\
            <Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>\
            <Override PartName=\"/word/footer1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml\"/>\
            </Types>";
        let package = format!(
            "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
             <Relationship Id=\"rId1\" Type=\"{R}/officeDocument\" Target=\"word/document.xml\"/>\
             </Relationships>"
        );
        let relationships = format!(
            "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
             <Relationship Id=\"rId1\" Type=\"{R}/footer\" Target=\"footer1.xml\"/>\
             <Relationship Id=\"rId2\" Type=\"{R}/image\" Target=\"media/image1.png\"/>\
             </Relationships>"
        );
        let document = format!(
            "<w:document xmlns:w=\"{W}\" xmlns:r=\"{R}\"><w:body>{body}</w:body></w:document>"
        );
        let footer = format!(
            "<w:ftr xmlns:w=\"{W}\"><w:p><w:fldSimple w:instr=\" NUMPAGES \">\
             <w:r><w:t>98765</w:t></w:r></w:fldSimple></w:p></w:ftr>"
        );
        zip(&[
            ("[Content_Types].xml", types.as_bytes()),
            ("_rels/.rels", package.as_bytes()),
            ("word/_rels/document.xml.rels", relationships.as_bytes()),
            ("word/document.xml", document.as_bytes()),
            ("word/footer1.xml", footer.as_bytes()),
            ("word/media/image1.png", PNG),
        ])
    }

    fn paragraph(text: &str) -> String {
        format!("<w:p><w:r><w:t>{text}</w:t></w:r></w:p>")
    }

    fn paragraphs(count: usize) -> String {
        (0..count)
            .map(|n| paragraph(&format!("Paragraph {n} of a long document.")))
            .collect()
    }

    fn section(width: u32, height: u32, more: &str) -> String {
        format!("<w:sectPr>{more}<w:pgSz w:w=\"{width}\" w:h=\"{height}\"/></w:sectPr>")
    }

    fn whole(bytes: &[u8]) -> Vec<DisplayPage> {
        let mut document = Document::open(bytes).unwrap();
        for face in faces() {
            document
                .register_font(face.family, face.bold, face.italic, face.data)
                .unwrap();
        }
        let laid = document.lay_out(FontPolicy::default()).unwrap();
        laid.pages(&document, &|_| true).unwrap().pages
    }

    fn early(bytes: &[u8], ask: Ask) -> Option<FirstPages> {
        let faces = faces();
        first_pages(
            bytes,
            &ParseLimits::default(),
            &faces,
            FontPolicy::default(),
            ask,
        )
        .unwrap()
    }

    #[test]
    fn first_pages_are_those_of_the_whole_document() {
        // The cut ends inside the first section, whose size only its last
        // paragraph says.
        let mut body = String::new();
        for n in 0..600 {
            if n % 40 == 20 {
                body.push_str(
                    "<w:tbl><w:tr><w:tc><w:p><w:r><w:t>cell</w:t></w:r></w:p></w:tc></w:tr></w:tbl>",
                );
            }
            let keep = if n % 25 == 0 { "<w:keepNext/>" } else { "" };
            let end = if n == 500 {
                section(15840, 12240, "")
            } else {
                String::new()
            };
            body.push_str(&format!(
                "<w:p><w:pPr>{keep}{end}</w:pPr><w:r><w:t>Paragraph {n}.</w:t></w:r></w:p>"
            ));
        }
        body.push_str(&section(12240, 15840, ""));
        let bytes = docx(&body);

        let first = early(&bytes, Ask::VIEWER).unwrap();
        assert!(!first.may_move);
        assert_eq!(first.display_list.pages.len(), 3);
        assert_eq!(first.display_list.pages, whole(&bytes)[..3]);
        assert!(first.render(2, 1.0).is_ok());
        assert!(first.render(3, 1.0).is_err());
    }

    #[test]
    fn page_total_is_the_one_stored_in_the_file() {
        let footer = "<w:footerReference w:type=\"default\" r:id=\"rId1\"/>";
        let bytes = docx(&(paragraphs(600) + &section(12240, 15840, footer)));
        let first = early(&bytes, Ask::VIEWER).unwrap();
        let shown = serde_json::to_string(&first.display_list.pages[0]).unwrap();
        assert!(shown.contains("98765"));
        let shown = serde_json::to_string(&whole(&bytes)[0]).unwrap();
        assert!(!shown.contains("98765"));
    }

    #[test]
    fn body_with_columns_gives_pages_that_may_move() {
        let bytes = docx(&(paragraphs(1200) + &section(12240, 15840, "<w:cols w:num=\"2\"/>")));
        let first = early(&bytes, Ask::VIEWER).unwrap();
        assert!(first.may_move);
        assert!(!first.display_list.pages.is_empty());
    }

    #[test]
    fn short_body_is_not_cut() {
        let bytes = docx(&(paragraphs(20) + &section(12240, 15840, "")));
        assert!(early(&bytes, Ask::VIEWER).is_none());
    }

    #[test]
    fn cut_too_short_for_a_page_is_made_longer() {
        let bytes = docx(&(paragraphs(600) + &section(12240, 15840, "")));
        let ask = Ask {
            pages: 1,
            blocks: 8,
            paragraphs: 8,
        };
        assert_eq!(early(&bytes, ask).unwrap().display_list.pages.len(), 1);
    }

    #[test]
    fn caller_limits_hold_for_the_cut() {
        let bytes = docx(&(paragraphs(600) + &section(12240, 15840, "")));
        let limits = ParseLimits {
            max_xml_events: 1000,
            ..ParseLimits::default()
        };
        let faces = faces();
        let result = first_pages(&bytes, &limits, &faces, FontPolicy::default(), Ask::VIEWER);
        assert!(matches!(
            result,
            Err(Error::Parse(ParseError::ResourceLimit { .. }))
        ));
    }

    #[test]
    fn picture_on_the_first_page_has_its_bytes() {
        let picture = "<w:p><w:r><w:drawing>\
            <wp:inline xmlns:wp=\"http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing\">\
            <wp:extent cx=\"914400\" cy=\"914400\"/><wp:docPr id=\"1\" name=\"p\"/>\
            <a:graphic xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\">\
            <a:graphicData uri=\"http://schemas.openxmlformats.org/drawingml/2006/picture\">\
            <pic:pic xmlns:pic=\"http://schemas.openxmlformats.org/drawingml/2006/picture\">\
            <pic:nvPicPr><pic:cNvPr id=\"1\" name=\"p\"/><pic:cNvPicPr/></pic:nvPicPr>\
            <pic:blipFill><a:blip r:embed=\"rId2\"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>\
            <pic:spPr><a:xfrm><a:off x=\"0\" y=\"0\"/><a:ext cx=\"914400\" cy=\"914400\"/></a:xfrm>\
            <a:prstGeom prst=\"rect\"/></pic:spPr></pic:pic></a:graphicData></a:graphic>\
            </wp:inline></w:drawing></w:r></w:p>";
        let bytes = docx(&(picture.to_owned() + &paragraphs(600) + &section(12240, 15840, "")));
        let first = early(&bytes, Ask::VIEWER).unwrap();
        let shown = serde_json::to_string(&first.display_list.pages[0]).unwrap();
        assert!(shown.contains("data:image/png;base64,"));
        assert_eq!(first.render(0, 1.0).unwrap().skipped_images, 0);
    }

    /// The cut's scanner: a drawing takes the bindings in scope for the
    /// prefixes used anywhere inside it, and for no others.
    #[test]
    fn scanner_aliases_follow_scope_and_nesting() {
        let scan = |inside: &str, most: usize| {
            let xml = format!("<w:document xmlns:w=\"{W}\">{inside}</w:document>");
            let limits = ParseLimits {
                max_attributes_per_element: most,
                ..ParseLimits::default()
            };
            streaming_body_cut(xml.as_bytes(), &mut ParseBudget::new(&limits))
        };
        let own = "p=\"1\" q=\"1\" r=\"1\" s=\"1\" t=\"1\"";
        // Five attributes, and an alias for a prefix only a nested drawing uses.
        let nested = format!(
            "<w:body xmlns:a=\"urn:a\"><w:pict {own}><w:object><a:x/></w:object></w:pict></w:body>"
        );
        assert!(scan(&nested, 5).is_err());
        assert!(scan(&nested, 6).is_ok());
        // A binding ends with the element that declared it.
        let gone =
            format!("<w:body><w:p xmlns:a=\"urn:a\"></w:p><w:pict {own}><a:x/></w:pict></w:body>");
        assert!(scan(&gone, 5).is_ok());
    }

    #[test]
    fn two_pages_of_a_whole_cut_are_held_back() {
        assert_eq!(final_pages(true, 5, 3), 3);
        assert_eq!(final_pages(false, 5, 3), 3);
        assert_eq!(final_pages(false, 4, 3), 2);
        assert_eq!(final_pages(false, 1, 3), 0);
    }
}
