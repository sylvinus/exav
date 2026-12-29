//! The text a reader sees in HTML, in the XML parts of Office and OpenDocument
//! files, and in PDF.

use exav_unpack::Limits;
use exav_unpack::text::{Kind, XmlPart, extract, kind};

/// The bound on links these tests set, small so a page of them is short.
const MAX_LINKS: usize = 20;

fn html(src: &str) -> String {
    extract(Kind::Html, src.as_bytes(), 1 << 20, &Limits::default()).text
}

fn xml(part: XmlPart, src: &str) -> String {
    extract(Kind::Xml(part), src.as_bytes(), 1 << 20, &Limits::default()).text
}

// ── HTML ─────────────────────────────────────────────────────────────────────

#[test]
fn tags_between_the_letters_of_a_word_do_not_split_it() {
    assert_eq!(html("cl<b>ick</b> <i>here</i>"), "click here\n");
}

#[test]
fn blocks_are_lines_and_a_table_row_is_a_line_with_tabs() {
    assert_eq!(
        html("<p>one</p><p>two</p><div>three</div>"),
        "one\ntwo\nthree\n"
    );
    assert_eq!(
        html("<table><tr><td>a</td><td>b</td></tr><tr><td>c</td></tr></table>"),
        "a\tb\nc\n"
    );
    assert_eq!(html("a<br>b<br/>c"), "a\nb\nc\n");
}

#[test]
fn scripts_styles_comments_and_templates_are_not_text() {
    assert_eq!(
        html(
            "a<script>var x = \"<b>no</b>\"; </script><style>p { } </style><!-- hid -->b<template><p>t</p></template>c"
        ),
        "abc\n"
    );
    // A raw-text element ends at its own end tag only.
    assert_eq!(html("<style>x</script>y</style>z"), "z\n");
    assert_eq!(html("<SCRIPT>no</SCRIPT>yes"), "yes\n");
    // A script that opens a comment and another script ends at the second end tag.
    assert_eq!(html("<script><!--<script>x</script>y</script>z"), "z\n");
}

#[test]
fn entities_are_decoded_whatever_their_name() {
    assert_eq!(
        html(
            "&amp; &lt;b&gt; &hearts; &#65; &#x42; &nbsp;x &zzzz; &CounterClockwiseContourIntegral;"
        ),
        "& <b> \u{2665} A B x &zzzz; \u{2233}\n"
    );
    // The specification's legacy names need no semicolon.
    assert_eq!(html("&notit"), "\u{ac}it\n");
}

#[test]
fn a_link_is_its_label_and_where_it_leads() {
    assert_eq!(
        html("<a href=\"https://evil.example/x?a=1&amp;b=2\">Click <b>here</b></a> now"),
        "Click here (https://evil.example/x?a=1&b=2) now\n"
    );
    // The label that is the target says it once; a fragment leads nowhere.
    assert_eq!(
        html("<a href=\"https://a.example/\">https://a.example/</a> <a href=\"#top\">top</a>"),
        "https://a.example/ top\n"
    );
    // Whatever the target is.
    assert_eq!(
        html("<a href='javascript:alert(1)'>run</a>"),
        "run (javascript:alert(1))\n"
    );
    // A label naming one site over a target on another is all there to see.
    let t = html("<a href=\"https://evil.example/steal\">https://www.paypal.com/login</a>");
    assert!(
        t.contains("paypal.com/login") && t.contains("(https://evil.example/steal)"),
        "{t}"
    );
    // An unclosed link ends with the document.
    assert_eq!(html("<a href=x>y"), "y (x)\n");
}

#[test]
fn an_image_is_its_alt_text() {
    assert_eq!(html("a<img src=x alt=\"a diagram\">b"), "a a diagram b\n");
}

#[test]
fn title_and_textarea_are_text_as_written() {
    assert_eq!(
        html("<title>T &amp; U</title><textarea><b>x</b></textarea>"),
        "T & U\n<b>x</b>\n"
    );
}

#[test]
fn a_greater_than_in_a_quoted_attribute_does_not_end_the_tag() {
    assert_eq!(html("<a title=\"a > b\" href=\"u\">t</a>"), "t (u)\n");
}

#[test]
fn bytes_that_are_not_utf8_are_read_as_windows_1252() {
    let t = extract(
        Kind::Html,
        b"<p>caf\xe9 \x80</p>",
        1 << 20,
        &Limits::default(),
    )
    .text;
    assert_eq!(t, "caf\u{e9} \u{20ac}\n");
    let utf16: Vec<u8> = [0xff, 0xfe]
        .into_iter()
        .chain("<p>hi</p>".encode_utf16().flat_map(u16::to_le_bytes))
        .collect();
    assert_eq!(
        extract(Kind::Html, &utf16, 1 << 20, &Limits::default()).text,
        "hi\n"
    );
}

#[test]
fn the_text_is_cut_at_the_cap_and_says_so() {
    let e = extract(
        Kind::Html,
        "<p>word </p>".repeat(1000).as_bytes(),
        100,
        &Limits::default(),
    );
    assert!(e.truncated);
    assert!(e.text.len() <= 101, "{}", e.text.len());
    assert!(!extract(Kind::Html, b"<p>a</p>", 100, &Limits::default()).truncated);
}

#[test]
fn links_past_the_cap_are_dropped_and_say_so() {
    let page = |n: usize| -> String {
        (0..n)
            .map(|i| format!("<a href=\"http://t{i}.example/\">label {i}</a> "))
            .collect()
    };
    let mut limits = Limits::default();
    limits.max_page_links = MAX_LINKS as u64;
    let read = |n: usize| extract(Kind::Html, page(n).as_bytes(), 1 << 24, &limits);
    let full = read(MAX_LINKS);
    assert_eq!(full.links.len(), MAX_LINKS);
    assert!(!full.truncated);
    let over = read(MAX_LINKS + 1);
    assert_eq!(over.links.len(), MAX_LINKS);
    assert!(over.truncated && over.links_cut);
    assert!(!full.links_cut);
    assert!(over.text.contains(&format!("label {MAX_LINKS}")));
}

#[test]
fn hostile_html_is_bounded_in_time_and_stack() {
    let inputs = [
        "<a href=\"".repeat(100_000),
        "<".repeat(500_000),
        "<div>".repeat(300_000),
        "<!--".repeat(100_000),
        "&".repeat(500_000),
        "<a ".repeat(200_000),
        "<script>".repeat(100_000),
        "<p a=b ".repeat(100_000),
    ];
    for src in inputs {
        let started = std::time::Instant::now();
        let src = src.clone();
        std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(move || {
                extract(Kind::Html, src.as_bytes(), 1 << 22, &Limits::default())
                    .text
                    .len()
            })
            .unwrap()
            .join()
            .expect("no panic, no stack overflow");
        assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    }
}

// ── XML parts ────────────────────────────────────────────────────────────────

#[test]
fn a_word_document_is_its_paragraphs_without_field_codes_and_deleted_text() {
    let doc = r#"<w:document xmlns:w="x"><w:body>
        <w:p><w:r><w:t>Hello</w:t></w:r><w:r><w:t xml:space="preserve"> world</w:t></w:r></w:p>
        <w:p><w:r><w:instrText>HYPERLINK "http://x.example"</w:instrText></w:r>
            <w:del><w:r><w:delText>gone</w:delText></w:r></w:del><w:r><w:t>Second</w:t><w:tab/><w:t>tabbed &amp; &#65;</w:t></w:r></w:p>
        </w:body></w:document>"#;
    assert_eq!(xml(XmlPart::Word, doc), "Hello world\nSecond tabbed & A\n");
}

#[test]
fn slides_shared_strings_and_sheets_have_their_own_places_for_text() {
    assert_eq!(
        xml(
            XmlPart::Slide,
            "<p:sld><a:p><a:r><a:t>Title</a:t></a:r></a:p><a:p><a:r><a:t>Body</a:t></a:r><a:br/><a:r><a:t>next</a:t></a:r></a:p></p:sld>"
        ),
        "Title\nBody\nnext\n"
    );
    assert_eq!(
        xml(
            XmlPart::SharedStrings,
            "<sst><si><t>one</t></si><si><r><t>tw</t></r><r><t>o</t></r></si></sst>"
        ),
        "one\ntwo\n"
    );
    assert_eq!(
        xml(
            XmlPart::Sheet,
            "<worksheet><sheetData><row><c t=\"s\"><v>5</v></c><c><f>HYPERLINK(\"http://x\",\"y\")</f><v>0</v></c></row><row><c t=\"inlineStr\"><is><t>z</t></is></c></row></sheetData></worksheet>"
        ),
        "HYPERLINK(\"http://x\",\"y\")\nz\n"
    );
}

#[test]
fn opendocument_text_is_read_wherever_it_is() {
    assert_eq!(
        xml(
            XmlPart::Odf,
            "<office:text><text:h>Head</text:h><text:p>a <text:span>b</text:span><text:s/>c<text:line-break/>d</text:p><table:table-row><table:table-cell><text:p>x</text:p></table:table-cell><table:table-cell><text:p>y</text:p></table:table-cell></table:table-row></office:text>"
        ),
        "Head\na b c\nd\nx\ty\n"
    );
}

#[test]
fn a_custom_entity_is_never_expanded_and_damage_ends_the_reading_not_the_scan() {
    let bomb = "<!DOCTYPE d [<!ENTITY a \"aaaaaaaaaa\"><!ENTITY b \"&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;\">]><w:document><w:p><w:t>&b;ok</w:t></w:p></w:document>";
    let t = xml(XmlPart::Word, bomb);
    assert!(t.len() < 100, "{t}");
    assert_eq!(
        xml(XmlPart::Word, "<w:p><w:t>before</w:t></w:p><w:p><w:t>cut"),
        "before\ncut\n"
    );
    assert_eq!(xml(XmlPart::Word, "<<<>>>&&& <w:t"), "");
}

// ── what a document is ───────────────────────────────────────────────────────

#[test]
fn a_document_is_known_by_its_bytes_or_its_path() {
    assert_eq!(
        kind("x", b"%PDF-1.7\n"),
        cfg!(feature = "text-pdf").then_some(Kind::Pdf)
    );
    assert_eq!(kind("x", b"\n\n<!DOCTYPE html><html>"), Some(Kind::Html));
    assert_eq!(kind("a.htm", b"plain"), Some(Kind::Html));
    assert_eq!(kind("x", b"<HTML><BODY>"), Some(Kind::Html));
    assert_eq!(
        kind("word/document.xml", b"<?xml"),
        Some(Kind::Xml(XmlPart::Word))
    );
    assert_eq!(
        kind("xl/worksheets/sheet3.xml", b"<?xml"),
        Some(Kind::Xml(XmlPart::Sheet))
    );
    // A fragment, as an email's body is.
    assert_eq!(kind("x", b"Hi <a href='u'>there</a>"), Some(Kind::Html));
    // Markup is text: a binary file by any of these names is not.
    assert_eq!(kind("a.html", b"PK\x03\x04\0\0\0"), None);
    assert_eq!(kind("word/document.xml", b"\x89PNG\r\n\x1a\n\0\0"), None);
    assert_eq!(kind("notes.txt", b"just words"), None);
    assert_eq!(kind("x", b""), None);
}

// ── the hyperlinks of an Office Open XML package ─────────────────────────────

#[cfg(feature = "zip")]
mod package {
    use super::*;
    use std::io::Write;

    pub(crate) fn zip_of(members: &[(&str, &str)]) -> Vec<u8> {
        let mut w = exav_unpack::zip_write::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, data) in members {
            w.start_file(name, exav_unpack::zip_write::FileOptions::default())
                .unwrap();
            w.write_all(data.as_bytes()).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    const RELS: &str = r#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="http://evil.example/login" TargetMode="External"/><Relationship Id="rId6" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/a.png"/></Relationships>"#;

    fn links(data: &[u8]) -> exav_unpack::text::Extracted {
        assert_eq!(kind("a.docx", &data), Some(Kind::Package));
        extract(Kind::Package, data, 1 << 20, &Limits::default())
    }

    #[test]
    fn a_word_hyperlink_is_its_label_and_the_target_its_rels_give() {
        let doc = r#"<w:document xmlns:w="w" xmlns:r="r"><w:body><w:p><w:r><w:t>Before</w:t></w:r><w:hyperlink r:id="rId5"><w:r><w:t>https://www.</w:t></w:r><w:r><w:t>bank.example</w:t></w:r></w:hyperlink><w:hyperlink w:anchor="top"><w:r><w:t>inside</w:t></w:r></w:hyperlink></w:p></w:body></w:document>"#;
        let data = zip_of(&[
            ("[Content_Types].xml", "<Types/>"),
            ("word/document.xml", doc),
            ("word/_rels/document.xml.rels", RELS),
        ]);
        let e = links(&data);
        assert_eq!(
            e.text,
            "https://www.bank.example (http://evil.example/login)\n"
        );
        assert_eq!(
            e.links,
            vec![(
                "https://www.bank.example".to_string(),
                "http://evil.example/login".to_string()
            )]
        );
        assert!(!e.truncated);
    }

    #[test]
    fn a_field_code_hyperlink_is_read_simple_or_complex() {
        let doc = r#"<w:document xmlns:w="w"><w:body><w:p><w:fldSimple w:instr=" HYPERLINK &quot;http://one.example/&quot; "><w:r><w:t>paypal.com</w:t></w:r></w:fldSimple></w:p><w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText> HYPERLINK "http://two.example/x" \o "tip"</w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>bank.example</w:t></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r></w:p></w:body></w:document>"#;
        let data = zip_of(&[("word/document.xml", doc)]);
        let e = links(&data);
        assert_eq!(
            e.text,
            "paypal.com (http://one.example/)\nbank.example (http://two.example/x)\n"
        );
        assert_eq!(e.links.len(), 2);
    }

    #[test]
    fn a_slide_link_is_its_run_and_a_shape_link_has_no_label() {
        let slide = r#"<p:sld xmlns:p="p" xmlns:a="a" xmlns:r="r"><p:cSld><p:spTree><p:pic><p:nvPicPr><p:cNvPr id="2" name="P"><a:hlinkClick r:id="rId5"/></p:cNvPr></p:nvPicPr></p:pic><p:sp><p:txBody><a:p><a:r><a:rPr><a:hlinkClick r:id="rId5"/></a:rPr><a:t>Sign in to bank.example</a:t></a:r><a:r><a:t> now</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#;
        let data = zip_of(&[
            ("ppt/slides/slide1.xml", slide),
            ("ppt/slides/_rels/slide1.xml.rels", RELS),
        ]);
        let e = links(&data);
        assert_eq!(
            e.text,
            "(http://evil.example/login)\nSign in to bank.example (http://evil.example/login)\n"
        );
    }

    #[test]
    fn a_sheet_link_is_labelled_by_its_display_or_its_cell() {
        let sheet = r#"<worksheet xmlns:r="r"><sheetData><row r="1"><c r="A1" t="s"><v>1</v></c><c r="B1" t="inlineStr"><is><t>inline.example</t></is></c></row></sheetData><hyperlinks><hyperlink ref="A1" r:id="rId5"/><hyperlink ref="B1:B2" r:id="rId5"/><hyperlink ref="C1" r:id="rId5" display="shown.example"/><hyperlink ref="D1" location="Sheet2!A1"/></hyperlinks></worksheet>"#;
        let shared =
            r#"<sst><si><t>zero</t></si><si><r><t>bank</t></r><r><t>.example</t></r></si></sst>"#;
        let data = zip_of(&[
            ("xl/sharedStrings.xml", shared),
            ("xl/worksheets/sheet1.xml", sheet),
            ("xl/worksheets/_rels/sheet1.xml.rels", RELS),
        ]);
        let e = links(&data);
        assert_eq!(
            e.text,
            "bank.example (http://evil.example/login)\n\
             inline.example (http://evil.example/login)\n\
             shown.example (http://evil.example/login)\n"
        );
    }

    #[test]
    fn a_package_is_known_by_its_name_or_its_members() {
        let word = [
            ("[Content_Types].xml", "<Types/>"),
            ("word/document.xml", "<w:document/>"),
        ];
        let data = zip_of(&word);
        assert_eq!(kind("attachment.bin", &data), Some(Kind::Package));
        // Whatever member a writer puts first.
        let props_first = zip_of(&[&[("docProps/app.xml", "<Properties/>")][..], &word].concat());
        for name in ["x.zip", "", "attachment.bin"] {
            assert_eq!(kind(name, &props_first), Some(Kind::Package), "{name:?}");
        }
        let other = zip_of(&[("readme.txt", "hi")]);
        assert_eq!(kind("a.zip", &other), None);
        assert_eq!(kind("a.xlsx", &other), Some(Kind::Package));
        // The names of parts written in a member are not members.
        let quoted = zip_of(&[("notes.txt", "[Content_Types].xml word/document.xml")]);
        assert_eq!(kind("a.zip", &quoted), None);
        // A descriptor with no main part is another kind of package.
        let descriptor = zip_of(&[("[Content_Types].xml", "<Types/>")]);
        assert_eq!(kind("a.zip", &descriptor), None);
        // A package with no links has no text.
        assert_eq!(links(&other).text, "");
    }

    #[test]
    fn a_package_past_the_limits_is_cut() {
        let doc = r#"<w:document xmlns:w="w" xmlns:r="r"><w:hyperlink r:id="rId5"><w:t>x</w:t></w:hyperlink></w:document>"#;
        let data = zip_of(&[
            ("word/document.xml", doc),
            ("word/_rels/document.xml.rels", RELS),
        ]);
        let mut limits = Limits::default();
        limits.max_members = 1;
        let e = extract(Kind::Package, &data, 1 << 20, &limits);
        assert!(e.truncated);
        assert_eq!(
            e.cut.as_deref(),
            Some("the package is past a limit: file count > 1 (--max-members)")
        );
    }

    fn word_package() -> Vec<u8> {
        let doc = r#"<w:document xmlns:w="w" xmlns:r="r"><w:hyperlink r:id="rId5"><w:t>x</w:t></w:hyperlink></w:document>"#;
        zip_of(&[
            ("word/document.xml", doc),
            ("word/_rels/document.xml.rels", RELS),
        ])
    }

    #[test]
    fn a_part_over_the_object_limit_says_so() {
        let mut limits = Limits::default();
        limits.max_buffer_bytes = 150;
        let e = extract(Kind::Package, &word_package(), 1 << 20, &limits);
        assert!(e.truncated);
        assert_eq!(
            e.cut.as_deref(),
            Some(
                "the package is past a limit: member 'word/_rels/document.xml.rels' exceeds \
                 budget (--max-object-bytes or --max-extracted-bytes)"
            )
        );
    }

    /// A part whose data is damaged part way is read as far as it goes, and
    /// the text says it was cut.
    #[test]
    fn a_damaged_part_says_so() {
        let words = "<w:r><w:t>words of a paragraph that is long enough</w:t></w:r>".repeat(400);
        let doc = format!(
            r#"<w:document xmlns:w="w" xmlns:r="r"><w:hyperlink r:id="rId5">{words}</w:hyperlink></w:document>"#
        );
        let mut data = zip_of(&[
            ("word/document.xml", &doc),
            ("word/_rels/document.xml.rels", RELS),
        ]);
        // The deflate data of the first member starts after its local header.
        let at = 30 + "word/document.xml".len() + 20;
        data[at..at + 8].fill(0xff);
        let e = extract(Kind::Package, &data, 1 << 20, &Limits::default());
        assert!(e.truncated, "{e:?}");
        assert_eq!(
            e.cut.as_deref(),
            Some("a part of the package is damaged, and its text stops where its data does")
        );
    }

    #[test]
    fn a_part_that_cannot_be_decoded_says_so() {
        let mut w = exav_unpack::zip_write::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let secret = exav_unpack::zip_write::FileOptions::default().zipcrypto(b"pw");
        w.start_file("word/document.xml", secret).unwrap();
        w.write_all(b"<w:document/>").unwrap();
        w.start_file(
            "word/_rels/document.xml.rels",
            exav_unpack::zip_write::FileOptions::default(),
        )
        .unwrap();
        w.write_all(RELS.as_bytes()).unwrap();
        let data = w.finish().unwrap().into_inner();
        let e = extract(Kind::Package, &data, 1 << 20, &Limits::default());
        assert!(e.truncated);
        assert_eq!(
            e.cut.as_deref(),
            Some("a part of the package could not be read (encrypted ZIP member)")
        );
    }
}

// ── the targets of a PDF's links ─────────────────────────────────────────────

#[test]
fn the_targets_a_pdf_reader_gives_are_links_without_labels() {
    let uris = b"https://a.example/x\n#local\nhttps://b.example/\n";
    assert_eq!(kind("pdf-uris", uris), Some(Kind::Targets));
    assert_eq!(kind("uris.txt", uris), None);
    let e = extract(Kind::Targets, uris, 1 << 20, &Limits::default());
    assert_eq!(e.text, "(https://a.example/x)\n(https://b.example/)\n");
    assert_eq!(
        e.links,
        [
            (String::new(), "https://a.example/x".to_string()),
            (String::new(), "https://b.example/".to_string())
        ]
    );
}

// ── an email's headers ───────────────────────────────────────────────────────

#[cfg(feature = "email")]
#[test]
fn an_email_is_its_headers_with_display_names_and_encoded_words_decoded() {
    let msg = "Received: from x by y\r\n\
               From: =?UTF-8?B?UGF5UGFsIFNlcnZpY2U=?= <alerts@evil.example>\r\n\
               Reply-To: \"Support\" <help@other.example>\r\n\
               To: you@corp.example, \"Boss\" <boss@corp.example>\r\n\
               Subject: =?ISO-8859-1?Q?Votre_compte_est_bloqu=E9?=\r\n\
               Date: Mon, 2 Nov 2026 10:00:00 +0100\r\n\
               MIME-Version: 1.0\r\n\
               Content-Type: text/html\r\n\r\n\
               <html><body><p>Hello</p></body></html>\r\n";
    assert_eq!(kind("x", &msg.as_bytes()), Some(Kind::Email));
    let e = extract(Kind::Email, msg.as_bytes(), 1 << 20, &Limits::default());
    assert_eq!(
        e.text,
        "From: PayPal Service <alerts@evil.example>\n\
         Reply-To: Support <help@other.example>\n\
         To: you@corp.example, Boss <boss@corp.example>\n\
         Subject: Votre compte est bloqué\n\
         Date: Mon, 2 Nov 2026 10:00:00 +0100\n\
         Hello\n"
    );
}

#[cfg(feature = "email")]
#[test]
fn html_after_header_lines_is_read_as_well_as_the_headers() {
    let page = b"From: a@b.example\nTo: c@d.example\n\n<html><body><p>Pay <b>now</b> at \
                 <a href=\"https://evil.example/\">bank.example</a></p></body></html>";
    assert_eq!(kind("x.html", page), Some(Kind::Email));
    let e = extract(Kind::Email, page, 1 << 20, &Limits::default());
    assert_eq!(
        e.text,
        "From: a@b.example\nTo: c@d.example\nPay now at bank.example (https://evil.example/)\n"
    );
    assert_eq!(e.links.len(), 1);
    // A multipart message's parts are its members, not read here.
    let multi = b"From: a@b.example\nTo: c@d.example\nContent-Type: multipart/alternative; \
                  boundary=x\n\n--x\nContent-Type: text/html\n\n<p>part</p>\n--x--\n";
    let e = extract(Kind::Email, multi, 1 << 20, &Limits::default());
    assert_eq!(e.text, "From: a@b.example\nTo: c@d.example\n");
}

// ── PDF ──────────────────────────────────────────────────────────────────────

#[cfg(feature = "text-pdf")]
mod pdf {
    use super::*;
    use exav_unpack::hayro::interpret::font::{Glyph, GlyphRun};
    use exav_unpack::hayro::interpret::{
        BlendMode, ClipPath, Device, DrawMode, DrawProps, Image, ImageDrawProps, PageMemory, Paint,
        SoftMask,
    };
    use exav_unpack::hayro::syntax::Pdf;
    use exav_unpack::hayro::syntax::page::Page;
    use exav_unpack::text::{PageLacks, PdfDraw, PdfPages, PdfUnread, extract_pdf};
    use kurbo::{Affine, BezPath, Rect, Shape};
    use std::sync::Arc;

    /// A PDF of one page with the text drawn by `content`, in the font
    /// dictionary `font` (not embedded: a standard font).
    fn pdf(content: &str, font: &str) -> Vec<u8> {
        pdf_objects(content, font, "")
    }

    fn pdf_objects(content: &str, font: &str, extra: &str) -> Vec<u8> {
        let mut out = b"%PDF-1.4\n".to_vec();
        let mut offsets = Vec::new();
        let mut put = |out: &mut Vec<u8>, body: &str| {
            offsets.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n{body}\nendobj\n", offsets.len()).as_bytes());
        };
        put(&mut out, "<</Type/Catalog/Pages 2 0 R>>");
        put(&mut out, "<</Type/Pages/Kids[3 0 R]/Count 1>>");
        put(
            &mut out,
            "<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Resources<</Font<</F1 5 0 R>>>>/Contents 4 0 R>>",
        );
        put(
            &mut out,
            &format!(
                "<</Length {}>>\nstream\n{content}\nendstream",
                content.len()
            ),
        );
        put(&mut out, font);
        if !extra.is_empty() {
            put(&mut out, extra);
        }
        let xref = out.len();
        out.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", offsets.len() + 1).as_bytes(),
        );
        for o in &offsets {
            out.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(
            format!(
                "trailer\n<</Size {}/Root 1 0 R>>\nstartxref\n{xref}\n%%EOF\n",
                offsets.len() + 1
            )
            .as_bytes(),
        );
        out
    }

    const HELVETICA: &str =
        "<</Type/Font/Subtype/Type1/BaseFont/Helvetica/Encoding/WinAnsiEncoding>>";

    fn text(pdf: &[u8]) -> String {
        extract(Kind::Pdf, pdf, 1 << 20, &Limits::default()).text
    }

    #[test]
    fn the_lines_and_words_of_a_page() {
        let p = pdf(
            "BT /F1 12 Tf 72 700 Td (Hello World) Tj 0 -20 Td (Second ) Tj (line) Tj ET",
            HELVETICA,
        );
        assert_eq!(text(&p), "Hello World\nSecond line\n");
    }

    /// A one-page PDF drawing `content` in Helvetica, with Link annotations
    /// `annots` (the dictionaries of each), after an entry that is none.
    fn pdf_linking(content: &str, annots: &[&str]) -> Vec<u8> {
        let refs: String = (0..annots.len())
            .map(|i| format!("{} 0 R ", 6 + i))
            .collect();
        let mut out = format!(
            "%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n\
             2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n\
             3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Resources<</Font<</F1 5 0 R>>>>/Contents 4 0 R/Annots[null {refs}]>>endobj\n\
             4 0 obj<</Length {}>>\nstream\n{content}\nendstream\nendobj\n\
             5 0 obj{HELVETICA}endobj\n",
            content.len()
        );
        for (i, a) in annots.iter().enumerate() {
            out.push_str(&format!(
                "{} 0 obj<</Type/Annot/Subtype/Link{a}>>endobj\n",
                6 + i
            ));
        }
        out.push_str("trailer<</Root 1 0 R>>\n%%EOF\n");
        out.into_bytes()
    }

    #[test]
    fn links_past_the_cap_are_dropped_and_say_so() {
        let annot = "/Rect[0 0 612 792]/A<</S/URI/URI(https://evil.example/x)>>";
        let read = |n: usize| {
            let p = pdf_linking("BT /F1 12 Tf 72 700 Td (Visit) Tj ET", &vec![annot; n]);
            let mut limits = Limits::default();
            limits.max_page_links = MAX_LINKS as u64;
            extract(Kind::Pdf, &p, 1 << 20, &limits)
        };
        let full = read(MAX_LINKS);
        assert_eq!(full.links.len(), MAX_LINKS);
        assert!(!full.truncated);
        let over = read(MAX_LINKS + 1);
        assert_eq!(over.links.len(), MAX_LINKS);
        assert!(over.truncated && over.links_cut);
        assert!(!full.links_cut);
    }

    #[test]
    fn the_text_under_a_uri_link_is_its_label() {
        // "www.paypal.com" runs from about x = 98 to 189.
        let p = pdf_linking(
            "BT /F1 12 Tf 72 700 Td (Visit ) Tj (www.paypal.com) Tj ( today) Tj ET",
            &[
                "/Rect[96 695 190 715]/A<</S/URI/URI(https://evil.example/x)>>",
                // Over no text, and a target that is no URI.
                "/Rect[300 100 400 120]/A<</S/URI/URI(https://empty.example/)>>",
                "/Rect[96 695 190 715]/A<</S/GoTo/D[3 0 R/Fit]>>",
            ],
        );
        let e = extract(Kind::Pdf, &p, 1 << 20, &Limits::default());
        assert_eq!(
            e.links,
            [(
                "www.paypal.com".to_string(),
                "https://evil.example/x".to_string()
            )]
        );
        assert_eq!(
            e.text,
            "Visit www.paypal.com (https://evil.example/x) today\n"
        );
    }

    /// No table, and `<<` after `<<` ahead of the objects: the rebuild does
    /// not read all of them to the end.
    #[test]
    fn a_table_rebuilt_from_part_of_the_file_is_said() {
        let mut p = b"%PDF-1.4\n".to_vec();
        p.extend_from_slice(&b"<< ".repeat(100_000));
        let content = "BT /F1 12 Tf 72 700 Td (still here) Tj ET";
        for (n, body) in [
            "<</Type/Catalog/Pages 2 0 R>>",
            "<</Type/Pages/Kids[3 0 R]/Count 1>>",
            "<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Resources<</Font<</F1 5 0 R>>>>/Contents 4 0 R>>",
            &format!("<</Length {}>>\nstream\n{content}\nendstream", content.len()),
            HELVETICA,
        ]
        .iter()
        .enumerate()
        {
            p.extend_from_slice(format!("\n{} 0 obj\n{body}\nendobj", n + 1).as_bytes());
        }
        let e = extract(Kind::Pdf, &p, 1 << 20, &Limits::default());
        assert_eq!(e.text, "still here\n", "{e:?}");
        assert!(e.truncated);
        assert_eq!(
            e.cut.as_deref(),
            Some(
                "the cross-reference table of the PDF is damaged, and only part of the file was read to rebuild it"
            )
        );
    }

    /// The font is drawn and read with a stand-in, and that is said.
    #[test]
    fn a_font_program_that_cannot_be_read_is_said() {
        let font = "<</Type/Font/Subtype/Type1/BaseFont/Broken/FontDescriptor<</Type/FontDescriptor\
                    /FontName/Broken/Flags 32/FontFile 6 0 R>>>>";
        let program = "<</Length 7>>\nstream\nnothing\nendstream";
        let p = pdf_objects("BT /F1 12 Tf 72 700 Td (stand-in) Tj ET", font, program);
        let e = extract(Kind::Pdf, &p, 1 << 20, &Limits::default());
        assert_eq!(e.text, "stand-in\n");
        assert!(e.truncated);
        assert_eq!(
            e.cut.as_deref(),
            Some("a font of page 1 of the PDF could not be read, so its text is not to be trusted")
        );
    }

    #[test]
    fn a_font_that_is_not_there_is_said() {
        let p = pdf("BT /F9 12 Tf 72 700 Td (stand-in) Tj ET", HELVETICA);
        let e = extract(Kind::Pdf, &p, 1 << 20, &Limits::default());
        assert_eq!(e.text, "stand-in\n");
        assert!(e.truncated);
        assert_eq!(
            e.cut.as_deref(),
            Some("a font of page 1 of the PDF could not be read, so its text is not to be trusted")
        );
    }

    /// Where a glyph's shape ends is not where the next one is: a period of a
    /// fixed-width font, a glyph the reader has no shape for, a Type 3 one.
    #[test]
    fn a_word_is_told_by_the_widths_of_the_font() {
        let courier = "<</Type/Font/Subtype/Type1/BaseFont/Courier/Encoding/WinAnsiEncoding>>";
        let p = pdf("BT /F1 12 Tf 72 700 Td (evil.example a) Tj ET", courier);
        assert_eq!(text(&p), "evil.example a\n");

        let map = "beginbfchar <0001> <0062> <0002> <0061> <0003> <0064> <0004> <0021> endbfchar";
        let map = stream_object(
            "",
            &format!("1 begincodespacerange <0000> <FFFF> endcodespacerange 4 {map}"),
        );
        let composite = "<</Type/Font/Subtype/Type0/BaseFont/NotThere/Encoding/Identity-H\
             /ToUnicode 6 0 R/DescendantFonts[<</Type/Font/Subtype/CIDFontType2/BaseFont/NotThere\
             /CIDSystemInfo<</Registry(Adobe)/Ordering(Identity)/Supplement 0>>/DW 800>>]>>";
        let show = "BT /F1 12 Tf 72 700 Td [<000100020003> -400 <0004>] TJ ET";
        assert_eq!(text(&pdf_objects(show, composite, &map)), "bad !\n");

        let glyph = stream_object("", "900 0 0 0 100 100 d1 0 0 100 100 re f");
        let type_3 = "<</Type/Font/Subtype/Type3/FontBBox[0 0 900 900]/FontMatrix[.001 0 0 .001 0 0]\
             /CharProcs<</b 6 0 R/a 6 0 R/d 6 0 R>>/Encoding<</Differences[97/a/b 100/d]>>\
             /FirstChar 97/LastChar 100/Widths[900 900 900 900]/Resources<<>>>>";
        let show = "BT /F1 12 Tf 72 700 Td [(bad) -400 (bad)] TJ ET";
        assert_eq!(text(&pdf_objects(show, type_3, &glyph)), "bad bad\n");
    }

    /// The way text goes on the page is that of its glyphs.
    #[test]
    fn turned_text_is_read_in_lines_and_words() {
        for matrix in [
            ".7 .7 -.7 .7 100 100",
            "0 1 -1 0 100 100",
            "0 -1 1 0 100 500",
        ] {
            let content = format!(
                "BT /F1 12 Tf {matrix} Tm [(evil.exa) 5 (mple) -300 (now)] TJ 0 -20 Td (more) Tj ET"
            );
            let p = pdf(&content, HELVETICA);
            assert_eq!(text(&p), "evil.example now\nmore\n", "{matrix}");
        }
    }

    #[test]
    fn a_kerned_word_stays_whole_and_a_gap_is_a_space() {
        let p = pdf(
            "BT /F1 12 Tf 72 700 Td [(W) 80 (ord) -600 (next)] TJ ET",
            HELVETICA,
        );
        assert_eq!(text(&p), "Word next\n");
    }

    #[test]
    fn the_fonts_to_unicode_map_decides_what_the_codes_are() {
        // Code 0x41 is shown as "Z" by the font's own map.
        let cmap = "/CIDInit /ProcSet findresource begin 12 dict begin begincmap 1 begincodespacerange <00> <FF> endcodespacerange 1 beginbfchar <41> <005A> endbfchar endcmap";
        let font = "<</Type/Font/Subtype/Type1/BaseFont/Helvetica/ToUnicode 6 0 R>>";
        let extra = format!("<</Length {}>>\nstream\n{cmap}\nendstream", cmap.len());
        let p = pdf_objects("BT /F1 12 Tf 72 700 Td (AAB) Tj ET", font, &extra);
        assert_eq!(text(&p), "ZZB\n");
    }

    #[test]
    fn a_flate_stream_is_read_and_a_bomb_is_cut_not_read() {
        use std::io::Write;
        let content = "BT /F1 12 Tf 72 700 Td (compressed text) Tj ET";
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(content.as_bytes()).unwrap();
        let z = z.finish().unwrap();
        // A page, its content stream deflated.
        let mut out = b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Resources<</Font<</F1 5 0 R>>>>/Contents 4 0 R>>endobj\n".to_vec();
        out.extend_from_slice(
            format!(
                "4 0 obj<</Length {}/Filter/FlateDecode>>\nstream\n",
                z.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(&z);
        out.extend_from_slice(
            format!(
                "\nendstream\nendobj\n5 0 obj{HELVETICA}endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n"
            )
            .as_bytes(),
        );
        assert_eq!(text(&out), "compressed text\n");

        // 64 MiB of spaces in a 64 KiB stream, against a 1 MiB limit.
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        let chunk = vec![b' '; 1 << 20];
        for _ in 0..64 {
            z.write_all(&chunk).unwrap();
        }
        let z = z.finish().unwrap();
        let mut bomb = b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 9 9]/Contents 4 0 R>>endobj\n".to_vec();
        bomb.extend_from_slice(
            format!(
                "4 0 obj<</Length {}/Filter/FlateDecode>>\nstream\n",
                z.len()
            )
            .as_bytes(),
        );
        bomb.extend_from_slice(&z);
        bomb.extend_from_slice(b"\nendstream\nendobj\ntrailer<</Root 1 0 R>>\n%%EOF\n");
        let mut limits = Limits::default();
        limits.max_buffer_bytes = 1 << 20;
        let e = extract(Kind::Pdf, &bomb, 1 << 20, &limits);
        assert!(e.truncated, "a stream past the limit is cut");
        assert!(e.text.is_empty());
        assert_eq!(
            e.cut.as_deref(),
            Some(
                "the PDF is past a limit: pdf stream 4 0 is larger than --max-object-bytes 1048576"
            )
        );
    }

    #[test]
    fn an_image_that_declares_a_size_hayro_would_allocate_is_not_read() {
        // hayro sizes its buffers by the dictionary: a 100000 by 100000 JBIG2
        // image in a 123 KB file took it 8.9 GB.
        let image = |w: u32, h: u32| {
            let content = "BT /F1 12 Tf 72 700 Td (visible words) Tj ET /Im0 Do";
            format!(
                "%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n\
                 3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Resources<</Font<</F1 5 0 R>>/XObject<</Im0 6 0 R>>>>/Contents 4 0 R>>endobj\n\
                 4 0 obj<</Length {}>>\nstream\n{content}\nendstream\nendobj\n\
                 5 0 obj<</Type/Font/Subtype/Type1/BaseFont/Helvetica/Encoding/WinAnsiEncoding>>endobj\n\
                 6 0 obj<</Type/XObject/Subtype/Image/Width {w}/Height {h}/ColorSpace/DeviceGray/BitsPerComponent 8/Length 4>>\nstream\nabcd\nendstream\nendobj\n\
                 trailer<</Root 1 0 R>>\n%%EOF\n",
                content.len()
            )
            .into_bytes()
        };
        let big = extract(
            Kind::Pdf,
            &image(100_000, 100_000),
            1 << 20,
            &Limits::default(),
        );
        assert!(big.truncated && big.text.is_empty(), "{big:?}");
        assert_eq!(
            big.cut.as_deref(),
            Some(
                "a picture of the PDF declares more than 134,217,728 pixels, a share of \
                 --max-object-bytes"
            )
        );
        // An ordinary image is no reason to refuse the page.
        let small = extract(Kind::Pdf, &image(640, 480), 1 << 20, &Limits::default());
        assert!(!small.truncated);
        assert_eq!(small.text, "visible words\n");

        // The bound is one pixel for two bytes of `--max-object-bytes`: a
        // picture of 4 million pixels is read at the default and past an
        // object limit of 4 MiB, which allows 2,097,152.
        let mut limits = Limits::default();
        limits.max_buffer_bytes = 4 << 20;
        let mid = image(2000, 2000);
        assert!(!extract(Kind::Pdf, &mid, 1 << 20, &Limits::default()).truncated);
        let held = extract(Kind::Pdf, &mid, 1 << 20, &limits);
        assert!(held.truncated && held.text.is_empty(), "{held:?}");
        assert_eq!(
            held.cut.as_deref(),
            Some(
                "a picture of the PDF declares more than 2,097,152 pixels, a share of \
                 --max-object-bytes"
            )
        );
        // The same picture, a little under the bound of a 16 MiB limit.
        limits.max_buffer_bytes = 16 << 20;
        assert!(!extract(Kind::Pdf, &mid, 1 << 20, &limits).truncated);
    }

    /// A PDF whose page content is `stream`, with `filter`.
    fn pdf_with_stream(filter: &str, stream: &[u8]) -> Vec<u8> {
        let mut v = format!(
            "%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n\
             3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 9 9]/Contents 4 0 R>>endobj\n\
             4 0 obj<</Length {}/Subtype/Image/Filter/{filter}>>\nstream\n",
            stream.len()
        )
        .into_bytes();
        v.extend_from_slice(stream);
        v.extend_from_slice(b"\nendstream\nendobj\ntrailer<</Root 1 0 R>>\n%%EOF\n");
        v
    }

    /// Said of a page whose content is the data of a picture that passes the
    /// check of sizes.
    const NOT_CONTENT: &str = "part of the content of page 1 of the PDF could not be read";

    #[test]
    fn image_data_whose_header_declares_a_huge_page_is_not_read() {
        // A JBIG2 page information segment for 100000 by 100000 pixels: the
        // shape of the 123 KB file that took hayro 8.9 GB.
        let mut jbig2 = vec![0, 0, 0, 0, 0x30, 0x00, 0x01, 0, 0, 0, 19];
        jbig2.extend_from_slice(&100_000u32.to_be_bytes());
        jbig2.extend_from_slice(&100_000u32.to_be_bytes());
        jbig2.extend_from_slice(&[0; 11]);
        let bomb = extract(
            Kind::Pdf,
            &pdf_with_stream("JBIG2Decode", &jbig2),
            1 << 20,
            &Limits::default(),
        );
        assert!(bomb.truncated, "{bomb:?}");
        assert_eq!(
            bomb.cut.as_deref(),
            Some(
                "a picture of the PDF declares more than 134,217,728 pixels, a share of \
                 --max-object-bytes"
            )
        );
        // The same page at a size a scan has.
        let mut small = jbig2.clone();
        small[11..15].copy_from_slice(&2000u32.to_be_bytes());
        small[15..19].copy_from_slice(&3000u32.to_be_bytes());
        let ok = extract(
            Kind::Pdf,
            &pdf_with_stream("JBIG2Decode", &small),
            1 << 20,
            &Limits::default(),
        );
        assert_eq!(ok.cut.as_deref(), Some(NOT_CONTENT));

        // A JPEG of 65535 by 65535, and one of 640 by 480.
        let jpeg = |w: u16, h: u16| {
            let mut j = vec![0xff, 0xd8, 0xff, 0xc0, 0, 17, 8];
            j.extend_from_slice(&h.to_be_bytes());
            j.extend_from_slice(&w.to_be_bytes());
            j.extend_from_slice(&[3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1, 0xff, 0xd9]);
            j
        };
        assert!(
            extract(
                Kind::Pdf,
                &pdf_with_stream("DCTDecode", &jpeg(65535, 65535)),
                1 << 20,
                &Limits::default()
            )
            .truncated
        );
        assert_eq!(
            extract(
                Kind::Pdf,
                &pdf_with_stream("DCTDecode", &jpeg(640, 480)),
                1 << 20,
                &Limits::default()
            )
            .cut
            .as_deref(),
            Some(NOT_CONTENT)
        );

        // A JPEG 2000 codestream whose SIZ says 100000 by 100000.
        let mut jpx = vec![0xff, 0x4f, 0xff, 0x51, 0, 41, 0, 0];
        jpx.extend_from_slice(&100_000u32.to_be_bytes());
        jpx.extend_from_slice(&100_000u32.to_be_bytes());
        jpx.extend_from_slice(&[0; 8]);
        assert!(
            extract(
                Kind::Pdf,
                &pdf_with_stream("JPXDecode", &jpx),
                1 << 20,
                &Limits::default()
            )
            .truncated
        );
        // Image data whose header cannot be read is refused too.
        let unread = extract(
            Kind::Pdf,
            &pdf_with_stream("JBIG2Decode", b"nonsense"),
            1 << 20,
            &Limits::default(),
        );
        assert!(unread.truncated);
        assert_eq!(
            unread.cut.as_deref(),
            Some("the size of a picture of the PDF cannot be read from its data")
        );
    }

    /// A page that would make the interpreter hold more than the object limit
    /// is read in part, and says so.
    #[test]
    fn a_page_that_holds_more_than_the_object_limit_is_said() {
        let content = format!("0 0 m {} BT /F1 12 Tf (end) Tj ET", "1 1 l ".repeat(40_000));
        let data = pdf(&content, "<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>");
        let mut limits = Limits::default();
        limits.max_buffer_bytes = 1 << 20;
        let e = extract(Kind::Pdf, &data, 1 << 20, &limits);
        assert!(e.truncated, "{e:?}");
        assert_eq!(
            e.cut.as_deref(),
            Some(
                "page 1 of the PDF holds more at once than --max-object-bytes, \
                 and is read in part"
            )
        );
        let whole = extract(Kind::Pdf, &data, 1 << 20, &Limits::default());
        assert!(!whole.truncated, "{whole:?}");
    }

    /// A picture whose stream decodes past the object limit cannot be screened,
    /// and the reason names the flag.
    #[test]
    fn a_picture_stream_that_decodes_past_the_object_limit_says_so() {
        use std::io::Write;
        let page = |stream: &[u8]| {
            let mut v = format!(
                "%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n\
                 2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n\
                 3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 9 9]/Contents 4 0 R>>endobj\n\
                 4 0 obj<</Length {}/Filter[/FlateDecode/DCTDecode]>>\nstream\n",
                stream.len()
            )
            .into_bytes();
            v.extend_from_slice(stream);
            v.extend_from_slice(b"\nendstream\nendobj\ntrailer<</Root 1 0 R>>\n%%EOF\n");
            v
        };
        let cut = |stream: &[u8]| {
            let mut limits = Limits::default();
            limits.max_buffer_bytes = 1 << 20;
            let e = extract(Kind::Pdf, &page(stream), 1 << 20, &limits);
            assert!(e.truncated, "{e:?}");
            e.cut
        };
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        z.write_all(&vec![0u8; 2 << 20]).unwrap();
        assert_eq!(
            cut(&z.finish().unwrap()).as_deref(),
            Some("a picture of the PDF has a stream that decodes to more than --max-object-bytes")
        );
    }

    /// Objects that the pictures' dictionaries refer to are read within the
    /// extraction limit.
    #[test]
    fn the_objects_a_picture_refers_to_are_read_within_the_extraction_limit() {
        let file = "%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n\
                    2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n\
                    3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]>>endobj\n\
                    6 0 obj<</Type/XObject/Subtype/Image/Width 7 0 R/Height 8 0 R\
                    /ColorSpace/DeviceGray/BitsPerComponent 8/Length 4>>\n\
                    stream\nabcd\nendstream\nendobj\n\
                    7 0 obj 8 endobj\n8 0 obj 8 endobj\n";
        let mut limits = Limits::default();
        limits.max_extracted_bytes = 1;
        let e = extract(Kind::Pdf, file.as_bytes(), 1 << 20, &limits);
        assert!(e.truncated, "{e:?}");
        assert_eq!(
            e.cut.as_deref(),
            Some(
                "the objects that the pictures of the PDF refer to come to more than \
                 --max-extracted-bytes"
            )
        );
    }

    /// What the pages of a PDF hand a device: each path and glyph that has a
    /// shape, and what the reading says is missing.
    #[derive(Default)]
    struct Seen {
        unread: Vec<PdfUnread>,
        pages: Vec<SeenPage>,
    }

    #[derive(Default)]
    struct SeenPage {
        lacks: PageLacks,
        /// Each shape's bounds in the page's user space, and its colour.
        shapes: Vec<(Rect, [u8; 4])>,
    }

    impl PdfPages for Seen {
        fn open<'a>(&'a mut self, _: &'a Pdf<'a>) -> Box<dyn PdfDraw<'a> + 'a> {
            Box::new(Keep(&mut self.pages))
        }

        fn unread(&mut self, why: PdfUnread) {
            self.unread.push(why);
        }
    }

    struct Keep<'s>(&'s mut Vec<SeenPage>);

    impl<'a> PdfDraw<'a> for Keep<'_> {
        fn page(
            &mut self,
            _: usize,
            _: &Page<'a>,
        ) -> Option<(&mut dyn Device<'a>, Arc<PageMemory>)> {
            self.0.push(SeenPage::default());
            Some((self.0.last_mut()?, PageMemory::new(None)))
        }

        fn end(&mut self, _: usize, lacks: PageLacks) {
            if let Some(page) = self.0.last_mut() {
                page.lacks = lacks;
            }
        }
    }

    impl SeenPage {
        fn shape(&mut self, path: &BezPath, to: Affine, paint: &Paint<'_>) {
            if path.elements().is_empty() {
                return;
            }
            let colour = match paint {
                Paint::Color(c) => c.to_rgba().to_rgba8(),
                Paint::Pattern(_) => [0; 4],
            };
            self.shapes
                .push((to.transform_rect_bbox(path.bounding_box()), colour));
        }
    }

    impl<'a> Device<'a> for SeenPage {
        fn draw_path(&mut self, path: &BezPath, props: DrawProps<'a>, _: &DrawMode) {
            self.shape(path, props.transform, &props.paint);
        }

        fn draw_glyph_run(&mut self, run: &GlyphRun<'_, 'a>, props: DrawProps<'a>, _: &DrawMode) {
            for glyph in run.glyphs() {
                if let Glyph::Outline(g) = &**glyph {
                    let to = props.transform * glyph.transform();
                    self.shape(&g.outline(), to, &props.paint);
                }
            }
        }

        fn push_clip_path(&mut self, _: &ClipPath) {}
        fn push_transparency_group(
            &mut self,
            _: f32,
            _: Option<SoftMask<'a>>,
            _: BlendMode,
            _: bool,
            _: bool,
        ) {
        }
        fn draw_image(&mut self, _: Image<'a, '_>, _: ImageDrawProps<'a>) {}
        fn pop_clip(&mut self) {}
        fn pop_transparency_group(&mut self) {}
        fn set_hidden(&mut self, _: bool) {}
    }

    /// The pages of a PDF read with no limit, and the text.
    fn drawn(pdf: &[u8]) -> (String, Seen) {
        let mut seen = Seen::default();
        let e = extract_pdf(pdf, 1 << 20, &Limits::default(), &mut seen);
        (e.text, seen)
    }

    /// Nothing is missing of the file or of any page.
    fn nothing_missing(seen: &Seen) {
        assert!(seen.unread.is_empty(), "{:?}", seen.unread);
        for page in &seen.pages {
            assert_eq!(page.lacks, PageLacks::default());
        }
    }

    /// One interpretation gives both: the text is what it is without the
    /// drawing, and the glyphs and the rectangle are in the drawing.
    #[test]
    fn the_text_is_the_same_when_the_drawing_is_kept() {
        let p = pdf(
            "BT /F1 12 Tf 72 700 Td (Hello World) Tj ET 10 20 30 40 re f",
            HELVETICA,
        );
        let (kept, seen) = drawn(&p);
        nothing_missing(&seen);
        assert_eq!(kept, text(&p));
        assert_eq!(kept, "Hello World\n");
        assert_eq!(seen.pages.len(), 1);
        // The ten letters and the rectangle.
        assert_eq!(seen.pages[0].shapes.len(), 11);
    }

    /// The device is given the page in its user space, with the paint.
    #[test]
    fn a_rectangle_is_given_in_the_pages_user_space() {
        let p = pdf("0.5 g 10 20 30 40 re f", HELVETICA);
        let (_, seen) = drawn(&p);
        let shapes = &seen.pages[0].shapes;
        assert_eq!(shapes.len(), 1);
        assert_eq!(shapes[0].0, Rect::new(10.0, 20.0, 40.0, 60.0));
        assert_eq!(shapes[0].1, [128, 128, 128, 255]);
    }

    fn fixture(name: &str) -> Vec<u8> {
        let path = format!("{}/tests/fixtures/pdf/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
    }

    /// A one-page PDF whose page has the resources `resources` and draws
    /// `content`, with `objects` (bodies) as objects 5 and up.
    fn pdf_with(resources: &str, content: &str, objects: &[String]) -> Vec<u8> {
        let mut out = format!(
            "%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n\
             2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n\
             3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Resources<<{resources}>>\
             /Contents 4 0 R>>endobj\n\
             4 0 obj<</Length {}>>\nstream\n{content}\nendstream\nendobj\n",
            content.len()
        );
        for (i, body) in objects.iter().enumerate() {
            out.push_str(&format!("{} 0 obj{body}endobj\n", 5 + i));
        }
        out.push_str("trailer<</Root 1 0 R>>\n%%EOF\n");
        out.into_bytes()
    }

    fn stream_object(dict: &str, data: &str) -> String {
        format!(
            "<<{dict}/Length {}>>\nstream\n{data}\nendstream\n",
            data.len()
        )
    }

    /// One page with "Hello World" and a rectangle, written by `qpdf --encrypt
    /// "" owner N` (qpdf 12.2): RC4 with 40 and 128 bits, AES with 128 (also
    /// with its objects in an object stream) and 256. The user password is
    /// empty, so any reader opens them.
    #[cfg(feature = "decrypt")]
    #[test]
    fn an_encrypted_pdf_that_opens_with_the_empty_password_is_read() {
        for name in [
            "page_rc4_40.pdf",
            "page_rc4_128.pdf",
            "page_aes_128.pdf",
            "page_aes_256.pdf",
            "page_objstm_aes_128.pdf",
        ] {
            let p = fixture(name);
            assert_eq!(text(&p), "Hello World\n", "{name}");
            let (kept, seen) = drawn(&p);
            assert_eq!(kept, "Hello World\n", "{name}");
            // The ten letters and the rectangle.
            assert_eq!(seen.pages[0].shapes.len(), 11, "{name}");
        }
    }

    /// The bytes `/Encrypt` in a page's words do not make a PDF encrypted.
    #[test]
    fn a_pdf_that_names_the_encrypt_entry_in_its_text_is_read() {
        let p = pdf(
            "BT /F1 12 Tf 72 700 Td (the /Encrypt entry) Tj ET",
            HELVETICA,
        );
        let (text, seen) = drawn(&p);
        nothing_missing(&seen);
        assert_eq!(text, "the /Encrypt entry\n");
    }

    fn read(pdf: &[u8]) -> exav_unpack::text::Extracted {
        extract(Kind::Pdf, pdf, 1 << 20, &Limits::default())
    }

    #[cfg(feature = "decrypt")]
    #[test]
    fn a_pdf_with_a_user_password_is_read_with_it() {
        use exav_unpack::text::Access;
        let user = fixture("page_user_password_aes_256.pdf");
        let limits = Limits::default();
        let passwords = ["other".to_string(), "user".to_string()];
        let access = Access {
            limits: &limits,
            passwords: &passwords,
        };
        let read = extract(Kind::Pdf, &user, 1 << 20, access);
        assert_eq!((read.text.as_str(), read.cut), ("Hello World\n", None));
    }

    /// An operator with operands missing or in excess is passed over.
    #[test]
    fn text_after_a_malformed_operator_is_read() {
        let many = "0 ".repeat(34) + "n";
        let names = "/a ".repeat(34) + "n";
        // Where drawing gives the content up.
        let paths = "m ".repeat(20);
        let bads = ["m", "1 l", "re", ">>", &many, &names, &paths];
        for bad in bads {
            let p = pdf(&format!("{bad} BT /F1 12 Tf (after) Tj ET"), HELVETICA);
            let read = read(&p);
            assert_eq!((read.text.as_str(), read.cut), ("after\n", None), "{bad}");
        }
    }

    #[test]
    fn content_that_is_given_up_is_said_and_the_next_page_is_read() {
        let noise = "<zz ".repeat(200);
        let content = |s: &str| format!("<</Length {}>>stream\n{s}\nendstream", s.len());
        let show = |s: &str| format!("BT /F1 12 Tf ({s}) Tj ET");
        let page = |c: u32| {
            format!(
                "<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents {c} 0 R\
                 /Resources<</Font<</F1 7 0 R>>>>>>"
            )
        };
        let objects = [
            "<</Type/Catalog/Pages 2 0 R>>".to_string(),
            "<</Type/Pages/Kids[3 0 R 4 0 R]/Count 2>>".to_string(),
            page(5),
            page(6),
            content(&format!("{} {noise} {}", show("one"), show("lost"))),
            content(&show("two")),
            HELVETICA.to_string(),
        ];
        let read = read(&whole(&objects, ""));
        assert_eq!(read.text, "one\ntwo\n");
        assert_eq!(read.cut.as_deref(), Some(NOT_CONTENT));
    }

    /// A PDF of `objects`, numbered from 1, the first its catalog.
    fn whole(objects: &[String], tail: &str) -> Vec<u8> {
        let mut out = String::from("%PDF-1.7\n");
        for (i, body) in objects.iter().enumerate() {
            out.push_str(&format!("{} 0 obj\n{body}\nendobj\n", i + 1));
        }
        out.push_str(&format!("{tail}trailer<</Root 1 0 R>>\n%%EOF\n"));
        out.into_bytes()
    }

    /// What a stamp or a form field shows is text of the page.
    #[test]
    fn the_text_of_an_annotation_s_appearance_is_read() {
        let p = whole(
            &[
                "<</Type/Catalog/Pages 2 0 R>>".into(),
                "<</Type/Pages/Kids[3 0 R]/Count 1>>".into(),
                "<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R\
                 /Resources<</Font<</F1 5 0 R>>>>/Annots[null 6 0 R]>>"
                    .into(),
                "<</Length 36>>stream\nBT /F1 12 Tf 9 700 Td (page) Tj ET   \nendstream".into(),
                HELVETICA.into(),
                "<</Type/Annot/Subtype/FreeText/Rect[0 0 200 50]/AP<</N 7 0 R>>>>".into(),
                "<</Type/XObject/Subtype/Form/BBox[0 0 200 50]\
                 /Resources<</Font<</F1 5 0 R>>>>/Length 34>>stream\n\
                 BT /F1 12 Tf 5 5 Td (stamp) Tj ET \nendstream"
                    .into(),
            ],
            "",
        );
        assert_eq!(text(&p), "page\nstamp\n");
    }

    /// A note and a form field with no appearance are drawn by the viewer: their
    /// contents and value are text of the page. A hidden one is not.
    #[test]
    fn the_text_of_notes_and_fields_with_no_appearance_is_read() {
        let p = whole(
            &[
                "<</Type/Catalog/Pages 2 0 R>>".into(),
                "<</Type/Pages/Kids[3 0 R]/Count 1>>".into(),
                "<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R\
                 /Resources<</Font<</F1 5 0 R>>>>/Annots[6 0 R 7 0 R 9 0 R]>>"
                    .into(),
                "<</Length 36>>stream\nBT /F1 12 Tf 9 700 Td (page) Tj ET   \nendstream".into(),
                HELVETICA.into(),
                "<</Type/Annot/Subtype/Text/Rect[0 0 20 20]/Contents(a note)>>".into(),
                "<</Type/Annot/Subtype/Widget/Rect[0 40 200 60]/Parent 8 0 R>>".into(),
                "<</FT/Tx/T(name)/V(a value)/Kids[7 0 R]>>".into(),
                "<</Type/Annot/Subtype/Text/Rect[0 0 20 20]/F 2/Contents(hidden)>>".into(),
            ],
            "",
        );
        assert_eq!(text(&p), "page\na note\na value\n");
    }

    /// A sticky note's appearance is its icon, so its contents are read all the
    /// same.
    #[test]
    fn the_text_of_a_sticky_note_with_an_icon_of_its_own_is_read() {
        let p = whole(
            &[
                "<</Type/Catalog/Pages 2 0 R>>".into(),
                "<</Type/Pages/Kids[3 0 R]/Count 1>>".into(),
                "<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Annots[4 0 R]>>".into(),
                "<</Type/Annot/Subtype/Text/Rect[0 0 20 20]/Contents(a note)/AP<</N 5 0 R>>>>"
                    .into(),
                "<</Type/XObject/Subtype/Form/BBox[0 0 20 20]/Length 2>>stream\n \nendstream"
                    .into(),
            ],
            "",
        );
        assert_eq!(text(&p), "a note\n");
    }

    /// Notes named again and again are read as far as the extraction limit goes,
    /// and the text is said to be cut there.
    #[test]
    fn notes_past_the_extraction_limit_are_said() {
        let note = "n".repeat(1000);
        let p = whole(
            &[
                "<</Type/Catalog/Pages 2 0 R>>".into(),
                "<</Type/Pages/Kids[3 0 R]/Count 1>>".into(),
                format!(
                    "<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Annots[{}]>>",
                    "4 0 R ".repeat(100)
                ),
                format!("<</Type/Annot/Subtype/Text/Rect[0 0 20 20]/Contents({note})>>"),
            ],
            "",
        );
        let within = |max_extracted_bytes| {
            let mut limits = Limits::default();
            limits.max_extracted_bytes = max_extracted_bytes;
            extract(Kind::Pdf, &p, 1 << 20, &limits)
        };
        assert_eq!(within(1 << 20).cut, None);
        let cut = within(50_000);
        assert!(cut.text.contains(&note));
        let why = cut.cut.expect("said");
        assert!(why.contains("--max-extracted-bytes"), "{why}");
    }

    /// The widgets of a field share its list of choices: each reading of the
    /// list counts, empty choices included.
    #[test]
    fn a_list_of_choices_shared_by_many_widgets_counts_each_time() {
        let form = |widgets: usize, choices: usize| {
            whole(
                &[
                    "<</Type/Catalog/Pages 2 0 R>>".into(),
                    "<</Type/Pages/Kids[3 0 R]/Count 1>>".into(),
                    format!(
                        "<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Annots[{}]>>",
                        "4 0 R ".repeat(widgets)
                    ),
                    "<</Type/Annot/Subtype/Widget/Rect[0 0 20 20]/Parent 5 0 R>>".into(),
                    format!("<</FT/Ch/V[(one){}(two)]>>", "()".repeat(choices)),
                ],
                "",
            )
        };
        let within = |p: &[u8]| {
            let mut limits = Limits::default();
            limits.max_extracted_bytes = 1 << 20;
            extract(Kind::Pdf, p, 1 << 20, &limits)
        };
        let few = within(&form(2, 2));
        assert_eq!((few.text.as_str(), few.cut), ("one\ntwo\none\ntwo\n", None));
        let cut = within(&form(200, 4_000));
        assert!(cut.text.starts_with("one\ntwo\n"));
        let why = cut.cut.expect("said");
        assert!(why.contains("--max-extracted-bytes"), "{why}");
    }

    /// Object streams whose length is each in the next one: reading the first
    /// reads them all, one inside the other. Run on a small stack, which
    /// reading them without a bound overflows.
    #[test]
    fn object_streams_that_need_each_other_are_followed_a_few_deep() {
        const N: usize = 3_000;
        const FIRST: usize = 10;
        let length_of = |i: usize| FIRST + N + i;
        let mut out = b"%PDF-1.7\n".to_vec();
        // The type, and the place in the file or the object stream.
        let mut table = vec![(0u8, 0usize); length_of(N)];
        let mut put = |out: &mut Vec<u8>, number: usize, body: String| {
            table[number] = (1, out.len());
            out.extend_from_slice(format!("{number} 0 obj\n{body}\nendobj\n").as_bytes());
        };
        let content = "BT /F1 12 Tf (deep) Tj ET";
        put(&mut out, 1, "<</Type/Catalog/Pages 2 0 R>>".into());
        put(&mut out, 2, "<</Type/Pages/Kids[3 0 R]/Count 1>>".into());
        put(
            &mut out,
            3,
            "<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R\
             /Resources<</Font<</F1 5 0 R>>>>>>"
                .into(),
        );
        put(
            &mut out,
            4,
            format!(
                "<</Length {} 0 R>>stream\n{content}\nendstream",
                length_of(0)
            ),
        );
        put(&mut out, 5, HELVETICA.into());
        for i in 0..N {
            // Stream `i` holds the length of the one before it.
            let head = format!("{} 0 ", length_of(i));
            let value = if i == 0 { content.len() } else { 40 };
            let body = format!("{:<40}", format!("{head}{value}"));
            let length = if i + 1 < N {
                format!("{} 0 R", length_of(i + 1))
            } else {
                "40".into()
            };
            put(
                &mut out,
                FIRST + i,
                format!(
                    "<</Type/ObjStm/N 1/First {}/Length {length}>>stream\n{body}\nendstream",
                    head.len()
                ),
            );
        }
        for i in 0..N {
            table[length_of(i)] = (2, FIRST + i);
        }
        let start = out.len();
        let rows: String = table
            .iter()
            .map(|(kind, at)| format!("{kind:02x}{at:08x}00"))
            .collect();
        out.extend_from_slice(
            format!(
                "9 0 obj\n<</Type/XRef/Size {}/W[1 4 1]/Root 1 0 R/Filter/ASCIIHexDecode\
                 /Length {}>>stream\n{rows}>\nendstream\nendobj\nstartxref\n{start}\n%%EOF\n",
                table.len(),
                rows.len() + 1
            )
            .as_bytes(),
        );
        let read = std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(move || read(&out))
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(read.text, "deep\n");
        assert_eq!(
            read.cut.as_deref(),
            Some(
                "objects of the PDF past the reading limits were not read, and its text may \
                 be in them"
            )
        );
    }

    /// A long name, or a long dictionary, is not read again for each glyph or
    /// each instruction that names it. Without that each file takes minutes.
    #[test]
    fn long_names_and_dictionaries_are_read_once() {
        let started = std::time::Instant::now();
        let name = "a_".repeat(500_000) + "a";
        let p = pdf(
            &format!("BT /F1 1 Tf ({}) Tj ET", "a".repeat(100_000)),
            &format!(
                "<</Type/Font/Subtype/Type1/BaseFont/Helvetica\
                 /Encoding<</Differences[97/{name}]>>>>"
            ),
        );
        read(&p);
        let p = pdf(
            &format!("BT {} (words) Tj ET", "/F1 12 Tf ".repeat(200_000)),
            &format!(
                "<</Type/Font/Subtype/Type1/BaseFont/Helvetica/Junk[{}]>>",
                "0 ".repeat(2 << 20)
            ),
        );
        assert_eq!(text(&p), "words\n");
        assert!(started.elapsed().as_secs() < 30);
    }

    /// Forms and functions of a few bytes that each name the next one twice:
    /// followed one by one they are millions.
    #[test]
    fn what_a_few_objects_repeat_without_end_is_bounded_and_said() {
        let n = 40;
        let forms: Vec<String> = (0..n)
            .map(|i| {
                stream_object(
                    &format!(
                        "/Type/XObject/Subtype/Form/BBox[0 0 9 9]\
                         /Resources<</XObject<</X {} 0 R>>>>",
                        6 + i
                    ),
                    if i + 1 < n {
                        "/X Do /X Do"
                    } else {
                        "0 0 1 1 re f"
                    },
                )
            })
            .collect();
        let p = pdf_with("/XObject<</X 5 0 R>>", "/X Do", &forms);
        let mut limits = Limits::default();
        limits.max_extracted_bytes = 1 << 20;
        let read = extract(Kind::Pdf, &p, 1 << 20, &limits);
        assert!(
            read.cut
                .as_deref()
                .is_some_and(|why| why.contains("--max-extracted-bytes")),
            "{:?}",
            read.cut
        );

        let functions: Vec<String> = (0..24)
            .map(|i| {
                if i < 23 {
                    let next = 6 + i;
                    format!(
                        "<</FunctionType 3/Domain[0 1]/Bounds[0.5]/Encode[0 1 0 1]\
                         /Functions[{next} 0 R {next} 0 R]>>"
                    )
                } else {
                    "<</FunctionType 2/Domain[0 1]/N 1/C0[0]/C1[1]>>".into()
                }
            })
            .collect();
        let p = pdf_with(
            "/ColorSpace<</S[/Separation/a/DeviceGray 5 0 R]>>",
            "/S cs 1 scn 0 0 9 9 re f",
            &functions,
        );
        let started = std::time::Instant::now();
        extract(Kind::Pdf, &p, 1 << 20, &Limits::default());
        assert!(started.elapsed().as_secs() < 20);
    }

    #[test]
    fn many_links_over_the_same_text_are_counted_and_said() {
        let content = format!("BT /F1 12 Tf 72 700 Td ({}) Tj ET", "a".repeat(4000));
        let link = "/Rect[0 0 612 792]/A<</S/URI/URI(https://a.example)>>";
        let p = pdf_linking(&content, &[link; 200]);
        let mut limits = Limits::default();
        assert_eq!(extract(Kind::Pdf, &p, 1 << 20, &limits).cut, None);
        limits.max_extracted_bytes = 1 << 18;
        let cut = extract(Kind::Pdf, &p, 1 << 20, &limits).cut;
        assert!(
            cut.as_deref()
                .is_some_and(|why| why.starts_with("the pages of the PDF, with what they draw")),
            "{cut:?}"
        );
    }

    /// Two pictures of 100 KB each before their codec, in a file of 5 KB.
    #[test]
    fn the_data_of_the_pictures_of_a_pdf_is_bounded_in_all() {
        let mut data = "12".to_string() + "0000000030000100000013";
        data += "0000000900000009";
        data += &"8100".repeat(100_000 / 128);
        data += "80";
        let picture = stream_object(
            "/Type/XObject/Subtype/Image/Width 9/Height 9\
             /Filter[/ASCIIHexDecode/RunLengthDecode/JBIG2Decode]",
            &data,
        );
        let p = pdf_with(
            "/Font<</F1 5 0 R>>",
            "BT /F1 12 Tf (words) Tj ET",
            &[HELVETICA.to_string(), picture.clone(), picture],
        );
        let mut limits = Limits::default();
        let read = extract(Kind::Pdf, &p, 1 << 20, &limits);
        assert_eq!((read.text.as_str(), read.cut), ("words\n", None));
        limits.max_extracted_bytes = 150_000;
        let read = extract(Kind::Pdf, &p, 1 << 20, &limits);
        assert_eq!(
            (read.text.as_str(), read.cut.as_deref()),
            (
                "",
                Some(
                    "the streams of the pictures of the PDF decode to more than \
                     --max-extracted-bytes"
                )
            )
        );
    }

    /// A PDF with a user password has no text, and its drawing says so.
    #[test]
    fn an_encrypted_pdf_that_does_not_open_is_not_read_and_says_so() {
        let user = fixture("page_user_password_aes_256.pdf");
        let (text, seen) = drawn(&user);
        assert_eq!(text, "");
        assert_eq!(seen.unread, [PdfUnread::Encrypted]);
    }

    /// An encryption dictionary with `/V 3` (not a published version, read as
    /// 2 by pdf.js) is read: the text and the members come from one reader.
    #[cfg(feature = "decrypt")]
    #[test]
    fn an_encrypted_pdf_of_version_3_is_read() {
        let mut v3 = fixture("page_rc4_128.pdf");
        let at = v3.windows(5).position(|w| w == b"/V 2 ").expect("/V 2");
        v3[at + 3] = b'3';
        let (text, seen) = drawn(&v3);
        nothing_missing(&seen);
        assert_eq!(text, "Hello World\n");
    }

    /// A stray byte in the hex string of `/U` is skipped, as pdf.js skips it,
    /// and the file decrypts: the one reader gives its text.
    #[cfg(feature = "decrypt")]
    #[test]
    fn an_encrypted_pdf_with_a_stray_byte_in_a_hex_string_is_read() {
        let mut p = fixture("page_aes_128.pdf");
        let at = p.windows(4).position(|w| w == b"/U <").expect("/U") + 4 + 10;
        p.insert(at, 1);
        let (text, seen) = drawn(&p);
        nothing_missing(&seen);
        assert_eq!(text, "Hello World\n");
    }

    /// The streams of an encrypted file are screened as they decrypt, not as
    /// their cipher text reads: the header of an image whose data is in
    /// object 6 (`page_image_*_aes_128.pdf`, `qpdf --encrypt "" owner 128
    /// --use-aes=y`). One declares 640 by 480 pixels, the other 65535 by
    /// 65535.
    #[cfg(feature = "decrypt")]
    #[test]
    fn the_images_of_an_encrypted_pdf_are_screened_as_they_decrypt() {
        let small = extract(
            Kind::Pdf,
            &fixture("page_image_ok_aes_128.pdf"),
            1 << 20,
            &Limits::default(),
        );
        assert!(!small.truncated, "{small:?}");
        assert_eq!(small.text, "Hello World\n");
        let huge = extract(
            Kind::Pdf,
            &fixture("page_image_huge_aes_128.pdf"),
            1 << 20,
            &Limits::default(),
        );
        assert!(huge.truncated && huge.text.is_empty(), "{huge:?}");
    }

    /// A user password with an EMPTY owner password: the empty password opens
    /// the file here as the owner's, and hayro, which tries it as the user's
    /// only (revisions 2 to 4), is given the user password the file holds. The
    /// RC4 files are `make_empty_owner.py`'s (`qpdf --show-encryption
    /// --password=` says the empty password is the owner password and the
    /// user password "pw"); the AES-256 one is qpdf's `--encrypt pw "" 256
    /// --allow-insecure`, which hayro opens by the owner password itself
    /// (revision 6).
    #[cfg(feature = "decrypt")]
    #[test]
    fn a_pdf_with_a_user_password_and_an_empty_owner_password_is_read() {
        for name in [
            "page_empty_owner_rc4_40.pdf",
            "page_empty_owner_rc4_128.pdf",
            "page_empty_owner_aes_256.pdf",
        ] {
            let p = fixture(name);
            assert_eq!(text(&p), "Hello World\n", "{name}");
            let (kept, seen) = drawn(&p);
            assert_eq!(kept, "Hello World\n", "{name}");
            assert_eq!(seen.pages[0].shapes.len(), 11, "{name}");
        }
    }

    /// An image whose `/Filter` is a reference is screened by its header as
    /// one that names its filters: object 6 is the picture, object 7 its
    /// filters, and the JPEG's header says `side` by `side` pixels.
    #[test]
    fn an_image_with_an_indirect_filter_is_screened_by_its_header() {
        let content = "BT /F1 12 Tf 72 700 Td (Hello World) Tj ET";
        let file = |side: u16| {
            let data = format!("FFD8FFC0001108{side:04X}{side:04X}03>");
            format!(
                "%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n\
                 2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n\
                 3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]\
                 /Resources<</Font<</F1 5 0 R>>>>/Contents 4 0 R>>endobj\n\
                 4 0 obj<</Length {}>>\nstream\n{content}\nendstream\nendobj\n\
                 5 0 obj{HELVETICA}endobj\n\
                 6 0 obj<</Type/XObject/Subtype/Image/Width 8/Height 8\
                 /ColorSpace/DeviceGray/BitsPerComponent 8/Filter 7 0 R/Length {}>>\n\
                 stream\n{data}\nendstream\nendobj\n\
                 7 0 obj[/ASCIIHexDecode/DCTDecode]endobj\n",
                content.len(),
                data.len()
            )
            .into_bytes()
        };
        let small = extract(Kind::Pdf, &file(8), 1 << 20, &Limits::default());
        assert!(!small.truncated, "{small:?}");
        assert_eq!(small.text, "Hello World\n");
        let huge = extract(Kind::Pdf, &file(u16::MAX), 1 << 20, &Limits::default());
        assert!(huge.truncated && huge.text.is_empty(), "{huge:?}");
    }

    /// An image whose `/Width` and `/Height` are references is screened by its
    /// dictionary as one that gives them as numbers: objects 7 and 8 are the
    /// sides, and nothing in the image's data tells its size.
    #[test]
    fn an_image_with_an_indirect_size_is_screened_by_its_dictionary() {
        let content = "BT /F1 12 Tf 72 700 Td (Hello World) Tj ET";
        let file = |side: u32| {
            format!(
                "%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n\
                 2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n\
                 3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]\
                 /Resources<</Font<</F1 5 0 R>>>>/Contents 4 0 R>>endobj\n\
                 4 0 obj<</Length {}>>\nstream\n{content}\nendstream\nendobj\n\
                 5 0 obj{HELVETICA}endobj\n\
                 6 0 obj<</Type/XObject/Subtype/Image/Width 7 0 R/Height 8 0 R\
                 /ColorSpace/DeviceGray/BitsPerComponent 8/Length 4>>\n\
                 stream\nabcd\nendstream\nendobj\n\
                 7 0 obj {side} endobj\n8 0 obj {side} endobj\n",
                content.len(),
            )
            .into_bytes()
        };
        let small = extract(Kind::Pdf, &file(8), 1 << 20, &Limits::default());
        assert!(!small.truncated, "{small:?}");
        assert_eq!(small.text, "Hello World\n");
        let huge = extract(Kind::Pdf, &file(65535), 1 << 20, &Limits::default());
        assert!(huge.truncated && huge.text.is_empty(), "{huge:?}");
    }

    /// The text of a layer hidden by default, and of a form whose own `/OC`
    /// entry hides it, is read like any other, and the page is not said to
    /// leave anything out.
    #[test]
    fn the_text_of_a_layer_hidden_by_default_is_read() {
        let catalog = "/OCProperties<</OCGs[7 0 R]/D<</OFF[7 0 R]>>>>";
        let file = |content: &str, resources: &str| {
            let mut pdf = pdf_with(
                &format!("/Font<</F1 5 0 R>>{resources}"),
                content,
                &[
                    HELVETICA.to_string(),
                    stream_object(
                        "/Type/XObject/Subtype/Form/BBox[0 0 612 792]/OC 7 0 R\
                         /Resources<</Font<</F1 5 0 R>>>>",
                        "BT /F1 12 Tf 72 600 Td (in a form) Tj ET",
                    ),
                    "<</Type/OCG/Name(hidden)>>".to_string(),
                ],
            );
            let text = String::from_utf8_lossy(&pdf).replace(
                "1 0 obj<</Type/Catalog",
                &format!("1 0 obj<<{catalog}/Type/Catalog"),
            );
            pdf.clear();
            pdf.extend_from_slice(text.as_bytes());
            pdf
        };
        let pdf = file(
            "/OC /L1 BDC BT /F1 12 Tf 72 700 Td (in a layer) Tj ET EMC\n/Fm1 Do",
            "/Properties<</L1 7 0 R>>/XObject<</Fm1 6 0 R>>",
        );
        let (text, seen) = drawn(&pdf);
        nothing_missing(&seen);
        assert_eq!(text, "in a layer\nin a form\n");
    }

    /// A content stream that the walk by headers does not see (an object the
    /// cross-reference table points into the data of another) is decoded
    /// within `--max-object-bytes` too: cut there, and said.
    #[test]
    fn a_stream_the_walk_does_not_see_is_cut_at_the_decoder_bound() {
        use std::io::Write;
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        let chunk = vec![b' '; 1 << 20];
        for _ in 0..16 {
            z.write_all(&chunk).unwrap();
        }
        let z = z.finish().unwrap();
        let mut inner = format!(
            "4 0 obj<</Length {}/Filter/FlateDecode>>\nstream\n",
            z.len()
        )
        .into_bytes();
        inner.extend_from_slice(&z);
        inner.extend_from_slice(b"\nendstream\nendobj\n");
        let mut out = b"%PDF-1.4\n".to_vec();
        let mut at = Vec::new();
        for body in [
            "<</Type/Catalog/Pages 2 0 R>>",
            "<</Type/Pages/Kids[3 0 R]/Count 1>>",
            "<</Type/Page/Parent 2 0 R/MediaBox[0 0 9 9]/Contents 4 0 R>>",
        ] {
            at.push(out.len());
            out.extend_from_slice(format!("{} 0 obj{body}endobj\n", at.len()).as_bytes());
        }
        out.extend_from_slice(format!("6 0 obj<</Length {}>>\nstream\n", inner.len()).as_bytes());
        // Object 4 sits in the data of object 6.
        at.push(out.len());
        out.extend_from_slice(&inner);
        out.extend_from_slice(b"\nendstream\nendobj\n");
        let xref = out.len();
        out.extend_from_slice(b"xref\n0 5\n0000000000 65535 f \n");
        for o in &at {
            out.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(
            format!("trailer<</Size 5/Root 1 0 R>>\nstartxref\n{xref}\n%%EOF\n").as_bytes(),
        );
        let mut limits = Limits::default();
        limits.max_buffer_bytes = 1 << 20;
        let e = extract(Kind::Pdf, &out, 1 << 20, &limits);
        assert!(e.truncated, "{e:?}");
        assert_eq!(
            e.cut.as_deref(),
            Some("a stream of the PDF decodes to more than --max-object-bytes")
        );
    }

    #[test]
    fn what_is_not_a_pdf_has_no_text_and_does_not_panic() {
        for data in [
            &b""[..],
            b"%PDF-",
            b"%PDF-1.4\n1 0 obj<<>>endobj",
            b"%PDF-1.4 garbage \xff\xfe\x00",
        ] {
            let e = extract(Kind::Pdf, data, 1 << 20, &Limits::default());
            assert!(e.text.is_empty());
        }
    }
}
