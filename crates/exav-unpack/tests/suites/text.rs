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
    /// `annots` (the dictionaries of each).
    fn pdf_linking(content: &str, annots: &[&str]) -> Vec<u8> {
        let refs: String = (0..annots.len())
            .map(|i| format!("{} 0 R ", 6 + i))
            .collect();
        let mut out = format!(
            "%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n\
             2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n\
             3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Resources<</Font<</F1 5 0 R>>>>/Contents 4 0 R/Annots[{refs}]>>endobj\n\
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
             4 0 obj<</Length {}/Filter/{filter}>>\nstream\n",
            stream.len()
        )
        .into_bytes();
        v.extend_from_slice(stream);
        v.extend_from_slice(b"\nendstream\nendobj\ntrailer<</Root 1 0 R>>\n%%EOF\n");
        v
    }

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
        assert!(!ok.truncated, "{ok:?}");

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
        assert!(
            !extract(
                Kind::Pdf,
                &pdf_with_stream("DCTDecode", &jpeg(640, 480)),
                1 << 20,
                &Limits::default()
            )
            .truncated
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

    /// The drawings of a PDF's pages, read as `extract_drawn` does with no
    /// limit: each page's number and scene, and the text.
    fn drawn(pdf: &[u8]) -> (String, Vec<(usize, exav_unpack::Scene)>) {
        use exav_unpack::text::{Drawing, extract_drawn};
        let mut pages = Vec::new();
        let mut keep = |number: usize, scene: exav_unpack::Scene| {
            pages.push((number, scene));
            true
        };
        let mut drawing = Drawing::new(&mut keep);
        let e = extract_drawn(Kind::Pdf, pdf, 1 << 20, &Limits::default(), &mut drawing);
        assert!(drawing.gaps.is_empty(), "{:?}", drawing.gaps);
        (e.text, pages)
    }

    /// One interpretation gives both: the text is what it is without the
    /// drawing, and the glyphs and the rectangle are in the drawing.
    #[test]
    fn the_text_is_the_same_when_the_drawing_is_kept() {
        let p = pdf(
            "BT /F1 12 Tf 72 700 Td (Hello World) Tj ET 10 20 30 40 re f",
            HELVETICA,
        );
        let (kept, pages) = drawn(&p);
        assert_eq!(kept, text(&p));
        assert_eq!(kept, "Hello World\n");
        assert_eq!(pages.len(), 1);
        // The ten letters and the rectangle.
        assert_eq!(pages[0].1.fills.len(), 11);
    }

    /// A page is drawn as a person sees it: from the top left, in the units of
    /// the page, in the grey of its paint.
    #[test]
    fn a_rectangle_is_a_shape_in_the_pages_own_space() {
        let p = pdf("0.5 g 10 20 30 40 re f", HELVETICA);
        let (_, pages) = drawn(&p);
        let scene = &pages[0].1;
        assert_eq!(scene.bounds, [0.0, 0.0, 612.0, 792.0]);
        assert_eq!(scene.fills.len(), 1);
        assert_eq!(scene.fills[0].grey, 128);
        let fill = &scene.fills[0];
        let points: Vec<[f32; 2]> = scene
            .contours(fill.contours.clone())
            .flatten()
            .copied()
            .collect();
        let xs = points.iter().map(|p| p[0]);
        let ys = points.iter().map(|p| p[1]);
        assert_eq!(xs.clone().fold(f32::MAX, f32::min), 10.0);
        assert_eq!(xs.fold(f32::MIN, f32::max), 40.0);
        // 792 - 60 to 792 - 20.
        assert_eq!(ys.clone().fold(f32::MAX, f32::min), 732.0);
        assert_eq!(ys.fold(f32::MIN, f32::max), 772.0);
    }

    fn fixture(name: &str) -> Vec<u8> {
        let path = format!("{}/tests/fixtures/pdf/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
    }

    /// The text of a PDF, and what its drawing could not give.
    fn gaps(pdf: &[u8]) -> (String, Vec<exav_unpack::Gap>) {
        use exav_unpack::text::{Drawing, extract_drawn};
        let mut keep = |_: usize, _: exav_unpack::Scene| true;
        let mut drawing = Drawing::new(&mut keep);
        let e = extract_drawn(Kind::Pdf, pdf, 1 << 20, &Limits::default(), &mut drawing);
        (e.text, drawing.gaps)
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

    /// The gaps of the pages of `pdf`, drawn on a thread with half the stack of
    /// a Windows main thread, the smallest a scan runs on. Nesting that is not
    /// bounded overflows it and ends the test binary.
    fn page_gaps_on_a_small_stack(pdf: Vec<u8>) -> Vec<exav_unpack::Gap> {
        use exav_unpack::text::{Drawing, extract_drawn};
        std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(move || {
                let mut found = Vec::new();
                {
                    let mut keep = |_: usize, scene: exav_unpack::Scene| {
                        found.extend(scene.gaps);
                        true
                    };
                    let mut drawing = Drawing::new(&mut keep);
                    extract_drawn(Kind::Pdf, &pdf, 1 << 20, &Limits::default(), &mut drawing);
                }
                found
            })
            .unwrap()
            .join()
            .unwrap()
    }

    /// A Type 3 glyph that shows text in its own font, which its program finds
    /// among the page's fonts: each level draws the glyph again.
    #[test]
    fn a_type_3_glyph_that_shows_itself_is_not_followed_without_end() {
        let font = "<</Type/Font/Subtype/Type3/FontBBox[0 0 1000 1000]\
                    /FontMatrix[0.001 0 0 0.001 0 0]/CharProcs<</g 6 0 R>>\
                    /Encoding<</Type/Encoding/Differences[97/g]>>\
                    /FirstChar 97/LastChar 97/Widths[1000]>>";
        let objects = [
            font.to_string(),
            stream_object("", "1000 0 d0 BT /F1 4 Tf (a) Tj ET"),
        ];
        let p = pdf_with(
            "/Font<</F1 5 0 R>>",
            "BT /F1 4 Tf 60 100 Td (a) Tj ET",
            &objects,
        );
        assert_eq!(page_gaps_on_a_small_stack(p), [exav_unpack::Gap::Nesting]);
    }

    /// Patterns whose cells are painted with the next one: a chain of
    /// distinct objects, as hayro does not follow a reference back to an object
    /// it is reading.
    #[test]
    fn tiling_patterns_nested_deeper_than_the_reader_follows_are_not_followed() {
        let n = 200;
        let objects: Vec<String> = (0..n)
            .map(|i| {
                let (resources, content) = if i + 1 < n {
                    (
                        format!("/Resources<</Pattern<</P1 {} 0 R>>>>", 6 + i),
                        "/Pattern cs /P1 scn 10 10 30 30 re f",
                    )
                } else {
                    (String::new(), "10 10 30 30 re f")
                };
                stream_object(
                    &format!(
                        "/Type/Pattern/PatternType 1/PaintType 1/TilingType 1\
                         /BBox[0 0 50 50]/XStep 50/YStep 50{resources}"
                    ),
                    content,
                )
            })
            .collect();
        let p = pdf_with(
            "/Pattern<</P1 5 0 R>>",
            "/Pattern cs /P1 scn 10 10 30 30 re f",
            &objects,
        );
        assert_eq!(page_gaps_on_a_small_stack(p), [exav_unpack::Gap::Nesting]);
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
            let (kept, pages) = drawn(&p);
            assert_eq!(kept, "Hello World\n", "{name}");
            // The ten letters and the rectangle.
            assert_eq!(pages[0].1.fills.len(), 11, "{name}");
        }
    }

    /// The bytes `/Encrypt` in a page's words do not make a PDF encrypted.
    #[test]
    fn a_pdf_that_names_the_encrypt_entry_in_its_text_is_read() {
        let p = pdf(
            "BT /F1 12 Tf 72 700 Td (the /Encrypt entry) Tj ET",
            HELVETICA,
        );
        assert_eq!(gaps(&p), ("the /Encrypt entry\n".to_string(), vec![]));
    }

    /// A PDF with a user password has no text, and its drawing says so; so does
    /// one whose encryption dictionary names a version (`/V 3`) that this crate
    /// opens and hayro does not.
    #[test]
    fn an_encrypted_pdf_that_does_not_open_is_not_read_and_says_so() {
        use exav_unpack::Gap;
        let user = fixture("page_user_password_aes_256.pdf");
        assert_eq!(gaps(&user), (String::new(), vec![Gap::Encrypted]));

        let mut v3 = fixture("page_rc4_128.pdf");
        let at = v3.windows(5).position(|w| w == b"/V 2 ").expect("/V 2");
        v3[at + 3] = b'3';
        assert_eq!(gaps(&v3), (String::new(), vec![Gap::Encrypted]));
    }

    /// A stray byte in the hex string of `/U` is skipped by this crate (as
    /// pdf.js skips it) and the file decrypts. hayro does not read the string,
    /// so it does not read the encryption dictionary and opens the file as a
    /// plain one, with cipher text for what the pages show: not read, and the
    /// drawing says so.
    #[cfg(feature = "decrypt")]
    #[test]
    fn an_encrypted_pdf_whose_dictionary_hayro_cannot_read_is_not_read_and_says_so() {
        use exav_unpack::Gap;
        let mut p = fixture("page_aes_128.pdf");
        let at = p.windows(4).position(|w| w == b"/U <").expect("/U") + 4 + 10;
        p.insert(at, 1);
        assert_eq!(gaps(&p), (String::new(), vec![Gap::Unopened]));
        let e = extract(Kind::Pdf, &p, 1 << 20, &Limits::default());
        assert!(e.truncated && e.text.is_empty(), "{e:?}");
        assert_eq!(
            e.cut.as_deref(),
            Some("the encryption of the PDF could not be read, so its text is cipher text")
        );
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
            let (kept, pages) = drawn(&p);
            assert_eq!(kept, "Hello World\n", "{name}");
            assert_eq!(pages[0].1.fills.len(), 11, "{name}");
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
