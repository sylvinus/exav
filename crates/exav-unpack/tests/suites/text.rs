//! The text a reader sees in HTML and in the XML parts of Office and
//! OpenDocument files.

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
    // exav-render reads the text of a PDF.
    assert_eq!(kind("x", b"%PDF-1.7\n"), None);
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
