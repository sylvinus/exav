//! The calls a viewer makes on an open document, on made files.

#![forbid(unsafe_code)]

#[path = "../../exav-render-ooxml/tests/common/mod.rs"]
mod common;

use common::{
    RELS, WHITE, dark, edges_match_ink, fonts, level_bar, package, part, relationships, run_of,
    tall,
};
use exav_render_docx::{Cut, Document as Word, Limits, Target, guard};
use exav_render_ooxml::view;

fn word(body: &str) -> Vec<u8> {
    let w = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
    package(
        "word/document.xml",
        "wordprocessingml.document.main",
        vec![
            (
                "word/document.xml",
                format!(
                    r#"<w:document xmlns:w="{w}" xmlns:r="{RELS}"><w:body>{body}<w:sectPr><w:pgSz w:w="6000" w:h="4000"/><w:pgMar w:top="400" w:bottom="400" w:left="400" w:right="400"/></w:sectPr></w:body></w:document>"#
                ),
            ),
            (
                "word/_rels/document.xml.rels",
                relationships(&[("rId2", "hyperlink", "https://example.org/w")]),
            ),
        ],
    )
}

fn paragraph(text: &str) -> String {
    format!("<w:p><w:r><w:t xml:space=\"preserve\">{text}</w:t></w:r></w:p>")
}

/// `body` after a section whose header is "head".
fn word_with_header(body: &str) -> Vec<u8> {
    let w = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
    let section = r#"<w:sectPr><w:headerReference w:type="default" r:id="rId1"/><w:pgSz w:w="6000" w:h="4000"/></w:sectPr>"#;
    package(
        "word/document.xml",
        "wordprocessingml.document.main",
        vec![
            (
                "word/document.xml",
                format!(
                    r#"<w:document xmlns:w="{w}" xmlns:r="{RELS}"><w:body><w:p><w:pPr>{section}</w:pPr></w:p>{body}</w:body></w:document>"#
                ),
            ),
            (
                "word/_rels/document.xml.rels",
                relationships(&[("rId1", "header", "header1.xml")]),
            ),
            (
                "word/header1.xml",
                format!(r#"<w:hdr xmlns:w="{w}">{}</w:hdr>"#, paragraph("head")),
            ),
        ],
    )
}

/// The parts read after one that takes all it may still have some.
#[test]
fn a_header_is_read_after_a_body_over_the_memory_limit() {
    fonts();
    let file = word_with_header(&paragraph("line").repeat(1200));
    let (mut doc, gaps) = view_of(&file, 2 << 20);
    assert_eq!(gaps, ["the memory limit was reached: the rest is left out"]);
    let (data, _) = doc.text(0).unwrap();
    assert!(data.text.contains("head"), "{}", data.text);
}

/// A window of pages worked out with too little left.
#[test]
fn what_a_later_window_leaves_out_is_said_when_its_pages_are_drawn() {
    fonts();
    let file = word(&paragraph("line").repeat(4000));
    let mut doc = Word::open(&file, &Limits::default()).unwrap();
    let count = doc.layout().unwrap();
    assert!(count > 64);
    let limits = guard::Limits {
        file_memory: Some(20_000),
        ..guard::Limits::default()
    };
    let mut draw = |page| doc.draw(page, 0.2, 0.0, 0.0, 20, 20, WHITE);
    let _ = guard::file(limits, || draw(40));
    let gap = "the memory limit was reached: the rest is left out";
    assert_eq!(draw(41).unwrap().gaps, [gap]);
    assert!(draw(1).unwrap().gaps.is_empty());
    assert_eq!(doc.layout().unwrap(), count);
}

/// What a document that needs more memory than there is gives: the pages that
/// fit, said to be a part, or the plain reason.
#[test]
fn a_document_over_the_memory_limit_is_drawn_in_part() {
    fonts();
    let table = |rows: String| format!("<w:tbl><w:tblPr/>{rows}</w:tbl>");
    let new_page = r#"<w:br w:type="page"/>"#;
    let one_paragraph = |runs: String| format!("<w:p>{runs}</w:p>");
    let one_run = |content: String| format!("<w:p><w:r>{content}</w:r></w:p>");
    let kinds = [
        paragraph("one").repeat(3000),
        table("<w:tr><w:tc><w:p/></w:tc></w:tr>".repeat(3000)),
        table(format!("<w:tr>{}</w:tr>", "<w:tc><w:p/></w:tc>".repeat(30)).repeat(100)),
        one_paragraph("<w:r><w:t>one two </w:t></w:r>".repeat(3000)),
        one_run("<w:t>one two </w:t>".repeat(3000)),
        one_run(new_page.repeat(3000)),
        one_run(new_page.to_owned()).repeat(1000),
        paragraph(&"word ".repeat(200)).repeat(100),
    ];
    for (kind, body) in kinds.iter().enumerate() {
        let file = word(body);
        let draw = |bytes: Option<u64>| {
            let limits = guard::Limits {
                file_memory: bytes,
                ..guard::Limits::default()
            };
            let mut drawn = 0;
            let (pages, report) = guard::file(limits, || {
                exav_render_docx::docx_pages(&file, &[], 0.1, &|_| true, |_, _| {
                    drawn += 1;
                    std::ops::ControlFlow::Continue(())
                })
            });
            (pages, drawn, report)
        };
        let (whole, _, report) = draw(None);
        let whole = whole.unwrap();
        assert!(!report.is_partial(), "kind {kind}");
        let most = report.peak_memory;
        assert!(most > 2 << 20, "kind {kind}: {most}");
        let mut in_part = 0;
        for bytes in [0, 1, 5000, 200_000, most / 4, most / 2] {
            let (pages, drawn, report) = draw(Some(bytes));
            assert!(
                report.reasons().any(|r| r == guard::Reason::Memory),
                "kind {kind}, {bytes} bytes: {report:?}"
            );
            assert!(report.peak_memory <= bytes);
            match pages {
                Ok(pages) => {
                    assert!(pages == drawn && pages <= whole, "kind {kind}: {pages}");
                    in_part += usize::from(bytes > 200_000);
                }
                Err(why) => assert_eq!(why.to_string(), "over the memory limit"),
            }
        }
        assert_eq!(in_part, 2, "kind {kind}");
        // Reading takes a part of it only, drawing the rest.
        let (mut doc, gaps) = view_of(&file, most / 16);
        let gap = "the memory limit was reached: the rest is left out";
        assert!(gaps.contains(&gap.to_owned()), "kind {kind}: {gaps:?}");
        assert!(doc.layout().unwrap() >= 1);
    }
}

/// `file` opened with `bytes` of memory, and what is left out of it.
fn view_of(file: &[u8], bytes: u64) -> (Word, Vec<String>) {
    let limits = guard::Limits {
        file_memory: Some(bytes),
        ..guard::Limits::default()
    };
    let doc = guard::file(limits, || Word::open(file, &Limits::default()).unwrap()).0;
    let gaps = doc.gaps();
    (doc, gaps)
}

fn linked() -> String {
    let heading = |text: &str| {
        format!(
            r#"<w:p><w:pPr><w:outlineLvl w:val="0"/></w:pPr><w:r><w:t>{text}</w:t></w:r></w:p>"#
        )
    };
    heading("First part")
        + r#"<w:p><w:r><w:t xml:space="preserve">Go </w:t></w:r><w:hyperlink r:id="rId2"><w:r><w:t>out there</w:t></w:r></w:hyperlink></w:p>"#
        + &paragraph("Plain words of the body")
        + r#"<w:p><w:r><w:br w:type="page"/></w:r></w:p>"#
        + &heading("Second part")
}

#[test]
fn a_page_region_is_that_part_of_the_page() {
    fonts();
    let mut doc = Word::open(&word(&linked()), &Limits::default()).unwrap();
    assert_eq!(doc.layout().unwrap(), 2);
    let (width, height) = doc.page_size(0).unwrap();
    assert!((width - 300.0).abs() < 0.01 && (height - 200.0).abs() < 0.01);
    let whole = doc.draw(0, 2.0, 0.0, 0.0, 600, 400, WHITE).unwrap().rgba;
    let region = doc.draw(0, 2.0, 30.0, 40.0, 200, 120, WHITE).unwrap().rgba;
    assert!(dark(&region));
    assert_eq!(region, part(&whole, 600, 30, 40, 200, 120));
    // Past the paper is the background.
    let past = doc
        .draw(0, 2.0, 596.0, 0.0, 8, 1, 0x1020_30ff)
        .unwrap()
        .rgba;
    assert_eq!(past[..4], [255, 255, 255, 255]);
    assert_eq!(past[16..20], [0x10, 0x20, 0x30, 0xff]);
    assert!(doc.draw(2, 1.0, 0.0, 0.0, 8, 8, WHITE).is_err());
    assert!(doc.draw(0, 1.0, 0.0, 0.0, 100_000, 100_000, WHITE).is_err());
}

#[test]
fn page_text_edges_follow_the_ink() {
    fonts();
    let mut doc = Word::open(&word(&linked()), &Limits::default()).unwrap();
    let (data, _) = doc.text(0).unwrap();
    let rgba = doc.draw(0, 1.0, 0.0, 0.0, 300, 200, WHITE).unwrap().rgba;
    edges_match_ink(&data, "Plain words of the body", &rgba, 300);
}

#[test]
fn page_links_and_headings_are_placed() {
    fonts();
    let mut doc = Word::open(&word(&linked()), &Limits::default()).unwrap();
    let (data, _) = doc.text(0).unwrap();
    let links = doc.links(0).unwrap();
    assert_eq!(links.len(), 1, "{links:?}");
    assert_eq!(links[0].to, Target::Url("https://example.org/w".to_owned()));
    let (at, _, width, _) = run_of(&data, "out there");
    let [x, y, w, h] = links[0].areas[0];
    assert!(
        (x - at[0]).abs() < 0.5 && (w - width).abs() < 0.5,
        "{links:?}"
    );
    assert!(y < at[1] && at[1] < y + h);

    let (outline, gaps) = doc.outline(0, 0).unwrap();
    let found: Vec<(&str, usize)> = outline.iter().map(|e| (e.title.as_str(), e.page)).collect();
    assert_eq!(found, [("First part", 0), ("Second part", 1)]);
    assert!(gaps.is_empty(), "{gaps:?}");
    assert_eq!(doc.outline(0, 1).unwrap().0.len(), 1);
}

#[test]
fn page_links_go_to_bookmarks() {
    fonts();
    let to = |anchor: &str, text: &str| {
        format!(
            r#"<w:p><w:hyperlink w:anchor="{anchor}"><w:r><w:t>{text}</w:t></w:r></w:hyperlink></w:p>"#
        )
    };
    let mark = |name: &str| {
        format!(r#"<w:bookmarkStart w:id="1" w:name="{name}"/><w:bookmarkEnd w:id="1"/>"#)
    };
    let body = to("second", "to the second")
        + &to("cell", "to the cell")
        + &to("between", "to the one between")
        + &to("_top", "to the top")
        + &to("missing", "to nothing")
        + &paragraph("The same words")
        + r#"<w:p><w:r><w:br w:type="page"/></w:r></w:p>"#
        + &paragraph("A line above")
        + &format!(r#"<w:p>{}</w:p>"#, mark("between"))
        + &format!(
            r#"<w:p>{}<w:r><w:t>The same words</w:t></w:r></w:p>"#,
            mark("second")
        )
        + &format!(
            r#"<w:tbl><w:tblPr/><w:tblGrid><w:gridCol w:w="3000"/></w:tblGrid><w:tr><w:tc><w:tcPr><w:tcW w:w="3000" w:type="dxa"/></w:tcPr><w:p>{}<w:r><w:t>In a cell</w:t></w:r></w:p></w:tc></w:tr></w:tbl>"#,
            mark("cell")
        );
    let mut doc = Word::open(&word(&body), &Limits::default()).unwrap();
    assert_eq!(doc.layout().unwrap(), 2);
    let places: Vec<(usize, f64)> = doc
        .links(0)
        .unwrap()
        .into_iter()
        .map(|link| match link.to {
            Target::Place { page, y } => (page, y),
            other => panic!("{other:?}"),
        })
        .collect();
    let (data, _) = doc.text(1).unwrap();
    let line = |text: &str| run_of(&data, text).0[1];
    let [second, cell, between, top] = places[..] else {
        panic!("{places:?}");
    };
    assert_eq!((second.0, between.0, cell.0), (1, 1, 1));
    // At the paragraph marked, not at its double on the first page.
    assert!(second.1 > line("A line above") && second.1 < line("The same words"));
    assert!(between.1 > line("A line above") - 1.0 && between.1 <= second.1);
    assert!(cell.1 > line("The same words") && cell.1 < line("In a cell"));
    assert_eq!(top, (0, 0.0));
}

#[test]
fn the_first_pages_are_opened_before_the_rest() {
    fonts();
    let body: String = (0..600)
        .map(|i| paragraph(&format!("Paragraph number {i}")))
        .collect();
    let file = word(&body);
    let limits = Limits::default();
    assert!(
        Word::open_early(&word(&linked()), &limits, 1)
            .unwrap()
            .is_none()
    );
    let (mut early, cut) = Word::open_early(&file, &limits, 2).unwrap().unwrap();
    assert_eq!(cut, Cut::Exact);
    let mut whole = Word::open(&file, &limits).unwrap();
    assert!(early.layout().unwrap() < whole.layout().unwrap());
    let same = |early: &mut Word, whole: &mut Word| {
        assert_eq!(
            early.draw(1, 1.0, 0.0, 0.0, 300, 200, WHITE).unwrap().rgba,
            whole.draw(1, 1.0, 0.0, 0.0, 300, 200, WHITE).unwrap().rgba
        );
    };
    same(&mut early, &mut whole);
    // A font given after the open is used by both.
    let font = include_bytes!("../../exav-render/fonts/pdf/Cousine-Regular.woff2");
    let before = whole.draw(1, 1.0, 0.0, 0.0, 300, 200, WHITE).unwrap().rgba;
    for doc in [&mut early, &mut whole] {
        for family in doc.font_needs().families {
            doc.register_font(&family, false, false, font).unwrap();
        }
        doc.register_font("Calibri", false, false, font).unwrap();
        doc.register_font("Times New Roman", false, false, font)
            .unwrap();
    }
    assert_ne!(
        whole.draw(1, 1.0, 0.0, 0.0, 300, 200, WHITE).unwrap().rgba,
        before
    );
    same(&mut early, &mut whole);
}

/// `word` has no styles: neither a font nor a look for links.
#[test]
fn text_without_a_style_is_times_new_roman_and_black() {
    fonts();
    let mut doc = Word::open(&word(&linked()), &Limits::default()).unwrap();
    let page = |doc: &mut Word| doc.draw(1, 1.0, 0.0, 0.0, 800, 600, WHITE).unwrap().rgba;
    assert_eq!(doc.font_needs().families, ["Times New Roman"]);
    let styles = r#"<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Arial"/></w:rPr></w:rPrDefault></w:docDefaults></w:styles>"#;
    let main = r#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p/></w:body></w:document>"#;
    let styled = package(
        "word/document.xml",
        "wordprocessingml.document.main",
        vec![
            ("word/document.xml", main.to_owned()),
            ("word/styles.xml", styles.to_owned()),
        ],
    );
    let styled = Word::open(&styled, &Limits::default()).unwrap();
    assert_eq!(styled.font_needs().families, ["Arial"]);
    let before = page(&mut doc);
    let pixels = before.as_chunks::<4>().0;
    assert!(pixels.iter().any(|p| dark(p)));
    assert!(pixels.iter().all(|p| p[0] == p[1] && p[1] == p[2]));
    let mono = include_bytes!("../../exav-render/fonts/pdf/Cousine-Regular.woff2");
    doc.register_font("Calibri", false, false, mono).unwrap();
    assert!(page(&mut doc) == before);
    doc.register_font("Times New Roman", false, false, mono)
        .unwrap();
    assert!(page(&mut doc) != before);
}

#[test]
fn the_first_page_alone_is_that_of_the_whole_document() {
    fonts();
    let long: String = (0..600)
        .map(|i| paragraph(&format!("Line {i} of the document")))
        .collect();
    for body in [long.as_str(), &paragraph("One line")] {
        let file = word(body);
        let mut whole = Vec::new();
        exav_render_docx::docx_pages(&file, &[], 1.0, &|_| true, |_, png| {
            whole.push(png);
            std::ops::ControlFlow::Break(())
        })
        .unwrap();
        assert!(exav_render_docx::docx_first_page(&file, &[], 1.0).unwrap() == whole[0]);
    }
}

/// The mark of a comment and that of an index entry.
#[test]
fn a_mark_that_shows_nothing_takes_no_room() {
    fonts();
    let after = |mark: &str| {
        let body =
            format!("<w:p><w:r><w:t>Before</w:t></w:r>{mark}<w:r><w:t>after</w:t></w:r></w:p>");
        let mut doc = Word::open(&word(&body), &Limits::default()).unwrap();
        doc.layout().unwrap();
        let data = doc.text(0).unwrap().0;
        assert!(data.text.ends_with("after"), "{:?}", data.text);
        // The last run is all of the line, or `after` alone.
        let run = data.runs.last_chunk::<10>().unwrap();
        run[4] + f64::from(data.edges[data.edges.len() - 2 * "after".len()])
    };
    let plain = after("");
    let entry = r#"<w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> XE "word" </w:instrText></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r>"#;
    for mark in [r#"<w:r><w:commentReference w:id="0"/></w:r>"#, entry] {
        let at = after(mark);
        assert!((at - plain).abs() < 0.5, "{at} and not {plain}: {mark}");
    }
    // A field that shows something still takes its room.
    let shown =
        after(r#"<w:fldSimple w:instr=" REF x "><w:r><w:t>shown</w:t></w:r></w:fldSimple>"#);
    assert!(shown > plain + 10.0, "{shown}");
}

/// Longer than the pages worked out at a time.
fn long_word() -> Vec<u8> {
    let heading =
        r#"<w:p><w:pPr><w:outlineLvl w:val="0"/></w:pPr><w:r><w:t>Last heading</w:t></w:r></w:p>"#;
    let lines: String = (0..1200).map(|i| paragraph(&format!("line{i}."))).collect();
    word(&(lines + heading))
}

#[test]
fn wanted_pages_are_those_of_all() {
    fonts();
    let file = long_word();
    let draw = |wanted: &(dyn Fn(usize) -> bool + Sync)| {
        let mut drawn = Vec::new();
        let count = exav_render_docx::docx_pages(&file, &[], 0.5, wanted, |number, png| {
            drawn.push((number, png));
            std::ops::ControlFlow::Continue(())
        });
        (count.unwrap(), drawn)
    };
    let (count, all) = draw(&|_| true);
    assert!(count > 80, "{count} pages");
    let numbers: Vec<usize> = all.iter().map(|page| page.0).collect();
    assert_eq!(numbers, (0..count).collect::<Vec<_>>());
    let last = count - 1;
    let (again, some) = draw(&|page| page == 40 || page == last);
    assert_eq!(again, count);
    assert!(some == [all[40].clone(), all[last].clone()]);
    assert_eq!(draw(&|page| page > last), (count, Vec::new()));
}

#[test]
fn a_long_document_is_read_in_any_order() {
    fonts();
    let mut doc = Word::open(&long_word(), &Limits::default()).unwrap();
    let count = doc.layout().unwrap();
    let mut texts = vec![String::new(); count];
    for page in (0..count).rev().chain(0..count) {
        texts[page] = doc.text(page).unwrap().0.text;
    }
    let found = numbers_after(&texts.concat(), "line");
    assert_eq!(found, (0..1200).collect::<Vec<_>>());
    for page in [0, count - 1, 40, 70, 0] {
        assert!(dark(
            &doc.draw(page, 0.5, 0.0, 0.0, 150, 100, WHITE).unwrap().rgba
        ));
        let (width, height) = doc.page_size(page).unwrap();
        assert_eq!((width.round(), height.round()), (300.0, 200.0));
    }
    let (outline, _) = doc.outline(0, 0).unwrap();
    let titles: Vec<_> = outline.iter().map(|e| (e.title.as_str(), e.page)).collect();
    assert_eq!(titles, [("Last heading", count - 1)]);
}

/// `body` with `kind` notes, numbered from 1.
fn word_with_notes(body: &str, kind: &str, notes: &[String]) -> Vec<u8> {
    let w = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
    let part = format!("word/{kind}s.xml");
    let items: String = (1..)
        .zip(notes)
        .map(|(id, note)| format!(r#"<w:{kind} w:id="{id}">{note}</w:{kind}>"#))
        .collect();
    package(
        "word/document.xml",
        "wordprocessingml.document.main",
        vec![
            (
                "word/document.xml",
                format!(
                    r#"<w:document xmlns:w="{w}"><w:body>{body}<w:sectPr><w:pgSz w:w="6000" w:h="4000"/><w:pgMar w:top="400" w:bottom="400" w:left="400" w:right="400"/></w:sectPr></w:body></w:document>"#
                ),
            ),
            (
                "word/_rels/document.xml.rels",
                relationships(&[("rId1", &format!("{kind}s"), &format!("{kind}s.xml"))]),
            ),
            (
                &part,
                format!(r#"<w:{kind}s xmlns:w="{w}">{items}</w:{kind}s>"#),
            ),
        ],
    )
}

fn page_texts(file: &[u8]) -> Vec<String> {
    let mut doc = Word::open(file, &Limits::default()).unwrap();
    let count = doc.layout().unwrap();
    (0..count)
        .map(|page| doc.text(page).unwrap().0.text)
        .collect()
}

/// The numbers after each `word` of a text.
fn numbers_after(text: &str, word: &str) -> Vec<usize> {
    let digits = |s: &str| {
        s.chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
    };
    text.split(word)
        .skip(1)
        .filter_map(|rest| digits(rest).parse().ok())
        .collect()
}

#[test]
fn an_endnote_of_many_pages_has_each_line_once() {
    fonts();
    let lines: String = (0..200).map(|i| paragraph(&format!("line{i}."))).collect();
    let body = r#"<w:p><w:r><w:t>Body</w:t></w:r><w:r><w:endnoteReference w:id="1"/></w:r></w:p>"#;
    let pages = page_texts(&word_with_notes(body, "endnote", &[lines]));
    assert!(pages.len() > 5, "{} pages", pages.len());
    let found = numbers_after(&pages.concat(), "line");
    assert_eq!(found, (0..200).collect::<Vec<_>>());
}

#[test]
fn a_cell_of_many_pages_has_each_line_once() {
    fonts();
    let lines: String = (0..200).map(|i| paragraph(&format!("line{i}."))).collect();
    let body = format!(
        r#"<w:tbl><w:tblGrid><w:gridCol w:w="3000"/></w:tblGrid><w:tr><w:tc>{lines}</w:tc></w:tr></w:tbl><w:p/>"#
    );
    let pages = page_texts(&word(&body));
    assert!(pages.len() > 5, "{} pages", pages.len());
    let found = numbers_after(&pages.concat(), "line");
    assert_eq!(found, (0..200).collect::<Vec<_>>());
}

#[test]
fn a_footnote_is_on_the_page_of_its_reference() {
    fonts();
    let referring = |id: usize| {
        format!(
            r#"<w:p><w:r><w:t>text{id}.</w:t></w:r><w:r><w:footnoteReference w:id="{id}"/></w:r></w:p>"#
        )
    };
    // Every third reference is in a table row.
    let body: String = (1..=30)
        .map(|id| match id % 3 {
            0 => format!(
                r#"<w:tbl><w:tblGrid><w:gridCol w:w="3000"/></w:tblGrid><w:tr><w:tc>{}</w:tc></w:tr></w:tbl>"#,
                referring(id)
            ),
            _ => referring(id) + &paragraph("More words"),
        })
        .collect();
    let notes: Vec<String> = (1..=30)
        .map(|id| paragraph(&format!("note{id}.")))
        .collect();
    let pages = page_texts(&word_with_notes(&body, "footnote", &notes));
    assert!(pages.len() > 3, "{} pages", pages.len());
    for page in &pages {
        assert_eq!(numbers_after(page, "text"), numbers_after(page, "note"));
    }
    let all = numbers_after(&pages.concat(), "note");
    assert_eq!(all, (1..=30).collect::<Vec<_>>());
}

#[test]
fn a_document_with_much_drawing_xml_opens() {
    fonts();
    let data = "A".repeat(1 << 20);
    let object = format!(
        r#"<w:p><w:r><w:object><o:x xmlns:o="urn:schemas-microsoft-com:office:office" gfxdata="{data}"/></w:object></w:r></w:p>"#
    );
    let texts = page_texts(&word(&(object.repeat(9) + &paragraph("after them"))));
    assert!(texts.iter().any(|text| text.contains("after them")));
}

/// No font given has the character.
#[test]
fn a_page_says_that_its_characters_are_in_no_font() {
    fonts();
    let new_page = r#"<w:p><w:r><w:br w:type="page"/></w:r></w:p>"#;
    let body = paragraph("plain") + new_page + &paragraph("a\u{4e2d}b");
    let mut doc = Word::open(&word(&body), &Limits::default()).unwrap();
    assert_eq!(doc.layout().unwrap(), 2);
    for _ in 0..2 {
        let said = [0, 1].map(|p| doc.draw(p, 0.2, 0.0, 0.0, 50, 50, WHITE).unwrap().gaps);
        assert_eq!(said, [vec![], vec![view::NO_FONT.to_owned()]]);
    }
    assert!(doc.gaps().is_empty(), "{:?}", doc.gaps());
}

/// The glyph is a level bar, where the box of a missing one is tall.
#[test]
fn characters_no_font_has_are_drawn_from_pictures() {
    fonts();
    let font = level_bar();
    let mut word = Word::open(&word(&paragraph("一一")), &Limits::default()).unwrap();
    let mut draw = || tall(word.draw(0, 4.0, 70.0, 70.0, 200, 200, WHITE).unwrap().rgba);
    let boxed = draw();
    assert!(boxed > 20, "{boxed}");
    word.register_font("device", false, false, &font).unwrap();
    let bar = tall(word.draw(0, 4.0, 70.0, 70.0, 200, 200, WHITE).unwrap().rgba);
    assert!((3..12).contains(&bar), "{bar}");
}

#[test]
fn a_file_over_a_limit_is_refused() {
    fonts();
    let limits = Limits {
        max_archive_entries: 2,
        ..Limits::default()
    };
    assert!(Word::open(&word(&linked()), &limits).is_err());
}
