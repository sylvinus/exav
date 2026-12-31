//! The calls a viewer makes on an open presentation, on made files.

#![forbid(unsafe_code)]

#[path = "../../exav-render-ooxml/tests/common/mod.rs"]
mod common;

use common::{
    RELS, WHITE, dark, edges_match_ink, fonts, level_bar, package, part, relationships, run_of,
    tall,
};
use exav_render_ooxml::view;
use exav_render_pptx::{Limits, PptxDocument as Deck, Target, guard};

/// Two slides: a title, and a box with a link to an address in its first
/// paragraph and one to the second slide in its second.
fn deck() -> Vec<u8> {
    deck_titled("Title here")
}

fn deck_titled(title: &str) -> Vec<u8> {
    deck_noted(title, None)
}

/// `notes`: the speaker notes of the first slide.
fn deck_noted(title: &str, notes: Option<&str>) -> Vec<u8> {
    let p = "http://schemas.openxmlformats.org/presentationml/2006/main";
    let a = "http://schemas.openxmlformats.org/drawingml/2006/main";
    let shape = |id: u32, ph: &str, y: u32, text: &str| {
        format!(
            r#"<p:sp><p:nvSpPr><p:cNvPr id="{id}" name="s{id}"/><p:cNvSpPr/><p:nvPr>{ph}</p:nvPr></p:nvSpPr><p:spPr><a:xfrm><a:off x="457200" y="{y}"/><a:ext cx="3657600" cy="914400"/></a:xfrm><a:prstGeom prst="rect"/></p:spPr><p:txBody><a:bodyPr wrap="square"/>{text}</p:txBody></p:sp>"#
        )
    };
    let slide = |shapes: String| {
        format!(
            r#"<p:sld xmlns:p="{p}" xmlns:a="{a}" xmlns:r="{RELS}"><p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>{shapes}</p:spTree></p:cSld></p:sld>"#
        )
    };
    let run = |text: &str, link: &str| {
        format!(
            r#"<a:p><a:r><a:rPr lang="en-US" sz="2000">{link}</a:rPr><a:t>{text}</a:t></a:r></a:p>"#
        )
    };
    let first = shape(2, r#"<p:ph type="title"/>"#, 457_200, &run(title, ""))
        + &shape(
            3,
            "",
            1_828_800,
            &(run("Out there", r#"<a:hlinkClick r:id="rId2"/>"#)
                + &run(
                    "Next one",
                    r#"<a:hlinkClick r:id="rId3" action="ppaction://hlinksldjump"/>"#,
                )),
        );
    let presentation = format!(
        r#"<p:presentation xmlns:p="{p}" xmlns:r="{RELS}"><p:sldIdLst><p:sldId id="256" r:id="rId1"/><p:sldId id="257" r:id="rId2"/></p:sldIdLst><p:sldSz cx="4572000" cy="3429000"/></p:presentation>"#
    );
    let mut of_first = vec![
        ("rId2", "hyperlink", "https://example.org/s"),
        ("rId3", "slide", "slide2.xml"),
    ];
    let mut parts = Vec::new();
    if let Some(notes) = notes {
        of_first.push(("rId4", "notesSlide", "../notesSlides/notesSlide1.xml"));
        parts.push((
            "ppt/notesSlides/notesSlide1.xml",
            slide(shape(
                2,
                r#"<p:ph type="body" idx="1"/>"#,
                457_200,
                &run(notes, ""),
            ))
            .replace("p:sld", "p:notes"),
        ));
    }
    parts.extend([
        ("ppt/presentation.xml", presentation),
        (
            "ppt/_rels/presentation.xml.rels",
            relationships(&[
                ("rId1", "slide", "slides/slide1.xml"),
                ("rId2", "slide", "slides/slide2.xml"),
            ]),
        ),
        ("ppt/slides/slide1.xml", slide(first)),
        ("ppt/slides/_rels/slide1.xml.rels", relationships(&of_first)),
        (
            "ppt/slides/slide2.xml",
            slide(shape(2, "", 457_200, &run("Second", ""))),
        ),
    ]);
    package(
        "ppt/presentation.xml",
        "presentationml.presentation.main",
        parts,
    )
}

#[test]
fn a_slide_region_is_that_part_of_the_slide() {
    fonts();
    let mut deck = Deck::open(&deck(), &Limits::default()).unwrap();
    assert_eq!(deck.layout().unwrap(), 2);
    assert_eq!(deck.page_size(0).unwrap(), (360.0, 270.0));
    let whole = deck.draw(0, 1.0, 0.0, 0.0, 360, 270, WHITE).unwrap().rgba;
    let region = deck.draw(0, 1.0, 40.0, 50.0, 120, 100, WHITE).unwrap().rgba;
    assert!(dark(&region));
    assert_eq!(region, part(&whole, 360, 40, 50, 120, 100));
    assert!(deck.draw(2, 1.0, 0.0, 0.0, 8, 8, WHITE).is_err());
    assert!(
        deck.draw(0, 1.0, 0.0, 0.0, 100_000, 100_000, WHITE)
            .is_err()
    );
}

#[test]
fn slide_text_edges_follow_the_ink() {
    fonts();
    let mut deck = Deck::open(&deck(), &Limits::default()).unwrap();
    let (data, _) = deck.text(0).unwrap();
    let rgba = deck.draw(0, 1.0, 0.0, 0.0, 360, 270, WHITE).unwrap().rgba;
    edges_match_ink(&data, "Title here", &rgba, 360);
}

#[test]
fn slide_links_go_to_an_address_and_to_a_slide() {
    fonts();
    let mut deck = Deck::open(&deck(), &Limits::default()).unwrap();
    let (data, _) = deck.text(0).unwrap();
    let links = deck.links(0).unwrap();
    assert_eq!(links.len(), 2, "{links:?}");
    for (link, (text, to)) in links.iter().zip([
        ("Out there", Target::Url("https://example.org/s".to_owned())),
        ("Next one", Target::Place { page: 1, y: 0.0 }),
    ]) {
        assert_eq!(link.to, to);
        let (at, _, width, _) = run_of(&data, text);
        let [x, y, w, h] = link.areas[0];
        assert!(
            (x - at[0]).abs() < 0.5 && (w - width).abs() < 0.5,
            "{link:?}"
        );
        assert!(y < at[1] && at[1] < y + h, "{link:?} {at:?}");
    }
}

#[test]
fn slide_titles_are_the_outline() {
    fonts();
    let mut deck = Deck::open(&deck(), &Limits::default()).unwrap();
    let (outline, gaps) = deck.outline(0, 0).unwrap();
    assert_eq!((outline.len(), gaps.len()), (1, 0), "{outline:?} {gaps:?}");
    assert_eq!(
        (outline[0].title.as_str(), outline[0].page),
        ("Title here", 0)
    );
    assert!(outline[0].y > 30.0);
}

#[test]
fn slides_past_the_limit_are_left_out() {
    fonts();
    let limits = Limits {
        max_pages: 1,
        ..Limits::default()
    };
    let mut deck = Deck::open(&deck(), &limits).unwrap();
    assert_eq!(deck.layout().unwrap(), 1);
    assert!(deck.page_size(1).is_err());
    assert!(!deck.gaps().is_empty());
}

#[test]
fn the_titles_of_slides_have_one_budget() {
    fonts();
    let file = deck_titled("Title here");
    let mut deck = Deck::open(&file, &Limits::default()).unwrap();
    let limits = guard::Limits {
        file_work: Some(1),
        ..guard::Limits::default()
    };
    let (found, _) = guard::file(limits, || deck.outline(0, 0).unwrap());
    assert!(found.0.is_empty(), "{:?}", found.0);
    assert_eq!(found.1.len(), 1, "{:?}", found.1);
    // What was cut for it is not kept.
    let drawn = deck.draw(0, 1.0, 0.0, 0.0, 300, 100, WHITE).unwrap();
    assert!(drawn.gaps.is_empty(), "{:?}", drawn.gaps);
    assert!(dark(&drawn.rgba));
    let (all, gaps) = deck.outline(0, 0).unwrap();
    assert_eq!((all.len(), gaps.len()), (1, 0));
}

/// The first box holds more text than a shape may.
#[test]
fn a_slide_laid_out_in_part_says_so_each_time_it_is_drawn() {
    fonts();
    let mut deck = Deck::open(&deck_titled(&"a ".repeat(200_000)), &Limits::default()).unwrap();
    for _ in 0..2 {
        let drawn = deck.draw(0, 0.2, 0.0, 0.0, 50, 50, WHITE).unwrap();
        assert_eq!(drawn.gaps, ["part of the content is not drawn"]);
    }
    let other = deck.draw(1, 0.2, 0.0, 0.0, 50, 50, WHITE).unwrap();
    assert!(other.gaps.is_empty(), "{:?}", other.gaps);
}

#[test]
fn a_slide_gives_its_speaker_notes() {
    fonts();
    let deck = Deck::open(&deck_noted("One", Some("Say hello")), &Limits::default()).unwrap();
    assert_eq!(deck.notes(), ["Say hello", ""]);
}

/// No font given has the character.
#[test]
fn a_slide_says_that_its_characters_are_in_no_font() {
    fonts();
    let mut deck = Deck::open(&deck_titled("\u{4e2d}"), &Limits::default()).unwrap();
    for _ in 0..2 {
        let said = [0, 1].map(|p| deck.draw(p, 0.2, 0.0, 0.0, 50, 50, WHITE).unwrap().gaps);
        assert_eq!(said, [vec![view::NO_FONT.to_owned()], vec![]]);
    }
}

/// The glyph is a level bar, where the box of a missing one is tall.
#[test]
fn characters_no_font_has_are_drawn_from_pictures() {
    fonts();
    let font = level_bar();
    let mut deck = Deck::open(&deck_titled("一一"), &Limits::default()).unwrap();
    let boxed = tall(
        deck.draw(0, 4.0, 100.0, 140.0, 200, 200, WHITE)
            .unwrap()
            .rgba,
    );
    assert!(boxed > 20, "{boxed}");
    deck.register_font("device", false, false, &font).unwrap();
    let bar = tall(
        deck.draw(0, 4.0, 100.0, 140.0, 200, 200, WHITE)
            .unwrap()
            .rgba,
    );
    assert!((3..12).contains(&bar), "{bar}");
}

#[test]
fn a_file_over_a_limit_is_refused() {
    fonts();
    let limits = Limits {
        max_archive_entries: 2,
        ..Limits::default()
    };
    assert!(Deck::open(&deck(), &limits).is_err());
}
