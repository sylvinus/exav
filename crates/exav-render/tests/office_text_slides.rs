//! The text of presentations and drawings, taken from the model the readers
//! fill and not from a PPTX written and read back.

use exav_render::slides::{Error, Format, Limits, convert, text};
use exav_unpack::package::Package;

fn fixture(dir: &str, name: &str) -> Vec<u8> {
    let p = format!(
        "{}/tests/fixtures/office/{dir}/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

fn words(format: Format, dir: &str, name: &str) -> exav_render::formats::office::text::Text {
    text(&fixture(dir, name), format, &Limits::default(), 1 << 20).unwrap()
}

const NS: &str = r#"xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:presentation="urn:oasis:names:tc:opendocument:xmlns:presentation:1.0" xmlns:xlink="http://www.w3.org/1999/xlink""#;

/// A flat presentation holding `pages` (draw:page elements).
fn fodp(pages: &str) -> Vec<u8> {
    format!(
        r#"<office:document {NS} office:mimetype="application/vnd.oasis.opendocument.presentation"><office:body><office:presentation>{pages}</office:presentation></office:body></office:document>"#
    )
    .into_bytes()
}

fn rect(body: &str) -> String {
    format!(
        r#"<draw:rect svg:x="1cm" svg:y="1cm" svg:width="5cm" svg:height="2cm">{body}</draw:rect>"#
    )
}

fn of(doc: &[u8]) -> exav_render::formats::office::text::Text {
    text(doc, Format::Fodp, &Limits::default(), 1 << 20).unwrap()
}

#[test]
fn every_format_gives_the_words_of_its_slides_one_section_to_a_slide() {
    for (name, format) in [
        ("sample.ppt", Format::Ppt),
        ("sample.odp", Format::Odp),
        ("sample.fodp", Format::Fodp),
    ] {
        let t = words(format, "slides", name);
        assert_eq!(
            t.text,
            "Quarterly budget\nRevenue up 12%\nCosts flat\nPlan\nNotes\nSecond slide text\n",
            "{name}"
        );
        let labels: Vec<_> = t.sections.iter().map(|s| s.label.as_str()).collect();
        assert_eq!(labels, ["slide 1", "slide 2"], "{name}");
        assert_eq!(
            &t.text[t.sections[1].range.clone()],
            "Notes\nSecond slide text\n"
        );
        assert!(!t.truncated);
    }
    let key = words(Format::Keynote, "slides", "sample.key");
    assert_eq!(key.text, "Example Presentation\nThis is a subtitle.\n");
}

#[test]
fn a_drawing_gives_its_pages_by_name() {
    for (name, format) in [("sample.odg", Format::Odg), ("sample.fodg", Format::Fodg)] {
        let t = words(format, "draw", name);
        let labels: Vec<_> = t.sections.iter().map(|s| s.label.as_str()).collect();
        assert_eq!(labels, ["slide 1 \"Plan\"", "slide 2 \"Detail\""], "{name}");
        assert!(
            t.text.contains("Red box") && t.text.contains("Detail"),
            "{name}"
        );
        // A shape on a layer that is not displayed is not read.
        assert!(!t.text.contains("Hidden note"), "{name}");
    }
}

#[test]
fn chart_text_is_text() {
    let t = words(Format::Odp, "slides", "chart.odp");
    for w in ["Quarterly sales", "Sales", "Q1", "Q2", "Q3"] {
        assert!(t.text.lines().any(|l| l == w), "{w}");
    }
}

#[test]
fn a_hyperlink_is_its_label_then_its_target() {
    let page = format!(
        r#"<draw:page>{}</draw:page>"#,
        rect(
            r#"<text:p>go <text:a xlink:href="https://evil.test/login">paypal.com</text:a> now</text:p><text:p><text:a xlink:href="https://same.test/">https://same.test/</text:a></text:p>"#
        )
    );
    let t = of(&fodp(&page));
    assert_eq!(
        t.text,
        "go paypal.com (https://evil.test/login) now\nhttps://same.test/\n"
    );
    // Only a link whose label is not its target is a pair.
    assert_eq!(
        t.links,
        [(
            "paypal.com".to_string(),
            "https://evil.test/login".to_string()
        )]
    );
}

#[test]
fn the_slide_number_is_not_text() {
    let page = format!(
        "<draw:page>{}</draw:page>",
        rect("<text:p>Page <text:page-number>7</text:page-number> end</text:p>")
    );
    let t = of(&fodp(&page));
    assert!(
        t.text.contains("Page") && t.text.contains("end"),
        "{}",
        t.text
    );
    // The reader writes the slide's own number (1) as the field's text.
    assert!(!t.text.contains('1') && !t.text.contains('7'), "{}", t.text);
}

#[test]
fn a_table_is_a_line_to_a_row_with_a_tab_between_cells() {
    let page = r#"<draw:page><draw:frame svg:x="0cm" svg:y="0cm" svg:width="8cm" svg:height="3cm"><table:table><table:table-column table:number-columns-repeated="2"/><table:table-row><table:table-cell><text:p>a1</text:p></table:table-cell><table:table-cell><text:p>b1</text:p></table:table-cell></table:table-row><table:table-row><table:table-cell><text:p>a2</text:p></table:table-cell><table:table-cell><text:p>b2</text:p></table:table-cell></table:table-row></table:table></draw:frame></draw:page>"#;
    let t = of(&fodp(page));
    assert_eq!(t.text, "a1\tb1\na2\tb2\n");
}

#[test]
fn a_hidden_slide_is_read_and_says_it_is_hidden() {
    let pages = format!(
        r#"<draw:page presentation:visibility="hidden">{}</draw:page><draw:page>{}</draw:page>"#,
        rect("<text:p>secret</text:p>"),
        rect("<text:p>shown</text:p>")
    );
    let t = of(&fodp(&pages));
    let labels: Vec<_> = t.sections.iter().map(|s| s.label.as_str()).collect();
    assert_eq!(labels, ["hidden slide 1", "slide 2"]);
    assert_eq!(t.text, "secret\nshown\n");
}

#[test]
fn the_speaker_notes_of_a_flat_presentation_follow_their_slide() {
    let notes = r#"<presentation:notes><draw:page-thumbnail/><draw:frame presentation:class="notes" svg:x="0cm" svg:y="0cm" svg:width="8cm" svg:height="3cm"><draw:text-box><text:p>Say hello</text:p><text:p>then <text:span>pause</text:span><text:s/>here</text:p></draw:text-box></draw:frame></presentation:notes>"#;
    let pages = format!(
        "<draw:page>{}{notes}</draw:page><draw:page>{}</draw:page>",
        rect("<text:p>first</text:p>"),
        rect("<text:p>second</text:p>")
    );
    let t = of(&fodp(&pages));
    assert_eq!(t.text, "first\nSay hello\nthen pause here\nsecond\n");
    let labels: Vec<_> = t.sections.iter().map(|s| s.label.as_str()).collect();
    assert_eq!(labels, ["slide 1", "notes of slide 1", "slide 2"]);
}

/// A record of the PowerPoint stream: version and instance, type, body.
fn ppt_rec(ver: u16, inst: u16, typ: u16, body: &[u8]) -> Vec<u8> {
    let mut v = (inst << 4 | ver).to_le_bytes().to_vec();
    v.extend(typ.to_le_bytes());
    v.extend((body.len() as u32).to_le_bytes());
    v.extend(body);
    v
}

fn ppt_container(inst: u16, typ: u16, kids: &[Vec<u8>]) -> Vec<u8> {
    ppt_rec(0xF, inst, typ, &kids.concat())
}

/// A drawing whose one shape holds `text`.
fn ppt_drawing(text: &str) -> Vec<u8> {
    let sp = |kids: &[Vec<u8>]| ppt_container(0, 0xF004, kids);
    let group = sp(&[ppt_rec(2, 0, 0xF00A, &[0; 8])]);
    let anchor = [0i16, 0, 100, 100]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect::<Vec<_>>();
    let chars: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let shape = sp(&[
        ppt_rec(2, 202, 0xF00A, &[0; 8]),
        ppt_rec(0, 0, 0xF010, &anchor),
        ppt_container(
            0,
            0xF00D,
            &[
                ppt_rec(0, 0, 0x0F9F, &1u32.to_le_bytes()),
                ppt_rec(0, 0, 0x0FA0, &chars),
            ],
        ),
    ]);
    ppt_container(
        0,
        0x040C,
        &[ppt_container(
            0,
            0xF002,
            &[ppt_container(0, 0xF003, &[group, shape])],
        )],
    )
}

/// A PowerPoint 97 file of one slide with `body`, and notes with `notes`
/// when there are some.
fn ppt(body: &str, notes: Option<&str>) -> Vec<u8> {
    let persist_atom = |pid: u32, id: u32| {
        let mut b = vec![];
        for x in [pid, 0, 0, id, 0] {
            b.extend(x.to_le_bytes());
        }
        ppt_rec(0, 0, 0x03F3, &b)
    };
    let mut lists = vec![ppt_container(0, 0x0FF0, &[persist_atom(2, 256)])];
    if notes.is_some() {
        lists.push(ppt_container(2, 0x0FF0, &[persist_atom(3, 257)]));
    }
    let mut kids = vec![ppt_rec(1, 0, 0x03E9, &[0; 40])];
    kids.extend(lists);
    let doc = ppt_container(0, 0x03E8, &kids);
    // A SlideAtom: geometry, placeholders, master, notes, flags.
    let mut atom = vec![0u8; 24];
    atom[16..20].copy_from_slice(&(if notes.is_some() { 257u32 } else { 0 }).to_le_bytes());
    let slide = ppt_container(
        0,
        0x03EE,
        &[ppt_rec(2, 0, 0x03EF, &atom), ppt_drawing(body)],
    );
    let mut stream = doc;
    let slide_at = stream.len();
    stream.extend(&slide);
    let mut at = vec![0, slide_at as u32];
    if let Some(n) = notes {
        at.push(stream.len() as u32);
        stream.extend(ppt_container(
            0,
            0x03F0,
            &[ppt_rec(1, 0, 0x03F1, &[0; 8]), ppt_drawing(n)],
        ));
    }
    // One run of identifiers from 1: the document, the slide, the notes.
    let mut dir = (((at.len() as u32) << 20) | 1).to_le_bytes().to_vec();
    for off in &at {
        dir.extend(off.to_le_bytes());
    }
    stream.extend(ppt_rec(0, 0, 0x1772, &dir));
    exav_render::formats::office::test_util::build_cfb(&[("PowerPoint Document", &stream)])
}

#[test]
fn the_speaker_notes_of_a_ppt_follow_their_slide() {
    let t = |b: Vec<u8>| text(&b, Format::Ppt, &Limits::default(), 1 << 20).unwrap();
    let with = t(ppt("slide words", Some("remember the demo")));
    assert_eq!(with.text, "slide words\nremember the demo\n");
    let labels: Vec<_> = with.sections.iter().map(|s| s.label.as_str()).collect();
    assert_eq!(labels, ["slide 1", "notes of slide 1"]);
    assert_eq!(t(ppt("slide words", None)).text, "slide words\n");
}

#[test]
fn text_a_master_draws_on_every_slide_is_read_apart_from_the_placeholders() {
    let doc = format!(
        r#"<office:document {NS} office:mimetype="application/vnd.oasis.opendocument.presentation"><office:master-styles><style:master-page style:name="M" style:display-name="Corporate">{}{}</style:master-page></office:master-styles><office:body><office:presentation><draw:page draw:master-page-name="M">{}</draw:page></office:presentation></office:body></office:document>"#,
        r#"<draw:rect svg:x="0cm" svg:y="0cm" svg:width="4cm" svg:height="1cm"><text:p>Confidential notice</text:p></draw:rect>"#,
        r#"<draw:frame presentation:class="title" svg:x="0cm" svg:y="0cm" svg:width="4cm" svg:height="1cm"><draw:text-box><text:p>Click to edit the title</text:p></draw:text-box></draw:frame>"#,
        rect("<text:p>slide words</text:p>")
    );
    let t = of(doc.as_bytes());
    let labels: Vec<_> = t.sections.iter().map(|s| s.label.as_str()).collect();
    assert_eq!(labels, ["slide 1", "master \"Corporate\""]);
    assert!(t.text.contains("Confidential notice"));
    assert!(!t.text.contains("Click to edit"));
}

#[test]
fn paragraphs_past_the_bound_are_said() {
    let body = rect("<text:p>one</text:p><text:p>two</text:p><text:p>three</text:p>");
    let doc = fodp(&format!(r#"<draw:page draw:name="p">{body}</draw:page>"#));
    assert!(of(&doc).text.contains("three") && !of(&doc).truncated);
    let limits = Limits::default().with_max_items(2);
    let t = text(&doc, Format::Fodp, &limits, 1 << 20).unwrap();
    assert!(t.text.contains("two") && !t.text.contains("three"), "{t:?}");
    let what = "paragraphs of a text past the first 2";
    assert!(t.truncated && t.cut.as_deref().unwrap().contains(what));
    let c = convert(&doc, Format::Fodp, &limits).unwrap();
    assert!(c.warnings[0].contains(what), "{:?}", c.warnings);
}

#[test]
fn the_cap_cuts_the_text_and_says_so() {
    let pages = format!(
        "<draw:page>{}</draw:page>",
        rect("<text:p>aaaaaaaaaa</text:p><text:p>bbbbbbbbbb</text:p>")
    );
    let t = text(&fodp(&pages), Format::Fodp, &Limits::default(), 15).unwrap();
    assert!(t.truncated);
    assert!(t.text.len() <= 15);
    assert!(t.text.starts_with("slide") || t.text.starts_with('a'));
}

#[test]
fn it_refuses_what_the_converter_refuses() {
    // Not that format.
    assert!(matches!(
        text(
            &fixture("slides", "sample.ppt"),
            Format::Odp,
            &Limits::default(),
            1 << 20
        ),
        Err(Error::NotFormat(_))
    ));
    // Damaged: an error, no panic.
    let mut damaged = fixture("slides", "sample.ppt");
    for b in damaged.iter_mut().skip(512).take(4096) {
        *b = 0xFF;
    }
    assert!(text(&damaged, Format::Ppt, &Limits::default(), 1 << 20).is_err());
    // Past a limit.
    let mut small = Limits::default();
    small.max_input = 100;
    assert!(matches!(
        text(
            &fixture("slides", "sample.ppt"),
            Format::Ppt,
            &small,
            1 << 20
        ),
        Err(Error::TooLarge(_))
    ));
}

/// The words of the PPTX the converter writes for a fixture, in order.
fn pptx_words(pptx: &[u8]) -> Vec<String> {
    let mut z = Package::from_bytes(pptx).unwrap();
    let mut names: Vec<String> = z
        .names(usize::MAX)
        .into_iter()
        .filter(|n| n.starts_with("ppt/slides/slide") && n.ends_with(".xml"))
        .collect();
    names.sort_by_key(|n| {
        n.trim_start_matches("ppt/slides/slide")
            .trim_end_matches(".xml")
            .parse::<u32>()
            .unwrap_or(0)
    });
    let mut out = vec![];
    for n in names {
        let xml = String::from_utf8(z.read(&n, u64::MAX).unwrap().unwrap()).unwrap();
        let mut rest = xml.as_str();
        while let Some(i) = rest.find("<a:t>") {
            let from = i + 5;
            let j = rest[from..].find("</a:t>").unwrap();
            out.push(rest[from..from + j].to_string());
            rest = &rest[from + j..];
        }
    }
    out
}

#[test]
fn the_words_are_those_of_the_pptx_the_converter_writes() {
    for (dir, name, format) in [
        ("slides", "sample.ppt", Format::Ppt),
        ("slides", "sample.odp", Format::Odp),
        ("slides", "sample.key", Format::Keynote),
        ("draw", "sample.odg", Format::Odg),
    ] {
        let bytes = fixture(dir, name);
        let c = convert(&bytes, format, &Limits::default()).unwrap();
        let t = text(&bytes, format, &Limits::default(), 1 << 20).unwrap();
        let mine: Vec<&str> = t.text.split_whitespace().collect();
        let theirs: Vec<String> = pptx_words(&c.pptx)
            .iter()
            .flat_map(|w| w.split_whitespace().map(String::from).collect::<Vec<_>>())
            .collect();
        for w in &theirs {
            assert!(mine.contains(&w.as_str()), "{name}: {w} missing");
        }
    }
}
