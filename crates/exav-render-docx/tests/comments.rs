//! The comments of an open document, on made files.

#![forbid(unsafe_code)]

#[path = "../../exav-render-ooxml/tests/common/mod.rs"]
mod common;

use common::{WHITE, fonts, package};
use exav_render_docx::{Comment, Document as Word, Limits, Said, TextData};

const W: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
const W14: &str = "http://schemas.microsoft.com/office/word/2010/wordml";
const W15: &str = "http://schemas.microsoft.com/office/word/2012/wordml";
const NEW_PAGE: &str = r#"<w:p><w:r><w:br w:type="page"/></w:r></w:p>"#;

/// `comments` is what `word/comments.xml` holds, and `extended` what
/// `word/commentsExtended.xml` does.
fn word(body: &str, comments: &str, extended: &str) -> Vec<u8> {
    let of = |tag: &str, inner: &str| {
        format!(r#"<w:{tag} xmlns:w="{W}" xmlns:w14="{W14}">{inner}</w:{tag}>"#)
    };
    let page = r#"<w:sectPr><w:pgSz w:w="6000" w:h="4000"/><w:pgMar w:top="400" w:bottom="400" w:left="400" w:right="400"/></w:sectPr>"#;
    package(
        "word/document.xml",
        "wordprocessingml.document.main",
        vec![
            (
                "word/document.xml",
                of("document", &format!("<w:body>{body}{page}</w:body>")),
            ),
            ("word/comments.xml", of("comments", comments)),
            (
                "word/commentsExtended.xml",
                format!(r#"<w15:commentsEx xmlns:w15="{W15}">{extended}</w15:commentsEx>"#),
            ),
        ],
    )
}

fn run(text: &str) -> String {
    format!(r#"<w:r><w:t xml:space="preserve">{text}</w:t></w:r>"#)
}

fn paragraph(inner: &str) -> String {
    format!("<w:p>{inner}</w:p>")
}

fn start(id: usize) -> String {
    format!(r#"<w:commentRangeStart w:id="{id}"/>"#)
}

fn mark(id: usize) -> String {
    format!(r#"<w:r><w:commentReference w:id="{id}"/></w:r>"#)
}

fn end(id: usize) -> String {
    format!(r#"<w:commentRangeEnd w:id="{id}"/>{}"#, mark(id))
}

/// A comment whose paragraph has the id `id` in eight digits.
fn comment(id: usize, author: &str, text: &str) -> String {
    format!(
        r#"<w:comment w:id="{id}" w:author="{author}" w:date="2026-01-02T10:00:00Z"><w:p w14:paraId="{id:08X}"><w:r><w:t>{text}</w:t></w:r></w:p></w:comment>"#
    )
}

fn said(author: &str, text: &str) -> Said {
    Said {
        author: author.to_owned(),
        date: "2026-01-02T10:00:00".to_owned(),
        text: text.to_owned(),
    }
}

fn open(file: &[u8]) -> Word {
    fonts();
    Word::open(file, &Limits::default()).unwrap()
}

/// Where `text` is on the page: its left, its right and its baseline.
fn ink(data: &TextData, text: &str) -> [f64; 3] {
    let units: Vec<u16> = data.text.encode_utf16().collect();
    for (i, run) in data.runs.as_chunks::<10>().0.iter().enumerate() {
        let (from, to) = (data.starts[i] as usize, data.starts[i + 1] as usize);
        let line = String::from_utf16_lossy(&units[from..to]);
        // The text of these tests is ASCII: a byte is a character.
        if let Some(at) = line.find(text) {
            let edges = &data.edges[from * 2..to * 2];
            let left = f64::from(edges[at * 2]);
            let right = f64::from(edges[(at + text.len()) * 2 - 1]);
            return [run[4] + left, run[4] + right, run[5]];
        }
    }
    panic!("no {text:?} in {:?}", data.text);
}

fn is_over(doc: &mut Word, page: usize, comment: &Comment, text: &str) {
    let (data, _) = doc.text(page).unwrap();
    let [left, right, baseline] = ink(&data, text);
    let [x, y, w, h] = comment.area.expect("an area");
    assert!(
        (x - left).abs() < 0.5 && (x + w - right).abs() < 0.5,
        "{text}: {x} {w}, not {left} {right}"
    );
    assert!(y < baseline && baseline < y + h, "{y} {h} {baseline}");
}

#[test]
fn a_comment_is_on_its_words_with_its_replies() {
    let body = paragraph(&run("Before any of it"))
        + &paragraph(
            &[
                run("Some "),
                start(1),
                start(2),
                run("marked words"),
                end(1),
                end(2),
                run(" here"),
            ]
            .concat(),
        )
        + &paragraph(&[start(3), run("Settled"), end(3)].concat());
    let comments = comment(1, "Ada", "Look &lt;b&gt;here") + &comment(2, "Bob", "Agreed");
    let extended = r#"<w15:commentEx w15:paraId="00000001" w15:done="0"/><w15:commentEx w15:paraId="00000002" w15:paraIdParent="00000001" w15:done="0"/><w15:commentEx w15:paraId="00000003" w15:done="1"/>"#;
    let file = word(&body, &(comments + &comment(3, "Cy", "Done")), extended);
    let mut doc = open(&file);
    assert_eq!(doc.comment_count().unwrap(), (2, false));
    let found = doc.comments(0).unwrap();
    let [first, second] = &found[..] else {
        panic!("{found:?}");
    };
    assert_eq!(first.said, said("Ada", "Look <b>here"));
    assert_eq!(first.replies, [said("Bob", "Agreed")]);
    assert_eq!((first.resolved, second.resolved), (false, true));
    is_over(&mut doc, 0, first, "marked words");
    is_over(&mut doc, 0, second, "Settled");
}

/// Revisions and fields are drawn between the words the file holds.
#[test]
fn a_comment_is_found_among_what_the_file_does_not_say() {
    let inserted = |text: &str| {
        format!(
            r#"<w:ins w:id="90" w:author="A" w:date="2026-01-02T10:00:00Z">{}</w:ins>"#,
            run(text)
        )
    };
    // Drawn as the number of pages there are.
    let pages = format!(
        r#"<w:fldSimple w:instr=" NUMPAGES ">{}</w:fldSimple>"#,
        run("99")
    );
    for id in ["", r#" w14:paraId="0000AB01""#] {
        let body = paragraph(&run("A line above"))
            + &format!(
                "<w:p{id}>{}{}{pages}{}{}{}</w:p>",
                run("The old and "),
                inserted("quite new and "),
                start(1),
                run("commented") + &end(1),
                run(" text")
            );
        let mut doc = open(&word(&body, &comment(1, "Ada", "Why"), ""));
        let found = doc.comments(0).unwrap();
        is_over(&mut doc, 0, &found[0], "commented");
    }
}

#[test]
fn a_comment_over_several_lines_is_on_the_first() {
    for id in ["", r#" w14:paraId="0000AB01""#] {
        let long = "word ".repeat(60);
        let inner = run("Before ") + &start(1) + &run(&format!("First {long}")) + &end(1);
        let body = format!("<w:p{id}>{inner}</w:p>");
        let mut doc = open(&word(&body, &comment(1, "Ada", "Why"), ""));
        let found = doc.comments(0).unwrap();
        let (data, _) = doc.text(0).unwrap();
        let lines: Vec<f64> = (data.runs.as_chunks::<10>().0.iter())
            .map(|run| run[5])
            .collect();
        let [left, _, baseline] = ink(&data, "First");
        let next = lines.iter().find(|&&line| line > baseline + 1.0).unwrap();
        let [x, y, w, h] = found[0].area.unwrap();
        assert!((x - left).abs() < 0.5 && w > 100.0, "{x} {w} {left}");
        assert!(y < baseline && baseline < y + h && y + h < *next);
    }
}

#[test]
fn comments_are_on_the_page_of_their_text() {
    let long = "word ".repeat(400);
    let body = paragraph(&[start(1), run("On the first"), end(1)].concat())
        + &paragraph(&[run(&long), start(2), run("continued"), end(2)].concat())
        + NEW_PAGE
        // Its range opens in the paragraph before.
        + &paragraph(&(run("Nothing") + &start(3)))
        + &paragraph(&[run("The last words"), end(3)].concat())
        + &paragraph(&(run("Marked without a range") + &mark(4)));
    let comments: String = (1..=4).map(|id| comment(id, "Ada", "x")).collect();
    let mut doc = open(&word(&body, &comments, ""));
    let count = doc.layout().unwrap();
    assert!(count > 2);
    let all: Vec<(usize, Comment)> = (0..count)
        .flat_map(|page| {
            let here = doc.comments(page).unwrap();
            here.into_iter().map(move |comment| (page, comment))
        })
        .collect();
    let pages: Vec<usize> = all.iter().map(|(page, _)| *page).collect();
    assert_eq!(pages, [0, count - 2, count - 1, count - 1]);
    let texts = ["On the first", "continued", "The last words", "e"];
    for ((page, comment), text) in all.iter().zip(texts) {
        if text.len() > 1 {
            is_over(&mut doc, *page, comment, text);
        }
    }
    // The character before the mark.
    let (data, _) = doc.text(count - 1).unwrap();
    let [_, right, _] = ink(&data, "Marked without a range");
    let [x, _, w, _] = all[3].1.area.unwrap();
    assert!((x + w - right).abs() < 0.5 && w < 10.0, "{x} {w} {right}");
}

#[test]
fn a_comment_without_a_place_is_on_the_first_page() {
    let body = paragraph(&run("One")) + NEW_PAGE + &paragraph(&run("Two"));
    let mut doc = open(&word(&body, &comment(7, "Ada", "Lost"), ""));
    assert_eq!(doc.layout().unwrap(), 2);
    let found = doc.comments(0).unwrap();
    assert_eq!(found[0].said, said("Ada", "Lost"));
    assert_eq!(found[0].area, None);
    assert!(doc.comments(1).unwrap().is_empty());
}

/// The first pages of a long document leave out what may be on the others.
#[test]
fn comments_of_the_first_pages_are_those_on_them() {
    fonts();
    let marked = |id: usize, text: &str| paragraph(&[start(id), run(text), end(id)].concat());
    let filler: String = (0..600)
        .map(|i| paragraph(&run(&format!("Line {i}"))))
        .collect();
    let body = marked(1, "At the start") + &filler + &marked(2, "At the end");
    let comments = comment(1, "Ada", "near") + &comment(2, "Bob", "far");
    let file = word(&body, &comments, "");
    let limits = Limits::default();
    let (mut early, _) = Word::open_early(&file, &limits, 2).unwrap().unwrap();
    assert_eq!(early.comment_count().unwrap(), (2, false));
    let near = early.comments(0).unwrap();
    assert_eq!(near.len(), 1);
    assert_eq!(near[0].said.text, "near");
    let mut whole = Word::open(&file, &limits).unwrap();
    let last = whole.layout().unwrap() - 1;
    assert_eq!(whole.comments(0).unwrap(), near);
    let far = whole.comments(last).unwrap();
    is_over(&mut whole, last, &far[0], "At the end");
}

#[test]
fn replies_that_name_each_other_are_one_comment() {
    let ids = 1..=300;
    let body = paragraph(&(start(1) + &run("Words") + &end(1)));
    let comments: String = ids.clone().map(|id| comment(id, "Ada", "x")).collect();
    let extended: String = ids
        .map(|id| {
            let next = id % 300 + 1;
            format!(r#"<w15:commentEx w15:paraId="{id:08X}" w15:paraIdParent="{next:08X}"/>"#)
        })
        .collect();
    let mut doc = open(&word(&body, &comments, &extended));
    assert_eq!(doc.comment_count().unwrap(), (1, false));
    assert_eq!(doc.comments(0).unwrap()[0].replies.len(), 299);
}

#[test]
fn comments_over_a_limit_are_left_out_and_said_to_be() {
    fonts();
    let body = paragraph(&(start(1) + &run("Words") + &end(1)));
    let comments = comment(1, "Ada", "123456") + &comment(2, "Bob", "\u{e9}\u{e9}");
    let file = word(&body, &comments, "");
    let counted = |max_comments, max_comment_bytes| {
        let limits = Limits {
            max_comments,
            max_comment_bytes,
            ..Limits::default()
        };
        let mut doc = Word::open(&file, &limits).unwrap();
        let count = doc.comment_count().unwrap();
        let texts = doc.comments(0).unwrap().into_iter().map(|c| c.said.text);
        (count, texts.collect::<Vec<_>>())
    };
    let whole = vec!["123456".to_owned(), "\u{e9}\u{e9}".to_owned()];
    assert_eq!(counted(0, 0), ((2, false), whole.clone()));
    assert_eq!(counted(2, 16), ((2, false), whole.clone()));
    assert_eq!(counted(1, 0), ((1, true), whole[..1].to_vec()));
    assert_eq!(counted(0, 9), ((1, true), whole[..1].to_vec()));
    // Cut between two characters.
    let cut = vec![whole[0].clone(), "\u{e9}".to_owned()];
    assert_eq!(counted(0, 15), ((2, true), cut));
}

#[test]
fn ten_thousand_comments_on_one_paragraph_are_placed() {
    let ids = 1..=10_000;
    let marked: String = ids
        .clone()
        .map(|id| start(id) + &run("ab ") + &mark(id))
        .collect();
    let ends: String = ids.clone().map(end).collect();
    let comments: String = ids.map(|id| comment(id, "Ada", "x")).collect();
    let mut doc = open(&word(&paragraph(&(marked + &ends)), &comments, ""));
    let count = doc.layout().unwrap();
    let placed: usize = (0..count)
        .map(|page| {
            let here = doc.comments(page).unwrap();
            here.iter().filter(|c| c.area.is_some()).count()
        })
        .sum();
    assert_eq!(placed, 10_000);
}

#[test]
fn comments_do_not_change_what_is_drawn() {
    let words = |marked: bool| {
        let (open, close) = if marked {
            (start(1), end(1))
        } else {
            Default::default()
        };
        paragraph(&(run("Av") + &open + &run("AVA To") + &close + &run("Ta, and on")))
    };
    let mut plain = open(&word(&words(false), "", ""));
    let mut marked = open(&word(&words(true), &comment(1, "Ada", "x"), ""));
    assert_eq!(marked.comments(0).unwrap().len(), 1);
    let draw = |doc: &mut Word| doc.draw(0, 2.0, 0.0, 0.0, 600, 400, WHITE).unwrap().rgba;
    assert!(draw(&mut plain) == draw(&mut marked));
}
