//! exav's own: where headings and bookmarks are on the pages. The layout keeps
//! neither, so the paragraphs of the document are found again among those
//! drawn, both being in reading order.

use std::collections::HashMap;

use exav_render_ooxml::shim::guard;

use crate::docx_parse::inline::InlineNode;
use crate::docx_parse::paragraph::{Paragraph, ParagraphContent};
use crate::docx_parse::{BlockContent, get_paragraph_text};

/// The most paragraphs looked at.
pub(crate) const PARAGRAPHS: usize = 100_000;
/// How far past the last paragraph found the next is looked for.
pub(crate) const AHEAD: usize = 64;
/// Under this many bytes a text has to be the whole of the paragraph drawn.
const SHORT: usize = 4;

/// A paragraph as drawn, or the part of it on a page.
pub struct Shown {
    pub page: usize,
    /// Without spaces.
    pub text: String,
    pub top: f64,
}

pub struct Heading {
    pub level: u32,
    pub title: String,
    pub page: usize,
    pub top: f64,
}

#[derive(Default)]
pub struct Places {
    pub headings: Vec<Heading>,
    /// Page and top of each bookmark, by its name.
    pub bookmarks: HashMap<String, (usize, f64)>,
}

/// A paragraph to find, or bookmarks between two.
struct Wanted {
    text: String,
    heading: Option<(u32, String)>,
    bookmarks: Vec<String>,
}

pub fn squeeze(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

pub fn places(blocks: &[BlockContent], shown: &[Shown]) -> Places {
    let mut wanted = Vec::new();
    collect(blocks, false, 0, &mut wanted);
    let mut places = Places::default();
    let mut next = 0;
    // Bookmarks of what has no text, or is not found: those of the next found.
    let mut waiting = Vec::new();
    for paragraph in wanted {
        waiting.extend(paragraph.bookmarks);
        if paragraph.text.is_empty() {
            continue;
        }
        if !guard::work(1) {
            break;
        }
        let Some(at) = shown[next..]
            .iter()
            .take(AHEAD)
            .position(|shown| same(&shown.text, &paragraph.text))
        else {
            continue;
        };
        let found = &shown[next + at];
        next += at + 1;
        for name in waiting.drain(..) {
            places
                .bookmarks
                .entry(name)
                .or_insert((found.page, found.top));
        }
        if let Some((level, title)) = paragraph.heading {
            places.headings.push(Heading {
                level,
                title,
                page: found.page,
                top: found.top,
            });
        }
    }
    places
}

/// A list number may be drawn before the text, and a page may end within it.
pub(crate) fn same(shown: &str, text: &str) -> bool {
    shown == text
        || (text.len() >= SHORT && shown.ends_with(text))
        || (shown.len() >= SHORT && text.starts_with(shown))
}

fn collect(blocks: &[BlockContent], in_table: bool, depth: usize, wanted: &mut Vec<Wanted>) {
    for block in blocks {
        if wanted.len() >= PARAGRAPHS || depth > 32 || !guard::work(1) {
            return;
        }
        match block {
            BlockContent::Paragraph(paragraph) => {
                let text = get_paragraph_text(paragraph);
                let mut bookmarks = Vec::new();
                for content in &paragraph.content {
                    match content {
                        ParagraphContent::Inline(node) => named(node, 0, &mut bookmarks),
                        ParagraphContent::Tracked(tracked) => {
                            for node in &tracked.content {
                                named(node, 0, &mut bookmarks);
                            }
                        }
                        _ => {}
                    }
                }
                let title = text.trim();
                let heading = level(paragraph)
                    .filter(|_| !in_table && !title.is_empty())
                    .map(|level| (level, title.to_owned()));
                wanted.push(Wanted {
                    text: squeeze(&text),
                    heading,
                    bookmarks,
                });
            }
            BlockContent::Table(table) => {
                for row in &table.rows {
                    between(row.leading_bookmarks.iter().flatten(), wanted);
                    for cell in &row.cells {
                        between(cell.leading_bookmarks.iter().flatten(), wanted);
                        collect(&cell.content, true, depth + 1, wanted);
                    }
                }
            }
            BlockContent::BlockSdt(sdt) => collect(&sdt.content, in_table, depth + 1, wanted),
            BlockContent::RawXml(raw) => between([&raw.xml], wanted),
        }
    }
}

fn level(paragraph: &Paragraph) -> Option<u32> {
    let formatting = paragraph.formatting.as_ref()?;
    formatting
        .outline_level
        .filter(|level| (0.0..9.0).contains(level))
        .map(|level| level as u32 + 1)
        .or_else(|| {
            let style = formatting.style_id.as_deref()?;
            let level: u32 = style.strip_prefix("Heading")?.parse().ok()?;
            (1..=9).contains(&level).then_some(level)
        })
}

fn named(node: &InlineNode, depth: usize, names: &mut Vec<String>) {
    if depth > 32 {
        return;
    }
    let children = match node {
        InlineNode::BookmarkStart(start) => return names.push(start.name.clone()),
        InlineNode::Hyperlink(link) => link.structured_children.as_ref().unwrap_or(&link.children),
        InlineNode::InlineSdt(sdt) => &sdt.content,
        InlineNode::Tracked(tracked) => &tracked.content,
        _ => return,
    };
    for child in children {
        named(child, depth + 1, names);
    }
}

/// Bookmarks kept as the markup that starts them.
fn between<'a>(markup: impl IntoIterator<Item = &'a String>, wanted: &mut Vec<Wanted>) {
    let bookmarks: Vec<String> = markup
        .into_iter()
        .filter(|xml| {
            xml.trim_start()
                .split([' ', '>', '/'])
                .next()
                .is_some_and(|tag| tag.ends_with("bookmarkStart"))
        })
        .filter_map(|xml| {
            let rest = &xml[xml.find(":name=\"")? + 7..];
            Some(rest[..rest.find('"')?].to_owned())
        })
        .collect();
    if !bookmarks.is_empty() {
        wanted.push(Wanted {
            text: String::new(),
            heading: None,
            bookmarks,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::same;

    #[test]
    fn a_paragraph_is_known_by_its_text() {
        assert!(same("1.2Scope", "Scope"));
        assert!(same("Thefirsthalf", "Thefirsthalfofaparagraph"));
        assert!(same("1", "1"));
        assert!(!same("21", "1"));
        assert!(!same("a", "another"));
        assert!(!same("Scope12", "Scope"));
    }
}
