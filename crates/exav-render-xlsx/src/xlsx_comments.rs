//! exav's own: the comments of a sheet, which the model does not read. A thread
//! is given as one comment, its answers under it.

use std::collections::HashMap;

use exav_render_ooxml::shim::guard;

use crate::xlsx_model::CellRef;
use crate::xlsx_parse::chart::{
    directory_of, parse_relationships, relationship_part_path, type_is,
};
use crate::xlsx_parse::tree::{Element, parse_tree};
use crate::xlsx_parse::xml::resolve_part_path;

/// The most comments of a sheet, answers included.
const COMMENTS: usize = 10_000;

#[derive(Debug)]
pub(crate) struct SheetComment {
    pub(crate) at: CellRef,
    pub(crate) author: String,
    pub(crate) text: String,
}

/// The comments of the sheet stored at `sheet`, by row then column. `read`
/// gives the bytes of a part. A part that is missing or damaged has none.
pub(crate) fn sheet_comments(
    sheet: &str,
    read: impl Fn(&str) -> Option<Vec<u8>>,
) -> Vec<SheetComment> {
    let related = |part: &str| {
        let rels = read(&relationship_part_path(part))?;
        parse_relationships(&rels).ok()
    };
    let tree = |part: &str| parse_tree(&read(part)?).ok();
    let mut found: Vec<SheetComment> = Vec::new();
    let mut threads = Vec::new();
    for (_, kind, target) in related(sheet).unwrap_or_default() {
        let part = resolve_part_path(directory_of(sheet), &target);
        if type_is(&kind, "comments") {
            if let Some(root) = tree(&part) {
                notes(&root, &mut found);
            }
        } else if type_is(&kind, "threadedComment") {
            threads.extend(tree(&part));
        }
    }
    if !threads.is_empty() {
        let persons = related("xl/workbook.xml")
            .unwrap_or_default()
            .into_iter()
            .find(|(_, kind, _)| type_is(kind, "person"))
            .and_then(|(_, _, target)| tree(&resolve_part_path("xl", &target)));
        let names: HashMap<&str, &str> = persons
            .iter()
            .flat_map(Element::child_elements)
            .filter_map(|p| Some((p.attribute_local("id")?, p.attribute_local("displayName")?)))
            .collect();
        for root in &threads {
            thread(root, &names, &mut found);
        }
    }
    found.sort_by_key(|comment| (comment.at.row, comment.at.col));
    found
}

fn place(comment: &Element) -> Option<CellRef> {
    CellRef::parse_a1(comment.attribute_local("ref")?).ok()
}

fn notes(root: &Element, found: &mut Vec<SheetComment>) {
    let authors: Vec<String> = root
        .child("authors")
        .into_iter()
        .flat_map(Element::child_elements)
        .map(Element::text_content)
        .collect();
    let comments = root
        .child("commentList")
        .into_iter()
        .flat_map(Element::child_elements);
    for comment in comments {
        if found.len() >= COMMENTS || !guard::work(1) {
            guard::left_out(guard::Reason::LeftOut);
            return;
        }
        let (Some(at), Some(rich)) = (place(comment), comment.child("text")) else {
            continue;
        };
        // Not the phonetic guides, `rPh`.
        let text: String = rich
            .child_elements()
            .filter_map(|child| match child.local_name() {
                "t" => Some(child),
                "r" => child.child("t"),
                _ => None,
            })
            .map(Element::text_content)
            .collect();
        let author = comment
            .attribute_local("authorId")
            .and_then(|id| authors.get(id.parse::<usize>().ok()?))
            .map_or("", String::as_str);
        if !guard::memory((author.len() + text.len()) as u64) {
            return;
        }
        // Excel writes the author's name as the first line of the text too.
        let text = text
            .strip_prefix(author)
            .and_then(|rest| rest.strip_prefix(':'))
            .map_or(text.as_str(), str::trim_start)
            .to_owned();
        found.push(SheetComment {
            at,
            author: author.to_owned(),
            text,
        });
    }
}

/// The comments of a thread, in place of the note that older versions show.
fn thread(root: &Element, names: &HashMap<&str, &str>, found: &mut Vec<SheetComment>) {
    let mut started: HashMap<(u32, u32), usize> = HashMap::new();
    found.retain(|note| !note.author.starts_with("tc="));
    for comment in root.child_elements() {
        if started.len() >= COMMENTS || !guard::work(1) {
            guard::left_out(guard::Reason::LeftOut);
            return;
        }
        let Some(at) = place(comment) else {
            continue;
        };
        let author = comment
            .attribute_local("personId")
            .and_then(|id| names.get(id))
            .copied()
            .unwrap_or_default();
        let text = comment
            .child("text")
            .map(Element::text_content)
            .unwrap_or_default();
        if !guard::memory((author.len() + text.len()) as u64) {
            return;
        }
        match started.get(&(at.row, at.col)) {
            Some(&first) => {
                let whole: &mut String = &mut found[first].text;
                whole.push_str("\n\n");
                if !author.is_empty() {
                    whole.push_str(author);
                    whole.push_str(": ");
                }
                whole.push_str(&text);
            }
            None => {
                started.insert((at.row, at.col), found.len());
                found.push(SheetComment {
                    at,
                    author: author.to_owned(),
                    text,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each comment holds the name of its author.
    #[test]
    fn a_long_name_with_many_comments_is_held_to_the_memory_limit() {
        let name = "a".repeat(10_000);
        let read = |thread: bool, part: &str| {
            let one = |i: usize| match thread {
                true => format!(r#"<c ref="A{i}" personId="p"><text>x</text></c>"#),
                false => {
                    format!(r#"<comment ref="A{i}" authorId="0"><text><t>x</t></text></comment>"#)
                }
            };
            let all: String = (1..=1000).map(one).collect();
            let relation = |kind: &str| {
                format!(r#"<R><Relationship Id="r" Type="x/{kind}" Target="/xl/{kind}"/></R>"#)
            };
            Some(match part {
                "xl/_rels/s.xml.rels" if thread => relation("threadedComment"),
                "xl/_rels/s.xml.rels" => relation("comments"),
                "xl/_rels/workbook.xml.rels" => relation("person"),
                "xl/person" => format!(r#"<l><p id="p" displayName="{name}"/></l>"#),
                "xl/comments" => format!(
                    "<c><authors><author>{name}</author></authors><commentList>{all}</commentList></c>"
                ),
                "xl/threadedComment" => format!("<T>{all}</T>"),
                _ => return None,
            })
        };
        for thread in [false, true] {
            let found = |file_memory| {
                let limits = guard::Limits {
                    file_memory,
                    ..guard::Limits::OFF
                };
                let (found, report) = guard::file(limits, || {
                    sheet_comments("xl/s.xml", |part| Some(read(thread, part)?.into_bytes()))
                });
                (found.len(), report.is_partial())
            };
            assert_eq!(found(None), (1000, false), "{thread}");
            let (some, partial) = found(Some(5_000_000));
            assert!((1..600).contains(&some) && partial, "{thread} {some}");
        }
    }
}
