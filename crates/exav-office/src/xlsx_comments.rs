//! exav's own: the comments of a sheet, which the model does not read. A thread
//! is given as one comment, its answers under it.

use std::collections::HashMap;

use exav_office_base::shim::guard;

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
            .cloned()
            .unwrap_or_default();
        // Excel writes the author's name as the first line of the text too.
        let text = text
            .strip_prefix(author.as_str())
            .and_then(|rest| rest.strip_prefix(':'))
            .map_or(text.as_str(), str::trim_start)
            .to_owned();
        found.push(SheetComment { at, author, text });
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
