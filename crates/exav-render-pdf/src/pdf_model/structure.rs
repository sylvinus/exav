//! The structure tree (ISO 32000-2 14.7 and 14.8).

use std::collections::HashSet;

use super::{Bounds, Model, ObjectIdentifier, Raw, Read, Walk, lossy};
use crate::hayro::syntax::object::{Dict, Object};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellScope {
    Row,
    Column,
    Both,
}

/// What a table cell says about itself (ISO 32000-2 table 385).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TableAttributes {
    /// Of a header cell.
    pub scope: Option<CellScope>,
    /// The `id`s of the header cells of this cell.
    pub headers: Vec<String>,
    pub row_span: Option<u64>,
    pub col_span: Option<u64>,
}

/// What an element holds, in the order written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kid {
    /// An index into [`Structure::elements`].
    Element(usize),
    /// The marked content of a page, by its `MCID`. `stream`: it is in that
    /// form's content, not the page's.
    Content {
        page: Option<usize>,
        mcid: i64,
        stream: Option<ObjectIdentifier>,
    },
    /// A whole annotation or XObject.
    Object {
        page: Option<usize>,
        object: ObjectIdentifier,
    },
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Element {
    /// `None`: at the top.
    pub parent: Option<usize>,
    /// The role after `/RoleMap`: `P`, `H1`, `Table`, `Figure`.
    pub role: String,
    /// The type as written.
    pub written: String,
    pub id: Option<String>,
    pub title: Option<String>,
    /// A description, for what is not text.
    pub alt: Option<String>,
    /// The text the content stands for.
    pub actual_text: Option<String>,
    /// The expansion of an abbreviation.
    pub expansion: Option<String>,
    /// As written on this element; one without takes its parent's.
    pub lang: Option<String>,
    pub table: TableAttributes,
    pub kids: Vec<Kid>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Structure {
    /// A parent comes before its children.
    pub elements: Vec<Element>,
    /// The elements at the top.
    pub roots: Vec<usize>,
}

impl Structure {
    /// The marked content of page `page` in reading order, each with the index
    /// of the element that holds it.
    pub fn page_content(&self, page: usize) -> Vec<(i64, usize)> {
        let mut out = Vec::new();
        let mut stack: Vec<(usize, usize)> = self.roots.iter().rev().map(|&r| (r, 0)).collect();
        while let Some((element, mut at)) = stack.pop() {
            while let Some(kid) = self.elements[element].kids.get(at) {
                at += 1;
                match *kid {
                    Kid::Element(child) => {
                        stack.push((element, at));
                        stack.push((child, 0));
                        break;
                    }
                    Kid::Content {
                        page: Some(p),
                        mcid,
                        stream: None,
                    } if p == page => out.push((mcid, element)),
                    _ => {}
                }
            }
        }
        out
    }
}

/// A kid to read: its value, the element above, its level, and the page it
/// takes from above.
struct Pending<'p> {
    value: Raw<'p>,
    parent: Option<usize>,
    depth: usize,
    page: Option<usize>,
}

impl<'p> Model<'p> {
    /// The structure tree; `None` when the document has none.
    pub fn structure(&self, bounds: &Bounds) -> Read<Option<Structure>> {
        let mut walk = self.walk(bounds);
        let Some(root) = walk.dict(&self.catalog(), b"StructTreeRoot") else {
            return walk.done(None);
        };
        let roles = walk.dict(&root, b"RoleMap").unwrap_or_default();
        let mut out = Structure::default();
        let mut seen = HashSet::new();
        seen.extend(root.obj_id());
        let mut stack = Vec::new();
        push_kids(&mut walk, &mut stack, &root, None, 0, None);
        while let Some(next) = stack.pop() {
            let Pending {
                value,
                parent,
                depth,
                page,
            } = next;
            if !walk.first_visit(&value, &mut seen) {
                continue;
            }
            if !walk.item() {
                break;
            }
            let Some(object) = walk.resolve(value) else {
                continue;
            };
            let kid = match object {
                Object::Number(n) => Some(Kid::Content {
                    page,
                    mcid: n.as_i64(),
                    stream: None,
                }),
                Object::Array(a) => {
                    let members = walk.members(Some(a));
                    stack.extend(members.into_iter().rev().map(|value| Pending {
                        value,
                        parent,
                        depth,
                        page,
                    }));
                    None
                }
                Object::Dict(d) => self.node(
                    &mut walk, &mut stack, &mut out, &roles, d, parent, depth, page,
                ),
                _ => None,
            };
            if let (Some(kid), Some(parent)) = (kid, parent) {
                out.elements[parent].kids.push(kid);
            }
        }
        walk.done(Some(out))
    }

    /// A dictionary of the tree: a marked content reference, an object
    /// reference, or an element.
    #[allow(clippy::too_many_arguments)]
    fn node(
        &self,
        walk: &mut Walk<'p>,
        stack: &mut Vec<Pending<'p>>,
        out: &mut Structure,
        roles: &Dict<'p>,
        dict: Dict<'p>,
        parent: Option<usize>,
        depth: usize,
        page: Option<usize>,
    ) -> Option<Kid> {
        let page = dict
            .get_ref(b"Pg")
            .and_then(|r| self.page_ids.get(&r.into()).copied())
            .or(page);
        match walk.name(&dict, b"Type").as_deref() {
            Some(b"MCR") => {
                return Some(Kid::Content {
                    page,
                    mcid: walk.integer(&dict, b"MCID")?,
                    stream: dict.get_ref(b"Stm").map(Into::into),
                });
            }
            Some(b"OBJR") => {
                return Some(Kid::Object {
                    page,
                    object: dict.get_ref(b"Obj")?.into(),
                });
            }
            _ => {}
        }
        let written = walk.name_string(&dict, b"S")?;
        let role = mapped_role(walk, roles, &written);
        let index = out.elements.len();
        out.elements.push(Element {
            parent,
            role,
            written,
            id: walk.text(&dict, b"ID"),
            title: walk.text(&dict, b"T"),
            alt: walk.text(&dict, b"Alt"),
            actual_text: walk.text(&dict, b"ActualText"),
            expansion: walk.text(&dict, b"E"),
            lang: walk.text(&dict, b"Lang"),
            table: table_attributes(walk, &dict),
            kids: Vec::new(),
        });
        match parent {
            Some(p) => out.elements[p].kids.push(Kid::Element(index)),
            None => out.roots.push(index),
        }
        if dict.contains_key(b"K") && walk.depth(depth + 1) {
            push_kids(walk, stack, &dict, Some(index), depth + 1, page);
        }
        None
    }
}

fn push_kids<'p>(
    walk: &mut Walk<'p>,
    stack: &mut Vec<Pending<'p>>,
    node: &Dict<'p>,
    parent: Option<usize>,
    depth: usize,
    page: Option<usize>,
) {
    let Some(value) = node.get_raw::<Object<'p>>(b"K") else {
        return;
    };
    // An array is opened here, so that its members and not it are visited.
    let copy = walk.copy(&value);
    let values = match walk.resolve(copy) {
        Some(Object::Array(a)) => walk.members(Some(a)),
        _ => vec![value],
    };
    stack.extend(values.into_iter().rev().map(|value| Pending {
        value,
        parent,
        depth,
        page,
    }));
}

fn mapped_role<'p>(walk: &mut Walk<'p>, roles: &Dict<'p>, written: &str) -> String {
    let mut role = written.to_owned();
    let mut seen = HashSet::new();
    while seen.insert(role.clone()) {
        match walk.name(roles, role.as_bytes()) {
            Some(next) => role = lossy(&next),
            None => break,
        }
    }
    role
}

/// The attributes of the `Table` owner in `/A`: a dictionary, or an array of
/// them with revision numbers.
fn table_attributes<'p>(walk: &mut Walk<'p>, element: &Dict<'p>) -> TableAttributes {
    let mut out = TableAttributes::default();
    let dicts: Vec<Dict<'p>> = match walk.get(element, b"A") {
        Some(Object::Dict(d)) => vec![d],
        Some(Object::Array(a)) => walk
            .members(Some(a))
            .into_iter()
            .filter_map(|v| walk.resolve(v).and_then(Object::into_dict))
            .collect(),
        _ => return out,
    };
    for d in dicts {
        if walk.name(&d, b"O").as_deref() != Some(b"Table") {
            continue;
        }
        out.scope = match walk.name(&d, b"Scope").as_deref() {
            Some(b"Row") => Some(CellScope::Row),
            Some(b"Column") => Some(CellScope::Column),
            Some(b"Both") => Some(CellScope::Both),
            _ => out.scope,
        };
        let headers = walk.array(&d, b"Headers");
        for header in walk.members(headers) {
            if let Some(s) = walk.resolve(header).and_then(Object::into_string) {
                out.headers.push(super::text::decode(&s));
            }
        }
        let span = |walk: &mut Walk<'p>, key: &[u8]| {
            walk.integer(&d, key).and_then(|n| u64::try_from(n).ok())
        };
        out.row_span = span(walk, b"RowSpan").or(out.row_span);
        out.col_span = span(walk, b"ColSpan").or(out.col_span);
    }
    out
}
