// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Speaker notes parsing and write-back.

use crate::pptx_parse::PptxError;
use crate::pptx_parse::relationships::{Relationship, relationship_types};
use crate::pptx_parse::xml::{ParseBudget, XmlElement, XmlNode, parse_xml, serialize_xml};

pub(crate) const CT_NOTES_SLIDE: &str =
    "application/vnd.openxmlformats-officedocument.presentationml.notesSlide+xml";

const NS_A: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
const NS_P: &str = "http://schemas.openxmlformats.org/presentationml/2006/main";

pub(crate) fn slide_notes_part(relationships: &[Relationship]) -> Option<String> {
    relationships
        .iter()
        .find(|relationship| relationship.is_type(relationship_types::NOTES_SLIDE))
        .and_then(|relationship| relationship.resolved_target.clone())
}

/// A parsed notes page's speaker notes as plain text.
pub(crate) fn notes_text(root: &XmlElement) -> String {
    let Some(tree) = root.child("cSld").and_then(|common| common.child("spTree")) else {
        return String::new();
    };
    let Some(body) = notes_body_shape(tree).and_then(|shape| shape.child("txBody")) else {
        return String::new();
    };
    body.children_named("p")
        .map(|paragraph| {
            paragraph
                .children
                .iter()
                .filter_map(|node| match node {
                    XmlNode::Element(element) => match element.local_name() {
                        "r" | "fld" => Some(
                            element
                                .children_named("t")
                                .map(XmlElement::text_content)
                                .collect::<String>(),
                        ),
                        "br" => Some("\n".to_owned()),
                        _ => None,
                    },
                    _ => None,
                })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn notes_body_shape(tree: &XmlElement) -> Option<&XmlElement> {
    tree.children_named("sp").find(|shape| is_notes_body(shape))
}

fn is_notes_body(shape: &XmlElement) -> bool {
    shape
        .child("nvSpPr")
        .and_then(|nv| nv.child("nvPr"))
        .and_then(|nv_pr| nv_pr.child("ph"))
        .is_some_and(|ph| ph.attribute("type") == Some("body"))
}

/// Replaces notes text while preserving other notes-page content.
pub(crate) fn patch_notes_xml(
    bytes: &[u8],
    part: &str,
    text: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<Vec<u8>, PptxError> {
    let mut root = parse_xml(bytes, part, budget)?;
    let tree = match root
        .child_mut("cSld")
        .and_then(|common| common.child_mut("spTree"))
    {
        Some(tree) => tree,
        None => {
            return Err(PptxError::Write {
                part: part.to_owned(),
                message: "notes slide has no shape tree".to_owned(),
            });
        }
    };
    let shape_id = next_shape_id(tree);
    let existing = tree.children.iter_mut().find_map(|child| match child {
        XmlNode::Element(element) if element.local_name() == "sp" && is_notes_body(element) => {
            Some(element)
        }
        _ => None,
    });
    match existing {
        Some(shape) => {
            let body = match shape.child_mut("txBody") {
                Some(body) => body,
                None => {
                    shape.children.push(XmlNode::Element(notes_text_body("")));
                    shape.child_mut("txBody").expect("just inserted")
                }
            };
            let paragraphs: Vec<_> = body.children_named("p").cloned().collect();
            body.children.retain(
                |child| !matches!(child, XmlNode::Element(element) if element.local_name() == "p"),
            );
            for (index, line) in text.split('\n').enumerate() {
                let paragraph = paragraphs.get(index).or_else(|| paragraphs.last());
                body.children.push(XmlNode::Element(match paragraph {
                    Some(paragraph) => replace_notes_paragraph(paragraph.clone(), line),
                    None => notes_paragraph(line),
                }));
            }
        }
        None => tree
            .children
            .push(XmlNode::Element(notes_body_shape_xml(text, shape_id))),
    }
    Ok(serialize_xml(&root))
}

/// Mints a minimal notes slide.
pub(crate) fn notes_slide_xml(text: &str) -> Vec<u8> {
    let tree = XmlElement::new("p:spTree")
        .with_child(
            XmlElement::new("p:nvGrpSpPr")
                .with_child(
                    XmlElement::new("p:cNvPr")
                        .with_attribute("id", "1")
                        .with_attribute("name", ""),
                )
                .with_child(XmlElement::new("p:cNvGrpSpPr"))
                .with_child(XmlElement::new("p:nvPr")),
        )
        .with_child(XmlElement::new("p:grpSpPr"))
        .with_child(notes_body_shape_xml(text, 2));
    let root = XmlElement::new("p:notes")
        .with_attribute("xmlns:a", NS_A)
        .with_attribute("xmlns:p", NS_P)
        .with_child(XmlElement::new("p:cSld").with_child(tree));
    serialize_xml(&root)
}

/// A `<p:sp>` body placeholder shape carrying `text` as its paragraphs.
fn notes_body_shape_xml(text: &str, id: u64) -> XmlElement {
    XmlElement::new("p:sp")
        .with_attribute("xmlns:p", NS_P)
        .with_attribute("xmlns:a", NS_A)
        .with_child(
            XmlElement::new("p:nvSpPr")
                .with_child(
                    XmlElement::new("p:cNvPr")
                        .with_attribute("id", id.to_string())
                        .with_attribute("name", "Notes Placeholder"),
                )
                .with_child(
                    XmlElement::new("p:cNvSpPr")
                        .with_child(XmlElement::new("a:spLocks").with_attribute("noGrp", "1")),
                )
                .with_child(
                    XmlElement::new("p:nvPr").with_child(
                        XmlElement::new("p:ph")
                            .with_attribute("type", "body")
                            .with_attribute("idx", "1"),
                    ),
                ),
        )
        .with_child(
            XmlElement::new("p:spPr").with_child(
                XmlElement::new("a:xfrm")
                    .with_child(
                        XmlElement::new("a:off")
                            .with_attribute("x", "685800")
                            .with_attribute("y", "4351338"),
                    )
                    .with_child(
                        XmlElement::new("a:ext")
                            .with_attribute("cx", "5486400")
                            .with_attribute("cy", "3200400"),
                    ),
            ),
        )
        .with_child(notes_text_body(text))
}

fn next_shape_id(element: &XmlElement) -> u64 {
    element
        .children
        .iter()
        .filter_map(|node| match node {
            XmlNode::Element(child) => Some(next_shape_id(child)),
            _ => None,
        })
        .chain(
            (element.local_name() == "cNvPr")
                .then(|| {
                    element
                        .attribute("id")
                        .and_then(|id| id.parse::<u32>().ok())
                        .map(|id| u64::from(id) + 1)
                })
                .flatten(),
        )
        .max()
        .unwrap_or(1)
}

fn notes_text_body(text: &str) -> XmlElement {
    let mut body = XmlElement::new("p:txBody")
        .with_attribute("xmlns:p", NS_P)
        .with_attribute("xmlns:a", NS_A)
        .with_child(XmlElement::new("a:bodyPr"))
        .with_child(XmlElement::new("a:lstStyle"));
    for line in text.split('\n') {
        body = body.with_child(notes_paragraph(line));
    }
    body
}

fn notes_paragraph(text: &str) -> XmlElement {
    XmlElement::new("a:p")
        .with_attribute("xmlns:a", NS_A)
        .with_child(
            XmlElement::new("a:r").with_child(XmlElement::new("a:t").with_text(text.to_owned())),
        )
}

fn replace_notes_paragraph(mut paragraph: XmlElement, text: &str) -> XmlElement {
    let mut runs: Vec<_> = paragraph.children_named("r").cloned().collect();
    if runs.is_empty() {
        runs.push(XmlElement::new("a:r").with_attribute("xmlns:a", NS_A));
    }
    paragraph.children.retain(|child| {
        !matches!(child, XmlNode::Element(element) if matches!(element.local_name(), "r" | "fld" | "br"))
    });
    let run_count = runs.len();
    let mut remaining = text.chars().peekable();
    let mut replacements = Vec::with_capacity(run_count);
    for (index, mut run) in runs.into_iter().enumerate() {
        let count = if index + 1 == run_count {
            usize::MAX
        } else {
            run.children_named("t")
                .map(|text| text.text_content().chars().count())
                .sum()
        };
        let text: String = remaining.by_ref().take(count).collect();
        run.children.retain(
            |child| !matches!(child, XmlNode::Element(element) if element.local_name() == "t"),
        );
        run.children.push(XmlNode::Element(
            XmlElement::new("a:t")
                .with_attribute("xmlns:a", NS_A)
                .with_text(text),
        ));
        replacements.push(XmlNode::Element(run));
    }
    let position = paragraph.children.iter().position(|child| {
        matches!(child, XmlNode::Element(element) if element.local_name() == "endParaRPr")
    }).unwrap_or(paragraph.children.len());
    paragraph.children.splice(position..position, replacements);
    paragraph
}

