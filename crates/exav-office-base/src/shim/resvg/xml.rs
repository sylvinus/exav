//! The part of `roxmltree`'s interface the SVG code calls, over `quick-xml`:
//! a whole document as a flat list of elements and texts.
//!
//! Strict where it matters for a drawing: a document type is refused unless
//! asked for, tags must match, and only the five predefined entities and
//! character references are known.

use std::borrow::Cow;

use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

const SVG_NS: &str = "http://www.w3.org/2000/svg";
const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
const XLINK_NS: &str = "http://www.w3.org/1999/xlink";

/// Attributes one element may carry. Comparing them for duplicates is
/// quadratic in this.
const MAX_ATTRIBUTES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    DtdDetected,
    NodesLimitReached,
    Malformed,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Error::DtdDetected => "the document declares a type",
            Error::NodesLimitReached => "too many nodes",
            Error::Malformed => "not well-formed XML",
        })
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Copy, Debug)]
pub struct ParsingOptions {
    /// A document type is skipped over when allowed: its entities are never
    /// defined.
    pub allow_dtd: bool,
    pub nodes_limit: u32,
}

impl Default for ParsingOptions {
    fn default() -> Self {
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 1 << 20,
        }
    }
}

struct Element<'input> {
    name: &'input str,
    prefix: &'input str,
    namespace: Option<&'static str>,
    attributes: Vec<AttributeData<'input>>,
}

struct AttributeData<'input> {
    name: &'input str,
    namespace: Option<&'static str>,
    value: Cow<'input, str>,
}

enum Kind<'input> {
    Root,
    Element(Element<'input>),
    Text(String),
}

struct NodeData<'input> {
    kind: Kind<'input>,
    parent: usize,
    children: Vec<usize>,
    /// One past the last node under this one: nodes are in document order.
    end: usize,
}

pub struct Document<'input> {
    nodes: Vec<NodeData<'input>>,
    text: &'input str,
}

/// A node's place in document order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeId(usize);

impl NodeId {
    pub fn get_usize(self) -> usize {
        self.0
    }
}

impl<'input> Document<'input> {
    pub fn parse(text: &'input str) -> Result<Self, Error> {
        Self::parse_with_options(text, ParsingOptions::default())
    }

    pub fn parse_with_options(text: &'input str, options: ParsingOptions) -> Result<Self, Error> {
        let mut reader = Reader::from_str(text);
        reader.config_mut().check_end_names = true;
        reader.config_mut().check_comments = true;
        let mut nodes = vec![NodeData {
            kind: Kind::Root,
            parent: 0,
            children: Vec::new(),
            end: 0,
        }];
        let mut open = vec![0_usize];
        let mut roots = 0;
        loop {
            let parent = *open.last().ok_or(Error::Malformed)?;
            let event = reader.read_event().map_err(|_| Error::Malformed)?;
            let kind = match &event {
                Event::Start(start) | Event::Empty(start) => {
                    if parent == 0 {
                        roots += 1;
                    }
                    Kind::Element(element(text, &reader, start)?)
                }
                Event::End(_) => {
                    if open.len() < 2 {
                        return Err(Error::Malformed);
                    }
                    let end = nodes.len();
                    nodes[parent].end = end;
                    open.pop();
                    continue;
                }
                Event::Text(t) => Kind::Text(t.xml10_content().into_owned()),
                Event::CData(t) => Kind::Text(t.to_string()),
                Event::GeneralRef(r) => {
                    let c = match r.resolve_char_ref() {
                        Ok(Some(c)) => c.to_string(),
                        _ => quick_xml::escape::resolve_predefined_entity(r)
                            .ok_or(Error::Malformed)?
                            .to_owned(),
                    };
                    Kind::Text(c)
                }
                Event::DocType(_) => {
                    if !options.allow_dtd {
                        return Err(Error::DtdDetected);
                    }
                    continue;
                }
                Event::Comment(_) | Event::Decl(_) | Event::PI(_) => continue,
                Event::Eof => break,
            };
            if let Kind::Text(s) = &kind {
                if parent == 0 {
                    if s.chars()
                        .all(|c| c.is_ascii_whitespace() || c == '\u{feff}')
                    {
                        continue;
                    }
                    return Err(Error::Malformed);
                }
                // One text node for a run of text and references.
                if let Some(&last) = nodes[parent].children.last()
                    && last + 1 == nodes.len()
                    && let Kind::Text(held) = &mut nodes[last].kind
                {
                    held.push_str(s);
                    continue;
                }
            }
            let at = nodes.len();
            if at > options.nodes_limit as usize {
                return Err(Error::NodesLimitReached);
            }
            nodes[parent].children.push(at);
            nodes.push(NodeData {
                kind,
                parent,
                children: Vec::new(),
                end: at + 1,
            });
            if matches!(event, Event::Start(_)) {
                open.push(at);
            }
        }
        if open.len() != 1 || roots != 1 {
            return Err(Error::Malformed);
        }
        nodes[0].end = nodes.len();
        Ok(Document { nodes, text })
    }

    pub fn input_text(&self) -> &'input str {
        self.text
    }

    fn node<'a>(&'a self, at: usize) -> Node<'a, 'input> {
        Node { document: self, at }
    }

    pub fn root(&self) -> Node<'_, 'input> {
        self.node(0)
    }

    pub fn root_element(&self) -> Node<'_, 'input> {
        let at = self.nodes[0]
            .children
            .iter()
            .copied()
            .find(|&c| matches!(self.nodes[c].kind, Kind::Element(_)))
            .unwrap_or(0);
        self.node(at)
    }

    pub fn descendants(&self) -> impl Iterator<Item = Node<'_, 'input>> {
        self.root().descendants()
    }
}

/// The element of a start tag, borrowing from `text` what needs no change.
fn element<'input>(
    text: &'input str,
    reader: &Reader<&[u8]>,
    start: &BytesStart<'_>,
) -> Result<Element<'input>, Error> {
    // The tag's bytes sit in `text` just before the reader's position.
    let end = usize::try_from(reader.buffer_position()).map_err(|_| Error::Malformed)?;
    let from = text
        .get(..end)
        .and_then(|head| head.rfind('<'))
        .ok_or(Error::Malformed)?;
    let tag = &text[from + 1..end];
    let full = tag
        .split(|c: char| c.is_ascii_whitespace() || c == '/' || c == '>')
        .next()
        .filter(|n| *n == start.name().as_ref())
        .ok_or(Error::Malformed)?;
    let (prefix, name) = full.split_once(':').unwrap_or(("", full));
    let mut attributes: Vec<AttributeData<'input>> = Vec::new();
    let mut namespace = None;
    for attribute in start.attributes().with_checks(false) {
        let attribute = attribute.map_err(|_| Error::Malformed)?;
        let key = attribute.key.as_ref();
        let value = attribute
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
            .map_err(|_| Error::Malformed)?
            .into_owned();
        if key == "xmlns" || key.starts_with("xmlns:") {
            if key == "xmlns" && value == SVG_NS {
                namespace = Some(SVG_NS);
            }
            continue;
        }
        let (key_prefix, local) = key.split_once(':').unwrap_or(("", key));
        let key_namespace = match key_prefix {
            "" => None,
            "xml" => Some(XML_NS),
            "xlink" => Some(XLINK_NS),
            _ => Some("?"),
        };
        if attributes.len() == MAX_ATTRIBUTES
            || attributes
                .iter()
                .any(|a| a.name == local && a.namespace == key_namespace)
        {
            return Err(Error::Malformed);
        }
        // The name as a slice of the document, which outlives the event.
        let at = tag.find(local).ok_or(Error::Malformed)?;
        attributes.push(AttributeData {
            name: &tag[at..at + local.len()],
            namespace: key_namespace,
            value: Cow::Owned(value),
        });
    }
    Ok(Element {
        name,
        prefix,
        namespace,
        attributes,
    })
}

#[derive(Clone, Copy)]
pub struct Node<'a, 'input> {
    document: &'a Document<'input>,
    at: usize,
}

/// A name without its prefix.
#[derive(Clone, Copy, Debug)]
pub struct TagName<'a> {
    name: &'a str,
    namespace: Option<&'static str>,
}

impl<'a> TagName<'a> {
    /// None for a plain element (see `Node::is_plain`), else a name that is
    /// no known namespace.
    pub fn namespace(&self) -> Option<&'a str> {
        self.namespace
    }

    pub fn name(&self) -> &'a str {
        self.name
    }
}

#[derive(Clone, Copy)]
pub struct Attribute<'a> {
    name: &'a str,
    namespace: Option<&'static str>,
    value: &'a str,
}

impl<'a> Attribute<'a> {
    pub fn name(&self) -> &'a str {
        self.name
    }

    pub fn namespace(&self) -> Option<&'a str> {
        self.namespace
    }

    pub fn value(&self) -> &'a str {
        self.value
    }
}

impl<'a, 'input> Node<'a, 'input> {
    fn data(&self) -> &'a NodeData<'input> {
        &self.document.nodes[self.at]
    }

    fn element(&self) -> Option<&'a Element<'input>> {
        match &self.data().kind {
            Kind::Element(e) => Some(e),
            _ => None,
        }
    }

    pub fn is_element(&self) -> bool {
        self.element().is_some()
    }

    pub fn is_text(&self) -> bool {
        matches!(self.data().kind, Kind::Text(_))
    }

    /// Empty for what is not an element.
    pub fn tag_name(&self) -> TagName<'a> {
        TagName {
            name: self.element().map_or("", |e| e.name),
            namespace: (self.is_element() && !self.is_plain()).then_some("?"),
        }
    }

    pub fn id(&self) -> NodeId {
        NodeId(self.at)
    }

    pub fn parent(&self) -> Option<Node<'a, 'input>> {
        (self.at != 0).then(|| self.document.node(self.data().parent))
    }

    pub fn parent_element(&self) -> Option<Node<'a, 'input>> {
        self.parent().filter(Node::is_element)
    }

    /// Whether the element is written without a prefix, or in the SVG
    /// namespace by its own declaration.
    pub fn is_plain(&self) -> bool {
        self.element()
            .is_some_and(|e| e.prefix.is_empty() || e.namespace == Some(SVG_NS))
    }

    pub fn attributes(&self) -> impl ExactSizeIterator<Item = Attribute<'a>> + use<'a, 'input> {
        self.element()
            .map_or(&[][..], |e| &e.attributes)
            .iter()
            .map(|a| Attribute {
                name: a.name,
                namespace: a.namespace,
                value: &a.value,
            })
    }

    /// The value of the attribute `name` that has no namespace.
    pub fn attribute(&self, name: &str) -> Option<&'a str> {
        self.attributes()
            .find(|a| a.name == name && a.namespace.is_none())
            .map(|a| a.value)
    }

    pub fn text(&self) -> Option<&'a str> {
        match &self.data().kind {
            Kind::Text(s) => Some(s),
            _ => None,
        }
    }

    pub fn children(&self) -> impl Iterator<Item = Node<'a, 'input>> + use<'a, 'input> {
        let document = self.document;
        self.data()
            .children
            .iter()
            .map(move |&at| document.node(at))
    }

    /// This node and every node under it, in document order.
    pub fn descendants(&self) -> impl Iterator<Item = Node<'a, 'input>> + use<'a, 'input> {
        let document = self.document;
        (self.at..self.data().end).map(move |at| document.node(at))
    }

    /// This node and those above it.
    pub fn ancestors(&self) -> impl Iterator<Item = Node<'a, 'input>> + use<'a, 'input> {
        let document = self.document;
        std::iter::successors(Some(*self), move |n| {
            (n.at != 0).then(|| document.node(n.data().parent))
        })
    }
}
