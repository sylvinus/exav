// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Bounded, resolver-free OOXML event/tree core.

use std::sync::{Arc, Mutex};

use indexmap::IndexMap;
use exav_render_ooxml::shim::quick_xml::Reader;
use exav_render_ooxml::shim::quick_xml::events::{BytesStart, Event};
use thiserror::Error;

/// Maximum block and inline nesting depth.
pub const MAX_NESTING_DEPTH: usize = crate::docx_parse::nesting::MAX_NESTING_DEPTH;

const MAX_GROUP_TEXT_BOX_BYTES: usize = 16 * 1024 * 1024;
const MAX_GROUP_TEXT_BOX_NESTING: usize = 4;
/// The bytes of `w:dir`/`w:bdo` data a document may copy onto the children inside them.
pub(crate) const MAX_DIRECTION_SCOPE_BYTES: usize = 64 * 1024 * 1024;

/// OOXML namespace URIs.
pub mod namespaces {
    pub const W: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
    pub const A: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
    pub const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    pub const WP: &str = "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing";
    pub const WP14: &str = "http://schemas.microsoft.com/office/word/2010/wordprocessingDrawing";
    pub const WPS: &str = "http://schemas.microsoft.com/office/word/2010/wordprocessingShape";
    pub const WPC: &str = "http://schemas.microsoft.com/office/word/2010/wordprocessingCanvas";
    pub const WPG: &str = "http://schemas.microsoft.com/office/word/2010/wordprocessingGroup";
    pub const PIC: &str = "http://schemas.openxmlformats.org/drawingml/2006/picture";
    pub const M: &str = "http://schemas.openxmlformats.org/officeDocument/2006/math";
    pub const MC: &str = "http://schemas.openxmlformats.org/markup-compatibility/2006";
    pub const V: &str = "urn:schemas-microsoft-com:vml";
    pub const O: &str = "urn:schemas-microsoft-com:office:office";
    pub const W14: &str = "http://schemas.microsoft.com/office/word/2010/wordml";
    pub const W15: &str = "http://schemas.microsoft.com/office/word/2012/wordml";
}

/// Conservative defaults for the XML/relationship foundation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseLimits {
    pub max_xml_bytes: usize,
    pub max_xml_events: usize,
    pub max_xml_text_bytes: usize,
    pub max_xml_depth: usize,
    pub max_attributes_per_element: usize,
    pub max_attribute_bytes: usize,
    pub max_relationships: usize,
    pub max_leaf_values: usize,
    pub max_blocks: usize,
    pub max_paragraphs: usize,
    pub max_tables: usize,
    pub max_table_rows: usize,
    pub max_table_cells: usize,
    pub max_notes: usize,
    pub max_comments: usize,
    pub max_nesting_depth: usize,
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self {
            max_xml_bytes: 64 * 1024 * 1024,
            max_xml_events: 2_000_000,
            max_xml_text_bytes: 128 * 1024 * 1024,
            max_xml_depth: crate::docx_parse::nesting::MAX_XML_DEPTH,
            max_attributes_per_element: 1024,
            max_attribute_bytes: 4 * 1024 * 1024,
            max_relationships: 250_000,
            max_leaf_values: 1_000_000,
            max_blocks: 500_000,
            max_paragraphs: 500_000,
            max_tables: 100_000,
            max_table_rows: 500_000,
            max_table_cells: 2_000_000,
            max_notes: 100_000,
            max_comments: 100_000,
            max_nesting_depth: MAX_NESTING_DEPTH,
        }
    }
}

/// One package-wide budget shared across every XML part.
#[derive(Clone, Debug)]
pub struct ParseBudget<'a> {
    limits: &'a ParseLimits,
    xml_bytes: usize,
    xml_events: usize,
    xml_text_bytes: usize,
    relationships: usize,
    leaf_values: usize,
    blocks: usize,
    paragraphs: usize,
    tables: usize,
    table_rows: usize,
    table_cells: usize,
    notes: usize,
    comments: usize,
    source_ordinals: bool,
    media: Option<&'a crate::docx_parse::media::MediaTable>,
    media_error: Option<String>,
    /// Sizes read from pictures, by media index.
    pub(crate) picture_sizes: std::collections::HashMap<usize, Option<(f64, f64)>>,
    group_text_box_bytes: usize,
    group_text_box_depth: usize,
    paragraph_runs: Vec<Option<usize>>,
    direction_scopes: u32,
    direction_scope_bytes: std::cell::Cell<usize>,
    unmodeled_inline: Vec<(String, usize)>,
    pub(crate) preview_connectors: Option<Arc<Mutex<crate::docx_parse::s9::PreviewConnectorSources>>>,
    pub(crate) connector_story: Option<(String, Option<String>)>,
    /// Whether the parts read are those of the document that is drawn, which
    /// are charged; others are read again for one detail.
    pub(crate) counts_memory: bool,
}

impl<'a> ParseBudget<'a> {
    pub fn new(limits: &'a ParseLimits) -> Self {
        Self {
            limits,
            xml_bytes: 0,
            xml_events: 0,
            xml_text_bytes: 0,
            relationships: 0,
            leaf_values: 0,
            blocks: 0,
            paragraphs: 0,
            tables: 0,
            table_rows: 0,
            table_cells: 0,
            notes: 0,
            comments: 0,
            source_ordinals: false,
            media: None,
            media_error: None,
            picture_sizes: Default::default(),
            group_text_box_bytes: 0,
            group_text_box_depth: 0,
            paragraph_runs: Vec::new(),
            direction_scopes: 0,
            direction_scope_bytes: std::cell::Cell::new(0),
            unmodeled_inline: Vec::new(),
            preview_connectors: None,
            connector_story: None,
            counts_memory: false,
        }
    }

    pub(crate) fn connector_story(&mut self, part: &str, item: Option<String>) {
        if self.preview_connectors.is_some() {
            self.connector_story = Some((part.trim_start_matches('/').to_owned(), item));
        }
    }

    pub(crate) fn record_connector(
        &mut self,
        baseline: &crate::docx_parse::shape::Shape,
        guides: crate::docx_parse::s9::PreviewConnectorGuides,
    ) {
        if !guides.is_empty()
            && let (Some(sources), Some(story)) = (&self.preview_connectors, &self.connector_story)
        {
            sources
                .lock()
                .unwrap()
                .entry(story.clone())
                .or_default()
                .push((baseline.clone(), guides));
        }
    }

    /// Reads the bytes behind `media:{n}` image sources from `table`.
    pub(crate) fn read_media_from(&mut self, table: &'a crate::docx_parse::media::MediaTable) {
        self.media = Some(table);
    }

    /// The table `media:{n}` image sources name, when parsing with one.
    pub(crate) fn media_table(&self) -> Option<&'a crate::docx_parse::media::MediaTable> {
        self.media
    }

    /// Fails the parse with the first media part that could not be read.
    pub(crate) fn fail_media_read(&mut self, error: String) {
        self.media_error.get_or_insert(error);
    }

    pub(crate) fn media_read_error(&mut self) -> Option<String> {
        self.media_error.take()
    }

    /// Records each parsed paragraph's `w:p` occurrence in its part; see
    /// [`XmlElement::paragraph_ordinal`].
    pub fn record_source_ordinals(&mut self) {
        self.source_ordinals = true;
    }

    pub(crate) fn records_source_ordinals(&self) -> bool {
        self.source_ordinals
    }

    pub(crate) fn charge_xml_bytes(&mut self, amount: usize, part: &str) -> Result<(), ParseError> {
        charge(
            &mut self.xml_bytes,
            amount,
            self.limits.max_xml_bytes,
            "xmlBytes",
            part,
        )
    }

    pub(crate) fn limits(&self) -> &ParseLimits {
        self.limits
    }

    pub(crate) fn begin_group_text_box_materialization(&mut self) -> Option<bool> {
        if self.group_text_box_depth >= MAX_GROUP_TEXT_BOX_NESTING {
            return None;
        }
        self.group_text_box_depth += 1;
        Some(self.group_text_box_depth > 1)
    }

    pub(crate) fn end_group_text_box_materialization(&mut self) {
        self.group_text_box_depth = self.group_text_box_depth.saturating_sub(1);
    }

    fn group_text_box_limit(&self) -> usize {
        self.limits.max_xml_bytes.min(MAX_GROUP_TEXT_BOX_BYTES)
    }

    pub(crate) fn group_text_box_budget_spent(&self) -> bool {
        self.group_text_box_bytes >= self.group_text_box_limit()
    }

    pub(crate) fn charge_group_text_box_materialization<T: serde::Serialize + ?Sized>(
        &mut self,
        value: &T,
    ) -> bool {
        let limit = self.group_text_box_limit();
        let mut meter = GroupTextBoxMeter {
            used: self.group_text_box_bytes,
            limit,
        };
        let within = serde_json::to_writer(&mut meter, value).is_ok();
        self.group_text_box_bytes = if within { meter.used } else { limit };
        within
    }

    /// Records, for each `w:r` of the paragraph just parsed, the index of the run it became in
    /// the paragraph content, or `None` when a field absorbed it.
    pub(crate) fn record_paragraph_runs(&mut self, runs: Vec<Option<usize>>) {
        self.paragraph_runs = runs;
    }

    pub(crate) fn take_paragraph_runs(&mut self) -> Vec<Option<usize>> {
        std::mem::take(&mut self.paragraph_runs)
    }

    /// Starts the `w:dir`/`w:bdo` ordinals of a paragraph, returning the enclosing one's.
    pub(crate) fn begin_direction_scopes(&mut self) -> u32 {
        std::mem::take(&mut self.direction_scopes)
    }

    pub(crate) fn end_direction_scopes(&mut self, enclosing: u32) {
        self.direction_scopes = enclosing;
    }

    /// Charge a copy of direction scope data onto one child, before it is made. Every walk of
    /// the document charges this one counter, including walks that only hold a shared borrow.
    pub(crate) fn charge_direction_scope_bytes(
        &self,
        amount: usize,
        part: &str,
    ) -> Result<(), ParseError> {
        let mut used = self.direction_scope_bytes.get();
        charge(
            &mut used,
            amount,
            MAX_DIRECTION_SCOPE_BYTES,
            "directionScopeBytes",
            part,
        )?;
        self.direction_scope_bytes.set(used);
        Ok(())
    }

    pub(crate) fn next_direction_scope(&mut self) -> u32 {
        let id = self.direction_scopes;
        self.direction_scopes = id.saturating_add(1);
        id
    }

    pub(crate) fn record_unmodeled_inline(&mut self, name: &str, chars: usize) {
        match self
            .unmodeled_inline
            .iter_mut()
            .find(|(known, _)| *known == name)
        {
            Some((_, total)) => *total = total.saturating_add(chars),
            None => self.unmodeled_inline.push((name.to_owned(), chars)),
        }
    }

    /// One `DOCX_UNMODELED_INLINE` warning per text-bearing element name kept as raw XML.
    pub(crate) fn take_unmodeled_inline_warnings(&mut self) -> Vec<String> {
        std::mem::take(&mut self.unmodeled_inline)
            .into_iter()
            .map(|(name, chars)| format!("DOCX_UNMODELED_INLINE {name} chars={chars}"))
            .collect()
    }

    /// XML events charged so far.
    pub(crate) fn xml_events(&self) -> usize {
        self.xml_events
    }

    pub(crate) fn charge_event(&mut self, part: &str) -> Result<(), ParseError> {
        charge(
            &mut self.xml_events,
            1,
            self.limits.max_xml_events,
            "xmlEvents",
            part,
        )
    }

    pub(crate) fn charge_text(&mut self, amount: usize, part: &str) -> Result<(), ParseError> {
        charge(
            &mut self.xml_text_bytes,
            amount,
            self.limits.max_xml_text_bytes,
            "xmlTextBytes",
            part,
        )
    }

    pub(crate) fn charge_relationship(&mut self, part: &str) -> Result<(), ParseError> {
        charge(
            &mut self.relationships,
            1,
            self.limits.max_relationships,
            "relationships",
            part,
        )
    }

    pub fn charge_leaf_value(&mut self, part: &str) -> Result<(), ParseError> {
        charge(
            &mut self.leaf_values,
            1,
            self.limits.max_leaf_values,
            "leafValues",
            part,
        )
    }

    /// Charge one block before allocating its model node.
    pub fn charge_block(&mut self, part: &str) -> Result<(), ParseError> {
        charge(&mut self.blocks, 1, self.limits.max_blocks, "blocks", part)
    }

    /// Charge one paragraph before parsing its inline subtree.
    pub fn charge_paragraph(&mut self, part: &str) -> Result<(), ParseError> {
        charge(
            &mut self.paragraphs,
            1,
            self.limits.max_paragraphs,
            "paragraphs",
            part,
        )
    }

    pub(crate) fn paragraph_count(&self) -> usize {
        self.paragraphs
    }

    /// Charge one table before parsing its grid and rows.
    pub fn charge_table(&mut self, part: &str) -> Result<(), ParseError> {
        charge(&mut self.tables, 1, self.limits.max_tables, "tables", part)
    }

    /// Charge one table row before allocating its model node.
    pub fn charge_table_row(&mut self, part: &str) -> Result<(), ParseError> {
        charge(
            &mut self.table_rows,
            1,
            self.limits.max_table_rows,
            "tableRows",
            part,
        )
    }

    /// Charge one table cell before descending into its story.
    pub fn charge_table_cell(&mut self, part: &str) -> Result<(), ParseError> {
        charge(
            &mut self.table_cells,
            1,
            self.limits.max_table_cells,
            "tableCells",
            part,
        )
    }

    /// Charge one footnote/endnote before allocating its story model.
    pub fn charge_note(&mut self, part: &str) -> Result<(), ParseError> {
        charge(&mut self.notes, 1, self.limits.max_notes, "notes", part)
    }

    /// Charge one comment before allocating its metadata and story model.
    pub fn charge_comment(&mut self, part: &str) -> Result<(), ParseError> {
        charge(
            &mut self.comments,
            1,
            self.limits.max_comments,
            "comments",
            part,
        )
    }

    /// Check the shared story/container depth before descending.
    pub fn check_nesting_depth(&self, depth: usize, part: &str) -> Result<(), ParseError> {
        if depth
            > self
                .limits
                .max_nesting_depth
                .min(crate::docx_parse::nesting::MAX_NESTING_CEILING)
        {
            return Err(ParseError::ResourceLimit {
                kind: "nestingDepth",
                part: part.to_owned(),
            });
        }
        Ok(())
    }

    pub(crate) fn check_inline_depth(&self, depth: usize, part: &str) -> Result<(), ParseError> {
        let limit = self
            .limits
            .max_nesting_depth
            .min(crate::docx_parse::nesting::MAX_NESTING_CEILING)
            + crate::docx_parse::nesting::MAX_INLINE_WRAPPERS;
        if depth > limit {
            return Err(crate::docx_parse::nesting::limit("nestingDepth", part));
        }
        Ok(())
    }
}

struct GroupTextBoxMeter {
    used: usize,
    limit: usize,
}

impl std::io::Write for GroupTextBoxMeter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.used = self.used.saturating_add(bytes.len());
        if self.used > self.limit {
            return Err(std::io::Error::other(
                "group text box materialization limit",
            ));
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn charge(
    used: &mut usize,
    amount: usize,
    limit: usize,
    kind: &'static str,
    part: &str,
) -> Result<(), ParseError> {
    let next = used
        .checked_add(amount)
        .ok_or_else(|| ParseError::ResourceLimit {
            kind,
            part: part.to_owned(),
        })?;
    if next > limit {
        return Err(ParseError::ResourceLimit {
            kind,
            part: part.to_owned(),
        });
    }
    *used = next;
    Ok(())
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ParseError {
    #[error("container error: {0}")]
    Container(String),
    #[error("unsafe XML in {part}: {kind}")]
    UnsafeXml { kind: &'static str, part: String },
    #[error("resource limit {kind} exceeded in {part}")]
    ResourceLimit { kind: &'static str, part: String },
    #[error("malformed XML in {part} at byte {offset}: {message}")]
    MalformedXml {
        part: String,
        offset: u64,
        message: String,
    },
    #[error("invalid relationship in {part}: {message}")]
    Relationship { part: String, message: String },
    #[error("canonical encoding failed: {0}")]
    Canonical(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XmlDocument {
    pub roots: Vec<XmlElement>,
}

impl XmlDocument {
    pub fn root(&self) -> Option<&XmlElement> {
        self.roots.first()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum XmlNode {
    Element(XmlElement),
    Text(String),
    CData(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XmlElement {
    pub name: String,
    pub attributes: IndexMap<String, String>,
    pub children: Vec<XmlNode>,
    /// For a `w:p` element, its zero-based index among the part's `w:p`
    /// elements in document order.
    pub paragraph_ordinal: Option<u32>,
    /// For a `w:p` element, the name of its attribute that resolves to the
    /// Word 2010 `paraId` under the namespace bindings in scope; see
    /// [`crate::paragraph_identity::word_para_id_name`].
    pub para_id_attribute: Option<String>,
    pub bookmark_xml: Option<String>,
    /// For a block-level bookmark, its source slice plus the namespace
    /// bindings it needs when replayed outside its source ancestors.
    pub bookmark_replay_xml: Option<String>,
    /// Set when the part rebinds a standard prefix.
    pub(crate) matches_local_names: bool,
}

impl XmlElement {
    pub fn local_name(&self) -> &str {
        local_name(&self.name)
    }

    pub fn namespace_prefix(&self) -> Option<&str> {
        namespace_prefix(&self.name)
    }

    /// Matches namespace:local; other prefixes, or a rebound standard prefix, match by local name.
    pub fn matches_name(&self, namespace: &str, local: &str) -> bool {
        self.local_name() == local
            && (self.matches_local_names
                || self.namespace_prefix().is_none_or(|prefix| {
                    prefix == namespace
                        || !STANDARD_NAMESPACES
                            .iter()
                            .any(|standard| standard.prefix == prefix)
                }))
    }

    pub fn child(&self, namespace: &str, local: &str) -> Option<&XmlElement> {
        self.child_elements()
            .find(|child| child.matches_name(namespace, local))
    }

    pub fn children_named<'a>(
        &'a self,
        namespace: &'a str,
        local: &'a str,
    ) -> impl Iterator<Item = &'a XmlElement> + 'a {
        self.child_elements()
            .filter(move |child| child.matches_name(namespace, local))
    }

    pub fn child_by_local_name(&self, local: &str) -> Option<&XmlElement> {
        self.child_elements()
            .find(|child| child.local_name() == local)
    }

    pub fn children_by_local_name<'a>(
        &'a self,
        local: &'a str,
    ) -> impl Iterator<Item = &'a XmlElement> + 'a {
        self.child_elements()
            .filter(move |child| child.local_name() == local)
    }

    pub fn child_by_full_name(&self, full_name: &str) -> Option<&XmlElement> {
        self.child_elements().find(|child| child.name == full_name)
    }

    pub fn child_elements(&self) -> impl Iterator<Item = &XmlElement> {
        self.children.iter().filter_map(|node| match node {
            XmlNode::Element(element) => Some(element),
            XmlNode::Text(_) | XmlNode::CData(_) => None,
        })
    }

    pub fn attribute(&self, namespace: Option<&str>, name: &str) -> Option<&str> {
        namespace
            .and_then(|namespace| {
                self.attributes.iter().find_map(|(key, value)| {
                    key.strip_prefix(namespace)
                        .and_then(|rest| rest.strip_prefix(':'))
                        .filter(|local| *local == name)
                        .map(|_| value.as_str())
                })
            })
            .or_else(|| self.attributes.get(name).map(String::as_str))
    }

    pub fn parse_boolean_attribute(&self, namespace: Option<&str>, name: &str) -> Option<bool> {
        parse_on_off(self.attribute(namespace, name)?)
    }

    pub(crate) fn parse_boolean_attribute_or_false(
        &self,
        namespace: Option<&str>,
        name: &str,
    ) -> Option<bool> {
        self.attribute(namespace, name)
            .map(|value| parse_on_off(value).unwrap_or(false))
    }

    pub fn text_content(&self) -> String {
        let mut text = String::new();
        self.append_text(&mut text);
        text
    }

    fn append_text(&self, output: &mut String) {
        for child in &self.children {
            match child {
                XmlNode::Text(text) | XmlNode::CData(text) => output.push_str(text),
                XmlNode::Element(element) => element.append_text(output),
            }
        }
    }

    pub fn parse_numeric_attribute(
        &self,
        namespace: Option<&str>,
        name: &str,
        scale: f64,
    ) -> Option<f64> {
        parse_javascript_integer_prefix(self.attribute(namespace, name)?).map(|value| value * scale)
    }

    pub fn parse_boolean(&self, namespace: &str) -> bool {
        self.parse_boolean_attribute(Some(namespace), "val") != Some(false)
    }

    /// Structural XML serialization with text/attribute escaping by construction.
    pub fn to_xml(&self) -> String {
        let mut output = String::new();
        self.write_xml(&mut output);
        output
    }

    /// Serializes raw inline XML, escaping only double quotes in attributes.
    /// The occurrence of the first `w:p` in this subtree; see [`Self::paragraph_ordinal`].
    pub fn first_paragraph_ordinal(&self) -> Option<u32> {
        self.paragraph_ordinal.or_else(|| {
            self.child_elements()
                .find_map(Self::first_paragraph_ordinal)
        })
    }

    pub fn to_raw_inline_xml(&self) -> String {
        let mut output = String::new();
        self.write_raw_inline_xml(&mut output, false);
        output
    }

    pub(crate) fn to_bookmarked_raw_inline_xml(&self) -> String {
        let mut output = String::new();
        self.write_raw_inline_xml(&mut output, true);
        output
    }

    fn write_xml(&self, output: &mut String) {
        output.push('<');
        output.push_str(&self.name);
        for (name, value) in &self.attributes {
            output.push(' ');
            output.push_str(name);
            output.push_str("=\"");
            escape_attribute(value, output);
            output.push('"');
        }
        if self.children.is_empty() {
            output.push_str("/>");
            return;
        }
        output.push('>');
        for child in &self.children {
            match child {
                XmlNode::Element(element) => element.write_xml(output),
                XmlNode::Text(text) => escape_text(text, output),
                XmlNode::CData(text) => {
                    // Re-emit CDATA safely even when its payload contains the terminator.
                    output.push_str("<![CDATA[");
                    output.push_str(&text.replace("]]>", "]]]]><![CDATA[>"));
                    output.push_str("]]>");
                }
            }
        }
        output.push_str("</");
        output.push_str(&self.name);
        output.push('>');
    }

    fn write_raw_inline_xml(&self, output: &mut String, retain_bookmarks: bool) {
        if retain_bookmarks && let Some(xml) = &self.bookmark_xml {
            output.push_str(xml);
            return;
        }
        output.push('<');
        output.push_str(&self.name);
        for (name, value) in &self.attributes {
            output.push(' ');
            output.push_str(name);
            output.push_str("=\"");
            for character in value.chars() {
                match character {
                    '&' => output.push_str("&amp;"),
                    '<' => output.push_str("&lt;"),
                    '>' => output.push_str("&gt;"),
                    '"' => output.push_str("&quot;"),
                    _ => output.push(character),
                }
            }
            output.push('"');
        }
        if self.children.is_empty() {
            output.push_str("/>");
            return;
        }
        output.push('>');
        for child in &self.children {
            match child {
                XmlNode::Element(element) => element.write_raw_inline_xml(output, retain_bookmarks),
                XmlNode::Text(text) => escape_text(text, output),
                XmlNode::CData(text) => {
                    output.push_str("<![CDATA[");
                    output.push_str(&text.replace("]]>", "]]]]><![CDATA[>"));
                    output.push_str("]]>");
                }
            }
        }
        output.push_str("</");
        output.push_str(&self.name);
        output.push('>');
    }
}

pub fn parse_on_off(value: &str) -> Option<bool> {
    let value = value.trim();
    if value == "1" || value.eq_ignore_ascii_case("true") || value.eq_ignore_ascii_case("on") {
        Some(true)
    } else if value == "0"
        || value.eq_ignore_ascii_case("false")
        || value.eq_ignore_ascii_case("off")
    {
        Some(false)
    } else {
        None
    }
}

/// Parse one XML part without a DTD/entity resolver and under a shared budget.
pub fn parse_xml(
    xml: &[u8],
    part: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<XmlDocument, ParseError> {
    if budget.counts_memory {
        return exav_render_ooxml::shim::guard::part(|| parse_xml_strict(repaired(xml).as_ref(), part, budget));
    }
    parse_xml_strict(repaired(xml).as_ref(), part, budget)
}

/// `xml` as [`parse_xml`] reads it: borrowed unless the part needed repair.
fn repaired(xml: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    escape_stray_ampersands(xml)
}

/// Whether a splice may keep `xml`'s bytes verbatim: [`parse_xml`] reads it without repair, and
/// it is UTF-8 holding only the plain XML below, a subset of XML 1.0 (Fifth Edition) with
/// Namespaces in XML 1.0 (Third Edition). Any other part is written whole.
///
/// ```text
/// part        ::= BOM? XMLDecl? S? element S?
/// XMLDecl     ::= '<?xml' S 'version' Eq Q('1.0') (S 'encoding' Eq Q('UTF-8'))?
///                 (S 'standalone' Eq Q('yes' | 'no'))? S? '?>'
/// element     ::= '<' QName (S Attribute)* S? ('/>' | '>' content '</' QName S? '>')
/// Attribute   ::= QName Eq ('"' ((Char - [<&"]) | Reference)* '"'
///                         | "'" ((Char - [<&']) | Reference)* "'")
/// content     ::= ((Char - [<&]) | Reference | element)*
/// Reference   ::= '&' ('amp' | 'lt' | 'gt' | 'quot' | 'apos') ';'
///               | '&#' [0-9]+ ';' | '&#x' [0-9a-fA-F]+ ';'
/// QName       ::= NCName (':' NCName)?
/// NCName      ::= [A-Za-z_] [A-Za-z0-9._-]*
/// Eq          ::= S? '=' S?
/// S           ::= (#x20 | #x9 | #xD | #xA)+
/// Char        ::= #x9 | #xA | #xD | [#x20-#xD7FF] | [#xE000-#xFFFD] | [#x10000-#x10FFFF]
/// ```
///
/// `Q(v)` is `v` in single or double quotes, `UTF-8` in any case. Character data holds no `]]>`,
/// a character reference names a `Char` in at most 12 bytes, and an end tag's name is its start
/// tag's. So there are no comments, processing instructions, CDATA sections or document type
/// declarations. Namespaces: every element and attribute prefix is bound (`xml` implicitly), no
/// element has the `xmlns` prefix, attributes are unique by expanded name, a prefixed declaration
/// is non-empty, `xmlns` is never declared, `xml` only to its own namespace, and no other prefix or
/// default to the `xml` or `xmlns` namespace; declaration values hold no reference or whitespace.
///
/// The loader names elements and attributes by their written prefix and local name, so a part
/// is also refused where that reading and a namespace-aware one could differ: a standard prefix
/// used for another namespace or a loader-sensitive name under another prefix, an element of another
/// namespace inside a `w` element, and an unprefixed attribute on a WordprocessingML element. It is
/// refused too where a `w:t`, `w:delText`, `w:instrText`, `w:delInstrText` or `m:t` holds an
/// element or, without `xml:space="preserve"` in scope, a leading or trailing space, and where
/// other text that is not only whitespace between tags holds a carriage return. Other whitespace
/// (tabs, line breaks and inner runs of spaces in text, attribute-value normalization) is left as
/// written: kept bytes read in Word as they did before the save.
pub fn reads_as_written(xml: &[u8]) -> bool {
    matches!(repaired(xml), std::borrow::Cow::Borrowed(_)) && PlainXml::new(xml).accepts()
}

/// Prefix, transitional namespace and Strict namespace.
struct StandardNamespace {
    prefix: &'static str,
    transitional: &'static str,
    strict: Option<&'static str>,
}

const fn standard(
    prefix: &'static str,
    transitional: &'static str,
    strict: Option<&'static str>,
) -> StandardNamespace {
    StandardNamespace {
        prefix,
        transitional,
        strict,
    }
}

/// Prefixes the loader reads by name, with the namespaces they stand for.
const STANDARD_NAMESPACES: [StandardNamespace; 22] = [
    standard(
        "w",
        namespaces::W,
        Some("http://purl.oclc.org/ooxml/wordprocessingml/main"),
    ),
    standard("v", namespaces::V, None),
    standard("o", namespaces::O, None),
    standard(
        "a",
        namespaces::A,
        Some("http://purl.oclc.org/ooxml/drawingml/main"),
    ),
    standard(
        "r",
        namespaces::R,
        Some("http://purl.oclc.org/ooxml/officeDocument/relationships"),
    ),
    standard(
        "wp",
        namespaces::WP,
        Some("http://purl.oclc.org/ooxml/drawingml/wordprocessingDrawing"),
    ),
    standard("wp14", namespaces::WP14, None),
    standard("wps", namespaces::WPS, None),
    standard("wpc", namespaces::WPC, None),
    standard("wpg", namespaces::WPG, None),
    standard(
        "pic",
        namespaces::PIC,
        Some("http://purl.oclc.org/ooxml/drawingml/picture"),
    ),
    standard(
        "m",
        namespaces::M,
        Some("http://purl.oclc.org/ooxml/officeDocument/math"),
    ),
    standard("mc", namespaces::MC, None),
    standard("w14", namespaces::W14, None),
    standard("w15", namespaces::W15, None),
    standard("w10", "urn:schemas-microsoft-com:office:word", None),
    standard(
        "w16se",
        "http://schemas.microsoft.com/office/word/2015/wordml/symex",
        None,
    ),
    standard(
        "w16cid",
        "http://schemas.microsoft.com/office/word/2016/wordml/cid",
        None,
    ),
    standard(
        "w16",
        "http://schemas.microsoft.com/office/word/2018/wordml",
        None,
    ),
    standard(
        "w16cex",
        "http://schemas.microsoft.com/office/word/2018/wordml/cex",
        None,
    ),
    standard(
        "w16sdtdh",
        "http://schemas.microsoft.com/office/word/2020/wordml/sdtdatahash",
        None,
    ),
    standard(
        "wne",
        "http://schemas.microsoft.com/office/word/2006/wordml",
        None,
    ),
];

/// WordprocessingML prefixes, whose attributes are always prefixed.
const WORD_PREFIXES: [&[u8]; 9] = [
    b"w",
    b"w14",
    b"w15",
    b"w16se",
    b"w16cid",
    b"w16",
    b"w16cex",
    b"w16sdtdh",
    b"wne",
];

const XML_NAMESPACE: &[u8] = b"http://www.w3.org/XML/1998/namespace";
const XMLNS_NAMESPACE: &[u8] = b"http://www.w3.org/2000/xmlns/";
const UNPREFIXED: &[u8] = b"";

/// A part's attribute: its prefix (empty when unprefixed), local name and raw value.
type PlainAttribute<'a> = (&'a [u8], &'a [u8], &'a [u8]);

/// An element [`PlainXml`] has read the start tag of.
struct OpenElement<'a> {
    name: &'a [u8],
    namespace: &'a [u8],
    /// The length of `bindings` before its start tag.
    mark: usize,
    /// Whether `xml:space="preserve"` is in scope.
    preserve: bool,
    /// For a text element, where its content starts.
    text: Option<usize>,
}

/// The scanner behind [`reads_as_written`].
struct PlainXml<'a> {
    xml: &'a [u8],
    at: usize,
    open: Vec<OpenElement<'a>>,
    /// In-scope prefix bindings, innermost last; the default namespace has the empty prefix.
    bindings: Vec<(&'a [u8], &'a [u8])>,
    attributes: Vec<PlainAttribute<'a>>,
    names: Vec<(&'a [u8], &'a [u8])>,
}

impl<'a> PlainXml<'a> {
    fn new(xml: &'a [u8]) -> Self {
        Self {
            xml,
            at: 0,
            open: Vec::new(),
            bindings: Vec::new(),
            attributes: Vec::new(),
            names: Vec::new(),
        }
    }

    fn accepts(mut self) -> bool {
        let xml = self.xml;
        if std::str::from_utf8(xml).is_err()
            || xml.iter().enumerate().any(|(index, &byte)| {
                (byte < 0x20 && !matches!(byte, b'\t' | b'\n' | b'\r'))
                    || (byte == 0xEF
                        && xml.get(index + 1) == Some(&0xBF)
                        && matches!(xml.get(index + 2), Some(0xBE | 0xBF)))
            })
        {
            return false;
        }
        self.eat(b"\xEF\xBB\xBF");
        if xml[self.at..].starts_with(b"<?xml") && !self.declaration() {
            return false;
        }
        let mut roots = 0usize;
        loop {
            let start = self.at;
            while !matches!(xml.get(self.at), None | Some(b'<' | b'&')) {
                self.at += 1;
            }
            let run = &xml[start..self.at];
            if self.open.is_empty() {
                if !run.iter().all(is_xml_space) {
                    return false;
                }
            } else if run.windows(3).any(|window| window == b"]]>")
                || (run.contains(&b'\r')
                    && self.open.last().is_some_and(|open| open.text.is_none())
                    && !(run.iter().all(is_xml_space)
                        && xml.get(self.at) == Some(&b'<')
                        && xml[..start].last() == Some(&b'>')))
            {
                return false;
            }
            match xml.get(self.at) {
                None => return self.open.is_empty() && roots == 1,
                Some(b'&') => {
                    if self.open.is_empty() || !self.reference() {
                        return false;
                    }
                }
                Some(_) => {
                    self.at += 1;
                    let accepted = if self.eat(b"/") {
                        self.end_tag()
                    } else {
                        if self.open.is_empty() {
                            roots += 1;
                        }
                        roots == 1 && self.start_tag()
                    };
                    if !accepted {
                        return false;
                    }
                }
            }
        }
    }

    fn declaration(&mut self) -> bool {
        self.at += b"<?xml".len();
        if !(self.space()
            && self.eat(b"version")
            && self.eq()
            && self.quoted(|value| value == b"1.0"))
        {
            return false;
        }
        let mut spaced = self.space();
        if spaced && self.eat(b"encoding") {
            if !(self.eq() && self.quoted(|value| value.eq_ignore_ascii_case(b"utf-8"))) {
                return false;
            }
            spaced = self.space();
        }
        if spaced && self.eat(b"standalone") {
            if !(self.eq() && self.quoted(|value| value == b"yes" || value == b"no")) {
                return false;
            }
            self.space();
        }
        self.eat(b"?>")
    }

    fn start_tag(&mut self) -> bool {
        let Some((name, prefix, local)) = self.qname() else {
            return false;
        };
        let mark = self.bindings.len();
        let mut attributes = std::mem::take(&mut self.attributes);
        attributes.clear();
        let empty = loop {
            let spaced = self.space();
            if self.eat(b">") {
                break false;
            }
            if self.eat(b"/>") {
                break true;
            }
            let Some((_, key_prefix, key_local)) = self.qname().filter(|_| spaced) else {
                return false;
            };
            if !self.eq() {
                return false;
            }
            let Some(value) = self.attribute_value() else {
                return false;
            };
            attributes.push((key_prefix, key_local, value));
        };
        let parent = self.open.last();
        let mut preserve = parent.is_some_and(|parent| parent.preserve);
        for &(key_prefix, key_local, value) in &attributes {
            if (key_prefix, key_local) == (b"xml", b"space") {
                preserve = value == b"preserve";
            }
            let declared = match (key_prefix, key_local) {
                (b"xmlns", b"xmlns") => return false,
                (b"xmlns", local) => {
                    if value.is_empty() || (local == b"xml") != (value == XML_NAMESPACE) {
                        return false;
                    }
                    local
                }
                (b"", b"xmlns") => {
                    if value == XML_NAMESPACE {
                        return false;
                    }
                    UNPREFIXED
                }
                _ => continue,
            };
            if value == XMLNS_NAMESPACE
                || value
                    .iter()
                    .any(|&byte| byte == b'&' || is_xml_space(&byte))
            {
                return false;
            }
            self.bindings.push((declared, value));
        }
        let namespace = self.resolve(prefix).unwrap_or(UNPREFIXED);
        if prefix == b"xmlns"
            || (!prefix.is_empty() && self.resolve(prefix).is_none())
            || !Self::name_reads_as_written(prefix, local, namespace, false)
            || parent.is_some_and(|parent| {
                parent.text.is_some()
                    || (parent.namespace == namespaces::W.as_bytes()
                        && !STANDARD_NAMESPACES
                            .iter()
                            .any(|standard| standard.transitional.as_bytes() == namespace))
            })
            || (STANDARD_NAMESPACES.iter().any(|standard| {
                WORD_PREFIXES.contains(&standard.prefix.as_bytes())
                    && standard.transitional.as_bytes() == namespace
            }) && attributes
                .iter()
                .any(|&(key_prefix, key_local, _)| key_prefix.is_empty() && key_local != b"xmlns"))
        {
            return false;
        }
        let mut names = std::mem::take(&mut self.names);
        names.clear();
        for &(key_prefix, key_local, _) in &attributes {
            let namespace = match (key_prefix, key_local) {
                (b"xmlns", _) | (b"", b"xmlns") => XMLNS_NAMESPACE,
                (b"", _) => UNPREFIXED,
                _ => match self.resolve(key_prefix) {
                    Some(namespace) => namespace,
                    None => return false,
                },
            };
            let local = if key_prefix.is_empty() && key_local == b"xmlns" {
                UNPREFIXED
            } else {
                key_local
            };
            if namespace != XMLNS_NAMESPACE
                && !Self::name_reads_as_written(key_prefix, key_local, namespace, true)
            {
                return false;
            }
            names.push((namespace, local));
        }
        names.sort_unstable();
        let unique = names.windows(2).all(|pair| pair[0] != pair[1]);
        self.attributes = attributes;
        self.names = names;
        if !unique {
            return false;
        }
        if empty {
            self.bindings.truncate(mark);
        } else {
            let text = ((namespace == namespaces::W.as_bytes()
                && matches!(local, b"t" | b"delText" | b"instrText" | b"delInstrText"))
                || (namespace == namespaces::M.as_bytes() && local == b"t"))
                .then_some(self.at);
            self.open.push(OpenElement {
                name,
                namespace,
                mark,
                preserve,
                text,
            });
        }
        true
    }

    fn end_tag(&mut self) -> bool {
        let close = self.at - 2;
        let Some((name, _, _)) = self.qname() else {
            return false;
        };
        self.space();
        let Some(open) = self.open.pop() else {
            return false;
        };
        self.bindings.truncate(open.mark);
        open.name == name
            && self.eat(b">")
            && open
                .text
                .is_none_or(|start| self.text_reads_as_written(start, close, open.preserve))
    }

    /// Whether the text content `xml[start..end]` starts and ends with something other than a
    /// space, written or referenced, unless `preserve`.
    fn text_reads_as_written(&self, start: usize, end: usize, preserve: bool) -> bool {
        let content = &self.xml[start..end];
        let space = |reference: &[u8]| {
            let value = match reference {
                [b'&', b'#', b'x', digits @ .., b';'] => std::str::from_utf8(digits)
                    .ok()
                    .and_then(|digits| u32::from_str_radix(digits, 16).ok()),
                [b'&', b'#', digits @ .., b';'] => std::str::from_utf8(digits)
                    .ok()
                    .and_then(|digits| digits.parse().ok()),
                _ => None,
            };
            value == Some(u32::from(b' '))
        };
        let first = match content.first() {
            Some(b'&') => content
                .iter()
                .position(|&byte| byte == b';')
                .is_some_and(|end| space(&content[..=end])),
            first => first == Some(&b' '),
        };
        let last = match content.last() {
            Some(b';') => content
                .iter()
                .rposition(|&byte| byte == b'&')
                .is_some_and(|start| space(&content[start..])),
            last => last == Some(&b' '),
        };
        preserve || !(first || last)
    }

    fn resolve(&self, prefix: &[u8]) -> Option<&'a [u8]> {
        if prefix == b"xml" {
            return Some(XML_NAMESPACE);
        }
        self.bindings
            .iter()
            .rev()
            .find(|(bound, _)| *bound == prefix)
            .map(|(_, namespace)| *namespace)
    }

    fn name_reads_as_written(
        prefix: &[u8],
        local: &[u8],
        namespace: &[u8],
        attribute: bool,
    ) -> bool {
        if namespace == namespaces::MC.as_bytes()
            && if attribute {
                matches!(
                    local,
                    b"Ignorable"
                        | b"MustUnderstand"
                        | b"ProcessContent"
                        | b"PreserveElements"
                        | b"PreserveAttributes"
                )
            } else {
                matches!(local, b"AlternateContent" | b"Choice" | b"Fallback")
            }
        {
            return true;
        }
        STANDARD_NAMESPACES.iter().all(|standard| {
            (standard.prefix.as_bytes() == prefix)
                == (standard.transitional.as_bytes() == namespace)
        })
    }

    fn attribute_value(&mut self) -> Option<&'a [u8]> {
        let quote = *self
            .xml
            .get(self.at)
            .filter(|&&byte| byte == b'"' || byte == b'\'')?;
        self.at += 1;
        let start = self.at;
        loop {
            match *self.xml.get(self.at)? {
                byte if byte == quote => {
                    self.at += 1;
                    let xml = self.xml;
                    return Some(&xml[start..self.at - 1]);
                }
                b'<' => return None,
                b'&' => {
                    if !self.reference() {
                        return None;
                    }
                }
                _ => self.at += 1,
            }
        }
    }

    fn reference(&mut self) -> bool {
        let rest = &self.xml[self.at..];
        let Some(end) = rest.iter().take(12).position(|&byte| byte == b';') else {
            return false;
        };
        self.at += end + 1;
        let number = |digits: &[u8], radix: u32| {
            !digits.is_empty()
                && std::str::from_utf8(digits)
                    .ok()
                    .filter(|digits| digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
                    .and_then(|digits| u32::from_str_radix(digits, radix).ok())
                    .and_then(char::from_u32)
                    .is_some_and(is_legal_xml_character)
        };
        match &rest[1..end] {
            b"amp" | b"lt" | b"gt" | b"quot" | b"apos" => true,
            [b'#', b'x', digits @ ..] => number(digits, 16),
            [b'#', digits @ ..] => digits.iter().all(u8::is_ascii_digit) && number(digits, 10),
            _ => false,
        }
    }

    /// A QName as (whole name, prefix, local name), the prefix empty when unprefixed.
    fn qname(&mut self) -> Option<(&'a [u8], &'a [u8], &'a [u8])> {
        let start = self.at;
        let first = self.ncname()?;
        if !self.eat(b":") {
            return Some((first, UNPREFIXED, first));
        }
        let local = self.ncname()?;
        let xml = self.xml;
        Some((&xml[start..self.at], first, local))
    }

    fn ncname(&mut self) -> Option<&'a [u8]> {
        let start = self.at;
        if !matches!(self.xml.get(self.at), Some(byte) if byte.is_ascii_alphabetic() || *byte == b'_')
        {
            return None;
        }
        self.at += 1;
        while matches!(self.xml.get(self.at), Some(byte) if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        {
            self.at += 1;
        }
        let xml = self.xml;
        Some(&xml[start..self.at])
    }

    fn quoted(&mut self, valid: impl Fn(&[u8]) -> bool) -> bool {
        let Some(&quote) = self
            .xml
            .get(self.at)
            .filter(|&&byte| byte == b'"' || byte == b'\'')
        else {
            return false;
        };
        let start = self.at + 1;
        let Some(length) = self.xml[start..].iter().position(|&byte| byte == quote) else {
            return false;
        };
        self.at = start + length + 1;
        valid(&self.xml[start..start + length])
    }

    fn eq(&mut self) -> bool {
        self.space();
        let equals = self.eat(b"=");
        self.space();
        equals
    }

    fn space(&mut self) -> bool {
        let start = self.at;
        while self.xml.get(self.at).is_some_and(is_xml_space) {
            self.at += 1;
        }
        self.at > start
    }

    fn eat(&mut self, token: &[u8]) -> bool {
        let found = self.xml[self.at..].starts_with(token);
        if found {
            self.at += token.len();
        }
        found
    }
}

fn is_xml_space(byte: &u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

/// Parse emitted XML without repairing malformed entity references.
pub(crate) fn parse_xml_strict(
    xml: &[u8],
    part: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<XmlDocument, ParseError> {
    budget.charge_xml_bytes(xml.len(), part)?;
    // The reader skips a UTF-8 byte order mark without counting it, so its offsets index the
    // bytes after it; slice retained source XML from those same bytes.
    let xml = xml.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(xml);
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().trim_text(false);
    reader.config_mut().check_end_names = true;
    if budget.counts_memory {
        reader.set_prices(crate::docx_cost::PRICES);
    }

    let mut roots = Vec::new();
    let mut stack: Vec<XmlElement> = Vec::new();
    let mut starts = Vec::new();
    let mut bookmarks_below: Vec<bool> = Vec::new();
    let mut paragraphs = 0u32;
    let mut local_names = false;
    let mut number = |mut element: XmlElement, ancestors: &[XmlElement]| {
        if element.name == "w:p" {
            element.paragraph_ordinal = Some(paragraphs);
            paragraphs += 1;
            element.para_id_attribute = crate::docx_parse::paragraph_identity::word_para_id_name(
                element.attributes.keys().map(String::as_str),
                |prefix| {
                    let declaration = format!("xmlns:{prefix}");
                    std::iter::once(&element)
                        .chain(ancestors.iter().rev())
                        .find_map(|scope| scope.attributes.get(&declaration))
                        .map(String::as_str)
                },
            )
            .map(str::to_owned);
        }
        element
    };
    loop {
        let offset = reader.buffer_position() as usize;
        let event = reader
            .read_event()
            .map_err(|error| malformed(&reader, part, error))?;
        budget.charge_event(part)?;
        match event {
            Event::Start(start) => {
                if stack.len() + 1 > budget.limits.max_xml_depth {
                    return Err(ParseError::ResourceLimit {
                        kind: "xmlDepth",
                        part: part.to_owned(),
                    });
                }
                let mut element = decode_element(&reader, start, part, budget)?;
                scope_name_matching(&mut element, &mut stack, &mut local_names);
                let element = number(element, &stack);
                stack.push(element);
                starts.push(offset);
                bookmarks_below.push(false);
            }
            Event::Empty(start) => {
                if stack.len() + 1 > budget.limits.max_xml_depth {
                    return Err(ParseError::ResourceLimit {
                        kind: "xmlDepth",
                        part: part.to_owned(),
                    });
                }
                let mut element = decode_element(&reader, start, part, budget)?;
                scope_name_matching(&mut element, &mut stack, &mut local_names);
                let mut element = number(element, &stack);
                retain_bookmark_xml(&mut element, xml, offset, reader.buffer_position() as usize);
                let holds = is_bookmark_boundary(&element);
                retain_replayed_namespace_aliases(&mut element, &stack, holds, part, budget)?;
                if let Some(parent) = bookmarks_below.last_mut() {
                    *parent |= holds;
                }
                append_element(element, &mut stack, &mut roots, part)?;
            }
            Event::End(_) => {
                let mut element = stack.pop().ok_or_else(|| ParseError::MalformedXml {
                    part: part.to_owned(),
                    offset: reader.buffer_position(),
                    message: "unexpected closing element".to_owned(),
                })?;
                let start = starts.pop().unwrap();
                let holds = bookmarks_below.pop().unwrap() || is_bookmark_boundary(&element);
                retain_bookmark_xml(&mut element, xml, start, reader.buffer_position() as usize);
                retain_replayed_namespace_aliases(&mut element, &stack, holds, part, budget)?;
                if let Some(parent) = bookmarks_below.last_mut() {
                    *parent |= holds;
                }
                append_element(element, &mut stack, &mut roots, part)?;
            }
            Event::Text(text) => {
                let decoded = text
                    .decode()
                    .map_err(|error| malformed(&reader, part, error))?;
                let unescaped = exav_render_ooxml::shim::quick_xml::escape::unescape(&decoded)
                    .map_err(|error| malformed(&reader, part, error))?;
                budget.charge_text(unescaped.len(), part)?;
                append_text_node(
                    XmlNode::Text(unescaped.into_owned()),
                    &mut stack,
                    part,
                    reader.buffer_position(),
                )?;
            }
            Event::CData(text) => {
                let decoded = text
                    .decode()
                    .map_err(|error| malformed(&reader, part, error))?
                    .into_owned();
                budget.charge_text(decoded.len(), part)?;
                append_text_node(
                    XmlNode::CData(decoded),
                    &mut stack,
                    part,
                    reader.buffer_position(),
                )?;
            }
            Event::DocType(_) => {
                return Err(ParseError::UnsafeXml {
                    kind: "DTD/entity declarations are forbidden",
                    part: part.to_owned(),
                });
            }
            Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {}
            Event::GeneralRef(reference) => {
                // quick-xml deliberately surfaces every reference separately.
                // Resolve only the five predefined XML entities and legal
                // numeric character references; there is no DTD entity table.
                let decoded = reference
                    .decode()
                    .map_err(|error| malformed(&reader, part, error))?;
                let resolved = if reference.is_char_ref() {
                    reference
                        .resolve_char_ref()
                        .map_err(|error| malformed(&reader, part, error))?
                        .filter(|character| is_legal_xml_character(*character))
                        .map(|character| character.to_string())
                } else {
                    exav_render_ooxml::shim::quick_xml::escape::resolve_predefined_entity(&decoded).map(str::to_owned)
                };
                let Some(resolved) = resolved else {
                    return Err(ParseError::UnsafeXml {
                        kind: "non-predefined or illegal entity reference",
                        part: part.to_owned(),
                    });
                };
                budget.charge_text(resolved.len(), part)?;
                append_text_node(
                    XmlNode::Text(resolved),
                    &mut stack,
                    part,
                    reader.buffer_position(),
                )?;
            }
            Event::Eof => break,
        }
    }

    if !stack.is_empty() {
        return Err(ParseError::MalformedXml {
            part: part.to_owned(),
            offset: reader.buffer_position(),
            message: "unclosed element".to_owned(),
        });
    }
    if local_names {
        match_local_names(&mut roots);
    }
    Ok(XmlDocument { roots })
}

/// The Strict conformance namespace that stands for the transitional `namespace`.
pub(crate) fn strict_namespace(namespace: &str) -> Option<&'static str> {
    STANDARD_NAMESPACES
        .iter()
        .find(|standard| standard.transitional == namespace)
        .and_then(|standard| standard.strict)
}

/// Whether `element` binds a standard prefix to a foreign namespace.
fn rebinds_a_standard_prefix(element: &XmlElement) -> bool {
    element.attributes.iter().any(|(key, uri)| {
        key.strip_prefix("xmlns:").is_some_and(|prefix| {
            STANDARD_NAMESPACES.iter().any(|standard| {
                standard.prefix == prefix
                    && uri != standard.transitional
                    && standard.strict != Some(uri.as_str())
            })
        })
    })
}

fn scope_name_matching(element: &mut XmlElement, open: &mut [XmlElement], local_names: &mut bool) {
    if !*local_names && rebinds_a_standard_prefix(element) {
        *local_names = true;
        for ancestor in open.iter_mut() {
            ancestor.matches_local_names = true;
        }
    }
    element.matches_local_names = *local_names;
}

fn match_local_names(roots: &mut [XmlElement]) {
    let mut pending: Vec<&mut XmlElement> = roots.iter_mut().collect();
    while let Some(element) = pending.pop() {
        element.matches_local_names = true;
        pending.extend(element.children.iter_mut().filter_map(|child| match child {
            XmlNode::Element(child) => Some(child),
            _ => None,
        }));
    }
}

pub(crate) fn canonical_namespace(prefix: &str) -> Option<&'static str> {
    if !crate::docx_parse::serializer::parts::is_story_root_prefix(prefix) {
        return None;
    }
    STANDARD_NAMESPACES
        .iter()
        .find(|standard| standard.prefix == prefix)
        .map(|standard| standard.transitional)
}

fn is_bookmark_boundary(element: &XmlElement) -> bool {
    matches!(element.local_name(), "bookmarkStart" | "bookmarkEnd")
}

fn retain_replayed_namespace_aliases(
    element: &mut XmlElement,
    ancestors: &[XmlElement],
    holds_bookmark: bool,
    part: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<(), ParseError> {
    if ancestors
        .iter()
        .rev()
        .find(|ancestor| {
            !ancestor.matches_name("w", "customXml") && !ancestor.matches_name("w", "smartTag")
        })
        .is_some_and(|parent| crate::docx_parse::block::is_block_bookmark(parent, element))
    {
        return retain_bookmark_bindings(element, ancestors, part, budget);
    }
    if element.matches_name("w", "ffData") {
        normalize_form_field_data(element, ancestors);
    }
    let form_data = element.name == "w:ffData";
    let row = element.name == "w:tr" && !element.attributes.is_empty();
    let smart_art =
        element.local_name() == "drawing" && crate::docx_parse::smart_art::is_smart_art_drawing(element);
    let smart_art_run = element.local_name() == "r"
        && element.child_elements().any(|child| {
            child.local_name() == "drawing" && crate::docx_parse::smart_art::is_smart_art_drawing(child)
        });
    let drawing = matches!(element.local_name(), "drawing" | "AlternateContent");
    let bookmarked_drawing =
        drawing && holds_bookmark && crate::docx_parse::text_box::has_bookmarked_text_box(element);
    let text_box_drawing =
        drawing && !bookmarked_drawing && crate::docx_parse::text_box::contains_text_box(element);
    if !row
        && !smart_art
        && !smart_art_run
        && !bookmarked_drawing
        && !text_box_drawing
        && !matches!(element.local_name(), "pict" | "object")
        && !form_data
    {
        return Ok(());
    }
    let mut bindings = IndexMap::new();
    for ancestor in ancestors {
        for (name, value) in &ancestor.attributes {
            if name == "xmlns" || name.starts_with("xmlns:") {
                let prefix = name.strip_prefix("xmlns:").unwrap_or("");
                if canonical_namespace(prefix) == Some(value.as_str())
                    || (form_data && prefix == "w" && is_wordprocessing(Some(value.as_str())))
                {
                    bindings.shift_remove(name.as_str());
                } else {
                    bindings.insert(name.as_str(), value.as_str());
                }
            }
        }
    }
    if (row || text_box_drawing)
        && let Some(root) = ancestors.first()
        && matches!(root.name.as_str(), "w:document" | "w:hdr" | "w:ftr")
    {
        bindings.retain(|name, value| {
            let prefix = name.strip_prefix("xmlns:").unwrap_or("");
            crate::docx_parse::serializer::parts::is_story_root_prefix(prefix)
                || root.attributes.get(*name).map(String::as_str) != Some(*value)
        });
    }
    if bindings.is_empty() {
        return Ok(());
    }
    let mut used_prefixes = std::collections::HashSet::new();
    let mut pending = vec![&*element];
    while let Some(node) = pending.pop() {
        used_prefixes.insert(node.namespace_prefix().unwrap_or("").to_owned());
        for (name, value) in &node.attributes {
            if matches!(
                local_name(name),
                "Ignorable"
                    | "MustUnderstand"
                    | "Requires"
                    | "ProcessContent"
                    | "PreserveElements"
                    | "PreserveAttributes"
            ) {
                for token in value.split_whitespace() {
                    used_prefixes.insert(
                        token
                            .split_once(':')
                            .map_or(token, |(prefix, _)| prefix)
                            .to_owned(),
                    );
                }
            }
            if let Some((prefix, _)) = name.split_once(':')
                && prefix != "xmlns"
            {
                used_prefixes.insert(prefix.to_owned());
            }
            if form_data
                && !name.starts_with("xmlns")
                && let Some(prefix) = value_prefix(value)
            {
                used_prefixes.insert(prefix.to_owned());
            }
        }
        if !row {
            pending.extend(
                node.child_elements()
                    .filter(|child| !smart_art_run || child.local_name() != "drawing"),
            );
        }
    }
    let mut attribute_bytes: usize = element
        .attributes
        .iter()
        .map(|(key, value)| key.len() + value.len())
        .sum();
    for (name, value) in bindings {
        let prefix = name.strip_prefix("xmlns:").unwrap_or("");
        if !used_prefixes.contains(prefix) || element.attributes.contains_key(name) {
            continue;
        }
        attribute_bytes += name.len() + value.len();
        if element.attributes.len() >= budget.limits.max_attributes_per_element
            || attribute_bytes > budget.limits.max_attribute_bytes
        {
            return Err(ParseError::ResourceLimit {
                kind: if row {
                    "rowNamespaceAliases"
                } else {
                    "drawingNamespaceAliases"
                },
                part: part.to_owned(),
            });
        }
        budget.charge_text(name.len() + value.len(), part)?;
        element.attributes.insert(name.to_owned(), value.to_owned());
    }
    Ok(())
}

fn namespace_declaration<'a>(
    (name, value): (&'a String, &'a String),
) -> Option<(&'a str, &'a str)> {
    match name.strip_prefix("xmlns") {
        Some("") => Some(("", value.as_str())),
        Some(rest) => rest
            .strip_prefix(':')
            .map(|prefix| (prefix, value.as_str())),
        None => None,
    }
}

fn is_wordprocessing(namespace: Option<&str>) -> bool {
    namespace.is_some_and(|namespace| {
        namespace == namespaces::W || strict_namespace(namespaces::W) == Some(namespace)
    })
}

fn resolve<'a>(scope: &[(&'a str, &'a str)], prefix: &str) -> Option<&'a str> {
    scope
        .iter()
        .rev()
        .find(|(declared, _)| *declared == prefix)
        .map(|(_, namespace)| *namespace)
}

fn declares_foreign_w(element: &XmlElement) -> bool {
    element
        .attributes
        .get("xmlns:w")
        .is_some_and(|namespace| !is_wordprocessing(Some(namespace.as_str())))
        || element.child_elements().any(declares_foreign_w)
}

/// Rewrites a kept `w:ffData` to the `w` prefix and drops its own WordprocessingML declarations.
fn normalize_form_field_data(element: &mut XmlElement, ancestors: &[XmlElement]) {
    let scope: Vec<(&str, &str)> = ancestors
        .iter()
        .flat_map(|ancestor| ancestor.attributes.iter())
        .filter_map(namespace_declaration)
        .collect();
    let own: Vec<(&str, &str)> = scope
        .iter()
        .copied()
        .chain(element.attributes.iter().filter_map(namespace_declaration))
        .collect();
    if !is_wordprocessing(resolve(&scope, "w"))
        || !is_wordprocessing(resolve(&own, element.namespace_prefix().unwrap_or("")))
        || declares_foreign_w(element)
    {
        return;
    }
    let mut scope: Vec<(String, String)> = scope
        .into_iter()
        .map(|(prefix, namespace)| (prefix.to_owned(), namespace.to_owned()))
        .collect();
    let mut kept = std::collections::HashSet::new();
    collect_value_prefixes(element, &mut kept);
    rename_wordprocessing_names(element, &mut scope, &kept);
}

/// The prefix an attribute value names a QName with, as `xsi:type="q:CT_FFData"` does.
fn value_prefix(value: &str) -> Option<&str> {
    let (prefix, _) = value.split_once(':')?;
    let qualified = !prefix.is_empty()
        && prefix
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'));
    qualified.then_some(prefix)
}

fn collect_value_prefixes(element: &XmlElement, prefixes: &mut std::collections::HashSet<String>) {
    for (name, value) in &element.attributes {
        if namespace_declaration((name, value)).is_none()
            && let Some(prefix) = value_prefix(value)
        {
            prefixes.insert(prefix.to_owned());
        }
    }
    for child in element.child_elements() {
        collect_value_prefixes(child, prefixes);
    }
}

fn bound_to_wordprocessing(scope: &[(String, String)], prefix: &str) -> bool {
    is_wordprocessing(
        scope
            .iter()
            .rev()
            .find(|(declared, _)| declared == prefix)
            .map(|(_, namespace)| namespace.as_str()),
    )
}

fn rename_wordprocessing_names(
    element: &mut XmlElement,
    scope: &mut Vec<(String, String)>,
    kept: &std::collections::HashSet<String>,
) {
    let declared = scope.len();
    scope.extend(
        element
            .attributes
            .iter()
            .filter_map(namespace_declaration)
            .map(|(prefix, namespace)| (prefix.to_owned(), namespace.to_owned())),
    );
    let current: &[(String, String)] = scope;
    if bound_to_wordprocessing(current, element.namespace_prefix().unwrap_or("")) {
        element.name = format!("w:{}", element.local_name());
    }
    element.attributes = std::mem::take(&mut element.attributes)
        .into_iter()
        .filter(|(name, value)| match namespace_declaration((name, value)) {
            Some((prefix, namespace)) => {
                !is_wordprocessing(Some(namespace)) || kept.contains(prefix)
            }
            None => true,
        })
        .map(|(name, value)| {
            let renamed = name
                .split_once(':')
                .filter(|(prefix, _)| {
                    !matches!(*prefix, "xml" | "xmlns") && bound_to_wordprocessing(current, prefix)
                })
                .map(|(_, local)| format!("w:{local}"));
            (renamed.unwrap_or(name), value)
        })
        .collect();
    for child in &mut element.children {
        if let XmlNode::Element(child) = child {
            rename_wordprocessing_names(child, scope, kept);
        }
    }
    scope.truncate(declared);
}

/// Records, beside the exact source slice, the bindings a block bookmark needs
/// when it is replayed on its own: every prefix it uses whose in-scope binding
/// is not that prefix's standard namespace.
fn retain_bookmark_bindings(
    element: &mut XmlElement,
    ancestors: &[XmlElement],
    part: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<(), ParseError> {
    let Some(source) = &element.bookmark_xml else {
        return Ok(());
    };
    let mut prefixes = Vec::new();
    for name in
        std::iter::once(element.name.as_str()).chain(element.attributes.keys().map(String::as_str))
    {
        if let Some((prefix, _)) = name.split_once(':')
            && !matches!(prefix, "xml" | "xmlns")
            && !element.attributes.contains_key(&format!("xmlns:{prefix}"))
            && !prefixes.contains(&prefix)
        {
            prefixes.push(prefix);
        }
    }
    let story_root = ancestors
        .first()
        .filter(|root| matches!(root.name.as_str(), "w:document" | "w:hdr" | "w:ftr"));
    let mut bindings = String::new();
    for prefix in prefixes {
        let declaration = format!("xmlns:{prefix}");
        let Some((depth, namespace)) =
            ancestors
                .iter()
                .enumerate()
                .rev()
                .find_map(|(depth, ancestor)| {
                    ancestor
                        .attributes
                        .get(&declaration)
                        .map(|value| (depth, value))
                })
        else {
            continue;
        };
        let identity = element.attributes.keys().any(|name| {
            name.split_once(':')
                .is_some_and(|(used, local)| used == prefix && matches!(local, "id" | "name"))
        });
        if canonical_namespace(prefix) == Some(namespace.as_str())
            || (depth == 0
                && story_root.is_some()
                && !identity
                && !crate::docx_parse::serializer::parts::is_story_root_prefix(prefix))
        {
            continue;
        }
        budget.charge_text(declaration.len() + namespace.len(), part)?;
        bindings.push(' ');
        bindings.push_str(&declaration);
        bindings.push_str("=\"");
        escape_attribute(namespace, &mut bindings);
        bindings.push('"');
    }
    if bindings.is_empty() {
        return Ok(());
    }
    if element.attributes.len() >= budget.limits.max_attributes_per_element {
        return Err(ParseError::ResourceLimit {
            kind: "bookmarkNamespaceAliases",
            part: part.to_owned(),
        });
    }
    let tag = crate::docx_parse::serializer::splice::root_tag(source)
        .ok_or_else(|| ParseError::Canonical("invalid block bookmark".to_owned()))?;
    let mut replay = source.clone();
    let close = tag.range.end - if tag.empty { 2 } else { 1 };
    let at = replay[..close].trim_end().len();
    replay.insert_str(at, &bindings);
    element.bookmark_replay_xml = Some(replay);
    Ok(())
}

fn retain_bookmark_xml(element: &mut XmlElement, xml: &[u8], start: usize, end: usize) {
    if matches!(element.name.as_str(), "w:bookmarkStart" | "w:bookmarkEnd") {
        element.bookmark_xml = std::str::from_utf8(&xml[start..end])
            .ok()
            .map(str::to_owned);
    }
}

/// Whether an attribute holds a name or a setting: one with its element's own
/// prefix that is not known to hold longer text, or a theme's font name.
fn is_short_value(element: &str, key: &str) -> bool {
    let (prefix, element) = element.split_once(':').unwrap_or(("", element));
    let (key_prefix, key) = key.split_once(':').unwrap_or(("", key));
    key == "typeface"
        || (!prefix.is_empty()
            && prefix == key_prefix
            && key != "instr"
            && !matches!(
                element,
                "docVar" | "default" | "dataBinding" | "hyperlink" | "listItem"
            ))
}

fn decode_element(
    reader: &Reader<&[u8]>,
    start: BytesStart<'_>,
    part: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<XmlElement, ParseError> {
    let name = reader
        .decoder()
        .decode(start.name().as_ref())
        .map_err(|error| malformed(reader, part, error))?
        .into_owned();
    budget.charge_text(name.len(), part)?;

    let mut attributes = IndexMap::new();
    let mut attribute_bytes = 0usize;
    for (index, attribute) in start.attributes().enumerate() {
        if index >= budget.limits.max_attributes_per_element {
            return Err(ParseError::ResourceLimit {
                kind: "attributesPerElement",
                part: part.to_owned(),
            });
        }
        let attribute = attribute.map_err(|error| malformed(reader, part, error))?;
        if attribute.value.contains(&b'<') {
            return Err(ParseError::MalformedXml {
                part: part.to_owned(),
                offset: reader.buffer_position(),
                message: "unescaped '<' in attribute value".to_owned(),
            });
        }
        let key = reader
            .decoder()
            .decode(attribute.key.as_ref())
            .map_err(|error| malformed(reader, part, error))?
            .into_owned();
        // Deliberately NOT decoded_and_normalized_value(): normalization folds
        // whitespace in attribute values, which would break byte-faithful round-trips.
        #[allow(deprecated)]
        let value = attribute
            .decode_and_unescape_value(reader.decoder())
            .map_err(|error| malformed(reader, part, error))?
            .into_owned();
        let value = if value.len() > 64 && is_short_value(&name, &key) {
            exav_render_ooxml::shim::guard::up_to(
                exav_render_ooxml::shim::guard::limits().word_name_chars,
                value.chars(),
            )
            .collect()
        } else {
            value
        };
        attribute_bytes = attribute_bytes
            .checked_add(key.len() + value.len())
            .ok_or_else(|| ParseError::ResourceLimit {
                kind: "attributeBytes",
                part: part.to_owned(),
            })?;
        if attribute_bytes > budget.limits.max_attribute_bytes {
            return Err(ParseError::ResourceLimit {
                kind: "attributeBytes",
                part: part.to_owned(),
            });
        }
        budget.charge_text(key.len() + value.len(), part)?;
        if attributes.insert(key.clone(), value).is_some() {
            return Err(ParseError::MalformedXml {
                part: part.to_owned(),
                offset: reader.buffer_position(),
                message: format!("duplicate attribute {key:?}"),
            });
        }
    }
    Ok(XmlElement {
        name,
        attributes,
        children: Vec::new(),
        paragraph_ordinal: None,
        para_id_attribute: None,
        bookmark_xml: None,
        bookmark_replay_xml: None,
        matches_local_names: false,
    })
}

fn append_element(
    element: XmlElement,
    stack: &mut [XmlElement],
    roots: &mut Vec<XmlElement>,
    part: &str,
) -> Result<(), ParseError> {
    if let Some(parent) = stack.last_mut() {
        parent.children.push(XmlNode::Element(element));
    } else {
        if !roots.is_empty() {
            return Err(ParseError::MalformedXml {
                part: part.to_owned(),
                offset: 0,
                message: "multiple root elements".to_owned(),
            });
        }
        roots.push(element);
    }
    Ok(())
}

fn append_text_node(
    node: XmlNode,
    stack: &mut [XmlElement],
    part: &str,
    offset: u64,
) -> Result<(), ParseError> {
    if let Some(parent) = stack.last_mut() {
        if let XmlNode::Text(text) = &node
            && let Some(XmlNode::Text(previous)) = parent.children.last_mut()
        {
            // Adjacent decoded text forms one DOM text node.
            previous.push_str(text);
            return Ok(());
        }
        parent.children.push(node);
        return Ok(());
    }
    let text = match &node {
        XmlNode::Text(text) | XmlNode::CData(text) => text,
        XmlNode::Element(_) => unreachable!(),
    };
    if text.trim().is_empty() {
        return Ok(());
    }
    Err(ParseError::MalformedXml {
        part: part.to_owned(),
        offset,
        message: "text outside the root element".to_owned(),
    })
}

fn malformed(reader: &Reader<&[u8]>, part: &str, error: impl ToString) -> ParseError {
    ParseError::MalformedXml {
        part: part.to_owned(),
        offset: reader.buffer_position(),
        message: error.to_string(),
    }
}

pub(crate) fn escape_stray_ampersands(xml: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    // Stray ampersands are repaired only in UTF-8 or ASCII input.
    let mut output: Option<Vec<u8>> = None;
    let mut start = 0;
    for index in memchr::memchr_iter(b'&', xml) {
        if is_entity_reference(&xml[index..]) {
            continue;
        }
        let output = output.get_or_insert_with(|| Vec::with_capacity(xml.len()));
        output.extend_from_slice(&xml[start..index]);
        output.extend_from_slice(b"&amp;");
        start = index + 1;
    }
    if let Some(mut output) = output {
        output.extend_from_slice(&xml[start..]);
        std::borrow::Cow::Owned(output)
    } else {
        std::borrow::Cow::Borrowed(xml)
    }
}

pub(crate) fn is_legal_xml_character(character: char) -> bool {
    matches!(character, '\u{9}' | '\u{A}' | '\u{D}')
        || matches!(character as u32, 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF)
}

fn is_entity_reference(input: &[u8]) -> bool {
    if input.len() < 3 || input[0] != b'&' {
        return false;
    }
    let Some(end) = input.iter().take(64).position(|byte| *byte == b';') else {
        return false;
    };
    if end < 2 {
        return false;
    }
    let body = &input[1..end];
    if let Some(decimal) = body.strip_prefix(b"#") {
        if let Some(hex) = decimal
            .strip_prefix(b"x")
            .or_else(|| decimal.strip_prefix(b"X"))
        {
            return !hex.is_empty() && hex.iter().all(u8::is_ascii_hexdigit);
        }
        return !decimal.is_empty() && decimal.iter().all(u8::is_ascii_digit);
    }
    body[0].is_ascii_alphabetic()
        && body
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':'))
}

pub fn local_name(name: &str) -> &str {
    name.split_once(':').map_or(name, |(_, local)| local)
}

pub fn namespace_prefix(name: &str) -> Option<&str> {
    name.split_once(':').map(|(prefix, _)| prefix)
}

/// Parse integer twips or an OOXML universal measure into whole twips.
pub(crate) fn parse_twips_measure(value: &str, signed: bool) -> Option<f64> {
    let value = value.trim_matches([' ', '\t', '\r', '\n']);
    let unit = [
        ("mm", 1440.0 / 25.4),
        ("cm", 1440.0 / 2.54),
        ("in", 1440.0),
        ("pt", 20.0),
        ("pc", 240.0),
        ("pi", 240.0),
    ]
    .into_iter()
    .find_map(|(suffix, scale)| value.strip_suffix(suffix).map(|number| (number, scale)));
    let Some((number, scale)) = unit else {
        let digits = value.strip_prefix(['+', '-']).unwrap_or(value);
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        return if signed {
            value.parse::<f64>().ok().filter(|value| value.is_finite())
        } else {
            value.parse::<u64>().ok().map(|value| value as f64)
        };
    };
    let digits = if signed {
        number.strip_prefix('-').unwrap_or(number)
    } else {
        number
    };
    let (integer, fraction) = digits
        .split_once('.')
        .map_or((digits, None), |(a, b)| (a, Some(b)));
    if integer.is_empty()
        || !integer.bytes().all(|byte| byte.is_ascii_digit())
        || fraction
            .is_some_and(|part| part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return None;
    }
    let twips = number.parse::<f64>().ok()? * scale;
    twips.is_finite().then(|| twips.round())
}

pub(crate) fn parse_javascript_integer_prefix(value: &str) -> Option<f64> {
    let value = value.trim_start();
    let bytes = value.as_bytes();
    let mut end = usize::from(matches!(bytes.first(), Some(b'+' | b'-')));
    let start = end;
    while matches!(bytes.get(end), Some(byte) if byte.is_ascii_digit()) {
        end += 1;
    }
    if end == start {
        return None;
    }
    value[..end]
        .parse::<f64>()
        .ok()
        .filter(|value| value.is_finite())
}

fn escape_text(value: &str, output: &mut String) {
    for character in value.chars() {
        match character {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            _ => output.push(character),
        }
    }
}

fn escape_attribute(value: &str, output: &mut String) {
    for character in value.chars() {
        match character {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            '\'' => output.push_str("&apos;"),
            _ => output.push(character),
        }
    }
}

