// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Body-level document assembly, sections, and read-only paragraph queries.

use std::collections::HashSet;

use exav_render_ooxml::shim::quick_xml::Reader;
use exav_render_ooxml::shim::quick_xml::events::{BytesDecl, Event};
use serde::{Deserialize, Serialize};

use crate::docx_parse::block::{BlockContent, LegacyBodyCut, StoryParser, transparent_children};
use crate::docx_parse::comments::Comment;
use crate::docx_parse::inline::{InlineNode, RunContent};
use crate::docx_parse::paragraph::RawAttribute;
use crate::docx_parse::paragraph::{Paragraph, ParagraphContent};
use crate::docx_parse::section::{
    SectionProperties, apply_section_inheritance, default_section_properties,
    parse_section_properties,
};
use crate::docx_parse::xml::{ParseError, XmlElement, parse_on_off};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Section {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub properties: SectionProperties,
    pub content: Vec<BlockContent>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DocumentBody {
    pub content: Vec<BlockContent>,
    /// Sections with header/footer inheritance resolved forward.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sections: Option<Vec<Section>>,
    /// The body-level `w:sectPr` as authored. Resolution lives in
    /// `sections`; re-emitting a resolved copy would rehome inherited
    /// header and footer references onto the final section on save.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_section_properties: Option<SectionProperties>,
    /// Root namespace bindings and attributes retained outside the standard boilerplate.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_root_bindings: Vec<RawAttribute>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comments: Option<Vec<Comment>>,
}

/// Whether `document` holds what the layout may apply to the body's first
/// pages from anywhere in it, so that no cut of the body lays out like the
/// whole: a float placed from outside the text (a drawing anchored to the page
/// or margin, a table or frame not anchored to the text, VML positioned from
/// the page or margin), or a section with columns, whose settings sections
/// without their own may take.
pub(crate) fn refuses_a_body_cut(document: &XmlElement) -> bool {
    let mut pending = vec![document];
    while let Some(element) = pending.pop() {
        let refused = match element.local_name() {
            "anchor" => {
                element.parse_boolean_attribute(None, "simplePos") == Some(true)
                    || element
                        .child_by_local_name("positionV")
                        .and_then(|position| position.attribute(None, "relativeFrom"))
                        .is_some_and(|from| !matches!(from, "paragraph" | "line"))
            }
            "tblpPr" => element.attribute(Some("w"), "vertAnchor") != Some("text"),
            "framePr" => element.attribute(Some("w"), "vAnchor") != Some("text"),
            "cols" => {
                element
                    .attribute(Some("w"), "num")
                    .is_some_and(|count| !matches!(count.trim(), "" | "0" | "1"))
                    || element.children_named("w", "col").nth(1).is_some()
            }
            _ => crate::docx_parse::vml::placed_off_the_text(element),
        };
        if refused {
            return true;
        }
        pending.extend(element.child_elements());
    }
    false
}

#[derive(Default)]
struct CutFrame {
    anchor: bool,
    position_seen: bool,
    columns: bool,
    column_seen: bool,
    namespace_declarations: Vec<(String, String)>,
    /// What its declarations replaced in the bindings in scope.
    shadowed: Vec<(String, Option<String>)>,
    drawing: bool,
}

struct StreamingLegacyBodyCut {
    cut: LegacyBodyCut,
    stack: Vec<bool>,
    document: bool,
    body_seen: bool,
    block_depth: Option<usize>,
    unmatched_fields: usize,
    external_ends: usize,
}

impl StreamingLegacyBodyCut {
    fn new(limit: usize) -> Self {
        Self {
            cut: LegacyBodyCut::new(limit),
            stack: Vec::new(),
            document: false,
            body_seen: false,
            block_depth: None,
            unmatched_fields: 0,
            external_ends: 0,
        }
    }

    fn start(&mut self, name: &str, field_type: Option<&str>, empty: bool) {
        if self.cut.is_partial() {
            return;
        }
        let local = crate::docx_parse::xml::local_name(name);
        if self.stack.is_empty() {
            self.document = local == "document";
        }
        let body = self.document && self.stack.len() == 1 && local == "body" && !self.body_seen;
        self.body_seen |= body;
        let story_child = self.stack.last() == Some(&true);
        let wrapper = story_child && matches!(local, "customXml" | "smartTag");
        if story_child && !wrapper {
            self.cut.read_child(name);
            if crate::docx_parse::block::typed_block_name(name) {
                self.block_depth = Some(self.stack.len() + 1);
                self.unmatched_fields = 0;
                self.external_ends = 0;
            }
        }
        if self.block_depth.is_some() && local == "fldChar" {
            match field_type {
                Some("begin") => self.unmatched_fields += 1,
                Some("end") if self.unmatched_fields == 0 => self.external_ends += 1,
                Some("end") => self.unmatched_fields -= 1,
                _ => {}
            }
        }
        self.stack.push(body || wrapper);
        if empty {
            self.end();
        }
    }

    fn end(&mut self) {
        if self.cut.is_partial() {
            return;
        }
        if self.block_depth == Some(self.stack.len()) {
            self.cut
                .finish_block(self.external_ends, self.unmatched_fields);
            self.block_depth = None;
        }
        self.stack.pop();
    }
}

#[derive(Default)]
struct CutDrawing {
    used_prefixes: HashSet<String>,
    attribute_names: HashSet<String>,
    attribute_bytes: usize,
}

impl CutDrawing {
    fn use_attribute(&mut self, name: &str, value: &str) {
        if matches!(
            crate::docx_parse::xml::local_name(name),
            "Ignorable"
                | "MustUnderstand"
                | "Requires"
                | "ProcessContent"
                | "PreserveElements"
                | "PreserveAttributes"
        ) {
            for token in value.split_whitespace() {
                self.used_prefixes.insert(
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
            self.used_prefixes.insert(prefix.to_owned());
        }
    }
}

fn finish_cut_drawing(
    drawings: &mut Vec<CutDrawing>,
    in_scope: &std::collections::HashMap<String, String>,
    part: &str,
    budget: &mut crate::docx_parse::xml::ParseBudget<'_>,
) -> Result<(), ParseError> {
    let mut drawing = drawings.pop().unwrap();
    let aliases: Vec<(&String, &String)> = if drawing.used_prefixes.len() < in_scope.len() {
        drawing
            .used_prefixes
            .iter()
            .flat_map(|prefix| {
                let bare = prefix.is_empty().then(|| in_scope.get_key_value("xmlns"));
                [in_scope.get_key_value(&format!("xmlns:{prefix}")), bare.flatten()]
            })
            .flatten()
            .collect()
    } else {
        in_scope
            .iter()
            .filter(|(name, _)| {
                let prefix = name.strip_prefix("xmlns:").unwrap_or("");
                drawing.used_prefixes.contains(prefix)
            })
            .collect()
    };
    for (name, value) in aliases {
        if drawing.attribute_names.contains(name) {
            continue;
        }
        drawing.attribute_bytes += name.len() + value.len();
        if drawing.attribute_names.len() >= budget.limits().max_attributes_per_element
            || drawing.attribute_bytes > budget.limits().max_attribute_bytes
        {
            return Err(ParseError::ResourceLimit {
                kind: "drawingNamespaceAliases",
                part: part.to_owned(),
            });
        }
        budget.charge_text(name.len() + value.len(), part)?;
        if let Some(parent) = drawings.last_mut() {
            parent.use_attribute(name, value);
        }
        drawing.attribute_names.insert(name.clone());
    }
    // What a drawing uses, the one around it uses too.
    if let Some(parent) = drawings.last_mut() {
        if parent.used_prefixes.len() < drawing.used_prefixes.len() {
            std::mem::swap(&mut parent.used_prefixes, &mut drawing.used_prefixes);
        }
        parent.used_prefixes.extend(drawing.used_prefixes);
    }
    Ok(())
}

pub(crate) fn streaming_refuses_a_body_cut(xml: &[u8]) -> Result<bool, ParseError> {
    let limits = crate::docx_parse::xml::ParseLimits::default();
    streaming_body_cut(xml, &mut crate::docx_parse::xml::ParseBudget::new(&limits))
}

pub(crate) fn streaming_body_cut(
    xml: &[u8],
    budget: &mut crate::docx_parse::xml::ParseBudget<'_>,
) -> Result<bool, ParseError> {
    streaming_body_cut_with_limit(xml, budget, None).map(|cut| cut.refused)
}

pub(crate) struct StreamingBodyCut {
    pub refused: bool,
    pub partial: bool,
    pub root_name: Option<String>,
    pub root_namespace: Option<String>,
}

pub(crate) fn streaming_body_cut_with_limit(
    xml: &[u8],
    budget: &mut crate::docx_parse::xml::ParseBudget<'_>,
    block_limit: Option<usize>,
) -> Result<StreamingBodyCut, ParseError> {
    let repaired = crate::docx_parse::xml::escape_stray_ampersands(xml);
    let xml = repaired.as_ref();
    let part = "word/document.xml";
    let error = |offset, message: String| ParseError::MalformedXml {
        part: part.to_owned(),
        offset,
        message,
    };
    if starts_with_a_byte_order_mark(xml) {
        return Err(error(0, "byte order mark".to_owned()));
    }
    budget.charge_xml_bytes(xml.len(), part)?;
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().check_end_names = true;
    let mut stack: Vec<CutFrame> = Vec::new();
    let mut drawings: Vec<CutDrawing> = Vec::new();
    // The namespace bindings of the open elements that no standard one covers.
    let mut in_scope = std::collections::HashMap::<String, String>::new();
    let mut roots = 0;
    let mut root_name = None;
    let mut root_namespace = None;
    let mut refused = false;
    let mut legacy_cut = block_limit.map(StreamingLegacyBodyCut::new);
    loop {
        let event = reader
            .read_event()
            .map_err(|err| error(reader.buffer_position(), err.to_string()))?;
        budget.charge_event(part)?;
        match event {
            Event::Start(ref start) | Event::Empty(ref start) => {
                if stack.len() + 1 > budget.limits().max_xml_depth {
                    return Err(ParseError::ResourceLimit {
                        kind: "xmlDepth",
                        part: part.to_owned(),
                    });
                }
                if stack.is_empty() {
                    roots += 1;
                    if roots > 1 {
                        return Err(error(0, "multiple root elements".to_owned()));
                    }
                }
                let name = start.name();
                let name = reader
                    .decoder()
                    .decode(name.as_ref())
                    .map_err(|err| error(reader.buffer_position(), err.to_string()))?;
                budget.charge_text(name.len(), part)?;
                let local = crate::docx_parse::xml::local_name(&name);
                let mut frame = CutFrame {
                    anchor: local == "anchor",
                    columns: local == "cols",
                    drawing: matches!(local, "pict" | "object") && !in_scope.is_empty(),
                    ..CutFrame::default()
                };
                if frame.drawing {
                    drawings.push(CutDrawing::default());
                }
                if let Some(drawing) = drawings.last_mut() {
                    drawing
                        .used_prefixes
                        .insert(crate::docx_parse::xml::namespace_prefix(&name).unwrap_or("").to_owned());
                }
                let position = stack.last_mut().is_some_and(|parent| {
                    if parent.anchor && !parent.position_seen && local == "positionV" {
                        parent.position_seen = true;
                        true
                    } else {
                        false
                    }
                });
                if let Some(parent) = stack.last_mut()
                    && parent.columns
                    && local == "col"
                {
                    refused |= parent.column_seen;
                    parent.column_seen = true;
                }
                let mut unprefixed = None;
                let mut prefixed = None;
                let mut field_type = None;
                let mut prefixed_field_type = None;
                let mut attribute_bytes = 0usize;
                for (index, attribute) in start.attributes().enumerate() {
                    if index >= budget.limits().max_attributes_per_element {
                        return Err(ParseError::ResourceLimit {
                            kind: "attributesPerElement",
                            part: part.to_owned(),
                        });
                    }
                    let attribute = attribute
                        .map_err(|err| error(reader.buffer_position(), err.to_string()))?;
                    if attribute.value.contains(&b'<') {
                        return Err(error(
                            reader.buffer_position(),
                            "unescaped '<' in attribute value".to_owned(),
                        ));
                    }
                    let key = reader
                        .decoder()
                        .decode(attribute.key.as_ref())
                        .map_err(|err| error(reader.buffer_position(), err.to_string()))?;
                    #[allow(deprecated)]
                    let value = attribute
                        .decode_and_unescape_value(reader.decoder())
                        .map_err(|err| error(reader.buffer_position(), err.to_string()))?;
                    attribute_bytes = attribute_bytes
                        .checked_add(key.len() + value.len())
                        .ok_or_else(|| ParseError::ResourceLimit {
                            kind: "attributeBytes",
                            part: part.to_owned(),
                        })?;
                    if attribute_bytes > budget.limits().max_attribute_bytes {
                        return Err(ParseError::ResourceLimit {
                            kind: "attributeBytes",
                            part: part.to_owned(),
                        });
                    }
                    budget.charge_text(key.len() + value.len(), part)?;
                    if legacy_cut.is_some() && local == "fldChar" {
                        let kind = match value.as_ref() {
                            "begin" => "begin",
                            "end" => "end",
                            _ => "",
                        };
                        match key.as_ref() {
                            "fldCharType" => field_type = Some(kind),
                            "w:fldCharType" => prefixed_field_type = Some(kind),
                            _ => {}
                        }
                    }
                    if key == "xmlns" || key.starts_with("xmlns:") {
                        frame
                            .namespace_declarations
                            .push((key.to_string(), value.to_string()));
                        if stack.is_empty()
                            && key.strip_prefix("xmlns:") == crate::docx_parse::xml::namespace_prefix(&name)
                        {
                            root_namespace = Some(value.to_string());
                        }
                    }
                    if let Some(drawing) = drawings.last_mut() {
                        drawing.use_attribute(&key, &value);
                    }
                    if frame.drawing {
                        let drawing = drawings.last_mut().unwrap();
                        drawing.attribute_names.insert(key.to_string());
                        drawing.attribute_bytes = attribute_bytes;
                    }
                    if local == "anchor" && key == "simplePos" {
                        refused |= parse_on_off(&value) == Some(true);
                    }
                    if position && key == "relativeFrom" {
                        refused |= !matches!(value.as_ref(), "paragraph" | "line");
                    }
                    let wanted = match local {
                        "tblpPr" => "vertAnchor",
                        "framePr" => "vAnchor",
                        "cols" => "num",
                        _ => "",
                    };
                    let test = || {
                        if local == "cols" {
                            !matches!(value.trim(), "" | "0" | "1")
                        } else {
                            value != "text"
                        }
                    };
                    if !wanted.is_empty() {
                        if key == wanted {
                            unprefixed = Some(test());
                        } else if key.strip_prefix("w:") == Some(wanted) {
                            prefixed = Some(test());
                        }
                    } else if !matches!(local, "anchor") && key == "style" {
                        refused |= crate::docx_parse::vml::style_placed_off_the_text(Some(&value));
                    }
                }
                if stack.is_empty() {
                    root_name = Some(name.to_string());
                }
                match local {
                    "tblpPr" | "framePr" => refused |= prefixed.or(unprefixed).unwrap_or(true),
                    "cols" => refused |= prefixed.or(unprefixed).unwrap_or(false),
                    _ => {}
                }
                if let Some(cut) = &mut legacy_cut {
                    cut.start(
                        &name,
                        prefixed_field_type.or(field_type),
                        matches!(event, Event::Empty(_)),
                    );
                }
                if matches!(event, Event::Start(_)) {
                    for (name, value) in std::mem::take(&mut frame.namespace_declarations) {
                        let prefix = name.strip_prefix("xmlns:").unwrap_or("");
                        let standard = crate::docx_parse::xml::canonical_namespace(prefix);
                        let replaced = if standard == Some(value.as_str()) {
                            in_scope.remove(&name)
                        } else {
                            in_scope.insert(name.clone(), value)
                        };
                        frame.shadowed.push((name, replaced));
                    }
                    stack.push(frame);
                } else if frame.drawing {
                    finish_cut_drawing(&mut drawings, &in_scope, part, budget)?;
                }
            }
            Event::End(_) => {
                if let Some(cut) = &mut legacy_cut {
                    cut.end();
                }
                let frame = stack.pop().ok_or_else(|| {
                    error(
                        reader.buffer_position(),
                        "unexpected closing element".to_owned(),
                    )
                })?;
                for (name, replaced) in frame.shadowed.into_iter().rev() {
                    match replaced {
                        Some(value) => in_scope.insert(name, value),
                        None => in_scope.remove(&name),
                    };
                }
                if frame.drawing {
                    finish_cut_drawing(&mut drawings, &in_scope, part, budget)?;
                }
            }
            Event::Text(text) => {
                let decoded = text
                    .decode()
                    .map_err(|err| error(reader.buffer_position(), err.to_string()))?;
                let value = exav_render_ooxml::shim::quick_xml::escape::unescape(&decoded)
                    .map_err(|err| error(reader.buffer_position(), err.to_string()))?;
                budget.charge_text(value.len(), part)?;
                if stack.is_empty() && !value.trim().is_empty() {
                    return Err(error(
                        reader.buffer_position(),
                        "text outside the root element".to_owned(),
                    ));
                }
            }
            Event::CData(text) => {
                let value = text
                    .decode()
                    .map_err(|err| error(reader.buffer_position(), err.to_string()))?;
                budget.charge_text(value.len(), part)?;
                if stack.is_empty() && !value.trim().is_empty() {
                    return Err(error(
                        reader.buffer_position(),
                        "text outside the root element".to_owned(),
                    ));
                }
            }
            Event::GeneralRef(reference) => {
                let decoded = reference
                    .decode()
                    .map_err(|err| error(reader.buffer_position(), err.to_string()))?;
                let character = if reference.is_char_ref() {
                    reference
                        .resolve_char_ref()
                        .map_err(|err| error(reader.buffer_position(), err.to_string()))?
                        .filter(|character| crate::docx_parse::xml::is_legal_xml_character(*character))
                } else {
                    exav_render_ooxml::shim::quick_xml::escape::resolve_predefined_entity(&decoded)
                        .and_then(|value| value.chars().next())
                };
                let Some(character) = character else {
                    return Err(ParseError::UnsafeXml {
                        kind: "non-predefined or illegal entity reference",
                        part: part.to_owned(),
                    });
                };
                budget.charge_text(character.len_utf8(), part)?;
                if stack.is_empty() && !character.is_whitespace() {
                    return Err(error(
                        reader.buffer_position(),
                        "entity outside the root element".to_owned(),
                    ));
                }
            }
            Event::DocType(_) => {
                return Err(ParseError::UnsafeXml {
                    kind: "DTD/entity declarations are forbidden",
                    part: part.to_owned(),
                });
            }
            Event::Decl(ref declaration) if declares_an_encoding_other_than_utf8(declaration) => {
                return Err(error(0, "declared encoding other than UTF-8".to_owned()));
            }
            Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {}
            Event::Eof => break,
        }
    }
    if !stack.is_empty() {
        return Err(error(
            reader.buffer_position(),
            "unclosed element".to_owned(),
        ));
    }
    Ok(StreamingBodyCut {
        refused,
        partial: legacy_cut.is_some_and(|cut| cut.cut.is_partial()),
        root_name,
        root_namespace,
    })
}

// Reader offsets index the input and raw attribute names are the decoded ones only for
// UTF-8 without a byte order mark.
fn starts_with_a_byte_order_mark(xml: &[u8]) -> bool {
    [&b"\xEF\xBB\xBF"[..], b"\xFE\xFF", b"\xFF\xFE"]
        .iter()
        .any(|bom| xml.starts_with(bom))
}

fn declares_an_encoding_other_than_utf8(declaration: &BytesDecl<'_>) -> bool {
    match declaration.encoding() {
        Some(Ok(encoding)) => !encoding.eq_ignore_ascii_case(b"utf-8"),
        Some(Err(_)) => true,
        None => false,
    }
}

pub(crate) fn body_prefix(xml: &[u8], keep: usize) -> Option<Vec<u8>> {
    if starts_with_a_byte_order_mark(xml) {
        return None;
    }
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().check_end_names = true;
    reader.config_mut().allow_dangling_amp = true;
    let mut stack = Vec::new();
    let mut body_start = None;
    let mut body_end = None;
    let mut children = 0;
    let mut child_start = 0;
    let mut kept_end = 0;
    let mut top_section = None;
    let mut final_section = None;
    let mut section_in_child = false;
    let mut ppr_seen = false;
    let mut ppr_depth = None;
    let mut wrapped_section = false;
    let mut child_is_wrapper = false;
    loop {
        let begin = reader.buffer_position() as usize;
        let event = reader.read_event().ok()?;
        let end = reader.buffer_position() as usize;
        match event {
            Event::Start(ref start) | Event::Empty(ref start) => {
                let name = start.name();
                let name = std::str::from_utf8(name.as_ref()).ok()?;
                let local = crate::docx_parse::xml::local_name(name);
                if stack.is_empty() && local != "document" {
                    return None;
                }
                if stack.len() == 1 && local == "body" {
                    if body_start.is_some() || matches!(event, Event::Empty(_)) {
                        return None;
                    }
                    body_start = Some(end);
                    kept_end = end;
                }
                if body_start.is_some() && body_end.is_none() {
                    if stack.len() == 2 {
                        children += 1;
                        child_start = begin;
                        section_in_child = false;
                        ppr_seen = false;
                        ppr_depth = None;
                        child_is_wrapper = matches!(local, "sdt" | "customXml" | "smartTag");
                    }
                    if stack.len() == 3 && stack.last() == Some(&"p") && local == "pPr" && !ppr_seen
                    {
                        ppr_seen = true;
                        if matches!(event, Event::Start(_)) {
                            ppr_depth = Some(4);
                        }
                    }
                    if local == "sectPr" {
                        if stack.len() == 4 && ppr_depth == Some(4) {
                            section_in_child = true;
                        }
                        if children > keep
                            && top_section.is_none()
                            && child_is_wrapper
                            && stack.last() == Some(&"pPr")
                            && stack.get(stack.len().saturating_sub(2)) == Some(&"p")
                        {
                            wrapped_section = true;
                        }
                    }
                    if matches!(event, Event::Empty(_)) && stack.len() == 2 {
                        if children <= keep {
                            kept_end = end;
                        }
                        if local == "sectPr" && final_section.is_none() {
                            final_section = Some(begin..end);
                        }
                    }
                }
                if matches!(event, Event::Start(_)) {
                    stack.push(match local {
                        "document" => "document",
                        "body" => "body",
                        "p" => "p",
                        "pPr" => "pPr",
                        "sectPr" => "sectPr",
                        _ => "",
                    });
                }
            }
            Event::End(_) => {
                if stack.len() == 3 && body_end.is_none() {
                    let local = *stack.last()?;
                    if children <= keep {
                        kept_end = end;
                    } else if local == "p" && section_in_child && top_section.is_none() {
                        top_section = Some(child_start..end);
                    }
                    if local == "sectPr" && final_section.is_none() {
                        final_section = Some(child_start..end);
                    }
                }
                if stack.len() == 4 && ppr_depth == Some(4) {
                    ppr_depth = None;
                }
                if stack.len() == 2 && stack.last() == Some(&"body") {
                    body_end = Some(begin);
                }
                stack.pop()?;
            }
            Event::Decl(ref declaration) if declares_an_encoding_other_than_utf8(declaration) => {
                return None;
            }
            Event::DocType(_) => return None,
            Event::Eof => break,
            _ => {}
        }
    }
    if !stack.is_empty() || children <= keep || wrapped_section {
        return None;
    }
    let mut prefix = xml[..kept_end].to_vec();
    if let Some(section) = top_section {
        prefix.extend_from_slice(&xml[section]);
    }
    if let Some(section) = final_section
        && section.start >= kept_end
    {
        prefix.extend_from_slice(&xml[section]);
    }
    prefix.extend_from_slice(&xml[body_end?..]);
    streaming_refuses_a_body_cut(&prefix).ok()?;
    Some(prefix)
}

/// Parses a body without cloning blocks into section content.
pub(crate) fn parse_document_body_compact(
    document: &XmlElement,
    parser: &mut StoryParser<'_, '_>,
    body_blocks: Option<usize>,
    paragraph_budget: Option<usize>,
    legacy_partial: Option<bool>,
) -> Result<(DocumentBody, bool), ParseError> {
    parse_document_body_impl(
        document,
        parser,
        false,
        body_blocks,
        None,
        paragraph_budget,
        legacy_partial,
    )
    .map(|(body, _, budget_stopped)| (body, budget_stopped))
}

pub(crate) fn parse_document_body_compact_with_read(
    document: &XmlElement,
    parser: &mut StoryParser<'_, '_>,
    body_blocks: Option<usize>,
    kept_children: usize,
    paragraph_budget: Option<usize>,
    legacy_partial: Option<bool>,
) -> Result<(DocumentBody, usize, bool), ParseError> {
    parse_document_body_impl(
        document,
        parser,
        false,
        body_blocks,
        Some(kept_children),
        paragraph_budget,
        legacy_partial,
    )
}

fn parse_document_body_impl(
    document: &XmlElement,
    parser: &mut StoryParser<'_, '_>,
    clone_section_content: bool,
    body_blocks: Option<usize>,
    read_limit: Option<usize>,
    paragraph_budget: Option<usize>,
    legacy_partial: Option<bool>,
) -> Result<(DocumentBody, usize, bool), ParseError> {
    if document.local_name() != "document" {
        return Ok((DocumentBody::default(), 0, false));
    }
    let Some(body) = document.child("w", "body") else {
        return Ok((DocumentBody::default(), 0, false));
    };
    let (content, read, budget_stopped) = parser.parse_blocks_until_with_read_limit(
        body,
        0,
        false,
        body_blocks,
        read_limit,
        paragraph_budget,
        legacy_partial,
    )?;
    // A body cut short ends inside the section whose properties the next
    // section-ending paragraph carries.
    let cut_section = body_blocks.and_then(|_| {
        transparent_children(body, false)
            .into_iter()
            .skip(read)
            .filter(|child| child.matches_name("w", "p"))
            .find_map(|paragraph| paragraph.child("w", "pPr")?.child("w", "sectPr"))
    });
    let final_section_properties = cut_section
        .or_else(|| body.child("w", "sectPr"))
        .map(|element| parse_section_properties(Some(element)));
    let mut sections = build_sections(
        &content,
        final_section_properties.as_ref(),
        clone_section_content,
    );
    let mut properties: Vec<_> = sections
        .iter()
        .map(|section| section.properties.clone())
        .collect();
    apply_section_inheritance(&mut properties);
    for (section, properties) in sections.iter_mut().zip(properties) {
        section.properties = properties;
    }
    Ok((
        DocumentBody {
            content,
            sections: Some(sections),
            final_section_properties,
            custom_root_bindings: custom_root_bindings(document),
            comments: None,
        },
        read,
        budget_stopped,
    ))
}

/// Root bindings and attributes not regenerated by the standard boilerplate.
pub(crate) fn custom_root_bindings(document: &XmlElement) -> Vec<RawAttribute> {
    document
        .attributes
        .iter()
        .filter(|(name, _)| {
            name.strip_prefix("xmlns:")
                .map_or(name.as_str() != "xmlns", |prefix| {
                    !crate::docx_parse::serializer::parts::is_story_root_prefix(prefix)
                })
        })
        .map(|(name, value)| RawAttribute {
            name: name.clone(),
            value: value.clone(),
        })
        .collect()
}

fn build_sections(
    content: &[BlockContent],
    final_properties: Option<&SectionProperties>,
    clone_content: bool,
) -> Vec<Section> {
    let mut sections = Vec::new();
    let mut current = Vec::new();
    let mut current_len = 0usize;
    for block in content {
        current_len += 1;
        if clone_content {
            current.push(block.clone());
        }
        if let BlockContent::Paragraph(paragraph) = block
            && let Some(properties) = &paragraph.section_properties
        {
            sections.push(Section {
                id: None,
                properties: (**properties).clone(),
                content: std::mem::take(&mut current),
            });
            current_len = 0;
        }
    }
    if current_len > 0 || sections.is_empty() {
        sections.push(Section {
            id: None,
            properties: final_properties
                .cloned()
                .unwrap_or_else(default_section_properties),
            content: current,
        });
    }
    sections
}

pub fn get_paragraph_text(paragraph: &Paragraph) -> String {
    let mut text = String::new();
    for content in &paragraph.content {
        let ParagraphContent::Inline(content) = content else {
            continue;
        };
        match content {
            InlineNode::Run(run) => append_run_text(&run.content, &mut text, true),
            InlineNode::Hyperlink(link) => {
                for child in &link.children {
                    if let InlineNode::Run(run) = child {
                        append_run_text(&run.content, &mut text, false);
                    }
                }
            }
            InlineNode::SimpleField(field) => {
                for run in &field.content {
                    append_run_text(&run.content, &mut text, false);
                }
            }
            InlineNode::ComplexField(field) => {
                for run in &field.field_result {
                    append_run_text(&run.content, &mut text, false);
                }
            }
            _ => {}
        }
    }
    text
}

fn append_run_text(content: &[RunContent], output: &mut String, include_separators: bool) {
    for content in content {
        match content {
            RunContent::Text { text, .. } => output.push_str(text),
            RunContent::Tab if include_separators => output.push('\t'),
            RunContent::Break { break_type, .. } if include_separators => {
                output.push(if break_type.as_deref() == Some("page") {
                    '\u{000c}'
                } else {
                    '\n'
                });
            }
            _ => {}
        }
    }
}

pub fn extract_template_variables(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut variables = Vec::new();
    let mut cursor = 0usize;
    while cursor < bytes.len() {
        let Some(relative) = bytes[cursor..].iter().position(|byte| *byte == b'{') else {
            break;
        };
        let start = cursor + relative + 1;
        let Some(relative_end) = bytes[start..].iter().position(|byte| *byte == b'}') else {
            break;
        };
        let end = start + relative_end;
        let candidate = &text[start..end];
        let valid = candidate
            .bytes()
            .enumerate()
            .all(|(index, byte)| match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'_' => true,
                b'0'..=b'9' if index > 0 => true,
                b'-' | b'.' if index > 0 => true,
                _ => false,
            });
        if valid && !candidate.is_empty() && !variables.iter().any(|value| value == candidate) {
            variables.push(candidate.to_owned());
            cursor = end.saturating_add(1);
        } else {
            // A failed match restarts at the second brace.
            cursor = start;
        }
    }
    variables
}

pub fn extract_all_template_variables(content: &[BlockContent]) -> Vec<String> {
    let mut variables = Vec::new();
    for block in content {
        match block {
            BlockContent::Paragraph(paragraph) => {
                for variable in extract_template_variables(&get_paragraph_text(paragraph)) {
                    if !variables.contains(&variable) {
                        variables.push(variable);
                    }
                }
            }
            BlockContent::Table(table) => {
                for variable in extract_table_template_variables(table) {
                    if !variables.contains(&variable) {
                        variables.push(variable);
                    }
                }
            }
            // Block SDTs are not traversed.
            BlockContent::BlockSdt(_) => {}
            BlockContent::RawXml(_) => {}
        }
    }
    variables
}

fn extract_table_template_variables(table: &crate::docx_parse::table::Table) -> Vec<String> {
    let mut variables = Vec::new();
    for row in &table.rows {
        for cell in &row.cells {
            for block in &cell.content {
                match block {
                    BlockContent::Paragraph(paragraph) => {
                        for variable in extract_template_variables(&get_paragraph_text(paragraph)) {
                            if !variables.contains(&variable) {
                                variables.push(variable);
                            }
                        }
                    }
                    BlockContent::Table(table) => {
                        for variable in extract_table_template_variables(table) {
                            if !variables.contains(&variable) {
                                variables.push(variable);
                            }
                        }
                    }
                    BlockContent::BlockSdt(_) => {}
                    BlockContent::RawXml(_) => {}
                }
            }
        }
    }
    variables
}

